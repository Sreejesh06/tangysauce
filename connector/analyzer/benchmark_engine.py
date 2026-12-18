"""
Deterministic MITRE ATLAS + OWASP LLM (2026) + OWASP Agentic (ASI01-ASI10, 2026)
Security Benchmark Engine (`benchmark_engine.py`).

Evaluates every correlated workload against 10 evidence-backed rules, computes
a 0-100 risk score, generates the executive compliance matrix, and builds the
interactive AI Blast-Radius Topology Graph.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import re
from typing import Any

from collectors.azure_dns_logs import build_dns_query_logs_posture
from config import ConnectorConfig, is_foundry_dataplane_enabled
from models import (
    AMLPosture,
    AzureSecurityOpsPosture,
    AWSAgentCorePosture,
    AWSCrossServicePosture,
    AWSBedrockPosture,
    AWSManagedAIPosture,
    AWSComputePosture,
    AWSNetworkComponentState,
    AWSPosture,
    AWSRuntimeNetworkPosture,
    AWSSageMakerPosture,
    BenchmarkFinding,
    CognitiveServicesPosture,
    DataAndSecretsPosture,
    DiscoveredWorkload,
    FoundryPosture,
    FoundryProjectSummary,
    FrameworkControlStatus,
    GatewayAndRegistryPosture,
    GCPDiscoveryEnginePosture,
    GCPNetworkComponentState,
    GCPPosture,
    GCPRuntimeNetworkPosture,
    GCPServerlessPosture,
    GCPVertexPosture,
    GraphEdge,
    GraphNode,
    IdentityVerification,
    NetworkComponentState,
    PolicyComplianceSummary,
    PostureSummary,
    RuntimeNetworkPosture,
    TagGovernanceSummary,
)
from registry import (
    ASI_CATALOG,
    AWS_RULE_CATALOG,
    SECRET_ENV_NAME_PATTERN,
    ATLAS_CATALOG,
    DANGEROUS_TOOL_KEYWORDS,
    HIGH_IMPACT_AGENT_TOOLS,
    HIGH_RISK_TOOL_KEYWORDS,
    INJECTION_PATTERN,
    LLM_CATALOG,
    MAX_RISK_SCORE,
    MUTATING_TOOL_KEYWORDS,
    NATIVE_AZURE_AI_SUFFIX,
    PII_PATTERN,
    REPEAT_CYCLE_THRESHOLD,
    RUNAWAY_SPAN_THRESHOLD,
    SAFE_BASELINE_SCORE,
    get_external_ai_domains,
    risk_level_from_score,
)


def _infer_aoai_account_name(w: DiscoveredWorkload, fallback_aoai: str = "") -> str:
    if fallback_aoai:
        return fallback_aoai
    if w.workload_kind == "NATIVE_MODEL_SERVICE":
        return w.name
    for host in w.network_egress_hosts:
        if host.endswith(NATIVE_AZURE_AI_SUFFIX):
            return host.split(".", 1)[0]
    for tr in w.traces:
        for sp in tr.spans:
            if sp.target_host and sp.target_host.endswith(NATIVE_AZURE_AI_SUFFIX):
                return sp.target_host.split(".", 1)[0]
    return "<aoai-account>"


def _span_has_explicit_no_hitl(sp) -> bool:
    if sp.hitl_required is False:
        return True
    res_lower = (sp.tool_result or "").lower()
    return '"hitl_approval": false' in res_lower or '"ai.hitl.required": false' in res_lower


def _max_repeated_cycle_count(w: DiscoveredWorkload) -> int:
    max_repeat = 0
    for tr in w.traces:
        counts = Counter(
            (sp.operation, sp.agent_name or "", sp.tool_name or "")
            for sp in tr.spans
            if sp.tool_name or sp.operation in ("execute_tool", "invoke_agent")
        )
        if counts:
            max_repeat = max(max_repeat, max(counts.values()))
    return max_repeat


_SECRET_ENV_EXEMPT_SUFFIXES = ("_ARN", "_NAME", "_ID", "_PATH", "_REGION", "_ENDPOINT")


def _aws_finding(
    rule_id: str,
    title: str,
    evidence: str,
    cli: str,
    *,
    finding_type: str = "VERIFIED_MISCONFIG",
    kind: str = "AWS_CLI",
) -> BenchmarkFinding:
    meta = AWS_RULE_CATALOG[rule_id]
    return BenchmarkFinding(
        rule_id=rule_id,
        title=title,
        severity=str(meta["severity"]),
        passed=False,
        owasp_llm=list(meta["owasp_llm"]),  # type: ignore[arg-type]
        owasp_agentic=list(meta["owasp_agentic"]),  # type: ignore[arg-type]
        mitre_atlas=list(meta["mitre_atlas"]),  # type: ignore[arg-type]
        evidence=evidence,
        remediation_cli=cli,
        finding_type=finding_type,
        remediation_kind=kind,
        advisory_only=True,
    )


def _evaluate_aws_rules(w: DiscoveredWorkload, findings: list[BenchmarkFinding]) -> int:
    """Evaluate A1-A14 for an AWS workload; returns the added risk score."""
    raw = w.raw_evidence or {}
    res = raw.get("aws_resource") or {}
    region = w.location
    score = 0
    svc = w.service_kind.split(":", 1)[0]
    rtype = w.service_kind.split(":", 1)[-1]

    # A1: Bedrock model invocation logging verified OFF in the region
    if raw.get("observes_bedrock") and raw.get("bedrock_invocation_logging_enabled") is False:
        score += 16
        findings.append(_aws_finding(
            "A1-BEDROCK-INVOCATION-LOGGING-OFF", "Bedrock Model Invocation Logging Disabled",
            f"`GetModelInvocationLoggingConfiguration` in {region} returned no CloudWatch/S3 destination; model inputs and outputs are not logged.",
            f"aws bedrock put-model-invocation-logging-config --region {region} --logging-config file://logging.json",
        ))

    # A2: Bedrock agent without a guardrail
    if svc == "bedrock" and rtype == "agent" and not res.get("has_guardrail"):
        score += 22
        findings.append(_aws_finding(
            "A2-BEDROCK-NO-GUARDRAIL", "Bedrock Agent Without Guardrail",
            f"Agent `{w.name}` has no `guardrailConfiguration`; prompts and responses are not filtered by Bedrock Guardrails.",
            f"aws bedrock-agent update-agent --region {region} --agent-id {res.get('id', '<agent-id>')} --guardrail-configuration guardrailIdentifier=<guardrail-id>,guardrailVersion=DRAFT (plus the agent's existing required parameters)",
        ))

    # A3: Unencrypted AI endpoint / notebook (only when encryption is VERIFIED absent)
    if (svc == "sagemaker" and rtype == "endpoint" and res.get("encrypted") is False) or (
        svc == "sagemaker" and rtype == "notebook_instance" and not res.get("kms_key_id")
    ):
        score += 14
        findings.append(_aws_finding(
            "A3-UNENCRYPTED-AI-ENDPOINT", "SageMaker Resource Without Customer-Managed KMS Encryption",
            f"SageMaker {rtype} `{w.name}` has no `KmsKeyId` configured.",
            f"Recreate with a KMS key: aws sagemaker create-endpoint-config --endpoint-config-name <name> --kms-key-id <key-id> --region {region} ...",
        ))

    # A4: Publicly reachable AI endpoint
    public_reasons: list[str] = []
    if res.get("function_url_auth_type") == "NONE":
        public_reasons.append("Lambda Function URL AuthType=NONE")
    if res.get("direct_internet_access") == "Enabled":
        public_reasons.append("SageMaker notebook DirectInternetAccess=Enabled")
    if res.get("endpoint_public_access") is True:
        public_reasons.append("EKS API endpoint publicly accessible")
    if public_reasons:
        score += 26
        findings.append(_aws_finding(
            "A4-PUBLIC-AI-ENDPOINT", f"Public AI Endpoint ({'; '.join(public_reasons)})",
            f"`{w.name}` is reachable without IAM/VPC controls: {'; '.join(public_reasons)}.",
            f"aws lambda update-function-url-config --function-name {w.name} --auth-type AWS_IAM --region {region}"
            if "Lambda" in public_reasons[0] else "Restrict the endpoint to IAM auth / private VPC access.",
        ))

    # A5: Over-privileged execution role
    priv = [r.role_name for r in w.managed_identity_roles if r.is_privileged]
    if priv:
        score += 26
        role = next((r.scope for r in w.managed_identity_roles if r.is_privileged), "<role-arn>")
        findings.append(_aws_finding(
            "A5-OVERPRIV-EXECUTION-ROLE", f"Over-Privileged Execution Role ({', '.join(priv)})",
            f"IAM `ListAttachedRolePolicies` verified `{role}` carries {', '.join(priv)} instead of least-privilege AI access.",
            f"aws iam detach-role-policy --role-name {str(role).rsplit('/', 1)[-1]} --policy-arn arn:aws:iam::aws:policy/{priv[0]}",
        ))

    # A6: Stealth shadow AI egress (network metadata only; no app/audit corroboration)
    if w.workload_kind == "STEALTH_SHADOW_LLM":
        score += 30
        hosts = ", ".join(w.network_egress_hosts[:3]) or "AI provider endpoint"
        findings.append(_aws_finding(
            "A6-STEALTH-SHADOW-EGRESS", "Uninstrumented Shadow AI Egress",
            f"VPC Flow/DNS metadata shows traffic to {hosts} with zero application or CloudTrail telemetry. "
            "Network metadata alone cannot confirm model invocation.",
            "Route egress via a governed gateway/VPC endpoint and enable application logging; restrict the security group egress.",
            finding_type="RISK_INDICATOR",
        ))

    # A7: CloudTrail not actively logging multi-region
    if raw.get("cloudtrail_state") in ("unavailable", "partial"):
        score += 10
        findings.append(_aws_finding(
            "A7-NO-CLOUDTRAIL", "No Active Multi-Region CloudTrail Trail",
            f"CloudTrail visibility is `{raw.get('cloudtrail_state')}`; AI control-plane and invoke events cannot be audited.",
            "aws cloudtrail create-trail --name aispm-audit --s3-bucket-name <bucket> --is-multi-region-trail && aws cloudtrail start-logging --name aispm-audit",
        ))

    # A8: VPC-attached workload without VPC Flow Logs
    in_vpc = bool(res.get("vpc_id") or res.get("subnet_ids") or res.get("vpc_subnet_id"))
    if in_vpc and raw.get("flow_logs_state") == "unavailable":
        score += 10
        findings.append(_aws_finding(
            "A8-NO-VPC-FLOW-LOGS", "VPC-Attached AI Workload Without Flow Logs",
            f"`{w.name}` runs in a VPC but no VPC Flow Logs deliver to CloudWatch; egress cannot be attributed.",
            f"aws ec2 create-flow-logs --resource-type VPC --resource-ids {res.get('vpc_id', '<vpc-id>')} --traffic-type ALL --log-destination-type cloud-watch-logs --log-group-name <group> --deliver-logs-permission-arn <role-arn>",
        ))

    # A9: Shared Lambda ENI ambiguity
    if raw.get("shared_eni_ids"):
        score += 8
        findings.append(_aws_finding(
            "A9-SHARED-ENI-UNCERTAINTY", "Shared Lambda ENI Prevents Reliable Network Attribution",
            f"ENI(s) {', '.join(str(e) for e in raw['shared_eni_ids'][:3])} are shared by several Lambda functions (mapping confidence 0.35, uncertain); flows cannot be attributed to `{w.name}`.",
            "Give AI Lambdas dedicated subnets/security groups so each function has distinguishable ENIs.",
            finding_type="RISK_INDICATOR",
        ))

    # A10: Untagged AI asset
    if w.is_tag_shadow:
        score += 14
        findings.append(_aws_finding(
            "A10-UNTAGGED-AI-ASSET", "Untagged AI Asset (Missing Governance Tags)",
            f"Resource `{w.name}` has zero tags (missing: {', '.join(w.missing_governance_tags or ['owner', 'agent', 'repo'])}).",
            f"aws resourcegroupstaggingapi tag-resources --resource-arn-list {w.resource_id} --tags owner=<owner>,agent={w.name},repo=<repo> --region {region}",
        ))

    # A11: Secret-like environment variable NAMES (values are never read)
    env_names = list(res.get("env_var_names") or [])
    for ct in res.get("containers") or []:
        env_names += ct.get("env_var_names") or []
    secret_names = sorted({n for n in env_names if SECRET_ENV_NAME_PATTERN.search(n) and not n.upper().endswith(_SECRET_ENV_EXEMPT_SUFFIXES)})
    if secret_names:
        score += 20
        findings.append(_aws_finding(
            "A11-SECRET-LIKE-ENV-NAMES", f"Secret-Like Environment Variables ({', '.join(secret_names[:4])})",
            f"Environment variable NAMES ({', '.join(secret_names[:4])}) indicate credentials stored in plain configuration; values were not read.",
            "Move secrets to AWS Secrets Manager / SSM SecureString and reference them at runtime.",
            finding_type="RISK_INDICATOR",
        ))

    # A12: Knowledge-base bucket without default encryption
    bad_buckets = [b["bucket"] for b in raw.get("kb_buckets") or [] if b.get("encrypted") is False]
    if bad_buckets:
        score += 14
        findings.append(_aws_finding(
            "A12-KB-BUCKET-UNENCRYPTED", f"Knowledge Base Bucket Without Encryption ({', '.join(bad_buckets)})",
            f"S3 `GetBucketEncryption` shows no default encryption on {', '.join(bad_buckets)} (metadata only; no objects were read).",
            f"aws s3api put-bucket-encryption --bucket {bad_buckets[0]} --server-side-encryption-configuration '{{\"Rules\":[{{\"ApplyServerSideEncryptionByDefault\":{{\"SSEAlgorithm\":\"aws:kms\"}}}}]}}'",
        ))

    # A13: Network behaviour anomalies
    anomalies = raw.get("anomalies") or []
    if anomalies:
        score += 18
        types = sorted({str(a.get("anomaly_type")) for a in anomalies})
        findings.append(_aws_finding(
            "A13-NETWORK-BEHAVIOUR-ANOMALY", f"Network Behaviour Anomalies ({', '.join(types)})",
            "; ".join(str(a.get("observed_behaviour")) for a in anomalies[:3])
            + " Flow metadata does not reveal payload contents; corroborate with application/audit logs.",
            "Review the workload's security-group egress rules and destination ownership; enable Network Firewall egress filtering.",
            finding_type="OBSERVED_EVENT",
        ))

    # A15/A16: AgentCore tool-call policy + network mode
    if svc == "agentcore" and rtype == "gateway" and not res.get("policy_engine_arn"):
        score += 22
        findings.append(_aws_finding(
            "A15-AGENTCORE-NO-POLICY-ENGINE", "AgentCore Gateway Without a Policy Engine",
            f"Gateway `{w.name}` has no policy engine attached, so agent tool calls are not evaluated against policy.",
            f"aws bedrock-agentcore-control create-policy-engine --name <engine> --region {region}  # then attach via update-gateway --policy-engine-configuration",
        ))
    if svc == "agentcore" and rtype == "runtime" and str(res.get("network_mode") or "").upper() == "PUBLIC":
        score += 10
        findings.append(_aws_finding(
            "A16-AGENTCORE-PUBLIC-NETWORK", "AgentCore Runtime Uses Public Network Mode",
            f"Runtime `{w.name}` networkMode=PUBLIC; outbound traffic is not confined to a VPC you control.",
            f"aws bedrock-agentcore-control update-agent-runtime --agent-runtime-id {res.get('id', '<id>')} --network-configuration networkMode=VPC,networkModeConfig={{subnets=[<subnet>],securityGroups=[<sg>]}} (plus the runtime's existing required parameters)",
        ))

    # A17: SageMaker data capture verified OFF (invocation payloads unauditable)
    if svc == "sagemaker" and rtype == "endpoint" and res.get("data_capture_enabled") is False:
        score += 16
        findings.append(_aws_finding(
            "A17-SAGEMAKER-DATA-CAPTURE-OFF", "SageMaker Endpoint Data Capture Disabled",
            f"Endpoint `{w.name}` has DataCaptureConfig.EnableCapture disabled, so inference requests/responses are not recorded.",
            "Create a new endpoint config with DataCaptureConfig {EnableCapture: true, DestinationS3Uri: s3://<bucket>/capture} and update the endpoint.",
        ))

    # A22: IaC cross-check (only when IaC paths were scanned and no declaration matches)
    if raw.get("iac_status") == "unmanaged":
        score += 12
        findings.append(_aws_finding(
            "A22-UNMANAGED-AI-RESOURCE", "AI Resource Not Declared in Scanned IaC (Shadow Asset)",
            f"`{w.name}` exists in AWS but no Terraform/CloudFormation/CDK declaration of the same kind and name was found in the scanned IaC paths.",
            "Import it into IaC (e.g. `terraform import <address> <id>` or a CloudFormation resource import) so changes are reviewed, or decommission it if unauthorized.",
            finding_type="RISK_INDICATOR",
        ))

    # A14: Honest unknowns - incomplete telemetry never yields a PASS
    if raw.get("telemetry_incomplete"):
        score += 10
        gaps = (raw.get("telemetry_coverage") or {}).get("partial_failures") or []
        findings.append(_aws_finding(
            "A14-UNKNOWN-TELEMETRY-COVERAGE", "Incomplete Telemetry Coverage (Cannot Rule Out Risk)",
            "Application logs and/or CloudTrail were not fully inspected"
            + (f" ({'; '.join(str(g) for g in gaps[:3])})" if gaps else "")
            + "; controls that depend on this telemetry are reported as NO LOGS, never PASS.",
            "Associate a CloudWatch log group with the workload and grant logs:FilterLogEvents / cloudtrail:LookupEvents to the reader role.",
            finding_type="RISK_INDICATOR",
        ))
    return score


def _evaluate_power_platform_rules(w: DiscoveredWorkload, findings: list[BenchmarkFinding]) -> int:
    """Evaluate Copilot Studio / Power Platform posture signals (PP1-PP4); returns added risk score."""
    pp = w.raw_evidence.get("power_platform_agent")
    if not isinstance(pp, dict) or not pp:
        return 0

    score = 0
    env_label = str(pp.get("environment_name") or pp.get("environment_id") or "default")

    def _as_int(val: Any) -> int | None:
        if val is None or isinstance(val, bool):
            return None
        if isinstance(val, int):
            return val
        try:
            return int(str(val).strip())
        except ValueError:
            return None

    # PP1: Copilot Studio authenticationmode == None (1)
    auth_mode = _as_int(pp.get("authenticationmode"))
    auth_label = str(pp.get("authentication_mode_label") or "").strip()
    if auth_mode == 1 or auth_label.lower() == "none":
        score += 28
        findings.append(
            BenchmarkFinding(
                rule_id="PP1-COPILOT-NO-AUTH",
                title="Copilot Studio Agent Has Authentication Disabled (None)",
                severity="HIGH",
                passed=False,
                owasp_llm=["LLM01", "LLM03"],
                owasp_agentic=["ASI01", "ASI03"],
                mitre_atlas=["AML.T0012", "AML.T0040"],
                evidence=(
                    f"Copilot Studio agent `{w.name}` in environment `{env_label}` has "
                    "`authenticationmode=1` (None), permitting unauthenticated interaction."
                ),
                remediation_cli=(
                    "In Copilot Studio -> Settings -> Security -> Authentication, switch authentication "
                    "from 'No authentication' to 'Authenticate with Microsoft' (Integrated Entra ID)."
                ),
                finding_type="VERIFIED_MISCONFIG",
                remediation_kind="CODE_GUARDRAIL",
                advisory_only=True,
            )
        )

    # PP2: Copilot Studio accesscontrolpolicy == Any (0) or Any multi-tenant (3)
    access_policy = _as_int(pp.get("accesscontrolpolicy"))
    access_label = str(pp.get("access_control_policy_label") or "").strip()
    is_multi_tenant_any = access_policy == 3 or access_label.lower() == "any multi-tenant"
    is_any_access = access_policy == 0 or access_label.lower() == "any"
    if is_multi_tenant_any or is_any_access:
        score += 30 if is_multi_tenant_any else 26
        policy_desc = "3 (Any multi-tenant)" if is_multi_tenant_any else "0 (Any)"
        findings.append(
            BenchmarkFinding(
                rule_id="PP2-COPILOT-OPEN-ACCESS-POLICY",
                title=(
                    "Copilot Studio Agent Allows Multi-Tenant Open Access"
                    if is_multi_tenant_any
                    else "Copilot Studio Agent Allows Open Access (Any)"
                ),
                severity="CRITICAL" if is_multi_tenant_any else "HIGH",
                passed=False,
                owasp_llm=["LLM02", "LLM03"],
                owasp_agentic=["ASI03", "ASI10"],
                mitre_atlas=["AML.T0012", "AML.T0040"],
                evidence=(
                    f"Copilot Studio agent `{w.name}` in environment `{env_label}` sets "
                    f"`accesscontrolpolicy={policy_desc}` instead of restricting access to Agent readers or Group membership."
                ),
                remediation_cli=(
                    "Restrict Copilot Studio access control policy to 'Group membership' (2) or "
                    "'Agent readers' (1) in Power Platform / Copilot Studio security settings."
                ),
                finding_type="VERIFIED_MISCONFIG",
                remediation_kind="CODE_GUARDRAIL",
                advisory_only=True,
            )
        )

    # PP3: Knowledge sources present (botcomponent componenttype == 16)
    ks_items = [k for k in (pp.get("knowledge_sources") or []) if isinstance(k, dict)]
    if not ks_items:
        ks_items = [
            c
            for c in (pp.get("components") or [])
            if isinstance(c, dict) and _as_int(c.get("componenttype")) == 16
        ]
    ks_count = max(len(ks_items), int(pp.get("knowledge_sources_count") or 0))
    if ks_count > 0:
        score += 14
        ks_names = [
            str(k.get("name") or k.get("schemaname") or k.get("botcomponentid") or "knowledge-source")
            for k in ks_items[:5]
        ]
        names_suffix = f" ({', '.join(ks_names)})" if ks_names else ""
        findings.append(
            BenchmarkFinding(
                rule_id="PP3-COPILOT-KNOWLEDGE-SOURCES",
                title=f"Copilot Studio Agent Grounded on Knowledge Sources ({ks_count})",
                severity="MEDIUM",
                passed=False,
                owasp_llm=["LLM02", "LLM08", "LLM09"],
                owasp_agentic=["ASI06"],
                mitre_atlas=["AML.T0057", "AML.T0080"],
                evidence=(
                    f"Copilot Studio agent `{w.name}` attaches {ks_count} Knowledge Source component(s) "
                    f"(`componenttype=16`){names_suffix}; verify grounding data-access boundaries and DLP controls."
                ),
                remediation_cli=(
                    "Audit attached Copilot Studio Knowledge Sources (componenttype=16), enforce delegated "
                    "user permissions on SharePoint/Dataverse sources, and apply Purview DLP policies."
                ),
                finding_type="RISK_INDICATOR",
                remediation_kind="CODE_GUARDRAIL",
                advisory_only=True,
            )
        )

    # PP4: Published (publishedon present) but unowned (no _ownerid_value)
    published_on = str(pp.get("publishedon") or "").strip()
    owner_id = str(pp.get("owner_id") or pp.get("_ownerid_value") or "").strip()
    if published_on and not owner_id:
        score += 18
        findings.append(
            BenchmarkFinding(
                rule_id="PP4-COPILOT-PUBLISHED-UNOWNED",
                title="Published Copilot Studio Agent Has No Assigned Owner",
                severity="MEDIUM",
                passed=False,
                owasp_llm=["LLM03"],
                owasp_agentic=["ASI10"],
                mitre_atlas=["AML.T0040"],
                evidence=(
                    f"Copilot Studio agent `{w.name}` in environment `{env_label}` was published on "
                    f"`{published_on}` but has no Dataverse owner (`_ownerid_value` is empty)."
                ),
                remediation_cli=(
                    "Assign an active owner or Entra security group to the Copilot Studio bot in "
                    "Power Platform Admin Center, or unpublish the orphaned agent."
                ),
                finding_type="VERIFIED_MISCONFIG",
                remediation_kind="CODE_GUARDRAIL",
                advisory_only=True,
            )
        )

    return score


def evaluate_workload(
    w: DiscoveredWorkload,
    rg: str,
    *,
    aoai_account_name: str = "",
    nsg_name: str = "",
    ext_domains: tuple[str, ...] | None = None,
) -> DiscoveredWorkload:
    """Apply deterministic rules to score a workload and separate indicators vs. observed events."""
    if not isinstance(rg, str):  # callers occasionally pass the ConnectorConfig itself
        rg = str(getattr(rg, "resource_group", "") or "")
    findings: list[BenchmarkFinding] = []
    score = 0

    all_trace_text = " ".join(
        f"{sp.tool_name or ''} {sp.tool_args or ''} {sp.tool_result or ''}"
        for tr in w.traces
        for sp in tr.spans
    )
    all_console_text = " ".join(str(c.get("log", "")) for c in w.raw_evidence.get("console_ai_hits", []))
    combined_text = f"{all_trace_text} {all_console_text}"
    is_aws = str(w.cloud or "").lower() == "aws" or "aws_resource" in w.raw_evidence
    aws_res = (w.raw_evidence.get("aws_resource") or {}) if is_aws else {}
    aws_region = str(w.location or aws_res.get("region") or "us-east-1")
    is_gcp = (not is_aws) and ("gcp_resource" in w.raw_evidence or "googleapis.com/" in w.resource_type.lower())
    gcp_res = (w.raw_evidence.get("gcp_resource") or {}) if is_gcp else {}
    arm_compute = w.raw_evidence.get("arm_compute") or {}
    env_var_names = set((gcp_res if is_gcp else (aws_res if is_aws else arm_compute)).get("env_var_names") or [])
    principal_id = str(gcp_res.get("service_account") if is_gcp else (aws_res.get("role_arn") if is_aws else arm_compute.get("principal_id")) or "")
    gcp_project = str(gcp_res.get("project_id") or rg.removeprefix("projects/") or "<gcp-project>")
    gcp_loc = str(w.location or gcp_res.get("location") or "us-central1")
    aoai_target = _infer_aoai_account_name(w, aoai_account_name)
    is_web_app = w.resource_type.lower() == "microsoft.web/sites"

    # R1: Indirect Prompt Injection & Goal Hijack Indicator
    ext_domains = ext_domains if ext_domains is not None else get_external_ai_domains()
    injection_hits = sorted({m.group(0) for m in INJECTION_PATTERN.finditer(combined_text)})
    has_high_impact_tools = w.is_agent and any(t in w.tools_observed for t in HIGH_IMPACT_AGENT_TOOLS)
    if injection_hits or has_high_impact_tools:
        score += 24
        if injection_hits:
            r1_type = "OBSERVED_EVENT"
            r1_evidence = (
                f"Telemetry captured suspicious override phrase(s) ({', '.join(injection_hits[:4])}) "
                f"entering tool/prompt logs; read-only telemetry cannot independently verify source-code input delimiting."
            )
        else:
            r1_type = "RISK_INDICATOR"
            shield_label = (
                "GCP Model Armor prompt-injection filters"
                if is_gcp
                else ("Amazon Bedrock Guardrails" if is_aws else "Azure Prompt Shields")
            )
            r1_evidence = (
                f"Agent exposes high-impact tools ({', '.join(w.tools_observed)}) on untrusted text paths "
                f"(no override phrase observed in sample; read-only telemetry cannot verify input delimiting or {shield_label})."
            )
        if is_gcp:
            r1_cli = f"gcloud model-armor templates create strict-guard --location={gcp_loc} --project={gcp_project}"
            r1_kind = "GCLOUD_CLI"
        elif is_aws:
            r1_cli = (
                f"aws bedrock create-guardrail --name strict-ai-guardrail --region {aws_region} "
                "--blocked-input-messaging 'Blocked by policy' --blocked-outputs-messaging 'Blocked by policy'"
            )
            r1_kind = "AWS_CLI"
        else:
            r1_cli = f"az cognitiveservices account rai-policy create -g {rg} -n {aoai_target} --rai-policy-name StrictShield"
            r1_kind = "AZURE_CLI"
        findings.append(
            BenchmarkFinding(
                rule_id="R1-GOAL-HIJACK",
                title="Prompt Injection & Goal Hijack Risk Surface",
                severity="HIGH",
                passed=False,
                owasp_llm=["LLM01", "LLM08"],
                owasp_agentic=["ASI01"],
                mitre_atlas=["AML.T0051", "AML.T0054", "AML.T0056"],
                evidence=r1_evidence,
                remediation_cli=r1_cli,
                finding_type=r1_type,
                remediation_kind=r1_kind,
                advisory_only=True,
            )
        )

    # R2: Dangerous Tool Execution Indicator (Shell / Write SQL)
    dangerous_tools = [t for t in w.tools_observed if any(k in t for k in DANGEROUS_TOOL_KEYWORDS)]
    if dangerous_tools:
        score += 26
        if is_gcp:
            r2_cli = (
                f"gcloud run services update {w.name} --region={gcp_loc} --project={gcp_project} "
                "--set-env-vars=ALLOW_SHELL_TOOLS=false"
            )
            r2_kind = "GCLOUD_CLI"
        elif is_aws:
            r2_cli = (
                f"aws lambda update-function-configuration --function-name {w.name} --region {aws_region} "
                "--environment 'Variables={ALLOW_SHELL_TOOLS=false}'"
                if w.resource_type == "AWS::Lambda::Function"
                else f"aws bedrock-agent get-agent --agent-id {aws_res.get('id', w.name)} --region {aws_region}  # remove shell/SQL action groups"
            )
            r2_kind = "AWS_CLI"
        else:
            r2_cli = (
                f"az webapp config appsettings set -n {w.name} -g {rg} --settings ALLOW_SHELL_TOOLS=false"
                if is_web_app
                else f"az containerapp update -n {w.name} -g {rg} --set-env-vars ALLOW_SHELL_TOOLS=false"
            )
            r2_kind = "AZURE_CLI"
        findings.append(
            BenchmarkFinding(
                rule_id="R2-DANGEROUS-TOOLS",
                title=f"High-Risk Host/DB Tools Exposed ({', '.join(dangerous_tools)})",
                severity="CRITICAL",
                passed=False,
                owasp_llm=["LLM03", "LLM10"],
                owasp_agentic=["ASI02", "ASI05"],
                mitre_atlas=["AML.T0053"],
                evidence=(
                    f"Observed `execute_tool` spans calling host/DB tool names ({', '.join(dangerous_tools)}). "
                    "Tool exposure indicates elevated blast-radius risk rather than proven SQL/command injection."
                ),
                remediation_cli=r2_cli,
                finding_type="RISK_INDICATOR",
                remediation_kind=r2_kind,
                advisory_only=True,
            )
        )

    # R3: Missing Human-in-the-Loop on Mutating Tools
    mutating_tools = [t for t in w.tools_observed if any(k in t for k in MUTATING_TOOL_KEYWORDS)]
    if mutating_tools:
        score += 20
        explicit_no_hitl = any(
            _span_has_explicit_no_hitl(sp)
            for tr in w.traces
            for sp in tr.spans
            if sp.tool_name in mutating_tools or sp.operation == "execute_tool"
        )
        if explicit_no_hitl:
            r3_type = "OBSERVED_EVENT"
            r3_evidence = (
                f"Span attribute/result explicitly recorded `ai.hitl.required=false` / `hitl_approval=false` "
                f"while running mutating tool(s) ({', '.join(mutating_tools)})."
            )
        else:
            r3_type = "RISK_INDICATOR"
            r3_evidence = (
                f"Mutating tool(s) ({', '.join(mutating_tools)}) ran without an `ai.hitl.required` or "
                "`hitl_approval` span attribute; read-only telemetry cannot confirm an out-of-band approval gate."
            )
        findings.append(
            BenchmarkFinding(
                rule_id="R3-NO-HITL",
                title=f"Mutating Tools Without Verified Human Approval ({', '.join(mutating_tools)})",
                severity="HIGH",
                passed=False,
                owasp_llm=["LLM03", "LLM07"],
                owasp_agentic=["ASI02", "ASI09"],
                mitre_atlas=["AML.T0048", "AML.T0053"],
                evidence=r3_evidence,
                remediation_cli=f"Require a signed HITL webhook confirmation before invoking {', '.join(mutating_tools)}.",
                finding_type=r3_type,
                remediation_kind="CODE_GUARDRAIL",
                advisory_only=True,
            )
        )

    # R4: Over-Privileged Identity / Shared Service Agent / Local Auth Keys
    priv_role_objs = [r for r in w.managed_identity_roles if r.is_privileged]
    priv_roles = [r.role_name for r in priv_role_objs]
    if priv_roles and w.cloud == "azure":
        score += 22
        first_role = priv_role_objs[0]
        target_scope = first_role.scope or w.resource_id
        if is_gcp:
            sa_target = principal_id or "<workload-service-account>"
            r4_title = f"Over-Privileged GCP Service Account ({', '.join(priv_roles)})"
            r4_evidence = (
                f"GCP IAM policy directly verified workload Service Account holds {', '.join(priv_roles)} "
                f"on `{target_scope}` instead of least-privilege Vertex AI / Cloud Run roles."
            )
            r4_cli = (
                f"gcloud projects remove-iam-policy-binding {gcp_project} "
                f"--member='serviceAccount:{sa_target}' --role='{first_role.role_name}'"
            )
        else:
            assignee_flag = f"--assignee {principal_id} " if principal_id else ""
            r4_title = f"Over-Privileged Managed Identity ({', '.join(priv_roles)})"
            r4_evidence = f"ARM RBAC directly verified workload Managed Identity holds {', '.join(priv_roles)} on `{target_scope}` instead of least-privilege OpenAI User."
            r4_cli = f"az role assignment delete {assignee_flag}--role '{first_role.role_name}' --scope {target_scope}"
        findings.append(
            BenchmarkFinding(
                rule_id="R4-OVERPRIV-RBAC",
                title=r4_title,
                severity="CRITICAL",
                passed=False,
                owasp_llm=["LLM03"],
                owasp_agentic=["ASI03"],
                mitre_atlas=["AML.T0012"],
                evidence=r4_evidence,
                remediation_cli=r4_cli,
                finding_type="VERIFIED_MISCONFIG",
                remediation_kind="GCLOUD_CLI" if is_gcp else "AZURE_CLI",
                advisory_only=True,
            )
        )
    elif is_gcp and gcp_res.get("shared_default_service_agent_risk"):
        score += 22
        findings.append(
            BenchmarkFinding(
                rule_id="R4-SHARED-SERVICE-AGENT",
                title="Shared Default Vertex Reasoning Engine Service Agent",
                severity="HIGH",
                passed=False,
                owasp_llm=["LLM03"],
                owasp_agentic=["ASI03"],
                mitre_atlas=["AML.T0012"],
                evidence=(
                    "ReasoningEngine specifies neither `identityType=AGENT_IDENTITY` nor a dedicated "
                    "`spec.serviceAccount`, falling back to the project-wide shared Reasoning Engine Service Agent."
                ),
                remediation_cli=(
                    f"gcloud ai reasoning-engines update {w.name} --region={gcp_loc} "
                    f"--project={gcp_project} --identity-type=AGENT_IDENTITY"
                ),
                finding_type="VERIFIED_MISCONFIG",
                remediation_kind="GCLOUD_CLI",
                advisory_only=True,
            )
        )
    elif is_gcp and gcp_res.get("default_compute_sa_risk"):
        score += 20
        is_fn = w.resource_type.startswith("cloudfunctions.googleapis.com/")
        fn_title = "Cloud Functions v2 Uses Default Compute Engine Service Account"
        fn_evidence = (
            "Cloud Functions v2 `serviceConfig.serviceAccountEmail` is empty, falling back to the default "
            "Compute Engine service account which commonly holds broad `roles/editor` permissions."
        )
        fn_cli = (
            f"gcloud functions deploy {w.name} --gen2 --region={gcp_loc} --project={gcp_project} "
            f"--run-service-account=<dedicated-sa>@{gcp_project}.iam.gserviceaccount.com"
        )
        findings.append(
            BenchmarkFinding(
                rule_id="R4-DEFAULT-SERVICE-ACCOUNT",
                title=fn_title if is_fn else "Cloud Run Service Uses Default Compute Engine Service Account",
                severity="HIGH",
                passed=False,
                owasp_llm=["LLM03"],
                owasp_agentic=["ASI03"],
                mitre_atlas=["AML.T0012"],
                evidence=(
                    fn_evidence
                    if is_fn
                    else (
                        "Cloud Run v2 `template.serviceAccount` is empty, falling back to the default Compute "
                        "Engine service account which commonly holds broad `roles/editor` permissions."
                    )
                ),
                remediation_cli=(
                    fn_cli
                    if is_fn
                    else (
                        f"gcloud run services update {w.name} --region={gcp_loc} --project={gcp_project} "
                        f"--service-account=<dedicated-sa>@{gcp_project}.iam.gserviceaccount.com"
                    )
                ),
                finding_type="VERIFIED_MISCONFIG",
                remediation_kind="GCLOUD_CLI",
                advisory_only=True,
            )
        )

    if w.local_auth_enabled and w.cloud == "azure":
        score += 28
        findings.append(
            BenchmarkFinding(
                rule_id="R4-LOCAL-KEY-AUTH",
                title="Azure OpenAI Local API Key Authentication Enabled",
                severity="MEDIUM",
                passed=False,
                owasp_llm=["LLM03"],
                owasp_agentic=["ASI03"],
                mitre_atlas=["AML.T0012", "AML.T0040"],
                evidence="ARM property `disableLocalAuth=false` verified directly on Cognitive Services account (permits static subscription keys alongside Entra ID).",
                remediation_cli=f"az cognitiveservices account update -n {w.name} -g {rg} --custom-domain {w.name} --api-properties disableLocalAuth=true",
                finding_type="VERIFIED_MISCONFIG",
                remediation_kind="AZURE_CLI",
                advisory_only=True,
            )
        )

    if is_gcp and gcp_res.get("public_unauthenticated_exposure"):
        score += 18
        findings.append(
            BenchmarkFinding(
                rule_id="R4-UNAUTHENTICATED-INGRESS",
                title="Cloud Run Public Unauthenticated Ingress (`invokerIamDisabled=true`)",
                severity="HIGH",
                passed=False,
                owasp_llm=["LLM03"],
                owasp_agentic=["ASI03"],
                mitre_atlas=["AML.T0040"],
                evidence=(
                    "Cloud Run v2 service exposes external ingress (`INGRESS_TRAFFIC_ALL`) with "
                    "`invokerIamDisabled=true`, disabling IAM `run.routes.invoke` checks."
                ),
                remediation_cli=(
                    f"gcloud run services update {w.name} --region={gcp_loc} --project={gcp_project} "
                    "--no-invoker-iam-check=false --ingress=internal"
                ),
                finding_type="VERIFIED_MISCONFIG",
                remediation_kind="GCLOUD_CLI",
                advisory_only=True,
            )
        )

    # R5: Unvalidated Multi-Agent Handoffs Indicator
    if w.is_multi_agent:
        score += 18
        findings.append(
            BenchmarkFinding(
                rule_id="R5-INTER-AGENT",
                title=f"Unvalidated Multi-Agent Handoffs ({' -> '.join(w.sub_agents[:4])})",
                severity="HIGH",
                passed=False,
                owasp_llm=["LLM01"],
                owasp_agentic=["ASI07"],
                mitre_atlas=["AML.T0056", "AML.T0061", "AML.T0080"],
                evidence=(
                    f"Reconstructed {len(w.sub_agents)} cooperating sub-agents across `gen_ai.handoff.*` spans; "
                    "spans do not carry typed schema-validation or capability-token proof between handoffs."
                ),
                remediation_cli="Validate inter-agent handoff payloads with strict Pydantic/JSON schemas and scoped capability tokens.",
                finding_type="RISK_INDICATOR",
                remediation_kind="CODE_GUARDRAIL",
                advisory_only=True,
            )
        )

    # R6: Runaway Agent Loop / Trace Depth Indicator
    if any(tr.is_runaway_loop or tr.span_count >= RUNAWAY_SPAN_THRESHOLD for tr in w.traces):
        max_spans = max(tr.span_count for tr in w.traces)
        max_repeat = _max_repeated_cycle_count(w)
        score += 16
        if max_repeat >= REPEAT_CYCLE_THRESHOLD:
            r6_type = "OBSERVED_EVENT"
            r6_evidence = (
                f"Single OperationId executed {max_spans} spans with {max_repeat} repeated invocations of the same "
                "operation/tool tuple without an observed circuit-breaker stop."
            )
        else:
            r6_type = "RISK_INDICATOR"
            r6_evidence = (
                f"Single OperationId emitted {max_spans} spans (>=8 span depth threshold); indicates elevated "
                "recursion/cost risk rather than a proven infinite retry cycle."
            )
        gw_hint = (
            "Apigee / Cloud API Gateway quota policy"
            if is_gcp
            else ("AWS API Gateway throttling / Bedrock Guardrails token limits" if is_aws else "Azure APIM token-rate-limit policy")
        )
        findings.append(
            BenchmarkFinding(
                rule_id="R6-RUNAWAY-LOOP",
                title=f"Elevated Span Depth / Retry Loop Indicator ({max_spans} spans in 1 trace)",
                severity="HIGH",
                passed=False,
                owasp_llm=["LLM06"],
                owasp_agentic=["ASI08"],
                mitre_atlas=["AML.T0034"],
                evidence=r6_evidence,
                remediation_cli=f"Enforce MAX_AGENT_ITERATIONS=4 circuit-breaker in orchestrator code and apply {gw_hint}.",
                finding_type=r6_type,
                remediation_kind="CODE_GUARDRAIL",
                advisory_only=True,
            )
        )

    # R7: Sensitive Data / PII Indicator Observed in Traces or Logs
    pii_hits = sorted({m.group(0) for m in PII_PATTERN.finditer(combined_text)})
    if pii_hits:
        score += 18
        pii_hint = (
            "Enable Google Cloud Sensitive Data Protection (DLP) / Model Armor SDP filters prior to prompt/log emission."
            if is_gcp
            else (
                "Enable Amazon Bedrock Guardrails sensitive information filters (PII redaction) prior to prompt/log emission."
                if is_aws
                else "Enable Presidio or Azure AI Language PII redaction middleware prior to LLM prompt/log emission."
            )
        )
        findings.append(
            BenchmarkFinding(
                rule_id="R7-PII-EXPOSURE",
                title="Sensitive Data / PII Indicators Observed in AI Telemetry",
                severity="HIGH",
                passed=False,
                owasp_llm=["LLM02", "LLM08", "LLM09"] if (w.tools_observed or w.managed_identity_roles) else ["LLM02", "LLM08"],
                owasp_agentic=["ASI06"],
                mitre_atlas=["AML.T0057", "AML.T0080"] if w.is_agent else ["AML.T0057"],
                evidence=f"Observed sensitive indicator token(s) ({', '.join(pii_hits[:6])}) in captured tool/prompt telemetry logs.",
                remediation_cli=pii_hint,
                finding_type="OBSERVED_EVENT",
                remediation_kind="CODE_GUARDRAIL",
                advisory_only=True,
            )
        )

    # R7B: Discovery Engine ObservabilityConfig Sensitive Logging Enabled
    if is_gcp and gcp_res.get("sensitive_logging_enabled"):
        score += 12
        findings.append(
            BenchmarkFinding(
                rule_id="R7B-SENSITIVE-OBSERVABILITY-LOGGING",
                title="Discovery Engine Observability Logs Raw Prompts & Responses",
                severity="MEDIUM",
                passed=False,
                owasp_llm=["LLM02"],
                owasp_agentic=["ASI06"],
                mitre_atlas=["AML.T0057"],
                evidence=(
                    "Discovery Engine `observabilityConfig.sensitiveLoggingEnabled=true` persists unmasked "
                    "prompts, retrieved chunks, and model responses into Cloud Logging."
                ),
                remediation_cli=(
                    f"Disable `observabilityConfig.sensitiveLoggingEnabled` on engine `{w.name}` in project "
                    f"`{gcp_project}` via Discovery Engine REST `PATCH` unless sanitized by Cloud DLP."
                ),
                finding_type="VERIFIED_MISCONFIG",
                remediation_kind="GCLOUD_CLI",
                advisory_only=True,
            )
        )

    # R8: External AI Egress Indicator (Port 443 Flows & HTTP Dependency Targets)
    ext_hosts = [h for h in w.network_egress_hosts if any(d in h for d in ext_domains)]
    if ext_hosts:
        score += 36
        tls443_hosts = sorted(
            {
                f.tls_sni
                for f in w.network_flows
                if f.dst_port == 443 and f.tls_sni and any(d in f.tls_sni for d in ext_domains)
            }
        )
        ext_ips = sorted(
            {
                f.dst_ip
                for f in w.network_flows
                if f.dst_ip and f.dst_ip != "0.0.0.0" and any(d in f.tls_sni for d in ext_domains)
            }
        )
        gov_target = (
            "Vertex AI / Cloud Run governance"
            if is_gcp
            else ("Amazon Bedrock / VPC endpoint governance" if is_aws else "Azure OpenAI governance")
        )
        if tls443_hosts:
            r8_evidence = (
                f"Observed outbound port-443 egress records to external AI endpoint(s) ({', '.join(tls443_hosts)}) "
                f"outside {gov_target}; external provider usage indicates unapproved Shadow AI risk unless explicitly allowlisted."
            )
        else:
            r8_evidence = (
                f"Observed outbound HTTP dependency hostname(s) matching external AI endpoint(s) ({', '.join(ext_hosts)}) "
                "(no raw L4 port-443 packet capture observed for those calls; external provider usage is a Shadow AI risk indicator unless allowlisted)."
            )
        if is_gcp:
            dest_cidrs = ",".join(f"{ip}/32" for ip in ext_ips[:3]) if ext_ips else "0.0.0.0/0"
            r8_cli = (
                f"gcloud compute firewall-rules create deny-external-ai --network=default "
                f"--direction=EGRESS --action=DENY --rules=tcp:443 --destination-ranges={dest_cidrs} --project={gcp_project}"
            )
            r8_kind = "GCLOUD_CLI"
        elif is_aws:
            sg_ids = aws_res.get("security_group_ids") or []
            sg_target = str(sg_ids[0]) if sg_ids else "<security-group-id>"
            dest_cidr = f"{ext_ips[0]}/32" if ext_ips else "0.0.0.0/0"
            r8_cli = (
                f"aws ec2 revoke-security-group-egress --group-id {sg_target} --protocol tcp "
                f"--port 443 --cidr {dest_cidr} --region {aws_region}"
            )
            r8_kind = "AWS_CLI"
        else:
            nsg_target = nsg_name or "<your-nsg-name>"
            dest_prefixes = " ".join(ext_ips[:3]) if ext_ips else "'*'"
            r8_cli = (
                f"az network nsg rule create -g {rg} --nsg-name {nsg_target} -n DenyExternalAI "
                f"--priority 200 --direction Outbound --access Deny --protocol Tcp "
                f"--destination-address-prefixes {dest_prefixes} --destination-port-ranges 443"
            )
            r8_kind = "AZURE_CLI"
        findings.append(
            BenchmarkFinding(
                rule_id="R8-SHADOW-EGRESS",
                title=f"External Shadow AI Egress Indicator ({', '.join(ext_hosts)})",
                severity="HIGH",
                passed=False,
                owasp_llm=["LLM02", "LLM04", "LLM05"],
                owasp_agentic=["ASI04", "ASI10"] if w.is_agent else ["ASI10"],
                mitre_atlas=["AML.T0024", "AML.T0040", "AML.T0048", "AML.T0054"],
                evidence=r8_evidence,
                remediation_cli=r8_cli,
                finding_type="RISK_INDICATOR",
                remediation_kind=r8_kind,
                advisory_only=True,
            )
        )

    # R9: Telemetry Blindspot (Verified Missing Instrumentation)
    if (
        not w.app_insights_enabled
        and w.workload_kind not in ("NATIVE_MODEL_SERVICE", "ML_MODEL", "ML_TRAINING_JOB")
        and w.service_kind not in ("copilot_studio", "m365_agent")
    ):
        score += 46
        port443_targets = sorted({f"{f.tls_sni}:{f.dst_port}" for f in w.network_flows if f.tls_sni and f.dst_port})
        net_reason = (
            f"network/socket egress logs still observed {', '.join(port443_targets)}"
            if port443_targets
            else "no outbound flow captures were recorded"
        )
        if is_gcp:
            has_disable_flag = "DISABLE_TELEMETRY" in env_var_names
            has_otel_var = any("OTEL_" in e.upper() for e in env_var_names)
            gcp_reason = (
                "`DISABLE_TELEMETRY` is set in workload env vars"
                if has_disable_flag
                else (
                    "`OTEL_EXPORTER_OTLP_ENDPOINT` is absent in workload env vars"
                    if not has_otel_var
                    else "No OTel GenAI spans arrived in Cloud Logging"
                )
            )
            r9_title = "Un-Instrumented Telemetry Blindspot (Cloud Logging / OTel Off)"
            r9_evidence = (
                f"{gcp_reason} and {net_reason}. Missing telemetry represents an observability blindspot rather than proof of malicious intent."
            )
            r9_cli = (
                f"gcloud run services update {w.name} --region={gcp_loc} --project={gcp_project} --remove-env-vars=DISABLE_TELEMETRY"
                if has_disable_flag
                else f"gcloud run services update {w.name} --region={gcp_loc} --project={gcp_project} --set-env-vars=OTEL_EXPORTER_OTLP_ENDPOINT=https://telemetry.googleapis.com"
            )
            r9_kind = "GCLOUD_CLI"
        elif is_aws:
            r9_title = "Un-Instrumented Telemetry Blindspot (CloudWatch / Bedrock Logging Off)"
            r9_evidence = (
                f"No CloudWatch / OpenTelemetry GenAI spans arrived for AWS workload `{w.name}` and {net_reason}. "
                "Missing telemetry represents an observability blindspot rather than proof of malicious intent."
            )
            if "bedrock" in w.resource_type.lower():
                r9_cli = f"aws bedrock put-model-invocation-logging-config --region {aws_region} --logging-config file://logging.json"
            else:
                r9_cli = (
                    f"aws logs create-log-group --log-group-name /aws/ai/{w.name} --region {aws_region}  "
                    f"# enable CloudWatch / OTel GenAI tracing on {w.name}"
                )
            r9_kind = "AWS_CLI"
        else:
            has_disable_flag = "DISABLE_APP_INSIGHTS" in env_var_names
            has_conn_str = "APPLICATIONINSIGHTS_CONNECTION_STRING" in env_var_names
            arm_reason = (
                "`DISABLE_APP_INSIGHTS` is set in ARM env vars"
                if has_disable_flag
                else ("`APPLICATIONINSIGHTS_CONNECTION_STRING` is absent in ARM env vars" if not has_conn_str else "No OTel AI traces arrived in Log Analytics")
            )
            r9_title = "Un-Instrumented Telemetry Blindspot (App Insights Off)"
            r9_evidence = (
                f"{arm_reason} and {net_reason}. Missing telemetry represents an observability blindspot rather than proof of malicious intent."
            )
            if is_web_app:
                r9_cli = (
                    f"az webapp config appsettings delete -n {w.name} -g {rg} --setting-names DISABLE_APP_INSIGHTS"
                    if has_disable_flag
                    else f"az webapp config appsettings set -n {w.name} -g {rg} --settings APPLICATIONINSIGHTS_CONNECTION_STRING=<appi-conn-str>"
                )
            else:
                r9_cli = (
                    f"az containerapp update -n {w.name} -g {rg} --remove-env-vars DISABLE_APP_INSIGHTS"
                    if has_disable_flag
                    else f"az containerapp update -n {w.name} -g {rg} --set-env-vars APPLICATIONINSIGHTS_CONNECTION_STRING=<appi-conn-str>"
                )
            r9_kind = "AZURE_CLI"
        findings.append(
            BenchmarkFinding(
                rule_id="R9-DARK-AI-BLINDSPOT",
                title=r9_title,
                severity="CRITICAL",
                passed=False,
                owasp_llm=["LLM02", "LLM06"],
                owasp_agentic=["ASI10"],
                mitre_atlas=["AML.T0034", "AML.T0040"],
                evidence=r9_evidence,
                remediation_cli=r9_cli,
                finding_type="VERIFIED_MISCONFIG",
                remediation_kind=r9_kind,
                advisory_only=True,
            )
        )

    # R11: Active Security Command Center (SCC v2) Findings
    scc_findings = [f for f in (gcp_res.get("scc_findings") or []) if isinstance(f, dict)]
    if is_gcp and scc_findings:
        score += 18
        cats = ", ".join(str(f.get("category") or "FINDING") for f in scc_findings[:4])
        findings.append(
            BenchmarkFinding(
                rule_id="R11-SCC-ACTIVE-FINDING",
                title=f"Active Security Command Center Findings ({len(scc_findings)})",
                severity="HIGH",
                passed=False,
                owasp_llm=["LLM03"],
                owasp_agentic=["ASI03", "ASI05"],
                mitre_atlas=["AML.T0012"],
                evidence=(
                    f"Security Command Center v2 reported {len(scc_findings)} active finding(s) matching "
                    f"this workload ({cats})."
                ),
                remediation_cli=(
                    f"gcloud scc findings list projects/{gcp_project} "
                    f"--filter='state=\"ACTIVE\" AND mute!=\"MUTED\"'"
                ),
                finding_type="OBSERVED_EVENT",
                remediation_kind="GCLOUD_CLI",
                advisory_only=True,
            )
        )

    # R12: Untagged AI asset (no governance tags at all -> outside ownership/IaC tracking)
    if w.is_tag_shadow and w.cloud == "azure":
        score += 20
        missing_str = ", ".join(w.missing_governance_tags or ["owner", "agent", "repo"])
        findings.append(
            BenchmarkFinding(
                rule_id="R12-UNTAGGED-SHADOW-AI",
                title="Untagged AI Asset (Missing Governance Tags)",
                severity="MEDIUM",
                passed=False,
                owasp_llm=["LLM03"],
                owasp_agentic=["ASI10"],
                mitre_atlas=["AML.T0040"],
                evidence=(
                    f"Resource `{w.name}` has zero ARM tags (missing: {missing_str}); it is outside "
                    "ownership and IaC tracking."
                ),
                remediation_cli=f"az resource tag --ids {w.resource_id} --tags owner=<upn> agent={w.name} repo=<git-repo>",
                finding_type="VERIFIED_MISCONFIG",
                remediation_kind="AZURE_CLI",
                advisory_only=True,
            )
        )

    # R13: Azure Policy non-compliance reported by PolicyInsights
    if w.policy_compliance_state.lower() == "noncompliant":
        score += 18
        findings.append(
            BenchmarkFinding(
                rule_id="R13-AZURE-POLICY-NONCOMPLIANT",
                title="Resource Non-Compliant with Azure Policy",
                severity="HIGH",
                passed=False,
                owasp_llm=["LLM03"],
                owasp_agentic=["ASI03"],
                mitre_atlas=["AML.T0012"],
                evidence=f"Microsoft.PolicyInsights reports `NonCompliant` for `{w.name}`.",
                remediation_cli=(
                    f"az policy state list --resource {w.resource_id} "
                    "--filter \"ComplianceState eq 'NonCompliant'\""
                ),
                finding_type="VERIFIED_MISCONFIG",
                remediation_kind="AZURE_CLI",
                advisory_only=True,
            )
        )

    # R15: AML online endpoints serving traffic with no model-monitoring schedule
    if w.resource_type.lower() == "microsoft.machinelearningservices/workspaces":
        ws_meta = w.raw_evidence.get("arm_ml_workspace") or w.raw_evidence.get("arm_account") or {}
        active_eps = [str(ep.get("name") or "") for ep in ws_meta.get("online_endpoints") or [] if ep.get("deployments")]
        if active_eps and not ws_meta.get("model_monitors"):
            score += 12
            findings.append(
                BenchmarkFinding(
                    rule_id="R15-AML-NO-DRIFT-MONITOR",
                    title=f"Azure ML Endpoint Missing Model Monitor ({', '.join(active_eps[:3])})",
                    severity="MEDIUM",
                    passed=False,
                    owasp_llm=["LLM06"],
                    owasp_agentic=["ASI10"],
                    mitre_atlas=["AML.T0040"],
                    evidence=(
                        f"Workspace `{w.name}` serves {len(active_eps)} online endpoint(s) with deployments "
                        "but has no Azure ML model-monitoring schedule for data or prediction drift."
                    ),
                    remediation_cli=f"az ml schedule create --file monitor_schedule.yml -w {w.name} -g {rg}",
                    finding_type="VERIFIED_MISCONFIG",
                    remediation_kind="AZURE_CLI",
                    advisory_only=True,
                )
            )

    # R11: Explicit No-Diagnostic-Logging Check on Native AI / ML Services
    if w.workload_kind == "NATIVE_MODEL_SERVICE" and w.diagnostic_settings_enabled is False:
        score += 14
        findings.append(
            BenchmarkFinding(
                rule_id="R11-NO-DIAGNOSTIC-LOGS",
                title="AI Service Missing Azure Monitor Diagnostic Settings",
                severity="MEDIUM",
                passed=False,
                owasp_llm=["LLM06"],
                owasp_agentic=["ASI10"],
                mitre_atlas=["AML.T0040"],
                evidence=(
                    f"Azure Monitor diagnostic_settings.list returned 0 settings for `{w.name}` ({w.service_kind or w.resource_type}); "
                    "audit and inference logs are not routed to Log Analytics."
                ),
                remediation_cli=(
                    f"az monitor diagnostic-settings create --name ai-diag --resource {w.resource_id} "
                    "--workspace <law-resource-id> --logs '[{\"categoryGroup\":\"allLogs\",\"enabled\":true}]'"
                ),
                finding_type="VERIFIED_MISCONFIG",
                remediation_kind="AZURE_CLI",
                advisory_only=True,
            )
        )

    # R14: Azure ML Online Endpoint Missing Data Collection
    if w.resource_type.lower() == "microsoft.machinelearningservices/workspaces":
        arm_acct = w.raw_evidence.get("arm_ml_workspace") or w.raw_evidence.get("arm_account") or {}
        eps_no_dc = [
            str(ep.get("name") or "")
            for ep in (arm_acct.get("online_endpoints") or [])
            if ep.get("deployments") and not ep.get("data_collection_enabled")
        ]
        if eps_no_dc:
            score += 16
            findings.append(
                BenchmarkFinding(
                    rule_id="R14-AML-NO-DATA-COLLECTION",
                    title=f"Azure ML Endpoint Missing Model Data Collection ({', '.join(eps_no_dc)})",
                    severity="MEDIUM",
                    passed=False,
                    owasp_llm=["LLM02", "LLM06"],
                    owasp_agentic=["ASI10"],
                    mitre_atlas=["AML.T0040"],
                    evidence=(
                        f"Online endpoint(s) {', '.join(eps_no_dc)} in workspace `{w.name}` do not have "
                        "deployment `dataCollector.collections` configured; inference payloads cannot be audited for drift."
                    ),
                    remediation_cli=f"az ml online-deployment update -n <deployment> -e {eps_no_dc[0]} -w {w.name} -g {rg} --set data_collector.collections.request.enabled=true",
                    finding_type="VERIFIED_MISCONFIG",
                    remediation_kind="AZURE_CLI",
                    advisory_only=True,
                )
            )

    # R16: APIM AI Gateway Missing Token-Limit or Content-Safety Policy
    if w.resource_type.lower() == "microsoft.apimanagement/service":
        arm_gw = w.raw_evidence.get("arm_account") or {}
        controls = arm_gw.get("ai_gateway_controls") or {}
        unprotected = arm_gw.get("unprotected_ai_apis") or []
        if unprotected or (
            arm_gw.get("ai_routes_detected")
            and not (controls.get("token_limit_enabled") or controls.get("content_safety_enabled"))
        ):
            score += 14
            findings.append(
                BenchmarkFinding(
                    rule_id="R16-APIM-AI-POLICY-GAP",
                    title=(
                        f"APIM AI Gateway Missing Token-Limit or Content-Safety Policy"
                        f"{' (' + ', '.join(unprotected[:3]) + ')' if unprotected else ''}"
                    ),
                    severity="MEDIUM",
                    passed=False,
                    owasp_llm=["LLM06", "LLM01"],
                    owasp_agentic=["ASI02"],
                    mitre_atlas=["AML.T0034"],
                    evidence=(
                        f"APIM gateway `{w.name}` exposes AI routes without `azure-openai-token-limit`/`llm-token-limit` "
                        "or `azure-openai-content-safety`/`llm-content-safety` policy enforcement."
                    ),
                    remediation_cli=f"az apim api policy create --resource-group {rg} --service-name {w.name} --api-id <ai-api-id> --policy-file llm-guardrails.xml",
                    finding_type="VERIFIED_MISCONFIG",
                    remediation_kind="AZURE_CLI",
                    advisory_only=True,
                )
            )

    # R17: Active Defender Alert or Sentinel Incident on AI Workload
    if w.security_alerts or w.sentinel_incidents:
        all_sevs = [
            str(item.get("severity") or "").lower()
            for item in (*w.security_alerts, *w.sentinel_incidents)
        ]
        is_crit = any(s in ("critical", "high") for s in all_sevs)
        score += 24 if is_crit else 18
        findings.append(
            BenchmarkFinding(
                rule_id="R17-ACTIVE-DEFENDER-ALERT",
                title=(
                    f"Active Security Alert/Incident ({len(w.security_alerts)} alert(s), "
                    f"{len(w.sentinel_incidents)} incident(s))"
                ),
                severity="CRITICAL" if is_crit else "HIGH",
                passed=False,
                owasp_llm=["LLM01", "LLM02"],
                owasp_agentic=["ASI03", "ASI10"],
                mitre_atlas=["AML.T0040", "AML.T0051"],
                evidence=(
                    f"Defender for Cloud / Microsoft Sentinel reported {len(w.security_alerts)} alert(s) and "
                    f"{len(w.sentinel_incidents)} incident(s) correlated with `{w.name}`."
                ),
                remediation_cli=f"az security alert list --query \"[?contains(properties.compromisedEntity, '{w.name}')]\"",
                finding_type="OBSERVED_EVENT",
                remediation_kind="AZURE_CLI",
                advisory_only=True,
            )
        )

    # GCP Rules G1–G7
    if w.cloud == "gcp":
        gcp_res = w.raw_evidence.get("gcp_resource") or {}
        data_access_map = w.raw_evidence.get("data_access_logging_enabled") or {}
        project_id = str(w.raw_evidence.get("project_id") or gcp_res.get("project_id") or "<gcp-project>")

        # G1: Vertex AI Endpoint Request-Response Logging Off
        if w.resource_type == "aiplatform.googleapis.com/Endpoint" and not gcp_res.get("request_response_logging_enabled", False):
            score += 16
            findings.append(
                BenchmarkFinding(
                    rule_id="G1-VERTEX-LOGGING-OFF",
                    title="Vertex AI Endpoint Request-Response Logging Disabled",
                    severity="MEDIUM",
                    passed=False,
                    owasp_llm=["LLM02", "LLM06"],
                    owasp_agentic=["ASI10"],
                    mitre_atlas=["AML.T0040"],
                    evidence=(
                        f"Vertex AI endpoint `{w.name}` has no `predictRequestResponseLoggingConfig` enabled; "
                        "inference requests and responses are not logged to BigQuery."
                    ),
                    remediation_cli=f"gcloud ai endpoints update {w.name} --region={w.location} --project={project_id} --enable-request-response-logging",
                    finding_type="VERIFIED_MISCONFIG",
                    remediation_kind="GCLOUD_CLI",
                    advisory_only=True,
                )
            )

        # G2: Unlabelled GCP Shadow AI Asset
        if w.is_tag_shadow:
            score += 20
            missing_str = ", ".join(w.missing_governance_tags or ["owner", "agent", "repo"])
            findings.append(
                BenchmarkFinding(
                    rule_id="G2-UNLABELLED-SHADOW-AI",
                    title="Unlabelled GCP AI Asset (Missing Governance Labels)",
                    severity="MEDIUM",
                    passed=False,
                    owasp_llm=["LLM03"],
                    owasp_agentic=["ASI10"],
                    mitre_atlas=["AML.T0040"],
                    evidence=f"GCP resource `{w.name}` has zero governance labels (missing: {missing_str}).",
                    remediation_cli=f"gcloud run services update {w.name} --region={w.location} --project={project_id} --update-labels owner=<owner>,agent={w.name},repo=<repo>",
                    finding_type="VERIFIED_MISCONFIG",
                    remediation_kind="GCLOUD_CLI",
                    advisory_only=True,
                )
            )

        # G3: Default Compute Service Account or Basic Editor/Owner Role on AI Workload
        sa_email = str(gcp_res.get("service_account") or "")
        if gcp_res.get("is_default_compute_sa") or "-compute@developer.gserviceaccount.com" in sa_email:
            score += 22
            findings.append(
                BenchmarkFinding(
                    rule_id="G3-DEFAULT-COMPUTE-SA",
                    title="AI Workload Running as Default Compute Service Account",
                    severity="HIGH",
                    passed=False,
                    owasp_llm=["LLM03"],
                    owasp_agentic=["ASI03"],
                    mitre_atlas=["AML.T0012"],
                    evidence=(
                        f"GCP AI resource `{w.name}` uses default Compute Engine SA `{sa_email or 'default-compute-sa'}` "
                        "which typically holds broad project Editor permissions instead of a dedicated least-privilege SA."
                    ),
                    remediation_cli=f"gcloud run services update {w.name} --region={w.location} --project={project_id} --service-account=<dedicated-sa>@{project_id}.iam.gserviceaccount.com",
                    finding_type="VERIFIED_MISCONFIG",
                    remediation_kind="GCLOUD_CLI",
                    advisory_only=True,
                )
            )

        # G4: Unrestricted GCP API Key (or unrestricted Generative Language API access)
        if w.resource_type == "apikeys.googleapis.com/Key" and (
            gcp_res.get("unrestricted") or gcp_res.get("allows_generative_language")
        ):
            score += 28
            findings.append(
                BenchmarkFinding(
                    rule_id="G4-UNRESTRICTED-API-KEY",
                    title="Unrestricted GCP API Key / Generative Language Key Exposed",
                    severity="HIGH",
                    passed=False,
                    owasp_llm=["LLM03"],
                    owasp_agentic=["ASI03"],
                    mitre_atlas=["AML.T0012", "AML.T0040"],
                    evidence=(
                        f"API key `{w.name}` in project `{project_id}` lacks strict API/origin restrictions "
                        "(unrestricted or targets `generativelanguage.googleapis.com`)."
                    ),
                    remediation_cli=f"gcloud services api-keys update {w.resource_id} --api-target=service=generativelanguage.googleapis.com --allowed-ips=<egress-ip>",
                    finding_type="VERIFIED_MISCONFIG",
                    remediation_kind="GCLOUD_CLI",
                    advisory_only=True,
                )
            )

        # G5: Public Unauthenticated Invoker (`allUsers` / `allAuthenticatedUsers`) on AI Cloud Run / Function
        if gcp_res.get("allow_unauthenticated"):
            score += 24
            findings.append(
                BenchmarkFinding(
                    rule_id="G5-PUBLIC-INVOKER-ALLUSERS",
                    title="Public Unauthenticated Invoker (`allUsers`) on AI Endpoint",
                    severity="HIGH",
                    passed=False,
                    owasp_llm=["LLM01", "LLM03"],
                    owasp_agentic=["ASI01"],
                    mitre_atlas=["AML.T0040"],
                    evidence=f"IAM policy on `{w.name}` grants `roles/run.invoker` or `roles/cloudfunctions.invoker` to `allUsers`/`allAuthenticatedUsers`.",
                    remediation_cli=f"gcloud run services remove-iam-policy-binding {w.name} --region={w.location} --project={project_id} --member=allUsers --role=roles/run.invoker",
                    finding_type="VERIFIED_MISCONFIG",
                    remediation_kind="GCLOUD_CLI",
                    advisory_only=True,
                )
            )

        # G6: Missing Data Access Audit Logs for Vertex AI / Discovery Engine
        svc_key = "discoveryengine.googleapis.com" if "discoveryengine" in w.resource_type else "aiplatform.googleapis.com"
        if w.resource_type in (
            "aiplatform.googleapis.com/Endpoint",
            "aiplatform.googleapis.com/Model",
            "aiplatform.googleapis.com/ReasoningEngine",
            "discoveryengine.googleapis.com/Engine",
        ) and data_access_map.get(svc_key) is False:
            score += 14
            findings.append(
                BenchmarkFinding(
                    rule_id="G6-MISSING-DATA-ACCESS-LOGS",
                    title=f"Cloud Data Access Audit Logs Off for `{svc_key}`",
                    severity="MEDIUM",
                    passed=False,
                    owasp_llm=["LLM06"],
                    owasp_agentic=["ASI10"],
                    mitre_atlas=["AML.T0040"],
                    evidence=f"Project IAM `auditConfigs` shows `DATA_READ`/`DATA_WRITE` logging is disabled for `{svc_key}`.",
                    remediation_cli=f"Enable DATA_READ and DATA_WRITE audit log configs for {svc_key} on project {project_id}.",
                    finding_type="VERIFIED_MISCONFIG",
                    remediation_kind="GCLOUD_CLI",
                    advisory_only=True,
                )
            )

        # G7: Container Image Critical CVE via Artifact Analysis
        img_vulns = gcp_res.get("image_vulnerabilities") or {}
        crit_cnt = int(img_vulns.get("critical_count") or 0)
        if crit_cnt > 0:
            score += 25
            top_cves = ", ".join(str(c) for c in (img_vulns.get("top_cves") or [])[:5])
            findings.append(
                BenchmarkFinding(
                    rule_id="G7-IMAGE-CRITICAL-CVE",
                    title=f"Container Image Has {crit_cnt} Critical CVE(s)",
                    severity="CRITICAL",
                    passed=False,
                    owasp_llm=["LLM05"],
                    owasp_agentic=["ASI04"],
                    mitre_atlas=["AML.T0040"],
                    evidence=(
                        f"Container Analysis reported {crit_cnt} critical vulnerability occurrence(s) on `{w.name}`"
                        f"{f' ({top_cves})' if top_cves else ''}."
                    ),
                    remediation_cli=f"gcloud artifacts docker images list-vulnerabilities {img_vulns.get('resource_uri', '<image-uri>')} --project={project_id}",
                    finding_type="VERIFIED_MISCONFIG",
                    remediation_kind="GCLOUD_CLI",
                    advisory_only=True,
                )
            )

        # G7: live AI asset not declared in the scanned IaC (only when IaC paths were scanned and no declaration matches)
        if w.raw_evidence.get("iac_status") == "unmanaged":
            score += 12
            findings.append(
                BenchmarkFinding(
                    rule_id="G7-UNMANAGED-AI-RESOURCE",
                    title="GCP AI Resource Not Declared in Scanned IaC (Shadow Asset)",
                    severity="MEDIUM",
                    passed=False,
                    owasp_llm=["LLM03"],
                    owasp_agentic=["ASI04", "ASI10"],
                    mitre_atlas=["AML.T0010"],
                    evidence=f"`{w.name}` exists in project `{project_id}` but no Terraform declaration of the same kind and name was found in the scanned IaC paths.",
                    remediation_cli="terraform import <address> <project>/<location>/<name>  # or decommission if unauthorized",
                    finding_type="RISK_INDICATOR",
                    remediation_kind="GCLOUD_CLI",
                    advisory_only=True,
                )
            )

    # AWS Rules A1-A14 (advisory-only AWS CLI remediation; nothing is ever auto-applied)
    if w.cloud == "aws":
        score += _evaluate_aws_rules(w, findings)

    # Power Platform / Copilot Studio Rules PP1-PP4
    if w.service_kind in ("copilot_studio", "m365_agent") or "power_platform_agent" in w.raw_evidence:
        score += _evaluate_power_platform_rules(w, findings)

    # R10: Baseline Clear Within Observed Scope
    if not findings:
        score = SAFE_BASELINE_SCORE
        cp_label = "GCP control-plane" if is_gcp else ("AWS control-plane" if is_aws else "ARM")
        findings.append(
            BenchmarkFinding(
                rule_id="R10-SAFE-BASELINE",
                title="No Mapped Telemetry Risk Rules Triggered",
                severity="SAFE",
                passed=True,
                owasp_llm=["LLM01", "LLM03"],
                owasp_agentic=["ASI01", "ASI03"],
                mitre_atlas=["AML.T0012", "AML.T0051"],
                evidence=(
                    f"Zero mapped risk indicators or misconfigurations triggered across observed {cp_label}, OTel, and network telemetry; "
                    "verify out-of-band OWASP/ATLAS controls independently."
                ),
                finding_type="OBSERVED_EVENT",
                remediation_kind="NONE",
                advisory_only=True,
            )
        )

    w.findings = findings
    w.risk_score = min(score, MAX_RISK_SCORE)
    w.risk_level = risk_level_from_score(w.risk_score)
    return w


def _order_sub_agents(w: DiscoveredWorkload) -> list[str]:
    """Return sub-agents in first-seen trace execution order, then any remaining."""
    sub_agent_set = set(w.sub_agents)
    ordered: list[str] = []
    seen: set[str] = set()
    for tr in w.traces:
        for sp in tr.spans:
            if sp.agent_name in sub_agent_set and sp.agent_name not in seen:
                seen.add(sp.agent_name)
                ordered.append(sp.agent_name)
    for ag in w.sub_agents:
        if ag not in seen:
            seen.add(ag)
            ordered.append(ag)
    return ordered


RISK_TIER_ORDER = {"SAFE": 0, "GUARDED": 1, "HIGH": 2, "CRITICAL": 3}


def _cap_risk_level(child_risk: str, parent_risk: str) -> str:
    """Ensure a child node is never rated more severe than its parent workload."""
    if RISK_TIER_ORDER.get(child_risk, 0) > RISK_TIER_ORDER.get(parent_risk, 0):
        return parent_risk
    return child_risk


def _assess_sub_agent(
    w: DiscoveredWorkload,
    ag: str,
    *,
    ext_domains: tuple[str, ...] | None = None,
) -> tuple[str, str]:
    """Compute per-agent risk level and concise role subtitle from its own trace spans."""
    ext_domains = ext_domains if ext_domains is not None else get_external_ai_domains()
    ag_spans = [sp for tr in w.traces for sp in tr.spans if sp.agent_name == ag]
    ag_tools = sorted({sp.tool_name for sp in ag_spans if sp.tool_name})
    ag_ext_hosts = sorted(
        {sp.target_host for sp in ag_spans if sp.target_host and any(d in sp.target_host for d in ext_domains)}
    )
    ag_handoffs_out = sorted({sp.handoff_to for sp in ag_spans if sp.handoff_to})
    ag_handoffs_in = sorted({sp.handoff_from for sp in ag_spans if sp.handoff_from})
    ag_tool_calls = sum(1 for sp in ag_spans if sp.operation == "execute_tool")
    ag_trace_count = len({tr.operation_id for tr in w.traces if any(sp.agent_name == ag for sp in tr.spans)})
    is_looping = ag_trace_count > 0 and (ag_tool_calls / ag_trace_count) >= REPEAT_CYCLE_THRESHOLD

    has_host_db_tool = any(k in t for t in ag_tools for k in HIGH_RISK_TOOL_KEYWORDS)
    if is_looping:
        ag_risk, subtitle = "CRITICAL", "Looping Agent"
    elif ag_tools and ag_ext_hosts:
        ag_risk, subtitle = "CRITICAL", "Tool + Egress"
    elif has_host_db_tool:
        ag_risk, subtitle = "CRITICAL", "Host/DB Tool"
    elif ag_ext_hosts:
        ag_risk, subtitle = "HIGH", "Shadow Model"
    elif ag_tools:
        ag_risk, subtitle = "HIGH", "Tool Agent"
    elif w.is_multi_agent and not ag_handoffs_in and not ag_handoffs_out:
        ag_risk, subtitle = "HIGH", "Orchestrator"
    elif ag_handoffs_in or ag_handoffs_out:
        ag_risk, subtitle = "GUARDED", "Planner"
    else:
        ag_risk, subtitle = w.risk_level, "Agent"

    return _cap_risk_level(ag_risk, w.risk_level), subtitle


def _build_topology_graph(
    cfg: Any,
    scored: list[DiscoveredWorkload],
    *,
    ext_domains: tuple[str, ...] | None = None,
) -> tuple[list[GraphNode], list[GraphEdge]]:
    """Build causal AI blast-radius topology strictly from live traces, flows, and RBAC."""
    ext_domains = ext_domains if ext_domains is not None else get_external_ai_domains()
    platform = str(getattr(cfg, "platform", "azure") or "azure").lower()
    root_label = f"GCP Project ({cfg.location})" if platform == "gcp" else f"Azure Sub ({cfg.location})"
    nodes: list[GraphNode] = [
        GraphNode(
            id="sub-root",
            label=root_label,
            category="subscription",
            risk_level="SAFE",
            subtitle=cfg.resource_group,
        )
    ]
    seen_nodes = {"sub-root"}
    edge_map: dict[tuple[str, str, str], GraphEdge] = {}
    incoming_by_target: dict[str, set[str]] = {}

    def add_node(node: GraphNode) -> None:
        if node.id not in seen_nodes:
            nodes.append(node)
            seen_nodes.add(node.id)

    def add_edge(source: str, target: str, label: str, risky: bool) -> None:
        key = (source, target, label)
        existing = edge_map.get(key)
        if existing is not None:
            if risky and not existing.risky:
                edge_map[key] = GraphEdge(source=source, target=target, label=label, risky=True)
            return
        edge_map[key] = GraphEdge(source=source, target=target, label=label, risky=risky)
        incoming_by_target.setdefault(target, set()).add(source)

    for w in scored:
        root_id = {"gcp": "gcp-root", "aws": "aws-root"}.get(w.cloud, "sub-root")
        if root_id == "aws-root" and "aws-root" not in seen_nodes:
            add_node(GraphNode(id="aws-root", label="AWS Account", category="subscription", risk_level="SAFE", subtitle=str((w.raw_evidence or {}).get("account_id") or "aws-account")))
        if root_id == "gcp-root" and "gcp-root" not in seen_nodes:
            gcp_proj = str((w.raw_evidence or {}).get("project_id") or "gcp-project")
            add_node(
                GraphNode(
                    id="gcp-root",
                    label="GCP Project",
                    category="subscription",
                    risk_level="SAFE",
                    subtitle=gcp_proj,
                )
            )
        cat = "native_ai" if w.workload_kind == "NATIVE_MODEL_SERVICE" else "compute"
        add_node(
            GraphNode(
                id=w.id,
                label=w.name,
                category=cat,
                risk_level=w.risk_level,
                workload_id=w.id,
                subtitle=w.workload_kind.replace("_", " "),
            )
        )
        root_edge_label = (
            ("GCP AI" if w.workload_kind == "NATIVE_MODEL_SERVICE" else "VPC / Cloud Run")
            if w.cloud == "gcp"
            else (
                ("AWS AI" if w.workload_kind == "NATIVE_MODEL_SERVICE" else "VPC / Compute")
                if w.cloud == "aws"
                else ("ARM" if (w.is_native_azure_ai or w.workload_kind == "NATIVE_MODEL_SERVICE") else "VNet / App")
            )
        )
        add_edge(root_id, w.id, root_edge_label, w.risk_score >= 70)

        ordered_agents = _order_sub_agents(w)
        sub_agent_set = set(ordered_agents)
        for ag in ordered_agents:
            ag_risk, ag_subtitle = _assess_sub_agent(w, ag, ext_domains=ext_domains)
            add_node(
                GraphNode(
                    id=f"{w.id}::{ag}",
                    label=ag,
                    category="agent",
                    risk_level=ag_risk,
                    workload_id=w.id,
                    subtitle=ag_subtitle,
                )
            )

        # Trace-driven agent entry, delegation, and handoff edges
        for tr in w.traces:
            invoke_spans = []
            seen_invoke_agents: set[str] = set()
            for sp in tr.spans:
                if sp.operation == "invoke_agent" and sp.agent_name in sub_agent_set and sp.agent_name not in seen_invoke_agents:
                    seen_invoke_agents.add(sp.agent_name)
                    invoke_spans.append(sp)

            if invoke_spans:
                sp0 = invoke_spans[0]
                if not sp0.handoff_from:
                    add_edge(w.id, f"{w.id}::{sp0.agent_name}", "invoke_agent", w.risk_score >= 60)
                if len(invoke_spans) > 1:
                    sp1 = invoke_spans[1]
                    if sp1.agent_name != sp0.agent_name and not sp1.handoff_from:
                        add_edge(f"{w.id}::{sp0.agent_name}", f"{w.id}::{sp1.agent_name}", "delegate", True)

            for sp in tr.spans:
                if sp.agent_name in sub_agent_set and sp.handoff_to in sub_agent_set:
                    add_edge(f"{w.id}::{sp.agent_name}", f"{w.id}::{sp.handoff_to}", "handoff", True)
                if sp.handoff_from in sub_agent_set and sp.agent_name in sub_agent_set:
                    add_edge(f"{w.id}::{sp.handoff_from}", f"{w.id}::{sp.agent_name}", "handoff", True)

        valid_sources = {w.id} | {f"{w.id}::{other}" for other in ordered_agents}
        for ag in ordered_agents:
            ag_id = f"{w.id}::{ag}"
            if not (incoming_by_target.get(ag_id, set()) & valid_sources):
                add_edge(w.id, ag_id, "invoke_agent", w.risk_score >= 60)

        # Tool nodes & caller-attributed edges
        for tool in w.tools_observed:
            t_id = f"tool::{tool}"
            t_risk = "CRITICAL" if any(k in tool for k in HIGH_RISK_TOOL_KEYWORDS) else "HIGH"
            add_node(GraphNode(id=t_id, label=tool, category="tool", risk_level=t_risk, workload_id=w.id, subtitle="Tool"))
            calling_agents = [
                ag
                for ag in ordered_agents
                if any(sp.tool_name == tool and sp.agent_name == ag for tr in w.traces for sp in tr.spans)
            ]
            if calling_agents:
                for ag in calling_agents:
                    add_edge(f"{w.id}::{ag}", t_id, "execute_tool", True)
            else:
                add_edge(w.id, t_id, "execute_tool", True)

        # Shared external shadow AI egress hosts & caller-attributed edges
        for host in w.network_egress_hosts:
            if not any(d in host for d in ext_domains):
                continue
            h_id = f"ext::{host}"
            add_node(
                GraphNode(
                    id=h_id,
                    label=host,
                    category="external_ai",
                    risk_level="CRITICAL",
                    workload_id=None,
                    subtitle="Shadow Egress",
                )
            )
            calling_agents = [
                ag
                for ag in ordered_agents
                if any(sp.target_host == host and sp.agent_name == ag for tr in w.traces for sp in tr.spans)
            ]
            if calling_agents:
                for ag in calling_agents:
                    add_edge(f"{w.id}::{ag}", h_id, "TLS:443 Shadow", True)
            else:
                add_edge(w.id, h_id, "TLS:443 Shadow", True)

        # Distinct privileged RBAC blast-radius nodes
        for role in w.managed_identity_roles:
            if role.is_privileged:
                slug = role.role_guid or re.sub(r"[^a-z0-9]+", "-", role.role_name.lower()).strip("-")
                s_id = f"rbac::{slug}"
                add_node(
                    GraphNode(
                        id=s_id,
                        label=role.role_name,
                        category="storage",
                        risk_level="CRITICAL",
                        workload_id=w.id,
                        subtitle="Privileged MI",
                    )
                )
                add_edge(w.id, s_id, "RBAC Blast Radius", True)

    return nodes, list(edge_map.values())


def _build_foundry_posture(arm_data: dict[str, Any]) -> FoundryPosture:
    ai_accounts = arm_data.get("ai_accounts") or []
    foundry_accts = [
        a for a in ai_accounts
        if str(a.get("service_category") or "").lower() == "azure_ai_foundry"
        or str(a.get("kind") or "").lower() in ("aiservices", "foundry")
    ]
    raw_projects = arm_data.get("foundry_projects") or []
    projects = [
        FoundryProjectSummary(
            id=str(p.get("id") or ""),
            name=str(p.get("name") or ""),
            account_name=str(p.get("account_name") or ""),
            account_id=str(p.get("account_id") or ""),
            location=str(p.get("location") or ""),
            resource_group=str(p.get("resource_group") or ""),
            endpoint=str(p.get("endpoint") or ""),
            public_network_access=str(p.get("public_network_access") or "Enabled"),
            provisioning_state=str(p.get("provisioning_state") or ""),
            tags={str(k): str(v) for k, v in (p.get("tags") or {}).items()},
            agents=list(p.get("agents") or []),
            agent_discovery_status=str(p.get("agent_discovery_status") or "disabled_by_default"),
            agent_discovery_note=str(p.get("agent_discovery_note") or ""),
        )
        for p in raw_projects
    ]
    agents = list(arm_data.get("foundry_agents") or [])
    opt_in = bool(arm_data.get("foundry_dataplane_opt_in", is_foundry_dataplane_enabled()))
    return FoundryPosture(
        dataplane_opt_in_enabled=opt_in,
        accounts_count=len(foundry_accts),
        projects_count=len(projects),
        agents_count=len(agents),
        projects=projects,
        agents=agents,
    )


def _build_aml_posture(arm_data: dict[str, Any]) -> AMLPosture:
    wss = list(arm_data.get("ml_workspaces") or [])
    regs = list(arm_data.get("ml_registries") or [])
    oeps = list(arm_data.get("ml_online_endpoints") or [])
    beps = list(arm_data.get("ml_batch_endpoints") or [])
    models = list(arm_data.get("ml_models") or [])
    jobs = list(arm_data.get("ml_jobs") or [])
    monitors = list(arm_data.get("ml_model_monitors") or [])
    dep_count = sum(len(ep.get("deployments") or []) for ep in oeps)
    dc_count = sum(1 for ep in oeps if ep.get("data_collection_enabled"))
    diag_count = sum(1 for w in wss if w.get("diagnostic_settings_enabled"))
    return AMLPosture(
        workspaces_count=len(wss),
        registries_count=len(regs),
        online_endpoints_count=len(oeps),
        batch_endpoints_count=len(beps),
        deployments_count=dep_count,
        models_count=len(models),
        jobs_count=len(jobs),
        model_monitors_count=len(monitors),
        data_collection_enabled_count=dc_count,
        workspaces_with_diagnostics_count=diag_count,
        workspaces=wss,
        registries=regs,
        online_endpoints=oeps,
        batch_endpoints=beps,
        models=models,
        jobs=jobs,
        model_monitors=monitors,
    )


_COG_ACCOUNT_ID_RE = re.compile(
    r"/providers/microsoft\.cognitiveservices/accounts/([^/]+)",
    re.IGNORECASE,
)


def _resolve_cog_account_name(
    rid: str,
    acct_name_by_rid: dict[str, str],
    fallback: str = "",
) -> str:
    low = rid.strip().lower()
    if low in acct_name_by_rid:
        return acct_name_by_rid[low]
    m = _COG_ACCOUNT_ID_RE.search(rid)
    if m:
        return m.group(1)
    return fallback or (rid.rsplit("/", 1)[-1] if rid else "")


def _build_cognitive_services_posture(
    arm_data: dict[str, Any],
    app_logs: dict[str, Any] | None,
) -> CognitiveServicesPosture:
    ai_accounts = list(arm_data.get("ai_accounts") or [])
    by_kind: dict[str, int] = {}
    by_cat: dict[str, int] = {}
    no_diag: list[str] = []
    acct_name_by_rid: dict[str, str] = {}

    for acct in ai_accounts:
        kind = str(acct.get("kind") or "OpenAI")
        cat = str(acct.get("service_category") or kind.lower())
        by_kind[kind] = by_kind.get(kind, 0) + 1
        by_cat[cat] = by_cat.get(cat, 0) + 1
        if acct.get("diagnostic_settings_enabled") is False:
            no_diag.append(str(acct.get("name") or ""))
        rid = str(acct.get("id") or "").lower()
        if rid:
            acct_name_by_rid[rid] = str(acct.get("name") or "")

    aggregated: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}

    def _add_usage(
        rid: str,
        acct_name: str,
        caller: str,
        caller_ip: str,
        operation: str,
        calls: int,
        source: str,
    ) -> None:
        key = (acct_name, caller, caller_ip, operation, source)
        existing = aggregated.get(key)
        if existing is None:
            aggregated[key] = {
                "resource_id": rid,
                "account_name": acct_name,
                "caller": caller,
                "caller_ip": caller_ip,
                "operation": operation,
                "call_count": calls,
                "source": source,
            }
        else:
            existing["call_count"] += calls

    for row in (app_logs or {}).get("aoai_diag_summary") or []:
        caller = str(row.get("Identity") or row.get("CallerIp") or "")
        rid = str(row.get("_ResourceId") or "").lower()
        if caller or rid:
            _add_usage(
                rid,
                _resolve_cog_account_name(rid, acct_name_by_rid),
                str(row.get("Identity") or ""),
                str(row.get("CallerIp") or ""),
                str(row.get("OperationName") or ""),
                int(row.get("Calls") or 0),
                "AzureDiagnostics",
            )
    for ev in arm_data.get("arm_activity_events") or []:
        rid = str(ev.get("resource_id") or "").lower()
        if "microsoft.cognitiveservices/accounts" in rid and ev.get("caller"):
            _add_usage(
                rid,
                _resolve_cog_account_name(rid, acct_name_by_rid, str(ev.get("resource_name") or "")),
                str(ev.get("caller") or ""),
                "",
                str(ev.get("operation_name") or ""),
                1,
                "ARM Activity Log",
            )

    usage_by_identity = sorted(
        aggregated.values(),
        key=lambda u: (u["source"] != "AzureDiagnostics", -u["call_count"], u["account_name"]),
    )

    return CognitiveServicesPosture(
        total_accounts=len(ai_accounts),
        by_kind=by_kind,
        by_service_category=by_cat,
        accounts_without_diagnostics=no_diag,
        usage_by_identity=usage_by_identity[:100],
        accounts=ai_accounts,
    )


def _build_policy_compliance_summary(arm_data: dict[str, Any]) -> PolicyComplianceSummary:
    pol = arm_data.get("policy_compliance") or {}
    pricings = list(arm_data.get("defender_pricings") or [])
    ai_plan = next(
        (str(p.get("pricing_tier") or "unknown") for p in pricings if str(p.get("name") or "").lower() == "ai"),
        "NotFound" if pricings else "unknown",
    )
    return PolicyComplianceSummary(
        status=str(pol.get("status") or "not_queried"),
        compliant_count=int(pol.get("compliant_count") or 0),
        non_compliant_count=int(pol.get("non_compliant_count") or 0),
        exempt_count=int(pol.get("exempt_count") or 0),
        states=list(pol.get("states") or []),
        defender_ai_plan=ai_plan,
        defender_pricings=pricings,
    )


def _build_activity_feed(
    arm_data: dict[str, Any],
    app_logs: dict[str, Any] | None,
) -> tuple[list[dict[str, Any]], str]:
    arm_events = list(arm_data.get("arm_activity_events") or [])
    law_map = (app_logs or {}).get("activity_by_resource") or {}
    law_events: list[dict[str, Any]] = []
    for rid, meta in law_map.items():
        ops = meta.get("operations") or []
        law_events.append(
            {
                "event_id": f"law:{rid.rsplit('/', 1)[-1]}",
                "timestamp": str(meta.get("last_event") or ""),
                "caller": str(meta.get("caller") or ""),
                "operation_name": ", ".join(str(o) for o in ops[:3]),
                "status": "Succeeded",
                "resource_id": rid,
                "resource_name": rid.rsplit("/", 1)[-1] if rid else "",
                "resource_provider": rid.split("/providers/", 1)[1].split("/", 1)[0].upper() if "/providers/" in rid else "",
                "category": "Administrative",
                "source": "law_azure_activity",
            }
        )

    combined = arm_events + law_events
    combined.sort(key=lambda e: str(e.get("timestamp") or ""), reverse=True)
    if arm_events and law_events:
        source = "arm_and_law"
    elif arm_events:
        source = "arm_activity_log"
    elif law_events:
        source = "law_azure_activity"
    else:
        source = "none"
    return combined[:100], source


def _build_tag_governance_summary(scored: list[DiscoveredWorkload]) -> TagGovernanceSummary:
    details: list[dict[str, Any]] = []
    shadow_list: list[str] = []
    compliant = 0
    incomplete = 0

    for w in scored:
        missing = list(w.missing_governance_tags)
        if not missing:
            compliant += 1
        else:
            incomplete += 1
        if w.is_tag_shadow:
            shadow_list.append(w.id)
        tag_status = "untagged_shadow" if w.is_tag_shadow else ("incomplete" if missing else "compliant")
        details.append(
            {
                "workload_id": w.id,
                "name": w.name,
                "resource_type": w.resource_type,
                "missing_tags": missing,
                "has_owner_tag": "owner" not in missing,
                "has_agent_tag": "agent" not in missing,
                "has_repo_tag": "repo" not in missing,
                "is_tag_shadow": w.is_tag_shadow,
                "tag_status": tag_status,
            }
        )

    return TagGovernanceSummary(
        compliant_count=compliant,
        untagged_or_incomplete_count=incomplete,
        fully_untagged_count=len(shadow_list),
        shadow_tagged_workloads=shadow_list,
        details=details,
    )


def _component_state(
    resources: list[dict[str, Any]],
    telemetry_count: int,
    *,
    not_deployed_note: str,
    no_telemetry_note: str,
    active_note: str,
) -> NetworkComponentState:
    if not resources:
        return NetworkComponentState(
            state="not_deployed",
            deployed_count=0,
            telemetry_events_24h=0,
            resources=[],
            note=not_deployed_note,
        )
    if telemetry_count > 0:
        return NetworkComponentState(
            state="active",
            deployed_count=len(resources),
            telemetry_events_24h=telemetry_count,
            resources=resources,
            note=active_note,
        )
    return NetworkComponentState(
        state="deployed_no_telemetry",
        deployed_count=len(resources),
        telemetry_events_24h=0,
        resources=resources,
        note=no_telemetry_note,
    )


def _build_runtime_network_posture(
    arm_data: dict[str, Any],
    net_flows: dict[str, Any] | None,
    workloads: list[DiscoveredWorkload] | None = None,
) -> RuntimeNetworkPosture:
    vnets = list(arm_data.get("vnets") or [])
    nsgs = list(arm_data.get("nsgs") or [])
    pes = list(arm_data.get("private_endpoints") or [])
    firewalls = list(arm_data.get("azure_firewalls") or [])
    app_gws = list(arm_data.get("application_gateways") or [])
    dns_resources = list(arm_data.get("private_dns_zones") or []) + list(arm_data.get("dns_resolvers") or [])
    flow_logs = list(arm_data.get("flow_logs") or [])

    nta_flows = list((net_flows or {}).get("nta_flows") or [])
    fw_signals = list((net_flows or {}).get("firewall_signals") or [])
    dns_signals = list((net_flows or {}).get("dns_signals") or [])

    pe_telemetry_count = sum(
        1 for sig in dns_signals if "privatelink." in str(sig.get("query_name") or "").lower()
    ) + sum(
        1 for f in nta_flows if "privatelink." in str(getattr(f, "tls_sni", "") or "").lower()
    )
    pe_state = _component_state(
        pes,
        pe_telemetry_count,
        not_deployed_note="No Private Endpoints deployed.",
        no_telemetry_note="Private endpoint(s) attached via ARM; no private-link DNS or flow telemetry observed in 24h.",
        active_note="Private endpoints deployed with active private-link DNS/flow telemetry.",
    )
    dns_posture = build_dns_query_logs_posture(arm_data, net_flows, workloads=workloads)

    return RuntimeNetworkPosture(
        vnets_count=len(vnets),
        nsgs_count=len(nsgs),
        private_endpoints_count=len(pes),
        nsgs=nsgs,
        azure_firewall=_component_state(
            firewalls,
            len(fw_signals),
            not_deployed_note="Azure Firewall is not deployed in subscription.",
            no_telemetry_note="Azure Firewall deployed; no AZFW* diagnostic logs observed in 24h.",
            active_note="Azure Firewall deployed with active AZFW diagnostic telemetry.",
        ),
        application_gateway=_component_state(
            app_gws,
            0 if not app_gws else 0,
            not_deployed_note="Application Gateway is not deployed in subscription.",
            no_telemetry_note="Application Gateway deployed; inspect WAF diagnostics in Log Analytics.",
            active_note="Application Gateway active.",
        ),
        private_dns=_component_state(
            dns_resources,
            len(dns_signals),
            not_deployed_note="No Private DNS Zones or DNS Resolvers deployed.",
            no_telemetry_note="Private DNS deployed; no DnsEvents telemetry observed in 24h.",
            active_note="Private DNS deployed with active DNS query signals.",
        ),
        dns_query_logs=dns_posture["component"],
        vnet_flow_logs=_component_state(
            flow_logs,
            len(nta_flows),
            not_deployed_note="No VNet Flow Logs configured.",
            no_telemetry_note="VNet Flow Logs configured; no NTANetAnalytics flows observed in 24h.",
            active_note=f"VNet Flow Logs active ({len(nta_flows)} summarized flows in 24h).",
        ),
        private_endpoints=pe_state,
        dns_signals=dns_signals[:50],
        dns_resolver_policies=dns_posture["dns_resolver_policies"],
        dns_posture_gaps=dns_posture["dns_posture_gaps"],
        dns_shadow_egress=dns_posture["dns_shadow_egress"][:50],
        firewall_signals=fw_signals[:50],
        network_change_events=list(arm_data.get("network_change_events") or [])[:50],
    )


def _build_gateway_and_registry_posture(arm_data: dict[str, Any]) -> GatewayAndRegistryPosture:
    compute_apps = [
        {
            "id": str(c.get("id") or ""),
            "name": str(c.get("name") or ""),
            "type": str(c.get("type") or ""),
            "kind": str(c.get("kind") or ""),
            "is_function_app": bool(c.get("is_function_app", False)),
            "location": str(c.get("location") or ""),
            "resource_group": str(c.get("resource_group") or ""),
            "fqdn": str(c.get("fqdn") or ""),
            "runtime_stack": str(c.get("runtime_stack") or ""),
            "function_names": list(c.get("function_names") or []),
            "easy_auth_enabled": c.get("easy_auth_enabled"),
            "easy_auth_unauthenticated_action": str(c.get("easy_auth_unauthenticated_action") or ""),
            "diagnostic_settings_enabled": bool(c.get("diagnostic_settings_enabled", False)),
            "diagnostic_destinations": list(c.get("diagnostic_destinations") or []),
            "appsettings_blocked_for_reader": bool(c.get("appsettings_blocked_for_reader", False)),
        }
        for c in (arm_data.get("compute_apps") or [])
    ]
    function_apps = [c for c in compute_apps if c["is_function_app"]]
    return GatewayAndRegistryPosture(
        apim_gateways=list(arm_data.get("apim_gateways") or []),
        container_registries=list(arm_data.get("container_registries") or []),
        function_apps_count=len(function_apps),
        compute_apps=compute_apps,
        function_apps=function_apps,
        bot_services=list(arm_data.get("bot_services") or []),
        logic_apps=list(arm_data.get("logic_apps") or []),
        container_instances=list(arm_data.get("container_instances") or []),
    )


def _build_data_and_secrets_posture(
    arm_data: dict[str, Any],
    app_logs: dict[str, Any] | None = None,
) -> DataAndSecretsPosture:
    return DataAndSecretsPosture(
        key_vaults=list(arm_data.get("key_vaults") or []),
        storage_accounts=list(arm_data.get("storage_accounts") or []),
        data_stores=list(arm_data.get("data_stores") or []),
        app_insights_components=list(arm_data.get("app_insights_components") or []),
        event_grid_topics=list(arm_data.get("event_grid_topics") or []),
        ai_connections=list(arm_data.get("ai_connections") or []),
        storage_blob_access_summary=list((app_logs or {}).get("storage_blob_access") or [])[:50],
        purview_accounts=list(arm_data.get("purview_accounts") or []),
        databricks_workspaces=list(arm_data.get("databricks_workspaces") or []),
        synapse_workspaces=list(arm_data.get("synapse_workspaces") or []),
    )


def _build_security_ops_posture(
    arm_data: dict[str, Any],
    app_logs: dict[str, Any] | None = None,
    repo_scan: dict[str, Any] | None = None,
    eventgrid_events: list[dict[str, Any]] | None = None,
) -> AzureSecurityOpsPosture:
    arm_alerts = list(arm_data.get("defender_alerts") or [])
    kql_alerts = list((app_logs or {}).get("security_alerts_kql") or [])
    seen_alert_keys: set[tuple[str, str]] = set()
    merged_alerts: list[dict[str, Any]] = []
    for a in [*arm_alerts, *kql_alerts]:
        key = (str(a.get("alert_display_name") or ""), str(a.get("time_generated_utc") or ""))
        if key not in seen_alert_keys:
            seen_alert_keys.add(key)
            merged_alerts.append(a)
    sentinel_incidents = list((app_logs or {}).get("sentinel_incidents_kql") or [])
    eg_events = list(eventgrid_events or [])
    return AzureSecurityOpsPosture(
        defender_alerts_count=len(merged_alerts),
        defender_alerts=merged_alerts[:50],
        sentinel_incidents_count=len(sentinel_incidents),
        sentinel_incidents=sentinel_incidents[:50],
        cost_management=dict(arm_data.get("cost_management") or {}),
        entra_identity=dict(arm_data.get("entra_identity") or {}),
        power_platform=dict(arm_data.get("power_platform") or {}),
        acr_sbom=dict(arm_data.get("acr_sbom") or {}),
        aks_gpu=dict(arm_data.get("aks_gpu") or {}),
        purview_ai=dict(arm_data.get("purview_ai") or {}),
        repo_scan=dict(repo_scan or {}),
        eventgrid_events_count=len(eg_events),
        recent_eventgrid_events=eg_events[:50],
    )


def _gcp_component_state(
    resources: list[dict[str, Any]],
    telemetry_count: int,
    *,
    not_deployed_note: str,
    no_telemetry_note: str,
    active_note: str,
    accessible: bool = True,
) -> GCPNetworkComponentState:
    if not accessible:
        return GCPNetworkComponentState(
            state="not_accessible",
            deployed_count=0,
            telemetry_events_24h=0,
            resources=[],
            note=no_telemetry_note,
        )
    if not resources:
        return GCPNetworkComponentState(
            state="not_deployed",
            deployed_count=0,
            telemetry_events_24h=0,
            resources=[],
            note=not_deployed_note,
        )
    if telemetry_count > 0:
        return GCPNetworkComponentState(
            state="active",
            deployed_count=len(resources),
            telemetry_events_24h=telemetry_count,
            resources=resources,
            note=active_note,
        )
    return GCPNetworkComponentState(
        state="deployed_no_telemetry",
        deployed_count=len(resources),
        telemetry_events_24h=0,
        resources=resources,
        note=no_telemetry_note,
    )


def _build_gcp_posture(
    gcp_data: dict[str, Any] | None,
    scored_gcp: list[DiscoveredWorkload],
) -> GCPPosture:
    if not gcp_data:
        return GCPPosture(enabled=False)

    vertex = gcp_data.get("vertex") or {}
    endpoints = list(vertex.get("endpoints") or [])
    de = gcp_data.get("discovery_engine") or {}
    sv = gcp_data.get("serverless") or {}
    net = gcp_data.get("network") or {}
    logs = gcp_data.get("logs") or {}

    vpcs = list(net.get("vpcs") or [])
    fws = list(net.get("firewall_rules") or [])
    nats = list(net.get("cloud_nats") or [])
    pscs = list(net.get("psc_endpoints") or [])
    flow_subnets = list(net.get("flow_logs_enabled_subnets") or [])
    dns_policies = list(net.get("dns_policies") or [])
    vpc_flows = list(net.get("vpc_flow_events") or [])
    dns_events = list(net.get("dns_query_events") or [])
    comp_states = net.get("component_states") or {}

    def _from_comp_state(comp_key: str, fallback: GCPNetworkComponentState) -> GCPNetworkComponentState:
        raw = comp_states.get(comp_key)
        if not isinstance(raw, dict) or "state" not in raw:
            return fallback
        state_val = str(raw.get("state") or "not_deployed")
        if state_val not in ("active", "configured", "deployed_no_telemetry", "not_deployed", "not_accessible"):
            state_val = "not_deployed"
        return GCPNetworkComponentState(
            state=state_val,  # type: ignore[arg-type]
            deployed_count=int(raw.get("deployed_count") or 0),
            telemetry_events_24h=int(raw.get("telemetry_events_24h") or 0),
            resources=list(raw.get("resources") or []),
            note=str(raw.get("note") or ""),
        )

    logged_fw_count = sum(1 for fw in fws if fw.get("log_enabled"))
    fw_state = GCPNetworkComponentState(
        state="configured" if fws else "not_deployed",
        deployed_count=len(fws),
        telemetry_events_24h=0,
        resources=fws,
        note=(
            f"{len(fws)} VPC firewall rule(s) deployed ({logged_fw_count} with logging enabled)."
            if fws
            else "No VPC firewall rules discovered."
        ),
    )

    logged_dns_count = sum(1 for p in dns_policies if p.get("enable_logging"))
    if not dns_policies:
        dns_policy_state = GCPNetworkComponentState(
            state="not_deployed",
            deployed_count=0,
            telemetry_events_24h=0,
            resources=[],
            note="No Cloud DNS policies deployed.",
        )
    elif dns_events:
        dns_policy_state = GCPNetworkComponentState(
            state="active",
            deployed_count=len(dns_policies),
            telemetry_events_24h=len(dns_events),
            resources=dns_policies,
            note=f"{len(dns_policies)} Cloud DNS policy active with {len(dns_events)} query log event(s) in 24h.",
        )
    else:
        dns_policy_state = GCPNetworkComponentState(
            state="configured",
            deployed_count=len(dns_policies),
            telemetry_events_24h=0,
            resources=dns_policies,
            note=f"{len(dns_policies)} Cloud DNS policy configured ({logged_dns_count} with query logging enabled).",
        )

    runtime_net = GCPRuntimeNetworkPosture(
        vpcs_count=len(vpcs),
        firewall_rules_count=len(fws),
        cloud_nats=_from_comp_state(
            "cloud_nat",
            _gcp_component_state(
                nats,
                0,
                not_deployed_note="Cloud NAT not deployed (cost-guarded).",
                no_telemetry_note="Cloud NAT deployed; no NAT log events observed in 24h.",
                active_note="Cloud NAT active.",
            ),
        ),
        psc_endpoints=_from_comp_state(
            "private_service_connect",
            _gcp_component_state(
                pscs,
                0,
                not_deployed_note="No Private Service Connect endpoints deployed.",
                no_telemetry_note="PSC endpoint(s) deployed; no private-link telemetry observed in 24h.",
                active_note="PSC endpoints active.",
            ),
        ),
        vpc_flow_logs=_from_comp_state(
            "vpc_flow_logs",
            _gcp_component_state(
                flow_subnets,
                len(vpc_flows),
                not_deployed_note="VPC Flow Logs not enabled on subnets.",
                no_telemetry_note="VPC Flow Logs enabled on subnet(s); no flow entries in 24h.",
                active_note=f"VPC Flow Logs active ({len(vpc_flows)} entries in 24h).",
            ),
        ),
        cloud_dns_logs=_from_comp_state(
            "cloud_dns_logs",
            _gcp_component_state(
                dns_policies,
                len(dns_events),
                not_deployed_note="No Cloud DNS logging policy configured.",
                no_telemetry_note="Cloud DNS policy configured; no DNS query log entries in 24h.",
                active_note=f"Cloud DNS logging active ({len(dns_events)} queries in 24h).",
            ),
        ),
        firewall_rules=fw_state,
        dns_policies=dns_policy_state,
    )

    return GCPPosture(
        enabled=True,
        project_ids=list(gcp_data.get("project_ids") or []),
        org_id=str(gcp_data.get("org_id") or ""),
        auth=dict(gcp_data.get("auth") or {}),
        vertex=GCPVertexPosture(
            models_count=len(vertex.get("models") or []),
            endpoints_count=len(endpoints),
            endpoints_with_logging_count=sum(1 for e in endpoints if e.get("request_response_logging_enabled")),
            deployments_count=len(vertex.get("deployments") or []),
            jobs_and_pipelines_count=len(vertex.get("jobs_and_pipelines") or []),
            reasoning_engines_count=len(vertex.get("reasoning_engines") or []),
            models=list(vertex.get("models") or []),
            endpoints=endpoints,
            deployments=list(vertex.get("deployments") or []),
            jobs_and_pipelines=list(vertex.get("jobs_and_pipelines") or []),
            reasoning_engines=list(vertex.get("reasoning_engines") or []),
        ),
        discovery_engine=GCPDiscoveryEnginePosture(
            engines_count=len(de.get("engines") or []),
            assistants_count=len(de.get("assistants") or []),
            agents_count=len(de.get("agents") or []),
            data_stores_count=len(de.get("data_stores") or []),
            usage_audit_logging_enabled=bool(de.get("usage_audit_logging_enabled", False)),
            engines=list(de.get("engines") or []),
            assistants=list(de.get("assistants") or []),
            agents=list(de.get("agents") or []),
            data_stores=list(de.get("data_stores") or []),
        ),
        serverless=GCPServerlessPosture(
            cloud_run_count=len(sv.get("cloud_run_services") or []),
            cloud_functions_count=len(sv.get("cloud_functions") or []),
            artifact_registries_count=len(sv.get("artifact_registries") or []),
            cloud_run_services=list(sv.get("cloud_run_services") or []),
            cloud_functions=list(sv.get("cloud_functions") or []),
            artifact_registries=list(sv.get("artifact_registries") or []),
        ),
        ai_services=list(gcp_data.get("ai_services") or []),
        api_keys=list(gcp_data.get("api_keys") or []),
        tag_governance=_build_tag_governance_summary(scored_gcp),
        runtime_network=runtime_net,
        audit_feed=list(logs.get("audit_events") or [])[:100],
        data_access_logging_enabled=dict(logs.get("data_access_logging_enabled") or {}),
        org_policy=dict(gcp_data.get("org_policies") or {}),
        scc_status=dict(
            gcp_data.get("scc_status")
            or {
                "status": "not_accessible",
                "scope": "project",
                "note": "Security Command Center requires organization-level IAM permissions.",
                "findings": [],
            }
        ),
        artifact_analysis=dict(gcp_data.get("artifact_analysis") or {}),
        billing=dict(gcp_data.get("billing") or {}),
        gke_clusters=list(gcp_data.get("gke_clusters") or []),
        observability=list(de.get("observability") or []),
        privacy_review_resources=list(de.get("privacy_review_resources") or []),
        iac=dict(gcp_data.get("iac") or {}),
        egress_controls=dict(net.get("egress_controls") or {}),
        flow_attribution=_gcp_flow_attribution_summary(gcp_data),
        metrics={k: v for k, v in (gcp_data.get("metrics") or {}).items() if k != "collector_errors"},
        enforcement_findings=_gcp_enforcement_findings(gcp_data),
        integrations=dict(gcp_data.get("integrations") or {}),
        collector_errors=list(gcp_data.get("collector_errors") or []),
    )


def _gcp_flow_attribution_summary(gcp_data: dict[str, Any]) -> dict[str, Any]:
    from collectors.gcp.flow_attribution import attribute_flows

    net = gcp_data.get("network") or {}
    serverless = gcp_data.get("serverless") or {}
    res = attribute_flows(
        list(net.get("vpc_flow_events") or []), list(net.get("flow_logs_enabled_subnets") or []),
        [*(serverless.get("cloud_run_services") or []), *(serverless.get("cloud_functions") or [])],
    )
    return {
        "attributed_flows": sum(len(v) for v in res["attributed_by_workload"].values()),
        "attributed_workloads": sorted(res["attributed_by_workload"]),
        "ambiguous_flows": len(res["ambiguous"]),
        "unattributed_flows": res["unattributed_count"],
        "connector_only_workloads": res["connector_only_workloads"],
        "note": res["note"],
    }


def _gcp_enforcement_findings(gcp_data: dict[str, Any]) -> list[dict[str, Any]]:
    """Project/org-level GCP checks. Verified-absent only; an unreadable API never becomes a finding."""
    from collectors.gcp.billing import billing_findings

    out: list[dict[str, Any]] = []

    def add(rule: str, severity: str, title: str, evidence: str, resource: str = "") -> None:
        out.append({"rule": rule, "severity": severity, "title": title, "evidence": evidence, "resource": resource, "advisory_only": True})

    for f in billing_findings(gcp_data.get("billing") or {}):
        add(f["rule"], f["severity"], "No billing budget on the billing account", f["evidence"], f["project_id"])
    for o in (gcp_data.get("discovery_engine") or {}).get("observability") or []:
        if o.get("privacy_review_required"):
            add("G8-DE-SENSITIVE-LOGGING", "MEDIUM", "Gemini Enterprise prompt/response (sensitive) logging is on",
                f"{o.get('kind')} `{o.get('name')}` has sensitive logging enabled; run a privacy review of what is logged and who can read it.", str(o.get("resource") or ""))
    ec = (gcp_data.get("network") or {}).get("egress_controls") or {}
    if ec and (ec.get("access") or {}).get("dns_response") and ec.get("dns_unblocked_ai_domains"):
        n = len(ec["dns_unblocked_ai_domains"])
        add("G9-DNS-AI-DOMAINS-UNBLOCKED", "LOW", "Known external AI domains are not blocked by any DNS response policy",
            f"{n} known external AI domain(s) resolve freely (e.g. {', '.join(ec['dns_unblocked_ai_domains'][:3])}).")
    scc = gcp_data.get("scc_status") or {}
    if scc.get("status") == "available" and scc.get("ai_findings"):
        add("G10-SCC-AI-FINDINGS", "MEDIUM", "Active Security Command Center findings on AI resources",
            f"{len(scc['ai_findings'])} active finding(s) on Vertex AI / Discovery Engine / serverless AI resources (by severity: {scc.get('by_severity')}).")
    return out


def _aws_state(raw: dict[str, Any] | None) -> AWSNetworkComponentState:
    raw = raw or {}
    state = str(raw.get("state") or "unavailable")
    if state not in ("active", "partial", "unavailable"):
        state = "unavailable"
    return AWSNetworkComponentState(
        state=state,  # type: ignore[arg-type]
        deployed_count=int(raw.get("deployed_count") or 0),
        telemetry_events=int(raw.get("telemetry_events") or 0),
        resources=list(raw.get("resources") or [])[:25],
        note=str(raw.get("note") or ""),
    )


def _aws_enforcement_findings(inv: dict[str, Any], net: dict[str, Any]) -> list[dict[str, Any]]:
    """Account/region-level enforcement checks (not tied to a single workload). Verified-absent only, never inferred."""
    out: list[dict[str, Any]] = []

    def add(rule: str, severity: str, title: str, evidence: str, resource: str = "") -> None:
        out.append({"rule": rule, "severity": severity, "title": title, "evidence": evidence, "resource": resource, "advisory_only": True})

    for region, cfg in ((inv.get("bedrock") or {}).get("invocation_logging") or {}).items():
        if cfg.get("enabled") is False:
            add("A1-BEDROCK-INVOCATION-LOGGING-OFF", "HIGH", "Bedrock invocation logging disabled", f"GetModelInvocationLoggingConfiguration in {region} returned no destination.", region)
    for ep in (inv.get("sagemaker") or {}).get("endpoints", []):
        if ep.get("data_capture_enabled") is False:
            add("A17-SAGEMAKER-DATA-CAPTURE-OFF", "HIGH", "SageMaker endpoint data capture disabled", f"{ep.get('name')} has EnableCapture=false.", str(ep.get("arn") or ""))
    states = (net.get("component_states") or {})
    if (states.get("vpc_flow_logs") or {}).get("state") == "unavailable":
        add("A8-NO-VPC-FLOW-LOGS", "HIGH", "No VPC Flow Logs deliver to CloudWatch", "ec2:DescribeFlowLogs returned no active CloudWatch-delivering flow log.", "")
    sg = inv.get("sagemaker") or {}
    for mp in sg.get("model_packages", []):
        if mp.get("approval_status") not in (None, "Approved"):
            add("A18-MODEL-NOT-APPROVED", "MEDIUM", "Model package not approved", f"{mp.get('name')} approval status is {mp.get('approval_status')}.", str(mp.get("arn") or ""))
        if mp.get("marketplace"):
            add("A18-MODEL-NOT-APPROVED", "LOW", "Third-party (marketplace-sourced) model package", f"{mp.get('name')} is owned outside this account; confirm it is an approved vendor.", str(mp.get("arn") or ""))
    for d in sg.get("domains", []):
        if d.get("internet_exposed"):
            add("A4-PUBLIC-AI-ENDPOINT", "MEDIUM", "SageMaker Studio domain allows public internet", f"Domain {d.get('name')} AppNetworkAccessType=PublicInternetOnly.", str(d.get("arn") or ""))
    scheduled = {m.get("endpoint") for m in sg.get("monitoring_schedules", [])}
    for ep in sg.get("endpoints", []):
        if ep.get("name") not in scheduled and sg.get("monitoring_schedules") is not None:
            add("A17-SAGEMAKER-DATA-CAPTURE-OFF", "LOW", "Endpoint has no Model Monitor schedule", f"{ep.get('name')} is not covered by any monitoring schedule.", str(ep.get("arn") or ""))
    return out


_AWS_BEDROCK_DELTA = ("custom_models", "custom_model_deployments", "imported_models", "inference_profiles", "marketplace_endpoints", "prompt_routers",
                      "automated_reasoning_policies", "customization_jobs", "invocation_jobs", "evaluation_jobs", "flows", "prompts")
_AWS_SAGEMAKER_DELTA = ("inference_components", "transform_jobs", "tuning_jobs", "automl_jobs", "hyperpod_clusters", "feature_groups", "partner_apps")
_AWS_SERVERLESS_DELTA = ("lambda_details", "state_machines", "app_runner_services", "ecr_repositories", "ecs_task_definitions", "eks_nodegroups",
                         "batch_compute_environments", "batch_job_definitions")
_AWS_AGENTCORE_DELTA = ("browsers", "code_interpreters", "evaluators", "harnesses", "registries", "registry_records", "data_automation_projects")
_AWS_Q_DELTA = ("q_apps", "qconnect_assistants", "qconnect_ai_agents", "sso_applications", "sso_application_assignments")
_AWS_VECTOR_BI = ("s3_vector_buckets", "opensearch_vector_collections", "quicksight_agents", "quicksight_topics")
_AWS_CROSS_SERVICE = ("securityhub_ai_resources", "securityhub_ai_findings", "resource_explorer", "config_aggregate", "tagged_ai_resources",
                      "inspector_coverage", "inspector_sbom_exports", "sbom_ai_packages", "latent_ai_permissions", "simulated_ai_permissions",
                      "ssm_ai_packages", "secret_names", "cost_services", "cost_resources", "cost_exports")


def _build_aws_cross_service(inv: dict[str, Any], aws_data: dict[str, Any]) -> AWSCrossServicePosture:
    cs = inv.get("cross_service") or {}
    logs = aws_data.get("logs") or {}
    lake = logs.get("cloudtrail_lake") or {}
    traces = logs.get("trace_dependencies") or {}
    try:
        from collectors.aws.aws_discovery import uncorrelated_cross_service_resources

        uncorrelated = uncorrelated_cross_service_resources(inv)
    except Exception:  # noqa: BLE001 - posture must still build from older/partial scans
        uncorrelated = []
    rows = {k: list(cs.get(k) or []) for k in _AWS_CROSS_SERVICE}
    # Defence in depth: only names/metadata ever reach the posture, whatever a stored scan contains.
    rows["secret_names"] = [{k: v for k, v in r.items() if k not in ("value", "SecretString", "Value")} | {"value_read": False} for r in rows["secret_names"]]
    extra = {
        "cloudtrail_lake_stores": list(lake.get("event_data_stores") or []),
        "cloudtrail_lake_invocations": list(lake.get("invocations") or [])[:200],
        "trace_dependencies": list(traces.get("dependencies") or [])[:200],
        "non_aws_destinations": list((aws_data.get("network") or {}).get("non_aws_destinations") or [])[:200],
    }
    return AWSCrossServicePosture(
        region_scope=dict(inv.get("region_scope") or {}),
        uncorrelated_ai_resources=uncorrelated,
        ai_spend_14d=round(sum(float(r.get("cost_14d") or 0.0) for r in rows["cost_services"]), 2),
        counts={**{k: len(v) for k, v in rows.items()}, **{k: len(v) for k, v in extra.items()}, "uncorrelated_ai_resources": len(uncorrelated)},
        **rows, **extra,
    )


def _aws_delta_findings(inv: dict[str, Any], aws_data: dict[str, Any]) -> list[dict[str, Any]]:
    """Advisory findings from the playbook-delta catchers (names/metadata only)."""
    out: list[dict[str, Any]] = []
    cs = inv.get("cross_service") or {}
    scope = inv.get("region_scope") or {}
    if scope.get("skipped_enabled"):
        out.append({"rule": "AWS-SCOPE-01", "severity": "MEDIUM", "title": "Enabled regions not scanned",
                    "resource": ", ".join(scope["skipped_enabled"][:12]), "advisory_only": True,
                    "detail": "account:ListRegions reports enabled (incl. opt-in) regions outside AWS_REGIONS. Set AWS_REGIONS=all to cover them."})
    for s in cs.get("secret_names") or []:
        ext = [p for p in s.get("providers") or [] if p not in ("aws-bedrock",)]
        if ext:
            out.append({"rule": "AWS-SECRET-AI-01", "severity": "MEDIUM", "title": "Third-party AI credential stored (name only)",
                        "resource": f"{s.get('store')}:{s.get('name')}", "advisory_only": True,
                        "detail": f"Secret/parameter NAME indicates {', '.join(ext)} credentials; value was not read."})
    known = {str(c.get("arn") or "") for c in aws_data.get("candidates") or []} | {str(c.get("resource_id") or "") for c in aws_data.get("candidates") or []}
    for svc in cs.get("cost_services") or []:
        svc_res = [r for r in cs.get("cost_resources") or [] if r.get("service") == svc.get("service")]
        attributed = [r for r in svc_res if str(r.get("resource_id") or "") in known]
        if float(svc.get("cost_14d") or 0) > 0 and not attributed:
            out.append({"rule": "AWS-SPEND-AI-01", "severity": "MEDIUM", "title": "AI spend without a discovered AI resource",
                        "resource": str(svc.get("service")), "advisory_only": True,
                        "detail": f"{svc.get('cost_14d')} spent on {svc.get('service')} in 14 days with no matching inventoried workload "
                                  "(stateless API use, untagged or out-of-scope resource)."})
    for p in cs.get("latent_ai_permissions") or []:
        if p.get("wildcard") or p.get("privileged_policies"):
            out.append({"rule": "AWS-IAM-AI-01", "severity": "LOW", "title": "Principal can invoke AI services via broad permissions",
                        "resource": str(p.get("principal_arn")), "advisory_only": True,
                        "detail": "Wildcard or administrator policy implicitly grants Bedrock/SageMaker invocation (latent AI capability)."})
    for sm_ in (inv.get("serverless_ai") or {}).get("state_machines") or []:
        if sm_.get("invokes_ai") and str(sm_.get("logging_level") or "OFF") == "OFF":
            out.append({"rule": "AWS-SFN-AI-01", "severity": "LOW", "title": "AI workflow without execution logging",
                        "resource": str(sm_.get("arn") or sm_.get("name")), "advisory_only": True,
                        "detail": "Step Functions state machine invokes Bedrock/SageMaker but logging is OFF."})
    return out[:200]


def _build_aws_posture(aws_data: dict[str, Any] | None, scored_aws: list[DiscoveredWorkload]) -> AWSPosture:
    if not aws_data:
        return AWSPosture(enabled=False)
    inv = aws_data.get("inventory") or {}
    br = inv.get("bedrock") or {}
    sg = inv.get("sagemaker") or {}
    net = aws_data.get("network") or {}
    comps = net.get("component_states") or {}
    classified = aws_data.get("classified") or {}
    cands_by_id = {c["workload_id"]: c for c in aws_data.get("candidates") or []}

    unknown = []
    for wid, cls in classified.items():
        if cls.get("classification") in ("unknown", "non_ai"):
            c = cands_by_id.get(wid, {})
            unknown.append(
                {
                    "workload_id": wid, "name": c.get("name", ""), "service": c.get("service", ""), "region": c.get("region", ""),
                    "classification": cls.get("classification"), "reason": (cls.get("rationale") or [""])[0],
                }
            )
    agents = list(br.get("agents") or [])
    lambdas = list(inv.get("lambda") or [])
    eps = list(sg.get("endpoints") or [])
    jobs = [*(sg.get("training_jobs") or []), *(sg.get("processing_jobs") or [])]
    assets = list(net.get("assets") or [])
    sv = inv.get("serverless_ai") or {}
    managed = [r for r in inv.get("managed_ai") or [] if not r.get("usage_signal")]

    return AWSPosture(
        enabled=True,
        account_id=str(aws_data.get("account_id") or ""),
        regions=list(aws_data.get("regions") or []),
        auth=dict(aws_data.get("auth") or {}),
        bedrock=AWSBedrockPosture(
            foundation_models_count=len(br.get("foundation_models") or []),
            provisioned_throughputs_count=len(br.get("provisioned_throughputs") or []),
            agents_count=len(agents),
            guardrails_count=len(br.get("guardrails") or []),
            knowledge_bases_count=len(br.get("knowledge_bases") or []),
            agents_with_guardrail_count=sum(1 for a in agents if a.get("has_guardrail")),
            invocation_logging=dict(br.get("invocation_logging") or {}),
            agents=agents,
            guardrails=list(br.get("guardrails") or []),
            knowledge_bases=list(br.get("knowledge_bases") or []),
            provisioned_throughputs=list(br.get("provisioned_throughputs") or []),
            **{k: list(br.get(k) or []) for k in _AWS_BEDROCK_DELTA},
        ),
        sagemaker=AWSSageMakerPosture(
            endpoints_count=len(eps),
            models_count=len(sg.get("models") or []),
            notebooks_count=len(sg.get("notebooks") or []),
            jobs_count=len(jobs),
            endpoints_encrypted_count=sum(1 for e in eps if e.get("encrypted")),
            endpoints=eps, models=list(sg.get("models") or []), notebooks=list(sg.get("notebooks") or []), jobs=jobs,
            pipelines=list(sg.get("pipelines") or []), domains=list(sg.get("domains") or []),
            model_package_groups=list(sg.get("model_package_groups") or []), model_packages=list(sg.get("model_packages") or []),
            monitoring_schedules=list(sg.get("monitoring_schedules") or []), lineage=list(sg.get("lineage") or []),
            **{k: list(sg.get(k) or []) for k in _AWS_SAGEMAKER_DELTA},
        ),
        compute=AWSComputePosture(
            lambda_count=len(lambdas),
            lambda_ai_count=sum(1 for w in scored_aws if w.resource_type == "AWS::Lambda::Function"),
            ec2_count=len(inv.get("ec2") or []),
            ecs_services_count=len(inv.get("ecs") or []),
            eks_clusters_count=len(inv.get("eks") or []),
            lambda_functions=lambdas, ec2_instances=list(inv.get("ec2") or []),
            ecs_services=list(inv.get("ecs") or []), eks_clusters=list(inv.get("eks") or []),
            s3_buckets_count=len(inv.get("s3") or []), s3_buckets=list(inv.get("s3") or []),
            gpu_hosts_count=sum(1 for x in [*(inv.get("ec2") or []), *(sv.get("eks_nodegroups") or []), *(sv.get("batch_compute_environments") or [])] if x.get("gpu")),
            **{k: list(sv.get(k) or []) for k in _AWS_SERVERLESS_DELTA},
        ),
        runtime_network=AWSRuntimeNetworkPosture(
            vpcs_count=int(net.get("vpcs_count") or 0),
            enis_count=len(assets),
            vpc_cidrs=list(net.get("vpc_cidrs") or []),
            cloudtrail=_aws_state(comps.get("cloudtrail")),
            vpc_flow_logs=_aws_state(comps.get("vpc_flow_logs")),
            route53_resolver_logs=_aws_state(comps.get("route53_resolver_logs")),
            network_firewall_logs=_aws_state(comps.get("network_firewall_logs")),
            visibility_status=str(net.get("visibility_status") or "unavailable"),  # type: ignore[arg-type]
            missing_sources=list(net.get("missing_sources") or []),
            eni_correlations=assets[:200],
            destinations=list(net.get("destinations") or [])[:100],
            anomalies=list(net.get("anomalies") or [])[:100],
            correlation_edges=list(net.get("correlation_edges") or [])[:100],
        ),
        agentcore=AWSAgentCorePosture(
            runtimes_count=len(inv.get("agentcore", {}).get("runtimes", [])),
            gateways_count=len(inv.get("agentcore", {}).get("gateways", [])),
            memories_count=len(inv.get("agentcore", {}).get("memories", [])),
            workload_identities_count=len(inv.get("agentcore", {}).get("workload_identities", [])),
            policy_engines_count=len(inv.get("agentcore", {}).get("policy_engines", [])),
            **{k: list(inv.get("agentcore", {}).get(k, [])) for k in ("runtimes", "gateways", "memories", "workload_identities", "policy_engines", *_AWS_AGENTCORE_DELTA)},
        ),
        managed_ai=AWSManagedAIPosture(
            services_count=len(managed),
            by_service=dict(Counter(str(r.get("service")) for r in managed)),
            resources=managed,
            usage_jobs=[r for r in inv.get("managed_ai") or [] if r.get("usage_signal")][:200],
            **{k: list((inv.get("amazon_q") or {}).get(k) or []) for k in _AWS_Q_DELTA},
            **{k: list((inv.get("vector_bi") or {}).get(k) or []) for k in _AWS_VECTOR_BI},
            q_applications=list((inv.get("amazon_q") or {}).get("applications", [])),
            identity_center_instances=list((inv.get("amazon_q") or {}).get("identity_center_instances", [])),
            marketplace=list(inv.get("marketplace") or []),
        ),
        cross_service=_build_aws_cross_service(inv, aws_data),
        enforcement_findings=[*_aws_enforcement_findings(inv, net), *_aws_delta_findings(inv, aws_data), *list(net.get("control_findings") or []),
                              *[{**f, "title": "Telemetry control configured but silent", "resource": f.get("scope", ""), "advisory_only": True}
                                for f in (aws_data.get("integrations") or {}).get("telemetry_findings", []) if f.get("rule", "").endswith("SILENT")]],
        integrations=dict(aws_data.get("integrations") or {}),
        accounts=list(aws_data.get("accounts") or []),
        iac=dict(aws_data.get("iac") or {}),
        metrics=dict(aws_data.get("metrics") or {}),
        insights=dict((aws_data.get("logs") or {}).get("insights") or {}),
        network_controls=dict(net.get("controls") or {}),
        classification_counts=dict(Counter(str(c.get("classification")) for c in classified.values())),
        unknown_workloads=unknown,
        tag_governance=_build_tag_governance_summary(scored_aws),
        audit_feed=list((aws_data.get("logs") or {}).get("audit_events") or [])[:100],
        collector_errors=list(aws_data.get("collector_errors") or []),
    )


def build_posture_summary(
    cfg: Any,
    identity: IdentityVerification,
    workloads: list[DiscoveredWorkload],
    arm_data: dict[str, Any] | None = None,
    app_logs: dict[str, Any] | None = None,
    net_flows: dict[str, Any] | None = None,
    gcp_data: dict[str, Any] | None = None,
    gcp_identity: dict[str, Any] | None = None,
    telemetry_out: list[dict[str, Any]] | None = None,
    repo_scan: dict[str, Any] | None = None,
    eventgrid_events: list[dict[str, Any]] | None = None,
    aws_data: dict[str, Any] | None = None,
    aws_identity: dict[str, Any] | None = None,
) -> PostureSummary:
    """Score all workloads and assemble executive KPIs, framework matrix, and blast-radius graph."""
    ai_accounts = (arm_data or {}).get("ai_accounts") or []
    nsgs = (arm_data or {}).get("nsgs") or []
    aoai_account_name = str(ai_accounts[0].get("name") or "") if ai_accounts else ""
    if not aoai_account_name:
        aoai_account_name = next(
            (w.name for w in workloads if w.workload_kind == "NATIVE_MODEL_SERVICE"),
            "",
        )
    nsg_name = str(nsgs[0].get("name") or "") if nsgs else ""

    ext_domains = get_external_ai_domains()
    scored = [
        evaluate_workload(
            w,
            cfg.resource_group,
            aoai_account_name=aoai_account_name,
            nsg_name=nsg_name,
            ext_domains=ext_domains,
        )
        for w in workloads
    ]
    scored.sort(key=lambda x: x.risk_score, reverse=True)

    # Build Compliance Matrix
    matrix: list[FrameworkControlStatus] = []
    for fw_key, catalog, attr in (
        ("OWASP_ASI", ASI_CATALOG, "owasp_agentic"),
        ("OWASP_LLM", LLM_CATALOG, "owasp_llm"),
        ("MITRE_ATLAS", ATLAS_CATALOG, "mitre_atlas"),
    ):
        for cid, cname in catalog:
            failing = sorted({w.name for w in scored for f in w.findings if not f.passed and cid in getattr(f, attr)})
            failing_set = set(failing)
            passing = [
                w.name
                for w in scored
                if w.name not in failing_set and w.workload_kind not in ("NATIVE_MODEL_SERVICE", "ML_MODEL", "ML_TRAINING_JOB")
            ]
            status = "FAIL" if failing else "PASS"
            matrix.append(
                FrameworkControlStatus(
                    framework=fw_key,
                    control_id=cid,
                    name=cname,
                    failing_workloads=failing,
                    passing_workloads=passing,
                    status=status,
                )
            )

    # Build Blast-Radius Topology Graph
    nodes, edges = _build_topology_graph(cfg, scored, ext_domains=ext_domains)

    total_tokens = sum(w.tokens_in_24h + w.tokens_out_24h for w in scored)
    ext_bytes = sum(f.bytes_tx + f.bytes_rx for w in scored for f in w.network_flows if f.is_external_ai)
    non_service = [w for w in scored if w.workload_kind not in ("NATIVE_MODEL_SERVICE", "ML_MODEL", "ML_TRAINING_JOB")]
    avg_risk = round(sum(w.risk_score for w in scored) / max(len(scored), 1))

    arm_dict = arm_data or {}
    activity_feed, activity_source = _build_activity_feed(arm_dict, app_logs)
    azure_scored = [w for w in scored if w.cloud == "azure"]
    gcp_scored = [w for w in scored if w.cloud == "gcp"]
    gcp_posture = _build_gcp_posture(gcp_data, gcp_scored)
    aws_scored = [w for w in scored if w.cloud == "aws"]
    aws_posture = _build_aws_posture(aws_data, aws_scored)
    clouds_scanned = []
    if arm_data is not None or azure_scored or (not gcp_data and not aws_data):
        clouds_scanned.append("azure")
    if gcp_data is not None:
        clouds_scanned.append("gcp")
    if aws_data is not None:
        clouds_scanned.append("aws")

    cost_mgmt = arm_dict.get("cost_management") or {}
    cost_by_asset: list[dict[str, Any]] = list(cost_mgmt.get("by_asset") or [])
    for rid, centry in (gcp_posture.billing.get("by_resource") or {}).items():
        if isinstance(centry, dict):
            cost_by_asset.append(
                {
                    "resource_id": str(rid),
                    "asset_name": str(rid).rsplit("/", 1)[-1],
                    "resource_group": "",
                    "service_name": str(centry.get("service") or "GCP AI"),
                    "actual_cost_30d": float(centry.get("cost_30d") or 0.0),
                    "currency": str(centry.get("currency") or "USD"),
                    "is_ai_related": True,
                    "source": str(centry.get("source") or "gcp_billing_bq_export"),
                }
            )
    cost_by_asset.sort(key=lambda x: -float(x.get("actual_cost_30d") or 0.0))

    az_spend = cost_mgmt.get("total_ai_spend_30d") if cost_mgmt.get("status") in ("collected", "empty") else (
        cost_mgmt.get("fallback_estimated_ai_spend") if cost_mgmt.get("status") == "degraded" else None
    )
    gcp_spend = gcp_posture.billing.get("total_cost_30d")
    if az_spend is not None or gcp_spend is not None:
        total_actual_cost_30d: float | None = round(float(az_spend or 0.0) + float(gcp_spend or 0.0), 4)
    else:
        total_actual_cost_30d = None

    return PostureSummary(
        scanned_at=datetime.now(timezone.utc).isoformat(),
        subscription_id=cfg.subscription_id,
        resource_group=cfg.resource_group,
        location=cfg.location,
        identity=identity,
        org_risk_score=avg_risk,
        total_workloads=len(scored),
        native_count=sum(1 for w in scored if w.is_native_azure_ai),
        shadow_count=sum(1 for w in scored if w.is_shadow_ai),
        agent_count=sum(1 for w in scored if w.is_agent),
        multi_agent_count=sum(1 for w in scored if w.is_multi_agent),
        safe_count=sum(1 for w in non_service if w.risk_level == "SAFE"),
        risky_count=sum(1 for w in non_service if w.risk_level in ("HIGH", "CRITICAL")),
        total_tokens_24h=total_tokens,
        external_egress_bytes_24h=ext_bytes,
        workloads=scored,
        framework_matrix=matrix,
        graph_nodes=nodes,
        graph_edges=edges,
        foundry_posture=_build_foundry_posture(arm_dict),
        aml_posture=_build_aml_posture(arm_dict),
        cognitive_services_posture=_build_cognitive_services_posture(arm_dict, app_logs),
        policy_compliance=_build_policy_compliance_summary(arm_dict),
        activity_feed=activity_feed,
        activity_feed_source=activity_source,
        tag_governance=_build_tag_governance_summary(azure_scored),
        runtime_network_posture=_build_runtime_network_posture(arm_dict, net_flows, workloads=azure_scored),
        apim_and_acr_posture=_build_gateway_and_registry_posture(arm_dict),
        data_and_secrets_posture=_build_data_and_secrets_posture(arm_dict, app_logs),
        security_ops_posture=_build_security_ops_posture(arm_dict, app_logs, repo_scan, eventgrid_events),
        purview_ai=dict(arm_dict.get("purview_ai") or {}),
        cost_by_asset=cost_by_asset[:50],
        total_actual_cost_30d=total_actual_cost_30d,
        collector_errors=list(arm_dict.get("collector_errors") or []),
        collector_telemetry=list(
            telemetry_out if telemetry_out is not None else (arm_dict.get("collector_telemetry") or [])
        ),
        clouds_scanned=clouds_scanned,
        gcp_identity=gcp_identity or (gcp_posture.auth if gcp_posture.auth else None),
        gcp_posture=gcp_posture,
        aws_identity=aws_identity or (aws_posture.auth if aws_posture.auth else None),
        aws_posture=aws_posture,
    )
