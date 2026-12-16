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

from config import ConnectorConfig
from models import (
    BenchmarkFinding,
    DiscoveredWorkload,
    FrameworkControlStatus,
    GraphEdge,
    GraphNode,
    IdentityVerification,
    PostureSummary,
)
from registry import (
    ASI_CATALOG,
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


def evaluate_workload(
    w: DiscoveredWorkload,
    rg: str,
    *,
    aoai_account_name: str = "",
    nsg_name: str = "",
    ext_domains: tuple[str, ...] | None = None,
) -> DiscoveredWorkload:
    """Apply deterministic rules to score a workload and separate indicators vs. observed events."""
    findings: list[BenchmarkFinding] = []
    score = 0

    all_trace_text = " ".join(
        f"{sp.tool_name or ''} {sp.tool_args or ''} {sp.tool_result or ''}"
        for tr in w.traces
        for sp in tr.spans
    )
    all_console_text = " ".join(str(c.get("log", "")) for c in w.raw_evidence.get("console_ai_hits", []))
    combined_text = f"{all_trace_text} {all_console_text}"
    is_gcp = "gcp_resource" in w.raw_evidence or "googleapis.com/" in w.resource_type.lower()
    gcp_res = (w.raw_evidence.get("gcp_resource") or {}) if is_gcp else {}
    arm_compute = w.raw_evidence.get("arm_compute") or {}
    env_var_names = set((gcp_res if is_gcp else arm_compute).get("env_var_names") or [])
    principal_id = str(gcp_res.get("service_account") if is_gcp else arm_compute.get("principal_id") or "")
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
            shield_label = "GCP Model Armor prompt-injection filters" if is_gcp else "Azure Prompt Shields"
            r1_evidence = (
                f"Agent exposes high-impact tools ({', '.join(w.tools_observed)}) on untrusted text paths "
                f"(no override phrase observed in sample; read-only telemetry cannot verify input delimiting or {shield_label})."
            )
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
                remediation_cli=(
                    f"gcloud model-armor templates create strict-guard --location={gcp_loc} --project={gcp_project}"
                    if is_gcp
                    else f"az cognitiveservices account rai-policy create -g {rg} -n {aoai_target} --rai-policy-name StrictShield"
                ),
                finding_type=r1_type,
                remediation_kind="GCLOUD_CLI" if is_gcp else "AZURE_CLI",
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
        else:
            r2_cli = (
                f"az webapp config appsettings set -n {w.name} -g {rg} --settings ALLOW_SHELL_TOOLS=false"
                if is_web_app
                else f"az containerapp update -n {w.name} -g {rg} --set-env-vars ALLOW_SHELL_TOOLS=false"
            )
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
                remediation_kind="GCLOUD_CLI" if is_gcp else "AZURE_CLI",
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
    if priv_roles:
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
    elif w.local_auth_enabled:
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
        gw_hint = "Apigee / Cloud API Gateway quota policy" if is_gcp else "Azure APIM token-rate-limit policy"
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
            else "Enable Presidio or Azure AI Language PII redaction middleware prior to LLM prompt/log emission."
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
        gov_target = "Vertex AI / Cloud Run governance" if is_gcp else "Azure OpenAI governance"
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
        else:
            nsg_target = nsg_name or "<your-nsg-name>"
            dest_prefixes = " ".join(ext_ips[:3]) if ext_ips else "'*'"
            r8_cli = (
                f"az network nsg rule create -g {rg} --nsg-name {nsg_target} -n DenyExternalAI "
                f"--priority 200 --direction Outbound --access Deny --protocol Tcp "
                f"--destination-address-prefixes {dest_prefixes} --destination-port-ranges 443"
            )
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
                remediation_kind="GCLOUD_CLI" if is_gcp else "AZURE_CLI",
                advisory_only=True,
            )
        )

    # R9: Telemetry Blindspot (Verified Missing Instrumentation)
    if not w.app_insights_enabled and w.workload_kind != "NATIVE_MODEL_SERVICE":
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
                remediation_kind="GCLOUD_CLI" if is_gcp else "AZURE_CLI",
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
        ws_meta = w.raw_evidence.get("arm_ml_workspace") or {}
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

    # R10: Baseline Clear Within Observed Scope
    if not findings:
        score = SAFE_BASELINE_SCORE
        cp_label = "GCP control-plane" if is_gcp else "ARM"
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
        add_edge(
            "sub-root",
            w.id,
            ("GCP API" if platform == "gcp" else "ARM") if (w.is_native_azure_ai or w.workload_kind == "NATIVE_MODEL_SERVICE") else ("VPC / App" if platform == "gcp" else "VNet / App"),
            w.risk_score >= 70,
        )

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


def build_posture_summary(
    cfg: Any,
    identity: IdentityVerification,
    workloads: list[DiscoveredWorkload],
    arm_data: dict[str, Any] | None = None,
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
            passing = [w.name for w in scored if w.name not in failing_set and w.workload_kind != "NATIVE_MODEL_SERVICE"]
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
    non_service = [w for w in scored if w.workload_kind != "NATIVE_MODEL_SERVICE"]
    avg_risk = round(sum(w.risk_score for w in scored) / max(len(scored), 1))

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
    )
