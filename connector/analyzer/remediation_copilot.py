"""
Tier 2 Assisted Remediation Copilot (`connector/analyzer/remediation_copilot.py`).

Keeps unattended scans 100% deterministic (Tier 1) while offering optional, human-reviewed
Tier 2 synthesis (`CLI + Bicep + Python Guardrail`) grounded in live Security Graph
metadata via an isolated inference API key (`REMEDIATION_LLM_API_KEY` or `GROQ_API_KEY`).
The Azure `Reader` Service Principal stays strictly `DataActions: []`.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any

import httpx

from config import load_env
from models import (
    AssistedRemediationRequest,
    AssistedRemediationResponse,
    BenchmarkFinding,
    DiscoveredWorkload,
    PostureSummary,
)
from registry import DEFAULT_COPILOT_ENDPOINT, DEFAULT_COPILOT_MODEL


def _is_gcp_workload(workload: DiscoveredWorkload) -> bool:
    return "gcp_resource" in (workload.raw_evidence or {}) or "googleapis.com/" in workload.resource_type.lower()


def build_security_graph_context(
    summary: PostureSummary,
    workload: DiscoveredWorkload,
    finding: BenchmarkFinding | None,
    control_id: str = "",
) -> dict[str, Any]:
    """Assemble grounded, secret-free Security Graph context for Tier 2 synthesis."""
    is_gcp = _is_gcp_workload(workload)
    gcp_res = workload.raw_evidence.get("gcp_resource") or {}
    arm_compute = workload.raw_evidence.get("arm_compute") or {}
    arm_account = workload.raw_evidence.get("arm_account") or {}
    env_names = list((gcp_res if is_gcp else arm_compute).get("env_var_names") or [])
    ext_flows = [
        {
            "dst_ip": fl.dst_ip,
            "dst_port": fl.dst_port,
            "tls_sni": fl.tls_sni,
            "source_table": fl.source_table,
        }
        for fl in workload.network_flows[:5]
    ]
    return {
        "platform": "gcp" if is_gcp else "azure",
        "subscription_id": summary.subscription_id,
        "resource_group": summary.resource_group,
        "location": summary.location,
        "workload": {
            "id": workload.id,
            "name": workload.name,
            "resource_id": workload.resource_id,
            "resource_type": workload.resource_type,
            "workload_kind": workload.workload_kind,
            "risk_level": workload.risk_level,
            "risk_score": workload.risk_score,
            "models": workload.models,
            "sub_agents": workload.sub_agents,
            "tools_observed": workload.tools_observed,
            "network_egress_hosts": workload.network_egress_hosts,
            "app_insights_enabled": workload.app_insights_enabled,
            "local_auth_enabled": workload.local_auth_enabled,
            "principal_id": gcp_res.get("service_account") if is_gcp else (arm_compute.get("principal_id") or ""),
            "env_var_names": env_names,
            "endpoint": gcp_res.get("endpoint") or gcp_res.get("uri") or "" if is_gcp else (arm_account.get("endpoint") or ""),
            "managed_identity_roles": [r.model_dump() for r in workload.managed_identity_roles],
        },
        "network_flows_sample": ext_flows,
        "control_id": control_id,
        "finding": finding.model_dump() if finding else None,
    }


def _select_finding(
    workload: DiscoveredWorkload,
    rule_id: str,
    control_id: str,
) -> BenchmarkFinding | None:
    if rule_id:
        for f in workload.findings:
            if f.rule_id == rule_id:
                return f
    if control_id:
        for f in workload.findings:
            if not f.passed and (
                control_id in f.owasp_agentic
                or control_id in f.owasp_llm
                or control_id in f.mitre_atlas
            ):
                return f
    for f in workload.findings:
        if not f.passed:
            return f
    return workload.findings[0] if workload.findings else None


def _build_gcp_structured_fallback(
    summary: PostureSummary,
    workload: DiscoveredWorkload,
    finding: BenchmarkFinding | None,
    control_id: str,
    context_keys: list[str],
    note: str = "",
) -> AssistedRemediationResponse:
    """Return GCP-native gcloud + Terraform HCL + Python guardrail fallback artifacts."""
    gcp_res = workload.raw_evidence.get("gcp_resource") or {}
    project_id = str(gcp_res.get("project_id") or summary.subscription_id)
    loc = workload.location or str(gcp_res.get("location") or "us-central1")
    rid = finding.rule_id if finding else ""
    tier1_cli = (finding.remediation_cli if finding else "") or ""
    if tier1_cli.lstrip().startswith(("az ", "aws ")):
        tier1_cli = ""
    if not tier1_cli:
        tier1_cli = f"gcloud asset search-all-resources --scope=projects/{project_id} --query='name:{workload.name}'"
    gcloud_cli = (
        tier1_cli
        if (finding and finding.remediation_kind in ("GCLOUD_CLI", "AZURE_CLI") and not tier1_cli.lstrip().startswith(("az ", "aws ")))
        else (
            f"# App/code guardrail primary; inspect Cloud Run / Vertex config:\n"
            f"gcloud run services describe {workload.name} --region={loc} --project={project_id}"
        )
    )

    if workload.workload_kind == "NATIVE_MODEL_SERVICE":
        hcl_patch = (
            f'resource "google_vertex_ai_endpoint" "{workload.name.replace("-", "_")}" {{\n'
            f'  name         = "{workload.name}"\n'
            f'  display_name = "{workload.name}"\n'
            f'  location     = "{loc}"\n'
            f"  predict_request_response_logging_config {{\n"
            f"    enabled       = true\n"
            f"    sampling_rate = 1.0\n"
            f"  }}\n"
            f"}}"
        )
        code_guardrail = (
            "from google import genai\n"
            "client = genai.Client(vertexai=True, project='"
            + project_id
            + "', location='"
            + loc
            + "')"
        )
    elif rid == "R8-SHADOW-EGRESS":
        hcl_patch = (
            f'resource "google_compute_firewall" "deny_external_ai" {{\n'
            f'  name               = "deny-external-ai"\n'
            f'  network            = "default"\n'
            f'  direction          = "EGRESS"\n'
            f'  destination_ranges = ["0.0.0.0/0"]\n'
            f"  deny {{ protocol = \"tcp\"; ports = [\"443\"] }}\n"
            f"}}"
        )
        code_guardrail = (
            "# Replace external LLM URL with IAM-authenticated Vertex AI\n"
            "ALLOWED_HOSTS = {'" + loc + "-aiplatform.googleapis.com'}\n"
            "if parsed_host not in ALLOWED_HOSTS:\n"
            "    raise PermissionError(f'Blocked unapproved external LLM egress: {parsed_host}')"
        )
    elif rid == "R9-DARK-AI-BLINDSPOT":
        hcl_patch = (
            f"// Remove DISABLE_TELEMETRY on {workload.name} and bind OTel Collector endpoint\n"
            f'env {{ name = "OTEL_EXPORTER_OTLP_ENDPOINT"; value = "https://telemetry.googleapis.com" }}'
        )
        code_guardrail = (
            "from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter\n"
            "provider.add_span_processor(SimpleSpanProcessor(OTLPSpanExporter()))"
        )
    elif rid in ("R4-DEFAULT-SERVICE-ACCOUNT", "R4-UNAUTHENTICATED-INGRESS"):
        hcl_patch = (
            f'resource "google_cloud_run_v2_service" "{workload.name.replace("-", "_")}" {{\n'
            f'  name                 = "{workload.name}"\n'
            f'  location             = "{loc}"\n'
            f'  ingress              = "INGRESS_TRAFFIC_INTERNAL_ONLY"\n'
            f"  invoker_iam_disabled = false\n"
            f'  template {{ service_account = "<dedicated-sa>@{project_id}.iam.gserviceaccount.com" }}\n'
            f"}}"
        )
        code_guardrail = (
            "# Verify caller identity token in Cloud Run handler\n"
            "from google.oauth2 import id_token\n"
            "from google.auth.transport import requests as grequests\n"
            "claims = id_token.verify_oauth2_token(bearer_tok, grequests.Request())"
        )
    elif rid == "R4-SHARED-SERVICE-AGENT":
        hcl_patch = (
            f'resource "google_vertex_ai_reasoning_engine" "{workload.name.replace("-", "_")}" {{\n'
            f'  display_name = "{workload.name}"\n'
            f'  region       = "{loc}"\n'
            f'  spec {{ identity_type = "AGENT_IDENTITY" }}\n'
            f"}}"
        )
        code_guardrail = (
            "# Isolate agent identity per ReasoningEngine (avoid shared service agent)\n"
            "# Configure identityType='AGENT_IDENTITY' or dedicated spec.serviceAccount"
        )
    else:
        hcl_patch = (
            f"// Enforce guardrail env vars & dedicated Service Account on {workload.name}\n"
            f'env {{ name = "ALLOW_SHELL_TOOLS"; value = "false" }}\n'
            f'env {{ name = "MAX_AGENT_ITERATIONS"; value = "4" }}'
        )
        code_guardrail = (
            "# Guardrail pattern for GCP agent runtime & tool calls\n"
            "MAX_STEPS = 4\n"
            "def invoke_tool_guarded(tool_name: str, args: dict, hitl_approved: bool) -> dict:\n"
            "    if tool_name in {'issue_instant_refund', 'send_external_email'} and not hitl_approved:\n"
            "        raise PermissionError('Human-in-the-loop webhook approval required')\n"
            "    if any(k in tool_name for k in ('shell', 'exec', 'sql')):\n"
            "        raise PermissionError('Host/SQL execution tools disabled by policy')\n"
            "    return dispatch(tool_name, args)"
        )

    rationale = (
        f"Advisory remediation tailored to {workload.name} ({workload.workload_kind}, "
        f"{workload.risk_level} {workload.risk_score}/100)"
        + (f" for {finding.rule_id}" if finding else "")
        + ". Suggestions are generated offline from live GCP control-plane/telemetry context and require human review before running."
    )
    if note:
        rationale = f"{rationale} ({note})"

    return AssistedRemediationResponse(
        workload_id=workload.id,
        workload_name=workload.name,
        rule_id=rid,
        control_id=control_id,
        tier="TIER_1_STRUCTURED_FALLBACK",
        model="deterministic-template",
        advisory_only=True,
        requires_human_review=True,
        rationale=rationale,
        azure_cli=gcloud_cli,
        bicep_patch=hcl_patch,
        code_guardrail=code_guardrail,
        gcp_cli=gcloud_cli,
        gcp_policy=hcl_patch,
        verification_step=(
            f"After applying and reviewing changes, run `aispm --platform gcp scan` to confirm {workload.name} risk drops."
        ),
        context_keys_used=context_keys,
    )


def _build_structured_fallback(
    summary: PostureSummary,
    workload: DiscoveredWorkload,
    finding: BenchmarkFinding | None,
    control_id: str,
    context_keys: list[str],
    note: str = "",
) -> AssistedRemediationResponse:
    """Return resource-grounded Tier 1/2 fallback artifacts when LLM synthesis is unavailable."""
    if _is_gcp_workload(workload):
        return _build_gcp_structured_fallback(
            summary,
            workload,
            finding,
            control_id,
            context_keys,
            note=note,
        )
    rg = summary.resource_group
    rid = finding.rule_id if finding else ""
    tier1_cli = (finding.remediation_cli if finding else "") or (
        f"az resource show --ids {workload.resource_id}"
    )
    azure_cli = tier1_cli if (finding and finding.remediation_kind == "AZURE_CLI") else (
        f"# App/code guardrail primary; inspect workload environment & policy:\n"
        f"az containerapp show -n {workload.name} -g {rg} --query properties.template.containers[0].env"
    )

    if workload.workload_kind == "NATIVE_MODEL_SERVICE" or rid == "R4-LOCAL-KEY-AUTH":
        bicep_patch = (
            f"resource aoai 'Microsoft.CognitiveServices/accounts@2024-10-01' = {{\n"
            f"  name: '{workload.name}'\n"
            f"  properties: {{\n"
            f"    disableLocalAuth: true\n"
            f"    publicNetworkAccess: 'Enabled'\n"
            f"  }}\n"
            f"}}"
        )
        code_guardrail = (
            "from azure.identity import DefaultAzureCredential, get_bearer_token_provider\n"
            "from openai import AzureOpenAI\n\n"
            "token_provider = get_bearer_token_provider(\n"
            "    DefaultAzureCredential(), 'https://cognitiveservices.azure.com/.default'\n"
            ")\n"
            "client = AzureOpenAI(azure_ad_token_provider=token_provider, api_version='2024-10-21')"
        )
    elif rid == "R8-SHADOW-EGRESS":
        bicep_patch = (
            f"resource denyExternalAiRule 'Microsoft.Network/networkSecurityGroups/securityRules@2024-01-01' = {{\n"
            f"  name: 'nsg-aispm-workloads/DenyExternalAI'\n"
            f"  properties: {{\n"
            f"    priority: 200\n"
            f"    direction: 'Outbound'\n"
            f"    access: 'Deny'\n"
            f"    protocol: 'Tcp'\n"
            f"    destinationPortRange: '443'\n"
            f"    sourceAddressPrefix: 'VirtualNetwork'\n"
            f"    destinationAddressPrefix: 'Internet'\n"
            f"  }}\n"
            f"}}"
        )
        code_guardrail = (
            "# Replace external SDK base URL with Entra-authenticated Azure OpenAI\n"
            "ALLOWED_HOSTS = {'aoai-aispm-708417.openai.azure.com'}\n"
            "if parsed_host not in ALLOWED_HOSTS:\n"
            "    raise PermissionError(f'Blocked unapproved external LLM egress: {parsed_host}')"
        )
    elif rid == "R9-DARK-AI-BLINDSPOT":
        bicep_patch = (
            f"// Remove DISABLE_APP_INSIGHTS on {workload.name} and bind APPLICATIONINSIGHTS_CONNECTION_STRING\n"
            f"env: [\n"
            f"  {{ name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', secretRef: 'appi-conn-str' }}\n"
            f"]"
        )
        code_guardrail = (
            "from azure.monitor.opentelemetry.exporter import AzureMonitorTraceExporter\n"
            "provider.add_span_processor(SimpleSpanProcessor(AzureMonitorTraceExporter(connection_string=conn_str)))"
        )
    else:
        bicep_patch = (
            f"// Enforce guardrail env vars & scoped identity on {workload.name}\n"
            f"env: [\n"
            f"  {{ name: 'ALLOW_SHELL_TOOLS', value: 'false' }}\n"
            f"  {{ name: 'MAX_AGENT_ITERATIONS', value: '4' }}\n"
            f"]"
        )
        code_guardrail = (
            "# Guardrail pattern for agent runtime & tool calls\n"
            "MAX_STEPS = 4\n"
            "def invoke_tool_guarded(tool_name: str, args: dict, hitl_approved: bool) -> dict:\n"
            "    if tool_name in {'issue_instant_refund', 'send_external_email'} and not hitl_approved:\n"
            "        raise PermissionError('Human-in-the-loop webhook approval required')\n"
            "    if any(k in tool_name for k in ('shell', 'exec', 'sql')):\n"
            "        raise PermissionError('Host/SQL execution tools disabled by policy')\n"
            "    return dispatch(tool_name, args)"
        )

    rationale = (
        f"Advisory remediation tailored to {workload.name} ({workload.workload_kind}, "
        f"{workload.risk_level} {workload.risk_score}/100)"
        + (f" for {finding.rule_id}" if finding else "")
        + ". Suggestions are generated offline from live ARM/telemetry context and require human review before running."
    )
    if note:
        rationale = f"{rationale} ({note})"

    return AssistedRemediationResponse(
        workload_id=workload.id,
        workload_name=workload.name,
        rule_id=rid,
        control_id=control_id,
        tier="TIER_1_STRUCTURED_FALLBACK",
        model="deterministic-template",
        advisory_only=True,
        requires_human_review=True,
        rationale=rationale,
        azure_cli=azure_cli,
        bicep_patch=bicep_patch,
        code_guardrail=code_guardrail,
        verification_step=f"After applying and reviewing changes, trigger `aispm scan` or `Crawl Azure live` to confirm {workload.name} risk drops.",
        context_keys_used=context_keys,
    )


def _extract_json_object(raw_text: str) -> dict[str, Any] | None:
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        parsed = json.loads(cleaned)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", cleaned, re.DOTALL)
        if not m:
            return None
        try:
            parsed = json.loads(m.group(0))
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            return None


def _aws_advisory(summary: PostureSummary, workload: DiscoveredWorkload, finding: BenchmarkFinding | None, control_id: str) -> AssistedRemediationResponse:
    """AWS advisory: deterministic, generated from controls/aws. No LLM call, so no AWS metadata leaves the machine. Never executed."""
    from controls.aws import build_control_plan

    rid = finding.rule_id if finding else ""
    region = str(workload.location or "us-east-1")
    aws_res = (workload.raw_evidence or {}).get("aws_resource") or {}
    plan = build_control_plan(summary)
    items = [i for i in plan["workload_items"] if i["workload_id"] == workload.id and (not rid or i["rule_id"] == rid)]
    doc = {"workload_items": items, "organization_controls": {k: v for k, v in plan["organization"].items() if k in ("scp_bedrock_models", "scp_unapproved_regions", "vpc_endpoint_policy", "guardrail")},
           "needs_configuration": plan["needs_configuration"]}
    raw_cli = (finding.remediation_cli if finding else "") or ""
    if raw_cli.lstrip().startswith(("az ", "gcloud ")):
        raw_cli = ""
    if not raw_cli:
        if rid == "R8-SHADOW-EGRESS":
            sg_ids = aws_res.get("security_group_ids") or []
            sg_target = str(sg_ids[0]) if sg_ids else "<security-group-id>"
            raw_cli = f"aws ec2 revoke-security-group-egress --group-id {sg_target} --protocol tcp --port 443 --cidr 0.0.0.0/0 --region {region}"
        elif rid == "R9-DARK-AI-BLINDSPOT":
            raw_cli = (
                f"aws bedrock put-model-invocation-logging-config --region {region} --logging-config file://logging.json"
                if "bedrock" in str(workload.resource_type or "").lower()
                else f"aws logs create-log-group --log-group-name /aws/ai/{workload.name} --region {region}"
            )
        else:
            raw_cli = f"aws sts get-caller-identity  # inspect {workload.name}"
    return AssistedRemediationResponse(
        workload_id=workload.id, workload_name=workload.name, rule_id=rid, control_id=control_id,
        tier="TIER_1_STRUCTURED_FALLBACK", model="deterministic-aws-controls", advisory_only=True, requires_human_review=True,
        rationale=f"Advisory AWS controls for {workload.name}" + (f" ({rid})" if rid else "") + ". Nothing is executed by this endpoint; execution is a separate opt-in, gated action.",
        aws_cli=raw_cli,
        aws_policy=json.dumps(doc, indent=2),
        verification_step=f"After a human applies and reviews the change, rescan AWS to confirm {workload.name} risk drops.",
        context_keys_used=["workload", "finding", "aws_controls"],
    )


def _gcp_advisory(summary: PostureSummary, workload: DiscoveredWorkload, finding: BenchmarkFinding | None, control_id: str) -> AssistedRemediationResponse:
    """GCP advisory: deterministic, generated from controls/gcp. No LLM call, so no GCP metadata leaves the machine. Never executed."""
    from controls.gcp import build_control_plan

    rid = finding.rule_id if finding else ""
    plan = build_control_plan(summary)
    items = [i for i in plan["workload_items"] if i["workload_id"] == workload.id and (not rid or i["rule_id"] == rid)]
    doc = {"workload_items": items, "organization_controls": {k: v for k, v in plan["organization"].items() if k in ("org_policy_service_usage", "org_policy_locations", "vpc_sc_perimeter", "model_armor_template", "egress")},
           "needs_configuration": plan["needs_configuration"], "unverified": plan["unverified"]}
    pid = str((workload.raw_evidence or {}).get("project_id") or "<project>")
    raw_cli = (finding.remediation_cli if finding else "") or ""
    if raw_cli.lstrip().startswith(("az ", "aws ")):
        raw_cli = ""
    return AssistedRemediationResponse(
        workload_id=workload.id, workload_name=workload.name, rule_id=rid, control_id=control_id,
        tier="TIER_1_STRUCTURED_FALLBACK", model="deterministic-gcp-controls", advisory_only=True, requires_human_review=True,
        rationale=f"Advisory GCP controls for {workload.name}" + (f" ({rid})" if rid else "") + ". Nothing is executed by this endpoint; execution is a separate opt-in, gated action.",
        gcp_cli=raw_cli or f"gcloud projects describe {pid}  # inspect {workload.name}",
        gcp_policy=json.dumps(doc, indent=2),
        verification_step=f"After a human applies and reviews the change, rescan GCP to confirm {workload.name} risk drops.",
        context_keys_used=["workload", "finding", "gcp_controls"],
    )


def synthesize_assisted_remediation(
    summary: PostureSummary,
    req: AssistedRemediationRequest,
) -> AssistedRemediationResponse:
    """Generate Tier 2 context-grounded advisory fixes (CLI + Bicep + Python) for human review."""
    load_env()
    workload = next((w for w in summary.workloads if w.id == req.workload_id), None)
    if workload is None:
        raise ValueError(f"Workload {req.workload_id} not found")

    finding = _select_finding(workload, req.rule_id, req.control_id)
    if str(workload.cloud).lower() == "aws":
        return _aws_advisory(summary, workload, finding, req.control_id)
    # Multi-cloud GCP scans use the controls/gcp advisory; the single-project GCP scan keeps the gcloud/Terraform path below.
    if str(workload.cloud).lower() == "gcp" and "gcp" in (summary.clouds_scanned or []):
        return _gcp_advisory(summary, workload, finding, req.control_id)
    graph_ctx = build_security_graph_context(summary, workload, finding, req.control_id)
    context_keys = list(graph_ctx["workload"].keys())

    api_key = (
        os.getenv("REMEDIATION_LLM_API_KEY", "").strip()
        or os.getenv("GROQ_API_KEY", "").strip()
    )
    if not api_key:
        return _build_structured_fallback(
            summary,
            workload,
            finding,
            req.control_id,
            context_keys,
            note="REMEDIATION_LLM_API_KEY not set; returned structured fallback",
        )

    endpoint = os.getenv("REMEDIATION_LLM_ENDPOINT", DEFAULT_COPILOT_ENDPOINT).strip()
    model = os.getenv("REMEDIATION_LLM_MODEL", DEFAULT_COPILOT_MODEL).strip()

    is_gcp = _is_gcp_workload(workload)
    cloud_label = "GCP" if is_gcp else "Azure"
    iac_label = "Terraform HCL" if is_gcp else "Bicep"
    system_prompt = (
        f"You are a {cloud_label} AI Security Posture Copilot generating Tier 2 advisory remediations "
        f"for {cloud_label} AI workloads. "
        "CRITICAL: Commands are advisory only for a human engineer to review and are NEVER auto-executed. "
        f"Return ONLY valid JSON with exact concise string keys (`<= 6` lines per snippet): "
        f"`rationale`, `azure_cli` (use `{ 'gcloud' if is_gcp else 'az' }` CLI), `bicep_patch` (use {iac_label}), `code_guardrail`, `verification_step`. "
        "Ground every resource name, project/resource group, principal_id, tool name, and external host strictly in the JSON context."
    )

    try:
        resp = httpx.post(
            endpoint,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json={
                "model": model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": json.dumps(graph_ctx)},
                ],
                "response_format": {"type": "json_object"},
                "temperature": 0.1,
                "max_tokens": 2400,
            },
            timeout=15.0,
        )
        resp.raise_for_status()
        body = resp.json()
        msg = ((body.get("choices") or [{}])[0]).get("message") or {}
        content = msg.get("content") or msg.get("reasoning") or ""
        parsed = _extract_json_object(content)
        if not parsed:
            raise ValueError("Copilot response did not contain valid JSON")

        return AssistedRemediationResponse(
            workload_id=workload.id,
            workload_name=workload.name,
            rule_id=finding.rule_id if finding else req.rule_id,
            control_id=req.control_id,
            tier="TIER_2_ASSISTED_COPILOT",
            model=body.get("model") or model,
            advisory_only=True,
            requires_human_review=True,
            rationale=str(parsed.get("rationale") or "").strip(),
            azure_cli=str(parsed.get("azure_cli") or "").strip(),
            bicep_patch=str(parsed.get("bicep_patch") or "").strip(),
            code_guardrail=str(parsed.get("code_guardrail") or "").strip(),
            verification_step=str(parsed.get("verification_step") or "").strip(),
            context_keys_used=context_keys,
        )
    except Exception as exc:
        return _build_structured_fallback(
            summary,
            workload,
            finding,
            req.control_id,
            context_keys,
            note=f"copilot fallback ({type(exc).__name__})",
        )
