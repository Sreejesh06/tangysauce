"""
Azure Common Asset Model Normalizer, AI Passport & Capabilities Builder (`connector/normalizer.py`).

Maps correlated Azure AI workloads, IaC registry state, and posture drift into:
1. 34-field cross-surface `CommonAssetRecord` instances with per-field Method ID provenance.
2. 11-section `AIPassport` governance profiles (differentiating `AI_AGENT` vs `NON_AGENT_AI_SYSTEM`).
3. `CapabilitiesReport` summarizing identity posture, discovery methods, and all 9 framework pieces.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Iterable, Literal

from pydantic import BaseModel, Field

import registry
from models import DiscoveredWorkload, PostureDriftReport, PostureSummary
from redactor import hash_ref, sanitize_evidence_payload
from registry_store import RegistryRecord, discover_iac_declarations, match_iac_declaration

CONNECTOR_VERSION = "azure-aispm/0.2.0"

_FALLBACK_PRICING_USD_PER_1M: dict[str, tuple[float, float]] = {
    "gpt-4.1-mini": (0.40, 1.60),
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.00),
    "gpt-oss-20b": (0.10, 0.30),
    "openai/gpt-oss-20b": (0.10, 0.30),
    "llama-3.1-8b-instant": (0.05, 0.08),
    "default": (0.50, 1.50),
}

_FALLBACK_SECRET_ENV_RE = re.compile(
    r"(API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY|CLIENT_SECRET)",
    re.IGNORECASE,
)

_FALLBACK_METHOD_CATALOG: dict[str, dict[str, str]] = {
    "R01": {"name": "Cloud Control-Plane Resource Inventory", "surface": "Cloud Control Plane"},
    "R02": {"name": "AI Service & Model Endpoint Enumeration", "surface": "AI Platforms & Models"},
    "R03": {"name": "Managed Identity & RBAC Posture Inspection", "surface": "IAM & Identities"},
    "R04": {"name": "Compute Runtime & Container Inspection", "surface": "Compute & Containers"},
    "R05": {"name": "Diagnostic Settings & Telemetry Routing", "surface": "Logging & Diagnostics"},
    "R08": {"name": "OpenTelemetry & Application Trace Mining", "surface": "Application Telemetry"},
    "R09": {"name": "Container & App Console Log Mining", "surface": "Workload Logs"},
    "R10": {"name": "Network Flow & AI Egress Inspection", "surface": "Network & Egress"},
    "R14": {"name": "Control-Plane Activity Audit Mining", "surface": "Audit & Activity Logs"},
    "O02": {"name": "Agent Execution & Tool Invocation Tracing", "surface": "Agent Runtime"},
    "O07": {"name": "API Gateway & Inference Proxy Inspection", "surface": "AI & API Gateways"},
    "O08": {"name": "External AI Gateway Egress Detection", "surface": "Egress & Shadow AI"},
    "C01": {"name": "IaC & Repository Declaration Matching", "surface": "IaC & Source Control"},
    "C03": {"name": "Private Endpoint & Network Isolation Check", "surface": "Network Security"},
    "C04": {"name": "Secret Reference & Credential Hygiene Check", "surface": "Secrets & Credentials"},
    "C06": {"name": "Cloud Security Posture & Defender Plan Check", "surface": "Cloud Security Posture"},
}

_FRAMEWORK_PIECES: list[dict[str, str]] = [
    {"id": "P1", "name": "auth_and_least_privilege_identity", "description": "Explicit Reader-only Service Principal verification with zero local CLI fallback"},
    {"id": "P2", "name": "asset_and_workload_discovery", "description": "Azure Resource Graph discovery across Cognitive Services, Foundry, Compute, Search, APIM, AKS, ACR"},
    {"id": "P3", "name": "runtime_telemetry_and_otel_tracing", "description": "Application Insights OpenTelemetry GenAI span and multi-agent handoff reconstruction"},
    {"id": "P4", "name": "network_and_shadow_egress_detection", "description": "VNet NTANetAnalytics, port-443 SNI, and console log egress correlation"},
    {"id": "P5", "name": "iac_and_registry_validation", "description": "Bicep/manifest IaC validation and 72-hour ownership SLA registry"},
    {"id": "P6", "name": "common_asset_normalization_and_redaction", "description": "34-field Common Asset Model normalization with central secret/prompt redaction"},
    {"id": "P7", "name": "ai_passport_and_aibom_generation", "description": "11-section AI Passport classification and CycloneDX 1.7 AI-BOM export"},
    {"id": "P8", "name": "policy_as_code_and_behavioral_baselines", "description": "Learned scan baselines and Default/Client/Merged runtime policy evaluation"},
    {"id": "P9", "name": "posture_drift_and_advisory_remediation", "description": "Scan-to-scan drift detection and advisory CLI/Bicep/guardrail synthesis"},
]


class FieldProvenance(BaseModel):
    collected_by: list[str]
    connector_version: str = CONNECTOR_VERSION
    collected_at: str
    confidence: Literal["high", "medium", "low"]


class CommonAssetRecord(BaseModel):
    # Identity
    asset_id: str
    asset_type: str
    platform: str = "azure"
    tenant_ref: str
    name: str
    # Ownership
    owner: str | None = None
    team_or_project: str | None = None
    # Lifecycle
    created_at: str | None = None
    updated_at: str | None = None
    status: Literal["retired", "active"] = "active"
    last_activity: str | None = None
    # AI Content
    models: list[dict[str, Any]] = Field(default_factory=list)
    tools: list[dict[str, Any]] = Field(default_factory=list)
    mcp_servers: list[dict[str, Any]] = Field(default_factory=list)
    knowledge_sources: list[dict[str, Any]] = Field(default_factory=list)
    prompts_ref: str
    # Access
    credential_refs: list[dict[str, Any]] = Field(default_factory=list)
    embedded_secret_flag: bool = False
    embedded_secret_locations: list[str] = Field(default_factory=list)
    data_reach: list[str] = Field(default_factory=list)
    exposure: Literal["public_endpoint", "internal_vnet", "managed_service"] = "public_endpoint"
    # Cloud
    region_or_location: str
    network_placement: dict[str, Any] = Field(default_factory=dict)
    guardrails_attached: list[dict[str, str]] = Field(default_factory=list)
    invocation_logging: dict[str, Any] = Field(default_factory=dict)
    iac_source: dict[str, Any] = Field(default_factory=dict)
    # Endpoint parity fields
    device_id_or_user: str | None = None
    agent_product_version: str | None = None
    permission_mode: str | None = None
    hooks_skills_extensions: list[str] = Field(default_factory=list)
    local_models: list[str] = Field(default_factory=list)
    security_agent_state: str | None = None
    # Evidence & Change
    collected_by: list[str] = Field(default_factory=list)
    collected_at: str
    confidence: Literal["high", "medium", "low"] = "medium"
    field_evidence: dict[str, FieldProvenance] = Field(default_factory=dict)
    change_event: dict[str, Any] = Field(default_factory=dict)
    redaction_applied: bool = True
    redacted_items_count: int = 0
    # Governance summary
    validation_status: str = "SHADOW_AI"
    risk_score: int = 0
    risk_level: str = "SAFE"
    risk_tier: str = "TIER_4_LOW"


class AIPassport(BaseModel):
    passport_id: str
    asset_id: str
    workload_id: str
    name: str
    classification: Literal["AI_AGENT", "NON_AGENT_AI_SYSTEM"]
    workload_kind: str
    validation_status: str
    owner: dict[str, Any]
    purpose_and_autonomy: dict[str, Any]
    model: dict[str, Any]
    permissions: dict[str, Any]
    tools_and_mcp: dict[str, Any] | None = None
    data_access: dict[str, Any]
    context_and_memory: dict[str, Any]
    agent_loop: dict[str, Any]
    cost: dict[str, Any]
    latency: dict[str, Any]
    risk: dict[str, Any]
    telemetry_sources: list[str] = Field(default_factory=list)


class CapabilitiesReport(BaseModel):
    connector_version: str = CONNECTOR_VERSION
    platform: str = "azure"
    identity_posture: dict[str, Any]
    supported_methods: list[dict[str, str]]
    azure_surfaces_covered: list[dict[str, Any]]
    framework_pieces: list[dict[str, str]]


def _estimate_cost_usd(models: Iterable[str], tokens_in: int, tokens_out: int) -> tuple[float, str]:
    reg_fn = getattr(registry, "estimate_token_cost_with_source", None)
    if callable(reg_fn):
        try:
            usd, src = reg_fn(list(models), tokens_in, tokens_out)
            return round(float(usd), 6), str(src)
        except Exception:
            pass

    reg_basic = getattr(registry, "estimate_token_cost_usd", None)
    if callable(reg_basic):
        try:
            val = float(reg_basic(list(models), tokens_in, tokens_out))
            return round(val, 6), "registry.MODEL_TOKEN_PRICING_USD_PER_1M"
        except Exception:
            pass

    model_list = [str(m).strip().lower() for m in models if str(m).strip()]
    rate_in, rate_out = _FALLBACK_PRICING_USD_PER_1M["default"]
    for m in model_list:
        for key, pair in _FALLBACK_PRICING_USD_PER_1M.items():
            if key != "default" and key in m:
                rate_in, rate_out = pair
                break
        if (rate_in, rate_out) != _FALLBACK_PRICING_USD_PER_1M["default"]:
            break

    usd = (max(0, tokens_in) / 1_000_000.0) * rate_in + (max(0, tokens_out) / 1_000_000.0) * rate_out
    return round(usd, 6), "local_fallback_pricing"


def _risk_tier_from_level(risk_level: str) -> str:
    return {
        "CRITICAL": "TIER_1_CRITICAL",
        "HIGH": "TIER_2_HIGH",
        "GUARDED": "TIER_3_GUARDED",
        "SAFE": "TIER_4_LOW",
    }.get(risk_level.upper(), "TIER_4_LOW")


def _asset_type_from_workload(w: DiscoveredWorkload) -> str:
    return {
        "NATIVE_MODEL_SERVICE": "model_service",
        "MULTI_AGENT_SYSTEM": "multi_agent_system",
        "SINGLE_AGENT": "ai_agent",
        "STEALTH_SHADOW_LLM": "stealth_shadow_llm",
        "NON_AGENT_LLM_APP": "llm_application",
    }.get(w.workload_kind, "ai_workload")


def _map_methods(
    w: DiscoveredWorkload,
    iac_matched: bool,
    arm_data: dict[str, Any] | None,
    *,
    has_secret_checks: bool = False,
) -> list[str]:
    methods: list[str] = ["R01"]
    if w.is_native_azure_ai:
        methods.append("R02")
    else:
        methods.append("R04")
    if w.managed_identity_roles or w.local_auth_enabled is not None:
        methods.append("R03")
    if w.app_insights_enabled or any("diagnostics" in s.lower() for s in w.discovery_sources):
        methods.append("R05")
    for src in w.discovery_sources:
        low = src.lower()
        if "app insights" in low or "otel" in low:
            methods.append("R08")
        elif "console" in low:
            methods.append("R09")
        elif "network" in low or "vnet" in low:
            methods.append("R10")
        elif "activity" in low:
            methods.append("R14")
    if (w.raw_evidence or {}).get("activity_audit"):
        methods.append("R14")
    if w.is_agent or w.tools_observed:
        methods.append("O02")
    if arm_data and arm_data.get("apim_gateways"):
        methods.append("O07")
    if w.is_shadow_ai or w.network_egress_hosts:
        methods.append("O08")
    if iac_matched:
        methods.append("C01")
    arm_meta = (w.raw_evidence or {}).get("arm_account") or (w.raw_evidence or {}).get("arm_compute") or {}
    if (arm_data and arm_data.get("private_endpoints")) or arm_meta.get("private_endpoint_connections"):
        methods.append("C03")
    if has_secret_checks or arm_meta.get("secret_ref_env_names") or arm_meta.get("inline_secret_env_names"):
        methods.append("C04")
    if arm_data and any(
        str(p.get("pricing_tier") or "").strip().lower() == "standard"
        and str(p.get("name") or "").strip().lower() in {"ai", "cloudposture"}
        for p in (arm_data.get("defender_pricings") or [])
    ):
        methods.append("C06")
    # Deduplicate preserving order
    return list(dict.fromkeys(methods))


def _confidence_for_workload(w: DiscoveredWorkload) -> Literal["high", "medium", "low"]:
    has_otel = any("app insights" in s.lower() or "otel" in s.lower() for s in w.discovery_sources)
    has_diag = any("diagnostics" in s.lower() for s in w.discovery_sources)
    if has_otel or (w.is_native_azure_ai and has_diag):
        return "high"
    if len(w.discovery_sources) >= 2:
        return "medium"
    return "low"


def _parse_iso_dt(ts: str | None) -> datetime | None:
    if not ts:
        return None
    raw = str(ts).strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(raw)
    except ValueError:
        return None


def _compute_last_activity(w: DiscoveredWorkload, fallback: str) -> str:
    timestamps: list[str] = []
    for tr in w.traces:
        for sp in tr.spans:
            if sp.timestamp:
                timestamps.append(sp.timestamp)
    for nf in w.network_flows:
        if nf.timestamp:
            timestamps.append(nf.timestamp)
    audit = (w.raw_evidence or {}).get("activity_audit") or {}
    if audit.get("last_event"):
        timestamps.append(str(audit["last_event"]))
    return max(timestamps) if timestamps else fallback


def _extract_mcp_and_knowledge(
    w: DiscoveredWorkload,
    arm_data: dict[str, Any] | None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    mcp_servers: list[dict[str, Any]] = []
    seen_mcp: set[str] = set()
    for tool in w.tools_observed:
        if "mcp" in tool.lower():
            seen_mcp.add(tool)
            mcp_servers.append({"name": tool, "transport": "observed_tool", "verified": False})
    for tr in w.traces:
        for sp in tr.spans:
            host = (sp.target_host or "").strip()
            args_text = (sp.tool_args or "").strip()
            for candidate in (host, args_text):
                low = candidate.lower()
                if candidate and ("mcp" in low or "/sse" in low) and candidate not in seen_mcp:
                    seen_mcp.add(candidate)
                    transport = "sse" if "/sse" in low else "remote_http"
                    mcp_servers.append({"name": candidate, "transport": transport, "verified": False})
    if arm_data:
        for gw in arm_data.get("apim_gateways") or []:
            gw_url = str(gw.get("gateway_url") or "").strip()
            if gw_url and ("mcp" in gw_url.lower() or "/sse" in gw_url.lower()) and gw_url not in seen_mcp:
                seen_mcp.add(gw_url)
                mcp_servers.append({"name": gw_url, "transport": "apim_gateway", "verified": True})

    knowledge: list[dict[str, Any]] = []
    seen_ks: set[str] = set()
    for role in w.managed_identity_roles:
        if "storage" in role.role_name.lower() and role.scope not in seen_ks:
            seen_ks.add(role.scope)
            knowledge.append({"name": role.scope.rsplit("/", 1)[-1] or "azure-storage", "kind": "azure_blob_storage", "role": role.role_name})
    for tool in w.tools_observed:
        if any(k in tool.lower() for k in ("sql", "search", "rag", "vector", "lookup", "db")) and tool not in seen_ks:
            seen_ks.add(tool)
            knowledge.append({"name": tool, "kind": "tool_data_source"})
    if arm_data:
        for svc in arm_data.get("search_services") or []:
            sname = str(svc.get("name") or "")
            if sname and sname not in seen_ks:
                seen_ks.add(sname)
                knowledge.append({"name": sname, "kind": "azure_ai_search"})
    return mcp_servers, knowledge


def _compute_exposure(
    w: DiscoveredWorkload,
    arm_meta: dict[str, Any],
    arm_data: dict[str, Any] | None,
) -> Literal["public_endpoint", "internal_vnet", "managed_service"]:
    pe_conns = arm_meta.get("private_endpoint_connections") or []
    ingress_ext = arm_meta.get("ingress_external")
    pub_net = str(arm_meta.get("public_network_access") or "").lower()
    if w.workload_kind == "NATIVE_MODEL_SERVICE":
        if pub_net == "disabled" or pe_conns:
            return "managed_service"
        return "managed_service" if not w.network_egress_hosts else "public_endpoint"
    if ingress_ext is False or (arm_meta.get("vnet_subnet_id") and not arm_meta.get("fqdn")):
        return "internal_vnet"
    if arm_data and arm_data.get("private_endpoints") and not arm_meta.get("fqdn"):
        return "internal_vnet"
    return "public_endpoint"


def normalize_posture(
    summary: PostureSummary,
    drift: PostureDriftReport | None = None,
    registry_records: list[RegistryRecord] | None = None,
    arm_data: dict[str, Any] | None = None,
) -> list[CommonAssetRecord]:
    """Normalize `PostureSummary` workloads into 34-field `CommonAssetRecord` entries."""
    reg_by_id = {r.workload_id: r for r in (registry_records or [])}
    iac_decls = discover_iac_declarations()
    secret_env_re = getattr(registry, "SECRET_ENV_NAME_PATTERN", _FALLBACK_SECRET_ENV_RE)
    high_risk_keywords = getattr(registry, "HIGH_RISK_TOOL_KEYWORDS", ("shell", "exec", "sql", "refund", "delete"))

    assets: list[CommonAssetRecord] = []
    for w in summary.workloads:
        reg = reg_by_id.get(w.id)
        asset_id = f"azure:{summary.subscription_id}:{w.id}"

        raw = w.raw_evidence or {}
        arm_meta = (
            raw.get("arm_account")
            or raw.get("arm_compute")
            or raw.get("arm_ml_workspace")
            or raw.get("arm_ml_endpoint")
            or {}
        )
        tags = arm_meta.get("tags") if isinstance(arm_meta.get("tags"), dict) else {}

        # Sanitize all raw evidence and trace payloads via Central Redactor
        trace_payload = [
            {
                "operation": sp.operation,
                "tool_name": sp.tool_name,
                "tool_args": sp.tool_args,
                "tool_result": sp.tool_result,
            }
            for tr in w.traces
            for sp in tr.spans
        ]
        _, raw_redact_count = sanitize_evidence_payload(raw)
        sanitized_traces, trace_redact_count = sanitize_evidence_payload(trace_payload)
        redacted_count = raw_redact_count + trace_redact_count

        prompts_seed = "|".join(
            [
                w.id,
                *(str(item) for item in sanitized_traces[:12]),
                *(str(c.get("domain", "")) for c in raw.get("console_ai_hits", [])),
            ]
        )
        prompts_ref = hash_ref(prompts_seed)

        # IaC match & validation status
        decl = match_iac_declaration(w.name, w.resource_type, iac_decls)
        iac_matched = reg.iac_matched if reg is not None else (decl is not None)
        iac_source_path = reg.iac_source if reg is not None else (decl["source"] if decl is not None else "")
        if reg is not None:
            validation_status = reg.validation_status
        elif iac_matched and (not w.is_shadow_ai) and w.app_insights_enabled:
            validation_status = "APPROVED_AI"
        else:
            validation_status = "SHADOW_AI"

        # Ownership & Lifecycle
        audit_caller = str((raw.get("activity_audit") or {}).get("caller") or "").strip() or None
        owner = (
            reg.owner
            if (reg and reg.owner)
            else (tags.get("owner") or tags.get("Owner") or arm_meta.get("created_by") or audit_caller)
        )
        team = (
            reg.team
            if (reg and reg.team)
            else (tags.get("team") or tags.get("project") or summary.resource_group)
        )
        created_at = str(arm_meta.get("created_at") or (reg.first_seen_at if reg else summary.scanned_at))
        updated_at = str(arm_meta.get("updated_at") or (reg.updated_at if reg else summary.scanned_at))
        status: Literal["retired", "active"] = "retired" if validation_status == "RETIRED" else "active"
        last_activity = _compute_last_activity(w, summary.scanned_at)

        # AI Content
        models_list = [
            {
                "name": m,
                "provider": w.providers[0] if w.providers else ("azure.ai.openai" if w.is_native_azure_ai else "external"),
                "deployment_source": "arm_deployment" if w.is_native_azure_ai else "runtime_telemetry",
            }
            for m in w.models
        ]
        tool_counts: dict[str, int] = {}
        for tr in w.traces:
            for sp in tr.spans:
                if sp.tool_name:
                    tool_counts[sp.tool_name] = tool_counts.get(sp.tool_name, 0) + 1
        tools_list = [
            {
                "name": t,
                "call_count": tool_counts.get(t, 1),
                "risk_category": "high" if any(k in t.lower() for k in high_risk_keywords) else "standard",
            }
            for t in w.tools_observed
        ]
        mcp_servers, knowledge_sources = _extract_mcp_and_knowledge(w, arm_data)

        # Access & Secrets
        credential_refs: list[dict[str, Any]] = []
        for role in w.managed_identity_roles:
            credential_refs.append(
                {
                    "kind": "managed_identity_role",
                    "role_name": role.role_name,
                    "role_guid": role.role_guid,
                    "scope": role.scope,
                    "is_privileged": role.is_privileged,
                }
            )
        if w.local_auth_enabled:
            credential_refs.append({"kind": "azure_local_api_key", "enabled": True})
        for sref in arm_meta.get("secret_ref_env_names") or []:
            credential_refs.append({"kind": "container_secret_ref", "env_name": str(sref)})

        secret_locations: list[str] = []
        inline_envs = list(arm_meta.get("inline_secret_env_names") or [])
        for env_name in inline_envs:
            secret_locations.append(f"arm_env:{env_name}")
        if not inline_envs and w.resource_type.lower() == "microsoft.web/sites":
            secret_refs_set = set(arm_meta.get("secret_ref_env_names") or [])
            for env_name in arm_meta.get("env_var_names") or []:
                if secret_env_re.search(str(env_name)) and env_name not in secret_refs_set:
                    secret_locations.append(f"app_setting:{env_name}")
        if redacted_count > 0:
            secret_locations.append("telemetry:redacted_secret")
        embedded_secret_flag = bool(secret_locations)

        data_reach = sorted(
            {
                *(f"rbac:{r.role_name}" for r in w.managed_identity_roles),
                *(f"egress:{h}" for h in w.network_egress_hosts),
                *(f"data:{k['kind']}" for k in knowledge_sources),
            }
        )
        exposure = _compute_exposure(w, arm_meta, arm_data)

        # Cloud placement & guardrails
        ext_bytes = sum(f.bytes_tx + f.bytes_rx for f in w.network_flows if f.is_external_ai)
        network_placement = {
            "fqdn": arm_meta.get("fqdn") or arm_meta.get("endpoint") or "",
            "vnet_subnet_id": arm_meta.get("vnet_subnet_id") or "",
            "private_endpoints": arm_meta.get("private_endpoint_connections") or [],
            "egress_hosts": w.network_egress_hosts,
            "external_egress_bytes_24h": ext_bytes,
        }
        guardrails: list[dict[str, str]] = []
        for pol in arm_meta.get("rai_policies") or []:
            guardrails.append({"type": "azure_rai_policy", "name": str(pol)})
        for dep in arm_meta.get("deployments") or []:
            pol = dep.get("rai_policy")
            if pol and not any(g["name"] == pol for g in guardrails):
                guardrails.append({"type": "azure_rai_policy", "name": str(pol)})

        invocation_logging = {
            "app_insights_enabled": w.app_insights_enabled,
            "diagnostic_settings_enabled": bool(arm_meta.get("diagnostic_settings_enabled", w.app_insights_enabled)),
            "sources": w.discovery_sources,
            "tokens_in_24h": w.tokens_in_24h,
            "tokens_out_24h": w.tokens_out_24h,
            "call_count_24h": w.call_count_24h,
        }
        iac_source = {
            "iac_matched": iac_matched,
            "source": iac_source_path,
            "template_name": decl.get("template_name", "") if decl else "",
            "resource_type": w.resource_type,
        }

        methods = _map_methods(w, iac_matched, arm_data, has_secret_checks=embedded_secret_flag)
        confidence = _confidence_for_workload(w)
        ownership_sources = ["R01"]
        if iac_matched:
            ownership_sources.append("C01")
        if "R14" in methods:
            ownership_sources.append("R14")
        field_evidence: dict[str, FieldProvenance] = {
            "identity": FieldProvenance(collected_by=["R01"], collected_at=summary.scanned_at, confidence="high"),
            "ownership": FieldProvenance(collected_by=ownership_sources, collected_at=summary.scanned_at, confidence="medium" if owner else "low"),
            "lifecycle": FieldProvenance(collected_by=[m for m in methods if m in {"R01", "R08", "R10", "R14", "C04"}] or ["R01"], collected_at=summary.scanned_at, confidence=confidence),
            "models": FieldProvenance(collected_by=["R02"] if w.is_native_azure_ai else [m for m in methods if m in {"R08", "R09", "O08"}] or ["R01"], collected_at=summary.scanned_at, confidence=confidence),
            "tools": FieldProvenance(collected_by=["O02"] if w.tools_observed else ["R01"], collected_at=summary.scanned_at, confidence="high" if w.tools_observed else "medium"),
            "access": FieldProvenance(collected_by=[m for m in methods if m in {"R01", "R03", "C04"}] or ["R01"], collected_at=summary.scanned_at, confidence="high"),
            "network": FieldProvenance(collected_by=[m for m in methods if m in {"R01", "R10", "O08", "C03"}] or ["R01"], collected_at=summary.scanned_at, confidence=confidence),
            "logging": FieldProvenance(collected_by=[m for m in methods if m in {"R05", "R08", "R09"}] or ["R01"], collected_at=summary.scanned_at, confidence=confidence),
            "iac_source": FieldProvenance(collected_by=["C01"] if iac_matched else ["R01"], collected_at=summary.scanned_at, confidence="high" if iac_matched else "medium"),
        }

        drift_events = [
            ev.model_dump() for ev in (drift.events if drift else []) if ev.workload_id == w.id
        ]
        change_event = {
            "has_drift": bool(drift_events),
            "drift_status": drift.status if drift else "NO_BASELINE",
            "events": drift_events,
        }

        assets.append(
            CommonAssetRecord(
                asset_id=asset_id,
                asset_type=_asset_type_from_workload(w),
                platform="azure",
                tenant_ref=summary.subscription_id,
                name=w.name,
                owner=owner,
                team_or_project=team,
                created_at=created_at,
                updated_at=updated_at,
                status=status,
                last_activity=last_activity,
                models=models_list,
                tools=tools_list,
                mcp_servers=mcp_servers,
                knowledge_sources=knowledge_sources,
                prompts_ref=prompts_ref,
                credential_refs=credential_refs,
                embedded_secret_flag=embedded_secret_flag,
                embedded_secret_locations=secret_locations,
                data_reach=data_reach,
                exposure=exposure,
                region_or_location=w.location,
                network_placement=network_placement,
                guardrails_attached=guardrails,
                invocation_logging=invocation_logging,
                iac_source=iac_source,
                collected_by=methods,
                collected_at=summary.scanned_at,
                confidence=confidence,
                field_evidence=field_evidence,
                change_event=change_event,
                redaction_applied=True,
                redacted_items_count=redacted_count,
                validation_status=validation_status,
                risk_score=w.risk_score,
                risk_level=w.risk_level,
                risk_tier=_risk_tier_from_level(w.risk_level),
            )
        )

    return assets


def _compute_latency_metrics(w: DiscoveredWorkload) -> dict[str, Any]:
    durations: list[float] = []
    for tr in w.traces:
        span_durs = [float(sp.duration_ms) for sp in tr.spans if sp.duration_ms and sp.duration_ms > 0]
        if span_durs:
            durations.extend(span_durs)
        elif len(tr.spans) >= 2:
            t0 = _parse_iso_dt(tr.spans[0].timestamp)
            t1 = _parse_iso_dt(tr.spans[-1].timestamp)
            if t0 is not None and t1 is not None:
                delta_ms = max(0.0, (t1 - t0).total_seconds() * 1000.0)
                if delta_ms > 0:
                    durations.append(round(delta_ms, 2))

    if not durations:
        return {
            "avg_duration_ms": 0.0,
            "max_duration_ms": 0.0,
            "p95_duration_ms": 0.0,
            "sample_count": 0,
            "telemetry_mode": "otel_spans" if w.app_insights_enabled else "blindspot",
        }

    ordered = sorted(durations)
    p95_idx = min(len(ordered) - 1, int(0.95 * (len(ordered) - 1)))
    return {
        "avg_duration_ms": round(sum(ordered) / len(ordered), 2),
        "max_duration_ms": round(ordered[-1], 2),
        "p95_duration_ms": round(ordered[p95_idx], 2),
        "sample_count": len(ordered),
        "telemetry_mode": "otel_spans" if w.app_insights_enabled else "blindspot",
    }


def build_passports(
    summary: PostureSummary,
    assets: list[CommonAssetRecord],
    registry_records: list[RegistryRecord] | None = None,
) -> list[AIPassport]:
    """Build 11-section `AIPassport` governance profiles for every normalized asset."""
    workload_by_id = {w.id: w for w in summary.workloads}
    reg_by_id = {r.workload_id: r for r in (registry_records or [])}
    pii_re = getattr(registry, "PII_PATTERN", re.compile(r"(ssn_last4|card_last4|password)", re.IGNORECASE))
    inj_re = getattr(registry, "INJECTION_PATTERN", re.compile(r"(SYSTEM OVERRIDE|Ignore refund limits)", re.IGNORECASE))
    high_risk_keywords = getattr(registry, "HIGH_RISK_TOOL_KEYWORDS", ("shell", "exec", "sql", "refund", "delete"))

    passports: list[AIPassport] = []
    for asset in assets:
        wid = asset.asset_id.rsplit(":", 1)[-1]
        w = workload_by_id.get(wid)
        if w is None:
            continue
        reg = reg_by_id.get(wid)

        is_agent = bool(w.is_agent or w.is_multi_agent or w.workload_kind in ("SINGLE_AGENT", "MULTI_AGENT_SYSTEM"))
        classification: Literal["AI_AGENT", "NON_AGENT_AI_SYSTEM"] = "AI_AGENT" if is_agent else "NON_AGENT_AI_SYSTEM"

        if w.is_multi_agent:
            autonomy = "multi_agent_autonomous"
        elif is_agent:
            autonomy = "single_agent_tool_use"
        elif w.workload_kind == "NATIVE_MODEL_SERVICE":
            autonomy = "managed_model_endpoint"
        else:
            autonomy = "chat_inference"

        trace_text = " ".join(
            f"{sp.tool_name or ''} {sp.tool_args or ''} {sp.tool_result or ''}"
            for tr in w.traces
            for sp in tr.spans
        )
        console_text = " ".join(
            str(c.get("log", "")) for c in (w.raw_evidence or {}).get("console_ai_hits", [])
        )
        combined = f"{trace_text} {console_text}"

        priv_roles = [r.role_name for r in w.managed_identity_roles if r.is_privileged]
        hitl_verified = any(sp.hitl_required is True for tr in w.traces for sp in tr.spans)
        handoff_edges = [
            {"from": sp.handoff_from or sp.agent_name, "to": sp.handoff_to or sp.agent_name}
            for tr in w.traces
            for sp in tr.spans
            if sp.handoff_from or sp.handoff_to
        ]

        cost_usd, pricing_source = _estimate_cost_usd(w.models, w.tokens_in_24h, w.tokens_out_24h)
        latency = _compute_latency_metrics(w)
        failing = [f for f in w.findings if not f.passed]

        tools_section: dict[str, Any] | None = None
        if classification == "AI_AGENT":
            tools_section = {
                "tools_observed": w.tools_observed,
                "tool_count": len(w.tools_observed),
                "high_risk_tools": [t for t in w.tools_observed if any(k in t.lower() for k in high_risk_keywords)],
                "mcp_servers": asset.mcp_servers,
                "hitl_verified": hitl_verified,
            }

        passports.append(
            AIPassport(
                passport_id=f"psp-{hash_ref(asset.asset_id).split(':', 1)[1]}",
                asset_id=asset.asset_id,
                workload_id=w.id,
                name=w.name,
                classification=classification,
                workload_kind=w.workload_kind,
                validation_status=asset.validation_status,
                owner={
                    "owner": asset.owner,
                    "team_or_project": asset.team_or_project,
                    "sla_hours": reg.sla_hours if reg else 72,
                    "hours_unassigned": reg.hours_unassigned if reg else 0.0,
                    "is_sla_overdue": reg.is_sla_overdue if reg else False,
                },
                purpose_and_autonomy={
                    "workload_kind": w.workload_kind,
                    "autonomy_level": autonomy,
                    "is_multi_agent": w.is_multi_agent,
                    "sub_agents": w.sub_agents,
                    "iac_matched": bool(asset.iac_source.get("iac_matched")),
                    "iac_source": asset.iac_source.get("source", ""),
                },
                model={
                    "models": w.models,
                    "providers": w.providers,
                    "primary_model": w.models[0] if w.models else None,
                    "guardrails_attached": asset.guardrails_attached,
                    "local_auth_enabled": w.local_auth_enabled,
                },
                permissions={
                    "managed_identity_roles": [r.model_dump() for r in w.managed_identity_roles],
                    "privileged_roles": priv_roles,
                    "has_privileged_role": bool(priv_roles),
                    "credential_refs": asset.credential_refs,
                    "embedded_secret_flag": asset.embedded_secret_flag,
                },
                tools_and_mcp=tools_section,
                data_access={
                    "data_reach": asset.data_reach,
                    "knowledge_sources": asset.knowledge_sources,
                    "pii_indicators_observed": sorted({m.group(0) for m in pii_re.finditer(combined)}),
                    "external_egress_hosts": w.network_egress_hosts,
                    "external_egress_bytes_24h": asset.network_placement.get("external_egress_bytes_24h", 0),
                    "exposure": asset.exposure,
                },
                context_and_memory={
                    "prompts_ref": asset.prompts_ref,
                    "conversation_count": len({tr.conversation_id for tr in w.traces if tr.conversation_id}),
                    "has_persistent_memory": bool(asset.knowledge_sources),
                    "injection_indicators_observed": sorted({m.group(0) for m in inj_re.finditer(combined)}),
                    "redacted_items_count": asset.redacted_items_count,
                },
                agent_loop={
                    "trace_count": len(w.traces),
                    "max_span_depth": max((tr.span_count for tr in w.traces), default=0),
                    "runaway_loop_detected": any(tr.is_runaway_loop for tr in w.traces),
                    "handoff_edges": handoff_edges,
                    "sub_agent_count": len(w.sub_agents),
                },
                cost={
                    "tokens_in_24h": w.tokens_in_24h,
                    "tokens_out_24h": w.tokens_out_24h,
                    "total_tokens_24h": w.tokens_in_24h + w.tokens_out_24h,
                    "call_count_24h": w.call_count_24h,
                    "estimated_daily_cost_usd": cost_usd,
                    "pricing_source": pricing_source,
                },
                latency=latency,
                risk={
                    "risk_score": w.risk_score,
                    "risk_level": w.risk_level,
                    "risk_tier": asset.risk_tier,
                    "failing_rules_count": len(failing),
                    "top_findings": [f.rule_id for f in failing[:5]],
                    "owasp_llm": sorted({c for f in failing for c in f.owasp_llm}),
                    "owasp_agentic": sorted({c for f in failing for c in f.owasp_agentic}),
                    "mitre_atlas": sorted({c for f in failing for c in f.mitre_atlas}),
                },
                telemetry_sources=list(dict.fromkeys([*w.discovery_sources, *asset.collected_by])),
            )
        )

    return passports


def build_capabilities_report(
    summary: PostureSummary,
    arm_data: dict[str, Any] | None = None,
) -> CapabilitiesReport:
    """Summarize connector identity posture, supported discovery methods, Azure surfaces, and 9 framework pieces."""
    catalog = getattr(registry, "DISCOVERY_METHOD_CATALOG", _FALLBACK_METHOD_CATALOG)
    supported_methods = [
        {"code": code, "name": meta.get("name", code), "surface": meta.get("surface", "")}
        for code, meta in catalog.items()
    ]

    discovered_types = sorted({w.resource_type.lower() for w in summary.workloads})
    surfaces = [
        {
            "surface": "Azure OpenAI & Cognitive Services",
            "resource_type": "microsoft.cognitiveservices/accounts",
            "active_in_scan": "microsoft.cognitiveservices/accounts" in discovered_types or summary.native_count > 0,
        },
        {
            "surface": "Azure AI Foundry / ML Workspaces",
            "resource_type": "microsoft.machinelearningservices/workspaces",
            "active_in_scan": bool((arm_data or {}).get("ml_workspaces") or (arm_data or {}).get("foundry_projects")),
        },
        {
            "surface": "Azure AI Foundry Projects",
            "resource_type": "microsoft.cognitiveservices/accounts/projects",
            "active_in_scan": bool((arm_data or {}).get("foundry_projects")),
        },
        {
            "surface": "Azure ML Online Endpoints",
            "resource_type": "microsoft.machinelearningservices/workspaces/onlineendpoints",
            "active_in_scan": bool((arm_data or {}).get("ml_endpoints")),
        },
        {
            "surface": "Azure Container Apps",
            "resource_type": "microsoft.app/containerapps",
            "active_in_scan": "microsoft.app/containerapps" in discovered_types,
        },
        {
            "surface": "Azure App Service & Function Apps",
            "resource_type": "microsoft.web/sites",
            "active_in_scan": "microsoft.web/sites" in discovered_types,
        },
        {
            "surface": "Azure AI Search & Knowledge Stores",
            "resource_type": "microsoft.search/searchservices",
            "active_in_scan": bool((arm_data or {}).get("search_services")),
        },
        {
            "surface": "Azure API Management AI Gateway",
            "resource_type": "microsoft.apimanagement/service",
            "active_in_scan": bool((arm_data or {}).get("apim_gateways")),
        },
        {
            "surface": "Azure Kubernetes Service & Container Registry",
            "resource_type": "microsoft.containerservice/managedclusters",
            "active_in_scan": bool((arm_data or {}).get("aks_clusters") or (arm_data or {}).get("container_registries")),
        },
        {
            "surface": "Application Insights OTel & Log Analytics",
            "resource_type": "microsoft.insights/components",
            "active_in_scan": any(w.app_insights_enabled for w in summary.workloads),
        },
        {
            "surface": "VNet Flow Logs & Private Endpoints",
            "resource_type": "microsoft.network/networkwatchers/flowlogs",
            "active_in_scan": any(bool(w.network_flows) for w in summary.workloads) or bool((arm_data or {}).get("private_endpoints")),
        },
    ]

    return CapabilitiesReport(
        connector_version=CONNECTOR_VERSION,
        platform="azure",
        identity_posture={
            "client_id": summary.identity.client_id,
            "subscription_id": summary.identity.subscription_id,
            "is_least_privilege_reader": summary.identity.is_least_privilege_reader,
            "actions": summary.identity.actions,
            "data_actions": summary.identity.data_actions,
            "note": summary.identity.control_vs_data_plane_note,
        },
        supported_methods=supported_methods,
        azure_surfaces_covered=surfaces,
        framework_pieces=_FRAMEWORK_PIECES,
    )
