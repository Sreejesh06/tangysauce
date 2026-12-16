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
from pathlib import Path
from typing import Any, Iterable, Literal

from pydantic import BaseModel, Field

import registry
from config import ROOT_DIR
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
    "R02": {"name": "IaC, Repo & Configuration Inspection", "surface": "IaC & Configuration"},
    "R03": {"name": "Container Registry, Image & SBOM Inspection", "surface": "Supply Chain & Containers"},
    "R04": {"name": "Managed Identity & RBAC Posture Inspection", "surface": "IAM & Identities"},
    "R05": {"name": "Control-Plane Activity & Audit Log Mining", "surface": "Audit & Activity Logs"},
    "R08": {"name": "Security Posture, APIM & Firewall Inspection", "surface": "Security & Gateways"},
    "R09": {"name": "OpenTelemetry & Application Trace Mining", "surface": "Application Telemetry"},
    "R10": {"name": "Network Flow & AI Egress Inspection", "surface": "Network & Egress"},
    "R12": {"name": "MCP Server & Tool Endpoint Discovery", "surface": "Agent Tools & MCP"},
    "R14": {"name": "Invocation, Diagnostic & Console Logging", "surface": "Logging & Diagnostics"},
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

_GCP_FRAMEWORK_PIECES: list[dict[str, str]] = [
    {"id": "P1", "name": "auth_and_least_privilege_identity", "description": "Read-only GCP identity verification via projects.testIamPermissions with data_actions=[]"},
    {"id": "P2", "name": "asset_and_workload_discovery", "description": "Cloud Asset Inventory plus direct Vertex AI, Discovery Engine, Model Armor, Cloud Run, and GKE discovery"},
    {"id": "P3", "name": "runtime_telemetry_and_otel_tracing", "description": "Cloud Logging v2 OpenTelemetry GenAI span and multi-agent handoff reconstruction"},
    {"id": "P4", "name": "network_and_shadow_egress_detection", "description": "Cloud DNS query logs, VPC Flow Logs, and NETFLOW_EGRESS shadow AI correlation"},
    {"id": "P5", "name": "iac_and_registry_validation", "description": "Terraform HCL/manifest IaC validation and 72-hour ownership SLA registry"},
    {"id": "P6", "name": "common_asset_normalization_and_redaction", "description": "34-field Common Asset Model normalization with central secret/prompt redaction"},
    {"id": "P7", "name": "ai_passport_and_aibom_generation", "description": "11-section AI Passport classification and CycloneDX 1.7 AI-BOM export"},
    {"id": "P8", "name": "policy_as_code_and_behavioral_baselines", "description": "Learned scan baselines and Default/Client/Merged runtime policy evaluation"},
    {"id": "P9", "name": "posture_drift_and_advisory_remediation", "description": "Scan-to-scan drift detection and advisory gcloud/Terraform/guardrail synthesis"},
]


class FieldProvenance(BaseModel):
    collected_by: list[str]
    connector_version: str = CONNECTOR_VERSION
    collected_at: str
    confidence: Literal["high", "medium", "low"]


class ModelAsset(BaseModel):
    name: str
    provider: str = "unknown"
    deployment_source: str = "telemetry"
    version: str | None = None


class ToolAsset(BaseModel):
    name: str
    call_count: int = 1
    risk_category: Literal["high", "standard"] = "standard"


class McpServerAsset(BaseModel):
    name: str
    transport: str = "unknown"
    verified: bool = False


class KnowledgeSourceAsset(BaseModel):
    name: str
    kind: str
    role: str | None = None


class CredentialRefAsset(BaseModel):
    kind: str
    role_name: str | None = None
    role_guid: str | None = None
    scope: str | None = None
    is_privileged: bool | None = None
    enabled: bool | None = None
    env_name: str | None = None


class NetworkPlacement(BaseModel):
    fqdn: str = ""
    vnet_subnet_id: str = ""
    private_endpoints: list[dict[str, Any]] = Field(default_factory=list)
    egress_hosts: list[str] = Field(default_factory=list)
    external_egress_bytes_24h: int = 0


class InvocationLogging(BaseModel):
    app_insights_enabled: bool = False
    diagnostic_settings_enabled: bool = False
    sources: list[str] = Field(default_factory=list)
    tokens_in_24h: int = 0
    tokens_out_24h: int = 0
    call_count_24h: int = 0


class IaCSource(BaseModel):
    iac_matched: bool = False
    source: str = ""
    template_name: str = ""
    resource_type: str = ""


class ChangeEvent(BaseModel):
    has_drift: bool = False
    drift_status: str = "NO_BASELINE"
    events: list[dict[str, Any]] = Field(default_factory=list)


class CommonAssetRecord(BaseModel):
    # Identity
    asset_id: str
    asset_type: Literal[
        "model_service",
        "multi_agent_system",
        "ai_agent",
        "stealth_shadow_llm",
        "llm_application",
        "ai_workload",
    ] = "ai_workload"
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
    models: list[ModelAsset] = Field(default_factory=list)
    tools: list[ToolAsset] = Field(default_factory=list)
    mcp_servers: list[McpServerAsset] = Field(default_factory=list)
    knowledge_sources: list[KnowledgeSourceAsset] = Field(default_factory=list)
    prompts_ref: str
    # Access
    credential_refs: list[CredentialRefAsset] = Field(default_factory=list)
    embedded_secret_flag: bool = False
    embedded_secret_locations: list[str] = Field(default_factory=list)
    data_reach: list[str] = Field(default_factory=list)
    exposure: Literal["public_endpoint", "internal_vnet", "managed_service"] = "public_endpoint"
    # Cloud
    region_or_location: str
    network_placement: NetworkPlacement = Field(default_factory=NetworkPlacement)
    guardrails_attached: list[dict[str, str]] = Field(default_factory=list)
    invocation_logging: InvocationLogging = Field(default_factory=InvocationLogging)
    iac_source: IaCSource = Field(default_factory=IaCSource)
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
    change_event: ChangeEvent = Field(default_factory=ChangeEvent)
    redaction_applied: bool = True
    redacted_items_count: int = 0
    # Governance context
    cloud: Literal["azure", "gcp"] = "azure"
    service_kind: str = ""
    tags: dict[str, str] = Field(default_factory=dict)
    missing_governance_tags: list[Literal["owner", "agent", "repo"]] = Field(default_factory=list)
    is_tag_shadow: bool = False
    policy_compliance_state: Literal["Compliant", "NonCompliant", "Exempt", "Unknown"] = "Unknown"
    # Governance summary
    validation_status: Literal["APPROVED_AI", "SHADOW_AI", "RETIRED"] = "SHADOW_AI"
    risk_score: int = 0
    risk_level: Literal["SAFE", "GUARDED", "HIGH", "CRITICAL"] = "SAFE"
    risk_tier: Literal["TIER_1_CRITICAL", "TIER_2_HIGH", "TIER_3_GUARDED", "TIER_4_LOW"] = "TIER_4_LOW"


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


def _sub_and_rg_from_rid(
    resource_id: str,
    fallback_sub: str = "",
    fallback_rg: str = "",
) -> tuple[str, str]:
    rid = str(resource_id or "")
    sub_m = re.search(r"/subscriptions/([^/]+)", rid, re.IGNORECASE)
    rg_m = re.search(r"/resourcegroups/([^/]+)", rid, re.IGNORECASE)
    return (
        sub_m.group(1) if sub_m else fallback_sub,
        rg_m.group(1) if rg_m else fallback_rg,
    )


def _project_from_rid(resource_id: str, fallback_project: str = "") -> str:
    m = re.search(r"projects/([^/]+)", str(resource_id or ""))
    return m.group(1) if m else fallback_project


def _infer_platform(
    summary: PostureSummary,
    arm_data: dict[str, Any] | None = None,
    explicit_platform: str | None = None,
) -> Literal["azure", "gcp"]:
    if explicit_platform:
        low = str(explicit_platform).strip().lower()
        if low == "gcp":
            return "gcp"
        if low == "azure":
            return "azure"
    if str((arm_data or {}).get("platform") or "").strip().lower() == "gcp":
        return "gcp"
    for w in summary.workloads:
        if "gcp_resource" in (w.raw_evidence or {}) or "googleapis.com/" in w.resource_type.lower():
            return "gcp"
    return "azure"


def _match_apim_gateways(
    w: DiscoveredWorkload,
    arm_meta: dict[str, Any],
    apim_gateways: list[dict[str, Any]],
    wl_sub: str,
    wl_rg: str,
) -> list[dict[str, Any]]:
    if not apim_gateways:
        return []
    raw = w.raw_evidence or {}
    apim_llm_ids = {
        str(row.get("ResourceId") or "").strip().lower()
        for row in (raw.get("apim_llm_summary") or [])
        if row.get("ResourceId")
    }
    env_names = [str(e).upper() for e in (arm_meta.get("env_var_names") or [])]
    has_apim_env = any("APIM" in e or "GATEWAY" in e for e in env_names)
    refs_blob = " ".join(
        [
            *w.network_egress_hosts,
            *(sp.target_host or "" for tr in w.traces for sp in tr.spans),
            *(sp.tool_args or "" for tr in w.traces for sp in tr.spans),
            *(str(c.get("log") or "") for c in (raw.get("console_ai_hits") or [])),
            *(r.scope for r in w.managed_identity_roles),
        ]
    ).lower()

    matched: list[dict[str, Any]] = []
    for gw in apim_gateways:
        gw_id = str(gw.get("id") or "").strip().lower()
        gw_name = str(gw.get("name") or "").strip().lower()
        gw_url = str(gw.get("gateway_url") or "").strip().lower()
        gw_host = gw_url.replace("https://", "").replace("http://", "").split("/", 1)[0]
        gw_sub, gw_rg = _sub_and_rg_from_rid(gw_id, wl_sub, str(gw.get("resource_group") or ""))
        same_rg = gw_sub.lower() == wl_sub.lower() and gw_rg.lower() == wl_rg.lower()
        if (
            (gw_id and gw_id in apim_llm_ids)
            or (gw_host and gw_host in refs_blob)
            or (gw_name and gw_name in refs_blob)
            or (same_rg and has_apim_env)
        ):
            matched.append(gw)
    return matched


def _match_search_services(
    w: DiscoveredWorkload,
    arm_meta: dict[str, Any],
    search_services: list[dict[str, Any]],
    wl_sub: str,
    wl_rg: str,
) -> list[dict[str, Any]]:
    if not search_services:
        return []
    raw = w.raw_evidence or {}
    env_names = [str(e).upper() for e in (arm_meta.get("env_var_names") or [])]
    has_search_env = any("SEARCH" in e or "RAG" in e for e in env_names)
    has_search_tool = any(
        any(k in t.lower() for k in ("search", "rag", "vector"))
        for t in w.tools_observed
    )
    is_foundry = str(arm_meta.get("service_category") or "").lower() == "azure_ai_foundry"
    refs_blob = " ".join(
        [
            *(sp.target_host or "" for tr in w.traces for sp in tr.spans),
            *(sp.tool_args or "" for tr in w.traces for sp in tr.spans),
            *(str(c.get("log") or "") for c in (raw.get("console_ai_hits") or [])),
            *(r.scope for r in w.managed_identity_roles),
        ]
    ).lower()

    matched: list[dict[str, Any]] = []
    for svc in search_services:
        svc_id = str(svc.get("id") or "").strip().lower()
        svc_name = str(svc.get("name") or "").strip().lower()
        svc_sub, svc_rg = _sub_and_rg_from_rid(svc_id, wl_sub, str(svc.get("resource_group") or ""))
        same_rg = svc_sub.lower() == wl_sub.lower() and svc_rg.lower() == wl_rg.lower()
        if (
            (svc_id and svc_id in refs_blob)
            or (svc_name and svc_name in refs_blob)
            or (same_rg and (has_search_env or has_search_tool or is_foundry))
        ):
            matched.append(svc)
    return matched


def _map_methods(
    w: DiscoveredWorkload,
    iac_matched: bool,
    arm_meta: dict[str, Any],
    *,
    has_secret_checks: bool = False,
    has_mcp: bool = False,
    matched_apim: list[dict[str, Any]] | None = None,
    matched_private_endpoints: list[dict[str, Any]] | None = None,
    matched_acr: bool = False,
    defender_pricings: list[dict[str, Any]] | None = None,
    wl_sub: str = "",
    is_gcp: bool = False,
    has_model_armor: bool = False,
) -> list[str]:
    methods: list[str] = ["R01"]
    if (
        iac_matched
        or arm_meta.get("env_var_names")
        or w.is_native_azure_ai
        or (is_gcp and (w.workload_kind == "NATIVE_MODEL_SERVICE" or arm_meta.get("agent_framework") or arm_meta.get("git_repository_link")))
    ):
        methods.append("R02")
    ml_markers = getattr(registry, "ML_CONTAINER_IMAGE_MARKERS", ())
    img_blob = " ".join(str(img or "") for img in (arm_meta.get("container_images") or [])).lower()
    has_ml_img = (
        bool(arm_meta.get("ml_image"))
        or w.resource_type == "artifactregistry.googleapis.com/DockerImage"
        or any(marker in img_blob for marker in ml_markers)
    )
    if matched_acr or arm_meta.get("container_images") or has_ml_img:
        methods.append("R03")
    if (
        w.managed_identity_roles
        or w.local_auth_enabled is not None
        or (
            is_gcp
            and (
                arm_meta.get("service_account")
                or arm_meta.get("default_compute_sa_risk")
                or arm_meta.get("shared_default_service_agent_risk")
            )
        )
    ):
        methods.append("R04")
    if (w.raw_evidence or {}).get("activity_audit") or any(
        "activity" in s.lower() or "audit" in s.lower() for s in w.discovery_sources
    ):
        methods.append("R05")

    has_azfw = any(nf.source_table == "AZFWApplicationRule" for nf in w.network_flows)
    has_defender_std = False
    for p in defender_pricings or []:
        if str(p.get("pricing_tier") or "").strip().lower() != "standard":
            continue
        if str(p.get("name") or "").strip().lower() not in {"ai", "cloudposture"}:
            continue
        p_sub, _ = _sub_and_rg_from_rid(str(p.get("id") or ""), wl_sub, "")
        if not wl_sub or not p_sub or p_sub.lower() == wl_sub.lower():
            has_defender_std = True
            break

    if matched_apim or has_defender_std or has_azfw or has_model_armor or arm_meta.get("scc_findings"):
        methods.append("R08")
    if any("app insights" in s.lower() or "otel" in s.lower() for s in w.discovery_sources):
        methods.append("R09")
    if any("network" in s.lower() or "vnet" in s.lower() or "dns" in s.lower() or "vpc" in s.lower() for s in w.discovery_sources):
        methods.append("R10")
    if has_mcp:
        methods.append("R12")
    if (
        w.app_insights_enabled
        or arm_meta.get("logging_enabled")
        or arm_meta.get("monitoring_call_count_24h")
        or arm_meta.get("audit_config_data_access")
        or any(
            any(k in s.lower() for k in ("diagnostics", "console", "metrics", "monitoring", "requestresponse"))
            for s in w.discovery_sources
        )
    ):
        methods.append("R14")
    if w.is_agent or w.tools_observed:
        methods.append("O02")
    if matched_apim or arm_meta.get("api_gateways"):
        methods.append("O07")
    if w.is_shadow_ai or w.network_egress_hosts:
        methods.append("O08")
    if iac_matched or arm_meta.get("org_policies"):
        methods.append("C01")
    if (
        matched_private_endpoints
        or arm_meta.get("private_endpoint_connections")
        or arm_meta.get("psc_enabled")
        or arm_meta.get("private_access_enabled")
        or arm_meta.get("private_cluster")
        or arm_meta.get("vpc_sc_protected")
        or arm_meta.get("ingress_external") is False
    ):
        methods.append("C03")
    if has_secret_checks or arm_meta.get("secret_ref_env_names") or arm_meta.get("inline_secret_env_names"):
        methods.append("C04")
    if has_defender_std or has_model_armor:
        methods.append("C06")
    return list(dict.fromkeys(methods))


def _confidence_for_workload(w: DiscoveredWorkload) -> Literal["high", "medium", "low"]:
    has_otel = any("app insights" in s.lower() or "otel" in s.lower() for s in w.discovery_sources)
    has_diag = any(
        k in s.lower() for s in w.discovery_sources for k in ("diagnostics", "requestresponse", "audit")
    )
    if has_otel or ((w.is_native_azure_ai or w.workload_kind == "NATIVE_MODEL_SERVICE") and has_diag):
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
    gcp_res = (w.raw_evidence or {}).get("gcp_resource") or {}
    if gcp_res.get("last_metric_ts"):
        timestamps.append(str(gcp_res["last_metric_ts"]))
    return max(timestamps) if timestamps else fallback


def _extract_mcp_and_knowledge(
    w: DiscoveredWorkload,
    matched_apim: list[dict[str, Any]],
    matched_search: list[dict[str, Any]],
) -> tuple[list[McpServerAsset], list[KnowledgeSourceAsset]]:
    mcp_servers: list[McpServerAsset] = []
    seen_mcp: set[str] = set()
    for tool in w.tools_observed:
        if "mcp" in tool.lower():
            seen_mcp.add(tool)
            mcp_servers.append(McpServerAsset(name=tool, transport="observed_tool", verified=False))
    for tr in w.traces:
        for sp in tr.spans:
            host = (sp.target_host or "").strip()
            args_text = (sp.tool_args or "").strip()
            for candidate in (host, args_text):
                low = candidate.lower()
                if candidate and ("mcp" in low or "/sse" in low) and candidate not in seen_mcp:
                    seen_mcp.add(candidate)
                    transport = "sse" if "/sse" in low else "remote_http"
                    mcp_servers.append(McpServerAsset(name=candidate, transport=transport, verified=False))
    for gw in matched_apim:
        gw_url = str(gw.get("gateway_url") or "").strip()
        if gw_url and ("mcp" in gw_url.lower() or "/sse" in gw_url.lower()) and gw_url not in seen_mcp:
            seen_mcp.add(gw_url)
            mcp_servers.append(McpServerAsset(name=gw_url, transport="apim_gateway", verified=True))
    gcp_res = (w.raw_evidence or {}).get("gcp_resource") or {}
    agw = str(gcp_res.get("agent_gateway") or "").strip()
    if agw and agw not in seen_mcp:
        seen_mcp.add(agw)
        mcp_servers.append(McpServerAsset(name=agw, transport="agent_gateway", verified=True))
    for env_name in gcp_res.get("env_var_names") or []:
        ev = str(env_name or "").strip()
        if ev and "mcp" in ev.lower() and ev not in seen_mcp:
            seen_mcp.add(ev)
            mcp_servers.append(McpServerAsset(name=ev, transport="env_binding", verified=False))

    knowledge: list[KnowledgeSourceAsset] = []
    seen_ks: set[str] = set()
    for role in w.managed_identity_roles:
        rlow = role.role_name.lower()
        if "storage" in rlow and role.scope not in seen_ks:
            seen_ks.add(role.scope)
            is_gcs = rlow.startswith("roles/storage")
            knowledge.append(
                KnowledgeSourceAsset(
                    name=role.scope.rsplit("/", 1)[-1] or ("gcs-storage" if is_gcs else "azure-storage"),
                    kind="gcs_bucket" if is_gcs else "azure_blob_storage",
                    role=role.role_name,
                )
            )
        elif "bigquery" in rlow and role.scope not in seen_ks:
            seen_ks.add(role.scope)
            knowledge.append(
                KnowledgeSourceAsset(
                    name=role.scope.rsplit("/", 1)[-1] or "bigquery",
                    kind="bigquery_dataset",
                    role=role.role_name,
                )
            )
    for ds in ((w.raw_evidence or {}).get("gcp_resource") or {}).get("data_stores") or []:
        if isinstance(ds, dict):
            ds_name = str(ds.get("name") or ds.get("display_name") or "")
            if ds_name and ds_name not in seen_ks:
                seen_ks.add(ds_name)
                knowledge.append(KnowledgeSourceAsset(name=ds_name, kind="gcp_discovery_datastore"))
    for vk in gcp_res.get("vertex_knowledge_assets") or []:
        if isinstance(vk, dict):
            vk_name = str(vk.get("name") or "")
            if vk_name and vk_name not in seen_ks:
                seen_ks.add(vk_name)
                knowledge.append(KnowledgeSourceAsset(name=vk_name, kind="vertex_knowledge_asset"))
    bq_model = str(gcp_res.get("bigquery_ml_model") or "").strip()
    if bq_model and bq_model not in seen_ks:
        seen_ks.add(bq_model)
        knowledge.append(KnowledgeSourceAsset(name=bq_model, kind="bigquery_ml_model"))
    for tool in w.tools_observed:
        if any(k in tool.lower() for k in ("sql", "search", "rag", "vector", "lookup", "db")) and tool not in seen_ks:
            seen_ks.add(tool)
            knowledge.append(KnowledgeSourceAsset(name=tool, kind="tool_data_source"))
    for svc in matched_search:
        sname = str(svc.get("name") or "")
        if sname and sname not in seen_ks:
            seen_ks.add(sname)
            knowledge.append(KnowledgeSourceAsset(name=sname, kind="azure_ai_search"))
    return mcp_servers, knowledge


def _host_of(url_or_host: str) -> str:
    h = str(url_or_host or "").strip().lower()
    if "://" in h:
        h = h.split("://", 1)[1]
    return h.split("/", 1)[0].split(":", 1)[0]


def _deployment_guardrails(acct: dict[str, Any], model_filter: set[str] | None = None) -> list[dict[str, str]]:
    """Guardrails actually attached to an account's deployments (deployment.raiPolicyName).

    `rai_policies` on the account is the catalog of policies that *exist* (including the
    built-in Microsoft.Default*/MAIDefault ones); only a deployment's raiPolicyName is
    attached and enforced, so that is what we report.
    """
    out: list[dict[str, str]] = []
    for dep in acct.get("deployments") or []:
        pol = str(dep.get("rai_policy") or "").strip()
        if not pol:
            continue
        dep_name = str(dep.get("name") or "")
        model_name = str(dep.get("model_name") or "")
        if model_filter is not None and not ({dep_name.lower(), model_name.lower()} & model_filter):
            continue
        out.append(
            {
                "type": "azure_rai_policy",
                "name": pol,
                "deployment": dep_name,
                "model": model_name,
                "account": str(acct.get("name") or ""),
            }
        )
    return out


def _build_ai_account_host_index(arm_data: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    """Map every hostname an AI account can be called on (endpoint host and the
    `<subdomain>.*` aliases: openai.azure.com, services.ai.azure.com, ...) to the account."""
    index: dict[str, dict[str, Any]] = {}
    for acct in (arm_data or {}).get("ai_accounts") or []:
        ep_host = _host_of(str(acct.get("endpoint") or ""))
        if ep_host:
            index[ep_host] = acct
        sub = (ep_host.split(".", 1)[0] if ep_host else "") or str(acct.get("name") or "").lower()
        if sub:
            index.setdefault(f"label:{sub}", acct)
    return index


def _inherited_guardrails(
    w: DiscoveredWorkload, host_index: dict[str, dict[str, Any]]
) -> list[dict[str, str]]:
    """Guardrails a calling workload inherits from the Azure AI accounts it egresses to."""
    if not host_index:
        return []
    model_filter = {m.lower() for m in w.models if m} or None
    out: list[dict[str, str]] = []
    seen_accounts: set[str] = set()
    for host in w.network_egress_hosts:
        h = _host_of(host)
        acct = host_index.get(h) or host_index.get(f"label:{h.split('.', 1)[0]}")
        if not acct or not any(h.endswith(sfx) for sfx in _AZURE_AI_HOST_SUFFIXES):
            continue
        acct_id = str(acct.get("id") or "").lower()
        if acct_id in seen_accounts:
            continue
        seen_accounts.add(acct_id)
        matched = _deployment_guardrails(acct, model_filter)
        # Model names in telemetry may not equal deployment names; if nothing matched,
        # the call still went through this account, so every deployment's policy applies.
        out.extend(matched or _deployment_guardrails(acct))
    for g in out:
        g["evidence"] = "egress_to_account"
    return out


_AZURE_AI_HOST_SUFFIXES = (
    ".openai.azure.com",
    ".cognitiveservices.azure.com",
    ".services.ai.azure.com",
    ".api.cognitive.microsoft.com",
)

_UPN_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_GUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)


def _collect_known_upns(arm_data: dict[str, Any] | None, workloads: Iterable[DiscoveredWorkload]) -> dict[str, str]:
    """alias (UPN local part, lowercased) -> UPN, from identities the scan itself observed
    (ARM systemData.createdBy, Activity Log callers). Ambiguous aliases are dropped."""
    seen: dict[str, set[str]] = {}

    def _add(val: Any) -> None:
        v = str(val or "").strip().lower()
        if _UPN_RE.match(v):
            seen.setdefault(v.split("@", 1)[0], set()).add(v)

    for items in (arm_data or {}).values():
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    _add(item.get("created_by"))
    for w in workloads:
        raw = w.raw_evidence or {}
        for key in ("arm_account", "arm_compute", "arm_ml_workspace", "arm_ml_endpoint"):
            if isinstance(raw.get(key), dict):
                _add(raw[key].get("created_by"))
        audit = raw.get("activity_audit") or {}
        _add(audit.get("created_by"))
        _add(audit.get("caller"))
    return {alias: next(iter(upns)) for alias, upns in seen.items() if len(upns) == 1}


def _canonical_owner(raw: Any, known_upns: dict[str, str]) -> tuple[str | None, str]:
    """Normalize an owner value to a lowercase UPN/email.

    Returns (owner, how) where how is one of: upn, alias_resolved, principal_id, unresolved.
    """
    val = str(raw or "").strip()
    if not val:
        return None, "unresolved"
    low = val.lower()
    if _UPN_RE.match(low):
        return low, "upn"
    if _GUID_RE.match(low):
        return low, "principal_id"
    alias = low.split("\\", 1)[-1]
    if alias in known_upns:
        return known_upns[alias], "alias_resolved"
    return val, "unresolved"


def _canonical_policy_state(raw: str) -> Literal["Compliant", "NonCompliant", "Exempt", "Unknown"]:
    return {"compliant": "Compliant", "noncompliant": "NonCompliant", "exempt": "Exempt"}.get(
        str(raw or "").strip().lower(), "Unknown"
    )


def _compute_exposure(
    w: DiscoveredWorkload,
    arm_meta: dict[str, Any],
    matched_private_endpoints: list[dict[str, Any]],
) -> Literal["public_endpoint", "internal_vnet", "managed_service"]:
    pe_conns = arm_meta.get("private_endpoint_connections") or []
    ingress_ext = arm_meta.get("ingress_external")
    pub_net = str(arm_meta.get("public_network_access") or "").strip().lower()
    if arm_meta.get("psc_enabled"):
        return "managed_service"
    if arm_meta.get("private_access_enabled") or arm_meta.get("private_cluster"):
        return "internal_vnet"
    if arm_meta.get("vpc_sc_protected") and not arm_meta.get("public_unauthenticated_exposure"):
        if w.workload_kind == "NATIVE_MODEL_SERVICE":
            return "managed_service"
        if ingress_ext is False:
            return "internal_vnet"
    if w.workload_kind == "NATIVE_MODEL_SERVICE":
        if pub_net == "disabled" or pe_conns or matched_private_endpoints:
            return "managed_service"
        if pub_net == "enabled" or not pub_net:
            return "public_endpoint"
        return "managed_service"
    if arm_meta.get("public_unauthenticated_exposure"):
        return "public_endpoint"
    if ingress_ext is False or (arm_meta.get("vnet_subnet_id") and not arm_meta.get("fqdn")):
        return "internal_vnet"
    if matched_private_endpoints and not arm_meta.get("fqdn"):
        return "internal_vnet"
    return "public_endpoint"


def normalize_posture(
    summary: PostureSummary,
    drift: PostureDriftReport | None = None,
    registry_records: list[RegistryRecord] | None = None,
    arm_data: dict[str, Any] | None = None,
    *,
    platform: str | None = None,
    root_dir: Path | None = None,
) -> list[CommonAssetRecord]:
    """Normalize `PostureSummary` workloads into 34-field `CommonAssetRecord` entries."""
    resolved_platform = _infer_platform(summary, arm_data, platform)
    is_gcp = resolved_platform == "gcp"
    reg_by_id = {r.workload_id: r for r in (registry_records or [])}
    iac_decls = discover_iac_declarations(root_dir=root_dir) if root_dir is not None else discover_iac_declarations()
    secret_env_re = getattr(registry, "SECRET_ENV_NAME_PATTERN", _FALLBACK_SECRET_ENV_RE)
    high_risk_keywords = getattr(registry, "HIGH_RISK_TOOL_KEYWORDS", ("shell", "exec", "sql", "refund", "delete"))

    drift_by_wl: dict[str, list[dict[str, Any]]] = {}
    if drift and drift.events:
        for ev in drift.events:
            drift_by_wl.setdefault(ev.workload_id, []).append(ev.model_dump())

    pe_by_target: dict[str, list[dict[str, Any]]] = {}
    for pe in (arm_data or {}).get("private_endpoints") or []:
        for tid in pe.get("target_resource_ids") or []:
            pe_by_target.setdefault(str(tid).strip().lower(), []).append(pe)

    search_services = list((arm_data or {}).get("search_services") or [])
    apim_gateways = list((arm_data or {}).get("apim_gateways") or [])
    acr_servers = {
        str(r.get("login_server") or "").strip().lower()
        for r in ((arm_data or {}).get("container_registries") or [])
        if r.get("login_server")
    }
    defender_pricings = list((arm_data or {}).get("defender_pricings") or [])
    ai_host_index = _build_ai_account_host_index(arm_data)
    known_upns = _collect_known_upns(arm_data, summary.workloads)

    assets: list[CommonAssetRecord] = []
    for w in summary.workloads:
        reg = reg_by_id.get(w.id)
        if is_gcp:
            wl_sub = _project_from_rid(w.resource_id, summary.subscription_id)
            wl_rg = summary.resource_group
            asset_id = f"gcp:{wl_sub}:{w.id}"
        else:
            wl_sub, wl_rg = _sub_and_rg_from_rid(w.resource_id, summary.subscription_id, summary.resource_group)
            asset_id = f"azure:{wl_sub}:{w.id}"

        raw = w.raw_evidence or {}
        arm_meta = (
            raw.get("gcp_resource")
            or raw.get("arm_account")
            or raw.get("arm_compute")
            or raw.get("arm_ml_workspace")
            or raw.get("arm_ml_endpoint")
            or {}
        )
        raw_tags = arm_meta.get("labels") if isinstance(arm_meta.get("labels"), dict) else arm_meta.get("tags")
        tags = raw_tags if isinstance(raw_tags, dict) else {}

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
        redacted_count = raw_redact_count + trace_redact_count + int(raw.get("collector_redacted_count") or 0)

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
        if not iac_source_path and not iac_matched:
            remote_repo = str(arm_meta.get("git_repository_link") or tags.get("repo") or "").strip()
            if remote_repo:
                iac_source_path = remote_repo
        if reg is not None:
            validation_status: Literal["APPROVED_AI", "SHADOW_AI", "RETIRED"] = reg.validation_status
        elif iac_matched and (not w.is_shadow_ai) and w.app_insights_enabled:
            validation_status = "APPROVED_AI"
        else:
            validation_status = "SHADOW_AI"

        # Ownership & Lifecycle
        audit_obj = raw.get("activity_audit") or {}
        audit_created_by = str(audit_obj.get("created_by") or "").strip() or None
        audit_caller = str(audit_obj.get("caller") or "").strip() or None
        owner_candidates = [
            reg.owner if reg else None,
            tags.get("owner") or tags.get("Owner"),
            arm_meta.get("created_by"),
            audit_created_by,
            audit_caller,
        ]
        owner, owner_how = None, "unresolved"
        for cand in owner_candidates:
            owner, owner_how = _canonical_owner(cand, known_upns)
            if owner:
                break
        team = (
            reg.team
            if (reg and reg.team)
            else (tags.get("team") or tags.get("project") or wl_rg or summary.resource_group)
        )
        created_at = str(arm_meta.get("created_at") or (reg.first_seen_at if reg else summary.scanned_at))
        updated_at = str(arm_meta.get("updated_at") or (reg.updated_at if reg else summary.scanned_at))
        status: Literal["retired", "active"] = "retired" if validation_status == "RETIRED" else "active"
        last_activity = _compute_last_activity(w, summary.scanned_at)

        # AI Content
        default_provider = (
            "gcp.vertex.ai"
            if (is_gcp and w.workload_kind == "NATIVE_MODEL_SERVICE")
            else ("azure.ai.openai" if w.is_native_azure_ai else "external")
        )
        default_dep_source = (
            "gcp_api_discovery"
            if (is_gcp and w.workload_kind == "NATIVE_MODEL_SERVICE")
            else ("arm_deployment" if w.is_native_azure_ai else "runtime_telemetry")
        )
        models_list = [
            ModelAsset(
                name=m,
                provider=w.providers[0] if w.providers else default_provider,
                deployment_source=default_dep_source,
            )
            for m in w.models
        ]
        tool_counts: dict[str, int] = {}
        for tr in w.traces:
            for sp in tr.spans:
                if sp.tool_name:
                    tool_counts[sp.tool_name] = tool_counts.get(sp.tool_name, 0) + 1
        tools_list = [
            ToolAsset(
                name=t,
                call_count=tool_counts.get(t, 1),
                risk_category="high" if any(k in t.lower() for k in high_risk_keywords) else "standard",
            )
            for t in w.tools_observed
        ]

        matched_apim = _match_apim_gateways(w, arm_meta, apim_gateways, wl_sub, wl_rg)
        matched_search = _match_search_services(w, arm_meta, search_services, wl_sub, wl_rg)
        matched_pes = pe_by_target.get(str(w.resource_id or "").strip().lower(), [])
        matched_acr = any(
            any(srv in str(img).lower() for srv in acr_servers)
            for img in (arm_meta.get("container_images") or [])
        ) if acr_servers else False
        mcp_servers, knowledge_sources = _extract_mcp_and_knowledge(w, matched_apim, matched_search)

        # Access & Secrets
        credential_refs: list[CredentialRefAsset] = []
        for role in w.managed_identity_roles:
            credential_refs.append(
                CredentialRefAsset(
                    kind="gcp_iam_role" if is_gcp else "managed_identity_role",
                    role_name=role.role_name,
                    role_guid=role.role_guid,
                    scope=role.scope,
                    is_privileged=role.is_privileged,
                )
            )
        if w.local_auth_enabled:
            credential_refs.append(CredentialRefAsset(kind="azure_local_api_key", enabled=True))
        for sref in arm_meta.get("secret_ref_env_names") or []:
            credential_refs.append(
                CredentialRefAsset(
                    kind="gcp_secret_manager_ref" if is_gcp else "container_secret_ref",
                    env_name=str(sref),
                )
            )
        if is_gcp and arm_meta.get("shared_default_service_agent_risk"):
            credential_refs.append(
                CredentialRefAsset(kind="gcp_shared_default_service_agent", is_privileged=True, enabled=True)
            )
        if is_gcp and arm_meta.get("default_compute_sa_risk"):
            credential_refs.append(
                CredentialRefAsset(kind="gcp_default_compute_sa", is_privileged=True, enabled=True)
            )

        secret_locations: list[str] = []
        inline_envs = list(arm_meta.get("inline_secret_env_names") or [])
        env_prefix = "gcp_env" if is_gcp else "arm_env"
        for env_name in inline_envs:
            secret_locations.append(f"{env_prefix}:{env_name}")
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
                *(f"data:{k.kind}" for k in knowledge_sources),
            }
        )
        exposure = _compute_exposure(w, arm_meta, matched_pes)

        # Cloud placement & guardrails
        ext_bytes = sum(f.bytes_tx + f.bytes_rx for f in w.network_flows if f.is_external_ai)
        network_placement = NetworkPlacement(
            fqdn=str(arm_meta.get("fqdn") or arm_meta.get("endpoint") or arm_meta.get("uri") or arm_meta.get("scoring_uri") or ""),
            vnet_subnet_id=str(arm_meta.get("vnet_subnet_id") or arm_meta.get("subnetwork") or arm_meta.get("network") or ""),
            private_endpoints=list(arm_meta.get("private_endpoint_connections") or matched_pes or []),
            egress_hosts=list(w.network_egress_hosts),
            external_egress_bytes_24h=ext_bytes,
        )
        guardrails: list[dict[str, str]] = []
        if raw.get("arm_account"):
            guardrails.extend(_deployment_guardrails(arm_meta))
        elif not is_gcp:
            guardrails.extend(_inherited_guardrails(w, ai_host_index))
        for tpl in arm_meta.get("model_armor_templates") or []:
            guardrails.append({"type": "gcp_model_armor", "name": str(tpl)})
        for fs in arm_meta.get("model_armor_floor_settings") or []:
            if not any(g["name"] == str(fs) for g in guardrails):
                guardrails.append({"type": "gcp_model_armor", "name": str(fs)})

        invocation_logging = InvocationLogging(
            app_insights_enabled=w.app_insights_enabled,
            diagnostic_settings_enabled=bool(arm_meta.get("diagnostic_settings_enabled", w.app_insights_enabled)),
            sources=list(w.discovery_sources),
            tokens_in_24h=w.tokens_in_24h,
            tokens_out_24h=w.tokens_out_24h,
            call_count_24h=w.call_count_24h,
        )
        iac_source = IaCSource(
            iac_matched=iac_matched,
            source=iac_source_path,
            template_name=decl.get("template_name", "") if decl else "",
            resource_type=w.resource_type,
        )

        methods = _map_methods(
            w,
            iac_matched,
            arm_meta,
            has_secret_checks=embedded_secret_flag,
            has_mcp=bool(mcp_servers),
            matched_apim=matched_apim,
            matched_private_endpoints=matched_pes,
            matched_acr=matched_acr,
            defender_pricings=defender_pricings,
            wl_sub=wl_sub,
            is_gcp=is_gcp,
            has_model_armor=bool(arm_meta.get("model_armor_templates") or arm_meta.get("model_armor_floor_settings")),
        )
        confidence = _confidence_for_workload(w)
        ownership_sources = ["R01"]
        if iac_matched:
            ownership_sources.append("C01")
        if "R05" in methods:
            ownership_sources.append("R05")
        field_evidence: dict[str, FieldProvenance] = {
            "identity": FieldProvenance(collected_by=["R01"], collected_at=summary.scanned_at, confidence="high"),
            "ownership": FieldProvenance(collected_by=ownership_sources, collected_at=summary.scanned_at, confidence="medium" if owner_how in ("upn", "alias_resolved") else "low"),
            "lifecycle": FieldProvenance(collected_by=[m for m in methods if m in {"R01", "R05", "R09", "R10"}] or ["R01"], collected_at=summary.scanned_at, confidence=confidence),
            "models": FieldProvenance(collected_by=["R01", "R02"] if w.is_native_azure_ai else [m for m in methods if m in {"R09", "R14", "O08"}] or ["R01"], collected_at=summary.scanned_at, confidence=confidence),
            "tools": FieldProvenance(collected_by=[m for m in methods if m in {"O02", "R12"}] or ["R01"], collected_at=summary.scanned_at, confidence="high" if w.tools_observed else "medium"),
            "access": FieldProvenance(collected_by=[m for m in methods if m in {"R01", "R04", "C04"}] or ["R01"], collected_at=summary.scanned_at, confidence="high"),
            "network": FieldProvenance(collected_by=[m for m in methods if m in {"R01", "R10", "O08", "C03", "R08"}] or ["R01"], collected_at=summary.scanned_at, confidence=confidence),
            "logging": FieldProvenance(collected_by=[m for m in methods if m in {"R09", "R14"}] or ["R01"], collected_at=summary.scanned_at, confidence=confidence),
            "iac_source": FieldProvenance(collected_by=[m for m in methods if m in {"C01", "R02"}] or ["R01"], collected_at=summary.scanned_at, confidence="high" if iac_matched else "medium"),
        }

        drift_events = drift_by_wl.get(w.id, [])
        change_event = ChangeEvent(
            has_drift=bool(drift_events),
            drift_status=drift.status if drift else "NO_BASELINE",
            events=drift_events,
        )

        safe_risk_level: Literal["SAFE", "GUARDED", "HIGH", "CRITICAL"] = (
            w.risk_level if w.risk_level in ("SAFE", "GUARDED", "HIGH", "CRITICAL") else "SAFE"  # type: ignore[assignment]
        )
        safe_asset_type: Literal[
            "model_service",
            "multi_agent_system",
            "ai_agent",
            "stealth_shadow_llm",
            "llm_application",
            "ai_workload",
        ] = _asset_type_from_workload(w)  # type: ignore[assignment]
        safe_risk_tier: Literal["TIER_1_CRITICAL", "TIER_2_HIGH", "TIER_3_GUARDED", "TIER_4_LOW"] = (
            _risk_tier_from_level(w.risk_level)  # type: ignore[assignment]
        )

        assets.append(
            CommonAssetRecord(
                asset_id=asset_id,
                asset_type=safe_asset_type,
                platform=resolved_platform,
                tenant_ref=wl_sub,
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
                cloud="gcp" if is_gcp else "azure",
                service_kind=w.service_kind,
                tags=dict(w.tags),
                missing_governance_tags=list(w.missing_governance_tags),
                is_tag_shadow=w.is_tag_shadow,
                policy_compliance_state=_canonical_policy_state(w.policy_compliance_state),
                validation_status=validation_status,
                risk_score=w.risk_score,
                risk_level=safe_risk_level,
                risk_tier=safe_risk_tier,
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
        wid = asset.asset_id.split(":", 2)[2] if asset.asset_id.count(":") >= 2 else asset.name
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
                "mcp_servers": [m.model_dump() for m in asset.mcp_servers],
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
                    "iac_matched": bool(asset.iac_source.iac_matched),
                    "iac_source": asset.iac_source.source,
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
                    "credential_refs": [c.model_dump() for c in asset.credential_refs],
                    "embedded_secret_flag": asset.embedded_secret_flag,
                },
                tools_and_mcp=tools_section,
                data_access={
                    "data_reach": asset.data_reach,
                    "knowledge_sources": [k.model_dump() for k in asset.knowledge_sources],
                    "pii_indicators_observed": sorted({m.group(0) for m in pii_re.finditer(combined)}),
                    "external_egress_hosts": w.network_egress_hosts,
                    "external_egress_bytes_24h": asset.network_placement.external_egress_bytes_24h,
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
    *,
    platform: str | None = None,
) -> CapabilitiesReport:
    """Summarize connector identity posture, supported discovery methods, cloud surfaces, and 9 framework pieces."""
    resolved_platform = _infer_platform(summary, arm_data, platform)
    catalog = getattr(registry, "DISCOVERY_METHOD_CATALOG", _FALLBACK_METHOD_CATALOG)
    supported_methods = [
        {"code": code, "name": meta.get("name", code), "surface": meta.get("surface", "")}
        for code, meta in catalog.items()
    ]

    discovered_types = sorted({w.resource_type.lower() for w in summary.workloads})
    if resolved_platform == "gcp":
        surfaces = [
            {
                "surface": "Vertex AI Agent Engine (Reasoning Engines)",
                "resource_type": "aiplatform.googleapis.com/ReasoningEngine",
                "active_in_scan": "aiplatform.googleapis.com/reasoningengine" in discovered_types
                or bool((arm_data or {}).get("vertex_reasoning_engines")),
            },
            {
                "surface": "Vertex AI Prediction Endpoints",
                "resource_type": "aiplatform.googleapis.com/Endpoint",
                "active_in_scan": "aiplatform.googleapis.com/endpoint" in discovered_types
                or bool((arm_data or {}).get("vertex_endpoints")),
            },
            {
                "surface": "Discovery Engine & Gemini Enterprise Agents",
                "resource_type": "discoveryengine.googleapis.com/Engine",
                "active_in_scan": "discoveryengine.googleapis.com/engine" in discovered_types
                or "discoveryengine.googleapis.com/agent" in discovered_types
                or bool(
                    (arm_data or {}).get("discovery_engines")
                    or (arm_data or {}).get("discovery_assistants")
                    or (arm_data or {}).get("discovery_agents")
                    or (arm_data or {}).get("data_stores")
                ),
            },
            {
                "surface": "Model Armor Guardrail Policies & Templates",
                "resource_type": "modelarmor.googleapis.com/Template",
                "active_in_scan": bool(
                    (arm_data or {}).get("model_armor_templates")
                    or (arm_data or {}).get("model_armor_floor_settings")
                ),
            },
            {
                "surface": "Cloud Run v2 Services & Jobs",
                "resource_type": "run.googleapis.com/Service",
                "active_in_scan": "run.googleapis.com/service" in discovered_types
                or "run.googleapis.com/job" in discovered_types,
            },
            {
                "surface": "Cloud Run Functions & Vertex Jobs / Notebooks",
                "resource_type": "cloudfunctions.googleapis.com/Function",
                "active_in_scan": any(
                    rt in discovered_types
                    for rt in (
                        "cloudfunctions.googleapis.com/function",
                        "cloudfunctions.googleapis.com/cloudfunction",
                        "aiplatform.googleapis.com/customjob",
                        "aiplatform.googleapis.com/pipelinejob",
                        "aiplatform.googleapis.com/notebookruntime",
                    )
                ),
            },
            {
                "surface": "GKE Clusters & GPU Node Pools / GCE GPUs",
                "resource_type": "container.googleapis.com/Cluster",
                "active_in_scan": "container.googleapis.com/cluster" in discovered_types
                or "compute.googleapis.com/instance" in discovered_types
                or bool((arm_data or {}).get("gke_clusters")),
            },
            {
                "surface": "Cloud Logging v2 OTel & Audit Logs",
                "resource_type": "logging.googleapis.com/LogEntry",
                "active_in_scan": any(
                    any("cloud logging" in s.lower() or "audit" in s.lower() for s in w.discovery_sources)
                    for w in summary.workloads
                ),
            },
            {
                "surface": "Cloud DNS & VPC Flow / NAT / Firewall Logs",
                "resource_type": "compute.googleapis.com/Subnetwork",
                "active_in_scan": any(bool(w.network_flows) for w in summary.workloads),
            },
            {
                "surface": "Managed AI APIs & BigQuery ML",
                "resource_type": "bigquery.googleapis.com/Model",
                "active_in_scan": any(
                    rt in discovered_types or rt.endswith("/managedservice")
                    for rt in (
                        "bigquery.googleapis.com/model",
                        "dialogflow.googleapis.com/agent",
                        "documentai.googleapis.com/processor",
                        "speech.googleapis.com/recognizer",
                    )
                )
                or any(rt.endswith("/managedservice") for rt in discovered_types),
            },
            {
                "surface": "VPC Service Controls, Org Policy & SCC Posture",
                "resource_type": "accesscontextmanager.googleapis.com/ServicePerimeter",
                "active_in_scan": bool(
                    (arm_data or {}).get("vpc_sc_perimeters")
                    or (arm_data or {}).get("org_policies")
                    or (arm_data or {}).get("scc_findings")
                ),
            },
            {
                "surface": "Cloud Monitoring v3 & Artifact Registry ML Images",
                "resource_type": "monitoring.googleapis.com/TimeSeries",
                "active_in_scan": bool((arm_data or {}).get("artifact_images"))
                or any(
                    any("cloud monitoring" in s.lower() for s in w.discovery_sources)
                    for w in summary.workloads
                ),
            },
        ]
        identity_posture = {
            "client_id": summary.identity.client_id,
            "project_id": summary.subscription_id,
            "is_least_privilege_reader": summary.identity.is_least_privilege_reader,
            "actions": summary.identity.actions,
            "data_actions": summary.identity.data_actions,
            "note": summary.identity.control_vs_data_plane_note,
        }
        return CapabilitiesReport(
            connector_version=CONNECTOR_VERSION,
            platform="gcp",
            identity_posture=identity_posture,
            supported_methods=supported_methods,
            azure_surfaces_covered=surfaces,
            framework_pieces=_GCP_FRAMEWORK_PIECES,
        )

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
