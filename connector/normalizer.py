"""
Azure Common Asset Model Normalizer, AI Passport & Capabilities Builder (`connector/normalizer.py`).

Maps correlated Azure AI workloads, IaC registry state, and posture drift into:
1. 34-field cross-surface `CommonAssetRecord` instances with per-field Method ID provenance.
2. 11-section `AIPassport` governance profiles (differentiating `AI_AGENT` vs `NON_AGENT_AI_SYSTEM`).
3. `ConnectorCapabilitiesReport` summarizing identity posture, discovery methods, and all 9 framework pieces.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Iterable, Literal

from pydantic import BaseModel, Field

import registry
from cloud_adapters import adapter_for
from config import is_foundry_dataplane_enabled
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
    "R01": {"name": "ARM Resource Graph Inventory", "surface": "Control Plane"},
    "R02": {"name": "Cognitive Services & Foundry Deployments", "surface": "Native AI Services"},
    "R03": {"name": "Container & Web Compute Configuration", "surface": "Compute Workloads"},
    "R04": {"name": "Managed Identity & RBAC Role Assignments", "surface": "Identity & Access"},
    "R05": {"name": "RAI Content Filter & Guardrail Policies", "surface": "Safety Controls"},
    "R08": {"name": "IaC Declaration Matching (Bicep / Manifest)", "surface": "IaC & Registry"},
    "R09": {"name": "Azure Monitor Diagnostics & Token Metrics", "surface": "Platform Telemetry"},
    "R10": {"name": "VNet Flow Logs & Port-443 SNI Egress", "surface": "Network Egress"},
    "R14": {"name": "App Service & Container Console Log Mining", "surface": "Application Logs"},
    "O02": {"name": "Application Insights OTel GenAI Spans", "surface": "Agent Runtime Tracing"},
    "O07": {"name": "API Management AI Gateway Inspection", "surface": "AI Gateway"},
    "O08": {"name": "External AI Endpoint Egress Correlation", "surface": "Shadow AI Detection"},
    "C01": {"name": "Azure AI Search & Knowledge Store Discovery", "surface": "Data & RAG"},
    "C03": {"name": "Private Endpoint & VNet Placement Check", "surface": "Network Isolation"},
    "C04": {"name": "Azure Activity Audit Trail", "surface": "Control Plane Audit"},
    "C06": {"name": "Defender for Cloud AI Coverage", "surface": "Cloud Security"},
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


# Every field of the Common Asset Record spec, in spec order. group -> fields. `any_` fields count as populated when non-empty.
SPEC_FIELDS: dict[str, tuple[str, ...]] = {
    "identity": ("asset_id", "asset_type", "platform", "tenant_ref", "name"),
    "ownership": ("owner", "team_or_project"),
    "lifecycle": ("created_at", "updated_at", "status", "last_activity"),
    "ai_content": ("models", "tools", "mcp_servers", "knowledge_sources", "prompts_ref"),
    "access": ("credential_refs", "embedded_secret_flag", "data_reach", "exposure"),
    "evidence": ("collected_by", "collected_at", "confidence", "connector_version"),
    "change": ("change_event",),
    "cloud": ("region_or_location", "network_placement", "guardrails_attached", "invocation_logging", "iac_source"),
    "endpoint": ("device_id_or_user", "agent_product_version", "permission_mode", "hooks_skills_extensions", "local_models", "security_agent_state"),
}
# Fields where "none found" is a real answer (an empty list / False is information, not a gap).
_EMPTY_IS_ANSWER = {"models", "tools", "mcp_servers", "knowledge_sources", "credential_refs", "data_reach", "embedded_secret_flag", "guardrails_attached", "change_event"}


def record_completeness(asset: "CommonAssetRecord") -> dict[str, Any]:
    """Per spec field: populated | empty (a gap: we could not determine it) | not_applicable. `none found` counts as populated."""
    states: dict[str, str] = {}
    cloud_hosted = asset.cloud in ("azure", "aws", "gcp")
    for group, fields in SPEC_FIELDS.items():
        for f in fields:
            v = getattr(asset, f, None)
            if group == "endpoint" and cloud_hosted:  # a cloud-hosted agent has no device; only an endpoint connector can fill these
                states[f] = "not_applicable"
            elif isinstance(v, dict) and v.get("state") == "not_applicable":
                states[f] = "not_applicable"
            elif v in (None, "", [], {}) and f not in _EMPTY_IS_ANSWER:
                states[f] = "empty"
            else:
                states[f] = "populated"
    applicable = [k for k, v in states.items() if v != "not_applicable"]
    pop = [k for k in applicable if states[k] == "populated"]
    return {"fields": states, "populated": len(pop), "applicable": len(applicable), "pct": round(100.0 * len(pop) / len(applicable), 1) if applicable else 0.0,
            "gaps": [k for k in applicable if states[k] == "empty"]}


class CommonAssetRecord(BaseModel):
    # Identity
    asset_id: str
    asset_type: str
    cloud: str = "azure"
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
    service_kind: str = ""
    tags: dict[str, str] = Field(default_factory=dict)
    missing_governance_tags: list[str] = Field(default_factory=list)
    is_tag_shadow: bool = False
    policy_compliance_state: str = "Unknown"
    security_alerts: list[dict[str, Any]] = Field(default_factory=list)
    sentinel_incidents: list[dict[str, Any]] = Field(default_factory=list)
    actual_cost_30d: float | None = None
    cost_currency: str = "USD"
    cost_source: str = ""
    # Harmonisation (additive): cloud-neutral evidence the dashboards and passport read.
    observability: dict[str, Any] = Field(default_factory=dict)
    classification_evidence: dict[str, Any] = Field(default_factory=dict)
    network_attribution: dict[str, Any] = Field(default_factory=dict)
    connector_version: str = CONNECTOR_VERSION
    # Endpoint group of the Common Asset Record. Cloud-hosted agents have no device: reported as not_applicable, never silently empty.
    field_completeness: dict[str, Any] = Field(default_factory=dict)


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
    # Passport v2 (additive; the 11 sections above are unchanged)
    classification_evidence: dict[str, Any] = Field(default_factory=dict)
    network: dict[str, Any] = Field(default_factory=dict)
    observability: dict[str, Any] = Field(default_factory=dict)
    controls: dict[str, Any] = Field(default_factory=dict)
    lineage: dict[str, Any] = Field(default_factory=dict)
    cloud_specific: dict[str, Any] = Field(default_factory=dict)
    field_completeness: dict[str, Any] = Field(default_factory=dict)
    schema_version: str = "2"


class ConnectorCapabilitiesReport(BaseModel):
    connector_version: str = CONNECTOR_VERSION
    platform: str = "azure"
    clouds_supported: list[str] = Field(default_factory=lambda: ["azure", "gcp", "aws"])
    storage_backend: str = "sqlite"
    identity_posture: dict[str, Any]
    gcp_identity_posture: dict[str, Any] | None = None
    aws_identity_posture: dict[str, Any] | None = None
    supported_methods: list[dict[str, str]]
    azure_surfaces_covered: list[dict[str, Any]]
    gcp_surfaces_covered: list[dict[str, Any]] = Field(default_factory=list)
    aws_surfaces_covered: list[dict[str, Any]] = Field(default_factory=list)
    framework_pieces: list[dict[str, str]]
    optional_dataplanes: list[dict[str, Any]] = Field(default_factory=list)
    out_of_scope_above_reader: list[dict[str, str]] = Field(default_factory=list)


def _estimate_cost_usd(models: Iterable[str], tokens_in: int, tokens_out: int) -> tuple[float, str]:
    reg_fn = getattr(registry, "estimate_token_cost_usd", None)
    if callable(reg_fn):
        try:
            val = float(reg_fn(list(models), tokens_in, tokens_out))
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
    sk = str(w.service_kind or "").strip()
    if sk in ("AMLModel", "VertexModel") or w.workload_kind == "ML_MODEL":
        return "model"
    if w.workload_kind == "ML_TRAINING_JOB":
        return "training_job"
    if sk == "AzureBot":
        return "bot_service"
    if sk == "LogicApp":
        return "workflow_agent"
    return {
        "NATIVE_MODEL_SERVICE": "model_service",
        "MULTI_AGENT_SYSTEM": "multi_agent_system",
        "SINGLE_AGENT": "ai_agent",
        "STEALTH_SHADOW_LLM": "stealth_shadow_llm",
        "NON_AGENT_LLM_APP": "llm_application",
    }.get(w.workload_kind, "ai_workload")


def _map_methods(w: DiscoveredWorkload, iac_matched: bool, arm_data: dict[str, Any] | None) -> list[str]:
    methods: list[str] = ["R01"]
    if w.is_native_azure_ai:
        methods.extend(["R02", "R05"])
    else:
        methods.append("R03")
    if w.managed_identity_roles or w.local_auth_enabled is not None:
        methods.append("R04")
    if iac_matched:
        methods.append("R08")
    for src in w.discovery_sources:
        low = src.lower()
        if "diagnostics" in low or "metrics" in low:
            methods.append("R09")
        elif "app insights" in low or "otel" in low:
            methods.append("O02")
        elif "console" in low:
            methods.append("R14")
        elif "network" in low or "vnet" in low:
            methods.append("R10")
    if w.is_shadow_ai or w.network_egress_hosts:
        methods.append("O08")
    if arm_data:
        if arm_data.get("search_services"):
            methods.append("C01")
        if arm_data.get("private_endpoints"):
            methods.append("C03")
        if arm_data.get("defender_pricings"):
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
            if host and "mcp" in host.lower() and host not in seen_mcp:
                seen_mcp.add(host)
                mcp_servers.append({"name": host, "transport": "remote_http", "verified": False})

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

        raw_arm = w.raw_evidence or {}
        arm_meta = raw_arm.get("arm_account") or raw_arm.get("arm_compute") or {}
        workload_rid = str(w.resource_id or arm_meta.get("id") or "").lower()
        account_rid = str(arm_meta.get("account_id") or "").lower()
        for conn in arm_data.get("ai_connections") or []:
            cname = str(conn.get("name") or "")
            if not cname:
                continue
            parent_id = str(conn.get("parent_resource_id") or "").lower()
            is_shared = bool(conn.get("is_shared_to_all", False))
            belongs = (
                (workload_rid and parent_id == workload_rid)
                or (account_rid and parent_id == account_rid)
                or (workload_rid and parent_id and workload_rid.startswith(f"{parent_id}/"))
                or (is_shared and w.workload_kind == "NATIVE_MODEL_SERVICE")
            )
            if not belongs:
                continue
            category = str(conn.get("category") or "ai_connection")
            target = str(conn.get("target") or "")
            auth_type = str(conn.get("auth_type") or "")
            if "mcp" in f"{cname} {category} {target}".lower():
                if cname not in seen_mcp:
                    seen_mcp.add(cname)
                    mcp_servers.append(
                        {
                            "name": cname,
                            "transport": "ai_connection",
                            "target": target,
                            "auth_type": auth_type,
                            "verified": True,
                        }
                    )
            elif cname not in seen_ks:
                seen_ks.add(cname)
                knowledge.append(
                    {
                        "name": cname,
                        "kind": category,
                        "target": target,
                        "auth_type": auth_type,
                    }
                )
    return mcp_servers, knowledge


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
        cloud_name = str(w.cloud or "azure").lower()
        adapter = adapter_for(cloud_name)
        raw = w.raw_evidence or {}
        tenant_ref = adapter.tenant_ref(w, raw, summary) or summary.subscription_id
        asset_id = f"{cloud_name}:{tenant_ref}:{w.id}"

        arm_meta = raw.get("arm_account") or raw.get("arm_compute") or raw.get("gcp_resource") or raw.get("aws_resource") or {}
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
        prompts_ref = adapter.prompts_ref_hint(arm_meta) or hash_ref(prompts_seed)

        # IaC match & validation status
        decl = match_iac_declaration(w.name, w.resource_type, iac_decls)
        iac_matched = reg.iac_matched if reg is not None else (decl is not None)
        iac_matched = adapter.iac_matched(raw, iac_matched)
        iac_source_path = reg.iac_source if reg is not None else (decl["source"] if decl is not None else "")
        if reg is not None:
            validation_status = reg.validation_status
        elif iac_matched and (not w.is_shadow_ai) and w.app_insights_enabled:
            validation_status = "APPROVED_AI"
        else:
            validation_status = "SHADOW_AI"

        # Ownership & Lifecycle
        owner = reg.owner if (reg and reg.owner) else (tags.get("owner") or tags.get("Owner") or arm_meta.get("created_by"))
        team = (
            reg.team
            if (reg and reg.team)
            else (tags.get("team") or tags.get("project") or adapter.default_team(tenant_ref, summary))
        )
        created_at = str(arm_meta.get("created_at") or arm_meta.get("launch_time") or arm_meta.get("last_modified") or (reg.first_seen_at if reg else summary.scanned_at))
        updated_at = str(arm_meta.get("updated_at") or arm_meta.get("last_modified") or (reg.updated_at if reg else summary.scanned_at))
        status: Literal["retired", "active"] = "retired" if validation_status == "RETIRED" else "active"
        last_activity = _compute_last_activity(w, summary.scanned_at)

        # AI Content
        models_list = [
            {
                "name": m,
                "provider": w.providers[0] if w.providers else ("azure.ai.openai" if w.is_native_azure_ai else "external"),
                "deployment_source": adapter.deployment_source(w, raw),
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
        adapter.extend_knowledge_sources(raw, knowledge_sources)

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
        adapter.extend_credentials(w, raw, arm_meta, secret_env_re, credential_refs)

        secret_locations: list[str] = []
        inline_envs = list(arm_meta.get("inline_secret_env_names") or [])
        for env_name in inline_envs:
            secret_locations.append(f"arm_env:{env_name}")
        if not inline_envs and w.resource_type.lower() == "microsoft.web/sites":
            secret_refs_set = set(arm_meta.get("secret_ref_env_names") or [])
            for env_name in arm_meta.get("env_var_names") or []:
                if secret_env_re.search(str(env_name)) and env_name not in secret_refs_set:
                    secret_locations.append(f"app_setting:{env_name}")
        adapter.extend_secret_locations(w, raw, arm_meta, secret_env_re, secret_locations)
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
        exposure = adapter.exposure(w, arm_meta, arm_data)

        # Cloud placement & guardrails
        ext_bytes = sum(f.bytes_tx + f.bytes_rx for f in w.network_flows if f.is_external_ai)
        nsgs_list = list((arm_data or {}).get("nsgs") or [])
        wl_rg = str(arm_meta.get("resource_group") or "").lower()
        relevant_nsgs = [
            n for n in nsgs_list if not wl_rg or str(n.get("resource_group") or "").lower() == wl_rg
        ] or nsgs_list
        network_placement = {
            "fqdn": arm_meta.get("fqdn") or arm_meta.get("endpoint") or "",
            "vnet_subnet_id": arm_meta.get("vnet_subnet_id") or "",
            "private_endpoints": arm_meta.get("private_endpoint_connections") or [],
            "egress_hosts": w.network_egress_hosts,
            "external_egress_bytes_24h": ext_bytes,
            "easy_auth_enabled": arm_meta.get("easy_auth_enabled"),
            "easy_auth_unauthenticated_action": arm_meta.get("easy_auth_unauthenticated_action") or "",
            "nsg_allows_internet_outbound_443": (
                all(bool(n.get("allows_internet_outbound_443", True)) for n in relevant_nsgs)
                if relevant_nsgs
                else None
            ),
            "nsg_open_inbound_any_ports": sorted(
                {str(p) for n in relevant_nsgs for p in (n.get("open_inbound_any_ports") or [])}
            ),
            "nsg_custom_outbound_deny_rules": sorted(
                {str(r) for n in relevant_nsgs for r in (n.get("custom_outbound_deny_rules") or [])}
            ),
        }
        adapter.extend_network_placement(w, raw, arm_meta, network_placement)
        guardrails: list[dict[str, str]] = adapter.guardrails_prefix(arm_meta)
        for pol in arm_meta.get("rai_policies") or []:
            guardrails.append({"type": "azure_rai_policy", "name": str(pol)})
        for dep in arm_meta.get("deployments") or []:
            pol = dep.get("rai_policy")
            if pol and not any(g["name"] == pol for g in guardrails):
                guardrails.append({"type": "azure_rai_policy", "name": str(pol)})

        apim_gateways = (arm_data or {}).get("apim_gateways") or (
            [arm_meta] if w.resource_type.lower() == "microsoft.apimanagement/service" else []
        )
        for gw in apim_gateways:
            if not isinstance(gw, dict):
                continue
            gw_name = str(gw.get("name") or "apim")
            controls = gw.get("ai_gateway_controls") if isinstance(gw.get("ai_gateway_controls"), dict) else {}
            if not controls:
                continue
            if w.resource_type.lower() == "microsoft.apimanagement/service" or gw.get("ai_routes_detected"):
                for flag_key, label in (
                    ("token_limit_enabled", "llm-token-limit"),
                    ("content_safety_enabled", "llm-content-safety"),
                    ("emit_token_metric_enabled", "llm-emit-token-metric"),
                    ("semantic_cache_enabled", "llm-semantic-cache-lookup"),
                    ("rate_limit_enabled", "rate-limit"),
                    ("jwt_auth_enabled", "validate-jwt"),
                    ("managed_identity_backend_enabled", "authentication-managed-identity"),
                ):
                    if controls.get(flag_key):
                        g_name = f"{gw_name}:{label}"
                        if not any(g["name"] == g_name for g in guardrails):
                            guardrails.append({"type": "apim_ai_gateway", "name": g_name})

        invocation_logging = {
            "app_insights_enabled": w.app_insights_enabled,
            "diagnostic_settings_enabled": bool(arm_meta.get("diagnostic_settings_enabled", w.app_insights_enabled)),
            "sources": w.discovery_sources,
            "tokens_in_24h": w.tokens_in_24h,
            "tokens_out_24h": w.tokens_out_24h,
            "call_count_24h": w.call_count_24h,
            "runtime_stack": arm_meta.get("runtime_stack") or "",
            "function_names": list(arm_meta.get("function_names") or []),
            "diagnostic_destinations": list(
                arm_meta.get("diagnostic_destinations") or arm_meta.get("diagnostic_workspace_ids") or []
            ),
            "appsettings_blocked_for_reader": bool(arm_meta.get("appsettings_blocked_for_reader", False)),
        }
        adapter.extend_invocation_logging(w, raw, invocation_logging)
        iac_source = {
            "iac_matched": iac_matched,
            "source": iac_source_path,
            "template_name": decl.get("template_name", "") if decl else "",
            "resource_type": w.resource_type,
        }

        methods = _map_methods(w, iac_matched, arm_data)
        confidence = _confidence_for_workload(w)
        methods, confidence = adapter.methods_and_confidence(w, raw, methods, confidence)
        field_evidence: dict[str, FieldProvenance] = {
            "identity": FieldProvenance(collected_by=["R01"], collected_at=summary.scanned_at, confidence="high"),
            "ownership": FieldProvenance(collected_by=["R01", "R08"] if iac_matched else ["R01"], collected_at=summary.scanned_at, confidence="medium" if owner else "low"),
            "lifecycle": FieldProvenance(collected_by=[m for m in methods if m in {"R01", "O02", "R10", "C04"}] or ["R01"], collected_at=summary.scanned_at, confidence=confidence),
            "models": FieldProvenance(collected_by=["R02"] if w.is_native_azure_ai else [m for m in methods if m in {"O02", "R14", "O08"}] or ["R01"], collected_at=summary.scanned_at, confidence=confidence),
            "tools": FieldProvenance(collected_by=["O02"] if w.tools_observed else ["R01"], collected_at=summary.scanned_at, confidence="high" if w.tools_observed else "medium"),
            "access": FieldProvenance(collected_by=["R01", "R04"], collected_at=summary.scanned_at, confidence="high"),
            "network": FieldProvenance(collected_by=[m for m in methods if m in {"R01", "R10", "O08", "C03"}] or ["R01"], collected_at=summary.scanned_at, confidence=confidence),
            "logging": FieldProvenance(collected_by=[m for m in methods if m in {"R09", "O02", "R14"}] or ["R01"], collected_at=summary.scanned_at, confidence=confidence),
            "iac_source": FieldProvenance(collected_by=["R08"] if iac_matched else ["R01"], collected_at=summary.scanned_at, confidence="high" if iac_matched else "medium"),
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
                cloud=cloud_name,
                platform=cloud_name,
                tenant_ref=tenant_ref,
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
                service_kind=w.service_kind,
                tags=w.tags or {str(k): str(v) for k, v in tags.items()},
                missing_governance_tags=list(w.missing_governance_tags),
                is_tag_shadow=w.is_tag_shadow,
                policy_compliance_state=w.policy_compliance_state,
                security_alerts=list(w.security_alerts),
                sentinel_incidents=list(w.sentinel_incidents),
                actual_cost_30d=w.actual_cost_30d,
                cost_currency=w.cost_currency,
                cost_source=w.cost_source,
            )
        )

    _attach_harmonised_fields(assets, summary)
    return assets


def _attach_harmonised_fields(assets: list[CommonAssetRecord], summary: PostureSummary) -> None:
    """Fill the additive cloud-neutral fields (observability, classification evidence, network attribution) on every record."""
    from analyzer.observability import cloud_components, workload_observability

    comps = {c: cloud_components(summary, c) for c in {a.cloud for a in assets}}
    wl_by_id = {w.id: w for w in summary.workloads}
    for a in assets:
        a.observability = workload_observability(a, summary, components=comps[a.cloud]).model_dump()
        a.field_completeness = record_completeness(a)
        w = wl_by_id.get(a.asset_id.split(":", 2)[-1])
        raw = (w.raw_evidence if w is not None else None) or {}
        cls = raw.get("classification") or {}
        evidence = raw.get("evidence") or []
        a.classification_evidence = {
            "classification": cls.get("classification") or cls.get("label") or "",
            "strength": cls.get("strength") or "",
            "confidence": cls.get("confidence"),
            "telemetry_incomplete": bool(cls.get("telemetry_incomplete")),
            "signals": [{"signal": e.get("signal"), "strength": e.get("strength"), "source": e.get("source"), "summary": e.get("summary")} for e in evidence][:20],
        } if (cls or evidence) else {}
        fa = raw.get("flow_attribution") or {}
        enis = [e for e in raw.get("enis") or []]
        flows = [f for f in (w.network_flows if w is not None else []) if f.is_external_ai]
        a.network_attribution = {
            "egress_hosts": list(a.network_placement.get("egress_hosts") or []),
            "external_ai_flows": len(flows),
            "mapping_confidence": fa.get("mapping_confidence") if fa else (min((float(e.get("mapping_confidence") or 0) for e in enis), default=None)),
            "attributed_flows": fa.get("attributed", 0) if fa else 0,
            "ambiguous": bool(any(e.get("uncertain") for e in enis)) or (fa.get("mapping_confidence") is not None and float(fa.get("mapping_confidence") or 1) < 0.5),
        } if (flows or fa or enis or a.network_placement.get("egress_hosts")) else {}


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
                    "missing_governance_tags": asset.missing_governance_tags,
                    "is_tag_shadow": asset.is_tag_shadow,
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
                    "service_kind": asset.service_kind,
                    "guardrails_attached": asset.guardrails_attached,
                    "local_auth_enabled": w.local_auth_enabled,
                },
                permissions={
                    "managed_identity_roles": [r.model_dump() for r in w.managed_identity_roles],
                    "privileged_roles": priv_roles,
                    "has_privileged_role": bool(priv_roles),
                    "credential_refs": asset.credential_refs,
                    "embedded_secret_flag": asset.embedded_secret_flag,
                    "easy_auth_enabled": asset.network_placement.get("easy_auth_enabled"),
                },
                tools_and_mcp=tools_section,
                data_access={
                    "data_reach": asset.data_reach,
                    "knowledge_sources": asset.knowledge_sources,
                    "pii_indicators_observed": sorted({m.group(0) for m in pii_re.finditer(combined)}),
                    "external_egress_hosts": w.network_egress_hosts,
                    "external_egress_bytes_24h": asset.network_placement.get("external_egress_bytes_24h", 0),
                    "exposure": asset.exposure,
                    "nsg_allows_internet_outbound_443": asset.network_placement.get("nsg_allows_internet_outbound_443"),
                    "nsg_open_inbound_any_ports": asset.network_placement.get("nsg_open_inbound_any_ports", []),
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
                    "actual_cost_30d": asset.actual_cost_30d,
                    "cost_currency": asset.cost_currency,
                    "cost_source": asset.cost_source,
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
                    "policy_compliance_state": asset.policy_compliance_state,
                    "security_alerts_count": len(asset.security_alerts),
                    "sentinel_incidents_count": len(asset.sentinel_incidents),
                },
                telemetry_sources=list(dict.fromkeys([*w.discovery_sources, *asset.collected_by])),
                **_passport_v2_sections(asset, w, reg, failing),
            )
        )

    return passports


_CONTROL_ENV = {"aws": "AWS_CONTROL_ENABLED", "gcp": "GCP_CONTROL_ENABLED"}


def _passport_v2_sections(asset: CommonAssetRecord, w: DiscoveredWorkload, reg: RegistryRecord | None, failing: list[Any]) -> dict[str, Any]:
    """Cloud-neutral v2 passport sections. Names, booleans, counts and ids only."""
    import os

    adapter = adapter_for(asset.cloud)
    env = _CONTROL_ENV.get(asset.cloud)
    control_enabled = os.getenv(env, "").strip().lower() in ("1", "true", "yes", "on") if env else False
    quarantine = {
        "supported": env is not None,
        "execution_enabled": control_enabled,
        "mode": "advisory_only" if not control_enabled else "opt_in_dry_run_default",
        "protected": str(asset.tags.get("aispm-protected", "")).lower() == "true",
    }
    iac = asset.iac_source
    return {
        "classification_evidence": asset.classification_evidence,
        "network": {
            "exposure": asset.exposure,
            "egress_hosts": list(asset.network_placement.get("egress_hosts") or []),
            "external_egress_bytes_24h": asset.network_placement.get("external_egress_bytes_24h", 0),
            "attribution": asset.network_attribution,
            "private_endpoints": asset.network_placement.get("private_endpoints") or [],
        },
        "observability": asset.observability,
        "controls": {
            "guardrails": asset.guardrails_attached,
            "failing_rules": [f.rule_id for f in failing],
            "iac_status": "managed" if iac.get("iac_matched") else "unmanaged",
            "iac_source": iac.get("source", ""),
            "quarantine": quarantine,
            "policy_compliance_state": asset.policy_compliance_state,
        },
        "lineage": {
            "first_seen_at": reg.first_seen_at if reg else asset.created_at,
            "last_seen_at": asset.collected_at,
            "last_activity": asset.last_activity,
            "registry": {
                "validation_status": asset.validation_status,
                "triage_action": reg.triage_action if reg else "",
                "sla_hours": reg.sla_hours if reg else 72,
                "is_sla_overdue": reg.is_sla_overdue if reg else False,
            },
            "change_event": asset.change_event,
            "collected_by": asset.collected_by,
        },
        "cloud_specific": {asset.cloud: adapter.cloud_specific(w, w.raw_evidence or {}, asset)},
        "field_completeness": asset.field_completeness,
    }


def build_capabilities_report(
    summary: PostureSummary,
    arm_data: dict[str, Any] | None = None,
    *,
    storage_backend: str = "sqlite",
) -> ConnectorCapabilitiesReport:
    """Summarize connector identity posture, supported discovery methods, Azure surfaces, and 9 framework pieces."""
    catalog = getattr(registry, "DISCOVERY_METHOD_CATALOG", _FALLBACK_METHOD_CATALOG)
    supported_methods = [
        {"code": code, "name": meta.get("name", code), "surface": meta.get("surface", "")}
        for code, meta in catalog.items()
    ]

    # Cloud-specific method IDs (e.g. GCP G01-G06) appear only when that cloud has workloads in this scan.
    for cloud in sorted({str(w.cloud or "azure").lower() for w in summary.workloads}):
        for code, meta in adapter_for(cloud).extra_methods.items():
            supported_methods.append({"code": code, "name": meta.get("name", code), "surface": meta.get("surface", "")})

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
            "active_in_scan": bool((arm_data or {}).get("ml_workspaces")) or summary.aml_posture.workspaces_count > 0,
        },
        {
            "surface": "Microsoft Foundry Projects & Opt-In Agents",
            "resource_type": "microsoft.cognitiveservices/accounts/projects",
            "active_in_scan": summary.foundry_posture.projects_count > 0 or bool((arm_data or {}).get("foundry_projects")),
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
        {
            "surface": "Azure Policy Compliance (PolicyInsights)",
            "resource_type": "microsoft.policyinsights/policystates",
            "active_in_scan": summary.policy_compliance.status == "available",
        },
        {
            "surface": "Azure Activity Log Change Feed",
            "resource_type": "microsoft.insights/eventtypes/management",
            "active_in_scan": len(summary.activity_feed) > 0,
        },
        {
            "surface": "Azure Firewall, App Gateway & Private DNS",
            "resource_type": "microsoft.network/azurefirewalls",
            "active_in_scan": (
                summary.runtime_network_posture.azure_firewall.deployed_count > 0
                or summary.runtime_network_posture.application_gateway.deployed_count > 0
                or summary.runtime_network_posture.private_dns.deployed_count > 0
            ),
        },
        {
            "surface": "Azure Bot Service, Logic Apps & Container Instances",
            "resource_type": "microsoft.botservice/botservices",
            "active_in_scan": (
                len(summary.apim_and_acr_posture.bot_services) > 0
                or len(summary.apim_and_acr_posture.logic_apps) > 0
                or len(summary.apim_and_acr_posture.container_instances) > 0
            ),
        },
        {
            "surface": "Microsoft Purview, Databricks & Synapse Workspaces",
            "resource_type": "microsoft.purview/accounts",
            "active_in_scan": (
                len(summary.data_and_secrets_posture.purview_accounts) > 0
                or len(summary.data_and_secrets_posture.databricks_workspaces) > 0
                or len(summary.data_and_secrets_posture.synapse_workspaces) > 0
            ),
        },
        {
            "surface": "Defender Alerts, Sentinel Incidents & Cost Management",
            "resource_type": "microsoft.security/alerts",
            "active_in_scan": (
                summary.security_ops_posture.defender_alerts_count > 0
                or summary.security_ops_posture.sentinel_incidents_count > 0
                or len(summary.cost_by_asset) > 0
                or bool((summary.security_ops_posture.cost_management or {}).get("by_service"))
            ),
        },
    ]

    dp_enabled = summary.foundry_posture.dataplane_opt_in_enabled or is_foundry_dataplane_enabled()
    optional_dataplanes = [
        {
            "name": "Microsoft Foundry Agent Service Data Plane",
            "env_var": "CONNECTOR_ENABLE_FOUNDRY_DATAPLANE",
            "enabled": dp_enabled,
            "scope": "https://ai.azure.com/.default",
            "rbac_tradeoff_note": summary.foundry_posture.rbac_tradeoff_note,
        }
    ]

    gcp_posture = summary.gcp_posture
    gcp_surfaces = [
        {
            "surface": "Vertex AI (Models, Endpoints, Jobs & Agent Engine)",
            "resource_type": "aiplatform.googleapis.com/Endpoint",
            "active_in_scan": (
                gcp_posture.vertex.models_count > 0
                or gcp_posture.vertex.endpoints_count > 0
                or gcp_posture.vertex.reasoning_engines_count > 0
            ),
        },
        {
            "surface": "Gemini Enterprise / Discovery Engine",
            "resource_type": "discoveryengine.googleapis.com/Engine",
            "active_in_scan": (
                gcp_posture.discovery_engine.engines_count > 0
                or gcp_posture.discovery_engine.agents_count > 0
                or gcp_posture.discovery_engine.data_stores_count > 0
            ),
        },
        {
            "surface": "Cloud Run, Cloud Functions & Artifact Registry",
            "resource_type": "run.googleapis.com/Service",
            "active_in_scan": (
                gcp_posture.serverless.cloud_run_count > 0
                or gcp_posture.serverless.cloud_functions_count > 0
                or gcp_posture.serverless.artifact_registries_count > 0
            ),
        },
        {
            "surface": "Document AI, Managed AI Services & API Keys",
            "resource_type": "documentai.googleapis.com/Processor",
            "active_in_scan": len(gcp_posture.ai_services) > 0 or len(gcp_posture.api_keys) > 0,
        },
        {
            "surface": "GCP Runtime Network, Cloud Audit Logs & Org Policies",
            "resource_type": "compute.googleapis.com/Network",
            "active_in_scan": gcp_posture.enabled and (
                gcp_posture.runtime_network.vpcs_count > 0 or len(gcp_posture.audit_feed) > 0
            ),
        },
        {
            "surface": "GCP Artifact Analysis CVEs, Billing & GKE Control Plane",
            "resource_type": "containeranalysis.googleapis.com/Occurrence",
            "active_in_scan": gcp_posture.enabled and (
                bool(gcp_posture.artifact_analysis.get("occurrences_count"))
                or bool(gcp_posture.billing.get("projects"))
                or len(gcp_posture.gke_clusters) > 0
            ),
        },
    ]

    gcp_id = summary.gcp_identity or (gcp_posture.auth if gcp_posture.auth else None)

    aws_posture = summary.aws_posture
    aws_surfaces = [
        {
            "surface": "Amazon Bedrock (Models, Agents, Guardrails, Knowledge Bases, Invocation Logging)",
            "resource_type": "AWS::Bedrock::Agent",
            "active_in_scan": aws_posture.bedrock.agents_count > 0 or aws_posture.bedrock.provisioned_throughputs_count > 0 or aws_posture.bedrock.guardrails_count > 0,
        },
        {
            "surface": "Amazon SageMaker (Endpoints, Models, Notebooks, Jobs)",
            "resource_type": "AWS::SageMaker::Endpoint",
            "active_in_scan": aws_posture.sagemaker.endpoints_count > 0 or aws_posture.sagemaker.notebooks_count > 0 or aws_posture.sagemaker.jobs_count > 0,
        },
        {
            "surface": "Lambda, EC2, ECS & EKS AI Workloads",
            "resource_type": "AWS::Lambda::Function",
            "active_in_scan": aws_posture.compute.lambda_ai_count > 0 or aws_posture.compute.ecs_services_count > 0 or aws_posture.compute.eks_clusters_count > 0,
        },
        {
            "surface": "S3 Metadata, CloudWatch Logs & CloudTrail Audit",
            "resource_type": "AWS::CloudTrail::Trail",
            "active_in_scan": aws_posture.enabled and (aws_posture.runtime_network.cloudtrail.state != "unavailable" or aws_posture.compute.s3_buckets_count > 0),
        },
        {
            "surface": "AWS Runtime Network (ENI, VPC Flow Logs, Route 53 Resolver, Network Firewall)",
            "resource_type": "AWS::EC2::NetworkInterface",
            "active_in_scan": aws_posture.enabled and aws_posture.runtime_network.visibility_status != "unavailable",
        },
    ]
    aws_id = summary.aws_identity or (aws_posture.auth if aws_posture.auth else None)

    return ConnectorCapabilitiesReport(
        connector_version=CONNECTOR_VERSION,
        platform="multi-cloud" if (gcp_posture.enabled or aws_posture.enabled) else "azure",
        clouds_supported=["azure", "gcp", "aws"],
        storage_backend=storage_backend,
        identity_posture={
            "cloud": summary.identity.cloud,
            "client_id": summary.identity.client_id,
            "subscription_id": summary.identity.subscription_id,
            "is_least_privilege_reader": summary.identity.is_least_privilege_reader,
            "actions": summary.identity.actions,
            "data_actions": summary.identity.data_actions,
            "credential_type": summary.identity.credential_type,
            "secret_expires_at": summary.identity.secret_expires_at,
            "secret_days_remaining": summary.identity.secret_days_remaining,
            "recommended_auth_note": summary.identity.recommended_auth_note,
            "note": summary.identity.control_vs_data_plane_note,
        },
        gcp_identity_posture=gcp_id,
        aws_identity_posture=aws_id,
        supported_methods=supported_methods,
        azure_surfaces_covered=surfaces,
        gcp_surfaces_covered=gcp_surfaces,
        aws_surfaces_covered=aws_surfaces,
        framework_pieces=_FRAMEWORK_PIECES,
        optional_dataplanes=optional_dataplanes,
        out_of_scope_above_reader=list(getattr(registry, "OUT_OF_SCOPE_ABOVE_READER", ())),
    )
