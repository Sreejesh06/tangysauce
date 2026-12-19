"""
Multi-Cloud Common Asset Model Normalizer, AI Passport & Capabilities Builder (`connector/normalizer.py`).

Cloud-free orchestrator that maps correlated AI workloads, IaC registry state, and posture drift into:
1. Cross-surface `CommonAssetRecord` instances with typed `_RecordPart` sub-models and per-field Method ID provenance.
2. `AIPassport` v2 governance profiles (11 v1 sections + 6 additive v2 sections + completeness).
3. `ConnectorCapabilitiesReport` (`CapabilitiesReport`) summarizing identity posture, discovery methods, and covered surfaces.

All cloud-specific extraction, scoping, exposure, guardrail, credential, provenance, classification,
observability, and surface logic is delegated to `connector/cloud_adapters/*` via `adapter_for(cloud)`.
"""

from __future__ import annotations

import os
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Literal

from pydantic import BaseModel, ConfigDict, Field

import registry
from cloud_adapters import Confidence, Exposure, adapter_for
from cloud_adapters.gcp import GcpAdapter
from compliance_crosswalk import workload_compliance_frameworks
from config import ROOT_DIR
from models import DiscoveredWorkload, PostureDriftReport, PostureSummary
from redactor import hash_ref, sanitize_evidence_payload
from registry_store import RegistryRecord, ValidationStatus, discover_iac_declarations, match_iac_declaration

CONNECTOR_VERSION = "azure-aispm/0.2.0"

AssetType = Literal[
    "model_service",
    "multi_agent_system",
    "ai_agent",
    "stealth_shadow_llm",
    "llm_application",
    "ai_workload",
    "model",
    "training_job",
    "bot_service",
    "workflow_agent",
]
RiskLevel = Literal["SAFE", "GUARDED", "HIGH", "CRITICAL"]
RiskTier = Literal["TIER_1_CRITICAL", "TIER_2_HIGH", "TIER_3_GUARDED", "TIER_4_LOW"]
PolicyComplianceState = Literal["Compliant", "NonCompliant", "Exempt", "Unknown"]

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

_UPN_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_GUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_CONTROL_ENV: dict[str, str] = {"aws": "AWS_CONTROL_ENABLED", "gcp": "GCP_CONTROL_ENABLED"}
_OPT_IN_CONTROL_ENV: dict[str, str] = {**_CONTROL_ENV, "azure": "AZURE_CONTROL_ENABLED"}


class FieldProvenance(BaseModel):
    collected_by: list[str]
    connector_version: str = CONNECTOR_VERSION
    collected_at: str
    confidence: Confidence


# Every field of the Common Asset Record spec, in spec order. group -> fields.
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
_EMPTY_IS_ANSWER = {
    "models",
    "tools",
    "mcp_servers",
    "knowledge_sources",
    "credential_refs",
    "data_reach",
    "embedded_secret_flag",
    "guardrails_attached",
    "change_event",
}


def record_completeness(asset: "CommonAssetRecord") -> dict[str, Any]:
    """Per spec field: populated | empty (a gap: we could not determine it) | not_applicable. `none found` counts as populated."""
    states: dict[str, str] = {}
    cloud_hosted = asset.cloud in ("azure", "aws", "gcp")
    for group, fields in SPEC_FIELDS.items():
        for f in fields:
            v = getattr(asset, f, None)
            if group == "endpoint" and cloud_hosted:
                states[f] = "not_applicable"
            elif isinstance(v, dict) and v.get("state") == "not_applicable":
                states[f] = "not_applicable"
            elif v in (None, "", [], {}) and f not in _EMPTY_IS_ANSWER:
                states[f] = "empty"
            else:
                states[f] = "populated"
    applicable = [k for k, v in states.items() if v != "not_applicable"]
    pop = [k for k in applicable if states[k] == "populated"]
    return {
        "fields": states,
        "populated": len(pop),
        "applicable": len(applicable),
        "pct": round(100.0 * len(pop) / len(applicable), 1) if applicable else 0.0,
        "gaps": [k for k in applicable if states[k] == "empty"],
    }


class _RecordPart(BaseModel):
    """Typed sub-record that also reads like a dict (`.get`, `[key]`, `in`), and keeps unknown extra keys.

    Cloud adapters and the harmonisation layer build these from plain dicts; the typed fields stay the contract.
    """

    model_config = ConfigDict(extra="allow")

    def get(self, key: str, default: Any = None) -> Any:
        val = getattr(self, key, default)
        return default if val is None and default is not None else val

    def __getitem__(self, key: str) -> Any:
        try:
            return getattr(self, key)
        except AttributeError as exc:
            raise KeyError(key) from exc

    def __setitem__(self, key: str, value: Any) -> None:
        setattr(self, key, value)

    def __contains__(self, key: object) -> bool:
        return isinstance(key, str) and (key in type(self).model_fields or key in (self.model_extra or {}))

    def keys(self) -> list[str]:
        return list(self.model_dump().keys())

    def items(self) -> list[tuple[str, Any]]:
        return list(self.model_dump().items())

    def values(self) -> list[Any]:
        return list(self.model_dump().values())


class ModelAsset(_RecordPart):
    name: str
    provider: str = "unknown"
    deployment_source: str = "telemetry"
    version: str | None = None


class ToolAsset(_RecordPart):
    name: str
    call_count: int = 1
    risk_category: Literal["high", "standard"] = "standard"


class McpServerAsset(_RecordPart):
    name: str
    transport: str = "unknown"
    verified: bool = False
    target: str | None = None
    auth_type: str | None = None


class KnowledgeSourceAsset(_RecordPart):
    name: str
    kind: str
    role: str | None = None
    target: str | None = None
    auth_type: str | None = None


class CredentialRefAsset(_RecordPart):
    kind: str
    role_name: str | None = None
    role_guid: str | None = None
    scope: str | None = None
    is_privileged: bool | None = None
    enabled: bool | None = None
    env_name: str | None = None


class NetworkPlacement(_RecordPart):
    fqdn: str = ""
    vnet_subnet_id: str = ""
    private_endpoints: list[Any] = Field(default_factory=list)
    egress_hosts: list[str] = Field(default_factory=list)
    external_egress_bytes_24h: int = 0
    easy_auth_enabled: bool | None = None
    easy_auth_unauthenticated_action: str = ""
    nsg_allows_internet_outbound_443: bool | None = None
    nsg_open_inbound_any_ports: list[str] = Field(default_factory=list)
    nsg_custom_outbound_deny_rules: list[str] = Field(default_factory=list)


class InvocationLogging(_RecordPart):
    app_insights_enabled: bool = False
    diagnostic_settings_enabled: bool = False
    sources: list[str] = Field(default_factory=list)
    tokens_in_24h: int = 0
    tokens_out_24h: int = 0
    call_count_24h: int = 0
    runtime_stack: str = ""
    function_names: list[str] = Field(default_factory=list)
    diagnostic_destinations: list[str] = Field(default_factory=list)
    appsettings_blocked_for_reader: bool = False


class IaCSource(_RecordPart):
    iac_matched: bool = False
    source: str = ""
    template_name: str = ""
    resource_type: str = ""
    has_security_drift: bool = False
    security_drift: list[dict[str, Any]] = Field(default_factory=list)


class ChangeEvent(_RecordPart):
    has_drift: bool = False
    drift_status: str = "NO_BASELINE"
    events: list[dict[str, Any]] = Field(default_factory=list)


class CommonAssetRecord(BaseModel):
    # Identity
    asset_id: str
    asset_type: AssetType = "ai_workload"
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
    exposure: Exposure = "public_endpoint"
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
    confidence: Confidence = "medium"
    field_evidence: dict[str, FieldProvenance] = Field(default_factory=dict)
    change_event: ChangeEvent = Field(default_factory=ChangeEvent)
    redaction_applied: bool = True
    redacted_items_count: int = 0
    # Governance context
    cloud: str = "azure"  # azure | gcp | aws
    service_kind: str = ""
    tags: dict[str, str] = Field(default_factory=dict)
    missing_governance_tags: list[str] = Field(default_factory=list)  # subset of owner | agent | repo
    is_tag_shadow: bool = False
    policy_compliance_state: str = "Unknown"  # Compliant | NonCompliant | Exempt | Unknown
    # Governance summary
    validation_status: ValidationStatus = "PENDING_REVIEW"
    governance_state: str = ""
    reconciliation_state: str = ""
    integrity_drift_state: str = "IN_SYNC"
    change_pending_flag: bool = False
    match_tier: int | None = None
    match_confidence: float = 0.0
    coverage_level: str = "NONE"
    reconciliation_explanation: dict[str, Any] = Field(default_factory=dict)
    consumer_refs: list[dict[str, Any]] = Field(default_factory=list)
    created_by_hint: str | None = None
    risk_score: int = 0
    risk_level: RiskLevel = "SAFE"
    risk_tier: RiskTier = "TIER_4_LOW"
    # Security operations and cost (Defender alerts, Sentinel incidents, Cost Management actuals)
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
    governance_state: str = ""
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
    compliance_frameworks: dict[str, list[str]] = Field(default_factory=dict)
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


# ---------------------------------------------------------------------------
# Cloud-neutral helper functions
# ---------------------------------------------------------------------------


def _estimate_cost_usd(models: Iterable[str], tokens_in: int, tokens_out: int) -> tuple[float, str]:
    reg_fn: Any = getattr(registry, "estimate_token_cost_with_source", None)
    if callable(reg_fn):
        try:
            res: Any = reg_fn(list(models), tokens_in, tokens_out)
            usd, src = res[0], res[1]
            return round(float(usd), 6), str(src)
        except Exception:
            pass

    reg_basic: Any = getattr(registry, "estimate_token_cost_usd", None)
    if callable(reg_basic):
        try:
            val: Any = reg_basic(list(models), tokens_in, tokens_out)
            return round(float(val), 6), "registry.MODEL_TOKEN_PRICING_USD_PER_1M"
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


def _risk_tier_from_level(risk_level: str) -> RiskTier:
    mapping: dict[str, RiskTier] = {
        "CRITICAL": "TIER_1_CRITICAL",
        "HIGH": "TIER_2_HIGH",
        "GUARDED": "TIER_3_GUARDED",
        "SAFE": "TIER_4_LOW",
    }
    return mapping.get(risk_level.upper(), "TIER_4_LOW")


def _safe_risk_level(risk_level: str) -> RiskLevel:
    mapping: dict[str, RiskLevel] = {
        "SAFE": "SAFE",
        "GUARDED": "GUARDED",
        "HIGH": "HIGH",
        "CRITICAL": "CRITICAL",
    }
    return mapping.get(str(risk_level or "").upper(), "SAFE")


# AWS playbook-delta service kinds (`<service>:<resource_type>` from `correlate_aws_inventory`).
_AWS_MODEL_KINDS = frozenset({"bedrock:custom_model", "bedrock:imported_model", "bedrock:custom_model_deployment"})
_AWS_TRAINING_KINDS = frozenset({"sagemaker:transform_job", "sagemaker:tuning_job",
                                 "sagemaker:automl_job"})
_AWS_WORKFLOW_KINDS = frozenset({"stepfunctions:state_machine", "bedrock:flow"})


def _asset_type_from_workload(w: DiscoveredWorkload) -> AssetType:
    sk = str(w.service_kind or "").strip()
    if sk in ("AMLModel", "VertexModel") or w.workload_kind == "ML_MODEL" or sk in _AWS_MODEL_KINDS:
        return "model"
    if w.workload_kind == "ML_TRAINING_JOB" or sk in _AWS_TRAINING_KINDS:
        return "training_job"
    if sk in _AWS_WORKFLOW_KINDS:
        return "workflow_agent"
    if sk in ("AzureBot", "copilot_studio"):
        return "bot_service"
    if sk in ("LogicApp", "m365_agent"):
        return "workflow_agent"
    mapping: dict[str, AssetType] = {
        "NATIVE_MODEL_SERVICE": "model_service",
        "MULTI_AGENT_SYSTEM": "multi_agent_system",
        "SINGLE_AGENT": "ai_agent",
        "STEALTH_SHADOW_LLM": "stealth_shadow_llm",
        "NON_AGENT_LLM_APP": "llm_application",
    }
    return mapping.get(w.workload_kind, "ai_workload")


def _canonical_policy_state(raw: str) -> PolicyComplianceState:
    mapping: dict[str, PolicyComplianceState] = {
        "compliant": "Compliant",
        "noncompliant": "NonCompliant",
        "exempt": "Exempt",
    }
    return mapping.get(str(raw or "").strip().lower(), "Unknown")


def _infer_platform(
    summary: PostureSummary,
    arm_data: dict[str, Any] | None = None,
    explicit_platform: str | None = None,
) -> Literal["azure", "gcp"]:
    """Detect whether this call is a single-project GCP scan (`platform='gcp'`) vs Azure / multi-cloud."""
    if explicit_platform:
        low = str(explicit_platform).strip().lower()
        if low == "gcp":
            return "gcp"
        if low == "azure":
            return "azure"
    if str((arm_data or {}).get("platform") or "").strip().lower() == "gcp":
        return "gcp"
    # Multi-cloud scans list GCP/AWS in `clouds_scanned`; the single-project GCP scan leaves it default.
    if {"gcp", "aws"} & {str(c).lower() for c in (summary.clouds_scanned or [])}:
        return "azure"
    for w in summary.workloads:
        if "gcp_resource" in (w.raw_evidence or {}) or "googleapis.com/" in w.resource_type.lower():
            return "gcp"
    return "azure"


def _resolve_workload_cloud(w: DiscoveredWorkload, resolved_platform: str | None = None) -> str:
    """Resolve the authoritative cloud name for one workload (dispatches cleanly to `adapter_for`)."""
    if resolved_platform == "gcp":
        return "gcp"
    explicit = str(w.cloud or "").strip().lower()
    if explicit and explicit != "azure":
        return explicit
    raw = w.raw_evidence or {}
    rtype = str(w.resource_type or "").lower()
    if "gcp_resource" in raw or "googleapis.com/" in rtype:
        return "gcp"
    if "aws_resource" in raw or rtype.startswith("aws::"):
        return "aws"
    return explicit or "azure"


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


def _compute_last_activity(w: DiscoveredWorkload, extra_timestamps: Iterable[str], fallback: str) -> str:
    timestamps: list[str] = []
    for tr in w.traces:
        for sp in tr.spans:
            if sp.timestamp:
                timestamps.append(sp.timestamp)
    for nf in w.network_flows:
        if nf.timestamp:
            timestamps.append(nf.timestamp)
    audit = (w.raw_evidence or {}).get("activity_audit") or {}
    if isinstance(audit, dict) and audit.get("last_event"):
        timestamps.append(str(audit["last_event"]))
    for ts in extra_timestamps:
        if ts:
            timestamps.append(str(ts))
    return max(timestamps) if timestamps else fallback


def _extract_base_mcp_and_knowledge(
    w: DiscoveredWorkload,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], set[str], set[str]]:
    """Cloud-neutral MCP and knowledge extraction from observed tools and OTel traces."""
    mcp_servers: list[dict[str, Any]] = []
    seen_mcp: set[str] = set()
    for tool in w.tools_observed:
        if "mcp" in tool.lower() and tool not in seen_mcp:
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

    knowledge: list[dict[str, Any]] = []
    seen_ks: set[str] = set()
    for tool in w.tools_observed:
        if any(k in tool.lower() for k in ("sql", "search", "rag", "vector", "lookup", "db")) and tool not in seen_ks:
            seen_ks.add(tool)
            knowledge.append({"name": tool, "kind": "tool_data_source"})
    return mcp_servers, knowledge, seen_mcp, seen_ks


def _collect_known_upns(
    arm_data: dict[str, Any] | None,
    workloads: Iterable[DiscoveredWorkload],
) -> dict[str, str]:
    """alias (UPN local part, lowercased) -> UPN, from identities the scan itself observed.

    Ambiguous aliases (mapping to multiple distinct UPNs) are dropped.
    """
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
        for val in raw.values():
            if isinstance(val, dict):
                _add(val.get("created_by"))
        audit = raw.get("activity_audit") or {}
        if isinstance(audit, dict):
            _add(audit.get("created_by"))
            _add(audit.get("caller"))
    return {alias: next(iter(upns)) for alias, upns in seen.items() if len(upns) == 1}


def _canonical_owner(raw: Any, known_upns: dict[str, str]) -> tuple[str | None, str]:
    """Normalize an owner value to a lowercase UPN/email.

    Returns `(owner, how)` where `how` is one of: `upn`, `alias_resolved`, `principal_id`, `unresolved`.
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


# ---------------------------------------------------------------------------
# Cloud-free Common Asset Normalizer
# ---------------------------------------------------------------------------


def normalize_posture(
    summary: PostureSummary,
    drift: PostureDriftReport | None = None,
    registry_records: list[RegistryRecord] | None = None,
    arm_data: dict[str, Any] | None = None,
    *,
    platform: str | None = None,
    root_dir: Path | None = None,
) -> list[CommonAssetRecord]:
    """Normalize `PostureSummary` workloads across all clouds via `cloud_adapters`."""
    resolved_platform = _infer_platform(summary, arm_data, platform)
    reg_by_id = {r.workload_id: r for r in (registry_records or [])}
    reg_by_asset = {r.asset_id: r for r in (registry_records or [])}
    iac_decls = discover_iac_declarations(root_dir=root_dir) if root_dir is not None else discover_iac_declarations()
    secret_env_re = getattr(registry, "SECRET_ENV_NAME_PATTERN", _FALLBACK_SECRET_ENV_RE)
    high_risk_keywords = getattr(registry, "HIGH_RISK_TOOL_KEYWORDS", ("shell", "exec", "sql", "refund", "delete"))

    drift_by_wl: dict[str, list[dict[str, Any]]] = {}
    if drift and drift.events:
        for ev in drift.events:
            drift_by_wl.setdefault(ev.workload_id, []).append(ev.model_dump())

    known_upns = _collect_known_upns(arm_data, summary.workloads)
    scan_ctxs: dict[str, dict[str, Any]] = {}
    wl_ctx_by_asset_id: dict[str, dict[str, Any]] = {}
    assets: list[CommonAssetRecord] = []

    for w in summary.workloads:
        raw = w.raw_evidence or {}
        cloud_name = _resolve_workload_cloud(w, resolved_platform)
        adapter = adapter_for(cloud_name)

        if cloud_name not in scan_ctxs:
            scan_ctxs[cloud_name] = adapter.prepare_scan(summary, arm_data)
        scan_ctx = scan_ctxs[cloud_name]

        meta = adapter.resource_meta(raw)
        tags = adapter.extract_tags(meta)
        tenant_ref, scope = adapter.tenant_and_scope(w, raw, meta, summary)
        tenant_ref = tenant_ref or summary.subscription_id
        wl_ctx = adapter.prepare_workload(w, raw, meta, tenant_ref, scope, scan_ctx)

        asset_id = f"{cloud_name}:{tenant_ref}:{w.id}"
        wl_ctx_by_asset_id[asset_id] = wl_ctx
        reg = reg_by_asset.get(asset_id) or reg_by_id.get(w.id)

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
                *(str(c.get("domain", "")) for c in raw.get("console_ai_hits", []) if isinstance(c, dict)),
            ]
        )
        prompts_ref = adapter.prompts_ref_hint(meta) or hash_ref(prompts_seed)

        # IaC match & validation status
        decl = match_iac_declaration(w.name, w.resource_type, iac_decls)
        iac_matched = reg.iac_matched if reg is not None else (decl is not None)
        iac_matched = adapter.iac_matched(raw, iac_matched)
        iac_source_path = reg.iac_source if reg is not None else (decl["source"] if decl is not None else "")
        if not iac_source_path and not iac_matched:
            remote_repo = str(meta.get("git_repository_link") or tags.get("repo") or "").strip()
            if remote_repo:
                iac_source_path = remote_repo
        if reg is not None:
            validation_status: ValidationStatus = reg.validation_status
            governance_state = reg.governance_state
        else:
            validation_status = "PENDING_REVIEW"
            governance_state = ""

        # Ownership & Lifecycle
        raw_audit = raw.get("activity_audit")
        audit_obj: dict[str, Any] = raw_audit if isinstance(raw_audit, dict) else {}
        audit_created_by = str(audit_obj.get("created_by") or audit_obj.get("createdBy") or "").strip() or None
        if reg is not None:
            owner_candidates: list[Any] = [reg.owner]
        else:
            w_tag_owner, _ = registry.resolve_owner_team(w.tags)
            meta_tag_owner, _ = registry.resolve_owner_team(tags)
            owner_candidates = [w_tag_owner, meta_tag_owner]
        owner: str | None = None
        owner_how = "unresolved"
        for cand in owner_candidates:
            owner, owner_how = _canonical_owner(cand, known_upns)
            if owner:
                break
        tag_created_by = next(
            (
                str(tv).strip()
                for tm in (w.tags or {}, tags or {})
                for tk, tv in tm.items()
                if str(tk).strip().lower() in {"created_by", "createdby"} and str(tv or "").strip()
            ),
            None,
        )
        created_by_hint: str | None = (
            (reg.created_by_hint if reg and reg.created_by_hint else None)
            or (str(meta.get("created_by") or meta.get("createdBy") or "").strip() or None)
            or audit_created_by
            or tag_created_by
        )
        team = (
            reg.team
            if (reg and reg.team)
            else (tags.get("team") or tags.get("project") or scope or adapter.default_team(tenant_ref, scope, summary))
        )
        created_at = str(
            meta.get("created_at")
            or meta.get("launch_time")
            or meta.get("last_modified")
            or (reg.first_seen_at if reg else summary.scanned_at)
        )
        updated_at = str(
            meta.get("updated_at")
            or meta.get("last_modified")
            or (reg.updated_at if reg else summary.scanned_at)
        )
        status: Literal["retired", "active"] = "retired" if validation_status == "RETIRED" else "active"
        last_activity = _compute_last_activity(
            w,
            adapter.extra_activity_timestamps(w, raw, meta),
            summary.scanned_at,
        )

        # AI Content
        default_provider = adapter.default_model_provider(w, raw)
        default_dep_source = adapter.deployment_source(w, raw)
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

        mcp_dicts, ks_dicts, seen_mcp, seen_ks = _extract_base_mcp_and_knowledge(w)
        adapter.extend_mcp_and_knowledge(
            w, raw, meta, scan_ctx, wl_ctx, mcp_dicts, ks_dicts, seen_mcp, seen_ks
        )
        mcp_servers = [McpServerAsset(**m) for m in mcp_dicts]
        knowledge_sources = [KnowledgeSourceAsset(**k) for k in ks_dicts]

        # Access & Secrets
        cred_dicts: list[dict[str, Any]] = [
            {
                "kind": adapter.role_credential_kind,
                "role_name": role.role_name,
                "role_guid": role.role_guid,
                "scope": role.scope,
                "is_privileged": role.is_privileged,
            }
            for role in w.managed_identity_roles
        ]
        adapter.extend_credentials(w, raw, meta, secret_env_re, cred_dicts)
        credential_refs = [CredentialRefAsset(**c) for c in cred_dicts]

        secret_locations: list[str] = []
        adapter.extend_secret_locations(w, raw, meta, secret_env_re, secret_locations)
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
        exposure = adapter.exposure(w, raw, meta, scan_ctx, wl_ctx)

        # Cloud placement, guardrails, logging & IaC
        ext_bytes = sum(f.bytes_tx + f.bytes_rx for f in w.network_flows if f.is_external_ai)
        placement: dict[str, Any] = {
            "fqdn": str(meta.get("fqdn") or meta.get("endpoint") or meta.get("uri") or meta.get("scoring_uri") or ""),
            "vnet_subnet_id": str(meta.get("vnet_subnet_id") or meta.get("subnetwork") or meta.get("network") or ""),
            "private_endpoints": [],
            "egress_hosts": list(w.network_egress_hosts),
            "external_egress_bytes_24h": ext_bytes,
            "easy_auth_enabled": None,
            "easy_auth_unauthenticated_action": "",
            "nsg_allows_internet_outbound_443": None,
            "nsg_open_inbound_any_ports": [],
            "nsg_custom_outbound_deny_rules": [],
        }
        adapter.extend_network_placement(w, raw, meta, scan_ctx, wl_ctx, placement)
        network_placement = NetworkPlacement(**placement)

        guardrails = adapter.build_guardrails(w, raw, meta, scan_ctx, wl_ctx)

        logging_facts: dict[str, Any] = {
            "app_insights_enabled": w.app_insights_enabled,
            "diagnostic_settings_enabled": bool(meta.get("diagnostic_settings_enabled", w.app_insights_enabled)),
            "sources": list(w.discovery_sources),
            "tokens_in_24h": w.tokens_in_24h,
            "tokens_out_24h": w.tokens_out_24h,
            "call_count_24h": w.call_count_24h,
            "runtime_stack": "",
            "function_names": [],
            "diagnostic_destinations": [],
            "appsettings_blocked_for_reader": False,
        }
        adapter.extend_invocation_logging(w, raw, meta, logging_facts)
        invocation_logging = InvocationLogging(**logging_facts)

        security_drift = (
            [dict(d) for d in reg.iac_drift if isinstance(d, dict)]
            if (reg is not None and reg.iac_drift)
            else []
        )
        has_security_drift = bool((reg is not None and reg.has_iac_drift) or security_drift)
        iac_source = IaCSource(
            iac_matched=iac_matched,
            source=iac_source_path,
            template_name=decl.get("template_name", "") if decl else "",
            resource_type=w.resource_type,
            has_security_drift=has_security_drift,
            security_drift=security_drift,
        )

        # Provenance & Field Evidence
        methods, confidence = adapter.methods_and_confidence(
            w,
            raw,
            meta,
            iac_matched=iac_matched,
            embedded_secret_flag=embedded_secret_flag,
            has_mcp=bool(mcp_servers),
            scan_ctx=scan_ctx,
            wl_ctx=wl_ctx,
        )
        raw_fe = adapter.field_evidence_map(
            w,
            methods,
            confidence,
            iac_matched=iac_matched,
            owner_how=owner_how,
        )
        field_evidence: dict[str, FieldProvenance] = {
            group: FieldProvenance(
                collected_by=list(group_methods),
                collected_at=summary.scanned_at,
                confidence=group_conf,
            )
            for group, (group_methods, group_conf) in raw_fe.items()
        }

        drift_events = list(drift_by_wl.get(w.id, []))
        if has_security_drift and not any(
            isinstance(ev, dict)
            and (ev.get("drift_type") == "IAC_SECURITY_DRIFT" or ev.get("event_type") == "IAC_SECURITY_DRIFT")
            for ev in drift_events
        ):
            controls = [
                str(d.get("control") or "")
                for d in security_drift
                if isinstance(d, dict) and d.get("control")
            ]
            sev = "HIGH" if any(
                str(d.get("severity") or "").lower() in ("high", "critical")
                for d in security_drift
                if isinstance(d, dict)
            ) else "GUARDED"
            drift_events.append(
                {
                    "drift_id": f"iac-drift:{w.id}",
                    "drift_type": "IAC_SECURITY_DRIFT",
                    "severity": sev,
                    "workload_id": w.id,
                    "workload_name": w.name,
                    "title": f"IaC security posture drift on {w.name}",
                    "detail": "; ".join(
                        str(d.get("summary") or d.get("control") or "")
                        for d in security_drift
                        if isinstance(d, dict)
                    ),
                    "controls": controls,
                    "previous_value": "declared_hardened",
                    "current_value": "live_weakened",
                }
            )
        change_event = ChangeEvent(
            has_drift=bool(drift_events) or has_security_drift,
            drift_status=drift.status if drift else "NO_BASELINE",
            events=drift_events,
        )

        assets.append(
            CommonAssetRecord(
                asset_id=asset_id,
                asset_type=_asset_type_from_workload(w),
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
                cloud=cloud_name,
                service_kind=w.service_kind,
                tags=dict(w.tags) or {str(k): str(v) for k, v in tags.items()},
                missing_governance_tags=list(w.missing_governance_tags),
                is_tag_shadow=w.is_tag_shadow,
                policy_compliance_state=_canonical_policy_state(w.policy_compliance_state),
                validation_status=validation_status,
                governance_state=governance_state,
                reconciliation_state=(reg.reconciliation_state if reg is not None else ""),
                integrity_drift_state=(reg.integrity_drift_state if reg is not None else "IN_SYNC"),
                change_pending_flag=(bool(reg.change_pending_flag) if reg is not None else False),
                match_tier=(reg.match_tier if reg is not None else None),
                match_confidence=(float(reg.match_confidence) if reg is not None else 0.0),
                coverage_level=(reg.coverage_level if reg is not None else "NONE"),
                reconciliation_explanation=(dict(reg.reconciliation_explanation) if reg is not None else {}),
                consumer_refs=(list((reg.reconciliation_explanation or {}).get("consumer_refs") or []) if reg is not None else []),
                created_by_hint=created_by_hint,
                risk_score=w.risk_score,
                risk_level=_safe_risk_level(w.risk_level),
                risk_tier=_risk_tier_from_level(w.risk_level),
                security_alerts=list(w.security_alerts),
                sentinel_incidents=list(w.sentinel_incidents),
                actual_cost_30d=w.actual_cost_30d,
                cost_currency=w.cost_currency,
                cost_source=w.cost_source,
            )
        )

    _attach_harmonised_fields(assets, summary, scan_ctxs=scan_ctxs, wl_ctx_by_asset_id=wl_ctx_by_asset_id)
    return assets


def _attach_harmonised_fields(
    assets: list[CommonAssetRecord],
    summary: PostureSummary,
    *,
    scan_ctxs: dict[str, dict[str, Any]] | None = None,
    wl_ctx_by_asset_id: dict[str, dict[str, Any]] | None = None,
) -> None:
    """Fill the additive cloud-neutral fields (observability, classification evidence, network attribution, completeness)."""
    from analyzer.observability import cloud_components, workload_observability

    comps = {c: cloud_components(summary, c) for c in {a.cloud for a in assets}}
    wl_by_id = {w.id: w for w in summary.workloads}
    sc_map = scan_ctxs or {}
    wc_map = wl_ctx_by_asset_id or {}

    for a in assets:
        # Preserve golden Azure asset snapshot compatibility (`dns.fix_hint == ""`) while
        # `cloud_observability()` (`/api/observability`) surfaces `AzureAdapter.observability_fix_hints["dns"]`.
        suppress = frozenset({"dns"}) if a.cloud == "azure" else frozenset()
        a.observability = workload_observability(
            a, summary, components=comps[a.cloud], suppress_fix_hints=suppress
        ).model_dump()
        a.field_completeness = record_completeness(a)

        w = wl_by_id.get(a.asset_id.split(":", 2)[-1])
        raw = (w.raw_evidence if w is not None else None) or {}
        adapter = adapter_for(a.cloud)
        meta = adapter.resource_meta(raw)
        if w is not None:
            a.classification_evidence = adapter.classification_evidence(
                w,
                raw,
                meta,
                sc_map.get(a.cloud, {}),
                wc_map.get(a.asset_id, {}),
            )
        else:
            a.classification_evidence = {}

        fa = raw.get("flow_attribution") or {}
        enis = [e for e in (raw.get("enis") or []) if isinstance(e, dict)]
        flows = [f for f in (w.network_flows if w is not None else []) if f.is_external_ai]
        egress_hosts = list(a.network_placement.get("egress_hosts") or [])
        a.network_attribution = (
            {
                "egress_hosts": egress_hosts,
                "external_ai_flows": len(flows),
                "mapping_confidence": (
                    fa.get("mapping_confidence")
                    if fa
                    else min((float(e.get("mapping_confidence") or 0) for e in enis), default=None)
                ),
                "attributed_flows": fa.get("attributed", 0) if fa else 0,
                "ambiguous": bool(any(e.get("uncertain") for e in enis))
                or (fa.get("mapping_confidence") is not None and float(fa.get("mapping_confidence") or 1) < 0.5),
            }
            if (flows or fa or enis or egress_hosts)
            else {}
        )


# ---------------------------------------------------------------------------
# AI Passport v2 Builder
# ---------------------------------------------------------------------------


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


def _passport_v2_sections(
    asset: CommonAssetRecord,
    w: DiscoveredWorkload,
    reg: RegistryRecord | None,
    failing: list[Any],
) -> dict[str, Any]:
    """Cloud-neutral v2 passport sections. Names, booleans, counts and ids only."""
    adapter = adapter_for(asset.cloud)
    env = _CONTROL_ENV.get(asset.cloud)
    opt_in_env = _OPT_IN_CONTROL_ENV.get(asset.cloud)
    control_enabled = os.getenv(opt_in_env, "").strip().lower() in ("1", "true", "yes", "on") if opt_in_env else False
    protected = any(
        str(v).strip().lower() == "true"
        for k, v in asset.tags.items()
        if str(k).strip().lower() in ("aispm-protected", "aispm:protected")
    )
    quarantine = {
        "supported": (env is not None) or control_enabled,
        "execution_enabled": control_enabled,
        "mode": "advisory_only" if not control_enabled else "opt_in_dry_run_default",
        "protected": protected,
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
            "has_iac_security_drift": bool(iac.get("has_security_drift") or iac.get("security_drift")),
            "iac_security_drift": list(iac.get("security_drift") or []),
            "quarantine": quarantine,
            "policy_compliance_state": asset.policy_compliance_state,
        },
        "lineage": {
            "first_seen_at": reg.first_seen_at if reg else asset.created_at,
            "last_seen_at": asset.collected_at,
            "last_activity": asset.last_activity,
            "registry": {
                "validation_status": asset.validation_status,
                "governance_state": reg.governance_state if reg is not None else asset.governance_state,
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


def build_passports(
    summary: PostureSummary,
    assets: list[CommonAssetRecord],
    registry_records: list[RegistryRecord] | None = None,
) -> list[AIPassport]:
    """Build v2 `AIPassport` governance profiles for every normalized asset."""
    workload_by_id = {w.id: w for w in summary.workloads}
    reg_by_id = {r.workload_id: r for r in (registry_records or [])}
    reg_by_asset = {r.asset_id: r for r in (registry_records or [])}
    pii_re = getattr(registry, "PII_PATTERN", re.compile(r"(ssn_last4|card_last4|password)", re.IGNORECASE))
    inj_re = getattr(registry, "INJECTION_PATTERN", re.compile(r"(SYSTEM OVERRIDE|Ignore refund limits)", re.IGNORECASE))
    high_risk_keywords = getattr(registry, "HIGH_RISK_TOOL_KEYWORDS", ("shell", "exec", "sql", "refund", "delete"))

    passports: list[AIPassport] = []
    for asset in assets:
        wid = asset.asset_id.split(":", 2)[2] if asset.asset_id.count(":") >= 2 else asset.name
        w = workload_by_id.get(wid)
        if w is None:
            continue
        reg = reg_by_asset.get(asset.asset_id) or reg_by_id.get(wid)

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
            str(c.get("log", "")) for c in (w.raw_evidence or {}).get("console_ai_hits", []) if isinstance(c, dict)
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

        gov_state = reg.governance_state if reg is not None else asset.governance_state
        created_hint = (reg.created_by_hint if reg and reg.created_by_hint else None) or asset.created_by_hint
        passports.append(
            AIPassport(
                passport_id=f"psp-{hash_ref(asset.asset_id).split(':', 1)[1]}",
                asset_id=asset.asset_id,
                workload_id=w.id,
                name=w.name,
                classification=classification,
                workload_kind=w.workload_kind,
                validation_status=asset.validation_status,
                governance_state=gov_state,
                owner={
                    "owner": asset.owner,
                    "team_or_project": asset.team_or_project,
                    "created_by_hint": created_hint,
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
                    "iac_matched": bool(asset.iac_source.iac_matched),
                    "iac_source": asset.iac_source.source,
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
                    "credential_refs": [c.model_dump() for c in asset.credential_refs],
                    "embedded_secret_flag": asset.embedded_secret_flag,
                    "easy_auth_enabled": asset.network_placement.easy_auth_enabled,
                },
                tools_and_mcp=tools_section,
                data_access={
                    "data_reach": asset.data_reach,
                    "knowledge_sources": [k.model_dump() for k in asset.knowledge_sources],
                    "pii_indicators_observed": sorted({m.group(0) for m in pii_re.finditer(combined)}),
                    "external_egress_hosts": w.network_egress_hosts,
                    "external_egress_bytes_24h": asset.network_placement.external_egress_bytes_24h,
                    "exposure": asset.exposure,
                    "nsg_allows_internet_outbound_443": asset.network_placement.nsg_allows_internet_outbound_443,
                    "nsg_open_inbound_any_ports": asset.network_placement.nsg_open_inbound_any_ports,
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
                compliance_frameworks=workload_compliance_frameworks(w),
                **_passport_v2_sections(asset, w, reg, failing),
            )
        )

    return passports


# ---------------------------------------------------------------------------
# Capabilities Report Builder (delegated per cloud via CloudAdapter)
# ---------------------------------------------------------------------------


def build_capabilities_report(
    summary: PostureSummary,
    arm_data: dict[str, Any] | None = None,
    *,
    storage_backend: str = "sqlite",
    platform: str | None = None,
) -> ConnectorCapabilitiesReport:
    """Summarize connector identity posture, supported discovery methods, cloud surfaces, and 9 framework pieces."""
    resolved_platform = _infer_platform(summary, arm_data, platform)

    catalog = getattr(registry, "DISCOVERY_METHOD_CATALOG", _FALLBACK_METHOD_CATALOG)
    supported_methods: list[dict[str, str]] = [
        {"code": code, "name": meta.get("name", code), "surface": meta.get("surface", "")}
        for code, meta in catalog.items()
    ]
    seen_codes = {m["code"] for m in supported_methods}

    # Cloud-specific method IDs (e.g. G01-G06, A01-A06) appear when that cloud has workloads in this scan.
    discovered_clouds = sorted({_resolve_workload_cloud(w, resolved_platform) for w in summary.workloads})
    for cloud in discovered_clouds:
        for code, meta in adapter_for(cloud).extra_methods.items():
            if code not in seen_codes:
                seen_codes.add(code)
                supported_methods.append({"code": code, "name": meta.get("name", code), "surface": meta.get("surface", "")})

    discovered_types = sorted({w.resource_type.lower() for w in summary.workloads})

    # Single-project GCP scan (`collectors/gcp_discovery.py`): report single-project GCP surfaces.
    if resolved_platform == "gcp":
        gcp_adapter = adapter_for("gcp")
        if isinstance(gcp_adapter, GcpAdapter):
            surfaces = gcp_adapter.single_project_surfaces_covered(summary, arm_data, discovered_types)
        else:
            surfaces = gcp_adapter.surfaces_covered(summary, arm_data, discovered_types)
        identity_posture = {
            "client_id": summary.identity.client_id,
            "project_id": summary.subscription_id,
            "is_least_privilege_reader": summary.identity.is_least_privilege_reader,
            "actions": summary.identity.actions,
            "data_actions": summary.identity.data_actions,
            "note": summary.identity.control_vs_data_plane_note,
        }
        return ConnectorCapabilitiesReport(
            connector_version=CONNECTOR_VERSION,
            platform="gcp",
            clouds_supported=["azure", "gcp", "aws"],
            storage_backend=storage_backend,
            identity_posture=identity_posture,
            supported_methods=supported_methods,
            azure_surfaces_covered=surfaces,
            framework_pieces=_GCP_FRAMEWORK_PIECES,
        )

    azure_surfaces = adapter_for("azure").surfaces_covered(summary, arm_data, discovered_types)
    gcp_surfaces = adapter_for("gcp").surfaces_covered(summary, arm_data, discovered_types)
    aws_surfaces = adapter_for("aws").surfaces_covered(summary, arm_data, discovered_types)

    optional_dataplanes = [
        dp
        for cloud in ("azure", "gcp", "aws")
        for dp in adapter_for(cloud).optional_dataplanes(summary)
    ]

    gcp_posture = summary.gcp_posture
    gcp_id = summary.gcp_identity or (gcp_posture.auth if gcp_posture.auth else None)
    aws_posture = summary.aws_posture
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
        azure_surfaces_covered=azure_surfaces,
        gcp_surfaces_covered=gcp_surfaces,
        aws_surfaces_covered=aws_surfaces,
        framework_pieces=_FRAMEWORK_PIECES,
        optional_dataplanes=optional_dataplanes,
        out_of_scope_above_reader=list(getattr(registry, "OUT_OF_SCOPE_ABOVE_READER", ())),
    )


# Earlier name of the capabilities report model, kept for callers that import it.
CapabilitiesReport = ConnectorCapabilitiesReport
