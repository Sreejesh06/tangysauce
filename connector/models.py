"""
Pydantic Data Contracts for Azure AI-SPM Discovery & Risk Benchmarking.
"""

from __future__ import annotations

from typing import Any
from pydantic import BaseModel, Field


class IdentityVerification(BaseModel):
    client_id: str
    principal_object_id: str
    subscription_id: str
    assigned_roles: list[dict[str, Any]] = Field(default_factory=list)
    actions: list[str] = Field(default_factory=list)
    data_actions: list[str] = Field(default_factory=list)
    is_least_privilege_reader: bool = False
    control_vs_data_plane_note: str = ""


class RoleAssignmentInfo(BaseModel):
    role_name: str
    role_guid: str
    scope: str
    is_privileged: bool = False


class AgentSpanNode(BaseModel):
    timestamp: str
    operation: str
    span_id: str | None = None
    parent_span_id: str | None = None
    agent_name: str | None = None
    model: str | None = None
    provider: str | None = None
    tool_name: str | None = None
    tool_call_id: str | None = None
    tool_args: str | None = None
    tool_result: str | None = None
    handoff_from: str | None = None
    handoff_to: str | None = None
    tokens_in: int = 0
    tokens_out: int = 0
    duration_ms: float = 0.0
    target_host: str | None = None
    success: bool = True
    hitl_required: bool | None = None


class TraceExecution(BaseModel):
    operation_id: str
    conversation_id: str
    span_count: int = 0
    is_runaway_loop: bool = False
    spans: list[AgentSpanNode] = Field(default_factory=list)


class NetworkFlowRecord(BaseModel):
    timestamp: str = ""
    src_ip: str = ""
    src_subnet: str = ""
    vpc_network: str = ""
    dns_zone: str = ""
    dst_ip: str = ""
    dst_port: int = 443
    tls_sni: str = ""
    bytes_tx: int = 0
    bytes_rx: int = 0
    flow_count: int = 1
    source_table: str = ""
    workload_hint: str = ""
    is_external_ai: bool = False
    is_uninstrumented_shadow: bool = False


class BenchmarkFinding(BaseModel):
    rule_id: str
    title: str
    severity: str  # CRITICAL | HIGH | MEDIUM | SAFE
    passed: bool
    owasp_llm: list[str] = Field(default_factory=list)
    owasp_agentic: list[str] = Field(default_factory=list)
    mitre_atlas: list[str] = Field(default_factory=list)
    evidence: str
    remediation_cli: str = ""
    finding_type: str = "RISK_INDICATOR"  # VERIFIED_MISCONFIG | OBSERVED_EVENT | RISK_INDICATOR
    remediation_kind: str = "AZURE_CLI"  # AZURE_CLI | CODE_GUARDRAIL | NONE
    advisory_only: bool = True


class DiscoveredWorkload(BaseModel):
    id: str
    name: str
    resource_id: str
    resource_type: str
    location: str
    workload_kind: str  # NATIVE_MODEL_SERVICE | NON_AGENT_LLM_APP | SINGLE_AGENT | MULTI_AGENT_SYSTEM | STEALTH_SHADOW_LLM
    is_agent: bool = False
    is_multi_agent: bool = False
    is_native_azure_ai: bool = False
    is_shadow_ai: bool = False
    discovery_sources: list[str] = Field(default_factory=list)
    models: list[str] = Field(default_factory=list)
    providers: list[str] = Field(default_factory=list)
    tools_observed: list[str] = Field(default_factory=list)
    sub_agents: list[str] = Field(default_factory=list)
    managed_identity_roles: list[RoleAssignmentInfo] = Field(default_factory=list)
    app_insights_enabled: bool = True
    local_auth_enabled: bool | None = None
    network_egress_hosts: list[str] = Field(default_factory=list)
    tokens_in_24h: int = 0
    tokens_out_24h: int = 0
    call_count_24h: int = 0
    traces: list[TraceExecution] = Field(default_factory=list)
    network_flows: list[NetworkFlowRecord] = Field(default_factory=list)
    raw_evidence: dict[str, Any] = Field(default_factory=dict)
    risk_score: int = 0
    risk_level: str = "SAFE"  # SAFE | GUARDED | HIGH | CRITICAL
    findings: list[BenchmarkFinding] = Field(default_factory=list)
    # Governance context (populated by `analyzer.correlator.apply_governance_context`)
    cloud: str = "azure"  # azure | gcp
    service_kind: str = ""  # e.g. OpenAI, AIServices, FoundryProject, ContainerApp, APIM
    tags: dict[str, str] = Field(default_factory=dict)
    missing_governance_tags: list[str] = Field(default_factory=list)  # subset of owner | agent | repo
    is_tag_shadow: bool = False  # resource carries zero governance tags at all
    policy_compliance_state: str = "Unknown"  # Compliant | NonCompliant | Exempt | Unknown


class GraphNode(BaseModel):
    id: str
    label: str
    category: str  # subscription | native_ai | compute | agent | tool | external_ai | storage
    risk_level: str = "SAFE"
    workload_id: str | None = None
    subtitle: str = ""


class GraphEdge(BaseModel):
    source: str
    target: str
    label: str = ""
    risky: bool = False


class FrameworkControlStatus(BaseModel):
    framework: str  # OWASP_ASI | OWASP_LLM | MITRE_ATLAS
    control_id: str
    name: str
    failing_workloads: list[str] = Field(default_factory=list)
    passing_workloads: list[str] = Field(default_factory=list)
    status: str = "PASS"  # PASS | WARN | FAIL


class PostureSummary(BaseModel):
    scanned_at: str
    subscription_id: str
    resource_group: str
    location: str
    identity: IdentityVerification
    org_risk_score: int
    total_workloads: int
    native_count: int
    shadow_count: int
    agent_count: int
    multi_agent_count: int
    safe_count: int
    risky_count: int
    total_tokens_24h: int
    external_egress_bytes_24h: int
    workloads: list[DiscoveredWorkload] = Field(default_factory=list)
    framework_matrix: list[FrameworkControlStatus] = Field(default_factory=list)
    graph_nodes: list[GraphNode] = Field(default_factory=list)
    graph_edges: list[GraphEdge] = Field(default_factory=list)


class ScanSnapshotMeta(BaseModel):
    scan_id: int
    scanned_at: str
    subscription_id: str
    resource_group: str
    org_risk_score: int
    total_workloads: int
    shadow_count: int
    agent_count: int
    risky_count: int


class DriftEvent(BaseModel):
    drift_id: str
    drift_type: str  # NEW_STEALTH_SHADOW_AI | NEW_SHADOW_AI | NEW_AGENT_WORKLOAD | WORKLOAD_ADDED | WORKLOAD_REMOVED | NEW_TOOLS_EXPOSED | TELEMETRY_DISABLED_REGRESSION | PRIVILEGE_ESCALATION | NEW_BENCHMARK_BREACH | RISK_RESOLVED
    severity: str  # CRITICAL | HIGH | GUARDED | SAFE | INFO
    workload_id: str
    workload_name: str
    title: str
    detail: str
    owasp_agentic: list[str] = Field(default_factory=list)
    mitre_atlas: list[str] = Field(default_factory=list)
    previous_value: str = ""
    current_value: str = ""


class PostureDriftReport(BaseModel):
    has_baseline: bool
    baseline_scan_id: int | None = None
    current_scan_id: int | None = None
    baseline_scanned_at: str | None = None
    current_scanned_at: str
    total_scans_recorded: int = 1
    org_risk_delta: int = 0
    workload_count_delta: int = 0
    shadow_count_delta: int = 0
    agent_count_delta: int = 0
    risky_count_delta: int = 0
    new_regressions_count: int = 0
    resolved_count: int = 0
    status: str = "BASELINE_ESTABLISHED"  # BASELINE_ESTABLISHED | REGRESSION_DETECTED | IMPROVED | UNCHANGED
    summary_headline: str = ""
    events: list[DriftEvent] = Field(default_factory=list)


class AssistedRemediationRequest(BaseModel):
    workload_id: str
    rule_id: str = ""
    control_id: str = ""


class AssistedRemediationResponse(BaseModel):
    workload_id: str
    workload_name: str
    rule_id: str = ""
    control_id: str = ""
    tier: str = "TIER_2_ASSISTED_COPILOT"  # TIER_2_ASSISTED_COPILOT | TIER_1_STRUCTURED_FALLBACK
    model: str = ""
    advisory_only: bool = True
    requires_human_review: bool = True
    rationale: str
    azure_cli: str = ""
    bicep_patch: str = ""
    code_guardrail: str = ""
    verification_step: str = ""
    context_keys_used: list[str] = Field(default_factory=list)
