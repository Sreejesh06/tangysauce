"""
Pydantic Data Contracts for Azure AI-SPM Discovery & Risk Benchmarking.
"""

from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field, field_validator, model_validator


class IdentityVerification(BaseModel):
    cloud: str = "azure"
    client_id: str
    principal_object_id: str
    subscription_id: str
    assigned_roles: list[dict[str, Any]] = Field(default_factory=list)
    actions: list[str] = Field(default_factory=list)
    data_actions: list[str] = Field(default_factory=list)
    is_least_privilege_reader: bool = False
    control_vs_data_plane_note: str = ""
    credential_type: str = "client_secret"
    secret_expires_at: str | None = None
    secret_days_remaining: int | None = None
    recommended_auth_note: str = (
        "Prefer Managed Identity, Entra Workload Identity Federation, or certificate credentials "
        "over long-lived client secrets in production."
    )
    # AWS-only (empty for Azure/GCP): populated from sts:GetCallerIdentity + per-service probes.
    account_id: str = ""
    caller_arn: str = ""
    regions: list[str] = Field(default_factory=list)
    permission_errors: list[dict[str, str]] = Field(default_factory=list)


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
    execution_id: str | None = None
    event_type: str | None = None


class TraceExecution(BaseModel):
    operation_id: str
    conversation_id: str
    span_count: int = 0
    is_runaway_loop: bool = False
    spans: list[AgentSpanNode] = Field(default_factory=list)
    # Explicit-ID correlation metadata (AWS). Never derived from timestamps.
    trace_id: str | None = None
    parent_execution_id: str | None = None
    child_execution_ids: list[str] = Field(default_factory=list)
    missing_telemetry: list[str] = Field(default_factory=list)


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
    # AWS Stage-3 enrichment (defaults keep Azure/GCP payloads unchanged).
    src_port: int | None = None
    interface_id: str = ""
    direction: str = ""  # outbound | inbound | internal | unknown
    destination_class: str = ""  # confirmed_ai_endpoint | suspected_ai_endpoint | general_cloud_endpoint | unknown_endpoint
    mapping_confidence: float | None = None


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
    compliance_frameworks: dict[str, list[str]] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _populate_compliance_frameworks(self) -> "BenchmarkFinding":
        if not self.compliance_frameworks and (
            self.owasp_agentic or self.owasp_llm or self.mitre_atlas or self.rule_id
        ):
            from compliance_crosswalk import resolve_compliance_frameworks

            self.compliance_frameworks = resolve_compliance_frameworks(
                owasp_agentic=self.owasp_agentic,
                owasp_llm=self.owasp_llm,
                mitre_atlas=self.mitre_atlas,
                rule_id=self.rule_id,
            )
        return self


class DiscoveredWorkload(BaseModel):
    id: str
    name: str
    resource_id: str
    resource_type: str
    location: str
    workload_kind: str  # NATIVE_MODEL_SERVICE | NON_AGENT_LLM_APP | SINGLE_AGENT | MULTI_AGENT_SYSTEM | STEALTH_SHADOW_LLM
    cloud: str = "azure"  # azure | aws | gcp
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
    service_kind: str = ""  # e.g. OpenAI, AIServices, FoundryProject, ContainerApp, APIM
    tags: dict[str, str] = Field(default_factory=dict)
    missing_governance_tags: list[str] = Field(default_factory=list)  # subset of owner | agent | repo
    is_tag_shadow: bool = False  # resource carries zero governance tags at all
    policy_compliance_state: str = "Unknown"  # Compliant | NonCompliant | Exempt | Unknown
    service_category: str = ""
    diagnostic_settings_enabled: bool | None = None
    security_alerts: list[dict[str, Any]] = Field(default_factory=list)
    sentinel_incidents: list[dict[str, Any]] = Field(default_factory=list)
    actual_cost_30d: float | None = None
    cost_currency: str = "USD"
    cost_source: str = ""
    governance_state: str = ""


class FoundryProjectSummary(BaseModel):
    id: str
    name: str
    account_name: str = ""
    account_id: str = ""
    location: str = ""
    resource_group: str = ""
    endpoint: str = ""
    public_network_access: str = "Enabled"
    provisioning_state: str = ""
    tags: dict[str, str] = Field(default_factory=dict)
    agents: list[dict[str, Any]] = Field(default_factory=list)
    agent_discovery_status: str = "disabled_by_default"
    agent_discovery_note: str = ""


class FoundryPosture(BaseModel):
    dataplane_opt_in_enabled: bool = False
    dataplane_env_var: str = "CONNECTOR_ENABLE_FOUNDRY_DATAPLANE"
    rbac_tradeoff_note: str = (
        "Default Reader role lists Foundry accounts, projects, and deployments via ARM. "
        "Listing Foundry agents requires a data-plane role (Foundry User / Azure AI Developer or "
        "Foundry Agent Consumer on https://ai.azure.com/.default); enable CONNECTOR_ENABLE_FOUNDRY_DATAPLANE=1 only when granted."
    )
    accounts_count: int = 0
    projects_count: int = 0
    agents_count: int = 0
    projects: list[FoundryProjectSummary] = Field(default_factory=list)
    agents: list[dict[str, Any]] = Field(default_factory=list)


class AMLPosture(BaseModel):
    workspaces_count: int = 0
    registries_count: int = 0
    online_endpoints_count: int = 0
    batch_endpoints_count: int = 0
    deployments_count: int = 0
    models_count: int = 0
    jobs_count: int = 0
    model_monitors_count: int = 0
    data_collection_enabled_count: int = 0
    workspaces_with_diagnostics_count: int = 0
    workspaces: list[dict[str, Any]] = Field(default_factory=list)
    registries: list[dict[str, Any]] = Field(default_factory=list)
    online_endpoints: list[dict[str, Any]] = Field(default_factory=list)
    batch_endpoints: list[dict[str, Any]] = Field(default_factory=list)
    models: list[dict[str, Any]] = Field(default_factory=list)
    jobs: list[dict[str, Any]] = Field(default_factory=list)
    model_monitors: list[dict[str, Any]] = Field(default_factory=list)


class CognitiveServicesPosture(BaseModel):
    total_accounts: int = 0
    by_kind: dict[str, int] = Field(default_factory=dict)
    by_service_category: dict[str, int] = Field(default_factory=dict)
    accounts_without_diagnostics: list[str] = Field(default_factory=list)
    usage_by_identity: list[dict[str, Any]] = Field(default_factory=list)
    accounts: list[dict[str, Any]] = Field(default_factory=list)


class PolicyComplianceSummary(BaseModel):
    status: str = "not_queried"  # available | empty | unavailable | not_queried
    compliant_count: int = 0
    non_compliant_count: int = 0
    exempt_count: int = 0
    states: list[dict[str, Any]] = Field(default_factory=list)
    defender_ai_plan: str = "unknown"
    defender_pricings: list[dict[str, Any]] = Field(default_factory=list)


class TagGovernanceSummary(BaseModel):
    required_tag_groups: list[str] = Field(default_factory=lambda: ["owner", "agent", "repo"])
    compliant_count: int = 0
    untagged_or_incomplete_count: int = 0
    fully_untagged_count: int = 0
    shadow_tagged_workloads: list[str] = Field(default_factory=list)
    details: list[dict[str, Any]] = Field(default_factory=list)


class NetworkComponentState(BaseModel):
    state: Literal["active", "deployed_no_telemetry", "not_deployed"] = "not_deployed"
    deployed_count: int = 0
    telemetry_events_24h: int = 0
    resources: list[dict[str, Any]] = Field(default_factory=list)
    note: str = ""


class RuntimeNetworkPosture(BaseModel):
    vnets_count: int = 0
    nsgs_count: int = 0
    private_endpoints_count: int = 0
    nsgs: list[dict[str, Any]] = Field(default_factory=list)
    azure_firewall: NetworkComponentState = Field(default_factory=NetworkComponentState)
    application_gateway: NetworkComponentState = Field(default_factory=NetworkComponentState)
    private_dns: NetworkComponentState = Field(default_factory=NetworkComponentState)
    dns_query_logs: NetworkComponentState = Field(default_factory=NetworkComponentState)
    vnet_flow_logs: NetworkComponentState = Field(default_factory=NetworkComponentState)
    private_endpoints: NetworkComponentState = Field(default_factory=NetworkComponentState)
    dns_signals: list[dict[str, Any]] = Field(default_factory=list)
    dns_resolver_policies: list[dict[str, Any]] = Field(default_factory=list)
    dns_posture_gaps: list[dict[str, Any]] = Field(default_factory=list)
    dns_shadow_egress: list[dict[str, Any]] = Field(default_factory=list)
    firewall_signals: list[dict[str, Any]] = Field(default_factory=list)
    network_change_events: list[dict[str, Any]] = Field(default_factory=list)


class GatewayAndRegistryPosture(BaseModel):
    apim_gateways: list[dict[str, Any]] = Field(default_factory=list)
    container_registries: list[dict[str, Any]] = Field(default_factory=list)
    function_apps_count: int = 0
    compute_apps: list[dict[str, Any]] = Field(default_factory=list)
    function_apps: list[dict[str, Any]] = Field(default_factory=list)
    bot_services: list[dict[str, Any]] = Field(default_factory=list)
    logic_apps: list[dict[str, Any]] = Field(default_factory=list)
    container_instances: list[dict[str, Any]] = Field(default_factory=list)


class DataAndSecretsPosture(BaseModel):
    key_vaults: list[dict[str, Any]] = Field(default_factory=list)
    storage_accounts: list[dict[str, Any]] = Field(default_factory=list)
    data_stores: list[dict[str, Any]] = Field(default_factory=list)
    app_insights_components: list[dict[str, Any]] = Field(default_factory=list)
    event_grid_topics: list[dict[str, Any]] = Field(default_factory=list)
    ai_connections: list[dict[str, Any]] = Field(default_factory=list)
    storage_blob_access_summary: list[dict[str, Any]] = Field(default_factory=list)
    purview_accounts: list[dict[str, Any]] = Field(default_factory=list)
    databricks_workspaces: list[dict[str, Any]] = Field(default_factory=list)
    synapse_workspaces: list[dict[str, Any]] = Field(default_factory=list)


class AzureSecurityOpsPosture(BaseModel):
    defender_alerts_count: int = 0
    defender_alerts: list[dict[str, Any]] = Field(default_factory=list)
    sentinel_incidents_count: int = 0
    sentinel_incidents: list[dict[str, Any]] = Field(default_factory=list)
    cost_management: dict[str, Any] = Field(default_factory=dict)
    entra_identity: dict[str, Any] = Field(default_factory=dict)
    power_platform: dict[str, Any] = Field(default_factory=dict)
    acr_sbom: dict[str, Any] = Field(default_factory=dict)
    aks_gpu: dict[str, Any] = Field(default_factory=dict)
    purview_ai: dict[str, Any] = Field(default_factory=dict)
    repo_scan: dict[str, Any] = Field(default_factory=dict)
    eventgrid_events_count: int = 0
    recent_eventgrid_events: list[dict[str, Any]] = Field(default_factory=list)


class GCPVertexPosture(BaseModel):
    models_count: int = 0
    endpoints_count: int = 0
    endpoints_with_logging_count: int = 0
    deployments_count: int = 0
    jobs_and_pipelines_count: int = 0
    reasoning_engines_count: int = 0
    models: list[dict[str, Any]] = Field(default_factory=list)
    endpoints: list[dict[str, Any]] = Field(default_factory=list)
    deployments: list[dict[str, Any]] = Field(default_factory=list)
    jobs_and_pipelines: list[dict[str, Any]] = Field(default_factory=list)
    reasoning_engines: list[dict[str, Any]] = Field(default_factory=list)


class GCPDiscoveryEnginePosture(BaseModel):
    engines_count: int = 0
    assistants_count: int = 0
    agents_count: int = 0
    data_stores_count: int = 0
    usage_audit_logging_enabled: bool = False
    engines: list[dict[str, Any]] = Field(default_factory=list)
    assistants: list[dict[str, Any]] = Field(default_factory=list)
    agents: list[dict[str, Any]] = Field(default_factory=list)
    data_stores: list[dict[str, Any]] = Field(default_factory=list)


class GCPServerlessPosture(BaseModel):
    cloud_run_count: int = 0
    cloud_functions_count: int = 0
    artifact_registries_count: int = 0
    cloud_run_services: list[dict[str, Any]] = Field(default_factory=list)
    cloud_functions: list[dict[str, Any]] = Field(default_factory=list)
    artifact_registries: list[dict[str, Any]] = Field(default_factory=list)


class GCPNetworkComponentState(BaseModel):
    state: Literal["active", "configured", "deployed_no_telemetry", "not_deployed", "not_accessible"] = "not_deployed"
    deployed_count: int = 0
    telemetry_events_24h: int = 0
    resources: list[dict[str, Any]] = Field(default_factory=list)
    note: str = ""


class GCPRuntimeNetworkPosture(BaseModel):
    vpcs_count: int = 0
    firewall_rules_count: int = 0
    cloud_nats: GCPNetworkComponentState = Field(default_factory=GCPNetworkComponentState)
    psc_endpoints: GCPNetworkComponentState = Field(default_factory=GCPNetworkComponentState)
    vpc_flow_logs: GCPNetworkComponentState = Field(default_factory=GCPNetworkComponentState)
    cloud_dns_logs: GCPNetworkComponentState = Field(default_factory=GCPNetworkComponentState)
    firewall_rules: GCPNetworkComponentState = Field(default_factory=GCPNetworkComponentState)
    dns_policies: GCPNetworkComponentState = Field(default_factory=GCPNetworkComponentState)


class GCPPosture(BaseModel):
    enabled: bool = False
    project_ids: list[str] = Field(default_factory=list)
    org_id: str = ""
    auth: dict[str, Any] = Field(default_factory=dict)
    vertex: GCPVertexPosture = Field(default_factory=GCPVertexPosture)
    discovery_engine: GCPDiscoveryEnginePosture = Field(default_factory=GCPDiscoveryEnginePosture)
    serverless: GCPServerlessPosture = Field(default_factory=GCPServerlessPosture)
    ai_services: list[dict[str, Any]] = Field(default_factory=list)
    api_keys: list[dict[str, Any]] = Field(default_factory=list)
    tag_governance: TagGovernanceSummary = Field(default_factory=TagGovernanceSummary)
    runtime_network: GCPRuntimeNetworkPosture = Field(default_factory=GCPRuntimeNetworkPosture)
    audit_feed: list[dict[str, Any]] = Field(default_factory=list)
    data_access_logging_enabled: dict[str, bool] = Field(default_factory=dict)
    org_policy: dict[str, Any] = Field(default_factory=dict)
    scc_status: dict[str, Any] = Field(default_factory=lambda: {
        "status": "not_accessible",
        "scope": "project",
        "note": "Security Command Center requires organization-level IAM permissions.",
        "findings": [],
    })
    artifact_analysis: dict[str, Any] = Field(default_factory=dict)
    billing: dict[str, Any] = Field(default_factory=dict)
    gke_clusters: list[dict[str, Any]] = Field(default_factory=list)
    observability: list[dict[str, Any]] = Field(default_factory=list)  # Discovery Engine ObservabilityConfig booleans per engine/assistant
    privacy_review_resources: list[str] = Field(default_factory=list)
    iac: dict[str, Any] = Field(default_factory=dict)
    metrics: dict[str, Any] = Field(default_factory=dict)  # Cloud Monitoring aggregates (total/median/max only)
    flow_attribution: dict[str, Any] = Field(default_factory=dict)  # counts: attributed / ambiguous / unattributed VPC flows
    egress_controls: dict[str, Any] = Field(default_factory=dict)  # Cloud NGFW / Secure Web Proxy / DNS response policies
    enforcement_findings: list[dict[str, Any]] = Field(default_factory=list)
    integrations: dict[str, Any] = Field(default_factory=dict)
    collector_errors: list[dict[str, str]] = Field(default_factory=list)


class AWSNetworkComponentState(BaseModel):
    state: Literal["active", "partial", "unavailable"] = "unavailable"
    deployed_count: int = 0
    telemetry_events: int = 0
    resources: list[dict[str, Any]] = Field(default_factory=list)
    note: str = ""


class AWSBedrockPosture(BaseModel):
    foundation_models_count: int = 0
    provisioned_throughputs_count: int = 0
    agents_count: int = 0
    guardrails_count: int = 0
    knowledge_bases_count: int = 0
    agents_with_guardrail_count: int = 0
    invocation_logging: dict[str, Any] = Field(default_factory=dict)  # region -> {enabled|None, ...}
    agents: list[dict[str, Any]] = Field(default_factory=list)
    guardrails: list[dict[str, Any]] = Field(default_factory=list)
    knowledge_bases: list[dict[str, Any]] = Field(default_factory=list)
    provisioned_throughputs: list[dict[str, Any]] = Field(default_factory=list)
    custom_models: list[dict[str, Any]] = Field(default_factory=list)
    custom_model_deployments: list[dict[str, Any]] = Field(default_factory=list)
    imported_models: list[dict[str, Any]] = Field(default_factory=list)
    inference_profiles: list[dict[str, Any]] = Field(default_factory=list)
    marketplace_endpoints: list[dict[str, Any]] = Field(default_factory=list)
    prompt_routers: list[dict[str, Any]] = Field(default_factory=list)
    automated_reasoning_policies: list[dict[str, Any]] = Field(default_factory=list)
    customization_jobs: list[dict[str, Any]] = Field(default_factory=list)
    invocation_jobs: list[dict[str, Any]] = Field(default_factory=list)
    evaluation_jobs: list[dict[str, Any]] = Field(default_factory=list)
    flows: list[dict[str, Any]] = Field(default_factory=list)
    prompts: list[dict[str, Any]] = Field(default_factory=list)


class AWSSageMakerPosture(BaseModel):
    endpoints_count: int = 0
    models_count: int = 0
    notebooks_count: int = 0
    jobs_count: int = 0
    endpoints_encrypted_count: int = 0
    endpoints: list[dict[str, Any]] = Field(default_factory=list)
    models: list[dict[str, Any]] = Field(default_factory=list)
    notebooks: list[dict[str, Any]] = Field(default_factory=list)
    jobs: list[dict[str, Any]] = Field(default_factory=list)
    pipelines: list[dict[str, Any]] = Field(default_factory=list)
    domains: list[dict[str, Any]] = Field(default_factory=list)
    model_package_groups: list[dict[str, Any]] = Field(default_factory=list)
    model_packages: list[dict[str, Any]] = Field(default_factory=list)
    monitoring_schedules: list[dict[str, Any]] = Field(default_factory=list)
    lineage: list[dict[str, Any]] = Field(default_factory=list)
    inference_components: list[dict[str, Any]] = Field(default_factory=list)
    transform_jobs: list[dict[str, Any]] = Field(default_factory=list)
    tuning_jobs: list[dict[str, Any]] = Field(default_factory=list)
    automl_jobs: list[dict[str, Any]] = Field(default_factory=list)
    hyperpod_clusters: list[dict[str, Any]] = Field(default_factory=list)
    feature_groups: list[dict[str, Any]] = Field(default_factory=list)
    partner_apps: list[dict[str, Any]] = Field(default_factory=list)


class AWSComputePosture(BaseModel):
    lambda_count: int = 0
    lambda_ai_count: int = 0
    ec2_count: int = 0
    ecs_services_count: int = 0
    eks_clusters_count: int = 0
    lambda_functions: list[dict[str, Any]] = Field(default_factory=list)
    ec2_instances: list[dict[str, Any]] = Field(default_factory=list)
    ecs_services: list[dict[str, Any]] = Field(default_factory=list)
    eks_clusters: list[dict[str, Any]] = Field(default_factory=list)
    s3_buckets_count: int = 0
    s3_buckets: list[dict[str, Any]] = Field(default_factory=list)
    gpu_hosts_count: int = 0
    lambda_details: list[dict[str, Any]] = Field(default_factory=list)
    state_machines: list[dict[str, Any]] = Field(default_factory=list)
    app_runner_services: list[dict[str, Any]] = Field(default_factory=list)
    ecr_repositories: list[dict[str, Any]] = Field(default_factory=list)
    ecs_task_definitions: list[dict[str, Any]] = Field(default_factory=list)
    eks_nodegroups: list[dict[str, Any]] = Field(default_factory=list)
    batch_compute_environments: list[dict[str, Any]] = Field(default_factory=list)
    batch_job_definitions: list[dict[str, Any]] = Field(default_factory=list)


class AWSRuntimeNetworkPosture(BaseModel):
    vpcs_count: int = 0
    enis_count: int = 0
    vpc_cidrs: list[str] = Field(default_factory=list)
    cloudtrail: AWSNetworkComponentState = Field(default_factory=AWSNetworkComponentState)
    vpc_flow_logs: AWSNetworkComponentState = Field(default_factory=AWSNetworkComponentState)
    route53_resolver_logs: AWSNetworkComponentState = Field(default_factory=AWSNetworkComponentState)
    network_firewall_logs: AWSNetworkComponentState = Field(default_factory=AWSNetworkComponentState)
    visibility_status: Literal["active", "partial", "unavailable"] = "unavailable"
    missing_sources: list[str] = Field(default_factory=list)
    eni_correlations: list[dict[str, Any]] = Field(default_factory=list)
    destinations: list[dict[str, Any]] = Field(default_factory=list)
    anomalies: list[dict[str, Any]] = Field(default_factory=list)
    correlation_edges: list[dict[str, Any]] = Field(default_factory=list)


class AWSAgentCorePosture(BaseModel):
    runtimes_count: int = 0
    gateways_count: int = 0
    memories_count: int = 0
    workload_identities_count: int = 0
    policy_engines_count: int = 0
    runtimes: list[dict[str, Any]] = Field(default_factory=list)
    gateways: list[dict[str, Any]] = Field(default_factory=list)
    memories: list[dict[str, Any]] = Field(default_factory=list)
    workload_identities: list[dict[str, Any]] = Field(default_factory=list)
    policy_engines: list[dict[str, Any]] = Field(default_factory=list)
    browsers: list[dict[str, Any]] = Field(default_factory=list)
    code_interpreters: list[dict[str, Any]] = Field(default_factory=list)
    evaluators: list[dict[str, Any]] = Field(default_factory=list)
    harnesses: list[dict[str, Any]] = Field(default_factory=list)
    registries: list[dict[str, Any]] = Field(default_factory=list)
    registry_records: list[dict[str, Any]] = Field(default_factory=list)
    data_automation_projects: list[dict[str, Any]] = Field(default_factory=list)


class AWSManagedAIPosture(BaseModel):
    services_count: int = 0
    by_service: dict[str, int] = Field(default_factory=dict)
    resources: list[dict[str, Any]] = Field(default_factory=list)
    q_applications: list[dict[str, Any]] = Field(default_factory=list)
    identity_center_instances: list[dict[str, Any]] = Field(default_factory=list)
    marketplace: list[dict[str, Any]] = Field(default_factory=list)
    usage_jobs: list[dict[str, Any]] = Field(default_factory=list)  # managed-AI jobs / insights (usage proof, not workloads)
    q_apps: list[dict[str, Any]] = Field(default_factory=list)
    qconnect_assistants: list[dict[str, Any]] = Field(default_factory=list)
    qconnect_ai_agents: list[dict[str, Any]] = Field(default_factory=list)
    sso_applications: list[dict[str, Any]] = Field(default_factory=list)
    sso_application_assignments: list[dict[str, Any]] = Field(default_factory=list)
    s3_vector_buckets: list[dict[str, Any]] = Field(default_factory=list)
    opensearch_vector_collections: list[dict[str, Any]] = Field(default_factory=list)
    quicksight_agents: list[dict[str, Any]] = Field(default_factory=list)
    quicksight_topics: list[dict[str, Any]] = Field(default_factory=list)


class AWSCrossServicePosture(BaseModel):
    """Playbook CS-01..CS-08 / TL-01 / TL-05 / OL-01 catchers. Secret entries are NAMES only (`value_read` is always False)."""

    region_scope: dict[str, Any] = Field(default_factory=dict)
    uncorrelated_ai_resources: list[dict[str, Any]] = Field(default_factory=list)
    securityhub_ai_resources: list[dict[str, Any]] = Field(default_factory=list)
    securityhub_ai_findings: list[dict[str, Any]] = Field(default_factory=list)
    resource_explorer: list[dict[str, Any]] = Field(default_factory=list)
    config_aggregate: list[dict[str, Any]] = Field(default_factory=list)
    tagged_ai_resources: list[dict[str, Any]] = Field(default_factory=list)
    inspector_coverage: list[dict[str, Any]] = Field(default_factory=list)
    inspector_sbom_exports: list[dict[str, Any]] = Field(default_factory=list)
    sbom_ai_packages: list[dict[str, Any]] = Field(default_factory=list)
    latent_ai_permissions: list[dict[str, Any]] = Field(default_factory=list)
    simulated_ai_permissions: list[dict[str, Any]] = Field(default_factory=list)
    ssm_ai_packages: list[dict[str, Any]] = Field(default_factory=list)
    secret_names: list[dict[str, Any]] = Field(default_factory=list)
    cost_services: list[dict[str, Any]] = Field(default_factory=list)
    cost_resources: list[dict[str, Any]] = Field(default_factory=list)
    cost_exports: list[dict[str, Any]] = Field(default_factory=list)
    cloudtrail_lake_stores: list[dict[str, Any]] = Field(default_factory=list)
    cloudtrail_lake_invocations: list[dict[str, Any]] = Field(default_factory=list)
    trace_dependencies: list[dict[str, Any]] = Field(default_factory=list)
    non_aws_destinations: list[dict[str, Any]] = Field(default_factory=list)
    ai_spend_14d: float = 0.0
    counts: dict[str, int] = Field(default_factory=dict)


class AWSPosture(BaseModel):
    enabled: bool = False
    account_id: str = ""
    regions: list[str] = Field(default_factory=list)
    auth: dict[str, Any] = Field(default_factory=dict)
    bedrock: AWSBedrockPosture = Field(default_factory=AWSBedrockPosture)
    sagemaker: AWSSageMakerPosture = Field(default_factory=AWSSageMakerPosture)
    compute: AWSComputePosture = Field(default_factory=AWSComputePosture)
    agentcore: AWSAgentCorePosture = Field(default_factory=AWSAgentCorePosture)
    managed_ai: AWSManagedAIPosture = Field(default_factory=AWSManagedAIPosture)
    cross_service: AWSCrossServicePosture = Field(default_factory=AWSCrossServicePosture)
    accounts: list[dict[str, Any]] = Field(default_factory=list)
    iac: dict[str, Any] = Field(default_factory=dict)
    integrations: dict[str, Any] = Field(default_factory=dict)  # CNAPP cross-check, SIEM summary, telemetry assurance
    enforcement_findings: list[dict[str, Any]] = Field(default_factory=list)
    metrics: dict[str, Any] = Field(default_factory=dict)
    insights: dict[str, Any] = Field(default_factory=dict)
    network_controls: dict[str, Any] = Field(default_factory=dict)
    runtime_network: AWSRuntimeNetworkPosture = Field(default_factory=AWSRuntimeNetworkPosture)
    classification_counts: dict[str, int] = Field(default_factory=dict)
    unknown_workloads: list[dict[str, Any]] = Field(default_factory=list)
    tag_governance: TagGovernanceSummary = Field(default_factory=TagGovernanceSummary)
    audit_feed: list[dict[str, Any]] = Field(default_factory=list)
    collector_errors: list[dict[str, str]] = Field(default_factory=list)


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
    foundry_posture: FoundryPosture = Field(default_factory=FoundryPosture)
    aml_posture: AMLPosture = Field(default_factory=AMLPosture)
    cognitive_services_posture: CognitiveServicesPosture = Field(default_factory=CognitiveServicesPosture)
    policy_compliance: PolicyComplianceSummary = Field(default_factory=PolicyComplianceSummary)
    activity_feed: list[dict[str, Any]] = Field(default_factory=list)
    activity_feed_source: str = "none"
    tag_governance: TagGovernanceSummary = Field(default_factory=TagGovernanceSummary)
    runtime_network_posture: RuntimeNetworkPosture = Field(default_factory=RuntimeNetworkPosture)
    apim_and_acr_posture: GatewayAndRegistryPosture = Field(default_factory=GatewayAndRegistryPosture)
    data_and_secrets_posture: DataAndSecretsPosture = Field(default_factory=DataAndSecretsPosture)
    security_ops_posture: AzureSecurityOpsPosture = Field(default_factory=AzureSecurityOpsPosture)
    purview_ai: dict[str, Any] = Field(default_factory=dict)
    cost_by_asset: list[dict[str, Any]] = Field(default_factory=list)
    total_actual_cost_30d: float | None = None
    collector_errors: list[dict[str, str]] = Field(default_factory=list)
    collector_telemetry: list[dict[str, Any]] = Field(default_factory=list)
    clouds_scanned: list[str] = Field(default_factory=lambda: ["azure"])
    gcp_identity: dict[str, Any] | None = None
    gcp_posture: GCPPosture = Field(default_factory=GCPPosture)
    aws_identity: dict[str, Any] | None = None
    aws_posture: AWSPosture = Field(default_factory=AWSPosture)
    code_and_cicd: dict[str, Any] = Field(default_factory=dict)
    governance_summary: dict[str, int] = Field(default_factory=dict)

    @field_validator("code_and_cicd", mode="before")
    @classmethod
    def _slim_code_and_cicd(cls, value: Any) -> dict[str, Any]:
        """Keep only slim summary metadata on PostureSummary (full detail lives on /api/cicd-posture)."""
        if not isinstance(value, dict) or not value:
            return {}
        raw_summary = value.get("summary")
        return {
            "status": str(value.get("status") or "not_configured"),
            "scanned_at": str(value.get("scanned_at") or ""),
            "summary": dict(raw_summary) if isinstance(raw_summary, dict) else {},
            "refresh_in_progress": bool(value.get("refresh_in_progress", False)),
        }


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


class ModeSwitchRequest(BaseModel):
    mode: Literal["demo", "live"]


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
    aws_cli: str = ""
    aws_policy: str = ""  # generated IAM/SCP/Guardrail document or API params (JSON) for AWS workloads
    gcp_cli: str = ""
    gcp_policy: str = ""  # generated Org Policy / VPC-SC / egress / identity document (JSON) for GCP workloads
    verification_step: str = ""
    context_keys_used: list[str] = Field(default_factory=list)
