# Cloud Service Coverage & Harmonisation: Azure, AWS, and GCP

> What the connector reads from each cloud service, which fields it keeps, how it gets them, what it intentionally does **not** read (and why), and how the multi-cloud **Harmonisation** layer normalizes, scores, correlates, and governs everything end-to-end.  
> Status as of **16 December 2026**, branch `main` (`ae6e3d2`, `258 passed, 1 skipped` in `pytest`).

**Core Design Principle:** All discovery and telemetry collection is **strictly read-only**. No collector creates, modifies, or deletes cloud resources. Any remediation or quarantine execution lives in separate, opt-in, dual-gated control modules (`connector/controls/*`) using a separate write identity.

---

## 1. How the Connector Connects (Azure vs. AWS vs. GCP)

| Dimension | Azure | AWS | GCP |
| :--- | :--- | :--- | :--- |
| **Identity** | Service Principal (client secret or Workload Identity), `ConnectorConfig.build_credential()` | `AWSSessionManager` via `AWS_PROFILE` / default chain, or cross-account `sts:AssumeRole` with **required `ExternalId`** | Service Account, Entra ID → GCP Workload Identity Federation (`wif_entra`), SA impersonation, or local ADC (`GCP_AUTH_MODE=adc` with `x-goog-user-project`) |
| **Required Role** | `Reader` on subscription(s), management group, or resource group (`verify_reader_only_access` proves `DataActions == []`) | `ReadOnlyAccess` / `SecurityAudit` + `ViewOnlyAccess` (verified by `identity.py`, `zero_write_permissions=true`) | `roles/viewer` + `roles/cloudasset.viewer` (`verify_gcp_reader_access`) |
| **Log Access** | Covered by `Reader` (`*/read` includes Log Analytics workspace query) | `logs:DescribeLogGroups`, `logs:FilterLogEvents`, `logs:StartQuery`, `cloudtrail:LookupEvents`, `cloudwatch:GetMetricData` | `roles/logging.viewer`, `roles/monitoring.viewer`, `cloudtrace.traces.list` |
| **Inventory Method** | Azure Resource Graph KQL over REST (`api-version 2024-04-01`, `ResourceGraphRestClient`) | Boto3 `list_*` / `describe_*` per region (`aws_discovery.py`, `agentcore_discovery.py`, `managed_ai_discovery.py`) + optional `organizations:ListAccounts` | Cloud Asset Inventory `searchAllResources` v1 (`asset_inventory.py`) |
| **Detail Method** | ARM REST with retries, `Retry-After`, and full paging (`AzureRestClient`) | Service SDK `describe_*` / `get_*` wrapped in `_isolated(...)` with retry/backoff | Service REST APIs v1/v2 (`Vertex`, `Discovery Engine`, `Cloud Run`, `Functions`, `Document AI`, `NGFW`, `DNS`, `Billing`, `Artifact Analysis`) |
| **Telemetry Method** | Log Analytics KQL (`LogsQueryClient`) + Activity Log REST + Defender alerts | CloudWatch Logs (`filter_log_events` / `StartQuery`), CloudWatch `GetMetricData`, CloudTrail `LookupEvents`, Flow/Resolver/NFW logs | Cloud Logging `entries:list` (Audit, Flow, DNS, stdout), Cloud Trace v1, Cloud Monitoring v3 `timeSeries` |
| **Scope** | Subscription, list of subscriptions, management group, or single resource group (`CONNECTOR_SCOPE_MODE`) | Single account or multi-account AWS Organizations (`AWS_ORG_ENABLED=true`) across `AWS_REGIONS` | Project, list of projects (`GCP_PROJECT_IDS`), folder, or organization (`GCP_ORG_ID`) |
| **Audit Trail** | `collector_telemetry` rows + `collector_errors` per API call/query | `collector_errors` + `permission_errors` per service/region/operation | `collector_errors` + `permission_errors` per collector/project |

---

## 2. Azure: Services Covered

### 2.1 AI Services

| Service | Status | Fields we keep | How we get it |
| :--- | :--- | :--- | :--- |
| **Azure OpenAI / AI Services / Cognitive Services** | Live | `id`, `name`, `kind`, `location`, `endpoint`, `custom_subdomain`, `sku`, `public_network_access`, `disable_local_auth`, `private_endpoint_connections`, `allow_project_management`, `provisioning_state`, `tags`, `created_at/by`, `updated_at`, `diagnostic_settings_enabled`, `policy_compliance_state` | Resource Graph `microsoft.cognitiveservices/accounts` |
| **Model Deployments & Content-Filter (RAI) Policies** | Live | `name`, `model_name`, `model_version`, `sku_name`, `capacity`, `rai_policy` (mode, filters) | Cognitive Services SDK `deployments.list`, `rai_policies.list` |
| **Foundry Projects & Connections** | Live | `id`, `name`, `display_name`, `account_id`, `endpoint`, `is_default`, `principal_id`, `roles`, `parent`, `category`, `target`, `auth_type`, `is_shared_to_all` (no credentials) | Resource Graph `accounts/projects` + REST `.../projects`, `.../connections` |
| **Foundry Agents** | Opt-in | `id`, `name`, `model`, `kind`, `tools`, `instructions_length` (not text), `project`, `created_at` | Foundry data-plane `/assistants` v1 (`CONNECTOR_ENABLE_FOUNDRY_DATAPLANE`) |
| **Azure ML Workspaces, Endpoints, Models, Jobs & Monitors** | Live | `id`, `name`, `kind`, `is_foundry`, `public_network_access`, `hbi_workspace`, `hub_resource_id`, `auth_mode`, `scoring_uri`, `data_collection_enabled`, `batchEndpoints`, `models`, `jobs`, `schedules`, `registries` | Resource Graph `machinelearningservices/workspaces` & `registries` + AML REST |
| **Azure AI Search** | Live | `sku`, `public_network_access`, `disable_local_auth`, `semantic_search`, `provisioning_state` | Resource Graph `search/searchservices` |

### 2.2 Where AI Runs, Gateways, Registries & Events

| Service | Status | Fields we keep | How we get it |
| :--- | :--- | :--- | :--- |
| **Container Apps, App Service & Functions** | Live | `fqdn`, `ingress_external`, `container_images`, `env_var_names` (names only), `has_app_insights_env`, `managed_identity + roles`, `vnet`, `is_function_app`, `runtime_stack`, `function_names`, `Easy Auth` | Resource Graph `app/containerapps`, `web/sites` + REST `config/web`, `functions`, `authsettingsV2` |
| **VMs, AKS Clusters & AKS GPU/ML Pods** | Live / Opt-in | `name`, `identity + roles`, `kubernetes_version`, `private_cluster`, `OIDC issuer`, `workload_identity`, `gpu_pods`, `ml_pods` | Resource Graph `compute/virtualmachines`, `containerservice/managedclusters`; K8s API (`CONNECTOR_ENABLE_AKS_K8S`) |
| **API Management (AI Gateway)** | Live | `gateway_url`, `sku`, `vnet_type`, `apis` (`is_ai_api`), `backends` (`is_ai_backend`), `diagnostics`, `ai_routes_detected` | Resource Graph + APIM REST `apis`, `backends`, `diagnostics` |
| **Container Registry & ACR SBOM** | Live / Opt-in | `login_server`, `sku`, `admin_user_enabled`, `public_network_access`, `observed_images`, `AI package hints`, `Defender assessments`, `SBOM packages` | Resource Graph + `Microsoft.Security/assessments`; OCI manifests (`CONNECTOR_ENABLE_ACR_SBOM`) |
| **Event Grid Topics & Inbound Webhook** | Live | `topic_kind`, `source`, `public_network_access`, `disable_local_auth`, real-time rescan events | Resource Graph `eventgrid/topics, systemtopics` + `POST /api/events/eventgrid` |

### 2.3 Data, Network, Observability, Security, Telemetry & Identity

| Surface | Status | Fields / Tables we keep | How we get it |
| :--- | :--- | :--- | :--- |
| **Data & Secrets** | Live | Storage (`allow_blob_public_access`, `allow_shared_key_access`, `https_only`, private endpoints), Key Vault (`RBAC mode`, `purge_protection`, `soft_delete`), PostgreSQL Flexible & Cosmos DB (`Entra auth`, `local auth disabled`) | Resource Graph + REST `diagnosticSettings` |
| **Network** | Live | VNets, NSGs (internet outbound `443` analysis), Private Endpoints, Private DNS Zones/Resolvers, VNet Flow Logs (`NetworkWatcherRG`), Azure Firewall, Application Gateway | Resource Graph `network/*`, `networkwatchers/flowlogs` |
| **Observability, Security & Cost** | Live | Log Analytics, Application Insights, Diagnostic Settings, Azure Policy compliance, Activity Log (7d), Defender for Cloud plans (`Defender for AI`) & alerts, Cost Management (30d), RBAC role assignments | Resource Graph + `PolicyInsights`, `Microsoft.Security/pricings`, `Microsoft.Security/alerts`, `Cost Management` REST |
| **Log Analytics KQL (24h / 7d)** | Live | `AzureMetrics`, `AzureDiagnostics`, `AppDependencies + AppRequests` (OTel GenAI spans), `ContainerAppConsoleLogs_CL`, `AppServiceConsoleLogs`, `FunctionAppLogs`, `ApiManagementGatewayLlmLog`, `AzureActivity`, `SecurityAlert`, `SecurityIncident`, `StorageBlobLogs`, `NTANetAnalytics`, `AZFWApplicationRule` | `LogsQueryClient` KQL queries |
| **Entra Identity (Opt-in)** | Opt-in | AI service principals, AI apps (credential count only), OAuth AI grants, `AgentUser` / `AgentServicePrincipal` | Microsoft Graph v1.0 (`CONNECTOR_ENABLE_GRAPH_IDENTITY`, needs `Application.Read.All`) |

---

## 3. AWS: Services Covered

### 3.1 AI Services & Compute

| Service | Status | Fields we keep | How we get it |
| :--- | :--- | :--- | :--- |
| **Bedrock Foundation Models, Throughput, Guardrails & Logging** | Live | `model_id`, `provider`, `region`, `provisioned_throughputs`, `guardrails` (`id`, `arn`, `name`, `status`), `invocation_logging` (`enabled`, `destinations`) | `boto3("bedrock")`: `list_foundation_models`, `list_provisioned_model_throughputs`, `list_guardrails`, `get_model_invocation_logging_configuration` |
| **Bedrock Agents & Knowledge Bases** | Live | `id`, `name`, `arn`, `foundation_model`, `role_arn`, `guardrail_id`, `has_guardrail`, `prompts_ref` (SHA-256 hash only), `action_groups`, `knowledge_bases`, `bucket_names` (names only) | `boto3("bedrock-agent")`: `list_agents`, `get_agent`, `list_agent_action_groups`, `list_agent_knowledge_bases`, `list_knowledge_bases`, `list_data_sources`, `get_data_source` |
| **Bedrock AgentCore** | Live | `runtimes` (`network_mode`, `protocol`, `authorizer`, `env_var_names` only, `prompts_ref`), `gateways` (`policy_engine_arn`), `memories`, `workload_identities`, `policy_engines` | `boto3("bedrock-agentcore-control")`: `list_agent_runtimes`, `get_agent_runtime`, `list_gateways`, `get_gateway`, `list_memories`, `list_workload_identities`, `list_policy_engines` |
| **SageMaker** | Live | `endpoints`, `endpoint_configs` (`KmsKeyId`, `DataCaptureConfig.EnableCapture`), `models`, `notebooks` (`DirectInternetAccess`, `KmsKeyId`, `SubnetId`), `training_jobs`, `processing_jobs`, `pipelines`, `domains`, `model_package_groups`, `model_approval_status`, `monitoring_schedules`, `lineage` | `boto3("sagemaker")`: `list_endpoints`, `describe_endpoint*`, `list_models`, `list_notebook_instances`, `list_training_jobs`, `list_processing_jobs`, `list_pipelines`, `list_domains`, `list_model_package_groups`, `list_monitoring_schedules`, `query_lineage` |
| **Lambda, EC2, ECS & EKS** | Live | `name`, `arn`, `region`, `runtime`, `role_arn`, `env_var_names` (names only), `secret_names` (names only), `vpc_id`, `subnet_ids`, `security_group_ids`, `function_url_auth_type`, `endpoint_public_access`, `tags` | `lambda:list_functions`, `get_function_url_config`; `ec2:describe_instances`; `ecs:list_*`/`describe_*`; `eks:list_clusters`/`describe_cluster` |
| **Managed AI (10 Services)** | Live | `service`, `resource_type`, `name`, `arn`, `id`, `region`, `status`, `created_at` | `comprehend`, `rekognition`, `textract`, `transcribe`, `translate`, `polly`, `lexv2-models`, `kendra`, `personalize`, `frauddetector` `list_*` / `describe_*` |
| **Amazon Q & Marketplace** | Live | Q Business `applications`, `indices_count`, `data_sources`, `identity_type`; Identity Center instances; Marketplace `agreement_id`, `product_id` | `qbusiness:list_applications` / `get_application` / `list_indices` / `list_data_sources`, `sso-admin:list_instances`, `marketplace-agreement:search_agreements` |

### 3.2 Network, Telemetry, Multi-Account & Integrations

| Surface | Status | Fields we keep | How we get it |
| :--- | :--- | :--- | :--- |
| **VPC Network, ENIs & Firewalls** | Live | `vpcs_count`, `eni_correlations` (`0.95`/`0.70`/`0.35`/`0.20`), `security_groups` (`open_egress`), `vpc_endpoints` (`ai_service`, `policy` summary), `nat_gateways`, `dns_firewall`, `web_acls`, `guardduty_findings` | `ec2:describe_*`, `route53resolver:list_firewall_rule_groups`, `network-firewall:list_firewalls`, `wafv2:list_web_acls`, `guardduty:list_detectors` / `list_findings` |
| **CloudWatch Logs, Metrics & CloudTrail** | Live | `bedrock_invocation_log`, `agent_tool_execution_log`, `metric_series` (`AWS/BedrockAgentCore`, `AWS/SageMaker`), `audit_feed`, VPC Flow & Resolver DNS logs | `logs:filter_log_events` / `start_query`, `cloudwatch:get_metric_data`, `cloudtrail:lookup_events` |
| **AWS Organizations & IaC** | Opt-in | Member `account_id`s, `iac_matches`, shadow assets | `organizations:list_accounts` + `sts:assume_role` (`ExternalId`); `iac_scanner.py` |
| **EventBridge & CNAPP/SIEM** | Opt-in | `provisional`, `verified`, `cnapp_crosscheck`, `telemetry_assurance`, `quarantine_mode` (`off`/`dry_run`/`enforce`) | `POST /api/aws/events`, `POST /api/integrations/alerts`, `AWS_CNAPP_*` / `AWS_SIEM_*` |

---

## 4. GCP: Services Covered

| Service | Status | Fields we keep | How we get it |
| :--- | :--- | :--- | :--- |
| **Cloud Asset Inventory (CAI) & Org Policies** | Live | `asset_type`, `name`, `project_id`, `location`, `labels`, `constraint`, `enforced`, `status` | `cloudasset.googleapis.com/v1:searchAllResources`; `orgpolicy.googleapis.com/v2` |
| **Vertex AI (Models, Endpoints, Jobs, Pipelines, Agent Engine)** | Live | `models`, `endpoints` (`predictRequestResponseLoggingConfig`, `deployed_models`), `training_pipelines`, `custom_jobs`, `batch_prediction_jobs`, `reasoning_engines` (`service_account`, `labels`) | `{loc}-aiplatform.googleapis.com/v1` (& `v1beta1`) |
| **Discovery Engine & Gemini Enterprise** | Live | `engines`, `assistants`, `agents`, `data_stores`, `usage_audit_logging_enabled`, `observability` (`ObservabilityConfig`), `privacy_review_resources` | `discoveryengine.googleapis.com/v1` (& `v1alpha`) |
| **Cloud Run, Cloud Functions & Artifact Registry / Analysis** | Live | `service_account`, `is_default_compute_sa`, `public_invoker` (`allUsers`), `env_var_names` (names only), `ai_env_hints`, `has_cloud_trace_env`, `vpc_subnetworks`, `ml_package_hints`, vulnerability/SBOM hints | `run.googleapis.com/v2`, `cloudfunctions.googleapis.com/v2`, `artifactregistry.googleapis.com/v1`, `artifact_analysis.py` |
| **Document AI & Unrestricted API Keys** | Live | `service`, `resource_type`, `name`, `location`, `state`, `uid`, `unrestricted`, `api_targets` | `documentai.googleapis.com/v1`, `apikeys.googleapis.com/v2` |
| **Cloud Monitoring AI Metrics** | Live | `metric_type`, `kind`, `resource_type`, whitelisted `resource` labels, `response_code_class`, `total`, `median`, `max`, `points` | `monitoring.googleapis.com/v3` (`metricDescriptors` + single-metric `timeSeries`) |
| **Cloud Audit Logs, Data Access & Cloud Trace** | Live | `data_access_logging_enabled` (`aiplatform`, `discoveryengine`), `audit_events`, `otel_traces_by_workload`, `console_ai_hits` | `getIamPolicy` (`auditConfigs`), `logging.googleapis.com/v2/entries:list`, `cloudtrace.googleapis.com/v1` |
| **VPC Network, Flow, DNS, NAT, PSC & Flow Attribution** | Live | `vpcs_count`, `firewall_rules`, `cloud_nats`, `psc_endpoints`, `flow_logs_enabled_subnets`, `dns_policies`, `vpc_flow_events`, `dns_query_events`, `flow_attribution` (`0.75` single / `0.30` shared) | `compute.googleapis.com/compute/v1`, `dns.googleapis.com/v1`, `logging.googleapis.com/v2`, `flow_attribution.py` |
| **Egress Controls (NGFW, Secure Web Proxy & DNS Response Policies)** | Live | `ngfw_policies` (`fqdn_allow_hosts`, `fqdn_deny_hosts`), `swp_gateways`, `swp_url_lists`, `dns_response_policies` (`blocked_ai_domains`), `dns_unblocked_ai_domains` | `networksecurity.googleapis.com/v1`, `networkservices.googleapis.com/v1`, `dns.googleapis.com/v1` |
| **Security Command Center (SCC) & Billing** | Live (Org/Billing perm) | `scc_status` (`status`, `scope`, `findings`), `billing_enabled`, `billing_account`, `budgets_count` | `securitycenter.googleapis.com/v1`, `cloudbilling.googleapis.com/v1`, `billingbudgets.googleapis.com/v1` |
| **Pub/Sub Real-Time Events & CNAPP/SIEM Alerts** | Opt-in | `message_id`, `kind`, `action`, `source`, `provisional`, `cnapp_crosscheck`, `telemetry_assurance`, `quarantine_mode` (`dry_run` default) | `POST /api/gcp/events` (OIDC JWT / token), `POST /api/gcp/alerts`, `GCP_CNAPP_*` / `GCP_SIEM_*` |

---

## 5. What Is Not Done in Discovery (and Why)

### 5.1 Needs Write Access (Separated from Discovery on Purpose)
Discovery is strictly read-only. Control/quarantine capabilities live in `connector/controls/{aws,gcp}/` and `infra/{control,aws,gcp/quarantine,opa}/` and are **disabled by default**:
- **Mutating Cloud Policies / Enabling Diagnostic Settings / Logging:** Discovery only reports gaps and generates remediation advice/plans (`/api/remediate`, `/api/workflow/{id}/remediation`).
- **Creating Event Subscriptions (EventBridge / Event Grid / CAI Pub/Sub Feed):** Admin provisions once via `infra/` templates; the connector only receives inbound webhooks.
- **Quarantine Actions (SG swap, Role detach, `StopNotebookInstance`, `DeleteEndpoint`, Cloud Run `INGRESS_TRAFFIC_INTERNAL_ONLY`, Vertex `undeployModel`):** Require explicit opt-in (`*_CONTROL_ENABLED=true`), a separate write identity (`AWS_CONTROL_ROLE_ARN` / `GCP_CONTROL_SA`), dry-run fingerprint confirmation, and protected-tag/label checks (`aispm:protected=true` / `aispm-protected=true`).

### 5.2 Needs a Role Above Reader (Built, Opt-In)
- **Azure Foundry Agents (data-plane `/assistants`):** Requires `CONNECTOR_ENABLE_FOUNDRY_DATAPLANE=true` + Foundry data-plane reader role.
- **Microsoft Entra Graph Identity (`AgentUser` / `AgentServicePrincipal`):** Requires `CONNECTOR_ENABLE_GRAPH_IDENTITY=true` + `Application.Read.All`.
- **Azure ACR Image SBOM & AKS GPU/ML Pods:** Requires `CONNECTOR_ENABLE_ACR_SBOM=true` (`AcrPull`) and `CONNECTOR_ENABLE_AKS_K8S=true` (cluster read RBAC).
- **GCP SCC & Billing Budgets:** Requires org-level `roles/securitycenter.findingsViewer` and billing-account `billing.budgets.list`.

### 5.3 Would Expose Secrets or Content (Skipped on Purpose)
- **App/Lambda/Cloud Run Env Var Values:** Only **variable names** are kept; values are discarded immediately.
- **Account Keys, Key Vault Secret Values, S3 Object Contents, DB Rows:** Never listed or read; only encryption/access posture metadata is kept.
- **Prompt & Completion Text:** Never stored; Bedrock/AgentCore instructions are SHA-256 hashed (`prompts_ref`), Foundry retains `instructions_length`, and OTel GenAI spans/SIEM fields are whitelisted and redacted.

---

## 6. Harmonisation & How It Works End-to-End

The Harmonisation layer (`docs/HARMONISATION_PLAN.md`) unifies Azure, AWS, and GCP into **one normalized data model, one pipeline tracker, one observability matrix, one causal graph, and one governance workflow** without changing Azure's existing golden output.

```mermaid
flowchart LR
  subgraph C["1. Collect (Cloud Collectors)"]
    AZ["Azure (ARM + KQL + Defender)"]
    AW["AWS (Bedrock + AgentCore + SageMaker + Net)"]
    GC["GCP (CAI + Vertex + Run + NGFW + Metrics)"]
  end
  subgraph A["2. Adapt & Correlate"]
    AD["cloud_adapters/{azure,aws,gcp}.py"]
    COR["correlator.py + confidence.py / classification.py"]
  end
  subgraph N["3. Normalize, Score & Analyze"]
    BM["benchmark_engine.py (OWASP / MITRE ATLAS)"]
    NM["normalizer.py -> CommonAssetRecord + AIPassport + AIBOM"]
    OBS["observability.py (/api/observability)"]
    CG["causal_graph.py (/api/causal-graph)"]
  end
  subgraph G["4. Persist, Govern & Remediate"]
    PIPE["pipeline_status.py (/api/pipeline)"]
    WF["workflow_store.py + workflow_remediation.py (/api/workflow/*)"]
    UI["Studio UI (CrossCloudOverview, ObservabilityView, CausalGraphView, WorkflowView)"]
  end
  AZ & AW & GC --> AD --> COR --> BM --> NM
  NM --> OBS & CG & WF
  PIPE --> UI
  OBS & CG & WF --> UI
```

### How Each Harmonisation Component Works
1. **Stage-by-Stage Pipeline Tracker (`connector/pipeline_status.py` → `GET /api/pipeline`):**
   - `connector/main.py` wraps every cloud's execution in `_pipeline.stage(cloud, stage)` across 4 stages: `collect` → `correlate` → `benchmark` → `persist`.
   - Records `status` (`ok` | `partial` | `error`), `duration_ms`, and `collector_errors` so the UI never mistakes partial telemetry for a "clean" scan.
2. **Cloud Adapters (`connector/cloud_adapters/{base,azure,aws,gcp}.py`):**
   - Normalizes raw per-cloud inventories into a uniform adapter contract before correlation and cross-cloud comparison.
3. **Additive Common Asset Record & AI Passport (`connector/normalizer.py`, `connector/passport_export.py`, `connector/aibom.py`):**
   - Preserves all 49 `CommonAssetRecord` fields plus additive harmonisation fields: `observability`, `classification_evidence`, `network_attribution`, `connector_version`, `field_completeness`, `security_alerts`, `sentinel_incidents`, `actual_cost_30d`, `cost_currency`, `cost_source`.
   - Generates the 19-section `AIPassport`, CycloneDX AIBOM, and portable passport exports (`passport_export.py`).
4. **Cross-Cloud Observability Matrix (`connector/analyzer/observability.py` → `GET /api/observability`):**
   - Evaluates whether each cloud's required telemetry signals (audit logs, invocation logging, flow logs, DNS logs, OTel traces) are verifiably **`on`**, **`off`**, **`silent`** (configured but 0 events), or **`unknown`**.
   - Computes `overall_coverage_pct` and per-cloud `coverage_pct` using only verifiably `on` signals.
5. **Causal Blast-Radius Graph (`connector/analyzer/causal_graph.py` → `GET /api/causal-graph`):**
   - Builds directed risk paths (`workload` → `identity/role` → `model/endpoint` → `data/network egress`) across all clouds for `CausalGraphView.jsx`.
6. **Governance Lifecycle & Remediation Workflow (`connector/workflow_store.py`, `connector/workflow_remediation.py` → `/api/workflow/*`):**
   - Tracks every discovered workload through states: `DISCOVERED` → `CLASSIFIED` → `OWNER_ASSIGNED` → `APPROVED` / `REJECTED` → `REMEDIATING` → `VERIFIED` → `RETIRED`.
   - `GET /api/workflow/{id}/remediation` composes control findings, copilot remediation steps, and quarantine readiness into one actionable view (`WorkflowView.jsx` & `CrossCloudOverview.jsx`).
