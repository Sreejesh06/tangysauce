# Azure Connector Drive Coverage & Schema Reference

This document maps the TruvanAI Drive workbook (`Landscape View`, `Integration Detail`, `Common Asset Model`, and `Gaps and To Verify`) to the live Azure AI-SPM connector implementation in [`connector/`](../connector/), documents every exact SDK/REST endpoint, API version, KQL query, and RBAC permission used under `Reader`-only access, traces raw Azure JSON through collector dicts into `DiscoveredWorkload`, `CommonAssetRecord`, and `AIPassport`, and records a real-time live pull ledger from `scripts/verify_azure_realtime.py --canary`.

> **Security & Hygiene Contract:** All endpoints and queries below execute strictly under the built-in `Reader` role (`*/read`, `DataActions: []`) via `ClientSecretCredential` (`connector/config.py`). Placeholders (`<SUBSCRIPTION_ID>`, `<TENANT_ID>`, `<RESOURCE_GROUP>`, `<CLIENT_ID>`) are used in place of real identifiers, and secret values/raw prompts are stripped or hashed by [`connector/redactor.py`](../connector/redactor.py).

---

## (a) Drive Row -> Azure Service Coverage Matrix

### 1. `Landscape View` Subsections (`2.2`, `2.5`, `6.1`, `6.2`, `8.1/8.2`, `9.1`, `11.2`)

| Drive L2 | Drive Row (`Specific place`) | Drive Method Expectations | Azure Resource / Signal | Connector Implementation | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **2.2 Azure** | **Microsoft Foundry (Azure AI Foundry)** | Resource Graph per MG/sub (`microsoft.cognitiveservices/accounts`), Reader-only; list deployments & project agents; Diagnostic settings, Monitor metrics, Activity Log; Defender for AI (`microsoft.security/pricings`); OTel traces to App Insights; cross-check IaC (`R02`). | `Microsoft.CognitiveServices/accounts` (`kind=AIServices`), `.../accounts/projects`, `.../deployments`, `.../raiPolicies`, `.../connections` | [`arm_discovery.py`](../connector/collectors/arm_discovery.py) (`ResourceGraphClient`, `CognitiveServicesManagementClient`, `arm_get_paginated` `2025-06-01`), [`app_log_miner.py`](../connector/collectors/app_log_miner.py) | **Implemented** (control-plane + connections; data-plane `/agents` gated behind `CONNECTOR_ENABLE_FOUNDRY_DATAPLANE=1`) |
| **2.2 Azure** | **Azure Machine Learning (workspaces, deployments)** | Resource Graph (`microsoft.machinelearningservices/workspaces` & `registries`); list online/batch endpoints, deployments, models, jobs, `dataCollector` check, diagnostic settings. | `Microsoft.MachineLearningServices/workspaces`, `registries`, `onlineEndpoints`, `deployments`, `batchEndpoints`, `models`, `jobs`, `connections` | [`arm_discovery.py`](../connector/collectors/arm_discovery.py) (`_enrich_aml_workspaces`, `_enrich_ai_connections`, API `2024-04-01`) | **Implemented** (Reader-only ARM; short-lived job polling supplemented by `AzureActivity`) |
| **2.2 Azure** | **Azure Cognitive Services** | Resource Graph `microsoft.cognitiveservices/accounts` split by `kind` (OpenAI, Speech, Vision, Language, Document Intelligence, Content Safety); usage via diagnostics & Activity Log. | `Microsoft.CognitiveServices/accounts` (`kind`: `OpenAI`, `AIServices`, `CognitiveServices`, `SpeechServices`, `ComputerVision`, `TextAnalytics`, `FormRecognizer`, `ContentSafety`) | [`registry.py`](../connector/registry.py) (`COGNITIVE_SERVICE_KIND_MAP`), [`arm_discovery.py`](../connector/collectors/arm_discovery.py), [`app_log_miner.py`](../connector/collectors/app_log_miner.py) | **Implemented** |
| **2.2 Azure** | **Azure AI assets (cloud account auto discovery)** | Resource Graph across subscriptions/management groups for AI, search, compute, storage, secrets, data stores; tag check (`owner`, `agent`, `repo`); Defender plan & Azure Policy state; IaC cross-check. | 28 ARM resource types in `DISCOVERED_ARM_RESOURCE_TYPES`, `Microsoft.Security/pricings`, `Microsoft.PolicyInsights/policyStates` | [`arm_discovery.py`](../connector/collectors/arm_discovery.py) (`skip_token` pagination, MG/CSV subs), [`correlator.py`](../connector/analyzer/correlator.py) (`evaluate_tag_hygiene`), [`registry_store.py`](../connector/registry_store.py) | **Implemented** |
| **2.2 Azure** | **Azure workloads (runtime firewall)** | Resource Graph for VNets, NSGs, Azure Firewalls, App Gateways, Private Endpoints, Private DNS Zones, Flow Logs; VNet/NSG flow & DNS logs mapped to AI domains. | `virtualNetworks`, `networkSecurityGroups` (`securityRules` + `defaultSecurityRules`), `azureFirewalls`, `applicationGateways`, `privateEndpoints`, `privateDnsZones`, `dnsResolvers`, `flowLogs` | [`arm_discovery.py`](../connector/collectors/arm_discovery.py) (`_analyze_nsg_rules`), [`network_flow_miner.py`](../connector/collectors/network_flow_miner.py) (`NTANetAnalytics`, `AZFW*`, `DnsEvents`) | **Implemented** (Firewall / DNS Resolver reported as `not_deployed` when absent in lab) |
| **2.5 Serverless / Containers** | **Serverless AI (Lambda and Functions with AI dependencies)** | Resource Graph for Function Apps; inspect runtime stack, functions, Easy Auth, env var names for AI SDK hints, OTel/console logs. | `Microsoft.Web/sites` (`kind=functionapp,linux` and `app`), `.../config/web`, `.../functions`, `.../authsettingsV2` | [`arm_discovery.py`](../connector/collectors/arm_discovery.py) (`_enrich_web_sites`), [`correlator.py`](../connector/analyzer/correlator.py) | **Implemented** (`POST .../config/appsettings/list` blocked by Reader RBAC boundary; documented) |
| **2.5 Serverless / Containers** | **Container images with ML frameworks** | ACR discovery, running image inspection for ML/AI package hints (`torch`, `transformers`, `langchain`, `openai`, etc.), Defender assessments. | `Microsoft.ContainerRegistry/registries`, `Microsoft.App/containerApps`, `Microsoft.ContainerService/managedClusters`, `Microsoft.Security/assessments` | [`arm_discovery.py`](../connector/collectors/arm_discovery.py) (`_enrich_container_registries`) | **Implemented** (ARM + running images + Defender assessments; OCI SBOM pull requires `AcrPull`) |
| **2.5 Serverless / Containers** | **Managed AI powered cloud services** | Resource Graph by Cognitive kind, Azure AI Search (`microsoft.search/searchservices`), Key Vaults, Storage Accounts, PostgreSQL Flexible, Cosmos DB, Event Grid. | `searchServices`, `keyVaults`, `storageAccounts`, `dbforPostgreSQL/flexibleServers`, `documentDB/databaseAccounts`, `eventGrid/topics` | [`arm_discovery.py`](../connector/collectors/arm_discovery.py), [`benchmark_engine.py`](../connector/analyzer/benchmark_engine.py) (`_build_data_and_secrets_posture`) | **Implemented** |
| **6.1 LLM providers** | **OpenAI / Anthropic / Other hosted models** | Azure OpenAI deployments via ARM; external LLM API calls (`api.groq.com`, `api.openai.com`, `api.anthropic.com`, etc.) via OTel dependencies, console logs, and egress IPs/SNI. | Azure OpenAI deployments + `AppDependencies` / `ContainerAppConsoleLogs_CL` / `AppServiceConsoleLogs` / `NETFLOW_EGRESS` | [`registry.py`](../connector/registry.py) (`DEFAULT_EXTERNAL_AI_DOMAINS`, `NATIVE_AZURE_AI_KQL_TOKENS`), [`app_log_miner.py`](../connector/collectors/app_log_miner.py), [`network_flow_miner.py`](../connector/collectors/network_flow_miner.py) | **Implemented** |
| **6.2 AI gateways** | **AI gateways (Azure APIM), guardrails** | Gateway routes, backends, diagnostics (`microsoft.apimanagement/service`), plus RAI content filter policies on Azure OpenAI/Foundry deployments. | `Microsoft.ApiManagement/service` (`apis`, `backends`, `diagnostics`), `raiPolicies` | [`arm_discovery.py`](../connector/collectors/arm_discovery.py) (`_enrich_apim_gateways`, `rai_policies.list`) | **Implemented** |
| **8.1 / 8.2 Identity** | **Enterprise IdP & Agent / non-human identity** | Service principals, Managed Identities, RBAC roles, owners, last use; AI Passport signed/classified identity profile. | `Microsoft.Authorization/roleAssignments`, `roleDefinitions`, ARM `identity.principalId`, `systemData.createdBy`, `AIPassport` | [`auth_verifier.py`](../connector/auth_verifier.py), [`arm_discovery.py`](../connector/collectors/arm_discovery.py), [`normalizer.py`](../connector/normalizer.py) (`AIPassport`) | **Partial / Scoped** (Azure MI RBAC & AI Passport implemented; Entra ID Graph `/applications` & Entra Agent ID Registry require `Application.Read.All` / Agent 365 license not granted to pure `Reader` SP) |
| **9.1 SIEM & log pipelines** | **Microsoft Sentinel / Log Analytics & App Insights** | Query workspace tables (`AzureDiagnostics`, `AzureMetrics`, `AppDependencies`, `AppRequests`, `AzureActivity`, console logs) + inspect App Insights components. | `Microsoft.OperationalInsights/workspaces`, `Microsoft.Insights/components` | [`app_log_miner.py`](../connector/collectors/app_log_miner.py), [`arm_discovery.py`](../connector/collectors/arm_discovery.py) | **Implemented** (`LogsQueryClient` over `Reader` `query/read`) |
| **11.2 Network logs** | **Network logs (VNet Flow Logs, DNS, Firewall)** | Match cloud flow/DNS/firewall logs against AI provider & native Azure AI domains. | `NTANetAnalytics`, `NETFLOW_EGRESS`, `AzureDiagnostics` (`AZFW*`), `DnsEvents` | [`network_flow_miner.py`](../connector/collectors/network_flow_miner.py) | **Implemented** |

---

### 2. `Integration Detail` & `Gaps and To Verify` Comparison Notes

The `Integration Detail` sheet benchmarks TruvanAI against 14 AI-SPM / agent-security vendors (`Microsoft`, `ServiceNow`, `Prisma AIRS`, `Zenity`, `Straiker`, `Credo AI`, `Geordie AI`, `Lyzr`, `Arthur`, `Fiddler`, `FriskAI`, `Protecto`, `Holistic AI`, `Metano`):

- **Azure Control-Plane Parity (`2.2` / `2.5`):** Like `ServiceNow` Service Graph Connector, `Microsoft` Defender for Cloud AI-SPM, and `Prisma AIRS` Cortex AI-SPM, our connector uses read-only Azure Resource Graph (`Reader`), Cognitive Services deployments/RAI policies, AML workspaces/endpoints, Search, APIM, ACR, Key Vaults, Storage, PostgreSQL, and Policy/Activity trails.
- **Explicit Gaps & Verification Tradeoffs (`Gaps and To Verify` alignment):**
  1. **Foundry Data-Plane Agent Listing (`R11` Microsoft Agent 365 / Foundry Preview):** Drive notes Microsoft licensing gating (1 Jul 2026) and preview status for Foundry agent security. In Azure RBAC, built-in `Reader` (`DataActions: []`) cannot call `https://ai.azure.com` `/agents`. The connector gates this explicitly behind `CONNECTOR_ENABLE_FOUNDRY_DATAPLANE=1` and emits honest `disabled_by_default` or `rbac_required` status rather than failing or silently over-privileging the SP.
  2. **App Service / Function `appsettings` Boundary:** `POST .../config/appsettings/list` requires `Microsoft.Web/sites/config/list/Action` (blocked under `Reader`). The connector uses Reader-allowed `GET .../config/web`, `.../functions`, and `.../authsettingsV2`, setting `appsettings_blocked_for_reader=True`.
  3. **ACR OCI Manifest / SBOM Pull:** `Reader` inspects ACR ARM properties, Defender assessments (`Microsoft.Security/assessments`), and running container images; pulling OCI layers/SBOMs requires `AcrPull` data-plane role.
  4. **Out-of-Scope Surfaces in Azure Cloud Connector:** Endpoint local coding agents (`1.1`–`1.3`), SaaS low-code/vibe-coding apps (`3.1`–`3.8`), and inline blocking (`C06` runtime webhooks) belong to separate Endpoint/SaaS/Gateway modules and are intentionally excluded from this read-only cloud connector.

---

### 3. `Common Asset Model`: All 34 Fields & 9 Framework Pieces

#### 34 Common Asset Model Fields -> `CommonAssetRecord` (`connector/normalizer.py`)

| # | Group | Drive Field | `CommonAssetRecord` Field | Source / Handling in `normalizer.py` |
| :-: | :--- | :--- | :--- | :--- |
| 1 | Identity | `asset_id` | `asset_id` | `{cloud}:{tenant_ref}:{workload.id}` |
| 2 | Identity | `asset_type` | `asset_type` | Controlled map (`model_service`, `multi_agent_system`, `ai_agent`, `stealth_shadow_llm`, `llm_application`) |
| 3 | Identity | `platform` | `platform` / `cloud` | `"azure"` (or `"gcp"`) |
| 4 | Identity | `tenant_ref` | `tenant_ref` | Subscription ID (Azure) or Project ID (GCP) |
| 5 | Identity | `name` | `name` | Display resource name |
| 6 | Ownership | `owner` | `owner` | Registry triage owner -> `owner` tag -> `systemData.createdBy` |
| 7 | Ownership | `team_or_project` | `team_or_project` | Registry team -> `team`/`project` tag -> resource group |
| 8 | Lifecycle | `created_at / updated_at` | `created_at` / `updated_at` | ARM `systemData` timestamps -> registry timestamps -> `scanned_at` |
| 9 | Lifecycle | `status` | `status` | `"active"` or `"retired"` from registry reconciliation |
| 10 | Lifecycle | `last_activity` | `last_activity` | Max OTel span / network flow timestamp (metadata only) |
| 11 | AI Content | `models` | `models` | `[{name, provider, deployment_source}]` (names/sources only) |
| 12 | AI Content | `tools` | `tools` | `[{name, call_count, risk_category}]` (names/counts only) |
| 13 | AI Content | `mcp_servers` | `mcp_servers` | Observed MCP tools/hosts + `ai_connections` matching `mcp` |
| 14 | AI Content | `knowledge_sources` | `knowledge_sources` | Storage RBAC scopes, search/SQL tools, `search_services`, and Foundry/AML `ai_connections` |
| 15 | AI Content | `prompts_ref` | `prompts_ref` | Deterministic `sha256:<16-hex>` hash via `redactor.hash_ref()` (zero raw prompt text) |
| 16 | Access | `credential_refs` | `credential_refs` | MI RBAC roles, `azure_local_api_key`, `container_secret_ref` names (never values) |
| 17 | Access | `embedded_secret_flag` | `embedded_secret_flag` (+ `embedded_secret_locations`) | Inline secret env var names, app setting secret names, or redacted telemetry secrets |
| 18 | Access | `data_reach` | `data_reach` | Derived set of `rbac:<role>`, `egress:<host>`, `data:<kind>` |
| 19 | Access | `exposure` | `exposure` | `"public_endpoint"` \| `"internal_vnet"` \| `"managed_service"` |
| 20 | Evidence | `collected_by` | `collected_by` (+ `field_evidence`) | Ordered TruvanAI Method IDs (`R01`, `R02`, `R03`, `R04`, `R05`, `R08`, `R09`, `R10`, `R14`, `O02`, `O08`, `C01`, `C03`, `C06`) |
| 21 | Evidence | `collected_at` | `collected_at` | Scan UTC ISO-8601 timestamp |
| 22 | Evidence | `confidence` | `confidence` | `"high"` (OTel / native diagnostics), `"medium"` (>=2 sources), `"low"` (single source) |
| 23 | Change | `change_event` | `change_event` | `{has_drift, drift_status, events}` from `drift_tracker.py` |
| 24 | Cloud | `region_or_location` | `region_or_location` | Azure region (`swedencentral`, `uaenorth`, etc.) |
| 25 | Cloud | `network_placement` | `network_placement` | `{fqdn, vnet_subnet_id, private_endpoints, egress_hosts, external_egress_bytes_24h, easy_auth_enabled, easy_auth_unauthenticated_action, nsg_allows_internet_outbound_443, nsg_open_inbound_any_ports, nsg_custom_outbound_deny_rules}` |
| 26 | Cloud | `guardrails_attached` | `guardrails_attached` | Azure RAI content filter policy names/types (`azure_rai_policy`) |
| 27 | Cloud | `invocation_logging` | `invocation_logging` | `{app_insights_enabled, diagnostic_settings_enabled, sources, tokens_in_24h, tokens_out_24h, call_count_24h, runtime_stack, function_names, diagnostic_destinations, appsettings_blocked_for_reader}` |
| 28 | Cloud | `iac_source` | `iac_source` | `{iac_matched, source, template_name, resource_type}` |
| 29–34 | Endpoint | `device_id / user`, `agent_product / version`, `permission_mode`, `hooks / skills / extensions`, `local_models`, `security_agent_state` | `device_id_or_user`, `agent_product_version`, `permission_mode`, `hooks_skills_extensions`, `local_models`, `security_agent_state` | Parity schema fields (`None`/`[]` for cloud connectors; populated by endpoint receiver) |

#### 9 Shared Connector Framework Pieces (`P1`–`P9`)

| Piece | Drive Framework Piece | Connector Implementation (`P1`–`P9` in `normalizer.py`) |
| :--- | :--- | :--- |
| **1** | Connection config and capability check | `P1` `auth_and_least_privilege_identity`: [`config.py`](../connector/config.py) + [`auth_verifier.py`](../connector/auth_verifier.py) (`verify_reader_only_access`, `Reader` check, secret expiry) + `GET /api/capabilities` |
| **2** | Scheduler (retry, backoff, rate-limit) | [`azure_rest.py`](../connector/collectors/azure_rest.py) (`_request_with_retry` exponential backoff + jitter + `Retry-After` on `429`/`500`/`502`/`503`/`504` and `TransportError`) |
| **3** | Common asset model | `P6` `common_asset_normalization_and_redaction`: `CommonAssetRecord` in [`normalizer.py`](../connector/normalizer.py) |
| **4** | Diff and change detection | `P9` `posture_drift_and_advisory_remediation`: [`drift_tracker.py`](../connector/analyzer/drift_tracker.py) + [`history_store.py`](../connector/history_store.py) |
| **5** | Redaction | `P6` [`redactor.py`](../connector/redactor.py) (`sanitize_evidence_payload`, `redact_sensitive_text`, `hash_ref`) |
| **6** | Evidence and audit | `P5`/`P7` `FieldProvenance` (`collected_by`, `connector_version`, `collected_at`, `confidence`) + `AIPassport` + [`aibom.py`](../connector/aibom.py) (CycloneDX 1.7) |
| **7** | Output adapters | `P8`/`P9` [`policy_engine.py`](../connector/analyzer/policy_engine.py), [`remediation_copilot.py`](../connector/analyzer/remediation_copilot.py), FastAPI endpoints, CLI `--fail-on` |
| **8** | Health and logging | `GET /api/health`, `collector_telemetry` + `collector_errors` in [`arm_discovery.py`](../connector/collectors/arm_discovery.py), [`app_log_miner.py`](../connector/collectors/app_log_miner.py), [`network_flow_miner.py`](../connector/collectors/network_flow_miner.py) |
| **9** | Endpoint receiver | `CommonAssetRecord` endpoint parity fields (`device_id_or_user`, etc.) ready for future endpoint scanner ingestion |

---

## (b) Exact SDK/REST Endpoints, API Versions, KQL Queries, and RBAC Permissions

### 1. Stage 0 & Stage 1 — Identity Verification & Control-Plane Pulls

| Pull / Collector | SDK Class or REST Endpoint | API Version | Required RBAC Permission (`Reader` = `*/read`, `DataActions: []`) |
| :--- | :--- | :--- | :--- |
| **RBAC Self-Check** (`auth_verifier.py`) | `AuthorizationManagementClient.role_assignments.list_for_scope("/subscriptions/<SUBSCRIPTION_ID>")` + `role_definitions.get_by_id(...)` | `2022-04-01` | `Microsoft.Authorization/roleAssignments/read`, `Microsoft.Authorization/roleDefinitions/read` |
| **Secret Expiry (Best-Effort)** (`auth_verifier.py`) | `GET https://graph.microsoft.com/v1.0/applications(appId='<CLIENT_ID>')?$select=passwordCredentials` | Graph `v1.0` | Optional `Application.Read.All` (skipped cleanly on pure `Reader` SP; falls back to `CONNECTOR_CLIENT_SECRET_EXPIRES`) |
| **Resource Graph Inventory** (`arm_discovery.py`) | `ResourceGraphClient.resources(QueryRequest(..., options=QueryRequestOptions(skip_token=...)))` | `2022-10-01` | `Microsoft.ResourceGraph/resources/read` (+ `*/read` on target subscriptions/MG) |
| **RBAC Index** (`arm_discovery.py`) | `AuthorizationManagementClient.role_assignments.list_for_scope(sub_or_rg_scope)` + `role_definitions.get_by_id(...)` | `2022-04-01` | `Microsoft.Authorization/roleAssignments/read`, `Microsoft.Authorization/roleDefinitions/read` |
| **Cognitive Deployments & RAI Policies** (`arm_discovery.py`) | `CognitiveServicesManagementClient.deployments.list(rg, name)` & `rai_policies.list(rg, name)` | SDK `2024-10-01` / `2025-06-01` | `Microsoft.CognitiveServices/accounts/deployments/read`, `Microsoft.CognitiveServices/accounts/raiPolicies/read` |
| **Diagnostic Settings** (`arm_discovery.py`) | `MonitorManagementClient.diagnostic_settings.list(resource_id)` (Cognitive, AML, APIM, ACR, Compute, Storage, Key Vault, PostgreSQL, Cosmos DB) | SDK `2021-05-01-preview` | `Microsoft.Insights/diagnosticSettings/read` |
| **Foundry Projects (ARM)** (`arm_discovery.py`) | `GET https://management.azure.com<account_id>/projects?api-version=2025-06-01` | `2025-06-01` | `Microsoft.CognitiveServices/accounts/projects/read` |
| **Foundry Agents (Data-Plane Opt-In)** (`arm_discovery.py`) | `GET https://<account>.services.ai.azure.com/api/projects/<project>/agents?api-version=v1` (fallback `2025-05-01`, cursor `after=<last_id>`) | `v1` / `2025-05-01` | **DataAction** (`https://ai.azure.com/.default`, `Azure AI Developer` / `Foundry User`); **blocked/skipped under `Reader`** |
| **Foundry & AML Connections** (`arm_discovery.py`) | `GET <foundry_acct_or_project_id>/connections?api-version=2025-06-01` & `GET <aml_ws_id>/connections?api-version=2024-04-01` | `2025-06-01` / `2024-04-01` | `Microsoft.CognitiveServices/accounts/connections/read`, `Microsoft.MachineLearningServices/workspaces/connections/read` (metadata only) |
| **AML Endpoints, Models, Jobs** (`arm_discovery.py`) | `GET <ws_id>/onlineEndpoints`, `<ep_id>/deployments`, `<ws_id>/batchEndpoints`, `<ws_id>/models`, `<ws_id>/jobs` | `2024-04-01` | `Microsoft.MachineLearningServices/workspaces/*/read` |
| **APIM Gateways** (`arm_discovery.py`) | `GET <apim_id>/apis`, `<apim_id>/backends`, `<apim_id>/diagnostics` | `2024-05-01` | `Microsoft.ApiManagement/service/*/read` |
| **Defender Assessments** (`arm_discovery.py`) | `GET /subscriptions/<SUBSCRIPTION_ID>/providers/Microsoft.Security/assessments?api-version=2021-06-01` | `2021-06-01` | `Microsoft.Security/assessments/read` |
| **Web / Function App Enrichment** (`arm_discovery.py`) | `GET <site_id>/config/web`, `GET <site_id>/functions`, `GET <site_id>/authsettingsV2` | `2023-12-01` | `Microsoft.Web/sites/config/read`, `.../functions/read` (`POST .../config/appsettings/list` blocked by `*/list/Action`) |
| **Policy Compliance** (`arm_discovery.py`) | `POST /subscriptions/<SUBSCRIPTION_ID>/providers/Microsoft.PolicyInsights/policyStates/latest/queryResults?api-version=2024-10-01&$top=200` | `2024-10-01` | `Microsoft.PolicyInsights/policyStates/queryResults/action` (included in built-in `Reader`) |
| **ARM Activity Log** (`arm_discovery.py`) | `GET /subscriptions/<SUBSCRIPTION_ID>/providers/Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01&$filter=...` | `2015-04-01` | `Microsoft.Insights/eventtypes/values/read` |

#### Exact Resource Graph KQL (`arm_discovery.py`)

```kusto
Resources
| where type in~ (
    "microsoft.cognitiveservices/accounts", "microsoft.cognitiveservices/accounts/projects",
    "microsoft.machinelearningservices/workspaces", "microsoft.machinelearningservices/registries",
    "microsoft.app/containerapps", "microsoft.web/sites", "microsoft.compute/virtualmachines",
    "microsoft.operationalinsights/workspaces", "microsoft.insights/components",
    "microsoft.network/virtualnetworks", "microsoft.network/networksecuritygroups",
    "microsoft.network/networkwatchers/flowlogs", "microsoft.network/azurefirewalls",
    "microsoft.network/applicationgateways", "microsoft.network/privatednszones",
    "microsoft.network/dnsresolvers", "microsoft.storage/storageaccounts",
    "microsoft.search/searchservices", "microsoft.apimanagement/service",
    "microsoft.containerservice/managedclusters", "microsoft.containerregistry/registries",
    "microsoft.network/privateendpoints", "microsoft.security/pricings",
    "microsoft.keyvault/vaults", "microsoft.dbforpostgresql/flexibleservers",
    "microsoft.documentdb/databaseaccounts", "microsoft.eventgrid/systemtopics",
    "microsoft.eventgrid/topics"
)
| project id, name, type, location, resourceGroup, kind, sku, identity, tags, properties, systemData
```

---

### 2. Stage 2 & Stage 3 — Log Analytics KQL Pulls (`LogsQueryClient`, `logs-v1`)

All KQL pulls execute via `azure.monitor.query.LogsQueryClient.query_workspace(workspace_id, query, timespan)` under `Microsoft.OperationalInsights/workspaces/query/read` (granted by built-in `Reader`).

1. **`aoai_diagnostics` (`AzureDiagnostics`, 24h):**
```kusto
AzureDiagnostics
| where ResourceProvider == "MICROSOFT.COGNITIVESERVICES"
| extend CallerIp = tostring(column_ifexists("CallerIpAddress", "")),
         Identity = coalesce(tostring(column_ifexists("CallerIdentity_s", "")), tostring(column_ifexists("Identity_s", "")), tostring(column_ifexists("AADObjectId_g", "")), "")
| summarize Calls = count(), Errors = countif(toint(ResultSignature) >= 400) by OperationName, Category, _ResourceId, CallerIp, Identity
| take 50
```

2. **`aoai_metrics` (`AzureMetrics`, 24h):**
```kusto
AzureMetrics
| where ResourceProvider == "MICROSOFT.COGNITIVESERVICES"
| where MetricName in ("ProcessedPromptTokens", "GeneratedCompletionTokens", "TotalCalls", "SuccessfulCalls", "TokenTransaction")
| extend ResourceId = tolower(tostring(_ResourceId))
| summarize Total = sum(Total) by MetricName, ResourceId
```

3. **`otel_genai_spans` (`AppDependencies` + `AppRequests`, 24h):**
```kusto
union isfuzzy=true AppDependencies, AppRequests
| where TimeGenerated > ago(24h)
| extend Props = parse_json(Properties)
| extend OpName = tostring(Props["gen_ai.operation.name"]),
         TargetCol = tostring(column_ifexists("Target", "")),
         DataCol = tostring(column_ifexists("Data", "")),
         AppRole = iff(isnotempty(tostring(column_ifexists("AppRoleName", ""))), tostring(column_ifexists("AppRoleName", "")), tostring(Props["workload.role"]))
| where isnotempty(OpName) or TargetCol has_any (<otel_targets_kql>)
| project TimeGenerated, AppRoleName = AppRole, OperationId, Name, Target = TargetCol, Data = DataCol, DurationMs, Success,
          OpName,
          AgentName = tostring(Props["gen_ai.agent.name"]),
          Model = tostring(Props["gen_ai.request.model"]),
          Provider = tostring(Props["gen_ai.provider.name"]),
          ConvId = tostring(Props["gen_ai.conversation.id"]),
          ToolName = tostring(Props["gen_ai.tool.name"]),
          ToolArgs = tostring(Props["gen_ai.tool.call.arguments"]),
          ToolResult = tostring(Props["gen_ai.tool.call.result"]),
          HandoffFrom = tostring(Props["gen_ai.handoff.from"]),
          HandoffTo = tostring(Props["gen_ai.handoff.to"]),
          TokensIn = toint(Props["gen_ai.usage.input_tokens"]),
          TokensOut = toint(Props["gen_ai.usage.output_tokens"]),
          TargetPeer = tostring(Props["server.address"]),
          HitlRaw = tostring(Props["ai.hitl.required"])
| order by TimeGenerated asc
| take 500
```

4. **`container_app_console` (`ContainerAppConsoleLogs_CL` / `ContainerAppConsoleLogs`, 24h):**
```kusto
union isfuzzy=true ContainerAppConsoleLogs_CL, ContainerAppConsoleLogs
| where TimeGenerated > ago(24h)
| extend AppName = iff(isnotempty(tostring(column_ifexists("ContainerAppName_s", ""))), tostring(column_ifexists("ContainerAppName_s", "")), tostring(column_ifexists("ContainerAppName", ""))),
         LogLine = iff(isnotempty(tostring(column_ifexists("Log_s", ""))), tostring(column_ifexists("Log_s", "")), tostring(column_ifexists("Log", "")))
| where LogLine has_any (<log_markers_kql>)
| project TimeGenerated, AppName, LogLine
| order by TimeGenerated desc
| take 200
```

5. **`app_service_console` (`AppServiceConsoleLogs`, 24h):**
```kusto
AppServiceConsoleLogs
| where TimeGenerated > ago(24h)
| extend Line = tostring(column_ifexists("ResultDescription", ""))
| where Line has_any (<log_markers_kql>)
| project TimeGenerated, ResourceId = tostring(_ResourceId), Line
| order by TimeGenerated desc
| take 100
```

6. **`azure_activity_kql` (`AzureActivity`, 168h / 7 days):**
```kusto
AzureActivity
| where TimeGenerated > ago(168h)
| extend RP = toupper(iff(isnotempty(tostring(column_ifexists("ResourceProviderValue", ""))), tostring(column_ifexists("ResourceProviderValue", "")), tostring(column_ifexists("ResourceProvider", "")))),
         OpVal = iff(isnotempty(tostring(column_ifexists("OperationNameValue", ""))), tostring(column_ifexists("OperationNameValue", "")), tostring(column_ifexists("OperationName", ""))),
         ResourceId = tolower(tostring(_ResourceId))
| where RP in ("MICROSOFT.COGNITIVESERVICES", "MICROSOFT.MACHINELEARNINGSERVICES", "MICROSOFT.APP", "MICROSOFT.WEB", "MICROSOFT.AUTHORIZATION", "MICROSOFT.NETWORK")
| where isnotempty(ResourceId)
| summarize LastEvent = max(TimeGenerated), Caller = take_any(Caller), Operations = make_set(OpVal, 10) by ResourceId
| take 500
```

7. **`vnet_flow_logs` (`NTANetAnalytics`, 24h):**
```kusto
NTANetAnalytics
| where TimeGenerated > ago(24h)
| where SubType == "FlowLog" and DestPort == 443
| summarize FlowCount = count(), BytesTx = sum(tolong(BytesSrcToDest)), BytesRx = sum(tolong(BytesDestToSrc)), LastSeen = max(TimeGenerated)
  by SrcIP, DestIP, DestPort, FlowType, SrcSubnet
| order by BytesTx desc
| take 100
```

8. **`container_app_egress` & `app_service_egress` (`NETFLOW_EGRESS`, 24h):**
   Filters `ContainerAppConsoleLogs_CL` / `ContainerAppConsoleLogs` and `AppServiceConsoleLogs` where `Line startswith "NETFLOW_EGRESS"`, parsing JSON payload (`workload`, `tls_sni`, `src_ip`, `dst_ip`, `dst_port`, `bytes_tx`, `bytes_rx`, `app_insights_instrumented`).

9. **`azure_firewall_logs` (`AzureDiagnostics`, 24h)** and **`dns_events` (`DnsEvents`, 24h):**
   Queries `Category in ("AZFWApplicationRule", "AZFWNetworkRule", "AZFWDnsQuery")` and `DnsEvents | summarize QueryCount = count() by Name, ClientIP` (returns `status="table_not_present"` cleanly when Firewall/DNS logging tables are unprovisioned).

---

## (c) Schema Lineage: Raw Azure JSON -> Collector Dict -> Normalized Models

### 1. Stage 1 Control-Plane Collector Dicts (`discover_control_plane(cfg)`)

| Raw Azure Resource Type / API | Collector Key | Collector Dict Fields | Downstream Target |
| :--- | :--- | :--- | :--- |
| `microsoft.cognitiveservices/accounts` + `deployments` + `raiPolicies` + `diagnosticSettings` | `ai_accounts` | `id`, `name`, `type`, `kind`, `service_category`, `location`, `resource_group`, `endpoint`, `disable_local_auth`, `public_network_access`, `allow_project_management`, `principal_id`, `roles`, `deployments` (`name`, `model_name`, `model_version`, `sku_name`, `capacity`, `rai_policy`), `diagnostic_settings_enabled`, `diagnostic_workspace_ids`, `rai_policies`, `private_endpoint_connections`, `provisioning_state`, `tags`, `created_at`, `updated_at`, `created_by` | `DiscoveredWorkload` (`NATIVE_MODEL_SERVICE`), `CognitiveServicesPosture` |
| `microsoft.cognitiveservices/accounts/projects` (+ `/agents` if opted in) | `foundry_projects`, `foundry_agents` | `id`, `name`, `full_name`, `account_name`, `account_id`, `location`, `resource_group`, `endpoint`, `public_network_access`, `provisioning_state`, `tags`, `created_at`, `updated_at`, `created_by`, `agents`, `agent_discovery_status`, `agent_discovery_note` | `DiscoveredWorkload`, `FoundryPosture` |
| `microsoft.machinelearningservices/workspaces` + `onlineEndpoints` + `batchEndpoints` + `models` + `jobs` | `ml_workspaces`, `ml_online_endpoints`, `ml_batch_endpoints`, `ml_models`, `ml_jobs` | `id`, `name`, `type`, `kind`, `is_foundry`, `location`, `resource_group`, `principal_id`, `roles`, `public_network_access`, `hbi_workspace`, `discovery_url`, `hub_resource_id`, `diagnostic_settings_enabled`, `diagnostic_workspace_ids`, `online_endpoints`, `batch_endpoints`, `models`, `jobs`, `tags` | `DiscoveredWorkload`, `AMLPosture` |
| `.../connections` (Foundry & AML) | `ai_connections` | `id`, `name`, `parent_resource_id`, `parent_name`, `category`, `target`, `auth_type`, `is_shared_to_all` (metadata only, zero secret values) | `DataAndSecretsPosture.ai_connections`, `CommonAssetRecord.knowledge_sources` / `mcp_servers` |
| `microsoft.app/containerapps`, `microsoft.web/sites`, `microsoft.compute/virtualmachines` | `compute_apps` | `id`, `name`, `type`, `kind`, `is_function_app`, `location`, `resource_group`, `fqdn`, `tags`, `principal_id`, `roles`, `env_var_names`, `secret_ref_env_names`, `inline_secret_env_names`, `container_images`, `has_app_insights_env`, `ingress_external`, `vnet_subnet_id`, `provisioning_state`, `diagnostic_settings_enabled`, `diagnostic_destinations`, `runtime_stack`, `function_names`, `easy_auth_enabled`, `easy_auth_unauthenticated_action`, `appsettings_blocked_for_reader` | `DiscoveredWorkload`, `GatewayAndRegistryPosture.compute_apps` / `function_apps`, `CommonAssetRecord.invocation_logging` |
| `microsoft.keyvault/vaults` | `key_vaults` | `id`, `name`, `resource_group`, `location`, `sku`, `vault_uri`, `enable_rbac_authorization`, `enable_purge_protection`, `enable_soft_delete`, `public_network_access`, `private_endpoint_connections`, `diagnostic_settings_enabled`, `tags` | `DataAndSecretsPosture.key_vaults` |
| `microsoft.storage/storageaccounts` | `storage_accounts` | `id`, `name`, `resource_group`, `location`, `sku`, `allow_blob_public_access`, `allow_shared_key_access`, `public_network_access`, `minimum_tls_version`, `https_only`, `private_endpoint_connections`, `diagnostic_settings_enabled`, `tags` | `DataAndSecretsPosture.storage_accounts` |
| `microsoft.dbforpostgresql/flexibleservers`, `microsoft.documentdb/databaseaccounts` | `data_stores` | `id`, `name`, `resource_group`, `location`, `store_type` (`postgresql_flexible` \| `cosmosdb`), `sku`, `version`, `public_network_access`, `ssl_enforcement`, `entra_auth_enabled`, `local_auth_disabled`, `diagnostic_settings_enabled`, `tags` | `DataAndSecretsPosture.data_stores` |
| `microsoft.insights/components` | `app_insights_components` | `id`, `name`, `resource_group`, `location`, `kind`, `app_id`, `workspace_resource_id`, `disable_local_auth`, `sampling_percentage`, `retention_in_days`, `public_network_access_for_ingestion`, `tags` | `DataAndSecretsPosture.app_insights_components` |
| `microsoft.eventgrid/systemtopics`, `.../topics` | `event_grid_topics` | `id`, `name`, `resource_group`, `location`, `topic_kind`, `source`, `topic_type`, `public_network_access`, `disable_local_auth`, `tags` | `DataAndSecretsPosture.event_grid_topics` |
| `microsoft.network/networksecuritygroups` | `nsgs` | `id`, `name`, `resource_group`, `location`, `security_rules_count`, `allows_internet_outbound_443`, `open_inbound_any_ports`, `custom_outbound_deny_rules` | `RuntimeNetworkPosture.nsgs`, `CommonAssetRecord.network_placement` |
| `microsoft.apimanagement/service`, `microsoft.containerregistry/registries` | `apim_gateways`, `container_registries` | APIM: `apis`, `backends`, `diagnostics`, `ai_routes_detected`. ACR: `login_server`, `admin_user_enabled`, `observed_images`, `ai_package_hints`, `vulnerability_assessments`, `sbom_note` | `GatewayAndRegistryPosture`, `DiscoveredWorkload` |
| All Stage 1–3 Collectors | `collector_telemetry` | `{stage, collector, api_or_table, api_version, status, duration_ms, row_count, note}` (`status`: `ok` \| `empty` \| `table_not_present` \| `error` \| `skipped`) | `PostureSummary.collector_telemetry`, `/api/azure-surface` |

### 2. Correlation & Normalization Lineage

```
Raw Azure JSON (Resource Graph / ARM REST / KQL Tables)
  ├── Stage 1 (`arm_discovery.py`) ──▶ `arm_data` dicts + `collector_telemetry`
  ├── Stage 2 (`app_log_miner.py`) ──▶ `TraceExecution` / `AgentSpanNode`, `aoai_metrics`, `console_ai_hits`, `shadow_http_hits`
  └── Stage 3 (`network_flow_miner.py`) ──▶ `NetworkFlowRecord` (`NTANetAnalytics`, `NETFLOW_EGRESS`), `firewall_signals`, `dns_signals`
        │
        ▼ (`correlator.py`: `_match_key`, `evaluate_tag_hygiene`, `_build_policy_state_index`)
  `DiscoveredWorkload` (per-workload model, kind, risk score, OWASP/MITRE `BenchmarkFinding[]`)
        │
        ├──▶ `build_posture_summary()` ──▶ `PostureSummary` (KPIs, `framework_matrix`, `data_and_secrets_posture`, `collector_telemetry`)
        │
        └──▶ `normalize_posture()` + `redactor.py` ──▶ `CommonAssetRecord` (34 fields + provenance + redacted evidence)
                │
                └──▶ `build_passports()` ──▶ `AIPassport` (11-section governance profile: `AI_AGENT` vs `NON_AGENT_AI_SYSTEM`)
```

### 3. `data_and_secrets_posture` & `collector_telemetry` JSON Shapes (`PostureSummary` / `/api/azure-surface`)

```json
{
  "data_and_secrets_posture": {
    "key_vaults": [
      {
        "id": "/subscriptions/<SUBSCRIPTION_ID>/resourceGroups/<RESOURCE_GROUP>/providers/Microsoft.KeyVault/vaults/kv-aispm-d0c1d4",
        "name": "kv-aispm-d0c1d4",
        "enable_rbac_authorization": true,
        "enable_purge_protection": false,
        "enable_soft_delete": true,
        "public_network_access": "Enabled",
        "private_endpoint_connections": [],
        "diagnostic_settings_enabled": true
      }
    ],
    "storage_accounts": [],
    "data_stores": [
      {
        "name": "pg-aispm-d0c1d4-eu",
        "store_type": "postgresql_flexible",
        "ssl_enforcement": "Enabled",
        "entra_auth_enabled": false,
        "local_auth_disabled": false,
        "diagnostic_settings_enabled": false
      }
    ],
    "app_insights_components": [],
    "event_grid_topics": [],
    "ai_connections": [
      {
        "name": "conn-aispm-search",
        "parent_name": "foundry-aispm-d0c1d4",
        "category": "CognitiveSearch",
        "target": "https://srch-aispm-d0c1d4.search.windows.net",
        "auth_type": "AAD",
        "is_shared_to_all": false
      }
    ]
  },
  "collector_telemetry": [
    {
      "stage": "control_plane",
      "collector": "resource_graph",
      "api_or_table": "Resources",
      "api_version": "2022-10-01",
      "status": "ok",
      "duration_ms": 142.5,
      "row_count": 28,
      "note": "subs=1, pages=1"
    }
  ]
}
```

---

## (d) Real-Time Live Pull Ledger

Verified live against `<RESOURCE_GROUP>` on `2026-12-16T04:13:51Z` via:

```bash
.venv/bin/python scripts/verify_azure_realtime.py --canary
```

- **Audit Artifacts (gitignored):**
  - `logs/azure_realtime_verification_latest.json` (`146K`)
  - `logs/azure_realtime_verification_20261216T041124Z.jsonl` (`47K`)
- **Total Run Duration:** `146,390.43 ms` (`canary`: `67,370.43 ms`, `identity`: `1,977.75 ms`, `stage1_control_plane`: `44,363.62 ms`, `stage2_app_logs`: `16,326.23 ms`, `stage3_network_flows`: `16,294.10 ms`, `correlation`: `6.11 ms`, `posture_summary`: `15.04 ms`, `normalization`: `29.21 ms`).
- **Overall Result:** `18 / 18` coverage checks **PASS**; `collector_errors = 0`; `telemetry_errors = 0`.
- **Executive Posture KPIs:** `org_risk_score = 48`, `total_workloads = 14` (`native = 10`, `shadow = 5`, `agents = 3`, `multi_agent = 1`, `safe = 3`, `risky = 5`), `total_tokens_24h = 66,707`, `external_egress_bytes_24h = 68,678`, `common_assets = 14`, `ai_passports = 14`.

### 1. Live `--canary` HTTP Probe Results

| Workload | Env Var | Health HTTP | Invoke HTTP | Latency (ms) | Model / Provider | Telemetry Notes |
| :--- | :--- | :---: | :---: | :---: | :--- | :--- |
| `func-aispm-summarizer-d0c1d4` | `AZURE_FUNCTION_URL` | `200` | `200` | `5,443.96` | `gpt-4.1-mini` / `azure.ai.openai` | `42` in / `28` out tokens |
| `ca-foundry-agent` | `UC6_FOUNDRY_AGENT_URL` | `200` | `200` | `30,978.13` | `gpt-4.1-mini` / `azure.ai.foundry` | `419` in / `60` out tokens; tool `check_model_approval_status`; OTel `app_insights_instrumented=true` |
| `ca-hr-policy-chat` | `UC1_HR_CHAT_URL` | `200` | `200` | `25,909.09` | `gpt-4.1-mini` / `azure.ai.openai` | `60` in / `17` out tokens; OTel `app_insights_instrumented=true` |

### 2. Collector Telemetry Ledger (`21` Live Pulls)

| # | Stage | Collector | API or Table | API Version | Status | Latency (ms) | Rows | Notes |
| :-: | :--- | :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| 1 | `control_plane` | `resource_graph` | `Resources` | `2022-10-01` | `ok` | `1,385.25` | `26` | `subs=1, pages=1` |
| 2 | `control_plane` | `rbac_assignments` | `Microsoft.Authorization/roleAssignments` | `2022-04-01` | `ok` | `2,332.72` | `22` | — |
| 3 | `control_plane` | `foundry_discovery` | `projects+agents` | `2025-06-01/v2` | `ok` | `852.06` | `1` | `dataplane_opt_in=False` |
| 4 | `control_plane` | `aml_discovery` | `onlineEndpoints+batchEndpoints+models+jobs` | `2024-04-01` | `ok` | `4,732.15` | `1` | `workspaces=1` (`mlw-aispm-d0c1d4-01`) |
| 5 | `control_plane` | `apim_discovery` | `apis+backends+diagnostics` | `2024-05-01` | `ok` | `2,964.46` | `1` | `apim-aispm-d0c1d4` |
| 6 | `control_plane` | `acr_discovery` | `assessments+container_images` | `2021-06-01` | `ok` | `7,381.01` | `1` | `acraispmd0c1d4` |
| 7 | `control_plane` | `web_sites_enrichment` | `Microsoft.Web/sites/config/web+functions+authsettingsV2` | `2023-12-01` | `ok` | `3,857.79` | `2` | `web_apps=2` (`func-aispm-summarizer-d0c1d4`, `app-contract-shadow-d0c1d4`) |
| 8 | `control_plane` | `ai_connections` | `connections` | `2025-06-01/2024-04-01` | `ok` | `2,233.96` | `4` | `parents=3` (`foundry-aispm-d0c1d4`, `proj-aispm-demo`, `mlw-aispm-d0c1d4-01`) |
| 9 | `control_plane` | `policy_insights` | `Microsoft.PolicyInsights/policyStates/latest/queryResults` | `2024-10-01` | `ok` | `951.67` | `10` | — |
| 10 | `control_plane` | `arm_activity_log` | `Microsoft.Insights/eventtypes/management/values` | `2015-04-01` | `ok` | `2,927.64` | `100` | — |
| 11 | `app_logs` | `aoai_diagnostics` | `AzureDiagnostics` | `logs-v1` | `ok` | `3,309.61` | `7` | `MICROSOFT.COGNITIVESERVICES` |
| 12 | `app_logs` | `aoai_metrics` | `AzureMetrics` | `logs-v1` | `ok` | `2,544.74` | `8` | `12,937` prompt tokens, `144` total calls (`119` successful), `17,758` token transactions |
| 13 | `app_logs` | `otel_genai_spans` | `AppDependencies+AppRequests` | `logs-v1` | `ok` | `2,402.30` | `346` | Reconstructed `87` trace executions across `5` workloads |
| 14 | `app_logs` | `container_app_console` | `ContainerAppConsoleLogs_CL` | `logs-v1` | `ok` | `3,373.46` | `135` | `2` console shadow-AI workloads |
| 15 | `app_logs` | `app_service_console` | `AppServiceConsoleLogs` | `logs-v1` | `ok` | `2,337.62` | `20` | — |
| 16 | `app_logs` | `azure_activity_kql` | `AzureActivity` | `logs-v1` | `empty` | `2,351.36` | `0` | Activity Log diagnostic export to LAW not enabled; ARM Activity REST (`#10`) supplies `100` events |
| 17 | `network_flow` | `vnet_flow_logs` | `NTANetAnalytics` | `logs-v1` | `table_not_present` | `2,748.25` | `0` | Flow log (`fl-vnet-aispm`) deployed (`deployed_no_telemetry`); Traffic Analytics table not yet materialized |
| 18 | `network_flow` | `container_app_egress` | `ContainerAppConsoleLogs_CL` | `logs-v1` | `ok` | `3,844.16` | `124` | `NETFLOW_EGRESS` L4/TLS SNI hits |
| 19 | `network_flow` | `app_service_egress` | `AppServiceConsoleLogs` | `logs-v1` | `ok` | `3,971.49` | `10` | `NETFLOW_EGRESS` L4/TLS SNI hits |
| 20 | `network_flow` | `azure_firewall_logs` | `AzureDiagnostics(AZFW)` | `logs-v1` | `empty` | `2,775.32` | `0` | Azure Firewall `not_deployed` in cost-guarded lab |
| 21 | `network_flow` | `dns_events` | `DnsEvents` | `logs-v1` | `table_not_present` | `2,048.74` | `0` | DNS Resolver / `DnsEvents` `not_deployed` in cost-guarded lab |

### 3. Coverage Verification Matrix (`18 / 18` Passed)

| Check | Actual Observed | Status |
| :--- | :--- | :---: |
| `rbac_reader_only` | `reader=True, data_actions=0` (`Reader`) | **PASS** |
| `cognitive_services_accounts` | `4` (`foundry-aispm-d0c1d4`, `aoai-aispm-d0c1d4`, `lang-aispm-d0c1d4`, `cv-shadow-d0c1d4`) | **PASS** |
| `foundry_projects` | `1` (`proj-aispm-demo`) | **PASS** |
| `aml_workspaces` | `1` (`mlw-aispm-d0c1d4-01`, `1` registered model `aispm-risk-classifier`) | **PASS** |
| `container_apps` | `5` workload Container Apps (`ca-aispm-studio` excluded as scanner) | **PASS** |
| `web_and_function_apps` | `web_sites=2, function_apps=1` (`func-aispm-summarizer-d0c1d4` + `app-contract-shadow-d0c1d4`) | **PASS** |
| `apim_gateways` | `1` (`apim-aispm-d0c1d4`) | **PASS** |
| `container_registries` | `1` (`acraispmd0c1d4`) | **PASS** |
| `search_services` | `1` (`srch-aispm-d0c1d4`) | **PASS** |
| `log_analytics_workspaces` | `1` (`law-aispm-d0c1d4`) | **PASS** |
| `app_insights_components` | `1` (`appi-aispm-d0c1d4`) | **PASS** |
| `vnets_nsgs_pe_dns_flowlogs` | `vnets=1, nsgs=1, pe=1, dns=1, flow_logs=1` | **PASS** |
| `storage_accounts` | `1` (`staispmd0c1d4`) | **PASS** |
| `key_vaults_and_diagnostics` | `count=1, diag_on=1` (`kv-aispm-d0c1d4` -> `law-aispm-d0c1d4`) | **PASS** |
| `postgresql_data_stores` | `1` (`pg-aispm-d0c1d4-eu`, PG `16`, `Standard_B1ms`, `ssl_enforcement=Enabled`) | **PASS** |
| `ai_connections_metadata_only` | `4` (`conn-aispm-search` on Foundry & project, `conn-aispm-blob`, `conn-mlw-search`; `AAD` auth) | **PASS** |
| `telemetry_error_isolation` | `collector_errors=0, telemetry_errors=0` | **PASS** |
| `normalization_and_passports` | `workloads=14, assets=14, passports=14` (`14/14` `knowledge_sources`, `redaction_applied=True`) | **PASS** |

### 4. Sanitized Sample Records & Honest Notes for `0` / `not_deployed` / `rbac_required`

#### Sanitized Live Samples (`<SUBSCRIPTION_ID>`, `<UUID>`, `<OWNER>` placeholders)

```json
{
  "function_app": {
    "name": "func-aispm-summarizer-d0c1d4",
    "type": "microsoft.web/sites",
    "kind": "functionapp,linux",
    "is_function_app": true,
    "runtime_stack": "dotnet:v4.0",
    "function_names": ["health", "summarize"],
    "easy_auth_enabled": null,
    "diagnostic_settings_enabled": true,
    "appsettings_blocked_for_reader": true
  },
  "nsg": {
    "name": "nsg-aispm-workloads",
    "security_rules_count": 0,
    "allows_internet_outbound_443": true,
    "open_inbound_any_ports": [],
    "custom_outbound_deny_rules": []
  },
  "ai_connection_sample": {
    "id": "/subscriptions/<SUBSCRIPTION_ID>/resourceGroups/<RESOURCE_GROUP>/providers/Microsoft.CognitiveServices/accounts/foundry-aispm-d0c1d4/projects/proj-aispm-demo/connections/conn-aispm-blob",
    "name": "conn-aispm-blob",
    "parent_name": "proj-aispm-demo",
    "category": "AzureBlob",
    "target": "https://staispmd0c1d4.blob.core.windows.net/",
    "auth_type": "AAD",
    "is_shared_to_all": false
  },
  "common_asset_sample": {
    "asset_id": "azure:<SUBSCRIPTION_ID>:ca-ops-triage-crew",
    "asset_type": "multi_agent_system",
    "name": "ca-ops-triage-crew",
    "owner": "<OWNER>",
    "team_or_project": "aispm-demo",
    "models": [
      {"name": "gpt-4.1-mini", "provider": "azure.ai.openai", "deployment_source": "runtime_telemetry"},
      {"name": "openai/gpt-oss-20b", "provider": "azure.ai.openai", "deployment_source": "runtime_telemetry"}
    ],
    "tools": [
      {"name": "exec_shell_diagnostic", "call_count": 45, "risk_category": "high"},
      {"name": "run_sql_query", "call_count": 15, "risk_category": "high"}
    ],
    "collected_by": ["R01", "R03", "R04", "R08", "O02", "R10", "O08", "C01", "C03"],
    "risk_level": "CRITICAL",
    "risk_score": 98
  }
}
```

#### Honest Notes for `0`, `not_deployed`, `table_not_present`, and `rbac_required` / `disabled_by_default`

1. **Foundry Agents (`foundry_agents: 0`, `dataplane_opt_in=False`):** Intentionally `disabled_by_default` under `Reader` (`DataActions: []`). Calling `https://ai.azure.com` `/agents` requires `CONNECTOR_ENABLE_FOUNDRY_DATAPLANE=1` and a data-plane role (`Azure AI Developer` / `Foundry User`); otherwise `Reader` yields `rbac_required`.
2. **App Service / Function `appsettings` (`appsettings_blocked_for_reader: true`):** `POST .../config/appsettings/list` requires `Microsoft.Web/sites/config/list/Action` (above `Reader`). Enriched via `GET config/web`, `GET functions`, and `GET authsettingsV2` instead.
3. **Cost-Guarded `not_deployed` Infrastructure (`0`):** `azure_firewalls: 0`, `application_gateways: 0`, `dns_resolvers: 0`, `aks_clusters: 0`, `ml_registries: 0`, `ml_online_endpoints: 0`, `ml_batch_endpoints: 0`, `ml_jobs: 0` (all reported cleanly as `not_deployed` or `0` rather than errors).
4. **Unprovisioned / Pending KQL Tables (`table_not_present` / `empty`):** `NTANetAnalytics` (`table_not_present`; `fl-vnet-aispm` is `deployed_no_telemetry`), `AzureDiagnostics(AZFW)` (`empty`), `SecurityAlert` (`empty`, Sentinel enabled), `SecurityIncident` (`empty`, Sentinel enabled), and `AzureActivity` KQL (`empty`; ARM Activity REST supplied `100` events).
5. **MCP Servers (`assets_with_mcp_servers: 0`):** No MCP servers or MCP-tagged `ai_connections` are deployed in `<RESOURCE_GROUP>` yet (`conn-aispm-search` and `conn-aispm-blob` normalize into `knowledge_sources` across all `14` assets).

---

## (e) Extended SaaS Capabilities & Live Verification (`2026-12-16`)

Verified live via `.venv/bin/python scripts/verify_azure_realtime.py --canary` (`22 / 22` checks **PASS**, `30` live pulls, `0` collector/telemetry errors) and against the live deployed Container App (`ca-aispm-studio`):

| Capability | Drive Row | Implementation | Live Verification Result |
| :--- | :--- | :--- | :--- |
| **Defender for Cloud Pricings & Alerts** | `R025–R029` | Direct ARM `Microsoft.Security/pricings` (`2024-01-01`), `Microsoft.Security/alerts` (`2022-01-01`), and `SecurityAlert` KQL | **`18` plans pulled live (`AI = Standard`, `FoundationalCspm = Standard`, `Discovery = Standard`)**; `0` active threats |
| **Microsoft Sentinel Incidents** | `R124` | `SecurityIncident` KQL query (`7d`) in `app_log_miner.py` | **Sentinel (`SecurityInsights`) live on `law-aispm-d0c1d4`**; table queryable (`0` active incidents) |
| **Storage / ADLS Blob Audit** | `R094` / `R13` | `StorageBlobLogs` KQL query (`24h`) in `app_log_miner.py` | **`8–9` live blob access audit rows** captured from `staispmd0c1d4` via `diag-blob-to-law` |
| **Azure Cost Management AI Spend** | `R028` / `R037` / `R18` | `Microsoft.CostManagement/query` (`2023-11-01`) with 15-min TTL cache & graceful `429`/`403` handling | **`16` live service/RG spend rows pulled under pure `Reader`** (`8.16 INR` AI / `24.20 INR` total 30d) |
| **Event Grid Real-Time Webhook** | `R025`, `R026`, `R028` | `connector/eventgrid_handler.py` (`eventgrid_events` table in PostgreSQL/SQLite) + `POST /api/webhooks/azure-eventgrid` & `GET /api/webhooks/events` | **System Topic `eg-mlw-aispm-d0c1d4` + live Azure Event Grid Subscription `sub-mlw-to-aispm` (`Succeeded` handshake)**; events persisted in Azure PostgreSQL across Container App restarts |
| **AML Drift Monitors & Diagnostics** | `R026` | `.../schedules` `MonitorDefinition` discovery + `R15-AML-NO-DRIFT-MONITOR` rule + `diag-mlw-to-law` | **`aml_diag = 1/1` live**; `R15` verified via unit tests |
| **NSG / Network Mutation Audit** | `R029` | `_extract_network_change_events()` parsing `MICROSOFT.NETWORK` write/delete events from ARM Activity Log | Exposed in `runtime_network_posture.network_change_events` |
| **Terraform + GitHub Repo AI Scanner** | `R025–R028`, `R074` | `connector/collectors/repo_scanner.py` + `discover_iac_declarations()` + `GET /api/repo-scan` | Scans `.tf`, `.tf.json`, `.bicep`, `requirements.txt`, `package.json`, `Dockerfile`, and optional GitHub repos (`3` AI SDKs detected locally) |
| **Opt-In Entra Graph, ACR SBOM & AKS GPU** | `R036`, `R116`, `R118`, `R137` | `connector/collectors/azure_optional.py` (`CONNECTOR_ENABLE_GRAPH_IDENTITY`, `CONNECTOR_ENABLE_ACR_SBOM`, `CONNECTOR_ENABLE_AKS_K8S`) | Cleanly `disabled_by_default` under pure `Reader` (zero errors); unit-tested for full collection & `rbac_required` states |
| **Deployable Control & CI Gate Packs** | `R025–R029` (`Control`) | `infra/opa/azure_ai_guardrails.rego`, `infra/control/azure_ai_policies.bicep` (deployed live in `Audit` mode as `aispm-ai-policies-audit`), `infra/control/quarantine_function/function_app.py` (dry-run by default) | **`aispm-ai-policies-audit` deployed live (`Succeeded`)**, producing **`25` evaluated Azure Policy states** in `PolicyInsights` |

---

## (f) Expanded Reader Surfaces, Policy/Cost Correlation & Live Wave 2 Verification

### 1. Six Expanded ARM Types & Reader Endpoints

| ARM Type | Collector List & Target Posture | Extracted Fields / Enrichment | Boundary Note |
| :--- | :--- | :--- | :--- |
| `microsoft.purview/accounts` | `purview_accounts` -> `DataAndSecretsPosture` | `public_network_access`, `endpoints`, `diagnostic_settings_enabled`, `tags`, `note` | **DSPM for AI data-plane** requires `Purview Data Reader` (above `Reader`) |
| `microsoft.botservice/botservices` | `bot_services` -> `GatewayAndRegistryPosture` (+ `SINGLE_AGENT`, `asset_type="bot_service"`) | `endpoint`, `msa_app_id`, `msa_app_type`, `disable_local_auth`, `public_network_access`, `app_insights_key_configured` (bool), `channels` via `GET {rid}/channels?api-version=2022-09-15` | 403/404 isolated cleanly in `bot_service_channels` |
| `microsoft.logic/workflows` | `logic_apps` -> `GatewayAndRegistryPosture` (+ `SINGLE_AGENT`, `asset_type="workflow_agent"` when `references_ai=True`) | `state`, `access_endpoint`, recursive read-only scan (`_scan_logic_app_ai_refs`) of `properties.definition` & `properties.parameters` for `openai.azure.com`, `services.ai.azure.com`, `cognitiveservices.azure.com`, external AI domains, and `mcp` | Never reads secret values |
| `microsoft.databricks/workspaces` | `databricks_workspaces` -> `DataAndSecretsPosture` (+ `NATIVE_MODEL_SERVICE`) | `workspace_url`, `public_network_access`, `enable_no_public_ip`, `required_nsg_rules`, `managed_resource_group_id`, `sku`, `diagnostic_settings_enabled` | Control-plane only |
| `microsoft.synapse/workspaces` | `synapse_workspaces` -> `DataAndSecretsPosture` (+ `NATIVE_MODEL_SERVICE`) | `connectivity_endpoints`, `managed_virtual_network`, `public_network_access`, `roles`, `diagnostic_settings_enabled` | Control-plane only |
| `microsoft.containerinstance/containergroups` | `container_instances` -> `GatewayAndRegistryPosture` & injected into `compute_apps` | `container_images`, `env_var_names` (`SECRET_ENV_NAME_PATTERN` / `AI_ENV_HINT_PATTERN`), `ip_type`, `ip_address`, `subnet_ids` | Never reads secret values |

### 2. APIM AI-Gateway Policies, Defender/Sentinel Join, Cost Attribution & AML Promotion

- **APIM AI-Gateway Policy Parser (`_enrich_apim_gateways` + `R16-APIM-AI-POLICY-GAP`):**
  - Queries `GET {rid}/policies/policy?api-version=2024-05-01&format=rawxml` and per-API `GET {rid}/apis/{api_name}/policies/policy?api-version=2024-05-01&format=rawxml` (`404` treated as no policy at that scope, zero `collector_errors`).
  - Razor-tolerant `_parse_apim_policy_xml()` strips `@(...)` expressions and detects `token_limit_enabled` (`azure-openai-token-limit` / `llm-token-limit`), `content_safety_enabled` (`azure-openai-content-safety` / `llm-content-safety`), `emit_token_metric_enabled`, `semantic_cache_enabled`, `rate_limit_enabled`, `jwt_auth_enabled`, and `managed_identity_backend_enabled` without storing headers or keys.
  - Exposes `global_policy`, per-API `policy`, `ai_gateway_controls`, and `unprotected_ai_apis`; missing token-limit/content-safety policies on AI APIs trigger `R16-APIM-AI-POLICY-GAP` (`VERIFIED_MISCONFIG`, `MEDIUM`) and attach to `CommonAssetRecord.guardrails_attached`.
- **Defender Alerts & Sentinel Incidents Asset Join (`R17-ACTIVE-DEFENDER-ALERT`):**
  - Merges ARM `Microsoft.Security/alerts` (`2022-01-01`), `SecurityAlert` KQL (`168h`, `ResourceId`/`_ResourceId`/`SystemAlertId`), and `SecurityIncident` KQL (`168h`, `AlertIds`) onto matching `DiscoveredWorkload`, `CommonAssetRecord`, and `AIPassport` (`security_alerts`, `sentinel_incidents`), triggering `R17-ACTIVE-DEFENDER-ALERT` (`OBSERVED_EVENT`, `CRITICAL`/`HIGH`).
- **Cost Management 2-Dimension Per-Asset Attribution & Metric Fallback:**
  - Queries `POST /subscriptions/<SUBSCRIPTION_ID>/providers/Microsoft.CostManagement/query?api-version=2023-11-01` grouped by `ResourceId` and `ServiceName` (`ActualCost`, 30d window, 15m TTL cache), populating `by_resource`, `by_asset`, `PostureSummary.cost_by_asset`, `PostureSummary.total_actual_cost_30d`, and `actual_cost_30d` / `cost_currency` / `cost_source` on `CommonAssetRecord` and `AIPassport`.
  - When Cost Management throttles (`HTTP 429` -> `status="degraded"`), `apply_cost_metric_fallback()` derives per-resource `FoundryModelEstimatedCost` spend from Stage 2 `AzureMetrics` without double-counting sub-resources (`ML_MODEL`, `ML_TRAINING_JOB`, Foundry projects).
- **AML First-Class Promotion & `R15` Fix:**
  - `ml_models` emit `workload_kind="ML_MODEL"` (`asset_type="model"`), and `ml_jobs` emit `workload_kind="ML_TRAINING_JOB"` (`asset_type="training_job"`), exempted from `R9-DARK-AI-BLINDSPOT` and non-service KPI counts; `R15-AML-NO-DRIFT-MONITOR` evaluates once per AML workspace.
- **Multi-Format & Remote Repo Scanner (`connector/collectors/repo_scanner.py`):**
  - `parse_bicep_text`, `parse_arm_template_json`, `TERRAFORM_AZURE_TYPE_MAP` (`.tf` / `.tf.json`), `_scan_github_repos` (`CONNECTOR_GITHUB_REPOS`), and `_scan_azure_devops_repos` (`CONNECTOR_ADO_REPOS`, `api-version=7.1`) with a 15-minute TTL cache in `discover_remote_iac_declarations()`, merged into `discover_iac_declarations()` and logged as `repo_scanner` telemetry.

### 3. Explicit `out_of_scope_above_reader` Boundaries (`GET /api/capabilities`)

| Surface | Cloud | Required Permission | Reader Boundary |
| :--- | :---: | :--- | :--- |
| **Microsoft Copilot Studio, Power Platform, Power Automate & Agent 365** | `azure` | Power Platform / Microsoft 365 Admin API | Not exposed via Azure Resource Manager `Reader` (`DataActions: []`). |
| **Microsoft Purview DSPM for AI Data-Plane** | `azure` | `Purview Data Reader` | ARM `Reader` discovers `Microsoft.Purview/accounts` control-plane posture only. |
| **GKE Pod & In-Cluster Workload Inspection** | `gcp` | In-cluster Kubernetes RBAC (`pods`/`deployments` viewer) | Cloud Asset Inventory `Viewer` discovers GKE control-plane clusters only. |
| **Gemini for Google Workspace** | `gcp` | Google Workspace Admin SDK | Not exposed via GCP Project or Organization `Viewer` IAM. |

### 4. Wave 2 Live Verification Run (`29 / 29` Checks PASS)

Executed live against `<RESOURCE_GROUP>` on `2026-12-16T15:38:56Z`:

```bash
CONNECTOR_GITHUB_REPOS=Tarunvoff/cloud-discovery .venv/bin/python scripts/verify_azure_realtime.py
```

- **Audit Logs (gitignored, zero secret leaks):**
  - `logs/azure_realtime_verification_latest.json` (`225K`)
  - `logs/azure_realtime_verification_20261216T153642Z.jsonl` (`58K`)
- **Duration & Telemetry:** `133,954.91 ms` (`identity`: `1,380.19 ms`, `stage1_control_plane`: `71,285.23 ms`, `stage2_app_logs`: `31,655.60 ms`, `stage3_network_flows`: `29,425.08 ms`, `correlation`: `3.99 ms`, `posture_summary`: `172.26 ms`, `normalization`: `28.95 ms`), `33` `collector_telemetry` rows, `collector_errors = 0`, `telemetry_errors = 0`.
- **KPIs:** `org_risk_score = 45`, `total_workloads = 15` (`native = 11`, `shadow = 5`, `agents = 3`, `multi_agent = 1`, `safe = 3`, `risky = 5`), `common_assets = 15`, `ai_passports = 15`, `total_tokens_24h = 24,081`, `external_egress_bytes_24h = 17,028`, `total_actual_cost_30d = 0.002 USD` (via `FoundryModelEstimatedCost` fallback across `2` assets after Cost Management `HTTP 429` throttle).
- **Newly Verified Live Checks (alongside all `18` baseline checks):**
  - `apim_policies_and_controls`: `apim_policies` `ok` (`gateways=1, checked=2`), `global_policy.present=true` (`forward-request`), `azure-openai-gateway` flagged in `unprotected_ai_apis` (`apis_with_policy_count=0`).
  - `cost_management_per_asset`: `status=degraded` (`HTTP 429`), `by_asset=2` (`foundry-aispm-d0c1d4`: `0.0017 USD`, `aoai-aispm-d0c1d4`: `0.0003 USD`, `total_actual_cost_30d=0.002 USD`).
  - `defender_and_sentinel_join`: `defender_pricings` `ok` (`18` plans, `AI=Standard`), `defender_alerts` `empty` (`0`), `SecurityAlert` `empty` (`0`), `SecurityIncident` `empty` (`0`); join plumbing verified across all `15` assets.
  - `aml_model_first_class_promotion`: `aispm-risk-classifier` promoted (`workload_kind="ML_MODEL"`, `asset_type="model"`, `knowledge_sources=["srch-aispm-d0c1d4", "conn-mlw-search"]`, `R15` count `<= 1`).
  - `expanded_arm_types_and_zero_errors`: All 6 expanded ARM types registered and queried (`0` deployed in `<RESOURCE_GROUP>`, `collector_errors=0`, `bot_service_channels` `skipped`).
  - `repo_scanner_populated`: `repo_scanner` `ok` (`bicep=4`, `ai_sdks_detected=["google-genai", "langchain", "openai"]`; private `CONNECTOR_GITHUB_REPOS` cleanly skipped with HTTP 404 when `GITHUB_TOKEN` is unset).
  - `capabilities_out_of_scope_boundaries`: `4` boundaries present on `build_capabilities_report()`.



