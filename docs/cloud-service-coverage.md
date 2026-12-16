# Cloud service coverage: Azure and GCP

What the connector reads from each cloud service, which fields it keeps, how it gets them, and what it does not read (and why).
Status as of 2026-12-16, branch `feat/azure-common-asset-model`.

**Status legend**

| Mark | Meaning |
| --- | --- |
| Live | Built and verified against the Azure lab with `scripts/verify_azure_realtime.py`, Reader-only: 22/22 core checks, plus `--extended` field checks against the coverage lab (`infra/coverage.bicep`). |
| Live (coverage lab) | As Live, verified against a resource from `infra/coverage.bicep` that is deployed for the check and then removed (`infra/teardown_coverage.sh`), because it is billed per hour. |
| Built | Built and covered by offline tests; not present in the lab or not live-verified. |
| Opt-in | Built, off by default; needs a role above Reader and an env flag. |

Everything the connector does is **read-only**. No collector creates, changes or deletes anything in either cloud.

---

## 1. How the connector connects

| | Azure | GCP |
| --- | --- | --- |
| Identity | One service principal (client secret or workload identity), `config.ConnectorConfig.build_credential()` | Service account / ADC / workload identity federation, `GCPHttpClient` |
| Required role | **Reader** on the subscription(s), management group or resource group. `auth_verifier.verify_reader_only_access` proves Reader with `DataActions == []` | **roles/viewer** + **roles/cloudasset.viewer** (checked by `gcp_auth_verifier`) |
| Log access | Covered by **Reader** (its `*/read` includes workspace query); verified live | **roles/logging.viewer**, **roles/monitoring.viewer** (Viewer covers most) |
| Inventory method | Azure Resource Graph KQL over REST, api-version 2024-04-01 (`azure_rest.ResourceGraphRestClient`) | Cloud Asset Inventory `searchAllResources` v1 |
| Detail method | ARM REST with retries, Retry-After and full paging (`azure_rest.AzureRestClient`), versions in `azure_enrichers.API_VERSIONS` | Service REST APIs v1/v2 (Vertex, Run, Functions, GKE, Discovery Engine, Model Armor, SCC) |
| Telemetry method | Log Analytics KQL (`azure-monitor-query` LogsQueryClient) | Cloud Logging `entries:list`, Cloud Monitoring `timeSeries` |
| Scope | subscription, list of subscriptions, management group, or one resource group (`CONNECTOR_SCOPE_MODE`) | project, list of projects, folder or organization |
| Audit trail | One `collector_telemetry` row per API call or query (status, rows, pages, retries, api-version) | Same |

---

## 2. Azure: services covered

### 2.1 AI services

| Service | Status | Fields we keep | How we get it |
| --- | --- | --- | --- |
| Azure OpenAI / AI Services / other Cognitive Services accounts | Live | id, name, kind, location, endpoint, custom_subdomain, sku, public_network_access, disable_local_auth, private_endpoint_connections, allow_project_management, provisioning_state, tags, created_at/by, updated_at, diagnostic_settings_enabled, policy_compliance_state | Resource Graph `microsoft.cognitiveservices/accounts` |
| Model deployments | Live | name, model_name, model_version, sku_name, capacity, rai_policy (content filter attached) | Cognitive Services SDK `deployments.list`, api-version 2026-11-01 |
| Content-filter (RAI) policies | Live | policy name, mode, filters; attached per deployment and inherited by callers | Cognitive Services SDK `rai_policies.list` |
| Foundry projects | Live | id, name, display_name, account_id, endpoint, is_default, principal_id, roles, provisioning_state, tags | Resource Graph `accounts/projects` + REST `.../accounts/{a}/projects` |
| Foundry / AML connections | Live | id, name, parent, category, target, auth_type, is_shared_to_all (**no credentials**) | REST `.../connections` (Cognitive Services + ML) |
| Foundry agents | Opt-in | id, name, model, kind, tools, instructions_length (not the text), project, created_at | Foundry data-plane `/assistants` v1, flag `CONNECTOR_ENABLE_FOUNDRY_DATAPLANE`, needs a Foundry data-plane reader role |
| Azure ML workspaces (incl. hub-based Foundry) | Live | id, name, kind, is_foundry, public_network_access, hbi_workspace, hub_resource_id, principal_id, roles, diagnostic_settings_enabled, tags | Resource Graph `machinelearningservices/workspaces` |
| AML online endpoints + deployments | Live | auth_mode, scoring_uri, public_network_access, traffic, deployments (model, instance_type, data_collection_enabled) | Resource Graph + REST `onlineEndpoints`, `deployments` (2026-11-01) |
| AML batch endpoints, models, jobs, model monitors | Live | batch endpoints, models (latest_version), last 25 active jobs (type, status, compute), monitor schedules (signals) | REST `batchEndpoints`, `models`, `jobs?$top=25`, `schedules` |
| AML registries | Live (coverage lab) | id, name, public_network_access, provisioning_state | Resource Graph `machinelearningservices/registries` |
| Azure AI Search | Live | sku, public_network_access, disable_local_auth, semantic_search, provisioning_state | Resource Graph `search/searchservices` |

### 2.2 Where AI runs

| Service | Status | Fields we keep | How we get it |
| --- | --- | --- | --- |
| Container Apps | Live | fqdn, ingress_external, container_images, env var **names** (plain / secret-ref / inline-secret), has_app_insights_env, managed identity + roles, vnet | Resource Graph `app/containerapps` |
| App Service and Functions | Live | same as above + is_function_app, runtime_stack, function_names, Easy Auth on/off | Resource Graph `web/sites` + REST `config/web`, `functions`, `authsettingsV2` (2026-08-01) |
| Virtual machines | Live (coverage lab) | name, identity + roles, location, tags | Resource Graph `compute/virtualmachines` |
| AKS clusters | Live (coverage lab) | kubernetes_version, fqdn, private_cluster, OIDC issuer, workload identity, identity + roles | Resource Graph `containerservice/managedclusters` |
| AKS GPU / ML pods | Opt-in | gpu_pods, ml_pods per cluster | Kubernetes API, flag `CONNECTOR_ENABLE_AKS_K8S`, needs cluster read RBAC |

### 2.3 Gateways, registries and events

| Service | Status | Fields we keep | How we get it |
| --- | --- | --- | --- |
| API Management (AI gateway) | Live | gateway_url, sku, vnet type, APIs (path, type, is_ai_api), backends (url, is_ai_backend), diagnostics (logger, always_log), ai_routes_detected | Resource Graph + REST `apis`, `backends`, `diagnostics` (2024-05-01) |
| Container Registry | Live | login_server, sku, admin_user_enabled, public_network_access, observed images, AI package hints, Defender vulnerability assessments | Resource Graph + REST `Microsoft.Security/assessments` (2025-05-04) |
| ACR image SBOM | Opt-in | images inspected, ML images, packages from image config | ACR data plane (OCI manifests), flag `CONNECTOR_ENABLE_ACR_SBOM`, needs AcrPull |
| Event Grid topics / system topics | Live | topic_kind, source, topic_type, public_network_access, disable_local_auth | Resource Graph `eventgrid/topics`, `systemtopics` |
| Event Grid webhook (inbound) | Live | Receives resource events and triggers a rescan; validation handshake, CloudEvents, shared secret | `POST /api/events/eventgrid` (someone with write access creates the subscription; `infra/deploy_eventgrid_test.sh` sets up a test one). Prefer the `X-EventGrid-Secret` header (a secret delivery attribute). `?code=` still works; the connector masks it (and other secret-like query parameters) in its access log |

### 2.4 Data and secrets

| Service | Status | Fields we keep | How we get it |
| --- | --- | --- | --- |
| Storage accounts | Live | kind, sku, allow_blob_public_access, allow_shared_key_access, public_network_access, minimum_tls_version, https_only, private endpoints | Resource Graph `storage/storageaccounts` |
| Key Vault | Live | sku, vault_uri, RBAC mode, purge protection, soft delete, public_network_access, private endpoints, diagnostic settings | Resource Graph `keyvault/vaults` + REST diagnosticSettings |
| PostgreSQL flexible server | Live | sku, version, public_network_access, Entra auth, local auth disabled, state | Resource Graph `dbforpostgresql/flexibleservers` |
| Cosmos DB | Live | same shape as Postgres | Resource Graph `documentdb/databaseaccounts` |

### 2.5 Network

| Service | Status | Fields we keep | How we get it |
| --- | --- | --- | --- |
| Virtual networks | Live | address_prefixes, subnet_ids | Resource Graph `network/virtualnetworks` |
| Network security groups | Live | rule count + rule analysis (internet outbound 443 allowed, etc.) | Resource Graph `network/networksecuritygroups` |
| Private endpoints | Live | subnet_id, target_resource_ids | Resource Graph `network/privateendpoints` |
| Private DNS zones, DNS resolvers | Live | record set count; resolver vnet | Resource Graph |
| Flow logs | Live | enabled, target, storage, traffic-analytics workspace | Resource Graph `networkwatchers/flowlogs` (fetched across `NetworkWatcherRG` in RG scope) |
| Azure Firewall, Application Gateway | Live (coverage lab) | sku, threat-intel mode, policy; WAF enabled, listener count | Resource Graph |

### 2.6 Observability, security and governance

| Service | Status | Fields we keep | How we get it |
| --- | --- | --- | --- |
| Log Analytics workspaces | Live | customer_id, retention, daily quota | Resource Graph `operationalinsights/workspaces` |
| Application Insights | Live | app_id, workspace, local auth, sampling, retention, ingestion access | Resource Graph `insights/components` |
| Diagnostic settings (per resource) | Live | diagnostic_settings_enabled, destination workspace ids | REST `Microsoft.Insights/diagnosticSettings` (2021-05-01-preview) |
| Azure Policy compliance | Live | per resource: compliance_state, policy definition and assignment, action; counts | REST PolicyInsights `policyStates/latest/queryResults` (2024-10-01), every subscription |
| Activity Log (control plane, 7 days) | Live | event_id, timestamp, caller, operation, status, resource, provider; network change events | REST `eventtypes/management/values` (2015-04-01), every subscription, full paging |
| Defender for Cloud plans | Live | plan name, pricing_tier, sub_plan, extensions (incl. Defender for AI) | REST `Microsoft.Security/pricings` (2026-07-01) |
| Defender alerts | Live (empty in lab) | alert name, severity, status, product, entity, intent, time | REST `Microsoft.Security/alerts` (2022-01-01) |
| Cost Management (30 days) | Live | spend per service and resource group, AI-related flag, totals; falls back to token-metric estimate on 429 | REST Cost Management `query` (2026-08-01), every subscription, 15-min cache |
| RBAC role assignments | Live | per principal: role name, GUID, scope, is_privileged | Resource Graph `AuthorizationResources` |
| Reader-only proof | Live | assigned roles, actions, DataActions | Authorization SDK |

### 2.7 Telemetry from Log Analytics (KQL, last 24 h unless noted)

| Table | Status | What we read |
| --- | --- | --- |
| `AzureMetrics` | Live | Token and call metrics per account: prompt, completion, total tokens, calls, blocked, errors, estimated cost |
| `AzureDiagnostics` (Cognitive Services) | Live | Calls and errors by operation and resource |
| `AppDependencies` + `AppRequests` | Live | OpenTelemetry GenAI spans: operation, agent, model, provider, conversation, tool calls, handoffs, tokens (old and new attribute names) |
| `ContainerAppConsoleLogs_CL`, `AppServiceConsoleLogs`, `FunctionAppLogs` | Live | AI SDK and AI-host markers in stdout (shadow AI) |
| `ApiManagementGatewayLlmLog` | Live (empty in lab) | Calls and prompt/completion tokens through APIM |
| `AzureActivity` (7 days) | Live (empty in lab) | Last change and caller per resource |
| `SecurityAlert`, `SecurityIncident` (7 days) | Live (empty in lab) | Alert name, severity, entity, tactics; incident title, severity, status, owner |
| `StorageBlobLogs` | Live | Calls and bytes read/written per account |
| `NTANetAnalytics`, `AZFWApplicationRule`, `NETFLOW_EGRESS` markers | Live | Egress from workloads to AI endpoints (shadow AI) |

### 2.8 Identity (opt-in)

| Service | Status | Fields we keep | How we get it |
| --- | --- | --- | --- |
| Entra service principals, apps, OAuth grants, agent identities | Opt-in | AI service principals, AI apps (credential **count** only), OAuth AI grants, agent identities (AgentUser / AgentServicePrincipal) | Microsoft Graph v1.0, flag `CONNECTOR_ENABLE_GRAPH_IDENTITY`, needs Application.Read.All |

---

## 3. GCP: services covered

All GCP collectors are **Built**: implemented with 16 offline tests (`tests/test_gcp_provider_adapter.py`), **not yet run against a live project**.

| Service | Fields we keep | How we get it |
| --- | --- | --- |
| Vertex AI Agent Engine (reasoning engines) | agent_framework, identity type, service account + roles, python version, entrypoint, git repo/revision, ADK config, container images, env var names, PSC / private access, Model Armor templates, labels | Vertex REST `reasoningEngines` per region |
| Vertex AI endpoints | deployed models, dedicated endpoint, request logging (on, sampling, BigQuery sink), PSC, GenAI features, Model Armor templates, network | Vertex REST `endpoints` per region |
| Vertex models, jobs, pipelines, tuning, datasets, indexes, feature stores, notebooks | name, type, project, location, labels (inventory only) | Cloud Asset Inventory |
| Gemini Enterprise / Agentspace (Discovery Engine) | engines, assistants, agents, data stores: solution type, data stores, observability and sensitive logging, agent gateway, state | Discovery Engine REST v1 (global, us, eu) |
| Dialogflow agents, Document AI, Speech, BigQuery ML models | inventory only | Cloud Asset Inventory |
| Cloud Run services | uri, ingress, invoker IAM disabled / public exposure, service account + roles, default-SA risk, images, env var names, OTel env, Model Armor refs | Cloud Run REST v2 |
| Cloud Functions (v2) | runtime, entry point, ingress, service account, images, env var names, OTel env | Cloud Functions REST v2 |
| GKE clusters | endpoint, private cluster, workload identity, GPU node pools | GKE REST v1 |
| Model Armor | templates (enforcement, jailbreak, SDP, malicious URL, RAI filters), floor settings | Model Armor REST v1 |
| IAM | project bindings per service account, Data Access audit configs for aiplatform | Resource Manager `getIamPolicy` v3 |
| VPC Service Controls, Org Policies | perimeters (protects aiplatform?), AI-relevant org policy constraints | Access Context Manager v1, Org Policy v2 |
| Security Command Center | findings for AI resources | SCC v2 `findings` |
| Networks, firewalls, routers, PSC, DNS, Artifact Registry | posture summary, ML images | Cloud Asset Inventory |
| Cloud Logging | audit logs (activity, data access), GenAI spans (old and new names), console AI markers, DNS query logs, VPC flow logs | Logging `entries:list` |
| Cloud Monitoring | Vertex prediction_count, Cloud Run request_count | Monitoring v3 `timeSeries` |

---

## 4. What is not done, and why

**Needs write access: skipped on purpose.** The connector is read-only by design (ADR-010).

| What | Why not |
| --- | --- |
| Blocking prompts, runtime firewall, kill switch for an agent | Needs write or inline proxy access. Out of scope: the connector only reports and suggests. |
| Changing policies, enabling Defender plans, turning on diagnostic settings, fixing findings | Needs write access. Remediation is advisory text only (`/api/remediate`). |
| Creating the Event Grid subscription that feeds our webhook | Needs write access to the event source. A customer admin creates it once; we only receive. |
| Revoking risky MCP or tool access, rotating keys | Needs write access. |

**Needs a role above Reader: built but opt-in.** These are reads, but each needs an extra role.

| What | Extra role | Flag |
| --- | --- | --- |
| Foundry agents (tools, model, instruction length) | Foundry data-plane reader (e.g. Azure AI User) | `CONNECTOR_ENABLE_FOUNDRY_DATAPLANE` |
| Entra agent identities, apps, OAuth grants | Graph Application.Read.All | `CONNECTOR_ENABLE_GRAPH_IDENTITY` |
| ACR image SBOM | AcrPull | `CONNECTOR_ENABLE_ACR_SBOM` |
| AKS pods with GPU / ML | Kubernetes cluster read RBAC | `CONNECTOR_ENABLE_AKS_K8S` |

**Would expose secrets or content: skipped on purpose.**

| What | Why not |
| --- | --- |
| App setting **values** (App Service / Functions) | Needs `config/list/action` and returns secrets. We keep env var names only. |
| Account keys (`listKeys` on Azure OpenAI, storage, search) | Returns secrets. We record only whether local key auth is on. |
| Key Vault secret values | Secrets. We read vault configuration only. |
| Prompt and completion text | Sensitive content. We keep counts, tokens and a hash; GenAI spans are redacted. |
| Data inside Storage, Cosmos DB, Postgres, BigQuery | Customer data. We read the resource configuration only. |
| Foundry / AML connection credentials | Secrets. Connections are metadata only. |

**Lab notes (lab subscription, swedencentral).**

| What | Note |
| --- | --- |
| Coverage lab | `infra/deploy_coverage.sh` with `base`, `network`, then `firewall`, then `scripts/verify_azure_realtime.py --extended base,network,firewall`, then `infra/teardown_coverage.sh`. Phases exist because the subscription allows 3 public IPs: AKS and Application Gateway take one each, Firewall Basic takes two. |
| VM sizes | B-series sizes were blocked or out of capacity for this subscription; the template defaults to `Standard_D2as_v5` (override with `COVERAGE_VM_SIZE` / `COVERAGE_AKS_NODE_SIZE`). |
| Image builds | ACR Tasks (`az acr build`) are not allowed on this subscription; build locally with `docker buildx build --platform linux/amd64 --push`. |

**Not built yet (no permission blocker).**

| What | Note |
| --- | --- |
| Microsoft Copilot Studio, Power Platform, Power Automate, Agent 365 | Needs the Power Platform admin API (a separate, read-only admin permission); not built. Largest gap. |
| Microsoft Purview DSPM for AI | Not built. |
| Azure Bot Service, Logic Apps, Databricks, Synapse, Container Instances | Not in the Resource Graph type list yet; would be inventory additions. |
| APIM AI-gateway policies (token limit, content safety) | Readable with Reader via REST `policies`; not built. |
| Defender alerts and Sentinel incidents attached to assets | Collected live, not yet joined to assets or findings. |
| Cost Management spend per asset | Collected live, not yet attributed per asset. |
| AML models and jobs as assets | Collected, kept in raw data only. |
| Repo scanner in the scan pipeline; GitHub / Azure DevOps API | Scanner works on a local checkout only. |
| GCP live verification | All GCP collectors need a lab project and a GCP verifier. |
| GCP Artifact Analysis (image vulnerabilities), GCP billing | Not built. |
| GKE workload (pod) inspection | Needs Kubernetes RBAC; not built for GCP. |
| Gemini for Google Workspace | Needs a Workspace admin API; not built. |
| AWS (Bedrock, SageMaker) | Out of scope for now; no adapter. |

---

## 5. Output schema

Every discovered workload in either cloud becomes one `CommonAssetRecord` (schema: `schemas/common_asset_record.schema.json`, model in `connector/normalizer.py`) and one AI Passport. Main fields:

| Group | Fields |
| --- | --- |
| Identity | asset_id, asset_type, service_kind, platform, cloud, tenant_ref, name, region_or_location |
| Ownership | owner (resolved to UPN), team_or_project, tags, missing_governance_tags, is_tag_shadow |
| Lifecycle | created_at, updated_at, status, last_activity, change_event |
| AI content | models, tools, mcp_servers, knowledge_sources, prompts_ref (hash) |
| Access | credential_refs, embedded_secret_flag, embedded_secret_locations, data_reach, exposure, network_placement |
| Controls | guardrails_attached, invocation_logging, iac_source, policy_compliance_state |
| Evidence | collected_by, collected_at, confidence, field_evidence (per field group), redaction_applied, redacted_items_count |
| Risk | risk_score, risk_level, risk_tier, validation_status |
