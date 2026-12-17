# Cloud service coverage: Azure, AWS and GCP

What the connector reads from each cloud service, which fields it keeps, how it gets them, and what it does not read (and why).
Status as of 2026-12-17, branch `main` after PRs #1–#9.

This page says what is **proven**, not only what exists in code. Field-level detail for every cloud and the harmonisation layer is in `docs/MULTI_CLOUD_COVERAGE_AND_HARMONISATION.md`.

| Cloud | Live evidence | Offline tests |
| --- | --- | --- |
| Azure | `scripts/verify_azure_realtime.py`, re-run after PR #1: **29/29 checks**, 15 workloads, 0 collector errors (features from PRs #2–#9 are tested offline only) | full CI suite 528 passed, 2 skipped; OPA Rego tests pass in `.github/workflows/opa-gate.yml` |
| AWS | `aws_bible_coverage_report.csv`: one test account, run **before** the merge; there is no AWS verifier script, so it cannot be re-run the same way | 155 AWS, GCP and cross-cloud adapter parity tests pass (1 OPA skip without local `opa` binary) |
| GCP | `scripts/verify_gcp_realtime.py` and `gcp_bible_coverage_report.csv`: one project, run **before** the merge, on the multi-cloud GCP stack only | as above |

**Status legend**

| Mark | Meaning |
| --- | --- |
| Live | Built and verified against a live account. For Azure: `scripts/verify_azure_realtime.py`, Reader-only, 29/29 checks after PR #1, plus `--extended` field checks against the coverage lab (`infra/coverage.bicep`). For AWS and GCP: main's live reports, run before the merge. |
| Live (coverage lab) | As Live, verified against a resource from `infra/coverage.bicep` that is deployed for the check and then removed (`infra/teardown_coverage.sh`), because it is billed per hour. |
| Live (no data) | The collector ran live without errors, but the lab had nothing for it to find, so the output has never been seen on real data. |
| Built | Built and covered by offline tests; not present in the lab or not live-verified. |
| Built (CI) | Built, unit-tested offline, and evaluated in GitHub Actions CI; not verified against a live cloud deployment. |
| Template | An IaC template or webhook exists; not deployed live. |
| Opt-in | Built and covered by offline tests, off by default; needs a role above Reader and an env flag (not live-verified). |

Every **collector** is read-only: none creates, changes or deletes anything. All three clouds also have opt-in control modules (`connector/controls/{azure,aws,gcp}/`) that generate advisory policies and run gated quarantine with a separate write identity; discovery stays strictly read-only (ADR-010, amended for Azure controls by ADR-014).

---

## 1. How the connector connects

| | Azure | AWS | GCP |
| --- | --- | --- | --- |
| Identity | One service principal (client secret or workload identity), `config.ConnectorConfig.build_credential()` | Session from `AWS_PROFILE` / default chain, or cross-account `sts:AssumeRole` with a required `ExternalId` (`collectors/aws/auth.py`) | Service account / ADC / workload identity federation, `GCPHttpClient` |
| Required role | **Reader** on the subscription(s), management group or resource group. `auth_verifier.verify_reader_only_access` proves Reader with `DataActions == []` | `ReadOnlyAccess` or `SecurityAudit` + `ViewOnlyAccess`; `identity.py` reports `zero_write_permissions` | **roles/viewer** + **roles/cloudasset.viewer** (checked by `gcp_auth_verifier`) |
| Log access | Covered by **Reader** (its `*/read` includes workspace query); verified live | `logs:FilterLogEvents`, `logs:StartQuery`, `cloudtrail:LookupEvents`, `cloudwatch:GetMetricData` | **roles/logging.viewer**, **roles/monitoring.viewer** (Viewer covers most) |
| Inventory method | Azure Resource Graph KQL over REST, api-version 2024-04-01 (`azure_rest.ResourceGraphRestClient`) | boto3 `list_*` / `describe_*` per region; optional `organizations:ListAccounts` | Cloud Asset Inventory `searchAllResources` v1 |
| Detail method | ARM REST with retries, Retry-After and full paging (`azure_rest.AzureRestClient`), versions in `azure_enrichers.API_VERSIONS` | service `describe_*` / `get_*`, each wrapped in `_isolated` with retry | Service REST APIs v1/v2 (Vertex, Run, Functions, GKE, Discovery Engine, Model Armor, SCC) |
| Telemetry method | Log Analytics KQL (`azure-monitor-query` LogsQueryClient) | CloudWatch Logs and metrics, CloudTrail, VPC Flow / Resolver / Network Firewall logs | Cloud Logging `entries:list`, Cloud Monitoring `timeSeries` |
| Scope | subscription, list of subscriptions, management group, or one resource group (`CONNECTOR_SCOPE_MODE`) | one account, or AWS Organizations (`AWS_ORG_ENABLED=true`) across `AWS_REGIONS`; only one account tested live | project, list of projects, folder or organization |
| Scheduled rescans | Optional daemon-thread `RescanScheduler` (`connector/rescan_scheduler.py`, `AISPM_RESCAN_INTERVAL_MINUTES` off by default / min 5 min, `AISPM_RESCAN_CLOUD` in `azure`, `aws`, `gcp`, `all`, status at `GET /api/rescan/schedule`); live mode only, **tested offline** | Same (`AISPM_RESCAN_CLOUD` set to `aws` or `all`); **tested offline** | Same (`AISPM_RESCAN_CLOUD` set to `gcp` or `all`); **tested offline** |
| Audit trail | One `collector_telemetry` row per API call or query (status, rows, pages, retries, api-version) | `collector_errors` and `permission_errors` per service, region and operation | Same |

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
| Power Platform, Copilot Studio & Agent 365 | Opt-in | environments (`id`, `displayName`, `type`, `state`, `geo`, `url`), Dataverse `bot` / `botcomponent` allowlisted metadata (no `data`/`content` prompt fields), M365 Copilot catalog packages, Entra agent identities and blueprints (optional beta `agentInstances`). Power Automate admin flows and undocumented channel/orchestration schemas are reported `unsupported` | `collectors/power_platform.py` (`api.powerplatform.com` `2024-10-01`, per-env Dataverse v9.2, Graph v1.0 / optional beta), flag `CONNECTOR_ENABLE_POWER_PLATFORM=1`; **tested offline** (`tests/test_power_platform_agents.py`), not run live |
| Azure ML workspaces (incl. hub-based Foundry) | Live | id, name, kind, is_foundry, public_network_access, hbi_workspace, hub_resource_id, principal_id, roles, diagnostic_settings_enabled, tags | Resource Graph `machinelearningservices/workspaces` |
| AML online endpoints + deployments | Live | auth_mode, scoring_uri, public_network_access, traffic, deployments (model, instance_type, data_collection_enabled) | Resource Graph + REST `onlineEndpoints`, `deployments` (2026-11-01) |
| AML batch endpoints, models, jobs, model monitors | Live | batch endpoints, models (latest_version), last 25 active jobs (type, status, compute), monitor schedules (signals) | REST `batchEndpoints`, `models`, `jobs?$top=25`, `schedules` |
| AML registered models as assets | Live | each registered model becomes its own `model` asset | from the AML `models` collection; verifier check `aml_model_first_class_promotion` |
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
| APIM AI-gateway policies | Live | per API: policy XML parsed into ai_gateway_controls (token limit, rate limit, content safety, semantic cache, token metrics, JWT auth, managed-identity backend), unprotected_ai_apis | REST `policies/policy` (global and per API, raw XML); verifier check `apim_policies_and_controls` |
| Container Registry | Live | login_server, sku, admin_user_enabled, public_network_access, observed images, AI package hints, Defender vulnerability assessments | Resource Graph + REST `Microsoft.Security/assessments` (2025-05-04) |
| ACR image SBOM | Opt-in | images inspected, ML images, packages from image config | ACR data plane (OCI manifests), flag `CONNECTOR_ENABLE_ACR_SBOM`, needs AcrPull |
| Event Grid topics / system topics | Live | topic_kind, source, topic_type, public_network_access, disable_local_auth | Resource Graph `eventgrid/topics`, `systemtopics` |
| Event Grid webhook (inbound) | Live | Receives resource events and triggers a rescan; validation handshake, CloudEvents, shared secret (periodic background rescans are also built and tested offline via `connector/rescan_scheduler.py`) | `POST /api/events/eventgrid` (someone with write access creates the subscription; `infra/deploy_eventgrid_test.sh` sets up a test one). Prefer the `X-EventGrid-Secret` header (a secret delivery attribute). `?code=` still works; the connector masks it (and other secret-like query parameters) in its access log |
| Bot Service (+ channels), Logic Apps, Databricks, Synapse, Container Instances | Built | inventory, identity, network posture; bot channels | Resource Graph types added by the merge; the lab has none, so not seen live |
| Microsoft Purview accounts | Built | ARM control-plane posture only (see section 2.6 for opt-in Purview AI audit) | Resource Graph `microsoft.purview/accounts`; none in the lab |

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
| DNS resolver security policies, Firewall DNS proxy & NIC attribution | Built | DNS resolver policies, VNet links, DNS security rules, domain lists, `DnsResponse` diagnostics; Firewall `enableProxy` and `AZFWDnsQuery` diagnostics (noting legacy `AzureFirewallDnsProxy`); NIC private IPs for DNS attribution; DNS logging posture gaps | `collectors/azure_dns_logs.py`: Resource Graph with ARM `2025-05-01` fallback; **tested offline** (`tests/test_azure_dns_query_logs.py`), not run live |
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
| Defender alerts, joined to assets | Live (no data) | attached to the asset by resource id (`security_alerts`); alert name, severity, status, product, entity, intent, time | REST `Microsoft.Security/alerts` (2022-01-01) |
| Cost Management (30 days), per asset | Live (fallback only) | spend per resource (`by_resource`, top-50 `by_asset`) and per service / resource group; `actual_cost_30d` on each record. On the lab subscription Cost Management returned 0 rows, so the 2 per-asset figures come from the token-metric estimate | REST Cost Management `query` grouped by ResourceId + ServiceName (2026-08-01), every subscription, 15-min cache |
| RBAC role assignments | Live | per principal: role name, GUID, scope, is_privileged | Resource Graph `AuthorizationResources` |
| Reader-only proof | Live | assigned roles, actions, DataActions | Authorization SDK |
| Repo scanner (IaC + AI SDKs) | Live (local) / Built (remote) | Bicep / Terraform / ARM declarations and AI SDK imports, matched to assets (`iac_source`) | local checkout live (5 Bicep files, 3 SDKs); GitHub and Azure DevOps API scanning built, no repo configured |
| Microsoft Purview AI interaction audit & DLP/Insider Risk alerts | Opt-in | per-app/agent interaction metadata counts (`CopilotInteraction`, `AIAppInteraction`, `ConnectedAIAppInteraction`; no prompt/message text), sensitivity label names, jailbreak/XPIA counts, web-grounding flags, Purview DLP & Insider Risk alerts, optional Data Map datasources. Reports DSPM for AI dashboard, recommendations/policies, DLP policy inventory and Insider Risk policies as `unavailable_api` | `collectors/purview_ai.py` (Graph v1.0 `/security/auditLog/queries` async 24 h search, Graph beta `sensitivityLabels`, Graph v1.0 `alerts_v2`, optional Purview scan API `2023-09-01`), flag `CONNECTOR_ENABLE_PURVIEW_AI=1`; **tested offline** (`tests/test_purview_ai_audit.py`), not run live |
| Controls (Policy, APIM XML, Firewall, NSG, RBAC) & gated quarantine | Built (planner) / Opt-in (quarantine) | advisory generators & planner mapped to findings `R1`–`R17` (`GET /api/azure/controls/plan`); multi-gate ARM quarantine executor (`POST /api/azure/controls/quarantine`, dry-run default, 6 gates incl. `AZURE_CONTROL_ENABLED=true`, separate write identity, SHA-256 `confirm_token`, `aispm:protected=true` live check, `management.azure.com` allow-list); coexists with `infra/control/` Bicep & Function templates (ADR-014) | `connector/controls/azure/`; **tested offline** (`tests/test_azure_controls.py`), not run against live ARM |
| OPA gate (Terraform + Bicep/ARM) | Built (CI) | evaluates `data.aispm.azure.deny` on Terraform plans and compiles `*.bicep` to ARM JSON to evaluate `data.aispm.azure_arm.deny` (with `infra/opa/config.json` exemptions and warn-only handling for unresolved ARM expressions) | `.github/workflows/opa-gate.yml`, `infra/opa/azure_ai_guardrails.rego`, `infra/opa/azure_arm_guardrails.rego` (Rego unit tests + `tests/test_azure_opa_gate.py`); **tested offline and in CI** |

### 2.7 Telemetry from Log Analytics (KQL, last 24 h unless noted)

| Table | Status | What we read |
| --- | --- | --- |
| `AzureMetrics` | Live | Token and call metrics per account: prompt, completion, total tokens, calls, blocked, errors, estimated cost |
| `AzureDiagnostics` (Cognitive Services) | Live | Calls and errors by operation and resource |
| `AppDependencies` + `AppRequests` | Live | OpenTelemetry GenAI spans: operation, agent, model, provider, conversation, tool calls, handoffs, tokens (old and new attribute names) |
| `ContainerAppConsoleLogs_CL`, `AppServiceConsoleLogs`, `FunctionAppLogs` | Live | AI SDK and AI-host markers in stdout (shadow AI) |
| `ApiManagementGatewayLlmLog` | Live (no data) | Calls and prompt/completion tokens through APIM |
| `AzureActivity` (7 days) | Live (no data) | Last change and caller per resource |
| `SecurityAlert`, `SecurityIncident` (7 days) | Live (no data) | Alert name, severity, entity, tactics; incident title, severity, status, owner; joined to assets (`sentinel_incidents`) |
| `StorageBlobLogs` | Live | Calls and bytes read/written per account |
| `NTANetAnalytics`, `AZFWApplicationRule`, `NETFLOW_EGRESS` markers | Live | Egress from workloads to AI endpoints (shadow AI) |
| `DNSQueryLogs`, `AZFWDnsQuery` | Built | AI domain DNS queries over last 24 h (trailing-dot normalized; stores only query name, source IP, counts and timestamps — never DNS `Answer` payloads), queried separately with missing-table isolation; attributed to workloads via NIC/private IP/`NETFLOW_EGRESS`/subnet CIDR, unmatched IPs emitted as shadow egress evidence, wired into observability matrix (`on`/`off`/`silent`); **tested offline** (`tests/test_azure_dns_query_logs.py`), not run live |

### 2.8 Identity (opt-in)

| Service | Status | Fields we keep | How we get it |
| --- | --- | --- | --- |
| Entra service principals, apps, OAuth grants, agent identities | Opt-in | AI service principals, AI apps (credential **count** only), OAuth AI grants, agent identities (AgentUser / AgentServicePrincipal) | Microsoft Graph v1.0, flag `CONNECTOR_ENABLE_GRAPH_IDENTITY`, needs Application.Read.All |

---

## 3. AWS: services covered

Built on `main` before the merge. Live evidence is `aws_bible_coverage_report.csv` (one test account); there is no AWS verifier script yet.

| Service | Status | What we keep / evidence | How we get it |
| --- | --- | --- | --- |
| Connection: AssumeRole with ExternalId | Live | one account, read-only role | `collectors/aws/auth.py` |
| AWS Organizations (multi-account) | Built | member accounts, assumed per account | `organizations:ListAccounts` + AssumeRole; never tested across accounts |
| Bedrock foundation models, provisioned throughput, guardrails | Live | 216 models, 1 guardrail found | `bedrock` `list_foundation_models`, `list_provisioned_model_throughputs`, `list_guardrails` |
| Bedrock invocation logging | Live | per-region on/off (one region on, one off in the test account) | `get_model_invocation_logging_configuration` |
| Bedrock agents and knowledge bases | Live (no data) | agent, model, role, guardrail, action groups, KBs, prompt hash | `bedrock-agent` `list_agents`, `get_agent`, `list_knowledge_bases`; AWS blocked agent creation in the test account, so 0 agents |
| Bedrock AgentCore | Live (no data) | runtimes, gateways, memories, workload identities, policy engines | `bedrock-agentcore-control` `list_*`; 1 memory found, 0 runtimes or gateways |
| SageMaker | Live | endpoints and data capture, models, notebooks, training and processing jobs, pipelines, domains, model packages, monitors | `sagemaker` `list_*` / `describe_*`; 1 notebook, 3 models, 1 pipeline found |
| Lambda, EC2, ECS, EKS | Live (Lambda) / Built (EC2, ECS, EKS) | runtime, role, env var names, VPC, function URL auth; ECS `assign_public_ip` and `security_group_ids` propagation (**tested offline**, `tests/test_aws_exposure_metadata.py`) | `lambda:list_functions`, `ec2:describe_instances`, `ecs`, `eks` |
| Managed AI (Comprehend, Rekognition, Textract, Transcribe, Translate, Polly, Lex, Kendra, Personalize, Fraud Detector) | Live | 6 resources found | `list_*` per service |
| Amazon Q Business, Marketplace subscriptions | Live (no data) | applications, indices, data sources; agreements | `qbusiness`, `sso-admin`, `marketplace-agreement` |
| VPC, security groups, endpoints, NAT, DNS Firewall, WAF, GuardDuty | Live | 2 VPCs, S3 endpoint, DNS Firewall, WebACL, GuardDuty on | `ec2:describe_*`, `route53resolver`, `network-firewall`, `wafv2`, `guardduty` |
| Outbound AI detection | Live (calls) / Built (IGW routing) | ENIs matched to workloads; calls to `api.openai.com` and `api.anthropic.com` seen; ENI `has_igw_route` VPC route-table propagation **tested offline** (`tests/test_aws_exposure_metadata.py`) | `collectors/aws/network_miner.py` |
| VPC Flow and Resolver query logs | Live (no data) | configured; logs had not arrived when the report was written | CloudWatch Logs |
| CloudWatch Logs queries and metrics | Built | invocation and tool logs, `AWS/BedrockAgentCore` and `AWS/SageMaker` metrics | `logs:StartQuery`, `cloudwatch:GetMetricData` |
| CloudTrail | Live | multi-region trail found; change events | `cloudtrail:LookupEvents` |
| IaC cross-check (Terraform, CloudFormation, CDK) | Built | declared vs running | `collectors/aws/iac_scanner.py` |
| EventBridge real-time events | Template | rules for Bedrock AgentCore and SageMaker; webhook `POST /api/aws/events` | `infra/aws/eventbridge-ai-events.yaml` |
| Controls (SCP, IAM, guardrails, DNS / Network Firewall allow-lists) | Built | policy generator and planner; not applied | `connector/controls/aws/` |
| Quarantine (tag, detach role, SG swap) | Template | gated, separate write identity, dry-run first | `infra/aws/quarantine.yaml`, `controls/aws/quarantine.py` |
| CNAPP / SIEM import | Built | pluggable adapter; nothing connected | `integrations/cnapp_siem.py` |
| OPA gate on `terraform plan` | Live (CI) | evaluated by `.github/workflows/opa-gate.yml` | `infra/opa/ai_guardrails.rego` (with tests) |

---

## 4. GCP: services covered

**There are two GCP scanners**, and they overlap (though normalization is now unified behind a single `GcpAdapter` in `connector/cloud_adapters/gcp.py`, **tested offline**):

- **Multi-cloud stack** (`connector/collectors/gcp/`, used by `?cloud=gcp|all` and `--cloud gcp`). This is the one main verified live, with `scripts/verify_gcp_realtime.py` on one project (`gcp_bible_coverage_report.csv`), before the merge.
- **Single-project stack** (`connector/collectors/gcp_discovery.py`, used by `AISPM_PLATFORM=gcp` and `--platform gcp`). Offline tests only (`tests/test_gcp_provider_adapter.py`); **never run live**.

Statuses below are for the multi-cloud stack.

| Service | Status | Fields we keep | How we get it |
| --- | --- | --- | --- |
| Vertex AI Agent Engine (reasoning engines) | Live (no data) | agent_framework, identity type, service account + roles, python version, entrypoint, git repo/revision, ADK config, container images, env var names, PSC / private access, Model Armor templates, labels | Vertex REST `reasoningEngines` per region; 0 deployed in the project |
| Vertex AI endpoints | Live | deployed models, dedicated endpoint, request logging (on, sampling, BigQuery sink), PSC, GenAI features, Model Armor templates, network | Vertex REST `endpoints` per region |
| Vertex models, jobs, pipelines, tuning, datasets, indexes, feature stores, notebooks | Live | name, type, project, location, labels (inventory only) | Cloud Asset Inventory |
| Gemini Enterprise / Agentspace (Discovery Engine) | Live | engines, assistants, agents, data stores: solution type, data stores, observability and sensitive logging, agent gateway, state | Discovery Engine REST v1 (global, us, eu) |
| Document AI, unrestricted API keys | Live | processors; keys with no API restriction | Document AI v1, API Keys v2 |
| Dialogflow agents, Speech, BigQuery ML models | Built | inventory only | Cloud Asset Inventory |
| Cloud Run services | Live | uri, ingress, invoker IAM disabled / public exposure, service account + roles, default-SA risk, images, env var names, OTel env, Model Armor refs | Cloud Run REST v2 |
| Cloud Functions (v2) | Live | runtime, entry point, ingress, service account, images, env var names, OTel env | Cloud Functions REST v2 |
| Artifact Registry, Artifact Analysis | Live (registry) / Built (analysis) | ML images; vulnerability and SBOM hints | Artifact Registry v1, `artifact_analysis.py` |
| GKE clusters | Built | endpoint, private cluster, workload identity, GPU node pools | GKE REST v1 |
| Model Armor | Live | templates (enforcement, jailbreak, SDP, malicious URL, RAI filters), floor settings | Model Armor REST v1 |
| IAM | Live | project bindings per service account, Data Access audit configs for aiplatform | Resource Manager `getIamPolicy` v3 |
| Org Policies | Live | AI-relevant constraints (6 read) | Org Policy v2 |
| VPC Service Controls | Built | perimeters (protects aiplatform?) | Access Context Manager v1 |
| Security Command Center | Blocked (403) | findings for AI resources | SCC v2 `findings`; the API was off and no org-level role |
| Billing | Live (billing info) / Blocked (budgets, 403) | billing enabled, account, budgets | Cloud Billing v1, Budgets v1 |
| Networks, firewalls, NAT, PSC, flow logs, DNS | Live | 2 VPCs, 5 firewall rules, NAT, PSC | Compute v1, DNS v1, Cloud Asset Inventory |
| Egress controls (Cloud NGFW, Secure Web Proxy, DNS response policies) | Live | FQDN allow / deny, blocked AI domains | Network Security v1, Network Services v1, DNS v1 |
| Cloud Logging | Live | audit logs (activity, data access), GenAI spans (old and new names), console AI markers, DNS query logs, VPC flow logs | Logging `entries:list` |
| Cloud Monitoring | Live | Vertex prediction_count, Cloud Run request_count (38 series) | Monitoring v3 `timeSeries` |
| Cloud Trace | Built | OTel traces per workload | Cloud Trace v1 |
| Pub/Sub real-time events | Live | asset feed and audit-log create events | `POST /api/gcp/events`, `integrations/gcp_events.py` |
| Controls (Org Policy, VPC-SC, Model Armor, egress) and quarantine | Built / tried live | Cloud Run quarantine tried on a test service | `connector/controls/gcp/`, `infra/gcp/quarantine/` |
| OPA gate | Built (CI) | rules and tests exist and run in `.github/workflows/opa-gate.yml` (`data.aispm.gcp.deny`); the local live run skipped them (no `opa` binary) | `infra/opa/gcp_ai_guardrails.rego` |

---

## 5. What is not done, and why

**Needs write access: skipped on purpose for discovery.** Azure discovery remains strictly read-only by design (ADR-010). All three clouds now have isolated, opt-in control modules (`connector/controls/{azure,aws,gcp}/`) that generate advisory artifacts and support gated quarantine with a separate write identity (ADR-014 for Azure; tested offline only).

| What | Why not |
| --- | --- |
| Blocking prompts, runtime firewall, kill switch for an agent | Needs write or inline proxy access. Out of scope: the connector only reports and suggests. |
| Changing policies, enabling Defender plans, turning on diagnostic settings, auto-fixing findings | Discovery never mutates resources. Remediation is advisory (`/api/remediate`, `GET /api/azure/controls/plan`); targeted Azure containment requires the opt-in, 6-gate quarantine endpoint (`POST /api/azure/controls/quarantine`) with a separate write identity (ADR-014). |
| Creating the Event Grid subscription that feeds our webhook | Needs write access to the event source. A customer admin creates it once; we only receive. |
| Revoking risky MCP or tool access, rotating keys | Needs write access. |

**Needs a role above Reader: built but opt-in.** These are reads, but each needs an extra role.

| What | Extra role | Flag |
| --- | --- | --- |
| Foundry agents (tools, model, instruction length) | Foundry data-plane reader (e.g. Azure AI User) | `CONNECTOR_ENABLE_FOUNDRY_DATAPLANE` |
| Entra agent identities, apps, OAuth grants | Graph Application.Read.All | `CONNECTOR_ENABLE_GRAPH_IDENTITY` |
| ACR image SBOM | AcrPull | `CONNECTOR_ENABLE_ACR_SBOM` |
| AKS pods with GPU / ML | Kubernetes cluster read RBAC | `CONNECTOR_ENABLE_AKS_K8S` |
| Power Platform, Copilot Studio & Agent 365 (Power Automate flows unsupported) | Power Platform reader (`/tenants/{tenantId}`), per-env Dataverse read-only app user (`bot`, `botcomponent`, `connectionreference`, `workflow`), Graph `CopilotPackages.Read.All`, `AgentIdentity.Read.All`, `AgentIdentityBlueprint.Read.All` (optional beta `AgentInstance.Read.All`) | `CONNECTOR_ENABLE_POWER_PLATFORM` |
| Microsoft Purview AI interaction audit, sensitivity labels, DLP/Insider Risk alerts & optional Data Map | Graph `AuditLogsQuery.Read.All`, `InformationProtectionPolicy.Read.All`, `SecurityAlert.Read.All`; Purview Data Reader (optional Data Map) | `CONNECTOR_ENABLE_PURVIEW_AI` |
| GCP Security Command Center findings | org-level `roles/securitycenter.findingsViewer` | none (403 is recorded) |
| GCP billing budgets | billing-account `billing.budgets.list` | none (403 is recorded) |

None of the six Azure opt-in collectors has been run live (all are verified by offline unit tests only).

**Would expose secrets or content: skipped on purpose.**

| What | Why not |
| --- | --- |
| App setting **values** (App Service / Functions) | Needs `config/list/action` and returns secrets. We keep env var names only. |
| Account keys (`listKeys` on Azure OpenAI, storage, search) | Returns secrets. We record only whether local key auth is on. |
| Key Vault secret values | Secrets. We read vault configuration only. |
| Prompt and completion text | Sensitive content. We keep counts, tokens and a hash; GenAI spans are redacted; Purview AI audit keeps allowlisted metadata only; Dataverse never reads `data`/`content` columns; DNS logs store query names and source IPs only (no `Answer` payloads). |
| Data inside Storage, Cosmos DB, Postgres, BigQuery | Customer data. We read the resource configuration only. |
| Foundry / AML connection credentials | Secrets. Connections are metadata only. |

**Lab notes (lab subscription, swedencentral).**

| What | Note |
| --- | --- |
| Coverage lab | `infra/deploy_coverage.sh` with `base`, `network`, then `firewall`, then `scripts/verify_azure_realtime.py --extended base,network,firewall`, then `infra/teardown_coverage.sh`. Phases exist because the subscription allows 3 public IPs: AKS and Application Gateway take one each, Firewall Basic takes two. |
| VM sizes | B-series sizes were blocked or out of capacity for this subscription; the template defaults to `Standard_D2as_v5` (override with `COVERAGE_VM_SIZE` / `COVERAGE_AKS_NODE_SIZE`). |
| Image builds | ACR Tasks (`az acr build`) are not allowed on this subscription; build locally with `docker buildx build --platform linux/amd64 --push`. |

**Remaining gaps, by cloud.**

Azure:

| What | Note |
| --- | --- |
| Power Automate admin flows & undocumented Dataverse schemas | Power Platform environments, Copilot Studio (Dataverse), and Agent 365 (Graph) are now built and opt-in (`CONNECTOR_ENABLE_POWER_PLATFORM=1`, **tested offline**). Power Automate admin flows remain unsupported (requires an admin-equivalent management app registration with no read-only option; REST path undocumented), and Dataverse channel / generative-orchestration config schemas are undocumented and reported `unsupported`. |
| Microsoft Purview DSPM for AI dashboard & policy inventory | Opt-in AI interaction audit, sensitivity labels, Purview DLP/Insider Risk alerts, and optional Data Map datasources are now built (`CONNECTOR_ENABLE_PURVIEW_AI=1`, **tested offline**). Microsoft Purview exposes no public API for the DSPM for AI dashboard, DSPM recommendations/policies, Purview DLP policy inventory, or Insider Risk Management policies (reported as `unavailable_api`). |
| Live verification for built & opt-in features | Existing built collectors without lab data: Bot Service, Logic Apps, Databricks, Synapse, Container Instances, Purview accounts; Defender and Sentinel joins; real per-asset billing; GitHub / Azure DevOps remote repo scanning. Additions from PRs #2–#6 verified offline only: Azure DNS resolver security policies and `DNSQueryLogs`/`AZFWDnsQuery` mining, opt-in Purview AI audit, opt-in Power Platform / Copilot Studio / Agent 365, scheduled background rescans (`AISPM_RESCAN_INTERVAL_MINUTES`), and Azure gated quarantine against live ARM (including `container_app` ingress `external=false` noted as unverified in ADR-014). |

AWS:

| What | Note |
| --- | --- |
| AWS live verifier | No `verify_aws_realtime.py`; the live report cannot be re-run on the merged code (including PR #8 ECS/ENI exposure fields and PR #9 `AwsAdapter`) the same way as Azure and GCP. |
| Agent data seen live | 0 Bedrock agents and 0 AgentCore runtimes or gateways in the test account. |
| Bedrock custom and imported models, inference profiles, Flows, Prompt Management, batch and customization jobs | Not collected. |
| Cost | No Cost Explorer collector. Azure and GCP have cost data. |
| Security Hub, Inspector, Macie | Not imported; only GuardDuty is read. |
| Multi-account | Organizations path built, never run across accounts. |
| Real-time events and quarantine | Templates only; not deployed. |

GCP:

| What | Note |
| --- | --- |
| Two overlapping GCP scanners | Normalization is now unified under `connector/cloud_adapters/gcp.py` (**tested offline**), but the single-project collector (`gcp_discovery.py`) still duplicates the multi-cloud stack (`collectors/gcp/`) and has never run live; one collector should be removed. |
| Agent data seen live | 0 Vertex Agent Engine deployments in the test project. |
| Security Command Center, billing budgets | Blocked by permissions (403) in the test project. |
| Folder and organization scope | Built, only one project tested. |
| GKE workload (pod) inspection | Needs Kubernetes RBAC; not built. |
| Gemini for Google Workspace | Needs a Workspace admin API; not built. |

---

## 6. Output schema

Every discovered workload in any cloud becomes one `CommonAssetRecord` (schema: `schemas/common_asset_record.schema.json`, model in `connector/normalizer.py`) and one AI Passport. Both `connector/normalizer.py` and `connector/analyzer/observability.py` are cloud-free orchestrators that delegate cloud-specific mapping to `connector/cloud_adapters/` (`base.py`, `azure.py`, `aws.py`, `gcp.py`; **tested offline** via `tests/test_cloud_adapter_parity.py`):

- **Azure** (`AzureAdapter`): populates structured `classification_evidence` using cross-cloud `EvidenceSource.AZURE_AUDIT` (`azure_native_ai_resource`, `azure_diagnostics_invocation`).
- **AWS** (`AwsAdapter`): emits AWS-native provenance method IDs `A01`–`A06` and `aws_iam_role` credential refs.
- **GCP** (`GcpAdapter`): normalizes both the multi-cloud (`collectors/gcp/`) and single-project (`collectors/gcp_discovery.py`) pipelines through one adapter.

Main fields:

| Group | Fields |
| --- | --- |
| Identity | asset_id, asset_type, service_kind, platform, cloud, tenant_ref, name, region_or_location |
| Ownership | owner (resolved to UPN), team_or_project, tags, missing_governance_tags, is_tag_shadow |
| Lifecycle | created_at, updated_at, status, last_activity, change_event |
| AI content | models, tools, mcp_servers, knowledge_sources, prompts_ref (hash) |
| Access | credential_refs, embedded_secret_flag, embedded_secret_locations, data_reach, exposure, network_placement |
| Controls | guardrails_attached, invocation_logging, iac_source, policy_compliance_state |
| Evidence | collected_by, collected_at, confidence, field_evidence (per field group), classification_evidence, observability, network_attribution, redaction_applied, redacted_items_count |
| Risk | risk_score, risk_level, risk_tier, validation_status |
