# ADR-013: GCP Read-Only Discovery Adapter (Pure REST, Vertex AI, Cloud Logging & Terraform)

- **Status:** Accepted

## Context
Following `ADR-009` (`CloudProviderAdapter`), the connector requires a read-only Google Cloud Platform (GCP) adapter emitting provider-neutral `PostureSummary`, `CommonAssetRecord`, `AIPassport`, `RegistryRecord`, and CycloneDX 1.7 AI-BOM outputs without regressing existing Azure pipelines or adding heavy cloud SDK dependencies.

Key GCP architectural constraints verified against official Google Cloud documentation:
1. **Cloud Asset Inventory (CAI) sync lag & request semantics:** `cloudasset.googleapis.com/v1` `{scope}:searchAllResources` is eventually consistent and exhibits an indexing propagation lag (up to ~7 hours) for newly created or updated Vertex AI resources. Official CAI REST docs recommend `POST` with `X-HTTP-Method-Override: GET` and a JSON body (`assetTypes`, `pageSize`) to avoid URL length limits, and note that `resource.project` is returned as `projects/{PROJECT_NUMBER}`. Unsupported `assetTypes` (such as `modelarmor.googleapis.com/Template`) trigger `400 INVALID_ARGUMENT` and must be excluded from CAI `assetTypes`. Direct regional Vertex AI APIs (`reasoningEngines`, `endpoints`) are therefore required alongside CAI for real-time coverage, while `cai_resources` supplies Cloud Run `Job`, Cloud Functions, Vertex `CustomJob`/`PipelineJob`/`NotebookRuntime`, GCE GPU `Instance`, Apigee/API Gateway (`O07`), and out-of-region assets.
2. **Least-privilege identity verification:** Unlike Azure's static built-in `Reader` GUID, GCP projects combine predefined and custom IAM roles. Runtime verification must query Resource Manager `projects.testIamPermissions` directly to prove required read permissions are present while write/escalation permissions (`setIamPolicy`, `actAs`, `deploy`, `update`) and data-plane inference/secret actions (`aiplatform.endpoints.predict`, `secretmanager.versions.access`, `storage.objects.get`) are absent. `getIamPolicy` uses `requestedPolicyVersion: 3` and exact principal matching (never project-ID substring matching).
3. **Multi-surface AI posture & official API schemas:**
   - **Vertex `ReasoningEngine`:** `spec.identityType`, `spec.serviceAccount` (flagging shared default `service-{projectNumber}@gcp-sa-aiplatform-re.iam.gserviceaccount.com` risk when `identityType != "AGENT_IDENTITY"` and `serviceAccount` is empty), `spec.agentFramework`, `spec.sourceCodeSpec` (`developerConnectSource.config.gitRepositoryLink`, `agentConfigSource.adkConfig`, `pythonSpec`), and `spec.containerSpec.imageUri`.
   - **Vertex `Endpoint`:** `predictRequestResponseLoggingConfig` (`enabled`, `samplingRate`, `bigqueryDestination.outputUri` — no `enableOtelLogging`), `enablePrivateServiceConnect` + `privateServiceConnectConfig`, `dedicatedEndpointEnabled` + `dedicatedEndpointDns`, `genAiAdvancedFeaturesConfig`, and `deployedModels[]`.
   - **Discovery Engine:** Multi-regions `global` (`discoveryengine.googleapis.com`), `us` (`us-discoveryengine.googleapis.com`), and `eu` (`eu-discoveryengine.googleapis.com`) only; attach `DataStore`s strictly by `dataStoreIds`.
   - **Model Armor:** Global `floorSetting` (`https://modelarmor.googleapis.com/v1/{projects|folders|organizations}/*/locations/global/floorSetting`) plus regional `templates` (`modelarmor.{loc}.rep.googleapis.com`). Credit Model Armor (`C06`) only when `floorSetting` enforces inspection/blocking or a workload explicitly references a template.
   - **Cloud Run v2 & GKE:** Cloud Run v2 `invokerIamDisabled`, `urls[]`, `ingress`, and `template.serviceAccount` (empty defaults to Compute Engine default SA); GKE `locations/-/clusters` for regional + zonal GPU node pools (`accelerators[]`).
   - **Cloud DNS & VPC Flow Logs:** Cloud DNS `dns_query` (`structuredRdata[].rvalue` first, `rdata` raw string up to 260B, `vmInstanceName` `{id}.{name}`, `sourceNetwork` VPC vs `target_name` DNS zone); VPC Flow Logs `(resource.type="gce_subnetwork" OR resource.type="vpc_flow_logs_config") AND jsonPayload.reporter="SRC" AND jsonPayload.connection.dest_port=443`, `src_gke_details`, unidirectional `bytes_sent` & `packets_sent` (no `bytes_received`), and never flagging unresolved port-443 traffic as Shadow AI.
4. **Zero extra PyPI bloat:** Pure REST calls over `httpx` + `cryptography` (RS256 service-account JWT assertions, ADC refresh tokens, explicit bearer tokens, and opt-in `gcloud auth print-access-token`) keep the runtime footprint small, deterministic, and testable via `httpx.MockTransport`.

## Decision
1. **Pure-REST Config & Client (`connector/gcp_config.py`):** Implement `GCPConnectorConfig` (supporting `project`, `multi_project`, `folder`, and `organization` scopes, multi-region `locations`, and `logging_resource_names()`), and `GCPHttpClient` with `X-Goog-User-Project` billing/quota header propagation, `nextPageToken` pagination (body/query + custom headers), and graceful `403`/`404` `permission_warnings` capture.
2. **Runtime Read-Only IAM Verifier (`connector/gcp_auth_verifier.py`):** Implement `verify_gcp_readonly_access()` calling `projects.testIamPermissions` and `getIamPolicy` (`requestedPolicyVersion: 3`) with exact principal matching to enforce `is_least_privilege_reader=True` only when required read permissions are present and write/escalation permissions are absent (`data_actions=[]`).
3. **3-Stage Collectors, Correlator & Platform-Aware Benchmarking:**
   - Stage 1 (`connector/collectors/gcp_discovery.py`): Query CAI v1 `POST :searchAllResources` (`X-HTTP-Method-Override: GET`), Model Armor global `floorSetting`, Discovery Engine multi-regions (`global`/`us`/`eu`), GKE `locations/-/clusters`, regional Vertex AI (`reasoningEngines`, `endpoints`), regional Model Armor `templates`, Cloud Run v2 `services`, and `getIamPolicy`. Inspect env var names only—never storing secret values.
   - Stage 2 (`connector/collectors/gcp_log_miner.py`): Query Cloud Logging v2 `entries:list` using bounded server-side filters (Admin/Data Access audit logs, OTel `gen_ai.*` supporting flat dotted keys and nested dicts, and targeted external-AI `textPayload`/`httpRequest.requestUrl` markers deduped by `(insertId, timestamp, logName)`), plus `spanId`/`parentSpanId` multi-agent handoff reconstruction and inline redaction.
   - Stage 3 (`connector/collectors/gcp_network_miner.py`): Query Cloud Logging v2 `entries:list` for server-filtered Cloud DNS (`dns_query`) and VPC Flow Logs (`gce_subnetwork` OR `vpc_flow_logs_config`, `reporter="SRC"`, `dest_port=443`) + `NETFLOW_EGRESS` to correlate verified AI gateway egress.
   - Correlator (`connector/analyzer/gcp_correlator.py`): Exact/terminal-segment `_match_key()`, Model Armor `floorSetting`/explicit-binding gating, strict `dataStoreIds` linking, and deduplicated `cai_resources` consumption.
   - Benchmark & Copilot (`connector/analyzer/benchmark_engine.py`, `connector/analyzer/remediation_copilot.py`): Emit `gcloud` CLI, `GCLOUD_CLI` `remediation_kind`, and Terraform HCL patches for GCP workloads while keeping Azure paths unchanged.
4. **Provider-Aware Downstream Integration & FastAPI Routing:** Wire `GCPProviderAdapter(provider_name="gcp")` in `connector/provider_contract.py`; keep `CommonAssetRecord` schema untouched while emitting `platform="gcp"` and `asset_id="gcp:{project_id}:{workload_id}"`; extend `connector/registry_store.py` `_parse_tf_file` with top-level attribute depth parsing and ID-over-`display_name` precedence across GCP Terraform resources; emit `trustZone="gcp-project"` vs `"external-public"` in CycloneDX 1.7 (`connector/aibom.py`); route FastAPI `connector/main.py` via `AISPM_PLATFORM` (`azure` | `gcp`); and support `--platform {azure,gcp}` across `connector/cli.py` (including `serve`).

## Evidence
- https://docs.cloud.google.com/asset-inventory/docs/search-resources
- https://docs.cloud.google.com/asset-inventory/docs/reference/rest/v1/TopLevel/searchAllResources
- https://docs.cloud.google.com/asset-inventory/docs/supported-asset-types
- https://docs.cloud.google.com/gemini-enterprise-agent-platform/reference/rest/v1/projects.locations.reasoningEngines
- https://docs.cloud.google.com/gemini-enterprise-agent-platform/reference/rest/v1/projects.locations.endpoints
- https://docs.cloud.google.com/generative-ai-app-builder/docs/locations
- https://docs.cloud.google.com/model-armor/reference/rest
- https://docs.cloud.google.com/model-armor/reference/rest/v1/projects.locations.templates
- https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services
- https://docs.cloud.google.com/kubernetes-engine/docs/reference/rest/v1/projects.locations.clusters/list
- https://docs.cloud.google.com/dns/docs/monitoring
- https://docs.cloud.google.com/vpc/docs/access-flow-logs
- https://docs.cloud.google.com/vpc/docs/about-flow-logs-records
- https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/entries/list
- https://docs.cloud.google.com/logging/docs/view/logging-query-language
- https://docs.cloud.google.com/resource-manager/reference/rest/v3/projects/testIamPermissions
- https://docs.cloud.google.com/iam/docs/permissions-reference

## Impact on Code
- New modules: `connector/gcp_config.py`, `connector/gcp_auth_verifier.py`, `connector/collectors/gcp_discovery.py`, `connector/collectors/gcp_log_miner.py`, `connector/collectors/gcp_network_miner.py`, `connector/analyzer/gcp_correlator.py`.
- Updated modules: `connector/models.py`, `connector/registry.py`, `connector/provider_contract.py`, `connector/normalizer.py`, `connector/registry_store.py`, `connector/aibom.py`, `connector/analyzer/benchmark_engine.py`, `connector/analyzer/remediation_copilot.py`, `connector/main.py`, `connector/cli.py`.
- Tests: `tests/test_gcp_provider_adapter.py`.
