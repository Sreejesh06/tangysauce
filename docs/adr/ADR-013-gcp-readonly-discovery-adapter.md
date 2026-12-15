# ADR-013: GCP Read-Only Discovery Adapter (Pure REST, Vertex AI, Cloud Logging & Terraform)

- **Status:** Accepted

## Context
Following `ADR-009` (`CloudProviderAdapter`), the connector requires a read-only Google Cloud Platform (GCP) adapter emitting provider-neutral `PostureSummary`, `CommonAssetRecord`, `AIPassport`, `RegistryRecord`, and CycloneDX 1.7 AI-BOM outputs without regressing existing Azure pipelines or adding heavy cloud SDK dependencies.

Key GCP architectural constraints verified against official Google Cloud documentation:
1. **Cloud Asset Inventory (CAI) sync lag:** `cloudasset.googleapis.com/v1` `searchAllResources` is eventually consistent and exhibits an indexing propagation lag (up to ~7 hours) for newly created or updated Vertex AI resources. Direct regional Vertex AI APIs (`reasoningEngines`, `endpoints`) are therefore required alongside CAI for real-time coverage.
2. **Least-privilege identity verification:** Unlike Azure's static built-in `Reader` GUID, GCP projects combine predefined and custom IAM roles. Runtime verification must query Resource Manager `projects.testIamPermissions` directly to prove required read permissions are present while write/escalation permissions (`setIamPolicy`, `actAs`, `deploy`, `update`) and data-plane inference/secret actions (`aiplatform.endpoints.predict`, `secretmanager.versions.access`, `storage.objects.get`) are absent.
3. **Multi-surface AI posture:** Enterprise GCP AI footprints span Vertex AI Agent Engine (`reasoningEngines`), Vertex AI prediction `endpoints` (`predictRequestResponseLoggingConfig` for `R14` and Private Service Connect for `C03`), Discovery Engine (`engines`/`dataStores`), Model Armor `templates` (`C06`), Cloud Run v2 `services` (`secretKeyRef` vs plaintext API-key environment variables for `C04`), GKE GPU node pools (`acceleratorConfig` / `gpuSharingConfig`), Cloud Logging v2 (`cloudaudit.googleapis.com`, OTel `gen_ai.*` traces), and Cloud DNS (`dns_query`) + VPC Flow Logs (`gce_subnetwork`).
4. **Zero extra PyPI bloat:** Rather than bundling dozens of `google-cloud-*` client packages, pure REST calls over `httpx` + `cryptography` (RS256 service-account JWT assertions, ADC refresh tokens, explicit bearer tokens, and opt-in `gcloud auth print-access-token`) keep the runtime footprint small, deterministic, and easily testable via `httpx.MockTransport`.

## Decision
1. **Pure-REST Config & Client (`connector/gcp_config.py`):** Implement `GCPConnectorConfig` (supporting `project`, `multi_project`, `folder`, and `organization` scopes, multi-region `locations`, and explicit credential configuration) and `GCPHttpClient` with `X-Goog-User-Project` billing/quota header propagation, `nextPageToken` pagination, and graceful `403`/`404` `permission_warnings` capture.
2. **Runtime Read-Only IAM Verifier (`connector/gcp_auth_verifier.py`):** Implement `verify_gcp_readonly_access()` calling `projects.testIamPermissions` and `getIamPolicy` to enforce `is_least_privilege_reader=True` only when required read permissions are present and write/escalation permissions are absent (`data_actions=[]`).
3. **3-Stage Collectors & Correlator:**
   - Stage 1 (`connector/collectors/gcp_discovery.py`): Query CAI v1 `searchAllResources` plus direct regional Vertex AI (`reasoningEngines`, `endpoints`), Discovery Engine (`engines`, `dataStores`), Model Armor (`templates`), Cloud Run v2 (`services`), GKE (`clusters` GPU node pools), and project IAM policy (`getIamPolicy`). Inspect env var names only—never storing secret values.
   - Stage 2 (`connector/collectors/gcp_log_miner.py`): Query Cloud Logging v2 `entries:list` for Admin/Data Access audit logs, dual-read OTel `gen_ai.*` tags (current and legacy conventions per `ADR-007`), `spanId`/`parentSpanId` multi-agent handoff reconstruction, and console AI markers with inline redaction.
   - Stage 3 (`connector/collectors/gcp_network_miner.py`): Query Cloud Logging v2 `entries:list` for Cloud DNS (`resource.type="dns_query"`) and VPC Flow Logs (`resource.type="gce_subnetwork"`, `dest_port=443`) to correlate egress to external AI gateways.
   - Correlator (`connector/analyzer/gcp_correlator.py`): Classify `MULTI_AGENT_SYSTEM`, `SINGLE_AGENT`, `NATIVE_MODEL_SERVICE`, `STEALTH_SHADOW_LLM`, and `NON_AGENT_LLM_APP` while filtering non-AI Cloud Run services and non-GPU GKE clusters.
4. **Provider-Aware Downstream Integration:** Wire `GCPProviderAdapter(provider_name="gcp")` in `connector/provider_contract.py`; keep `CommonAssetRecord` schema untouched while emitting `platform="gcp"` and `asset_id="gcp:{project_id}:{workload_id}"`; extend `connector/registry_store.py` to parse Terraform `.tf` declarations alongside `.bicep`; emit `trustZone="gcp-project"` vs `"external-public"` in CycloneDX 1.7 (`connector/aibom.py`); and add `--platform {azure,gcp}` (defaulting to `azure`) in `connector/cli.py`.

## Evidence
- https://cloud.google.com/asset-inventory/docs/searching-resources
- https://cloud.google.com/asset-inventory/docs/supported-asset-types
- https://cloud.google.com/vertex-ai/docs/reference/rest/v1/projects.locations.reasoningEngines
- https://cloud.google.com/vertex-ai/docs/reference/rest/v1/projects.locations.endpoints
- https://cloud.google.com/vertex-ai/docs/predictions/online-prediction-logging
- https://cloud.google.com/vertex-ai/docs/predictions/using-private-service-connect
- https://cloud.google.com/generative-ai-app-builder/docs/reference/rest/v1/projects.locations.collections.engines
- https://cloud.google.com/security-command-center/docs/reference/model-armor/rest/v1/projects.locations.templates
- https://cloud.google.com/run/docs/reference/rest/v2/projects.locations.services
- https://cloud.google.com/kubernetes-engine/docs/reference/rest/v1/projects.locations.clusters
- https://cloud.google.com/logging/docs/reference/v2/rest/v2/entries/list
- https://cloud.google.com/resource-manager/reference/rest/v3/projects/testIamPermissions

## Impact on Code
- New modules: `connector/gcp_config.py`, `connector/gcp_auth_verifier.py`, `connector/collectors/gcp_discovery.py`, `connector/collectors/gcp_log_miner.py`, `connector/collectors/gcp_network_miner.py`, `connector/analyzer/gcp_correlator.py`.
- Updated modules: `connector/registry.py`, `connector/provider_contract.py`, `connector/normalizer.py`, `connector/registry_store.py`, `connector/aibom.py`, `connector/analyzer/benchmark_engine.py`, `connector/cli.py`.
- Tests: `tests/test_gcp_provider_adapter.py`.
