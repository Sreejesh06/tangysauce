# GCP Connector Drive Coverage & Schema Reference

This document maps the TruvanAI Drive workbook (`Landscape View`, `Integration Detail`, `Common Asset Model`, and `Gaps and To Verify`) to the GCP AI-SPM connector implementation in [`connector/collectors/gcp/`](../connector/collectors/gcp/), documents every exact Google Cloud REST API endpoint, API version, log filter, and read-only IAM role used via keyless Microsoft Entra ID Workload Identity Federation (WIF), traces raw GCP JSON through `correlate_gcp_inventory()` into `DiscoveredWorkload`, `CommonAssetRecord`, and `AIPassport`, and records live verification evidence from [`scripts/verify_gcp_realtime.py`](../scripts/verify_gcp_realtime.py).

> **Security & Hygiene Contract:** All GCP collectors execute strictly under a read-only Service Account (`<GCP_READER_SA>`) federated from Microsoft Entra ID (`<ENTRA_CLIENT_ID>`) via Google STS (`sts.googleapis.com/v1/token`) and `iamcredentials.googleapis.com` impersonation with **zero service-account JSON keys**. Placeholders (`<GCP_PROJECT_ID>`, `<GCP_PROJECT_NUMBER>`, `<GCP_ORG_ID>`, `<ENTRA_TENANT_ID>`, `<ENTRA_CLIENT_ID>`, `<ENTRA_SP_OBJECT_ID>`, `<GCP_READER_SA>`) are used in place of real identifiers, and secret values/raw prompts are stripped or hashed by [`connector/redactor.py`](../connector/redactor.py).

---

## (a) Drive Row -> GCP Service Coverage Matrix

### 1. `Landscape View` Subsections (`2.3`, `2.5`, `6.1`, `8.1/8.2`, `9.1`, `11.2`)

| Drive L2 | Drive Row (`Specific place`) | Drive Method Expectations | GCP Resource / Signal | Connector Implementation | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **2.3 GCP** | **Google Vertex AI** | Cloud Asset Inventory (`aiplatform.googleapis.com`); list models, endpoints + `predictRequestResponseLoggingConfig`, pipelines/jobs, Agent Engine (`reasoningEngines`); Cloud Audit Logs & Data Access logs (`aiplatform.googleapis.com`). | `aiplatform.googleapis.com`: `models`, `endpoints`, `trainingPipelines`, `customJobs`, `batchPredictionJobs`, `reasoningEngines` | [`vertex.py`](../connector/collectors/gcp/vertex.py), [`logs_miner.py`](../connector/collectors/gcp/logs_miner.py), [`correlator.py`](../connector/analyzer/correlator.py) (`ML_TRAINING_JOB` promotion) | **Implemented** (`G1-VERTEX-LOGGING-OFF`, `G6-MISSING-DATA-ACCESS-LOGS`) |
| **2.3 GCP** | **Gemini Enterprise / Discovery Engine** | `discoveryengine.googleapis.com` `dataStores`, `engines`, `v1alpha` `assistants` & `agents`; Data Access audit log check. | `discoveryengine.googleapis.com/v1` (`dataStores`, `engines`) & `v1alpha` (`assistants`, `agents`) | [`discovery_engine.py`](../connector/collectors/gcp/discovery_engine.py), [`logs_miner.py`](../connector/collectors/gcp/logs_miner.py) | **Implemented** |
| **2.3 GCP** | **GCP AI assets (project & org auto discovery)** | Cloud Asset Inventory `searchAllResources` across configured projects (+ optional org scope); label hygiene (`owner`, `agent`, `repo`), Org Policies, honest SCC status, GKE control plane. | CAI `assetTypes` RE2 filter (`aiplatform`, `discoveryengine`, `run`, `cloudfunctions`, `documentai`, `vision`, `speech`, `language`, `artifactregistry`, `container`), `orgpolicy.googleapis.com/v2` | [`asset_inventory.py`](../connector/collectors/gcp/asset_inventory.py), [`correlator.py`](../connector/analyzer/correlator.py) (`G2-UNLABELLED-SHADOW-AI`) | **Implemented** (Org SCC reported honestly as `not_accessible` at project scope) |
| **2.3 GCP** | **GCP workloads (runtime network & firewall)** | Compute VPCs, subnets (`enableFlowLogs`), firewall rules, Cloud NAT, PSC forwarding rules, Cloud DNS logging policies; VPC Flow & DNS query logs mapped to AI domains. | `compute.googleapis.com/compute/v1` (`networks`, `subnetworks`, `firewalls`, `routers`, `forwardingRules`), `dns.googleapis.com/dns/v1` (`policies`) | [`network.py`](../connector/collectors/gcp/network.py) (`active \| configured \| deployed_no_telemetry \| not_deployed \| not_accessible`) | **Implemented** |
| **2.5 Serverless / Containers** | **Serverless AI (Cloud Run & Cloud Functions)** | List Cloud Run v2 services & Cloud Functions v2, inspect SA (`default_compute_sa`), `allUsers`/`allAuthenticatedUsers` invoker, inline secrets vs `secretKeyRef`, AI env hints, Cloud Trace & `NETFLOW_EGRESS`. | `run.googleapis.com/v2` (`services` + `:getIamPolicy`), `cloudfunctions.googleapis.com/v2` (`functions` + `:getIamPolicy`) | [`serverless.py`](../connector/collectors/gcp/serverless.py), [`correlator.py`](../connector/analyzer/correlator.py) (Gen2 backing service deduplication) | **Implemented** (`G3-DEFAULT-COMPUTE-SA`, `G5-PUBLIC-INVOKER-ALLUSERS`) |
| **2.5 Serverless / Containers** | **Container images, ML frameworks & CVEs** | Artifact Registry repositories/images/packages for AI/ML hints + Container Analysis vulnerability occurrences (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`, CVEs, fix availability). | `artifactregistry.googleapis.com/v1` (`repositories`, `dockerImages`, `packages`), `containeranalysis.googleapis.com/v1` (`occurrences`) | [`serverless.py`](../connector/collectors/gcp/serverless.py), [`artifact_analysis.py`](../connector/collectors/gcp/artifact_analysis.py), [`benchmark_engine.py`](../connector/analyzer/benchmark_engine.py) (`G7-IMAGE-CRITICAL-CVE`) | **Implemented** (`rbac_or_api_required` isolation when disabled/unpermitted) |
| **2.5 / 6.1** | **Managed AI Services & Unrestricted API Keys** | Document AI processors, Vision/Speech/Language CAI assets, API Keys v2 restriction & `generativelanguage.googleapis.com` targeting check. | `documentai.googleapis.com/v1` (`processors`), `apikeys.googleapis.com/v2` (`keys`) | [`asset_inventory.py`](../connector/collectors/gcp/asset_inventory.py), [`benchmark_engine.py`](../connector/analyzer/benchmark_engine.py) (`G4-UNRESTRICTED-API-KEY`) | **Implemented** |
| **2.3 / 2.5 / Cost** | **GCP Billing & Cost Attribution** | Cloud Billing project `billingInfo` (masked account ref) + optional BigQuery billing export (`GCP_BILLING_BQ_TABLE`) 30-day spend per service and resource. | `cloudbilling.googleapis.com/v1` (`billingInfo`), `bigquery.googleapis.com/v2` (`queries`) | [`billing.py`](../connector/collectors/gcp/billing.py), [`correlator.py`](../connector/analyzer/correlator.py) (`actual_cost_30d`) | **Implemented** (optional BQ export degrades cleanly to `not_configured`) |
| **8.1 / 8.2 Identity** | **Workload Identity Federation & Least-Privilege Proof** | Keyless Entra->GCP WIF + IAM SA impersonation; runtime negative `testIamPermissions` proof + `USER_MANAGED` SA keys == 0 + role bindings inventory. | `sts.googleapis.com/v1/token`, `iamcredentials.googleapis.com`, `projects:testIamPermissions`, `iam.googleapis.com/v1/.../keys`, `projects:getIamPolicy` | [`auth.py`](../connector/collectors/gcp/auth.py), [`identity.py`](../connector/collectors/gcp/identity.py), [`setup_gcp_reader_wif.sh`](../infra/gcp/setup_gcp_reader_wif.sh) | **Implemented** (`zero SA keys`) |
| **9.1 / 11.2 Telemetry** | **Cloud Audit Logs, Cloud Trace & Network Logs** | Verify `auditConfigs` (`DATA_READ`/`DATA_WRITE`), mine `cloudaudit.googleapis.com` events, reconstruct OTel GenAI spans from Cloud Trace v1, parse `NETFLOW_EGRESS` & DNS/Flow logs. | `logging.googleapis.com/v2/entries:list`, `cloudtrace.googleapis.com/v1/projects/{pid}/traces?view=COMPLETE` | [`logs_miner.py`](../connector/collectors/gcp/logs_miner.py), [`network.py`](../connector/collectors/gcp/network.py) | **Implemented** |

---

### 2. Explicit Above-Reader Boundaries (`OUT_OF_SCOPE_ABOVE_READER`)

The connector strictly preserves least-privilege GCP cloud-viewer scope and surfaces explicit boundary notices rather than requesting over-privileged org/cluster/workspace admin credentials:

| Surface | Required Permission (Above Reader) | Connector Behavior & Boundary Note |
| :--- | :--- | :--- |
| **GKE Pod & In-Cluster Workload Inspection** | In-cluster Kubernetes RBAC (`pods`/`deployments` viewer) | Cloud Asset Inventory (`container.googleapis.com/Cluster`) discovers GKE control-plane clusters into `gcp_posture.gke_clusters` with `pod_inspection_status: "requires_kubernetes_rbac"` and explicit Kubernetes RBAC note. |
| **Gemini for Google Workspace** | Google Workspace Admin SDK | Not exposed via GCP Project or Organization Viewer IAM; documented in `/api/capabilities` `out_of_scope_above_reader` and Studio UI. |
| **Organization Security Command Center (SCC)** | Org-level `roles/securitycenter.findingsViewer` | At project scope without `GCP_ORG_ID` org IAM read, `scc_status` reports `not_accessible` cleanly without failing the scan. |
| **BigQuery Billing Export Data** | `roles/bigquery.dataViewer` on export dataset + `roles/bigquery.jobUser` | Optional via `GCP_BILLING_BQ_TABLE`; when unset or unpermitted, `billing.bq_export_status` reports `not_configured` or `rbac_or_api_required`. |

---

## (b) Exact GCP REST Endpoints, API Versions, Log Filters, and Read-Only IAM Roles

### 1. Keyless Auth Flow (`auth.py` & `identity.py`)

1. **Entra Subject Token:** `ClientSecretCredential` (`<ENTRA_TENANT_ID>`, `<ENTRA_CLIENT_ID>`) requests scope `api://<ENTRA_CLIENT_ID>/.default` (or `GCP_ENTRA_TOKEN_SCOPE`).
2. **STS Token Exchange:** `google.auth.identity_pool.Credentials` exchanges the Entra JWT at `POST https://sts.googleapis.com/v1/token` (`audience=GCP_WIF_AUDIENCE`, `subject_token_type=urn:ietf:params:oauth:token-type:jwt`).
3. **SA Impersonation:** `impersonated_credentials.Credentials` calls `POST https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/<GCP_READER_SA>:generateAccessToken` for scope `https://www.googleapis.com/auth/cloud-platform`.
4. **Negative Write Proof (`verify_gcp_reader_access`):**
   - `POST https://cloudresourcemanager.googleapis.com/v1/projects/<GCP_PROJECT_ID>:testIamPermissions` testing `["aiplatform.endpoints.create", "run.services.update", "compute.firewalls.create", "resourcemanager.projects.setIamPolicy", "storage.objects.get"]` -> requires `granted_write_permissions == []`.
   - `GET https://iam.googleapis.com/v1/projects/<GCP_PROJECT_ID>/serviceAccounts/<GCP_READER_SA>/keys?keyTypes=USER_MANAGED` -> requires `0` user-managed keys.
   - `POST https://cloudresourcemanager.googleapis.com/v1/projects/<GCP_PROJECT_ID>:getIamPolicy` (`requestedPolicyVersion: 3`) -> lists assigned project roles and caches `auditConfigs`.

### 2. Collector REST Endpoints & Versions

| Collector | REST Endpoint | API Version | Read-Only IAM Role |
| :--- | :--- | :--- | :--- |
| **Asset Inventory** (`asset_inventory.py`) | `GET https://cloudasset.googleapis.com/v1/projects/<GCP_PROJECT_ID>:searchAllResources` (optional `organizations/<GCP_ORG_ID>`) | `v1` | `roles/cloudasset.viewer` |
| **Document AI** (`asset_inventory.py`) | `GET https://{us,eu}-documentai.googleapis.com/v1/projects/<GCP_PROJECT_ID>/locations/{loc}/processors` | `v1` | `roles/documentai.viewer` |
| **API Keys** (`asset_inventory.py`) | `GET https://apikeys.googleapis.com/v2/projects/<GCP_PROJECT_ID>/locations/global/keys` | `v2` | `roles/serviceusage.apiKeysViewer` |
| **Org Policies** (`asset_inventory.py`) | `GET https://orgpolicy.googleapis.com/v2/projects/<GCP_PROJECT_ID>/policies` & `policies/{constraint}:getEffectivePolicy` | `v2` | `roles/orgpolicy.policyViewer` |
| **Vertex AI** (`vertex.py`) | `GET https://{loc}-aiplatform.googleapis.com/{v1,v1beta1}/projects/<GCP_PROJECT_ID>/locations/{loc}/{models,endpoints,trainingPipelines,customJobs,batchPredictionJobs,reasoningEngines}` | `v1` / `v1beta1` | `roles/aiplatform.viewer` |
| **Discovery Engine** (`discovery_engine.py`) | `GET https://discoveryengine.googleapis.com/v1/projects/<GCP_PROJECT_ID>/locations/{global,us,eu}/collections/default_collection/{dataStores,engines}` & `v1alpha/.../{assistants,agents}` | `v1` / `v1alpha` | `roles/discoveryengine.viewer` |
| **Cloud Run & Functions** (`serverless.py`) | `GET https://run.googleapis.com/v2/projects/<GCP_PROJECT_ID>/locations/{loc}/services` (+ `:getIamPolicy`), `GET https://cloudfunctions.googleapis.com/v2/projects/<GCP_PROJECT_ID>/locations/{loc}/functions` (+ `:getIamPolicy`) | `v2` | `roles/run.viewer`, `roles/cloudfunctions.viewer` |
| **Artifact Registry** (`serverless.py`) | `GET https://artifactregistry.googleapis.com/v1/projects/<GCP_PROJECT_ID>/locations/{loc}/repositories` (+ `/dockerImages`, `/packages`) | `v1` | `roles/artifactregistry.reader` |
| **Artifact Analysis** (`artifact_analysis.py`) | `GET https://containeranalysis.googleapis.com/v1/projects/<GCP_PROJECT_ID>/occurrences?filter=kind="VULNERABILITY" OR kind="PACKAGE"` | `v1` | `roles/containeranalysis.occurrences.viewer` |
| **GCP Billing** (`billing.py`) | `GET https://cloudbilling.googleapis.com/v1/projects/<GCP_PROJECT_ID>/billingInfo` + optional `POST https://bigquery.googleapis.com/v2/projects/<BQ_PROJECT>/queries` | `v1` / `v2` | `roles/billing.viewer` (+ optional BQ dataset `roles/bigquery.dataViewer` & `roles/bigquery.jobUser`) |
| **VPC, Firewall, NAT, PSC, DNS** (`network.py`) | `GET https://compute.googleapis.com/compute/v1/projects/<GCP_PROJECT_ID>/{global/networks,aggregated/subnetworks,global/firewalls,aggregated/routers,aggregated/forwardingRules}` + `GET https://dns.googleapis.com/dns/v1/projects/<GCP_PROJECT_ID>/policies` | `v1` | `roles/compute.networkViewer`, `roles/dns.reader` |
| **Cloud Logging & Trace** (`logs_miner.py`, `network.py`) | `POST https://logging.googleapis.com/v2/entries:list` (`cloudaudit.googleapis.com`, `run_revision`, `cloud_function`, `vpc_flows`, `dns_query`) + `GET https://cloudtrace.googleapis.com/v1/projects/<GCP_PROJECT_ID>/traces?view=COMPLETE` | `v2` / `v1` | `roles/logging.viewer`, `roles/cloudtrace.viewer` |
| **Reader Baseline Roles** (`setup_gcp_reader_wif.sh`) | Complete 18-role set also includes `roles/monitoring.viewer`, `roles/serviceusage.serviceUsageViewer`, `roles/iam.securityReviewer` | — | Pure viewer/reader roles only |

---

## (c) Raw GCP JSON -> `DiscoveredWorkload`, `CommonAssetRecord`, `AIPassport` & Rules `G1`–`G7`

### 1. Correlation & Normalization Lineage

1. `discover_gcp(cfg)` returns `{cloud, project_ids, org_id, auth, assets, vertex, discovery_engine, serverless, ai_services, gke_clusters, api_keys, artifact_analysis, billing, network, logs, org_policies, scc_status, collector_errors}`.
2. `correlate_gcp_inventory(gcp_data)` maps GCP surfaces into `DiscoveredWorkload(cloud="gcp")`:
   - **Vertex AI:** Models (`ML_MODEL`, `VertexModel`), Endpoints (`NATIVE_MODEL_SERVICE`, `VertexEndpoint`), Training Pipelines & Jobs (`ML_TRAINING_JOB`, `VertexJob`), Agent Engine (`SINGLE_AGENT`, `VertexAgentEngine`).
   - **Discovery Engine:** Engines/Apps (`SINGLE_AGENT`, `DiscoveryEngine`), Agents (`SINGLE_AGENT`, `GeminiEnterpriseAgent`).
   - **Serverless:** Cloud Run v2 (`CloudRunAI` or `SHADOW_AI_BOT` when external AI + unlabelled) & Cloud Functions v2 (`CloudFunctionAI`, deduplicating Gen2 Cloud Run backing services so every `DiscoveredWorkload.id` is unique). Attaches matched `artifact_analysis` `image_vulnerabilities` onto `raw_evidence["gcp_resource"]`.
   - **Managed AI & API Keys:** Document AI / Vision / Speech / Language (`ManagedAIService`) and API Keys (`GCPAPIKey`).
   - **Billing Attribution:** Matches `billing["by_resource"]` by lowercased resource ID to populate `actual_cost_30d`, `cost_currency`, and `cost_source`.
3. `build_posture_summary()` populates `PostureSummary.gcp_posture` (`GCPPosture`) including `artifact_analysis`, `billing`, `gke_clusters`, `runtime_network`, `tag_governance`, `audit_feed`, `org_policy`, `scc_status`, and evaluates GCP rules `G1`–`G7`:
   - `G1-VERTEX-LOGGING-OFF`: Vertex endpoint has `request_response_logging_enabled == False`.
   - `G2-UNLABELLED-SHADOW-AI`: Missing governance labels (`owner`, `agent`, `repo`) on GCP AI workload.
   - `G3-DEFAULT-COMPUTE-SA`: Cloud Run / Function / Vertex workload runs as default Compute Engine SA (`-compute@developer.gserviceaccount.com`).
   - `G4-UNRESTRICTED-API-KEY`: API key has no API/client restrictions or targets `generativelanguage.googleapis.com`.
   - `G5-PUBLIC-INVOKER-ALLUSERS`: Cloud Run / Function allows `allUsers` or `allAuthenticatedUsers`.
   - `G6-MISSING-DATA-ACCESS-LOGS`: `DATA_READ`/`DATA_WRITE` audit logs disabled for `aiplatform.googleapis.com` or `discoveryengine.googleapis.com`.
   - `G7-IMAGE-CRITICAL-CVE`: Container image attached to workload reports `critical_count > 0` in Artifact Analysis.
4. `normalize_posture()` and `build_passports()` map every GCP `DiscoveredWorkload` into a `CommonAssetRecord(cloud="gcp", platform="gcp", asset_id="gcp:<GCP_PROJECT_ID>:<workload_id>")` (`asset_type`: `model`, `training_job`, `model_service`, `ai_agent`, `stealth_shadow_llm`, `llm_application`) and `AIPassport` with `redaction_applied=True`.

---

## (d) Live Pull Verification Ledger (`scripts/verify_gcp_realtime.py`)

- **Latest Run:** `2026-12-16T15:34:36Z` (`logs/gcp_realtime_verification_latest.json`, `logs/gcp_realtime_verification_20261216T153436Z.jsonl`, scrubbed cleanly via `connector/redactor.py` + project/UUID scrubber).
- **Auth State Observed:** `wif_rebind_pending` (Entra Reader SP rotated to new `<ENTRA_CLIENT_ID>` while GCP WIF provider `entra-truvan` awaits interactive `CLOUDSDK_ACTIVE_CONFIG_NAME=truvan gcloud auth login` to update `--allowed-audiences` and `roles/iam.workloadIdentityUser` subject).
- **Graceful Degradation Verified (`3/3` checks `PASS` in `2,098.88 ms`):**
  - `gcp_auth_wif_status`: cleanly detected `wif_rebind_pending` without crashing.
  - `gcp_posture_fallback_isolation`: `artifact_analysis=rbac_or_api_required`, `billing=rbac_or_api_required`, `scc=not_accessible`, `correlate_gcp_inventory`/`build_posture_summary`/`normalize_posture`/`build_passports` completed cleanly.
  - `capabilities_out_of_scope_boundaries`: verified `4` explicit boundary entries (`GKE Pod & In-Cluster Workload Inspection`, `Gemini for Google Workspace`, `Copilot Studio / Power Platform`, `Purview DSPM`).
- **Re-Verification Command (once WIF provider is rebound):**
  ```bash
  .venv/bin/python scripts/verify_gcp_realtime.py --canary
  ```
