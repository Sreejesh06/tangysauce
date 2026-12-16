# GCP AI-SPM Lab Provisioning (`infra/gcp`)

Automated, cost-guarded provisioning and teardown for the Google Cloud AI-SPM target lab on a target GCP project (`<YOUR_GCP_PROJECT_ID>`).

## 1. Account & CLI Isolation

All scripts isolate `gcloud` operations to a dedicated non-active configuration (`aispm-gcp`, or `GCP_GCLOUD_CONFIG`) using `CLOUDSDK_ACTIVE_CONFIG_NAME` on every `gcloud` invocation so your default `gcloud` configuration is never altered:

```bash
gcloud config configurations create aispm-gcp --no-activate
CLOUDSDK_ACTIVE_CONFIG_NAME=aispm-gcp gcloud config set account <YOUR_EMAIL>
CLOUDSDK_ACTIVE_CONFIG_NAME=aispm-gcp gcloud config set project <YOUR_GCP_PROJECT_ID>
CLOUDSDK_ACTIVE_CONFIG_NAME=aispm-gcp gcloud config set compute/region asia-south1
```

## 2. Cost Guardrails First

`deploy_gcp_lab.sh` enforces cost guardrails **before** creating any billable resources:

1. Creates/verifies a monthly billing budget (`aispm-demo-budget`, default `1000 INR`) scoped to project `<YOUR_GCP_PROJECT_ID>` with alerts at `50%`, `80%`, `100%` actual spend and `100%` forecasted spend.
2. Keeps expensive idle resources **`not_deployed`**:
   - **No Cloud NAT** (~$1/day avoided; Cloud Run uses Direct VPC Egress `--vpc-egress=private-ranges-only`).
   - **No GKE** clusters.
   - **No deployed Vertex Endpoints / Agent Engine** (`aispm-baseline-endpoint` and `aispm-risk-classifier` are control-plane entries with zero deployed replicas).
   - **Cloud Run & Cloud Run Functions** scale to zero (`--min-instances=0`).

Estimated idle cost: **~$0.01–$0.05/day** (Artifact Registry image storage + minimal Cloud Logging), with pay-per-request Vertex Gemini and Cloud Run execution only during active test runs.

## 3. Keyless Authentication (Entra ID -> GCP WIF)

`setup_gcp_reader_wif.sh` configures zero-key Workload Identity Federation from the existing Microsoft Entra Reader Service Principal (`<YOUR_ENTRA_APP_ID>`):

1. Checks `iam.disableServiceAccountKeyCreation` and creates `sa-aispm-reader@<YOUR_GCP_PROJECT_ID>.iam.gserviceaccount.com` with **zero user-managed SA keys**.
2. Binds 18 read-only roles (`cloudasset.viewer`, `aiplatform.viewer`, `discoveryengine.viewer`, `run.viewer`, `cloudfunctions.viewer`, `compute.networkViewer`, `dns.reader`, `logging.viewer`, `monitoring.viewer`, `cloudtrace.viewer`, `serviceusage.serviceUsageViewer`, `iam.securityReviewer`, `serviceusage.apiKeysViewer`, `orgpolicy.policyViewer`, `documentai.viewer`, `artifactregistry.reader`, `containeranalysis.occurrences.viewer`, `billing.viewer`). When `GCP_BILLING_BQ_TABLE` is enabled, optionally add read-only `roles/bigquery.dataViewer` on the billing dataset + `roles/bigquery.jobUser`.
3. Creates Workload Identity Pool `aispm-entra-pool` + OIDC provider (`issuer-uri: https://sts.windows.net/<YOUR_ENTRA_TENANT_ID>/`, `allowed-audiences: api://<YOUR_ENTRA_APP_ID>`) and grants `roles/iam.workloadIdentityUser` to the Entra SP object ID.

### Read-Only Scope & Explicit Above-Reader Boundaries

- **In-scope (GCP Reader):** Cloud Asset Inventory, Vertex AI, Discovery Engine, Cloud Run & Functions, Artifact Registry & Container Analysis CVEs, Document AI, API Keys, VPC/Firewall/Flow/DNS logs, Cloud Audit Logs & Cloud Trace, Org Policies, Billing Info (and optional BigQuery billing export), and GKE control-plane cluster discovery.
- **Explicitly out-of-scope (above cloud Reader):**
  - **GKE pod/workload inspection:** Control-plane clusters (`container.googleapis.com/Cluster`) are inventoried via Cloud Asset Inventory; inspecting pods, GPU requests, and running containers requires in-cluster Kubernetes RBAC.
  - **Gemini for Google Workspace:** Requires Google Workspace Admin SDK / delegated Workspace Admin privileges outside GCP IAM.
  - **Organization Security Command Center:** Requires organization-level `roles/securitycenter.findingsViewer`; reported as `not_accessible` when operating at project scope.

## 4. Lab Inventory & Security Test Fixtures

| Resource | Region | Purpose & Posture Signal |
|---|---|---|
| `vpc-aispm`, `snet-aispm-workloads`, `fw-aispm-allow-internal`, `dns-policy-aispm` | `asia-south1` / `global` | Custom VPC, Flow Logs enabled subnet, internal firewall, DNS query logging |
| Project `auditConfigs` | `global` | `ADMIN_READ`, `DATA_READ`, `DATA_WRITE` for `aiplatform` & `discoveryengine` |
| `aispm-baseline-endpoint`, `aispm-risk-classifier` | `us-central1` / `asia-south1` | Empty Vertex Endpoint with request-response logging **OFF** (triggers `G1`) + Model Registry entry |
| `ds-aispm-policy-docs`, `app-aispm-policy-search` | `global` | Discovery Engine empty data store + Search app |
| `docai-aispm-ocr` | `us` | Document AI `OCR_PROCESSOR` |
| `aispm-unrestricted-gemini-key` | `global` | Unrestricted API key stored only in local `.env` (triggers `G4`) |
| `aispm-workloads/gcp-workloads:v1` | `asia-south1` | Artifact Registry image with `google-genai`, `openai`, `langchain` |
| `run-gemini-support-agent` | `asia-south1` | Governed Cloud Run service: dedicated `sa-run-gemini-agent`, governance labels, Direct VPC Egress, Cloud Trace OTel spans |
| `run-shadow-groq-bot` | `asia-south1` | Intentional shadow AI fixture: **unlabelled**, default compute SA (`G3`), `GROQ_API_KEY` (`api.groq.com`), telemetry disabled (`G2`, `G5`) |
| `fn-gemini-triage` | `asia-south1` | Cloud Run Function (gen2) calling Vertex `gemini-2.5-flash` with Cloud Trace |

## 5. Usage

```bash
# 1. Setup keyless Entra -> GCP WIF reader only
./infra/gcp/setup_gcp_reader_wif.sh

# 2. Deploy full cost-guarded GCP lab and update local .env
./infra/gcp/deploy_gcp_lab.sh

# 3. Tear down all lab resources
./infra/gcp/teardown_gcp_lab.sh
```
