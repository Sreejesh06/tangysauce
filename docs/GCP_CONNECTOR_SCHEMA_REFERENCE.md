# GCP Connector Discovery & Schema Reference

> Read-only Google Cloud AI-SPM & Agentic Runtime Governance collector surface (`connector/collectors/gcp/`).  
> Security rules: env var **names only** (values discarded), raw prompt/response text **never stored**, and user ADC calls attach `x-goog-user-project` via `set_default_quota_project`.

| Service | Status | Fields we keep | How we get it |
| :--- | :--- | :--- | :--- |
| **Cloud Asset Inventory (CAI) & Org Policies** | Live | `asset_type`, `name`, `project_id`, `location`, `labels`, `constraint`, `enforced`, `status` | REST `cloudasset.googleapis.com/v1`: `searchAllResources`; `orgpolicy.googleapis.com/v2`: `policies`, `getEffectivePolicy` |
| **Vertex AI Models & Endpoints** | Live | `id`, `name`, `project_id`, `location`, `request_response_logging_enabled`, `deployed_models`, `labels`, `created_at` | REST `{loc}-aiplatform.googleapis.com/v1`: `models.list`, `endpoints.list` (`predictRequestResponseLoggingConfig`) |
| **Vertex AI Pipelines, Jobs & Agent Engine** | Live | `id`, `name`, `kind` (`training_pipeline`, `custom_job`, `batch_prediction_job`, `reasoning_engine`), `state`, `location`, `service_account`, `labels` | REST `{loc}-aiplatform.googleapis.com/v1` (& `v1beta1`): `trainingPipelines.list`, `customJobs.list`, `batchPredictionJobs.list`, `reasoningEngines.list` |
| **Discovery Engine & Gemini Enterprise** | Live | `id`, `name`, `location`, `engines`, `assistants`, `agents`, `data_stores`, `usage_audit_logging_enabled`, `observability`, `privacy_review_resources` | REST `discoveryengine.googleapis.com/v1` (& `v1alpha`): `dataStores.list`, `engines.list`, `assistants.list`, `agents.list` (`ObservabilityConfig`) |
| **Cloud Run, Cloud Functions & Artifact Registry** | Live | `id`, `name`, `project_id`, `location`, `service_account`, `is_default_compute_sa`, `public_invoker` (`allUsers`), `env_var_names` (names only), `ai_env_hints`, `has_cloud_trace_env`, `vpc_subnetworks`, `labels`, `ml_package_hints` | REST `run.googleapis.com/v2`, `cloudfunctions.googleapis.com/v2`, `artifactregistry.googleapis.com/v1` |
| **Document AI & Unrestricted API Keys** | Live | `service`, `resource_type`, `name`, `location`, `state`, `uid`, `unrestricted`, `api_targets` | REST `documentai.googleapis.com/v1`, `apikeys.googleapis.com/v2/projects/{p}/locations/global/keys` |
| **Cloud Monitoring AI Metrics** | Live | `metric_type`, `kind`, `resource_type`, `resource` (whitelisted labels only), `response_code_class`, `total`, `median`, `max`, `points` | REST `monitoring.googleapis.com/v3/projects/{p}`: `metricDescriptors`, `timeSeries` (`aiplatform.*`, `discoveryengine.*`, `run.googleapis.com/request_count`) |
| **Cloud Audit Logs, Data Access & Cloud Trace** | Live | `data_access_logging_enabled` (`aiplatform`, `discoveryengine`), `audit_events` (`methodName`, `principalEmail`, `resourceName`), `otel_traces_by_workload`, `console_ai_hits` | REST `cloudresourcemanager.googleapis.com/v1:getIamPolicy` (`auditConfigs`), `logging.googleapis.com/v2/entries:list`, `cloudtrace.googleapis.com/v1/projects/{p}/traces` |
| **VPC Network, Flow Logs, DNS, NAT & PSC** | Live | `vpcs_count`, `firewall_rules`, `cloud_nats` (`log_enabled`), `psc_endpoints`, `flow_logs_enabled_subnets`, `dns_policies`, `vpc_flow_events`, `dns_query_events`, `flow_attribution` | REST `compute.googleapis.com/compute/v1` (`networks`, `subnetworks`, `firewalls`, `routers`, `forwardingRules`), `dns.googleapis.com/v1/projects/{p}/policies`, `logging.googleapis.com/v2/entries:list` |
| **Egress Controls (NGFW, Secure Web Proxy & DNS Response Policies)** | Live | `ngfw_policies` (`fqdn_allow_hosts`, `fqdn_deny_hosts`), `firewall_endpoints`, `swp_gateways`, `swp_url_lists`, `dns_response_policies` (`blocked_ai_domains`), `dns_unblocked_ai_domains` | REST `networksecurity.googleapis.com/v1`, `networkservices.googleapis.com/v1`, `dns.googleapis.com/v1/projects/{p}/responsePolicies` |
| **Security Command Center (SCC) & Billing Budgets** | Live (Org/Billing perm) | `scc_status` (`status`, `scope`, `findings`), `billing_enabled`, `billing_account`, `budgets_count`, `status` | REST `securitycenter.googleapis.com/v1/organizations/{org}/sources/-/findings`, `cloudbilling.googleapis.com/v1`, `billingbudgets.googleapis.com/v1` |
| **Pub/Sub Real-Time Events & CNAPP/SIEM Alerts** | Opt-in | `message_id`, `kind`, `action`, `source` (`cloud_asset_feed` / `cloud_audit_log`), `provisional`, `cnapp_crosscheck`, `telemetry_assurance`, `quarantine_mode` (`dry_run` default) | `POST /api/gcp/events` (OIDC JWT / `GCP_EVENT_TOKEN`), `POST /api/gcp/alerts` (`GCP_ALERT_TOKEN`), `GCP_CNAPP_*` / `GCP_SIEM_*` adapters |

---

## Step-by-Step Pipeline: Discovery, Network Deep Dive, Agent Analysis & Controls

### Step 1 — Identity Verification & Read-Only Control-Plane Discovery
1. **Authentication & Quota Context (`auth.py`, `identity.py`):**
   - Supports keyless **Entra ID → GCP Workload Identity Federation (`wif_entra`)**, SA impersonation (`impersonate`), and local ADC (`adc`).
   - Calls `set_default_quota_project` so all REST calls attach `x-goog-user-project` (required for user ADC on `cloudasset`, `apikeys`, `orgpolicy`, and `logging`).
   - `verify_gcp_reader_access` records reader-only posture and isolates any `403` / disabled-API responses without aborting the scan.
2. **AI, Serverless & Governance Enumeration (`asset_inventory.py`, `vertex.py`, `discovery_engine.py`, `serverless.py`, `billing.py`):**
   - **CAI & Org Policies:** Searches `aiplatform.googleapis.com` and `discoveryengine.googleapis.com` assets, checks Document AI processors, unrestricted API keys, effective Org Policies (`gcp.restrictServiceUsage`, `gcp.resourceLocations`, `iam.disableServiceAccountKeyCreation`, `iam.allowedPolicyMemberDomains`, `run.allowedIngress`, `compute.vmExternalIpAccess`), SCC status/findings, and Cloud Billing budgets.
   - **Vertex AI:** Lists models, endpoints (`predictRequestResponseLoggingConfig` + deployed models), training pipelines, custom/batch jobs, and **Agent Engine** (`reasoningEngines.list`).
   - **Discovery Engine / Gemini Enterprise:** Lists data stores, engines, assistants, agents, and `ObservabilityConfig` booleans (flagging privacy-review resources when prompt/response usage logging is active).
   - **Serverless & Containers:** Lists Cloud Run v2 services, Cloud Functions v2, and Artifact Registry ML image hints; inspects service accounts (`is_default_compute_sa`), public `allUsers` invokers, Cloud Trace env vars, and env var **names only**.
3. **IaC Cross-Check (`iac_scanner.py`):** Cross-checks Terraform GCP declarations against live assets to detect unmanaged/shadow AI resources.

### Step 2 — Audit Logs, Cloud Trace & Monitoring Metrics Mining
1. **Data Access & Cloud Audit Logs (`logs_miner.py`):**
   - Inspects project IAM `auditConfigs` to verify `ADMIN_READ`, `DATA_READ`, and `DATA_WRITE` are enabled for `aiplatform.googleapis.com` and `discoveryengine.googleapis.com`.
   - Mines `logging.googleapis.com/v2/entries:list` for AI method invocations (`GenerateContent`, `Predict`, `CreateService`, etc.) and workload stdout AI signals.
2. **Cloud Trace OTel Spans (`logs_miner.py`):** Queries `cloudtrace.googleapis.com/v1` for GenAI OpenTelemetry spans per workload.
3. **Cloud Monitoring Metrics (`metrics_miner.py`):** Lists `metricDescriptors` and queries `timeSeries` one metric type at a time for `aiplatform.googleapis.com/*`, `discoveryengine.googleapis.com/*`, and `run.googleapis.com/request_count`, retaining only aggregates (`total`, `median`, `max`, `points`).

### Step 3 — Network-Level Deep Inspection & Flow Attribution (`network.py`, `egress_controls.py`, `flow_attribution.py`)
1. **VPC, NAT, PSC & Firewall Topology:**
   - Queries `compute.googleapis.com` for VPC networks, subnetworks (`enableFlowLogs` + `flowSampling`), VPC firewall rules (open egress / logging enabled), Cloud Routers & **Cloud NAT** (`logConfig`), **Private Service Connect** forwarding rules (`all-apis` / service attachments), and Cloud DNS logging policies.
2. **AI Egress Controls (`egress_controls.py`):**
   - Inspects **Cloud NGFW** network firewall policies (FQDN allow/deny host rules), **Secure Web Proxy** gateways/URL lists, and **Cloud DNS Response Policies** (blocking unapproved external AI domains like `api.openai.com`, `api.anthropic.com`, `api.groq.com`, `generativelanguage.googleapis.com`).
3. **VPC Flow & DNS Log Mining + Attribution (`network.py`, `flow_attribution.py`):**
   - Mines VPC Flow Logs and Cloud DNS query logs from Cloud Logging (`entries:list`), resolves known AI edge IPs, and matches outbound `:443` / DNS traffic to external AI providers.
   - `attribute_flows` maps each flow to a workload/service account (`attributed`, `ambiguous`, or `unattributed`) using subnet/VPC/Cloud Run Direct VPC Egress metadata.

### Step 4 — Agent Classification & Shadow AI Governance (`classification.py`, `correlator.py`)
1. **Evidence-Driven Agent & App Classification:** Combines config, Vertex/Discovery Engine, serverless SA/env hints, Cloud Trace/Audit logs, and attributed network flows to classify workloads into confirmed AI agents, confirmed AI apps, suspected AI apps, unknown (telemetry incomplete), or non-AI.
2. **Label Hygiene:** Evaluates required governance labels (`owner`, `agent`, `repo`) and flags missing-label AI/serverless resources as **Unlabelled Shadow** assets.

### Step 5 — Posture Scoring, Normalization, Integrations & Gated Controls
1. **Benchmarking & Normalization (`benchmark_engine.py`, `normalizer.py`):** Scores GCP workloads against OWASP Agentic, OWASP LLM, and MITRE ATLAS, and emits the 49-field `CommonAssetRecord`, 19-section `AIPassport`, and CycloneDX AIBOM.
2. **CI Gate & Control Generators (`controls/gcp/generators.py`, `planner.py`, `infra/opa/gcp_ai_guardrails.rego`):** Generates Org Policies, VPC-SC perimeters, Model Armor templates, NGFW/DNS block rules, and validates `terraform plan -json` in CI.
3. **CNAPP/SIEM, Real-Time Pub/Sub & Gated Quarantine (`cnapp_siem.py`, `gcp_events.py`, `alerts.py`, `controls/gcp/quarantine.py`):**
   - Cross-checks SCC/CNAPP inventory, verifies SIEM telemetry (`on`/`off`/`silent`), ingests CAI Pub/Sub feeds + Audit Logs via `/api/gcp/events`, and routes `/api/gcp/alerts` (default `dry_run`) through inventory, `aispm-protected=true`, rate-limit, and dedupe gates to Pub/Sub / Cloud Function quarantine (`infra/gcp/quarantine/`).

---

## Network-Level & Agent Analysis Deep Dive

```mermaid
flowchart LR
  CP["Control Plane (CAI, Vertex, Agent Engine, Discovery Engine, Cloud Run/Fn)"] --> CAND["Workload Candidates"]
  NET["Network & Egress (VPC, Subnets, Cloud NAT, PSC, NGFW, SWP, DNS Response)"] --> FLOW["VPC Flow + Cloud DNS Logs"]
  LOGS["Telemetry (Audit Logs, Data Access, Cloud Trace OTel, Cloud Monitoring)"] --> EV["Evidence Items"]
  FLOW -->|attribute_flows: 0.75 single / 0.30 shared| EV
  CAND --> EV
  EV -->|classification.py| CLS["Classification (confirmed_agent / confirmed_app / suspected / unknown / non_ai)"]
  CLS --> NORM["CommonAssetRecord (49 fields) + AIPassport (19 sections) + AIBOM"]
```

### Network-Level Mechanics (`network.py`, `egress_controls.py`, `flow_attribution.py`)
- **Direct VPC Egress Flow Attribution (`attribute_flows`):** Matches each VPC Flow Log `src_ip` against flow-enabled subnet CIDRs (`ipaddress.ip_network`):
  - **Single workload on subnet:** `attributed` with `mapping_confidence = 0.75` (never `1.0`, since the IP is shared across Cloud Run instances/revisions).
  - **Multiple workloads on subnet:** `ambiguous` (`candidates` list, `mapping_confidence = 0.30`; never attributed to a single workload).
  - **No workload / Serverless VPC Connector only:** `unattributed` (connector CIDR is not guessed).
- **Egress Control Inspection (`egress_controls.py`):** Evaluates Cloud NGFW FQDN rules (`fqdn_allow_hosts`, `fqdn_deny_hosts`), Secure Web Proxy gateways/URL lists, and Cloud DNS Response Policies (`blocked_ai_domains` vs `dns_unblocked_ai_domains` across 12 known AI provider domains).
- **Evidence Guardrail:** Network metadata alone cannot confirm AI invocation; external TLS traffic is visible by destination IP/DNS only (no TLS payload inspection).

### Agent Analysis & Governance (`vertex.py`, `discovery_engine.py`, `logs_miner.py`, `policy_engine.py`)
- **Agent Metadata Captured:** Vertex `reasoningEngines` (`service_account`, `location`, `labels`), Vertex Endpoints (`predictRequestResponseLoggingConfig`, `deployed_models`), Discovery Engine `engines` / `assistants` / `agents` / `data_stores`, and `ObservabilityConfig` (flagging privacy-review resources when prompt/response logging is enabled).
- **OTel & Runtime Governance:** Extracts Cloud Trace GenAI spans (`otel_traces_by_workload`), checks `auditConfigs` (`ADMIN_READ`, `DATA_READ`, `DATA_WRITE`), flags `Default Compute SA` / `allUsers` invokers / missing `owner`/`agent`/`repo` labels, and evaluates the 6 runtime behavioral signals in `policy_engine.py`.

