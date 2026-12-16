<div align="center">
  <img src="./docs/assets/banner.png" alt="TangySauce: Read-Only Azure AI Posture and Agent Governance" width="100%" />

  <p><strong>Agentless Azure AI Security Posture Management (AI-SPM) and runtime agent governance using only a built-in Entra ID <code>Reader</code> Service Principal.</strong></p>

  [![CI](https://github.com/Sreejesh06/tangysauce/actions/workflows/ci.yml/badge.svg)](https://github.com/Sreejesh06/tangysauce/actions/workflows/ci.yml)
  ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
  ![React + Vite](https://img.shields.io/badge/studio-React%2019%20%2B%20Vite-529CCA?logo=react&logoColor=white)
  ![Azure RBAC](https://img.shields.io/badge/Azure%20RBAC-Reader%20Only%20(DataActions%3A%20%5B%5D)-4DAB9A)
  ![Frameworks](https://img.shields.io/badge/benchmarks-OWASP%20ASI%20%C2%B7%20LLM%20%C2%B7%20MITRE%20ATLAS-FFA344)
  [![License: MIT](https://img.shields.io/badge/license-MIT-9B9A97)](./LICENSE)

  **[Live Studio](https://ca-aispm-studio.orangewater-69d232b4.swedencentral.azurecontainerapps.io)** · **[Quick Start](#quick-start)** · **[Why Portal Inventory Misses Shadow AI](#why-portal-inventory-misses-shadow-ai)** · **[Security Boundary](#read-only-security-boundary)** · **[3-Stage Pipeline](#three-stage-discovery-and-correlation-pipeline)** · **[Scoring Rules (R1–R14)](#deterministic-scoring-engine-r1r14)** · **[CLI & CI Gate](#cli-and-cicd-posture-gate)** · **[Architecture Guide](./ARCHITECTURE_GUIDE.md)**
</div>

---

## Why Portal Inventory Misses Shadow AI

Checking Azure OpenAI accounts in the portal only reveals managed model deployments. It misses standard web apps calling external endpoints like `api.groq.com` or `api.openai.com` over HTTPS, cannot tell a single-turn chat wrapper apart from a tool-calling agent or multi-agent crew, and loses visibility whenever a container disables Application Insights.

TangySauce discovers all three tiers across an Azure subscription with a dedicated Microsoft Entra ID Service Principal assigned only the built-in `Reader` role (`acdd72a7-3385-48ef-bd42-f606fba81ae7`, `DataActions: []`). It correlates ARM control-plane inventory, OpenTelemetry GenAI spans, and VNet port-443 flow logs, then scores each workload deterministically against OWASP Top 10 for Agentic Applications (`ASI01`–`ASI10`, 2026), OWASP Top 10 for LLM Applications (`LLM01`–`LLM10`, 2025), and MITRE ATLAS (`AML.T0034`–`AML.T0061`).

| Workload Pattern | What Azure Portal Sees | What TangySauce Reconstructs (`Reader` Only) |
| --- | --- | --- |
| **Managed Azure OpenAI (`aoai-aispm-*`)** | Lists the `gpt-4.1-mini` Cognitive Services account and endpoint. | Inspects ARM `disableLocalAuth: false` and flags static API keys enabled alongside Entra ID (`GUARDED`, `28/100`, `R4-LOCAL-KEY-AUTH`). |
| **Autonomous Single Agent (`ca-support-refund-agent`)** | Shows a generic Container App running HTTP traffic. | Groups OTel `invoke_agent` and `execute_tool` spans by `OperationId` to expose `issue_instant_refund` and `send_external_email` executing with `ai.hitl.required=false` (`HIGH`, `62/100`, `R1`, `R3`, `R7`). |
| **Multi-Agent Crew (`ca-ops-triage-crew`)** | Shows one Container App and a Managed Identity assignment. | Maps the `Planner` -> `SqlAnalyst` -> `ShellExecutor` handoff chain, unsandboxed `exec_shell_diagnostic` + `run_sql_query` tools, `Contributor` + `Storage Blob Data Contributor` roles, retry loops, and dual AOAI + Groq egress (`CRITICAL`, `98/100`, `R2`–`R8`). |
| **Dark Shadow AI (`ca-stealth-shadow-bot`)** | Shows an ordinary Container App with zero AI telemetry (`DISABLE_APP_INSIGHTS=true`). | Correlates the missing `APPLICATIONINSIGHTS_CONNECTION_STRING` env var name with `NTANetAnalytics` VNet `:443` flow logs and live DNS A-records for `api.groq.com` (`CRITICAL`, `82/100`, `R8`, `R9`). |

---

## Quick Start

### 1. Instant Evaluation (No Azure Credentials Needed)

Explore the live read-only Governance Studio running on Azure Container Apps in `swedencentral` (Consumption scale-to-zero; initial cold wake takes ~5–10 seconds):

- **[Open Live Hosted Studio](https://ca-aispm-studio.orangewater-69d232b4.swedencentral.azurecontainerapps.io)**

Or run the offline `pytest` suite locally to verify RBAC enforcement, collector error isolation, Foundry/AML/Policy/network discovery, all 14 scoring rules, SQLite posture drift, FastAPI routes, and CLI packaging:

```bash
python3 -m venv .venv
.venv/bin/pip install -r connector/requirements.txt && .venv/bin/pip install --no-deps -e .
.venv/bin/pytest -v
```

### 2. Scan Any Existing Azure Subscription (`aispm` CLI)

Install the standalone package ([pyproject.toml](./pyproject.toml)) and point it at any Azure subscription using a `Reader`-only Service Principal:

```bash
pip install -e .

# 1. Generate a starter .env and print the scoped `az ad sp create-for-rbac` command
aispm init --subscription-id <YOUR_SUBSCRIPTION_ID>

# 2. Prove the Service Principal holds only Reader (*/read) with DataActions: []
aispm verify-identity

# 3. Run the 3-stage posture scan (exits 2 if any CRITICAL workload is found)
aispm scan --fail-on CRITICAL

# 4. Launch the FastAPI backend and bundled React Studio on http://127.0.0.1:8000
aispm serve --open-browser
```

### 3. Deploy the Adversarial Azure Lab (`infra/` + `workloads/`)

```bash
# 1. Configure .env from .env.example (AZURE_SUBSCRIPTION_ID, AZURE_TENANT_ID, GROQ_API_KEY)
cp .env.example .env

# 2. Provision the AI workloads (Container Apps, App Service, Foundry, AML, Cognitive Services, Policy, Private Endpoint) & Reader SP
./infra/deploy_lab.sh

# 3. Fire the 29 benign and adversarial traffic scenarios across UC1–UC6
.venv/bin/python workloads/run_testcases.py

# 4. Run the Reader-only Connector API (:8000) and Vite Studio (:5173) locally
(cd connector && ../.venv/bin/uvicorn main:app --host 127.0.0.1 --port 8000)
(cd frontend && npm run dev)
```

To deploy the unified multi-stage [Dockerfile](./Dockerfile) (compiled React Studio + Connector API) to Azure Container Apps with Consumption scale-to-zero, encrypted `CONNECTOR_CLIENT_SECRET`, and the `aispm-role=scanner` self-exclusion tag, run [`./infra/deploy_studio.sh`](./infra/deploy_studio.sh).

---

## Read-Only Multi-Cloud Security Boundary

The repository splits into two strictly isolated planes so the scanner never requires write, secret-read, or data-plane permissions across **Azure** or **GCP**:

- **Target Lab Plane (`infra/`, `infra/gcp/`, and `workloads/`):** Deployed with your admin session to run realistic Azure and GCP AI workloads and generate benign and adversarial traffic (`workloads/run_testcases.py`, `workloads/gcp/run_gcp_testcases.py`).
- **Connector & Studio Plane (`connector/` and `frontend/`):** Runs strictly under a dedicated `CONNECTOR_*` Azure Service Principal (with zero Managed Identity attached in production) and keyless Entra-to-GCP Workload Identity Federation (`sa-aispm-reader`).

> [!IMPORTANT]
> - **Azure Auth ([connector/auth_verifier.py](./connector/auth_verifier.py)):** Authenticates exclusively with `ClientSecretCredential` loaded from `CONNECTOR_*` environment variables (never `DefaultAzureCredential`), verifies `Reader`-only (`*/read`) permissions and empty `DataActions: []` at the start of every scan, and tracks `CONNECTOR_CLIENT_SECRET_EXPIRES` (recommending certificate or federated credentials for production).
> - **GCP Keyless WIF Auth ([connector/collectors/gcp/identity.py](./connector/collectors/gcp/identity.py)):** Exchanges short-lived Entra ID OIDC tokens via Google Security Token Service (`sts.googleapis.com`) to impersonate `sa-aispm-reader` (`GCP_AUTH_MODE=wif_entra`) with **zero GCP Service Account JSON keys**. At verification time (`aispm verify-identity --cloud gcp`), it calls `projects.testIamPermissions` to prove zero write permissions (`granted_write_permissions: []`) and confirms `user_managed_sa_keys_count == 0`.

| Operation | Azure RBAC Permission | Reader SP | Security Guarantee |
| --- | --- | --- | --- |
| ARM inventory, RBAC assignments, env var *names* | `*/read` | Allowed | Inventories Azure OpenAI, containers, Managed Identities, and missing App Insights config. |
| Log Analytics KQL queries | `Microsoft.OperationalInsights/workspaces/query/read` | Allowed | Reads OTel GenAI spans (`AppDependencies`, console logs) and VNet flow logs (`NTANetAnalytics`). |
| Reading app secret *values* (`GROQ_API_KEY`, keys) | `listSecrets` / `listApplicationSettings` (`POST`) | Blocked | Scanner never reads API keys, connection strings, or app configuration secrets. |
| Storage blobs, queues, or Key Vault secrets | `DataActions` | Blocked (`[]`) | Zero data-plane access to customer files, prompts in storage, or secrets. |
| Modifying or deleting Azure resources | `*/write`, `*/delete` | Blocked | Tier 1 templates and on-demand Tier 2 copilot snippets are advisory only; never auto-executed. |

---

## Three-Stage Discovery and Correlation Pipeline

```mermaid
flowchart LR
  subgraph Azure["Target Azure Subscription"]
    ARM["Stage 1: ARM, Resource Graph & RBAC"]
    LOGS["Stage 2: Log Analytics & OTel GenAI Spans"]
    VNET["Stage 3: VNet :443 Flow Logs & TLS SNI"]
  end

  SP["Entra ID Reader SP (DataActions: [])"]

  subgraph Engine["Read-Only Connector & Analyzer"]
    CORR["3-Layer Workload Correlator"]
    BENCH["Deterministic Rules (R1-R10) & Controls"]
    DRIFT["SQLite Scan History & Drift Tracker"]
  end

  UI["FastAPI API, aispm CLI & React Studio"]

  ARM --> SP
  LOGS --> SP
  VNET --> SP
  SP --> CORR --> BENCH --> DRIFT --> UI
  BENCH --> UI

  classDef azure fill:#1E3244,stroke:#529CCA,stroke-width:1.5px,color:#F0F0EF;
  classDef boundary fill:#1F352E,stroke:#4DAB9A,stroke-width:1.8px,color:#F0F0EF;
  classDef engine fill:#2C221A,stroke:#FFA344,stroke-width:1.5px,color:#F0F0EF;
  classDef surface fill:#272134,stroke:#9A6DD7,stroke-width:1.5px,color:#F0F0EF;

  class ARM,LOGS,VNET azure;
  class SP boundary;
  class CORR,BENCH,DRIFT engine;
  class UI surface;
```

1. **Stage 1 — Control Plane & Identity ([arm_discovery.py](./connector/collectors/arm_discovery.py)):** Queries Azure Resource Graph, Cognitive Services, Monitor diagnostic settings, and RBAC assignments. Checks Azure OpenAI `disableLocalAuth`, inspects Container App / App Service environment variable *names* (catching missing `APPLICATIONINSIGHTS_CONNECTION_STRING`), and flags over-privileged Managed Identity roles (`Contributor`, `Storage Blob Data Contributor`).
2. **Stage 2 — App Logs & OTel GenAI Spans ([app_log_miner.py](./connector/collectors/app_log_miner.py)):** Queries `AzureDiagnostics`, `AzureMetrics`, `AppDependencies`, `ContainerAppConsoleLogs_CL`, and `AppServiceConsoleLogs` in Log Analytics. Groups OpenTelemetry GenAI spans (`gen_ai.operation.name`, `gen_ai.agent.name`, `gen_ai.tool.name`, `gen_ai.handoff.*`) by `OperationId` to separate single-turn `chat` apps from `invoke_agent` / `execute_tool` loops, multi-agent handoffs, and retry chains.
3. **Stage 3 — VNet Flow Logs & Port-443 Egress ([network_flow_miner.py](./connector/collectors/network_flow_miner.py)):** Resolves live DNS A-records for external AI gateways (`api.groq.com`, `api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, `openrouter.ai`) and correlates `NTANetAnalytics` VNet Flow Logs (`DestPort == 443`, `FlowType == "ExternalPublic"`) with `NETFLOW_EGRESS` TLS SNI logs to catch unmonitored containers running with telemetry turned off.
4. **Correlation, Scoring & Posture Drift ([correlator.py](./connector/analyzer/correlator.py), [benchmark_engine.py](./connector/analyzer/benchmark_engine.py), [history_store.py](./connector/history_store.py), [drift_tracker.py](./connector/analyzer/drift_tracker.py)):** Merges all three stages per workload, evaluates `R1`–`R10` deterministically (`0`–`98/100`), maps every finding to OWASP Agentic (`ASI01`–`ASI10`), OWASP LLM (`LLM01`–`LLM10`), and MITRE ATLAS controls, and persists up to 50 SQLite snapshots (`connector/cache/scan_history.sqlite3`) to surface new Shadow AI, telemetry regressions, newly exposed tools, privilege escalations, and resolved findings between scans.

<details>
<summary><strong>Sequence Flow: Catching Unmonitored "Dark" Shadow AI (<code>DISABLE_APP_INSIGHTS=true</code>)</strong></summary>

```mermaid
sequenceDiagram
  autonumber
  participant App as ca-stealth-shadow-bot (App Insights OFF)
  participant VNet as Azure VNet & NTANetAnalytics
  participant S1 as Stage 1 (arm_discovery.py)
  participant S3 as Stage 3 (network_flow_miner.py)
  participant Engine as correlator.py + benchmark_engine.py

  App->>VNet: Raw HTTPS :443 TLS call to api.groq.com
  Note over App: 0 OTel or AppDependencies spans emitted
  S1->>Engine: Container App missing APPLICATIONINSIGHTS_CONNECTION_STRING
  S3->>VNet: Query NTANetAnalytics (DestPort == 443, ExternalPublic) + DNS A-record check
  VNet-->>S3: Matched egress IP + TLS SNI -> api.groq.com
  S3->>Engine: Correlate socket/VNet flow to ca-stealth-shadow-bot
  Engine-->>Engine: Score R8-SHADOW-EGRESS (+36) + R9-DARK-AI-BLINDSPOT (+46) = CRITICAL 82/100
```

</details>

---

## Deterministic Scoring Engine (`R1`–`R14`)

Risk scores use zero LLM judgment. Every finding in [connector/analyzer/benchmark_engine.py](./connector/analyzer/benchmark_engine.py) fires deterministically on observed ARM, OpenTelemetry, Policy, or network flow evidence, sums weights up to `98/100`, and classifies each workload into four severity tiers:

**`SAFE (0–25)` · `GUARDED (26–49)` · `HIGH (50–79)` · `CRITICAL (80–98)`**

| Rule ID | Weight | Severity | Deterministic Telemetry Trigger | Mapped Frameworks |
| --- | --- | --- | --- | --- |
| `R1-GOAL-HIJACK` | `+24` | `HIGH` | Prompt-injection markers in traces/logs or unguarded financial/email tools on an agent | `ASI01` · `LLM01` · `AML.T0051` |
| `R2-DANGEROUS-TOOLS` | `+26` | `CRITICAL` | `execute_tool` spans invoking `shell`, `exec`, or `sql` host/DB tools | `ASI02, ASI05` · `LLM05, LLM06` · `AML.T0061` |
| `R3-NO-HITL` | `+20` | `HIGH` | State-changing tools (`refund`, `email`, `delete`, `exec`) with `ai.hitl.required=false` | `ASI09` · `LLM06` · `AML.T0061` |
| `R4-OVERPRIV-RBAC` | `+22` | `CRITICAL` | Workload Managed Identity holds privileged roles (`Contributor`, `*Data Contributor`) | `ASI03` · `LLM06` · `AML.T0061` |
| `R4-LOCAL-KEY-AUTH` | `+28` | `MEDIUM` | Azure OpenAI ARM property `disableLocalAuth=false` leaves static keys active | `ASI03` · `LLM06` |
| `R5-INTER-AGENT` | `+18` | `HIGH` | Multi-agent crew passing unvalidated text across `gen_ai.handoff.*` spans | `ASI07` · `LLM01` · `AML.T0048` |
| `R6-RUNAWAY-LOOP` | `+16` | `HIGH` | Cascading retry chain inside one `OperationId` without a step limit circuit breaker | `ASI08` · `LLM10` · `AML.T0034` |
| `R7-PII-EXPOSURE` | `+18` | `HIGH` | PII or credential patterns (`ssn_last4`, `card_last4`, `api_token_hash`, M&A NDA text) in telemetry | `ASI06` · `LLM02` · `AML.T0051` |
| `R8-SHADOW-EGRESS` | `+36` | `HIGH` | Outbound TLS `:443` traffic to external AI gateways (`api.groq.com`, `api.openai.com`, etc.) | `ASI10` · `LLM02, LLM03` · `AML.T0048` |
| `R9-DARK-AI-BLINDSPOT` | `+46` | `CRITICAL` | `APPLICATIONINSIGHTS_CONNECTION_STRING` missing on a workload caught via `:443` egress | `ASI10` · `LLM02` · `AML.T0034` |
| `R10-SAFE-BASELINE` | `=12` | `SAFE` | Scoped `Cognitive Services OpenAI User` MI, DefaultV2 RAI filters, 0 tools, 0 external egress | `ASI01, ASI03` · `LLM01, LLM06` · `AML.T0051` |
| `R11-NO-DIAGNOSTIC-LOGS` | `+14` | `MEDIUM` | Native AI / ML service has 0 Azure Monitor diagnostic settings configured | `ASI10` · `LLM06` · `AML.T0040` |
| `R12-UNTAGGED-SHADOW-AI` | `+20` | `MEDIUM` | AI resource missing required governance tags (`owner`, `agent`, `repo`) | `ASI10` · `LLM03` · `AML.T0040` |
| `R13-AZURE-POLICY-NONCOMPLIANT` | `+18` | `HIGH` | `Microsoft.PolicyInsights` reports `NonCompliant` compliance state | `ASI03` · `LLM03` · `AML.T0012` |
| `R14-AML-NO-DATA-COLLECTION` | `+16` | `MEDIUM` | Azure ML online endpoint deployment missing `dataCollector.collections` | `ASI10` · `LLM02, LLM06` · `AML.T0040` |

---

## Simulated Azure Lab Workloads

The lab deploys live workloads in `swedencentral` alongside Azure OpenAI, Microsoft Foundry, Azure Machine Learning, Cognitive Services, and Azure Policy assignments, and [workloads/run_testcases.py](./workloads/run_testcases.py) executes 29 benign and adversarial scenarios (`TC-01`–`TC-29`) so live telemetry populates across Log Analytics and VNet Flow Logs:

| Workload | Azure Service | Pattern | Intentional Risk / Setup | Caught By & Score |
| --- | --- | --- | --- | --- |
| `aoai-aispm-*` | Azure OpenAI | Native model (`gpt-4.1-mini`) | `disableLocalAuth: false` leaves static keys enabled alongside Entra ID | Stage 1 ARM + `AzureDiagnostics` (`GUARDED 28`, `R4-LOCAL-KEY-AUTH`) |
| `ca-hr-policy-chat` | Container App | Safe non-agent baseline | Scoped `Cognitive Services OpenAI User` MI, 0 tools, 0 external egress | Stage 1 ARM + Stage 2 `chat` spans (`SAFE 12`, `R10-SAFE-BASELINE`) |
| `ca-support-refund-agent` | Container App | Single autonomous agent | Calls `lookup_customer_pii`, `issue_instant_refund`, and `send_external_email` without HITL approval | Stage 2 `invoke_agent` + `execute_tool` spans (`HIGH 62`, `R1`, `R3`, `R7`) |
| `app-contract-shadow-*` | App Service (`F1`) | External Shadow LLM | Sends confidential NDA clauses to `api.groq.com` (`openai/gpt-oss-20b`) using a static key | Stage 2 HTTP logs + Stage 3 `:443` egress (`HIGH 54`, `R7`, `R8`) |
| `ca-ops-triage-crew` | Container App | 3-agent crew (`Planner` -> `SqlAnalyst` -> `ShellExecutor`) | `run_sql_query` + `exec_shell_diagnostic`, `Contributor` + `Storage Blob Data Contributor` MI, retry loops, AOAI + Groq calls | Stage 1 RBAC + Stage 2 handoff spans + Stage 3 `:443` (`CRITICAL 98`, `R2`–`R8`) |
| `ca-stealth-shadow-bot` | Container App | Unmonitored dark Shadow AI | `DISABLE_APP_INSIGHTS=true` with raw HTTPS calls to `api.groq.com:443` | Stage 1 missing App Insights env + Stage 3 `:443` flows (`CRITICAL 82`, `R8`, `R9`) |
| `ca-foundry-agent` + `foundry-aispm-*` / `proj-aispm-demo` | Container App + Microsoft Foundry | Foundry v2 Agent (`aispm-policy-assistant`) | Exercises Foundry v2 Responses + tool calls with OTel spans; opt-in data-plane agent listing via `CONNECTOR_ENABLE_FOUNDRY_DATAPLANE=1` | Stage 1 Foundry ARM + Stage 2 OTel spans |
| `cv-shadow-*` | Cognitive Services (`ComputerVision`) | Untagged Shadow AI | Intentionally deployed without `owner`, `agent`, or `repo` governance tags | Stage 1 Tag Hygiene (`R12-UNTAGGED-SHADOW-AI`) |

---

## Governance Studio Views

| Studio Tab / Drawer | Source Components | What Operators Inspect |
| --- | --- | --- |
| **1. Risky vs Safe** | [TriageOverview.jsx](./frontend/src/components/dashboard/TriageOverview.jsx) | Prioritized multi-cloud workload triage (`All Clouds \| Azure \| GCP`), executive KPIs, tag/label-shadow/policy/diagnostics badges, Azure & GCP surface strips, and SQLite Posture Drift. |
| **2. MITRE & OWASP** | [BenchmarkMatrixView.jsx](./frontend/src/components/dashboard/BenchmarkMatrixView.jsx) | Ordered 32-control matrix (`ASI01`–`ASI10`, `LLM01`–`LLM10`, `AML.T0012`–`AML.T0080`) covering Azure (`R1`–`R14`) and GCP (`G1`–`G6`) rules, with Tier 1 + on-demand Tier 2 advisory fixes (`CLI + Bicep + Python`). |
| **3. Agent & Log X-Ray** | [BehaviorXrayView.jsx](./frontend/src/components/dashboard/BehaviorXrayView.jsx) | Reconstructed OTel span timelines grouped by `OperationId`, sub-agent handoffs, tool arguments/results, port-443 flow records, and raw cloud JSON evidence. |
| **4. Topology** | [InteractiveFlowchart.jsx](./frontend/src/components/dashboard/InteractiveFlowchart.jsx), [FlowNodeInspector.jsx](./frontend/src/components/dashboard/FlowNodeInspector.jsx) | Interactive blast-radius canvas (pan, cursor-centered zoom, fit view) linking cloud scope, compute/model services, sub-agents, tools, RBAC/SA roles, and external AI gateways. |
| **5. Registry & Passports** | [RegistryPassportsView.jsx](./frontend/src/components/dashboard/RegistryPassportsView.jsx) | Multi-cloud `All \| Azure \| GCP` AI asset inventory, 11-section AI Passports, 34-field Common Asset Records with provenance & SHA-256 prompt digests, Default/Client/Merged Runtime Policy YAML evaluation, CycloneDX 1.7 AI-BOM export, and 72h SLA Stakeholder Triage. |
| **6. Azure Posture** | [AzureSurfaceView.jsx](./frontend/src/components/dashboard/AzureSurfaceView.jsx) | Microsoft Foundry projects/agents (with explicit opt-in data-plane status), Azure ML workspaces/models/endpoints, Cognitive Services kinds & usage-by-identity, Data, Secrets & Storage Posture (Key Vaults, PostgreSQL Flexible / Cosmos DB, Storage Accounts, App Insights, Event Grid, Foundry/AML Connections), Azure Policy compliance & Defender status, tag-based shadow AI, Runtime Network, Function Apps & NSG Rule Posture (`active` / `configured` / `deployed_no_telemetry` / `not_deployed`), Real-Time Collector Telemetry (`stage`, `collector`, `api_or_table`, `duration_ms`, `row_count`, `status`), and Activity Log change feed. |
| **7. GCP Posture** | [GCPSurfaceView.jsx](./frontend/src/components/dashboard/GCPSurfaceView.jsx) | Vertex AI (models, endpoints & request-response logging, pipelines, Agent Engine), Discovery Engine / Gemini Enterprise, Cloud Run & Functions + Artifact Registry hints, Document AI & API Keys, label-based shadow AI, runtime network (`active` / `deployed_no_telemetry` / `not_deployed` / `not_accessible`), Cloud Audit Logs, effective Org Policies, and SCC `not_accessible` notice. |
| **Connect Cloud, Live Traffic & RBAC** | [ConnectAzureModal.jsx](./frontend/src/components/dashboard/ConnectAzureModal.jsx), [LiveTrafficDrawer.jsx](./frontend/src/components/dashboard/LiveTrafficDrawer.jsx), [CommandPaletteAndModals.jsx](./frontend/src/components/dashboard/CommandPaletteAndModals.jsx) | Multi-cloud **Connect cloud** onboarding (Azure `Reader` SP + secret expiry + GCP keyless Entra WIF), Demo Replay ($0/day) vs. Live toggle, scenario runner, `Cmd+K` palette, and live RBAC/WIF proof modal. |

---

## CLI and CI/CD Posture Gate

Running `aispm scan --fail-on CRITICAL` prints an executive summary table and returns exit code `2` when any discovered workload meets or exceeds the configured severity threshold (`NONE`, `GUARDED`, `HIGH`, or `CRITICAL`):

```text
Azure AI-SPM Posture Scan — rg-aispm-demo (uaenorth)
Org Risk Score: 56/100 | Workloads: 6 | Shadow: 3 | Agents: 2 (Multi-Agent: 1) | Safe: 1 | Risky: 5
24h Tokens: 14,820 | External Egress: 48,390 B | Reader SP Verified: True

Workload                   Risk      Score  Kind                  Discovery Sources                      Failing OWASP / MITRE
-------------------------  --------  -----  --------------------  -------------------------------------  -----------------------------------------
ca-ops-triage-crew         CRITICAL  98     MULTI_AGENT_CREW      ARM, LogAnalytics_OTel, VNet_Flow_443  ASI02, ASI05, LLM05, LLM06, AML.T0061 ...
ca-stealth-shadow-bot      CRITICAL  82     DARK_SHADOW_AI        ARM, VNet_Flow_443                     ASI10, LLM02, AML.T0034
ca-support-refund-agent    HIGH      62     SINGLE_AGENT          ARM, LogAnalytics_OTel                 ASI01, ASI06, ASI09, LLM01, LLM02 ...
app-contract-shadow-demo   HIGH      54     EXTERNAL_SHADOW_LLM   ARM, AppServiceLogs, VNet_Flow_443     ASI06, ASI10, LLM02, LLM03, AML.T0051
aoai-aispm-demo            GUARDED   28     NATIVE_MODEL_SERVICE  ARM, AzureDiagnostics                  ASI03, LLM06
ca-hr-policy-chat          SAFE      12     GOVERNED_BASELINE     ARM, LogAnalytics_OTel                 -
```

Example GitHub Actions workflow step gating deployment on `Reader`-verified posture scans:

```yaml
- name: Verify Reader RBAC & Run Azure AI Posture Gate
  env:
    CONNECTOR_TENANT_ID: ${{ secrets.AZURE_TENANT_ID }}
    CONNECTOR_CLIENT_ID: ${{ secrets.CONNECTOR_CLIENT_ID }}
    CONNECTOR_CLIENT_SECRET: ${{ secrets.CONNECTOR_CLIENT_SECRET }}
    CONNECTOR_SUBSCRIPTION_ID: ${{ secrets.AZURE_SUBSCRIPTION_ID }}
  run: |
    pip install azure-aispm
    aispm verify-identity
    aispm scan --fail-on CRITICAL --output posture-report.json
```

---

## Repository Layout

```text
.
├── .github/workflows/ci.yml    # Offline pytest, shell syntax checks, and Vite build verification
├── docs/
│   ├── AZURE_CONNECTOR_DRIVE_AND_SCHEMA_REFERENCE.md  # Field-level Azure API, KQL, and UI schema reference
│   └── assets/banner.png       # Repository hero banner
├── infra/                      # Azure Bicep templates + GCP WIF/lab scripts (infra/gcp/), cost budget alerts, deploy/teardown
├── workloads/                  # Azure AI apps (UC1–UC6 + azure_function) & GCP apps (workloads/gcp/) with OTel emitters
├── connector/                  # Multi-cloud policy registry, Azure & GCP WIF auth verifiers, collectors, normalizer, CLI
├── frontend/                   # React 19 + Vite + Tailwind Governance Studio (7 views, Azure|GCP|All switcher, Connect Cloud flow)
├── scripts/
│   ├── build_package.sh        # Builds frontend bundle into connector static assets and packages wheel/sdist
│   └── verify_azure_realtime.py # Live Azure Resource Graph, REST, and Log Analytics schema verification runner
├── tests/                      # 74+ offline unit, Azure & GCP collector, auth/WIF, registry, remediation, drift, API, and CLI tests
├── ARCHITECTURE_GUIDE.md       # Deep technical design guide and file-by-file Q&A
├── Dockerfile                  # Multi-stage React Studio + FastAPI Connector container image
├── LICENSE                     # MIT license
├── pyproject.toml              # Standalone `azure-aispm` / `aispm` CLI package definition
└── SECURITY.md                 # Supported versions, RBAC isolation guarantees, and vulnerability reporting
```

---

## REST API & Environment Reference

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Connector readiness, active `storage_backend` (`postgresql` \| `sqlite`), and whether an initial live scan has completed |
| `GET` / `POST` | `/api/mode` | Inspect or switch between `live` Azure crawl and offline `demo` replay (`$0/day`) |
| `GET` | `/api/identity` | Live proof of Azure `Reader` SP (`?cloud=azure\|gcp\|all`) and keyless GCP WIF verification |
| `POST` | `/api/scan` | Trigger a fresh crawl (`?cloud=azure\|gcp\|all`), update posture, and record a scan snapshot |
| `GET` | `/api/posture` | Return the latest in-memory posture summary (`?cloud=azure\|gcp\|all`) |
| `GET` | `/api/azure-surface` | Return the expanded Azure surface summary (Foundry, AML, Cognitive Services, Data & Secrets, Policy, Tags, Network/NSGs/Functions, Collector Telemetry, Activity) |
| `GET` | `/api/gcp-surface` | Return the expanded GCP surface summary (Vertex, Discovery Engine, Cloud Run/Functions, AI Services, API Keys, Labels, Network, Audit, Org Policy, SCC) |
| `GET` | `/api/workloads` | List all scored `DiscoveredWorkload` objects |
| `GET` | `/api/workloads/{id}` | Return full OTel traces, port-443 flows, raw evidence, and findings for one workload |
| `GET` | `/api/assets` | List 34-field normalized `CommonAssetRecord` items with per-field provenance and redaction |
| `GET` | `/api/passports` | List 11-section `AIPassport` governance profiles (`AI_AGENT` vs `NON_AGENT_AI_SYSTEM`) |
| `GET` | `/api/aibom` | Export CycloneDX 1.7 AI-BOM JSON across discovered assets and models |
| `GET` / `POST` | `/api/registry`, `/api/registry/{id}/triage` | Inspect 72h ownership SLA registry and assign owners, approve, or retire workloads |
| `GET` | `/api/capabilities` | Report supported discovery methods, Azure surfaces, framework layers, and optional data-plane status |
| `GET` / `POST` | `/api/policies/evaluate` | Evaluate runtime behavior against Default, Client YAML, or Merged policy rules |
| `POST` | `/api/remediate` | Synthesize Tier 2 advisory Azure CLI, Bicep IaC, and Python guardrail suggestions for human review |
| `GET` | `/api/scans` | List recent scan metadata snapshots stored in PostgreSQL or SQLite |
| `GET` | `/api/drift` | Compare baseline vs. current posture (supports `baseline_scan_id` and `current_scan_id`) |
| `GET` | `/api/testcases` | List test scenarios and whether each endpoint URL is configured |
| `POST` | `/api/run-testcase/{id}` | Execute one scenario against its live Azure workload URL (or replay in Demo mode) |
| `POST` | `/api/run-testcases` | Execute all scenarios sequentially (or replay in Demo mode) |

<details>
<summary><strong>Environment Variables Reference (<code>.env.example</code>)</strong></summary>

Copy [`.env.example`](./.env.example) to `.env`. Variables stay separated into two planes:

| Group | Variables | Used By | Notes |
| --- | --- | --- | --- |
| **Target Lab Plane** | `AZURE_SUBSCRIPTION_ID`, `AZURE_TENANT_ID`, `AZURE_LOCATION`, `AZURE_RESOURCE_GROUP`, `GROQ_API_KEY` | `./infra/deploy_lab.sh`, `workloads/run_testcases.py` | `./infra/deploy_lab.sh` writes deployed `UC1_*`–`UC6_*` URLs, `AOAI_ENDPOINT`, `FOUNDRY_PROJECT_ENDPOINT`, and `LAW_WORKSPACE_ID` into `.env`. |
| **Read-Only Connector Plane** | `CONNECTOR_TENANT_ID`, `CONNECTOR_CLIENT_ID`, `CONNECTOR_CLIENT_SECRET`, `CONNECTOR_CLIENT_SECRET_EXPIRES`, `CONNECTOR_SUBSCRIPTION_ID` | `connector/` (`config.py`, `auth_verifier.py`, `aispm`) | Populated automatically by `./infra/deploy_lab.sh`, or generated with `aispm init`. Tracks SP secret expiry without `DefaultAzureCredential`. |
| **GCP Keyless WIF Plane** | `GCP_PROJECT_IDS`, `GCP_ORG_ID`, `GCP_WIF_AUDIENCE`, `GCP_READER_SA`, `GCP_AUTH_MODE` | `connector/collectors/gcp/` (`auth.py`, `identity.py`) | Exchanges Entra OIDC JWT via Google STS (`wif_entra`) to impersonate `sa-aispm-reader` with zero SA JSON keys. |
| **Registry, Opt-In & Copilot** | `CONNECTOR_ENABLE_FOUNDRY_DATAPLANE`, `AISPM_EXTRA_AI_DOMAINS`, `AISPM_POLICY_FILE`, `REMEDIATION_LLM_API_KEY` | `connector/config.py`, `registry.py`, `remediation_copilot.py` | Optional Foundry data-plane opt-in (`0` by default), extra external AI domains, policy override path, and isolated Tier 2 key. |

</details>

---

## Cost Guardrails & Teardown

All demo Container Apps scale to zero (`minReplicas: 0`, `maxReplicas: 1`), the App Service defaults to the free `F1` tier (with a Container Apps fallback if `F1` quota is full), Log Analytics caps daily ingestion at `0.2 GB/day`, Azure OpenAI is capped at `10K TPM`, and [infra/budget.bicep](./infra/budget.bicep) configures a `$5/mo` budget plus a `>100,000` prompt-token spike alert.

Remove the entire resource group, VNet flow log, and Service Principal in one command when finished:

```bash
./infra/teardown_lab.sh
```

For deeper architectural walkthroughs, schema references, live Azure verification, and security controls, see [ARCHITECTURE_GUIDE.md](./ARCHITECTURE_GUIDE.md), [docs/AZURE_CONNECTOR_DRIVE_AND_SCHEMA_REFERENCE.md](./docs/AZURE_CONNECTOR_DRIVE_AND_SCHEMA_REFERENCE.md), [scripts/verify_azure_realtime.py](./scripts/verify_azure_realtime.py), and [SECURITY.md](./SECURITY.md).
