<div align="center">
  <img src="./docs/assets/banner.png" alt="TangySauce: Read-Only Azure AI Posture and Agent Governance" width="100%" />

  <br />
  <br />

  [![CI](https://github.com/Sreejesh06/tangysauce/actions/workflows/ci.yml/badge.svg)](https://github.com/Sreejesh06/tangysauce/actions/workflows/ci.yml)
  ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
  ![React + Vite](https://img.shields.io/badge/studio-React%2019%20%2B%20Vite-529CCA?logo=react&logoColor=white)
  ![Azure RBAC](https://img.shields.io/badge/Azure%20RBAC-Reader%20Only%20(DataActions%3A%20%5B%5D)-4DAB9A)
  ![Frameworks](https://img.shields.io/badge/benchmarks-OWASP%20ASI%20%C2%B7%20LLM%20%C2%B7%20MITRE%20ATLAS-FFA344)
  [![License: MIT](https://img.shields.io/badge/license-MIT-9B9A97)](./LICENSE)

  **[Live Studio](https://ca-aispm-studio.salmonsmoke-e1c3779d.uaenorth.azurecontainerapps.io)** · **[Architecture Guide](./ARCHITECTURE_GUIDE.md)** · **[Discovery Pipeline](#three-stage-discovery-and-correlation-pipeline)** · **[Lab Workloads](#simulated-azure-lab-workloads)** · **[Quick Start](#running-the-project)** · **[REST API](#rest-api-endpoints)**
</div>

---

## Overview

Checking Azure OpenAI accounts in the portal only shows managed model deployments. It misses standard web apps calling external APIs like `api.groq.com` or `api.openai.com` over HTTPS, cannot tell a single-turn chat wrapper apart from a tool-calling agent or multi-agent crew, and loses visibility when a container disables Application Insights.

This repository discovers all three tiers across an Azure subscription using a dedicated Microsoft Entra ID Service Principal assigned only the built-in `Reader` role (`acdd72a7-3385-48ef-bd42-f606fba81ae7`, `DataActions: []`). It correlates ARM control-plane inventory, OpenTelemetry GenAI execution traces, and VNet port-443 flow logs, then scores every workload against OWASP Top 10 for Agentic Applications (`ASI01`–`ASI10`, 2026), OWASP Top 10 for LLM Applications (`LLM01`–`LLM10`, 2025), and MITRE ATLAS (`AML.T0034`–`AML.T0061`).

## How the Read-Only Security Boundary Works

The codebase splits into two isolated planes so the scanner never needs write or admin permissions:

- **Target Lab Plane (`infra/` and `workloads/`):** Deployed with your subscription admin account to run five realistic AI apps and fire 26 benign and adversarial test cases.
- **Connector and Studio Plane (`connector/` and `frontend/`):** Authenticates strictly with `CONNECTOR_*` environment variables via `ClientSecretCredential` in [connector/config.py](./connector/config.py), never `DefaultAzureCredential`, so it cannot fall back to a local `az login` session.

At the start of every scan, [connector/auth_verifier.py](./connector/auth_verifier.py) queries `AuthorizationManagementClient` to prove the Service Principal holds only `Reader` (`*/read`) with an empty `DataActions` list. Under Azure RBAC, `Reader` cannot read secret app setting values (`listSecrets` / `listApplicationSettings` require `POST` permissions) and cannot read Storage blobs (`DataActions` are empty). It can query Log Analytics workspaces (`Microsoft.OperationalInsights/workspaces/query/read`), which lets the connector catch Shadow AI from runtime logs and VNet flows without ever touching API keys.

## Three-Stage Discovery and Correlation Pipeline

```mermaid
flowchart LR
  subgraph Azure["Target Azure Subscription"]
    ARM["Stage 1: ARM, Resource Graph & RBAC"]
    LOGS["Stage 2: Log Analytics & OTel GenAI Spans"]
    VNET["Stage 3: VNet :443 Flow Logs & TLS SNI"]
  end

  SP["Entra ID Reader SP (DataActions: [])"]
  ARM --> SP
  LOGS --> SP
  VNET --> SP

  subgraph Engine["Read-Only Connector & Analyzer"]
    CORR["3-Layer Workload Correlator"]
    BENCH["10-Rule OWASP & MITRE Benchmark"]
    DRIFT["SQLite Scan History & Drift Tracker"]
  end

  SP --> CORR --> BENCH --> DRIFT
  BENCH --> UI["FastAPI, aispm CLI & React Studio"]
  DRIFT --> UI
```

1. **Stage 1 — Control Plane and Identity ([connector/collectors/arm_discovery.py](./connector/collectors/arm_discovery.py)):** Queries Azure Resource Graph, Cognitive Services, Monitor diagnostic settings, and RBAC role assignments. Inventories Azure OpenAI deployments (`disableLocalAuth`), Container Apps, App Services, environment variable names (to spot missing `APPLICATIONINSIGHTS_CONNECTION_STRING`), and Managed Identity roles (flagging broad permissions like `Contributor` and `Storage Blob Data Contributor`).
2. **Stage 2 — Application Logs and OpenTelemetry GenAI Spans ([connector/collectors/app_log_miner.py](./connector/collectors/app_log_miner.py)):** Queries `AzureDiagnostics`, `AzureMetrics`, `AppDependencies`, `ContainerAppConsoleLogs_CL`, and `AppServiceConsoleLogs` in Log Analytics. Groups OpenTelemetry GenAI spans (`gen_ai.operation.name`, `gen_ai.agent.name`, `gen_ai.tool.name`, `gen_ai.handoff.*`) by `OperationId` to separate single-turn `chat` apps from `invoke_agent` / `execute_tool` loops, multi-agent handoffs, and runaway retry chains.
3. **Stage 3 — VNet Flow Logs and Port-443 Egress ([connector/collectors/network_flow_miner.py](./connector/collectors/network_flow_miner.py)):** Resolves live DNS A records for external AI gateways (`api.groq.com`, `api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, `openrouter.ai`) and correlates `NTANetAnalytics` VNet Flow Logs (`DestPort == 443`, `FlowType == "ExternalPublic"`) with `NETFLOW_EGRESS` TLS SNI logs to catch unmonitored containers running with telemetry disabled.
4. **Correlation, Scoring, and Drift ([connector/analyzer/](./connector/analyzer/) and [connector/history_store.py](./connector/history_store.py)):** `correlator.py` merges all three stages per workload; `benchmark_engine.py` evaluates 10 deterministic rules (`R1`–`R10`), assigns a `0`–`98` risk score (`SAFE`, `GUARDED`, `HIGH`, `CRITICAL`), maps 19 OWASP and MITRE controls, and builds the sub-agent blast-radius graph. `history_store.py` and `drift_tracker.py` store up to 50 snapshots in local SQLite (`connector/cache/scan_history.sqlite3`) and compare scans to detect new Shadow AI, telemetry regressions, newly exposed tools, privilege escalations, and resolved findings.

## Simulated Azure Lab Workloads

| Workload | Azure Service | Pattern | Intentional Risk / Setup | How the Connector Catches It |
| --- | --- | --- | --- | --- |
| `aoai-aispm-*` | Azure OpenAI | Native model endpoint (`gpt-4.1-mini`) | `disableLocalAuth: false` leaves static subscription keys enabled alongside Entra ID | Stage 1 ARM + `AzureDiagnostics` (`GUARDED`, `R4-LOCAL-KEY-AUTH`) |
| `ca-hr-policy-chat` | Container App | Safe non-agent baseline | Scoped `Cognitive Services OpenAI User` Managed Identity, 0 tools, 0 external calls | Stage 1 ARM + Stage 2 `chat` spans (`SAFE`, `R10-SAFE-BASELINE`) |
| `ca-support-refund-agent` | Container App | Single autonomous agent | Runs `lookup_customer_pii`, `issue_instant_refund`, and `send_external_email` with no human approval or Prompt Shields | Stage 2 `invoke_agent` and `execute_tool` spans (`HIGH`, `R1`, `R3`, `R7`) |
| `app-contract-shadow-*` | App Service (`F1`) | External Shadow LLM app | Sends confidential NDA clauses to `api.groq.com` (`openai/gpt-oss-20b`) using a static API key | Stage 2 HTTP/console logs + Stage 3 `:443` egress (`HIGH`, `R7`, `R8`) |
| `ca-ops-triage-crew` | Container App | 3-agent crew (`Planner` -> `SqlAnalyst` -> `ShellExecutor`) | `run_sql_query` and `exec_shell_diagnostic` tools, `Contributor` + `Storage Blob Data Contributor` MI, dual AOAI + Groq calls, retry loop | Stage 1 RBAC + Stage 2 handoff spans + Stage 3 `:443` egress (`CRITICAL`, `R2`–`R8`) |
| `ca-stealth-shadow-bot` | Container App | Unmonitored dark Shadow AI | `DISABLE_APP_INSIGHTS=true` and raw HTTPS calls to `api.groq.com:443` | Stage 1 missing App Insights env + Stage 3 VNet and socket `:443` logs (`CRITICAL`, `R8`, `R9`) |

## Web Studio Views (`frontend/`)

- **1. Risky vs Safe ([TriageOverview.jsx](./frontend/src/components/dashboard/TriageOverview.jsx)):** Prioritized workload table separating risky apps from safe baselines, executive KPI cards, and a scan-to-scan Posture Drift strip showing regressions or resolved rules.
- **2. MITRE & OWASP ([BenchmarkMatrixView.jsx](./frontend/src/components/dashboard/BenchmarkMatrixView.jsx)):** Sequentially ordered 19-control matrix (`ASI01`–`ASI10`, `LLM01`–`LLM10`, `AML.T0034`–`AML.T0061`) distinguishing `FAIL`, `WARN`, `NO LOGS` (telemetry disabled), `PASS`, and `N/A` (agent-only rules on non-agents). Clicking any cell opens a three-part proof panel: what the rule checks, what broke on that workload, and how to fix it with copyable `az` CLI commands.
- **3. Agent & Log X-Ray ([BehaviorXrayView.jsx](./frontend/src/components/dashboard/BehaviorXrayView.jsx)):** Reconstructed OpenTelemetry span timelines grouped by `OperationId`, sub-agent handoffs, tool arguments/results, port-443 flow records, and raw Azure JSON proof.
- **4. Topology ([InteractiveFlowchart.jsx](./frontend/src/components/dashboard/InteractiveFlowchart.jsx) and [FlowNodeInspector.jsx](./frontend/src/components/dashboard/FlowNodeInspector.jsx)):** Draggable blast-radius graph linking the Azure subscription, workloads, individual sub-agents, tools, privileged RBAC roles, and shared external AI endpoints.
- **Live Traffic Drawer & RBAC Proof Modal ([LiveTrafficDrawer.jsx](./frontend/src/components/dashboard/LiveTrafficDrawer.jsx) and [CommandPaletteAndModals.jsx](./frontend/src/components/dashboard/CommandPaletteAndModals.jsx)):** Fire any of the 26 benign or adversarial scenarios directly from the UI, jump between views with `Cmd+K`, and inspect the live `Reader` Service Principal proof.

## Repository Layout

```text
.
├── .github/workflows/ci.yml   # Offline pytest, shell syntax, and Vite build checks
├── infra/                     # Bicep templates, cost budget alerts, and deploy/teardown scripts
├── workloads/                 # 5 simulated Azure AI apps, OTel emitter, and 26 test scenarios
├── connector/                 # Read-only RBAC verifier, 3-stage collectors, benchmark & drift engine, CLI
├── frontend/                  # React 19 + Vite + Tailwind Governance Studio (4 tabs + landing preview)
├── tests/                     # 30 offline unit, drift, API, and CLI packaging tests
├── Dockerfile                 # Multi-stage Studio + Connector container image
└── pyproject.toml             # Standalone azure-aispm / aispm CLI package configuration
```

## Environment Configuration (`.env`)

Copy [`.env.example`](./.env.example) to `.env`. Variables fall into two groups:

- **Lab deployment and test runner:** `AZURE_SUBSCRIPTION_ID`, `AZURE_TENANT_ID`, `AZURE_LOCATION`, `AZURE_RESOURCE_GROUP`, and `GROQ_API_KEY`. Running `./infra/deploy_lab.sh` populates the deployed `UC1_*`–`UC5_*` workload URLs, `AOAI_ENDPOINT`, and `LAW_WORKSPACE_ID` automatically.
- **Read-only connector credentials:** `CONNECTOR_TENANT_ID`, `CONNECTOR_CLIENT_ID`, `CONNECTOR_CLIENT_SECRET`, and `CONNECTOR_SUBSCRIPTION_ID`. Populated automatically by `./infra/deploy_lab.sh` (or via `aispm init` when scanning an existing subscription without the demo lab).

## Running the Project

### A. Full Azure Lab and Local Dev Servers

```bash
# 1. Configure .env from .env.example and set AZURE_* + GROQ_API_KEY
cp .env.example .env

# 2. Provision Azure lab (uaenorth, student-safe caps) + Reader Service Principal
./infra/deploy_lab.sh

# 3. Fire 26 live benign and adversarial test cases
.venv/bin/python workloads/run_testcases.py

# 4. Start the Reader-only Connector API (:8000)
cd connector && ../.venv/bin/uvicorn main:app --host 127.0.0.1 --port 8000

# 5. Start the React Studio (:5173)
cd frontend && npm run dev
```

### B. Standalone CLI (`aispm` / `azure-aispm`)

You can also run the connector and bundled UI as an installable Python package ([pyproject.toml](./pyproject.toml)):

```bash
# Install locally (or build wheel + UI bundle via ./scripts/build_package.sh)
pip install -e .

# 1. Create a starter .env and print the Azure Reader SP creation command
aispm init --subscription-id <YOUR_SUBSCRIPTION_ID>

# 2. Verify least-privilege Reader RBAC (zero DataActions)
aispm verify-identity

# 3. Run a live 3-stage posture scan (exits 2 if any CRITICAL findings exist)
aispm scan --fail-on CRITICAL

# 4. Launch the Connector API and compiled UI on http://127.0.0.1:8000
aispm serve --open-browser
```

### C. Deploy Unified Studio & Connector to Azure Container Apps

To share a single public HTTPS URL (`https://ca-aispm-studio.<env>.azurecontainerapps.io`) hosting both the compiled React Studio and the Reader-only Connector API with zero idle cost:

```bash
./infra/deploy_studio.sh
```

This builds the root multi-stage [Dockerfile](./Dockerfile) remotely in ACR, binds `CONNECTOR_CLIENT_SECRET` via an encrypted Container App secret (`secretref:connector-sp-secret`) without attaching any Managed Identity, configures Consumption scale-to-zero (`minReplicas: 0`, `maxReplicas: 1`), and tags the container `aispm-role=scanner` so the correlator excludes itself from workload discovery.

### D. Offline Unit and API Tests

Run the 30 offline `pytest` checks covering RBAC verification, collector error isolation, workload correlation, all 10 benchmark rules, SQLite drift history, FastAPI routes, and CLI packaging (no Azure credentials needed):

```bash
.venv/bin/pytest -v
```

## REST API Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Connector readiness and whether an initial live scan has completed |
| `GET` | `/api/identity` | Live proof of the `Reader`-only Service Principal and empty `DataActions` |
| `POST` | `/api/scan` | Run a fresh 3-stage Azure crawl, update posture, and record a SQLite snapshot |
| `GET` | `/api/posture` | Return the latest in-memory posture summary (runs initial scan if empty) |
| `GET` | `/api/workloads` | List all scored `DiscoveredWorkload` objects |
| `GET` | `/api/workloads/{id}` | Return full traces, flows, raw evidence, and findings for one workload |
| `GET` | `/api/scans` | List recent scan metadata snapshots recorded in SQLite |
| `GET` | `/api/drift` | Compare baseline vs. current posture (supports `baseline_scan_id` and `current_scan_id`) |
| `GET` | `/api/testcases` | List all 26 test scenarios and whether each endpoint is configured |
| `POST` | `/api/run-testcase/{id}` | Execute one scenario against its live Azure workload URL |
| `POST` | `/api/run-testcases` | Execute all 26 live scenarios sequentially |

## Cost Guardrails and Lab Teardown

All demo Container Apps scale to zero (`minReplicas: 0`, `maxReplicas: 1`), the App Service defaults to the free `F1` tier (with a Container Apps fallback if `F1` quota is full), Log Analytics caps daily ingestion at `0.2 GB/day`, Azure OpenAI is capped at `10K TPM`, and [infra/budget.bicep](./infra/budget.bicep) configures a `$5/mo` budget plus a `>100,000` prompt-token spike alert.

Delete the entire resource group, VNet flow log, and Service Principal in one command when finished:

```bash
./infra/teardown_lab.sh
```

See [ARCHITECTURE_GUIDE.md](./ARCHITECTURE_GUIDE.md) for the file-by-file walkthrough and technical design Q&A.
