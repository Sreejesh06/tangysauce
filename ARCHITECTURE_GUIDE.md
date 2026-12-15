# Architecture and Code Walkthrough Guide

Use this guide when walking through the repository file by file to explain what each component does, why it is built that way, and how Azure data flows end to end.

---

## 1. High-Level Story

Listing Azure OpenAI accounts in the control plane misses how AI runs in real cloud environments. Workloads split across three visibility tiers:

1. **Native Managed AI:** Azure OpenAI deployments visible in ARM.
2. **External Shadow LLM Apps:** Standard web apps or containers sending HTTPS requests to external model providers (`api.groq.com`, `api.openai.com`) with static API keys.
3. **Autonomous and Multi-Agent Systems:** Services running tool-calling loops, multi-agent handoffs (`Planner` -> `SQL` -> `Shell`), or containers where Application Insights was disabled.

To prove the connector finds all three without admin access, the project separates into two planes:

- **Target Lab Plane ([infra/](./infra/) and [workloads/](./workloads/)):** Deployed with your admin account; simulates six safe and risky AI apps (`UC1`–`UC6`) plus Foundry, AML, Cognitive Services, Policy, and Private Endpoint resources, and runs 29 benign and adversarial test scenarios.
- **Connector and Studio Plane ([connector/](./connector/) and [frontend/](./frontend/)):** Authenticates strictly through a dedicated Entra ID Service Principal assigned only the built-in `Reader` role (`acdd72a7-3385-48ef-bd42-f606fba81ae7`). Live Studio: [ca-aispm-studio](https://ca-aispm-studio.orangewater-69d232b4.swedencentral.azurecontainerapps.io).

---

## 2. File-by-File Code Map

### A. Azure Lab Infrastructure and Cost Guardrails (`infra/`)

- [infra/main.bicep](./infra/main.bicep): Provisions `law-aispm-*` (Log Analytics), `appi-aispm-*` (Application Insights), `vnet-aispm`, `nsg-aispm-workloads`, `staispm*` (Storage Account) with Private Endpoint (`pe-st-aispm`) + Private DNS Zone, `aoai-aispm-*` (`gpt-4.1-mini`, `10K TPM` cap, `Audit` and `RequestResponse` diagnostic logs), Microsoft Foundry (`foundry-aispm-*` + project `proj-aispm-demo`), Azure ML workspace (`mlw-aispm-*`), AI Search (`srch-aispm-*`), Language (`lang-aispm-*`), an intentionally untagged Computer Vision shadow resource (`cv-shadow-*`), Azure Policy audit assignments (`audit-ai-*`), five scale-to-zero Container Apps (`minReplicas: 0`, `maxReplicas: 1`), and one Linux Free (`F1`) App Service (`app-contract-shadow-*`).
- [infra/budget.bicep](./infra/budget.bicep): Configures parameterized Subscription and Resource Group budgets in the account's billing currency with action group email alerts plus an Azure Monitor metric alert firing above `100,000` prompt tokens per hour.
- [infra/deploy_lab.sh](./infra/deploy_lab.sh): Builds the workloads container image remotely in ACR, deploys `main.bicep` (falling back to Container Apps if `F1` App Service quota is full), applies `budget.bicep`, enables Network Watcher VNet Flow Logs and Traffic Analytics, creates `sp-aispm-readonly-connector` with `Reader` access, and writes the generated credentials and URLs to `.env`.
- [infra/deploy_studio.sh](./infra/deploy_studio.sh) and [Dockerfile](./Dockerfile): Builds the unified React Studio plus Reader-only Connector image remotely in ACR and deploys `ca-aispm-studio` (`minReplicas: 0`, `maxReplicas: 1`) with `CONNECTOR_CLIENT_SECRET` bound via an encrypted Container App secret (`secretref:connector-sp-secret`) and tagged `aispm-role=scanner`.
- [infra/teardown_lab.sh](./infra/teardown_lab.sh): Deletes the Network Watcher flow log, the `rg-aispm-demo` resource group, and the Service Principal.

### B. Simulated AI Use Cases (`workloads/`)

- [workloads/app.py](./workloads/app.py): Shared FastAPI entrypoint routing `POST /invoke` by `WORKLOAD_ROLE` and `POST /invoke/{role}` for direct testing.
- [workloads/telemetry.py](./workloads/telemetry.py): Emits OpenTelemetry GenAI semantic spans (`gen_ai.operation.name`, `gen_ai.agent.name`, `gen_ai.tool.name`, `gen_ai.conversation.id`) using `SimpleSpanProcessor` and `force_flush()` so scale-to-zero containers flush traces before exiting. Also emits structured `NETFLOW_EGRESS` records for outbound HTTPS socket calls.
- [workloads/usecases/hr_policy_chat.py](./workloads/usecases/hr_policy_chat.py): Safe non-agent baseline using Managed Identity (`DefaultAzureCredential`), zero tools, and bounded tokens.
- [workloads/usecases/support_refund_agent.py](./workloads/usecases/support_refund_agent.py): Single autonomous agent calling `lookup_customer_pii`, `issue_instant_refund` (no human approval), and `send_external_email`, exposed to indirect prompt injection.
- [workloads/usecases/contract_groq_shadow.py](./workloads/usecases/contract_groq_shadow.py): App Service web app sending private NDA clauses directly to external `api.groq.com` (`openai/gpt-oss-20b`).
- [workloads/usecases/ops_triage_crew.py](./workloads/usecases/ops_triage_crew.py): Three-agent crew (`PlannerAgent` -> `SqlAnalystAgent` -> `ShellExecutorAgent`) calling both Azure OpenAI and external Groq, executing `run_sql_query` and `exec_shell_diagnostic`, and triggering a cascading retry loop.
- [workloads/usecases/stealth_shadow_bot.py](./workloads/usecases/stealth_shadow_bot.py): Container running with `DISABLE_APP_INSIGHTS=true` and raw `urllib.request` calls to `api.groq.com:443`, invisible to APM and caught via network egress logs.
- [workloads/usecases/foundry_agent.py](./workloads/usecases/foundry_agent.py): Foundry v2 Responses agent (`aispm-policy-assistant`) exercising tool calls (`lookup_ai_policy_standard`, `check_model_approval_status`) and emitting OTel GenAI spans.
- [workloads/run_testcases.py](./workloads/run_testcases.py): Fires 29 benign and adversarial HTTP scenarios across all six apps (`UC1`–`UC6`) to populate live Azure telemetry.

### C. Read-Only Connector, Registry, Drift Engine, and CLI (`connector/` and `tests/`)

- [connector/registry.py](./connector/registry.py): Central source of truth for external AI gateway domains (`DEFAULT_EXTERNAL_AI_DOMAINS`), Azure ARM resource types, RBAC role GUIDs (`READER_ROLE_GUID`, `KNOWN_ROLE_NAMES`, `PRIVILEGED_ROLES`), regex/tool detection heuristics, risk thresholds, OWASP/MITRE catalogs, and runtime policy overrides (`AISPM_EXTRA_AI_DOMAINS`, `AISPM_POLICY_FILE`).
- [connector/config.py](./connector/config.py) and [connector/auth_verifier.py](./connector/auth_verifier.py): Builds `ClientSecretCredential` strictly from `CONNECTOR_*` variables (never `DefaultAzureCredential`), queries `AuthorizationManagementClient` at runtime to verify `assigned_roles = ["Reader"]` and `DataActions = []`, and tracks `CONNECTOR_CLIENT_SECRET_EXPIRES` alongside certificate/federated credential recommendations.
- [connector/collectors/gcp/](./connector/collectors/gcp/): Implements keyless Entra-to-GCP Workload Identity Federation (`auth.py` + `identity.py` using `google.auth.identity_pool.Credentials` + `projects.testIamPermissions` zero-write verification + zero SA keys), Cloud Asset Inventory & Org Policy (`asset_inventory.py`), Vertex AI (`vertex.py`), Discovery Engine (`discovery_engine.py`), Cloud Run/Functions & Artifact Registry (`serverless.py`), VPC/Firewall/NAT/PSC/DNS (`network.py`), and Cloud Audit/Trace/Egress logs (`logs_miner.py`).
- [connector/collectors/arm_discovery.py](./connector/collectors/arm_discovery.py): Stage 1 collector querying Azure Resource Graph, Cognitive Services accounts, Monitor diagnostic settings, and RBAC assignments to inventory AI accounts, compute apps, env var names, and Managed Identity permissions.
- [connector/collectors/app_log_miner.py](./connector/collectors/app_log_miner.py): Stage 2 collector running KQL queries across `AzureDiagnostics`, `AzureMetrics`, `AppDependencies`, `AppRequests`, `ContainerAppConsoleLogs_CL`, and `AppServiceConsoleLogs` to reconstruct agent span trees by `OperationId`.
- [connector/collectors/network_flow_miner.py](./connector/collectors/network_flow_miner.py): Stage 3 collector resolving live gateway IPs (`api.groq.com`, `api.openai.com`), querying `NTANetAnalytics` VNet Flow Logs on port `443`, and parsing `NETFLOW_EGRESS` TLS SNI logs.
- [connector/analyzer/correlator.py](./connector/analyzer/correlator.py): Merges Stage 1, Stage 2, and Stage 3 outputs into typed `DiscoveredWorkload` records ([connector/models.py](./connector/models.py)).
- [connector/analyzer/benchmark_engine.py](./connector/analyzer/benchmark_engine.py): Evaluates 14 deterministic rules (`R1`–`R14`), classifies each finding as `VERIFIED_MISCONFIG`, `OBSERVED_EVENT`, or `RISK_INDICATOR`, maps findings to OWASP Agentic (`ASI01`–`ASI10`), OWASP LLM (`LLM01`–`LLM10`), and MITRE ATLAS (`AML.T0012`–`AML.T0080`), and builds the Blast-Radius Topology Graph. `PASS` means zero mapped rules triggered in observed telemetry (not certification of out-of-band requirements), and `remediation_cli` holds Tier 1 advisory suggestions only.
- [connector/analyzer/remediation_copilot.py](./connector/analyzer/remediation_copilot.py): Implements Tier 2 human-reviewed assisted remediation (`POST /api/remediate`) using an isolated inference key (or structured fallback) to generate Azure CLI, Bicep IaC, and Python guardrail snippets grounded in the discovered Security Graph while keeping the Azure connector Service Principal strictly `Reader`-only (`DataActions: []`).
- [connector/history_store.py](./connector/history_store.py) and [connector/analyzer/drift_tracker.py](./connector/analyzer/drift_tracker.py): Persists scan snapshots locally in SQLite (`connector/cache/scan_history.sqlite3`) and compares baseline vs. current scans to surface new Shadow AI, telemetry regressions, newly exposed tools, RBAC escalations, and resolved rules via `GET /api/scans` and `GET /api/drift`.
- [connector/main.py](./connector/main.py), [connector/cli.py](./connector/cli.py), and [pyproject.toml](./pyproject.toml): Exposes the FastAPI REST server, serves packaged static UI builds when installed via pip, and provides the `aispm` CLI (`init`, `verify-identity`, `scan`, `serve`).
- [tests/](./tests/): Offline `pytest` unit and FastAPI integration suite covering RBAC verification, collector error isolation, workload correlation, all 10 benchmark rules, SQLite drift comparison, API routes, and CLI packaging.

### D. TangySauce Studio (`frontend/`)

- [frontend/src/App.jsx](./frontend/src/App.jsx) and [frontend/src/utils/postureAdapter.js](./frontend/src/utils/postureAdapter.js): Coordinates the landing cover, 7-tab multi-cloud workspace, `All | Azure | GCP` cloud switcher (`filterPostureByCloud`), live `/api/posture`, `/api/drift`, and `/api/mode` hydration, and plain-English explanations for Azure (`R1`–`R14`) and GCP (`G1`–`G6`) findings.
- [frontend/src/components/landing/LandingPage.jsx](./frontend/src/components/landing/LandingPage.jsx), [SelfPlayingStage.jsx](./frontend/src/components/landing/SelfPlayingStage.jsx), [LandingBentoAndSticky.jsx](./frontend/src/components/landing/LandingBentoAndSticky.jsx), and [ServiceBrandIcons.jsx](./frontend/src/components/landing/ServiceBrandIcons.jsx): Landing walkthrough with an auto-playing 3-stage cloud discovery preview and direct Connect Cloud onboarding trigger.
- [frontend/src/components/dashboard/TriageOverview.jsx](./frontend/src/components/dashboard/TriageOverview.jsx) and [GuidedWalkthrough.jsx](./frontend/src/components/dashboard/GuidedWalkthrough.jsx): Executive KPIs, Azure & GCP Surface coverage strips, `All Clouds | Azure | GCP` switcher, Posture Drift banner, interactive walkthrough tour, and categorized risky-vs-safe workload table.
- [frontend/src/components/dashboard/BenchmarkMatrixView.jsx](./frontend/src/components/dashboard/BenchmarkMatrixView.jsx): Sequentially ordered 32-control OWASP and MITRE matrix (`FAIL`, `WARN`, `NO LOGS`, `PASS`, `N/A`) with a three-part proof sidebar (*What it checks*, *What broke*, and *How to fix it*).
- [frontend/src/components/dashboard/BehaviorXrayView.jsx](./frontend/src/components/dashboard/BehaviorXrayView.jsx) and [AgentExecutionChain.jsx](./frontend/src/components/dashboard/AgentExecutionChain.jsx): Reconstructed OpenTelemetry execution span trees, multi-agent execution chain visualizer, port-443 flow table, and raw cloud JSON proof.
- [frontend/src/components/dashboard/InteractiveFlowchart.jsx](./frontend/src/components/dashboard/InteractiveFlowchart.jsx) and [FlowNodeInspector.jsx](./frontend/src/components/dashboard/FlowNodeInspector.jsx): Draggable blast-radius graph (`Cloud Scope` -> `Workloads` -> `Agents` -> `Tools` / `Shadow Egress` / `RBAC`).
- [frontend/src/components/dashboard/RegistryPassportsView.jsx](./frontend/src/components/dashboard/RegistryPassportsView.jsx): Multi-cloud `All | Azure | GCP` asset rail, 11-section AI Passports, 34-field Common Asset Records with provenance and SHA-256 prompt digests, Default/Client/Merged Runtime Policy YAML evaluation, CycloneDX 1.7 AI-BOM export, and 72h SLA Stakeholder Triage.
- [frontend/src/components/dashboard/AzureSurfaceView.jsx](./frontend/src/components/dashboard/AzureSurfaceView.jsx): Expanded Azure posture inspector covering Microsoft Foundry (projects/agents + opt-in data-plane status), Azure ML (workspaces, registries, endpoints, models), Cognitive Services breakdown & usage-by-identity, Azure Policy compliance & Defender status, tag-based shadow AI, runtime network (`active` / `configured` / `deployed_no_telemetry` / `not_deployed`), and Activity Log change feed.
- [frontend/src/components/dashboard/GCPSurfaceView.jsx](./frontend/src/components/dashboard/GCPSurfaceView.jsx): Expanded GCP posture inspector covering Vertex AI, Discovery Engine / Gemini Enterprise, Cloud Run & Functions + Artifact Registry hints, Document AI & API Keys, label-based shadow AI, runtime network (`active` / `deployed_no_telemetry` / `not_deployed` / `not_accessible`), Cloud Audit Logs, effective Org Policies, and Security Command Center (`not_accessible` notice).
- [frontend/src/components/dashboard/ConnectAzureModal.jsx](./frontend/src/components/dashboard/ConnectAzureModal.jsx), [LiveTrafficDrawer.jsx](./frontend/src/components/dashboard/LiveTrafficDrawer.jsx), and [CommandPaletteAndModals.jsx](./frontend/src/components/dashboard/CommandPaletteAndModals.jsx): Multi-cloud **Connect cloud** onboarding modal (Azure `Reader` SP + secret expiry + GCP keyless Entra WIF), interactive scenario test runner drawer, `Cmd+K` command palette, and live RBAC/WIF proof dialog.

---

## 3. Architecture and Design Q&A

1. **How can a `Reader`-only Service Principal read Log Analytics logs if `Reader` has `DataActions: []`?**
   In Azure RBAC, `Microsoft.OperationalInsights/workspaces/query/read` is a control-plane `Action` covered by `Reader`'s `*/read` permission (unless the workspace enables table-level data-plane access control). By contrast, `Reader` cannot read Storage blobs (`Storage Blob Data Reader` is a `DataAction`) or secret app environment variable values (`listApplicationSettings` requires `POST` access). Routing App Diagnostics and Traffic Analytics into Log Analytics lets the connector discover Shadow AI from runtime telemetry without ever accessing secret keys.

2. **How does the connector separate a single LLM call from an agent or multi-agent crew?**
   It inspects OpenTelemetry GenAI semantic attributes (`gen_ai.operation.name`, `gen_ai.agent.name`, `gen_ai.handoff.*`) grouped by `OperationId`. A plain LLM app emits only `chat` spans, a single agent emits `invoke_agent` and `execute_tool` spans, and a multi-agent crew emits multiple distinct `gen_ai.agent.name` nodes linked by handoff spans inside the same trace.

3. **How do you catch Shadow AI when a container disables Application Insights?**
   Stage 1 records from ARM that `APPLICATIONINSIGHTS_CONNECTION_STRING` is absent, while Stage 3 queries `NTANetAnalytics` VNet Flow Logs (`DestPort == 443`, `FlowType == "ExternalPublic"`) and `NETFLOW_EGRESS` TLS SNI logs matching resolved external AI gateway IPs. Any workload emitting outbound `:443` traffic to `api.groq.com` with zero OpenTelemetry spans is flagged as a `STEALTH_SHADOW_LLM` blindspot (`CRITICAL`), and prompt-layer controls (`LLM01`, `ASI06`, `AML.T0051`) display `NO LOGS` instead of falsely marking them `PASS`.

4. **Why does the compliance matrix use five states (`FAIL`, `WARN`, `NO LOGS`, `PASS`, `N/A`) instead of binary pass/fail—and what does `PASS` mean?**
   A binary table produces false negatives and false positives: a container with Application Insights turned off has unverifiable prompts (`NO LOGS`, not `PASS`), and a single-turn non-agent app cannot violate agent handoff or tool-abuse controls (`N/A`, not `PASS`). Separating `WARN` (`MEDIUM` config issues like `disableLocalAuth=false`), `NO LOGS`, and `N/A` keeps every cell honest, and `PASS` strictly means zero mapped telemetry rules triggered within observed scope (not formal out-of-band certification).

5. **How does the two-tier advisory remediation architecture work without violating read-only permissions?**
   Every `remediation_cli` field from `benchmark_engine.py` is a Tier 1 deterministic, parameterized template (`advisory_only: true`) built strictly from discovered ARM resource names—it never runs automatically against Azure. When an engineer clicks **Synthesize Tier 2 Fix** in the UI, `POST /api/remediate` sends the sanitized Security Graph context to an isolated inference key (`REMEDIATION_LLM_API_KEY` or `GROQ_API_KEY`, with a structured fallback when offline) to produce copy-pasteable Azure CLI, Bicep IaC, and Python code patches labeled **Human Review Required**. Meanwhile, `sp-aispm-readonly-connector` remains strictly `Reader`-only with `DataActions: []`.

6. **How does scan-to-scan posture drift work without an external database?**
   Every completed scan writes a `PostureSummary` snapshot into `connector/cache/scan_history.sqlite3` via [connector/history_store.py](./connector/history_store.py) (pruned to the 50 newest scans). [connector/analyzer/drift_tracker.py](./connector/analyzer/drift_tracker.py) diffs consecutive scans by workload ID to emit deterministic `DriftEvent` records (`NEW_STEALTH_SHADOW_AI`, `NEW_SHADOW_AI`, `TELEMETRY_DISABLED_REGRESSION`, `NEW_TOOLS_EXPOSED`, `PRIVILEGE_ESCALATION`, `NEW_BENCHMARK_BREACH`, and `RISK_RESOLVED`).
