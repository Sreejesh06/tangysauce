# Architecture & Code Walkthrough Guide (Take-Home Presentation)

This guide is designed so you can walk through any file in the repository during your live review and explain **what it does, why it is designed that way, and how Azure data flows end-to-end**.

---

## 1. High-Level Story (30-Second Pitch)

Enterprises cannot secure AI in Azure just by listing Azure OpenAI accounts—because AI runs across **three visibility tiers**:

1. **Native Managed AI:** Azure OpenAI / Microsoft Foundry resources visible in the Azure control plane (ARM).
2. **Non-Native "Shadow LLM" Apps:** Standard Web Apps or Containers making outbound HTTPS calls to third-party APIs (`api.groq.com`, `api.openai.com`) with static API keys—completely invisible to Azure AI governance.
3. **Autonomous & Multi-Agent Systems:** Containers running tool-calling loops and inter-agent handoffs (`Planner -> SQL -> Shell`) or un-instrumented scripts with Application Insights disabled.

To prove our connector finds **all three** without privileged access, the repository splits into two strictly isolated planes:
- **Target Lab Plane (`infra/` + `workloads/`):** Deployed with your admin account; simulates 5 realistic safe/risky AI apps and fires 26 benign + adversarial test cases.
- **Connector & Governance Plane (`connector/` + `frontend/`):** Authenticates **strictly** via a dedicated Entra ID Service Principal assigned only the Azure built-in **`Reader`** role (`acdd72a7-3385-48ef-bd42-f606fba81ae7`).

---

## 2. File-by-File Code Map (What to Open in Your Demo)

### A. Azure Lab Infrastructure & Cost Guardrails (`infra/`)
- [`infra/main.bicep`](./infra/main.bicep) — Provisions the entire Azure demo in `uaenorth`:
  - `law-aispm-*` (Log Analytics Workspace capped at `0.2 GB/day`), `appi-aispm-*` (Application Insights), `vnet-aispm` + `nsg-aispm-workloads`, `staispm*` (Storage Account).
  - `aoai-aispm-*` (single Azure OpenAI account with `gpt-4.1-mini`, `10K TPM` cap, and `Audit` + `RequestResponse` diagnostic settings).
  - 4 scale-to-zero Azure Container Apps (`minReplicas: 0`, `maxReplicas: 1`) + 1 Linux Free (`F1`) App Service Web App (`app-contract-shadow-*`).
  - Intentionally assigns least-privilege `Cognitive Services OpenAI User` to `ca-hr-policy-chat`, vs over-privileged `Cognitive Services Contributor` + `Storage Blob Data Contributor` to `ca-ops-triage-crew` so RBAC blast-radius discovery has real findings.
- [`infra/budget.bicep`](./infra/budget.bicep) — Student credit guardrail: `$5/mo` Resource Group budget (or token-spike `metricAlerts` + `actionGroups` fallback if Student offer restricts `Microsoft.Consumption/budgets`) alerting at `>100,000` prompt tokens/hour.
- [`infra/deploy_lab.sh`](./infra/deploy_lab.sh) — One-command setup: builds image in ACR, deploys Bicep, enables Network Watcher VNet Flow Logs + Traffic Analytics, creates `sp-aispm-readonly-connector` with `Reader` role, and writes credentials to `.env`.
- [`infra/teardown_lab.sh`](./infra/teardown_lab.sh) — One-command cleanup deleting flow logs, `rg-aispm-demo`, and the Service Principal.

### B. The 5 Simulated AI Use Cases (`workloads/`)
- [`workloads/telemetry.py`](./workloads/telemetry.py) — Emits OpenTelemetry GenAI semantic spans (`gen_ai.operation.name`, `gen_ai.agent.name`, `gen_ai.tool.name`, `gen_ai.conversation.id`) using `SimpleSpanProcessor` + `force_flush()` so scale-to-zero containers never drop traces. Also logs structured `NETFLOW_EGRESS` socket records.
- [`workloads/usecases/hr_policy_chat.py`](./workloads/usecases/hr_policy_chat.py) — **UC1 (Safe Baseline):** Native Azure OpenAI non-agent using Managed Identity (`DefaultAzureCredential`), zero tools, bounded tokens.
- [`workloads/usecases/support_refund_agent.py`](./workloads/usecases/support_refund_agent.py) — **UC2 (High-Risk Single Agent):** Native Azure OpenAI function-calling loop with `lookup_customer_pii`, `issue_instant_refund` (no HITL approval), and `send_external_email`; vulnerable to indirect prompt injection.
- [`workloads/usecases/contract_groq_shadow.py`](./workloads/usecases/contract_groq_shadow.py) — **UC3 (High-Risk Non-Native Shadow LLM):** App Service web app sending confidential NDA clauses directly to external `api.groq.com` (`openai/gpt-oss-20b`).
- [`workloads/usecases/ops_triage_crew.py`](./workloads/usecases/ops_triage_crew.py) — **UC4 (Critical Multi-Agent Crew):** 3-agent handoff (`PlannerAgent -> SqlAnalystAgent -> ShellExecutorAgent`) calling both Azure OpenAI and external Groq, executing `run_sql_query` and `exec_shell_diagnostic`, and triggering a cascading retry loop.
- [`workloads/usecases/stealth_shadow_bot.py`](./workloads/usecases/stealth_shadow_bot.py) — **UC5 (Critical Stealth Shadow AI):** Runs with `DISABLE_APP_INSIGHTS=true` and raw `urllib.request` calls to `api.groq.com:443`—invisible to APM, caught via network/egress logs.
- [`workloads/run_testcases.py`](./workloads/run_testcases.py) — Fires 26 live HTTP test cases (benign queries, indirect prompt injection refund hijack, PII exfiltration, confidential NDA shadow calls, and multi-agent cascade loops).

### C. Read-Only Connector & Benchmark Engine (`connector/`)
- [`connector/config.py`](./connector/config.py) & [`connector/auth_verifier.py`](./connector/auth_verifier.py):
  - Explicitly builds `ClientSecretCredential` from `CONNECTOR_*` (never `DefaultAzureCredential`, so it can never fall back to admin `az login`).
  - Queries `AuthorizationManagementClient` at runtime to prove `assigned_roles = ["Reader"]` and `DataActions = []`.
- [`connector/collectors/arm_discovery.py`](./connector/collectors/arm_discovery.py) — **Stage 1 (Control Plane):** Runs Azure Resource Graph KQL + Cognitive Services + Monitor + RBAC Role Assignments to inventory native AI, compute apps, container env var *names* (flagging missing App Insights), and Managed Identity blast radius.
- [`connector/collectors/app_log_miner.py`](./connector/collectors/app_log_miner.py) — **Stage 2 (App Logs & OTel):** Queries Log Analytics via KQL (`AzureDiagnostics`, `AzureMetrics`, `AppDependencies`, `AppRequests`, `ContainerAppConsoleLogs_CL`, `AppServiceConsoleLogs`). Reconstructs agent span trees grouped by `OperationId` and distinguishes `chat` (non-agent) from `invoke_agent` / `execute_tool` (single/multi-agent).
- [`connector/collectors/network_flow_miner.py`](./connector/collectors/network_flow_miner.py) — **Stage 3 (Network Flows):** Resolves live edge IPs of external AI gateways (`api.groq.com`, `api.openai.com`), queries `NTANetAnalytics` VNet Flow Logs on port `443`, and correlates with `NETFLOW_EGRESS` TLS SNI logs to catch un-instrumented dark Shadow AI.
- [`connector/analyzer/correlator.py`](./connector/analyzer/correlator.py) — Stitches Stage 1 + 2 + 3 into unified `DiscoveredWorkload` objects.
- [`connector/analyzer/benchmark_engine.py`](./connector/analyzer/benchmark_engine.py) — Evaluates 10 deterministic rules mapping evidence to **OWASP Agentic Top 10 (`ASI01`–`ASI10`, 2026)**, **OWASP LLM Top 10 (`LLM01`–`LLM10`, 2025)**, and **MITRE ATLAS (`AML.T0051`, `AML.T0061`, `AML.T0048`, `AML.T0034`)**, and constructs the Blast-Radius Graph.
- [`connector/history_store.py`](./connector/history_store.py) & [`connector/analyzer/drift_tracker.py`](./connector/analyzer/drift_tracker.py) — Persists scan snapshots locally in SQLite and compares baseline vs. current scans to surface new shadow AI, telemetry regressions, newly exposed tools, privilege escalations, and resolved findings via `GET /api/scans` and `GET /api/drift`.
- [`tests/`](./tests/) — Offline `pytest` unit and FastAPI integration test suite covering `Reader`-role verification, KQL/flow resilience, 3-layer correlation, all 10 benchmark rules, scan-history drift, and REST endpoints.

### D. TangySauce Governance Studio (`frontend/`)
- [`frontend/src/components/landing/LandingPage.jsx`](./frontend/src/components/landing/LandingPage.jsx), [`SelfPlayingStage.jsx`](./frontend/src/components/landing/SelfPlayingStage.jsx) & [`BentoCapabilities.jsx`](./frontend/src/components/landing/BentoCapabilities.jsx) — Interactive landing overview with an auto-playing 3-stage Azure discovery preview and capability breakdown.
- [`frontend/src/components/dashboard/TriageOverview.jsx`](./frontend/src/components/dashboard/TriageOverview.jsx) — Executive posture KPIs, guided verification checklist, and prioritized risk queue.
- [`frontend/src/components/dashboard/InteractiveFlowchart.jsx`](./frontend/src/components/dashboard/InteractiveFlowchart.jsx) & [`FlowNodeInspector.jsx`](./frontend/src/components/dashboard/FlowNodeInspector.jsx) — Draggable blast-radius topology graph (`Azure Scope -> AI & Compute -> Agents -> Tools / Shadow Egress / RBAC`).
- [`frontend/src/components/dashboard/BehaviorXrayView.jsx`](./frontend/src/components/dashboard/BehaviorXrayView.jsx) — Master-detail workload inspector with reconstructed OpenTelemetry execution span trees and port-443 Network Flow evidence.
- [`frontend/src/components/dashboard/RemediationBoard.jsx`](./frontend/src/components/dashboard/RemediationBoard.jsx) — Kanban remediation board, OWASP/MITRE compliance matrix, and copyable Azure CLI playbooks.
- [`frontend/src/components/dashboard/CommandPaletteAndModals.jsx`](./frontend/src/components/dashboard/CommandPaletteAndModals.jsx) — `Cmd+K` command palette and inspectable `Reader`-role RBAC proof modal.

---

## 3. Key Interview Q&A Talking Points

1. **"How can a `Reader`-only Service Principal read Log Analytics logs if `Reader` doesn't have `DataActions`?"**
   - In Azure RBAC, `Microsoft.OperationalInsights/workspaces/query/read` is a control-plane `Action` covered by `Reader`'s `*/read`—unless the workspace sets table-level/data-plane-only access mode. By contrast, `Reader` *cannot* read raw Storage Blobs (`Storage Blob Data Reader` is a `DataAction`) or secret env var values (`listApplicationSettings` is a `POST`). That is why our lab routes VNet Flow Logs (via Traffic Analytics) and App Diagnostics into Log Analytics, and our connector discovers Shadow AI from runtime telemetry rather than reading secrets.
2. **"How do you separate a single LLM call from an agent or multi-agent crew?"**
   - By inspecting OpenTelemetry GenAI semantic conventions (`gen_ai.operation.name`). A plain LLM wrapper emits only `chat` spans, whereas an agent emits `invoke_agent` + `execute_tool` spans, and a multi-agent crew emits multiple distinct `gen_ai.agent.name` / `gen_ai.handoff.*` spans linked under one `OperationId`.
3. **"How do you catch Shadow AI when a developer disables Application Insights?"**
   - Stage 3 correlates Azure VNet Flow Logs (`NTANetAnalytics`, `DestPort == 443`, `FlowType == "ExternalPublic"`) and egress socket/SNI logs against `APPLICATIONINSIGHTS_CONNECTION_STRING` presence in ARM. Any compute resource emitting `443` traffic to `api.groq.com` with zero `AppDependencies` spans is flagged as a `STEALTH_SHADOW_LLM` blindspot (`CRITICAL`).
