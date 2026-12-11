# Azure AI-SPM & Agentic Governance Connector

An end-to-end **AI Security Posture Management (AI-SPM)** and **Agentic Runtime Governance** prototype for Microsoft Azure. It discovers native Azure OpenAI deployments, autonomous single/multi-agent systems, and un-instrumented external "Shadow AI" workloads using **only** a dedicated `Reader`-role Service Principal—then benchmarks every discovered workload against **OWASP Top 10 for Agentic Applications (ASI01–ASI10, 2026)**, **OWASP Top 10 for LLM Applications (LLM01–LLM10, 2025)**, and **MITRE ATLAS**.

## Architecture at a Glance

1. **Target Lab Plane (`infra/` + `workloads/`):**
   - `ca-hr-policy-chat` — **Safe** native non-agent (`gpt-4.1-mini`, Managed Identity, `Cognitive Services OpenAI User`, zero tools).
   - `ca-support-refund-agent` — **High-Risk** native single agent (autonomous `lookup_customer_pii`, `issue_instant_refund`, `send_external_email` without HITL, indirect prompt injection surface).
   - `app-contract-shadow-*` — **High-Risk** non-native Shadow LLM web app calling external `api.groq.com` (`openai/gpt-oss-20b`) with a static API key.
   - `ca-ops-triage-crew` — **Critical** 3-agent crew (`PlannerAgent -> SqlAnalystAgent -> ShellExecutorAgent`) with SQL/shell tools, over-privileged Managed Identity (`Cognitive Services Contributor` + `Storage Blob Data Contributor`), dual Azure OpenAI + external Groq calls, and a cascading retry loop.
   - `ca-stealth-shadow-bot` — **Critical** dark Shadow AI container with Application Insights intentionally disabled (`DISABLE_APP_INSIGHTS=true`), calling `api.groq.com:443` directly—caught via Network Flow & egress logs.

2. **Connector & Benchmark Plane (`connector/`):**
   - Connects **strictly** via `ClientSecretCredential` (`CONNECTOR_*`) assigned only the Azure built-in **`Reader`** role (`acdd72a7-3385-48ef-bd42-f606fba81ae7`, `DataActions: []`).
   - Crawls **ARM / Resource Graph + RBAC** (`arm_discovery.py`), **Log Analytics & OTel GenAI traces** (`app_log_miner.py`), and **VNet Flow Logs (`NTANetAnalytics`) + TLS egress** (`network_flow_miner.py`).
   - Benchmarks every workload deterministically (`benchmark_engine.py`) and serves FastAPI endpoints on `:8000`.

3. **TangySauce Governance Studio (`frontend/`):**
   - React + Vite + Tailwind UI on `:5173` featuring an interactive landing walkthrough and a 4-tab studio: **Triage Overview**, **Interactive Topology**, **Behavior X-Ray**, and **Remediation Board**, alongside a live `Reader` RBAC proof modal and `Cmd+K` command palette.

## Quick Start

```bash
# 1. Copy .env.example -> .env and set GROQ_API_KEY
# 2. Provision Azure lab (uaenorth, Student-safe caps) + Reader SP:
./infra/deploy_lab.sh

# 3. Fire 16 live benign + adversarial test cases:
.venv/bin/python workloads/run_testcases.py

# 4. Start the Reader-only Connector API (:8000):
cd connector && ../.venv/bin/uvicorn main:app --host 127.0.0.1 --port 8000

# 5. Start the React Executive Dashboard (:5173):
cd frontend && npm run dev
```

## Protecting Student Credits (Teardown)

When finished presenting your demo, delete the entire lab and Service Principal with one command:

```bash
./infra/teardown_lab.sh
```

See [ARCHITECTURE_GUIDE.md](./ARCHITECTURE_GUIDE.md) for the complete file-by-file walkthrough and interview Q&A guide.
