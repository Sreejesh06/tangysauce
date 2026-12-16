# Truvan AI — Cloud Discovery (`cloud-discovery`)

Multi-cloud AI-SPM & Agentic Runtime Governance Connector (Azure, AWS, GCP) + React/Vite Studio UI.

## Environment & Commands (Windows)
- **Python venv:** `.\.venv\Scripts\python.exe` (never use bare `python` if it resolves outside `.venv`)
- **Run tests:** `.\.venv\Scripts\pytest.exe -q`
- **Typecheck:** `.\.venv\Scripts\pyright.exe <files>`
- **Backend API:** `cd connector && ..\.venv\Scripts\uvicorn.exe main:app --host 127.0.0.1 --port 8000`
- **Frontend build / dev:** `cd frontend && npm run build` / `npm run dev` (proxies `/api` → `127.0.0.1:8000`)

## Architecture
- `connector/collectors/` — Read-only cloud collectors:
  - Azure: `arm_discovery.py`, `app_log_miner.py`, `network_flow_miner.py`, `azure_optional.py`, `repo_scanner.py`
  - AWS: `aws/aws_discovery.py`, `agentcore_discovery.py`, `managed_ai_discovery.py`, `organization.py`, `iac_scanner.py`, `logs_miner.py`, `metrics_miner.py`, `network_miner.py`, `network_controls_discovery.py`
  - GCP: `gcp/asset_inventory.py`, `vertex.py`, `discovery_engine.py`, `serverless.py`, `egress_controls.py`, `metrics_miner.py`, `logs_miner.py`, `network.py`, `billing.py`, `classification.py`, `flow_attribution.py`, `iac_scanner.py`
- `connector/controls/{aws,gcp}/` — Policy generators, planners, and gated quarantine executors (strictly separated from discovery).
- `connector/integrations/` — `cnapp_siem.py`, `alerts.py`, `aws_events.py`, `gcp_events.py`.
- `connector/analyzer/` — `correlator.py`, `benchmark_engine.py`, `policy_engine.py`, `drift_tracker.py`, `remediation_copilot.py`.
- `connector/main.py`, `models.py`, `normalizer.py`, `config.py` — FastAPI API, Pydantic schemas, 49-field `CommonAssetRecord`, and `AIPassport`.
- `frontend/src/components/dashboard/` — `AzureSurfaceView.jsx`, `AWSSurfaceView.jsx`, `GCPSurfaceView.jsx`, `TriageOverview.jsx`, `RegistryPassportsView.jsx`.
- `infra/opa/` — Rego CI guardrails (`azure_ai_guardrails.rego`, `ai_guardrails.rego`, `gcp_ai_guardrails.rego`).

## Security & Code Invariants
- **Read-only discovery:** Never read/store `.env` secrets, env var values (names only), S3 object contents, or raw prompt/response text (use SHA-256 digests for `prompts_ref`).
- **Error isolation:** Wrap every cloud API call in `_isolated` / `_run_isolated` so `AccessDenied` / `403` is recorded without aborting the scan.
- **AWS:** Cross-account `sts:AssumeRole` requires `ExternalId`.
- **GCP:** User ADC calls require `x-goog-user-project` (`set_default_quota_project` in `collectors/gcp/__init__.py`).
- **Control gates:** Quarantine/write actions require explicit opt-in (`*_CONTROL_ENABLED=true`), separate write identity, dry-run fingerprint confirmation, and protected tag/label checks (`aispm:protected=true` / `aispm-protected=true`).
