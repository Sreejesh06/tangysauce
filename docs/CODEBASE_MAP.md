# Codebase Map

Quick-reference architecture guide for the AI-SPM Connector & Governance Studio.

## 1. Repository Layout & Ownership

| Path | Role | Key Entrypoints / Notes |
|---|---|---|
| `connector/` | FastAPI backend, collectors, analyzers, integrations, SQLite/Postgres stores | `main.py` (API + scan orchestration), `cli.py` (`aispm` CLI), `config.py`, `models.py` |
| `connector/routers/` | Modular FastAPI `APIRouter` modules (never `import main`) | `setup_router.py` (`/api/setup/*`), wired via `configure_setup_router(...)` |
| `connector/runtime_setup.py` | Atomic `0600` persistence for click-to-configure overrides | Reads/writes `DEFAULT_DATA_DIR/runtime_setup.json`, exposes active runtime secrets |
| `connector/net_guard.py` | Zero-dependency SSRF & outbound URL validator | Shared by both `integrations/siem_push.py` and `collectors/scm/` + `config.py` |
| `connector/collectors/` | Read-only cloud & SCM discovery collectors | `arm_discovery.py`, `aws/`, `gcp/`, `scm/`, `code_cicd.py`, `iac_core.py`, `cicd_scanner.py` |
| `connector/analyzer/` | Correlation, risk scoring, policy & drift engines | `correlator.py`, `benchmark_engine.py`, `policy_engine.py`, `drift_tracker.py`, `causal_graph.py` |
| `connector/integrations/` | Alert filtering, webhook ingestion & OCSF 1.3 SIEM push | `cnapp_siem.py`, `alerts.py`, `siem_push.py`, `aws_events.py`, `gcp_events.py` |
| `connector/controls/` | Gated remediation planners & quarantine executors | `aws/`, `azure/`, `gcp/` (strictly separated from read-only discovery) |
| `frontend/` | React + Vite Studio dashboard | `src/App.jsx`, `src/components/dashboard/IntegrationsSetupDrawer.jsx`, `CodeCicdPanel.jsx` |
| `workloads/` | Local fixture repos & sample AI workloads | `workloads/scm_terraform_scenarios/` (excluded from wheel) |
| `scripts/` | Local E2E scenario runners & lab harnesses | `scripts/run_e2e_scenarios.py` |
| `tests/` | Pytest suite (`test_<domain>.py`) | Uses `pytest.ini` (`pythonpath = connector`) + `tests/conftest.py` |

## 2. Runtime Import Model

The backend runs in two modes:
1. **Repo / dev mode** (`uvicorn main:app`, `pytest`, `cli.py`): `connector/` is on `sys.path`, so modules import siblings directly (e.g. `from config import SCMConfig`, `from net_guard import validate_outbound_url`).
2. **Wheel / package mode** (`pyproject.toml` maps `azure_aispm = "connector"`): `pyproject.toml` explicitly lists all subpackages (`azure_aispm.collectors.scm`, `azure_aispm.routers`, etc.). New subpackages under `connector/` **must** be added to `[tool.setuptools].packages` in `pyproject.toml`, and submodules should support fallback relative imports (`try: from config import ... except ImportError: from ..config import ...`) when needed.

## 3. Data Flow Pipeline

```text
  UI / API Callers (Vite :5173 -> :8000, or CLI)
        │
        ├── /api/setup/* ──► routers/setup_router.py ──► runtime_setup.py (0600 JSON)
        │                                                    + IntegrationSettingsStore (SQLite/PG)
        ▼
  config.py (SCMConfig / SiemPushConfig / ConnectorConfig)  [merges .env + runtime_setup.json]
        │
        ├── Cloud Scans ──► collectors/{arm_discovery,aws,gcp} ──► analyzer/correlator & benchmark_engine
        │                                                                │
        ├── SCM / IaC   ──► collectors/scm/* + iac_core + cicd_scanner ──┼──► normalizer.py + registry_store.py
        │                                                                │
        └── Alerts/SIEM ──► integrations/{cnapp_siem,alerts} ────────────┴──► integrations/siem_push.py (OCSF 1.3)
```

- **Auth & SSRF gates**: `/api/setup/*` requires `X-AISPM-Token` (`hmac.compare_digest`) when `AISPM_INTEGRATION_TOKEN` is set, or loopback peer + loopback `Host`/`Origin`/`Referer` when unset, and returns `409` in Demo Mode. All outbound SCM and SIEM URLs pass through `net_guard.validate_outbound_url`.
- **Secret scrubbing**: `runtime_setup.get_active_runtime_secrets()` + env secrets are passed as `extra_secrets` to `code_cicd` and `siem_push` so raw tokens never leak in findings, telemetry, or errors.

## 4. Where to Add New Features

| Task | Where to Implement | Notes |
|---|---|---|
| New setup or integration API route | `connector/routers/<domain>_router.py` + mount in `main.py` | Pass hooks via `configure_*_router(...)` / `app.state`; never `import main` |
| New runtime-configurable field | `connector/runtime_setup.py` + `config.py` + `setup_router.py` | Keep secrets write-only (`has_<secret>` booleans + `clear_tokens`) |
| New SCM provider | `connector/collectors/scm/<provider>.py` + `code_cicd.py` | Reuse `scm/base.py` helpers & `net_guard.is_valid_scm_base_url` |
| New IaC resource / CI/CD rule | `connector/collectors/iac_core.py` or `cicd_scanner.py` | Apply `redactor.redact_sensitive_text` to extracted metadata |
| New SIEM sink or alert source | `connector/integrations/siem_push.py` or `cnapp_siem.py` | Validate outbound URLs via `net_guard` and scrub secrets |
| New dashboard tab / setup panel | `frontend/src/components/dashboard/` + `App.jsx` | Build & verify with `cd frontend && npm run build` |

## 5. Canonical vs. Legacy Subsystems

- **IaC parsing**: **`connector/collectors/iac_core.py`** (`parse_iac_files`, `match_declarations`) is the **canonical** multi-cloud parser (Terraform HCL/modules/locals, Terraform plan JSON, Bicep, CloudFormation). Legacy regex helpers in `registry_store.py` (`parse_bicep_text`, `parse_terraform_hcl`, `parse_terraform_json`) remain for local `repo_scanner.py` compatibility—add new IaC rules in `iac_core.py` only.
- **SCM & CI/CD scanning**: **`connector/collectors/code_cicd.py`** + **`connector/collectors/scm/*`** (`GET /api/cicd-posture`, `POST /api/setup/scm/scan`) is the **canonical** multi-provider SCM scanner (GitHub, GitLab, Bitbucket, Azure DevOps). `repo_scanner.py` (`GET /api/repo-scan`) is the older GitHub-only repo scanner kept for backward compatibility (its manifest SDK extractors are reused by `code_cicd.py`).
