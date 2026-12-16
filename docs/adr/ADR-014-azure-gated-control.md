# ADR-014: Azure Gated Controls & Separation of Duties (Amends ADR-010)

- **Status:** Accepted
- **Amends:** [ADR-010](ADR-010-enforcement-boundary.md)

## Context
[ADR-010](ADR-010-enforcement-boundary.md) established the strict read-only boundary for Azure discovery (`Reader` role `acdd72a7-3385-48ef-bd42-f606fba81ae7`, `DataActions: []`, `advisory_only=True`). AWS (`connector/controls/aws/`) and GCP (`connector/controls/gcp/`) subsequently introduced isolated, opt-in control packages that generate advisory policy artifacts and provide a multi-gate quarantine executor without touching read-only discovery code or identities.

Azure already ships two deployable out-of-band control templates under `infra/control/`:
- `infra/control/azure_ai_policies.bicep` — subscription-scoped Azure Policy pack defaulting to `Audit` mode (`disableLocalAuth`, private network access, owner tag, allowed locations).
- `infra/control/quarantine_function/function_app.py` — Event Grid Azure Function defaulting to dry-run audit mode (`QUARANTINE_ENFORCE=false`), which merges quarantine tags via the ARM Tags API only when explicitly enabled.

Operators also need parity with AWS and GCP inside the API surface: deterministic advisory Azure control plans mapped to benchmark findings (`R1`–`R17`) and a tightly gated, reversible-by-default ARM quarantine executor for high-severity incidents.

## Options
1. Grant write RBAC permissions directly to the discovery Service Principal (`CONNECTOR_CLIENT_ID`).
2. Keep Azure discovery 100% read-only and add an isolated, opt-in `connector/controls/azure/` package that enforces strict identity separation, dry-run fingerprinting, live tag protection checks, and fail-closed HTTP routing — matching the AWS and GCP control architecture while preserving existing `infra/control/` IaC templates.

## Decision
Choose **Option 2**, amending [ADR-010](ADR-010-enforcement-boundary.md) as follows:

1. **Discovery remains strictly read-only:**
   - No discovery module (`connector/collectors/`, `connector/analyzer/`, `connector/auth_verifier.py`) imports from `connector/controls/`.
   - `CONNECTOR_CLIENT_ID` retains `Reader` (`DataActions: []`) only; `is_least_privilege_reader` and `advisory_only=True` invariants are unchanged.
2. **Pure advisory generators & planner (`connector/controls/azure/{generators,planner}.py`):**
   - Generate Azure Policy definitions/assignments (matching `infra/control/azure_ai_policies.bicep`, defaulting to `Audit`), APIM AI-gateway XML (`llm-token-limit`, `llm-content-safety`, `llm-emit-token-metric`), Azure Firewall application-rule allow-lists, NSG deny-outbound-Internet isolation rules, and least-privilege `Cognitive Services OpenAI User` role assignments (`5e0bd9bd-7b93-4f28-af87-19fc36ad61bd`) replacing `Contributor`.
   - Exposed via `GET /api/azure/controls/plan` (read-only; executes nothing; reports missing approvals in `needs_configuration` instead of guessing).
3. **Multi-gate ARM quarantine executor (`connector/controls/azure/quarantine.py`):**
   - Exposed via `POST /api/azure/controls/quarantine`, fail-closed on `AZURE_CONTROL_TOKEN` (503 if unset, 401 on bad token) and blocked in demo mode (409).
   - Non-dry-run execution requires **all six** gates simultaneously:
     1. `AZURE_CONTROL_ENABLED=true`.
     2. A dedicated write identity (`AZURE_CONTROL_CLIENT_ID` + `AZURE_CONTROL_TENANT_ID` with `AZURE_CONTROL_CLIENT_SECRET`, or federated `WorkloadIdentityCredential` via `azure-identity`) that strictly differs from `CONNECTOR_CLIENT_ID` (never falls back to `DefaultAzureCredential` or local CLI login).
     3. `confirm_token` matching the SHA-256 fingerprint of the exact planned calls returned by a prior dry run.
     4. `dry_run=False` (`dry_run=True` is the default and performs zero HTTP or credential calls).
     5. `allow_destructive=True` for destructive actions (`web_app.stop` is the only destructive option).
     6. Live pre-write ARM `GET` confirming the target does not carry `aispm:protected=true` (fail-closed if the GET fails).
   - Enforces a strict host/scheme allow-list (`https://management.azure.com` only) and pinned `api-version` query parameters on every request.
   - Supports `cognitive_services_account`, `web_app` (including Azure Functions), `container_app` (ingress `external=false` marked unverified against live ARM), and `ml_online_endpoint`, returning structured rollback instructions for every step.
4. **Coexistence with `infra/control/`:**
   - Teams preferring pure IaC / event-driven containment continue using `infra/control/azure_ai_policies.bicep` (Audit -> Deny rollout) and `infra/control/quarantine_function/function_app.py` (Event Grid dry-run default); `connector/controls/azure/` emits equivalent ARM JSON/XML artifacts and reuses the same ARM Tags API (`2021-04-01`, `operation: Merge`) convention.

## Evidence
- `infra/control/azure_ai_policies.bicep`
- `infra/control/quarantine_function/function_app.py`
- `connector/controls/gcp/quarantine.py`, `connector/controls/aws/quarantine.py`
- https://learn.microsoft.com/en-us/rest/api/resources/tags/update-at-scope
- https://learn.microsoft.com/en-us/azure/api-management/llm-token-limit-policy
- https://learn.microsoft.com/en-us/azure/api-management/llm-content-safety-policy
- https://learn.microsoft.com/en-us/azure/api-management/llm-emit-token-metric-policy
- https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/ai-machine-learning#cognitive-services-openai-user

## Impact on Code
- Added `connector/controls/azure/{__init__,generators,planner,quarantine}.py`.
- Added `GET /api/azure/controls/plan` and `POST /api/azure/controls/quarantine` in `connector/main.py`.
- Added unit and API tests in `tests/test_azure_controls.py` using `httpx.MockTransport`.
- Unchanged: `connector/auth_verifier.py`, `connector/collectors/*`, `connector/analyzer/*`, `infra/control/*`.
