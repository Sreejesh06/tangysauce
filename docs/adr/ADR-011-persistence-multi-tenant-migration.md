# ADR-011: Persistence & Multi-Tenant Migration Path

- **Status:** Accepted

## Context
`ScanHistoryStore` (`connector/history_store.py`) and `AIRegistryStore` (`connector/registry_store.py`) use local SQLite files (`scan_history.sqlite3`, `ai_registry.sqlite3`) under `DEFAULT_DATA_DIR`. Local SQLite supports zero-dependency CLI and single-instance Studio deployments, but cannot serve multi-tenant SaaS workloads requiring concurrent writes, tenant isolation, and cross-cloud queries.

## Options
1. Replace SQLite with PostgreSQL inside `cloud-connector` immediately (breaks standalone local CLI usage).
2. Treat local SQLite stores as provisional single-tenant adapters behind repository `Protocol` interfaces, with a defined migration path to PostgreSQL.

## Decision
Choose **Option 2**. Define `@runtime_checkable` `ScanHistoryRepository` and `AIRegistryRepository` Protocols matching `ScanHistoryStore` and `AIRegistryStore`. In multi-tenant deployments, back those interfaces with PostgreSQL tables keyed by `(tenant_id, cloud_account_id)` / `(tenant_id, asset_id)`:
- `posture_scans (tenant_id, cloud_account_id, scan_id, scanned_at, org_risk_score, summary_json)`
- `ai_registry (tenant_id, asset_id, platform, workload_id, validation_status, triage_action, owner, team, first_seen_at, updated_at, sla_hours, notes, actor)`
- `ai_registry_audit (tenant_id, event_id, asset_id, action, actor, created_at, payload_json)`
- `common_assets (tenant_id, scan_id, asset_id, platform, record_json)`

## Evidence
- `connector/history_store.py` (`ScanHistoryStore`)
- `connector/registry_store.py` (`AIRegistryStore`)

## Impact on Code
- `connector/provider_contract.py`: Export `ScanHistoryRepository` and `AIRegistryRepository` Protocols satisfied by `ScanHistoryStore` and `AIRegistryStore`.
- `tests/test_provider_contract.py`: Verify `ScanHistoryStore` and `AIRegistryStore` conform to the repository Protocols.
