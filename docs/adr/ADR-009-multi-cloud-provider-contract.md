# ADR-009: Multi-Cloud Provider Contract

- **Status:** Accepted

## Context
Downstream normalization, redaction, AI-BOM generation, registry/SLA tracking, and policy evaluation (`connector/normalizer.py`, `connector/redactor.py`, `connector/aibom.py`, `connector/registry_store.py`, `connector/analyzer/policy_engine.py`) operate on provider-neutral models (`PostureSummary`, `DiscoveredWorkload`, `CommonAssetRecord`, `AIPassport`). To support future AWS and GCP connectors without breaking `aispm` CLI entrypoints or existing imports, an explicit adapter contract and canonical JSON Schema are required.

## Options
1. Perform a breaking package rename (`providers/azure`, `providers/aws`, `providers/gcp`) immediately.
2. Introduce a non-breaking `typing.Protocol` adapter contract (`connector/provider_contract.py`), export the `CommonAssetRecord` JSON Schema (`schemas/common_asset_record.schema.json`), and enforce invariants with contract tests (`tests/test_provider_contract.py`).

## Decision
Choose **Option 2**. Define `@runtime_checkable class CloudProviderAdapter(Protocol)` with `provider_name`, `verify_identity()`, `collect()`, `correlate()`, `build_summary()`, `normalize()`, and `build_capabilities()`, and implement `AzureProviderAdapter` wrapping the existing Azure pipeline.

## Evidence
- `connector/normalizer.py` (`CommonAssetRecord`, `AIPassport`, `build_capabilities_report`)
- `connector/main.py` (`_execute_live_scan_unlocked`)

## Impact on Code
- `connector/provider_contract.py`: Define `CloudProviderAdapter` Protocol and `AzureProviderAdapter`.
- `schemas/common_asset_record.schema.json`: Export `CommonAssetRecord.model_json_schema()`.
- `tests/test_provider_contract.py`: Assert protocol compliance, schema sync against `CommonAssetRecord.model_json_schema()`, and cross-cloud record invariants (`platform`, `prompts_ref`, `field_evidence`, `redaction_applied`).
