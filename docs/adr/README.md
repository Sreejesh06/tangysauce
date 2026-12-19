# Architecture Decision Records (ADRs)

| ID | Title | Status | Primary Modules |
| :--- | :--- | :--- | :--- |
| [ADR-001](ADR-001-reader-rbac-scope.md) | Reader RBAC Scope vs. Data-Plane Reads | Accepted | `connector/registry.py`, `connector/auth_verifier.py`, `connector/collectors/app_log_miner.py` |
| [ADR-002](ADR-002-foundry-projects-vs-hub.md) | Microsoft Foundry `accounts/projects` vs. Hub-Based `machinelearningservices/workspaces` | Accepted | `connector/registry.py`, `connector/collectors/arm_discovery.py`, `connector/analyzer/correlator.py`, `connector/normalizer.py` |
| [ADR-003](ADR-003-activity-logs-api-vs-kql.md) | `AzureActivity` KQL Table vs. Azure Monitor Activity Log REST API | Accepted | `connector/collectors/app_log_miner.py`, `connector/analyzer/correlator.py`, `connector/normalizer.py` |
| [ADR-004](ADR-004-securityresources-pricings.md) | `microsoft.security/pricings` in Resource Graph (`SecurityResources` vs. `Resources`) | Accepted | `connector/registry.py`, `connector/collectors/arm_discovery.py`, `connector/normalizer.py` |
| [ADR-005](ADR-005-token-cost-estimation.md) | Token Cost Estimation & Externalized Pricing Overrides | Accepted | `connector/registry.py`, `connector/normalizer.py` |
| [ADR-006](ADR-006-cyclonedx-1-7-schema.md) | CycloneDX 1.7 JSON Schema Compliance | Accepted | `connector/aibom.py`, `connector/collectors/network_flow_miner.py`, `tests/test_aibom_and_registry.py` |
| [ADR-007](ADR-007-otel-genai-conventions.md) | OpenTelemetry GenAI Semantic Conventions & Dual-Read Compatibility | Accepted | `connector/collectors/app_log_miner.py`, `connector/analyzer/correlator.py` |
| [ADR-008](ADR-008-discovery-scope-pagination.md) | Discovery Scope: Single-RG vs. Subscription / Multi-Sub / Management Group | Accepted | `connector/config.py`, `connector/collectors/arm_discovery.py` |
| [ADR-009](ADR-009-multi-cloud-provider-contract.md) | Multi-Cloud Provider Contract | Accepted | `connector/provider_contract.py`, `schemas/common_asset_record.schema.json`, `tests/test_provider_contract.py` |
| [ADR-010](ADR-010-enforcement-boundary.md) | Enforcement Boundary (Reader-Only Connector vs. Runtime Enforcement Adapter) | Accepted | `connector/auth_verifier.py`, `connector/models.py` |
| [ADR-011](ADR-011-persistence-multi-tenant-migration.md) | Persistence & Multi-Tenant Migration Path | Accepted | `connector/history_store.py`, `connector/registry_store.py`, `connector/provider_contract.py` |
| [ADR-012](ADR-012-correlator-surface-wiring.md) | Correlator & Surface Wiring (ML Endpoints, Subnet Flows, Firewall/Function Logs) | Accepted | `connector/registry.py`, `connector/models.py`, `connector/collectors/`, `connector/analyzer/correlator.py`, `connector/normalizer.py` |
| [ADR-013](ADR-013-gcp-readonly-discovery-adapter.md) | GCP Read-Only Discovery Adapter (Pure REST, Vertex AI, Cloud Logging & Terraform) | Accepted | `connector/gcp_config.py`, `connector/gcp_auth_verifier.py`, `connector/collectors/gcp_*.py`, `connector/analyzer/gcp_correlator.py`, `connector/provider_contract.py` |
| [ADR-014](ADR-014-azure-gated-control.md) | Azure Gated Controls & Separation of Duties (Amends ADR-010) | Accepted | `connector/controls/azure/`, `connector/main.py`, `infra/control/` |
| [ADR-015](ADR-015-unified-hybrid-ai-registry.md) | Unified Hybrid AI Registry & Proposal-Based Reconciliation (Amends ADR-011) | Accepted | `connector/engineering_matcher.py`, `connector/registry_store.py`, `connector/declared_registry_store.py`, `connector/routers/registry_router.py` |
