# ADR-008: Discovery Scope: Single-RG vs. Subscription / Multi-Sub / Management Group

- **Status:** Accepted

## Context
Single-page Resource Graph calls truncate at 1,000 rows without `$skipToken` pagination, and restricting RBAC enumeration to a single resource group scope misses subscription-level or cross-RG Managed Identity assignments. Furthermore, `load_env` checking `if not os.environ.get(key):` overwrites an explicitly empty `AZURE_RESOURCE_GROUP=""` with `.env` defaults.

## Options
1. Hardcode single-subscription, unpaginated Resource Graph queries and single-RG RBAC listing.
2. Support explicit `rg`, `subscription`, `multi_sub`, and `management_group` scope modes with `$skipToken` pagination and `AuthorizationResources` RBAC lookup.

## Decision
Choose **Option 2**:
- `load_env` checks `if key not in os.environ:` so explicit empty overrides (`AZURE_RESOURCE_GROUP=""`) are preserved.
- `AISPM_SCOPE_MODE=subscription` strictly queries `[cfg.subscription_id]` even when `CONNECTOR_SUBSCRIPTION_IDS` is populated; `management_group` passes `management_groups=[cfg.management_group_id]` (mutually exclusive with `subscriptions`, capped at 10,000 subscriptions).
- Paginate all ARG queries using `QueryRequestOptions(top=1000, skip_token=...)` and deterministic `| order by id asc` (never `take`/`limit`, which suppresses `$skipToken`).
- Query `AuthorizationResources` for role assignments/definitions across target scopes, always falling back to `auth_client.role_definitions.get_by_id` for any unresolved role GUIDs (since built-in `roledefinitions` are tenant-scoped) and `auth_client.role_assignments.list_for_scope` if `AuthorizationResources` returns empty.

## Evidence
- https://learn.microsoft.com/en-us/azure/governance/resource-graph/concepts/work-with-data
- https://learn.microsoft.com/en-us/rest/api/azureresourcegraph/resourcegraph/resources/resources
- https://learn.microsoft.com/en-us/azure/governance/resource-graph/reference/supported-tables-resources

## Impact on Code
- `connector/config.py` (`load_env`, `ConnectorConfig`): Fix `load_env` presence check and add `subscription_ids`, `management_group_id`, and `scope_mode`.
- `connector/collectors/arm_discovery.py`: Add `_query_rg_paginated`, conditional RG filtering, multi-scope `AuthorizationResources` lookup with per-GUID `role_definitions.get_by_id` fallback, and per-subscription client caching.
