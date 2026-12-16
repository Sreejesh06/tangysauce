# ADR-001: Reader RBAC Scope vs. Data-Plane Reads

- **Status:** Accepted

## Context
The connector's least-privilege model (`connector/auth_verifier.py`, `verify_reader_only_access`) verifies that the Service Principal holds only the built-in Azure `Reader` role (`acdd72a7-3385-48ef-bd42-f606fba81ae7`). Each collector API must be verified against `Reader` permissions to distinguish control-plane reads from data-plane calls that require additional RBAC roles or graceful degradation.

## Options
1. **Strict `Reader` (`acdd72a7-3385-48ef-bd42-f606fba81ae7`) only** (`Actions: ["*/read"]`, `NotActions: []`, `DataActions: []`, `NotDataActions: []`).
2. **Bundled `Reader` + Data-Plane Roles** (e.g., `Foundry User`, `Storage Blob Data Reader`, `Key Vault Secrets User`, `Log Analytics Data Reader`).

## Decision
Use **Option 1 (Strict `Reader` as mandatory baseline)** with explicit permission-boundary reporting for optional data-plane and granular-RBAC surfaces:

- **Covered natively by `Reader` (`*/read`):**
  - Azure Resource Graph (`Resources`, `SecurityResources`, `AuthorizationResources`).
  - `CognitiveServicesManagementClient.deployments.list` and `rai_policies.list`.
  - `MonitorManagementClient.diagnostic_settings.list` and `activity_logs.list`.
  - `AuthorizationManagementClient.role_assignments.list_for_scope` and `role_definitions.get_by_id`.
  - `LogsQueryClient.query_workspace` in standard Workspace-context and Resource-context Log Analytics workspaces.
- **Not covered by `Reader` (`DataActions: []`, requires extra roles):**
  - Microsoft Foundry Agents Data-Plane API (`GET /agents`, threads, runs): requires `Foundry User` (`53ca6127-db72-4b80-b1b0-d745d6d5456d`) or `Foundry Agent Consumer`.
  - Azure Storage Blobs / Containers: requires `Storage Blob Data Reader` (`2a2b9908-6ea1-4ae2-8e65-a410df84e7d1`).
  - Azure Key Vault secret values (`getSecret/action`): requires `Key Vault Secrets User` (`4633458b-17de-408a-b874-0445c86b69e6`).
  - Log Analytics Protected Tables / granular table-level RBAC: requires `Log Analytics Data Reader` + ABAC condition or `Privileged Monitoring Data Reader`.

## Evidence
- https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/general
- https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/security
- https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/ai-machine-learning
- https://learn.microsoft.com/en-us/azure/azure-monitor/logs/manage-access
- https://learn.microsoft.com/en-us/azure/azure-monitor/logs/granular-rbac-log-analytics

## Impact on Code
- `connector/registry.py` (`KNOWN_ROLE_NAMES`, `PRIVILEGED_ROLES`): Include verified role GUIDs (`53ca6127-db72-4b80-b1b0-d745d6d5456d` `Foundry User`, `a97b65f3-24c7-4388-baec-2e87135dc908` `Cognitive Services User`, `4633458b-17de-408a-b874-0445c86b69e6` `Key Vault Secrets User`, `00482a5a-887f-4fb3-b363-3b7fe8e74483` `Key Vault Administrator`), and flag `Cognitive Services User` (`listKeys/action`) in `PRIVILEGED_ROLES`.
- `connector/auth_verifier.py` (`verify_reader_only_access`): Enforce `role_guid == READER_ROLE_GUID` and `DataActions == []`, documenting supported control-plane vs. excluded data-plane boundaries.
- `connector/collectors/app_log_miner.py` (`run_kql`, `mine_application_logs`): Catch `HttpResponseError` gracefully and record `permission_warnings` when granular-RBAC denials occur on Protected Tables.
