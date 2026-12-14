# ADR-004: `microsoft.security/pricings` in Resource Graph (`SecurityResources` vs. `Resources`)

- **Status:** Accepted

## Context
`microsoft.security/pricings` is indexed in Azure Resource Graph's `SecurityResources` table, not the `Resources` table. Querying `Resources` for `microsoft.security/pricings` returns zero rows.

## Options
1. Add `azure-mgmt-security` SDK (`SecurityCenter.pricings.list`).
2. Query `SecurityResources` via the existing `ResourceGraphClient` (covered by built-in `Reader` `*/read` including `Microsoft.Security/pricings/read`).

## Decision
Choose **Option 2** (zero new dependencies, single paginated ARG query). Credit Defender CSPM/AI posture coverage (`C06`) only when `pricing_tier == "Standard"` on relevant plans (e.g., `AI`, `CloudPosture`), rather than treating `"Free"` tier rows as active Defender coverage.

## Evidence
- https://learn.microsoft.com/en-us/azure/governance/resource-graph/reference/supported-tables-resources
- https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/general

## Impact on Code
- `connector/registry.py`: Move `"microsoft.security/pricings"` out of `DISCOVERED_ARM_RESOURCE_TYPES` into `DISCOVERED_SECURITY_RESOURCE_TYPES`.
- `connector/collectors/arm_discovery.py` (`discover_control_plane`): Query `SecurityResources` for `DISCOVERED_SECURITY_RESOURCE_TYPES` and extract `pricing_tier`, `sub_plan`, and `extensions` (`AIPromptEvidence`).
- `connector/normalizer.py` (`_map_methods`): Credit `C06` only when an active `Standard` Defender plan is present.
