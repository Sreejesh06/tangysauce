# ADR-002: Microsoft Foundry `accounts/projects` vs. Hub-Based `machinelearningservices/workspaces`

- **Status:** Accepted

## Context
Microsoft Foundry provisions `Microsoft.CognitiveServices/accounts` (`kind: "AIServices"`) with child `Microsoft.CognitiveServices/accounts/projects` resources alongside legacy Hub-based `Microsoft.MachineLearningServices/workspaces` (`kind: "Hub"` / `"Project"`). `DISCOVERED_ARM_RESOURCE_TYPES` omitted `microsoft.cognitiveservices/accounts/projects`, and `azure-mgmt-cognitiveservices` `13.6.0` (default `api_version="2024-10-01"`) does not expose `cog_client.projects` (introduced in `>=13.7.0` with `2025-04-01-preview` / `2025-06-01`).

## Options
1. Upgrade `azure-mgmt-cognitiveservices>=13.7.0` and call `cog_client.projects.list(...)` per account.
2. Discover `microsoft.cognitiveservices/accounts/projects` directly via Azure Resource Graph (`Resources` table) alongside `microsoft.cognitiveservices/accounts` and `microsoft.machinelearningservices/workspaces`, while inferring runtime agents from Stage 2 OTel `invoke_agent` / `execute_tool` spans under `Reader`.

## Decision
Choose **Option 2** for zero extra SDK churn, single-query ARG inventory, and strict `Reader` compatibility.

## Evidence
- https://learn.microsoft.com/en-us/azure/templates/microsoft.cognitiveservices/accounts/projects
- https://learn.microsoft.com/en-us/azure/ai-foundry/concepts/rbac-azure-ai-foundry
- https://learn.microsoft.com/en-us/azure/ai-foundry/agents/overview

## Impact on Code
- `connector/registry.py` (`DISCOVERED_ARM_RESOURCE_TYPES`): Add `"microsoft.cognitiveservices/accounts/projects"`.
- `connector/collectors/arm_discovery.py` (`discover_control_plane`): Populate `foundry_projects` with `parent_account_id`, `display_name`, `description`, `is_default`, `principal_id`, `roles`, `tags`, and `systemData`.
- `connector/analyzer/correlator.py` (`correlate_ai_inventory`): Match `foundry_projects` to parent `ai_accounts` by parent account ARM ID (never bare account name, preventing cross-subscription collisions).
- `connector/normalizer.py` (`build_capabilities_report`): Reflect `foundry_projects` in Foundry/ML surface readiness.
