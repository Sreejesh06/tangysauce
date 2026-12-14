# ADR-012: Correlator & Surface Wiring (ML Endpoints, Subnet Flows, Firewall/Function Logs)

- **Status:** Accepted

## Context
Several discovered Stage 1 and Stage 2 signals were either under-correlated or unqueried:
1. `correlator.py` ignored `ml_workspaces`, `apim_gateways`, `aks_clusters`, `container_registries`, and `search_services`.
2. `correlator.py` attached `nta_flows[:4]` globally to all Container Apps rather than matching by subnet.
3. `microsoft.machinelearningservices/workspaces/onlineendpoints`, `FunctionAppLogs`, and `AZFWApplicationRule` were not queried.
4. `registry.DISCOVERY_METHOD_CATALOG` and `normalizer._FALLBACK_METHOD_CATALOG` / `_map_methods()` diverged on Method IDs (`R03`, `R04`, `R08`, `R14`, `C01`, `C04`).

## Decision
| Surface / Item | Decision | Implementation Detail |
| :--- | :--- | :--- |
| **`ml_workspaces` & `onlineendpoints`** | **Accepted** | Add `microsoft.machinelearningservices/workspaces/onlineendpoints` to `DISCOVERED_ARM_RESOURCE_TYPES` (`Resources` table), collect `ml_endpoints`, and emit `DiscoveredWorkload` entries in `correlator.py`. |
| **Subnet-matched `nta_flows`** | **Accepted** | Add `src_subnet` to `NetworkFlowRecord`; match ARM `vnet_subnet_id` formatted as `<rg>/<vnet>/<subnet>` against `NTANetAnalytics.SrcSubnet`. |
| **`FunctionAppLogs` & `AZFWApplicationRule`** | **Accepted** | Query `FunctionAppLogs` in `app_log_miner.py` and `AZFWApplicationRule` in `network_flow_miner.py` with graceful `[]` fallback. |
| **`apim_gateways`, `search_services`, `aks_clusters`, `container_registries`** | **Accepted** | Wire `apim_gateways` (and `ApiManagementGatewayLlmLog` summary) + `search_services` (`O07` / `C01`) and attach `aks_clusters`/`container_registries` posture metadata without flagging non-AI infra as shadow AI. |
| **Per-account `providers` & `_ResourceId` metrics** | **Accepted** | Map `ai_accounts` `providers` from `service_category` and attribute `aoai_metrics`/`aoai_diag` by `_ResourceId`. |
| **Method ID catalog alignment** | **Accepted** | Unify `registry.DISCOVERY_METHOD_CATALOG` with `normalizer._map_methods()`. |
| **Deep APIM XML policy parsing** | **Deferred** | Requires adding `azure-mgmt-apimanagement` and per-API ARM calls; defer to next minor release. |

## Evidence
- https://learn.microsoft.com/en-us/azure/templates/microsoft.machinelearningservices/workspaces/onlineendpoints
- https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/ntanetanalytics
- https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azfwapplicationrule
- https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/functionapplogs
- https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/apimanagementgatewayllmlog

## Impact on Code
- `connector/registry.py`, `connector/models.py`, `connector/collectors/arm_discovery.py`, `connector/collectors/app_log_miner.py`, `connector/collectors/network_flow_miner.py`, `connector/analyzer/correlator.py`, and `connector/normalizer.py`.
