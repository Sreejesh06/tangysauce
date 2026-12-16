# ADR-003: `AzureActivity` KQL Table vs. Azure Monitor Activity Log REST API

- **Status:** Accepted

## Context
`AzureActivity` in Log Analytics exists only if a Subscription Diagnostic Setting exports Activity Logs to that workspace. Without it, `AzureActivity` KQL queries return `[]`. By contrast, `MonitorManagementClient.activity_logs.list` works natively with `Reader` (`Microsoft.Insights/eventtypes/values/read`), requires no diagnostic settings, and retains 90 days of control-plane events for free.

## Options
1. Query `AzureActivity` KQL only.
2. Replace `AzureActivity` with `MonitorManagementClient.activity_logs.list` only.
3. Use `MonitorManagementClient.activity_logs.list` as primary (7-day default lookback, up to 90 days) and merge `AzureActivity` KQL as secondary enrichment.

## Decision
Choose **Option 3**. Note that `ActivityLogsOperations.list` and the underlying REST API strictly require **both** `eventTimestamp ge` and `eventTimestamp le` in `$filter` (`"NOTE: No other syntax is allowed"`), otherwise Azure returns `400 BadRequest`.

## Evidence
- https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/activity-log
- https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/activity-log-schema
- https://learn.microsoft.com/en-us/rest/api/monitor/activity-logs/list

## Impact on Code
- `connector/collectors/app_log_miner.py`: Add `_collect_monitor_activity_logs` calling `MonitorManagementClient(cred, subscription_id).activity_logs.list(filter=f"eventTimestamp ge '{start_iso}' and eventTimestamp le '{end_iso}'", select="resourceId,resourceProviderName,eventTimestamp,caller,operationName")` across monitored AI/compute/auth/APIM/AKS/ACR/Search resource providers, then merge `AzureActivity` KQL results via a shared merge helper.
- `connector/analyzer/correlator.py` & `connector/normalizer.py`: Wire `activity_audit` into `raw_evidence`, `_compute_last_activity`, and `C04` field provenance.
