"""
Stage 2 Collector: Application Logs & OpenTelemetry GenAI Trace Miner (`app_log_miner.py`).

Uses the Read-Only Service Principal (`Reader` role grants workspace `query/read`)
to execute KQL queries via `LogsQueryClient` against:
1. `AzureDiagnostics` & `AzureMetrics` (Azure OpenAI native data-plane usage).
2. `AppDependencies` / `AppRequests` (reconstructs OTel GenAI span trees: `chat` vs
   `invoke_agent` vs `execute_tool`, tool arguments, handoffs, & runaway loops).
3. `ContainerAppConsoleLogs_CL` & `AppServiceConsoleLogs` (detects un-instrumented
   SDK HTTP calls & shadow AI providers in stdout logs).
"""

from __future__ import annotations

import inspect
import json
import re
import time
from datetime import timedelta
from typing import Any, Callable

from azure.core.exceptions import HttpResponseError
from azure.monitor.query import LogsQueryClient, LogsQueryStatus

from config import ConnectorConfig
from models import AgentSpanNode, TraceExecution
from registry import (
    CONSOLE_LOG_EXTRA_MARKERS,
    NATIVE_AZURE_AI_KQL_TOKENS,
    RUNAWAY_SPAN_THRESHOLD,
    WORKLOAD_ROLE_ALIASES,
    format_kql_string_list,
    get_external_ai_domains,
)

_MISSING_TABLE_MARKERS = (
    "sem0100",
    "semantic error",
    "failed to resolve table",
    "could not be resolved",
    "table or scalar expression",
    "badargument",
    "not found",
)


def is_missing_kql_table_error(exc: Exception) -> bool:
    """Return True when Log Analytics indicates a table does not exist yet in the workspace."""
    parts = [str(exc), str(getattr(exc, "message", "") or ""), str(getattr(exc, "error", "") or "")]
    combined = " ".join(parts).lower()
    return any(marker in combined for marker in _MISSING_TABLE_MARKERS)


def _append_kql_telemetry(
    telemetry_out: list[dict[str, Any]] | None,
    *,
    stage: str,
    collector: str,
    table_name: str,
    status: str,
    start_ts: float,
    row_count: int = 0,
    note: str = "",
) -> None:
    if telemetry_out is None:
        return
    telemetry_out.append(
        {
            "stage": stage,
            "collector": collector,
            "api_or_table": table_name,
            "api_version": "logs-v1",
            "status": status,
            "duration_ms": round(max(0.0, (time.perf_counter() - start_ts) * 1000.0), 2),
            "row_count": int(row_count),
            "note": note[:240],
        }
    )


def run_kql(
    client: LogsQueryClient,
    workspace_id: str,
    kql: str,
    hours: int = 24,
    *,
    telemetry_out: list[dict[str, Any]] | None = None,
    stage: str = "telemetry",
    collector: str = "log_analytics",
    table_name: str = "",
) -> list[dict[str, Any]]:
    """Run a KQL query safely; distinguish unprovisioned tables from real query errors in telemetry."""
    start_ts = time.perf_counter()
    try:
        resp = client.query_workspace(
            workspace_id=workspace_id,
            query=kql,
            timespan=timedelta(hours=hours),
        )
        tables = resp.tables if resp.status == LogsQueryStatus.SUCCESS else getattr(resp, "partial_data", [])
        if not tables:
            _append_kql_telemetry(
                telemetry_out,
                stage=stage,
                collector=collector,
                table_name=table_name or collector,
                status="empty",
                start_ts=start_ts,
                row_count=0,
            )
            return []
        table = tables[0]
        cols = [c.name if hasattr(c, "name") else str(c) for c in table.columns]
        rows = [dict(zip(cols, row)) for row in table.rows]
        _append_kql_telemetry(
            telemetry_out,
            stage=stage,
            collector=collector,
            table_name=table_name or collector,
            status="ok" if rows else "empty",
            start_ts=start_ts,
            row_count=len(rows),
        )
        return rows
    except HttpResponseError as exc:
        status = "table_not_present" if is_missing_kql_table_error(exc) else "error"
        _append_kql_telemetry(
            telemetry_out,
            stage=stage,
            collector=collector,
            table_name=table_name or collector,
            status=status,
            start_ts=start_ts,
            row_count=0,
            note=str(exc),
        )
        return []
    except Exception as exc:
        status = "table_not_present" if is_missing_kql_table_error(exc) else "error"
        _append_kql_telemetry(
            telemetry_out,
            stage=stage,
            collector=collector,
            table_name=table_name or collector,
            status=status,
            start_ts=start_ts,
            row_count=0,
            note=str(exc),
        )
        return []


def execute_kql_with_telemetry(
    run_fn: Callable[..., list[dict[str, Any]]],
    client: LogsQueryClient,
    workspace_id: str,
    kql: str,
    *,
    hours: int = 24,
    telemetry_out: list[dict[str, Any]] | None = None,
    stage: str = "telemetry",
    collector: str = "log_analytics",
    table_name: str = "",
) -> list[dict[str, Any]]:
    """Invoke `run_fn` preserving 3/4-arg test doubles while emitting telemetry when requested."""
    if telemetry_out is None:
        return run_fn(client, workspace_id, kql) if hours == 24 else run_fn(client, workspace_id, kql, hours=hours)

    params = inspect.signature(run_fn).parameters
    if "telemetry_out" in params:
        return run_fn(
            client,
            workspace_id,
            kql,
            hours=hours,
            telemetry_out=telemetry_out,
            stage=stage,
            collector=collector,
            table_name=table_name,
        )

    start_ts = time.perf_counter()
    try:
        if hours != 24 and "hours" in params:
            rows = run_fn(client, workspace_id, kql, hours=hours)
        else:
            rows = run_fn(client, workspace_id, kql)
        _append_kql_telemetry(
            telemetry_out,
            stage=stage,
            collector=collector,
            table_name=table_name or collector,
            status="ok" if rows else "empty",
            start_ts=start_ts,
            row_count=len(rows),
        )
        return rows
    except Exception as exc:
        _append_kql_telemetry(
            telemetry_out,
            stage=stage,
            collector=collector,
            table_name=table_name or collector,
            status="table_not_present" if is_missing_kql_table_error(exc) else "error",
            start_ts=start_ts,
            row_count=0,
            note=str(exc),
        )
        return []


def _normalize_role_name(raw: str) -> str:
    val = (raw or "").strip().lower()
    return WORKLOAD_ROLE_ALIASES.get(val, raw.strip())


# Azure Monitor platform metrics for Microsoft.CognitiveServices/accounts, as exported to
# AzureMetrics. The OpenAI-era names and the Foundry Models names coexist on the same
# account, so each canonical key lists its aliases and takes the max (never the sum).
# Note: "GeneratedCompletionTokens" is not an Azure metric; GeneratedTokens is.
AOAI_METRIC_ALIASES: dict[str, tuple[str, ...]] = {
    "prompt_tokens": ("ProcessedPromptTokens", "InputTokens"),
    "completion_tokens": ("GeneratedTokens", "OutputTokens"),
    "total_tokens": ("TotalTokens",),
    "token_transactions": ("TokenTransaction",),
    "total_calls": ("TotalCalls", "ModelRequests"),
    "successful_calls": ("SuccessfulCalls",),
    "blocked_calls": ("BlockedCalls",),
    "client_errors": ("ClientErrors",),
    "server_errors": ("ServerErrors",),
    "estimated_cost": ("FoundryModelEstimatedCost",),
}
_METRIC_NAME_TO_KEY: dict[str, str] = {
    alias: key for key, aliases in AOAI_METRIC_ALIASES.items() for alias in aliases
}
AOAI_METRICS_WINDOW_HOURS = 24
AOAI_METRICS_KQL = f"""
AzureMetrics
| where TimeGenerated > ago({AOAI_METRICS_WINDOW_HOURS}h)
| where ResourceProvider == "MICROSOFT.COGNITIVESERVICES"
| where MetricName in ({format_kql_string_list(tuple(_METRIC_NAME_TO_KEY))})
| extend ResourceId = tolower(tostring(_ResourceId))
| summarize Total = sum(Total) by MetricName, ResourceId
"""


def _merge_metric_row(
    metrics_by_resource: dict[str, dict[str, float]], row: dict[str, Any]
) -> None:
    """Record one (resource, metric) total. A resource that streams to several workspaces
    reports the same series in each, so keep the max per metric rather than summing."""
    name = str(row.get("MetricName") or "")
    if name not in _METRIC_NAME_TO_KEY:
        return
    rid = str(row.get("ResourceId") or "").strip().lower()
    try:
        val = float(row.get("Total") or 0)
    except (TypeError, ValueError):
        return
    per_metric = metrics_by_resource.setdefault(rid, {})
    per_metric[name] = max(per_metric.get(name, 0.0), val)


def _finalize_metrics(metrics_by_resource: dict[str, dict[str, float]]) -> dict[str, Any]:
    """Collapse aliases per resource (max), then total across resources (sum)."""
    by_resource: dict[str, dict[str, float]] = {}
    totals: dict[str, float] = {key: 0.0 for key in AOAI_METRIC_ALIASES}
    for rid, per_metric in metrics_by_resource.items():
        canon: dict[str, float] = {}
        for key, aliases in AOAI_METRIC_ALIASES.items():
            vals = [per_metric[a] for a in aliases if a in per_metric]
            if vals:
                canon[key] = max(vals)
                totals[key] += canon[key]
        if canon:
            by_resource[rid] = {k: (round(v, 4) if k == "estimated_cost" else int(v)) for k, v in canon.items()}
    out: dict[str, Any] = {k: (round(v, 4) if k == "estimated_cost" else int(v)) for k, v in totals.items()}
    out["by_resource"] = by_resource
    out["window_hours"] = AOAI_METRICS_WINDOW_HOURS
    return out


def mine_application_logs(
    cfg: ConnectorConfig,
    workspace_ids: list[str],
    telemetry_out: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Query Log Analytics workspaces for Azure OpenAI diagnostics, OTel GenAI spans, and console AI hits."""
    cred = cfg.build_credential()
    client = LogsQueryClient(cred)
    ext_domains = get_external_ai_domains()
    otel_targets_kql = format_kql_string_list((*ext_domains, *NATIVE_AZURE_AI_KQL_TOKENS))
    log_markers_kql = format_kql_string_list(
        (*ext_domains, *NATIVE_AZURE_AI_KQL_TOKENS, *CONSOLE_LOG_EXTRA_MARKERS)
    )

    aoai_diag_summary: list[dict[str, Any]] = []
    metrics_by_resource: dict[str, dict[str, float]] = {}
    traces_by_workload: dict[str, list[TraceExecution]] = {}
    shadow_http_hits: dict[str, list[dict[str, Any]]] = {}
    console_ai_hits: dict[str, list[dict[str, Any]]] = {}
    activity_by_resource: dict[str, dict[str, Any]] = {}
    security_alerts_kql: list[dict[str, Any]] = []
    sentinel_incidents_kql: list[dict[str, Any]] = []
    storage_blob_access: list[dict[str, Any]] = []

    for ws_id in workspace_ids:
        if not ws_id:
            continue

        # 1. Native Azure OpenAI / Cognitive Services diagnostics + identity & token metrics
        aoai_diag_kql = """
        AzureDiagnostics
        | where ResourceProvider == "MICROSOFT.COGNITIVESERVICES"
        | extend CallerIp = tostring(column_ifexists("CallerIpAddress", "")),
                 Identity = coalesce(tostring(column_ifexists("CallerIdentity_s", "")), tostring(column_ifexists("Identity_s", "")), tostring(column_ifexists("AADObjectId_g", "")), "")
        | summarize Calls = count(), Errors = countif(toint(ResultSignature) >= 400) by OperationName, Category, _ResourceId, CallerIp, Identity
        | take 50
        """
        aoai_diag_summary.extend(
            execute_kql_with_telemetry(
                run_kql,
                client,
                ws_id,
                aoai_diag_kql,
                telemetry_out=telemetry_out,
                stage="app_logs",
                collector="aoai_diagnostics",
                table_name="AzureDiagnostics",
            )
        )

        for m in execute_kql_with_telemetry(
            run_kql,
            client,
            ws_id,
            AOAI_METRICS_KQL,
            telemetry_out=telemetry_out,
            stage="app_logs",
            collector="aoai_metrics",
            table_name="AzureMetrics",
        ):
            _merge_metric_row(metrics_by_resource, m)

        # 2. OTel GenAI spans from workspace-based App Insights (`AppDependencies` + `AppRequests`)
        otel_kql = f"""
        union isfuzzy=true AppDependencies, AppRequests
        | where TimeGenerated > ago(24h)
        | extend Props = parse_json(Properties)
        | extend OpName = tostring(Props["gen_ai.operation.name"]),
                 TargetCol = tostring(column_ifexists("Target", "")),
                 DataCol = tostring(column_ifexists("Data", "")),
                 AppRole = iff(isnotempty(tostring(column_ifexists("AppRoleName", ""))), tostring(column_ifexists("AppRoleName", "")), tostring(Props["workload.role"]))
        | where isnotempty(OpName) or TargetCol has_any ({otel_targets_kql})
        | project TimeGenerated, AppRoleName = AppRole, OperationId, Name, Target = TargetCol, Data = DataCol, DurationMs, Success,
                  OpName,
                  AgentName = tostring(Props["gen_ai.agent.name"]),
                  Model = tostring(Props["gen_ai.request.model"]),
                  Provider = tostring(Props["gen_ai.provider.name"]),
                  ConvId = tostring(Props["gen_ai.conversation.id"]),
                  ToolName = tostring(Props["gen_ai.tool.name"]),
                  ToolArgs = tostring(Props["gen_ai.tool.call.arguments"]),
                  ToolResult = tostring(Props["gen_ai.tool.call.result"]),
                  HandoffFrom = tostring(Props["gen_ai.handoff.from"]),
                  HandoffTo = tostring(Props["gen_ai.handoff.to"]),
                  TokensIn = toint(Props["gen_ai.usage.input_tokens"]),
                  TokensOut = toint(Props["gen_ai.usage.output_tokens"]),
                  TargetPeer = tostring(Props["server.address"]),
                  HitlRaw = tostring(Props["ai.hitl.required"])
        | order by TimeGenerated asc
        | take 500
        """
        span_rows = execute_kql_with_telemetry(
            run_kql,
            client,
            ws_id,
            otel_kql,
            telemetry_out=telemetry_out,
            stage="app_logs",
            collector="otel_genai_spans",
            table_name="AppDependencies+AppRequests",
        )

        grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for row in span_rows:
            wl = _normalize_role_name(str(row.get("AppRoleName") or ""))
            op_id = str(row.get("OperationId") or "unknown-op")
            grouped.setdefault((wl, op_id), []).append(row)

            target_text = f"{row.get('Target', '')} {row.get('TargetPeer', '')} {row.get('Data', '')}"
            for dom in ext_domains:
                if dom in target_text:
                    shadow_http_hits.setdefault(wl, []).append(
                        {
                            "timestamp": str(row.get("TimeGenerated", "")),
                            "domain": dom,
                            "model": row.get("Model") or "",
                            "target": row.get("Target") or dom,
                            "source": "AppDependencies",
                        }
                    )

        for (wl, op_id), rows in grouped.items():
            spans: list[AgentSpanNode] = []
            conv_id = op_id
            for r in rows:
                if r.get("ConvId"):
                    conv_id = str(r["ConvId"])
                hitl_val: bool | None = None
                hitl_raw = str(r.get("HitlRaw") or "").strip().lower()
                tool_res_str = str(r.get("ToolResult") or "")
                if hitl_raw in ("true", "1", "yes"):
                    hitl_val = True
                elif hitl_raw in ("false", "0", "no") or '"hitl_approval": false' in tool_res_str.lower():
                    hitl_val = False
                elif '"hitl_approval": true' in tool_res_str.lower():
                    hitl_val = True
                spans.append(
                    AgentSpanNode(
                        timestamp=str(r.get("TimeGenerated", "")),
                        operation=str(r.get("OpName") or r.get("Name") or "http"),
                        agent_name=r.get("AgentName") or None,
                        model=r.get("Model") or None,
                        provider=r.get("Provider") or None,
                        tool_name=r.get("ToolName") or None,
                        tool_args=r.get("ToolArgs") or None,
                        tool_result=r.get("ToolResult") or None,
                        handoff_from=r.get("HandoffFrom") or None,
                        handoff_to=r.get("HandoffTo") or None,
                        tokens_in=int(r.get("TokensIn") or 0),
                        tokens_out=int(r.get("TokensOut") or 0),
                        duration_ms=float(r.get("DurationMs") or 0.0),
                        target_host=r.get("TargetPeer") or r.get("Target") or None,
                        success=bool(r.get("Success", True)),
                        hitl_required=hitl_val,
                    )
                )
            traces_by_workload.setdefault(wl, []).append(
                TraceExecution(
                    operation_id=op_id,
                    conversation_id=conv_id,
                    span_count=len(spans),
                    is_runaway_loop=len(spans) >= RUNAWAY_SPAN_THRESHOLD,
                    spans=spans,
                )
            )

        # 3. Container Apps & App Service Console Logs (catches stdout LLM logs even without App Insights)
        ca_logs_kql = f"""
        union isfuzzy=true ContainerAppConsoleLogs_CL, ContainerAppConsoleLogs
        | where TimeGenerated > ago(24h)
        | extend AppName = iff(isnotempty(tostring(column_ifexists("ContainerAppName_s", ""))), tostring(column_ifexists("ContainerAppName_s", "")), tostring(column_ifexists("ContainerAppName", ""))),
                 LogLine = iff(isnotempty(tostring(column_ifexists("Log_s", ""))), tostring(column_ifexists("Log_s", "")), tostring(column_ifexists("Log", "")))
        | where LogLine has_any ({log_markers_kql})
        | project TimeGenerated, AppName, LogLine
        | order by TimeGenerated desc
        | take 200
        """
        for row in execute_kql_with_telemetry(
            run_kql,
            client,
            ws_id,
            ca_logs_kql,
            telemetry_out=telemetry_out,
            stage="app_logs",
            collector="container_app_console",
            table_name="ContainerAppConsoleLogs_CL",
        ):
            app = str(row.get("AppName") or "").strip()
            line = str(row.get("LogLine") or "")
            if not app:
                m = re.search(r'"workload":\s*"([^"]+)"', line)
                if m:
                    app = m.group(1)
            if app and not line.startswith("NETFLOW_EGRESS"):
                console_ai_hits.setdefault(app, []).append(
                    {"timestamp": str(row.get("TimeGenerated", "")), "log": line[:400], "table": "ContainerAppConsoleLogs_CL"}
                )

        web_logs_kql = f"""
        AppServiceConsoleLogs
        | where TimeGenerated > ago(24h)
        | extend Line = tostring(column_ifexists("ResultDescription", ""))
        | where Line has_any ({log_markers_kql})
        | project TimeGenerated, ResourceId = tostring(_ResourceId), Line
        | order by TimeGenerated desc
        | take 100
        """
        for row in execute_kql_with_telemetry(
            run_kql,
            client,
            ws_id,
            web_logs_kql,
            telemetry_out=telemetry_out,
            stage="app_logs",
            collector="app_service_console",
            table_name="AppServiceConsoleLogs",
        ):
            rid = str(row.get("ResourceId") or "")
            app = rid.rsplit("/", 1)[-1] if rid else "app-contract-shadow"
            line = str(row.get("Line") or "")
            if not line.startswith("NETFLOW_EGRESS"):
                console_ai_hits.setdefault(app, []).append(
                    {"timestamp": str(row.get("TimeGenerated", "")), "log": line[:400], "table": "AppServiceConsoleLogs"}
                )

        # 4. Control-plane activity audit (`AzureActivity`, 7-day lookback)
        activity_kql = """
        AzureActivity
        | where TimeGenerated > ago(168h)
        | extend RP = toupper(iff(isnotempty(tostring(column_ifexists("ResourceProviderValue", ""))), tostring(column_ifexists("ResourceProviderValue", "")), tostring(column_ifexists("ResourceProvider", "")))),
                 OpVal = iff(isnotempty(tostring(column_ifexists("OperationNameValue", ""))), tostring(column_ifexists("OperationNameValue", "")), tostring(column_ifexists("OperationName", ""))),
                 ResourceId = tolower(tostring(_ResourceId))
        | where RP in (
            "MICROSOFT.COGNITIVESERVICES",
            "MICROSOFT.MACHINELEARNINGSERVICES",
            "MICROSOFT.APP",
            "MICROSOFT.WEB",
            "MICROSOFT.AUTHORIZATION",
            "MICROSOFT.NETWORK",
            "MICROSOFT.PURVIEW",
            "MICROSOFT.BOTSERVICE",
            "MICROSOFT.LOGIC",
            "MICROSOFT.DATABRICKS",
            "MICROSOFT.SYNAPSE",
            "MICROSOFT.CONTAINERINSTANCE"
        )
        | where isnotempty(ResourceId)
        | summarize LastEvent = max(TimeGenerated), Caller = take_any(Caller), Operations = make_set(OpVal, 10) by ResourceId
        | take 500
        """
        for row in execute_kql_with_telemetry(
            run_kql,
            client,
            ws_id,
            activity_kql,
            hours=168,
            telemetry_out=telemetry_out,
            stage="app_logs",
            collector="azure_activity_kql",
            table_name="AzureActivity",
        ):
            rid = str(row.get("ResourceId") or "").strip().lower()
            if not rid:
                continue
            last_event = str(row.get("LastEvent") or "")
            caller = str(row.get("Caller") or "")
            raw_ops = row.get("Operations") or []
            if isinstance(raw_ops, str):
                try:
                    parsed = json.loads(raw_ops)
                    ops = [str(o) for o in parsed if o] if isinstance(parsed, list) else [raw_ops]
                except ValueError:
                    ops = [raw_ops] if raw_ops else []
            elif isinstance(raw_ops, (list, tuple, set)):
                ops = [str(o) for o in raw_ops if o]
            else:
                ops = [str(raw_ops)] if raw_ops else []

            existing = activity_by_resource.get(rid)
            if existing is None:
                activity_by_resource[rid] = {
                    "last_event": last_event,
                    "caller": caller,
                    "operations": list(dict.fromkeys(ops)),
                }
            else:
                if last_event and last_event > existing["last_event"]:
                    existing["last_event"] = last_event
                    if caller:
                        existing["caller"] = caller
                elif not existing["caller"] and caller:
                    existing["caller"] = caller
                existing["operations"] = list(dict.fromkeys([*existing["operations"], *ops]))

        # 5. Defender for Cloud / AI Services security alerts (`SecurityAlert`, 7-day lookback)
        sec_alerts_kql = """
        SecurityAlert
        | where TimeGenerated > ago(168h)
        | extend ResourceId = tostring(column_ifexists("ResourceId", "")),
                 AltResourceId = tostring(column_ifexists("_ResourceId", "")),
                 SystemAlertId = tostring(column_ifexists("SystemAlertId", ""))
        | project TimeGenerated, AlertName, AlertSeverity, Status, ProductName, CompromisedEntity, Tactics, ResourceId, AltResourceId, SystemAlertId
        | order by TimeGenerated desc
        | take 50
        """
        for row in execute_kql_with_telemetry(
            run_kql,
            client,
            ws_id,
            sec_alerts_kql,
            hours=168,
            telemetry_out=telemetry_out,
            stage="app_logs",
            collector="defender_security_alerts_kql",
            table_name="SecurityAlert",
        ):
            security_alerts_kql.append(
                {
                    "time_generated_utc": str(row.get("TimeGenerated") or ""),
                    "alert_display_name": str(row.get("AlertName") or ""),
                    "severity": str(row.get("AlertSeverity") or ""),
                    "status": str(row.get("Status") or ""),
                    "product_name": str(row.get("ProductName") or ""),
                    "compromised_entity": str(row.get("CompromisedEntity") or ""),
                    "resource_id": str(row.get("ResourceId") or row.get("AltResourceId") or ""),
                    "system_alert_id": str(row.get("SystemAlertId") or ""),
                    "intent": str(row.get("Tactics") or ""),
                    "source": "law_security_alert",
                }
            )

        # 6. Microsoft Sentinel incidents (`SecurityIncident`, 7-day lookback)
        sentinel_kql = """
        SecurityIncident
        | where TimeGenerated > ago(168h)
        | summarize arg_max(TimeGenerated, *) by IncidentNumber
        | extend AlertIds = column_ifexists("AlertIds", dynamic([]))
        | project TimeGenerated, IncidentNumber, Title, Severity, Status, Classification, Owner, AlertIds
        | order by TimeGenerated desc
        | take 50
        """
        for row in execute_kql_with_telemetry(
            run_kql,
            client,
            ws_id,
            sentinel_kql,
            hours=168,
            telemetry_out=telemetry_out,
            stage="app_logs",
            collector="sentinel_incidents_kql",
            table_name="SecurityIncident",
        ):
            raw_alert_ids = row.get("AlertIds") or []
            if isinstance(raw_alert_ids, str):
                try:
                    parsed_ids = json.loads(raw_alert_ids)
                    alert_ids = [str(x) for x in parsed_ids if x] if isinstance(parsed_ids, list) else []
                except ValueError:
                    alert_ids = [raw_alert_ids] if raw_alert_ids else []
            elif isinstance(raw_alert_ids, (list, tuple, set)):
                alert_ids = [str(x) for x in raw_alert_ids if x]
            else:
                alert_ids = []
            sentinel_incidents_kql.append(
                {
                    "time_generated_utc": str(row.get("TimeGenerated") or ""),
                    "incident_number": str(row.get("IncidentNumber") or ""),
                    "title": str(row.get("Title") or ""),
                    "severity": str(row.get("Severity") or ""),
                    "status": str(row.get("Status") or ""),
                    "classification": str(row.get("Classification") or ""),
                    "owner": str(row.get("Owner") or ""),
                    "alert_ids": alert_ids,
                    "source": "law_sentinel_incident",
                }
            )

        # 7. Azure Storage / ADLS data-plane audit (`StorageBlobLogs`, 24h lookback, R094 / R13)
        blob_kql = """
        StorageBlobLogs
        | where TimeGenerated > ago(24h)
        | summarize Calls = count(), BytesRead = sum(tolong(ResponseBodySize)), BytesWritten = sum(tolong(RequestBodySize)), LastSeen = max(TimeGenerated)
          by AccountName, OperationName, AuthenticationType, CallerIpAddress, RequesterObjectId = tostring(column_ifexists("RequesterObjectId", ""))
        | order by Calls desc
        | take 50
        """
        for row in execute_kql_with_telemetry(
            run_kql,
            client,
            ws_id,
            blob_kql,
            hours=24,
            telemetry_out=telemetry_out,
            stage="app_logs",
            collector="storage_blob_access_kql",
            table_name="StorageBlobLogs",
        ):
            storage_blob_access.append(
                {
                    "account_name": str(row.get("AccountName") or ""),
                    "operation_name": str(row.get("OperationName") or ""),
                    "authentication_type": str(row.get("AuthenticationType") or ""),
                    "caller_ip": str(row.get("CallerIpAddress") or ""),
                    "requester_object_id": str(row.get("RequesterObjectId") or ""),
                    "calls": int(row.get("Calls") or 0),
                    "bytes_read": int(row.get("BytesRead") or 0),
                    "bytes_written": int(row.get("BytesWritten") or 0),
                    "last_seen": str(row.get("LastSeen") or ""),
                }
            )

    aoai_metrics = _finalize_metrics(metrics_by_resource)
    return {
        "aoai_diag_summary": aoai_diag_summary,
        "aoai_metrics": aoai_metrics,
        "traces_by_workload": traces_by_workload,
        "shadow_http_hits": shadow_http_hits,
        "console_ai_hits": console_ai_hits,
        "activity_by_resource": activity_by_resource,
        "security_alerts_kql": security_alerts_kql,
        "sentinel_incidents_kql": sentinel_incidents_kql,
        "storage_blob_access": storage_blob_access,
    }
