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

import json
import re
from datetime import timedelta
from typing import Any

from azure.core.exceptions import HttpResponseError
from azure.monitor.query import LogsQueryClient, LogsQueryStatus

from config import ConnectorConfig
from models import AgentSpanNode, TraceExecution
from registry import (
    CONSOLE_LOG_EXTRA_MARKERS,
    EXTERNAL_AI_DOMAINS,
    NATIVE_AZURE_AI_KQL_TOKEN,
    RUNAWAY_SPAN_THRESHOLD,
    WORKLOAD_ROLE_ALIASES,
    format_kql_string_list,
    get_external_ai_domains,
)


def run_kql(client: LogsQueryClient, workspace_id: str, kql: str, hours: int = 24) -> list[dict[str, Any]]:
    """Run a KQL query safely; missing or unpopulated tables return [] instead of crashing."""
    try:
        resp = client.query_workspace(
            workspace_id=workspace_id,
            query=kql,
            timespan=timedelta(hours=hours),
        )
        tables = resp.tables if resp.status == LogsQueryStatus.SUCCESS else getattr(resp, "partial_data", [])
        if not tables:
            return []
        table = tables[0]
        cols = [c.name if hasattr(c, "name") else str(c) for c in table.columns]
        return [dict(zip(cols, row)) for row in table.rows]
    except HttpResponseError:
        return []
    except Exception:
        return []


def _normalize_role_name(raw: str) -> str:
    val = (raw or "").strip().lower()
    return WORKLOAD_ROLE_ALIASES.get(val, raw.strip())


def mine_application_logs(cfg: ConnectorConfig, workspace_ids: list[str]) -> dict[str, Any]:
    """Query Log Analytics workspaces for Azure OpenAI diagnostics, OTel GenAI spans, and console AI hits."""
    cred = cfg.build_credential()
    client = LogsQueryClient(cred)
    ext_domains = get_external_ai_domains()
    otel_targets_kql = format_kql_string_list((*ext_domains, NATIVE_AZURE_AI_KQL_TOKEN))
    log_markers_kql = format_kql_string_list(
        (*ext_domains, NATIVE_AZURE_AI_KQL_TOKEN, *CONSOLE_LOG_EXTRA_MARKERS)
    )

    aoai_diag_summary: list[dict[str, Any]] = []
    aoai_metrics: dict[str, Any] = {
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "by_resource": {},
    }
    traces_by_workload: dict[str, list[TraceExecution]] = {}
    shadow_http_hits: dict[str, list[dict[str, Any]]] = {}
    console_ai_hits: dict[str, list[dict[str, Any]]] = {}
    activity_by_resource: dict[str, dict[str, Any]] = {}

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
        aoai_diag_summary.extend(run_kql(client, ws_id, aoai_diag_kql))

        metrics_kql = """
        AzureMetrics
        | where ResourceProvider == "MICROSOFT.COGNITIVESERVICES"
        | where MetricName in ("ProcessedPromptTokens", "GeneratedCompletionTokens")
        | extend ResourceId = tolower(tostring(_ResourceId))
        | summarize Total = sum(Total) by MetricName, ResourceId
        """
        for m in run_kql(client, ws_id, metrics_kql):
            val = int(m.get("Total") or 0)
            rid = str(m.get("ResourceId") or "").strip().lower()
            metric_name = m.get("MetricName")
            if metric_name == "ProcessedPromptTokens":
                aoai_metrics["prompt_tokens"] += val
                if rid:
                    entry = aoai_metrics["by_resource"].setdefault(rid, {"prompt_tokens": 0, "completion_tokens": 0})
                    entry["prompt_tokens"] += val
            elif metric_name == "GeneratedCompletionTokens":
                aoai_metrics["completion_tokens"] += val
                if rid:
                    entry = aoai_metrics["by_resource"].setdefault(rid, {"prompt_tokens": 0, "completion_tokens": 0})
                    entry["completion_tokens"] += val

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
        span_rows = run_kql(client, ws_id, otel_kql)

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
        for row in run_kql(client, ws_id, ca_logs_kql):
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
        for row in run_kql(client, ws_id, web_logs_kql):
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
        | where RP in ("MICROSOFT.COGNITIVESERVICES", "MICROSOFT.MACHINELEARNINGSERVICES", "MICROSOFT.APP", "MICROSOFT.WEB", "MICROSOFT.AUTHORIZATION", "MICROSOFT.NETWORK")
        | where isnotempty(ResourceId)
        | summarize LastEvent = max(TimeGenerated), Caller = take_any(Caller), Operations = make_set(OpVal, 10) by ResourceId
        | take 500
        """
        for row in run_kql(client, ws_id, activity_kql, hours=168):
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

    return {
        "aoai_diag_summary": aoai_diag_summary,
        "aoai_metrics": aoai_metrics,
        "traces_by_workload": traces_by_workload,
        "shadow_http_hits": shadow_http_hits,
        "console_ai_hits": console_ai_hits,
        "activity_by_resource": activity_by_resource,
    }
