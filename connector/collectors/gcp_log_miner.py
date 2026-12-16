"""
Stage 2 Collector: GCP Cloud Logging v2 Audit & OTel GenAI Trace Miner (`connector/collectors/gcp_log_miner.py`).

Uses pure REST `POST https://logging.googleapis.com/v2/entries:list` to extract:
1. Admin Activity & Data Access Audit Logs (`cloudaudit.googleapis.com/activity` &
   `cloudaudit.googleapis.com/data_access`) for Vertex AI, Cloud Run, Discovery Engine,
   Model Armor, and GKE (R05 / R14).
2. OpenTelemetry `gen_ai.*` traces with dual-read support for current and legacy
   semantic conventions (`gen_ai.provider.name` / `gen_ai.system`,
   `gen_ai.usage.input_tokens` / `gen_ai.usage.prompt_tokens`, etc.) and
   `spanId` / `parentSpanId` ancestor reconstruction for multi-agent handoffs (R09 / O02).
3. Stdout / console AI markers (`console_ai_hits`, `shadow_http_hits`) with
   inline secret redaction at ingestion.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from gcp_config import GCPConnectorConfig, GCPHttpClient
from models import AgentSpanNode, TraceExecution
from redactor import redact_sensitive_text
from registry import (
    CONSOLE_LOG_EXTRA_MARKERS,
    RUNAWAY_SPAN_THRESHOLD,
    get_external_ai_domains,
)

LOGGING_V2_ENTRIES_LIST_URL = "https://logging.googleapis.com/v2/entries:list"
MONITORING_V3_BASE = "https://monitoring.googleapis.com/v3"

_AUDITED_GCP_SERVICES = (
    "aiplatform.googleapis.com",
    "run.googleapis.com",
    "cloudfunctions.googleapis.com",
    "discoveryengine.googleapis.com",
    "modelarmor.googleapis.com",
    "container.googleapis.com",
    "compute.googleapis.com",
    "dns.googleapis.com",
    "bigquery.googleapis.com",
    "documentai.googleapis.com",
    "dialogflow.googleapis.com",
    "vision.googleapis.com",
    "language.googleapis.com",
    "speech.googleapis.com",
    "texttospeech.googleapis.com",
    "translate.googleapis.com",
)

_MANAGED_AI_USAGE_SERVICES = {
    "documentai.googleapis.com",
    "dialogflow.googleapis.com",
    "vision.googleapis.com",
    "language.googleapis.com",
    "speech.googleapis.com",
    "texttospeech.googleapis.com",
    "translate.googleapis.com",
}

_CREATION_METHOD_RE = re.compile(r"(?:^|\.)(create|insert|deploy)", re.IGNORECASE)
_NETWORK_POLICY_METHOD_RE = re.compile(
    r"(firewall|securitypolic|router|forwardingrule|networkattachment|responsepolic|policies\.)",
    re.IGNORECASE,
)


def _merge_activity_entry(
    activity_by_resource: dict[str, dict[str, Any]],
    resource_key: str,
    last_event: str,
    caller: str,
    ops: list[str],
    *,
    is_data_access: bool = False,
) -> None:
    clean_key = str(resource_key or "").strip().lower()
    if not clean_key:
        return
    clean_ops = list(dict.fromkeys(str(o) for o in ops if o))
    is_create = any(_CREATION_METHOD_RE.search(op) for op in clean_ops)
    created_by = caller if (is_create and caller) else ""
    existing = activity_by_resource.get(clean_key)
    if existing is None:
        activity_by_resource[clean_key] = {
            "last_event": str(last_event or ""),
            "caller": str(caller or ""),
            "created_by": created_by,
            "operations": clean_ops,
            "data_access_observed": is_data_access,
        }
        return
    if last_event and last_event > existing["last_event"]:
        existing["last_event"] = last_event
        if caller:
            existing["caller"] = caller
    elif not existing["caller"] and caller:
        existing["caller"] = caller
    if created_by and not existing.get("created_by"):
        existing["created_by"] = created_by
    existing["operations"] = list(dict.fromkeys([*existing["operations"], *clean_ops]))
    if is_data_access:
        existing["data_access_observed"] = True


def _mine_gcp_monitoring_metrics(
    http: GCPHttpClient,
    project_ids: tuple[str, ...],
    since_iso: str,
    end_iso: str,
) -> dict[str, dict[str, Any]]:
    """Query Cloud Monitoring v3 `timeSeries` for Vertex Endpoint & Cloud Run usage metrics."""
    metrics_by_resource: dict[str, dict[str, Any]] = {}
    metric_specs = (
        ("aiplatform.googleapis.com/prediction/online/prediction_count", "endpoint_id"),
        ("run.googleapis.com/request_count", "service_name"),
    )
    for pid in project_ids:
        ts_url = f"{MONITORING_V3_BASE}/projects/{pid}/timeSeries"
        for mtype, label_key in metric_specs:
            resp = http.request(
                "GET",
                ts_url,
                params={
                    "filter": f'metric.type = "{mtype}"',
                    "interval.startTime": since_iso,
                    "interval.endTime": end_iso,
                    "view": "FULL",
                    "pageSize": 200,
                },
                ignore_statuses=(400, 403, 404),
            )
            for series in resp.get("timeSeries") or []:
                if not isinstance(series, dict):
                    continue
                res_labels = ((series.get("resource") or {}).get("labels") or {})
                target_id = str(res_labels.get(label_key) or "").strip()
                if not target_id:
                    continue
                total_count = 0
                latest_ts = ""
                for pt in series.get("points") or []:
                    if not isinstance(pt, dict):
                        continue
                    val_obj = pt.get("value") if isinstance(pt.get("value"), dict) else {}
                    raw_val = val_obj.get("int64Value")
                    if raw_val is None:
                        raw_val = val_obj.get("doubleValue")
                    try:
                        total_count += int(float(raw_val or 0))
                    except (TypeError, ValueError):
                        pass
                    end_t = str(((pt.get("interval") or {}).get("endTime") or ""))
                    if end_t and end_t > latest_ts:
                        latest_ts = end_t
                key = target_id.lower()
                existing = metrics_by_resource.get(key)
                if existing is None:
                    metrics_by_resource[key] = {
                        "metric_type": mtype,
                        "call_count_24h": total_count,
                        "last_metric_ts": latest_ts,
                    }
                else:
                    existing["call_count_24h"] += total_count
                    if latest_ts and latest_ts > existing["last_metric_ts"]:
                        existing["last_metric_ts"] = latest_ts
    return metrics_by_resource


def _extract_workload_from_entry(entry: dict[str, Any], payload: dict[str, Any]) -> str:
    res = entry.get("resource") if isinstance(entry.get("resource"), dict) else {}
    labels = res.get("labels") if isinstance(res.get("labels"), dict) else {}
    entry_labels = entry.get("labels") if isinstance(entry.get("labels"), dict) else {}
    attrs = payload.get("attributes") if isinstance(payload.get("attributes"), dict) else {}

    for cand in (
        payload.get("workload"),
        payload.get("service_name"),
        attrs.get("service.name"),
        attrs.get("workload.role"),
        labels.get("service_name"),
        labels.get("reasoning_engine_id"),
        labels.get("endpoint_id"),
        labels.get("container_name"),
        entry_labels.get("k8s-pod/app"),
    ):
        if cand:
            return str(cand).strip().rsplit("/", 1)[-1]
    return "unknown-gcp-workload"


def _flatten_nested_dict(obj: dict[str, Any], prefix: str = "", depth: int = 0) -> dict[str, Any]:
    """Flatten nested JSON dicts (e.g. `gen_ai.operation.name`) to dotted keys."""
    out: dict[str, Any] = {}
    if depth > 6 or not isinstance(obj, dict):
        return out
    for k, v in obj.items():
        key_str = str(k)
        full_key = f"{prefix}.{key_str}" if prefix else key_str
        out[full_key] = v
        if isinstance(v, dict):
            out.update(_flatten_nested_dict(v, full_key, depth + 1))
    return out


def _entry_dedupe_key(entry: dict[str, Any]) -> tuple[str, ...]:
    """Deduplicate merged Cloud Logging entries by `(insertId, timestamp, logName)`."""
    insert_id = str(entry.get("insertId") or "").strip()
    ts = str(entry.get("timestamp") or entry.get("receiveTimestamp") or "").strip()
    log_name = str(entry.get("logName") or "").strip()
    if insert_id:
        return ("id", insert_id, ts, log_name)
    return (
        "fallback",
        ts,
        log_name,
        str(entry.get("spanId") or ""),
        str(entry.get("trace") or ""),
        str(entry.get("textPayload") or "")[:80],
    )


def _flatten_otel_fields(payload: dict[str, Any], entry: dict[str, Any]) -> dict[str, Any]:
    """Read OTel GenAI fields supporting flat dotted keys, nested `attributes`, and nested dicts."""
    attrs = payload.get("attributes") if isinstance(payload.get("attributes"), dict) else {}
    merged: dict[str, Any] = {}
    merged.update(_flatten_nested_dict(attrs))
    merged.update(attrs)
    merged.update(_flatten_nested_dict(payload))
    merged.update(payload)

    def _pick(*keys: str) -> Any:
        for k in keys:
            val = merged.get(k)
            if val not in (None, ""):
                return val
        return None

    op_name = _pick("gen_ai.operation.name", "operation")
    agent_name = _pick("gen_ai.agent.name", "agent_name")
    model = _pick("gen_ai.request.model", "gen_ai.response.model", "model")
    provider = _pick("gen_ai.provider.name", "gen_ai.system", "provider")
    conv_id = _pick("gen_ai.conversation.id", "conversation_id")
    tool_name = _pick("gen_ai.tool.name", "tool_name")
    tool_call_id = _pick("gen_ai.tool.call.id", "tool_call_id")
    tool_args = _pick("gen_ai.tool.call.arguments", "tool_args")
    tool_result = _pick("gen_ai.tool.call.result", "tool_result")
    handoff_from = _pick("gen_ai.handoff.from", "handoff_from")
    handoff_to = _pick("gen_ai.handoff.to", "handoff_to")
    tokens_in = _pick("gen_ai.usage.input_tokens", "gen_ai.usage.prompt_tokens", "tokens_in")
    tokens_out = _pick("gen_ai.usage.output_tokens", "gen_ai.usage.completion_tokens", "tokens_out")
    target_host = _pick("server.address", "target_host", "url.full")
    duration_ms = _pick("duration_ms", "latency_ms")
    hitl_raw = _pick("ai.hitl.required", "hitl_required")

    trace_raw = str(entry.get("trace") or merged.get("trace_id") or merged.get("operation_id") or "").strip()
    op_id = trace_raw.rsplit("/", 1)[-1] if trace_raw else ""
    span_id = str(entry.get("spanId") or merged.get("span_id") or merged.get("spanId") or "").strip()
    parent_span_id = str(
        entry.get("parentSpanId")
        or merged.get("parent_span_id")
        or merged.get("parentSpanId")
        or ""
    ).strip()

    return {
        "timestamp": str(entry.get("timestamp") or entry.get("receiveTimestamp") or ""),
        "operation_id": op_id or "unknown-trace",
        "span_id": span_id,
        "parent_span_id": parent_span_id,
        "op_name": str(op_name or "").strip(),
        "agent_name": str(agent_name).strip() if agent_name else None,
        "model": str(model).strip() if model else None,
        "provider": str(provider).strip() if provider else None,
        "conv_id": str(conv_id).strip() if conv_id else None,
        "tool_name": str(tool_name).strip() if tool_name else None,
        "tool_call_id": str(tool_call_id).strip() if tool_call_id else None,
        "tool_args": json.dumps(tool_args) if isinstance(tool_args, (dict, list)) else (str(tool_args) if tool_args is not None else None),
        "tool_result": json.dumps(tool_result) if isinstance(tool_result, (dict, list)) else (str(tool_result) if tool_result is not None else None),
        "handoff_from": str(handoff_from).strip() if handoff_from else None,
        "handoff_to": str(handoff_to).strip() if handoff_to else None,
        "tokens_in": int(tokens_in or 0),
        "tokens_out": int(tokens_out or 0),
        "target_host": str(target_host).strip() if target_host else None,
        "duration_ms": float(duration_ms or 0.0),
        "hitl_raw": hitl_raw,
        "success": payload.get("success", True),
    }


def mine_gcp_logs(
    cfg: GCPConnectorConfig,
    client: GCPHttpClient | None = None,
    *,
    hours: int = 24,
) -> dict[str, Any]:
    """Query Cloud Logging v2 `entries:list` for Audit Logs, OTel GenAI spans, and console AI logs."""
    own_client = client is None
    http = client or GCPHttpClient(cfg)
    try:
        resource_names = list(cfg.logging_resource_names())
        now_utc = datetime.now(timezone.utc)
        end_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        since_iso = (now_utc - timedelta(hours=max(1, int(hours)))).strftime("%Y-%m-%dT%H:%M:%SZ")
        audit_since_iso = (now_utc - timedelta(hours=max(168, int(hours)))).strftime("%Y-%m-%dT%H:%M:%SZ")

        ext_domains = get_external_ai_domains()
        activity_by_resource: dict[str, dict[str, Any]] = {}
        managed_ai_usage: dict[str, dict[str, Any]] = {}
        network_policy_changes: list[dict[str, Any]] = []
        traces_by_workload: dict[str, list[TraceExecution]] = {}
        shadow_http_hits: dict[str, list[dict[str, Any]]] = {}
        console_ai_hits: dict[str, list[dict[str, Any]]] = {}
        collector_redacted_counts: dict[str, int] = {}
        data_access_events_count = 0

        # 1. Admin Activity & Data Access Audit Logs (R05 / R14 / R37)
        service_filter = " OR ".join(f'protoPayload.serviceName="{svc}"' for svc in _AUDITED_GCP_SERVICES)
        audit_filter = (
            f'timestamp >= "{audit_since_iso}" '
            f'AND (logName:"cloudaudit.googleapis.com%2Factivity" OR logName:"cloudaudit.googleapis.com%2Fdata_access") '
            f'AND ({service_filter})'
        )
        audit_entries = http.paginate(
            "POST",
            LOGGING_V2_ENTRIES_LIST_URL,
            "entries",
            json_body={
                "resourceNames": resource_names,
                "filter": audit_filter,
                "orderBy": "timestamp desc",
                "pageSize": 250,
            },
            page_token_in_body=True,
        )
        for entry in audit_entries:
            proto = entry.get("protoPayload") if isinstance(entry.get("protoPayload"), dict) else {}
            svc_name = str(proto.get("serviceName") or "").strip().lower()
            rname = str(proto.get("resourceName") or "").strip()
            log_name = str(entry.get("logName") or "")
            is_data_access = "data_access" in log_name
            if is_data_access:
                data_access_events_count += 1
            auth_info = proto.get("authenticationInfo") if isinstance(proto.get("authenticationInfo"), dict) else {}
            caller = str(auth_info.get("principalEmail") or "")
            method_name = str(proto.get("methodName") or "")
            ts = str(entry.get("timestamp") or "")
            ops = [method_name] if method_name else []

            if svc_name in _MANAGED_AI_USAGE_SERVICES:
                usage = managed_ai_usage.setdefault(
                    svc_name,
                    {
                        "service": svc_name,
                        "callers": [],
                        "operations": [],
                        "last_event": ts,
                        "event_count": 0,
                        "data_access_observed": False,
                    },
                )
                usage["event_count"] += 1
                if caller and caller not in usage["callers"]:
                    usage["callers"].append(caller)
                if method_name and method_name not in usage["operations"]:
                    usage["operations"].append(method_name)
                if ts and ts > usage["last_event"]:
                    usage["last_event"] = ts
                if is_data_access:
                    usage["data_access_observed"] = True

            if svc_name in ("compute.googleapis.com", "dns.googleapis.com") and _NETWORK_POLICY_METHOD_RE.search(method_name):
                network_policy_changes.append(
                    {
                        "timestamp": ts,
                        "service": svc_name,
                        "method": method_name,
                        "resource_name": rname,
                        "caller": caller,
                    }
                )
                continue

            if not rname:
                continue
            _merge_activity_entry(activity_by_resource, rname, ts, caller, ops, is_data_access=is_data_access)
            short = rname.rsplit("/", 1)[-1]
            if short:
                _merge_activity_entry(activity_by_resource, short, ts, caller, ops, is_data_access=is_data_access)

        # 1b. Cloud Monitoring v3 metrics (R30 / R14)
        metrics_by_resource = _mine_gcp_monitoring_metrics(http, cfg.effective_projects(), since_iso, end_iso)

        # 2a. Structured OTel GenAI Traces (flat dotted keys + nested dicts)
        otel_filter = (
            f'timestamp >= "{since_iso}" '
            'AND (jsonPayload."gen_ai.operation.name":* '
            'OR jsonPayload.attributes."gen_ai.operation.name":* '
            'OR jsonPayload.gen_ai.operation.name:* '
            'OR jsonPayload.attributes.gen_ai.operation.name:* '
            'OR jsonPayload.operation:*)'
        )
        otel_entries = http.paginate(
            "POST",
            LOGGING_V2_ENTRIES_LIST_URL,
            "entries",
            json_body={
                "resourceNames": resource_names,
                "filter": otel_filter,
                "orderBy": "timestamp asc",
                "pageSize": 500,
            },
            page_token_in_body=True,
        )

        # 2b. Targeted AI domain/marker textPayload, jsonPayload.message, and httpRequest.requestUrl query
        target_terms = list(dict.fromkeys([*ext_domains, "aiplatform.googleapis.com", *CONSOLE_LOG_EXTRA_MARKERS]))
        text_clauses = " OR ".join(f'textPayload:"{t}"' for t in target_terms)
        url_clauses = " OR ".join(f'httpRequest.requestUrl:"{t}"' for t in target_terms)
        msg_clauses = " OR ".join(f'jsonPayload.message:"{t}"' for t in target_terms)
        console_filter = (
            f'timestamp >= "{since_iso}" '
            f'AND ({text_clauses} OR {url_clauses} OR {msg_clauses})'
        )
        console_entries = http.paginate(
            "POST",
            LOGGING_V2_ENTRIES_LIST_URL,
            "entries",
            json_body={
                "resourceNames": resource_names,
                "filter": console_filter,
                "orderBy": "timestamp asc",
                "pageSize": 500,
            },
            page_token_in_body=True,
        )

        app_entries: list[dict[str, Any]] = []
        seen_entry_keys: set[tuple[str, ...]] = set()
        for entry in [*otel_entries, *console_entries]:
            ekey = _entry_dedupe_key(entry)
            if ekey in seen_entry_keys:
                continue
            seen_entry_keys.add(ekey)
            app_entries.append(entry)

        grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
        markers = (*ext_domains, "aiplatform.googleapis.com", *CONSOLE_LOG_EXTRA_MARKERS)

        for entry in app_entries:
            payload = entry.get("jsonPayload") if isinstance(entry.get("jsonPayload"), dict) else {}
            http_req = entry.get("httpRequest") if isinstance(entry.get("httpRequest"), dict) else {}
            req_url = str(http_req.get("requestUrl") or "")
            text_line = str(entry.get("textPayload") or "")
            wl = _extract_workload_from_entry(entry, payload)
            parsed = _flatten_otel_fields(payload, entry) if payload else {}

            if parsed and parsed.get("op_name"):
                grouped.setdefault((wl, parsed["operation_id"]), []).append(parsed)
                target_blob = f"{parsed.get('target_host') or ''} {payload.get('url', '')} {req_url}".lower()
                for dom in ext_domains:
                    if dom in target_blob:
                        shadow_http_hits.setdefault(wl, []).append(
                            {
                                "timestamp": parsed["timestamp"],
                                "domain": dom,
                                "model": parsed.get("model") or "",
                                "target": parsed.get("target_host") or dom,
                                "source": "CloudLogging:OTel",
                            }
                        )
                continue

            # Check console / stdout textPayload, jsonPayload.message, or httpRequest.requestUrl
            raw_line = text_line or str(payload.get("message") or payload.get("log") or "") or req_url
            if not raw_line or raw_line.startswith("NETFLOW_EGRESS"):
                continue
            low_line = raw_line.lower()
            if any(m.lower() in low_line for m in markers):
                if wl == "unknown-gcp-workload":
                    m = re.search(r'"workload"\s*:\s*"([^"]+)"', raw_line)
                    if m:
                        wl = m.group(1)
                clean_line, r_cnt = redact_sensitive_text(raw_line[:400])
                if r_cnt > 0:
                    collector_redacted_counts[wl] = collector_redacted_counts.get(wl, 0) + r_cnt
                matched_dom = next((d for d in ext_domains if d in low_line), "")
                if matched_dom:
                    shadow_http_hits.setdefault(wl, []).append(
                        {
                            "timestamp": str(entry.get("timestamp") or ""),
                            "domain": matched_dom,
                            "model": "",
                            "target": matched_dom,
                            "source": "CloudLogging:Console",
                        }
                    )
                console_ai_hits.setdefault(wl, []).append(
                    {
                        "timestamp": str(entry.get("timestamp") or ""),
                        "log": clean_line,
                        "table": "CloudLogging",
                        "domain": matched_dom,
                    }
                )

        # Reconstruct OTel span trees & parentSpanId -> child agent handoffs
        for (wl, op_id), rows in grouped.items():
            spans: list[AgentSpanNode] = []
            conv_id = op_id
            agent_by_span_id: dict[str, str] = {}
            parent_by_span_id: dict[str, str] = {}
            for r in rows:
                sid = r.get("span_id") or ""
                psid = r.get("parent_span_id") or ""
                op_val = r.get("op_name") or ""
                ag_val = r.get("agent_name") or ""
                if sid and psid and sid != psid:
                    parent_by_span_id[sid] = psid
                if sid and ag_val and op_val in ("invoke_agent", "invoke_workflow"):
                    agent_by_span_id[sid] = ag_val

            def _find_ancestor_agent(start_psid: str | None, child_agent: str) -> str | None:
                curr = start_psid
                visited: set[str] = set()
                while curr and curr not in visited:
                    visited.add(curr)
                    cand = agent_by_span_id.get(curr)
                    if cand and cand != child_agent:
                        return cand
                    curr = parent_by_span_id.get(curr)
                return None

            for r in rows:
                if r.get("conv_id"):
                    conv_id = str(r["conv_id"])
                raw_args = r.get("tool_args")
                raw_res = r.get("tool_result")
                clean_args, cnt_a = redact_sensitive_text(raw_args) if raw_args else (None, 0)
                clean_res, cnt_r = redact_sensitive_text(raw_res) if raw_res else (None, 0)
                if cnt_a + cnt_r > 0:
                    collector_redacted_counts[wl] = collector_redacted_counts.get(wl, 0) + cnt_a + cnt_r

                hitl_val: bool | None = None
                hitl_raw = r.get("hitl_raw")
                if isinstance(hitl_raw, bool):
                    hitl_val = hitl_raw
                elif hitl_raw is not None:
                    hlow = str(hitl_raw).strip().lower()
                    if hlow in ("true", "1", "yes"):
                        hitl_val = True
                    elif hlow in ("false", "0", "no"):
                        hitl_val = False
                if hitl_val is None and clean_res:
                    if '"hitl_approval": false' in clean_res.lower():
                        hitl_val = False
                    elif '"hitl_approval": true' in clean_res.lower():
                        hitl_val = True

                sid = r.get("span_id") or None
                psid = r.get("parent_span_id") or None
                op_val = r.get("op_name") or "http"
                ag_val = r.get("agent_name")
                handoff_from = r.get("handoff_from")
                if not handoff_from and psid and ag_val and op_val in ("invoke_agent", "invoke_workflow"):
                    handoff_from = _find_ancestor_agent(psid, ag_val)

                spans.append(
                    AgentSpanNode(
                        timestamp=r["timestamp"],
                        operation=op_val,
                        span_id=sid,
                        parent_span_id=psid,
                        agent_name=ag_val,
                        model=r.get("model"),
                        provider=r.get("provider"),
                        tool_name=r.get("tool_name"),
                        tool_call_id=r.get("tool_call_id"),
                        tool_args=clean_args,
                        tool_result=clean_res,
                        handoff_from=handoff_from,
                        handoff_to=r.get("handoff_to"),
                        tokens_in=int(r.get("tokens_in") or 0),
                        tokens_out=int(r.get("tokens_out") or 0),
                        duration_ms=float(r.get("duration_ms") or 0.0),
                        target_host=r.get("target_host"),
                        success=bool(r.get("success", True)),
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

        return {
            "traces_by_workload": traces_by_workload,
            "shadow_http_hits": shadow_http_hits,
            "console_ai_hits": console_ai_hits,
            "activity_by_resource": activity_by_resource,
            "managed_ai_usage": managed_ai_usage,
            "network_policy_changes": network_policy_changes,
            "metrics_by_resource": metrics_by_resource,
            "data_access_events_count": data_access_events_count,
            "collector_redacted_counts": collector_redacted_counts,
            "permission_warnings": list(http.permission_warnings),
        }
    finally:
        if own_client:
            http.close()
