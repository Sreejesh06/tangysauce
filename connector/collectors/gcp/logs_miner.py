"""
GCP Cloud Audit Logs, Cloud Trace (OTel GenAI) & Workload Log Miner
(`connector/collectors/gcp/logs_miner.py`).

Collects:
1. Project IAM `auditConfigs` verification (`DATA_READ`/`DATA_WRITE` for `aiplatform.googleapis.com`
   and `discoveryengine.googleapis.com`).
2. Cloud Audit Logs (`activity` and `data_access`) for AI & compute control-plane calls.
3. Cloud Trace (`cloudtrace.googleapis.com/v1`) OpenTelemetry GenAI spans (`invoke_agent`,
   `chat`, `execute_tool`, `gen_ai.*` labels) grouped by workload.
4. Cloud Run & Cloud Functions stdout logs (`NETFLOW_EGRESS` JSON + external AI console hits).
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from collectors.gcp.auth import (
    GcpRestError,
    as_dict,
    as_list,
    gcp_get_paginated,
    gcp_post_json,
    gcp_post_paginated,
    parse_project_ids,
    record_collector_error,
)
from registry import CONSOLE_LOG_EXTRA_MARKERS, RUNAWAY_SPAN_THRESHOLD, get_external_ai_domains

AUDITED_AI_SERVICES: tuple[str, ...] = (
    "aiplatform.googleapis.com",
    "discoveryengine.googleapis.com",
)
ALL_AUDIT_TRACKED_SERVICES: tuple[str, ...] = (
    "aiplatform.googleapis.com",
    "discoveryengine.googleapis.com",
    "run.googleapis.com",
    "cloudfunctions.googleapis.com",
    "apikeys.googleapis.com",
    "compute.googleapis.com",
)


def _check_data_access_audit_configs(
    project_ids: list[str],
    token: str,
    iam_policy_by_project: dict[str, dict[str, Any]],
    collector_errors: list[dict[str, str]],
) -> dict[str, bool]:
    enabled: dict[str, bool] = {svc: False for svc in AUDITED_AI_SERVICES}

    for pid in project_ids:
        policy = iam_policy_by_project.get(pid)
        if policy is None:
            try:
                policy = gcp_post_json(
                    f"https://cloudresourcemanager.googleapis.com/v1/projects/{pid}:getIamPolicy",
                    token,
                    body={"options": {"requestedPolicyVersion": 3}},
                )
                iam_policy_by_project[pid] = policy
            except Exception as exc:
                record_collector_error(
                    collector_errors,
                    "gcp.logs_miner.auditConfigs",
                    f"projects/{pid}",
                    exc,
                )
                continue

        audit_configs = policy.get("auditConfigs") or []
        for cfg in audit_configs:
            if not isinstance(cfg, dict):
                continue
            service = str(cfg.get("service") or "").strip().lower()
            log_types = {
                str(lc.get("logType") or "").upper()
                for lc in (cfg.get("auditLogConfigs") or [])
                if isinstance(lc, dict)
            }
            has_data_access = bool(log_types & {"DATA_READ", "DATA_WRITE"})
            if not has_data_access:
                continue
            if service == "allservices":
                for target in AUDITED_AI_SERVICES:
                    enabled[target] = True
            elif service in enabled:
                enabled[service] = True

    return enabled


def _mine_audit_logs(
    project_id: str,
    since_iso: str,
    token: str,
    collector_errors: list[dict[str, str]],
) -> list[dict[str, Any]]:
    svc_clauses = " OR ".join(f'protoPayload.serviceName="{s}"' for s in ALL_AUDIT_TRACKED_SERVICES)
    log_filter = (
        '(logName:"cloudaudit.googleapis.com%2Factivity" OR '
        'logName:"cloudaudit.googleapis.com%2Fdata_access") '
        f"AND ({svc_clauses}) "
        f'AND timestamp >= "{since_iso}"'
    )
    try:
        entries = gcp_post_paginated(
            "https://logging.googleapis.com/v2/entries:list",
            token,
            list_key="entries",
            body={
                "resourceNames": [f"projects/{project_id}"],
                "filter": log_filter,
                "orderBy": "timestamp desc",
                "pageSize": 100,
            },
            max_pages=2,
        )
    except Exception as exc:
        record_collector_error(collector_errors, "gcp.logs_miner.audit_logs", f"projects/{project_id}", exc)
        return []

    events: list[dict[str, Any]] = []
    for entry in entries:
        proto = as_dict(entry.get("protoPayload"))
        auth_info = as_dict(proto.get("authenticationInfo"))
        req_meta = as_dict(proto.get("requestMetadata"))
        status = as_dict(proto.get("status"))
        log_name = str(entry.get("logName") or "")
        events.append(
            {
                "timestamp": str(entry.get("timestamp") or ""),
                "project_id": project_id,
                "service_name": str(proto.get("serviceName") or ""),
                "method_name": str(proto.get("methodName") or ""),
                "principal_email": str(auth_info.get("principalEmail") or ""),
                "resource_name": str(proto.get("resourceName") or ""),
                "caller_ip": str(req_meta.get("callerIp") or ""),
                "log_type": "data_access" if "data_access" in log_name else "admin_activity",
                "status_code": int(status.get("code") or 0),
            }
        )
    return events


def _span_duration_ms(span: dict[str, Any]) -> float:
    start_s = str(span.get("startTime") or "")
    end_s = str(span.get("endTime") or "")
    if not start_s or not end_s:
        return 0.0
    try:
        start_dt = datetime.fromisoformat(start_s.replace("Z", "+00:00"))
        end_dt = datetime.fromisoformat(end_s.replace("Z", "+00:00"))
        return max(0.0, round((end_dt - start_dt).total_seconds() * 1000.0, 2))
    except ValueError:
        return 0.0


def _mine_cloud_traces(
    project_id: str,
    since_iso: str,
    token: str,
    collector_errors: list[dict[str, str]],
) -> dict[str, list[dict[str, Any]]]:
    try:
        traces = gcp_get_paginated(
            f"https://cloudtrace.googleapis.com/v1/projects/{project_id}/traces",
            token,
            list_key="traces",
            params={
                "view": "COMPLETE",
                "startTime": since_iso,
                "pageSize": 50,
            },
            max_pages=2,
        )
    except GcpRestError as exc:
        if exc.status_code != 404:
            record_collector_error(collector_errors, "gcp.logs_miner.cloud_trace", f"projects/{project_id}", exc)
        return {}
    except Exception as exc:
        record_collector_error(collector_errors, "gcp.logs_miner.cloud_trace", f"projects/{project_id}", exc)
        return {}

    traces_by_workload: dict[str, list[dict[str, Any]]] = {}
    for tr in traces:
        raw_spans = as_list(tr.get("spans"))
        if not raw_spans:
            continue

        parsed_spans: list[dict[str, Any]] = []
        workload_key = ""
        conversation_id = ""
        has_genai_signal = False

        for sp in raw_spans:
            if not isinstance(sp, dict):
                continue
            labels = as_dict(sp.get("labels"))
            sp_name = str(sp.get("name") or "")
            op_name = str(labels.get("gen_ai.operation.name") or sp_name or "")
            agent_name = str(labels.get("gen_ai.agent.name") or labels.get("agent.name") or "") or None
            model = str(labels.get("gen_ai.request.model") or labels.get("gen_ai.response.model") or "") or None
            provider = str(labels.get("gen_ai.system") or "") or None
            tool_name = str(labels.get("gen_ai.tool.name") or "") or None
            tool_args = str(labels.get("ai.tool.args") or "") or None
            tool_result = str(labels.get("ai.tool.result") or "") or None
            handoff_from = str(labels.get("ai.handoff.from") or "") or None
            handoff_to = str(labels.get("ai.handoff.to") or "") or None
            target_host = str(labels.get("server.address") or labels.get("net.peer.name") or "") or None

            if not workload_key:
                workload_key = str(
                    labels.get("service.name")
                    or labels.get("cloud_run.service")
                    or labels.get("faas.name")
                    or agent_name
                    or ""
                ).strip()
            if not conversation_id:
                conversation_id = str(labels.get("gen_ai.conversation.id") or labels.get("conversation_id") or "")

            if (
                any(k.startswith("gen_ai.") or k.startswith("ai.") for k in labels)
                or any(tok in op_name.lower() for tok in ("invoke_agent", "execute_tool", "chat", "gemini", "vertex"))
            ):
                has_genai_signal = True

            tokens_in = int(labels.get("gen_ai.usage.input_tokens") or 0)
            tokens_out = int(labels.get("gen_ai.usage.output_tokens") or 0)
            hitl_raw = labels.get("ai.hitl.required")
            hitl_required = (
                None
                if hitl_raw is None
                else str(hitl_raw).strip().lower() in ("1", "true", "yes")
            )

            parsed_spans.append(
                {
                    "timestamp": str(sp.get("startTime") or ""),
                    "operation": op_name,
                    "agent_name": agent_name,
                    "model": model,
                    "provider": provider,
                    "tool_name": tool_name,
                    "tool_args": tool_args,
                    "tool_result": tool_result,
                    "handoff_from": handoff_from,
                    "handoff_to": handoff_to,
                    "tokens_in": tokens_in,
                    "tokens_out": tokens_out,
                    "duration_ms": _span_duration_ms(sp),
                    "target_host": target_host,
                    "success": str(labels.get("error") or "").lower() != "true",
                    "hitl_required": hitl_required,
                }
            )

        if not has_genai_signal:
            continue

        key = workload_key or f"gcp-trace-{project_id}"
        traces_by_workload.setdefault(key, []).append(
            {
                "operation_id": str(tr.get("traceId") or ""),
                "conversation_id": conversation_id or str(tr.get("traceId") or ""),
                "span_count": len(parsed_spans),
                "is_runaway_loop": len(parsed_spans) >= RUNAWAY_SPAN_THRESHOLD,
                "spans": parsed_spans,
            }
        )
    return traces_by_workload


def _mine_workload_stdout_logs(
    project_id: str,
    since_iso: str,
    token: str,
    collector_errors: list[dict[str, str]],
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, list[dict[str, Any]]]]:
    ext_domains = tuple(get_external_ai_domains())
    log_filter = (
        '(resource.type="cloud_run_revision" OR resource.type="cloud_function" '
        'OR resource.type="cloud_run_job") '
        f'AND timestamp >= "{since_iso}"'
    )
    try:
        entries = gcp_post_paginated(
            "https://logging.googleapis.com/v2/entries:list",
            token,
            list_key="entries",
            body={
                "resourceNames": [f"projects/{project_id}"],
                "filter": log_filter,
                "orderBy": "timestamp desc",
                "pageSize": 250,
            },
            max_pages=2,
        )
    except Exception as exc:
        record_collector_error(
            collector_errors,
            "gcp.logs_miner.workload_stdout",
            f"projects/{project_id}",
            exc,
        )
        return {}, {}

    egress_by_workload: dict[str, list[dict[str, Any]]] = {}
    console_ai_hits: dict[str, list[dict[str, Any]]] = {}
    markers = ext_domains + ("generativelanguage.googleapis.com", "aiplatform.googleapis.com") + CONSOLE_LOG_EXTRA_MARKERS

    for entry in entries:
        resource = as_dict(entry.get("resource"))
        res_labels = as_dict(resource.get("labels"))
        workload = str(
            res_labels.get("service_name")
            or res_labels.get("function_name")
            or res_labels.get("job_name")
            or ""
        ).strip()
        ts = str(entry.get("timestamp") or "")

        text_line = str(entry.get("textPayload") or "")
        if not text_line and isinstance(entry.get("jsonPayload"), dict):
            text_line = json.dumps(entry["jsonPayload"])
        if not text_line:
            continue

        stripped_line = text_line.strip()
        if stripped_line.startswith("NETFLOW_EGRESS "):
            raw_json = stripped_line[len("NETFLOW_EGRESS ") :].strip()
            try:
                payload = json.loads(raw_json)
            except ValueError:
                payload = None
            if isinstance(payload, dict):
                wl_name = str(payload.get("workload") or workload or "gcp-workload").strip()
                tls_sni = str(payload.get("tls_sni") or "").lower()
                is_ext = any(dom in tls_sni for dom in ext_domains)
                instrumented = payload.get("app_insights_instrumented")
                trace_enabled = payload.get("cloud_trace_enabled")
                uninstrumented = (instrumented is False) or (trace_enabled is False)
                egress_by_workload.setdefault(wl_name, []).append(
                    {
                        "timestamp": ts,
                        "src_ip": str(payload.get("src_ip") or ""),
                        "dst_ip": str(payload.get("dst_ip") or ""),
                        "dst_port": int(payload.get("dst_port") or 443),
                        "tls_sni": tls_sni,
                        "bytes_tx": int(payload.get("bytes_tx") or 0),
                        "bytes_rx": int(payload.get("bytes_rx") or 0),
                        "flow_count": 1,
                        "source_table": "cloud_run_stdout",
                        "workload_hint": wl_name,
                        "is_external_ai": is_ext,
                        "is_uninstrumented_shadow": uninstrumented,
                    }
                )

        low_line = text_line.lower()
        matched_markers = [m for m in markers if m.lower() in low_line]
        if matched_markers:
            wl_key = workload or "gcp-workload"
            console_ai_hits.setdefault(wl_key, []).append(
                {
                    "timestamp": ts,
                    "workload": wl_key,
                    "matched_markers": matched_markers,
                    "log": text_line[:300],
                }
            )

    return egress_by_workload, console_ai_hits


def collect_logs_and_traces(
    cfg: Any,
    token: str,
    *,
    iam_policy_by_project: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Collect Cloud Audit Logs, Data Access audit status, Cloud Trace GenAI spans, and stdout AI egress."""
    project_ids = parse_project_ids(cfg)
    collector_errors: list[dict[str, str]] = []
    policy_cache = iam_policy_by_project if iam_policy_by_project is not None else {}
    since_iso = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()

    data_access_logging_enabled = _check_data_access_audit_configs(
        project_ids, token, policy_cache, collector_errors
    )

    audit_events: list[dict[str, Any]] = []
    otel_traces_by_workload: dict[str, list[dict[str, Any]]] = {}
    egress_by_workload: dict[str, list[dict[str, Any]]] = {}
    console_ai_hits: dict[str, list[dict[str, Any]]] = {}

    for pid in project_ids:
        audit_events.extend(_mine_audit_logs(pid, since_iso, token, collector_errors))

        for wl, traces in _mine_cloud_traces(pid, since_iso, token, collector_errors).items():
            otel_traces_by_workload.setdefault(wl, []).extend(traces)

        pid_egress, pid_console = _mine_workload_stdout_logs(pid, since_iso, token, collector_errors)
        for wl, rows in pid_egress.items():
            egress_by_workload.setdefault(wl, []).extend(rows)
        for wl, rows in pid_console.items():
            console_ai_hits.setdefault(wl, []).extend(rows)

    return {
        "audit_events": audit_events,
        "data_access_logging_enabled": data_access_logging_enabled,
        "otel_traces_by_workload": otel_traces_by_workload,
        "egress_by_workload": egress_by_workload,
        "console_ai_hits": console_ai_hits,
        "collector_errors": collector_errors,
    }
