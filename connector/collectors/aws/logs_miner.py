"""
AWS Stage 2: Application & Audit Telemetry Miner (`connector/collectors/aws/logs_miner.py`).

Mines bounded-lookback CloudWatch Logs and CloudTrail for the eight signal types:
`bedrock_invocation_log`, `sagemaker_invocation_log`, `ai_provider_sdk_log`, `agent_framework_log`,
`mcp_tool_event`, `agent_tool_execution_log`, `cloudtrail_bedrock_invoke`, `cloudtrail_sagemaker_invoke`.

Execution reconstruction is STRICTLY by explicit `execution_id` / `trace_id` / `parent_execution_id`.
Events without an `execution_id` are kept as classification evidence but are NEVER merged into an
execution by timestamp proximity. Telemetry gaps are reported explicitly (`missing_trace_id`,
`missing_execution_started`, `missing_terminal_execution_event`, `missing_tool_outcome:<tool>`,
`missing_human_approval_decision`). Raw prompt/response bodies are never stored.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from collectors.aws.auth import (
    AccessDeniedError,
    AWSSessionManager,
    as_dict,
    call_with_retry,
    classify_error,
    record_collector_error,
)
from collectors.aws.confidence import (
    EvidenceItem,
    EvidenceSource,
    EvidenceStrength,
    TelemetryCoverage,
    make_evidence_id,
)
from models import AgentSpanNode, TraceExecution
from registry import AWS_BEDROCK_INVOKE_EVENTS, AWS_SAGEMAKER_INVOKE_EVENTS, RUNAWAY_SPAN_THRESHOLD

MAX_EVIDENCE_PER_SIGNAL_PER_GROUP = 5
MAX_CLOUDTRAIL_PAGES = 3

TELEMETRY_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("bedrock_invocation_log", re.compile(r"\b(InvokeModel|InvokeModelWithResponseStream|Converse|ConverseStream|bedrock-runtime)\b", re.I), "Amazon Bedrock model invocation indicator in application logs."),
    ("sagemaker_invocation_log", re.compile(r"\b(InvokeEndpoint|InvokeEndpointAsync|sagemaker-runtime)\b", re.I), "Amazon SageMaker endpoint invocation indicator in application logs."),
    ("ai_provider_sdk_log", re.compile(r"\b(openai|anthropic|ollama|cohere|mistral|groq)\b", re.I), "Third-party AI provider SDK indicator in application logs."),
    ("agent_framework_log", re.compile(r"\b(langchain|langgraph|StateGraph|AgentExecutor|crewai|autogen)\b", re.I), "AI agent orchestration framework indicator in application logs."),
    ("mcp_tool_event", re.compile(r"\b(mcp|tools/call|tools/list|modelcontextprotocol)\b", re.I), "MCP tool discovery or invocation event in application logs."),
    ("agent_tool_execution_log", re.compile(r"\b(tool_use|tool_calls|function_call|select_tool|tool_selected|delegate_to|agent_handoff|tool_error|tool_failed|human_approval|approval_required)\b", re.I), "Agent tool selection/invocation/failure/approval/delegation event in application logs."),
)
_TOOL_NAME_RE = re.compile(r'"tool_name"\s*:\s*"([a-zA-Z0-9_.\-]+)"')
_GENERIC_TOOL_WORDS = frozenset(
    {"tool_use", "tool_calls", "function_call", "select_tool", "tool_selected", "delegate_to", "agent_handoff", "tool_error", "tool_failed", "human_approval", "approval_required"}
)

# structured event_type -> AgentSpanNode.operation (reuses the shared OTel-style operations)
_EVENT_TO_OPERATION = {
    "execution_started": "invoke_agent",
    "model_invoked": "chat",
    "external_api_called": "chat",
    "tool_discovered": "list_tools",
    "tool_selected": "select_tool",
    "tool_invoked": "execute_tool",
    "resource_accessed": "data_access",
    "state_transition": "state_transition",
    "agent_delegated": "invoke_agent",
    "human_approval_requested": "human_approval",
    "human_approval_granted": "human_approval",
    "human_approval_denied": "human_approval",
}


def _iso_from_ms(ms: Any) -> str:
    if isinstance(ms, (int, float)):
        return datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc).isoformat()
    return datetime.now(timezone.utc).isoformat()


def _pick(d: dict[str, Any], *keys: str) -> Any:
    for k in keys:
        if d.get(k) not in (None, ""):
            return d[k]
    return None


def parse_structured_event(msg: str) -> dict[str, Any] | None:
    """Return a normalized structured execution event if `msg` is JSON with an `event_type`."""
    try:
        rec = json.loads(msg)
    except (ValueError, TypeError):
        return None
    if not isinstance(rec, dict):
        return None
    et = _pick(rec, "event_type", "eventType")
    if not et:
        return None
    return {
        "event_type": str(et).lower(),
        "execution_id": _pick(rec, "execution_id", "executionId"),
        "trace_id": _pick(rec, "trace_id", "traceId"),
        "parent_execution_id": _pick(rec, "parent_execution_id", "parentExecutionId"),
        "agent_name": _pick(rec, "agent_name", "agentName", "agent_id"),
        "tool_name": _pick(rec, "tool_name", "toolName"),
        "model_id": _pick(rec, "model_id", "modelId"),
        "target_host": _pick(rec, "target_host", "targetHost"),
        "delegate_to": _pick(rec, "delegate_to", "delegateTo", "target_agent"),
        "tokens_in": int(_pick(rec, "tokens_in", "input_tokens") or 0),
        "tokens_out": int(_pick(rec, "tokens_out", "output_tokens") or 0),
        "timestamp": _pick(rec, "timestamp"),
    }


def correlate_executions(events: list[dict[str, Any]]) -> list[TraceExecution]:
    """Group structured events into executions by explicit `execution_id` ONLY and flag telemetry gaps."""
    by_exec: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in events:
        if ev.get("execution_id"):
            by_exec[str(ev["execution_id"])].append(ev)
    children: dict[str, list[str]] = defaultdict(list)
    for exec_id, evs in by_exec.items():
        for ev in evs:
            parent = ev.get("parent_execution_id")
            if parent and exec_id not in children[str(parent)]:
                children[str(parent)].append(exec_id)

    traces: list[TraceExecution] = []
    for exec_id, evs in by_exec.items():
        ordered = sorted(evs, key=lambda e: (str(e.get("timestamp") or ""), str(e.get("event_type"))))
        types = {e["event_type"] for e in ordered}
        trace_id = next((str(e["trace_id"]) for e in ordered if e.get("trace_id")), None)
        parent = next((str(e["parent_execution_id"]) for e in ordered if e.get("parent_execution_id")), None)

        missing: list[str] = []
        if trace_id is None:
            missing.append("missing_trace_id")
        if "execution_started" not in types:
            missing.append("missing_execution_started")
        if not ({"execution_completed", "execution_failed"} & types):
            missing.append("missing_terminal_execution_event")
        invoked = {str(e["tool_name"]) for e in ordered if e["event_type"] == "tool_invoked" and e.get("tool_name")}
        finished = {str(e["tool_name"]) for e in ordered if e["event_type"] in ("tool_succeeded", "tool_failed") and e.get("tool_name")}
        missing += [f"missing_tool_outcome:{t}" for t in sorted(invoked - finished)]
        if "human_approval_requested" in types and not ({"human_approval_granted", "human_approval_denied"} & types):
            missing.append("missing_human_approval_decision")

        spans: list[AgentSpanNode] = []
        last_agent: str | None = None
        for e in ordered:
            et = e["event_type"]
            if et == "execution_started" and e.get("agent_name"):
                last_agent = str(e["agent_name"])
            if et in ("tool_succeeded", "tool_failed"):
                for sp in reversed(spans):
                    if sp.tool_name == e.get("tool_name") and sp.operation == "execute_tool":
                        sp.success = et == "tool_succeeded"
                        sp.tool_result = "ok" if sp.success else "tool_failed"
                        break
                continue
            op = _EVENT_TO_OPERATION.get(et)
            if op is None:
                continue
            agent = e.get("agent_name") or last_agent
            spans.append(
                AgentSpanNode(
                    timestamp=str(e.get("timestamp") or ""),
                    operation=op,
                    agent_name=str(agent) if agent else None,
                    model=e.get("model_id"),
                    provider="aws.bedrock" if e.get("model_id") else None,
                    tool_name=e.get("tool_name"),
                    handoff_from=str(agent) if et == "agent_delegated" and agent else None,
                    handoff_to=str(e["delegate_to"]) if et == "agent_delegated" and e.get("delegate_to") else None,
                    tokens_in=int(e.get("tokens_in") or 0),
                    tokens_out=int(e.get("tokens_out") or 0),
                    target_host=e.get("target_host"),
                    success=et != "human_approval_denied",
                    hitl_required=True if op == "human_approval" else None,
                    execution_id=exec_id,
                    event_type=et,
                )
            )
        traces.append(
            TraceExecution(
                operation_id=exec_id,
                conversation_id=trace_id or exec_id,
                span_count=len(spans),
                is_runaway_loop=len(spans) >= RUNAWAY_SPAN_THRESHOLD,
                spans=spans,
                trace_id=trace_id,
                parent_execution_id=parent,
                child_execution_ids=sorted(children.get(exec_id, [])),
                missing_telemetry=missing,
            )
        )
    return sorted(traces, key=lambda t: t.operation_id)


class CheckpointStore:
    """Tiny JSON checkpoint (last-seen ms per account/region/log-group) for incremental mining."""

    def __init__(self, path: str = "") -> None:
        self.path = Path(path) if path else None
        self.data: dict[str, int] = {}
        if self.path and self.path.is_file():
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                self.data = {str(k): int(v) for k, v in raw.items()} if isinstance(raw, dict) else {}
            except (OSError, ValueError):
                self.data = {}

    def start_ms(self, key: str, floor_ms: int) -> int:
        return max(floor_ms, self.data.get(key, 0))

    def advance(self, key: str, ms: int) -> None:
        self.data[key] = max(self.data.get(key, 0), ms)

    def save(self) -> None:
        if self.path is None:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(self.data), encoding="utf-8")
        except OSError:
            pass


def _role_name(arn: str) -> str:
    return arn.rsplit("/", 1)[-1] if ":role/" in arn or ":assumed-role/" in arn or "instance-profile/" in arn else ""


def _fetch_events(logs: Any, group: str, start_ms: int, max_events: int, region: str) -> tuple[list[dict[str, Any]], int]:
    collected: list[dict[str, Any]] = []
    token: str | None = None
    max_ts = start_ms
    while len(collected) < max_events:
        kwargs: dict[str, Any] = {"logGroupName": group, "startTime": start_ms, "limit": min(100, max_events - len(collected))}
        if token:
            kwargs["nextToken"] = token
        resp = call_with_retry(logs.filter_log_events, service="cloudwatch", region=region, **kwargs)
        batch = resp.get("events") or []
        for ev in batch:
            ts = ev.get("timestamp")
            if isinstance(ts, int) and ts >= max_ts:
                max_ts = ts + 1
        collected.extend(batch)
        token = resp.get("nextToken")
        if not token or not batch:
            break
    return collected, max_ts


def mine_application_logs(
    sm: AWSSessionManager,
    cands: list[dict[str, Any]],
    *,
    account_id: str,
    lookback_hours: int,
    max_events: int,
    checkpoints: CheckpointStore,
    coverage: dict[str, TelemetryCoverage],
    errors: list[dict[str, str]],
) -> dict[str, Any]:
    evidence: list[EvidenceItem] = []
    structured: dict[str, list[dict[str, Any]]] = defaultdict(list)
    console_hits: dict[str, list[dict[str, str]]] = defaultdict(list)
    uncorrelated = 0
    floor_ms = int((datetime.now(timezone.utc) - timedelta(hours=lookback_hours)).timestamp() * 1000)

    for c in cands:
        cov = coverage.setdefault(c["workload_id"], TelemetryCoverage())
        if not c["log_groups"]:
            cov.partial_failures.append("no_log_group_associated")
            continue
        logs = sm.get_client("logs", c["region"])
        for group in c["log_groups"]:
            key = f"{account_id}|{c['region']}|{group}"
            per_signal: dict[str, int] = defaultdict(int)
            try:
                events, next_ms = _fetch_events(logs, group, checkpoints.start_ms(key, floor_ms), max_events, c["region"])
            except Exception as exc:  # noqa: BLE001
                cl = classify_error(exc, service="cloudwatch", region=c["region"])
                cov.partial_failures.append(f"logs:FilterLogEvents({group}): {cl.error_code}")
                record_collector_error(errors, "aws.logs_miner.filter_log_events", group, cl)
                continue
            cov.application_telemetry_inspected = True
            checkpoints.advance(key, next_ms)
            for ev in events:
                msg = str(ev.get("message", ""))
                observed = _iso_from_ms(ev.get("timestamp"))
                s_ev = parse_structured_event(msg)
                if s_ev is not None:
                    s_ev["timestamp"] = s_ev.get("timestamp") or observed
                    if s_ev.get("execution_id"):
                        structured[c["workload_id"]].append(s_ev)
                    else:
                        uncorrelated += 1  # kept as evidence below, never timestamp-merged
                for signal, pattern, summary in TELEMETRY_PATTERNS:
                    m = pattern.search(msg)
                    if not m or per_signal[signal] >= MAX_EVIDENCE_PER_SIGNAL_PER_GROUP:
                        continue
                    per_signal[signal] += 1
                    tool = (s_ev or {}).get("tool_name")
                    if not tool:
                        tm = _TOOL_NAME_RE.search(msg)
                        tool = tm.group(1) if tm and tm.group(1).lower() not in _GENERIC_TOOL_WORDS else None
                    evidence.append(
                        EvidenceItem(
                            evidence_id=make_evidence_id(c["workload_id"], EvidenceSource.APPLICATION_TELEMETRY, signal, f"{group}:{ev.get('timestamp')}:{m.group(0)}"),
                            workload_id=c["workload_id"], resource_id=c["resource_id"],
                            source=EvidenceSource.APPLICATION_TELEMETRY, signal_type=signal,
                            strength=EvidenceStrength.STRONG, summary=summary, observed_at=observed,
                            details={"log_group": group, "matched_indicator": m.group(0), "tool_name": tool,
                                     "event_type": (s_ev or {}).get("event_type"), "execution_id": (s_ev or {}).get("execution_id")},
                        )
                    )
                    console_hits[c["workload_id"]].append({"domain": m.group(0).lower(), "log": f"{signal}: {m.group(0)}"})
    traces_by_wl = {wid: correlate_executions(evs) for wid, evs in structured.items()}
    return {"evidence": evidence, "traces_by_workload": traces_by_wl, "console_ai_hits": dict(console_hits), "uncorrelated_event_count": uncorrelated}


def mine_cloudtrail(
    sm: AWSSessionManager,
    cands: list[dict[str, Any]],
    regions: list[str],
    *,
    lookback_hours: int,
    coverage: dict[str, TelemetryCoverage],
    errors: list[dict[str, str]],
) -> dict[str, Any]:
    """CloudTrail LookupEvents for Bedrock/SageMaker invocations, attributed only via explicit role/agent match."""
    evidence: list[EvidenceItem] = []
    feed: list[dict[str, Any]] = []
    start = datetime.now(timezone.utc) - timedelta(hours=lookback_hours)
    available = False
    for region in regions:
        ct = sm.get_client("cloudtrail", region)
        in_region = [c for c in cands if c["region"] == region]
        try:
            events: list[dict[str, Any]] = []
            token: str | None = None
            for _ in range(MAX_CLOUDTRAIL_PAGES):
                kw: dict[str, Any] = {"StartTime": start, "MaxResults": 50}
                if token:
                    kw["NextToken"] = token
                resp = call_with_retry(ct.lookup_events, service="cloudtrail", region=region, **kw)
                events += resp.get("Events", []) or []
                token = resp.get("NextToken")
                if not token:
                    break
            available = True
            for c in in_region:
                coverage.setdefault(c["workload_id"], TelemetryCoverage()).aws_audit_inspected = True
        except Exception as exc:  # noqa: BLE001
            cl = classify_error(exc, service="cloudtrail", region=region)
            record_collector_error(errors, "aws.logs_miner.cloudtrail", region, cl)
            for c in in_region:
                coverage.setdefault(c["workload_id"], TelemetryCoverage()).partial_failures.append(f"cloudtrail:LookupEvents: {cl.error_code}")
            continue

        for ev in events:
            name, source = str(ev.get("EventName", "")), str(ev.get("EventSource", ""))
            is_bedrock = "bedrock" in source and name in AWS_BEDROCK_INVOKE_EVENTS
            is_sm = "sagemaker" in source and name in AWS_SAGEMAKER_INVOKE_EVENTS
            if not (is_bedrock or is_sm):
                continue
            try:
                detail = json.loads(ev.get("CloudTrailEvent") or "{}")
            except ValueError:
                detail = {}
            ident = as_dict(detail.get("userIdentity"))
            issuer = as_dict(as_dict(ident.get("sessionContext")).get("sessionIssuer"))
            actor_role = _role_name(str(issuer.get("arn") or ident.get("arn") or ""))
            req = as_dict(detail.get("requestParameters"))
            ts = ev["EventTime"].isoformat() if isinstance(ev.get("EventTime"), datetime) else str(ev.get("EventTime") or "")
            feed.append({"timestamp": ts, "service_name": source, "method_name": name, "principal": str(ident.get("arn") or ev.get("Username") or ""), "region": region})
            signal = "cloudtrail_bedrock_invoke" if is_bedrock else "cloudtrail_sagemaker_invoke"
            for c in in_region:
                attributed = (actor_role and actor_role == _role_name(c["role_arn"])) or (
                    c["resource_type"] == "agent" and str(req.get("agentId") or "") == c["resource_id"]
                ) or (c["service"] == "sagemaker" and str(req.get("endpointName") or "") == c["name"])
                if not attributed:
                    continue
                evidence.append(
                    EvidenceItem(
                        evidence_id=make_evidence_id(c["workload_id"], EvidenceSource.AWS_AUDIT, signal, str(ev.get("EventId") or ts)),
                        workload_id=c["workload_id"], resource_id=c["resource_id"], source=EvidenceSource.AWS_AUDIT,
                        signal_type=signal, strength=EvidenceStrength.STRONG, observed_at=ts,
                        summary=f"CloudTrail recorded {source}:{name} by the workload's execution identity.",
                        details={"event_name": name, "event_source": source, "actor_role": actor_role},
                    )
                )
    return {"evidence": evidence, "audit_events": feed[:100], "cloudtrail_available": available}


# --------------------------------------------------------------------------- CloudWatch Logs Insights

INSIGHTS_QUERIES: dict[str, str] = {
    "bedrock_invocations": "stats count(*) as calls, sum(input.inputTokenCount) as tokens_in, sum(output.outputTokenCount) as tokens_out by modelId, identity.arn | sort calls desc | limit 25",
    "agentcore": "stats count(*) as events by @logStream | sort events desc | limit 25",
    "sagemaker": "stats count(*) as events by @logStream | sort events desc | limit 25",
    "vpc_flow": "stats sum(bytes) as bytes, count(*) as flows by dstAddr, dstPort | sort bytes desc | limit 25",
    "resolver_dns": "stats count(*) as queries by query_name | sort queries desc | limit 25",
    "network_firewall_alert": "filter event.alert.action = 'blocked' or event.alert.action = 'allowed' | stats count(*) as alerts by event.alert.signature | sort alerts desc | limit 25",
}


def run_insights_query(
    logs: Any, groups: list[str], query: str, *, start_ms: int, end_ms: int, region: str, poll_seconds: float = 1.0, max_polls: int = 30,
    sleep_fn: Any = None,
) -> list[dict[str, str]]:
    """`StartQuery` + polled `GetQueryResults`. Returns rows as {field: value}; raises on failure/timeouts."""
    import time as _time

    sleeper = sleep_fn or _time.sleep
    started = call_with_retry(
        logs.start_query, service="cloudwatch", region=region,
        logGroupNames=groups[:50], startTime=start_ms // 1000, endTime=end_ms // 1000, queryString=query, limit=100,
    )
    qid = started.get("queryId")
    for _ in range(max_polls):
        res = call_with_retry(logs.get_query_results, service="cloudwatch", region=region, queryId=qid)
        status = res.get("status")
        if status == "Complete":
            return [{f.get("field", ""): f.get("value", "") for f in row if not str(f.get("field", "")).startswith("@ptr")} for row in res.get("results", [])]
        if status in ("Failed", "Cancelled", "Timeout"):
            raise RuntimeError(f"Logs Insights query {status}")
        sleeper(poll_seconds)
    raise TimeoutError("Logs Insights query did not complete in time")


def mine_insights(
    sm: AWSSessionManager, regions: list[str], *, groups_by_kind: dict[str, Any], lookback_hours: int,
    errors: list[dict[str, str]], sleep_fn: Any = None,
) -> dict[str, list[dict[str, str]]]:
    """Run one Insights summary per log-group kind. A failing kind is recorded and skipped."""
    import time as _time

    now_ms = int(_time.time() * 1000)
    start_ms = now_ms - lookback_hours * 3600 * 1000
    out: dict[str, list[dict[str, str]]] = {}
    for region in regions:
        logs = sm.get_client("logs", region)
        for kind, groups in groups_by_kind.items():
            if isinstance(groups, dict):  # {region: [groups]}: a log group only exists in the region that owns it
                groups = groups.get(region, [])
            if not groups or kind not in INSIGHTS_QUERIES:
                continue
            try:
                rows = run_insights_query(logs, groups, INSIGHTS_QUERIES[kind], start_ms=start_ms, end_ms=now_ms, region=region, sleep_fn=sleep_fn)
            except Exception as exc:  # noqa: BLE001
                record_collector_error(errors, f"aws.logs_insights.{kind}", region, classify_error(exc, service="cloudwatch", region=region))
                continue
            out.setdefault(kind, []).extend(rows)
    return out


# --------------------------------------------------------------------------- TL-01 CloudTrail Lake data events

LAKE_INVOKE_EVENTS: tuple[str, ...] = (
    "InvokeModel", "InvokeModelWithResponseStream", "Converse", "ConverseStream", "InvokeAgent", "InvokeAgentRuntime",
    "InvokeEndpoint", "InvokeEndpointAsync", "Invoke",
)
LAKE_EVENT_SOURCES: tuple[str, ...] = (
    "bedrock.amazonaws.com", "bedrock-agentcore.amazonaws.com", "sagemaker.amazonaws.com", "lambda.amazonaws.com",
)
MAX_EVENT_DATA_STORES = 3


def _principal_role(arn: str) -> str:
    """Role name from an IAM role ARN or an STS `assumed-role/<role>/<session>` ARN (the session name is not the role)."""
    if ":assumed-role/" in arn:
        parts = arn.split(":assumed-role/", 1)[1].split("/")
        return parts[0] if parts else ""
    return _role_name(arn)


def build_lake_query(eds_id: str, start: datetime) -> str:
    """Aggregate-only SQL: event source/name, caller ARN and region. Request/response payload fields are never selected."""
    if not re.fullmatch(r"[A-Za-z0-9-]{1,128}", eds_id):
        raise ValueError("invalid event data store id")
    names = ", ".join(f"'{n}'" for n in LAKE_INVOKE_EVENTS)
    sources = ", ".join(f"'{s}'" for s in LAKE_EVENT_SOURCES)
    ts = start.strftime("%Y-%m-%d %H:%M:%S")
    return (
        f"SELECT eventSource, eventName, userIdentity.arn AS principal, awsRegion, COUNT(*) AS calls FROM {eds_id} "
        f"WHERE eventTime > '{ts}' AND eventSource IN ({sources}) AND eventName IN ({names}) "
        "GROUP BY eventSource, eventName, userIdentity.arn, awsRegion ORDER BY calls DESC LIMIT 200"
    )


def mine_cloudtrail_lake(
    sm: AWSSessionManager, cands: list[dict[str, Any]], regions: list[str], *, lookback_hours: int, coverage: dict[str, TelemetryCoverage],
    errors: list[dict[str, str]], perms: list[dict[str, str]] | None = None, sleep_fn: Any = None, max_polls: int = 30,
) -> dict[str, Any]:
    """`ListEventDataStores` -> `StartQuery` / `GetQueryResults`: actual InvokeModel / Converse / InvokeEndpoint / Lambda Invoke
    data events. Attribution is by explicit caller-role match only."""
    import time as _time

    from collectors.aws.common import get_op, list_op

    perms = perms if perms is not None else []
    sleeper = sleep_fn or _time.sleep
    start = datetime.now(timezone.utc) - timedelta(hours=max(1, lookback_hours))
    stores: list[dict[str, Any]] = []
    rows: list[dict[str, Any]] = []
    evidence: list[EvidenceItem] = []
    for region in regions:
        ct = sm.get_client("cloudtrail", region)
        for s in list_op(ct, "cloudtrail", "list_event_data_stores", "EventDataStores", region, errors, perms, token="NextToken", max_pages=2):
            arn = str(s.get("EventDataStoreArn") or "")
            if not arn or str(s.get("Status") or "ENABLED") not in ("ENABLED", "CREATED", "STARTING_INGESTION"):
                continue
            stores.append({"arn": arn, "name": s.get("Name") or "", "region": region, "multi_region": bool(s.get("MultiRegionEnabled")),
                           "organization": bool(s.get("OrganizationEnabled"))})
    for st in stores[:MAX_EVENT_DATA_STORES]:
        region, eds_id = st["region"], st["arn"].rsplit("/", 1)[-1]
        ct = sm.get_client("cloudtrail", region)
        try:
            query = build_lake_query(eds_id, start)
        except ValueError as exc:
            record_collector_error(errors, "aws.cloudtrail.StartQuery", region, exc)
            continue
        started = get_op(ct, "cloudtrail", "start_query", region, errors, perms, QueryStatement=query)
        qid = str(started.get("QueryId") or "")
        if not qid:
            continue
        result: dict[str, Any] = {}
        for _ in range(max_polls):
            result = get_op(ct, "cloudtrail", "get_query_results", region, errors, perms, QueryId=qid)
            status = str(result.get("QueryStatus") or "")
            if status == "FINISHED" or not result:
                break
            if status in ("FAILED", "CANCELLED", "TIMED_OUT"):
                record_collector_error(errors, "aws.cloudtrail.GetQueryResults", region, f"CloudTrail Lake query {status}")
                result = {}
                break
            sleeper(1.0)
        for raw in result.get("QueryResultRows") or []:
            row: dict[str, str] = {}
            for cell in raw or []:
                row.update({str(k): str(v) for k, v in as_dict(cell).items()})
            if row:
                rows.append({"event_source": row.get("eventSource", ""), "event_name": row.get("eventName", ""), "principal": row.get("principal", ""),
                             "region": row.get("awsRegion", region), "calls": int(row.get("calls") or 0), "event_data_store": st["name"] or eds_id})
    by_role: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        role = _principal_role(r["principal"])
        if role:
            by_role[role].append(r)
    for c in cands:
        if stores:
            coverage.setdefault(c["workload_id"], TelemetryCoverage()).aws_audit_inspected = True
        hits = by_role.get(_principal_role(str(c.get("role_arn") or "")), []) if c.get("role_arn") else []
        for h in hits[:5]:
            evidence.append(EvidenceItem(
                evidence_id=make_evidence_id(c["workload_id"], EvidenceSource.AWS_AUDIT, "cloudtrail_lake_invoke", f"{h['event_source']}:{h['event_name']}:{h['region']}"),
                workload_id=c["workload_id"], resource_id=c["resource_id"], source=EvidenceSource.AWS_AUDIT, signal_type="cloudtrail_lake_invoke",
                strength=EvidenceStrength.STRONG,
                summary=f"CloudTrail Lake recorded {h['calls']} {h['event_source']}:{h['event_name']} data event(s) by the workload's execution role.",
                details={"event_name": h["event_name"], "event_source": h["event_source"], "calls": h["calls"]},
            ))
    return {"event_data_stores": stores, "invocations": rows[:200], "evidence": evidence, "available": bool(stores)}


# --------------------------------------------------------------------------- TL-05 X-Ray + Application Signals

def _ai_target(name: str, kind: str = "") -> dict[str, Any] | None:
    """Map an X-Ray node / App Signals dependency name to an AI provider (AWS-native or external)."""
    from collectors.aws.network_miner import match_provider

    clean = str(name or "").strip().lower()
    if not clean:
        return None
    for host in (clean, clean.split("://")[-1].split("/")[0].split(":")[0]):
        m = match_provider(host)
        if m:
            return {"provider": str(m.get("provider_name") or m.get("provider_id")), "external": not str(m.get("provider_id", "")).startswith("aws-")}
    joined = f"{clean} {kind.lower()}"
    if "bedrock" in joined:
        return {"provider": "AWS Bedrock", "external": False}
    if "sagemaker" in joined:
        return {"provider": "Amazon SageMaker", "external": False}
    return None


def mine_xray_app_signals(
    sm: AWSSessionManager, cands: list[dict[str, Any]], regions: list[str], *, lookback_hours: int,
    errors: list[dict[str, str]], perms: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Runtime outbound AI dependencies from traces: catches non-VPC Lambdas calling OpenAI / Anthropic / Bedrock.

    Only service-graph node names and dependency names are kept; trace segments / HTTP bodies are never read.
    """
    from collectors.aws.common import get_op, list_op

    perms = perms if perms is not None else []
    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=min(max(1, lookback_hours), 24))  # X-Ray graph windows are bounded to 24h here
    deps: list[dict[str, Any]] = []
    trace_counts: list[dict[str, Any]] = []
    for region in regions:
        xr = sm.get_client("xray", region)
        services = list_op(xr, "xray", "get_service_graph", "Services", region, errors, perms, token="NextToken", max_pages=3, StartTime=start, EndTime=end)
        by_ref = {s.get("ReferenceId"): s for s in services}
        ai_nodes: set[str] = set()
        for s in services:
            for e in s.get("Edges") or []:
                tgt = as_dict(by_ref.get(e.get("ReferenceId")))
                hit = _ai_target(str(tgt.get("Name") or ""), str(tgt.get("Type") or ""))
                if hit:
                    ai_nodes.add(str(tgt.get("Name")))
                    deps.append({"source": "xray", "service": s.get("Name") or "", "service_type": s.get("Type") or "", "dependency": tgt.get("Name") or "",
                                 "provider": hit["provider"], "external": hit["external"], "region": region})
        if ai_nodes:
            expr = " OR ".join(f'service("{n}")' for n in sorted(ai_nodes)[:10] if re.fullmatch(r"[A-Za-z0-9._:\-/ ]{1,200}", n))
            if expr:
                summaries = list_op(xr, "xray", "get_trace_summaries", "TraceSummaries", region, errors, perms, token="NextToken", max_pages=1,
                                    StartTime=start, EndTime=end, FilterExpression=expr)
                trace_counts.append({"region": region, "ai_nodes": sorted(ai_nodes), "traces": len(summaries),
                                     "with_fault": sum(1 for t in summaries if t.get("HasFault")), "with_error": sum(1 for t in summaries if t.get("HasError"))})
        sig = sm.get_client("application-signals", region)
        for svc in list_op(sig, "application-signals", "list_services", "ServiceSummaries", region, errors, perms, token="NextToken", max_pages=2,
                           StartTime=start, EndTime=end)[:25]:
            key = {str(k): str(v) for k, v in as_dict(svc.get("KeyAttributes")).items()}
            if not key:
                continue
            for d in list_op(sig, "application-signals", "list_service_dependencies", "ServiceDependencies", region, errors, perms, token="NextToken",
                             max_pages=2, StartTime=start, EndTime=end, KeyAttributes=key):
                dk = {str(k): str(v) for k, v in as_dict(d.get("DependencyKeyAttributes")).items()}
                dep_name = dk.get("Identifier") or dk.get("Name") or dk.get("ResourceIdentifier") or ""
                hit = _ai_target(dep_name, f"{dk.get('Type', '')} {dk.get('ResourceType', '')}")
                if hit:
                    deps.append({"source": "application_signals", "service": key.get("Name", ""), "service_type": key.get("Type", ""), "dependency": dep_name,
                                 "operation": d.get("DependencyOperationName") or "", "provider": hit["provider"], "external": hit["external"], "region": region})
    evidence: list[EvidenceItem] = []
    by_name: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for dp in deps:
        by_name[str(dp["service"]).lower()].append(dp)
    for c in cands:
        for dp in by_name.get(str(c["name"]).lower(), [])[:5]:
            evidence.append(EvidenceItem(
                evidence_id=make_evidence_id(c["workload_id"], EvidenceSource.APPLICATION_TELEMETRY, "trace_ai_dependency", f"{dp['source']}:{dp['dependency']}"),
                workload_id=c["workload_id"], resource_id=c["resource_id"], source=EvidenceSource.APPLICATION_TELEMETRY, signal_type="trace_ai_dependency",
                strength=EvidenceStrength.STRONG,
                summary=f"{'X-Ray' if dp['source'] == 'xray' else 'Application Signals'} shows runtime calls from '{c['name']}' to {dp['provider']} ({dp['dependency']}).",
                details={"dependency": dp["dependency"], "provider": dp["provider"], "external": dp["external"], "matched_indicator": dp["provider"]},
            ))
    return {"dependencies": deps[:300], "trace_counts": trace_counts, "evidence": evidence}
