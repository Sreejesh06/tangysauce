"""
EventBridge real-time capture for AWS (`aws_events.py`).

Applies a single EventBridge event to the last AWS scan's inventory so new/removed AgentCore runtimes, gateways,
policy engines and short-lived SageMaker training jobs appear without waiting for a poll. Events are:
- authenticated by a shared token at the API layer (see `main.py`),
- de-duplicated by EventBridge event id (replay protection),
- optionally verified against CloudTrail (`LookupEvents`), reported as `verified` true/false/None.

Only identity fields are read from an event (names, ids, ARNs, role ARN, network mode). Request payload bodies such as
environment variable values, prompts or instructions are never read or stored. Inventory entries created here are
marked `provisional: true` until the next full scan confirms them.
"""

from __future__ import annotations

from collections import OrderedDict
from typing import Any

from collectors.aws.auth import call_with_retry

MAX_SEEN_EVENTS = 5000
_seen: "OrderedDict[str, None]" = OrderedDict()

AGENTCORE_SOURCE = "bedrock-agentcore.amazonaws.com"
TERMINAL_TRAINING_STATES = {"Completed", "Failed", "Stopped"}


def _remember(event_id: str) -> bool:
    """Return True if this event id is new."""
    if not event_id:
        return True
    if event_id in _seen:
        return False
    _seen[event_id] = None
    while len(_seen) > MAX_SEEN_EVENTS:
        _seen.popitem(last=False)
    return True


def reset_seen_events() -> None:
    _seen.clear()


def verify_with_cloudtrail(sm: Any, event_id: str, region: str) -> bool | None:
    """True when CloudTrail has the event, False when it does not (yet), None when it cannot be checked."""
    if not event_id:
        return None
    try:
        resp = call_with_retry(
            sm.get_client("cloudtrail", region).lookup_events, service="cloudtrail", region=region,
            LookupAttributes=[{"AttributeKey": "EventId", "AttributeValue": event_id}], MaxResults=1,
        )
    except Exception:  # noqa: BLE001
        return None
    return bool(resp.get("Events"))


def _upsert(items: list[dict[str, Any]], entry: dict[str, Any]) -> None:
    for i, cur in enumerate(items):
        if (entry.get("arn") and cur.get("arn") == entry["arn"]) or (entry.get("id") and cur.get("id") == entry["id"]) or (
            entry.get("name") and cur.get("name") == entry["name"] and cur.get("region") == entry.get("region")
        ):
            items[i] = {**cur, **{k: v for k, v in entry.items() if v not in (None, "")}}
            return
    items.append(entry)


def _remove(items: list[dict[str, Any]], arn: str, ident: str) -> bool:
    before = len(items)
    items[:] = [i for i in items if not ((arn and i.get("arn") == arn) or (ident and i.get("id") == ident))]
    return len(items) != before


def apply_aws_event(aws_data: dict[str, Any], event: dict[str, Any]) -> dict[str, Any]:
    """Mutate `aws_data['inventory']` from one EventBridge event. Returns {applied, kind, action, reason?}."""
    detail = event.get("detail") or {}
    event_id = str(event.get("id") or detail.get("eventID") or "")
    if not _remember(event_id):
        return {"applied": False, "reason": "duplicate_event", "event_id": event_id}
    inv = aws_data.setdefault("inventory", {})
    region = str(event.get("region") or detail.get("awsRegion") or "")
    detail_type = str(event.get("detail-type") or "")
    result: dict[str, Any] = {"applied": False, "event_id": event_id}

    if detail_type == "SageMaker Training Job State Change":
        name = str(detail.get("TrainingJobName") or "")
        if not name:
            return {**result, "reason": "missing_training_job_name"}
        ac = inv.setdefault("sagemaker", {}).setdefault("training_jobs", [])
        _upsert(ac, {"name": name, "arn": detail.get("TrainingJobArn"), "region": region, "status": detail.get("TrainingJobStatus"), "provisional": True,
                     "short_lived": detail.get("TrainingJobStatus") in TERMINAL_TRAINING_STATES})
        return {**result, "applied": True, "kind": "sagemaker_training_job", "action": "upsert"}

    if detail.get("eventSource") != AGENTCORE_SOURCE:
        return {**result, "reason": "unsupported_event"}
    name = str(detail.get("eventName") or "")
    req, resp = detail.get("requestParameters") or {}, detail.get("responseElements") or {}
    agentcore = inv.setdefault("agentcore", {"runtimes": [], "gateways": [], "memories": [], "workload_identities": [], "policy_engines": []})
    table = {
        "AgentRuntime": ("runtimes", "agentRuntimeArn", "agentRuntimeId", "agentRuntimeName"),
        "Gateway": ("gateways", "gatewayArn", "gatewayId", "name"),
        "PolicyEngine": ("policy_engines", "policyEngineArn", "policyEngineId", "name"),
    }
    for noun, (key, arn_k, id_k, name_k) in table.items():
        if name == f"Create{noun}":
            entry = {"id": resp.get(id_k) or "", "arn": resp.get(arn_k) or "", "name": req.get(name_k) or resp.get(id_k) or "", "region": region,
                     "status": resp.get("status") or "CREATING", "provisional": True}
            if noun != "PolicyEngine":
                entry["role_arn"] = req.get("roleArn") or ""
            if noun == "AgentRuntime":
                entry["network_mode"] = (req.get("networkConfiguration") or {}).get("networkMode") or ""
                entry["env_var_names"] = []  # values in the event are never read
            if noun == "Gateway":
                entry["authorizer_type"] = req.get("authorizerType") or ""
                entry["policy_engine_arn"] = (req.get("policyEngineConfiguration") or {}).get("arn") or ""
            if not (entry["arn"] or entry["id"]):
                return {**result, "reason": "missing_resource_identity"}
            _upsert(agentcore.setdefault(key, []), entry)
            return {**result, "applied": True, "kind": f"agentcore_{noun.lower()}", "action": "upsert"}
        if name == f"Delete{noun}":
            ident = str(req.get(id_k) or req.get(f"{id_k[:-2]}Identifier") or "")
            removed = _remove(agentcore.setdefault(key, []), str(req.get(arn_k) or ""), ident)
            return {**result, "applied": removed, "kind": f"agentcore_{noun.lower()}", "action": "remove", **({} if removed else {"reason": "not_in_inventory"})}
    return {**result, "reason": "unsupported_event"}
