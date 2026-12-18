"""
Inbound CNAPP / SIEM alert webhook -> optional quarantine request (EventBridge `AISPM Quarantine Request`).

Safe by default: mode is `off` (alert is only recorded). `dry_run` returns the EventBridge entry it WOULD send.
`enforce` additionally needs AWS_CONTROL_ENABLED + AWS_CONTROL_ROLE_ARN (a write role; discovery creds are never used),
and the quarantine Lambda has its own DRY_RUN switch, so there are two independent gates after the alert is accepted.
The resource named in an alert must already exist in the connector's own inventory (an alert cannot name an arbitrary
resource), must not carry `aispm:protected=true`, and quarantine is rate-limited per hour.
"""

from __future__ import annotations

import json
import os
import re
import time
from collections import deque
from typing import Any

from integrations.cnapp_siem import KIND_ALIASES

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
EVENT_SOURCE = "aispm.connector"
DETAIL_TYPE = "AISPM Quarantine Request"
_ALERTS: deque[dict[str, Any]] = deque(maxlen=200)
_SEEN: set[str] = set()
_SENT: deque[float] = deque(maxlen=1000)
_NAME = re.compile(r"^[A-Za-z0-9._:/-]{1,256}$")


def reset_state() -> None:
    _ALERTS.clear(); _SEEN.clear(); _SENT.clear()


def recent_alerts() -> list[dict[str, Any]]:
    return list(_ALERTS)


def mode() -> str:
    m = os.getenv("AWS_ALERT_QUARANTINE_MODE", "off").strip().lower()
    return m if m in {"off", "dry_run", "enforce"} else "off"


def _in_inventory(aws_data: dict[str, Any], kind: str, name: str, acct: str) -> dict[str, Any] | None:
    inv = aws_data.get("inventory") or {}
    sg, ac = inv.get("sagemaker") or {}, inv.get("agentcore") or {}
    pool = {"lambda_function": inv.get("lambda") or [], "sagemaker_endpoint": sg.get("endpoints") or [], "sagemaker_notebook": sg.get("notebooks") or [],
            "sagemaker_training_job": sg.get("training_jobs") or [], "agentcore_runtime": ac.get("runtimes") or []}.get(kind)
    if pool is not None:
        for r in pool:
            if r.get("name") == name and str(r.get("account_id") or aws_data.get("account_id") or "") == acct:
                return r
        return None
    if kind == "iam_role":
        return {"tags": {}} if any(arn.endswith(f":role/{name}") and arn.split(":")[4] == acct for arn in (inv.get("role_policies") or {})) else None
    return None


def _normalize_crowdstrike_alert(payload: dict[str, Any]) -> dict[str, Any]:
    """Normalize CrowdStrike Falcon Fusion SOAR / Cloud Security webhook payloads into canonical alert shape."""
    if isinstance(payload.get("resource"), dict):
        return payload
    ev = payload.get("event") if isinstance(payload.get("event"), dict) else payload
    res_list = payload.get("resources") if isinstance(payload.get("resources"), list) else []
    first = res_list[0] if res_list and isinstance(res_list[0], dict) else ev
    raw_sev = ev.get("severity") or payload.get("severity") or ev.get("SeverityName") or ""
    sev_map = {"1": "low", "2": "medium", "3": "high", "4": "critical", "informational": "low", "info": "low"}
    sev = sev_map.get(str(raw_sev).strip().lower(), str(raw_sev).strip().lower())
    raw_kind = str(first.get("resource_type") or first.get("type") or payload.get("resource_type") or "")
    norm_kind = KIND_ALIASES.get(raw_kind.lower().replace("-", "_").replace("aws::", ""), raw_kind.lower())
    return {
        "id": str(payload.get("id") or ev.get("finding_id") or ev.get("detection_id") or ""),
        "source": str(payload.get("source") or "crowdstrike"),
        "severity": sev,
        "title": str(payload.get("title") or ev.get("policy_statement") or ev.get("name") or ""),
        "resource": {
            "kind": norm_kind,
            "name": str(first.get("resource_name") or first.get("name") or payload.get("resource_name") or ""),
            "region": str(first.get("region") or payload.get("region") or ""),
            "location": str(first.get("location") or first.get("region") or payload.get("region") or ""),
            "account_id": str(first.get("account_id") or payload.get("account_id") or ""),
            "subscription_id": str(first.get("subscription_id") or first.get("account_id") or payload.get("subscription_id") or ""),
            "project_id": str(first.get("project_id") or first.get("account_id") or payload.get("project_id") or ""),
            "resource_group": str(first.get("resource_group") or payload.get("resource_group") or ""),
            "role_name": str(first.get("role_name") or payload.get("role_name") or ""),
        },
    }


def parse_alert(payload: dict[str, Any]) -> dict[str, Any]:
    payload = _normalize_crowdstrike_alert(payload)
    res = payload.get("resource") or {}
    kind = KIND_ALIASES.get(str(res.get("kind") or "").lower()) or ("iam_role" if str(res.get("kind")).lower() == "iam_role" else
                                                                     "sagemaker_training_job" if str(res.get("kind")).lower() == "sagemaker_training_job" else "")
    sev = str(payload.get("severity") or "").lower()
    name, region, acct = str(res.get("name") or ""), str(res.get("region") or ""), str(res.get("account_id") or "")
    if not kind or sev not in SEVERITY_RANK or not _NAME.match(name) or not re.match(r"^[a-z0-9-]+$", region) or not re.match(r"^\d{12}$", acct):
        raise ValueError("Alert must carry severity (low|medium|high|critical) and resource {kind,name,region,account_id} with a supported kind.")
    role = str(res.get("role_name") or "")
    if role and not re.match(r"^[A-Za-z0-9+=,.@_-]{1,64}$", role):
        raise ValueError("Invalid role_name.")
    return {"id": str(payload.get("id") or ""), "source": str(payload.get("source") or "unknown")[:64], "severity": sev, "title": str(payload.get("title") or "")[:200],
            "kind": kind, "name": name, "region": region, "account_id": acct, "role_name": role}


def handle_alert(payload: dict[str, Any], aws_data: dict[str, Any] | None, *, session_manager: Any = None, cfg: Any = None) -> dict[str, Any]:
    a = parse_alert(payload)
    key = f"{a['source']}:{a['id']}" if a["id"] else ""
    if key and key in _SEEN:
        return {"accepted": False, "reason": "duplicate alert id", "action": "none"}
    if key:
        _SEEN.add(key)
    record = {k: a[k] for k in ("id", "source", "severity", "title", "kind", "name", "region", "account_id")} | {"received_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "action": "recorded"}
    _ALERTS.append(record)
    m, threshold = mode(), SEVERITY_RANK.get(os.getenv("AWS_ALERT_MIN_SEVERITY", "high").lower(), 3)
    if m == "off" or SEVERITY_RANK[a["severity"]] < threshold:
        record["action"] = "recorded_only"
        return {"accepted": True, "action": "recorded_only", "reason": "quarantine mode is off" if m == "off" else "below AWS_ALERT_MIN_SEVERITY"}
    res = _in_inventory(aws_data or {}, a["kind"], a["name"], a["account_id"])
    if res is None:
        record["action"] = "rejected_unknown_resource"
        return {"accepted": True, "action": "rejected_unknown_resource", "reason": "resource is not in the connector's inventory; an alert cannot name an arbitrary resource"}
    if str((res.get("tags") or {}).get("aispm:protected", "")).lower() == "true":
        record["action"] = "rejected_protected"
        return {"accepted": True, "action": "rejected_protected", "reason": "resource is tagged aispm:protected=true"}
    now = time.time()
    while _SENT and now - _SENT[0] > 3600:
        _SENT.popleft()
    if len(_SENT) >= int(os.getenv("AWS_ALERT_MAX_QUARANTINES_PER_HOUR", "5") or 5):
        record["action"] = "rate_limited"
        return {"accepted": True, "action": "rate_limited", "reason": "hourly quarantine limit reached"}
    detail = {"kind": a["kind"], "name": a["name"], "region": a["region"], "account_id": a["account_id"], "role_name": a["role_name"], "reason": f"{a['source']}:{a['severity']}"}
    bus = os.getenv("AWS_QUARANTINE_EVENT_BUS", "default").strip() or "default"
    entry = {"Source": EVENT_SOURCE, "DetailType": DETAIL_TYPE, "Detail": json.dumps(detail), "EventBusName": bus}
    if m == "dry_run":
        record["action"] = "would_quarantine"
        return {"accepted": True, "action": "would_quarantine", "event": entry}
    from controls.aws.quarantine import ControlRefused, _write_session, control_enabled

    if not control_enabled():
        record["action"] = "refused"
        return {"accepted": True, "action": "refused", "reason": "AWS_CONTROL_ENABLED is not set"}
    try:
        sm = session_manager or _write_session(cfg)
        out = sm.get_client("events", a["region"]).put_events(Entries=[entry])
    except ControlRefused as exc:
        record["action"] = "refused"
        return {"accepted": True, "action": "refused", "reason": str(exc)}
    except Exception as exc:  # noqa: BLE001
        record["action"] = "failed"
        return {"accepted": True, "action": "failed", "reason": type(exc).__name__}
    if out.get("FailedEntryCount"):
        record["action"] = "failed"
        return {"accepted": True, "action": "failed", "reason": "PutEvents rejected the entry"}
    _SENT.append(now)
    record["action"] = "quarantine_requested"
    return {"accepted": True, "action": "quarantine_requested", "event_bus": bus}


# --------------------------------------------------------------------------- GCP CNAPP / SIEM alerts (Phase D)
_GCP_ALERTS: deque[dict[str, Any]] = deque(maxlen=200)
_GCP_SEEN: set[str] = set()
_GCP_SENT: deque[float] = deque(maxlen=1000)
_GCP_KINDS = {
    "cloud_run_service": "cloud_run_service",
    "cloud_run": "cloud_run_service",
    "cloud_function": "cloud_function",
    "vertex_endpoint": "vertex_endpoint",
    "endpoint": "vertex_endpoint",
    "service_account": "service_account",
}


def reset_gcp_state() -> None:
    _GCP_ALERTS.clear()
    _GCP_SEEN.clear()
    _GCP_SENT.clear()


def recent_gcp_alerts() -> list[dict[str, Any]]:
    return list(_GCP_ALERTS)


def gcp_mode() -> str:
    m = os.getenv("GCP_ALERT_QUARANTINE_MODE", "dry_run").strip().lower()
    return m if m in {"off", "dry_run", "enforce"} else "dry_run"


def _gcp_in_inventory(gcp_data: dict[str, Any], kind: str, name: str, project_id: str) -> dict[str, Any] | None:
    sl = gcp_data.get("serverless") or {}
    vx = gcp_data.get("vertex") or {}
    pool = {
        "cloud_run_service": sl.get("cloud_run_services") or [],
        "cloud_function": sl.get("cloud_functions") or [],
        "vertex_endpoint": vx.get("endpoints") or [],
    }.get(kind)
    if pool is not None:
        for r in pool:
            if r.get("name") == name and (not project_id or str(r.get("project_id") or "") == project_id):
                return r
        return None
    if kind == "service_account":
        for sa in gcp_data.get("sa_ai_roles") or []:
            if sa.get("service_account") == name or sa.get("email") == name:
                return {"labels": {}}
        for r in (sl.get("cloud_run_services") or []) + (sl.get("cloud_functions") or []):
            if r.get("service_account") == name:
                return {"labels": r.get("labels") or {}}
    return None


def parse_gcp_alert(payload: dict[str, Any]) -> dict[str, Any]:
    payload = _normalize_crowdstrike_alert(payload)
    res = payload.get("resource") or {}
    kind = _GCP_KINDS.get(str(res.get("kind") or "").lower(), "")
    sev = str(payload.get("severity") or "").lower()
    name = str(res.get("name") or "")
    location = str(res.get("location") or res.get("region") or "")
    project_id = str(res.get("project_id") or "")
    if not kind or sev not in SEVERITY_RANK or not _NAME.match(name) or not re.match(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$", project_id):
        raise ValueError("GCP alert must carry severity (low|medium|high|critical) and resource {kind,name,project_id}.")
    return {
        "id": str(payload.get("id") or ""),
        "source": str(payload.get("source") or "unknown")[:64],
        "severity": sev,
        "title": str(payload.get("title") or "")[:200],
        "kind": kind,
        "name": name,
        "location": location,
        "project_id": project_id,
    }


def handle_gcp_alert(payload: dict[str, Any], gcp_data: dict[str, Any] | None, *, cfg: Any = None, publisher: Any = None) -> dict[str, Any]:
    """Process an inbound CNAPP/SCC/SIEM alert for GCP with dry_run default, inventory, protected-label, rate-limit, and dedupe gates."""
    a = parse_gcp_alert(payload)
    key = f"{a['source']}:{a['id']}" if a["id"] else ""
    if key and key in _GCP_SEEN:
        return {"accepted": False, "reason": "duplicate alert id", "action": "none"}
    if key:
        _GCP_SEEN.add(key)
    record = {k: a[k] for k in ("id", "source", "severity", "title", "kind", "name", "location", "project_id")} | {
        "received_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "action": "recorded",
    }
    _GCP_ALERTS.append(record)
    m = gcp_mode()
    threshold = SEVERITY_RANK.get(os.getenv("GCP_ALERT_MIN_SEVERITY", "high").lower(), 3)
    if m == "off" or SEVERITY_RANK[a["severity"]] < threshold:
        record["action"] = "recorded_only"
        return {"accepted": True, "action": "recorded_only", "reason": "quarantine mode is off" if m == "off" else "below GCP_ALERT_MIN_SEVERITY"}
    res = _gcp_in_inventory(gcp_data or {}, a["kind"], a["name"], a["project_id"])
    if res is None:
        record["action"] = "rejected_unknown_resource"
        return {"accepted": True, "action": "rejected_unknown_resource", "reason": "resource is not in the connector's GCP inventory"}
    labels = res.get("labels") or {}
    if str(labels.get("aispm-protected", "")).lower() == "true":
        record["action"] = "rejected_protected"
        return {"accepted": True, "action": "rejected_protected", "reason": "resource carries aispm-protected=true"}
    now = time.time()
    while _GCP_SENT and now - _GCP_SENT[0] > 3600:
        _GCP_SENT.popleft()
    if len(_GCP_SENT) >= int(os.getenv("GCP_ALERT_MAX_QUARANTINES_PER_HOUR", "5") or 5):
        record["action"] = "rate_limited"
        return {"accepted": True, "action": "rate_limited", "reason": "hourly quarantine limit reached"}
    import base64

    topic = os.getenv("GCP_QUARANTINE_TOPIC", "").strip() or f"projects/{a['project_id']}/topics/aispm-quarantine"
    msg_data = {"kind": a["kind"], "name": a["name"], "location": a["location"], "project_id": a["project_id"], "reason": f"{a['source']}:{a['severity']}"}
    pubsub_body = {"messages": [{"data": base64.b64encode(json.dumps(msg_data).encode()).decode(), "attributes": {"source": EVENT_SOURCE}}]}
    if m == "dry_run":
        record["action"] = "would_quarantine"
        return {"accepted": True, "action": "would_quarantine", "topic": topic, "message": msg_data}
    from controls.gcp.quarantine import ControlRefused, _write_token, control_enabled

    if not control_enabled():
        record["action"] = "refused"
        return {"accepted": True, "action": "refused", "reason": "GCP_CONTROL_ENABLED is not set"}
    try:
        if publisher is not None:
            publisher(topic, pubsub_body)
        else:
            from collectors.gcp.auth import gcp_post_json

            tok = _write_token(cfg)
            gcp_post_json(f"https://pubsub.googleapis.com/v1/{topic}:publish", tok, body=pubsub_body)
    except ControlRefused as exc:
        record["action"] = "refused"
        return {"accepted": True, "action": "refused", "reason": str(exc)}
    except Exception as exc:  # noqa: BLE001
        record["action"] = "failed"
        return {"accepted": True, "action": "failed", "reason": type(exc).__name__}
    _GCP_SENT.append(now)
    record["action"] = "quarantine_requested"
    return {"accepted": True, "action": "quarantine_requested", "topic": topic, "message": msg_data}


# --------------------------------------------------------------------------- Azure CNAPP / Defender / SIEM alerts
_AZURE_ALERTS: deque[dict[str, Any]] = deque(maxlen=200)
_AZURE_SEEN: set[str] = set()
_AZURE_SENT: deque[float] = deque(maxlen=1000)
_AZURE_KINDS = {
    "cognitive_services_account": "cognitive_services_account",
    "cognitive_services": "cognitive_services_account",
    "web_app": "web_app",
    "function_app": "web_app",
    "container_app": "container_app",
    "ml_online_endpoint": "ml_online_endpoint",
}


def reset_azure_state() -> None:
    _AZURE_ALERTS.clear()
    _AZURE_SEEN.clear()
    _AZURE_SENT.clear()


def recent_azure_alerts() -> list[dict[str, Any]]:
    return list(_AZURE_ALERTS)


def azure_mode() -> str:
    m = os.getenv("AZURE_ALERT_QUARANTINE_MODE", "dry_run").strip().lower()
    return m if m in {"off", "dry_run", "enforce"} else "dry_run"


def _azure_in_inventory(arm_data: dict[str, Any], kind: str, name: str, sub_id: str) -> dict[str, Any] | None:
    if kind == "cognitive_services_account":
        pool = arm_data.get("ai_accounts") or []
    elif kind == "ml_online_endpoint":
        pool = arm_data.get("ml_endpoints") or []
    else:
        pool = arm_data.get("compute_apps") or []
    for r in pool:
        if r.get("name") == name and (not sub_id or str(r.get("subscription_id") or arm_data.get("subscription_id") or "") == sub_id):
            return r
    return None


def parse_azure_alert(payload: dict[str, Any]) -> dict[str, Any]:
    payload = _normalize_crowdstrike_alert(payload)
    res = payload.get("resource") or {}
    kind = _AZURE_KINDS.get(str(res.get("kind") or "").lower(), "")
    sev = str(payload.get("severity") or "").lower()
    name = str(res.get("name") or "")
    rg = str(res.get("resource_group") or "")
    sub_id = str(res.get("subscription_id") or "")
    ws = str(res.get("workspace_name") or "")
    if not kind or sev not in SEVERITY_RANK or not _NAME.match(name) or not re.match(r"^[0-9a-fA-F-]{36}$", sub_id) or not _NAME.match(rg):
        raise ValueError("Azure alert must carry severity (low|medium|high|critical) and resource {kind,name,resource_group,subscription_id}.")
    return {
        "id": str(payload.get("id") or ""),
        "source": str(payload.get("source") or "unknown")[:64],
        "severity": sev,
        "title": str(payload.get("title") or "")[:200],
        "kind": kind,
        "name": name,
        "resource_group": rg,
        "subscription_id": sub_id,
        "workspace_name": ws,
    }


def handle_azure_alert(payload: dict[str, Any], arm_data: dict[str, Any] | None, *, cfg: Any = None, executor: Any = None) -> dict[str, Any]:
    """Process an inbound CNAPP/Defender/SIEM alert for Azure with dry_run default, inventory, protected-tag, rate-limit, and dedupe gates."""
    a = parse_azure_alert(payload)
    key = f"{a['source']}:{a['id']}" if a["id"] else ""
    if key and key in _AZURE_SEEN:
        return {"accepted": False, "reason": "duplicate alert id", "action": "none"}
    if key:
        _AZURE_SEEN.add(key)
    record = {k: a[k] for k in ("id", "source", "severity", "title", "kind", "name", "resource_group", "subscription_id")} | {
        "received_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "action": "recorded",
    }
    _AZURE_ALERTS.append(record)
    m = azure_mode()
    threshold = SEVERITY_RANK.get(os.getenv("AZURE_ALERT_MIN_SEVERITY", "high").lower(), 3)
    if m == "off" or SEVERITY_RANK[a["severity"]] < threshold:
        record["action"] = "recorded_only"
        return {"accepted": True, "action": "recorded_only", "reason": "quarantine mode is off" if m == "off" else "below AZURE_ALERT_MIN_SEVERITY"}
    res = _azure_in_inventory(arm_data or {}, a["kind"], a["name"], a["subscription_id"])
    if res is None:
        record["action"] = "rejected_unknown_resource"
        return {"accepted": True, "action": "rejected_unknown_resource", "reason": "resource is not in the connector's Azure inventory"}
    tags = res.get("tags") or {}
    if str(tags.get("aispm:protected", "")).lower() == "true":
        record["action"] = "rejected_protected"
        return {"accepted": True, "action": "rejected_protected", "reason": "resource is tagged aispm:protected=true"}
    now = time.time()
    while _AZURE_SENT and now - _AZURE_SENT[0] > 3600:
        _AZURE_SENT.popleft()
    if len(_AZURE_SENT) >= int(os.getenv("AZURE_ALERT_MAX_QUARANTINES_PER_HOUR", "5") or 5):
        record["action"] = "rate_limited"
        return {"accepted": True, "action": "rate_limited", "reason": "hourly quarantine limit reached"}
    from controls.azure import ControlRefused, execute_quarantine, plan_quarantine

    plan = plan_quarantine(
        kind=a["kind"],
        subscription_id=a["subscription_id"],
        resource_group=a["resource_group"],
        name=a["name"],
        workspace_name=a["workspace_name"],
    )
    if m == "dry_run":
        record["action"] = "would_quarantine"
        return {"accepted": True, "action": "would_quarantine", "plan": plan}
    try:
        out = executor(plan) if executor is not None else execute_quarantine(cfg, plan, confirm_token=plan["fingerprint"], dry_run=False)
    except ControlRefused as exc:
        record["action"] = "refused"
        return {"accepted": True, "action": "refused", "reason": str(exc)}
    except Exception as exc:  # noqa: BLE001
        record["action"] = "failed"
        return {"accepted": True, "action": "failed", "reason": type(exc).__name__}
    _AZURE_SENT.append(now)
    record["action"] = "quarantine_requested"
    return {"accepted": True, "action": "quarantine_requested", "result": out}
