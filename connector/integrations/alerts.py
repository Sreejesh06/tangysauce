"""
Inbound CNAPP / SIEM alert webhook -> optional quarantine request (EventBridge `AISPM Quarantine Request`).

Safe by default: mode is `off` (alert is only recorded). `dry_run` returns the EventBridge entry it WOULD send.
`enforce` additionally needs AWS_CONTROL_ENABLED + AWS_CONTROL_ROLE_ARN (a write role; discovery creds are never used),
and the quarantine Lambda has its own DRY_RUN switch, so there are two independent gates after the alert is accepted.
The resource named in an alert must already exist in the connector's own inventory (an alert cannot name an arbitrary
resource), must not carry `aispm:protected=true`, and quarantine is rate-limited per hour.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from collections import deque
from typing import Any
from urllib.parse import urlparse

try:
    from integrations.cnapp_siem import (
        KIND_ALIASES,
        _extract_alert_resource_ids,
        _extract_safe_scalar_context,
        normalize_defender_entities,
        normalize_external_alert_id,
    )
except ImportError:  # pragma: no cover
    from .cnapp_siem import (
        KIND_ALIASES,
        _extract_alert_resource_ids,
        _extract_safe_scalar_context,
        normalize_defender_entities,
        normalize_external_alert_id,
    )

try:
    from redactor import redact_sensitive_text, sanitize_evidence_payload
except ImportError:  # pragma: no cover
    from ..redactor import redact_sensitive_text, sanitize_evidence_payload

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
    clean_title, _ = redact_sensitive_text(str(payload.get("title") or ""))
    return {"id": str(payload.get("id") or ""), "source": str(payload.get("source") or "unknown")[:64], "severity": sev, "title": clean_title[:200],
            "kind": kind, "name": name, "region": region, "account_id": acct, "role_name": role}


def handle_alert(payload: dict[str, Any], aws_data: dict[str, Any] | None, *, session_manager: Any = None, cfg: Any = None) -> dict[str, Any]:
    a = parse_alert(payload)
    key = f"{a['source']}:{a['id']}" if a["id"] else ""
    if key and key in _SEEN:
        return {"accepted": False, "reason": "duplicate alert id", "action": "none"}
    if key:
        _SEEN.add(key)
    a["title"] = redact_sensitive_text(a.get("title") or "")[0]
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
    clean_title, _ = redact_sensitive_text(str(payload.get("title") or ""))
    return {
        "id": str(payload.get("id") or ""),
        "source": str(payload.get("source") or "unknown")[:64],
        "severity": sev,
        "title": clean_title[:200],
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
    a["title"] = redact_sensitive_text(a.get("title") or "")[0]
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


# --------------------------------------------------------------------------- AI alert attribution, dedupe & suppression (Phase 4)
_SOURCE_PRECEDENCE: dict[str, int] = {
    "law_sentinel_incident": 3,
    "sentinel_incident": 3,
    "law_security_alert": 2,
    "arm_defender_alerts": 1,
}

_RULE_TO_THREAT_CATEGORY: dict[str, str] = {
    "R1-GOAL-HIJACK": "prompt_injection",
    "R6-RUNAWAY-LOOP": "cost_anomaly",
    "A23-TELEMETRY-CONTROL-OFF": "logging_disabled",
    "R7-PII-EXPOSURE": "pii_leak",
}


def _wget(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _workload_asset_id(w: Any) -> str:
    explicit = str(_wget(w, "asset_id", "") or "").strip()
    if explicit:
        return explicit
    w_id = str(_wget(w, "id", "") or "").strip()
    if not w_id:
        return ""
    cloud = str(_wget(w, "cloud", "azure") or "azure").strip().lower()
    rid = str(_wget(w, "resource_id", "") or "").strip()
    raw = _wget(w, "raw_evidence", None)
    raw_dict = raw if isinstance(raw, dict) else {}

    tenant_ref = ""
    if cloud == "azure":
        m = re.search(r"/subscriptions/([^/]+)", rid, re.IGNORECASE)
        if m:
            tenant_ref = m.group(1)
        elif raw_dict.get("subscription_id"):
            tenant_ref = str(raw_dict["subscription_id"]).strip()
    elif cloud == "gcp":
        tenant_ref = str(raw_dict.get("project_id") or "").strip()
        if not tenant_ref:
            m = re.search(r"projects/([^/]+)", rid, re.IGNORECASE)
            if m:
                tenant_ref = m.group(1)
    elif cloud == "aws":
        tenant_ref = str(raw_dict.get("account_id") or "").strip()
        if not tenant_ref:
            m = re.match(r"^arn:aws[^:]*:[^:]*:[^:]*:(\d{12}):", rid)
            if m:
                tenant_ref = m.group(1)

    tenant_ref = tenant_ref or "default"
    return f"{cloud}:{tenant_ref}:{w_id}"


def _workload_evidence_containers(w: Any) -> list[dict[str, Any]]:
    raw = _wget(w, "raw_evidence", None)
    if not isinstance(raw, dict):
        return []
    containers = [raw]
    for sub_key in (
        "arm_account",
        "arm_compute",
        "arm_ml_endpoint",
        "arm_ml_workspace",
        "entra_app",
        "entra_service_principal",
        "gcp_resource",
    ):
        sub = raw.get(sub_key)
        if isinstance(sub, dict):
            containers.append(sub)
    return containers


def _workload_app_ids(w: Any) -> set[str]:
    out: set[str] = set()
    for c in _workload_evidence_containers(w):
        for key in ("app_id", "msa_app_id", "client_id"):
            val = c.get(key)
            if isinstance(val, str) and val.strip():
                out.add(val.strip().lower())
    return out


def _workload_principal_ids(w: Any) -> set[str]:
    out: set[str] = set()
    for c in _workload_evidence_containers(w):
        for key in ("principal_id", "instance_identity_principal_id", "object_id"):
            val = c.get(key)
            if isinstance(val, str) and val.strip():
                out.add(val.strip().lower())
        sp = c.get("entra_service_principal")
        if isinstance(sp, dict) and sp.get("id"):
            out.add(str(sp["id"]).strip().lower())
    return out


def _hostname_from_url_or_host(value: str) -> str:
    text = str(value or "").strip().lower()
    if not text:
        return ""
    if "://" in text:
        parsed = urlparse(text)
        return (parsed.hostname or "").lower()
    return text.split("/", 1)[0].split(":", 1)[0]


def _workload_own_endpoints(w: Any) -> tuple[set[str], set[str]]:
    """Return `(host_or_url_tokens, ip_tokens)` belonging to the workload itself (never egress targets)."""
    hosts: set[str] = set()
    ips: set[str] = set()
    w_name = str(_wget(w, "name", "") or "").strip().lower()
    if w_name:
        hosts.add(w_name)

    for c in _workload_evidence_containers(w):
        for key in ("fqdn", "endpoint", "uri", "scoring_uri", "access_endpoint"):
            val = c.get(key)
            if isinstance(val, str) and val.strip():
                low = val.strip().lower().rstrip("/")
                hosts.add(low)
                h = _hostname_from_url_or_host(low)
                if h:
                    hosts.add(h)
        for map_key in ("endpoints", "connectivity_endpoints"):
            ep_map = c.get(map_key)
            if isinstance(ep_map, dict):
                for val in ep_map.values():
                    if isinstance(val, str) and val.strip():
                        low = val.strip().lower().rstrip("/")
                        hosts.add(low)
                        h = _hostname_from_url_or_host(low)
                        if h:
                            hosts.add(h)
        for ip_key in ("private_ips", "ips"):
            ip_list = c.get(ip_key)
            if isinstance(ip_list, (list, tuple, set)):
                for ip in ip_list:
                    if isinstance(ip, str) and ip.strip():
                        ips.add(ip.strip().lower())
        for ip_key in ("private_ip", "ip"):
            val = c.get(ip_key)
            if isinstance(val, str) and val.strip():
                ips.add(val.strip().lower())
    return hosts, ips


def _alert_host_ip_tokens(alert: dict[str, Any], entities: list[dict[str, str]]) -> tuple[set[str], set[str]]:
    hosts: set[str] = set()
    ips: set[str] = set()
    comp = str(alert.get("compromised_entity") or alert.get("compromisedEntity") or "").strip().lower()
    if comp:
        hosts.add(comp)
        if "." in comp:
            hosts.add(comp.split(".", 1)[0])
        h = _hostname_from_url_or_host(comp)
        if h:
            hosts.add(h)

    for ent in entities:
        etype = ent.get("type", "")
        if etype in ("Host", "DnsResolution", "Url"):
            for k in ("host_name", "domain_name", "url", "azure_id", "name"):
                val = ent.get(k, "").strip().lower()
                if val:
                    hosts.add(val.rstrip("/"))
                    h = _hostname_from_url_or_host(val)
                    if h:
                        hosts.add(h)
                        if "." in h and etype == "Host":
                            hosts.add(h.split(".", 1)[0])
        elif etype == "Ip":
            ip_val = ent.get("ip", "").strip().lower()
            if ip_val:
                ips.add(ip_val)
    return hosts, ips


def _workload_calls_model_account(
    caller: Any,
    model_workload: Any,
    model_hosts: set[str],
    deployment_name: str,
) -> bool:
    caller_rid = str(_wget(caller, "resource_id", "") or "").strip().lower()
    model_rid = str(_wget(model_workload, "resource_id", "") or "").strip().lower()
    if caller_rid and model_rid and caller_rid == model_rid:
        return False
    if str(_wget(caller, "workload_kind", "") or "") == "NATIVE_MODEL_SERVICE":
        return False

    # 1. Explicit egress host / flow / evidence match against this model account's host(s)
    egress_hosts = {str(h).strip().lower() for h in (_wget(caller, "network_egress_hosts", None) or []) if str(h).strip()}
    for fl in _wget(caller, "network_flows", None) or []:
        sni = str(_wget(fl, "tls_sni", "") or "").strip().lower()
        if sni:
            egress_hosts.add(sni)
    if model_hosts and (egress_hosts & model_hosts):
        return True

    # 2. Explicit RBAC role scoped to the model account resource ID
    for role in _wget(caller, "managed_identity_roles", None) or []:
        scope = str(_wget(role, "scope", "") or "").strip().lower()
        if model_rid and scope and scope == model_rid:
            return True

    # 3. Caller's raw_evidence explicitly lists target resource ID / endpoint
    caller_raw = _wget(caller, "raw_evidence", None)
    if isinstance(caller_raw, dict):
        for hit_key in ("shadow_http_hits", "console_ai_hits", "dns_query_evidence"):
            for hit in caller_raw.get(hit_key) or []:
                if isinstance(hit, dict):
                    dom = str(hit.get("domain") or hit.get("url") or "").strip().lower()
                    if model_hosts and _hostname_from_url_or_host(dom) in model_hosts:
                        return True

    # 4. Shared deployment/model match when caller is native Azure AI and doesn't exclusively target another AI host
    caller_models = {str(m).strip().lower() for m in (_wget(caller, "models", None) or []) if str(m).strip()}
    dep_low = deployment_name.strip().lower()
    if dep_low and dep_low in caller_models and bool(_wget(caller, "is_native_azure_ai", False)):
        if not egress_hosts or (egress_hosts & model_hosts):
            return True
    return False


def _find_candidate_calling_workloads(
    model_workload: Any,
    workloads: list[Any],
    deployment_name: str,
) -> list[str]:
    model_hosts, _ = _workload_own_endpoints(model_workload)
    model_name = str(_wget(model_workload, "name", "") or "").strip().lower()
    # Keep FQDN/hostnames for matching (avoid bare short workload name colliding as a domain)
    fqdn_hosts = {h for h in model_hosts if "." in h}
    if not fqdn_hosts and model_name:
        fqdn_hosts = {
            f"{model_name}.openai.azure.com",
            f"{model_name}.cognitiveservices.azure.com",
            f"{model_name}.services.ai.azure.com",
        }

    candidates: list[str] = []
    seen: set[str] = set()
    for w in workloads:
        if _workload_calls_model_account(w, model_workload, fqdn_hosts, deployment_name):
            cid = str(_wget(w, "id", "") or _wget(w, "name", "") or "").strip()
            if cid and cid not in seen:
                seen.add(cid)
                candidates.append(cid)
    return candidates


def _stamp_attribution(
    alert: dict[str, Any],
    *,
    matched: Any | None,
    application_name: str = "",
    agent_name: str = "",
    deployment_name: str = "",
    attribution_scope: str = "unattributed",
    candidate_calling_workloads: list[str] | None = None,
    match_method: str = "",
    match_confidence: str = "",
) -> dict[str, Any]:
    out = dict(alert)
    if matched is not None:
        out["asset_id"] = _workload_asset_id(matched)
        out["workload_id"] = str(_wget(matched, "id", "") or "")
    else:
        out["asset_id"] = ""
        out["workload_id"] = ""
    out["application_name"] = application_name
    out["agent_name"] = agent_name
    out["deployment_name"] = deployment_name
    out["attribution_scope"] = attribution_scope
    out["candidate_calling_workloads"] = list(candidate_calling_workloads or [])
    out["match_method"] = match_method
    out["match_confidence"] = match_confidence
    return out


def attribute_alert_to_workload(alert: dict[str, Any], workloads: list[Any]) -> dict[str, Any]:
    """Attribute an alert to a TruvanAI workload/agent using 4-tier matching (with shared-model fallback)."""
    pool = list(workloads or [])
    raw_entities = alert.get("entities") or alert.get("Entities")
    entities = (
        [dict(e) for e in raw_entities if isinstance(e, dict) and "type" in e and any(k.islower() for k in e)]
        if isinstance(raw_entities, list) and all(isinstance(e, dict) and "type" in e for e in raw_entities)
        else normalize_defender_entities(raw_entities)
    )
    scalar_app_name, scalar_dep_name = _extract_safe_scalar_context(alert)
    deployment_name = str(alert.get("deployment_name") or scalar_dep_name or "").strip()

    # Tier 1: application_name or CloudApplication entity (AppId / Name)
    cloud_apps = [e for e in entities if e.get("type") == "CloudApplication"]
    app_names = [n for n in [scalar_app_name, *(e.get("name", "") for e in cloud_apps)] if n]
    app_ids = {e.get("app_id", "").strip().lower() for e in cloud_apps if e.get("app_id", "").strip()}

    for app_name in app_names:
        low_app = app_name.lower()
        for w in pool:
            w_name = str(_wget(w, "name", "") or "").strip()
            w_id = str(_wget(w, "id", "") or "").strip()
            if low_app == w_name.lower() or low_app == w_id.lower():
                is_agent = bool(_wget(w, "is_agent", False))
                return _stamp_attribution(
                    alert,
                    matched=w,
                    application_name=app_name,
                    agent_name=w_name if is_agent else "",
                    deployment_name=deployment_name,
                    attribution_scope="direct",
                    match_method="app_context",
                    match_confidence="high",
                )

    if app_ids:
        for w in pool:
            if app_ids & _workload_app_ids(w):
                w_name = str(_wget(w, "name", "") or "").strip()
                is_agent = bool(_wget(w, "is_agent", False))
                return _stamp_attribution(
                    alert,
                    matched=w,
                    application_name=scalar_app_name or w_name,
                    agent_name=w_name if is_agent else "",
                    deployment_name=deployment_name,
                    attribution_scope="direct",
                    match_method="app_context",
                    match_confidence="high",
                )

    # Tier 2: Exact resource_id match OR Account entity AadUserId/ObjectGuid -> principal_id
    alert_rids = set(_extract_alert_resource_ids(alert))
    tier2_match: Any | None = None
    tier2_method = ""
    if alert_rids:
        for w in pool:
            w_rid = str(_wget(w, "resource_id", "") or "").strip().lower()
            if w_rid and w_rid in alert_rids:
                tier2_match = w
                tier2_method = "resource_id"
                break

    if tier2_match is None:
        acct_ids: set[str] = set()
        for e in entities:
            if e.get("type") == "Account":
                for k in ("aad_user_id", "object_guid"):
                    val = e.get(k, "").strip().lower()
                    if val:
                        acct_ids.add(val)
        if acct_ids:
            for w in pool:
                if acct_ids & _workload_principal_ids(w):
                    tier2_match = w
                    tier2_method = "principal_id"
                    break

    if tier2_match is not None:
        w_kind = str(_wget(tier2_match, "workload_kind", "") or "")
        w_name = str(_wget(tier2_match, "name", "") or "").strip()
        is_agent = bool(_wget(tier2_match, "is_agent", False))

        # Tier 4: Shared model account fallback when Tier 2 matches NATIVE_MODEL_SERVICE without Tier 1 caller context
        if w_kind == "NATIVE_MODEL_SERVICE":
            callers = _find_candidate_calling_workloads(tier2_match, pool, deployment_name)
            if callers:
                return _stamp_attribution(
                    alert,
                    matched=tier2_match,
                    application_name=scalar_app_name,
                    agent_name="",
                    deployment_name=deployment_name,
                    attribution_scope="shared_model_account",
                    candidate_calling_workloads=callers,
                    match_method="shared_model_fallback",
                    match_confidence="inferred_shared_model",
                )

        return _stamp_attribution(
            alert,
            matched=tier2_match,
            application_name=scalar_app_name or (w_name if w_kind != "NATIVE_MODEL_SERVICE" else ""),
            agent_name=w_name if is_agent else "",
            deployment_name=deployment_name,
            attribution_scope="direct",
            match_method=tier2_method,
            match_confidence="high",
        )

    # Tier 3: Host / DnsResolution / Ip / Url / domain-stripped compromised_entity exact match (never substring in title)
    alert_hosts, alert_ips = _alert_host_ip_tokens(alert, entities)
    if alert_hosts or alert_ips:
        for w in pool:
            w_hosts, w_ips = _workload_own_endpoints(w)
            if (alert_hosts & w_hosts) or (alert_ips & w_ips):
                w_kind = str(_wget(w, "workload_kind", "") or "")
                w_name = str(_wget(w, "name", "") or "").strip()
                is_agent = bool(_wget(w, "is_agent", False))
                return _stamp_attribution(
                    alert,
                    matched=w,
                    application_name=scalar_app_name or (w_name if w_kind != "NATIVE_MODEL_SERVICE" else ""),
                    agent_name=w_name if is_agent else "",
                    deployment_name=deployment_name,
                    attribution_scope="direct",
                    match_method="endpoint_or_host",
                    match_confidence="medium",
                )

    return _stamp_attribution(
        alert,
        matched=None,
        application_name=scalar_app_name,
        agent_name="",
        deployment_name=deployment_name,
        attribution_scope="unattributed",
    )


def _infer_vendor(alert: dict[str, Any]) -> str:
    explicit = str(alert.get("vendor") or "").strip().lower()
    if explicit:
        return explicit
    haystack = " ".join(
        str(alert.get(k) or "")
        for k in ("source", "provider_name", "providerName", "product_name", "productName", "alert_type")
    ).lower()
    if "guardduty" in haystack:
        return "guardduty"
    if "scc" in haystack or "security_command_center" in haystack or "securitycenter" in haystack:
        return "scc"
    if "purview" in haystack:
        return "purview"
    return "defender"


def canonical_external_alert_key(alert: dict[str, Any]) -> str:
    """Build deterministic `f'{vendor}:{canonical_uuid}'` across ARM, LAW, and multi-cloud alerts."""
    vendor = _infer_vendor(alert)
    props = alert.get("properties") if isinstance(alert.get("properties"), dict) else {}
    canonical_uuid = ""
    for raw in (
        alert.get("canonical_alert_id"),
        alert.get("system_alert_id"),
        alert.get("systemAlertId"),
        props.get("systemAlertId"),
        alert.get("vendor_original_id"),
        alert.get("vendorOriginalId"),
        alert.get("id"),
        alert.get("name"),
    ):
        cid = normalize_external_alert_id(raw)
        if cid:
            canonical_uuid = cid
            break

    if not canonical_uuid:
        seed = "|".join(
            [
                str(alert.get("alert_display_name") or alert.get("title") or "").strip().lower(),
                str(alert.get("time_generated_utc") or "").strip(),
                str(alert.get("resource_id") or "").strip().lower(),
            ]
        )
        if not seed.strip("|"):
            return ""
        canonical_uuid = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]
    return f"{vendor}:{canonical_uuid}"


def build_alert_suppression_key(asset_id: str, threat_category: str, external_alert_key: str) -> str:
    """Return deterministic suppression key `f'{asset_id}|{threat_category}|{external_alert_key}'`."""
    return f"{str(asset_id or '').strip()}|{str(threat_category or '').strip().lower()}|{str(external_alert_key or '').strip().lower()}"


def _infer_alert_threat_category(alert: dict[str, Any]) -> str:
    explicit = str(alert.get("threat_category") or "").strip().lower()
    if explicit:
        return explicit
    text = " ".join(
        str(alert.get(k) or "")
        for k in ("alert_type", "alertType", "alert_display_name", "title", "vendor", "source", "product_name")
    ).lower()

    if any(tok in text for tok in ("jailbreak", "promptinjection", "prompt_injection", "prompt injection")):
        return "prompt_injection"
    if any(tok in text for tok in ("costharvesting", "cost_harvesting", "runaway")):
        return "cost_anomaly"
    if any(tok in text for tok in ("bedrockloggingdisabled", "loggingdisabled", "logging_disabled", "telemetry_control_off")):
        return "logging_disabled"
    if "purview" in text and any(tok in text for tok in ("dlp", "pii", "sensitiveinfo", "sensitive_info")):
        return "pii_leak"
    if any(tok in text for tok in ("dlp_", "pii_leak", "sensitiveinfo")):
        return "pii_leak"
    if any(tok in text for tok in ("credentialtheft", "compromisedcredentials", "credential_leak")):
        return "credential_theft"
    return ""


def _source_rank(record: dict[str, Any]) -> int:
    src = str(record.get("source") or "").strip().lower()
    if src in _SOURCE_PRECEDENCE:
        return _SOURCE_PRECEDENCE[src]
    if "incident" in src:
        return 3
    if "law" in src or "security_alert" in src:
        return 2
    return 1


def _merge_alert_records(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    existing_rank = _source_rank(existing)
    incoming_rank = _source_rank(incoming)
    merged = dict(existing)

    sources: list[str] = list(existing.get("sources") or [])
    for candidate in (existing.get("source"), incoming.get("source"), *(incoming.get("sources") or [])):
        s = str(candidate or "").strip()
        if s and s not in sources:
            sources.append(s)
    merged["sources"] = sources

    # Fill missing metadata from incoming
    for key, val in incoming.items():
        if key in ("sources", "status", "owner", "classification"):
            continue
        if not merged.get(key) and val:
            merged[key] = val

    # Higher-precedence feed owns triage status / owner / classification
    for triage_key in ("status", "owner", "classification"):
        inc_val = incoming.get(triage_key)
        ex_val = existing.get(triage_key)
        if inc_val and (incoming_rank > existing_rank or not ex_val):
            merged[triage_key] = inc_val

    if incoming_rank > existing_rank and incoming.get("source"):
        merged["source"] = incoming["source"]
    return merged


def _build_failing_finding_index(
    findings: list[Any] | None,
    workloads: list[Any],
) -> tuple[list[dict[str, Any]], dict[tuple[str, str], dict[str, Any]]]:
    """Copy findings and index failing TruvanAI rules by `(asset_id, threat_category)` and `(workload_id, threat_category)`."""
    wl_asset_by_id = {
        str(_wget(w, "id", "") or ""): _workload_asset_id(w)
        for w in workloads
        if _wget(w, "id", "")
    }
    wl_asset_by_rid = {
        str(_wget(w, "resource_id", "") or "").lower(): _workload_asset_id(w)
        for w in workloads
        if _wget(w, "resource_id", "")
    }

    raw_list: list[Any] = list(findings) if findings is not None else []
    if findings is None:
        for w in workloads:
            w_asset = _workload_asset_id(w)
            w_id = str(_wget(w, "id", "") or "")
            for wf in _wget(w, "findings", None) or []:
                fdict = wf.model_dump() if hasattr(wf, "model_dump") else dict(wf)
                fdict.setdefault("asset_id", w_asset)
                fdict.setdefault("workload_id", w_id)
                raw_list.append(fdict)

    copied_findings: list[dict[str, Any]] = []
    index: dict[tuple[str, str], dict[str, Any]] = {}

    for item in raw_list:
        fdict = item.model_dump() if hasattr(item, "model_dump") else (dict(item) if isinstance(item, dict) else None)
        if fdict is None:
            continue
        fdict["corroborating_signals"] = list(fdict.get("corroborating_signals") or [])
        copied_findings.append(fdict)

        if bool(fdict.get("passed", False)):
            continue
        rule_id = str(fdict.get("rule_id") or fdict.get("rule") or "").strip()
        threat_cat = _RULE_TO_THREAT_CATEGORY.get(rule_id)
        if not threat_cat:
            continue

        f_wl_id = str(fdict.get("workload_id") or "").strip()
        f_rid = str(fdict.get("resource_id") or "").strip().lower()
        f_asset = str(fdict.get("asset_id") or "").strip()
        if not f_asset and f_wl_id:
            f_asset = wl_asset_by_id.get(f_wl_id, "")
        if not f_asset and f_rid:
            f_asset = wl_asset_by_rid.get(f_rid, "")

        if f_asset:
            index.setdefault((f_asset, threat_cat), fdict)
        if f_wl_id:
            index.setdefault((f_wl_id, threat_cat), fdict)

    return copied_findings, index


def dedupe_and_correlate_alerts(
    alerts: list[dict[str, Any]],
    incidents: list[dict[str, Any]],
    workloads: list[Any],
    findings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Dedupe ARM/LAW alerts, roll up Sentinel incidents, attribute to workloads/agents, and suppress overlaps with TruvanAI findings."""
    pool = list(workloads or [])
    merged_by_key: dict[str, dict[str, Any]] = {}
    ordered_keys: list[str] = []

    # 1. Merge alerts across ARM / LAW / CNAPP feeds by canonical external alert key
    for raw in alerts or []:
        if not isinstance(raw, dict):
            continue
        ext_key = canonical_external_alert_key(raw)
        canon_uuid = ext_key.split(":", 1)[1] if ":" in ext_key else normalize_external_alert_id(raw.get("id"))
        row = dict(raw)
        row["external_alert_key"] = ext_key
        if canon_uuid:
            row["canonical_alert_id"] = canon_uuid
        row["sources"] = [str(row.get("source")).strip()] if row.get("source") else []
        row["linked_incident_numbers"] = list(row.get("linked_incident_numbers") or [])

        dedupe_key = ext_key or f"anon:{len(ordered_keys)}"
        if dedupe_key in merged_by_key:
            merged_by_key[dedupe_key] = _merge_alert_records(merged_by_key[dedupe_key], row)
        else:
            merged_by_key[dedupe_key] = row
            ordered_keys.append(dedupe_key)

    merged_alerts = [merged_by_key[k] for k in ordered_keys]

    # 2. Roll up Sentinel incidents onto matching alerts (`Sentinel Incident > LAW > ARM` precedence)
    alerts_by_uuid: dict[str, list[dict[str, Any]]] = {}
    for a in merged_alerts:
        for raw_id in (
            a.get("canonical_alert_id"),
            a.get("system_alert_id"),
            a.get("vendor_original_id"),
            a.get("id"),
            a.get("name"),
        ):
            cid = normalize_external_alert_id(raw_id)
            if cid:
                alerts_by_uuid.setdefault(cid, [])
                if a not in alerts_by_uuid[cid]:
                    alerts_by_uuid[cid].append(a)

    attributed_incidents: list[dict[str, Any]] = []
    for inc in incidents or []:
        if not isinstance(inc, dict):
            continue
        inc_copy = dict(inc)
        inc_num = str(inc_copy.get("incident_number") or inc_copy.get("id") or "").strip()
        raw_alert_ids = inc_copy.get("alert_ids") or inc_copy.get("alertIds") or []
        if isinstance(raw_alert_ids, str):
            try:
                parsed = json.loads(raw_alert_ids)
                raw_alert_ids = parsed if isinstance(parsed, list) else [raw_alert_ids]
            except ValueError:
                raw_alert_ids = [raw_alert_ids]
        norm_inc_ids = [cid for x in raw_alert_ids if (cid := normalize_external_alert_id(x))]
        inc_copy["normalized_alert_ids"] = list(dict.fromkeys(norm_inc_ids))

        linked_alert_keys: list[str] = []
        matched_any = False
        for cid in inc_copy["normalized_alert_ids"]:
            for target_alert in alerts_by_uuid.get(cid, []):
                matched_any = True
                if inc_num and inc_num not in target_alert["linked_incident_numbers"]:
                    target_alert["linked_incident_numbers"].append(inc_num)
                if inc_copy.get("external_alert_key") or target_alert.get("external_alert_key"):
                    ek = str(target_alert.get("external_alert_key") or "")
                    if ek and ek not in linked_alert_keys:
                        linked_alert_keys.append(ek)
                # Sentinel Incident > LAW > ARM for triage status & owner
                inc_rank = max(_source_rank(inc_copy), 3)
                if inc_rank > _source_rank(target_alert):
                    if inc_copy.get("status"):
                        target_alert["status"] = inc_copy["status"]
                    if inc_copy.get("owner"):
                        target_alert["owner"] = inc_copy["owner"]
                    if inc_copy.get("classification"):
                        target_alert["classification"] = inc_copy["classification"]

        inc_attr = attribute_alert_to_workload(inc_copy, pool)
        inc_attr["linked_alert_keys"] = linked_alert_keys
        inc_attr["rolled_up"] = matched_any
        attributed_incidents.append(inc_attr)

    # 3. Attribute alerts + correlate against TruvanAI findings (TruvanAI primary for posture, CNAPP primary for inline/TI)
    enriched_findings, finding_index = _build_failing_finding_index(findings, pool)
    active_alerts: list[dict[str, Any]] = []
    suppressed_alerts: list[dict[str, Any]] = []
    corroborating_signals_by_rule: dict[str, list[dict[str, Any]]] = {}
    corroborating_signals_list: list[dict[str, Any]] = []
    seen_suppression_keys: set[str] = set()

    for alert in merged_alerts:
        attributed = attribute_alert_to_workload(alert, pool)
        threat_cat = _infer_alert_threat_category(attributed)
        attributed["threat_category"] = threat_cat
        ext_key = str(attributed.get("external_alert_key") or canonical_external_alert_key(attributed))
        attributed["external_alert_key"] = ext_key

        asset_id = str(attributed.get("asset_id") or "").strip()
        wl_id = str(attributed.get("workload_id") or "").strip()
        matched_finding = (
            finding_index.get((asset_id, threat_cat))
            or finding_index.get((wl_id, threat_cat))
            if threat_cat
            else None
        )

        if matched_finding is not None:
            rule_id = str(matched_finding.get("rule_id") or matched_finding.get("rule") or "")
            canon_asset = asset_id or str(matched_finding.get("asset_id") or wl_id)
            supp_key = build_alert_suppression_key(canon_asset, threat_cat, ext_key)
            attributed["corroborated_by_rule_id"] = rule_id
            attributed["suppressed_reason"] = "corroborated_by_truvan_finding"
            attributed["suppression_key"] = supp_key
            suppressed_alerts.append(attributed)

            if supp_key not in seen_suppression_keys:
                seen_suppression_keys.add(supp_key)
                signal_raw = {
                    "external_alert_key": ext_key,
                    "canonical_alert_id": attributed.get("canonical_alert_id", ""),
                    "vendor": _infer_vendor(attributed),
                    "alert_type": attributed.get("alert_type", ""),
                    "alert_display_name": attributed.get("alert_display_name", ""),
                    "severity": attributed.get("severity", ""),
                    "time_generated_utc": attributed.get("time_generated_utc", ""),
                    "asset_id": canon_asset,
                    "workload_id": wl_id,
                    "application_name": attributed.get("application_name", ""),
                    "agent_name": attributed.get("agent_name", ""),
                    "threat_category": threat_cat,
                    "suppression_key": supp_key,
                    "linked_incident_numbers": list(attributed.get("linked_incident_numbers") or []),
                }
                signal, _ = sanitize_evidence_payload(signal_raw)
                if isinstance(signal, dict):
                    matched_finding["corroborating_signals"].append(signal)
                    corroborating_signals_by_rule.setdefault(rule_id, []).append(signal)
                    corroborating_signals_list.append(signal)
        else:
            attributed["corroborated_by_rule_id"] = None
            attributed["suppressed_reason"] = None
            attributed["suppression_key"] = ""
            active_alerts.append(attributed)

    unlinked_active = sum(1 for a in active_alerts if not a.get("linked_incident_numbers"))
    unique_alert_groups = unlinked_active + len(attributed_incidents)

    return {
        "alerts": active_alerts,
        "suppressed_alerts": suppressed_alerts,
        "all_alerts": [*active_alerts, *suppressed_alerts],
        "incidents": attributed_incidents,
        "corroborating_signals": corroborating_signals_by_rule,
        "corroborating_signals_list": corroborating_signals_list,
        "findings": enriched_findings,
        "stats": {
            "input_alerts": len(alerts or []),
            "merged_alerts": len(merged_alerts),
            "active_alerts": len(active_alerts),
            "suppressed_alerts": len(suppressed_alerts),
            "incidents": len(attributed_incidents),
            "unique_alert_groups": unique_alert_groups,
        },
    }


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
