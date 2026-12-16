"""
Real-time capture for GCP (`gcp_events.py`).

A Pub/Sub PUSH subscription delivers either Cloud Asset Inventory feed messages (asset create/update/delete) or Cloud Audit
Log entries (via a Logging sink) to `POST /api/gcp/events`. `apply_gcp_event` updates the last GCP scan's inventory in place
so new or removed Cloud Run services, Cloud Functions and Vertex endpoints/reasoning engines appear without a poll.

Privacy/safety:
- Only identity fields are read: resource name, asset type, labels, location, service-account email, principal email, method name.
  Environment variable values, request/response bodies, prompts and secrets are never read or stored.
- De-duplicated by Pub/Sub `messageId` (Pub/Sub is at-least-once).
- Entries created here are `provisional: true` until the next full scan confirms them.
- Authentication (Google OIDC JWT, or shared token fallback) is enforced by the API layer; see `verify_push_jwt`.

UNVERIFIED against live traffic: the CAI feed `asset.resource.data` field names and audit `methodName` strings.
"""

from __future__ import annotations

import base64
import json
from collections import OrderedDict
from typing import Any, Callable

MAX_SEEN = 5000
MAX_AUDIT_EVENTS = 5000
_seen: "OrderedDict[str, None]" = OrderedDict()

# CAI assetType -> (inventory path, list key)
ASSET_TARGETS: dict[str, tuple[str, str]] = {
    "run.googleapis.com/Service": ("serverless", "cloud_run_services"),
    "cloudfunctions.googleapis.com/Function": ("serverless", "cloud_functions"),
    "aiplatform.googleapis.com/Endpoint": ("vertex", "endpoints"),
    "aiplatform.googleapis.com/ReasoningEngine": ("vertex", "reasoning_engines"),
}
# audit method name -> (assetType, action)
AUDIT_METHODS: dict[str, tuple[str, str]] = {
    "CreateService": ("run.googleapis.com/Service", "upsert"), "ReplaceService": ("run.googleapis.com/Service", "upsert"),
    "UpdateService": ("run.googleapis.com/Service", "upsert"), "DeleteService": ("run.googleapis.com/Service", "remove"),
    "CreateFunction": ("cloudfunctions.googleapis.com/Function", "upsert"), "DeleteFunction": ("cloudfunctions.googleapis.com/Function", "remove"),
    "CreateEndpoint": ("aiplatform.googleapis.com/Endpoint", "upsert"), "DeleteEndpoint": ("aiplatform.googleapis.com/Endpoint", "remove"),
    "CreateReasoningEngine": ("aiplatform.googleapis.com/ReasoningEngine", "upsert"), "DeleteReasoningEngine": ("aiplatform.googleapis.com/ReasoningEngine", "remove"),
}
AI_AUDIT_SERVICES = ("aiplatform.googleapis.com", "discoveryengine.googleapis.com", "generativelanguage.googleapis.com")


def reset_seen() -> None:
    _seen.clear()


def _remember(message_id: str) -> bool:
    if not message_id:
        return True
    if message_id in _seen:
        return False
    _seen[message_id] = None
    while len(_seen) > MAX_SEEN:
        _seen.popitem(last=False)
    return True


def verify_push_jwt(
    authorization: str | None, *, audience: str, expected_email: str = "",
    verifier: Callable[[str, str], dict[str, Any]] | None = None,
) -> bool:
    """Verify the Google-signed OIDC token Pub/Sub attaches to push requests. Fails closed on any problem.

    `expected_email` (the push subscription's service account) is required when set; `email_verified` must be true.
    `verifier(token, audience)` is injectable for tests; the default uses google-auth's certificate verification.
    """
    if not authorization or not audience:
        return False
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token:
        return False
    try:
        if verifier is None:
            from google.auth.transport import requests as g_requests
            from google.oauth2 import id_token

            claims = id_token.verify_oauth2_token(token, g_requests.Request(), audience)
        else:
            claims = verifier(token, audience)
    except Exception:  # noqa: BLE001
        return False
    if not isinstance(claims, dict) or claims.get("iss") not in {"https://accounts.google.com", "accounts.google.com"}:
        return False
    if claims.get("email_verified") is not True:
        return False
    return not expected_email or str(claims.get("email") or "").lower() == expected_email.lower()


def decode_envelope(body: Any) -> tuple[str, dict[str, str], dict[str, Any]] | None:
    """(messageId, attributes, decoded JSON data) from a Pub/Sub push body, or None when malformed."""
    msg = body.get("message") if isinstance(body, dict) else None
    if not isinstance(msg, dict):
        return None
    try:
        data = json.loads(base64.b64decode(str(msg.get("data") or ""), validate=True))
    except Exception:  # noqa: BLE001
        return None
    raw_attrs = msg.get("attributes")
    attrs: dict[str, Any] = raw_attrs if isinstance(raw_attrs, dict) else {}
    return str(msg.get("messageId") or msg.get("message_id") or ""), {str(k): str(v) for k, v in attrs.items()}, data if isinstance(data, dict) else {}


def _resource_id(asset_name: str) -> str:
    """`//run.googleapis.com/projects/p/locations/l/services/x` -> `projects/p/locations/l/services/x`."""
    return asset_name.split("googleapis.com/", 1)[1] if "googleapis.com/" in asset_name else asset_name.lstrip("/")


def _parse_parts(rid: str) -> tuple[str, str, str]:
    parts = rid.split("/")
    pid = parts[1] if len(parts) > 1 and parts[0] == "projects" else ""
    loc = parts[3] if len(parts) > 3 and parts[2] == "locations" else ""
    return pid, loc, parts[-1] if parts else ""


def _entry(asset_type: str, rid: str, data: dict[str, Any]) -> dict[str, Any]:
    pid, loc, name = _parse_parts(rid)
    raw_labels = data.get("labels")
    labels = {str(k): str(v) for k, v in raw_labels.items()} if isinstance(raw_labels, dict) else {}
    raw_tpl = data.get("template")
    template: dict[str, Any] = raw_tpl if isinstance(raw_tpl, dict) else {}
    sa = str(template.get("serviceAccount") or data.get("serviceAccountEmail") or data.get("service_account_email") or "")
    base: dict[str, Any] = {"id": rid, "name": name, "project_id": pid, "location": loc, "labels": labels, "provisional": True}
    if asset_type.startswith(("run.", "cloudfunctions.")):
        base.update({"service_account": sa, "env_var_names": [], "ai_env_hints": [], "vpc_subnetworks": [], "has_cloud_trace_env": False})
    if asset_type.endswith("/Endpoint"):
        base["display_name"] = str(data.get("displayName") or name)
    return base


def _upsert(items: list[dict[str, Any]], entry: dict[str, Any]) -> None:
    for i, cur in enumerate(items):
        if cur.get("id") == entry["id"]:
            # keep the richer scan-time data; refresh only fields the event actually carries
            items[i] = {**cur, **{k: v for k, v in entry.items() if v not in (None, "", [], {}) and k != "provisional"}}
            return
    items.append(entry)


def apply_gcp_event(gcp_data: dict[str, Any], body: Any) -> dict[str, Any]:
    decoded = decode_envelope(body)
    if decoded is None:
        return {"applied": False, "reason": "malformed_envelope"}
    message_id, _attrs, data = decoded
    if not _remember(message_id):
        return {"applied": False, "reason": "duplicate_message", "message_id": message_id}
    result: dict[str, Any] = {"applied": False, "message_id": message_id}

    if isinstance(data.get("asset"), dict):  # Cloud Asset Inventory feed
        asset = data["asset"]
        asset_type = str(asset.get("assetType") or "")
        target = ASSET_TARGETS.get(asset_type)
        if target is None:
            return {**result, "reason": "unsupported_asset_type"}
        rid = _resource_id(str(asset.get("name") or ""))
        if not _parse_parts(rid)[2]:
            return {**result, "reason": "missing_resource_identity"}
        items = gcp_data.setdefault(target[0], {}).setdefault(target[1], [])
        if data.get("deleted"):
            before = len(items)
            items[:] = [i for i in items if i.get("id") != rid]
            return {**result, "applied": len(items) != before, "kind": asset_type, "action": "remove", **({} if len(items) != before else {"reason": "not_in_inventory"})}
        resource = asset.get("resource")
        res_data = resource.get("data") if isinstance(resource, dict) else None
        _upsert(items, _entry(asset_type, rid, res_data if isinstance(res_data, dict) else {}))
        return {**result, "applied": True, "kind": asset_type, "action": "upsert", "source": "cloud_asset_feed"}

    proto = data.get("protoPayload")
    if isinstance(proto, dict):  # Cloud Audit Log entry
        service = str(proto.get("serviceName") or "")
        method = str(proto.get("methodName") or "").rsplit(".", 1)[-1]
        principal = str((proto.get("authenticationInfo") or {}).get("principalEmail") or "")
        rid = _resource_id(str(proto.get("resourceName") or ""))
        if service in AI_AUDIT_SERVICES and principal:
            logs = gcp_data.setdefault("logs", {})
            events = logs.setdefault("audit_events", [])
            events.append({"timestamp": str(data.get("timestamp") or ""), "project_id": _parse_parts(rid)[0], "service_name": service,
                           "method_name": str(proto.get("methodName") or ""), "principal_email": principal, "resource_name": rid, "caller_ip": "",
                           "log_type": "data_access" if "data_access" in str(data.get("logName") or "") else "admin_activity", "status_code": int((proto.get("status") or {}).get("code") or 0)})
            del events[:-MAX_AUDIT_EVENTS]
            result.update({"applied": True, "kind": "audit_event", "action": "append", "source": "audit_log"})
        mapped = AUDIT_METHODS.get(method)
        if mapped and _parse_parts(rid)[2]:
            asset_type, action = mapped
            sect, key = ASSET_TARGETS[asset_type]
            items = gcp_data.setdefault(sect, {}).setdefault(key, [])
            if action == "remove":
                before = len(items)
                items[:] = [i for i in items if i.get("id") != rid]
                return {**result, "applied": result.get("applied", False) or len(items) != before, "kind": asset_type, "action": "remove"}
            _upsert(items, _entry(asset_type, rid, {}))
            return {**result, "applied": True, "kind": asset_type, "action": "upsert", "source": "audit_log"}
        return result if result.get("applied") else {**result, "reason": "unsupported_event"}
    return {**result, "reason": "unsupported_event"}
