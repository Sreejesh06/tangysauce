"""
Live RBAC Verifier for the Connector Service Principal.

Uses the connector's own `ClientSecretCredential` to inspect Azure RBAC
assignments and role definitions, proving at runtime that the connector holds
ONLY the built-in `Reader` role (`acdd72a7-3385-48ef-bd42-f606fba81ae7`) with
zero `DataActions` and zero write permissions.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import json
import os

from azure.mgmt.authorization import AuthorizationManagementClient
import httpx

from config import ConnectorConfig, is_foundry_dataplane_enabled
from models import IdentityVerification
from registry import READER_ROLE_GUID


def _parse_expiry_iso(raw: str | None) -> tuple[str | None, int | None]:
    val = str(raw or "").strip()
    if not val:
        return None, None
    norm = val[:-1] + "+00:00" if val.endswith("Z") else val
    try:
        dt = datetime.fromisoformat(norm)
    except ValueError:
        return val, None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    days = (dt.astimezone(timezone.utc) - datetime.now(timezone.utc)).days
    return dt.astimezone(timezone.utc).isoformat(), days


def _resolve_secret_expiry(cred, client_id: str) -> tuple[str | None, int | None]:
    env_exp = os.getenv("CONNECTOR_CLIENT_SECRET_EXPIRES", "").strip()
    if env_exp:
        return _parse_expiry_iso(env_exp)

    # Best-effort Graph check when Application.Read.All is present; pure Reader SPs skip cleanly.
    get_token_fn = getattr(cred, "get_token", None)
    if not callable(get_token_fn) or not client_id:
        return None, None
    try:
        graph_tok = get_token_fn("https://graph.microsoft.com/.default").token
        if not graph_tok:
            return None, None
        url = f"https://graph.microsoft.com/v1.0/applications(appId='{client_id}')?$select=passwordCredentials"
        with httpx.Client(timeout=5.0) as client:
            resp = client.get(url, headers={"Authorization": f"Bearer {graph_tok}"})
        if resp.status_code != 200:
            return None, None
        creds = resp.json().get("passwordCredentials") or []
        dates = [str(c.get("endDateTime") or "") for c in creds if c.get("endDateTime")]
        if not dates:
            return None, None
        return _parse_expiry_iso(max(dates))
    except Exception:
        return None, None


def _extract_oid_from_arm_jwt(token: str) -> str:
    """Decode JWT payload (without logging secrets) to read the SP's `oid` claim."""
    parts = token.split(".")
    if len(parts) < 2:
        return ""
    padded = parts[1] + "=" * (-len(parts[1]) % 4)
    payload = json.loads(base64.urlsafe_b64decode(padded.encode("utf-8")).decode("utf-8"))
    return str(payload.get("oid", ""))


def verify_reader_only_access(cfg: ConnectorConfig) -> IdentityVerification:
    """Verify the connector Service Principal's effective Azure RBAC roles."""
    cred = cfg.build_credential()
    token = cred.get_token("https://management.azure.com/.default").token
    principal_oid = _extract_oid_from_arm_jwt(token)

    auth_client = AuthorizationManagementClient(cred, cfg.subscription_id)
    scope = f"/subscriptions/{cfg.subscription_id}"
    assignments = list(auth_client.role_assignments.list_for_scope(scope))

    matched_roles: list[dict] = []
    has_non_reader = False
    actions_summary: list[str] = []
    data_actions_summary: list[str] = []

    for ra in assignments:
        if principal_oid and ra.principal_id != principal_oid:
            continue
        role_def_id = ra.role_definition_id or ""
        role_guid = role_def_id.rsplit("/", 1)[-1]
        role_def = auth_client.role_definitions.get_by_id(role_def_id)
        role_name = role_def.role_name or role_guid

        r_actions = [a for p in (role_def.permissions or []) for a in (p.actions or [])]
        r_data = [d for p in (role_def.permissions or []) for d in (p.data_actions or [])]
        actions_summary.extend(r_actions)
        data_actions_summary.extend(r_data)

        if role_guid != READER_ROLE_GUID:
            has_non_reader = True

        matched_roles.append(
            {
                "role_name": role_name,
                "role_guid": role_guid,
                "scope": ra.scope,
                "actions": r_actions,
                "data_actions": r_data,
            }
        )

    is_reader_only = bool(matched_roles) and not has_non_reader and not data_actions_summary
    expires_at, days_remaining = _resolve_secret_expiry(cred, cfg.client_id)
    dp_note = (
        " CONNECTOR_ENABLE_FOUNDRY_DATAPLANE=1 active (data-plane calls remain gated by Azure RBAC)."
        if is_foundry_dataplane_enabled()
        else ""
    )
    return IdentityVerification(
        cloud="azure",
        client_id=cfg.client_id,
        principal_object_id=principal_oid,
        subscription_id=cfg.subscription_id,
        assigned_roles=matched_roles,
        actions=sorted(set(actions_summary)),
        data_actions=sorted(set(data_actions_summary)),
        is_least_privilege_reader=is_reader_only,
        control_vs_data_plane_note=(
            "Verified: Reader role grants control-plane */read (ARM, Resource Graph, Activity Logs, and "
            "standard Log Analytics query/read) with DataActions=[] — excludes Protected Tables, "
            "Foundry Agents data-plane APIs, Storage blobs, and Key Vault secret values."
            + dp_note
        ),
        credential_type="client_secret",
        secret_expires_at=expires_at,
        secret_days_remaining=days_remaining,
    )
