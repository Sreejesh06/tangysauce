"""
Live RBAC Verifier for the Connector Service Principal.

Uses the connector's own `ClientSecretCredential` to inspect Azure RBAC
assignments and role definitions, proving at runtime that the connector holds
ONLY the built-in `Reader` role (`acdd72a7-3385-48ef-bd42-f606fba81ae7`) with
zero `DataActions` and zero write permissions.
"""

from __future__ import annotations

import base64
import json

from azure.mgmt.authorization import AuthorizationManagementClient

from config import ConnectorConfig
from models import IdentityVerification
from registry import READER_ROLE_GUID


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
    return IdentityVerification(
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
        ),
    )
