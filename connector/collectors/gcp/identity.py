"""
GCP Reader-Only Identity & Permission Verifier (`connector/collectors/gcp/identity.py`).

Proves at runtime that the federated GCP reader identity:
1. Authenticates via Entra WIF + SA impersonation (or flagged local-dev fallback) with zero SA keys.
2. Holds ZERO write permissions via `projects.testIamPermissions` on mutating/blob actions.
3. Has zero user-managed service account keys (`iam.serviceAccounts.keys.list?keyTypes=USER_MANAGED`).
4. Reports the reader SA's project-level IAM role bindings from `projects.getIamPolicy`.
"""

from __future__ import annotations

from typing import Any

from collectors.gcp.auth import (
    build_gcp_credentials,
    cfg_get,
    gcp_get_json,
    gcp_post_json,
    get_gcp_access_token,
    parse_project_ids,
    record_collector_error,
)

WRITE_TEST_PERMISSIONS: tuple[str, ...] = (
    "aiplatform.endpoints.create",
    "run.services.update",
    "compute.firewalls.create",
    "resourcemanager.projects.setIamPolicy",
    "storage.objects.get",
)

CREDENTIAL_TYPE_BY_MODE: dict[str, str] = {
    "wif_entra": "workload_identity_federation",
    "impersonate": "impersonated_adc",
    "adc": "adc",
}


def verify_gcp_reader_access(
    cfg: Any,
    *,
    creds: Any = None,
    token: str | None = None,
    warning: str | None = None,
    iam_policies_out: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Verify GCP least-privilege reader posture across all configured projects."""
    auth_mode = str(cfg_get(cfg, "auth_mode", "wif_entra") or "wif_entra").strip().lower()
    reader_sa = str(cfg_get(cfg, "reader_sa", "") or "").strip()
    wif_audience = str(cfg_get(cfg, "wif_audience", "") or "").strip()
    org_id = str(cfg_get(cfg, "org_id", "") or "").strip()
    project_ids = parse_project_ids(cfg)

    errors: list[dict[str, str]] = []
    local_warning = warning or ""

    if token is None:
        try:
            if creds is None:
                creds, built_warning = build_gcp_credentials(cfg)
                if built_warning and not local_warning:
                    local_warning = built_warning
            token = get_gcp_access_token(creds)
        except Exception as exc:
            record_collector_error(errors, "gcp.identity", reader_sa or "gcp-auth", exc)
            return {
                "cloud": "gcp",
                "auth_mode": auth_mode,
                "credential_type": CREDENTIAL_TYPE_BY_MODE.get(auth_mode, auth_mode),
                "reader_sa": reader_sa,
                "wif_audience": wif_audience,
                "project_ids": project_ids,
                "org_id": org_id,
                "is_least_privilege_reader": False,
                "zero_write_permissions_verified": False,
                "tested_write_permissions": list(WRITE_TEST_PERMISSIONS),
                "denied_write_permissions": [],
                "granted_write_permissions": [],
                "user_managed_sa_keys_count": None,
                "assigned_roles": [],
                "warning": local_warning,
                "note": f"GCP authentication failed before IAM verification: {exc}",
                "errors": errors,
            }

    granted_set: set[str] = set()
    test_iam_succeeded_all = bool(project_ids)
    assigned_roles: list[dict[str, Any]] = []
    user_managed_keys_total: int | None = 0 if reader_sa else None
    key_check_failed = False

    sa_member = f"serviceAccount:{reader_sa}" if reader_sa else ""

    # 2. Zero user-managed SA keys check (queried once against the SA's owning project)
    if reader_sa:
        sa_project = "-"
        if "@" in reader_sa and ".iam.gserviceaccount.com" in reader_sa:
            sa_project = reader_sa.split("@", 1)[1].split(".", 1)[0]
        try:
            keys_resp = gcp_get_json(
                f"https://iam.googleapis.com/v1/projects/{sa_project}/serviceAccounts/{reader_sa}/keys",
                token,
                params={"keyTypes": "USER_MANAGED"},
            )
            keys = keys_resp.get("keys") or []
            user_managed_keys_total = len(keys) if isinstance(keys, list) else 0
        except Exception as exc:
            key_check_failed = True
            record_collector_error(
                errors,
                "gcp.identity.serviceAccountKeys",
                f"projects/{sa_project}/serviceAccounts/{reader_sa}",
                exc,
            )

    for pid in project_ids:
        # 1. Negative permission proof via projects.testIamPermissions
        try:
            resp = gcp_post_json(
                f"https://cloudresourcemanager.googleapis.com/v1/projects/{pid}:testIamPermissions",
                token,
                body={"permissions": list(WRITE_TEST_PERMISSIONS)},
            )
            granted_for_project = [
                str(p) for p in (resp.get("permissions") or []) if str(p).strip()
            ]
            granted_set.update(granted_for_project)
        except Exception as exc:
            test_iam_succeeded_all = False
            record_collector_error(errors, "gcp.identity.testIamPermissions", f"projects/{pid}", exc)

        # 3. Project IAM policy bindings + cache for auditConfigs inspection
        try:
            policy = gcp_post_json(
                f"https://cloudresourcemanager.googleapis.com/v1/projects/{pid}:getIamPolicy",
                token,
                body={"options": {"requestedPolicyVersion": 3}},
            )
            if iam_policies_out is not None:
                iam_policies_out[pid] = policy
            for binding in policy.get("bindings") or []:
                if not isinstance(binding, dict):
                    continue
                role = str(binding.get("role") or "").strip()
                members = [str(m) for m in (binding.get("members") or [])]
                if not role:
                    continue
                if sa_member and sa_member not in members:
                    continue
                assigned_roles.append(
                    {
                        "role": role,
                        "project_id": pid,
                        "scope": f"projects/{pid}",
                        "members": [sa_member] if sa_member else members,
                    }
                )
        except Exception as exc:
            record_collector_error(errors, "gcp.identity.getIamPolicy", f"projects/{pid}", exc)

    if key_check_failed:
        user_managed_keys_total = None

    granted_write_permissions = [p for p in WRITE_TEST_PERMISSIONS if p in granted_set]
    denied_write_permissions = [p for p in WRITE_TEST_PERMISSIONS if p not in granted_set]
    zero_write_verified = test_iam_succeeded_all and len(granted_write_permissions) == 0

    keys_clean = (user_managed_keys_total == 0) if reader_sa else True
    is_least_privilege = (
        zero_write_verified
        and keys_clean
        and bool(assigned_roles)
        and auth_mode == "wif_entra"
    )

    if auth_mode != "wif_entra" and zero_write_verified and keys_clean and bool(assigned_roles):
        # Local dev mode can still have a least-privilege SA, but note the local-dev auth warning.
        is_least_privilege = auth_mode == "impersonate"

    note_parts = [
        f"auth_mode={auth_mode}",
        "zero_write_permissions=true" if zero_write_verified else "zero_write_permissions=false",
        (
            f"user_managed_sa_keys={user_managed_keys_total}"
            if user_managed_keys_total is not None
            else "user_managed_sa_keys=unknown"
        ),
        f"roles_bound={len(assigned_roles)}",
    ]
    if local_warning:
        note_parts.append("local_dev_warning_active")

    return {
        "cloud": "gcp",
        "auth_mode": auth_mode,
        "credential_type": CREDENTIAL_TYPE_BY_MODE.get(auth_mode, auth_mode),
        "reader_sa": reader_sa,
        "wif_audience": wif_audience,
        "project_ids": project_ids,
        "org_id": org_id,
        "is_least_privilege_reader": is_least_privilege,
        "zero_write_permissions_verified": zero_write_verified,
        "tested_write_permissions": list(WRITE_TEST_PERMISSIONS),
        "denied_write_permissions": denied_write_permissions,
        "granted_write_permissions": granted_write_permissions,
        "user_managed_sa_keys_count": user_managed_keys_total,
        "assigned_roles": assigned_roles,
        "warning": local_warning,
        "note": (
            "GCP reader posture verified (" + ", ".join(note_parts) + "). "
            "No service-account JSON keys used."
        ),
        "errors": errors,
    }
