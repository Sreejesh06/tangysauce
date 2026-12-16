"""
Live Least-Privilege IAM Verifier for GCP (`connector/gcp_auth_verifier.py`).

Uses Resource Manager v3 `projects.testIamPermissions` (and optional
`getIamPolicy`) over pure REST to prove the connector holds read-only metadata
permissions (`cloudasset.assets.searchAllResources`, `resourcemanager.projects.get`,
etc.) with zero write/escalation permissions (`setIamPolicy`, `actAs`,
`deploy`, `update`) and zero data-plane prediction or secret-access actions.
"""

from __future__ import annotations

from typing import Any

from gcp_config import GCPConnectorConfig, GCPHttpClient
from models import IdentityVerification
from registry import (
    GCP_OPTIONAL_READ_PERMISSIONS,
    GCP_REQUIRED_READ_PERMISSIONS,
    GCP_WRITE_OR_ESCALATION_PERMISSIONS,
)

CRM_V3_BASE = "https://cloudresourcemanager.googleapis.com/v3"


def verify_gcp_readonly_access(
    cfg: GCPConnectorConfig,
    client: GCPHttpClient | None = None,
) -> IdentityVerification:
    """Verify via Resource Manager `testIamPermissions` that caller is read-only."""
    own_client = client is None
    http = client or GCPHttpClient(cfg)
    try:
        probe_permissions = list(
            dict.fromkeys(
                [
                    *GCP_REQUIRED_READ_PERMISSIONS,
                    *GCP_OPTIONAL_READ_PERMISSIONS,
                    *GCP_WRITE_OR_ESCALATION_PERMISSIONS,
                ]
            )
        )
        test_url = f"{CRM_V3_BASE}/projects/{cfg.project_id}:testIamPermissions"
        test_resp = http.request("POST", test_url, json_body={"permissions": probe_permissions})
        granted = [str(p) for p in (test_resp.get("permissions") or []) if p]
        granted_set = set(granted)

        read_probe_set = set(GCP_REQUIRED_READ_PERMISSIONS) | set(GCP_OPTIONAL_READ_PERMISSIONS)
        write_probe_set = set(GCP_WRITE_OR_ESCALATION_PERMISSIONS)

        read_granted = sorted(p for p in granted_set if p in read_probe_set)
        write_granted = sorted(p for p in granted_set if p in write_probe_set)
        has_required_reads = all(req in granted_set for req in GCP_REQUIRED_READ_PERMISSIONS)

        # Optional IAM policy lookup to list matching roles when permitted
        policy_url = f"{CRM_V3_BASE}/projects/{cfg.project_id}:getIamPolicy"
        policy_resp = http.request("POST", policy_url, json_body={"options": {"requestedPolicyVersion": 3}})
        assigned_roles: list[dict[str, Any]] = []
        caller_hint = http.principal_hint
        placeholder_hints = {"authorized-user-adc", "explicit-access-token", "gcp-connector-caller", "gcloud-cli"}
        caller_low = caller_hint.strip().lower()
        exact_principals = (
            {f"serviceaccount:{caller_low}", f"user:{caller_low}"}
            if caller_low and caller_low not in placeholder_hints
            else set()
        )
        for binding in policy_resp.get("bindings") or []:
            if not isinstance(binding, dict):
                continue
            role = str(binding.get("role") or "")
            members = [str(m) for m in (binding.get("members") or []) if m]
            if not role:
                continue
            matched_members = [m for m in members if m.lower() in exact_principals]
            if matched_members or (not exact_principals and role in {"roles/viewer", "roles/cloudasset.viewer"}):
                assigned_roles.append(
                    {
                        "role_name": role,
                        "role_guid": role,
                        "scope": f"projects/{cfg.project_id}",
                        "actions": read_granted if not write_granted else sorted(granted_set),
                        "data_actions": [],
                        "members": matched_members or members[:3],
                    }
                )

        if not assigned_roles and read_granted:
            assigned_roles.append(
                {
                    "role_name": "testIamPermissions:verified-reader" if not write_granted else "testIamPermissions:overprivileged",
                    "role_guid": "gcp-iam-probe",
                    "scope": f"projects/{cfg.project_id}",
                    "actions": read_granted,
                    "data_actions": [],
                }
            )

        is_least_privilege = has_required_reads and not write_granted
        warn_suffix = (
            f" Warnings: {'; '.join(http.permission_warnings[:3])}"
            if http.permission_warnings
            else ""
        )
        if is_least_privilege:
            note = (
                "Verified via projects.testIamPermissions: read-only metadata permissions granted "
                "(no setIamPolicy, actAs, deploy, or update permissions) with data_actions=[] — "
                "excludes aiplatform.endpoints.predict, secretmanager.versions.access, and storage.objects.get."
                + warn_suffix
            )
        elif write_granted:
            note = (
                f"Over-privileged GCP caller detected: write/escalation permissions present "
                f"({', '.join(write_granted)}). Restrict to Viewer + Cloud Asset Viewer + Logging Viewer."
                + warn_suffix
            )
        else:
            missing = [r for r in GCP_REQUIRED_READ_PERMISSIONS if r not in granted_set]
            note = (
                f"Missing required GCP read permissions ({', '.join(missing) or 'unknown'}). "
                "Grant roles/viewer and roles/cloudasset.viewer."
                + warn_suffix
            )

        return IdentityVerification(
            client_id=http.principal_hint,
            principal_object_id=http.principal_hint,
            subscription_id=cfg.project_id,
            assigned_roles=assigned_roles,
            actions=sorted(granted_set),
            data_actions=[],
            is_least_privilege_reader=is_least_privilege,
            control_vs_data_plane_note=note,
        )
    finally:
        if own_client:
            http.close()
