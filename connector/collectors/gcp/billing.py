"""
GCP billing posture (`connector/collectors/gcp/billing.py`, rule R18).

Read-only: is billing attached to the project, and does its billing account have at least one budget? A missing
permission is reported as `not_accessible`, never as "no budget". Amounts are not stored; only presence and counts.
Billing Budgets live on the billing ACCOUNT, so the reader needs `billing.budgets.list` there (often not granted).
"""

from __future__ import annotations

from typing import Any

from collectors.gcp.auth import GcpRestError, gcp_get_json, gcp_get_paginated, parse_project_ids, record_collector_error


def collect_billing(cfg: Any, token: str) -> dict[str, Any]:
    errors: list[dict[str, str]] = []
    projects: list[dict[str, Any]] = []
    for pid in parse_project_ids(cfg):
        entry: dict[str, Any] = {"project_id": pid, "billing_enabled": None, "billing_account": "", "budgets_count": None, "status": "not_accessible", "note": ""}
        try:
            info = gcp_get_json(f"https://cloudbilling.googleapis.com/v1/projects/{pid}/billingInfo", token, quota_project_id=pid)
            entry["billing_enabled"] = bool(info.get("billingEnabled"))
            acct = str(info.get("billingAccountName") or "")  # "billingAccounts/XXXX"
            entry["billing_account"] = acct.rsplit("/", 1)[-1] if acct else ""
            entry["status"] = "partial"
            if entry["billing_enabled"] and acct:
                try:
                    budgets = gcp_get_paginated(f"https://billingbudgets.googleapis.com/v1/{acct}/budgets", token, list_key="budgets", quota_project_id=pid)
                    entry["budgets_count"] = len(budgets)
                    entry["status"] = "available"
                except (GcpRestError, Exception) as exc:  # noqa: BLE001
                    record_collector_error(errors, "gcp.billing.budgets", acct, exc)
                    entry["note"] = "Billing is attached but budgets could not be listed (needs billing.budgets.list on the billing account)."
            elif not entry["billing_enabled"]:
                entry["status"] = "available"
                entry["note"] = "Billing is not enabled on this project."
        except Exception as exc:  # noqa: BLE001
            record_collector_error(errors, "gcp.billing.billingInfo", f"projects/{pid}", exc)
            entry["note"] = "Billing info is not accessible with the current IAM permissions."
        projects.append(entry)
    return {"projects": projects, "collector_errors": errors}


def billing_findings(billing: dict[str, Any]) -> list[dict[str, str]]:
    """R18: only VERIFIED absence is a finding (billing attached + budgets listed + zero)."""
    out: list[dict[str, str]] = []
    for p in billing.get("projects") or []:
        if p.get("billing_enabled") and p.get("budgets_count") == 0:
            out.append({"rule": "R18-NO-BILLING-BUDGET", "severity": "LOW", "project_id": p["project_id"],
                        "evidence": f"Billing account {p['billing_account']} has no budget; runaway AI spend would not alert."})
    return out
