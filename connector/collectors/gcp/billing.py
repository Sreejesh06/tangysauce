"""
GCP Billing Info, Budgets & Optional BigQuery Export Cost Collector
(`connector/collectors/gcp/billing.py`).

Uses strictly read-only endpoints:
- `cloudbilling.googleapis.com/v1/projects/{project_id}/billingInfo` (masks billingAccountName)
- `billingbudgets.googleapis.com/v1/{billingAccount}/budgets` (presence/count only; 403 -> partial)
- Optional BigQuery billing export query (`GCP_BILLING_BQ_TABLE`) via
  `bigquery.googleapis.com/v2/projects/{bq_project}/queries` for 30-day service
  and resource spend attribution.
"""

from __future__ import annotations

import os
import re
from typing import Any

from collectors.gcp.auth import (
    GcpRestError,
    as_dict,
    as_list,
    cfg_get,
    gcp_get_json,
    gcp_get_paginated,
    gcp_post_json,
    parse_project_ids,
    record_collector_error,
)

BQ_TABLE_RE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_]+\.[A-Za-z0-9_$]+$")


def _mask_billing_account(raw_name: str) -> str:
    clean = str(raw_name or "").strip()
    if not clean:
        return ""
    account_id = clean.split("/", 1)[1] if clean.startswith("billingAccounts/") else clean
    tail = account_id[-4:] if len(account_id) >= 4 else account_id
    return f"billingAccounts/****{tail}"


def _parse_bq_rows(resp: dict[str, Any]) -> list[dict[str, str]]:
    schema = as_dict(resp.get("schema"))
    fields = [
        str(f.get("name") or "")
        for f in as_list(schema.get("fields"))
        if isinstance(f, dict)
    ]
    parsed: list[dict[str, str]] = []
    for row in as_list(resp.get("rows")):
        if not isinstance(row, dict):
            continue
        cells = as_list(row.get("f"))
        row_dict: dict[str, str] = {}
        for idx, col_name in enumerate(fields):
            if not col_name or idx >= len(cells):
                continue
            cell = cells[idx]
            val = cell.get("v") if isinstance(cell, dict) else None
            row_dict[col_name] = "" if val is None else str(val)
        parsed.append(row_dict)
    return parsed


def _query_bq_billing_export(
    bq_table: str,
    token: str,
    collector_errors: list[dict[str, str]],
) -> dict[str, Any]:
    clean_table = bq_table.strip().strip("`")
    if not clean_table:
        return {
            "bq_export_status": "not_configured",
            "currency": "USD",
            "total_cost_30d": None,
            "by_service": [],
            "by_resource": {},
        }

    if not BQ_TABLE_RE.match(clean_table):
        return {
            "bq_export_status": "invalid_config",
            "currency": "USD",
            "total_cost_30d": None,
            "by_service": [],
            "by_resource": {},
        }

    bq_project = clean_table.split(".", 1)[0]
    sql = (
        "SELECT "
        "COALESCE(service.description, 'Unknown') AS service_description, "
        "LOWER(COALESCE(resource.global_name, resource.name, '')) AS resource_id, "
        "SUM(cost) AS cost_30d, "
        "MAX(currency) AS currency "
        f"FROM `{clean_table}` "
        "WHERE usage_start_time >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 30 DAY) "
        "GROUP BY service_description, resource_id "
        "ORDER BY cost_30d DESC "
        "LIMIT 200"
    )
    url = f"https://bigquery.googleapis.com/v2/projects/{bq_project}/queries"
    body = {"query": sql, "useLegacySql": False, "maxResults": 200}

    try:
        resp = gcp_post_json(url, token, body=body)
    except GcpRestError as exc:
        if exc.status_code in (403, 404):
            return {
                "bq_export_status": "rbac_or_api_required",
                "currency": "USD",
                "total_cost_30d": None,
                "by_service": [],
                "by_resource": {},
            }
        record_collector_error(collector_errors, "gcp.billing.bq_export", bq_project, exc)
        return {
            "bq_export_status": "error",
            "currency": "USD",
            "total_cost_30d": None,
            "by_service": [],
            "by_resource": {},
        }
    except Exception as exc:
        record_collector_error(collector_errors, "gcp.billing.bq_export", bq_project, exc)
        return {
            "bq_export_status": "error",
            "currency": "USD",
            "total_cost_30d": None,
            "by_service": [],
            "by_resource": {},
        }

    rows = _parse_bq_rows(resp)
    service_totals: dict[str, dict[str, Any]] = {}
    by_resource: dict[str, dict[str, Any]] = {}
    total_cost = 0.0
    detected_currency = "USD"

    for row in rows:
        service = row.get("service_description") or "Unknown"
        rid_low = (row.get("resource_id") or "").strip().lower()
        cur = (row.get("currency") or "USD").strip() or "USD"
        detected_currency = cur
        try:
            cost_val = float(row.get("cost_30d") or 0.0)
        except ValueError:
            cost_val = 0.0
        total_cost += cost_val

        svc_entry = service_totals.setdefault(
            service,
            {"service": service, "cost_30d": 0.0, "currency": cur},
        )
        svc_entry["cost_30d"] = round(svc_entry["cost_30d"] + cost_val, 4)

        if rid_low:
            prev = by_resource.get(rid_low)
            if prev is None:
                by_resource[rid_low] = {
                    "cost_30d": round(cost_val, 4),
                    "currency": cur,
                    "service": service,
                }
            else:
                prev["cost_30d"] = round(prev["cost_30d"] + cost_val, 4)

    by_service = sorted(
        service_totals.values(),
        key=lambda item: item["cost_30d"],
        reverse=True,
    )
    return {
        "bq_export_status": "collected" if rows else "empty",
        "currency": detected_currency or "USD",
        "total_cost_30d": round(total_cost, 4),
        "by_service": by_service,
        "by_resource": by_resource,
    }


def _collect_gcp_billing_impl(cfg: Any, token: str) -> dict[str, Any]:
    """Collect read-only GCP billingInfo, billing budgets, and optional BigQuery 30d export."""
    project_ids = parse_project_ids(cfg)
    bq_table = str(
        cfg_get(cfg, "billing_bq_table", "") or os.getenv("GCP_BILLING_BQ_TABLE", "")
    ).strip()
    collector_errors: list[dict[str, str]] = []

    projects: list[dict[str, Any]] = []
    any_billing_info = False
    any_denied = False

    for pid in project_ids:
        entry: dict[str, Any] = {
            "project_id": pid,
            "billing_enabled": None,
            "billing_account": "",
            "billing_account_ref": "",
            "budgets_count": None,
            "status": "not_accessible",
            "note": "",
        }
        url = f"https://cloudbilling.googleapis.com/v1/projects/{pid}/billingInfo"
        try:
            info = gcp_get_json(url, token, quota_project_id=pid)
            any_billing_info = True
            acct = str(info.get("billingAccountName") or "")
            masked_ref = _mask_billing_account(acct)
            entry["billing_enabled"] = bool(info.get("billingEnabled", False))
            entry["billing_account_ref"] = masked_ref
            entry["billing_account"] = masked_ref.split("/", 1)[-1] if masked_ref else ""
            entry["status"] = "partial"

            if entry["billing_enabled"] and acct:
                try:
                    budgets = gcp_get_paginated(
                        f"https://billingbudgets.googleapis.com/v1/{acct}/budgets",
                        token,
                        list_key="budgets",
                        quota_project_id=pid,
                    )
                    entry["budgets_count"] = len(budgets)
                    entry["status"] = "available"
                except (GcpRestError, Exception) as exc:
                    record_collector_error(collector_errors, "gcp.billing.budgets", masked_ref or acct, exc)
                    entry["note"] = (
                        "Billing is attached but budgets could not be listed "
                        "(needs billing.budgets.list on the billing account)."
                    )
            elif not entry["billing_enabled"]:
                entry["status"] = "available"
                entry["note"] = "Billing is not enabled on this project."
        except GcpRestError as exc:
            if exc.status_code in (403, 404):
                any_denied = True
            record_collector_error(collector_errors, "gcp.billing.billingInfo", f"projects/{pid}", exc)
            entry["note"] = "Billing info is not accessible with the current IAM permissions."
        except Exception as exc:
            record_collector_error(collector_errors, "gcp.billing.billingInfo", f"projects/{pid}", exc)
            entry["note"] = "Billing info is not accessible with the current IAM permissions."
        projects.append(entry)

    bq_data = _query_bq_billing_export(bq_table, token, collector_errors)
    bq_status = bq_data["bq_export_status"]

    if bq_status == "collected":
        overall_status = "collected"
        note = (
            f"Billing info collected for {len(projects)} project(s); "
            f"BigQuery 30d export returned {len(bq_data['by_service'])} service(s)."
        )
    elif any_billing_info:
        overall_status = "billing_info_only"
        if bq_status == "not_configured":
            note = (
                "Project billingInfo collected (billingAccountName masked). "
                "Set GCP_BILLING_BQ_TABLE for 30-day BigQuery service/resource cost attribution."
            )
        else:
            note = f"Project billingInfo collected; BigQuery billing export status: {bq_status}."
    elif any_denied:
        overall_status = "rbac_or_api_required"
        note = "Cloud Billing API disabled or missing roles/billing.viewer."
    else:
        overall_status = "empty"
        note = "No GCP projects configured for billing inspection."

    return {
        "status": overall_status,
        "projects": projects,
        "bq_export_status": bq_status,
        "currency": bq_data["currency"],
        "total_cost_30d": bq_data["total_cost_30d"],
        "by_service": bq_data["by_service"],
        "by_resource": bq_data["by_resource"],
        "note": note,
        "collector_errors": collector_errors,
    }


def collect_gcp_billing(cfg: Any, token: str) -> dict[str, Any]:
    """Collect read-only GCP billing posture, budgets, and optional BigQuery export."""
    return _collect_gcp_billing_impl(cfg, token)


def collect_billing(cfg: Any, token: str) -> dict[str, Any]:
    """Alias delegating to unified GCP billing & budget posture collector."""
    return _collect_gcp_billing_impl(cfg, token)


def billing_findings(billing: dict[str, Any]) -> list[dict[str, str]]:
    """R18: only VERIFIED absence is a finding (billing attached + budgets listed + zero)."""
    out: list[dict[str, str]] = []
    for p in billing.get("projects") or []:
        if p.get("billing_enabled") and p.get("budgets_count") == 0:
            acct_label = p.get("billing_account_ref") or p.get("billing_account") or "attached-account"
            out.append(
                {
                    "rule": "R18-NO-BILLING-BUDGET",
                    "severity": "LOW",
                    "project_id": p["project_id"],
                    "evidence": f"Billing account {acct_label} has no budget; runaway AI spend would not alert.",
                }
            )
    return out
