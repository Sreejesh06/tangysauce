"""
AWS Organizations multi-account discovery (opt-in, read-only).

Flow: base credentials (default chain / SSO / optional management-role AssumeRole) -> `organizations:ListAccounts`
(ACTIVE only) -> STS AssumeRole (REQUIRED ExternalId) into `<AWS_ORG_ROLE_NAME>` in each member account -> run the normal
three-stage discovery per account -> merge into one inventory. Each account is isolated: a failed AssumeRole or scan
is recorded against that account and never aborts the others. If `ListAccounts` is denied, the scan falls back to the
single base account and says so.
"""

from __future__ import annotations

from typing import Any

from collectors.aws.auth import AWSSessionManager, paginate_manual, record_collector_error

_STATE_RANK = {"unavailable": 0, "partial": 1, "active": 2}


def _stamp(obj: Any, account_id: str) -> Any:
    """Add `account_id` to every resource dict in inventory lists (without overwriting an existing one)."""
    if isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict):
                item.setdefault("account_id", account_id)
    elif isinstance(obj, dict):
        for v in obj.values():
            if isinstance(v, (list, dict)):
                _stamp(v, account_id)
    return obj


def list_org_accounts(sm: AWSSessionManager, errors: list[dict[str, str]]) -> list[dict[str, str]] | None:
    """ACTIVE accounts, or None when the Organizations API cannot be read."""
    try:
        client = sm.get_client("organizations", "us-east-1")  # Organizations is a global service homed in us-east-1
        rows = paginate_manual(client, "list_accounts", "Accounts", token_param="NextToken", token_response_key="NextToken", service="organizations", region="us-east-1")
    except Exception as exc:  # noqa: BLE001
        record_collector_error(errors, "aws.organizations.ListAccounts", "us-east-1", exc)
        return None
    return [{"id": str(a.get("Id")), "name": str(a.get("Name") or ""), "status": str(a.get("Status") or "")} for a in rows if a.get("Status") == "ACTIVE"]


SSM_REGIONS_PATH = "/aws/service/global-infrastructure/regions"


def discover_enabled_regions(sm: AWSSessionManager, errors: list[dict[str, str]], perms: list[dict[str, str]]) -> dict[str, Any]:
    """CS-01 / OL-02 scope prerequisite: every region this account can actually use, including enabled opt-in regions.

    1. `account:ListRegions` (ENABLED + ENABLED_BY_DEFAULT) - authoritative for this account.
    2. Fallback `ssm:GetParametersByPath('/aws/service/global-infrastructure/regions')` - public AWS parameters; the region
       code is read from the parameter NAME, so no parameter value is read at all.
    Returns {"enabled": [...], "opt_in": [...], "source": "account"|"ssm"|"unavailable"}.
    """
    from collectors.aws.common import list_op  # local: avoids a cycle at import time

    home = sm.default_region
    acct = sm.get_client("account", home)
    rows = list_op(acct, "account", "list_regions", "Regions", home, errors, perms, token="NextToken", max_pages=5,
                   RegionOptStatusContains=["ENABLED", "ENABLED_BY_DEFAULT"], MaxResults=50)
    if rows:
        enabled = sorted({str(r.get("RegionName")) for r in rows if r.get("RegionName")})
        opt_in = sorted({str(r.get("RegionName")) for r in rows if r.get("RegionOptStatus") == "ENABLED" and r.get("RegionName")})
        return {"enabled": enabled, "opt_in": opt_in, "source": "account"}
    ssm = sm.get_client("ssm", home)
    params = list_op(ssm, "ssm", "get_parameters_by_path", "Parameters", home, errors, perms, token="NextToken", max_pages=10,
                     Path=SSM_REGIONS_PATH, Recursive=False, MaxResults=10)
    names = sorted({str(p.get("Name") or "").rsplit("/", 1)[-1] for p in params if str(p.get("Name") or "").count("/") >= 5})
    if names:
        # SSM lists every public region, not only those enabled for this account: callers treat it as best effort.
        return {"enabled": names, "opt_in": [], "source": "ssm"}
    return {"enabled": [], "opt_in": [], "source": "unavailable"}


def resolve_scan_regions(configured: list[str], discovered: dict[str, Any], *, auto: bool) -> tuple[list[str], list[str]]:
    """Return (regions to scan, enabled regions NOT scanned). Configured regions are never dropped."""
    enabled = list(discovered.get("enabled") or [])
    if auto and discovered.get("source") == "account":
        scan = list(dict.fromkeys([*configured, *enabled]))
    elif auto and discovered.get("source") == "ssm":
        scan = list(configured)  # SSM cannot tell which opt-in regions are enabled: never fan out to disabled regions
    else:
        scan = list(configured)
    skipped = [r for r in enabled if r not in scan] if discovered.get("source") == "account" else []
    return scan, skipped


def select_accounts(accounts: list[dict[str, str]], *, include: tuple[str, ...], exclude: tuple[str, ...], limit: int) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    """Apply include/exclude lists and the cap. Returns (selected, skipped-with-reason)."""
    chosen: list[dict[str, str]] = []
    skipped: list[dict[str, str]] = []
    for a in accounts:
        if include and a["id"] not in include:
            skipped.append({**a, "reason": "not_in_include_list"})
        elif a["id"] in exclude:
            skipped.append({**a, "reason": "excluded"})
        elif len(chosen) >= limit:
            skipped.append({**a, "reason": "max_accounts_cap"})
        else:
            chosen.append(a)
    return chosen, skipped


def _weakest(states: list[str]) -> str:
    return min(states, key=lambda s: _STATE_RANK.get(s, 0)) if states else "unavailable"


def merge_account_results(results: list[dict[str, Any]], accounts_meta: list[dict[str, Any]], base_auth: dict[str, Any]) -> dict[str, Any]:
    """Merge per-account `discover_aws` results into one `aws_data` (resources stamped with account_id)."""
    ok = [r for r in results if r]
    first = ok[0] if ok else {}
    merged: dict[str, Any] = {
        "cloud": "aws", "account_id": str(base_auth.get("account_id") or first.get("account_id") or ""),
        "regions": sorted({rg for r in ok for rg in r.get("regions", [])}), "auth": {**base_auth, "org_mode": True},
        "accounts": accounts_meta, "candidates": [], "classified": {}, "evidence_by_workload": {}, "coverage": {},
        "inventory": {}, "collector_errors": [], "permission_errors": [], "metrics": {"by_workload": {}, "namespaces_seen": []},
        "logs": {"traces_by_workload": {}, "console_ai_hits": {}, "audit_events": [], "uncorrelated_event_count": 0, "cloudtrail_available": False, "insights": {}},
        "network": {"vpcs_count": 0, "vpc_cidrs": [], "assets": [], "destinations": [], "anomalies": [], "correlation_edges": [], "egress_by_workload": {},
                    "component_states": {}, "visibility_status": "unavailable", "missing_sources": [], "control_findings": [],
                    "controls": {"security_groups": [], "vpc_endpoints": [], "nat_gateways": [], "dns_firewall": [], "web_acls": [], "guardduty_findings": [], "guardduty_enabled": {}}},
    }
    inv = merged["inventory"]
    comp_states: dict[str, list[str]] = {}
    vis: list[str] = []
    for r in ok:
        acct = str(r.get("account_id") or "")
        for c in r.get("candidates", []):
            c.setdefault("account_id", acct)
        merged["candidates"] += r.get("candidates", [])
        for k in ("classified", "evidence_by_workload", "coverage"):
            merged[k].update(r.get(k) or {})
        for k, v in (r.get("inventory") or {}).items():
            v = _stamp(v, acct)
            if isinstance(v, list):
                inv.setdefault(k, []).extend(v)
            elif k == "role_policies":
                inv.setdefault(k, {}).update(v)
            elif isinstance(v, dict):
                tgt = inv.setdefault(k, {})
                for sk, sv in v.items():
                    if sk == "invocation_logging":  # keyed by region: namespace by account to avoid collisions
                        tgt.setdefault(sk, {}).update({f"{acct}/{rg}": cfg for rg, cfg in sv.items()})
                    elif isinstance(sv, list):
                        tgt.setdefault(sk, []).extend(sv)
                    else:
                        tgt.setdefault(sk, sv)
        lg = r.get("logs") or {}
        merged["logs"]["traces_by_workload"].update(lg.get("traces_by_workload") or {})
        merged["logs"]["console_ai_hits"].update(lg.get("console_ai_hits") or {})
        merged["logs"]["audit_events"] += [{**e, "account_id": acct} for e in lg.get("audit_events") or []]
        merged["logs"]["uncorrelated_event_count"] += int(lg.get("uncorrelated_event_count") or 0)
        merged["logs"]["cloudtrail_available"] = merged["logs"]["cloudtrail_available"] or bool(lg.get("cloudtrail_available"))
        for kind, rows in (lg.get("insights") or {}).items():
            merged["logs"]["insights"].setdefault(kind, []).extend([{**row, "account_id": acct} for row in rows])
        for key in ("cloudtrail_lake", "trace_dependencies"):  # dict-of-lists telemetry sections (playbook TL-01 / TL-05)
            tgt = merged["logs"].setdefault(key, {})
            for sk, sv in (lg.get(key) or {}).items():
                if isinstance(sv, list):
                    tgt.setdefault(sk, []).extend([{**x, "account_id": acct} if isinstance(x, dict) else x for x in sv])
                elif isinstance(sv, bool):
                    tgt[sk] = bool(tgt.get(sk)) or sv
        mt = r.get("metrics") or {}
        merged["metrics"]["by_workload"].update(mt.get("by_workload") or {})
        merged["metrics"]["namespaces_seen"] = sorted(set(merged["metrics"]["namespaces_seen"]) | set(mt.get("namespaces_seen") or []))
        net, mn = r.get("network") or {}, merged["network"]
        mn["vpcs_count"] += int(net.get("vpcs_count") or 0)
        mn["vpc_cidrs"] = sorted(set(mn["vpc_cidrs"]) | set(net.get("vpc_cidrs") or []))
        for k in ("assets", "destinations", "anomalies", "correlation_edges", "control_findings", "non_aws_destinations"):
            mn.setdefault(k, [])
            mn[k] += [{**x, "account_id": acct} if isinstance(x, dict) else x for x in net.get(k) or []]
        mn["egress_by_workload"].update(net.get("egress_by_workload") or {})
        mn["missing_sources"] = sorted(set(mn["missing_sources"]) | set(net.get("missing_sources") or []))
        for ck, cv in (net.get("controls") or {}).items():
            tgt = mn["controls"].get(ck)
            if isinstance(tgt, list):
                tgt += [{**x, "account_id": acct} if isinstance(x, dict) else x for x in cv or []]
            elif isinstance(tgt, dict):
                tgt.update({f"{acct}/{rg}": val for rg, val in (cv or {}).items()})
            else:
                mn["controls"][ck] = cv
        for name, st in (net.get("component_states") or {}).items():
            comp_states.setdefault(name, []).append(str(st.get("state")))
            cur = mn["component_states"].setdefault(name, {"state": "unavailable", "deployed_count": 0, "telemetry_events": 0, "resources": [], "note": ""})
            cur["deployed_count"] += int(st.get("deployed_count") or 0)
            cur["telemetry_events"] += int(st.get("telemetry_events") or 0)
            cur["resources"] += st.get("resources") or []
        vis.append(str(net.get("visibility_status") or "unavailable"))
        merged["collector_errors"] += [{**e, "account_id": acct} for e in r.get("collector_errors") or []]
        merged["permission_errors"] += [{**e, "account_id": acct} for e in r.get("permission_errors") or []]
    for name, states in comp_states.items():
        merged["network"]["component_states"][name]["state"] = _weakest(states)  # visibility is only as good as the weakest account
        merged["network"]["component_states"][name]["note"] = f"Weakest of {len(states)} account(s): {_weakest(states)}."
    merged["network"]["visibility_status"] = _weakest(vis)
    return merged


def discover_aws_organization(cfg: Any, *, discover_fn: Any, session_manager: AWSSessionManager | None = None) -> dict[str, Any]:
    """Orchestrate per-account discovery. `discover_fn(cfg, session_manager=...)` is `discover_aws`."""
    from collectors.aws.identity import verify_aws_reader_access

    errors: list[dict[str, str]] = []
    sm = session_manager or AWSSessionManager(cfg)
    base_auth = verify_aws_reader_access(cfg, session_manager=sm)
    base_account = str(base_auth.get("account_id") or "")
    org = list_org_accounts(sm, errors)
    meta: list[dict[str, Any]] = []
    if org is None:
        # Fallback: scan only the base account and make the downgrade explicit.
        res = discover_fn(cfg, session_manager=sm)
        res["collector_errors"] = [*errors, *res.get("collector_errors", [])]
        res["accounts"] = [{"id": base_account, "name": "(base account)", "status": "SCANNED", "scanned": True, "note": "organizations:ListAccounts unavailable; single-account scan"}]
        res.setdefault("auth", {})["org_mode"] = False
        return res

    chosen, skipped = select_accounts(org, include=tuple(cfg.org_account_ids), exclude=tuple(cfg.org_exclude_account_ids), limit=int(cfg.org_max_accounts))
    meta += [{"id": a["id"], "name": a["name"], "status": a["status"], "scanned": False, "note": a["reason"]} for a in skipped]
    results: list[dict[str, Any]] = []
    for acct in chosen:
        entry: dict[str, Any] = {"id": acct["id"], "name": acct["name"], "status": acct["status"], "scanned": False, "note": ""}
        try:
            child = sm if acct["id"] == base_account else sm.child_for_account(acct["id"], cfg.org_role_name)
            res = discover_fn(cfg, session_manager=child)
            if not res.get("account_id"):
                raise RuntimeError("account identity could not be verified")
            results.append(res)
            entry["scanned"] = True
        except Exception as exc:  # noqa: BLE001
            entry["note"] = f"{type(exc).__name__}: {str(exc)[:160]}"
            record_collector_error(errors, "aws.organizations.account_scan", acct["id"], exc)
            errors[-1]["account_id"] = acct["id"]
        meta.append(entry)
    merged = merge_account_results(results, meta, base_auth)
    merged["collector_errors"] = [*errors, *merged["collector_errors"]]
    return merged
