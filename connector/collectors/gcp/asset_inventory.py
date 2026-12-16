"""
GCP Cloud Asset Inventory, Managed AI Services, API Keys, Org Policies & SCC Status
(`connector/collectors/gcp/asset_inventory.py`).

Uses project-scoped `cloudasset.googleapis.com/v1/projects/{pid}:searchAllResources`
(with optional org-level search when `GCP_ORG_ID` is provided), plus:
- Document AI processors (`documentai.googleapis.com/v1`)
- API Keys (`apikeys.googleapis.com/v2`) for unrestricted / Gemini exposure
- Effective Org Policies (`orgpolicy.googleapis.com/v2`)
- Security Command Center status (honest `not_accessible` at project scope)
"""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

from collectors.gcp.auth import (
    GcpRestError,
    as_dict,
    as_list,
    cfg_get,
    gcp_get_json,
    gcp_get_paginated,
    parse_project_ids,
    record_collector_error,
)

CAI_AI_SERVICES_REGEX = (
    r"^(aiplatform|discoveryengine|run|cloudfunctions|documentai|"
    r"vision|speech|language|artifactregistry|container)\.googleapis\.com/.*"
)

MANAGED_AI_PREFIXES: dict[str, str] = {
    "documentai.googleapis.com/": "document_ai",
    "vision.googleapis.com/": "vision",
    "speech.googleapis.com/": "speech",
    "language.googleapis.com/": "natural_language",
}

KEY_ORG_POLICY_CONSTRAINTS: tuple[str, ...] = (
    "gcp.restrictServiceUsage",
    "gcp.resourceLocations",
    "iam.disableServiceAccountKeyCreation",
    "iam.allowedPolicyMemberDomains",
    "run.allowedIngress",
    "compute.vmExternalIpAccess",
)

GENERATIVE_API_TARGETS: frozenset[str] = frozenset(
    {
        "generativelanguage.googleapis.com",
        "aiplatform.googleapis.com",
    }
)


def _extract_project_from_name(resource_name: str, fallback: str = "") -> str:
    parts = str(resource_name or "").split("/")
    for idx, part in enumerate(parts):
        if part == "projects" and idx + 1 < len(parts):
            return parts[idx + 1]
    return fallback


def _normalize_cai_asset(raw: dict[str, Any], default_project: str) -> dict[str, Any]:
    full_name = str(raw.get("name") or "")
    display_name = str(raw.get("displayName") or "").strip()
    if not display_name and full_name:
        display_name = full_name.rstrip("/").rsplit("/", 1)[-1]
    project_ref = str(raw.get("project") or "").strip()
    if project_ref.startswith("projects/"):
        project_ref = project_ref.split("/", 1)[1]
    project_id = project_ref or _extract_project_from_name(full_name, default_project)
    raw_labels = raw.get("labels")
    labels = (
        {str(k): str(v) for k, v in raw_labels.items() if str(k).strip()}
        if isinstance(raw_labels, dict)
        else {}
    )
    return {
        "id": full_name,
        "name": display_name,
        "asset_type": str(raw.get("assetType") or ""),
        "project_id": project_id,
        "location": str(raw.get("location") or "global"),
        "labels": labels,
        "create_time": str(raw.get("createTime") or ""),
        "update_time": str(raw.get("updateTime") or ""),
        "properties": {
            "state": raw.get("state"),
            "parent_asset_type": raw.get("parentAssetType"),
            "parent_full_resource_name": raw.get("parentFullResourceName"),
            "additional_attributes": raw.get("additionalAttributes") or {},
            "network_tags": raw.get("networkTags") or [],
        },
    }


def _collect_cai_for_scope(
    scope: str,
    default_project: str,
    token: str,
    collector_errors: list[dict[str, str]],
) -> list[dict[str, Any]]:
    url = f"https://cloudasset.googleapis.com/v1/{scope}:searchAllResources"
    try:
        rows = gcp_get_paginated(
            url,
            token,
            list_key="results",
            params={"assetTypes": CAI_AI_SERVICES_REGEX, "pageSize": 200},
        )
        return [_normalize_cai_asset(r, default_project) for r in rows]
    except Exception as exc:
        record_collector_error(collector_errors, "gcp.asset_inventory.cai", scope, exc)
        return []


def _collect_documentai_processors(
    project_id: str,
    token: str,
    collector_errors: list[dict[str, str]],
) -> list[dict[str, Any]]:
    services: list[dict[str, Any]] = []
    for loc in ("us", "eu"):
        url = f"https://documentai.googleapis.com/v1/projects/{project_id}/locations/{loc}/processors"
        try:
            procs = gcp_get_paginated(url, token, list_key="processors")
        except GcpRestError as exc:
            if exc.status_code in (400, 404):
                continue
            # 403 when Document AI API is disabled or ungranted is isolated gracefully.
            record_collector_error(
                collector_errors,
                "gcp.asset_inventory.documentai",
                f"projects/{project_id}/locations/{loc}",
                exc,
            )
            continue
        except Exception as exc:
            record_collector_error(
                collector_errors,
                "gcp.asset_inventory.documentai",
                f"projects/{project_id}/locations/{loc}",
                exc,
            )
            continue

        for proc in procs:
            name = str(proc.get("name") or "")
            display = str(proc.get("displayName") or name.rsplit("/", 1)[-1])
            services.append(
                {
                    "id": name,
                    "name": display,
                    "kind": "document_ai",
                    "project_id": project_id,
                    "location": loc,
                    "labels": {},
                    "properties": {
                        "type": str(proc.get("type") or ""),
                        "state": str(proc.get("state") or ""),
                        "process_endpoint": str(proc.get("processEndpoint") or ""),
                    },
                }
            )
    return services


def _collect_api_keys(
    project_id: str,
    token: str,
    collector_errors: list[dict[str, str]],
) -> list[dict[str, Any]]:
    url = f"https://apikeys.googleapis.com/v2/projects/{project_id}/locations/global/keys"
    try:
        raw_keys = gcp_get_paginated(url, token, list_key="keys")
    except Exception as exc:
        record_collector_error(collector_errors, "gcp.asset_inventory.api_keys", f"projects/{project_id}", exc)
        return []

    items: list[dict[str, Any]] = []
    for key in raw_keys:
        restrictions = as_dict(key.get("restrictions"))
        api_targets = as_list(restrictions.get("apiTargets"))
        has_client_restriction = any(
            bool(restrictions.get(field))
            for field in (
                "browserKeyRestrictions",
                "serverKeyRestrictions",
                "androidKeyRestrictions",
                "iosKeyRestrictions",
            )
        )
        has_api_restriction = len(api_targets) > 0
        restrictions_configured = has_api_restriction or has_client_restriction
        unrestricted = not has_api_restriction and not has_client_restriction

        target_services = {
            str(t.get("service") or "").strip().lower()
            for t in api_targets
            if isinstance(t, dict) and t.get("service")
        }
        allows_genai = unrestricted or not has_api_restriction or bool(
            target_services & GENERATIVE_API_TARGETS
        )

        items.append(
            {
                "name": str(key.get("name") or ""),
                "uid": str(key.get("uid") or ""),
                "display_name": str(key.get("displayName") or str(key.get("name") or "").rsplit("/", 1)[-1]),
                "project_id": project_id,
                "restrictions_configured": restrictions_configured,
                "unrestricted": unrestricted,
                "allows_generative_language": allows_genai,
                "api_targets": sorted(target_services),
                "create_time": str(key.get("createTime") or ""),
            }
        )
    return items


def _summarize_org_policy(policy: dict[str, Any], project_id: str, source: str) -> dict[str, Any]:
    name = str(policy.get("name") or "")
    constraint = name.split("/policies/", 1)[-1] if "/policies/" in name else name
    spec = as_dict(policy.get("spec"))
    rules = as_list(spec.get("rules"))
    enforced = False
    rule_summaries: list[dict[str, Any]] = []
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        values = as_dict(rule.get("values"))
        is_enforced = bool(
            rule.get("enforce") is True
            or rule.get("denyAll") is True
            or values.get("deniedValues")
            or values.get("allowedValues")
        )
        if is_enforced:
            enforced = True
        rule_summaries.append(
            {
                "enforce": rule.get("enforce"),
                "allow_all": rule.get("allowAll"),
                "deny_all": rule.get("denyAll"),
                "allowed_values": values.get("allowedValues") or [],
                "denied_values": values.get("deniedValues") or [],
            }
        )
    return {
        "name": name,
        "constraint": constraint,
        "project_id": project_id,
        "enforced": enforced,
        "inherit_from_parent": bool(spec.get("inheritFromParent", False)),
        "rules": rule_summaries,
        "source": source,
    }


def _collect_org_policies(
    project_id: str,
    token: str,
    collector_errors: list[dict[str, str]],
) -> tuple[str, list[dict[str, Any]]]:
    policies_by_constraint: dict[str, dict[str, Any]] = {}
    any_success = False

    list_url = f"https://orgpolicy.googleapis.com/v2/projects/{project_id}/policies"
    try:
        listed = gcp_get_paginated(list_url, token, list_key="policies")
        any_success = True
        for pol in listed:
            summary = _summarize_org_policy(pol, project_id, "project_policy")
            policies_by_constraint[summary["constraint"]] = summary
    except Exception as exc:
        record_collector_error(
            collector_errors,
            "gcp.asset_inventory.org_policies.list",
            f"projects/{project_id}",
            exc,
        )

    for raw_constraint in KEY_ORG_POLICY_CONSTRAINTS:
        constraint = raw_constraint.removeprefix("constraints/")
        encoded_constraint = quote(constraint, safe="")
        eff_url = (
            f"https://orgpolicy.googleapis.com/v2/projects/{project_id}/policies/"
            f"{encoded_constraint}:getEffectivePolicy"
        )
        try:
            eff = gcp_get_json(eff_url, token)
            any_success = True
            summary = _summarize_org_policy(eff, project_id, "effective_policy")
            policies_by_constraint[summary["constraint"] or constraint] = summary
        except GcpRestError as exc:
            if exc.status_code == 404:
                continue
            record_collector_error(
                collector_errors,
                "gcp.asset_inventory.org_policies.effective",
                f"projects/{project_id}/{constraint}",
                exc,
            )
        except Exception as exc:
            record_collector_error(
                collector_errors,
                "gcp.asset_inventory.org_policies.effective",
                f"projects/{project_id}/{constraint}",
                exc,
            )

    if not any_success:
        return "unavailable", []
    items = list(policies_by_constraint.values())
    return ("available" if items else "empty"), items


SCC_AI_RESOURCE_MARKERS: tuple[str, ...] = ("aiplatform.googleapis.com", "discoveryengine.googleapis.com", "generativelanguage.googleapis.com", "run.googleapis.com", "cloudfunctions.googleapis.com")
SCC_NETWORK_CATEGORY_TOKENS: tuple[str, ...] = ("FIREWALL", "EGRESS", "OPEN_", "VPC", "NETWORK", "DNS", "FLOW_LOG", "PUBLIC_IP", "PRIVATE_GOOGLE_ACCESS")


def _classify_scc_finding(f: dict[str, str]) -> str:
    """'ai' | 'network' | 'other' from resource name / category only (no finding payload is retained)."""
    res, cat = f.get("resource_name", "").lower(), f.get("category", "").upper()
    if any(m in res for m in SCC_AI_RESOURCE_MARKERS) or "VERTEX" in cat or "DISCOVERY_ENGINE" in cat or "GEMINI" in cat:
        return "ai"
    if any(t in cat for t in SCC_NETWORK_CATEGORY_TOKENS) or "compute.googleapis.com" in res:
        return "network"
    return "other"


def _check_scc_status(
    org_id: str,
    token: str,
    collector_errors: list[dict[str, str]],
) -> dict[str, Any]:
    """Active SCC findings (organization scope), split into AI and network/egress groups.

    Only name/category/severity/state/resourceName are kept. Requires SCC (Premium for most detectors); a 403 is reported as
    `not_accessible`, never as "no findings".
    """
    if not org_id:  # unchanged contract: SCC is organization-level; a project-scope reader makes no call
        return {
            "status": "not_accessible",
            "scope": "project",
            "note": "Security Command Center is an organization-level service; project-scope reader has no organization IAM read access.",
            "findings": [],
        }
    scopes = [f"organizations/{org_id}"]
    rows: list[dict[str, Any]] = []
    denied: list[str] = []
    for scope in scopes:
        try:
            rows += gcp_get_paginated(
                f"https://securitycenter.googleapis.com/v1/{scope}/sources/-/findings", token, list_key="listFindingsResults",
                params={"pageSize": 100, "filter": 'state="ACTIVE"'}, max_pages=4,
            )
        except Exception as exc:
            record_collector_error(collector_errors, "gcp.asset_inventory.scc", scope, exc)
            denied.append(scope)
    if denied and len(denied) == len(scopes):
        return {"status": "not_accessible", "scope": scopes[0] if len(scopes) == 1 else "projects", "findings": [],
                "note": f"Security Command Center findings are not accessible with current IAM permissions on {', '.join(denied)}."}
    findings: list[dict[str, str]] = []
    for row in rows:
        fd = row.get("finding") or {} if isinstance(row, dict) else {}
        findings.append({"name": str(fd.get("name") or ""), "category": str(fd.get("category") or ""), "severity": str(fd.get("severity") or ""),
                         "state": str(fd.get("state") or ""), "resource_name": str(fd.get("resourceName") or "")})
    by_sev: dict[str, int] = {}
    by_cat: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"] or "UNSPECIFIED"] = by_sev.get(f["severity"] or "UNSPECIFIED", 0) + 1
        by_cat[f["category"] or "UNSPECIFIED"] = by_cat.get(f["category"] or "UNSPECIFIED", 0) + 1
    groups = {"ai": [], "network": []}
    for f in findings:
        g = _classify_scc_finding(f)
        if g in groups:
            groups[g].append(f)
    return {
        "status": "available", "scope": scopes[0] if len(scopes) == 1 else "projects",
        "note": f"Retrieved {len(findings)} active Security Command Center finding(s) ({len(groups['ai'])} AI, {len(groups['network'])} network/egress)"
                + (f"; {len(denied)} scope(s) not accessible." if denied else "."),
        "findings": findings, "ai_findings": groups["ai"], "network_findings": groups["network"], "by_severity": by_sev, "by_category": by_cat,
    }


def collect_asset_inventory(cfg: Any, token: str) -> dict[str, Any]:
    """Collect CAI assets, managed AI services, API keys, Org Policies, and SCC status."""
    project_ids = parse_project_ids(cfg)
    org_id = str(cfg_get(cfg, "org_id", "") or "").strip()
    collector_errors: list[dict[str, str]] = []

    assets_by_id: dict[str, dict[str, Any]] = {}
    ai_services_by_id: dict[str, dict[str, Any]] = {}
    api_keys: list[dict[str, Any]] = []
    all_policies: list[dict[str, Any]] = []
    policy_statuses: list[str] = []

    if org_id:
        for asset in _collect_cai_for_scope(
            f"organizations/{org_id}",
            project_ids[0] if project_ids else "",
            token,
            collector_errors,
        ):
            if asset["id"]:
                assets_by_id[asset["id"]] = asset

    for pid in project_ids:
        for asset in _collect_cai_for_scope(f"projects/{pid}", pid, token, collector_errors):
            if asset["id"]:
                assets_by_id[asset["id"]] = asset
            atype = asset.get("asset_type", "")
            for prefix, kind in MANAGED_AI_PREFIXES.items():
                if atype.startswith(prefix):
                    ai_services_by_id[asset["id"]] = {
                        "id": asset["id"],
                        "name": asset["name"],
                        "kind": kind,
                        "project_id": asset["project_id"],
                        "location": asset["location"],
                        "labels": asset["labels"],
                        "properties": asset["properties"],
                    }

        for proc in _collect_documentai_processors(pid, token, collector_errors):
            key = proc["id"] or f"{pid}:{proc['location']}:{proc['name']}"
            ai_services_by_id.setdefault(key, proc)

        api_keys.extend(_collect_api_keys(pid, token, collector_errors))

        pol_status, pol_items = _collect_org_policies(pid, token, collector_errors)
        policy_statuses.append(pol_status)
        all_policies.extend(pol_items)

    overall_pol_status = "empty"
    if "available" in policy_statuses:
        overall_pol_status = "available"
    elif policy_statuses and all(s == "unavailable" for s in policy_statuses):
        overall_pol_status = "unavailable"

    scc_status = _check_scc_status(org_id, token, collector_errors)

    gke_clusters: list[dict[str, Any]] = []
    for asset in assets_by_id.values():
        if asset.get("asset_type") == "container.googleapis.com/Cluster":
            props = as_dict(asset.get("properties"))
            gke_clusters.append(
                {
                    "id": asset["id"],
                    "name": asset["name"],
                    "project_id": asset["project_id"],
                    "location": asset["location"],
                    "labels": asset["labels"],
                    "state": str(props.get("state") or ""),
                    "pod_inspection_status": "requires_kubernetes_rbac",
                    "note": (
                        "Control-plane cluster discovered via Cloud Asset Inventory; "
                        "pod-level workload inspection requires in-cluster Kubernetes RBAC "
                        "(beyond cloud Reader)."
                    ),
                }
            )

    return {
        "assets": list(assets_by_id.values()),
        "ai_services": list(ai_services_by_id.values()),
        "gke_clusters": gke_clusters,
        "api_keys": api_keys,
        "org_policies": {
            "status": overall_pol_status,
            "policies": all_policies,
        },
        "scc_status": scc_status,
        "collector_errors": collector_errors,
    }
