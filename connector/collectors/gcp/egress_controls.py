"""
GCP egress-control discovery (`connector/collectors/gcp/egress_controls.py`): read-only.

- Cloud NGFW: global network firewall policies with FQDN rules (`compute` `firewallPolicies`, rules with `match.destFqdns`),
  plus organization firewall endpoints when an org id is set (`networksecurity`).
- Secure Web Proxy: gateways (`networkservices`), gateway security policies + rules and URL lists (`networksecurity`).
- Cloud DNS response policies and rules (`dns`): are the known external AI domains blocked?

UNVERIFIED against a live project (written from the API docs; this repo has no GCP project with these deployed).
A 403/404 is `not_accessible`; "absent" is only claimed when the list call itself succeeded. Only names, counts and hostnames
are stored, never rule bodies beyond the matched hosts.
"""

from __future__ import annotations

from typing import Any

from collectors.gcp.auth import is_api_disabled_error, GcpRestError, as_dict, gcp_get_paginated, parse_project_ids, record_collector_error
from registry import get_external_ai_domains

_DEFAULT_LOCATIONS = ("us-central1",)


def _list(url: str, key: str, token: str, name: str, scope: str, errors: list[dict[str, str]], quota: str = "") -> tuple[list[dict[str, Any]], bool]:
    """(items, accessible). 404 = API/resource family not present -> ([], True); other failures -> ([], False)."""
    try:
        return gcp_get_paginated(url, token, list_key=key, quota_project_id=quota), True
    except GcpRestError as exc:
        if exc.status_code == 404 or is_api_disabled_error(exc):  # API not enabled => no resources of this family exist
            return [], True
        record_collector_error(errors, name, scope, exc)
        return [], False
    except Exception as exc:  # noqa: BLE001
        record_collector_error(errors, name, scope, exc)
        return [], False


def dns_rule_blocks(rule: dict[str, Any], domain: str) -> bool:
    """A response-policy rule 'blocks' a domain when it matches it and is NOT a bypass rule."""
    dns_name = str(rule.get("dnsName") or "").lower().rstrip(".")
    if not dns_name or str(rule.get("behavior") or "").lower().startswith("bypass"):
        return False
    d = domain.lower().rstrip(".")
    return dns_name == d or (dns_name.startswith("*.") and (d == dns_name[2:] or d.endswith(dns_name[1:])))


def collect_egress_controls(cfg: Any, token: str, *, regions: list[str] | None = None, org_id: str = "") -> dict[str, Any]:
    errors: list[dict[str, str]] = []
    locs = tuple(regions or ()) or _DEFAULT_LOCATIONS
    ngfw_policies: list[dict[str, Any]] = []
    fw_endpoints: list[dict[str, Any]] = []
    swp_gateways: list[dict[str, Any]] = []
    swp_policies: list[dict[str, Any]] = []
    swp_url_lists: list[dict[str, Any]] = []
    dns_response: list[dict[str, Any]] = []
    access = {"ngfw": True, "swp": True, "dns_response": True}
    ai_domains = list(get_external_ai_domains())

    for pid in parse_project_ids(cfg):
        scope = f"projects/{pid}"
        pols, ok = _list(f"https://compute.googleapis.com/compute/v1/projects/{pid}/global/firewallPolicies", "items", token, "gcp.network.ngfw_policies", scope, errors, pid)
        access["ngfw"] &= ok
        for p in pols:
            rules = [r for r in (p.get("rules") or []) if isinstance(r, dict)]
            fqdn_rules = [r for r in rules if (as_dict(r.get("match"))).get("destFqdns")]
            ngfw_policies.append({
                "name": str(p.get("name") or ""), "project_id": pid, "rules_count": len(rules), "fqdn_rules_count": len(fqdn_rules),
                "fqdn_allow_hosts": sorted({h for r in fqdn_rules if str(r.get("action")) == "allow" for h in (as_dict(r.get("match")).get("destFqdns") or [])})[:50],
                "fqdn_deny_hosts": sorted({h for r in fqdn_rules if str(r.get("action")) == "deny" for h in (as_dict(r.get("match")).get("destFqdns") or [])})[:50],
            })
        for loc in locs:
            gws, ok = _list(f"https://networkservices.googleapis.com/v1/projects/{pid}/locations/{loc}/gateways", "gateways", token, "gcp.network.swp_gateways", f"{scope}/locations/{loc}", errors, pid)
            access["swp"] &= ok
            swp_gateways += [{"name": str(g.get("name") or "").rsplit("/", 1)[-1], "project_id": pid, "location": loc, "type": str(g.get("type") or ""), "policy": str(g.get("gatewaySecurityPolicy") or "").rsplit("/", 1)[-1]}
                             for g in gws if str(g.get("type") or "") in ("", "SECURE_WEB_GATEWAY")]
            sps, ok = _list(f"https://networksecurity.googleapis.com/v1/projects/{pid}/locations/{loc}/gatewaySecurityPolicies", "gatewaySecurityPolicies", token, "gcp.network.swp_policies", f"{scope}/locations/{loc}", errors, pid)
            access["swp"] &= ok
            for sp in sps:
                sp_name = str(sp.get("name") or "")
                rules, ok2 = _list(f"https://networksecurity.googleapis.com/v1/{sp_name}/rules", "gatewaySecurityPolicyRules", token, "gcp.network.swp_rules", sp_name, errors, pid)
                access["swp"] &= ok2
                swp_policies.append({"name": sp_name.rsplit("/", 1)[-1], "project_id": pid, "location": loc, "rules_count": len(rules),
                                     "allow_rules": sum(1 for r in rules if str(r.get("basicProfile")) == "ALLOW"), "deny_rules": sum(1 for r in rules if str(r.get("basicProfile")) == "DENY")})
            uls, ok = _list(f"https://networksecurity.googleapis.com/v1/projects/{pid}/locations/{loc}/urlLists", "urlLists", token, "gcp.network.swp_url_lists", f"{scope}/locations/{loc}", errors, pid)
            access["swp"] &= ok
            swp_url_lists += [{"name": str(u.get("name") or "").rsplit("/", 1)[-1], "project_id": pid, "location": loc, "hosts": [str(v) for v in (u.get("values") or [])][:50]} for u in uls]

        pols, ok = _list(f"https://dns.googleapis.com/dns/v1/projects/{pid}/responsePolicies", "responsePolicies", token, "gcp.network.dns_response_policies", scope, errors, pid)
        access["dns_response"] &= ok
        for rp in pols:
            name = str(rp.get("responsePolicyName") or rp.get("name") or "")
            rules, ok2 = _list(f"https://dns.googleapis.com/dns/v1/projects/{pid}/responsePolicies/{name}/rules", "responsePolicyRules", token, "gcp.network.dns_response_rules", f"{scope}/responsePolicies/{name}", errors, pid)
            access["dns_response"] &= ok2
            blocked = sorted(d for d in ai_domains if any(dns_rule_blocks(r, d) for r in rules))
            dns_response.append({"name": name, "project_id": pid, "rules_count": len(rules), "blocked_ai_domains": blocked,
                                 "networks": [str(as_dict(n).get("networkUrl") or "").rsplit("/", 1)[-1] for n in (rp.get("networks") or [])]})

    if org_id:
        eps, ok = _list(f"https://networksecurity.googleapis.com/v1/organizations/{org_id}/locations/-/firewallEndpoints", "firewallEndpoints", token, "gcp.network.ngfw_endpoints", f"organizations/{org_id}", errors)
        access["ngfw"] &= ok
        fw_endpoints = [{"name": str(e.get("name") or "").rsplit("/", 1)[-1], "state": str(e.get("state") or "")} for e in eps]

    covered = {d for r in dns_response for d in r["blocked_ai_domains"]}
    unblocked = sorted(set(ai_domains) - covered) if access["dns_response"] else []

    def _state(n: int, ok: bool, label: str) -> dict[str, Any]:
        return {"state": ("not_accessible" if not ok and n == 0 else ("configured" if n else "not_deployed")), "deployed_count": n, "telemetry_events_24h": 0, "resources": [], "note": label}

    return {
        "ngfw_policies": ngfw_policies, "firewall_endpoints": fw_endpoints, "swp_gateways": swp_gateways, "swp_policies": swp_policies, "swp_url_lists": swp_url_lists,
        "dns_response_policies": dns_response, "dns_unblocked_ai_domains": unblocked, "access": access,
        "component_states": {
            "ngfw": _state(sum(1 for p in ngfw_policies if p["fqdn_rules_count"]) + len(fw_endpoints), access["ngfw"], f"{len(ngfw_policies)} network firewall policy(ies); {sum(p['fqdn_rules_count'] for p in ngfw_policies)} FQDN rule(s); {len(fw_endpoints)} NGFW endpoint(s)."),
            "secure_web_proxy": _state(len(swp_gateways), access["swp"], f"{len(swp_gateways)} Secure Web Proxy gateway(s); {len(swp_url_lists)} URL list(s)."),
            "dns_response_policies": _state(len(dns_response), access["dns_response"], f"{len(dns_response)} DNS response policy(ies); {len(covered)} of {len(ai_domains)} known AI domains blocked."),
        },
        "collector_errors": errors,
    }
