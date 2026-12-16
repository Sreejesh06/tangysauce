"""
Read-only Azure DNS Query Logging Collector, KQL Miner, IP Attributor & Posture Evaluator.

Covers the two Azure-native DNS query log pipelines for AI egress visibility:
1. Azure DNS Private Resolver Security Policies (`Microsoft.Network/dnsResolverPolicies`,
   API `2025-05-01` GA) with diagnostic category `DnsResponse` -> Log Analytics `DNSQueryLogs`.
   Note: Private DNS Resolver (`Microsoft.Network/dnsResolvers`) has no query logging of its
   own; its activity is emitted through an attached DNS resolver security policy (inferred).
   Child resource types (`dnsResolverPolicies/virtualNetworkLinks`,
   `dnsResolverPolicies/dnsSecurityRules`, `dnsResolverDomainLists`) are inferred from ARM
   template conventions and Resource Graph indexing is unconfirmed, so discovery queries
   Resource Graph first and falls back to ARM list endpoints on empty results or errors.
   Reference: https://learn.microsoft.com/en-us/azure/templates/microsoft.network/dnsresolverpolicies
   Reference: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/dnsquerylogs
2. Azure Firewall DNS Proxy (`enableProxy`) with resource-specific diagnostic category
   `AZFWDnsQuery` -> Log Analytics `AZFWDnsQuery` (legacy category `AzureFirewallDnsProxy`
   routes to `AzureDiagnostics`).
   Reference: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azfwdnsquery

Strictly read-only:
- Never creates or mutates DNS resolver policies, firewall policies, or diagnostic settings.
- Stores ONLY normalized query names, source IPs, counts, and timestamps (never DNS `Answer`
  payloads, raw packet contents, secret values, or prompt text).
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
from typing import Any, Callable, Iterable, TypeVar

from azure.mgmt.resourcegraph.models import QueryRequest, QueryRequestOptions

from collectors.app_log_miner import execute_kql_with_telemetry, is_missing_kql_table_error, run_kql
from collectors.azure_rest import ARM_BASE, RESOURCE_GRAPH_API_VERSION, AzureRestError
from collectors.telemetry import is_expected_404, record_collector_error, record_telemetry
from models import DiscoveredWorkload, NetworkComponentState, NetworkFlowRecord
from registry import (
    DEFAULT_EXTERNAL_SHADOW_MODEL,
    NATIVE_AZURE_AI_KQL_TOKENS,
    format_kql_string_list,
    get_external_ai_domains,
)

T = TypeVar("T")

# ---------------------------------------------------------------------------
# Constants & API Versions
# ---------------------------------------------------------------------------

DNS_RESOLVER_POLICY_API_VERSION = "2025-05-01"
DIAGNOSTIC_SETTINGS_API_VERSION = "2021-05-01-preview"
FIREWALL_POLICY_API_VERSION = "2024-05-01"

DNS_RESOLVER_POLICY_TYPE = "microsoft.network/dnsresolverpolicies"
# Child & companion types inferred from ARM template conventions (RG indexing unconfirmed).
DNS_POLICY_VNET_LINK_TYPE = "microsoft.network/dnsresolverpolicies/virtualnetworklinks"
DNS_POLICY_SECURITY_RULE_TYPE = "microsoft.network/dnsresolverpolicies/dnssecurityrules"
DNS_RESOLVER_DOMAIN_LIST_TYPE = "microsoft.network/dnsresolverdomainlists"

DNS_RESOLVER_RESOURCE_TYPES: tuple[str, ...] = (
    DNS_RESOLVER_POLICY_TYPE,
    DNS_POLICY_VNET_LINK_TYPE,
    DNS_POLICY_SECURITY_RULE_TYPE,
    DNS_RESOLVER_DOMAIN_LIST_TYPE,
)

DNS_RESPONSE_CATEGORY = "DnsResponse"
AZFW_DNS_QUERY_CATEGORY = "AZFWDnsQuery"
LEGACY_AZFW_DNS_PROXY_CATEGORY = "AzureFirewallDnsProxy"

_VNET_ID_RE = re.compile(
    r"(/subscriptions/[^/]+/resourcegroups/[^/]+/providers/microsoft\.network/virtualnetworks/[^/]+)",
    re.IGNORECASE,
)
_SUB_ID_RE = re.compile(r"/subscriptions/([^/]+)", re.IGNORECASE)
_RG_RE = re.compile(r"/resourcegroups/([^/]+)", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Helpers & Error Isolation
# ---------------------------------------------------------------------------

def _as_dict(val: Any) -> dict[str, Any]:
    return val if isinstance(val, dict) else {}


def _unique_strs(values: Iterable[Any]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for val in values:
        clean = str(val or "").strip()
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
    return out


def _parse_sub_id(resource_id: str, fallback: str = "") -> str:
    m = _SUB_ID_RE.search(str(resource_id or ""))
    return m.group(1) if m else fallback


def _parse_rg(resource_id: str, fallback: str = "") -> str:
    m = _RG_RE.search(str(resource_id or ""))
    return m.group(1) if m else fallback


def _vnet_id_from_ref(ref_id: str) -> str:
    """Extract canonical VNet ARM resource ID from a VNet or subnet ARM ID."""
    m = _VNET_ID_RE.search(str(ref_id or ""))
    return m.group(1) if m else ""


def _status_from_exc(exc: Exception) -> str:
    code = getattr(exc, "status_code", None)
    if code in (401, 403, 404) or is_expected_404(exc):
        return "skipped"
    if code == 429:
        return "degraded"
    msg = str(exc).lower()
    if any(tok in msg for tok in ("http 401", "http 403", "authorizationfailed", "forbidden")):
        return "skipped"
    if "429" in msg or "throttl" in msg:
        return "degraded"
    return "error"


def _isolated_call(
    fn: Callable[[], T],
    *,
    default: T,
    stage: str,
    collector: str,
    api_or_table: str,
    api_version: str,
    resource_id: str = "",
    telemetry_out: list[dict[str, Any]] | None = None,
    collector_errors: list[dict[str, str]] | None = None,
    count_fn: Callable[[T], int] | None = None,
    note_fn: Callable[[T], str] | None = None,
) -> tuple[T, bool]:
    """Run a single cloud API call safely so 401/403/404/429/5xx never abort the scan."""
    t0 = time.perf_counter()
    try:
        value = fn()
    except Exception as exc:
        status = _status_from_exc(exc)
        if not is_expected_404(exc):
            record_collector_error(collector_errors, collector, resource_id, exc)
        record_telemetry(
            telemetry_out,
            stage=stage,
            collector=collector,
            api_or_table=api_or_table,
            api_version=api_version,
            status=status,
            start_ts=t0,
            row_count=0,
            note=str(exc),
        )
        return default, False

    if count_fn is not None:
        row_count = count_fn(value)
    elif isinstance(value, (list, tuple, set)):
        row_count = len(value)
    elif isinstance(value, dict):
        row_count = 1 if value else 0
    else:
        row_count = 1 if value is not None else 0

    record_telemetry(
        telemetry_out,
        stage=stage,
        collector=collector,
        api_or_table=api_or_table,
        api_version=api_version,
        status="ok" if row_count else "empty",
        start_ts=t0,
        row_count=row_count,
        note=note_fn(value) if note_fn is not None else "",
    )
    return value, True


def _rest_get_items(rest_client: Any, url: str) -> list[dict[str, Any]]:
    """Invoke a paginated GET on an AzureRestClient or compatible test double."""
    if hasattr(rest_client, "get_paginated"):
        res = rest_client.get_paginated(url)
        items = getattr(res, "items", res)
        return [x for x in (items or []) if isinstance(x, dict)]
    if hasattr(rest_client, "get_json"):
        payload = rest_client.get_json(url)
        if isinstance(payload, dict):
            raw = payload.get("value")
            if isinstance(raw, list):
                return [x for x in raw if isinstance(x, dict)]
        return []
    raise AzureRestError("REST client does not implement get_paginated or get_json")


def _query_rg_rows(
    rg_client: Any,
    kql: str,
    *,
    subscriptions: list[str] | None = None,
    management_groups: list[str] | None = None,
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    skip_token: str | None = None
    while True:
        opts = QueryRequestOptions(top=1000, skip_token=skip_token)
        req_kwargs: dict[str, Any] = {"query": kql, "options": opts}
        if management_groups:
            req_kwargs["management_groups"] = management_groups
        elif subscriptions:
            req_kwargs["subscriptions"] = subscriptions
        resp = rg_client.resources(QueryRequest(**req_kwargs))
        data = getattr(resp, "data", None) or []
        rows.extend(x for x in data if isinstance(x, dict))
        skip_token = getattr(resp, "skip_token", None)
        if not skip_token:
            break
    return rows


# ---------------------------------------------------------------------------
# Diagnostic Settings & Firewall DNS Proxy Parsing
# ---------------------------------------------------------------------------

def _as_bool_flag(raw: Any) -> bool | None:
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        low = raw.strip().lower()
        if low in ("true", "1", "yes", "enabled"):
            return True
        if low in ("false", "0", "no", "disabled"):
            return False
    return None


def extract_firewall_dns_proxy_flag(props: dict[str, Any] | None) -> bool | None:
    """Extract `enableProxy` from Azure Firewall or Firewall Policy ARM properties."""
    if not isinstance(props, dict):
        return None
    dns_settings = props.get("dnsSettings")
    if isinstance(dns_settings, dict) and "enableProxy" in dns_settings:
        parsed = _as_bool_flag(dns_settings.get("enableProxy"))
        if parsed is not None:
            return parsed
    addl = props.get("additionalProperties")
    if isinstance(addl, dict):
        for key, val in addl.items():
            if str(key).strip().lower() == "network.dns.enableproxy":
                parsed = _as_bool_flag(val)
                if parsed is not None:
                    return parsed
    return None


def _extract_diag_logs(item: Any) -> tuple[list[dict[str, Any]], str, str]:
    """Normalize a diagnostic setting item (ARM JSON dict or SDK object)."""
    if isinstance(item, dict):
        props = _as_dict(item.get("properties")) or item
        raw_logs = props.get("logs") or []
        logs = [entry for entry in raw_logs if isinstance(entry, dict)]
        ws_id = str(props.get("workspaceId") or props.get("workspace_id") or "").strip()
        dest_type = str(
            props.get("logAnalyticsDestinationType") or props.get("log_analytics_destination_type") or ""
        ).strip()
        return logs, ws_id, dest_type

    raw_logs = getattr(item, "logs", None) or []
    logs = []
    for entry in raw_logs:
        if isinstance(entry, dict):
            logs.append(entry)
        else:
            logs.append(
                {
                    "category": getattr(entry, "category", None),
                    "categoryGroup": getattr(entry, "category_group", None),
                    "enabled": getattr(entry, "enabled", False),
                }
            )
    ws_id = str(getattr(item, "workspace_id", None) or "").strip()
    dest_type = str(getattr(item, "log_analytics_destination_type", None) or "").strip()
    return logs, ws_id, dest_type


def parse_diagnostic_settings(
    items: Iterable[Any],
    *,
    target_categories: Iterable[str],
    legacy_categories: Iterable[str] = (),
) -> dict[str, Any]:
    """Parse `Microsoft.Insights/diagnosticSettings` items for target and legacy log categories."""
    target_map = {str(c).strip().lower(): str(c).strip() for c in target_categories if str(c).strip()}
    legacy_map = {str(c).strip().lower(): str(c).strip() for c in legacy_categories if str(c).strip()}

    items_list = list(items or [])
    enabled_categories: list[str] = []
    matched_categories: list[str] = []
    matched_legacy: list[str] = []
    workspace_ids: list[str] = []
    matched_workspace_ids: list[str] = []
    destination_types: list[str] = []

    for item in items_list:
        logs, ws_id, dest_type = _extract_diag_logs(item)
        if ws_id:
            workspace_ids.append(ws_id)
        if dest_type:
            destination_types.append(dest_type)
        setting_matched_target = False
        for entry in logs:
            if not bool(entry.get("enabled", False)):
                continue
            cat = str(entry.get("category") or "").strip()
            cat_group = str(entry.get("categoryGroup") or entry.get("category_group") or "").strip()
            if cat:
                enabled_categories.append(cat)
                clow = cat.lower()
                if clow in target_map:
                    matched_categories.append(target_map[clow])
                    setting_matched_target = True
                if clow in legacy_map:
                    matched_legacy.append(legacy_map[clow])
            if cat_group:
                enabled_categories.append(f"categoryGroup:{cat_group}")
                if cat_group.lower() == "alllogs":
                    matched_categories.append("categoryGroup:allLogs")
                    setting_matched_target = True
        if setting_matched_target and ws_id:
            matched_workspace_ids.append(ws_id)

    return {
        "has_diagnostic_settings": bool(items_list),
        "category_enabled": bool(matched_categories),
        "matched_categories": _unique_strs(matched_categories),
        "legacy_category_enabled": bool(matched_legacy),
        "matched_legacy_categories": _unique_strs(matched_legacy),
        "enabled_categories": _unique_strs(enabled_categories),
        "workspace_ids": _unique_strs(workspace_ids),
        "matched_workspace_ids": _unique_strs(matched_workspace_ids),
        "destination_types": _unique_strs(destination_types),
    }


def _fetch_diagnostic_settings(
    resource_id: str,
    *,
    rest_client: Any = None,
    mon_client: Any = None,
    collector: str,
    telemetry_out: list[dict[str, Any]] | None = None,
    collector_errors: list[dict[str, str]] | None = None,
) -> list[Any]:
    if not resource_id:
        return []
    if rest_client is not None:
        url = (
            f"{ARM_BASE}{resource_id}/providers/Microsoft.Insights/diagnosticSettings"
            f"?api-version={DIAGNOSTIC_SETTINGS_API_VERSION}"
        )
        items, _ = _isolated_call(
            lambda: _rest_get_items(rest_client, url),
            default=[],
            stage="control_plane",
            collector=collector,
            api_or_table="Microsoft.Insights/diagnosticSettings",
            api_version=DIAGNOSTIC_SETTINGS_API_VERSION,
            resource_id=resource_id,
            telemetry_out=telemetry_out,
            collector_errors=collector_errors,
        )
        return items
    if mon_client is not None and hasattr(mon_client, "diagnostic_settings"):
        items, _ = _isolated_call(
            lambda: list(mon_client.diagnostic_settings.list(resource_id)),
            default=[],
            stage="control_plane",
            collector=collector,
            api_or_table="Microsoft.Insights/diagnosticSettings",
            api_version=DIAGNOSTIC_SETTINGS_API_VERSION,
            resource_id=resource_id,
            telemetry_out=telemetry_out,
            collector_errors=collector_errors,
        )
        return items
    return []


# ---------------------------------------------------------------------------
# Stage 1 Discovery: DNS Resolver Policies & Azure Firewall DNS Logging
# ---------------------------------------------------------------------------

def _normalize_policy_row(row: dict[str, Any], source: str) -> dict[str, Any]:
    rid = str(row.get("id") or "").strip()
    props = _as_dict(row.get("properties"))
    return {
        "id": rid,
        "name": str(row.get("name") or rid.rsplit("/", 1)[-1]),
        "type": str(row.get("type") or DNS_RESOLVER_POLICY_TYPE).lower(),
        "subscription_id": str(row.get("subscriptionId") or _parse_sub_id(rid)),
        "resource_group": str(row.get("resourceGroup") or _parse_rg(rid)),
        "location": str(row.get("location") or ""),
        "provisioning_state": str(props.get("provisioningState") or ""),
        "tags": dict(row.get("tags") or {}) if isinstance(row.get("tags"), dict) else {},
        "discovery_source": source,
        "virtual_network_links": [],
        "linked_vnet_ids": [],
        "dns_security_rules": [],
        "diagnostic_settings_enabled": False,
        "dns_response_logging_enabled": False,
        "diagnostic_categories": [],
        "diagnostic_workspace_ids": [],
    }


def _normalize_vnet_link(row: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    rid = str(row.get("id") or "").strip()
    props = _as_dict(row.get("properties"))
    vnet_obj = _as_dict(props.get("virtualNetwork"))
    vnet_id = str(vnet_obj.get("id") or props.get("virtualNetworkId") or "").strip()
    parent_id = rid.lower().split("/virtualnetworklinks/", 1)[0] if "/virtualnetworklinks/" in rid.lower() else ""
    leaf_name = str(row.get("name") or rid.rsplit("/", 1)[-1]).rsplit("/", 1)[-1]
    return parent_id, {
        "id": rid,
        "name": leaf_name,
        "vnet_id": vnet_id,
        "provisioning_state": str(props.get("provisioningState") or ""),
    }


def _normalize_security_rule(row: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    rid = str(row.get("id") or "").strip()
    props = _as_dict(row.get("properties"))
    action_obj = _as_dict(props.get("action"))
    action_type = str(action_obj.get("actionType") or props.get("actionType") or "").strip()
    rule_state = str(
        props.get("dnsSecurityRuleState")
        or props.get("dnsResolverPolicyRuleState")
        or props.get("ruleState")
        or ""
    ).strip()
    domain_list_ids = _unique_strs(
        (dl.get("id") if isinstance(dl, dict) else dl)
        for dl in (props.get("dnsResolverDomainLists") or [])
    )
    parent_id = rid.lower().split("/dnssecurityrules/", 1)[0] if "/dnssecurityrules/" in rid.lower() else ""
    leaf_name = str(row.get("name") or rid.rsplit("/", 1)[-1]).rsplit("/", 1)[-1]
    raw_prio = props.get("priority")
    priority: int | None = None
    if raw_prio is not None:
        try:
            priority = int(raw_prio)
        except (TypeError, ValueError):
            priority = None
    return parent_id, {
        "id": rid,
        "name": leaf_name,
        "priority": priority,
        "action": action_type,
        "rule_state": rule_state,
        "domain_list_ids": domain_list_ids,
        "provisioning_state": str(props.get("provisioningState") or ""),
    }


def _normalize_domain_list(row: dict[str, Any]) -> dict[str, Any]:
    rid = str(row.get("id") or "").strip()
    props = _as_dict(row.get("properties"))
    raw_domains = props.get("domains")
    domains = raw_domains if isinstance(raw_domains, list) else []
    return {
        "id": rid,
        "name": str(row.get("name") or rid.rsplit("/", 1)[-1]),
        "location": str(row.get("location") or ""),
        "resource_group": str(row.get("resourceGroup") or _parse_rg(rid)),
        "domains_count": len(domains),
        "provisioning_state": str(props.get("provisioningState") or ""),
    }


def discover_dns_resolver_policies(
    *,
    rg_client: Any = None,
    rest_client: Any = None,
    mon_client: Any = None,
    subscription_ids: list[str] | None = None,
    management_groups: list[str] | None = None,
    resource_group: str = "",
    vnets: list[dict[str, Any]] | None = None,
    pre_fetched_rg_rows: list[dict[str, Any]] | None = None,
    telemetry_out: list[dict[str, Any]] | None = None,
    collector_errors: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """List DNS resolver policies, VNet links, security rules, and `DnsResponse` diagnostics.

    Queries Azure Resource Graph first (or consumes `pre_fetched_rg_rows` from the shared
    inventory query) and falls back to ARM list endpoints (`api-version=2025-05-01`) when
    Resource Graph returns no policies or fails (indexing of these types is unconfirmed).
    """
    subs = _unique_strs(subscription_ids or [])
    policies_by_id: dict[str, dict[str, Any]] = {}
    links_by_policy: dict[str, list[dict[str, Any]]] = {}
    rules_by_policy: dict[str, list[dict[str, Any]]] = {}
    domain_lists: list[dict[str, Any]] = []
    used_arm_fallback = False

    # 1. Resource Graph primary path (or pre-fetched inventory rows)
    rg_rows: list[dict[str, Any]] = []
    if pre_fetched_rg_rows is not None:
        rg_rows = [
            r
            for r in pre_fetched_rg_rows
            if isinstance(r, dict) and str(r.get("type") or "").lower() in DNS_RESOLVER_RESOURCE_TYPES
        ]
    elif rg_client is not None:
        type_list = format_kql_string_list(DNS_RESOLVER_RESOURCE_TYPES)
        kql = (
            "Resources\n"
            f"| where type in~ ({type_list})\n"
            "| project id, name, type, subscriptionId, location, resourceGroup, tags, properties\n"
            "| order by id asc"
        )
        rg_rows, _ = _isolated_call(
            lambda: _query_rg_rows(
                rg_client,
                kql,
                subscriptions=None if management_groups else (subs or None),
                management_groups=management_groups,
            ),
            default=[],
            stage="control_plane",
            collector="dns_resolver_policies_rg",
            api_or_table="Resources(dnsResolverPolicies)",
            api_version=RESOURCE_GRAPH_API_VERSION,
            telemetry_out=telemetry_out,
            collector_errors=collector_errors,
        )

    for row in rg_rows:
        rtype = str(row.get("type") or "").lower()
        rid = str(row.get("id") or "").strip()
        if not rid:
            continue
        if rtype == DNS_RESOLVER_POLICY_TYPE:
            policies_by_id[rid.lower()] = _normalize_policy_row(row, "resource_graph")
        elif rtype == DNS_POLICY_VNET_LINK_TYPE:
            pid, link = _normalize_vnet_link(row)
            if pid:
                links_by_policy.setdefault(pid, []).append(link)
        elif rtype == DNS_POLICY_SECURITY_RULE_TYPE:
            pid, rule = _normalize_security_rule(row)
            if pid:
                rules_by_policy.setdefault(pid, []).append(rule)
        elif rtype == DNS_RESOLVER_DOMAIN_LIST_TYPE:
            domain_lists.append(_normalize_domain_list(row))

    # 2. ARM list fallback when Resource Graph returns empty or errors
    if not policies_by_id and rest_client is not None and subs:
        used_arm_fallback = True
        for sub_id in subs:
            url = (
                f"{ARM_BASE}/subscriptions/{sub_id}/providers/Microsoft.Network/dnsResolverPolicies"
                f"?api-version={DNS_RESOLVER_POLICY_API_VERSION}"
            )
            items, _ = _isolated_call(
                lambda u=url: _rest_get_items(rest_client, u),
                default=[],
                stage="control_plane",
                collector="dns_resolver_policies_arm",
                api_or_table="Microsoft.Network/dnsResolverPolicies",
                api_version=DNS_RESOLVER_POLICY_API_VERSION,
                resource_id=sub_id,
                telemetry_out=telemetry_out,
                collector_errors=collector_errors,
            )
            for item in items:
                rid = str(item.get("id") or "").strip()
                if rid and rid.lower() not in policies_by_id:
                    policies_by_id[rid.lower()] = _normalize_policy_row(item, "arm_fallback")

    # 3. Child VNet links, DNS security rules (ARM fallback when missing from RG), and diagnostics
    scoped_vnet_ids = {
        str(v.get("id") or "").strip().lower()
        for v in (vnets or [])
        if isinstance(v, dict) and v.get("id")
    }
    policies: list[dict[str, Any]] = []
    for pid_low, pol in policies_by_id.items():
        pol_id = str(pol["id"])
        links = list(links_by_policy.get(pid_low) or [])
        if not links and rest_client is not None:
            links_url = (
                f"{ARM_BASE}{pol_id}/virtualNetworkLinks"
                f"?api-version={DNS_RESOLVER_POLICY_API_VERSION}"
            )
            raw_links, _ = _isolated_call(
                lambda u=links_url: _rest_get_items(rest_client, u),
                default=[],
                stage="control_plane",
                collector="dns_resolver_policy_vnet_links",
                api_or_table="Microsoft.Network/dnsResolverPolicies/virtualNetworkLinks",
                api_version=DNS_RESOLVER_POLICY_API_VERSION,
                resource_id=pol_id,
                telemetry_out=telemetry_out,
                collector_errors=collector_errors,
            )
            links = [_normalize_vnet_link(item)[1] for item in raw_links]

        rules = list(rules_by_policy.get(pid_low) or [])
        if not rules and rest_client is not None:
            rules_url = (
                f"{ARM_BASE}{pol_id}/dnsSecurityRules"
                f"?api-version={DNS_RESOLVER_POLICY_API_VERSION}"
            )
            raw_rules, _ = _isolated_call(
                lambda u=rules_url: _rest_get_items(rest_client, u),
                default=[],
                stage="control_plane",
                collector="dns_resolver_policy_rules",
                api_or_table="Microsoft.Network/dnsResolverPolicies/dnsSecurityRules",
                api_version=DNS_RESOLVER_POLICY_API_VERSION,
                resource_id=pol_id,
                telemetry_out=telemetry_out,
                collector_errors=collector_errors,
            )
            rules = [_normalize_security_rule(item)[1] for item in raw_rules]

        linked_vnet_ids = _unique_strs(link.get("vnet_id") for link in links if link.get("vnet_id"))

        # In RG scope mode, keep policies in the scoped RG OR linked to a discovered VNet in scope.
        if resource_group:
            pol_rg = str(pol.get("resource_group") or "").lower()
            links_in_scope = bool(
                scoped_vnet_ids and any(vid.lower() in scoped_vnet_ids for vid in linked_vnet_ids)
            )
            if pol_rg and pol_rg != resource_group.lower() and not links_in_scope:
                continue

        diag_items = _fetch_diagnostic_settings(
            pol_id,
            rest_client=rest_client,
            mon_client=mon_client,
            collector="dns_resolver_policy_diagnostics",
            telemetry_out=telemetry_out,
            collector_errors=collector_errors,
        )
        diag = parse_diagnostic_settings(diag_items, target_categories=(DNS_RESPONSE_CATEGORY,))

        pol["virtual_network_links"] = links
        pol["linked_vnet_ids"] = linked_vnet_ids
        pol["dns_security_rules"] = rules
        pol["diagnostic_settings_enabled"] = bool(diag["has_diagnostic_settings"])
        pol["dns_response_logging_enabled"] = bool(diag["category_enabled"])
        pol["diagnostic_categories"] = list(diag["enabled_categories"])
        pol["diagnostic_workspace_ids"] = list(diag["workspace_ids"])
        policies.append(pol)

    policies.sort(key=lambda p: str(p.get("id") or "").lower())
    return {
        "policies": policies,
        "domain_lists": domain_lists,
        "discovery_source": (
            "arm_fallback" if used_arm_fallback and policies else ("resource_graph" if policies else "none")
        ),
    }


def enrich_azure_firewall_dns_logging(
    azure_firewalls: list[dict[str, Any]],
    *,
    rest_client: Any = None,
    mon_client: Any = None,
    telemetry_out: list[dict[str, Any]] | None = None,
    collector_errors: list[dict[str, str]] | None = None,
) -> list[dict[str, Any]]:
    """Inspect Azure Firewalls for DNS proxy (`enableProxy`) and `AZFWDnsQuery` diagnostics.

    Notes legacy `AzureFirewallDnsProxy` diagnostic settings separately because they write
    to `AzureDiagnostics` instead of the resource-specific `AZFWDnsQuery` table.
    """
    for fw in azure_firewalls:
        rid = str(fw.get("id") or "").strip()
        proxy_flag: bool | None = _as_bool_flag(fw.get("dns_proxy_enabled"))
        if proxy_flag is None:
            proxy_flag = extract_firewall_dns_proxy_flag(fw.get("properties"))

        fw_policy_id = str(fw.get("firewall_policy_id") or "").strip()
        if proxy_flag is None and fw_policy_id and rest_client is not None and hasattr(rest_client, "get_json"):
            policy_url = f"{ARM_BASE}{fw_policy_id}?api-version={FIREWALL_POLICY_API_VERSION}"
            pol_payload, ok = _isolated_call(
                lambda u=policy_url: rest_client.get_json(u),
                default={},
                stage="control_plane",
                collector="azure_firewall_policy_dns",
                api_or_table="Microsoft.Network/firewallPolicies",
                api_version=FIREWALL_POLICY_API_VERSION,
                resource_id=fw_policy_id,
                telemetry_out=telemetry_out,
                collector_errors=collector_errors,
            )
            if ok and isinstance(pol_payload, dict):
                pol_props = pol_payload.get("properties") if isinstance(pol_payload.get("properties"), dict) else pol_payload
                extracted = extract_firewall_dns_proxy_flag(pol_props)
                proxy_flag = False if extracted is None else extracted

        diag_items = _fetch_diagnostic_settings(
            rid,
            rest_client=rest_client,
            mon_client=mon_client,
            collector="azure_firewall_diagnostics",
            telemetry_out=telemetry_out,
            collector_errors=collector_errors,
        )
        diag = parse_diagnostic_settings(
            diag_items,
            target_categories=(AZFW_DNS_QUERY_CATEGORY,),
            legacy_categories=(LEGACY_AZFW_DNS_PROXY_CATEGORY,),
        )

        azfw_dns_diag = bool(diag["category_enabled"])
        legacy_dns_diag = bool(diag["legacy_category_enabled"])
        dns_logging_ready = bool(proxy_flag is True and azfw_dns_diag)

        note_parts: list[str] = []
        if proxy_flag is True and azfw_dns_diag:
            note_parts.append("DNS proxy enabled with AZFWDnsQuery diagnostics.")
        else:
            if proxy_flag is not True:
                note_parts.append("DNS proxy (enableProxy) is disabled or unconfigured.")
            if not azfw_dns_diag:
                if legacy_dns_diag:
                    note_parts.append(
                        "Legacy AzureFirewallDnsProxy enabled (writes to AzureDiagnostics); "
                        "enable resource-specific AZFWDnsQuery."
                    )
                else:
                    note_parts.append("AZFWDnsQuery diagnostic category is not enabled.")

        fw["dns_proxy_enabled"] = proxy_flag
        fw["diagnostic_settings_enabled"] = bool(diag["has_diagnostic_settings"])
        fw["diagnostic_workspace_ids"] = list(diag["workspace_ids"])
        fw["diagnostic_categories"] = list(diag["enabled_categories"])
        fw["azfw_dns_query_logging_enabled"] = azfw_dns_diag
        fw["legacy_dns_proxy_logging_enabled"] = legacy_dns_diag
        fw["dns_query_logging_enabled"] = dns_logging_ready
        fw["dns_logging_note"] = " ".join(note_parts)

    return azure_firewalls


# ---------------------------------------------------------------------------
# Posture Gap Detection (strictly read-only recommendations)
# ---------------------------------------------------------------------------

def _collect_ai_workload_vnets(
    arm_data: dict[str, Any],
    workloads: list[Any] | None = None,
) -> dict[str, tuple[str, set[str]]]:
    """Map lowercase VNet ID -> (canonical VNet ID, set of AI workload names)."""
    vnet_by_low: dict[str, str] = {}
    for vnet in arm_data.get("vnets") or []:
        if isinstance(vnet, dict) and vnet.get("id"):
            vid = str(vnet["id"]).strip()
            vnet_by_low[vid.lower()] = vid

    nic_subnets_by_vm: dict[str, list[str]] = {}
    for nic in arm_data.get("network_interfaces") or []:
        if not isinstance(nic, dict):
            continue
        vm_id = str(nic.get("virtual_machine_id") or "").strip().lower()
        if vm_id:
            nic_subnets_by_vm.setdefault(vm_id, []).extend(str(s) for s in (nic.get("subnet_ids") or []) if s)

    pe_subnets_by_target: dict[str, list[str]] = {}
    for pe in arm_data.get("private_endpoints") or []:
        if not isinstance(pe, dict):
            continue
        s_id = str(pe.get("subnet_id") or "").strip()
        if not s_id:
            continue
        for target_id in pe.get("target_resource_ids") or []:
            t_low = str(target_id or "").strip().lower()
            if t_low:
                pe_subnets_by_target.setdefault(t_low, []).append(s_id)

    ai_vnets: dict[str, tuple[str, set[str]]] = {}

    def _record(ref_id: str, wl_name: str) -> None:
        vid = _vnet_id_from_ref(ref_id)
        if not vid:
            return
        vlow = vid.lower()
        canonical = vnet_by_low.get(vlow, vid)
        if vlow not in ai_vnets:
            ai_vnets[vlow] = (canonical, set())
        if wl_name:
            ai_vnets[vlow][1].add(wl_name)

    if workloads is not None:
        for w in workloads:
            if isinstance(w, dict):
                cloud = str(w.get("cloud") or "azure").lower()
                w_name = str(w.get("name") or w.get("id") or "")
                w_rid = str(w.get("resource_id") or "").lower()
                raw = w.get("raw_evidence") or {}
            else:
                cloud = str(getattr(w, "cloud", "azure") or "azure").lower()
                w_name = str(getattr(w, "name", "") or getattr(w, "id", ""))
                w_rid = str(getattr(w, "resource_id", "") or "").lower()
                raw = getattr(w, "raw_evidence", None) or {}
            if cloud != "azure":
                continue
            for meta_key in ("arm_compute", "arm_account", "arm_ml_endpoint"):
                meta = raw.get(meta_key)
                if not isinstance(meta, dict):
                    continue
                for ref_key in ("vnet_subnet_id", "vnet_id"):
                    if meta.get(ref_key):
                        _record(str(meta[ref_key]), w_name)
                for sid in meta.get("subnet_ids") or []:
                    _record(str(sid), w_name)
            for sid in nic_subnets_by_vm.get(w_rid, []):
                _record(sid, w_name)
            for sid in pe_subnets_by_target.get(w_rid, []):
                _record(sid, w_name)
    else:
        for group_key in ("compute_apps", "ai_accounts", "ml_workspaces", "container_instances"):
            for item in arm_data.get(group_key) or []:
                if not isinstance(item, dict):
                    continue
                iname = str(item.get("name") or "")
                irid = str(item.get("id") or "").lower()
                for ref_key in ("vnet_subnet_id", "vnet_id"):
                    if item.get(ref_key):
                        _record(str(item[ref_key]), iname)
                for sid in item.get("subnet_ids") or []:
                    _record(str(sid), iname)
                for sid in nic_subnets_by_vm.get(irid, []):
                    _record(sid, iname)
                for sid in pe_subnets_by_target.get(irid, []):
                    _record(sid, iname)

    return ai_vnets


def detect_dns_posture_gaps(
    arm_data: dict[str, Any],
    workloads: list[Any] | None = None,
) -> list[dict[str, Any]]:
    """Detect the three Azure DNS query-logging posture gaps (advisory only, zero writes).

    1. `AZURE-DNS-VNET-NO-RESOLVER-POLICY`: VNet hosting an AI workload without a linked
       `Microsoft.Network/dnsResolverPolicies` resource.
    2. `AZURE-DNS-POLICY-NO-DIAGNOSTICS`: DNS resolver policy missing an enabled `DnsResponse`
       diagnostic setting.
    3. `AZURE-FIREWALL-NO-DNS-LOGGING`: Azure Firewall without DNS proxy (`enableProxy`) and/or
       `AZFWDnsQuery` diagnostic logging.
    """
    gaps: list[dict[str, Any]] = []
    policies = [p for p in (arm_data.get("dns_resolver_policies") or []) if isinstance(p, dict)]
    firewalls = [fw for fw in (arm_data.get("azure_firewalls") or []) if isinstance(fw, dict)]

    linked_vnets: set[str] = set()
    for pol in policies:
        for vid in pol.get("linked_vnet_ids") or []:
            canonical = _vnet_id_from_ref(str(vid)) or str(vid).strip()
            if canonical:
                linked_vnets.add(canonical.lower())
        for link in pol.get("virtual_network_links") or []:
            if isinstance(link, dict) and link.get("vnet_id"):
                canonical = _vnet_id_from_ref(str(link["vnet_id"])) or str(link["vnet_id"]).strip()
                if canonical:
                    linked_vnets.add(canonical.lower())

    # Gap 1: VNet with AI workload(s) and no DNS resolver policy link
    ai_vnets = _collect_ai_workload_vnets(arm_data, workloads=workloads)
    for vlow in sorted(ai_vnets):
        if vlow in linked_vnets:
            continue
        vnet_id, wl_names = ai_vnets[vlow]
        vnet_name = vnet_id.rsplit("/", 1)[-1]
        sorted_wls = sorted(wl_names)
        gaps.append(
            {
                "gap_id": "AZURE-DNS-VNET-NO-RESOLVER-POLICY",
                "severity": "HIGH",
                "resource_id": vnet_id,
                "resource_name": vnet_name,
                "resource_type": "microsoft.network/virtualnetworks",
                "workloads": sorted_wls,
                "title": "VNet with AI Workload Has No DNS Resolver Policy Link",
                "detail": (
                    f"VNet `{vnet_name}` hosts AI workload(s) ({', '.join(sorted_wls[:5])}) "
                    "but has no linked Microsoft.Network/dnsResolverPolicies resource for DNS query visibility."
                ),
                "recommendation": (
                    "Create a Microsoft.Network/dnsResolverPolicies resource, link it to this VNet via "
                    "virtualNetworkLinks, and route diagnostic category `DnsResponse` to Log Analytics."
                ),
                "advisory_only": True,
            }
        )

    # Gap 2: DNS resolver policy without DnsResponse diagnostics
    for pol in policies:
        if pol.get("dns_response_logging_enabled"):
            continue
        pol_id = str(pol.get("id") or "")
        pol_name = str(pol.get("name") or pol_id.rsplit("/", 1)[-1])
        gaps.append(
            {
                "gap_id": "AZURE-DNS-POLICY-NO-DIAGNOSTICS",
                "severity": "MEDIUM",
                "resource_id": pol_id,
                "resource_name": pol_name,
                "resource_type": DNS_RESOLVER_POLICY_TYPE,
                "title": "DNS Resolver Policy Missing DnsResponse Diagnostic Setting",
                "detail": (
                    f"DNS resolver policy `{pol_name}` does not enable the `DnsResponse` diagnostic category "
                    "to populate `DNSQueryLogs`."
                ),
                "recommendation": (
                    "Add a Microsoft.Insights/diagnosticSettings configuration on this DNS resolver policy "
                    "enabling category `DnsResponse` to your Log Analytics workspace."
                ),
                "advisory_only": True,
            }
        )

    # Gap 3: Azure Firewall without DNS query logging (enableProxy + AZFWDnsQuery)
    for fw in firewalls:
        proxy_on = fw.get("dns_proxy_enabled") is True
        azfw_diag_on = bool(fw.get("azfw_dns_query_logging_enabled"))
        legacy_diag_on = bool(fw.get("legacy_dns_proxy_logging_enabled"))
        if proxy_on and azfw_diag_on:
            continue
        fw_id = str(fw.get("id") or "")
        fw_name = str(fw.get("name") or fw_id.rsplit("/", 1)[-1])
        reasons: list[str] = []
        detail_parts: list[str] = []
        if not proxy_on:
            reasons.append("dns_proxy_disabled")
            detail_parts.append("DNS proxy (`enableProxy`) is not enabled")
        if not azfw_diag_on:
            if legacy_diag_on:
                reasons.append("legacy_diagnostics_only")
                detail_parts.append(
                    "only legacy `AzureFirewallDnsProxy` (`AzureDiagnostics`) is configured; "
                    "resource-specific `AZFWDnsQuery` is not enabled"
                )
            else:
                reasons.append("azfw_dns_query_diagnostics_missing")
                detail_parts.append("`AZFWDnsQuery` diagnostic category is not enabled")
        gaps.append(
            {
                "gap_id": "AZURE-FIREWALL-NO-DNS-LOGGING",
                "severity": "MEDIUM",
                "resource_id": fw_id,
                "resource_name": fw_name,
                "resource_type": "microsoft.network/azurefirewalls",
                "missing_reasons": reasons,
                "dns_proxy_enabled": fw.get("dns_proxy_enabled"),
                "azfw_dns_query_logging_enabled": azfw_diag_on,
                "legacy_dns_proxy_logging_enabled": legacy_diag_on,
                "title": "Azure Firewall Missing DNS Query Logging (DNS Proxy / AZFWDnsQuery)",
                "detail": f"Azure Firewall `{fw_name}`: {'; '.join(detail_parts)}.",
                "recommendation": (
                    "Enable DNS proxy (`dnsSettings.enableProxy=true`) on the firewall or its Firewall Policy "
                    "and enable resource-specific `AZFWDnsQuery` diagnostics to Log Analytics."
                ),
                "advisory_only": True,
            }
        )

    return gaps


# ---------------------------------------------------------------------------
# Stage 3 Telemetry: Log Analytics KQL Mining (`DNSQueryLogs` & `AZFWDnsQuery`)
# ---------------------------------------------------------------------------

def normalize_dns_query_name(name: Any) -> str:
    """Lowercase and strip trailing root dots from a DNS query name."""
    raw = str(name or "").strip().lower()
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    raw = raw.split("/", 1)[0].split(":", 1)[0]
    return raw.rstrip(".")


def build_ai_dns_domains(extra_hosts: Iterable[str] = ()) -> tuple[str, ...]:
    """Reuse external and native Azure AI domain registries plus discovered tenant AI hosts."""
    ordered: list[str] = []
    seen: set[str] = set()
    for candidate in (*get_external_ai_domains(), *NATIVE_AZURE_AI_KQL_TOKENS, *extra_hosts):
        clean = normalize_dns_query_name(candidate)
        if clean and clean not in seen:
            seen.add(clean)
            ordered.append(clean)
    return tuple(ordered)


def is_ai_dns_domain(query_name: str, domains: Iterable[str]) -> bool:
    """Return True when normalized `query_name` matches a domain or its subdomain."""
    q = normalize_dns_query_name(query_name)
    if not q:
        return False
    for dom in domains:
        d = normalize_dns_query_name(dom)
        if d and (q == d or q.endswith(f".{d}")):
            return True
    return False


def is_external_ai_domain(query_name: str, ext_domains: Iterable[str] | None = None) -> bool:
    targets = tuple(ext_domains) if ext_domains is not None else get_external_ai_domains()
    return is_ai_dns_domain(query_name, targets)


def build_dns_query_logs_kql(domains: Iterable[str], *, hours: int = 24) -> str:
    """Build KQL for `DNSQueryLogs` (summarized by `SourceIpAddress`, no answer payloads)."""
    domains_kql = format_kql_string_list(normalize_dns_query_name(d) for d in domains if normalize_dns_query_name(d))
    lookback = max(1, int(hours))
    return f"""
    DNSQueryLogs
    | where TimeGenerated > ago({lookback}h)
    | extend NormalizedQueryName = tolower(trim_end(@"\\.", QueryName))
    | where NormalizedQueryName has_any ({domains_kql})
    | summarize
        QueryCount = count(),
        DistinctDomains = make_set(NormalizedQueryName, 50),
        DistinctDomainCount = dcount(NormalizedQueryName),
        FirstSeen = min(TimeGenerated),
        LastSeen = max(TimeGenerated)
      by SourceIpAddress
    | order by QueryCount desc
    | take 200
    """.strip()


def build_azfw_dns_query_kql(domains: Iterable[str], *, hours: int = 24) -> str:
    """Build KQL for `AZFWDnsQuery` (summarized by `SourceIp`, no answer payloads)."""
    domains_kql = format_kql_string_list(normalize_dns_query_name(d) for d in domains if normalize_dns_query_name(d))
    lookback = max(1, int(hours))
    return f"""
    AZFWDnsQuery
    | where TimeGenerated > ago({lookback}h)
    | extend NormalizedQueryName = tolower(trim_end(@"\\.", QueryName))
    | where NormalizedQueryName has_any ({domains_kql})
    | summarize
        QueryCount = count(),
        DistinctDomains = make_set(NormalizedQueryName, 50),
        DistinctDomainCount = dcount(NormalizedQueryName),
        FirstSeen = min(TimeGenerated),
        LastSeen = max(TimeGenerated)
      by SourceIp
    | order by QueryCount desc
    | take 200
    """.strip()


def _format_ts(val: Any) -> str:
    if val is None:
        return ""
    if hasattr(val, "isoformat"):
        return str(val.isoformat())
    return str(val).strip()


def _parse_distinct_domains(row: dict[str, Any]) -> list[str]:
    raw = row.get("DistinctDomains")
    items: list[str] = []
    if isinstance(raw, (list, tuple)):
        items = [str(x) for x in raw if x]
    elif isinstance(raw, str) and raw.strip():
        text = raw.strip()
        if text.startswith("["):
            try:
                parsed = json.loads(text)
                if isinstance(parsed, list):
                    items = [str(x) for x in parsed if x]
            except ValueError:
                items = [text]
        else:
            items = [part.strip() for part in text.split(",") if part.strip()]
    else:
        single = row.get("NormalizedQueryName") or row.get("QueryName") or ""
        if single:
            items = [str(single)]
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        clean = normalize_dns_query_name(item)
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
    return out


def _safe_int(val: Any, default: int = 0) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _parse_dns_kql_rows(
    rows: list[dict[str, Any]],
    *,
    source_table: str,
    ip_column: str,
    ai_domains: tuple[str, ...],
    ext_domains: tuple[str, ...],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[NetworkFlowRecord]]:
    """Whitelist ONLY query name, source IP, counts, and timestamps from KQL rows."""
    summaries: list[dict[str, Any]] = []
    signals: list[dict[str, Any]] = []
    flows: list[NetworkFlowRecord] = []

    for row in rows:
        if not isinstance(row, dict):
            continue
        src_ip = str(row.get(ip_column) or "").strip()
        raw_domains = _parse_distinct_domains(row)
        matched_domains = [d for d in raw_domains if is_ai_dns_domain(d, ai_domains)]
        if not matched_domains:
            continue
        qcount = max(1, _safe_int(row.get("QueryCount"), len(matched_domains)))
        distinct_cnt = max(len(matched_domains), _safe_int(row.get("DistinctDomainCount"), len(matched_domains)))
        first_seen = _format_ts(row.get("FirstSeen") or row.get("TimeGenerated"))
        last_seen = _format_ts(row.get("LastSeen") or row.get("TimeGenerated") or first_seen)
        any_ext = any(is_external_ai_domain(d, ext_domains) for d in matched_domains)

        # Strictly metadata only: never include Answer, ResponseCode payloads, or raw content.
        summaries.append(
            {
                "source_table": source_table,
                "source_ip": src_ip,
                "query_names": matched_domains,
                "distinct_domain_count": distinct_cnt,
                "query_count": qcount,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "is_external_ai": any_ext,
            }
        )

        for dom in matched_domains:
            dom_is_ext = is_external_ai_domain(dom, ext_domains)
            signals.append(
                {
                    "source_table": source_table,
                    "query_name": dom,
                    "source_ip": src_ip,
                    "client_ip": src_ip,
                    "query_count": qcount,
                    "first_seen": first_seen,
                    "last_seen": last_seen,
                    "is_ai_domain": True,
                    "is_external_ai": dom_is_ext,
                }
            )
            flows.append(
                NetworkFlowRecord(
                    timestamp=last_seen or first_seen,
                    src_ip=src_ip,
                    dst_port=53,
                    tls_sni=dom,
                    flow_count=qcount,
                    source_table=source_table,
                    is_external_ai=dom_is_ext,
                    direction="outbound",
                    destination_class="confirmed_ai_endpoint" if dom_is_ext else "general_cloud_endpoint",
                )
            )

    return summaries, signals, flows


_TABLE_STATUS_PRECEDENCE = {"ok": 4, "empty": 3, "table_not_present": 2, "error": 1, "not_queried": 0}


def mine_azure_dns_query_logs(
    client: Any,
    workspace_ids: list[str],
    *,
    run_kql_fn: Callable[..., list[dict[str, Any]]] = run_kql,
    extra_hosts: Iterable[str] = (),
    hours: int = 24,
    telemetry_out: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Query `DNSQueryLogs` and `AZFWDnsQuery` separately across Log Analytics workspaces.

    Handles `table_not_present` and transient/auth errors cleanly so missing tables never
    abort the scan.
    """
    ai_domains = build_ai_dns_domains(extra_hosts)
    ext_domains = get_external_ai_domains()
    table_status: dict[str, str] = {"DNSQueryLogs": "not_queried", "AZFWDnsQuery": "not_queried"}
    summaries: list[dict[str, Any]] = []
    dns_signals: list[dict[str, Any]] = []
    flow_records: list[NetworkFlowRecord] = []

    if not ai_domains:
        return {
            "summaries": summaries,
            "dns_signals": dns_signals,
            "flow_records": flow_records,
            "table_status": table_status,
        }

    query_specs = (
        ("DNSQueryLogs", "azure_dns_query_logs", "SourceIpAddress", build_dns_query_logs_kql(ai_domains, hours=hours)),
        ("AZFWDnsQuery", "azfw_dns_query_logs", "SourceIp", build_azfw_dns_query_kql(ai_domains, hours=hours)),
    )

    for ws_id in workspace_ids:
        if not ws_id:
            continue
        for table_name, collector_name, ip_col, kql in query_specs:
            local_tel: list[dict[str, Any]] = []
            try:
                rows = execute_kql_with_telemetry(
                    run_kql_fn,
                    client,
                    ws_id,
                    kql,
                    hours=hours,
                    telemetry_out=local_tel,
                    stage="network_flow",
                    collector=collector_name,
                    table_name=table_name,
                )
            except Exception as exc:
                rows = []
                status = "table_not_present" if is_missing_kql_table_error(exc) else "error"
                local_tel.append(
                    {
                        "stage": "network_flow",
                        "collector": collector_name,
                        "api_or_table": table_name,
                        "api_version": "logs-v1",
                        "status": status,
                        "duration_ms": 0.0,
                        "row_count": 0,
                        "note": str(exc)[:240],
                    }
                )

            if telemetry_out is not None:
                telemetry_out.extend(local_tel)

            call_status = local_tel[-1]["status"] if local_tel else ("ok" if rows else "empty")
            if _TABLE_STATUS_PRECEDENCE.get(call_status, 0) >= _TABLE_STATUS_PRECEDENCE.get(table_status[table_name], 0):
                table_status[table_name] = call_status

            parsed_summaries, parsed_signals, parsed_flows = _parse_dns_kql_rows(
                rows,
                source_table=table_name,
                ip_column=ip_col,
                ai_domains=ai_domains,
                ext_domains=ext_domains,
            )
            summaries.extend(parsed_summaries)
            dns_signals.extend(parsed_signals)
            flow_records.extend(parsed_flows)

    return {
        "summaries": summaries,
        "dns_signals": dns_signals,
        "flow_records": flow_records,
        "table_status": table_status,
    }


# ---------------------------------------------------------------------------
# Source IP Attribution & Shadow Egress Evidence
# ---------------------------------------------------------------------------

def _is_concrete_ip(raw: str) -> bool:
    clean = str(raw or "").strip()
    if not clean or "/" in clean:
        return False
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def attribute_dns_queries(
    dns_summaries: list[dict[str, Any]],
    arm_data: dict[str, Any],
    net_flows: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Attribute DNS query source IPs to known workloads; unmatched IPs become shadow egress.

    IP resolution order:
    1. NIC private IPs (`network_interfaces`) attached to a VM in `compute_apps` (confidence 0.90).
    2. Direct private IP on `compute_apps` or `container_instances` (confidence 0.90).
    3. Concrete `src_ip` observed in `net_flows["egress_by_workload"]` (`NETFLOW_EGRESS`, 0.80).
    4. Unique compute workload attached to a VNet subnet CIDR containing `source_ip` (0.75).
       Shared subnets with multiple candidate workloads stay unattributed (never guessed).
    """
    ext_domains = get_external_ai_domains()
    compute_apps = [c for c in (arm_data.get("compute_apps") or []) if isinstance(c, dict)]
    vm_name_by_rid: dict[str, str] = {
        str(c.get("id") or "").strip().lower(): str(c.get("name") or "")
        for c in compute_apps
        if c.get("id") and c.get("name")
    }

    ip_to_workload: dict[str, tuple[str, float, str, str]] = {}  # ip -> (wl_name, confidence, method, subnet_id)

    # 1. ARM NICs
    for nic in arm_data.get("network_interfaces") or []:
        if not isinstance(nic, dict):
            continue
        vm_rid = str(nic.get("virtual_machine_id") or "").strip().lower()
        wl_name = vm_name_by_rid.get(vm_rid, "")
        if not wl_name:
            continue
        subnets = [str(s) for s in (nic.get("subnet_ids") or []) if s]
        subnet_id = subnets[0] if subnets else ""
        for ip in nic.get("private_ips") or []:
            clean_ip = str(ip or "").strip()
            if _is_concrete_ip(clean_ip):
                ip_to_workload[clean_ip] = (wl_name, 0.90, "arm_nic", subnet_id)

    # 2. Direct private IPs on compute apps & container instances
    for item in (*compute_apps, *(arm_data.get("container_instances") or [])):
        if not isinstance(item, dict):
            continue
        wl_name = str(item.get("name") or "")
        if not wl_name:
            continue
        subnet_id = str(item.get("vnet_subnet_id") or "")
        if not subnet_id:
            s_ids = item.get("subnet_ids") or []
            if isinstance(s_ids, list) and s_ids:
                subnet_id = str(s_ids[0] or "")
        ips: list[str] = []
        for key in ("private_ip", "ip_address"):
            if item.get(key):
                ips.append(str(item[key]))
        for ip in item.get("private_ips") or []:
            if ip:
                ips.append(str(ip))
        for ip in ips:
            clean_ip = ip.strip()
            if _is_concrete_ip(clean_ip) and clean_ip not in ip_to_workload:
                ip_to_workload[clean_ip] = (wl_name, 0.90, "arm_private_ip", subnet_id)

    # 3. Observed source IPs from NETFLOW_EGRESS (`egress_by_workload`)
    for wl_name, records in ((net_flows or {}).get("egress_by_workload") or {}).items():
        if not wl_name:
            continue
        for rec in records or []:
            src_ip = str(getattr(rec, "src_ip", "") if not isinstance(rec, dict) else rec.get("src_ip") or "").strip()
            src_sub = str(
                getattr(rec, "src_subnet", "") if not isinstance(rec, dict) else rec.get("src_subnet") or ""
            ).strip()
            if _is_concrete_ip(src_ip) and src_ip not in ip_to_workload:
                ip_to_workload[src_ip] = (str(wl_name), 0.80, "netflow_egress_ip", src_sub)

    # 4. Subnet CIDR fallback (unique workload per subnet)
    workloads_by_subnet: dict[str, list[str]] = {}
    for c in compute_apps:
        cname = str(c.get("name") or "")
        sid = str(c.get("vnet_subnet_id") or "").strip().lower()
        if cname and sid:
            workloads_by_subnet.setdefault(sid, [])
            if cname not in workloads_by_subnet[sid]:
                workloads_by_subnet[sid].append(cname)

    subnet_cidrs: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]] = []
    for vnet in arm_data.get("vnets") or []:
        if not isinstance(vnet, dict):
            continue
        for sub in vnet.get("subnets") or []:
            if not isinstance(sub, dict):
                continue
            sid = str(sub.get("id") or "").strip().lower()
            if not sid:
                continue
            prefixes: list[str] = []
            if sub.get("address_prefix"):
                prefixes.append(str(sub["address_prefix"]))
            for p in sub.get("address_prefixes") or []:
                if p:
                    prefixes.append(str(p))
            for prefix in prefixes:
                try:
                    subnet_cidrs.append((ipaddress.ip_network(prefix, strict=False), sid))
                except ValueError:
                    continue

    attributed_by_workload: dict[str, list[NetworkFlowRecord]] = {}
    evidence_by_workload: dict[str, list[dict[str, Any]]] = {}
    unmatched_shadow_egress: list[dict[str, Any]] = []
    unmatched_flows: list[NetworkFlowRecord] = []

    for summary in dns_summaries or []:
        if not isinstance(summary, dict):
            continue
        src_ip = str(summary.get("source_ip") or "").strip()
        qnames = [normalize_dns_query_name(q) for q in (summary.get("query_names") or []) if normalize_dns_query_name(q)]
        if not qnames:
            continue
        qcount = max(1, _safe_int(summary.get("query_count"), len(qnames)))
        first_seen = str(summary.get("first_seen") or "")
        last_seen = str(summary.get("last_seen") or first_seen)
        source_table = str(summary.get("source_table") or "DNSQueryLogs")

        matched_wl = ""
        confidence: float | None = None
        method = "unmatched"
        matched_subnet = ""
        candidate_workloads: list[str] = []

        if src_ip in ip_to_workload:
            matched_wl, confidence, method, matched_subnet = ip_to_workload[src_ip]
        elif _is_concrete_ip(src_ip):
            addr = ipaddress.ip_address(src_ip)
            for net, sid in subnet_cidrs:
                if addr in net:
                    matched_subnet = sid
                    cands = sorted(set(workloads_by_subnet.get(sid, [])))
                    if len(cands) == 1:
                        matched_wl = cands[0]
                        confidence = 0.75
                        method = "subnet_cidr"
                    elif len(cands) > 1:
                        candidate_workloads = cands
                        confidence = 0.30
                        method = "ambiguous_subnet"
                    break

        if matched_wl:
            for dom in qnames:
                dom_ext = is_external_ai_domain(dom, ext_domains)
                rec = NetworkFlowRecord(
                    timestamp=last_seen or first_seen,
                    src_ip=src_ip,
                    src_subnet=matched_subnet,
                    dst_port=53,
                    tls_sni=dom,
                    flow_count=qcount,
                    source_table=source_table,
                    workload_hint=matched_wl,
                    is_external_ai=dom_ext,
                    is_uninstrumented_shadow=False,
                    direction="outbound",
                    destination_class="confirmed_ai_endpoint" if dom_ext else "general_cloud_endpoint",
                    mapping_confidence=confidence,
                )
                attributed_by_workload.setdefault(matched_wl, []).append(rec)
            evidence_by_workload.setdefault(matched_wl, []).append(
                {
                    "source_table": source_table,
                    "source_ip": src_ip,
                    "query_names": qnames,
                    "query_count": qcount,
                    "first_seen": first_seen,
                    "last_seen": last_seen,
                    "attribution_method": method,
                    "mapping_confidence": confidence,
                }
            )
        else:
            any_ext = any(is_external_ai_domain(d, ext_domains) for d in qnames)
            shadow_hint = f"shadow-egress-{src_ip}" if src_ip else "shadow-egress-unknown"
            ip_flows: list[NetworkFlowRecord] = []
            for dom in qnames:
                dom_ext = is_external_ai_domain(dom, ext_domains)
                rec = NetworkFlowRecord(
                    timestamp=last_seen or first_seen,
                    src_ip=src_ip,
                    src_subnet=matched_subnet,
                    dst_port=53,
                    tls_sni=dom,
                    flow_count=qcount,
                    source_table=source_table,
                    workload_hint=shadow_hint,
                    is_external_ai=dom_ext,
                    is_uninstrumented_shadow=True,
                    direction="outbound",
                    destination_class="confirmed_ai_endpoint" if dom_ext else "general_cloud_endpoint",
                    mapping_confidence=confidence,
                )
                ip_flows.append(rec)
                unmatched_flows.append(rec)
            unmatched_shadow_egress.append(
                {
                    "evidence_type": "dns_shadow_egress",
                    "source_table": source_table,
                    "source_ip": src_ip,
                    "src_subnet": matched_subnet,
                    "query_names": qnames,
                    "distinct_domain_count": len(qnames),
                    "query_count": qcount,
                    "first_seen": first_seen,
                    "last_seen": last_seen,
                    "is_external_ai": any_ext,
                    "candidate_workloads": candidate_workloads,
                    "flows": [f.model_dump() for f in ip_flows],
                }
            )

    return {
        "attributed_by_workload": attributed_by_workload,
        "evidence_by_workload": evidence_by_workload,
        "unmatched_shadow_egress": unmatched_shadow_egress,
        "unmatched_flows": unmatched_flows,
    }


def build_unmatched_dns_shadow_workloads(
    unmatched_shadow_egress: list[dict[str, Any]],
    arm_data: dict[str, Any],
    *,
    used_ids: set[str] | None = None,
) -> list[DiscoveredWorkload]:
    """Group unmatched DNS query source IPs into shadow egress workloads (NETFLOW_EGRESS pattern)."""
    if not unmatched_shadow_egress:
        return []
    used = used_ids if used_ids is not None else set()
    by_ip: dict[str, dict[str, Any]] = {}
    for entry in unmatched_shadow_egress:
        src_ip = str(entry.get("source_ip") or "").strip() or "unknown"
        bucket = by_ip.setdefault(
            src_ip,
            {
                "source_ip": src_ip,
                "src_subnet": str(entry.get("src_subnet") or ""),
                "source_tables": [],
                "query_names": [],
                "query_count": 0,
                "first_seen": str(entry.get("first_seen") or ""),
                "last_seen": str(entry.get("last_seen") or ""),
                "is_external_ai": False,
                "candidate_workloads": [],
                "flows": [],
            },
        )
        tbl = str(entry.get("source_table") or "")
        if tbl and tbl not in bucket["source_tables"]:
            bucket["source_tables"].append(tbl)
        for qn in entry.get("query_names") or []:
            if qn and qn not in bucket["query_names"]:
                bucket["query_names"].append(qn)
        bucket["query_count"] += _safe_int(entry.get("query_count"), 0)
        first_seen = str(entry.get("first_seen") or "")
        last_seen = str(entry.get("last_seen") or "")
        if first_seen and (not bucket["first_seen"] or first_seen < bucket["first_seen"]):
            bucket["first_seen"] = first_seen
        if last_seen and last_seen > bucket["last_seen"]:
            bucket["last_seen"] = last_seen
        if entry.get("is_external_ai"):
            bucket["is_external_ai"] = True
        for cand in entry.get("candidate_workloads") or []:
            if cand and cand not in bucket["candidate_workloads"]:
                bucket["candidate_workloads"].append(cand)
        for fl in entry.get("flows") or []:
            if isinstance(fl, NetworkFlowRecord):
                bucket["flows"].append(fl)
            elif isinstance(fl, dict):
                try:
                    bucket["flows"].append(NetworkFlowRecord.model_validate(fl))
                except Exception:
                    continue

    subs = arm_data.get("subscription_ids") or []
    default_sub = str(subs[0]) if subs else "unknown"
    default_loc = next(
        (str(v.get("location") or "") for v in (arm_data.get("vnets") or []) if isinstance(v, dict) and v.get("location")),
        "",
    )
    out: list[DiscoveredWorkload] = []
    for src_ip, bucket in sorted(by_ip.items()):
        safe_ip = re.sub(r"[^a-zA-Z0-9_-]", "-", src_ip)
        wl_name = f"shadow-egress-{src_ip}"
        wl_rid = f"/subscriptions/{default_sub}/providers/Microsoft.Network/dnsQueryLogs/unattributed/{safe_ip}"
        base_id = f"shadow-dns-{safe_ip}"
        wl_id = base_id
        idx = 2
        while wl_id in used:
            wl_id = f"{base_id}-{idx}"
            idx += 1
        used.add(wl_id)
        is_ext = bool(bucket["is_external_ai"])
        ip_flows: list[NetworkFlowRecord] = bucket["flows"]
        out.append(
            DiscoveredWorkload(
                id=wl_id,
                name=wl_name,
                resource_id=wl_rid,
                resource_type="microsoft.network/dnsquerylogs/unattributed",
                location=default_loc,
                workload_kind="STEALTH_SHADOW_LLM" if is_ext else "NON_AGENT_LLM_APP",
                is_agent=False,
                is_multi_agent=False,
                is_native_azure_ai=False,
                is_shadow_ai=True,
                discovery_sources=["Azure DNS Query Logs"],
                models=[DEFAULT_EXTERNAL_SHADOW_MODEL] if is_ext else [],
                providers=["external.shadow_ai"] if is_ext else ["azure.ai.openai"],
                app_insights_enabled=False,
                network_egress_hosts=sorted(bucket["query_names"]),
                call_count_24h=max(1, int(bucket["query_count"])),
                network_flows=ip_flows,
                service_kind="UnattributedDNSEgress",
                service_category="dns_shadow_egress",
                raw_evidence={
                    "dns_shadow_egress": {
                        "source_ip": src_ip,
                        "src_subnet": bucket["src_subnet"],
                        "source_tables": bucket["source_tables"],
                        "query_names": sorted(bucket["query_names"]),
                        "query_count": bucket["query_count"],
                        "first_seen": bucket["first_seen"],
                        "last_seen": bucket["last_seen"],
                        "is_external_ai": is_ext,
                        "candidate_workloads": bucket["candidate_workloads"],
                    },
                    "network_flows": [f.model_dump() for f in ip_flows[:10]],
                },
            )
        )
    return out


# ---------------------------------------------------------------------------
# Runtime Network Posture & Observability Signal State Builder
# ---------------------------------------------------------------------------

def build_dns_query_logs_posture(
    arm_data: dict[str, Any],
    net_flows: dict[str, Any] | None,
    *,
    workloads: list[Any] | None = None,
) -> dict[str, Any]:
    """Assemble Azure DNS query logging state (`active` / `deployed_no_telemetry` / `not_deployed`).

    Maps directly into `analyzer/observability.py` Azure `"dns"` signal:
    - `active` -> `"on"` (query logging configured or emitting AND >= 1 AI query observed in 24h)
    - `deployed_no_telemetry` -> `"silent"` (query logging configured, 0 queries observed in 24h)
    - `not_deployed` -> `"off"` (no resolver policy `DnsResponse` and no Firewall DNS proxy + `AZFWDnsQuery`)
    """
    policies = [p for p in (arm_data.get("dns_resolver_policies") or []) if isinstance(p, dict)]
    firewalls = [fw for fw in (arm_data.get("azure_firewalls") or []) if isinstance(fw, dict)]

    logging_policies = [p for p in policies if p.get("dns_response_logging_enabled")]
    logging_firewalls = [
        fw
        for fw in firewalls
        if fw.get("dns_proxy_enabled") is True and fw.get("azfw_dns_query_logging_enabled")
    ]
    configured_resources: list[dict[str, Any]] = [
        {
            "id": str(p.get("id") or ""),
            "name": str(p.get("name") or ""),
            "type": DNS_RESOLVER_POLICY_TYPE,
            "category": DNS_RESPONSE_CATEGORY,
            "linked_vnets_count": len(p.get("linked_vnet_ids") or []),
        }
        for p in logging_policies
    ] + [
        {
            "id": str(fw.get("id") or ""),
            "name": str(fw.get("name") or ""),
            "type": "microsoft.network/azurefirewalls",
            "category": AZFW_DNS_QUERY_CATEGORY,
            "dns_proxy_enabled": True,
        }
        for fw in logging_firewalls
    ]

    dns_summaries = list((net_flows or {}).get("dns_query_summaries") or [])
    dns_query_signals = [
        s
        for s in ((net_flows or {}).get("dns_signals") or [])
        if isinstance(s, dict) and str(s.get("source_table") or "") in ("DNSQueryLogs", "AZFWDnsQuery")
    ]
    total_queries = sum(_safe_int(s.get("query_count"), 1) for s in dns_summaries)
    if total_queries == 0 and dns_query_signals:
        total_queries = sum(_safe_int(s.get("query_count"), 1) for s in dns_query_signals)
    distinct_domains = len(
        {
            normalize_dns_query_name(d)
            for s in dns_summaries
            for d in (s.get("query_names") or [])
            if normalize_dns_query_name(d)
        }
        | {
            normalize_dns_query_name(s.get("query_name"))
            for s in dns_query_signals
            if normalize_dns_query_name(s.get("query_name"))
        }
    )

    if total_queries > 0:
        component = NetworkComponentState(
            state="active",
            deployed_count=max(len(configured_resources), 1),
            telemetry_events_24h=total_queries,
            resources=configured_resources,
            note=(
                f"Azure DNS query logging active ({total_queries} AI queries across "
                f"{distinct_domains} domain(s) in 24h)."
            ),
        )
    elif configured_resources:
        component = NetworkComponentState(
            state="deployed_no_telemetry",
            deployed_count=len(configured_resources),
            telemetry_events_24h=0,
            resources=configured_resources,
            note="DNS query logging configured (DnsResponse / AZFWDnsQuery); 0 AI domain queries observed in last 24h.",
        )
    else:
        component = NetworkComponentState(
            state="not_deployed",
            deployed_count=0,
            telemetry_events_24h=0,
            resources=[],
            note=(
                "No Azure DNS query logging configured "
                "(requires DNS resolver policy DnsResponse or Azure Firewall DNS proxy + AZFWDnsQuery)."
            ),
        )

    posture_gaps = detect_dns_posture_gaps(arm_data, workloads=workloads)
    attribution = attribute_dns_queries(dns_summaries, arm_data, net_flows) if dns_summaries else {
        "unmatched_shadow_egress": []
    }

    return {
        "component": component,
        "dns_resolver_policies": policies,
        "dns_posture_gaps": posture_gaps,
        "dns_shadow_egress": list(attribution["unmatched_shadow_egress"]),
    }
