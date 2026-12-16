"""
Stage 1 Collector: Azure Control-Plane & RBAC Discovery (`arm_discovery.py`).

Uses ONLY the Read-Only Service Principal (`Reader` role) via:
1. Azure Resource Graph (`ResourceGraphClient`) to inventory Cognitive Services,
   Container Apps, App Services, VMs, VNets, Log Analytics Workspaces, and Flow Logs.
2. `CognitiveServicesManagementClient` to inspect model deployments & RAI policies.
3. `MonitorManagementClient` to verify diagnostic log routing.
4. `AuthorizationManagementClient` to map every workload's Managed Identity RBAC
   assignments (detecting over-privileged roles like Contributor).
"""

from __future__ import annotations

import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

from azure.mgmt.authorization import AuthorizationManagementClient
from azure.mgmt.cognitiveservices import CognitiveServicesManagementClient
from azure.mgmt.monitor import MonitorManagementClient
from azure.mgmt.resourcegraph.models import QueryRequest, QueryRequestOptions

from collectors import azure_dns_logs
from collectors import azure_enrichers as enr
from collectors import azure_optional, power_platform, purview_ai
from collectors.azure_rest import (
    ARM_BASE,
    ARM_SCOPE,
    RESOURCE_GRAPH_API_VERSION,
    AzureRestClient,
    AzureRestError,
    PageResult,
    _page_items,
    _tabular_rows,
    arm_get_json,
    arm_get_paginated,
    arm_post_json,
    get_bearer_token,
)
# REST client at a current GA api-version; same .resources(QueryRequest) interface as the SDK,
# whose query operation hardcodes 2021-03-01.
from collectors.azure_rest import ResourceGraphRestClient as ResourceGraphClient
from collectors.telemetry import record_collector_error, record_telemetry
from config import ConnectorConfig
from models import RoleAssignmentInfo
from registry import (
    AI_ENV_HINT_PATTERN,
    AI_PACKAGE_HINTS,
    COGNITIVE_SERVICE_KIND_MAP,
    DISCOVERED_ARM_RESOURCE_TYPES,
    DISCOVERED_SECURITY_RESOURCE_TYPES,
    KNOWN_ROLE_NAMES,
    NATIVE_AZURE_AI_KQL_TOKENS,
    PRIVILEGED_ROLES,
    SECRET_ENV_NAME_PATTERN,
    format_kql_string_list,
    get_external_ai_domains,
)


def _parse_rg(resource_id: str) -> str:
    m = re.search(r"/resourceGroups/([^/]+)", resource_id, re.IGNORECASE)
    return m.group(1) if m else ""


def _parse_sub_id(resource_id: str, default_sub: str) -> str:
    m = re.search(r"/subscriptions/([^/]+)", resource_id, re.IGNORECASE)
    return m.group(1) if m else default_sub


def _query_rg_paginated(
    rg_client: ResourceGraphClient,
    kql: str,
    *,
    subscriptions: list[str] | None = None,
    management_groups: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Execute an Azure Resource Graph query across all `$skipToken` pages (top=1000)."""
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
        rows.extend(list(getattr(resp, "data", None) or []))
        skip_token = getattr(resp, "skip_token", None)
        if not skip_token:
            break
    return rows


def _unique_strs(values: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for val in values:
        clean = str(val or "").strip()
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
    return out


def _extract_system_metadata(row: dict[str, Any]) -> tuple[str, str, str]:
    sys_data = row.get("systemData") or {}
    return (
        str(sys_data.get("createdAt") or ""),
        str(sys_data.get("lastModifiedAt") or ""),
        str(sys_data.get("createdBy") or ""),
    )


def _extract_pe_connections(props: dict[str, Any]) -> list[dict[str, str]]:
    pe_conns: list[dict[str, str]] = []
    for conn in props.get("privateEndpointConnections") or []:
        if isinstance(conn, dict):
            conn_props = conn.get("properties") or {}
            state = conn_props.get("privateLinkServiceConnectionState") or {}
            pe_conns.append(
                {
                    "id": str(conn.get("id") or ""),
                    "name": str(conn.get("name") or ""),
                    "status": str(state.get("status") or ""),
                }
            )
        elif conn:
            pe_conns.append({"id": str(conn), "name": "", "status": ""})
    return pe_conns


_INTERNET_TOKENS = frozenset({"*", "0.0.0.0/0", "::/0", "internet", "any"})


def _rule_addr_is_internet(rule_props: dict[str, Any], field_base: str) -> bool:
    values: list[str] = []
    singular = rule_props.get(field_base)
    plural = rule_props.get(f"{field_base}es")
    if singular:
        values.append(str(singular))
    if isinstance(plural, list):
        values.extend(str(v) for v in plural if v)
    return any(v.strip().lower() in _INTERNET_TOKENS for v in values)


def _rule_ports(rule_props: dict[str, Any]) -> list[str]:
    ports: list[str] = []
    p_single = rule_props.get("destinationPortRange")
    p_multi = rule_props.get("destinationPortRanges")
    if p_single:
        ports.append(str(p_single).strip())
    if isinstance(p_multi, list):
        ports.extend(str(p).strip() for p in p_multi if p)
    return [p for p in ports if p]


def _ports_cover(port_specs: list[str], target_port: int) -> bool:
    for spec in port_specs:
        if spec == "*":
            return True
        lo, _, hi = spec.partition("-")
        try:
            if int(lo) <= target_port <= int(hi or lo):
                return True
        except ValueError:
            continue
    return False


def _analyze_nsg_rules(props: dict[str, Any]) -> dict[str, Any]:
    """Evaluate NSG custom + default rules (priority order) for open inbound ports and outbound 443."""
    combined: list[tuple[int, bool, dict[str, Any]]] = []
    for is_custom, key in ((True, "securityRules"), (False, "defaultSecurityRules")):
        rule_list = props.get(key)
        if not isinstance(rule_list, list):
            continue
        for rule in rule_list:
            if not isinstance(rule, dict):
                continue
            rprops = rule.get("properties") if isinstance(rule.get("properties"), dict) else {}
            try:
                prio = int(rprops.get("priority", 65500))
            except (TypeError, ValueError):
                prio = 65500
            combined.append((prio, is_custom, rule))
    combined.sort(key=lambda item: (item[0], 0 if item[1] else 1))

    allows_outbound_443: bool | None = None
    open_inbound_any_ports: list[str] = []
    custom_outbound_deny_rules: list[str] = []
    for _prio, is_custom, rule in combined:
        rprops = rule.get("properties") if isinstance(rule.get("properties"), dict) else {}
        direction = str(rprops.get("direction") or "").lower()
        access = str(rprops.get("access") or "").lower()
        proto = str(rprops.get("protocol") or "*").lower()
        port_specs = _rule_ports(rprops)
        if direction == "outbound":
            if is_custom and access == "deny" and rule.get("name"):
                custom_outbound_deny_rules.append(str(rule["name"]))
            if (
                allows_outbound_443 is None
                and proto in ("*", "tcp")
                and _rule_addr_is_internet(rprops, "destinationAddressPrefix")
                and _ports_cover(port_specs, 443)
            ):
                allows_outbound_443 = access == "allow"
        elif direction == "inbound" and access == "allow":
            if _rule_addr_is_internet(rprops, "sourceAddressPrefix"):
                open_inbound_any_ports.extend(port_specs or ["*"])

    return {
        "allows_internet_outbound_443": True if allows_outbound_443 is None else allows_outbound_443,
        "open_inbound_any_ports": _unique_strs(open_inbound_any_ports),
        "custom_outbound_deny_rules": _unique_strs(custom_outbound_deny_rules),
    }


# ---------------------------------------------------------------------------
# Logic Apps, APIM AI-gateway policies, Bot Service channels
# ---------------------------------------------------------------------------

def _scan_logic_app_ai_refs(props: dict[str, Any]) -> list[str]:
    """Recursively scan Logic App definition/parameters URIs and action types (never secrets)."""
    tokens = (*NATIVE_AZURE_AI_KQL_TOKENS, *get_external_ai_domains(), "mcp", "azureopenai", "openai")
    hits: list[str] = []
    seen: set[str] = set()
    secret_key_markers = ("secret", "password", "apikey", "api_key", "token", "authorization", "connectionstring")

    def _walk(node: Any, parent_key: str = "") -> None:
        if len(hits) >= 25:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                ks = str(k)
                klow = ks.lower()
                # Skip secret-bearing keys when inspecting literal values
                if any(sm in klow for sm in secret_key_markers) and isinstance(v, str):
                    continue
                if klow in ("type", "uri", "host", "endpoint", "connectionname", "apiid", "path"):
                    if isinstance(v, str):
                        vlow = v.lower()
                        for tok in tokens:
                            if tok in vlow and tok not in seen:
                                seen.add(tok)
                                hits.append(tok)
                _walk(v, klow)
        elif isinstance(node, list):
            for item in node:
                _walk(item, parent_key)
        elif isinstance(node, str) and (
            parent_key in ("uri", "host", "endpoint", "type", "path", "operationid")
            or node.startswith("http://")
            or node.startswith("https://")
        ):
            nlow = node.lower()
            for tok in tokens:
                if tok in nlow and tok not in seen:
                    seen.add(tok)
                    hits.append(tok)

    _walk(props.get("definition"))
    _walk(props.get("parameters"))
    return hits


def _strip_razor_blocks(text: str) -> str:
    """Replace `@(...)` Razor expressions and XML comments without touching element names."""
    no_comments = re.sub(r"<!--.*?-->", " ", text, flags=re.DOTALL)
    out: list[str] = []
    i = 0
    n = len(no_comments)
    while i < n:
        if no_comments[i] == "@" and i + 1 < n and no_comments[i + 1] == "(":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if no_comments[j] == "(":
                    depth += 1
                elif no_comments[j] == ")":
                    depth -= 1
                j += 1
            out.append("razor_expr")
            i = j
            continue
        out.append(no_comments[i])
        i += 1
    return "".join(out)


def _parse_apim_policy_xml(xml_text: str) -> dict[str, Any]:
    """Parse APIM raw XML policy safely (Razor-tolerant; never stores headers or secret values)."""
    clean_text = str(xml_text or "").strip()
    if not clean_text:
        return {
            "present": False,
            "token_limit_enabled": False,
            "content_safety_enabled": False,
            "emit_token_metric_enabled": False,
            "semantic_cache_enabled": False,
            "rate_limit_enabled": False,
            "jwt_auth_enabled": False,
            "managed_identity_backend_enabled": False,
            "policy_elements": [],
        }

    sanitized = _strip_razor_blocks(clean_text)
    raw_tags = re.findall(r"<\s*([a-zA-Z0-9_:-]+)(?=[\s/>])", sanitized)
    structural = {"policies", "inbound", "backend", "outbound", "on-error", "base"}
    elements = _unique_strs(
        [t.rsplit(":", 1)[-1].lower() for t in raw_tags if t.rsplit(":", 1)[-1].lower() not in structural]
    )
    tag_set = set(elements)

    return {
        "present": True,
        "token_limit_enabled": bool(tag_set & {"azure-openai-token-limit", "llm-token-limit"}),
        "content_safety_enabled": bool(tag_set & {"azure-openai-content-safety", "llm-content-safety"}),
        "emit_token_metric_enabled": bool(tag_set & {"azure-openai-emit-token-metric", "llm-emit-token-metric"}),
        "semantic_cache_enabled": bool(tag_set & {"azure-openai-semantic-cache-lookup", "llm-semantic-cache-lookup"}),
        "rate_limit_enabled": bool(tag_set & {"rate-limit", "rate-limit-by-key", "quota", "quota-by-key"}),
        "jwt_auth_enabled": bool(tag_set & {"validate-jwt", "validate-azure-ad-token"}),
        "managed_identity_backend_enabled": "authentication-managed-identity" in tag_set,
        "policy_elements": elements[:40],
    }


_APIM_CONTROL_KEYS = (
    "token_limit_enabled",
    "content_safety_enabled",
    "emit_token_metric_enabled",
    "semantic_cache_enabled",
    "rate_limit_enabled",
    "jwt_auth_enabled",
    "managed_identity_backend_enabled",
)


def _fetch_apim_policy(rest: Any, url: str, errors: list[dict[str, str]], rid: str) -> dict[str, Any]:
    """Fetch a rawxml APIM policy; HTTP 404 means no policy is configured at that scope."""
    try:
        payload = rest.get_json(url)
    except AzureRestError as exc:
        if exc.status_code != 404:
            record_collector_error(errors, "apim_policies", rid, exc)
        return _parse_apim_policy_xml("")
    props = payload.get("properties") if isinstance(payload.get("properties"), dict) else payload
    return _parse_apim_policy_xml(str(props.get("value") or payload.get("value") or ""))


def _apply_apim_policies(ctx: enr.EnrichContext, apim_gateways: list[dict[str, Any]]) -> None:
    """Read global + per-API APIM policies and derive AI-gateway controls (R16).

    Runs after `enrich_apim_gateways` has listed each gateway's APIs. An AI API is
    unprotected when neither its own nor the global policy sets a token limit or
    content safety.
    """
    for gw in apim_gateways:
        gw.setdefault("global_policy", _parse_apim_policy_xml(""))
        gw.setdefault("ai_gateway_controls", {**{k: False for k in _APIM_CONTROL_KEYS},
                                              "has_global_policy": False, "apis_with_policy_count": 0})
        gw.setdefault("unprotected_ai_apis", [])
    t0 = time.perf_counter()
    rest = ctx.rest
    if rest is None or not apim_gateways:
        record_telemetry(
            ctx.telemetry, stage="control_plane", collector="apim_policies",
            api_or_table="Microsoft.ApiManagement/service/policies", api_version=enr.API_VERSIONS["apim"],
            status="skipped", start_ts=t0, note="no gateways" if rest is not None else "no ARM token",
        )
        return
    v = enr.API_VERSIONS["apim"]

    def _one(gw: dict[str, Any]) -> tuple[int, int]:
        rid = str(gw.get("id") or "")
        if not rid:
            return 0, 0
        checked = present = 0
        global_pol = _fetch_apim_policy(rest, f"{ARM_BASE}{rid}/policies/policy?api-version={v}&format=rawxml", ctx.errors, rid)
        checked += 1
        present += int(bool(global_pol.get("present")))
        gw["global_policy"] = global_pol
        controls = gw["ai_gateway_controls"]
        controls["has_global_policy"] = bool(global_pol.get("present"))
        for ck in _APIM_CONTROL_KEYS:
            controls[ck] = controls[ck] or bool(global_pol.get(ck))
        unprotected: list[str] = []
        apis_with_policy = 0
        for api in gw.get("apis") or []:
            name = str(api.get("name") or "")
            if not name:
                continue
            api_pol = _fetch_apim_policy(
                rest,
                f"{ARM_BASE}{rid}/apis/{quote(name, safe='')}/policies/policy?api-version={v}&format=rawxml",
                ctx.errors,
                f"{rid}/apis/{name}",
            )
            checked += 1
            if api_pol.get("present"):
                present += 1
                apis_with_policy += 1
            api["policy"] = api_pol
            for ck in _APIM_CONTROL_KEYS:
                controls[ck] = controls[ck] or bool(api_pol.get(ck))
            protected = any(api_pol.get(k) or global_pol.get(k) for k in ("token_limit_enabled", "content_safety_enabled"))
            if api.get("is_ai_api") and not protected:
                unprotected.append(name)
        controls["apis_with_policy_count"] = apis_with_policy
        gw["unprotected_ai_apis"] = unprotected
        return checked, present

    counts = ctx.pmap(_one, apim_gateways)
    checked_total = sum(c for c, _ in counts)
    present_total = sum(p for _, p in counts)
    record_telemetry(
        ctx.telemetry, stage="control_plane", collector="apim_policies",
        api_or_table="Microsoft.ApiManagement/service/policies", api_version=v,
        status="ok" if present_total else "empty", start_ts=t0, row_count=present_total,
        note=f"gateways={len(apim_gateways)}, checked={checked_total}",
    )


BOT_CHANNELS_API_VERSION = "2022-09-15"


def _enrich_bot_services(ctx: enr.EnrichContext, bot_services: list[dict[str, Any]]) -> None:
    """List Bot Service channels (Reader-allowed); 401/403/404 per bot are not errors."""
    for bot in bot_services:
        bot.setdefault("channels", [])
    t0 = time.perf_counter()
    api = "Microsoft.BotService/botServices/channels"
    if ctx.rest is None or not bot_services:
        record_telemetry(ctx.telemetry, stage="control_plane", collector="bot_service_channels", api_or_table=api,
                         api_version=BOT_CHANNELS_API_VERSION, status="skipped", start_ts=t0,
                         note="no bot services" if ctx.rest is not None else "no ARM token")
        return
    rest = ctx.rest

    def _one(bot: dict[str, Any]) -> int:
        rid = str(bot.get("id") or "")
        if not rid:
            return 0
        try:
            items = rest.get_paginated(f"{ARM_BASE}{rid}/channels?api-version={BOT_CHANNELS_API_VERSION}", max_pages=1).items
        except AzureRestError as exc:
            if exc.status_code not in (401, 403, 404):
                record_collector_error(ctx.errors, "bot_service_channels", rid, exc)
            return 0
        bot["channels"] = _unique_strs(
            [str((it.get("properties") or {}).get("channelName") or str(it.get("name") or "").rsplit("/", 1)[-1]) for it in items]
        )
        return len(bot["channels"])

    total = sum(ctx.pmap(_one, bot_services))
    record_telemetry(ctx.telemetry, stage="control_plane", collector="bot_service_channels", api_or_table=api,
                     api_version=BOT_CHANNELS_API_VERSION, status="ok" if total else "empty", start_ts=t0,
                     row_count=total, note=f"bots={len(bot_services)}")


# ---------------------------------------------------------------------------
# Function-style entry points over the shared enrichers
#
# Each runs the same implementation as discover_control_plane (azure_enrichers),
# but issues HTTP through this module's arm_get_json / arm_get_paginated /
# arm_post_json functions instead of an AzureRestClient.
# ---------------------------------------------------------------------------

ACTIVITY_TRACKED_PROVIDERS = enr.ACTIVITY_TRACKED_PROVIDERS
_NETWORK_MUTATION_KEYWORDS = enr.NETWORK_MUTATION_KEYWORDS
_AI_COST_SERVICE_KEYWORDS = enr.AI_COST_SERVICE_KEYWORDS
_COST_CACHE = enr._COST_CACHE  # same dict object: clearing one clears both
_COST_CACHE_TTL_SECONDS = enr.COST_CACHE_TTL_SECONDS
_extract_network_change_events = enr.extract_network_change_events
apply_cost_metric_fallback = enr.apply_cost_metric_fallback


class _FunctionRestClient:
    """AzureRestClient-compatible facade over the module-level arm_* request functions."""

    def __init__(self, token: str) -> None:
        self.token = token
        self.retries = 0

    def close(self) -> None:
        return None

    def get_json(self, url: str) -> dict[str, Any]:
        return arm_get_json(url, self.token)

    def post_json(self, url: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        return arm_post_json(url, self.token, body=body)

    def get_paginated(self, url: str, *, max_pages: int = 5) -> PageResult:
        items = arm_get_paginated(url, self.token, max_pages=max_pages)
        return PageResult(items=[i for i in items if isinstance(i, dict)], pages=1)

    def post_paginated(self, url: str, body: dict[str, Any] | None = None, *, max_pages: int = 5) -> PageResult:
        payload = self.post_json(url, body)
        props = payload.get("properties") if isinstance(payload.get("properties"), dict) else {}
        rows = _page_items(payload) or _page_items(props) or _tabular_rows(props)
        return PageResult(items=rows, pages=1)


def _function_ctx(
    arm_token: str | None,
    subscription_ids: list[str],
    errors: list[dict[str, str]],
    telemetry: list[dict[str, Any]] | None,
) -> enr.EnrichContext:
    return enr.EnrichContext(
        rest=_FunctionRestClient(arm_token) if arm_token else None,  # type: ignore[arg-type]
        cred=None,
        subscription_ids=subscription_ids,
        telemetry=telemetry if telemetry is not None else [],
        errors=errors,
    )


def _enrich_apim_gateways(
    mon_client: Any,
    arm_token: str | None,
    apim_gateways: list[dict[str, Any]],
    collector_errors: list[dict[str, str]],
    telemetry_out: list[dict[str, Any]] | None = None,
) -> None:
    """APIM APIs/backends/diagnostics + AI-gateway policies for the given gateways."""
    for gw in apim_gateways:
        rid = str(gw.get("id") or "")
        try:
            diags = list(mon_client.diagnostic_settings.list(rid)) if rid else []
        except Exception as exc:
            record_collector_error(collector_errors, "diagnostic_settings", rid, exc)
            diags = []
        gw["diagnostic_settings_enabled"] = bool(diags)
        gw["diagnostic_workspace_ids"] = _unique_strs(
            [str(getattr(d, "workspace_id", None) or (d.get("workspace_id") if isinstance(d, dict) else "") or "") for d in diags]
        )
    ctx = _function_ctx(arm_token, [], collector_errors, telemetry_out)
    enr.enrich_apim_gateways(ctx, apim_gateways, get_external_ai_domains())
    _apply_apim_policies(ctx, apim_gateways)


def _collect_defender_alerts(
    arm_token: str | None,
    subscription_id: str,
    collector_errors: list[dict[str, str]],
    telemetry_out: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Microsoft.Security/alerts for one subscription."""
    return enr.collect_defender_alerts(_function_ctx(arm_token, [subscription_id], collector_errors, telemetry_out))


def _collect_cost_management_ai_spend(
    arm_token: str | None,
    subscription_id: str,
    collector_errors: list[dict[str, str]],
    telemetry_out: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """30-day ActualCost for one subscription (cached; 403 -> rbac_required, 429 -> degraded)."""
    if not enr.is_cost_management_enabled():
        return enr._empty_cost("disabled", "CONNECTOR_ENABLE_COST_MANAGEMENT=0")
    if not arm_token:
        return enr._empty_cost("not_queried", "No ARM token available.")
    ctx = _function_ctx(arm_token, [subscription_id], collector_errors, telemetry_out)
    return enr._cost_for_subscription(ctx, subscription_id, datetime.now(timezone.utc))


def discover_control_plane(cfg: ConnectorConfig) -> dict[str, Any]:
    """Crawl Azure Resource Graph, AI deployments, diagnostics, security plans, and MI RBAC."""
    cred = cfg.build_credential()
    rg_client = ResourceGraphClient(cred)
    cog_clients: dict[str, CognitiveServicesManagementClient] = {
        cfg.subscription_id: CognitiveServicesManagementClient(cred, cfg.subscription_id, api_version=enr.API_VERSIONS["cognitive_services"])
    }
    mon_clients: dict[str, MonitorManagementClient] = {
        cfg.subscription_id: MonitorManagementClient(cred, cfg.subscription_id)
    }
    auth_client = AuthorizationManagementClient(cred, cfg.subscription_id)

    def _get_cog_client(sub_id: str) -> CognitiveServicesManagementClient:
        if sub_id not in cog_clients:
            cog_clients[sub_id] = CognitiveServicesManagementClient(cred, sub_id, api_version=enr.API_VERSIONS["cognitive_services"])
        return cog_clients[sub_id]

    def _get_mon_client(sub_id: str) -> MonitorManagementClient:
        if sub_id not in mon_clients:
            mon_clients[sub_id] = MonitorManagementClient(cred, sub_id)
        return mon_clients[sub_id]

    scope_mode = (getattr(cfg, "scope_mode", "rg") or "rg").lower()
    mg_id = (getattr(cfg, "management_group_id", "") or "").strip()
    if scope_mode in ("rg", "subscription"):
        sub_ids = [cfg.subscription_id]
    else:
        sub_ids = list(getattr(cfg, "subscription_ids", ()) or ()) or [cfg.subscription_id]
    arg_subs = None if (scope_mode == "management_group" and mg_id) else sub_ids
    arg_mgs = [mg_id] if (scope_mode == "management_group" and mg_id) else None

    arm_type_list = format_kql_string_list(DISCOVERED_ARM_RESOURCE_TYPES)
    rg_filter = ""
    if scope_mode == "rg" and cfg.resource_group:
        safe_rg = cfg.resource_group.replace('"', '\\"')
        # Flow logs live in NetworkWatcherRG, not the workload RG: fetch them subscription-wide
        # and keep only those targeting a resource inside the scoped RG (filtered below).
        rg_filter = (
            f'\n    | where resourceGroup =~ "{safe_rg}"'
            ' or type =~ "microsoft.network/networkwatchers/flowlogs"'
            ' or type =~ "microsoft.network/dnsresolverpolicies"'
            ' or type =~ "microsoft.network/dnsresolverpolicies/virtualnetworklinks"'
            ' or type =~ "microsoft.network/dnsresolverpolicies/dnssecurityrules"'
        )
    kql = f"""
    Resources
    | where type in~ ({arm_type_list}){rg_filter}
    | project id, name, type, subscriptionId, location, resourceGroup, kind, sku, identity, tags, properties, systemData
    | order by id asc
    """
    collector_telemetry: list[dict[str, Any]] = []
    collector_errors: list[dict[str, str]] = []
    arg_t0 = time.perf_counter()
    rows = _query_rg_paginated(rg_client, kql, subscriptions=arg_subs, management_groups=arg_mgs)
    record_telemetry(
        collector_telemetry,
        stage="control_plane",
        collector="resource_graph",
        api_or_table="Resources",
        api_version=RESOURCE_GRAPH_API_VERSION,
        status="ok" if rows else "empty",
        start_ts=arg_t0,
        row_count=len(rows),
        note=f"mg={mg_id}" if arg_mgs else f"subs={len(sub_ids)}",
    )

    # Build role assignment index keyed by principal_id (AuthorizationResources primary, ARM fallback)
    role_by_principal: dict[str, list[RoleAssignmentInfo]] = {}
    role_name_cache = dict(KNOWN_ROLE_NAMES)
    seen_role_edges: set[tuple[str, str, str]] = set()
    try:
        auth_kql = """
        AuthorizationResources
        | where type in~ ("microsoft.authorization/roleassignments", "microsoft.authorization/roledefinitions")
        | project id, type, properties
        | order by id asc
        """
        auth_rows = _query_rg_paginated(
            rg_client,
            auth_kql,
            subscriptions=arg_subs,
            management_groups=arg_mgs,
        )
        for ar in auth_rows:
            if str(ar.get("type") or "").lower() == "microsoft.authorization/roledefinitions":
                rd_id = str(ar.get("id") or "")
                rd_guid = rd_id.rsplit("/", 1)[-1]
                rd_name = str((ar.get("properties") or {}).get("roleName") or "")
                if rd_guid and rd_name:
                    role_name_cache[rd_guid] = rd_name
        for ar in auth_rows:
            if str(ar.get("type") or "").lower() != "microsoft.authorization/roleassignments":
                continue
            aprops = ar.get("properties") or {}
            pid = str(aprops.get("principalId") or "")
            if not pid:
                continue
            rdef_id = str(aprops.get("roleDefinitionId") or "")
            rguid = rdef_id.rsplit("/", 1)[-1]
            if rguid and rguid not in role_name_cache and rdef_id:
                try:
                    rd = auth_client.role_definitions.get_by_id(rdef_id)
                    role_name_cache[rguid] = rd.role_name or rguid
                except Exception:
                    role_name_cache[rguid] = rguid
            rname = role_name_cache.get(rguid, rguid)
            rscope = str(aprops.get("scope") or "")
            edge = (pid, rguid, rscope)
            if edge in seen_role_edges:
                continue
            seen_role_edges.add(edge)
            role_by_principal.setdefault(pid, []).append(
                RoleAssignmentInfo(
                    role_name=rname,
                    role_guid=rguid,
                    scope=rscope,
                    is_privileged=rname in PRIVILEGED_ROLES,
                )
            )
    except Exception:
        pass

    if not role_by_principal:
        fallback_scope = (
            f"/subscriptions/{cfg.subscription_id}/resourceGroups/{cfg.resource_group}"
            if (scope_mode == "rg" and cfg.resource_group)
            else f"/subscriptions/{cfg.subscription_id}"
        )
        try:
            for ra in auth_client.role_assignments.list_for_scope(fallback_scope):
                pid = str(ra.principal_id or "")
                if not pid:
                    continue
                rdef_id = str(ra.role_definition_id or "")
                rguid = rdef_id.rsplit("/", 1)[-1]
                if rguid not in role_name_cache:
                    try:
                        rd = auth_client.role_definitions.get_by_id(rdef_id)
                        role_name_cache[rguid] = rd.role_name or rguid
                    except Exception:
                        role_name_cache[rguid] = rguid
                rname = role_name_cache[rguid]
                rscope = str(ra.scope or "")
                edge = (pid, rguid, rscope)
                if edge in seen_role_edges:
                    continue
                seen_role_edges.add(edge)
                role_by_principal.setdefault(pid, []).append(
                    RoleAssignmentInfo(
                        role_name=rname,
                        role_guid=rguid,
                        scope=rscope,
                        is_privileged=rname in PRIVILEGED_ROLES,
                    )
                )
        except Exception:
            pass

    ai_accounts: list[dict[str, Any]] = []
    foundry_projects: list[dict[str, Any]] = []
    compute_apps: list[dict[str, Any]] = []
    workspaces: list[dict[str, Any]] = []
    flow_logs: list[dict[str, Any]] = []
    vnets: list[dict[str, Any]] = []
    nsgs: list[dict[str, Any]] = []
    ml_workspaces: list[dict[str, Any]] = []
    ml_endpoints: list[dict[str, Any]] = []
    search_services: list[dict[str, Any]] = []
    apim_gateways: list[dict[str, Any]] = []
    aks_clusters: list[dict[str, Any]] = []
    container_registries: list[dict[str, Any]] = []
    private_endpoints: list[dict[str, Any]] = []
    defender_pricings: list[dict[str, Any]] = []
    storage_accounts: list[dict[str, Any]] = []
    app_insights_components: list[dict[str, Any]] = []
    ml_registries: list[dict[str, Any]] = []
    azure_firewalls: list[dict[str, Any]] = []
    application_gateways: list[dict[str, Any]] = []
    private_dns_zones: list[dict[str, Any]] = []
    dns_resolvers: list[dict[str, Any]] = []
    dns_policy_rg_rows: list[dict[str, Any]] = []
    network_interfaces: list[dict[str, Any]] = []
    key_vaults: list[dict[str, Any]] = []
    data_stores: list[dict[str, Any]] = []
    event_grid_topics: list[dict[str, Any]] = []
    purview_accounts: list[dict[str, Any]] = []
    bot_services: list[dict[str, Any]] = []
    logic_apps: list[dict[str, Any]] = []
    databricks_workspaces: list[dict[str, Any]] = []
    synapse_workspaces: list[dict[str, Any]] = []
    container_instances: list[dict[str, Any]] = []

    sec_type_list = format_kql_string_list(DISCOVERED_SECURITY_RESOURCE_TYPES)
    if sec_type_list:
        try:
            sec_kql = f"""
            SecurityResources
            | where type in~ ({sec_type_list})
            | project id, name, type, subscriptionId, properties
            | order by id asc
            """
            sec_rows = _query_rg_paginated(
                rg_client,
                sec_kql,
                subscriptions=arg_subs,
                management_groups=arg_mgs,
            )
            for sr in sec_rows:
                sprops = sr.get("properties") or {}
                defender_pricings.append(
                    {
                        "id": str(sr.get("id") or ""),
                        "name": str(sr.get("name") or ""),
                        "pricing_tier": str(sprops.get("pricingTier") or ""),
                        "sub_plan": str(sprops.get("subPlan") or ""),
                        "extensions": sprops.get("extensions") or [],
                    }
                )
        except Exception:
            pass

    arm_token = get_bearer_token(cred, ARM_SCOPE)

    for r in rows:
        rtype = str(r.get("type", "")).lower()
        rid = str(r.get("id", ""))
        row_sub = str(r.get("subscriptionId") or _parse_sub_id(rid, cfg.subscription_id))
        rg_name = str(r.get("resourceGroup") or _parse_rg(rid))
        props = r.get("properties") or {}
        identity = r.get("identity") or {}
        principal_id = str(identity.get("principalId") or "")
        tags = r.get("tags") or {}
        kind_val = str(r.get("kind") or "")
        created_at, updated_at, created_by = _extract_system_metadata(r)

        if rtype == "microsoft.cognitiveservices/accounts":
            row_cog = _get_cog_client(row_sub)
            row_mon = _get_mon_client(row_sub)
            deployments = []
            diag_enabled = False
            diag_workspace_ids: list[str] = []
            rai_policies: list[str] = []
            try:
                for d in row_cog.deployments.list(rg_name, r["name"]):
                    model = getattr(d.properties, "model", None)
                    sku = getattr(d, "sku", None)
                    deployments.append(
                        {
                            "name": d.name,
                            "model_name": getattr(model, "name", d.name),
                            "model_version": getattr(model, "version", ""),
                            "sku_name": getattr(sku, "name", ""),
                            "capacity": getattr(sku, "capacity", None),
                            "rai_policy": getattr(d.properties, "rai_policy_name", "Microsoft.DefaultV2"),
                        }
                    )
            except Exception:
                pass
            try:
                listed_policies = row_cog.rai_policies.list(rg_name, r["name"])
                rai_policies = _unique_strs(
                    [
                        str(getattr(rp, "name", None) or (rp.get("name") if isinstance(rp, dict) else rp) or "")
                        for rp in listed_policies
                    ]
                )
            except Exception:
                rai_policies = []
            if not rai_policies:
                rai_policies = _unique_strs([str(d.get("rai_policy") or "") for d in deployments])

            # Diagnostic settings are fetched for every resource type in one parallel batch below;
            # the SDK path is kept only as the fallback when no ARM token is available.
            if not arm_token:
                try:
                    diags = list(row_mon.diagnostic_settings.list(rid))
                    diag_enabled = len(diags) > 0
                    diag_workspace_ids = _unique_strs(
                        [
                            str(
                                getattr(d, "workspace_id", None)
                                or (d.get("workspace_id") if isinstance(d, dict) else "")
                                or ""
                            )
                            for d in diags
                        ]
                    )
                except Exception:
                    pass

            raw_kind = kind_val or "OpenAI"
            service_category = COGNITIVE_SERVICE_KIND_MAP.get(raw_kind.lower(), raw_kind.lower())
            pe_conns: list[dict[str, str]] = []
            for conn in props.get("privateEndpointConnections") or []:
                if isinstance(conn, dict):
                    conn_props = conn.get("properties") or {}
                    state = conn_props.get("privateLinkServiceConnectionState") or {}
                    pe_conns.append(
                        {
                            "id": str(conn.get("id") or ""),
                            "name": str(conn.get("name") or ""),
                            "status": str(state.get("status") or ""),
                        }
                    )
                elif conn:
                    pe_conns.append({"id": str(conn), "name": "", "status": ""})

            ai_accounts.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "kind": raw_kind,
                    "service_category": service_category,
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "endpoint": props.get("endpoint", ""),
                    "disable_local_auth": bool(props.get("disableLocalAuth", False)),
                    "public_network_access": props.get("publicNetworkAccess", "Enabled"),
                    "allow_project_management": bool(props.get("allowProjectManagement", False)),
                    "custom_subdomain": str(props.get("customSubDomainName") or ""),
                    "deployments": deployments,
                    **(
                        {}
                        if arm_token
                        else {"diagnostic_settings_enabled": diag_enabled, "diagnostic_workspace_ids": diag_workspace_ids}
                    ),
                    "rai_policies": rai_policies,
                    "private_endpoint_connections": pe_conns,
                    "provisioning_state": str(props.get("provisioningState") or ""),
                    "tags": tags,
                    "created_at": created_at,
                    "updated_at": updated_at,
                    "created_by": created_by,
                }
            )

        elif rtype == "microsoft.cognitiveservices/accounts/projects":
            parent_match = re.search(r"/accounts/([^/]+)/projects/", rid, re.IGNORECASE)
            parent_account = parent_match.group(1) if parent_match else ""
            foundry_projects.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "parent_account": parent_account,
                    "account_name": parent_account,
                    # ARM names nested resources "<account>/<project>"; keep the leaf too.
                    "project_name": str(r["name"]).rsplit("/", 1)[-1],
                    "account_id": rid.split("/projects/", 1)[0] if "/projects/" in rid else "",
                    "endpoint": str(
                        (props.get("endpoints") or {}).get("AI Foundry API") or props.get("endpoint") or ""
                    ),
                    "display_name": str(props.get("displayName") or r["name"]),
                    "description": str(props.get("description") or ""),
                    "is_default": bool(props.get("isDefault", False)),
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "principal_id": principal_id,
                    "roles": role_by_principal.get(principal_id, []),
                    "provisioning_state": str(props.get("provisioningState") or ""),
                    "tags": tags,
                    "created_at": created_at,
                    "updated_at": updated_at,
                    "created_by": created_by,
                }
            )

        elif rtype in ("microsoft.app/containerapps", "microsoft.web/sites", "microsoft.compute/virtualmachines"):
            # Inspect container env var NAMES (never secret values) for APM instrumentation & secret ref checks
            env_names: list[str] = []
            secret_ref_env_names: list[str] = []
            inline_secret_env_names: list[str] = []
            container_images: list[str] = []
            fqdn = ""
            ingress_external: bool | None = None
            vnet_subnet_id = str(
                props.get("virtualNetworkSubnetId")
                or ((props.get("configuration") or {}).get("vnetConfiguration") or {}).get("infrastructureSubnetId")
                or ""
            )

            if rtype == "microsoft.app/containerapps":
                ingress = (props.get("configuration") or {}).get("ingress") or {}
                fqdn = ingress.get("fqdn", "")
                if isinstance(ingress, dict) and "external" in ingress:
                    ingress_external = bool(ingress.get("external"))
                for c in (props.get("template") or {}).get("containers") or []:
                    container_images.append(str(c.get("image", "")))
                    for ev in c.get("env") or []:
                        ev_name = str(ev.get("name") or "")
                        if ev_name:
                            env_names.append(ev_name)
                            if ev.get("secretRef"):
                                secret_ref_env_names.append(ev_name)
                            elif SECRET_ENV_NAME_PATTERN.search(ev_name):
                                inline_secret_env_names.append(ev_name)
            elif rtype == "microsoft.web/sites":
                fqdn = props.get("defaultHostName", "")
                if "publicNetworkAccess" in props:
                    ingress_external = str(props.get("publicNetworkAccess") or "").lower() != "disabled"
                linux_fx = ((props.get("siteConfig") or {}).get("linuxFxVersion")) or ""
                if linux_fx:
                    container_images.append(str(linux_fx))
                for setting in (props.get("siteConfig") or {}).get("appSettings") or []:
                    s_name = str(setting.get("name") or "")
                    if s_name:
                        env_names.append(s_name)
                        s_val = str(setting.get("value") or "")
                        if s_val.startswith("@Microsoft.KeyVault("):
                            secret_ref_env_names.append(s_name)
                        elif SECRET_ENV_NAME_PATTERN.search(s_name):
                            inline_secret_env_names.append(s_name)

            nic_ids: list[str] = []
            if rtype == "microsoft.compute/virtualmachines":
                nic_ids = _unique_strs(
                    [
                        str(n.get("id") or "")
                        for n in ((props.get("networkProfile") or {}).get("networkInterfaces") or [])
                        if isinstance(n, dict)
                    ]
                )

            compute_apps.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "kind": kind_val,
                    "is_function_app": "functionapp" in kind_val.lower(),
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "fqdn": fqdn,
                    "tags": tags,
                    "principal_id": principal_id,
                    "roles": role_by_principal.get(principal_id, []),
                    "env_var_names": env_names,
                    "secret_ref_env_names": _unique_strs(secret_ref_env_names),
                    "inline_secret_env_names": _unique_strs(inline_secret_env_names),
                    "container_images": container_images,
                    "has_app_insights_env": (
                        "APPLICATIONINSIGHTS_CONNECTION_STRING" in env_names
                        and "DISABLE_APP_INSIGHTS" not in env_names
                    ),
                    "ingress_external": ingress_external,
                    "vnet_subnet_id": vnet_subnet_id,
                    "nic_ids": nic_ids,
                    "private_ips": [],
                    "provisioning_state": str(props.get("provisioningState") or ""),
                    "created_at": created_at,
                    "updated_at": updated_at,
                    "created_by": created_by,
                }
            )

        elif rtype == "microsoft.machinelearningservices/workspaces":
            ml_workspaces.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "kind": kind_val,
                    "is_foundry": kind_val.lower() in ("hub", "project"),
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "principal_id": principal_id,
                    "roles": role_by_principal.get(principal_id, []),
                    "public_network_access": props.get("publicNetworkAccess", "Enabled"),
                    "hbi_workspace": bool(props.get("hbiWorkspace", False)),
                    "discovery_url": str(props.get("discoveryUrl") or ""),
                    "hub_resource_id": str(props.get("hubResourceId") or ""),
                    "provisioning_state": str(props.get("provisioningState") or ""),
                    "created_at": created_at,
                    "updated_at": updated_at,
                    "created_by": created_by,
                    "tags": tags,
                }
            )

        elif rtype == "microsoft.machinelearningservices/workspaces/onlineendpoints":
            ws_match = re.search(r"/workspaces/([^/]+)/onlineendpoints/", rid, re.IGNORECASE)
            parent_ws = ws_match.group(1) if ws_match else ""
            ml_endpoints.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "parent_workspace": parent_ws,
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "auth_mode": str(props.get("authMode") or ""),
                    "scoring_uri": str(props.get("scoringUri") or ""),
                    "public_network_access": props.get("publicNetworkAccess", "Enabled"),
                    "traffic": props.get("traffic") or {},
                    "principal_id": principal_id,
                    "roles": role_by_principal.get(principal_id, []),
                    "provisioning_state": str(props.get("provisioningState") or ""),
                    "created_at": created_at,
                    "updated_at": updated_at,
                    "created_by": created_by,
                    "tags": tags,
                }
            )

        elif rtype == "microsoft.search/searchservices":
            search_services.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "sku": str((r.get("sku") or {}).get("name") or ""),
                    "public_network_access": props.get("publicNetworkAccess", "Enabled"),
                    "disable_local_auth": bool(props.get("disableLocalAuth", False)),
                    "semantic_search": str(props.get("semanticSearch") or ""),
                    "provisioning_state": str(props.get("provisioningState") or ""),
                    "tags": tags,
                    "created_at": created_at,
                    "updated_at": updated_at,
                    "created_by": created_by,
                }
            )

        elif rtype == "microsoft.apimanagement/service":
            apim_gateways.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "sku": str((r.get("sku") or {}).get("name") or ""),
                    "gateway_url": str(props.get("gatewayUrl") or ""),
                    "public_network_access": props.get("publicNetworkAccess", "Enabled"),
                    "virtual_network_type": str(props.get("virtualNetworkType") or "None"),
                    "principal_id": principal_id,
                    "roles": role_by_principal.get(principal_id, []),
                    "provisioning_state": str(props.get("provisioningState") or ""),
                    "tags": tags,
                    "created_at": created_at,
                    "updated_at": updated_at,
                    "created_by": created_by,
                }
            )

        elif rtype == "microsoft.containerservice/managedclusters":
            aks_clusters.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "kubernetes_version": str(props.get("kubernetesVersion") or ""),
                    "fqdn": str(props.get("fqdn") or ""),
                    "private_cluster": bool((props.get("apiServerAccessProfile") or {}).get("enablePrivateCluster", False)),
                    "oidc_issuer_enabled": bool((props.get("oidcIssuerProfile") or {}).get("enabled", False)),
                    "workload_identity_enabled": bool(
                        ((props.get("securityProfile") or {}).get("workloadIdentity") or {}).get("enabled", False)
                    ),
                    "principal_id": principal_id,
                    "roles": role_by_principal.get(principal_id, []),
                    "provisioning_state": str(props.get("provisioningState") or ""),
                    "tags": tags,
                    "created_at": created_at,
                    "updated_at": updated_at,
                    "created_by": created_by,
                }
            )

        elif rtype == "microsoft.containerregistry/registries":
            container_registries.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "sku": str((r.get("sku") or {}).get("name") or ""),
                    "login_server": str(props.get("loginServer") or ""),
                    "admin_user_enabled": bool(props.get("adminUserEnabled", False)),
                    "public_network_access": props.get("publicNetworkAccess", "Enabled"),
                    "provisioning_state": str(props.get("provisioningState") or ""),
                    "tags": tags,
                    "created_at": created_at,
                    "updated_at": updated_at,
                    "created_by": created_by,
                }
            )

        elif rtype == "microsoft.network/privateendpoints":
            pe_targets: list[str] = []
            for conn in (
                *(props.get("privateLinkServiceConnections") or []),
                *(props.get("manualPrivateLinkServiceConnections") or []),
            ):
                if isinstance(conn, dict):
                    target_id = str((conn.get("properties") or {}).get("privateLinkServiceId") or "")
                    if target_id:
                        pe_targets.append(target_id)
            private_endpoints.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "subnet_id": str((props.get("subnet") or {}).get("id") or ""),
                    "target_resource_ids": _unique_strs(pe_targets),
                    "provisioning_state": str(props.get("provisioningState") or ""),
                    "tags": tags,
                }
            )

        elif rtype == "microsoft.operationalinsights/workspaces":
            # customer_id (workspace GUID) is what LogsQueryClient needs for Stage 2/3 KQL.
            workspaces.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "customer_id": str(props.get("customerId") or ""),
                    "subscription_id": row_sub,
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "retention_in_days": props.get("retentionInDays"),
                    "daily_quota_gb": (props.get("workspaceCapping") or {}).get("dailyQuotaGb"),
                    "tags": tags,
                }
            )

        elif rtype == "microsoft.network/networkwatchers/flowlogs":
            target_rg = _parse_rg(str(props.get("targetResourceId") or ""))
            if scope_mode == "rg" and cfg.resource_group and target_rg.lower() != cfg.resource_group.lower():
                continue
            flow_logs.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "enabled": bool(props.get("enabled", False)),
                    "target_resource_id": str(props.get("targetResourceId") or ""),
                    "storage_id": str(props.get("storageId") or ""),
                    "traffic_analytics_workspace_id": str(
                        (((props.get("flowAnalyticsConfiguration") or {}).get("networkWatcherFlowAnalyticsConfiguration") or {}).get("workspaceResourceId"))
                        or ""
                    ),
                }
            )

        elif rtype == "microsoft.network/virtualnetworks":
            subnet_details: list[dict[str, Any]] = []
            for s in props.get("subnets") or []:
                if not isinstance(s, dict):
                    continue
                raw_sprops = s.get("properties")
                sprops: dict[str, Any] = raw_sprops if isinstance(raw_sprops, dict) else {}
                s_prefixes = _unique_strs(
                    [
                        str(sprops.get("addressPrefix") or ""),
                        *(str(p) for p in (sprops.get("addressPrefixes") or []) if p),
                    ]
                )
                subnet_details.append(
                    {
                        "id": str(s.get("id") or ""),
                        "name": str(s.get("name") or ""),
                        "address_prefixes": s_prefixes,
                    }
                )
            vnets.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "address_prefixes": list((props.get("addressSpace") or {}).get("addressPrefixes") or []),
                    "subnet_ids": _unique_strs(
                        [str(s.get("id") or "") for s in props.get("subnets") or [] if isinstance(s, dict)]
                    ),
                    "subnets": subnet_details,
                    "tags": tags,
                }
            )

        elif rtype == "microsoft.network/networksecuritygroups":
            sec_rules = props.get("securityRules")
            nsgs.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "security_rules_count": len(sec_rules) if isinstance(sec_rules, list) else 0,
                    **_analyze_nsg_rules(props),
                    "tags": tags,
                }
            )

        elif rtype == "microsoft.storage/storageaccounts":
            storage_accounts.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "kind": kind_val,
                    "sku": str((r.get("sku") or {}).get("name") or ""),
                    "allow_blob_public_access": bool(props.get("allowBlobPublicAccess", False)),
                    "allow_shared_key_access": props.get("allowSharedKeyAccess", True) is not False,
                    "public_network_access": str(props.get("publicNetworkAccess") or "Enabled"),
                    "minimum_tls_version": str(props.get("minimumTlsVersion") or ""),
                    "https_only": bool(props.get("supportsHttpsTrafficOnly", True)),
                    "private_endpoint_connections": _extract_pe_connections(props),
                    "tags": tags,
                    "created_at": created_at,
                    "created_by": created_by,
                }
            )

        elif rtype == "microsoft.insights/components":
            app_insights_components.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "kind": kind_val,
                    "app_id": str(props.get("AppId") or ""),
                    "workspace_resource_id": str(props.get("WorkspaceResourceId") or ""),
                    "disable_local_auth": bool(props.get("DisableLocalAuth", False)),
                    "sampling_percentage": props.get("SamplingPercentage"),
                    "retention_in_days": props.get("RetentionInDays"),
                    "public_network_access_for_ingestion": str(
                        props.get("publicNetworkAccessForIngestion") or "Enabled"
                    ),
                    "tags": tags,
                }
            )

        elif rtype == "microsoft.machinelearningservices/registries":
            ml_registries.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "public_network_access": props.get("publicNetworkAccess", "Enabled"),
                    "provisioning_state": str(props.get("provisioningState") or ""),
                    "tags": tags,
                    "created_at": created_at,
                    "created_by": created_by,
                }
            )

        elif rtype == "microsoft.keyvault/vaults":
            key_vaults.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "sku": str(((props.get("sku") or {}).get("name")) or ""),
                    "vault_uri": str(props.get("vaultUri") or ""),
                    "enable_rbac_authorization": bool(props.get("enableRbacAuthorization", False)),
                    "enable_purge_protection": bool(props.get("enablePurgeProtection", False)),
                    "enable_soft_delete": props.get("enableSoftDelete", True) is not False,
                    "public_network_access": str(props.get("publicNetworkAccess") or "Enabled"),
                    "private_endpoint_connections": _extract_pe_connections(props),
                    "tags": tags,
                }
            )

        elif rtype == "microsoft.dbforpostgresql/flexibleservers":
            auth_cfg = props.get("authConfig") if isinstance(props.get("authConfig"), dict) else {}
            net_cfg = props.get("network") if isinstance(props.get("network"), dict) else {}
            data_stores.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "store_type": "postgresql_flexible",
                    "sku": str((r.get("sku") or {}).get("name") or ""),
                    "version": str(props.get("version") or ""),
                    "public_network_access": str(
                        net_cfg.get("publicNetworkAccess") or props.get("publicNetworkAccess") or "Enabled"
                    ),
                    "entra_auth_enabled": str(auth_cfg.get("activeDirectoryAuth") or "").lower() == "enabled",
                    "local_auth_disabled": str(auth_cfg.get("passwordAuth") or "").lower() == "disabled",
                    "state": str(props.get("state") or ""),
                    "tags": tags,
                }
            )

        elif rtype == "microsoft.documentdb/databaseaccounts":
            disable_local = bool(props.get("disableLocalAuth", False))
            api_props = props.get("apiProperties") if isinstance(props.get("apiProperties"), dict) else {}
            data_stores.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "store_type": "cosmosdb",
                    "sku": str(props.get("databaseAccountOfferType") or ""),
                    "version": str(api_props.get("serverVersion") or kind_val or ""),
                    "public_network_access": str(props.get("publicNetworkAccess") or "Enabled"),
                    # Cosmos DB has Entra (RBAC) auth always; key auth is what disableLocalAuth turns off.
                    "entra_auth_enabled": True,
                    "local_auth_disabled": disable_local,
                    "tags": tags,
                }
            )

        elif rtype in ("microsoft.eventgrid/systemtopics", "microsoft.eventgrid/topics"):
            event_grid_topics.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "topic_kind": "system_topic" if rtype.endswith("/systemtopics") else "topic",
                    "source": str(props.get("source") or ""),
                    "topic_type": str(props.get("topicType") or ""),
                    "public_network_access": str(props.get("publicNetworkAccess") or "Enabled"),
                    "disable_local_auth": bool(props.get("disableLocalAuth", False)),
                    "tags": tags,
                }
            )

        elif rtype == "microsoft.network/azurefirewalls":
            azure_firewalls.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "sku": str((props.get("sku") or {}).get("tier") or ""),
                    "threat_intel_mode": str(props.get("threatIntelMode") or ""),
                    "firewall_policy_id": str((props.get("firewallPolicy") or {}).get("id") or ""),
                    "dns_proxy_enabled": azure_dns_logs.extract_firewall_dns_proxy_flag(props),
                    "tags": tags,
                }
            )

        elif rtype == "microsoft.network/applicationgateways":
            application_gateways.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "sku": str((props.get("sku") or {}).get("tier") or ""),
                    "waf_enabled": bool(props.get("webApplicationFirewallConfiguration") or props.get("firewallPolicy")),
                    "http_listeners_count": len(props.get("httpListeners") or []),
                    "tags": tags,
                }
            )

        elif rtype == "microsoft.network/privatednszones":
            private_dns_zones.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "resource_group": rg_name,
                    "number_of_record_sets": int(props.get("numberOfRecordSets") or 0),
                    "tags": tags,
                }
            )

        elif rtype == "microsoft.network/dnsresolvers":
            dns_resolvers.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "vnet_id": str((props.get("virtualNetwork") or {}).get("id") or ""),
                    "tags": tags,
                }
            )

        elif rtype in azure_dns_logs.DNS_RESOLVER_RESOURCE_TYPES:
            dns_policy_rg_rows.append(r)

        elif rtype == "microsoft.network/networkinterfaces":
            nic_ips: list[str] = []
            nic_subnets: list[str] = []
            for ip_cfg in props.get("ipConfigurations") or []:
                if not isinstance(ip_cfg, dict):
                    continue
                raw_ip_props = ip_cfg.get("properties")
                ip_props: dict[str, Any] = raw_ip_props if isinstance(raw_ip_props, dict) else {}
                priv_ip = str(ip_props.get("privateIPAddress") or "").strip()
                if priv_ip:
                    nic_ips.append(priv_ip)
                s_id = str((ip_props.get("subnet") or {}).get("id") or "").strip()
                if s_id:
                    nic_subnets.append(s_id)
            network_interfaces.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "virtual_machine_id": str((props.get("virtualMachine") or {}).get("id") or ""),
                    "private_ips": _unique_strs(nic_ips),
                    "subnet_ids": _unique_strs(nic_subnets),
                    "tags": tags,
                }
            )

        elif rtype == "microsoft.purview/accounts":
            endpoints = props.get("endpoints") if isinstance(props.get("endpoints"), dict) else {}
            purview_accounts.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "resource_group": rg_name,
                    "location": r.get("location", ""),
                    "public_network_access": str(props.get("publicNetworkAccess") or "Enabled"),
                    "endpoints": {str(k): str(v) for k, v in endpoints.items() if v},
                    "tags": tags,
                    "note": "Control-plane Purview metadata via ARM Reader; DSPM for AI data-plane requires Purview Data Reader.",
                }
            )

        elif rtype == "microsoft.botservice/botservices":
            bot_services.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "kind": kind_val,
                    "resource_group": rg_name,
                    "location": r.get("location", ""),
                    "sku": str((r.get("sku") or {}).get("name") or ""),
                    "endpoint": str(props.get("endpoint") or ""),
                    "msa_app_id": str(props.get("msaAppId") or ""),
                    "msa_app_type": str(props.get("msaAppType") or ""),
                    "disable_local_auth": bool(props.get("disableLocalAuth", False)),
                    "public_network_access": str(props.get("publicNetworkAccess") or "Enabled"),
                    "app_insights_key_configured": bool(
                        props.get("developerAppInsightKey") or props.get("developerAppInsightsApplicationId")
                    ),
                    "channels": [],
                    "principal_id": principal_id,
                    "roles": role_by_principal.get(principal_id, []),
                    "tags": tags,
                    "created_at": created_at,
                    "updated_at": updated_at,
                    "created_by": created_by,
                }
            )

        elif rtype == "microsoft.logic/workflows":
            ai_refs = _scan_logic_app_ai_refs(props)
            logic_apps.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "resource_group": rg_name,
                    "location": r.get("location", ""),
                    "state": str(props.get("state") or ""),
                    "access_endpoint": str(props.get("accessEndpoint") or ""),
                    "ai_references": ai_refs,
                    "references_ai": bool(ai_refs),
                    "principal_id": principal_id,
                    "roles": role_by_principal.get(principal_id, []),
                    "tags": tags,
                    "created_at": created_at,
                    "updated_at": updated_at,
                    "created_by": created_by,
                }
            )

        elif rtype == "microsoft.databricks/workspaces":
            db_params = props.get("parameters") if isinstance(props.get("parameters"), dict) else {}
            no_pub_ip = bool(((db_params.get("enableNoPublicIp") or {}).get("value")) if isinstance(db_params.get("enableNoPublicIp"), dict) else False)
            req_nsg = str(props.get("requiredNsgRules") or "")
            databricks_workspaces.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "resource_group": rg_name,
                    "location": r.get("location", ""),
                    "sku": str((r.get("sku") or {}).get("name") or ""),
                    "workspace_url": str(props.get("workspaceUrl") or ""),
                    "public_network_access": str(props.get("publicNetworkAccess") or "Enabled"),
                    "enable_no_public_ip": no_pub_ip,
                    "required_nsg_rules": req_nsg,
                    "managed_resource_group_id": str(props.get("managedResourceGroupId") or ""),
                    "tags": tags,
                    "created_at": created_at,
                    "updated_at": updated_at,
                    "created_by": created_by,
                }
            )

        elif rtype == "microsoft.synapse/workspaces":
            conn_eps = props.get("connectivityEndpoints") if isinstance(props.get("connectivityEndpoints"), dict) else {}
            synapse_workspaces.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "resource_group": rg_name,
                    "location": r.get("location", ""),
                    "connectivity_endpoints": {str(k): str(v) for k, v in conn_eps.items() if v},
                    "managed_virtual_network": str(props.get("managedVirtualNetwork") or ""),
                    "public_network_access": str(props.get("publicNetworkAccess") or "Enabled"),
                    "principal_id": principal_id,
                    "roles": role_by_principal.get(principal_id, []),
                    "tags": tags,
                    "created_at": created_at,
                    "updated_at": updated_at,
                    "created_by": created_by,
                }
            )

        elif rtype == "microsoft.containerinstance/containergroups":
            aci_images: list[str] = []
            aci_envs: list[str] = []
            aci_inline_secrets: list[str] = []
            aci_ai_envs: list[str] = []
            for ctr in props.get("containers") or []:
                if not isinstance(ctr, dict):
                    continue
                img = str((ctr.get("properties") or ctr).get("image") or "")
                if img:
                    aci_images.append(img)
                env_list = (ctr.get("properties") or ctr).get("environmentVariables") or []
                for ev in env_list:
                    if not isinstance(ev, dict):
                        continue
                    ev_name = str(ev.get("name") or "").strip()
                    if not ev_name:
                        continue
                    aci_envs.append(ev_name)
                    if SECRET_ENV_NAME_PATTERN.search(ev_name) and not ev.get("secureValue") is None:
                        aci_inline_secrets.append(ev_name)
                    elif SECRET_ENV_NAME_PATTERN.search(ev_name) and ev.get("value") is not None:
                        aci_inline_secrets.append(ev_name)
                    if AI_ENV_HINT_PATTERN.search(ev_name):
                        aci_ai_envs.append(ev_name)
            ip_obj = props.get("ipAddress") if isinstance(props.get("ipAddress"), dict) else {}
            ip_type = str(ip_obj.get("type") or "")
            subnet_ids = [
                str(s.get("id") or "")
                for s in (props.get("subnetIds") or [])
                if isinstance(s, dict) and s.get("id")
            ]
            aci_entry = {
                "id": rid,
                "name": r["name"],
                "type": rtype,
                "resource_group": rg_name,
                "location": r.get("location", ""),
                "container_images": _unique_strs(aci_images),
                "env_var_names": _unique_strs(aci_envs),
                "inline_secret_env_names": _unique_strs(aci_inline_secrets),
                "ai_env_hints": _unique_strs(aci_ai_envs),
                "ip_type": ip_type,
                "ip_address": str(ip_obj.get("ip") or ""),
                "subnet_ids": subnet_ids,
                "principal_id": principal_id,
                "roles": role_by_principal.get(principal_id, []),
                "tags": tags,
                "created_at": created_at,
                "updated_at": updated_at,
                "created_by": created_by,
            }
            container_instances.append(aci_entry)
            compute_apps.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "kind": kind_val or "containerinstance",
                    "is_function_app": False,
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "fqdn": str(ip_obj.get("fqdn") or ip_obj.get("ip") or ""),
                    "tags": tags,
                    "principal_id": principal_id,
                    "roles": role_by_principal.get(principal_id, []),
                    "env_var_names": aci_entry["env_var_names"],
                    "secret_ref_env_names": [],
                    "inline_secret_env_names": aci_entry["inline_secret_env_names"],
                    "container_images": aci_entry["container_images"],
                    "has_app_insights_env": "APPLICATIONINSIGHTS_CONNECTION_STRING" in aci_entry["env_var_names"],
                    "ingress_external": ip_type.lower() == "public" if ip_type else None,
                    "vnet_subnet_id": subnet_ids[0] if subnet_ids else "",
                    "provisioning_state": str(props.get("provisioningState") or ""),
                    "runtime_stack": aci_entry["container_images"][0] if aci_entry["container_images"] else "",
                    "function_names": [],
                    "easy_auth_enabled": None,
                    "easy_auth_unauthenticated_action": "",
                    "appsettings_blocked_for_reader": False,
                    "created_at": created_at,
                    "updated_at": updated_at,
                    "created_by": created_by,
                }
            )

    # Attach NIC private IPs and subnets onto matching VMs in compute_apps.
    if network_interfaces:
        nic_by_id = {str(n.get("id") or "").lower(): n for n in network_interfaces if n.get("id")}
        nic_by_vm: dict[str, list[dict[str, Any]]] = {}
        for nic in network_interfaces:
            vm_ref = str(nic.get("virtual_machine_id") or "").lower()
            if vm_ref:
                nic_by_vm.setdefault(vm_ref, []).append(nic)
        for app in compute_apps:
            if app.get("type") != "microsoft.compute/virtualmachines":
                continue
            matched_nics = list(nic_by_vm.get(str(app.get("id") or "").lower(), []))
            for nid in app.get("nic_ids") or []:
                found = nic_by_id.get(str(nid).lower())
                if found and found not in matched_nics:
                    matched_nics.append(found)
            app["private_ips"] = _unique_strs(
                [ip for nic in matched_nics for ip in (nic.get("private_ips") or [])]
            )
            if not app.get("vnet_subnet_id"):
                for nic in matched_nics:
                    if nic.get("subnet_ids"):
                        app["vnet_subnet_id"] = str(nic["subnet_ids"][0])
                        break

    # ---- Stage 1b: ARM REST enrichment (parallel, per-subscription, telemetry on every call) ----
    discovered_subs = _unique_strs(
        [*sub_ids, *(_parse_sub_id(str(r.get("id") or ""), "") for r in rows)]
    ) or [cfg.subscription_id]
    rest = AzureRestClient(arm_token) if arm_token else None
    ctx = enr.EnrichContext(
        rest=rest,
        cred=cred,
        subscription_ids=discovered_subs,
        telemetry=collector_telemetry,
        errors=collector_errors,
    )
    try:
        # Independent collectors run concurrently; each one already parallelizes per resource.
        with ThreadPoolExecutor(max_workers=6) as pool:
            f_diag = pool.submit(
                enr.enrich_diagnostic_settings,
                ctx,
                [
                    *ai_accounts,
                    *ml_workspaces,
                    *apim_gateways,
                    *container_registries,
                    *key_vaults,
                    *storage_accounts,
                    *data_stores,
                    *search_services,
                    *compute_apps,
                    *purview_accounts,
                    *bot_services,
                    *logic_apps,
                    *databricks_workspaces,
                    *synapse_workspaces,
                ],
            ) if arm_token else None
            f_agents = pool.submit(enr.enrich_foundry_projects_and_agents, ctx, ai_accounts, foundry_projects)
            f_aml = pool.submit(enr.enrich_aml_workspaces, ctx, ml_workspaces)
            f_apim = pool.submit(enr.enrich_apim_gateways, ctx, apim_gateways, get_external_ai_domains())
            f_web = pool.submit(enr.enrich_web_sites, ctx, compute_apps)
            f_policy = pool.submit(enr.collect_policy_compliance, ctx)
            f_activity = pool.submit(enr.collect_arm_activity_log, ctx)
            f_pricing = pool.submit(enr.collect_defender_pricings, ctx, defender_pricings)
            f_alerts = pool.submit(enr.collect_defender_alerts, ctx)
            f_cost = pool.submit(enr.collect_cost_management, ctx)
            f_bots = pool.submit(_enrich_bot_services, ctx, bot_services)
            has_dns_network_surface = bool(
                vnets
                or dns_resolvers
                or private_dns_zones
                or azure_firewalls
                or dns_policy_rg_rows
                or scope_mode != "rg"
            )
            f_dns_pol = (
                pool.submit(
                    azure_dns_logs.discover_dns_resolver_policies,
                    rest_client=ctx.rest,
                    mon_client=mon_clients.get(cfg.subscription_id) if not arm_token else None,
                    subscription_ids=discovered_subs,
                    resource_group=cfg.resource_group if scope_mode == "rg" else "",
                    vnets=vnets,
                    pre_fetched_rg_rows=dns_policy_rg_rows,
                    telemetry_out=collector_telemetry,
                    collector_errors=collector_errors,
                )
                if has_dns_network_surface
                else None
            )
            f_fw_dns = pool.submit(
                azure_dns_logs.enrich_azure_firewall_dns_logging,
                azure_firewalls,
                rest_client=ctx.rest,
                mon_client=mon_clients.get(cfg.subscription_id) if not arm_token else None,
                telemetry_out=collector_telemetry,
                collector_errors=collector_errors,
            )
            foundry_agents = f_agents.result()
            # Connections need the merged Foundry project list.
            f_conns = pool.submit(enr.collect_ai_connections, ctx, ai_accounts, foundry_projects, ml_workspaces)
            aml = f_aml.result()
            f_apim.result()
            # Policies read the API list the APIM enricher just built.
            f_apim_pol = pool.submit(_apply_apim_policies, ctx, apim_gateways)
            f_web.result()
            # ACR reads container_images, which the web-sites enricher may append to.
            enr.enrich_container_registries(ctx, container_registries, compute_apps, AI_PACKAGE_HINTS)
            policy_compliance = f_policy.result()
            arm_activity_events = f_activity.result()
            defender_pricings = f_pricing.result()
            defender_alerts = f_alerts.result()
            cost_management = f_cost.result()
            ai_connections = f_conns.result()
            f_bots.result()
            f_apim_pol.result()
            dns_policy_result = (
                f_dns_pol.result()
                if f_dns_pol is not None
                else {"policies": [], "domain_lists": [], "discovery_source": "none"}
            )
            f_fw_dns.result()
            if f_diag is not None:
                f_diag.result()
        # Opt-in collectors needing roles above Reader (each is off unless its env flag is set).
        entra_identity = azure_optional.collect_entra_identity_posture(
            cred, cfg.tenant_id, collector_telemetry, collector_errors=collector_errors
        )
        power_platform_posture = power_platform.collect_power_platform_posture(
            cred,
            cfg.tenant_id,
            collector_telemetry,
            entra_identity=entra_identity,
            collector_errors=collector_errors,
        )
        acr_sbom = azure_optional.collect_acr_sbom_inspection(
            cred, cfg.tenant_id, container_registries, collector_telemetry, collector_errors=collector_errors
        )
        aks_gpu = azure_optional.collect_aks_gpu_workloads(aks_clusters, collector_telemetry)
        purview_ai_posture = purview_ai.collect_purview_ai_posture(
            cred, cfg.tenant_id, purview_accounts, collector_telemetry, collector_errors=collector_errors
        )
    finally:
        if rest is not None:
            rest.close()

    compute_by_id = {str(c.get("id") or "").lower(): c for c in compute_apps}
    for ci in container_instances:
        twin = compute_by_id.get(str(ci.get("id") or "").lower(), {})
        ci["diagnostic_settings_enabled"] = bool(twin.get("diagnostic_settings_enabled", False))
        ci["diagnostic_workspace_ids"] = list(twin.get("diagnostic_workspace_ids") or [])
    # Compute consumers read diagnostic_destinations; the enricher writes diagnostic_workspace_ids.
    for app in (*compute_apps, *container_instances):
        app.setdefault("diagnostic_destinations", list(app.get("diagnostic_workspace_ids") or []))

    # Merge REST-listed AML online endpoints into the Resource Graph ones (one canonical list).
    ep_by_id = {str(e["id"]).lower(): e for e in ml_endpoints}
    for ep in aml["online_endpoints"]:
        existing = ep_by_id.get(str(ep["id"]).lower())
        if existing is not None:
            existing.update({k: v for k, v in ep.items() if k in ("deployments", "data_collection_enabled", "workspace_name")})
        else:
            ml_endpoints.append(
                {
                    **ep,
                    "type": "microsoft.machinelearningservices/workspaces/onlineendpoints",
                    "parent_workspace": ep.get("workspace_name", ""),
                    "resource_group": _parse_rg(str(ep["id"])),
                    "location": "",
                    "principal_id": "",
                    "roles": [],
                    "traffic": {},
                    "tags": {},
                }
            )

    # Diagnostic settings may route to workspaces outside the ARG scope (e.g. a central
    # RG); keep their ARM ids so Stage 2/3 can report them even without a customer_id.
    known_ws_ids = {w["id"].lower() for w in workspaces}
    external_diag_ws = _unique_strs(
        [
            ws_id
            for acct in ai_accounts
            for ws_id in acct.get("diagnostic_workspace_ids") or []
            if ws_id.lower() not in known_ws_ids
        ]
    )

    policy_by_rid = enr.policy_state_by_resource(policy_compliance)
    for group in (ai_accounts, compute_apps, ml_workspaces, ml_endpoints, foundry_projects, search_services, apim_gateways):
        for item in group:
            item["policy_compliance_state"] = policy_by_rid.get(str(item.get("id") or "").lower(), "Unknown")

    return {
        "subscription_ids": discovered_subs,
        "foundry_agents": foundry_agents,
        "entra_identity": entra_identity,
        "power_platform": power_platform_posture,
        "acr_sbom": acr_sbom,
        "aks_gpu": aks_gpu,
        "purview_ai": purview_ai_posture,
        "foundry_dataplane_opt_in": enr.is_foundry_dataplane_enabled(),
        "ml_registries": ml_registries,
        "ml_batch_endpoints": aml["batch_endpoints"],
        "ml_models": aml["models"],
        "ml_jobs": aml["jobs"],
        "ml_model_monitors": aml["model_monitors"],
        "azure_firewalls": azure_firewalls,
        "application_gateways": application_gateways,
        "private_dns_zones": private_dns_zones,
        "dns_resolvers": dns_resolvers,
        "dns_resolver_policies": dns_policy_result["policies"],
        "dns_resolver_domain_lists": dns_policy_result["domain_lists"],
        "network_interfaces": network_interfaces,
        "dns_posture_gaps": azure_dns_logs.detect_dns_posture_gaps(
            {
                "vnets": vnets,
                "compute_apps": compute_apps,
                "ai_accounts": ai_accounts,
                "ml_workspaces": ml_workspaces,
                "container_instances": container_instances,
                "network_interfaces": network_interfaces,
                "private_endpoints": private_endpoints,
                "dns_resolver_policies": dns_policy_result["policies"],
                "azure_firewalls": azure_firewalls,
            }
        ),
        "key_vaults": key_vaults,
        "data_stores": data_stores,
        "event_grid_topics": event_grid_topics,
        "ai_connections": ai_connections,
        "policy_compliance": policy_compliance,
        "arm_activity_events": arm_activity_events,
        "network_change_events": enr.extract_network_change_events(arm_activity_events),
        "defender_alerts": defender_alerts,
        "cost_management": cost_management,
        "collector_errors": collector_errors,
        "collector_telemetry": collector_telemetry,
        "external_diagnostic_workspace_ids": external_diag_ws,
        "storage_accounts": storage_accounts,
        "app_insights_components": app_insights_components,
        "ai_accounts": ai_accounts,
        "foundry_projects": foundry_projects,
        "compute_apps": compute_apps,
        "workspaces": workspaces,
        "flow_logs": flow_logs,
        "vnets": vnets,
        "nsgs": nsgs,
        "ml_workspaces": ml_workspaces,
        "ml_endpoints": ml_endpoints,
        # REST-listed AML online endpoints only (ml_endpoints is the merged canonical list).
        "ml_online_endpoints": aml["online_endpoints"],
        "search_services": search_services,
        "apim_gateways": apim_gateways,
        "aks_clusters": aks_clusters,
        "container_registries": container_registries,
        "private_endpoints": private_endpoints,
        "defender_pricings": defender_pricings,
        "purview_accounts": purview_accounts,
        "bot_services": bot_services,
        "logic_apps": logic_apps,
        "databricks_workspaces": databricks_workspaces,
        "synapse_workspaces": synapse_workspaces,
        "container_instances": container_instances,
    }
