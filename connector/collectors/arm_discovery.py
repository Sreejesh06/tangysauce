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
from typing import Any

from azure.mgmt.authorization import AuthorizationManagementClient
from azure.mgmt.cognitiveservices import CognitiveServicesManagementClient
from azure.mgmt.monitor import MonitorManagementClient
from azure.mgmt.resourcegraph.models import QueryRequest, QueryRequestOptions

from collectors import azure_enrichers as enr
from collectors import azure_optional
from collectors.azure_rest import ARM_SCOPE, RESOURCE_GRAPH_API_VERSION, AzureRestClient, get_bearer_token
# REST client at a current GA api-version; same .resources(QueryRequest) interface as the SDK,
# whose query operation hardcodes 2021-03-01.
from collectors.azure_rest import ResourceGraphRestClient as ResourceGraphClient
from collectors.telemetry import record_telemetry
from config import ConnectorConfig
from models import RoleAssignmentInfo
from registry import (
    AI_PACKAGE_HINTS,
    COGNITIVE_SERVICE_KIND_MAP,
    DISCOVERED_ARM_RESOURCE_TYPES,
    DISCOVERED_SECURITY_RESOURCE_TYPES,
    KNOWN_ROLE_NAMES,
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
    key_vaults: list[dict[str, Any]] = []
    data_stores: list[dict[str, Any]] = []
    event_grid_topics: list[dict[str, Any]] = []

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
            foundry_agents = f_agents.result()
            # Connections need the merged Foundry project list.
            f_conns = pool.submit(enr.collect_ai_connections, ctx, ai_accounts, foundry_projects, ml_workspaces)
            aml = f_aml.result()
            f_apim.result()
            f_web.result()
            # ACR reads container_images, which the web-sites enricher may append to.
            enr.enrich_container_registries(ctx, container_registries, compute_apps, AI_PACKAGE_HINTS)
            policy_compliance = f_policy.result()
            arm_activity_events = f_activity.result()
            defender_pricings = f_pricing.result()
            defender_alerts = f_alerts.result()
            cost_management = f_cost.result()
            ai_connections = f_conns.result()
            if f_diag is not None:
                f_diag.result()
        # Opt-in collectors needing roles above Reader (each is off unless its env flag is set).
        entra_identity = azure_optional.collect_entra_identity_posture(
            cred, cfg.tenant_id, collector_telemetry, collector_errors=collector_errors
        )
        acr_sbom = azure_optional.collect_acr_sbom_inspection(
            cred, cfg.tenant_id, container_registries, collector_telemetry, collector_errors=collector_errors
        )
        aks_gpu = azure_optional.collect_aks_gpu_workloads(aks_clusters, collector_telemetry)
    finally:
        if rest is not None:
            rest.close()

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
        "acr_sbom": acr_sbom,
        "aks_gpu": aks_gpu,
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
        "search_services": search_services,
        "apim_gateways": apim_gateways,
        "aks_clusters": aks_clusters,
        "container_registries": container_registries,
        "private_endpoints": private_endpoints,
        "defender_pricings": defender_pricings,
    }
