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

from datetime import datetime, timedelta, timezone
import re
import time
from typing import Any
from urllib.parse import quote

from azure.mgmt.authorization import AuthorizationManagementClient
from azure.mgmt.cognitiveservices import CognitiveServicesManagementClient
from azure.mgmt.monitor import MonitorManagementClient
from azure.mgmt.resourcegraph import ResourceGraphClient
from azure.mgmt.resourcegraph.models import QueryRequest, QueryRequestOptions

from collectors.azure_optional import (
    collect_acr_sbom_inspection,
    collect_aks_gpu_workloads,
    collect_entra_identity_posture,
)
from collectors.azure_rest import (
    ARM_SCOPE,
    AzureRestError,
    FOUNDRY_DATAPLANE_SCOPE,
    arm_get_json,
    arm_get_paginated,
    arm_post_json,
    get_bearer_token,
)
from config import ConnectorConfig, is_cost_management_enabled, is_foundry_dataplane_enabled
from models import RoleAssignmentInfo
from registry import (
    AI_ENV_HINT_PATTERN,
    AI_PACKAGE_HINTS,
    COGNITIVE_SERVICE_KIND_MAP,
    DISCOVERED_ARM_RESOURCE_TYPES,
    KNOWN_ROLE_NAMES,
    NATIVE_AZURE_AI_KQL_TOKENS,
    PRIVILEGED_ROLES,
    SECRET_ENV_NAME_PATTERN,
    format_kql_string_list,
    get_external_ai_domains,
)

ARM_BASE = "https://management.azure.com"
ACTIVITY_TRACKED_PROVIDERS = {
    "MICROSOFT.COGNITIVESERVICES",
    "MICROSOFT.MACHINELEARNINGSERVICES",
    "MICROSOFT.APP",
    "MICROSOFT.WEB",
    "MICROSOFT.NETWORK",
    "MICROSOFT.APIMANAGEMENT",
    "MICROSOFT.SEARCH",
    "MICROSOFT.AUTHORIZATION",
    "MICROSOFT.POLICYINSIGHTS",
    "MICROSOFT.CONTAINERREGISTRY",
    "MICROSOFT.PURVIEW",
    "MICROSOFT.BOTSERVICE",
    "MICROSOFT.LOGIC",
    "MICROSOFT.DATABRICKS",
    "MICROSOFT.SYNAPSE",
    "MICROSOFT.CONTAINERINSTANCE",
}


def _parse_rg(resource_id: str) -> str:
    m = re.search(r"/resourceGroups/([^/]+)", resource_id, re.IGNORECASE)
    return m.group(1) if m else ""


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


def _is_expected_404(exc: Exception) -> bool:
    status_code = getattr(exc, "status_code", None)
    if status_code == 404:
        return True
    msg = str(exc).lower()
    return "http 404" in msg or "(404)" in msg or "resourcenotfound" in msg


def _record_telemetry(
    telemetry_out: list[dict[str, Any]] | None,
    *,
    stage: str,
    collector: str,
    api_or_table: str,
    api_version: str,
    status: str,
    start_ts: float,
    row_count: int = 0,
    note: str = "",
) -> None:
    if telemetry_out is None:
        return
    telemetry_out.append(
        {
            "stage": stage,
            "collector": collector,
            "api_or_table": api_or_table,
            "api_version": api_version,
            "status": status,
            "duration_ms": round(max(0.0, (time.perf_counter() - start_ts) * 1000.0), 2),
            "row_count": int(row_count),
            "note": note[:240],
        }
    )


def _list_diagnostics_safe(
    mon_client: MonitorManagementClient,
    resource_id: str,
    collector_errors: list[dict[str, str]] | None = None,
    collector_name: str = "diagnostic_settings",
) -> tuple[bool, list[str]]:
    try:
        diags = list(mon_client.diagnostic_settings.list(resource_id))
        ws_ids = _unique_strs(
            [
                str(
                    getattr(d, "workspace_id", None)
                    or (d.get("workspace_id") if isinstance(d, dict) else "")
                    or ""
                )
                for d in diags
            ]
        )
        return len(diags) > 0, ws_ids
    except Exception as exc:
        if collector_errors is not None:
            _record_collector_error(collector_errors, collector_name, resource_id, exc)
        return False, []


def _record_collector_error(
    collector_errors: list[dict[str, str]],
    collector: str,
    resource_id: str,
    exc: Exception,
) -> None:
    if _is_expected_404(exc):
        return
    collector_errors.append(
        {
            "collector": collector,
            "resource_id": resource_id,
            "error": str(exc)[:240],
        }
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


def _rule_addr_is_internet(rule_props: dict[str, Any], field_base: str) -> bool:
    values: list[str] = []
    singular = rule_props.get(field_base)
    plural = rule_props.get(f"{field_base}es")
    if singular:
        values.append(str(singular))
    if isinstance(plural, list):
        values.extend(str(v) for v in plural if v)
    internet_tokens = {"*", "0.0.0.0/0", "::/0", "internet", "any"}
    return any(v.strip().lower() in internet_tokens for v in values)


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
        if "-" in spec:
            parts = spec.split("-", 1)
            try:
                if int(parts[0]) <= target_port <= int(parts[1]):
                    return True
            except ValueError:
                continue
        else:
            try:
                if int(spec) == target_port:
                    return True
            except ValueError:
                continue
    return False


def _analyze_nsg_rules(props: dict[str, Any]) -> dict[str, Any]:
    """Evaluate NSG custom + default rules for open inbound ports and outbound 443 posture."""
    custom_rules = props.get("securityRules") if isinstance(props.get("securityRules"), list) else []
    default_rules = props.get("defaultSecurityRules") if isinstance(props.get("defaultSecurityRules"), list) else []

    combined: list[tuple[int, bool, dict[str, Any]]] = []
    for is_custom, rule_list in ((True, custom_rules), (False, default_rules)):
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
            if is_custom and access == "deny":
                rname = str(rule.get("name") or "")
                if rname:
                    custom_outbound_deny_rules.append(rname)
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


def _enrich_web_sites(
    arm_token: str | None,
    compute_apps: list[dict[str, Any]],
    collector_errors: list[dict[str, str]],
    telemetry_out: list[dict[str, Any]],
) -> None:
    """Enrich App Service / Function Apps via Reader-allowed ARM endpoints."""
    web_apps = [app for app in compute_apps if app.get("type") == "microsoft.web/sites"]
    for app in compute_apps:
        app.setdefault("runtime_stack", "")
        app.setdefault("function_names", [])
        app.setdefault("easy_auth_enabled", None)
        app.setdefault("easy_auth_unauthenticated_action", "")
        app.setdefault("diagnostic_settings_enabled", False)
        app.setdefault("diagnostic_destinations", [])
        is_web = app.get("type") == "microsoft.web/sites"
        app["appsettings_blocked_for_reader"] = is_web
        if is_web:
            # POST .../config/appsettings/list requires Microsoft.Web/sites/config/list/Action (above Reader).
            app["appsettings_reader_note"] = (
                "POST .../config/appsettings/list blocked under Reader RBAC; "
                "using GET config/web, functions, and authsettingsV2 instead."
            )

    if not arm_token or not web_apps:
        _record_telemetry(
            telemetry_out,
            stage="control_plane",
            collector="web_sites_enrichment",
            api_or_table="Microsoft.Web/sites/config/web",
            api_version="2023-12-01",
            status="skipped" if not web_apps else "skipped",
            start_ts=time.perf_counter(),
            row_count=0,
            note="No web/function apps or no ARM token",
        )
        return

    t0 = time.perf_counter()
    enriched_count = 0
    for app in web_apps:
        rid = str(app.get("id") or "")
        if not rid:
            continue
        try:
            cfg_payload = arm_get_json(f"{ARM_BASE}{rid}/config/web?api-version=2023-12-01", arm_token)
            cprops = cfg_payload.get("properties") if isinstance(cfg_payload.get("properties"), dict) else cfg_payload
            linux_fx = str(cprops.get("linuxFxVersion") or "")
            win_fx = str(cprops.get("windowsFxVersion") or "")
            stack_parts = [
                linux_fx,
                win_fx,
                f"python:{cprops['pythonVersion']}" if cprops.get("pythonVersion") else "",
                f"node:{cprops['nodeVersion']}" if cprops.get("nodeVersion") else "",
                f"dotnet:{cprops['netFrameworkVersion']}" if cprops.get("netFrameworkVersion") and not linux_fx else "",
                f"java:{cprops['javaVersion']}" if cprops.get("javaVersion") else "",
            ]
            stack = next((p for p in stack_parts if p), "")
            if stack:
                app["runtime_stack"] = stack
            if linux_fx and linux_fx not in app.get("container_images", []):
                app.setdefault("container_images", []).append(linux_fx)
            enriched_count += 1
        except Exception as exc:
            _record_collector_error(collector_errors, "web_site_config", rid, exc)

        if app.get("is_function_app"):
            try:
                fn_items = arm_get_paginated(
                    f"{ARM_BASE}{rid}/functions?api-version=2023-12-01",
                    arm_token,
                    max_pages=2,
                )
                fn_names = [
                    str(fn.get("name") or "").rsplit("/", 1)[-1]
                    for fn in fn_items
                    if fn.get("name")
                ]
                app["function_names"] = _unique_strs(fn_names)
            except Exception as exc:
                _record_collector_error(collector_errors, "web_site_functions", rid, exc)

        try:
            auth_payload = arm_get_json(f"{ARM_BASE}{rid}/authsettingsV2?api-version=2023-12-01", arm_token)
            aprops = auth_payload.get("properties") if isinstance(auth_payload.get("properties"), dict) else auth_payload
            platform = aprops.get("platform") if isinstance(aprops.get("platform"), dict) else {}
            global_val = aprops.get("globalValidation") if isinstance(aprops.get("globalValidation"), dict) else {}
            if "enabled" in platform:
                app["easy_auth_enabled"] = bool(platform.get("enabled"))
            app["easy_auth_unauthenticated_action"] = str(global_val.get("unauthenticatedClientAction") or "")
        except Exception as exc:
            _record_collector_error(collector_errors, "web_site_authsettings", rid, exc)

    _record_telemetry(
        telemetry_out,
        stage="control_plane",
        collector="web_sites_enrichment",
        api_or_table="Microsoft.Web/sites/config/web+functions+authsettingsV2",
        api_version="2023-12-01",
        status="ok" if enriched_count else "empty",
        start_ts=t0,
        row_count=enriched_count,
        note=f"web_apps={len(web_apps)}",
    )


def _enrich_ai_connections(
    arm_token: str | None,
    ai_accounts: list[dict[str, Any]],
    foundry_projects: list[dict[str, Any]],
    ml_workspaces: list[dict[str, Any]],
    collector_errors: list[dict[str, str]],
    telemetry_out: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Collect AI Hub/Foundry/AML connection metadata (never secret values)."""
    connections: list[dict[str, Any]] = []
    if not arm_token:
        _record_telemetry(
            telemetry_out,
            stage="control_plane",
            collector="ai_connections",
            api_or_table="connections",
            api_version="2025-06-01",
            status="skipped",
            start_ts=time.perf_counter(),
            row_count=0,
            note="No ARM token available",
        )
        return connections

    t0 = time.perf_counter()
    targets: list[tuple[str, str, str]] = []
    for acct in ai_accounts:
        rid = str(acct.get("id") or "")
        kind = str(acct.get("kind") or "").lower()
        if rid and (acct.get("allow_project_management") or kind in ("aiservices", "foundry")):
            targets.append((rid, str(acct.get("name") or ""), "2025-06-01"))
    for proj in foundry_projects:
        rid = str(proj.get("id") or "")
        if rid:
            targets.append((rid, str(proj.get("name") or ""), "2025-06-01"))
    for ws in ml_workspaces:
        rid = str(ws.get("id") or "")
        if rid:
            targets.append((rid, str(ws.get("name") or ""), "2024-04-01"))

    seen_ids: set[str] = set()
    for parent_id, parent_name, api_ver in targets:
        url = f"{ARM_BASE}{parent_id}/connections?api-version={api_ver}"
        try:
            items = arm_get_paginated(url, arm_token, max_pages=2)
            for item in items:
                props = item.get("properties") if isinstance(item.get("properties"), dict) else {}
                conn_id = str(item.get("id") or f"{parent_id}/connections/{item.get('name', '')}")
                dedup_key = conn_id.lower()
                if dedup_key in seen_ids:
                    continue
                seen_ids.add(dedup_key)
                connections.append(
                    {
                        "id": conn_id,
                        "name": str(item.get("name") or conn_id.rsplit("/", 1)[-1]),
                        "parent_resource_id": parent_id,
                        "parent_name": parent_name,
                        "category": str(props.get("category") or ""),
                        "target": str(props.get("target") or ""),
                        "auth_type": str(props.get("authType") or ""),
                        "is_shared_to_all": bool(props.get("isSharedToAll", False)),
                    }
                )
        except Exception as exc:
            _record_collector_error(collector_errors, "ai_connections", parent_id, exc)

    _record_telemetry(
        telemetry_out,
        stage="control_plane",
        collector="ai_connections",
        api_or_table="connections",
        api_version="2025-06-01/2024-04-01",
        status="ok" if connections else "empty",
        start_ts=t0,
        row_count=len(connections),
        note=f"parents={len(targets)}",
    )
    return connections


def _parse_foundry_project_row(row: dict[str, Any]) -> dict[str, Any]:
    rid = str(row.get("id") or "")
    name = str(row.get("name") or rid.rsplit("/", 1)[-1])
    rg_name = str(row.get("resourceGroup") or _parse_rg(rid))
    props = row.get("properties") or {}
    endpoints = props.get("endpoints") if isinstance(props.get("endpoints"), dict) else {}
    endpoint = str(
        endpoints.get("AI Foundry API")
        or endpoints.get("OpenAI Language Model Instance API")
        or props.get("endpoint")
        or ""
    )
    account_name = ""
    account_id = ""
    m = re.search(
        r"(.*/providers/Microsoft\.CognitiveServices/accounts/([^/]+))/projects/",
        rid,
        re.IGNORECASE,
    )
    if m:
        account_id = m.group(1)
        account_name = m.group(2)
    short_name = name.rsplit("/", 1)[-1]
    created_at, updated_at, created_by = _extract_system_metadata(row)
    return {
        "id": rid,
        "name": short_name,
        "full_name": name,
        "account_name": account_name,
        "account_id": account_id,
        "location": str(row.get("location") or ""),
        "resource_group": rg_name,
        "endpoint": endpoint,
        "public_network_access": str(props.get("publicNetworkAccess") or "Enabled"),
        "provisioning_state": str(props.get("provisioningState") or ""),
        "tags": row.get("tags") or {},
        "created_at": created_at,
        "updated_at": updated_at,
        "created_by": created_by,
        "agents": [],
        "agent_discovery_status": "disabled_by_default",
        "agent_discovery_note": "",
    }


def _enrich_foundry_projects_and_agents(
    cred: Any,
    arm_token: str | None,
    ai_accounts: list[dict[str, Any]],
    foundry_projects: list[dict[str, Any]],
    collector_errors: list[dict[str, str]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
    """Merge ARM Foundry projects and optionally collect agents when opted in."""
    by_id = {p["id"].lower(): p for p in foundry_projects if p.get("id")}

    if arm_token:
        for acct in ai_accounts:
            acct_id = str(acct.get("id") or "")
            acct_kind = str(acct.get("kind") or "").lower()
            if not acct_id or acct_kind not in ("aiservices", "foundry"):
                continue
            url = f"{ARM_BASE}{acct_id}/projects?api-version=2025-06-01"
            try:
                items = arm_get_paginated(url, arm_token)
                for item in items:
                    item.setdefault("location", acct.get("location", ""))
                    item.setdefault("resourceGroup", acct.get("resource_group", ""))
                    parsed = _parse_foundry_project_row(item)
                    pid = parsed["id"].lower()
                    if pid and pid not in by_id:
                        by_id[pid] = parsed
            except AzureRestError as exc:
                if exc.status_code not in (400, 404):
                    _record_collector_error(collector_errors, "foundry_projects", acct_id, exc)
            except Exception as exc:
                _record_collector_error(collector_errors, "foundry_projects", acct_id, exc)

    projects = list(by_id.values())
    opt_in = is_foundry_dataplane_enabled()
    all_agents: list[dict[str, Any]] = []

    if not opt_in:
        note = (
            "Agent listing skipped under default Reader mode. Set "
            "CONNECTOR_ENABLE_FOUNDRY_DATAPLANE=1 when Foundry User or Agent Consumer role is granted."
        )
        for proj in projects:
            proj["agent_discovery_status"] = "disabled_by_default"
            proj["agent_discovery_note"] = note
        return projects, all_agents, False

    dp_token = get_bearer_token(cred, FOUNDRY_DATAPLANE_SCOPE)
    if not dp_token:
        for proj in projects:
            proj["agent_discovery_status"] = "rbac_required"
            proj["agent_discovery_note"] = (
                "Opt-in enabled but could not acquire https://ai.azure.com/.default token."
            )
        return projects, all_agents, True

    for proj in projects:
        ep = str(proj.get("endpoint") or "").rstrip("/")
        if not ep and proj.get("account_name") and proj.get("name"):
            ep = f"https://{proj['account_name']}.services.ai.azure.com/api/projects/{proj['name']}"
        if not ep:
            proj["agent_discovery_status"] = "error"
            proj["agent_discovery_note"] = "Missing Foundry project data-plane endpoint."
            continue

        raw_agents: list[dict[str, Any]] = []
        last_rest_err: AzureRestError | None = None
        for api_ver in ("v1", "2025-05-01"):
            agents_url = f"{ep}/agents?api-version={api_ver}"
            try:
                raw_agents = arm_get_paginated(agents_url, dp_token)
                last_rest_err = None
                break
            except AzureRestError as exc:
                last_rest_err = exc
                if exc.status_code in (400, 404) and api_ver == "v1":
                    continue
                break

        if last_rest_err is not None:
            if last_rest_err.status_code in (401, 403):
                proj["agent_discovery_status"] = "rbac_required"
                proj["agent_discovery_note"] = (
                    "Data-plane authorization denied (Reader lacks Foundry User / Agent Consumer)."
                )
            else:
                proj["agent_discovery_status"] = "error"
                proj["agent_discovery_note"] = str(last_rest_err)
            _record_collector_error(collector_errors, "foundry_agents", proj["id"], last_rest_err)
            continue

        try:
            clean_agents: list[dict[str, Any]] = []
            for ag in raw_agents:
                latest_ver = (ag.get("versions") or {}).get("latest") or {}
                defn = latest_ver.get("definition") if isinstance(latest_ver, dict) else {}
                if not isinstance(defn, dict) or not defn:
                    defn = ag

                tool_names = []
                for t in defn.get("tools") or ag.get("tools") or []:
                    if isinstance(t, dict):
                        t_type = str(t.get("type") or "")
                        flat_name = str(t.get("name") or "")
                        fn_name = str((t.get("function") or {}).get("name") or "")
                        tool_names.append(flat_name or fn_name or t_type)
                    elif isinstance(t, str):
                        tool_names.append(t)

                raw_instructions = str(defn.get("instructions") or ag.get("instructions") or "")
                inst_id = ag.get("instance_identity") or {}
                blueprint = ag.get("blueprint") or {}
                clean_ag: dict[str, Any] = {
                    "id": str(ag.get("id") or ag.get("agent_guid") or ag.get("name") or ""),
                    "name": str(ag.get("name") or ag.get("id") or ""),
                    "model": str(defn.get("model") or ag.get("model") or ""),
                    "kind": str(defn.get("kind") or ag.get("kind") or "prompt"),
                    "project_name": proj["name"],
                    "account_name": proj.get("account_name", ""),
                    "tools": _unique_strs(tool_names),
                    "instructions_length": len(raw_instructions),
                    "created_at": str(latest_ver.get("created_at") or ag.get("created_at") or ""),
                }
                if ag.get("agent_guid"):
                    clean_ag["agent_guid"] = str(ag["agent_guid"])
                if isinstance(inst_id, dict) and inst_id.get("principal_id"):
                    clean_ag["instance_identity_principal_id"] = str(inst_id["principal_id"])
                if isinstance(blueprint, dict) and blueprint.get("id"):
                    clean_ag["blueprint_id"] = str(blueprint["id"])

                clean_agents.append(clean_ag)
                all_agents.append(clean_ag)
            proj["agents"] = clean_agents
            proj["agent_discovery_status"] = "collected"
            proj["agent_discovery_note"] = f"Collected {len(clean_agents)} Foundry agent(s)."
        except Exception as exc:
            proj["agent_discovery_status"] = "error"
            proj["agent_discovery_note"] = str(exc)
            _record_collector_error(collector_errors, "foundry_agents", proj["id"], exc)

    return projects, all_agents, True


def _enrich_aml_workspaces(
    mon_client: MonitorManagementClient,
    arm_token: str | None,
    ml_workspaces: list[dict[str, Any]],
    collector_errors: list[dict[str, str]],
) -> dict[str, Any]:
    """Collect Reader-only diagnostics, endpoints, deployments, models, and jobs for AML workspaces."""
    online_endpoints: list[dict[str, Any]] = []
    batch_endpoints: list[dict[str, Any]] = []
    models: list[dict[str, Any]] = []
    jobs: list[dict[str, Any]] = []
    model_monitors: list[dict[str, Any]] = []

    for ws in ml_workspaces:
        rid = str(ws.get("id") or "")
        ws_name = str(ws.get("name") or "")
        diag_ok, diag_ws_ids = _list_diagnostics_safe(mon_client, rid)
        ws["diagnostic_settings_enabled"] = diag_ok
        ws["diagnostic_workspace_ids"] = diag_ws_ids
        ws.setdefault("online_endpoints", [])
        ws.setdefault("batch_endpoints", [])
        ws.setdefault("models", [])
        ws.setdefault("jobs", [])
        ws.setdefault("model_monitors", [])

        if not arm_token or not rid:
            continue

        # Online endpoints & deployments (including dataCollector check)
        try:
            eps = arm_get_paginated(f"{ARM_BASE}{rid}/onlineEndpoints?api-version=2024-04-01", arm_token)
            for ep in eps:
                ep_id = str(ep.get("id") or "")
                ep_name = str(ep.get("name") or "")
                ep_props = ep.get("properties") or {}
                deps_summary: list[dict[str, Any]] = []
                data_collection_on = False
                if ep_id:
                    try:
                        deps = arm_get_paginated(
                            f"{ARM_BASE}{ep_id}/deployments?api-version=2024-04-01",
                            arm_token,
                        )
                        for dep in deps:
                            d_props = dep.get("properties") or {}
                            dc = d_props.get("dataCollector") or {}
                            collections = dc.get("collections") if isinstance(dc, dict) else None
                            has_dc = bool(collections)
                            if has_dc:
                                data_collection_on = True
                            deps_summary.append(
                                {
                                    "name": str(dep.get("name") or ""),
                                    "model": str(d_props.get("model") or ""),
                                    "instance_type": str(d_props.get("instanceType") or ""),
                                    "data_collection_enabled": has_dc,
                                    "collections": sorted(collections.keys()) if isinstance(collections, dict) else [],
                                    "provisioning_state": str(d_props.get("provisioningState") or ""),
                                }
                            )
                    except Exception as exc:
                        _record_collector_error(collector_errors, "aml_deployments", ep_id, exc)
                ep_rec = {
                    "id": ep_id,
                    "name": ep_name,
                    "workspace_name": ws_name,
                    "auth_mode": str(ep_props.get("authMode") or ""),
                    "public_network_access": str(ep_props.get("publicNetworkAccess") or "Enabled"),
                    "scoring_uri": str(ep_props.get("scoringUri") or ""),
                    "provisioning_state": str(ep_props.get("provisioningState") or ""),
                    "data_collection_enabled": data_collection_on,
                    "deployments": deps_summary,
                }
                ws["online_endpoints"].append(ep_rec)
                online_endpoints.append(ep_rec)
        except AzureRestError as exc:
            if exc.status_code not in (400, 404):
                _record_collector_error(collector_errors, "aml_online_endpoints", rid, exc)
        except Exception as exc:
            _record_collector_error(collector_errors, "aml_online_endpoints", rid, exc)

        # Batch endpoints
        try:
            beps = arm_get_paginated(f"{ARM_BASE}{rid}/batchEndpoints?api-version=2024-04-01", arm_token)
            for bep in beps:
                b_props = bep.get("properties") or {}
                bep_rec = {
                    "id": str(bep.get("id") or ""),
                    "name": str(bep.get("name") or ""),
                    "workspace_name": ws_name,
                    "auth_mode": str(b_props.get("authMode") or ""),
                    "provisioning_state": str(b_props.get("provisioningState") or ""),
                }
                ws["batch_endpoints"].append(bep_rec)
                batch_endpoints.append(bep_rec)
        except AzureRestError as exc:
            if exc.status_code not in (400, 404):
                _record_collector_error(collector_errors, "aml_batch_endpoints", rid, exc)
        except Exception as exc:
            _record_collector_error(collector_errors, "aml_batch_endpoints", rid, exc)

        # Registered models
        try:
            raw_models = arm_get_paginated(f"{ARM_BASE}{rid}/models?api-version=2024-04-01", arm_token)
            for mod in raw_models:
                m_props = mod.get("properties") or {}
                m_rec = {
                    "id": str(mod.get("id") or ""),
                    "name": str(mod.get("name") or ""),
                    "workspace_name": ws_name,
                    "latest_version": str(m_props.get("latestVersion") or ""),
                    "is_anonymous": bool(m_props.get("isAnonymous", False)),
                    "tags": m_props.get("tags") or {},
                }
                ws["models"].append(m_rec)
                models.append(m_rec)
        except AzureRestError as exc:
            if exc.status_code not in (400, 404):
                _record_collector_error(collector_errors, "aml_models", rid, exc)
        except Exception as exc:
            _record_collector_error(collector_errors, "aml_models", rid, exc)

        # Jobs (recent 25)
        try:
            raw_jobs = arm_get_paginated(
                f"{ARM_BASE}{rid}/jobs?api-version=2024-04-01",
                arm_token,
                max_pages=1,
            )
            for jb in raw_jobs[:25]:
                j_props = jb.get("properties") or {}
                j_rec = {
                    "id": str(jb.get("id") or ""),
                    "name": str(jb.get("name") or ""),
                    "workspace_name": ws_name,
                    "job_type": str(j_props.get("jobType") or ""),
                    "status": str(j_props.get("status") or ""),
                    "experiment_name": str(j_props.get("experimentName") or ""),
                    "compute_id": str(j_props.get("computeId") or ""),
                }
                ws["jobs"].append(j_rec)
                jobs.append(j_rec)
        except AzureRestError as exc:
            if exc.status_code not in (400, 404):
                _record_collector_error(collector_errors, "aml_jobs", rid, exc)
        except Exception as exc:
            _record_collector_error(collector_errors, "aml_jobs", rid, exc)

        # Model monitoring / drift schedules (AML Schedules with MonitorDefinition action)
        try:
            raw_schedules = arm_get_paginated(
                f"{ARM_BASE}{rid}/schedules?api-version=2024-04-01",
                arm_token,
                max_pages=1,
            )
            for sch in raw_schedules:
                s_props = sch.get("properties") or {}
                action = s_props.get("action") or {}
                action_type = str(action.get("actionType") or "")
                monitor_def = action.get("monitorDefinition") if isinstance(action, dict) else None
                if "monitor" in action_type.lower() or isinstance(monitor_def, dict):
                    mon_rec = {
                        "id": str(sch.get("id") or ""),
                        "name": str(sch.get("name") or ""),
                        "workspace_name": ws_name,
                        "action_type": action_type or "CreateMonitor",
                        "is_enabled": bool(s_props.get("isEnabled", True)),
                        "provisioning_state": str(s_props.get("provisioningState") or ""),
                        "signals": sorted((monitor_def.get("signals") or {}).keys())
                        if isinstance(monitor_def, dict) and isinstance(monitor_def.get("signals"), dict)
                        else [],
                    }
                    ws["model_monitors"].append(mon_rec)
                    model_monitors.append(mon_rec)
        except AzureRestError as exc:
            if exc.status_code not in (400, 404):
                _record_collector_error(collector_errors, "aml_model_monitors", rid, exc)
        except Exception as exc:
            _record_collector_error(collector_errors, "aml_model_monitors", rid, exc)

    return {
        "online_endpoints": online_endpoints,
        "batch_endpoints": batch_endpoints,
        "models": models,
        "jobs": jobs,
        "model_monitors": model_monitors,
    }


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


def _enrich_bot_services(
    arm_token: str | None,
    bot_services: list[dict[str, Any]],
    collector_errors: list[dict[str, str]],
    telemetry_out: list[dict[str, Any]],
) -> None:
    """List Bot Service channels via Reader-allowed ARM endpoint, isolating 403/404 cleanly."""
    t0 = time.perf_counter()
    if not arm_token or not bot_services:
        _record_telemetry(
            telemetry_out,
            stage="control_plane",
            collector="bot_service_channels",
            api_or_table="Microsoft.BotService/botServices/channels",
            api_version="2022-09-15",
            status="skipped",
            start_ts=t0,
            row_count=0,
            note="No bot services or no ARM token",
        )
        return

    channels_total = 0
    for bot in bot_services:
        rid = str(bot.get("id") or "")
        if not rid:
            continue
        url = f"{ARM_BASE}{rid}/channels?api-version=2022-09-15"
        try:
            items = arm_get_paginated(url, arm_token, max_pages=1)
            ch_names = _unique_strs(
                [
                    str(
                        ((it.get("properties") or {}).get("channelName"))
                        or it.get("name", "").rsplit("/", 1)[-1]
                        or ""
                    )
                    for it in items
                ]
            )
            bot["channels"] = ch_names
            channels_total += len(ch_names)
        except AzureRestError as exc:
            if exc.status_code in (401, 403, 404):
                continue
            _record_collector_error(collector_errors, "bot_service_channels", rid, exc)
        except Exception as exc:
            _record_collector_error(collector_errors, "bot_service_channels", rid, exc)

    _record_telemetry(
        telemetry_out,
        stage="control_plane",
        collector="bot_service_channels",
        api_or_table="Microsoft.BotService/botServices/channels",
        api_version="2022-09-15",
        status="ok" if channels_total else "empty",
        start_ts=t0,
        row_count=channels_total,
        note=f"bots={len(bot_services)}",
    )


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


def _fetch_apim_policy_safe(
    url: str,
    arm_token: str,
    collector_errors: list[dict[str, str]],
    rid: str,
) -> dict[str, Any]:
    """Fetch rawxml APIM policy; HTTP 404 simply means no policy configured at that scope."""
    try:
        payload = arm_get_json(url, arm_token)
        props = payload.get("properties") if isinstance(payload.get("properties"), dict) else payload
        xml_val = str(props.get("value") or payload.get("value") or "")
        return _parse_apim_policy_xml(xml_val)
    except AzureRestError as exc:
        if exc.status_code == 404:
            return _parse_apim_policy_xml("")
        _record_collector_error(collector_errors, "apim_policies", rid, exc)
        return _parse_apim_policy_xml("")
    except Exception as exc:
        _record_collector_error(collector_errors, "apim_policies", rid, exc)
        return _parse_apim_policy_xml("")


def _enrich_apim_gateways(
    mon_client: MonitorManagementClient,
    arm_token: str | None,
    apim_gateways: list[dict[str, Any]],
    collector_errors: list[dict[str, str]],
    telemetry_out: list[dict[str, Any]] | None = None,
) -> None:
    ext_domains = get_external_ai_domains()
    policy_t0 = time.perf_counter()
    policies_checked = 0
    policies_present = 0

    for gw in apim_gateways:
        rid = str(gw.get("id") or "")
        diag_ok, diag_ws_ids = _list_diagnostics_safe(mon_client, rid)
        gw["diagnostic_settings_enabled"] = diag_ok
        gw["diagnostic_workspace_ids"] = diag_ws_ids
        gw["apis"] = []
        gw["backends"] = []
        gw["diagnostics"] = []
        gw["ai_routes_detected"] = False
        gw["global_policy"] = _parse_apim_policy_xml("")
        gw["ai_gateway_controls"] = {
            "token_limit_enabled": False,
            "content_safety_enabled": False,
            "emit_token_metric_enabled": False,
            "semantic_cache_enabled": False,
            "rate_limit_enabled": False,
            "jwt_auth_enabled": False,
            "managed_identity_backend_enabled": False,
            "has_global_policy": False,
            "apis_with_policy_count": 0,
        }
        gw["unprotected_ai_apis"] = []
        if not arm_token or not rid:
            continue

        try:
            apis = arm_get_paginated(f"{ARM_BASE}{rid}/apis?api-version=2024-05-01", arm_token, max_pages=2)
            for api in apis:
                props = api.get("properties") or {}
                api_path = str(props.get("path") or "")
                disp = str(props.get("displayName") or api.get("name") or "")
                is_ai_api = any(k in f"{disp} {api_path}".lower() for k in ("openai", "ai", "llm", "foundry", "inference"))
                if is_ai_api:
                    gw["ai_routes_detected"] = True
                gw["apis"].append(
                    {
                        "name": str(api.get("name") or ""),
                        "display_name": disp,
                        "path": api_path,
                        "subscription_required": bool(props.get("subscriptionRequired", True)),
                        "is_ai_api": is_ai_api,
                        "policy": _parse_apim_policy_xml(""),
                    }
                )
        except Exception as exc:
            _record_collector_error(collector_errors, "apim_apis", rid, exc)

        try:
            backends = arm_get_paginated(f"{ARM_BASE}{rid}/backends?api-version=2024-05-01", arm_token, max_pages=2)
            for be in backends:
                props = be.get("properties") or {}
                url = str(props.get("url") or "")
                low_url = url.lower()
                is_ai_backend = (
                    "openai.azure.com" in low_url
                    or "services.ai.azure.com" in low_url
                    or "cognitiveservices.azure.com" in low_url
                    or any(d in low_url for d in ext_domains)
                )
                if is_ai_backend:
                    gw["ai_routes_detected"] = True
                gw["backends"].append(
                    {
                        "name": str(be.get("name") or ""),
                        "url": url,
                        "protocol": str(props.get("protocol") or ""),
                        "is_ai_backend": is_ai_backend,
                    }
                )
        except Exception as exc:
            _record_collector_error(collector_errors, "apim_backends", rid, exc)

        try:
            diags = arm_get_paginated(f"{ARM_BASE}{rid}/diagnostics?api-version=2024-05-01", arm_token, max_pages=1)
            gw["diagnostics"] = [
                {
                    "name": str(d.get("name") or ""),
                    "logger_id": str((d.get("properties") or {}).get("loggerId") or ""),
                    "always_log": str((d.get("properties") or {}).get("alwaysLog") or ""),
                }
                for d in diags
            ]
        except Exception as exc:
            _record_collector_error(collector_errors, "apim_diagnostics", rid, exc)

        global_pol = _fetch_apim_policy_safe(
            f"{ARM_BASE}{rid}/policies/policy?api-version=2024-05-01&format=rawxml",
            arm_token,
            collector_errors,
            rid,
        )
        policies_checked += 1
        if global_pol.get("present"):
            policies_present += 1
        gw["global_policy"] = global_pol

        controls = gw["ai_gateway_controls"]
        controls["has_global_policy"] = bool(global_pol.get("present"))
        control_keys = (
            "token_limit_enabled",
            "content_safety_enabled",
            "emit_token_metric_enabled",
            "semantic_cache_enabled",
            "rate_limit_enabled",
            "jwt_auth_enabled",
            "managed_identity_backend_enabled",
        )
        for ck in control_keys:
            if global_pol.get(ck):
                controls[ck] = True

        unprotected: list[str] = []
        apis_with_policy = 0
        for api_entry in gw["apis"]:
            api_name = str(api_entry.get("name") or "")
            if not api_name:
                continue
            api_pol = _fetch_apim_policy_safe(
                f"{ARM_BASE}{rid}/apis/{quote(api_name, safe='')}/policies/policy?api-version=2024-05-01&format=rawxml",
                arm_token,
                collector_errors,
                f"{rid}/apis/{api_name}",
            )
            policies_checked += 1
            if api_pol.get("present"):
                policies_present += 1
                apis_with_policy += 1
            api_entry["policy"] = api_pol
            for ck in control_keys:
                if api_pol.get(ck):
                    controls[ck] = True

            eff_token_limit = bool(api_pol.get("token_limit_enabled") or global_pol.get("token_limit_enabled"))
            eff_content_safety = bool(api_pol.get("content_safety_enabled") or global_pol.get("content_safety_enabled"))
            if api_entry.get("is_ai_api") and not (eff_token_limit or eff_content_safety):
                unprotected.append(api_name)

        controls["apis_with_policy_count"] = apis_with_policy
        gw["unprotected_ai_apis"] = unprotected

    if telemetry_out is not None:
        _record_telemetry(
            telemetry_out,
            stage="control_plane",
            collector="apim_policies",
            api_or_table="Microsoft.ApiManagement/service/policies",
            api_version="2024-05-01",
            status="ok" if policies_present else ("empty" if apim_gateways else "skipped"),
            start_ts=policy_t0,
            row_count=policies_present,
            note=f"gateways={len(apim_gateways)}, checked={policies_checked}",
        )


def _enrich_container_registries(
    mon_client: MonitorManagementClient,
    arm_token: str | None,
    subscription_id: str,
    container_registries: list[dict[str, Any]],
    compute_apps: list[dict[str, Any]],
    collector_errors: list[dict[str, str]],
) -> None:
    """Attach diagnostic settings, deployed AI image/package hints, and Defender container assessments."""
    assessments_by_reg: dict[str, list[dict[str, str]]] = {}
    if arm_token:
        try:
            sec_url = (
                f"{ARM_BASE}/subscriptions/{subscription_id}/providers/"
                "Microsoft.Security/assessments?api-version=2021-06-01"
            )
            for item in arm_get_paginated(sec_url, arm_token, max_pages=2):
                props = item.get("properties") or {}
                res_id = str(((props.get("resourceDetails") or {}).get("Id")) or "").lower()
                if "microsoft.containerregistry/registries" in res_id:
                    assessments_by_reg.setdefault(res_id, []).append(
                        {
                            "name": str(props.get("displayName") or item.get("name") or ""),
                            "status": str((props.get("status") or {}).get("code") or ""),
                        }
                    )
        except Exception as exc:
            _record_collector_error(collector_errors, "defender_assessments", subscription_id, exc)

    for reg in container_registries:
        rid = str(reg.get("id") or "")
        login_server = str(reg.get("login_server") or "").lower()
        diag_ok, _ = _list_diagnostics_safe(mon_client, rid)
        reg["diagnostic_settings_enabled"] = diag_ok

        observed_images: list[str] = []
        ai_hints: list[str] = []
        for app in compute_apps:
            for img in app.get("container_images") or []:
                low_img = str(img).lower()
                if login_server and login_server in low_img:
                    observed_images.append(str(img))
                for hint in AI_PACKAGE_HINTS:
                    if hint in low_img:
                        ai_hints.append(hint)
                for kw in ("agent", "foundry", "llm", "rag", "ml"):
                    if kw in low_img:
                        ai_hints.append(kw)
        reg["observed_images"] = _unique_strs(observed_images)
        reg["ai_package_hints"] = _unique_strs(ai_hints)
        reg["vulnerability_assessments"] = assessments_by_reg.get(rid.lower(), [])
        reg["sbom_note"] = (
            "Reader role inspects ACR ARM posture, Defender assessments, and running container images; "
            "OCI manifest/SBOM pull requires AcrPull data-plane role."
        )


def _collect_policy_compliance(
    arm_token: str | None,
    subscription_id: str,
    collector_errors: list[dict[str, str]],
) -> dict[str, Any]:
    if not arm_token:
        return {
            "status": "not_queried",
            "compliant_count": 0,
            "non_compliant_count": 0,
            "exempt_count": 0,
            "states": [],
        }

    url = (
        f"{ARM_BASE}/subscriptions/{subscription_id}/providers/"
        "Microsoft.PolicyInsights/policyStates/latest/queryResults?api-version=2024-10-01&$top=200"
    )
    try:
        payload = arm_post_json(url, arm_token, body={})
        raw_states = payload.get("value") or []
        states: list[dict[str, Any]] = []
        compliant = 0
        non_compliant = 0
        exempt = 0
        for row in raw_states:
            if not isinstance(row, dict):
                continue
            comp_state = str(row.get("complianceState") or "Unknown")
            low = comp_state.lower()
            if low == "compliant":
                compliant += 1
            elif low == "noncompliant":
                non_compliant += 1
            elif low == "exempt":
                exempt += 1
            res_id = str(row.get("resourceId") or "")
            states.append(
                {
                    "resource_id": res_id,
                    "resource_name": res_id.rsplit("/", 1)[-1] if res_id else "",
                    "resource_type": str(row.get("resourceType") or ""),
                    "policy_definition_name": str(row.get("policyDefinitionName") or ""),
                    "policy_assignment_name": str(row.get("policyAssignmentName") or ""),
                    "compliance_state": comp_state,
                    "policy_definition_action": str(row.get("policyDefinitionAction") or ""),
                    "timestamp": str(row.get("timestamp") or ""),
                }
            )
        return {
            "status": "available" if states else "empty",
            "compliant_count": compliant,
            "non_compliant_count": non_compliant,
            "exempt_count": exempt,
            "states": states[:100],
        }
    except AzureRestError as exc:
        _record_collector_error(collector_errors, "policy_insights", subscription_id, exc)
        return {
            "status": "unavailable",
            "compliant_count": 0,
            "non_compliant_count": 0,
            "exempt_count": 0,
            "states": [],
        }
    except Exception as exc:
        _record_collector_error(collector_errors, "policy_insights", subscription_id, exc)
        return {
            "status": "unavailable",
            "compliant_count": 0,
            "non_compliant_count": 0,
            "exempt_count": 0,
            "states": [],
        }


def _collect_arm_activity_log(
    arm_token: str | None,
    subscription_id: str,
    collector_errors: list[dict[str, str]],
) -> list[dict[str, Any]]:
    if not arm_token:
        return []
    start_iso = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    flt = quote(f"eventTimestamp ge '{start_iso}'", safe="'")
    url = (
        f"{ARM_BASE}/subscriptions/{subscription_id}/providers/"
        f"Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01&$filter={flt}"
    )
    try:
        items = arm_get_paginated(url, arm_token, max_pages=2)
    except Exception as exc:
        _record_collector_error(collector_errors, "arm_activity_log", subscription_id, exc)
        return []

    events: list[dict[str, Any]] = []
    for ev in items:
        rid = str(ev.get("resourceId") or "")
        provider = str((ev.get("resourceProviderName") or {}).get("value") or "").upper()
        if not provider and "/providers/" in rid.lower():
            provider = rid.lower().split("/providers/", 1)[1].split("/", 1)[0].upper()
        if provider and provider not in ACTIVITY_TRACKED_PROVIDERS:
            continue
        op_name = str((ev.get("operationName") or {}).get("value") or "")
        status = str((ev.get("status") or {}).get("value") or "")
        category = str((ev.get("category") or {}).get("value") or "")
        events.append(
            {
                "event_id": str(ev.get("eventDataId") or ev.get("correlationId") or ""),
                "timestamp": str(ev.get("eventTimestamp") or ""),
                "caller": str(ev.get("caller") or ""),
                "operation_name": op_name,
                "status": status,
                "resource_id": rid,
                "resource_name": rid.rsplit("/", 1)[-1] if rid else "",
                "resource_provider": provider,
                "category": category,
                "source": "arm_activity_log",
            }
        )
    events.sort(key=lambda e: e.get("timestamp", ""), reverse=True)
    return events[:100]


_NETWORK_MUTATION_KEYWORDS = (
    "networksecuritygroups/write",
    "networksecuritygroups/delete",
    "securityrules/write",
    "securityrules/delete",
    "privateendpoints/write",
    "privateendpoints/delete",
    "routetables/write",
    "routes/write",
    "azurefirewalls/write",
    "firewallpolicies/write",
    "privatednszones/write",
)


def _extract_network_change_events(arm_activity_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Filter NSG, route, firewall, and private endpoint write/delete mutations from Activity Log."""
    out: list[dict[str, Any]] = []
    for ev in arm_activity_events:
        op_low = str(ev.get("operation_name") or "").lower()
        provider = str(ev.get("resource_provider") or "").upper()
        if provider == "MICROSOFT.NETWORK" and any(k in op_low for k in _NETWORK_MUTATION_KEYWORDS):
            out.append(
                {
                    "event_id": str(ev.get("event_id") or ""),
                    "timestamp": str(ev.get("timestamp") or ""),
                    "caller": str(ev.get("caller") or ""),
                    "operation_name": str(ev.get("operation_name") or ""),
                    "status": str(ev.get("status") or ""),
                    "resource_id": str(ev.get("resource_id") or ""),
                    "resource_name": str(ev.get("resource_name") or ""),
                }
            )
    return out[:50]


def _collect_defender_pricings(
    arm_token: str | None,
    subscription_id: str,
    existing_pricings: list[dict[str, Any]],
    collector_errors: list[dict[str, str]],
    telemetry_out: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Read Defender for Cloud pricing plans via ARM REST (not indexed in Resource Graph Resources table)."""
    t0 = time.perf_counter()
    merged_by_name = {
        str(p.get("name") or "").lower(): p
        for p in existing_pricings
        if p.get("name")
    }
    if not arm_token:
        _record_telemetry(
            telemetry_out,
            stage="control_plane",
            collector="defender_pricings",
            api_or_table="Microsoft.Security/pricings",
            api_version="2024-01-01",
            status="skipped",
            start_ts=t0,
            row_count=len(merged_by_name),
            note="No ARM token available",
        )
        return list(merged_by_name.values())

    url = f"{ARM_BASE}/subscriptions/{subscription_id}/providers/Microsoft.Security/pricings?api-version=2024-01-01"
    try:
        items = arm_get_paginated(url, arm_token, max_pages=2)
        for item in items:
            name = str(item.get("name") or "")
            if not name:
                continue
            props = item.get("properties") or {}
            merged_by_name[name.lower()] = {
                "id": str(item.get("id") or ""),
                "name": name,
                "pricing_tier": str(props.get("pricingTier") or ""),
                "sub_plan": str(props.get("subPlan") or ""),
            }
        result = list(merged_by_name.values())
        ai_tier = next(
            (str(p.get("pricing_tier") or "unknown") for p in result if str(p.get("name") or "").lower() == "ai"),
            "unknown",
        )
        _record_telemetry(
            telemetry_out,
            stage="control_plane",
            collector="defender_pricings",
            api_or_table="Microsoft.Security/pricings",
            api_version="2024-01-01",
            status="ok" if result else "empty",
            start_ts=t0,
            row_count=len(result),
            note=f"ai_plan={ai_tier}",
        )
        return result
    except AzureRestError as exc:
        if exc.status_code in (401, 403, 404):
            _record_telemetry(
                telemetry_out,
                stage="control_plane",
                collector="defender_pricings",
                api_or_table="Microsoft.Security/pricings",
                api_version="2024-01-01",
                status="skipped" if exc.status_code in (401, 403) else "empty",
                start_ts=t0,
                row_count=len(merged_by_name),
                note=f"Defender pricings unavailable (HTTP {exc.status_code})",
            )
            return list(merged_by_name.values())
        _record_collector_error(collector_errors, "defender_pricings", subscription_id, exc)
        return list(merged_by_name.values())
    except Exception as exc:
        _record_collector_error(collector_errors, "defender_pricings", subscription_id, exc)
        return list(merged_by_name.values())


def _collect_defender_alerts(
    arm_token: str | None,
    subscription_id: str,
    collector_errors: list[dict[str, str]],
    telemetry_out: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Read active Microsoft Defender for Cloud alerts via Reader-allowed ARM endpoint."""
    t0 = time.perf_counter()
    if not arm_token:
        _record_telemetry(
            telemetry_out,
            stage="control_plane",
            collector="defender_alerts",
            api_or_table="Microsoft.Security/alerts",
            api_version="2022-01-01",
            status="skipped",
            start_ts=t0,
            note="No ARM token available",
        )
        return []

    url = f"{ARM_BASE}/subscriptions/{subscription_id}/providers/Microsoft.Security/alerts?api-version=2022-01-01"
    alerts: list[dict[str, Any]] = []
    try:
        items = arm_get_paginated(url, arm_token, max_pages=2)
        for item in items[:100]:
            props = item.get("properties") or {}
            assoc_rid = str(props.get("associatedResource") or props.get("resourceId") or "").strip()
            if not assoc_rid:
                for ident in props.get("resourceIdentifiers") or []:
                    if isinstance(ident, dict):
                        cand = str(ident.get("azureResourceId") or ident.get("$id") or "").strip()
                        if cand:
                            assoc_rid = cand
                            break
            alerts.append(
                {
                    "id": str(item.get("id") or ""),
                    "name": str(item.get("name") or ""),
                    "alert_display_name": str(props.get("alertDisplayName") or item.get("name") or ""),
                    "severity": str(props.get("severity") or ""),
                    "status": str(props.get("status") or ""),
                    "product_name": str(props.get("productName") or ""),
                    "compromised_entity": str(props.get("compromisedEntity") or ""),
                    "resource_id": assoc_rid,
                    "time_generated_utc": str(props.get("timeGeneratedUtc") or ""),
                    "intent": str(props.get("intent") or ""),
                    "source": "arm_defender_alerts",
                }
            )
        _record_telemetry(
            telemetry_out,
            stage="control_plane",
            collector="defender_alerts",
            api_or_table="Microsoft.Security/alerts",
            api_version="2022-01-01",
            status="ok" if alerts else "empty",
            start_ts=t0,
            row_count=len(alerts),
        )
    except AzureRestError as exc:
        if exc.status_code in (401, 403, 404):
            _record_telemetry(
                telemetry_out,
                stage="control_plane",
                collector="defender_alerts",
                api_or_table="Microsoft.Security/alerts",
                api_version="2022-01-01",
                status="skipped" if exc.status_code in (401, 403) else "empty",
                start_ts=t0,
                note=f"Defender alerts unavailable (HTTP {exc.status_code})",
            )
        else:
            _record_collector_error(collector_errors, "defender_alerts", subscription_id, exc)
            _record_telemetry(
                telemetry_out,
                stage="control_plane",
                collector="defender_alerts",
                api_or_table="Microsoft.Security/alerts",
                api_version="2022-01-01",
                status="error",
                start_ts=t0,
                note=str(exc),
            )
    except Exception as exc:
        _record_collector_error(collector_errors, "defender_alerts", subscription_id, exc)
        _record_telemetry(
            telemetry_out,
            stage="control_plane",
            collector="defender_alerts",
            api_or_table="Microsoft.Security/alerts",
            api_version="2022-01-01",
            status="error",
            start_ts=t0,
            note=str(exc),
        )
    return alerts


_AI_COST_SERVICE_KEYWORDS = (
    "cognitive",
    "openai",
    "machine learning",
    "ai",
    "foundry",
    "search",
    "fabric",
    "power bi",
    "gpu",
    "container apps",
    "api management",
    "functions",
    "postgresql",
)


_COST_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_COST_CACHE_TTL_SECONDS = 900.0


def apply_cost_metric_fallback(arm_data: dict[str, Any], app_logs: dict[str, Any]) -> None:
    """When Cost Management is degraded (e.g. HTTP 429), attach the Reader-visible
    FoundryModelEstimatedCost metric total from Stage 2 as the spend estimate."""
    cost = arm_data.get("cost_management")
    if not isinstance(cost, dict) or cost.get("status") != "degraded":
        return
    metrics = (app_logs or {}).get("aoai_metrics") or {}
    cost["fallback_estimated_ai_spend"] = float(metrics.get("estimated_cost") or 0.0)
    cost["fallback_window_hours"] = int(metrics.get("window_hours") or 24)
    fallback_by_res: dict[str, float] = {}
    by_resource: dict[str, dict[str, Any]] = {}
    by_asset: list[dict[str, Any]] = []
    for rid, vals in (metrics.get("by_resource") or {}).items():
        est = vals.get("estimated_cost")
        if not est:
            continue
        rid_low = str(rid).strip().lower()
        est_f = round(float(est), 4)
        fallback_by_res[rid_low] = est_f
        rec = {
            "resource_id": rid_low,
            "asset_name": rid_low.rsplit("/", 1)[-1] if rid_low else "",
            "resource_group": _parse_rg(rid_low),
            "service_name": "Azure OpenAI / Foundry",
            "actual_cost_30d": est_f,
            "cost_30d": est_f,
            "currency": str(cost.get("currency") or "USD"),
            "is_ai_related": True,
            "source": "azure_monitor_metric:FoundryModelEstimatedCost",
        }
        by_resource[rid_low] = rec
        by_asset.append(rec)
    by_asset.sort(key=lambda x: (-float(x["actual_cost_30d"]), x["asset_name"]))
    cost["fallback_by_resource"] = fallback_by_res
    cost["by_resource"] = by_resource
    cost["by_asset"] = by_asset[:50]


def _retry_after_seconds(exc: Exception) -> int | None:
    headers = getattr(getattr(exc, "response", None), "headers", None) or getattr(exc, "headers", None) or {}
    for key in ("Retry-After", "x-ms-ratelimit-microsoft.costmanagement-entity-retry-after",
                "x-ms-ratelimit-microsoft.costmanagement-qpu-retry-after"):
        val = headers.get(key) if hasattr(headers, "get") else None
        if val:
            try:
                return int(float(val))
            except (TypeError, ValueError):
                continue
    return None


def _collect_cost_management_ai_spend(
    arm_token: str | None,
    subscription_id: str,
    collector_errors: list[dict[str, str]],
    telemetry_out: list[dict[str, Any]],
) -> dict[str, Any]:
    """Query Azure Cost Management for last-30d AI/ML/GPU/BI spend (R18) with 15m TTL cache."""
    t0 = time.perf_counter()
    if not is_cost_management_enabled():
        _record_telemetry(
            telemetry_out,
            stage="control_plane",
            collector="cost_management",
            api_or_table="Microsoft.CostManagement/query",
            api_version="2023-11-01",
            status="skipped",
            start_ts=t0,
            note="disabled_by_config",
        )
        return {
            "status": "disabled",
            "currency": "USD",
            "total_ai_spend_30d": 0.0,
            "total_subscription_spend_30d": 0.0,
            "by_service": [],
            "by_resource": {},
            "by_asset": [],
        }

    if not arm_token:
        return {
            "status": "skipped",
            "currency": "USD",
            "total_ai_spend_30d": 0.0,
            "total_subscription_spend_30d": 0.0,
            "by_service": [],
            "by_resource": {},
            "by_asset": [],
        }

    cached = _COST_CACHE.get(subscription_id)
    now_mono = time.monotonic()
    if cached and (now_mono - cached[0]) < _COST_CACHE_TTL_SECONDS:
        cached_result = dict(cached[1])
        cached_result["cached"] = True
        _record_telemetry(
            telemetry_out,
            stage="control_plane",
            collector="cost_management",
            api_or_table="Microsoft.CostManagement/query",
            api_version="2023-11-01",
            status="ok" if cached_result.get("by_service") else "empty",
            start_ts=t0,
            row_count=len(cached_result.get("by_service") or []),
            note=f"cached_15m ai_spend_30d={cached_result.get('total_ai_spend_30d')} {cached_result.get('currency', 'USD')}",
        )
        return cached_result

    now = datetime.now(timezone.utc)
    from_iso = (now - timedelta(days=30)).strftime("%Y-%m-%dT00:00:00Z")
    to_iso = now.strftime("%Y-%m-%dT23:59:59Z")
    url = f"{ARM_BASE}/subscriptions/{subscription_id}/providers/Microsoft.CostManagement/query?api-version=2023-11-01"
    body = {
        "type": "ActualCost",
        "timeframe": "Custom",
        "timePeriod": {"from": from_iso, "to": to_iso},
        "dataset": {
            "granularity": "None",
            "aggregation": {"totalCost": {"name": "Cost", "function": "Sum"}},
            # Azure Cost Management permits at most 2 grouping dimensions per query.
            "grouping": [
                {"type": "Dimension", "name": "ResourceId"},
                {"type": "Dimension", "name": "ServiceName"},
            ],
        },
    }
    try:
        payload = arm_post_json(url, arm_token, body=body, timeout=20.0)
        props = payload.get("properties") if isinstance(payload.get("properties"), dict) else payload
        cols = [str((c or {}).get("name") or "") for c in (props.get("columns") or [])]
        rows = props.get("rows") or []
        by_service_agg: dict[tuple[str, str], dict[str, Any]] = {}
        by_resource: dict[str, dict[str, Any]] = {}
        total_sub = 0.0
        total_ai = 0.0
        currency = "USD"
        for row in rows:
            if not isinstance(row, list) or not row:
                continue
            rec = dict(zip(cols, row))
            cost_val = float(rec.get("Cost") or rec.get("PreTaxCost") or row[0] or 0.0)
            res_id = str(rec.get("ResourceId") or "").strip()
            svc = str(rec.get("ServiceName") or (row[1] if len(row) > 1 and "ServiceName" in cols[1:2] else "") or "")
            if not svc and len(row) > 2 and not res_id:
                svc = str(row[1] or "")
            rg = str(rec.get("ResourceGroupName") or _parse_rg(res_id) or "")
            if rec.get("Currency"):
                currency = str(rec["Currency"])
            elif len(row) > 3 and isinstance(row[-1], str) and len(row[-1]) == 3:
                currency = row[-1]
            is_ai = any(k in f"{svc} {res_id}".lower() for k in _AI_COST_SERVICE_KEYWORDS)
            total_sub += cost_val
            if is_ai:
                total_ai += cost_val
            svc_key = (svc, rg)
            if svc_key not in by_service_agg:
                by_service_agg[svc_key] = {
                    "service_name": svc,
                    "resource_group": rg,
                    "cost_30d": 0.0,
                    "currency": currency,
                    "is_ai_related": is_ai,
                }
            by_service_agg[svc_key]["cost_30d"] = round(by_service_agg[svc_key]["cost_30d"] + cost_val, 4)
            if res_id:
                rid_low = res_id.lower()
                if rid_low not in by_resource:
                    by_resource[rid_low] = {
                        "resource_id": rid_low,
                        "asset_name": rid_low.rsplit("/", 1)[-1],
                        "resource_group": rg,
                        "service_name": svc,
                        "actual_cost_30d": 0.0,
                        "cost_30d": 0.0,
                        "currency": currency,
                        "is_ai_related": is_ai,
                        "source": "azure_cost_management",
                    }
                updated_cost = round(float(by_resource[rid_low]["actual_cost_30d"]) + cost_val, 4)
                by_resource[rid_low]["actual_cost_30d"] = updated_cost
                by_resource[rid_low]["cost_30d"] = updated_cost

        by_service = sorted(by_service_agg.values(), key=lambda x: (-x["cost_30d"], x["service_name"]))
        by_asset = sorted(by_resource.values(), key=lambda x: (-float(x["actual_cost_30d"]), x["asset_name"]))
        _record_telemetry(
            telemetry_out,
            stage="control_plane",
            collector="cost_management",
            api_or_table="Microsoft.CostManagement/query",
            api_version="2023-11-01",
            status="ok" if by_service else "empty",
            start_ts=t0,
            row_count=len(by_service),
            note=f"ai_spend_30d={round(total_ai, 2)} {currency}, total_30d={round(total_sub, 2)} {currency}, assets={len(by_asset)}",
        )
        result = {
            "status": "collected" if by_service else "empty",
            "currency": currency,
            "total_ai_spend_30d": round(total_ai, 4),
            "total_subscription_spend_30d": round(total_sub, 4),
            "by_service": by_service[:50],
            "by_resource": by_resource,
            "by_asset": by_asset[:50],
            "note": f"30-day ActualCost queried via Microsoft.CostManagement ({len(by_service)} service/RG rows, {len(by_asset)} assets).",
        }
        _COST_CACHE[subscription_id] = (now_mono, result)
        return result
    except AzureRestError as exc:
        if exc.status_code == 429:
            if cached:
                stale = dict(cached[1])
                stale["cached"] = True
                stale["note"] = "Served cached 30-day cost data after Azure Cost Management HTTP 429 throttle."
                _record_telemetry(
                    telemetry_out,
                    stage="control_plane",
                    collector="cost_management",
                    api_or_table="Microsoft.CostManagement/query",
                    api_version="2023-11-01",
                    status="ok",
                    start_ts=t0,
                    row_count=len(stale.get("by_service") or []),
                    note="rate_limited_429_served_cache",
                )
                return stale
            _record_telemetry(
                telemetry_out,
                stage="control_plane",
                collector="cost_management",
                api_or_table="Microsoft.CostManagement/query",
                api_version="2023-11-01",
                status="skipped",
                start_ts=t0,
                note="rate_limited: Azure Cost Management API throttled (HTTP 429); retries after cooldown",
            )
            # Degraded, not failed: the scan continues and spend falls back to the
            # Reader-visible FoundryModelEstimatedCost metric (aoai_metrics.estimated_cost).
            return {
                "status": "degraded",
                "reason": "rate_limited_429",
                "retry_after_seconds": _retry_after_seconds(exc),
                "fallback": "azure_monitor_metric:FoundryModelEstimatedCost",
                "currency": "USD",
                "total_ai_spend_30d": 0.0,
                "total_subscription_spend_30d": 0.0,
                "by_service": [],
                "by_resource": {},
                "by_asset": [],
                "note": "Azure Cost Management API throttled (HTTP 429); using FoundryModelEstimatedCost metric until the next scan window.",
            }
        if exc.status_code in (401, 403):
            _record_telemetry(
                telemetry_out,
                stage="control_plane",
                collector="cost_management",
                api_or_table="Microsoft.CostManagement/query",
                api_version="2023-11-01",
                status="skipped",
                start_ts=t0,
                note="rbac_required: grant Cost Management Reader on subscription for R18 AI spend",
            )
            return {
                "status": "rbac_required",
                "currency": "USD",
                "total_ai_spend_30d": 0.0,
                "total_subscription_spend_30d": 0.0,
                "by_service": [],
                "by_resource": {},
                "by_asset": [],
                "note": "Grant built-in Cost Management Reader role to query Azure Cost Management AI/GPU spend.",
            }
        if exc.status_code in (400, 404, 422):
            _record_telemetry(
                telemetry_out,
                stage="control_plane",
                collector="cost_management",
                api_or_table="Microsoft.CostManagement/query",
                api_version="2023-11-01",
                status="empty",
                start_ts=t0,
                note=f"Cost Management query unsupported for subscription offer (HTTP {exc.status_code})",
            )
            return {
                "status": "unsupported_offer",
                "currency": "USD",
                "total_ai_spend_30d": 0.0,
                "total_subscription_spend_30d": 0.0,
                "by_service": [],
                "by_resource": {},
                "by_asset": [],
                "note": f"Subscription offer does not support Cost Management Query API (HTTP {exc.status_code}).",
            }
        _record_collector_error(collector_errors, "cost_management", subscription_id, exc)
        _record_telemetry(
            telemetry_out,
            stage="control_plane",
            collector="cost_management",
            api_or_table="Microsoft.CostManagement/query",
            api_version="2023-11-01",
            status="error",
            start_ts=t0,
            note=str(exc),
        )
        return {"status": "error", "currency": "USD", "total_ai_spend_30d": 0.0, "total_subscription_spend_30d": 0.0, "by_service": [], "note": str(exc)}
    except Exception as exc:
        _record_collector_error(collector_errors, "cost_management", subscription_id, exc)
        return {"status": "error", "currency": "USD", "total_ai_spend_30d": 0.0, "total_subscription_spend_30d": 0.0, "by_service": [], "note": str(exc)}


def discover_control_plane(cfg: ConnectorConfig) -> dict[str, Any]:
    """Crawl Azure Resource Graph, AI deployments, diagnostics, and MI RBAC."""
    cred = cfg.build_credential()
    rg_client = ResourceGraphClient(cred)
    cog_client = CognitiveServicesManagementClient(cred, cfg.subscription_id)
    mon_client = MonitorManagementClient(cred, cfg.subscription_id)
    auth_client = AuthorizationManagementClient(cred, cfg.subscription_id)

    collector_telemetry: list[dict[str, Any]] = []
    collector_errors: list[dict[str, str]] = []

    arm_type_list = format_kql_string_list(DISCOVERED_ARM_RESOURCE_TYPES)
    kql = f"""
    Resources
    | where type in~ ({arm_type_list})
    | project id, name, type, location, resourceGroup, kind, sku, identity, tags, properties, systemData
    """
    target_subs = list(cfg.subscription_ids or ((cfg.subscription_id,) if cfg.subscription_id else ()))
    rg_req_base: dict[str, Any] = {"query": kql}
    if cfg.management_group_id:
        rg_req_base["management_groups"] = [cfg.management_group_id]
    else:
        rg_req_base["subscriptions"] = target_subs

    rows: list[dict[str, Any]] = []
    skip_token: str | None = None
    seen_tokens: set[str] = set()
    rg_t0 = time.perf_counter()
    rg_pages = 0
    while True:
        page_kwargs = dict(rg_req_base)
        if skip_token:
            page_kwargs["options"] = QueryRequestOptions(skip_token=skip_token)
        resp = rg_client.resources(QueryRequest(**page_kwargs))
        rows.extend(list(resp.data or []))
        rg_pages += 1
        next_token = getattr(resp, "skip_token", None)
        if not next_token or str(next_token) in seen_tokens:
            break
        seen_tokens.add(str(next_token))
        skip_token = str(next_token)

    _record_telemetry(
        collector_telemetry,
        stage="control_plane",
        collector="resource_graph",
        api_or_table="Resources",
        api_version="2022-10-01",
        status="ok" if rows else "empty",
        start_ts=rg_t0,
        row_count=len(rows),
        note=(
            f"mg={cfg.management_group_id}, pages={rg_pages}"
            if cfg.management_group_id
            else f"subs={len(target_subs)}, pages={rg_pages}"
        ),
    )

    discovered_subs: list[str] = list(target_subs)
    for r in rows:
        rid_str = str(r.get("id") or "")
        m_sub = re.search(r"/subscriptions/([^/]+)", rid_str, re.IGNORECASE)
        if m_sub and m_sub.group(1) not in discovered_subs:
            discovered_subs.append(m_sub.group(1))
    if not discovered_subs and cfg.subscription_id:
        discovered_subs = [cfg.subscription_id]

    # Build role assignment index keyed by principal_id across discovered subscriptions (with RG fallback)
    role_by_principal: dict[str, list[RoleAssignmentInfo]] = {}
    role_name_cache = dict(KNOWN_ROLE_NAMES)
    rbac_t0 = time.perf_counter()
    rbac_count = 0
    for sub_id in discovered_subs[:10]:
        sub_scope = f"/subscriptions/{sub_id}"
        candidate_scopes = (sub_scope, f"{sub_scope}/resourceGroups/{cfg.resource_group}") if sub_id == cfg.subscription_id and cfg.resource_group else (sub_scope,)
        for candidate_scope in candidate_scopes:
            try:
                assignments = list(auth_client.role_assignments.list_for_scope(candidate_scope))
                for ra in assignments:
                    pid = str(ra.principal_id or "")
                    if not pid:
                        continue
                    rdef_id = str(ra.role_definition_id or "")
                    rguid = rdef_id.rsplit("/", 1)[-1]
                    if rguid not in role_name_cache:
                        try:
                            rd = auth_client.role_definitions.get_by_id(rdef_id)
                            role_name_cache[rguid] = rd.role_name or rguid
                        except Exception as exc:
                            _record_collector_error(collector_errors, "role_definitions", rdef_id, exc)
                            role_name_cache[rguid] = rguid
                    rname = role_name_cache[rguid]
                    role_by_principal.setdefault(pid, []).append(
                        RoleAssignmentInfo(
                            role_name=rname,
                            role_guid=rguid,
                            scope=str(ra.scope or ""),
                            is_privileged=rname in PRIVILEGED_ROLES,
                        )
                    )
                    rbac_count += 1
                break
            except Exception as exc:
                _record_collector_error(collector_errors, "role_assignments", candidate_scope, exc)
                continue
    _record_telemetry(
        collector_telemetry,
        stage="control_plane",
        collector="rbac_assignments",
        api_or_table="Microsoft.Authorization/roleAssignments",
        api_version="2022-04-01",
        status="ok" if rbac_count else "empty",
        start_ts=rbac_t0,
        row_count=rbac_count,
    )

    ai_accounts: list[dict[str, Any]] = []
    foundry_projects: list[dict[str, Any]] = []
    compute_apps: list[dict[str, Any]] = []
    workspaces: list[dict[str, Any]] = []
    flow_logs: list[dict[str, Any]] = []
    vnets: list[dict[str, Any]] = []
    nsgs: list[dict[str, Any]] = []
    azure_firewalls: list[dict[str, Any]] = []
    application_gateways: list[dict[str, Any]] = []
    private_dns_zones: list[dict[str, Any]] = []
    dns_resolvers: list[dict[str, Any]] = []
    ml_workspaces: list[dict[str, Any]] = []
    ml_registries: list[dict[str, Any]] = []
    search_services: list[dict[str, Any]] = []
    apim_gateways: list[dict[str, Any]] = []
    aks_clusters: list[dict[str, Any]] = []
    container_registries: list[dict[str, Any]] = []
    private_endpoints: list[dict[str, Any]] = []
    defender_pricings: list[dict[str, Any]] = []
    storage_accounts: list[dict[str, Any]] = []
    app_insights_components: list[dict[str, Any]] = []
    key_vaults: list[dict[str, Any]] = []
    data_stores: list[dict[str, Any]] = []
    event_grid_topics: list[dict[str, Any]] = []
    purview_accounts: list[dict[str, Any]] = []
    bot_services: list[dict[str, Any]] = []
    logic_apps: list[dict[str, Any]] = []
    databricks_workspaces: list[dict[str, Any]] = []
    synapse_workspaces: list[dict[str, Any]] = []
    container_instances: list[dict[str, Any]] = []

    for r in rows:
        rtype = str(r.get("type", "")).lower()
        rid = str(r.get("id", ""))
        rg_name = str(r.get("resourceGroup") or _parse_rg(rid))
        props = r.get("properties") or {}
        identity = r.get("identity") or {}
        principal_id = str(identity.get("principalId") or "")
        tags = r.get("tags") or {}
        kind_val = str(r.get("kind") or "")
        created_at, updated_at, created_by = _extract_system_metadata(r)

        if rtype == "microsoft.cognitiveservices/accounts":
            deployments = []
            diag_enabled = False
            diag_workspace_ids: list[str] = []
            rai_policies: list[str] = []
            try:
                for d in cog_client.deployments.list(rg_name, r["name"]):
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
            except Exception as exc:
                _record_collector_error(collector_errors, "cognitiveservices_deployments", rid, exc)
            try:
                listed_policies = cog_client.rai_policies.list(rg_name, r["name"])
                rai_policies = _unique_strs(
                    [
                        str(getattr(rp, "name", None) or (rp.get("name") if isinstance(rp, dict) else rp) or "")
                        for rp in listed_policies
                    ]
                )
            except Exception as exc:
                _record_collector_error(collector_errors, "cognitiveservices_rai_policies", rid, exc)
                rai_policies = []
            if not rai_policies:
                rai_policies = _unique_strs([str(d.get("rai_policy") or "") for d in deployments])

            diag_enabled, diag_workspace_ids = _list_diagnostics_safe(
                mon_client, rid, collector_errors, "cognitiveservices_diagnostics"
            )

            raw_kind = kind_val or "OpenAI"
            service_category = COGNITIVE_SERVICE_KIND_MAP.get(raw_kind.lower(), raw_kind.lower())
            pe_conns = _extract_pe_connections(props)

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
                    "principal_id": principal_id,
                    "roles": role_by_principal.get(principal_id, []),
                    "deployments": deployments,
                    "diagnostic_settings_enabled": diag_enabled,
                    "diagnostic_workspace_ids": diag_workspace_ids,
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
            foundry_projects.append(_parse_foundry_project_row(r))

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

            compute_diag_enabled, compute_diag_ws = _list_diagnostics_safe(
                mon_client, rid, collector_errors, "compute_diagnostics"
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
                    "provisioning_state": str(props.get("provisioningState") or ""),
                    "diagnostic_settings_enabled": compute_diag_enabled,
                    "diagnostic_destinations": compute_diag_ws,
                    "runtime_stack": str((props.get("siteConfig") or {}).get("linuxFxVersion") or "")
                    if rtype == "microsoft.web/sites"
                    else "",
                    "function_names": [],
                    "easy_auth_enabled": None,
                    "easy_auth_unauthenticated_action": "",
                    "appsettings_blocked_for_reader": rtype == "microsoft.web/sites",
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

        elif rtype == "microsoft.security/pricings":
            defender_pricings.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "pricing_tier": str(props.get("pricingTier") or ""),
                    "sub_plan": str(props.get("subPlan") or ""),
                }
            )

        elif rtype == "microsoft.operationalinsights/workspaces":
            workspaces.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "customer_id": props.get("customerId", ""),
                    "resource_group": rg_name,
                    "daily_quota_gb": (props.get("workspaceCapping") or {}).get("dailyQuotaGb"),
                }
            )

        elif rtype == "microsoft.network/networkwatchers/flowlogs":
            flow_logs.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "enabled": bool(props.get("enabled", False)),
                    "target_resource_id": props.get("targetResourceId", ""),
                }
            )

        elif rtype == "microsoft.network/virtualnetworks":
            vnets.append({"id": rid, "name": r["name"], "location": r.get("location", "")})

        elif rtype == "microsoft.network/networksecuritygroups":
            sec_rules = props.get("securityRules") or []
            nsg_analysis = _analyze_nsg_rules(props)
            nsgs.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "resource_group": rg_name,
                    "location": r.get("location", ""),
                    "security_rules_count": len(sec_rules) if isinstance(sec_rules, list) else 0,
                    "allows_internet_outbound_443": nsg_analysis["allows_internet_outbound_443"],
                    "open_inbound_any_ports": nsg_analysis["open_inbound_any_ports"],
                    "custom_outbound_deny_rules": nsg_analysis["custom_outbound_deny_rules"],
                }
            )

        elif rtype == "microsoft.storage/storageaccounts":
            st_diag_ok, _ = _list_diagnostics_safe(mon_client, rid, collector_errors, "storage_diagnostics")
            storage_accounts.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "resource_group": rg_name,
                    "location": r.get("location", ""),
                    "sku": str((r.get("sku") or {}).get("name") or ""),
                    "allow_blob_public_access": bool(props.get("allowBlobPublicAccess", False)),
                    "allow_shared_key_access": props.get("allowSharedKeyAccess", True) is not False,
                    "public_network_access": str(props.get("publicNetworkAccess") or "Enabled"),
                    "minimum_tls_version": str(props.get("minimumTlsVersion") or ""),
                    "https_only": bool(props.get("supportsHttpsTrafficOnly", True)),
                    "private_endpoint_connections": _extract_pe_connections(props),
                    "diagnostic_settings_enabled": st_diag_ok,
                    "tags": tags,
                }
            )

        elif rtype == "microsoft.insights/components":
            app_insights_components.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "resource_group": rg_name,
                    "location": r.get("location", ""),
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

        elif rtype == "microsoft.keyvault/vaults":
            kv_diag_ok, _ = _list_diagnostics_safe(mon_client, rid, collector_errors, "keyvault_diagnostics")
            key_vaults.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "resource_group": rg_name,
                    "location": r.get("location", ""),
                    "sku": str(((props.get("sku") or {}).get("name")) or ""),
                    "vault_uri": str(props.get("vaultUri") or ""),
                    "enable_rbac_authorization": bool(props.get("enableRbacAuthorization", False)),
                    "enable_purge_protection": bool(props.get("enablePurgeProtection", False)),
                    "enable_soft_delete": props.get("enableSoftDelete", True) is not False,
                    "public_network_access": str(props.get("publicNetworkAccess") or "Enabled"),
                    "private_endpoint_connections": _extract_pe_connections(props),
                    "diagnostic_settings_enabled": kv_diag_ok,
                    "tags": tags,
                }
            )

        elif rtype == "microsoft.dbforpostgresql/flexibleservers":
            pg_diag_ok, _ = _list_diagnostics_safe(mon_client, rid, collector_errors, "postgresql_diagnostics")
            auth_cfg = props.get("authConfig") if isinstance(props.get("authConfig"), dict) else {}
            net_cfg = props.get("network") if isinstance(props.get("network"), dict) else {}
            data_stores.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "resource_group": rg_name,
                    "location": r.get("location", ""),
                    "store_type": "postgresql_flexible",
                    "sku": str((r.get("sku") or {}).get("name") or ""),
                    "version": str(props.get("version") or ""),
                    "public_network_access": str(
                        net_cfg.get("publicNetworkAccess") or props.get("publicNetworkAccess") or "Enabled"
                    ),
                    "ssl_enforcement": "Enabled",
                    "entra_auth_enabled": str(auth_cfg.get("activeDirectoryAuth") or "").lower() == "enabled",
                    "local_auth_disabled": str(auth_cfg.get("passwordAuth") or "").lower() == "disabled",
                    "diagnostic_settings_enabled": pg_diag_ok,
                    "tags": tags,
                }
            )

        elif rtype == "microsoft.documentdb/databaseaccounts":
            cosmos_diag_ok, _ = _list_diagnostics_safe(mon_client, rid, collector_errors, "cosmosdb_diagnostics")
            disable_local = bool(props.get("disableLocalAuth", False))
            api_props = props.get("apiProperties") if isinstance(props.get("apiProperties"), dict) else {}
            data_stores.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "resource_group": rg_name,
                    "location": r.get("location", ""),
                    "store_type": "cosmosdb",
                    "sku": str(props.get("databaseAccountOfferType") or ""),
                    "version": str(api_props.get("serverVersion") or kind_val or ""),
                    "public_network_access": str(props.get("publicNetworkAccess") or "Enabled"),
                    "ssl_enforcement": "Enabled",
                    "entra_auth_enabled": disable_local,
                    "local_auth_disabled": disable_local,
                    "diagnostic_settings_enabled": cosmos_diag_ok,
                    "tags": tags,
                }
            )

        elif rtype in ("microsoft.eventgrid/systemtopics", "microsoft.eventgrid/topics"):
            event_grid_topics.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "resource_group": rg_name,
                    "location": r.get("location", ""),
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
                    "resource_group": rg_name,
                    "location": r.get("location", ""),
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
                    "resource_group": rg_name,
                    "location": r.get("location", ""),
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
                    "resource_group": rg_name,
                    "location": r.get("location", ""),
                    "vnet_id": str((props.get("virtualNetwork") or {}).get("id") or ""),
                    "tags": tags,
                }
            )

        elif rtype == "microsoft.purview/accounts":
            pv_diag_ok, pv_diag_ws = _list_diagnostics_safe(mon_client, rid, collector_errors, "purview_diagnostics")
            endpoints = props.get("endpoints") if isinstance(props.get("endpoints"), dict) else {}
            purview_accounts.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "resource_group": rg_name,
                    "location": r.get("location", ""),
                    "public_network_access": str(props.get("publicNetworkAccess") or "Enabled"),
                    "endpoints": {str(k): str(v) for k, v in endpoints.items() if v},
                    "diagnostic_settings_enabled": pv_diag_ok,
                    "diagnostic_workspace_ids": pv_diag_ws,
                    "tags": tags,
                    "note": "Control-plane Purview metadata via ARM Reader; DSPM for AI data-plane requires Purview Data Reader.",
                }
            )

        elif rtype == "microsoft.botservice/botservices":
            bot_diag_ok, bot_diag_ws = _list_diagnostics_safe(mon_client, rid, collector_errors, "bot_diagnostics")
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
                    "diagnostic_settings_enabled": bot_diag_ok,
                    "diagnostic_workspace_ids": bot_diag_ws,
                    "tags": tags,
                    "created_at": created_at,
                    "updated_at": updated_at,
                    "created_by": created_by,
                }
            )

        elif rtype == "microsoft.logic/workflows":
            la_diag_ok, la_diag_ws = _list_diagnostics_safe(mon_client, rid, collector_errors, "logicapp_diagnostics")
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
                    "diagnostic_settings_enabled": la_diag_ok,
                    "diagnostic_workspace_ids": la_diag_ws,
                    "tags": tags,
                    "created_at": created_at,
                    "updated_at": updated_at,
                    "created_by": created_by,
                }
            )

        elif rtype == "microsoft.databricks/workspaces":
            db_diag_ok, db_diag_ws = _list_diagnostics_safe(mon_client, rid, collector_errors, "databricks_diagnostics")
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
                    "diagnostic_settings_enabled": db_diag_ok,
                    "diagnostic_workspace_ids": db_diag_ws,
                    "tags": tags,
                    "created_at": created_at,
                    "updated_at": updated_at,
                    "created_by": created_by,
                }
            )

        elif rtype == "microsoft.synapse/workspaces":
            syn_diag_ok, syn_diag_ws = _list_diagnostics_safe(mon_client, rid, collector_errors, "synapse_diagnostics")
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
                    "diagnostic_settings_enabled": syn_diag_ok,
                    "diagnostic_workspace_ids": syn_diag_ws,
                    "tags": tags,
                    "created_at": created_at,
                    "updated_at": updated_at,
                    "created_by": created_by,
                }
            )

        elif rtype == "microsoft.containerinstance/containergroups":
            aci_diag_ok, aci_diag_ws = _list_diagnostics_safe(mon_client, rid, collector_errors, "aci_diagnostics")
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
                "diagnostic_settings_enabled": aci_diag_ok,
                "diagnostic_destinations": aci_diag_ws,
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
                    "diagnostic_settings_enabled": aci_diag_ok,
                    "diagnostic_destinations": aci_diag_ws,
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

    arm_token = get_bearer_token(cred, ARM_SCOPE)

    foundry_t0 = time.perf_counter()
    foundry_projects, foundry_agents, foundry_dp_opt_in = _enrich_foundry_projects_and_agents(
        cred, arm_token, ai_accounts, foundry_projects, collector_errors
    )
    _record_telemetry(
        collector_telemetry,
        stage="control_plane",
        collector="foundry_discovery",
        api_or_table="projects+agents",
        api_version="2025-06-01/v2",
        status="ok" if (foundry_projects or foundry_agents) else "empty",
        start_ts=foundry_t0,
        row_count=len(foundry_projects) + len(foundry_agents),
        note=f"dataplane_opt_in={foundry_dp_opt_in}",
    )

    aml_t0 = time.perf_counter()
    aml_details = _enrich_aml_workspaces(mon_client, arm_token, ml_workspaces, collector_errors)
    _record_telemetry(
        collector_telemetry,
        stage="control_plane",
        collector="aml_discovery",
        api_or_table="onlineEndpoints+batchEndpoints+models+jobs",
        api_version="2024-04-01",
        status="ok" if ml_workspaces else "empty",
        start_ts=aml_t0,
        row_count=len(aml_details["online_endpoints"]) + len(aml_details["models"]) + len(aml_details["jobs"]),
        note=f"workspaces={len(ml_workspaces)}",
    )

    apim_t0 = time.perf_counter()
    _enrich_apim_gateways(mon_client, arm_token, apim_gateways, collector_errors, collector_telemetry)
    _record_telemetry(
        collector_telemetry,
        stage="control_plane",
        collector="apim_discovery",
        api_or_table="apis+backends+diagnostics",
        api_version="2024-05-01",
        status="ok" if apim_gateways else "empty",
        start_ts=apim_t0,
        row_count=len(apim_gateways),
    )

    _enrich_bot_services(arm_token, bot_services, collector_errors, collector_telemetry)

    acr_t0 = time.perf_counter()
    primary_sub = discovered_subs[0] if discovered_subs else cfg.subscription_id
    _enrich_container_registries(
        mon_client, arm_token, primary_sub, container_registries, compute_apps, collector_errors
    )
    _record_telemetry(
        collector_telemetry,
        stage="control_plane",
        collector="acr_discovery",
        api_or_table="assessments+container_images",
        api_version="2021-06-01",
        status="ok" if container_registries else "empty",
        start_ts=acr_t0,
        row_count=len(container_registries),
    )

    _enrich_web_sites(arm_token, compute_apps, collector_errors, collector_telemetry)
    ai_connections = _enrich_ai_connections(
        arm_token, ai_accounts, foundry_projects, ml_workspaces, collector_errors, collector_telemetry
    )

    pol_t0 = time.perf_counter()
    policy_compliance = _collect_policy_compliance(arm_token, primary_sub, collector_errors)
    _record_telemetry(
        collector_telemetry,
        stage="control_plane",
        collector="policy_insights",
        api_or_table="Microsoft.PolicyInsights/policyStates/latest/queryResults",
        api_version="2024-10-01",
        status="ok" if policy_compliance.get("states") else str(policy_compliance.get("status") or "empty"),
        start_ts=pol_t0,
        row_count=len(policy_compliance.get("states") or []),
    )

    act_t0 = time.perf_counter()
    arm_activity_events = _collect_arm_activity_log(arm_token, primary_sub, collector_errors)
    network_change_events = _extract_network_change_events(arm_activity_events)
    _record_telemetry(
        collector_telemetry,
        stage="control_plane",
        collector="arm_activity_log",
        api_or_table="Microsoft.Insights/eventtypes/management/values",
        api_version="2015-04-01",
        status="ok" if arm_activity_events else "empty",
        start_ts=act_t0,
        row_count=len(arm_activity_events),
        note=f"network_mutations={len(network_change_events)}",
    )

    defender_pricings = _collect_defender_pricings(
        arm_token, primary_sub, defender_pricings, collector_errors, collector_telemetry
    )
    defender_alerts = _collect_defender_alerts(arm_token, primary_sub, collector_errors, collector_telemetry)
    cost_management = _collect_cost_management_ai_spend(arm_token, primary_sub, collector_errors, collector_telemetry)
    entra_identity = collect_entra_identity_posture(cred, cfg.tenant_id, collector_telemetry)
    acr_sbom = collect_acr_sbom_inspection(cred, cfg.tenant_id, container_registries, collector_telemetry)
    aks_gpu = collect_aks_gpu_workloads(aks_clusters, collector_telemetry)

    return {
        "ai_accounts": ai_accounts,
        "foundry_projects": foundry_projects,
        "foundry_agents": foundry_agents,
        "foundry_dataplane_opt_in": foundry_dp_opt_in,
        "compute_apps": compute_apps,
        "workspaces": workspaces,
        "flow_logs": flow_logs,
        "vnets": vnets,
        "nsgs": nsgs,
        "azure_firewalls": azure_firewalls,
        "application_gateways": application_gateways,
        "private_dns_zones": private_dns_zones,
        "dns_resolvers": dns_resolvers,
        "ml_workspaces": ml_workspaces,
        "ml_registries": ml_registries,
        "ml_online_endpoints": aml_details["online_endpoints"],
        "ml_batch_endpoints": aml_details["batch_endpoints"],
        "ml_models": aml_details["models"],
        "ml_jobs": aml_details["jobs"],
        "ml_model_monitors": aml_details["model_monitors"],
        "search_services": search_services,
        "apim_gateways": apim_gateways,
        "aks_clusters": aks_clusters,
        "container_registries": container_registries,
        "private_endpoints": private_endpoints,
        "defender_pricings": defender_pricings,
        "defender_alerts": defender_alerts,
        "cost_management": cost_management,
        "entra_identity": entra_identity,
        "acr_sbom": acr_sbom,
        "aks_gpu": aks_gpu,
        "storage_accounts": storage_accounts,
        "app_insights_components": app_insights_components,
        "key_vaults": key_vaults,
        "data_stores": data_stores,
        "event_grid_topics": event_grid_topics,
        "purview_accounts": purview_accounts,
        "bot_services": bot_services,
        "logic_apps": logic_apps,
        "databricks_workspaces": databricks_workspaces,
        "synapse_workspaces": synapse_workspaces,
        "container_instances": container_instances,
        "ai_connections": ai_connections,
        "policy_compliance": policy_compliance,
        "arm_activity_events": arm_activity_events,
        "network_change_events": network_change_events,
        "collector_errors": collector_errors,
        "collector_telemetry": collector_telemetry,
    }
