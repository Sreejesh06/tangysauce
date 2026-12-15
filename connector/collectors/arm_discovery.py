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
from typing import Any
from urllib.parse import quote

from azure.mgmt.authorization import AuthorizationManagementClient
from azure.mgmt.cognitiveservices import CognitiveServicesManagementClient
from azure.mgmt.monitor import MonitorManagementClient
from azure.mgmt.resourcegraph import ResourceGraphClient
from azure.mgmt.resourcegraph.models import QueryRequest

from collectors.azure_rest import (
    ARM_SCOPE,
    AzureRestError,
    FOUNDRY_DATAPLANE_SCOPE,
    arm_get_paginated,
    arm_post_json,
    get_bearer_token,
)
from config import ConnectorConfig, is_foundry_dataplane_enabled
from models import RoleAssignmentInfo
from registry import (
    AI_PACKAGE_HINTS,
    COGNITIVE_SERVICE_KIND_MAP,
    DISCOVERED_ARM_RESOURCE_TYPES,
    KNOWN_ROLE_NAMES,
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


def _list_diagnostics_safe(mon_client: MonitorManagementClient, resource_id: str) -> tuple[bool, list[str]]:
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
    except Exception:
        return False, []


def _record_collector_error(
    collector_errors: list[dict[str, str]],
    collector: str,
    resource_id: str,
    exc: Exception,
) -> None:
    collector_errors.append(
        {
            "collector": collector,
            "resource_id": resource_id,
            "error": str(exc)[:240],
        }
    )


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

    return {
        "online_endpoints": online_endpoints,
        "batch_endpoints": batch_endpoints,
        "models": models,
        "jobs": jobs,
    }


def _enrich_apim_gateways(
    mon_client: MonitorManagementClient,
    arm_token: str | None,
    apim_gateways: list[dict[str, Any]],
    collector_errors: list[dict[str, str]],
) -> None:
    ext_domains = get_external_ai_domains()
    for gw in apim_gateways:
        rid = str(gw.get("id") or "")
        diag_ok, diag_ws_ids = _list_diagnostics_safe(mon_client, rid)
        gw["diagnostic_settings_enabled"] = diag_ok
        gw["diagnostic_workspace_ids"] = diag_ws_ids
        gw["apis"] = []
        gw["backends"] = []
        gw["diagnostics"] = []
        gw["ai_routes_detected"] = False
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


def discover_control_plane(cfg: ConnectorConfig) -> dict[str, Any]:
    """Crawl Azure Resource Graph, AI deployments, diagnostics, and MI RBAC."""
    cred = cfg.build_credential()
    rg_client = ResourceGraphClient(cred)
    cog_client = CognitiveServicesManagementClient(cred, cfg.subscription_id)
    mon_client = MonitorManagementClient(cred, cfg.subscription_id)
    auth_client = AuthorizationManagementClient(cred, cfg.subscription_id)

    arm_type_list = format_kql_string_list(DISCOVERED_ARM_RESOURCE_TYPES)
    kql = f"""
    Resources
    | where type in~ ({arm_type_list})
    | project id, name, type, location, resourceGroup, kind, sku, identity, tags, properties, systemData
    """
    resp = rg_client.resources(QueryRequest(subscriptions=[cfg.subscription_id], query=kql))
    rows: list[dict[str, Any]] = list(resp.data or [])

    # Build role assignment index keyed by principal_id across subscription (with RG fallback)
    role_by_principal: dict[str, list[RoleAssignmentInfo]] = {}
    role_name_cache = dict(KNOWN_ROLE_NAMES)
    sub_scope = f"/subscriptions/{cfg.subscription_id}"
    rg_scope = f"{sub_scope}/resourceGroups/{cfg.resource_group}"
    for candidate_scope in (sub_scope, rg_scope):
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
                    except Exception:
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
            break
        except Exception:
            continue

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
    collector_errors: list[dict[str, str]] = []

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
            except Exception:
                pass
            try:
                listed_policies = cog_client.rai_policies.list(rg_name, r["name"])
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

            try:
                diags = list(mon_client.diagnostic_settings.list(rid))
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
            nsgs.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "resource_group": rg_name,
                    "location": r.get("location", ""),
                    "security_rules_count": len(sec_rules) if isinstance(sec_rules, list) else 0,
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

    arm_token = get_bearer_token(cred, ARM_SCOPE)
    foundry_projects, foundry_agents, foundry_dp_opt_in = _enrich_foundry_projects_and_agents(
        cred, arm_token, ai_accounts, foundry_projects, collector_errors
    )
    aml_details = _enrich_aml_workspaces(mon_client, arm_token, ml_workspaces, collector_errors)
    _enrich_apim_gateways(mon_client, arm_token, apim_gateways, collector_errors)
    _enrich_container_registries(
        mon_client, arm_token, cfg.subscription_id, container_registries, compute_apps, collector_errors
    )
    policy_compliance = _collect_policy_compliance(arm_token, cfg.subscription_id, collector_errors)
    arm_activity_events = _collect_arm_activity_log(arm_token, cfg.subscription_id, collector_errors)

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
        "search_services": search_services,
        "apim_gateways": apim_gateways,
        "aks_clusters": aks_clusters,
        "container_registries": container_registries,
        "private_endpoints": private_endpoints,
        "defender_pricings": defender_pricings,
        "policy_compliance": policy_compliance,
        "arm_activity_events": arm_activity_events,
        "collector_errors": collector_errors,
    }
