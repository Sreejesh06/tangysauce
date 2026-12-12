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
from typing import Any

from azure.mgmt.authorization import AuthorizationManagementClient
from azure.mgmt.cognitiveservices import CognitiveServicesManagementClient
from azure.mgmt.monitor import MonitorManagementClient
from azure.mgmt.resourcegraph import ResourceGraphClient
from azure.mgmt.resourcegraph.models import QueryRequest

from config import ConnectorConfig
from models import RoleAssignmentInfo

KNOWN_ROLE_NAMES = {
    "acdd72a7-3385-48ef-bd42-f606fba81ae7": "Reader",
    "b24988ac-6180-42a0-ab88-20f7382dd24c": "Contributor",
    "8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner",
    "5e0bd9bd-7b93-4f28-af87-19fc36ad61bd": "Cognitive Services OpenAI User",
    "25fbc0a9-bd7c-42a3-aa1a-3b75d497ee68": "Cognitive Services Contributor",
    "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1": "Storage Blob Data Reader",
    "ba92f5b4-2d11-453d-a403-e96b0029c9fe": "Storage Blob Data Contributor",
}

PRIVILEGED_ROLES = {
    "Owner",
    "Contributor",
    "Cognitive Services Contributor",
    "Storage Blob Data Contributor",
    "Key Vault Secrets User",
    "Key Vault Administrator",
}


def _parse_rg(resource_id: str) -> str:
    m = re.search(r"/resourceGroups/([^/]+)", resource_id, re.IGNORECASE)
    return m.group(1) if m else ""


def discover_control_plane(cfg: ConnectorConfig) -> dict[str, Any]:
    """Crawl Azure Resource Graph, AI deployments, diagnostics, and MI RBAC."""
    cred = cfg.build_credential()
    rg_client = ResourceGraphClient(cred)
    cog_client = CognitiveServicesManagementClient(cred, cfg.subscription_id)
    mon_client = MonitorManagementClient(cred, cfg.subscription_id)
    auth_client = AuthorizationManagementClient(cred, cfg.subscription_id)

    kql = """
    Resources
    | where type in~ (
        'microsoft.cognitiveservices/accounts',
        'microsoft.machinelearningservices/workspaces',
        'microsoft.app/containerapps',
        'microsoft.web/sites',
        'microsoft.compute/virtualmachines',
        'microsoft.operationalinsights/workspaces',
        'microsoft.insights/components',
        'microsoft.network/virtualnetworks',
        'microsoft.network/networksecuritygroups',
        'microsoft.network/networkwatchers/flowlogs',
        'microsoft.storage/storageaccounts'
    )
    | project id, name, type, location, resourceGroup, kind, sku, identity, tags, properties
    """
    resp = rg_client.resources(QueryRequest(subscriptions=[cfg.subscription_id], query=kql))
    rows: list[dict[str, Any]] = list(resp.data or [])

    # Build role assignment index keyed by principal_id
    role_by_principal: dict[str, list[RoleAssignmentInfo]] = {}
    role_name_cache = dict(KNOWN_ROLE_NAMES)
    scope = f"/subscriptions/{cfg.subscription_id}/resourceGroups/{cfg.resource_group}"
    try:
        for ra in auth_client.role_assignments.list_for_scope(scope):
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
    except Exception:
        pass

    ai_accounts: list[dict[str, Any]] = []
    compute_apps: list[dict[str, Any]] = []
    workspaces: list[dict[str, Any]] = []
    flow_logs: list[dict[str, Any]] = []
    vnets: list[dict[str, Any]] = []
    nsgs: list[dict[str, Any]] = []

    for r in rows:
        rtype = str(r.get("type", "")).lower()
        rid = str(r.get("id", ""))
        rg_name = str(r.get("resourceGroup") or _parse_rg(rid))
        props = r.get("properties") or {}
        identity = r.get("identity") or {}
        principal_id = str(identity.get("principalId") or "")

        if rtype == "microsoft.cognitiveservices/accounts":
            deployments = []
            diag_enabled = False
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
                diags = list(mon_client.diagnostic_settings.list(rid))
                diag_enabled = len(diags) > 0
            except Exception:
                pass

            ai_accounts.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "kind": r.get("kind", "OpenAI"),
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "endpoint": props.get("endpoint", ""),
                    "disable_local_auth": bool(props.get("disableLocalAuth", False)),
                    "public_network_access": props.get("publicNetworkAccess", "Enabled"),
                    "deployments": deployments,
                    "diagnostic_settings_enabled": diag_enabled,
                }
            )

        elif rtype in ("microsoft.app/containerapps", "microsoft.web/sites", "microsoft.compute/virtualmachines"):
            # Inspect container env var NAMES (never secret values) for APM instrumentation check
            env_names: list[str] = []
            container_images: list[str] = []
            fqdn = ""
            if rtype == "microsoft.app/containerapps":
                fqdn = ((props.get("configuration") or {}).get("ingress") or {}).get("fqdn", "")
                for c in (props.get("template") or {}).get("containers") or []:
                    container_images.append(str(c.get("image", "")))
                    for ev in c.get("env") or []:
                        if ev.get("name"):
                            env_names.append(str(ev["name"]))
            elif rtype == "microsoft.web/sites":
                fqdn = props.get("defaultHostName", "")
                linux_fx = ((props.get("siteConfig") or {}).get("linuxFxVersion")) or ""
                if linux_fx:
                    container_images.append(str(linux_fx))

            compute_apps.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "type": rtype,
                    "location": r.get("location", ""),
                    "resource_group": rg_name,
                    "fqdn": fqdn,
                    "tags": r.get("tags") or {},
                    "principal_id": principal_id,
                    "roles": role_by_principal.get(principal_id, []),
                    "env_var_names": env_names,
                    "container_images": container_images,
                    "has_app_insights_env": (
                        "APPLICATIONINSIGHTS_CONNECTION_STRING" in env_names
                        and "DISABLE_APP_INSIGHTS" not in env_names
                    ),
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
            nsgs.append(
                {
                    "id": rid,
                    "name": r["name"],
                    "resource_group": rg_name,
                    "location": r.get("location", ""),
                }
            )

    return {
        "ai_accounts": ai_accounts,
        "compute_apps": compute_apps,
        "workspaces": workspaces,
        "flow_logs": flow_logs,
        "vnets": vnets,
        "nsgs": nsgs,
    }
