"""
Stage 1b: Reader-only ARM REST enrichment for resources found by Resource Graph.

Ported from the demo branch onto the shared `AzureRestClient`:

* every subscription-scoped call (Policy, Activity Log, Defender, Cost) runs for
  every subscription in scope, not just the primary one;
* per-resource calls run on a bounded thread pool;
* every call records one telemetry row and paging is never silently capped;
* failures never abort the scan: they land in `collector_errors` / telemetry.

API versions live in `API_VERSIONS` so upgrades are a one-line change.
"""

from __future__ import annotations

import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable, TypeVar
from urllib.parse import quote

from collectors.azure_rest import (
    ARM_BASE,
    FOUNDRY_DATAPLANE_SCOPE,
    AzureRestClient,
    AzureRestError,
    PageResult,
    get_bearer_token,
    paginated_with_telemetry,
)
from collectors.telemetry import record_collector_error, record_telemetry

T = TypeVar("T")

# Latest stable versions reported by each provider's ARM metadata (checked 2026-12-16).
# diagnostic_settings stays on 2021-05-01-preview: the only stable one is 2016-09-01.
# apim, policy_insights, security_alerts and activity_log are already their latest stable.
API_VERSIONS: dict[str, str] = {
    "diagnostic_settings": "2021-05-01-preview",
    "web": "2026-08-01",
    "cognitive_services": "2026-11-01",
    "machine_learning": "2026-11-01",
    "apim": "2024-05-01",
    "security_assessments": "2025-05-04",
    "security_pricings": "2026-07-01",
    "security_alerts": "2022-01-01",
    "policy_insights": "2024-10-01",
    "activity_log": "2015-04-01",
    "cost_management": "2026-08-01",
    "foundry_agents": "v1",
    # Older Foundry projects reject api-version=v1 with HTTP 400; the classic assistants API answers.
    "foundry_agents_legacy": "2025-05-01",
}

ACTIVITY_TRACKED_PROVIDERS = frozenset(
    {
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
        "MICROSOFT.KEYVAULT",
    }
)

# Only the fields we read: cuts Activity Log payloads (and paging time) several-fold.
ACTIVITY_LOG_SELECT = ",".join(
    (
        "eventTimestamp", "caller", "operationName", "status", "resourceId",
        "resourceProviderName", "category", "eventDataId", "correlationId",
    )
)

NETWORK_MUTATION_KEYWORDS = (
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

AI_COST_SERVICE_KEYWORDS = (
    "cognitive",
    "openai",
    "machine learning",
    "foundry",
    "azure ai",
    "search",
    "gpu",
    "container apps",
    "api management",
    "functions",
)

_COST_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
COST_CACHE_TTL_SECONDS = 900.0


def _env_flag(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def is_foundry_dataplane_enabled() -> bool:
    """Agent listing needs a Foundry data-plane role above Reader: opt-in only."""
    return _env_flag("CONNECTOR_ENABLE_FOUNDRY_DATAPLANE", False)


def is_cost_management_enabled() -> bool:
    return _env_flag("CONNECTOR_ENABLE_COST_MANAGEMENT", True)


def _unique(values: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(v for v in (str(x or "").strip() for x in values) if v))


@dataclass
class EnrichContext:
    rest: AzureRestClient | None
    cred: Any
    subscription_ids: list[str]
    telemetry: list[dict[str, Any]] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    max_workers: int = 8

    def pmap(self, fn: Callable[[Any], T], items: Iterable[Any]) -> list[T]:
        items = list(items)
        if len(items) <= 1 or self.max_workers <= 1:
            return [fn(i) for i in items]
        with ThreadPoolExecutor(max_workers=min(self.max_workers, len(items))) as pool:
            return list(pool.map(fn, items))

    def pages(self, url: str, *, collector: str, api: str, version_key: str, body: dict[str, Any] | None = None,
              method: str = "GET") -> PageResult:
        assert self.rest is not None
        return paginated_with_telemetry(
            self.rest,
            url,
            telemetry_out=self.telemetry,
            stage="control_plane",
            collector=collector,
            api_or_table=api,
            api_version=API_VERSIONS[version_key],
            body=body,
            method=method,
        )

    def skipped(self, collector: str, api: str, version_key: str, note: str) -> None:
        record_telemetry(
            self.telemetry,
            stage="control_plane",
            collector=collector,
            api_or_table=api,
            api_version=API_VERSIONS[version_key],
            status="skipped",
            start_ts=time.perf_counter(),
            note=note,
        )


def _v(key: str) -> str:
    return f"api-version={API_VERSIONS[key]}"


def _quiet_404(exc: AzureRestError) -> bool:
    """400/404 on optional sub-resources means 'feature not present', not a failure."""
    return exc.status_code in (400, 404)


# ---------------------------------------------------------------------------
# Diagnostic settings (batched, parallel)
# ---------------------------------------------------------------------------

def enrich_diagnostic_settings(ctx: EnrichContext, resources: list[dict[str, Any]]) -> None:
    """Set diagnostic_settings_enabled / diagnostic_workspace_ids on every resource dict."""
    targets = [r for r in resources if r.get("id") and "diagnostic_settings_enabled" not in r]
    if not targets:
        return
    if ctx.rest is None:
        for r in targets:
            r["diagnostic_settings_enabled"] = False
            r["diagnostic_workspace_ids"] = []
        return
    t0 = time.perf_counter()

    def _one(res: dict[str, Any]) -> bool:
        rid = str(res["id"])
        try:
            items = ctx.rest.get_paginated(  # type: ignore[union-attr]
                f"{ARM_BASE}{rid}/providers/Microsoft.Insights/diagnosticSettings?{_v('diagnostic_settings')}"
            ).items
        except AzureRestError as exc:
            if not _quiet_404(exc):
                record_collector_error(ctx.errors, "diagnostic_settings", rid, exc)
            items = []
        res["diagnostic_settings_enabled"] = bool(items)
        res["diagnostic_workspace_ids"] = _unique(
            str((i.get("properties") or {}).get("workspaceId") or "") for i in items
        )
        return bool(items)

    enabled = sum(ctx.pmap(_one, targets))
    record_telemetry(
        ctx.telemetry,
        stage="control_plane",
        collector="diagnostic_settings",
        api_or_table="Microsoft.Insights/diagnosticSettings",
        api_version=API_VERSIONS["diagnostic_settings"],
        status="ok" if enabled else "empty",
        start_ts=t0,
        row_count=enabled,
        note=f"resources={len(targets)}",
    )


# ---------------------------------------------------------------------------
# App Service / Functions
# ---------------------------------------------------------------------------

def enrich_web_sites(ctx: EnrichContext, compute_apps: list[dict[str, Any]]) -> None:
    """Runtime stack, function names and Easy Auth via Reader-allowed GETs.

    POST .../config/appsettings/list needs Microsoft.Web/sites/config/list/Action
    (above Reader), so app settings are never read here.
    """
    web_apps = [a for a in compute_apps if a.get("type") == "microsoft.web/sites"]
    for app in web_apps:
        app.setdefault("runtime_stack", "")
        app.setdefault("function_names", [])
        app.setdefault("easy_auth_enabled", None)
        app.setdefault("easy_auth_unauthenticated_action", "")
        app["appsettings_blocked_for_reader"] = True
    if not web_apps:
        return
    if ctx.rest is None:
        ctx.skipped("web_sites", "Microsoft.Web/sites", "web", "no ARM token")
        return
    t0 = time.perf_counter()

    def _one(app: dict[str, Any]) -> bool:
        rid = str(app.get("id") or "")
        ok = False
        try:
            cfg_payload = ctx.rest.get_json(f"{ARM_BASE}{rid}/config/web?{_v('web')}")  # type: ignore[union-attr]
            cprops = cfg_payload.get("properties") if isinstance(cfg_payload.get("properties"), dict) else cfg_payload
            linux_fx = str(cprops.get("linuxFxVersion") or "")
            candidates = [
                linux_fx,
                str(cprops.get("windowsFxVersion") or ""),
                f"python:{cprops['pythonVersion']}" if cprops.get("pythonVersion") else "",
                f"node:{cprops['nodeVersion']}" if cprops.get("nodeVersion") else "",
                f"java:{cprops['javaVersion']}" if cprops.get("javaVersion") else "",
                f"dotnet:{cprops['netFrameworkVersion']}" if cprops.get("netFrameworkVersion") and not linux_fx else "",
            ]
            app["runtime_stack"] = next((c for c in candidates if c), "")
            if linux_fx and linux_fx not in (app.get("container_images") or []):
                app.setdefault("container_images", []).append(linux_fx)
            ok = True
        except AzureRestError as exc:
            record_collector_error(ctx.errors, "web_site_config", rid, exc)
        if app.get("is_function_app"):
            try:
                fns = ctx.rest.get_paginated(f"{ARM_BASE}{rid}/functions?{_v('web')}").items  # type: ignore[union-attr]
                app["function_names"] = _unique(str(f.get("name") or "").rsplit("/", 1)[-1] for f in fns)
            except AzureRestError as exc:
                record_collector_error(ctx.errors, "web_site_functions", rid, exc)
        try:
            auth = ctx.rest.get_json(f"{ARM_BASE}{rid}/authsettingsV2?{_v('web')}")  # type: ignore[union-attr]
            aprops = auth.get("properties") if isinstance(auth.get("properties"), dict) else auth
            platform = aprops.get("platform") if isinstance(aprops.get("platform"), dict) else {}
            gv = aprops.get("globalValidation") if isinstance(aprops.get("globalValidation"), dict) else {}
            if "enabled" in platform:
                app["easy_auth_enabled"] = bool(platform["enabled"])
            app["easy_auth_unauthenticated_action"] = str(gv.get("unauthenticatedClientAction") or "")
        except AzureRestError as exc:
            record_collector_error(ctx.errors, "web_site_authsettings", rid, exc)
        return ok

    ok_count = sum(ctx.pmap(_one, web_apps))
    record_telemetry(
        ctx.telemetry,
        stage="control_plane",
        collector="web_sites",
        api_or_table="Microsoft.Web/sites/config/web+functions+authsettingsV2",
        api_version=API_VERSIONS["web"],
        status="ok" if ok_count else "empty",
        start_ts=t0,
        row_count=ok_count,
        note=f"web_apps={len(web_apps)}",
    )


# ---------------------------------------------------------------------------
# Foundry / AI Hub / AML connections
# ---------------------------------------------------------------------------

def collect_ai_connections(
    ctx: EnrichContext,
    ai_accounts: list[dict[str, Any]],
    foundry_projects: list[dict[str, Any]],
    ml_workspaces: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Connection metadata (category, target, auth type) - never secret values."""
    if ctx.rest is None:
        ctx.skipped("ai_connections", "connections", "cognitive_services", "no ARM token")
        return []
    targets: list[tuple[str, str, str]] = []
    for acct in ai_accounts:
        if acct.get("id") and (acct.get("allow_project_management") or str(acct.get("kind") or "").lower() in ("aiservices", "foundry")):
            targets.append((str(acct["id"]), str(acct.get("name") or ""), "cognitive_services"))
    targets += [(str(p["id"]), str(p.get("name") or ""), "cognitive_services") for p in foundry_projects if p.get("id")]
    targets += [(str(w["id"]), str(w.get("name") or ""), "machine_learning") for w in ml_workspaces if w.get("id")]
    t0 = time.perf_counter()

    def _one(target: tuple[str, str, str]) -> list[dict[str, Any]]:
        parent_id, parent_name, vkey = target
        try:
            items = ctx.rest.get_paginated(f"{ARM_BASE}{parent_id}/connections?{_v(vkey)}").items  # type: ignore[union-attr]
        except AzureRestError as exc:
            if not _quiet_404(exc):
                record_collector_error(ctx.errors, "ai_connections", parent_id, exc)
            return []
        out = []
        for item in items:
            props = item.get("properties") if isinstance(item.get("properties"), dict) else {}
            conn_id = str(item.get("id") or f"{parent_id}/connections/{item.get('name', '')}")
            out.append(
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
        return out

    seen: set[str] = set()
    connections: list[dict[str, Any]] = []
    for batch in ctx.pmap(_one, targets):
        for c in batch:
            if c["id"].lower() not in seen:
                seen.add(c["id"].lower())
                connections.append(c)
    record_telemetry(
        ctx.telemetry,
        stage="control_plane",
        collector="ai_connections",
        api_or_table="connections",
        api_version=f"{API_VERSIONS['cognitive_services']}/{API_VERSIONS['machine_learning']}",
        status="ok" if connections else "empty",
        start_ts=t0,
        row_count=len(connections),
        note=f"parents={len(targets)}",
    )
    return connections


# ---------------------------------------------------------------------------
# Foundry projects + agents
# ---------------------------------------------------------------------------

def _parse_foundry_project(item: dict[str, Any], acct: dict[str, Any]) -> dict[str, Any]:
    rid = str(item.get("id") or "")
    props = item.get("properties") or {}
    endpoints = props.get("endpoints") if isinstance(props.get("endpoints"), dict) else {}
    sys_data = item.get("systemData") or {}
    m = re.search(r"(.*/providers/Microsoft\.CognitiveServices/accounts/([^/]+))/projects/", rid, re.IGNORECASE)
    return {
        "id": rid,
        "name": str(item.get("name") or rid).rsplit("/", 1)[-1],
        "type": "microsoft.cognitiveservices/accounts/projects",
        "parent_account": m.group(2) if m else str(acct.get("name") or ""),
        "account_id": m.group(1) if m else str(acct.get("id") or ""),
        "display_name": str(props.get("displayName") or ""),
        "description": str(props.get("description") or ""),
        "is_default": bool(props.get("isDefault", False)),
        "location": str(item.get("location") or acct.get("location") or ""),
        "resource_group": str(acct.get("resource_group") or ""),
        "endpoint": str(endpoints.get("AI Foundry API") or props.get("endpoint") or ""),
        "principal_id": str((item.get("identity") or {}).get("principalId") or ""),
        "roles": [],
        "provisioning_state": str(props.get("provisioningState") or ""),
        "tags": item.get("tags") or {},
        "created_at": str(sys_data.get("createdAt") or ""),
        "updated_at": str(sys_data.get("lastModifiedAt") or ""),
        "created_by": str(sys_data.get("createdBy") or ""),
    }


def _clean_agent(ag: dict[str, Any], proj: dict[str, Any]) -> dict[str, Any]:
    latest = (ag.get("versions") or {}).get("latest") or {}
    defn = latest.get("definition") if isinstance(latest, dict) and isinstance(latest.get("definition"), dict) else ag
    tool_names = []
    for t in defn.get("tools") or ag.get("tools") or []:
        if isinstance(t, dict):
            tool_names.append(str(t.get("name") or (t.get("function") or {}).get("name") or t.get("type") or ""))
        elif isinstance(t, str):
            tool_names.append(t)
    inst = ag.get("instance_identity") or {}
    blueprint = ag.get("blueprint") or {}
    out: dict[str, Any] = {
        "id": str(ag.get("id") or ag.get("agent_guid") or ag.get("name") or ""),
        "name": str(ag.get("name") or ag.get("id") or ""),
        "model": str(defn.get("model") or ag.get("model") or ""),
        "kind": str(defn.get("kind") or ag.get("kind") or "prompt"),
        "project_name": proj["name"],
        "project_id": proj["id"],
        "account_name": proj.get("parent_account", ""),
        "tools": _unique(tool_names),
        # Length only: instructions can hold sensitive business logic.
        "instructions_length": len(str(defn.get("instructions") or ag.get("instructions") or "")),
        "created_at": str((latest or {}).get("created_at") or ag.get("created_at") or ""),
    }
    if ag.get("agent_guid"):
        out["agent_guid"] = str(ag["agent_guid"])
    if isinstance(inst, dict) and inst.get("principal_id"):
        out["instance_identity_principal_id"] = str(inst["principal_id"])
    if isinstance(blueprint, dict) and blueprint.get("id"):
        out["blueprint_id"] = str(blueprint["id"])
    return out


def enrich_foundry_projects_and_agents(
    ctx: EnrichContext,
    ai_accounts: list[dict[str, Any]],
    foundry_projects: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Merge ARM-listed projects into `foundry_projects` (in place) and return agents.

    Agent listing is data-plane and needs a role above Reader, so it only runs when
    CONNECTOR_ENABLE_FOUNDRY_DATAPLANE=1; each project carries its discovery status.
    """
    by_id = {str(p["id"]).lower(): p for p in foundry_projects if p.get("id")}
    foundry_accounts = [a for a in ai_accounts if a.get("id") and str(a.get("kind") or "").lower() in ("aiservices", "foundry")]
    if ctx.rest is not None and foundry_accounts:
        def _list(acct: dict[str, Any]) -> list[dict[str, Any]]:
            try:
                items = ctx.rest.get_paginated(  # type: ignore[union-attr]
                    f"{ARM_BASE}{acct['id']}/projects?{_v('cognitive_services')}"
                ).items
            except AzureRestError as exc:
                if not _quiet_404(exc):
                    record_collector_error(ctx.errors, "foundry_projects", str(acct["id"]), exc)
                return []
            return [_parse_foundry_project(i, acct) for i in items]

        for batch in ctx.pmap(_list, foundry_accounts):
            for proj in batch:
                key = proj["id"].lower()
                if key and key not in by_id:
                    by_id[key] = proj
                    foundry_projects.append(proj)
                elif key in by_id:
                    for k in ("endpoint", "account_id"):
                        if proj.get(k) and not by_id[key].get(k):
                            by_id[key][k] = proj[k]

    for proj in foundry_projects:
        proj.setdefault("agents", [])
        proj.setdefault("agent_discovery_status", "disabled_by_default")
        proj.setdefault("agent_discovery_note", "")

    if not is_foundry_dataplane_enabled():
        for proj in foundry_projects:
            proj["agent_discovery_note"] = (
                "Agent listing needs a Foundry data-plane role (agents/read). "
                "Set CONNECTOR_ENABLE_FOUNDRY_DATAPLANE=1 once it is granted."
            )
        ctx.skipped("foundry_agents", "{project}/agents", "foundry_agents", "data-plane opt-in disabled")
        return []

    dp_token = get_bearer_token(ctx.cred, FOUNDRY_DATAPLANE_SCOPE)
    if not dp_token:
        for proj in foundry_projects:
            proj["agent_discovery_status"] = "rbac_required"
            proj["agent_discovery_note"] = "Could not acquire an https://ai.azure.com/.default token."
        ctx.skipped("foundry_agents", "{project}/agents", "foundry_agents", "no data-plane token")
        return []

    t0 = time.perf_counter()
    dp = AzureRestClient(dp_token)

    def _agents(proj: dict[str, Any]) -> list[dict[str, Any]]:
        ep = str(proj.get("endpoint") or "").rstrip("/")
        if not ep and proj.get("parent_account") and proj.get("name"):
            ep = f"https://{proj['parent_account']}.services.ai.azure.com/api/projects/{proj['name']}"
        if not ep:
            proj["agent_discovery_status"] = "error"
            proj["agent_discovery_note"] = "Missing Foundry project data-plane endpoint."
            return []
        try:
            try:
                raw = dp.get_paginated(f"{ep}/agents?api-version={API_VERSIONS['foundry_agents']}").items
            except AzureRestError as exc:
                if exc.status_code not in (400, 404):
                    raise
                raw = dp.get_paginated(f"{ep}/assistants?api-version={API_VERSIONS['foundry_agents_legacy']}").items
        except AzureRestError as exc:
            if exc.status_code in (401, 403):
                # Missing data-plane role is an expected state for an opt-in collector,
                # not a failure: report it on the project, as the Entra collector does.
                proj["agent_discovery_status"] = "rbac_required"
                proj["agent_discovery_note"] = (
                    f"HTTP {exc.status_code}: grant a Foundry data-plane reader role "
                    "(for example Azure AI User) on the project to list agents."
                )
                return []
            proj["agent_discovery_status"] = "error"
            proj["agent_discovery_note"] = f"HTTP {exc.status_code} {exc.error_code}".strip()
            record_collector_error(ctx.errors, "foundry_agents", proj["id"], exc)
            return []
        agents = [_clean_agent(a, proj) for a in raw]
        proj["agents"] = agents
        proj["agent_discovery_status"] = "collected"
        proj["agent_discovery_note"] = f"Collected {len(agents)} Foundry agent(s)."
        return agents

    try:
        all_agents = [a for batch in ctx.pmap(_agents, foundry_projects) for a in batch]
    finally:
        dp.close()
    record_telemetry(
        ctx.telemetry,
        stage="control_plane",
        collector="foundry_agents",
        api_or_table="{project}/agents",
        api_version=API_VERSIONS["foundry_agents"],
        status="ok" if all_agents else "empty",
        start_ts=t0,
        row_count=len(all_agents),
        note=f"projects={len(foundry_projects)}",
    )
    return all_agents


# ---------------------------------------------------------------------------
# Azure Machine Learning
# ---------------------------------------------------------------------------

def enrich_aml_workspaces(ctx: EnrichContext, ml_workspaces: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Online/batch endpoints (+ deployments, data collection), models, jobs, monitors."""
    out: dict[str, list[dict[str, Any]]] = {
        "online_endpoints": [], "batch_endpoints": [], "models": [], "jobs": [], "model_monitors": [],
    }
    for ws in ml_workspaces:
        for k in out:
            ws.setdefault(k, [])
    if ctx.rest is None or not ml_workspaces:
        return out
    t0 = time.perf_counter()
    rest = ctx.rest
    v = _v("machine_learning")

    def _list(url: str, collector: str, rid: str) -> list[dict[str, Any]]:
        try:
            return rest.get_paginated(url).items
        except AzureRestError as exc:
            if not _quiet_404(exc):
                record_collector_error(ctx.errors, collector, rid, exc)
            return []

    def _one(ws: dict[str, Any]) -> None:
        rid = str(ws.get("id") or "")
        ws_name = str(ws.get("name") or "")
        for ep in _list(f"{ARM_BASE}{rid}/onlineEndpoints?{v}", "aml_online_endpoints", rid):
            ep_id = str(ep.get("id") or "")
            ep_props = ep.get("properties") or {}
            deps = []
            for dep in _list(f"{ARM_BASE}{ep_id}/deployments?{v}", "aml_deployments", ep_id) if ep_id else []:
                d_props = dep.get("properties") or {}
                collections = (d_props.get("dataCollector") or {}).get("collections")
                deps.append(
                    {
                        "name": str(dep.get("name") or ""),
                        "model": str(d_props.get("model") or ""),
                        "instance_type": str(d_props.get("instanceType") or ""),
                        "data_collection_enabled": bool(collections),
                        "collections": sorted(collections) if isinstance(collections, dict) else [],
                        "provisioning_state": str(d_props.get("provisioningState") or ""),
                    }
                )
            ws["online_endpoints"].append(
                {
                    "id": ep_id,
                    "name": str(ep.get("name") or ""),
                    "workspace_name": ws_name,
                    "auth_mode": str(ep_props.get("authMode") or ""),
                    "public_network_access": str(ep_props.get("publicNetworkAccess") or "Enabled"),
                    "scoring_uri": str(ep_props.get("scoringUri") or ""),
                    "provisioning_state": str(ep_props.get("provisioningState") or ""),
                    "data_collection_enabled": any(d["data_collection_enabled"] for d in deps),
                    "deployments": deps,
                }
            )
        for bep in _list(f"{ARM_BASE}{rid}/batchEndpoints?{v}", "aml_batch_endpoints", rid):
            b_props = bep.get("properties") or {}
            ws["batch_endpoints"].append(
                {
                    "id": str(bep.get("id") or ""),
                    "name": str(bep.get("name") or ""),
                    "workspace_name": ws_name,
                    "auth_mode": str(b_props.get("authMode") or ""),
                    "provisioning_state": str(b_props.get("provisioningState") or ""),
                }
            )
        for mod in _list(f"{ARM_BASE}{rid}/models?{v}", "aml_models", rid):
            m_props = mod.get("properties") or {}
            ws["models"].append(
                {
                    "id": str(mod.get("id") or ""),
                    "name": str(mod.get("name") or ""),
                    "workspace_name": ws_name,
                    "latest_version": str(m_props.get("latestVersion") or ""),
                    "is_anonymous": bool(m_props.get("isAnonymous", False)),
                    "tags": m_props.get("tags") or {},
                }
            )
        # Jobs: one page of the 25 most recent active jobs - a deliberate, documented
        # sample (job history is unbounded), recorded as such in telemetry.
        try:
            recent_jobs = (rest.get_json(f"{ARM_BASE}{rid}/jobs?{v}&$top=25&listViewType=ActiveOnly").get("value") or [])[:25]
        except AzureRestError as exc:
            if not _quiet_404(exc):
                record_collector_error(ctx.errors, "aml_jobs", rid, exc)
            recent_jobs = []
        for jb in recent_jobs:
            j_props = jb.get("properties") or {}
            ws["jobs"].append(
                {
                    "id": str(jb.get("id") or ""),
                    "name": str(jb.get("name") or ""),
                    "workspace_name": ws_name,
                    "job_type": str(j_props.get("jobType") or ""),
                    "status": str(j_props.get("status") or ""),
                    "experiment_name": str(j_props.get("experimentName") or ""),
                    "compute_id": str(j_props.get("computeId") or ""),
                }
            )
        for sch in _list(f"{ARM_BASE}{rid}/schedules?{v}", "aml_model_monitors", rid):
            s_props = sch.get("properties") or {}
            action = s_props.get("action") or {}
            mdef = action.get("monitorDefinition") if isinstance(action, dict) else None
            action_type = str(action.get("actionType") or "")
            if "monitor" in action_type.lower() or isinstance(mdef, dict):
                signals = (mdef or {}).get("signals")
                ws["model_monitors"].append(
                    {
                        "id": str(sch.get("id") or ""),
                        "name": str(sch.get("name") or ""),
                        "workspace_name": ws_name,
                        "action_type": action_type or "CreateMonitor",
                        "is_enabled": bool(s_props.get("isEnabled", True)),
                        "signals": sorted(signals) if isinstance(signals, dict) else [],
                    }
                )

    ctx.pmap(_one, ml_workspaces)
    for ws in ml_workspaces:
        for k in out:
            out[k].extend(ws[k])
    record_telemetry(
        ctx.telemetry,
        stage="control_plane",
        collector="aml",
        api_or_table="onlineEndpoints+batchEndpoints+models+jobs+schedules",
        api_version=API_VERSIONS["machine_learning"],
        status="ok" if any(out.values()) else "empty",
        start_ts=t0,
        row_count=sum(len(x) for x in out.values()),
        note=f"workspaces={len(ml_workspaces)}",
    )
    return out


# ---------------------------------------------------------------------------
# API Management (AI gateway detection)
# ---------------------------------------------------------------------------

_AI_API_HINTS = ("openai", "llm", "foundry", "inference", "gpt", "embedding", "chat")
_AI_BACKEND_HOSTS = ("openai.azure.com", "services.ai.azure.com", "cognitiveservices.azure.com", "models.ai.azure.com")


def enrich_apim_gateways(ctx: EnrichContext, apim_gateways: list[dict[str, Any]], ext_domains: Iterable[str]) -> None:
    ext = tuple(d.lower() for d in ext_domains)
    for gw in apim_gateways:
        gw.setdefault("apis", [])
        gw.setdefault("backends", [])
        gw.setdefault("diagnostics", [])
        gw.setdefault("ai_routes_detected", False)
    if ctx.rest is None or not apim_gateways:
        return
    t0 = time.perf_counter()
    rest = ctx.rest
    v = _v("apim")

    def _one(gw: dict[str, Any]) -> None:
        rid = str(gw.get("id") or "")
        try:
            for api in rest.get_paginated(f"{ARM_BASE}{rid}/apis?{v}").items:
                props = api.get("properties") or {}
                disp = str(props.get("displayName") or api.get("name") or "")
                path = str(props.get("path") or "")
                api_type = str(props.get("type") or props.get("apiType") or "")
                text = f"{disp} {path}".lower()
                is_ai = any(re.search(rf"\b{h}\b", text) for h in _AI_API_HINTS) or re.search(r"(^|[^a-z])ai([^a-z]|$)", text) is not None
                gw["ai_routes_detected"] = gw["ai_routes_detected"] or is_ai
                gw["apis"].append(
                    {
                        "name": str(api.get("name") or ""),
                        "display_name": disp,
                        "path": path,
                        "api_type": api_type,
                        "subscription_required": bool(props.get("subscriptionRequired", True)),
                        "is_ai_api": is_ai,
                    }
                )
        except AzureRestError as exc:
            record_collector_error(ctx.errors, "apim_apis", rid, exc)
        try:
            for be in rest.get_paginated(f"{ARM_BASE}{rid}/backends?{v}").items:
                props = be.get("properties") or {}
                url = str(props.get("url") or "")
                low = url.lower()
                is_ai = any(h in low for h in _AI_BACKEND_HOSTS) or any(d in low for d in ext)
                gw["ai_routes_detected"] = gw["ai_routes_detected"] or is_ai
                gw["backends"].append(
                    {"name": str(be.get("name") or ""), "url": url, "protocol": str(props.get("protocol") or ""), "is_ai_backend": is_ai}
                )
        except AzureRestError as exc:
            record_collector_error(ctx.errors, "apim_backends", rid, exc)
        try:
            gw["diagnostics"] = [
                {
                    "name": str(d.get("name") or ""),
                    "logger_id": str((d.get("properties") or {}).get("loggerId") or ""),
                    "always_log": str((d.get("properties") or {}).get("alwaysLog") or ""),
                }
                for d in rest.get_paginated(f"{ARM_BASE}{rid}/diagnostics?{v}").items
            ]
        except AzureRestError as exc:
            record_collector_error(ctx.errors, "apim_diagnostics", rid, exc)

    ctx.pmap(_one, apim_gateways)
    record_telemetry(
        ctx.telemetry,
        stage="control_plane",
        collector="apim",
        api_or_table="apis+backends+diagnostics",
        api_version=API_VERSIONS["apim"],
        status="ok",
        start_ts=t0,
        row_count=sum(len(g["apis"]) + len(g["backends"]) for g in apim_gateways),
        note=f"gateways={len(apim_gateways)}, ai_gateways={sum(1 for g in apim_gateways if g['ai_routes_detected'])}",
    )


# ---------------------------------------------------------------------------
# Container registries (Defender assessments + images seen running)
# ---------------------------------------------------------------------------

def enrich_container_registries(
    ctx: EnrichContext,
    container_registries: list[dict[str, Any]],
    compute_apps: list[dict[str, Any]],
    ai_package_hints: Iterable[str],
) -> None:
    hints = tuple(ai_package_hints)
    by_reg: dict[str, list[dict[str, str]]] = {}
    if ctx.rest is not None and container_registries:
        reg_subs = _unique(_sub_of(r.get("id", "")) for r in container_registries)
        for sub in reg_subs:
            try:
                res = ctx.pages(
                    f"{ARM_BASE}/subscriptions/{sub}/providers/Microsoft.Security/assessments?{_v('security_assessments')}",
                    collector="defender_assessments", api="Microsoft.Security/assessments", version_key="security_assessments",
                )
            except AzureRestError as exc:
                if exc.status_code not in (401, 403, 404):
                    record_collector_error(ctx.errors, "defender_assessments", sub, exc)
                continue
            for item in res.items:
                props = item.get("properties") or {}
                res_id = str((props.get("resourceDetails") or {}).get("Id") or (props.get("resourceDetails") or {}).get("id") or "").lower()
                if "/microsoft.containerregistry/registries/" in res_id:
                    by_reg.setdefault(res_id, []).append(
                        {"name": str(props.get("displayName") or item.get("name") or ""), "status": str((props.get("status") or {}).get("code") or "")}
                    )
    for reg in container_registries:
        login = str(reg.get("login_server") or "").lower()
        # App Service reports images as linuxFxVersion "DOCKER|<image>"; compare the image part.
        images = [str(i).split("|", 1)[-1] for a in compute_apps for i in (a.get("container_images") or [])]
        mine = [i for i in images if login and i.lower().startswith(login)]
        reg["observed_images"] = _unique(mine)
        reg["ai_package_hints"] = _unique(h for i in mine for h in hints if h in i.lower())
        reg["vulnerability_assessments"] = by_reg.get(str(reg.get("id") or "").lower(), [])
        reg["sbom_note"] = "OCI manifest/SBOM pull needs the AcrPull data-plane role (opt-in)."


def _sub_of(resource_id: str) -> str:
    m = re.search(r"/subscriptions/([^/]+)", str(resource_id or ""), re.IGNORECASE)
    return m.group(1) if m else ""


# ---------------------------------------------------------------------------
# Subscription-scoped collectors (run for every subscription in scope)
# ---------------------------------------------------------------------------

def collect_policy_compliance(ctx: EnrichContext) -> dict[str, Any]:
    """Latest non-compliant + compliant states per resource (PolicyInsights, paged)."""
    result: dict[str, Any] = {"status": "not_queried", "compliant_count": 0, "non_compliant_count": 0, "exempt_count": 0, "states": []}
    if ctx.rest is None:
        ctx.skipped("policy_insights", "Microsoft.PolicyInsights/policyStates", "policy_insights", "no ARM token")
        return result
    statuses: list[str] = []
    for sub in ctx.subscription_ids:
        url = (
            f"{ARM_BASE}/subscriptions/{sub}/providers/Microsoft.PolicyInsights/policyStates/latest/"
            f"queryResults?{_v('policy_insights')}"
        )
        try:
            res = ctx.pages(url, collector="policy_insights", api="Microsoft.PolicyInsights/policyStates/latest",
                            version_key="policy_insights", body={}, method="POST")
        except AzureRestError as exc:
            statuses.append("rbac_required" if exc.status_code in (401, 403) else "unavailable")
            record_collector_error(ctx.errors, "policy_insights", sub, exc)
            continue
        statuses.append("available")
        for row in res.items:
            state = str(row.get("complianceState") or "Unknown")
            low = state.lower()
            key = {"compliant": "compliant_count", "noncompliant": "non_compliant_count", "exempt": "exempt_count"}.get(low)
            if key:
                result[key] += 1
            res_id = str(row.get("resourceId") or "")
            result["states"].append(
                {
                    "subscription_id": sub,
                    "resource_id": res_id,
                    "resource_name": res_id.rsplit("/", 1)[-1],
                    "resource_type": str(row.get("resourceType") or ""),
                    "policy_definition_name": str(row.get("policyDefinitionName") or ""),
                    "policy_assignment_name": str(row.get("policyAssignmentName") or ""),
                    "compliance_state": state,
                    "policy_definition_action": str(row.get("policyDefinitionAction") or ""),
                    "timestamp": str(row.get("timestamp") or ""),
                }
            )
    if "available" in statuses:
        result["status"] = "available" if result["states"] else "empty"
    elif statuses:
        result["status"] = statuses[0]
    return result


def policy_state_by_resource(policy: dict[str, Any]) -> dict[str, str]:
    """Worst state per resource id (lowercase): NonCompliant > Exempt > Compliant > Unknown."""
    rank = {"noncompliant": 3, "exempt": 2, "compliant": 1}
    out: dict[str, str] = {}
    for s in policy.get("states") or []:
        rid = str(s.get("resource_id") or "").lower()
        state = str(s.get("compliance_state") or "Unknown")
        if rid and rank.get(state.lower(), 0) >= rank.get(out.get(rid, "").lower(), 0):
            out[rid] = state
    return out


def collect_arm_activity_log(ctx: EnrichContext, *, days: int = 7, now: datetime | None = None) -> list[dict[str, Any]]:
    """Management-plane events for AI-relevant providers, bounded window [now-days, now].

    Both `ge` and `le` bounds are sent so repeated scans see a fixed, reproducible window.
    """
    if ctx.rest is None:
        ctx.skipped("arm_activity_log", "Microsoft.Insights/eventtypes/management/values", "activity_log", "no ARM token")
        return []
    end = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    start = end - timedelta(days=days)
    flt = quote(
        f"eventTimestamp ge '{start.strftime('%Y-%m-%dT%H:%M:%SZ')}' and eventTimestamp le '{end.strftime('%Y-%m-%dT%H:%M:%SZ')}'",
        safe="'",
    )
    events: list[dict[str, Any]] = []
    for sub in ctx.subscription_ids:
        url = (
            f"{ARM_BASE}/subscriptions/{sub}/providers/Microsoft.Insights/eventtypes/management/values"
            f"?{_v('activity_log')}&$filter={flt}&$select={ACTIVITY_LOG_SELECT}"
        )
        try:
            res = ctx.pages(url, collector="arm_activity_log", api="Microsoft.Insights/eventtypes/management/values",
                            version_key="activity_log")
        except AzureRestError as exc:
            record_collector_error(ctx.errors, "arm_activity_log", sub, exc)
            continue
        for ev in res.items:
            rid = str(ev.get("resourceId") or "")
            provider = str((ev.get("resourceProviderName") or {}).get("value") or "").upper()
            if not provider and "/providers/" in rid.lower():
                provider = rid.lower().split("/providers/", 1)[1].split("/", 1)[0].upper()
            if provider and provider not in ACTIVITY_TRACKED_PROVIDERS:
                continue
            events.append(
                {
                    "event_id": str(ev.get("eventDataId") or ev.get("correlationId") or ""),
                    "timestamp": str(ev.get("eventTimestamp") or ""),
                    "caller": str(ev.get("caller") or ""),
                    "operation_name": str((ev.get("operationName") or {}).get("value") or ""),
                    "status": str((ev.get("status") or {}).get("value") or ""),
                    "resource_id": rid,
                    "resource_name": rid.rsplit("/", 1)[-1] if rid else "",
                    "resource_provider": provider,
                    "category": str((ev.get("category") or {}).get("value") or ""),
                    "subscription_id": sub,
                    "source": "arm_activity_log",
                }
            )
    events.sort(key=lambda e: e["timestamp"], reverse=True)
    return events


def extract_network_change_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {k: e.get(k, "") for k in ("event_id", "timestamp", "caller", "operation_name", "status", "resource_id", "resource_name")}
        for e in events
        if e.get("resource_provider") == "MICROSOFT.NETWORK"
        and any(k in str(e.get("operation_name") or "").lower() for k in NETWORK_MUTATION_KEYWORDS)
    ]


def collect_defender_pricings(ctx: EnrichContext, existing: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Defender for Cloud plans per subscription (merged with any Resource Graph rows)."""
    merged = {(str(p.get("id") or "").lower() or str(p.get("name") or "").lower()): p for p in existing}
    if ctx.rest is None:
        return list(merged.values())
    for sub in ctx.subscription_ids:
        try:
            res = ctx.pages(
                f"{ARM_BASE}/subscriptions/{sub}/providers/Microsoft.Security/pricings?{_v('security_pricings')}",
                collector="defender_pricings", api="Microsoft.Security/pricings", version_key="security_pricings",
            )
        except AzureRestError as exc:
            if exc.status_code not in (401, 403, 404):
                record_collector_error(ctx.errors, "defender_pricings", sub, exc)
            continue
        for item in res.items:
            props = item.get("properties") or {}
            key = str(item.get("id") or "").lower() or f"{sub}/{item.get('name')}".lower()
            merged[key] = {
                "id": str(item.get("id") or ""),
                "name": str(item.get("name") or ""),
                "subscription_id": sub,
                "pricing_tier": str(props.get("pricingTier") or ""),
                "sub_plan": str(props.get("subPlan") or ""),
                "extensions": props.get("extensions") or [],
            }
    return list(merged.values())


def collect_defender_alerts(ctx: EnrichContext) -> list[dict[str, Any]]:
    if ctx.rest is None:
        return []
    alerts: list[dict[str, Any]] = []
    for sub in ctx.subscription_ids:
        try:
            res = ctx.pages(
                f"{ARM_BASE}/subscriptions/{sub}/providers/Microsoft.Security/alerts?{_v('security_alerts')}",
                collector="defender_alerts", api="Microsoft.Security/alerts", version_key="security_alerts",
            )
        except AzureRestError as exc:
            if exc.status_code not in (401, 403, 404):
                record_collector_error(ctx.errors, "defender_alerts", sub, exc)
            continue
        for item in res.items:
            props = item.get("properties") or {}
            assoc_rid = str(props.get("associatedResource") or props.get("resourceId") or "").strip()
            if not assoc_rid:
                for ident in props.get("resourceIdentifiers") or []:
                    if isinstance(ident, dict) and (ident.get("azureResourceId") or ident.get("$id")):
                        assoc_rid = str(ident.get("azureResourceId") or ident.get("$id")).strip()
                        break
            alerts.append(
                {
                    "id": str(item.get("id") or ""),
                    "name": str(item.get("name") or ""),
                    "subscription_id": sub,
                    "resource_id": assoc_rid,
                    "alert_display_name": str(props.get("alertDisplayName") or item.get("name") or ""),
                    "severity": str(props.get("severity") or ""),
                    "status": str(props.get("status") or ""),
                    "product_name": str(props.get("productName") or ""),
                    "compromised_entity": str(props.get("compromisedEntity") or ""),
                    "time_generated_utc": str(props.get("timeGeneratedUtc") or ""),
                    "intent": str(props.get("intent") or ""),
                    "source": "arm_defender_alerts",
                }
            )
    alerts.sort(key=lambda a: a["time_generated_utc"], reverse=True)
    return alerts


def _rg_from_resource_id(resource_id: str) -> str:
    parts = str(resource_id or "").split("/")
    for i, part in enumerate(parts[:-1]):
        if part.lower() == "resourcegroups":
            return parts[i + 1]
    return ""


def _empty_cost(status: str, note: str, **extra: Any) -> dict[str, Any]:
    return {
        "status": status,
        "currency": "USD",
        "total_ai_spend_30d": 0.0,
        "total_subscription_spend_30d": 0.0,
        "by_service": [],
        "by_resource": {},
        "by_asset": [],
        "note": note,
        **extra,
    }


def _cost_for_subscription(ctx: EnrichContext, sub: str, now: datetime) -> dict[str, Any]:
    cached = _COST_CACHE.get(sub)
    if cached and time.monotonic() - cached[0] < COST_CACHE_TTL_SECONDS:
        return {**cached[1], "cached": True}
    body = {
        "type": "ActualCost",
        "timeframe": "Custom",
        "timePeriod": {
            "from": (now - timedelta(days=30)).strftime("%Y-%m-%dT00:00:00Z"),
            "to": now.strftime("%Y-%m-%dT23:59:59Z"),
        },
        "dataset": {
            "granularity": "None",
            "aggregation": {"totalCost": {"name": "Cost", "function": "Sum"}},
            # Cost Management allows at most two grouping dimensions; ResourceId gives per-asset spend
            # (the resource group is read from the id).
            "grouping": [
                {"type": "Dimension", "name": "ResourceId"},
                {"type": "Dimension", "name": "ServiceName"},
            ],
        },
    }
    url = f"{ARM_BASE}/subscriptions/{sub}/providers/Microsoft.CostManagement/query?{_v('cost_management')}"
    try:
        res = ctx.pages(url, collector="cost_management", api="Microsoft.CostManagement/query",
                        version_key="cost_management", body=body, method="POST")
    except AzureRestError as exc:
        if exc.status_code == 429:
            if cached:
                return {**cached[1], "cached": True, "note": "Served cached cost data after HTTP 429."}
            return _empty_cost(
                "degraded",
                "Cost Management throttled (HTTP 429); spend falls back to the FoundryModelEstimatedCost metric.",
                reason="rate_limited_429",
                retry_after_seconds=exc.retry_after_seconds,
                fallback="azure_monitor_metric:FoundryModelEstimatedCost",
            )
        if exc.status_code in (401, 403):
            return _empty_cost("rbac_required", "Grant Cost Management Reader on the subscription for AI spend.")
        if exc.status_code in (400, 404, 422):
            return _empty_cost("unsupported_offer", f"Subscription offer does not support the Cost Management query API (HTTP {exc.status_code}).")
        record_collector_error(ctx.errors, "cost_management", sub, exc)
        return _empty_cost("error", str(exc))

    by_service_agg: dict[tuple[str, str], dict[str, Any]] = {}
    by_resource: dict[str, dict[str, Any]] = {}
    total = total_ai = 0.0
    currency = "USD"
    for row in res.items:
        cost = float(row.get("Cost") or row.get("PreTaxCost") or 0.0)
        svc = str(row.get("ServiceName") or "")
        rid = str(row.get("ResourceId") or "").strip().lower()
        rg = str(row.get("ResourceGroupName") or _rg_from_resource_id(rid))
        currency = str(row.get("Currency") or currency)
        is_ai = any(k in f"{svc} {rid}".lower() for k in AI_COST_SERVICE_KEYWORDS)
        total += cost
        total_ai += cost if is_ai else 0.0
        svc_row = by_service_agg.setdefault(
            (svc, rg),
            {"service_name": svc, "resource_group": rg, "subscription_id": sub, "cost_30d": 0.0,
             "currency": currency, "is_ai_related": is_ai},
        )
        svc_row["cost_30d"] = round(svc_row["cost_30d"] + cost, 4)
        if rid:
            rec = by_resource.setdefault(
                rid,
                {"resource_id": rid, "asset_name": rid.rsplit("/", 1)[-1], "resource_group": rg, "service_name": svc,
                 "actual_cost_30d": 0.0, "cost_30d": 0.0, "currency": currency, "is_ai_related": is_ai,
                 "source": "azure_cost_management"},
            )
            rec["actual_cost_30d"] = rec["cost_30d"] = round(float(rec["actual_cost_30d"]) + cost, 4)
    by_service = sorted(by_service_agg.values(), key=lambda x: (-x["cost_30d"], x["service_name"]))
    by_asset = sorted(by_resource.values(), key=lambda x: (-float(x["actual_cost_30d"]), x["asset_name"]))
    result = {
        "status": "collected" if by_service else "empty",
        "currency": currency,
        "total_ai_spend_30d": round(total_ai, 4),
        "total_subscription_spend_30d": round(total, 4),
        "by_service": by_service,
        "by_resource": by_resource,
        "by_asset": by_asset[:50],
        "note": f"30-day ActualCost via Microsoft.CostManagement ({len(by_service)} service/RG rows, {len(by_asset)} assets).",
    }
    _COST_CACHE[sub] = (time.monotonic(), result)
    return result


_COST_STATUS_RANK = {"collected": 0, "empty": 1, "degraded": 2, "unsupported_offer": 3, "rbac_required": 4, "error": 5}


def collect_cost_management(ctx: EnrichContext, *, now: datetime | None = None) -> dict[str, Any]:
    """30-day ActualCost per subscription, summed. Worst per-subscription status wins."""
    if not is_cost_management_enabled():
        return _empty_cost("disabled", "CONNECTOR_ENABLE_COST_MANAGEMENT=0")
    if ctx.rest is None:
        return _empty_cost("not_queried", "No ARM token available.")
    now = now or datetime.now(timezone.utc)
    per_sub = {sub: _cost_for_subscription(ctx, sub, now) for sub in ctx.subscription_ids}
    if not per_sub:
        return _empty_cost("not_queried", "No subscriptions in scope.")
    worst = max(per_sub.values(), key=lambda r: _COST_STATUS_RANK.get(str(r.get("status")), 9))
    by_service = sorted(
        (row for r in per_sub.values() for row in r.get("by_service") or []),
        key=lambda x: (-x["cost_30d"], x["service_name"]),
    )
    by_resource = {rid: rec for r in per_sub.values() for rid, rec in (r.get("by_resource") or {}).items()}
    merged = {
        **{k: v for k, v in worst.items() if k not in ("by_service", "by_resource", "by_asset", "total_ai_spend_30d", "total_subscription_spend_30d", "cached")},
        "currency": next((r["currency"] for r in per_sub.values() if r.get("by_service")), "USD"),
        "total_ai_spend_30d": round(sum(float(r.get("total_ai_spend_30d") or 0) for r in per_sub.values()), 4),
        "total_subscription_spend_30d": round(sum(float(r.get("total_subscription_spend_30d") or 0) for r in per_sub.values()), 4),
        "by_service": by_service,
        "by_resource": by_resource,
        "by_asset": sorted(by_resource.values(), key=lambda x: (-float(x["actual_cost_30d"]), x["asset_name"]))[:50],
        "by_subscription": {s: r.get("status") for s, r in per_sub.items()},
    }
    if all(r.get("status") == "collected" for r in per_sub.values()):
        merged["status"] = "collected"
    return merged


def apply_cost_metric_fallback(arm_data: dict[str, Any], app_logs: dict[str, Any]) -> None:
    """When Cost Management is degraded, attach the FoundryModelEstimatedCost metric totals."""
    cost = arm_data.get("cost_management")
    if not isinstance(cost, dict) or cost.get("status") != "degraded":
        return
    metrics = (app_logs or {}).get("aoai_metrics") or {}
    cost["fallback_estimated_ai_spend"] = float(metrics.get("estimated_cost") or 0.0)
    cost["fallback_window_hours"] = int(metrics.get("window_hours") or 24)
    fallback_by_res: dict[str, float] = {}
    by_resource: dict[str, dict[str, Any]] = {}
    for rid, vals in (metrics.get("by_resource") or {}).items():
        est = (vals or {}).get("estimated_cost")
        if not est:
            continue
        rid_low = str(rid).strip().lower()
        est_f = round(float(est), 4)
        fallback_by_res[rid_low] = est_f
        by_resource[rid_low] = {
            "resource_id": rid_low,
            "asset_name": rid_low.rsplit("/", 1)[-1],
            "resource_group": _rg_from_resource_id(rid_low),
            "service_name": "Azure OpenAI / Foundry",
            "actual_cost_30d": est_f,
            "cost_30d": est_f,
            "currency": str(cost.get("currency") or "USD"),
            "is_ai_related": True,
            "source": "azure_monitor_metric:FoundryModelEstimatedCost",
        }
    cost["fallback_by_resource"] = fallback_by_res
    cost["by_resource"] = by_resource
    cost["by_asset"] = sorted(by_resource.values(), key=lambda x: (-float(x["actual_cost_30d"]), x["asset_name"]))[:50]
