"""
Stage 1 Collector: GCP Control-Plane & IAM Discovery (`connector/collectors/gcp_discovery.py`).

Uses pure REST via `GCPHttpClient` (no `google-cloud-*` SDKs) across:
1. Cloud Asset Inventory v1 `POST {scope}:searchAllResources` with
   `X-HTTP-Method-Override: GET` (project / folder / org scope).
2. Direct Vertex AI regional REST APIs (`reasoningEngines`, `endpoints`) to avoid
   CAI's ~7-hour Vertex AI indexing sync lag and inspect `predictRequestResponseLoggingConfig`
   (R14), PSC / `dedicatedEndpointDns` (C03), `identityType` / `sourceCodeSpec` (R02/R04).
3. Discovery Engine multi-region endpoints (`global`, `us`, `eu`), Model Armor
   (`floorSetting` global + regional `templates`, C06), Cloud Run v2 (`services`,
   `invokerIamDisabled`, `template.serviceAccount`, `secretKeyRef` vs plaintext env C04),
   GKE (`locations/-/clusters` GPU `accelerators`), and Resource Manager `getIamPolicy` (R04).
"""

from __future__ import annotations

import re
from typing import Any

from gcp_config import GCPConnectorConfig, GCPHttpClient
from models import RoleAssignmentInfo
from registry import (
    GCP_DISCOVERED_ASSET_TYPES,
    GCP_PRIVILEGED_ROLES,
    ML_CONTAINER_IMAGE_MARKERS,
    SECRET_ENV_NAME_PATTERN,
)

CAI_V1_BASE = "https://cloudasset.googleapis.com/v1"
MODEL_ARMOR_GLOBAL_BASE = "https://modelarmor.googleapis.com/v1"
RUN_V2_BASE = "https://run.googleapis.com/v2"
FUNCTIONS_V2_BASE = "https://cloudfunctions.googleapis.com/v2"
CONTAINER_V1_BASE = "https://container.googleapis.com/v1"
CRM_V3_BASE = "https://cloudresourcemanager.googleapis.com/v3"
ACM_V1_BASE = "https://accesscontextmanager.googleapis.com/v1"
ORGPOLICY_V2_BASE = "https://orgpolicy.googleapis.com/v2"
SCC_V2_BASE = "https://securitycenter.googleapis.com/v2"

CAI_VERTEX_SYNC_LAG_NOTE = (
    "Cloud Asset Inventory searchAllResources exhibits up to ~7h indexing sync lag for "
    "Vertex AI resources; direct regional Vertex AI APIs (reasoningEngines, endpoints) "
    "are queried in parallel for real-time posture."
)

_MULTI_REGION_ONLY = {"global", "us", "eu"}


def _short_name(resource_name: str) -> str:
    return str(resource_name or "").rstrip("/").rsplit("/", 1)[-1]


def _extract_project_from_name(resource_name: str, fallback: str) -> str:
    m = re.search(r"projects/([^/]+)", str(resource_name or ""))
    return m.group(1) if m else fallback


def _extract_location_from_name(resource_name: str, fallback: str = "") -> str:
    m = re.search(r"locations/([^/]+)", str(resource_name or ""))
    if m:
        return m.group(1)
    m2 = re.search(r"zones/([^/]+)", str(resource_name or ""))
    return m2.group(1) if m2 else fallback


def _extract_cai_project(item: dict[str, Any], fallback: str) -> str:
    name = str(item.get("name") or "")
    m = re.search(r"projects/([^/]+)", name)
    if m and not m.group(1).isdigit():
        return m.group(1)
    proj_raw = str(item.get("project") or item.get("project_number") or "").strip()
    if proj_raw:
        return proj_raw.removeprefix("projects/")
    if m:
        return m.group(1)
    return fallback


def _extract_cai_location(item: dict[str, Any], fallback: str = "global") -> str:
    loc = str(item.get("location") or "").strip()
    if loc:
        return loc
    name = str(item.get("name") or "")
    m = re.search(r"(?:locations|regions|zones)/([^/]+)", name)
    return m.group(1) if m else fallback


def _unique_strs(values: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for v in values:
        clean = str(v or "").strip()
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
    return out


def _discovery_engine_endpoints(locations: tuple[str, ...] | list[str]) -> list[tuple[str, str]]:
    """Map configured locations to Discovery Engine multi-regions (`global`, `us`, `eu`)."""
    endpoints: list[tuple[str, str]] = [("global", "https://discoveryengine.googleapis.com/v1")]
    seen = {"global"}
    for loc in locations:
        low = str(loc or "").strip().lower()
        if not low:
            continue
        if (low == "us" or low.startswith("us-")) and "us" not in seen:
            seen.add("us")
            endpoints.append(("us", "https://us-discoveryengine.googleapis.com/v1"))
        elif (low == "eu" or low.startswith("eu-") or low.startswith("europe-")) and "eu" not in seen:
            seen.add("eu")
            endpoints.append(("eu", "https://eu-discoveryengine.googleapis.com/v1"))
    return endpoints


def _extract_model_armor_refs(
    labels: dict[str, Any] | None = None,
    annotations: dict[str, Any] | None = None,
    env_list: list[dict[str, Any]] | None = None,
) -> list[str]:
    """Extract non-secret explicit Model Armor template references from metadata/env."""
    refs: list[str] = []
    for mapping in (labels or {}, annotations or {}):
        if not isinstance(mapping, dict):
            continue
        for k, v in mapping.items():
            kl = str(k or "").strip().lower()
            if "model_armor" in kl or "model-armor" in kl or "modelarmor" in kl:
                val = str(v or "").strip()
                if val:
                    refs.append(val)
    for entry in env_list or []:
        if not isinstance(entry, dict):
            continue
        ename = str(entry.get("name") or "").strip()
        if not ename or SECRET_ENV_NAME_PATTERN.search(ename):
            continue
        if "MODEL_ARMOR" in ename.upper() or "MODELARMOR" in ename.upper():
            val = str(entry.get("value") or "").strip()
            if val:
                refs.append(val)
    return _unique_strs(refs)


def _inspect_env_entries(env_list: list[dict[str, Any]] | None) -> tuple[list[str], list[str], list[str]]:
    """Inspect env var NAMES only (never store secret values) and classify secret references."""
    env_names: list[str] = []
    secret_refs: list[str] = []
    inline_secrets: list[str] = []

    for entry in env_list or []:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "").strip()
        if not name:
            continue
        env_names.append(name)

        val_src = entry.get("valueSource")
        has_secret_ref = isinstance(val_src, dict) and bool(val_src.get("secretKeyRef"))
        has_secret_ref = has_secret_ref or bool(entry.get("secretKeyRef")) or bool(entry.get("secret"))
        if has_secret_ref:
            secret_refs.append(name)
        elif SECRET_ENV_NAME_PATTERN.search(name):
            # Presence of plaintext `value` or secret-like env var name without secretKeyRef
            inline_secrets.append(name)

    return _unique_strs(env_names), _unique_strs(secret_refs), _unique_strs(inline_secrets)


def _inspect_env_map(
    env_map: dict[str, Any] | None,
    secret_env_vars: list[dict[str, Any]] | None = None,
) -> tuple[list[str], list[str], list[str]]:
    """Inspect dict env var NAMES only (Cloud Functions v2 serviceConfig) without persisting values."""
    env_names: list[str] = []
    secret_refs: list[str] = []
    inline_secrets: list[str] = []

    for se in secret_env_vars or []:
        if isinstance(se, dict) and se.get("key"):
            key_name = str(se["key"]).strip()
            env_names.append(key_name)
            secret_refs.append(key_name)

    secret_ref_set = set(secret_refs)
    for k in env_map or {}:
        name = str(k or "").strip()
        if not name:
            continue
        env_names.append(name)
        if name not in secret_ref_set and SECRET_ENV_NAME_PATTERN.search(name):
            inline_secrets.append(name)

    return _unique_strs(env_names), _unique_strs(secret_refs), _unique_strs(inline_secrets)


def _fetch_iam_policy_signals(
    http: GCPHttpClient,
    project_ids: tuple[str, ...],
) -> tuple[dict[str, list[RoleAssignmentInfo]], dict[str, dict[str, Any]]]:
    """Extract SA IAM role bindings (R04) and Data Access `auditConfigs` from `getIamPolicy`."""
    by_sa: dict[str, list[RoleAssignmentInfo]] = {}
    audit_configs_by_proj: dict[str, dict[str, Any]] = {}
    seen_edges: set[tuple[str, str, str]] = set()
    for pid in project_ids:
        policy = http.request(
            "POST",
            f"{CRM_V3_BASE}/projects/{pid}:getIamPolicy",
            json_body={"options": {"requestedPolicyVersion": 3}},
        )
        scope = f"projects/{pid}"
        for binding in policy.get("bindings") or []:
            if not isinstance(binding, dict):
                continue
            role = str(binding.get("role") or "").strip()
            if not role:
                continue
            is_priv = role in GCP_PRIVILEGED_ROLES
            for member in binding.get("members") or []:
                mem_str = str(member or "").strip()
                if not mem_str.startswith("serviceAccount:"):
                    continue
                sa_email = mem_str.split(":", 1)[1].lower()
                edge = (sa_email, role, scope)
                if edge in seen_edges:
                    continue
                seen_edges.add(edge)
                by_sa.setdefault(sa_email, []).append(
                    RoleAssignmentInfo(
                        role_name=role,
                        role_guid=role,
                        scope=scope,
                        is_privileged=is_priv,
                    )
                )

        logged_services: dict[str, list[str]] = {}
        for ac in policy.get("auditConfigs") or []:
            if not isinstance(ac, dict):
                continue
            svc = str(ac.get("service") or "").strip()
            log_types = [
                str(lt.get("logType") or "")
                for lt in (ac.get("auditLogConfigs") or [])
                if isinstance(lt, dict) and lt.get("logType")
            ]
            if svc and log_types:
                logged_services[svc] = _unique_strs(log_types)

        all_svcs_data = any(
            t in {"DATA_READ", "DATA_WRITE"} for t in logged_services.get("allServices", [])
        )
        ai_data = all_svcs_data or any(
            t in {"DATA_READ", "DATA_WRITE"} for t in logged_services.get("aiplatform.googleapis.com", [])
        )
        de_data = all_svcs_data or any(
            t in {"DATA_READ", "DATA_WRITE"} for t in logged_services.get("discoveryengine.googleapis.com", [])
        )
        audit_configs_by_proj[pid] = {
            "logged_services": logged_services,
            "all_services_data_access": all_svcs_data,
            "aiplatform_data_access": ai_data,
            "discoveryengine_data_access": de_data,
        }
    return by_sa, audit_configs_by_proj


def _fetch_cai_feeds(http: GCPHttpClient, cfg: GCPConnectorConfig) -> list[dict[str, Any]]:
    """List Cloud Asset Inventory Pub/Sub real-time change feeds across configured scopes."""
    feeds: list[dict[str, Any]] = []
    seen: set[str] = set()
    for scope in cfg.cai_scopes():
        resp = http.request("GET", f"{CAI_V1_BASE}/{scope}/feeds")
        for f in resp.get("feeds") or []:
            if not isinstance(f, dict):
                continue
            fname = str(f.get("name") or "").strip()
            if fname and fname in seen:
                continue
            if fname:
                seen.add(fname)
            out_cfg = f.get("feedOutputConfig") if isinstance(f.get("feedOutputConfig"), dict) else {}
            ps_dest = out_cfg.get("pubsubDestination") if isinstance(out_cfg.get("pubsubDestination"), dict) else {}
            feeds.append(
                {
                    "name": fname,
                    "scope": scope,
                    "content_type": str(f.get("contentType") or "RESOURCE"),
                    "asset_types": list(f.get("assetTypes") or []),
                    "pubsub_topic": str(ps_dest.get("topic") or ""),
                }
            )
    return feeds


def _fetch_vpc_sc_perimeters(
    http: GCPHttpClient,
    project_ids: tuple[str, ...],
) -> dict[str, dict[str, Any]]:
    """Lookup configured Access Context Manager VPC Service Controls perimeters per project."""
    perimeters: dict[str, dict[str, Any]] = {}
    for pid in project_ids:
        sp = http.request("GET", f"{ACM_V1_BASE}/projects/{pid}:lookupConfiguredServicePerimeter")
        if not sp or not sp.get("name"):
            continue
        status = sp.get("status") if isinstance(sp.get("status"), dict) else {}
        restricted = [str(s) for s in (status.get("restrictedServices") or []) if s]
        perimeters[pid] = {
            "name": str(sp.get("name") or ""),
            "title": str(sp.get("title") or _short_name(str(sp.get("name") or ""))),
            "restricted_services": restricted,
            "protects_aiplatform": "aiplatform.googleapis.com" in restricted,
            "protects_discoveryengine": "discoveryengine.googleapis.com" in restricted,
            "protected": bool(sp.get("name")),
        }
    return perimeters


def _fetch_org_policies(
    http: GCPHttpClient,
    cfg: GCPConnectorConfig,
    project_ids: tuple[str, ...],
) -> list[dict[str, Any]]:
    """List Organization Policy v2 constraints enforced at project/folder/org levels."""
    scopes: list[str] = [f"projects/{pid}" for pid in project_ids]
    if cfg.folder_id:
        scopes.append(f"folders/{cfg.folder_id.removeprefix('folders/')}")
    if cfg.organization_id:
        scopes.append(f"organizations/{cfg.organization_id.removeprefix('organizations/')}")

    policies: list[dict[str, Any]] = []
    seen: set[str] = set()
    for scope in scopes:
        if scope in seen:
            continue
        seen.add(scope)
        for pol in http.paginate("GET", f"{ORGPOLICY_V2_BASE}/{scope}/policies", "policies"):
            pname = str(pol.get("name") or "").strip()
            spec = pol.get("spec") if isinstance(pol.get("spec"), dict) else {}
            rules = [r for r in (spec.get("rules") or []) if isinstance(r, dict)]
            enforced = any(
                bool(r.get("enforce")) or isinstance(r.get("values"), dict) or bool(r.get("denyAll"))
                for r in rules
            )
            policies.append(
                {
                    "name": pname,
                    "constraint": _short_name(pname),
                    "scope": scope,
                    "enforced": enforced,
                    "rules_count": len(rules),
                }
            )
    return policies


def _fetch_scc_findings(
    http: GCPHttpClient,
    cfg: GCPConnectorConfig,
    project_ids: tuple[str, ...],
) -> list[dict[str, Any]]:
    """List active Security Command Center v2 findings (`R08`) at org, folder, or project scope."""
    parents: list[str] = []
    if cfg.organization_id:
        parents.append(f"organizations/{cfg.organization_id.removeprefix('organizations/')}")
    elif cfg.folder_id:
        parents.append(f"folders/{cfg.folder_id.removeprefix('folders/')}")
    else:
        parents.extend(f"projects/{pid}" for pid in project_ids)

    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    for parent in parents:
        results = http.paginate(
            "GET",
            f"{SCC_V2_BASE}/{parent}/sources/-/findings",
            "listFindingsResults",
            params={"filter": 'state="ACTIVE"', "pageSize": 200},
            max_pages=5,
        )
        for item in results:
            f_obj = item.get("finding") if isinstance(item.get("finding"), dict) else item
            if not isinstance(f_obj, dict):
                continue
            fname = str(f_obj.get("name") or "").strip()
            if fname and fname in seen:
                continue
            if fname:
                seen.add(fname)
            findings.append(
                {
                    "name": fname,
                    "category": str(f_obj.get("category") or ""),
                    "severity": str(f_obj.get("severity") or ""),
                    "state": str(f_obj.get("state") or "ACTIVE"),
                    "finding_class": str(f_obj.get("findingClass") or ""),
                    "resource_name": str(f_obj.get("resourceName") or ""),
                    "event_time": str(f_obj.get("eventTime") or ""),
                }
            )
    return findings


def _fetch_model_armor_floor_settings(
    http: GCPHttpClient,
    cfg: GCPConnectorConfig,
    project_ids: tuple[str, ...],
) -> list[dict[str, Any]]:
    """Query Model Armor global `floorSetting` across project, folder, and org scopes."""
    scopes: list[tuple[str, str]] = [(f"projects/{pid}", pid) for pid in project_ids]
    if cfg.folder_id:
        fid = cfg.folder_id.removeprefix("folders/")
        scopes.append((f"folders/{fid}", ""))
    if cfg.organization_id:
        oid = cfg.organization_id.removeprefix("organizations/")
        scopes.append((f"organizations/{oid}", ""))

    floor_settings: list[dict[str, Any]] = []
    seen_scopes: set[str] = set()
    for scope, pid in scopes:
        if scope in seen_scopes:
            continue
        seen_scopes.add(scope)
        url = f"{MODEL_ARMOR_GLOBAL_BASE}/{scope}/locations/global/floorSetting"
        fs = http.request("GET", url)
        if not fs:
            continue
        ai_plat_cfg = fs.get("aiPlatformFloorSetting") if isinstance(fs.get("aiPlatformFloorSetting"), dict) else {}
        enforcement_enabled = bool(fs.get("enableFloorSettingEnforcement", False))
        inspect_and_block = bool(ai_plat_cfg.get("inspectAndBlock", False))
        filter_cfg = fs.get("filterConfig") if isinstance(fs.get("filterConfig"), dict) else {}
        active_enforcement = bool(enforcement_enabled or inspect_and_block)
        floor_settings.append(
            {
                "name": str(fs.get("name") or f"{scope}/locations/global/floorSetting"),
                "scope": scope,
                "project_id": pid,
                "enforcement_enabled": enforcement_enabled,
                "ai_platform_inspect_and_block": inspect_and_block,
                "ai_platform_logging_enabled": bool(ai_plat_cfg.get("enableCloudLogging", False)),
                "integrated_services": list(fs.get("integratedServices") or []),
                "filter_config": filter_cfg,
                "active_enforcement": active_enforcement,
            }
        )
    return floor_settings


def discover_gcp_control_plane(
    cfg: GCPConnectorConfig,
    client: GCPHttpClient | None = None,
) -> dict[str, Any]:
    """Run Stage 1 read-only GCP control-plane & IAM discovery over REST."""
    own_client = client is None
    http = client or GCPHttpClient(cfg)
    try:
        projects = cfg.effective_projects()
        locations = cfg.locations or ("us-central1",)
        regional_locations = [
            loc for loc in locations if str(loc or "").strip().lower() not in _MULTI_REGION_ONLY
        ]

        # 1. Cloud Asset Inventory v1 searchAllResources (POST + X-HTTP-Method-Override: GET)
        cai_resources: list[dict[str, Any]] = []
        for scope in cfg.cai_scopes():
            cai_url = f"{CAI_V1_BASE}/{scope}:searchAllResources"
            rows = http.paginate(
                "POST",
                cai_url,
                "results",
                json_body={
                    "assetTypes": list(GCP_DISCOVERED_ASSET_TYPES),
                    "pageSize": 500,
                },
                headers={"X-HTTP-Method-Override": "GET"},
                page_token_in_body=True,
            )
            for row in rows:
                if "project" in row and isinstance(row.get("project"), str):
                    row.setdefault("project_number", row["project"].removeprefix("projects/"))
                cai_resources.append(row)

        # 2. Project IAM Policy bindings & Data Access auditConfigs (R04 / R14)
        sa_roles, project_audit_configs = _fetch_iam_policy_signals(http, projects)

        # 3. Real-time CAI Pub/Sub Feeds, VPC Service Controls, Org Policies, SCC v2 & Model Armor floorSetting
        cai_feeds = _fetch_cai_feeds(http, cfg)
        vpc_sc_perimeters = _fetch_vpc_sc_perimeters(http, projects)
        org_policies = _fetch_org_policies(http, cfg, projects)
        scc_findings = _fetch_scc_findings(http, cfg, projects)
        model_armor_floor_settings = _fetch_model_armor_floor_settings(http, cfg, projects)

        # Summarize CAI network & Artifact Registry posture (R33 / R36)
        network_posture: dict[str, list[str]] = {
            "vpc_networks": [],
            "firewall_rules": [],
            "cloud_nat_routers": [],
            "psc_endpoints": [],
            "dns_zones": [],
            "dns_policies": [],
        }
        artifact_images: list[dict[str, Any]] = []
        for item in cai_resources:
            raw_name = str(item.get("name") or "")
            atype = str(item.get("assetType") or "")
            short = _short_name(raw_name)
            if atype == "compute.googleapis.com/Network" and short:
                network_posture["vpc_networks"].append(short)
            elif atype in ("compute.googleapis.com/Firewall", "compute.googleapis.com/FirewallPolicy") and short:
                network_posture["firewall_rules"].append(short)
            elif atype == "compute.googleapis.com/Router" and short:
                network_posture["cloud_nat_routers"].append(short)
            elif atype in (
                "compute.googleapis.com/ForwardingRule",
                "compute.googleapis.com/NetworkAttachment",
                "compute.googleapis.com/ServiceAttachment",
            ) and short:
                network_posture["psc_endpoints"].append(short)
            elif atype == "dns.googleapis.com/ManagedZone" and short:
                network_posture["dns_zones"].append(short)
            elif atype == "dns.googleapis.com/Policy" and short:
                network_posture["dns_policies"].append(short)
            elif atype in ("artifactregistry.googleapis.com/DockerImage", "artifactregistry.googleapis.com/Repository"):
                low_img = f"{raw_name} {item.get('displayName') or ''}".lower()
                is_ml = any(m in low_img for m in ML_CONTAINER_IMAGE_MARKERS)
                artifact_images.append(
                    {
                        "id": raw_name,
                        "name": str(item.get("displayName") or short),
                        "project_id": _extract_cai_project(item, cfg.project_id),
                        "location": _extract_cai_location(item, "global"),
                        "resource_type": atype,
                        "is_ml_image": is_ml,
                    }
                )
        for nk in list(network_posture):
            network_posture[nk] = _unique_strs(network_posture[nk])

        vertex_reasoning_engines: list[dict[str, Any]] = []
        vertex_endpoints: list[dict[str, Any]] = []
        discovery_engines: list[dict[str, Any]] = []
        discovery_assistants: list[dict[str, Any]] = []
        discovery_agents: list[dict[str, Any]] = []
        data_stores: list[dict[str, Any]] = []
        model_armor_templates: list[dict[str, Any]] = []
        cloud_run_services: list[dict[str, Any]] = []
        cloud_functions: list[dict[str, Any]] = []
        gke_clusters: list[dict[str, Any]] = []

        seen_de_engines: set[str] = set()
        seen_de_assistants: set[str] = set()
        seen_de_agents: set[str] = set()
        seen_de_stores: set[str] = set()
        seen_gke_clusters: set[str] = set()
        seen_ma_templates: set[str] = set()
        seen_cloud_functions: set[str] = set()

        for pid in projects:
            # Discovery Engine (`global`, `us`, `eu` multi-regions only)
            for de_loc, de_base_host in _discovery_engine_endpoints(locations):
                de_base = f"{de_base_host}/projects/{pid}/locations/{de_loc}/collections/default_collection"
                de_base_v1alpha = f"{de_base_host.replace('/v1', '/v1alpha')}/projects/{pid}/locations/{de_loc}/collections/default_collection"
                for eng in http.paginate("GET", f"{de_base}/engines", "engines"):
                    ename = str(eng.get("name") or "")
                    if ename and ename in seen_de_engines:
                        continue
                    if ename:
                        seen_de_engines.add(ename)
                    eng_short = _short_name(ename) or str(eng.get("displayName") or "")
                    obs_cfg = eng.get("observabilityConfig") if isinstance(eng.get("observabilityConfig"), dict) else {}
                    gw_cfg = eng.get("agentGatewaySetting") if isinstance(eng.get("agentGatewaySetting"), dict) else {}
                    egress_gw = gw_cfg.get("defaultEgressAgentGateway") if isinstance(gw_cfg.get("defaultEgressAgentGateway"), dict) else {}
                    eng_obs_enabled = bool(obs_cfg.get("observabilityEnabled", False))
                    eng_sensitive_log = bool(obs_cfg.get("sensitiveLoggingEnabled", False))
                    eng_ds_ids = list(eng.get("dataStoreIds") or [])
                    discovery_engines.append(
                        {
                            "id": ename,
                            "name": eng_short,
                            "display_name": str(eng.get("displayName") or eng_short),
                            "project_id": pid,
                            "location": de_loc,
                            "solution_type": str(eng.get("solutionType") or ""),
                            "industry_vertical": str(eng.get("industryVertical") or ""),
                            "data_store_ids": eng_ds_ids,
                            "chat_engine_config": eng.get("chatEngineConfig") or {},
                            "search_engine_config": eng.get("searchEngineConfig") or {},
                            "observability_enabled": eng_obs_enabled,
                            "sensitive_logging_enabled": eng_sensitive_log,
                            "agent_gateway": str(egress_gw.get("name") or ""),
                            "resource_type": "discoveryengine.googleapis.com/Engine",
                        }
                    )

                    # Discovery Engine Assistants (v1) & Gemini Enterprise published Agents (v1alpha)
                    if eng_short:
                        for asst in http.paginate("GET", f"{de_base}/engines/{eng_short}/assistants", "assistants"):
                            aname = str(asst.get("name") or "")
                            if aname and aname in seen_de_assistants:
                                continue
                            if aname:
                                seen_de_assistants.add(aname)
                            asst_short = _short_name(aname) or str(asst.get("displayName") or "")
                            discovery_assistants.append(
                                {
                                    "id": aname,
                                    "name": asst_short,
                                    "display_name": str(asst.get("displayName") or asst_short),
                                    "project_id": pid,
                                    "location": de_loc,
                                    "engine_id": ename,
                                    "engine_name": eng_short,
                                    "data_store_ids": eng_ds_ids,
                                    "observability_enabled": eng_obs_enabled,
                                    "sensitive_logging_enabled": eng_sensitive_log,
                                    "agent_gateway": str(egress_gw.get("name") or ""),
                                    "resource_type": "discoveryengine.googleapis.com/Assistant",
                                }
                            )
                            if asst_short:
                                for ag in http.paginate(
                                    "GET",
                                    f"{de_base_v1alpha}/engines/{eng_short}/assistants/{asst_short}/agents",
                                    "agents",
                                ):
                                    ag_name = str(ag.get("name") or "")
                                    if ag_name and ag_name in seen_de_agents:
                                        continue
                                    if ag_name:
                                        seen_de_agents.add(ag_name)
                                    ag_short = _short_name(ag_name) or str(ag.get("displayName") or "")
                                    discovery_agents.append(
                                        {
                                            "id": ag_name,
                                            "name": str(ag.get("displayName") or ag_short),
                                            "resource_short_name": ag_short,
                                            "project_id": pid,
                                            "location": de_loc,
                                            "engine_id": ename,
                                            "engine_name": eng_short,
                                            "assistant_id": aname,
                                            "assistant_name": asst_short,
                                            "state": str(ag.get("state") or "ENABLED"),
                                            "data_store_ids": eng_ds_ids,
                                            "observability_enabled": eng_obs_enabled,
                                            "sensitive_logging_enabled": eng_sensitive_log,
                                            "agent_gateway": str(egress_gw.get("name") or ""),
                                            "created_at": str(ag.get("createTime") or ""),
                                            "updated_at": str(ag.get("updateTime") or ""),
                                            "resource_type": "discoveryengine.googleapis.com/Agent",
                                        }
                                    )

                for ds in http.paginate("GET", f"{de_base}/dataStores", "dataStores"):
                    ds_name = str(ds.get("name") or "")
                    if ds_name and ds_name in seen_de_stores:
                        continue
                    if ds_name:
                        seen_de_stores.add(ds_name)
                    data_stores.append(
                        {
                            "id": ds_name,
                            "name": _short_name(ds_name) or str(ds.get("displayName") or ""),
                            "display_name": str(ds.get("displayName") or _short_name(ds_name)),
                            "project_id": pid,
                            "location": de_loc,
                            "industry_vertical": str(ds.get("industryVertical") or ""),
                            "content_config": str(ds.get("contentConfig") or ""),
                            "solution_types": list(ds.get("solutionTypes") or []),
                            "resource_type": "discoveryengine.googleapis.com/DataStore",
                        }
                    )

            # Direct Cloud Functions v2 (`locations/-/functions`, R35)
            cf_url = f"{FUNCTIONS_V2_BASE}/projects/{pid}/locations/-/functions"
            for fn in http.paginate("GET", cf_url, "functions"):
                fname = str(fn.get("name") or "")
                if fname and fname in seen_cloud_functions:
                    continue
                if fname:
                    seen_cloud_functions.add(fname)
                fshort = _short_name(fname)
                floc = _extract_location_from_name(fname, regional_locations[0] if regional_locations else "us-central1")
                svc_cfg = fn.get("serviceConfig") if isinstance(fn.get("serviceConfig"), dict) else {}
                bld_cfg = fn.get("buildConfig") if isinstance(fn.get("buildConfig"), dict) else {}
                sa_email = str(svc_cfg.get("serviceAccountEmail") or "").strip().lower()
                default_compute_sa_risk = not sa_email
                env_names, srefs, inlines = _inspect_env_map(
                    svc_cfg.get("environmentVariables") if isinstance(svc_cfg.get("environmentVariables"), dict) else None,
                    svc_cfg.get("secretEnvironmentVariables") if isinstance(svc_cfg.get("secretEnvironmentVariables"), list) else None,
                )
                labels = fn.get("labels") if isinstance(fn.get("labels"), dict) else {}
                ma_refs = _extract_model_armor_refs(labels=labels)
                ingress_cfg = str(svc_cfg.get("ingressSettings") or "ALLOW_ALL")
                ingress_external = ingress_cfg in {"ALLOW_ALL", "INGRESS_SETTINGS_UNSPECIFIED", ""}
                docker_repo = str(bld_cfg.get("dockerRepository") or "").strip()
                has_otel_env = any(
                    "OTEL_" in e.upper() or "GOOGLE_CLOUD_PROJECT" in e.upper() or "CLOUD_LOGGING" in e.upper()
                    for e in env_names
                ) and "DISABLE_TELEMETRY" not in env_names
                cloud_functions.append(
                    {
                        "id": fname,
                        "name": fshort,
                        "project_id": pid,
                        "location": floc,
                        "resource_type": "cloudfunctions.googleapis.com/Function",
                        "uri": str(svc_cfg.get("uri") or fn.get("url") or ""),
                        "runtime": str(bld_cfg.get("runtime") or ""),
                        "entry_point": str(bld_cfg.get("entryPoint") or ""),
                        "ingress": ingress_cfg,
                        "ingress_external": ingress_external,
                        "service_account": sa_email,
                        "default_compute_sa_risk": default_compute_sa_risk,
                        "roles": sa_roles.get(sa_email, []),
                        "vpc_subnet_id": str(svc_cfg.get("vpcConnector") or ""),
                        "container_images": [docker_repo] if docker_repo else [],
                        "env_var_names": env_names,
                        "secret_ref_env_names": srefs,
                        "inline_secret_env_names": inlines,
                        "referenced_model_armor_templates": ma_refs,
                        "has_otel_env": has_otel_env,
                        "labels": labels,
                        "created_at": str(fn.get("createTime") or ""),
                        "updated_at": str(fn.get("updateTime") or ""),
                    }
                )

            # GKE Clusters & GPU Node Pools (`locations/-` captures both regional & zonal clusters)
            gke_url = f"{CONTAINER_V1_BASE}/projects/{pid}/locations/-/clusters"
            gke_resp = http.request("GET", gke_url)
            for cl in gke_resp.get("clusters") or []:
                if not isinstance(cl, dict):
                    continue
                cname = str(cl.get("name") or "")
                cl_loc = str(cl.get("location") or cl.get("zone") or (regional_locations[0] if regional_locations else "us-central1"))
                self_link = str(cl.get("selfLink") or f"projects/{pid}/locations/{cl_loc}/clusters/{cname}")
                if self_link in seen_gke_clusters:
                    continue
                seen_gke_clusters.add(self_link)
                gpu_pools: list[dict[str, Any]] = []
                for np in cl.get("nodePools") or []:
                    if not isinstance(np, dict):
                        continue
                    ncfg = np.get("config") if isinstance(np.get("config"), dict) else {}
                    accs = [
                        *(ncfg.get("accelerators") or []),
                        *(ncfg.get("acceleratorConfig") or []),
                    ]
                    if accs:
                        gpu_pools.append(
                            {
                                "node_pool": str(np.get("name") or ""),
                                "accelerators": [
                                    {
                                        "type": str(a.get("acceleratorType") or ""),
                                        "count": str(a.get("acceleratorCount") or ""),
                                        "sharing_strategy": str(
                                            ((a.get("gpuSharingConfig") or {}).get("gpuSharingStrategy") or "")
                                        ),
                                    }
                                    for a in accs
                                    if isinstance(a, dict)
                                ],
                            }
                        )
                priv_cfg = cl.get("privateClusterConfig") if isinstance(cl.get("privateClusterConfig"), dict) else {}
                wi_cfg = cl.get("workloadIdentityConfig") if isinstance(cl.get("workloadIdentityConfig"), dict) else {}
                gke_clusters.append(
                    {
                        "id": self_link,
                        "name": cname,
                        "project_id": pid,
                        "location": cl_loc,
                        "resource_type": "container.googleapis.com/Cluster",
                        "endpoint": str(cl.get("endpoint") or ""),
                        "subnetwork": str(cl.get("subnetwork") or ""),
                        "private_cluster": bool(priv_cfg.get("enablePrivateNodes", False)),
                        "workload_identity_pool": str(wi_cfg.get("workloadPool") or ""),
                        "has_gpu_node_pools": bool(gpu_pools),
                        "gpu_node_pools": gpu_pools,
                        "labels": cl.get("resourceLabels") if isinstance(cl.get("resourceLabels"), dict) else {},
                        "created_at": str(cl.get("createTime") or ""),
                    }
                )

            for loc in regional_locations:
                ai_base = f"https://{loc}-aiplatform.googleapis.com/v1/projects/{pid}/locations/{loc}"

                # 4. Direct Vertex AI Reasoning Engines (Agent Engine)
                for re_obj in http.paginate("GET", f"{ai_base}/reasoningEngines", "reasoningEngines"):
                    rname = str(re_obj.get("name") or "")
                    spec = re_obj.get("spec") if isinstance(re_obj.get("spec"), dict) else {}
                    dep_spec = spec.get("deploymentSpec") if isinstance(spec.get("deploymentSpec"), dict) else {}
                    pkg_spec = spec.get("packageSpec") if isinstance(spec.get("packageSpec"), dict) else {}
                    src_spec = spec.get("sourceCodeSpec") if isinstance(spec.get("sourceCodeSpec"), dict) else {}
                    dev_conn = src_spec.get("developerConnectSource") if isinstance(src_spec.get("developerConnectSource"), dict) else {}
                    dev_cfg = dev_conn.get("config") if isinstance(dev_conn.get("config"), dict) else {}
                    agent_cfg_src = src_spec.get("agentConfigSource") if isinstance(src_spec.get("agentConfigSource"), dict) else {}
                    py_spec = src_spec.get("pythonSpec") if isinstance(src_spec.get("pythonSpec"), dict) else {}
                    ctr_spec = spec.get("containerSpec") if isinstance(spec.get("containerSpec"), dict) else {}
                    psc_iface = dep_spec.get("pscInterfaceConfig") if isinstance(dep_spec.get("pscInterfaceConfig"), dict) else {}

                    identity_type = str(spec.get("identityType") or "").strip()
                    sa_email = str(spec.get("serviceAccount") or "").strip().lower()
                    shared_default_re_sa_risk = (identity_type != "AGENT_IDENTITY") and (not sa_email)

                    env_list = dep_spec.get("env")
                    env_names, secret_refs, inline_secrets = _inspect_env_entries(env_list)
                    secret_env_entries = dep_spec.get("secretEnv") or []
                    for se in secret_env_entries:
                        if isinstance(se, dict) and se.get("name"):
                            se_name = str(se["name"]).strip()
                            if se_name not in env_names:
                                env_names.append(se_name)
                            if se_name not in secret_refs:
                                secret_refs.append(se_name)

                    labels = re_obj.get("labels") if isinstance(re_obj.get("labels"), dict) else {}
                    ma_refs = _extract_model_armor_refs(labels=labels, env_list=env_list)
                    ctr_image = str(ctr_spec.get("imageUri") or "").strip()

                    vertex_reasoning_engines.append(
                        {
                            "id": rname,
                            "name": str(re_obj.get("displayName") or _short_name(rname)),
                            "resource_short_name": _short_name(rname),
                            "project_id": pid,
                            "location": loc,
                            "resource_type": "aiplatform.googleapis.com/ReasoningEngine",
                            "description": str(re_obj.get("description") or ""),
                            "agent_framework": str(spec.get("agentFramework") or ""),
                            "identity_type": identity_type,
                            "shared_default_service_agent_risk": shared_default_re_sa_risk,
                            "python_version": str(py_spec.get("version") or pkg_spec.get("pythonVersion") or ""),
                            "entrypoint_module": str(py_spec.get("entrypointModule") or ""),
                            "entrypoint_object": str(py_spec.get("entrypointObject") or ""),
                            "git_repository_link": str(dev_cfg.get("gitRepositoryLink") or ""),
                            "git_revision": str(dev_cfg.get("revision") or ""),
                            "git_dir": str(dev_cfg.get("dir") or ""),
                            "adk_config_present": isinstance(agent_cfg_src.get("adkConfig"), dict) and bool(agent_cfg_src.get("adkConfig")),
                            "container_images": [ctr_image] if ctr_image else [],
                            "service_account": sa_email,
                            "roles": sa_roles.get(sa_email, []),
                            "psc_interface_config": psc_iface,
                            "private_access_enabled": bool(psc_iface.get("networkAttachment")),
                            "env_var_names": env_names,
                            "secret_ref_env_names": secret_refs,
                            "inline_secret_env_names": inline_secrets,
                            "referenced_model_armor_templates": ma_refs,
                            "class_methods": [
                                str(cm.get("name") or "")
                                for cm in (spec.get("classMethods") or [])
                                if isinstance(cm, dict) and cm.get("name")
                            ],
                            "labels": labels,
                            "created_at": str(re_obj.get("createTime") or ""),
                            "updated_at": str(re_obj.get("updateTime") or ""),
                        }
                    )

                # 5. Direct Vertex AI Endpoints (logging R14 + PSC exposure)
                for ep in http.paginate("GET", f"{ai_base}/endpoints", "endpoints"):
                    ep_name = str(ep.get("name") or "")
                    log_cfg = ep.get("predictRequestResponseLoggingConfig")
                    if not isinstance(log_cfg, dict):
                        log_cfg = {}
                    psc_cfg = ep.get("privateServiceConnectConfig")
                    if not isinstance(psc_cfg, dict):
                        psc_cfg = {}
                    psc_enabled = bool(
                        ep.get("enablePrivateServiceConnect", False)
                        or psc_cfg.get("enablePrivateServiceConnect", False)
                    )
                    dedicated_enabled = bool(ep.get("dedicatedEndpointEnabled", False))
                    dedicated_dns = str(ep.get("dedicatedEndpointDns") or "").strip()
                    gen_ai_adv = ep.get("genAiAdvancedFeaturesConfig")
                    if not isinstance(gen_ai_adv, dict):
                        gen_ai_adv = {}

                    deployed_models: list[dict[str, Any]] = []
                    dm_roles: list[RoleAssignmentInfo] = []
                    for dm in ep.get("deployedModels") or []:
                        if not isinstance(dm, dict):
                            continue
                        dm_sa = str(dm.get("serviceAccount") or "").strip().lower()
                        if dm_sa and dm_sa in sa_roles:
                            dm_roles.extend(sa_roles[dm_sa])
                        deployed_models.append(
                            {
                                "id": str(dm.get("id") or ""),
                                "display_name": str(dm.get("displayName") or ""),
                                "model": str(dm.get("model") or ""),
                                "model_version_id": str(dm.get("modelVersionId") or ""),
                                "service_account": dm_sa,
                                "disable_container_logging": bool(dm.get("disableContainerLogging", False)),
                                "enable_access_logging": bool(dm.get("enableAccessLogging", False)),
                                "private_endpoints": dm.get("privateEndpoints") if isinstance(dm.get("privateEndpoints"), dict) else {},
                            }
                        )
                    bq_dest = log_cfg.get("bigqueryDestination")
                    bq_uri = str(bq_dest.get("outputUri") or "") if isinstance(bq_dest, dict) else ""
                    labels = ep.get("labels") if isinstance(ep.get("labels"), dict) else {}
                    ma_refs = _extract_model_armor_refs(labels=labels)
                    endpoint_uri = (
                        dedicated_dns
                        if (dedicated_enabled and dedicated_dns)
                        else f"https://{loc}-aiplatform.googleapis.com/v1/{ep_name}:predict"
                    )
                    vertex_endpoints.append(
                        {
                            "id": ep_name,
                            "name": str(ep.get("displayName") or _short_name(ep_name)),
                            "resource_short_name": _short_name(ep_name),
                            "project_id": pid,
                            "location": loc,
                            "resource_type": "aiplatform.googleapis.com/Endpoint",
                            "endpoint": endpoint_uri,
                            "dedicated_endpoint_enabled": dedicated_enabled,
                            "dedicated_endpoint_dns": dedicated_dns,
                            "deployed_models": deployed_models,
                            "roles": dm_roles,
                            "logging_enabled": bool(log_cfg.get("enabled", False)),
                            "logging_sampling_rate": log_cfg.get("samplingRate"),
                            "logging_bigquery_uri": bq_uri,
                            "psc_enabled": psc_enabled,
                            "psc_project_allowlist": list(psc_cfg.get("projectAllowlist") or []),
                            "gen_ai_advanced_features_config": gen_ai_adv,
                            "referenced_model_armor_templates": ma_refs,
                            "network": str(ep.get("network") or ""),
                            "labels": labels,
                            "created_at": str(ep.get("createTime") or ""),
                            "updated_at": str(ep.get("updateTime") or ""),
                        }
                    )

                # 6. Model Armor Templates (C06)
                ma_url = f"https://modelarmor.{loc}.rep.googleapis.com/v1/projects/{pid}/locations/{loc}/templates"
                for tpl in http.paginate("GET", ma_url, "templates"):
                    tname = str(tpl.get("name") or "")
                    if tname and tname in seen_ma_templates:
                        continue
                    if tname:
                        seen_ma_templates.add(tname)
                    fcfg = tpl.get("filterConfig") if isinstance(tpl.get("filterConfig"), dict) else {}
                    tmeta = tpl.get("templateMetadata") if isinstance(tpl.get("templateMetadata"), dict) else {}
                    model_armor_templates.append(
                        {
                            "id": tname,
                            "name": _short_name(tname),
                            "project_id": pid,
                            "location": loc,
                            "resource_type": "modelarmor.googleapis.com/Template",
                            "enforcement_type": str(tmeta.get("enforcementType") or "INSPECT_AND_BLOCK"),
                            "pi_jailbreak_enabled": (
                                (fcfg.get("piAndJailbreakFilterSettings") or {}).get("filterEnforcement") == "ENABLED"
                            ),
                            "sdp_enabled": (
                                ((fcfg.get("sdpSettings") or {}).get("basicConfig") or {}).get("filterEnforcement")
                                == "ENABLED"
                            ),
                            "malicious_uri_enabled": (
                                (fcfg.get("maliciousUriFilterSettings") or {}).get("filterEnforcement") == "ENABLED"
                            ),
                            "rai_filters": list((fcfg.get("raiSettings") or {}).get("raiFilters") or []),
                        }
                    )

                # 7. Cloud Run v2 Services
                run_url = f"{RUN_V2_BASE}/projects/{pid}/locations/{loc}/services"
                for svc in http.paginate("GET", run_url, "services"):
                    sname = str(svc.get("name") or "")
                    short = _short_name(sname)
                    tmpl = svc.get("template") if isinstance(svc.get("template"), dict) else {}
                    sa_email = str(tmpl.get("serviceAccount") or "").strip().lower()
                    default_compute_sa_risk = not sa_email
                    vpc_access = tmpl.get("vpcAccess") if isinstance(tmpl.get("vpcAccess"), dict) else {}
                    vpc_connector = str(vpc_access.get("connector") or "")
                    net_ifaces = vpc_access.get("networkInterfaces") or []
                    subnet_ref = ""
                    if isinstance(net_ifaces, list) and net_ifaces and isinstance(net_ifaces[0], dict):
                        subnet_ref = str(net_ifaces[0].get("subnetwork") or net_ifaces[0].get("network") or "")

                    all_envs: list[str] = []
                    all_srefs: list[str] = []
                    all_inlines: list[str] = []
                    images: list[str] = []
                    all_ma_refs: list[str] = []
                    for c in tmpl.get("containers") or []:
                        if not isinstance(c, dict):
                            continue
                        if c.get("image"):
                            images.append(str(c["image"]))
                        c_env = c.get("env")
                        envs, srefs, inls = _inspect_env_entries(c_env)
                        all_envs.extend(envs)
                        all_srefs.extend(srefs)
                        all_inlines.extend(inls)
                        all_ma_refs.extend(_extract_model_armor_refs(env_list=c_env))

                    labels = svc.get("labels") if isinstance(svc.get("labels"), dict) else {}
                    annotations = svc.get("annotations") if isinstance(svc.get("annotations"), dict) else {}
                    all_ma_refs.extend(_extract_model_armor_refs(labels=labels, annotations=annotations))

                    ingress = str(svc.get("ingress") or "INGRESS_TRAFFIC_ALL")
                    ingress_external = ingress in {"INGRESS_TRAFFIC_ALL", "INGRESS_TRAFFIC_UNSPECIFIED", ""}
                    invoker_iam_disabled = bool(svc.get("invokerIamDisabled", False))
                    urls = _unique_strs([*(svc.get("urls") or []), str(svc.get("uri") or "")])
                    primary_uri = str(svc.get("uri") or (urls[0] if urls else ""))
                    env_names = _unique_strs(all_envs)
                    has_otel_env = any(
                        "OTEL_" in e.upper() or "GOOGLE_CLOUD_PROJECT" in e.upper() or "CLOUD_LOGGING" in e.upper()
                        for e in env_names
                    ) and "DISABLE_TELEMETRY" not in env_names

                    cloud_run_services.append(
                        {
                            "id": sname,
                            "name": short,
                            "project_id": pid,
                            "location": loc,
                            "resource_type": "run.googleapis.com/Service",
                            "uri": primary_uri,
                            "urls": urls,
                            "ingress": ingress,
                            "ingress_external": ingress_external,
                            "invoker_iam_disabled": invoker_iam_disabled,
                            "public_unauthenticated_exposure": ingress_external and invoker_iam_disabled,
                            "service_account": sa_email,
                            "default_compute_sa_risk": default_compute_sa_risk,
                            "roles": sa_roles.get(sa_email, []),
                            "vpc_subnet_id": subnet_ref or vpc_connector,
                            "container_images": _unique_strs(images),
                            "env_var_names": env_names,
                            "secret_ref_env_names": _unique_strs(all_srefs),
                            "inline_secret_env_names": _unique_strs(all_inlines),
                            "referenced_model_armor_templates": _unique_strs(all_ma_refs),
                            "has_otel_env": has_otel_env,
                            "labels": labels,
                            "created_at": str(svc.get("createTime") or ""),
                            "updated_at": str(svc.get("updateTime") or ""),
                        }
                    )

        return {
            "platform": "gcp",
            "project_id": cfg.project_id,
            "project_ids": list(projects),
            "locations": list(locations),
            "scope_mode": cfg.scope_mode,
            "cai_sync_lag_note": CAI_VERTEX_SYNC_LAG_NOTE,
            "cai_resources": cai_resources,
            "cai_feeds": cai_feeds,
            "vertex_reasoning_engines": vertex_reasoning_engines,
            "vertex_endpoints": vertex_endpoints,
            "discovery_engines": discovery_engines,
            "discovery_assistants": discovery_assistants,
            "discovery_agents": discovery_agents,
            "data_stores": data_stores,
            "model_armor_templates": model_armor_templates,
            "model_armor_floor_settings": model_armor_floor_settings,
            "cloud_run_services": cloud_run_services,
            "cloud_functions": cloud_functions,
            "gke_clusters": gke_clusters,
            "artifact_images": artifact_images,
            "network_posture": network_posture,
            "vpc_sc_perimeters": vpc_sc_perimeters,
            "org_policies": org_policies,
            "scc_findings": scc_findings,
            "project_audit_configs": project_audit_configs,
            "sa_roles": {k: [r.model_dump() for r in v] for k, v in sa_roles.items()},
            "permission_warnings": list(http.permission_warnings),
        }
    finally:
        if own_client:
            http.close()
