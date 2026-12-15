"""
Stage 1 Collector: GCP Control-Plane & IAM Discovery (`connector/collectors/gcp_discovery.py`).

Uses pure REST via `GCPHttpClient` (no `google-cloud-*` SDKs) across:
1. Cloud Asset Inventory v1 `searchAllResources` (project / folder / org scope).
2. Direct Vertex AI regional REST APIs (`reasoningEngines`, `endpoints`) to avoid
   CAI's ~7-hour Vertex AI indexing sync lag and inspect `predictRequestResponseLoggingConfig`
   (R14) and Private Service Connect configuration (C03).
3. Discovery Engine (`engines`, `dataStores`), Model Armor (`templates`, C06),
   Cloud Run v2 (`services`, plaintext env vs Secret Manager `secretKeyRef` C04),
   GKE (`clusters` GPU node pools), and Resource Manager `getIamPolicy` (R04).
"""

from __future__ import annotations

import re
from typing import Any

from gcp_config import GCPConnectorConfig, GCPHttpClient
from models import RoleAssignmentInfo
from registry import (
    GCP_DISCOVERED_ASSET_TYPES,
    GCP_PRIVILEGED_ROLES,
    SECRET_ENV_NAME_PATTERN,
)

CAI_V1_BASE = "https://cloudasset.googleapis.com/v1"
DISCOVERY_V1_BASE = "https://discoveryengine.googleapis.com/v1"
RUN_V2_BASE = "https://run.googleapis.com/v2"
CONTAINER_V1_BASE = "https://container.googleapis.com/v1"
CRM_V3_BASE = "https://cloudresourcemanager.googleapis.com/v3"

CAI_VERTEX_SYNC_LAG_NOTE = (
    "Cloud Asset Inventory searchAllResources exhibits up to ~7h indexing sync lag for "
    "Vertex AI resources; direct regional Vertex AI APIs (reasoningEngines, endpoints) "
    "are queried in parallel for real-time posture."
)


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


def _unique_strs(values: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for v in values:
        clean = str(v or "").strip()
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
    return out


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


def _fetch_iam_roles_by_sa(
    http: GCPHttpClient,
    project_ids: tuple[str, ...],
) -> dict[str, list[RoleAssignmentInfo]]:
    """Map serviceAccount emails to project IAM RoleAssignmentInfo objects."""
    by_sa: dict[str, list[RoleAssignmentInfo]] = {}
    seen_edges: set[tuple[str, str, str]] = set()
    for pid in project_ids:
        policy = http.request("POST", f"{CRM_V3_BASE}/projects/{pid}:getIamPolicy", json_body={})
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
    return by_sa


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

        # 1. Cloud Asset Inventory v1 searchAllResources
        cai_resources: list[dict[str, Any]] = []
        for scope in cfg.cai_scopes():
            cai_url = f"{CAI_V1_BASE}/{scope}:searchAllResources"
            rows = http.paginate(
                "GET",
                cai_url,
                "results",
                params={
                    "assetTypes": list(GCP_DISCOVERED_ASSET_TYPES),
                    "pageSize": 500,
                },
            )
            cai_resources.extend(rows)

        # 2. Project IAM Policy bindings for Service Accounts (R04)
        sa_roles = _fetch_iam_roles_by_sa(http, projects)

        vertex_reasoning_engines: list[dict[str, Any]] = []
        vertex_endpoints: list[dict[str, Any]] = []
        discovery_engines: list[dict[str, Any]] = []
        data_stores: list[dict[str, Any]] = []
        model_armor_templates: list[dict[str, Any]] = []
        cloud_run_services: list[dict[str, Any]] = []
        gke_clusters: list[dict[str, Any]] = []

        seen_de_engines: set[str] = set()
        seen_de_stores: set[str] = set()

        for pid in projects:
            # Discovery Engine (global + regional)
            de_locs = _unique_strs(["global", *locations])
            for de_loc in de_locs:
                de_base = f"{DISCOVERY_V1_BASE}/projects/{pid}/locations/{de_loc}/collections/default_collection"
                for eng in http.paginate("GET", f"{de_base}/engines", "engines"):
                    ename = str(eng.get("name") or "")
                    if ename and ename in seen_de_engines:
                        continue
                    if ename:
                        seen_de_engines.add(ename)
                    discovery_engines.append(
                        {
                            "id": ename,
                            "name": _short_name(ename) or str(eng.get("displayName") or ""),
                            "display_name": str(eng.get("displayName") or _short_name(ename)),
                            "project_id": pid,
                            "location": de_loc,
                            "solution_type": str(eng.get("solutionType") or ""),
                            "industry_vertical": str(eng.get("industryVertical") or ""),
                            "data_store_ids": list(eng.get("dataStoreIds") or []),
                            "chat_engine_config": eng.get("chatEngineConfig") or {},
                            "search_engine_config": eng.get("searchEngineConfig") or {},
                            "resource_type": "discoveryengine.googleapis.com/Engine",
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

            for loc in locations:
                ai_base = f"https://{loc}-aiplatform.googleapis.com/v1/projects/{pid}/locations/{loc}"

                # 3. Direct Vertex AI Reasoning Engines (Agent Engine)
                for re_obj in http.paginate("GET", f"{ai_base}/reasoningEngines", "reasoningEngines"):
                    rname = str(re_obj.get("name") or "")
                    spec = re_obj.get("spec") if isinstance(re_obj.get("spec"), dict) else {}
                    dep_spec = spec.get("deploymentSpec") if isinstance(spec.get("deploymentSpec"), dict) else {}
                    pkg_spec = spec.get("packageSpec") if isinstance(spec.get("packageSpec"), dict) else {}
                    psc_iface = dep_spec.get("pscInterfaceConfig") if isinstance(dep_spec.get("pscInterfaceConfig"), dict) else {}
                    sa_email = str(spec.get("serviceAccount") or "").strip().lower()
                    env_names, secret_refs, inline_secrets = _inspect_env_entries(dep_spec.get("env"))
                    secret_env_entries = dep_spec.get("secretEnv") or []
                    for se in secret_env_entries:
                        if isinstance(se, dict) and se.get("name"):
                            se_name = str(se["name"]).strip()
                            if se_name not in env_names:
                                env_names.append(se_name)
                            if se_name not in secret_refs:
                                secret_refs.append(se_name)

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
                            "python_version": str(pkg_spec.get("pythonVersion") or ""),
                            "service_account": sa_email,
                            "roles": sa_roles.get(sa_email, []),
                            "psc_interface_config": psc_iface,
                            "private_access_enabled": bool(psc_iface.get("networkAttachment")),
                            "env_var_names": env_names,
                            "secret_ref_env_names": secret_refs,
                            "inline_secret_env_names": inline_secrets,
                            "class_methods": [
                                str(cm.get("name") or "")
                                for cm in (spec.get("classMethods") or [])
                                if isinstance(cm, dict) and cm.get("name")
                            ],
                            "labels": re_obj.get("labels") if isinstance(re_obj.get("labels"), dict) else {},
                            "created_at": str(re_obj.get("createTime") or ""),
                            "updated_at": str(re_obj.get("updateTime") or ""),
                        }
                    )

                # 4. Direct Vertex AI Endpoints (logging R14 + PSC exposure)
                for ep in http.paginate("GET", f"{ai_base}/endpoints", "endpoints"):
                    ep_name = str(ep.get("name") or "")
                    log_cfg = ep.get("predictRequestResponseLoggingConfig")
                    if not isinstance(log_cfg, dict):
                        log_cfg = {}
                    psc_cfg = ep.get("privateServiceConnectConfig")
                    if not isinstance(psc_cfg, dict):
                        psc_cfg = {}
                    deployed_models = [
                        {
                            "id": str(dm.get("id") or ""),
                            "display_name": str(dm.get("displayName") or ""),
                            "model": str(dm.get("model") or ""),
                        }
                        for dm in (ep.get("deployedModels") or [])
                        if isinstance(dm, dict)
                    ]
                    bq_dest = log_cfg.get("bigqueryDestination")
                    bq_uri = str(bq_dest.get("outputUri") or "") if isinstance(bq_dest, dict) else ""
                    vertex_endpoints.append(
                        {
                            "id": ep_name,
                            "name": str(ep.get("displayName") or _short_name(ep_name)),
                            "resource_short_name": _short_name(ep_name),
                            "project_id": pid,
                            "location": loc,
                            "resource_type": "aiplatform.googleapis.com/Endpoint",
                            "endpoint": f"https://{loc}-aiplatform.googleapis.com/v1/{ep_name}:predict",
                            "deployed_models": deployed_models,
                            "logging_enabled": bool(log_cfg.get("enabled", False)),
                            "otel_logging_enabled": bool(log_cfg.get("enableOtelLogging", False)),
                            "logging_sampling_rate": log_cfg.get("samplingRate"),
                            "logging_bigquery_uri": bq_uri,
                            "psc_enabled": bool(psc_cfg.get("enablePrivateServiceConnect", False)),
                            "psc_project_allowlist": list(psc_cfg.get("projectAllowlist") or []),
                            "network": str(ep.get("network") or ""),
                            "labels": ep.get("labels") if isinstance(ep.get("labels"), dict) else {},
                            "created_at": str(ep.get("createTime") or ""),
                            "updated_at": str(ep.get("updateTime") or ""),
                        }
                    )

                # 5. Model Armor Templates (C06)
                ma_url = f"https://modelarmor.{loc}.rep.googleapis.com/v1/projects/{pid}/locations/{loc}/templates"
                for tpl in http.paginate("GET", ma_url, "templates"):
                    tname = str(tpl.get("name") or "")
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

                # 6. Cloud Run v2 Services
                run_url = f"{RUN_V2_BASE}/projects/{pid}/locations/{loc}/services"
                for svc in http.paginate("GET", run_url, "services"):
                    sname = str(svc.get("name") or "")
                    short = _short_name(sname)
                    tmpl = svc.get("template") if isinstance(svc.get("template"), dict) else {}
                    sa_email = str(tmpl.get("serviceAccount") or "").strip().lower()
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
                    for c in tmpl.get("containers") or []:
                        if not isinstance(c, dict):
                            continue
                        if c.get("image"):
                            images.append(str(c["image"]))
                        envs, srefs, inls = _inspect_env_entries(c.get("env"))
                        all_envs.extend(envs)
                        all_srefs.extend(srefs)
                        all_inlines.extend(inls)

                    ingress = str(svc.get("ingress") or "INGRESS_TRAFFIC_ALL")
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
                            "uri": str(svc.get("uri") or ""),
                            "ingress": ingress,
                            "ingress_external": ingress == "INGRESS_TRAFFIC_ALL",
                            "service_account": sa_email,
                            "roles": sa_roles.get(sa_email, []),
                            "vpc_subnet_id": subnet_ref or vpc_connector,
                            "container_images": _unique_strs(images),
                            "env_var_names": env_names,
                            "secret_ref_env_names": _unique_strs(all_srefs),
                            "inline_secret_env_names": _unique_strs(all_inlines),
                            "has_otel_env": has_otel_env,
                            "labels": svc.get("labels") if isinstance(svc.get("labels"), dict) else {},
                            "created_at": str(svc.get("createTime") or ""),
                            "updated_at": str(svc.get("updateTime") or ""),
                        }
                    )

                # 7. GKE Clusters & GPU Node Pools
                gke_url = f"{CONTAINER_V1_BASE}/projects/{pid}/locations/{loc}/clusters"
                gke_resp = http.request("GET", gke_url)
                for cl in gke_resp.get("clusters") or []:
                    if not isinstance(cl, dict):
                        continue
                    cname = str(cl.get("name") or "")
                    cl_loc = str(cl.get("location") or loc)
                    self_link = str(cl.get("selfLink") or f"projects/{pid}/locations/{cl_loc}/clusters/{cname}")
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

        return {
            "platform": "gcp",
            "project_id": cfg.project_id,
            "project_ids": list(projects),
            "locations": list(locations),
            "scope_mode": cfg.scope_mode,
            "cai_sync_lag_note": CAI_VERTEX_SYNC_LAG_NOTE,
            "cai_resources": cai_resources,
            "vertex_reasoning_engines": vertex_reasoning_engines,
            "vertex_endpoints": vertex_endpoints,
            "discovery_engines": discovery_engines,
            "data_stores": data_stores,
            "model_armor_templates": model_armor_templates,
            "cloud_run_services": cloud_run_services,
            "gke_clusters": gke_clusters,
            "sa_roles": {k: [r.model_dump() for r in v] for k, v in sa_roles.items()},
            "permission_warnings": list(http.permission_warnings),
        }
    finally:
        if own_client:
            http.close()
