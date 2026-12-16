"""
GCP Discovery Engine / Gemini Enterprise Collector (`connector/collectors/gcp/discovery_engine.py`).

Queries `discoveryengine.googleapis.com` across `global`, `us`, and `eu`:
- Data stores (`v1` `dataStores.list`)
- Engines / apps (`v1` `engines.list`)
- Assistants (`v1alpha` `assistants.list`)
- Agents (`v1alpha` `agents.list` under `default_assistant` and discovered assistants)
- Usage audit logging status (`observabilityConfig` + `data_access_logging_enabled`)
"""

from __future__ import annotations

from typing import Any

from collectors.gcp.auth import (
    GcpRestError,
    as_dict,
    gcp_get_paginated,
    parse_project_ids,
    record_collector_error,
)

DEFAULT_DISCOVERY_LOCATIONS: tuple[str, ...] = ("global", "us", "eu")

# ObservabilityConfig fields we read. UNVERIFIED against a live Discovery Engine app (written from API docs).
# Privacy invariant: ONLY these booleans are ever copied; any other key (e.g. logged prompt/response content) is dropped.
_OBS_BOOL_FIELDS: tuple[str, ...] = ("observabilityEnabled", "sensitiveLoggingEnabled")


def privacy_safe_observability(raw: Any) -> dict[str, Any]:
    """Whitelist-extract ObservabilityConfig booleans. `privacy_review_required` is True when prompt/response (sensitive) logging is on."""
    cfg = as_dict(raw)
    present = {k for k in _OBS_BOOL_FIELDS if isinstance(cfg.get(k), bool)}
    enabled = cfg.get("observabilityEnabled") is True
    sensitive = cfg.get("sensitiveLoggingEnabled") is True
    return {
        "configured": bool(present),
        "observability_enabled": enabled,
        "sensitive_logging_enabled": sensitive,
        "privacy_review_required": sensitive,
    }


def _de_list(
    url: str,
    list_key: str,
    project_id: str,
    token: str,
    collector_name: str,
    resource_id: str,
    collector_errors: list[dict[str, str]],
) -> list[dict[str, Any]]:
    try:
        return gcp_get_paginated(
            url,
            token,
            list_key=list_key,
            params={"pageSize": 50},
            quota_project_id=project_id,
        )
    except GcpRestError as exc:
        if exc.status_code in (400, 404):
            return []
        record_collector_error(collector_errors, collector_name, resource_id, exc)
        return []
    except Exception as exc:
        record_collector_error(collector_errors, collector_name, resource_id, exc)
        return []


def collect_discovery_engine(
    cfg: Any,
    token: str,
    *,
    locations: tuple[str, ...] = DEFAULT_DISCOVERY_LOCATIONS,
    data_access_logging_enabled: dict[str, bool] | None = None,
) -> dict[str, Any]:
    """Collect Discovery Engine data stores, engines, assistants, and agents."""
    project_ids = parse_project_ids(cfg)
    collector_errors: list[dict[str, str]] = []

    data_stores: list[dict[str, Any]] = []
    engines: list[dict[str, Any]] = []
    assistants: list[dict[str, Any]] = []
    agents: list[dict[str, Any]] = []

    observability_on = bool(
        (data_access_logging_enabled or {}).get("discoveryengine.googleapis.com", False)
    )
    observability: list[dict[str, Any]] = []

    for pid in project_ids:
        for loc in locations:
            base_v1 = (
                f"https://discoveryengine.googleapis.com/v1/projects/{pid}/"
                f"locations/{loc}/collections/default_collection"
            )
            base_v1alpha = (
                f"https://discoveryengine.googleapis.com/v1alpha/projects/{pid}/"
                f"locations/{loc}/collections/default_collection"
            )

            # 1. Data Stores
            for ds in _de_list(
                f"{base_v1}/dataStores",
                "dataStores",
                pid,
                token,
                "gcp.discovery_engine.dataStores",
                f"projects/{pid}/locations/{loc}",
                collector_errors,
            ):
                data_stores.append(
                    {
                        "id": str(ds.get("name") or ""),
                        "name": str(ds.get("displayName") or str(ds.get("name") or "").rsplit("/", 1)[-1]),
                        "project_id": pid,
                        "location": loc,
                        "industry_vertical": str(ds.get("industryVertical") or ""),
                        "solution_types": ds.get("solutionTypes") or [],
                        "content_config": str(ds.get("contentConfig") or ""),
                        "create_time": str(ds.get("createTime") or ""),
                    }
                )

            # 2. Engines (Apps)
            raw_engines = _de_list(
                f"{base_v1}/engines",
                "engines",
                pid,
                token,
                "gcp.discovery_engine.engines",
                f"projects/{pid}/locations/{loc}",
                collector_errors,
            )
            for eng in raw_engines:
                eng_full_name = str(eng.get("name") or "")
                eng_id = eng_full_name.rsplit("/", 1)[-1] if eng_full_name else ""
                obs_cfg = as_dict(eng.get("observabilityConfig"))
                if obs_cfg.get("observabilityEnabled") is True:
                    observability_on = True
                eng_obs = privacy_safe_observability(obs_cfg)
                observability.append({"resource": eng_full_name, "kind": "engine", "name": str(eng.get("displayName") or eng_id), "project_id": pid, "location": loc, **eng_obs})

                engines.append(
                    {
                        "id": eng_full_name,
                        "engine_id": eng_id,
                        "name": str(eng.get("displayName") or eng_id),
                        "project_id": pid,
                        "location": loc,
                        "solution_type": str(eng.get("solutionType") or ""),
                        "industry_vertical": str(eng.get("industryVertical") or ""),
                        "data_store_ids": eng.get("dataStoreIds") or [],
                        "observability_enabled": bool(obs_cfg.get("observabilityEnabled", False)),
                        "observability": eng_obs,
                        "create_time": str(eng.get("createTime") or ""),
                    }
                )

                if not eng_id:
                    continue

                # 3. Assistants (v1alpha)
                assistant_ids: list[str] = ["default_assistant"]
                raw_assistants = _de_list(
                    f"{base_v1alpha}/engines/{eng_id}/assistants",
                    "assistants",
                    pid,
                    token,
                    "gcp.discovery_engine.assistants",
                    eng_full_name,
                    collector_errors,
                )
                for asst in raw_assistants:
                    asst_name = str(asst.get("name") or "")
                    asst_id = asst_name.rsplit("/", 1)[-1] if asst_name else ""
                    if asst_id and asst_id not in assistant_ids:
                        assistant_ids.append(asst_id)
                    asst_obs = as_dict(asst.get("observabilityConfig"))
                    if asst_obs.get("observabilityEnabled") is True:
                        observability_on = True
                    asst_obs_safe = privacy_safe_observability(asst_obs)
                    observability.append({"resource": asst_name, "kind": "assistant", "name": str(asst.get("displayName") or asst_id), "project_id": pid, "location": loc, **asst_obs_safe})
                    assistants.append(
                        {
                            "id": asst_name,
                            "assistant_id": asst_id,
                            "name": str(asst.get("displayName") or asst_id),
                            "engine_id": eng_id,
                            "project_id": pid,
                            "location": loc,
                            "enabled_tools": asst.get("enabledTools") or {},
                            "observability_enabled": bool(asst_obs.get("observabilityEnabled", False)),
                            "observability": asst_obs_safe,
                        }
                    )

                # 4. Agents under each assistant (v1alpha)
                for asst_id in assistant_ids:
                    raw_agents = _de_list(
                        f"{base_v1alpha}/engines/{eng_id}/assistants/{asst_id}/agents",
                        "agents",
                        pid,
                        token,
                        "gcp.discovery_engine.agents",
                        f"{eng_full_name}/assistants/{asst_id}",
                        collector_errors,
                    )
                    for ag in raw_agents:
                        ag_name = str(ag.get("name") or "")
                        agents.append(
                            {
                                "id": ag_name,
                                "name": str(ag.get("displayName") or ag_name.rsplit("/", 1)[-1]),
                                "description": str(ag.get("description") or ""),
                                "engine_id": eng_id,
                                "assistant_id": asst_id,
                                "project_id": pid,
                                "location": loc,
                                "state": str(ag.get("state") or ""),
                                "create_time": str(ag.get("createTime") or ""),
                            }
                        )

    return {
        "engines": engines,
        "assistants": assistants,
        "agents": agents,
        "data_stores": data_stores,
        "usage_audit_logging_enabled": observability_on,
        "observability": observability,
        "privacy_review_resources": sorted({o["name"] for o in observability if o["privacy_review_required"]}),
        "collector_errors": collector_errors,
    }
