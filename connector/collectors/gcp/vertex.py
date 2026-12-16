"""
GCP Vertex AI & Agent Engine Collector (`connector/collectors/gcp/vertex.py`).

Queries regional `aiplatform.googleapis.com` REST endpoints for:
- Models (`models.list`)
- Endpoints (`endpoints.list`) + `predictRequestResponseLoggingConfig` & deployed models
- Training pipelines, custom jobs, and batch prediction jobs
- Agent Engine (`reasoningEngines.list`)
"""

from __future__ import annotations

from typing import Any

from collectors.gcp.auth import (
    GcpRestError,
    as_dict,
    as_list,
    extract_project_regions,
    gcp_get_paginated,
    parse_project_ids,
    record_collector_error,
)

JOB_RESOURCE_SPECS: tuple[tuple[str, str, str], ...] = (
    ("trainingPipelines", "trainingPipelines", "training_pipeline"),
    ("customJobs", "customJobs", "custom_job"),
    ("batchPredictionJobs", "batchPredictionJobs", "batch_prediction_job"),
)


def _normalize_labels(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    return {str(k): str(v) for k, v in raw.items() if str(k).strip()}


def _list_vertex_collection(
    base_host: str,
    version: str,
    project_id: str,
    location: str,
    resource_path: str,
    list_key: str,
    token: str,
    collector_errors: list[dict[str, str]],
    *,
    ignore_unsupported: bool = False,
) -> list[dict[str, Any]]:
    url = (
        f"https://{base_host}/{version}/projects/{project_id}/"
        f"locations/{location}/{resource_path}"
    )
    try:
        return gcp_get_paginated(url, token, list_key=list_key, params={"pageSize": 100})
    except GcpRestError as exc:
        if exc.status_code == 404 or (ignore_unsupported and exc.status_code == 400):
            return []
        record_collector_error(
            collector_errors,
            f"gcp.vertex.{resource_path}",
            f"projects/{project_id}/locations/{location}",
            exc,
        )
        return []
    except Exception as exc:
        record_collector_error(
            collector_errors,
            f"gcp.vertex.{resource_path}",
            f"projects/{project_id}/locations/{location}",
            exc,
        )
        return []


def collect_vertex_ai(
    cfg: Any,
    token: str,
    *,
    regions: list[str] | None = None,
) -> dict[str, Any]:
    """Collect Vertex AI models, endpoints, deployments, jobs/pipelines, and reasoning engines."""
    project_ids = parse_project_ids(cfg)
    target_regions = regions if regions is not None else extract_project_regions(cfg)
    collector_errors: list[dict[str, str]] = []

    models: list[dict[str, Any]] = []
    endpoints: list[dict[str, Any]] = []
    deployments: list[dict[str, Any]] = []
    jobs_and_pipelines: list[dict[str, Any]] = []
    reasoning_engines: list[dict[str, Any]] = []

    for pid in project_ids:
        for loc in target_regions:
            host = f"{loc}-aiplatform.googleapis.com"

            # 1. Models
            for m in _list_vertex_collection(
                host, "v1", pid, loc, "models", "models", token, collector_errors
            ):
                container_spec = as_dict(m.get("containerSpec"))
                models.append(
                    {
                        "id": str(m.get("name") or ""),
                        "name": str(m.get("displayName") or str(m.get("name") or "").rsplit("/", 1)[-1]),
                        "project_id": pid,
                        "location": loc,
                        "version_id": str(m.get("versionId") or ""),
                        "container_image": str(container_spec.get("imageUri") or ""),
                        "labels": _normalize_labels(m.get("labels")),
                        "create_time": str(m.get("createTime") or ""),
                        "update_time": str(m.get("updateTime") or ""),
                    }
                )

            # 2. Endpoints + request-response logging check + deployed models
            for ep in _list_vertex_collection(
                host, "v1", pid, loc, "endpoints", "endpoints", token, collector_errors
            ):
                ep_id = str(ep.get("name") or "")
                ep_name = str(ep.get("displayName") or ep_id.rsplit("/", 1)[-1])
                ep_labels = _normalize_labels(ep.get("labels"))

                log_cfg = as_dict(ep.get("predictRequestResponseLoggingConfig"))
                logging_enabled = bool(log_cfg.get("enabled", False))
                bq_dest = as_dict(log_cfg.get("bigqueryDestination"))
                logging_dest = str(bq_dest.get("outputUri") or "")

                psc_cfg = as_dict(ep.get("privateServiceConnectConfig"))
                has_private_network = bool(ep.get("network")) or bool(psc_cfg.get("enablePrivateServiceConnect"))
                public_access = not has_private_network

                raw_deployed = as_list(ep.get("deployedModels"))
                deployed_summaries: list[dict[str, Any]] = []
                endpoint_sa = ""
                for dm in raw_deployed:
                    if not isinstance(dm, dict):
                        continue
                    dm_sa = str(dm.get("serviceAccount") or "")
                    if dm_sa and not endpoint_sa:
                        endpoint_sa = dm_sa
                    dm_entry = {
                        "id": str(dm.get("id") or ""),
                        "display_name": str(dm.get("displayName") or ""),
                        "model": str(dm.get("model") or ""),
                        "endpoint_id": ep_id,
                        "endpoint_name": ep_name,
                        "project_id": pid,
                        "location": loc,
                        "service_account": dm_sa,
                        "enable_access_logging": bool(dm.get("enableAccessLogging", False)),
                    }
                    deployed_summaries.append(dm_entry)
                    deployments.append(dm_entry)

                endpoints.append(
                    {
                        "id": ep_id,
                        "name": ep_name,
                        "project_id": pid,
                        "location": loc,
                        "request_response_logging_enabled": logging_enabled,
                        "logging_destination": logging_dest,
                        "public_access": public_access,
                        "service_account": endpoint_sa,
                        "labels": ep_labels,
                        "deployed_models": deployed_summaries,
                        "create_time": str(ep.get("createTime") or ""),
                        "update_time": str(ep.get("updateTime") or ""),
                    }
                )

            # 3. Training pipelines, custom jobs, batch prediction jobs
            for resource_path, list_key, job_kind in JOB_RESOURCE_SPECS:
                for job in _list_vertex_collection(
                    host, "v1", pid, loc, resource_path, list_key, token, collector_errors
                ):
                    job_spec = as_dict(job.get("jobSpec"))
                    jobs_and_pipelines.append(
                        {
                            "id": str(job.get("name") or ""),
                            "name": str(job.get("displayName") or str(job.get("name") or "").rsplit("/", 1)[-1]),
                            "job_type": job_kind,
                            "project_id": pid,
                            "location": loc,
                            "state": str(job.get("state") or ""),
                            "service_account": str(job_spec.get("serviceAccount") or job.get("serviceAccount") or ""),
                            "labels": _normalize_labels(job.get("labels")),
                            "create_time": str(job.get("createTime") or ""),
                        }
                    )

            # 4. Agent Engine (reasoningEngines.list)
            engines = _list_vertex_collection(
                host,
                "v1",
                pid,
                loc,
                "reasoningEngines",
                "reasoningEngines",
                token,
                collector_errors,
                ignore_unsupported=True,
            )
            if not engines:
                engines = _list_vertex_collection(
                    host,
                    "v1beta1",
                    pid,
                    loc,
                    "reasoningEngines",
                    "reasoningEngines",
                    token,
                    collector_errors,
                    ignore_unsupported=True,
                )
            for re_obj in engines:
                spec = as_dict(re_obj.get("spec"))
                reasoning_engines.append(
                    {
                        "id": str(re_obj.get("name") or ""),
                        "name": str(
                            re_obj.get("displayName")
                            or str(re_obj.get("name") or "").rsplit("/", 1)[-1]
                        ),
                        "project_id": pid,
                        "location": loc,
                        "service_account": str(spec.get("serviceAccount") or re_obj.get("serviceAccount") or ""),
                        "agent_framework": str(spec.get("agentFramework") or ""),
                        "labels": _normalize_labels(re_obj.get("labels")),
                        "create_time": str(re_obj.get("createTime") or ""),
                        "update_time": str(re_obj.get("updateTime") or ""),
                    }
                )

    return {
        "models": models,
        "endpoints": endpoints,
        "deployments": deployments,
        "jobs_and_pipelines": jobs_and_pipelines,
        "reasoning_engines": reasoning_engines,
        "collector_errors": collector_errors,
    }
