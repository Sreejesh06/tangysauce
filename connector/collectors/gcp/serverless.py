"""
GCP Serverless (Cloud Run v2, Cloud Functions v2) & Artifact Registry Collector
(`connector/collectors/gcp/serverless.py`).

Inspects:
- Cloud Run services (`run.googleapis.com/v2`) & Cloud Functions (`cloudfunctions.googleapis.com/v2`):
  service account (`is_default_compute_sa`), `allUsers`/`allAuthenticatedUsers` IAM invoker,
  ingress/VPC egress, secret-ref vs inline secret env vars, AI env hints, Cloud Trace env, labels.
- Artifact Registry (`artifactregistry.googleapis.com/v1`):
  repositories, Docker images, Python packages, and ML-package hints.
"""

from __future__ import annotations

import re
from typing import Any

from collectors.gcp.artifact_analysis import canonical_image_uri, normalize_image_uri
from collectors.gcp.auth import (
    GcpRestError,
    as_dict,
    extract_project_regions,
    gcp_get_json,
    gcp_get_paginated,
    parse_project_ids,
    record_collector_error,
)
from registry import AI_ENV_HINT_PATTERN, AI_PACKAGE_HINTS, SECRET_ENV_NAME_PATTERN

GCP_AI_ENV_HINT_RE = re.compile(
    r"(GOOGLE_GENAI|VERTEX_AI|VERTEXAI|GEMINI|GENAI_USE_VERTEXAI|GROQ_API_KEY|GROQ_URL|OPENAI|ANTHROPIC|LANGCHAIN)",
    re.IGNORECASE,
)
GCP_ML_IMAGE_HINTS: tuple[str, ...] = tuple(
    dict.fromkeys(
        (
            *AI_PACKAGE_HINTS,
            "google-genai",
            "google-cloud-aiplatform",
            "vertexai",
            "gemini",
            "pytorch",
            "huggingface",
            "sentence-transformers",
        )
    )
)
PUBLIC_INVOKER_MEMBERS: frozenset[str] = frozenset({"allUsers", "allAuthenticatedUsers"})


def _is_default_compute_sa(sa_email: str) -> bool:
    clean = str(sa_email or "").strip().lower()
    return (not clean) or clean.endswith("-compute@developer.gserviceaccount.com")


def _normalize_labels(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    return {str(k): str(v) for k, v in raw.items() if str(k).strip()}


def _list_with_wildcard_fallback(
    wildcard_url: str,
    regional_url_tmpl: str,
    list_key: str,
    project_id: str,
    regions: list[str],
    token: str,
    collector_name: str,
    collector_errors: list[dict[str, str]],
) -> list[dict[str, Any]]:
    try:
        return gcp_get_paginated(wildcard_url, token, list_key=list_key, params={"pageSize": 100})
    except GcpRestError as exc:
        if exc.status_code not in (400, 404):
            record_collector_error(collector_errors, collector_name, f"projects/{project_id}", exc)
            return []
    except Exception as exc:
        record_collector_error(collector_errors, collector_name, f"projects/{project_id}", exc)
        return []

    items: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for loc in regions:
        url = regional_url_tmpl.format(project_id=project_id, location=loc)
        try:
            rows = gcp_get_paginated(url, token, list_key=list_key, params={"pageSize": 100})
        except GcpRestError as exc:
            if exc.status_code in (400, 404):
                continue
            record_collector_error(
                collector_errors,
                collector_name,
                f"projects/{project_id}/locations/{loc}",
                exc,
            )
            continue
        except Exception as exc:
            record_collector_error(
                collector_errors,
                collector_name,
                f"projects/{project_id}/locations/{loc}",
                exc,
            )
            continue
        for row in rows:
            rid = str(row.get("name") or "")
            if rid and rid in seen_ids:
                continue
            if rid:
                seen_ids.add(rid)
            items.append(row)
    return items


def _check_public_invoker(
    iam_url: str,
    token: str,
    collector_name: str,
    resource_id: str,
    collector_errors: list[dict[str, str]],
) -> tuple[bool, list[str]]:
    try:
        policy = gcp_get_json(iam_url, token)
    except Exception as exc:
        record_collector_error(collector_errors, collector_name, resource_id, exc)
        return False, []

    public_members: list[str] = []
    for binding in policy.get("bindings") or []:
        if not isinstance(binding, dict):
            continue
        role = str(binding.get("role") or "")
        if role and "invoker" not in role.lower() and role not in ("roles/owner", "roles/editor"):
            continue
        for member in binding.get("members") or []:
            m_str = str(member).strip()
            if m_str in PUBLIC_INVOKER_MEMBERS and m_str not in public_members:
                public_members.append(m_str)
    return bool(public_members), public_members


def _analyze_env_entries(
    plain_env: dict[str, str],
    secret_ref_names: list[str],
) -> dict[str, Any]:
    all_names: list[str] = []
    inline_secrets: list[str] = []
    ai_hints: list[str] = []
    has_cloud_trace_env = False
    trace_disabled = False

    for name, val in plain_env.items():
        clean_name = str(name or "").strip()
        if not clean_name:
            continue
        all_names.append(clean_name)
        val_str = str(val or "")

        if clean_name not in secret_ref_names and SECRET_ENV_NAME_PATTERN.search(clean_name):
            inline_secrets.append(clean_name)

        if (
            AI_ENV_HINT_PATTERN.search(clean_name)
            or GCP_AI_ENV_HINT_RE.search(clean_name)
            or AI_ENV_HINT_PATTERN.search(val_str)
            or GCP_AI_ENV_HINT_RE.search(val_str)
        ):
            ai_hints.append(clean_name)

        upper_name = clean_name.upper()
        if upper_name == "DISABLE_CLOUD_TRACE" and val_str.strip().lower() in ("1", "true", "yes"):
            trace_disabled = True
        if (
            "OTEL_" in upper_name
            or "CLOUD_TRACE" in upper_name
            or upper_name == "GOOGLE_CLOUD_PROJECT"
        ):
            has_cloud_trace_env = True

    for sec_name in secret_ref_names:
        clean_sec = str(sec_name or "").strip()
        if not clean_sec:
            continue
        if clean_sec not in all_names:
            all_names.append(clean_sec)
        if AI_ENV_HINT_PATTERN.search(clean_sec) or GCP_AI_ENV_HINT_RE.search(clean_sec):
            if clean_sec not in ai_hints:
                ai_hints.append(clean_sec)

    return {
        "env_var_names": sorted(set(all_names)),
        "secret_ref_env_names": sorted(set(secret_ref_names)),
        "inline_secret_env_names": sorted(set(inline_secrets)),
        "ai_env_hints": sorted(set(ai_hints)),
        "has_cloud_trace_env": has_cloud_trace_env and not trace_disabled,
    }


def _extract_location_from_name(full_name: str) -> str:
    parts = str(full_name or "").split("/")
    for idx, part in enumerate(parts):
        if part == "locations" and idx + 1 < len(parts):
            return parts[idx + 1]
    return ""


def _collect_cloud_run_services(
    project_id: str,
    regions: list[str],
    token: str,
    collector_errors: list[dict[str, str]],
) -> list[dict[str, Any]]:
    raw_services = _list_with_wildcard_fallback(
        f"https://run.googleapis.com/v2/projects/{project_id}/locations/-/services",
        "https://run.googleapis.com/v2/projects/{project_id}/locations/{location}/services",
        "services",
        project_id,
        regions,
        token,
        "gcp.serverless.cloud_run",
        collector_errors,
    )

    services: list[dict[str, Any]] = []
    for svc in raw_services:
        full_name = str(svc.get("name") or "")
        short_name = full_name.rsplit("/", 1)[-1] if full_name else ""
        loc = _extract_location_from_name(full_name)
        template = as_dict(svc.get("template"))
        sa_email = str(template.get("serviceAccount") or "")
        vpc_access = as_dict(template.get("vpcAccess"))

        plain_env: dict[str, str] = {}
        secret_refs: list[str] = []
        images: list[str] = []
        for container in template.get("containers") or []:
            if not isinstance(container, dict):
                continue
            img = str(container.get("image") or "").strip()
            if img:
                images.append(img)
            for env_item in container.get("env") or []:
                if not isinstance(env_item, dict):
                    continue
                ename = str(env_item.get("name") or "").strip()
                if not ename:
                    continue
                val_src = as_dict(env_item.get("valueSource"))
                if val_src.get("secretKeyRef"):
                    secret_refs.append(ename)
                else:
                    plain_env[ename] = str(env_item.get("value") or "")

        env_info = _analyze_env_entries(plain_env, secret_refs)
        allow_unauth, public_members = _check_public_invoker(
            f"https://run.googleapis.com/v2/{full_name}:getIamPolicy",
            token,
            "gcp.serverless.cloud_run.iam",
            full_name,
            collector_errors,
        )

        services.append(
            {
                "id": full_name,
                "name": short_name,
                "project_id": project_id,
                "location": loc,
                "uri": str(svc.get("uri") or ""),
                "service_account": sa_email,
                "is_default_compute_sa": _is_default_compute_sa(sa_email),
                "allow_unauthenticated": allow_unauth,
                "public_invokers": public_members,
                "ingress": str(svc.get("ingress") or ""),
                "vpc_egress": str(vpc_access.get("egress") or ""),
                "vpc_connector": str(vpc_access.get("connector") or ""),
                "vpc_subnetworks": sorted({str(ni.get("subnetwork") or "").rsplit("/", 1)[-1] for ni in (vpc_access.get("networkInterfaces") or []) if isinstance(ni, dict) and ni.get("subnetwork")}),
                "container_images": images,
                "canonical_images": [canonical_image_uri(img) for img in images],
                "labels": _normalize_labels(svc.get("labels")),
                "create_time": str(svc.get("createTime") or ""),
                "update_time": str(svc.get("updateTime") or ""),
                **env_info,
            }
        )
    return services


def _collect_cloud_functions(
    project_id: str,
    regions: list[str],
    token: str,
    collector_errors: list[dict[str, str]],
) -> list[dict[str, Any]]:
    raw_funcs = _list_with_wildcard_fallback(
        f"https://cloudfunctions.googleapis.com/v2/projects/{project_id}/locations/-/functions",
        "https://cloudfunctions.googleapis.com/v2/projects/{project_id}/locations/{location}/functions",
        "functions",
        project_id,
        regions,
        token,
        "gcp.serverless.cloud_functions",
        collector_errors,
    )

    functions: list[dict[str, Any]] = []
    for fn in raw_funcs:
        full_name = str(fn.get("name") or "")
        short_name = full_name.rsplit("/", 1)[-1] if full_name else ""
        loc = _extract_location_from_name(full_name)
        svc_cfg = as_dict(fn.get("serviceConfig"))
        build_cfg = as_dict(fn.get("buildConfig"))

        sa_email = str(svc_cfg.get("serviceAccountEmail") or "")
        raw_env = svc_cfg.get("environmentVariables")
        plain_env = {str(k): str(v) for k, v in raw_env.items()} if isinstance(raw_env, dict) else {}
        secret_refs = [
            str(s.get("key") or "")
            for s in (svc_cfg.get("secretEnvironmentVariables") or [])
            if isinstance(s, dict) and s.get("key")
        ]
        env_info = _analyze_env_entries(plain_env, secret_refs)

        allow_unauth, public_members = _check_public_invoker(
            f"https://cloudfunctions.googleapis.com/v2/{full_name}:getIamPolicy",
            token,
            "gcp.serverless.cloud_functions.iam",
            full_name,
            collector_errors,
        )
        run_service_name = str(svc_cfg.get("service") or "")
        if not allow_unauth and run_service_name:
            run_unauth, run_members = _check_public_invoker(
                f"https://run.googleapis.com/v2/{run_service_name}:getIamPolicy",
                token,
                "gcp.serverless.cloud_functions.run_iam",
                run_service_name,
                collector_errors,
            )
            if run_unauth:
                allow_unauth = True
                public_members = sorted(set(public_members + run_members))

        image_uri = str(build_cfg.get("dockerRepository") or "")
        functions.append(
            {
                "id": full_name,
                "name": short_name,
                "project_id": project_id,
                "location": loc,
                "environment": str(fn.get("environment") or "GEN_2"),
                "runtime": str(build_cfg.get("runtime") or ""),
                "entry_point": str(build_cfg.get("entryPoint") or ""),
                "uri": str(svc_cfg.get("uri") or fn.get("url") or ""),
                "service_account": sa_email,
                "is_default_compute_sa": _is_default_compute_sa(sa_email),
                "allow_unauthenticated": allow_unauth,
                "public_invokers": public_members,
                "ingress": str(svc_cfg.get("ingressSettings") or ""),
                "vpc_egress": str(svc_cfg.get("vpcConnectorEgressSettings") or ""),
                "container_images": [image_uri] if image_uri else [],
                "canonical_images": [canonical_image_uri(image_uri)] if image_uri else [],
                "labels": _normalize_labels(fn.get("labels")),
                "update_time": str(fn.get("updateTime") or ""),
                **env_info,
            }
        )
    return functions


def _match_ml_hints(text: str) -> list[str]:
    low = str(text or "").lower()
    return [hint for hint in GCP_ML_IMAGE_HINTS if hint in low]


def _collect_artifact_registries(
    project_id: str,
    regions: list[str],
    token: str,
    collector_errors: list[dict[str, str]],
) -> list[dict[str, Any]]:
    repos = _list_with_wildcard_fallback(
        f"https://artifactregistry.googleapis.com/v1/projects/{project_id}/locations/-/repositories",
        "https://artifactregistry.googleapis.com/v1/projects/{project_id}/locations/{location}/repositories",
        "repositories",
        project_id,
        regions,
        token,
        "gcp.serverless.artifact_registry",
        collector_errors,
    )

    results: list[dict[str, Any]] = []
    for repo in repos:
        repo_name = str(repo.get("name") or "")
        short_name = repo_name.rsplit("/", 1)[-1] if repo_name else ""
        loc = _extract_location_from_name(repo_name)
        fmt = str(repo.get("format") or "").upper()
        observed_images: list[dict[str, Any]] = []
        hints: set[str] = set(_match_ml_hints(short_name))

        if fmt == "DOCKER" and repo_name:
            img_url = f"https://artifactregistry.googleapis.com/v1/{repo_name}/dockerImages"
            try:
                raw_imgs = gcp_get_paginated(img_url, token, list_key="dockerImages", params={"pageSize": 100})
                for img in raw_imgs:
                    uri = str(img.get("uri") or "")
                    tags = [str(t) for t in (img.get("tags") or [])]
                    img_hints = _match_ml_hints(f"{uri} {' '.join(tags)}")
                    hints.update(img_hints)
                    observed_images.append(
                        {
                            "name": str(img.get("name") or ""),
                            "uri": uri,
                            "tags": tags,
                            "image_size_bytes": int(img.get("imageSizeBytes") or 0),
                            "upload_time": str(img.get("uploadTime") or ""),
                            "ai_hints": img_hints,
                        }
                    )
            except Exception as exc:
                record_collector_error(
                    collector_errors,
                    "gcp.serverless.artifact_registry.images",
                    repo_name,
                    exc,
                )
        elif repo_name:
            pkg_url = f"https://artifactregistry.googleapis.com/v1/{repo_name}/packages"
            try:
                raw_pkgs = gcp_get_paginated(pkg_url, token, list_key="packages", params={"pageSize": 100})
                for pkg in raw_pkgs:
                    pkg_name = str(pkg.get("displayName") or str(pkg.get("name") or "").rsplit("/", 1)[-1])
                    pkg_hints = _match_ml_hints(pkg_name)
                    hints.update(pkg_hints)
                    observed_images.append(
                        {
                            "name": str(pkg.get("name") or ""),
                            "uri": pkg_name,
                            "tags": [],
                            "ai_hints": pkg_hints,
                        }
                    )
            except Exception as exc:
                record_collector_error(
                    collector_errors,
                    "gcp.serverless.artifact_registry.packages",
                    repo_name,
                    exc,
                )

        results.append(
            {
                "id": repo_name,
                "name": short_name,
                "project_id": project_id,
                "location": loc,
                "format": fmt,
                "labels": _normalize_labels(repo.get("labels")),
                "observed_images": observed_images,
                "ai_package_hints": sorted(hints),
                "vulnerability_note": (
                    "Image URIs and tags inspected via Artifact Registry API; "
                    "deep layer SBOM/CVE scanning requires Artifact Analysis (Container Analysis API)."
                ),
            }
        )
    return results


def match_image_vulnerabilities(
    container_images: list[str],
    artifact_analysis: dict[str, Any] | None,
) -> dict[str, Any] | None:
    """Match Cloud Run / Function container URIs to Artifact Analysis image summaries."""
    if not container_images or not isinstance(artifact_analysis, dict):
        return None
    images_map = artifact_analysis.get("images")
    if not isinstance(images_map, dict) or not images_map:
        return None

    by_norm: dict[str, dict[str, Any]] = {}
    by_canonical: dict[str, dict[str, Any]] = {}
    for raw_key, summary in images_map.items():
        if not isinstance(summary, dict):
            continue
        norm = normalize_image_uri(str(summary.get("uri") or raw_key))
        can = str(summary.get("canonical_uri") or canonical_image_uri(norm))
        if norm:
            by_norm[norm] = summary
        if can and can not in by_canonical:
            by_canonical[can] = summary

    for raw_img in container_images:
        norm_img = normalize_image_uri(raw_img)
        if norm_img in by_norm:
            return by_norm[norm_img]
        can_img = canonical_image_uri(raw_img)
        if can_img in by_canonical:
            return by_canonical[can_img]
    return None


def collect_serverless(
    cfg: Any,
    token: str,
    *,
    regions: list[str] | None = None,
    artifact_analysis: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Collect Cloud Run services, Cloud Functions v2, and Artifact Registry ML hints."""
    project_ids = parse_project_ids(cfg)
    target_regions = regions if regions is not None else extract_project_regions(cfg)
    collector_errors: list[dict[str, str]] = []

    cloud_run_services: list[dict[str, Any]] = []
    cloud_functions: list[dict[str, Any]] = []
    artifact_registries: list[dict[str, Any]] = []

    for pid in project_ids:
        cloud_run_services.extend(_collect_cloud_run_services(pid, target_regions, token, collector_errors))
        cloud_functions.extend(_collect_cloud_functions(pid, target_regions, token, collector_errors))
        artifact_registries.extend(_collect_artifact_registries(pid, target_regions, token, collector_errors))

    if artifact_analysis is not None:
        for item in (*cloud_run_services, *cloud_functions):
            matched = match_image_vulnerabilities(item.get("container_images") or [], artifact_analysis)
            if matched is not None:
                item["image_vulnerabilities"] = matched

    return {
        "cloud_run_services": cloud_run_services,
        "cloud_functions": cloud_functions,
        "artifact_registries": artifact_registries,
        "collector_errors": collector_errors,
    }
