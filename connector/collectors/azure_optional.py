"""
Opt-In Higher-Privilege Azure Collectors (`connector/collectors/azure_optional.py`).

Each collector in this module is explicitly gated by an environment variable so
default `Reader`-only onboarding never fails or demands unnecessary privileges:
1. `CONNECTOR_ENABLE_GRAPH_IDENTITY=1`: Microsoft Entra ID & Entra Agent ID
   read-only inventory via Microsoft Graph (`servicePrincipals`, `applications`,
   `oauth2PermissionGrants`).
2. `CONNECTOR_ENABLE_ACR_SBOM=1`: Azure Container Registry OCI manifest & image
   config inspection via ACR OAuth2 exchange (`AcrPull` role) to detect ML
   packages (`torch`, `transformers`, `vllm`, `langchain`, `openai`, etc.).
3. `CONNECTOR_ENABLE_AKS_K8S=1`: Read-only Kubernetes API pod inspection for
   `nvidia.com/gpu` requests and ML container images on AKS clusters.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import time
from typing import Any

import httpx

from collectors.azure_rest import ARM_SCOPE, AzureRestError, arm_get_json, arm_get_paginated, get_bearer_token
from config import is_acr_sbom_enabled, is_aks_k8s_enabled, is_graph_identity_enabled
from registry import AI_PACKAGE_HINTS

GRAPH_SCOPE = "https://graph.microsoft.com/.default"
GRAPH_BASE = "https://graph.microsoft.com/v1.0"
GRAPH_BETA_BASE = "https://graph.microsoft.com/beta"

_AI_APP_KEYWORDS = (
    "openai",
    "chatgpt",
    "anthropic",
    "claude",
    "copilot",
    "foundry",
    "gemini",
    "vertex",
    "perplexity",
    "huggingface",
    "hugging face",
    "cursor",
    "windsurf",
    "lovable",
    "replit",
    "n8n",
    "agent",
    "aispm",
    "langchain",
    "groq",
)

_ML_IMAGE_AND_CONFIG_HINTS = tuple(
    sorted(
        {
            *AI_PACKAGE_HINTS,
            "torch",
            "pytorch",
            "tensorflow",
            "transformers",
            "vllm",
            "langchain",
            "langgraph",
            "crewai",
            "autogen",
            "openai",
            "anthropic",
            "azure-ai-projects",
            "azure-ai-inference",
            "google-genai",
            "groq",
            "mcp",
            "ollama",
            "huggingface",
        }
    )
)


def _record_opt_telemetry(
    telemetry_out: list[dict[str, Any]] | None,
    *,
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
            "stage": "control_plane",
            "collector": collector,
            "api_or_table": api_or_table,
            "api_version": api_version,
            "status": status,
            "duration_ms": round(max(0.0, (time.perf_counter() - start_ts) * 1000.0), 2),
            "row_count": int(row_count),
            "note": note[:240],
        }
    )


def collect_entra_identity_posture(
    cred: Any,
    tenant_id: str,
    telemetry_out: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Read Entra ID AI service principals, OAuth grants, and Agent IDs when opted in."""
    t0 = time.perf_counter()
    if not is_graph_identity_enabled():
        _record_opt_telemetry(
            telemetry_out,
            collector="entra_graph_identity",
            api_or_table="graph/servicePrincipals+oauth2PermissionGrants",
            api_version="v1.0",
            status="skipped",
            start_ts=t0,
            note="disabled_by_default (set CONNECTOR_ENABLE_GRAPH_IDENTITY=1)",
        )
        return {
            "status": "disabled_by_default",
            "env_var": "CONNECTOR_ENABLE_GRAPH_IDENTITY",
            "ai_service_principals": [],
            "ai_applications": [],
            "oauth_ai_grants": [],
            "agent_identities": [],
            "note": "Set CONNECTOR_ENABLE_GRAPH_IDENTITY=1 with Graph Application.Read.All / Directory.Read.All to inspect Entra AI apps and Agent IDs.",
        }

    graph_token = get_bearer_token(cred, GRAPH_SCOPE)
    if not graph_token:
        _record_opt_telemetry(
            telemetry_out,
            collector="entra_graph_identity",
            api_or_table="graph/servicePrincipals+oauth2PermissionGrants",
            api_version="v1.0",
            status="skipped",
            start_ts=t0,
            note="rbac_required: could not acquire graph.microsoft.com token",
        )
        return {
            "status": "rbac_required",
            "env_var": "CONNECTOR_ENABLE_GRAPH_IDENTITY",
            "ai_service_principals": [],
            "ai_applications": [],
            "oauth_ai_grants": [],
            "agent_identities": [],
            "note": "Could not acquire Microsoft Graph token for tenant.",
        }

    ai_sps: list[dict[str, Any]] = []
    ai_apps: list[dict[str, Any]] = []
    oauth_grants: list[dict[str, Any]] = []
    agent_identities: list[dict[str, Any]] = []
    sp_by_id: dict[str, str] = {}
    rbac_denied = False

    try:
        sp_url = (
            f"{GRAPH_BASE}/servicePrincipals"
            "?$select=id,appId,displayName,servicePrincipalType,accountEnabled,tags,createdDateTime&$top=100"
        )
        for sp in arm_get_paginated(sp_url, graph_token, max_pages=3):
            sp_id = str(sp.get("id") or "")
            disp = str(sp.get("displayName") or "")
            sp_type = str(sp.get("servicePrincipalType") or "")
            tags = [str(t) for t in (sp.get("tags") or [])]
            if sp_id:
                sp_by_id[sp_id] = disp
            haystack = f"{disp} {sp_type} {' '.join(tags)}".lower()
            is_agent_sp = "agent" in sp_type.lower() or any("agent" in t.lower() for t in tags)
            is_ai_sp = is_agent_sp or any(k in haystack for k in _AI_APP_KEYWORDS)
            if is_ai_sp:
                rec = {
                    "id": sp_id,
                    "app_id": str(sp.get("appId") or ""),
                    "display_name": disp,
                    "service_principal_type": sp_type,
                    "account_enabled": bool(sp.get("accountEnabled", True)),
                    "tags": tags,
                    "created_at": str(sp.get("createdDateTime") or ""),
                }
                ai_sps.append(rec)
                if is_agent_sp:
                    agent_identities.append(rec)
    except AzureRestError as exc:
        if exc.status_code in (401, 403):
            rbac_denied = True
        else:
            _record_opt_telemetry(
                telemetry_out,
                collector="entra_graph_identity",
                api_or_table="graph/servicePrincipals",
                api_version="v1.0",
                status="empty",
                start_ts=t0,
                note=str(exc),
            )

    if not rbac_denied:
        try:
            apps_url = (
                f"{GRAPH_BASE}/applications"
                "?$select=id,appId,displayName,createdDateTime,signInAudience,passwordCredentials&$top=100"
            )
            for app in arm_get_paginated(apps_url, graph_token, max_pages=2):
                disp = str(app.get("displayName") or "")
                if any(k in disp.lower() for k in _AI_APP_KEYWORDS):
                    creds = app.get("passwordCredentials") or []
                    ai_apps.append(
                        {
                            "id": str(app.get("id") or ""),
                            "app_id": str(app.get("appId") or ""),
                            "display_name": disp,
                            "sign_in_audience": str(app.get("signInAudience") or ""),
                            "secret_count": len(creds) if isinstance(creds, list) else 0,
                            "created_at": str(app.get("createdDateTime") or ""),
                        }
                    )
        except AzureRestError as exc:
            if exc.status_code in (401, 403):
                rbac_denied = True

    if not rbac_denied:
        try:
            grants_url = f"{GRAPH_BASE}/oauth2PermissionGrants?$top=100"
            for gr in arm_get_paginated(grants_url, graph_token, max_pages=2):
                client_sp_id = str(gr.get("clientId") or "")
                client_name = sp_by_id.get(client_sp_id, "")
                scope_str = str(gr.get("scope") or "")
                if any(k in f"{client_name} {scope_str}".lower() for k in _AI_APP_KEYWORDS):
                    oauth_grants.append(
                        {
                            "id": str(gr.get("id") or ""),
                            "client_sp_id": client_sp_id,
                            "client_name": client_name or client_sp_id,
                            "consent_type": str(gr.get("consentType") or ""),
                            "scope": scope_str,
                        }
                    )
        except AzureRestError:
            pass

        # Best-effort Entra Agent Identity Blueprints (Graph beta)
        try:
            bp_url = f"{GRAPH_BETA_BASE}/servicePrincipals/microsoft.graph.agentIdentity?$top=50"
            for ag in arm_get_paginated(bp_url, graph_token, max_pages=1):
                ag_id = str(ag.get("id") or "")
                if ag_id and not any(a["id"] == ag_id for a in agent_identities):
                    agent_identities.append(
                        {
                            "id": ag_id,
                            "app_id": str(ag.get("appId") or ""),
                            "display_name": str(ag.get("displayName") or ag_id),
                            "service_principal_type": "AgentIdentity",
                            "account_enabled": bool(ag.get("accountEnabled", True)),
                            "tags": list(ag.get("tags") or []),
                            "created_at": str(ag.get("createdDateTime") or ""),
                        }
                    )
        except AzureRestError:
            pass

    if rbac_denied:
        _record_opt_telemetry(
            telemetry_out,
            collector="entra_graph_identity",
            api_or_table="graph/servicePrincipals+oauth2PermissionGrants",
            api_version="v1.0",
            status="skipped",
            start_ts=t0,
            note="rbac_required: grant Graph Application.Read.All and Directory.Read.All",
        )
        return {
            "status": "rbac_required",
            "env_var": "CONNECTOR_ENABLE_GRAPH_IDENTITY",
            "tenant_id": tenant_id,
            "ai_service_principals": [],
            "ai_applications": [],
            "oauth_ai_grants": [],
            "agent_identities": [],
            "note": "Microsoft Graph returned 401/403; grant Application.Read.All (and DelegatedPermissionGrant.Read.All) to enable Entra AI app discovery.",
        }

    total = len(ai_sps) + len(ai_apps) + len(oauth_grants) + len(agent_identities)
    _record_opt_telemetry(
        telemetry_out,
        collector="entra_graph_identity",
        api_or_table="graph/servicePrincipals+oauth2PermissionGrants",
        api_version="v1.0",
        status="ok" if total else "empty",
        start_ts=t0,
        row_count=total,
        note=f"sps={len(ai_sps)}, apps={len(ai_apps)}, grants={len(oauth_grants)}, agent_ids={len(agent_identities)}",
    )
    return {
        "status": "collected",
        "env_var": "CONNECTOR_ENABLE_GRAPH_IDENTITY",
        "tenant_id": tenant_id,
        "ai_service_principals": ai_sps[:100],
        "ai_applications": ai_apps[:100],
        "oauth_ai_grants": oauth_grants[:100],
        "agent_identities": agent_identities[:100],
        "note": f"Collected {len(ai_sps)} AI service principals, {len(ai_apps)} AI app registrations, {len(oauth_grants)} OAuth AI grants, {len(agent_identities)} Entra Agent IDs.",
    }


def _exchange_acr_refresh_token(login_server: str, tenant_id: str, arm_token: str, client: httpx.Client) -> str | None:
    """Exchange an Entra ARM access token for an ACR OAuth2 refresh token."""
    resp = client.post(
        f"https://{login_server}/oauth2/exchange",
        data={
            "grant_type": "access_token",
            "service": login_server,
            "tenant": tenant_id,
            "access_token": arm_token,
        },
        headers={"Accept": "application/json"},
    )
    if resp.status_code != 200:
        return None
    try:
        return str(resp.json().get("refresh_token") or "").strip() or None
    except ValueError:
        return None


def _get_acr_scoped_token(login_server: str, refresh_token: str, scope: str, client: httpx.Client) -> str | None:
    resp = client.post(
        f"https://{login_server}/oauth2/token",
        data={
            "grant_type": "refresh_token",
            "service": login_server,
            "scope": scope,
            "refresh_token": refresh_token,
        },
        headers={"Accept": "application/json"},
    )
    if resp.status_code != 200:
        return None
    try:
        return str(resp.json().get("access_token") or "").strip() or None
    except ValueError:
        return None


def _scan_oci_config_for_ml(config_blob: dict[str, Any], repo_name: str) -> list[str]:
    """Scan OCI image config (env, labels, cmd, entrypoint, history) for ML/AI package hints."""
    parts: list[str] = [repo_name]
    cfg = config_blob.get("config") or {}
    if isinstance(cfg, dict):
        for env_entry in cfg.get("Env") or []:
            # Only inspect package/model hints, never log or return secret values
            key = str(env_entry).split("=", 1)[0]
            parts.append(key)
        labels = cfg.get("Labels") or {}
        if isinstance(labels, dict):
            parts.extend(f"{k}:{v}" for k, v in labels.items())
        for arr_key in ("Cmd", "Entrypoint"):
            val = cfg.get(arr_key)
            if isinstance(val, list):
                parts.extend(str(x) for x in val)
    for hist in config_blob.get("history") or []:
        if isinstance(hist, dict) and hist.get("created_by"):
            parts.append(str(hist["created_by"]))
    blob_text = " ".join(parts).lower()
    return sorted({h for h in _ML_IMAGE_AND_CONFIG_HINTS if h in blob_text})


def collect_acr_sbom_inspection(
    cred: Any,
    tenant_id: str,
    container_registries: list[dict[str, Any]],
    telemetry_out: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Inspect ACR repositories, image manifests, and OCI build history for ML frameworks when opted in."""
    t0 = time.perf_counter()
    if not is_acr_sbom_enabled():
        _record_opt_telemetry(
            telemetry_out,
            collector="acr_oci_sbom",
            api_or_table="acr/v2/_catalog+manifests+config",
            api_version="v2",
            status="skipped",
            start_ts=t0,
            note="disabled_by_default (set CONNECTOR_ENABLE_ACR_SBOM=1 with AcrPull role)",
        )
        return {
            "status": "disabled_by_default",
            "env_var": "CONNECTOR_ENABLE_ACR_SBOM",
            "registries_scanned": 0,
            "images_inspected": [],
            "ml_images_detected": [],
            "note": "Set CONNECTOR_ENABLE_ACR_SBOM=1 with AcrPull role to inspect ACR OCI image layers and history for ML frameworks.",
        }

    if not container_registries:
        _record_opt_telemetry(
            telemetry_out,
            collector="acr_oci_sbom",
            api_or_table="acr/v2/_catalog+manifests+config",
            api_version="v2",
            status="empty",
            start_ts=t0,
            note="no_container_registries",
        )
        return {
            "status": "empty",
            "env_var": "CONNECTOR_ENABLE_ACR_SBOM",
            "registries_scanned": 0,
            "images_inspected": [],
            "ml_images_detected": [],
            "note": "No Azure Container Registries discovered.",
        }

    arm_token = get_bearer_token(cred, ARM_SCOPE)
    if not arm_token:
        return {
            "status": "rbac_required",
            "env_var": "CONNECTOR_ENABLE_ACR_SBOM",
            "registries_scanned": 0,
            "images_inspected": [],
            "ml_images_detected": [],
            "note": "Could not acquire Entra token for ACR exchange.",
        }

    images_inspected: list[dict[str, Any]] = []
    ml_images: list[dict[str, Any]] = []
    rbac_denied = False
    scanned_regs = 0

    accept_manifest = (
        "application/vnd.docker.distribution.manifest.v2+json, "
        "application/vnd.oci.image.manifest.v1+json, "
        "application/vnd.oci.image.index.v1+json, "
        "application/vnd.docker.distribution.manifest.list.v2+json"
    )

    with httpx.Client(timeout=15.0) as client:
        for reg in container_registries:
            login_server = str(reg.get("login_server") or "").strip().lower()
            if not login_server:
                continue
            refresh_tok = _exchange_acr_refresh_token(login_server, tenant_id, arm_token, client)
            if not refresh_tok:
                rbac_denied = True
                continue
            cat_tok = _get_acr_scoped_token(login_server, refresh_tok, "registry:catalog:*", client)
            if not cat_tok:
                rbac_denied = True
                continue
            cat_resp = client.get(
                f"https://{login_server}/v2/_catalog?n=30",
                headers={"Authorization": f"Bearer {cat_tok}"},
            )
            if cat_resp.status_code in (401, 403):
                rbac_denied = True
                continue
            if cat_resp.status_code != 200:
                continue

            scanned_regs += 1
            repos = (cat_resp.json() or {}).get("repositories") or []
            reg_ml_hints: set[str] = set(reg.get("ai_package_hints") or [])

            for repo in repos[:20]:
                repo_tok = _get_acr_scoped_token(login_server, refresh_tok, f"repository:{repo}:pull", client)
                if not repo_tok:
                    continue
                tags_resp = client.get(
                    f"https://{login_server}/v2/{repo}/tags/list?n=5",
                    headers={"Authorization": f"Bearer {repo_tok}"},
                )
                tags = (tags_resp.json() or {}).get("tags") or [] if tags_resp.status_code == 200 else []
                tag = "latest" if "latest" in tags else (tags[-1] if tags else "")
                if not tag:
                    continue

                man_resp = client.get(
                    f"https://{login_server}/v2/{repo}/manifests/{tag}",
                    headers={"Authorization": f"Bearer {repo_tok}", "Accept": accept_manifest},
                )
                if man_resp.status_code != 200:
                    continue
                manifest = man_resp.json() or {}
                # Resolve multi-arch OCI index / manifest list to first linux/amd64 or first entry
                if manifest.get("manifests") and isinstance(manifest["manifests"], list):
                    chosen = next(
                        (
                            m
                            for m in manifest["manifests"]
                            if (m.get("platform") or {}).get("architecture") in ("amd64", "arm64")
                        ),
                        manifest["manifests"][0],
                    )
                    sub_digest = str(chosen.get("digest") or "")
                    if sub_digest:
                        sub_resp = client.get(
                            f"https://{login_server}/v2/{repo}/manifests/{sub_digest}",
                            headers={"Authorization": f"Bearer {repo_tok}", "Accept": accept_manifest},
                        )
                        if sub_resp.status_code == 200:
                            manifest = sub_resp.json() or {}

                cfg_digest = str((manifest.get("config") or {}).get("digest") or "")
                layers_count = len(manifest.get("layers") or [])
                detected_pkgs: list[str] = []
                if cfg_digest:
                    blob_resp = client.get(
                        f"https://{login_server}/v2/{repo}/blobs/{cfg_digest}",
                        headers={"Authorization": f"Bearer {repo_tok}"},
                        follow_redirects=True,
                    )
                    if blob_resp.status_code == 200:
                        try:
                            detected_pkgs = _scan_oci_config_for_ml(blob_resp.json() or {}, repo)
                        except ValueError:
                            detected_pkgs = []

                img_rec = {
                    "registry": login_server,
                    "repository": repo,
                    "tag": tag,
                    "image": f"{login_server}/{repo}:{tag}",
                    "layers_count": layers_count,
                    "ml_packages_detected": detected_pkgs,
                    "is_ml_image": bool(detected_pkgs),
                }
                images_inspected.append(img_rec)
                if detected_pkgs:
                    ml_images.append(img_rec)
                    reg_ml_hints.update(detected_pkgs)

            reg["ai_package_hints"] = sorted(reg_ml_hints)
            reg["oci_images_inspected"] = [i for i in images_inspected if i["registry"] == login_server]
            reg["sbom_note"] = (
                f"Inspected {len(reg['oci_images_inspected'])} ACR OCI image config/history blobs via AcrPull."
            )

    if rbac_denied and not images_inspected:
        _record_opt_telemetry(
            telemetry_out,
            collector="acr_oci_sbom",
            api_or_table="acr/v2/_catalog+manifests+config",
            api_version="v2",
            status="skipped",
            start_ts=t0,
            note="rbac_required: grant AcrPull role on target Azure Container Registry",
        )
        return {
            "status": "rbac_required",
            "env_var": "CONNECTOR_ENABLE_ACR_SBOM",
            "registries_scanned": 0,
            "images_inspected": [],
            "ml_images_detected": [],
            "note": "ACR OAuth2 / _catalog denied (grant AcrPull role on the container registry).",
        }

    _record_opt_telemetry(
        telemetry_out,
        collector="acr_oci_sbom",
        api_or_table="acr/v2/_catalog+manifests+config",
        api_version="v2",
        status="ok" if images_inspected else "empty",
        start_ts=t0,
        row_count=len(images_inspected),
        note=f"registries={scanned_regs}, ml_images={len(ml_images)}",
    )
    return {
        "status": "collected",
        "env_var": "CONNECTOR_ENABLE_ACR_SBOM",
        "registries_scanned": scanned_regs,
        "images_inspected": images_inspected[:100],
        "ml_images_detected": ml_images[:100],
        "note": f"Inspected {len(images_inspected)} OCI image(s) across {scanned_regs} ACR registry(ies); {len(ml_images)} contain ML/AI packages.",
    }


def collect_aks_gpu_workloads(
    aks_clusters: list[dict[str, Any]],
    telemetry_out: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Read Kubernetes pods via in-cluster/kubeconfig API for nvidia.com/gpu & ML images when opted in."""
    t0 = time.perf_counter()
    if not is_aks_k8s_enabled():
        _record_opt_telemetry(
            telemetry_out,
            collector="aks_k8s_gpu",
            api_or_table="k8s/api/v1/pods",
            api_version="v1",
            status="skipped",
            start_ts=t0,
            note="disabled_by_default (set CONNECTOR_ENABLE_AKS_K8S=1)",
        )
        return {
            "status": "disabled_by_default",
            "env_var": "CONNECTOR_ENABLE_AKS_K8S",
            "clusters_count": len(aks_clusters),
            "gpu_pods": [],
            "ml_pods": [],
            "note": "Set CONNECTOR_ENABLE_AKS_K8S=1 with read-only kubeconfig or in-cluster SA to discover AKS GPU and ML pods.",
        }

    if not aks_clusters and not os.getenv("KUBECONFIG", "").strip():
        _record_opt_telemetry(
            telemetry_out,
            collector="aks_k8s_gpu",
            api_or_table="k8s/api/v1/pods",
            api_version="v1",
            status="empty",
            start_ts=t0,
            note="not_deployed: no AKS clusters discovered",
        )
        return {
            "status": "not_deployed",
            "env_var": "CONNECTOR_ENABLE_AKS_K8S",
            "clusters_count": 0,
            "gpu_pods": [],
            "ml_pods": [],
            "note": "No AKS clusters deployed in subscription.",
        }

    # Check in-cluster service account token or KUBE_API_URL + KUBE_BEARER_TOKEN
    api_url = os.getenv("KUBE_API_URL", "").strip().rstrip("/")
    bearer = os.getenv("KUBE_BEARER_TOKEN", "").strip()
    ca_path = os.getenv("KUBE_CA_CERT", "").strip()
    sa_token_file = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
    if not api_url and sa_token_file.is_file() and os.getenv("KUBERNETES_SERVICE_HOST"):
        host = os.environ["KUBERNETES_SERVICE_HOST"]
        port = os.getenv("KUBERNETES_SERVICE_PORT", "443")
        api_url = f"https://{host}:{port}"
        bearer = sa_token_file.read_text(encoding="utf-8").strip()
        ca_candidate = Path("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
        if ca_candidate.is_file():
            ca_path = str(ca_candidate)

    if not (api_url and bearer):
        _record_opt_telemetry(
            telemetry_out,
            collector="aks_k8s_gpu",
            api_or_table="k8s/api/v1/pods",
            api_version="v1",
            status="skipped",
            start_ts=t0,
            note="kube_credentials_not_configured (set KUBE_API_URL + KUBE_BEARER_TOKEN or run in-cluster)",
        )
        return {
            "status": "rbac_required",
            "env_var": "CONNECTOR_ENABLE_AKS_K8S",
            "clusters_count": len(aks_clusters),
            "gpu_pods": [],
            "ml_pods": [],
            "note": "AKS cluster(s) found, but read-only Kubernetes API token (KUBE_API_URL / KUBE_BEARER_TOKEN) is not configured.",
        }

    gpu_pods: list[dict[str, Any]] = []
    ml_pods: list[dict[str, Any]] = []
    try:
        verify: bool | str = ca_path if ca_path else True
        with httpx.Client(timeout=12.0, verify=verify) as client:
            resp = client.get(
                f"{api_url}/api/v1/pods?limit=500",
                headers={"Authorization": f"Bearer {bearer}", "Accept": "application/json"},
            )
            if resp.status_code in (401, 403):
                raise AzureRestError("Kubernetes API denied pod listing", status_code=resp.status_code)
            resp.raise_for_status()
            pod_items = (resp.json() or {}).get("items") or []
    except Exception as exc:
        _record_opt_telemetry(
            telemetry_out,
            collector="aks_k8s_gpu",
            api_or_table="k8s/api/v1/pods",
            api_version="v1",
            status="skipped",
            start_ts=t0,
            note=str(exc),
        )
        return {
            "status": "rbac_required",
            "env_var": "CONNECTOR_ENABLE_AKS_K8S",
            "clusters_count": len(aks_clusters),
            "gpu_pods": [],
            "ml_pods": [],
            "note": f"Kubernetes API pod read unavailable: {str(exc)[:180]}",
        }

    for pod in pod_items:
        meta = pod.get("metadata") or {}
        spec = pod.get("spec") or {}
        ns = str(meta.get("namespace") or "default")
        pod_name = str(meta.get("name") or "")
        sa_name = str(spec.get("serviceAccountName") or "default")
        gpu_count = 0
        images: list[str] = []
        hints: set[str] = set()
        for c in spec.get("containers") or []:
            img = str(c.get("image") or "")
            if img:
                images.append(img)
                low_img = img.lower()
                for h in _ML_IMAGE_AND_CONFIG_HINTS:
                    if h in low_img:
                        hints.add(h)
            res = c.get("resources") or {}
            for bucket in ("requests", "limits"):
                b = res.get(bucket) or {}
                for k, v in b.items():
                    if "gpu" in str(k).lower():
                        try:
                            gpu_count = max(gpu_count, int(str(v)))
                        except ValueError:
                            gpu_count = max(gpu_count, 1)
        pod_rec = {
            "namespace": ns,
            "name": pod_name,
            "service_account": sa_name,
            "images": images,
            "gpu_requested": gpu_count,
            "ml_hints": sorted(hints),
        }
        if gpu_count > 0:
            gpu_pods.append(pod_rec)
        if gpu_count > 0 or hints:
            ml_pods.append(pod_rec)

    _record_opt_telemetry(
        telemetry_out,
        collector="aks_k8s_gpu",
        api_or_table="k8s/api/v1/pods",
        api_version="v1",
        status="ok" if ml_pods else "empty",
        start_ts=t0,
        row_count=len(ml_pods),
        note=f"gpu_pods={len(gpu_pods)}, ml_pods={len(ml_pods)}",
    )
    return {
        "status": "collected",
        "env_var": "CONNECTOR_ENABLE_AKS_K8S",
        "clusters_count": len(aks_clusters),
        "gpu_pods": gpu_pods[:100],
        "ml_pods": ml_pods[:100],
        "note": f"Scanned Kubernetes pods: {len(gpu_pods)} GPU pod(s), {len(ml_pods)} ML/AI pod(s).",
    }
