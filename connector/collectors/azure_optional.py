"""
Opt-in higher-privilege Azure collectors (`connector/collectors/azure_optional.py`).

Ported from the demo branch onto the shared REST layer (`collectors.azure_rest`).
Each collector is gated by an environment flag that defaults OFF, so Reader-only
onboarding never fails or asks for more privilege than it needs:

1. `CONNECTOR_ENABLE_GRAPH_IDENTITY=1`: Microsoft Entra ID and Entra Agent ID
   read-only inventory via Microsoft Graph (`servicePrincipals`, `applications`,
   `oauth2PermissionGrants`, beta `agentIdentity`). Needs Graph
   Application.Read.All (+ DelegatedPermissionGrant.Read.All for grants).
2. `CONNECTOR_ENABLE_ACR_SBOM=1`: Azure Container Registry OCI manifest and image
   config inspection via the ACR OAuth2 exchange (`AcrPull`) to detect ML packages.
3. `CONNECTOR_ENABLE_AKS_K8S=1`: read-only Kubernetes API pod listing for
   `nvidia.com/gpu` requests and ML container images on AKS clusters.

Differences from the demo implementation:

* Paging is never silently capped. Graph follows `@odata.nextLink`, the registry
  API follows the `Link: <...>; rel="next"` header and Kubernetes follows
  `metadata.continue`. The only bound is explicit (`CONNECTOR_ACR_MAX_REPOS`,
  repositories whose image config is inspected per registry) and hitting it, or
  the shared safety ceiling, is reported as telemetry status `truncated`.
* Transient failures (429 / 5xx / transport) are retried with the shared
  backoff + `Retry-After` handling.
* Entra principal types `AgentUser` / `AgentServicePrincipal` (Entra Agent ID)
  are classified as agent identities.
* Secret values are never read or returned: app registrations report only a
  credential *count*, image config `Env` entries are reduced to variable names,
  and tokens never appear in results, telemetry or error notes.
"""

from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import Any, Callable, Iterable

import httpx

from collectors.azure_rest import (
    ARM_SCOPE,
    GRAPH_SCOPE,
    RETRYABLE_STATUS_CODES,
    SAFETY_MAX_PAGES,
    AzureRestClient,
    AzureRestError,
    compute_backoff_seconds,
    get_bearer_token,
    paginated_with_telemetry,
    parse_retry_after,
)
from collectors.telemetry import record_collector_error, record_telemetry
from config import is_acr_sbom_enabled, is_aks_k8s_enabled, is_graph_identity_enabled
from registry import AI_PACKAGE_HINTS

STAGE = "control_plane"

GRAPH_BASE = "https://graph.microsoft.com/v1.0"
GRAPH_BETA_BASE = "https://graph.microsoft.com/beta"

ENV_GRAPH_IDENTITY = "CONNECTOR_ENABLE_GRAPH_IDENTITY"
ENV_ACR_SBOM = "CONNECTOR_ENABLE_ACR_SBOM"
ENV_AKS_K8S = "CONNECTOR_ENABLE_AKS_K8S"
ENV_ACR_MAX_REPOS = "CONNECTOR_ACR_MAX_REPOS"
DEFAULT_ACR_MAX_REPOS = 200

COLLECTOR_ENTRA = "entra_graph_identity"
COLLECTOR_ACR = "acr_oci_sbom"
COLLECTOR_AKS = "aks_k8s_gpu"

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

# Entra principal types (role assignment `principalType`, Graph `servicePrincipalType`
# and `@odata.type` leaf names) that denote an Entra Agent ID identity.
AGENT_PRINCIPAL_TYPES = frozenset(
    {
        "agentuser",
        "agentserviceprincipal",
        "agentidentity",
        "agentidentityblueprint",
        "agentidentityblueprintprincipal",
    }
)

_MANIFEST_ACCEPT = (
    "application/vnd.docker.distribution.manifest.v2+json, "
    "application/vnd.oci.image.manifest.v1+json, "
    "application/vnd.oci.image.index.v1+json, "
    "application/vnd.docker.distribution.manifest.list.v2+json"
)
_LINK_NEXT_RE = re.compile(r"<([^>]+)>\s*;\s*rel=\"?next\"?", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Opt-in flags (is_*_enabled come from config.py; re-exported here)
# ---------------------------------------------------------------------------

def acr_max_repos() -> int:
    """Explicit per-registry repository bound for image inspection (0 or less = unbounded)."""
    raw = os.getenv(ENV_ACR_MAX_REPOS, "").strip()
    try:
        return int(raw) if raw else DEFAULT_ACR_MAX_REPOS
    except ValueError:
        return DEFAULT_ACR_MAX_REPOS


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def classify_principal_type(principal_type: str, odata_type: str = "", tags: Iterable[str] = ()) -> str:
    """Map an Entra principal type to a coarse kind.

    Returns one of `agent_identity`, `managed_identity`, `service_principal`,
    `user`, `group`, `unknown`. `AgentUser` / `AgentServicePrincipal` (Entra Agent
    ID) and the Graph `agentIdentity*` types are agent identities.
    """
    pt = str(principal_type or "").strip().lower()
    leaf = str(odata_type or "").strip().lower().rsplit(".", 1)[-1]
    if pt in AGENT_PRINCIPAL_TYPES or leaf in AGENT_PRINCIPAL_TYPES:
        return "agent_identity"
    if "agent" in pt or any("agent" in str(t).lower() for t in tags):
        return "agent_identity"
    if pt in ("managedidentity",):
        return "managed_identity"
    if pt in ("serviceprincipal", "application", "legacy", "socialidp", "foreigngroup") or leaf == "serviceprincipal":
        return "service_principal"
    if pt == "user" or leaf == "user":
        return "user"
    if pt == "group" or leaf == "group":
        return "group"
    return "unknown"


def _skip(telemetry_out: list[dict[str, Any]] | None, collector: str, api: str, version: str, note: str,
          status: str = "skipped") -> None:
    record_telemetry(
        telemetry_out,
        stage=STAGE,
        collector=collector,
        api_or_table=api,
        api_version=version,
        status=status,
        start_ts=time.perf_counter(),
        note=note,
    )


def _http_send(
    http: httpx.Client,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    data: dict[str, str] | None = None,
    sleep: Callable[[float], None] = time.sleep,
    max_retries: int = 3,
    follow_redirects: bool = False,
) -> httpx.Response:
    """Non-JSON HTTP (ACR token exchange / registry v2 / Kubernetes) with the shared retry policy.

    Raises AzureRestError for any status >= 400 after retries. The URL in error
    messages is stripped of its query string; request bodies/tokens are never logged.
    """
    safe_url = url.split("?", 1)[0]
    for attempt in range(max_retries + 1):
        try:
            resp = http.request(method, url, headers=headers, data=data, follow_redirects=follow_redirects)
        except httpx.TransportError as exc:
            if attempt < max_retries:
                sleep(compute_backoff_seconds(attempt))
                continue
            raise AzureRestError(f"HTTP transport error for {safe_url}: {type(exc).__name__}") from exc
        if resp.status_code in RETRYABLE_STATUS_CODES and attempt < max_retries:
            sleep(compute_backoff_seconds(attempt, parse_retry_after(resp.headers)))
            continue
        if resp.status_code >= 400:
            raise AzureRestError(
                f"HTTP {resp.status_code} for {safe_url}", status_code=resp.status_code, headers=resp.headers
            )
        return resp
    raise AzureRestError(f"HTTP error for {safe_url}")  # pragma: no cover


def _json(resp: httpx.Response) -> dict[str, Any]:
    try:
        data = resp.json()
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _next_link(resp: httpx.Response, base: str) -> str | None:
    """Docker Registry v2 paging: `Link: </v2/_catalog?last=x&n=100>; rel="next"`."""
    m = _LINK_NEXT_RE.search(resp.headers.get("Link", "") or "")
    if not m:
        return None
    target = m.group(1)
    return target if target.startswith("http") else f"{base}{target}"


# ---------------------------------------------------------------------------
# 1. Entra ID / Entra Agent ID via Microsoft Graph
# ---------------------------------------------------------------------------

def normalize_graph_agent_identity(ag: dict[str, Any]) -> dict[str, Any] | None:
    """Normalize a Microsoft Graph `microsoft.graph.agentIdentity` record (metadata only)."""
    ag_id = str(ag.get("id") or "").strip()
    if not ag_id:
        return None
    sp_type = str(ag.get("servicePrincipalType") or "").strip() or "AgentIdentity"
    rec: dict[str, Any] = {
        "id": ag_id,
        "app_id": str(ag.get("appId") or ""),
        "display_name": str(ag.get("displayName") or ag_id),
        "service_principal_type": sp_type,
        "principal_kind": "agent_identity",
        "account_enabled": bool(ag.get("accountEnabled", True)),
        "tags": [str(t) for t in (ag.get("tags") or [])],
        "created_at": str(ag.get("createdDateTime") or ""),
    }
    blueprint_id = str(ag.get("agentIdentityBlueprintId") or "").strip()
    if blueprint_id:
        rec["agent_identity_blueprint_id"] = blueprint_id
    return rec


def fetch_graph_agent_identities(
    client: AzureRestClient,
    telemetry_out: list[dict[str, Any]] | None = None,
    *,
    collector: str = COLLECTOR_ENTRA,
    api_version: str = "v1.0",
    page_size: int = 100,
    collector_errors: list[dict[str, str]] | None = None,
) -> tuple[list[dict[str, Any]], str]:
    """List Entra Agent IDs via Graph `/servicePrincipals/microsoft.graph.agentIdentity` (read-only).

    Shared by `collect_entra_identity_posture` (beta) and `collectors.power_platform`
    (v1.0, max 100/page) so Entra Agent Identity paging and normalization live in one place.
    Returns `(normalized_items, status)` where status is one of
    `collected`, `empty`, `rbac_required`, `unsupported`, or `error`.
    """
    base = GRAPH_BETA_BASE if api_version == "beta" else GRAPH_BASE
    url = f"{base}/servicePrincipals/microsoft.graph.agentIdentity?$top={int(page_size)}"
    try:
        raw_items = paginated_with_telemetry(
            client,
            url,
            telemetry_out=telemetry_out,
            stage=STAGE,
            collector=collector,
            api_or_table="graph/servicePrincipals/microsoft.graph.agentIdentity",
            api_version=api_version,
        ).items
    except AzureRestError as exc:
        if exc.status_code in (401, 403):
            return [], "rbac_required"
        if exc.status_code in (400, 404):
            return [], "unsupported"
        record_collector_error(collector_errors, collector, "graph/agentIdentity", exc)
        return [], "error"

    normalized: list[dict[str, Any]] = []
    seen: set[str] = set()
    for ag in raw_items:
        rec = normalize_graph_agent_identity(ag)
        if rec is None or rec["id"] in seen:
            continue
        seen.add(rec["id"])
        normalized.append(rec)
    return normalized, ("collected" if normalized else "empty")


def _entra_result(status: str, note: str, tenant_id: str | None = None, **lists: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {"status": status, "env_var": ENV_GRAPH_IDENTITY}
    if tenant_id is not None:
        out["tenant_id"] = tenant_id
    for key in ("ai_service_principals", "ai_applications", "oauth_ai_grants", "agent_identities"):
        out[key] = lists.get(key, [])
    out["note"] = note
    return out


def collect_entra_identity_posture(
    cred: Any,
    tenant_id: str,
    telemetry_out: list[dict[str, Any]] | None = None,
    *,
    client: AzureRestClient | None = None,
    collector_errors: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Read Entra ID AI service principals, app registrations, OAuth grants and Agent IDs when opted in.

    `client` lets callers/tests inject an `AzureRestClient` already bound to a Graph
    token; otherwise one is built from `cred` for `GRAPH_SCOPE`.
    """
    api_all = "graph/servicePrincipals+applications+oauth2PermissionGrants"
    if not is_graph_identity_enabled():
        _skip(telemetry_out, COLLECTOR_ENTRA, api_all, "v1.0", f"disabled_by_default (set {ENV_GRAPH_IDENTITY}=1)")
        return _entra_result(
            "disabled_by_default",
            f"Set {ENV_GRAPH_IDENTITY}=1 with Graph Application.Read.All / Directory.Read.All "
            "to inspect Entra AI apps and Agent IDs.",
        )

    owns_client = client is None
    if client is None:
        token = get_bearer_token(cred, GRAPH_SCOPE)
        if not token:
            _skip(telemetry_out, COLLECTOR_ENTRA, api_all, "v1.0",
                  "rbac_required: could not acquire graph.microsoft.com token")
            return _entra_result("rbac_required", "Could not acquire Microsoft Graph token for tenant.")
        client = AzureRestClient(token)

    def _pages(url: str, api: str, version: str = "v1.0") -> list[dict[str, Any]]:
        return paginated_with_telemetry(
            client, url, telemetry_out=telemetry_out, stage=STAGE, collector=COLLECTOR_ENTRA,
            api_or_table=api, api_version=version,
        ).items

    ai_sps: list[dict[str, Any]] = []
    ai_apps: list[dict[str, Any]] = []
    oauth_grants: list[dict[str, Any]] = []
    agent_identities: list[dict[str, Any]] = []
    sp_by_id: dict[str, str] = {}
    rbac_denied = False

    try:
        # 1a. Service principals (incl. Agent ID principals). $top=999 is Graph's page max.
        try:
            sps = _pages(
                f"{GRAPH_BASE}/servicePrincipals"
                "?$select=id,appId,displayName,servicePrincipalType,accountEnabled,tags,createdDateTime&$top=999",
                "graph/servicePrincipals",
            )
        except AzureRestError as exc:
            sps = []
            if exc.status_code in (401, 403):
                rbac_denied = True
            else:
                record_collector_error(collector_errors, COLLECTOR_ENTRA, "graph/servicePrincipals", exc)
        for sp in sps:
            sp_id = str(sp.get("id") or "")
            disp = str(sp.get("displayName") or "")
            sp_type = str(sp.get("servicePrincipalType") or "")
            tags = [str(t) for t in (sp.get("tags") or [])]
            if sp_id:
                sp_by_id[sp_id] = disp
            kind = classify_principal_type(sp_type, str(sp.get("@odata.type") or ""), tags)
            is_agent_sp = kind == "agent_identity"
            haystack = f"{disp} {sp_type} {' '.join(tags)}".lower()
            if is_agent_sp or any(k in haystack for k in _AI_APP_KEYWORDS):
                rec = {
                    "id": sp_id,
                    "app_id": str(sp.get("appId") or ""),
                    "display_name": disp,
                    "service_principal_type": sp_type,
                    "principal_kind": kind,
                    "account_enabled": bool(sp.get("accountEnabled", True)),
                    "tags": tags,
                    "created_at": str(sp.get("createdDateTime") or ""),
                }
                ai_sps.append(rec)
                if is_agent_sp:
                    agent_identities.append(rec)

        # 1b. App registrations. passwordCredentials is metadata only (Graph never returns
        # secret text on read) and we keep just the count.
        if not rbac_denied:
            try:
                apps = _pages(
                    f"{GRAPH_BASE}/applications"
                    "?$select=id,appId,displayName,createdDateTime,signInAudience,passwordCredentials&$top=999",
                    "graph/applications",
                )
            except AzureRestError as exc:
                apps = []
                if exc.status_code in (401, 403):
                    rbac_denied = True
                else:
                    record_collector_error(collector_errors, COLLECTOR_ENTRA, "graph/applications", exc)
            for app in apps:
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

        if not rbac_denied:
            # 1c. Delegated OAuth grants to AI apps (best effort: separate permission).
            try:
                grants = _pages(f"{GRAPH_BASE}/oauth2PermissionGrants?$top=999", "graph/oauth2PermissionGrants")
            except AzureRestError as exc:
                grants = []
                record_collector_error(collector_errors, COLLECTOR_ENTRA, "graph/oauth2PermissionGrants", exc)
            for gr in grants:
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

            # 1d. Entra Agent ID identities (Graph beta; absent in many tenants).
            fetched_agents, _agent_status = fetch_graph_agent_identities(
                client,
                telemetry_out,
                collector=COLLECTOR_ENTRA,
                api_version="beta",
                page_size=999,
                collector_errors=collector_errors,
            )
            known = {a["id"] for a in agent_identities}
            for rec in fetched_agents:
                if rec["id"] in known:
                    continue
                known.add(rec["id"])
                agent_identities.append(rec)
    finally:
        if owns_client:
            client.close()

    if rbac_denied:
        return _entra_result(
            "rbac_required",
            "Microsoft Graph returned 401/403; grant Application.Read.All (and "
            "DelegatedPermissionGrant.Read.All) to enable Entra AI app discovery.",
            tenant_id,
        )

    return _entra_result(
        "collected",
        f"Collected {len(ai_sps)} AI service principals, {len(ai_apps)} AI app registrations, "
        f"{len(oauth_grants)} OAuth AI grants, {len(agent_identities)} Entra Agent IDs.",
        tenant_id,
        ai_service_principals=ai_sps,
        ai_applications=ai_apps,
        oauth_ai_grants=oauth_grants,
        agent_identities=agent_identities,
    )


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


# ---------------------------------------------------------------------------
# 2. ACR OCI image inspection (AcrPull)
# ---------------------------------------------------------------------------

def _acr_result(status: str, note: str, registries_scanned: int = 0,
                images: list[dict[str, Any]] | None = None, ml: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {
        "status": status,
        "env_var": ENV_ACR_SBOM,
        "registries_scanned": registries_scanned,
        "images_inspected": images or [],
        "ml_images_detected": ml or [],
        "note": note,
    }


def _scan_oci_config_for_ml(config_blob: dict[str, Any], repo_name: str) -> list[str]:
    """Scan OCI image config (env names, labels, cmd, entrypoint, history) for ML/AI package hints."""
    parts: list[str] = [repo_name]
    cfg = config_blob.get("config") or {}
    if isinstance(cfg, dict):
        for env_entry in cfg.get("Env") or []:
            # Variable names only: values may be secrets and are never inspected or kept.
            parts.append(str(env_entry).split("=", 1)[0])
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


class _AcrSession:
    """One registry's ACR OAuth2 session: Entra token -> ACR refresh token -> scoped access tokens."""

    def __init__(self, http: httpx.Client, login_server: str, sleep: Callable[[float], None]) -> None:
        self.http = http
        self.login_server = login_server
        self.base = f"https://{login_server}"
        self.sleep = sleep
        self._refresh: str | None = None
        self.pages = 0

    def _post_form(self, path: str, data: dict[str, str]) -> dict[str, Any]:
        resp = _http_send(self.http, "POST", f"{self.base}{path}", data=data,
                          headers={"Accept": "application/json"}, sleep=self.sleep)
        return _json(resp)

    def exchange(self, tenant_id: str, arm_token: str) -> None:
        body = self._post_form("/oauth2/exchange", {
            "grant_type": "access_token",
            "service": self.login_server,
            "tenant": tenant_id,
            "access_token": arm_token,
        })
        self._refresh = str(body.get("refresh_token") or "").strip() or None
        if not self._refresh:
            raise AzureRestError("ACR exchange returned no refresh token", status_code=401)

    def scoped_token(self, scope: str) -> str:
        body = self._post_form("/oauth2/token", {
            "grant_type": "refresh_token",
            "service": self.login_server,
            "scope": scope,
            "refresh_token": self._refresh or "",
        })
        tok = str(body.get("access_token") or "").strip()
        if not tok:
            raise AzureRestError(f"ACR token endpoint returned no token for {scope}", status_code=401)
        return tok

    def get(self, url: str, token: str, accept: str = "application/json", follow_redirects: bool = False) -> httpx.Response:
        full = url if url.startswith("http") else f"{self.base}{url}"
        return _http_send(self.http, "GET", full, headers={"Authorization": f"Bearer {token}", "Accept": accept},
                          sleep=self.sleep, follow_redirects=follow_redirects)

    def list_paged(self, url: str, token: str, key: str) -> tuple[list[str], bool]:
        """Follow registry `Link: rel="next"` paging; returns (values, hit_safety_ceiling)."""
        out: list[str] = []
        next_url: str | None = url
        seen: set[str] = set()
        pages = 0
        while next_url:
            if pages >= SAFETY_MAX_PAGES:
                return out, True
            resp = self.get(next_url, token)
            pages += 1
            out.extend(str(x) for x in (_json(resp).get(key) or []) if x)
            nxt = _next_link(resp, self.base)
            next_url = nxt if nxt and nxt not in seen else None
            if nxt:
                seen.add(nxt)
        self.pages += pages
        return out, False


def _inspect_repo(sess: _AcrSession, repo: str) -> dict[str, Any] | None:
    repo_tok = sess.scoped_token(f"repository:{repo}:pull")
    tags, _ = sess.list_paged(f"/v2/{repo}/tags/list?n=100", repo_tok, "tags")
    tag = "latest" if "latest" in tags else (tags[-1] if tags else "")
    if not tag:
        return None
    manifest = _json(sess.get(f"/v2/{repo}/manifests/{tag}", repo_tok, _MANIFEST_ACCEPT))
    # Resolve a multi-arch OCI index / manifest list to linux/amd64 (else arm64, else first).
    entries = manifest.get("manifests")
    if isinstance(entries, list) and entries:
        def _rank(m: dict[str, Any]) -> int:
            arch = str((m.get("platform") or {}).get("architecture") or "")
            return {"amd64": 0, "arm64": 1}.get(arch, 2)
        chosen = sorted((m for m in entries if isinstance(m, dict)), key=_rank)[0]
        sub_digest = str(chosen.get("digest") or "")
        if sub_digest:
            manifest = _json(sess.get(f"/v2/{repo}/manifests/{sub_digest}", repo_tok, _MANIFEST_ACCEPT))
    cfg_digest = str((manifest.get("config") or {}).get("digest") or "")
    detected: list[str] = []
    if cfg_digest:
        # Blob GETs redirect to storage; httpx drops Authorization on cross-origin redirects.
        detected = _scan_oci_config_for_ml(
            _json(sess.get(f"/v2/{repo}/blobs/{cfg_digest}", repo_tok, follow_redirects=True)), repo
        )
    return {
        "registry": sess.login_server,
        "repository": repo,
        "tag": tag,
        "image": f"{sess.login_server}/{repo}:{tag}",
        "layers_count": len(manifest.get("layers") or []),
        "ml_packages_detected": detected,
        "is_ml_image": bool(detected),
    }


def collect_acr_sbom_inspection(
    cred: Any,
    tenant_id: str,
    container_registries: list[dict[str, Any]],
    telemetry_out: list[dict[str, Any]] | None = None,
    *,
    transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
    collector_errors: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Inspect ACR repositories, image manifests and OCI build history for ML frameworks when opted in.

    As in the demo, each registry dict is updated in place with `ai_package_hints`,
    `oci_images_inspected` and `sbom_note`. One telemetry row is recorded per registry.
    """
    api = "acr/v2/_catalog+manifests+config"
    if not is_acr_sbom_enabled():
        _skip(telemetry_out, COLLECTOR_ACR, api, "v2", f"disabled_by_default (set {ENV_ACR_SBOM}=1 with AcrPull role)")
        return _acr_result(
            "disabled_by_default",
            f"Set {ENV_ACR_SBOM}=1 with AcrPull role to inspect ACR OCI image layers and history for ML frameworks.",
        )
    if not container_registries:
        _skip(telemetry_out, COLLECTOR_ACR, api, "v2", "no_container_registries", status="empty")
        return _acr_result("empty", "No Azure Container Registries discovered.")

    arm_token = get_bearer_token(cred, ARM_SCOPE)
    if not arm_token:
        _skip(telemetry_out, COLLECTOR_ACR, api, "v2", "rbac_required: could not acquire Entra token for ACR exchange")
        return _acr_result("rbac_required", "Could not acquire Entra token for ACR exchange.")

    images_inspected: list[dict[str, Any]] = []
    ml_images: list[dict[str, Any]] = []
    rbac_denied = False
    scanned_regs = 0
    limit = acr_max_repos()

    with httpx.Client(timeout=15.0, transport=transport) as http:
        for reg in container_registries:
            login_server = str(reg.get("login_server") or "").strip().lower()
            if not login_server:
                continue
            t0 = time.perf_counter()
            sess = _AcrSession(http, login_server, sleep)
            try:
                sess.exchange(tenant_id, arm_token)
                repos, ceiling_hit = sess.list_paged("/v2/_catalog?n=100", sess.scoped_token("registry:catalog:*"),
                                                      "repositories")
            except AzureRestError as exc:
                denied = exc.status_code in (401, 403)
                rbac_denied = rbac_denied or denied
                record_telemetry(
                    telemetry_out, stage=STAGE, collector=COLLECTOR_ACR, api_or_table=api, api_version="v2",
                    status="skipped" if denied else "degraded" if exc.status_code == 429 else "error",
                    start_ts=t0,
                    note=f"{login_server}: HTTP {exc.status_code}" + (" rbac_required: grant AcrPull" if denied else ""),
                )
                if not denied:
                    record_collector_error(collector_errors, COLLECTOR_ACR, login_server, exc)
                continue

            scanned_regs += 1
            truncated_note = ""
            if ceiling_hit:
                truncated_note = f"catalog stopped at safety ceiling of {SAFETY_MAX_PAGES} pages"
            if limit > 0 and len(repos) > limit:
                truncated_note = (
                    f"inspected first {limit} of {len(repos)} repositories ({ENV_ACR_MAX_REPOS}={limit})"
                )
                repos = repos[:limit]

            reg_images: list[dict[str, Any]] = []
            reg_hints: set[str] = set(reg.get("ai_package_hints") or [])
            repo_errors = 0
            for repo in repos:
                try:
                    rec = _inspect_repo(sess, repo)
                except AzureRestError as exc:
                    repo_errors += 1
                    record_collector_error(collector_errors, COLLECTOR_ACR, f"{login_server}/{repo}", exc)
                    continue
                if rec is None:
                    continue
                reg_images.append(rec)
                if rec["is_ml_image"]:
                    ml_images.append(rec)
                    reg_hints.update(rec["ml_packages_detected"])
            images_inspected.extend(reg_images)

            reg["ai_package_hints"] = sorted(reg_hints)
            reg["oci_images_inspected"] = reg_images
            reg["sbom_note"] = f"Inspected {len(reg_images)} ACR OCI image config/history blobs via AcrPull."

            note_parts = [login_server, f"repos={len(repos)}", f"ml_images={sum(1 for i in reg_images if i['is_ml_image'])}"]
            if repo_errors:
                note_parts.append(f"repo_errors={repo_errors}")
            if truncated_note:
                note_parts.append(truncated_note)
            record_telemetry(
                telemetry_out, stage=STAGE, collector=COLLECTOR_ACR, api_or_table=api, api_version="v2",
                status="truncated" if truncated_note else ("ok" if reg_images else "empty"),
                start_ts=t0, row_count=len(reg_images), pages=sess.pages, note=", ".join(note_parts),
            )

    if rbac_denied and not images_inspected:
        return _acr_result("rbac_required", "ACR OAuth2 / _catalog denied (grant AcrPull role on the container registry).")
    return _acr_result(
        "collected",
        f"Inspected {len(images_inspected)} OCI image(s) across {scanned_regs} ACR registry(ies); "
        f"{len(ml_images)} contain ML/AI packages.",
        scanned_regs,
        images_inspected,
        ml_images,
    )


# ---------------------------------------------------------------------------
# 3. AKS GPU / ML workloads via the Kubernetes API
# ---------------------------------------------------------------------------

def _aks_result(status: str, note: str, clusters: int, gpu: list[dict[str, Any]] | None = None,
                ml: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {
        "status": status,
        "env_var": ENV_AKS_K8S,
        "clusters_count": clusters,
        "gpu_pods": gpu or [],
        "ml_pods": ml or [],
        "note": note,
    }


def _kube_endpoint() -> tuple[str, str, str]:
    """(api_url, bearer, ca_path) from KUBE_API_URL/KUBE_BEARER_TOKEN/KUBE_CA_CERT or in-cluster SA."""
    api_url = os.getenv("KUBE_API_URL", "").strip().rstrip("/")
    bearer = os.getenv("KUBE_BEARER_TOKEN", "").strip()
    ca_path = os.getenv("KUBE_CA_CERT", "").strip()
    sa_dir = Path("/var/run/secrets/kubernetes.io/serviceaccount")
    if not api_url and (sa_dir / "token").is_file() and os.getenv("KUBERNETES_SERVICE_HOST"):
        api_url = f"https://{os.environ['KUBERNETES_SERVICE_HOST']}:{os.getenv('KUBERNETES_SERVICE_PORT', '443')}"
        bearer = (sa_dir / "token").read_text(encoding="utf-8").strip()
        if (sa_dir / "ca.crt").is_file():
            ca_path = str(sa_dir / "ca.crt")
    return api_url, bearer, ca_path


def _pod_record(pod: dict[str, Any]) -> dict[str, Any]:
    meta = pod.get("metadata") or {}
    spec = pod.get("spec") or {}
    gpu_count = 0
    images: list[str] = []
    hints: set[str] = set()
    for c in spec.get("containers") or []:
        img = str(c.get("image") or "")
        if img:
            images.append(img)
            low = img.lower()
            hints.update(h for h in _ML_IMAGE_AND_CONFIG_HINTS if h in low)
        res = c.get("resources") or {}
        for bucket in ("requests", "limits"):
            for k, v in (res.get(bucket) or {}).items():
                if "gpu" in str(k).lower():
                    try:
                        gpu_count = max(gpu_count, int(str(v)))
                    except ValueError:
                        gpu_count = max(gpu_count, 1)
    return {
        "namespace": str(meta.get("namespace") or "default"),
        "name": str(meta.get("name") or ""),
        "service_account": str(spec.get("serviceAccountName") or "default"),
        "images": images,
        "gpu_requested": gpu_count,
        "ml_hints": sorted(hints),
    }


def collect_aks_gpu_workloads(
    aks_clusters: list[dict[str, Any]],
    telemetry_out: list[dict[str, Any]] | None = None,
    *,
    transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """List Kubernetes pods (read-only) for nvidia.com/gpu requests and ML images when opted in."""
    api = "k8s/api/v1/pods"
    clusters = len(aks_clusters)
    if not is_aks_k8s_enabled():
        _skip(telemetry_out, COLLECTOR_AKS, api, "v1", f"disabled_by_default (set {ENV_AKS_K8S}=1)")
        return _aks_result(
            "disabled_by_default",
            f"Set {ENV_AKS_K8S}=1 with read-only kubeconfig or in-cluster SA to discover AKS GPU and ML pods.",
            clusters,
        )
    if not aks_clusters and not os.getenv("KUBECONFIG", "").strip():
        _skip(telemetry_out, COLLECTOR_AKS, api, "v1", "not_deployed: no AKS clusters discovered", status="empty")
        return _aks_result("not_deployed", "No AKS clusters deployed in subscription.", 0)

    api_url, bearer, ca_path = _kube_endpoint()
    if not (api_url and bearer):
        _skip(telemetry_out, COLLECTOR_AKS, api, "v1",
              "kube_credentials_not_configured (set KUBE_API_URL + KUBE_BEARER_TOKEN or run in-cluster)")
        return _aks_result(
            "rbac_required",
            "AKS cluster(s) found, but read-only Kubernetes API token (KUBE_API_URL / KUBE_BEARER_TOKEN) "
            "is not configured.",
            clusters,
        )

    t0 = time.perf_counter()
    pods: list[dict[str, Any]] = []
    pages = 0
    truncated = False
    headers = {"Authorization": f"Bearer {bearer}", "Accept": "application/json"}
    verify: bool | str = ca_path if ca_path else True
    try:
        with httpx.Client(timeout=12.0, verify=verify, transport=transport) as http:
            cont = ""
            while True:
                if pages >= SAFETY_MAX_PAGES:
                    truncated = True
                    break
                params = {"limit": "500", **({"continue": cont} if cont else {})}
                url = str(httpx.URL(f"{api_url}/api/v1/pods", params=params))
                body = _json(_http_send(http, "GET", url, headers=headers, sleep=sleep))
                pages += 1
                pods.extend(p for p in (body.get("items") or []) if isinstance(p, dict))
                cont = str((body.get("metadata") or {}).get("continue") or "")
                if not cont:
                    break
    except AzureRestError as exc:
        record_telemetry(
            telemetry_out, stage=STAGE, collector=COLLECTOR_AKS, api_or_table=api, api_version="v1",
            status="skipped" if exc.status_code in (401, 403) else "error", start_ts=t0, pages=pages,
            note=str(exc)[:180],
        )
        return _aks_result("rbac_required", f"Kubernetes API pod read unavailable: {str(exc)[:180]}", clusters)

    gpu_pods: list[dict[str, Any]] = []
    ml_pods: list[dict[str, Any]] = []
    for pod in pods:
        rec = _pod_record(pod)
        if rec["gpu_requested"] > 0:
            gpu_pods.append(rec)
        if rec["gpu_requested"] > 0 or rec["ml_hints"]:
            ml_pods.append(rec)

    record_telemetry(
        telemetry_out, stage=STAGE, collector=COLLECTOR_AKS, api_or_table=api, api_version="v1",
        status="truncated" if truncated else ("ok" if ml_pods else "empty"),
        start_ts=t0, row_count=len(ml_pods), pages=pages,
        note=f"pods={len(pods)}, gpu_pods={len(gpu_pods)}, ml_pods={len(ml_pods)}"
        + (f", stopped at safety ceiling of {SAFETY_MAX_PAGES} pages" if truncated else ""),
    )
    return _aks_result(
        "collected",
        f"Scanned Kubernetes pods: {len(gpu_pods)} GPU pod(s), {len(ml_pods)} ML/AI pod(s).",
        clusters,
        gpu_pods,
        ml_pods,
    )
