"""
GCP Authentication & Shared Reader-Only REST Helpers (`connector/collectors/gcp/auth.py`).

Supports keyless Workload Identity Federation from Microsoft Entra ID
(`ClientSecretCredential` -> `google.auth.identity_pool.Credentials` via a custom
`SubjectTokenSupplier` -> IAM SA impersonation) with zero service-account JSON keys.
Local-dev modes (`impersonate` / `adc`) emit an explicit warning.
"""

from __future__ import annotations

import os
import time
import warnings
from typing import Any, Iterable
from urllib.parse import urlencode

import httpx
from azure.identity import ClientSecretCredential
from google.auth import default as google_auth_default
from google.auth import exceptions as google_auth_exceptions
from google.auth import identity_pool, impersonated_credentials
from google.auth.transport.requests import Request as GoogleAuthRequest

CLOUD_PLATFORM_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
STS_TOKEN_URL = "https://sts.googleapis.com/v1/token"
IAM_IMPERSONATE_URL_TMPL = (
    "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{sa}:generateAccessToken"
)
SUBJECT_TOKEN_TYPE_JWT = "urn:ietf:params:oauth:token-type:jwt"
DEFAULT_GCP_REGIONS: tuple[str, ...] = ("us-central1", "asia-south1")


class GcpRestError(RuntimeError):
    """Structured error from a Google Cloud REST API call."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def cfg_get(cfg: Any, key: str, default: Any = None) -> Any:
    """Read a setting from either a dataclass/object or a plain dict."""
    if isinstance(cfg, dict):
        return cfg.get(key, default)
    return getattr(cfg, key, default)


def as_dict(val: Any) -> dict[str, Any]:
    """Safely narrow an arbitrary JSON field to a dict."""
    return val if isinstance(val, dict) else {}


def as_list(val: Any) -> list[Any]:
    """Safely narrow an arbitrary JSON field to a list."""
    return val if isinstance(val, list) else []


def parse_project_ids(cfg: Any) -> list[str]:
    """Normalize project_ids from config (tuple/list/CSV string)."""
    raw = cfg_get(cfg, "project_ids", ())
    if isinstance(raw, str):
        items = [p.strip() for p in raw.split(",")]
    else:
        items = [str(p or "").strip() for p in (raw or ())]
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def extract_project_regions(cfg: Any, assets: Iterable[dict[str, Any]] = ()) -> list[str]:
    """Derive target GCP regions from config/env, discovered CAI assets, and safe defaults."""
    raw_regions = cfg_get(cfg, "regions", ()) or os.getenv("GCP_REGIONS", "")
    candidates: list[str] = []
    if isinstance(raw_regions, str):
        candidates.extend(r.strip() for r in raw_regions.split(","))
    else:
        candidates.extend(str(r or "").strip() for r in raw_regions)

    for asset in assets:
        loc = str(asset.get("location") or "").strip().lower()
        if loc and loc not in ("global", "us", "eu", "asia", "multi-region"):
            candidates.append(loc)

    candidates.extend(DEFAULT_GCP_REGIONS)

    out: list[str] = []
    seen: set[str] = set()
    for reg in candidates:
        clean = reg.strip().lower()
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
    return out


def record_collector_error(
    collector_errors: list[dict[str, str]],
    collector: str,
    resource_id: str,
    exc: Exception | str,
) -> None:
    """Append a bounded, non-secret collector error record."""
    collector_errors.append(
        {
            "collector": collector,
            "resource_id": resource_id,
            "error": str(exc)[:240],
        }
    )


class EntraSubjectTokenSupplier(identity_pool.SubjectTokenSupplier):
    """Supplies cached Entra ID OIDC JWTs via explicit ClientSecretCredential."""

    def __init__(
        self,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        token_scope: str = "",
    ) -> None:
        self._tenant_id = tenant_id
        self._client_id = client_id
        self._client_secret = client_secret
        self._scope = (token_scope or f"api://{client_id}/.default").strip()
        self._credential = ClientSecretCredential(
            tenant_id=tenant_id,
            client_id=client_id,
            client_secret=client_secret,
        )
        self._cached_token: str = ""
        self._cached_expires_on: float = 0.0

    def get_subject_token(
        self,
        context: Any,
        request: Any,
    ) -> str:
        """Fetch an Entra JWT for Google STS exchange, caching until 60s before expiry."""
        now = time.time()
        if self._cached_token and now < (self._cached_expires_on - 60.0):
            return self._cached_token

        try:
            access_token = self._credential.get_token(self._scope)
            token_val = str(getattr(access_token, "token", "") or "").strip()
            if not token_val:
                raise ValueError("Entra ClientSecretCredential returned an empty token.")
            self._cached_token = token_val
            self._cached_expires_on = float(getattr(access_token, "expires_on", now + 300.0))
            return token_val
        except Exception as exc:
            raise google_auth_exceptions.RefreshError(
                f"Failed to acquire Entra subject token for scope '{self._scope}': {exc}",
                retryable=True,
            ) from exc


def build_gcp_credentials(cfg: Any) -> tuple[Any, str]:
    """
    Build Google Cloud credentials strictly without service-account key files.

    Modes (`GCP_AUTH_MODE`):
    - `wif_entra` (default): Entra ClientSecretCredential -> Google STS -> SA impersonation
    - `impersonate`: local ADC source -> SA impersonation (emits dev warning)
    - `adc`: local Application Default Credentials (emits dev warning)
    """
    auth_mode = str(cfg_get(cfg, "auth_mode", "wif_entra") or "wif_entra").strip().lower()
    # User ADC credentials have no home project: Google rejects project-scoped calls (CAI, API keys, Org Policy) without a quota project.
    # Service-account modes keep the default (their own project) so a reader SA never needs serviceusage.services.use.
    explicit_quota = os.getenv("GCP_QUOTA_PROJECT", "").strip()
    set_default_quota_project(explicit_quota or (next(iter(parse_project_ids(cfg)), "") if auth_mode == "adc" else ""))
    reader_sa = str(cfg_get(cfg, "reader_sa", "") or "").strip()
    wif_audience = str(cfg_get(cfg, "wif_audience", "") or "").strip()

    if auth_mode == "wif_entra":
        tenant_id = str(cfg_get(cfg, "tenant_id", "") or os.getenv("CONNECTOR_TENANT_ID", "")).strip()
        client_id = str(cfg_get(cfg, "client_id", "") or os.getenv("CONNECTOR_CLIENT_ID", "")).strip()
        client_secret = str(
            cfg_get(cfg, "client_secret", "") or os.getenv("CONNECTOR_CLIENT_SECRET", "")
        ).strip()
        token_scope = str(
            cfg_get(cfg, "entra_token_scope", "") or os.getenv("GCP_ENTRA_TOKEN_SCOPE", "")
        ).strip()

        missing = [
            name
            for name, val in (
                ("GCP_WIF_AUDIENCE", wif_audience),
                ("GCP_READER_SA", reader_sa),
                ("CONNECTOR_TENANT_ID", tenant_id),
                ("CONNECTOR_CLIENT_ID", client_id),
                ("CONNECTOR_CLIENT_SECRET", client_secret),
            )
            if not val
        ]
        if missing:
            raise ValueError(
                f"GCP_AUTH_MODE=wif_entra requires {', '.join(missing)} to be configured."
            )

        supplier = EntraSubjectTokenSupplier(
            tenant_id=tenant_id,
            client_id=client_id,
            client_secret=client_secret,
            token_scope=token_scope,
        )
        creds = identity_pool.Credentials(
            audience=wif_audience,
            subject_token_type=SUBJECT_TOKEN_TYPE_JWT,
            token_url=STS_TOKEN_URL,
            subject_token_supplier=supplier,
            service_account_impersonation_url=IAM_IMPERSONATE_URL_TMPL.format(sa=reader_sa),
            scopes=[CLOUD_PLATFORM_SCOPE],
        )
        return creds, ""

    if auth_mode == "impersonate":
        if not reader_sa:
            raise ValueError("GCP_AUTH_MODE=impersonate requires GCP_READER_SA.")
        warning_msg = (
            "Local-dev warning: GCP_AUTH_MODE=impersonate uses local ADC credentials to "
            f"impersonate {reader_sa}. Use GCP_AUTH_MODE=wif_entra for non-local runs."
        )
        warnings.warn(warning_msg, UserWarning, stacklevel=2)
        source_creds, _ = google_auth_default(scopes=[CLOUD_PLATFORM_SCOPE])
        creds = impersonated_credentials.Credentials(
            source_credentials=source_creds,
            target_principal=reader_sa,
            target_scopes=[CLOUD_PLATFORM_SCOPE],
        )
        return creds, warning_msg

    if auth_mode == "adc":
        warning_msg = (
            "Local-dev warning: GCP_AUTH_MODE=adc uses local Application Default Credentials. "
            "Use GCP_AUTH_MODE=wif_entra for non-local runs."
        )
        warnings.warn(warning_msg, UserWarning, stacklevel=2)
        creds, _ = google_auth_default(scopes=[CLOUD_PLATFORM_SCOPE])
        return creds, warning_msg

    raise ValueError(
        f"Unsupported GCP_AUTH_MODE '{auth_mode}'. Expected one of: wif_entra, impersonate, adc."
    )


def get_gcp_access_token(creds: Any) -> str:
    """Refresh Google credentials if needed and return a bearer access token."""
    if not getattr(creds, "valid", False) or not getattr(creds, "token", None):
        creds.refresh(GoogleAuthRequest())
    token = str(getattr(creds, "token", "") or "").strip()
    if not token:
        raise GcpRestError("Google credentials returned an empty access token.")
    return token


_DEFAULT_QUOTA_PROJECT = ""


def set_default_quota_project(project_id: str) -> None:
    """Billing/quota project sent as `x-goog-user-project` when a call does not name one (needed for user ADC credentials)."""
    global _DEFAULT_QUOTA_PROJECT
    _DEFAULT_QUOTA_PROJECT = str(project_id or "").strip()


def is_api_disabled_error(exc: BaseException) -> bool:
    """True for a 403 meaning the API is not enabled in the project (so no resources of that family can exist)."""
    msg = str(exc).lower()
    return getattr(exc, "status_code", None) == 403 and ("has not been used" in msg or "is disabled" in msg or "service_disabled" in msg)


def _build_headers(token: str, quota_project_id: str = "") -> dict[str, str]:
    quota_project_id = quota_project_id or _DEFAULT_QUOTA_PROJECT
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    if quota_project_id:
        headers["x-goog-user-project"] = quota_project_id
    return headers


def _with_query(url: str, params: dict[str, Any] | None = None) -> str:
    if not params:
        return url
    pairs: list[tuple[str, str]] = []
    for k, v in params.items():
        if v is None:
            continue
        if isinstance(v, (list, tuple)):
            for item in v:
                if item is not None:
                    pairs.append((str(k), str(item)))
        else:
            pairs.append((str(k), str(v)))
    if not pairs:
        return url
    sep = "&" if "?" in url else "?"
    return f"{url}{sep}{urlencode(pairs)}"


def _request_json(
    method: str,
    url: str,
    token: str,
    *,
    body: dict[str, Any] | None = None,
    params: dict[str, Any] | None = None,
    quota_project_id: str = "",
    timeout: float = 15.0,
) -> dict[str, Any]:
    target_url = _with_query(url, params)
    headers = _build_headers(token, quota_project_id=quota_project_id)
    try:
        with httpx.Client(timeout=timeout) as client:
            if method == "GET":
                resp = client.get(target_url, headers=headers)
            elif method == "PATCH":
                resp = client.patch(target_url, headers=headers, json=body or {})
            else:
                resp = client.post(target_url, headers=headers, json=body or {})
    except httpx.HTTPError as exc:
        raise GcpRestError(f"HTTP transport error for {url.split('?', 1)[0]}: {exc}") from exc

    if resp.status_code >= 400:
        detail = ""
        try:
            err_json = resp.json()
            if isinstance(err_json, dict):
                detail = str((err_json.get("error") or {}).get("message") or "")[:160]
        except ValueError:
            detail = ""
        suffix = f": {detail}" if detail else ""
        raise GcpRestError(
            f"HTTP {resp.status_code} for {url.split('?', 1)[0]}{suffix}",
            status_code=resp.status_code,
        )

    if not resp.content:
        return {}
    try:
        data = resp.json()
        return data if isinstance(data, dict) else {"items": data}
    except ValueError as exc:
        raise GcpRestError(
            f"Invalid JSON response from {url.split('?', 1)[0]}: {exc}",
            status_code=resp.status_code,
        ) from exc


def gcp_get_json(
    url: str,
    token: str,
    *,
    params: dict[str, Any] | None = None,
    quota_project_id: str = "",
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Execute a single GET request against a Google Cloud REST API."""
    return _request_json(
        "GET",
        url,
        token,
        params=params,
        quota_project_id=quota_project_id,
        timeout=timeout,
    )


def gcp_patch_json(
    url: str,
    token: str,
    *,
    body: dict[str, Any] | None = None,
    params: dict[str, Any] | None = None,
    quota_project_id: str = "",
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Execute a single PATCH request (used only by the opt-in control executor)."""
    return _request_json("PATCH", url, token, body=body, params=params, quota_project_id=quota_project_id, timeout=timeout)


def gcp_post_json(
    url: str,
    token: str,
    *,
    body: dict[str, Any] | None = None,
    params: dict[str, Any] | None = None,
    quota_project_id: str = "",
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Execute a single POST request against a Google Cloud REST API."""
    return _request_json(
        "POST",
        url,
        token,
        body=body,
        params=params,
        quota_project_id=quota_project_id,
        timeout=timeout,
    )


def gcp_get_paginated(
    url: str,
    token: str,
    *,
    list_key: str,
    params: dict[str, Any] | None = None,
    quota_project_id: str = "",
    timeout: float = 15.0,
    max_pages: int = 10,
) -> list[dict[str, Any]]:
    """Follow `nextPageToken` pagination on a Google Cloud GET collection endpoint."""
    items: list[dict[str, Any]] = []
    page_token: str | None = None
    for _ in range(max_pages):
        req_params = dict(params or {})
        if page_token:
            req_params["pageToken"] = page_token
        payload = gcp_get_json(
            url,
            token,
            params=req_params,
            quota_project_id=quota_project_id,
            timeout=timeout,
        )
        page_items = payload.get(list_key)
        if isinstance(page_items, list):
            items.extend(x for x in page_items if isinstance(x, dict))
        page_token = str(payload.get("nextPageToken") or "").strip() or None
        if not page_token:
            break
    return items


def gcp_post_paginated(
    url: str,
    token: str,
    *,
    list_key: str,
    body: dict[str, Any] | None = None,
    quota_project_id: str = "",
    timeout: float = 15.0,
    max_pages: int = 10,
) -> list[dict[str, Any]]:
    """Follow `nextPageToken` pagination on a Google Cloud POST list endpoint."""
    items: list[dict[str, Any]] = []
    page_token: str | None = None
    for _ in range(max_pages):
        req_body = dict(body or {})
        if page_token:
            req_body["pageToken"] = page_token
        payload = gcp_post_json(
            url,
            token,
            body=req_body,
            quota_project_id=quota_project_id,
            timeout=timeout,
        )
        page_items = payload.get(list_key)
        if isinstance(page_items, list):
            items.extend(x for x in page_items if isinstance(x, dict))
        page_token = str(payload.get("nextPageToken") or "").strip() or None
        if not page_token:
            break
    return items
