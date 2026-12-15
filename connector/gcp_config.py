"""
GCP Connector Configuration & Pure-REST HTTP Client (`connector/gcp_config.py`).

Uses pure REST over `httpx` and `cryptography` (zero `google-cloud-*` SDK
dependencies) with explicit credential resolution:
1. Explicit OAuth2 bearer `access_token` (`GCP_ACCESS_TOKEN`).
2. Service Account JSON RS256 JWT exchange (`type == "service_account"`).
3. Authorized-user / ADC refresh-token exchange (`type == "authorized_user"`).
4. Opt-in `gcloud auth print-access-token` (`use_gcloud_auth=True`).
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from config import load_env

GOOGLE_OAUTH_TOKEN_URL = "https://oauth2.googleapis.com/token"
CLOUD_PLATFORM_SCOPE = "https://www.googleapis.com/auth/cloud-platform"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None:
        return default
    val = str(raw).strip().lower()
    if val in {"1", "true", "yes", "on"}:
        return True
    if val in {"0", "false", "no", "off"}:
        return False
    return default


def _parse_csv(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    out: list[str] = []
    seen: set[str] = set()
    for part in str(raw).split(","):
        clean = part.strip()
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
    return tuple(out)


@dataclass(frozen=True)
class GCPConnectorConfig:
    """Explicit configuration for read-only GCP AI-SPM discovery."""

    project_id: str
    project_ids: tuple[str, ...] = ()
    folder_id: str = ""
    organization_id: str = ""
    locations: tuple[str, ...] = ("us-central1",)
    scope_mode: str = "project"
    credentials_path: str = ""
    access_token: str = ""
    use_gcloud_auth: bool = False
    gcloud_account: str = ""
    quota_project_id: str = ""
    platform: str = "gcp"

    @property
    def subscription_id(self) -> str:
        """Adapter compatibility alias mapping `project_id` to `PostureSummary.subscription_id`."""
        return self.project_id

    @property
    def resource_group(self) -> str:
        """Adapter compatibility alias describing the active GCP scope target."""
        if self.scope_mode == "organization" and self.organization_id:
            return f"organizations/{self.organization_id}"
        if self.scope_mode == "folder" and self.folder_id:
            return f"folders/{self.folder_id}"
        return f"projects/{self.project_id}"

    @property
    def location(self) -> str:
        """Adapter compatibility alias returning the primary GCP location."""
        return self.locations[0] if self.locations else "us-central1"

    def effective_projects(self) -> tuple[str, ...]:
        """Return deduplicated project IDs targeted by the current scope."""
        ordered: list[str] = []
        seen: set[str] = set()
        for pid in (self.project_id, *self.project_ids):
            clean = str(pid or "").strip()
            if clean and clean not in seen:
                seen.add(clean)
                ordered.append(clean)
        return tuple(ordered)

    def cai_scopes(self) -> tuple[str, ...]:
        """Return Cloud Asset Inventory parent scope resource names."""
        mode = (self.scope_mode or "project").strip().lower()
        if mode == "organization" and self.organization_id:
            return (f"organizations/{self.organization_id.removeprefix('organizations/')}",)
        if mode == "folder" and self.folder_id:
            return (f"folders/{self.folder_id.removeprefix('folders/')}",)
        return tuple(f"projects/{pid.removeprefix('projects/')}" for pid in self.effective_projects())

    def logging_resource_names(self) -> tuple[str, ...]:
        """Return Cloud Logging v2 `entries:list` resourceNames matching active scope."""
        return self.cai_scopes()

    @classmethod
    def from_env(cls) -> "GCPConnectorConfig":
        """Build `GCPConnectorConfig` from environment variables and optional `.env`."""
        load_env()
        primary_project = (
            os.getenv("GCP_PROJECT_ID", "").strip()
            or os.getenv("GOOGLE_CLOUD_PROJECT", "").strip()
            or os.getenv("CONNECTOR_GCP_PROJECT_ID", "").strip()
        )
        if not primary_project:
            raise KeyError("GCP_PROJECT_ID")

        extra_projects = _parse_csv(os.getenv("GCP_PROJECT_IDS"))
        all_projects: list[str] = []
        for pid in (primary_project, *extra_projects):
            if pid and pid not in all_projects:
                all_projects.append(pid)

        folder_id = os.getenv("GCP_FOLDER_ID", "").strip()
        org_id = os.getenv("GCP_ORGANIZATION_ID", "").strip()
        locations = _parse_csv(os.getenv("GCP_LOCATIONS")) or (
            os.getenv("GCP_LOCATION", "us-central1").strip() or "us-central1",
        )
        explicit_scope = (
            os.getenv("GCP_SCOPE_MODE", "").strip().lower()
            or os.getenv("AISPM_GCP_SCOPE_MODE", "").strip().lower()
        )

        if explicit_scope in {"project", "multi_project", "folder", "organization"}:
            scope_mode = explicit_scope
        elif org_id:
            scope_mode = "organization"
        elif folder_id:
            scope_mode = "folder"
        elif len(all_projects) > 1:
            scope_mode = "multi_project"
        else:
            scope_mode = "project"

        effective_projects = (
            (primary_project,)
            if scope_mode == "project"
            else tuple(all_projects)
        )

        credentials_path = (
            os.getenv("GCP_CREDENTIALS_PATH", "").strip()
            or os.getenv("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
        )
        access_token = os.getenv("GCP_ACCESS_TOKEN", "").strip()
        use_gcloud_auth = _parse_bool(os.getenv("GCP_USE_GCLOUD_AUTH"), default=False)
        gcloud_account = os.getenv("GCP_GCLOUD_ACCOUNT", "").strip()
        quota_project_id = os.getenv("GCP_QUOTA_PROJECT_ID", "").strip() or primary_project

        return cls(
            project_id=primary_project,
            project_ids=effective_projects,
            folder_id=folder_id,
            organization_id=org_id,
            locations=locations,
            scope_mode=scope_mode,
            credentials_path=credentials_path,
            access_token=access_token,
            use_gcloud_auth=use_gcloud_auth,
            gcloud_account=gcloud_account,
            quota_project_id=quota_project_id,
        )


def _sign_service_account_jwt(sa_info: dict[str, Any], *, scope: str = CLOUD_PLATFORM_SCOPE) -> str:
    """Create an RS256 signed JWT assertion for Google OAuth2 service-account exchange."""
    client_email = str(sa_info.get("client_email") or "").strip()
    private_key_pem = str(sa_info.get("private_key") or "").strip()
    token_uri = str(sa_info.get("token_uri") or GOOGLE_OAUTH_TOKEN_URL).strip()
    if not client_email or not private_key_pem:
        raise ValueError("Service account JSON missing client_email or private_key")

    now = int(time.time())
    header: dict[str, Any] = {"alg": "RS256", "typ": "JWT"}
    if sa_info.get("private_key_id"):
        header["kid"] = str(sa_info["private_key_id"])

    claims: dict[str, Any] = {
        "iss": client_email,
        "sub": client_email,
        "aud": token_uri,
        "scope": scope,
        "iat": now,
        "exp": now + 3600,
    }
    signing_input = (
        f"{_b64url(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
        f"{_b64url(json.dumps(claims, separators=(',', ':')).encode('utf-8'))}"
    )

    private_key = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    signature = private_key.sign(  # type: ignore[union-attr]
        signing_input.encode("ascii"),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    return f"{signing_input}.{_b64url(signature)}"


class GCPHttpClient:
    """Dependency-injected Google Cloud REST client with auth, pagination, and 403/404 handling."""

    def __init__(
        self,
        cfg: GCPConnectorConfig,
        *,
        http_client: httpx.Client | None = None,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 20.0,
    ) -> None:
        self.cfg = cfg
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(transport=transport, timeout=timeout)
        self._cached_token: str = ""
        self._token_expires_at: float = 0.0
        self._principal_hint: str = ""
        self.permission_warnings: list[str] = []

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> "GCPHttpClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def _warn(self, message: str) -> None:
        clean = str(message or "").strip()
        if clean and clean not in self.permission_warnings:
            self.permission_warnings.append(clean)

    @property
    def principal_hint(self) -> str:
        """Return non-secret caller identifier (service account email or gcloud account) if known."""
        if self._principal_hint:
            return self._principal_hint
        if self.cfg.gcloud_account:
            return self.cfg.gcloud_account
        return "gcp-connector-caller"

    def _exchange_oauth_token(self, token_uri: str, form_data: dict[str, str]) -> str:
        resp = self._client.post(token_uri, data=form_data)
        resp.raise_for_status()
        payload = resp.json()
        token = str(payload.get("access_token") or "").strip()
        if not token:
            raise RuntimeError("OAuth2 token endpoint returned no access_token")
        expires_in = max(60, int(payload.get("expires_in") or 3600))
        self._cached_token = token
        self._token_expires_at = time.time() + expires_in - 60
        return token

    def get_access_token(self) -> str:
        """Resolve an OAuth2 bearer token using explicit configured credential modes."""
        now = time.time()
        if self._cached_token and now < self._token_expires_at:
            return self._cached_token

        if self.cfg.access_token:
            self._cached_token = self.cfg.access_token
            self._token_expires_at = now + 3000
            self._principal_hint = self._principal_hint or "explicit-access-token"
            return self._cached_token

        if self.cfg.credentials_path:
            cred_file = Path(self.cfg.credentials_path)
            if not cred_file.is_file():
                raise FileNotFoundError(f"GCP credentials file not found: {cred_file}")
            raw = json.loads(cred_file.read_text(encoding="utf-8"))
            cred_type = str(raw.get("type") or "").strip()
            if cred_type == "service_account":
                self._principal_hint = str(raw.get("client_email") or "service-account")
                assertion = _sign_service_account_jwt(raw)
                token_uri = str(raw.get("token_uri") or GOOGLE_OAUTH_TOKEN_URL).strip()
                return self._exchange_oauth_token(
                    token_uri,
                    {
                        "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                        "assertion": assertion,
                    },
                )
            if cred_type == "authorized_user":
                self._principal_hint = "authorized-user-adc"
                token_uri = str(raw.get("token_uri") or GOOGLE_OAUTH_TOKEN_URL).strip()
                return self._exchange_oauth_token(
                    token_uri,
                    {
                        "grant_type": "refresh_token",
                        "client_id": str(raw.get("client_id") or ""),
                        "client_secret": str(raw.get("client_secret") or ""),
                        "refresh_token": str(raw.get("refresh_token") or ""),
                    },
                )
            raise ValueError(f"Unsupported GCP credential JSON type: {cred_type or 'unknown'}")

        if self.cfg.use_gcloud_auth:
            cmd = ["gcloud", "auth", "print-access-token"]
            if self.cfg.gcloud_account:
                cmd.append(f"--account={self.cfg.gcloud_account}")
            try:
                proc = subprocess.run(
                    cmd,
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
            except (subprocess.CalledProcessError, OSError, subprocess.TimeoutExpired) as exc:
                raise RuntimeError(f"gcloud auth print-access-token failed: {exc}") from exc
            token = proc.stdout.strip()
            if not token:
                raise RuntimeError("gcloud auth print-access-token returned empty output")
            self._cached_token = token
            self._token_expires_at = now + 3000
            self._principal_hint = self.cfg.gcloud_account or "gcloud-cli"
            return token

        raise RuntimeError(
            "No GCP credentials configured. Set GCP_ACCESS_TOKEN, GCP_CREDENTIALS_PATH, "
            "or GCP_USE_GCLOUD_AUTH=true."
        )

    def request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        ignore_statuses: tuple[int, ...] = (403, 404),
    ) -> dict[str, Any]:
        """Execute an authenticated Google REST call, recording graceful warnings on expected status codes."""
        token = self.get_access_token()
        req_headers: dict[str, str] = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        }
        quota_proj = (self.cfg.quota_project_id or self.cfg.project_id or "").strip()
        if quota_proj:
            req_headers["X-Goog-User-Project"] = quota_proj
        if headers:
            req_headers.update(headers)

        resp = self._client.request(
            method.upper(),
            url,
            params=params,
            json=json_body,
            headers=req_headers,
        )
        if resp.status_code in ignore_statuses:
            if resp.status_code in (403, 404):
                detail = ""
                try:
                    err_obj = resp.json().get("error") or {}
                    detail = str(err_obj.get("message") or "")[:180]
                except Exception:
                    detail = resp.text[:180]
                self._warn(f"HTTP {resp.status_code} on {url}: {detail or 'access denied or API disabled'}")
            return {}
        resp.raise_for_status()
        if not resp.content:
            return {}
        data = resp.json()
        return data if isinstance(data, dict) else {}

    def paginate(
        self,
        method: str,
        url: str,
        items_key: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        page_token_param: str = "pageToken",
        page_token_in_body: bool = False,
        max_pages: int = 20,
    ) -> list[dict[str, Any]]:
        """Follow `nextPageToken` across Google REST list/search endpoints."""
        collected: list[dict[str, Any]] = []
        page_token = ""
        for _ in range(max(1, max_pages)):
            req_params = dict(params or {})
            req_body = dict(json_body) if json_body is not None else None
            if page_token:
                if page_token_in_body and req_body is not None:
                    req_body[page_token_param] = page_token
                else:
                    req_params[page_token_param] = page_token

            payload = self.request(
                method,
                url,
                params=req_params or None,
                json_body=req_body,
                headers=headers,
            )
            if not payload:
                break
            items = payload.get(items_key) or []
            if isinstance(items, list):
                collected.extend(item for item in items if isinstance(item, dict))
            next_token = str(payload.get("nextPageToken") or "").strip()
            if not next_token or next_token == page_token:
                break
            page_token = next_token
        return collected
