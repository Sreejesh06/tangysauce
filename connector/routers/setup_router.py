"""Modular click-to-configure Setup Router (`/api/setup/*`).

Decoupled from `main.py`: never imports `main`. Runtime hooks (demo-mode check,
settings store, watermark store, SCM scan trigger, cache invalidation) are
injected via `configure_setup_router(...)` or `app.state`.
"""

from __future__ import annotations

from dataclasses import dataclass
import hmac
import os
from pathlib import Path
import re
from typing import Any, Callable, Literal, Sequence
from urllib.parse import quote, urlsplit

from fastapi import APIRouter, Depends, Header, HTTPException, Request
import httpx
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt

try:
    from collectors.scm.base import scrub_secrets, validate_org_name
    from collectors.scm.bitbucket import _bitbucket_headers
    from collectors.scm.github import GITHUB_API_BASE, _github_headers
    from collectors.scm.gitlab import _gitlab_headers
    from collectors.scm.azure_devops import ADO_API_BASE, ADO_API_VERSION, _ado_headers
    from config import (
        DEFAULT_BITBUCKET_BASE_URL,
        DEFAULT_GITLAB_BASE_URL,
        DEFAULT_SENTINEL_STREAM_NAME,
        DEFAULT_SPLUNK_SOURCE,
        DEFAULT_SPLUNK_SOURCETYPE,
        IntegrationSettingsStore,
        SCMConfig,
        SiemPushConfig,
        parse_ado_org_entry,
        validate_bitbucket_workspace,
    )
    from integrations.siem_push import (
        SENTINEL_DCE_SUFFIXES,
        SentinelDcrSink,
        SiemPushError,
        SplunkHecSink,
        WebhookSink,
        _SAFE_PATH_SEGMENT_RE,
        _normalize_splunk_hec_url,
        build_test_ocsf_finding,
    )
    from net_guard import (
        OutboundUrlValidationError,
        is_valid_scm_base_url,
        validate_outbound_url,
    )
    from runtime_setup import (
        RuntimeSetupError,
        get_active_runtime_secrets,
        load_runtime_setup,
        mask_secret_hint,
        resolve_runtime_data_dir,
        sanitize_setup_url,
        update_alerts_setup,
        update_scm_setup,
        update_siem_setup,
    )
except ImportError:  # pragma: no cover
    from ..collectors.scm.base import scrub_secrets, validate_org_name
    from ..collectors.scm.bitbucket import _bitbucket_headers
    from ..collectors.scm.github import GITHUB_API_BASE, _github_headers
    from ..collectors.scm.gitlab import _gitlab_headers
    from ..collectors.scm.azure_devops import ADO_API_BASE, ADO_API_VERSION, _ado_headers
    from ..config import (
        DEFAULT_BITBUCKET_BASE_URL,
        DEFAULT_GITLAB_BASE_URL,
        DEFAULT_SENTINEL_STREAM_NAME,
        DEFAULT_SPLUNK_SOURCE,
        DEFAULT_SPLUNK_SOURCETYPE,
        IntegrationSettingsStore,
        SCMConfig,
        SiemPushConfig,
        parse_ado_org_entry,
        validate_bitbucket_workspace,
    )
    from ..integrations.siem_push import (
        SENTINEL_DCE_SUFFIXES,
        SentinelDcrSink,
        SiemPushError,
        SplunkHecSink,
        WebhookSink,
        _SAFE_PATH_SEGMENT_RE,
        _normalize_splunk_hec_url,
        build_test_ocsf_finding,
    )
    from ..net_guard import (
        OutboundUrlValidationError,
        is_valid_scm_base_url,
        validate_outbound_url,
    )
    from ..runtime_setup import (
        RuntimeSetupError,
        get_active_runtime_secrets,
        load_runtime_setup,
        mask_secret_hint,
        resolve_runtime_data_dir,
        sanitize_setup_url,
        update_alerts_setup,
        update_scm_setup,
        update_siem_setup,
    )

router = APIRouter(prefix="/api/setup", tags=["setup"])

_LOOPBACK_CLIENT_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1", "::ffff:127.0.0.1"})
_LOOPBACK_WEB_HOSTNAMES: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


@dataclass
class _SetupHooks:
    is_demo_mode: Callable[[], bool] = lambda: False
    get_settings_store: Callable[[], IntegrationSettingsStore] = IntegrationSettingsStore
    get_watermark_store: Callable[[], Any] | None = None
    get_data_dir: Callable[[], Path] | None = None
    allow_insecure_local_siem: Callable[[], bool] = lambda: False
    allow_insecure_local_scm: Callable[[], bool] = lambda: False
    on_scm_scan_trigger: Callable[[], dict[str, Any]] | None = None
    on_settings_changed: Callable[[], None] | None = None


_hooks = _SetupHooks()


def configure_setup_router(
    *,
    is_demo_mode: Callable[[], bool] | None = None,
    get_settings_store: Callable[[], IntegrationSettingsStore] | None = None,
    get_watermark_store: Callable[[], Any] | None = None,
    get_data_dir: Callable[[], Path] | None = None,
    allow_insecure_local_siem: Callable[[], bool] | None = None,
    allow_insecure_local_scm: Callable[[], bool] | None = None,
    on_scm_scan_trigger: Callable[[], dict[str, Any]] | None = None,
    on_settings_changed: Callable[[], None] | None = None,
) -> None:
    """Register runtime hooks from `main.py` without importing `main` inside the router."""
    if is_demo_mode is not None:
        _hooks.is_demo_mode = is_demo_mode
    if get_settings_store is not None:
        _hooks.get_settings_store = get_settings_store
    if get_watermark_store is not None:
        _hooks.get_watermark_store = get_watermark_store
    if get_data_dir is not None:
        _hooks.get_data_dir = get_data_dir
    if allow_insecure_local_siem is not None:
        _hooks.allow_insecure_local_siem = allow_insecure_local_siem
    if allow_insecure_local_scm is not None:
        _hooks.allow_insecure_local_scm = allow_insecure_local_scm
    if on_scm_scan_trigger is not None:
        _hooks.on_scm_scan_trigger = on_scm_scan_trigger
    if on_settings_changed is not None:
        _hooks.on_settings_changed = on_settings_changed


def _extract_header_hostname(raw_value: str) -> tuple[str, str]:
    """Return `(scheme, hostname)` for an Origin/Referer header, or `("", "")` if malformed."""
    text = str(raw_value or "").strip()
    if not text or text.lower() == "null":
        return "", ""
    try:
        parsed = urlsplit(text)
    except ValueError:
        return "", ""
    return parsed.scheme.lower(), (parsed.hostname or "").lower().strip("[]")


def _extract_host_header_hostname(raw_host: str) -> str:
    text = str(raw_host or "").strip()
    if not text:
        return ""
    try:
        parsed = urlsplit(f"http://{text}")
    except ValueError:
        return ""
    return (parsed.hostname or "").lower().strip("[]")


def enforce_loopback_origin(request: Request) -> None:
    """Allow requests only from loopback peers with loopback Host and Origin/Referer headers."""
    raw_client = (request.client.host if request.client else "") or ""
    clean_client = raw_client.strip().lower().strip("[]").split("%", 1)[0]
    raw_host_hdr = (request.headers.get("host") or "").strip()
    host_hostname = _extract_host_header_hostname(raw_host_hdr)

    is_testclient = clean_client == "testclient" and host_hostname == "testserver"
    is_loopback_peer = clean_client in _LOOPBACK_CLIENT_HOSTS
    if not (is_loopback_peer or is_testclient):
        raise HTTPException(
            status_code=403,
            detail="Loopback client address is required when AISPM_INTEGRATION_TOKEN is unset.",
        )

    if raw_host_hdr:
        allowed_hosts = set(_LOOPBACK_WEB_HOSTNAMES)
        if is_testclient:
            allowed_hosts.add("testserver")
        if host_hostname not in allowed_hosts:
            raise HTTPException(
                status_code=403,
                detail="Non-loopback Host header is not permitted.",
            )

    for header_name in ("origin", "referer"):
        raw_hdr = (request.headers.get(header_name) or "").strip()
        if not raw_hdr:
            continue
        scheme, hdr_host = _extract_header_hostname(raw_hdr)
        if scheme not in ("http", "https") or hdr_host not in _LOOPBACK_WEB_HOSTNAMES:
            raise HTTPException(
                status_code=403,
                detail=f"Cross-origin {header_name.title()} header is blocked.",
            )


def require_setup_auth(
    request: Request,
    x_aispm_token: str | None = Header(default=None),
) -> None:
    """Authenticate setup mutations/tests/scans via `X-AISPM-Token` or loopback+Origin guard."""
    expected = os.getenv("AISPM_INTEGRATION_TOKEN", "").strip()
    if expected:
        if not x_aispm_token or not hmac.compare_digest(x_aispm_token, expected):
            raise HTTPException(status_code=401, detail="Invalid or missing X-AISPM-Token.")
        return
    enforce_loopback_origin(request)


def require_loopback_or_token(
    request: Request,
    x_aispm_token: str | None = Header(default=None),
) -> None:
    """Enforce `X-AISPM-Token` if supplied when configured, otherwise loopback+Origin guard."""
    expected = os.getenv("AISPM_INTEGRATION_TOKEN", "").strip()
    if expected and x_aispm_token is not None:
        if not x_aispm_token or not hmac.compare_digest(x_aispm_token, expected):
            raise HTTPException(status_code=401, detail="Invalid X-AISPM-Token.")
        return
    enforce_loopback_origin(request)


def _is_demo_mode(request: Request) -> bool:
    app_override = getattr(request.app.state, "is_demo_mode", None)
    if callable(app_override):
        return bool(app_override())
    return bool(_hooks.is_demo_mode())


def _require_live_mode(request: Request) -> None:
    if _is_demo_mode(request):
        raise HTTPException(
            status_code=409,
            detail="Setup changes, connectivity tests, and scans are unavailable in demo mode.",
        )


def _data_dir(request: Request) -> Path:
    app_override = getattr(request.app.state, "data_dir", None)
    if app_override is not None:
        return Path(app_override)
    if _hooks.get_data_dir is not None:
        return Path(_hooks.get_data_dir())
    return resolve_runtime_data_dir()


def _settings_store(request: Request) -> IntegrationSettingsStore:
    app_override = getattr(request.app.state, "integration_settings_store", None)
    if isinstance(app_override, IntegrationSettingsStore):
        return app_override
    return _hooks.get_settings_store()


def _allow_local_siem(request: Request) -> bool:
    if getattr(request.app.state, "allow_insecure_local_siem_for_tests", False):
        return True
    return bool(_hooks.allow_insecure_local_siem())


def _allow_local_scm(request: Request) -> bool:
    if getattr(request.app.state, "allow_insecure_local_scm_for_tests", False):
        return True
    if getattr(request.app.state, "allow_insecure_local_siem_for_tests", False):
        return True
    return bool(_hooks.allow_insecure_local_scm())


def _notify_settings_changed(request: Request) -> None:
    app_cb = getattr(request.app.state, "on_settings_changed", None)
    if callable(app_cb):
        app_cb()
    elif _hooks.on_settings_changed is not None:
        _hooks.on_settings_changed()


def _build_overview_payload(
    request: Request,
    *,
    auth_required: bool,
    unlocked: bool,
) -> dict[str, Any]:
    demo_mode = _is_demo_mode(request)
    if not unlocked:
        return {
            "auth_required": auth_required,
            "unlocked": False,
            "demo_mode": demo_mode,
        }

    data_dir = _data_dir(request)
    try:
        rt_data = load_runtime_setup(data_dir=data_dir)
    except RuntimeSetupError:
        rt_data = {"scm": {}, "alerts": {}, "siem": {}}

    rt_scm = rt_data.get("scm") if isinstance(rt_data.get("scm"), dict) else {}
    scm_cfg = SCMConfig.from_env(allow_insecure_local_for_tests=_allow_local_scm(request))
    siem_cfg = SiemPushConfig.from_env()
    store = _settings_store(request)
    toggles = store.get_toggles()
    public_sinks = siem_cfg.public_summary()

    wm_summary: dict[str, Any] | None = None
    wm_override = getattr(request.app.state, "siem_watermark_store", None)
    wm_store = wm_override if wm_override is not None else (
        _hooks.get_watermark_store() if _hooks.get_watermark_store is not None else None
    )
    if wm_store is not None and hasattr(wm_store, "summary"):
        try:
            wm_summary = wm_store.summary()
        except Exception:  # noqa: BLE001
            wm_summary = None

    local_repo_val = (
        str(rt_scm.get("local_repo_path") or "").strip()
        if "local_repo_path" in rt_scm
        else os.getenv("CONNECTOR_LOCAL_REPO_PATH", "").strip()
    )

    bb_has_token = bool(scm_cfg.bitbucket_token)
    bb_has_app_pw = bool(scm_cfg.bitbucket_app_password)
    raw_bb_mode = str(rt_scm.get("bitbucket_auth_mode") or "").strip()
    if raw_bb_mode in ("token", "app_password"):
        bb_auth_mode = raw_bb_mode
    elif (bb_has_app_pw or scm_cfg.bitbucket_username) and not bb_has_token:
        bb_auth_mode = "app_password"
    else:
        bb_auth_mode = "token"

    ado_org_strings = [f"{org}/{proj}" if proj else org for org, proj in scm_cfg.ado_orgs]

    return {
        "auth_required": auth_required,
        "unlocked": True,
        "demo_mode": demo_mode,
        "azure_connector_client_id": siem_cfg.connector_client_id,
        "scm": {
            "github": {
                "configured": bool(scm_cfg.github_orgs),
                "orgs": list(scm_cfg.github_orgs),
                "has_token": bool(scm_cfg.github_token),
                "token_hint": mask_secret_hint(scm_cfg.github_token),
            },
            "gitlab": {
                "configured": bool(scm_cfg.gitlab_groups),
                "groups": list(scm_cfg.gitlab_groups),
                "base_url": sanitize_setup_url(scm_cfg.gitlab_base_url) or DEFAULT_GITLAB_BASE_URL,
                "has_token": bool(scm_cfg.gitlab_token),
                "token_hint": mask_secret_hint(scm_cfg.gitlab_token),
            },
            "bitbucket": {
                "configured": bool(scm_cfg.bitbucket_workspaces),
                "workspaces": list(scm_cfg.bitbucket_workspaces),
                "base_url": sanitize_setup_url(scm_cfg.bitbucket_base_url) or DEFAULT_BITBUCKET_BASE_URL,
                "username": scm_cfg.bitbucket_username,
                "auth_mode": bb_auth_mode,
                "has_token": bb_has_token,
                "has_app_password": bb_has_app_pw,
                "token_hint": mask_secret_hint(scm_cfg.bitbucket_token),
                "app_password_hint": mask_secret_hint(scm_cfg.bitbucket_app_password),
            },
            "ado": {
                "configured": bool(scm_cfg.ado_orgs),
                "orgs": ado_org_strings,
                "has_pat": bool(scm_cfg.ado_pat),
                "has_bearer_token": bool(scm_cfg.ado_bearer_token),
                "pat_hint": mask_secret_hint(scm_cfg.ado_pat),
                "bearer_token_hint": mask_secret_hint(scm_cfg.ado_bearer_token),
            },
            "local_repo_path": local_repo_val,
        },
        "alerts": {
            "defender_alerts_pull_enabled": bool(toggles.get("defender_alerts_pull_enabled", False)),
            "sentinel_alerts_pull_enabled": bool(toggles.get("sentinel_alerts_pull_enabled", False)),
            "guardduty_alerts_pull_enabled": bool(toggles.get("guardduty_alerts_pull_enabled", False)),
            "scc_alerts_pull_enabled": bool(toggles.get("scc_alerts_pull_enabled", False)),
            "alert_lookback_hours": int(siem_cfg.alert_lookback_hours),
            "sentinel_workspace_ids": list(siem_cfg.sentinel_workspace_ids),
        },
        "siem": {
            "siem_push_enabled": bool(toggles.get("siem_push_enabled", False)),
            "siem_push_webhook_enabled": bool(toggles.get("siem_push_webhook_enabled", False)),
            "siem_push_sentinel_enabled": bool(toggles.get("siem_push_sentinel_enabled", False)),
            "siem_push_splunk_enabled": bool(toggles.get("siem_push_splunk_enabled", False)),
            "webhook": {
                "configured": bool(public_sinks["webhook"]["configured"]),
                "url": sanitize_setup_url(siem_cfg.webhook_url),
                "has_secret": bool(siem_cfg.webhook_secret),
                "secret_hint": mask_secret_hint(siem_cfg.webhook_secret),
            },
            "sentinel_dcr": {
                "configured": bool(public_sinks["sentinel_dcr"]["configured"]),
                "dce_url": sanitize_setup_url(siem_cfg.sentinel_dce_url),
                "dcr_immutable_id": siem_cfg.sentinel_dcr_immutable_id,
                "stream_name": siem_cfg.sentinel_stream_name,
                "tenant_id": siem_cfg.sentinel_push_tenant_id,
                "client_id": siem_cfg.sentinel_push_client_id,
                "has_client_secret": bool(siem_cfg.sentinel_push_client_secret),
                "client_secret_hint": mask_secret_hint(siem_cfg.sentinel_push_client_secret),
                "identity_isolated": bool(public_sinks["sentinel_dcr"]["identity_isolated"]),
            },
            "splunk_hec": {
                "configured": bool(public_sinks["splunk_hec"]["configured"]),
                "url": sanitize_setup_url(siem_cfg.splunk_hec_url),
                "has_token": bool(siem_cfg.splunk_hec_token),
                "token_hint": mask_secret_hint(siem_cfg.splunk_hec_token),
                "index": siem_cfg.splunk_hec_index,
                "source": siem_cfg.splunk_hec_source,
                "sourcetype": siem_cfg.splunk_hec_sourcetype,
            },
            "watermarks": wm_summary,
        },
    }


# --------------------------------------------------------------------------- #
# Pydantic Request Schemas
# --------------------------------------------------------------------------- #
class ScmSetupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    github_orgs: list[str] | None = None
    github_token: str | None = None
    gitlab_groups: list[str] | None = None
    gitlab_base_url: str | None = None
    gitlab_token: str | None = None
    bitbucket_workspaces: list[str] | None = None
    bitbucket_base_url: str | None = None
    bitbucket_auth_mode: Literal["token", "app_password"] | None = None
    bitbucket_token: str | None = None
    bitbucket_username: str | None = None
    bitbucket_app_password: str | None = None
    ado_orgs: list[str] | None = None
    ado_pat: str | None = None
    ado_bearer_token: str | None = None
    local_repo_path: str | None = None
    clear_tokens: list[str] = Field(default_factory=list)


class ScmTestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: Literal["github", "gitlab", "bitbucket", "azure_devops", "ado"]
    orgs: list[str] | None = None
    groups: list[str] | None = None
    workspaces: list[str] | None = None
    base_url: str | None = None
    token: str | None = None
    auth_mode: Literal["token", "app_password"] | None = None
    username: str | None = None
    app_password: str | None = None
    pat: str | None = None
    bearer_token: str | None = None


class ScmDiscoverRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: Literal["github", "gitlab", "bitbucket"]
    base_url: str | None = None
    token: str | None = None
    username: str | None = None
    app_password: str | None = None
    auth_mode: Literal["token", "app_password"] | None = None


class AlertsSetupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    defender_alerts_pull_enabled: StrictBool | None = None
    sentinel_alerts_pull_enabled: StrictBool | None = None
    guardduty_alerts_pull_enabled: StrictBool | None = None
    scc_alerts_pull_enabled: StrictBool | None = None
    alert_lookback_hours: StrictInt | None = None
    sentinel_workspace_ids: list[str] | None = None


class SiemSetupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    siem_push_enabled: StrictBool | None = None
    siem_push_webhook_enabled: StrictBool | None = None
    siem_push_sentinel_enabled: StrictBool | None = None
    siem_push_splunk_enabled: StrictBool | None = None
    webhook_url: str | None = None
    webhook_secret: str | None = None
    sentinel_dce_url: str | None = None
    sentinel_dcr_immutable_id: str | None = None
    sentinel_stream_name: str | None = None
    sentinel_push_tenant_id: str | None = None
    sentinel_push_client_id: str | None = None
    sentinel_push_client_secret: str | None = None
    splunk_hec_url: str | None = None
    splunk_hec_token: str | None = None
    splunk_hec_index: str | None = None
    splunk_hec_source: str | None = None
    splunk_hec_sourcetype: str | None = None
    clear_tokens: list[str] = Field(default_factory=list)


class SiemTestRequest(SiemSetupRequest):
    sinks: list[Literal["webhook", "sentinel_dcr", "splunk_hec"]] | None = None


# --------------------------------------------------------------------------- #
# Validation & Secret Helpers
# --------------------------------------------------------------------------- #
def _validate_scm_base_url_or_422(
    raw_url: str,
    *,
    label: str,
    allow_insecure_local: bool,
) -> str:
    cleaned = str(raw_url or "").strip()
    if not cleaned:
        return ""
    if not is_valid_scm_base_url(cleaned, allow_insecure_local_for_tests=allow_insecure_local):
        raise HTTPException(
            status_code=422,
            detail=f"{label} failed outbound SSRF / HTTPS validation.",
        )
    try:
        validate_outbound_url(
            cleaned,
            allow_insecure_local_for_tests=allow_insecure_local,
            require_dns_resolution=False,
        )
    except OutboundUrlValidationError as exc:
        raise HTTPException(status_code=422, detail=f"{label}: {exc}") from exc
    return sanitize_setup_url(cleaned).rstrip("/")


def _normalize_compare_url(url: str) -> str:
    return sanitize_setup_url(url).rstrip("/").lower()


def _resolve_url_bound_secret(
    draft_secret: str | None,
    stored_secret: str,
    *,
    url_changed: bool,
    label: str,
) -> str:
    cleaned_draft = str(draft_secret or "").strip()
    if cleaned_draft:
        return cleaned_draft
    if url_changed:
        if stored_secret:
            raise HTTPException(
                status_code=422,
                detail=(
                    f"Target URL changed from saved configuration; provide {label} "
                    "explicitly to prevent sending stored credentials to a different endpoint."
                ),
            )
        return ""
    return stored_secret


def _validate_no_control_chars(value: str, *, field_name: str) -> str:
    cleaned = str(value or "").strip()
    if cleaned and _CONTROL_CHAR_RE.search(cleaned):
        raise HTTPException(status_code=422, detail=f"{field_name} contains invalid control characters.")
    return cleaned


def _validate_scm_payload(req: ScmSetupRequest, *, allow_local: bool) -> dict[str, Any]:
    updates: dict[str, Any] = {}

    if req.github_orgs is not None:
        cleaned_gh: list[str] = []
        for item in req.github_orgs:
            reason = validate_org_name(item, allow_slash=False)
            if reason is not None:
                raise HTTPException(status_code=422, detail=f"Invalid GitHub org {item!r}: {reason}")
            cleaned = item.strip().rstrip("/")
            if cleaned not in cleaned_gh:
                cleaned_gh.append(cleaned)
        updates["github_orgs"] = cleaned_gh

    if req.gitlab_groups is not None:
        cleaned_gl: list[str] = []
        for item in req.gitlab_groups:
            reason = validate_org_name(item, allow_slash=True)
            if reason is not None:
                raise HTTPException(status_code=422, detail=f"Invalid GitLab group {item!r}: {reason}")
            cleaned = item.strip().rstrip("/")
            if cleaned not in cleaned_gl:
                cleaned_gl.append(cleaned)
        updates["gitlab_groups"] = cleaned_gl

    if req.bitbucket_workspaces is not None:
        cleaned_bb: list[str] = []
        for item in req.bitbucket_workspaces:
            reason = validate_bitbucket_workspace(item)
            if reason is not None:
                raise HTTPException(status_code=422, detail=f"Invalid Bitbucket workspace {item!r}: {reason}")
            cleaned = item.strip().rstrip("/")
            if cleaned not in cleaned_bb:
                cleaned_bb.append(cleaned)
        updates["bitbucket_workspaces"] = cleaned_bb

    if req.ado_orgs is not None:
        cleaned_ado: list[str] = []
        for item in req.ado_orgs:
            parsed = parse_ado_org_entry(item)
            if parsed is None:
                raise HTTPException(status_code=422, detail=f"Invalid Azure DevOps org {item!r}")
            norm = f"{parsed[0]}/{parsed[1]}" if parsed[1] else parsed[0]
            if norm not in cleaned_ado:
                cleaned_ado.append(norm)
        updates["ado_orgs"] = cleaned_ado

    if req.gitlab_base_url is not None:
        updates["gitlab_base_url"] = _validate_scm_base_url_or_422(
            req.gitlab_base_url,
            label="gitlab_base_url",
            allow_insecure_local=allow_local,
        )

    if req.bitbucket_base_url is not None:
        updates["bitbucket_base_url"] = _validate_scm_base_url_or_422(
            req.bitbucket_base_url,
            label="bitbucket_base_url",
            allow_insecure_local=allow_local,
        )

    if req.bitbucket_auth_mode is not None:
        updates["bitbucket_auth_mode"] = req.bitbucket_auth_mode
    if req.bitbucket_username is not None:
        updates["bitbucket_username"] = _validate_no_control_chars(
            req.bitbucket_username, field_name="bitbucket_username"
        )
    if req.local_repo_path is not None:
        local_clean = _validate_no_control_chars(req.local_repo_path, field_name="local_repo_path")
        if ".." in Path(local_clean).parts:
            raise HTTPException(status_code=422, detail="local_repo_path must not contain '..' segments.")
        updates["local_repo_path"] = local_clean

    for secret_key in (
        "github_token",
        "gitlab_token",
        "bitbucket_token",
        "bitbucket_app_password",
        "ado_pat",
        "ado_bearer_token",
    ):
        val = getattr(req, secret_key)
        if val is not None:
            updates[secret_key] = val

    return updates


# --------------------------------------------------------------------------- #
# Routes
# --------------------------------------------------------------------------- #
@router.get("/overview")
def get_setup_overview(
    request: Request,
    x_aispm_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Return non-secret click-to-configure state (withholding URLs/orgs until unlocked)."""
    expected = os.getenv("AISPM_INTEGRATION_TOKEN", "").strip()
    if expected:
        if x_aispm_token is not None:
            if not x_aispm_token or not hmac.compare_digest(x_aispm_token, expected):
                raise HTTPException(status_code=401, detail="Invalid X-AISPM-Token.")
            return _build_overview_payload(request, auth_required=True, unlocked=True)
        return _build_overview_payload(request, auth_required=True, unlocked=False)

    enforce_loopback_origin(request)
    return _build_overview_payload(request, auth_required=False, unlocked=True)


@router.put("/scm")
@router.post("/scm", include_in_schema=False)
def put_scm_setup(
    req: ScmSetupRequest,
    request: Request,
    _auth: None = Depends(require_setup_auth),
) -> dict[str, Any]:
    """Persist SCM org/group/workspace/URL settings and write-only secrets atomically."""
    _require_live_mode(request)
    updates = _validate_scm_payload(req, allow_local=_allow_local_scm(request))
    try:
        update_scm_setup(updates, clear_tokens=req.clear_tokens, data_dir=_data_dir(request))
    except RuntimeSetupError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _notify_settings_changed(request)
    auth_required = bool(os.getenv("AISPM_INTEGRATION_TOKEN", "").strip())
    return _build_overview_payload(request, auth_required=auth_required, unlocked=True)


def _probe_scm_target(
    client: httpx.Client,
    *,
    url: str,
    headers: dict[str, str],
    allow_insecure_local: bool,
    secrets: tuple[str, ...],
) -> tuple[bool, int | None, int | None, str, dict[str, Any] | list[Any] | None]:
    try:
        validate_outbound_url(
            url,
            allow_insecure_local_for_tests=allow_insecure_local,
            require_dns_resolution=True,
        )
    except OutboundUrlValidationError as exc:
        return False, None, None, scrub_secrets(str(exc), secrets), None

    try:
        resp = client.get(url, headers=headers)
    except httpx.HTTPError as exc:
        return False, None, None, scrub_secrets(f"{type(exc).__name__}: {exc}", secrets), None

    if 200 <= resp.status_code < 300:
        try:
            body = resp.json()
        except ValueError:
            body = None
        return True, resp.status_code, None, "Connected", body

    detail = ""
    try:
        err_json = resp.json()
        if isinstance(err_json, dict):
            detail = str(err_json.get("message") or err_json.get("error") or "").strip()
    except ValueError:
        detail = ""
    msg = f"HTTP {resp.status_code}" + (f": {detail}" if detail else "")
    return False, resp.status_code, None, scrub_secrets(msg, secrets), None


@router.post("/scm/test")
def test_scm_connection(
    req: ScmTestRequest,
    request: Request,
    _auth: None = Depends(require_setup_auth),
) -> dict[str, Any]:
    """Validate draft/saved SCM connectivity safely without leaking saved secrets to new URLs."""
    _require_live_mode(request)
    allow_local = _allow_local_scm(request)
    cfg = SCMConfig.from_env(allow_insecure_local_for_tests=allow_local)
    provider = "azure_devops" if req.provider == "ado" else req.provider
    results: list[dict[str, Any]] = []

    active_secrets = set(get_active_runtime_secrets(data_dir=_data_dir(request)))
    for candidate in (req.token, req.app_password, req.pat, req.bearer_token):
        if candidate and candidate.strip():
            active_secrets.add(candidate.strip())
    if req.username and req.app_password:
        active_secrets.add(f"{req.username.strip()}:{req.app_password.strip()}")
    secret_tuple = tuple(active_secrets)

    if provider == "github":
        saved_base = GITHUB_API_BASE
        draft_base = (
            _validate_scm_base_url_or_422(req.base_url, label="base_url", allow_insecure_local=allow_local)
            if req.base_url is not None and req.base_url.strip()
            else saved_base
        )
        url_changed = _normalize_compare_url(draft_base) != _normalize_compare_url(saved_base)
        token = _resolve_url_bound_secret(
            req.token,
            cfg.github_token,
            url_changed=url_changed,
            label="token",
        )
        if token:
            active_secrets.add(token)
        secret_tuple = tuple(active_secrets)
        targets = req.orgs if req.orgs is not None else list(cfg.github_orgs)
        if not targets:
            return {
                "ok": False,
                "provider": "github",
                "message": "Add at least one GitHub organization to test.",
                "results": [],
            }
        headers = _github_headers(token)
        with httpx.Client(timeout=10.0, follow_redirects=False) as client:
            for org in targets:
                reason = validate_org_name(org, allow_slash=False)
                if reason is not None:
                    results.append({"org": org, "ok": False, "status": 422, "repo_count": None, "message": reason})
                    continue
                clean_org = org.strip().rstrip("/")
                url = f"{draft_base.rstrip('/')}/orgs/{quote(clean_org, safe='')}/repos?type=all&per_page=100"
                ok, status, _, msg, body = _probe_scm_target(
                    client,
                    url=url,
                    headers=headers,
                    allow_insecure_local=allow_local,
                    secrets=secret_tuple,
                )
                repo_count = len(body) if ok and isinstance(body, list) else None
                results.append({"org": clean_org, "ok": ok, "status": status, "repo_count": repo_count, "message": msg})

    elif provider == "gitlab":
        saved_base = cfg.gitlab_base_url or DEFAULT_GITLAB_BASE_URL
        draft_base = (
            _validate_scm_base_url_or_422(req.base_url, label="base_url", allow_insecure_local=allow_local)
            if req.base_url is not None and req.base_url.strip()
            else saved_base
        )
        url_changed = _normalize_compare_url(draft_base) != _normalize_compare_url(saved_base)
        token = _resolve_url_bound_secret(
            req.token,
            cfg.gitlab_token,
            url_changed=url_changed,
            label="token",
        )
        if token:
            active_secrets.add(token)
        secret_tuple = tuple(active_secrets)
        targets = req.groups if req.groups is not None else list(cfg.gitlab_groups)
        if not targets:
            return {
                "ok": False,
                "provider": "gitlab",
                "message": "Add at least one GitLab group to test.",
                "results": [],
            }
        headers = _gitlab_headers(token)
        with httpx.Client(timeout=10.0, follow_redirects=False) as client:
            for grp in targets:
                reason = validate_org_name(grp, allow_slash=True)
                if reason is not None:
                    results.append({"org": grp, "ok": False, "status": 422, "repo_count": None, "message": reason})
                    continue
                clean_grp = grp.strip().rstrip("/")
                url = (
                    f"{draft_base.rstrip('/')}/api/v4/groups/{quote(clean_grp, safe='')}/projects"
                    "?include_subgroups=true&archived=false&per_page=100"
                )
                ok, status, _, msg, body = _probe_scm_target(
                    client,
                    url=url,
                    headers=headers,
                    allow_insecure_local=allow_local,
                    secrets=secret_tuple,
                )
                repo_count = len(body) if ok and isinstance(body, list) else None
                results.append({"org": clean_grp, "ok": ok, "status": status, "repo_count": repo_count, "message": msg})

    elif provider == "bitbucket":
        saved_base = cfg.bitbucket_base_url or DEFAULT_BITBUCKET_BASE_URL
        draft_base = (
            _validate_scm_base_url_or_422(req.base_url, label="base_url", allow_insecure_local=allow_local)
            if req.base_url is not None and req.base_url.strip()
            else saved_base
        )
        url_changed = _normalize_compare_url(draft_base) != _normalize_compare_url(saved_base)
        auth_mode = req.auth_mode or ("app_password" if (req.username or cfg.bitbucket_username) and not (req.token or cfg.bitbucket_token) else "token")

        bb_token = ""
        bb_user = ""
        bb_pw = ""
        if auth_mode == "app_password":
            bb_user = (req.username if req.username is not None else cfg.bitbucket_username).strip()
            bb_pw = _resolve_url_bound_secret(
                req.app_password,
                cfg.bitbucket_app_password,
                url_changed=url_changed,
                label="app_password",
            )
            if bb_pw:
                active_secrets.add(bb_pw)
            if bb_user and bb_pw:
                active_secrets.add(f"{bb_user}:{bb_pw}")
        else:
            bb_token = _resolve_url_bound_secret(
                req.token,
                cfg.bitbucket_token,
                url_changed=url_changed,
                label="token",
            )
            if bb_token:
                active_secrets.add(bb_token)
        secret_tuple = tuple(active_secrets)

        targets = req.workspaces if req.workspaces is not None else list(cfg.bitbucket_workspaces)
        if not targets:
            return {
                "ok": False,
                "provider": "bitbucket",
                "message": "Add at least one Bitbucket workspace to test.",
                "results": [],
            }
        headers = _bitbucket_headers(token=bb_token, username=bb_user, app_password=bb_pw)
        with httpx.Client(timeout=10.0, follow_redirects=False) as client:
            for ws in targets:
                reason = validate_bitbucket_workspace(ws)
                if reason is not None:
                    results.append({"org": ws, "ok": False, "status": 422, "repo_count": None, "message": reason})
                    continue
                clean_ws = ws.strip().rstrip("/")
                url = f"{draft_base.rstrip('/')}/repositories/{quote(clean_ws, safe='')}?pagelen=50"
                ok, status, _, msg, body = _probe_scm_target(
                    client,
                    url=url,
                    headers=headers,
                    allow_insecure_local=allow_local,
                    secrets=secret_tuple,
                )
                repo_count = None
                if ok and isinstance(body, dict):
                    vals = body.get("values")
                    if isinstance(body.get("size"), int):
                        repo_count = body["size"]
                    elif isinstance(vals, list):
                        repo_count = len(vals)
                results.append({"org": clean_ws, "ok": ok, "status": status, "repo_count": repo_count, "message": msg})

    else:  # azure_devops
        saved_base = ADO_API_BASE
        draft_base = (
            _validate_scm_base_url_or_422(req.base_url, label="base_url", allow_insecure_local=allow_local)
            if req.base_url is not None and req.base_url.strip()
            else saved_base
        )
        url_changed = _normalize_compare_url(draft_base) != _normalize_compare_url(saved_base)
        pat = _resolve_url_bound_secret(req.pat, cfg.ado_pat, url_changed=url_changed, label="pat")
        bearer = _resolve_url_bound_secret(
            req.bearer_token, cfg.ado_bearer_token, url_changed=url_changed, label="bearer_token"
        )
        if pat:
            active_secrets.add(pat)
        if bearer:
            active_secrets.add(bearer)
        secret_tuple = tuple(active_secrets)
        targets = req.orgs if req.orgs is not None else [f"{o}/{p}" if p else o for o, p in cfg.ado_orgs]
        if not targets:
            return {
                "ok": False,
                "provider": "azure_devops",
                "message": "Add at least one Azure DevOps org to test.",
                "results": [],
            }
        headers = _ado_headers(pat=pat, bearer=bearer)
        with httpx.Client(timeout=10.0, follow_redirects=False) as client:
            for entry in targets:
                parsed = parse_ado_org_entry(entry)
                if parsed is None:
                    results.append({"org": entry, "ok": False, "status": 422, "repo_count": None, "message": "Invalid ADO org"})
                    continue
                org_name = parsed[0]
                url = f"{draft_base.rstrip('/')}/{quote(org_name, safe='')}/_apis/projects?api-version={ADO_API_VERSION}"
                ok, status, _, msg, body = _probe_scm_target(
                    client,
                    url=url,
                    headers=headers,
                    allow_insecure_local=allow_local,
                    secrets=secret_tuple,
                )
                repo_count = len(body.get("value") or []) if ok and isinstance(body, dict) and isinstance(body.get("value"), list) else None
                results.append({"org": entry, "ok": ok, "status": status, "repo_count": repo_count, "message": msg})

    all_ok = bool(results) and all(bool(r.get("ok")) for r in results)
    return {
        "ok": all_ok,
        "provider": provider,
        "message": "Connection verified." if all_ok else "One or more targets failed connection check.",
        "results": results,
    }


def _extract_discovered_names(
    records: list[Any],
    keys: tuple[str, ...],
    secrets: tuple[str, ...],
) -> list[str]:
    """Extract deduplicated non-empty identifiers from API response records."""
    items: list[str] = []
    seen: set[str] = set()
    for entry in records:
        if not isinstance(entry, dict):
            continue
        raw = ""
        for key in keys:
            candidate = str(entry.get(key) or "").strip()
            if candidate:
                raw = candidate
                break
        if not raw:
            continue
        cleaned = scrub_secrets(raw, secrets)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            items.append(cleaned)
    return items


def _build_discover_secrets(
    *,
    extra_secrets: Sequence[str] = (),
    token: str = "",
    username: str = "",
    app_password: str = "",
) -> tuple[str, ...]:
    pool: set[str] = {str(s).strip() for s in extra_secrets if str(s or "").strip()}
    for cand in (token, app_password):
        if cand and cand.strip():
            pool.add(cand.strip())
    if username.strip() and app_password.strip():
        pool.add(f"{username.strip()}:{app_password.strip()}")
    return tuple(pool)


def _validate_discover_base_url(
    base_url: str,
    *,
    allow_insecure_local_for_tests: bool,
) -> str:
    cleaned = sanitize_setup_url(str(base_url or "").strip()).rstrip("/")
    if not cleaned or not is_valid_scm_base_url(
        str(base_url or "").strip(),
        allow_insecure_local_for_tests=allow_insecure_local_for_tests,
    ):
        raise OutboundUrlValidationError("SCM base_url failed outbound SSRF / HTTPS validation.")
    validate_outbound_url(
        cleaned,
        allow_insecure_local_for_tests=allow_insecure_local_for_tests,
        require_dns_resolution=False,
    )
    return cleaned


def discover_github_orgs(
    *,
    token: str = "",
    base_url: str = GITHUB_API_BASE,
    allow_insecure_local_for_tests: bool = False,
    extra_secrets: Sequence[str] = (),
) -> dict[str, Any]:
    """Discover GitHub organizations accessible to `token` via `/user/orgs` (and `/user` hint)."""
    secret_tuple = _build_discover_secrets(extra_secrets=extra_secrets, token=token)
    try:
        clean_base = _validate_discover_base_url(
            base_url or GITHUB_API_BASE,
            allow_insecure_local_for_tests=allow_insecure_local_for_tests,
        )
    except OutboundUrlValidationError as exc:
        return {
            "ok": False,
            "provider": "github",
            "items": [],
            "message": scrub_secrets(str(exc), secret_tuple),
        }

    headers = _github_headers(token.strip())
    with httpx.Client(timeout=10.0, follow_redirects=False) as client:
        ok, status, _, msg, body = _probe_scm_target(
            client,
            url=f"{clean_base}/user/orgs?per_page=100",
            headers=headers,
            allow_insecure_local=allow_insecure_local_for_tests,
            secrets=secret_tuple,
        )
        if not ok or not isinstance(body, list):
            err_msg = msg if not ok else f"Unexpected GitHub /user/orgs payload (HTTP {status})."
            return {
                "ok": False,
                "provider": "github",
                "items": [],
                "message": scrub_secrets(err_msg, secret_tuple),
            }

        items = _extract_discovered_names(body, ("login",), secret_tuple)
        if items:
            return {
                "ok": True,
                "provider": "github",
                "items": items,
                "message": f"Discovered {len(items)} GitHub organization(s).",
            }

        user_ok, _, _, _, user_body = _probe_scm_target(
            client,
            url=f"{clean_base}/user",
            headers=headers,
            allow_insecure_local=allow_insecure_local_for_tests,
            secrets=secret_tuple,
        )
        user_login = ""
        if user_ok and isinstance(user_body, dict):
            raw_login = scrub_secrets(str(user_body.get("login") or "").strip(), secret_tuple)
            if validate_org_name(raw_login) is None:
                user_login = raw_login
        hint_msg = (
            f"Authenticated as @{user_login}, but no GitHub organizations were returned. "
            f"Add @{user_login} to scan personal repositories, or grant read:org to discover organizations."
            if user_login
            else "Connected, but no GitHub organizations were returned."
        )
        result: dict[str, Any] = {
            "ok": True,
            "provider": "github",
            "items": [],
            "message": scrub_secrets(hint_msg, secret_tuple),
        }
        if user_login:
            result["user_login"] = user_login
        return result


def discover_gitlab_groups(
    *,
    token: str = "",
    base_url: str = DEFAULT_GITLAB_BASE_URL,
    allow_insecure_local_for_tests: bool = False,
    extra_secrets: Sequence[str] = (),
) -> dict[str, Any]:
    """Discover GitLab groups with Reporter+ access (`min_access_level=20`)."""
    secret_tuple = _build_discover_secrets(extra_secrets=extra_secrets, token=token)
    try:
        clean_base = _validate_discover_base_url(
            base_url or DEFAULT_GITLAB_BASE_URL,
            allow_insecure_local_for_tests=allow_insecure_local_for_tests,
        )
    except OutboundUrlValidationError as exc:
        return {
            "ok": False,
            "provider": "gitlab",
            "items": [],
            "message": scrub_secrets(str(exc), secret_tuple),
        }

    headers = _gitlab_headers(token.strip())
    with httpx.Client(timeout=10.0, follow_redirects=False) as client:
        ok, status, _, msg, body = _probe_scm_target(
            client,
            url=f"{clean_base}/api/v4/groups?min_access_level=20&per_page=100",
            headers=headers,
            allow_insecure_local=allow_insecure_local_for_tests,
            secrets=secret_tuple,
        )
    if not ok or not isinstance(body, list):
        err_msg = msg if not ok else f"Unexpected GitLab /api/v4/groups payload (HTTP {status})."
        return {
            "ok": False,
            "provider": "gitlab",
            "items": [],
            "message": scrub_secrets(err_msg, secret_tuple),
        }
    items = _extract_discovered_names(body, ("full_path", "path"), secret_tuple)
    msg_out = (
        f"Discovered {len(items)} GitLab group(s)."
        if items
        else "Connected, but no GitLab groups with Reporter+ access were found."
    )
    return {
        "ok": True,
        "provider": "gitlab",
        "items": items,
        "message": scrub_secrets(msg_out, secret_tuple),
    }


def discover_bitbucket_workspaces(
    *,
    token: str = "",
    username: str = "",
    app_password: str = "",
    base_url: str = DEFAULT_BITBUCKET_BASE_URL,
    allow_insecure_local_for_tests: bool = False,
    extra_secrets: Sequence[str] = (),
) -> dict[str, Any]:
    """Discover Bitbucket workspaces accessible to the provided token or app password."""
    secret_tuple = _build_discover_secrets(
        extra_secrets=extra_secrets,
        token=token,
        username=username,
        app_password=app_password,
    )
    try:
        clean_base = _validate_discover_base_url(
            base_url or DEFAULT_BITBUCKET_BASE_URL,
            allow_insecure_local_for_tests=allow_insecure_local_for_tests,
        )
    except OutboundUrlValidationError as exc:
        return {
            "ok": False,
            "provider": "bitbucket",
            "items": [],
            "message": scrub_secrets(str(exc), secret_tuple),
        }

    headers = _bitbucket_headers(
        token=token.strip(),
        username=username.strip(),
        app_password=app_password.strip(),
    )
    with httpx.Client(timeout=10.0, follow_redirects=False) as client:
        ok, status, _, msg, body = _probe_scm_target(
            client,
            url=f"{clean_base}/user/workspaces?pagelen=100",
            headers=headers,
            allow_insecure_local=allow_insecure_local_for_tests,
            secrets=secret_tuple,
        )
        if not ok and status == 404:
            ok, status, _, msg, body = _probe_scm_target(
                client,
                url=f"{clean_base}/workspaces?pagelen=100",
                headers=headers,
                allow_insecure_local=allow_insecure_local_for_tests,
                secrets=secret_tuple,
            )
    values = body.get("values") if isinstance(body, dict) else None
    if not ok or not isinstance(values, list):
        err_msg = msg if not ok else f"Unexpected Bitbucket /workspaces payload (HTTP {status})."
        return {
            "ok": False,
            "provider": "bitbucket",
            "items": [],
            "message": scrub_secrets(err_msg, secret_tuple),
        }
    normalized_values = [
        item["workspace"] if isinstance(item.get("workspace"), dict) and item["workspace"].get("slug") else item
        for item in values
        if isinstance(item, dict)
    ]
    items = _extract_discovered_names(normalized_values, ("slug",), secret_tuple)
    msg_out = (
        f"Discovered {len(items)} Bitbucket workspace(s)."
        if items
        else "Connected, but no Bitbucket workspaces were returned."
    )
    return {
        "ok": True,
        "provider": "bitbucket",
        "items": items,
        "message": scrub_secrets(msg_out, secret_tuple),
    }


@router.post("/scm/discover")
def discover_scm_targets(
    req: ScmDiscoverRequest,
    request: Request,
    _auth: None = Depends(require_setup_auth),
) -> dict[str, Any]:
    """Auto-discover GitHub orgs, GitLab groups, or Bitbucket workspaces without leaking saved secrets."""
    _require_live_mode(request)
    allow_local = _allow_local_scm(request)
    cfg = SCMConfig.from_env(allow_insecure_local_for_tests=allow_local)
    active_secrets = get_active_runtime_secrets(data_dir=_data_dir(request))

    if req.provider == "github":
        saved_base = GITHUB_API_BASE
        draft_base = (
            _validate_scm_base_url_or_422(req.base_url, label="base_url", allow_insecure_local=allow_local)
            if req.base_url is not None and req.base_url.strip()
            else saved_base
        )
        url_changed = _normalize_compare_url(draft_base) != _normalize_compare_url(saved_base)
        token = _resolve_url_bound_secret(
            req.token,
            cfg.github_token,
            url_changed=url_changed,
            label="token",
        )
        return discover_github_orgs(
            token=token,
            base_url=draft_base,
            allow_insecure_local_for_tests=allow_local,
            extra_secrets=active_secrets,
        )

    if req.provider == "gitlab":
        saved_base = cfg.gitlab_base_url or DEFAULT_GITLAB_BASE_URL
        draft_base = (
            _validate_scm_base_url_or_422(req.base_url, label="base_url", allow_insecure_local=allow_local)
            if req.base_url is not None and req.base_url.strip()
            else saved_base
        )
        url_changed = _normalize_compare_url(draft_base) != _normalize_compare_url(saved_base)
        token = _resolve_url_bound_secret(
            req.token,
            cfg.gitlab_token,
            url_changed=url_changed,
            label="token",
        )
        return discover_gitlab_groups(
            token=token,
            base_url=draft_base,
            allow_insecure_local_for_tests=allow_local,
            extra_secrets=active_secrets,
        )

    # bitbucket
    saved_base = cfg.bitbucket_base_url or DEFAULT_BITBUCKET_BASE_URL
    draft_base = (
        _validate_scm_base_url_or_422(req.base_url, label="base_url", allow_insecure_local=allow_local)
        if req.base_url is not None and req.base_url.strip()
        else saved_base
    )
    url_changed = _normalize_compare_url(draft_base) != _normalize_compare_url(saved_base)

    if req.auth_mode in ("token", "app_password"):
        auth_mode = req.auth_mode
    elif (req.token or "").strip():
        auth_mode = "token"
    elif (req.app_password or "").strip() or (req.username is not None and req.username.strip()):
        auth_mode = "app_password"
    elif (cfg.bitbucket_app_password or cfg.bitbucket_username) and not cfg.bitbucket_token:
        auth_mode = "app_password"
    else:
        auth_mode = "token"

    bb_token = ""
    bb_user = ""
    bb_pw = ""
    if auth_mode == "app_password":
        if url_changed:
            bb_user = (req.username or "").strip()
        else:
            bb_user = (req.username if req.username is not None else cfg.bitbucket_username).strip()
        bb_pw = _resolve_url_bound_secret(
            req.app_password,
            cfg.bitbucket_app_password,
            url_changed=url_changed,
            label="app_password",
        )
    else:
        bb_token = _resolve_url_bound_secret(
            req.token,
            cfg.bitbucket_token,
            url_changed=url_changed,
            label="token",
        )

    return discover_bitbucket_workspaces(
        token=bb_token,
        username=bb_user,
        app_password=bb_pw,
        base_url=draft_base,
        allow_insecure_local_for_tests=allow_local,
        extra_secrets=active_secrets,
    )


@router.post("/scm/scan")
def trigger_scm_scan(
    request: Request,
    _auth: None = Depends(require_setup_auth),
) -> dict[str, Any]:
    """Trigger a background Code & CI/CD scan using the merged env + runtime SCM config."""
    _require_live_mode(request)
    trigger = getattr(request.app.state, "on_scm_scan_trigger", None) or _hooks.on_scm_scan_trigger
    if trigger is None:
        raise HTTPException(status_code=503, detail="SCM scan trigger is not registered.")
    return trigger()


@router.put("/alerts")
@router.post("/alerts", include_in_schema=False)
def put_alerts_setup(
    req: AlertsSetupRequest,
    request: Request,
    _auth: None = Depends(require_setup_auth),
) -> dict[str, Any]:
    """Persist 4 AI alert pull toggles + lookback window + Sentinel workspace IDs."""
    _require_live_mode(request)
    toggle_updates: dict[str, bool] = {}
    for key in (
        "defender_alerts_pull_enabled",
        "sentinel_alerts_pull_enabled",
        "guardduty_alerts_pull_enabled",
        "scc_alerts_pull_enabled",
    ):
        val = getattr(req, key)
        if val is not None:
            toggle_updates[key] = val

    runtime_updates: dict[str, Any] = {}
    if req.alert_lookback_hours is not None:
        if req.alert_lookback_hours < 1 or req.alert_lookback_hours > 8760:
            raise HTTPException(status_code=422, detail="alert_lookback_hours must be between 1 and 8760.")
        runtime_updates["alert_lookback_hours"] = req.alert_lookback_hours

    if req.sentinel_workspace_ids is not None:
        cleaned_ws: list[str] = []
        for ws in req.sentinel_workspace_ids:
            clean = _validate_no_control_chars(ws, field_name="sentinel_workspace_ids")
            if not clean:
                continue
            if (
                ".." in clean
                or "//" in clean
                or any(ch.isspace() for ch in clean)
                or any(ch in clean for ch in ("?", "#", "\\"))
            ):
                raise HTTPException(status_code=422, detail=f"Invalid Sentinel workspace ID {ws!r}")
            if clean not in cleaned_ws:
                cleaned_ws.append(clean)
        runtime_updates["sentinel_workspace_ids"] = cleaned_ws

    if toggle_updates:
        _settings_store(request).update_toggles(toggle_updates, updated_by="setup-ui")
    if runtime_updates:
        try:
            update_alerts_setup(runtime_updates, data_dir=_data_dir(request))
        except RuntimeSetupError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    _notify_settings_changed(request)
    auth_required = bool(os.getenv("AISPM_INTEGRATION_TOKEN", "").strip())
    return _build_overview_payload(request, auth_required=auth_required, unlocked=True)


def _validate_siem_urls_and_isolation(
    req: SiemSetupRequest,
    *,
    existing_cfg: SiemPushConfig,
    allow_local: bool,
) -> None:
    if req.webhook_url is not None and req.webhook_url.strip():
        try:
            validate_outbound_url(
                req.webhook_url.strip(),
                allow_insecure_local_for_tests=allow_local,
                require_dns_resolution=False,
            )
        except OutboundUrlValidationError as exc:
            raise HTTPException(status_code=422, detail=f"webhook_url: {exc}") from exc

    if req.sentinel_dce_url is not None and req.sentinel_dce_url.strip():
        try:
            validate_outbound_url(
                req.sentinel_dce_url.strip().rstrip("/"),
                allowed_host_suffixes=SENTINEL_DCE_SUFFIXES,
                allow_insecure_local_for_tests=allow_local,
                require_dns_resolution=False,
            )
        except OutboundUrlValidationError as exc:
            raise HTTPException(status_code=422, detail=f"sentinel_dce_url: {exc}") from exc

    for seg_val, seg_name in (
        (req.sentinel_dcr_immutable_id, "sentinel_dcr_immutable_id"),
        (req.sentinel_stream_name, "sentinel_stream_name"),
        (req.sentinel_push_tenant_id, "sentinel_push_tenant_id"),
    ):
        if seg_val is not None and seg_val.strip():
            if not _SAFE_PATH_SEGMENT_RE.fullmatch(seg_val.strip()):
                raise HTTPException(status_code=422, detail=f"Invalid {seg_name}")

    if req.splunk_hec_url is not None and req.splunk_hec_url.strip():
        normalized_splunk = _normalize_splunk_hec_url(req.splunk_hec_url.strip())
        try:
            validate_outbound_url(
                normalized_splunk,
                allow_insecure_local_for_tests=allow_local,
                require_dns_resolution=False,
            )
        except OutboundUrlValidationError as exc:
            raise HTTPException(status_code=422, detail=f"splunk_hec_url: {exc}") from exc

    effective_client_id = (
        req.sentinel_push_client_id.strip()
        if req.sentinel_push_client_id is not None
        else existing_cfg.sentinel_push_client_id
    )
    ro_client_id = existing_cfg.connector_client_id.strip()
    if effective_client_id and ro_client_id and effective_client_id.lower() == ro_client_id.lower():
        raise HTTPException(
            status_code=422,
            detail="sentinel_push_client_id must be distinct from read-only CONNECTOR_CLIENT_ID.",
        )


@router.put("/siem")
@router.post("/siem", include_in_schema=False)
def put_siem_setup(
    req: SiemSetupRequest,
    request: Request,
    _auth: None = Depends(require_setup_auth),
) -> dict[str, Any]:
    """Persist SIEM push toggles, sink endpoints, and write-only sink secrets."""
    _require_live_mode(request)
    existing_cfg = SiemPushConfig.from_env()
    _validate_siem_urls_and_isolation(
        req,
        existing_cfg=existing_cfg,
        allow_local=_allow_local_siem(request),
    )

    toggle_updates: dict[str, bool] = {}
    for key in (
        "siem_push_enabled",
        "siem_push_webhook_enabled",
        "siem_push_sentinel_enabled",
        "siem_push_splunk_enabled",
    ):
        val = getattr(req, key)
        if val is not None:
            toggle_updates[key] = val

    runtime_updates: dict[str, Any] = {}
    for url_key in ("webhook_url", "sentinel_dce_url", "splunk_hec_url"):
        val = getattr(req, url_key)
        if val is not None:
            runtime_updates[url_key] = sanitize_setup_url(val).rstrip("/") if val.strip() else ""

    for str_key in (
        "sentinel_dcr_immutable_id",
        "sentinel_stream_name",
        "sentinel_push_tenant_id",
        "sentinel_push_client_id",
        "splunk_hec_index",
        "splunk_hec_source",
        "splunk_hec_sourcetype",
    ):
        val = getattr(req, str_key)
        if val is not None:
            runtime_updates[str_key] = _validate_no_control_chars(val, field_name=str_key)

    for secret_key in ("webhook_secret", "sentinel_push_client_secret", "splunk_hec_token"):
        val = getattr(req, secret_key)
        if val is not None:
            runtime_updates[secret_key] = val

    if toggle_updates:
        _settings_store(request).update_toggles(toggle_updates, updated_by="setup-ui")
    try:
        update_siem_setup(runtime_updates, clear_tokens=req.clear_tokens, data_dir=_data_dir(request))
    except RuntimeSetupError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    _notify_settings_changed(request)
    auth_required = bool(os.getenv("AISPM_INTEGRATION_TOKEN", "").strip())
    return _build_overview_payload(request, auth_required=auth_required, unlocked=True)


@router.post("/siem/test")
def test_siem_setup(
    req: SiemTestRequest,
    request: Request,
    _auth: None = Depends(require_setup_auth),
) -> dict[str, Any]:
    """Send a synthetic redacted OCSF 1.3 test event using draft or saved SIEM sink settings.

    Does not require `siem_push_enabled` or sink auto-push toggles to be enabled,
    and never sends stored secrets to a modified sink URL.
    """
    _require_live_mode(request)
    allow_local = _allow_local_siem(request)
    existing_cfg = SiemPushConfig.from_env()
    _validate_siem_urls_and_isolation(req, existing_cfg=existing_cfg, allow_local=allow_local)

    target_sinks = list(req.sinks) if req.sinks else []
    if not target_sinks:
        if (req.webhook_url and req.webhook_url.strip()) or existing_cfg.webhook_url:
            target_sinks.append("webhook")
        if (req.sentinel_dce_url and req.sentinel_dce_url.strip()) or existing_cfg.sentinel_dce_url:
            target_sinks.append("sentinel_dcr")
        if (req.splunk_hec_url and req.splunk_hec_url.strip()) or existing_cfg.splunk_hec_url:
            target_sinks.append("splunk_hec")
    if not target_sinks:
        raise HTTPException(status_code=422, detail="Specify at least one SIEM sink to test.")

    secret_pool = set(get_active_runtime_secrets(data_dir=_data_dir(request)))
    for cand in (req.webhook_secret, req.sentinel_push_client_secret, req.splunk_hec_token):
        if cand and cand.strip():
            secret_pool.add(cand.strip())
    extra_secrets = tuple(secret_pool)

    test_event = build_test_ocsf_finding(extra_secrets=extra_secrets)
    sink_results: dict[str, dict[str, Any]] = {}

    for sink_name in target_sinks:
        try:
            if sink_name == "webhook":
                target_url = (
                    req.webhook_url.strip()
                    if req.webhook_url is not None and req.webhook_url.strip()
                    else existing_cfg.webhook_url
                )
                if not target_url:
                    raise HTTPException(status_code=422, detail="webhook_url is required to test Webhook sink.")
                url_changed = bool(
                    req.webhook_url is not None
                    and _normalize_compare_url(target_url) != _normalize_compare_url(existing_cfg.webhook_url)
                )
                secret = _resolve_url_bound_secret(
                    req.webhook_secret,
                    existing_cfg.webhook_secret,
                    url_changed=url_changed,
                    label="webhook_secret",
                )
                if not secret:
                    raise HTTPException(status_code=422, detail="webhook_secret is required to test Webhook sink.")
                sink = WebhookSink(
                    url=target_url,
                    secret=secret,
                    allow_insecure_local_for_tests=allow_local,
                )
            elif sink_name == "sentinel_dcr":
                dce_url = (
                    req.sentinel_dce_url.strip()
                    if req.sentinel_dce_url is not None and req.sentinel_dce_url.strip()
                    else existing_cfg.sentinel_dce_url
                )
                dcr_id = (
                    req.sentinel_dcr_immutable_id.strip()
                    if req.sentinel_dcr_immutable_id is not None and req.sentinel_dcr_immutable_id.strip()
                    else existing_cfg.sentinel_dcr_immutable_id
                )
                stream_name = (
                    req.sentinel_stream_name.strip()
                    if req.sentinel_stream_name is not None and req.sentinel_stream_name.strip()
                    else existing_cfg.sentinel_stream_name
                ) or DEFAULT_SENTINEL_STREAM_NAME
                tenant_id = (
                    req.sentinel_push_tenant_id.strip()
                    if req.sentinel_push_tenant_id is not None and req.sentinel_push_tenant_id.strip()
                    else existing_cfg.sentinel_push_tenant_id
                )
                client_id = (
                    req.sentinel_push_client_id.strip()
                    if req.sentinel_push_client_id is not None and req.sentinel_push_client_id.strip()
                    else existing_cfg.sentinel_push_client_id
                )
                url_changed = bool(
                    (
                        req.sentinel_dce_url is not None
                        and _normalize_compare_url(dce_url) != _normalize_compare_url(existing_cfg.sentinel_dce_url)
                    )
                    or (
                        req.sentinel_push_tenant_id is not None
                        and tenant_id.lower() != existing_cfg.sentinel_push_tenant_id.lower()
                    )
                )
                client_secret = _resolve_url_bound_secret(
                    req.sentinel_push_client_secret,
                    existing_cfg.sentinel_push_client_secret,
                    url_changed=url_changed,
                    label="sentinel_push_client_secret",
                )
                if not (dce_url and dcr_id and tenant_id and client_id and client_secret):
                    raise HTTPException(
                        status_code=422,
                        detail="DCE URL, DCR ID, Tenant ID, Push Client ID, and Client Secret are required for Sentinel test.",
                    )
                sink = SentinelDcrSink(
                    dce_url=dce_url,
                    dcr_immutable_id=dcr_id,
                    stream_name=stream_name,
                    tenant_id=tenant_id,
                    client_id=client_id,
                    client_secret=client_secret,
                    connector_client_id=existing_cfg.connector_client_id,
                    allow_insecure_local_for_tests=allow_local,
                )
            else:  # splunk_hec
                splunk_url = (
                    req.splunk_hec_url.strip()
                    if req.splunk_hec_url is not None and req.splunk_hec_url.strip()
                    else existing_cfg.splunk_hec_url
                )
                if not splunk_url:
                    raise HTTPException(status_code=422, detail="splunk_hec_url is required to test Splunk HEC sink.")
                url_changed = bool(
                    req.splunk_hec_url is not None
                    and _normalize_compare_url(_normalize_splunk_hec_url(splunk_url))
                    != _normalize_compare_url(_normalize_splunk_hec_url(existing_cfg.splunk_hec_url))
                )
                splunk_token = _resolve_url_bound_secret(
                    req.splunk_hec_token,
                    existing_cfg.splunk_hec_token,
                    url_changed=url_changed,
                    label="splunk_hec_token",
                )
                if not splunk_token:
                    raise HTTPException(status_code=422, detail="splunk_hec_token is required to test Splunk HEC sink.")
                index = (
                    req.splunk_hec_index.strip()
                    if req.splunk_hec_index is not None
                    else existing_cfg.splunk_hec_index
                )
                source = (
                    req.splunk_hec_source.strip()
                    if req.splunk_hec_source is not None and req.splunk_hec_source.strip()
                    else existing_cfg.splunk_hec_source
                ) or DEFAULT_SPLUNK_SOURCE
                sourcetype = (
                    req.splunk_hec_sourcetype.strip()
                    if req.splunk_hec_sourcetype is not None and req.splunk_hec_sourcetype.strip()
                    else existing_cfg.splunk_hec_sourcetype
                ) or DEFAULT_SPLUNK_SOURCETYPE
                sink = SplunkHecSink(
                    url=splunk_url,
                    token=splunk_token,
                    index=index,
                    source=source,
                    sourcetype=sourcetype,
                    allow_insecure_local_for_tests=allow_local,
                )

            res = sink.push([test_event], watermark_store=None)
            raw_errors = [scrub_secrets(str(e), extra_secrets) for e in (res.get("errors") or [])]
            delivered = bool(res.get("pushed", 0) > 0 and res.get("failed", 0) == 0)
            sink_results[sink_name] = {
                "sink": sink_name,
                "ok": delivered,
                "delivered": delivered,
                "pushed": int(res.get("pushed", 0)),
                "skipped": int(res.get("skipped", 0)),
                "failed": int(res.get("failed", 0)),
                "status_codes": list(res.get("status_codes") or []),
                "errors": raw_errors,
                "error": raw_errors[0] if raw_errors else "",
            }
        except HTTPException:
            raise
        except (SiemPushError, OutboundUrlValidationError, ValueError) as exc:
            err_msg = scrub_secrets(str(exc), extra_secrets)
            sink_results[sink_name] = {
                "sink": sink_name,
                "ok": False,
                "delivered": False,
                "pushed": 0,
                "skipped": 0,
                "failed": 1,
                "status_codes": [],
                "errors": [err_msg],
                "error": err_msg,
            }

    overall_ok = bool(sink_results) and all(r["ok"] for r in sink_results.values())
    return {
        "ok": overall_ok,
        "is_test": True,
        "events_count": 1,
        "results": sink_results,
    }
