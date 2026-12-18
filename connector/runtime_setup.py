"""Atomic `0600` runtime setup persistence and non-secret projection (`connector/runtime_setup.py`).

Manages user-configured SCM, AI Alert Pull non-boolean settings, and SIEM push
sink overrides in `DEFAULT_DATA_DIR / "runtime_setup.json"`.

Security invariants:
- Never stores `runtime_setup.json` directly in the repository root.
- Rejects symlinks on both the target file and its parent directory.
- Writes atomically via a same-directory temporary file with `chmod 0600` applied
  *before* `os.replace`.
- Blank/omitted secret fields preserve existing stored secrets; explicit
  `clear_tokens` entries delete named secrets.
- Exposes `get_active_runtime_secrets()` so `code_cicd` and `siem_push` scrub
  runtime-stored secrets from all findings, telemetry, and error messages.
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any, Iterable
from urllib.parse import urlsplit, urlunsplit

ROOT_DIR = Path(__file__).resolve().parent.parent
RUNTIME_SETUP_FILENAME = "runtime_setup.json"
RUNTIME_SETUP_VERSION = 1

SCM_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "github_token",
        "gitlab_token",
        "bitbucket_token",
        "bitbucket_app_password",
        "ado_pat",
        "ado_bearer_token",
    }
)

SIEM_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "webhook_secret",
        "sentinel_push_client_secret",
        "splunk_hec_token",
    }
)

ALL_SECRET_KEYS: frozenset[str] = SCM_SECRET_KEYS | SIEM_SECRET_KEYS


class RuntimeSetupError(ValueError):
    """Raised when runtime_setup.json violates storage safety or schema rules."""


def _default_schema() -> dict[str, Any]:
    return {
        "version": RUNTIME_SETUP_VERSION,
        "scm": {},
        "alerts": {},
        "siem": {},
    }


def _is_repo_checkout() -> bool:
    return (ROOT_DIR / "connector").is_dir() and (ROOT_DIR / "frontend").is_dir()


def resolve_runtime_data_dir(data_dir: Path | None = None) -> Path:
    """Resolve the persistent data directory without importing `main` at module load."""
    if data_dir is not None:
        return Path(data_dir).expanduser()

    explicit = os.getenv("AISPM_DATA_DIR", "").strip()
    if explicit:
        return Path(explicit).expanduser()

    main_mod = sys.modules.get("main") or sys.modules.get("azure_aispm.main")
    config_mod = sys.modules.get("config") or sys.modules.get("azure_aispm.config")
    if main_mod is not None and hasattr(main_mod, "DEFAULT_DATA_DIR"):
        main_dir = Path(getattr(main_mod, "DEFAULT_DATA_DIR"))
        if config_mod is not None and hasattr(config_mod, "DEFAULT_DATA_DIR"):
            cfg_dir = Path(getattr(config_mod, "DEFAULT_DATA_DIR"))
            if main_dir != cfg_dir:
                return main_dir
        else:
            return main_dir

    if config_mod is not None and hasattr(config_mod, "DEFAULT_DATA_DIR"):
        return Path(getattr(config_mod, "DEFAULT_DATA_DIR"))

    if _is_repo_checkout():
        return Path(__file__).resolve().parent / "cache"
    return Path.home() / ".azure-aispm"


def resolve_runtime_setup_path(data_dir: Path | None = None) -> Path:
    """Return `DEFAULT_DATA_DIR / 'runtime_setup.json'`, rejecting repo-root placement."""
    base = resolve_runtime_data_dir(data_dir)
    if base.resolve() == ROOT_DIR.resolve():
        raise RuntimeSetupError("runtime_setup.json must never be stored in the repository root.")
    return base / RUNTIME_SETUP_FILENAME


def _reject_symlink(path: Path) -> None:
    """Fail closed if `path` or its parent directory is a symbolic link."""
    if path.parent.is_symlink():
        raise RuntimeSetupError("Refusing to read or write runtime_setup.json through a symlinked directory.")
    if path.is_symlink():
        raise RuntimeSetupError("Refusing to read or write runtime_setup.json when target is a symlink.")


def sanitize_setup_url(url: str) -> str:
    """Strip userinfo, query parameters, and fragments from a URL."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        parts = urlsplit(raw)
    except ValueError:
        return ""
    if not parts.scheme or not parts.hostname:
        return ""
    host = parts.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parts.port}" if parts.port else host
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def mask_secret_hint(secret: str) -> str:
    """Return a non-revealing masked hint for a configured secret."""
    cleaned = str(secret or "").strip()
    if not cleaned:
        return ""
    if len(cleaned) >= 8:
        return f"••••{cleaned[-4:]}"
    return "••••"


def _normalize_loaded_payload(raw: Any) -> dict[str, Any]:
    out = _default_schema()
    if not isinstance(raw, dict):
        return out
    for section in ("scm", "alerts", "siem"):
        sec_val = raw.get(section)
        if isinstance(sec_val, dict):
            out[section] = copy.deepcopy(sec_val)
    return out


def load_runtime_setup(*, data_dir: Path | None = None) -> dict[str, Any]:
    """Load `runtime_setup.json` safely; returns default empty schema when absent."""
    target = resolve_runtime_setup_path(data_dir)
    _reject_symlink(target)
    if not target.exists():
        return _default_schema()
    if not target.is_file():
        raise RuntimeSetupError("runtime_setup.json path exists but is not a regular file.")
    try:
        raw_text = target.read_text(encoding="utf-8")
        parsed = json.loads(raw_text) if raw_text.strip() else {}
    except (OSError, ValueError) as exc:
        raise RuntimeSetupError(f"Unable to read runtime_setup.json: {type(exc).__name__}") from exc
    return _normalize_loaded_payload(parsed)


def save_runtime_setup(payload: dict[str, Any], *, data_dir: Path | None = None) -> dict[str, Any]:
    """Atomically persist `payload` to `runtime_setup.json` with `0600` permissions."""
    target = resolve_runtime_setup_path(data_dir)
    _reject_symlink(target)

    target.parent.mkdir(parents=True, exist_ok=True)
    if target.parent.is_symlink():
        raise RuntimeSetupError("Refusing to write runtime_setup.json into a symlinked directory.")
    if target.is_symlink():
        raise RuntimeSetupError("Refusing to overwrite symlinked runtime_setup.json.")

    normalized = _normalize_loaded_payload(payload)
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(target.parent),
            prefix=".runtime_setup_",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = fh.name
            json.dump(normalized, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, target)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    return normalized


def _apply_secret_updates(
    section_dict: dict[str, Any],
    incoming: dict[str, Any],
    *,
    allowed_secret_keys: frozenset[str],
    clear_tokens: Iterable[str],
) -> None:
    clear_set = {str(k or "").strip() for k in clear_tokens if str(k or "").strip()}
    for key in allowed_secret_keys:
        if key in clear_set:
            section_dict.pop(key, None)
            continue
        if key in incoming:
            raw_val = incoming[key]
            cleaned = str(raw_val).strip() if raw_val is not None else ""
            if cleaned:
                section_dict[key] = cleaned
            # Blank/omitted preserves existing stored secret.


def update_scm_setup(
    updates: dict[str, Any],
    *,
    clear_tokens: Iterable[str] = (),
    data_dir: Path | None = None,
) -> dict[str, Any]:
    """Merge validated SCM setup fields into `runtime_setup.json`."""
    data = load_runtime_setup(data_dir=data_dir)
    scm = dict(data.get("scm") or {})

    list_fields = ("github_orgs", "gitlab_groups", "bitbucket_workspaces", "ado_orgs")
    for field_name in list_fields:
        if field_name in updates and updates[field_name] is not None:
            scm[field_name] = [str(v).strip() for v in updates[field_name] if str(v).strip()]

    str_fields = (
        "gitlab_base_url",
        "bitbucket_base_url",
        "bitbucket_auth_mode",
        "bitbucket_username",
        "local_repo_path",
    )
    for field_name in str_fields:
        if field_name in updates and updates[field_name] is not None:
            scm[field_name] = str(updates[field_name]).strip()

    _apply_secret_updates(
        scm,
        updates,
        allowed_secret_keys=SCM_SECRET_KEYS,
        clear_tokens=clear_tokens,
    )

    data["scm"] = scm
    return save_runtime_setup(data, data_dir=data_dir)


def update_alerts_setup(
    updates: dict[str, Any],
    *,
    data_dir: Path | None = None,
) -> dict[str, Any]:
    """Merge non-boolean alert pull settings (`alert_lookback_hours`, `sentinel_workspace_ids`)."""
    data = load_runtime_setup(data_dir=data_dir)
    alerts = dict(data.get("alerts") or {})

    if "alert_lookback_hours" in updates and updates["alert_lookback_hours"] is not None:
        hours = int(updates["alert_lookback_hours"])
        if hours < 1 or hours > 8760:
            raise RuntimeSetupError("alert_lookback_hours must be between 1 and 8760.")
        alerts["alert_lookback_hours"] = hours

    if "sentinel_workspace_ids" in updates and updates["sentinel_workspace_ids"] is not None:
        alerts["sentinel_workspace_ids"] = [
            str(v).strip() for v in updates["sentinel_workspace_ids"] if str(v).strip()
        ]

    data["alerts"] = alerts
    return save_runtime_setup(data, data_dir=data_dir)


def update_siem_setup(
    updates: dict[str, Any],
    *,
    clear_tokens: Iterable[str] = (),
    data_dir: Path | None = None,
) -> dict[str, Any]:
    """Merge SIEM push sink non-secret and secret settings into `runtime_setup.json`."""
    data = load_runtime_setup(data_dir=data_dir)
    siem = dict(data.get("siem") or {})

    str_fields = (
        "webhook_url",
        "sentinel_dce_url",
        "sentinel_dcr_immutable_id",
        "sentinel_stream_name",
        "sentinel_push_tenant_id",
        "sentinel_push_client_id",
        "splunk_hec_url",
        "splunk_hec_index",
        "splunk_hec_source",
        "splunk_hec_sourcetype",
    )
    for field_name in str_fields:
        if field_name in updates and updates[field_name] is not None:
            siem[field_name] = str(updates[field_name]).strip()

    _apply_secret_updates(
        siem,
        updates,
        allowed_secret_keys=SIEM_SECRET_KEYS,
        clear_tokens=clear_tokens,
    )

    data["siem"] = siem
    return save_runtime_setup(data, data_dir=data_dir)


def has_runtime_siem_overrides(*, data_dir: Path | None = None) -> bool:
    """Return True if `runtime_setup.json` defines any SIEM sink settings or secrets."""
    try:
        data = load_runtime_setup(data_dir=data_dir)
    except RuntimeSetupError:
        return False
    siem = data.get("siem")
    return bool(isinstance(siem, dict) and any(v not in (None, "", []) for v in siem.values()))


def get_active_runtime_secrets(*, data_dir: Path | None = None) -> tuple[str, ...]:
    """Return all non-empty secrets currently persisted in `runtime_setup.json` for scrubbing."""
    try:
        data = load_runtime_setup(data_dir=data_dir)
    except RuntimeSetupError:
        return ()

    secrets: list[str] = []
    seen: set[str] = set()

    def _add(val: Any) -> None:
        text = str(val or "").strip()
        if text and text not in seen:
            seen.add(text)
            secrets.append(text)

    scm = data.get("scm") if isinstance(data.get("scm"), dict) else {}
    for key in SCM_SECRET_KEYS:
        _add(scm.get(key))

    bb_user = str(scm.get("bitbucket_username") or "").strip()
    bb_pw = str(scm.get("bitbucket_app_password") or "").strip()
    if bb_user and bb_pw:
        _add(f"{bb_user}:{bb_pw}")

    siem = data.get("siem") if isinstance(data.get("siem"), dict) else {}
    for key in SIEM_SECRET_KEYS:
        _add(siem.get(key))

    return tuple(secrets)


__all__ = [
    "ALL_SECRET_KEYS",
    "RUNTIME_SETUP_FILENAME",
    "RuntimeSetupError",
    "SCM_SECRET_KEYS",
    "SIEM_SECRET_KEYS",
    "get_active_runtime_secrets",
    "has_runtime_siem_overrides",
    "load_runtime_setup",
    "mask_secret_hint",
    "resolve_runtime_data_dir",
    "resolve_runtime_setup_path",
    "sanitize_setup_url",
    "save_runtime_setup",
    "update_alerts_setup",
    "update_scm_setup",
    "update_siem_setup",
]
