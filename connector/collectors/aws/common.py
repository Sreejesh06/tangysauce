"""Shared helpers for AWS collectors (kept separate so new collectors avoid circular imports)."""

from __future__ import annotations

import hashlib
from datetime import date, datetime
from typing import Any, Callable

from collectors.aws.auth import AccessDeniedError, classify_error, record_collector_error


def iso(val: Any) -> str:
    if isinstance(val, (datetime, date)):
        return val.isoformat()
    return str(val) if val else ""


def tags_to_dict(tag_list: Any) -> dict[str, str]:
    if isinstance(tag_list, dict):
        return {str(k): str(v) for k, v in tag_list.items()}
    return {
        str(t.get("Key")): str(t.get("Value", ""))
        for t in (tag_list or [])
        if isinstance(t, dict) and t.get("Key") is not None
    }


def sha256_ref(text: str) -> str:
    """Digest used as `prompts_ref`; the prompt/instruction text itself is never stored."""
    return "sha256:" + hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def _isolated(
    name: str,
    fn: Callable[[], Any],
    errors: list[dict[str, str]],
    permission_errors: list[dict[str, str]],
    *,
    region: str,
    default: Any,
) -> Any:
    """Run one operation; an AccessDenied (or any error) is recorded, never raised."""
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001
        c = classify_error(exc, service=name.split(":")[0], region=region)
        if isinstance(c, AccessDeniedError):
            permission_errors.append(
                {"service": name.split(":")[0], "region": region, "operation": name, "error_code": c.error_code, "message": c.message[:160]}
            )
        record_collector_error(errors, f"aws.{name}", region, c)
        return default

__all__ = ["_isolated", "iso", "sha256_ref", "tags_to_dict"]
