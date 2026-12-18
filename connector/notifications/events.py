"""Pure stakeholder notification trigger evaluation, payload construction, and escaping.

Contains no database, network, FastAPI, or wall-clock dependencies (when `now` is supplied).
Never reads or emits environment variable values, prompt/response text, credentials, or
channel URLs.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
import unicodedata
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, urlsplit

TRIGGERS: tuple[str, ...] = (
    "NEW_UNREGISTERED",
    "GRACE_EXPIRED",
    "RETIRED_OR_REJECTED_ACTIVE",
    "POSSIBLY_RETIRED",
    "APPROVED_DRIFT",
)

CHANNEL_NAMES: tuple[str, ...] = ("slack", "teams", "webhook", "email")

TRIGGER_SEVERITY: dict[str, str] = {
    "NEW_UNREGISTERED": "info",
    "GRACE_EXPIRED": "high",
    "RETIRED_OR_REJECTED_ACTIVE": "high",
    "POSSIBLY_RETIRED": "warning",
    "APPROVED_DRIFT": "warning",
}

MAX_FIELD_LEN = 200
MAX_TITLE_LEN = 200
MAX_SUMMARY_LEN = 500
MAX_ERROR_LEN = 200
MAX_DRIFT_FIELDS = 20

_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_SECRET_KV_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|authorization|api[_-]?key)\s*[:=]\s*\S+"
)
_WHITESPACE_RE = re.compile(r"\s+")


@dataclass(frozen=True)
class CandidateEvent:
    """Evaluated trigger event before persistence/dedupe."""

    trigger: str
    subject_key: str
    fingerprint: str
    payload: dict[str, Any]


def default_trigger_settings() -> dict[str, bool]:
    """Return default trigger toggle mapping (all ON once notifications are enabled)."""
    return {trigger: True for trigger in TRIGGERS}


def _normalize_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def sanitize_text(value: Any, *, max_len: int = MAX_FIELD_LEN) -> str:
    """Strip Unicode control characters, normalize whitespace, and cap length."""
    if value is None:
        return ""
    raw = str(value)
    no_ctrl = "".join(" " if unicodedata.category(ch) == "Cc" else ch for ch in raw)
    collapsed = _WHITESPACE_RE.sub(" ", no_ctrl).strip()
    if len(collapsed) > max_len:
        return collapsed[: max(0, max_len - 3)] + "..." if max_len >= 4 else collapsed[:max_len]
    return collapsed


def sanitize_error(
    message: Any,
    secrets: Sequence[str] = (),
    *,
    max_len: int = MAX_ERROR_LEN,
) -> str:
    """Produce a short, safe error string stripped of URLs, credentials, and secrets."""
    text = str(message or "")
    # Scrub longest secrets first so full URLs/tokens are masked before substrings.
    ordered_secrets = sorted(
        {str(s) for s in secrets if s and len(str(s)) >= 3},
        key=len,
        reverse=True,
    )
    for sec in ordered_secrets:
        text = text.replace(sec, "[redacted]")
    text = _URL_RE.sub("[redacted-url]", text)
    text = _SECRET_KV_RE.sub(r"\1=[redacted]", text)
    return sanitize_text(text, max_len=max_len)


def escape_slack_mrkdwn(value: Any, *, max_len: int = MAX_FIELD_LEN) -> str:
    """Escape Slack mrkdwn control characters (&, <, >) and cap length."""
    cleaned = sanitize_text(value, max_len=max_len)
    return cleaned.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def escape_teams_text(value: Any, *, max_len: int = MAX_FIELD_LEN) -> str:
    """Escape Adaptive Card Markdown and <at> mention control characters and cap length."""
    cleaned = sanitize_text(value, max_len=max_len)
    cleaned = cleaned.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    for ch in ("\\", "[", "]", "(", ")", "*", "`", "~"):
        cleaned = cleaned.replace(ch, f"\\{ch}")
    return cleaned


def escape_html_text(value: Any, *, max_len: int = MAX_FIELD_LEN) -> str:
    """Sanitize and HTML-escape untrusted text for email HTML bodies."""
    return html.escape(sanitize_text(value, max_len=max_len), quote=True)


def compute_fingerprint(
    trigger: str,
    subject_key: str,
    salient: Mapping[str, Any] | None = None,
) -> str:
    """Deterministic SHA-256 fingerprint of trigger, subject_key, and salient fields."""
    canonical = json.dumps(
        {
            "trigger": str(trigger),
            "subject_key": str(subject_key),
            "salient": dict(salient) if salient else {},
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_studio_url(base_url: str, subject_key: str) -> str:
    """Build `<base>/?tab=registry&asset=<subject_key>` when `base_url` is a valid http(s) URL."""
    base = str(base_url or "").strip().rstrip("/")
    key = sanitize_text(subject_key, max_len=256)
    if not base or not key:
        return ""
    try:
        parts = urlsplit(base)
    except ValueError:
        return ""
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return ""
    encoded_key = quote(key, safe=":/-_.")
    return f"{base}/?tab=registry&asset={encoded_key}"


def _attr_or_key(obj: Any, key: str, default: Any = "") -> Any:
    if isinstance(obj, Mapping):
        val = obj.get(key, default)
    else:
        val = getattr(obj, key, default)
    return default if val is None else val


def _split_asset_id(asset_id: str) -> tuple[str, str]:
    parts = str(asset_id or "").split(":", 2)
    if len(parts) == 3:
        return parts[0].strip().lower(), parts[1].strip()
    return "", ""


def _build_record_subject(
    record: Any,
    meta: Mapping[str, Any] | None,
) -> dict[str, str]:
    asset_id = sanitize_text(_attr_or_key(record, "asset_id", ""), max_len=256)
    inferred_cloud, inferred_acct = _split_asset_id(asset_id)
    meta_map = meta if isinstance(meta, Mapping) else {}
    cloud = sanitize_text(meta_map.get("cloud") or inferred_cloud, max_len=32).lower()
    account_ref = sanitize_text(meta_map.get("account_ref") or inferred_acct, max_len=128)
    region = sanitize_text(meta_map.get("region") or "", max_len=64)
    return {
        "asset_id": asset_id,
        "name": sanitize_text(_attr_or_key(record, "name", "") or asset_id, max_len=MAX_FIELD_LEN),
        "cloud": cloud,
        "account_ref": account_ref,
        "region": region,
        "governance_state": sanitize_text(_attr_or_key(record, "governance_state", ""), max_len=64),
        "owner": sanitize_text(_attr_or_key(record, "owner", ""), max_len=MAX_FIELD_LEN),
        "owner_source": sanitize_text(_attr_or_key(record, "owner_source", ""), max_len=32),
    }


def _build_event_payload(
    *,
    trigger: str,
    title: str,
    summary: str,
    subject: dict[str, str],
    details: dict[str, Any],
    detected_at: str,
    subject_key: str,
    studio_base_url: str = "",
    event_id: str | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "event_id": event_id or uuid.uuid4().hex,
        "trigger": trigger,
        "title": sanitize_text(title, max_len=MAX_TITLE_LEN),
        "summary": sanitize_text(summary, max_len=MAX_SUMMARY_LEN),
        "severity": TRIGGER_SEVERITY[trigger],
        "subject": subject,
        "details": details,
        "detected_at": detected_at,
    }
    studio_url = build_studio_url(studio_base_url, subject_key)
    if studio_url:
        payload["studio_url"] = studio_url
    return payload


def _sanitize_drift_fields(raw_conflicts: Any) -> list[dict[str, str]]:
    if not isinstance(raw_conflicts, Sequence) or isinstance(raw_conflicts, (str, bytes)):
        return []
    cleaned: list[dict[str, str]] = []
    for item in raw_conflicts:
        if not isinstance(item, Mapping):
            continue
        field_name = sanitize_text(item.get("field"), max_len=64)
        if not field_name:
            continue
        cleaned.append(
            {
                "field": field_name,
                "declared": sanitize_text(item.get("declared"), max_len=MAX_FIELD_LEN),
                "observed": sanitize_text(item.get("observed"), max_len=MAX_FIELD_LEN),
            }
        )
    cleaned.sort(key=lambda d: (d["field"], d["declared"], d["observed"]))
    return cleaned[:MAX_DRIFT_FIELDS]


def evaluate_triggers(
    records: Sequence[Any],
    reconciliation_items: Sequence[Mapping[str, Any]] = (),
    *,
    workloads_meta: Mapping[str, Mapping[str, Any]] | None = None,
    declared_entries_by_id: Mapping[str, Mapping[str, Any]] | None = None,
    studio_base_url: str = "",
    now: datetime | None = None,
) -> list[CandidateEvent]:
    """Evaluate all 5 governance triggers from a single scan's registry and reconciliation state.

    Returns at most one `CandidateEvent` per `(trigger, subject_key)` in deterministic order.
    """
    detected_at = _normalize_utc(now).isoformat()
    meta_by_asset = workloads_meta if isinstance(workloads_meta, Mapping) else {}
    entries_by_id = declared_entries_by_id if isinstance(declared_entries_by_id, Mapping) else {}

    # Index reconciliation items by asset_id (prefer kind == "record") and collect POSSIBLY_RETIRED entries.
    recon_by_asset: dict[str, Mapping[str, Any]] = {}
    possibly_retired_items: list[Mapping[str, Any]] = []
    for item in reconciliation_items or ():
        if not isinstance(item, Mapping):
            continue
        kind = str(item.get("kind") or "").strip().lower()
        status = str(item.get("reconciliation_status") or "").strip()
        aid = str(item.get("asset_id") or "").strip()
        if aid:
            if kind == "record" or aid not in recon_by_asset:
                recon_by_asset[aid] = item
        if kind == "entry" and status == "POSSIBLY_RETIRED":
            possibly_retired_items.append(item)

    candidates: list[CandidateEvent] = []
    seen_keys: set[tuple[str, str]] = set()

    def _add(trigger: str, subject_key: str, salient: Mapping[str, Any], payload: dict[str, Any]) -> None:
        key = (trigger, subject_key)
        if not subject_key or key in seen_keys:
            return
        seen_keys.add(key)
        fp = compute_fingerprint(trigger, subject_key, salient)
        candidates.append(
            CandidateEvent(
                trigger=trigger,
                subject_key=subject_key,
                fingerprint=fp,
                payload=payload,
            )
        )

    for rec in records or ():
        asset_id = sanitize_text(_attr_or_key(rec, "asset_id", ""), max_len=256)
        if not asset_id:
            continue
        meta = meta_by_asset.get(asset_id)
        subject = _build_record_subject(rec, meta)
        name = subject["name"]
        gov_state = subject["governance_state"]
        recon_item = recon_by_asset.get(asset_id)
        recon_status = str(recon_item.get("reconciliation_status") or "").strip() if recon_item else ""
        drift_fields = _sanitize_drift_fields(recon_item.get("attribute_conflicts") if recon_item else ())
        has_status_contradiction = any(d["field"] == "status_contradiction" for d in drift_fields)

        # 1. NEW_UNREGISTERED
        if gov_state == "UNREGISTERED_IN_GRACE":
            grace_ends_at = sanitize_text(_attr_or_key(rec, "grace_ends_at", ""), max_len=64)
            grace_reason = sanitize_text(_attr_or_key(rec, "grace_reason", ""), max_len=64)
            details: dict[str, Any] = {
                "grace_ends_at": grace_ends_at,
                "grace_reason": grace_reason,
            }
            payload = _build_event_payload(
                trigger="NEW_UNREGISTERED",
                title=f"New unregistered AI workload: {name}",
                summary=(
                    f"Discovered {name} in {subject['cloud'] or 'cloud'} without full registration; "
                    f"grace window active{f' until {grace_ends_at}' if grace_ends_at else ''}."
                ),
                subject=subject,
                details=details,
                detected_at=detected_at,
                subject_key=asset_id,
                studio_base_url=studio_base_url,
            )
            _add("NEW_UNREGISTERED", asset_id, {}, payload)

        # 2. GRACE_EXPIRED
        shadow_reason = sanitize_text(_attr_or_key(rec, "shadow_reason", ""), max_len=64)
        if gov_state == "SHADOW" and shadow_reason != "MANUALLY_FLAGGED":
            grace_started_at = sanitize_text(_attr_or_key(rec, "grace_started_at", ""), max_len=64)
            hours_unassigned = float(_attr_or_key(rec, "hours_unassigned", 0.0) or 0.0)
            is_sla_overdue = bool(_attr_or_key(rec, "is_sla_overdue", False))
            details = {
                "shadow_reason": shadow_reason,
                "grace_started_at": grace_started_at,
                "hours_unassigned": round(max(0.0, hours_unassigned), 2),
                "is_sla_overdue": is_sla_overdue,
            }
            payload = _build_event_payload(
                trigger="GRACE_EXPIRED",
                title=f"Grace period expired (SHADOW): {name}",
                summary=(
                    f"{name} entered SHADOW state after grace expiry with no owner or registry evidence."
                ),
                subject=subject,
                details=details,
                detected_at=detected_at,
                subject_key=asset_id,
                studio_base_url=studio_base_url,
            )
            _add("GRACE_EXPIRED", asset_id, {"shadow_reason": shadow_reason}, payload)

        # 3. RETIRED_OR_REJECTED_ACTIVE
        retired_traffic = bool(_attr_or_key(rec, "retired_with_active_traffic", False))
        has_active_traffic = bool(meta.get("has_active_traffic", False)) if isinstance(meta, Mapping) else False
        if gov_state in {"RETIRED", "REJECTED"} and (
            retired_traffic or has_active_traffic or has_status_contradiction
        ):
            details = {
                "governance_state": gov_state,
                "retired_with_active_traffic": retired_traffic,
                "status_contradiction": has_status_contradiction,
                "active_traffic": True,
            }
            payload = _build_event_payload(
                trigger="RETIRED_OR_REJECTED_ACTIVE",
                title=f"{gov_state.title()} AI workload still active: {name}",
                summary=(
                    f"{name} is marked {gov_state} but still shows active runtime traffic."
                ),
                subject=subject,
                details=details,
                detected_at=detected_at,
                subject_key=asset_id,
                studio_base_url=studio_base_url,
            )
            _add("RETIRED_OR_REJECTED_ACTIVE", asset_id, {"governance_state": gov_state}, payload)

        # 5. APPROVED_DRIFT
        if gov_state == "REGISTERED" and recon_status == "MATCHED_WITH_DRIFT":
            entry_id = sanitize_text(recon_item.get("entry_id") if recon_item else "", max_len=128)
            field_names = ", ".join(d["field"] for d in drift_fields) or "attributes"
            details = {
                "drift_fields": drift_fields,
                "entry_id": entry_id,
            }
            payload = _build_event_payload(
                trigger="APPROVED_DRIFT",
                title=f"Approved AI workload drift detected: {name}",
                summary=(
                    f"Registered workload {name} drifted from its declared AI register entry on: {field_names}."
                ),
                subject=subject,
                details=details,
                detected_at=detected_at,
                subject_key=asset_id,
                studio_base_url=studio_base_url,
            )
            _add("APPROVED_DRIFT", asset_id, {"drift_fields": drift_fields}, payload)

    # 4. POSSIBLY_RETIRED (key: entry_id)
    for item in possibly_retired_items:
        entry_id = sanitize_text(item.get("entry_id"), max_len=128)
        if not entry_id:
            continue
        decl = entries_by_id.get(entry_id) or {}
        name = sanitize_text(item.get("name") or decl.get("name") or entry_id, max_len=MAX_FIELD_LEN)
        cloud = sanitize_text(item.get("cloud") or decl.get("cloud") or "", max_len=32).lower()
        account_ref = sanitize_text(item.get("account_ref") or decl.get("account_ref") or "", max_len=128)
        region = sanitize_text(item.get("region") or decl.get("region") or "", max_len=64)
        owner = sanitize_text(item.get("owner") or decl.get("owner") or "", max_len=MAX_FIELD_LEN)
        missed_scans = int(item.get("missed_scans") or 0)
        first_missed_at = sanitize_text(item.get("first_missed_at"), max_len=64)
        declared_status = sanitize_text(item.get("declared_status") or decl.get("declared_status"), max_len=64)

        subject = {
            "entry_id": entry_id,
            "name": name,
            "cloud": cloud,
            "account_ref": account_ref,
            "region": region,
            "governance_state": sanitize_text(item.get("governance_state"), max_len=64),
            "owner": owner,
            "owner_source": "registry" if owner else "",
        }
        details = {
            "missed_scans": missed_scans,
            "first_missed_at": first_missed_at,
            "declared_status": declared_status,
        }
        payload = _build_event_payload(
            trigger="POSSIBLY_RETIRED",
            title=f"Declared AI entry possibly retired: {name}",
            summary=(
                f"Declared register entry {name} was not found across {missed_scans} in-scope scans"
                f"{f' since {first_missed_at}' if first_missed_at else ''}."
            ),
            subject=subject,
            details=details,
            detected_at=detected_at,
            subject_key=entry_id,
            studio_base_url=studio_base_url,
        )
        _add("POSSIBLY_RETIRED", entry_id, {"first_missed_at": first_missed_at}, payload)

    return candidates


def build_sample_event(
    *,
    studio_base_url: str = "",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Build a fixed, safe sample event for `POST /api/notifications/test`."""
    detected_at = _normalize_utc(now).isoformat()
    asset_id = "azure:sample-subscription:sample-ai-workload"
    subject = {
        "asset_id": asset_id,
        "name": "sample-ai-workload",
        "cloud": "azure",
        "account_ref": "sample-subscription",
        "region": "eastus",
        "governance_state": "UNREGISTERED_IN_GRACE",
        "owner": "",
        "owner_source": "",
    }
    return _build_event_payload(
        trigger="NEW_UNREGISTERED",
        title="Test notification: sample-ai-workload",
        summary="This is a sample Truvan AI governance notification verifying channel delivery.",
        subject=subject,
        details={"grace_ends_at": detected_at, "test": True},
        detected_at=detected_at,
        subject_key=asset_id,
        studio_base_url=studio_base_url,
    )
