"""Persistence for stakeholder notification events and trigger toggles (`connector/notifications/store.py`).

Shares the registry database (SQLite by default, PostgreSQL when configured via
`CONNECTOR_DATABASE_URL` / `DATABASE_URL`) using `AIRegistryStore._connect()` and
`db.adapt_sql`. Channel URLs, secrets, and SMTP credentials are NEVER stored here.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from db import StorageBackend, adapt_sql
from notifications.events import (
    CandidateEvent,
    MAX_ERROR_LEN,
    MAX_FIELD_LEN,
    MAX_SUMMARY_LEN,
    MAX_TITLE_LEN,
    TRIGGERS,
    default_trigger_settings,
    sanitize_error,
    sanitize_text,
)
from registry_store import AIRegistryStore

_TRIGGER_SETTING_PREFIX = "trigger:"
_LAST_SCAN_KEY = "last_evaluated_scan_at"
_VALID_TRIGGERS = frozenset(TRIGGERS)


def _normalize_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_utc(ts: str | None) -> datetime | None:
    raw = str(ts or "").strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _norm_scan_ts(ts: str | None) -> str:
    raw = str(ts or "").strip()
    if not raw:
        return ""
    parsed = _parse_utc(raw)
    return parsed.isoformat() if parsed is not None else raw


def _row_to_event_dict(row: Any) -> dict[str, Any]:
    raw_channels = str(row["channels_json"] or "[]")
    try:
        parsed_channels = json.loads(raw_channels)
        channels = [str(c) for c in parsed_channels] if isinstance(parsed_channels, list) else []
    except ValueError:
        channels = []
    return {
        "event_id": str(row["event_id"]),
        "trigger": str(row["trigger_name"]),
        "subject_key": str(row["subject_key"]),
        "subject_name": str(row["subject_name"]),
        "fingerprint": str(row["fingerprint"]),
        "severity": str(row["severity"]),
        "title": str(row["title"]),
        "summary": str(row["summary"]),
        "first_at": str(row["first_at"]),
        "last_sent_at": str(row["last_sent_at"]),
        "updated_at": str(row["updated_at"]),
        "resolved_at": str(row["resolved_at"]),
        "send_count": int(row["send_count"]),
        "last_status": str(row["last_status"]),
        "last_error": str(row["last_error"]),
        "channels": channels,
    }


class NotificationStore:
    """Stores notification dedupe/cooldown history (`notification_events`) and trigger toggles (`notification_settings`)."""

    def __init__(self, registry: AIRegistryStore) -> None:
        self.registry = registry
        self.backend: StorageBackend = registry.backend
        self.db_path: Path = registry.db_path
        self.database_url: str = registry.database_url
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> Any:
        return self.registry._connect()

    def _sql(self, sql: str) -> str:
        return adapt_sql(sql, self.backend)

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS notification_settings (
                    setting_key TEXT PRIMARY KEY,
                    setting_value TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    actor TEXT NOT NULL DEFAULT ''
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS notification_events (
                    event_id TEXT PRIMARY KEY,
                    seq INTEGER NOT NULL,
                    trigger_name TEXT NOT NULL,
                    subject_key TEXT NOT NULL,
                    subject_name TEXT NOT NULL DEFAULT '',
                    fingerprint TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'info',
                    title TEXT NOT NULL DEFAULT '',
                    summary TEXT NOT NULL DEFAULT '',
                    first_at TEXT NOT NULL,
                    last_sent_at TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL,
                    resolved_at TEXT NOT NULL DEFAULT '',
                    send_count INTEGER NOT NULL DEFAULT 0,
                    last_status TEXT NOT NULL,
                    last_error TEXT NOT NULL DEFAULT '',
                    channels_json TEXT NOT NULL DEFAULT '[]'
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_notify_events_lookup "
                "ON notification_events (trigger_name, subject_key, resolved_at)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_notify_events_order "
                "ON notification_events (updated_at, seq)"
            )
            conn.commit()

    def _next_seq_locked(self, conn: Any) -> int:
        row = conn.execute(
            self._sql("SELECT COALESCE(MAX(seq), 0) AS m FROM notification_events")
        ).fetchone()
        return int(row["m"]) + 1 if row is not None else 1

    # ------------------------------------------------------------------ settings

    def _upsert_setting_locked(
        self,
        conn: Any,
        key: str,
        value: str,
        *,
        now_iso: str,
        actor: str = "",
    ) -> None:
        conn.execute(
            self._sql(
                """
                INSERT INTO notification_settings (setting_key, setting_value, updated_at, actor)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(setting_key) DO UPDATE SET
                    setting_value = excluded.setting_value,
                    updated_at = excluded.updated_at,
                    actor = excluded.actor
                """
            ),
            (key, value, now_iso, sanitize_text(actor, max_len=128)),
        )

    def get_trigger_settings(self) -> dict[str, bool]:
        """Return `{TRIGGER: bool}` with all triggers defaulting to True."""
        settings = default_trigger_settings()
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                self._sql(
                    "SELECT setting_key, setting_value FROM notification_settings "
                    "WHERE setting_key LIKE ?"
                ),
                (f"{_TRIGGER_SETTING_PREFIX}%",),
            ).fetchall()
        for row in rows:
            key = str(row["setting_key"])
            trig = key[len(_TRIGGER_SETTING_PREFIX) :]
            if trig in settings:
                settings[trig] = str(row["setting_value"]).strip().lower() in ("true", "1", "yes", "on")
        return settings

    def set_trigger_settings(
        self,
        updates: Mapping[str, bool],
        *,
        actor: str = "",
        now: datetime | None = None,
    ) -> dict[str, bool]:
        """Persist trigger on/off toggles in `notification_settings`. Raises ValueError on unknown triggers."""
        clean_updates: dict[str, bool] = {}
        for trig, val in updates.items():
            if trig not in _VALID_TRIGGERS:
                raise ValueError(f"Unknown notification trigger '{trig}'")
            if not isinstance(val, bool):
                raise ValueError(f"Trigger toggle for '{trig}' must be a boolean")
            clean_updates[trig] = val

        now_iso = _normalize_utc(now).isoformat()
        with self._lock, self._connect() as conn:
            for trig, enabled in clean_updates.items():
                self._upsert_setting_locked(
                    conn,
                    f"{_TRIGGER_SETTING_PREFIX}{trig}",
                    "true" if enabled else "false",
                    now_iso=now_iso,
                    actor=actor,
                )
            conn.commit()
        return self.get_trigger_settings()

    def get_last_evaluated_scan_at(self) -> str:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                self._sql("SELECT setting_value FROM notification_settings WHERE setting_key = ?"),
                (_LAST_SCAN_KEY,),
            ).fetchone()
        return str(row["setting_value"]) if row is not None else ""

    def claim_scan_evaluation(self, scanned_at: str, *, now: datetime | None = None) -> bool:
        """Atomically claim evaluation for `scanned_at`; returns False if this scan was already evaluated."""
        norm = _norm_scan_ts(scanned_at)
        if not norm:
            return False
        now_iso = _normalize_utc(now).isoformat()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                self._sql("SELECT setting_value FROM notification_settings WHERE setting_key = ?"),
                (_LAST_SCAN_KEY,),
            ).fetchone()
            prev = str(row["setting_value"]) if row is not None else ""
            if prev == norm:
                return False
            self._upsert_setting_locked(conn, _LAST_SCAN_KEY, norm, now_iso=now_iso, actor="system")
            conn.commit()
            return True

    # ------------------------------------------------------------------ events & dedupe

    def mark_resolved_missing(
        self,
        active_keys_by_trigger: Mapping[str, set[str]],
        *,
        now: datetime | None = None,
    ) -> int:
        """Mark previously unresolved events as resolved when their condition is no longer true."""
        now_iso = _normalize_utc(now).isoformat()
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                self._sql(
                    "SELECT event_id, trigger_name, subject_key FROM notification_events "
                    "WHERE resolved_at = ''"
                )
            ).fetchall()
            to_resolve = [
                str(r["event_id"])
                for r in rows
                if str(r["subject_key"]) not in active_keys_by_trigger.get(str(r["trigger_name"]), set())
            ]
            for eid in to_resolve:
                conn.execute(
                    self._sql("UPDATE notification_events SET resolved_at = ? WHERE event_id = ?"),
                    (now_iso, eid),
                )
            if to_resolve:
                conn.commit()
        return len(to_resolve)

    def evaluate_candidate(
        self,
        candidate: CandidateEvent,
        *,
        cooldown_hours: int,
        demo: bool,
        configured_channels: Sequence[str],
        allow_no_channels: bool = False,
        now: datetime | None = None,
    ) -> tuple[str, dict[str, Any] | None]:
        """Apply dedupe, cooldown, NEW_UNREGISTERED once-ever, and fingerprint rules for one candidate.

        Returns `(decision, item)` where `decision` is one of:
        - `"send"`: row persisted as pending; `item` is `{"event_id": ..., "payload": ...}` to enqueue.
        - `"suppressed_demo"`: demo mode; row persisted as `"suppressed_demo"`, no delivery queued.
        - `"cooldown"`: active event still inside cooldown window; quiet.
        - `"skip_ever"`: `NEW_UNREGISTERED` already notified for this subject before.
        - `"no_channels"`: live mode enabled with no configured channels; nothing queued.
        """
        ref_now = _normalize_utc(now)
        now_iso = ref_now.isoformat()
        cooldown = timedelta(hours=max(1, int(cooldown_hours)))
        channels_list = [str(c) for c in configured_channels]
        payload = dict(candidate.payload)
        subject = payload.get("subject") if isinstance(payload.get("subject"), Mapping) else {}
        subject_name = sanitize_text(subject.get("name"), max_len=MAX_FIELD_LEN)
        title = sanitize_text(payload.get("title"), max_len=MAX_TITLE_LEN)
        summary = sanitize_text(payload.get("summary"), max_len=MAX_SUMMARY_LEN)
        severity = sanitize_text(payload.get("severity") or "info", max_len=32)

        with self._lock, self._connect() as conn:
            # Rule: NEW_UNREGISTERED is sent at most once per subject ever.
            if candidate.trigger == "NEW_UNREGISTERED":
                prior = conn.execute(
                    self._sql(
                        "SELECT event_id FROM notification_events "
                        "WHERE trigger_name = 'NEW_UNREGISTERED' AND subject_key = ? "
                        "AND last_status IN ('sent', 'suppressed_demo', 'pending') LIMIT 1"
                    ),
                    (candidate.subject_key,),
                ).fetchone()
                if prior is not None:
                    return "skip_ever", None

            active = conn.execute(
                self._sql(
                    "SELECT * FROM notification_events "
                    "WHERE trigger_name = ? AND subject_key = ? AND resolved_at = '' "
                    "ORDER BY seq DESC LIMIT 1"
                ),
                (candidate.trigger, candidate.subject_key),
            ).fetchone()

            if active is not None:
                if str(active["fingerprint"]) == candidate.fingerprint:
                    last_ts = (
                        _parse_utc(str(active["last_sent_at"]))
                        or _parse_utc(str(active["updated_at"]))
                        or _parse_utc(str(active["first_at"]))
                    )
                    if last_ts is not None and (ref_now - last_ts) < cooldown:
                        return "cooldown", None

                    if not demo and not channels_list and not allow_no_channels:
                        return "no_channels", None

                    active_id = str(active["event_id"])
                    seq = self._next_seq_locked(conn)
                    new_status = "suppressed_demo" if demo else "pending"
                    ch_json = json.dumps(channels_list) if demo else str(active["channels_json"] or "[]")
                    conn.execute(
                        self._sql(
                            "UPDATE notification_events "
                            "SET seq = ?, subject_name = ?, severity = ?, title = ?, summary = ?, "
                            "updated_at = ?, last_status = ?, last_error = '', channels_json = ? "
                            "WHERE event_id = ?"
                        ),
                        (
                            seq,
                            subject_name,
                            severity,
                            title,
                            summary,
                            now_iso,
                            new_status,
                            ch_json,
                            active_id,
                        ),
                    )
                    conn.commit()
                    if demo:
                        updated = conn.execute(
                            self._sql("SELECT * FROM notification_events WHERE event_id = ?"),
                            (active_id,),
                        ).fetchone()
                        return "suppressed_demo", _row_to_event_dict(updated) if updated else None
                    payload["event_id"] = active_id
                    return "send", {"event_id": active_id, "payload": payload}

                # Fingerprint changed -> supersede previous active occurrence and fire immediately.
                conn.execute(
                    self._sql(
                        "UPDATE notification_events SET resolved_at = ? "
                        "WHERE trigger_name = ? AND subject_key = ? AND resolved_at = ''"
                    ),
                    (now_iso, candidate.trigger, candidate.subject_key),
                )

            if not demo and not channels_list and not allow_no_channels:
                conn.commit()
                return "no_channels", None

            event_id = str(payload["event_id"])
            seq = self._next_seq_locked(conn)
            initial_status = "suppressed_demo" if demo else "pending"
            ch_json = json.dumps(channels_list if demo else [])
            conn.execute(
                self._sql(
                    """
                    INSERT INTO notification_events (
                        event_id, seq, trigger_name, subject_key, subject_name,
                        fingerprint, severity, title, summary,
                        first_at, last_sent_at, updated_at, resolved_at,
                        send_count, last_status, last_error, channels_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, '', 0, ?, '', ?)
                    """
                ),
                (
                    event_id,
                    seq,
                    candidate.trigger,
                    candidate.subject_key,
                    subject_name,
                    candidate.fingerprint,
                    severity,
                    title,
                    summary,
                    now_iso,
                    now_iso,
                    initial_status,
                    ch_json,
                ),
            )
            conn.commit()
            if demo:
                inserted = conn.execute(
                    self._sql("SELECT * FROM notification_events WHERE event_id = ?"),
                    (event_id,),
                ).fetchone()
                return "suppressed_demo", _row_to_event_dict(inserted) if inserted else None
            return "send", {"event_id": event_id, "payload": payload}

    def record_delivery_result(
        self,
        event_id: str,
        *,
        status: str,
        channels: Sequence[str],
        error: str = "",
        secrets: Sequence[str] = (),
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        """Update a stored event row after background delivery completes."""
        now_iso = _normalize_utc(now).isoformat()
        clean_error = sanitize_error(error, secrets=secrets, max_len=MAX_ERROR_LEN) if error else ""
        ch_json = json.dumps([str(c) for c in channels])

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                self._sql("SELECT event_id FROM notification_events WHERE event_id = ?"),
                (event_id,),
            ).fetchone()
            if existing is None:
                return None

            if status == "sent":
                conn.execute(
                    self._sql(
                        "UPDATE notification_events "
                        "SET last_sent_at = ?, updated_at = ?, send_count = send_count + 1, "
                        "last_status = 'sent', last_error = ?, channels_json = ? "
                        "WHERE event_id = ?"
                    ),
                    (now_iso, now_iso, clean_error, ch_json, event_id),
                )
            else:
                conn.execute(
                    self._sql(
                        "UPDATE notification_events "
                        "SET updated_at = ?, last_status = ?, last_error = ?, channels_json = ? "
                        "WHERE event_id = ?"
                    ),
                    (now_iso, str(status), clean_error, ch_json, event_id),
                )
            conn.commit()
            row = conn.execute(
                self._sql("SELECT * FROM notification_events WHERE event_id = ?"),
                (event_id,),
            ).fetchone()
        return _row_to_event_dict(row) if row is not None else None

    def get_event(self, event_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                self._sql("SELECT * FROM notification_events WHERE event_id = ?"),
                (event_id,),
            ).fetchone()
        return _row_to_event_dict(row) if row is not None else None

    def list_events(self, *, limit: int = 100) -> list[dict[str, Any]]:
        """Return notification events ordered newest first."""
        bounded = max(1, min(int(limit), 500))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                self._sql(
                    "SELECT * FROM notification_events "
                    "ORDER BY updated_at DESC, seq DESC LIMIT ?"
                ),
                (bounded,),
            ).fetchall()
        return [_row_to_event_dict(r) for r in rows]
