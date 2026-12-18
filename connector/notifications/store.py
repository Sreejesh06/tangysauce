"""Persistence for stakeholder notification events and trigger toggles (`connector/notifications/store.py`).

Shares the registry database (SQLite by default, PostgreSQL when configured via
`CONNECTOR_DATABASE_URL` / `DATABASE_URL`) using `AIRegistryStore._connect()` and
`db.adapt_sql`. Channel URLs, secrets, and SMTP credentials are NEVER stored here.
"""

from __future__ import annotations

import json
import sqlite3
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
    scope_clouds as extract_scope_clouds,
    subject_in_scope,
)
from registry_store import AIRegistryStore

_TRIGGER_SETTING_PREFIX = "trigger:"
_VALID_TRIGGERS = frozenset(TRIGGERS)
_DEFAULT_SCOPE_CLOUD = "__default__"
MAX_EVALUATED_SCANS_PER_CLOUD = 50
STALE_QUEUED_TTL = timedelta(hours=1)
DROPPED_QUEUE_FULL_ERROR = "dropped (queue full)"

_EVENT_MIGRATION_COLUMNS: tuple[tuple[str, str], ...] = (
    ("subject_cloud", "TEXT NOT NULL DEFAULT ''"),
    ("subject_account_ref", "TEXT NOT NULL DEFAULT ''"),
    ("subject_region", "TEXT NOT NULL DEFAULT ''"),
)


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


def _row_get(row: Any, key: str, default: Any = "") -> Any:
    try:
        return row[key]
    except (KeyError, IndexError, TypeError):
        return default


def _infer_row_scope(row: Any) -> tuple[str, str, str]:
    cloud = str(_row_get(row, "subject_cloud", "") or "").strip().lower()
    acct = str(_row_get(row, "subject_account_ref", "") or "").strip()
    region = str(_row_get(row, "subject_region", "") or "").strip()
    if not cloud and str(_row_get(row, "trigger_name", "")) != "POSSIBLY_RETIRED":
        parts = str(_row_get(row, "subject_key", "") or "").split(":", 2)
        if len(parts) == 3:
            cloud = parts[0].strip().lower()
            if not acct:
                acct = parts[1].strip()
    return cloud, acct, region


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


def _normalize_scope_clouds(clouds: Sequence[str] | None) -> list[str]:
    clean = sorted({str(c).strip().lower() for c in (clouds or ()) if str(c or "").strip()})
    return clean if clean else [_DEFAULT_SCOPE_CLOUD]


class NotificationStore:
    """Stores notification dedupe/cooldown history (`notification_events`), per-cloud evaluated scans, and trigger toggles."""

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
                CREATE TABLE IF NOT EXISTS notification_evaluated_scans (
                    scope_cloud TEXT NOT NULL,
                    scanned_at TEXT NOT NULL,
                    evaluated_at TEXT NOT NULL,
                    PRIMARY KEY (scope_cloud, scanned_at)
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
                    subject_cloud TEXT NOT NULL DEFAULT '',
                    subject_account_ref TEXT NOT NULL DEFAULT '',
                    subject_region TEXT NOT NULL DEFAULT '',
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
            self._migrate_schema_locked(conn)
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_notify_events_lookup "
                "ON notification_events (trigger_name, subject_key, resolved_at)"
            )
            conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS uq_notify_events_active_subject "
                "ON notification_events (trigger_name, subject_key) "
                "WHERE resolved_at = ''"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_notify_events_order "
                "ON notification_events (updated_at, seq)"
            )
            conn.commit()

    def _migrate_schema_locked(self, conn: Any) -> None:
        if self.backend == "sqlite":
            col_rows = conn.execute("PRAGMA table_info(notification_events)").fetchall()
            existing_cols = {str(r["name"]).lower() for r in col_rows}
        else:
            col_rows = conn.execute(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_name = 'notification_events' AND table_schema = current_schema()"
            ).fetchall()
            existing_cols = {str(r["column_name"]).lower() for r in col_rows}

        for col_name, col_ddl in _EVENT_MIGRATION_COLUMNS:
            if col_name not in existing_cols:
                if self.backend == "postgresql":
                    conn.execute(f"ALTER TABLE notification_events ADD COLUMN IF NOT EXISTS {col_name} {col_ddl}")
                else:
                    try:
                        conn.execute(f"ALTER TABLE notification_events ADD COLUMN {col_name} {col_ddl}")
                    except sqlite3.OperationalError as exc:
                        if "duplicate column name" not in str(exc).lower():
                            raise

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

    def _get_trigger_settings_locked(self, conn: Any) -> dict[str, bool]:
        settings = default_trigger_settings()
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

    def get_trigger_settings(self) -> dict[str, bool]:
        """Return `{TRIGGER: bool}` with all triggers defaulting to True."""
        with self._lock, self._connect() as conn:
            return self._get_trigger_settings_locked(conn)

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
            return self._get_trigger_settings_locked(conn)

    # ------------------------------------------------------------------ per-cloud evaluated scans

    def _claim_scan_clouds_locked(
        self,
        conn: Any,
        norm_scanned_at: str,
        clouds: Sequence[str],
        *,
        now_iso: str,
    ) -> list[str]:
        claimed: list[str] = []
        for cloud in _normalize_scope_clouds(clouds):
            cur = conn.execute(
                self._sql(
                    "INSERT INTO notification_evaluated_scans (scope_cloud, scanned_at, evaluated_at) "
                    "VALUES (?, ?, ?) "
                    "ON CONFLICT(scope_cloud, scanned_at) DO NOTHING"
                ),
                (cloud, norm_scanned_at, now_iso),
            )
            if cur.rowcount == 1:
                claimed.append(cloud)
                conn.execute(
                    self._sql(
                        "DELETE FROM notification_evaluated_scans "
                        "WHERE scope_cloud = ? "
                        "AND scanned_at NOT IN ("
                        "    SELECT scanned_at FROM notification_evaluated_scans "
                        "    WHERE scope_cloud = ? "
                        "    ORDER BY evaluated_at DESC, scanned_at DESC "
                        "    LIMIT ?"
                        ")"
                    ),
                    (cloud, cloud, MAX_EVALUATED_SCANS_PER_CLOUD),
                )
        return claimed

    def is_scan_evaluated(
        self,
        scanned_at: str,
        *,
        scope_clouds: Sequence[str] | None = None,
    ) -> bool:
        """Return True iff every cloud in `scope_clouds` has already evaluated `scanned_at`."""
        norm = _norm_scan_ts(scanned_at)
        if not norm:
            return True
        clouds = _normalize_scope_clouds(scope_clouds)
        marks = ", ".join("?" for _ in clouds)
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                self._sql(
                    f"SELECT scope_cloud FROM notification_evaluated_scans "
                    f"WHERE scanned_at = ? AND scope_cloud IN ({marks})"
                ),
                (norm, *clouds),
            ).fetchall()
        seen = {str(r["scope_cloud"]) for r in rows}
        return all(c in seen for c in clouds)

    def claim_scan_evaluation(
        self,
        scanned_at: str,
        *,
        scope_clouds: Sequence[str] | None = None,
        now: datetime | None = None,
    ) -> bool:
        """Atomically claim evaluation for `(scope_clouds, scanned_at)` across processes."""
        norm = _norm_scan_ts(scanned_at)
        if not norm:
            return False
        now_iso = _normalize_utc(now).isoformat()
        with self._lock, self._connect() as conn:
            claimed = self._claim_scan_clouds_locked(
                conn,
                norm,
                _normalize_scope_clouds(scope_clouds),
                now_iso=now_iso,
            )
            if claimed:
                conn.commit()
            return bool(claimed)

    # ------------------------------------------------------------------ events & dedupe

    def _resolve_missing_locked(
        self,
        conn: Any,
        active_keys_by_trigger: Mapping[str, set[str]],
        *,
        scope: Mapping[str, Any] | None,
        now_iso: str,
    ) -> int:
        if not isinstance(scope, Mapping) or not extract_scope_clouds(scope):
            return 0
        rows = conn.execute(
            self._sql(
                "SELECT event_id, trigger_name, subject_key, subject_cloud, subject_account_ref, subject_region "
                "FROM notification_events WHERE resolved_at = ''"
            )
        ).fetchall()
        to_resolve: list[str] = []
        for r in rows:
            trig = str(r["trigger_name"])
            skey = str(r["subject_key"])
            if skey in active_keys_by_trigger.get(trig, set()):
                continue
            r_cloud, r_acct, r_region = _infer_row_scope(r)
            if subject_in_scope(r_cloud, r_acct, r_region, scope):
                to_resolve.append(str(r["event_id"]))
        for eid in to_resolve:
            conn.execute(
                self._sql("UPDATE notification_events SET resolved_at = ? WHERE event_id = ?"),
                (now_iso, eid),
            )
        return len(to_resolve)

    def mark_resolved_missing(
        self,
        active_keys_by_trigger: Mapping[str, set[str]],
        *,
        scope: Mapping[str, Any] | None = None,
        now: datetime | None = None,
    ) -> int:
        """Mark previously unresolved in-scope events as resolved when their condition is no longer true."""
        now_iso = _normalize_utc(now).isoformat()
        with self._lock, self._connect() as conn:
            resolved = self._resolve_missing_locked(
                conn,
                active_keys_by_trigger,
                scope=scope,
                now_iso=now_iso,
            )
            if resolved:
                conn.commit()
        return resolved

    def _evaluate_candidate_locked(
        self,
        conn: Any,
        candidate: CandidateEvent,
        *,
        cooldown_hours: int,
        demo: bool,
        configured_channels: Sequence[str],
        allow_no_channels: bool,
        ref_now: datetime,
        now_iso: str,
    ) -> tuple[str, dict[str, Any] | None]:
        cooldown = timedelta(hours=max(1, int(cooldown_hours)))
        channels_list = [str(c) for c in configured_channels]
        payload = dict(candidate.payload)
        subject = payload.get("subject") if isinstance(payload.get("subject"), Mapping) else {}
        subject_name = sanitize_text(subject.get("name"), max_len=MAX_FIELD_LEN)
        subject_cloud = sanitize_text(subject.get("cloud"), max_len=32).lower()
        subject_acct = sanitize_text(subject.get("account_ref"), max_len=128)
        subject_region = sanitize_text(subject.get("region"), max_len=64)
        title = sanitize_text(payload.get("title"), max_len=MAX_TITLE_LEN)
        summary = sanitize_text(payload.get("summary"), max_len=MAX_SUMMARY_LEN)
        severity = sanitize_text(payload.get("severity") or "info", max_len=32)

        # Rule: NEW_UNREGISTERED is sent at most once per subject ever (counts ONLY sent and suppressed_demo).
        if candidate.trigger == "NEW_UNREGISTERED":
            prior = conn.execute(
                self._sql(
                    "SELECT event_id FROM notification_events "
                    "WHERE trigger_name = 'NEW_UNREGISTERED' AND subject_key = ? "
                    "AND last_status IN ('sent', 'suppressed_demo') LIMIT 1"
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
                active_status = str(active["last_status"] or "")
                active_error = str(active["last_error"] or "")
                if active_status == "queued":
                    queued_ts = _parse_utc(str(active["updated_at"])) or _parse_utc(str(active["first_at"]))
                    # Queued jobs < 1 hour old are still in-flight; >= 1 hour old are treated as failed/retryable.
                    if queued_ts is not None and (ref_now - queued_ts) < STALE_QUEUED_TTL:
                        return "cooldown", None
                elif active_status == "failed" and active_error == DROPPED_QUEUE_FULL_ERROR:
                    # Dropped due to queue saturation was never attempted externally: retry on next scan.
                    pass
                else:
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
                active_seq = int(active["seq"])
                seq = self._next_seq_locked(conn)
                new_status = "suppressed_demo" if demo else "queued"
                ch_json = json.dumps(channels_list) if demo else str(active["channels_json"] or "[]")
                cur = conn.execute(
                    self._sql(
                        "UPDATE notification_events "
                        "SET seq = ?, subject_name = ?, subject_cloud = ?, subject_account_ref = ?, "
                        "subject_region = ?, severity = ?, title = ?, summary = ?, "
                        "updated_at = ?, last_status = ?, last_error = '', channels_json = ? "
                        "WHERE event_id = ? AND seq = ? AND resolved_at = ''"
                    ),
                    (
                        seq,
                        subject_name,
                        subject_cloud,
                        subject_acct,
                        subject_region,
                        severity,
                        title,
                        summary,
                        now_iso,
                        new_status,
                        ch_json,
                        active_id,
                        active_seq,
                    ),
                )
                if cur.rowcount == 0:
                    return "cooldown", None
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
            return "no_channels", None

        event_id = str(payload["event_id"])
        seq = self._next_seq_locked(conn)
        initial_status = "suppressed_demo" if demo else "queued"
        ch_json = json.dumps(channels_list if demo else [])
        cur = conn.execute(
            self._sql(
                """
                INSERT INTO notification_events (
                    event_id, seq, trigger_name, subject_key, subject_name,
                    subject_cloud, subject_account_ref, subject_region,
                    fingerprint, severity, title, summary,
                    first_at, last_sent_at, updated_at, resolved_at,
                    send_count, last_status, last_error, channels_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, '', 0, ?, '', ?)
                ON CONFLICT(trigger_name, subject_key) WHERE resolved_at = '' DO NOTHING
                """
            ),
            (
                event_id,
                seq,
                candidate.trigger,
                candidate.subject_key,
                subject_name,
                subject_cloud,
                subject_acct,
                subject_region,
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
        if cur.rowcount == 0:
            # Another process inserted an active event for (trigger, subject_key) concurrently.
            return "cooldown", None
        if demo:
            inserted = conn.execute(
                self._sql("SELECT * FROM notification_events WHERE event_id = ?"),
                (event_id,),
            ).fetchone()
            return "suppressed_demo", _row_to_event_dict(inserted) if inserted else None
        return "send", {"event_id": event_id, "payload": payload}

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
        """Apply dedupe, cooldown, stale-queued retry, and once-ever rules for one candidate."""
        ref_now = _normalize_utc(now)
        now_iso = ref_now.isoformat()
        with self._lock, self._connect() as conn:
            decision, item = self._evaluate_candidate_locked(
                conn,
                candidate,
                cooldown_hours=cooldown_hours,
                demo=demo,
                configured_channels=configured_channels,
                allow_no_channels=allow_no_channels,
                ref_now=ref_now,
                now_iso=now_iso,
            )
            conn.commit()
            return decision, item

    def commit_scan_evaluation(
        self,
        scanned_at: str,
        *,
        scope: Mapping[str, Any] | None,
        candidates: Sequence[CandidateEvent],
        cooldown_hours: int,
        demo: bool,
        configured_channels: Sequence[str],
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Atomically evaluate resolution/dedupe/persistence and claim the scan in one transaction.

        If any error occurs mid-evaluation before commit, the transaction rolls back cleanly so
        the scan is never marked evaluated and can be retried on the next call.
        """
        norm = _norm_scan_ts(scanned_at)
        if not norm:
            return {"claimed": False, "jobs": [], "suppressed_demo": 0}
        ref_now = _normalize_utc(now)
        now_iso = ref_now.isoformat()
        target_clouds = extract_scope_clouds(scope)
        claim_clouds = target_clouds if target_clouds else [_DEFAULT_SCOPE_CLOUD]

        with self._lock, self._connect() as conn:
            # 1. Atomically claim unclaimed cloud scopes inside this transaction (rolled back on any error).
            claimed = self._claim_scan_clouds_locked(conn, norm, claim_clouds, now_iso=now_iso)
            if not claimed:
                return {"claimed": False, "jobs": [], "suppressed_demo": 0}

            # Narrow resolution scope to only the clouds newly claimed by this transaction.
            claimed_set = set(claimed)
            effective_scope: dict[str, Any] | None = None
            if isinstance(scope, Mapping) and target_clouds:
                effective_scope = dict(scope)
                effective_scope["clouds"] = [c for c in target_clouds if c in claimed_set]

            # 2. Scope-aware resolution for events whose condition disappeared.
            active_keys_by_trigger: dict[str, set[str]] = {}
            for cand in candidates:
                active_keys_by_trigger.setdefault(cand.trigger, set()).add(cand.subject_key)
            self._resolve_missing_locked(
                conn,
                active_keys_by_trigger,
                scope=effective_scope,
                now_iso=now_iso,
            )

            # 3. Evaluate enabled triggers and insert/update event rows in the same transaction.
            trigger_settings = self._get_trigger_settings_locked(conn)
            jobs: list[dict[str, Any]] = []
            suppressed_demo = 0
            for cand in candidates:
                if not trigger_settings.get(cand.trigger, True):
                    continue
                if effective_scope is not None:
                    subj = cand.payload.get("subject") if isinstance(cand.payload.get("subject"), Mapping) else {}
                    subj_cloud = str(subj.get("cloud") or "").strip().lower()
                    if subj_cloud and subj_cloud not in claimed_set:
                        continue
                decision, item = self._evaluate_candidate_locked(
                    conn,
                    cand,
                    cooldown_hours=cooldown_hours,
                    demo=demo,
                    configured_channels=configured_channels,
                    allow_no_channels=False,
                    ref_now=ref_now,
                    now_iso=now_iso,
                )
                if decision == "send" and item is not None:
                    jobs.append(item)
                elif decision == "suppressed_demo":
                    suppressed_demo += 1

            conn.commit()
            return {
                "claimed": True,
                "jobs": jobs,
                "suppressed_demo": suppressed_demo,
            }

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
        """Update a stored event row after background delivery completes or a job is dropped."""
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
