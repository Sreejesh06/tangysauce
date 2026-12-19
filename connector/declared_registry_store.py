"""
Declared AI Registry Store (`connector/declared_registry_store.py`).

Persists customer-imported and manually declared AI registry entries, import batches
(preview -> committed -> rolled_back), human/auto reconciliation links, distinct-scan
absence tracking, and an append-only audit log in the SAME database as `AIRegistryStore`
(SQLite by default, PostgreSQL when configured via `CONNECTOR_DATABASE_URL` / `DATABASE_URL`).
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import unicodedata
import uuid
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from db import StorageBackend, adapt_sql
from registry_store import AIRegistryStore

ENTRY_MAX_LENGTH = 512
BUSINESS_PURPOSE_MAX_LENGTH = 2000
STALE_PREVIEW_TTL_HOURS = 24
MAX_OPEN_PREVIEWS = 20
_AUDIT_SEQ_MAX_RETRIES = 8
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_ENTRY_MIGRATION_COLUMNS: tuple[tuple[str, str], ...] = (
    ("superseded_by_batch", "TEXT NOT NULL DEFAULT ''"),
)

# User-supplied entry fields from the contract (strict allowlist; nothing else is ever stored).
ENTRY_DATA_FIELDS: tuple[str, ...] = (
    "external_id",
    "name",
    "cloud",
    "account_ref",
    "resource_id",
    "resource_type",
    "region",
    "environment",
    "owner",
    "team",
    "declared_status",
    "model",
    "business_purpose",
    "criticality",
    "data_classification",
    "cost_center",
    "external_ticket_ref",
    "platform",
)

# Complete contract entry fields (server-managed + user-supplied).
ENTRY_FIELDS: tuple[str, ...] = (
    "entry_id",
    "batch_id",
    "source",
    *ENTRY_DATA_FIELDS,
    "created_at",
    "updated_at",
)

ALLOWED_CLOUDS: frozenset[str] = frozenset({"azure", "aws", "gcp", ""})
ALLOWED_DECLARED_STATUSES: frozenset[str] = frozenset(
    {"approved", "rejected", "retired", "planned", "active", "under_review", ""}
)
BATCH_STATUSES: frozenset[str] = frozenset({"preview", "committed", "rolled_back"})
LINK_TYPES: frozenset[str] = frozenset({"confirmed", "rejected", "auto"})
AUDIT_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "import_preview",
        "import_commit",
        "import_rollback",
        "entry_add",
        "entry_superseded",
        "entry_restored",
        "link_confirm",
        "link_reject",
    }
)


class StateConflictError(ValueError):
    """Raised when a batch state transition is not permitted (maps to HTTP 409)."""


def _normalize_ref_now(reference_now: datetime | None) -> datetime:
    if reference_now is None:
        return datetime.now(timezone.utc)
    if reference_now.tzinfo is None:
        return reference_now.replace(tzinfo=timezone.utc)
    return reference_now.astimezone(timezone.utc)


def _parse_utc(ts: str | None) -> datetime | None:
    if not ts:
        return None
    raw = str(ts).strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _sanitize_str(value: Any, *, max_len: int = ENTRY_MAX_LENGTH) -> str:
    """Strip control characters, trim surrounding whitespace, and cap length."""
    if value is None:
        return ""
    raw = str(value)
    cleaned = "".join(ch for ch in raw if unicodedata.category(ch) != "Cc")
    cleaned = cleaned.strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len]
    return cleaned


def _sanitize_entry_fields(raw: Mapping[str, Any]) -> tuple[dict[str, str], list[str]]:
    """Extract and sanitize strictly allowlisted contract fields (defensive copy, drops unknown keys)."""
    out: dict[str, str] = {}
    present_fields: list[str] = []
    for field in ENTRY_DATA_FIELDS:
        max_len = BUSINESS_PURPOSE_MAX_LENGTH if field == "business_purpose" else ENTRY_MAX_LENGTH
        val = _sanitize_str(raw.get(field), max_len=max_len)
        if field == "cloud":
            low = val.lower()
            val = low if low in ALLOWED_CLOUDS else ""
        elif field == "declared_status":
            low = val.lower()
            val = low if low in ALLOWED_DECLARED_STATUSES else ""
        out[field] = val
        if val:
            present_fields.append(field)
    return out, present_fields


def _is_unique_violation(exc: Exception) -> bool:
    """Return True when `exc` is a SQLite or PostgreSQL unique constraint violation."""
    if isinstance(exc, sqlite3.IntegrityError):
        return "unique" in str(exc).lower()
    pgcode = getattr(exc, "sqlstate", None) or getattr(exc, "pgcode", None)
    if pgcode == "23505":
        return True
    cls_name = type(exc).__name__
    if cls_name in {"UniqueViolation", "IntegrityError"} and "unique" in str(exc).lower():
        return True
    return False


def _row_get(row: Any, key: str, default: Any = None) -> Any:
    try:
        return row[key]
    except (KeyError, IndexError, TypeError):
        return default


def _normalize_name(name: str) -> str:
    """Normalize a register entry name for cross-batch identity matching."""
    return _NON_ALNUM_RE.sub(" ", str(name or "").strip().lower()).strip()


def _match_identity(new_entry: Any, old_entry: Any) -> str | None:
    """Return the identity match reason if two entries represent the same register record.

    Rule: external_id (case-insensitive) when both have one, else normalized name + cloud + account_ref.
    """
    new_ext = str(new_entry["external_id"] or "").strip().lower()
    old_ext = str(old_entry["external_id"] or "").strip().lower()
    if new_ext and old_ext:
        return "external_id" if new_ext == old_ext else None
    new_name = _normalize_name(str(new_entry["name"] or ""))
    old_name = _normalize_name(str(old_entry["name"] or ""))
    if not new_name or new_name != old_name:
        return None
    new_cloud = str(new_entry["cloud"] or "").strip().lower()
    old_cloud = str(old_entry["cloud"] or "").strip().lower()
    new_acct = str(new_entry["account_ref"] or "").strip().lower()
    old_acct = str(old_entry["account_ref"] or "").strip().lower()
    if new_cloud == old_cloud and new_acct == old_acct:
        return "name_cloud_account"
    return None


def _row_to_entry_dict(row: Any) -> dict[str, Any]:
    out: dict[str, Any] = {col: str(row[col]) for col in ENTRY_FIELDS}
    out["active"] = bool(row["active"])
    out["last_matched_at"] = str(row["last_matched_at"])
    out["missed_scans"] = int(row["missed_scans"])
    out["first_missed_at"] = str(row["first_missed_at"])
    out["last_counted_scan_at"] = str(row["last_counted_scan_at"])
    out["superseded_by_batch"] = str(_row_get(row, "superseded_by_batch", "") or "")
    return out


def _row_to_batch_dict(row: Any) -> dict[str, Any]:
    return {
        "batch_id": str(row["batch_id"]),
        "source": str(row["source"]),
        "filename": str(row["filename"]),
        "format": str(row["format"]),
        "status": str(row["status"]),
        "row_count": int(row["row_count"]),
        "accepted_count": int(row["accepted_count"]),
        "rejected_count": int(row["rejected_count"]),
        "created_at": str(row["created_at"]),
        "committed_at": str(row["committed_at"]),
        "rolled_back_at": str(row["rolled_back_at"]),
        "actor": str(row["actor"]),
    }


def _row_to_link_dict(row: Any) -> dict[str, Any]:
    return {
        "entry_id": str(row["entry_id"]),
        "asset_id": str(row["asset_id"]),
        "link_type": str(row["link_type"]),
        "tier": int(row["tier"]),
        "batch_id": str(row["batch_id"]),
        "at": str(row["at"]),
        "actor": str(row["actor"]),
    }


def _row_to_audit_dict(row: Any) -> dict[str, Any]:
    return {
        "event_id": str(row["event_id"]),
        "seq": int(row["seq"]),
        "at": str(row["at"]),
        "actor": str(row["actor"]),
        "event_type": str(row["event_type"]),
        "batch_id": str(row["batch_id"]),
        "entry_id": str(row["entry_id"]),
        "asset_id": str(row["asset_id"]),
        "detail_json": str(row["detail_json"]),
    }


class DeclaredRegistryStore:
    """Persistence for imported/manual AI registry entries, batches, links, absence, and audit."""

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
                CREATE TABLE IF NOT EXISTS registry_entries (
                    entry_id TEXT PRIMARY KEY,
                    batch_id TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL DEFAULT '',
                    external_id TEXT NOT NULL DEFAULT '',
                    name TEXT NOT NULL,
                    cloud TEXT NOT NULL DEFAULT '',
                    account_ref TEXT NOT NULL DEFAULT '',
                    resource_id TEXT NOT NULL DEFAULT '',
                    resource_type TEXT NOT NULL DEFAULT '',
                    region TEXT NOT NULL DEFAULT '',
                    environment TEXT NOT NULL DEFAULT '',
                    owner TEXT NOT NULL DEFAULT '',
                    team TEXT NOT NULL DEFAULT '',
                    declared_status TEXT NOT NULL DEFAULT '',
                    model TEXT NOT NULL DEFAULT '',
                    business_purpose TEXT NOT NULL DEFAULT '',
                    criticality TEXT NOT NULL DEFAULT '',
                    data_classification TEXT NOT NULL DEFAULT '',
                    cost_center TEXT NOT NULL DEFAULT '',
                    external_ticket_ref TEXT NOT NULL DEFAULT '',
                    platform TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 0,
                    last_matched_at TEXT NOT NULL DEFAULT '',
                    missed_scans INTEGER NOT NULL DEFAULT 0,
                    first_missed_at TEXT NOT NULL DEFAULT '',
                    last_counted_scan_at TEXT NOT NULL DEFAULT '',
                    superseded_by_batch TEXT NOT NULL DEFAULT ''
                )
                """
            )
            self._migrate_schema(conn)
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS registry_import_batches (
                    batch_id TEXT PRIMARY KEY,
                    source TEXT NOT NULL DEFAULT '',
                    filename TEXT NOT NULL DEFAULT '',
                    format TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    row_count INTEGER NOT NULL DEFAULT 0,
                    accepted_count INTEGER NOT NULL DEFAULT 0,
                    rejected_count INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    committed_at TEXT NOT NULL DEFAULT '',
                    rolled_back_at TEXT NOT NULL DEFAULT '',
                    actor TEXT NOT NULL DEFAULT ''
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS registry_links (
                    entry_id TEXT NOT NULL,
                    asset_id TEXT NOT NULL,
                    link_type TEXT NOT NULL,
                    tier INTEGER NOT NULL DEFAULT 0,
                    batch_id TEXT NOT NULL DEFAULT '',
                    at TEXT NOT NULL,
                    actor TEXT NOT NULL DEFAULT '',
                    relation_type TEXT NOT NULL DEFAULT 'declared_entry',
                    UNIQUE (entry_id, asset_id)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS registry_audit (
                    event_id TEXT PRIMARY KEY,
                    seq INTEGER NOT NULL UNIQUE,
                    at TEXT NOT NULL,
                    actor TEXT NOT NULL DEFAULT '',
                    event_type TEXT NOT NULL,
                    batch_id TEXT NOT NULL DEFAULT '',
                    entry_id TEXT NOT NULL DEFAULT '',
                    asset_id TEXT NOT NULL DEFAULT '',
                    detail_json TEXT NOT NULL DEFAULT '{}'
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_registry_entries_batch ON registry_entries (batch_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_registry_entries_active ON registry_entries (active)"
            )
            try:
                if self.backend == "sqlite":
                    link_cols = {
                        str(r["name"]).lower()
                        for r in conn.execute("PRAGMA table_info(registry_links)").fetchall()
                    }
                    if "relation_type" not in link_cols:
                        conn.execute(
                            "ALTER TABLE registry_links ADD COLUMN relation_type TEXT NOT NULL DEFAULT 'declared_entry'"
                        )
                else:
                    conn.execute(
                        "ALTER TABLE registry_links ADD COLUMN IF NOT EXISTS relation_type TEXT NOT NULL DEFAULT 'declared_entry'"
                    )
            except Exception:
                pass
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_registry_entries_superseded ON registry_entries (superseded_by_batch)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_registry_links_entry ON registry_links (entry_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_registry_links_type ON registry_links (link_type)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_registry_audit_batch ON registry_audit (batch_id)"
            )
            conn.commit()

    def _migrate_schema(self, conn: Any) -> None:
        """Idempotently add newer columns (e.g. `superseded_by_batch`) to existing tables."""
        if self.backend == "sqlite":
            col_rows = conn.execute("PRAGMA table_info(registry_entries)").fetchall()
            existing_cols = {str(r["name"]).lower() for r in col_rows}
        else:
            col_rows = conn.execute(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_name = 'registry_entries' AND table_schema = current_schema()"
            ).fetchall()
            existing_cols = {str(r["column_name"]).lower() for r in col_rows}

        for col_name, col_ddl in _ENTRY_MIGRATION_COLUMNS:
            if col_name not in existing_cols:
                if self.backend == "postgresql":
                    conn.execute(f"ALTER TABLE registry_entries ADD COLUMN IF NOT EXISTS {col_name} {col_ddl}")
                else:
                    try:
                        conn.execute(f"ALTER TABLE registry_entries ADD COLUMN {col_name} {col_ddl}")
                    except sqlite3.OperationalError as exc:
                        if "duplicate column name" not in str(exc).lower():
                            raise

    # ------------------------------------------------------------------ internal audit helper

    def _append_audit_locked(
        self,
        conn: Any,
        *,
        event_type: str,
        actor: str,
        batch_id: str = "",
        entry_id: str = "",
        asset_id: str = "",
        detail: Mapping[str, Any] | None = None,
        now_iso: str,
    ) -> dict[str, Any]:
        clean_type = _sanitize_str(event_type, max_len=64)
        if clean_type not in AUDIT_EVENT_TYPES:
            raise ValueError(
                f"Unknown audit event_type '{event_type}'. Valid: {', '.join(sorted(AUDIT_EVENT_TYPES))}"
            )
        clean_actor = _sanitize_str(actor)
        clean_batch = _sanitize_str(batch_id)
        clean_entry = _sanitize_str(entry_id)
        clean_asset = _sanitize_str(asset_id)
        detail_json = json.dumps(dict(detail) if detail else {}, sort_keys=True, separators=(",", ":"))
        event_id = uuid.uuid4().hex

        for attempt in range(_AUDIT_SEQ_MAX_RETRIES):
            row = conn.execute(
                self._sql("SELECT COALESCE(MAX(seq), 0) AS m FROM registry_audit")
            ).fetchone()
            seq = int(row["m"]) + 1 if row is not None else 1
            savepoint = f"sp_registry_audit_{attempt}"
            conn.execute(f"SAVEPOINT {savepoint}")
            try:
                conn.execute(
                    self._sql(
                        "INSERT INTO registry_audit "
                        "(event_id, seq, at, actor, event_type, batch_id, entry_id, asset_id, detail_json) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
                    ),
                    (
                        event_id,
                        seq,
                        now_iso,
                        clean_actor,
                        clean_type,
                        clean_batch,
                        clean_entry,
                        clean_asset,
                        detail_json,
                    ),
                )
                conn.execute(f"RELEASE SAVEPOINT {savepoint}")
                return {
                    "event_id": event_id,
                    "seq": seq,
                    "at": now_iso,
                    "actor": clean_actor,
                    "event_type": clean_type,
                    "batch_id": clean_batch,
                    "entry_id": clean_entry,
                    "asset_id": clean_asset,
                    "detail_json": detail_json,
                }
            except Exception as exc:
                if not _is_unique_violation(exc) or attempt + 1 >= _AUDIT_SEQ_MAX_RETRIES:
                    raise
                conn.execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
                conn.execute(f"RELEASE SAVEPOINT {savepoint}")

        raise RuntimeError("Failed to allocate unique audit sequence number")

    def _insert_entry_locked(
        self,
        conn: Any,
        *,
        entry_id: str,
        batch_id: str,
        source: str,
        fields: Mapping[str, str],
        now_iso: str,
        active: int,
    ) -> dict[str, Any]:
        params = (
            entry_id,
            batch_id,
            source,
            fields["external_id"],
            fields["name"],
            fields["cloud"],
            fields["account_ref"],
            fields["resource_id"],
            fields["resource_type"],
            fields["region"],
            fields["environment"],
            fields["owner"],
            fields["team"],
            fields["declared_status"],
            fields["model"],
            fields["business_purpose"],
            fields["criticality"],
            fields["data_classification"],
            fields["cost_center"],
            fields["external_ticket_ref"],
            fields["platform"],
            now_iso,
            now_iso,
            int(active),
            "",
            0,
            "",
            "",
            "",
        )
        conn.execute(
            self._sql(
                """
                INSERT INTO registry_entries (
                    entry_id, batch_id, source, external_id, name, cloud, account_ref,
                    resource_id, resource_type, region, environment, owner, team,
                    declared_status, model, business_purpose, criticality,
                    data_classification, cost_center, external_ticket_ref, platform,
                    created_at, updated_at, active, last_matched_at, missed_scans,
                    first_missed_at, last_counted_scan_at, superseded_by_batch
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?, ?, ?,
                    ?, ?, ?
                )
                """
            ),
            params,
        )
        return {
            "entry_id": entry_id,
            "batch_id": batch_id,
            "source": source,
            **{f: fields[f] for f in ENTRY_DATA_FIELDS},
            "created_at": now_iso,
            "updated_at": now_iso,
            "active": bool(active),
            "last_matched_at": "",
            "missed_scans": 0,
            "first_missed_at": "",
            "last_counted_scan_at": "",
            "superseded_by_batch": "",
        }

    # ------------------------------------------------------------------ import batches

    def _delete_preview_batches_locked(self, conn: Any, batch_ids: Sequence[str]) -> int:
        """Delete given preview batches and their inactive entries (never touches audit rows)."""
        ids = [str(bid) for bid in batch_ids if bid]
        if not ids:
            return 0
        chunk_size = 200
        for start in range(0, len(ids), chunk_size):
            chunk = ids[start : start + chunk_size]
            marks = ", ".join("?" for _ in chunk)
            params = tuple(chunk)
            conn.execute(
                self._sql(
                    f"DELETE FROM registry_links WHERE link_type = 'auto' "
                    f"AND (batch_id IN ({marks}) "
                    f"OR entry_id IN (SELECT entry_id FROM registry_entries WHERE batch_id IN ({marks}) AND active = 0))"
                ),
                params + params,
            )
            conn.execute(
                self._sql(f"DELETE FROM registry_entries WHERE batch_id IN ({marks}) AND active = 0"),
                params,
            )
            conn.execute(
                self._sql(f"DELETE FROM registry_import_batches WHERE batch_id IN ({marks}) AND status = 'preview'"),
                params,
            )
        return len(ids)

    def _purge_stale_previews_locked(
        self,
        conn: Any,
        ref_now: datetime,
        *,
        max_age_hours: int = STALE_PREVIEW_TTL_HOURS,
    ) -> int:
        """Delete abandoned preview batches and their inactive entries strictly older than `max_age_hours`."""
        cutoff = ref_now - timedelta(hours=max(1, int(max_age_hours)))
        rows = conn.execute(
            self._sql("SELECT batch_id, created_at FROM registry_import_batches WHERE status = 'preview'")
        ).fetchall()
        stale_ids: list[str] = []
        for r in rows:
            created_dt = _parse_utc(str(r["created_at"]))
            if created_dt is not None and created_dt < cutoff:
                stale_ids.append(str(r["batch_id"]))
        return self._delete_preview_batches_locked(conn, stale_ids)

    def _enforce_open_preview_cap_locked(
        self,
        conn: Any,
        *,
        max_open: int = MAX_OPEN_PREVIEWS,
        reserve: int = 1,
    ) -> int:
        """Purge oldest open preview batches when open previews would exceed `max_open`."""
        keep_limit = max(0, int(max_open) - max(0, int(reserve)))
        rows = conn.execute(
            self._sql("SELECT batch_id, created_at FROM registry_import_batches WHERE status = 'preview'")
        ).fetchall()
        if len(rows) <= keep_limit:
            return 0
        min_dt = datetime.min.replace(tzinfo=timezone.utc)
        ordered = sorted(
            rows,
            key=lambda r: (_parse_utc(str(r["created_at"])) or min_dt, str(r["batch_id"])),
        )
        excess = len(ordered) - keep_limit
        to_delete = [str(r["batch_id"]) for r in ordered[:excess]]
        return self._delete_preview_batches_locked(conn, to_delete)

    def _compute_superseding_locked(
        self,
        conn: Any,
        batch_id: str,
    ) -> dict[str, list[dict[str, str]]]:
        """Compute `{new_entry_id: [{entry_id, batch_id, match_by}, ...]}` against active entries of other batches."""
        batch_rows = conn.execute(
            self._sql(
                "SELECT entry_id, batch_id, external_id, name, cloud, account_ref "
                "FROM registry_entries WHERE batch_id = ? ORDER BY created_at ASC, name ASC, entry_id ASC"
            ),
            (batch_id,),
        ).fetchall()
        if not batch_rows:
            return {}
        active_rows = conn.execute(
            self._sql(
                "SELECT entry_id, batch_id, external_id, name, cloud, account_ref "
                "FROM registry_entries WHERE active = 1 AND batch_id != ? "
                "ORDER BY created_at ASC, name ASC, entry_id ASC"
            ),
            (batch_id,),
        ).fetchall()
        if not active_rows:
            return {}

        mapping: dict[str, list[dict[str, str]]] = {}
        for new_row in batch_rows:
            matches: list[dict[str, str]] = []
            for old_row in active_rows:
                reason = _match_identity(new_row, old_row)
                if reason is not None:
                    matches.append(
                        {
                            "entry_id": str(old_row["entry_id"]),
                            "batch_id": str(old_row["batch_id"]),
                            "match_by": reason,
                        }
                    )
            if matches:
                mapping[str(new_row["entry_id"])] = matches
        return mapping

    def superseding_map(self, preview_batch_id: str) -> dict[str, list[str]]:
        """Return `{new_entry_id: [old_entry_id, ...]}` for active entries that committing `preview_batch_id` supersedes."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                self._sql("SELECT batch_id FROM registry_import_batches WHERE batch_id = ?"),
                (preview_batch_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Import batch '{preview_batch_id}' not found")
            detailed = self._compute_superseding_locked(conn, preview_batch_id)
        return {
            new_id: [item["entry_id"] for item in old_items]
            for new_id, old_items in detailed.items()
            if old_items
        }

    def purge_stale_previews(
        self,
        now: datetime | None = None,
        *,
        max_age_hours: int = STALE_PREVIEW_TTL_HOURS,
    ) -> int:
        """Purge abandoned preview batches (and their inactive entries) older than `max_age_hours`."""
        ref_now = _normalize_ref_now(now)
        with self._lock, self._connect() as conn:
            purged = self._purge_stale_previews_locked(conn, ref_now, max_age_hours=max_age_hours)
            if purged:
                conn.commit()
        return purged

    def create_preview_batch(
        self,
        source: str,
        filename: str,
        fmt: str,
        rows: Sequence[Mapping[str, Any]],
        actor: str = "",
        *,
        row_count: int | None = None,
        rejected_count: int | None = None,
        reference_now: datetime | None = None,
    ) -> dict[str, Any]:
        """Store an import preview batch and its inactive candidate entries so commit needs no re-upload.

        Accepts either parser row envelopes (`{row, entry, errors, warnings}` — storing only
        error-free rows) or plain entry dicts. Also purges abandoned previews older than 24 hours.
        """
        ref_now = _normalize_ref_now(reference_now)
        now_iso = ref_now.isoformat()
        clean_filename = _sanitize_str(filename)
        clean_fmt = _sanitize_str(fmt, max_len=32).lower()
        clean_source = _sanitize_str(source) or (
            f"{clean_fmt}:{clean_filename}" if clean_fmt and clean_filename else clean_filename
        )
        clean_actor = _sanitize_str(actor)
        batch_id = uuid.uuid4().hex

        prepared: list[tuple[str, dict[str, str]]] = []
        skipped_rejected = 0
        for raw_row in rows:
            if not isinstance(raw_row, Mapping):
                skipped_rejected += 1
                continue
            if "entry" in raw_row and (isinstance(raw_row.get("entry"), Mapping) or "errors" in raw_row):
                row_errors = raw_row.get("errors")
                if row_errors:
                    skipped_rejected += 1
                    continue
                candidate = raw_row.get("entry")
                if not isinstance(candidate, Mapping):
                    skipped_rejected += 1
                    continue
            else:
                candidate = raw_row

            fields, _present = _sanitize_entry_fields(candidate)
            if not fields["name"]:
                skipped_rejected += 1
                continue
            prepared.append((uuid.uuid4().hex, fields))

        accepted_count = len(prepared)
        if rejected_count is not None:
            effective_rejected = max(max(0, int(rejected_count)), skipped_rejected)
        else:
            effective_rejected = skipped_rejected
        if row_count is not None:
            effective_row_count = max(int(row_count), accepted_count + effective_rejected)
            effective_rejected = max(effective_rejected, effective_row_count - accepted_count)
        else:
            effective_row_count = accepted_count + effective_rejected

        stored_entries: list[dict[str, Any]] = []
        with self._lock, self._connect() as conn:
            self._purge_stale_previews_locked(conn, ref_now)
            self._enforce_open_preview_cap_locked(conn, max_open=MAX_OPEN_PREVIEWS, reserve=1)
            conn.execute(
                self._sql(
                    """
                    INSERT INTO registry_import_batches (
                        batch_id, source, filename, format, status,
                        row_count, accepted_count, rejected_count,
                        created_at, committed_at, rolled_back_at, actor
                    ) VALUES (?, ?, ?, ?, 'preview', ?, ?, ?, ?, '', '', ?)
                    """
                ),
                (
                    batch_id,
                    clean_source,
                    clean_filename,
                    clean_fmt,
                    effective_row_count,
                    accepted_count,
                    effective_rejected,
                    now_iso,
                    clean_actor,
                ),
            )
            for entry_id, fields in prepared:
                stored_entries.append(
                    self._insert_entry_locked(
                        conn,
                        entry_id=entry_id,
                        batch_id=batch_id,
                        source=clean_source,
                        fields=fields,
                        now_iso=now_iso,
                        active=0,
                    )
                )
            self._append_audit_locked(
                conn,
                event_type="import_preview",
                actor=clean_actor,
                batch_id=batch_id,
                detail={
                    "row_count": effective_row_count,
                    "accepted_count": accepted_count,
                    "rejected_count": effective_rejected,
                    "format": clean_fmt,
                },
                now_iso=now_iso,
            )
            conn.commit()

        return {
            "batch_id": batch_id,
            "source": clean_source,
            "filename": clean_filename,
            "format": clean_fmt,
            "status": "preview",
            "row_count": effective_row_count,
            "accepted_count": accepted_count,
            "rejected_count": effective_rejected,
            "created_at": now_iso,
            "committed_at": "",
            "rolled_back_at": "",
            "actor": clean_actor,
            "entries": stored_entries,
        }

    def commit_batch(
        self,
        batch_id: str,
        actor: str = "",
        *,
        reference_now: datetime | None = None,
    ) -> dict[str, Any]:
        """Activate all preview entries in `batch_id` and transition batch status preview -> committed."""
        now_iso = _normalize_ref_now(reference_now).isoformat()
        clean_actor = _sanitize_str(actor)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                self._sql("SELECT * FROM registry_import_batches WHERE batch_id = ?"),
                (batch_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Import batch '{batch_id}' not found")
            batch = _row_to_batch_dict(row)
            if batch["status"] != "preview":
                raise StateConflictError(
                    f"Cannot commit batch '{batch_id}' in status '{batch['status']}'; expected 'preview'"
                )

            cnt_row = conn.execute(
                self._sql("SELECT COUNT(*) AS cnt FROM registry_entries WHERE batch_id = ?"),
                (batch_id,),
            ).fetchone()
            activated_count = int(cnt_row["cnt"]) if cnt_row is not None else batch["accepted_count"]

            final_actor = clean_actor or batch["actor"]
            upd_cur = conn.execute(
                self._sql(
                    "UPDATE registry_import_batches "
                    "SET status = 'committed', committed_at = ?, accepted_count = ?, actor = ? "
                    "WHERE batch_id = ? AND status = 'preview'"
                ),
                (now_iso, activated_count, final_actor, batch_id),
            )
            if upd_cur.rowcount == 0:
                raise StateConflictError(
                    f"Cannot commit batch '{batch_id}'; status is no longer 'preview'"
                )

            superseding = self._compute_superseding_locked(conn, batch_id)
            superseded_records: list[tuple[str, str, str, str]] = []
            seen_old: set[str] = set()
            for new_id, old_items in superseding.items():
                for item in old_items:
                    old_id = item["entry_id"]
                    if old_id in seen_old:
                        continue
                    seen_old.add(old_id)
                    superseded_records.append((old_id, item["batch_id"], new_id, item["match_by"]))

            for old_id, _old_batch, _new_id, _reason in superseded_records:
                conn.execute(
                    self._sql(
                        "UPDATE registry_entries "
                        "SET active = 0, superseded_by_batch = ?, updated_at = ? "
                        "WHERE entry_id = ? AND active = 1"
                    ),
                    (batch_id, now_iso, old_id),
                )

            conn.execute(
                self._sql(
                    "UPDATE registry_entries "
                    "SET active = 1, superseded_by_batch = '', updated_at = ? "
                    "WHERE batch_id = ?"
                ),
                (now_iso, batch_id),
            )
            self._append_audit_locked(
                conn,
                event_type="import_commit",
                actor=clean_actor,
                batch_id=batch_id,
                detail={
                    "row_count": batch["row_count"],
                    "accepted_count": activated_count,
                    "rejected_count": batch["rejected_count"],
                    "superseded_count": len(superseded_records),
                },
                now_iso=now_iso,
            )
            for old_id, old_batch, new_id, reason in superseded_records:
                self._append_audit_locked(
                    conn,
                    event_type="entry_superseded",
                    actor=clean_actor,
                    batch_id=batch_id,
                    entry_id=old_id,
                    detail={
                        "replaced_by_entry_id": new_id,
                        "previous_batch_id": old_batch,
                        "match_by": reason,
                    },
                    now_iso=now_iso,
                )
            conn.commit()

        batch["status"] = "committed"
        batch["accepted_count"] = activated_count
        batch["committed_at"] = now_iso
        batch["actor"] = final_actor
        batch["superseded_count"] = len(superseded_records)
        return batch

    def rollback_batch(
        self,
        batch_id: str,
        actor: str = "",
        *,
        reference_now: datetime | None = None,
    ) -> dict[str, Any]:
        """Deactivate a committed batch's entries and remove its auto links (keeping confirmed/rejected links)."""
        now_iso = _normalize_ref_now(reference_now).isoformat()
        clean_actor = _sanitize_str(actor)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                self._sql("SELECT * FROM registry_import_batches WHERE batch_id = ?"),
                (batch_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Import batch '{batch_id}' not found")
            batch = _row_to_batch_dict(row)
            if batch["status"] != "committed":
                raise StateConflictError(
                    f"Cannot roll back batch '{batch_id}' in status '{batch['status']}'; expected 'committed'"
                )

            upd_cur = conn.execute(
                self._sql(
                    "UPDATE registry_import_batches "
                    "SET status = 'rolled_back', rolled_back_at = ? "
                    "WHERE batch_id = ? AND status = 'committed'"
                ),
                (now_iso, batch_id),
            )
            if upd_cur.rowcount == 0:
                raise StateConflictError(
                    f"Cannot roll back batch '{batch_id}'; status is no longer 'committed'"
                )

            deact_row = conn.execute(
                self._sql("SELECT COUNT(*) AS cnt FROM registry_entries WHERE batch_id = ? AND active = 1"),
                (batch_id,),
            ).fetchone()
            deactivated_count = int(deact_row["cnt"]) if deact_row is not None else 0

            conn.execute(
                self._sql("UPDATE registry_entries SET active = 0, updated_at = ? WHERE batch_id = ?"),
                (now_iso, batch_id),
            )

            links_row = conn.execute(
                self._sql(
                    "SELECT COUNT(*) AS cnt FROM registry_links "
                    "WHERE link_type = 'auto' "
                    "AND (batch_id = ? OR entry_id IN (SELECT entry_id FROM registry_entries WHERE batch_id = ?))"
                ),
                (batch_id, batch_id),
            ).fetchone()
            removed_auto_links = int(links_row["cnt"]) if links_row is not None else 0

            conn.execute(
                self._sql(
                    "DELETE FROM registry_links "
                    "WHERE link_type = 'auto' "
                    "AND (batch_id = ? OR entry_id IN (SELECT entry_id FROM registry_entries WHERE batch_id = ?))"
                ),
                (batch_id, batch_id),
            )

            # Reactivate entries previously superseded by this batch (if their own batch is still committed/manual
            # and no newer active entry currently holds the same identity).
            superseded_rows = conn.execute(
                self._sql(
                    "SELECT entry_id, batch_id, external_id, name, cloud, account_ref "
                    "FROM registry_entries WHERE superseded_by_batch = ? "
                    "ORDER BY created_at ASC, name ASC, entry_id ASC"
                ),
                (batch_id,),
            ).fetchall()
            restored_records: list[tuple[str, str]] = []
            if superseded_rows:
                batch_statuses = {
                    str(b["batch_id"]): str(b["status"])
                    for b in conn.execute(
                        self._sql("SELECT batch_id, status FROM registry_import_batches")
                    ).fetchall()
                }
                active_rows = list(
                    conn.execute(
                        self._sql(
                            "SELECT entry_id, batch_id, external_id, name, cloud, account_ref "
                            "FROM registry_entries WHERE active = 1"
                        )
                    ).fetchall()
                )
                for sr in superseded_rows:
                    sr_id = str(sr["entry_id"])
                    sr_batch = str(sr["batch_id"])
                    if sr_batch and batch_statuses.get(sr_batch) != "committed":
                        conn.execute(
                            self._sql(
                                "UPDATE registry_entries SET superseded_by_batch = '', updated_at = ? "
                                "WHERE entry_id = ?"
                            ),
                            (now_iso, sr_id),
                        )
                        continue
                    newer_active = next(
                        (
                            ar
                            for ar in active_rows
                            if str(ar["entry_id"]) != sr_id and _match_identity(ar, sr) is not None
                        ),
                        None,
                    )
                    if newer_active is not None:
                        conn.execute(
                            self._sql(
                                "UPDATE registry_entries SET superseded_by_batch = ?, updated_at = ? "
                                "WHERE entry_id = ?"
                            ),
                            (str(newer_active["batch_id"]), now_iso, sr_id),
                        )
                        continue
                    conn.execute(
                        self._sql(
                            "UPDATE registry_entries "
                            "SET active = 1, superseded_by_batch = '', updated_at = ? "
                            "WHERE entry_id = ?"
                        ),
                        (now_iso, sr_id),
                    )
                    active_rows.append(sr)
                    restored_records.append((sr_id, sr_batch))

            self._append_audit_locked(
                conn,
                event_type="import_rollback",
                actor=clean_actor,
                batch_id=batch_id,
                detail={
                    "deactivated_count": deactivated_count,
                    "removed_auto_links": removed_auto_links,
                    "restored_count": len(restored_records),
                },
                now_iso=now_iso,
            )
            for sr_id, sr_batch in restored_records:
                self._append_audit_locked(
                    conn,
                    event_type="entry_restored",
                    actor=clean_actor,
                    batch_id=batch_id,
                    entry_id=sr_id,
                    detail={"original_batch_id": sr_batch},
                    now_iso=now_iso,
                )
            conn.commit()

        batch["status"] = "rolled_back"
        batch["rolled_back_at"] = now_iso
        batch["deactivated_count"] = deactivated_count
        batch["restored_count"] = len(restored_records)
        return batch

    def get_batch(self, batch_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                self._sql("SELECT * FROM registry_import_batches WHERE batch_id = ?"),
                (batch_id,),
            ).fetchone()
        return _row_to_batch_dict(row) if row is not None else None

    def list_batches(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                self._sql("SELECT * FROM registry_import_batches ORDER BY created_at DESC, batch_id DESC")
            ).fetchall()
        return [_row_to_batch_dict(r) for r in rows]

    # ------------------------------------------------------------------ entries

    def add_manual_entry(
        self,
        entry: Mapping[str, Any],
        actor: str = "",
        *,
        reference_now: datetime | None = None,
    ) -> dict[str, Any]:
        """Add an immediately active manually declared entry (source='manual')."""
        now_iso = _normalize_ref_now(reference_now).isoformat()
        clean_actor = _sanitize_str(actor)
        fields, present_fields = _sanitize_entry_fields(entry)
        if not fields["name"]:
            raise ValueError("name is required")

        entry_id = uuid.uuid4().hex
        with self._lock, self._connect() as conn:
            stored = self._insert_entry_locked(
                conn,
                entry_id=entry_id,
                batch_id="",
                source="manual",
                fields=fields,
                now_iso=now_iso,
                active=1,
            )
            self._append_audit_locked(
                conn,
                event_type="entry_add",
                actor=clean_actor,
                entry_id=entry_id,
                detail={"fields": sorted(present_fields)},
                now_iso=now_iso,
            )
            conn.commit()
        return stored

    def list_entries(
        self,
        active_only: bool = True,
        *,
        batch_id: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if active_only:
            clauses.append("active = 1")
        if batch_id is not None:
            clauses.append("batch_id = ?")
            params.append(batch_id)
        where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = self._sql(
            f"SELECT * FROM registry_entries{where_sql} ORDER BY created_at ASC, name ASC, entry_id ASC"
        )
        with self._lock, self._connect() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
        return [_row_to_entry_dict(r) for r in rows]

    def get_entry(self, entry_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                self._sql("SELECT * FROM registry_entries WHERE entry_id = ?"),
                (entry_id,),
            ).fetchone()
        return _row_to_entry_dict(row) if row is not None else None

    # ------------------------------------------------------------------ links

    def _require_active_entry_locked(self, conn: Any, entry_id: str) -> Any:
        row = conn.execute(
            self._sql("SELECT entry_id, batch_id FROM registry_entries WHERE entry_id = ? AND active = 1"),
            (entry_id,),
        ).fetchone()
        if row is None:
            raise KeyError(f"Active entry '{entry_id}' not found")
        return row

    def confirm_link(
        self,
        entry_id: str,
        asset_id: str,
        actor: str = "",
        *,
        reference_now: datetime | None = None,
    ) -> dict[str, Any]:
        """Confirm a human-verified 1:1 link between `entry_id` and `asset_id` (tier 1)."""
        clean_asset = _sanitize_str(asset_id)
        if not clean_asset:
            raise ValueError("asset_id is required")
        clean_actor = _sanitize_str(actor)
        now_iso = _normalize_ref_now(reference_now).isoformat()

        with self._lock, self._connect() as conn:
            self._require_active_entry_locked(conn, entry_id)
            # Keep confirmed/auto links 1:1 per entry while preserving rejected pairs.
            conn.execute(
                self._sql(
                    "DELETE FROM registry_links "
                    "WHERE entry_id = ? AND asset_id != ? AND link_type IN ('confirmed', 'auto')"
                ),
                (entry_id, clean_asset),
            )
            conn.execute(
                self._sql(
                    """
                    INSERT INTO registry_links (entry_id, asset_id, link_type, tier, batch_id, at, actor)
                    VALUES (?, ?, 'confirmed', 1, '', ?, ?)
                    ON CONFLICT(entry_id, asset_id) DO UPDATE SET
                        link_type = 'confirmed',
                        tier = 1,
                        batch_id = '',
                        at = excluded.at,
                        actor = excluded.actor
                    """
                ),
                (entry_id, clean_asset, now_iso, clean_actor),
            )
            self._append_audit_locked(
                conn,
                event_type="link_confirm",
                actor=clean_actor,
                entry_id=entry_id,
                asset_id=clean_asset,
                detail={"tier": 1},
                now_iso=now_iso,
            )
            conn.commit()

        return {
            "entry_id": entry_id,
            "asset_id": clean_asset,
            "link_type": "confirmed",
            "tier": 1,
            "batch_id": "",
            "at": now_iso,
            "actor": clean_actor,
        }

    def reject_link(
        self,
        entry_id: str,
        asset_id: str,
        actor: str = "",
        *,
        reference_now: datetime | None = None,
    ) -> dict[str, Any]:
        """Record a permanent 'not the same' rejection between `entry_id` and `asset_id`."""
        clean_asset = _sanitize_str(asset_id)
        if not clean_asset:
            raise ValueError("asset_id is required")
        clean_actor = _sanitize_str(actor)
        now_iso = _normalize_ref_now(reference_now).isoformat()

        with self._lock, self._connect() as conn:
            self._require_active_entry_locked(conn, entry_id)
            conn.execute(
                self._sql(
                    """
                    INSERT INTO registry_links (entry_id, asset_id, link_type, tier, batch_id, at, actor)
                    VALUES (?, ?, 'rejected', 0, '', ?, ?)
                    ON CONFLICT(entry_id, asset_id) DO UPDATE SET
                        link_type = 'rejected',
                        tier = 0,
                        batch_id = '',
                        at = excluded.at,
                        actor = excluded.actor
                    """
                ),
                (entry_id, clean_asset, now_iso, clean_actor),
            )
            self._append_audit_locked(
                conn,
                event_type="link_reject",
                actor=clean_actor,
                entry_id=entry_id,
                asset_id=clean_asset,
                detail={},
                now_iso=now_iso,
            )
            conn.commit()

        return {
            "entry_id": entry_id,
            "asset_id": clean_asset,
            "link_type": "rejected",
            "tier": 0,
            "batch_id": "",
            "at": now_iso,
            "actor": clean_actor,
        }

    def confirmed_links(self) -> dict[str, str]:
        """Return `{entry_id: asset_id}` for all confirmed links."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                self._sql(
                    "SELECT entry_id, asset_id FROM registry_links "
                    "WHERE link_type = 'confirmed' ORDER BY at ASC, entry_id ASC"
                )
            ).fetchall()
        return {str(r["entry_id"]): str(r["asset_id"]) for r in rows}

    def rejected_pairs(self) -> set[tuple[str, str]]:
        """Return `{(entry_id, asset_id), ...}` for all rejected pairs."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                self._sql("SELECT entry_id, asset_id FROM registry_links WHERE link_type = 'rejected'")
            ).fetchall()
        return {(str(r["entry_id"]), str(r["asset_id"])) for r in rows}

    def list_links(
        self,
        *,
        entry_id: str | None = None,
        link_type: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if entry_id is not None:
            clauses.append("entry_id = ?")
            params.append(entry_id)
        if link_type is not None:
            clauses.append("link_type = ?")
            params.append(link_type)
        where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = self._sql(f"SELECT * FROM registry_links{where_sql} ORDER BY at ASC, entry_id ASC, asset_id ASC")
        with self._lock, self._connect() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
        return [_row_to_link_dict(r) for r in rows]

    def save_auto_links(
        self,
        matches: Mapping[str, Mapping[str, Any]],
        batch_id: str | None = None,
        *,
        reference_now: datetime | None = None,
    ) -> int:
        """Persist tier 1-3 auto-matches without overwriting confirmed or rejected links."""
        if not matches:
            return 0
        now_iso = _normalize_ref_now(reference_now).isoformat()
        explicit_batch = _sanitize_str(batch_id) if batch_id is not None else None
        saved = 0

        with self._lock, self._connect() as conn:
            entry_batches = {
                str(r["entry_id"]): str(r["batch_id"])
                for r in conn.execute(
                    self._sql("SELECT entry_id, batch_id FROM registry_entries")
                ).fetchall()
            }
            for raw_entry_id, raw_info in matches.items():
                if not isinstance(raw_info, Mapping):
                    continue
                entry_id = _sanitize_str(raw_entry_id)
                asset_id = _sanitize_str(raw_info.get("asset_id"))
                if not entry_id or not asset_id:
                    continue
                tier = max(0, int(raw_info.get("tier") or 0))
                if explicit_batch is not None:
                    link_batch = explicit_batch
                elif raw_info.get("batch_id") is not None:
                    link_batch = _sanitize_str(raw_info.get("batch_id"))
                else:
                    link_batch = entry_batches.get(entry_id, "")

                conn.execute(
                    self._sql(
                        "DELETE FROM registry_links "
                        "WHERE entry_id = ? AND asset_id != ? AND link_type = 'auto'"
                    ),
                    (entry_id, asset_id),
                )
                conn.execute(
                    self._sql(
                        """
                        INSERT INTO registry_links (entry_id, asset_id, link_type, tier, batch_id, at, actor)
                        VALUES (?, ?, 'auto', ?, ?, ?, 'system')
                        ON CONFLICT(entry_id, asset_id) DO UPDATE SET
                            tier = excluded.tier,
                            batch_id = excluded.batch_id,
                            at = excluded.at
                        WHERE registry_links.link_type = 'auto'
                        """
                    ),
                    (entry_id, asset_id, tier, link_batch, now_iso),
                )
                saved += 1
            conn.commit()
        return saved

    # ------------------------------------------------------------------ absence tracking

    def absence(self, *, active_only: bool = True) -> dict[str, dict[str, Any]]:
        """Return persisted absence-tracking state keyed by `entry_id`."""
        where_sql = " WHERE active = 1" if active_only else ""
        sql = self._sql(
            "SELECT entry_id, last_matched_at, missed_scans, first_missed_at, last_counted_scan_at "
            f"FROM registry_entries{where_sql} ORDER BY created_at ASC, entry_id ASC"
        )
        with self._lock, self._connect() as conn:
            rows = conn.execute(sql).fetchall()
        return {
            str(r["entry_id"]): {
                "last_matched_at": str(r["last_matched_at"]),
                "missed_scans": int(r["missed_scans"]),
                "first_missed_at": str(r["first_missed_at"]),
                "last_counted_scan_at": str(r["last_counted_scan_at"]),
            }
            for r in rows
        }

    def save_absence(self, updates: Mapping[str, Mapping[str, Any]]) -> None:
        """Persist updated absence-tracking counters (allowlisted keys only)."""
        if not updates:
            return
        with self._lock, self._connect() as conn:
            existing_rows = {
                str(r["entry_id"]): r
                for r in conn.execute(
                    self._sql(
                        "SELECT entry_id, last_matched_at, missed_scans, first_missed_at, last_counted_scan_at "
                        "FROM registry_entries"
                    )
                ).fetchall()
            }
            for raw_entry_id, raw_vals in updates.items():
                entry_id = _sanitize_str(raw_entry_id)
                if entry_id not in existing_rows:
                    raise KeyError(f"Entry '{entry_id}' not found")
                if not isinstance(raw_vals, Mapping):
                    continue
                cur = existing_rows[entry_id]
                last_matched_at = (
                    _sanitize_str(raw_vals["last_matched_at"])
                    if "last_matched_at" in raw_vals
                    else str(cur["last_matched_at"])
                )
                missed_scans = (
                    max(0, int(raw_vals["missed_scans"]))
                    if "missed_scans" in raw_vals
                    else int(cur["missed_scans"])
                )
                first_missed_at = (
                    _sanitize_str(raw_vals["first_missed_at"])
                    if "first_missed_at" in raw_vals
                    else str(cur["first_missed_at"])
                )
                last_counted_scan_at = (
                    _sanitize_str(raw_vals["last_counted_scan_at"])
                    if "last_counted_scan_at" in raw_vals
                    else str(cur["last_counted_scan_at"])
                )
                conn.execute(
                    self._sql(
                        "UPDATE registry_entries "
                        "SET last_matched_at = ?, missed_scans = ?, first_missed_at = ?, last_counted_scan_at = ? "
                        "WHERE entry_id = ?"
                    ),
                    (last_matched_at, missed_scans, first_missed_at, last_counted_scan_at, entry_id),
                )
            conn.commit()

    # ------------------------------------------------------------------ audit log

    def audit(
        self,
        event_type: str,
        actor: str = "",
        *,
        batch_id: str = "",
        entry_id: str = "",
        asset_id: str = "",
        detail: Mapping[str, Any] | None = None,
        reference_now: datetime | None = None,
    ) -> dict[str, Any]:
        """Append an audit event row with monotonic UNIQUE(seq) and conflict retry."""
        now_iso = _normalize_ref_now(reference_now).isoformat()
        with self._lock, self._connect() as conn:
            ev = self._append_audit_locked(
                conn,
                event_type=event_type,
                actor=actor,
                batch_id=batch_id,
                entry_id=entry_id,
                asset_id=asset_id,
                detail=detail,
                now_iso=now_iso,
            )
            conn.commit()
        return ev

    def list_audit(
        self,
        *,
        batch_id: str | None = None,
        entry_id: str | None = None,
        asset_id: str | None = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        """Read append-only audit rows ordered by monotonic `seq`."""
        clauses: list[str] = []
        params: list[Any] = []
        if batch_id is not None:
            clauses.append("batch_id = ?")
            params.append(batch_id)
        if entry_id is not None:
            clauses.append("entry_id = ?")
            params.append(entry_id)
        if asset_id is not None:
            clauses.append("asset_id = ?")
            params.append(asset_id)
        where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        lim = max(1, int(limit))
        sql = self._sql(f"SELECT * FROM registry_audit{where_sql} ORDER BY seq ASC LIMIT ?")
        params.append(lim)
        with self._lock, self._connect() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
        return [_row_to_audit_dict(r) for r in rows]
