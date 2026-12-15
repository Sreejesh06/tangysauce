"""
Scan History Store (`connector/history_store.py`).

Persists chronological `PostureSummary` snapshots in PostgreSQL (when
`DATABASE_URL` / `CONNECTOR_DATABASE_URL` is configured) or local SQLite inside
`connector/cache/` so scan-to-scan posture drift survives container restarts.
"""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

from config import HISTORY_DB_FILE
from db import StorageBackend, adapt_sql, is_postgres_url, open_db_connection, resolve_database_url
from models import PostureSummary, ScanSnapshotMeta


class ScanHistoryStore:
    """Thread-safe PostgreSQL / SQLite store for historical AI posture scans."""

    def __init__(
        self,
        db_path: Path | None = None,
        max_history: int = 50,
        *,
        database_url: str | None = None,
    ) -> None:
        if database_url is not None:
            resolved_url = str(database_url).strip()
        elif db_path is not None:
            resolved_url = ""
        else:
            resolved_url = resolve_database_url()

        self.backend: StorageBackend = "postgresql" if is_postgres_url(resolved_url) else "sqlite"
        self.database_url: str = resolved_url if self.backend == "postgresql" else ""
        self.db_path = Path(db_path) if db_path is not None else HISTORY_DB_FILE
        self.max_history = max(1, int(max_history))
        self._lock = threading.RLock()
        if self.backend == "sqlite":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> Any:
        return open_db_connection(
            self.backend,
            database_url=self.database_url,
            db_path=self.db_path,
        )

    def _init_schema(self) -> None:
        pk_col = (
            "scan_id SERIAL PRIMARY KEY"
            if self.backend == "postgresql"
            else "scan_id INTEGER PRIMARY KEY AUTOINCREMENT"
        )
        ddl = f"""
            CREATE TABLE IF NOT EXISTS posture_scans (
                {pk_col},
                scanned_at TEXT NOT NULL,
                subscription_id TEXT NOT NULL,
                resource_group TEXT NOT NULL,
                org_risk_score INTEGER NOT NULL,
                total_workloads INTEGER NOT NULL,
                shadow_count INTEGER NOT NULL,
                agent_count INTEGER NOT NULL,
                risky_count INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            )
        """
        with self._lock, self._connect() as conn:
            conn.execute(ddl)
            conn.commit()

    @staticmethod
    def _row_to_meta(row: Any) -> ScanSnapshotMeta:
        return ScanSnapshotMeta(
            scan_id=int(row["scan_id"]),
            scanned_at=str(row["scanned_at"]),
            subscription_id=str(row["subscription_id"]),
            resource_group=str(row["resource_group"]),
            org_risk_score=int(row["org_risk_score"]),
            total_workloads=int(row["total_workloads"]),
            shadow_count=int(row["shadow_count"]),
            agent_count=int(row["agent_count"]),
            risky_count=int(row["risky_count"]),
        )

    def record_scan(self, summary: PostureSummary) -> int:
        """Persist a scan snapshot and prune entries older than `max_history`."""
        payload = summary.model_dump_json()
        insert_sql = """
            INSERT INTO posture_scans (
                scanned_at, subscription_id, resource_group,
                org_risk_score, total_workloads, shadow_count,
                agent_count, risky_count, payload_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        if self.backend == "postgresql":
            insert_sql += " RETURNING scan_id"

        params = (
            summary.scanned_at,
            summary.subscription_id,
            summary.resource_group,
            summary.org_risk_score,
            summary.total_workloads,
            summary.shadow_count,
            summary.agent_count,
            summary.risky_count,
            payload,
        )
        prune_sql = adapt_sql(
            """
            DELETE FROM posture_scans
            WHERE scan_id NOT IN (
                SELECT scan_id FROM posture_scans ORDER BY scan_id DESC LIMIT ?
            )
            """,
            self.backend,
        )

        with self._lock, self._connect() as conn:
            cur = conn.execute(adapt_sql(insert_sql, self.backend), params)
            if self.backend == "postgresql":
                inserted = cur.fetchone()
                scan_id = int(inserted["scan_id"]) if inserted is not None else 0
            else:
                scan_id = int(cur.lastrowid or 0)
            conn.execute(prune_sql, (self.max_history,))
            conn.commit()
        return scan_id

    def list_scans(self, limit: int = 20) -> list[ScanSnapshotMeta]:
        """Return newest-first scan metadata summaries."""
        safe_limit = max(1, int(limit))
        sql = adapt_sql(
            """
            SELECT scan_id, scanned_at, subscription_id, resource_group,
                   org_risk_score, total_workloads, shadow_count,
                   agent_count, risky_count
            FROM posture_scans
            ORDER BY scan_id DESC
            LIMIT ?
            """,
            self.backend,
        )
        with self._lock, self._connect() as conn:
            rows = conn.execute(sql, (safe_limit,)).fetchall()
        return [self._row_to_meta(r) for r in rows]

    def get_scan(self, scan_id: int) -> tuple[ScanSnapshotMeta, PostureSummary] | None:
        """Fetch a stored scan metadata + full PostureSummary by `scan_id`."""
        sql = adapt_sql(
            """
            SELECT scan_id, scanned_at, subscription_id, resource_group,
                   org_risk_score, total_workloads, shadow_count,
                   agent_count, risky_count, payload_json
            FROM posture_scans
            WHERE scan_id = ?
            """,
            self.backend,
        )
        with self._lock, self._connect() as conn:
            row = conn.execute(sql, (int(scan_id),)).fetchone()
        if row is None:
            return None
        return self._row_to_meta(row), PostureSummary.model_validate_json(row["payload_json"])

    def get_latest_two(self) -> list[tuple[ScanSnapshotMeta, PostureSummary]]:
        """Return up to the 2 most recent stored snapshots in newest-first order."""
        sql = """
            SELECT scan_id, scanned_at, subscription_id, resource_group,
                   org_risk_score, total_workloads, shadow_count,
                   agent_count, risky_count, payload_json
            FROM posture_scans
            ORDER BY scan_id DESC
            LIMIT 2
        """
        with self._lock, self._connect() as conn:
            rows = conn.execute(sql).fetchall()
        return [
            (self._row_to_meta(r), PostureSummary.model_validate_json(r["payload_json"]))
            for r in rows
        ]

    def count_scans(self) -> int:
        """Return total number of recorded scan snapshots."""
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM posture_scans").fetchone()
        return int(row["cnt"]) if row is not None else 0
