"""
Azure Event Grid Real-Time Webhook Handler & Persistent Event Store
(`connector/eventgrid_handler.py`).

Implements real-time resource creation and short-lived Azure ML job capture
(`Landscape View` R025, R026, R028):
- Handles `Microsoft.EventGrid.SubscriptionValidationEvent` handshake.
- Ingests `Microsoft.Resources.ResourceWriteSuccess`, `ResourceDeleteSuccess`,
  `Microsoft.MachineLearningServices.RunStatusChanged`, `RunCompleted`,
  `ModelRegistered`, `ModelDeployed`, and `Microsoft.KeyVault.*` events.
- Persists sanitized events in PostgreSQL (SaaS) or SQLite (local) via `db.py`.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import threading
from typing import Any

from config import DEFAULT_DATA_DIR
from db import StorageBackend, adapt_sql, is_postgres_url, open_db_connection, resolve_database_url
from redactor import sanitize_evidence_payload

DEFAULT_EVENTGRID_DB_FILE = DEFAULT_DATA_DIR / "eventgrid_events.sqlite3"

TRACKED_EVENT_TYPES = {
    "Microsoft.Resources.ResourceWriteSuccess",
    "Microsoft.Resources.ResourceDeleteSuccess",
    "Microsoft.MachineLearningServices.RunCompleted",
    "Microsoft.MachineLearningServices.RunStatusChanged",
    "Microsoft.MachineLearningServices.ModelRegistered",
    "Microsoft.MachineLearningServices.ModelDeployed",
    "Microsoft.MachineLearningServices.DatasetDriftDetected",
    "Microsoft.KeyVault.SecretNewVersionCreated",
}

_AI_SUBJECT_MARKERS = (
    "microsoft.cognitiveservices",
    "microsoft.machinelearningservices",
    "microsoft.search",
    "microsoft.app/containerapps",
    "microsoft.web/sites",
    "microsoft.apimanagement",
    "microsoft.containerregistry",
    "microsoft.network/networksecuritygroups",
    "microsoft.network/privateendpoints",
    "microsoft.keyvault",
    "microsoft.dbforpostgresql",
)


def is_ai_relevant_event(event: dict[str, Any]) -> bool:
    ev_type = str(event.get("eventType") or "")
    if ev_type.startswith("Microsoft.MachineLearningServices."):
        return True
    subject = str(event.get("subject") or "").lower()
    data = event.get("data") if isinstance(event.get("data"), dict) else {}
    res_uri = str(data.get("resourceUri") or data.get("resourceProvider") or "").lower()
    combined = f"{subject} {res_uri}"
    return any(marker in combined for marker in _AI_SUBJECT_MARKERS)


class EventGridEventStore:
    """PostgreSQL / SQLite persistent store for real-time Azure Event Grid notifications."""

    def __init__(
        self,
        db_path: Path | None = None,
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
        self.db_path = Path(db_path) if db_path is not None else DEFAULT_EVENTGRID_DB_FILE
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
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS eventgrid_events (
                    event_id TEXT PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    event_time TEXT NOT NULL,
                    received_at TEXT NOT NULL,
                    resource_provider TEXT NOT NULL DEFAULT '',
                    operation_name TEXT NOT NULL DEFAULT '',
                    ai_relevant INTEGER NOT NULL DEFAULT 1,
                    payload_json TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def ingest_batch(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        """Process an Event Grid webhook payload (validation handshake or real-time events)."""
        if not isinstance(events, list):
            raise ValueError("Event Grid payload must be a JSON array of event objects.")

        for ev in events:
            if isinstance(ev, dict) and ev.get("eventType") == "Microsoft.EventGrid.SubscriptionValidationEvent":
                code = str((ev.get("data") or {}).get("validationCode") or "")
                return {
                    "validationResponse": code,
                    "status": "validated",
                }

        now_iso = datetime.now(timezone.utc).isoformat()
        stored: list[dict[str, Any]] = []
        triggers_rescan = False

        with self._lock, self._connect() as conn:
            for idx, raw_ev in enumerate(events):
                if not isinstance(raw_ev, dict):
                    continue
                ev_id = str(raw_ev.get("id") or f"eg-{int(datetime.now(timezone.utc).timestamp())}-{idx}")
                ev_type = str(raw_ev.get("eventType") or "Unknown")
                subject = str(raw_ev.get("subject") or "")
                ev_time = str(raw_ev.get("eventTime") or now_iso)
                data = raw_ev.get("data") if isinstance(raw_ev.get("data"), dict) else {}
                provider = str(data.get("resourceProvider") or "")
                if not provider and "/providers/" in subject.lower():
                    provider = subject.split("/providers/", 1)[1].split("/", 1)[0]
                op_name = str(data.get("operationName") or ev_type)
                ai_rel = is_ai_relevant_event(raw_ev)
                if ai_rel and (ev_type in TRACKED_EVENT_TYPES or ev_type.startswith("Microsoft.MachineLearningServices.")):
                    triggers_rescan = True

                sanitized_data, _ = sanitize_evidence_payload(data)
                record = {
                    "event_id": ev_id,
                    "event_type": ev_type,
                    "subject": subject,
                    "event_time": ev_time,
                    "received_at": now_iso,
                    "resource_provider": provider,
                    "operation_name": op_name,
                    "ai_relevant": ai_rel,
                    "data": sanitized_data,
                }
                conn.execute(
                    adapt_sql(
                        """
                        INSERT INTO eventgrid_events (
                            event_id, event_type, subject, event_time, received_at,
                            resource_provider, operation_name, ai_relevant, payload_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT (event_id) DO UPDATE SET
                            event_type = EXCLUDED.event_type,
                            subject = EXCLUDED.subject,
                            event_time = EXCLUDED.event_time,
                            received_at = EXCLUDED.received_at,
                            resource_provider = EXCLUDED.resource_provider,
                            operation_name = EXCLUDED.operation_name,
                            ai_relevant = EXCLUDED.ai_relevant,
                            payload_json = EXCLUDED.payload_json
                        """,
                        self.backend,
                    ),
                    (
                        ev_id,
                        ev_type,
                        subject,
                        ev_time,
                        now_iso,
                        provider,
                        op_name,
                        1 if ai_rel else 0,
                        json.dumps(sanitized_data),
                    ),
                )
                stored.append(record)
            conn.commit()

        return {
            "status": "ingested",
            "ingested_count": len(stored),
            "ai_relevant_count": sum(1 for s in stored if s["ai_relevant"]),
            "triggers_rescan": triggers_rescan,
            "events": stored,
        }

    def list_recent(self, limit: int = 50) -> list[dict[str, Any]]:
        bounded = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                adapt_sql(
                    """
                    SELECT event_id, event_type, subject, event_time, received_at,
                           resource_provider, operation_name, ai_relevant, payload_json
                    FROM eventgrid_events
                    ORDER BY received_at DESC
                    LIMIT ?
                    """,
                    self.backend,
                ),
                (bounded,),
            )
            rows = cur.fetchall()
        out: list[dict[str, Any]] = []
        for row in rows:
            raw_payload = row["payload_json"]
            try:
                data = json.loads(raw_payload) if raw_payload else {}
            except ValueError:
                data = {}
            out.append(
                {
                    "event_id": row["event_id"],
                    "event_type": row["event_type"],
                    "subject": row["subject"],
                    "event_time": row["event_time"],
                    "received_at": row["received_at"],
                    "resource_provider": row["resource_provider"],
                    "operation_name": row["operation_name"],
                    "ai_relevant": bool(row["ai_relevant"]),
                    "data": data,
                }
            )
        return out

    def count_events(self) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute("SELECT COUNT(*) AS cnt FROM eventgrid_events")
            row = cur.fetchone()
            return int(row["cnt"]) if row else 0


def verify_webhook_secret(header_val: str | None, query_val: str | None) -> bool:
    """Validate optional EVENTGRID_WEBHOOK_SECRET if configured."""
    expected = os.getenv("EVENTGRID_WEBHOOK_SECRET", "").strip()
    if not expected:
        return True
    provided = (header_val or query_val or "").strip()
    return provided == expected
