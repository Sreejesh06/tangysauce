"""
Azure Event Grid Real-Time Webhook Handler & Event Store (`connector/eventgrid_handler.py`).

Real-time resource creation / short-lived Azure ML job capture:
- Event Grid schema: answers `Microsoft.EventGrid.SubscriptionValidationEvent`
  with `{"validationResponse": <code>}`.
- CloudEvents 1.0 schema (`specversion`/`type`/`source`/`time`): events are
  normalized to the Event Grid shape; the CloudEvents HTTP OPTIONS
  abuse-protection handshake is served by `cloudevents_options_response`.
- Shared-secret verification (`EVENTGRID_WEBHOOK_SECRET`) with a constant-time compare.
- Filters to AI-relevant resource providers and, for relevant events, asks the
  caller-supplied rescan callback for a scan (`RescanCoordinator` coalesces bursts).
- Persists sanitized events in SQLite (default) or PostgreSQL via `db.py`.

This module never imports `main.py`; the scan entry point is injected.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from config import DEFAULT_DATA_DIR
from db import StorageBackend, adapt_sql, open_db_connection, resolve_backend
from redactor import sanitize_evidence_payload

logger = logging.getLogger(__name__)

DEFAULT_EVENTGRID_DB_FILE = DEFAULT_DATA_DIR / "eventgrid_events.sqlite3"

WEBHOOK_SECRET_ENV = "EVENTGRID_WEBHOOK_SECRET"
AUTO_RESCAN_ENV = "EVENTGRID_AUTO_RESCAN"

SUBSCRIPTION_VALIDATION_EVENT = "Microsoft.EventGrid.SubscriptionValidationEvent"

TRACKED_EVENT_TYPES = frozenset(
    {
        "Microsoft.Resources.ResourceWriteSuccess",
        "Microsoft.Resources.ResourceDeleteSuccess",
        "Microsoft.MachineLearningServices.RunCompleted",
        "Microsoft.MachineLearningServices.RunStatusChanged",
        "Microsoft.MachineLearningServices.ModelRegistered",
        "Microsoft.MachineLearningServices.ModelDeployed",
        "Microsoft.MachineLearningServices.DatasetDriftDetected",
        "Microsoft.KeyVault.SecretNewVersionCreated",
    }
)

AI_RESOURCE_PROVIDER_MARKERS: tuple[str, ...] = (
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

# Name used by callers written against the earlier module layout.
_AI_SUBJECT_MARKERS = AI_RESOURCE_PROVIDER_MARKERS

RescanCallback = Callable[[dict[str, Any]], Any]


# --------------------------------------------------------------------------- #
# Schema handling
# --------------------------------------------------------------------------- #
def is_cloudevent(event: Any) -> bool:
    return isinstance(event, dict) and "specversion" in event and "type" in event


def normalize_event(event: dict[str, Any]) -> dict[str, Any]:
    """Return an Event Grid-schema view of an Event Grid or CloudEvents 1.0 event."""
    if not is_cloudevent(event):
        return event
    data = event.get("data")
    if data is None and "data_base64" in event:
        data = {}
    return {
        "id": event.get("id"),
        "eventType": event.get("type"),
        "subject": event.get("subject") or "",
        "eventTime": event.get("time"),
        "topic": event.get("source") or "",
        "data": data if isinstance(data, dict) else {},
        "dataVersion": event.get("dataschema") or "",
        "schema": "cloudevents/1.0",
    }


def parse_payload(payload: Any) -> list[dict[str, Any]]:
    """Accept an Event Grid array, a CloudEvents batch array, or a single event object."""
    if isinstance(payload, dict):
        payload = [payload]
    if not isinstance(payload, list):
        raise ValueError("Event Grid payload must be a JSON event object or array of event objects.")
    return [normalize_event(ev) for ev in payload if isinstance(ev, dict)]


def find_validation_code(events: list[dict[str, Any]]) -> str | None:
    for ev in events:
        if ev.get("eventType") == SUBSCRIPTION_VALIDATION_EVENT:
            data = ev.get("data") if isinstance(ev.get("data"), dict) else {}
            return str(data.get("validationCode") or "")
    return None


def _resource_provider(event: dict[str, Any]) -> str:
    data = event.get("data") if isinstance(event.get("data"), dict) else {}
    provider = str(data.get("resourceProvider") or "")
    if provider:
        return provider
    for candidate in (str(data.get("resourceUri") or ""), str(event.get("subject") or "")):
        if "/providers/" in candidate.lower():
            idx = candidate.lower().rindex("/providers/") + len("/providers/")
            return candidate[idx:].split("/", 1)[0]
    return ""


def is_ai_relevant_event(event: dict[str, Any]) -> bool:
    ev_type = str(event.get("eventType") or "")
    if ev_type.startswith("Microsoft.MachineLearningServices."):
        return True
    data = event.get("data") if isinstance(event.get("data"), dict) else {}
    combined = " ".join(
        (
            str(event.get("subject") or ""),
            str(data.get("resourceUri") or ""),
            str(data.get("resourceProvider") or ""),
        )
    ).lower()
    return any(marker in combined for marker in AI_RESOURCE_PROVIDER_MARKERS)


def event_triggers_rescan(event: dict[str, Any]) -> bool:
    ev_type = str(event.get("eventType") or "")
    return is_ai_relevant_event(event) and (
        ev_type in TRACKED_EVENT_TYPES or ev_type.startswith("Microsoft.MachineLearningServices.")
    )


# --------------------------------------------------------------------------- #
# Secret verification
# --------------------------------------------------------------------------- #
def configured_webhook_secret() -> str:
    return os.getenv(WEBHOOK_SECRET_ENV, "").strip()


def verify_webhook_secret(header_val: str | None, query_val: str | None) -> bool:
    """Validate `EVENTGRID_WEBHOOK_SECRET` (constant-time).

    Fails closed: with no secret configured every request is rejected, because the
    endpoint triggers full scans. Local development can opt out explicitly with
    EVENTGRID_ALLOW_UNAUTHENTICATED=1.
    """
    expected = configured_webhook_secret()
    if not expected:
        return os.getenv("EVENTGRID_ALLOW_UNAUTHENTICATED", "").strip().lower() in {"1", "true", "yes", "on"}
    provided = (header_val or query_val or "").strip()
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def auto_rescan_enabled() -> bool:
    return os.getenv(AUTO_RESCAN_ENV, "true").strip().lower() not in {"0", "false", "no", "off"}


def cloudevents_options_response(request_origin: str | None) -> dict[str, str]:
    """Headers answering the CloudEvents webhook abuse-protection OPTIONS handshake."""
    return {
        "WebHook-Allowed-Origin": (request_origin or "*").strip() or "*",
        "WebHook-Allowed-Rate": "*",
        "Allow": "POST, OPTIONS",
    }


# --------------------------------------------------------------------------- #
# Rescan coordination
# --------------------------------------------------------------------------- #
class RescanCoordinator:
    """Runs an injected rescan callback at most once at a time and coalesces bursts.

    If a rescan is requested while one is running, a single follow-up run is
    queued so changes that land mid-scan are still picked up.
    """

    def __init__(self, callback: RescanCallback) -> None:
        self._callback = callback
        self._state_lock = threading.Lock()
        self._running = False
        self._pending: dict[str, Any] | None = None

    @property
    def running(self) -> bool:
        return self._running

    def request(self, reason: dict[str, Any]) -> bool:
        """Mark a rescan wanted. Returns True if the caller should invoke `run()`."""
        with self._state_lock:
            if self._running:
                self._pending = reason
                return False
            self._running = True
            return True

    def run(self, reason: dict[str, Any]) -> None:
        current: dict[str, Any] | None = reason
        while current is not None:
            try:
                self._callback(current)
            except Exception:  # noqa: BLE001 - background task must not crash the server
                logger.exception("Event Grid triggered rescan failed")
            with self._state_lock:
                current, self._pending = self._pending, None
                if current is None:
                    self._running = False


# --------------------------------------------------------------------------- #
# Persistence
# --------------------------------------------------------------------------- #
class EventGridEventStore:
    """SQLite / PostgreSQL store for real-time Azure Event Grid notifications."""

    def __init__(self, db_path: Path | None = None, *, database_url: str | None = None) -> None:
        self.backend: StorageBackend
        self.backend, self.database_url = resolve_backend(db_path, database_url)
        self.db_path = Path(db_path) if db_path is not None else DEFAULT_EVENTGRID_DB_FILE
        self._lock = threading.RLock()
        if self.backend == "sqlite":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> Any:
        return open_db_connection(self.backend, database_url=self.database_url, db_path=self.db_path)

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
        """Persist already-normalized events (see `parse_payload`).

        A batch holding a subscription-validation event is answered with its
        `validationResponse` and nothing is stored.
        """
        if not isinstance(events, list):
            raise ValueError("Event Grid payload must be a JSON array of event objects.")
        validation_code = find_validation_code([ev for ev in events if isinstance(ev, dict)])
        if validation_code is not None:
            return {"validationResponse": validation_code, "status": "validated"}
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()
        stored: list[dict[str, Any]] = []
        triggers_rescan = False
        upsert_sql = adapt_sql(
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
        )

        with self._lock, self._connect() as conn:
            for idx, ev in enumerate(events):
                if not isinstance(ev, dict):
                    continue
                ev_id = str(ev.get("id") or f"eg-{int(now.timestamp())}-{idx}")
                ev_type = str(ev.get("eventType") or "Unknown")
                subject = str(ev.get("subject") or "")
                ev_time = str(ev.get("eventTime") or now_iso)
                data = ev.get("data") if isinstance(ev.get("data"), dict) else {}
                provider = _resource_provider(ev)
                op_name = str(data.get("operationName") or ev_type)
                ai_rel = is_ai_relevant_event(ev)
                if event_triggers_rescan(ev):
                    triggers_rescan = True

                sanitized_data, _ = sanitize_evidence_payload(data)
                conn.execute(
                    upsert_sql,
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
                stored.append(
                    {
                        "event_id": ev_id,
                        "event_type": ev_type,
                        "subject": subject,
                        "event_time": ev_time,
                        "received_at": now_iso,
                        "resource_provider": provider,
                        "operation_name": op_name,
                        "ai_relevant": ai_rel,
                        "schema": str(ev.get("schema") or "eventgrid"),
                        "data": sanitized_data,
                    }
                )
            conn.commit()

        return {
            "status": "ingested",
            "ingested_count": len(stored),
            "ai_relevant_count": sum(1 for s in stored if s["ai_relevant"]),
            "triggers_rescan": triggers_rescan,
            "events": stored,
        }

    def list_recent(self, limit: int = 50) -> list[dict[str, Any]]:
        bounded = max(1, min(int(limit), 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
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
            ).fetchall()
        out: list[dict[str, Any]] = []
        for row in rows:
            try:
                data = json.loads(row["payload_json"]) if row["payload_json"] else {}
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
            row = conn.execute("SELECT COUNT(*) AS cnt FROM eventgrid_events").fetchone()
        return int(row["cnt"]) if row else 0


# --------------------------------------------------------------------------- #
# Request handling (framework-agnostic)
# --------------------------------------------------------------------------- #
def handle_eventgrid_payload(
    payload: Any,
    store: EventGridEventStore,
    *,
    schedule_rescan: Callable[[dict[str, Any]], bool] | None = None,
) -> dict[str, Any]:
    """Process a verified webhook payload.

    Returns the validation handshake response for `SubscriptionValidationEvent`,
    otherwise persists events and, when any is AI-relevant and tracked, calls
    `schedule_rescan(reason)`; its return value is reported as `rescan_scheduled`.
    """
    events = parse_payload(payload)
    code = find_validation_code(events)
    if code is not None:
        return {"validationResponse": code, "status": "validated"}

    result = store.ingest_batch(events)
    result["rescan_scheduled"] = False
    if result["triggers_rescan"] and schedule_rescan is not None:
        reason = {
            "source": "eventgrid",
            "event_ids": [e["event_id"] for e in result["events"] if e["ai_relevant"]][:20],
            "event_types": sorted({e["event_type"] for e in result["events"] if e["ai_relevant"]}),
        }
        result["rescan_scheduled"] = bool(schedule_rescan(reason))
    return result
