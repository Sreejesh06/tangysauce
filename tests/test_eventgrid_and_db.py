"""Offline tests for the Event Grid webhook handler and the SQLite/PostgreSQL storage switch."""

from __future__ import annotations

import builtins
import importlib
import sys
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

import db as connector_db  # noqa: E402
import eventgrid_handler as eg  # noqa: E402
import main as connector_main  # noqa: E402
from history_store import ScanHistoryStore  # noqa: E402
from models import DiscoveredWorkload, PostureSummary  # noqa: E402
from registry_store import AIRegistryStore, RegistryTriageRequest  # noqa: E402

SUB = "a1b2c3d4-0000-4000-8000-000000000001"
AOAI_RID = f"/subscriptions/{SUB}/resourceGroups/rg-ai/providers/Microsoft.CognitiveServices/accounts/aoai-prod"
VM_RID = f"/subscriptions/{SUB}/resourceGroups/rg-ai/providers/Microsoft.Compute/virtualMachines/vm-1"


def _eg_event(rid: str, ev_id: str = "evt-1", ev_type: str = "Microsoft.Resources.ResourceWriteSuccess") -> dict:
    return {
        "id": ev_id,
        "eventType": ev_type,
        "subject": rid,
        "eventTime": "2026-12-16T10:00:00Z",
        "topic": f"/subscriptions/{SUB}",
        "data": {"resourceUri": rid, "operationName": "Microsoft.Resources/deployments/write"},
        "dataVersion": "2",
    }


def _cloud_event(rid: str, ev_id: str = "ce-1") -> dict:
    return {
        "specversion": "1.0",
        "type": "Microsoft.Resources.ResourceWriteSuccess",
        "source": f"/subscriptions/{SUB}",
        "subject": rid,
        "id": ev_id,
        "time": "2026-12-16T10:00:00Z",
        "data": {"resourceUri": rid, "resourceProvider": rid.split("/providers/", 1)[1].split("/", 1)[0]},
    }


def _summary(sample_identity, workload_id: str = "ca-pg") -> PostureSummary:
    w = DiscoveredWorkload(
        id=workload_id,
        name=workload_id,
        resource_id=f"/subscriptions/{SUB}/resourceGroups/rg/providers/Microsoft.App/containerApps/{workload_id}",
        resource_type="microsoft.app/containerapps",
        location="swedencentral",
        workload_kind="NON_AGENT_LLM_APP",
        app_insights_enabled=True,
    )
    return PostureSummary(
        scanned_at="2026-12-15T20:00:00+00:00",
        subscription_id=SUB,
        resource_group="rg",
        location="swedencentral",
        identity=sample_identity,
        org_risk_score=12,
        total_workloads=1,
        native_count=0,
        shadow_count=0,
        agent_count=0,
        multi_agent_count=0,
        safe_count=1,
        risky_count=0,
        total_tokens_24h=100,
        external_egress_bytes_24h=0,
        workloads=[w],
    )


# --------------------------------------------------------------------------- #
# db.py
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "url,expected",
    [
        ("postgresql://u:p@h:5432/db?sslmode=require", True),
        ("postgres://u@h/db", True),
        ("  POSTGRESQL://h/db ", True),
        ("sqlite:///tmp/x.db", False),
        ("", False),
        (None, False),
    ],
)
def test_is_postgres_url(url, expected):
    assert connector_db.is_postgres_url(url) is expected


def test_adapt_sql_placeholders():
    sql = "SELECT * FROM t WHERE a = ? AND b = ?"
    assert connector_db.adapt_sql(sql, "sqlite") == sql
    assert connector_db.adapt_sql(sql, "postgresql") == "SELECT * FROM t WHERE a = %s AND b = %s"


def test_resolve_database_url_prefers_connector_var(monkeypatch):
    monkeypatch.setenv("CONNECTOR_DATABASE_URL", "postgresql://a/db")
    monkeypatch.setenv("DATABASE_URL", "postgresql://b/db")
    assert connector_db.resolve_database_url(load_dotenv=False) == "postgresql://a/db"
    monkeypatch.delenv("CONNECTOR_DATABASE_URL")
    assert connector_db.resolve_database_url(load_dotenv=False) == "postgresql://b/db"


def test_resolve_backend_rules(monkeypatch, tmp_path):
    monkeypatch.setenv("DATABASE_URL", "postgresql://h/db")
    # explicit db_path pins SQLite even when env says postgres
    assert connector_db.resolve_backend(tmp_path / "x.sqlite3", None) == ("sqlite", "")
    # env decides when nothing explicit
    assert connector_db.resolve_backend(None, None) == ("postgresql", "postgresql://h/db")
    # explicit url wins
    assert connector_db.resolve_backend(tmp_path / "x", "postgres://o/db") == ("postgresql", "postgres://o/db")
    monkeypatch.setenv("DATABASE_URL", "mysql://h/db")
    assert connector_db.resolve_backend(None, None) == ("sqlite", "")


def test_db_imports_without_psycopg_and_postgres_url_raises_clear_error(monkeypatch, tmp_path):
    real_import = builtins.__import__

    def _no_psycopg(name, *args, **kwargs):
        if name == "psycopg" or name.startswith("psycopg."):
            raise ImportError("No module named 'psycopg'")
        return real_import(name, *args, **kwargs)

    for mod in [m for m in sys.modules if m == "psycopg" or m.startswith("psycopg.")]:
        monkeypatch.delitem(sys.modules, mod)
    monkeypatch.setattr(builtins, "__import__", _no_psycopg)

    reloaded = importlib.reload(connector_db)
    try:
        # SQLite path still works.
        conn = reloaded.open_db_connection("sqlite", db_path=tmp_path / "ok.sqlite3")
        conn.close()
        with pytest.raises(reloaded.PostgresDriverMissingError, match=r"azure-aispm\[postgres\]"):
            reloaded.open_db_connection("postgresql", database_url="postgresql://u:secret@h/db")
        try:
            reloaded.open_db_connection("postgresql", database_url="postgresql://u:secret@h/db")
        except RuntimeError as exc:
            assert "secret" not in str(exc)
    finally:
        monkeypatch.setattr(builtins, "__import__", real_import)
        importlib.reload(connector_db)


def test_history_store_sqlite_end_to_end(tmp_path, sample_identity):
    store = ScanHistoryStore(db_path=tmp_path / "h.sqlite3", max_history=2)
    assert store.backend == "sqlite"
    ids = [store.record_scan(_summary(sample_identity)) for _ in range(3)]
    assert ids == sorted(ids) and ids[0] > 0
    assert store.count_scans() == 2
    assert [m.scan_id for m in store.list_scans()] == [ids[2], ids[1]]
    meta, summary = store.get_scan(ids[2])
    assert meta.scan_id == ids[2] and summary.workloads[0].id == "ca-pg"
    assert store.get_scan(ids[0]) is None
    assert len(store.get_latest_two()) == 2


def test_registry_store_sqlite_end_to_end(tmp_path, sample_identity):
    store = AIRegistryStore(db_path=tmp_path / "r.sqlite3")
    assert store.backend == "sqlite"
    summary = _summary(sample_identity)
    records = store.reconcile_posture(summary, root_dir=tmp_path)
    assert [r.workload_id for r in records] == ["ca-pg"]
    rec = store.apply_triage(
        "ca-pg",
        RegistryTriageRequest(action="ASSIGN_OWNER", owner="alice@example.com"),
        summary,
        root_dir=tmp_path,
    )
    assert rec.owner == "alice@example.com"
    again = store.reconcile_posture(summary, root_dir=tmp_path)
    assert again[0].owner == "alice@example.com" and again[0].triage_action == "ASSIGN_OWNER"


class _FakeCursor:
    def __init__(self, rows: list[dict] | None = None) -> None:
        self._rows = rows or []

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return list(self._rows)


class _FakePgConn:
    """Minimal psycopg-like connection recording SQL; emulates RETURNING for posture_scans."""

    def __init__(self, log: list[tuple[str, Any]]) -> None:
        self.log = log

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False

    def commit(self):
        pass

    def execute(self, sql: str, params: Any = None):
        self.log.append((sql, params))
        if "RETURNING scan_id" in sql:
            return _FakeCursor([{"scan_id": 41}])
        if "COUNT(*)" in sql:
            return _FakeCursor([{"cnt": 0}])
        return _FakeCursor()


def test_history_store_postgres_path_uses_pg_sql(monkeypatch, sample_identity):
    log: list[tuple[str, Any]] = []
    calls: list[dict] = []

    def _fake_open(backend, *, database_url="", db_path=None):
        calls.append({"backend": backend, "url": database_url})
        assert backend == "postgresql"
        return _FakePgConn(log)

    import history_store as hs

    monkeypatch.setattr(hs, "open_db_connection", _fake_open)
    store = ScanHistoryStore(database_url="postgresql://u@h/db")
    assert store.backend == "postgresql"
    assert "BIGSERIAL" in log[0][0] and "AUTOINCREMENT" not in log[0][0]
    assert store.record_scan(_summary(sample_identity)) == 41
    pg_sql = [sql for sql, _ in log[1:]]
    assert all("?" not in sql for sql in pg_sql)
    assert any("%s" in sql for sql in pg_sql)
    assert calls[0]["url"] == "postgresql://u@h/db"


# --------------------------------------------------------------------------- #
# eventgrid_handler.py
# --------------------------------------------------------------------------- #
@pytest.fixture
def eg_store(tmp_path) -> eg.EventGridEventStore:
    return eg.EventGridEventStore(db_path=tmp_path / "eg.sqlite3")


def test_validation_handshake(eg_store):
    payload = [
        {
            "id": "v1",
            "eventType": eg.SUBSCRIPTION_VALIDATION_EVENT,
            "subject": "",
            "data": {"validationCode": "ABC-123", "validationUrl": "https://example.invalid"},
        }
    ]
    called: list[dict] = []
    out = eg.handle_eventgrid_payload(payload, eg_store, schedule_rescan=lambda r: called.append(r) or True)
    assert out == {"validationResponse": "ABC-123", "status": "validated"}
    assert called == []
    assert eg_store.count_events() == 0


def test_cloudevents_parsing_and_rescan(eg_store):
    reasons: list[dict] = []
    out = eg.handle_eventgrid_payload(
        _cloud_event(AOAI_RID), eg_store, schedule_rescan=lambda r: reasons.append(r) or True
    )
    assert out["ingested_count"] == 1
    ev = out["events"][0]
    assert ev["event_type"] == "Microsoft.Resources.ResourceWriteSuccess"
    assert ev["subject"] == AOAI_RID
    assert ev["resource_provider"] == "Microsoft.CognitiveServices"
    assert ev["schema"] == "cloudevents/1.0"
    assert out["triggers_rescan"] is True and out["rescan_scheduled"] is True
    assert reasons and reasons[0]["event_ids"] == ["ce-1"]
    assert eg_store.list_recent()[0]["event_id"] == "ce-1"


def test_irrelevant_provider_filtered(eg_store):
    reasons: list[dict] = []
    out = eg.handle_eventgrid_payload(
        [_eg_event(VM_RID)], eg_store, schedule_rescan=lambda r: reasons.append(r) or True
    )
    assert out["ingested_count"] == 1
    assert out["ai_relevant_count"] == 0
    assert out["triggers_rescan"] is False and out["rescan_scheduled"] is False
    assert reasons == []
    assert out["events"][0]["resource_provider"] == "Microsoft.Compute"


def test_aml_event_type_is_relevant_and_upsert_is_idempotent(eg_store):
    ev = _eg_event(VM_RID, ev_id="aml-1", ev_type="Microsoft.MachineLearningServices.RunCompleted")
    assert eg.event_triggers_rescan(eg.normalize_event(ev))
    eg_store.ingest_batch([ev])
    eg_store.ingest_batch([ev])
    assert eg_store.count_events() == 1


def test_payload_secrets_are_redacted(eg_store):
    ev = _eg_event(AOAI_RID)
    ev["data"]["authorization"] = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijk"
    out = eg_store.ingest_batch([ev])
    assert "eyJhbGciOiJIUzI1NiJ9" not in str(out["events"][0]["data"])


def test_verify_webhook_secret(monkeypatch):
    monkeypatch.delenv(eg.WEBHOOK_SECRET_ENV, raising=False)
    monkeypatch.delenv("EVENTGRID_ALLOW_UNAUTHENTICATED", raising=False)
    assert eg.verify_webhook_secret(None, None) is False  # fails closed without a secret
    monkeypatch.setenv("EVENTGRID_ALLOW_UNAUTHENTICATED", "1")
    assert eg.verify_webhook_secret(None, None) is True  # explicit local-dev opt-out
    monkeypatch.delenv("EVENTGRID_ALLOW_UNAUTHENTICATED")
    monkeypatch.setenv(eg.WEBHOOK_SECRET_ENV, "s3cr3t")
    assert eg.verify_webhook_secret("s3cr3t", None) is True
    assert eg.verify_webhook_secret(None, "s3cr3t") is True
    assert eg.verify_webhook_secret("wrong", None) is False
    assert eg.verify_webhook_secret(None, None) is False


def test_verify_webhook_secret_uses_constant_time_compare(monkeypatch):
    seen: list[tuple] = []
    real = eg.hmac.compare_digest
    monkeypatch.setattr(eg.hmac, "compare_digest", lambda a, b: seen.append((a, b)) or real(a, b))
    monkeypatch.setenv(eg.WEBHOOK_SECRET_ENV, "s3cr3t")
    assert eg.verify_webhook_secret("nope", None) is False
    assert len(seen) == 1


def test_rescan_coordinator_coalesces():
    runs: list[dict] = []
    coord: eg.RescanCoordinator

    def _cb(reason):
        runs.append(reason)
        if len(runs) == 1:
            # Two requests arrive while the first scan runs: only one follow-up is queued.
            assert coord.request({"n": 2}) is False
            assert coord.request({"n": 3}) is False

    coord = eg.RescanCoordinator(_cb)
    assert coord.request({"n": 1}) is True
    coord.run({"n": 1})
    assert runs == [{"n": 1}, {"n": 3}]
    assert coord.running is False


def test_rescan_coordinator_survives_callback_error():
    def _boom(_reason):
        raise RuntimeError("scan failed")

    coord = eg.RescanCoordinator(_boom)
    assert coord.request({}) is True
    coord.run({})
    assert coord.running is False and coord.request({}) is True


# --------------------------------------------------------------------------- #
# FastAPI route
# --------------------------------------------------------------------------- #
@pytest.fixture
def eg_client(tmp_path, monkeypatch):
    reasons: list[dict] = []
    connector_main.app.state.eventgrid_store = eg.EventGridEventStore(db_path=tmp_path / "eg_api.sqlite3")
    connector_main.app.state.eventgrid_rescan_callback = reasons.append
    monkeypatch.delenv(eg.WEBHOOK_SECRET_ENV, raising=False)
    monkeypatch.delenv(eg.AUTO_RESCAN_ENV, raising=False)
    monkeypatch.setenv("EVENTGRID_ALLOW_UNAUTHENTICATED", "1")
    try:
        yield TestClient(connector_main.app), reasons
    finally:
        connector_main.app.state.eventgrid_store = None
        connector_main.app.state.eventgrid_rescan_callback = None


def test_route_validation_handshake(eg_client):
    client, reasons = eg_client
    resp = client.post(
        "/api/events/eventgrid",
        json=[{"id": "v", "eventType": eg.SUBSCRIPTION_VALIDATION_EVENT, "data": {"validationCode": "XYZ"}}],
    )
    assert resp.status_code == 200
    assert resp.json()["validationResponse"] == "XYZ"
    assert reasons == []


def test_route_cloudevents_options_handshake(eg_client):
    client, _ = eg_client
    resp = client.options("/api/events/eventgrid", headers={"WebHook-Request-Origin": "eventgrid.azure.net"})
    assert resp.status_code == 200
    assert resp.headers["WebHook-Allowed-Origin"] == "eventgrid.azure.net"


def test_route_relevant_event_triggers_rescan_callback(eg_client):
    client, reasons = eg_client
    resp = client.post("/api/events/eventgrid", json=[_eg_event(AOAI_RID)])
    assert resp.status_code == 200
    body = resp.json()
    assert body["triggers_rescan"] is True and body["rescan_scheduled"] is True
    assert len(reasons) == 1 and reasons[0]["source"] == "eventgrid"
    listing = client.get("/api/events/eventgrid").json()
    assert listing["storage_backend"] == "sqlite" and listing["total_count"] == 1


def test_route_cloudevents_batch_content_type(eg_client):
    client, reasons = eg_client
    import json as _json

    resp = client.post(
        "/api/events/eventgrid",
        content=_json.dumps([_cloud_event(AOAI_RID, "ce-a"), _cloud_event(VM_RID, "ce-b")]),
        headers={"Content-Type": "application/cloudevents-batch+json"},
    )
    assert resp.status_code == 200
    assert resp.json()["ingested_count"] == 2 and resp.json()["ai_relevant_count"] == 1
    assert len(reasons) == 1


def test_route_auto_scan_disabled(eg_client, monkeypatch):
    client, reasons = eg_client
    resp = client.post("/api/events/eventgrid?auto_scan=false", json=[_eg_event(AOAI_RID)])
    assert resp.json()["rescan_scheduled"] is False
    monkeypatch.setenv(eg.AUTO_RESCAN_ENV, "false")
    resp = client.post("/api/events/eventgrid", json=[_eg_event(AOAI_RID, "e2")])
    assert resp.json()["rescan_scheduled"] is False
    assert reasons == []


def test_route_irrelevant_event_no_rescan(eg_client):
    client, reasons = eg_client
    resp = client.post("/api/events/eventgrid", json=[_eg_event(VM_RID)])
    assert resp.status_code == 200 and resp.json()["rescan_scheduled"] is False
    assert reasons == []


def test_route_rejects_bad_secret(eg_client, monkeypatch):
    client, reasons = eg_client
    monkeypatch.setenv(eg.WEBHOOK_SECRET_ENV, "top-secret-value")
    bad = client.post("/api/events/eventgrid", json=[_eg_event(AOAI_RID)], headers={"X-EventGrid-Secret": "nope"})
    assert bad.status_code == 401
    assert "top-secret-value" not in bad.text
    missing = client.post("/api/events/eventgrid", json=[_eg_event(AOAI_RID)])
    assert missing.status_code == 401
    ok_header = client.post(
        "/api/events/eventgrid", json=[_eg_event(AOAI_RID)], headers={"X-EventGrid-Secret": "top-secret-value"}
    )
    assert ok_header.status_code == 200
    ok_query = client.post("/api/events/eventgrid?code=top-secret-value", json=[_eg_event(AOAI_RID, "e3")])
    assert ok_query.status_code == 200
    assert len(reasons) == 2


def test_route_rejects_invalid_json(eg_client):
    client, _ = eg_client
    resp = client.post("/api/events/eventgrid", content=b"{not json", headers={"Content-Type": "application/json"})
    assert resp.status_code == 400
    resp = client.post("/api/events/eventgrid", json="just-a-string")
    assert resp.status_code == 400
