"""Offline unit tests for PostgreSQL (`psycopg`) and SQLite persistence backends."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

import db as connector_db  # noqa: E402
import history_store  # noqa: E402
import main as connector_main  # noqa: E402
import registry_store  # noqa: E402
from models import DiscoveredWorkload, PostureSummary  # noqa: E402
from registry_store import RegistryTriageRequest  # noqa: E402


def _make_summary(sample_config, sample_identity, workload_id: str = "ca-pg-test") -> PostureSummary:
    w = DiscoveredWorkload(
        id=workload_id,
        name=workload_id,
        resource_id=f"/subscriptions/{sample_config.subscription_id}/resourceGroups/rg-aispm-demo/providers/Microsoft.App/containerApps/{workload_id}",
        resource_type="microsoft.app/containerapps",
        location="swedencentral",
        workload_kind="NON_AGENT_LLM_APP",
        cloud="azure",
        app_insights_enabled=True,
    )
    return PostureSummary(
        scanned_at="2026-12-15T20:00:00+00:00",
        subscription_id=sample_config.subscription_id,
        resource_group=sample_config.resource_group,
        location=sample_config.location,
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


class _FakePsycopgCursor:
    def __init__(self, rows: list[dict] | None = None) -> None:
        self._rows = rows or []

    def fetchone(self) -> dict | None:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[dict]:
        return list(self._rows)


class _FakePostgresConn:
    """In-memory fake psycopg dict_row connection verifying %s SQL & RETURNING behavior."""

    def __init__(self) -> None:
        self.executed: list[tuple[str, tuple | None]] = []
        self.committed = False
        self.scans: list[dict] = []
        self.registry: dict[str, dict] = {}
        self.audit: list[dict] = []
        self._next_scan_id = 1

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def commit(self) -> None:
        self.committed = True

    def execute(self, sql: str, params=None) -> _FakePsycopgCursor:
        self.executed.append((sql, params))
        assert "?" not in sql, f"Untranslated SQLite placeholder in Postgres SQL: {sql}"
        norm = " ".join(sql.split()).lower()

        if norm.startswith("create table if not exists"):
            return _FakePsycopgCursor()

        if norm.startswith("insert into posture_scans"):
            assert "returning scan_id" in norm
            sid = self._next_scan_id
            self._next_scan_id += 1
            row = {
                "scan_id": sid,
                "scanned_at": params[0],
                "subscription_id": params[1],
                "resource_group": params[2],
                "org_risk_score": params[3],
                "total_workloads": params[4],
                "shadow_count": params[5],
                "agent_count": params[6],
                "risky_count": params[7],
                "payload_json": params[8],
            }
            self.scans.append(row)
            return _FakePsycopgCursor([{"scan_id": sid}])

        if norm.startswith("delete from posture_scans"):
            limit = int(params[0])
            ordered = sorted(self.scans, key=lambda r: r["scan_id"], reverse=True)[:limit]
            keep_ids = {r["scan_id"] for r in ordered}
            self.scans = [r for r in self.scans if r["scan_id"] in keep_ids]
            return _FakePsycopgCursor()

        if "from posture_scans" in norm and "count(*)" in norm:
            return _FakePsycopgCursor([{"cnt": len(self.scans)}])

        if "from posture_scans" in norm and "where scan_id = %s" in norm:
            sid = int(params[0])
            match = [r for r in self.scans if r["scan_id"] == sid]
            return _FakePsycopgCursor(match)

        if "from posture_scans" in norm:
            limit = int(params[0]) if params else 2
            ordered = sorted(self.scans, key=lambda r: r["scan_id"], reverse=True)[:limit]
            return _FakePsycopgCursor(ordered)

        if "select * from ai_registry where workload_id = %s" in norm:
            wid = str(params[0])
            rec = self.registry.get(wid)
            return _FakePsycopgCursor([rec] if rec else [])

        if norm.startswith("insert into ai_registry ("):
            assert "on conflict(workload_id) do update" in norm
            col_match = re.search(r"insert into ai_registry \(([^)]+)\)\s*values", norm)
            assert col_match is not None
            cols = [c.strip() for c in col_match.group(1).split(",")]
            row_dict = {col: params[idx] for idx, col in enumerate(cols)}
            wid = str(row_dict["workload_id"])
            self.registry[wid] = row_dict
            return _FakePsycopgCursor()

        if norm.startswith("update ai_registry set "):
            set_match = re.search(r"update ai_registry set (.+?)\s+where\s+workload_id\s*=\s*%s", norm)
            if set_match is not None:
                assigns = [a.strip() for a in set_match.group(1).split(",")]
                wid = str(params[-1])
                rec = self.registry[wid]
                p_idx = 0
                for assign in assigns:
                    col, expr = [part.strip() for part in assign.split("=", 1)]
                    if expr == "%s":
                        rec[col] = params[p_idx]
                        p_idx += 1
                return _FakePsycopgCursor()

        if "from registry_approval_policies" in norm or "from registry_stakeholders" in norm:
            return _FakePsycopgCursor([])

        if "coalesce(max(seq), 0)" in norm and "ai_registry_audit" in norm:
            return _FakePsycopgCursor([{"m": len(self.audit)}])

        if norm.startswith("insert into ai_registry_audit"):
            self.audit.append({"params": params})
            return _FakePsycopgCursor()

        if "from registry_settings" in norm or "from ai_registry_audit" in norm:
            return _FakePsycopgCursor([])

        return _FakePsycopgCursor()


def test_db_backend_selection_and_sql_translation(monkeypatch, tmp_path):
    assert connector_db.is_postgres_url("postgresql://user:pw@pg.example.com:5432/aispm?sslmode=require") is True
    assert connector_db.is_postgres_url("postgres://user:pw@localhost/aispm") is True
    assert connector_db.is_postgres_url("sqlite:///tmp/local.db") is False
    assert connector_db.active_storage_backend(load_dotenv=False) == "sqlite"

    monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@host:5432/db?sslmode=require")
    assert connector_db.active_storage_backend(load_dotenv=False) == "postgresql"

    monkeypatch.setenv("CONNECTOR_DATABASE_URL", "postgres://override:p@host:5432/db")
    assert connector_db.resolve_database_url(load_dotenv=False).startswith("postgres://override")

    assert connector_db.adapt_sql("SELECT * FROM t WHERE a = ? AND b = ?", "postgresql") == (
        "SELECT * FROM t WHERE a = %s AND b = %s"
    )
    assert connector_db.adapt_sql("SELECT * FROM t WHERE a = ?", "sqlite") == (
        "SELECT * FROM t WHERE a = ?"
    )

    # Explicit db_path falls back cleanly to SQLite even when DATABASE_URL is set
    local_hist = history_store.ScanHistoryStore(db_path=tmp_path / "fallback.sqlite3")
    assert local_hist.backend == "sqlite"


def test_postgres_history_and_registry_stores_round_trip(monkeypatch, sample_config, sample_identity):
    fake_conn = _FakePostgresConn()
    pg_url = "postgresql://aispm:pass@pg-aispm.postgres.database.azure.com:5432/aispm_saas?sslmode=require"
    monkeypatch.setenv("DATABASE_URL", pg_url)

    monkeypatch.setattr(
        history_store,
        "open_db_connection",
        lambda backend, **_kw: fake_conn if backend == "postgresql" else None,
    )
    monkeypatch.setattr(
        registry_store,
        "open_db_connection",
        lambda backend, **_kw: fake_conn if backend == "postgresql" else None,
    )

    hstore = history_store.ScanHistoryStore(max_history=2)
    assert hstore.backend == "postgresql"
    assert any("serial primary key" in s.lower() for s, _ in fake_conn.executed)

    s1 = _make_summary(sample_config, sample_identity, "ca-pg-1")
    s2 = _make_summary(sample_config, sample_identity, "ca-pg-2")
    s3 = _make_summary(sample_config, sample_identity, "ca-pg-3")
    id1 = hstore.record_scan(s1)
    id2 = hstore.record_scan(s2)
    id3 = hstore.record_scan(s3)
    assert (id1, id2, id3) == (1, 2, 3)
    assert hstore.count_scans() == 2
    latest = hstore.get_latest_two()
    assert [m.scan_id for m, _ in latest] == [3, 2]
    fetched = hstore.get_scan(2)
    assert fetched is not None and fetched[1].workloads[0].id == "ca-pg-2"

    rstore = registry_store.AIRegistryStore()
    assert rstore.backend == "postgresql"
    recs = rstore.reconcile_posture(s3)
    assert len(recs) == 1
    assert recs[0].workload_id == "ca-pg-3"

    triaged = rstore.apply_triage(
        "ca-pg-3",
        RegistryTriageRequest(action="APPROVE", owner="reader@example.com", team="sec"),
        s3,
    )
    assert triaged.validation_status == "APPROVED_AI"
    assert triaged.owner == "reader@example.com"
    assert fake_conn.committed is True


def test_api_health_and_capabilities_expose_storage_backend(monkeypatch, sample_config, sample_identity):
    fake_conn = _FakePostgresConn()
    pg_url = "postgresql://aispm:pass@pg-aispm.postgres.database.azure.com:5432/aispm_saas?sslmode=require"
    monkeypatch.setenv("DATABASE_URL", pg_url)
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    monkeypatch.setattr(
        history_store,
        "open_db_connection",
        lambda backend, **_kw: fake_conn if backend == "postgresql" else None,
    )
    pg_hist = history_store.ScanHistoryStore()
    summary = _make_summary(sample_config, sample_identity, "ca-pg-api")
    pg_hist.record_scan(summary)

    connector_main.app.state.history_store = pg_hist
    monkeypatch.setattr(connector_main, "_live_posture", None)
    try:
        with TestClient(connector_main.app) as client:
            h1 = client.get("/api/health")
            assert h1.status_code == 200
            assert h1.json() == {"status": "ok", "scanned": False, "storage_backend": "postgresql"}

            # Cold-start GET /api/capabilities hydrates posture from Postgres without running a live cloud crawl
            caps = client.get("/api/capabilities")
            assert caps.status_code == 200
            assert caps.json()["storage_backend"] == "postgresql"
    finally:
        connector_main.app.state.history_store = None
        monkeypatch.setattr(connector_main, "_live_posture", None)
