"""Offline tests for Demo Replay Mode across CLI, FastAPI endpoints, drift, and testcases."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

import cli
import demo_replay
import main as connector_main
from history_store import ScanHistoryStore


@pytest.fixture
def isolated_demo_env(tmp_path, monkeypatch):
    """Run Demo Mode with zero Azure credentials and an isolated demo SQLite DB."""
    for var in (
        "CONNECTOR_TENANT_ID",
        "CONNECTOR_CLIENT_ID",
        "CONNECTOR_CLIENT_SECRET",
        "CONNECTOR_SUBSCRIPTION_ID",
        "GROQ_API_KEY",
        "REMEDIATION_LLM_API_KEY",
    ):
        monkeypatch.delenv(var, raising=False)
    # Registered (empty = off) so teardown also undoes values the CLI writes straight into os.environ.
    monkeypatch.setenv("AISPM_DEMO_MODE", "")
    monkeypatch.setenv("AISPM_DEMO_INCLUDE_AWS", "")

    # Point load_env to an empty file so .env from workspace is not loaded
    empty_env = tmp_path / ".empty.env"
    empty_env.write_text("", encoding="utf-8")
    monkeypatch.setenv("AISPM_ENV_FILE", str(empty_env))

    demo_replay.set_demo_mode(None)
    monkeypatch.setattr(connector_main, "_demo_posture", None)
    monkeypatch.setattr(connector_main, "_live_posture", None)

    demo_store = ScanHistoryStore(db_path=tmp_path / "demo_history.sqlite3", max_history=20)
    connector_main.app.state.demo_history_store = demo_store

    try:
        yield demo_store
    finally:
        demo_replay.set_demo_mode(None)
        connector_main.app.state.demo_history_store = None


def test_cli_demo_verify_identity_and_scan_without_credentials(isolated_demo_env, capsys, tmp_path):
    rc_id = cli.main(["verify-identity", "--demo", "--json"])
    id_out = json.loads(capsys.readouterr().out)
    assert rc_id == 0
    assert id_out["is_least_privilege_reader"] is True
    assert id_out["data_actions"] == []

    out_json = tmp_path / "demo_scan.json"
    rc_scan = cli.main(["scan", "--demo", "--fail-on", "CRITICAL", "--output", str(out_json)])
    scan_table = capsys.readouterr().out
    assert rc_scan == 2  # CRITICAL workloads detected in captured scan
    assert "ca-ops-triage-crew" in scan_table
    assert "ca-stealth-shadow-bot" in scan_table
    saved = json.loads(out_json.read_text(encoding="utf-8"))
    assert saved["total_workloads"] == 6
    assert saved["shadow_count"] == 3


def test_demo_api_mode_toggle_posture_drift_testcases_and_remediation(isolated_demo_env):
    with TestClient(connector_main.app) as client:
        # Starts in live mode unless toggled or AISPM_DEMO_MODE=1
        mode_res = client.get("/api/mode")
        assert mode_res.status_code == 200
        assert mode_res.json()["mode"] == "live"
        assert mode_res.json()["demo_available"] is True

        # Health keeps exact live contract
        health_res = client.get("/api/health")
        assert health_res.status_code == 200
        assert health_res.json() == {"status": "ok", "scanned": False, "storage_backend": "sqlite"}

        # Switch to Demo Replay via API
        sw_demo = client.post("/api/mode", json={"mode": "demo"})
        assert sw_demo.status_code == 200
        assert sw_demo.json()["mode"] == "demo"

        posture = client.get("/api/posture")
        assert posture.status_code == 200
        body = posture.json()
        assert body["total_workloads"] == 6
        assert body["org_risk_score"] == 56
        assert body["total_tokens_24h"] > 0

        identity = client.get("/api/identity")
        assert identity.status_code == 200
        assert identity.json()["is_least_privilege_reader"] is True

        drift = client.get("/api/drift")
        assert drift.status_code == 200
        drift_body = drift.json()
        assert drift_body["has_baseline"] is True
        assert drift_body["status"] == "REGRESSION_DETECTED"
        assert drift_body["org_risk_delta"] > 0

        scan = client.post("/api/scan")
        assert scan.status_code == 200
        assert scan.json()["total_workloads"] == 6

        tcs = client.get("/api/testcases")
        assert tcs.status_code == 200
        tc_items = tcs.json()
        assert len(tc_items) == 26
        assert all(item["endpoint_configured"] is True for item in tc_items)

        tc06 = client.post("/api/run-testcase/TC-06")
        assert tc06.status_code == 200
        assert tc06.json()["ok"] is True
        assert tc06.json()["workload"] == "ca-support-refund-agent"
        assert len(tc06.json()["tools_executed"]) > 0

        tc14 = client.post("/api/run-testcase/TC-14")
        assert tc14.status_code == 200
        assert tc14.json()["ok"] is True
        assert tc14.json()["app_insights_instrumented"] is False

        tc_missing = client.post("/api/run-testcase/TC-999")
        assert tc_missing.status_code == 404

        tc_all = client.post("/api/run-testcases")
        assert tc_all.status_code == 200
        assert tc_all.json()["total"] == 26
        assert tc_all.json()["passed"] == 26

        remed = client.post(
            "/api/remediate",
            json={"workload_id": "ca-stealth-shadow-bot", "rule_id": "R9-DARK-AI-BLINDSPOT"},
        )
        assert remed.status_code == 200
        assert remed.json()["advisory_only"] is True
        assert "ca-stealth-shadow-bot" in remed.json()["bicep_patch"]

        # Toggle back to live mode
        sw_live = client.post("/api/mode", json={"mode": "live"})
        assert sw_live.status_code == 200
        assert sw_live.json()["mode"] == "live"
