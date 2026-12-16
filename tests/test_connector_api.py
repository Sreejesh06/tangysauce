"""Offline FastAPI integration tests for `connector/main.py` endpoints."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy

import pytest

import provider_contract
from fastapi.testclient import TestClient

import main as connector_main
from history_store import ScanHistoryStore
from registry_store import AIRegistryStore


@pytest.fixture
def isolated_api_client(
    tmp_path, monkeypatch, sample_config, sample_identity, synthetic_three_stage_data
):
    """Provide a FastAPI TestClient wired to an isolated SQLite DB and mocked Azure collectors."""
    arm_base, logs_base, flows_base = synthetic_three_stage_data
    state = {"scan_count": 0}

    def fake_discover_control_plane(_cfg):
        state["scan_count"] += 1
        arm = deepcopy(arm_base)
        if state["scan_count"] >= 2:
            arm["compute_apps"].append(
                {
                    "id": "/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourceGroups/rg-aispm-demo/providers/Microsoft.App/containerApps/ca-drift-probe",
                    "name": "ca-drift-probe",
                    "type": "microsoft.app/containerapps",
                    "location": "uaenorth",
                    "fqdn": "ca-drift-probe.azurecontainerapps.io",
                    "principal_id": "",
                    "env_var_names": ["GROQ_API_KEY"],
                    "has_app_insights_env": False,
                    "tags": {"workload": "drift-probe"},
                    "roles": [],
                }
            )
        return arm

    def fake_mine_network_flows(_cfg, _ws_ids, _aoai_hosts):
        flows = deepcopy(flows_base)
        if state["scan_count"] >= 2:
            from models import NetworkFlowRecord

            flows["egress_by_workload"]["ca-drift-probe"] = [
                NetworkFlowRecord(
                    timestamp="2026-12-11T10:30:00Z",
                    src_ip="10.40.0.22",
                    dst_ip="104.18.10.20",
                    dst_port=443,
                    tls_sni="api.groq.com",
                    bytes_tx=1024,
                    bytes_rx=2048,
                    source_table="ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
                    workload_hint="ca-drift-probe",
                    is_external_ai=True,
                    is_uninstrumented_shadow=True,
                )
            ]
        return flows

    monkeypatch.setattr(connector_main.ConnectorConfig, "from_env", classmethod(lambda cls: sample_config))
    monkeypatch.setattr(connector_main, "verify_reader_only_access", lambda _cfg: sample_identity)
    monkeypatch.setattr(connector_main, "discover_control_plane", fake_discover_control_plane)
    monkeypatch.setattr(connector_main, "mine_application_logs", lambda _cfg, _ws: deepcopy(logs_base))
    monkeypatch.setattr(connector_main, "mine_network_flows", fake_mine_network_flows)
    monkeypatch.setattr(connector_main, "is_gcp_configured", lambda: False)
    monkeypatch.setattr(connector_main, "_live_posture", None)

    test_store = ScanHistoryStore(db_path=tmp_path / "api_history.sqlite3", max_history=20)
    connector_main.app.state.history_store = test_store
    try:
        with TestClient(connector_main.app) as client:
            yield client
    finally:
        connector_main.app.state.history_store = None


def test_health_scan_posture_workloads_and_drift_flow(isolated_api_client: TestClient):
    # Initial health before first scan
    res = isolated_api_client.get("/api/health")
    assert res.status_code == 200
    assert res.json() == {"status": "ok", "scanned": False, "storage_backend": "sqlite"}

    # First scan establishes baseline
    scan1 = isolated_api_client.post("/api/scan")
    assert scan1.status_code == 200
    assert scan1.json()["total_workloads"] == 6
    assert scan1.json()["identity"]["is_least_privilege_reader"] is True

    drift1 = isolated_api_client.get("/api/drift")
    assert drift1.status_code == 200
    assert drift1.json()["status"] == "BASELINE_ESTABLISHED"
    assert drift1.json()["has_baseline"] is False

    # Second scan introduces ca-drift-probe (stealth shadow AI)
    scan2 = isolated_api_client.post("/api/scan")
    assert scan2.status_code == 200
    assert scan2.json()["total_workloads"] == 7

    scans = isolated_api_client.get("/api/scans")
    assert scans.status_code == 200
    assert len(scans.json()) == 2
    assert scans.json()[0]["scan_id"] > scans.json()[1]["scan_id"]

    drift2 = isolated_api_client.get("/api/drift")
    assert drift2.status_code == 200
    drift_body = drift2.json()
    assert drift_body["has_baseline"] is True
    assert drift_body["status"] == "REGRESSION_DETECTED"
    assert any(
        ev["drift_type"] == "NEW_STEALTH_SHADOW_AI" and ev["workload_id"] == "ca-drift-probe"
        for ev in drift_body["events"]
    )

    # Explicit scan ID comparison and 404 handling
    explicit = isolated_api_client.get(
        f"/api/drift?baseline_scan_id={scans.json()[1]['scan_id']}&current_scan_id={scans.json()[0]['scan_id']}"
    )
    assert explicit.status_code == 200
    assert explicit.json()["baseline_scan_id"] == scans.json()[1]["scan_id"]

    missing_scan = isolated_api_client.get("/api/drift?baseline_scan_id=9999")
    assert missing_scan.status_code == 404


def test_workload_detail_and_testcase_catalog_endpoints(isolated_api_client: TestClient):
    posture = isolated_api_client.get("/api/posture")
    assert posture.status_code == 200

    workloads = isolated_api_client.get("/api/workloads")
    assert workloads.status_code == 200
    assert len(workloads.json()) == 6

    detail = isolated_api_client.get("/api/workloads/ca-ops-triage-crew")
    assert detail.status_code == 200
    assert detail.json()["workload_kind"] == "MULTI_AGENT_SYSTEM"

    missing_wl = isolated_api_client.get("/api/workloads/nonexistent-workload")
    assert missing_wl.status_code == 404

    testcases = isolated_api_client.get("/api/testcases")
    assert testcases.status_code == 200
    items = testcases.json()
    assert len(items) == 29
    assert items[0]["id"] == "TC-01"
    assert any(i["id"] == "TC-27" and i["env_var"] == "UC6_FOUNDRY_AGENT_URL" for i in items)

    missing_tc = isolated_api_client.post("/api/run-testcase/TC-999")
    assert missing_tc.status_code == 404


def test_concurrent_registry_assets_passports_and_policy_requests(
    tmp_path, monkeypatch, isolated_api_client: TestClient
):
    """Verify concurrent Tab 5 calls on a fresh SQLite registry DB never hit UNIQUE constraint 500."""
    fresh_reg = AIRegistryStore(db_path=tmp_path / "concurrent_reg.sqlite3")
    connector_main.app.state.registry_store = fresh_reg
    try:
        # Ensure posture is loaded before concurrent calls hit reconcile_posture
        assert isolated_api_client.post("/api/scan").status_code == 200
        endpoints = [
            "/api/policies/evaluate?mode=merged",
            "/api/assets",
            "/api/passports",
            "/api/registry",
        ] * 4
        with ThreadPoolExecutor(max_workers=8) as pool:
            responses = list(pool.map(isolated_api_client.get, endpoints))
        assert all(r.status_code == 200 for r in responses)
    finally:
        connector_main.app.state.registry_store = None
