import json
from pathlib import Path
from fastapi.testclient import TestClient

from integrations import alerts, cnapp_siem
import main as main_mod


def _sample_gcp_data():
    return {
        "cloud": "gcp",
        "project_ids": ["proj-a"],
        "vertex": {
            "endpoints": [{"name": "ep-1", "project_id": "proj-a", "request_response_logging_enabled": False}],
            "models": [{"name": "m-1", "project_id": "proj-a"}],
            "reasoning_engines": [],
        },
        "discovery_engine": {"engines": [{"name": "eng-1", "project_id": "proj-a"}], "usage_audit_logging_enabled": False, "agents": [], "data_stores": []},
        "serverless": {
            "cloud_run_services": [
                {"name": "run-1", "project_id": "proj-a", "location": "us-central1", "labels": {"owner": "ai"}},
                {"name": "run-prot", "project_id": "proj-a", "location": "us-central1", "labels": {"aispm-protected": "true"}},
            ],
            "cloud_functions": [],
        },
        "logs": {"data_access_logging_enabled": {"aiplatform.googleapis.com": True, "discoveryengine.googleapis.com": False}},
        "network": {"component_states": {"vpc_flow_logs": {"state": "active", "note": "ok"}, "cloud_dns_logs": {"state": "configured", "note": "0 queries"}}},
    }


def test_gcp_cnapp_crosscheck_and_telemetry_assurance(tmp_path: Path, monkeypatch):
    cnapp_file = tmp_path / "cnapp.json"
    cnapp_file.write_text(json.dumps([{"type": "cloud_run_service", "name": "run-1", "account_id": "proj-a"}, {"type": "vertex_endpoint", "name": "ghost-ep", "account_id": "proj-a"}]), encoding="utf-8")
    siem_file = tmp_path / "siem.json"
    siem_file.write_text(json.dumps({"cloudtrail": [], "bedrock_invocation": []}), encoding="utf-8")
    monkeypatch.setenv("GCP_CNAPP_ADAPTER", "file")
    monkeypatch.setenv("GCP_CNAPP_FILE", str(cnapp_file))
    monkeypatch.setenv("GCP_SIEM_ADAPTER", "file")
    monkeypatch.setenv("GCP_SIEM_FILE", str(siem_file))

    out = cnapp_siem.run_gcp_integrations(_sample_gcp_data())
    assert out is not None
    assert out["cnapp"]["matched"] == 1
    assert any(x["name"] == "ep-1" for x in out["cnapp"]["in_live_only"])
    assert any(x["name"] == "ghost-ep" for x in out["cnapp"]["in_cnapp_only"])
    states = {a["control"]: a["state"] for a in out["telemetry_assurance"]}
    assert states["vertex_request_response_logging"] == "off"
    assert states["gemini_observability_config"] == "off"
    assert states["gcp_cloud_dns_logs"] == "silent"
    assert states["gcp_siem_event_flow"] == "silent"
    assert len(out["telemetry_findings"]) >= 3


def test_gcp_alert_safeguards_and_enforce(monkeypatch):
    alerts.reset_gcp_state()
    gcp_data = _sample_gcp_data()
    monkeypatch.delenv("GCP_ALERT_QUARANTINE_MODE", raising=False)

    # Defaults to dry_run
    r1 = alerts.handle_gcp_alert({"id": "a1", "source": "scc", "severity": "high", "resource": {"kind": "cloud_run_service", "name": "run-1", "location": "us-central1", "project_id": "proj-a"}}, gcp_data)
    assert r1["action"] == "would_quarantine"

    # Replay dedupe
    r_dup = alerts.handle_gcp_alert({"id": "a1", "source": "scc", "severity": "high", "resource": {"kind": "cloud_run_service", "name": "run-1", "location": "us-central1", "project_id": "proj-a"}}, gcp_data)
    assert r_dup["accepted"] is False

    # Unknown resource rejected
    r_unk = alerts.handle_gcp_alert({"id": "a2", "source": "scc", "severity": "critical", "resource": {"kind": "cloud_run_service", "name": "missing", "location": "us-central1", "project_id": "proj-a"}}, gcp_data)
    assert r_unk["action"] == "rejected_unknown_resource"

    # Protected label rejected
    r_prot = alerts.handle_gcp_alert({"id": "a3", "source": "scc", "severity": "critical", "resource": {"kind": "cloud_run_service", "name": "run-prot", "location": "us-central1", "project_id": "proj-a"}}, gcp_data)
    assert r_prot["action"] == "rejected_protected"

    # Enforce mode publishes when GCP_CONTROL_ENABLED=true
    monkeypatch.setenv("GCP_ALERT_QUARANTINE_MODE", "enforce")
    monkeypatch.setenv("GCP_CONTROL_ENABLED", "true")
    published = []
    r_enf = alerts.handle_gcp_alert({"id": "a4", "source": "siem", "severity": "critical", "resource": {"kind": "cloud_run_service", "name": "run-1", "location": "us-central1", "project_id": "proj-a"}}, gcp_data, publisher=lambda t, b: published.append((t, b)))
    assert r_enf["action"] == "quarantine_requested" and len(published) == 1

    # Hourly rate limit
    monkeypatch.setenv("GCP_ALERT_MAX_QUARANTINES_PER_HOUR", "1")
    r_rl = alerts.handle_gcp_alert({"id": "a5", "source": "siem", "severity": "critical", "resource": {"kind": "cloud_run_service", "name": "run-1", "location": "us-central1", "project_id": "proj-a"}}, gcp_data, publisher=lambda t, b: published.append((t, b)))
    assert r_rl["action"] == "rate_limited"


def test_gcp_alert_webhook_auth(monkeypatch):
    alerts.reset_gcp_state()
    monkeypatch.delenv("GCP_ALERT_TOKEN", raising=False)
    client = TestClient(main_mod.app)
    assert client.post("/api/gcp/alerts", json={}).status_code == 503
    monkeypatch.setenv("GCP_ALERT_TOKEN", "secret-tok")
    assert client.post("/api/gcp/alerts", json={}, headers={"X-AISPM-Token": "wrong"}).status_code == 401
    resp = client.post("/api/gcp/alerts", json={"id": "w1", "source": "scc", "severity": "high", "resource": {"kind": "cloud_run_service", "name": "run-1", "location": "us-central1", "project_id": "proj-a"}}, headers={"X-AISPM-Token": "secret-tok"})
    assert resp.status_code == 200
