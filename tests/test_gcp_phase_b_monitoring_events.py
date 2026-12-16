"""GCP Phase B: Cloud Monitoring aggregates, Pub/Sub push events (CAI feed + audit logs), push auth. ALL MOCKED; no Google call is made.

UNVERIFIED against live traffic: metric type names, CAI feed `resource.data` field names, audit method strings.
"""
from __future__ import annotations

import base64
import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import main as connector_main
from collectors.gcp import metrics_miner
from collectors.gcp.auth import GcpRestError
from history_store import ScanHistoryStore
from integrations.gcp_events import apply_gcp_event, reset_seen, verify_push_jwt

PID = "arctic-welder-517806-b8"
RID = f"projects/{PID}/locations/us-central1/services/new-agent"


def _pt(v, kind="int64Value"):
    return {"value": {kind: str(v) if kind == "int64Value" else v}}


# ------------------------------------------------------------------ metrics
def test_metrics_keep_aggregates_only_and_never_raw_points_or_label_values(monkeypatch):
    rows = [
        {"metric": {"type": "run.googleapis.com/request_count", "labels": {"response_code_class": "5xx", "secret_label": "LEAK"}}, "metricKind": "DELTA",
         "resource": {"type": "cloud_run_revision", "labels": {"service_name": "svc1", "project_id": PID, "configuration_name": "LEAK"}},
         "points": [_pt(5), _pt(3), _pt(2)]},
        {"metric": {"type": "run.googleapis.com/request_count", "labels": {"response_code_class": "2xx"}}, "metricKind": "DELTA",
         "resource": {"type": "cloud_run_revision", "labels": {"service_name": "svc1"}}, "points": [_pt(40)]},
        {"metric": {"type": "aiplatform.googleapis.com/publisher/online_serving/token_count"}, "metricKind": "CUMULATIVE",
         "resource": {"type": "aiplatform.googleapis.com/PublisherModel", "labels": {"model_user_id": "gemini-2.0-flash", "location": "us-central1"}},
         "points": [_pt(900), _pt(500), _pt(100)]},
        {"metric": {"type": "aiplatform.googleapis.com/prediction/online/replicas"}, "metricKind": "GAUGE", "resource": {"type": "x", "labels": {"endpoint_id": "e1"}}, "points": [_pt(1.5, "doubleValue"), _pt(4.5, "doubleValue")]},
        {"metric": {"type": "aiplatform.googleapis.com/empty"}, "metricKind": "DELTA", "resource": {"type": "x"}, "points": []},
    ]

    by_type = {r["metric"]["type"]: [] for r in rows}
    for r in rows:
        by_type[r["metric"]["type"]].append(r)

    def fake(url, _t, *, list_key, params, **_k):
        if list_key == "metricDescriptors":  # live API: descriptors are listed by prefix
            pre = params["filter"].split('"')[1]
            return [{"type": t} for t in by_type if t.startswith(pre)]
        assert list_key == "timeSeries" and "interval.startTime" in params
        f = params["filter"]
        assert "starts_with" not in f and f.count("metric.type") == 1, "live API returns HTTP 400 unless exactly one metric type is queried"
        return by_type.get(f.split('"')[1], [])

    monkeypatch.setattr(metrics_miner, "gcp_get_paginated", fake)
    out = metrics_miner.collect_ai_metrics(SimpleNamespace(project_ids=(PID,)), "tok")
    blob = json.dumps(out)
    assert "LEAK" not in blob and '"points": [' not in blob  # no label values outside the whitelist, no raw points
    w = out["by_workload"]["svc1"]
    assert w["requests_24h"] == 50 and w["errors_24h"] == 10
    tok = next(s for s in out["series"] if s["metric_type"].endswith("token_count"))
    assert tok["total"] == 800 and tok["max"] == 900 and tok["median"] == 500 and tok["points"] == 3  # cumulative: newest - oldest
    gauge = next(s for s in out["series"] if s["kind"] == "GAUGE")
    assert gauge["total"] is None and gauge["median"] == 3.0 and out["status"] == "available"
    assert all(s["metric_type"] != "aiplatform.googleapis.com/empty" for s in out["series"])


def test_metrics_denied_is_not_accessible_not_zero(monkeypatch):
    def deny(*_a, **_k):
        raise GcpRestError("HTTP 403", status_code=403)

    monkeypatch.setattr(metrics_miner, "gcp_get_paginated", deny)
    out = metrics_miner.collect_ai_metrics(SimpleNamespace(project_ids=(PID,)), "tok")
    assert out["status"] == "not_accessible" and out["by_workload"] == {} and len(out["collector_errors"]) == 3


# ------------------------------------------------------------------ events
def _env(data: dict, mid: str) -> dict:
    return {"message": {"data": base64.b64encode(json.dumps(data).encode()).decode(), "messageId": mid, "attributes": {"k": "v"}}, "subscription": "s"}


def _cai(name=RID, deleted=False, secret=False):
    data = {"labels": {"owner": "a"}, "template": {"serviceAccount": f"agent@{PID}.iam.gserviceaccount.com",
                                                   **({"containers": [{"env": [{"name": "OPENAI_API_KEY", "value": "sk-LEAK"}]}]} if secret else {})}}
    return {"asset": {"name": f"//run.googleapis.com/{name}", "assetType": "run.googleapis.com/Service", "resource": {"data": data}}, "deleted": deleted}


def test_cai_upsert_dedupe_remove_and_no_values_stored():
    reset_seen()
    inv: dict = {"serverless": {"cloud_run_services": []}}
    r = apply_gcp_event(inv, _env(_cai(secret=True), "m1"))
    assert r["applied"] and r["action"] == "upsert"
    svc = inv["serverless"]["cloud_run_services"][0]
    assert svc["id"] == RID and svc["name"] == "new-agent" and svc["provisional"] and svc["env_var_names"] == [] and svc["location"] == "us-central1"
    assert "LEAK" not in json.dumps(inv)
    assert apply_gcp_event(inv, _env(_cai(), "m1")) == {"applied": False, "reason": "duplicate_message", "message_id": "m1"}  # Pub/Sub redelivery
    assert apply_gcp_event(inv, _env(_cai(deleted=True), "m2"))["action"] == "remove" and not inv["serverless"]["cloud_run_services"]
    assert apply_gcp_event(inv, _env(_cai(deleted=True), "m3"))["reason"] == "not_in_inventory"
    assert apply_gcp_event(inv, {"message": {"data": "!!notbase64", "messageId": "m4"}})["reason"] == "malformed_envelope"
    assert apply_gcp_event(inv, _env({"asset": {"name": "//x/y/z", "assetType": "compute.googleapis.com/Disk"}}, "m5"))["reason"] == "unsupported_asset_type"


def test_audit_log_events_feed_inventory_and_classification_evidence():
    reset_seen()
    inv: dict = {}
    create = {"protoPayload": {"serviceName": "run.googleapis.com", "methodName": "google.cloud.run.v2.Services.CreateService", "resourceName": RID,
                               "authenticationInfo": {"principalEmail": "dev@example.com"}, "request": {"secret": "LEAK"}}, "timestamp": "t"}
    r = apply_gcp_event(inv, _env(create, "a1"))
    assert r["applied"] and r["kind"] == "run.googleapis.com/Service" and inv["serverless"]["cloud_run_services"][0]["provisional"]
    invoke = {"protoPayload": {"serviceName": "aiplatform.googleapis.com", "methodName": "google.cloud.aiplatform.v1.PredictionService.GenerateContent",
                               "resourceName": f"projects/{PID}/locations/us-central1/publishers/google/models/gemini", "authenticationInfo": {"principalEmail": "agent@x.iam.gserviceaccount.com"}},
              "logName": f"projects/{PID}/logs/cloudaudit.googleapis.com%2Fdata_access"}
    r2 = apply_gcp_event(inv, _env(invoke, "a2"))
    ev = inv["logs"]["audit_events"][0]
    assert r2["applied"] and ev["principal_email"].startswith("agent@") and ev["log_type"] == "data_access"
    assert "LEAK" not in json.dumps(inv)
    delete = {"protoPayload": {"serviceName": "run.googleapis.com", "methodName": "google.cloud.run.v2.Services.DeleteService", "resourceName": RID, "authenticationInfo": {"principalEmail": "d@x"}}}
    assert apply_gcp_event(inv, _env(delete, "a3"))["action"] == "remove" and not inv["serverless"]["cloud_run_services"]


# ------------------------------------------------------------------ push authentication
def test_verify_push_jwt_fails_closed():
    good = {"iss": "https://accounts.google.com", "email_verified": True, "email": "push@p.iam.gserviceaccount.com"}
    ok = lambda _t, _a: good  # noqa: E731
    assert verify_push_jwt("Bearer abc", audience="aud", expected_email="push@p.iam.gserviceaccount.com", verifier=ok)
    assert verify_push_jwt("Bearer abc", audience="aud", verifier=ok)
    assert not verify_push_jwt("Bearer abc", audience="aud", expected_email="other@p.iam.gserviceaccount.com", verifier=ok)
    assert not verify_push_jwt("Bearer abc", audience="aud", verifier=lambda *_: {**good, "email_verified": False})
    assert not verify_push_jwt("Bearer abc", audience="aud", verifier=lambda *_: {**good, "iss": "https://evil.example"})
    assert not verify_push_jwt(None, audience="aud", verifier=ok) and not verify_push_jwt("Basic abc", audience="aud", verifier=ok) and not verify_push_jwt("Bearer abc", audience="", verifier=ok)

    def boom(*_a):
        raise ValueError("bad signature")

    assert not verify_push_jwt("Bearer abc", audience="aud", verifier=boom)
    assert not verify_push_jwt("Bearer garbage", audience="aud")  # real verifier path rejects a non-JWT without any network


# ------------------------------------------------------------------ API
def _gcp_data():
    return {"cloud": "gcp", "project_ids": [PID], "org_id": "", "auth": {"auth_mode": "adc", "project_ids": [PID], "principal": "reader", "is_least_privilege_reader": True, "errors": [], "warnings": []},
            "assets": [], "vertex": {"models": [], "endpoints": [], "deployments": [], "jobs_and_pipelines": [], "reasoning_engines": []},
            "discovery_engine": {"engines": [], "assistants": [], "agents": [], "data_stores": [], "usage_audit_logging_enabled": False},
            "serverless": {"cloud_run_services": [], "cloud_functions": [], "artifact_registries": []}, "ai_services": [], "api_keys": [],
            "network": {"component_states": {}, "vpc_flow_events": [], "flow_logs_enabled_subnets": []}, "logs": {"audit_events": [], "data_access_logging_enabled": {}},
            "org_policies": {"status": "unavailable", "policies": []}, "scc_status": {"status": "not_accessible", "scope": "project", "note": "", "findings": []}, "collector_errors": []}


def test_events_api_fail_closed_and_incremental_update(tmp_path, monkeypatch, sample_config, sample_identity):
    reset_seen()
    monkeypatch.setenv("GCP_PROJECT_IDS", PID)
    monkeypatch.setenv("GCP_AUTH_MODE", "adc")
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    monkeypatch.setattr(connector_main.ConnectorConfig, "from_env", classmethod(lambda cls: sample_config))
    monkeypatch.setattr(connector_main, "verify_reader_only_access", lambda _c: sample_identity)
    monkeypatch.setattr(connector_main, "discover_control_plane", lambda _c: {"workspaces": [], "ai_accounts": [], "compute_apps": []})
    monkeypatch.setattr(connector_main, "mine_application_logs", lambda _c, _w: {})
    monkeypatch.setattr(connector_main, "mine_network_flows", lambda _c, _w, _h: {})
    monkeypatch.setattr(connector_main, "_load_gcp_collector", lambda: SimpleNamespace(discover_gcp=lambda _c: _gcp_data(), verify_gcp_reader_access=lambda _c: _gcp_data()["auth"]))
    monkeypatch.setattr(connector_main, "_live_posture", None)
    monkeypatch.setattr(connector_main, "_live_inputs", None)
    for k in ("GCP_EVENT_TOKEN", "GCP_EVENT_AUDIENCE", "GCP_EVENT_SA_EMAIL"):
        monkeypatch.delenv(k, raising=False)
    connector_main.app.state.history_store = ScanHistoryStore(db_path=tmp_path / "g.sqlite3")
    body = _env({**_cai(), "asset": {**_cai()["asset"], "resource": {"data": {"labels": {"agent": "x"}, "template": {"serviceAccount": "a@b"}}}}}, "api-1")
    tok = "g" * 32
    try:
        with TestClient(connector_main.app) as c:
            assert c.post("/api/gcp/events", json=body).status_code == 503  # disabled until configured
            monkeypatch.setenv("GCP_EVENT_TOKEN", tok)
            assert c.post("/api/gcp/events", json=body, headers={"X-AISPM-Token": "nope"}).status_code == 401
            assert c.post("/api/gcp/events", json=body).status_code == 401
            assert c.post("/api/gcp/events", json=body, headers={"X-AISPM-Token": tok}).status_code == 409  # no scan loaded
            before = c.post("/api/scan?cloud=gcp").json()["total_workloads"]
            r = c.post(f"/api/gcp/events?token={tok}", json=body)  # query form for Pub/Sub, which cannot set headers
            assert r.status_code == 200 and r.json()["result"]["applied"] is True and r.json()["total_workloads"] == before + 1
            assert "new-agent" in {w["name"] for w in c.get("/api/posture?cloud=gcp").json()["workloads"]}
            dup = c.post("/api/gcp/events", json=body, headers={"X-AISPM-Token": tok})
            assert dup.status_code == 200 and dup.json()["result"]["reason"] == "duplicate_message"
            # JWT path: a bad bearer token is rejected even when a valid shared token is also supplied
            monkeypatch.setenv("GCP_EVENT_AUDIENCE", "https://aispm.example/api/gcp/events")
            assert c.post("/api/gcp/events", json=body, headers={"Authorization": "Bearer garbage", "X-AISPM-Token": tok}).status_code == 401
    finally:
        connector_main.app.state.history_store = None
