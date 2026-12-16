"""Phase E: CNAPP/SIEM adapter, telemetry assurance, alert webhook. MOCKED: no network, no AWS."""
from __future__ import annotations

import json
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from aws_fakes import FakeClient, FakeSM
import main as connector_main
from analyzer.benchmark_engine import build_posture_summary
from analyzer.correlator import correlate_aws_inventory
from collectors.aws.identity import build_identity_verification
from config import ConnectorConfig
from integrations import alerts, cnapp_siem as cs

ACCT, R = "123456789012", "us-east-1"


def _demo() -> dict:
    return json.loads(connector_main.demo_replay.AWS_DEMO_FILE.read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def _clean():
    alerts.reset_state()
    yield
    alerts.reset_state()


# ------------------------------------------------------------------ CNAPP
def test_file_adapter_normalizes_and_cross_checks(tmp_path, monkeypatch):
    data = _demo()
    live = cs.live_resources(data)
    assert live
    first = live[0]
    export = {"data": {"items": [
        {"id": f"x/{first['name']}", "name": first["name"], "type": first["kind"], "account_id": first["account_id"]},
        {"name": "cnapp-only-fn", "type": "AWS::Lambda", "account_id": ACCT},
        {"name": "some-vm", "type": "ec2_instance"},          # kind the connector does not compare: ignored, not a gap
        {"type": "lambda"},                                      # no name/id: ignored
    ]}}
    f = tmp_path / "inv.json"
    f.write_text(json.dumps(export))
    monkeypatch.setenv("AWS_CNAPP_ADAPTER", "file")
    monkeypatch.setenv("AWS_CNAPP_FILE", str(f))
    monkeypatch.setenv("AWS_CNAPP_ITEMS_PATH", "data.items")
    out = cs.run_integrations(data)
    assert out is not None
    c = out["cnapp"]
    assert c["cnapp_count"] == 2 and c["matched"] == 1
    assert [x["name"] for x in c["cnapp_only"]] == ["cnapp-only-fn"]
    assert first["name"] not in [x["name"] for x in c["connector_only"]] and len(c["connector_only"]) == len(live) - 1


def test_adapters_fail_soft_and_unknown_adapter_is_reported(monkeypatch):
    monkeypatch.setenv("AWS_CNAPP_ADAPTER", "nope")
    out = cs.run_integrations(_demo())
    assert out is not None and out["cnapp"] is None and "unknown adapter" in out["errors"][0]["error"]
    monkeypatch.delenv("AWS_CNAPP_ADAPTER")
    assert cs.run_integrations(_demo()) is None  # nothing configured -> no integrations section at all


def test_http_adapter_is_https_only_no_redirects_and_never_echoes_body(monkeypatch):
    with pytest.raises(cs.AdapterError, match="https"):
        cs.HttpJsonAdapter("http://cnapp.example/api").fetch_inventory()
    seen = {}

    class FakeHTTP:
        def __init__(self, **kw):
            seen.update(kw)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, url, headers=None, params=None):
            seen["headers"] = headers
            return httpx.Response(403, content=b"SECRET-BODY", request=httpx.Request("GET", url))

    monkeypatch.setattr(cs.httpx, "Client", FakeHTTP)
    with pytest.raises(cs.AdapterError) as ei:
        cs.HttpJsonAdapter("https://cnapp.example/api", token="tok").fetch_inventory()
    assert seen["follow_redirects"] is False and seen["headers"] == {"Authorization": "Bearer tok"}
    assert "SECRET-BODY" not in str(ei.value) and "tok" not in str(ei.value)


def test_custom_adapter_can_be_registered(monkeypatch):
    class Mine:
        def fetch_inventory(self):
            return [{"kind": "lambda_function", "name": "z", "id": "", "region": "", "account_id": ACCT, "tags": {}}]

        def fetch_events(self, category):
            return []

    cs.register_adapter("mine", lambda cfg: Mine())
    monkeypatch.setenv("AWS_CNAPP_ADAPTER", "mine")
    out = cs.run_integrations(_demo())
    assert out is not None and out["cnapp"]["cnapp_only"][0]["name"] == "z"


# ------------------------------------------------------------------ SIEM + assurance
def test_siem_ingest_drops_prompt_bodies_and_unknown_fields():
    out = cs.ingest_siem({
        "bedrock_invocation": [{"timestamp": "2026-01-01T00:00:01Z", "modelId": "amazon.titan", "input": {"inputBodyJson": "SECRET PROMPT"}, "output": "SECRET COMPLETION", "inputTokenCount": 5}],
        "nfw": [{"timestamp": "2026-01-01T00:00:02Z", "tls_sni": "api.openai.com", "payload": "RAW"}],
        "unknown_cat": [{"a": 1}],
    })
    blob = json.dumps(out)
    assert "SECRET" not in blob and "RAW" not in blob
    assert out["counts"] == {"bedrock_invocation": 1, "nfw": 1} and out["top_destinations"][0]["destination"] == "api.openai.com"
    assert out["by_workload"]["amazon.titan"]["bedrock_invocation"] == 1 and out["last_seen"]["nfw"].endswith("02Z")


def test_telemetry_assurance_states_off_silent_unknown_never_guessed():
    data = {"inventory": {"bedrock": {"invocation_logging": {"us-east-1": {"enabled": True}, "eu-west-1": {"enabled": False}}},
                          "agentcore": {"runtimes": [{"name": "rt"}]},
                          "sagemaker": {"endpoints": [{"name": "ep", "data_capture_enabled": False}], "model_packages": [{"name": "mp", "approval_status": None}]}},
            "network": {"component_states": {"vpc_flow_logs": {"state": "active"}, "route53_resolver_logs": {"state": "unavailable"}}}}
    no_siem = {(a["control"], a["scope"]): a["state"] for a in cs.verify_telemetry_controls(data, None)}
    assert no_siem[("bedrock_invocation_logging", "us-east-1")] == "on" and no_siem[("bedrock_invocation_logging", "eu-west-1")] == "off"
    assert no_siem[("vpc_flow_logs", "")] == "on" and no_siem[("dns_query_logs", "")] == "off" and no_siem[("network_firewall_logs", "")] == "unknown"
    assert no_siem[("agentcore_tracing", "")] == "unknown" and no_siem[("model_approval_gate", "mp")] == "unknown"  # no data -> unknown, not off
    assert no_siem[("sagemaker_data_capture", "ep")] == "off"
    siem = cs.ingest_siem({"bedrock_invocation": [{"modelId": "m", "timestamp": "t"}]})
    with_siem = {(a["control"], a["scope"]): a["state"] for a in cs.verify_telemetry_controls(data, siem)}
    assert with_siem[("bedrock_invocation_logging", "us-east-1")] == "on"       # config on AND records flowing
    assert with_siem[("vpc_flow_logs", "")] == "silent" and with_siem[("agentcore_tracing", "")] == "silent"
    f = cs.telemetry_findings(cs.verify_telemetry_controls(data, siem))
    assert {x["rule"] for x in f} == {"A23-TELEMETRY-CONTROL-OFF", "A23-TELEMETRY-CONTROL-SILENT"}
    n_unknown = sum(1 for a in cs.verify_telemetry_controls(data, siem) if a["state"] == "unknown")
    assert n_unknown > 0 and len(f) == sum(1 for a in cs.verify_telemetry_controls(data, siem) if a["state"] in ("off", "silent"))  # unknown never becomes a finding


def test_integrations_surface_in_posture_and_silent_becomes_enforcement_finding(tmp_path, monkeypatch):
    data = _demo()
    f = tmp_path / "siem.json"
    f.write_text("[]")
    monkeypatch.setenv("AWS_SIEM_ADAPTER", "file")
    monkeypatch.setenv("AWS_SIEM_FILE", str(f))
    integ = cs.run_integrations(data)
    assert integ is not None
    data["integrations"] = integ
    cfg = ConnectorConfig(tenant_id="", client_id="", client_secret="", subscription_id="a", resource_group="a", location=R)
    s = build_posture_summary(cfg, build_identity_verification(data["auth"]), correlate_aws_inventory(data), aws_data=data)
    assert s.aws_posture.integrations["telemetry_assurance"]
    assert any(e["rule"] == "A23-TELEMETRY-CONTROL-SILENT" for e in s.aws_posture.enforcement_findings)


# ------------------------------------------------------------------ alerts
def _alert(**over):
    base = {"id": "a1", "source": "siem-x", "severity": "high", "title": "exfil", "resource": {"kind": "lambda_function", "name": "proxy-llm-fn", "region": R, "account_id": ACCT, "role_name": "proxy-role"}}
    return {**base, **over}


def _inv(tags=None):
    return {"account_id": ACCT, "inventory": {"lambda": [{"name": "proxy-llm-fn", "account_id": ACCT, "tags": tags or {}}], "role_policies": {}}}


def test_alert_modes_and_gates(monkeypatch):
    inv = _inv()
    assert alerts.handle_alert(_alert(), inv)["action"] == "recorded_only"  # default mode is off
    monkeypatch.setenv("AWS_ALERT_QUARANTINE_MODE", "dry_run")
    r = alerts.handle_alert(_alert(id="a2"), inv)
    assert r["action"] == "would_quarantine" and json.loads(r["event"]["Detail"])["name"] == "proxy-llm-fn" and r["event"]["DetailType"] == "AISPM Quarantine Request"
    assert alerts.handle_alert(_alert(id="a2"), inv)["reason"] == "duplicate alert id"  # replay
    assert alerts.handle_alert(_alert(id="a3", severity="medium"), inv)["action"] == "recorded_only"  # below threshold
    unknown = _alert(id="a4", resource={"kind": "lambda_function", "name": "not-mine", "region": R, "account_id": ACCT})
    assert alerts.handle_alert(unknown, inv)["action"] == "rejected_unknown_resource"  # an alert cannot name arbitrary resources
    assert alerts.handle_alert(_alert(id="a5"), _inv({"aispm:protected": "true"}))["action"] == "rejected_protected"
    for bad in ({"severity": "urgent"}, {"resource": {"kind": "ec2", "name": "x", "region": R, "account_id": ACCT}}, {"resource": {"kind": "lambda_function", "name": "a b", "region": R, "account_id": ACCT}}):
        with pytest.raises(ValueError):
            alerts.handle_alert(_alert(id="x", **bad), inv)


def test_alert_enforce_requires_control_gate_and_is_rate_limited(monkeypatch):
    inv = _inv()
    monkeypatch.setenv("AWS_ALERT_QUARANTINE_MODE", "enforce")
    sm = FakeSM({"events": FakeClient({"put_events": {"FailedEntryCount": 0}})})
    assert alerts.handle_alert(_alert(id="e1"), inv, session_manager=sm)["action"] == "refused"  # AWS_CONTROL_ENABLED not set
    assert not sm.clients["events"].calls
    monkeypatch.setenv("AWS_CONTROL_ENABLED", "true")
    monkeypatch.setenv("AWS_ALERT_MAX_QUARANTINES_PER_HOUR", "2")
    monkeypatch.delenv("AWS_CONTROL_ROLE_ARN", raising=False)
    assert alerts.handle_alert(_alert(id="e2"), inv, cfg=SimpleNamespace(external_id="x"))["action"] == "refused"  # no write role -> no fallback to discovery creds
    outs = [alerts.handle_alert(_alert(id=f"e{i}"), inv, session_manager=sm)["action"] for i in range(3, 6)]
    assert outs == ["quarantine_requested", "quarantine_requested", "rate_limited"]
    assert len(sm.clients["events"].calls) == 2
    entry = sm.clients["events"].calls[0][1]["Entries"][0]
    assert entry["Source"] == "aispm.connector" and "role_name" in json.loads(entry["Detail"])
    sm2 = FakeSM({"events": FakeClient({"put_events": {"FailedEntryCount": 1}})})
    alerts.reset_state()
    assert alerts.handle_alert(_alert(id="f1"), inv, session_manager=sm2)["action"] == "failed"


def test_alert_api_is_fail_closed(monkeypatch):
    monkeypatch.setattr(connector_main, "_live_inputs", {"aws_data": _inv()})
    with TestClient(connector_main.app) as c:
        assert c.post("/api/integrations/alert", json=_alert()).status_code == 503
        monkeypatch.setenv("AWS_ALERT_TOKEN", "a" * 32)
        assert c.post("/api/integrations/alert", json=_alert(), headers={"X-AISPM-Token": "bad"}).status_code == 401
        h = {"X-AISPM-Token": "a" * 32}
        assert c.post("/api/integrations/alert", json=_alert(), headers=h).json()["action"] == "recorded_only"
        assert c.post("/api/integrations/alert", json=_alert(id="z", severity="nope"), headers=h).status_code == 422
        assert c.post("/api/integrations/alert", json=[1], headers=h).status_code == 422
        r = c.get("/api/integrations/alerts").json()
        assert r["quarantine_mode"] == "off" and len(r["alerts"]) == 1
