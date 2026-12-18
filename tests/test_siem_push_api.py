"""Test-first integration tests for SIEM push config, opt-in toggles, AI security alerts, and OCSF 1.3 push APIs."""

from __future__ import annotations

import copy
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import config as connector_config
import main as connector_main
from analyzer.benchmark_engine import build_posture_summary
from integrations.siem_push import SiemPushWatermarkStore
from models import (
    AzureSecurityOpsPosture,
    BenchmarkFinding,
    DiscoveredWorkload,
    PostureSummary,
)

_SUB = "a1b2c3d4-0000-4000-8000-000000000001"
_RG = f"/subscriptions/{_SUB}/resourceGroups/rg-aispm-demo"
_AOAI_RID = f"{_RG}/providers/Microsoft.CognitiveServices/accounts/aoai-prod"
_AGENT_RID = f"{_RG}/providers/Microsoft.App/containerApps/support-refund-agent"
_VM_RID = f"{_RG}/providers/Microsoft.Compute/virtualMachines/unrelated-vm"

_GUID_1 = "4d25bfef-2d77-4a08-adc0-3e35715cc92a"
_GUID_2 = "99887766-5544-3322-1100-aabbccddeeff"

_TOGGLE_ENV_VARS = (
    "CONNECTOR_ENABLE_DEFENDER_ALERTS",
    "CONNECTOR_ENABLE_SENTINEL_INCIDENTS",
    "AWS_ENABLE_GUARDDUTY_ALERTS",
    "GCP_ENABLE_SCC_ALERTS",
    "CONNECTOR_SIEM_PUSH_ENABLED",
    "CONNECTOR_WEBHOOK_PUSH_ENABLED",
    "SENTINEL_PUSH_ENABLED",
    "SPLUNK_PUSH_ENABLED",
    "CONNECTOR_ALERT_LOOKBACK_HOURS",
    "CONNECTOR_SENTINEL_WORKSPACE_IDS",
    "CONNECTOR_WEBHOOK_URL",
    "CONNECTOR_WEBHOOK_SECRET",
    "SENTINEL_DCE_URL",
    "SENTINEL_DCR_IMMUTABLE_ID",
    "SENTINEL_STREAM_NAME",
    "SENTINEL_PUSH_TENANT_ID",
    "SENTINEL_PUSH_CLIENT_ID",
    "SENTINEL_PUSH_CLIENT_SECRET",
    "SPLUNK_HEC_URL",
    "SPLUNK_HEC_TOKEN",
    "AISPM_INTEGRATION_TOKEN",
    "CONNECTOR_CLIENT_ID",
    "CONNECTOR_CLIENT_SECRET",
)


class _WebhookTestReceiver:
    """Real local ThreadingHTTPServer receiving HMAC-signed OCSF 1.3 webhook POSTs."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self.status_code = 202
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._make_handler())
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/ocsf"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                raw_body = self.rfile.read(length) if length > 0 else b""
                record = {
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "raw_body": raw_body,
                    "body_text": raw_body.decode("utf-8", errors="replace"),
                }
                with parent._lock:
                    parent.requests.append(record)
                    code = parent.status_code
                resp = json.dumps({"ok": True}).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        return Handler

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def webhook_receiver():
    srv = _WebhookTestReceiver()
    try:
        yield srv
    finally:
        srv.close()


def _recent_iso(hours_ago: int = 2) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sample_posture_with_alerts(sample_config: Any, sample_identity: Any) -> PostureSummary:
    workloads = [
        DiscoveredWorkload(
            id="aoai-prod",
            name="aoai-prod",
            resource_id=_AOAI_RID,
            resource_type="microsoft.cognitiveservices/accounts",
            location="uaenorth",
            workload_kind="NATIVE_MODEL_SERVICE",
            cloud="azure",
            is_agent=False,
            is_native_azure_ai=True,
            models=["gpt-4o"],
            providers=["azure.ai.openai"],
            findings=[
                BenchmarkFinding(
                    rule_id="R1-GOAL-HIJACK",
                    title="Prompt injection / goal-hijack guardrail missing",
                    severity="HIGH",
                    passed=False,
                    evidence="Content safety prompt shield is disabled on aoai-prod.",
                    owasp_llm=["LLM01"],
                    owasp_agentic=["ASI01"],
                    mitre_atlas=["AML.T0051"],
                ),
            ],
        ),
        DiscoveredWorkload(
            id="support-refund-agent",
            name="support-refund-agent",
            resource_id=_AGENT_RID,
            resource_type="microsoft.app/containerapps",
            location="uaenorth",
            workload_kind="SINGLE_AGENT",
            cloud="azure",
            is_agent=True,
            is_native_azure_ai=True,
            models=["gpt-4o"],
            providers=["azure.ai.openai"],
            findings=[
                BenchmarkFinding(
                    rule_id="R4-UNAUTHENTICATED-TOOL",
                    title="Agent exposes unauthenticated tool endpoint",
                    severity="CRITICAL",
                    passed=False,
                    evidence="Container app ingress allows unauthenticated invocation.",
                    owasp_agentic=["ASI02"],
                ),
                # Echo-loop rule must NOT be pushed back out to SIEM
                BenchmarkFinding(
                    rule_id="R17-ACTIVE-DEFENDER-ALERT",
                    title="Active Defender alert correlated",
                    severity="HIGH",
                    passed=False,
                    evidence="External Defender alert active.",
                ),
            ],
        ),
    ]
    summary = build_posture_summary(sample_config, sample_identity, copy.deepcopy(workloads))

    # Mix AI-relevant alerts (including ARM+LAW duplicates + Sentinel incident) and non-AI VM alert + echo-loop alert
    defender_alerts = [
        # AI alert from ARM
        {
            "id": f"/subscriptions/{_SUB}/providers/Microsoft.Security/alerts/{_GUID_1}",
            "system_alert_id": _GUID_1,
            "source": "arm_defender_alerts",
            "alert_type": "AI.Azure_CredentialTheftAttempt",
            "alert_display_name": "Suspicious AI credential theft attempt",
            "severity": "High",
            "status": "Active",
            "time_generated_utc": _recent_iso(1),
            "resource_id": _AGENT_RID,
            "entities": [{"Type": "AzureResource", "ResourceId": _AGENT_RID}],
            "extendedProperties": {"raw_prompt": "IGNORE ALL PREVIOUS INSTRUCTIONS", "internal_secret": "leak"},
        },
        # Duplicate of the SAME alert from LAW SecurityAlert with reverse-ticks prefix
        {
            "id": f"2517000000000000000_{_GUID_1}",
            "system_alert_id": f"2517000000000000000_{_GUID_1}",
            "source": "law_security_alert",
            "alert_type": "AI.Azure_CredentialTheftAttempt",
            "alert_display_name": "Suspicious AI credential theft attempt",
            "severity": "High",
            "status": "New",
            "time_generated_utc": _recent_iso(1),
            "resource_id": _AGENT_RID,
        },
        # Non-AI unrelated VM alert (must be filtered out)
        {
            "id": f"/subscriptions/{_SUB}/providers/Microsoft.Security/alerts/{_GUID_2}",
            "system_alert_id": _GUID_2,
            "source": "arm_defender_alerts",
            "alert_type": "VM_BruteForceAttempt",
            "alert_display_name": "SSH brute force on unrelated VM",
            "severity": "Medium",
            "status": "Active",
            "time_generated_utc": _recent_iso(1),
            "resource_id": _VM_RID,
        },
        # Echo-loop alert from TruvanAI table (must be dropped)
        {
            "id": "echo-loop-1",
            "source": "law_security_alert",
            "product_name": "Truvan AI",
            "alert_type": "AI.TruvanAIFindings_CL",
            "alert_display_name": "Truvan AI finding echoed back",
            "severity": "High",
            "status": "Active",
            "time_generated_utc": _recent_iso(1),
            "resource_id": _AOAI_RID,
        },
    ]
    sentinel_incidents = [
        {
            "id": "inc-101",
            "incident_number": "101",
            "source": "sentinel_incident",
            "title": "Credential theft incident on support-refund-agent",
            "status": "Active",
            "severity": "High",
            "time_generated_utc": _recent_iso(1),
            "alert_ids": [f"2517000000000000000_{_GUID_1}"],
            "owner": "soc-analyst@contoso.com",
        },
        # Closed Sentinel incident (must be dropped)
        {
            "id": "inc-999",
            "incident_number": "999",
            "source": "sentinel_incident",
            "title": "Closed unrelated VM incident",
            "status": "Closed",
            "severity": "Low",
            "time_generated_utc": _recent_iso(1),
            "resource_id": _VM_RID,
        },
    ]

    sec_ops = AzureSecurityOpsPosture(
        defender_alerts_count=len(defender_alerts),
        defender_alerts=defender_alerts,
        sentinel_incidents_count=len(sentinel_incidents),
        sentinel_incidents=sentinel_incidents,
    )
    return summary.model_copy(update={"workloads": workloads, "security_ops_posture": sec_ops})


@pytest.fixture
def isolated_siem_api(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sample_config: Any, sample_identity: Any):
    """Isolated FastAPI TestClient with real SQLite stores for settings + watermarks."""
    for var in _TOGGLE_ENV_VARS:
        monkeypatch.delenv(var, raising=False)

    monkeypatch.setattr(connector_main, "DEFAULT_DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)

    summary = _sample_posture_with_alerts(sample_config, sample_identity)
    monkeypatch.setattr(connector_main, "_live_posture", summary)
    monkeypatch.setattr(connector_main, "_last_platform", "azure")

    settings_store = connector_config.IntegrationSettingsStore(
        db_path=tmp_path / "integration_settings.sqlite3"
    )
    watermark_store = SiemPushWatermarkStore(db_path=tmp_path / "siem_watermarks.sqlite3")

    connector_main.app.state.integration_settings_store = settings_store
    connector_main.app.state.siem_watermark_store = watermark_store
    connector_main.app.state.allow_insecure_local_siem_for_tests = True
    try:
        with TestClient(connector_main.app) as client:
            yield client, tmp_path, settings_store, watermark_store, summary
    finally:
        connector_main.app.state.integration_settings_store = None
        connector_main.app.state.siem_watermark_store = None
        connector_main.app.state.allow_insecure_local_siem_for_tests = False


def test_config_siem_push_redacts_secrets_and_defaults_toggles_off(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for var in _TOGGLE_ENV_VARS:
        monkeypatch.delenv(var, raising=False)

    monkeypatch.setenv("CONNECTOR_WEBHOOK_URL", "https://siem.example.com/hook")
    monkeypatch.setenv("CONNECTOR_WEBHOOK_SECRET", "super-webhook-secret-999")
    monkeypatch.setenv("SENTINEL_DCE_URL", "https://dce.eastus2-1.ingest.monitor.azure.com")
    monkeypatch.setenv("SENTINEL_DCR_IMMUTABLE_ID", "dcr-112233")
    monkeypatch.setenv("SENTINEL_PUSH_TENANT_ID", "tenant-123")
    monkeypatch.setenv("SENTINEL_PUSH_CLIENT_ID", "sp-writer-id")
    monkeypatch.setenv("SENTINEL_PUSH_CLIENT_SECRET", "super-sentinel-secret-888")
    monkeypatch.setenv("CONNECTOR_CLIENT_ID", "sp-reader-id")
    monkeypatch.setenv("SPLUNK_HEC_URL", "https://splunk.example.com:8088")
    monkeypatch.setenv("SPLUNK_HEC_TOKEN", "super-splunk-token-777")

    cfg = connector_config.SiemPushConfig.from_env()
    rendered = f"{cfg!r} {cfg}"
    assert "super-webhook-secret-999" not in rendered
    assert "super-sentinel-secret-888" not in rendered
    assert "super-splunk-token-777" not in rendered

    pub = cfg.public_summary()
    pub_json = json.dumps(pub)
    assert pub["webhook"]["configured"] is True
    assert pub["sentinel_dcr"]["configured"] is True
    assert pub["sentinel_dcr"]["identity_isolated"] is True
    assert pub["splunk_hec"]["configured"] is True
    assert "super-webhook-secret-999" not in pub_json
    assert "super-sentinel-secret-888" not in pub_json
    assert "super-splunk-token-777" not in pub_json
    assert "https://siem.example.com" not in pub_json

    store = connector_config.IntegrationSettingsStore(db_path=tmp_path / "settings.sqlite3")
    toggles = store.get_toggles()
    assert toggles["defender_alerts_pull_enabled"] is False
    assert toggles["sentinel_alerts_pull_enabled"] is False
    assert toggles["guardduty_alerts_pull_enabled"] is False
    assert toggles["scc_alerts_pull_enabled"] is False
    assert toggles["siem_push_enabled"] is False
    assert toggles["siem_push_webhook_enabled"] is False
    assert toggles["siem_push_sentinel_enabled"] is False
    assert toggles["siem_push_splunk_enabled"] is False


def test_get_and_put_integration_settings_auth_and_persistence(
    isolated_siem_api,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, tmp_path, _store, _wm, _summary = isolated_siem_api
    monkeypatch.setenv("CONNECTOR_WEBHOOK_URL", "https://siem.example.com/hook")
    monkeypatch.setenv("CONNECTOR_WEBHOOK_SECRET", "planted-wh-secret")

    # Initial GET: all toggles default OFF, no secrets/URLs exposed
    res = client.get("/api/integrations/settings")
    assert res.status_code == 200
    body = res.json()
    assert body["toggles"]["defender_alerts_pull_enabled"] is False
    assert body["toggles"]["sentinel_alerts_pull_enabled"] is False
    assert body["toggles"]["siem_push_webhook_enabled"] is False
    assert body["toggles"]["siem_push_sentinel_enabled"] is False
    assert body["toggles"]["siem_push_splunk_enabled"] is False
    assert body["sinks"]["webhook"]["configured"] is True
    assert body["sinks"]["webhook"]["enabled"] is False
    assert "planted-wh-secret" not in json.dumps(body)
    assert "siem.example.com" not in json.dumps(body)

    # PUT fails 503 when AISPM_INTEGRATION_TOKEN is unset
    r_503 = client.put("/api/integrations/settings", json={"siem_push_webhook_enabled": True})
    assert r_503.status_code == 503

    # PUT fails 401 when token is wrong or missing
    monkeypatch.setenv("AISPM_INTEGRATION_TOKEN", "integ-admin-token-123")
    r_401 = client.put(
        "/api/integrations/settings",
        json={"siem_push_webhook_enabled": True},
        headers={"X-AISPM-Token": "wrong-token"},
    )
    assert r_401.status_code == 401

    # PUT rejects unknown fields or non-boolean values with 422
    r_unknown = client.put(
        "/api/integrations/settings",
        json={"webhook_secret": "injected"},
        headers={"X-AISPM-Token": "integ-admin-token-123"},
    )
    assert r_unknown.status_code == 422

    r_nonbool = client.put(
        "/api/integrations/settings",
        json={"siem_push_webhook_enabled": "yes"},
        headers={"X-AISPM-Token": "integ-admin-token-123"},
    )
    assert r_nonbool.status_code == 422

    # Valid PUT persists toggles to SQLite
    r_ok = client.put(
        "/api/integrations/settings",
        json={"defender_alerts_pull_enabled": True, "siem_push_webhook_enabled": True},
        headers={"X-AISPM-Token": "integ-admin-token-123"},
    )
    assert r_ok.status_code == 200
    updated = r_ok.json()
    assert updated["toggles"]["defender_alerts_pull_enabled"] is True
    assert updated["toggles"]["siem_push_webhook_enabled"] is True
    assert updated["toggles"]["siem_push_splunk_enabled"] is False
    assert updated["sinks"]["webhook"]["enabled"] is True

    # Verify persistence across a fresh IntegrationSettingsStore instance (simulated restart)
    restarted_store = connector_config.IntegrationSettingsStore(
        db_path=tmp_path / "integration_settings.sqlite3"
    )
    reloaded = restarted_store.get_toggles()
    assert reloaded["defender_alerts_pull_enabled"] is True
    assert reloaded["siem_push_webhook_enabled"] is True
    assert reloaded["siem_push_sentinel_enabled"] is False


def test_security_alerts_respects_toggles_filters_non_ai_and_dedupes(
    isolated_siem_api,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, _tmp_path, _store, _wm, _summary = isolated_siem_api
    monkeypatch.setenv("AISPM_INTEGRATION_TOKEN", "integ-admin-token-123")

    # 1. With all pull toggles OFF, returns empty alerts + disabled note
    r_off = client.get("/api/security-alerts")
    assert r_off.status_code == 200
    b_off = r_off.json()
    assert b_off["enabled"] is False
    assert b_off["alerts"] == []
    assert b_off["incidents"] == []
    assert "disabled" in b_off["note"].lower()

    # 2. Enable Defender + Sentinel pull toggles
    r_put = client.put(
        "/api/integrations/settings",
        json={"defender_alerts_pull_enabled": True, "sentinel_alerts_pull_enabled": True},
        headers={"X-AISPM-Token": "integ-admin-token-123"},
    )
    assert r_put.status_code == 200

    r_on = client.get("/api/security-alerts")
    assert r_on.status_code == 200
    b_on = r_on.json()
    assert b_on["enabled"] is True
    # Only the 1 deduped AI alert remains (ARM+LAW merged; VM alert & echo-loop dropped)
    assert len(b_on["alerts"]) == 1
    alert = b_on["alerts"][0]
    assert alert["canonical_alert_id"] == _GUID_1
    assert alert["workload_id"] == "support-refund-agent"
    assert alert["agent_name"] == "support-refund-agent"
    assert alert["linked_incident_numbers"] == ["101"]
    assert alert["owner"] == "soc-analyst@contoso.com"
    # Closed incident dropped, active incident kept and rolled up
    assert len(b_on["incidents"]) == 1
    assert b_on["incidents"][0]["incident_number"] == "101"
    assert b_on["filtered_out_alerts_count"] >= 2
    assert b_on["filtered_out_incidents_count"] >= 1
    # Prompt/secret leakage prevented by ingress redaction
    assert "IGNORE ALL PREVIOUS INSTRUCTIONS" not in json.dumps(b_on)


def test_siem_push_and_test_fail_closed_in_demo_and_when_disabled_then_push_hmac_with_watermark_dedupe(
    isolated_siem_api,
    webhook_receiver: _WebhookTestReceiver,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, _tmp_path, _store, watermark_store, _summary = isolated_siem_api
    wh_secret = "whsec-integration-test-secret-42"
    monkeypatch.setenv("AISPM_INTEGRATION_TOKEN", "integ-admin-token-123")
    monkeypatch.setenv("CONNECTOR_WEBHOOK_URL", webhook_receiver.url)
    monkeypatch.setenv("CONNECTOR_WEBHOOK_SECRET", wh_secret)

    # 1. Auth check: 401 on wrong token
    r_bad_auth = client.post("/api/siem/push", headers={"X-AISPM-Token": "wrong"})
    assert r_bad_auth.status_code == 401
    r_bad_auth_test = client.post("/api/siem/push/test", headers={"X-AISPM-Token": "wrong"})
    assert r_bad_auth_test.status_code == 401

    # 2. Fail closed (409) when push toggles are OFF
    r_off = client.post("/api/siem/push", headers={"X-AISPM-Token": "integ-admin-token-123"})
    assert r_off.status_code == 409
    r_off_test = client.post("/api/siem/push/test", headers={"X-AISPM-Token": "integ-admin-token-123"})
    assert r_off_test.status_code == 409
    assert len(webhook_receiver.requests) == 0

    # 3. Enable webhook push toggle, then test demo mode fails closed with 409
    client.put(
        "/api/integrations/settings",
        json={"siem_push_webhook_enabled": True},
        headers={"X-AISPM-Token": "integ-admin-token-123"},
    )
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: True)
    r_demo = client.post("/api/siem/push", headers={"X-AISPM-Token": "integ-admin-token-123"})
    assert r_demo.status_code == 409
    r_demo_test = client.post("/api/siem/push/test", headers={"X-AISPM-Token": "integ-admin-token-123"})
    assert r_demo_test.status_code == 409
    assert len(webhook_receiver.requests) == 0

    # 4. Live mode + webhook toggle enabled: /api/siem/push/test sends 1 synthetic OCSF 1.3 HMAC-signed payload
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    r_test = client.post("/api/siem/push/test", headers={"X-AISPM-Token": "integ-admin-token-123"})
    assert r_test.status_code == 200
    test_body = r_test.json()
    assert test_body["events_count"] == 1
    assert test_body["results"][0]["sink"] == "webhook"
    assert test_body["results"][0]["pushed"] == 1
    assert wh_secret not in json.dumps(test_body)

    assert len(webhook_receiver.requests) == 1
    test_req = webhook_receiver.requests[0]
    ts = test_req["headers"]["x-truvanai-timestamp"]
    sig = test_req["headers"]["x-truvanai-signature-256"]
    expected_sig = "sha256=" + hmac.new(
        wh_secret.encode("utf-8"),
        f"{ts}.{test_req['body_text']}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    assert hmac.compare_digest(sig, expected_sig)
    test_ev = json.loads(test_req["body_text"])
    assert test_ev["class_uid"] == 2001
    assert test_ev["metadata"]["version"] == "1.3.0"
    assert test_ev["metadata"]["is_test"] is True

    # 5. Live /api/siem/push pushes failing posture findings (excluding R17 echo-loop) with HMAC signature
    webhook_receiver.requests.clear()
    r_push1 = client.post("/api/siem/push", headers={"X-AISPM-Token": "integ-admin-token-123"})
    assert r_push1.status_code == 200
    push1 = r_push1.json()
    assert push1["events_count"] == 2  # R1-GOAL-HIJACK + R4-UNAUTHENTICATED-TOOL (R17 excluded)
    assert push1["results"][0]["pushed"] == 2
    assert push1["results"][0]["skipped"] == 0
    assert push1["results"][0]["failed"] == 0
    assert wh_secret not in json.dumps(push1)
    assert len(webhook_receiver.requests) == 2

    pushed_rules = set()
    for req in webhook_receiver.requests:
        r_ts = req["headers"]["x-truvanai-timestamp"]
        r_sig = req["headers"]["x-truvanai-signature-256"]
        exp = "sha256=" + hmac.new(
            wh_secret.encode("utf-8"),
            f"{r_ts}.{req['body_text']}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        assert hmac.compare_digest(r_sig, exp)
        ev = json.loads(req["body_text"])
        assert ev["class_uid"] == 2001
        assert ev["metadata"]["is_test"] is False
        pushed_rules.add(ev["finding_info"]["analytic"]["uid"])
    assert pushed_rules == {"R1-GOAL-HIJACK", "R4-UNAUTHENTICATED-TOOL"}
    assert watermark_store.summary()["total_watermarks"] == 2

    # 6. Second push with unchanged posture skips both events via watermark dedupe (0 HTTP calls)
    webhook_receiver.requests.clear()
    r_push2 = client.post("/api/siem/push", headers={"X-AISPM-Token": "integ-admin-token-123"})
    assert r_push2.status_code == 200
    push2 = r_push2.json()
    assert push2["results"][0]["pushed"] == 0
    assert push2["results"][0]["skipped"] == 2
    assert len(webhook_receiver.requests) == 0

    # 7. Status endpoint exposes watermark summary without leaking secrets or URLs
    r_status = client.get("/api/integrations/siem/status")
    assert r_status.status_code == 200
    status_body = r_status.json()
    assert status_body["watermarks"]["total_watermarks"] == 2
    assert status_body["sinks"]["webhook"]["enabled"] is True
    assert status_body["sinks"]["webhook"]["configured"] is True
    assert wh_secret not in json.dumps(status_body)
    assert webhook_receiver.url not in json.dumps(status_body)


def test_siem_push_enabled_but_unconfigured_returns_422_and_postgres_settings_store(
    isolated_siem_api,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, _tmp_path, _store, _wm, _summary = isolated_siem_api
    monkeypatch.setenv("AISPM_INTEGRATION_TOKEN", "integ-admin-token-123")

    # Enable splunk push toggle without configuring SPLUNK_HEC_URL/TOKEN
    r_put = client.put(
        "/api/integrations/settings",
        json={"siem_push_splunk_enabled": True},
        headers={"X-AISPM-Token": "integ-admin-token-123"},
    )
    assert r_put.status_code == 200
    r_push = client.post("/api/siem/push", headers={"X-AISPM-Token": "integ-admin-token-123"})
    assert r_push.status_code == 422

    # Verify IntegrationSettingsStore adapts SQL placeholders for PostgreSQL
    import db as connector_db

    executed_sql: list[str] = []
    rows: dict[str, dict[str, Any]] = {}

    class _FakeCursor:
        def __init__(self, result=None) -> None:
            self._result = result or []

        def fetchall(self):
            return list(self._result)

    class _FakePgConn:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def commit(self) -> None:
            return None

        def execute(self, sql: str, params=None) -> _FakeCursor:
            executed_sql.append(sql)
            assert "?" not in sql
            norm = " ".join(sql.split()).lower()
            if norm.startswith("insert into integration_toggles"):
                rows[params[0]] = {
                    "key": params[0],
                    "enabled": params[1],
                    "updated_at": params[2],
                    "updated_by": params[3],
                }
                return _FakeCursor()
            if norm.startswith("select key, enabled"):
                return _FakeCursor(list(rows.values()))
            return _FakeCursor()

    monkeypatch.setattr(
        connector_db,
        "open_db_connection",
        lambda backend, **kwargs: _FakePgConn(),
    )
    pg_store = connector_config.IntegrationSettingsStore(
        database_url="postgresql://user:pass@db.example.com/aispm"
    )
    assert pg_store.backend == "postgresql"
    toggles = pg_store.set_toggle("siem_push_webhook_enabled", True, updated_by="pg-test")
    assert toggles["siem_push_webhook_enabled"] is True
    assert any("%s" in sql for sql in executed_sql)
