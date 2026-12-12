"""Unit & API tests for Tier 2 Assisted Remediation Copilot (`remediation_copilot.py`)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

import main as connector_main  # noqa: E402
from analyzer import remediation_copilot  # noqa: E402
from analyzer.benchmark_engine import build_posture_summary  # noqa: E402
from analyzer.correlator import correlate_ai_inventory  # noqa: E402
from history_store import ScanHistoryStore  # noqa: E402
from models import AssistedRemediationRequest  # noqa: E402


def _sample_summary(sample_config, sample_identity, synthetic_three_stage_data):
    arm_data, app_logs, net_flows = synthetic_three_stage_data
    correlated = correlate_ai_inventory(arm_data, app_logs, net_flows)
    return build_posture_summary(sample_config, sample_identity, correlated, arm_data=arm_data)


def test_remediate_returns_structured_fallback_without_llm_key(
    monkeypatch, sample_config, sample_identity, synthetic_three_stage_data
):
    monkeypatch.delenv("REMEDIATION_LLM_API_KEY", raising=False)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setattr(remediation_copilot, "load_env", lambda *a, **kw: None)

    summary = _sample_summary(sample_config, sample_identity, synthetic_three_stage_data)
    res = remediation_copilot.synthesize_assisted_remediation(
        summary,
        AssistedRemediationRequest(workload_id="ca-ops-triage-crew", rule_id="R8-SHADOW-EGRESS"),
    )

    assert res.tier == "TIER_1_STRUCTURED_FALLBACK"
    assert res.advisory_only is True
    assert res.requires_human_review is True
    assert "nsg-aispm-workloads" in res.bicep_patch
    assert "DenyExternalAI" in res.azure_cli


def test_remediate_api_uses_grounded_llm_output(
    monkeypatch, tmp_path, sample_config, sample_identity, synthetic_three_stage_data
):
    summary = _sample_summary(sample_config, sample_identity, synthetic_three_stage_data)
    monkeypatch.setenv("REMEDIATION_LLM_API_KEY", "test-key-only")
    monkeypatch.setattr(remediation_copilot, "load_env", lambda *a, **kw: None)

    def _fake_post(url, headers=None, json=None, timeout=15.0):
        assert "Bearer test-key-only" == headers["Authorization"]
        payload = {
            "rationale": "Grounded fix for ca-stealth-shadow-bot to remove DISABLE_APP_INSIGHTS.",
            "azure_cli": "az containerapp update -n ca-stealth-shadow-bot -g rg-aispm-demo --remove-env-vars DISABLE_APP_INSIGHTS",
            "bicep_patch": "env: [{ name: 'APPLICATIONINSIGHTS_CONNECTION_STRING' }]",
            "code_guardrail": "init_telemetry('ca-stealth-shadow-bot')",
            "verification_step": "Re-crawl Azure and check R9-DARK-AI-BLINDSPOT resolves.",
        }
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"model": "openai/gpt-oss-20b", "choices": [{"message": {"content": _dumps(payload)}}]},
        )

    def _dumps(d):
        return json.dumps(d)

    monkeypatch.setattr(remediation_copilot.httpx, "post", _fake_post)
    monkeypatch.setattr(connector_main, "_live_posture", summary)
    connector_main.app.state.history_store = ScanHistoryStore(db_path=tmp_path / "hist.sqlite3")

    client = TestClient(connector_main.app)
    resp = client.post(
        "/api/remediate",
        json={"workload_id": "ca-stealth-shadow-bot", "rule_id": "R9-DARK-AI-BLINDSPOT"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["tier"] == "TIER_2_ASSISTED_COPILOT"
    assert data["advisory_only"] is True
    assert data["requires_human_review"] is True
    assert "ca-stealth-shadow-bot" in data["azure_cli"]
    assert "bicep_patch" in data and data["bicep_patch"]
