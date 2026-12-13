"""Unit tests for the central policy & signature registry (`connector/registry.py`)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

from analyzer.benchmark_engine import evaluate_workload  # noqa: E402
from analyzer.correlator import correlate_ai_inventory  # noqa: E402
from models import NetworkFlowRecord  # noqa: E402
from registry import (  # noqa: E402
    DEFAULT_EXTERNAL_AI_DOMAINS,
    FAIL_ON_THRESHOLDS,
    RISK_SCORE_THRESHOLDS,
    format_kql_string_list,
    get_external_ai_domains,
    risk_level_from_score,
)


def test_get_external_ai_domains_merges_env_and_policy_file(monkeypatch, tmp_path):
    policy_path = tmp_path / "aispm_policy.json"
    policy_path.write_text(
        json.dumps({"external_ai_domains": ["Api.Internal-LLM.corp", "api.openai.com"]}),
        encoding="utf-8",
    )
    monkeypatch.setenv("AISPM_EXTRA_AI_DOMAINS", "llm.custom-gateway.example, api.groq.com")
    monkeypatch.setenv("AISPM_POLICY_FILE", str(policy_path))

    domains = get_external_ai_domains()
    for base_dom in DEFAULT_EXTERNAL_AI_DOMAINS:
        assert base_dom in domains
    assert "llm.custom-gateway.example" in domains
    assert "api.internal-llm.corp" in domains
    assert len(domains) == len(set(domains))


def test_custom_domain_flows_through_correlator_and_benchmark_without_code_edits(monkeypatch):
    monkeypatch.delenv("AISPM_POLICY_FILE", raising=False)
    monkeypatch.setenv("AISPM_EXTRA_AI_DOMAINS", "llm.custom-gateway.example")

    arm_data = {
        "ai_accounts": [],
        "nsgs": [{"name": "nsg-custom"}],
        "workspaces": [],
        "compute_apps": [
            {
                "id": "/subscriptions/sub-1/resourceGroups/rg-demo/providers/Microsoft.App/containerApps/ca-custom-llm",
                "name": "ca-custom-llm",
                "type": "microsoft.app/containerapps",
                "location": "uaenorth",
                "fqdn": "ca-custom-llm.azurecontainerapps.io",
                "tags": {},
                "principal_id": "",
                "roles": [],
                "env_var_names": ["APPLICATIONINSIGHTS_CONNECTION_STRING"],
                "has_app_insights_env": True,
            }
        ],
    }
    app_logs = {"traces_by_workload": {}, "shadow_http_hits": {}, "console_ai_hits": {}}
    net_flows = {
        "egress_by_workload": {
            "ca-custom-llm": [
                NetworkFlowRecord(
                    timestamp="2026-12-13T09:00:00Z",
                    src_ip="10.40.0.0/23",
                    dst_ip="203.0.113.42",
                    dst_port=443,
                    tls_sni="llm.custom-gateway.example",
                    source_table="ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
                    is_external_ai=True,
                )
            ]
        },
        "nta_flows": [],
    }

    workloads = correlate_ai_inventory(arm_data, app_logs, net_flows)
    assert len(workloads) == 1
    wl = evaluate_workload(workloads[0], "rg-demo", nsg_name="nsg-custom")
    assert wl.is_shadow_ai is True
    assert "R8-SHADOW-EGRESS" in {f.rule_id for f in wl.findings}
    assert "llm.custom-gateway.example" in wl.findings[0].title


def test_threshold_mappings_and_kql_formatter():
    assert FAIL_ON_THRESHOLDS["NONE"] is None
    for sev, val in RISK_SCORE_THRESHOLDS.items():
        assert FAIL_ON_THRESHOLDS[sev] == val
        assert risk_level_from_score(val) == sev
    assert risk_level_from_score(0) == "SAFE"
    assert format_kql_string_list(["api.groq.com", 'a"b']) == '"api.groq.com", "a\\"b"'
