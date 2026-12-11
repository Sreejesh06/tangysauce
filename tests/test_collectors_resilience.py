"""Offline resilience and parsing tests for Stage 2 & 3 Log/Network collectors."""

from __future__ import annotations

import json
from types import SimpleNamespace

from azure.core.exceptions import HttpResponseError
from azure.monitor.query import LogsQueryStatus

from collectors import app_log_miner, network_flow_miner


def test_run_kql_returns_rows_on_success_and_partial_data():
    table = SimpleNamespace(
        columns=[SimpleNamespace(name="Name"), SimpleNamespace(name="Count")],
        rows=[["ca-hr-policy-chat", 4]],
    )
    ok_client = SimpleNamespace(
        query_workspace=lambda **_kw: SimpleNamespace(
            status=LogsQueryStatus.SUCCESS,
            tables=[table],
        )
    )
    assert app_log_miner.run_kql(ok_client, "ws-1", "AppDependencies") == [
        {"Name": "ca-hr-policy-chat", "Count": 4}
    ]

    partial_client = SimpleNamespace(
        query_workspace=lambda **_kw: SimpleNamespace(
            status=LogsQueryStatus.PARTIAL,
            tables=[],
            partial_data=[table],
        )
    )
    assert app_log_miner.run_kql(partial_client, "ws-1", "AppDependencies") == [
        {"Name": "ca-hr-policy-chat", "Count": 4}
    ]


def test_run_kql_isolates_http_and_unexpected_errors():
    http_fail = SimpleNamespace(
        query_workspace=lambda **_kw: (_ for _ in ()).throw(HttpResponseError("Workspace not populated"))
    )
    assert app_log_miner.run_kql(http_fail, "ws-1", "NTANetAnalytics") == []

    generic_fail = SimpleNamespace(
        query_workspace=lambda **_kw: (_ for _ in ()).throw(RuntimeError("transient error"))
    )
    assert app_log_miner.run_kql(generic_fail, "ws-1", "AppDependencies") == []


def test_normalize_role_name_maps_workload_roles():
    assert app_log_miner._normalize_role_name("hr_policy_chat") == "ca-hr-policy-chat"
    assert app_log_miner._normalize_role_name("stealth_shadow_bot") == "ca-stealth-shadow-bot"
    assert app_log_miner._normalize_role_name("custom-app") == "custom-app"


def test_mine_network_flows_parses_nta_and_uninstrumented_egress(monkeypatch, sample_config):
    monkeypatch.setattr(
        network_flow_miner,
        "_resolve_ai_edge_ips",
        lambda _hosts: {"104.18.10.20": ["api.groq.com"]},
    )
    monkeypatch.setattr(sample_config.__class__, "build_credential", lambda self: object())
    monkeypatch.setattr(network_flow_miner, "LogsQueryClient", lambda _cred: object())

    def fake_run_kql(_client, _ws_id, kql):
        if "NTANetAnalytics" in kql:
            return [
                {
                    "LastSeen": "2026-12-11T09:00:00Z",
                    "SrcIP": "10.40.0.15",
                    "DestIP": "104.18.10.20",
                    "DestPort": 443,
                    "FlowType": "ExternalPublic",
                    "BytesTx": 4096,
                    "BytesRx": 8192,
                    "FlowCount": 2,
                }
            ]
        if "ContainerAppConsoleLogs_CL" in kql:
            payload = {
                "workload": "ca-stealth-shadow-bot",
                "tls_sni": "api.groq.com",
                "dst_ip": "104.18.10.20",
                "dst_port": 443,
                "bytes_tx": 1500,
                "bytes_rx": 3200,
                "app_insights_instrumented": False,
            }
            return [
                {
                    "TimeGenerated": "2026-12-11T09:01:00Z",
                    "AppRaw": "ca-stealth-shadow-bot",
                    "Line": f"NETFLOW_EGRESS {json.dumps(payload)}",
                    "SourceTable": "ContainerAppConsoleLogs_CL",
                },
                {
                    "TimeGenerated": "2026-12-11T09:01:05Z",
                    "AppRaw": "ca-stealth-shadow-bot",
                    "Line": "NETFLOW_EGRESS malformed-json",
                    "SourceTable": "ContainerAppConsoleLogs_CL",
                },
            ]
        return []

    monkeypatch.setattr(network_flow_miner, "run_kql", fake_run_kql)

    result = network_flow_miner.mine_network_flows(
        sample_config,
        ["ws-001", ""],
        ["aoai-aispm-a1b2c3.openai.azure.com"],
    )

    assert len(result["nta_flows"]) == 1
    assert result["nta_flows"][0].tls_sni == "api.groq.com"
    assert result["nta_flows"][0].is_external_ai is True

    stealth_flows = result["egress_by_workload"]["ca-stealth-shadow-bot"]
    assert len(stealth_flows) == 1
    assert stealth_flows[0].is_external_ai is True
    assert stealth_flows[0].is_uninstrumented_shadow is True
    assert stealth_flows[0].source_table == "ContainerAppConsoleLogs_CL + VNetFlowCorrelated"
