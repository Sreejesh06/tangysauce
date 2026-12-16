"""Offline tests for Runtime Network posture, Function App hints, APIM, ACR, and /api/azure-surface."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

import main as connector_main  # noqa: E402
from analyzer.benchmark_engine import build_posture_summary  # noqa: E402
from analyzer.correlator import correlate_ai_inventory  # noqa: E402
from collectors import arm_discovery, network_flow_miner  # noqa: E402


def test_runtime_network_states_and_firewall_dns_mining(monkeypatch, sample_config, sample_identity):
    monkeypatch.setattr(sample_config.__class__, "build_credential", lambda self: object())
    monkeypatch.setattr(network_flow_miner, "LogsQueryClient", lambda _c: object())
    monkeypatch.setattr(network_flow_miner, "_resolve_ai_edge_ips", lambda _h: {})

    def fake_run_kql(_client, _ws_id, kql):
        if "AZFWApplicationRule" in kql:
            return [
                {
                    "TimeGenerated": "2026-12-15T10:00:00Z",
                    "Category": "AZFWApplicationRule",
                    "Fqdn": "api.openai.com",
                    "Action": "Deny",
                    "Msg": "HTTPS request from 10.40.0.15 to api.openai.com:443",
                    "_ResourceId": "/subscriptions/sub/providers/Microsoft.Network/azureFirewalls/azfw-01",
                }
            ]
        if "DnsEvents" in kql:
            return [{"Name": "api.groq.com", "ClientIP": "10.40.0.12", "QueryCount": 4}]
        return []

    monkeypatch.setattr(network_flow_miner, "run_kql", fake_run_kql)
    net_flows = network_flow_miner.mine_network_flows(sample_config, ["ws-1"], [])
    assert len(net_flows["firewall_signals"]) == 1
    assert net_flows["firewall_signals"][0]["is_ai_domain"] is True
    assert len(net_flows["dns_signals"]) == 1
    assert net_flows["dns_signals"][0]["is_ai_domain"] is True

    arm_data = {
        "vnets": [{"id": "vnet-1", "name": "vnet-1"}],
        "nsgs": [{"id": "nsg-1", "name": "nsg-1"}],
        "private_endpoints": [],
        "azure_firewalls": [{"id": "fw-1", "name": "azfw-01"}],
        "application_gateways": [],
        "private_dns_zones": [{"id": "pdns-1", "name": "privatelink.openai.azure.com"}],
        "dns_resolvers": [],
        "flow_logs": [{"id": "fl-1", "name": "fl-1", "enabled": True}],
    }
    summary = build_posture_summary(
        sample_config, sample_identity, [], arm_data=arm_data, net_flows=net_flows
    )
    net = summary.runtime_network_posture
    assert net.azure_firewall.state == "active"
    assert net.application_gateway.state == "not_deployed"
    assert net.private_dns.state == "active"
    assert net.vnet_flow_logs.state == "deployed_no_telemetry"
    assert net.private_endpoints.state == "not_deployed"

    # Deployed Private Endpoint without private-link DNS/flow telemetry must be deployed_no_telemetry
    arm_pe = {
        **arm_data,
        "private_endpoints": [{"id": "pe-1", "name": "pe-st-aispm"}],
    }
    summary_pe_no_tel = build_posture_summary(
        sample_config, sample_identity, [], arm_data=arm_pe, net_flows=net_flows
    )
    assert summary_pe_no_tel.runtime_network_posture.private_endpoints.state == "deployed_no_telemetry"
    assert summary_pe_no_tel.runtime_network_posture.private_endpoints.telemetry_events_24h == 0

    # Deployed Private Endpoint with privatelink DNS signal transitions to active
    flows_with_pl = {
        **net_flows,
        "dns_signals": [*net_flows["dns_signals"], {"query_name": "st.privatelink.blob.core.windows.net", "query_count": 3}],
    }
    summary_pe_active = build_posture_summary(
        sample_config, sample_identity, [], arm_data=arm_pe, net_flows=flows_with_pl
    )
    assert summary_pe_active.runtime_network_posture.private_endpoints.state == "active"
    assert summary_pe_active.runtime_network_posture.private_endpoints.telemetry_events_24h == 1


def test_function_app_ai_env_apim_acr_and_azure_surface_endpoint(
    monkeypatch, sample_config, sample_identity
):
    sub_id = sample_config.subscription_id
    rg = sample_config.resource_group
    sub_prefix = f"/subscriptions/{sub_id}/resourceGroups/{rg}"

    rows = [
        {
            "id": f"{sub_prefix}/providers/Microsoft.Web/sites/func-ai-trigger",
            "name": "func-ai-trigger",
            "type": "Microsoft.Web/sites",
            "location": "swedencentral",
            "resourceGroup": rg,
            "kind": "functionapp,linux",
            "tags": {"owner": "sreejesh"},
            "properties": {
                "defaultHostName": "func-ai-trigger.azurewebsites.net",
                "siteConfig": {
                    "linuxFxVersion": "DOCKER|acrai01.azurecr.io/langchain-worker:v1",
                    "appSettings": [{"name": "AZURE_OPENAI_ENDPOINT", "value": "https://aoai.openai.azure.com"}],
                },
            },
        },
        {
            "id": f"{sub_prefix}/providers/Microsoft.ApiManagement/service/apim-ai-01",
            "name": "apim-ai-01",
            "type": "Microsoft.ApiManagement/service",
            "location": "swedencentral",
            "resourceGroup": rg,
            "sku": {"name": "Consumption"},
            "tags": {"owner": "sreejesh"},
            "properties": {"gatewayUrl": "https://apim-ai-01.azure-api.net"},
        },
        {
            "id": f"{sub_prefix}/providers/Microsoft.ContainerRegistry/registries/acrai01",
            "name": "acrai01",
            "type": "Microsoft.ContainerRegistry/registries",
            "location": "swedencentral",
            "resourceGroup": rg,
            "sku": {"name": "Basic"},
            "tags": {"owner": "sreejesh"},
            "properties": {"loginServer": "acrai01.azurecr.io", "adminUserEnabled": False},
        },
    ]

    class FakeCred:
        def get_token(self, _scope: str):
            return SimpleNamespace(token="arm-token")

    def fake_get_paginated(url, _tok, **_kw):
        if "/apis?" in url:
            return [{"name": "aoai-proxy", "properties": {"displayName": "Azure OpenAI Proxy", "path": "openai"}}]
        if "/backends?" in url:
            return [{"name": "aoai-be", "properties": {"url": "https://aoai.openai.azure.com/openai", "protocol": "http"}}]
        if "/diagnostics?" in url:
            return [{"name": "appinsights", "properties": {"loggerId": "log-1", "alwaysLog": "allErrors"}}]
        if "Microsoft.Security/assessments" in url:
            return [
                {
                    "name": "vuln-check",
                    "properties": {
                        "displayName": "Container registry images should have vulnerability findings resolved",
                        "resourceDetails": {"Id": rows[2]["id"]},
                        "status": {"code": "Healthy"},
                    },
                }
            ]
        return []

    monkeypatch.setattr(sample_config.__class__, "build_credential", lambda self: FakeCred())
    monkeypatch.setattr(arm_discovery, "ResourceGraphClient", lambda _c: SimpleNamespace(resources=lambda _r: SimpleNamespace(data=rows)))
    monkeypatch.setattr(arm_discovery, "CognitiveServicesManagementClient", lambda _c, _s, **_kw: SimpleNamespace())
    monkeypatch.setattr(arm_discovery, "AzureRestClient", arm_discovery._FunctionRestClient)
    monkeypatch.setattr(arm_discovery, "MonitorManagementClient", lambda _c, _s: SimpleNamespace(diagnostic_settings=SimpleNamespace(list=lambda _r: [])))
    monkeypatch.setattr(arm_discovery, "AuthorizationManagementClient", lambda _c, _s: SimpleNamespace(role_assignments=SimpleNamespace(list_for_scope=lambda _s: []), role_definitions=SimpleNamespace()))
    monkeypatch.setattr(arm_discovery, "arm_get_paginated", fake_get_paginated)
    monkeypatch.setattr(arm_discovery, "arm_post_json", lambda *_a, **_kw: {"value": []})

    arm_data = arm_discovery.discover_control_plane(sample_config)
    assert arm_data["apim_gateways"][0]["ai_routes_detected"] is True
    assert "langchain" in arm_data["container_registries"][0]["ai_package_hints"]
    assert len(arm_data["container_registries"][0]["vulnerability_assessments"]) == 1

    workloads = correlate_ai_inventory(arm_data, {}, {})
    by_id = {w.id: w for w in workloads}
    assert "func-ai-trigger" in by_id
    assert by_id["func-ai-trigger"].service_category == "function_app"
    assert "apim-ai-01" in by_id
    assert by_id["apim-ai-01"].service_category == "apim_ai_gateway"

    summary = build_posture_summary(sample_config, sample_identity, workloads, arm_data=arm_data)
    assert summary.apim_and_acr_posture.function_apps_count == 1
    assert len(summary.apim_and_acr_posture.apim_gateways) == 1

    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    monkeypatch.setattr(connector_main, "_live_posture", summary)
    with TestClient(connector_main.app) as client:
        resp = client.get("/api/azure-surface")
        assert resp.status_code == 200
        body = resp.json()
        assert "foundry_posture" in body
        assert "aml_posture" in body
        assert "runtime_network_posture" in body
        assert body["apim_and_acr_posture"]["function_apps_count"] == 1
