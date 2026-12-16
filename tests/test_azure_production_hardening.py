"""Offline unit tests for Azure production hardening: retries, pagination, scope, inventory, NSGs, KQL & API."""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import httpx
import pytest
from azure.core.exceptions import HttpResponseError
from fastapi.testclient import TestClient

from analyzer.benchmark_engine import build_posture_summary
from analyzer.correlator import _match_key, correlate_ai_inventory
from collectors import app_log_miner, arm_discovery, azure_rest, network_flow_miner
from config import ConnectorConfig
import demo_replay
from history_store import ScanHistoryStore
import main as connector_main
from models import IdentityVerification
from normalizer import build_passports, normalize_posture
from registry_store import AIRegistryStore


class _FakeResponse:
    def __init__(self, status_code: int, payload: dict | list | None = None, headers: dict[str, str] | None = None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}
        self.headers = headers or {}

    def json(self):
        return self._payload


def test_azure_rest_retry_after_and_transport_recovery(monkeypatch):
    sleep_calls: list[float] = []
    monkeypatch.setattr(azure_rest.time, "sleep", lambda sec: sleep_calls.append(sec))

    attempts = {"count": 0}

    class FakeClient:
        def __init__(self, timeout=12.0):
            self.timeout = timeout

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url, headers=None):
            attempts["count"] += 1
            if attempts["count"] == 1:
                raise httpx.ConnectError("transient socket reset")
            if attempts["count"] == 2:
                return _FakeResponse(429, {"error": "throttled"}, headers={"Retry-After": "0.5"})
            return _FakeResponse(200, {"value": [{"name": "ok"}]})

    monkeypatch.setattr(azure_rest.httpx, "Client", FakeClient)
    out = azure_rest.arm_get_json("https://management.azure.com/test?api-version=2024-04-01", "tok", max_retries=3)
    assert out == {"value": [{"name": "ok"}]}
    assert attempts["count"] == 3
    assert len(sleep_calls) == 2
    assert sleep_calls[1] == 0.5


def test_azure_rest_404_not_retried_and_foundry_cursor_pagination(monkeypatch):
    monkeypatch.setattr(azure_rest.time, "sleep", lambda _sec: None)

    created_clients = {"count": 0}
    requested_urls: list[str] = []

    class FakeClient:
        def __init__(self, timeout=12.0):
            created_clients["count"] += 1

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url, headers=None):
            requested_urls.append(url)
            if "missing" in url:
                return _FakeResponse(404, {"error": "NotFound"})
            if "after=asst_1" not in url:
                return _FakeResponse(200, {"data": [{"id": "asst_1"}], "has_more": True, "last_id": "asst_1"})
            return _FakeResponse(200, {"data": [{"id": "asst_2"}], "has_more": False})

    monkeypatch.setattr(azure_rest.httpx, "Client", FakeClient)

    with pytest.raises(azure_rest.AzureRestError) as exc_info:
        azure_rest.arm_get_json("https://management.azure.com/missing", "tok", max_retries=3)
    assert exc_info.value.status_code == 404
    assert len(requested_urls) == 1

    requested_urls.clear()
    created_clients["count"] = 0
    items = azure_rest.arm_get_paginated("https://svc.services.ai.azure.com/api/projects/p1/assistants", "tok")
    assert [i["id"] for i in items] == ["asst_1", "asst_2"]
    assert created_clients["count"] == 1
    assert "after=asst_1" in requested_urls[1]


def test_config_multi_subscription_and_management_group(monkeypatch):
    monkeypatch.setenv("CONNECTOR_TENANT_ID", "00000000-0000-0000-0000-000000000001")
    monkeypatch.setenv("CONNECTOR_CLIENT_ID", "00000000-0000-0000-0000-000000000002")
    monkeypatch.setenv("CONNECTOR_CLIENT_SECRET", "unit-test-placeholder-secret")
    monkeypatch.setenv("CONNECTOR_SUBSCRIPTION_ID", "00000000-0000-0000-0000-000000000010")
    monkeypatch.setenv(
        "CONNECTOR_SUBSCRIPTION_IDS",
        "00000000-0000-0000-0000-000000000010, 00000000-0000-0000-0000-000000000011",
    )
    monkeypatch.setenv("CONNECTOR_MANAGEMENT_GROUP_ID", "mg-ai-prod")

    cfg = ConnectorConfig.from_env()
    assert cfg.subscription_ids == (
        "00000000-0000-0000-0000-000000000010",
        "00000000-0000-0000-0000-000000000011",
    )
    assert cfg.management_group_id == "mg-ai-prod"


def test_arm_discovery_skip_token_new_types_web_nsg_and_connections(monkeypatch, sample_config):
    sub_id = sample_config.subscription_id
    rg = sample_config.resource_group
    foundry_acct_id = f"/subscriptions/{sub_id}/resourceGroups/{rg}/providers/Microsoft.CognitiveServices/accounts/foundry-hub"
    proj_id = f"{foundry_acct_id}/projects/proj-demo"
    mlw_id = f"/subscriptions/{sub_id}/resourceGroups/{rg}/providers/Microsoft.MachineLearningServices/workspaces/mlw-demo"
    func_id = f"/subscriptions/{sub_id}/resourceGroups/{rg}/providers/Microsoft.Web/sites/func-ai-worker"
    kv_id = f"/subscriptions/{sub_id}/resourceGroups/{rg}/providers/Microsoft.KeyVault/vaults/kv-ai-prod"
    st_id = f"/subscriptions/{sub_id}/resourceGroups/{rg}/providers/Microsoft.Storage/storageAccounts/staiprod"
    pg_id = f"/subscriptions/{sub_id}/resourceGroups/{rg}/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg-vector"
    cosmos_id = f"/subscriptions/{sub_id}/resourceGroups/{rg}/providers/Microsoft.DocumentDB/databaseAccounts/cosmos-mem"
    appi_id = f"/subscriptions/{sub_id}/resourceGroups/{rg}/providers/Microsoft.Insights/components/appi-ai"
    eg_id = f"/subscriptions/{sub_id}/resourceGroups/{rg}/providers/Microsoft.EventGrid/topics/eg-ai-events"
    nsg_id = f"/subscriptions/{sub_id}/resourceGroups/{rg}/providers/Microsoft.Network/networkSecurityGroups/nsg-locked"

    page1 = [
        {
            "id": foundry_acct_id,
            "name": "foundry-hub",
            "type": "microsoft.cognitiveservices/accounts",
            "location": "eastus2",
            "resourceGroup": rg,
            "kind": "AIServices",
            "identity": {"principalId": "pid-foundry"},
            "tags": {"owner": "platform", "agent": "hub", "repo": "ai-infra"},
            "properties": {
                "endpoint": "https://foundry-hub.services.ai.azure.com/",
                "allowProjectManagement": True,
                "disableLocalAuth": True,
            },
        },
        {
            "id": proj_id,
            "name": "foundry-hub/proj-demo",
            "type": "microsoft.cognitiveservices/accounts/projects",
            "location": "eastus2",
            "resourceGroup": rg,
            "tags": {"owner": "platform"},
            "properties": {"endpoints": {"AI Foundry API": "https://foundry-hub.services.ai.azure.com/api/projects/proj-demo"}},
        },
        {
            "id": mlw_id,
            "name": "mlw-demo",
            "type": "microsoft.machinelearningservices/workspaces",
            "location": "eastus2",
            "resourceGroup": rg,
            "kind": "Default",
            "tags": {"owner": "ml"},
            "properties": {"publicNetworkAccess": "Enabled"},
        },
        {
            "id": func_id,
            "name": "func-ai-worker",
            "type": "microsoft.web/sites",
            "kind": "functionapp,linux",
            "location": "eastus2",
            "resourceGroup": rg,
            "identity": {"principalId": "pid-func"},
            "tags": {"owner": "team-a", "agent": "worker", "repo": "ai-workers"},
            "properties": {"defaultHostName": "func-ai-worker.azurewebsites.net", "publicNetworkAccess": "Enabled"},
        },
        {
            "id": kv_id,
            "name": "kv-ai-prod",
            "type": "microsoft.keyvault/vaults",
            "location": "eastus2",
            "resourceGroup": rg,
            "tags": {"owner": "sec"},
            "properties": {
                "sku": {"name": "standard"},
                "vaultUri": "https://kv-ai-prod.vault.azure.net/",
                "enableRbacAuthorization": True,
                "enablePurgeProtection": True,
                "enableSoftDelete": True,
                "publicNetworkAccess": "Disabled",
            },
        },
    ]
    page2 = [
        {
            "id": st_id,
            "name": "staiprod",
            "type": "microsoft.storage/storageaccounts",
            "location": "eastus2",
            "resourceGroup": rg,
            "sku": {"name": "Standard_LRS"},
            "tags": {},
            "properties": {
                "allowBlobPublicAccess": False,
                "allowSharedKeyAccess": False,
                "publicNetworkAccess": "Disabled",
                "minimumTlsVersion": "TLS1_2",
                "supportsHttpsTrafficOnly": True,
            },
        },
        {
            "id": pg_id,
            "name": "pg-vector",
            "type": "microsoft.dbforpostgresql/flexibleservers",
            "location": "eastus2",
            "resourceGroup": rg,
            "sku": {"name": "Standard_B1ms"},
            "tags": {},
            "properties": {
                "version": "16",
                "authConfig": {"activeDirectoryAuth": "Enabled", "passwordAuth": "Disabled"},
                "network": {"publicNetworkAccess": "Disabled"},
            },
        },
        {
            "id": cosmos_id,
            "name": "cosmos-mem",
            "type": "microsoft.documentdb/databaseaccounts",
            "location": "eastus2",
            "resourceGroup": rg,
            "kind": "GlobalDocumentDB",
            "tags": {},
            "properties": {"databaseAccountOfferType": "Standard", "disableLocalAuth": True, "publicNetworkAccess": "Enabled"},
        },
        {
            "id": appi_id,
            "name": "appi-ai",
            "type": "microsoft.insights/components",
            "location": "eastus2",
            "resourceGroup": rg,
            "kind": "web",
            "tags": {},
            "properties": {
                "AppId": "appi-guid-1",
                "WorkspaceResourceId": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law-1",
                "DisableLocalAuth": True,
                "SamplingPercentage": 100.0,
                "RetentionInDays": 30,
                "publicNetworkAccessForIngestion": "Enabled",
            },
        },
        {
            "id": eg_id,
            "name": "eg-ai-events",
            "type": "microsoft.eventgrid/topics",
            "location": "eastus2",
            "resourceGroup": rg,
            "tags": {},
            "properties": {"publicNetworkAccess": "Enabled", "disableLocalAuth": True},
        },
        {
            "id": nsg_id,
            "name": "nsg-locked",
            "type": "microsoft.network/networksecuritygroups",
            "location": "eastus2",
            "resourceGroup": rg,
            "properties": {
                "securityRules": [
                    {
                        "name": "deny-internet-443",
                        "properties": {
                            "priority": 100,
                            "direction": "Outbound",
                            "access": "Deny",
                            "protocol": "Tcp",
                            "destinationAddressPrefix": "Internet",
                            "destinationPortRange": "443",
                        },
                    },
                    {
                        "name": "allow-https-in",
                        "properties": {
                            "priority": 200,
                            "direction": "Inbound",
                            "access": "Allow",
                            "protocol": "Tcp",
                            "sourceAddressPrefix": "*",
                            "destinationPortRanges": ["443", "8443"],
                        },
                    },
                ],
                "defaultSecurityRules": [
                    {
                        "name": "AllowInternetOutBound",
                        "properties": {
                            "priority": 65000,
                            "direction": "Outbound",
                            "access": "Allow",
                            "protocol": "*",
                            "destinationAddressPrefix": "Internet",
                            "destinationPortRange": "*",
                        },
                    }
                ],
            },
        },
    ]

    rg_calls: list[object] = []

    class FakeRGClient:
        def __init__(self, _cred):
            pass

        def resources(self, req):
            rg_calls.append(req)
            if getattr(req, "options", None) and getattr(req.options, "skip_token", None) == "tok-page-2":
                return SimpleNamespace(data=page2, skip_token=None)
            return SimpleNamespace(data=page1, skip_token="tok-page-2")

    class FakeCogClient:
        def __init__(self, _cred, _sub, **_kw):
            self.deployments = SimpleNamespace(list=lambda _rg, _n: [])
            self.rai_policies = SimpleNamespace(list=lambda _rg, _n: [])

    class FakeMonClient:
        def __init__(self, _cred, _sub):
            pass

        @property
        def diagnostic_settings(self):
            def _list(rid: str):
                if rid in (kv_id, func_id):
                    return [SimpleNamespace(workspace_id="/subscriptions/s/law-1")]
                return []

            return SimpleNamespace(list=_list)

    class FakeAuthClient:
        def __init__(self, _cred, _sub):
            self.role_assignments = SimpleNamespace(list_for_scope=lambda _scope: [])
            self.role_definitions = SimpleNamespace(get_by_id=lambda _id: SimpleNamespace(role_name="Reader"))

    def fake_arm_get_json(url: str, _token: str, **_kwargs):
        if "/config/web?" in url:
            return {"properties": {"linuxFxVersion": "PYTHON|3.11"}}
        if "/authsettingsV2?" in url:
            return {"properties": {"platform": {"enabled": True}, "globalValidation": {"unauthenticatedClientAction": "Return401"}}}
        return {}

    def fake_arm_get_paginated(url: str, _token: str, **_kwargs):
        if "/providers/Microsoft.Insights/diagnosticSettings?" in url:
            rid = url.split("/providers/Microsoft.Insights/diagnosticSettings?")[0].replace("https://management.azure.com", "")
            return [{"properties": {"workspaceId": "/subscriptions/s/law-1"}}] if rid in (kv_id, func_id) else []
        if "/functions?" in url:
            return [{"name": "func-ai-worker/run_agent"}, {"name": "func-ai-worker/health"}]
        if f"{foundry_acct_id}/connections?" in url:
            return [
                {
                    "id": f"{foundry_acct_id}/connections/conn-aispm-search",
                    "name": "conn-aispm-search",
                    "properties": {
                        "category": "CognitiveSearch",
                        "target": "https://srch-aispm.search.windows.net",
                        "authType": "AAD",
                        "isSharedToAll": True,
                        "credentials": {"key": "SECRET-MUST-NOT-LEAK"},
                    },
                }
            ]
        if f"{proj_id}/connections?" in url:
            return [
                {
                    "id": f"{proj_id}/connections/conn-mcp-remote",
                    "name": "conn-mcp-remote",
                    "properties": {
                        "category": "CustomMCP",
                        "target": "https://mcp.internal.example/sse",
                        "authType": "ManagedIdentity",
                    },
                }
            ]
        if f"{mlw_id}/connections?" in url:
            return [
                {
                    "id": f"{mlw_id}/connections/conn-mlw-blob",
                    "name": "conn-mlw-blob",
                    "properties": {"category": "AzureBlob", "target": "https://staiprod.blob.core.windows.net", "authType": "AAD"},
                }
            ]
        if "assessments" in url:
            return []
        if "/providers/Microsoft.Insights/eventtypes/management/values" in url:
            return []
        return []

    monkeypatch.setattr(arm_discovery, "ResourceGraphClient", FakeRGClient)
    monkeypatch.setattr(arm_discovery, "CognitiveServicesManagementClient", FakeCogClient)
    monkeypatch.setattr(arm_discovery, "MonitorManagementClient", FakeMonClient)
    monkeypatch.setattr(arm_discovery, "AuthorizationManagementClient", FakeAuthClient)
    monkeypatch.setattr(arm_discovery, "get_bearer_token", lambda _cred, _scope=None: "fake-arm-token")
    monkeypatch.setattr(arm_discovery, "arm_get_json", fake_arm_get_json)
    monkeypatch.setattr(arm_discovery, "arm_get_paginated", fake_arm_get_paginated)
    monkeypatch.setattr(arm_discovery, "arm_post_json", lambda *_a, **_k: {"value": []})
    # Discovery talks to ARM through AzureRestClient; route it to the patched arm_* functions.
    monkeypatch.setattr(arm_discovery, "AzureRestClient", arm_discovery._FunctionRestClient)

    out = arm_discovery.discover_control_plane(sample_config)

    # Role assignments and Defender pricings are separate Resource Graph tables; check paging on the inventory query.
    inventory_calls = [r for r in rg_calls if str(getattr(r, "query", "")).lstrip().startswith("Resources")]
    assert len(inventory_calls) == 2
    assert inventory_calls[1].options.skip_token == "tok-page-2"

    assert len(out["key_vaults"]) == 1 and out["key_vaults"][0]["diagnostic_settings_enabled"] is True
    assert len(out["storage_accounts"]) == 1 and out["storage_accounts"][0]["allow_shared_key_access"] is False
    assert {d["store_type"] for d in out["data_stores"]} == {"postgresql_flexible", "cosmosdb"}
    assert len(out["app_insights_components"]) == 1
    assert len(out["event_grid_topics"]) == 1

    func = out["compute_apps"][0]
    assert func["runtime_stack"] == "PYTHON|3.11"
    assert func["function_names"] == ["run_agent", "health"]
    assert func["easy_auth_enabled"] is True
    assert func["easy_auth_unauthenticated_action"] == "Return401"
    assert func["diagnostic_settings_enabled"] is True
    assert func["appsettings_blocked_for_reader"] is True

    nsg = out["nsgs"][0]
    assert nsg["allows_internet_outbound_443"] is False
    assert nsg["open_inbound_any_ports"] == ["443", "8443"]
    assert nsg["custom_outbound_deny_rules"] == ["deny-internet-443"]

    conns = out["ai_connections"]
    assert {c["name"] for c in conns} == {"conn-aispm-search", "conn-mcp-remote", "conn-mlw-blob"}
    assert "SECRET-MUST-NOT-LEAK" not in json.dumps(conns)

    telemetry_collectors = {t["collector"] for t in out["collector_telemetry"]}
    assert {"resource_graph", "web_sites", "ai_connections", "policy_insights"}.issubset(telemetry_collectors)


def test_kql_table_not_present_classification_and_azure_metrics_expansion(monkeypatch, sample_config):
    telemetry: list[dict] = []
    monkeypatch.setattr(ConnectorConfig, "build_credential", lambda _self: object())

    class FakeLogsClient:
        def __init__(self, _cred):
            pass

        def query_workspace(self, workspace_id: str, query: str, timespan=None):
            if "NTANetAnalytics" in query:
                raise HttpResponseError(message="Semantic error: Failed to resolve table or column expression named 'NTANetAnalytics' (SEM0100)")
            if "DnsEvents" in query:
                raise RuntimeError("transient backend timeout")
            if "AzureMetrics" in query:
                cols = ["MetricName", "ResourceId", "Total"]
                rows = [
                    ["ProcessedPromptTokens", "/subscriptions/s/accounts/aoai1", 1000],
                    ["GeneratedTokens", "/subscriptions/s/accounts/aoai1", 250],
                    ["TotalCalls", "/subscriptions/s/accounts/aoai1", 42],
                    ["SuccessfulCalls", "/subscriptions/s/accounts/aoai1", 40],
                    ["TokenTransaction", "/subscriptions/s/accounts/aoai1", 1250],
                ]
                return SimpleNamespace(status=app_log_miner.LogsQueryStatus.SUCCESS, tables=[SimpleNamespace(columns=cols, rows=rows)])
            return SimpleNamespace(status=app_log_miner.LogsQueryStatus.SUCCESS, tables=[])

    monkeypatch.setattr(app_log_miner, "LogsQueryClient", FakeLogsClient)
    monkeypatch.setattr(network_flow_miner, "LogsQueryClient", FakeLogsClient)
    monkeypatch.setattr(network_flow_miner, "_resolve_ai_edge_ips", lambda _hosts: {})

    app_out = app_log_miner.mine_application_logs(sample_config, ["ws-1"], telemetry_out=telemetry)
    assert set(app_out.keys()) == {
        "aoai_diag_summary",
        "aoai_metrics",
        "traces_by_workload",
        "shadow_http_hits",
        "console_ai_hits",
        "activity_by_resource",
        "security_alerts_kql",
        "sentinel_incidents_kql",
        "storage_blob_access",
        "apim_llm_summary",
    }
    assert app_out["aoai_metrics"]["total_calls"] == 42
    assert app_out["aoai_metrics"]["successful_calls"] == 40
    assert app_out["aoai_metrics"]["token_transactions"] == 1250
    by_rid = app_out["aoai_metrics"]["by_resource"]["/subscriptions/s/accounts/aoai1"]
    assert by_rid["total_calls"] == 42
    assert by_rid["successful_calls"] == 40

    network_flow_miner.mine_network_flows(sample_config, ["ws-1"], [], telemetry_out=telemetry)
    statuses = {t["collector"]: t["status"] for t in telemetry}
    assert statuses["aoai_metrics"] == "ok"
    assert statuses["vnet_flow_logs"] == "table_not_present"
    assert statuses["dns_events"] == "error"


def test_correlator_match_key_tightened_and_normalizer_connections(sample_config, sample_identity):
    mapping = {
        "ca-agent": ["exact-ca-agent"],
        "ca-agent-worker": ["delim-worker"],
        "ca-agentic": ["unrelated-non-delim"],
        "ca-aispm-studio": ["scanner-self"],
    }
    assert _match_key("ca-agent", mapping) == ["exact-ca-agent"]
    assert _match_key("ca-agent-v2", mapping) == ["exact-ca-agent"]
    assert _match_key("ca-agentic", {"ca-agent": ["wrong"]}) == []
    assert _match_key("ca-aispm-studio", mapping) == []

    arm_data = {
        "ai_accounts": [
            {
                "id": "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/foundry-1",
                "name": "foundry-1",
                "type": "microsoft.cognitiveservices/accounts",
                "kind": "AIServices",
                "service_category": "ai_services",
                "location": "eastus2",
                "resource_group": "rg",
                "endpoint": "https://foundry-1.services.ai.azure.com/",
                "disable_local_auth": True,
                "public_network_access": "Enabled",
                "deployments": [{"name": "gpt-4o", "model_name": "gpt-4o"}],
                "diagnostic_settings_enabled": True,
                "tags": {"owner": "platform", "agent": "hub", "repo": "ai-infra"},
            }
        ],
        "compute_apps": [
            {
                "id": "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Web/sites/func-rag",
                "name": "func-rag",
                "type": "microsoft.web/sites",
                "kind": "functionapp,linux",
                "is_function_app": True,
                "location": "eastus2",
                "resource_group": "rg",
                "fqdn": "func-rag.azurewebsites.net",
                "tags": {"owner": "team", "agent": "rag", "repo": "repo"},
                "roles": [],
                "env_var_names": ["APPLICATIONINSIGHTS_CONNECTION_STRING", "AZURE_OPENAI_ENDPOINT"],
                "runtime_stack": "PYTHON|3.11",
                "function_names": ["query_docs"],
                "easy_auth_enabled": True,
                "easy_auth_unauthenticated_action": "RedirectToLoginPage",
                "diagnostic_settings_enabled": True,
                "diagnostic_destinations": ["/subscriptions/sub/law-1"],
                "appsettings_blocked_for_reader": True,
            }
        ],
        "nsgs": [
            {
                "id": "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/nsg-1",
                "name": "nsg-1",
                "resource_group": "rg",
                "location": "eastus2",
                "security_rules_count": 2,
                "allows_internet_outbound_443": True,
                "open_inbound_any_ports": ["443"],
                "custom_outbound_deny_rules": [],
            }
        ],
        "key_vaults": [{"id": "kv-1", "name": "kv-ai", "diagnostic_settings_enabled": True}],
        "storage_accounts": [{"id": "st-1", "name": "stai"}],
        "data_stores": [{"id": "pg-1", "name": "pg-vec", "store_type": "postgresql_flexible"}],
        "app_insights_components": [{"id": "appi-1", "name": "appi-ai"}],
        "event_grid_topics": [{"id": "eg-1", "name": "eg-ai"}],
        "ai_connections": [
            {
                "id": "conn-1",
                "name": "conn-aispm-search",
                "parent_resource_id": "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/foundry-1",
                "parent_name": "foundry-1",
                "category": "CognitiveSearch",
                "target": "https://srch.search.windows.net",
                "auth_type": "AAD",
                "is_shared_to_all": True,
            },
            {
                "id": "conn-2",
                "name": "conn-mcp-tools",
                "parent_resource_id": "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Web/sites/func-rag",
                "parent_name": "func-rag",
                "category": "CustomMCP",
                "target": "https://mcp.example/sse",
                "auth_type": "ManagedIdentity",
                "is_shared_to_all": False,
            },
        ],
        "collector_telemetry": [{"stage": "control_plane", "collector": "resource_graph", "status": "ok", "row_count": 3}],
    }
    app_logs = {
        "aoai_diag_summary": [],
        "aoai_metrics": {"prompt_tokens": 500, "completion_tokens": 100, "total_calls": 12, "by_resource": {}},
        "traces_by_workload": {},
        "shadow_http_hits": {},
        "console_ai_hits": {},
        "activity_by_resource": {},
    }
    net_flows = {"resolved_ai_edge_ips": {}, "nta_flows": [], "egress_by_workload": {}}

    workloads = correlate_ai_inventory(arm_data, app_logs, net_flows)
    summary = build_posture_summary(
        sample_config,
        sample_identity,
        workloads,
        arm_data=arm_data,
        app_logs=app_logs,
        net_flows=net_flows,
    )

    assert summary.data_and_secrets_posture.key_vaults[0]["name"] == "kv-ai"
    assert summary.data_and_secrets_posture.ai_connections[0]["name"] == "conn-aispm-search"
    assert summary.runtime_network_posture.nsgs[0]["open_inbound_any_ports"] == ["443"]
    assert summary.apim_and_acr_posture.function_apps[0]["function_names"] == ["query_docs"]
    assert summary.collector_telemetry[0]["collector"] == "resource_graph"

    assets = normalize_posture(summary, arm_data=arm_data)
    passports = build_passports(summary, assets)
    func_asset = next(a for a in assets if a.name == "func-rag")
    foundry_asset = next(a for a in assets if a.name == "foundry-1")
    assert any(m["name"] == "conn-mcp-tools" for m in func_asset.mcp_servers)
    assert any(k["name"] == "conn-aispm-search" for k in foundry_asset.knowledge_sources)
    assert func_asset.invocation_logging["runtime_stack"] == "PYTHON|3.11"
    assert func_asset.invocation_logging["appsettings_blocked_for_reader"] is True
    assert func_asset.network_placement["easy_auth_enabled"] is True
    func_passport = next(p for p in passports if p.name == "func-rag")
    assert func_passport.permissions["easy_auth_enabled"] is True
    assert func_passport.data_access["nsg_open_inbound_any_ports"] == ["443"]


def test_azure_surface_endpoint_exposes_hardening_fields(monkeypatch, tmp_path, sample_config, sample_identity):
    demo_replay.set_demo_mode(False)
    monkeypatch.setenv("CONNECTOR_TENANT_ID", sample_config.tenant_id)
    monkeypatch.setenv("CONNECTOR_CLIENT_ID", sample_config.client_id)
    monkeypatch.setenv("CONNECTOR_CLIENT_SECRET", sample_config.client_secret)
    monkeypatch.setenv("CONNECTOR_SUBSCRIPTION_ID", sample_config.subscription_id)
    monkeypatch.setenv("CONNECTOR_CLOUD_TARGET", "azure")

    history = ScanHistoryStore(db_path=tmp_path / "h.db")
    reg = AIRegistryStore(db_path=tmp_path / "r.db")
    monkeypatch.setattr(connector_main, "_live_posture", None)
    monkeypatch.setattr(connector_main, "_last_arm_data", None)
    monkeypatch.setattr(connector_main, "get_history_store", lambda demo=None: history)
    monkeypatch.setattr(connector_main, "get_registry_store", lambda: reg)
    monkeypatch.setattr(connector_main, "verify_reader_only_access", lambda _cfg: sample_identity)
    monkeypatch.setattr(
        connector_main,
        "discover_control_plane",
        lambda _cfg: {
            "ai_accounts": [],
            "foundry_projects": [],
            "foundry_agents": [],
            "compute_apps": [],
            "workspaces": [],
            "flow_logs": [],
            "vnets": [],
            "nsgs": [{"id": "nsg1", "name": "nsg-1", "allows_internet_outbound_443": True, "open_inbound_any_ports": [], "custom_outbound_deny_rules": []}],
            "key_vaults": [{"id": "kv1", "name": "kv-demo"}],
            "storage_accounts": [],
            "data_stores": [],
            "app_insights_components": [],
            "event_grid_topics": [],
            "ai_connections": [],
            "collector_errors": [],
            "collector_telemetry": [{"stage": "control_plane", "collector": "resource_graph", "status": "ok", "row_count": 2}],
        },
    )
    monkeypatch.setattr(
        connector_main,
        "mine_application_logs",
        lambda _cfg, _ws, telemetry_out=None: {
            "aoai_diag_summary": [],
            "aoai_metrics": {"prompt_tokens": 0, "completion_tokens": 0, "total_calls": 0, "successful_calls": 0, "token_transactions": 0, "by_resource": {}},
            "traces_by_workload": {},
            "shadow_http_hits": {},
            "console_ai_hits": {},
            "activity_by_resource": {},
        },
    )
    monkeypatch.setattr(
        connector_main,
        "mine_network_flows",
        lambda _cfg, _ws, _h, telemetry_out=None: {"resolved_ai_edge_ips": {}, "nta_flows": [], "egress_by_workload": {}},
    )

    client = TestClient(connector_main.app)
    res = client.get("/api/azure-surface")
    assert res.status_code == 200
    body = res.json()
    assert body["data_and_secrets_posture"]["key_vaults"][0]["name"] == "kv-demo"
    assert body["runtime_network_posture"]["nsgs"][0]["name"] == "nsg-1"
    assert body["collector_telemetry"][0]["collector"] == "resource_graph"
