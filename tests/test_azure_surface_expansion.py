"""Offline unit tests for expanded Azure AI surface discovery and registry metadata."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

from collectors import app_log_miner, arm_discovery  # noqa: E402
from registry import (  # noqa: E402
    COGNITIVE_SERVICE_KIND_MAP,
    DISCOVERED_ARM_RESOURCE_TYPES,
    DISCOVERY_METHOD_CATALOG,
    IAC_TAG_KEYS,
    MODEL_TOKEN_PRICING_USD_PER_1M,
    OWNER_TAG_KEYS,
    SECRET_ENV_NAME_PATTERN,
    TEAM_TAG_KEYS,
    estimate_token_cost_usd,
)


def test_registry_expansion_constants_and_token_cost():
    expected_types = {
        "microsoft.search/searchservices",
        "microsoft.apimanagement/service",
        "microsoft.containerservice/managedclusters",
        "microsoft.containerregistry/registries",
        "microsoft.network/privateendpoints",
        "microsoft.security/pricings",
    }
    assert expected_types.issubset(set(DISCOVERED_ARM_RESOURCE_TYPES))

    assert COGNITIVE_SERVICE_KIND_MAP == {
        "openai": "azure_openai",
        "aiservices": "azure_ai_foundry",
        "cognitiveservices": "multi_service_ai",
        "speechservices": "speech",
        "computervision": "vision",
        "textanalytics": "language",
        "formrecognizer": "document_intelligence",
        "contentsafety": "content_safety",
    }

    expected_codes = {
        "R01", "R02", "R03", "R04", "R05", "R08", "R09", "R10", "R14",
        "O02", "O07", "O08", "C01", "C03", "C04", "C06",
    }
    assert set(DISCOVERY_METHOD_CATALOG.keys()) == expected_codes
    for meta in DISCOVERY_METHOD_CATALOG.values():
        assert set(meta.keys()) == {"name", "surface"}
        assert meta["name"]
        assert meta["surface"]

    assert MODEL_TOKEN_PRICING_USD_PER_1M["gpt-4.1-mini"] == (0.40, 1.60)
    assert MODEL_TOKEN_PRICING_USD_PER_1M["gpt-4o-mini"] == (0.15, 0.60)
    assert MODEL_TOKEN_PRICING_USD_PER_1M["gpt-4o"] == (2.50, 10.00)
    assert MODEL_TOKEN_PRICING_USD_PER_1M["gpt-oss-20b"] == (0.10, 0.30)
    assert MODEL_TOKEN_PRICING_USD_PER_1M["default"] == (0.50, 1.50)

    assert estimate_token_cost_usd(["gpt-4o"], 1_000_000, 500_000) == pytest.approx(7.50)
    assert estimate_token_cost_usd(["openai/gpt-oss-20b"], 1_000_000, 1_000_000) == pytest.approx(0.40)
    assert estimate_token_cost_usd([], 1_000_000, 1_000_000) == pytest.approx(2.00)
    assert estimate_token_cost_usd(["unknown-model"], 2_000_000, 0) == pytest.approx(1.00)
    assert estimate_token_cost_usd(["gpt-4o-mini"], -50, 0) == 0.0

    assert SECRET_ENV_NAME_PATTERN.search("GROQ_API_KEY")
    assert SECRET_ENV_NAME_PATTERN.search("app_client_secret")
    assert not SECRET_ENV_NAME_PATTERN.search("APPLICATIONINSIGHTS_CONNECTION_STRING")
    assert "owner" in OWNER_TAG_KEYS
    assert "team" in TEAM_TAG_KEYS
    assert "iac" in IAC_TAG_KEYS or "terraform" in IAC_TAG_KEYS


def test_arm_discovery_expanded_surfaces(monkeypatch, sample_config):
    sub_id = sample_config.subscription_id
    rg = sample_config.resource_group
    sub_prefix = f"/subscriptions/{sub_id}/resourceGroups/{rg}"
    captured_queries: list[str] = []

    rows = [
        {
            "id": f"{sub_prefix}/providers/Microsoft.CognitiveServices/accounts/foundry-ai-01",
            "name": "foundry-ai-01",
            "type": "Microsoft.CognitiveServices/accounts",
            "location": "eastus2",
            "resourceGroup": rg,
            "kind": "AIServices",
            "tags": {"owner": "ml-team@example.com"},
            "systemData": {
                "createdAt": "2026-12-01T10:00:00Z",
                "lastModifiedAt": "2026-12-10T12:00:00Z",
                "createdBy": "alice@example.com",
            },
            "properties": {
                "endpoint": "https://foundry-ai-01.services.ai.azure.com/",
                "disableLocalAuth": True,
                "publicNetworkAccess": "Disabled",
                "provisioningState": "Succeeded",
                "privateEndpointConnections": [
                    {
                        "id": f"{sub_prefix}/providers/Microsoft.CognitiveServices/accounts/foundry-ai-01/privateEndpointConnections/pe1",
                        "name": "pe1",
                        "properties": {"privateLinkServiceConnectionState": {"status": "Approved"}},
                    }
                ],
            },
        },
        {
            "id": f"{sub_prefix}/providers/Microsoft.CognitiveServices/accounts/aoai-fallback-01",
            "name": "aoai-fallback-01",
            "type": "Microsoft.CognitiveServices/accounts",
            "location": "eastus2",
            "resourceGroup": rg,
            "kind": "OpenAI",
            "tags": {},
            "systemData": {},
            "properties": {
                "endpoint": "https://aoai-fallback-01.openai.azure.com/",
                "disableLocalAuth": False,
                "publicNetworkAccess": "Enabled",
                "provisioningState": "Succeeded",
            },
        },
        {
            "id": f"{sub_prefix}/providers/Microsoft.MachineLearningServices/workspaces/hub-ai-01",
            "name": "hub-ai-01",
            "type": "Microsoft.MachineLearningServices/workspaces",
            "location": "eastus2",
            "resourceGroup": rg,
            "kind": "Hub",
            "identity": {"principalId": "mi-hub-1"},
            "tags": {"team": "platform-ai"},
            "systemData": {"createdAt": "2026-12-02T09:00:00Z", "createdBy": "bob@example.com"},
            "properties": {
                "publicNetworkAccess": "Disabled",
                "hbiWorkspace": True,
                "discoveryUrl": "https://eastus2.api.azureml.ms/discovery",
                "provisioningState": "Succeeded",
            },
        },
        {
            "id": f"{sub_prefix}/providers/Microsoft.MachineLearningServices/workspaces/proj-agents-01",
            "name": "proj-agents-01",
            "type": "Microsoft.MachineLearningServices/workspaces",
            "location": "eastus2",
            "resourceGroup": rg,
            "kind": "Project",
            "identity": {"principalId": "mi-proj-1"},
            "tags": {"team": "agents"},
            "systemData": {"createdAt": "2026-12-03T09:00:00Z", "createdBy": "bob@example.com"},
            "properties": {
                "publicNetworkAccess": "Enabled",
                "hbiWorkspace": False,
                "discoveryUrl": "https://eastus2.api.azureml.ms/discovery",
                "hubResourceId": f"{sub_prefix}/providers/Microsoft.MachineLearningServices/workspaces/hub-ai-01",
            },
        },
        {
            "id": f"{sub_prefix}/providers/Microsoft.MachineLearningServices/workspaces/ml-classic-01",
            "name": "ml-classic-01",
            "type": "Microsoft.MachineLearningServices/workspaces",
            "location": "eastus2",
            "resourceGroup": rg,
            "kind": "Default",
            "identity": {},
            "tags": {},
            "systemData": {},
            "properties": {},
        },
        {
            "id": f"{sub_prefix}/providers/Microsoft.App/containerApps/ca-agent-secrets",
            "name": "ca-agent-secrets",
            "type": "Microsoft.App/containerApps",
            "location": "eastus2",
            "resourceGroup": rg,
            "kind": "containerapps",
            "identity": {"principalId": "mi-ca-1"},
            "tags": {"owner": "sec@example.com"},
            "systemData": {"createdAt": "2026-12-04T08:00:00Z", "lastModifiedAt": "2026-12-09T08:00:00Z", "createdBy": "ci-cd"},
            "properties": {
                "provisioningState": "Succeeded",
                "configuration": {
                    "ingress": {"fqdn": "ca-agent-secrets.azurecontainerapps.io", "external": True},
                    "vnetConfiguration": {"infrastructureSubnetId": f"{sub_prefix}/providers/Microsoft.Network/virtualNetworks/vnet1/subnets/snet-apps"},
                },
                "template": {
                    "containers": [
                        {
                            "image": "acr.azurecr.io/agent:v1",
                            "env": [
                                {"name": "APPLICATIONINSIGHTS_CONNECTION_STRING", "value": "InstrumentationKey=abc"},
                                {"name": "OPENAI_API_KEY", "secretRef": "openai-api-key"},
                                {"name": "GROQ_API_KEY", "value": "inline-value"},
                                {"name": "SERVICE_TOKEN", "value": "inline-token"},
                            ],
                        }
                    ]
                },
            },
        },
        {
            "id": f"{sub_prefix}/providers/Microsoft.Web/sites/func-ai-worker",
            "name": "func-ai-worker",
            "type": "Microsoft.Web/sites",
            "location": "eastus2",
            "resourceGroup": rg,
            "kind": "functionapp,linux",
            "identity": {},
            "tags": {},
            "systemData": {"createdAt": "2026-12-05T08:00:00Z", "createdBy": "dev@example.com"},
            "properties": {
                "defaultHostName": "func-ai-worker.azurewebsites.net",
                "virtualNetworkSubnetId": f"{sub_prefix}/providers/Microsoft.Network/virtualNetworks/vnet1/subnets/snet-func",
                "publicNetworkAccess": "Enabled",
                "provisioningState": "Succeeded",
                "siteConfig": {
                    "linuxFxVersion": "PYTHON|3.11",
                    "appSettings": [
                        {"name": "KV_API_KEY", "value": "@Microsoft.KeyVault(SecretUri=https://kv.vault.azure.net/secrets/k)"},
                        {"name": "FALLBACK_PASSWORD", "value": "plain"},
                    ],
                },
            },
        },
        {
            "id": f"{sub_prefix}/providers/Microsoft.Search/searchServices/srch-rag-01",
            "name": "srch-rag-01",
            "type": "Microsoft.Search/searchServices",
            "location": "eastus2",
            "resourceGroup": rg,
            "sku": {"name": "standard"},
            "tags": {"team": "rag"},
            "systemData": {"createdAt": "2026-12-01T00:00:00Z"},
            "properties": {"publicNetworkAccess": "Disabled", "disableLocalAuth": True, "semanticSearch": "standard"},
        },
        {
            "id": f"{sub_prefix}/providers/Microsoft.ApiManagement/service/apim-ai-gw",
            "name": "apim-ai-gw",
            "type": "Microsoft.ApiManagement/service",
            "location": "eastus2",
            "resourceGroup": rg,
            "sku": {"name": "Developer"},
            "identity": {"principalId": "mi-apim-1"},
            "tags": {},
            "systemData": {},
            "properties": {"gatewayUrl": "https://apim-ai-gw.azure-api.net", "virtualNetworkType": "Internal"},
        },
        {
            "id": f"{sub_prefix}/providers/Microsoft.ContainerService/managedClusters/aks-ai-01",
            "name": "aks-ai-01",
            "type": "Microsoft.ContainerService/managedClusters",
            "location": "eastus2",
            "resourceGroup": rg,
            "identity": {"principalId": "mi-aks-1"},
            "tags": {},
            "systemData": {},
            "properties": {
                "kubernetesVersion": "1.30.2",
                "fqdn": "aks-ai-01.hcp.eastus2.azmk8s.io",
                "apiServerAccessProfile": {"enablePrivateCluster": True},
                "oidcIssuerProfile": {"enabled": True},
                "securityProfile": {"workloadIdentity": {"enabled": True}},
            },
        },
        {
            "id": f"{sub_prefix}/providers/Microsoft.ContainerRegistry/registries/acrai01",
            "name": "acrai01",
            "type": "Microsoft.ContainerRegistry/registries",
            "location": "eastus2",
            "resourceGroup": rg,
            "sku": {"name": "Premium"},
            "tags": {},
            "systemData": {},
            "properties": {"loginServer": "acrai01.azurecr.io", "adminUserEnabled": False, "publicNetworkAccess": "Disabled"},
        },
        {
            "id": f"{sub_prefix}/providers/Microsoft.Network/privateEndpoints/pe-foundry-01",
            "name": "pe-foundry-01",
            "type": "Microsoft.Network/privateEndpoints",
            "location": "eastus2",
            "resourceGroup": rg,
            "tags": {},
            "properties": {
                "subnet": {"id": f"{sub_prefix}/providers/Microsoft.Network/virtualNetworks/vnet1/subnets/snet-pe"},
                "privateLinkServiceConnections": [
                    {"properties": {"privateLinkServiceId": f"{sub_prefix}/providers/Microsoft.CognitiveServices/accounts/foundry-ai-01"}}
                ],
            },
        },
        {
            "id": f"/subscriptions/{sub_id}/providers/Microsoft.Security/pricings/AI",
            "name": "AI",
            "type": "Microsoft.Security/pricings",
            "location": "global",
            "properties": {"pricingTier": "Standard", "subPlan": "AI"},
        },
    ]

    class FakeRGClient:
        def __init__(self, _cred):
            pass

        def resources(self, req):
            captured_queries.append(req.query)
            return SimpleNamespace(data=rows)

    class FakeCogClient:
        def __init__(self, _cred, _sub):
            self.deployments = SimpleNamespace(list=self._list_deployments)
            self.rai_policies = SimpleNamespace(list=self._list_rai_policies)

        def _list_deployments(self, _rg, acct_name):
            if acct_name == "foundry-ai-01":
                return [
                    SimpleNamespace(
                        name="gpt4o",
                        properties=SimpleNamespace(
                            model=SimpleNamespace(name="gpt-4o", version="2024-08-06"),
                            rai_policy_name="Microsoft.DefaultV2",
                        ),
                        sku=SimpleNamespace(name="Standard", capacity=10),
                    )
                ]
            return [
                SimpleNamespace(
                    name="gpt41mini",
                    properties=SimpleNamespace(
                        model=SimpleNamespace(name="gpt-4.1-mini", version="2025-04-14"),
                        rai_policy_name="StrictCustomGuardrail",
                    ),
                    sku=SimpleNamespace(name="GlobalStandard", capacity=50),
                )
            ]

        def _list_rai_policies(self, _rg, acct_name):
            if acct_name == "foundry-ai-01":
                return [SimpleNamespace(name="CustomPromptShield"), SimpleNamespace(name="CustomPromptShield")]
            raise RuntimeError("rai_policies API unavailable")

    class FakeMonClient:
        def __init__(self, _cred, _sub):
            self.diagnostic_settings = SimpleNamespace(
                list=lambda rid: (
                    [SimpleNamespace(workspace_id=f"{sub_prefix}/providers/Microsoft.OperationalInsights/workspaces/law-01")]
                    if "foundry-ai-01" in rid
                    else []
                )
            )

    class FakeAuthClient:
        def __init__(self, _cred, _sub):
            self.role_assignments = SimpleNamespace(
                list_for_scope=lambda _scope: [
                    SimpleNamespace(
                        principal_id="mi-hub-1",
                        role_definition_id=f"/subscriptions/{sub_id}/providers/Microsoft.Authorization/roleDefinitions/b24988ac-6180-42a0-ab88-20f7382dd24c",
                        scope=sub_prefix,
                    )
                ]
            )
            self.role_definitions = SimpleNamespace()

    monkeypatch.setattr(sample_config.__class__, "build_credential", lambda self: object())
    monkeypatch.setattr(arm_discovery, "ResourceGraphClient", FakeRGClient)
    monkeypatch.setattr(arm_discovery, "CognitiveServicesManagementClient", FakeCogClient)
    monkeypatch.setattr(arm_discovery, "MonitorManagementClient", FakeMonClient)
    monkeypatch.setattr(arm_discovery, "AuthorizationManagementClient", FakeAuthClient)

    result = arm_discovery.discover_control_plane(sample_config)

    assert len(captured_queries) == 1
    assert "systemData" in captured_queries[0]

    # AI accounts (kinds, RAI policies with API + deployment fallback, systemData, diagnostics)
    by_ai = {a["name"]: a for a in result["ai_accounts"]}
    foundry_ai = by_ai["foundry-ai-01"]
    assert foundry_ai["service_category"] == "azure_ai_foundry"
    assert foundry_ai["rai_policies"] == ["CustomPromptShield"]
    assert foundry_ai["diagnostic_workspace_ids"] == [
        f"{sub_prefix}/providers/Microsoft.OperationalInsights/workspaces/law-01"
    ]
    assert foundry_ai["created_by"] == "alice@example.com"
    assert foundry_ai["provisioning_state"] == "Succeeded"
    assert len(foundry_ai["private_endpoint_connections"]) == 1
    assert foundry_ai["tags"] == {"owner": "ml-team@example.com"}

    aoai_fb = by_ai["aoai-fallback-01"]
    assert aoai_fb["service_category"] == "azure_openai"
    assert aoai_fb["rai_policies"] == ["StrictCustomGuardrail"]
    assert aoai_fb["diagnostic_workspace_ids"] == []

    # Compute apps (Container App secretRef vs inline secret, Function App detection)
    by_compute = {c["name"]: c for c in result["compute_apps"]}
    ca = by_compute["ca-agent-secrets"]
    assert ca["is_function_app"] is False
    assert ca["ingress_external"] is True
    assert ca["vnet_subnet_id"].endswith("/subnets/snet-apps")
    assert ca["secret_ref_env_names"] == ["OPENAI_API_KEY"]
    assert ca["inline_secret_env_names"] == ["GROQ_API_KEY", "SERVICE_TOKEN"]
    assert ca["created_at"] == "2026-12-04T08:00:00Z"

    func = by_compute["func-ai-worker"]
    assert func["is_function_app"] is True
    assert func["kind"] == "functionapp,linux"
    assert func["vnet_subnet_id"].endswith("/subnets/snet-func")
    assert func["secret_ref_env_names"] == ["KV_API_KEY"]
    assert func["inline_secret_env_names"] == ["FALLBACK_PASSWORD"]

    # Foundry Hub / Project vs classic ML workspace
    by_ml = {w["name"]: w for w in result["ml_workspaces"]}
    assert by_ml["hub-ai-01"]["is_foundry"] is True
    assert by_ml["hub-ai-01"]["hbi_workspace"] is True
    assert by_ml["hub-ai-01"]["roles"][0].role_name == "Contributor"
    assert by_ml["proj-agents-01"]["is_foundry"] is True
    assert by_ml["ml-classic-01"]["is_foundry"] is False

    # Expanded infrastructure & security surfaces
    assert result["search_services"][0]["name"] == "srch-rag-01"
    assert result["search_services"][0]["disable_local_auth"] is True
    assert result["apim_gateways"][0]["gateway_url"] == "https://apim-ai-gw.azure-api.net"
    assert result["aks_clusters"][0]["private_cluster"] is True
    assert result["aks_clusters"][0]["workload_identity_enabled"] is True
    assert result["container_registries"][0]["login_server"] == "acrai01.azurecr.io"
    assert result["private_endpoints"][0]["subnet_id"].endswith("/subnets/snet-pe")
    assert result["private_endpoints"][0]["target_resource_ids"] == [
        f"{sub_prefix}/providers/Microsoft.CognitiveServices/accounts/foundry-ai-01"
    ]
    assert result["defender_pricings"] == [
        {
            "id": f"/subscriptions/{sub_id}/providers/Microsoft.Security/pricings/AI",
            "name": "AI",
            "pricing_tier": "Standard",
            "sub_plan": "AI",
        }
    ]


def test_app_log_miner_azure_activity(monkeypatch, sample_config):
    monkeypatch.setattr(sample_config.__class__, "build_credential", lambda self: object())
    monkeypatch.setattr(app_log_miner, "LogsQueryClient", lambda _cred: object())

    seen_activity_queries: list[tuple[str, int]] = []

    def fake_run_kql(_client, ws_id, kql, hours=24):
        if "AzureActivity" in kql:
            seen_activity_queries.append((kql, hours))
            if ws_id == "ws-1":
                return [
                    {
                        "ResourceId": "/subscriptions/sub1/resourcegroups/rg/providers/microsoft.cognitiveservices/accounts/aoai1",
                        "LastEvent": "2026-12-10T10:00:00Z",
                        "Caller": "alice@example.com",
                        "Operations": json.dumps(["Microsoft.CognitiveServices/accounts/write"]),
                    }
                ]
            return [
                {
                    "ResourceId": "/subscriptions/sub1/resourcegroups/rg/providers/microsoft.cognitiveservices/accounts/aoai1",
                    "LastEvent": "2026-12-12T15:00:00Z",
                    "Caller": "deployer-sp",
                    "Operations": ["Microsoft.CognitiveServices/accounts/deployments/write"],
                },
                {
                    "ResourceId": "/subscriptions/sub1/resourcegroups/rg/providers/microsoft.app/containerapps/ca-1",
                    "LastEvent": "2026-12-11T08:30:00Z",
                    "Caller": "bob@example.com",
                    "Operations": ["Microsoft.App/containerApps/write"],
                },
            ]
        return []

    monkeypatch.setattr(app_log_miner, "run_kql", fake_run_kql)

    out = app_log_miner.mine_application_logs(sample_config, ["ws-1", "ws-2"])

    assert set(out.keys()) == {
        "aoai_diag_summary",
        "aoai_metrics",
        "traces_by_workload",
        "shadow_http_hits",
        "console_ai_hits",
        "activity_by_resource",
        "security_alerts_kql",
        "sentinel_incidents_kql",
        "storage_blob_access",
    }
    assert len(seen_activity_queries) == 2
    for kql, hours in seen_activity_queries:
        assert hours == 168
        assert "ago(168h)" in kql
        for provider in (
            "MICROSOFT.COGNITIVESERVICES",
            "MICROSOFT.MACHINELEARNINGSERVICES",
            "MICROSOFT.APP",
            "MICROSOFT.WEB",
            "MICROSOFT.AUTHORIZATION",
        ):
            assert provider in kql

    aoai_act = out["activity_by_resource"][
        "/subscriptions/sub1/resourcegroups/rg/providers/microsoft.cognitiveservices/accounts/aoai1"
    ]
    assert aoai_act["last_event"] == "2026-12-12T15:00:00Z"
    assert aoai_act["caller"] == "deployer-sp"
    assert aoai_act["operations"] == [
        "Microsoft.CognitiveServices/accounts/write",
        "Microsoft.CognitiveServices/accounts/deployments/write",
    ]
    ca_act = out["activity_by_resource"][
        "/subscriptions/sub1/resourcegroups/rg/providers/microsoft.app/containerapps/ca-1"
    ]
    assert ca_act["caller"] == "bob@example.com"
