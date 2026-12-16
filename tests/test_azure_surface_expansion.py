"""Offline unit tests for expanded Azure AI surface discovery and registry metadata."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

from azure.core.exceptions import HttpResponseError
import pytest

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

from analyzer.correlator import correlate_ai_inventory  # noqa: E402
from collectors import app_log_miner, arm_discovery, network_flow_miner  # noqa: E402
from config import ConnectorConfig  # noqa: E402
from models import NetworkFlowRecord  # noqa: E402
from normalizer import _FALLBACK_METHOD_CATALOG, normalize_posture  # noqa: E402
from analyzer.benchmark_engine import build_posture_summary  # noqa: E402
from registry import (  # noqa: E402
    COGNITIVE_SERVICE_KIND_MAP,
    DISCOVERED_ARM_RESOURCE_TYPES,
    DISCOVERED_SECURITY_RESOURCE_TYPES,
    DISCOVERY_METHOD_CATALOG,
    IAC_TAG_KEYS,
    KNOWN_ROLE_NAMES,
    MODEL_TOKEN_PRICING_USD_PER_1M,
    OWNER_TAG_KEYS,
    PRIVILEGED_ROLES,
    SECRET_ENV_NAME_PATTERN,
    TEAM_TAG_KEYS,
    estimate_token_cost_usd,
    estimate_token_cost_with_source,
)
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


def test_registry_expansion_constants_and_token_cost(tmp_path, monkeypatch):
    expected_types = {
        "microsoft.cognitiveservices/accounts/projects",
        "microsoft.machinelearningservices/workspaces/onlineendpoints",
        "microsoft.search/searchservices",
        "microsoft.apimanagement/service",
        "microsoft.containerservice/managedclusters",
        "microsoft.containerregistry/registries",
        "microsoft.network/privateendpoints",
    }
    assert expected_types.issubset(set(DISCOVERED_ARM_RESOURCE_TYPES))
    assert "microsoft.security/pricings" not in DISCOVERED_ARM_RESOURCE_TYPES
    assert "microsoft.security/pricings" in DISCOVERED_SECURITY_RESOURCE_TYPES
    assert DISCOVERY_METHOD_CATALOG == _FALLBACK_METHOD_CATALOG
    assert "Cognitive Services User" in PRIVILEGED_ROLES

    assert KNOWN_ROLE_NAMES["53ca6127-db72-4b80-b1b0-d745d6d5456d"] == "Foundry User"
    assert KNOWN_ROLE_NAMES["a97b65f3-24c7-4388-baec-2e87135dc908"] == "Cognitive Services User"
    assert KNOWN_ROLE_NAMES["4633458b-17de-408a-b874-0445c86b69e6"] == "Key Vault Secrets User"
    assert KNOWN_ROLE_NAMES["00482a5a-887f-4fb3-b363-3b7fe8e74483"] == "Key Vault Administrator"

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
        "R01", "R02", "R03", "R04", "R05", "R08", "R09", "R10", "R12", "R14",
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
    assert MODEL_TOKEN_PRICING_USD_PER_1M["llama-3.1-8b-instant"] == (0.05, 0.08)
    assert MODEL_TOKEN_PRICING_USD_PER_1M["default"] == (0.50, 1.50)

    assert estimate_token_cost_usd(["gpt-4o"], 1_000_000, 500_000) == pytest.approx(7.50)
    assert estimate_token_cost_usd(["openai/gpt-oss-20b"], 1_000_000, 1_000_000) == pytest.approx(0.40)
    assert estimate_token_cost_usd([], 1_000_000, 1_000_000) == pytest.approx(2.00)
    assert estimate_token_cost_usd(["unknown-model"], 2_000_000, 0) == pytest.approx(1.00)
    assert estimate_token_cost_usd(["gpt-4o-mini"], -50, 0) == 0.0

    # ADR-005 layered overrides: policy file then env JSON
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        json.dumps({"model_pricing_usd_per_1m": {"gpt-4o": [2.0, 8.0]}}),
        encoding="utf-8",
    )
    monkeypatch.setenv("AISPM_POLICY_FILE", str(policy_path))
    monkeypatch.delenv("AISPM_MODEL_PRICING_JSON", raising=False)
    usd_pol, src_pol = estimate_token_cost_with_source(["gpt-4o"], 1_000_000, 500_000)
    assert usd_pol == pytest.approx(6.0)
    assert src_pol == "policy_file"

    monkeypatch.setenv("AISPM_MODEL_PRICING_JSON", json.dumps({"gpt-4o": {"input": 1.0, "output": 4.0}}))
    usd_env, src_env = estimate_token_cost_with_source(["gpt-4o"], 1_000_000, 500_000)
    assert usd_env == pytest.approx(3.0)
    assert src_env == "env_override"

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
            "id": f"{sub_prefix}/providers/Microsoft.CognitiveServices/accounts/foundry-ai-01/projects/proj-foundry-01",
            "name": "foundry-ai-01/proj-foundry-01",
            "type": "Microsoft.CognitiveServices/accounts/projects",
            "location": "eastus2",
            "resourceGroup": rg,
            "identity": {"principalId": "mi-fproj-1"},
            "tags": {"team": "foundry-agents"},
            "systemData": {"createdAt": "2026-12-06T08:00:00Z", "createdBy": "alice@example.com"},
            "properties": {
                "displayName": "Foundry Agents Project",
                "description": "Primary Foundry project",
                "isDefault": True,
                "provisioningState": "Succeeded",
            },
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
    ]

    security_rows = [
        {
            "id": f"/subscriptions/{sub_id}/providers/Microsoft.Security/pricings/AI",
            "name": "AI",
            "type": "Microsoft.Security/pricings",
            "subscriptionId": sub_id,
            "properties": {
                "pricingTier": "Standard",
                "subPlan": "AI",
                "extensions": [{"name": "AIPromptEvidence", "isEnabled": "True"}],
            },
        }
    ]

    class FakeRGClient:
        def __init__(self, _cred):
            pass

        def resources(self, req):
            captured_queries.append(req.query)
            if "SecurityResources" in req.query:
                return SimpleNamespace(data=security_rows, skip_token=None)
            if "AuthorizationResources" in req.query:
                return SimpleNamespace(data=[], skip_token=None)
            return SimpleNamespace(data=rows, skip_token=None)

    class FakeCogClient:
        def __init__(self, _cred, _sub, **_kw):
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

    assert len(captured_queries) == 3
    assert "systemData" in captured_queries[0]
    assert f'resourceGroup =~ "{rg}"' in captured_queries[0]
    assert any("SecurityResources" in q for q in captured_queries)
    assert any("AuthorizationResources" in q for q in captured_queries)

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
            "extensions": [{"name": "AIPromptEvidence", "isEnabled": "True"}],
        }
    ]
    assert len(result["foundry_projects"]) == 1
    assert result["foundry_projects"][0]["parent_account"] == "foundry-ai-01"
    assert result["foundry_projects"][0]["display_name"] == "Foundry Agents Project"
    assert result["foundry_projects"][0]["is_default"] is True


def test_app_log_miner_azure_activity(monkeypatch, sample_config):
    monkeypatch.setattr(sample_config.__class__, "build_credential", lambda self: object())
    monkeypatch.setattr(app_log_miner, "LogsQueryClient", lambda _cred: object())
    monkeypatch.setattr(app_log_miner, "_collect_monitor_activity_logs", lambda _cred, _sub, hours=168: {})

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
        "apim_llm_summary",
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


def test_adr003_activity_logs_rest_api_primary_and_correlator_wiring(monkeypatch, sample_config, sample_identity):
    sub_id = sample_config.subscription_id
    aoai_rid = f"/subscriptions/{sub_id}/resourceGroups/{sample_config.resource_group}/providers/Microsoft.CognitiveServices/accounts/aoai-1"

    class FakeMonClient:
        def __init__(self, _cred, _sub):
            self.activity_logs = SimpleNamespace(
                list=lambda **kw: (
                    captured_mon_kwargs.append(kw) or [
                        SimpleNamespace(
                            resource_id=aoai_rid,
                            resource_provider_name=SimpleNamespace(value="Microsoft.CognitiveServices"),
                            event_timestamp="2026-12-13T11:00:00Z",
                            caller="rest-operator@example.com",
                            operation_name=SimpleNamespace(value="Microsoft.CognitiveServices/accounts/write"),
                        ),
                        SimpleNamespace(
                            resource_id=f"/subscriptions/{sub_id}/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/st1",
                            resource_provider_name=SimpleNamespace(value="Microsoft.Storage"),
                            event_timestamp="2026-12-13T11:05:00Z",
                            caller="ignored@example.com",
                            operation_name=SimpleNamespace(value="Microsoft.Storage/storageAccounts/write"),
                        ),
                    ]
                )
            )

    captured_mon_kwargs: list[dict] = []

    monkeypatch.setattr(sample_config.__class__, "build_credential", lambda self: object())
    monkeypatch.setattr(app_log_miner, "LogsQueryClient", lambda _cred: object())
    monkeypatch.setattr(app_log_miner, "MonitorManagementClient", FakeMonClient)
    monkeypatch.setattr(app_log_miner, "run_kql", lambda *_args, **_kw: [])

    out = app_log_miner.mine_application_logs(sample_config, [])
    assert captured_mon_kwargs
    assert "eventTimestamp ge " in captured_mon_kwargs[0]["filter"]
    assert " and eventTimestamp le " in captured_mon_kwargs[0]["filter"]
    assert "select" in captured_mon_kwargs[0]
    assert aoai_rid.lower() in out["activity_by_resource"]
    assert out["activity_by_resource"][aoai_rid.lower()]["caller"] == "rest-operator@example.com"
    assert len(out["activity_by_resource"]) == 1

    # Verify correlator + normalizer consume activity_by_resource & foundry_projects (ADR-002 & ADR-003)
    arm_data = {
        "ai_accounts": [
            {
                "id": aoai_rid,
                "name": "aoai-1",
                "type": "microsoft.cognitiveservices/accounts",
                "location": "eastus2",
                "deployments": [],
                "diagnostic_settings_enabled": False,
                "disable_local_auth": True,
                "tags": {},
            }
        ],
        "foundry_projects": [
            {
                "id": f"{aoai_rid}/projects/proj-1",
                "name": "aoai-1/proj-1",
                "parent_account": "aoai-1",
                "display_name": "Proj 1",
            }
        ],
        "compute_apps": [],
    }
    workloads = correlate_ai_inventory(arm_data, out, {"egress_by_workload": {}, "nta_flows": []})
    assert "Foundry Projects" in workloads[0].discovery_sources
    assert "Azure Activity Log" in workloads[0].discovery_sources
    summary = build_posture_summary(sample_config, sample_identity, workloads, arm_data=arm_data)
    assets = normalize_posture(summary, arm_data=arm_data)
    assert assets[0].owner == "rest-operator@example.com"
    assert assets[0].last_activity == "2026-12-13T11:00:00Z"
    assert "R05" in assets[0].collected_by
    assert workloads[0].providers == ["azure.ai.openai"]


def test_adr007_otel_dual_read_parent_handoff_and_adr001_403_warning(monkeypatch, sample_config):
    monkeypatch.setattr(sample_config.__class__, "build_credential", lambda self: object())
    monkeypatch.setattr(app_log_miner, "_collect_monitor_activity_logs", lambda _cred, _sub, hours=168: {})

    captured_kql: list[str] = []

    class FakeLogsClient:
        def query_workspace(self, workspace_id, query, timespan=None):
            if "AzureActivity" in query:
                raise HttpResponseError("403 InsufficientAccess to Protected Table")
            if "AppDependencies" in query:
                captured_kql.append(query)
                cols = [
                    "TimeGenerated", "AppRoleName", "OperationId", "Name", "Target", "Data",
                    "DurationMs", "Success", "SpanId", "ParentSpanId", "OpName", "AgentName",
                    "Model", "Provider", "ConvId", "ToolName", "ToolCallId", "ToolArgs",
                    "ToolResult", "HandoffFrom", "HandoffTo", "TokensIn", "TokensOut",
                    "TargetPeer", "HitlRaw",
                ]
                rows = [
                    [
                        "2026-12-13T10:00:00Z", "ca-crew", "op-1", "invoke_agent", "", "", 100.0, True,
                        "span-root", "", "invoke_agent", "SupervisorAgent", "gpt-4o", "openai", "conv-1",
                        "", "", "", "", "", "", 50, 20, "", "",
                    ],
                    [
                        "2026-12-13T10:00:00.5Z", "ca-crew", "op-1", "chat", "", "", 25.0, True,
                        "span-mid", "span-root", "chat", "", "gpt-4o", "openai", "conv-1",
                        "", "", "", "", "", "", 10, 5, "", "",
                    ],
                    [
                        "2026-12-13T10:00:01Z", "ca-crew", "op-1", "invoke_agent", "", "", 80.0, True,
                        "span-child", "span-mid", "invoke_agent", "SqlAgent", "gpt-4o", "openai", "conv-1",
                        "", "", "", "", "", "", 30, 10, "", "",
                    ],
                ]
                return SimpleNamespace(
                    status=app_log_miner.LogsQueryStatus.SUCCESS,
                    tables=[SimpleNamespace(columns=[SimpleNamespace(name=c) for c in cols], rows=rows)],
                )
            return SimpleNamespace(status=app_log_miner.LogsQueryStatus.SUCCESS, tables=[])

    monkeypatch.setattr(app_log_miner, "LogsQueryClient", lambda _cred: FakeLogsClient())

    out = app_log_miner.mine_application_logs(sample_config, ["ws-1"])
    assert captured_kql
    assert 'Props["gen_ai.system"]' in captured_kql[0]
    assert 'Props["gen_ai.usage.prompt_tokens"]' in captured_kql[0]
    assert 'Props["gen_ai.usage.completion_tokens"]' in captured_kql[0]
    assert 'Props["gen_ai.response.model"]' in captured_kql[0]
    assert 'Props["gen_ai.tool.call.id"]' in captured_kql[0]

    spans = out["traces_by_workload"]["ca-crew"][0].spans
    assert spans[2].span_id == "span-child"
    assert spans[2].parent_span_id == "span-mid"
    assert spans[2].handoff_from == "SupervisorAgent"
    assert out.get("permission_warnings")
    assert "403" in out["permission_warnings"][0]


def test_adr008_config_scopes_and_arg_pagination(monkeypatch, sample_config):
    # Config scope modes
    monkeypatch.setenv("CONNECTOR_TENANT_ID", "t1")
    monkeypatch.setenv("CONNECTOR_CLIENT_ID", "c1")
    monkeypatch.setenv("CONNECTOR_CLIENT_SECRET", "s1")
    monkeypatch.setenv("CONNECTOR_SUBSCRIPTION_ID", "sub-a")
    monkeypatch.setenv("CONNECTOR_SUBSCRIPTION_IDS", "sub-a,sub-b")
    monkeypatch.delenv("AZURE_MANAGEMENT_GROUP_ID", raising=False)
    monkeypatch.delenv("AISPM_SCOPE_MODE", raising=False)
    cfg_multi = ConnectorConfig.from_env()
    assert cfg_multi.scope_mode == "multi_sub"
    assert cfg_multi.subscription_ids == ("sub-a", "sub-b")

    monkeypatch.setenv("AZURE_MANAGEMENT_GROUP_ID", "mg-root")
    cfg_mg = ConnectorConfig.from_env()
    assert cfg_mg.scope_mode == "management_group"
    assert cfg_mg.management_group_id == "mg-root"

    monkeypatch.delenv("AZURE_MANAGEMENT_GROUP_ID", raising=False)
    monkeypatch.delenv("CONNECTOR_SUBSCRIPTION_IDS", raising=False)
    monkeypatch.setenv("AZURE_RESOURCE_GROUP", "")
    cfg_sub = ConnectorConfig.from_env()
    assert cfg_sub.scope_mode == "subscription"

    # Paginated ARG + AuthorizationResources RBAC
    seen_reqs: list[object] = []

    class PaginatedRGClient:
        def __init__(self, _cred):
            pass

        def resources(self, req):
            seen_reqs.append(req)
            if "SecurityResources" in req.query:
                return SimpleNamespace(data=[], skip_token=None)
            if "AuthorizationResources" in req.query:
                return SimpleNamespace(
                    data=[
                        {
                            "id": "/subscriptions/sub-a/providers/Microsoft.Authorization/roleDefinitions/b24988ac-6180-42a0-ab88-20f7382dd24c",
                            "type": "microsoft.authorization/roledefinitions",
                            "properties": {"roleName": "Contributor"},
                        },
                        {
                            "id": "/subscriptions/sub-a/providers/Microsoft.Authorization/roleAssignments/ra1",
                            "type": "microsoft.authorization/roleassignments",
                            "properties": {
                                "principalId": "mi-1",
                                "roleDefinitionId": "/subscriptions/sub-a/providers/Microsoft.Authorization/roleDefinitions/b24988ac-6180-42a0-ab88-20f7382dd24c",
                                "scope": "/subscriptions/sub-a",
                            },
                        },
                    ],
                    skip_token=None,
                )
            # Resources: return 2 pages
            if getattr(req.options, "skip_token", None) is None:
                return SimpleNamespace(
                    data=[
                        {
                            "id": "/subscriptions/sub-a/resourceGroups/rg1/providers/Microsoft.App/containerApps/ca-1",
                            "name": "ca-1",
                            "type": "Microsoft.App/containerApps",
                            "subscriptionId": "sub-a",
                            "location": "eastus2",
                            "resourceGroup": "rg1",
                            "identity": {"principalId": "mi-1"},
                            "tags": {},
                            "properties": {},
                            "systemData": {},
                        }
                    ],
                    skip_token="page-2",
                )
            return SimpleNamespace(
                data=[
                    {
                        "id": "/subscriptions/sub-b/resourceGroups/rg2/providers/Microsoft.App/containerApps/ca-2",
                        "name": "ca-2",
                        "type": "Microsoft.App/containerApps",
                        "subscriptionId": "sub-b",
                        "location": "eastus2",
                        "resourceGroup": "rg2",
                        "identity": {},
                        "tags": {},
                        "properties": {},
                        "systemData": {},
                    }
                ],
                skip_token=None,
            )

    monkeypatch.setattr(ConnectorConfig, "build_credential", lambda self: object())
    monkeypatch.setattr(arm_discovery, "ResourceGraphClient", PaginatedRGClient)
    monkeypatch.setattr(arm_discovery, "CognitiveServicesManagementClient", lambda _c, _s, **_kw: SimpleNamespace())
    monkeypatch.setattr(arm_discovery, "MonitorManagementClient", lambda _c, _s: SimpleNamespace())
    monkeypatch.setattr(arm_discovery, "AuthorizationManagementClient", lambda _c, _s: SimpleNamespace())

    res = arm_discovery.discover_control_plane(
        ConnectorConfig(
            tenant_id="t1",
            client_id="c1",
            client_secret="s1",
            subscription_id="sub-a",
            resource_group="",
            location="eastus2",
            subscription_ids=("sub-a", "sub-b"),
            scope_mode="multi_sub",
        )
    )
    assert [c["name"] for c in res["compute_apps"]] == ["ca-1", "ca-2"]
    assert res["compute_apps"][0]["roles"][0].role_name == "Contributor"
    assert res["compute_apps"][0]["roles"][0].is_privileged is True
    assert "resourceGroup =~" not in seen_reqs[0].query
    assert seen_reqs[0].subscriptions == ["sub-a", "sub-b"]


def test_load_env_preserves_explicit_empty_resource_group(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text("AZURE_RESOURCE_GROUP=rg-from-file\n", encoding="utf-8")
    monkeypatch.setenv("AISPM_ENV_FILE", str(env_file))
    monkeypatch.setenv("CONNECTOR_TENANT_ID", "t1")
    monkeypatch.setenv("CONNECTOR_CLIENT_ID", "c1")
    monkeypatch.setenv("CONNECTOR_CLIENT_SECRET", "s1")
    monkeypatch.setenv("CONNECTOR_SUBSCRIPTION_ID", "sub-primary")
    monkeypatch.setenv("CONNECTOR_SUBSCRIPTION_IDS", "sub-primary,sub-extra")
    monkeypatch.setenv("AZURE_RESOURCE_GROUP", "")
    monkeypatch.delenv("AZURE_MANAGEMENT_GROUP_ID", raising=False)
    monkeypatch.setenv("AISPM_SCOPE_MODE", "subscription")

    cfg = ConnectorConfig.from_env()
    assert cfg.resource_group == ""
    assert cfg.scope_mode == "subscription"
    assert cfg.subscription_ids == ("sub-primary",)


def test_adr012_ml_endpoints_subnet_flows_func_azfw_and_infra_wiring(monkeypatch, sample_config, sample_identity):
    sub_id = sample_config.subscription_id
    rg = sample_config.resource_group
    sub_prefix = f"/subscriptions/{sub_id}/resourceGroups/{rg}"

    rows = [
        {
            "id": f"{sub_prefix}/providers/Microsoft.MachineLearningServices/workspaces/ws-ml-01",
            "name": "ws-ml-01",
            "type": "Microsoft.MachineLearningServices/workspaces",
            "subscriptionId": sub_id,
            "location": "eastus2",
            "resourceGroup": rg,
            "kind": "Default",
            "identity": {"principalId": "mi-ws-1"},
            "tags": {"team": "ml"},
            "properties": {"discoveryUrl": "https://eastus2.api.azureml.ms/discovery"},
            "systemData": {},
        },
        {
            "id": f"{sub_prefix}/providers/Microsoft.MachineLearningServices/workspaces/ws-ml-01/onlineEndpoints/ep-fraud-01",
            "name": "ws-ml-01/ep-fraud-01",
            "type": "Microsoft.MachineLearningServices/workspaces/onlineEndpoints",
            "subscriptionId": sub_id,
            "location": "eastus2",
            "resourceGroup": rg,
            "identity": {"principalId": "mi-ep-1"},
            "tags": {"owner": "mlops@example.com"},
            "properties": {"authMode": "Key", "scoringUri": "https://ep-fraud-01.eastus2.inference.ml.azure.com/score"},
            "systemData": {},
        },
        {
            "id": f"{sub_prefix}/providers/Microsoft.App/containerApps/ca-subnet-a",
            "name": "ca-subnet-a",
            "type": "Microsoft.App/containerApps",
            "subscriptionId": sub_id,
            "location": "eastus2",
            "resourceGroup": rg,
            "identity": {},
            "tags": {"workload": "subnet-a"},
            "properties": {
                "configuration": {
                    "ingress": {"fqdn": "ca-subnet-a.azurecontainerapps.io", "external": True},
                    "vnetConfiguration": {"infrastructureSubnetId": f"{sub_prefix}/providers/Microsoft.Network/virtualNetworks/vnet1/subnets/snet-a"},
                },
                "template": {
                    "containers": [
                        {
                            "image": "img:1",
                            "env": [
                                {"name": "APPLICATIONINSIGHTS_CONNECTION_STRING", "value": "x"},
                                {"name": "AZURE_SEARCH_ENDPOINT", "value": "https://srch-01.search.windows.net"},
                                {"name": "APIM_GATEWAY_URL", "value": "https://apim-mcp-gw.azure-api.net/mcp"},
                            ],
                        }
                    ]
                },
            },
            "systemData": {},
        },
        {
            "id": f"{sub_prefix}/providers/Microsoft.App/containerApps/ca-subnet-b",
            "name": "ca-subnet-b",
            "type": "Microsoft.App/containerApps",
            "subscriptionId": sub_id,
            "location": "eastus2",
            "resourceGroup": rg,
            "identity": {},
            "tags": {"workload": "subnet-b"},
            "properties": {
                "configuration": {
                    "ingress": {"fqdn": "ca-subnet-b.azurecontainerapps.io", "external": True},
                    "vnetConfiguration": {"infrastructureSubnetId": f"{sub_prefix}/providers/Microsoft.Network/virtualNetworks/vnet1/subnets/snet-b"},
                },
                "template": {
                    "containers": [
                        {
                            "image": "img:1",
                            "env": [
                                {"name": "APPLICATIONINSIGHTS_CONNECTION_STRING", "value": "x"},
                            ],
                        }
                    ]
                },
            },
            "systemData": {},
        },
        {
            "id": f"{sub_prefix}/providers/Microsoft.ApiManagement/service/apim-mcp-gw",
            "name": "apim-mcp-gw",
            "type": "Microsoft.ApiManagement/service",
            "subscriptionId": sub_id,
            "location": "eastus2",
            "resourceGroup": rg,
            "properties": {"gatewayUrl": "https://apim-mcp-gw.azure-api.net/mcp"},
            "systemData": {},
        },
        {
            "id": f"{sub_prefix}/providers/Microsoft.Search/searchServices/srch-01",
            "name": "srch-01",
            "type": "Microsoft.Search/searchServices",
            "subscriptionId": sub_id,
            "location": "eastus2",
            "resourceGroup": rg,
            "properties": {"disableLocalAuth": True},
            "systemData": {},
        },
    ]

    class FakeRGClient:
        def __init__(self, _cred):
            pass

        def resources(self, req):
            if "SecurityResources" in req.query:
                return SimpleNamespace(
                    data=[{"id": "sec-ai", "name": "AI", "properties": {"pricingTier": "Standard", "subPlan": "AI"}}],
                    skip_token=None,
                )
            if "AuthorizationResources" in req.query:
                return SimpleNamespace(data=[], skip_token=None)
            return SimpleNamespace(data=rows, skip_token=None)

    monkeypatch.setattr(ConnectorConfig, "build_credential", lambda self: object())
    monkeypatch.setattr(arm_discovery, "ResourceGraphClient", FakeRGClient)
    monkeypatch.setattr(arm_discovery, "CognitiveServicesManagementClient", lambda _c, _s, **_kw: SimpleNamespace())
    monkeypatch.setattr(arm_discovery, "MonitorManagementClient", lambda _c, _s: SimpleNamespace())
    monkeypatch.setattr(
        arm_discovery,
        "AuthorizationManagementClient",
        lambda _c, _s: SimpleNamespace(role_assignments=SimpleNamespace(list_for_scope=lambda _sc: [])),
    )

    arm_data = arm_discovery.discover_control_plane(sample_config)
    assert len(arm_data["ml_endpoints"]) == 1
    assert arm_data["ml_endpoints"][0]["parent_workspace"] == "ws-ml-01"

    # FunctionAppLogs + ApiManagementGatewayLlmLog + AZFWApplicationRule + SrcSubnet
    monkeypatch.setattr(app_log_miner, "LogsQueryClient", lambda _c: object())
    monkeypatch.setattr(app_log_miner, "_collect_monitor_activity_logs", lambda _c, _s, hours=168: {})

    def fake_app_kql(_client, _ws_id, kql, hours=24):
        if "FunctionAppLogs" in kql:
            return [{"TimeGenerated": "2026-12-14T00:00:00Z", "AppName": "func-ai-01", "FunctionName": "run", "ResourceId": "", "Line": "Calling api.groq.com"}]
        if "ApiManagementGatewayLlmLog" in kql:
            return [{"DeploymentName": "gpt-4o", "ModelName": "gpt-4o", "ResourceId": f"{sub_prefix}/providers/microsoft.apimanagement/service/apim-mcp-gw", "Calls": 5, "PromptTokens": 100, "CompletionTokens": 50}]
        return []

    monkeypatch.setattr(app_log_miner, "run_kql", fake_app_kql)
    app_logs = app_log_miner.mine_application_logs(sample_config, ["ws-1"])
    assert "func-ai-01" in app_logs["console_ai_hits"]
    assert app_logs["apim_llm_summary"][0]["Calls"] == 5

    monkeypatch.setattr(network_flow_miner, "LogsQueryClient", lambda _c: object())
    monkeypatch.setattr(network_flow_miner, "_resolve_ai_edge_ips", lambda _h: {"104.18.10.20": ["api.groq.com"]})

    def fake_net_kql(_client, _ws_id, kql):
        if "NTANetAnalytics" in kql:
            return [
                {
                    "LastSeen": "2026-12-14T00:00:00Z",
                    "SrcIP": "10.40.1.5",
                    "SrcSubnet": f"{rg}/vnet1/snet-a",
                    "DestIP": "104.18.10.20",
                    "DestPort": 443,
                    "FlowType": "ExternalPublic",
                    "BytesTx": 500,
                    "BytesRx": 800,
                    "FlowCount": 1,
                }
            ]
        if "AZFWApplicationRule" in kql:
            return [{"TimeGenerated": "2026-12-14T00:00:01Z", "SourceIp": "10.40.1.5", "Fqdn": "api.anthropic.com", "TargetUrl": "https://api.anthropic.com/v1/messages", "Action": "Allow"}]
        return []

    monkeypatch.setattr(network_flow_miner, "run_kql", fake_net_kql)
    net_flows = network_flow_miner.mine_network_flows(sample_config, ["ws-1"], [])
    assert net_flows["nta_flows"][0].src_subnet == f"{rg}/vnet1/snet-a"
    assert net_flows["azfw_flows"][0].tls_sni == "api.anthropic.com"

    workloads = correlate_ai_inventory(arm_data, app_logs, net_flows)
    by_id = {w.id: w for w in workloads}
    assert "ws-ml-01" in by_id
    assert "ws-ml-01/ep-fraud-01" in by_id
    assert by_id["ws-ml-01/ep-fraud-01"].local_auth_enabled is True
    # Only ca-subnet-a gets snet-a NTANetAnalytics flow (not ca-subnet-b!)
    assert len(by_id["ca-subnet-a"].network_flows) == 1
    assert by_id["ca-subnet-b"].network_flows == []

    summary = build_posture_summary(sample_config, sample_identity, workloads, arm_data=arm_data)
    assets = normalize_posture(summary, arm_data=arm_data)
    ca_a = next(a for a in assets if a.name == "ca-subnet-a")
    ca_b = next(a for a in assets if a.name == "ca-subnet-b")
    assert "O07" in ca_a.collected_by
    assert "R12" in ca_a.collected_by
    assert "C06" in ca_a.collected_by
    assert any(m.transport == "apim_gateway" for m in ca_a.mcp_servers)
    assert any(k.kind == "azure_ai_search" for k in ca_a.knowledge_sources)
    assert "O07" not in ca_b.collected_by
    assert ca_b.mcp_servers == []
    assert ca_b.knowledge_sources == []


def test_registry_expansion_constants_and_token_cost_multicloud():
    expected_types = {
        "microsoft.search/searchservices",
        "microsoft.apimanagement/service",
        "microsoft.containerservice/managedclusters",
        "microsoft.containerregistry/registries",
        "microsoft.network/privateendpoints",
    }
    assert expected_types.issubset(set(DISCOVERED_ARM_RESOURCE_TYPES))
    # Defender plans are read from securityresources, not the Resources inventory query.
    assert "microsoft.security/pricings" in DISCOVERED_SECURITY_RESOURCE_TYPES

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
        "R01", "R02", "R03", "R04", "R05", "R08", "R09", "R10", "R12", "R14",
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


def test_arm_discovery_expanded_surfaces_multicloud(monkeypatch, sample_config):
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
            # Defender pricings come from SecurityResources; role assignments from AuthorizationResources.
            is_pricing = [r for r in rows if r["type"] == "Microsoft.Security/pricings"]
            if "SecurityResources" in req.query:
                return SimpleNamespace(data=is_pricing)
            if "AuthorizationResources" in req.query:
                return SimpleNamespace(data=[])
            return SimpleNamespace(data=[r for r in rows if r not in is_pricing])

    class FakeCogClient:
        def __init__(self, _cred, _sub, **_kw):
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
        def __init__(self, _cred, _sub, **_kw):
            self.diagnostic_settings = SimpleNamespace(
                list=lambda rid: (
                    [SimpleNamespace(workspace_id=f"{sub_prefix}/providers/Microsoft.OperationalInsights/workspaces/law-01")]
                    if "foundry-ai-01" in rid
                    else []
                )
            )

    class FakeAuthClient:
        def __init__(self, _cred, _sub, **_kw):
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
    monkeypatch.setattr(arm_discovery, "AzureRestClient", arm_discovery._FunctionRestClient)

    result = arm_discovery.discover_control_plane(sample_config)

    # Role assignments and Defender pricings run as separate Resource Graph queries.
    inventory_queries = [q for q in captured_queries if q.lstrip().startswith("Resources")]
    assert len(inventory_queries) == 1
    assert "systemData" in inventory_queries[0]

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
            "extensions": [],
        }
    ]


def test_app_log_miner_azure_activity_multicloud(monkeypatch, sample_config):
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
        "apim_llm_summary",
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
