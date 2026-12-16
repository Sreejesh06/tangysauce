"""Offline unit tests for APIM AI-gateway policies and the 6 expanded ARM resource types."""

from __future__ import annotations

from types import SimpleNamespace

import collectors.arm_discovery as arm_discovery
from analyzer.benchmark_engine import build_posture_summary, evaluate_workload
from analyzer.correlator import correlate_ai_inventory
from collectors.azure_rest import AzureRestError
from models import DiscoveredWorkload
from normalizer import normalize_posture
from conftest import FAKE_SUBSCRIPTION_ID


def test_parse_apim_policy_xml_is_razor_tolerant_and_never_leaks_secrets():
    raw_xml = """
    <policies>
      <!-- sensitive comment ignored -->
      <inbound>
        <base />
        <set-header name="api-key" exists-action="override">
          <value>super-secret-value-should-never-appear</value>
        </set-header>
        <validate-jwt header-name="Authorization" failed-validation-httpcode="401">
          <openid-config url="@("https://login.microsoftonline.com/" + context.Variables["tid"])" />
        </validate-jwt>
        <azure-openai-token-limit counter-key="@(context.Subscription?.Id ?? "anon")" tokens-per-minute="10000" />
        <llm-content-safety shield-prompt="true" />
        <azure-openai-emit-token-metric namespace="aoai">
          <dimension name="Client" value="@(context.Request.IpAddress)" />
        </azure-openai-emit-token-metric>
        <azure-openai-semantic-cache-lookup score-threshold="0.05" />
        <rate-limit-by-key calls="20" renewal-period="60" counter-key="@(context.Request.IpAddress)" />
        <authentication-managed-identity resource="https://cognitiveservices.azure.com" />
      </inbound>
      <backend><base /></backend>
    </policies>
    """
    parsed = arm_discovery._parse_apim_policy_xml(raw_xml)
    assert parsed["present"] is True
    assert parsed["token_limit_enabled"] is True
    assert parsed["content_safety_enabled"] is True
    assert parsed["emit_token_metric_enabled"] is True
    assert parsed["semantic_cache_enabled"] is True
    assert parsed["rate_limit_enabled"] is True
    assert parsed["jwt_auth_enabled"] is True
    assert parsed["managed_identity_backend_enabled"] is True
    assert "super-secret-value-should-never-appear" not in str(parsed)
    assert "context.Subscription" not in str(parsed)


def test_enrich_apim_gateways_handles_404_and_flags_unprotected_ai_apis(monkeypatch):
    gw_id = f"/subscriptions/{FAKE_SUBSCRIPTION_ID}/resourceGroups/rg-ai/providers/Microsoft.ApiManagement/service/apim-gw"
    gateways = [{"id": gw_id, "name": "apim-gw"}]

    class FakeMonClient:
        class diagnostic_settings:
            @staticmethod
            def list(_rid):
                return []

    def fake_paginated(url, _token, **_kwargs):
        if url.endswith("/apis?api-version=2024-05-01"):
            return [
                {"name": "openai-chat", "properties": {"path": "openai", "displayName": "Azure OpenAI"}},
                {"name": "unprotected-llm", "properties": {"path": "llm", "displayName": "Unprotected LLM"}},
            ]
        if url.endswith("/backends?api-version=2024-05-01"):
            return [{"name": "aoai-be", "properties": {"url": "https://aoai.openai.azure.com/openai", "protocol": "http"}}]
        return []

    def fake_get_json(url, _token, **_kwargs):
        if "/apis/openai-chat/policies/policy" in url:
            return {"properties": {"value": "<policies><inbound><azure-openai-token-limit tokens-per-minute='5000' /></inbound></policies>"}}
        # Both global policy and unprotected-llm API policy return 404 (no policy configured)
        raise AzureRestError("HTTP 404", status_code=404)

    monkeypatch.setattr(arm_discovery, "arm_get_paginated", fake_paginated)
    monkeypatch.setattr(arm_discovery, "arm_get_json", fake_get_json)

    errors: list[dict[str, str]] = []
    telemetry: list[dict[str, object]] = []
    arm_discovery._enrich_apim_gateways(FakeMonClient(), "fake-tok", gateways, errors, telemetry)

    assert errors == []
    gw = gateways[0]
    assert gw["ai_routes_detected"] is True
    assert gw["global_policy"]["present"] is False
    assert gw["ai_gateway_controls"]["token_limit_enabled"] is True
    assert gw["ai_gateway_controls"]["content_safety_enabled"] is False
    assert gw["ai_gateway_controls"]["apis_with_policy_count"] == 1
    assert gw["unprotected_ai_apis"] == ["unprotected-llm"]
    assert any(t["collector"] == "apim_policies" and t["status"] == "ok" and t["row_count"] == 1 for t in telemetry)


def test_r16_apim_ai_policy_gap_and_normalizer_guardrails(sample_config, sample_identity):
    gw_id = f"/subscriptions/{FAKE_SUBSCRIPTION_ID}/resourceGroups/rg-ai/providers/Microsoft.ApiManagement/service/apim-gw"
    unprotected_wl = DiscoveredWorkload(
        id="apim-gw",
        name="apim-gw",
        resource_id=gw_id,
        resource_type="microsoft.apimanagement/service",
        location="eastus2",
        workload_kind="NON_AGENT_LLM_APP",
        is_native_azure_ai=True,
        app_insights_enabled=True,
        service_kind="APIM",
        raw_evidence={
            "arm_account": {
                "id": gw_id,
                "name": "apim-gw",
                "ai_routes_detected": True,
                "unprotected_ai_apis": ["openai"],
                "ai_gateway_controls": {
                    "token_limit_enabled": False,
                    "content_safety_enabled": False,
                    "rate_limit_enabled": True,
                    "jwt_auth_enabled": True,
                    "managed_identity_backend_enabled": True,
                },
            }
        },
    )
    scored_bad = evaluate_workload(unprotected_wl, sample_config)
    assert "R16-APIM-AI-POLICY-GAP" in {f.rule_id for f in scored_bad.findings}

    # Add token-limit protection and verify R16 clears and guardrails propagate to CommonAssetRecord
    protected_wl = unprotected_wl.model_copy(deep=True)
    protected_wl.raw_evidence["arm_account"]["unprotected_ai_apis"] = []
    protected_wl.raw_evidence["arm_account"]["ai_gateway_controls"]["token_limit_enabled"] = True
    scored_ok = evaluate_workload(protected_wl, sample_config)
    assert "R16-APIM-AI-POLICY-GAP" not in {f.rule_id for f in scored_ok.findings}

    summary = build_posture_summary(
        sample_config,
        sample_identity,
        [scored_ok],
        arm_data={"apim_gateways": [protected_wl.raw_evidence["arm_account"]]},
    )
    assets = normalize_posture(summary, arm_data={"apim_gateways": [protected_wl.raw_evidence["arm_account"]]})
    guardrail_names = {g["name"] for g in assets[0].guardrails_attached}
    assert {"apim-gw:llm-token-limit", "apim-gw:rate-limit", "apim-gw:validate-jwt", "apim-gw:authentication-managed-identity"} <= guardrail_names


def test_six_expanded_arm_types_discovery_correlation_and_normalization(
    monkeypatch, sample_config, sample_identity
):
    sub_rg = f"/subscriptions/{FAKE_SUBSCRIPTION_ID}/resourceGroups/rg-aispm-demo"
    rows = [
        {
            "id": f"{sub_rg}/providers/Microsoft.Purview/accounts/purview-ai",
            "name": "purview-ai",
            "type": "microsoft.purview/accounts",
            "location": "eastus2",
            "resourceGroup": "rg-aispm-demo",
            "tags": {"owner": "sec", "agent": "dspm", "repo": "infra"},
            "properties": {
                "publicNetworkAccess": "Disabled",
                "endpoints": {"catalog": "https://purview-ai.purview.azure.com/catalog"},
            },
        },
        {
            "id": f"{sub_rg}/providers/Microsoft.BotService/botServices/bot-support",
            "name": "bot-support",
            "type": "microsoft.botservice/botservices",
            "kind": "azurebot",
            "location": "global",
            "resourceGroup": "rg-aispm-demo",
            "sku": {"name": "F0"},
            "tags": {"owner": "sec", "agent": "bot-support", "repo": "infra"},
            "properties": {
                "endpoint": "https://bot-support.azurewebsites.net/api/messages",
                "msaAppId": "00000000-0000-0000-0000-000000000099",
                "msaAppType": "SingleTenant",
                "disableLocalAuth": True,
                "developerAppInsightsApplicationId": "appinsights-1",
            },
        },
        {
            "id": f"{sub_rg}/providers/Microsoft.Logic/workflows/la-ai-triage",
            "name": "la-ai-triage",
            "type": "microsoft.logic/workflows",
            "location": "eastus2",
            "resourceGroup": "rg-aispm-demo",
            "tags": {"owner": "sec", "agent": "la-ai-triage", "repo": "infra"},
            "properties": {
                "state": "Enabled",
                "accessEndpoint": "https://la-ai-triage.logic.azure.com",
                "definition": {
                    "actions": {
                        "CallOpenAI": {
                            "type": "Http",
                            "inputs": {
                                "uri": "https://aoai-demo.openai.azure.com/openai/deployments/gpt-4.1-mini/chat/completions",
                                "headers": {"api-key": "secret-should-be-skipped"},
                            },
                        }
                    }
                },
                "parameters": {"mcpEndpoint": {"uri": "https://tools.example.internal/mcp"}},
            },
        },
        {
            "id": f"{sub_rg}/providers/Microsoft.Logic/workflows/la-non-ai",
            "name": "la-non-ai",
            "type": "microsoft.logic/workflows",
            "location": "eastus2",
            "resourceGroup": "rg-aispm-demo",
            "tags": {},
            "properties": {"state": "Enabled", "definition": {"actions": {"Ping": {"type": "Http", "inputs": {"uri": "https://example.com/health"}}}}},
        },
        {
            "id": f"{sub_rg}/providers/Microsoft.Databricks/workspaces/dbw-ml",
            "name": "dbw-ml",
            "type": "microsoft.databricks/workspaces",
            "location": "eastus2",
            "resourceGroup": "rg-aispm-demo",
            "sku": {"name": "premium"},
            "tags": {"owner": "ml", "agent": "dbw", "repo": "infra"},
            "properties": {
                "workspaceUrl": "adb-123.azuredatabricks.net",
                "publicNetworkAccess": "Enabled",
                "requiredNsgRules": "NoAzureDatabricksRules",
                "parameters": {"enableNoPublicIp": {"value": True}},
            },
        },
        {
            "id": f"{sub_rg}/providers/Microsoft.Synapse/workspaces/syn-ml",
            "name": "syn-ml",
            "type": "microsoft.synapse/workspaces",
            "location": "eastus2",
            "resourceGroup": "rg-aispm-demo",
            "tags": {"owner": "data", "agent": "syn", "repo": "infra"},
            "properties": {
                "managedVirtualNetwork": "default",
                "publicNetworkAccess": "Disabled",
                "connectivityEndpoints": {"sql": "syn-ml.sql.azuresynapse.net"},
            },
        },
        {
            "id": f"{sub_rg}/providers/Microsoft.ContainerInstance/containerGroups/aci-rag-worker",
            "name": "aci-rag-worker",
            "type": "microsoft.containerinstance/containergroups",
            "location": "eastus2",
            "resourceGroup": "rg-aispm-demo",
            "tags": {},
            "properties": {
                "ipAddress": {"type": "Public", "ip": "203.0.113.10"},
                "containers": [
                    {
                        "name": "worker",
                        "properties": {
                            "image": "acraispmdemo.azurecr.io/langchain-worker:v1",
                            "environmentVariables": [
                                {"name": "AZURE_OPENAI_ENDPOINT", "value": "https://aoai.openai.azure.com"},
                                {"name": "GROQ_API_KEY", "value": "inline-secret"},
                            ],
                        },
                    }
                ],
            },
        },
    ]

    class FakeRGClient:
        def __init__(self, _cred):
            pass

        def resources(self, _req):
            return SimpleNamespace(data=rows, skip_token=None)

    class FakeAuthClient:
        def __init__(self, _cred, _sub, **_kw):
            pass

        class role_assignments:
            @staticmethod
            def list_for_scope(_scope):
                return []

    class FakeMonClient:
        def __init__(self, _cred, _sub, **_kw):
            pass

        class diagnostic_settings:
            @staticmethod
            def list(_rid):
                return []

    class FakeCogClient:
        def __init__(self, _cred, _sub, **_kw):
            pass

    monkeypatch.setattr(arm_discovery, "ResourceGraphClient", FakeRGClient)
    monkeypatch.setattr(arm_discovery, "AuthorizationManagementClient", FakeAuthClient)
    monkeypatch.setattr(arm_discovery, "MonitorManagementClient", FakeMonClient)
    monkeypatch.setattr(arm_discovery, "CognitiveServicesManagementClient", FakeCogClient)
    monkeypatch.setattr(arm_discovery, "AzureRestClient", arm_discovery._FunctionRestClient)
    monkeypatch.setattr(arm_discovery, "get_bearer_token", lambda *_args, **_kwargs: "fake-arm-token")

    def fake_paginated(url, _token, **_kwargs):
        if "/channels?api-version=2022-09-15" in url:
            return [{"name": "bot-support/MsTeamsChannel", "properties": {"channelName": "MsTeamsChannel"}}]
        return []

    monkeypatch.setattr(arm_discovery, "arm_get_paginated", fake_paginated)
    monkeypatch.setattr(arm_discovery, "arm_get_json", lambda *_a, **_kw: {"value": []})
    monkeypatch.setattr(arm_discovery, "arm_post_json", lambda *_a, **_kw: {"value": []})

    arm_data = arm_discovery.discover_control_plane(sample_config)
    assert arm_data["collector_errors"] == []
    assert len(arm_data["purview_accounts"]) == 1
    assert "Purview Data Reader" in arm_data["purview_accounts"][0]["note"]
    assert arm_data["bot_services"][0]["channels"] == ["MsTeamsChannel"]
    assert len(arm_data["logic_apps"]) == 2
    assert arm_data["logic_apps"][0]["references_ai"] is True
    assert arm_data["logic_apps"][1]["references_ai"] is False
    assert arm_data["databricks_workspaces"][0]["enable_no_public_ip"] is True
    assert arm_data["synapse_workspaces"][0]["managed_virtual_network"] == "default"
    assert arm_data["container_instances"][0]["inline_secret_env_names"] == ["GROQ_API_KEY"]
    assert arm_data["container_instances"][0]["ai_env_hints"] == ["AZURE_OPENAI_ENDPOINT", "GROQ_API_KEY"]
    assert any(c["name"] == "aci-rag-worker" for c in arm_data["compute_apps"])

    workloads = correlate_ai_inventory(arm_data, {}, {})
    by_id = {w.id: w for w in workloads}
    assert "bot-support" in by_id and by_id["bot-support"].service_kind == "AzureBot"
    assert "la-ai-triage" in by_id and by_id["la-ai-triage"].service_kind == "LogicApp"
    assert "la-non-ai" not in by_id
    assert "dbw-ml" in by_id and by_id["dbw-ml"].service_kind == "DatabricksWorkspace"
    assert "syn-ml" in by_id and by_id["syn-ml"].service_kind == "SynapseWorkspace"
    assert "aci-rag-worker" in by_id

    scored = [evaluate_workload(w, sample_config) for w in workloads]
    summary = build_posture_summary(sample_config, sample_identity, scored, arm_data=arm_data)
    assert len(summary.data_and_secrets_posture.purview_accounts) == 1
    assert len(summary.data_and_secrets_posture.databricks_workspaces) == 1
    assert len(summary.data_and_secrets_posture.synapse_workspaces) == 1
    assert len(summary.apim_and_acr_posture.bot_services) == 1
    assert len(summary.apim_and_acr_posture.logic_apps) == 2
    assert len(summary.apim_and_acr_posture.container_instances) == 1

    assets = normalize_posture(summary, arm_data=arm_data)
    asset_types = {a.name: a.asset_type for a in assets}
    assert asset_types["bot-support"] == "bot_service"
    assert asset_types["la-ai-triage"] == "workflow_agent"
