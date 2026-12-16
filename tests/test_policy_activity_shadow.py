"""Offline tests for PolicyInsights, Activity Log feed, Cognitive Services breakdown, and tag-based shadow AI."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

from analyzer.benchmark_engine import build_posture_summary  # noqa: E402
from analyzer.correlator import correlate_ai_inventory  # noqa: E402
from collectors import app_log_miner, arm_discovery  # noqa: E402


def test_cognitive_kinds_per_account_metrics_policy_activity_and_tag_shadow(
    monkeypatch, sample_config, sample_identity
):
    sub_id = sample_config.subscription_id
    rg = sample_config.resource_group
    sub_prefix = f"/subscriptions/{sub_id}/resourceGroups/{rg}"
    aoai_id = f"{sub_prefix}/providers/Microsoft.CognitiveServices/accounts/aoai-main"
    lang_id = f"{sub_prefix}/providers/Microsoft.CognitiveServices/accounts/lang-untagged"

    rows = [
        {
            "id": aoai_id,
            "name": "aoai-main",
            "type": "Microsoft.CognitiveServices/accounts",
            "location": "swedencentral",
            "resourceGroup": rg,
            "kind": "OpenAI",
            "tags": {"owner": "sreejesh", "agent": "aoai-core", "repo": "cloud-connector"},
            "properties": {"endpoint": "https://aoai-main.openai.azure.com/", "disableLocalAuth": True},
        },
        {
            "id": lang_id,
            "name": "lang-untagged",
            "type": "Microsoft.CognitiveServices/accounts",
            "location": "swedencentral",
            "resourceGroup": rg,
            "kind": "TextAnalytics",
            "tags": {},
            "properties": {"endpoint": "https://lang-untagged.cognitiveservices.azure.com/", "disableLocalAuth": False},
        },
    ]

    class FakeCred:
        def get_token(self, _scope: str):
            return SimpleNamespace(token="arm-token")

    class FakeRGClient:
        def __init__(self, _cred):
            pass

        def resources(self, _req):
            return SimpleNamespace(data=rows)

    class FakeCogClient:
        def __init__(self, _cred, _sub, **_kw):
            self.deployments = SimpleNamespace(
                list=lambda _rg, name: [
                    SimpleNamespace(
                        name="gpt41mini",
                        properties=SimpleNamespace(
                            model=SimpleNamespace(name="gpt-4.1-mini", version="2025-04-14"),
                            rai_policy_name="Microsoft.DefaultV2",
                        ),
                        sku=SimpleNamespace(name="GlobalStandard", capacity=10),
                    )
                ]
                if name == "aoai-main"
                else []
            )
            self.rai_policies = SimpleNamespace(list=lambda _rg, _n: [])

    class FakeMonClient:
        def __init__(self, _cred, _sub, **_kw):
            self.diagnostic_settings = SimpleNamespace(
                list=lambda rid: [SimpleNamespace(workspace_id="ws-1")] if "aoai-main" in rid else []
            )

    class FakeAuthClient:
        def __init__(self, _cred, _sub, **_kw):
            self.role_assignments = SimpleNamespace(list_for_scope=lambda _s: [])
            self.role_definitions = SimpleNamespace()

    def fake_get_paginated(url, _tok, **_kw):
        if "/providers/Microsoft.Insights/diagnosticSettings?" in url:
            # Diagnostic settings are read over REST; only aoai-main has a setting.
            return [{"properties": {"workspaceId": "ws-1"}}] if "/accounts/aoai-main/" in url else []
        if "eventtypes/management/values" in url:
            return [
                {
                    "eventDataId": "ev-1",
                    "eventTimestamp": "2026-12-15T12:00:00Z",
                    "caller": "reader@example.com",
                    "operationName": {"value": "Microsoft.CognitiveServices/accounts/write"},
                    "status": {"value": "Succeeded"},
                    "resourceId": lang_id,
                    "resourceProviderName": {"value": "Microsoft.CognitiveServices"},
                    "category": {"value": "Administrative"},
                },
                {
                    "eventDataId": "ev-2",
                    "eventTimestamp": "2026-12-15T12:01:00Z",
                    "caller": "reader@example.com",
                    "operationName": {"value": "Microsoft.Authorization/roleAssignments/write"},
                    "status": {"value": "Succeeded"},
                    "resourceId": f"{aoai_id}/providers/Microsoft.Authorization/roleAssignments/ba31eeb2-5470-4739-b78a-e1d7068799a0",
                    "resourceProviderName": {"value": "Microsoft.Authorization"},
                    "category": {"value": "Administrative"},
                },
                {
                    "eventDataId": "ev-3",
                    "eventTimestamp": "2026-12-15T12:02:00Z",
                    "caller": "reader@example.com",
                    "operationName": {"value": "Microsoft.Authorization/roleAssignments/write"},
                    "status": {"value": "Succeeded"},
                    "resourceId": f"{aoai_id}/providers/Microsoft.Authorization/roleAssignments/dfce8889-3c49-474b-ba35-916268f97222",
                    "resourceProviderName": {"value": "Microsoft.Authorization"},
                    "category": {"value": "Administrative"},
                },
            ]
        return []

    def fake_post_json(url, _tok, **_kw):
        if "policyStates/latest/queryResults" in url:
            return {
                "value": [
                    {
                        "resourceId": lang_id,
                        "resourceType": "Microsoft.CognitiveServices/accounts",
                        "policyDefinitionName": "require-private-endpoints",
                        "policyAssignmentName": "ai-gov-audit",
                        "complianceState": "NonCompliant",
                        "policyDefinitionAction": "Audit",
                        "timestamp": "2026-12-15T11:30:00Z",
                    },
                    {
                        "resourceId": aoai_id,
                        "resourceType": "Microsoft.CognitiveServices/accounts",
                        "policyDefinitionName": "require-managed-identity",
                        "policyAssignmentName": "ai-gov-audit",
                        "complianceState": "Compliant",
                        "policyDefinitionAction": "Audit",
                        "timestamp": "2026-12-15T11:30:00Z",
                    },
                ]
            }
        return {"value": []}

    monkeypatch.setattr(sample_config.__class__, "build_credential", lambda self: FakeCred())
    monkeypatch.setattr(arm_discovery, "ResourceGraphClient", FakeRGClient)
    monkeypatch.setattr(arm_discovery, "CognitiveServicesManagementClient", FakeCogClient)
    monkeypatch.setattr(arm_discovery, "AzureRestClient", arm_discovery._FunctionRestClient)
    monkeypatch.setattr(arm_discovery, "MonitorManagementClient", FakeMonClient)
    monkeypatch.setattr(arm_discovery, "AuthorizationManagementClient", FakeAuthClient)
    monkeypatch.setattr(arm_discovery, "arm_get_paginated", fake_get_paginated)
    monkeypatch.setattr(arm_discovery, "arm_post_json", fake_post_json)

    arm_data = arm_discovery.discover_control_plane(sample_config)

    # Also test per-resource AzureMetrics & AzureDiagnostics caller identity attribution
    monkeypatch.setattr(app_log_miner, "LogsQueryClient", lambda _c: object())

    def fake_run_kql(_client, _ws_id, kql, hours=24):
        if "AzureDiagnostics" in kql:
            return [
                {
                    "OperationName": "ChatCompletions_Create",
                    "Category": "RequestResponse",
                    "_ResourceId": aoai_id,
                    "CallerIp": "10.40.0.10",
                    "Identity": "mi-hr-chat",
                    "Calls": 7,
                    "Errors": 0,
                }
            ]
        if "AzureMetrics" in kql:
            return [
                {"MetricName": "ProcessedPromptTokens", "ResourceId": aoai_id.lower(), "Total": 900},
                {"MetricName": "GeneratedTokens", "ResourceId": aoai_id.lower(), "Total": 300},
            ]
        return []

    monkeypatch.setattr(app_log_miner, "run_kql", fake_run_kql)
    app_logs = app_log_miner.mine_application_logs(sample_config, ["ws-1"])

    workloads = correlate_ai_inventory(arm_data, app_logs, {})
    summary = build_posture_summary(
        sample_config, sample_identity, workloads, arm_data=arm_data, app_logs=app_logs
    )

    by_id = {w.id: w for w in summary.workloads}
    aoai = by_id["aoai-main"]
    lang = by_id["lang-untagged"]

    # Language service must NOT get fabricated gpt-4.1-mini or azure.ai.openai
    assert lang.service_kind == "TextAnalytics"
    assert lang.service_category == "language"
    assert lang.providers == ["azure.ai.language"]
    assert lang.models == ["language-service"]
    assert lang.tokens_in_24h == 0
    assert aoai.tokens_in_24h == 900
    assert aoai.tokens_out_24h == 300

    # Untagged shadow AI + no diagnostics + policy non-compliant rules fire on lang-untagged
    lang_rules = {f.rule_id for f in lang.findings}
    assert {
        "R11-NO-DIAGNOSTIC-LOGS",
        "R12-UNTAGGED-SHADOW-AI",
        "R13-AZURE-POLICY-NONCOMPLIANT",
    }.issubset(lang_rules)
    assert "lang-untagged" in summary.tag_governance.shadow_tagged_workloads
    assert summary.tag_governance.compliant_count == 1
    assert summary.tag_governance.untagged_or_incomplete_count == 1
    assert summary.tag_governance.fully_untagged_count == 1
    tag_by_id = {d["workload_id"]: d for d in summary.tag_governance.details}
    assert tag_by_id["aoai-main"]["tag_status"] == "compliant"
    assert tag_by_id["lang-untagged"]["tag_status"] == "untagged_shadow"
    assert summary.policy_compliance.status == "available"
    assert summary.policy_compliance.non_compliant_count == 1
    assert summary.cognitive_services_posture.by_kind == {"OpenAI": 1, "TextAnalytics": 1}
    assert summary.cognitive_services_posture.accounts_without_diagnostics == ["lang-untagged"]
    assert any(u["caller"] == "mi-hr-chat" for u in summary.cognitive_services_posture.usage_by_identity)
    role_rows = [
        u for u in summary.cognitive_services_posture.usage_by_identity
        if u["operation"] == "Microsoft.Authorization/roleAssignments/write"
    ]
    assert len(role_rows) == 1
    assert role_rows[0]["account_name"] == "aoai-main"
    assert role_rows[0]["call_count"] == 2
    assert summary.activity_feed_source == "arm_activity_log"
    assert summary.activity_feed[0]["caller"] == "reader@example.com"
