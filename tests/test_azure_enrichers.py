"""Offline tests for the ported ARM REST enrichers (httpx MockTransport, no network)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import unquote

import httpx
import pytest

from collectors import azure_enrichers as enr
from collectors.azure_rest import AzureRestClient

SUB_A, SUB_B = "sub-a", "sub-b"
RG = f"/subscriptions/{SUB_A}/resourceGroups/rg"


def _ctx(handler: Callable[[httpx.Request], httpx.Response], subs: list[str] | None = None) -> enr.EnrichContext:
    rest = AzureRestClient("tok", transport=httpx.MockTransport(handler), sleep=lambda _s: None)
    return enr.EnrichContext(rest=rest, cred=None, subscription_ids=subs or [SUB_A, SUB_B], max_workers=4)


@pytest.fixture(autouse=True)
def _clear_cost_cache():
    enr._COST_CACHE.clear()
    yield
    enr._COST_CACHE.clear()


def test_activity_log_queries_every_subscription_with_bounded_window_and_select():
    seen: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        url = unquote(str(req.url))
        seen.append(url)
        sub = SUB_A if f"/subscriptions/{SUB_A}/" in url else SUB_B
        return httpx.Response(200, json={"value": [
            {"eventTimestamp": f"2026-12-1{1 if sub == SUB_A else 2}T00:00:00Z", "caller": "u@x.com",
             "operationName": {"value": "Microsoft.Network/networkSecurityGroups/securityRules/write"},
             "resourceProviderName": {"value": "Microsoft.Network"}, "resourceId": f"/subscriptions/{sub}/x/nsg"},
            {"eventTimestamp": "2026-12-10T00:00:00Z", "resourceProviderName": {"value": "Microsoft.Sql"}},
        ]})

    ctx = _ctx(handler)
    events = enr.collect_arm_activity_log(ctx, now=datetime(2026, 12, 16, tzinfo=timezone.utc))
    assert len(seen) == 2 and {SUB_A, SUB_B} == {e["subscription_id"] for e in events}
    for url in seen:
        assert "eventTimestamp ge '2026-12-09T00:00:00Z' and eventTimestamp le '2026-12-16T00:00:00Z'" in url
        assert "$select=eventTimestamp,caller" in url
    assert all(e["resource_provider"] == "MICROSOFT.NETWORK" for e in events)  # Sql filtered out
    assert [e["timestamp"][:10] for e in events] == ["2026-12-12", "2026-12-11"]  # newest first
    assert len(enr.extract_network_change_events(events)) == 2
    assert [t["collector"] for t in ctx.telemetry] == ["arm_activity_log", "arm_activity_log"]


def test_policy_compliance_pages_and_aggregates_across_subscriptions():
    def handler(req: httpx.Request) -> httpx.Response:
        assert req.method == "POST"
        if "page2" in str(req.url):
            return httpx.Response(200, json={"value": [{"resourceId": f"{RG}/r2", "complianceState": "Compliant"}]})
        if f"/subscriptions/{SUB_B}/" in str(req.url):
            return httpx.Response(403, json={"error": {"code": "AuthorizationFailed"}})
        return httpx.Response(200, json={
            "value": [{"resourceId": f"{RG}/r1", "complianceState": "NonCompliant"},
                      {"resourceId": f"{RG}/r1", "complianceState": "Compliant"}],
            "@odata.nextLink": "https://management.azure.com/q?page2=1",
        })

    ctx = _ctx(handler)
    pol = enr.collect_policy_compliance(ctx)
    assert pol["status"] == "available"
    assert (pol["compliant_count"], pol["non_compliant_count"]) == (2, 1)
    by_rid = enr.policy_state_by_resource(pol)
    assert by_rid[f"{RG}/r1".lower()] == "NonCompliant"  # worst state wins
    assert ctx.errors and ctx.errors[0]["resource_id"] == SUB_B


def test_cost_429_is_degraded_and_worst_status_wins_across_subscriptions():
    def handler(req: httpx.Request) -> httpx.Response:
        if f"/subscriptions/{SUB_B}/" in str(req.url):
            return httpx.Response(429, headers={"x-ms-ratelimit-microsoft.costmanagement-qpu-retry-after": "60"})
        body = json.loads(req.content)
        assert body["type"] == "ActualCost"
        return httpx.Response(200, json={"properties": {
            "columns": [{"name": "Cost"}, {"name": "ServiceName"}, {"name": "ResourceGroupName"}, {"name": "Currency"}],
            "rows": [[3.0, "Azure OpenAI", "rg", "USD"], [1.0, "Storage", "rg", "USD"]],
        }})

    ctx = _ctx(handler)
    cost = enr.collect_cost_management(ctx, now=datetime(2026, 12, 16, tzinfo=timezone.utc))
    assert cost["status"] == "degraded" and cost["reason"] == "rate_limited_429"
    assert cost["retry_after_seconds"] == 60.0
    assert cost["total_ai_spend_30d"] == 3.0 and cost["total_subscription_spend_30d"] == 4.0
    assert cost["by_subscription"] == {SUB_A: "collected", SUB_B: "degraded"}
    assert any(t["collector"] == "cost_management" and t["status"] == "degraded" for t in ctx.telemetry)

    arm = {"cost_management": cost}
    enr.apply_cost_metric_fallback(arm, {"aoai_metrics": {"estimated_cost": 0.0133, "window_hours": 24,
                                                          "by_resource": {"r": {"estimated_cost": 0.0133}}}})
    assert arm["cost_management"]["fallback_estimated_ai_spend"] == 0.0133


def test_cost_403_is_rbac_required_not_error():
    ctx = _ctx(lambda _r: httpx.Response(403, json={"error": {"code": "AuthorizationFailed"}}), subs=[SUB_A])
    assert enr.collect_cost_management(ctx)["status"] == "rbac_required"
    assert ctx.errors == []


def test_diagnostic_settings_batched_and_workspace_ids_extracted():
    law = f"{RG}/providers/Microsoft.OperationalInsights/workspaces/law"

    def handler(req: httpx.Request) -> httpx.Response:
        if "/acct-on/" in str(req.url):
            return httpx.Response(200, json={"value": [{"properties": {"workspaceId": law}}]})
        if "/missing/" in str(req.url):
            return httpx.Response(404)
        return httpx.Response(200, json={"value": []})

    resources = [{"id": f"{RG}/acct-on/x"}, {"id": f"{RG}/acct-off/x"}, {"id": f"{RG}/missing/x"}]
    ctx = _ctx(handler)
    enr.enrich_diagnostic_settings(ctx, resources)
    assert [r["diagnostic_settings_enabled"] for r in resources] == [True, False, False]
    assert resources[0]["diagnostic_workspace_ids"] == [law]
    assert ctx.errors == []  # 404 = not present, not an error


def test_apim_detects_ai_routes_without_false_positive_on_words_containing_ai():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/apis"):
            return httpx.Response(200, json={"value": [
                {"name": "maintenance", "properties": {"displayName": "Maintenance", "path": "maint"}},
            ]})
        if req.url.path.endswith("/backends"):
            return httpx.Response(200, json={"value": []})
        return httpx.Response(200, json={"value": []})

    gw = {"id": f"{RG}/providers/Microsoft.ApiManagement/service/apim"}
    enr.enrich_apim_gateways(_ctx(handler), [gw], [])
    assert gw["ai_routes_detected"] is False  # "Maintenance" contains "ai" but is not an AI API

    def handler2(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/backends"):
            return httpx.Response(200, json={"value": [{"name": "b", "properties": {"url": "https://x.openai.azure.com/openai"}}]})
        return httpx.Response(200, json={"value": [{"name": "chat", "properties": {"displayName": "Azure OpenAI chat", "path": "openai"}}]})

    gw2 = {"id": gw["id"]}
    enr.enrich_apim_gateways(_ctx(handler2), [gw2], [])
    assert gw2["ai_routes_detected"] and gw2["apis"][0]["is_ai_api"] and gw2["backends"][0]["is_ai_backend"]


def test_web_sites_runtime_functions_and_easy_auth():
    def handler(req: httpx.Request) -> httpx.Response:
        p = req.url.path
        if p.endswith("/config/web"):
            return httpx.Response(200, json={"properties": {"linuxFxVersion": "PYTHON|3.12"}})
        if p.endswith("/functions"):
            return httpx.Response(200, json={"value": [{"name": "fa/summarize"}, {"name": "fa/health"}]})
        if p.endswith("/authsettingsV2"):
            return httpx.Response(200, json={"properties": {"platform": {"enabled": True},
                                                            "globalValidation": {"unauthenticatedClientAction": "Return401"}}})
        raise AssertionError(p)

    app = {"id": f"{RG}/providers/Microsoft.Web/sites/fa", "type": "microsoft.web/sites", "is_function_app": True, "container_images": []}
    enr.enrich_web_sites(_ctx(handler), [app])
    assert app["runtime_stack"] == "PYTHON|3.12" and app["function_names"] == ["summarize", "health"]
    assert app["easy_auth_enabled"] is True and app["easy_auth_unauthenticated_action"] == "Return401"
    assert app["appsettings_blocked_for_reader"] is True


def test_foundry_agents_are_opt_in(monkeypatch):
    calls: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(req.url.path)
        return httpx.Response(200, json={"value": [{"id": f"{RG}/providers/Microsoft.CognitiveServices/accounts/f/projects/p",
                                                    "name": "f/p", "properties": {"endpoints": {"AI Foundry API": "https://f.services.ai.azure.com/api/projects/p"}}}]})

    monkeypatch.delenv("CONNECTOR_ENABLE_FOUNDRY_DATAPLANE", raising=False)
    projects: list[dict[str, Any]] = []
    acct = {"id": f"{RG}/providers/Microsoft.CognitiveServices/accounts/f", "name": "f", "kind": "AIServices"}
    ctx = _ctx(handler)
    agents = enr.enrich_foundry_projects_and_agents(ctx, [acct], projects)
    assert agents == [] and len(projects) == 1
    assert projects[0]["name"] == "p" and projects[0]["endpoint"].endswith("/api/projects/p")
    assert projects[0]["agent_discovery_status"] == "disabled_by_default"
    assert not any("/agents" in c for c in calls)


def test_foundry_agents_403_is_rbac_required_not_error(monkeypatch):
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/agents"):
            return httpx.Response(403, json={"error": {"code": "PermissionDenied"}})
        return httpx.Response(200, json={"value": [{"id": f"{RG}/providers/Microsoft.CognitiveServices/accounts/f/projects/p",
                                                    "name": "f/p", "properties": {"endpoints": {"AI Foundry API": "https://f.services.ai.azure.com/api/projects/p"}}}]})

    monkeypatch.setenv("CONNECTOR_ENABLE_FOUNDRY_DATAPLANE", "1")
    monkeypatch.setattr(enr, "get_bearer_token", lambda _c, _s: "dp-tok")
    real_client = enr.AzureRestClient
    monkeypatch.setattr(enr, "AzureRestClient", lambda tok: real_client(tok, transport=httpx.MockTransport(handler), sleep=lambda _s: None))
    projects: list[dict[str, Any]] = []
    acct = {"id": f"{RG}/providers/Microsoft.CognitiveServices/accounts/f", "name": "f", "kind": "AIServices"}
    ctx = _ctx(handler)
    assert enr.enrich_foundry_projects_and_agents(ctx, [acct], projects) == []
    assert projects[0]["agent_discovery_status"] == "rbac_required"
    assert "Azure AI User" in projects[0]["agent_discovery_note"]
    assert ctx.errors == []


def test_aml_endpoints_deployments_data_collection_and_job_sample():
    def handler(req: httpx.Request) -> httpx.Response:
        p = req.url.path
        if p.endswith("/onlineEndpoints"):
            return httpx.Response(200, json={"value": [{"id": f"{RG}/ws/onlineEndpoints/ep1", "name": "ep1", "properties": {"authMode": "Key"}}]})
        if p.endswith("/ep1/deployments"):
            return httpx.Response(200, json={"value": [{"name": "blue", "properties": {"dataCollector": {"collections": {"model_inputs": {}}}}}]})
        if p.endswith("/jobs"):
            assert req.url.params.get("$top") == "25"
            return httpx.Response(200, json={"value": [{"name": f"j{i}"} for i in range(30)], "nextLink": "https://never-followed"})
        return httpx.Response(200, json={"value": []})

    ws = {"id": f"{RG}/ws", "name": "ws"}
    out = enr.enrich_aml_workspaces(_ctx(handler), [ws])
    ep = out["online_endpoints"][0]
    assert ep["auth_mode"] == "Key" and ep["data_collection_enabled"] is True
    assert ep["deployments"][0]["collections"] == ["model_inputs"]
    assert len(out["jobs"]) == 25


def test_no_token_means_skipped_not_crash():
    ctx = enr.EnrichContext(rest=None, cred=None, subscription_ids=[SUB_A])
    assert enr.collect_arm_activity_log(ctx) == []
    assert enr.collect_policy_compliance(ctx)["status"] == "not_queried"
    assert enr.collect_cost_management(ctx)["status"] == "not_queried"
    res = [{"id": "x"}]
    enr.enrich_diagnostic_settings(ctx, res)
    assert res[0]["diagnostic_settings_enabled"] is False
