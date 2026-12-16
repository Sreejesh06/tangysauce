"""Offline tests for the opt-in Microsoft Purview DSPM for AI collector (`connector/collectors/purview_ai.py`)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import unquote

import httpx
import pytest

from analyzer.benchmark_engine import build_posture_summary
from analyzer.correlator import correlate_ai_inventory
from analyzer.observability import (
    SIGNAL_LABELS,
    ai_interaction_audit_signal,
    cloud_components,
    cloud_observability,
)
from collectors import purview_ai as pv
from collectors.azure_rest import GRAPH_SCOPE, AzureRestClient
from config import ConnectorConfig, is_purview_ai_enabled
from models import DiscoveredWorkload, IdentityVerification
from normalizer import build_capabilities_report, build_passports, normalize_posture
import registry

GRAPH = "https://graph.microsoft.com"
FIXED_NOW = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)


class _Cred:
    def __init__(self, *, allow_graph: bool = True, allow_purview: bool = True) -> None:
        self.scopes: list[str] = []
        self.allow_graph = allow_graph
        self.allow_purview = allow_purview

    def get_token(self, scope: str) -> Any:
        self.scopes.append(scope)
        if scope == GRAPH_SCOPE and not self.allow_graph:
            raise RuntimeError("graph token denied")
        if scope == pv.PURVIEW_DATAPLANE_SCOPE and not self.allow_purview:
            raise RuntimeError("purview token denied")
        return type("T", (), {"token": f"tok-for-{scope}"})()


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(pv.ENV_PURVIEW_AI, raising=False)


def _no_network(_req: httpx.Request) -> httpx.Response:  # pragma: no cover - must never run
    raise AssertionError("no HTTP call expected")


def _client(handler: Callable[[httpx.Request], httpx.Response], token: str = "graph-tok") -> AzureRestClient:
    return AzureRestClient(token, transport=httpx.MockTransport(handler), sleep=lambda _s: None)


def _sample_identity() -> IdentityVerification:
    return IdentityVerification(
        client_id="sp-reader",
        principal_object_id="obj-reader",
        subscription_id="sub-1",
        is_least_privilege_reader=True,
        actions=["*/read"],
        data_actions=[],
    )


def _sample_cfg() -> ConnectorConfig:
    return ConnectorConfig(
        tenant_id="tenant-1",
        client_id="sp-reader",
        client_secret="not-used",
        subscription_id="sub-1",
        resource_group="rg-ai",
        location="swedencentral",
    )


# ---------------------------------------------------------------------------
# 1. Opt-in flag disabled by default (zero HTTP & token calls)
# ---------------------------------------------------------------------------

def test_disabled_by_default_makes_zero_calls_and_reports_unavailable_surfaces() -> None:
    cred = _Cred()
    tel: list[dict[str, Any]] = []
    res = pv.collect_purview_ai_posture(
        cred,
        "tenant-1",
        purview_accounts=[{"name": "pv-acct"}],
        telemetry_out=tel,
        client=_client(_no_network),
        purview_client=_client(_no_network, token="pv-tok"),
    )

    assert is_purview_ai_enabled() is False
    assert cred.scopes == []
    assert res["status"] == "disabled_by_default"
    assert res["env_var"] == "CONNECTOR_ENABLE_PURVIEW_AI"
    assert res["audit_query"]["status"] == "disabled_by_default"
    assert res["apps"] == []
    assert len(tel) == 1
    assert tel[0]["collector"] == "purview_ai_audit"
    assert tel[0]["status"] == "skipped"
    assert "disabled_by_default" in tel[0]["note"]

    unavail_ids = {s["surface"] for s in res["unavailable_surfaces"]}
    assert {
        "dspm_for_ai_dashboard",
        "dspm_for_ai_recommendations",
        "dspm_for_ai_policies",
        "dlp_policy_inventory",
        "insider_risk_policies",
    } <= unavail_ids
    assert all(s["status"] == "unavailable_api" for s in res["unavailable_surfaces"])
    assert all("not available via api" in s["reason"].lower() for s in res["unavailable_surfaces"])


@pytest.mark.parametrize("raw", ["", "0", "false", "no", "off"])
def test_non_truthy_flag_values_stay_disabled(monkeypatch: pytest.MonkeyPatch, raw: str) -> None:
    monkeypatch.setenv(pv.ENV_PURVIEW_AI, raw)
    assert is_purview_ai_enabled() is False


# ---------------------------------------------------------------------------
# 2. Async AuditLogsQuery lifecycle, paging, aggregation, label resolution,
#    strict allowlisting (never stores message/prompt text), alerts_v2 & Data Map
# ---------------------------------------------------------------------------

def test_full_happy_path_lifecycle_paging_aggregation_alerts_datamap_and_redaction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(pv.ENV_PURVIEW_AI, "1")
    poll_states = iter(["notStarted", "running", "succeeded"])
    sleep_delays: list[float] = []
    seen_requests: list[tuple[str, str]] = []
    posted_body: dict[str, Any] = {}

    secret_sentinels = [
        "SUPER_SECRET_USER_PROMPT_TEXT",
        "CONFIDENTIAL_MODEL_RESPONSE_BODY",
        "PRIVATE_MESSAGE_CONTENT_XYZ",
        "RAW_TEXT_FIELD_DO_NOT_STORE",
        "https://contoso.sharepoint.com/sites/board/secret-merger.docx",
        "secret-merger.docx",
        "DLP_ALERT_BODY_SNIPPET_PRIVATE",
        "DataSourceSecretConnectionString=Password123!",
    ]

    def handler(req: httpx.Request) -> httpx.Response:
        url = unquote(str(req.url))
        seen_requests.append((req.method, url))

        if req.method == "POST" and url == f"{GRAPH}/v1.0/security/auditLog/queries":
            posted_body.update(json.loads(req.content.decode("utf-8")))
            return httpx.Response(201, json={"id": "q-123", "status": "notStarted"})

        if req.method == "GET" and url == f"{GRAPH}/v1.0/security/auditLog/queries/q-123":
            return httpx.Response(200, json={"id": "q-123", "status": next(poll_states)})

        if req.method == "GET" and url == f"{GRAPH}/v1.0/security/auditLog/queries/q-123/records":
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "rec-1",
                            "operation": "CopilotInteraction",
                            "auditData": {
                                "AgentId": "copilot-agent-42",
                                "AgentName": "Finance Policy Copilot",
                                "CopilotEventData": {
                                    "AppHost": "Teams",
                                    "AppIdentity": "copilot-studio-app",
                                    "AISystemPlugin": [
                                        {"Id": "BingWebSearch", "Name": "Bing Web Search"},
                                        {"Id": "SharePointPlugin", "Name": "SharePoint Grounding"},
                                    ],
                                    "AccessedResources": [
                                        {
                                            "SensitivityLabelId": "lbl-high-conf",
                                            "Type": "docx",
                                            "XPIADetected": True,
                                            "Name": secret_sentinels[5],
                                            "SiteUrl": secret_sentinels[4],
                                        },
                                        {
                                            "SensitivityLabelId": "lbl-internal",
                                            "Type": "pdf",
                                            "XPIADetected": False,
                                        },
                                    ],
                                    "Messages": [
                                        {
                                            "Id": "m1",
                                            "JailbreakDetected": True,
                                            "Prompt": secret_sentinels[0],
                                            "Body": secret_sentinels[1],
                                            "Content": secret_sentinels[2],
                                            "Text": secret_sentinels[3],
                                        },
                                        {
                                            "Id": "m2",
                                            "JailbreakDetected": False,
                                            "Response": secret_sentinels[1],
                                        },
                                    ],
                                },
                            },
                        },
                    ],
                    "@odata.nextLink": f"{GRAPH}/v1.0/security/auditLog/queries/q-123/records?$skiptoken=p2",
                },
            )

        if req.method == "GET" and "$skiptoken=p2" in url:
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "rec-2",
                            "operation": "CopilotInteraction",
                            "auditData": {
                                "AgentId": "copilot-agent-42",
                                "AgentName": "Finance Policy Copilot",
                                "CopilotEventData": {
                                    "AppHost": "Word",
                                    "AppIdentity": "copilot-studio-app",
                                    "AccessedResources": [
                                        {"SensitivityLabelId": "lbl-high-conf", "Type": "xlsx", "XPIADetected": False}
                                    ],
                                    "Messages": [{"JailbreakDetected": False, "Text": secret_sentinels[3]}],
                                },
                            },
                        },
                        {
                            "id": "rec-3",
                            "operation": "ConnectedAIAppInteraction",
                            "auditData": {
                                "CopilotEventData": {
                                    "AppHost": "FoundryApp",
                                    "AppIdentity": "aoai-app-guid-99",
                                    "AISystemPlugin": [{"Id": "VectorSearch", "Name": "Azure AI Search"}],
                                    "AccessedResources": [
                                        {"SensitivityLabelId": "lbl-unknown-guid", "Type": "json", "XPIADetected": True}
                                    ],
                                    "Messages": [{"JailbreakDetected": True, "Prompt": secret_sentinels[0]}],
                                }
                            },
                        },
                    ]
                },
            )

        if req.method == "GET" and url == f"{GRAPH}/beta/security/informationProtection/sensitivityLabels":
            return httpx.Response(
                200,
                json={
                    "value": [
                        {"id": "lbl-high-conf", "name": "Highly Confidential", "description": "desc"},
                        {"id": "lbl-internal", "displayName": "Internal Only"},
                    ]
                },
            )

        if req.method == "GET" and url.startswith(f"{GRAPH}/v1.0/security/alerts_v2"):
            assert "serviceSource eq 'dataLossPrevention' or serviceSource eq 'microsoftInsiderRiskManagement'" in url
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "al-1",
                            "title": "DLP rule matched on Copilot prompt",
                            "serviceSource": "dataLossPrevention",
                            "detectionSource": "microsoftDataLossPrevention",
                            "category": "DataLossPrevention",
                            "severity": "high",
                            "status": "new",
                            "createdDateTime": "2026-12-16T10:00:00Z",
                            "description": secret_sentinels[6],
                            "evidence": [{"fileName": secret_sentinels[5]}],
                        },
                        {
                            "id": "al-2",
                            "title": "Risky AI usage sequence",
                            "serviceSource": "microsoftInsiderRiskManagement",
                            "detectionSource": "microsoftInsiderRiskManagement",
                            "category": "InsiderRisk",
                            "severity": "medium",
                            "status": "inProgress",
                            "createdDateTime": "2026-12-16T11:00:00Z",
                        },
                    ]
                },
            )

        if req.method == "GET" and url == "https://pv-ok.purview.azure.com/scan/datasources?api-version=2023-09-01":
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "name": "AzureBlob-AI-Training",
                            "kind": "AzureStorage",
                            "properties": {
                                "endpoint": "https://sttraining.blob.core.windows.net/",
                                "resourceGroup": "rg-ai",
                                "subscriptionId": "sub-1",
                                "location": "swedencentral",
                                "collection": {"referenceName": "ai-governance"},
                                "connectionString": secret_sentinels[7],
                            },
                        }
                    ]
                },
            )

        if req.method == "GET" and url == "https://pv-denied.purview.azure.com/scan/datasources?api-version=2023-09-01":
            return httpx.Response(403, json={"error": {"code": "Forbidden"}})

        raise AssertionError(f"Unexpected request: {req.method} {url}")

    cred = _Cred()
    tel: list[dict[str, Any]] = []
    errs: list[dict[str, str]] = []
    res = pv.collect_purview_ai_posture(
        cred,
        "tenant-1",
        purview_accounts=[
            {"name": "pv-ok", "endpoints": {"scan": "https://pv-ok.purview.azure.com/scan"}},
            {"name": "pv-denied"},
        ],
        telemetry_out=tel,
        transport=httpx.MockTransport(handler),
        collector_errors=errs,
        sleep=sleep_delays.append,
        now_fn=lambda: FIXED_NOW,
    )

    assert GRAPH_SCOPE in cred.scopes
    assert pv.PURVIEW_DATAPLANE_SCOPE in cred.scopes
    assert posted_body["filterStartDateTime"] == "2026-12-15T12:00:00Z"
    assert posted_body["filterEndDateTime"] == "2026-12-16T12:00:00Z"
    assert posted_body["operationFilters"] == [
        "CopilotInteraction",
        "AIAppInteraction",
        "ConnectedAIAppInteraction",
    ]
    assert len(sleep_delays) == 2  # slept after notStarted and running, stopped on succeeded
    assert res["status"] == "collected"
    assert res["audit_query"]["status"] == "collected"
    assert res["audit_query"]["polls"] == 3
    assert res["audit_query"]["pages"] == 2
    assert res["audit_query"]["record_count"] == 3

    by_key = {a["app_key"]: a for a in res["apps"]}
    agent = by_key["copilot-agent-42"]
    assert agent["interaction_count"] == 2
    assert agent["agent_name"] == "Finance Policy Copilot"
    assert agent["app_hosts"] == ["Teams", "Word"]
    assert agent["sensitive_label_hits"] == 3
    assert agent["jailbreak_count"] == 1
    assert agent["xpia_count"] == 1
    assert agent["web_grounding"] is True
    assert agent["accessed_resource_types"] == ["docx", "pdf", "xlsx"]
    lbl_by_id = {lbl["id"]: lbl for lbl in agent["sensitivity_labels"]}
    assert lbl_by_id["lbl-high-conf"] == {"id": "lbl-high-conf", "name": "Highly Confidential", "hit_count": 2}
    assert lbl_by_id["lbl-internal"] == {"id": "lbl-internal", "name": "Internal Only", "hit_count": 1}

    aoai_app = by_key["aoai-app-guid-99"]
    assert aoai_app["interaction_count"] == 1
    assert aoai_app["web_grounding"] is False
    assert aoai_app["jailbreak_count"] == 1
    assert aoai_app["xpia_count"] == 1
    # Unresolved GUID falls back to raw GUID cleanly
    assert aoai_app["sensitivity_labels"] == [{"id": "lbl-unknown-guid", "name": "lbl-unknown-guid", "hit_count": 1}]

    assert res["summary"] == {
        "total_interactions": 3,
        "apps_observed": 2,
        "total_sensitive_label_hits": 4,
        "total_jailbreak_count": 2,
        "total_xpia_count": 2,
        "web_grounding_apps_count": 1,
    }

    assert res["alerts"]["status"] == "collected"
    assert res["alerts"]["total_count"] == 2
    assert res["alerts"]["dlp_alerts_count"] == 1
    assert res["alerts"]["insider_risk_alerts_count"] == 1

    # Data Map: one account succeeded, one 403 isolated -> partial without crashing
    assert res["data_map"]["status"] == "partial"
    assert res["data_map"]["accounts_checked"] == 2
    assert len(res["data_map"]["datasources"]) == 1
    assert res["data_map"]["datasources"][0]["name"] == "AzureBlob-AI-Training"
    assert res["data_map"]["datasources"][0]["collection"] == "ai-governance"
    acct_st = {s["account"]: s["status"] for s in res["data_map"]["account_statuses"]}
    assert acct_st == {"pv-ok": "collected", "pv-denied": "rbac_required"}

    # Privacy guarantee: NO sentinel text appears anywhere in outputs, telemetry, or errors
    serialized = json.dumps({"res": res, "tel": tel, "errs": errs})
    for sentinel in secret_sentinels:
        assert sentinel not in serialized


# ---------------------------------------------------------------------------
# 3. Poll timeout & failed query cleanly recorded
# ---------------------------------------------------------------------------

def test_poll_timeout_is_cleanly_recorded_without_aborting_other_surfaces(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(pv.ENV_PURVIEW_AI, "1")
    sleeps: list[float] = []

    def handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if req.method == "POST" and url.endswith("/security/auditLog/queries"):
            return httpx.Response(201, json={"id": "q-slow", "status": "notStarted"})
        if url.endswith("/security/auditLog/queries/q-slow"):
            return httpx.Response(200, json={"id": "q-slow", "status": "running"})
        if "/sensitivityLabels" in url:
            return httpx.Response(200, json={"value": [{"id": "l1", "name": "Confidential"}]})
        if "/alerts_v2" in url:
            return httpx.Response(200, json={"value": []})
        raise AssertionError(url)

    tel: list[dict[str, Any]] = []
    res = pv.collect_purview_ai_posture(
        _Cred(),
        "tenant-1",
        telemetry_out=tel,
        transport=httpx.MockTransport(handler),
        max_polls=3,
        poll_base_seconds=1.0,
        poll_max_seconds=5.0,
        sleep=sleeps.append,
    )

    assert res["audit_query"]["status"] == "timeout"
    assert res["audit_query"]["polls"] == 3
    assert res["audit_query"]["query_status"] == "running"
    assert len(sleeps) == 2
    assert res["sensitivity_labels"]["status"] == "collected"
    assert res["alerts"]["status"] == "empty"
    timeout_rows = [t for t in tel if "poll_timeout" in t["note"]]
    assert len(timeout_rows) == 1 and timeout_rows[0]["status"] == "degraded"


# ---------------------------------------------------------------------------
# 4. 403 -> rbac_required isolated per sub-surface
# ---------------------------------------------------------------------------

def test_403_rbac_required_isolated_per_subsurface(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(pv.ENV_PURVIEW_AI, "1")

    def handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "/auditLog/queries" in url:
            return httpx.Response(403, json={"error": {"code": "Authorization_RequestDenied"}})
        if "/sensitivityLabels" in url:
            return httpx.Response(403, json={"error": {"code": "Forbidden"}})
        if "/alerts_v2" in url:
            return httpx.Response(200, json={"value": [{"id": "a1", "title": "DLP", "serviceSource": "dataLossPrevention"}]})
        raise AssertionError(url)

    tel: list[dict[str, Any]] = []
    errs: list[dict[str, str]] = []
    res = pv.collect_purview_ai_posture(
        _Cred(),
        "tenant-1",
        telemetry_out=tel,
        transport=httpx.MockTransport(handler),
        collector_errors=errs,
    )

    assert res["audit_query"]["status"] == "rbac_required"
    assert res["sensitivity_labels"]["status"] == "rbac_required"
    assert res["alerts"]["status"] == "collected"
    assert res["alerts"]["dlp_alerts_count"] == 1
    assert res["status"] == "collected"
    assert errs == []  # 403s are permission skips, not collector errors


def test_all_403_returns_top_level_rbac_required(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(pv.ENV_PURVIEW_AI, "1")
    tel: list[dict[str, Any]] = []
    res = pv.collect_purview_ai_posture(
        _Cred(),
        "tenant-1",
        purview_accounts=[{"name": "pv-1"}],
        telemetry_out=tel,
        transport=httpx.MockTransport(lambda _r: httpx.Response(403, json={"error": {"code": "Forbidden"}})),
    )

    assert res["status"] == "rbac_required"
    assert res["audit_query"]["status"] == "rbac_required"
    assert res["sensitivity_labels"]["status"] == "rbac_required"
    assert res["alerts"]["status"] == "rbac_required"
    assert res["data_map"]["status"] == "rbac_required"
    assert all(t["status"] == "skipped" for t in tel)


# ---------------------------------------------------------------------------
# 5. 400 filter rejected cleanly recorded without aborting scan
# ---------------------------------------------------------------------------

def test_400_filter_rejected_cleanly_recorded_without_aborting_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(pv.ENV_PURVIEW_AI, "1")

    def handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if req.method == "POST" and "/auditLog/queries" in url:
            return httpx.Response(
                400,
                json={"error": {"code": "InvalidFilter", "message": "Unsupported operationFilters value"}},
            )
        if "/sensitivityLabels" in url:
            return httpx.Response(200, json={"value": [{"id": "l1", "name": "Secret"}]})
        if "/alerts_v2" in url:
            return httpx.Response(400, json={"error": {"code": "BadRequest"}})
        raise AssertionError(url)

    tel: list[dict[str, Any]] = []
    errs: list[dict[str, str]] = []
    res = pv.collect_purview_ai_posture(
        _Cred(),
        "tenant-1",
        telemetry_out=tel,
        transport=httpx.MockTransport(handler),
        collector_errors=errs,
    )

    assert res["audit_query"]["status"] == "filter_rejected"
    assert res["audit_query"]["status_code"] == 400
    assert res["audit_query"]["error_code"] == "InvalidFilter"
    assert res["alerts"]["status"] == "filter_rejected"
    assert res["alerts"]["status_code"] == 400
    assert res["sensitivity_labels"]["status"] == "collected"
    assert len(errs) == 2
    assert any(t["status"] == "error" and "filter_rejected" in t["note"] for t in tel)


# ---------------------------------------------------------------------------
# 6. Workload evidence attachment, tenant posture, registry & observability signal
# ---------------------------------------------------------------------------

def test_workload_attachment_posture_registry_and_observability_signal_on_and_off() -> None:
    copilot_wl = DiscoveredWorkload(
        id="copilot-finance",
        name="Finance Policy Copilot",
        resource_id="/providers/Microsoft.PowerPlatform/environments/env-1/bots/copilot-agent-42",
        resource_type="microsoft.powerplatform/copilotstudioagents",
        location="global",
        workload_kind="SINGLE_AGENT",
        is_agent=True,
        discovery_sources=["Power Platform API"],
        service_kind="CopilotStudioAgent",
        raw_evidence={"copilot_studio": {"agent_id": "copilot-agent-42"}},
    )
    foundry_wl = DiscoveredWorkload(
        id="proj-foundry-1",
        name="proj-foundry-1",
        resource_id="/subscriptions/sub-1/resourceGroups/rg-ai/providers/Microsoft.CognitiveServices/accounts/ai-1/projects/proj-foundry-1",
        resource_type="microsoft.cognitiveservices/accounts/projects",
        location="swedencentral",
        workload_kind="SINGLE_AGENT",
        is_agent=True,
        is_native_azure_ai=True,
        discovery_sources=["ARM Resource Graph"],
        service_kind="FoundryProject",
        raw_evidence={"arm_account": {"id": "proj-1", "app_id": "foundry-app-guid-7"}},
    )
    aoai_wl = DiscoveredWorkload(
        id="aoai-prod",
        name="aoai-prod",
        resource_id="/subscriptions/sub-1/resourceGroups/rg-ai/providers/Microsoft.CognitiveServices/accounts/aoai-prod",
        resource_type="microsoft.cognitiveservices/accounts",
        location="swedencentral",
        workload_kind="NATIVE_MODEL_SERVICE",
        is_native_azure_ai=True,
        discovery_sources=["ARM Resource Graph"],
        service_kind="OpenAI",
        tags={"app_id": "aoai-app-guid-99"},
        raw_evidence={"arm_account": {"id": "aoai-1", "kind": "OpenAI"}},
    )

    purview_summary: dict[str, Any] = {
        "status": "collected",
        "env_var": pv.ENV_PURVIEW_AI,
        "tenant_id": "tenant-1",
        "audit_query": {"status": "collected", "record_count": 5},
        "sensitivity_labels": {"status": "collected", "count": 1, "labels": [{"id": "lbl-1", "name": "Confidential"}]},
        "alerts": {"status": "empty", "total_count": 0, "dlp_alerts_count": 0, "insider_risk_alerts_count": 0, "items": []},
        "data_map": {"status": "empty", "accounts_checked": 0, "datasources": [], "account_statuses": []},
        "apps": [
            {
                "app_key": "copilot-agent-42",
                "entity_kind": "agent",
                "agent_id": "copilot-agent-42",
                "agent_name": "Finance Policy Copilot",
                "app_identity": "copilot-studio-app",
                "app_hosts": ["Teams"],
                "plugins": [{"id": "BingWebSearch", "name": "Bing Web Search"}],
                "accessed_resource_types": ["docx"],
                "interaction_count": 2,
                "sensitive_label_hits": 1,
                "sensitivity_label_ids": ["lbl-1"],
                "sensitivity_labels": [{"id": "lbl-1", "name": "Confidential", "hit_count": 1}],
                "jailbreak_count": 1,
                "xpia_count": 0,
                "web_grounding": True,
            },
            {
                "app_key": "foundry-app-guid-7",
                "entity_kind": "app",
                "agent_id": "",
                "agent_name": "",
                "app_identity": "foundry-app-guid-7",
                "app_hosts": ["Foundry"],
                "plugins": [],
                "accessed_resource_types": [],
                "interaction_count": 1,
                "sensitive_label_hits": 0,
                "sensitivity_label_ids": [],
                "sensitivity_labels": [],
                "jailbreak_count": 0,
                "xpia_count": 1,
                "web_grounding": False,
            },
            {
                "app_key": "aoai-app-guid-99",
                "entity_kind": "app",
                "agent_id": "",
                "agent_name": "",
                "app_identity": "aoai-app-guid-99",
                "app_hosts": ["CustomPortal"],
                "plugins": [],
                "accessed_resource_types": ["pdf"],
                "interaction_count": 1,
                "sensitive_label_hits": 1,
                "sensitivity_label_ids": ["lbl-1"],
                "sensitivity_labels": [{"id": "lbl-1", "name": "Confidential", "hit_count": 1}],
                "jailbreak_count": 0,
                "xpia_count": 0,
                "web_grounding": False,
            },
            {
                "app_key": "third-party-chatgpt-app",
                "entity_kind": "app",
                "agent_id": "",
                "agent_name": "",
                "app_identity": "third-party-chatgpt-app",
                "app_hosts": ["Browser"],
                "plugins": [],
                "accessed_resource_types": [],
                "interaction_count": 1,
                "sensitive_label_hits": 0,
                "sensitivity_label_ids": [],
                "sensitivity_labels": [],
                "jailbreak_count": 0,
                "xpia_count": 0,
                "web_grounding": False,
            },
        ],
        "summary": {
            "total_interactions": 5,
            "apps_observed": 4,
            "total_sensitive_label_hits": 2,
            "total_jailbreak_count": 1,
            "total_xpia_count": 1,
            "web_grounding_apps_count": 1,
        },
        "unavailable_surfaces": list(pv.UNAVAILABLE_DSPM_SURFACES),
    }

    pv.attach_purview_ai_evidence([copilot_wl, foundry_wl, aoai_wl], purview_summary)

    assert copilot_wl.raw_evidence["purview_ai"]["interaction_count"] == 2
    assert copilot_wl.raw_evidence["purview_ai"]["web_grounding"] is True
    assert "Purview AI Interaction Audit" in copilot_wl.discovery_sources

    assert foundry_wl.raw_evidence["purview_ai"]["xpia_count"] == 1
    assert "Purview AI Interaction Audit" in foundry_wl.discovery_sources

    assert aoai_wl.raw_evidence["purview_ai"]["sensitive_label_hits"] == 1
    assert "Purview AI Interaction Audit" in aoai_wl.discovery_sources

    assert len(purview_summary["matched_workloads"]) == 3
    assert [str(u["app_key"]) for u in purview_summary["unmatched_apps"]] == ["third-party-chatgpt-app"]

    summary_on = build_posture_summary(
        _sample_cfg(),
        _sample_identity(),
        [copilot_wl, foundry_wl, aoai_wl],
        arm_data={"purview_ai": purview_summary},
    )
    assert summary_on.purview_ai["status"] == "collected"
    assert summary_on.security_ops_posture.purview_ai["status"] == "collected"
    assert len(summary_on.purview_ai["unavailable_surfaces"]) == 5

    assets_on = normalize_posture(summary_on)
    passports_on = build_passports(summary_on, assets_on)
    assert passports_on

    # Observability signal: "AI interaction audit" == "on"
    assert SIGNAL_LABELS["ai_interaction_audit"] == "AI interaction audit"
    assert cloud_components(summary_on, "azure")["ai_interaction_audit"][0] == "on"
    for asset in assets_on:
        opt_sigs = {s["signal"]: s for s in asset.observability["optional_signals"]}
        assert opt_sigs["ai_interaction_audit"]["label"] == "AI interaction audit"
        assert opt_sigs["ai_interaction_audit"]["state"] == "on"

    obs_on = cloud_observability(assets_on, summary_on)
    assert obs_on["signal_labels"]["ai_interaction_audit"] == "AI interaction audit"
    az_tenant_sigs = {s["signal"]: s for s in obs_on["clouds"]["azure"]["tenant_signals"]}
    assert az_tenant_sigs["ai_interaction_audit"]["label"] == "AI interaction audit"
    assert az_tenant_sigs["ai_interaction_audit"]["state"] == "on"

    # Observability signal: "AI interaction audit" == "off" when disabled_by_default
    summary_off = build_posture_summary(
        _sample_cfg(),
        _sample_identity(),
        [
            DiscoveredWorkload(
                id="aoai-idle",
                name="aoai-idle",
                resource_id="/subscriptions/sub-1/resourceGroups/rg-ai/providers/Microsoft.CognitiveServices/accounts/aoai-idle",
                resource_type="microsoft.cognitiveservices/accounts",
                location="swedencentral",
                workload_kind="NATIVE_MODEL_SERVICE",
                is_native_azure_ai=True,
                discovery_sources=["ARM Resource Graph"],
                service_kind="OpenAI",
                raw_evidence={"arm_account": {"id": "aoai-idle", "kind": "OpenAI"}},
            )
        ],
        arm_data={"purview_ai": {"status": "disabled_by_default", "audit_query": {"status": "disabled_by_default"}}},
    )
    assets_off = normalize_posture(summary_off)
    assert cloud_components(summary_off, "azure")["ai_interaction_audit"][0] == "off"
    assert assets_off[0].observability["optional_signals"][0]["label"] == "AI interaction audit"
    assert assets_off[0].observability["optional_signals"][0]["state"] == "off"
    obs_off = cloud_observability(assets_off, summary_off)
    assert obs_off["clouds"]["azure"]["tenant_signals"][0]["state"] == "off"

    # Silent & unknown states when enabled with 0 records or rbac_required
    summary_silent = summary_off.model_copy(
        update={"purview_ai": {"status": "collected", "audit_query": {"status": "empty", "record_count": 0}}}
    )
    assert ai_interaction_audit_signal(summary_silent, cloud="azure").state == "silent"

    summary_rbac = summary_off.model_copy(
        update={"purview_ai": {"status": "rbac_required", "audit_query": {"status": "rbac_required", "record_count": 0}}}
    )
    assert ai_interaction_audit_signal(summary_rbac, cloud="azure").state == "unknown"
    assert ai_interaction_audit_signal(summary_on, cloud="aws").state == "not_applicable"

    # Registry OUT_OF_SCOPE_ABOVE_READER & Capabilities report
    purview_entries = [e for e in registry.OUT_OF_SCOPE_ABOVE_READER if "Purview DSPM" in e["surface"]]
    assert len(purview_entries) == 1
    assert "CONNECTOR_ENABLE_PURVIEW_AI=1" in purview_entries[0]["required_permission"]
    assert "AuditLogsQuery.Read.All" in purview_entries[0]["required_permission"]
    assert "No public API exists" in purview_entries[0]["reader_boundary"]

    caps = build_capabilities_report(summary_on)
    assert caps.optional_dataplanes[0]["env_var"] == "CONNECTOR_ENABLE_FOUNDRY_DATAPLANE"
    pv_dp = next(dp for dp in caps.optional_dataplanes if dp["env_var"] == "CONNECTOR_ENABLE_PURVIEW_AI")
    assert pv_dp["enabled"] is True


def test_correlate_ai_inventory_attaches_purview_ai_automatically() -> None:
    arm_data: dict[str, Any] = {
        "ai_accounts": [
            {
                "id": "/subscriptions/sub-1/resourceGroups/rg-ai/providers/Microsoft.CognitiveServices/accounts/aoai-1",
                "name": "aoai-1",
                "type": "microsoft.cognitiveservices/accounts",
                "kind": "OpenAI",
                "location": "swedencentral",
                "deployments": [{"model_name": "gpt-4o"}],
                "tags": {"app_id": "app-guid-1"},
            }
        ],
        "compute_apps": [],
        "purview_ai": {
            "status": "collected",
            "audit_query": {"status": "collected", "record_count": 4},
            "apps": [
                {
                    "app_key": "app-guid-1",
                    "entity_kind": "app",
                    "agent_id": "",
                    "agent_name": "",
                    "app_identity": "app-guid-1",
                    "app_hosts": ["CustomApp"],
                    "plugins": [],
                    "accessed_resource_types": ["docx"],
                    "interaction_count": 4,
                    "sensitive_label_hits": 2,
                    "sensitivity_label_ids": ["lbl-1"],
                    "sensitivity_labels": [{"id": "lbl-1", "name": "Confidential", "hit_count": 2}],
                    "jailbreak_count": 0,
                    "xpia_count": 0,
                    "web_grounding": False,
                }
            ],
            "unavailable_surfaces": list(pv.UNAVAILABLE_DSPM_SURFACES),
        },
    }
    workloads = correlate_ai_inventory(arm_data, {}, {})
    assert len(workloads) == 1
    assert workloads[0].raw_evidence["purview_ai"]["interaction_count"] == 4
    assert "Purview AI Interaction Audit" in workloads[0].discovery_sources
    pv_data: dict[str, Any] = arm_data["purview_ai"]
    assert len(pv_data["matched_workloads"]) == 1
    assert pv_data["unmatched_apps"] == []


def test_failed_audit_query_and_missing_graph_token_isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(pv.ENV_PURVIEW_AI, "1")

    def fail_handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if req.method == "POST" and url.endswith("/security/auditLog/queries"):
            return httpx.Response(201, json={"id": "q-fail", "status": "notStarted"})
        if url.endswith("/security/auditLog/queries/q-fail"):
            return httpx.Response(200, json={"id": "q-fail", "status": "failed"})
        if "/sensitivityLabels" in url:
            return httpx.Response(404, json={"error": {"code": "NotFound"}})
        if "/alerts_v2" in url:
            return httpx.Response(200, json={"value": []})
        raise AssertionError(url)

    tel: list[dict[str, Any]] = []
    res = pv.collect_purview_ai_posture(
        _Cred(),
        "tenant-1",
        telemetry_out=tel,
        transport=httpx.MockTransport(fail_handler),
        sleep=lambda _s: None,
    )
    assert res["audit_query"]["status"] == "failed"
    assert res["sensitivity_labels"]["status"] == "unavailable"
    assert res["alerts"]["status"] == "empty"

    # Missing Graph token still attempts Purview Data Map with https://purview.azure.net/.default
    tel2: list[dict[str, Any]] = []
    res2 = pv.collect_purview_ai_posture(
        _Cred(allow_graph=False, allow_purview=True),
        "tenant-1",
        purview_accounts=[{"name": "pv-only"}],
        telemetry_out=tel2,
        transport=httpx.MockTransport(
            lambda req: httpx.Response(
                200,
                json={"value": [{"name": "ds-1", "kind": "AzureSqlDatabase", "properties": {"collection": {"referenceName": "root"}}}]},
            )
            if "pv-only.purview.azure.com/scan/datasources" in str(req.url)
            else httpx.Response(500)
        ),
        sleep=lambda _s: None,
    )
    assert res2["audit_query"]["status"] == "rbac_required"
    assert res2["data_map"]["status"] == "collected"
    assert len(res2["data_map"]["datasources"]) == 1
    assert res2["status"] == "collected"
