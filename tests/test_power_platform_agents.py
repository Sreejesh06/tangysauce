"""Offline tests for Power Platform, Copilot Studio & Agent 365 discovery, normalization, and benchmarking."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

import httpx
import pytest

import collectors.arm_discovery as arm_discovery
from analyzer.benchmark_engine import build_posture_summary, evaluate_workload
from analyzer.correlator import correlate_ai_inventory
from collectors import power_platform as pp
from config import is_power_platform_enabled
from models import DiscoveredWorkload
from normalizer import build_capabilities_report, build_passports, normalize_posture
from registry import OUT_OF_SCOPE_ABOVE_READER

ENV1_URL = "https://org-denied.crm.dynamics.com"
ENV2_URL = "https://org-missing.crm.dynamics.com"
ENV3_URL = "https://org-prod.crm.dynamics.com"


class _AudienceCred:
    """Fake Entra credential that records requested scopes and issues distinct per-audience tokens."""

    def __init__(self, *, deny_scopes: set[str] | None = None) -> None:
        self.scopes: list[str] = []
        self._deny_scopes = deny_scopes or set()

    def get_token(self, scope: str) -> Any:
        self.scopes.append(scope)
        if scope in self._deny_scopes:
            raise RuntimeError(f"denied scope {scope}")
        if scope == pp.POWER_PLATFORM_SCOPE:
            tok = "tok-power-platform"
        elif scope == f"{ENV1_URL}/.default":
            tok = "tok-dataverse-env1"
        elif scope == f"{ENV2_URL}/.default":
            tok = "tok-dataverse-env2"
        elif scope == f"{ENV3_URL}/.default":
            tok = "tok-dataverse-env3"
        elif scope == pp.GRAPH_SCOPE:
            tok = "tok-graph-agent365"
        else:
            tok = f"tok-other-{scope}"
        return type("Token", (), {"token": tok})()


@pytest.fixture(autouse=True)
def _clean_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(pp.ENV_POWER_PLATFORM, raising=False)
    monkeypatch.delenv("CONNECTOR_ENABLE_GRAPH_IDENTITY", raising=False)
    monkeypatch.delenv("CONNECTOR_ENABLE_ACR_SBOM", raising=False)
    monkeypatch.delenv("CONNECTOR_ENABLE_AKS_K8S", raising=False)


def _fail_if_called(_req: httpx.Request) -> httpx.Response:  # pragma: no cover - must never run
    raise AssertionError("No HTTP request expected when collector is disabled")


# ---------------------------------------------------------------------------
# 1. Opt-in gate (disabled_by_default)
# ---------------------------------------------------------------------------


def test_disabled_by_default_makes_zero_http_or_token_calls():
    cred = _AudienceCred()
    telemetry: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []

    res = pp.collect_power_platform_posture(
        cred,
        "tenant-1",
        telemetry,
        transport=httpx.MockTransport(_fail_if_called),
        sleep=lambda _s: None,
        collector_errors=errors,
    )

    assert is_power_platform_enabled() is False
    assert cred.scopes == []
    assert errors == []
    assert res["status"] == "disabled_by_default"
    assert res["env_var"] == "CONNECTOR_ENABLE_POWER_PLATFORM"
    assert res["environments"] == []
    assert res["copilot_studio_agents"] == []
    assert res["agent365"]["status"] == "disabled_by_default"
    assert res["power_automate"]["status"] == "unsupported"
    assert len(telemetry) == 1
    assert telemetry[0]["collector"] == "power_platform"
    assert telemetry[0]["status"] == "skipped"
    assert "disabled_by_default" in telemetry[0]["note"]


@pytest.mark.parametrize("raw", ["0", "false", "no", ""])
def test_non_truthy_env_values_keep_collector_disabled(monkeypatch: pytest.MonkeyPatch, raw: str):
    monkeypatch.setenv(pp.ENV_POWER_PLATFORM, raw)
    assert is_power_platform_enabled() is False


# ---------------------------------------------------------------------------
# 2. Environments paging, per-env 403/404 isolation, Copilot Studio parsing,
#    strict no-data/content guard, Agent 365 join, beta 404 isolation, Power Automate skip
# ---------------------------------------------------------------------------


def test_full_power_platform_copilot_studio_and_agent365_collection(
    monkeypatch: pytest.MonkeyPatch, sample_config, sample_identity
):
    monkeypatch.setenv(pp.ENV_POWER_PLATFORM, "1")
    cred = _AudienceCred()
    seen_requests: list[tuple[str, str, str]] = []
    dataverse_select_params: list[set[str]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        assert req.method == "GET", f"Strictly read-only GET expected, got {req.method}"
        url = unquote(str(req.url))
        auth = req.headers.get("Authorization", "")
        seen_requests.append((req.method, url, auth))

        # Never call Power Automate / Flow APIs
        assert "flow.microsoft.com" not in url and "powerautomate" not in url

        # 1. Power Platform environments (3 pages testing lowercase @odata.nextlink AND camelCase @odata.nextLink)
        if url.startswith("https://api.powerplatform.com/environmentmanagement/environments"):
            assert auth == "Bearer tok-power-platform"
            if "page=3" in url:
                return httpx.Response(
                    200,
                    json={
                        "value": [
                            {
                                "id": "env-prod",
                                "displayName": "Prod Copilot Env",
                                "type": "Production",
                                "state": "Ready",
                                "geo": "unitedstates",
                                "url": f"{ENV3_URL}/",  # trailing slash must be stripped cleanly
                                "secretExtraField": "must-not-be-kept",
                            },
                            {
                                "id": "env-nodv",
                                "displayName": "No Dataverse Env",
                                "type": "Default",
                                "state": "Ready",
                                "geo": "europe",
                                "url": "",
                            },
                        ]
                    },
                )
            if "page=2" in url:
                return httpx.Response(
                    200,
                    json={
                        "value": [
                            {
                                "id": "env-missing",
                                "properties": {
                                    "displayName": "Missing Bots Table Env",
                                    "environmentSku": "Sandbox",
                                    "states": {"management": {"id": "Ready"}},
                                    "azureRegion": "westeurope",
                                    "linkedEnvironmentMetadata": {"instanceUrl": f"{ENV2_URL}/"},
                                },
                            }
                        ],
                        "@odata.nextLink": "https://api.powerplatform.com/environmentmanagement/environments?api-version=2024-10-01&page=3",
                    },
                )
            assert "api-version=2024-10-01" in url
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "env-denied",
                            "displayName": "Restricted Finance Env",
                            "type": "Production",
                            "state": "Ready",
                            "geo": "unitedstates",
                            "url": ENV1_URL,
                        }
                    ],
                    "@odata.nextlink": "https://api.powerplatform.com/environmentmanagement/environments?api-version=2024-10-01&page=2",
                },
            )

        # 2. Dataverse per-environment isolation
        if url.startswith(f"{ENV1_URL}/api/data/v9.2/bots"):
            assert auth == "Bearer tok-dataverse-env1"
            return httpx.Response(403, json={"error": {"code": "0x80040220", "message": "Principal user is missing prvReadbot"}})

        if url.startswith(f"{ENV2_URL}/api/data/v9.2/bots"):
            assert auth == "Bearer tok-dataverse-env2"
            return httpx.Response(404, json={"error": {"code": "ResourceNotFound"}})

        if url.startswith(f"{ENV3_URL}/api/data/v9.2/bots"):
            assert auth == "Bearer tok-dataverse-env3"
            qs = parse_qs(urlsplit(url).query)
            selected = {f.strip().lower() for f in (qs.get("$select") or [""])[0].split(",") if f.strip()}
            dataverse_select_params.append(selected)
            assert "data" not in selected and "content" not in selected
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "botid": "11111111-1111-1111-1111-111111111111",
                            "name": "Public HR Assistant",
                            "schemaname": "cr123_public_hr",
                            "language": 1033,
                            "statecode": 0,
                            "publishedon": "2026-12-10T09:00:00Z",
                            "authenticationmode": 1,  # None
                            "authenticationtrigger": 0,
                            "accesscontrolpolicy": 3,  # Any multi-tenant
                            "createdon": "2026-12-01T08:00:00Z",
                            "modifiedon": "2026-12-10T09:00:00Z",
                            "_ownerid_value": None,  # Unowned!
                            "runtimeprovider": 0,
                            "template": "default",
                            "origin": 0,
                            # Injected sensitive fields that must NEVER be stored even if returned
                            "data": "SECRET_SYSTEM_PROMPT_DO_NOT_STORE",
                            "content": "SECRET_CONTENT_DO_NOT_STORE",
                        },
                        {
                            "botid": "22222222-2222-2222-2222-222222222222",
                            "name": "Internal IT Helper",
                            "schemaname": "cr123_it_helper",
                            "language": 1033,
                            "statecode": 0,
                            "publishedon": "2026-12-12T10:00:00Z",
                            "authenticationmode": 2,  # Integrated
                            "authenticationtrigger": 1,
                            "accesscontrolpolicy": 2,  # Group membership
                            "createdon": "2026-12-05T08:00:00Z",
                            "modifiedon": "2026-12-12T10:00:00Z",
                            "_ownerid_value": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                            "runtimeprovider": 0,
                            "template": "default",
                            "origin": 0,
                        },
                    ]
                },
            )

        if url.startswith(f"{ENV3_URL}/api/data/v9.2/botcomponents"):
            assert auth == "Bearer tok-dataverse-env3"
            qs = parse_qs(urlsplit(url).query)
            selected = {f.strip().lower() for f in (qs.get("$select") or [""])[0].split(",") if f.strip()}
            dataverse_select_params.append(selected)
            assert "data" not in selected and "content" not in selected
            filt = (qs.get("$filter") or [""])[0]
            if "11111111-1111-1111-1111-111111111111" in filt:
                return httpx.Response(
                    200,
                    json={
                        "value": [
                            {
                                "botcomponentid": "c-ks-1",
                                "componenttype": 16,
                                "name": "HR SharePoint Policies",
                                "schemaname": "cr123_hr_sp",
                                "category": "Knowledge",
                                "statecode": 0,
                                "data": "PROMPT_LEAK_IN_COMPONENT_DATA",
                                "content": "PROMPT_LEAK_IN_COMPONENT_CONTENT",
                            },
                            {
                                "botcomponentid": "c-gpt-1",
                                "componenttype": 15,
                                "name": "HR Custom GPT",
                                "schemaname": "cr123_hr_gpt",
                                "category": "Gpt",
                                "statecode": 0,
                            },
                            {
                                "botcomponentid": "c-trig-1",
                                "componenttype": 17,
                                "name": "Onboarding Webhook",
                                "schemaname": "cr123_onboard_trig",
                                "category": "Trigger",
                                "statecode": 0,
                            },
                            {
                                "botcomponentid": "c-set-1",
                                "componenttype": 18,
                                "name": "Copilot Settings",
                                "schemaname": "cr123_settings",
                                "category": "Settings",
                                "statecode": 0,
                            },
                        ]
                    },
                )
            return httpx.Response(200, json={"value": []})

        # 3. Microsoft Graph Agent 365 endpoints
        if url.startswith("https://graph.microsoft.com/v1.0/copilot/admin/catalog/packages"):
            assert auth == "Bearer tok-graph-agent365"
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "pkg-sales-1",
                            "displayName": "Contoso Sales Copilot Agent",
                            "type": "DeclarativeAgent",
                            "isBlocked": False,
                            "publisher": "Contoso",
                            "availableTo": "Organization",
                            "deployedTo": "AllUsers",
                            "elementTypes": ["Agent", "Plugin"],
                            "platform": "Microsoft365Copilot",
                            "agentIdentityId": "ag-id-100",
                            "lastModifiedDateTime": "2026-12-14T12:00:00Z",
                            "rawManifestContent": "SHOULD_NOT_BE_STORED",
                        }
                    ]
                },
            )

        if url.startswith("https://graph.microsoft.com/v1.0/servicePrincipals/microsoft.graph.agentIdentity"):
            assert auth == "Bearer tok-graph-agent365"
            if "page=2" in url:
                return httpx.Response(
                    200,
                    json={
                        "value": [
                            {
                                "id": "ag-id-100",
                                "appId": "app-100",
                                "displayName": "Sales Agent Identity",
                                "servicePrincipalType": "AgentIdentity",
                                "accountEnabled": True,
                                "agentIdentityBlueprintId": "bp-100",
                                "createdDateTime": "2026-12-01T00:00:00Z",
                            }
                        ]
                    },
                )
            assert "$top=100" in url
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "ag-id-orphan",
                            "appId": "app-orphan",
                            "displayName": "Direct Entra Agent",
                            "servicePrincipalType": "AgentIdentity",
                            "accountEnabled": True,
                        }
                    ],
                    "@odata.nextLink": "https://graph.microsoft.com/v1.0/servicePrincipals/microsoft.graph.agentIdentity?page=2",
                },
            )

        if url.startswith("https://graph.microsoft.com/v1.0/applications/microsoft.graph.agentIdentityBlueprint"):
            assert auth == "Bearer tok-graph-agent365"
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "bp-100",
                            "appId": "bp-app-100",
                            "displayName": "Sales Agent Blueprint",
                            "signInAudience": "AzureADMyOrg",
                            "createdDateTime": "2026-11-20T00:00:00Z",
                            "passwordCredentials": [{"secretText": "NEVER_STORE_SECRET"}],
                        }
                    ]
                },
            )

        if url.startswith("https://graph.microsoft.com/beta/agentRegistry/agentInstances"):
            assert auth == "Bearer tok-graph-agent365"
            return httpx.Response(404, json={"error": {"code": "UnknownError"}})

        raise AssertionError(f"Unexpected URL requested: {url}")

    telemetry: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    res = pp.collect_power_platform_posture(
        cred,
        "tenant-1",
        telemetry,
        transport=httpx.MockTransport(handler),
        sleep=lambda _s: None,
        collector_errors=errors,
    )

    # Zero collector errors: 403/404 are cleanly isolated and beta 404 is expected/unsupported
    assert errors == []
    assert res["status"] == "collected"

    # Separate audience tokens requested (and trailing slash stripped before /.default)
    assert pp.POWER_PLATFORM_SCOPE in cred.scopes
    assert f"{ENV1_URL}/.default" in cred.scopes
    assert f"{ENV2_URL}/.default" in cred.scopes
    assert f"{ENV3_URL}/.default" in cred.scopes
    assert pp.GRAPH_SCOPE in cred.scopes
    assert not any("//.default" in s for s in cred.scopes)

    # 1. Environments paged across 3 pages & strictly allowlisted to 6 keys
    assert len(res["environments"]) == 4
    expected_env_keys = {"id", "displayName", "type", "state", "geo", "url"}
    for env in res["environments"]:
        assert set(env.keys()) == expected_env_keys
    assert "must-not-be-kept" not in json.dumps(res)

    # 2. Per-environment isolation: env-denied=rbac_required, env-missing=unsupported, env-nodv=unsupported, env-prod=collected
    assert res["environment_status"]["env-denied"]["status"] == "rbac_required"
    assert res["environment_status"]["env-missing"]["status"] == "unsupported"
    assert res["environment_status"]["env-nodv"]["status"] == "unsupported"
    assert res["environment_status"]["env-prod"]["status"] == "collected"
    assert res["environment_status"]["env-prod"]["bots_count"] == 2

    # 3. Copilot Studio bot + botcomponent parsing & code table mapping
    assert len(dataverse_select_params) == 3  # 1 bots + 2 botcomponents calls
    bots_by_name = {b["name"]: b for b in res["copilot_studio_agents"]}
    hr_bot = bots_by_name["Public HR Assistant"]
    assert hr_bot["authenticationmode"] == 1 and hr_bot["authentication_mode_label"] == "None"
    assert hr_bot["accesscontrolpolicy"] == 3 and hr_bot["access_control_policy_label"] == "Any multi-tenant"
    assert hr_bot["is_published"] is True and hr_bot["is_unowned"] is True
    assert hr_bot["knowledge_sources_count"] == 1
    assert hr_bot["custom_gpts_count"] == 1
    assert hr_bot["external_triggers_count"] == 1
    assert hr_bot["copilot_settings_count"] == 1
    comp_labels = {c["componenttype"]: c["component_type_label"] for c in hr_bot["components"]}
    assert comp_labels == {
        15: "Custom GPT",
        16: "Knowledge Source",
        17: "External Trigger",
        18: "Copilot Settings",
    }
    assert hr_bot["channels_status"] == "unsupported"
    assert hr_bot["generative_config_status"] == "unsupported"

    it_bot = bots_by_name["Internal IT Helper"]
    assert it_bot["authenticationmode"] == 2 and it_bot["authentication_mode_label"] == "Integrated"
    assert it_bot["accesscontrolpolicy"] == 2 and it_bot["access_control_policy_label"] == "Group membership"
    assert it_bot["is_unowned"] is False and it_bot["knowledge_sources_count"] == 0

    # 4. Agent 365 join + beta 404 isolation
    a365 = res["agent365"]
    assert a365["status"] == "collected"
    assert a365["endpoint_status"]["catalog_packages"] == "collected"
    assert a365["endpoint_status"]["agent_identities"] == "collected"
    assert a365["endpoint_status"]["agent_identity_blueprints"] == "collected"
    assert a365["endpoint_status"]["agent_instances_beta"] == "unsupported"
    assert len(a365["agent_identities"]) == 2  # followed @odata.nextLink across 2 pages
    catalog_agent = next(a for a in a365["agents"] if a["id"] == "pkg-sales-1")
    assert catalog_agent["identity_matched"] is True
    assert catalog_agent["agent_identity"]["id"] == "ag-id-100"
    assert catalog_agent["agent_identity_blueprint"]["id"] == "bp-100"

    # 5. Power Automate + Copilot Studio unsupported surfaces explicitly recorded
    assert res["power_automate"]["status"] == "unsupported"
    assert "management app" in res["power_automate"]["reason"].lower()
    assert "undocumented" in res["power_automate"]["reason"].lower()
    assert res["unsupported_surfaces"]["copilot_studio_channels"]["status"] == "unsupported"
    assert res["unsupported_surfaces"]["copilot_studio_generative_config"]["status"] == "unsupported"
    assert res["unsupported_surfaces"]["power_automate_flows"]["status"] == "unsupported"

    # 6. Security invariant: NEVER store data, content, prompts, secrets, or tokens
    serialized = json.dumps(res) + json.dumps(telemetry)
    for forbidden_str in (
        "SECRET_SYSTEM_PROMPT_DO_NOT_STORE",
        "SECRET_CONTENT_DO_NOT_STORE",
        "PROMPT_LEAK_IN_COMPONENT_DATA",
        "PROMPT_LEAK_IN_COMPONENT_CONTENT",
        "SHOULD_NOT_BE_STORED",
        "NEVER_STORE_SECRET",
        "tok-power-platform",
        "tok-dataverse-env1",
        "tok-dataverse-env3",
        "tok-graph-agent365",
    ):
        assert forbidden_str not in serialized
    for bot in res["copilot_studio_agents"]:
        assert "data" not in bot and "content" not in bot
        for comp in bot["components"]:
            assert "data" not in comp and "content" not in comp

    # 7. Correlation, Benchmarking, Normalization & Passports end-to-end
    workloads = correlate_ai_inventory({"power_platform": res}, {}, {})
    by_name = {w.name: w for w in workloads}
    assert "Public HR Assistant" in by_name
    assert "Internal IT Helper" in by_name
    assert "Contoso Sales Copilot Agent" in by_name
    assert by_name["Public HR Assistant"].service_kind == "copilot_studio"
    assert by_name["Contoso Sales Copilot Agent"].service_kind == "m365_agent"

    scored = [evaluate_workload(w, sample_config) for w in workloads]
    scored_by_name = {w.name: w for w in scored}

    hr_rules = {f.rule_id for f in scored_by_name["Public HR Assistant"].findings}
    assert hr_rules == {
        "PP1-COPILOT-NO-AUTH",
        "PP2-COPILOT-OPEN-ACCESS-POLICY",
        "PP3-COPILOT-KNOWLEDGE-SOURCES",
        "PP4-COPILOT-PUBLISHED-UNOWNED",
    }
    assert scored_by_name["Public HR Assistant"].risk_level == "CRITICAL"

    it_rules = {f.rule_id for f in scored_by_name["Internal IT Helper"].findings}
    assert it_rules == {"R10-SAFE-BASELINE"}
    assert scored_by_name["Internal IT Helper"].risk_level == "SAFE"

    summary = build_posture_summary(sample_config, sample_identity, scored, arm_data={"power_platform": res})
    assert summary.security_ops_posture.power_platform["status"] == "collected"

    assets = normalize_posture(summary, arm_data={"power_platform": res})
    assets_by_name = {a.name: a for a in assets}
    assert assets_by_name["Public HR Assistant"].asset_type == "bot_service"
    assert assets_by_name["Public HR Assistant"].service_kind == "copilot_studio"
    assert assets_by_name["Public HR Assistant"].owner is None
    assert len(assets_by_name["Public HR Assistant"].knowledge_sources) == 1
    assert assets_by_name["Public HR Assistant"].knowledge_sources[0].name == "HR SharePoint Policies"
    assert assets_by_name["Internal IT Helper"].owner is None
    assert assets_by_name["Internal IT Helper"].created_by_hint == "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    assert assets_by_name["Contoso Sales Copilot Agent"].asset_type == "workflow_agent"
    assert assets_by_name["Contoso Sales Copilot Agent"].service_kind == "m365_agent"

    passports = build_passports(summary, assets)
    assert all(p.classification == "AI_AGENT" for p in passports)
    assert "SECRET_SYSTEM_PROMPT_DO_NOT_STORE" not in json.dumps([a.model_dump() for a in assets])


# ---------------------------------------------------------------------------
# 3. Code tables, Entra non-duplication, and individual benchmark risk signals
# ---------------------------------------------------------------------------


def test_code_tables_cover_all_documented_codes():
    assert pp.AUTH_MODE_MAP == {
        1: "None",
        2: "Integrated",
        3: "Custom Entra ID",
        4: "Generic OAuth2",
    }
    assert pp.ACCESS_CONTROL_POLICY_MAP == {
        0: "Any",
        1: "Agent readers",
        2: "Group membership",
        3: "Any multi-tenant",
    }
    assert pp.BOT_COMPONENT_TYPE_MAP == {
        15: "Custom GPT",
        16: "Knowledge Source",
        17: "External Trigger",
        18: "Copilot Settings",
    }


def test_agent365_reuses_entra_agent_identities_without_duplicate_graph_call(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(pp.ENV_POWER_PLATFORM, "1")
    cred = _AudienceCred()
    seen_urls: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        url = unquote(str(req.url))
        seen_urls.append(url)
        if "api.powerplatform.com" in url:
            return httpx.Response(200, json={"value": []})
        if "/copilot/admin/catalog/packages" in url:
            return httpx.Response(
                200,
                json={"value": [{"id": "pkg-1", "displayName": "Support Copilot", "agentIdentityId": "ag-reused"}]},
            )
        if "/servicePrincipals/microsoft.graph.agentIdentity" in url:
            raise AssertionError("Duplicate Graph agentIdentity call must not happen when entra_identity is reused")
        if "/applications/microsoft.graph.agentIdentityBlueprint" in url:
            return httpx.Response(200, json={"value": []})
        if "/beta/agentRegistry/agentInstances" in url:
            return httpx.Response(404)
        raise AssertionError(url)

    precollected_entra = {
        "status": "collected",
        "agent_identities": [
            {
                "id": "ag-reused",
                "app_id": "app-reused",
                "display_name": "Reused Entra Agent ID",
                "service_principal_type": "AgentIdentity",
                "principal_kind": "agent_identity",
                "account_enabled": True,
                "tags": [],
                "created_at": "2026-12-01T00:00:00Z",
            }
        ],
    }
    telemetry: list[dict[str, Any]] = []
    res = pp.collect_power_platform_posture(
        cred,
        "tenant-1",
        telemetry,
        entra_identity=precollected_entra,
        transport=httpx.MockTransport(handler),
        sleep=lambda _s: None,
    )

    assert not any("microsoft.graph.agentIdentity" in u and "Blueprint" not in u for u in seen_urls)
    assert res["agent365"]["endpoint_status"]["agent_identities"] == "reused_from_entra_identity"
    assert res["agent365"]["agents"][0]["identity_matched"] is True
    assert res["agent365"]["agents"][0]["agent_identity"]["id"] == "ag-reused"
    assert any(
        t["api_or_table"] == "graph/servicePrincipals/microsoft.graph.agentIdentity" and "reused" in t["note"]
        for t in telemetry
    )


@pytest.mark.parametrize(
    "pp_meta,expected_rules",
    [
        # 1. Only authenticationmode == None (1)
        (
            {"authenticationmode": 1, "accesscontrolpolicy": 2, "publishedon": "2026-12-01", "owner_id": "own-1"},
            {"PP1-COPILOT-NO-AUTH"},
        ),
        # 2a. Only accesscontrolpolicy == Any (0)
        (
            {"authenticationmode": 2, "accesscontrolpolicy": 0, "publishedon": "2026-12-01", "owner_id": "own-1"},
            {"PP2-COPILOT-OPEN-ACCESS-POLICY"},
        ),
        # 2b. Only accesscontrolpolicy == Any multi-tenant (3)
        (
            {"authenticationmode": 3, "accesscontrolpolicy": 3, "publishedon": "", "owner_id": "own-1"},
            {"PP2-COPILOT-OPEN-ACCESS-POLICY"},
        ),
        # 3. Only knowledge sources present (componenttype 16)
        (
            {
                "authenticationmode": 2,
                "accesscontrolpolicy": 1,
                "publishedon": "2026-12-01",
                "owner_id": "own-1",
                "components": [{"botcomponentid": "k1", "componenttype": 16, "name": "Finance Docs"}],
            },
            {"PP3-COPILOT-KNOWLEDGE-SOURCES"},
        ),
        # 4a. Only published + unowned
        (
            {"authenticationmode": 4, "accesscontrolpolicy": 2, "publishedon": "2026-12-01", "owner_id": ""},
            {"PP4-COPILOT-PUBLISHED-UNOWNED"},
        ),
        # 4b. Unpublished + unowned must NOT trigger PP4
        (
            {"authenticationmode": 2, "accesscontrolpolicy": 2, "publishedon": "", "owner_id": ""},
            {"R10-SAFE-BASELINE"},
        ),
    ],
)
def test_individual_power_platform_benchmark_risk_signals(pp_meta: dict[str, Any], expected_rules: set[str]):
    wl = DiscoveredWorkload(
        id="copilot-test",
        name="copilot-test",
        resource_id="/providers/Microsoft.PowerPlatform/environments/e1/bots/b1",
        resource_type="microsoft.powerplatform/environments/bots",
        location="unitedstates",
        workload_kind="SINGLE_AGENT",
        cloud="azure",
        is_agent=True,
        app_insights_enabled=True,
        service_kind="copilot_studio",
        raw_evidence={"power_platform_agent": pp_meta},
    )
    scored = evaluate_workload(wl, "rg-demo")
    assert {f.rule_id for f in scored.findings} == expected_rules


# ---------------------------------------------------------------------------
# 4. Wiring in arm_discovery, registry, and capabilities report
# ---------------------------------------------------------------------------


def test_registry_and_capabilities_report_list_power_platform_opt_in(sample_config, sample_identity):
    entry = next(item for item in OUT_OF_SCOPE_ABOVE_READER if "Copilot Studio" in item["surface"])
    assert entry["status"] == "opt_in"
    assert entry["opt_in_env_var"] == "CONNECTOR_ENABLE_POWER_PLATFORM"
    assert "Power Platform reader" in entry["required_permission"]
    assert "CopilotPackages.Read.All" in entry["required_permission"]
    assert "AgentIdentity.Read.All" in entry["required_permission"]
    assert "AgentIdentityBlueprint.Read.All" in entry["required_permission"]
    assert "Power Automate" in entry["reader_boundary"]

    summary = build_posture_summary(sample_config, sample_identity, [])
    caps = build_capabilities_report(summary)
    assert caps.optional_dataplanes[0]["env_var"] == "CONNECTOR_ENABLE_FOUNDRY_DATAPLANE"
    pp_dp = next(d for d in caps.optional_dataplanes if d["env_var"] == "CONNECTOR_ENABLE_POWER_PLATFORM")
    assert pp_dp["enabled"] is False
    assert "https://api.powerplatform.com/.default" in pp_dp["scopes"]


def test_arm_discovery_wires_power_platform_disabled_by_default(monkeypatch: pytest.MonkeyPatch, sample_config):
    class FakeRGClient:
        def __init__(self, _cred):
            pass

        def resources(self, _req):
            return SimpleNamespace(data=[], skip_token=None)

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

    class FakeCogClient:
        def __init__(self, _cred, _sub, **_kw):
            pass

    monkeypatch.setattr(arm_discovery, "ResourceGraphClient", FakeRGClient)
    monkeypatch.setattr(arm_discovery, "AuthorizationManagementClient", FakeAuthClient)
    monkeypatch.setattr(arm_discovery, "MonitorManagementClient", FakeMonClient)
    monkeypatch.setattr(arm_discovery, "CognitiveServicesManagementClient", FakeCogClient)
    monkeypatch.setattr(arm_discovery, "get_bearer_token", lambda *_a, **_kw: None)

    arm_data = arm_discovery.discover_control_plane(sample_config)
    assert arm_data["power_platform"]["status"] == "disabled_by_default"
    assert any(
        t["collector"] == "power_platform" and t["status"] == "skipped" and "disabled_by_default" in t["note"]
        for t in arm_data["collector_telemetry"]
    )


def test_rbac_denied_and_transient_errors_never_abort_scan(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(pp.ENV_POWER_PLATFORM, "1")
    cred = _AudienceCred()

    # Case 1: 403 on all surfaces -> rbac_required, zero collector_errors, no exception
    def handler_403(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"error": {"code": "Forbidden"}})

    tel_403: list[dict[str, Any]] = []
    err_403: list[dict[str, str]] = []
    res_403 = pp.collect_power_platform_posture(
        cred,
        "tenant-1",
        tel_403,
        transport=httpx.MockTransport(handler_403),
        sleep=lambda _s: None,
        collector_errors=err_403,
    )
    assert res_403["status"] == "rbac_required"
    assert res_403["environments_status"] == "rbac_required"
    assert res_403["agent365"]["status"] == "rbac_required"
    assert err_403 == []
    assert any("rbac_required" in t["note"] for t in tel_403)

    # Case 2: 500 on Power Platform environments + 429 on Graph catalog -> isolated errors, no exception
    def handler_500_429(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "api.powerplatform.com" in url:
            return httpx.Response(500, json={"error": {"code": "InternalServerError"}})
        if "/copilot/admin/catalog/packages" in url:
            return httpx.Response(429, headers={"Retry-After": "0"})
        return httpx.Response(200, json={"value": []})

    tel_err: list[dict[str, Any]] = []
    err_list: list[dict[str, str]] = []
    res_err = pp.collect_power_platform_posture(
        cred,
        "tenant-1",
        tel_err,
        transport=httpx.MockTransport(handler_500_429),
        sleep=lambda _s: None,
        collector_errors=err_list,
    )
    assert res_err["environments_status"] == "error"
    assert res_err["agent365"]["status"] == "collected"  # other Graph endpoints still succeeded
    assert any(t["status"] == "error" for t in tel_err)
    assert any(t["status"] == "degraded" for t in tel_err)
    assert len(err_list) >= 2
