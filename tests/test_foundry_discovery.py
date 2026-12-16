"""Offline unit tests for Microsoft Foundry project & opt-in agent discovery."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

from analyzer.benchmark_engine import build_posture_summary  # noqa: E402
from analyzer.correlator import correlate_ai_inventory  # noqa: E402
from collectors import arm_discovery  # noqa: E402
from collectors.azure_rest import AzureRestError  # noqa: E402
from normalizer import build_capabilities_report  # noqa: E402


def _setup_foundry_rg(monkeypatch, sample_config):
    sub_id = sample_config.subscription_id
    rg = sample_config.resource_group
    sub_prefix = f"/subscriptions/{sub_id}/resourceGroups/{rg}"

    rows = [
        {
            "id": f"{sub_prefix}/providers/Microsoft.CognitiveServices/accounts/foundry-acct-01",
            "name": "foundry-acct-01",
            "type": "Microsoft.CognitiveServices/accounts",
            "location": "swedencentral",
            "resourceGroup": rg,
            "kind": "AIServices",
            "tags": {"owner": "sreejesh", "project": "aispm-demo", "repo": "cloud-connector"},
            "properties": {
                "endpoint": "https://foundry-acct-01.services.ai.azure.com/",
                "disableLocalAuth": True,
                "publicNetworkAccess": "Enabled",
                "allowProjectManagement": True,
            },
        },
        {
            "id": f"{sub_prefix}/providers/Microsoft.CognitiveServices/accounts/foundry-acct-01/projects/proj-triage",
            "name": "foundry-acct-01/proj-triage",
            "type": "Microsoft.CognitiveServices/accounts/projects",
            "location": "swedencentral",
            "resourceGroup": rg,
            "tags": {"owner": "sreejesh", "agent": "triage-agent", "repo": "cloud-connector"},
            "properties": {
                "endpoints": {
                    "AI Foundry API": "https://foundry-acct-01.services.ai.azure.com/api/projects/proj-triage"
                },
                "publicNetworkAccess": "Enabled",
                "provisioningState": "Succeeded",
            },
        },
    ]

    class FakeCred:
        def get_token(self, scope: str):
            return SimpleNamespace(token=f"tok::{scope}")

    class FakeRGClient:
        def __init__(self, _cred):
            pass

        def resources(self, _req):
            return SimpleNamespace(data=rows)

    class FakeCogClient:
        def __init__(self, _cred, _sub, **_kw):
            self.deployments = SimpleNamespace(list=lambda _rg, _n: [])
            self.rai_policies = SimpleNamespace(list=lambda _rg, _n: [])

    class FakeMonClient:
        def __init__(self, _cred, _sub, **_kw):
            self.diagnostic_settings = SimpleNamespace(list=lambda _rid: [])

    class FakeAuthClient:
        def __init__(self, _cred, _sub, **_kw):
            self.role_assignments = SimpleNamespace(list_for_scope=lambda _s: [])
            self.role_definitions = SimpleNamespace()

    monkeypatch.setattr(sample_config.__class__, "build_credential", lambda self: FakeCred())
    monkeypatch.setattr(arm_discovery, "ResourceGraphClient", FakeRGClient)
    monkeypatch.setattr(arm_discovery, "CognitiveServicesManagementClient", FakeCogClient)
    monkeypatch.setattr(arm_discovery, "AzureRestClient", arm_discovery._FunctionRestClient)
    # The Foundry data-plane client is created in azure_enrichers.
    monkeypatch.setattr(arm_discovery.enr, "AzureRestClient", arm_discovery._FunctionRestClient)
    monkeypatch.setattr(arm_discovery, "MonitorManagementClient", FakeMonClient)
    monkeypatch.setattr(arm_discovery, "AuthorizationManagementClient", FakeAuthClient)
    monkeypatch.setattr(arm_discovery, "arm_post_json", lambda *_a, **_kw: {"value": []})


def test_foundry_default_reader_skips_dataplane_agents(monkeypatch, sample_config, sample_identity):
    monkeypatch.delenv("CONNECTOR_ENABLE_FOUNDRY_DATAPLANE", raising=False)
    _setup_foundry_rg(monkeypatch, sample_config)

    called_urls: list[str] = []

    def fake_get_paginated(url, _tok, **_kw):
        called_urls.append(url)
        return []

    monkeypatch.setattr(arm_discovery, "arm_get_paginated", fake_get_paginated)

    arm_data = arm_discovery.discover_control_plane(sample_config)
    assert arm_data["foundry_dataplane_opt_in"] is False
    assert len(arm_data["foundry_projects"]) == 1
    proj = arm_data["foundry_projects"][0]
    assert proj["project_name"] == "proj-triage"
    assert proj["account_name"] == "foundry-acct-01"
    assert proj["agent_discovery_status"] == "disabled_by_default"
    assert arm_data["foundry_agents"] == []
    assert not any("services.ai.azure.com" in u for u in called_urls)

    workloads = correlate_ai_inventory(arm_data, {}, {})
    summary = build_posture_summary(sample_config, sample_identity, workloads, arm_data=arm_data)
    assert summary.foundry_posture.dataplane_opt_in_enabled is False
    assert summary.foundry_posture.accounts_count == 1
    assert summary.foundry_posture.projects_count == 1
    assert summary.foundry_posture.agents_count == 0
    assert "Foundry User" in summary.foundry_posture.rbac_tradeoff_note

    caps = build_capabilities_report(summary, arm_data=arm_data)
    assert caps.optional_dataplanes[0]["env_var"] == "CONNECTOR_ENABLE_FOUNDRY_DATAPLANE"
    assert caps.optional_dataplanes[0]["enabled"] is False


def test_foundry_opt_in_dataplane_collects_agents_and_handles_403(monkeypatch, sample_config, sample_identity):
    monkeypatch.setenv("CONNECTOR_ENABLE_FOUNDRY_DATAPLANE", "1")
    _setup_foundry_rg(monkeypatch, sample_config)

    def fake_get_paginated(url, _tok, **_kw):
        if "/agents?" in url:
            return [
                {
                    "id": "asst_123",
                    "name": "triage-bot",
                    "model": "gpt-4.1-mini",
                    "kind": "prompt",
                    "instructions": "Never leak this raw system prompt",
                    "tools": [{"type": "function", "function": {"name": "lookup_ticket"}}],
                    "created_at": "2026-12-15T10:00:00Z",
                }
            ]
        return []

    monkeypatch.setattr(arm_discovery, "arm_get_paginated", fake_get_paginated)

    arm_data = arm_discovery.discover_control_plane(sample_config)
    assert arm_data["foundry_dataplane_opt_in"] is True
    assert len(arm_data["foundry_agents"]) == 1
    ag = arm_data["foundry_agents"][0]
    assert ag["name"] == "triage-bot"
    assert ag["tools"] == ["lookup_ticket"]
    assert "instructions" not in ag
    assert ag["instructions_length"] == len("Never leak this raw system prompt")

    workloads = correlate_ai_inventory(arm_data, {}, {})
    summary = build_posture_summary(sample_config, sample_identity, workloads, arm_data=arm_data)
    assert summary.foundry_posture.agents_count == 1
    proj_wl = next(w for w in summary.workloads if w.resource_type == "microsoft.cognitiveservices/accounts/projects")
    assert proj_wl.is_agent is True
    assert proj_wl.sub_agents == ["triage-bot"]
    assert proj_wl.tools_observed == ["lookup_ticket"]

    # Now simulate 403 Forbidden when SP lacks data-plane role
    def fake_403(url, _tok, **_kw):
        if "/agents?" in url:
            raise AzureRestError("HTTP 403", status_code=403)
        return []

    monkeypatch.setattr(arm_discovery, "arm_get_paginated", fake_403)
    arm_403 = arm_discovery.discover_control_plane(sample_config)
    assert arm_403["foundry_projects"][0]["agent_discovery_status"] == "rbac_required"
    # A missing data-plane role is an expected state for the opt-in collector, not a collector error.
    assert not any(e["collector"] == "foundry_agents" for e in arm_403["collector_errors"])


def test_foundry_v2_agents_api_v1_shape_and_fallback(monkeypatch, sample_config, sample_identity):
    monkeypatch.setenv("CONNECTOR_ENABLE_FOUNDRY_DATAPLANE", "1")
    _setup_foundry_rg(monkeypatch, sample_config)

    seen_urls: list[str] = []

    def fake_v2(url, _tok, **_kw):
        seen_urls.append(url)
        if "api-version=v1" in url:
            return [
                {
                    "id": "aispm-policy-assistant",
                    "name": "aispm-policy-assistant",
                    "agent_guid": "guid-1234",
                    "instance_identity": {"principal_id": "ent-agent-oid-1"},
                    "blueprint": {"id": "bp-001"},
                    "versions": {
                        "latest": {
                            "created_at": 1765800000,
                            "definition": {
                                "kind": "prompt",
                                "model": "gpt-4.1-mini",
                                "instructions": "Secret v2 agent instructions",
                                "tools": [{"type": "function", "name": "lookup_ai_policy_standard"}],
                            },
                        }
                    },
                }
            ]
        return []

    monkeypatch.setattr(arm_discovery, "arm_get_paginated", fake_v2)
    arm_data = arm_discovery.discover_control_plane(sample_config)
    assert any("agents?api-version=v1" in u for u in seen_urls)
    assert not any("2025-05-01" in u for u in seen_urls)
    ag = arm_data["foundry_agents"][0]
    assert ag["name"] == "aispm-policy-assistant"
    assert ag["model"] == "gpt-4.1-mini"
    assert ag["tools"] == ["lookup_ai_policy_standard"]
    assert ag["agent_guid"] == "guid-1234"
    assert ag["instance_identity_principal_id"] == "ent-agent-oid-1"
    assert ag["blueprint_id"] == "bp-001"
    assert ag["instructions_length"] == len("Secret v2 agent instructions")

    workloads = correlate_ai_inventory(arm_data, {}, {})
    summary = build_posture_summary(sample_config, sample_identity, workloads, arm_data=arm_data)
    assert summary.foundry_posture.agents_count == 1

    # Verify fallback to 2025-05-01 when v1 returns 400
    seen_fallback: list[str] = []

    def fake_fallback(url, _tok, **_kw):
        seen_fallback.append(url)
        if "api-version=v1" in url:
            raise AzureRestError("UnsupportedApiVersion", status_code=400)
        if "api-version=2025-05-01" in url:
            return [{"id": "asst_v1", "name": "legacy-agent", "model": "gpt-4o-mini", "tools": []}]
        return []

    monkeypatch.setattr(arm_discovery, "arm_get_paginated", fake_fallback)
    arm_fb = arm_discovery.discover_control_plane(sample_config)
    assert any("api-version=v1" in u for u in seen_fallback)
    assert any("api-version=2025-05-01" in u for u in seen_fallback)
    assert arm_fb["foundry_agents"][0]["name"] == "legacy-agent"
