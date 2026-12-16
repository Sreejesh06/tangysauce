"""Regression tests for the Phase 1 live-correctness fixes.

Unlike most tests here, these run the real `discover_control_plane` parsing (only the
Azure SDK clients are faked), so a missing Resource Graph branch such as
`microsoft.operationalinsights/workspaces` can no longer be hidden by a mocked
`arm_data["workspaces"]`.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

import provider_contract
from analyzer.correlator import correlate_ai_inventory
from collectors import app_log_miner, arm_discovery
from conftest import FAKE_SUBSCRIPTION_ID
from models import DiscoveredWorkload
from normalizer import _canonical_owner, _collect_known_upns, normalize_posture

RG = f"/subscriptions/{FAKE_SUBSCRIPTION_ID}/resourceGroups/rg-aispm-demo"
AOAI_ID = f"{RG}/providers/Microsoft.CognitiveServices/accounts/aoai-x"
FOUNDRY_ID = f"{RG}/providers/Microsoft.CognitiveServices/accounts/foundry-x"
LAW_ID = f"{RG}/providers/Microsoft.OperationalInsights/workspaces/law-x"
LAW_GUID = "11111111-2222-3333-4444-555555555555"


def _row(rid: str, rtype: str, props: dict[str, Any] | None = None, **extra: Any) -> dict[str, Any]:
    return {
        "id": rid,
        "name": rid.rsplit("/", 1)[-1],
        "type": rtype,
        "subscriptionId": FAKE_SUBSCRIPTION_ID,
        "location": "uaenorth",
        "resourceGroup": "rg-aispm-demo",
        "properties": props or {},
        "tags": extra.pop("tags", {}),
        "systemData": {"createdBy": "owner@example.com"},
        **extra,
    }


ARG_ROWS = [
    _row(AOAI_ID, "microsoft.cognitiveservices/accounts", {"endpoint": "https://aoai-x.openai.azure.com/"}, kind="OpenAI"),
    _row(LAW_ID, "microsoft.operationalinsights/workspaces", {"customerId": LAW_GUID, "retentionInDays": 30}),
    _row(f"{RG}/providers/Microsoft.Network/virtualNetworks/vnet-x", "microsoft.network/virtualnetworks",
         {"addressSpace": {"addressPrefixes": ["10.0.0.0/16"]}, "subnets": [{"id": "subnet-a"}]}),
    _row(
        f"{RG}/providers/Microsoft.Network/networkSecurityGroups/nsg-x",
        "microsoft.network/networksecuritygroups",
        {
            "securityRules": [
                {"name": "deny-internet-443", "properties": {"priority": 100, "direction": "Outbound", "access": "Deny",
                 "protocol": "Tcp", "destinationAddressPrefix": "Internet", "destinationPortRange": "443"}},
                {"name": "ssh-any", "properties": {"priority": 110, "direction": "Inbound", "access": "Allow",
                 "protocol": "Tcp", "sourceAddressPrefix": "*", "destinationPortRange": "22"}},
            ]
        },
    ),
    # Flow logs live in NetworkWatcherRG; kept because the target is in the scoped RG.
    _row(f"/subscriptions/{FAKE_SUBSCRIPTION_ID}/resourceGroups/NetworkWatcherRG/providers/Microsoft.Network/networkWatchers/nw/flowLogs/fl-x",
         "microsoft.network/networkwatchers/flowlogs",
         {"enabled": True, "targetResourceId": f"{RG}/providers/Microsoft.Network/virtualNetworks/vnet-x"}),
    # ...and one targeting another RG is dropped.
    _row(f"/subscriptions/{FAKE_SUBSCRIPTION_ID}/resourceGroups/NetworkWatcherRG/providers/Microsoft.Network/networkWatchers/nw/flowLogs/fl-other",
         "microsoft.network/networkwatchers/flowlogs",
         {"enabled": True, "targetResourceId": f"/subscriptions/{FAKE_SUBSCRIPTION_ID}/resourceGroups/other-rg/providers/Microsoft.Network/virtualNetworks/v"}),
    _row(f"{RG}/providers/Microsoft.Storage/storageAccounts/stx", "microsoft.storage/storageaccounts",
         {"allowBlobPublicAccess": True}, sku={"name": "Standard_LRS"}),
    _row(f"{RG}/providers/Microsoft.Insights/components/appi-x", "microsoft.insights/components",
         {"WorkspaceResourceId": LAW_ID}),
]


class _FakeArg:
    def __init__(self, _cred: Any) -> None:
        pass

    def resources(self, req: Any) -> SimpleNamespace:
        data = ARG_ROWS if "Resources\n" in req.query and "SecurityResources" not in req.query and "AuthorizationResources" not in req.query else []
        return SimpleNamespace(data=data, skip_token=None)


class _FakeCog:
    def __init__(self, _cred: Any, _sub: str, **_kw: Any) -> None:
        dep = SimpleNamespace(
            name="gpt-41-mini",
            properties=SimpleNamespace(model=SimpleNamespace(name="gpt-4.1-mini", version="2025-04-14"), rai_policy_name="Custom-Strict"),
            sku=SimpleNamespace(name="GlobalStandard", capacity=10),
        )
        self.deployments = SimpleNamespace(list=lambda _rg, _n: [dep])
        # The account-level catalog includes built-ins that are not attached to anything.
        self.rai_policies = SimpleNamespace(
            list=lambda _rg, _n: [SimpleNamespace(name=n) for n in ("Microsoft.Default", "Microsoft.DefaultV2", "Custom-Strict")]
        )


class _FakeMon:
    def __init__(self, _cred: Any, _sub: str) -> None:
        self.diagnostic_settings = SimpleNamespace(list=lambda _rid: [SimpleNamespace(workspace_id=LAW_ID)])


class _FakeAuth:
    def __init__(self, _cred: Any, _sub: str) -> None:
        self.role_assignments = SimpleNamespace(list_for_scope=lambda _s: [])
        self.role_definitions = SimpleNamespace(get_by_id=lambda _i: SimpleNamespace(role_name="Reader"))


@pytest.fixture
def fake_azure_sdk(monkeypatch, sample_config):
    monkeypatch.setattr(arm_discovery, "ResourceGraphClient", _FakeArg)
    monkeypatch.setattr(arm_discovery, "CognitiveServicesManagementClient", _FakeCog)
    monkeypatch.setattr(arm_discovery, "MonitorManagementClient", _FakeMon)
    monkeypatch.setattr(arm_discovery, "AuthorizationManagementClient", _FakeAuth)
    monkeypatch.setattr(type(sample_config), "build_credential", lambda _self: object())
    return sample_config


def test_discovery_emits_log_analytics_workspace_with_customer_id(fake_azure_sdk):
    data = arm_discovery.discover_control_plane(fake_azure_sdk)
    assert [w["customer_id"] for w in data["workspaces"]] == [LAW_GUID]
    assert data["external_diagnostic_workspace_ids"] == []
    assert len(data["vnets"]) == 1 and data["vnets"][0]["subnet_ids"] == ["subnet-a"]
    assert len(data["flow_logs"]) == 1 and data["flow_logs"][0]["enabled"] is True
    assert data["storage_accounts"][0]["allow_blob_public_access"] is True
    assert data["app_insights_components"][0]["workspace_resource_id"] == LAW_ID
    nsg = data["nsgs"][0]
    assert nsg["allows_internet_outbound_443"] is False
    assert nsg["open_inbound_any_ports"] == ["22"]
    assert nsg["custom_outbound_deny_rules"] == ["deny-internet-443"]


def test_adapter_collect_passes_real_workspace_ids_to_log_stages(fake_azure_sdk, monkeypatch):
    """Only Stage 2/3 are stubbed: the workspace ids must come from real Stage 1 parsing."""
    seen: dict[str, Any] = {}
    monkeypatch.setattr(provider_contract, "mine_application_logs", lambda _c, ws, **_kw: seen.setdefault("logs", ws) and {})
    monkeypatch.setattr(provider_contract, "mine_network_flows", lambda _c, ws, hosts: seen.update(net=ws, hosts=hosts) or {})
    provider_contract.AzureProviderAdapter().collect(fake_azure_sdk)
    assert seen["logs"] == [LAW_GUID]
    assert seen["net"] == [LAW_GUID]
    assert seen["hosts"] == ["aoai-x.openai.azure.com"]


def test_metrics_use_real_names_take_alias_max_and_dedupe_across_workspaces():
    acc: dict[str, dict[str, float]] = {}
    rows = [
        {"MetricName": "ProcessedPromptTokens", "ResourceId": AOAI_ID.lower(), "Total": 100},
        {"MetricName": "GeneratedTokens", "ResourceId": AOAI_ID.lower(), "Total": 40},
        {"MetricName": "OutputTokens", "ResourceId": AOAI_ID.lower(), "Total": 38},  # alias of completion: max, not sum
        {"MetricName": "BlockedCalls", "ResourceId": AOAI_ID.lower(), "Total": 3},
        {"MetricName": "GeneratedCompletionTokens", "ResourceId": AOAI_ID.lower(), "Total": 999},  # not a real metric
        {"MetricName": "InputTokens", "ResourceId": FOUNDRY_ID.lower(), "Total": 10},
    ]
    for r in rows + rows[:2]:  # the same series exported to a second workspace
        app_log_miner._merge_metric_row(acc, r)
    out = app_log_miner._finalize_metrics(acc)
    assert out["by_resource"][AOAI_ID.lower()] == {"prompt_tokens": 100, "completion_tokens": 40, "blocked_calls": 3}
    assert out["prompt_tokens"] == 110 and out["completion_tokens"] == 40
    assert "GeneratedCompletionTokens" not in app_log_miner.AOAI_METRICS_KQL
    assert '"GeneratedTokens"' in app_log_miner.AOAI_METRICS_KQL


def _acct(rid: str, name: str, deployments: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {
        "id": rid,
        "name": name,
        "type": "microsoft.cognitiveservices/accounts",
        "location": "uaenorth",
        "endpoint": f"https://{name}.openai.azure.com/",
        "diagnostic_settings_enabled": True,
        "deployments": deployments if deployments is not None else [],
        "rai_policies": ["Microsoft.Default", "Microsoft.DefaultV2"],
        "service_category": "azure_openai",
    }


def test_correlator_attributes_metrics_per_account_and_invents_no_models():
    arm = {
        "ai_accounts": [
            _acct(AOAI_ID, "aoai-x", [{"name": "gpt-41-mini", "model_name": "gpt-4.1-mini", "rai_policy": "Custom-Strict"}]),
            _acct(FOUNDRY_ID, "foundry-x"),
        ]
    }
    logs = {
        "aoai_metrics": {
            "prompt_tokens": 110,
            "completion_tokens": 40,
            "by_resource": {AOAI_ID.lower(): {"prompt_tokens": 100, "completion_tokens": 40, "total_calls": 7}},
        }
    }
    wls = {w.name: w for w in correlate_ai_inventory(arm, logs, {})}
    assert (wls["aoai-x"].tokens_in_24h, wls["aoai-x"].tokens_out_24h, wls["aoai-x"].call_count_24h) == (100, 40, 7)
    assert (wls["foundry-x"].tokens_in_24h, wls["foundry-x"].tokens_out_24h) == (0, 0)
    assert wls["foundry-x"].models == []  # no deployments -> no fabricated model


def test_guardrails_are_attached_deployment_policies_and_inherited_by_callers(sample_config, sample_identity):
    from analyzer.benchmark_engine import build_posture_summary

    acct = _acct(AOAI_ID, "aoai-x", [{"name": "gpt-41-mini", "model_name": "gpt-4.1-mini", "rai_policy": "Custom-Strict"}])
    arm = {"ai_accounts": [acct]}
    caller = DiscoveredWorkload(
        id="ca-agent",
        name="ca-agent",
        resource_id=f"{RG}/providers/Microsoft.App/containerApps/ca-agent",
        resource_type="microsoft.app/containerapps",
        location="uaenorth",
        workload_kind="DECLARED_AGENT",
        is_agent=True,
        models=["gpt-4.1-mini"],
        network_egress_hosts=["aoai-x.openai.azure.com", "api.groq.com"],
        raw_evidence={"arm_compute": {"tags": {"owner": "owner"}, "created_by": "owner@example.com"}},
    )
    wls = [*correlate_ai_inventory(arm, {}, {}), caller]
    summary = build_posture_summary(sample_config, sample_identity, wls, arm_data=arm)
    recs = {r.name: r for r in normalize_posture(summary, arm_data=arm)}

    acct_guard = recs["aoai-x"].guardrails_attached
    assert [g["name"] for g in acct_guard] == ["Custom-Strict"]  # not the unattached built-in catalog
    caller_guard = recs["ca-agent"].guardrails_attached
    assert [(g["name"], g["account"], g["evidence"]) for g in caller_guard] == [("Custom-Strict", "aoai-x", "egress_to_account")]
    assert recs["ca-agent"].owner == "owner@example.com"  # bare alias resolved to the observed UPN


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Owner@Example.com", ("owner@example.com", "upn")),
        ("owner", ("owner@example.com", "alias_resolved")),
        ("CORP\\owner", ("owner@example.com", "alias_resolved")),
        ("9f1c2c3e-1111-4222-8333-444455556666", ("9f1c2c3e-1111-4222-8333-444455556666", "principal_id")),
        ("someone-else", ("someone-else", "unresolved")),
        ("", (None, "unresolved")),
    ],
)
def test_canonical_owner(raw, expected):
    assert _canonical_owner(raw, {"owner": "owner@example.com"}) == expected


def test_ambiguous_alias_is_not_resolved():
    arm = {"x": [{"created_by": "dev@a.com"}, {"created_by": "dev@b.com"}]}
    assert _collect_known_upns(arm, []) == {}
