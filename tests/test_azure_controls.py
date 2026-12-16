"""Unit and API tests for Azure advisory control generators, planner, and gated quarantine executor.

All ARM HTTP calls use `httpx.MockTransport` and fake credentials — nothing contacts real Azure.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi.testclient import TestClient

import collectors.arm_discovery as arm_discovery
import demo_replay
import main as connector_main
from controls.azure import ControlRefused, build_control_plan, execute_quarantine, plan_quarantine
from controls.azure import generators as g
from controls.azure import quarantine as q
from controls.gcp import build_control_plan as build_gcp_control_plan

SUB_ID = "a1b2c3d4-0000-4000-8000-000000000001"
SUB_SCOPE = f"/subscriptions/{SUB_ID}"
RG = "rg-aispm-demo"
RG_SCOPE = f"{SUB_SCOPE}/resourceGroups/{RG}"
MG_SCOPE = "/providers/Microsoft.Management/managementGroups/mg-ai-prod"
PRINCIPAL_ID = "00000000-2222-4000-8000-000000000021"
READER_CLIENT_ID = "11111111-1111-4111-8111-111111111111"
WRITE_CLIENT_ID = "22222222-2222-4222-8222-222222222222"
TENANT_ID = "33333333-3333-4333-8333-333333333333"
ISO_UTC_RX = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def _exploding_transport() -> httpx.MockTransport:
    def _fail(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"Unexpected HTTP call: {request.method} {request.url}")

    return httpx.MockTransport(_fail)


# ------------------------------------------------------------------ generators
def test_azure_policy_generators_match_bicep_and_reject_bad_inputs():
    dla = g.policy_disable_local_auth(SUB_SCOPE)
    assert dla["scope"] == SUB_SCOPE
    assert dla["policy_assignment"]["properties"]["parameters"]["effect"]["value"] == "Audit"
    assert dla["policy_definition"]["properties"]["policyRule"]["if"]["allOf"][1]["field"] == (
        "Microsoft.CognitiveServices/accounts/disableLocalAuth"
    )

    pna = g.policy_no_public_network_access(RG_SCOPE, effect="Deny")
    assert pna["policy_assignment"]["properties"]["parameters"]["effect"]["value"] == "Deny"
    pna_blob = json.dumps(pna["policy_definition"]["properties"]["policyRule"])
    assert "Microsoft.CognitiveServices/accounts/publicNetworkAccess" in pna_blob
    assert "Microsoft.MachineLearningServices/workspaces/publicNetworkAccess" in pna_blob
    assert "Microsoft.Search/searchServices/publicNetworkAccess" in pna_blob

    locs = g.policy_allowed_locations(MG_SCOPE, ["UAE North".replace(" ", ""), "EastUS", "eastus"])
    assert locs["policy_assignment"]["properties"]["parameters"]["listOfAllowedLocations"]["value"] == [
        "eastus",
        "uaenorth",
    ]

    tags = g.policy_required_tags(SUB_SCOPE)
    tags_blob = json.dumps(tags["policy_definition"]["properties"]["policyRule"])
    for key in g.REQUIRED_TAGS:
        assert f"tags['{key}']" in tags_blob
    single = g.policy_required_tags(SUB_SCOPE, ["owner"])
    assert single["policy_definition"]["properties"]["policyRule"]["if"]["allOf"][1] == {
        "field": "tags['owner']",
        "exists": False,
    }

    bad_calls = [
        lambda: g.policy_disable_local_auth("/subscriptions/not-a-uuid"),
        lambda: g.policy_disable_local_auth(f"{SUB_SCOPE}/../other"),
        lambda: g.policy_disable_local_auth(f"{SUB_SCOPE}\n"),
        lambda: g.policy_disable_local_auth(SUB_SCOPE, effect="Allow"),
        lambda: g.policy_disable_local_auth(SUB_SCOPE, assignment_name="bad/name"),
        lambda: g.policy_no_public_network_access("https://management.azure.com/subscriptions/" + SUB_ID),
        lambda: g.policy_allowed_locations(SUB_SCOPE, []),
        lambda: g.policy_allowed_locations(SUB_SCOPE, ["*"]),
        lambda: g.policy_allowed_locations(SUB_SCOPE, ["east us"]),
        lambda: g.policy_allowed_locations(SUB_SCOPE, ["eastus\n"]),
        lambda: g.policy_required_tags(SUB_SCOPE, []),
        lambda: g.policy_required_tags(SUB_SCOPE, ["owner'] || true"]),
        lambda: g.policy_required_tags(SUB_SCOPE, ["bad tag"]),
    ]
    for call in bad_calls:
        with pytest.raises(ValueError):
            call()


def test_apim_xml_generator_round_trips_with_arm_discovery_parser():
    doc = g.apim_ai_gateway_policy_xml(
        tokens_per_minute=25000,
        content_safety_backend_id="content-safety-prod",
        metric_namespace="aispm-prod",
        shield_prompt=True,
        category_threshold=2,
    )
    xml_text = doc["xml"]
    assert doc["properties"]["value"] == xml_text
    assert doc["format"] == "rawxml"

    # Must be syntactically valid XML and recognised by arm_discovery._parse_apim_policy_xml
    root = ET.fromstring(xml_text)
    assert root.tag == "policies"
    parsed = arm_discovery._parse_apim_policy_xml(xml_text)
    assert parsed["present"] is True
    assert parsed["token_limit_enabled"] is True
    assert parsed["content_safety_enabled"] is True
    assert parsed["emit_token_metric_enabled"] is True
    assert parsed["managed_identity_backend_enabled"] is True
    assert {"llm-token-limit", "llm-content-safety", "llm-emit-token-metric"} <= set(parsed["policy_elements"])

    for bad in (
        lambda: g.apim_ai_gateway_policy_xml(tokens_per_minute=0),
        lambda: g.apim_ai_gateway_policy_xml(tokens_per_minute=True),
        lambda: g.apim_ai_gateway_policy_xml(category_threshold=3),
        lambda: g.apim_ai_gateway_policy_xml(content_safety_backend_id='bad" /><inject'),
        lambda: g.apim_ai_gateway_policy_xml(metric_namespace="bad namespace"),
    ):
        with pytest.raises(ValueError):
            bad()


def test_firewall_nsg_and_least_privilege_role_generators():
    fw = g.azure_firewall_ai_allowlist(
        "aispm-egress",
        ["AOAI.OpenAI.Azure.com.", "*.services.ai.azure.com"],
        source_addresses=["10.40.0.0/23"],
        priority=200,
        blocked_fqdns=["api.openai.com"],
    )
    colls = fw["properties"]["ruleCollections"]
    assert [c["action"]["type"] for c in colls] == ["Allow", "Deny"]
    assert colls[0]["priority"] < colls[1]["priority"]
    assert colls[0]["rules"][0]["targetFqdns"] == ["*.services.ai.azure.com", "aoai.openai.azure.com"]
    assert colls[1]["rules"][0]["targetFqdns"] == ["api.openai.com"]

    nsg = g.nsg_deny_outbound_internet_rule(priority=250, source_address_prefix="10.40.0.0/23", destination_port_range="443", protocol="Tcp")
    np = nsg["properties"]
    assert np["direction"] == "Outbound" and np["access"] == "Deny" and np["destinationAddressPrefix"] == "Internet"
    assert np["sourceAddressPrefix"] == "10.40.0.0/23" and np["destinationPortRange"] == "443" and np["protocol"] == "Tcp"

    aoai_scope = f"{SUB_SCOPE}/resourcegroups/{RG}/providers/Microsoft.CognitiveServices/accounts/aoai-prod"
    role = g.least_privilege_openai_role(aoai_scope, PRINCIPAL_ID)
    assert role["recommended_role"]["name"] == "Cognitive Services OpenAI User"
    assert role["recommended_role"]["role_definition_guid"] == "5e0bd9bd-7b93-4f28-af87-19fc36ad61bd"
    assert role["replace_overprivileged_roles"] == ["Contributor"]
    assert role["role_assignment"]["properties"]["principalId"] == PRINCIPAL_ID

    for bad in (
        lambda: g.azure_firewall_ai_allowlist("aispm-egress", []),
        lambda: g.azure_firewall_ai_allowlist("aispm-egress", ["*"]),
        lambda: g.azure_firewall_ai_allowlist("aispm-egress", ["https://api.openai.com/v1"]),
        lambda: g.azure_firewall_ai_allowlist("aispm-egress", ["api.openai.com"], source_addresses=["10.0.0.1"]),
        lambda: g.azure_firewall_ai_allowlist("aispm-egress", ["api.openai.com"], priority=99),
        lambda: g.azure_firewall_ai_allowlist("bad/name", ["api.openai.com"]),
        lambda: g.nsg_deny_outbound_internet_rule(priority=4097),
        lambda: g.nsg_deny_outbound_internet_rule(source_address_prefix="Internet"),
        lambda: g.nsg_deny_outbound_internet_rule(destination_port_range="500-400"),
        lambda: g.nsg_deny_outbound_internet_rule(destination_port_range="70000"),
        lambda: g.nsg_deny_outbound_internet_rule(protocol="GRE"),
        lambda: g.least_privilege_openai_role(aoai_scope, "not-a-guid"),
        lambda: g.least_privilege_openai_role("/subscriptions/bad", PRINCIPAL_ID),
        lambda: g.least_privilege_openai_role(aoai_scope, PRINCIPAL_ID, principal_type="Everyone"),
        lambda: g.least_privilege_openai_role(aoai_scope, PRINCIPAL_ID, remove_roles=["bad;role"]),
    ):
        with pytest.raises(ValueError):
            bad()


# ------------------------------------------------------------------ planner
def test_planner_on_demo_summary_matches_gcp_shape_and_never_guesses(monkeypatch):
    for key in (
        "AZURE_CONTROL_SCOPE",
        "AZURE_APPROVED_LOCATIONS",
        "AZURE_APPROVED_EGRESS_DOMAINS",
        "AZURE_BLOCKED_EGRESS_DOMAINS",
        "AZURE_CONTROL_ENABLED",
        "AZURE_POLICY_EFFECT",
    ):
        monkeypatch.delenv(key, raising=False)

    summary = demo_replay.get_demo_active_posture()
    plan = build_control_plan(summary)
    gcp_plan = build_gcp_control_plan(SimpleNamespace(workloads=[]))

    assert set(plan.keys()) == set(gcp_plan.keys())
    assert {"workload_items", "organization", "needs_configuration", "unverified"} <= set(plan.keys())
    assert plan["advisory_only"] is True and plan["execution_enabled"] is False
    assert "policy_disable_local_auth" not in plan["organization"]
    assert "azure_firewall_allowlist" not in plan["organization"]["egress"]
    assert {
        "AZURE_CONTROL_SCOPE",
        "AZURE_APPROVED_LOCATIONS and AZURE_CONTROL_SCOPE",
        "AZURE_APPROVED_EGRESS_DOMAINS",
    } <= set(plan["needs_configuration"])
    assert "apim_ai_gateway_policy" in plan["organization"]
    assert "nsg_deny_outbound_internet" in plan["organization"]

    # Demo Azure findings mapped; R10-SAFE-BASELINE (passed=True) is excluded
    mapped_rules = {i["rule_id"] for i in plan["workload_items"]}
    assert {"R1-GOAL-HIJACK", "R4-OVERPRIV-RBAC", "R4-LOCAL-KEY-AUTH", "R8-SHADOW-EGRESS", "R9-DARK-AI-BLINDSPOT"} <= mapped_rules
    assert "R10-SAFE-BASELINE" not in mapped_rules
    assert all(i["advisory_only"] is True for i in plan["workload_items"])

    rbac_item = next(i for i in plan["workload_items"] if i["rule_id"] == "R4-OVERPRIV-RBAC")
    assert rbac_item["generated"]["recommended_role"]["name"] == "Cognitive Services OpenAI User"
    assert "Cognitive Services Contributor" in rbac_item["generated"]["replace_overprivileged_roles"]

    # With explicit approvals configured, policy assignments and Firewall allow-list appear
    monkeypatch.setenv("AZURE_CONTROL_SCOPE", SUB_SCOPE)
    monkeypatch.setenv("AZURE_APPROVED_LOCATIONS", "uaenorth,swedencentral")
    monkeypatch.setenv("AZURE_APPROVED_EGRESS_DOMAINS", "aoai-aispm-a1b2c3.openai.azure.com")
    configured = build_control_plan(summary)
    assert configured["needs_configuration"] == []
    assert configured["organization"]["policy_disable_local_auth"]["policy_assignment"]["properties"]["parameters"]["effect"]["value"] == "Audit"
    assert "policy_no_public_network_access" in configured["organization"]
    assert "policy_allowed_locations" in configured["organization"]
    assert "policy_required_tags" in configured["organization"]
    assert "azure_firewall_allowlist" in configured["organization"]["egress"]


def test_planner_maps_extended_azure_rules_and_skips_other_clouds():
    f = lambda rid: SimpleNamespace(rule_id=rid, passed=False)  # noqa: E731
    az = SimpleNamespace(
        cloud="azure",
        id="w-az",
        name="apim-gw",
        resource_id=f"{RG_SCOPE}/providers/Microsoft.ApiManagement/service/apim-gw",
        managed_identity_roles=[],
        raw_evidence={},
        findings=[
            f("R11-NO-DIAGNOSTIC-LOGS"),
            f("R12-UNTAGGED-SHADOW-AI"),
            f("R13-AZURE-POLICY-NONCOMPLIANT"),
            f("R14-AML-NO-DATA-COLLECTION"),
            f("R15-AML-NO-DRIFT-MONITOR"),
            f("R16-APIM-AI-POLICY-GAP"),
            f("R17-ACTIVE-DEFENDER-ALERT"),
            SimpleNamespace(rule_id="R10-SAFE-BASELINE", passed=True),
        ],
    )
    gcp = SimpleNamespace(cloud="gcp", id="w-gcp", name="g", findings=[f("R8-SHADOW-EGRESS")], raw_evidence={})
    items = build_control_plan(SimpleNamespace(workloads=[az, gcp]))["workload_items"]
    assert len(items) == 7
    assert {i["workload_id"] for i in items} == {"w-az"}
    apim_item = next(i for i in items if i["rule_id"] == "R16-APIM-AI-POLICY-GAP")
    assert arm_discovery._parse_apim_policy_xml(apim_item["generated"]["xml"])["token_limit_enabled"] is True


# ------------------------------------------------------------------ quarantine gates & execution
def _cfg() -> SimpleNamespace:
    return SimpleNamespace(client_id=READER_CLIENT_ID)


def test_plan_quarantine_validation_and_fingerprint():
    p1 = plan_quarantine(kind="cognitive_services_account", subscription_id=SUB_ID, resource_group=RG, name="aoai-prod")
    p2 = plan_quarantine(kind="cognitive_services_account", subscription_id=SUB_ID, resource_group=RG, name="aoai-prod")
    p3 = plan_quarantine(kind="cognitive_services_account", subscription_id=SUB_ID, resource_group=RG, name="aoai-other")
    assert p1["fingerprint"] == p2["fingerprint"]
    assert p1["fingerprint"] != p3["fingerprint"]
    assert [s["op"] for s in p1["steps"]] == ["tags.merge_quarantine", "cognitive_services.disable_public_access"]

    web_safe = plan_quarantine(kind="web_app", subscription_id=SUB_ID, resource_group=RG, name="fn-ai")
    assert not any(s.get("destructive") for s in web_safe["steps"])
    web_dest = plan_quarantine(kind="web_app", subscription_id=SUB_ID, resource_group=RG, name="fn-ai", allow_destructive=True)
    assert [s["op"] for s in web_dest["steps"]] == ["tags.merge_quarantine", "web_app.disable_public_access", "web_app.stop"]
    assert web_dest["steps"][-1]["destructive"] is True

    bad_cases: list[dict[str, Any]] = [
        {"kind": "storage_account", "subscription_id": SUB_ID, "resource_group": RG, "name": "x"},
        {"kind": "web_app", "subscription_id": "not-a-uuid", "resource_group": RG, "name": "x"},
        {"kind": "web_app", "subscription_id": SUB_ID, "resource_group": "../rg", "name": "x"},
        {"kind": "web_app", "subscription_id": SUB_ID, "resource_group": RG, "name": "x/y"},
        {"kind": "ml_online_endpoint", "subscription_id": SUB_ID, "resource_group": RG, "name": "ep-1"},
        {"kind": "ml_online_endpoint", "subscription_id": SUB_ID, "resource_group": RG, "name": "ep-1", "workspace_name": "../ws"},
        {"kind": "web_app", "subscription_id": SUB_ID, "resource_group": RG, "name": "x", "timestamp": "bad-ts"},
    ]
    for bad_kw in bad_cases:
        with pytest.raises(ValueError):
            plan_quarantine(**bad_kw)


def test_every_gate_refuses_independently_with_zero_http_calls(monkeypatch):
    plan = plan_quarantine(kind="cognitive_services_account", subscription_id=SUB_ID, resource_group=RG, name="aoai-prod")
    transport = _exploding_transport()

    # Gate 1: AZURE_CONTROL_ENABLED off (refuses even dry run)
    monkeypatch.delenv("AZURE_CONTROL_ENABLED", raising=False)
    with pytest.raises(ControlRefused, match="disabled"):
        execute_quarantine(_cfg(), plan, confirm_token="", dry_run=True, transport=transport, token_provider=lambda c: "tok")

    # Dry run default makes ZERO HTTP calls and ZERO credential calls
    monkeypatch.setenv("AZURE_CONTROL_ENABLED", "true")
    called_token = False

    def _no_token(_cfg: Any) -> str:
        nonlocal called_token
        called_token = True
        return "tok"

    dry = execute_quarantine(_cfg(), plan, confirm_token="", transport=transport, token_provider=_no_token)
    assert dry["dry_run"] is True and dry["fingerprint"] == plan["fingerprint"]
    assert all(s["status"] == "would_run" for s in dry["steps"])
    assert called_token is False

    # Gate 2: missing confirm_token
    with pytest.raises(ControlRefused, match="confirm_token"):
        execute_quarantine(_cfg(), plan, confirm_token="", dry_run=False, transport=transport, token_provider=lambda c: "tok")

    # Gate 3: confirm_token fingerprint mismatch
    with pytest.raises(ControlRefused, match="confirm_token"):
        execute_quarantine(_cfg(), plan, confirm_token="0000000000000000", dry_run=False, transport=transport, token_provider=lambda c: "tok")

    # Gate 3b: plan tampered after fingerprint
    tampered = {**plan, "steps": [{**plan["steps"][0], "body": {"operation": "Delete"}}]}
    with pytest.raises(ControlRefused, match="modified"):
        execute_quarantine(_cfg(), tampered, confirm_token=plan["fingerprint"], dry_run=False, transport=transport, token_provider=lambda c: "tok")

    # Gate 4: destructive step without allow_destructive=True
    dplan = plan_quarantine(kind="web_app", subscription_id=SUB_ID, resource_group=RG, name="fn-ai", allow_destructive=True)
    with pytest.raises(ControlRefused, match="destructive"):
        execute_quarantine(
            _cfg(),
            dplan,
            confirm_token=dplan["fingerprint"],
            dry_run=False,
            allow_destructive=False,
            transport=transport,
            token_provider=lambda c: "tok",
        )

    # Gate 5: separate write identity — missing, shared with cfg.client_id, shared with env CONNECTOR_CLIENT_ID, missing secret/WIF
    for env_key in (
        "AZURE_CONTROL_CLIENT_ID",
        "AZURE_CONTROL_TENANT_ID",
        "AZURE_CONTROL_CLIENT_SECRET",
        "AZURE_CONTROL_FEDERATED_TOKEN_FILE",
        "AZURE_FEDERATED_TOKEN_FILE",
        "AZURE_CONTROL_AUTH_MODE",
        "CONNECTOR_CLIENT_ID",
    ):
        monkeypatch.delenv(env_key, raising=False)

    with pytest.raises(ControlRefused, match="AZURE_CONTROL_CLIENT_ID"):
        execute_quarantine(_cfg(), plan, confirm_token=plan["fingerprint"], dry_run=False, transport=transport)

    monkeypatch.setenv("AZURE_CONTROL_CLIENT_ID", READER_CLIENT_ID.upper())
    monkeypatch.setenv("AZURE_CONTROL_TENANT_ID", TENANT_ID)
    monkeypatch.setenv("AZURE_CONTROL_CLIENT_SECRET", "secret")
    with pytest.raises(ControlRefused, match="differ from CONNECTOR_CLIENT_ID"):
        execute_quarantine(_cfg(), plan, confirm_token=plan["fingerprint"], dry_run=False, transport=transport)

    monkeypatch.setenv("CONNECTOR_CLIENT_ID", WRITE_CLIENT_ID)
    monkeypatch.setenv("AZURE_CONTROL_CLIENT_ID", WRITE_CLIENT_ID)
    with pytest.raises(ControlRefused, match="differ from CONNECTOR_CLIENT_ID"):
        execute_quarantine(None, plan, confirm_token=plan["fingerprint"], dry_run=False, transport=transport)

    monkeypatch.setenv("CONNECTOR_CLIENT_ID", READER_CLIENT_ID)
    monkeypatch.delenv("AZURE_CONTROL_CLIENT_SECRET", raising=False)
    with pytest.raises(ControlRefused, match="AZURE_CONTROL_CLIENT_SECRET or workload identity"):
        execute_quarantine(_cfg(), plan, confirm_token=plan["fingerprint"], dry_run=False, transport=transport)


def test_write_token_supports_client_secret_and_workload_identity(monkeypatch):
    import azure.identity as azure_identity

    calls: list[tuple[str, dict[str, Any]]] = []

    class FakeCred:
        def __init__(self, kind: str, **kwargs: Any) -> None:
            calls.append((kind, kwargs))

        def get_token(self, scope: str) -> SimpleNamespace:
            assert scope == "https://management.azure.com/.default"
            return SimpleNamespace(token="fake-arm-token")

    monkeypatch.setattr(azure_identity, "ClientSecretCredential", lambda **kw: FakeCred("secret", **kw))
    monkeypatch.setattr(azure_identity, "WorkloadIdentityCredential", lambda **kw: FakeCred("wif", **kw))
    monkeypatch.setenv("CONNECTOR_CLIENT_ID", READER_CLIENT_ID)
    monkeypatch.setenv("AZURE_CONTROL_CLIENT_ID", WRITE_CLIENT_ID)
    monkeypatch.setenv("AZURE_CONTROL_TENANT_ID", TENANT_ID)
    monkeypatch.setenv("AZURE_CONTROL_CLIENT_SECRET", "top-secret")
    monkeypatch.delenv("AZURE_CONTROL_AUTH_MODE", raising=False)
    monkeypatch.delenv("AZURE_CONTROL_FEDERATED_TOKEN_FILE", raising=False)

    assert q._write_token(_cfg()) == "fake-arm-token"
    assert calls[-1][0] == "secret" and calls[-1][1]["client_id"] == WRITE_CLIENT_ID

    monkeypatch.delenv("AZURE_CONTROL_CLIENT_SECRET", raising=False)
    monkeypatch.setenv("AZURE_CONTROL_FEDERATED_TOKEN_FILE", "/var/run/secrets/azure/tokens/azure-identity-token")
    assert q._write_token(_cfg()) == "fake-arm-token"
    assert calls[-1][0] == "wif" and calls[-1][1]["token_file_path"].endswith("azure-identity-token")


def test_protected_tag_refused_via_live_get_before_any_write(monkeypatch):
    monkeypatch.setenv("AZURE_CONTROL_ENABLED", "true")
    plan = plan_quarantine(kind="cognitive_services_account", subscription_id=SUB_ID, resource_group=RG, name="aoai-prod")
    seen: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, str(request.url)))
        if request.method == "GET":
            return httpx.Response(
                200,
                json={"id": plan["scope"], "tags": {"owner": "ml", "aispm:protected": "true"}, "properties": {"publicNetworkAccess": "Enabled"}},
            )
        raise AssertionError("Write call attempted on protected target!")

    with pytest.raises(ControlRefused, match="aispm:protected=true"):
        execute_quarantine(
            _cfg(),
            plan,
            confirm_token=plan["fingerprint"],
            dry_run=False,
            transport=httpx.MockTransport(handler),
            token_provider=lambda c: "tok",
        )
    assert len(seen) == 1 and seen[0][0] == "GET"

    # Live GET failure must also fail closed before any write
    seen_fail: list[str] = []

    def failing_get(request: httpx.Request) -> httpx.Response:
        seen_fail.append(request.method)
        return httpx.Response(503, json={"error": "unavailable"})

    with pytest.raises(ControlRefused, match="pre-write GET check failed"):
        execute_quarantine(
            _cfg(),
            plan,
            confirm_token=plan["fingerprint"],
            dry_run=False,
            transport=httpx.MockTransport(failing_get),
            token_provider=lambda c: "tok",
        )
    assert seen_fail == ["GET"]


@pytest.mark.parametrize(
    ("kind", "extra_plan_kw", "allow_destructive", "get_payload", "expected_ops"),
    [
        (
            "cognitive_services_account",
            {},
            False,
            {"tags": {"owner": "ai-team"}, "properties": {"publicNetworkAccess": "Enabled"}},
            ["tags.merge_quarantine", "cognitive_services.disable_public_access"],
        ),
        (
            "web_app",
            {},
            False,
            {"tags": {"aispm:quarantine": "2026-01-01T00:00:00Z"}, "properties": {"publicNetworkAccess": "Enabled", "state": "Running"}},
            ["tags.merge_quarantine", "web_app.disable_public_access"],
        ),
        (
            "web_app",
            {"allow_destructive": True},
            True,
            {"tags": {}, "properties": {"publicNetworkAccess": "Enabled", "state": "Running"}},
            ["tags.merge_quarantine", "web_app.disable_public_access", "web_app.stop"],
        ),
        (
            "container_app",
            {},
            False,
            {"tags": {"owner": "ops"}, "properties": {"configuration": {"ingress": {"external": True, "targetPort": 8080}}}},
            ["tags.merge_quarantine", "container_app.disable_external_ingress"],
        ),
        (
            "ml_online_endpoint",
            {"workspace_name": "mlw-aispm"},
            False,
            {"tags": {"owner": "ml"}, "properties": {"publicNetworkAccess": "Enabled"}},
            ["tags.merge_quarantine", "ml_online_endpoint.disable_public_access"],
        ),
    ],
)
def test_mock_transport_execution_and_rollback_for_every_kind(
    monkeypatch,
    kind: str,
    extra_plan_kw: dict[str, Any],
    allow_destructive: bool,
    get_payload: dict[str, Any],
    expected_ops: list[str],
):
    monkeypatch.setenv("AZURE_CONTROL_ENABLED", "true")
    plan = plan_quarantine(kind=kind, subscription_id=SUB_ID, resource_group=RG, name="target-res", **extra_plan_kw)
    recorded: list[tuple[str, str, dict[str, Any] | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.scheme == "https"
        assert request.url.host == "management.azure.com"
        assert "api-version" in parse_qs(request.url.query.decode("ascii"))
        assert request.headers.get("Authorization") == "Bearer write-tok"
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        recorded.append((request.method, str(request.url), body))
        if request.method == "GET":
            return httpx.Response(200, json=get_payload)
        return httpx.Response(200, json={"status": "ok"})

    out = execute_quarantine(
        _cfg(),
        plan,
        confirm_token=plan["fingerprint"],
        dry_run=False,
        allow_destructive=allow_destructive,
        transport=httpx.MockTransport(handler),
        token_provider=lambda c: "write-tok",
    )

    assert out["dry_run"] is False
    assert [s["op"] for s in out["steps"]] == expected_ops
    assert all(s["status"] == "done" and isinstance(s.get("rollback"), dict) for s in out["steps"])

    # First call is always live GET; second call is always Tags Merge with api-version=2021-04-01
    assert recorded[0][0] == "GET"
    tag_method, tag_url, tag_body = recorded[1]
    assert tag_method == "PATCH"
    assert tag_url.endswith("/providers/Microsoft.Resources/tags/default?api-version=2021-04-01")
    assert tag_body is not None and tag_body["operation"] == "Merge"
    applied_ts = tag_body["properties"]["tags"]["aispm:quarantine"]
    assert ISO_UTC_RX.match(applied_ts)

    tag_rb = out["steps"][0]["rollback"]
    if "aispm:quarantine" in get_payload.get("tags", {}):
        assert tag_rb["body"]["operation"] == "Merge"
        assert tag_rb["previous_value"] == "2026-01-01T00:00:00Z"
    else:
        assert tag_rb["body"]["operation"] == "Delete"
        assert tag_rb["applied_value"] == applied_ts

    # Verify kind-specific patch + rollback details
    if kind in ("cognitive_services_account", "web_app", "ml_online_endpoint"):
        assert recorded[2][2] == {"properties": {"publicNetworkAccess": "Disabled"}}
        assert out["steps"][1]["rollback"]["previous_public_network_access"] == "Enabled"
        assert out["steps"][1]["rollback"]["body"] == {"properties": {"publicNetworkAccess": "Enabled"}}
    if kind == "container_app":
        assert recorded[2][2] == {"properties": {"configuration": {"ingress": {"external": False}}}}
        assert out["steps"][1]["rollback"]["previous_external"] is True
        assert out["steps"][1]["rollback"]["body"] == {"properties": {"configuration": {"ingress": {"external": True}}}}
    if allow_destructive and kind == "web_app":
        assert recorded[3][0] == "POST" and "/stop?api-version=" in recorded[3][1]
        assert out["steps"][2]["rollback"]["method"] == "POST"
        assert "/start?api-version=" in out["steps"][2]["rollback"]["url"]
        assert out["steps"][2]["rollback"]["previous_state"] == "Running"


def test_url_allowlist_rejects_non_management_hosts_and_missing_api_version(monkeypatch):
    bad_urls = [
        f"http://management.azure.com{SUB_SCOPE}/resourceGroups/{RG}?api-version=2024-10-01",
        f"https://evil.example{SUB_SCOPE}/resourceGroups/{RG}?api-version=2024-10-01",
        f"https://management.azure.com.evil.example{SUB_SCOPE}?api-version=2024-10-01",
        f"https://management.azure.com@evil.example{SUB_SCOPE}?api-version=2024-10-01",
        f"https://management.azure.com:8443{SUB_SCOPE}?api-version=2024-10-01",
        f"https://management.azure.com{SUB_SCOPE}/resourceGroups/{RG}",  # missing api-version
        f"https://management.azure.com{SUB_SCOPE}/resourceGroups/{RG}?api-version=latest",
        f"https://management.azure.com{SUB_SCOPE}/../evil?api-version=2024-10-01",
    ]
    for url in bad_urls:
        with pytest.raises(ControlRefused):
            q._safe_url(url)

    # Even with a recomputed fingerprint, a plan targeting a non-ARM host is refused before any HTTP call
    monkeypatch.setenv("AZURE_CONTROL_ENABLED", "true")
    evil_steps: list[dict[str, Any]] = [
        {"op": "evil", "reversible": True, "method": "PATCH", "url": "https://evil.example/subscriptions/x?api-version=2024-10-01", "body": {}}
    ]
    evil_fp = q.fingerprint(evil_steps)
    evil_plan: dict[str, Any] = {"kind": "web_app", "name": "x", "steps": evil_steps, "fingerprint": evil_fp}
    with pytest.raises(ControlRefused, match="non-management.azure.com"):
        execute_quarantine(
            _cfg(),
            evil_plan,
            confirm_token=evil_fp,
            dry_run=False,
            transport=_exploding_transport(),
            token_provider=lambda c: "tok",
        )


# ------------------------------------------------------------------ FastAPI routes
def test_azure_control_endpoints_status_codes_and_demo_plan(monkeypatch):
    for key in ("AZURE_CONTROL_TOKEN", "AZURE_CONTROL_ENABLED", "AZURE_CONTROL_CLIENT_ID"):
        monkeypatch.delenv(key, raising=False)

    body = {
        "kind": "cognitive_services_account",
        "subscription_id": SUB_ID,
        "resource_group": RG,
        "name": "aoai-aispm-a1b2c3",
    }

    with TestClient(connector_main.app) as client:
        # 503 when AZURE_CONTROL_TOKEN is unconfigured
        monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
        assert client.post("/api/azure/controls/quarantine", json=body).status_code == 503

        # 401 on missing/bad token
        token = "z" * 32
        monkeypatch.setenv("AZURE_CONTROL_TOKEN", token)
        assert client.post("/api/azure/controls/quarantine", json=body).status_code == 401
        assert client.post("/api/azure/controls/quarantine", json=body, headers={"X-AISPM-Token": "wrong"}).status_code == 401
        headers = {"X-AISPM-Token": token}

        # 409 in demo mode
        monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: True)
        assert client.post("/api/azure/controls/quarantine", json=body, headers=headers).status_code == 409

        # GET /api/azure/controls/plan returns 200 advisory plan in demo mode
        plan_resp = client.get("/api/azure/controls/plan")
        assert plan_resp.status_code == 200
        plan_json = plan_resp.json()
        assert plan_json["advisory_only"] is True
        assert {"workload_items", "organization", "needs_configuration", "unverified"} <= set(plan_json.keys())
        assert len(plan_json["workload_items"]) > 0

        # Switch out of demo mode for quarantine gate checks
        monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)

        # 403 when AZURE_CONTROL_ENABLED is off (ControlRefused)
        assert client.post("/api/azure/controls/quarantine", json=body, headers=headers).status_code == 403

        # 200 on default dry_run=True when AZURE_CONTROL_ENABLED=true
        monkeypatch.setenv("AZURE_CONTROL_ENABLED", "true")
        dry = client.post("/api/azure/controls/quarantine", json=body, headers=headers)
        assert dry.status_code == 200
        dry_json = dry.json()
        assert dry_json["dry_run"] is True and len(dry_json["fingerprint"]) == 16

        # 422 on ValueError (bad kind / bad name / missing workspace for ml_online_endpoint)
        assert client.post("/api/azure/controls/quarantine", json={**body, "kind": "unknown_kind"}, headers=headers).status_code == 422
        assert client.post("/api/azure/controls/quarantine", json={**body, "name": "../escape"}, headers=headers).status_code == 422
        assert client.post("/api/azure/controls/quarantine", json={**body, "kind": "ml_online_endpoint"}, headers=headers).status_code == 422

        # 403 on dry_run=False with wrong confirm_token (ControlRefused)
        bad_confirm = client.post(
            "/api/azure/controls/quarantine",
            json={**body, "dry_run": False, "confirm_token": "mismatch"},
            headers=headers,
        )
        assert bad_confirm.status_code == 403
