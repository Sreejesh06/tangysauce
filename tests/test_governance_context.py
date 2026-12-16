"""Tag hygiene, policy state, service kind, Foundry agent / APIM gateway workloads, R12/R13/R15."""

from __future__ import annotations

from typing import Any

from analyzer.benchmark_engine import build_posture_summary
from analyzer.correlator import correlate_ai_inventory, evaluate_tag_hygiene
from conftest import FAKE_SUBSCRIPTION_ID
from normalizer import normalize_posture

RG = f"/subscriptions/{FAKE_SUBSCRIPTION_ID}/resourceGroups/rg-aispm-demo"


def test_tag_hygiene_distinguishes_untagged_from_partially_tagged():
    assert evaluate_tag_hygiene({}) == ({}, ["owner", "agent", "repo"], True)
    assert evaluate_tag_hygiene(None)[2] is True
    tags, missing, shadow = evaluate_tag_hygiene({"Owner": "a@x.com", "env": "dev"})
    assert missing == ["agent", "repo"] and shadow is False
    assert evaluate_tag_hygiene({"owner": "a", "workload": "w", "repo": "r"})[1] == []
    assert evaluate_tag_hygiene({"owner": "  "})[1] == ["owner", "agent", "repo"]  # blank values don't count


def _arm() -> dict[str, Any]:
    proj_id = f"{RG}/providers/Microsoft.CognitiveServices/accounts/foundry-x/projects/proj-x"
    return {
        "ai_accounts": [
            {
                "id": f"{RG}/providers/Microsoft.CognitiveServices/accounts/foundry-x",
                "name": "foundry-x",
                "type": "microsoft.cognitiveservices/accounts",
                "kind": "AIServices",
                "location": "uaenorth",
                "deployments": [{"name": "gpt-41-mini", "model_name": "gpt-4.1-mini", "rai_policy": "Microsoft.DefaultV2"}],
                "tags": {},
                "policy_compliance_state": "NonCompliant",
            }
        ],
        "foundry_projects": [
            {
                "id": proj_id,
                "name": "proj-x",
                "location": "uaenorth",
                "tags": {"owner": "a@x.com", "workload": "support", "repo": "gh/x"},
                "agents": [
                    {"name": "triage", "model": "gpt-4.1-mini", "tools": ["file_search"]},
                    {"name": "refund", "model": "gpt-4.1-mini", "tools": ["refund_api"]},
                ],
            }
        ],
        "apim_gateways": [
            {
                "id": f"{RG}/providers/Microsoft.ApiManagement/service/apim-x",
                "name": "apim-x",
                "type": "microsoft.apimanagement/service",
                "ai_routes_detected": True,
                "backends": [{"url": "https://foundry-x.openai.azure.com/openai", "is_ai_backend": True}],
                "diagnostic_settings_enabled": True,
                "tags": {"owner": "a@x.com"},
            },
            {"id": f"{RG}/providers/Microsoft.ApiManagement/service/apim-plain", "name": "apim-plain", "ai_routes_detected": False},
        ],
    }


def test_new_workload_types_and_governance_fields(sample_config, sample_identity):
    arm = _arm()
    wls = {w.name: w for w in correlate_ai_inventory(arm, {}, {})}

    proj = wls["proj-x"]
    assert proj.workload_kind == "MULTI_AGENT_SYSTEM" and proj.sub_agents == ["refund", "triage"]
    assert proj.tools_observed == ["file_search", "refund_api"] and proj.service_kind == "FoundryProject"
    assert proj.missing_governance_tags == [] and proj.is_tag_shadow is False

    gw = wls["apim-x"]
    assert gw.service_kind == "APIM" and gw.network_egress_hosts == ["foundry-x.openai.azure.com"]
    assert "apim-plain" not in wls  # plain APIM without AI routes is not an AI asset

    acct = wls["foundry-x"]
    assert acct.service_kind == "AIServices" and acct.is_tag_shadow is True
    assert acct.policy_compliance_state == "NonCompliant" and acct.cloud == "azure"

    summary = build_posture_summary(sample_config, sample_identity, list(wls.values()), arm_data=arm)
    by_name = {w.name: w for w in summary.workloads}
    rules = {f.rule_id for f in by_name["foundry-x"].findings}
    assert {"R12-UNTAGGED-SHADOW-AI", "R13-AZURE-POLICY-NONCOMPLIANT"} <= rules
    assert "R12-UNTAGGED-SHADOW-AI" not in {f.rule_id for f in by_name["proj-x"].findings}

    recs = {r.name: r for r in normalize_posture(summary, arm_data=arm)}
    rec = recs["foundry-x"]
    assert (rec.cloud, rec.service_kind, rec.is_tag_shadow, rec.policy_compliance_state) == ("azure", "AIServices", True, "NonCompliant")
    assert recs["apim-x"].missing_governance_tags == ["agent", "repo"]


def test_r15_aml_endpoint_without_monitor(sample_config, sample_identity):
    ws = {
        "id": f"{RG}/providers/Microsoft.MachineLearningServices/workspaces/mlw",
        "name": "mlw",
        "type": "microsoft.machinelearningservices/workspaces",
        "location": "uaenorth",
        "tags": {"owner": "a"},
        "online_endpoints": [{"name": "ep1", "deployments": [{"name": "blue"}]}],
        "model_monitors": [],
    }
    arm = {"ml_workspaces": [ws]}
    wls = correlate_ai_inventory(arm, {}, {})
    summary = build_posture_summary(sample_config, sample_identity, wls, arm_data=arm)
    assert "R15-AML-NO-DRIFT-MONITOR" in {f.rule_id for f in summary.workloads[0].findings}
    ws["model_monitors"] = [{"name": "m"}]
    summary = build_posture_summary(sample_config, sample_identity, correlate_ai_inventory(arm, {}, {}), arm_data=arm)
    assert "R15-AML-NO-DRIFT-MONITOR" not in {f.rule_id for f in summary.workloads[0].findings}
