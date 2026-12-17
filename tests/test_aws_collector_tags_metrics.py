"""Tests for AWS CloudWatch AgentCore metric namespaces and collector tag contract.

ALL TESTS USE MOCKED BOTO3 RESPONSES (see aws_fakes.py); nothing contacts AWS.
"""
from __future__ import annotations

from aws_fakes import FakeClient, FakeSM, as_sm, client_error
from collectors.aws.metrics_miner import mine_metrics

R = "us-east-1"
ACCT = "111122223333"


def test_agentcore_metrics_queries_documented_namespaces_in_order_and_deduplicates():
    """Queries AWS/Bedrock-AgentCore, Bedrock-AgentCore, AWS/BedrockAgentCore in order and merges without double counting."""
    cands = [
        {"workload_id": "w-rt", "name": "claims-rt", "resource_id": f"arn:aws:bedrock-agentcore:{R}:{ACCT}:runtime/rt1"},
        {"workload_id": "w-gw", "name": "tools-gw", "resource_id": f"arn:aws:bedrock-agentcore:{R}:{ACCT}:gateway/gw1"},
    ]
    queried_namespaces: list[str] = []
    metrics_by_ns = {
        "AWS/Bedrock-AgentCore": [
            {"MetricName": "Invocations", "Dimensions": [{"Name": "Resource", "Value": "rt1"}]},
        ],
        "Bedrock-AgentCore": [
            # Duplicate of the AWS/Bedrock-AgentCore metric (must not be double counted)
            {"MetricName": "Invocations", "Dimensions": [{"Name": "Resource", "Value": "rt1"}]},
            # Distinct metric documented under Bedrock-AgentCore (must be merged)
            {"MetricName": "PolicyEvaluations", "Dimensions": [{"Name": "Resource", "Value": "rt1"}]},
        ],
        "AWS/BedrockAgentCore": [
            # Duplicate of the AWS/Bedrock-AgentCore metric (must not be double counted)
            {"MetricName": "Invocations", "Dimensions": [{"Name": "Resource", "Value": "rt1"}]},
            # Distinct legacy-namespace metric (must be merged)
            {"MetricName": "GatewayErrors", "Dimensions": [{"Name": "GatewayId", "Value": "gw1"}]},
        ],
    }
    values_by_metric = {
        "Invocations": [4.0, 6.0],
        "PolicyEvaluations": [2.0, 3.0],
        "GatewayErrors": [1.0],
    }

    def fake_list_metrics(**kw):
        ns = kw["Namespace"]
        queried_namespaces.append(ns)
        return {"Metrics": metrics_by_ns.get(ns, [])}

    def fake_get_metric_data(**kw):
        return {
            "MetricDataResults": [
                {"Id": q["Id"], "Values": values_by_metric[q["MetricStat"]["Metric"]["MetricName"]]}
                for q in kw["MetricDataQueries"]
            ]
        }

    cw = FakeClient({"list_metrics": fake_list_metrics, "get_metric_data": fake_get_metric_data})
    errors: list = []
    perms: list = []
    res = mine_metrics(as_sm(FakeSM({"cloudwatch": cw})), cands, [R], lookback_hours=24, errors=errors, perms=perms)

    assert not errors and not perms
    assert queried_namespaces[:3] == ["AWS/Bedrock-AgentCore", "Bedrock-AgentCore", "AWS/BedrockAgentCore"]

    rt_metrics = res["by_workload"]["w-rt"]
    assert [(m["namespace"], m["metric"], m["total"]) for m in rt_metrics] == [
        ("AWS/Bedrock-AgentCore", "Invocations", 10.0),
        ("Bedrock-AgentCore", "PolicyEvaluations", 5.0),
    ]
    gw_metrics = res["by_workload"]["w-gw"]
    assert [(m["namespace"], m["metric"], m["total"]) for m in gw_metrics] == [
        ("AWS/BedrockAgentCore", "GatewayErrors", 1.0),
    ]
    assert res["namespaces_seen"] == ["AWS/Bedrock-AgentCore", "AWS/BedrockAgentCore", "Bedrock-AgentCore"]


def test_agentcore_metrics_isolates_errors_per_namespace():
    """An AccessDenied or error on one AgentCore namespace variant must not block the others."""
    cands = [
        {"workload_id": "w-rt", "name": "claims-rt", "resource_id": f"arn:aws:bedrock-agentcore:{R}:{ACCT}:runtime/rt1"},
    ]

    def fake_list_metrics(**kw):
        ns = kw["Namespace"]
        if ns == "AWS/Bedrock-AgentCore":
            raise client_error("AccessDeniedException", "ListMetrics")
        if ns == "Bedrock-AgentCore":
            return {"Metrics": [{"MetricName": "Invocations", "Dimensions": [{"Name": "Resource", "Value": "rt1"}]}]}
        if ns == "AWS/BedrockAgentCore":
            raise client_error("InvalidParameterValue", "ListMetrics")
        return {"Metrics": []}

    cw = FakeClient({
        "list_metrics": fake_list_metrics,
        "get_metric_data": lambda **kw: {"MetricDataResults": [{"Id": q["Id"], "Values": [7.0]} for q in kw["MetricDataQueries"]]},
    })
    errors: list = []
    perms: list = []
    res = mine_metrics(as_sm(FakeSM({"cloudwatch": cw})), cands, [R], lookback_hours=24, errors=errors, perms=perms)

    assert len(res["by_workload"]["w-rt"]) == 1
    assert res["by_workload"]["w-rt"][0]["namespace"] == "Bedrock-AgentCore"
    assert res["by_workload"]["w-rt"][0]["total"] == 7.0
    assert any(p["operation"] == "cloudwatch:ListMetrics:AWS/Bedrock-AgentCore" for p in perms)
    assert any("AWS/BedrockAgentCore" in e.get("collector", "") for e in errors)
