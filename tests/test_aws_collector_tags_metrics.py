"""Tests for AWS CloudWatch AgentCore metric namespaces and collector tag contract.

ALL TESTS USE MOCKED BOTO3 RESPONSES (see aws_fakes.py); nothing contacts AWS.
"""
from __future__ import annotations

from aws_fakes import FakeClient, FakeSM, as_sm, client_error
from collectors.aws.aws_discovery import build_workload_candidates, discover_control_plane
from collectors.aws.managed_ai_discovery import collect_amazon_q, collect_managed_ai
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


def test_managed_ai_omits_tags_key_when_tags_not_fetched():
    """Managed AI records never emit hardcoded empty tags when tags were not fetched."""
    E: list = []
    P: list = []
    sm = FakeSM({
        "comprehend": FakeClient({"list_endpoints": {"EndpointPropertiesList": [{"EndpointArn": f"arn:aws:comprehend:{R}:{ACCT}:document-classifier-endpoint/e1", "Status": "IN_SERVICE"}]}}),
        "kendra": FakeClient({"list_indices": {"IndexConfigurationSummaryItems": [{"Id": "idx1", "Name": "docs", "Status": "ACTIVE"}]}}),
    })
    records = collect_managed_ai(as_sm(sm), R, ACCT, E, P)
    assert len(records) == 2
    assert all("tags" not in r for r in records)

    inv = discover_control_plane(as_sm(sm), [R], ACCT)
    cands = [c for c in build_workload_candidates(inv, ACCT) if c["service"] == "managed_ai"]
    assert len(cands) == 2
    assert all("tags" not in c and "tags" not in c["resource"] for c in cands)


def test_bedrock_agent_fetches_real_tags_or_omits_key_on_error():
    """Bedrock agents carry fetched tags on success and omit the tags key when tag lookup fails."""
    agent_arn = f"arn:aws:bedrock:{R}:{ACCT}:agent/ag1"
    base_responses = {
        "list_agents": {"agentSummaries": [{"agentId": "ag1", "agentName": "claims-agent", "agentStatus": "PREPARED"}]},
        "get_agent": {"agent": {"agentId": "ag1", "agentArn": agent_arn, "foundationModel": "anthropic.claude-3-sonnet"}},
        "list_agent_action_groups": {"actionGroupSummaries": []},
        "list_agent_knowledge_bases": {"agentKnowledgeBaseSummaries": []},
    }

    ok_sm = FakeSM({
        "bedrock-agent": FakeClient({
            **base_responses,
            "list_tags_for_resource": {"tags": {"owner": "ai-platform", "env": "prod"}},
        }),
    })
    inv_ok = discover_control_plane(as_sm(ok_sm), [R], ACCT)
    agent_ok = inv_ok["bedrock"]["agents"][0]
    assert agent_ok["tags"] == {"owner": "ai-platform", "env": "prod"}
    cand_ok = [c for c in build_workload_candidates(inv_ok, ACCT) if c["service"] == "bedrock" and c["resource_type"] == "agent"][0]
    assert cand_ok["tags"] == {"owner": "ai-platform", "env": "prod"}

    denied_sm = FakeSM({
        "bedrock-agent": FakeClient({
            **base_responses,
            "list_tags_for_resource": client_error("AccessDeniedException", "ListTagsForResource"),
        }),
    })
    inv_denied = discover_control_plane(as_sm(denied_sm), [R], ACCT)
    agent_denied = inv_denied["bedrock"]["agents"][0]
    assert "tags" not in agent_denied
    assert any(p["operation"] == "bedrock:ListTagsForResource" for p in inv_denied["permission_errors"])
    cand_denied = [c for c in build_workload_candidates(inv_denied, ACCT) if c["service"] == "bedrock" and c["resource_type"] == "agent"][0]
    assert "tags" not in cand_denied


def test_amazon_q_fetches_real_tags_or_omits_key_on_error():
    """Amazon Q Business apps carry fetched tags on success and omit the tags key when tag lookup fails."""
    base_responses = {
        "list_applications": {"applications": [{"applicationId": "app1", "displayName": "HR Q", "status": "ACTIVE"}]},
        "get_application": {"roleArn": f"arn:aws:iam::{ACCT}:role/q", "identityType": "AWS_IAM_IDC"},
        "list_indices": {"indices": []},
    }

    ok_sm = FakeSM({
        "qbusiness": FakeClient({
            **base_responses,
            "list_tags_for_resource": {"tags": [{"key": "owner", "value": "hr-team"}, {"key": "repo", "value": "hr-q"}]},
        }),
    })
    E_ok: list = []
    P_ok: list = []
    q_ok = collect_amazon_q(as_sm(ok_sm), R, ACCT, E_ok, P_ok)
    assert q_ok["applications"][0]["tags"] == {"owner": "hr-team", "repo": "hr-q"}
    assert not E_ok and not P_ok

    inv_ok = discover_control_plane(as_sm(ok_sm), [R], ACCT)
    cand_ok = [c for c in build_workload_candidates(inv_ok, ACCT) if c["service"] == "qbusiness"][0]
    assert cand_ok["tags"] == {"owner": "hr-team", "repo": "hr-q"}

    denied_sm = FakeSM({
        "qbusiness": FakeClient({
            **base_responses,
            "list_tags_for_resource": client_error("AccessDeniedException", "ListTagsForResource"),
        }),
    })
    E_denied: list = []
    P_denied: list = []
    q_denied = collect_amazon_q(as_sm(denied_sm), R, ACCT, E_denied, P_denied)
    assert "tags" not in q_denied["applications"][0]
    assert any(p["operation"] == "qbusiness:ListTagsForResource" for p in P_denied)

    inv_denied = discover_control_plane(as_sm(denied_sm), [R], ACCT)
    cand_denied = [c for c in build_workload_candidates(inv_denied, ACCT) if c["service"] == "qbusiness"][0]
    assert "tags" not in cand_denied


def test_lambda_and_sagemaker_omit_tags_key_when_list_tags_denied():
    """Denied ListTags calls omit tags (unknown) instead of emitting an empty dict."""
    sm = FakeSM({
        "lambda": FakeClient({
            "list_functions": {"Functions": [
                {"FunctionName": "fn-denied", "FunctionArn": f"arn:aws:lambda:{R}:{ACCT}:function:fn-denied", "Runtime": "python3.12"},
            ]},
            "list_tags": client_error("AccessDeniedException", "ListTags"),
        }),
        "sagemaker": FakeClient({
            "list_endpoints": {"Endpoints": [
                {"EndpointName": "ep-denied", "EndpointArn": f"arn:aws:sagemaker:{R}:{ACCT}:endpoint/ep-denied", "EndpointStatus": "InService"},
            ]},
            "describe_endpoint": {"EndpointConfigName": "cfg"},
            "describe_endpoint_config": {"KmsKeyId": "k", "ProductionVariants": []},
            "list_tags": client_error("AccessDeniedException", "ListTags"),
        }),
    })
    inv = discover_control_plane(as_sm(sm), [R], ACCT)
    assert "tags" not in inv["lambda"][0]
    assert "tags" not in inv["sagemaker"]["endpoints"][0]
    cands = {c["name"]: c for c in build_workload_candidates(inv, ACCT)}
    assert "tags" not in cands["fn-denied"]
    assert "tags" not in cands["ep-denied"]


def test_s3_bucket_tagging_distinguishes_no_such_tag_set_from_access_denied():
    """S3 NoSuchTagSet through call_with_retry emits tags={}; AccessDenied omits the tags key."""
    def fake_get_bucket_tagging(**kw):
        bucket = kw["Bucket"]
        if bucket == "tagged-bucket":
            return {"TagSet": [{"Key": "owner", "Value": "ml"}]}
        if bucket == "untagged-bucket":
            raise client_error("NoSuchTagSet", "GetBucketTagging")
        if bucket == "denied-bucket":
            raise client_error("AccessDenied", "GetBucketTagging")
        return {"TagSet": []}

    sm = FakeSM({
        "s3": FakeClient({
            "list_buckets": {"Buckets": [{"Name": "tagged-bucket"}, {"Name": "untagged-bucket"}, {"Name": "denied-bucket"}]},
            "get_bucket_location": {"LocationConstraint": None},
            "get_bucket_encryption": client_error("ServerSideEncryptionConfigurationNotFoundError", "GetBucketEncryption"),
            "get_bucket_tagging": fake_get_bucket_tagging,
        }),
    })
    inv = discover_control_plane(as_sm(sm), [R], ACCT)
    by_name = {b["name"]: b for b in inv["s3"]}

    assert by_name["tagged-bucket"]["tags"] == {"owner": "ml"}
    assert "tags" in by_name["untagged-bucket"] and by_name["untagged-bucket"]["tags"] == {}
    assert "tags" not in by_name["denied-bucket"]
