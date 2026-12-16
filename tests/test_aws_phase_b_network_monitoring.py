"""Phase B: network control gaps, CloudWatch metrics, Logs Insights, EventBridge ingestion, enforcement findings.

ALL TESTS USE MOCKED BOTO3 RESPONSES / SYNTHETIC EVENTS. Nothing contacts AWS.
"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from aws_fakes import FakeClient, FakeSM, as_sm, client_error
import main as connector_main
from collectors.aws.logs_miner import mine_insights, run_insights_query
from collectors.aws.metrics_miner import mine_metrics
from collectors.aws.network_controls_discovery import collect_network_controls, control_findings
from history_store import ScanHistoryStore
from integrations.aws_events import apply_aws_event, reset_seen_events, verify_with_cloudtrail

R, ACCT = "us-east-1", "111122223333"
ALLOW_ALL = json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}]})
RESTRICTED = json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "bedrock:InvokeModel", "Resource": "arn:aws:bedrock:*::foundation-model/x", "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}}]})


def _net_sm(deny_guardduty: bool = False) -> FakeSM:
    return FakeSM({
        "ec2": FakeClient({
            "describe_security_groups": {"SecurityGroups": [
                {"GroupId": "sg-open", "GroupName": "open", "VpcId": "vpc-1", "IpPermissionsEgress": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}], "IpPermissions": []},
                {"GroupId": "sg-tight", "GroupName": "tight", "VpcId": "vpc-1", "IpPermissionsEgress": [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}], "IpPermissions": []}]},
            "describe_vpc_endpoints": {"VpcEndpoints": [
                {"VpcEndpointId": "vpce-1", "ServiceName": "com.amazonaws.us-east-1.bedrock-runtime", "VpcEndpointType": "Interface", "VpcId": "vpc-1", "PolicyDocument": ALLOW_ALL, "PrivateDnsEnabled": True},
                {"VpcEndpointId": "vpce-2", "ServiceName": "com.amazonaws.us-east-1.sagemaker.runtime", "VpcEndpointType": "Interface", "VpcId": "vpc-1", "PolicyDocument": RESTRICTED},
                {"VpcEndpointId": "vpce-3", "ServiceName": "com.amazonaws.us-east-1.s3", "VpcEndpointType": "Gateway", "VpcId": "vpc-1"}]},
            "describe_nat_gateways": {"NatGateways": [{"NatGatewayId": "nat-1", "VpcId": "vpc-1", "State": "available"}]},
        }),
        "route53resolver": FakeClient({
            "list_firewall_rule_groups": {"FirewallRuleGroups": [{"Id": "rslvr-frg-1", "Name": "ai-domains"}]},
            "list_firewall_rules": {"FirewallRules": [{"Name": "block-llm", "Action": "BLOCK", "FirewallDomainListId": "dl-1", "Priority": 1}]},
        }),
        "wafv2": FakeClient({"list_web_acls": {"WebACLs": [{"Id": "w1", "Name": "acl", "ARN": "arn:waf"}]}}),
        "guardduty": FakeClient(
            {"list_detectors": client_error("AccessDeniedException")} if deny_guardduty else {
                "list_detectors": {"DetectorIds": ["det1"]},
                "list_findings": {"FindingIds": ["f1", "f2"]},
                "get_findings": {"Findings": [
                    {"Id": "f1", "Type": "Trojan:EC2/DNSDataExfiltration", "Severity": 8.0, "Title": "DNS exfil", "Resource": {"ResourceType": "Instance", "InstanceDetails": {"InstanceId": "i-1"}}},
                    {"Id": "f2", "Type": "Policy:S3/BucketPublicAccessGranted", "Severity": 5.0, "Title": "unrelated", "Resource": {"ResourceType": "S3Bucket"}}]},
            }
        ),
    })


def test_network_controls_collected_and_ai_filtered():
    E: list = []
    P: list = []
    ctrl = collect_network_controls(as_sm(_net_sm()), [R], E, P)
    assert {s["id"]: s["open_egress"] for s in ctrl["security_groups"]} == {"sg-open": True, "sg-tight": False}
    pol = {e["id"]: (e["ai_service"], e["policy"]) for e in ctrl["vpc_endpoints"]}
    assert pol["vpce-1"] == (True, "allow_all") and pol["vpce-2"] == (True, "restricted") and pol["vpce-3"][0] is False
    assert ctrl["nat_gateways"][0]["id"] == "nat-1" and ctrl["web_acls"][0]["name"] == "acl"
    assert ctrl["dns_firewall"][0]["has_block_rule"] is True
    assert [f["type"] for f in ctrl["guardduty_findings"]] == ["Trojan:EC2/DNSDataExfiltration"]  # unrelated finding filtered out
    assert "PolicyDocument" not in json.dumps(ctrl)  # policy text is summarised, never stored


def test_network_controls_access_denied_isolated():
    E: list = []
    P: list = []
    ctrl = collect_network_controls(as_sm(_net_sm(deny_guardduty=True)), [R], E, P)
    assert ctrl["security_groups"] and ctrl["guardduty_findings"] == []
    assert ctrl["guardduty_enabled"][R] is None  # unknown, not "disabled"
    assert any(p["service"] == "guardduty" for p in P)


def test_control_findings_rules():
    ctrl = collect_network_controls(as_sm(_net_sm()), [R], [], [])
    ctrl.update(vpc_endpoints_inspected=True, dns_firewall_inspected=True)
    rules = {(f["rule"], f["resource"]) for f in control_findings(ctrl, {"vpc-1"})}
    assert ("A19-VPC-ENDPOINT-NO-POLICY", "vpce-1") in rules  # allow-all AI endpoint policy
    assert ("A19-VPC-ENDPOINT-NO-POLICY", "vpce-2") not in rules
    assert ("A21-OPEN-EGRESS-SECURITY-GROUP", "sg-open") in rules and ("A21-OPEN-EGRESS-SECURITY-GROUP", "sg-tight") not in rules
    assert any(r == "A20-GUARDDUTY-AI-EGRESS-FINDING" for r, _ in rules)
    # An uninspected control is never reported as absent
    ctrl.update(vpc_endpoints=[], vpc_endpoints_inspected=False)
    assert not [f for f in control_findings(ctrl, {"vpc-9"}) if "no Bedrock/SageMaker/AgentCore VPC endpoint" in f["title"]]


# ------------------------------------------------------------------ metrics
def test_metrics_matched_by_dimension_value_only():
    cands = [{"workload_id": "w1", "name": "ep1", "resource_id": "arn:aws:sagemaker:us-east-1:1:endpoint/ep1"}]
    cw = FakeClient({
        "list_metrics": lambda **kw: {"Metrics": [
            {"MetricName": "Invocations", "Dimensions": [{"Name": "EndpointName", "Value": "ep1"}]},
            {"MetricName": "Invocations", "Dimensions": [{"Name": "EndpointName", "Value": "someone-elses"}]}]} if kw["Namespace"] == "AWS/SageMaker" else {"Metrics": []},
        "get_metric_data": lambda **kw: {"MetricDataResults": [{"Id": q["Id"], "Values": [1.0, 5.0, 3.0]} for q in kw["MetricDataQueries"]]},
    })
    res = mine_metrics(as_sm(FakeSM({"cloudwatch": cw})), cands, [R], lookback_hours=24, errors=[])
    got = res["by_workload"]["w1"]
    assert len(got) == 1 and got[0]["total"] == 9.0 and got[0]["median"] == 3.0 and res["namespaces_seen"] == ["AWS/SageMaker"]


# ------------------------------------------------------------------ Logs Insights
def test_insights_polls_until_complete_and_isolates_failures():
    states = iter([{"status": "Running"}, {"status": "Complete", "results": [[{"field": "dstAddr", "value": "1.2.3.4"}, {"field": "bytes", "value": "9"}, {"field": "@ptr", "value": "x"}]]}])
    logs = FakeClient({"start_query": {"queryId": "q1"}, "get_query_results": lambda **_: next(states)})
    rows = run_insights_query(logs, ["/vpc/flow"], "stats sum(bytes)", start_ms=0, end_ms=10_000, region=R, sleep_fn=lambda _s: None)
    assert rows == [{"dstAddr": "1.2.3.4", "bytes": "9"}]
    bad = FakeClient({"start_query": {"queryId": "q"}, "get_query_results": {"status": "Failed"}})
    errs: list = []
    out = mine_insights(as_sm(FakeSM({"logs": bad})), [R], groups_by_kind={"vpc_flow": ["/vpc/flow"], "agentcore": []}, lookback_hours=1, errors=errs, sleep_fn=lambda _s: None)
    assert out == {}
    assert errs and "logs_insights.vpc_flow" in json.dumps(errs[0])


# ------------------------------------------------------------------ EventBridge ingestion
def _create_runtime_event(eid: str = "evt-1") -> dict:
    return {"id": eid, "region": R, "detail-type": "AWS API Call via CloudTrail", "detail": {
        "eventSource": "bedrock-agentcore.amazonaws.com", "eventName": "CreateAgentRuntime", "eventID": eid, "awsRegion": R,
        "requestParameters": {"agentRuntimeName": "new-rt", "roleArn": f"arn:aws:iam::{ACCT}:role/r", "networkConfiguration": {"networkMode": "PUBLIC"},
                              "environmentVariables": {"API_KEY": "SECRETVALUE"}},
        "responseElements": {"agentRuntimeArn": f"arn:aws:bedrock-agentcore:{R}:{ACCT}:runtime/new-rt", "agentRuntimeId": "new-rt"}}}


def test_apply_event_upsert_dedupe_remove_and_no_secrets():
    reset_seen_events()
    data: dict = {"inventory": {}}
    res = apply_aws_event(data, _create_runtime_event())
    assert res["applied"] and res["kind"] == "agentcore_agentruntime"
    rt = data["inventory"]["agentcore"]["runtimes"][0]
    assert rt["provisional"] is True and rt["network_mode"] == "PUBLIC" and "SECRETVALUE" not in json.dumps(data)
    assert apply_aws_event(data, _create_runtime_event())["reason"] == "duplicate_event"  # replay protection
    delete = {"id": "evt-2", "region": R, "detail-type": "AWS API Call via CloudTrail", "detail": {"eventSource": "bedrock-agentcore.amazonaws.com", "eventName": "DeleteAgentRuntime", "requestParameters": {"agentRuntimeId": "new-rt"}}}
    assert apply_aws_event(data, delete)["applied"] and data["inventory"]["agentcore"]["runtimes"] == []
    job = {"id": "evt-3", "region": R, "detail-type": "SageMaker Training Job State Change", "detail": {"TrainingJobName": "j1", "TrainingJobArn": "arn:j1", "TrainingJobStatus": "Completed"}}
    assert apply_aws_event(data, job)["applied"] and data["inventory"]["sagemaker"]["training_jobs"][0]["short_lived"] is True
    assert apply_aws_event(data, {"id": "e4", "detail-type": "Other", "detail": {}})["reason"] == "unsupported_event"


def test_verify_with_cloudtrail():
    ok = FakeSM({"cloudtrail": FakeClient({"lookup_events": {"Events": [{"EventId": "x"}]}})})
    none = FakeSM({"cloudtrail": FakeClient({"lookup_events": {"Events": []}})})
    denied = FakeSM({"cloudtrail": FakeClient({"lookup_events": client_error("AccessDenied")})})
    assert verify_with_cloudtrail(ok, "x", R) is True and verify_with_cloudtrail(none, "x", R) is False and verify_with_cloudtrail(denied, "x", R) is None


def test_events_api_fail_closed_and_incremental_update(tmp_path, monkeypatch, sample_config):
    reset_seen_events()
    demo = json.loads((Path(connector_main.demo_replay.AWS_DEMO_FILE)).read_text(encoding="utf-8"))
    monkeypatch.setenv("AWS_REGIONS", R)
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    monkeypatch.setattr(connector_main.ConnectorConfig, "from_env", classmethod(lambda cls: sample_config))
    monkeypatch.setattr(connector_main, "_load_aws_collector", lambda: SimpleNamespace(discover_aws=lambda _c: json.loads(json.dumps(demo)), verify_aws_reader_access=lambda _c: demo["auth"]))
    monkeypatch.setattr(connector_main, "_live_posture", None)
    monkeypatch.setattr(connector_main, "_live_inputs", None)
    connector_main.app.state.history_store = ScanHistoryStore(db_path=tmp_path / "ev.sqlite3")
    try:
        with TestClient(connector_main.app) as c:
            ev = _create_runtime_event("api-evt")
            assert c.post("/api/aws/events", json=ev).status_code == 503  # disabled until a token is configured
            monkeypatch.setenv("AWS_EVENT_TOKEN", "t" * 32)
            assert c.post("/api/aws/events", json=ev, headers={"X-AISPM-Token": "wrong"}).status_code == 401
            assert c.post("/api/aws/events", json=ev, headers={"X-AISPM-Token": "t" * 32}).status_code == 409  # no scan loaded yet
            before = c.post("/api/scan?cloud=aws").json()["total_workloads"]
            r = c.post("/api/aws/events", json=ev, headers={"X-AISPM-Token": "t" * 32})
            assert r.status_code == 200 and r.json()["results"][0]["applied"] is True
            assert r.json()["total_workloads"] == before + 1  # new AgentCore runtime appears without a rescan
            names = {w["name"] for w in c.get("/api/posture?cloud=aws").json()["workloads"]}
            assert "new-rt" in names
    finally:
        connector_main.app.state.history_store = None


# ------------------------------------------------------------------ regressions found by the first LIVE scan
def test_insights_runs_each_log_group_only_in_its_own_region():
    clients = {("logs", "us-east-1"): FakeClient({"start_query": {"queryId": "q"}, "get_query_results": {"status": "Complete", "results": [[{"field": "n", "value": "1"}]]}}),
               ("logs", "ap-south-1"): FakeClient({"start_query": {"queryId": "q"}, "get_query_results": {"status": "Complete", "results": []}})}
    errs: list = []
    out = mine_insights(as_sm(FakeSM(clients)), ["us-east-1", "ap-south-1"], groups_by_kind={"bedrock_invocations": {"us-east-1": ["/aws/bedrock/x"]}},
                        lookback_hours=1, errors=errs, sleep_fn=lambda _s: None)
    assert [n for n, _ in clients[("logs", "us-east-1")].calls].count("start_query") == 1
    assert not clients[("logs", "ap-south-1")].calls  # a group that lives in us-east-1 is never queried in ap-south-1
    assert out["bedrock_invocations"] == [{"n": "1"}] and not errs


def test_missing_regional_endpoint_is_unsupported_not_a_generic_failure():
    from botocore.exceptions import EndpointConnectionError
    from collectors.aws.auth import UnsupportedError, classify_error

    c = classify_error(EndpointConnectionError(endpoint_url="https://qbusiness.ap-south-1.api.aws/"), service="qbusiness", region="ap-south-1")
    assert isinstance(c, UnsupportedError) and "not offered in this region" in c.message


def test_marketplace_uses_the_catalog_name_the_real_api_accepts():
    import inspect
    from collectors.aws import managed_ai_discovery

    src = inspect.getsource(managed_ai_discovery.collect_marketplace)
    assert 'catalog="AWSMarketplace"' in src  # verified against the live API: "AWS Marketplace" is rejected
