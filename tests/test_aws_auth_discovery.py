"""AWS auth / identity / Stage-1 discovery / Stage-2 log mining tests.

ALL TESTS HERE USE MOCKED BOTO3 RESPONSES. They prove connector logic offline, not behaviour against a real AWS account.
"""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from aws_fakes import FakeClient, FakeSM, as_sm, client_error
from collectors.aws import auth as aws_auth
from collectors.aws.aws_discovery import build_workload_candidates, collect_config_evidence, discover_control_plane
from collectors.aws.confidence import Classification, TelemetryCoverage, classify_workload
from collectors.aws.identity import build_identity_verification, verify_aws_reader_access
from collectors.aws.logs_miner import correlate_executions, parse_structured_event
from config import AWSConfig

ACCT = "111122223333"


# ------------------------------------------------------------------ auth
def test_assume_role_requires_external_id():
    cfg = SimpleNamespace(regions=("us-east-1",), profile="", role_arn="arn:aws:iam::1:role/r", external_id="", role_session_name="s")
    with pytest.raises(ValueError, match="ExternalId"):
        aws_auth.AWSSessionManager(cfg)
    with pytest.raises(ValueError, match="AWS_EXTERNAL_ID|ExternalId"):
        AWSConfig(regions=("us-east-1",), role_arn="arn:aws:iam::1:role/r", external_id="").validate()


def test_assume_role_passes_external_id_and_never_keeps_permanent_keys(monkeypatch):
    sts = FakeClient({"assume_role": {"Credentials": {"AccessKeyId": "ASIA", "SecretAccessKey": "s", "SessionToken": "t"}}})
    created: list[dict] = []

    class FakeSession:
        def __init__(self, **kw):
            created.append(kw)

        def get_credentials(self):
            return SimpleNamespace(method="sso")

        def client(self, name, **_kw):
            return sts

    monkeypatch.setattr(aws_auth.boto3, "Session", FakeSession)
    cfg = SimpleNamespace(regions=("eu-west-1",), profile="", role_arn="arn:aws:iam::999:role/reader", external_id="ext-123", role_session_name="aispm")
    sm = aws_auth.AWSSessionManager(cfg)
    call = [kw for name, kw in sts.calls if name == "assume_role"][0]
    assert call["ExternalId"] == "ext-123" and call["RoleArn"].endswith("role/reader")
    assert sm.assumed_role and sm.credential_method == "assume-role" and not sm.uses_static_keys


def test_throttling_is_retried_with_backoff():
    slept: list[float] = []
    state = {"n": 0}

    def flaky():
        state["n"] += 1
        if state["n"] < 3:
            raise client_error("ThrottlingException")
        return {"ok": True}

    assert aws_auth.call_with_retry(flaky, service="lambda", region="us-east-1", sleep_fn=slept.append) == {"ok": True}
    assert len(slept) == 2 and slept[1] >= slept[0] * 0.5


def test_error_classification():
    assert isinstance(aws_auth.classify_error(client_error("AccessDeniedException"), service="s3", region="r"), aws_auth.AccessDeniedError)
    assert isinstance(aws_auth.classify_error(client_error("ExpiredToken"), service="s3", region="r"), aws_auth.ExpiredCredentialsError)


# ------------------------------------------------------------------ identity
def _identity_sm(deny_bedrock: bool = False, deny_simulate: bool = False) -> FakeSM:
    iam_resp = {
        "simulate_principal_policy": client_error("AccessDenied", "SimulatePrincipalPolicy") if deny_simulate else
        {"EvaluationResults": [{"EvalActionName": "iam:CreateUser", "EvalDecision": "implicitDeny"}]},
        "list_attached_role_policies": {"AttachedPolicies": [{"PolicyName": "ReadOnlyAccess"}]},
    }
    return FakeSM({
        "sts": FakeClient({"get_caller_identity": {"Account": ACCT, "Arn": f"arn:aws:sts::{ACCT}:assumed-role/Reader/s"}}),
        "bedrock": FakeClient({"list_foundation_models": client_error("AccessDeniedException")} if deny_bedrock else {}),
        "iam": FakeClient(iam_resp),
    })


def test_identity_report_and_per_service_isolation():
    cfg = SimpleNamespace(regions=("us-east-1",), role_arn="", external_id="")
    res = verify_aws_reader_access(cfg, session_manager=as_sm(_identity_sm(deny_bedrock=True)))
    assert res["account_id"] == ACCT and res["cloud"] == "aws"
    assert any(p["service"] == "bedrock" for p in res["permission_errors"])
    assert res["service_access"].get("lambda") == "ok"  # one denial never blocks the rest
    iv = build_identity_verification(res)
    assert iv.cloud == "aws" and iv.account_id == ACCT


def test_identity_unverified_when_simulate_denied():
    res = verify_aws_reader_access(SimpleNamespace(regions=("us-east-1",), role_arn="", external_id=""), session_manager=as_sm(_identity_sm(deny_simulate=True)))
    assert res["zero_write_permissions_verified"] is False  # never claims verified without proof


def test_identity_failure_does_not_raise():
    sm = FakeSM({"sts": FakeClient({"get_caller_identity": client_error("ExpiredToken")})})
    res = verify_aws_reader_access(SimpleNamespace(regions=("us-east-1",), role_arn="", external_id=""), session_manager=as_sm(sm))
    assert res["is_least_privilege_reader"] is False and res["account_id"] == ""


# ------------------------------------------------------------------ discovery
SECRET_VALUE = "sk-live-SUPERSECRET-VALUE"


def _discovery_sm(deny_sagemaker: bool = False) -> FakeSM:
    fn = {"FunctionName": "chat-fn", "FunctionArn": f"arn:aws:lambda:us-east-1:{ACCT}:function:chat-fn", "Runtime": "python3.12",
          "Role": f"arn:aws:iam::{ACCT}:role/chat-role"}
    return FakeSM({
        "lambda": FakeClient({
            # Real ListFunctions returns Environment + VpcConfig inline; the collector must keep NAMES only.
            "list_functions": {"Functions": [{**fn, "Environment": {"Variables": {"OPENAI_API_KEY": SECRET_VALUE, "MODEL_ID": "gpt-4"}},
                                              "VpcConfig": {"VpcId": "vpc-1", "SubnetIds": ["subnet-1"], "SecurityGroupIds": ["sg-1"]}}]},
            "list_tags": {"Tags": {"owner": "x"}},
        }),
        "sagemaker": FakeClient({"list_endpoints": client_error("AccessDeniedException")} if deny_sagemaker else {"Endpoints": []}),
        "s3": FakeClient({
            "list_buckets": {"Buckets": [{"Name": "kb-bucket"}]},
            "get_bucket_encryption": client_error("ServerSideEncryptionConfigurationNotFoundError"),
            "get_bucket_tagging": client_error("NoSuchTagSet"),
            "get_bucket_location": {"LocationConstraint": None},
            "list_objects_v2": AssertionError("S3 object contents/listing must never be read"),
            "get_object": AssertionError("S3 objects must never be read"),
        }),
        "iam": FakeClient({"list_attached_role_policies": {"AttachedPolicies": [{"PolicyName": "AmazonBedrockFullAccess"}]}}),
    })


def test_lambda_env_names_only_never_values():
    sm = _discovery_sm()
    inv = discover_control_plane(as_sm(sm), ["us-east-1"], ACCT)
    blob = json.dumps(inv, default=str)
    assert SECRET_VALUE not in blob
    fn = inv["lambda"][0]
    assert set(fn["env_var_names"]) == {"OPENAI_API_KEY", "MODEL_ID"}


def test_s3_metadata_only():
    sm = _discovery_sm()
    inv = discover_control_plane(as_sm(sm), ["us-east-1"], ACCT)
    assert inv["s3"] and inv["s3"][0]["name"] == "kb-bucket"
    called = {n for n, _ in sm.get_client("s3").calls}
    assert not called & {"get_object", "list_objects_v2", "list_objects", "select_object_content"}


def test_access_denied_is_isolated_per_service():
    inv = discover_control_plane(as_sm(_discovery_sm(deny_sagemaker=True)), ["us-east-1"], ACCT)
    assert inv["lambda"], "Lambda must still be discovered when SageMaker is denied"
    assert any(p["service"] == "sagemaker" for p in inv["permission_errors"])


def test_config_evidence_strengths_and_unknown_never_non_ai():
    inv = discover_control_plane(as_sm(_discovery_sm()), ["us-east-1"], ACCT)
    cands = build_workload_candidates(inv, ACCT)
    ev, cov = collect_config_evidence(cands, inv)
    wid = cands[0]["workload_id"]
    mine = [e for e in ev if e.workload_id == wid]
    assert {e.signal_type for e in mine} >= {"ai_env_var_names", "iam_ai_policy"}
    assert all(e.strength.value in ("weak", "moderate") for e in mine)  # env names / IAM are never STRONG
    res = classify_workload(wid, mine, cov[wid])
    assert res.classification == Classification.SUSPECTED_AI_APPLICATION and res.confidence <= 0.65
    # No evidence + incomplete telemetry => UNKNOWN, never NON_AI
    assert classify_workload("x", [], TelemetryCoverage(resource_config_inspected=True)).classification == Classification.UNKNOWN
    full = TelemetryCoverage(resource_config_inspected=True, application_telemetry_inspected=True, aws_audit_inspected=True)
    assert classify_workload("x", [], full).classification == Classification.NON_AI


# ------------------------------------------------------------------ Stage 2 execution correlation
def _ev(**kw):
    return json.dumps({"timestamp": "2026-01-01T00:00:00Z", **kw})


def test_execution_correlation_uses_explicit_ids_only():
    msgs = [
        _ev(event_type="execution_started", execution_id="e1", trace_id="t1", agent_name="planner"),
        _ev(event_type="tool_invoked", execution_id="e1", tool_name="search"),
        _ev(event_type="agent_delegated", execution_id="e1", delegate_to="worker"),
        _ev(event_type="execution_started", execution_id="e2", trace_id="t1", parent_execution_id="e1", agent_name="worker"),
        _ev(event_type="execution_completed", execution_id="e2"),
        _ev(event_type="tool_invoked", tool_name="orphan"),  # no execution_id => must NOT be joined by timestamp
    ]
    events = [p for m in msgs if (p := parse_structured_event(m))]
    traces = {t.operation_id: t for t in correlate_executions(events)}
    assert set(traces) == {"e1", "e2"}
    assert traces["e1"].child_execution_ids == ["e2"] and traces["e2"].parent_execution_id == "e1"
    assert "missing_terminal_execution_event" in "".join(traces["e1"].missing_telemetry)
    assert any(t.startswith("missing_tool_outcome:search") for t in traces["e1"].missing_telemetry)
    assert all(s.tool_name != "orphan" for t in traces.values() for s in t.spans)
