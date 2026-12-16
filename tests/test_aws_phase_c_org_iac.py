"""Phase C: Organizations multi-account scanning + IaC cross-check.

ALL TESTS USE MOCKED BOTO3 / SYNTHETIC FILES. Nothing contacts AWS.
"""
from __future__ import annotations

import copy
import json
from types import SimpleNamespace

import pytest

from aws_fakes import FakeClient, FakeSM, as_sm, client_error
from analyzer.benchmark_engine import build_posture_summary
from analyzer.correlator import correlate_aws_inventory
from collectors.aws import auth as aws_auth
from collectors.aws.iac_scanner import run_iac_cross_check, scan_paths
from collectors.aws.identity import build_identity_verification
from collectors.aws.organization import discover_aws_organization, select_accounts
from config import AWSConfig, ConnectorConfig
from demo_replay import AWS_DEMO_FILE

R = "us-east-1"


# ------------------------------------------------------------------ config
def test_org_requires_external_id_and_parses_env(monkeypatch):
    with pytest.raises(ValueError, match="ExternalId"):
        AWSConfig(org_enabled=True).validate()
    monkeypatch.setenv("AWS_ORG_ENABLED", "true")
    monkeypatch.setenv("AWS_EXTERNAL_ID", "ext-1234567890123456")
    monkeypatch.setenv("AWS_ORG_ACCOUNT_IDS", "111111111111, 222222222222")
    monkeypatch.setenv("AWS_ORG_EXCLUDE_ACCOUNT_IDS", "333333333333")
    monkeypatch.setenv("AWS_IAC_PATHS", "infra/tf,infra/cfn")
    cfg = AWSConfig.from_env()
    assert cfg.org_enabled and cfg.org_account_ids == ("111111111111", "222222222222") and cfg.org_exclude_account_ids == ("333333333333",)
    assert cfg.iac_paths == ("infra/tf", "infra/cfn") and cfg.org_role_name == "AISPMReader"


# ------------------------------------------------------------------ child_for_account (STS)
def test_child_for_account_assumes_member_role_with_external_id(monkeypatch):
    sts = FakeClient({"assume_role": {"Credentials": {"AccessKeyId": "ASIA", "SecretAccessKey": "s", "SessionToken": "t"}}})

    class FakeSession:
        def __init__(self, **kw):
            self.kw = kw

        def get_credentials(self):
            return SimpleNamespace(method="sso")

        def client(self, name, **_kw):
            return sts

    monkeypatch.setattr(aws_auth.boto3, "Session", FakeSession)
    base = aws_auth.AWSSessionManager(SimpleNamespace(regions=(R,), profile="", role_arn="", external_id="ext-abc", role_session_name="aispm"))
    child = base.child_for_account("444455556666", "AISPMReader")
    call = [kw for n, kw in sts.calls if n == "assume_role"][0]
    assert call["RoleArn"] == "arn:aws:iam::444455556666:role/AISPMReader" and call["ExternalId"] == "ext-abc"
    assert child.assumed_role and not child.uses_static_keys and child.role_arn.endswith("AISPMReader")
    nokey = aws_auth.AWSSessionManager(SimpleNamespace(regions=(R,), profile="", role_arn="", external_id="", role_session_name="x"))
    with pytest.raises(ValueError, match="ExternalId"):
        nokey.child_for_account("444455556666", "AISPMReader")


# ------------------------------------------------------------------ org orchestration
class OrgSM(FakeSM):
    """Mocked base manager that can 'assume' member accounts."""

    def __init__(self, accounts, base_account, fail=()):
        super().__init__({
            "sts": FakeClient({"get_caller_identity": {"Account": base_account, "Arn": f"arn:aws:sts::{base_account}:assumed-role/Mgmt/s"}}),
            "organizations": accounts if isinstance(accounts, FakeClient) else FakeClient({"list_accounts": {"Accounts": accounts}}),
        })
        self.account = base_account
        self.fail = set(fail)

    def child_for_account(self, account_id, role_name):
        if account_id in self.fail:
            raise aws_auth.AssumeRoleError("denied", service="sts", region=R, error_code="AccessDenied")
        child = OrgSM([], account_id)
        child.assumed_role = True
        return child


def _acct(i, status="ACTIVE"):
    return {"Id": i, "Name": f"acct-{i}", "Status": status}


def _fake_discover(cfg, *, session_manager):
    acct = session_manager.account
    wid = f"wl-{acct}"
    return {
        "cloud": "aws", "account_id": acct, "regions": [R], "auth": {"account_id": acct},
        "candidates": [{"workload_id": wid, "name": f"fn-{acct}", "service": "lambda", "resource_type": "function", "resource_id": acct, "region": R, "account_id": acct}],
        "classified": {wid: {"classification": "confirmed_ai_application"}}, "evidence_by_workload": {}, "coverage": {},
        "inventory": {"lambda": [{"name": f"fn-{acct}", "region": R}], "role_policies": {f"arn:{acct}": ["P"]},
                      "bedrock": {"agents": [], "invocation_logging": {R: {"enabled": acct == "111111111111"}}}},
        "logs": {"audit_events": [{"event_name": "InvokeModel"}]},
        "network": {"component_states": {"vpc_flow_logs": {"state": "active" if acct == "111111111111" else "partial", "deployed_count": 1}}, "visibility_status": "active" if acct == "111111111111" else "partial"},
        "collector_errors": [{"operation": "x"}], "permission_errors": [],
    }


def test_select_accounts_include_exclude_cap():
    accts = [{"id": str(i), "name": "", "status": "ACTIVE"} for i in range(1, 6)]
    chosen, skipped = select_accounts(accts, include=(), exclude=("2",), limit=3)
    assert [a["id"] for a in chosen] == ["1", "3", "4"] and {s["id"]: s["reason"] for s in skipped} == {"2": "excluded", "5": "max_accounts_cap"}
    chosen, skipped = select_accounts(accts, include=("1", "9"), exclude=(), limit=10)
    assert [a["id"] for a in chosen] == ["1"] and all(s["reason"] == "not_in_include_list" for s in skipped)


def test_org_scan_isolates_failed_accounts_and_merges():
    cfg = AWSConfig(regions=(R,), external_id="e" * 16, org_enabled=True, org_exclude_account_ids=("555555555555",))
    sm = OrgSM([_acct("111111111111"), _acct("222222222222"), _acct("333333333333"), _acct("444444444444", "SUSPENDED"), _acct("555555555555")], "111111111111", fail={"333333333333"})
    merged = discover_aws_organization(cfg, discover_fn=_fake_discover, session_manager=as_sm(sm))
    meta = {m["id"]: m for m in merged["accounts"]}
    assert meta["111111111111"]["scanned"] and meta["222222222222"]["scanned"]
    assert not meta["333333333333"]["scanned"] and "AssumeRoleError" in meta["333333333333"]["note"]  # one bad account never aborts the rest
    assert meta["555555555555"]["note"] == "excluded" and "444444444444" not in meta  # SUSPENDED accounts are not listed at all
    assert {c["account_id"] for c in merged["candidates"]} == {"111111111111", "222222222222"}
    assert {f["account_id"] for f in merged["inventory"]["lambda"]} == {"111111111111", "222222222222"}  # resources stamped
    assert set(merged["inventory"]["bedrock"]["invocation_logging"]) == {"111111111111/us-east-1", "222222222222/us-east-1"}
    assert merged["network"]["component_states"]["vpc_flow_logs"]["state"] == "partial"  # weakest account wins
    assert merged["network"]["visibility_status"] == "partial"
    assert any(e.get("account_id") == "333333333333" for e in merged["collector_errors"])
    assert merged["auth"]["org_mode"] is True


def test_org_falls_back_to_single_account_when_list_accounts_denied():
    cfg = AWSConfig(regions=(R,), external_id="e" * 16, org_enabled=True)
    sm = OrgSM(FakeClient({"list_accounts": client_error("AccessDeniedException")}), "111111111111")
    res = discover_aws_organization(cfg, discover_fn=_fake_discover, session_manager=as_sm(sm))
    assert res["account_id"] == "111111111111" and res["auth"]["org_mode"] is False
    assert res["accounts"][0]["note"].startswith("organizations:ListAccounts unavailable")
    assert any("ListAccounts" in json.dumps(e) for e in res["collector_errors"])


# ------------------------------------------------------------------ IaC cross-check
TF = '''
resource "aws_bedrockagent_agent" "claims" {
  agent_name = "claims-triage-agent"   # literal
  tags = { name = "ignored-nested" }
}
resource "aws_lambda_function" "other" {
  function_name = "${var.prefix}-thing"
}
resource "aws_vpc_endpoint" "br" {
  service_name = "com.amazonaws.${var.region}.bedrock-runtime"
}
'''
CFN = '''
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  Endpoint:
    Type: AWS::SageMaker::Endpoint
    Properties:
      EndpointName: !Ref EndpointNameParam
  Guard:
    Type: AWS::Bedrock::Guardrail
    Properties:
      Name: hr-guardrail
  Ghost:
    Type: AWS::Kendra::Index
    Properties:
      Name: ghost-index
'''
PLAN = {"planned_values": {"root_module": {"resources": [], "child_modules": [{"resources": [
    {"type": "aws_bedrockagent_agent", "name": "hr", "address": "module.x.aws_bedrockagent_agent.hr", "values": {"agent_name": "hr-helper-agent", "instruction": "SECRET PROMPT TEXT"}}]}]}}}


def _live() -> dict:
    return json.loads(AWS_DEMO_FILE.read_text(encoding="utf-8"))


def test_iac_parsing_names_only_and_skips_dirs(tmp_path):
    (tmp_path / "main.tf").write_text(TF)
    (tmp_path / "stack.yaml").write_text(CFN)
    (tmp_path / "plan.json").write_text(json.dumps(PLAN))
    skipped = tmp_path / ".terraform"
    skipped.mkdir()
    (skipped / "x.tf").write_text('resource "aws_bedrockagent_agent" "z" {\n agent_name = "should-not-appear"\n}\n')
    scan = scan_paths([str(tmp_path)])
    got = {(d["kind"], d["name"]) for d in scan["declared"]}
    assert ("bedrock_agent", "claims-triage-agent") in got and ("bedrock_agent", "hr-helper-agent") in got
    assert ("bedrock_guardrail", "hr-guardrail") in got and ("lambda_function", None) in got  # interpolated -> unresolved
    assert ("sagemaker_endpoint", None) in got and ("vpc_endpoint", "bedrock-runtime") in got  # !Ref intrinsic -> unresolved
    assert ("bedrock_agent", "should-not-appear") not in got and ("bedrock_agent", "ignored-nested") not in got
    assert "SECRET PROMPT TEXT" not in json.dumps(scan)  # attribute values are never retained
    assert scan["files_scanned"] == 3


def test_iac_cross_check_statuses_and_pipeline(tmp_path):
    (tmp_path / "main.tf").write_text(TF)
    (tmp_path / "stack.yaml").write_text(CFN)
    data = _live()
    iac = run_iac_cross_check(data, [str(tmp_path)])
    status = {m["name"]: m["status"] for m in [*iac["managed"], *iac["unmanaged"], *iac["unverified"]]}
    assert status["claims-triage-agent"] == "managed"
    assert status["hr-helper-agent"] == "unmanaged"  # bedrock agents are only declared by literal name, and this one is missing
    assert status["fraud-llm-endpoint"] == "unverified"  # endpoint declared with an unresolvable name: not claimed as shadow
    assert status["summarizer-fn"] == "unverified"  # a lambda declaration with an unresolved name exists
    assert any(d["name"] == "ghost-index" for d in iac["declared_not_deployed"])
    data["iac"] = iac
    cfg = ConnectorConfig(tenant_id="", client_id="", client_secret="", subscription_id="a", resource_group="a", location=R)
    summary = build_posture_summary(cfg, build_identity_verification(data["auth"]), correlate_aws_inventory(data), aws_data=data)
    by = {w.name: w for w in summary.workloads}
    assert any(f.rule_id.startswith("A22") for f in by["hr-helper-agent"].findings) and by["hr-helper-agent"].is_shadow_ai
    assert not any(f.rule_id.startswith("A22") for f in by["claims-triage-agent"].findings)
    assert not any(f.rule_id.startswith("A22") for f in by["fraud-llm-endpoint"].findings)  # unverified is never flagged as shadow
    assert summary.aws_posture.iac["declared_count"] >= 6


def test_iac_cross_check_without_declarations_marks_everything_unmanaged(tmp_path):
    (tmp_path / "empty.tf").write_text("# nothing here\n")
    iac = run_iac_cross_check(_live(), [str(tmp_path)])
    assert iac["declared_count"] == 0 and iac["unmanaged"] and not iac["managed"]


def test_iac_missing_path_is_reported_not_fatal(tmp_path):
    scan = scan_paths([str(tmp_path / "nope")])
    assert scan["declared"] == [] and scan["parse_errors"][0]["error"] == "path_not_found"
