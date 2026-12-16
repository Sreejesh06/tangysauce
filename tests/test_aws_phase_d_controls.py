"""Phase D: control generators, gated quarantine executor, quarantine Lambda, advisory wiring.

ALL TESTS USE MOCKED BOTO3. Nothing contacts AWS and no policy is evaluated by a real IAM engine / OPA.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from fastapi.testclient import TestClient

from aws_fakes import FakeClient, FakeSM, as_sm
import main as connector_main
from analyzer.benchmark_engine import build_posture_summary
from analyzer.correlator import correlate_aws_inventory
from analyzer.remediation_copilot import synthesize_assisted_remediation
from collectors.aws.identity import build_identity_verification
from config import AWSConfig, ConnectorConfig
from controls.aws import ControlRefused, build_control_plan, execute_quarantine, plan_quarantine
from controls.aws import generators as g
from models import AssistedRemediationRequest

ROOT = Path(__file__).resolve().parents[1]
ACCT, R = "111122223333", "us-east-1"
CFG = AWSConfig(regions=(R,), external_id="e" * 16)


# ------------------------------------------------------------------ generators
def test_scp_generators_shape_and_validation():
    s = g.scp_deny_unapproved_regions(["us-east-1", "eu-west-1"])["Statement"][0]
    assert s["Effect"] == "Deny" and s["Condition"]["StringNotEquals"]["aws:RequestedRegion"] == ["us-east-1", "eu-west-1"] and "iam:*" in s["NotAction"]
    m = g.scp_allow_only_bedrock_models(["anthropic.claude-3-haiku-20240307-v1:0"])["Statement"][0]
    assert m["NotResource"] == ["arn:aws:bedrock:*::foundation-model/anthropic.claude-3-haiku-20240307-v1:0"]
    assert g.scp_deny_managed_ai_services(["Textract", "q"])["Statement"][0]["Action"] == ["qbusiness:*", "textract:*"]
    assert "ml.m5.large" in json.dumps(g.scp_restrict_sagemaker_instance_types(["ml.m5.large"]))
    for bad in (lambda: g.scp_deny_unapproved_regions([]), lambda: g.scp_allow_only_bedrock_models([]), lambda: g.scp_deny_unapproved_regions(["us-east-1\"]"]),
                lambda: g.scp_allow_only_bedrock_models(["*"]), lambda: g.scp_allow_only_bedrock_models(["a/../b"]),
                lambda: g.scp_deny_managed_ai_services(["iam"]), lambda: g.scp_restrict_sagemaker_instance_types(["m5.large"])):
        with pytest.raises(ValueError):
            bad()


def test_least_privilege_role_is_bounded_and_trust_has_confused_deputy_condition():
    p = g.agent_least_privilege_policy(agent_name="claims", account_id=ACCT, region=R, approved_model_ids=["amazon.titan-text-lite-v1"], s3_read_arns=["arn:aws:s3:::docs-bucket/claims/*"])
    blob = json.dumps(p)
    assert '"Resource": "*"' not in blob and "bedrock:*" not in blob and "claims" in blob
    with pytest.raises(ValueError):
        g.agent_least_privilege_policy(agent_name="x", account_id=ACCT, region=R, approved_model_ids=[])  # never an unbounded invoke policy
    with pytest.raises(ValueError):
        g.agent_least_privilege_policy(agent_name="x", account_id=ACCT, region=R, approved_model_ids=["m-1234"], s3_read_arns=["arn:aws:s3:::*"])
    t = g.agent_trust_policy("agentcore", ACCT, f"arn:aws:bedrock-agentcore:{R}:{ACCT}:runtime/rt-1")["Statement"][0]
    assert t["Condition"]["StringEquals"]["aws:SourceAccount"] == ACCT and t["Principal"]["Service"] == "bedrock-agentcore.amazonaws.com"
    with pytest.raises(ValueError):
        g.agent_trust_policy("ec2", ACCT)


def test_guardrail_policy_engine_approval_and_network_params():
    gr = g.bedrock_guardrail_params("baseline")
    assert {f["type"] for f in gr["contentPolicyConfig"]["filtersConfig"]} >= {"PROMPT_ATTACK", "HATE"}
    assert next(f for f in gr["contentPolicyConfig"]["filtersConfig"] if f["type"] == "PROMPT_ATTACK")["outputStrength"] == "NONE"
    assert g.apply_guardrail_params("gid", "1", "hi")["content"][0]["text"]["text"] == "hi"
    pol = g.agentcore_tool_allow_policy(f"arn:aws:bedrock-agentcore:{R}:{ACCT}:gateway/gw-1", ["lookup_claim"])
    assert 'AgentCore::Action::"lookup_claim"' in pol["definition"]["cedar"]["statement"] and "*" not in pol["definition"]["cedar"]["statement"]
    with pytest.raises(ValueError):
        g.agentcore_tool_allow_policy(f"arn:aws:bedrock-agentcore:{R}:{ACCT}:gateway/gw-1", ['x"); permit(principal'])
    arn = f"arn:aws:sagemaker:{R}:{ACCT}:model-package/grp/1"
    assert g.model_approval_params(arn)["ModelApprovalStatus"] == "PendingManualApproval"
    with pytest.raises(ValueError):
        g.model_approval_params(arn, "Approved")  # approval is never generated
    dns = g.dns_firewall_allowlist("egress", ["api.openai.com", "*.example.com"])
    assert [r["Action"] for r in dns["rules"]] == ["ALLOW", "BLOCK"] and dns["rules"][0]["Priority"] < dns["rules"][1]["Priority"]
    nfw = g.network_firewall_domain_allowlist("egress", ["*.example.com"])
    assert nfw["RuleGroup"]["RulesSource"]["RulesSourceList"]["Targets"] == [".example.com"]
    with pytest.raises(ValueError):
        g.dns_firewall_allowlist("egress", [])  # an empty allow-list would black-hole DNS
    pol = g.vpc_endpoint_policy(["amazon.titan-text-lite-v1"], org_id="o-abcdef1234")
    assert pol["Statement"][0]["Condition"]["StringEquals"]["aws:PrincipalOrgID"] == "o-abcdef1234"


# ------------------------------------------------------------------ quarantine gating + execution
def _sm():
    return FakeSM({"iam": FakeClient(), "lambda": FakeClient({"get_function_configuration": {"VpcConfig": {"SubnetIds": ["subnet-1"], "SecurityGroupIds": ["sg-old"]}}}), "sagemaker": FakeClient()})


def _plan(**kw):
    return plan_quarantine(kind="lambda_function", name="proxy-llm-fn", region=R, account_id=ACCT, role_name="proxy-role", isolation_sg_id="sg-0123456789abcdef0", **kw)


def test_quarantine_gates(monkeypatch):
    plan = _plan()
    with pytest.raises(ControlRefused, match="disabled"):
        execute_quarantine(CFG, plan, confirm_token="", dry_run=True)  # off by default, even for a dry run
    monkeypatch.setenv("AWS_CONTROL_ENABLED", "true")
    dry = execute_quarantine(CFG, plan, confirm_token="", dry_run=True, session_manager=as_sm(_sm()))
    assert dry["dry_run"] and all(s["status"] == "would_run" for s in dry["steps"]) and dry["fingerprint"] == plan["fingerprint"]
    sm = _sm()
    with pytest.raises(ControlRefused, match="confirm_token"):
        execute_quarantine(CFG, plan, confirm_token="nope", dry_run=False, session_manager=as_sm(sm))
    assert not any(c.calls for c in sm.clients.values())  # a refused call touches nothing
    tampered = {**plan, "steps": plan["steps"][:1]}
    with pytest.raises(ControlRefused, match="modified"):
        execute_quarantine(CFG, tampered, confirm_token=plan["fingerprint"], dry_run=False, session_manager=as_sm(sm))
    monkeypatch.delenv("AWS_CONTROL_ROLE_ARN", raising=False)
    with pytest.raises(ControlRefused, match="AWS_CONTROL_ROLE_ARN"):
        execute_quarantine(CFG, plan, confirm_token=plan["fingerprint"], dry_run=False)  # read-only creds are never used to write


def test_quarantine_execution_steps_and_isolation(monkeypatch):
    monkeypatch.setenv("AWS_CONTROL_ENABLED", "true")
    plan = _plan()
    sm = _sm()
    out = execute_quarantine(CFG, plan, confirm_token=plan["fingerprint"], dry_run=False, session_manager=as_sm(sm))
    assert all(s["status"] == "done" for s in out["steps"])
    iam, lam = sm.clients["iam"].calls, sm.clients["lambda"].calls
    put = next(kw for n, kw in iam if n == "put_role_policy")
    assert json.loads(put["PolicyDocument"])["Statement"][0]["Effect"] == "Deny" and put["RoleName"] == "proxy-role"
    assert ("put_function_concurrency", {"FunctionName": "proxy-llm-fn", "ReservedConcurrentExecutions": 0}) in lam
    swap = next(kw for n, kw in lam if n == "update_function_configuration")
    assert swap["VpcConfig"] == {"SubnetIds": ["subnet-1"], "SecurityGroupIds": ["sg-0123456789abcdef0"]}
    assert [s for s in out["steps"] if s["op"] == "lambda.swap_security_groups"][0]["previous_security_groups"] == ["sg-old"]
    # one failing step is reported and does not stop the rest
    sm2 = _sm()
    sm2.clients["iam"].responses["put_role_policy"] = RuntimeError("boom")
    out2 = execute_quarantine(CFG, plan, confirm_token=plan["fingerprint"], dry_run=False, session_manager=as_sm(sm2))
    assert out2["steps"][0]["status"] == "failed" and any(s["status"] == "done" for s in out2["steps"][1:])


def test_destructive_step_needs_explicit_opt_in(monkeypatch):
    monkeypatch.setenv("AWS_CONTROL_ENABLED", "true")
    base = plan_quarantine(kind="sagemaker_endpoint", name="ep", region=R, account_id=ACCT)
    assert not any(s.get("destructive") for s in base["steps"])  # endpoint quarantine is tag-only unless asked
    plan = plan_quarantine(kind="sagemaker_endpoint", name="ep", region=R, account_id=ACCT, allow_destructive=True)
    assert any(s["op"] == "sagemaker.delete_endpoint" for s in plan["steps"])
    with pytest.raises(ControlRefused, match="destructive"):
        execute_quarantine(CFG, plan, confirm_token=plan["fingerprint"], dry_run=False, allow_destructive=False, session_manager=as_sm(_sm()))
    for kind, name, role in (("ec2", "f", ""), ("lambda_function", "a; rm -rf", ""), ("lambda_function", "f", "r/../x")):
        with pytest.raises(ValueError):
            plan_quarantine(kind=kind, name=name, region=R, account_id=ACCT, role_name=role)


# ------------------------------------------------------------------ the CloudFormation Lambda (extracted, run with mocked boto3)
class _CfnLoader(yaml.SafeLoader):
    pass


_CfnLoader.add_multi_constructor("!", lambda loader, suffix, node: {"__tag__": suffix})


def _handler(monkeypatch, dry: str, destructive: str = "false"):
    doc = yaml.load((ROOT / "infra/aws/quarantine.yaml").read_text(encoding="utf-8"), Loader=_CfnLoader)  # noqa: S506
    code = doc["Resources"]["QuarantineFunction"]["Properties"]["Code"]["ZipFile"]
    assert doc["Resources"]["QuarantineFunction"]["Properties"]["Environment"]["Variables"]["DRY_RUN"] == {"__tag__": "Ref"}
    monkeypatch.setenv("DRY_RUN", dry)
    monkeypatch.setenv("ALLOW_DESTRUCTIVE", destructive)
    clients: dict[str, FakeClient] = {}
    import boto3

    monkeypatch.setattr(boto3, "client", lambda svc, region_name=None: clients.setdefault(svc, FakeClient()))
    ns: dict = {}
    exec(compile(code, "quarantine_lambda", "exec"), ns)  # noqa: S102 (test of our own template code)
    return ns["handler"], clients


CTX = SimpleNamespace(invoked_function_arn=f"arn:aws:lambda:{R}:{ACCT}:function:q")


def test_cfn_default_is_dry_run_and_lambda_behaviour(monkeypatch):
    doc = yaml.load((ROOT / "infra/aws/quarantine.yaml").read_text(encoding="utf-8"), Loader=_CfnLoader)  # noqa: S506
    assert doc["Parameters"]["DryRun"]["Default"] == "true" and doc["Parameters"]["AllowDestructive"]["Default"] == "false"
    event = {"detail": {"kind": "lambda_function", "name": "fn", "region": R, "account_id": ACCT, "role_name": "fn-role"}}
    h, clients = _handler(monkeypatch, "true")
    out = h(event, CTX)
    assert out["status"] == "dry_run" and not clients  # dry run creates no client, calls nothing
    h, clients = _handler(monkeypatch, "false")
    assert h(event, CTX)["status"] == "executed" and [n for n, _ in clients["lambda"].calls] == ["put_function_concurrency"] and [n for n, _ in clients["iam"].calls] == ["put_role_policy", "tag_role"]
    assert h({"detail": {**event["detail"], "account_id": "999999999999"}}, CTX)["reason"] == "account mismatch"  # cannot be pointed at another account
    assert h({"detail": {**event["detail"], "name": "x; y"}}, CTX)["status"] == "rejected"
    assert h({"detail": {**event["detail"], "kind": "ec2_instance"}}, CTX)["reason"] == "unsupported kind"
    ep = {"detail": {"kind": "sagemaker_endpoint", "name": "ep", "region": R, "account_id": ACCT}}
    h, clients = _handler(monkeypatch, "false", "false")
    h(ep, CTX)
    assert "sagemaker" not in clients  # DeleteEndpoint needs AllowDestructive
    h, clients = _handler(monkeypatch, "false", "true")
    h(ep, CTX)
    assert [n for n, _ in clients["sagemaker"].calls] == ["delete_endpoint"]


def test_opa_files_are_present_and_policies_cover_required_controls():
    rego = (ROOT / "infra/opa/ai_guardrails.rego").read_text(encoding="utf-8")
    for needle in ("direct_internet_access", "guardrail_configuration", "PUBLIC", "enable_network_isolation", "0.0.0.0/0", "approved_instances", "wildcard AI action"):
        assert needle in rego
    assert re.search(r"^package aispm\.terraform$", rego, re.M)
    wf = yaml.safe_load((ROOT / ".github/workflows/opa-gate.yml").read_text(encoding="utf-8"))
    steps = json.dumps(wf)
    assert "opa test infra/opa" in steps and "terraform plan -refresh=false" in steps and "setup-opa" in steps


# ------------------------------------------------------------------ planner + copilot + API
def _summary():
    data = json.loads(connector_main.demo_replay.AWS_DEMO_FILE.read_text(encoding="utf-8"))
    cfg = ConnectorConfig(tenant_id="", client_id="", client_secret="", subscription_id="a", resource_group="a", location=R)
    return data, build_posture_summary(cfg, build_identity_verification(data["auth"]), correlate_aws_inventory(data), aws_data=data)


def test_plan_reports_missing_config_and_never_guesses(monkeypatch):
    for v in ("AWS_APPROVED_REGIONS", "AWS_APPROVED_MODELS", "AWS_APPROVED_SAGEMAKER_INSTANCES", "AWS_DENIED_MANAGED_AI", "AWS_APPROVED_EGRESS_DOMAINS"):
        monkeypatch.delenv(v, raising=False)
    _, summary = _summary()
    plan = build_control_plan(summary)
    assert plan["advisory_only"] is True and "scp_bedrock_models" not in plan["organization"]
    assert {"AWS_APPROVED_REGIONS", "AWS_APPROVED_MODELS", "AWS_APPROVED_EGRESS_DOMAINS"} <= set(plan["needs_configuration"])
    monkeypatch.setenv("AWS_APPROVED_MODELS", "amazon.titan-text-lite-v1")
    monkeypatch.setenv("AWS_APPROVED_REGIONS", R)
    plan = build_control_plan(summary)
    assert "scp_bedrock_models" in plan["organization"] and "vpc_endpoint_policy" in plan["organization"] and plan["execution_enabled"] is False


def test_copilot_aws_branch_is_offline_and_advisory(monkeypatch):
    monkeypatch.setenv("REMEDIATION_LLM_API_KEY", "should-not-be-used")
    import analyzer.remediation_copilot as rc

    monkeypatch.setattr(rc.httpx, "post", lambda *a, **k: (_ for _ in ()).throw(AssertionError("AWS data must not be sent to an external LLM")))
    _, summary = _summary()
    w = next(x for x in summary.workloads if str(x.cloud) == "aws" and any(not f.passed for f in x.findings))
    r = synthesize_assisted_remediation(summary, AssistedRemediationRequest(workload_id=w.id))
    assert r.advisory_only and r.requires_human_review and r.model == "deterministic-aws-controls" and r.aws_policy and not r.azure_cli


def test_control_api_is_fail_closed(monkeypatch, tmp_path):
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    body = {"kind": "lambda_function", "name": "fn", "region": R, "account_id": ACCT}
    with TestClient(connector_main.app) as c:
        assert c.post("/api/aws/controls/quarantine", json=body).status_code == 503  # no AWS_CONTROL_TOKEN configured
        monkeypatch.setenv("AWS_CONTROL_TOKEN", "c" * 32)
        assert c.post("/api/aws/controls/quarantine", json=body, headers={"X-AISPM-Token": "bad"}).status_code == 401
        h = {"X-AISPM-Token": "c" * 32}
        assert c.post("/api/aws/controls/quarantine", json=body, headers=h).status_code == 403  # AWS_CONTROL_ENABLED is off
        monkeypatch.setenv("AWS_CONTROL_ENABLED", "true")
        r = c.post("/api/aws/controls/quarantine", json=body, headers=h)  # default: dry run
        assert r.status_code == 200 and r.json()["dry_run"] is True
        assert c.post("/api/aws/controls/quarantine", json={**body, "dry_run": False, "confirm_token": "x"}, headers=h).status_code == 403
        assert c.post("/api/aws/controls/quarantine", json={**body, "kind": "ec2"}, headers=h).status_code == 422
