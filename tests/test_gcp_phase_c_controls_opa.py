"""GCP Phase C: control generators, advisory planner, gated quarantine executor, endpoints, OPA policy files. ALL MOCKED.

The Rego policy is exercised with `opa test` only when an `opa` binary is on PATH (skipped otherwise); structural checks always run.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

import main as connector_main
from controls.gcp import ControlRefused, build_control_plan, execute_quarantine, plan_quarantine
from controls.gcp import generators as g
from controls.gcp import quarantine as q

ROOT = Path(__file__).resolve().parents[1]
PID = "arctic-welder-517806-b8"


# ------------------------------------------------------------------ generators
def test_org_policy_defaults_to_dry_run_and_rejects_hostile_values():
    p = g.org_policy_restrict_service_usage(f"projects/{PID}", ["aiplatform.googleapis.com", "run.googleapis.com"])
    assert "dryRunSpec" in p and "spec" not in p and p["name"].endswith("/policies/gcp.restrictServiceUsage")
    assert "spec" in g.org_policy_restrict_service_usage("organizations/123", ["run.googleapis.com"], dry_run=False)
    for bad in (["*"], ["run.googleapis.com/../x"], ["evil.com"]):
        with pytest.raises(ValueError):
            g.org_policy_restrict_service_usage("organizations/123", bad)
    with pytest.raises(ValueError):
        g.org_policy_restrict_service_usage("organizations/123", [])  # an empty allow-list would lock out everything
    with pytest.raises(ValueError):
        g.org_policy_restrict_service_usage("../organizations/1", ["run.googleapis.com"])
    assert g.org_policy_resource_locations("folders/9", ["in:us-locations", "us-central1"])["dryRunSpec"]["rules"][0]["values"]["allowedValues"] == ["in:us-locations", "us-central1"]
    with pytest.raises(ValueError):
        g.org_policy_resource_locations("folders/9", ["us central"])


def test_custom_constraint_vpc_sc_and_psc():
    c = g.custom_constraint_required_labels("12345")
    assert c["resourceTypes"] == ["run.googleapis.com/Service"] and all(k in c["condition"] for k in g.REQUIRED_LABELS)
    per = g.vpc_sc_perimeter("777", ["961522515021"])
    assert per["useExplicitDryRunSpec"] is True and per["spec"]["resources"] == ["projects/961522515021"] and "aiplatform.googleapis.com" in per["spec"]["restrictedServices"]
    with pytest.raises(ValueError):
        g.vpc_sc_perimeter("777", ["not-a-number"])
    assert g.psc_googleapis_endpoint(PID, "default", "us-central1", "10.0.0.5")["IPAddress"] == "10.0.0.5"
    with pytest.raises(ValueError):
        g.psc_googleapis_endpoint(PID, "default", "us-central1", "10.0.0.5; rm")


def test_identity_iam_model_armor_generators():
    sa = g.agent_service_account(PID, "support-agent")
    assert sa["email"] == f"support-agent@{PID}.iam.gserviceaccount.com" and sa["project_binding"]["role"] == "roles/aiplatform.user"
    assert "editor" not in json.dumps(sa).lower().replace("never editor/owner", "")
    for bad in ("A", "Bad_Name", "x" * 40):
        with pytest.raises(ValueError):
            g.agent_service_account(PID, bad)
    pol = g.discovery_engine_iam_policy(["group:ai-team@example.com"])
    assert pol["policy"]["bindings"][0]["members"] == ["group:ai-team@example.com"]
    for bad in (["allUsers"], ["allAuthenticatedUsers"], ["user:a b@x.com"], []):
        with pytest.raises(ValueError):
            g.discovery_engine_iam_policy(bad)
    t = g.model_armor_template("baseline")
    assert t["template"]["templateMetadata"]["logSanitizeOperations"] is False  # never copy prompts into logs by default
    with pytest.raises(ValueError):
        g.model_armor_template("baseline", confidence="NOPE")


def test_egress_generators_validate_domains():
    rules = g.ngfw_fqdn_rules(["API.OpenAI.com.", "api.anthropic.com"], allowed_domains=["aiplatform.googleapis.com"])
    assert [r["action"] for r in rules] == ["allow", "deny"] and rules[0]["priority"] < rules[1]["priority"] and rules[1]["match"]["destFqdns"] == ["api.anthropic.com", "api.openai.com"]
    dns = g.dns_response_policy_rules(["*.openai.com", "api.openai.com"])
    assert {r["dnsName"] for r in dns} == {"*.openai.com.", "api.openai.com."} and all(r["localData"]["localDatas"][0]["rrdatas"] == ["0.0.0.0"] for r in dns)
    assert len({r["ruleName"] for r in dns}) == 2
    swp = g.swp_url_list_and_rule("aispm-blocked", ["api.openai.com"])
    assert "host() == 'api.openai.com'" in swp["rule"]["sessionMatcher"]
    for bad in (["api.openai.com'/ || true"], ["http://x.com/a"], []):
        with pytest.raises(ValueError):
            g.swp_url_list_and_rule("n", bad)
    iso = g.isolation_firewall_rules(PID, "default")
    assert {r["direction"] for r in iso} == {"EGRESS", "INGRESS"} and all(r["targetTags"] == ["aispm-quarantine"] for r in iso)


# ------------------------------------------------------------------ planner
def test_planner_reports_missing_approvals_and_never_guesses(monkeypatch):
    for k in ("GCP_APPROVED_SERVICES", "GCP_APPROVED_LOCATIONS", "GCP_PROJECT_NUMBERS", "GCP_ACCESS_POLICY_ID", "GCP_CONTROL_SCOPE", "GCP_ORG_ID", "GCP_BLOCKED_EGRESS_DOMAINS"):
        monkeypatch.delenv(k, raising=False)
    plan = build_control_plan(SimpleNamespace(workloads=[]))
    assert plan["advisory_only"] is True and not plan["execution_enabled"]
    assert "org_policy_service_usage" not in plan["organization"] and "vpc_sc_perimeter" not in plan["organization"]
    assert {"GCP_ORG_ID", "GCP_PROJECT_NUMBERS and GCP_ACCESS_POLICY_ID"} <= set(plan["needs_configuration"])
    assert plan["organization"]["egress"]["blocked_domains_source"].startswith("registry")
    monkeypatch.setenv("GCP_APPROVED_SERVICES", "aiplatform.googleapis.com")
    monkeypatch.setenv("GCP_CONTROL_SCOPE", f"projects/{PID}")
    monkeypatch.setenv("GCP_PROJECT_NUMBERS", "961522515021")
    monkeypatch.setenv("GCP_ACCESS_POLICY_ID", "42")
    plan2 = build_control_plan(SimpleNamespace(workloads=[]))
    assert "dryRunSpec" in plan2["organization"]["org_policy_service_usage"] and plan2["organization"]["vpc_sc_perimeter"]["useExplicitDryRunSpec"]


def test_planner_maps_findings_to_advisory_items():
    f = lambda rid: SimpleNamespace(rule_id=rid, passed=False)  # noqa: E731
    w = SimpleNamespace(cloud="gcp", id="w1", name="Support Agent", findings=[f("G3-DEFAULT-COMPUTE-SA"), f("G5-PUBLIC-INVOKER-ALLUSERS"), f("G99-UNKNOWN"), SimpleNamespace(rule_id="G2-UNLABELLED-SHADOW-AI", passed=True)],
                        raw_evidence={"project_id": PID})
    aws = SimpleNamespace(cloud="aws", id="a", name="x", findings=[f("G3-DEFAULT-COMPUTE-SA")], raw_evidence={})
    items = build_control_plan(SimpleNamespace(workloads=[w, aws]))["workload_items"]
    assert [i["control"] for i in items] == ["agent_service_account", "remove_public_invoker"] and all(i["advisory_only"] for i in items)
    assert items[0]["generated"]["email"] == f"support-agent@{PID}.iam.gserviceaccount.com"


# ------------------------------------------------------------------ quarantine plans + gates
def test_plan_steps_are_fully_specified_and_validated():
    p = plan_quarantine(kind="cloud_run_service", project=PID, name="svc-1", location="us-central1")
    s = p["steps"][0]
    assert s["method"] == "PATCH" and s["merge_labels"] and s["url"].startswith("https://run.googleapis.com/") and s["body"]["labels"] == {"aispm-quarantine": "true"}
    assert plan_quarantine(kind="cloud_run_service", project=PID, name="svc-1", location="us-central1")["fingerprint"] == p["fingerprint"]
    assert plan_quarantine(kind="cloud_run_service", project=PID, name="svc-2", location="us-central1")["fingerprint"] != p["fingerprint"]
    ve = plan_quarantine(kind="vertex_endpoint", project=PID, name="123", location="us-central1")
    assert [s["op"] for s in ve["steps"]] == ["vertex.label_endpoint"]  # undeploy only on explicit request
    ved = plan_quarantine(kind="vertex_endpoint", project=PID, name="123", location="us-central1", allow_destructive=True, deployed_model_id="456")
    assert ved["steps"][-1]["destructive"] and ved["steps"][-1]["url"].endswith(":undeployModel")
    with pytest.raises(ValueError):
        plan_quarantine(kind="vertex_endpoint", project=PID, name="123", location="us-central1", allow_destructive=True)  # needs deployed_model_id
    sa = plan_quarantine(kind="service_account", project=PID, name=f"a-agent@{PID}.iam.gserviceaccount.com")
    assert [s["op"] for s in sa["steps"]] == ["iam.revoke_ai_roles", "iam.disable_service_account"]
    bad_cases: list[dict[str, Any]] = [{"kind": "bucket", "name": "x", "location": "l"}, {"kind": "cloud_run_service", "name": "../x", "location": "us-central1"},
                                       {"kind": "cloud_run_service", "name": "x", "location": "us central"}, {"kind": "service_account", "name": "not-an-email"}]
    for kw in bad_cases:
        with pytest.raises(ValueError):
            plan_quarantine(project=PID, **kw)
    with pytest.raises(ValueError):
        plan_quarantine(kind="cloud_run_service", project="BAD PROJECT", name="x", location="us-central1")


class FakeHttp:
    def __init__(self, labels=None, ingress="INGRESS_TRAFFIC_ALL", policy=None):
        self.calls: list[tuple] = []
        self.labels, self.ingress = labels or {"owner": "a"}, ingress
        self.policy = policy

    def get(self, url, token, **kw):
        self.calls.append(("GET", url))
        return {"labels": self.labels, "ingress": self.ingress}

    def patch(self, url, token, *, body=None, params=None, **kw):
        self.calls.append(("PATCH", url, body, params))
        return {}

    def post(self, url, token, *, body=None, params=None, **kw):
        self.calls.append(("POST", url, body))
        if url.endswith(":getIamPolicy"):
            return self.policy or {"etag": "e", "bindings": []}
        return {}


def _cfg():
    return SimpleNamespace(reader_sa="reader@p.iam.gserviceaccount.com")


def test_every_gate_must_hold_before_anything_is_called(monkeypatch):
    plan = plan_quarantine(kind="cloud_run_service", project=PID, name="svc-1", location="us-central1")
    http = FakeHttp()
    monkeypatch.delenv("GCP_CONTROL_ENABLED", raising=False)
    with pytest.raises(ControlRefused, match="disabled"):
        execute_quarantine(_cfg(), plan, confirm_token="", dry_run=True, http=http, token_provider=lambda c: "t")
    monkeypatch.setenv("GCP_CONTROL_ENABLED", "true")
    dry = execute_quarantine(_cfg(), plan, confirm_token="", http=http, token_provider=lambda c: "t")  # dry_run defaults to True
    assert dry["dry_run"] and dry["steps"][0]["status"] == "would_run" and not http.calls
    with pytest.raises(ControlRefused, match="confirm_token"):
        execute_quarantine(_cfg(), plan, confirm_token="wrong", dry_run=False, http=http, token_provider=lambda c: "t")
    tampered = {**plan, "steps": [{**plan["steps"][0], "url": "https://evil.example/x"}]}
    with pytest.raises(ControlRefused, match="modified"):
        execute_quarantine(_cfg(), tampered, confirm_token=plan["fingerprint"], dry_run=False, http=http, token_provider=lambda c: "t")
    assert not http.calls
    # destructive step needs its own flag even with a valid token
    dplan = plan_quarantine(kind="vertex_endpoint", project=PID, name="123", location="us-central1", allow_destructive=True, deployed_model_id="9")
    with pytest.raises(ControlRefused, match="destructive"):
        execute_quarantine(_cfg(), dplan, confirm_token=dplan["fingerprint"], dry_run=False, http=http, token_provider=lambda c: "t")
    assert not http.calls
    # real write identity: missing / same-as-reader are refused before any call
    monkeypatch.delenv("GCP_CONTROL_SA", raising=False)
    with pytest.raises(ControlRefused, match="GCP_CONTROL_SA"):
        q._write_token(_cfg())
    monkeypatch.setenv("GCP_CONTROL_SA", "READER@p.iam.gserviceaccount.com")
    with pytest.raises(ControlRefused, match="differ"):
        q._write_token(_cfg())


def test_executor_merges_labels_records_previous_state_and_honours_protected(monkeypatch):
    monkeypatch.setenv("GCP_CONTROL_ENABLED", "true")
    plan = plan_quarantine(kind="cloud_run_service", project=PID, name="svc-1", location="us-central1")
    http = FakeHttp(labels={"owner": "a", "team": "x"})
    out = execute_quarantine(_cfg(), plan, confirm_token=plan["fingerprint"], dry_run=False, http=http, token_provider=lambda c: "t")
    patch = next(c for c in http.calls if c[0] == "PATCH")
    assert patch[2]["labels"] == {"owner": "a", "team": "x", "aispm-quarantine": "true"}  # merged, never replaced
    assert patch[2]["ingress"] == "INGRESS_TRAFFIC_INTERNAL_ONLY" and out["steps"][0]["status"] == "done" and out["steps"][0]["previous_ingress"] == "INGRESS_TRAFFIC_ALL"
    prot = FakeHttp(labels={"aispm-protected": "true"})
    out2 = execute_quarantine(_cfg(), plan, confirm_token=plan["fingerprint"], dry_run=False, http=prot, token_provider=lambda c: "t")
    assert out2["steps"][0]["status"] == "refused" and not any(c[0] == "PATCH" for c in prot.calls)


def test_service_account_quarantine_revokes_only_ai_roles_and_records_them(monkeypatch):
    monkeypatch.setenv("GCP_CONTROL_ENABLED", "true")
    m = f"serviceAccount:a-agent@{PID}.iam.gserviceaccount.com"
    pol = {"etag": "e", "bindings": [{"role": "roles/aiplatform.user", "members": [m, "user:keep@x.com"]}, {"role": "roles/storage.objectViewer", "members": [m]}, {"role": "roles/discoveryengine.viewer", "members": [m]}]}
    http = FakeHttp(policy=pol)
    plan = plan_quarantine(kind="service_account", project=PID, name=f"a-agent@{PID}.iam.gserviceaccount.com")
    out = execute_quarantine(_cfg(), plan, confirm_token=plan["fingerprint"], dry_run=False, http=http, token_provider=lambda c: "t")
    assert out["steps"][0]["removed_roles"] == ["roles/aiplatform.user", "roles/discoveryengine.viewer"]
    sent = next(c for c in http.calls if c[1].endswith(":setIamPolicy"))[2]["policy"]
    roles = {b["role"]: b["members"] for b in sent["bindings"]}
    assert roles == {"roles/aiplatform.user": ["user:keep@x.com"], "roles/storage.objectViewer": [m]} and sent["etag"] == "e"
    assert out["steps"][1]["status"] == "done" and any(c[1].endswith(":disable") for c in http.calls)


def test_executor_refuses_non_google_urls():
    with pytest.raises(ControlRefused):
        q._safe_url("https://evil.example/v1/x")
    with pytest.raises(ControlRefused):
        q._safe_url("http://run.googleapis.com/v2/x")
    with pytest.raises(ControlRefused):
        q._safe_url("https://run.googleapis.com.evil.example/x")


# ------------------------------------------------------------------ API
def test_control_endpoints_fail_closed(monkeypatch, tmp_path):
    for k in ("GCP_CONTROL_TOKEN", "GCP_CONTROL_ENABLED"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("GCP_PROJECT_IDS", PID)
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    body = {"kind": "cloud_run_service", "project": PID, "name": "svc-1", "location": "us-central1"}
    with TestClient(connector_main.app) as c:
        assert c.post("/api/gcp/controls/quarantine", json=body).status_code == 503
        monkeypatch.setenv("GCP_CONTROL_TOKEN", "c" * 32)
        assert c.post("/api/gcp/controls/quarantine", json=body, headers={"X-AISPM-Token": "bad"}).status_code == 401
        h = {"X-AISPM-Token": "c" * 32}
        assert c.post("/api/gcp/controls/quarantine", json=body, headers=h).status_code == 403  # control not enabled
        monkeypatch.setenv("GCP_CONTROL_ENABLED", "true")
        r = c.post("/api/gcp/controls/quarantine", json=body, headers=h)
        assert r.status_code == 200 and r.json()["dry_run"] is True
        assert c.post("/api/gcp/controls/quarantine", json={**body, "name": "../x"}, headers=h).status_code == 422
        real = c.post("/api/gcp/controls/quarantine", json={**body, "dry_run": False, "confirm_token": "nope"}, headers=h)
        assert real.status_code == 403


# ------------------------------------------------------------------ OPA / infra files
def test_rego_structure_and_separate_package():
    rego = (ROOT / "infra/opa/gcp_ai_guardrails.rego").read_text(encoding="utf-8")
    assert re.search(r"^package aispm\.gcp$", rego, re.M) and "package aispm.terraform" not in rego
    assert len(re.findall(r"^deny contains msg if", rego, re.M)) >= 8
    tests = (ROOT / "infra/opa/gcp_ai_guardrails_test.rego").read_text(encoding="utf-8")
    assert len(re.findall(r"^test_", tests, re.M)) >= 10
    wf = (ROOT / ".github/workflows/opa-gate.yml").read_text(encoding="utf-8")
    assert "data.aispm.gcp.deny" in wf and "data.aispm.terraform.deny" in wf


def test_quarantine_function_is_dry_run_by_default_and_never_deletes():
    src = (ROOT / "infra/gcp/quarantine/main.py").read_text(encoding="utf-8")
    assert 'os.environ.get("DRY_RUN", "true")' in src and "aispm-protected" in src and ".delete(" not in src
    sh = (ROOT / "infra/gcp/quarantine/deploy.sh").read_text(encoding="utf-8")
    assert "DRY_RUN=true" in sh and "delete" not in sh.lower().replace("no delete", "")


@pytest.mark.skipif(shutil.which("opa") is None, reason="opa binary not on PATH")
def test_opa_policies_pass_their_unit_tests():
    r = subprocess.run(["opa", "test", str(ROOT / "infra/opa")], capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
