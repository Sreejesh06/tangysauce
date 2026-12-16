"""GCP Phase A: ObservabilityConfig privacy, SCC AI/network split, billing, egress controls, IaC cross-check.

ALL TESTS MOCK GCP REST. Nothing contacts Google Cloud; API shapes marked UNVERIFIED in code are not proven by these tests.
"""
from __future__ import annotations

import json
from types import SimpleNamespace

from analyzer.benchmark_engine import _gcp_enforcement_findings, build_posture_summary
from analyzer.correlator import correlate_gcp_inventory
from collectors.aws.identity import build_identity_verification
from collectors.gcp import asset_inventory, billing, discovery_engine, egress_controls
from collectors.gcp.auth import GcpRestError
from collectors.gcp.iac_scanner import cross_check, scan_paths
from config import ConnectorConfig

PID = "arctic-welder-517806-b8"


def _cfg(**kw):
    return SimpleNamespace(**{"project_ids": (PID,), "org_id": "", "regions": ("us-central1",), **kw})


# ------------------------------------------------------------------ ObservabilityConfig
def test_observability_is_whitelisted_booleans_only_and_flags_sensitive_logging(monkeypatch):
    raw = {"observabilityEnabled": True, "sensitiveLoggingEnabled": True, "loggedPromptSample": "SECRET PROMPT", "sink": "projects/x/sinks/y"}
    safe = discovery_engine.privacy_safe_observability(raw)
    assert safe == {"configured": True, "observability_enabled": True, "sensitive_logging_enabled": True, "privacy_review_required": True}
    assert "SECRET" not in json.dumps(safe)
    assert discovery_engine.privacy_safe_observability(None)["configured"] is False  # unreadable/absent is not "off"

    def fake(url, _t, *, list_key, **_k):
        if url.endswith("/engines") and "/locations/global/" in url:
            return [{"name": f"projects/{PID}/locations/global/collections/default_collection/engines/e1", "displayName": "support-app", "observabilityConfig": raw}]
        return []

    monkeypatch.setattr(discovery_engine, "gcp_get_paginated", fake)
    out = discovery_engine.collect_discovery_engine(_cfg(), "tok")
    assert out["privacy_review_resources"] == ["support-app"] and out["usage_audit_logging_enabled"] is True
    assert "SECRET" not in json.dumps(out)
    f = _gcp_enforcement_findings({"discovery_engine": out})
    assert [x["rule"] for x in f] == ["G8-DE-SENSITIVE-LOGGING"] and f[0]["advisory_only"]


# ------------------------------------------------------------------ SCC
def test_scc_splits_ai_and_network_findings_and_denial_is_not_empty(monkeypatch):
    rows = [{"finding": {"name": "n1", "category": "VERTEX_AI_PUBLIC_ENDPOINT", "severity": "HIGH", "state": "ACTIVE", "resourceName": "//aiplatform.googleapis.com/projects/p/endpoints/1"}},
            {"finding": {"name": "n2", "category": "OPEN_FIREWALL", "severity": "MEDIUM", "state": "ACTIVE", "resourceName": "//compute.googleapis.com/projects/p/global/firewalls/f"}},
            {"finding": {"name": "n3", "category": "BUCKET_POLICY_ONLY_DISABLED", "severity": "LOW", "state": "ACTIVE", "resourceName": "//storage.googleapis.com/b"}}]
    seen = {}

    def fake(url, _t, *, list_key, params=None, **_k):
        seen.update(url=url, params=params)
        return rows

    monkeypatch.setattr(asset_inventory, "gcp_get_paginated", fake)
    errs: list = []
    scc = asset_inventory._check_scc_status("123", "tok", errs)
    assert scc["status"] == "available" and len(scc["ai_findings"]) == 1 and len(scc["network_findings"]) == 1 and scc["by_severity"]["HIGH"] == 1
    assert seen["params"]["filter"] == 'state="ACTIVE"' and "/organizations/123/" in seen["url"]
    assert [x["rule"] for x in _gcp_enforcement_findings({"scc_status": scc})] == ["G10-SCC-AI-FINDINGS"]

    def deny(*_a, **_k):
        raise GcpRestError("HTTP 403", status_code=403)

    monkeypatch.setattr(asset_inventory, "gcp_get_paginated", deny)
    errs = []
    denied = asset_inventory._check_scc_status("123", "tok", errs)
    assert denied["status"] == "not_accessible" and errs and not _gcp_enforcement_findings({"scc_status": denied})


# ------------------------------------------------------------------ billing (R18)
def test_billing_only_verified_absence_is_a_finding(monkeypatch):
    def fake_json(url, _t, **_k):
        return {"billingEnabled": True, "billingAccountName": "billingAccounts/ABC-123"}

    monkeypatch.setattr(billing, "gcp_get_json", fake_json)
    monkeypatch.setattr(billing, "gcp_get_paginated", lambda *a, **k: [])
    b = billing.collect_billing(_cfg(), "tok")
    assert b["projects"][0]["budgets_count"] == 0 and billing.billing_findings(b)[0]["rule"] == "R18-NO-BILLING-BUDGET"

    def deny(*_a, **_k):
        raise GcpRestError("HTTP 403", status_code=403)

    monkeypatch.setattr(billing, "gcp_get_paginated", deny)
    b2 = billing.collect_billing(_cfg(), "tok")
    assert b2["projects"][0]["budgets_count"] is None and not billing.billing_findings(b2) and b2["collector_errors"]  # unreadable != "no budget"
    monkeypatch.setattr(billing, "gcp_get_json", deny)
    assert billing.collect_billing(_cfg(), "tok")["projects"][0]["status"] == "not_accessible"


# ------------------------------------------------------------------ egress controls
def test_egress_controls_ngfw_swp_dns_and_honest_unreadable(monkeypatch):
    def fake(url, _t, *, list_key, **_k):
        if url.endswith("/global/firewallPolicies"):
            return [{"name": "egress-pol", "rules": [{"action": "allow", "match": {"destFqdns": ["api.example.com"]}}, {"action": "deny", "match": {"destFqdns": ["api.openai.com"]}}, {"action": "allow", "match": {"srcIpRanges": ["10.0.0.0/8"]}}]}]
        if url.endswith("/gateways"):
            return [{"name": f"projects/{PID}/locations/us-central1/gateways/swp1", "type": "SECURE_WEB_GATEWAY", "gatewaySecurityPolicy": "x/pol1"}]
        if url.endswith("/gatewaySecurityPolicies"):
            return [{"name": f"projects/{PID}/locations/us-central1/gatewaySecurityPolicies/pol1"}]
        if url.endswith("/pol1/rules"):
            return [{"basicProfile": "ALLOW"}, {"basicProfile": "DENY"}]
        if url.endswith("/urlLists"):
            return [{"name": "x/ul1", "values": ["api.example.com"]}]
        if url.endswith("/responsePolicies"):
            return [{"responsePolicyName": "block-ai", "networks": [{"networkUrl": "n/default"}]}]
        if url.endswith("/rules") and "responsePolicies" in url:
            return [{"dnsName": "api.openai.com.", "localData": {}}, {"dnsName": "*.anthropic.com.", "localData": {}}, {"dnsName": "api.mistral.ai.", "behavior": "bypassResponsePolicy"}]
        return []

    monkeypatch.setattr(egress_controls, "gcp_get_paginated", fake)
    out = egress_controls.collect_egress_controls(_cfg(), "tok", regions=["us-central1"])
    ng = out["ngfw_policies"][0]
    assert ng["fqdn_rules_count"] == 2 and ng["fqdn_allow_hosts"] == ["api.example.com"] and ng["fqdn_deny_hosts"] == ["api.openai.com"]
    assert out["swp_gateways"][0]["name"] == "swp1" and out["swp_policies"][0]["deny_rules"] == 1 and out["swp_url_lists"][0]["hosts"] == ["api.example.com"]
    blocked = out["dns_response_policies"][0]["blocked_ai_domains"]
    assert "api.openai.com" in blocked and "api.anthropic.com" in blocked and "api.mistral.ai" not in blocked  # bypass rule does not block
    assert out["component_states"]["dns_response_policies"]["state"] == "configured" and out["access"]["dns_response"] is True
    gcp = {"network": {"egress_controls": out}}
    assert any(f["rule"] == "G9-DNS-AI-DOMAINS-UNBLOCKED" for f in _gcp_enforcement_findings(gcp))

    def deny(*_a, **_k):
        raise GcpRestError("HTTP 403", status_code=403)

    monkeypatch.setattr(egress_controls, "gcp_get_paginated", deny)
    dn = egress_controls.collect_egress_controls(_cfg(), "tok")
    assert dn["component_states"]["ngfw"]["state"] == "not_accessible" and dn["dns_unblocked_ai_domains"] == []
    assert not _gcp_enforcement_findings({"network": {"egress_controls": dn}})  # unreadable DNS policies are never "unblocked"


# ------------------------------------------------------------------ IaC cross-check
TF = '''
resource "google_cloud_run_v2_service" "api" {
  name     = "declared-svc"
  location = "us-central1"
  template { containers { image = "x" } }
}
resource "google_vertex_ai_endpoint" "ep" {
  display_name = "${var.prefix}-endpoint"
}
'''


def _gcp_data():
    return {"project_ids": [PID], "vertex": {"endpoints": [{"id": f"projects/{PID}/locations/us-central1/endpoints/1", "name": "other-endpoint", "project_id": PID, "labels": {}}]},
            "serverless": {"cloud_run_services": [
                {"id": f"projects/{PID}/locations/us-central1/services/declared-svc", "name": "declared-svc", "project_id": PID, "has_ai_package_hint": True, "labels": {"owner": "a", "agent": "b", "repo": "c"}},
                {"id": f"projects/{PID}/locations/us-central1/services/rogue-svc", "name": "rogue-svc", "project_id": PID, "has_ai_package_hint": True, "labels": {}}]}}


def test_iac_cross_check_statuses_names_only_and_g7(tmp_path):
    (tmp_path / "main.tf").write_text(TF)
    skipped = tmp_path / ".terraform"
    skipped.mkdir()
    (skipped / "x.tf").write_text('resource "google_cloud_run_v2_service" "z" {\n name = "should-not-appear"\n}\n')
    scan = scan_paths([str(tmp_path)])
    assert {(d["kind"], d["name"]) for d in scan["declared"]} == {("cloud_run_service", "declared-svc"), ("vertex_endpoint", None)}
    data = _gcp_data()
    res = cross_check(data, scan)
    assert [m["name"] for m in res["managed"]] == ["declared-svc"]
    assert [m["name"] for m in res["unmanaged"]] == ["rogue-svc"]
    assert [m["name"] for m in res["unverified"]] == ["other-endpoint"]  # endpoint declared with an interpolated name: never called shadow
    assert res["status_by_resource"][f"projects/{PID}/locations/us-central1/services/rogue-svc"] == "unmanaged"
    data["iac"] = res
    wl = {w.name: w for w in correlate_gcp_inventory(data)}
    assert wl["rogue-svc"].raw_evidence["iac_status"] == "unmanaged" and wl["rogue-svc"].is_shadow_ai
    cfg = ConnectorConfig(tenant_id="", client_id="", client_secret="", subscription_id=PID, resource_group=PID, location="us-central1")
    summary = build_posture_summary(cfg, build_identity_verification({"account_id": PID}), list(wl.values()), gcp_data=data)
    by = {w.name: w for w in summary.workloads}
    assert any(f.rule_id == "G7-UNMANAGED-AI-RESOURCE" for f in by["rogue-svc"].findings)
    assert not any(f.rule_id == "G7-UNMANAGED-AI-RESOURCE" for f in by["declared-svc"].findings)
    assert not any(f.rule_id == "G7-UNMANAGED-AI-RESOURCE" for f in by["other-endpoint"].findings)
    assert summary.gcp_posture.iac["declared_count"] == 2


# ------------------------------------------------------------------ regressions found by the first LIVE scan
def test_user_adc_sends_quota_project_header_but_service_account_modes_do_not(monkeypatch):
    from collectors.gcp import auth as a

    monkeypatch.delenv("GCP_QUOTA_PROJECT", raising=False)
    monkeypatch.setattr(a, "google_auth_default", lambda scopes=None: (object(), PID))
    with __import__("warnings").catch_warnings():
        __import__("warnings").simplefilter("ignore")
        a.build_gcp_credentials(SimpleNamespace(auth_mode="adc", project_ids=(PID,), reader_sa="", wif_audience=""))
    assert a._build_headers("t")["x-goog-user-project"] == PID  # live: CAI/API keys/Org Policy returned 403 without it
    assert a._build_headers("t", "other")["x-goog-user-project"] == "other"  # an explicit project still wins
    a.set_default_quota_project("")
    assert "x-goog-user-project" not in a._build_headers("t")  # reader-SA modes must not require serviceusage.services.use


def test_disabled_api_means_nothing_deployed_not_an_error(monkeypatch):
    from collectors.gcp.auth import is_api_disabled_error

    off = GcpRestError("HTTP 403 for https://networkservices.googleapis.com/x: Network Services API has not been used in project p before or it is disabled.", status_code=403)
    assert is_api_disabled_error(off) and not is_api_disabled_error(GcpRestError("HTTP 403 for x: The caller does not have permission", status_code=403))

    def fake(url, _t, *, list_key, **_k):
        if "networkservices" in url or "networksecurity" in url:
            raise off
        return []

    monkeypatch.setattr(egress_controls, "gcp_get_paginated", fake)
    out = egress_controls.collect_egress_controls(_cfg(), "tok", regions=["us-central1"])
    assert out["access"]["swp"] is True and out["component_states"]["secure_web_proxy"]["state"] == "not_deployed" and not out["collector_errors"]
