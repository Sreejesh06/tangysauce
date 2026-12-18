"""Top 3 CNAPP (Wiz, Prisma Cloud, CrowdStrike) and Top 3 CNUM/SIEM (Sentinel, Splunk, Datadog) across AWS, Azure, and GCP. MOCKED: no network."""
from __future__ import annotations

import json
import httpx
import pytest
from fastapi.testclient import TestClient

import main as connector_main
from integrations import alerts, cnapp_siem as cs

SUB_ID = "11111111-2222-3333-4444-555555555555"


@pytest.fixture(autouse=True)
def _clean_alerts():
    alerts.reset_state()
    alerts.reset_gcp_state()
    alerts.reset_azure_state()
    yield
    alerts.reset_state()
    alerts.reset_gcp_state()
    alerts.reset_azure_state()


def _mock_http(monkeypatch, responder):
    calls = []

    class FakeHTTP:
        def __init__(self, **kw):
            calls.append(("init", kw))

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, url, headers=None, params=None):
            return self._handle("GET", url, headers, params, None)

        def post(self, url, headers=None, json=None):
            return self._handle("POST", url, headers, None, json)

        def _handle(self, method, url, headers=None, params=None, json=None):
            calls.append((method, url, headers, params, json))
            status, body = responder(method, url, headers, params, json)
            return httpx.Response(status, content=json_bytes(body), request=httpx.Request(method, url))

    def json_bytes(obj):
        return json.dumps(obj).encode("utf-8")

    monkeypatch.setattr(cs.httpx, "Client", FakeHTTP)
    return calls


# ------------------------------------------------------------------ Top 3 CNAPP across AWS, Azure, GCP
def test_top3_cnapp_adapters_normalize_and_crosscheck_all_3_clouds(monkeypatch):
    # 1. Wiz (GraphQL POST) -> AWS cross-check
    def wiz_resp(method, url, headers, params, body):
        assert method == "POST" and headers["Authorization"] == "Bearer wiz-tok"
        return 200, {"data": {"cloudResources": {"nodes": [
            {"id": "arn:aws:bedrock:us-east-1:123456789012:agent/a1", "name": "support-agent", "nativeType": "bedrock_agent", "region": "us-east-1", "subscriptionExternalId": "123456789012"},
            {"id": "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/rt1", "name": "wiz-only-rt", "type": "agentcore_runtime", "region": "us-east-1", "subscriptionExternalId": "123456789012"},
        ]}}}

    _mock_http(monkeypatch, wiz_resp)
    monkeypatch.setenv("AWS_CNAPP_ADAPTER", "wiz")
    monkeypatch.setenv("AWS_CNAPP_URL", "https://api.wiz.io/graphql")
    monkeypatch.setenv("AWS_CNAPP_TOKEN", "wiz-tok")
    aws_data = {"account_id": "123456789012", "inventory": {"bedrock": {"agents": [{"name": "support-agent", "account_id": "123456789012"}]}, "agentcore": {"runtimes": [{"name": "local-rt", "account_id": "123456789012"}]}}}
    aws_out = cs.run_integrations(aws_data)
    assert aws_out is not None
    assert aws_out["cnapp"]["matched"] == 1
    assert [x["name"] for x in aws_out["cnapp"]["cnapp_only"]] == ["wiz-only-rt"]
    assert [x["name"] for x in aws_out["cnapp"]["connector_only"]] == ["local-rt"]

    # 2. Prisma Cloud (x-redlock-auth GET) -> Azure cross-check
    def prisma_resp(method, url, headers, params, body):
        assert method == "GET" and headers["x-redlock-auth"] == "prisma-tok"
        return 200, {"items": [
            {"assetId": f"/subscriptions/{SUB_ID}/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/oai-1", "name": "oai-1", "resourceType": "Microsoft.CognitiveServices/accounts", "regionId": "eastus", "accountId": SUB_ID},
            {"assetId": "ca-2", "name": "prisma-only-ca", "resourceType": "container_app", "regionId": "eastus", "accountId": SUB_ID},
        ]}

    _mock_http(monkeypatch, prisma_resp)
    monkeypatch.setenv("AZURE_CNAPP_ADAPTER", "prisma_cloud")
    monkeypatch.setenv("AZURE_CNAPP_URL", "https://api.prismacloud.io/v2/inventory")
    monkeypatch.setenv("AZURE_CNAPP_TOKEN", "prisma-tok")
    arm_data = {"subscription_id": SUB_ID, "ai_accounts": [{"name": "oai-1", "subscription_id": SUB_ID, "diagnostic_settings": [{"name": "diag"}]}], "compute_apps": [{"name": "fn-local", "type": "Microsoft.Web/sites", "subscription_id": SUB_ID}], "defender_pricings": [{"name": "AI", "pricing_tier": "Standard"}]}
    az_out = cs.run_azure_integrations(arm_data)
    assert az_out is not None
    assert az_out["cnapp"]["matched"] == 1
    assert [x["name"] for x in az_out["cnapp"]["in_cnapp_only"]] == ["prisma-only-ca"]
    assert [x["name"] for x in az_out["cnapp"]["in_live_only"]] == ["fn-local"]

    # 3. CrowdStrike (Bearer GET) -> GCP cross-check
    def cs_resp(method, url, headers, params, body):
        assert method == "GET" and headers["Authorization"] == "Bearer cs-tok"
        return 200, {"resources": [
            {"resource_id": "ep-1", "resource_name": "vtx-ep-1", "resource_type": "vertex_endpoint", "region": "us-central1", "project_id": "my-gcp-proj"},
            {"resource_id": "cr-2", "resource_name": "cs-only-cr", "resource_type": "cloud_run", "region": "us-central1", "project_id": "my-gcp-proj"},
        ]}

    _mock_http(monkeypatch, cs_resp)
    monkeypatch.setenv("GCP_CNAPP_ADAPTER", "crowdstrike")
    monkeypatch.setenv("GCP_CNAPP_URL", "https://api.crowdstrike.com/cloud-security/resources")
    monkeypatch.setenv("GCP_CNAPP_TOKEN", "cs-tok")
    gcp_data = {"project_ids": ["my-gcp-proj"], "vertex": {"endpoints": [{"name": "vtx-ep-1", "project_id": "my-gcp-proj", "request_response_logging_enabled": True}]}, "serverless": {"cloud_run_services": [{"name": "local-cr", "project_id": "my-gcp-proj"}]}}
    gcp_out = cs.run_gcp_integrations(gcp_data)
    assert gcp_out is not None
    assert gcp_out["cnapp"]["matched"] == 1
    assert [x["name"] for x in gcp_out["cnapp"]["in_cnapp_only"]] == ["cs-only-cr"]
    assert [x["name"] for x in gcp_out["cnapp"]["in_live_only"]] == ["local-cr"]


# ------------------------------------------------------------------ Top 3 CNUM / SIEM adapters + PII drop
@pytest.mark.parametrize("vendor,resp_fn", [
    ("sentinel", lambda cat: {"tables": [{"columns": [{"name": "timestamp"}, {"name": "modelId"}, {"name": "promptBody"}], "rows": [["2026-12-18T00:00:00Z", "claude-3-7", "SECRET_PROMPT"]]}]}),
    ("splunk", lambda cat: {"results": [{"timestamp": "2026-12-18T00:00:00Z", "modelId": "claude-3-7", "completionBody": "SECRET_COMPLETION"}]}),
    ("datadog", lambda cat: {"data": [{"attributes": {"timestamp": "2026-12-18T00:00:00Z", "modelId": "claude-3-7", "raw_prompt": "SECRET_RAW"}}]}),
])
def test_top3_siem_adapters_strip_prompts_and_report_counts(monkeypatch, vendor, resp_fn):
    _mock_http(monkeypatch, lambda m, u, h, p, b: (200, resp_fn("test") if "bedrock_invocation" in json.dumps(b or p or "") else (200, {"results": [], "data": [], "tables": []})))
    adapter = cs.VendorSiemAdapter(vendor=vendor, url="https://siem.example/query", token="tok", api_key="k")
    siem = cs.ingest_siem({cat: adapter.fetch_events(cat) for cat in cs.SIEM_FIELDS})
    blob = json.dumps(siem)
    assert "SECRET_" not in blob
    assert siem["counts"]["bedrock_invocation"] == 1
    assert siem["by_workload"]["claude-3-7"]["bedrock_invocation"] == 1


# ------------------------------------------------------------------ Azure alert webhook & quarantine gates
def test_azure_alert_gates_and_api(monkeypatch):
    arm_data = {"subscription_id": SUB_ID, "ai_accounts": [{"name": "oai-1", "subscription_id": SUB_ID, "tags": {}}, {"name": "oai-prot", "subscription_id": SUB_ID, "tags": {"aispm:protected": "true"}}]}
    base_alert = {"id": "az1", "source": "sentinel", "severity": "high", "title": "anomaly", "resource": {"kind": "cognitive_services_account", "name": "oai-1", "resource_group": "rg-ai", "subscription_id": SUB_ID}}

    r = alerts.handle_azure_alert(base_alert, arm_data)
    assert r["action"] == "would_quarantine" and [s["op"] for s in r["plan"]["steps"]] == ["tags.merge_quarantine", "cognitive_services.disable_public_access"]
    assert alerts.handle_azure_alert(base_alert, arm_data)["reason"] == "duplicate alert id"
    assert alerts.handle_azure_alert({**base_alert, "id": "az2", "resource": {**base_alert["resource"], "name": "oai-prot"}}, arm_data)["action"] == "rejected_protected"
    assert alerts.handle_azure_alert({**base_alert, "id": "az3", "resource": {**base_alert["resource"], "name": "unknown"}}, arm_data)["action"] == "rejected_unknown_resource"

    monkeypatch.setattr(connector_main, "_live_inputs", {"arm_data": arm_data})
    with TestClient(connector_main.app) as c:
        assert c.post("/api/azure/alerts", json=base_alert).status_code == 503
        monkeypatch.setenv("AZURE_ALERT_TOKEN", "z" * 32)
        assert c.post("/api/azure/alerts", json=base_alert, headers={"X-AISPM-Token": "bad"}).status_code == 401
        res = c.post("/api/azure/alerts", json={**base_alert, "id": "az4"}, headers={"X-AISPM-Token": "z" * 32})
        assert res.status_code == 200 and res.json()["action"] == "would_quarantine"
        assert c.get("/api/integrations/alerts").json()["azure_quarantine_mode"] == "dry_run"
