"""CrowdStrike Falcon Cloud Security (CNAPP), Falcon Next-Gen SIEM (LogScale), and Falcon Fusion SOAR alert tests. MOCKED: no network."""
from __future__ import annotations

import json
import httpx
import pytest

from integrations import alerts, cnapp_siem as cs

ACCT = "123456789012"
SUB_ID = "11111111-2222-3333-4444-555555555555"


@pytest.fixture(autouse=True)
def _clean():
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
            calls.append(("GET", url, headers, params, None))
            status, body = responder("GET", url, headers, params, None)
            return httpx.Response(status, content=json.dumps(body).encode(), request=httpx.Request("GET", url))

        def post(self, url, headers=None, json=None, data=None):
            calls.append(("POST", url, headers, data, json))
            status, body = responder("POST", url, headers, data, json)
            return httpx.Response(status, content=json_dumps(body).encode(), request=httpx.Request("POST", url))

    def json_dumps(obj):
        return json.dumps(obj)

    monkeypatch.setattr(cs.httpx, "Client", FakeHTTP)
    return calls


def test_crowdstrike_oauth2_pagination_and_aws_crosscheck(monkeypatch):
    def responder(method, url, headers, data, json_body):
        if url.endswith("/oauth2/token"):
            assert method == "POST" and data == {"client_id": "cs-id", "client_secret": "cs-sec"}
            return 201, {"access_token": "oauth-tok"}
        assert headers["Authorization"] == "Bearer oauth-tok"
        assert data["filter"] == "cloud_provider:'aws'"
        if "offset" not in data:
            return 200, {
                "resources": [{"resource_id": "r1", "resource_name": "agent-a", "resource_type": "bedrock_agent", "region": "us-east-1", "account_id": ACCT, "tags": [{"key": "env", "value": "prod"}]}],
                "meta": {"pagination": {"offset": "page2"}},
            }
        return 200, {
            "resources": [{"resource_id": "r2", "resource_name": "cs-only-rt", "resource_type": "agentcore_runtime", "region": "us-east-1", "account_id": ACCT}],
            "meta": {"pagination": {}},
        }

    calls = _mock_http(monkeypatch, responder)
    monkeypatch.setenv("AWS_CNAPP_ADAPTER", "crowdstrike")
    monkeypatch.setenv("AWS_CNAPP_BASE_URL", "https://api.us-2.crowdstrike.com")
    monkeypatch.setenv("AWS_CNAPP_CLIENT_ID", "cs-id")
    monkeypatch.setenv("AWS_CNAPP_CLIENT_SECRET", "cs-sec")
    monkeypatch.setenv("AWS_CNAPP_CLOUD_PROVIDER", "aws")

    aws_data = {"account_id": ACCT, "inventory": {"bedrock": {"agents": [{"name": "agent-a", "account_id": ACCT}]}}}
    out = cs.run_integrations(aws_data)
    assert out is not None
    assert out["cnapp"]["matched"] == 1
    assert [x["name"] for x in out["cnapp"]["cnapp_only"]] == ["cs-only-rt"]
    assert any(c[0] == "POST" and c[1] == "https://api.us-2.crowdstrike.com/oauth2/token" for c in calls)


def test_crowdstrike_oauth2_error_never_leaks_secret(monkeypatch):
    def responder(method, url, headers, data, json_body):
        return 401, {"errors": [{"message": "bad client_secret=cs-sec"}]}

    _mock_http(monkeypatch, responder)
    adapter = cs.CrowdStrikeAdapter(base_url="https://api.crowdstrike.com", client_id="cs-id", client_secret="cs-sec")
    with pytest.raises(cs.AdapterError) as ei:
        adapter.fetch_inventory()
    assert "cs-sec" not in str(ei.value) and "HTTP 401" in str(ei.value)


def test_falcon_logscale_siem_strips_prompts(monkeypatch):
    def responder(method, url, headers, data, json_body):
        if url.endswith("/oauth2/token"):
            return 200, {"access_token": "siem-tok"}
        assert headers["Authorization"] == "Bearer siem-tok"
        if json_body and json_body.get("category") == "agentcore_trace":
            return 200, {"events": [{"timestamp": "2026-12-18T00:00:00Z", "agent": "triage-bot", "tool": "sql", "status": "ok", "prompt": "SECRET_PROMPT"}]}
        return 200, {"events": []}

    _mock_http(monkeypatch, responder)
    monkeypatch.setenv("AWS_SIEM_ADAPTER", "falcon_logscale")
    monkeypatch.setenv("AWS_SIEM_BASE_URL", "https://api.crowdstrike.com")
    monkeypatch.setenv("AWS_SIEM_CLIENT_ID", "cs-id")
    monkeypatch.setenv("AWS_SIEM_CLIENT_SECRET", "cs-sec")

    aws_data = {"account_id": ACCT, "inventory": {"agentcore": {"runtimes": [{"name": "triage-bot"}]}}}
    out = cs.run_integrations(aws_data)
    assert out is not None and "SECRET_PROMPT" not in json.dumps(out)
    assert out["siem"]["counts"]["agentcore_trace"] == 1
    assert any(t["control"] == "agentcore_tracing" and t["state"] == "on" for t in out["telemetry_assurance"])


def test_crowdstrike_fusion_soar_alerts_across_all_3_clouds(monkeypatch):
    # AWS
    monkeypatch.setenv("AWS_ALERT_QUARANTINE_MODE", "dry_run")
    aws_inv = {"account_id": ACCT, "inventory": {"lambda": [{"name": "proxy-fn", "account_id": ACCT, "tags": {}}]}}
    cs_aws_alert = {"id": "cs-1", "severity": "Critical", "title": "IOM: exfil", "resource_name": "proxy-fn", "resource_type": "AWS::Lambda", "region": "us-east-1", "account_id": ACCT, "role_name": "proxy-role"}
    r_aws = alerts.handle_alert(cs_aws_alert, aws_inv)
    assert r_aws["action"] == "would_quarantine" and json.loads(r_aws["event"]["Detail"])["name"] == "proxy-fn"

    # Azure
    arm_data = {"subscription_id": SUB_ID, "ai_accounts": [{"name": "oai-1", "subscription_id": SUB_ID, "tags": {}}]}
    cs_az_alert = {"id": "cs-2", "severity": "High", "event": {"policy_statement": "Public AI endpoint", "resource_name": "oai-1", "resource_type": "Microsoft.CognitiveServices/accounts", "subscription_id": SUB_ID, "resource_group": "rg-ai"}}
    r_az = alerts.handle_azure_alert(cs_az_alert, arm_data)
    assert r_az["action"] == "would_quarantine" and r_az["plan"]["steps"][1]["op"] == "cognitive_services.disable_public_access"

    # GCP
    gcp_data = {"project_ids": ["my-gcp-proj"], "serverless": {"cloud_run_services": [{"name": "agent-svc", "project_id": "my-gcp-proj"}]}}
    cs_gcp_alert = {"id": "cs-3", "severity": "3", "resources": [{"resource_name": "agent-svc", "resource_type": "cloud_run", "location": "us-central1", "project_id": "my-gcp-proj"}]}
    r_gcp = alerts.handle_gcp_alert(cs_gcp_alert, gcp_data)
    assert r_gcp["action"] == "would_quarantine" and r_gcp["message"]["name"] == "agent-svc"
