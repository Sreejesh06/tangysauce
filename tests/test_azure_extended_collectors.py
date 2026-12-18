"""Unit tests for extended Azure collectors: AML drift, Defender/Sentinel/Storage KQL, Cost, Event Grid, Terraform/Repo scan, and opt-in Graph/ACR/AKS."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from types import SimpleNamespace

from fastapi.testclient import TestClient

from analyzer.benchmark_engine import build_posture_summary, evaluate_workload
from collectors import app_log_miner, arm_discovery, azure_optional, repo_scanner
import demo_replay
from eventgrid_handler import EventGridEventStore
from history_store import ScanHistoryStore
import main as connector_main
from models import DiscoveredWorkload, IdentityVerification
from registry_store import AIRegistryStore, discover_iac_declarations, match_iac_declaration


def _sample_identity(sub_id: str) -> IdentityVerification:
    return IdentityVerification(
        client_id="00000000-0000-0000-0000-000000000002",
        principal_object_id="00000000-0000-0000-0000-000000000003",
        subscription_id=sub_id,
        assigned_roles=[{"role_name": "Reader", "scope": f"/subscriptions/{sub_id}"}],
        actions=["*/read"],
        data_actions=[],
        is_least_privilege_reader=True,
    )


def test_aml_drift_monitor_rule_r15_triggers_when_missing():
    w = DiscoveredWorkload(
        id="mlw-prod",
        name="mlw-prod",
        resource_id="/subscriptions/sub/resourceGroups/rg/providers/Microsoft.MachineLearningServices/workspaces/mlw-prod",
        resource_type="microsoft.machinelearningservices/workspaces",
        location="swedencentral",
        workload_kind="NATIVE_MODEL_SERVICE",
        cloud="azure",
        is_native_azure_ai=True,
        raw_evidence={
            "arm_account": {
                "online_endpoints": [
                    {
                        "name": "ep-fraud",
                        "data_collection_enabled": True,
                        "deployments": [{"name": "blue"}],
                    }
                ],
                "model_monitors": [],
            }
        },
    )
    scored = evaluate_workload(w, "rg")
    rule_ids = {f.rule_id for f in scored.findings}
    assert "R15-AML-NO-DRIFT-MONITOR" in rule_ids
    assert "R14-AML-NO-DATA-COLLECTION" not in rule_ids

    # Adding a model monitor clears R15
    w.raw_evidence["arm_account"]["model_monitors"] = [{"name": "drift-mon-1", "is_enabled": True}]
    scored_ok = evaluate_workload(w, "rg")
    assert "R15-AML-NO-DRIFT-MONITOR" not in {f.rule_id for f in scored_ok.findings}


def test_network_mutation_extraction_from_activity_log():
    events = [
        {
            "event_id": "e1",
            "timestamp": "2026-12-16T08:00:00Z",
            "caller": "ops@example.com",
            "operation_name": "Microsoft.Network/networkSecurityGroups/securityRules/write",
            "status": "Succeeded",
            "resource_id": "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/nsg-ai",
            "resource_name": "nsg-ai",
            "resource_provider": "MICROSOFT.NETWORK",
        },
        {
            "event_id": "e2",
            "timestamp": "2026-12-16T07:00:00Z",
            "caller": "ops@example.com",
            "operation_name": "Microsoft.CognitiveServices/accounts/write",
            "status": "Succeeded",
            "resource_id": "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/aoai",
            "resource_name": "aoai",
            "resource_provider": "MICROSOFT.COGNITIVESERVICES",
        },
    ]
    muts = arm_discovery._extract_network_change_events(events)
    assert len(muts) == 1
    assert muts[0]["resource_name"] == "nsg-ai"


def test_defender_alerts_and_cost_management_collectors(monkeypatch):
    telemetry: list[dict] = []
    errors: list[dict] = []

    monkeypatch.setattr(
        arm_discovery,
        "arm_get_paginated",
        lambda url, tok, max_pages=2: [
            {
                "id": "/subscriptions/sub/providers/Microsoft.Security/alerts/a1",
                "name": "a1",
                "properties": {
                    "alertDisplayName": "Suspicious prompt injection attempt",
                    "severity": "High",
                    "status": "Active",
                    "productName": "Microsoft Defender for AI Services",
                    "compromisedEntity": "aoai-prod",
                    "timeGeneratedUtc": "2026-12-16T08:00:00Z",
                },
            }
        ],
    )
    alerts = arm_discovery._collect_defender_alerts("tok", "sub", errors, telemetry)
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "High"
    assert errors == []

    monkeypatch.setattr(
        arm_discovery,
        "arm_post_json",
        lambda url, tok, body=None, timeout=20.0: {
            "properties": {
                "columns": [
                    {"name": "Cost"},
                    {"name": "ServiceName"},
                    {"name": "ResourceGroupName"},
                    {"name": "Currency"},
                ],
                "rows": [
                    [42.5, "Cognitive Services", "rg-ai", "USD"],
                    [12.0, "Azure Machine Learning", "rg-ai", "USD"],
                    [5.0, "Virtual Network", "rg-ai", "USD"],
                ],
            }
        },
    )
    cost = arm_discovery._collect_cost_management_ai_spend("tok", "sub", errors, telemetry)
    assert cost["status"] == "collected"
    assert cost["total_ai_spend_30d"] == 54.5
    assert cost["total_subscription_spend_30d"] == 59.5
    assert len(cost["by_service"]) == 3
    assert errors == []


def test_cost_management_403_and_429_graceful_without_error(monkeypatch):
    arm_discovery._COST_CACHE.clear()
    telemetry: list[dict] = []
    errors: list[dict] = []

    def _deny(*_args, **_kwargs):
        raise arm_discovery.AzureRestError("HTTP 403", status_code=403)

    monkeypatch.setattr(arm_discovery, "arm_post_json", _deny)
    cost = arm_discovery._collect_cost_management_ai_spend("tok", "sub-403", errors, telemetry)
    assert cost["status"] == "rbac_required"
    assert errors == []

    def _throttle(*_args, **_kwargs):
        raise arm_discovery.AzureRestError("HTTP 429", status_code=429)

    monkeypatch.setattr(arm_discovery, "arm_post_json", _throttle)
    cost_429 = arm_discovery._collect_cost_management_ai_spend("tok", "sub-429", errors, telemetry)
    assert cost_429["status"] == "degraded" and cost_429["reason"] == "rate_limited_429"
    assert errors == []
    assert any(t["collector"] == "cost_management" and t["status"] == "skipped" for t in telemetry)


def test_app_log_miner_security_alert_sentinel_and_storage_blob_kql(monkeypatch, sample_config):
    def fake_run_kql(_client, _ws_id, kql, hours=24, **kwargs):
        if "SecurityAlert" in kql:
            return [
                {
                    "TimeGenerated": "2026-12-16T08:05:00Z",
                    "AlertName": "Anomalous Azure OpenAI call volume",
                    "AlertSeverity": "Medium",
                    "Status": "Active",
                    "ProductName": "Microsoft Defender for Cloud",
                    "CompromisedEntity": "aoai-prod",
                    "Tactics": "Exfiltration",
                }
            ]
        if "SecurityIncident" in kql:
            return [
                {
                    "TimeGenerated": "2026-12-16T08:10:00Z",
                    "IncidentNumber": "1042",
                    "Title": "Shadow AI egress alert",
                    "Severity": "High",
                    "Status": "New",
                    "Classification": "Undetermined",
                    "Owner": "soc@example.com",
                }
            ]
        if "StorageBlobLogs" in kql:
            return [
                {
                    "AccountName": "staispm",
                    "OperationName": "GetBlob",
                    "AuthenticationType": "OAuth",
                    "CallerIpAddress": "10.0.0.5",
                    "RequesterObjectId": "mi-oid-1",
                    "Calls": 18,
                    "BytesRead": 4096,
                    "BytesWritten": 0,
                    "LastSeen": "2026-12-16T08:12:00Z",
                }
            ]
        return []

    monkeypatch.setattr(app_log_miner, "LogsQueryClient", lambda _cred: object())
    monkeypatch.setattr(app_log_miner, "run_kql", fake_run_kql)

    telemetry: list[dict] = []
    out = app_log_miner.mine_application_logs(sample_config, ["ws-1"], telemetry_out=telemetry)
    assert len(out["security_alerts_kql"]) == 1
    assert len(out["sentinel_incidents_kql"]) == 1
    assert len(out["storage_blob_access"]) == 1
    assert out["storage_blob_access"][0]["account_name"] == "staispm"


def test_terraform_hcl_json_and_repo_ai_sdk_scanner(tmp_path: Path):
    tf_file = tmp_path / "main.tf"
    tf_file.write_text(
        """
resource "azurerm_cognitive_account" "foundry" {
  name                = "foundry-prod-${var.env}"
  location            = "swedencentral"
  kind                = "AIServices"
}

resource "azurerm_machine_learning_workspace" "mlw" {
  name     = "mlw-prod-01"
  location = "swedencentral"
}
""",
        encoding="utf-8",
    )
    req_file = tmp_path / "requirements.txt"
    req_file.write_text("openai>=1.50.0\nlangchain-core==0.3.1\nazure-ai-projects\n", encoding="utf-8")

    decls = discover_iac_declarations(tmp_path)
    assert "mlw-prod-01" in decls
    assert match_iac_declaration("foundry-prod-eu", "microsoft.cognitiveservices/accounts", decls) is not None

    scan = repo_scanner.scan_repository_ai_inventory(tmp_path)
    assert scan["terraform_files_count"] == 1
    assert scan["terraform_declarations_count"] == 2
    assert "openai" in scan["ai_sdks_detected"]
    assert "azure-ai-projects" in scan["ai_sdks_detected"]


def test_opt_in_collectors_default_disabled_and_acr_oci_detection(monkeypatch):
    monkeypatch.delenv("CONNECTOR_ENABLE_GRAPH_IDENTITY", raising=False)
    monkeypatch.delenv("CONNECTOR_ENABLE_ACR_SBOM", raising=False)
    monkeypatch.delenv("CONNECTOR_ENABLE_AKS_K8S", raising=False)

    telemetry: list[dict] = []
    ent = azure_optional.collect_entra_identity_posture(object(), "tid", telemetry)
    acr = azure_optional.collect_acr_sbom_inspection(object(), "tid", [{"login_server": "acr.azurecr.io"}], telemetry)
    aks = azure_optional.collect_aks_gpu_workloads([], telemetry)

    assert ent["status"] == "disabled_by_default"
    assert acr["status"] == "disabled_by_default"
    assert aks["status"] == "disabled_by_default"

    pkgs = azure_optional._scan_oci_config_for_ml(
        {
            "config": {"Env": ["MODEL=gpt-4"], "Cmd": ["python", "-m", "vllm.entrypoints"]},
            "history": [{"created_by": "RUN pip install torch transformers langchain"}],
        },
        "rag-agent",
    )
    assert {"torch", "transformers", "langchain", "vllm"}.issubset(set(pkgs))


def test_eventgrid_webhook_handshake_and_persistence(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("EVENTGRID_WEBHOOK_SECRET", "test-eg-token")
    eg_store = EventGridEventStore(db_path=tmp_path / "eg.sqlite3")
    hist_store = ScanHistoryStore(db_path=tmp_path / "hist.sqlite3")
    reg_store = AIRegistryStore(db_path=tmp_path / "reg.sqlite3")

    connector_main.app.state.eventgrid_store = eg_store
    connector_main.app.state.demo_eventgrid_store = eg_store
    connector_main.app.state.history_store = hist_store
    connector_main.app.state.registry_store = reg_store
    demo_replay.set_demo_mode(False)

    client = TestClient(connector_main.app)

    # Unauthorized rejected
    r_unauth = client.post("/api/webhooks/azure-eventgrid", json=[])
    assert r_unauth.status_code == 401

    # Validation handshake
    r_val = client.post(
        "/api/webhooks/azure-eventgrid?code=test-eg-token",
        json=[
            {
                "id": "val-1",
                "eventType": "Microsoft.EventGrid.SubscriptionValidationEvent",
                "subject": "",
                "data": {"validationCode": "abc-123-validate"},
            }
        ],
    )
    assert r_val.status_code == 200
    assert r_val.json()["validationResponse"] == "abc-123-validate"

    # Real AML short-lived job event
    r_ev = client.post(
        "/api/webhooks/azure-eventgrid",
        headers={"X-EventGrid-Secret": "test-eg-token"},
        json=[
            {
                "id": "aml-run-42",
                "eventType": "Microsoft.MachineLearningServices.RunCompleted",
                "subject": "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.MachineLearningServices/workspaces/mlw/runs/run42",
                "eventTime": "2026-12-16T09:00:00Z",
                "data": {"runId": "run42", "experimentName": "finetune-llm"},
            }
        ],
    )
    assert r_ev.status_code == 200
    body = r_ev.json()
    assert body["ingested_count"] == 1
    assert body["triggers_rescan"] is True

    r_list = client.get("/api/webhooks/events")
    assert r_list.status_code == 200
    assert r_list.json()["total_count"] == 1
    assert r_list.json()["events"][0]["event_id"] == "aml-run-42"

    r_repo = client.get("/api/repo-scan")
    assert r_repo.status_code == 200
    assert r_repo.json()["status"] == "not_configured"

    # Clean up app.state overrides
    del connector_main.app.state.eventgrid_store
    del connector_main.app.state.demo_eventgrid_store
    del connector_main.app.state.history_store
    del connector_main.app.state.registry_store


def test_quarantine_function_defaults_to_dry_run_and_security_ops_summary(sample_config, monkeypatch):
    quarantine_dir = Path(__file__).resolve().parent.parent / "infra" / "control" / "quarantine_function"
    sys.path.insert(0, str(quarantine_dir))
    import function_app as qfn

    monkeypatch.delenv("QUARANTINE_ENFORCE", raising=False)
    ev = {
        "eventType": "Microsoft.Resources.ResourceWriteSuccess",
        "subject": "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/shadow-aoai",
        "data": {},
    }
    decision = qfn.evaluate_event_for_quarantine(ev)
    assert decision["action"] == "dry_run_audit"
    assert decision["enforce"] is False

    summary = build_posture_summary(
        sample_config,
        _sample_identity(sample_config.subscription_id),
        [],
        arm_data={
            "defender_alerts": [{"alert_display_name": "Test Alert", "time_generated_utc": "2026-12-16T08:00:00Z"}],
            "cost_management": {"status": "collected", "total_ai_spend_30d": 15.0},
            "network_change_events": [{"resource_name": "nsg-1"}],
        },
        app_logs={"sentinel_incidents_kql": [{"incident_number": "1", "title": "Test"}]},
        repo_scan={"status": "scanned", "ai_sdks_detected": ["openai"]},
        eventgrid_events=[{"event_id": "eg-1"}],
    )
    assert summary.security_ops_posture.defender_alerts_count == 1
    assert summary.security_ops_posture.sentinel_incidents_count == 1
    assert summary.security_ops_posture.eventgrid_events_count == 1
    assert summary.runtime_network_posture.network_change_events == [{"resource_name": "nsg-1"}]
