"""Offline unit tests for Defender/Sentinel alert joins, 2-dim Cost Management attribution, AML/GCP job promotion, and R15 deduplication."""

from __future__ import annotations

import collectors.arm_discovery as arm_discovery
from analyzer.benchmark_engine import build_posture_summary, evaluate_workload
from analyzer.correlator import correlate_ai_inventory, correlate_gcp_inventory
from models import DiscoveredWorkload
from normalizer import build_passports, normalize_posture
from conftest import FAKE_SUBSCRIPTION_ID


def test_defender_alerts_and_sentinel_incidents_join_and_r17(monkeypatch, sample_config, sample_identity):
    sub_rg = f"/subscriptions/{FAKE_SUBSCRIPTION_ID}/resourceGroups/rg-aispm-demo"
    aoai_rid = f"{sub_rg}/providers/Microsoft.CognitiveServices/accounts/aoai-prod"
    raw_alerts = [
        {
            "id": f"{sub_rg}/providers/Microsoft.Security/alerts/alert-1",
            "name": "alert-1",
            "properties": {
                "alertDisplayName": "Suspicious prompt exfiltration pattern",
                "severity": "Critical",
                "status": "Active",
                "productName": "Azure AI",
                "compromisedEntity": "aoai-prod.openai.azure.com",
                "timeGeneratedUtc": "2026-12-16T08:00:00Z",
                "resourceIdentifiers": [{"azureResourceId": aoai_rid}],
            },
        }
    ]
    monkeypatch.setattr(arm_discovery, "arm_get_paginated", lambda *_a, **_kw: raw_alerts)
    errors: list[dict[str, str]] = []
    telemetry: list[dict[str, object]] = []
    defender_alerts = arm_discovery._collect_defender_alerts("tok", FAKE_SUBSCRIPTION_ID, errors, telemetry)
    assert errors == []
    assert len(defender_alerts) == 1
    assert defender_alerts[0]["resource_id"] == aoai_rid

    arm_data = {
        "ai_accounts": [
            {
                "id": aoai_rid,
                "name": "aoai-prod",
                "type": "microsoft.cognitiveservices/accounts",
                "kind": "OpenAI",
                "location": "eastus2",
                "deployments": [{"deployment_name": "gpt-4.1-mini", "model_name": "gpt-4.1-mini"}],
                "diagnostic_settings_enabled": True,
                "tags": {"owner": "ai", "agent": "aoai-prod", "repo": "infra"},
            }
        ],
        "defender_alerts": defender_alerts,
    }
    app_logs = {
        # Duplicate alert via KQL should be deduplicated by (id, display_name, time)
        "security_alerts_kql": [
            {
                "system_alert_id": f"{sub_rg}/providers/Microsoft.Security/alerts/alert-1",
                "alert_display_name": "Suspicious prompt exfiltration pattern",
                "severity": "Critical",
                "compromised_entity": "aoai-prod",
                "time_generated_utc": "2026-12-16T08:00:00Z",
                "resource_id": aoai_rid,
            }
        ],
        "sentinel_incidents_kql": [
            {
                "time_generated_utc": "2026-12-16T08:05:00Z",
                "incident_number": 42,
                "title": "High-severity AI exfiltration on aoai-prod",
                "severity": "High",
                "status": "Active",
                "classification": "",
                "owner": "",
                "alert_ids": ["alert-1"],
                "source": "sentinel_incident",
            }
        ],
    }

    workloads = correlate_ai_inventory(arm_data, app_logs, {})
    assert len(workloads) == 1
    wl = workloads[0]
    assert len(wl.security_alerts) == 1
    assert len(wl.sentinel_incidents) == 1

    scored = evaluate_workload(wl, sample_config)
    r17 = [f for f in scored.findings if f.rule_id == "R17-ACTIVE-DEFENDER-ALERT"]
    assert len(r17) == 1
    assert r17[0].severity == "CRITICAL"

    summary = build_posture_summary(sample_config, sample_identity, [scored], arm_data=arm_data)
    assets = normalize_posture(summary, arm_data=arm_data)
    passports = build_passports(summary, assets=assets)
    assert len(assets[0].security_alerts) == 1
    assert len(assets[0].sentinel_incidents) == 1
    assert passports[0].risk["security_alerts_count"] == 1
    assert passports[0].risk["sentinel_incidents_count"] == 1


def test_cost_management_two_dim_attribution_no_double_counting_and_429_fallback(
    monkeypatch, sample_config, sample_identity
):
    arm_discovery._COST_CACHE.clear()
    monkeypatch.setenv("CONNECTOR_ENABLE_COST_MANAGEMENT", "1")
    sub_rg = f"/subscriptions/{FAKE_SUBSCRIPTION_ID}/resourceGroups/rg-aispm-demo"
    mlw_rid = f"{sub_rg}/providers/microsoft.machinelearningservices/workspaces/mlw-main"
    aoai_rid = f"{sub_rg}/providers/microsoft.cognitiveservices/accounts/aoai-main"

    cost_payload = {
        "properties": {
            "columns": [
                {"name": "Cost", "type": "Number"},
                {"name": "ResourceId", "type": "String"},
                {"name": "ServiceName", "type": "String"},
                {"name": "Currency", "type": "String"},
            ],
            "rows": [
                [14.5, aoai_rid, "Azure OpenAI", "USD"],
                [9.25, mlw_rid, "Azure Machine Learning", "USD"],
            ],
        }
    }
    monkeypatch.setattr(arm_discovery, "arm_post_json", lambda *_a, **_kw: cost_payload)

    errors: list[dict[str, str]] = []
    telemetry: list[dict[str, object]] = []
    cost_res = arm_discovery._collect_cost_management_ai_spend("tok", FAKE_SUBSCRIPTION_ID, errors, telemetry)
    assert errors == []
    assert cost_res["status"] == "collected"
    assert cost_res["total_ai_spend_30d"] == 23.75
    assert len(cost_res["by_asset"]) == 2
    assert cost_res["by_resource"][aoai_rid.lower()]["actual_cost_30d"] == 14.5

    arm_data = {
        "ai_accounts": [
            {
                "id": aoai_rid,
                "name": "aoai-main",
                "type": "microsoft.cognitiveservices/accounts",
                "kind": "OpenAI",
                "location": "eastus2",
                "deployments": [{"deployment_name": "gpt-4.1-mini", "model_name": "gpt-4.1-mini"}],
                "diagnostic_settings_enabled": True,
                "tags": {"owner": "ai", "agent": "aoai", "repo": "infra"},
            }
        ],
        "ml_workspaces": [
            {
                "id": mlw_rid,
                "name": "mlw-main",
                "type": "microsoft.machinelearningservices/workspaces",
                "kind": "Default",
                "location": "eastus2",
                "diagnostic_settings_enabled": True,
                "tags": {"owner": "ml", "agent": "mlw", "repo": "infra"},
            }
        ],
        "ml_models": [
            {"id": f"{mlw_rid}/models/risk-clf", "name": "risk-clf", "workspace": "mlw-main", "location": "eastus2"}
        ],
        "ml_jobs": [
            {"id": f"{mlw_rid}/jobs/train-01", "name": "train-01", "workspace": "mlw-main", "job_type": "Command", "location": "eastus2"}
        ],
        "cost_management": cost_res,
    }
    workloads = correlate_ai_inventory(arm_data, {}, {})
    by_id = {w.id: w for w in workloads}
    assert by_id["aoai-main"].actual_cost_30d == 14.5
    assert by_id["mlw-main"].actual_cost_30d == 9.25
    # Sub-resources must NOT double-count parent ML workspace spend
    assert by_id["aml-model--mlw-main--risk-clf"].actual_cost_30d is None
    assert by_id["aml-job--mlw-main--train-01"].actual_cost_30d is None

    scored = [evaluate_workload(w, sample_config) for w in workloads]
    summary = build_posture_summary(sample_config, sample_identity, scored, arm_data=arm_data)
    assert summary.total_actual_cost_30d == 23.75
    assert len(summary.cost_by_asset) == 2

    # 429 degraded fallback populates by_resource and by_asset from FoundryModelEstimatedCost
    degraded_arm = {"cost_management": {"status": "degraded", "currency": "USD"}}
    app_logs_fb = {
        "aoai_metrics": {
            "estimated_cost": 1.25,
            "window_hours": 24,
            "by_resource": {aoai_rid.lower(): {"estimated_cost": 1.25}},
        }
    }
    arm_discovery.apply_cost_metric_fallback(degraded_arm, app_logs_fb)
    assert degraded_arm["cost_management"]["fallback_by_resource"][aoai_rid.lower()] == 1.25
    assert degraded_arm["cost_management"]["by_asset"][0]["source"] == "azure_monitor_metric:FoundryModelEstimatedCost"


def test_aml_and_gcp_model_job_promotion_r9_exemption_and_single_r15(sample_config, sample_identity):
    sub_rg = f"/subscriptions/{FAKE_SUBSCRIPTION_ID}/resourceGroups/rg-aispm-demo"
    mlw_rid = f"{sub_rg}/providers/microsoft.machinelearningservices/workspaces/mlw-drift"
    arm_data = {
        "ml_workspaces": [
            {
                "id": mlw_rid,
                "name": "mlw-drift",
                "type": "microsoft.machinelearningservices/workspaces",
                "kind": "Default",
                "location": "eastus2",
                "diagnostic_settings_enabled": True,
                "online_endpoints": [
                    {
                        "name": "ep-prod",
                        "deployments": [{"name": "blue", "data_collection_enabled": True}],
                        "data_collection_enabled": True,
                    }
                ],
                "model_monitors": [],
                "tags": {"owner": "ml", "agent": "mlw", "repo": "infra"},
            }
        ],
        "ml_models": [{"name": "classifier-v1", "workspace": "mlw-drift", "location": "eastus2"}],
        "ml_jobs": [{"name": "sweep-job-1", "workspace": "mlw-drift", "job_type": "Sweep", "location": "eastus2"}],
    }
    az_workloads = correlate_ai_inventory(arm_data, {}, {})
    scored_az = [evaluate_workload(w, sample_config) for w in az_workloads]
    by_az = {w.id: w for w in scored_az}

    # Regression check: R15-AML-NO-DRIFT-MONITOR must fire ONCE, not 4x
    r15_findings = [f for f in by_az["mlw-drift"].findings if f.rule_id == "R15-AML-NO-DRIFT-MONITOR"]
    assert len(r15_findings) == 1

    # Promoted AML model & job must be exempt from R9-DARK-AI-BLINDSPOT
    assert by_az["aml-model--mlw-drift--classifier-v1"].workload_kind == "ML_MODEL"
    assert "R9-DARK-AI-BLINDSPOT" not in {f.rule_id for f in by_az["aml-model--mlw-drift--classifier-v1"].findings}
    assert by_az["aml-job--mlw-drift--sweep-job-1"].workload_kind == "ML_TRAINING_JOB"
    assert "R9-DARK-AI-BLINDSPOT" not in {f.rule_id for f in by_az["aml-job--mlw-drift--sweep-job-1"].findings}

    # GCP Vertex job promotion + billing attribution on endpoint (no double-count on job)
    gcp_data = {
        "project_ids": ["test-project-123"],
        "vertex": {
            "endpoints": [
                {
                    "id": "projects/test-project-123/locations/us-central1/endpoints/ep-vertex-1",
                    "name": "ep-vertex-1",
                    "project_id": "test-project-123",
                    "location": "us-central1",
                    "request_response_logging_enabled": True,
                    "labels": {"owner": "ml", "agent": "ep-vertex-1", "repo": "ml-repo"},
                }
            ],
            "jobs_and_pipelines": [
                {
                    "id": "projects/test-project-123/locations/us-central1/customJobs/train-llm",
                    "name": "train-llm",
                    "project_id": "test-project-123",
                    "location": "us-central1",
                    "job_type": "CustomJob",
                    "labels": {"owner": "ml", "agent": "train-llm", "repo": "ml-repo"},
                }
            ],
        },
        "billing": {
            "by_resource": {
                "projects/test-project-123/locations/us-central1/endpoints/ep-vertex-1": {
                    "cost_30d": 12.34,
                    "currency": "USD",
                    "service": "Vertex AI",
                }
            }
        },
        "logs": {"data_access_logging_enabled": {"aiplatform.googleapis.com": True}},
    }
    gcp_wls = correlate_gcp_inventory(gcp_data)
    gcp_by_id = {w.id: w for w in gcp_wls}
    assert gcp_by_id["gcp-ep-vertex-1"].actual_cost_30d == 12.34
    assert gcp_by_id["gcp-job-train-llm"].workload_kind == "ML_TRAINING_JOB"
    assert gcp_by_id["gcp-job-train-llm"].service_kind == "VertexJob"
    assert gcp_by_id["gcp-job-train-llm"].actual_cost_30d is None

    scored_all = [*scored_az, *(evaluate_workload(w, sample_config) for w in gcp_wls)]
    summary = build_posture_summary(sample_config, sample_identity, scored_all, arm_data=arm_data, gcp_data=gcp_data)
    assets = normalize_posture(summary, arm_data=arm_data)
    asset_map = {a.name: a for a in assets}
    assert asset_map["classifier-v1"].asset_type == "model"
    assert asset_map["sweep-job-1"].asset_type == "training_job"
    assert asset_map["train-llm"].asset_type == "training_job"
    assert asset_map["ep-vertex-1"].actual_cost_30d == 12.34
