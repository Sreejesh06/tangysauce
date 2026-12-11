"""Unit tests for the 3-layer telemetry correlator (`connector/analyzer/correlator.py`)."""

from __future__ import annotations

from analyzer.correlator import correlate_ai_inventory


def test_correlator_classifies_all_workload_archetypes_and_ignores_non_ai(synthetic_three_stage_data):
    arm_data, app_logs, net_flows = synthetic_three_stage_data
    workloads = correlate_ai_inventory(arm_data, app_logs, net_flows)
    by_id = {w.id: w for w in workloads}

    # Non-AI container with zero traces, hits, flows, or workload tag is excluded
    assert "ca-static-health-nginx" not in by_id
    assert len(workloads) == 6

    # 1. Native Azure OpenAI service
    aoai = by_id["aoai-aispm-a1b2c3"]
    assert aoai.workload_kind == "NATIVE_MODEL_SERVICE"
    assert aoai.is_native_azure_ai is True
    assert aoai.local_auth_enabled is True
    assert aoai.call_count_24h == 12
    assert aoai.tokens_in_24h == 1200

    # 2. Safe non-agent Azure OpenAI chat app
    hr = by_id["ca-hr-policy-chat"]
    assert hr.workload_kind == "NON_AGENT_LLM_APP"
    assert hr.is_agent is False
    assert hr.is_shadow_ai is False
    assert hr.is_native_azure_ai is True
    assert hr.app_insights_enabled is True

    # 3. Single autonomous agent with tools
    refund = by_id["ca-support-refund-agent"]
    assert refund.workload_kind == "SINGLE_AGENT"
    assert refund.is_agent is True
    assert refund.is_multi_agent is False
    assert set(refund.tools_observed) == {
        "lookup_customer_pii",
        "issue_instant_refund",
        "send_external_email",
    }

    # 4. Prefix-matched instrumented Groq shadow web app
    shadow_web = by_id["app-contract-shadow-a1b2c3"]
    assert shadow_web.workload_kind == "NON_AGENT_LLM_APP"
    assert shadow_web.is_shadow_ai is True
    assert shadow_web.is_native_azure_ai is False
    assert "api.groq.com" in shadow_web.network_egress_hosts
    assert "groq.external" in shadow_web.providers

    # 5. Three-agent crew with handoffs and dual providers
    ops = by_id["ca-ops-triage-crew"]
    assert ops.workload_kind == "MULTI_AGENT_SYSTEM"
    assert ops.is_agent is True
    assert ops.is_multi_agent is True
    assert ops.sub_agents == ["PlannerAgent", "ShellExecutorAgent", "SqlAnalystAgent"]
    assert "exec_shell_diagnostic" in ops.tools_observed
    assert "run_sql_query" in ops.tools_observed

    # 6. Stealth dark Shadow AI with App Insights disabled caught via egress/VNet logs
    stealth = by_id["ca-stealth-shadow-bot"]
    assert stealth.workload_kind == "STEALTH_SHADOW_LLM"
    assert stealth.app_insights_enabled is False
    assert stealth.is_shadow_ai is True
    assert "api.groq.com" in stealth.network_egress_hosts
    assert any(f.source_table == "NTANetAnalytics" for f in stealth.network_flows)


def test_correlator_excludes_scanner_container_app(synthetic_three_stage_data):
    """Ensure the deployed scanner studio container excludes itself from workload inventory."""
    arm_data, app_logs, net_flows = synthetic_three_stage_data
    arm_data["compute_apps"].append(
        {
            "id": "/subscriptions/a1b2c3d4/resourceGroups/rg-aispm-demo/providers/Microsoft.App/containerApps/ca-aispm-studio",
            "name": "ca-aispm-studio",
            "type": "microsoft.app/containerapps",
            "location": "uaenorth",
            "fqdn": "ca-aispm-studio.azurecontainerapps.io",
            "tags": {"project": "aispm-demo", "aispm-role": "scanner"},
            "principal_id": "",
            "roles": [],
            "env_var_names": ["CONNECTOR_CLIENT_ID"],
            "has_app_insights_env": False,
        }
    )
    app_logs["console_ai_hits"]["ca-aispm-studio"] = [
        {"timestamp": "2026-12-11T10:00:00Z", "log": "GET /api/posture", "table": "ContainerAppConsoleLogs_CL"}
    ]

    workloads = correlate_ai_inventory(arm_data, app_logs, net_flows)
    by_id = {w.id: w for w in workloads}

    assert "ca-aispm-studio" not in by_id
    assert len(workloads) == 6
