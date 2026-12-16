"""Offline unit tests for Central Redactor, Common Asset Normalizer, AI Passport, and Policy Engine."""

from __future__ import annotations

import json
import sys
from pathlib import Path

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

from analyzer.benchmark_engine import build_posture_summary
from analyzer.correlator import correlate_ai_inventory
from analyzer.drift_tracker import compare_posture_snapshots
from analyzer.policy_engine import SIGNAL_NAMES, evaluate_runtime_policies, parse_policy_spec
from models import AgentSpanNode, TraceExecution
from normalizer import (
    CONNECTOR_VERSION,
    build_capabilities_report,
    build_passports,
    normalize_posture,
)
from redactor import hash_ref, redact_sensitive_text, sanitize_evidence_payload
import demo_replay


def test_redactor_text_and_payload_sanitization():
    ref = hash_ref("system prompt text")
    assert ref.startswith("sha256:")
    assert len(ref) == len("sha256:") + 16
    assert ref == hash_ref("system prompt text")

    sample = (
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig "
        "openai=sk-proj-1234567890abcdef groq=gsk_1234567890abcdef "
        "gcp=AIzaSyDummyKey123456789012345 "
        "ssn=123-45-6789 card=4111-1111-1111-1111 "
        "client_secret=superSecretVal model=gpt-4.1-mini"
    )
    cleaned, count = redact_sensitive_text(sample)
    assert count >= 6
    assert "eyJhbGciOiJIUzI1NiJ9" not in cleaned
    assert "sk-proj-1234567890abcdef" not in cleaned
    assert "gsk_1234567890abcdef" not in cleaned
    assert "AIzaSyDummyKey123456789012345" not in cleaned
    assert "123-45-6789" not in cleaned
    assert "4111-1111-1111-1111" not in cleaned
    assert "superSecretVal" not in cleaned
    assert "[REDACTED]" in cleaned
    assert "gpt-4.1-mini" in cleaned

    payload = {
        "name": "ca-support-refund-agent",
        "prompt_tokens": 250,
        "raw_prompt": "Confidential prompt instructions",
        "api_key": "gsk_secretvalue99999999",
        "nested": {
            "password": "db-password-123",
            "note": "Bearer tok_abcdef1234567890",
            "env_var_names": ["APPLICATIONINSIGHTS_CONNECTION_STRING"],
        },
    }
    sanitized, p_count = sanitize_evidence_payload(payload)
    assert p_count >= 4
    assert "raw_prompt" not in sanitized
    assert sanitized["raw_prompt_ref"].startswith("sha256:")
    assert sanitized["api_key"] == "[REDACTED]"
    assert sanitized["nested"]["password"] == "[REDACTED]"
    assert "tok_abcdef1234567890" not in sanitized["nested"]["note"]
    assert sanitized["prompt_tokens"] == 250
    assert sanitized["nested"]["env_var_names"] == ["APPLICATIONINSIGHTS_CONNECTION_STRING"]


def test_normalize_posture_and_build_passports(sample_config, sample_identity, synthetic_three_stage_data):
    arm_data, app_logs, net_flows = synthetic_three_stage_data
    app_logs["traces_by_workload"]["ca-support-refund-agent"][0].spans[1].tool_args = (
        '{"customer_id":"C-101","api_key":"sk-proj-1234567890abcdef"}'
    )
    workloads = correlate_ai_inventory(arm_data, app_logs, net_flows)
    summary = build_posture_summary(sample_config, sample_identity, workloads, arm_data=arm_data)
    drift = compare_posture_snapshots(summary, None)

    assets = normalize_posture(summary, drift=drift, arm_data=arm_data)
    assert len(assets) == len(summary.workloads)

    by_name = {a.name: a for a in assets}
    refund_asset = by_name["ca-support-refund-agent"]
    assert refund_asset.platform == "azure"
    assert refund_asset.asset_id == f"azure:{sample_config.subscription_id}:ca-support-refund-agent"
    assert refund_asset.prompts_ref.startswith("sha256:")
    assert refund_asset.redaction_applied is True
    assert refund_asset.redacted_items_count >= 1
    assert refund_asset.embedded_secret_flag is True
    assert "field_evidence" in refund_asset.model_dump()
    assert refund_asset.field_evidence["models"].connector_version == CONNECTOR_VERSION
    assert "O02" in refund_asset.collected_by
    assert refund_asset.device_id_or_user is None
    assert refund_asset.hooks_skills_extensions == []

    # App Service inline secret detection
    contract_asset = by_name["app-contract-shadow-a1b2c3"]
    assert contract_asset.embedded_secret_flag is True
    assert "app_setting:GROQ_API_KEY" in contract_asset.embedded_secret_locations

    # Passports
    passports = build_passports(summary, assets)
    psp_by_name = {p.name: p for p in passports}

    hr_psp = psp_by_name["ca-hr-policy-chat"]
    assert hr_psp.classification == "NON_AGENT_AI_SYSTEM"
    assert hr_psp.tools_and_mcp is None
    assert hr_psp.latency["avg_duration_ms"] == 210.0

    refund_psp = psp_by_name["ca-support-refund-agent"]
    assert refund_psp.classification == "AI_AGENT"
    assert refund_psp.tools_and_mcp is not None
    assert "issue_instant_refund" in refund_psp.tools_and_mcp["tools_observed"]
    assert refund_psp.cost["total_tokens_24h"] > 0

    ops_psp = psp_by_name["ca-ops-triage-crew"]
    assert ops_psp.classification == "AI_AGENT"
    assert ops_psp.agent_loop["runaway_loop_detected"] is True
    assert ops_psp.tools_and_mcp is not None
    assert "exec_shell_diagnostic" in ops_psp.tools_and_mcp["high_risk_tools"]


def test_capabilities_report_and_demo_passports():
    summary = demo_replay.get_demo_active_posture()
    assets = normalize_posture(summary)
    passports = build_passports(summary, assets)
    caps = build_capabilities_report(summary)

    assert caps.connector_version == CONNECTOR_VERSION
    assert caps.platform == "azure"
    assert caps.identity_posture["is_least_privilege_reader"] is True
    assert len(caps.framework_pieces) == 9
    assert len(caps.supported_methods) >= 10

    psp_by_name = {p.name: p for p in passports}
    assert psp_by_name["ca-hr-policy-chat"].classification == "NON_AGENT_AI_SYSTEM"
    assert psp_by_name["ca-hr-policy-chat"].tools_and_mcp is None
    assert psp_by_name["ca-support-refund-agent"].classification == "AI_AGENT"
    assert psp_by_name["ca-support-refund-agent"].tools_and_mcp is not None
    assert psp_by_name["ca-ops-triage-crew"].classification == "AI_AGENT"
    assert psp_by_name["ca-ops-triage-crew"].tools_and_mcp is not None
    assert all("sk-" not in json.dumps(a.model_dump()) for a in assets)


def test_capabilities_report_and_passports_from_posture(sample_config, sample_identity, synthetic_three_stage_data):
    arm_data, app_logs, net_flows = synthetic_three_stage_data
    workloads = correlate_ai_inventory(arm_data, app_logs, net_flows)
    summary = build_posture_summary(sample_config, sample_identity, workloads, arm_data=arm_data)

    assets = normalize_posture(summary, arm_data=arm_data)
    passports = build_passports(summary, assets)
    caps = build_capabilities_report(summary, arm_data=arm_data)

    assert caps.connector_version == CONNECTOR_VERSION
    assert caps.platform == "azure"
    assert caps.identity_posture["is_least_privilege_reader"] is True
    assert len(caps.framework_pieces) == 9
    assert len(caps.supported_methods) >= 10

    psp_by_name = {p.name: p for p in passports}
    assert psp_by_name["ca-hr-policy-chat"].classification == "NON_AGENT_AI_SYSTEM"
    assert psp_by_name["ca-hr-policy-chat"].tools_and_mcp is None
    assert psp_by_name["ca-support-refund-agent"].classification == "AI_AGENT"
    assert psp_by_name["ca-support-refund-agent"].tools_and_mcp is not None
    assert psp_by_name["ca-ops-triage-crew"].classification == "AI_AGENT"
    assert psp_by_name["ca-ops-triage-crew"].tools_and_mcp is not None
    assert all("sk-" not in json.dumps(a.model_dump()) for a in assets)


def test_policy_engine_yaml_modes_and_baselines(sample_config, sample_identity, synthetic_three_stage_data):
    yaml_spec = """
    # Custom client policy
    policy_name: enterprise-strict
    max_span_depth: 12
    allowed_external_ai_domains: [api.groq.com]
    blocked_tools:
      - exec_shell_diagnostic
      - custom_drop_table
    block_injection_patterns: false
    """
    parsed = parse_policy_spec(yaml_spec)
    assert parsed["policy_name"] == "enterprise-strict"
    assert parsed["max_span_depth"] == 12
    assert parsed["allowed_external_ai_domains"] == ["api.groq.com"]
    assert parsed["blocked_tools"] == ["exec_shell_diagnostic", "custom_drop_table"]
    assert parsed["block_injection_patterns"] is False

    arm_data, app_logs, net_flows = synthetic_three_stage_data
    workloads = correlate_ai_inventory(arm_data, app_logs, net_flows)
    baseline = build_posture_summary(sample_config, sample_identity, workloads, arm_data=arm_data)
    baseline = baseline.model_copy(update={"scanned_at": "2026-12-10T09:00:00Z"})

    spiked = baseline.model_copy(deep=True)
    spiked = spiked.model_copy(update={"scanned_at": "2026-12-11T15:00:00Z"})
    for w in spiked.workloads:
        if w.id == "ca-hr-policy-chat":
            w.tokens_in_24h = 250000
            w.traces.append(
                TraceExecution(
                    operation_id="op-spike",
                    conversation_id="conv-spike",
                    span_count=1,
                    spans=[AgentSpanNode(timestamp="2026-12-11T15:00:00Z", operation="chat", duration_ms=6500.0)],
                )
            )

    default_res = evaluate_runtime_policies(spiked, [baseline], mode="default")
    assert default_res["mode"] == "default"
    assert default_res["summary"]["learned_baselines_count"] == len(spiked.workloads)
    assert default_res["summary"]["alerts_count"] > 0
    for wl in default_res["workloads"]:
        assert set(wl["signals"].keys()) == set(SIGNAL_NAMES)
    assert all(
        act["advisory_only"] is True
        for alert in default_res["alerts"]
        for act in alert["ready_actions"]
    )

    # Client-only mode ignores default injection/privileged-role checks not enabled in YAML
    client_res = evaluate_runtime_policies(spiked, [baseline], mode="client", client_policy=yaml_spec)
    client_signals = {a["signal"] for a in client_res["alerts"]}
    assert "injection_signs" not in client_signals
    assert "new_tool_or_mcp" in client_signals  # exec_shell_diagnostic is in blocked_tools

    # Merged mode combines default OWASP baseline with client allowlist (api.groq.com allowed)
    merged_res = evaluate_runtime_policies(spiked, [baseline], mode="merged", client_policy=yaml_spec)
    assert merged_res["effective_policy"]["allowed_external_ai_domains"] == ["api.groq.com"]
    assert merged_res["effective_policy"]["max_span_depth"] == 12


def test_normalize_posture_and_build_passports_multicloud(sample_config, sample_identity, synthetic_three_stage_data):
    arm_data, app_logs, net_flows = synthetic_three_stage_data
    # Inject a secret into trace tool_args to verify central redaction counting
    app_logs["traces_by_workload"]["ca-support-refund-agent"][0].spans[1].tool_args = (
        '{"customer_id":"C-101","api_key":"sk-proj-1234567890abcdef"}'
    )
    workloads = correlate_ai_inventory(arm_data, app_logs, net_flows)
    summary = build_posture_summary(sample_config, sample_identity, workloads, arm_data=arm_data)
    drift = compare_posture_snapshots(summary, None)

    assets = normalize_posture(summary, drift=drift, arm_data=arm_data)
    assert len(assets) == len(summary.workloads)

    by_name = {a.name: a for a in assets}
    refund_asset = by_name["ca-support-refund-agent"]
    assert refund_asset.platform == "azure"
    assert refund_asset.asset_id == f"azure:{sample_config.subscription_id}:ca-support-refund-agent"
    assert refund_asset.prompts_ref.startswith("sha256:")
    assert refund_asset.redaction_applied is True
    assert refund_asset.redacted_items_count >= 1
    assert refund_asset.embedded_secret_flag is True
    assert "field_evidence" in refund_asset.model_dump()
    assert refund_asset.field_evidence["models"].connector_version == CONNECTOR_VERSION
    assert "O02" in refund_asset.collected_by
    assert refund_asset.device_id_or_user is None
    assert refund_asset.hooks_skills_extensions == []

    # App Service inline secret detection
    contract_asset = by_name["app-contract-shadow-a1b2c3"]
    assert contract_asset.embedded_secret_flag is True
    assert "app_setting:GROQ_API_KEY" in contract_asset.embedded_secret_locations

    # Passports
    passports = build_passports(summary, assets)
    psp_by_name = {p.name: p for p in passports}

    hr_psp = psp_by_name["ca-hr-policy-chat"]
    assert hr_psp.classification == "NON_AGENT_AI_SYSTEM"
    assert hr_psp.tools_and_mcp is None
    assert hr_psp.latency["avg_duration_ms"] == 210.0

    refund_psp = psp_by_name["ca-support-refund-agent"]
    assert refund_psp.classification == "AI_AGENT"
    assert refund_psp.tools_and_mcp is not None
    assert "issue_instant_refund" in refund_psp.tools_and_mcp["tools_observed"]
    assert refund_psp.cost["total_tokens_24h"] > 0

    ops_psp = psp_by_name["ca-ops-triage-crew"]
    assert ops_psp.classification == "AI_AGENT"
    assert ops_psp.agent_loop["runaway_loop_detected"] is True
    assert ops_psp.tools_and_mcp is not None
    assert "exec_shell_diagnostic" in ops_psp.tools_and_mcp["high_risk_tools"]


def test_policy_engine_yaml_modes_and_baselines_multicloud():
    yaml_spec = """
    # Custom client policy
    policy_name: enterprise-strict
    max_span_depth: 12
    allowed_external_ai_domains: [api.groq.com]
    blocked_tools:
      - exec_shell_diagnostic
      - custom_drop_table
    block_injection_patterns: false
    """
    parsed = parse_policy_spec(yaml_spec)
    assert parsed["policy_name"] == "enterprise-strict"
    assert parsed["max_span_depth"] == 12
    assert parsed["allowed_external_ai_domains"] == ["api.groq.com"]
    assert parsed["blocked_tools"] == ["exec_shell_diagnostic", "custom_drop_table"]
    assert parsed["block_injection_patterns"] is False

    baseline = demo_replay.get_demo_baseline_posture()
    active = demo_replay.get_demo_active_posture()
    # Add a high-token / high-latency trace on a copy of active to verify spike signal
    spiked = active.model_copy(deep=True)
    for w in spiked.workloads:
        if w.id == "ca-hr-policy-chat":
            w.tokens_in_24h = 250000
            w.traces.append(
                TraceExecution(
                    operation_id="op-spike",
                    conversation_id="conv-spike",
                    span_count=1,
                    spans=[AgentSpanNode(timestamp="2026-12-11T15:00:00Z", operation="chat", duration_ms=6500.0)],
                )
            )

    default_res = evaluate_runtime_policies(spiked, [baseline], mode="default")
    assert default_res["mode"] == "default"
    assert default_res["summary"]["learned_baselines_count"] == len(spiked.workloads)
    assert default_res["summary"]["alerts_count"] > 0
    for wl in default_res["workloads"]:
        assert set(wl["signals"].keys()) == set(SIGNAL_NAMES)
    assert all(
        act["advisory_only"] is True
        for alert in default_res["alerts"]
        for act in alert["ready_actions"]
    )

    # Client-only mode should ignore default injection/privileged-role checks not enabled in YAML
    client_res = evaluate_runtime_policies(spiked, [baseline], mode="client", client_policy=yaml_spec)
    client_signals = {a["signal"] for a in client_res["alerts"]}
    assert "injection_signs" not in client_signals
    assert "new_tool_or_mcp" in client_signals  # exec_shell_diagnostic is in blocked_tools

    # Merged mode combines default OWASP baseline with client allowlist (api.groq.com allowed)
    merged_res = evaluate_runtime_policies(spiked, [baseline], mode="merged", client_policy=yaml_spec)
    assert merged_res["effective_policy"]["allowed_external_ai_domains"] == ["api.groq.com"]
    assert merged_res["effective_policy"]["max_span_depth"] == 12
