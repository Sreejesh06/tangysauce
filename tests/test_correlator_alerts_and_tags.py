"""Tests for Defender alert deduplication and AWS tag hygiene in correlator.py."""

from __future__ import annotations

from typing import Any

from analyzer.correlator import correlate_ai_inventory, correlate_aws_inventory
from conftest import FAKE_SUBSCRIPTION_ID

_RG = f"/subscriptions/{FAKE_SUBSCRIPTION_ID}/resourceGroups/rg-aispm-demo"
_AOAI_RID = f"{_RG}/providers/Microsoft.CognitiveServices/accounts/aoai-prod"
_GUID_1 = "12345678-1234-1234-1234-123456789abc"
_GUID_2 = "87654321-4321-4321-4321-cba987654321"


def _azure_arm_with_alerts(defender_alerts: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "ai_accounts": [
            {
                "id": _AOAI_RID,
                "name": "aoai-prod",
                "type": "microsoft.cognitiveservices/accounts",
                "kind": "OpenAI",
                "location": "eastus2",
                "deployments": [{"deployment_name": "gpt-4.1-mini", "model_name": "gpt-4.1-mini"}],
                "diagnostic_settings_enabled": True,
                "tags": {"owner": "ai-team", "agent": "aoai-prod", "repo": "org/ai-infra"},
            }
        ],
        "defender_alerts": defender_alerts,
    }


def test_defender_alerts_dedup_arm_and_law_same_alert():
    arm_alert = {
        "id": (
            f"/subscriptions/{FAKE_SUBSCRIPTION_ID}/resourceGroups/rg-aispm-demo"
            f"/providers/Microsoft.Security/locations/eastus2/alerts/2517999999999999999_{_GUID_1}"
        ),
        "name": f"2517999999999999999_{_GUID_1}",
        "subscription_id": FAKE_SUBSCRIPTION_ID,
        "resource_id": _AOAI_RID,
        "alert_display_name": "Suspicious prompt injection attempt",
        "severity": "High",
        "status": "Active",
        "product_name": "Microsoft Defender for AI",
        "compromised_entity": "aoai-prod.openai.azure.com",
        "time_generated_utc": "2026-12-16T08:00:00Z",
        "intent": "InitialAccess",
        "source": "arm_defender_alerts",
    }
    law_alert = {
        "time_generated_utc": "2026-12-16T08:00:00Z",
        "alert_display_name": "Suspicious prompt injection attempt",
        "alert_type": "AI_PromptInjection",
        "severity": "High",
        "status": "Active",
        "product_name": "Microsoft Defender for AI",
        "compromised_entity": "aoai-prod",
        "resource_id": _AOAI_RID.lower(),
        "system_alert_id": _GUID_1.upper(),
        "intent": "InitialAccess",
        "source": "law_security_alert",
    }
    sentinel_incident = {
        "time_generated_utc": "2026-12-16T08:05:00Z",
        "incident_number": "101",
        "title": "Prompt injection incident",
        "severity": "High",
        "status": "Active",
        "classification": "",
        "owner": "",
        "alert_ids": [_GUID_1],
        "source": "law_sentinel_incident",
    }

    workloads = correlate_ai_inventory(
        _azure_arm_with_alerts([arm_alert]),
        {"security_alerts_kql": [law_alert], "sentinel_incidents_kql": [sentinel_incident]},
        {},
    )
    assert len(workloads) == 1
    assert len(workloads[0].security_alerts) == 1
    assert len(workloads[0].sentinel_incidents) == 1


def test_defender_alerts_dedup_keeps_two_different_alerts():
    arm_alert = {
        "id": (
            f"/subscriptions/{FAKE_SUBSCRIPTION_ID}/resourceGroups/rg-aispm-demo"
            f"/providers/Microsoft.Security/locations/eastus2/alerts/2517999999999999999_{_GUID_1}"
        ),
        "name": f"2517999999999999999_{_GUID_1}",
        "subscription_id": FAKE_SUBSCRIPTION_ID,
        "resource_id": _AOAI_RID,
        "alert_display_name": "Suspicious prompt injection attempt",
        "severity": "High",
        "status": "Active",
        "product_name": "Microsoft Defender for AI",
        "compromised_entity": "aoai-prod.openai.azure.com",
        "time_generated_utc": "2026-12-16T08:00:00Z",
        "intent": "InitialAccess",
        "source": "arm_defender_alerts",
    }
    law_alert = {
        "time_generated_utc": "2026-12-16T08:00:00Z",
        "alert_display_name": "Suspicious prompt injection attempt",
        "alert_type": "AI_PromptInjection",
        "severity": "High",
        "status": "Active",
        "product_name": "Microsoft Defender for AI",
        "compromised_entity": "aoai-prod",
        "resource_id": _AOAI_RID.lower(),
        "system_alert_id": _GUID_2,
        "intent": "InitialAccess",
        "source": "law_security_alert",
    }

    workloads = correlate_ai_inventory(
        _azure_arm_with_alerts([arm_alert]),
        {"security_alerts_kql": [law_alert]},
        {},
    )
    assert len(workloads) == 1
    assert len(workloads[0].security_alerts) == 2


def test_defender_alerts_dedup_handles_timestamp_format_difference():
    arm_alert = {
        "id": (
            f"/subscriptions/{FAKE_SUBSCRIPTION_ID}/resourceGroups/rg-aispm-demo"
            f"/providers/Microsoft.Security/locations/eastus2/alerts/2517999999999999999_{_GUID_1}"
        ),
        "name": f"2517999999999999999_{_GUID_1}",
        "subscription_id": FAKE_SUBSCRIPTION_ID,
        "resource_id": _AOAI_RID,
        "alert_display_name": "Suspicious prompt injection attempt",
        "severity": "High",
        "status": "Active",
        "product_name": "Microsoft Defender for AI",
        "compromised_entity": "aoai-prod.openai.azure.com",
        "time_generated_utc": "2026-12-16T08:00:00Z",
        "intent": "InitialAccess",
        "source": "arm_defender_alerts",
    }
    law_alert = {
        "time_generated_utc": "2026-12-16 08:00:00.123456+00:00",
        "alert_display_name": "Suspicious prompt injection attempt",
        "alert_type": "AI_PromptInjection",
        "severity": "High",
        "status": "Active",
        "product_name": "Microsoft Defender for AI",
        "compromised_entity": "aoai-prod",
        "resource_id": _AOAI_RID.lower(),
        "system_alert_id": f"2517999999999999999_{_GUID_1.upper()}",
        "intent": "InitialAccess",
        "source": "law_security_alert",
    }

    workloads = correlate_ai_inventory(
        _azure_arm_with_alerts([arm_alert]),
        {"security_alerts_kql": [law_alert]},
        {},
    )
    assert len(workloads) == 1
    assert len(workloads[0].security_alerts) == 1


def _aws_data_for_candidate(candidate: dict[str, Any]) -> dict[str, Any]:
    wl_id = candidate["workload_id"]
    return {
        "account_id": "123456789012",
        "inventory": {},
        "candidates": [candidate],
        "classified": {wl_id: {"classification": "confirmed_ai_application", "behaviours": []}},
        "evidence_by_workload": {wl_id: []},
        "coverage": {
            wl_id: {
                "resource_config_inspected": True,
                "application_telemetry_inspected": True,
                "aws_audit_inspected": True,
            }
        },
        "logs": {},
        "network": {},
        "metrics": {},
        "iac": {},
    }


def _aws_sagemaker_candidate(**extra: Any) -> dict[str, Any]:
    arn = "arn:aws:sagemaker:us-east-1:123456789012:endpoint/ep-prod"
    cand: dict[str, Any] = {
        "workload_id": f"aws:sagemaker:us-east-1:{arn}",
        "name": "ep-prod",
        "service": "sagemaker",
        "resource_type": "endpoint",
        "resource_id": arn,
        "arn": arn,
        "region": "us-east-1",
        "account_id": "123456789012",
        "resource": {"name": "ep-prod", "arn": arn, "region": "us-east-1", "data_capture_enabled": True},
    }
    cand.update(extra)
    return cand


def test_aws_unknown_tags_not_marked_tag_shadow_or_shadow_ai():
    cand = _aws_sagemaker_candidate()  # "tags" key omitted -> unknown
    assert "tags" not in cand
    workloads = correlate_aws_inventory(_aws_data_for_candidate(cand))
    assert len(workloads) == 1
    wl = workloads[0]
    assert wl.tags == {}
    assert wl.missing_governance_tags == []
    assert wl.is_tag_shadow is False
    assert wl.is_shadow_ai is False


def test_aws_explicit_empty_tags_marked_tag_shadow_and_shadow_ai():
    cand = _aws_sagemaker_candidate(tags={})  # "tags" key present and empty -> confirmed untagged
    workloads = correlate_aws_inventory(_aws_data_for_candidate(cand))
    assert len(workloads) == 1
    wl = workloads[0]
    assert wl.tags == {}
    assert wl.missing_governance_tags == ["owner", "agent", "repo"]
    assert wl.is_tag_shadow is True
    assert wl.is_shadow_ai is True


def test_aws_explicit_non_empty_tags_not_tag_shadow():
    cand = _aws_sagemaker_candidate(tags={"owner": "ml-platform"})
    workloads = correlate_aws_inventory(_aws_data_for_candidate(cand))
    assert len(workloads) == 1
    wl = workloads[0]
    assert wl.tags == {"owner": "ml-platform"}
    assert wl.missing_governance_tags == ["agent", "repo"]
    assert wl.is_tag_shadow is False
    assert wl.is_shadow_ai is False
