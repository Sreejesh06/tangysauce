"""Tests for Defender alert deduplication and AWS tag hygiene in correlator.py."""

from __future__ import annotations

from typing import Any

from analyzer.correlator import correlate_ai_inventory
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
