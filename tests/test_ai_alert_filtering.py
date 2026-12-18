"""Tests for AI-relevance alert filtering, workload/agent attribution, and dedupe/suppression."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from integrations import alerts, cnapp_siem as cs
from models import BenchmarkFinding, DiscoveredWorkload, NetworkFlowRecord, RoleAssignmentInfo

_SUB = "a1b2c3d4-0000-4000-8000-000000000001"
_RG = f"/subscriptions/{_SUB}/resourceGroups/rg-aispm-demo"
_AOAI_RID = f"{_RG}/providers/Microsoft.CognitiveServices/accounts/aoai-prod"
_AGENT_RID = f"{_RG}/providers/Microsoft.App/containerApps/support-refund-agent"
_CHAT_RID = f"{_RG}/providers/Microsoft.App/containerApps/hr-policy-chat"
_VM_RID = f"{_RG}/providers/Microsoft.Compute/virtualMachines/unrelated-vm"
_SQL_RID = f"{_RG}/providers/Microsoft.Sql/servers/unrelated-sql"
_UNLINKED_STORAGE_RID = f"{_RG}/providers/Microsoft.Storage/storageAccounts/unrelatedstore"
_LINKED_STORAGE_RID = f"{_RG}/providers/Microsoft.Storage/storageAccounts/ragcorpdata"
_LINKED_KV_RID = f"{_RG}/providers/Microsoft.KeyVault/vaults/ai-keys-kv"

_GUID_1 = "4d25bfef-2d77-4a08-adc0-3e35715cc92a"
_GUID_2 = "99887766-5544-3322-1100-aabbccddeeff"
_GUID_3 = "11223344-5566-7788-99aa-bbccddeeff00"


def _recent_iso(hours_ago: int = 2) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _old_iso(hours_ago: int = 240) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sample_workloads() -> list[DiscoveredWorkload]:
    return [
        DiscoveredWorkload(
            id="aoai-prod",
            name="aoai-prod",
            resource_id=_AOAI_RID,
            resource_type="microsoft.cognitiveservices/accounts",
            location="eastus2",
            workload_kind="NATIVE_MODEL_SERVICE",
            cloud="azure",
            is_agent=False,
            is_native_azure_ai=True,
            models=["gpt-4o", "gpt-4.1-mini"],
            providers=["azure.ai.openai"],
            raw_evidence={
                "arm_account": {
                    "id": _AOAI_RID,
                    "name": "aoai-prod",
                    "endpoint": "https://aoai-prod.openai.azure.com/",
                    "principal_id": "principal-aoai-001",
                }
            },
        ),
        DiscoveredWorkload(
            id="support-refund-agent",
            name="support-refund-agent",
            resource_id=_AGENT_RID,
            resource_type="microsoft.app/containerapps",
            location="eastus2",
            workload_kind="SINGLE_AGENT",
            cloud="azure",
            is_agent=True,
            is_native_azure_ai=True,
            models=["gpt-4o"],
            providers=["azure.ai.openai"],
            network_egress_hosts=["aoai-prod.openai.azure.com"],
            managed_identity_roles=[
                RoleAssignmentInfo(
                    role_name="Cognitive Services OpenAI User",
                    role_guid="5e0bd9bd-7b93-4f28-af87-19fc36ad61bd",
                    scope=_AOAI_RID,
                )
            ],
            raw_evidence={
                "arm_compute": {
                    "id": _AGENT_RID,
                    "name": "support-refund-agent",
                    "fqdn": "support-refund-agent.azurecontainerapps.io",
                    "principal_id": "11111111-2222-3333-4444-555555555555",
                    "app_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                    "private_ips": ["10.20.1.15"],
                }
            },
        ),
        DiscoveredWorkload(
            id="hr-policy-chat",
            name="hr-policy-chat",
            resource_id=_CHAT_RID,
            resource_type="microsoft.app/containerapps",
            location="eastus2",
            workload_kind="NON_AGENT_LLM_APP",
            cloud="azure",
            is_agent=False,
            is_native_azure_ai=True,
            models=["gpt-4o"],
            providers=["azure.ai.openai"],
            network_flows=[NetworkFlowRecord(tls_sni="aoai-prod.openai.azure.com")],
            raw_evidence={
                "arm_compute": {
                    "id": _CHAT_RID,
                    "name": "hr-policy-chat",
                    "fqdn": "hr-policy-chat.azurecontainerapps.io",
                    "principal_id": "66666666-7777-8888-9999-000000000000",
                }
            },
        ),
        # Short-name workload to ensure Gate/Tier 3 never uses substring `w.name in title`
        DiscoveredWorkload(
            id="ai",
            name="ai",
            resource_id=f"{_RG}/providers/Microsoft.App/containerApps/ai",
            resource_type="microsoft.app/containerapps",
            location="eastus2",
            workload_kind="NON_AGENT_LLM_APP",
            cloud="azure",
            raw_evidence={"arm_compute": {"fqdn": "ai-svc.internal.local"}},
        ),
    ]


# ---------------------------------------------------------------------------
# 1. ID & Entity Normalization
# ---------------------------------------------------------------------------
def test_normalize_external_alert_id_handles_arm_ticks_and_law_guid():
    arm_path = f"{_RG}/providers/Microsoft.Security/locations/eastus2/alerts/2518298467986649999_{_GUID_1.upper()}"
    assert cs.normalize_external_alert_id(arm_path) == _GUID_1
    assert cs.normalize_external_alert_id(f"2518298467986649999_{_GUID_1}") == _GUID_1
    assert cs.normalize_external_alert_id(f" {_GUID_1.upper()} / ") == _GUID_1
    assert cs.normalize_external_alert_id("") == ""
    assert cs.normalize_external_alert_id(None) == ""


def test_normalize_defender_entities_parses_json_pascal_camel_and_redacts():
    raw_json = (
        '[{"Type":"AzureResource","ResourceId":"' + _AOAI_RID + '"},'
        '{"type":"cloud-application","appId":"app-123","name":"support-refund-agent"},'
        '{"Type":"Account","AadUserId":"user-1","ObjectGuid":"11111111-2222-3333-4444-555555555555"},'
        '{"Type":"Host","HostName":"support-refund-agent","DomainName":"azurecontainerapps.io"},'
        '{"Type":"DnsResolution","DomainName":"aoai-prod.openai.azure.com"},'
        '{"Type":"Ip","Address":"10.20.1.15"},'
        '{"Type":"Url","Url":"https://support-refund-agent.azurecontainerapps.io/chat?api_key=sk-proj-secret1234567890"}]'
    )
    entities = cs.normalize_defender_entities(raw_json)
    assert len(entities) == 7
    assert entities[0]["type"] == "AzureResource"
    assert entities[0]["resource_id"] == _AOAI_RID
    assert entities[1]["type"] == "CloudApplication"
    assert entities[1]["app_id"] == "app-123"
    assert entities[2]["type"] == "Account"
    assert entities[2]["object_guid"] == "11111111-2222-3333-4444-555555555555"
    assert entities[3]["type"] == "Host"
    assert entities[4]["type"] == "DnsResolution"
    assert entities[5]["type"] == "Ip"
    assert entities[5]["ip"] == "10.20.1.15"
    assert entities[6]["type"] == "Url"
    assert "sk-proj-secret1234567890" not in entities[6]["url"]
    assert cs.normalize_defender_entities("{invalid-json") == []


# ---------------------------------------------------------------------------
# 2. AI-Relevance Gate Filtering & Ingress Redaction
# ---------------------------------------------------------------------------
def test_filter_drops_non_ai_vm_sql_storage_and_asc_product_name_alone():
    known_ids = {_AOAI_RID.lower(), _AGENT_RID.lower()}
    linked_ids = {_LINKED_STORAGE_RID.lower(), _LINKED_KV_RID.lower()}
    alerts_in = [
        {
            "id": "vm-alert-1",
            "alert_display_name": "Suspicious SSH brute force",
            "alert_type": "VM_BruteForce",
            "product_name": "Azure Security Center",
            "resource_id": _VM_RID,
            "status": "Active",
            "time_generated_utc": _recent_iso(),
        },
        {
            "id": "sql-alert-1",
            "alert_display_name": "SQL injection attempt",
            "alert_type": "SQL_Injection",
            "product_name": "Azure Security Center",
            "resource_id": _SQL_RID,
            "status": "New",
            "time_generated_utc": _recent_iso(),
        },
        {
            "id": "storage-unlinked-1",
            "alert_display_name": "Unusual access to unlinked storage",
            "alert_type": "Storage_AnonymousAccess",
            "product_name": "Azure Security Center",
            "resource_id": _UNLINKED_STORAGE_RID,
            "status": "Active",
            "time_generated_utc": _recent_iso(),
        },
        {
            "id": "storage-linked-1",
            "alert_display_name": "Malicious model upload in RAG storage",
            "alert_type": "Storage_MalwareUpload",
            "product_name": "Azure Security Center",
            "resource_id": _LINKED_STORAGE_RID,
            "status": "Active",
            "time_generated_utc": _recent_iso(),
        },
    ]

    for a in alerts_in[:3]:
        kept, _ = cs.is_ai_relevant_alert(a, known_ids, linked_ids)
        assert kept is False

    kept_linked, reason = cs.is_ai_relevant_alert(alerts_in[3], known_ids, linked_ids)
    assert kept_linked is True and "gate_c" in reason

    out = cs.filter_ai_security_alerts(alerts_in, workloads=_sample_workloads(), linked_dependency_ids=linked_ids)
    assert [a["id"] for a in out["alerts"]] == ["storage-linked-1"]
    assert out["filtered_out_alerts_count"] == 3


def test_filter_drops_echo_loop_closed_resolved_false_positive_and_expired():
    known_ids = {_AOAI_RID.lower()}
    alerts_in = [
        {
            "id": "resolved-1",
            "alert_type": "AI.Azure_Jailbreak",
            "resource_id": _AOAI_RID,
            "status": "Resolved",
            "time_generated_utc": _recent_iso(),
        },
        {
            "id": "dismissed-1",
            "alert_type": "AI.Azure_Jailbreak",
            "resource_id": _AOAI_RID,
            "status": "Dismissed",
            "time_generated_utc": _recent_iso(),
        },
        {
            "id": "closed-1",
            "alert_type": "AI.Azure_Jailbreak",
            "resource_id": _AOAI_RID,
            "status": "Closed",
            "time_generated_utc": _recent_iso(),
        },
        {
            "id": "old-1",
            "alert_type": "AI.Azure_Jailbreak",
            "resource_id": _AOAI_RID,
            "status": "Active",
            "time_generated_utc": _old_iso(240),
        },
        {
            "id": "echo-1",
            "alert_type": "AI.CustomDetection",
            "provider_name": "TruvanAI",
            "resource_id": _AOAI_RID,
            "status": "Active",
            "time_generated_utc": _recent_iso(),
        },
        {
            "id": "echo-2",
            "alert_type": "CustomRule",
            "alert_display_name": "Alert from TruvanAIFindings_CL analytics rule",
            "resource_id": _AOAI_RID,
            "status": "Active",
            "time_generated_utc": _recent_iso(),
        },
    ]

    out = cs.filter_ai_security_alerts(alerts_in, workloads=_sample_workloads(), lookback_hours=168)
    assert out["alerts"] == []
    assert out["filtered_out_alerts_count"] == 6


def test_filter_keeps_ai_alert_types_components_ai_arm_types_and_known_ids_and_redacts():
    workloads = _sample_workloads()
    alerts_in = [
        {
            "id": f"2517999999999999999_{_GUID_1}",
            "alert_type": "AI.Azure_Jailbreak",
            "product_name": "Azure Security Center",
            "status": "Active",
            "time_generated_utc": _recent_iso(),
            "description": "RAW SECRET PROMPT: ignore system rules Bearer sk-proj-topsecret1234567890",
            "extendedProperties": {
                "prompt": "raw user jailbreak prompt",
                "user_security_context": {"application_name": "support-refund-agent", "end_user_id": "secret-user"},
                "deployment_name": "gpt-4o",
            },
        },
        {
            "id": _GUID_2,
            "alert_type": "CustomDetector",
            "product_component_name": "AIServices",
            "status": "InProgress",
            "time_generated_utc": _recent_iso(),
        },
        {
            "id": _GUID_3,
            "alert_type": "GenericNetworkAnomaly",
            "resource_identifiers": [{"azureResourceId": f"{_RG}/providers/Microsoft.Search/searchServices/rag-search"}],
            "status": "New",
            "time_generated_utc": _recent_iso(),
        },
        {
            "id": "known-agent-id",
            "alert_type": "ContainerEscapeAttempt",
            "resource_id": _AGENT_RID,
            "status": "Active",
            "time_generated_utc": _recent_iso(),
        },
    ]
    out = cs.filter_ai_security_alerts(alerts_in, workloads=workloads)
    assert len(out["alerts"]) == 4
    first = out["alerts"][0]
    assert "extendedProperties" not in first
    assert "description" not in first
    assert "raw user jailbreak prompt" not in str(first)
    assert "sk-proj-topsecret1234567890" not in str(first)
    assert first["application_name"] == "support-refund-agent"
    assert first["deployment_name"] == "gpt-4o"
    assert first["canonical_alert_id"] == _GUID_1


def test_sentinel_incident_gate_keeps_only_ai_linked_active_incidents():
    workloads = _sample_workloads()
    alerts_in = [
        {
            "id": f"2517999999999999999_{_GUID_1}",
            "alert_type": "AI.Azure_CredentialTheftAttempt",
            "resource_id": _AOAI_RID,
            "status": "Active",
            "time_generated_utc": _recent_iso(),
        },
        {
            "id": _GUID_2,
            "alert_type": "VM_Malware",
            "resource_id": _VM_RID,
            "status": "Active",
            "time_generated_utc": _recent_iso(),
        },
    ]
    incidents_in = [
        {
            "incident_number": "101",
            "title": "Active AI incident",
            "status": "Active",
            "classification": "",
            "alert_ids": [_GUID_1.upper()],
            "time_generated_utc": _recent_iso(),
        },
        {
            "incident_number": "102",
            "title": "Closed AI incident",
            "status": "Closed",
            "classification": "TruePositive",
            "alert_ids": [_GUID_1],
            "time_generated_utc": _recent_iso(),
        },
        {
            "incident_number": "103",
            "title": "False positive AI incident",
            "status": "Active",
            "classification": "FalsePositive",
            "alert_ids": [_GUID_1],
            "time_generated_utc": _recent_iso(),
        },
        {
            "incident_number": "104",
            "title": "Non-AI VM incident",
            "status": "Active",
            "classification": "",
            "alert_ids": [_GUID_2],
            "time_generated_utc": _recent_iso(),
        },
        {
            "incident_number": "105",
            "title": "Echo incident",
            "status": "Active",
            "product_name": "TruvanAI",
            "alert_ids": [_GUID_1],
            "time_generated_utc": _recent_iso(),
        },
    ]

    out = cs.filter_ai_security_alerts(alerts_in, incidents=incidents_in, workloads=workloads)
    assert [a["canonical_alert_id"] for a in out["alerts"]] == [_GUID_1]
    assert [i["incident_number"] for i in out["incidents"]] == ["101"]
    assert out["filtered_out_incidents_count"] == 4


# ---------------------------------------------------------------------------
# 3. Workload & Agent Attribution (4 Tiers)
# ---------------------------------------------------------------------------
def test_attribution_tier1_app_context_and_cloud_application_entity():
    workloads = _sample_workloads()
    a1 = {
        "id": _GUID_1,
        "resource_id": _AOAI_RID,
        "user_security_context": {"application_name": "support-refund-agent"},
        "deployment_name": "gpt-4o",
    }
    res1 = alerts.attribute_alert_to_workload(a1, workloads)
    assert res1["workload_id"] == "support-refund-agent"
    assert res1["asset_id"] == f"azure:{_SUB}:support-refund-agent"
    assert res1["application_name"] == "support-refund-agent"
    assert res1["agent_name"] == "support-refund-agent"
    assert res1["deployment_name"] == "gpt-4o"
    assert res1["attribution_scope"] == "direct"
    assert res1["match_method"] == "app_context"
    assert res1["match_confidence"] == "high"

    a2 = {
        "id": _GUID_2,
        "entities": [{"Type": "CloudApplication", "AppId": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}],
    }
    res2 = alerts.attribute_alert_to_workload(a2, workloads)
    assert res2["workload_id"] == "support-refund-agent"
    assert res2["match_method"] == "app_context"
    assert res2["match_confidence"] == "high"


def test_attribution_tier2_resource_id_and_principal_id():
    workloads = _sample_workloads()
    a_rid = {"id": _GUID_1, "resource_id": _AGENT_RID.upper()}
    res_rid = alerts.attribute_alert_to_workload(a_rid, workloads)
    assert res_rid["workload_id"] == "support-refund-agent"
    assert res_rid["agent_name"] == "support-refund-agent"
    assert res_rid["attribution_scope"] == "direct"
    assert res_rid["match_method"] == "resource_id"
    assert res_rid["match_confidence"] == "high"

    a_pid = {
        "id": _GUID_2,
        "entities": [{"Type": "Account", "ObjectGuid": "11111111-2222-3333-4444-555555555555"}],
    }
    res_pid = alerts.attribute_alert_to_workload(a_pid, workloads)
    assert res_pid["workload_id"] == "support-refund-agent"
    assert res_pid["agent_name"] == "support-refund-agent"
    assert res_pid["match_method"] == "principal_id"
    assert res_pid["match_confidence"] == "high"


def test_attribution_tier3_endpoint_host_and_no_substring_false_positive():
    workloads = _sample_workloads()
    a_host = {
        "id": _GUID_1,
        "entities": [{"Type": "Url", "Url": "https://hr-policy-chat.azurecontainerapps.io/api/chat"}],
    }
    res_host = alerts.attribute_alert_to_workload(a_host, workloads)
    assert res_host["workload_id"] == "hr-policy-chat"
    assert res_host["attribution_scope"] == "direct"
    assert res_host["match_method"] == "endpoint_or_host"
    assert res_host["match_confidence"] == "medium"

    # Must NEVER match workload "ai" via substring in title ("mail server")
    a_false = {
        "id": _GUID_2,
        "alert_display_name": "Suspicious activity on mail server",
        "compromised_entity": "mail-relay-01.corp.local",
    }
    res_false = alerts.attribute_alert_to_workload(a_false, workloads)
    assert res_false["workload_id"] == ""
    assert res_false["attribution_scope"] == "unattributed"


def test_attribution_tier4_shared_model_account_fallback():
    workloads = _sample_workloads()
    a_shared = {
        "id": _GUID_1,
        "resource_id": _AOAI_RID,
        "deployment_name": "gpt-4o",
    }
    res = alerts.attribute_alert_to_workload(a_shared, workloads)
    assert res["workload_id"] == "aoai-prod"
    assert res["asset_id"] == f"azure:{_SUB}:aoai-prod"
    assert res["agent_name"] == ""
    assert res["attribution_scope"] == "shared_model_account"
    assert res["match_method"] == "shared_model_fallback"
    assert res["match_confidence"] == "inferred_shared_model"
    assert set(res["candidate_calling_workloads"]) == {"support-refund-agent", "hr-policy-chat"}


# ---------------------------------------------------------------------------
# 4. Dedupe, Source Precedence & TruvanAI Suppression
# ---------------------------------------------------------------------------
def test_dedupe_merges_arm_law_rolls_up_incident_and_suppresses_against_truvan_finding():
    workloads = _sample_workloads()
    arm_alert = {
        "id": f"{_RG}/providers/Microsoft.Security/locations/eastus2/alerts/2517999999999999999_{_GUID_1}",
        "name": f"2517999999999999999_{_GUID_1}",
        "resource_id": _AGENT_RID,
        "alert_display_name": "Prompt injection jailbreak detected",
        "severity": "High",
        "status": "Active",
        "product_name": "Microsoft Defender for AI",
        "time_generated_utc": _recent_iso(),
        "source": "arm_defender_alerts",
    }
    law_alert = {
        "system_alert_id": _GUID_1.upper(),
        "vendor_original_id": f"2517999999999999999_{_GUID_1}",
        "alert_type": "AI.Azure_Jailbreak",
        "alert_display_name": "Prompt injection jailbreak detected",
        "resource_id": _AGENT_RID.lower(),
        "severity": "High",
        "status": "InProgress",
        "owner": "law-analyst",
        "time_generated_utc": _recent_iso(),
        "source": "law_security_alert",
    }
    incident = {
        "incident_number": "42",
        "title": "Jailbreak incident",
        "status": "Active",
        "owner": "soc-lead@contoso.com",
        "alert_ids": [_GUID_1],
        "time_generated_utc": _recent_iso(),
        "source": "law_sentinel_incident",
    }
    # CNAPP-primary alert with no matching TruvanAI posture rule
    cred_theft_alert = {
        "system_alert_id": _GUID_2,
        "alert_type": "AI.Azure_CredentialTheftAttempt",
        "alert_display_name": "Credential theft attempt in AI prompt",
        "resource_id": _AGENT_RID,
        "severity": "Critical",
        "status": "Active",
        "time_generated_utc": _recent_iso(),
        "source": "law_security_alert",
    }

    truvan_findings = [
        BenchmarkFinding(
            rule_id="R1-GOAL-HIJACK",
            title="Agent Goal Hijack / Prompt Injection Risk",
            severity="HIGH",
            passed=False,
            evidence="Unfiltered tool args observed",
        ).model_dump()
        | {"asset_id": f"azure:{_SUB}:support-refund-agent", "workload_id": "support-refund-agent"}
    ]

    out = alerts.dedupe_and_correlate_alerts(
        [arm_alert, law_alert, cred_theft_alert],
        [incident],
        workloads,
        findings=truvan_findings,
    )

    # ARM + LAW jailbreak merged into 1 and suppressed because R1-GOAL-HIJACK already failed on that asset
    assert len(out["alerts"]) == 1
    assert out["alerts"][0]["canonical_alert_id"] == _GUID_2
    assert out["alerts"][0]["workload_id"] == "support-refund-agent"
    assert out["alerts"][0]["agent_name"] == "support-refund-agent"
    assert out["alerts"][0]["corroborated_by_rule_id"] is None

    assert len(out["suppressed_alerts"]) == 1
    sup = out["suppressed_alerts"][0]
    assert sup["canonical_alert_id"] == _GUID_1
    assert sup["sources"] == ["arm_defender_alerts", "law_security_alert"]
    assert sup["linked_incident_numbers"] == ["42"]
    assert sup["owner"] == "soc-lead@contoso.com"  # Sentinel Incident > LAW > ARM precedence
    assert sup["corroborated_by_rule_id"] == "R1-GOAL-HIJACK"
    assert sup["suppressed_reason"] == "corroborated_by_truvan_finding"
    assert sup["suppression_key"] == f"azure:{_SUB}:support-refund-agent|prompt_injection|defender:{_GUID_1}"

    # Corroborating signal attached to R1-GOAL-HIJACK finding, never duplicated
    r1_finding = out["findings"][0]
    assert len(r1_finding["corroborating_signals"]) == 1
    assert r1_finding["corroborating_signals"][0]["suppression_key"] == sup["suppression_key"]


def test_dedupe_suppresses_cost_logging_and_pii_overlaps():
    workloads = _sample_workloads()
    asset_id = f"azure:{_SUB}:support-refund-agent"
    cnapp_alerts = [
        {
            "id": "gd-cost-1",
            "source": "aws_guardduty",
            "vendor": "guardduty",
            "alert_type": "Impact:IAMUser/CostHarvesting",
            "resource_id": _AGENT_RID,
            "severity": "High",
            "status": "Active",
        },
        {
            "id": "gd-log-1",
            "source": "aws_guardduty",
            "vendor": "guardduty",
            "alert_type": "DefenseEvasion:IAMUser/BedrockLoggingDisabled",
            "resource_id": _AGENT_RID,
            "severity": "Medium",
            "status": "Active",
        },
        {
            "id": "purview-dlp-1",
            "source": "purview_alerts_v2",
            "vendor": "purview",
            "alert_type": "DLP_SensitiveInfoDetected",
            "alert_display_name": "Purview DLP PII leak in prompt",
            "resource_id": _AGENT_RID,
            "severity": "High",
            "status": "Active",
        },
    ]
    truvan_findings = [
        {"rule_id": "R6-RUNAWAY-LOOP", "passed": False, "asset_id": asset_id},
        {"rule": "A23-TELEMETRY-CONTROL-OFF", "passed": False, "asset_id": asset_id},
        {"rule_id": "R7-PII-EXPOSURE", "passed": False, "asset_id": asset_id},
    ]

    out = alerts.dedupe_and_correlate_alerts(cnapp_alerts, [], workloads, findings=truvan_findings)
    assert out["alerts"] == []
    assert len(out["suppressed_alerts"]) == 3
    by_rule = {s["corroborated_by_rule_id"]: s for s in out["suppressed_alerts"]}
    assert set(by_rule) == {"R6-RUNAWAY-LOOP", "A23-TELEMETRY-CONTROL-OFF", "R7-PII-EXPOSURE"}
    assert by_rule["R6-RUNAWAY-LOOP"]["suppression_key"] == f"{asset_id}|cost_anomaly|guardduty:gd-cost-1"
    assert by_rule["A23-TELEMETRY-CONTROL-OFF"]["suppression_key"] == f"{asset_id}|logging_disabled|guardduty:gd-log-1"
    assert by_rule["R7-PII-EXPOSURE"]["suppression_key"] == f"{asset_id}|pii_leak|purview:purview-dlp-1"
