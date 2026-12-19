"""Offline unit tests for Step-2 IaC/SLA AI Registry Store and CycloneDX 1.7 AI-BOM."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

from aibom import build_cyclonedx_aibom
from analyzer.benchmark_engine import build_posture_summary
from analyzer.correlator import correlate_ai_inventory
from config import ROOT_DIR
from normalizer import build_passports, normalize_posture
from registry_store import (
    AIRegistryStore,
    RegistryTriageRequest,
    discover_iac_declarations,
)
from datetime import datetime, timedelta, timezone
import demo_replay


@pytest.fixture(autouse=True)
def _opt_in_lab_iac(monkeypatch):
    monkeypatch.setenv("CONNECTOR_LOCAL_REPO_PATH", str(ROOT_DIR))


def _synthetic_summary(sample_config, sample_identity, synthetic_three_stage_data):
    arm_data, app_logs, net_flows = synthetic_three_stage_data
    workloads = correlate_ai_inventory(arm_data, app_logs, net_flows)
    return build_posture_summary(sample_config, sample_identity, workloads, arm_data=arm_data)


def test_discover_iac_declarations_bicep_and_manifest(tmp_path, monkeypatch):
    decls = discover_iac_declarations()
    assert "ca-hr-policy-chat" in decls
    assert "ca-support-refund-agent" in decls
    assert "ca-ops-triage-crew" in decls
    assert "ca-stealth-shadow-bot" in decls
    assert "aoai-aispm-${suffix}" in decls
    assert "app-contract-shadow-${suffix}" in decls

    manifest = tmp_path / "iac_manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "custom-agent": {
                    "resource_type": "microsoft.app/containerapps",
                    "source": "infra/custom.bicep:10",
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("AISPM_IAC_MANIFEST", str(manifest))
    override_decls = discover_iac_declarations()
    assert list(override_decls.keys()) == ["custom-agent"]
    assert override_decls["custom-agent"]["source"] == "infra/custom.bicep:10"


def test_registry_step2_validation_sla_and_triage_workflow(
    tmp_path, sample_config, sample_identity, synthetic_three_stage_data
):
    summary = _synthetic_summary(sample_config, sample_identity, synthetic_three_stage_data)
    store = AIRegistryStore(db_path=tmp_path / "ai_registry.sqlite3")

    # Within 12 hours of scanned_at -> unassigned workloads should NOT be overdue
    scan_dt = datetime.fromisoformat(summary.scanned_at)
    records_early = store.reconcile_posture(summary, reference_now=scan_dt + timedelta(hours=12))
    by_id = {r.workload_id: r for r in records_early}

    # Within 72h grace window with IaC match -> PROPOSED_APPROVED (legacy PENDING_REVIEW), never auto-approved or SHADOW at first sight
    assert by_id["ca-hr-policy-chat"].iac_matched is True
    assert by_id["ca-hr-policy-chat"].governance_state == "PROPOSED_APPROVED"
    assert by_id["ca-hr-policy-chat"].validation_status == "PENDING_REVIEW"
    assert by_id["ca-hr-policy-chat"].is_sla_overdue is False

    assert by_id["aoai-aispm-a1b2c3"].iac_matched is True
    assert by_id["aoai-aispm-a1b2c3"].governance_state == "PROPOSED_APPROVED"
    assert by_id["aoai-aispm-a1b2c3"].validation_status == "PENDING_REVIEW"

    # Unowned workloads stay in grace (<72h) instead of starting as SHADOW_AI
    assert by_id["ca-ops-triage-crew"].iac_matched is True
    assert by_id["ca-ops-triage-crew"].validation_status == "PENDING_REVIEW"
    assert by_id["ca-stealth-shadow-bot"].validation_status == "PENDING_REVIEW"
    assert by_id["app-contract-shadow-a1b2c3"].validation_status == "PENDING_REVIEW"

    # Past 72h SLA -> unassigned workloads expire to SHADOW / SHADOW_AI with is_sla_overdue=True
    records_late = store.reconcile_posture(summary, reference_now=scan_dt + timedelta(hours=86))
    late_by_id = {r.workload_id: r for r in records_late}
    assert late_by_id["ca-stealth-shadow-bot"].governance_state == "SHADOW"
    assert late_by_id["ca-stealth-shadow-bot"].validation_status == "SHADOW_AI"
    assert late_by_id["ca-stealth-shadow-bot"].is_sla_overdue is True
    assert late_by_id["ca-stealth-shadow-bot"].hours_unassigned >= 72

    # ASSIGN_OWNER establishes accountability across reconcile calls while keeping overdue SHADOW state until resolved
    assigned = store.apply_triage(
        "ca-stealth-shadow-bot",
        RegistryTriageRequest(action="ASSIGN_OWNER", owner="secops@example.com", team="platform-sec"),
        summary,
        reference_now=scan_dt + timedelta(hours=86),
    )
    assert assigned.owner == "secops@example.com"
    assert assigned.team == "platform-sec"
    assert assigned.governance_state == "SHADOW"
    assert assigned.is_sla_overdue is True

    # APPROVE transitions SHADOW_AI -> APPROVED_AI
    approved = store.apply_triage(
        "app-contract-shadow-a1b2c3",
        RegistryTriageRequest(action="APPROVE", owner="legal-ai@example.com", notes="Allowlisted for NDA review"),
        summary,
        reference_now=scan_dt + timedelta(hours=86),
    )
    assert approved.validation_status == "APPROVED_AI"
    assert approved.is_sla_overdue is False

    # RETIRE flags retired_with_active_traffic when traffic exists
    retired = store.apply_triage(
        "ca-ops-triage-crew",
        RegistryTriageRequest(action="RETIRE", owner="sre@example.com", notes="Decommission pending"),
        summary,
        reference_now=scan_dt + timedelta(hours=86),
    )
    assert retired.validation_status == "RETIRED"
    assert retired.retired_with_active_traffic is True

    # Re-reconcile preserves manual triage decisions
    reconciled_again = {
        r.workload_id: r
        for r in store.reconcile_posture(summary, reference_now=scan_dt + timedelta(hours=90))
    }
    assert reconciled_again["app-contract-shadow-a1b2c3"].validation_status == "APPROVED_AI"
    assert reconciled_again["ca-ops-triage-crew"].validation_status == "RETIRED"
    assert reconciled_again["ca-stealth-shadow-bot"].owner == "secops@example.com"

    # Validation errors on unknown workload / empty owner
    with pytest.raises(KeyError):
        store.apply_triage("non-existent-workload", RegistryTriageRequest(action="APPROVE"), summary)
    with pytest.raises(ValueError):
        store.apply_triage("ca-hr-policy-chat", RegistryTriageRequest(action="ASSIGN_OWNER", owner=""), summary)


def test_build_cyclonedx_aibom_schema_and_determinism(
    tmp_path, sample_config, sample_identity, synthetic_three_stage_data
):
    summary = _synthetic_summary(sample_config, sample_identity, synthetic_three_stage_data)
    store = AIRegistryStore(db_path=tmp_path / "ai_registry.sqlite3")
    records = store.reconcile_posture(summary)
    assets = normalize_posture(summary, registry_records=records)
    passports = build_passports(summary, assets, registry_records=records)

    bom_a = build_cyclonedx_aibom(summary, assets, passports)
    bom_b = build_cyclonedx_aibom(summary, assets, passports)

    assert bom_a["bomFormat"] == "CycloneDX"
    assert bom_a["specVersion"] == "1.7"
    assert bom_a["serialNumber"].startswith("urn:uuid:")
    assert bom_a["serialNumber"] == bom_b["serialNumber"]
    assert bom_a["version"] == 1
    assert bom_a["metadata"]["timestamp"] == summary.scanned_at

    comp_types = {c["type"] for c in bom_a["components"]}
    assert "application" in comp_types
    assert "machine-learning-model" in comp_types
    assert "library" in comp_types
    assert "data" in comp_types

    ml_models = [c for c in bom_a["components"] if c["type"] == "machine-learning-model"]
    assert all("modelCard" in m for m in ml_models)

    svc_names = {s["name"] for s in bom_a["services"]}
    assert "api.groq.com" in svc_names
    for svc in bom_a["services"]:
        assert isinstance(svc["x-trust-boundary"], bool)
        assert svc.get("trustZone") in {"azure-subscription", "external-public"}
        if svc["name"] == "api.groq.com":
            assert svc["x-trust-boundary"] is True
            assert svc["trustZone"] == "external-public"
        elif svc["name"] == "aoai-aispm-a1b2c3":
            assert svc["x-trust-boundary"] is False
            assert svc["trustZone"] == "azure-subscription"

    assert len(bom_a["dependencies"]) >= len(assets) + 1
    assert len(bom_a["vulnerabilities"]) > 0
    valid_cdx_severities = {"critical", "high", "medium", "low", "info", "none", "unknown"}
    for vuln in bom_a["vulnerabilities"]:
        assert vuln["affects"]
        for rating in vuln["ratings"]:
            assert rating["severity"] in valid_cdx_severities
        for adv in vuln["advisories"]:
            assert adv.get("title")
            assert str(adv.get("url", "")).startswith("https://")

    # Verify comma-separated egress host splitting & Foundry native host trustZone
    custom_asset = assets[0].model_copy(deep=True)
    custom_asset.network_placement.egress_hosts = ["my-foundry.services.ai.azure.com, api.openai.com"]
    bom_split = build_cyclonedx_aibom(summary, [custom_asset], [])
    split_svcs = {s["name"]: s for s in bom_split["services"]}
    assert "my-foundry.services.ai.azure.com" in split_svcs
    assert "api.openai.com" in split_svcs
    assert split_svcs["my-foundry.services.ai.azure.com"]["x-trust-boundary"] is False
    assert split_svcs["my-foundry.services.ai.azure.com"]["trustZone"] == "azure-subscription"
    assert split_svcs["api.openai.com"]["x-trust-boundary"] is True
    assert split_svcs["api.openai.com"]["endpoints"] == ["https://api.openai.com"]


def test_registry_step2_validation_sla_and_triage_workflow_multicloud(tmp_path):
    summary = demo_replay.get_demo_active_posture()
    store = AIRegistryStore(db_path=tmp_path / "ai_registry.sqlite3")

    # Within 12 hours of scanned_at -> unassigned workloads should NOT be overdue
    scan_dt = datetime.fromisoformat(summary.scanned_at)
    records_early = store.reconcile_posture(summary, reference_now=scan_dt + timedelta(hours=12))
    by_id = {r.workload_id: r for r in records_early}

    # Within 72h grace window with IaC match -> PROPOSED_APPROVED (legacy PENDING_REVIEW), never auto-approved or SHADOW at first sight
    assert by_id["ca-hr-policy-chat"].iac_matched is True
    assert by_id["ca-hr-policy-chat"].governance_state == "PROPOSED_APPROVED"
    assert by_id["ca-hr-policy-chat"].validation_status == "PENDING_REVIEW"
    assert by_id["ca-hr-policy-chat"].is_sla_overdue is False

    assert by_id["aoai-aispm-a1b2c3"].iac_matched is True
    assert by_id["aoai-aispm-a1b2c3"].governance_state == "PROPOSED_APPROVED"
    assert by_id["aoai-aispm-a1b2c3"].validation_status == "PENDING_REVIEW"

    # Unowned workloads stay in grace (<72h) instead of starting as SHADOW_AI
    assert by_id["ca-ops-triage-crew"].iac_matched is True
    assert by_id["ca-ops-triage-crew"].validation_status == "PENDING_REVIEW"
    assert by_id["ca-stealth-shadow-bot"].validation_status == "PENDING_REVIEW"
    assert by_id["app-contract-shadow-a1b2c3"].validation_status == "PENDING_REVIEW"

    # Past 72h SLA -> unassigned workloads expire to SHADOW / SHADOW_AI with is_sla_overdue=True
    records_late = store.reconcile_posture(summary, reference_now=scan_dt + timedelta(hours=86))
    late_by_id = {r.workload_id: r for r in records_late}
    assert late_by_id["ca-stealth-shadow-bot"].governance_state == "SHADOW"
    assert late_by_id["ca-stealth-shadow-bot"].validation_status == "SHADOW_AI"
    assert late_by_id["ca-stealth-shadow-bot"].is_sla_overdue is True
    assert late_by_id["ca-stealth-shadow-bot"].hours_unassigned >= 72

    # ASSIGN_OWNER establishes accountability across reconcile calls while keeping overdue SHADOW state until resolved
    assigned = store.apply_triage(
        "ca-stealth-shadow-bot",
        RegistryTriageRequest(action="ASSIGN_OWNER", owner="secops@example.com", team="platform-sec"),
        summary,
        reference_now=scan_dt + timedelta(hours=86),
    )
    assert assigned.owner == "secops@example.com"
    assert assigned.team == "platform-sec"
    assert assigned.governance_state == "SHADOW"
    assert assigned.is_sla_overdue is True

    # APPROVE transitions SHADOW_AI -> APPROVED_AI
    approved = store.apply_triage(
        "app-contract-shadow-a1b2c3",
        RegistryTriageRequest(action="APPROVE", owner="legal-ai@example.com", notes="Allowlisted for NDA review"),
        summary,
        reference_now=scan_dt + timedelta(hours=86),
    )
    assert approved.validation_status == "APPROVED_AI"
    assert approved.is_sla_overdue is False

    # RETIRE flags retired_with_active_traffic when traffic exists
    retired = store.apply_triage(
        "ca-ops-triage-crew",
        RegistryTriageRequest(action="RETIRE", owner="sre@example.com", notes="Decommission pending"),
        summary,
        reference_now=scan_dt + timedelta(hours=86),
    )
    assert retired.validation_status == "RETIRED"
    assert retired.retired_with_active_traffic is True

    # Re-reconcile preserves manual triage decisions
    reconciled_again = {
        r.workload_id: r
        for r in store.reconcile_posture(summary, reference_now=scan_dt + timedelta(hours=90))
    }
    assert reconciled_again["app-contract-shadow-a1b2c3"].validation_status == "APPROVED_AI"
    assert reconciled_again["ca-ops-triage-crew"].validation_status == "RETIRED"
    assert reconciled_again["ca-stealth-shadow-bot"].owner == "secops@example.com"

    # Validation errors on unknown workload / empty owner
    with pytest.raises(KeyError):
        store.apply_triage("non-existent-workload", RegistryTriageRequest(action="APPROVE"), summary)
    with pytest.raises(ValueError):
        store.apply_triage("ca-hr-policy-chat", RegistryTriageRequest(action="ASSIGN_OWNER", owner=""), summary)


def test_build_cyclonedx_aibom_schema_and_determinism_multicloud(tmp_path):
    summary = demo_replay.get_demo_active_posture()
    store = AIRegistryStore(db_path=tmp_path / "ai_registry.sqlite3")
    records = store.reconcile_posture(summary)
    assets = normalize_posture(summary, registry_records=records)
    passports = build_passports(summary, assets, registry_records=records)

    bom_a = build_cyclonedx_aibom(summary, assets, passports)
    bom_b = build_cyclonedx_aibom(summary, assets, passports)

    assert bom_a["bomFormat"] == "CycloneDX"
    assert bom_a["specVersion"] == "1.7"
    assert bom_a["serialNumber"].startswith("urn:uuid:")
    assert bom_a["serialNumber"] == bom_b["serialNumber"]
    assert bom_a["version"] == 1
    assert bom_a["metadata"]["timestamp"] == summary.scanned_at

    comp_types = {c["type"] for c in bom_a["components"]}
    assert "application" in comp_types
    assert "machine-learning-model" in comp_types
    assert "library" in comp_types
    assert "data" in comp_types

    ml_models = [c for c in bom_a["components"] if c["type"] == "machine-learning-model"]
    assert all("modelCard" in m for m in ml_models)

    svc_names = {s["name"] for s in bom_a["services"]}
    assert "api.groq.com" in svc_names

    assert len(bom_a["dependencies"]) >= len(assets) + 1
    assert len(bom_a["vulnerabilities"]) > 0
    assert all(v["affects"] for v in bom_a["vulnerabilities"])
