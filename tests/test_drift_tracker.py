"""Unit tests for SQLite scan history persistence and posture drift comparison."""

from __future__ import annotations

from copy import deepcopy

from analyzer.benchmark_engine import build_posture_summary
from analyzer.correlator import correlate_ai_inventory
from analyzer.drift_tracker import compare_posture_snapshots
from history_store import ScanHistoryStore
from models import DiscoveredWorkload, RoleAssignmentInfo


def _build_baseline_summary(sample_config, sample_identity, synthetic_three_stage_data):
    arm_data, app_logs, net_flows = synthetic_three_stage_data
    correlated = correlate_ai_inventory(arm_data, app_logs, net_flows)
    return build_posture_summary(sample_config, sample_identity, correlated)


def test_history_store_persists_lists_and_prunes_oldest(
    tmp_path, sample_config, sample_identity, synthetic_three_stage_data
):
    db_file = tmp_path / "scan_history.sqlite3"
    store = ScanHistoryStore(db_path=db_file, max_history=3)
    base = _build_baseline_summary(sample_config, sample_identity, synthetic_three_stage_data)

    ids = []
    for i in range(5):
        snap = base.model_copy(update={"scanned_at": f"2026-12-11T10:0{i}:00+00:00", "org_risk_score": 40 + i})
        ids.append(store.record_scan(snap))

    assert store.count_scans() == 3
    listed = store.list_scans(limit=10)
    assert [m.scan_id for m in listed] == [ids[4], ids[3], ids[2]]
    assert store.get_scan(ids[0]) is None

    latest_two = store.get_latest_two()
    assert len(latest_two) == 2
    assert latest_two[0][0].scan_id == ids[4]
    assert latest_two[1][0].scan_id == ids[3]


def test_drift_baseline_and_unchanged_snapshots(
    sample_config, sample_identity, synthetic_three_stage_data
):
    snap1 = _build_baseline_summary(sample_config, sample_identity, synthetic_three_stage_data)

    first = compare_posture_snapshots(snap1, None, current_scan_id=1, total_scans_recorded=1)
    assert first.has_baseline is False
    assert first.status == "BASELINE_ESTABLISHED"
    assert first.events == []

    snap2 = deepcopy(snap1)
    snap2.scanned_at = "2026-12-11T11:00:00+00:00"
    steady = compare_posture_snapshots(
        snap2, snap1, current_scan_id=2, baseline_scan_id=1, total_scans_recorded=2
    )
    assert steady.has_baseline is True
    assert steady.status == "UNCHANGED"
    assert steady.org_risk_delta == 0
    assert steady.events == []


def test_drift_detects_new_stealth_ai_tools_telemetry_loss_and_privilege_escalation(
    sample_config, sample_identity, synthetic_three_stage_data
):
    baseline = _build_baseline_summary(sample_config, sample_identity, synthetic_three_stage_data)

    mutated = deepcopy(baseline)
    mutated.scanned_at = "2026-12-11T12:00:00+00:00"

    # Mutate existing safe HR app to simulate telemetry drop, tool exposure, and RBAC escalation
    for w in mutated.workloads:
        if w.id == "ca-hr-policy-chat":
            w.app_insights_enabled = False
            w.is_agent = True
            w.workload_kind = "SINGLE_AGENT"
            w.tools_observed = ["exec_shell_diagnostic"]
            w.network_egress_hosts = ["api.openai.com"]
            w.managed_identity_roles.append(
                RoleAssignmentInfo(
                    role_name="Contributor",
                    role_guid="b24988ac-6180-42a0-ab88-20f7382dd24c",
                    scope="/subscriptions/a1b2c3d4-0000-4000-8000-000000000001",
                    is_privileged=True,
                )
            )
            w.risk_score = 92
            w.risk_level = "CRITICAL"

    # Add a brand-new stealth shadow bot
    mutated.workloads.append(
        DiscoveredWorkload(
            id="ca-new-rogue-bot",
            name="ca-new-rogue-bot",
            resource_id="/subscriptions/a1b2c3d4-0000-4000-8000-000000000001/resourceGroups/rg-aispm-demo/providers/Microsoft.App/containerApps/ca-new-rogue-bot",
            resource_type="microsoft.app/containerapps",
            location="uaenorth",
            workload_kind="STEALTH_SHADOW_LLM",
            is_shadow_ai=True,
            app_insights_enabled=False,
            network_egress_hosts=["api.anthropic.com"],
            risk_score=86,
            risk_level="CRITICAL",
        )
    )
    mutated.total_workloads = len(mutated.workloads)
    mutated.org_risk_score = baseline.org_risk_score + 12

    report = compare_posture_snapshots(
        mutated, baseline, current_scan_id=2, baseline_scan_id=1, total_scans_recorded=2
    )
    event_types = {e.drift_type for e in report.events}
    assert report.status == "REGRESSION_DETECTED"
    assert report.org_risk_delta == 12
    assert {
        "NEW_STEALTH_SHADOW_AI",
        "TELEMETRY_DISABLED_REGRESSION",
        "NEW_SHADOW_AI",
        "NEW_AGENT_WORKLOAD",
        "NEW_TOOLS_EXPOSED",
        "PRIVILEGE_ESCALATION",
    }.issubset(event_types)


def test_drift_detects_remediated_findings_and_improvement(
    sample_config, sample_identity, synthetic_three_stage_data
):
    baseline = _build_baseline_summary(sample_config, sample_identity, synthetic_three_stage_data)

    remediated = deepcopy(baseline)
    remediated.scanned_at = "2026-12-11T13:00:00+00:00"
    for w in remediated.workloads:
        if w.id == "ca-stealth-shadow-bot":
            w.findings = []
            w.risk_score = 12
            w.risk_level = "SAFE"
    remediated.org_risk_score = max(0, baseline.org_risk_score - 12)

    report = compare_posture_snapshots(
        remediated, baseline, current_scan_id=2, baseline_scan_id=1, total_scans_recorded=2
    )
    assert report.status == "IMPROVED"
    assert report.resolved_count >= 1
    assert any(e.drift_type == "RISK_RESOLVED" and e.workload_id == "ca-stealth-shadow-bot" for e in report.events)
