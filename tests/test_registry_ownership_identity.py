"""Regression tests for registry ownership triage, cross-cloud identity, tag casing, and IaC discovery."""

from __future__ import annotations

import sys
from pathlib import Path

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

from models import DiscoveredWorkload, IdentityVerification, PostureSummary  # noqa: E402
from registry_store import (  # noqa: E402
    AIRegistryStore,
    RegistryTriageRequest,
)


def _make_identity(subscription_id: str = "sub-test-001") -> IdentityVerification:
    return IdentityVerification(
        client_id="client-test",
        principal_object_id="obj-test",
        subscription_id=subscription_id,
        assigned_roles=[],
        actions=["*/read"],
        data_actions=[],
        is_least_privilege_reader=True,
        control_vs_data_plane_note="Reader only",
    )


def _make_summary(
    workloads: list[DiscoveredWorkload],
    *,
    subscription_id: str = "sub-test-001",
    scanned_at: str = "2026-12-15T12:00:00+00:00",
) -> PostureSummary:
    return PostureSummary(
        scanned_at=scanned_at,
        subscription_id=subscription_id,
        resource_group="rg-test",
        location="eastus",
        identity=_make_identity(subscription_id),
        org_risk_score=20,
        total_workloads=len(workloads),
        native_count=0,
        shadow_count=sum(1 for w in workloads if w.is_shadow_ai),
        agent_count=sum(1 for w in workloads if w.is_agent),
        multi_agent_count=0,
        safe_count=sum(1 for w in workloads if not w.is_shadow_ai),
        risky_count=sum(1 for w in workloads if w.is_shadow_ai),
        total_tokens_24h=0,
        external_egress_bytes_24h=0,
        workloads=workloads,
    )


def _make_azure_workload(
    wid: str,
    *,
    subscription_id: str = "sub-test-001",
    is_shadow_ai: bool = False,
    app_insights_enabled: bool = True,
    tags: dict[str, str] | None = None,
) -> DiscoveredWorkload:
    tag_map = dict(tags or {})
    return DiscoveredWorkload(
        id=wid,
        name=wid,
        resource_id=(
            f"/subscriptions/{subscription_id}/resourceGroups/rg-test"
            f"/providers/Microsoft.App/containerApps/{wid}"
        ),
        resource_type="microsoft.app/containerapps",
        location="eastus",
        workload_kind="NON_AGENT_LLM_APP",
        cloud="azure",
        is_shadow_ai=is_shadow_ai,
        app_insights_enabled=app_insights_enabled,
        tags=tag_map,
        raw_evidence={"arm_compute": {"tags": tag_map}},
    )


def _write_bicep(root: Path, resource_name: str) -> None:
    infra = root / "infra"
    infra.mkdir(parents=True, exist_ok=True)
    (infra / "main.bicep").write_text(
        "resource app 'Microsoft.App/containerApps@2024-03-01' = {\n"
        f"  name: '{resource_name}'\n"
        "}\n",
        encoding="utf-8",
    )


def test_assign_owner_does_not_freeze_validation_status(tmp_path: Path) -> None:
    """ASSIGN_OWNER records owner/team without pinning validation_status on later reconciles."""
    store = AIRegistryStore(db_path=tmp_path / "registry.sqlite3")
    iac_root = tmp_path / "repo"
    iac_root.mkdir()

    # 1. Initial discovery: shadow workload without IaC -> SHADOW_AI
    shadow_w = _make_azure_workload("ca-remediated-app", is_shadow_ai=True, app_insights_enabled=False)
    initial = store.reconcile_posture(_make_summary([shadow_w]), root_dir=iac_root)
    assert initial[0].validation_status == "SHADOW_AI"

    # 2. Triage assigns owner/team only (does not approve)
    assigned = store.apply_triage(
        "ca-remediated-app",
        RegistryTriageRequest(action="ASSIGN_OWNER", owner="alice@example.com", team="ml-platform"),
        _make_summary([shadow_w]),
        root_dir=iac_root,
    )
    assert assigned.owner == "alice@example.com"
    assert assigned.team == "ml-platform"
    assert assigned.validation_status == "SHADOW_AI"

    # 3. Workload is later added to IaC, instrumented, and no longer shadow -> must promote to APPROVED_AI
    _write_bicep(iac_root, "ca-remediated-app")
    clean_w = _make_azure_workload("ca-remediated-app", is_shadow_ai=False, app_insights_enabled=True)
    promoted = store.reconcile_posture(_make_summary([clean_w]), root_dir=iac_root)
    assert promoted[0].iac_matched is True
    assert promoted[0].validation_status == "APPROVED_AI"
    assert promoted[0].owner == "alice@example.com"
    assert promoted[0].team == "ml-platform"

    # 4. If workload later regresses to shadow, status re-evaluates back to SHADOW_AI while preserving owner/team
    regressed = store.reconcile_posture(_make_summary([shadow_w]), root_dir=iac_root)
    assert regressed[0].validation_status == "SHADOW_AI"
    assert regressed[0].owner == "alice@example.com"
    assert regressed[0].team == "ml-platform"


def test_approve_retire_and_flag_shadow_still_stick_across_reconciles(tmp_path: Path) -> None:
    """Explicit APPROVE / RETIRE / FLAG_SHADOW decisions must remain sticky across reconciles."""
    store = AIRegistryStore(db_path=tmp_path / "registry.sqlite3")
    iac_root = tmp_path / "repo"
    _write_bicep(iac_root, "ca-flagged-app")
    (iac_root / "infra" / "extra.bicep").write_text(
        "resource retiredApp 'Microsoft.App/containerApps@2024-03-01' = {\n"
        "  name: 'ca-retired-app'\n"
        "}\n",
        encoding="utf-8",
    )

    w_approve = _make_azure_workload("ca-approved-shadow", is_shadow_ai=True, app_insights_enabled=False)
    w_retire = _make_azure_workload("ca-retired-app", is_shadow_ai=False, app_insights_enabled=True)
    w_flag = _make_azure_workload("ca-flagged-app", is_shadow_ai=False, app_insights_enabled=True)
    summary = _make_summary([w_approve, w_retire, w_flag])
    store.reconcile_posture(summary, root_dir=iac_root)

    store.apply_triage(
        "ca-approved-shadow",
        RegistryTriageRequest(action="APPROVE", owner="approver@example.com"),
        summary,
        root_dir=iac_root,
    )
    store.apply_triage(
        "ca-retired-app",
        RegistryTriageRequest(action="RETIRE", owner="sre@example.com"),
        summary,
        root_dir=iac_root,
    )
    store.apply_triage(
        "ca-flagged-app",
        RegistryTriageRequest(action="FLAG_SHADOW", owner="sec@example.com"),
        summary,
        root_dir=iac_root,
    )

    after = {r.workload_id: r for r in store.reconcile_posture(summary, root_dir=iac_root)}
    assert after["ca-approved-shadow"].validation_status == "APPROVED_AI"
    assert after["ca-retired-app"].validation_status == "RETIRED"
    assert after["ca-flagged-app"].validation_status == "SHADOW_AI"
