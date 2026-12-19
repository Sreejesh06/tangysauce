"""Regression tests for registry ownership triage, cross-cloud identity, tag casing, and IaC discovery."""

from __future__ import annotations

import json
import os
import sqlite3
import sys
from pathlib import Path

import pytest

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

from models import DiscoveredWorkload, IdentityVerification, PostureSummary  # noqa: E402
from registry_store import (  # noqa: E402
    AIRegistryStore,
    _extract_asset_id,
    RegistryTriageRequest,
    _extract_tags_ownership,
    discover_iac_declarations,
)
from workflow_store import WorkflowStore, WorkflowTransitionRequest, _classified  # noqa: E402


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
    """Fresh unowned workload starts in grace; ASSIGN_OWNER registers it and sticks across reconciles."""
    store = AIRegistryStore(db_path=tmp_path / "registry.sqlite3")
    iac_root = tmp_path / "repo"
    iac_root.mkdir()

    # 1. Initial discovery: fresh workload without owner/IaC -> UNREGISTERED_IN_GRACE (PENDING_REVIEW)
    shadow_w = _make_azure_workload("ca-remediated-app", is_shadow_ai=True, app_insights_enabled=False)
    initial = store.reconcile_posture(_make_summary([shadow_w]), root_dir=iac_root)
    assert initial[0].governance_state == "UNREGISTERED_IN_GRACE"
    assert initial[0].validation_status == "PENDING_REVIEW"

    # 2. Triage assigns owner/team -> establishes accountability while remaining PENDING_REVIEW until approved
    assigned = store.apply_triage(
        "ca-remediated-app",
        RegistryTriageRequest(action="ASSIGN_OWNER", owner="alice@example.com", team="ml-platform"),
        _make_summary([shadow_w]),
        root_dir=iac_root,
    )
    assert assigned.owner == "alice@example.com"
    assert assigned.team == "ml-platform"
    assert assigned.owner_source == "triage"
    assert assigned.governance_state == "UNREGISTERED_IN_GRACE"
    assert assigned.validation_status == "PENDING_REVIEW"

    # 3. Workload is later added to IaC -> iac_matched becomes True and moves to PROPOSED_APPROVED
    _write_bicep(iac_root, "ca-remediated-app")
    clean_w = _make_azure_workload("ca-remediated-app", is_shadow_ai=False, app_insights_enabled=True)
    promoted = store.reconcile_posture(_make_summary([clean_w]), root_dir=iac_root)
    assert promoted[0].iac_matched is True
    assert promoted[0].governance_state == "PROPOSED_APPROVED"
    assert promoted[0].validation_status == "PENDING_REVIEW"
    assert promoted[0].owner == "alice@example.com"
    assert promoted[0].team == "ml-platform"

    # 4. Explicit APPROVE promotes to REGISTERED/APPROVED_AI, and subsequent scan with is_shadow_ai=True keeps it sticky
    approved = store.apply_triage(
        "ca-remediated-app",
        RegistryTriageRequest(action="APPROVE", notes="Verified in IaC and assigned owner"),
        _make_summary([clean_w]),
        root_dir=iac_root,
    )
    assert approved.governance_state == "REGISTERED"
    assert approved.validation_status == "APPROVED_AI"

    later = store.reconcile_posture(_make_summary([shadow_w]), root_dir=iac_root)
    assert later[0].governance_state == "REGISTERED"
    assert later[0].validation_status == "APPROVED_AI"
    assert later[0].owner == "alice@example.com"
    assert later[0].team == "ml-platform"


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


def _make_gcp_workload(
    wid: str,
    *,
    project_id: str = "gcp-proj-001",
    is_shadow_ai: bool = False,
    app_insights_enabled: bool = True,
    labels: dict[str, str] | None = None,
) -> DiscoveredWorkload:
    label_map = dict(labels or {})
    return DiscoveredWorkload(
        id=wid,
        name=wid,
        resource_id=f"projects/{project_id}/locations/us-central1/services/{wid}",
        resource_type="run.googleapis.com/Service",
        location="us-central1",
        workload_kind="NON_AGENT_LLM_APP",
        cloud="gcp",
        is_shadow_ai=is_shadow_ai,
        app_insights_enabled=app_insights_enabled,
        tags=label_map,
        raw_evidence={"project_id": project_id, "gcp_resource": {"labels": label_map}},
    )


def test_same_name_azure_and_gcp_workloads_persist_independently(tmp_path: Path) -> None:
    """Azure and GCP workloads sharing the same name/id must both persist with independent status/owner."""
    db_path = tmp_path / "registry.sqlite3"
    store = AIRegistryStore(db_path=db_path)

    az_w = _make_azure_workload("shared-chat-svc", subscription_id="sub-az-1", is_shadow_ai=True)
    gcp_w = _make_gcp_workload("shared-chat-svc", project_id="gcp-proj-1", is_shadow_ai=True)
    summary = _make_summary([az_w, gcp_w], subscription_id="sub-az-1")

    records = store.reconcile_posture(summary, root_dir=tmp_path)
    assert len(records) == 2
    by_asset = {r.asset_id: r for r in records}
    assert "azure:sub-az-1:shared-chat-svc" in by_asset
    assert "gcp:gcp-proj-1:shared-chat-svc" in by_asset
    assert by_asset["azure:sub-az-1:shared-chat-svc"].workload_id != by_asset["gcp:gcp-proj-1:shared-chat-svc"].workload_id

    # Both rows must actually persist in SQLite without overwriting each other
    with sqlite3.connect(db_path) as conn:
        row_count = conn.execute("SELECT COUNT(*) FROM ai_registry").fetchone()[0]
    assert row_count == 2

    az_rec = by_asset["azure:sub-az-1:shared-chat-svc"]
    gcp_rec = by_asset["gcp:gcp-proj-1:shared-chat-svc"]

    store.apply_triage(
        az_rec.workload_id,
        RegistryTriageRequest(action="APPROVE", owner="az-owner@example.com", team="azure-ai"),
        summary,
        root_dir=tmp_path,
    )
    store.apply_triage(
        gcp_rec.workload_id,
        RegistryTriageRequest(action="FLAG_SHADOW", owner="gcp-owner@example.com", team="gcp-ml"),
        summary,
        root_dir=tmp_path,
    )

    # Re-reconcile preserves each cloud's independent status and owner/team
    again = {r.asset_id: r for r in store.reconcile_posture(summary, root_dir=tmp_path)}
    assert again["azure:sub-az-1:shared-chat-svc"].validation_status == "APPROVED_AI"
    assert again["azure:sub-az-1:shared-chat-svc"].owner == "az-owner@example.com"
    assert again["azure:sub-az-1:shared-chat-svc"].team == "azure-ai"
    assert again["gcp:gcp-proj-1:shared-chat-svc"].validation_status == "SHADOW_AI"
    assert again["gcp:gcp-proj-1:shared-chat-svc"].owner == "gcp-owner@example.com"
    assert again["gcp:gcp-proj-1:shared-chat-svc"].team == "gcp-ml"

    # Cloud-qualified and asset_id lookups resolve the right cloud row
    az_fetched = store.get_record("azure:shared-chat-svc")
    gcp_fetched = store.get_record("gcp:shared-chat-svc")
    assert az_fetched is not None and az_fetched.owner == "az-owner@example.com"
    assert gcp_fetched is not None and gcp_fetched.owner == "gcp-owner@example.com"
    assert store.get_record("azure:sub-az-1:shared-chat-svc") is not None
    assert store.get_record("gcp:gcp-proj-1:shared-chat-svc") is not None

    # Ambiguous bare id triage must fail cleanly instead of corrupting the wrong cloud
    with pytest.raises(ValueError):
        store.apply_triage(
            "shared-chat-svc",
            RegistryTriageRequest(action="RETIRE", owner="nobody@example.com"),
            summary,
            root_dir=tmp_path,
        )


def test_non_colliding_lookup_and_legacy_sqlite_migration(tmp_path: Path) -> None:
    """Legacy bare-PK SQLite rows migrate cleanly and non-colliding lookups keep working."""
    db_path = tmp_path / "legacy_registry.sqlite3"
    # Seed a legacy pre-fix SQLite table with a bare workload_id PK
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE ai_registry (
                workload_id TEXT PRIMARY KEY,
                asset_id TEXT NOT NULL,
                name TEXT NOT NULL,
                workload_kind TEXT NOT NULL,
                is_agent INTEGER NOT NULL,
                iac_matched INTEGER NOT NULL,
                iac_source TEXT NOT NULL,
                validation_status TEXT NOT NULL,
                triage_action TEXT NOT NULL,
                owner TEXT,
                team TEXT,
                first_seen_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                sla_hours INTEGER NOT NULL,
                retired_with_active_traffic INTEGER NOT NULL DEFAULT 0,
                notes TEXT NOT NULL DEFAULT '',
                actor TEXT NOT NULL DEFAULT 'system'
            )
            """
        )
        conn.execute(
            """
            INSERT INTO ai_registry VALUES (
                'legacy-app', 'azure:sub-az-1:legacy-app', 'legacy-app', 'NON_AGENT_LLM_APP',
                0, 0, '', 'APPROVED_AI', 'APPROVE', 'legacy-owner@example.com', 'core-ai',
                '2026-12-01T00:00:00+00:00', '2026-12-01T00:00:00+00:00', 72, 0, 'grandfathered', 'admin'
            )
            """
        )
        conn.commit()

    store = AIRegistryStore(db_path=db_path)

    # Non-colliding bare workload_id lookup keeps working after migration
    existing = store.get_record("legacy-app")
    assert existing is not None
    assert existing.workload_id == "legacy-app"
    assert existing.owner == "legacy-owner@example.com"
    assert existing.validation_status == "APPROVED_AI"

    # Reconciling a GCP workload with the same name must not overwrite the migrated Azure row
    az_w = _make_azure_workload("legacy-app", subscription_id="sub-az-1", is_shadow_ai=True)
    gcp_w = _make_gcp_workload("legacy-app", project_id="gcp-proj-1", is_shadow_ai=True)
    unique_w = _make_azure_workload("unique-app", subscription_id="sub-az-1", is_shadow_ai=True)
    summary = _make_summary([az_w, gcp_w, unique_w], subscription_id="sub-az-1")

    records = {r.asset_id: r for r in store.reconcile_posture(summary, root_dir=tmp_path)}
    assert records["azure:sub-az-1:legacy-app"].validation_status == "APPROVED_AI"
    assert records["azure:sub-az-1:legacy-app"].owner == "legacy-owner@example.com"
    assert records["gcp:gcp-proj-1:legacy-app"].governance_state == "UNREGISTERED_IN_GRACE"
    assert records["gcp:gcp-proj-1:legacy-app"].validation_status == "PENDING_REVIEW"
    assert records["gcp:gcp-proj-1:legacy-app"].owner is None

    # Non-colliding workload retains bare workload_id and supports bare get_record / apply_triage
    assert records["azure:sub-az-1:unique-app"].workload_id == "unique-app"
    assert store.get_record("unique-app") is not None
    triaged = store.apply_triage(
        "unique-app",
        RegistryTriageRequest(action="APPROVE", owner="unique@example.com"),
        summary,
        root_dir=tmp_path,
    )
    assert triaged.workload_id == "unique-app"
    assert triaged.validation_status == "APPROVED_AI"


@pytest.mark.parametrize(
    ("owner_key", "team_key"),
    [
        ("Owner", "Team"),
        ("OWNER", "TEAM"),
        ("owner", "team"),
    ],
)
def test_extract_tags_ownership_case_insensitive(
    tmp_path: Path, owner_key: str, team_key: str
) -> None:
    """Owner and team tag keys must match case-insensitively ('Owner', 'OWNER', 'owner')."""
    w = _make_azure_workload(
        f"ca-tagged-{owner_key.lower()}",
        tags={owner_key: "alice@example.com", team_key: "ai-security"},
    )
    owner, team = _extract_tags_ownership(w)
    assert owner == "alice@example.com"
    assert team == "ai-security"

    store = AIRegistryStore(db_path=tmp_path / f"reg-{owner_key}.sqlite3")
    records = store.reconcile_posture(_make_summary([w]), root_dir=tmp_path)
    assert records[0].owner == "alice@example.com"
    assert records[0].team == "ai-security"


def test_discover_iac_declarations_does_not_default_to_product_repo(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With no manifest, explicit root, or CONNECTOR_LOCAL_REPO_PATH, never scan product infra/*.bicep."""
    monkeypatch.delenv("AISPM_IAC_MANIFEST", raising=False)
    monkeypatch.delenv("CONNECTOR_LOCAL_REPO_PATH", raising=False)

    decls = discover_iac_declarations()
    assert "ca-hr-policy-chat" not in decls
    assert decls == {}


def test_discover_iac_declarations_uses_manifest_env_or_explicit_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """IaC discovery honors AISPM_IAC_MANIFEST, CONNECTOR_LOCAL_REPO_PATH, and explicit root_dir."""
    monkeypatch.delenv("AISPM_IAC_MANIFEST", raising=False)
    monkeypatch.delenv("CONNECTOR_LOCAL_REPO_PATH", raising=False)

    env_repo = tmp_path / "env_repo"
    _write_bicep(env_repo, "ca-from-env-repo")
    monkeypatch.setenv("CONNECTOR_LOCAL_REPO_PATH", str(env_repo))
    env_decls = discover_iac_declarations()
    assert "ca-from-env-repo" in env_decls
    assert "ca-hr-policy-chat" not in env_decls

    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps({"ca-from-manifest": {"resource_type": "microsoft.app/containerapps", "source": "ci/manifest.json"}}),
        encoding="utf-8",
    )
    monkeypatch.setenv("AISPM_IAC_MANIFEST", str(manifest))
    manifest_decls = discover_iac_declarations()
    assert list(manifest_decls.keys()) == ["ca-from-manifest"]

    monkeypatch.delenv("AISPM_IAC_MANIFEST", raising=False)
    monkeypatch.delenv("CONNECTOR_LOCAL_REPO_PATH", raising=False)
    explicit_repo = tmp_path / "explicit_repo"
    _write_bicep(explicit_repo, "ca-from-explicit-root")
    explicit_decls = discover_iac_declarations(root_dir=explicit_repo)
    assert "ca-from-explicit-root" in explicit_decls
    assert "ca-hr-policy-chat" not in explicit_decls


def test_reconcile_posture_does_not_match_product_repo_iac_by_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """reconcile_posture without root_dir/env must not match workloads against product repo infra/*.bicep."""
    monkeypatch.delenv("AISPM_IAC_MANIFEST", raising=False)
    monkeypatch.delenv("CONNECTOR_LOCAL_REPO_PATH", raising=False)

    store = AIRegistryStore(db_path=tmp_path / "reg.sqlite3")
    w = _make_azure_workload("ca-hr-policy-chat", is_shadow_ai=False, app_insights_enabled=True)
    records = store.reconcile_posture(_make_summary([w]))
    assert records[0].iac_matched is False
    assert records[0].governance_state == "UNREGISTERED_IN_GRACE"
    assert records[0].validation_status == "PENDING_REVIEW"


def test_workflow_store_classified_and_lifecycle_with_colliding_asset_ids(tmp_path: Path) -> None:
    """WorkflowStore._classified and lifecycle methods must match colliding workloads by asset_id."""
    az_w = _make_azure_workload("shared-agent", subscription_id="sub-az-1", is_shadow_ai=True)
    az_w.raw_evidence["classification"] = {"classification": "confirmed_ai"}

    gcp_w = _make_gcp_workload("shared-agent", project_id="gcp-proj-1", is_shadow_ai=True)
    gcp_w.raw_evidence["classification"] = {"classification": "unknown"}

    unique_w = _make_azure_workload("unique-agent", subscription_id="sub-az-1", is_shadow_ai=True)
    unique_w.raw_evidence["classification"] = {"classification": "confirmed_ai"}

    summary = _make_summary([az_w, gcp_w, unique_w], subscription_id="sub-az-1")

    # _classified must distinguish same-name workloads by asset_id (and still accept bare ids)
    assert _classified(summary, "azure:sub-az-1:shared-agent") is True
    assert _classified(summary, "gcp:gcp-proj-1:shared-agent") is False
    assert _classified(summary, "unique-agent") is True

    reg_store = AIRegistryStore(db_path=tmp_path / "wf_reg.sqlite3")
    wf = WorkflowStore(reg_store)

    # Cold describe by asset_id must reconcile and reflect per-cloud classification state
    gcp_desc = wf.describe(summary, "gcp:gcp-proj-1:shared-agent")
    assert gcp_desc["cloud"] == "gcp"
    assert gcp_desc["state"] == "DISCOVERED"

    az_desc = wf.describe(summary, "azure:sub-az-1:shared-agent")
    assert az_desc["cloud"] == "azure"
    assert az_desc["state"] == "CLASSIFIED"

    # Board separates colliding workloads into their own states without leaking state across clouds
    board = wf.board(summary)
    assert [c["asset_id"] for c in board["cards"]["DISCOVERED"]] == ["gcp:gcp-proj-1:shared-agent"]
    assert set(c["asset_id"] for c in board["cards"]["CLASSIFIED"]) == {
        "azure:sub-az-1:shared-agent",
        "azure:sub-az-1:unique-agent",
    }

    # Transitioning Azure by asset_id leaves GCP untouched
    az_assigned = wf.transition(
        summary,
        "azure:sub-az-1:shared-agent",
        WorkflowTransitionRequest(to_state="OWNER_ASSIGNED", owner="az@example.com", actor="reviewer"),
    )
    assert az_assigned["state"] == "OWNER_ASSIGNED"
    assert wf.describe(summary, "gcp:gcp-proj-1:shared-agent")["state"] == "DISCOVERED"

    # Non-colliding triage addressed by asset_id (as UI sends) logs under the record's workflow timeline
    reg_store.apply_triage(
        "azure:sub-az-1:unique-agent",
        RegistryTriageRequest(action="ASSIGN_OWNER", owner="u@example.com"),
        summary,
    )
    wf.record_triage(summary, "azure:sub-az-1:unique-agent", "ASSIGN_OWNER", "reviewer")
    assert wf.describe(summary, "unique-agent")["state"] == "OWNER_ASSIGNED"
    assert wf.describe(summary, "unique-agent")["events"][-1]["to_state"] == "OWNER_ASSIGNED"


def test_reconcile_carries_over_triage_when_same_cloud_asset_id_changes(tmp_path: Path) -> None:
    """When a workload's asset_id changes within the same cloud, carry over its unique prior row."""
    db_path = tmp_path / "changed_asset_id.sqlite3"
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE ai_registry (
                workload_id TEXT PRIMARY KEY,
                asset_id TEXT NOT NULL,
                name TEXT NOT NULL,
                workload_kind TEXT NOT NULL,
                is_agent INTEGER NOT NULL,
                iac_matched INTEGER NOT NULL,
                iac_source TEXT NOT NULL,
                validation_status TEXT NOT NULL,
                triage_action TEXT NOT NULL,
                owner TEXT,
                team TEXT,
                first_seen_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                sla_hours INTEGER NOT NULL,
                retired_with_active_traffic INTEGER NOT NULL DEFAULT 0,
                notes TEXT NOT NULL DEFAULT '',
                actor TEXT NOT NULL DEFAULT 'system'
            )
            """
        )
        conn.execute(
            """
            INSERT INTO ai_registry VALUES (
                'vertex-bot', 'gcp:123456789:vertex-bot', 'vertex-bot', 'NON_AGENT_LLM_APP',
                0, 0, '', 'APPROVED_AI', 'APPROVE', 'ml-owner@example.com', 'vertex-team',
                '2026-12-01T00:00:00+00:00', '2026-12-01T00:00:00+00:00', 72, 0, 'approved in Q4', 'admin'
            )
            """
        )
        conn.execute(
            """
            INSERT INTO ai_registry VALUES (
                'azure:sub-az-1:other-bot', 'azure:sub-az-1:other-bot', 'other-bot', 'NON_AGENT_LLM_APP',
                0, 0, '', 'APPROVED_AI', 'APPROVE', 'az-only@example.com', 'az-team',
                '2026-12-01T00:00:00+00:00', '2026-12-01T00:00:00+00:00', 72, 0, 'azure approval', 'admin'
            )
            """
        )
        conn.commit()

    # Construction migrates legacy PK 'vertex-bot' -> 'gcp:123456789:vertex-bot' (main keyed
    # Vertex by the project number in its resource name).
    store = AIRegistryStore(db_path=db_path)

    # Next reconcile derives the real GCP project_id ('gcp:proj-real:vertex-bot')
    gcp_moved = _make_gcp_workload("vertex-bot", project_id="proj-real", is_shadow_ai=True)
    gcp_moved.resource_id = "projects/123456789/locations/us-central1/endpoints/vertex-bot"
    # Cross-cloud same-name workload must NOT inherit Azure's approval
    gcp_cross = _make_gcp_workload("other-bot", project_id="proj-real", is_shadow_ai=True)
    summary = _make_summary([gcp_moved, gcp_cross], subscription_id="sub-az-1")

    records = {r.asset_id: r for r in store.reconcile_posture(summary, root_dir=tmp_path)}
    moved = records["gcp:proj-real:vertex-bot"]
    assert moved.workload_id == "vertex-bot"
    assert moved.validation_status == "APPROVED_AI"
    assert moved.triage_action == "APPROVE"
    assert moved.owner == "ml-owner@example.com"
    assert moved.team == "vertex-team"
    assert moved.notes == "approved in Q4"

    cross = records["gcp:proj-real:other-bot"]
    assert cross.governance_state == "UNREGISTERED_IN_GRACE"
    assert cross.validation_status == "PENDING_REVIEW"
    assert cross.owner is None

    # Old 'gcp:123456789:vertex-bot' row must be migrated in-place (not orphaned)
    with sqlite3.connect(db_path) as conn:
        pks = {r[0] for r in conn.execute("SELECT workload_id FROM ai_registry").fetchall()}
    assert "gcp:123456789:vertex-bot" not in pks
    assert "gcp:proj-real:vertex-bot" in pks
    assert "azure:sub-az-1:other-bot" in pks
    assert "gcp:proj-real:other-bot" in pks


def test_discover_iac_declarations_uses_config_local_repo_path_with_tilde_and_dotenv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """discover_iac_declarations must use config.get_local_repo_path() (expanduser + load_env)."""
    monkeypatch.delenv("AISPM_IAC_MANIFEST", raising=False)
    monkeypatch.delenv("CONNECTOR_LOCAL_REPO_PATH", raising=False)

    fake_home = tmp_path / "fake_home"
    repo = fake_home / "my-iac-repo"
    _write_bicep(repo, "ca-tilde-repo")
    monkeypatch.setenv("HOME", str(fake_home))

    # 1. Tilde path in CONNECTOR_LOCAL_REPO_PATH must expand via Path.expanduser()
    monkeypatch.setenv("CONNECTOR_LOCAL_REPO_PATH", "~/my-iac-repo")
    decls_tilde = discover_iac_declarations()
    assert "ca-tilde-repo" in decls_tilde

    # 2. Value defined only in .env (AISPM_ENV_FILE) must be loaded via config.load_env()
    monkeypatch.delenv("CONNECTOR_LOCAL_REPO_PATH", raising=False)
    env_file = tmp_path / ".custom.env"
    env_file.write_text("CONNECTOR_LOCAL_REPO_PATH=~/my-iac-repo\n", encoding="utf-8")
    monkeypatch.setenv("AISPM_ENV_FILE", str(env_file))
    try:
        decls_dotenv = discover_iac_declarations()
        assert "ca-tilde-repo" in decls_dotenv
    finally:
        os.environ.pop("CONNECTOR_LOCAL_REPO_PATH", None)


def test_registry_asset_id_matches_normalizer_adapter_tenant() -> None:
    """The registry key and the passport/asset key must agree, or the UI splits one workload into two cards."""
    from cloud_adapters import adapter_for

    vertex = _make_gcp_workload("gcp-chat", project_id="my-proj")
    vertex.resource_id = "projects/123456789/locations/us-central1/endpoints/gcp-chat"
    aws = DiscoveredWorkload(
        id="aws-bot",
        name="aws-bot",
        resource_id="arn:aws:lambda:us-east-1:111122223333:function:aws-bot",
        resource_type="AWS::Lambda::Function",
        location="us-east-1",
        workload_kind="NON_AGENT_LLM_APP",
        cloud="aws",
        raw_evidence={"account_id": "111122223333", "project_id": "payments"},
    )
    azure = _make_azure_workload("az-bot", subscription_id="sub-az-9")
    summary = _make_summary([vertex, aws, azure], subscription_id="sub-test-001")
    for w in (vertex, aws, azure):
        adapter = adapter_for(w.cloud)
        raw = w.raw_evidence or {}
        tenant, _ = adapter.tenant_and_scope(w, raw, adapter.resource_meta(raw), summary)
        assert _extract_asset_id(w, summary.subscription_id) == f"{w.cloud}:{tenant}:{w.id}"


def test_reconcile_does_not_move_approval_from_an_unscanned_project(tmp_path: Path) -> None:
    """A same-name workload in another project must not inherit an approval when that project is missing from a scan."""
    store = AIRegistryStore(db_path=tmp_path / "unscanned.sqlite3")
    in_b = _make_gcp_workload("gcp-chat", project_id="proj-b", is_shadow_ai=True)
    store.reconcile_posture(_make_summary([in_b]), root_dir=tmp_path)
    store.apply_triage(
        "gcp:proj-b:gcp-chat",
        RegistryTriageRequest(action="APPROVE", owner="b-owner@example.com", team="b-team", actor="admin"),
        _make_summary([in_b]),
    )

    # Project B is denied this run; project A has a new endpoint with the same name.
    in_a = _make_gcp_workload("gcp-chat", project_id="proj-a", is_shadow_ai=True)
    records = {r.asset_id: r for r in store.reconcile_posture(_make_summary([in_a]), root_dir=tmp_path)}

    new_a = records["gcp:proj-a:gcp-chat"]
    assert new_a.governance_state == "UNREGISTERED_IN_GRACE"
    assert new_a.validation_status == "PENDING_REVIEW"
    assert new_a.owner in (None, "")
    b = store.get_record("gcp:proj-b:gcp-chat")
    assert b is not None
    assert b.validation_status == "APPROVED_AI"
    assert b.owner == "b-owner@example.com"


def test_workflow_history_survives_a_later_cross_cloud_id_collision(tmp_path: Path) -> None:
    """Events logged while an id was unique must still show once another cloud reuses that bare id."""
    az_w = _make_azure_workload("helper-bot", subscription_id="sub-az-1", is_shadow_ai=True)
    reg_store = AIRegistryStore(db_path=tmp_path / "wf_history.sqlite3")
    wf = WorkflowStore(reg_store)
    only_azure = _make_summary([az_w], subscription_id="sub-az-1")
    wf.transition(
        only_azure,
        "helper-bot",
        WorkflowTransitionRequest(to_state="OWNER_ASSIGNED", owner="az@example.com", actor="reviewer"),
    )

    gcp_w = _make_gcp_workload("helper-bot", project_id="gcp-proj-1", is_shadow_ai=True)
    both = _make_summary([az_w, gcp_w], subscription_id="sub-az-1")
    reg_store.reconcile_posture(both, root_dir=tmp_path)

    az_desc = wf.describe(both, "azure:sub-az-1:helper-bot")
    assert [e["to_state"] for e in az_desc["events"]] == ["OWNER_ASSIGNED"]
    assert wf.describe(both, "gcp:gcp-proj-1:helper-bot")["events"] == []


def test_reconcile_does_not_split_one_legacy_row_between_two_workloads(tmp_path: Path) -> None:
    """If two scanned workloads map to the same earlier key, neither inherits that row's approval."""
    store = AIRegistryStore(db_path=tmp_path / "shared_legacy.sqlite3")
    old = DiscoveredWorkload(
        id="x", name="x", resource_id="arn:aws:lambda:us-east-1:111122223333:function:x",
        resource_type="AWS::Lambda::Function", location="us-east-1", workload_kind="NON_AGENT_LLM_APP",
        cloud="aws", is_shadow_ai=True, raw_evidence={"account_id": "111122223333"},
    )
    store.reconcile_posture(_make_summary([old]), root_dir=tmp_path)
    store.apply_triage(
        "aws:111122223333:x",
        RegistryTriageRequest(action="APPROVE", owner="o@example.com", actor="admin"),
        _make_summary([old]),
    )

    def _with_project(project: str) -> DiscoveredWorkload:
        w = old.model_copy(deep=True)
        w.raw_evidence = {"account_id": "111122223333", "project_id": project}
        return w

    records = store.reconcile_posture(_make_summary([_with_project("p1"), _with_project("p2")]), root_dir=tmp_path)
    by_asset = {r.asset_id: r for r in records}
    assert by_asset["aws:p1:x"].governance_state == "UNREGISTERED_IN_GRACE"
    assert by_asset["aws:p1:x"].validation_status == "PENDING_REVIEW"
    assert by_asset["aws:p2:x"].governance_state == "UNREGISTERED_IN_GRACE"
    assert by_asset["aws:p2:x"].validation_status == "PENDING_REVIEW"
