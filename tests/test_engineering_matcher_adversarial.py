"""Adversarial and invariant tests for hybrid AI Registry reconciliation (all 12 scenarios)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from analyzer.benchmark_engine import build_posture_summary
from engineering_matcher import build_scm_coverage_scope, match_engineered_assets
from models import DiscoveredWorkload
from registry_store import AIRegistryStore, RegistryTriageRequest, SoDViolationError


def _w(
    wid: str,
    name: str,
    *,
    cloud: str = "aws",
    resource_type: str = "AWS::Bedrock::Agent",
    location: str = "us-east-1",
    resource_id: str | None = None,
    tags: dict[str, str] | None = None,
    models: list[str] | None = None,
    providers: list[str] | None = None,
    is_shadow_ai: bool = False,
    raw_evidence: dict[str, Any] | None = None,
    is_agent: bool = True,
) -> DiscoveredWorkload:
    if resource_id is None:
        if cloud == "aws":
            resource_id = f"arn:aws:bedrock:{location}:111111111111:agent/{name}"
        elif cloud == "azure":
            resource_id = f"/subscriptions/sub-1/resourceGroups/rg-1/providers/Microsoft.CognitiveServices/accounts/{name}"
        else:
            resource_id = f"projects/proj-1/locations/{location}/endpoints/{name}"
    return DiscoveredWorkload(
        id=wid,
        name=name,
        resource_id=resource_id,
        resource_type=resource_type,
        location=location,
        workload_kind="AI_AGENT" if is_agent else "NON_AGENT_LLM_APP",
        cloud=cloud,
        is_agent=is_agent,
        is_shadow_ai=is_shadow_ai,
        models=models or ["claude-3-5-sonnet"],
        providers=providers or [f"{cloud}.ai"],
        tags=tags or {},
        raw_evidence=raw_evidence or {},
    )


def _snap(
    full_name: str,
    *,
    iac: list[dict[str, Any]] | None = None,
    archived: bool = False,
    is_protected_branch: bool = True,
    stale: bool = False,
    truncated: bool = False,
    ai_sdks: list[str] | None = None,
    mcp_servers: list[dict[str, Any]] | None = None,
    external_ai_refs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "snapshot_key": f"github:acme:{full_name}".lower(),
        "provider": "github",
        "org": "acme",
        "full_name": full_name,
        "default_branch": "main" if is_protected_branch else "feat/unmerged",
        "commit_sha": "a" * 40,
        "archived": archived,
        "is_protected_branch": is_protected_branch,
        "stale": stale,
        "truncated": truncated,
        "status": "ok",
        "iac_declarations": iac or [],
        "compute_iac_declarations": [],
        "ai_sdks": ai_sdks or [],
        "mcp_servers": mcp_servers or [],
        "external_ai_refs": external_ai_refs or [],
        "deploy_targets": [],
    }


def _aid(w: DiscoveredWorkload) -> str:
    return f"{w.cloud}:acct:{w.id}"


# 1. Unconnected / partial SCM -> UNATTRIBUTED_COVERAGE_GAP (0 false shadows), except positive shadow
def test_unconnected_or_partial_scm_guards_against_false_shadows(tmp_path: Path, sample_config: Any, sample_identity: Any) -> None:
    clean = _w("w1", "legit-agent")
    stealth = _w("w2", "stealth-agent", is_shadow_ai=True)
    cov = build_scm_coverage_scope({"status": "not_configured"}, [])
    res = match_engineered_assets([clean, stealth], asset_id_fn=_aid, snapshots=[], coverage_by_cloud=cov)
    assert res.outcomes_by_asset[_aid(clean)].reconciliation_state == "UNATTRIBUTED_COVERAGE_GAP"
    assert res.outcomes_by_asset[_aid(stealth)].reconciliation_state == "UNMATCHED_SHADOW"

    store = AIRegistryStore(db_path=tmp_path / "reg.sqlite3", sla_hours=1)
    summary = build_posture_summary(sample_config, sample_identity, [clean, stealth])
    aid_map = {f"aws:{summary.subscription_id}:{w.id}": res.outcomes_by_asset[_aid(w)] for w in [clean, stealth]}
    later = datetime.now(timezone.utc) + timedelta(hours=200)
    recs = store.reconcile_posture(summary, match_outcomes=aid_map, reference_now=later)
    by_name = {r.name: r for r in recs}
    assert by_name["legit-agent"].governance_state == "UNREGISTERED_IN_GRACE"
    assert by_name["legit-agent"].grace_reason == "SCM_COVERAGE_GAP"
    assert by_name["legit-agent"].is_sla_overdue is False
    assert by_name["stealth-agent"].governance_state == "SHADOW"


# 2. Partial scan retention verified directly with stale snapshot provenance
def test_partial_scan_marks_coverage_partial_and_preserves_match() -> None:
    w = _w("w1", "billing-bot")
    snaps = [
        _snap(
            "acme/billing",
            stale=True,
            iac=[{
                "cloud": "aws",
                "canonical_resource_type": "AWS::Bedrock::Agent",
                "name": "billing-bot",
                "resolved": True,
                "file_path": "infra/billing.tf",
                "line": 10,
                "stale": True,
            }],
        )
    ]
    cov = build_scm_coverage_scope({"status": "partial", "repositories": snaps}, snaps)
    assert cov["aws"].coverage_level == "PARTIAL"
    res = match_engineered_assets([w], asset_id_fn=_aid, snapshots=snaps, coverage_by_cloud=cov)
    out = res.outcomes_by_asset[_aid(w)]
    assert out.reconciliation_state == "MATCHED_ENGINEERED_STRUCTURAL"
    assert out.explanation["source_refs"][0]["stale"] is True


# 3. Cross-account / cross-region bypass disqualified
def test_cross_account_and_cross_region_mismatch_disqualified() -> None:
    prod_w = _w("w-prod", "rag-bot", location="us-west-2", resource_id="arn:aws:bedrock:us-west-2:999999999999:agent/rag-bot")
    snaps = [
        _snap("acme/dev-infra", iac=[{
            "cloud": "aws",
            "canonical_resource_type": "AWS::Bedrock::Agent",
            "name": "rag-bot",
            "resolved": True,
            "region_or_location": "us-east-1",
            "account_or_project_hint": "111111111111",
            "file_path": "dev/main.tf",
        }])
    ]
    cov = build_scm_coverage_scope({"status": "scanned", "repositories": snaps}, snaps)
    res = match_engineered_assets([prod_w], asset_id_fn=_aid, snapshots=snaps, coverage_by_cloud=cov)
    out = res.outcomes_by_asset[_aid(prod_w)]
    assert out.reconciliation_state == "UNMATCHED_SHADOW"
    assert any("region_mismatch" in d for d in out.explanation["disqualifiers"])


# 4. Untrusted Git origin (archived / non-protected branch) capped at Tier 3
def test_untrusted_git_origin_never_proposes_approved() -> None:
    w = _w("w1", "shadow-bot")
    snaps = [
        _snap("acme/old-fork", archived=True, iac=[{
            "cloud": "aws",
            "canonical_resource_type": "AWS::Bedrock::Agent",
            "name": "shadow-bot",
            "resolved": True,
            "file_path": "infra.tf",
        }])
    ]
    cov = build_scm_coverage_scope({"status": "scanned", "repositories": snaps}, snaps)
    res = match_engineered_assets([w], asset_id_fn=_aid, snapshots=snaps, coverage_by_cloud=cov)
    out = res.outcomes_by_asset[_aid(w)]
    assert out.reconciliation_state == "UNMATCHED_SHADOW"
    assert out.match_tier == 3
    assert "unreviewed_code_origin" in out.explanation["matched_signals"]


# 5. SDK mention emits CONSUMED_BY edge only — never proposes infrastructure approved
def test_sdk_mention_emits_consumer_edge_only() -> None:
    w = _w("w1", "prod-openai", cloud="azure", resource_type="Microsoft.CognitiveServices/accounts", models=["gpt-4o"], providers=["azure.ai.openai"])
    snaps = [_snap("acme/webapp", ai_sdks=["openai"])]
    cov = build_scm_coverage_scope({"status": "scanned", "repositories": snaps}, snaps)
    res = match_engineered_assets([w], asset_id_fn=_aid, snapshots=snaps, coverage_by_cloud=cov)
    out = res.outcomes_by_asset[_aid(w)]
    assert out.reconciliation_state == "UNMATCHED_SHADOW"
    assert out.iac_matched is False
    assert out.consumer_refs and out.consumer_refs[0]["relation"] == "CONSUMED_BY"


# 6. No silent auto-approval from Terraform+owner OR bare owner tag
def test_terraform_match_with_owner_lands_in_proposed_approved_not_registered(
    tmp_path: Path, sample_config: Any, sample_identity: Any
) -> None:
    w_iac = _w("w-iac", "support-bot", tags={"owner": "alice@example.com"})
    w_tag = _w("w-tag", "clickops-bot", tags={"owner": "bob@example.com"})
    snaps = [
        _snap("acme/infra", iac=[{
            "cloud": "aws",
            "canonical_resource_type": "AWS::Bedrock::Agent",
            "name": "support-bot",
            "resolved": True,
            "file_path": "infra/support.tf",
            "owner_hint": "alice@example.com",
        }])
    ]
    summary = build_posture_summary(sample_config, sample_identity, [w_iac, w_tag])
    cov = build_scm_coverage_scope({"status": "scanned", "repositories": snaps}, snaps)
    hybrid = match_engineered_assets(
        summary.workloads,
        asset_id_fn=lambda x: f"aws:{summary.subscription_id}:{x.id}",
        snapshots=snaps,
        coverage_by_cloud=cov,
    )
    store = AIRegistryStore(db_path=tmp_path / "reg.sqlite3")
    recs = store.reconcile_posture(summary, match_outcomes=hybrid.outcomes_by_asset)
    by_name = {r.name: r for r in recs}
    assert by_name["support-bot"].governance_state == "PROPOSED_APPROVED"
    assert by_name["support-bot"].validation_status == "PENDING_REVIEW"
    assert by_name["clickops-bot"].governance_state != "REGISTERED"


# 7. Human decision immutability & no auto-rehabilitation of REJECTED assets
def test_rejected_asset_stays_rejected_when_terraform_added_later(
    tmp_path: Path, sample_config: Any, sample_identity: Any
) -> None:
    w = _w("w1", "rogue-bot")
    summary = build_posture_summary(sample_config, sample_identity, [w])
    store = AIRegistryStore(db_path=tmp_path / "reg.sqlite3")
    store.reconcile_posture(summary)
    store.apply_triage(
        "w1",
        RegistryTriageRequest(action="REJECT", actor="ciso@example.com", notes="Unapproved vendor"),
        summary,
    )
    snaps = [_snap("acme/infra", iac=[{
        "cloud": "aws",
        "canonical_resource_type": "AWS::Bedrock::Agent",
        "name": "rogue-bot",
        "resolved": True,
        "file_path": "infra/rogue.tf",
    }])]
    cov = build_scm_coverage_scope({"status": "scanned", "repositories": snaps}, snaps)
    hybrid = match_engineered_assets(
        summary.workloads,
        asset_id_fn=lambda x: f"aws:{summary.subscription_id}:{x.id}",
        snapshots=snaps,
        coverage_by_cloud=cov,
    )
    recs = store.reconcile_posture(summary, match_outcomes=hybrid.outcomes_by_asset)
    assert recs[0].governance_state == "REJECTED"
    assert recs[0].integrity_drift_state == "POLICY_VIOLATION_ACTIVE"


# 8. IaC deletion zombie: approved asset removed from TF HEAD while live
def test_approved_asset_removed_from_iac_sets_iac_link_broken(
    tmp_path: Path, sample_config: Any, sample_identity: Any
) -> None:
    w = _w("w1", "core-agent", tags={"owner": "alice@example.com"})
    summary = build_posture_summary(sample_config, sample_identity, [w])
    store = AIRegistryStore(db_path=tmp_path / "reg.sqlite3")
    aid = f"aws:{summary.subscription_id}:w1"
    snaps = [_snap("acme/infra", iac=[{
        "cloud": "aws",
        "canonical_resource_type": "AWS::Bedrock::Agent",
        "name": "core-agent",
        "resolved": True,
        "file_path": "infra/core.tf",
    }])]
    cov = build_scm_coverage_scope({"status": "scanned", "repositories": snaps}, snaps)
    h1 = match_engineered_assets(summary.workloads, asset_id_fn=lambda x: f"aws:{summary.subscription_id}:{x.id}", snapshots=snaps, coverage_by_cloud=cov)
    store.reconcile_posture(summary, match_outcomes=h1.outcomes_by_asset)
    store.apply_triage("w1", RegistryTriageRequest(action="APPROVE", owner="alice@example.com", actor="bob@example.com"), summary)

    # Next scan: Terraform block deleted, SCM scan is COMPLETE!
    empty_snaps = [_snap("acme/infra", iac=[])]
    h2 = match_engineered_assets(summary.workloads, asset_id_fn=lambda x: f"aws:{summary.subscription_id}:{x.id}", snapshots=empty_snaps, coverage_by_cloud=cov)
    recs = store.reconcile_posture(summary, match_outcomes=h2.outcomes_by_asset)
    assert recs[0].governance_state == "REGISTERED"
    assert recs[0].integrity_drift_state == "IAC_LINK_BROKEN"
    assert recs[0].change_pending_flag is True


# 9. Post-approval baseline drift & MCP manifest rug pull
def test_baseline_drift_and_mcp_rug_pull_trigger_substantial_modification(
    tmp_path: Path, sample_config: Any, sample_identity: Any
) -> None:
    w1 = _w("w1", "mcp-agent", raw_evidence={"public_network_access": False, "mcp_manifest_sha256": "1" * 64})
    summary1 = build_posture_summary(sample_config, sample_identity, [w1])
    store = AIRegistryStore(db_path=tmp_path / "reg.sqlite3")
    store.reconcile_posture(summary1)
    store.apply_triage("w1", RegistryTriageRequest(action="APPROVE", owner="alice@example.com", actor="bob@example.com"), summary1)

    w2 = _w("w1", "mcp-agent", raw_evidence={"public_network_access": True, "mcp_manifest_sha256": "2" * 64})
    summary2 = build_posture_summary(sample_config, sample_identity, [w2])
    aid = f"aws:{summary2.subscription_id}:w1"
    h2 = match_engineered_assets(summary2.workloads, asset_id_fn=lambda x: f"aws:{summary2.subscription_id}:{x.id}", snapshots=[])
    recs = store.reconcile_posture(summary2, match_outcomes=h2.outcomes_by_asset)
    assert recs[0].governance_state == "REGISTERED"
    assert recs[0].integrity_drift_state == "SUBSTANTIAL_MODIFICATION"
    assert recs[0].change_pending_flag is True
    assert "public_network_access_opened" in recs[0].change_pending_reasons
    assert "mcp_manifest_hash_changed" in recs[0].change_pending_reasons


# 10. Ambiguity conflict: 2 repos declare identical resource with no Tier-1 tie-breaker
def test_duplicate_equal_tier_conflict_is_not_auto_resolved() -> None:
    w = _w("w1", "shared-bot")
    snaps = [
        _snap("acme/repo-a", iac=[{"cloud": "aws", "canonical_resource_type": "AWS::Bedrock::Agent", "name": "shared-bot", "resolved": True, "file_path": "a.tf"}]),
        _snap("acme/repo-b", iac=[{"cloud": "aws", "canonical_resource_type": "AWS::Bedrock::Agent", "name": "shared-bot", "resolved": True, "file_path": "b.tf"}]),
    ]
    cov = build_scm_coverage_scope({"status": "scanned", "repositories": snaps}, snaps)
    res = match_engineered_assets([w], asset_id_fn=_aid, snapshots=snaps, coverage_by_cloud=cov)
    out = res.outcomes_by_asset[_aid(w)]
    assert out.duplicate_conflict is True
    assert out.reconciliation_state == "UNATTRIBUTED_COVERAGE_GAP"
    assert out.explanation["reconciliation_state"] == "DUPLICATE_CONFLICT"
    assert len(res.duplicate_conflicts) == 1


# 11. Inverse shadow & provider-managed foundation model default
def test_inverse_shadow_and_provider_default_classification() -> None:
    fm = _w("w-fm", "claude-3-sonnet", resource_type="AWS::Bedrock::FoundationModel", resource_id="arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-3-sonnet")
    snaps = [
        _snap("acme/ext-app", external_ai_refs=[{"kind": "secret_name", "provider": "openai", "identifier": "OPENAI_API_KEY", "path": ""}])
    ]
    res = match_engineered_assets([fm], asset_id_fn=_aid, snapshots=snaps)
    assert res.outcomes_by_asset[_aid(fm)].reconciliation_state == "PROVIDER_MANAGED_IMPLICIT"
    assert len(res.external_saas_code_only) == 1
    assert res.external_saas_code_only[0]["repo"] == "acme/ext-app"


# 12. Enforced SoD vs Advisory mode
def test_sod_advisory_warns_and_enforced_blocks_self_and_bot_approval(
    tmp_path: Path, sample_config: Any, sample_identity: Any
) -> None:
    w = _w("w1", "sod-agent")
    summary = build_posture_summary(sample_config, sample_identity, [w])
    store = AIRegistryStore(db_path=tmp_path / "reg.sqlite3")
    store.reconcile_posture(summary)

    # Advisory mode: self-approval allowed with sod_warning=True in audit
    rec = store.apply_triage("w1", RegistryTriageRequest(action="APPROVE", owner="alice@example.com", actor="alice@example.com"), summary)
    assert rec.governance_state == "REGISTERED"
    audits = store.list_audit_events(asset_id=rec.asset_id)
    assert audits[0]["detail"]["sod_warning"] is True

    # Enforced mode: self-approval and bot approver blocked
    store.set_enforcement_mode("enforced")
    with pytest.raises(SoDViolationError):
        store.apply_triage("w1", RegistryTriageRequest(action="APPROVE", owner="alice@example.com", actor="alice@example.com"), summary)
    with pytest.raises(SoDViolationError):
        store.apply_triage("w1", RegistryTriageRequest(action="APPROVE", owner="alice@example.com", actor="github-actions[bot]"), summary)
    # Different human approver succeeds
    ok = store.apply_triage("w1", RegistryTriageRequest(action="APPROVE", owner="alice@example.com", actor="bob@example.com"), summary)
    assert ok.governance_state == "REGISTERED"
