"""Tests for hybrid Declared + Engineered reconciliation fusion and inherited child attribution."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from analyzer.benchmark_engine import build_posture_summary
from engineering_matcher import build_scm_coverage_scope, match_engineered_assets
from models import DiscoveredWorkload
from registry_store import AIRegistryStore


def test_hybrid_fusion_keeps_iac_provenance_and_drift_on_declared_asset(
    tmp_path: Path, sample_config: Any, sample_identity: Any
) -> None:
    w = DiscoveredWorkload(
        id="aoai-prod",
        name="aoai-prod",
        resource_id="/subscriptions/sub-1/resourceGroups/rg-ai/providers/Microsoft.CognitiveServices/accounts/aoai-prod",
        resource_type="Microsoft.CognitiveServices/accounts",
        location="eastus",
        workload_kind="NATIVE_MODEL_SERVICE",
        cloud="azure",
        raw_evidence={"public_network_access": True},
    )
    summary = build_posture_summary(sample_config, sample_identity, [w])
    from registry_store import _extract_asset_id
    aid = _extract_asset_id(w, summary.subscription_id)
    snaps = [
        {
            "snapshot_key": "github:acme:infra",
            "provider": "github",
            "org": "acme",
            "full_name": "acme/infra",
            "default_branch": "main",
            "commit_sha": "abc123def4567890",
            "archived": False,
            "is_protected_branch": True,
            "status": "ok",
            "iac_declarations": [
                {
                    "cloud": "azure",
                    "canonical_resource_type": "Microsoft.CognitiveServices/accounts",
                    "name": "aoai-prod",
                    "resolved": True,
                    "file_path": "infra/openai.tf",
                    "line": 12,
                    "repo_url": "https://github.com/acme/infra",
                    "commit_sha": "abc123def4567890",
                    "owner_hint": "iac-owner@acme.com",
                    "security_posture": {"public_network_access_disabled": True},
                }
            ],
            "compute_iac_declarations": [],
            "deploy_targets": [],
            "ai_sdks": [],
            "mcp_servers": [],
            "external_ai_refs": [],
        }
    ]
    declared = {
        aid: {
            "entry_id": "ent-1",
            "name": "aoai-prod",
            "owner": "platform@acme.com",
            "team": "ai-platform",
            "declared_status": "approved",
        }
    }
    cov = build_scm_coverage_scope({"status": "scanned", "repositories": snaps}, snaps)
    hybrid = match_engineered_assets(
        summary.workloads,
        asset_id_fn=lambda x: _extract_asset_id(x, summary.subscription_id),
        snapshots=snaps,
        declared_by_asset=declared,
        coverage_by_cloud=cov,
    )
    out = hybrid.outcomes_by_asset[aid]
    assert out.reconciliation_state == "MATCHED_DECLARED"
    assert out.iac_matched is True
    assert "infra/openai.tf:12" in out.iac_source
    assert out.explanation["source_refs"]

    store = AIRegistryStore(db_path=tmp_path / "reg.sqlite3")
    recs = store.reconcile_posture(
        summary,
        declared_by_asset=declared,
        match_outcomes=hybrid.outcomes_by_asset,
    )
    assert recs[0].governance_state == "REGISTERED"
    assert recs[0].approval_basis == "client_registry"
    assert recs[0].iac_matched is True


def test_inherited_child_deployment_inherits_parent_attribution() -> None:
    parent = DiscoveredWorkload(
        id="aoai-parent",
        name="aoai-parent",
        resource_id="/subscriptions/sub-1/resourceGroups/rg-ai/providers/Microsoft.CognitiveServices/accounts/aoai-parent",
        resource_type="Microsoft.CognitiveServices/accounts",
        location="eastus",
        workload_kind="NATIVE_MODEL_SERVICE",
        cloud="azure",
    )
    child = DiscoveredWorkload(
        id="aoai-dep",
        name="gpt-4o",
        resource_id="/subscriptions/sub-1/resourceGroups/rg-ai/providers/Microsoft.CognitiveServices/accounts/aoai-parent/deployments/gpt-4o",
        resource_type="Microsoft.CognitiveServices/accounts/deployments",
        location="eastus",
        workload_kind="NATIVE_MODEL_SERVICE",
        cloud="azure",
    )
    snaps = [
        {
            "snapshot_key": "github:acme:infra",
            "provider": "github",
            "org": "acme",
            "full_name": "acme/infra",
            "default_branch": "main",
            "commit_sha": "a" * 40,
            "archived": False,
            "is_protected_branch": True,
            "status": "ok",
            "iac_declarations": [
                {
                    "cloud": "azure",
                    "canonical_resource_type": "Microsoft.CognitiveServices/accounts",
                    "name": "aoai-parent",
                    "resolved": True,
                    "file_path": "infra/openai.tf",
                    "owner_hint": "owner@acme.com",
                }
            ],
            "compute_iac_declarations": [],
            "deploy_targets": [],
            "ai_sdks": [],
            "mcp_servers": [],
            "external_ai_refs": [],
        }
    ]
    cov = build_scm_coverage_scope({"status": "scanned", "repositories": snaps}, snaps)
    res = match_engineered_assets(
        [parent, child],
        asset_id_fn=lambda w: f"azure:sub-1:{w.id}",
        snapshots=snaps,
        coverage_by_cloud=cov,
    )
    child_out = res.outcomes_by_asset["azure:sub-1:aoai-dep"]
    assert child_out.reconciliation_state == "INHERITED_CHILD"
    assert child_out.parent_asset_id == "azure:sub-1:aoai-parent"
    assert child_out.iac_matched is True
    assert child_out.owner_hint == "owner@acme.com"


def test_standing_approval_policy_and_review_by_expiry(
    tmp_path: Path, sample_config: Any, sample_identity: Any
) -> None:
    now = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
    w_dev = DiscoveredWorkload(
        id="dev-agent",
        name="support-dev",
        resource_id="arn:aws:bedrock:us-east-1:123456789012:agent/support-dev",
        resource_type="AWS::Bedrock::Agent",
        location="us-east-1",
        workload_kind="AI_AGENT",
        cloud="aws",
        tags={"owner": "dev@acme.com", "yor_trace": "trace-abc"},
    )
    summary = build_posture_summary(sample_config, sample_identity, [w_dev])
    snaps = [
        {
            "snapshot_key": "github:acme:infra",
            "provider": "github",
            "org": "acme",
            "full_name": "acme/infra",
            "default_branch": "main",
            "commit_sha": "f" * 40,
            "archived": False,
            "is_protected_branch": True,
            "status": "ok",
            "iac_declarations": [
                {
                    "cloud": "aws",
                    "canonical_resource_type": "AWS::Bedrock::Agent",
                    "name": "support-dev",
                    "resolved": True,
                    "file_path": "infra/dev.tf",
                    "tags": {"yor_trace": "trace-abc"},
                    "owner_hint": "dev@acme.com",
                }
            ],
            "compute_iac_declarations": [],
            "deploy_targets": [],
            "ai_sdks": [],
            "mcp_servers": [],
            "external_ai_refs": [],
        }
    ]
    cov = build_scm_coverage_scope({"status": "scanned", "repositories": snaps}, snaps)
    hybrid = match_engineered_assets(
        summary.workloads,
        asset_id_fn=lambda x: f"aws:{summary.subscription_id}:{x.id}",
        snapshots=snaps,
        coverage_by_cloud=cov,
    )

    # Expired policy -> stays PROPOSED_APPROVED
    store1 = AIRegistryStore(db_path=tmp_path / "exp.sqlite3")
    store1.replace_approval_policies([
        {
            "policy_id": "pol-old",
            "name": "Dev Tier-1",
            "max_risk_tier": "low",
            "required_match_tier": 1,
            "owner_required": True,
            "review_by": (now - timedelta(days=1)).isoformat(),
            "enabled": True,
        }
    ])
    recs_exp = store1.reconcile_posture(summary, match_outcomes=hybrid.outcomes_by_asset, reference_now=now)
    assert recs_exp[0].governance_state == "PROPOSED_APPROVED"

    # Active policy -> REGISTERED with approval_basis='policy' and pinned baseline
    store2 = AIRegistryStore(db_path=tmp_path / "ok.sqlite3")
    store2.replace_approval_policies([
        {
            "policy_id": "pol-active",
            "name": "Dev Tier-1",
            "max_risk_tier": "low",
            "required_match_tier": 1,
            "owner_required": True,
            "review_by": (now + timedelta(days=30)).isoformat(),
            "enabled": True,
        }
    ])
    recs_ok = store2.reconcile_posture(summary, match_outcomes=hybrid.outcomes_by_asset, reference_now=now)
    assert recs_ok[0].governance_state == "REGISTERED"
    assert recs_ok[0].approval_basis == "policy"
    assert recs_ok[0].approval_ref == "pol-active"
    assert recs_ok[0].approved_baseline.get("approval_basis") == "policy"
    assert store2.list_audit_events()[0]["event_type"] == "policy_approved"
