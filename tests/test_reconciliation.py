"""Unit tests for registry reconciliation, matching tiers, drift detection, absence tracking, and scan scope."""

from __future__ import annotations

import difflib
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

from models import (  # noqa: E402
    AWSPosture,
    DiscoveredWorkload,
    GCPPosture,
    IdentityVerification,
    PostureSummary,
)
from reconciliation import (  # noqa: E402
    absence_update,
    build_scan_scope,
    normalize_name,
    reconcile,
)

T0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)


def _make_scope(
    *,
    clouds: list[str] | None = None,
    azure_subs: list[str] | None = None,
    aws_accounts: list[str] | None = None,
    aws_regions: list[str] | None = None,
    gcp_projects: list[str] | None = None,
    gcp_project_numbers: dict[str, str] | None = None,
    errored_clouds: list[str] | None = None,
    scanned_at: str = "",
) -> dict[str, Any]:
    gcp_block: dict[str, Any] = {"project_ids": list(gcp_projects if gcp_projects is not None else ["proj-1"])}
    if gcp_project_numbers:
        gcp_block["project_numbers"] = dict(gcp_project_numbers)
    return {
        "clouds": list(clouds if clouds is not None else ["azure", "aws", "gcp"]),
        "azure": {"subscription_ids": list(azure_subs if azure_subs is not None else ["sub-1"])},
        "aws": {
            "account_ids": list(aws_accounts if aws_accounts is not None else ["111122223333"]),
            "regions": list(aws_regions if aws_regions is not None else ["us-east-1"]),
        },
        "gcp": gcp_block,
        "errored_clouds": list(errored_clouds or []),
        "scanned_at": scanned_at or T0.isoformat(),
    }


def _make_record(
    asset_id: str,
    *,
    name: str = "billing-bot",
    cloud: str = "azure",
    account_ref: str = "sub-1",
    resource_id: str = "",
    resource_type: str = "Microsoft.CognitiveServices/accounts",
    region: str = "eastus",
    owner: str = "alice@acme.com",
    models: list[str] | None = None,
    has_active_traffic: bool = False,
    governance_state: str = "REGISTERED",
) -> dict[str, Any]:
    rid = resource_id or f"/subscriptions/{account_ref}/resourceGroups/rg/providers/{resource_type}/{name}"
    return {
        "asset_id": asset_id,
        "name": name,
        "cloud": cloud,
        "account_ref": account_ref,
        "resource_id": rid,
        "resource_type": resource_type,
        "region": region,
        "owner": owner,
        "models": list(models if models is not None else ["gpt-4o"]),
        "has_active_traffic": has_active_traffic,
        "governance_state": governance_state,
    }


def _make_entry(
    entry_id: str,
    *,
    name: str = "billing-bot",
    cloud: str = "azure",
    account_ref: str = "sub-1",
    resource_id: str = "",
    resource_type: str = "",
    region: str = "eastus",
    owner: str = "alice@acme.com",
    declared_status: str = "approved",
    model: str = "gpt-4o",
    platform: str = "",
) -> dict[str, Any]:
    return {
        "entry_id": entry_id,
        "name": name,
        "cloud": cloud,
        "account_ref": account_ref,
        "resource_id": resource_id,
        "resource_type": resource_type,
        "region": region,
        "owner": owner,
        "declared_status": declared_status,
        "model": model,
        "platform": platform,
    }


def _item_by_entry(result: dict[str, Any], entry_id: str) -> dict[str, Any]:
    found = [i for i in result["items"] if i["kind"] == "entry" and i["entry_id"] == entry_id]
    assert len(found) == 1
    return found[0]


def _item_by_record(result: dict[str, Any], asset_id: str) -> dict[str, Any]:
    found = [i for i in result["items"] if i["kind"] == "record" and i["asset_id"] == asset_id]
    assert len(found) == 1
    return found[0]


def _make_summary(
    workloads: list[DiscoveredWorkload],
    *,
    subscription_id: str = "sub-gov-001",
    scanned_at: datetime = T0,
    aws_posture: AWSPosture | None = None,
    gcp_posture: GCPPosture | None = None,
    collector_errors: list[dict[str, str]] | None = None,
) -> PostureSummary:
    identity = IdentityVerification(
        client_id="client-gov",
        principal_object_id="obj-gov",
        subscription_id=subscription_id,
        assigned_roles=[],
        actions=["*/read"],
        data_actions=[],
        is_least_privilege_reader=True,
        control_vs_data_plane_note="Reader only",
    )
    kwargs: dict[str, Any] = {
        "scanned_at": scanned_at.isoformat(),
        "subscription_id": subscription_id,
        "resource_group": "rg-gov",
        "location": "eastus",
        "identity": identity,
        "org_risk_score": 15,
        "total_workloads": len(workloads),
        "native_count": 0,
        "shadow_count": sum(1 for w in workloads if w.is_shadow_ai),
        "agent_count": sum(1 for w in workloads if w.is_agent),
        "multi_agent_count": 0,
        "safe_count": sum(1 for w in workloads if not w.is_shadow_ai),
        "risky_count": sum(1 for w in workloads if w.is_shadow_ai),
        "total_tokens_24h": 0,
        "external_egress_bytes_24h": 0,
        "workloads": workloads,
    }
    if aws_posture is not None:
        kwargs["aws_posture"] = aws_posture
    if gcp_posture is not None:
        kwargs["gcp_posture"] = gcp_posture
    if collector_errors is not None:
        kwargs["collector_errors"] = collector_errors
    return PostureSummary(**kwargs)


# ---------------------------------------------------------------------------
# 1. Name normalization
# ---------------------------------------------------------------------------


def test_normalize_name_collapses_separators_and_keeps_env_tokens() -> None:
    assert normalize_name("HR-Policy_Chat") == normalize_name("hr policy chat")
    assert normalize_name("  Billing.Agent--01 ") == "billing agent 01"
    assert normalize_name("billing-bot-prod") != normalize_name("billing-bot-dev")
    assert normalize_name("") == ""


# ---------------------------------------------------------------------------
# 2. All 10 reconciliation statuses & matching tiers 1-4
# ---------------------------------------------------------------------------


def test_status_matched_tier1_exact_resource_id() -> None:
    rid = "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/billing-bot"
    rec = _make_record("azure:sub-1:billing-bot", resource_id=rid)
    entry = _make_entry("e1", resource_id=rid.upper() + "/")

    res = reconcile(
        [entry],
        [rec],
        scope=_make_scope(),
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    assert res["matches"] == {"e1": {"asset_id": "azure:sub-1:billing-bot", "tier": 1}}
    assert res["summary"]["MATCHED"] == 1
    assert _item_by_entry(res, "e1")["reconciliation_status"] == "MATCHED"
    assert _item_by_entry(res, "e1")["match_tier"] == 1
    assert _item_by_record(res, "azure:sub-1:billing-bot")["reconciliation_status"] == "MATCHED"


def test_tier1_gcp_project_id_to_project_number_mapping() -> None:
    rec = _make_record(
        "gcp:my-gcp-proj:ep-1",
        name="vertex-endpoint",
        cloud="gcp",
        account_ref="my-gcp-proj",
        resource_id="projects/987654321/locations/us-central1/endpoints/42",
        resource_type="aiplatform.googleapis.com/Endpoint",
        region="us-central1",
    )
    entry = _make_entry(
        "e-gcp",
        name="vertex-endpoint",
        cloud="gcp",
        account_ref="my-gcp-proj",
        resource_id="projects/my-gcp-proj/locations/us-central1/endpoints/42",
        region="us-central1",
    )
    scope = _make_scope(
        gcp_projects=["my-gcp-proj"],
        gcp_project_numbers={"my-gcp-proj": "987654321"},
    )
    res = reconcile(
        [entry],
        [rec],
        scope=scope,
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    assert res["matches"] == {"e-gcp": {"asset_id": "gcp:my-gcp-proj:ep-1", "tier": 1}}
    assert _item_by_entry(res, "e-gcp")["reconciliation_status"] == "MATCHED"


def test_tier1_confirmed_link_wins() -> None:
    rec = _make_record(
        "aws:111122223333:agent-xyz",
        name="totally-different-cloud-name",
        cloud="aws",
        account_ref="111122223333",
        resource_id="arn:aws:bedrock:us-east-1:111122223333:agent/xyz",
        resource_type="AWS::Bedrock::Agent",
        region="us-east-1",
    )
    entry = _make_entry(
        "e-link",
        name="Customer Portal Assistant",
        cloud="aws",
        account_ref="111122223333",
        resource_id="",
        region="us-east-1",
    )
    res = reconcile(
        [entry],
        [rec],
        scope=_make_scope(),
        confirmed_links={"e-link": "aws:111122223333:agent-xyz"},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    assert res["matches"] == {"e-link": {"asset_id": "aws:111122223333:agent-xyz", "tier": 1}}
    item = _item_by_entry(res, "e-link")
    assert item["match_tier"] == 1
    # Tier-1 match with a different name also surfaces informational "name" drift
    assert item["reconciliation_status"] == "MATCHED_WITH_DRIFT"
    assert any(c["field"] == "name" for c in item["attribute_conflicts"])


def test_tier2_same_cloud_account_name_and_compatible_type() -> None:
    rec = _make_record(
        "aws:111122223333:support-agent",
        name="Support-Agent",
        cloud="aws",
        account_ref="111122223333",
        resource_id="arn:aws:bedrock:us-east-1:111122223333:agent/sup",
        resource_type="AWS::Bedrock::Agent",
        region="us-east-1",
    )
    entry_ok = _make_entry(
        "e-t2-ok",
        name="support_agent",
        cloud="aws",
        account_ref="111122223333",
        resource_type="aws_bedrockagent_agent",
        region="us-east-1",
    )
    res_ok = reconcile(
        [entry_ok],
        [rec],
        scope=_make_scope(),
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    assert res_ok["matches"] == {"e-t2-ok": {"asset_id": "aws:111122223333:support-agent", "tier": 2}}
    assert _item_by_entry(res_ok, "e-t2-ok")["reconciliation_status"] == "MATCHED"

    # Incompatible resource_type blocks Tier 2 auto-match
    entry_wrong_type = _make_entry(
        "e-t2-bad-type",
        name="support_agent",
        cloud="aws",
        account_ref="111122223333",
        resource_type="AWS::Bedrock::KnowledgeBase",
        region="us-east-1",
    )
    res_bad = reconcile(
        [entry_wrong_type],
        [rec],
        scope=_make_scope(),
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    assert "e-t2-bad-type" not in res_bad["matches"]


def test_tier3_empty_account_ref_exact_single_candidate() -> None:
    rec = _make_record(
        "azure:sub-1:legal-copilot",
        name="Legal-Copilot",
        cloud="azure",
        account_ref="sub-1",
    )
    entry = _make_entry(
        "e-t3",
        name="legal copilot",
        cloud="azure",
        account_ref="",
    )
    res = reconcile(
        [entry],
        [rec],
        scope=_make_scope(),
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    assert res["matches"] == {"e-t3": {"asset_id": "azure:sub-1:legal-copilot", "tier": 3}}
    assert _item_by_entry(res, "e-t3")["reconciliation_status"] == "MATCHED"
    assert _item_by_entry(res, "e-t3")["match_tier"] == 3


def test_tier4_fuzzy_never_auto_matches() -> None:
    rec = _make_record(
        "azure:sub-1:claims-bot-prod",
        name="claims-bot-prod",
        cloud="azure",
        account_ref="sub-1",
    )
    entry = _make_entry(
        "e-t4",
        name="claims_bot_staging",
        cloud="azure",
        account_ref="sub-1",
    )
    res = reconcile(
        [entry],
        [rec],
        scope=_make_scope(),
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    assert res["matches"] == {}
    item = _item_by_entry(res, "e-t4")
    assert item["reconciliation_status"] == "MATCH_CANDIDATE"
    assert item["match_tier"] == 4
    assert len(item["candidates"]) == 1
    assert item["candidates"][0]["asset_id"] == "azure:sub-1:claims-bot-prod"
    assert item["candidates"][0]["score"] >= 0.85
    assert res["summary"]["MATCH_CANDIDATE"] == 1
    assert _item_by_record(res, "azure:sub-1:claims-bot-prod")["reconciliation_status"] == "MATCH_CANDIDATE"
    assert res["summary"]["OURS_ONLY"] == 0


def test_status_matched_with_drift_owner_model_name_and_status_contradiction() -> None:
    rid = "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/new-bot"
    rec = _make_record(
        "azure:sub-1:new-bot",
        name="new-bot",
        resource_id=rid,
        owner="bob@acme.com",
        models=["gpt-4.1", "text-embedding-3-large"],
        has_active_traffic=True,
    )
    entry = _make_entry(
        "e-drift",
        name="old-bot",
        resource_id=rid,
        owner="alice@acme.com",
        model="gpt-4o",
        declared_status="retired",
    )
    res = reconcile(
        [entry],
        [rec],
        scope=_make_scope(),
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    assert res["summary"]["MATCHED_WITH_DRIFT"] == 1
    item = _item_by_entry(res, "e-drift")
    assert item["reconciliation_status"] == "MATCHED_WITH_DRIFT"
    fields = {c["field"] for c in item["attribute_conflicts"]}
    assert fields == {"owner", "model", "name", "status_contradiction"}

    # Rejected with NO active traffic does NOT produce status_contradiction
    rec_quiet = _make_record(
        "azure:sub-1:quiet-bot",
        name="quiet-bot",
        resource_id=rid + "-quiet",
        owner="alice@acme.com",
        models=["gpt-4o"],
        has_active_traffic=False,
    )
    entry_quiet = _make_entry(
        "e-quiet",
        name="quiet-bot",
        resource_id=rid + "-quiet",
        owner="ALICE@acme.com",  # case-insensitive equal -> no owner drift
        model="gpt-4o",
        declared_status="rejected",
    )
    res_quiet = reconcile(
        [entry_quiet],
        [rec_quiet],
        scope=_make_scope(),
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    assert _item_by_entry(res_quiet, "e-quiet")["reconciliation_status"] == "MATCHED"
    assert _item_by_entry(res_quiet, "e-quiet")["attribute_conflicts"] == []


def test_status_ours_only_and_no_entries_gives_blank_status() -> None:
    rec = _make_record("azure:sub-1:unregistered-bot", name="unregistered-bot")

    # With no entries imported yet: status is "" (not OURS_ONLY)
    res_empty = reconcile(
        [],
        [rec],
        scope=_make_scope(),
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    assert _item_by_record(res_empty, "azure:sub-1:unregistered-bot")["reconciliation_status"] == ""
    assert res_empty["summary"]["OURS_ONLY"] == 0

    # Once any entry exists: unmatched record becomes OURS_ONLY
    other_entry = _make_entry("e-ext", name="ChatGPT Enterprise", cloud="", platform="ChatGPT Enterprise")
    res_nonempty = reconcile(
        [other_entry],
        [rec],
        scope=_make_scope(),
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    assert _item_by_record(res_nonempty, "azure:sub-1:unregistered-bot")["reconciliation_status"] == "OURS_ONLY"
    assert res_nonempty["summary"]["OURS_ONLY"] == 1


def test_status_theirs_only_and_possibly_retired_requires_2_scans_and_7_days() -> None:
    entry = _make_entry("e-missing", name="missing-bot", cloud="azure", account_ref="sub-1")
    scope = _make_scope()

    # 1 missed scan, 10 days ago -> still THEIRS_ONLY
    res_1scan = reconcile(
        [entry],
        [],
        scope=scope,
        confirmed_links={},
        rejected_pairs=set(),
        absence={"e-missing": {"missed_scans": 1, "first_missed_at": (T0 - timedelta(days=10)).isoformat()}},
        now=T0,
    )
    assert _item_by_entry(res_1scan, "e-missing")["reconciliation_status"] == "THEIRS_ONLY"
    assert res_1scan["summary"]["THEIRS_ONLY"] == 1

    # 2 missed scans, only 6 days ago -> still THEIRS_ONLY
    res_6days = reconcile(
        [entry],
        [],
        scope=scope,
        confirmed_links={},
        rejected_pairs=set(),
        absence={"e-missing": {"missed_scans": 2, "first_missed_at": (T0 - timedelta(days=6)).isoformat()}},
        now=T0,
    )
    assert _item_by_entry(res_6days, "e-missing")["reconciliation_status"] == "THEIRS_ONLY"

    # 2 distinct missed scans AND >= 7 days -> POSSIBLY_RETIRED
    res_retired = reconcile(
        [entry],
        [],
        scope=scope,
        confirmed_links={},
        rejected_pairs=set(),
        absence={"e-missing": {"missed_scans": 2, "first_missed_at": (T0 - timedelta(days=7)).isoformat()}},
        now=T0,
    )
    assert _item_by_entry(res_retired, "e-missing")["reconciliation_status"] == "POSSIBLY_RETIRED"
    assert res_retired["summary"]["POSSIBLY_RETIRED"] == 1


def test_status_coverage_gap_for_out_of_scope_and_errored_cloud() -> None:
    old_absence = {"missed_scans": 5, "first_missed_at": (T0 - timedelta(days=30)).isoformat()}

    # 1. Out-of-scope account
    e_acct = _make_entry("e-acct", name="other-sub-bot", cloud="azure", account_ref="sub-unscanned")
    # 2. Out-of-scope AWS region
    e_region = _make_entry("e-reg", name="eu-bot", cloud="aws", account_ref="111122223333", region="eu-west-1")
    # 3. Cloud not scanned at all
    e_cloud = _make_entry("e-gcp", name="gcp-bot", cloud="gcp", account_ref="proj-1")
    # 4. In-scope cloud that had collector errors (must be COVERAGE_GAP, never POSSIBLY_RETIRED)
    e_err = _make_entry("e-err", name="azure-bot", cloud="azure", account_ref="sub-1")

    scope = _make_scope(
        clouds=["azure", "aws"],
        azure_subs=["sub-1"],
        aws_accounts=["111122223333"],
        aws_regions=["us-east-1"],
        gcp_projects=[],
        errored_clouds=["azure"],
    )
    res = reconcile(
        [e_acct, e_region, e_cloud, e_err],
        [],
        scope=scope,
        confirmed_links={},
        rejected_pairs=set(),
        absence={eid: old_absence for eid in ("e-acct", "e-reg", "e-gcp", "e-err")},
        now=T0,
    )
    for eid in ("e-acct", "e-reg", "e-gcp", "e-err"):
        assert _item_by_entry(res, eid)["reconciliation_status"] == "COVERAGE_GAP"
    assert res["summary"]["COVERAGE_GAP"] == 4
    assert res["summary"]["POSSIBLY_RETIRED"] == 0


def test_status_declared_external_off_cloud_never_retired() -> None:
    entry = _make_entry(
        "e-saas",
        name="ChatGPT Enterprise",
        cloud="",
        account_ref="",
        platform="ChatGPT Enterprise",
        declared_status="approved",
    )
    res = reconcile(
        [entry],
        [],
        scope=_make_scope(),
        confirmed_links={},
        rejected_pairs=set(),
        absence={"e-saas": {"missed_scans": 10, "first_missed_at": (T0 - timedelta(days=60)).isoformat()}},
        now=T0,
    )
    assert _item_by_entry(res, "e-saas")["reconciliation_status"] == "DECLARED_EXTERNAL"
    assert res["summary"]["DECLARED_EXTERNAL"] == 1


def test_status_planned_when_not_observed_live() -> None:
    entry = _make_entry(
        "e-plan",
        name="upcoming-rag",
        cloud="azure",
        account_ref="sub-1",
        declared_status="planned",
    )
    res = reconcile(
        [entry],
        [],
        scope=_make_scope(),
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    assert _item_by_entry(res, "e-plan")["reconciliation_status"] == "PLANNED"
    assert res["summary"]["PLANNED"] == 1


def test_ambiguous_one_to_many_becomes_match_candidate() -> None:
    rec1 = _make_record("azure:sub-1:shared-bot", name="shared-bot", account_ref="sub-1")
    rec2 = _make_record("azure:sub-2:shared-bot", name="shared-bot", account_ref="sub-2")
    entry = _make_entry("e-ambig", name="shared-bot", cloud="azure", account_ref="")

    res = reconcile(
        [entry],
        [rec1, rec2],
        scope=_make_scope(azure_subs=["sub-1", "sub-2"]),
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    assert res["matches"] == {}
    item = _item_by_entry(res, "e-ambig")
    assert item["reconciliation_status"] == "MATCH_CANDIDATE"
    assert {c["asset_id"] for c in item["candidates"]} == {
        "azure:sub-1:shared-bot",
        "azure:sub-2:shared-bot",
    }


def test_duplicate_conflict_two_entries_to_one_record() -> None:
    rid = "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/hr-chat"
    rec = _make_record("azure:sub-1:hr-chat", name="hr-chat", resource_id=rid)
    e1 = _make_entry("e1", name="HR Chat", resource_id=rid)
    e2 = _make_entry("e2", name="hr-chat", cloud="azure", account_ref="sub-1")

    res = reconcile(
        [e1, e2],
        [rec],
        scope=_make_scope(),
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    assert res["matches"] == {}
    assert _item_by_entry(res, "e1")["reconciliation_status"] == "DUPLICATE_CONFLICT"
    assert _item_by_entry(res, "e2")["reconciliation_status"] == "DUPLICATE_CONFLICT"
    assert _item_by_record(res, "azure:sub-1:hr-chat")["reconciliation_status"] == "DUPLICATE_CONFLICT"
    assert res["summary"]["DUPLICATE_CONFLICT"] == 2


def test_rejected_pair_is_suppressed() -> None:
    rec = _make_record("azure:sub-1:claims-bot-prod", name="claims-bot-prod")
    entry = _make_entry("e-rej", name="claims-bot-dev", cloud="azure", account_ref="sub-1")

    res = reconcile(
        [entry],
        [rec],
        scope=_make_scope(),
        confirmed_links={},
        rejected_pairs={("e-rej", "azure:sub-1:claims-bot-prod")},
        absence={},
        now=T0,
    )
    assert res["matches"] == {}
    item = _item_by_entry(res, "e-rej")
    assert item["reconciliation_status"] == "THEIRS_ONLY"
    assert item["candidates"] == []


# ---------------------------------------------------------------------------
# 3. Absence tracking (`absence_update`)
# ---------------------------------------------------------------------------


def test_absence_update_counts_distinct_scans_only_and_resets_on_match() -> None:
    s1 = T0.isoformat()
    s1_z = T0.strftime("%Y-%m-%dT%H:%M:%SZ")
    s2 = (T0 + timedelta(days=3)).isoformat()
    s3 = (T0 + timedelta(days=8)).isoformat()

    # First miss in scope
    st = absence_update({}, entry_in_scope=True, matched=False, scanned_at=s1)
    assert st["missed_scans"] == 1
    assert st["first_missed_at"] == s1

    # Same scan called twice (even with Z vs +00:00 formatting) must NOT double count
    st_dup = absence_update(st, entry_in_scope=True, matched=False, scanned_at=s1_z)
    assert st_dup["missed_scans"] == 1
    assert st_dup["first_missed_at"] == s1

    # Out-of-scope scan must NOT increment
    st_oos = absence_update(st_dup, entry_in_scope=False, matched=False, scanned_at=s2)
    assert st_oos["missed_scans"] == 1
    assert st_oos["first_missed_at"] == s1

    # Second distinct in-scope scan increments to 2 and keeps original first_missed_at
    st_2 = absence_update(st_oos, entry_in_scope=True, matched=False, scanned_at=s2)
    assert st_2["missed_scans"] == 2
    assert st_2["first_missed_at"] == s1

    # Matching resets completely
    st_reset = absence_update(st_2, entry_in_scope=True, matched=True, scanned_at=s3)
    assert st_reset["missed_scans"] == 0
    assert st_reset["first_missed_at"] == ""


# ---------------------------------------------------------------------------
# 4. Scan scope extraction (`build_scan_scope`)
# ---------------------------------------------------------------------------


def test_build_scan_scope_from_posture_summary_with_aws_and_gcp() -> None:
    aws = AWSPosture(
        enabled=True,
        account_id="111122223333",
        regions=["us-east-1", "us-west-2"],
        accounts=[
            {"id": "111122223333", "name": "prod", "scanned": True},
            {"id": "444455556666", "name": "ml", "scanned": True},
            {"id": "999988887777", "name": "skipped", "scanned": False},
        ],
        collector_errors=[{"collector": "aws.bedrock", "error": "AccessDenied"}],
    )
    gcp = GCPPosture(
        enabled=True,
        project_ids=["proj-alpha", "proj-beta"],
        collector_errors=[],
    )
    summary = _make_summary(
        [],
        subscription_id="sub-gov-001",
        scanned_at=T0,
        aws_posture=aws,
        gcp_posture=gcp,
        collector_errors=[],
    )

    scope = build_scan_scope(summary)
    assert set(scope["clouds"]) == {"azure", "aws", "gcp"}
    assert scope["azure"]["subscription_ids"] == ["sub-gov-001"]
    assert set(scope["aws"]["account_ids"]) == {"111122223333", "444455556666"}
    assert "999988887777" not in scope["aws"]["account_ids"]
    assert set(scope["aws"]["regions"]) == {"us-east-1", "us-west-2"}
    assert scope["gcp"]["project_ids"] == ["proj-alpha", "proj-beta"]
    assert scope["errored_clouds"] == ["aws"]
    assert scope["scanned_at"] == T0.isoformat()


def test_build_scan_scope_defensive_on_minimal_object() -> None:
    class _MinimalSummary:
        subscription_id = "sub-minimal"
        scanned_at = T0.isoformat()

    scope = build_scan_scope(_MinimalSummary())  # type: ignore[arg-type]
    assert scope["clouds"] == ["azure"]
    assert scope["azure"]["subscription_ids"] == ["sub-minimal"]
    assert scope["aws"] == {"account_ids": [], "regions": []}
    assert scope["gcp"] == {"project_ids": []}
    assert scope["errored_clouds"] == []
    assert scope["scanned_at"] == T0.isoformat()


def test_confirmed_link_wins_over_conflicting_resource_id_and_rejected_pair() -> None:
    rec_a = _make_record("azure:sub-1:bot-a", name="bot-a")
    rec_b = _make_record("azure:sub-1:bot-b", name="bot-b")
    entry = _make_entry("e-win", name="bot-a", resource_id=rec_a["resource_id"])

    res = reconcile(
        [entry],
        [rec_a, rec_b],
        scope=_make_scope(),
        confirmed_links={"e-win": "azure:sub-1:bot-b"},
        rejected_pairs={("e-win", "azure:sub-1:bot-b")},
        absence={},
        now=T0,
    )
    assert res["matches"] == {"e-win": {"asset_id": "azure:sub-1:bot-b", "tier": 1}}


def test_offcloud_entry_fuzzy_candidate_becomes_declared_external_when_rejected() -> None:
    rec = _make_record("azure:sub-1:copilot-prod", name="copilot-prod")
    # Blank cloud & blank platform (no explicit off-cloud platform): fuzzy Tier 4 suggests candidate
    entry = _make_entry("e-off", name="Copilot", cloud="", account_ref="", platform="")

    res_cand = reconcile(
        [entry],
        [rec],
        scope=_make_scope(),
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    assert _item_by_entry(res_cand, "e-off")["reconciliation_status"] == "MATCH_CANDIDATE"
    assert _item_by_entry(res_cand, "e-off")["match_tier"] == 4

    res_ext = reconcile(
        [entry],
        [rec],
        scope=_make_scope(),
        confirmed_links={},
        rejected_pairs={("e-off", "azure:sub-1:copilot-prod")},
        absence={},
        now=T0,
    )
    assert _item_by_entry(res_ext, "e-off")["reconciliation_status"] == "DECLARED_EXTERNAL"


def test_build_scan_scope_gcp_only_and_project_number_inference_from_workloads() -> None:
    gcp_wl = DiscoveredWorkload(
        id="ep-1",
        name="vertex-ep",
        resource_id="projects/555666777/locations/us-central1/endpoints/ep-1",
        resource_type="aiplatform.googleapis.com/Endpoint",
        location="us-central1",
        workload_kind="NATIVE_MODEL_SERVICE",
        cloud="gcp",
        raw_evidence={"project_id": "proj-prod"},
    )
    gcp = GCPPosture(
        enabled=True,
        project_ids=["proj-prod"],
        collector_errors=[{"collector": "gcp.vertex", "error": "403"}],
    )
    summary = _make_summary([gcp_wl], subscription_id="proj-prod", gcp_posture=gcp)
    summary.clouds_scanned = ["gcp"]

    scope = build_scan_scope(summary)
    assert scope["clouds"] == ["gcp"]
    assert scope["azure"]["subscription_ids"] == []
    assert scope["gcp"]["project_ids"] == ["proj-prod"]
    assert scope["gcp"]["project_numbers"] == {"proj-prod": "555666777"}
    assert scope["errored_clouds"] == ["gcp"]


# ---------------------------------------------------------------------------
# 5. Store-aligned absence key, free-text types, candidate records, AWS zero-pad
# ---------------------------------------------------------------------------


def test_absence_update_roundtrip_uses_last_counted_scan_at_without_double_counting() -> None:
    # Simulate the storage layer persisting only missed_scans, first_missed_at, last_counted_scan_at.
    state: dict[str, Any] = {"missed_scans": 0, "first_missed_at": "", "last_counted_scan_at": ""}
    scans = [
        ("2026-01-01T00:00:00+00:00", 1),
        ("2026-01-02T00:00:00+00:00", 2),
        ("2026-01-02T00:00:00+00:00", 2),
        ("2026-01-02T00:00:00+00:00", 2),
    ]
    for scan_ts, expected_missed in scans:
        updated = absence_update(state, entry_in_scope=True, matched=False, scanned_at=scan_ts)
        assert "last_counted_scan_at" in updated
        # Round-trip strictly through the 3 persisted columns
        state = {
            "missed_scans": updated["missed_scans"],
            "first_missed_at": updated["first_missed_at"],
            "last_counted_scan_at": updated["last_counted_scan_at"],
        }
        assert state["missed_scans"] == expected_missed

    assert state["first_missed_at"] == "2026-01-01T00:00:00+00:00"
    assert state["last_counted_scan_at"] == "2026-01-02T00:00:00+00:00"

    reset = absence_update(state, entry_in_scope=True, matched=True, scanned_at="2026-01-03T00:00:00+00:00")
    assert reset == {"missed_scans": 0, "first_missed_at": "", "last_counted_scan_at": ""}


def test_tier2_free_text_and_cyclonedx_resource_types_are_compatible() -> None:
    rec = _make_record(
        "azure:sub-1:support-bot",
        name="support-bot",
        cloud="azure",
        account_ref="sub-1",
        resource_type="Microsoft.CognitiveServices/accounts",
    )
    # Free-text spreadsheet "Service" value ("Azure OpenAI") must not block Tier 2
    entry_free = _make_entry(
        "e-free",
        name="support-bot",
        cloud="azure",
        account_ref="sub-1",
        resource_type="Azure OpenAI",
    )
    res_free = reconcile(
        [entry_free],
        [rec],
        scope=_make_scope(),
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    assert res_free["matches"] == {"e-free": {"asset_id": "azure:sub-1:support-bot", "tier": 2}}
    assert _item_by_entry(res_free, "e-free")["reconciliation_status"] == "MATCHED"

    # Unknown / CycloneDX-style type string also remains compatible at Tier 2
    entry_cdx = _make_entry(
        "e-cdx",
        name="support-bot",
        cloud="azure",
        account_ref="sub-1",
        resource_type="machine-learning-model",
    )
    res_cdx = reconcile(
        [entry_cdx],
        [rec],
        scope=_make_scope(),
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    assert res_cdx["matches"] == {"e-cdx": {"asset_id": "azure:sub-1:support-bot", "tier": 2}}


def test_candidate_records_receive_match_candidate_status_not_ours_only() -> None:
    # 1. Fuzzy (Tier 4) candidate record
    rec_fuzzy = _make_record("azure:sub-1:support-bot", name="support-bot")
    entry_fuzzy = _make_entry("e-fuzzy", name="support-bot-prod", cloud="azure", account_ref="")
    res_fuzzy = reconcile(
        [entry_fuzzy],
        [rec_fuzzy],
        scope=_make_scope(),
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    assert _item_by_entry(res_fuzzy, "e-fuzzy")["reconciliation_status"] == "MATCH_CANDIDATE"
    assert _item_by_record(res_fuzzy, "azure:sub-1:support-bot")["reconciliation_status"] == "MATCH_CANDIDATE"
    assert res_fuzzy["summary"]["OURS_ONLY"] == 0
    assert res_fuzzy["summary"]["MATCH_CANDIDATE"] == 1

    # 2. Ambiguous (1-to-many) candidate records
    rec1 = _make_record("azure:sub-1:dup-bot", name="dup-bot", account_ref="sub-1")
    rec2 = _make_record("azure:sub-2:dup-bot", name="dup-bot", account_ref="sub-2")
    rec_unmatched = _make_record("azure:sub-1:other-bot", name="other-bot", account_ref="sub-1")
    entry_ambig = _make_entry("e-ambig", name="dup-bot", cloud="azure", account_ref="")
    res_ambig = reconcile(
        [entry_ambig],
        [rec1, rec2, rec_unmatched],
        scope=_make_scope(azure_subs=["sub-1", "sub-2"]),
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    assert _item_by_record(res_ambig, "azure:sub-1:dup-bot")["reconciliation_status"] == "MATCH_CANDIDATE"
    assert _item_by_record(res_ambig, "azure:sub-2:dup-bot")["reconciliation_status"] == "MATCH_CANDIDATE"
    assert _item_by_record(res_ambig, "azure:sub-1:other-bot")["reconciliation_status"] == "OURS_ONLY"
    assert res_ambig["summary"]["OURS_ONLY"] == 1


def test_aws_account_id_leading_zero_stripped_matches_tier2_and_scope() -> None:
    scope = _make_scope(aws_accounts=["012345678901"], aws_regions=["us-east-1"])
    rec = _make_record(
        "aws:012345678901:fraud-agent",
        name="fraud-agent",
        cloud="aws",
        account_ref="012345678901",
        resource_id="arn:aws:bedrock:us-east-1:012345678901:agent/fraud",
        resource_type="AWS::Bedrock::Agent",
        region="us-east-1",
    )
    # Excel dropped the leading zero (11 digits instead of 12)
    entry_matched = _make_entry(
        "e-aws-pad",
        name="fraud-agent",
        cloud="aws",
        account_ref="12345678901",
        region="us-east-1",
    )
    # Unmatched AWS entry with stripped leading zero must still be IN SCOPE (THEIRS_ONLY, not COVERAGE_GAP)
    entry_missing = _make_entry(
        "e-aws-missing",
        name="decommissioned-agent",
        cloud="aws",
        account_ref="12345678901",
        region="us-east-1",
    )

    res = reconcile(
        [entry_matched, entry_missing],
        [rec],
        scope=scope,
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    assert res["matches"] == {"e-aws-pad": {"asset_id": "aws:012345678901:fraud-agent", "tier": 2}}
    assert _item_by_entry(res, "e-aws-pad")["reconciliation_status"] == "MATCHED"
    assert _item_by_entry(res, "e-aws-missing")["reconciliation_status"] == "THEIRS_ONLY"


# ---------------------------------------------------------------------------
# 6. Cloud-less sheet end-to-end, tier 3b cross-cloud unique name, unknown cloud
# ---------------------------------------------------------------------------


def test_end_to_end_sheet_without_cloud_column() -> None:
    from registry_import import parse_registry_import

    sub_guid = "a1b2c3d4-0000-4000-8000-000000000001"
    csv_sheet = (
        "AI System,Owner Email,Subscription,Approval Status,Model,Business Unit\n"
        f"ca-support-refund-agent,alice@acme.com,{sub_guid},Approved,gpt-4o,Support\n"
        f"legacy-forecast-bot,bob@acme.com,{sub_guid},Approved,gpt-4o,Finance\n"
        "ChatGPT Enterprise,it@acme.com,,Approved,gpt-4o,IT\n"
    )
    parsed = parse_registry_import("csv", csv_sheet, filename="customer-sheet.csv")
    assert parsed["accepted_count"] == 3

    entries = [
        {**row["entry"], "entry_id": f"e-{idx}"}
        for idx, row in enumerate(parsed["rows"], start=1)
    ]
    assert entries[0]["cloud"] == "azure"
    assert parsed["rows"][0]["warnings"] == ["cloud inferred as azure from account_ref"]
    assert entries[1]["cloud"] == "azure"
    assert entries[2]["cloud"] == ""

    rec = _make_record(
        f"azure:{sub_guid}:ca-support-refund-agent",
        name="ca-support-refund-agent",
        cloud="azure",
        account_ref=sub_guid,
        owner="alice@acme.com",
        models=["gpt-4o"],
    )
    scope = _make_scope(clouds=["azure"], azure_subs=[sub_guid], aws_accounts=[], aws_regions=[], gcp_projects=[])

    res = reconcile(
        entries,
        [rec],
        scope=scope,
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )

    assert res["matches"] == {
        "e-1": {"asset_id": f"azure:{sub_guid}:ca-support-refund-agent", "tier": 2}
    }
    assert _item_by_entry(res, "e-1")["reconciliation_status"] == "MATCHED"
    assert _item_by_entry(res, "e-1")["match_tier"] == 2
    assert _item_by_entry(res, "e-2")["reconciliation_status"] == "THEIRS_ONLY"
    assert _item_by_entry(res, "e-3")["reconciliation_status"] == "DECLARED_EXTERNAL"


def test_blank_cloud_entries_never_auto_match_and_platform_entries_are_declared_external() -> None:
    from registry_import import normalize_entry

    # 1. Platform-set blank-cloud entry ("GitHub Copilot" rejected) must NEVER auto-match Azure "copilot"
    e_gh, err, _ = normalize_entry(
        {"name": "Copilot", "cloud": "GitHub", "platform": "GitHub Copilot", "status": "rejected"}
    )
    assert err == []
    e_gh["entry_id"] = "e-gh"
    rec_az = _make_record("azure:sub-1:copilot", name="copilot", cloud="azure", account_ref="sub-1")
    res_gh = reconcile(
        [e_gh],
        [rec_az],
        scope=_make_scope(clouds=["azure"], azure_subs=["sub-1"]),
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    assert res_gh["matches"] == {}
    gh_item = _item_by_entry(res_gh, "e-gh")
    assert gh_item["reconciliation_status"] == "DECLARED_EXTERNAL"
    assert gh_item["candidates"] == []
    assert _item_by_record(res_gh, "azure:sub-1:copilot")["reconciliation_status"] == "OURS_ONLY"

    # 2. Blank-cloud, NO-platform entry with unique exact name across clouds -> MATCH_CANDIDATE only (never auto-match)
    rec_unique = _make_record(
        "gcp:proj-1:vertex-summarizer",
        name="vertex-summarizer",
        cloud="gcp",
        account_ref="proj-1",
        resource_id="projects/proj-1/locations/us-central1/endpoints/1",
        resource_type="aiplatform.googleapis.com/Endpoint",
        region="us-central1",
    )
    e_unique = _make_entry("e-blank-one", name="Vertex Summarizer", cloud="", account_ref="", platform="")
    res_one = reconcile(
        [e_unique],
        [rec_unique],
        scope=_make_scope(),
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    assert res_one["matches"] == {}
    one_item = _item_by_entry(res_one, "e-blank-one")
    assert one_item["reconciliation_status"] == "MATCH_CANDIDATE"
    assert [c["asset_id"] for c in one_item["candidates"]] == ["gcp:proj-1:vertex-summarizer"]
    assert _item_by_record(res_one, "gcp:proj-1:vertex-summarizer")["reconciliation_status"] == "MATCH_CANDIDATE"

    # 3. Cross-cloud stability: stays MATCH_CANDIDATE whether 1 cloud is present (collector outage) or both are present
    rec_aws = _make_record(
        "aws:111122223333:copilot",
        name="copilot",
        cloud="aws",
        account_ref="111122223333",
        resource_id="arn:aws:bedrock:us-east-1:111122223333:agent/copilot",
        resource_type="AWS::Bedrock::Agent",
        region="us-east-1",
    )
    e_blank = _make_entry("e-blank-both", name="Copilot", cloud="", account_ref="", platform="")
    res_partial = reconcile(
        [e_blank],
        [rec_az],
        scope=_make_scope(clouds=["azure"], azure_subs=["sub-1"]),
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    assert res_partial["matches"] == {}
    assert _item_by_entry(res_partial, "e-blank-both")["reconciliation_status"] == "MATCH_CANDIDATE"

    res_both = reconcile(
        [e_blank],
        [rec_az, rec_aws],
        scope=_make_scope(),
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    assert res_both["matches"] == {}
    both_item = _item_by_entry(res_both, "e-blank-both")
    assert both_item["reconciliation_status"] == "MATCH_CANDIDATE"
    assert {c["asset_id"] for c in both_item["candidates"]} == {
        "azure:sub-1:copilot",
        "aws:111122223333:copilot",
    }


def test_blank_cloud_with_uninferable_account_or_resource_is_coverage_gap_cloud_unknown() -> None:
    e_acct = _make_entry(
        "e-unk-acct",
        name="mystery-proj-bot",
        cloud="",
        account_ref="my-gcp-project-01",
    )
    e_rid = _make_entry(
        "e-unk-rid",
        name="mystery-rid-bot",
        cloud="",
        account_ref="",
        resource_id="custom://internal/ai/42",
    )
    e_ext = _make_entry(
        "e-true-ext",
        name="ChatGPT Enterprise",
        cloud="",
        account_ref="",
        resource_id="",
        platform="ChatGPT Enterprise",
    )

    res = reconcile(
        [e_acct, e_rid, e_ext],
        [],
        scope=_make_scope(),
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )

    acct_item = _item_by_entry(res, "e-unk-acct")
    assert acct_item["reconciliation_status"] == "COVERAGE_GAP"
    assert acct_item["reason"] == "cloud unknown"

    rid_item = _item_by_entry(res, "e-unk-rid")
    assert rid_item["reconciliation_status"] == "COVERAGE_GAP"
    assert rid_item["reason"] == "cloud unknown"

    ext_item = _item_by_entry(res, "e-true-ext")
    assert ext_item["reconciliation_status"] == "DECLARED_EXTERNAL"


# ---------------------------------------------------------------------------
# 7. Tier-4 fuzzy prefilter: candidate cap, equivalence to reference, 20k x 200 perf
# ---------------------------------------------------------------------------


def test_tier4_fuzzy_candidates_capped_at_5_and_match_unoptimized_reference() -> None:
    from reconciliation import _fuzzy_base_name

    # 1. Verify top-5 candidate cap
    many_recs = [
        _make_record(f"azure:sub-1:chat-assistant-{i}", name=f"chat-assistant-{i}")
        for i in range(10)
    ]
    e_many = _make_entry("e-cap", name="chat-assistent-0", cloud="azure", account_ref="sub-1")
    res_cap = reconcile(
        [e_many],
        many_recs,
        scope=_make_scope(),
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    cands = _item_by_entry(res_cap, "e-cap")["candidates"]
    assert len(cands) == 5
    # Best score ("chat-assistant-0") must be ranked first
    assert cands[0]["asset_id"] == "azure:sub-1:chat-assistant-0"

    # 2. Verify exact equivalence against unoptimized SequenceMatcher on a diverse sample
    sample_recs = [
        _make_record(f"azure:sub-1:chat-assistant-{i}", name=f"chat-assistant-{i}", cloud="azure")
        for i in range(10)
    ] + [
        _make_record(f"aws:111122223333:invoice-agent-{i}", name=f"invoice-agent-{i}-prod", cloud="aws", account_ref="111122223333")
        for i in range(10)
    ] + [
        _make_record(f"gcp:proj-1:search-rag-{i}", name=f"search_rag_{i}", cloud="gcp", account_ref="proj-1")
        for i in range(10)
    ]
    sample_entries = [
        _make_entry(f"ea-{i}", name=f"chat-assistent-{i}", cloud="azure", account_ref="sub-1")
        for i in range(15)
    ] + [
        _make_entry(f"eb-{i}", name=f"invoice_agent_{i}_staging", cloud="aws", account_ref="111122223333")
        for i in range(15)
    ] + [
        _make_entry(f"ec-{i}", name=f"search-rags-{i}", cloud="", account_ref="")
        for i in range(10)
    ] + [
        _make_entry(f"ed-{i}", name=f"completely-unrelated-tool-{i}", cloud="azure", account_ref="sub-1")
        for i in range(10)
    ]

    res = reconcile(
        sample_entries,
        sample_recs,
        scope=_make_scope(),
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    items_by_eid = {it["entry_id"]: it for it in res["items"] if it["kind"] == "entry"}

    for ent in sample_entries:
        eid = ent["entry_id"]
        e_cloud = ent["cloud"]
        e_base = _fuzzy_base_name(ent["name"])
        expected: list[dict[str, Any]] = []
        for rec in sample_recs:
            if e_cloud and rec["cloud"] != e_cloud:
                continue
            r_base = _fuzzy_base_name(rec["name"])
            sim = difflib.SequenceMatcher(None, e_base, r_base).ratio() if (e_base and r_base) else 0.0
            if sim >= 0.85:
                expected.append({"asset_id": rec["asset_id"], "name": rec["name"], "score": round(sim, 3)})
        expected.sort(key=lambda c: (-float(c["score"]), str(c["asset_id"])))
        expected = expected[:5]
        assert items_by_eid[eid]["candidates"] == expected, eid


@pytest.mark.skipif(bool(os.getenv("CI_SLOW")), reason="skipped when CI_SLOW is set")
def test_tier4_fuzzy_20k_by_200_under_10_seconds() -> None:
    recs = [
        {
            "asset_id": f"azure:s:wl-{i}",
            "name": f"chat-assistant-{i}",
            "cloud": "azure",
            "account_ref": "s",
            "resource_id": f"/subscriptions/s/x/wl-{i}",
            "resource_type": "",
            "region": "",
            "owner": "",
            "models": [],
            "has_active_traffic": False,
        }
        for i in range(200)
    ]
    ents = [
        {
            "entry_id": f"e{i}",
            "name": f"chat-assistent-{i}",
            "cloud": "",
            "account_ref": "",
            "resource_id": "",
            "declared_status": "",
        }
        for i in range(20_000)
    ]
    t0 = time.perf_counter()
    res = reconcile(
        ents,
        recs,
        scope={"clouds": ["azure"]},
        confirmed_links={},
        rejected_pairs=set(),
        absence={},
        now=T0,
    )
    elapsed = time.perf_counter() - t0
    # 10s allows variance on shared CI runners (~3.9s local, ~5.5s CI) while catching O(N*M) regressions.
    assert elapsed < 10.0, f"20,000 x 200 reconcile took {elapsed:.2f}s (expected < 10.0s)"
    assert res["matches"] == {}
    first_item = next(it for it in res["items"] if it["kind"] == "entry" and it["entry_id"] == "e0")
    assert first_item["reconciliation_status"] == "MATCH_CANDIDATE"
    assert len(first_item["candidates"]) <= 5




