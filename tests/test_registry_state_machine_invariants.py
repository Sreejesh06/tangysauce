"""State-machine invariant tests: waiver expiry, revalidate drift, resurrection, and audit ordering."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from analyzer.benchmark_engine import build_posture_summary
from models import DiscoveredWorkload
from registry_store import AIRegistryStore, RegistryTriageRequest


def _wl(wid: str = "wl-1", *, active: bool = False, public_access: bool = False) -> DiscoveredWorkload:
    return DiscoveredWorkload(
        id=wid,
        name=wid,
        resource_id=f"arn:aws:bedrock:us-east-1:111111111111:agent/{wid}",
        resource_type="AWS::Bedrock::Agent",
        location="us-east-1",
        workload_kind="AI_AGENT",
        cloud="aws",
        is_agent=True,
        call_count_24h=10 if active else 0,
        raw_evidence={"public_network_access": public_access},
    )


def test_accept_shadow_requires_justification_and_ticket_and_expires(
    tmp_path: Path, sample_config: Any, sample_identity: Any
) -> None:
    t0 = datetime(2026, 12, 19, 0, 0, 0, tzinfo=timezone.utc)
    w = _wl("waiver-bot")
    summary = build_posture_summary(sample_config, sample_identity, [w])
    store = AIRegistryStore(db_path=tmp_path / "reg.sqlite3")
    store.reconcile_posture(summary, reference_now=t0)

    with pytest.raises(ValueError, match="notes"):
        store.apply_triage(
            "waiver-bot",
            RegistryTriageRequest(action="ACCEPT_SHADOW", owner="owner@acme.com", ticket_ref="SEC-1"),
            summary,
            reference_now=t0,
        )
    with pytest.raises(ValueError, match="ticket_ref"):
        store.apply_triage(
            "waiver-bot",
            RegistryTriageRequest(action="ACCEPT_SHADOW", owner="owner@acme.com", notes="legacy POC"),
            summary,
            reference_now=t0,
        )

    accepted = store.apply_triage(
        "waiver-bot",
        RegistryTriageRequest(
            action="ACCEPT_SHADOW",
            owner="owner@acme.com",
            notes="Approved 30-day POC",
            ticket_ref="SEC-42",
            waiver_days=30,
            actor="ciso@acme.com",
        ),
        summary,
        reference_now=t0,
    )
    assert accepted.governance_state == "ACCEPTED_SHADOW"
    assert accepted.validation_status == "SHADOW_AI"
    assert accepted.shadow_reason == "WAIVER_ACCEPTED"
    assert accepted.ticket_ref == "SEC-42"

    # After 31 days -> waiver expires cleanly back to SHADOW + WAIVER_EXPIRED
    after = store.reconcile_posture(summary, reference_now=t0 + timedelta(days=31))[0]
    assert after.governance_state == "SHADOW"
    assert after.integrity_drift_state == "WAIVER_EXPIRED"
    assert after.change_pending_flag is True


def test_revalidate_drift_and_retired_resurrection_and_audit_order(
    tmp_path: Path, sample_config: Any, sample_identity: Any
) -> None:
    t0 = datetime(2026, 12, 19, 0, 0, 0, tzinfo=timezone.utc)
    store = AIRegistryStore(db_path=tmp_path / "reg.sqlite3")
    s1 = build_posture_summary(sample_config, sample_identity, [_wl("app-1", public_access=False)])
    store.reconcile_posture(s1, reference_now=t0)
    store.apply_triage(
        "app-1",
        RegistryTriageRequest(action="APPROVE", owner="alice@acme.com", actor="bob@acme.com"),
        s1,
        reference_now=t0,
    )

    s2 = build_posture_summary(sample_config, sample_identity, [_wl("app-1", public_access=True)])
    drifted = store.reconcile_posture(s2, reference_now=t0 + timedelta(hours=1))[0]
    assert drifted.integrity_drift_state == "SUBSTANTIAL_MODIFICATION"
    assert drifted.change_pending_flag is True

    reval = store.apply_triage(
        "app-1",
        RegistryTriageRequest(action="REVALIDATE_DRIFT", actor="bob@acme.com", notes="Public ingress reviewed"),
        s2,
        reference_now=t0 + timedelta(hours=2),
    )
    assert reval.governance_state == "REGISTERED"
    assert reval.integrity_drift_state == "IN_SYNC"
    assert reval.change_pending_flag is False

    # Retire then observe active traffic -> RESURRECTED
    store.apply_triage(
        "app-1",
        RegistryTriageRequest(action="RETIRE", actor="bob@acme.com"),
        s2,
        reference_now=t0 + timedelta(hours=3),
    )
    s3 = build_posture_summary(sample_config, sample_identity, [_wl("app-1", active=True, public_access=True)])
    res = store.reconcile_posture(s3, reference_now=t0 + timedelta(hours=4))[0]
    assert res.governance_state == "RETIRED"
    assert res.integrity_drift_state == "RESURRECTED"
    assert res.retired_with_active_traffic is True

    events = store.list_audit_events(asset_id=res.asset_id)
    seqs = [e["seq"] for e in events]
    assert seqs == sorted(seqs, reverse=True)
    assert [e["event_type"] for e in events] == ["triage:retire", "triage:revalidate_drift", "triage:approve"]
