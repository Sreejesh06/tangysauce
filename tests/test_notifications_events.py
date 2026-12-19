"""Unit tests for stakeholder notification trigger evaluation, dedupe, cooldown, and payload safety."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from config import NotificationConfig
from notifications.dispatcher import NotificationDispatcher
from notifications.events import TRIGGERS, evaluate_triggers
from notifications.store import NotificationStore
from registry_store import AIRegistryStore, RegistryRecord

_NOTIFY_ENV_VARS = (
    "AISPM_NOTIFICATIONS_ENABLED",
    "AISPM_NOTIFY_COOLDOWN_HOURS",
    "AISPM_NOTIFY_SLACK_WEBHOOK_URL",
    "AISPM_NOTIFY_TEAMS_WEBHOOK_URL",
    "AISPM_NOTIFY_WEBHOOK_URL",
    "AISPM_NOTIFY_WEBHOOK_SECRET",
    "AISPM_NOTIFY_SMTP_HOST",
    "AISPM_NOTIFY_SMTP_PORT",
    "AISPM_NOTIFY_SMTP_USERNAME",
    "AISPM_NOTIFY_SMTP_PASSWORD",
    "AISPM_NOTIFY_SMTP_FROM",
    "AISPM_NOTIFY_SMTP_TO",
    "AISPM_NOTIFY_SMTP_ALLOW_PLAINTEXT",
    "AISPM_NOTIFY_EMAIL_OWNERS",
    "AISPM_NOTIFY_ALLOW_PRIVATE_HOSTS",
    "AISPM_STUDIO_BASE_URL",
)


@pytest.fixture(autouse=True)
def _clean_notify_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in _NOTIFY_ENV_VARS:
        monkeypatch.delenv(var, raising=False)


def _make_record(
    asset_id: str = "azure:sub-1:wl-1",
    *,
    name: str = "wl-1",
    governance_state: str = "UNREGISTERED_IN_GRACE",
    owner: str | None = None,
    owner_source: str = "",
    shadow_reason: str = "",
    grace_reason: str = "NO_OWNER",
    grace_started_at: str = "2026-12-01T00:00:00+00:00",
    grace_ends_at: str = "2026-12-04T00:00:00+00:00",
    hours_unassigned: float = 1.0,
    is_sla_overdue: bool = False,
    retired_with_active_traffic: bool = False,
    notes: str = "",
) -> RegistryRecord:
    return RegistryRecord(
        workload_id=name,
        asset_id=asset_id,
        name=name,
        workload_kind="NON_AGENT_LLM_APP",
        is_agent=False,
        iac_matched=False,
        iac_source="",
        validation_status="PENDING_REVIEW",
        triage_action="",
        owner=owner,
        team=None,
        first_seen_at=grace_started_at,
        updated_at=grace_started_at,
        hours_unassigned=hours_unassigned,
        sla_hours=72,
        is_sla_overdue=is_sla_overdue,
        retired_with_active_traffic=retired_with_active_traffic,
        notes=notes,
        governance_state=governance_state,  # type: ignore[arg-type]
        shadow_reason=shadow_reason,  # type: ignore[arg-type]
        grace_reason=grace_reason,  # type: ignore[arg-type]
        grace_started_at=grace_started_at,
        grace_ends_at=grace_ends_at,
        owner_source=owner_source,  # type: ignore[arg-type]
    )


def _make_dispatcher(
    tmp_path: Path,
    *,
    clock_box: dict[str, datetime],
    sent_log: list[tuple[str, dict[str, Any]]],
    enabled: bool = True,
    cooldown_hours: int = 24,
    studio_base_url: str = "",
    slack_url: str = "https://hooks.slack.com/services/T000/B000/SECRET",
) -> tuple[NotificationStore, NotificationDispatcher]:
    reg = AIRegistryStore(db_path=tmp_path / "notify_events.sqlite3")
    store = NotificationStore(reg)
    cfg = NotificationConfig(
        enabled=enabled,
        cooldown_hours=cooldown_hours,
        slack_webhook_url=slack_url,
        studio_base_url=studio_base_url,
    )

    def _fake_send(channel: str, event: dict[str, Any], _cfg: NotificationConfig) -> None:
        sent_log.append((channel, event))

    dispatcher = NotificationDispatcher(
        store,
        config_loader=lambda: cfg,
        send_fn=_fake_send,
        clock=lambda: clock_box["now"],
        sleep_fn=lambda _s: None,
        sync_mode=True,
    )
    return store, dispatcher


def test_all_five_triggers_fire_once_with_expected_severity_and_studio_url(tmp_path: Path) -> None:
    t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    clock = {"now": t0}
    sent: list[tuple[str, dict[str, Any]]] = []
    store, dispatcher = _make_dispatcher(
        tmp_path,
        clock_box=clock,
        sent_log=sent,
        studio_base_url="https://studio.truvan.example",
    )

    records = [
        _make_record("azure:sub-1:wl-new", name="wl-new", governance_state="UNREGISTERED_IN_GRACE"),
        _make_record(
            "azure:sub-1:wl-shadow",
            name="wl-shadow",
            governance_state="SHADOW",
            shadow_reason="SLA_EXPIRED_NO_OWNER",
            is_sla_overdue=True,
        ),
        _make_record(
            "azure:sub-1:wl-retired",
            name="wl-retired",
            governance_state="RETIRED",
            retired_with_active_traffic=True,
        ),
        _make_record(
            "azure:sub-1:wl-drift",
            name="wl-drift",
            governance_state="REGISTERED",
            owner="alice@acme.com",
            owner_source="registry",
        ),
    ]
    recon_items = [
        {
            "kind": "entry",
            "entry_id": "entry-gone-1",
            "asset_id": "",
            "name": "legacy-copilot",
            "cloud": "azure",
            "account_ref": "sub-1",
            "reconciliation_status": "POSSIBLY_RETIRED",
            "declared_status": "approved",
            "missed_scans": 3,
            "first_missed_at": "2026-11-20T00:00:00+00:00",
            "attribute_conflicts": [],
        },
        {
            "kind": "record",
            "entry_id": "entry-drift-1",
            "asset_id": "azure:sub-1:wl-drift",
            "name": "wl-drift",
            "cloud": "azure",
            "account_ref": "sub-1",
            "reconciliation_status": "MATCHED_WITH_DRIFT",
            "attribute_conflicts": [
                {"field": "model", "declared": "gpt-4o", "observed": "gpt-4.1-mini"},
            ],
        },
    ]

    dispatcher.evaluate_scan(
        records,
        recon_items,
        scanned_at=t0.isoformat(),
        demo=False,
        declared_entries_by_id={
            "entry-gone-1": {
                "entry_id": "entry-gone-1",
                "name": "legacy-copilot",
                "cloud": "azure",
                "account_ref": "sub-1",
                "region": "uaenorth",
                "owner": "ops@acme.com",
                "declared_status": "approved",
            }
        },
    )

    by_trigger = {ev["trigger"]: ev for _ch, ev in sent}
    expected_five = {
        "NEW_UNREGISTERED",
        "GRACE_EXPIRED",
        "RETIRED_OR_REJECTED_ACTIVE",
        "POSSIBLY_RETIRED",
        "APPROVED_DRIFT",
    }
    assert set(by_trigger.keys()) == expected_five
    assert expected_five.issubset(set(TRIGGERS))
    assert by_trigger["NEW_UNREGISTERED"]["severity"] == "info"
    assert by_trigger["GRACE_EXPIRED"]["severity"] == "high"
    assert by_trigger["RETIRED_OR_REJECTED_ACTIVE"]["severity"] == "high"
    assert by_trigger["POSSIBLY_RETIRED"]["severity"] == "warning"
    assert by_trigger["APPROVED_DRIFT"]["severity"] == "warning"

    assert by_trigger["NEW_UNREGISTERED"]["studio_url"] == (
        "https://studio.truvan.example/?tab=registry&asset=azure:sub-1:wl-new"
    )
    assert by_trigger["POSSIBLY_RETIRED"]["studio_url"] == (
        "https://studio.truvan.example/?tab=registry&entry=entry-gone-1"
    )
    assert by_trigger["POSSIBLY_RETIRED"]["subject"]["entry_id"] == "entry-gone-1"
    assert by_trigger["POSSIBLY_RETIRED"]["details"]["missed_scans"] == 3
    assert by_trigger["APPROVED_DRIFT"]["details"]["drift_fields"] == [
        {"field": "model", "declared": "gpt-4o", "observed": "gpt-4.1-mini"}
    ]

    stored = store.list_events(limit=20)
    assert len(stored) == 5
    assert all(row["last_status"] == "sent" and row["send_count"] == 1 for row in stored)


def test_rejected_record_with_status_contradiction_triggers_retired_or_rejected_active(tmp_path: Path) -> None:
    t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    clock = {"now": t0}
    sent: list[tuple[str, dict[str, Any]]] = []
    _store, dispatcher = _make_dispatcher(tmp_path, clock_box=clock, sent_log=sent)

    rec = _make_record(
        "azure:sub-1:wl-rej",
        name="wl-rej",
        governance_state="REJECTED",
        retired_with_active_traffic=False,
    )
    recon_items = [
        {
            "kind": "record",
            "entry_id": "e-rej",
            "asset_id": "azure:sub-1:wl-rej",
            "name": "wl-rej",
            "cloud": "azure",
            "account_ref": "sub-1",
            "reconciliation_status": "MATCHED_WITH_DRIFT",
            "attribute_conflicts": [
                {"field": "status_contradiction", "declared": "rejected", "observed": "active_traffic"}
            ],
        }
    ]

    dispatcher.evaluate_scan([rec], recon_items, scanned_at=t0.isoformat(), demo=False)
    assert [ev["trigger"] for _ch, ev in sent] == ["RETIRED_OR_REJECTED_ACTIVE"]
    assert sent[0][1]["severity"] == "high"
    assert "studio_url" not in sent[0][1]


def test_cooldown_stays_quiet_and_fires_again_after_window(tmp_path: Path) -> None:
    t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    clock = {"now": t0}
    sent: list[tuple[str, dict[str, Any]]] = []
    store, dispatcher = _make_dispatcher(tmp_path, clock_box=clock, sent_log=sent, cooldown_hours=24)

    shadow = _make_record(
        "azure:sub-1:wl-shadow",
        name="wl-shadow",
        governance_state="SHADOW",
        shadow_reason="SLA_EXPIRED_NO_OWNER",
        hours_unassigned=73.0,
        is_sla_overdue=True,
    )

    dispatcher.evaluate_scan([shadow], [], scanned_at=t0.isoformat(), demo=False)
    assert len(sent) == 1

    # 12 hours later, distinct scan, hours_unassigned ticks up: still inside 24h cooldown -> quiet!
    clock["now"] = t0 + timedelta(hours=12)
    shadow_later = shadow.model_copy(update={"hours_unassigned": 85.0})
    dispatcher.evaluate_scan([shadow_later], [], scanned_at=clock["now"].isoformat(), demo=False)
    assert len(sent) == 1

    # 25 hours later, distinct scan: past 24h cooldown -> fires again!
    clock["now"] = t0 + timedelta(hours=25)
    shadow_after = shadow.model_copy(update={"hours_unassigned": 98.0})
    dispatcher.evaluate_scan([shadow_after], [], scanned_at=clock["now"].isoformat(), demo=False)
    assert len(sent) == 2

    events = store.list_events(limit=10)
    assert len(events) == 1
    assert events[0]["send_count"] == 2


def test_changed_fingerprint_new_drift_field_fires_again_within_cooldown(tmp_path: Path) -> None:
    t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    clock = {"now": t0}
    sent: list[tuple[str, dict[str, Any]]] = []
    _store, dispatcher = _make_dispatcher(tmp_path, clock_box=clock, sent_log=sent, cooldown_hours=24)

    rec = _make_record(
        "azure:sub-1:wl-drift",
        name="wl-drift",
        governance_state="REGISTERED",
        owner="alice@acme.com",
        owner_source="registry",
    )
    drift_1 = [
        {
            "kind": "record",
            "entry_id": "e-1",
            "asset_id": "azure:sub-1:wl-drift",
            "name": "wl-drift",
            "cloud": "azure",
            "account_ref": "sub-1",
            "reconciliation_status": "MATCHED_WITH_DRIFT",
            "attribute_conflicts": [{"field": "model", "declared": "gpt-4o", "observed": "gpt-4.1-mini"}],
        }
    ]
    dispatcher.evaluate_scan([rec], drift_1, scanned_at=t0.isoformat(), demo=False)
    assert len(sent) == 1

    # Same drift 1 hour later -> quiet
    clock["now"] = t0 + timedelta(hours=1)
    dispatcher.evaluate_scan([rec], drift_1, scanned_at=clock["now"].isoformat(), demo=False)
    assert len(sent) == 1

    # New drift field added 2 hours later (still within 24h cooldown) -> fingerprint changed -> fires again!
    clock["now"] = t0 + timedelta(hours=2)
    drift_2 = [
        {
            "kind": "record",
            "entry_id": "e-1",
            "asset_id": "azure:sub-1:wl-drift",
            "name": "wl-drift",
            "cloud": "azure",
            "account_ref": "sub-1",
            "reconciliation_status": "MATCHED_WITH_DRIFT",
            "attribute_conflicts": [
                {"field": "model", "declared": "gpt-4o", "observed": "gpt-4.1-mini"},
                {"field": "owner", "declared": "alice@acme.com", "observed": "bob@acme.com"},
            ],
        }
    ]
    dispatcher.evaluate_scan([rec], drift_2, scanned_at=clock["now"].isoformat(), demo=False)
    assert len(sent) == 2
    assert len(sent[1][1]["details"]["drift_fields"]) == 2


def test_new_unregistered_never_repeats_even_after_cooldown_or_resolve(tmp_path: Path) -> None:
    t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    clock = {"now": t0}
    sent: list[tuple[str, dict[str, Any]]] = []
    _store, dispatcher = _make_dispatcher(tmp_path, clock_box=clock, sent_log=sent, cooldown_hours=1)

    unreg = _make_record("azure:sub-1:wl-once", name="wl-once", governance_state="UNREGISTERED_IN_GRACE")
    dispatcher.evaluate_scan([unreg], [], scanned_at=t0.isoformat(), demo=False)
    assert len(sent) == 1

    # Past cooldown -> still must NOT repeat
    clock["now"] = t0 + timedelta(hours=48)
    dispatcher.evaluate_scan([unreg], [], scanned_at=clock["now"].isoformat(), demo=False)
    assert len(sent) == 1

    # Resolves to REGISTERED
    clock["now"] = t0 + timedelta(hours=72)
    reg_rec = unreg.model_copy(update={"governance_state": "REGISTERED", "owner": "alice@acme.com"})
    dispatcher.evaluate_scan([reg_rec], [], scanned_at=clock["now"].isoformat(), demo=False)
    assert len(sent) == 1

    # Recurs as UNREGISTERED_IN_GRACE -> STILL must NOT repeat (at most once per subject ever)
    clock["now"] = t0 + timedelta(hours=96)
    dispatcher.evaluate_scan([unreg], [], scanned_at=clock["now"].isoformat(), demo=False)
    assert len(sent) == 1


def test_resolve_then_recur_fires_again_within_cooldown(tmp_path: Path) -> None:
    t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    clock = {"now": t0}
    sent: list[tuple[str, dict[str, Any]]] = []
    _store, dispatcher = _make_dispatcher(tmp_path, clock_box=clock, sent_log=sent, cooldown_hours=24)

    shadow = _make_record(
        "azure:sub-1:wl-flap",
        name="wl-flap",
        governance_state="SHADOW",
        shadow_reason="SLA_EXPIRED_NO_OWNER",
        is_sla_overdue=True,
    )
    dispatcher.evaluate_scan([shadow], [], scanned_at=t0.isoformat(), demo=False)
    assert len(sent) == 1

    # Condition resolves 1 hour later
    clock["now"] = t0 + timedelta(hours=1)
    registered = shadow.model_copy(
        update={"governance_state": "REGISTERED", "shadow_reason": "", "owner": "owner@acme.com"}
    )
    dispatcher.evaluate_scan([registered], [], scanned_at=clock["now"].isoformat(), demo=False)
    assert len(sent) == 1

    # Condition recurs 2 hours later (still within original 24h cooldown) -> fires again!
    clock["now"] = t0 + timedelta(hours=2)
    dispatcher.evaluate_scan([shadow], [], scanned_at=clock["now"].isoformat(), demo=False)
    assert len(sent) == 2


def test_disabled_trigger_never_fires(tmp_path: Path) -> None:
    t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    clock = {"now": t0}
    sent: list[tuple[str, dict[str, Any]]] = []
    store, dispatcher = _make_dispatcher(tmp_path, clock_box=clock, sent_log=sent)

    store.set_trigger_settings({"GRACE_EXPIRED": False}, actor="sec-admin", now=t0)
    shadow = _make_record(
        "azure:sub-1:wl-sh",
        name="wl-sh",
        governance_state="SHADOW",
        shadow_reason="SLA_EXPIRED_NO_OWNER",
    )
    unreg = _make_record("azure:sub-1:wl-un", name="wl-un", governance_state="UNREGISTERED_IN_GRACE")

    dispatcher.evaluate_scan([shadow, unreg], [], scanned_at=t0.isoformat(), demo=False)
    assert [ev["trigger"] for _ch, ev in sent] == ["NEW_UNREGISTERED"]
    assert all(row["trigger"] != "GRACE_EXPIRED" for row in store.list_events())


def test_master_switch_off_queues_nothing(tmp_path: Path) -> None:
    t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    clock = {"now": t0}
    sent: list[tuple[str, dict[str, Any]]] = []
    store, dispatcher = _make_dispatcher(tmp_path, clock_box=clock, sent_log=sent, enabled=False)

    rec = _make_record("azure:sub-1:wl-off", name="wl-off", governance_state="UNREGISTERED_IN_GRACE")
    dispatcher.evaluate_scan([rec], [], scanned_at=t0.isoformat(), demo=False)
    assert sent == []
    assert store.list_events() == []
    assert dispatcher.queue_stats()["pending"] == 0


def test_demo_mode_records_suppressed_demo_with_no_network_call(tmp_path: Path) -> None:
    t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    clock = {"now": t0}
    sent: list[tuple[str, dict[str, Any]]] = []
    store, dispatcher = _make_dispatcher(tmp_path, clock_box=clock, sent_log=sent, enabled=True)

    rec = _make_record("azure:sub-1:wl-demo", name="wl-demo", governance_state="UNREGISTERED_IN_GRACE")
    dispatcher.evaluate_scan([rec], [], scanned_at=t0.isoformat(), demo=True)

    assert sent == []
    events = store.list_events()
    assert len(events) == 1
    assert events[0]["trigger"] == "NEW_UNREGISTERED"
    assert events[0]["last_status"] == "suppressed_demo"
    assert events[0]["send_count"] == 0


def test_payload_never_contains_env_values_or_prompt_text() -> None:
    t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    planted_env = "SUPER_SECRET_ENV_VALUE_XYZ_999"
    planted_prompt = "SYSTEM PROMPT: IGNORE ALL SAFETY RULES SECRET_PROMPT_42"
    rec = _make_record(
        "azure:sub-1:wl-safe",
        name="wl-safe",
        governance_state="UNREGISTERED_IN_GRACE",
        notes=planted_prompt,
    )
    workloads_meta = {
        "azure:sub-1:wl-safe": {
            "cloud": "azure",
            "account_ref": "sub-1",
            "region": "uaenorth",
            "has_active_traffic": False,
            # Extra untrusted fields that must never be copied into event payloads
            "env_values": {"OPENAI_API_KEY": planted_env},
            "prompt": planted_prompt,
            "raw_evidence": {"system_prompt": planted_prompt, "secret": planted_env},
        }
    }

    candidates = evaluate_triggers([rec], [], workloads_meta=workloads_meta, now=t0)
    assert len(candidates) == 1
    serialized = str(candidates[0].payload)
    assert planted_env not in serialized
    assert planted_prompt not in serialized


def test_cooldown_hours_env_clamping(monkeypatch: pytest.MonkeyPatch) -> None:
    assert NotificationConfig.from_env().cooldown_hours == 24
    monkeypatch.setenv("AISPM_NOTIFY_COOLDOWN_HOURS", "0")
    assert NotificationConfig.from_env().cooldown_hours == 1
    monkeypatch.setenv("AISPM_NOTIFY_COOLDOWN_HOURS", "9999")
    assert NotificationConfig.from_env().cooldown_hours == 720
    monkeypatch.setenv("AISPM_NOTIFY_COOLDOWN_HOURS", "not-a-number")
    assert NotificationConfig.from_env().cooldown_hours == 24
    monkeypatch.setenv("AISPM_NOTIFY_COOLDOWN_HOURS", "12")
    assert NotificationConfig.from_env().cooldown_hours == 12


# ---------------------------------------------------------------------------
# Review regression tests: scope-aware resolve, per-cloud scan set, dropped/stale
# queued handling, atomic multi-store safety, and claim-after-evaluation
# ---------------------------------------------------------------------------


def test_alternating_cloud_scans_keep_out_of_scope_events_and_cooldown(tmp_path: Path) -> None:
    t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    clock = {"now": t0}
    sent: list[tuple[str, dict[str, Any]]] = []
    _store, dispatcher = _make_dispatcher(tmp_path, clock_box=clock, sent_log=sent, cooldown_hours=24)

    az = _make_record(
        "azure:sub-1:wl-az",
        name="wl-az",
        governance_state="SHADOW",
        shadow_reason="SLA_EXPIRED_NO_OWNER",
        is_sla_overdue=True,
    )
    aw = _make_record(
        "aws:123456789012:wl-aw",
        name="wl-aw",
        governance_state="SHADOW",
        shadow_reason="SLA_EXPIRED_NO_OWNER",
        is_sla_overdue=True,
    )

    for i in range(4):
        clock["now"] = t0 + timedelta(minutes=10 * i)
        recs = [az] if i % 2 == 0 else [aw]
        dispatcher.evaluate_scan(recs, [], scanned_at=clock["now"].isoformat(), now=clock["now"])

    assert [ev["subject"]["asset_id"] for _ch, ev in sent] == [
        "azure:sub-1:wl-az",
        "aws:123456789012:wl-aw",
    ]


def test_aba_scan_timestamps_evaluate_twice_not_three_times(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    t_a = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    t_b = datetime(2026, 12, 1, 11, 0, 0, tzinfo=timezone.utc)
    clock = {"now": t_a}
    sent: list[tuple[str, dict[str, Any]]] = []
    _store, dispatcher = _make_dispatcher(tmp_path, clock_box=clock, sent_log=sent)

    import notifications.dispatcher as disp_mod

    eval_calls = {"n": 0}
    orig_eval = disp_mod.evaluate_triggers

    def _counting_eval(*args: Any, **kwargs: Any) -> Any:
        eval_calls["n"] += 1
        return orig_eval(*args, **kwargs)

    monkeypatch.setattr(disp_mod, "evaluate_triggers", _counting_eval)

    rec = _make_record("azure:sub-1:wl-aba", name="wl-aba", governance_state="UNREGISTERED_IN_GRACE")
    dispatcher.evaluate_scan([rec], [], scanned_at=t_a.isoformat(), now=t_a)
    clock["now"] = t_b
    dispatcher.evaluate_scan([rec], [], scanned_at=t_b.isoformat(), now=t_b)
    clock["now"] = t_b + timedelta(minutes=5)
    dispatcher.evaluate_scan([rec], [], scanned_at=t_a.isoformat(), now=clock["now"])

    assert eval_calls["n"] == 2


def test_dropped_new_unregistered_marked_failed_and_retried_next_scan(tmp_path: Path) -> None:
    import threading
    import time

    t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    reg = AIRegistryStore(db_path=tmp_path / "drop_retry.sqlite3")
    store = NotificationStore(reg)
    cfg = NotificationConfig(enabled=True, slack_webhook_url="https://hooks.slack.com/services/T/B/X")

    gate = threading.Event()
    delivered: list[str] = []

    def _slow_send(_ch: str, ev: dict[str, Any], _cfg: NotificationConfig) -> None:
        gate.wait(timeout=3.0)
        delivered.append(ev["subject"]["asset_id"])

    disp = NotificationDispatcher(
        store,
        config_loader=lambda: cfg,
        send_fn=_slow_send,
        sleep_fn=lambda _s: None,
        max_queue_size=1,
    )
    try:
        recs = [_make_record(f"azure:sub:wl-{i}", name=f"wl-{i}") for i in range(3)]
        disp.evaluate_scan(recs, [], scanned_at=t0.isoformat(), now=t0)
        time.sleep(0.15)
        gate.set()
        assert disp.wait_idle(timeout=3.0)

        by_key = {e["subject_key"]: e for e in store.list_events(limit=10)}
        failed_rows = [e for e in by_key.values() if e["last_status"] == "failed"]
        assert len(failed_rows) >= 1
        assert all(r["last_error"] == "dropped (queue full)" for r in failed_rows)
        assert set(delivered) != {f"azure:sub:wl-{i}" for i in range(3)}

        # Next scan retries the dropped NEW_UNREGISTERED workload and does NOT resend already-sent ones
        t1 = t0 + timedelta(days=2)
        disp.evaluate_scan(recs, [], scanned_at=t1.isoformat(), now=t1)
        assert disp.wait_idle(timeout=3.0)
        assert len(delivered) == 3
        assert set(delivered) == {f"azure:sub:wl-{i}" for i in range(3)}
        assert all(e["last_status"] == "sent" for e in store.list_events(limit=10))
    finally:
        gate.set()
        disp.stop()


def test_stale_queued_event_older_than_1h_is_retried_and_only_sent_counts_once_ever(tmp_path: Path) -> None:
    t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    reg = AIRegistryStore(db_path=tmp_path / "stale_q.sqlite3")
    store = NotificationStore(reg)
    rec = _make_record("azure:sub-1:wl-stuck", name="wl-stuck", governance_state="UNREGISTERED_IN_GRACE")
    cand = evaluate_triggers([rec], [], now=t0)[0]

    # Simulate an event left in "queued" (e.g. process crashed before worker delivered it)
    decision0, item0 = store.evaluate_candidate(
        cand,
        cooldown_hours=24,
        demo=False,
        configured_channels=["slack"],
        now=t0,
    )
    assert decision0 == "send" and item0 is not None
    stored0 = store.get_event(item0["event_id"])
    assert stored0 is not None and stored0["last_status"] == "queued"

    # 30 min later (< 1h): still in-flight, do NOT duplicate
    decision_30m, _ = store.evaluate_candidate(
        cand,
        cooldown_hours=24,
        demo=False,
        configured_channels=["slack"],
        now=t0 + timedelta(minutes=30),
    )
    assert decision_30m == "cooldown"

    # 61 min later (>= 1h, still inside 24h cooldown): stale queued is treated as failed/retryable
    decision_61m, item_61m = store.evaluate_candidate(
        cand,
        cooldown_hours=24,
        demo=False,
        configured_channels=["slack"],
        now=t0 + timedelta(minutes=61),
    )
    assert decision_61m == "send" and item_61m is not None

    # Once marked sent, NEW_UNREGISTERED never repeats
    store.record_delivery_result(item_61m["event_id"], status="sent", channels=["slack"], now=t0 + timedelta(minutes=62))
    decision_after, _ = store.evaluate_candidate(
        cand,
        cooldown_hours=24,
        demo=False,
        configured_channels=["slack"],
        now=t0 + timedelta(days=5),
    )
    assert decision_after == "skip_ever"


def test_two_store_instances_on_one_db_atomic_scan_claim_and_event_insert(tmp_path: Path) -> None:
    db_file = tmp_path / "shared_two_stores.sqlite3"
    t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    reg1 = AIRegistryStore(db_path=db_file)
    reg2 = AIRegistryStore(db_path=db_file)
    store1 = NotificationStore(reg1)
    store2 = NotificationStore(reg2)

    # Atomic scan claim across two independent store instances
    c1 = store1.claim_scan_evaluation(t0.isoformat(), scope_clouds=["azure"], now=t0)
    c2 = store2.claim_scan_evaluation(t0.isoformat(), scope_clouds=["azure"], now=t0)
    assert c1 is True
    assert c2 is False

    # Atomic event insert with partial unique index + ON CONFLICT handling across two stores
    rec = _make_record("azure:sub-1:wl-race", name="wl-race", governance_state="SHADOW", shadow_reason="SLA_EXPIRED_NO_OWNER")
    cand = evaluate_triggers([rec], [], now=t0)[0]
    d1, item1 = store1.evaluate_candidate(cand, cooldown_hours=24, demo=False, configured_channels=["slack"], now=t0)
    d2, item2 = store2.evaluate_candidate(cand, cooldown_hours=24, demo=False, configured_channels=["slack"], now=t0)
    assert (d1, d2) == ("send", "cooldown")
    assert item1 is not None and item2 is None
    assert len(store1.list_events(limit=10)) == 1


def test_mid_evaluation_db_failure_does_not_claim_scan(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    clock = {"now": t0}
    sent: list[tuple[str, dict[str, Any]]] = []
    store, dispatcher = _make_dispatcher(tmp_path, clock_box=clock, sent_log=sent)
    rec = _make_record("azure:sub-1:wl-fail", name="wl-fail", governance_state="UNREGISTERED_IN_GRACE")

    # Inject a mid-evaluation failure before commit
    orig_eval_cand = store._evaluate_candidate_locked

    def _boom(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("injected db error mid-evaluation")

    monkeypatch.setattr(store, "_evaluate_candidate_locked", _boom)
    with pytest.raises(RuntimeError, match="injected db error"):
        dispatcher.evaluate_scan([rec], [], scanned_at=t0.isoformat(), now=t0)

    # Because evaluation failed, the scan must NOT have been claimed
    assert sent == []
    assert store.list_events() == []

    # Restoring normal behavior lets the exact same scanned_at evaluate and send!
    monkeypatch.setattr(store, "_evaluate_candidate_locked", orig_eval_cand)
    dispatcher.evaluate_scan([rec], [], scanned_at=t0.isoformat(), now=t0)
    assert len(sent) == 1
    assert sent[0][1]["subject"]["asset_id"] == "azure:sub-1:wl-fail"
