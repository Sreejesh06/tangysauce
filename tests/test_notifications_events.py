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
    assert set(by_trigger.keys()) == set(TRIGGERS)
    assert by_trigger["NEW_UNREGISTERED"]["severity"] == "info"
    assert by_trigger["GRACE_EXPIRED"]["severity"] == "high"
    assert by_trigger["RETIRED_OR_REJECTED_ACTIVE"]["severity"] == "high"
    assert by_trigger["POSSIBLY_RETIRED"]["severity"] == "warning"
    assert by_trigger["APPROVED_DRIFT"]["severity"] == "warning"

    assert by_trigger["NEW_UNREGISTERED"]["studio_url"] == (
        "https://studio.truvan.example/?tab=registry&asset=azure:sub-1:wl-new"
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
