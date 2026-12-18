"""Offline FastAPI integration tests for stakeholder notification endpoints and scan wiring."""

from __future__ import annotations

import logging
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import demo_replay
import main as connector_main
from analyzer.benchmark_engine import build_posture_summary
from config import NotificationConfig
from history_store import ScanHistoryStore
from models import DiscoveredWorkload, PostureSummary
from notifications.events import TRIGGERS
from registry_store import AIRegistryStore

TEST_ADMIN_TOKEN = "test-notify-admin-secret-token"
ADMIN_HEADER = {"X-Registry-Admin-Token": TEST_ADMIN_TOKEN}
TEST_SUB_ID = "a1b2c3d4-0000-4000-8000-000000000001"

_ENV_VARS_TO_CLEAR = (
    "REGISTRY_ADMIN_TOKEN",
    "AISPM_OWNER_TAG_REGISTERS",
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
def _isolate_notify_api(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for var in _ENV_VARS_TO_CLEAR:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(connector_main, "DEFAULT_DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(connector_main, "_code_cicd_cache", None)
    monkeypatch.setattr(connector_main, "_code_cicd_cache_loaded", False)
    monkeypatch.setattr(connector_main, "_last_platform", None)
    monkeypatch.setattr(connector_main, "_last_arm_data", None)
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    connector_main._invalidate_normalized_cache()


def _make_workload(
    wid: str,
    *,
    name: str | None = None,
    call_count_24h: int = 0,
    raw_evidence: dict[str, Any] | None = None,
) -> DiscoveredWorkload:
    wl_name = name or wid
    rid = f"/subscriptions/{TEST_SUB_ID}/resourceGroups/rg-ai/providers/Microsoft.App/containerApps/{wl_name}"
    return DiscoveredWorkload(
        id=wid,
        name=wl_name,
        resource_id=rid,
        resource_type="microsoft.app/containerapps",
        location="uaenorth",
        workload_kind="NON_AGENT_LLM_APP",
        cloud="azure",
        is_agent=False,
        models=["gpt-4.1-mini"],
        providers=["azure.ai.openai"],
        tags={},
        call_count_24h=call_count_24h,
        raw_evidence=raw_evidence or {},
    )


def _make_summary(
    sample_config: Any,
    sample_identity: Any,
    workloads: list[DiscoveredWorkload],
    *,
    scanned_at: str,
) -> PostureSummary:
    summary = build_posture_summary(sample_config, sample_identity, workloads)
    return summary.model_copy(update={"scanned_at": scanned_at})


def _wire_live_stores(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    summary: PostureSummary,
) -> tuple[ScanHistoryStore, AIRegistryStore]:
    history = ScanHistoryStore(db_path=tmp_path / "history.sqlite3", max_history=10)
    history.record_scan(summary)
    reg = AIRegistryStore(db_path=tmp_path / "registry.sqlite3")
    monkeypatch.setattr(connector_main, "_live_posture", summary)
    monkeypatch.setattr(connector_main, "load_or_scan", lambda cloud=None: summary)
    connector_main.app.state.history_store = history
    connector_main.app.state.registry_store = reg
    return history, reg


def _clear_store_overrides() -> None:
    for attr in ("history_store", "registry_store", "demo_history_store", "demo_registry_store"):
        setattr(connector_main.app.state, attr, None)
    connector_main._stop_notification_dispatchers()
    connector_main._invalidate_normalized_cache()


# ---------------------------------------------------------------------------
# 1. Status shape & triggers PUT auth (403 without token; works in demo without)
# ---------------------------------------------------------------------------


def test_status_shape_and_triggers_put_admin_token_enforcement(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    t0 = datetime(2026, 12, 18, 10, 0, 0, tzinfo=timezone.utc)
    summary = _make_summary(sample_config, sample_identity, [_make_workload("wl-1")], scanned_at=t0.isoformat())
    _wire_live_stores(tmp_path, monkeypatch, summary)
    try:
        with TestClient(connector_main.app) as client:
            st = client.get("/api/notifications/status")
            assert st.status_code == 200
            body = st.json()
            assert body["enabled"] is False
            assert body["demo"] is False
            assert body["cooldown_hours"] == 24
            assert body["queue"] == {"pending": 0, "dropped": 0}
            assert body["channels"] == [
                {"name": "slack", "configured": False},
                {"name": "teams", "configured": False},
                {"name": "webhook", "configured": False},
                {"name": "email", "configured": False},
            ]
            assert body["triggers"] == {t: True for t in TRIGGERS}

            # REGISTRY_ADMIN_TOKEN unset -> PUT triggers returns 403
            r_unset = client.put(
                "/api/notifications/triggers",
                json={"triggers": {"NEW_UNREGISTERED": False}, "actor": "sec"},
                headers=ADMIN_HEADER,
            )
            assert r_unset.status_code == 403

            # Set token -> missing or wrong token returns 403
            monkeypatch.setenv("REGISTRY_ADMIN_TOKEN", TEST_ADMIN_TOKEN)
            assert (
                client.put(
                    "/api/notifications/triggers",
                    json={"triggers": {"NEW_UNREGISTERED": False}, "actor": "sec"},
                ).status_code
                == 403
            )
            assert (
                client.put(
                    "/api/notifications/triggers",
                    json={"triggers": {"NEW_UNREGISTERED": False}, "actor": "sec"},
                    headers={"X-Registry-Admin-Token": "wrong"},
                ).status_code
                == 403
            )

            # Valid token -> 200 and returns updated status
            ok = client.put(
                "/api/notifications/triggers",
                json={"triggers": {"NEW_UNREGISTERED": False}, "actor": "sec-lead"},
                headers=ADMIN_HEADER,
            )
            assert ok.status_code == 200
            assert ok.json()["triggers"]["NEW_UNREGISTERED"] is False
            assert ok.json()["triggers"]["GRACE_EXPIRED"] is True

            # Persists on subsequent GET status
            assert client.get("/api/notifications/status").json()["triggers"]["NEW_UNREGISTERED"] is False

            # Unknown trigger -> 422
            bad = client.put(
                "/api/notifications/triggers",
                json={"triggers": {"NO_SUCH_TRIGGER": False}, "actor": "sec"},
                headers=ADMIN_HEADER,
            )
            assert bad.status_code == 422
    finally:
        _clear_store_overrides()


def test_demo_mode_triggers_put_and_test_work_without_admin_token_and_no_toctou(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    t0 = datetime(2026, 12, 18, 10, 0, 0, tzinfo=timezone.utc)
    summary = _make_summary(sample_config, sample_identity, [_make_workload("wl-demo")], scanned_at=t0.isoformat())
    _wire_live_stores(tmp_path, monkeypatch, summary)
    demo_hist = ScanHistoryStore(db_path=tmp_path / "demo_hist.sqlite3", max_history=10)
    demo_hist.record_scan(summary)
    demo_reg = AIRegistryStore(db_path=tmp_path / "demo_reg.sqlite3")
    connector_main.app.state.demo_history_store = demo_hist
    connector_main.app.state.demo_registry_store = demo_reg

    try:
        with TestClient(connector_main.app) as client:
            # Flip demo -> live after first is_demo_mode() call: must stay isolated to demo store
            calls = {"n": 0}

            def flip_demo_to_live() -> bool:
                calls["n"] += 1
                return calls["n"] == 1

            monkeypatch.setattr(demo_replay, "is_demo_mode", flip_demo_to_live)
            res = client.put(
                "/api/notifications/triggers",
                json={"triggers": {"APPROVED_DRIFT": False}, "actor": "demo-user"},
            )
            assert res.status_code == 200
            assert calls["n"] == 1
            assert res.json()["demo"] is True
            assert res.json()["triggers"]["APPROVED_DRIFT"] is False
            # Live store was NOT modified!
            assert connector_main.get_notification_store(demo=False).get_trigger_settings()["APPROVED_DRIFT"] is True

            # Test endpoint in demo mode -> returns suppressed_demo without token and without network call
            monkeypatch.setattr(demo_replay, "is_demo_mode", lambda: True)
            test_res = client.post("/api/notifications/test", json={"channel": "slack", "actor": "demo-user"})
            assert test_res.status_code == 200
            assert test_res.json() == {"channel": "slack", "status": "suppressed_demo"}

            # Scan evaluation in demo mode records suppressed_demo events with zero network calls
            demo_calls = {"n": 0}
            connector_main.get_notification_dispatcher(demo=True).set_send_fn(
                lambda _ch, _ev, _cfg: demo_calls.__setitem__("n", demo_calls["n"] + 1)
            )
            assert client.get("/api/registry").status_code == 200
            demo_events = client.get("/api/notifications/events").json()["events"]
            assert demo_calls["n"] == 0
            assert len(demo_events) >= 1
            assert all(ev["last_status"] == "suppressed_demo" for ev in demo_events)
    finally:
        _clear_store_overrides()


# ---------------------------------------------------------------------------
# 2. Evaluation happens once per distinct scanned_at
# ---------------------------------------------------------------------------


def test_evaluation_happens_once_per_distinct_scanned_at(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    monkeypatch.setenv("AISPM_NOTIFICATIONS_ENABLED", "true")
    monkeypatch.setenv("AISPM_NOTIFY_SLACK_WEBHOOK_URL", "https://hooks.slack.com/services/T/B/X")

    t1 = datetime(2026, 12, 18, 10, 0, 0, tzinfo=timezone.utc)
    t2 = t1 + timedelta(hours=1)
    s1 = _make_summary(sample_config, sample_identity, [_make_workload("wl-once")], scanned_at=t1.isoformat())
    s2 = _make_summary(sample_config, sample_identity, [_make_workload("wl-once")], scanned_at=t2.isoformat())
    current = {"summary": s1}

    history = ScanHistoryStore(db_path=tmp_path / "hist_once.sqlite3", max_history=10)
    history.record_scan(s1)
    reg = AIRegistryStore(db_path=tmp_path / "reg_once.sqlite3")
    monkeypatch.setattr(connector_main, "_live_posture", s1)
    monkeypatch.setattr(connector_main, "load_or_scan", lambda cloud=None: current["summary"])
    connector_main.app.state.history_store = history
    connector_main.app.state.registry_store = reg

    from notifications.events import evaluate_triggers as orig_eval

    eval_calls = {"n": 0}

    def counting_eval(*args: Any, **kwargs: Any) -> Any:
        eval_calls["n"] += 1
        return orig_eval(*args, **kwargs)

    monkeypatch.setattr("notifications.dispatcher.evaluate_triggers", counting_eval)

    try:
        disp = connector_main.get_notification_dispatcher(demo=False)
        disp.set_send_fn(lambda _ch, _ev, _cfg: None)

        with TestClient(connector_main.app) as client:
            assert client.get("/api/registry").status_code == 200
            assert client.get("/api/registry").status_code == 200
            assert eval_calls["n"] == 1

            # Even after invalidating the normalized cache, the SAME scanned_at must not re-evaluate
            connector_main._invalidate_normalized_cache()
            assert client.get("/api/registry").status_code == 200
            assert eval_calls["n"] == 1

            # Distinct scanned_at DOES evaluate once
            current["summary"] = s2
            history.record_scan(s2)
            connector_main._invalidate_normalized_cache()
            assert client.get("/api/registry").status_code == 200
            assert eval_calls["n"] == 2
    finally:
        _clear_store_overrides()


# ---------------------------------------------------------------------------
# 3. Test endpoint per channel & events newest first
# ---------------------------------------------------------------------------


def test_test_endpoint_per_channel_and_events_newest_first(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    monkeypatch.setenv("REGISTRY_ADMIN_TOKEN", TEST_ADMIN_TOKEN)
    monkeypatch.setenv("AISPM_NOTIFICATIONS_ENABLED", "true")
    monkeypatch.setenv("AISPM_NOTIFY_SLACK_WEBHOOK_URL", "https://hooks.slack.com/services/T/B/SLACK")
    monkeypatch.setenv("AISPM_NOTIFY_TEAMS_WEBHOOK_URL", "https://prod.logic.azure.com/workflows/TEAMS")
    monkeypatch.setenv("AISPM_NOTIFY_WEBHOOK_URL", "https://receiver.example.com/webhook")
    monkeypatch.setenv("AISPM_NOTIFY_WEBHOOK_SECRET", "whsec_api_test_secret")
    monkeypatch.setenv("AISPM_NOTIFY_SMTP_HOST", "smtp.acme.example")
    monkeypatch.setenv("AISPM_NOTIFY_SMTP_FROM", "alerts@truvan.example")
    monkeypatch.setenv("AISPM_NOTIFY_SMTP_TO", "sec@acme.com")

    t0 = datetime(2026, 12, 18, 10, 0, 0, tzinfo=timezone.utc)
    clock = {"now": t0}
    monkeypatch.setattr(connector_main, "_utc_now", lambda: clock["now"])

    s1 = _make_summary(sample_config, sample_identity, [_make_workload("wl-first")], scanned_at=t0.isoformat())
    current = {"summary": s1}
    history, reg = _wire_live_stores(tmp_path, monkeypatch, s1)
    monkeypatch.setattr(connector_main, "load_or_scan", lambda cloud=None: current["summary"])

    sent_channels: list[str] = []

    try:
        disp = connector_main.get_notification_dispatcher(demo=False)
        disp.set_send_fn(lambda ch, _ev, _cfg: sent_channels.append(ch))

        with TestClient(connector_main.app) as client:
            # Admin token required for /api/notifications/test in live mode
            assert client.post("/api/notifications/test", json={"channel": "slack"}).status_code == 403

            for ch in ("slack", "teams", "webhook", "email"):
                res = client.post(
                    "/api/notifications/test",
                    json={"channel": ch, "actor": "admin"},
                    headers=ADMIN_HEADER,
                )
                assert res.status_code == 200
                assert res.json() == {"channel": ch, "status": "sent"}
            assert sent_channels == ["slack", "teams", "webhook", "email"]

            # Invalid channel -> 422
            assert (
                client.post(
                    "/api/notifications/test",
                    json={"channel": "pagerduty", "actor": "admin"},
                    headers=ADMIN_HEADER,
                ).status_code
                == 422
            )

            # Unconfigured channel -> failed status without network call
            monkeypatch.delenv("AISPM_NOTIFY_SLACK_WEBHOOK_URL", raising=False)
            unconf = client.post(
                "/api/notifications/test",
                json={"channel": "slack", "actor": "admin"},
                headers=ADMIN_HEADER,
            )
            assert unconf.status_code == 200
            assert unconf.json()["channel"] == "slack"
            assert unconf.json()["status"] == "failed"
            assert unconf.json().get("error")
            monkeypatch.setenv("AISPM_NOTIFY_SLACK_WEBHOOK_URL", "https://hooks.slack.com/services/T/B/SLACK")

            # Produce two events at t0 and t0 + 10m -> /events returns newest first
            assert client.get("/api/registry").status_code == 200
            assert disp.wait_idle(timeout=3.0)

            t1 = t0 + timedelta(minutes=10)
            clock["now"] = t1
            s2 = _make_summary(
                sample_config,
                sample_identity,
                [_make_workload("wl-first"), _make_workload("wl-second")],
                scanned_at=t1.isoformat(),
            )
            current["summary"] = s2
            history.record_scan(s2)
            connector_main._invalidate_normalized_cache()
            assert client.get("/api/registry").status_code == 200
            assert disp.wait_idle(timeout=3.0)

            ev_res = client.get("/api/notifications/events?limit=100")
            assert ev_res.status_code == 200
            events = ev_res.json()["events"]
            assert len(events) == 2
            assert events[0]["subject_key"].endswith(":wl-second")
            assert events[1]["subject_key"].endswith(":wl-first")
    finally:
        _clear_store_overrides()


# ---------------------------------------------------------------------------
# 4. Non-blocking dispatcher (sender sleeps 2 s; request returns fast)
# ---------------------------------------------------------------------------


def test_dispatcher_never_blocks_request_when_sender_sleeps_2s(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    monkeypatch.setenv("AISPM_NOTIFICATIONS_ENABLED", "true")
    monkeypatch.setenv("AISPM_NOTIFY_SLACK_WEBHOOK_URL", "https://hooks.slack.com/services/T/B/SLOW")

    t0 = datetime(2026, 12, 18, 10, 0, 0, tzinfo=timezone.utc)
    summary = _make_summary(sample_config, sample_identity, [_make_workload("wl-slow")], scanned_at=t0.isoformat())
    _wire_live_stores(tmp_path, monkeypatch, summary)

    started = threading.Event()
    finished = threading.Event()

    def _slow_send(_ch: str, _ev: dict[str, Any], _cfg: NotificationConfig) -> None:
        started.set()
        time.sleep(2.0)
        finished.set()

    try:
        disp = connector_main.get_notification_dispatcher(demo=False)
        disp.set_send_fn(_slow_send)

        with TestClient(connector_main.app) as client:
            t_start = time.monotonic()
            res = client.get("/api/registry")
            elapsed = time.monotonic() - t_start
            assert res.status_code == 200
            assert elapsed < 1.0, f"GET /api/registry blocked for {elapsed:.2f}s"
            assert started.wait(timeout=1.5)
            assert not finished.is_set()
            assert finished.wait(timeout=4.0)
            assert disp.wait_idle(timeout=2.0)
    finally:
        _clear_store_overrides()


# ---------------------------------------------------------------------------
# 5. Zero secret / channel URL / SMTP password / prompt leakage across API, logs, DB
# ---------------------------------------------------------------------------


def test_no_secret_url_password_or_prompt_leaks_in_api_logs_or_db(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
    caplog: pytest.LogCaptureFixture,
) -> None:
    secrets = {
        "slack_url": "https://hooks.slack.com/services/TSECRET/BSECRET/SLACKSECRET99",
        "teams_url": "https://prod.logic.azure.com/workflows/TEAMSSECRET88/triggers",
        "webhook_url": "https://webhook.acme.example/ingest/HOOKPATH77",
        "webhook_secret": "whsec_ULTRA_SECRET_KEY_66",
        "smtp_password": "SMTP_PASSWORD_SECRET_55",
        "smtp_to": "private-ciso-list@acme.example",
        "prompt": "RAW_USER_PROMPT_NEVER_LOG_44",
    }

    monkeypatch.setenv("REGISTRY_ADMIN_TOKEN", TEST_ADMIN_TOKEN)
    monkeypatch.setenv("AISPM_NOTIFICATIONS_ENABLED", "true")
    monkeypatch.setenv("AISPM_NOTIFY_SLACK_WEBHOOK_URL", secrets["slack_url"])
    monkeypatch.setenv("AISPM_NOTIFY_TEAMS_WEBHOOK_URL", secrets["teams_url"])
    monkeypatch.setenv("AISPM_NOTIFY_WEBHOOK_URL", secrets["webhook_url"])
    monkeypatch.setenv("AISPM_NOTIFY_WEBHOOK_SECRET", secrets["webhook_secret"])
    monkeypatch.setenv("AISPM_NOTIFY_SMTP_HOST", "smtp.acme.example")
    monkeypatch.setenv("AISPM_NOTIFY_SMTP_USERNAME", "smtp-user")
    monkeypatch.setenv("AISPM_NOTIFY_SMTP_PASSWORD", secrets["smtp_password"])
    monkeypatch.setenv("AISPM_NOTIFY_SMTP_FROM", "alerts@truvan.example")
    monkeypatch.setenv("AISPM_NOTIFY_SMTP_TO", secrets["smtp_to"])

    t0 = datetime(2026, 12, 18, 10, 0, 0, tzinfo=timezone.utc)
    wl = _make_workload("wl-leak-check", raw_evidence={"prompt": secrets["prompt"]})
    summary = _make_summary(sample_config, sample_identity, [wl], scanned_at=t0.isoformat())
    _history, reg = _wire_live_stores(tmp_path, monkeypatch, summary)

    def _failing_leaky_send(ch: str, _ev: dict[str, Any], _cfg: NotificationConfig) -> None:
        raise RuntimeError(
            f"channel {ch} failed url={secrets['slack_url']} {secrets['teams_url']} "
            f"{secrets['webhook_url']} secret={secrets['webhook_secret']} pwd={secrets['smtp_password']}"
        )

    try:
        disp = connector_main.get_notification_dispatcher(demo=False)
        disp.set_send_fn(_failing_leaky_send)
        disp.set_sleep_fn(lambda _s: None)

        with caplog.at_level(logging.DEBUG):
            with TestClient(connector_main.app) as client:
                assert client.get("/api/registry").status_code == 200
                assert disp.wait_idle(timeout=3.0)

                status_res = client.get("/api/notifications/status")
                events_res = client.get("/api/notifications/events")
                test_res = client.post(
                    "/api/notifications/test",
                    json={"channel": "webhook", "actor": "admin"},
                    headers=ADMIN_HEADER,
                )
                assert status_res.status_code == 200
                assert events_res.status_code == 200
                assert test_res.status_code == 200

                for label, text in (
                    ("status", status_res.text),
                    ("events", events_res.text),
                    ("test", test_res.text),
                    ("logs", caplog.text),
                ):
                    for key, val in secrets.items():
                        assert val not in text, f"Leaked {key} in {label}"

        # Check every table and cell in SQLite DB
        with sqlite3.connect(reg.db_path) as conn:
            tables = [
                row[0]
                for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
            ]
            for tbl in tables:
                for db_row in conn.execute(f"SELECT * FROM {tbl}").fetchall():
                    for cell in db_row:
                        cell_str = str(cell) if cell is not None else ""
                        for key, val in secrets.items():
                            assert val not in cell_str, f"Leaked {key} in DB table {tbl}"
    finally:
        _clear_store_overrides()


# ---------------------------------------------------------------------------
# 6. Review regression tests: demo ?cloud=aws, notifier exception logging,
#    send_test when disabled, unused import cleanup
# ---------------------------------------------------------------------------


def test_repeated_demo_aws_posture_gets_do_not_add_suppressed_rows(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if not demo_replay.aws_demo_available():
        pytest.skip("AWS demo fixture not bundled")
    t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    clock = {"now": t0}
    monkeypatch.setattr(connector_main, "_utc_now", lambda: clock["now"])
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: True)
    demo_hist = ScanHistoryStore(db_path=tmp_path / "demo_aws_hist.sqlite3", max_history=10)
    demo_reg = AIRegistryStore(db_path=tmp_path / "demo_aws_reg.sqlite3")
    connector_main.app.state.demo_history_store = demo_hist
    connector_main.app.state.demo_registry_store = demo_reg

    from notifications.events import evaluate_triggers as orig_eval

    eval_calls = {"n": 0}

    def _counting_eval(*args: Any, **kwargs: Any) -> Any:
        eval_calls["n"] += 1
        return orig_eval(*args, **kwargs)

    monkeypatch.setattr("notifications.dispatcher.evaluate_triggers", _counting_eval)
    try:
        with TestClient(connector_main.app) as client:
            assert client.get("/api/posture?cloud=aws").status_code == 200
            first_events = client.get("/api/notifications/events?limit=500").json()["events"]
            first_count = len(first_events)
            assert first_count > 0
            assert eval_calls["n"] == 1

            # Repeated AWS demo GETs must NOT re-evaluate or add suppressed_demo rows
            for _ in range(3):
                assert client.get("/api/posture?cloud=aws").status_code == 200
            assert eval_calls["n"] == 1
            assert len(client.get("/api/notifications/events?limit=500").json()["events"]) == first_count

            # Advance clock past 72h grace so GRACE_EXPIRED is active, then alternate AWS & Azure demo GETs
            clock["now"] = t0 + timedelta(hours=80)
            connector_main._invalidate_normalized_cache()
            assert client.get("/api/posture?cloud=azure").status_code == 200
            after_first_pair = len(client.get("/api/notifications/events?limit=500").json()["events"])

            for _ in range(3):
                assert client.get("/api/posture?cloud=aws").status_code == 200
                assert client.get("/api/posture?cloud=azure").status_code == 200
            final_count = len(client.get("/api/notifications/events?limit=500").json()["events"])
            assert final_count == after_first_pair
    finally:
        _clear_store_overrides()


def test_main_notifier_failure_logs_warning_with_exception_type_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setenv("AISPM_NOTIFICATIONS_ENABLED", "true")
    t0 = datetime(2026, 12, 18, 10, 0, 0, tzinfo=timezone.utc)
    summary = _make_summary(sample_config, sample_identity, [_make_workload("wl-log")], scanned_at=t0.isoformat())
    _wire_live_stores(tmp_path, monkeypatch, summary)

    secret_url = "https://hooks.slack.com/services/TSECRET/BSECRET/NEVERLOG"
    disp = connector_main.get_notification_dispatcher(demo=False)

    def _boom(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError(f"boom while calling {secret_url}")

    monkeypatch.setattr(disp, "evaluate_scan", _boom)
    try:
        with caplog.at_level(logging.WARNING, logger="notifications"):
            with TestClient(connector_main.app) as client:
                assert client.get("/api/registry").status_code == 200
        assert "RuntimeError" in caplog.text
        assert secret_url not in caplog.text
        assert "NEVERLOG" not in caplog.text
    finally:
        _clear_store_overrides()


def test_send_test_works_while_notifications_disabled_with_admin_token(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    # AISPM_NOTIFICATIONS_ENABLED is deliberately unset (False)
    monkeypatch.setenv("REGISTRY_ADMIN_TOKEN", TEST_ADMIN_TOKEN)
    monkeypatch.setenv("AISPM_NOTIFY_SLACK_WEBHOOK_URL", "https://hooks.slack.com/services/T/B/PRECHECK")

    t0 = datetime(2026, 12, 18, 10, 0, 0, tzinfo=timezone.utc)
    summary = _make_summary(sample_config, sample_identity, [_make_workload("wl-pre")], scanned_at=t0.isoformat())
    _wire_live_stores(tmp_path, monkeypatch, summary)
    sent: list[str] = []
    try:
        disp = connector_main.get_notification_dispatcher(demo=False)
        disp.set_send_fn(lambda ch, _ev, _cfg: sent.append(ch))

        with TestClient(connector_main.app) as client:
            assert client.get("/api/notifications/status").json()["enabled"] is False
            # Still requires admin token
            assert client.post("/api/notifications/test", json={"channel": "slack"}).status_code == 403
            # Works with admin token even while master switch is off
            res = client.post(
                "/api/notifications/test",
                json={"channel": "slack", "actor": "admin"},
                headers=ADMIN_HEADER,
            )
            assert res.status_code == 200
            assert res.json() == {"channel": "slack", "status": "sent"}
            assert sent == ["slack"]
    finally:
        _clear_store_overrides()


def test_main_does_not_import_unused_evaluate_triggers() -> None:
    assert not hasattr(connector_main, "evaluate_triggers")
