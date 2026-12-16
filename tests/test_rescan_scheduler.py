"""Offline tests for the periodic rescan scheduler, config parsing, and FastAPI lifecycle."""

from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from fastapi.testclient import TestClient

import config as connector_config
import demo_replay
import main as connector_main
from history_store import ScanHistoryStore
from rescan_scheduler import RescanScheduler

EXPECTED_STATUS_KEYS = {
    "enabled",
    "interval_minutes",
    "last_run_at",
    "next_run_at",
    "last_status",
    "last_error",
    "runs",
    "skipped",
}


class FakeClock:
    """Deterministic UTC clock for scheduler unit tests."""

    def __init__(self, start: datetime | None = None) -> None:
        self._now = start or datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)
        self._lock = threading.Lock()

    def __call__(self) -> datetime:
        with self._lock:
            return self._now

    def advance(self, seconds: float) -> datetime:
        with self._lock:
            self._now = self._now + timedelta(seconds=seconds)
            return self._now


class SteppableEvent:
    """Fake EventLike that lets tests advance one scheduler tick at a time with zero sleeps."""

    def __init__(self, clock: FakeClock) -> None:
        self._clock = clock
        self._cond = threading.Condition()
        self._stopped = False
        self._permits = 0
        self.waits: list[float] = []
        self._waiting = False

    def is_set(self) -> bool:
        with self._cond:
            return self._stopped

    def set(self) -> None:
        with self._cond:
            self._stopped = True
            self._cond.notify_all()

    def clear(self) -> None:
        with self._cond:
            self._stopped = False
            self._permits = 0

    def wait(self, timeout: float | None = None) -> bool:
        delay = float(timeout or 0.0)
        with self._cond:
            self.waits.append(delay)
            self._waiting = True
            self._cond.notify_all()
            while not self._stopped and self._permits == 0:
                self._cond.wait(timeout=2.0)
            self._waiting = False
            if self._stopped:
                return True
            self._permits -= 1
            self._clock.advance(delay)
            return False

    def wait_until_parked(self, expected_waits: int, timeout: float = 2.0) -> None:
        deadline = time.monotonic() + timeout
        with self._cond:
            while len(self.waits) < expected_waits or not self._waiting:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(
                        f"Timed out waiting for scheduler wait #{expected_waits} (saw {len(self.waits)})"
                    )
                self._cond.wait(timeout=remaining)

    def release_tick(self) -> None:
        with self._cond:
            self._permits += 1
            self._cond.notify_all()


@pytest.fixture
def isolated_scheduler_app(tmp_path, monkeypatch):
    """Isolate env vars, demo mode, SQLite store, and scheduler globals around FastAPI tests."""
    monkeypatch.delenv(connector_config.RESCAN_INTERVAL_ENV, raising=False)
    monkeypatch.delenv(connector_config.RESCAN_CLOUD_ENV, raising=False)
    monkeypatch.setenv("AISPM_DEMO_MODE", "")
    monkeypatch.delenv("AISPM_PLATFORM", raising=False)

    demo_replay.set_demo_mode(None)
    monkeypatch.setattr(connector_main, "_live_posture", None)
    monkeypatch.setattr(connector_main, "_demo_posture", None)
    monkeypatch.setattr(connector_main, "_rescan_scheduler", None)
    monkeypatch.setattr(connector_main, "_scheduled_rescan_error", None)

    test_store = ScanHistoryStore(db_path=tmp_path / "sched_history.sqlite3", max_history=10)
    connector_main.app.state.history_store = test_store
    connector_main.app.state.demo_history_store = ScanHistoryStore(
        db_path=tmp_path / "sched_demo_history.sqlite3", max_history=10
    )
    connector_main.app.state.rescan_scheduler = None
    connector_main.app.state.scheduled_rescan_callback = None

    try:
        yield
    finally:
        connector_main._stop_rescan_scheduler()
        connector_main._rescan_scheduler = None
        connector_main.app.state.history_store = None
        connector_main.app.state.demo_history_store = None
        connector_main.app.state.rescan_scheduler = None
        connector_main.app.state.scheduled_rescan_callback = None
        demo_replay.set_demo_mode(None)


# --------------------------------------------------------------------------- #
# Config helpers
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "raw,expected",
    [
        (None, 0),
        ("", 0),
        ("0", 0),
        ("-5", 0),
        ("not-a-number", 0),
        ("1", 5),
        ("2", 5),
        ("4", 5),
        ("5", 5),
        ("15", 15),
        (" 60 ", 60),
    ],
)
def test_rescan_interval_config_default_clamping_and_invalid(monkeypatch, raw, expected):
    if raw is None:
        monkeypatch.delenv(connector_config.RESCAN_INTERVAL_ENV, raising=False)
    else:
        monkeypatch.setenv(connector_config.RESCAN_INTERVAL_ENV, raw)
    assert connector_config.get_rescan_interval_minutes() == expected


@pytest.mark.parametrize(
    "raw,expected",
    [
        (None, None),
        ("", None),
        ("azure", "azure"),
        ("AWS", "aws"),
        ("  gcp ", "gcp"),
        ("all", "all"),
        ("invalid-cloud", None),
    ],
)
def test_rescan_cloud_config_parsing(monkeypatch, raw, expected):
    if raw is None:
        monkeypatch.delenv(connector_config.RESCAN_CLOUD_ENV, raising=False)
    else:
        monkeypatch.setenv(connector_config.RESCAN_CLOUD_ENV, raw)
    assert connector_config.get_rescan_cloud() == expected


# --------------------------------------------------------------------------- #
# RescanScheduler unit tests
# --------------------------------------------------------------------------- #
def test_scheduler_disabled_by_default():
    calls: list[int] = []
    sched = RescanScheduler(0, lambda: calls.append(1))

    st = sched.status()
    assert set(st.keys()) == EXPECTED_STATUS_KEYS
    assert st == {
        "enabled": False,
        "interval_minutes": 0,
        "last_run_at": None,
        "next_run_at": None,
        "last_status": None,
        "last_error": None,
        "runs": 0,
        "skipped": 0,
    }

    sched.start()
    assert sched.is_running is False
    assert sched.status()["enabled"] is False
    assert calls == []
    sched.stop()


def test_scheduler_validates_interval_and_jitter():
    with pytest.raises(ValueError, match="interval_seconds"):
        RescanScheduler(-1, lambda: True)
    with pytest.raises(ValueError, match="jitter_ratio"):
        RescanScheduler(60, lambda: True, jitter_ratio=-0.1)
    with pytest.raises(ValueError, match="jitter_ratio"):
        RescanScheduler(60, lambda: True, jitter_ratio=1.5)


def test_scheduler_tiny_interval_triggers_callback_and_stops_cleanly():
    clock = FakeClock()
    fired = threading.Event()
    calls: list[int] = []

    def _trigger() -> bool:
        calls.append(1)
        clock.advance(1.0)
        fired.set()
        return True

    sched = RescanScheduler(
        0.005,
        _trigger,
        jitter_ratio=0.0,
        clock=clock,
        stop_event=threading.Event(),
    )
    sched.start()
    try:
        assert sched.is_running is True
        assert fired.wait(timeout=2.0), "Scheduler did not fire within timeout"

        # Wait briefly until status reflects the completed run.
        deadline = time.monotonic() + 2.0
        st = sched.status()
        while st["runs"] < 1 and time.monotonic() < deadline:
            time.sleep(0.002)
            st = sched.status()

        assert set(st.keys()) == EXPECTED_STATUS_KEYS
        assert st["enabled"] is True
        assert st["interval_minutes"] > 0
        assert st["runs"] >= 1
        assert st["skipped"] == 0
        assert st["last_run_at"] is not None
        assert st["next_run_at"] is not None
        assert st["last_status"] == "ok"
        assert st["last_error"] is None
    finally:
        sched.stop()

    assert sched.is_running is False
    stopped = sched.status()
    assert stopped["enabled"] is False
    assert stopped["next_run_at"] is None
    assert len(calls) >= 1


def test_scheduler_deterministic_clock_jitter_and_clean_stop():
    start_dt = datetime(2026, 12, 16, 10, 0, 0, tzinfo=timezone.utc)
    clock = FakeClock(start_dt)
    ev = SteppableEvent(clock)
    samples = iter([0.0, 0.5, 1.0])  # -10%, 0%, +10%
    runs_seen: list[datetime] = []

    sched = RescanScheduler(
        600.0,
        lambda: runs_seen.append(clock()),
        jitter_ratio=0.1,
        clock=clock,
        stop_event=ev,
        random_fn=lambda: next(samples),
    )
    sched.start()
    sched.start()  # idempotent while running
    try:
        ev.wait_until_parked(1)
        assert ev.waits == [540.0]
        assert sched.status()["enabled"] is True
        assert sched.status()["interval_minutes"] == 10
        assert sched.status()["next_run_at"] == (start_dt + timedelta(seconds=540)).isoformat()

        ev.release_tick()
        ev.wait_until_parked(2)
        assert ev.waits == [540.0, 600.0]
        st1 = sched.status()
        assert st1["runs"] == 1
        assert st1["last_status"] == "ok"
        assert st1["last_error"] is None
        assert st1["last_run_at"] == (start_dt + timedelta(seconds=540)).isoformat()
        assert st1["next_run_at"] == (start_dt + timedelta(seconds=1140)).isoformat()

        ev.release_tick()
        ev.wait_until_parked(3)
        assert ev.waits == [540.0, 600.0, 660.0]
        st2 = sched.status()
        assert st2["runs"] == 2
        assert st2["last_run_at"] == (start_dt + timedelta(seconds=1140)).isoformat()
        assert st2["next_run_at"] == (start_dt + timedelta(seconds=1800)).isoformat()
    finally:
        sched.stop()

    assert sched.is_running is False
    assert sched.status()["enabled"] is False
    assert sched.status()["next_run_at"] is None
    assert len(runs_seen) == 2


def test_scheduler_exception_recorded_and_loop_keeps_running():
    clock = FakeClock()
    ev = SteppableEvent(clock)
    attempt = {"count": 0}

    def _flaky_trigger() -> bool:
        attempt["count"] += 1
        if attempt["count"] == 1:
            raise RuntimeError("transient cloud timeout")
        return True

    sched = RescanScheduler(
        300.0,
        _flaky_trigger,
        jitter_ratio=0.0,
        clock=clock,
        stop_event=ev,
    )
    sched.start()
    try:
        ev.wait_until_parked(1)
        ev.release_tick()
        ev.wait_until_parked(2)

        failed = sched.status()
        assert failed["enabled"] is True
        assert failed["runs"] == 1
        assert failed["skipped"] == 0
        assert failed["last_status"] == "error"
        assert failed["last_error"] is not None and "transient cloud timeout" in failed["last_error"]
        assert failed["last_run_at"] is not None
        assert failed["next_run_at"] is not None

        # Loop survived the exception and runs again on the next tick.
        ev.release_tick()
        ev.wait_until_parked(3)
        recovered = sched.status()
        assert recovered["runs"] == 2
        assert recovered["last_status"] == "ok"
        assert recovered["last_error"] is None
    finally:
        sched.stop()

    assert sched.is_running is False


def test_scheduler_tracks_skipped_and_overlapping_ticks():
    clock = FakeClock()
    ev = SteppableEvent(clock)
    responses = iter([False, True, False])

    sched = RescanScheduler(
        300.0,
        lambda: next(responses),
        jitter_ratio=0.0,
        clock=clock,
        stop_event=ev,
    )
    sched.start()
    try:
        ev.wait_until_parked(1)
        ev.release_tick()  # returns False -> skipped
        ev.wait_until_parked(2)
        st1 = sched.status()
        assert st1["runs"] == 0
        assert st1["skipped"] == 1
        assert st1["last_status"] == "skipped"
        assert st1["last_run_at"] is None

        ev.release_tick()  # returns True -> ran
        ev.wait_until_parked(3)
        st2 = sched.status()
        assert st2["runs"] == 1
        assert st2["skipped"] == 1
        assert st2["last_status"] == "ok"
        first_run_at = st2["last_run_at"]
        assert first_run_at is not None

        ev.release_tick()  # returns False -> skipped, preserves last_run_at
        ev.wait_until_parked(4)
        st3 = sched.status()
        assert st3["runs"] == 1
        assert st3["skipped"] == 2
        assert st3["last_status"] == "skipped"
        assert st3["last_run_at"] == first_run_at
    finally:
        sched.stop()

    # Also verify concurrent overlapping run_once() increments skipped cleanly.
    entered = threading.Event()
    release = threading.Event()

    def _blocking_trigger() -> bool:
        entered.set()
        assert release.wait(timeout=2.0)
        return True

    overlap_sched = RescanScheduler(300.0, _blocking_trigger, jitter_ratio=0.0, clock=clock)
    worker = threading.Thread(target=overlap_sched.run_once, daemon=True)
    worker.start()
    assert entered.wait(timeout=2.0)

    assert overlap_sched.run_once() is False
    release.set()
    worker.join(timeout=2.0)

    ov_status = overlap_sched.status()
    assert ov_status["runs"] == 1
    assert ov_status["skipped"] == 1


# --------------------------------------------------------------------------- #
# FastAPI integration, demo mode, coordinator wiring, and /api/health contract
# --------------------------------------------------------------------------- #
def test_api_rescan_schedule_disabled_by_default_and_health_unchanged(isolated_scheduler_app):
    with TestClient(connector_main.app) as client:
        sched_res = client.get("/api/rescan/schedule")
        assert sched_res.status_code == 200
        body = sched_res.json()
        assert set(body.keys()) == EXPECTED_STATUS_KEYS
        assert body == {
            "enabled": False,
            "interval_minutes": 0,
            "last_run_at": None,
            "next_run_at": None,
            "last_status": None,
            "last_error": None,
            "runs": 0,
            "skipped": 0,
        }
        assert connector_main.get_rescan_scheduler().is_running is False

        # Exact dict equality ensures /api/health has no added keys.
        health_res = client.get("/api/health")
        assert health_res.status_code == 200
        assert health_res.json() == {"status": "ok", "scanned": False, "storage_backend": "sqlite"}


def test_api_lifespan_starts_and_stops_scheduler_and_preserves_health(isolated_scheduler_app, monkeypatch):
    # Value below minimum (3) clamps to 5 minutes (300s), so no real scan fires during this test.
    monkeypatch.setenv(connector_config.RESCAN_INTERVAL_ENV, "3")

    with TestClient(connector_main.app) as client:
        sched = connector_main.get_rescan_scheduler()
        assert sched.is_running is True

        sched_res = client.get("/api/rescan/schedule")
        assert sched_res.status_code == 200
        body = sched_res.json()
        assert set(body.keys()) == EXPECTED_STATUS_KEYS
        assert body["enabled"] is True
        assert body["interval_minutes"] == 5
        assert body["next_run_at"] is not None
        assert body["runs"] == 0
        assert body["skipped"] == 0

        health_res = client.get("/api/health")
        assert health_res.status_code == 200
        assert health_res.json() == {"status": "ok", "scanned": False, "storage_backend": "sqlite"}

    # Exiting the lifespan context stops and joins the daemon thread.
    assert sched.is_running is False
    assert sched.status()["enabled"] is False
    assert sched.status()["next_run_at"] is None


def test_demo_mode_does_not_start_scheduled_scans(isolated_scheduler_app, monkeypatch):
    monkeypatch.setenv(connector_config.RESCAN_INTERVAL_ENV, "10")
    monkeypatch.setenv("AISPM_DEMO_MODE", "1")
    called: list[dict[str, Any]] = []
    connector_main.app.state.scheduled_rescan_callback = called.append

    with TestClient(connector_main.app) as client:
        sched = connector_main.get_rescan_scheduler()
        assert sched.is_running is False

        sched_res = client.get("/api/rescan/schedule")
        assert sched_res.status_code == 200
        body = sched_res.json()
        assert set(body.keys()) == EXPECTED_STATUS_KEYS
        assert body["enabled"] is False
        assert body["interval_minutes"] == 0
        assert body["next_run_at"] is None

        # Even invoking the trigger directly in demo mode skips without scanning.
        assert connector_main._trigger_scheduled_rescan() is False
        assert called == []


def test_scheduled_coordinator_uses_scan_lock_cloud_target_coalesces_and_reports_errors(
    isolated_scheduler_app, monkeypatch
):
    seen_calls: list[tuple[Any, bool]] = []

    def _fake_live_scan(cloud=None):
        seen_calls.append((cloud, connector_main._scan_lock.locked()))
        return None

    monkeypatch.setattr(connector_main, "_execute_live_scan_unlocked", _fake_live_scan)

    # Default cloud (unset -> None, matching connector/main.py default live scan behavior).
    assert connector_main._trigger_scheduled_rescan() is True
    assert seen_calls == [(None, True)]

    # Explicit AISPM_RESCAN_CLOUD target.
    monkeypatch.setenv(connector_config.RESCAN_CLOUD_ENV, "aws")
    assert connector_main._trigger_scheduled_rescan() is True
    assert seen_calls[-1] == ("aws", True)

    # Overlapping tick while coordinator is running returns False (skipped) and coalesces one follow-up.
    entered = threading.Event()
    release = threading.Event()
    coalesced_reasons: list[dict[str, Any]] = []

    def _slow_callback(reason: dict[str, Any]) -> None:
        coalesced_reasons.append(reason)
        if len(coalesced_reasons) == 1:
            entered.set()
            assert release.wait(timeout=2.0)

    connector_main.app.state.scheduled_rescan_callback = _slow_callback
    worker = threading.Thread(target=connector_main._trigger_scheduled_rescan, daemon=True)
    worker.start()
    assert entered.wait(timeout=2.0)

    # Overlapping tick coalesces and reports False so RescanScheduler increments `skipped`.
    assert connector_main._trigger_scheduled_rescan() is False
    release.set()
    worker.join(timeout=2.0)
    assert len(coalesced_reasons) == 2

    # Errors inside the scheduled callback propagate so RescanScheduler records last_error.
    def _failing_callback(_reason: dict[str, Any]) -> None:
        raise RuntimeError("scheduled scan boom")

    connector_main.app.state.scheduled_rescan_callback = _failing_callback
    sched = RescanScheduler(300.0, connector_main._trigger_scheduled_rescan, jitter_ratio=0.0)
    assert sched.run_once() is True
    err_status = sched.status()
    assert err_status["runs"] == 1
    assert err_status["last_status"] == "error"
    assert err_status["last_error"] is not None and "scheduled scan boom" in err_status["last_error"]
