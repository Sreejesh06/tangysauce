"""
Periodic Background Rescan Scheduler (`connector/rescan_scheduler.py`).

Runs an injected scan trigger on a recurring interval in a daemon thread waiting
on a `threading.Event`, with configurable jitter, exception isolation, overlap
skipping, and clean shutdown via `stop()`.

This module never imports `main.py`; the scan trigger is injected by the caller.
"""

from __future__ import annotations

import logging
import random
import threading
from datetime import datetime, timedelta, timezone
from typing import Callable, Protocol, TypedDict

logger = logging.getLogger(__name__)

ClockFn = Callable[[], datetime | float]
WaitFn = Callable[[float], bool]
RandomFn = Callable[[], float]
TriggerFn = Callable[[], object]


class EventLike(Protocol):
    """Minimal subset of `threading.Event` required by `RescanScheduler`."""

    def is_set(self) -> bool: ...
    def set(self) -> None: ...
    def clear(self) -> None: ...
    def wait(self, timeout: float | None = None) -> bool: ...


class RescanScheduleStatus(TypedDict):
    """Fixed status payload returned by `RescanScheduler.status()` and `GET /api/rescan/schedule`."""

    enabled: bool
    interval_minutes: int | float
    last_run_at: str | None
    next_run_at: str | None
    last_status: str | None
    last_error: str | None
    runs: int
    skipped: int


def _to_utc_datetime(value: datetime | float) -> datetime:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    return datetime.fromtimestamp(float(value), tz=timezone.utc)


def _interval_minutes(interval_seconds: float) -> int | float:
    if interval_seconds <= 0:
        return 0
    minutes = interval_seconds / 60.0
    return int(minutes) if minutes.is_integer() else minutes


class RescanScheduler:
    """Periodic daemon-thread scheduler for recurring cloud posture rescans.

    Parameters
    ----------
    interval_seconds:
        Base interval between ticks in seconds. Non-positive values (`<= 0`)
        leave the scheduler disabled (`start()` is a no-op).
    trigger:
        Zero-argument callable invoked on each tick. Returning `False` signals
        that the tick was skipped (for example because a scan was already
        running or coalesced). Any raised `Exception` is caught, logged, and
        recorded in `status()` without terminating the scheduler loop.
    jitter_ratio:
        Symmetric jitter fraction in `[0.0, 1.0]` applied around
        `interval_seconds` (default `0.1`, i.e. ±10%).
    clock:
        Optional injectable UTC clock returning `datetime` or epoch `float`.
    stop_event:
        Optional injectable `threading.Event`-compatible object used for waits
        and shutdown signaling.
    wait_fn:
        Optional injectable wait callable taking `delay_seconds` and returning
        `True` if interrupted for shutdown or `False` when the wait elapsed.
        Defaults to `stop_event.wait`.
    random_fn:
        Optional injectable RNG returning a float in `[0.0, 1.0]` for jitter.
    thread_name:
        Name assigned to the background daemon thread.
    """

    def __init__(
        self,
        interval_seconds: float,
        trigger: TriggerFn,
        *,
        jitter_ratio: float = 0.1,
        clock: ClockFn | None = None,
        stop_event: EventLike | None = None,
        wait_fn: WaitFn | None = None,
        random_fn: RandomFn | None = None,
        thread_name: str = "aispm-rescan-scheduler",
    ) -> None:
        if interval_seconds < 0:
            raise ValueError("interval_seconds must be >= 0")
        if not (0.0 <= jitter_ratio <= 1.0):
            raise ValueError("jitter_ratio must be between 0.0 and 1.0")

        self._interval_seconds: float = float(interval_seconds)
        self._trigger: TriggerFn = trigger
        self._jitter_ratio: float = float(jitter_ratio)
        self._clock: ClockFn = clock if clock is not None else (lambda: datetime.now(timezone.utc))
        self._stop_event: EventLike = stop_event if stop_event is not None else threading.Event()
        self._wait_fn: WaitFn = wait_fn if wait_fn is not None else self._stop_event.wait
        self._random_fn: RandomFn = random_fn if random_fn is not None else random.random
        self._thread_name: str = thread_name

        self._lock: threading.Lock = threading.Lock()
        self._tick_lock: threading.Lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._running: bool = False
        self._last_run_at: str | None = None
        self._next_run_at: str | None = None
        self._last_status: str | None = None
        self._last_error: str | None = None
        self._runs: int = 0
        self._skipped: int = 0

    @property
    def is_running(self) -> bool:
        """Return True while the background scheduler daemon thread is alive."""
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def _now_utc(self) -> datetime:
        return _to_utc_datetime(self._clock())

    def _compute_delay(self) -> float:
        if self._jitter_ratio == 0.0:
            return self._interval_seconds
        sample = max(0.0, min(1.0, float(self._random_fn())))
        factor = 1.0 + (2.0 * sample - 1.0) * self._jitter_ratio
        return max(0.0, self._interval_seconds * factor)

    def start(self) -> None:
        """Start the background daemon loop if enabled and not already running."""
        with self._lock:
            if self._interval_seconds <= 0:
                return
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            first_delay = self._compute_delay()
            next_dt = self._now_utc() + timedelta(seconds=first_delay)
            self._running = True
            self._next_run_at = next_dt.isoformat()
            thread = threading.Thread(
                target=self._loop,
                args=(first_delay,),
                name=self._thread_name,
                daemon=True,
            )
            self._thread = thread
            thread.start()

    def stop(self, timeout: float | None = 5.0) -> None:
        """Signal the loop to exit and join the daemon thread cleanly."""
        self._stop_event.set()
        with self._lock:
            thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=timeout)
        with self._lock:
            if self._thread is thread and (thread is None or not thread.is_alive()):
                self._thread = None
            self._running = False
            self._next_run_at = None

    def run_once(self) -> bool:
        """Execute one scheduled tick synchronously, tracking overlaps and errors.

        Returns True when the trigger ran (whether it succeeded or raised), and
        False when skipped due to an overlapping tick or the trigger returning
        False.
        """
        if not self._tick_lock.acquire(blocking=False):
            with self._lock:
                self._skipped += 1
                self._last_status = "skipped"
                self._last_error = None
            return False
        try:
            return self._run_trigger_locked()
        finally:
            self._tick_lock.release()

    def _run_trigger_locked(self) -> bool:
        try:
            result = self._trigger()
        except Exception as exc:  # noqa: BLE001 - background scheduler must not die
            logger.exception("Scheduled rescan failed")
            now_iso = self._now_utc().isoformat()
            err_text = str(exc).strip()
            last_error = f"{type(exc).__name__}: {err_text}" if err_text else type(exc).__name__
            with self._lock:
                self._runs += 1
                self._last_run_at = now_iso
                self._last_status = "error"
                self._last_error = last_error[:500]
            return True

        if result is False:
            with self._lock:
                self._skipped += 1
                self._last_status = "skipped"
                self._last_error = None
            return False

        now_iso = self._now_utc().isoformat()
        with self._lock:
            self._runs += 1
            self._last_run_at = now_iso
            self._last_status = "ok"
            self._last_error = None
        return True

    def _loop(self, first_delay: float) -> None:
        delay = first_delay
        try:
            while not self._stop_event.is_set():
                stopped = bool(self._wait_fn(delay))
                if stopped or self._stop_event.is_set():
                    break
                _ = self.run_once()
                if self._stop_event.is_set():
                    break
                delay = self._compute_delay()
                next_dt = self._now_utc() + timedelta(seconds=delay)
                with self._lock:
                    if not self._stop_event.is_set():
                        self._next_run_at = next_dt.isoformat()
        finally:
            with self._lock:
                self._running = False
                self._next_run_at = None

    def status(self) -> RescanScheduleStatus:
        """Return current scheduler state with a fixed JSON-serializable schema."""
        with self._lock:
            return {
                "enabled": self._running,
                "interval_minutes": _interval_minutes(self._interval_seconds),
                "last_run_at": self._last_run_at,
                "next_run_at": self._next_run_at,
                "last_status": self._last_status,
                "last_error": self._last_error,
                "runs": self._runs,
                "skipped": self._skipped,
            }
