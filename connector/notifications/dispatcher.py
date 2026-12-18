"""Non-blocking background worker, bounded queue, and scan evaluation coordinator."""

from __future__ import annotations

import logging
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from config import NotificationConfig
from notifications.channels import deliver_with_retries
from notifications.events import (
    CHANNEL_NAMES,
    MAX_ERROR_LEN,
    build_sample_event,
    evaluate_triggers,
    sanitize_error,
)
from notifications.store import NotificationStore

logger = logging.getLogger("notifications")

DEFAULT_MAX_QUEUE_SIZE = 1000
DEFAULT_MAX_RETRIES = 2
DEFAULT_BACKOFF_BASE_SECONDS = 0.5


@dataclass(frozen=True)
class _DeliveryJob:
    event_id: str
    event: dict[str, Any]
    channels: tuple[str, ...]
    cfg: NotificationConfig


class NotificationDispatcher:
    """Evaluates scan triggers and delivers notifications asynchronously on a bounded worker queue."""

    def __init__(
        self,
        store: NotificationStore,
        *,
        config_loader: Callable[[], NotificationConfig] = NotificationConfig.from_env,
        send_fn: Callable[[str, Mapping[str, Any], NotificationConfig], None] | None = None,
        clock: Callable[[], datetime] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
        sync_mode: bool = False,
        max_queue_size: int = DEFAULT_MAX_QUEUE_SIZE,
        max_retries: int = DEFAULT_MAX_RETRIES,
        backoff_base_seconds: float = DEFAULT_BACKOFF_BASE_SECONDS,
    ) -> None:
        self.store = store
        self._config_loader = config_loader
        self._send_fn = send_fn
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._stop_event = threading.Event()
        self._sleep_fn = sleep_fn
        self.sync_mode = bool(sync_mode)
        self._max_queue_size = max(1, int(max_queue_size))
        self._max_retries = max(0, int(max_retries))
        self._backoff_base_seconds = max(0.0, float(backoff_base_seconds))

        self._cond = threading.Condition()
        self._queue: deque[_DeliveryJob] = deque()
        self._dropped: int = 0
        self._in_flight: int = 0
        self._stop_requested: bool = False
        self._worker: threading.Thread | None = None

    def set_send_fn(
        self,
        send_fn: Callable[[str, Mapping[str, Any], NotificationConfig], None] | None,
    ) -> None:
        """Replace the underlying per-channel delivery callable (useful for offline tests)."""
        with self._cond:
            self._send_fn = send_fn

    def set_sleep_fn(self, sleep_fn: Callable[[float], None] | None) -> None:
        """Replace retry backoff sleep callable (defaults to interruptible stop-event wait)."""
        with self._cond:
            self._sleep_fn = sleep_fn

    def _effective_sleep(self, seconds: float) -> None:
        with self._cond:
            custom_sleep = self._sleep_fn
        if custom_sleep is not None:
            custom_sleep(seconds)
        else:
            self._stop_event.wait(timeout=max(0.0, float(seconds)))

    def start(self) -> None:
        """Ensure the background worker thread is running (no-op in `sync_mode`)."""
        if self.sync_mode:
            return
        with self._cond:
            if self._worker is not None and self._worker.is_alive():
                return
            self._stop_requested = False
            self._stop_event.clear()
            thread = threading.Thread(
                target=self._worker_loop,
                name="notification-dispatcher",
                daemon=True,
            )
            self._worker = thread
            thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        """Signal the worker thread to exit and wait up to `timeout` seconds."""
        with self._cond:
            self._stop_requested = True
            self._stop_event.set()
            self._cond.notify_all()
            worker = self._worker
        if worker is not None and worker.is_alive():
            worker.join(timeout=timeout)
        with self._cond:
            if self._worker is worker:
                self._worker = None

    def queue_stats(self) -> dict[str, int]:
        """Return bounded queue metrics: `{"pending": int, "dropped": int}`."""
        with self._cond:
            return {
                "pending": len(self._queue),
                "dropped": self._dropped,
            }

    def wait_idle(self, timeout: float = 5.0) -> bool:
        """Block until the queue is empty and no delivery is in flight."""
        deadline = time.monotonic() + max(0.0, float(timeout))
        with self._cond:
            while self._queue or self._in_flight > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._cond.wait(timeout=remaining)
            return True

    def enqueue(
        self,
        event_id: str,
        event: Mapping[str, Any],
        channels: Sequence[str],
        cfg: NotificationConfig,
    ) -> None:
        """Enqueue a notification event for non-blocking delivery (drops oldest when full)."""
        job = _DeliveryJob(
            event_id=str(event_id),
            event=dict(event),
            channels=tuple(str(c) for c in channels),
            cfg=cfg,
        )
        if self.sync_mode:
            self._deliver_job(job)
            return

        with self._cond:
            if self._worker is None or not self._worker.is_alive():
                self._stop_requested = False
                self._stop_event.clear()
                thread = threading.Thread(
                    target=self._worker_loop,
                    name="notification-dispatcher",
                    daemon=True,
                )
                self._worker = thread
                thread.start()
            while len(self._queue) >= self._max_queue_size:
                self._queue.popleft()
                self._dropped += 1
            self._queue.append(job)
            self._cond.notify()

    def _worker_loop(self) -> None:
        while True:
            with self._cond:
                while not self._queue and not self._stop_requested:
                    self._cond.wait(timeout=0.5)
                if self._stop_requested and not self._queue:
                    return
                if not self._queue:
                    continue
                job = self._queue.popleft()
                self._in_flight += 1

            try:
                self._deliver_job(job)
            except Exception as exc:  # noqa: BLE001 — worker must never die
                logger.warning(
                    "notification worker error event_id=%s error=%s",
                    job.event_id,
                    sanitize_error(f"{type(exc).__name__}: {exc}", secrets=job.cfg.secret_values()),
                )
            finally:
                with self._cond:
                    self._in_flight = max(0, self._in_flight - 1)
                    if not self._queue and self._in_flight == 0:
                        self._cond.notify_all()

    def _deliver_job(self, job: _DeliveryJob) -> None:
        with self._cond:
            custom_send = self._send_fn

        succeeded: list[str] = []
        errors: list[str] = []
        now = self._clock()

        for ch in job.channels:
            ok, err = deliver_with_retries(
                ch,
                job.event,
                job.cfg,
                max_retries=self._max_retries,
                backoff_base_seconds=self._backoff_base_seconds,
                sleep_fn=self._effective_sleep,
                send_fn=custom_send,
                now=now,
            )
            if ok:
                succeeded.append(ch)
            else:
                errors.append(f"{ch}: {err}" if len(job.channels) > 1 else err)

        combined_error = sanitize_error("; ".join(errors), secrets=job.cfg.secret_values(), max_len=MAX_ERROR_LEN)
        if succeeded:
            self.store.record_delivery_result(
                job.event_id,
                status="sent",
                channels=succeeded,
                error=combined_error,
                secrets=job.cfg.secret_values(),
                now=self._clock(),
            )
        else:
            self.store.record_delivery_result(
                job.event_id,
                status="failed",
                channels=list(job.channels),
                error=combined_error or "Delivery failed",
                secrets=job.cfg.secret_values(),
                now=self._clock(),
            )

    def evaluate_scan(
        self,
        records: Sequence[Any],
        reconciliation_items: Sequence[Mapping[str, Any]] = (),
        *,
        scanned_at: str,
        demo: bool = False,
        workloads_meta: Mapping[str, Mapping[str, Any]] | None = None,
        declared_entries_by_id: Mapping[str, Mapping[str, Any]] | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Evaluate triggers at most once per distinct `scanned_at` and enqueue qualifying events."""
        ref_now = now if now is not None else self._clock()
        cfg = self._config_loader()

        if not demo and not cfg.enabled:
            return {"evaluated": False, "reason": "disabled", "queued": 0, "suppressed_demo": 0}

        if not self.store.claim_scan_evaluation(scanned_at, now=ref_now):
            return {"evaluated": False, "reason": "already_evaluated", "queued": 0, "suppressed_demo": 0}

        candidates = evaluate_triggers(
            records,
            reconciliation_items,
            workloads_meta=workloads_meta,
            declared_entries_by_id=declared_entries_by_id,
            studio_base_url=cfg.studio_base_url,
            now=ref_now,
        )

        # Mark previously unresolved events as resolved when their condition is no longer true.
        active_keys_by_trigger: dict[str, set[str]] = {}
        for cand in candidates:
            active_keys_by_trigger.setdefault(cand.trigger, set()).add(cand.subject_key)
        self.store.mark_resolved_missing(active_keys_by_trigger, now=ref_now)

        trigger_settings = self.store.get_trigger_settings()
        configured_channels = cfg.configured_channel_names()

        queued = 0
        suppressed_demo = 0
        for cand in candidates:
            if not trigger_settings.get(cand.trigger, True):
                continue
            decision, item = self.store.evaluate_candidate(
                cand,
                cooldown_hours=cfg.cooldown_hours,
                demo=demo,
                configured_channels=configured_channels,
                now=ref_now,
            )
            if decision == "send" and item is not None:
                self.enqueue(item["event_id"], item["payload"], configured_channels, cfg)
                queued += 1
            elif decision == "suppressed_demo":
                suppressed_demo += 1

        return {
            "evaluated": True,
            "queued": queued,
            "suppressed_demo": suppressed_demo,
        }

    def send_test(
        self,
        channel: str,
        *,
        demo: bool = False,
        actor: str = "",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Send a fixed sample notification to one channel (demo mode returns `suppressed_demo`)."""
        ch = str(channel or "").strip().lower()
        if ch not in CHANNEL_NAMES:
            raise ValueError(f"Unknown channel '{channel}'. Expected one of: {', '.join(CHANNEL_NAMES)}")

        if demo:
            return {"channel": ch, "status": "suppressed_demo"}

        cfg = self._config_loader()
        if not cfg.is_channel_configured(ch):
            return {
                "channel": ch,
                "status": "failed",
                "error": f"Channel '{ch}' is not configured",
            }

        ref_now = now if now is not None else self._clock()
        sample = build_sample_event(studio_base_url=cfg.studio_base_url, now=ref_now)
        with self._cond:
            custom_send = self._send_fn

        ok, err = deliver_with_retries(
            ch,
            sample,
            cfg,
            max_retries=self._max_retries,
            backoff_base_seconds=self._backoff_base_seconds,
            sleep_fn=self._effective_sleep,
            send_fn=custom_send,
            now=ref_now,
        )
        if ok:
            return {"channel": ch, "status": "sent"}
        return {
            "channel": ch,
            "status": "failed",
            "error": sanitize_error(err or "Delivery failed", secrets=cfg.secret_values(), max_len=MAX_ERROR_LEN),
        }
