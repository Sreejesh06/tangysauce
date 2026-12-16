"""
Scan pipeline status (`GET /api/pipeline`): what ran, how long it took and how complete it was, per cloud and per stage.

Stages per cloud:  collect -> correlate (includes workload classification) -> benchmark -> persist.
Status per stage:  ok | partial | failed | skipped. A collect stage is `partial` when the scan finished but individual collectors
recorded errors (permission denied, API disabled): the result is usable, but incomplete, and the UI must say so.
Only stage names, durations, counts and error *classes/messages already recorded by collectors* are kept - no payloads.
"""

from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

STAGES = ("collect", "correlate", "benchmark", "persist")


class PipelineTracker:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._run: dict[str, Any] | None = None

    def begin(self, clouds: list[str], mode: str = "live") -> None:
        with self._lock:
            self._run = {"started_at": datetime.now(timezone.utc).isoformat(), "finished_at": None, "mode": mode, "state": "running",
                         "clouds": {c: {"stages": {s: {"status": "pending", "duration_ms": None, "note": ""} for s in STAGES}, "workloads": 0, "collector_errors": 0} for c in clouds},
                         "error": ""}

    @contextmanager
    def stage(self, cloud: str, name: str) -> Iterator[None]:
        t0 = time.perf_counter()
        try:
            yield
        except Exception as exc:
            self._set(cloud, name, "failed", t0, f"{type(exc).__name__}")
            raise
        else:
            self._set(cloud, name, "ok", t0)

    def _set(self, cloud: str, name: str, status: str, t0: float, note: str = "") -> None:
        with self._lock:
            if self._run and cloud in self._run["clouds"]:
                self._run["clouds"][cloud]["stages"][name] = {"status": status, "duration_ms": round((time.perf_counter() - t0) * 1000), "note": note}

    def skip(self, cloud: str, name: str, note: str) -> None:
        with self._lock:
            if self._run and cloud in self._run["clouds"]:
                self._run["clouds"][cloud]["stages"][name] = {"status": "skipped", "duration_ms": None, "note": note}

    def finish(self, summary: Any) -> None:
        """Fill per-cloud counts from the finished summary and downgrade `collect` to partial when collectors reported errors."""
        errors = {"azure": len(summary.collector_errors or []), "gcp": len(summary.gcp_posture.collector_errors or []), "aws": len(summary.aws_posture.collector_errors or [])}
        with self._lock:
            if not self._run:
                return
            for cloud, info in self._run["clouds"].items():
                info["workloads"] = sum(1 for w in summary.workloads if str(w.cloud or "azure").lower() == cloud)
                info["collector_errors"] = errors.get(cloud, 0)
                col = info["stages"]["collect"]
                if errors.get(cloud) and col["status"] == "ok":
                    col["status"], col["note"] = "partial", f"{errors[cloud]} collector error(s); results are incomplete"
            self._run["finished_at"] = datetime.now(timezone.utc).isoformat()
            self._run["state"] = "partial" if any(i["collector_errors"] for i in self._run["clouds"].values()) else "ok"

    def fail(self, exc: BaseException) -> None:
        with self._lock:
            if self._run:
                self._run["state"], self._run["error"], self._run["finished_at"] = "failed", type(exc).__name__, datetime.now(timezone.utc).isoformat()

    def snapshot(self) -> dict[str, Any] | None:
        with self._lock:
            import copy
            return copy.deepcopy(self._run)


def replay_snapshot(summary: Any) -> dict[str, Any]:
    """Pipeline view for Demo Replay / a posture loaded without a tracked run: stages are `replayed`, counts come from the summary."""
    clouds = sorted({str(w.cloud or "azure").lower() for w in summary.workloads}) or ["azure"]
    t = PipelineTracker()
    t.begin(clouds, mode="replay")
    for c in clouds:
        for s in STAGES:
            t._run["clouds"][c]["stages"][s] = {"status": "ok", "duration_ms": None, "note": "replayed from a captured scan"}  # type: ignore[index]
    t.finish(summary)
    snap = t.snapshot() or {}
    snap["started_at"] = snap["finished_at"] = summary.scanned_at
    return snap
