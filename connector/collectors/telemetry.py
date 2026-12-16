"""Per-call collector telemetry shared by every Azure collector.

Each record answers: which API/table was called, with which api-version, what came
back (ok / empty / skipped / error / truncated), how many rows, and how long it took.
Records are plain dicts so they serialize into scan output and the verifier unchanged.
"""

from __future__ import annotations

import time
from typing import Any

TELEMETRY_STATUSES = ("ok", "empty", "skipped", "error", "truncated", "degraded")


def record_telemetry(
    telemetry_out: list[dict[str, Any]] | None,
    *,
    stage: str,
    collector: str,
    api_or_table: str,
    api_version: str = "",
    status: str,
    start_ts: float,
    row_count: int = 0,
    pages: int | None = None,
    retries: int | None = None,
    note: str = "",
) -> None:
    if telemetry_out is None:
        return
    rec: dict[str, Any] = {
        "stage": stage,
        "collector": collector,
        "api_or_table": api_or_table,
        "api_version": api_version,
        "status": status,
        "duration_ms": round(max(0.0, (time.perf_counter() - start_ts) * 1000.0), 2),
        "row_count": int(row_count),
        "note": str(note or "")[:240],
    }
    if pages is not None:
        rec["pages"] = int(pages)
    if retries:
        rec["retries"] = int(retries)
    telemetry_out.append(rec)


def record_collector_error(
    collector_errors: list[dict[str, str]] | None,
    collector: str,
    resource_id: str,
    exc: Exception,
) -> None:
    """Record a non-fatal collector failure; expected 404s (feature not present) are ignored."""
    if collector_errors is None or is_expected_404(exc):
        return
    collector_errors.append(
        {
            "collector": collector,
            "resource_id": resource_id,
            "status_code": str(getattr(exc, "status_code", "") or ""),
            "error": str(exc)[:240],
        }
    )


def is_expected_404(exc: Exception) -> bool:
    if getattr(exc, "status_code", None) == 404:
        return True
    msg = str(exc).lower()
    return "http 404" in msg or "(404)" in msg or "resourcenotfound" in msg
