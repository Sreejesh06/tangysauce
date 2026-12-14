"""
Offline Demo Replay Engine (`connector/demo_replay.py`).

Replays real captured Azure telemetry (`rg-aispm-demo`, `uaenorth`) from
`connector/demo_data/` at $0.00 cloud cost so the studio, drift tracker,
benchmark engine, remediation copilot, and 26 test scenarios work identically
without live Azure resources or credentials.
"""

from __future__ import annotations

import json
import os
from copy import deepcopy
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

from history_store import ScanHistoryStore
from models import IdentityVerification, PostureSummary

DEMO_DATA_DIR = Path(__file__).resolve().parent / "demo_data"
DEMO_SOURCE_LABEL = "Captured Azure uaenorth telemetry (rg-aispm-demo)"

_demo_mode_override: bool | None = None


def is_demo_mode() -> bool:
    """Return True when Demo Replay Mode is active via runtime toggle or `AISPM_DEMO_MODE`."""
    if _demo_mode_override is not None:
        return _demo_mode_override
    return os.getenv("AISPM_DEMO_MODE", "").strip().lower() in {"1", "true", "yes", "demo"}


def set_demo_mode(enabled: bool | None) -> None:
    """Set runtime Demo Replay Mode (`True`/`False`, or `None` to fall back to env var)."""
    global _demo_mode_override
    _demo_mode_override = enabled


@lru_cache(maxsize=1)
def _load_captured_scans() -> dict[str, Any]:
    path = DEMO_DATA_DIR / "captured_scans.json"
    return json.loads(path.read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def _load_captured_testcases() -> dict[str, dict[str, Any]]:
    path = DEMO_DATA_DIR / "captured_testcases.json"
    return json.loads(path.read_text(encoding="utf-8"))


def demo_assets_available() -> bool:
    return (DEMO_DATA_DIR / "captured_scans.json").is_file() and (
        DEMO_DATA_DIR / "captured_testcases.json"
    ).is_file()


def get_demo_baseline_posture() -> PostureSummary:
    """Return the captured pre-traffic baseline PostureSummary snapshot."""
    return PostureSummary.model_validate(_load_captured_scans()["baseline_posture"])


def get_demo_active_posture(*, refresh_timestamp: bool = False) -> PostureSummary:
    """Return the captured full-telemetry PostureSummary snapshot."""
    summary = PostureSummary.model_validate(_load_captured_scans()["active_posture"])
    if refresh_timestamp:
        summary = summary.model_copy(
            update={"scanned_at": datetime.now(timezone.utc).isoformat()}
        )
    return summary


def get_demo_identity() -> IdentityVerification:
    """Return the captured least-privilege Reader Service Principal verification."""
    return get_demo_active_posture().identity


def ensure_demo_history_seeded(store: ScanHistoryStore) -> PostureSummary:
    """Seed baseline + active snapshots on first demo run so drift works out of the box."""
    count = store.count_scans()
    if count == 0:
        store.record_scan(get_demo_baseline_posture())
        active = get_demo_active_posture()
        store.record_scan(active)
        return active
    if count == 1:
        active = get_demo_active_posture()
        store.record_scan(active)
        return active
    latest = store.get_latest_two()
    return latest[0][1] if latest else get_demo_active_posture()


def execute_demo_scan(store: ScanHistoryStore) -> PostureSummary:
    """Replay a fresh scan timestamp from captured Azure telemetry and record it."""
    if store.count_scans() == 0:
        store.record_scan(get_demo_baseline_posture())
    summary = get_demo_active_posture(refresh_timestamp=True)
    store.record_scan(summary)
    return summary


def list_demo_testcases() -> list[dict[str, Any]]:
    """Return all 26 scenario definitions ready for offline replay."""
    replays = _load_captured_testcases()
    items: list[dict[str, Any]] = []
    for entry in replays.values():
        cat = entry.get("catalog")
        if isinstance(cat, dict):
            item = deepcopy(cat)
            item["endpoint_configured"] = True
            items.append(item)
    return items


def _strip_catalog(entry: dict[str, Any]) -> dict[str, Any]:
    return {k: deepcopy(v) for k, v in entry.items() if k != "catalog"}


def replay_single_testcase(tc_id: str) -> dict[str, Any]:
    """Return captured response telemetry for one scenario ID (`TC-01`..`TC-26`)."""
    replays = _load_captured_testcases()
    if tc_id not in replays:
        raise KeyError(tc_id)
    return _strip_catalog(replays[tc_id])


def replay_all_testcases() -> dict[str, Any]:
    """Return captured response telemetry for all 26 scenarios."""
    replays = _load_captured_testcases()
    results = [_strip_catalog(entry) for entry in replays.values()]
    return {
        "total": len(results),
        "passed": len(results),
        "results": results,
    }
