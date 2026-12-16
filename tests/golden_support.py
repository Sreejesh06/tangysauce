"""Deterministic snapshots of the normalizer output, used to prove refactors do not change Azure/AWS results."""
from __future__ import annotations

import json
import re
from typing import Any

import demo_replay
from normalizer import build_passports, normalize_posture

VOLATILE = re.compile(r"(collected_at|scanned_at|updated_at|first_seen_at|last_activity|created_at|timestamp|hours_unassigned|generated_at)$")


def _scrub(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: ("<ts>" if VOLATILE.search(k) and isinstance(v, str) else _scrub(v)) for k, v in sorted(obj.items())}
    if isinstance(obj, list):
        return [_scrub(i) for i in obj]
    return obj


def snapshot(summary) -> dict[str, Any]:
    assets = normalize_posture(summary)
    passports = build_passports(summary, assets)
    return _scrub(json.loads(json.dumps({"assets": [a.model_dump() for a in assets], "passports": [p.model_dump() for p in passports]}, default=str)))


def azure_summary():
    return demo_replay.get_demo_active_posture()


def aws_summary():
    return demo_replay.get_demo_aws_posture()
