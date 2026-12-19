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
from models import AWSPosture, GCPPosture, IdentityVerification, PostureSummary

DEMO_DATA_DIR = Path(__file__).resolve().parent / "demo_data"
DEMO_SOURCE_LABEL = "Captured Azure uaenorth telemetry (rg-aispm-demo)"
AWS_DEMO_FILE = DEMO_DATA_DIR / "aws_demo_scan.json"
AWS_DEMO_SOURCE_LABEL = "Synthetic AWS discovery replay (mocked boto3 responses, not captured from a live account)"
CODE_CICD_DEMO_FILE = DEMO_DATA_DIR / "code_cicd_demo.json"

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


def is_aws_demo_included() -> bool:
    """AWS demo data is merged into the default demo posture only when explicitly opted in."""
    return os.getenv("AISPM_DEMO_INCLUDE_AWS", "").strip().lower() in {"1", "true", "yes"}


def aws_demo_available() -> bool:
    return AWS_DEMO_FILE.is_file()


@lru_cache(maxsize=1)
def _load_aws_demo_data() -> dict[str, Any]:
    return json.loads(AWS_DEMO_FILE.read_text(encoding="utf-8"))


def get_demo_aws_identity() -> dict[str, Any]:
    """Return the synthetic AWS reader identity report."""
    if not aws_demo_available():
        return {"cloud": "aws", "credential_type": "demo", "is_least_privilege_reader": False}
    return deepcopy(_load_aws_demo_data().get("auth") or {})


def get_demo_aws_posture(*, refresh_timestamp: bool = False) -> PostureSummary:
    """Build an AWS-only PostureSummary from the synthetic AWS discovery fixture."""
    from analyzer.benchmark_engine import build_posture_summary
    from analyzer.correlator import correlate_aws_inventory
    from collectors.aws.identity import build_identity_verification
    from config import ConnectorConfig

    data = deepcopy(_load_aws_demo_data())
    cfg = ConnectorConfig(
        tenant_id="", client_id="", client_secret="",
        subscription_id=str(data.get("account_id") or ""), resource_group=str(data.get("account_id") or "aws-account"),
        location=",".join(data.get("regions") or ["us-east-1"]),
    )
    summary = build_posture_summary(
        cfg, build_identity_verification(data.get("auth") or {}), correlate_aws_inventory(data),
        aws_data=data, aws_identity=data.get("auth"),
    )
    if not refresh_timestamp:
        summary = summary.model_copy(update={"scanned_at": "2026-01-01T00:00:00+00:00"})
    return summary


def merge_aws_into_posture(base: PostureSummary, aws: PostureSummary) -> PostureSummary:
    """Append AWS workloads/graph/matrix onto a base posture and recompute headline KPIs."""
    workloads = [*base.workloads, *aws.workloads]
    non_service = [w for w in workloads if w.workload_kind != "NATIVE_MODEL_SERVICE"]
    matrix = []
    aws_matrix = {(m.framework, m.control_id): m for m in aws.framework_matrix}
    for m in base.framework_matrix:
        a = aws_matrix.get((m.framework, m.control_id))
        if a is None:
            matrix.append(m)
            continue
        failing = sorted({*m.failing_workloads, *a.failing_workloads})
        passing = [n for n in dict.fromkeys([*m.passing_workloads, *a.passing_workloads]) if n not in failing]
        matrix.append(m.model_copy(update={"failing_workloads": failing, "passing_workloads": passing, "status": "FAIL" if failing else "PASS"}))
    node_ids = {n.id for n in base.graph_nodes}
    return base.model_copy(
        update={
            "workloads": workloads,
            "total_workloads": len(workloads),
            "shadow_count": sum(1 for w in workloads if w.is_shadow_ai),
            "agent_count": sum(1 for w in workloads if w.is_agent),
            "multi_agent_count": sum(1 for w in workloads if w.is_multi_agent),
            "safe_count": sum(1 for w in non_service if w.risk_level == "SAFE"),
            "risky_count": sum(1 for w in non_service if w.risk_level in ("HIGH", "CRITICAL")),
            "org_risk_score": round(sum(w.risk_score for w in workloads) / max(len(workloads), 1)),
            "total_tokens_24h": base.total_tokens_24h + aws.total_tokens_24h,
            "external_egress_bytes_24h": base.external_egress_bytes_24h + aws.external_egress_bytes_24h,
            "framework_matrix": matrix,
            "graph_nodes": [*base.graph_nodes, *[n for n in aws.graph_nodes if n.id not in node_ids]],
            "graph_edges": [*base.graph_edges, *aws.graph_edges],
            "clouds_scanned": [*base.clouds_scanned, "aws"],
            "aws_identity": aws.aws_identity,
            "aws_posture": aws.aws_posture,
        }
    )


def _with_optional_aws(summary: PostureSummary) -> PostureSummary:
    if is_aws_demo_included() and aws_demo_available() and "aws" not in summary.clouds_scanned:
        return merge_aws_into_posture(summary, get_demo_aws_posture())
    return summary


def demo_assets_available() -> bool:
    return (DEMO_DATA_DIR / "captured_scans.json").is_file() and (
        DEMO_DATA_DIR / "captured_testcases.json"
    ).is_file()


def code_cicd_demo_available() -> bool:
    return CODE_CICD_DEMO_FILE.is_file()


@lru_cache(maxsize=1)
def _load_code_cicd_demo_data() -> dict[str, Any]:
    return json.loads(CODE_CICD_DEMO_FILE.read_text(encoding="utf-8"))


def get_demo_code_cicd_posture() -> dict[str, Any]:
    """Return a deep copy of the bundled multi-SCM Code & CI/CD demo fixture."""
    if not code_cicd_demo_available():
        from collectors.code_cicd import empty_code_cicd_result

        empty = empty_code_cicd_result(status="demo")
        empty["demo"] = True
        empty["refresh_in_progress"] = False
        empty["errors"] = []
        return empty
    payload = deepcopy(_load_code_cicd_demo_data())
    payload["status"] = "demo"
    payload["demo"] = True
    payload["refresh_in_progress"] = False
    payload["errors"] = []
    return payload


def get_demo_code_cicd_iac_declarations() -> list[dict[str, Any]] | None:
    """Flatten IaC declarations (AI + compute candidates) from the demo Code & CI/CD fixture."""
    if not code_cicd_demo_available():
        return None
    repos = _load_code_cicd_demo_data().get("repositories")
    if not isinstance(repos, list):
        return None
    declarations: list[dict[str, Any]] = []
    for repo in repos:
        if not isinstance(repo, dict) or repo.get("errors"):
            continue
        for key in ("iac_declarations", "compute_iac_declarations"):
            repo_decls = repo.get(key)
            if isinstance(repo_decls, list):
                for decl in repo_decls:
                    if isinstance(decl, dict):
                        declarations.append(deepcopy(decl))
    return declarations


def get_demo_posture_with_cicd_overlay(summary: PostureSummary) -> PostureSummary:
    """Return a copy of the demo posture with Container App ingress metadata for IaC drift checks.

    Leaves `captured_scans.json`, risk scores, and headline KPIs untouched.
    """
    updated_workloads = []
    changed = False
    for wl in summary.workloads:
        if wl.name == "ca-support-refund-agent":
            raw = deepcopy(wl.raw_evidence) if isinstance(wl.raw_evidence, dict) else {}
            arm_compute = raw.get("arm_compute")
            if isinstance(arm_compute, dict) and arm_compute.get("ingress_external") is None:
                arm_compute["ingress_external"] = True
                raw["arm_compute"] = arm_compute
                updated_workloads.append(wl.model_copy(update={"raw_evidence": raw}))
                changed = True
                continue
        updated_workloads.append(wl)
    if not changed:
        return summary
    return summary.model_copy(update={"workloads": updated_workloads})


def get_demo_baseline_posture() -> PostureSummary:
    """Return the captured pre-traffic baseline PostureSummary snapshot."""
    return _with_optional_aws(PostureSummary.model_validate(_load_captured_scans()["baseline_posture"]))


def get_demo_active_posture(*, refresh_timestamp: bool = False) -> PostureSummary:
    """Return the captured full-telemetry PostureSummary snapshot."""
    summary = _with_optional_aws(PostureSummary.model_validate(_load_captured_scans()["active_posture"]))
    if refresh_timestamp:
        summary = summary.model_copy(
            update={"scanned_at": datetime.now(timezone.utc).isoformat()}
        )
    return summary


def get_demo_identity() -> IdentityVerification:
    """Return the captured least-privilege Reader Service Principal verification."""
    return get_demo_active_posture().identity


def _want_aws_in_demo() -> bool:
    return is_aws_demo_included() and aws_demo_available()


def demo_posture_matches_config(summary: PostureSummary | None) -> bool:
    """Return True if a cached demo snapshot matches the current `AISPM_DEMO_INCLUDE_AWS` setting."""
    if summary is None:
        return False
    has_aws = "aws" in (summary.clouds_scanned or []) or any(
        str(w.cloud or "").lower() == "aws" for w in (summary.workloads or [])
    )
    return has_aws == _want_aws_in_demo()


def get_demo_azure_only_posture(*, refresh_timestamp: bool = False) -> PostureSummary:
    """Return the captured Azure-only PostureSummary snapshot regardless of `AISPM_DEMO_INCLUDE_AWS`."""
    summary = PostureSummary.model_validate(_load_captured_scans()["active_posture"])
    if refresh_timestamp:
        summary = summary.model_copy(update={"scanned_at": datetime.now(timezone.utc).isoformat()})
    return summary


def get_demo_gcp_empty_posture(base: PostureSummary | None = None) -> PostureSummary:
    """Return an honest empty GCP PostureSummary in demo mode (zero leaked Azure/AWS workloads)."""
    ref = base or get_demo_azure_only_posture()
    return ref.model_copy(
        update={
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "subscription_id": "",
            "resource_group": "",
            "location": "",
            "org_risk_score": 0,
            "total_workloads": 0,
            "native_count": 0,
            "shadow_count": 0,
            "agent_count": 0,
            "multi_agent_count": 0,
            "safe_count": 0,
            "risky_count": 0,
            "total_tokens_24h": 0,
            "external_egress_bytes_24h": 0,
            "workloads": [],
            "framework_matrix": [],
            "graph_nodes": [],
            "graph_edges": [],
            "clouds_scanned": [],
            "aws_identity": None,
            "aws_posture": AWSPosture(enabled=False),
            "gcp_identity": {"cloud": "gcp", "auth_mode": "demo", "is_least_privilege_reader": True, "note": "No GCP demo fixture bundled."},
            "gcp_posture": GCPPosture(enabled=False),
        }
    )


def ensure_demo_history_seeded(store: ScanHistoryStore) -> PostureSummary:
    """Seed baseline + active snapshots on first demo run (or refresh when `AISPM_DEMO_INCLUDE_AWS` changes)."""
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
    if latest and demo_posture_matches_config(latest[0][1]):
        return latest[0][1]
    store.record_scan(get_demo_baseline_posture())
    active = get_demo_active_posture(refresh_timestamp=True)
    store.record_scan(active)
    return active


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
