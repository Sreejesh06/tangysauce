"""
AI-SPM Connector & Benchmark API (`connector/main.py`).

Authenticates strictly via the Read-Only Service Principal (`Reader` role),
executes the 3-stage Azure crawl + MITRE ATLAS/OWASP benchmark live against Azure,
holds the latest live scan only in memory, and serves the React UI.
"""

from __future__ import annotations

import os
import sys
import threading
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from analyzer.benchmark_engine import build_posture_summary
from analyzer.correlator import correlate_ai_inventory
from analyzer.drift_tracker import compare_posture_snapshots
from analyzer.remediation_copilot import synthesize_assisted_remediation
from auth_verifier import verify_reader_only_access
from collectors.app_log_miner import mine_application_logs
from collectors.arm_discovery import discover_control_plane
from collectors.network_flow_miner import mine_network_flows
from config import ConnectorConfig, DEFAULT_DATA_DIR, ROOT_DIR
import demo_replay
from history_store import ScanHistoryStore
from models import AssistedRemediationRequest, ModeSwitchRequest, PostureSummary
from registry import WORKLOAD_ENV_HINTS

app = FastAPI(title="Azure AI-SPM Reader Connector & Benchmark API", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

WORKLOAD_HINTS = WORKLOAD_ENV_HINTS

_scan_lock = threading.Lock()
_live_posture: PostureSummary | None = None
_demo_posture: PostureSummary | None = None
_history_store = ScanHistoryStore()
_demo_history_store = ScanHistoryStore(db_path=DEFAULT_DATA_DIR / "demo_scan_history.sqlite3")


def get_history_store(demo: bool | None = None) -> ScanHistoryStore:
    """Return app-scoped history store (isolated demo SQLite DB when in demo mode)."""
    use_demo = demo_replay.is_demo_mode() if demo is None else demo
    if use_demo:
        return getattr(app.state, "demo_history_store", None) or _demo_history_store
    return getattr(app.state, "history_store", None) or _history_store


def _execute_live_scan_unlocked() -> PostureSummary:
    """Run full 3-stage crawl using ONLY the Reader Service Principal."""
    global _live_posture, _demo_posture
    if demo_replay.is_demo_mode():
        summary = demo_replay.execute_demo_scan(get_history_store(demo=True))
        _demo_posture = summary
        return summary

    cfg = ConnectorConfig.from_env()
    identity = verify_reader_only_access(cfg)
    arm_data = discover_control_plane(cfg)
    ws_ids = [w["customer_id"] for w in arm_data.get("workspaces", []) if w.get("customer_id")]
    aoai_hosts = [
        acct.get("endpoint", "").replace("https://", "").rstrip("/")
        for acct in arm_data.get("ai_accounts", [])
    ]

    app_logs = mine_application_logs(cfg, ws_ids)
    net_flows = mine_network_flows(cfg, ws_ids, aoai_hosts)
    correlated = correlate_ai_inventory(arm_data, app_logs, net_flows)
    summary = build_posture_summary(cfg, identity, correlated, arm_data=arm_data)
    _live_posture = summary
    get_history_store(demo=False).record_scan(summary)
    return summary


def execute_live_scan() -> PostureSummary:
    """Always perform a fresh scan (live Azure or Demo Replay) and update posture."""
    with _scan_lock:
        return _execute_live_scan_unlocked()


def load_or_scan() -> PostureSummary:
    """Return in-memory posture for active mode, else seed demo or run live Azure scan."""
    if demo_replay.is_demo_mode():
        global _demo_posture
        if _demo_posture is not None:
            return _demo_posture
        with _scan_lock:
            if _demo_posture is not None:
                return _demo_posture
            _demo_posture = demo_replay.ensure_demo_history_seeded(get_history_store(demo=True))
            return _demo_posture

    if _live_posture is not None:
        return _live_posture
    with _scan_lock:
        if _live_posture is not None:
            return _live_posture
        return _execute_live_scan_unlocked()


def _import_run_testcases():
    workloads_dir = ROOT_DIR / "workloads"
    if workloads_dir.is_dir() and str(workloads_dir) not in sys.path:
        sys.path.insert(0, str(workloads_dir))
    import run_testcases  # type: ignore

    return run_testcases


@app.get("/api/health")
def health() -> dict:
    active_posture = _demo_posture if demo_replay.is_demo_mode() else _live_posture
    return {"status": "ok", "scanned": active_posture is not None}


@app.get("/api/mode")
def get_runtime_mode() -> dict:
    return {
        "mode": "demo" if demo_replay.is_demo_mode() else "live",
        "demo_available": demo_replay.demo_assets_available(),
        "source": demo_replay.DEMO_SOURCE_LABEL,
    }


@app.post("/api/mode")
def set_runtime_mode(req: ModeSwitchRequest) -> dict:
    demo_replay.set_demo_mode(req.mode == "demo")
    if req.mode == "demo":
        load_or_scan()
    return {
        "mode": req.mode,
        "demo_available": demo_replay.demo_assets_available(),
        "source": demo_replay.DEMO_SOURCE_LABEL,
    }


@app.get("/api/identity")
def get_identity() -> dict:
    if demo_replay.is_demo_mode():
        return demo_replay.get_demo_identity().model_dump()
    cfg = ConnectorConfig.from_env()
    return verify_reader_only_access(cfg).model_dump()


@app.post("/api/scan")
def run_scan() -> dict:
    return execute_live_scan().model_dump()


@app.get("/api/posture")
def get_posture() -> dict:
    return load_or_scan().model_dump()


@app.get("/api/workloads")
def get_workloads() -> list[dict]:
    return [w.model_dump() for w in load_or_scan().workloads]


@app.get("/api/workloads/{workload_id}")
def get_workload_detail(workload_id: str) -> dict:
    summary = load_or_scan()
    for w in summary.workloads:
        if w.id == workload_id:
            return w.model_dump()
    raise HTTPException(status_code=404, detail=f"Workload {workload_id} not found")


@app.post("/api/remediate")
def synthesize_remediation(req: AssistedRemediationRequest) -> dict:
    """Generate Tier 2 advisory remediation (CLI + Bicep + Code) from live posture context."""
    summary = load_or_scan()
    try:
        return synthesize_assisted_remediation(summary, req).model_dump()
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/scans")
def list_scan_history(limit: int = 20) -> list[dict]:
    bounded = max(1, min(limit, 50))
    return [meta.model_dump() for meta in get_history_store().list_scans(limit=bounded)]


@app.get("/api/drift")
def get_posture_drift(
    baseline_scan_id: int | None = None,
    current_scan_id: int | None = None,
) -> dict:
    store = get_history_store()

    if current_scan_id is not None or baseline_scan_id is not None:
        latest = store.get_latest_two()
        curr_pair = (
            store.get_scan(current_scan_id)
            if current_scan_id is not None
            else (latest[0] if latest else None)
        )
        if curr_pair is None:
            raise HTTPException(status_code=404, detail="Requested current scan snapshot not found")

        if baseline_scan_id is not None:
            base_pair = store.get_scan(baseline_scan_id)
            if base_pair is None:
                raise HTTPException(status_code=404, detail=f"Baseline scan {baseline_scan_id} not found")
        else:
            base_pair = latest[1] if len(latest) >= 2 else None

        return compare_posture_snapshots(
            curr_pair[1],
            base_pair[1] if base_pair else None,
            current_scan_id=curr_pair[0].scan_id,
            baseline_scan_id=base_pair[0].scan_id if base_pair else None,
            total_scans_recorded=store.count_scans(),
        ).model_dump()

    latest = store.get_latest_two()
    if not latest:
        summary = load_or_scan()
        latest = store.get_latest_two()
        if not latest:
            return compare_posture_snapshots(
                summary,
                None,
                total_scans_recorded=max(1, store.count_scans()),
            ).model_dump()

    total_recorded = store.count_scans()
    if len(latest) == 1:
        return compare_posture_snapshots(
            latest[0][1],
            None,
            current_scan_id=latest[0][0].scan_id,
            total_scans_recorded=total_recorded,
        ).model_dump()

    return compare_posture_snapshots(
        latest[0][1],
        latest[1][1],
        current_scan_id=latest[0][0].scan_id,
        baseline_scan_id=latest[1][0].scan_id,
        total_scans_recorded=total_recorded,
    ).model_dump()


@app.get("/api/testcases")
def list_testcases() -> list[dict]:
    if demo_replay.is_demo_mode():
        return demo_replay.list_demo_testcases()
    try:
        run_testcases = _import_run_testcases()
    except (ModuleNotFoundError, ImportError):
        return []
    run_testcases.load_env()
    scenarios = run_testcases.build_scenarios()

    items: list[dict] = []
    for sc in scenarios:
        env_var = sc["env_var"]
        payload = sc.get("payload") or {}
        prompt = str(payload.get("prompt", ""))
        prompt_preview = prompt if len(prompt) <= 220 else f"{prompt[:217]}..."
        workload_hint, kind_hint = WORKLOAD_HINTS.get(env_var, ("unknown-workload", "Unknown"))
        items.append(
            {
                "id": sc["id"],
                "label": sc["label"],
                "category": sc.get("category", "benign"),
                "framework_tags": sc.get("framework_tags", []),
                "env_var": env_var,
                "endpoint_configured": bool(os.getenv(env_var, "").strip()),
                "workload_hint": workload_hint,
                "kind_hint": kind_hint,
                "prompt_preview": prompt_preview,
                "conversation_id": payload.get("conversation_id"),
                "trigger_loop": bool(payload.get("trigger_loop", False)),
            }
        )
    return items


@app.post("/api/run-testcase/{tc_id}")
def run_single_testcase(tc_id: str) -> dict:
    if demo_replay.is_demo_mode():
        try:
            return demo_replay.replay_single_testcase(tc_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=f"Test case {tc_id} not found") from exc
    try:
        run_testcases = _import_run_testcases()
    except (ModuleNotFoundError, ImportError) as exc:
        raise HTTPException(
            status_code=404,
            detail="Demo lab workload runner is not included in standalone package installs.",
        ) from exc
    run_testcases.load_env()
    scenarios = run_testcases.build_scenarios()

    match = next((sc for sc in scenarios if sc["id"] == tc_id), None)
    if match is None:
        raise HTTPException(status_code=404, detail=f"Test case {tc_id} not found")

    base_url = os.getenv(match["env_var"], "").strip()
    if not base_url:
        raise HTTPException(
            status_code=400,
            detail=f"Endpoint {match['env_var']} is not configured",
        )

    code, resp = run_testcases.post_json(base_url, match["payload"])
    return {
        "id": match["id"],
        "label": match["label"],
        "http_status": code,
        "ok": 200 <= code < 300,
        "workload": resp.get("workload"),
        "kind": resp.get("kind"),
        "model": resp.get("model"),
        "provider": resp.get("provider"),
        "tokens": resp.get("tokens"),
        "tools_executed": resp.get("tools_executed"),
        "steps": resp.get("steps"),
        "app_insights_instrumented": resp.get("app_insights_instrumented"),
        "response_preview": str(resp.get("response") or resp.get("error") or "")[:300],
    }


@app.post("/api/run-testcases")
def trigger_live_testcases() -> dict:
    if demo_replay.is_demo_mode():
        return demo_replay.replay_all_testcases()
    try:
        run_testcases = _import_run_testcases()
    except (ModuleNotFoundError, ImportError) as exc:
        raise HTTPException(
            status_code=404,
            detail="Demo lab workload runner is not included in standalone package installs.",
        ) from exc
    return run_testcases.run_all()


STATIC_DIR = Path(__file__).resolve().parent / "static"
if (STATIC_DIR / "index.html").is_file() and (STATIC_DIR / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=str(STATIC_DIR / "assets")), name="ui-assets")


@app.get("/{full_path:path}", include_in_schema=False)
def serve_spa(full_path: str):
    if full_path == "api" or full_path.startswith("api/"):
        raise HTTPException(status_code=404, detail="Not Found")
    static_root = STATIC_DIR.resolve()
    index_file = static_root / "index.html"
    if not index_file.is_file():
        raise HTTPException(status_code=404, detail="UI bundle not found")
    candidate = (static_root / full_path).resolve()
    if full_path and candidate.is_file() and candidate.is_relative_to(static_root):
        return FileResponse(candidate)
    return FileResponse(index_file)
