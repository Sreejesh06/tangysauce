"""
AI-SPM Connector & Benchmark API (`connector/main.py`).

Authenticates strictly via the Read-Only Service Principal (`Reader` role),
executes the 3-stage Azure crawl + MITRE ATLAS/OWASP benchmark, caches the
latest real scan to `connector/cache/latest_scan.json`, and serves the React UI.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from analyzer.benchmark_engine import build_posture_summary
from analyzer.correlator import correlate_ai_inventory
from auth_verifier import verify_reader_only_access
from collectors.app_log_miner import mine_application_logs
from collectors.arm_discovery import discover_control_plane
from collectors.network_flow_miner import mine_network_flows
from config import CACHE_FILE, ConnectorConfig, ROOT_DIR
from models import PostureSummary

app = FastAPI(title="Azure AI-SPM Reader Connector & Benchmark API", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def execute_live_scan() -> PostureSummary:
    """Run full 3-stage crawl using ONLY the Reader Service Principal."""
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
    summary = build_posture_summary(cfg, identity, correlated)

    CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
    CACHE_FILE.write_text(summary.model_dump_json(indent=2))
    return summary


def load_or_scan() -> PostureSummary:
    if CACHE_FILE.exists():
        return PostureSummary.model_validate(json.loads(CACHE_FILE.read_text()))
    return execute_live_scan()


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "cache_present": CACHE_FILE.exists()}


@app.get("/api/identity")
def get_identity() -> dict:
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


@app.post("/api/run-testcases")
def trigger_live_testcases() -> dict:
    sys.path.insert(0, str(ROOT_DIR / "workloads"))
    import run_testcases  # type: ignore

    return run_testcases.run_all()
