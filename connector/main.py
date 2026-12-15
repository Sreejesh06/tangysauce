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
from typing import Any, Literal

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from aibom import build_cyclonedx_aibom
from analyzer.benchmark_engine import build_posture_summary
from analyzer.correlator import correlate_ai_inventory
from analyzer.drift_tracker import compare_posture_snapshots
from analyzer.policy_engine import PolicyMode, evaluate_runtime_policies
from analyzer.remediation_copilot import synthesize_assisted_remediation
from auth_verifier import verify_reader_only_access
from collectors.app_log_miner import mine_application_logs
from collectors.arm_discovery import discover_control_plane
from collectors.network_flow_miner import mine_network_flows
from config import ConnectorConfig, ROOT_DIR
from gcp_auth_verifier import verify_gcp_readonly_access
from gcp_config import GCPConnectorConfig
from history_store import ScanHistoryStore
from models import AssistedRemediationRequest, PostureDriftReport, PostureSummary
from normalizer import (
    AIPassport,
    CommonAssetRecord,
    build_capabilities_report,
    build_passports,
    normalize_posture,
)
from provider_contract import GCPProviderAdapter
from registry import WORKLOAD_ENV_HINTS
from registry_store import AIRegistryStore, RegistryRecord, RegistryTriageRequest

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
_last_arm_data: dict[str, Any] | None = None
_last_platform: Literal["azure", "gcp"] | None = None
_history_store = ScanHistoryStore()
_registry_store = AIRegistryStore()
_context_cache_lock = threading.Lock()
_context_cache_key: tuple[Any, ...] | None = None
_context_cache_val: tuple[PostureDriftReport, list[RegistryRecord], list[CommonAssetRecord], list[AIPassport]] | None = None
_registry_revision: int = 0


def _invalidate_normalized_cache() -> None:
    global _context_cache_key, _context_cache_val
    with _context_cache_lock:
        _context_cache_key = None
        _context_cache_val = None


class PolicyEvalRequest(BaseModel):
    mode: PolicyMode = "merged"
    client_policy: str | dict[str, Any] | None = None


def get_history_store() -> ScanHistoryStore:
    """Return app-scoped history store if injected (e.g., tests), else default store."""
    return getattr(app.state, "history_store", None) or _history_store


def get_registry_store() -> AIRegistryStore:
    """Return app-scoped AI registry store if injected (e.g., tests), else default store."""
    return getattr(app.state, "registry_store", None) or _registry_store


def _active_platform() -> Literal["azure", "gcp"]:
    return "gcp" if os.getenv("AISPM_PLATFORM", "azure").strip().lower() == "gcp" else "azure"


def _execute_live_scan_unlocked() -> PostureSummary:
    """Run full 3-stage crawl using ONLY the configured read-only identity."""
    global _live_posture, _last_arm_data, _last_platform
    platform = _active_platform()
    if platform == "gcp":
        cfg = GCPConnectorConfig.from_env()
        adapter = GCPProviderAdapter()
        identity = adapter.verify_identity(cfg)
        cp_data, app_logs, net_flows = adapter.collect(cfg)
        _last_arm_data = cp_data
        _last_platform = "gcp"
        correlated = adapter.correlate(cp_data, app_logs, net_flows)
        summary = adapter.build_summary(cfg, identity, correlated, arm_data=cp_data)
    else:
        cfg = ConnectorConfig.from_env()
        identity = verify_reader_only_access(cfg)
        arm_data = discover_control_plane(cfg)
        _last_arm_data = arm_data
        _last_platform = "azure"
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
    get_history_store().record_scan(summary)
    _invalidate_normalized_cache()
    return summary


def execute_live_scan() -> PostureSummary:
    """Always perform a fresh live scan and update in-memory posture."""
    with _scan_lock:
        return _execute_live_scan_unlocked()


def load_or_scan() -> PostureSummary:
    """Return in-memory live posture if present for active platform, else execute a live scan."""
    active_plat = _active_platform()
    if _live_posture is not None and (_last_platform is None or _last_platform == active_plat):
        return _live_posture
    with _scan_lock:
        if _live_posture is not None and (_last_platform is None or _last_platform == active_plat):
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
    platform = _active_platform()
    payload: dict[str, Any] = {"status": "ok", "scanned": _live_posture is not None}
    if platform == "gcp":
        payload["platform"] = "gcp"
    return payload


@app.get("/api/identity")
def get_identity() -> dict:
    if _active_platform() == "gcp":
        cfg = GCPConnectorConfig.from_env()
        return verify_gcp_readonly_access(cfg).model_dump()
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


def _resolve_drift_for_summary(summary: PostureSummary) -> PostureDriftReport:
    store = get_history_store()
    latest = store.get_latest_two()
    total_recorded = store.count_scans()
    if not latest:
        return compare_posture_snapshots(
            summary,
            None,
            total_scans_recorded=max(1, total_recorded),
        )
    if len(latest) == 1:
        same_snapshot = latest[0][1].scanned_at == summary.scanned_at
        return compare_posture_snapshots(
            summary,
            None if same_snapshot else latest[0][1],
            current_scan_id=latest[0][0].scan_id if same_snapshot else None,
            baseline_scan_id=None if same_snapshot else latest[0][0].scan_id,
            total_scans_recorded=total_recorded,
        )
    return compare_posture_snapshots(
        latest[0][1],
        latest[1][1],
        current_scan_id=latest[0][0].scan_id,
        baseline_scan_id=latest[1][0].scan_id,
        total_scans_recorded=total_recorded,
    )


def _build_normalized_context(
    summary: PostureSummary,
) -> tuple[PostureDriftReport, list[RegistryRecord], list[CommonAssetRecord], list[AIPassport]]:
    """Resolve drift, Step-2 registry records, 34-field Common Assets, and 11-section AI Passports."""
    global _context_cache_key, _context_cache_val
    hist_store = get_history_store()
    reg_store = get_registry_store()
    active_plat = _active_platform()
    explicit_plat = "gcp" if active_plat == "gcp" else None
    cache_key = (
        id(summary),
        summary.scanned_at,
        len(summary.workloads),
        id(hist_store),
        hist_store.count_scans(),
        id(reg_store),
        _registry_revision,
        id(_last_arm_data),
        active_plat,
    )
    with _context_cache_lock:
        if _context_cache_key == cache_key and _context_cache_val is not None:
            return _context_cache_val

    drift = _resolve_drift_for_summary(summary)
    registry_records = reg_store.reconcile_posture(summary)
    assets = normalize_posture(
        summary,
        drift=drift,
        registry_records=registry_records,
        arm_data=_last_arm_data,
        platform=explicit_plat,
    )
    passports = build_passports(summary, assets, registry_records=registry_records)
    result = (drift, registry_records, assets, passports)
    with _context_cache_lock:
        _context_cache_key = cache_key
        _context_cache_val = result
    return result


def _format_registry_response(records: list[RegistryRecord]) -> dict[str, Any]:
    return {
        "summary": {
            "total": len(records),
            "approved_count": sum(1 for r in records if r.validation_status == "APPROVED_AI"),
            "shadow_count": sum(1 for r in records if r.validation_status == "SHADOW_AI"),
            "retired_count": sum(1 for r in records if r.validation_status == "RETIRED"),
            "sla_overdue_count": sum(1 for r in records if r.is_sla_overdue),
        },
        "records": [r.model_dump() for r in records],
    }


def _load_recent_history_scans(limit: int = 10) -> list[PostureSummary]:
    store = get_history_store()
    scans: list[PostureSummary] = []
    for meta in store.list_scans(limit=limit):
        pair = store.get_scan(meta.scan_id)
        if pair is not None:
            scans.append(pair[1])
    return scans


def _evaluate_policies_for_posture(
    mode: PolicyMode,
    client_policy: str | dict[str, Any] | None = None,
) -> dict[str, Any]:
    summary = load_or_scan()
    registry_records = get_registry_store().reconcile_posture(summary)
    history_scans = _load_recent_history_scans(limit=10)
    return evaluate_runtime_policies(
        summary,
        history_scans=history_scans,
        mode=mode,
        client_policy=client_policy,
        registry_records=registry_records,
    )


@app.get("/api/assets")
def list_normalized_assets() -> list[dict]:
    summary = load_or_scan()
    _, _, assets, _ = _build_normalized_context(summary)
    return [a.model_dump() for a in assets]


@app.get("/api/assets/{asset_id}")
def get_normalized_asset(asset_id: str) -> dict:
    summary = load_or_scan()
    _, _, assets, _ = _build_normalized_context(summary)
    for asset in assets:
        if (
            asset.asset_id == asset_id
            or asset.name == asset_id
            or asset.asset_id.endswith(f":{asset_id}")
        ):
            return asset.model_dump()
    raise HTTPException(status_code=404, detail=f"Asset {asset_id} not found")


@app.get("/api/passports")
def list_ai_passports() -> list[dict]:
    summary = load_or_scan()
    _, _, _, passports = _build_normalized_context(summary)
    return [p.model_dump() for p in passports]


@app.get("/api/passports/{workload_id}")
def get_ai_passport(workload_id: str) -> dict:
    summary = load_or_scan()
    _, _, _, passports = _build_normalized_context(summary)
    for passport in passports:
        if (
            passport.workload_id == workload_id
            or passport.asset_id == workload_id
            or passport.passport_id == workload_id
        ):
            return passport.model_dump()
    raise HTTPException(status_code=404, detail=f"Passport {workload_id} not found")


@app.get("/api/aibom")
def get_cyclonedx_aibom() -> dict:
    summary = load_or_scan()
    _, _, assets, passports = _build_normalized_context(summary)
    return build_cyclonedx_aibom(summary, assets, passports)


@app.get("/api/registry")
def get_ai_registry() -> dict:
    summary = load_or_scan()
    records = get_registry_store().reconcile_posture(summary)
    return _format_registry_response(records)


@app.post("/api/registry/{workload_id}/triage")
def triage_ai_registry_workload(workload_id: str, req: RegistryTriageRequest) -> dict:
    global _registry_revision
    summary = load_or_scan()
    try:
        record = get_registry_store().apply_triage(workload_id, req, summary)
    except (KeyError, ValueError) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    _registry_revision += 1
    _invalidate_normalized_cache()
    return record.model_dump()


@app.get("/api/capabilities")
def get_connector_capabilities() -> dict:
    summary = load_or_scan()
    explicit_plat = "gcp" if _active_platform() == "gcp" else None
    return build_capabilities_report(summary, arm_data=_last_arm_data, platform=explicit_plat).model_dump()


@app.get("/api/policies/evaluate")
def evaluate_policies_get(mode: Literal["default", "client", "merged"] = "merged") -> dict:
    return _evaluate_policies_for_posture(mode=mode)


@app.post("/api/policies/evaluate")
def evaluate_policies_post(req: PolicyEvalRequest) -> dict:
    return _evaluate_policies_for_posture(mode=req.mode, client_policy=req.client_policy)


@app.get("/api/testcases")
def list_testcases() -> list[dict]:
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
