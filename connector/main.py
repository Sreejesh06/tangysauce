"""
AI-SPM Connector & Benchmark API (`connector/main.py`).

Authenticates strictly via the Read-Only Service Principal (`Reader` role),
executes the 3-stage Azure crawl + MITRE ATLAS/OWASP benchmark live against Azure,
holds the latest live scan only in memory, and serves the React UI.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import copy
import hmac
import inspect
import json
import logging
import os
import re
import sys
import tempfile
import threading
import time
import unicodedata
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Literal

from fastapi import BackgroundTasks, Body, Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, StrictBool, ValidationError

from aibom import build_cyclonedx_aibom
from compliance_crosswalk import build_compliance_summary
from analyzer.benchmark_engine import build_posture_summary
from analyzer.correlator import correlate_ai_inventory, correlate_aws_inventory, correlate_gcp_inventory
from analyzer.drift_tracker import compare_posture_snapshots
from analyzer.causal_graph import build_causal_graph, filter_graph
from analyzer.observability import cloud_observability
from pipeline_status import PipelineTracker, replay_snapshot
from passport_export import passport_to_html, passport_to_markdown
from workflow_remediation import build_remediation_workflow
from workflow_store import WorkflowError, WorkflowStore, WorkflowTransitionRequest
from analyzer.policy_engine import PolicyMode, evaluate_runtime_policies
from analyzer.remediation_copilot import synthesize_assisted_remediation
from auth_verifier import verify_reader_only_access
from collectors.app_log_miner import mine_application_logs
from collectors.arm_discovery import apply_cost_metric_fallback, discover_control_plane
from collectors.code_cicd import (
    config_fingerprint,
    empty_code_cicd_result,
    filter_code_and_cicd,
    scan_code_and_cicd,
    slim_code_cicd_posture,
)
from analyzer.iac_drift import evaluate_iac_drift
from collectors.iac_core import match_declarations
from collectors.network_flow_miner import mine_network_flows
from collectors.repo_scanner import empty_repo_scan_result, scan_repository_ai_inventory
from collectors.scm.base import scrub_secrets
import config as _config_mod
from config import (
    AWSConfig,
    ConnectorConfig,
    DEFAULT_DATA_DIR,
    GCPConfig,
    IntegrationSettingsStore,
    NotificationConfig,
    ROOT_DIR,
    SCMConfig,
    SiemPushConfig,
    get_local_repo_path,
    get_registry_admin_token,
    get_rescan_cloud,
    get_rescan_interval_minutes,
    is_aws_configured,
    is_gcp_configured,
    is_scm_configured,
)
from notifications import (
    NotificationDispatcher,
    NotificationStore,
)
from declared_registry_store import (
    DeclaredRegistryStore,
    ENTRY_FIELDS as DECLARED_ENTRY_FIELDS,
    StateConflictError,
)
import demo_replay
from eventgrid_handler import (
    EventGridEventStore,
    RescanCoordinator,
    auto_rescan_enabled,
    cloudevents_options_response,
    handle_eventgrid_payload,
    verify_webhook_secret,
)
from gcp_auth_verifier import verify_gcp_readonly_access
from gcp_config import GCPConnectorConfig
from history_store import ScanHistoryStore
from engineering_matcher import build_scm_coverage_scope, match_engineered_assets
from models import (
    AssistedRemediationRequest,
    DiscoveredWorkload,
    IdentityVerification,
    ModeSwitchRequest,
    PostureDriftReport,
    PostureSummary,
)
from normalizer import (
    AIPassport,
    CommonAssetRecord,
    build_capabilities_report,
    build_passports,
    normalize_posture,
)
from provider_contract import GCPProviderAdapter
from reconciliation import (
    RETIREMENT_MIN_DAYS,
    RETIREMENT_MIN_MISSED_SCANS,
    absence_update,
    build_scan_scope,
    entry_in_scope,
    reconcile,
)
from redactor import install_access_log_redaction, sanitize_evidence_payload
from registry import WORKLOAD_ENV_HINTS
from registry_import import (
    ImportFormatError,
    ImportTooLarge,
    MAX_IMPORT_BYTES,
    build_final_registry_rows,
    export_final_registry,
    normalize_entry,
    parse_registry_import,
)
from registry_store import (
    AIRegistryStore,
    AmbiguousWorkloadError,
    RegistryRecord,
    RegistryTriageRequest,
    _extract_asset_id,
    _extract_tags_ownership,
    _format_extra_iac_source,
    _parse_utc,
    _workload_cloud,
)
from rescan_scheduler import RescanScheduler
from routers.registry_router import (
    RegistryRouterHooks,
    configure_registry_router,
    router as registry_router,
)
from routers.setup_router import (
    configure_setup_router,
    enforce_loopback_origin,
    require_loopback_or_token,
    require_setup_auth,
    router as setup_router,
)
from runtime_setup import get_active_runtime_secrets, has_runtime_siem_overrides

# Query-string secrets (e.g. Event Grid `?code=`) must never reach the access log.
install_access_log_redaction()


@asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    # Again at startup: uvicorn configures its loggers after this module is imported.
    install_access_log_redaction()
    _start_rescan_scheduler()
    try:
        yield
    finally:
        _stop_rescan_scheduler()
        _stop_notification_dispatchers()


app = FastAPI(title="Azure AI-SPM Reader Connector & Benchmark API", version="1.0.0", lifespan=_lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$",
    allow_methods=["*"],
    allow_headers=["*"],
)

WORKLOAD_HINTS = WORKLOAD_ENV_HINTS

_scan_lock = threading.Lock()
_store_lock = threading.Lock()
_code_cicd_run_lock = threading.Lock()
_code_cicd_cache_lock = threading.Lock()
_code_cicd_cache: dict[str, Any] | None = None
_code_cicd_cache_loaded: bool = False
_code_cicd_thread: threading.Thread | None = None
_live_posture: PostureSummary | None = None
_live_inputs: dict[str, Any] | None = None  # unscored inputs of the last live scan (EventBridge incremental updates)
_demo_posture: PostureSummary | None = None
_last_arm_data: dict[str, Any] | None = None
_last_repo_scan: tuple[tuple[str, str, str], dict[str, Any]] | None = None


_last_platform: Literal["azure", "gcp"] | None = None
_history_store: ScanHistoryStore | None = None
_demo_history_store: ScanHistoryStore | None = None
_registry_store: AIRegistryStore | None = None


_context_cache_lock = threading.Lock()


_context_cache_key: tuple[Any, ...] | None = None


_context_cache_val: tuple[PostureDriftReport, list[RegistryRecord], list[CommonAssetRecord], list[AIPassport]] | None = None
_context_cache_reconciliation: dict[str, Any] | None = None
_context_cache_next_expiry: datetime | None = None


_registry_revision: int = 0
_declared_revision: int = 0


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _invalidate_normalized_cache() -> None:
    global _context_cache_key, _context_cache_val, _context_cache_reconciliation, _context_cache_next_expiry
    with _context_cache_lock:
        _context_cache_key = None
        _context_cache_val = None
        _context_cache_reconciliation = None
        _context_cache_next_expiry = None
_demo_registry_store: AIRegistryStore | None = None
_eventgrid_store: EventGridEventStore | None = None
_demo_eventgrid_store: EventGridEventStore | None = None
_integration_settings_store: IntegrationSettingsStore | None = None
_siem_watermark_store: Any = None
_siem_push_semaphore = threading.Semaphore(1)


class PolicyEvalRequest(BaseModel):
    mode: PolicyMode = "merged"
    client_policy: str | dict[str, Any] | None = None


class IntegrationTogglesPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    defender_alerts_pull_enabled: StrictBool | None = None
    sentinel_alerts_pull_enabled: StrictBool | None = None
    guardduty_alerts_pull_enabled: StrictBool | None = None
    scc_alerts_pull_enabled: StrictBool | None = None
    siem_push_enabled: StrictBool | None = None
    siem_push_webhook_enabled: StrictBool | None = None
    siem_push_sentinel_enabled: StrictBool | None = None
    siem_push_splunk_enabled: StrictBool | None = None
    defender_alerts_enabled: StrictBool | None = None
    sentinel_incidents_enabled: StrictBool | None = None
    guardduty_alerts_enabled: StrictBool | None = None
    scc_alerts_enabled: StrictBool | None = None


class SiemPushRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sinks: list[Literal["webhook", "sentinel_dcr", "splunk_hec"]] | None = None


def get_history_store(demo: bool | None = None) -> ScanHistoryStore:
    """Return app-scoped history store (isolated demo SQLite DB when in demo mode)."""
    global _history_store, _demo_history_store
    use_demo = demo_replay.is_demo_mode() if demo is None else demo
    if use_demo:
        override = getattr(app.state, "demo_history_store", None)
        if override is not None:
            return override
        with _store_lock:
            if _demo_history_store is None:
                _demo_history_store = ScanHistoryStore(db_path=DEFAULT_DATA_DIR / "demo_scan_history.sqlite3")
            return _demo_history_store

    override = getattr(app.state, "history_store", None)
    if override is not None:
        return override
    with _store_lock:
        if _history_store is None:
            _history_store = ScanHistoryStore()
        return _history_store


def get_registry_store(demo: bool | None = None) -> AIRegistryStore:
    """Return app-scoped AI registry store (isolated demo SQLite DB when in demo mode)."""
    global _registry_store, _demo_registry_store
    use_demo = demo_replay.is_demo_mode() if demo is None else demo
    if use_demo:
        override = getattr(app.state, "demo_registry_store", None)
        if override is not None:
            return override
        with _store_lock:
            if _demo_registry_store is None:
                _demo_registry_store = AIRegistryStore(db_path=DEFAULT_DATA_DIR / "demo_ai_registry.sqlite3")
            return _demo_registry_store

    override = getattr(app.state, "registry_store", None)
    if override is not None:
        return override
    with _store_lock:
        if _registry_store is None:
            _registry_store = AIRegistryStore()
        return _registry_store


def _active_platform() -> Literal["azure", "gcp"]:
    return "gcp" if os.getenv("AISPM_PLATFORM", "azure").strip().lower() == "gcp" else "azure"


def get_eventgrid_store(demo: bool | None = None) -> EventGridEventStore:
    """Return app-scoped Event Grid webhook store (PostgreSQL in SaaS, SQLite in demo/local)."""
    global _eventgrid_store, _demo_eventgrid_store
    use_demo = demo_replay.is_demo_mode() if demo is None else demo
    if use_demo:
        override = getattr(app.state, "demo_eventgrid_store", None)
        if override is not None:
            return override
        with _store_lock:
            if _demo_eventgrid_store is None:
                _demo_eventgrid_store = EventGridEventStore(db_path=DEFAULT_DATA_DIR / "demo_eventgrid_events.sqlite3")
            return _demo_eventgrid_store

    override = getattr(app.state, "eventgrid_store", None)
    if override is not None:
        return override
    with _store_lock:
        if _eventgrid_store is None:
            _eventgrid_store = EventGridEventStore()
        return _eventgrid_store


def get_integration_settings_store() -> IntegrationSettingsStore:
    """Return app-scoped store for persisted opt-in integration toggles."""
    global _integration_settings_store
    override = getattr(app.state, "integration_settings_store", None)
    if override is not None:
        return override
    with _store_lock:
        if _integration_settings_store is None:
            db_path = (
                DEFAULT_DATA_DIR / "integration_settings.sqlite3"
                if DEFAULT_DATA_DIR != _config_mod.DEFAULT_DATA_DIR
                else None
            )
            _integration_settings_store = IntegrationSettingsStore(db_path=db_path)
        return _integration_settings_store


def get_siem_watermark_store() -> Any:
    """Return app-scoped SIEM push watermark store (SQLite/PostgreSQL)."""
    global _siem_watermark_store
    from integrations.siem_push import SiemPushWatermarkStore

    override = getattr(app.state, "siem_watermark_store", None)
    if override is not None:
        return override
    with _store_lock:
        if _siem_watermark_store is None:
            db_path = (
                DEFAULT_DATA_DIR / "siem_watermarks.sqlite3"
                if DEFAULT_DATA_DIR != _config_mod.DEFAULT_DATA_DIR
                else None
            )
            _siem_watermark_store = SiemPushWatermarkStore(db_path=db_path)
        return _siem_watermark_store


def _allow_insecure_local_siem() -> bool:
    return bool(getattr(app.state, "allow_insecure_local_siem_for_tests", False))


def _allow_insecure_local_scm() -> bool:
    return bool(
        getattr(app.state, "allow_insecure_local_scm_for_tests", False)
        or getattr(app.state, "allow_insecure_local_siem_for_tests", False)
    )


def _build_runtime_siem_sinks(
    target_sinks: dict[str, bool],
    *,
    allow_local: bool,
) -> list[tuple[str, Any]]:
    """Return `(sink_name, factory)` pairs built from merged env + runtime_setup.json config."""
    from integrations.siem_push import SentinelDcrSink, SplunkHecSink, WebhookSink

    cfg = SiemPushConfig.from_env()
    specs: list[tuple[str, Any]] = []
    if target_sinks.get("webhook") and cfg.webhook_url and cfg.webhook_secret:
        specs.append(
            (
                "webhook",
                lambda: WebhookSink(
                    url=cfg.webhook_url,
                    secret=cfg.webhook_secret,
                    allow_insecure_local_for_tests=allow_local,
                ),
            )
        )
    if (
        target_sinks.get("sentinel_dcr")
        and cfg.sentinel_dce_url
        and cfg.sentinel_dcr_immutable_id
        and cfg.sentinel_push_tenant_id
        and cfg.sentinel_push_client_id
        and cfg.sentinel_push_client_secret
    ):
        specs.append(
            (
                "sentinel_dcr",
                lambda: SentinelDcrSink(
                    dce_url=cfg.sentinel_dce_url,
                    dcr_immutable_id=cfg.sentinel_dcr_immutable_id,
                    stream_name=cfg.sentinel_stream_name,
                    tenant_id=cfg.sentinel_push_tenant_id,
                    client_id=cfg.sentinel_push_client_id,
                    client_secret=cfg.sentinel_push_client_secret,
                    connector_client_id=cfg.connector_client_id,
                    allow_insecure_local_for_tests=allow_local,
                ),
            )
        )
    if target_sinks.get("splunk_hec") and cfg.splunk_hec_url and cfg.splunk_hec_token:
        specs.append(
            (
                "splunk_hec",
                lambda: SplunkHecSink(
                    url=cfg.splunk_hec_url,
                    token=cfg.splunk_hec_token,
                    index=cfg.splunk_hec_index,
                    source=cfg.splunk_hec_source,
                    sourcetype=cfg.splunk_hec_sourcetype,
                    allow_insecure_local_for_tests=allow_local,
                ),
            )
        )
    return specs


def _dispatch_events_to_sink_specs(
    events: list[dict[str, Any]],
    sink_specs: list[tuple[str, Any]],
    *,
    watermark_store: Any,
    runtime_secrets: tuple[str, ...],
) -> dict[str, Any]:
    from integrations.siem_push import SiemPushError, _scrub_secret_values_in_text

    results: list[dict[str, Any]] = []
    for sink_name, factory in sink_specs:
        try:
            sink = factory()
            res = sink.push(events, watermark_store=watermark_store)
            if runtime_secrets and isinstance(res, dict) and res.get("errors"):
                res["errors"] = [_scrub_secret_values_in_text(str(e), runtime_secrets) for e in res["errors"]]
            results.append(res)
        except SiemPushError as exc:
            results.append(
                {
                    "sink": sink_name,
                    "pushed": 0,
                    "skipped": 0,
                    "failed": 1,
                    "status_codes": [],
                    "errors": [_scrub_secret_values_in_text(str(exc), runtime_secrets)],
                }
            )
    return {"events_count": len(events), "results": results}


def _push_siem_with_runtime_config(
    summary: PostureSummary,
    *,
    target_sinks: dict[str, bool],
    wm_store: Any,
    allow_local: bool,
) -> dict[str, Any]:
    """Push OCSF 1.3 posture findings using merged env + runtime_setup.json config and secret scrubbing."""
    from integrations.siem_push import (
        extract_pushable_findings,
        push_summary_to_siem,
        sanitize_ocsf_event,
    )

    runtime_secrets = get_active_runtime_secrets()
    if not has_runtime_siem_overrides():
        kwargs: dict[str, Any] = {
            "enabled_sinks": target_sinks,
            "watermark_store": wm_store,
            "allow_insecure_local_for_tests": allow_local,
        }
        if "extra_secrets" in inspect.signature(push_summary_to_siem).parameters:
            kwargs["extra_secrets"] = runtime_secrets
        return push_summary_to_siem(summary, **kwargs)

    events = extract_pushable_findings(summary, extra_secrets=runtime_secrets)
    clean_events = (
        [sanitize_ocsf_event(ev, extra_secrets=runtime_secrets) for ev in events]
        if runtime_secrets
        else list(events)
    )
    sink_specs = _build_runtime_siem_sinks(target_sinks, allow_local=allow_local)
    return _dispatch_events_to_sink_specs(
        clean_events,
        sink_specs,
        watermark_store=wm_store,
        runtime_secrets=runtime_secrets,
    )


def _maybe_dispatch_post_scan_siem(summary: PostureSummary) -> None:
    """Dispatch OCSF 1.3 findings asynchronously outside `_scan_lock` when opt-in push is enabled."""
    if demo_replay.is_demo_mode():
        return
    try:
        toggles = get_integration_settings_store().get_toggles()
    except Exception:  # noqa: BLE001
        return
    if not toggles.get("siem_push_enabled", False):
        return
    target_sinks = {
        "webhook": bool(toggles.get("siem_push_webhook_enabled", False)),
        "sentinel_dcr": bool(toggles.get("siem_push_sentinel_enabled", False)),
        "splunk_hec": bool(toggles.get("siem_push_splunk_enabled", False)),
    }
    if not any(target_sinks.values()):
        return
    if not _siem_push_semaphore.acquire(blocking=False):
        return

    allow_local = _allow_insecure_local_siem()
    wm_store = get_siem_watermark_store()

    def _run() -> None:
        try:
            _push_siem_with_runtime_config(
                summary,
                target_sinks=target_sinks,
                wm_store=wm_store,
                allow_local=allow_local,
            )
        except Exception:  # noqa: BLE001
            pass
        finally:
            _siem_push_semaphore.release()

    threading.Thread(target=_run, daemon=True, name="siem-post-scan-push").start()


def _run_eventgrid_rescan(reason: dict[str, Any]) -> None:
    """Full live rescan triggered by Event Grid; tests may inject `app.state.eventgrid_rescan_callback`."""
    override = getattr(app.state, "eventgrid_rescan_callback", None)
    if override is not None:
        override(reason)
        return
    with _scan_lock:
        _execute_live_scan_unlocked()


_eventgrid_rescanner = RescanCoordinator(_run_eventgrid_rescan)


_scheduled_rescan_error: Exception | None = None
_rescan_scheduler: RescanScheduler | None = None


def _run_scheduled_rescan(reason: dict[str, Any]) -> None:
    """Full live rescan triggered by the periodic scheduler; tests may inject `app.state.scheduled_rescan_callback`."""
    global _scheduled_rescan_error
    _scheduled_rescan_error = None
    try:
        override = getattr(app.state, "scheduled_rescan_callback", None)
        if override is not None:
            override(reason)
            return
        cloud: CloudTarget | None = None
        raw_cloud = reason.get("cloud")
        if raw_cloud == "azure":
            cloud = "azure"
        elif raw_cloud == "aws":
            cloud = "aws"
        elif raw_cloud == "gcp":
            cloud = "gcp"
        elif raw_cloud == "all":
            cloud = "all"
        with _scan_lock:
            _ = _execute_live_scan_unlocked(cloud=cloud)
    except Exception as exc:
        _scheduled_rescan_error = exc
        raise


_scheduled_rescanner = RescanCoordinator(_run_scheduled_rescan)


def _trigger_scheduled_rescan() -> bool:
    if demo_replay.is_demo_mode():
        return False
    reason: dict[str, Any] = {
        "source": "scheduler",
        "cloud": get_rescan_cloud(),
    }
    if not _scheduled_rescanner.request(reason):
        return False
    _scheduled_rescanner.run(reason)
    if _scheduled_rescan_error is not None:
        raise _scheduled_rescan_error
    return True


def get_rescan_scheduler() -> RescanScheduler:
    """Return the active periodic rescan scheduler (or a disabled placeholder)."""
    global _rescan_scheduler
    override = getattr(app.state, "rescan_scheduler", None)
    if override is not None:
        return override
    if _rescan_scheduler is None:
        _rescan_scheduler = RescanScheduler(0, _trigger_scheduled_rescan)
    return _rescan_scheduler


def _start_rescan_scheduler() -> None:
    global _rescan_scheduler
    _stop_rescan_scheduler()
    interval_minutes = get_rescan_interval_minutes()
    if interval_minutes <= 0 or demo_replay.is_demo_mode():
        _rescan_scheduler = RescanScheduler(0, _trigger_scheduled_rescan)
        return
    _rescan_scheduler = RescanScheduler(interval_minutes * 60, _trigger_scheduled_rescan)
    _rescan_scheduler.start()


def _stop_rescan_scheduler() -> None:
    if _rescan_scheduler is not None:
        _rescan_scheduler.stop()


@app.get("/api/rescan/schedule")
def get_rescan_schedule() -> dict[str, object]:
    """Return status of the periodic background rescan scheduler."""
    return dict(get_rescan_scheduler().status())


@app.options("/api/events/eventgrid", include_in_schema=False)
def eventgrid_cloudevents_handshake(
    webhook_request_origin: str | None = Header(default=None),
) -> Response:
    """CloudEvents 1.0 webhook abuse-protection validation handshake."""
    return Response(status_code=200, headers=cloudevents_options_response(webhook_request_origin))


@app.post("/api/events/eventgrid")
async def receive_eventgrid_events(
    request: Request,
    background_tasks: BackgroundTasks,
    x_eventgrid_secret: str | None = Header(default=None),
    code: str | None = Query(default=None),
    auto_scan: bool | None = Query(default=None),
) -> dict:
    """Receive Azure Event Grid (Event Grid or CloudEvents 1.0 schema) notifications."""
    if not verify_webhook_secret(x_eventgrid_secret, code):
        raise HTTPException(status_code=401, detail="Invalid Event Grid webhook secret")
    try:
        payload = await request.json()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc

    rescan_enabled = auto_rescan_enabled() if auto_scan is None else auto_scan

    def _schedule(reason: dict[str, Any]) -> bool:
        if not rescan_enabled:
            return False
        if _eventgrid_rescanner.request(reason):
            background_tasks.add_task(_eventgrid_rescanner.run, reason)
        return True

    try:
        return handle_eventgrid_payload(payload, get_eventgrid_store(), schedule_rescan=_schedule)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


CloudTarget = Literal["azure", "gcp", "aws", "all"]


def _load_gcp_collector():
    from collectors import gcp as gcp_mod

    return gcp_mod


def _load_aws_collector():
    from collectors import aws as aws_mod

    return aws_mod


def _resolve_cloud_target(cloud: CloudTarget | None) -> CloudTarget:
    if cloud in ("azure", "gcp", "aws", "all"):
        return cloud
    return "all" if (is_gcp_configured() or is_aws_configured()) else "azure"


def _expected_clouds(cloud: CloudTarget) -> set[str]:
    """Clouds a scan of `cloud` produces (`all` = Azure, plus GCP/AWS only when configured)."""
    if cloud == "all":
        return (
            {"azure"}
            | ({"gcp"} if is_gcp_configured() else set())
            | ({"aws"} if is_aws_configured() else set())
        )
    return {cloud}


def _gcp_identity_placeholder(gcp_cfg: GCPConfig, gcp_auth: dict[str, Any]) -> IdentityVerification:
    return IdentityVerification(
        cloud="gcp",
        client_id=str(gcp_auth.get("reader_sa") or gcp_cfg.reader_sa or ""),
        principal_object_id=str(gcp_auth.get("wif_audience") or gcp_cfg.wif_audience or ""),
        subscription_id=",".join(gcp_cfg.project_ids),
        assigned_roles=[{"role_name": str(r), "scope": ",".join(gcp_cfg.project_ids)} for r in (gcp_auth.get("assigned_roles") or [])],
        actions=["*/read"],
        data_actions=[],
        is_least_privilege_reader=bool(gcp_auth.get("is_least_privilege_reader", False)),
        control_vs_data_plane_note=str(gcp_auth.get("note") or ""),
        credential_type=str(gcp_auth.get("credential_type") or gcp_cfg.auth_mode or "workload_identity_federation"),
    )


def _scan_aws() -> tuple[dict[str, Any], IdentityVerification, list]:
    """Run the AWS collector and correlate it into `DiscoveredWorkload(cloud="aws")`."""
    from collectors.aws.identity import build_identity_verification

    aws_cfg = AWSConfig.from_env()
    collector = _load_aws_collector()
    discover = collector.discover_aws_organization if aws_cfg.org_enabled else collector.discover_aws
    aws_data = discover(aws_cfg)
    if aws_cfg.iac_paths:
        from collectors.aws.iac_scanner import run_iac_cross_check

        aws_data["iac"] = run_iac_cross_check(aws_data, aws_cfg.iac_paths)
    from integrations.cnapp_siem import run_integrations

    integ = run_integrations(aws_data)
    if integ is not None:
        aws_data["integrations"] = integ
    return aws_data, build_identity_verification(aws_data.get("auth") or {}), correlate_aws_inventory(aws_data)


_pipeline = PipelineTracker()


def _execute_live_scan_unlocked(cloud: CloudTarget | None = None) -> PostureSummary:
    global _live_posture, _last_arm_data, _last_platform
    if cloud is None and not demo_replay.is_demo_mode() and _active_platform() == "gcp":
        # Single-project GCP scan (AISPM_PLATFORM=gcp, collectors/gcp_discovery.py).
        cfg = GCPConnectorConfig.from_env()
        adapter = GCPProviderAdapter()
        identity = adapter.verify_identity(cfg)
        cp_data, app_logs, net_flows = adapter.collect(cfg)
        _last_arm_data = cp_data
        correlated = adapter.correlate(cp_data, app_logs, net_flows)
        summary = adapter.build_summary(cfg, identity, correlated, arm_data=cp_data)
        _live_posture = summary
        _last_platform = "gcp"
        get_history_store(demo=False).record_scan(summary)
        _invalidate_normalized_cache()
        return summary
    try:
        summary = _execute_live_scan_tracked(cloud)
    except BaseException as exc:  # recorded for /api/pipeline, then re-raised unchanged
        _pipeline.fail(exc)
        raise
    if not demo_replay.is_demo_mode():
        _last_platform = "azure"
    _invalidate_normalized_cache()
    return summary


def _execute_live_scan_tracked(cloud: CloudTarget | None = None) -> PostureSummary:
    """Run full crawl across Azure and/or GCP using Reader-only credentials."""
    global _live_posture, _demo_posture, _last_arm_data, _live_inputs, _last_repo_scan
    if demo_replay.is_demo_mode():
        summary = demo_replay.execute_demo_scan(get_history_store(demo=True))
        _demo_posture = summary
        _last_arm_data = None
        return summary

    target = _resolve_cloud_target(cloud)
    run_azure = target in ("azure", "all")
    run_gcp = target == "gcp" or (target == "all" and is_gcp_configured())
    run_aws = target == "aws" or (target == "all" and is_aws_configured())
    _pipeline.begin([c for c, on in (("azure", run_azure), ("gcp", run_gcp), ("aws", run_aws)) if on])

    cfg: ConnectorConfig | None = None
    identity: IdentityVerification | None = None
    arm_data: dict[str, Any] | None = None
    app_logs: dict[str, Any] | None = None
    net_flows: dict[str, Any] | None = None
    correlated = []

    collector_telemetry: list[dict[str, Any]] = []
    if run_azure:
        with _pipeline.stage("azure", "collect"):
            cfg = ConnectorConfig.from_env()
            identity = verify_reader_only_access(cfg)
            arm_data = discover_control_plane(cfg)
            _last_arm_data = arm_data
            collector_telemetry.extend(arm_data.get("collector_telemetry") or [])
            ws_ids = [w["customer_id"] for w in arm_data.get("workspaces", []) if w.get("customer_id")]
            aoai_hosts = [
                acct.get("endpoint", "").replace("https://", "").rstrip("/")
                for acct in arm_data.get("ai_accounts", [])
            ]
            if "telemetry_out" in inspect.signature(mine_application_logs).parameters:
                app_logs = mine_application_logs(cfg, ws_ids, telemetry_out=collector_telemetry)
            else:
                app_logs = mine_application_logs(cfg, ws_ids)
            apply_cost_metric_fallback(arm_data, app_logs)
            if "telemetry_out" in inspect.signature(mine_network_flows).parameters:
                net_flows = mine_network_flows(cfg, ws_ids, aoai_hosts, telemetry_out=collector_telemetry)
            else:
                net_flows = mine_network_flows(cfg, ws_ids, aoai_hosts)
        with _pipeline.stage("azure", "correlate"):
            correlated.extend(correlate_ai_inventory(arm_data, app_logs, net_flows))
    else:
        _last_arm_data = None

    gcp_data: dict[str, Any] | None = None
    gcp_identity: dict[str, Any] | None = None
    if run_gcp:
        with _pipeline.stage("gcp", "collect"):
            gcp_cfg = GCPConfig.from_env()
            gcp_mod = _load_gcp_collector()
            gcp_data = gcp_mod.discover_gcp(gcp_cfg)
            gcp_identity = dict(gcp_data.get("auth") or {})
        with _pipeline.stage("gcp", "correlate"):
            correlated.extend(correlate_gcp_inventory(gcp_data))
        if cfg is None:
            cfg = ConnectorConfig(
                tenant_id=gcp_cfg.tenant_id,
                client_id=gcp_cfg.client_id,
                client_secret="",
                subscription_id=",".join(gcp_cfg.project_ids),
                resource_group=gcp_cfg.project_ids[0],
                location=(gcp_cfg.regions[0] if gcp_cfg.regions else "global"),
            )
        if identity is None:
            identity = _gcp_identity_placeholder(gcp_cfg, gcp_identity)

    aws_data: dict[str, Any] | None = None
    aws_identity: dict[str, Any] | None = None
    if run_aws:
        with _pipeline.stage("aws", "collect"):
            aws_data, aws_id_model, aws_workloads = _scan_aws()
        aws_identity = dict(aws_data.get("auth") or {})
        with _pipeline.stage("aws", "correlate"):
            correlated.extend(aws_workloads)
        if cfg is None:
            regions = aws_data.get("regions") or ["us-east-1"]
            cfg = ConnectorConfig(
                tenant_id="", client_id="", client_secret="",
                subscription_id=str(aws_data.get("account_id") or ""),
                resource_group=str(aws_data.get("account_id") or "aws-account"),
                location=",".join(regions),
            )
        if identity is None:
            identity = aws_id_model

    assert cfg is not None and identity is not None
    repo_t0 = time.perf_counter()
    repo_scan_data = scan_repository_ai_inventory()
    repo_status = repo_scan_data.get("status")
    if repo_status == "scanned":
        repo_telemetry_status = "ok"
    elif repo_status == "not_configured":
        repo_telemetry_status = "skipped"
    else:
        repo_telemetry_status = "empty"
    collector_telemetry.append(
        {
            "stage": "repo_scan",
            "collector": "repo_scanner",
            "api_or_table": (
                "local+github+ado"
                if repo_scan_data.get("root_dir")
                else ("none" if repo_status == "not_configured" else "github+ado")
            ),
            "api_version": "v1",
            "status": repo_telemetry_status,
            "duration_ms": round(max(0.0, (time.perf_counter() - repo_t0) * 1000.0), 2),
            "row_count": (
                len(repo_scan_data.get("ai_sdks_detected") or [])
                + len(repo_scan_data.get("github_repos_scanned") or [])
                + len(repo_scan_data.get("ado_repos_scanned") or [])
            ),
            "note": (
                f"bicep={repo_scan_data.get('bicep_files_count', 0)}, "
                f"tf={repo_scan_data.get('terraform_files_count', 0)}, "
                f"gh={len(repo_scan_data.get('github_repos_scanned') or [])}, "
                f"ado={len(repo_scan_data.get('ado_repos_scanned') or [])}"
            ),
        }
    )
    cached_code_cicd = _get_cached_code_cicd()
    code_cicd_for_summary = slim_code_cicd_posture(
        cached_code_cicd,
        refresh_in_progress=_is_code_cicd_refresh_in_progress(),
    )
    recent_eg_events = get_eventgrid_store(demo=False).list_recent(limit=50)
    _live_inputs = {
        "cfg": cfg, "identity": identity, "base_workloads": copy.deepcopy([w for w in correlated if w.cloud not in ("aws", "gcp")]),
        "arm_data": arm_data, "app_logs": app_logs, "net_flows": net_flows, "gcp_data": copy.deepcopy(gcp_data), "gcp_identity": gcp_identity,
        "aws_data": copy.deepcopy(aws_data), "aws_identity": aws_identity, "repo_scan": copy.deepcopy(repo_scan_data),
    } if (aws_data is not None or gcp_data is not None) else None
    _clouds_run = [c for c, on in (("azure", run_azure), ("gcp", run_gcp), ("aws", run_aws)) if on]
    with _pipeline.stage(_clouds_run[0], "benchmark"):
        summary = build_posture_summary(
            cfg,
            identity,
            correlated,
            arm_data=arm_data,
            app_logs=app_logs,
            net_flows=net_flows,
            gcp_data=gcp_data,
            gcp_identity=gcp_identity,
            telemetry_out=collector_telemetry,
            repo_scan=repo_scan_data,
            eventgrid_events=recent_eg_events,
            aws_data=aws_data,
            aws_identity=aws_identity,
        )
    summary.code_and_cicd = code_cicd_for_summary
    for _c in _clouds_run[1:]:
        _pipeline.skip(_c, "benchmark", f"scored together with {_clouds_run[0]} in one pass")
    _live_posture = summary
    _last_repo_scan = None
    with _pipeline.stage(_clouds_run[0], "persist"):
        get_history_store(demo=False).record_scan(summary)
    for _c in _clouds_run[1:]:
        _pipeline.skip(_c, "persist", f"stored together with {_clouds_run[0]}")
    _pipeline.finish(summary)
    if is_scm_configured() and _is_code_cicd_cache_stale(cached_code_cicd):
        # Set the flag before the thread starts: a fast refresh then overwrites it with False.
        summary.code_and_cicd["refresh_in_progress"] = True
        refresh_res = refresh_code_and_cicd()
        if refresh_res.get("status") not in ("started", "already_running"):
            summary.code_and_cicd["refresh_in_progress"] = False
    return summary


def execute_live_scan(cloud: CloudTarget | None = None) -> PostureSummary:
    """Always perform a fresh scan (live Azure/GCP or Demo Replay) and update posture."""
    with _scan_lock:
        summary = _execute_live_scan_unlocked(cloud=cloud)
    _maybe_dispatch_post_scan_siem(summary)
    return summary


def load_or_scan(cloud: CloudTarget | None = None) -> PostureSummary:
    """Return in-memory posture for active mode, else seed demo or run live scan."""
    global _live_posture, _demo_posture
    if demo_replay.is_demo_mode():
        if _demo_posture is not None and demo_replay.demo_posture_matches_config(_demo_posture):
            return _demo_posture
        with _scan_lock:
            if _demo_posture is not None and demo_replay.demo_posture_matches_config(_demo_posture):
                return _demo_posture
            _demo_posture = demo_replay.ensure_demo_history_seeded(get_history_store(demo=True))
            return _demo_posture

    if cloud is None and _active_platform() == "gcp":
        if _live_posture is not None and _last_platform == "gcp":
            return _live_posture
        with _scan_lock:
            if _live_posture is not None and _last_platform == "gcp":
                return _live_posture
            return _execute_live_scan_unlocked()

    # A posture from the single-project GCP scan never answers a multi-cloud/Azure request.
    cached = _live_posture if _last_platform != "gcp" else None
    if cached is not None and (
        cloud is None
        or (cloud == "all" and set(cached.clouds_scanned) == _expected_clouds("all"))
        or (cloud in ("azure", "gcp", "aws") and cached.clouds_scanned == [cloud])
    ):
        return cached
    with _scan_lock:
        cached = _live_posture if _last_platform != "gcp" else None
        if cached is not None and cloud is None:
            return cached
        if cloud is None:
            store = get_history_store(demo=False)
            if store.backend == "postgresql":
                latest = store.get_latest_two()
                if latest:
                    _live_posture = latest[0][1]
                    return _live_posture
        return _execute_live_scan_unlocked(cloud=cloud)


def _import_run_testcases():
    workloads_dir = ROOT_DIR / "workloads"
    if workloads_dir.is_dir() and str(workloads_dir) not in sys.path:
        sys.path.insert(0, str(workloads_dir))
    import run_testcases  # type: ignore

    return run_testcases


@app.get("/api/health")
def health() -> dict:
    active_posture = _demo_posture if demo_replay.is_demo_mode() else _live_posture
    payload: dict[str, Any] = {
        "status": "ok",
        "scanned": active_posture is not None,
        "storage_backend": get_history_store().backend,
    }
    if _active_platform() == "gcp":
        payload["platform"] = "gcp"
    return payload


@app.get("/api/mode")
def get_runtime_mode() -> dict:
    return {
        "mode": "demo" if demo_replay.is_demo_mode() else "live",
        "demo_available": demo_replay.demo_assets_available(),
        "source": demo_replay.DEMO_SOURCE_LABEL,
    }


@app.post("/api/mode")
def set_runtime_mode(
    req: ModeSwitchRequest,
    _auth: None = Depends(require_loopback_or_token),
) -> dict:
    demo_replay.set_demo_mode(req.mode == "demo")
    _invalidate_normalized_cache()
    if req.mode == "demo":
        load_or_scan()
    return {
        "mode": req.mode,
        "demo_available": demo_replay.demo_assets_available(),
        "source": demo_replay.DEMO_SOURCE_LABEL,
    }


def _verify_aws_identity() -> dict[str, Any]:
    try:
        aws_cfg = AWSConfig.from_env()
    except ValueError as exc:  # e.g. AssumeRole configured without ExternalId
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _load_aws_collector().verify_aws_reader_access(aws_cfg)


@app.get("/api/identity")
def get_identity(cloud: CloudTarget = "azure") -> dict:
    if demo_replay.is_demo_mode():
        if cloud == "azure":
            return demo_replay.get_demo_identity().model_dump()
        if cloud == "gcp":
            return {"cloud": "gcp", "auth_mode": "demo", "is_least_privilege_reader": True}
        if cloud == "aws":
            return demo_replay.get_demo_aws_identity()
        return {
            "azure": demo_replay.get_demo_identity().model_dump(),
            "gcp": {"cloud": "gcp", "auth_mode": "demo", "is_least_privilege_reader": True},
            "aws": demo_replay.get_demo_aws_identity(),
        }

    if cloud == "azure" and _active_platform() == "gcp":
        # Single-project GCP platform: the default identity is the GCP reader.
        return verify_gcp_readonly_access(GCPConnectorConfig.from_env()).model_dump()

    if cloud == "azure":
        cfg = ConnectorConfig.from_env()
        return verify_reader_only_access(cfg).model_dump()

    if cloud == "aws":
        return _verify_aws_identity()

    gcp_cfg = GCPConfig.from_env()
    gcp_mod = _load_gcp_collector()
    gcp_res = gcp_mod.verify_gcp_reader_access(gcp_cfg)
    if cloud == "gcp":
        return gcp_res

    cfg = ConnectorConfig.from_env()
    az_res = verify_reader_only_access(cfg).model_dump()
    out = {"azure": az_res, "gcp": gcp_res}
    if is_aws_configured():
        out["aws"] = _verify_aws_identity()
    return out


@app.post("/api/scan")
def run_scan(cloud: CloudTarget | None = None) -> dict:
    summary = execute_live_scan(cloud=cloud)
    demo = demo_replay.is_demo_mode()
    try:
        (_, reg_records, _, _), _ = _build_normalized_context_with_reconciliation(summary, demo=demo)
        return _apply_posture_governance_overlay(summary, reg_records)
    except Exception:
        return summary.model_dump()


def _apply_posture_governance_overlay(
    summary: PostureSummary,
    records: list[RegistryRecord],
) -> dict[str, Any]:
    state_by_asset = {r.asset_id: r.governance_state for r in records}
    state_by_wid = {r.workload_id: r.governance_state for r in records}
    data = summary.model_dump()
    data["governance_summary"] = _summarize_registry_records(records)
    for w, w_dict in zip(summary.workloads, data.get("workloads") or []):
        aid = _extract_asset_id(w, summary.subscription_id)
        w_dict["governance_state"] = state_by_asset.get(aid) or state_by_wid.get(w.id, "")
    return data


@app.get("/api/posture")
def get_posture(cloud: CloudTarget | None = None) -> dict:
    demo = demo_replay.is_demo_mode()
    if demo:
        if cloud == "aws":
            if not demo_replay.aws_demo_available():
                raise HTTPException(status_code=404, detail="AWS demo replay data is not bundled.")
            summary = demo_replay.get_demo_aws_posture()
            _, records, _, _ = _build_normalized_context(summary, demo=True)
            return _apply_posture_governance_overlay(summary, records)
        if cloud == "gcp":
            summary = demo_replay.get_demo_gcp_empty_posture(load_or_scan())
            data = summary.model_dump()
            data["governance_summary"] = _summarize_registry_records([])
            return data
        if cloud == "azure":
            summary = demo_replay.get_demo_azure_only_posture()
            _, records, _, _ = _build_normalized_context(summary, demo=True)
            return _apply_posture_governance_overlay(summary, records)
        summary = load_or_scan(cloud=cloud)
        _, records, _, _ = _build_normalized_context(summary, demo=True)
        return _apply_posture_governance_overlay(summary, records)
    summary = load_or_scan(cloud=cloud)
    _, records, _, _ = _build_normalized_context(summary, demo=False)
    data = _apply_posture_governance_overlay(summary, records)
    data["code_and_cicd"] = slim_code_cicd_posture(
        _get_slim_cached_code_cicd() or data.get("code_and_cicd"),
        refresh_in_progress=_is_code_cicd_refresh_in_progress(),
    )
    return data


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


def _resolve_drift_for_summary(summary: PostureSummary, *, demo: bool | None = None) -> PostureDriftReport:
    store = get_history_store(demo=demo)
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


_REGISTRY_ACTOR_DEFAULT = "security-reviewer"
_REGISTRY_ACTOR_MAX_LEN = 128
_REGISTRY_FILENAME_MAX_LEN = 255
MAX_IMPORT_REQUEST_BYTES = 6 * 1024 * 1024
_AZURE_SUB_PATH_RE = re.compile(r"/subscriptions/([^/]+)", re.IGNORECASE)
_GCP_PROJECT_SEG_RE = re.compile(r"projects/([^/]+)", re.IGNORECASE)


class RegistryImportPreviewRequest(BaseModel):
    format: str = Field(..., max_length=32)
    filename: str = Field(default="", max_length=_REGISTRY_FILENAME_MAX_LEN)
    content: str = Field(..., max_length=MAX_IMPORT_BYTES)
    actor: str = Field(default=_REGISTRY_ACTOR_DEFAULT, max_length=_REGISTRY_ACTOR_MAX_LEN)


class RegistryActorRequest(BaseModel):
    actor: str = Field(default=_REGISTRY_ACTOR_DEFAULT, max_length=_REGISTRY_ACTOR_MAX_LEN)


class RegistryLinkRequest(BaseModel):
    asset_id: str = Field(..., max_length=512)
    actor: str = Field(default=_REGISTRY_ACTOR_DEFAULT, max_length=_REGISTRY_ACTOR_MAX_LEN)


def _normalize_registry_actor(raw: Any) -> str:
    if raw is None:
        return _REGISTRY_ACTOR_DEFAULT
    cleaned = "".join(ch for ch in str(raw) if unicodedata.category(ch) != "Cc").strip()
    if not cleaned:
        return _REGISTRY_ACTOR_DEFAULT
    return cleaned[:_REGISTRY_ACTOR_MAX_LEN]


def _require_registry_admin_token(x_registry_admin_token: str | None, *, demo: bool) -> None:
    """Enforce X-Registry-Admin-Token via constant-time compare (bypassed when caller's `demo` is True)."""
    if demo:
        return
    expected = get_registry_admin_token()
    if not expected:
        raise HTTPException(
            status_code=403,
            detail="registry import is disabled: set REGISTRY_ADMIN_TOKEN",
        )
    if not x_registry_admin_token or not hmac.compare_digest(x_registry_admin_token, expected):
        raise HTTPException(
            status_code=403,
            detail="Invalid or missing X-Registry-Admin-Token.",
        )


def _require_registry_triage_auth(
    request: Request,
    x_registry_admin_token: str | None,
    *,
    demo: bool,
) -> None:
    """Enforce X-Registry-Admin-Token when configured; otherwise require loopback origin in live mode."""
    if demo:
        return
    expected = get_registry_admin_token()
    if expected:
        if not x_registry_admin_token or not hmac.compare_digest(x_registry_admin_token, expected):
            raise HTTPException(
                status_code=403,
                detail="Invalid or missing X-Registry-Admin-Token.",
            )
        return
    enforce_loopback_origin(request)


async def _read_bounded_import_body(
    request: Request,
    *,
    max_bytes: int = MAX_IMPORT_REQUEST_BYTES,
) -> bytes:
    """Read request body up to `max_bytes`, rejecting oversized payloads with 413 before JSON parsing."""
    raw_cl = request.headers.get("content-length")
    if raw_cl is not None:
        try:
            content_length = int(raw_cl.strip())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid Content-Length header.") from exc
        if content_length < 0:
            raise HTTPException(status_code=400, detail="Invalid Content-Length header.")
        if content_length > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Import request body exceeds maximum size of {max_bytes} bytes.",
            )

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Import request body exceeds maximum size of {max_bytes} bytes.",
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _workload_account_ref(w: DiscoveredWorkload, summary: PostureSummary, cloud: str) -> str:
    raw = w.raw_evidence if isinstance(w.raw_evidence, dict) else {}
    rid = str(w.resource_id or "").strip()
    if cloud == "azure":
        m = _AZURE_SUB_PATH_RE.search(rid)
        if m and m.group(1).strip():
            return m.group(1).strip()
        sub_id = str(getattr(summary, "subscription_id", "") or "").strip()
        if sub_id and "," not in sub_id:
            return sub_id
    elif cloud == "aws":
        aws_res = raw.get("aws_resource") if isinstance(raw.get("aws_resource"), dict) else {}
        acct = str(raw.get("account_id") or aws_res.get("account_id") or "").strip()
        if acct:
            return acct
        if rid.startswith("arn:"):
            arn_parts = rid.split(":")
            if len(arn_parts) >= 5 and arn_parts[4].strip():
                return arn_parts[4].strip()
        aws_posture = getattr(summary, "aws_posture", None)
        if aws_posture is not None:
            p_acct = str(getattr(aws_posture, "account_id", "") or "").strip()
            if p_acct:
                return p_acct
        aws_id = getattr(summary, "aws_identity", None)
        if isinstance(aws_id, dict):
            id_acct = str(aws_id.get("account_id") or "").strip()
            if id_acct:
                return id_acct
    elif cloud == "gcp":
        gcp_res = raw.get("gcp_resource") if isinstance(raw.get("gcp_resource"), dict) else {}
        pid = str(raw.get("project_id") or gcp_res.get("project_id") or "").strip()
        if pid:
            return pid
        m = _GCP_PROJECT_SEG_RE.search(rid)
        if m and m.group(1).strip():
            return m.group(1).strip()
        gcp_posture = getattr(summary, "gcp_posture", None)
        if gcp_posture is not None:
            pids = getattr(gcp_posture, "project_ids", None) or []
            if pids and str(pids[0]).strip():
                return str(pids[0]).strip()
    aid = _extract_asset_id(w, summary.subscription_id)
    parts = aid.split(":", 2)
    return parts[1].strip() if len(parts) == 3 else ""


def _workload_region(w: DiscoveredWorkload, cloud: str) -> str:
    loc = str(w.location or "").strip()
    if loc:
        return loc
    rid = str(w.resource_id or "").strip()
    if cloud == "aws" and rid.startswith("arn:"):
        arn_parts = rid.split(":")
        if len(arn_parts) >= 4:
            return arn_parts[3].strip()
    return ""


def _load_stored_registry_owners(reg_store: AIRegistryStore) -> dict[str, tuple[str, str]]:
    """Fetch `{asset_id: (owner, owner_source)}` from `ai_registry` in a single query."""
    connect = getattr(reg_store, "_connect", None)
    lock = getattr(reg_store, "_lock", None)
    if connect is None or lock is None:
        return {}
    out: dict[str, tuple[str, str]] = {}
    with lock, connect() as conn:
        rows = conn.execute("SELECT asset_id, owner, owner_source FROM ai_registry").fetchall()
    for row in rows:
        aid = str(row["asset_id"] or "").strip()
        if aid:
            owner_val = str(row["owner"] or "").strip()
            owner_src = str(row["owner_source"] or "").strip()
            out[aid] = (owner_val, owner_src)
    return out


def _build_match_records(
    summary: PostureSummary,
    reg_store: AIRegistryStore,
) -> list[dict[str, Any]]:
    stored_owners = _load_stored_registry_owners(reg_store)
    records: list[dict[str, Any]] = []
    for w in summary.workloads:
        asset_id = _extract_asset_id(w, summary.subscription_id)
        cloud = _workload_cloud(w)
        stored_owner, stored_source = stored_owners.get(asset_id, ("", ""))
        tag_owner, _tag_team = _extract_tags_ownership(w)
        # Compare declared owner against observed cloud/triage ownership (not a previously imported registry owner).
        obs_owner = stored_owner if (stored_owner and stored_source != "registry") else (tag_owner or "")
        records.append(
            {
                "asset_id": asset_id,
                "name": str(w.name or ""),
                "cloud": cloud,
                "account_ref": _workload_account_ref(w, summary, cloud),
                "resource_id": str(w.resource_id or ""),
                "resource_type": str(w.resource_type or ""),
                "region": _workload_region(w, cloud),
                "owner": obs_owner,
                "models": list(w.models or []),
                "has_active_traffic": bool(w.call_count_24h > 0 or w.traces or w.network_flows),
            }
        )
    return records


def _build_normalized_context_with_reconciliation(
    summary: PostureSummary,
    *,
    demo: bool | None = None,
) -> tuple[
    tuple[PostureDriftReport, list[RegistryRecord], list[CommonAssetRecord], list[AIPassport]],
    dict[str, Any],
]:
    """Resolve drift, declared reconciliation, Step-2 registry records, Common Assets, and AI Passports."""
    global _context_cache_key, _context_cache_val, _context_cache_reconciliation, _context_cache_next_expiry
    use_demo = demo_replay.is_demo_mode() if demo is None else demo
    hist_store = get_history_store(demo=use_demo)
    reg_store = get_registry_store(demo=use_demo)
    declared_store = get_declared_registry_store(demo=use_demo)
    active_plat = _active_platform()
    arm_data = None if use_demo else _last_arm_data
    explicit_plat = "gcp" if active_plat == "gcp" else None
    now = _utc_now()
    hour_bucket = int(now.timestamp() // 3600)
    cicd_stamp = None if use_demo else _get_cached_code_cicd_stamp()
    cache_key = (
        id(summary),
        summary.scanned_at,
        len(summary.workloads),
        id(hist_store),
        hist_store.count_scans(),
        id(reg_store),
        _registry_revision,
        id(declared_store),
        _declared_revision,
        id(arm_data),
        active_plat,
        use_demo,
        cicd_stamp,
        hour_bucket,
    )
    with _context_cache_lock:
        if (
            _context_cache_key == cache_key
            and _context_cache_val is not None
            and _context_cache_reconciliation is not None
            and (_context_cache_next_expiry is None or now < _context_cache_next_expiry)
        ):
            return _context_cache_val, _context_cache_reconciliation

    active_entries = declared_store.list_entries(active_only=True)
    has_imports = len(active_entries) > 0
    match_records = _build_match_records(summary, reg_store)
    scope = build_scan_scope(summary)
    confirmed_links = declared_store.confirmed_links() if has_imports else {}
    rejected_pairs = declared_store.rejected_pairs() if has_imports else set()
    stored_absence = declared_store.absence(active_only=True) if has_imports else {}

    recon = reconcile(
        active_entries,
        match_records,
        scope=scope,
        confirmed_links=confirmed_links,
        rejected_pairs=rejected_pairs,
        absence=stored_absence,
        now=now,
    )

    if has_imports:
        matched_eids = set(recon["matches"].keys())
        present_eids = matched_eids | {
            str(it.get("entry_id") or "")
            for it in recon["items"]
            if it.get("kind") == "entry"
            and it.get("reconciliation_status") == "DUPLICATE_CONFLICT"
            and it.get("entry_id")
        }
        scanned_at = str(summary.scanned_at or "").strip()
        absence_updates: dict[str, dict[str, Any]] = {}
        updated_absence_by_eid: dict[str, dict[str, Any]] = {}
        for entry in active_entries:
            eid = str(entry.get("entry_id") or "")
            if not eid:
                continue
            prev_state = stored_absence.get(eid) or {}
            is_matched = eid in present_eids
            decl_status = str(entry.get("declared_status") or "").strip().lower()
            in_scope = False if decl_status == "planned" else entry_in_scope(entry, scope)
            prev_for_engine = {
                "missed_scans": int(prev_state.get("missed_scans") or 0),
                "first_missed_at": str(prev_state.get("first_missed_at") or ""),
                "last_counted_scan_at": str(prev_state.get("last_counted_scan_at") or ""),
            }
            upd = absence_update(
                prev_for_engine,
                entry_in_scope=in_scope,
                matched=is_matched,
                scanned_at=scanned_at,
            )
            updated_absence_by_eid[eid] = upd
            new_last_counted = str(upd.get("last_counted_scan_at") or "")
            new_last_matched = scanned_at if is_matched else str(prev_state.get("last_matched_at") or "")
            if (
                int(upd["missed_scans"]) != int(prev_state.get("missed_scans") or 0)
                or str(upd["first_missed_at"]) != str(prev_state.get("first_missed_at") or "")
                or new_last_counted != str(prev_state.get("last_counted_scan_at") or "")
                or new_last_matched != str(prev_state.get("last_matched_at") or "")
            ):
                absence_updates[eid] = {
                    "last_matched_at": new_last_matched,
                    "missed_scans": int(upd["missed_scans"]),
                    "first_missed_at": str(upd["first_missed_at"]),
                    "last_counted_scan_at": new_last_counted,
                }
        if absence_updates:
            declared_store.save_absence(absence_updates)

        for item in recon["items"]:
            if item.get("kind") != "entry":
                continue
            eid = str(item.get("entry_id") or "")
            upd = updated_absence_by_eid.get(eid)
            if not upd:
                continue
            st = item.get("reconciliation_status")
            if st in {"THEIRS_ONLY", "POSSIBLY_RETIRED", "COVERAGE_GAP", "DECLARED_EXTERNAL", "PLANNED"}:
                ms = int(upd["missed_scans"])
                fma = str(upd["first_missed_at"])
                item["missed_scans"] = ms
                item["first_missed_at"] = fma
                if st == "THEIRS_ONLY":
                    first_dt = _parse_utc(fma)
                    if (
                        ms >= RETIREMENT_MIN_MISSED_SCANS
                        and first_dt is not None
                        and (now - first_dt) >= timedelta(days=RETIREMENT_MIN_DAYS)
                    ):
                        item["reconciliation_status"] = "POSSIBLY_RETIRED"
                        recon["summary"]["THEIRS_ONLY"] = max(0, int(recon["summary"].get("THEIRS_ONLY", 0)) - 1)
                        recon["summary"]["POSSIBLY_RETIRED"] = int(recon["summary"].get("POSSIBLY_RETIRED", 0)) + 1

        if recon["matches"]:
            declared_store.save_auto_links(recon["matches"], reference_now=now)

    entries_by_id = {str(e["entry_id"]): e for e in active_entries if e.get("entry_id")}
    if has_imports:
        declared_by_asset: dict[str, dict[str, Any]] | None = {
            str(info["asset_id"]): entries_by_id[eid]
            for eid, info in recon["matches"].items()
            if info.get("asset_id") and eid in entries_by_id
        }
    else:
        has_rolled_back = any(
            b.get("status") == "rolled_back" for b in declared_store.list_batches()
        )
        declared_by_asset = {} if has_rolled_back else None

    extra_declarations = _cached_code_cicd_iac_declarations(demo=use_demo)
    drift = _resolve_drift_for_summary(summary, demo=use_demo)
    snapshots: list[dict[str, Any]] = []
    cached_cicd_raw: dict[str, Any] | None = None
    if use_demo:
        cached_cicd_raw = demo_replay.get_demo_code_cicd_posture()
        demo_repos = cached_cicd_raw.get("repositories")
        if isinstance(demo_repos, list):
            snapshots = [
                dict(r) for r in demo_repos
                if isinstance(r, dict) and not r.get("errors")
            ]
    else:
        try:
            snapshots = reg_store.load_scm_repo_snapshots()
        except Exception:
            snapshots = []
        with _code_cicd_cache_lock:
            cached_cicd_raw = _get_cached_code_cicd_unlocked()
            if not snapshots and isinstance(cached_cicd_raw, dict):
                cached_repos = cached_cicd_raw.get("repositories")
                if isinstance(cached_repos, list):
                    snapshots = [
                        dict(r) for r in cached_repos
                        if isinstance(r, dict) and not r.get("errors")
                    ]
    coverage_by_cloud = build_scm_coverage_scope(cached_cicd_raw, snapshots)
    reconcile_summary = (
        demo_replay.get_demo_posture_with_cicd_overlay(summary) if use_demo else summary
    )
    hybrid = match_engineered_assets(
        reconcile_summary.workloads,
        asset_id_fn=lambda w: _extract_asset_id(w, reconcile_summary.subscription_id),
        snapshots=snapshots,
        declared_by_asset=declared_by_asset,
        coverage_by_cloud=coverage_by_cloud,
    )
    registry_records = reg_store.reconcile_posture(
        reconcile_summary,
        reference_now=now,
        extra_declarations=extra_declarations,
        declared_by_asset=declared_by_asset,
        match_outcomes=hybrid.outcomes_by_asset,
    )

    gov_by_asset = {r.asset_id: r.governance_state for r in registry_records}
    for item in recon["items"]:
        aid = str(item.get("asset_id") or "")
        if aid and aid in gov_by_asset:
            item["governance_state"] = gov_by_asset[aid]

    reconciliation_payload: dict[str, Any] = {
        "summary": recon["summary"],
        "has_imports": has_imports,
        "items": recon["items"],
        "scm_coverage": {c: sc.to_dict() for c, sc in coverage_by_cloud.items()},
        "declared_not_deployed": hybrid.declared_not_deployed,
        "external_saas_code_only": hybrid.external_saas_code_only,
        "duplicate_conflicts": hybrid.duplicate_conflicts,
    }

    _evaluate_notifications_for_scan(
        summary=summary,
        registry_records=registry_records,
        reconciliation_items=recon["items"],
        match_records=match_records,
        active_entries=active_entries,
        scope=scope,
        demo=use_demo,
        now=now,
    )

    assets = normalize_posture(
        summary,
        drift=drift,
        registry_records=registry_records,
        arm_data=arm_data,
        platform=explicit_plat,
    )
    passports = build_passports(summary, assets, registry_records=registry_records)
    result = (drift, registry_records, assets, passports)
    grace_deadlines = [
        dt
        for r in registry_records
        if r.grace_ends_at and (dt := _parse_utc(r.grace_ends_at)) is not None
    ]
    next_expiry = min(grace_deadlines) if grace_deadlines else None
    with _context_cache_lock:
        _context_cache_key = cache_key
        _context_cache_val = result
        _context_cache_reconciliation = reconciliation_payload
        _context_cache_next_expiry = next_expiry
    return result, reconciliation_payload


def _build_normalized_context(
    summary: PostureSummary,
    *,
    demo: bool | None = None,
) -> tuple[PostureDriftReport, list[RegistryRecord], list[CommonAssetRecord], list[AIPassport]]:
    """Resolve drift, Step-2 registry records, 34-field Common Assets, and 11-section AI Passports."""
    ctx, _ = _build_normalized_context_with_reconciliation(summary, demo=demo)
    return ctx


def _summarize_registry_records(records: list[RegistryRecord]) -> dict[str, int]:
    registered_count = sum(1 for r in records if r.governance_state == "REGISTERED")
    proposed_approved_count = sum(1 for r in records if r.governance_state == "PROPOSED_APPROVED")
    accepted_shadow_count = sum(1 for r in records if r.governance_state == "ACCEPTED_SHADOW")
    coverage_gap_count = sum(1 for r in records if r.reconciliation_state == "UNATTRIBUTED_COVERAGE_GAP")
    change_pending_count = sum(1 for r in records if r.change_pending_flag)
    shadow_agent_count = sum(1 for r in records if r.governance_state == "SHADOW" and r.is_agent)
    shadow_non_agent_count = sum(1 for r in records if r.governance_state == "SHADOW" and not r.is_agent)
    return {
        "total": len(records),
        "registered_count": registered_count,
        "proposed_approved_count": proposed_approved_count,
        "unregistered_in_grace_count": sum(1 for r in records if r.governance_state == "UNREGISTERED_IN_GRACE"),
        "shadow_count": shadow_agent_count + shadow_non_agent_count,
        "accepted_shadow_count": accepted_shadow_count,
        "coverage_gap_count": coverage_gap_count,
        "change_pending_count": change_pending_count,
        "shadow_agent_count": shadow_agent_count,
        "shadow_non_agent_count": shadow_non_agent_count,
        "rejected_count": sum(1 for r in records if r.governance_state == "REJECTED"),
        "retired_count": sum(1 for r in records if r.governance_state == "RETIRED"),
        "sla_overdue_count": sum(1 for r in records if r.is_sla_overdue),
        "approved_count": registered_count,
        "iac_matched_count": sum(1 for r in records if r.iac_matched),
        "iac_drift_count": sum(1 for r in records if r.has_iac_drift or r.iac_drift),
    }


def _format_registry_response(records: list[RegistryRecord]) -> dict[str, Any]:
    return {
        "summary": _summarize_registry_records(records),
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
    _, registry_records, _, _ = _build_normalized_context(summary)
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
def get_ai_passport(workload_id: str, format: str = "json"):
    """One passport. `format=json` (default) | `md` | `html` (self-contained, printable; use Print -> Save as PDF)."""
    if format not in ("json", "md", "html"):
        raise HTTPException(status_code=400, detail="format must be json, md or html")
    summary = load_or_scan()
    _, _, _, passports = _build_normalized_context(summary)
    for passport in passports:
        if (
            passport.workload_id == workload_id
            or passport.asset_id == workload_id
            or passport.passport_id == workload_id
        ):
            if format == "md":
                return PlainTextResponse(passport_to_markdown(passport), media_type="text/markdown; charset=utf-8")
            if format == "html":
                return HTMLResponse(passport_to_html(passport))
            return passport.model_dump()
    raise HTTPException(status_code=404, detail=f"Passport {workload_id} not found")


@app.get("/api/aibom")
def get_cyclonedx_aibom(cloud: str | None = None) -> dict:
    summary = load_or_scan()
    _, _, assets, passports = _build_normalized_context(summary)
    return build_cyclonedx_aibom(summary, assets, passports, cloud=cloud)


@app.get("/api/compliance")
def get_compliance_crosswalk(cloud: str | None = Query(default=None)) -> dict[str, Any]:
    """Return regulatory & assurance compliance breakdown across EU AI Act, NIST AI RMF, ISO 42001, and SOC2/HIPAA/DPDP."""
    summary = load_or_scan()
    return build_compliance_summary(summary, cloud=cloud)


@app.get("/api/pipeline")
def get_scan_pipeline() -> dict:
    """Stages of the most recent scan per cloud (collect, correlate, benchmark, persist): ok | partial | failed | skipped, with timings."""
    snap = None if demo_replay.is_demo_mode() else _pipeline.snapshot()
    return snap if snap is not None else replay_snapshot(load_or_scan())


@app.get("/api/causal-graph")
def get_causal_graph(cloud: str | None = None, workload: str | None = None, depth: int = Query(3, ge=1, le=6)) -> dict:
    """Cross-cloud causal graph: every edge carries evidence, confidence and an `uncertain` flag. `blast_radius` keeps the legacy shape."""
    summary = load_or_scan()
    _, _, assets, _ = _build_normalized_context(summary)
    graph = filter_graph(build_causal_graph(summary, assets), cloud=cloud, workload=workload, depth=depth)
    body = graph.model_dump()
    body["blast_radius"] = {
        "nodes": [n.model_dump() for n in summary.graph_nodes if not cloud or any(x.id == n.id for x in graph.nodes)],
        "edges": [e.model_dump() for e in summary.graph_edges if not cloud or (e.source in {x.id for x in graph.nodes} and e.target in {x.id for x in graph.nodes})],
    }
    return body


@app.get("/api/observability")
def get_cross_cloud_observability(cloud: str | None = None) -> dict:
    """Per-cloud and per-workload observability coverage (on / off / silent / unknown / not_applicable). Missing data is never 'on'."""
    summary = load_or_scan()
    _, _, assets, _ = _build_normalized_context(summary)
    if cloud:
        assets = [a for a in assets if a.cloud == cloud.lower()]
    return cloud_observability(assets, summary)


def get_declared_registry_store(demo: bool | None = None) -> DeclaredRegistryStore:
    """Declared AI register store lives in the same database as the (demo or live) registry."""
    reg = get_registry_store(demo=demo)
    store = getattr(reg, "_declared_registry_store", None)
    if store is None:
        with _store_lock:
            store = getattr(reg, "_declared_registry_store", None)
            if store is None:
                store = DeclaredRegistryStore(reg)
                reg._declared_registry_store = store  # type: ignore[attr-defined]
    return store


_notification_dispatchers: list[NotificationDispatcher] = []


def get_notification_store(demo: bool | None = None) -> NotificationStore:
    """Notification event/settings store lives in the same database as the (demo or live) registry."""
    reg = get_registry_store(demo=demo)
    store = getattr(reg, "_notification_store", None)
    if store is None:
        with _store_lock:
            store = getattr(reg, "_notification_store", None)
            if store is None:
                store = NotificationStore(reg)
                reg._notification_store = store  # type: ignore[attr-defined]
    return store


def get_notification_dispatcher(demo: bool | None = None) -> NotificationDispatcher:
    """Background notification worker scoped to the active (demo or live) registry store."""
    reg = get_registry_store(demo=demo)
    disp = getattr(reg, "_notification_dispatcher", None)
    if disp is None:
        store = get_notification_store(demo=demo)
        with _store_lock:
            disp = getattr(reg, "_notification_dispatcher", None)
            if disp is None:
                disp = NotificationDispatcher(store, clock=lambda: _utc_now())
                reg._notification_dispatcher = disp  # type: ignore[attr-defined]
                _notification_dispatchers.append(disp)
    return disp


def _stop_notification_dispatchers() -> None:
    with _store_lock:
        active = list(_notification_dispatchers)
        _notification_dispatchers.clear()
    for disp in active:
        try:
            disp.stop(timeout=2.0)
        except Exception:  # noqa: BLE001 — shutdown cleanup must not fail
            pass


def _evaluate_notifications_for_scan(
    *,
    summary: PostureSummary,
    registry_records: list[RegistryRecord],
    reconciliation_items: list[dict[str, Any]],
    match_records: list[dict[str, Any]],
    active_entries: list[dict[str, Any]],
    scope: dict[str, Any] | None = None,
    demo: bool,
    now: datetime,
) -> None:
    """Evaluate stakeholder notification triggers at most once per distinct `(scope, summary.scanned_at)`."""
    scanned_at = str(summary.scanned_at or "").strip()
    if not scanned_at:
        return
    workloads_meta = {
        str(r["asset_id"]): {
            "cloud": str(r.get("cloud") or ""),
            "account_ref": str(r.get("account_ref") or ""),
            "region": str(r.get("region") or ""),
            "has_active_traffic": bool(r.get("has_active_traffic", False)),
        }
        for r in match_records
        if r.get("asset_id")
    }
    entries_by_id = {
        str(e["entry_id"]): e
        for e in active_entries
        if e.get("entry_id")
    }
    try:
        get_notification_dispatcher(demo=demo).evaluate_scan(
            registry_records,
            reconciliation_items,
            scanned_at=scanned_at,
            demo=demo,
            scope=scope,
            workloads_meta=workloads_meta,
            declared_entries_by_id=entries_by_id,
            now=now,
        )
    except Exception as exc:  # noqa: BLE001 — notification evaluation must never break posture/registry APIs
        logging.getLogger("notifications").warning(
            "notification scan evaluation failed error_type=%s",
            type(exc).__name__,
        )


class NotificationTriggersUpdateRequest(BaseModel):
    triggers: dict[str, bool]
    actor: str = Field(default=_REGISTRY_ACTOR_DEFAULT, max_length=_REGISTRY_ACTOR_MAX_LEN)


class NotificationTestRequest(BaseModel):
    channel: str = Field(..., max_length=32)
    actor: str = Field(default=_REGISTRY_ACTOR_DEFAULT, max_length=_REGISTRY_ACTOR_MAX_LEN)


def _build_notification_status(demo: bool) -> dict[str, Any]:
    cfg = NotificationConfig.from_env()
    store = get_notification_store(demo=demo)
    dispatcher = get_notification_dispatcher(demo=demo)
    return {
        "enabled": cfg.enabled,
        "demo": demo,
        "channels": cfg.channel_status(),
        "triggers": store.get_trigger_settings(),
        "cooldown_hours": cfg.cooldown_hours,
        "queue": dispatcher.queue_stats(),
    }


@app.get("/api/notifications/status")
def get_notifications_status() -> dict[str, Any]:
    """Return opt-in notification configuration status (never any URL, address list, or secret)."""
    demo = demo_replay.is_demo_mode()
    return _build_notification_status(demo)


@app.put("/api/notifications/triggers")
def update_notification_triggers(
    req: NotificationTriggersUpdateRequest,
    x_registry_admin_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Enable or disable individual notification triggers in the registry database."""
    demo = demo_replay.is_demo_mode()
    _require_registry_admin_token(x_registry_admin_token, demo=demo)
    actor = _normalize_registry_actor(req.actor)
    try:
        get_notification_store(demo=demo).set_trigger_settings(
            req.triggers,
            actor=actor,
            now=_utc_now(),
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return _build_notification_status(demo)


@app.get("/api/notifications/events")
def list_notification_events(limit: int = 100) -> dict[str, Any]:
    """Return recent notification delivery/suppression history ordered newest first."""
    demo = demo_replay.is_demo_mode()
    bounded = max(1, min(int(limit), 500))
    return {
        "events": get_notification_store(demo=demo).list_events(limit=bounded),
    }


@app.post("/api/notifications/test")
def test_notification_channel(
    req: NotificationTestRequest,
    x_registry_admin_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Send a fixed sample notification to one configured channel.

    Intentionally permitted while `AISPM_NOTIFICATIONS_ENABLED=false` so admins can verify
    a channel before enabling automatic notifications; enforces `X-Registry-Admin-Token` in
    live mode and returns `suppressed_demo` without sending in demo mode.
    """
    demo = demo_replay.is_demo_mode()
    _require_registry_admin_token(x_registry_admin_token, demo=demo)
    actor = _normalize_registry_actor(req.actor)
    try:
        return get_notification_dispatcher(demo=demo).send_test(
            req.channel,
            demo=demo,
            actor=actor,
            now=_utc_now(),
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/api/registry")
def get_ai_registry() -> dict:
    demo = demo_replay.is_demo_mode()
    summary = load_or_scan()
    _, records, _, _ = _build_normalized_context(summary, demo=demo)
    return _format_registry_response(records)


@app.post("/api/registry/import/preview")
async def preview_registry_import(request: Request) -> dict[str, Any]:
    """Parse, validate, and preview-reconcile a CSV or JSON AI register without activating entries."""
    demo = demo_replay.is_demo_mode()
    raw_body = await _read_bounded_import_body(request, max_bytes=MAX_IMPORT_REQUEST_BYTES)
    if not raw_body:
        raise HTTPException(status_code=422, detail="Import request body is empty.")
    try:
        raw_obj = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail="Invalid JSON request body.") from exc
    if not isinstance(raw_obj, dict):
        raise HTTPException(status_code=422, detail="Import request body must be a JSON object.")
    try:
        req = RegistryImportPreviewRequest.model_validate(raw_obj)
    except ValidationError as exc:
        if any(
            err.get("loc") == ("content",) and err.get("type") == "string_too_long"
            for err in exc.errors()
        ):
            raise HTTPException(
                status_code=413,
                detail=f"Import content exceeds maximum size of {MAX_IMPORT_BYTES} bytes.",
            ) from exc
        detail = [
            {
                "loc": list(err.get("loc", ())),
                "msg": str(err.get("msg", "")),
                "type": str(err.get("type", "")),
            }
            for err in exc.errors()
        ]
        raise HTTPException(status_code=422, detail=detail) from exc

    try:
        parsed = parse_registry_import(req.format, req.content, filename=req.filename)
    except ImportTooLarge as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc
    except ImportFormatError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    now = _utc_now()
    actor = _normalize_registry_actor(req.actor)
    fmt_clean = str(req.format or "").strip().lower()
    clean_filename = str(req.filename or "").strip()
    source = f"{fmt_clean}:{clean_filename}" if clean_filename else f"{fmt_clean}:import"

    summary = load_or_scan()
    reg_store = get_registry_store(demo=demo)
    declared_store = get_declared_registry_store(demo=demo)
    match_records = _build_match_records(summary, reg_store)
    scope = build_scan_scope(summary)

    accepted_rows = [r for r in parsed.rows if not r.get("errors")]
    batch = declared_store.create_preview_batch(
        source=source,
        filename=clean_filename,
        fmt=fmt_clean,
        rows=[r["entry"] for r in accepted_rows],
        actor=actor,
        row_count=parsed.row_count,
        rejected_count=parsed.rejected_count,
        reference_now=now,
    )

    stored_preview_entries = list(batch.get("entries") or [])
    superseding = declared_store.superseding_map(batch["batch_id"])
    superseded_old_ids = {
        str(old_id)
        for old_ids in superseding.values()
        for old_id in (old_ids or ())
        if old_id
    }
    remaining_active_entries = [
        e
        for e in declared_store.list_entries(active_only=True)
        if str(e.get("entry_id") or "") not in superseded_old_ids
    ]
    preview_recon_entries = [*remaining_active_entries, *stored_preview_entries]
    preview_recon = reconcile(
        preview_recon_entries,
        match_records,
        scope=scope,
        confirmed_links=declared_store.confirmed_links(),
        rejected_pairs=declared_store.rejected_pairs(),
        absence=declared_store.absence(active_only=True) if remaining_active_entries else {},
        now=now,
    )
    entry_item_by_id = {
        str(it.get("entry_id") or ""): it
        for it in preview_recon["items"]
        if it.get("kind") == "entry" and it.get("entry_id")
    }

    rows_out: list[dict[str, Any]] = []
    accepted_idx = 0
    for row in parsed.rows:
        if row.get("errors"):
            rows_out.append(
                {
                    "row": row["row"],
                    "entry": row["entry"],
                    "errors": row["errors"],
                    "warnings": row["warnings"],
                    "reconciliation_status": "",
                    "matched_asset_id": "",
                    "match_tier": None,
                }
            )
        else:
            stored_entry = (
                stored_preview_entries[accepted_idx]
                if accepted_idx < len(stored_preview_entries)
                else {}
            )
            accepted_idx += 1
            stored_eid = str(stored_entry.get("entry_id") or "")
            item = entry_item_by_id.get(stored_eid, {})
            row_warnings = list(row["warnings"])
            if superseding.get(stored_eid):
                row_warnings.append("replaces an existing register entry")
            rows_out.append(
                {
                    "row": row["row"],
                    "entry": row["entry"],
                    "errors": row["errors"],
                    "warnings": row_warnings,
                    "reconciliation_status": str(item.get("reconciliation_status") or ""),
                    "matched_asset_id": str(item.get("asset_id") or ""),
                    "match_tier": item.get("match_tier"),
                }
            )

    return {
        "batch_id": batch["batch_id"],
        "status": "preview",
        "filename": batch["filename"],
        "row_count": batch["row_count"],
        "accepted_count": batch["accepted_count"],
        "rejected_count": batch["rejected_count"],
        "unknown_columns": parsed.unknown_columns,
        "column_mapping": parsed.column_mapping,
        "rows": rows_out,
        "summary": preview_recon["summary"],
    }


@app.post("/api/registry/import/{batch_id}/commit")
def commit_registry_import(
    batch_id: str,
    req: RegistryActorRequest | None = Body(default=None),
    x_registry_admin_token: str | None = Header(default=None),
) -> dict[str, Any]:
    global _declared_revision
    demo = demo_replay.is_demo_mode()
    _require_registry_admin_token(x_registry_admin_token, demo=demo)
    actor = _normalize_registry_actor(req.actor if req is not None else None)
    try:
        batch = get_declared_registry_store(demo=demo).commit_batch(
            batch_id,
            actor=actor,
            reference_now=_utc_now(),
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except StateConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    _declared_revision += 1
    _invalidate_normalized_cache()
    return {
        "batch_id": batch["batch_id"],
        "status": "committed",
        "accepted_count": batch["accepted_count"],
    }


@app.post("/api/registry/import/{batch_id}/rollback")
def rollback_registry_import(
    batch_id: str,
    req: RegistryActorRequest | None = Body(default=None),
    x_registry_admin_token: str | None = Header(default=None),
) -> dict[str, Any]:
    global _declared_revision
    demo = demo_replay.is_demo_mode()
    _require_registry_admin_token(x_registry_admin_token, demo=demo)
    actor = _normalize_registry_actor(req.actor if req is not None else None)
    try:
        batch = get_declared_registry_store(demo=demo).rollback_batch(
            batch_id,
            actor=actor,
            reference_now=_utc_now(),
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except StateConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    _declared_revision += 1
    _invalidate_normalized_cache()
    return {
        "batch_id": batch["batch_id"],
        "status": "rolled_back",
        "deactivated_count": batch["deactivated_count"],
    }


@app.get("/api/registry/import/batches")
def list_registry_import_batches() -> dict[str, Any]:
    demo = demo_replay.is_demo_mode()
    batches = get_declared_registry_store(demo=demo).list_batches()
    return {
        "batches": [
            {
                "batch_id": b["batch_id"],
                "filename": b["filename"],
                "source": b["source"],
                "status": b["status"],
                "row_count": b["row_count"],
                "accepted_count": b["accepted_count"],
                "rejected_count": b["rejected_count"],
                "created_at": b["created_at"],
                "actor": b["actor"],
            }
            for b in batches
        ]
    }


@app.post("/api/registry/entries", status_code=201)
def add_registry_entry(
    payload: dict[str, Any] = Body(...),
    x_registry_admin_token: str | None = Header(default=None),
) -> dict[str, Any]:
    global _declared_revision
    demo = demo_replay.is_demo_mode()
    _require_registry_admin_token(x_registry_admin_token, demo=demo)
    actor = _normalize_registry_actor(payload.get("actor"))
    entry, errors, _warnings = normalize_entry(payload)
    if errors:
        raise HTTPException(status_code=422, detail="; ".join(errors))
    try:
        created = get_declared_registry_store(demo=demo).add_manual_entry(
            entry,
            actor=actor,
            reference_now=_utc_now(),
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _declared_revision += 1
    _invalidate_normalized_cache()
    return {field: created[field] for field in DECLARED_ENTRY_FIELDS}


@app.get("/api/registry/reconciliation")
def get_registry_reconciliation() -> dict[str, Any]:
    demo = demo_replay.is_demo_mode()
    summary = load_or_scan()
    _, recon = _build_normalized_context_with_reconciliation(summary, demo=demo)
    return copy.deepcopy(recon)


def _ensure_known_entry_and_asset(
    declared_store: DeclaredRegistryStore,
    reg_store: AIRegistryStore,
    summary: PostureSummary,
    entry_id: str,
    asset_id: str,
) -> str:
    entry = declared_store.get_entry(entry_id)
    if entry is None or not entry.get("active"):
        raise HTTPException(status_code=404, detail=f"Entry '{entry_id}' not found")
    clean_asset = str(asset_id or "").strip()
    if not clean_asset:
        raise HTTPException(status_code=422, detail="asset_id is required")
    known_assets = {_extract_asset_id(w, summary.subscription_id) for w in summary.workloads}
    if clean_asset not in known_assets:
        existing_rec = reg_store.get_record(clean_asset)
        if existing_rec is None or existing_rec.asset_id != clean_asset:
            raise HTTPException(status_code=404, detail=f"Asset '{clean_asset}' not found")
    return clean_asset


def _apply_reconciliation_link_decision(
    entry_id: str,
    req: RegistryLinkRequest,
    x_registry_admin_token: str | None,
    *,
    decision: Literal["link", "not_same"],
) -> dict[str, Any]:
    global _declared_revision
    demo = demo_replay.is_demo_mode()
    _require_registry_admin_token(x_registry_admin_token, demo=demo)
    declared_store = get_declared_registry_store(demo=demo)
    reg_store = get_registry_store(demo=demo)
    summary = load_or_scan()
    clean_asset = _ensure_known_entry_and_asset(declared_store, reg_store, summary, entry_id, req.asset_id)
    actor = _normalize_registry_actor(req.actor)
    try:
        if decision == "link":
            declared_store.confirm_link(
                entry_id,
                clean_asset,
                actor=actor,
                reference_now=_utc_now(),
            )
        else:
            declared_store.reject_link(
                entry_id,
                clean_asset,
                actor=actor,
                reference_now=_utc_now(),
            )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _declared_revision += 1
    _invalidate_normalized_cache()
    _, recon = _build_normalized_context_with_reconciliation(summary, demo=demo)
    for item in recon["items"]:
        if item.get("kind") == "entry" and item.get("entry_id") == entry_id:
            return copy.deepcopy(item)
    raise HTTPException(status_code=404, detail=f"Entry '{entry_id}' not found")


@app.post("/api/registry/reconciliation/{entry_id}/link")
def link_registry_reconciliation_entry(
    entry_id: str,
    req: RegistryLinkRequest,
    x_registry_admin_token: str | None = Header(default=None),
) -> dict[str, Any]:
    return _apply_reconciliation_link_decision(entry_id, req, x_registry_admin_token, decision="link")


@app.post("/api/registry/reconciliation/{entry_id}/not-same")
def reject_registry_reconciliation_candidate(
    entry_id: str,
    req: RegistryLinkRequest,
    x_registry_admin_token: str | None = Header(default=None),
) -> dict[str, Any]:
    return _apply_reconciliation_link_decision(entry_id, req, x_registry_admin_token, decision="not_same")


@app.get("/api/registry/export")
def export_ai_registry(format: str = Query(default="csv")) -> Response:
    demo = demo_replay.is_demo_mode()
    fmt = str(format or "").strip().lower()
    if fmt not in {"csv", "json"}:
        raise HTTPException(status_code=422, detail="format must be 'csv' or 'json'")
    summary = load_or_scan()
    (_, registry_records, _, _), recon = _build_normalized_context_with_reconciliation(summary, demo=demo)
    reg_by_asset = {r.asset_id: r for r in registry_records}
    export_records: list[dict[str, Any]] = []
    for w in summary.workloads:
        aid = _extract_asset_id(w, summary.subscription_id)
        cloud = _workload_cloud(w)
        reg_rec = reg_by_asset.get(aid)
        export_records.append(
            {
                "asset_id": aid,
                "name": reg_rec.name if reg_rec is not None else str(w.name or ""),
                "cloud": cloud,
                "account_ref": _workload_account_ref(w, summary, cloud),
                "resource_id": str(w.resource_id or ""),
                "resource_type": str(w.resource_type or ""),
                "region": _workload_region(w, cloud),
                "owner": (reg_rec.owner or "") if reg_rec is not None else "",
                "team": (reg_rec.team or "") if reg_rec is not None else "",
                "governance_state": reg_rec.governance_state if reg_rec is not None else "",
                "models": list(w.models or []),
                "first_seen_at": reg_rec.first_seen_at if reg_rec is not None else "",
                "last_seen_at": str(summary.scanned_at or "") or (reg_rec.updated_at if reg_rec is not None else ""),
            }
        )
    active_entries = get_declared_registry_store(demo=demo).list_entries(active_only=True)
    rows = build_final_registry_rows(export_records, active_entries, recon["items"])
    if fmt == "csv":
        body_text = export_final_registry(rows, "csv")
        date_stamp = _utc_now().strftime("%Y%m%d")
        return Response(
            content=body_text,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="ai-registry-{date_stamp}.csv"'
            },
        )
    body_text = export_final_registry(rows, "json")
    return Response(content=body_text, media_type="application/json")


def get_workflow_store(demo: bool | None = None) -> WorkflowStore:
    """Workflow event log lives in the same database as the (demo or live) registry it belongs to."""
    reg = get_registry_store(demo=demo)
    store = getattr(reg, "_workflow_store", None)
    if store is None:
        store = WorkflowStore(reg)
        reg._workflow_store = store  # type: ignore[attr-defined]
    return store


def _load_reconciled_records(summary: PostureSummary, *, demo: bool) -> list[RegistryRecord]:
    """Return cached registry records reconciled with declared entries and SCM/IaC declarations."""
    (_, registry_records, _, _), _ = _build_normalized_context_with_reconciliation(summary, demo=demo)
    return registry_records


@app.get("/api/workflow/summary")
def workflow_summary(cloud: str | None = None) -> dict:
    """Governance lifecycle board: workloads per state (all clouds), allowed transitions and SLA breaches."""
    demo = demo_replay.is_demo_mode()
    summary = load_or_scan()
    records = _load_reconciled_records(summary, demo=demo)
    return get_workflow_store(demo=demo).board(summary, cloud, records=records)


@app.get("/api/workflow/{workload_id}")
def workflow_detail(workload_id: str) -> dict:
    try:
        demo = demo_replay.is_demo_mode()
        summary = load_or_scan()
        _load_reconciled_records(summary, demo=demo)
        return get_workflow_store(demo=demo).describe(summary, workload_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/workflow/{workload_id}/remediation")
def workflow_remediation(workload_id: str) -> dict:
    """advice -> plan -> dry-run -> confirm -> verify for one workload. Advisory; reports whether execution is enabled, never executes."""
    try:
        return build_remediation_workflow(load_or_scan(), workload_id, demo=demo_replay.is_demo_mode())
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/workflow/{workload_id}/transition")
def workflow_transition(
    workload_id: str,
    req: WorkflowTransitionRequest,
    request: Request,
    x_registry_admin_token: str | None = Header(default=None),
) -> dict:
    global _registry_revision
    demo = demo_replay.is_demo_mode()
    _require_registry_triage_auth(request, x_registry_admin_token, demo=demo)
    try:
        summary = load_or_scan()
        _load_reconciled_records(summary, demo=demo)
        result = get_workflow_store(demo=demo).transition(summary, workload_id, req)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except WorkflowError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    _registry_revision += 1
    _invalidate_normalized_cache()
    return result


@app.get("/api/capabilities")
def get_connector_capabilities() -> dict:
    summary = load_or_scan()
    arm_data = None if demo_replay.is_demo_mode() else _last_arm_data
    explicit_plat = "gcp" if _active_platform() == "gcp" else None
    return build_capabilities_report(
        summary,
        arm_data=arm_data,
        storage_backend=get_history_store().backend,
        platform=explicit_plat,
    ).model_dump()


@app.get("/api/azure-surface")
def get_azure_surface_posture() -> dict:
    """Return expanded Azure 2.2 control-plane, compliance, activity, tag, and network posture."""
    summary = load_or_scan()
    return {
        "scanned_at": summary.scanned_at,
        "subscription_id": summary.subscription_id,
        "foundry_posture": summary.foundry_posture.model_dump(),
        "aml_posture": summary.aml_posture.model_dump(),
        "cognitive_services_posture": summary.cognitive_services_posture.model_dump(),
        "policy_compliance": summary.policy_compliance.model_dump(),
        "activity_feed": summary.activity_feed,
        "activity_feed_source": summary.activity_feed_source,
        "tag_governance": summary.tag_governance.model_dump(),
        "runtime_network_posture": summary.runtime_network_posture.model_dump(),
        "apim_and_acr_posture": summary.apim_and_acr_posture.model_dump(),
        "data_and_secrets_posture": summary.data_and_secrets_posture.model_dump(),
        "security_ops_posture": summary.security_ops_posture.model_dump(),
        "cost_by_asset": summary.cost_by_asset,
        "total_actual_cost_30d": summary.total_actual_cost_30d,
        "collector_errors": summary.collector_errors,
        "collector_telemetry": summary.collector_telemetry,
    }


@app.post("/api/webhooks/azure-eventgrid")
async def receive_azure_eventgrid_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    x_eventgrid_secret: str | None = Header(default=None),
    code: str | None = Query(default=None),
    auto_scan: bool = Query(default=False),
) -> dict:
    """Receive Azure Event Grid handshake and real-time AI/AML resource/job notifications."""
    if not verify_webhook_secret(x_eventgrid_secret, code):
        raise HTTPException(status_code=401, detail="Invalid Event Grid webhook secret")
    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}") from exc

    events = payload if isinstance(payload, list) else [payload]
    try:
        result = get_eventgrid_store().ingest_batch(events)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if auto_scan and result.get("triggers_rescan") and not demo_replay.is_demo_mode():
        background_tasks.add_task(execute_live_scan, "azure")
        result["rescan_scheduled"] = True
    return result


@app.get("/api/events/eventgrid")
@app.get("/api/webhooks/events")
def list_eventgrid_events(limit: int = 50) -> dict:
    store = get_eventgrid_store()
    return {
        "storage_backend": store.backend,
        "total_count": store.count_events(),
        "events": store.list_recent(limit=limit),
    }


def _repo_scan_cache_key() -> tuple[str, str, str]:
    local_path = get_local_repo_path()
    return (
        str(local_path) if local_path is not None else "",
        os.getenv("CONNECTOR_GITHUB_REPOS", "").strip(),
        os.getenv("CONNECTOR_ADO_REPOS", "").strip(),
    )


@app.get("/api/repo-scan")
def get_repo_ai_scan() -> dict:
    """Return cached repo AI/IaC scan (demo-safe in demo mode; scans live once when uncached)."""
    global _last_repo_scan
    if demo_replay.is_demo_mode():
        demo_repo = (
            _demo_posture.security_ops_posture.repo_scan
            if _demo_posture is not None
            else None
        )
        base = empty_repo_scan_result(status="demo", root_dir="")
        if isinstance(demo_repo, dict) and demo_repo:
            base.update(copy.deepcopy(demo_repo))
        base["demo"] = True
        base["mode"] = "demo"
        return base

    live_repo = (
        _live_posture.security_ops_posture.repo_scan
        if _live_posture is not None
        else None
    )
    if isinstance(live_repo, dict) and live_repo:
        return copy.deepcopy(live_repo)

    cache_key = _repo_scan_cache_key()
    cached = _last_repo_scan
    if cached is not None and cached[0] == cache_key:
        return copy.deepcopy(cached[1])

    fresh = scan_repository_ai_inventory()
    _last_repo_scan = (cache_key, copy.deepcopy(fresh))
    return fresh


def _code_cicd_cache_file() -> Path:
    return DEFAULT_DATA_DIR / "code_cicd_latest.json"


def _is_code_cicd_refresh_in_progress() -> bool:
    return _code_cicd_run_lock.locked()


def _persist_code_cicd_cache(payload: dict[str, Any]) -> None:
    """Atomically write the latest Code & CI/CD scan result via temp file + `os.replace`."""
    target = _code_cicd_cache_file()
    tmp_path: str | None = None
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(target.parent),
            prefix=".code_cicd_latest.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = fh.name
            json.dump(payload, fh)
            fh.flush()
        os.replace(tmp_path, target)
        tmp_path = None
    except (OSError, TypeError, ValueError):
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _code_cicd_cache_matches_config(cached: dict[str, Any]) -> bool:
    """A cached result is only valid for the org/group configuration that produced it."""
    cfg = SCMConfig.from_env(allow_insecure_local_for_tests=_allow_insecure_local_scm())
    if not (cfg.is_configured or cfg.config_errors):
        return False
    return str(cached.get("config_fingerprint") or "") == config_fingerprint(cfg)


def _get_cached_code_cicd_unlocked() -> dict[str, Any] | None:
    """Internal helper (caller holds `_code_cicd_cache_lock`): return cached dict without deepcopy."""
    global _code_cicd_cache, _code_cicd_cache_loaded
    if _code_cicd_cache is not None:
        return _code_cicd_cache if _code_cicd_cache_matches_config(_code_cicd_cache) else None
    if _code_cicd_cache_loaded:
        return None
    _code_cicd_cache_loaded = True
    cache_file = _code_cicd_cache_file()
    if not cache_file.is_file():
        return None
    try:
        loaded = json.loads(cache_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if isinstance(loaded, dict) and loaded:
        _code_cicd_cache = loaded
        return loaded if _code_cicd_cache_matches_config(loaded) else None
    return None


def _get_cached_code_cicd() -> dict[str, Any] | None:
    """Return cached Code & CI/CD scan result, lazily loading from disk once after startup."""
    with _code_cicd_cache_lock:
        raw = _get_cached_code_cicd_unlocked()
        return copy.deepcopy(raw) if raw is not None else None


def _get_cached_code_cicd_stamp() -> tuple[str, str, str, int, int, int] | None:
    """Return a cheap cache-key stamp for Code & CI/CD without deep-copying the cached payload."""
    with _code_cicd_cache_lock:
        raw = _get_cached_code_cicd_unlocked()
        if not isinstance(raw, dict) or not raw:
            return None
        repos = raw.get("repositories")
        decl_count = 0
        compute_decl_count = 0
        mcp_count = 0
        if isinstance(repos, list):
            for repo in repos:
                if not isinstance(repo, dict):
                    continue
                if isinstance(repo.get("iac_declarations"), list):
                    decl_count += len(repo["iac_declarations"])
                if isinstance(repo.get("compute_iac_declarations"), list):
                    compute_decl_count += len(repo["compute_iac_declarations"])
                if isinstance(repo.get("mcp_servers"), list):
                    mcp_count += len(repo["mcp_servers"])
        return (
            str(raw.get("status") or ""),
            str(raw.get("scanned_at") or ""),
            str(raw.get("config_fingerprint") or ""),
            decl_count,
            compute_decl_count,
            mcp_count,
        )


def _get_slim_cached_code_cicd() -> dict[str, Any] | None:
    """Return only top-level summary metadata from the Code & CI/CD cache without deep-copying repos."""
    with _code_cicd_cache_lock:
        raw = _get_cached_code_cicd_unlocked()
        if not isinstance(raw, dict) or not raw:
            return None
        raw_summary = raw.get("summary")
        return {
            "status": str(raw.get("status") or "not_configured"),
            "scanned_at": str(raw.get("scanned_at") or ""),
            "summary": copy.deepcopy(raw_summary) if isinstance(raw_summary, dict) else {},
        }


def _extract_code_cicd_iac_declarations(
    cached: dict[str, Any] | None,
    *,
    stored_snapshots: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]] | None:
    if not isinstance(cached, dict) or not cached:
        if stored_snapshots:
            return _flatten_snapshot_iac_declarations(stored_snapshots)
        return None
    status = str(cached.get("status") or "")
    if status not in ("scanned", "partial"):
        if stored_snapshots:
            return _flatten_snapshot_iac_declarations(stored_snapshots)
        return None
    repos = cached.get("repositories")
    if not isinstance(repos, list):
        return _flatten_snapshot_iac_declarations(stored_snapshots) if stored_snapshots else ([] if status == "scanned" else None)

    def _repo_has_error(repo: dict[str, Any]) -> bool:
        errs = repo.get("errors")
        return bool(repo.get("error")) or (isinstance(errs, list) and len(errs) > 0)

    if status == "partial":
        # Preserve previously stored IaC evidence when a partial scan yielded no healthy repos.
        has_healthy_repo = any(
            isinstance(repo, dict) and not _repo_has_error(repo)
            for repo in repos
        )
        if not has_healthy_repo:
            if stored_snapshots:
                return _flatten_snapshot_iac_declarations(stored_snapshots)
            return None

    # Merge healthy current repos with last-known-good snapshots for errored repos.
    declarations: list[dict[str, Any]] = []
    seen_repo_keys: set[str] = set()
    for repo in repos:
        if not isinstance(repo, dict) or _repo_has_error(repo):
            continue
        provider = str(repo.get("provider") or "").strip().lower()
        full_name = str(repo.get("full_name") or repo.get("name") or "").strip()
        org = str(repo.get("org") or (full_name.split("/", 1)[0] if "/" in full_name else "")).strip()
        seen_repo_keys.add(f"{provider}:{org}:{full_name}".lower())
        for key in ("iac_declarations", "compute_iac_declarations"):
            repo_decls = repo.get(key)
            if isinstance(repo_decls, list):
                for decl in repo_decls:
                    if isinstance(decl, dict):
                        declarations.append(decl)

    if stored_snapshots and status == "partial":
        for snap in stored_snapshots:
            if not isinstance(snap, dict):
                continue
            if str(snap.get("status") or "").lower() == "removed":
                continue
            sk = str(snap.get("snapshot_key") or "").lower()
            if sk and sk in seen_repo_keys:
                continue
            for key in ("iac_declarations", "compute_iac_declarations"):
                repo_decls = snap.get(key)
                if isinstance(repo_decls, list):
                    for decl in repo_decls:
                        if isinstance(decl, dict):
                            copy_decl = dict(decl)
                            copy_decl.setdefault("stale", True)
                            declarations.append(copy_decl)
    return declarations


def _flatten_snapshot_iac_declarations(snapshots: list[dict[str, Any]]) -> list[dict[str, Any]]:
    declarations: list[dict[str, Any]] = []
    for snap in snapshots:
        if not isinstance(snap, dict):
            continue
        for key in ("iac_declarations", "compute_iac_declarations"):
            repo_decls = snap.get(key)
            if isinstance(repo_decls, list):
                for decl in repo_decls:
                    if isinstance(decl, dict):
                        declarations.append(decl)
    return declarations


def _cached_code_cicd_iac_declarations(*, demo: bool | None = None) -> list[dict[str, Any]] | None:
    """Return flattened IaC declarations from cached Code & CI/CD repos merged with stored snapshots."""
    use_demo = demo_replay.is_demo_mode() if demo is None else demo
    if use_demo:
        return demo_replay.get_demo_code_cicd_iac_declarations()
    stored_snapshots: list[dict[str, Any]] = []
    try:
        stored_snapshots = get_registry_store(demo=False).load_scm_repo_snapshots()
    except Exception:
        stored_snapshots = []
    with _code_cicd_cache_lock:
        raw = _get_cached_code_cicd_unlocked()
        decls = _extract_code_cicd_iac_declarations(raw, stored_snapshots=stored_snapshots or None)
        return [dict(d) for d in decls] if decls is not None else None


def _is_code_cicd_cache_stale(cached: dict[str, Any] | None) -> bool:
    """Return True when the Code & CI/CD cache is absent or older than `SCM_REFRESH_HOURS`."""
    if not isinstance(cached, dict) or not cached:
        return True
    if str(cached.get("status") or "") == "not_configured":
        return True
    raw_ts = str(cached.get("scanned_at") or "").strip()
    if not raw_ts:
        return True
    try:
        scanned_dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
    except ValueError:
        return True
    if scanned_dt.tzinfo is None:
        scanned_dt = scanned_dt.replace(tzinfo=timezone.utc)
    max_age_seconds = SCMConfig.from_env().refresh_hours * 3600.0
    return (datetime.now(timezone.utc) - scanned_dt).total_seconds() >= max_age_seconds


def _run_code_cicd_refresh_worker() -> None:
    global _code_cicd_cache, _code_cicd_cache_loaded
    t0 = time.perf_counter()
    allow_local_scm = _allow_insecure_local_scm()
    runtime_secrets = get_active_runtime_secrets()
    try:
        try:
            sig = inspect.signature(scan_code_and_cicd)
            scan_kwargs: dict[str, Any] = {}
            if "cfg" in sig.parameters:
                scan_kwargs["cfg"] = SCMConfig.from_env(allow_insecure_local_for_tests=allow_local_scm)
            if "allow_insecure_local_for_tests" in sig.parameters:
                scan_kwargs["allow_insecure_local_for_tests"] = allow_local_scm
            if "extra_secrets" in sig.parameters:
                scan_kwargs["extra_secrets"] = runtime_secrets
            result = scan_code_and_cicd(**scan_kwargs)
        except Exception as exc:  # noqa: BLE001 — background refresh must never crash process
            bb_user = os.getenv("BITBUCKET_USERNAME", "").strip()
            bb_pw = os.getenv("BITBUCKET_APP_PASSWORD", "").strip()
            bb_pair = f"{bb_user}:{bb_pw}" if (bb_user and bb_pw) else ""
            scm_secrets = tuple(
                dict.fromkeys(
                    val
                    for val in (
                        os.getenv("GITHUB_TOKEN", "").strip(),
                        os.getenv("GITLAB_TOKEN", "").strip(),
                        os.getenv("ADO_PAT", "").strip(),
                        os.getenv("ADO_BEARER_TOKEN", "").strip(),
                        os.getenv("BITBUCKET_TOKEN", "").strip(),
                        bb_pw,
                        bb_pair,
                        *runtime_secrets,
                    )
                    if val
                )
            )
            result = empty_code_cicd_result(status="error")
            result["errors"] = [
                {
                    "provider": "scm",
                    "org": "",
                    "scope": "code_cicd",
                    "status": None,
                    "message": scrub_secrets(f"{type(exc).__name__}: {exc}", scm_secrets),
                }
            ]

        result_copy = copy.deepcopy(result)
        result_copy["config_fingerprint"] = config_fingerprint(
            SCMConfig.from_env(allow_insecure_local_for_tests=allow_local_scm)
        )
        cicd_status = str(result_copy.get("status") or "not_configured")
        if cicd_status == "scanned":
            tel_status = "ok"
        elif cicd_status == "partial":
            tel_status = "partial"
        elif cicd_status == "error":
            tel_status = "error"
        else:
            tel_status = "skipped"
        cicd_summary = result_copy.get("summary") or {}
        repos_count = int(cicd_summary.get("repositories", len(result_copy.get("repositories") or [])))
        pipelines_count = int(cicd_summary.get("pipelines", 0))
        findings_count = len(result_copy.get("findings") or [])
        result_copy["telemetry"] = {
            "stage": "code_cicd",
            "collector": "code_cicd",
            "api_or_table": "github+gitlab+ado+bitbucket",
            "status": tel_status,
            "duration_ms": round(max(0.0, (time.perf_counter() - t0) * 1000.0), 2),
            "row_count": repos_count,
            "note": (
                f"repos={repos_count}, "
                f"pipelines={pipelines_count}, "
                f"findings={findings_count}"
            ),
        }

        with _code_cicd_cache_lock:
            _code_cicd_cache = result_copy
            _code_cicd_cache_loaded = True
        _persist_code_cicd_cache(result_copy)
        try:
            get_registry_store(demo=False).upsert_scm_repo_snapshots(result_copy)
        except Exception:
            logger.debug("Failed to persist SCM repo snapshots", exc_info=True)
        _invalidate_normalized_cache()
        with _store_lock:
            if _live_posture is not None:
                _live_posture.code_and_cicd = slim_code_cicd_posture(result_copy, refresh_in_progress=False)
    finally:
        _code_cicd_run_lock.release()


def refresh_code_and_cicd() -> dict[str, str]:
    """Start a non-blocking background Code & CI/CD scan if configured and not already running."""
    global _code_cicd_thread
    if demo_replay.is_demo_mode():
        return {"status": "demo"}
    scm_cfg = SCMConfig.from_env(allow_insecure_local_for_tests=_allow_insecure_local_scm())
    if not (scm_cfg.is_configured or scm_cfg.config_errors):
        return {"status": "not_configured"}
    if not _code_cicd_run_lock.acquire(blocking=False):
        return {"status": "already_running"}
    try:
        thread = threading.Thread(
            target=_run_code_cicd_refresh_worker,
            name="code-cicd-refresh",
            daemon=True,
        )
        _code_cicd_thread = thread
        thread.start()
    except Exception:
        _code_cicd_run_lock.release()
        raise
    return {"status": "started"}


def _safe_pattern_fullmatch(pattern: str, text: str) -> bool:
    if not pattern or not text:
        return False
    try:
        return bool(re.fullmatch(pattern, text))
    except re.error:
        return False


def _load_current_registry_records_for_cicd(payload: dict[str, Any]) -> list[RegistryRecord]:
    """Fetch current registry records without triggering a live cloud scan."""
    reg_store = get_registry_store()
    if demo_replay.is_demo_mode():
        demo_base = _demo_posture if _demo_posture is not None else demo_replay.get_demo_active_posture()
        demo_posture = demo_replay.get_demo_posture_with_cicd_overlay(demo_base)
        return reg_store.reconcile_posture(
            demo_posture,
            reference_now=_utc_now(),
            extra_declarations=demo_replay.get_demo_code_cicd_iac_declarations(),
        )
    if _live_posture is not None:
        stored_snapshots: list[dict[str, Any]] = []
        try:
            stored_snapshots = reg_store.load_scm_repo_snapshots()
        except Exception:
            stored_snapshots = []
        return reg_store.reconcile_posture(
            _live_posture,
            reference_now=_utc_now(),
            extra_declarations=_extract_code_cicd_iac_declarations(
                payload, stored_snapshots=stored_snapshots or None
            ),
        )
    ref_now = _utc_now()
    try:
        with reg_store._lock, reg_store._connect() as conn:
            rows = conn.execute("SELECT * FROM ai_registry").fetchall()
        return [reg_store._row_to_record(r, ref_now) for r in rows]
    except Exception:  # noqa: BLE001
        return []


def _annotate_cicd_posture_registry_matches(payload: dict[str, Any]) -> dict[str, Any]:
    """Annotate every `iac_declarations` item with `registry_match` and drift, promoting only AI-matched compute IaC."""
    repos = payload.get("repositories")
    if not isinstance(repos, list) or not repos:
        return payload

    has_any_decls = any(
        isinstance(r, dict)
        and (
            (isinstance(r.get("iac_declarations"), list) and r["iac_declarations"])
            or (isinstance(r.get("compute_iac_declarations"), list) and r["compute_iac_declarations"])
        )
        for r in repos
    )
    if not has_any_decls:
        return payload

    records = _load_current_registry_records_for_cicd(payload)
    record_by_asset = {r.asset_id: r for r in records}
    workload_entries: list[tuple[Any, str, RegistryRecord]] = []
    workload_assets: set[str] = set()
    active_posture: PostureSummary | None = None
    if demo_replay.is_demo_mode():
        demo_base = _demo_posture if _demo_posture is not None else demo_replay.get_demo_active_posture()
        active_posture = demo_replay.get_demo_posture_with_cicd_overlay(demo_base)
    elif _live_posture is not None:
        active_posture = _live_posture
    if active_posture is not None:
        for w in active_posture.workloads:
            asset_id = _extract_asset_id(w, active_posture.subscription_id)
            rec = record_by_asset.get(asset_id)
            if rec is None:
                continue
            w_cloud = str(getattr(w, "cloud", "") or "").strip().lower()
            if not w_cloud:
                w_cloud = asset_id.split(":", 1)[0].lower() if ":" in asset_id else "azure"
            workload_entries.append((w, w_cloud, rec))
            workload_assets.add(asset_id)

    def _find_match(decl: dict[str, Any]) -> tuple[RegistryRecord | None, Any | None]:
        for w, w_cloud, rec in workload_entries:
            if match_declarations([decl], cloud=w_cloud, resource_type=w.resource_type, name=w.name):
                return rec, w

        decl_src = _format_extra_iac_source(decl)
        decl_cloud = str(decl.get("cloud") or "").strip().lower()
        decl_type = str(decl.get("canonical_resource_type") or decl.get("resource_type") or "").strip().lower()
        decl_name = str(decl.get("name") or "").strip()
        decl_pattern = str(decl.get("name_pattern") or "").strip()
        is_resolved = decl.get("resolved") is True

        for rec in records:
            # When live workload evidence exists for this record, match_declarations already checked
            # cloud + canonical resource_type + name; do not cross-match an incompatible type.
            if rec.asset_id in workload_assets:
                continue
            rec_cloud = rec.asset_id.split(":", 1)[0].lower() if ":" in rec.asset_id else "azure"
            rec_type = str(getattr(rec, "resource_type", "") or "").strip().lower()
            if decl_type and (not rec_type or decl_type != rec_type):
                continue
            name_ok = bool(
                (is_resolved and decl_name and decl_name == rec.name)
                or (decl_pattern and _safe_pattern_fullmatch(decl_pattern, rec.name))
            )
            src_ok = bool(
                decl_src and (rec.iac_source == decl_src or f"iac:{decl_src}" in rec.registry_evidence)
            )
            if src_ok and (name_ok or not decl_name):
                return rec, None
            if decl_cloud and rec_cloud == decl_cloud and name_ok and decl_type and rec_type == decl_type:
                return rec, None
        return None, None

    def _build_registry_match(
        decl_copy: dict[str, Any], matched_rec: RegistryRecord | None, matched_wl: Any | None
    ) -> tuple[dict[str, Any], bool]:
        if matched_rec is None:
            return (
                {
                    "matched": False,
                    "workload_id": None,
                    "workload_name": None,
                    "governance_state": None,
                    "has_iac_drift": False,
                    "iac_drift": [],
                },
                False,
            )
        if matched_wl is not None and isinstance(decl_copy.get("security_posture"), dict):
            drift_items = evaluate_iac_drift(matched_wl, decl_copy)
        elif matched_wl is not None:
            live_drift = evaluate_iac_drift(matched_wl, decl_copy)
            drift_items = live_drift if live_drift else list(matched_rec.iac_drift or [])
        else:
            drift_items = list(matched_rec.iac_drift or [])
        has_drift = bool(drift_items)
        return (
            {
                "matched": True,
                "workload_id": matched_rec.workload_id,
                "workload_name": matched_rec.name,
                "governance_state": matched_rec.governance_state,
                "has_iac_drift": has_drift,
                "iac_drift": drift_items,
            },
            has_drift,
        )

    total_iac_decls = 0
    total_iac_drift = 0
    for repo in repos:
        if not isinstance(repo, dict):
            continue
        decls = repo.get("iac_declarations") if isinstance(repo.get("iac_declarations"), list) else []
        annotated: list[dict[str, Any]] = []
        for decl in decls:
            if not isinstance(decl, dict):
                continue
            decl_copy = dict(decl)
            matched_rec, matched_wl = _find_match(decl_copy)
            reg_match, has_drift = _build_registry_match(decl_copy, matched_rec, matched_wl)
            decl_copy["registry_match"] = reg_match
            if has_drift:
                total_iac_drift += 1
            annotated.append(decl_copy)

        compute_decls = (
            repo.get("compute_iac_declarations")
            if isinstance(repo.get("compute_iac_declarations"), list)
            else []
        )
        for cdecl in compute_decls:
            if not isinstance(cdecl, dict):
                continue
            cdecl_copy = dict(cdecl)
            matched_rec, matched_wl = _find_match(cdecl_copy)
            if matched_rec is None:
                continue
            reg_match, has_drift = _build_registry_match(cdecl_copy, matched_rec, matched_wl)
            cdecl_copy["compute_backed_ai"] = True
            cdecl_copy["registry_match"] = reg_match
            if has_drift:
                total_iac_drift += 1
            annotated.append(cdecl_copy)

        repo["iac_declarations"] = annotated
        total_iac_decls += len(annotated)

    summary = payload.get("summary")
    if isinstance(summary, dict):
        summary["iac_declarations"] = total_iac_decls
        summary["iac_drift_count"] = total_iac_drift
    return payload


@app.post("/api/cicd-posture/refresh")
def trigger_cicd_posture_refresh(
    _auth: None = Depends(require_setup_auth),
) -> dict[str, str]:
    """Trigger a background Code & CI/CD scan (non-blocking; never runs two at once)."""
    return refresh_code_and_cicd()


@app.get("/api/cicd-posture")
def get_cicd_posture(
    rule: str | None = Query(default=None),
    repo: str | None = Query(default=None),
) -> dict[str, Any]:
    """Return cached Code & CI/CD posture (demo-safe; lazy-loads disk cache; never scans)."""
    if demo_replay.is_demo_mode():
        demo_payload = demo_replay.get_demo_code_cicd_posture()
        payload = filter_code_and_cicd(demo_payload, rule=rule, repo=repo)
        payload = _annotate_cicd_posture_registry_matches(payload)
        payload["status"] = "demo"
        payload["demo"] = True
        payload["refresh_in_progress"] = False
        payload["errors"] = []
        return payload

    cached = _get_cached_code_cicd()
    if isinstance(cached, dict) and cached:
        payload = filter_code_and_cicd(cached, rule=rule, repo=repo)
    else:
        payload = filter_code_and_cicd(empty_code_cicd_result(status="not_configured"), rule=rule, repo=repo)
    payload = _annotate_cicd_posture_registry_matches(payload)
    payload["refresh_in_progress"] = _is_code_cicd_refresh_in_progress()
    return payload


@app.get("/api/gcp-surface")
def get_gcp_surface_posture() -> dict:
    """Return GCP AI-SPM surface posture, WIF auth status, network, audit feed, and org policies."""
    summary = load_or_scan()
    return {
        "scanned_at": summary.scanned_at,
        "clouds_scanned": summary.clouds_scanned,
        "gcp_identity": summary.gcp_identity,
        "gcp_posture": summary.gcp_posture.model_dump(),
    }


def _rebuild_aws_posture_from_inputs() -> PostureSummary:
    """Recompute the live posture after the AWS or GCP inventory changed (EventBridge / Pub/Sub event)."""
    global _live_posture
    inp = _live_inputs
    assert inp is not None
    from collectors.aws import reclassify_inventory

    aws_data = reclassify_inventory(inp["aws_data"]) if inp.get("aws_data") is not None else None
    gcp_data = inp.get("gcp_data")
    workloads = [
        *copy.deepcopy(inp["base_workloads"]),
        *(correlate_gcp_inventory(gcp_data) if gcp_data is not None else []),
        *(correlate_aws_inventory(aws_data) if aws_data is not None else []),
    ]
    summary = build_posture_summary(
        inp["cfg"], inp["identity"], workloads, arm_data=inp["arm_data"], app_logs=inp["app_logs"], net_flows=inp["net_flows"],
        gcp_data=gcp_data, gcp_identity=inp["gcp_identity"], aws_data=aws_data, aws_identity=inp["aws_identity"],
        repo_scan=inp.get("repo_scan"),
    )
    cached_cicd = _get_cached_code_cicd()
    summary.code_and_cicd = slim_code_cicd_posture(
        cached_cicd,
        refresh_in_progress=_is_code_cicd_refresh_in_progress(),
    )
    _live_posture = summary
    return summary


def _control_auth(token: str | None, env_name: str = "AWS_CONTROL_TOKEN") -> None:
    """Fail-closed token check for control endpoints (separate from the event token)."""
    expected = os.getenv(env_name, "")
    if not expected:
        raise HTTPException(status_code=503, detail=f"Control endpoints are disabled (set {env_name}).")
    if not token or not hmac.compare_digest(token, expected):
        raise HTTPException(status_code=401, detail="Invalid control token.")


@app.get("/api/aws/controls/plan")
def aws_control_plan() -> dict:
    """Advisory control plan (SCPs, guardrails, least-privilege, network). Read-only: generates documents, executes nothing."""
    from controls.aws import build_control_plan

    return build_control_plan(load_or_scan())


class QuarantineRequest(BaseModel):
    kind: str
    name: str
    region: str
    account_id: str
    role_name: str = ""
    isolation_sg_id: str = ""
    allow_destructive: bool = False
    dry_run: bool = True
    confirm_token: str = ""


@app.post("/api/aws/controls/quarantine")
def aws_quarantine(req: QuarantineRequest, x_aispm_token: str | None = Header(default=None)) -> dict:
    """Opt-in quarantine. Dry run by default; a real run needs AWS_CONTROL_ENABLED, a write role, and the dry-run fingerprint as confirm_token."""
    from controls.aws import ControlRefused, execute_quarantine, plan_quarantine

    _control_auth(x_aispm_token)
    if demo_replay.is_demo_mode():
        raise HTTPException(status_code=409, detail="Control execution is unavailable in demo mode.")
    try:
        plan = plan_quarantine(kind=req.kind, name=req.name, region=req.region, account_id=req.account_id, role_name=req.role_name,
                               allow_destructive=req.allow_destructive, isolation_sg_id=req.isolation_sg_id)
        return execute_quarantine(AWSConfig.from_env(), plan, confirm_token=req.confirm_token, dry_run=req.dry_run, allow_destructive=req.allow_destructive)
    except ControlRefused as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/azure/alerts")
async def ingest_azure_alert(request: Request, x_aispm_token: str | None = Header(default=None)) -> dict:
    """CNAPP / Defender / SIEM alert webhook for Azure. Fail-closed (AZURE_ALERT_TOKEN). Defaults to dry_run."""
    from integrations.alerts import handle_azure_alert

    expected = os.getenv("AZURE_ALERT_TOKEN", "")
    if not expected:
        raise HTTPException(status_code=503, detail="Azure alert webhook is disabled (set AZURE_ALERT_TOKEN).")
    if not x_aispm_token or not hmac.compare_digest(x_aispm_token, expected):
        raise HTTPException(status_code=401, detail="Invalid alert token.")
    payload = await request.json()
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="Alert must be a JSON object.")
    inputs = _live_inputs
    try:
        return handle_azure_alert(payload, (inputs or {}).get("arm_data"), cfg=(inputs or {}).get("cfg"))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/api/gcp/controls/plan")
def gcp_control_plan() -> dict:
    """Advisory GCP control plan (Org Policy, VPC-SC, Model Armor, egress blocks, identities). Read-only: executes nothing."""
    from controls.gcp import build_control_plan

    return build_control_plan(load_or_scan())


class GcpQuarantineRequest(BaseModel):
    kind: str
    project: str
    name: str
    location: str = ""
    deployed_model_id: str = ""
    allow_destructive: bool = False
    dry_run: bool = True
    confirm_token: str = ""


@app.post("/api/gcp/controls/quarantine")
def gcp_quarantine(req: GcpQuarantineRequest, x_aispm_token: str | None = Header(default=None)) -> dict:
    """Opt-in quarantine. Dry run by default; a real run needs GCP_CONTROL_ENABLED, a write SA, and the dry-run fingerprint as confirm_token."""
    from controls.gcp import ControlRefused, execute_quarantine, plan_quarantine

    _control_auth(x_aispm_token, "GCP_CONTROL_TOKEN")
    if demo_replay.is_demo_mode():
        raise HTTPException(status_code=409, detail="Control execution is unavailable in demo mode.")
    try:
        plan = plan_quarantine(kind=req.kind, project=req.project, name=req.name, location=req.location, allow_destructive=req.allow_destructive, deployed_model_id=req.deployed_model_id)
        return execute_quarantine(GCPConfig.from_env(), plan, confirm_token=req.confirm_token, dry_run=req.dry_run, allow_destructive=req.allow_destructive)
    except ControlRefused as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/api/azure/controls/plan")
def azure_control_plan() -> dict[str, Any]:
    """Advisory Azure control plan (Azure Policy, APIM AI gateway XML, Firewall/NSG, least-privilege RBAC). Read-only: executes nothing."""
    from controls.azure import build_control_plan

    return build_control_plan(load_or_scan())


class AzureQuarantineRequest(BaseModel):
    kind: str
    subscription_id: str
    resource_group: str
    name: str
    workspace_name: str = ""
    allow_destructive: bool = False
    dry_run: bool = True
    confirm_token: str = ""


@app.post("/api/azure/controls/quarantine")
def azure_quarantine(req: AzureQuarantineRequest, x_aispm_token: str | None = Header(default=None)) -> dict[str, Any]:
    """Opt-in Azure quarantine. Dry run by default; a real run needs AZURE_CONTROL_ENABLED, a separate write identity, and the dry-run fingerprint as confirm_token."""
    from controls.azure import ControlRefused, execute_quarantine, plan_quarantine

    _control_auth(x_aispm_token, "AZURE_CONTROL_TOKEN")
    if demo_replay.is_demo_mode():
        raise HTTPException(status_code=409, detail="Control execution is unavailable in demo mode.")
    try:
        cfg: ConnectorConfig | None = ConnectorConfig.from_env()
    except KeyError:
        cfg = None
    try:
        plan = plan_quarantine(
            kind=req.kind,
            subscription_id=req.subscription_id,
            resource_group=req.resource_group,
            name=req.name,
            workspace_name=req.workspace_name,
            allow_destructive=req.allow_destructive,
        )
        return execute_quarantine(
            cfg,
            plan,
            confirm_token=req.confirm_token,
            dry_run=req.dry_run,
            allow_destructive=req.allow_destructive,
        )
    except ControlRefused as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/integrations/alert")
async def ingest_integration_alert(request: Request, x_aispm_token: str | None = Header(default=None)) -> dict:
    """CNAPP / SIEM alert webhook. Fail-closed (AWS_ALERT_TOKEN). Records the alert; quarantine only per AWS_ALERT_QUARANTINE_MODE."""
    from integrations.alerts import handle_alert

    expected = os.getenv("AWS_ALERT_TOKEN", "")
    if not expected:
        raise HTTPException(status_code=503, detail="Alert webhook is disabled (set AWS_ALERT_TOKEN).")
    if not x_aispm_token or not hmac.compare_digest(x_aispm_token, expected):
        raise HTTPException(status_code=401, detail="Invalid alert token.")
    payload = await request.json()
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="Alert must be a JSON object.")
    inputs = _live_inputs
    try:
        return handle_alert(payload, (inputs or {}).get("aws_data"), cfg=AWSConfig.from_env())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/api/integrations/alerts")
def list_integration_alerts() -> dict:
    from integrations.alerts import azure_mode, gcp_mode, mode, recent_alerts, recent_azure_alerts, recent_gcp_alerts

    return {
        "quarantine_mode": mode(),
        "alerts": recent_alerts(),
        "gcp_quarantine_mode": gcp_mode(),
        "gcp_alerts": recent_gcp_alerts(),
        "azure_quarantine_mode": azure_mode(),
        "azure_alerts": recent_azure_alerts(),
    }


def _build_integration_settings_response() -> dict[str, Any]:
    store = get_integration_settings_store()
    push_cfg = SiemPushConfig.from_env()
    payload = store.get_public_summary(push_config=push_cfg)
    payload["auth_configured"] = bool(os.getenv("AISPM_INTEGRATION_TOKEN", "").strip())
    payload["demo_mode"] = demo_replay.is_demo_mode()
    return payload


def _apply_integration_toggles_update(
    req: IntegrationTogglesPatch,
    x_aispm_token: str | None,
) -> dict[str, Any]:
    _control_auth(x_aispm_token, "AISPM_INTEGRATION_TOKEN")
    if demo_replay.is_demo_mode():
        raise HTTPException(status_code=409, detail="Integration settings updates are unavailable in demo mode.")
    updates = req.model_dump(exclude_none=True)
    if not updates:
        raise HTTPException(
            status_code=422,
            detail="At least one boolean integration toggle must be provided.",
        )
    try:
        get_integration_settings_store().update_toggles(updates, updated_by="api")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return _build_integration_settings_response()


@app.get("/api/integrations/settings")
def get_integration_settings() -> dict[str, Any]:
    """Return non-secret opt-in integration toggles and sink configuration status."""
    return _build_integration_settings_response()


@app.get("/api/integrations/config")
def get_integration_config() -> dict[str, Any]:
    """Alias for GET /api/integrations/settings."""
    return _build_integration_settings_response()


@app.put("/api/integrations/settings")
def put_integration_settings(
    req: IntegrationTogglesPatch,
    x_aispm_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Persist boolean opt-in integration toggle updates (admin-token gated)."""
    return _apply_integration_toggles_update(req, x_aispm_token)


@app.patch("/api/integrations/settings")
def patch_integration_settings(
    req: IntegrationTogglesPatch,
    x_aispm_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Partially update boolean opt-in integration toggles (admin-token gated)."""
    return _apply_integration_toggles_update(req, x_aispm_token)


@app.patch("/api/integrations/config")
def patch_integration_config(
    req: IntegrationTogglesPatch,
    x_aispm_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Alias for PATCH /api/integrations/settings (fails closed in demo mode if configured)."""
    return _apply_integration_toggles_update(req, x_aispm_token)


def _merge_unique_records(*collections: Iterable[Any]) -> list[dict[str, Any]]:
    merged: list[dict[str, Any]] = []
    seen: set[str] = set()
    for group in collections:
        for item in group or ():
            if not isinstance(item, dict):
                continue
            sig = json.dumps(item, sort_keys=True, default=str)
            if sig not in seen:
                seen.add(sig)
                merged.append(dict(item))
    return merged


def _collect_posture_defender_alerts(summary: PostureSummary) -> list[dict[str, Any]]:
    sec_ops = summary.security_ops_posture
    return _merge_unique_records(
        sec_ops.defender_alerts or [],
        *(w.security_alerts or [] for w in summary.workloads),
    )


def _collect_posture_security_alerts(
    summary: PostureSummary,
    toggles: dict[str, bool],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Collect raw alert and incident records from current posture respecting opt-in pull toggles."""
    raw_alerts: list[dict[str, Any]] = []
    raw_incidents: list[dict[str, Any]] = []

    if toggles.get("defender_alerts_pull_enabled", False):
        raw_alerts.extend(_collect_posture_defender_alerts(summary))

    if toggles.get("sentinel_alerts_pull_enabled", False):
        sec_ops = summary.security_ops_posture
        raw_incidents.extend(
            _merge_unique_records(
                sec_ops.sentinel_incidents or [],
                *(w.sentinel_incidents or [] for w in summary.workloads),
            )
        )

    if toggles.get("guardduty_alerts_pull_enabled", False):
        aws_live = (_live_inputs or {}).get("aws_data") if isinstance(_live_inputs, dict) else None
        if isinstance(aws_live, dict):
            for item in aws_live.get("guardduty_findings") or []:
                if isinstance(item, dict):
                    raw_alerts.append(dict(item))
        for item in summary.aws_posture.enforcement_findings or []:
            if isinstance(item, dict) and str(item.get("source") or "").lower().startswith("guardduty"):
                raw_alerts.append(dict(item))

    if toggles.get("scc_alerts_pull_enabled", False):
        gcp_live = (_live_inputs or {}).get("gcp_data") if isinstance(_live_inputs, dict) else None
        if isinstance(gcp_live, dict):
            for item in gcp_live.get("scc_findings") or []:
                if isinstance(item, dict):
                    raw_alerts.append(dict(item))
        for item in summary.gcp_posture.enforcement_findings or []:
            if isinstance(item, dict) and "scc" in str(item.get("source") or "").lower():
                raw_alerts.append(dict(item))

    return raw_alerts, raw_incidents


@app.get("/api/security-alerts")
def get_security_alerts() -> dict[str, Any]:
    """Return AI-only filtered, workload/agent-attributed, and deduped security alerts."""
    from integrations.alerts import attribute_alert_to_workload, dedupe_and_correlate_alerts
    from integrations.cnapp_siem import filter_ai_security_alerts

    toggles = get_integration_settings_store().get_toggles()
    push_cfg = SiemPushConfig.from_env()
    pull_enabled = any(
        bool(toggles.get(k, False))
        for k in (
            "defender_alerts_pull_enabled",
            "sentinel_alerts_pull_enabled",
            "guardduty_alerts_pull_enabled",
            "scc_alerts_pull_enabled",
        )
    )
    if not pull_enabled:
        return {
            "enabled": False,
            "toggles": toggles,
            "lookback_hours": push_cfg.alert_lookback_hours,
            "note": "Security alert pull integrations are disabled (opt-in toggles default to OFF).",
            "alerts": [],
            "suppressed_alerts": [],
            "incidents": [],
            "corroborating_signals": {},
            "corroborating_signals_list": [],
            "filtered_out_count": 0,
            "filtered_out_alerts_count": 0,
            "filtered_out_incidents_count": 0,
            "drop_reasons": {},
            "stats": {
                "input_alerts": 0,
                "merged_alerts": 0,
                "active_alerts": 0,
                "suppressed_alerts": 0,
                "incidents": 0,
                "unique_alert_groups": 0,
            },
        }

    summary = load_or_scan()
    raw_alerts, raw_incidents = _collect_posture_security_alerts(summary, toggles)
    if (
        toggles.get("sentinel_alerts_pull_enabled", False)
        and not toggles.get("defender_alerts_pull_enabled", False)
        and raw_incidents
    ):
        posture_defender_alerts = _collect_posture_defender_alerts(summary)
        filtered_alerts_only = filter_ai_security_alerts(
            raw_alerts,
            [],
            summary.workloads,
            lookback_hours=push_cfg.alert_lookback_hours,
        )
        filtered_incidents = filter_ai_security_alerts(
            [*posture_defender_alerts, *raw_alerts],
            raw_incidents,
            summary.workloads,
            lookback_hours=push_cfg.alert_lookback_hours,
        )
        merged_drop_reasons = dict(filtered_alerts_only["drop_reasons"])
        for k, v in filtered_incidents["drop_reasons"].items():
            if "incident" in k:
                merged_drop_reasons[k] = merged_drop_reasons.get(k, 0) + v
        filtered = {
            "alerts": filtered_alerts_only["alerts"],
            "incidents": filtered_incidents["incidents"],
            "filtered_out_alerts_count": filtered_alerts_only["filtered_out_alerts_count"],
            "filtered_out_incidents_count": filtered_incidents["filtered_out_incidents_count"],
            "filtered_out_count": (
                filtered_alerts_only["filtered_out_alerts_count"]
                + filtered_incidents["filtered_out_incidents_count"]
            ),
            "drop_reasons": merged_drop_reasons,
        }
    else:
        filtered = filter_ai_security_alerts(
            raw_alerts,
            raw_incidents,
            summary.workloads,
            lookback_hours=push_cfg.alert_lookback_hours,
        )
    correlated = dedupe_and_correlate_alerts(
        filtered["alerts"],
        filtered["incidents"],
        summary.workloads,
    )
    active_alerts = [
        a if a.get("attribution_scope") else attribute_alert_to_workload(a, summary.workloads)
        for a in correlated["alerts"]
    ]
    suppressed_alerts = [
        a if a.get("attribution_scope") else attribute_alert_to_workload(a, summary.workloads)
        for a in correlated["suppressed_alerts"]
    ]
    payload = {
        "enabled": True,
        "toggles": toggles,
        "lookback_hours": push_cfg.alert_lookback_hours,
        "alerts": active_alerts,
        "suppressed_alerts": suppressed_alerts,
        "incidents": correlated["incidents"],
        "corroborating_signals": correlated["corroborating_signals"],
        "corroborating_signals_list": correlated["corroborating_signals_list"],
        "filtered_out_count": filtered["filtered_out_count"],
        "filtered_out_alerts_count": filtered["filtered_out_alerts_count"],
        "filtered_out_incidents_count": filtered["filtered_out_incidents_count"],
        "drop_reasons": filtered["drop_reasons"],
        "stats": correlated["stats"],
    }
    sanitized, _ = sanitize_evidence_payload(payload)
    return sanitized


def _resolve_siem_push_targets(req: SiemPushRequest | None) -> dict[str, bool]:
    toggles = get_integration_settings_store().get_toggles()
    sink_toggles = {
        "webhook": bool(toggles.get("siem_push_webhook_enabled", False)),
        "sentinel_dcr": bool(toggles.get("siem_push_sentinel_enabled", False)),
        "splunk_hec": bool(toggles.get("siem_push_splunk_enabled", False)),
    }

    if req is not None and req.sinks is not None:
        if not req.sinks:
            raise HTTPException(status_code=422, detail="At least one target SIEM sink must be specified.")
        disabled = [s for s in req.sinks if not sink_toggles.get(s, False)]
        if disabled:
            raise HTTPException(
                status_code=409,
                detail=f"Requested SIEM push sink toggle(s) are disabled: {', '.join(disabled)}.",
            )
        target_sinks = {s: (s in req.sinks) for s in sink_toggles}
    else:
        if not any(sink_toggles.values()):
            raise HTTPException(
                status_code=409,
                detail="All SIEM push sink toggles are disabled. Enable at least one sink via PUT /api/integrations/settings.",
            )
        target_sinks = sink_toggles

    sink_cfg = SiemPushConfig.from_env().public_summary()
    active_sinks = [name for name, enabled in target_sinks.items() if enabled]
    configured_active = [name for name in active_sinks if (sink_cfg.get(name) or {}).get("configured")]
    if not configured_active:
        raise HTTPException(
            status_code=422,
            detail=f"Enabled SIEM sink(s) are not configured in environment: {', '.join(active_sinks)}.",
        )
    return target_sinks


@app.get("/api/integrations/siem/status")
def get_siem_push_status() -> dict[str, Any]:
    """Return non-secret SIEM sink enablement, configuration status, and watermark summary."""
    summary = _build_integration_settings_response()
    summary["watermarks"] = get_siem_watermark_store().summary()
    return summary


@app.post("/api/siem/push")
def push_siem_findings(
    req: SiemPushRequest | None = Body(default=None),
    x_aispm_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Push current failing posture findings as OCSF 1.3 events to enabled SIEM sinks."""
    _control_auth(x_aispm_token, "AISPM_INTEGRATION_TOKEN")
    if demo_replay.is_demo_mode():
        raise HTTPException(status_code=409, detail="SIEM push is unavailable in demo mode.")
    target_sinks = _resolve_siem_push_targets(req)
    summary = load_or_scan()
    wm_store = get_siem_watermark_store()
    delivery = _push_siem_with_runtime_config(
        summary,
        target_sinks=target_sinks,
        wm_store=wm_store,
        allow_local=_allow_insecure_local_siem(),
    )
    sanitized, _ = sanitize_evidence_payload({**delivery, "watermark_summary": wm_store.summary()})
    return sanitized


def _execute_siem_test_push(
    req: SiemPushRequest | None,
    x_aispm_token: str | None,
) -> dict[str, Any]:
    from integrations.siem_push import build_test_ocsf_finding, dispatch_test_finding

    _control_auth(x_aispm_token, "AISPM_INTEGRATION_TOKEN")
    if demo_replay.is_demo_mode():
        raise HTTPException(status_code=409, detail="SIEM test push is unavailable in demo mode.")
    target_sinks = _resolve_siem_push_targets(req)
    runtime_secrets = get_active_runtime_secrets()
    allow_local = _allow_insecure_local_siem()
    if not has_runtime_siem_overrides():
        kwargs: dict[str, Any] = {
            "enabled_sinks": target_sinks,
            "allow_insecure_local_for_tests": allow_local,
        }
        if "extra_secrets" in inspect.signature(dispatch_test_finding).parameters:
            kwargs["extra_secrets"] = runtime_secrets
        delivery = dispatch_test_finding(**kwargs)
    else:
        ev = build_test_ocsf_finding(extra_secrets=runtime_secrets)
        sink_specs = _build_runtime_siem_sinks(target_sinks, allow_local=allow_local)
        delivery = _dispatch_events_to_sink_specs(
            [ev],
            sink_specs,
            watermark_store=None,
            runtime_secrets=runtime_secrets,
        )
    sanitized, _ = sanitize_evidence_payload({**delivery, "is_test": True})
    return sanitized


@app.post("/api/siem/push/test")
def push_siem_test_finding(
    req: SiemPushRequest | None = Body(default=None),
    x_aispm_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Dispatch a single synthetic redacted OCSF 1.3 test finding (`is_test=True`)."""
    return _execute_siem_test_push(req, x_aispm_token)


@app.post("/api/integrations/siem/test")
def push_integration_siem_test(
    req: SiemPushRequest | None = Body(default=None),
    x_aispm_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Alias for POST /api/siem/push/test."""
    return _execute_siem_test_push(req, x_aispm_token)


@app.post("/api/gcp/alerts")
async def ingest_gcp_alert(request: Request, x_aispm_token: str | None = Header(default=None)) -> dict:
    """CNAPP / SCC / SIEM alert webhook for GCP. Fail-closed (GCP_ALERT_TOKEN). Defaults to dry_run."""
    from integrations.alerts import handle_gcp_alert

    expected = os.getenv("GCP_ALERT_TOKEN", "")
    if not expected:
        raise HTTPException(status_code=503, detail="GCP alert webhook is disabled (set GCP_ALERT_TOKEN).")
    if not x_aispm_token or not hmac.compare_digest(x_aispm_token, expected):
        raise HTTPException(status_code=401, detail="Invalid alert token.")
    payload = await request.json()
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="Alert must be a JSON object.")
    inputs = _live_inputs
    try:
        return handle_gcp_alert(payload, (inputs or {}).get("gcp_data"), cfg=(inputs or {}).get("cfg"))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/aws/events")
async def ingest_aws_event(request: Request, x_aispm_token: str | None = Header(default=None)) -> dict:
    """EventBridge API-destination target. Fails closed: disabled unless AWS_EVENT_TOKEN is set; token must match.

    Events update the last AWS scan's inventory in place (marked provisional). `AWS_EVENT_VERIFY=1` additionally
    checks each event against CloudTrail and reports `verified`; `AWS_EVENT_REQUIRE_VERIFY=1` drops unverified events.
    """
    from integrations.aws_events import apply_aws_event, verify_with_cloudtrail

    expected = os.getenv("AWS_EVENT_TOKEN", "")
    if not expected:
        raise HTTPException(status_code=503, detail="AWS event ingestion is disabled (set AWS_EVENT_TOKEN).")
    if not x_aispm_token or not hmac.compare_digest(x_aispm_token, expected):
        raise HTTPException(status_code=401, detail="Invalid event token.")
    if demo_replay.is_demo_mode():
        raise HTTPException(status_code=409, detail="Event ingestion is unavailable in demo mode.")
    payload = await request.json()
    events = payload if isinstance(payload, list) else [payload]
    with _scan_lock:
        if _live_inputs is None or _live_inputs.get("aws_data") is None:
            raise HTTPException(status_code=409, detail="No AWS scan is loaded; run a scan first (POST /api/scan?cloud=aws).")
        verify = os.getenv("AWS_EVENT_VERIFY", "") in {"1", "true", "yes"}
        require = os.getenv("AWS_EVENT_REQUIRE_VERIFY", "") in {"1", "true", "yes"}
        sm = None
        if verify or require:
            from collectors.aws.auth import AWSSessionManager

            try:
                sm = AWSSessionManager(AWSConfig.from_env())
            except Exception:  # noqa: BLE001
                sm = None
        results = []
        for ev in events:
            if not isinstance(ev, dict):
                results.append({"applied": False, "reason": "invalid_event"})
                continue
            verified = None
            if sm is not None:
                eid = str(ev.get("id") or (ev.get("detail") or {}).get("eventID") or "")
                verified = verify_with_cloudtrail(sm, eid, str(ev.get("region") or sm.default_region))
            if require and verified is not True:
                results.append({"applied": False, "reason": "unverified_event", "verified": verified})
                continue
            res = apply_aws_event(_live_inputs["aws_data"], ev)
            res["verified"] = verified
            results.append(res)
        if any(r.get("applied") for r in results):
            summary = _rebuild_aws_posture_from_inputs()
            return {"results": results, "total_workloads": summary.total_workloads, "scanned_at": summary.scanned_at}
    return {"results": results}


@app.post("/api/gcp/events")
async def ingest_gcp_event(request: Request, x_aispm_token: str | None = Header(default=None), token: str | None = None) -> dict:
    """Pub/Sub PUSH target for Cloud Asset Inventory feeds and Cloud Audit Log sinks. Fails closed.

    Auth, in order: (1) Google-signed OIDC JWT (`Authorization: Bearer`) verified against `GCP_EVENT_AUDIENCE` and, when set,
    the push service account `GCP_EVENT_SA_EMAIL`; (2) shared secret `GCP_EVENT_TOKEN` via `X-AISPM-Token` or `?token=`
    (Pub/Sub cannot set custom headers, so the query form exists for it; prefer JWT). 503 when neither is configured.
    Returns 2xx for handled/duplicate/unsupported messages so Pub/Sub does not redeliver them forever.
    """
    from integrations.gcp_events import apply_gcp_event, verify_push_jwt

    audience = os.getenv("GCP_EVENT_AUDIENCE", "")
    shared = os.getenv("GCP_EVENT_TOKEN", "")
    if not audience and not shared:
        raise HTTPException(status_code=503, detail="GCP event ingestion is disabled (set GCP_EVENT_AUDIENCE or GCP_EVENT_TOKEN).")
    auth = request.headers.get("authorization")
    if auth and audience:
        if not verify_push_jwt(auth, audience=audience, expected_email=os.getenv("GCP_EVENT_SA_EMAIL", "")):
            raise HTTPException(status_code=401, detail="Invalid Pub/Sub push token.")
    else:
        supplied = x_aispm_token or token or ""
        if not shared or not supplied or not hmac.compare_digest(supplied, shared):
            raise HTTPException(status_code=401, detail="Invalid event token.")
    if demo_replay.is_demo_mode():
        raise HTTPException(status_code=409, detail="Event ingestion is unavailable in demo mode.")
    body = await request.json()
    with _scan_lock:
        if _live_inputs is None or _live_inputs.get("gcp_data") is None:
            raise HTTPException(status_code=409, detail="No GCP scan is loaded; run a scan first (POST /api/scan?cloud=gcp).")
        res = apply_gcp_event(_live_inputs["gcp_data"], body)
        if res.get("applied"):
            summary = _rebuild_aws_posture_from_inputs()
            return {"result": res, "total_workloads": summary.total_workloads, "scanned_at": summary.scanned_at}
    return {"result": res}


@app.get("/api/aws-surface")
def get_aws_surface_posture() -> dict:
    """Return AWS AI-SPM surface posture: Bedrock, SageMaker, compute, runtime network and identity."""
    summary = load_or_scan()
    if demo_replay.is_demo_mode() and not summary.aws_posture.enabled and demo_replay.aws_demo_available():
        summary = demo_replay.get_demo_aws_posture()
    return {
        "scanned_at": summary.scanned_at,
        "clouds_scanned": summary.clouds_scanned,
        "aws_identity": summary.aws_identity,
        "aws_posture": summary.aws_posture.model_dump(),
    }


@app.get("/api/policies/evaluate")
def evaluate_policies_get(mode: Literal["default", "client", "merged"] = "merged") -> dict:
    return _evaluate_policies_for_posture(mode=mode)


@app.post("/api/policies/evaluate")
def evaluate_policies_post(req: PolicyEvalRequest) -> dict:
    return _evaluate_policies_for_posture(mode=req.mode, client_policy=req.client_policy)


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


def _on_setup_settings_changed() -> None:
    _invalidate_normalized_cache()


def _bump_registry_revision_and_invalidate() -> None:
    global _registry_revision
    _registry_revision += 1
    _invalidate_normalized_cache()


configure_registry_router(
    RegistryRouterHooks(
        is_demo_mode=lambda: demo_replay.is_demo_mode(),
        load_or_scan=lambda: load_or_scan(),
        get_registry_store=get_registry_store,
        build_context_with_reconciliation=_build_normalized_context_with_reconciliation,
        summarize_records=_summarize_registry_records,
        cached_iac_declarations=_cached_code_cicd_iac_declarations,
        require_admin_token=_require_registry_admin_token,
        require_triage_auth=_require_registry_triage_auth,
        record_workflow_triage=lambda summary, wid, action, actor, notes: get_workflow_store(
            demo=demo_replay.is_demo_mode()
        ).record_triage(summary, wid, action, actor, notes),
        bump_revision_and_invalidate=_bump_registry_revision_and_invalidate,
        utc_now=_utc_now,
    )
)
app.include_router(registry_router)

configure_setup_router(
    is_demo_mode=lambda: demo_replay.is_demo_mode(),
    get_settings_store=get_integration_settings_store,
    get_watermark_store=get_siem_watermark_store,
    get_data_dir=lambda: DEFAULT_DATA_DIR,
    allow_insecure_local_siem=_allow_insecure_local_siem,
    allow_insecure_local_scm=_allow_insecure_local_scm,
    on_scm_scan_trigger=refresh_code_and_cicd,
    on_settings_changed=_on_setup_settings_changed,
)
app.include_router(setup_router)


STATIC_DIR = Path(__file__).resolve().parent / "static"
if (STATIC_DIR / "index.html").is_file() and (STATIC_DIR / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=str(STATIC_DIR / "assets")), name="ui-assets")


@app.get("/favicon.ico", include_in_schema=False)
def favicon() -> Response:
    return Response(status_code=204)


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
