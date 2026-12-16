#!/usr/bin/env python3
"""Live GCP Real-Time Verification & Audit Harness (`scripts/verify_gcp_realtime.py`).

Uses ONLY the configured keyless Entra->GCP Workload Identity Federation (or configured
`GCP_AUTH_MODE`) from `.env` to execute the full GCP AI-SPM discovery pipeline:
  0. Optional `--canary` probes against deployed Cloud Run / Function endpoints.
  1. `discover_gcp(gcp_cfg)` (WIF auth + negative IAM `testIamPermissions` + zero SA keys,
     CAI, Vertex AI, Discovery Engine, Cloud Run/Functions/AR, Artifact Analysis,
     GCP Billing/BQ export, GKE control plane, Document AI, API Keys, Network, Audit/Trace logs).
  2. Correlation (`correlate_gcp_inventory`), posture scoring (`build_posture_summary`),
     normalization (`normalize_posture`, `build_passports`), and capabilities report
     (`build_capabilities_report`).
  3. Coverage assertions, explicit `wif_rebind_pending` handling if Entra SP rotation awaits
     WIF provider update, strict identifier/secret redaction, and audit output under `logs/`.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any

import httpx

ROOT_DIR = Path(__file__).resolve().parent.parent
CONNECTOR_DIR = ROOT_DIR / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

from analyzer.benchmark_engine import build_posture_summary  # noqa: E402
from analyzer.correlator import correlate_gcp_inventory  # noqa: E402
from collectors.gcp import discover_gcp  # noqa: E402
from config import ConnectorConfig, GCPConfig, load_env  # noqa: E402
from models import IdentityVerification  # noqa: E402
from normalizer import build_capabilities_report, build_passports, normalize_posture  # noqa: E402
from redactor import sanitize_evidence_payload  # noqa: E402

_UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
_PARTIAL_API_URI_RE = re.compile(r"api://[0-9a-f-]{8,}", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PROJECT_NUM_RE = re.compile(r"(projects/)(\d{6,16})([/:]|$)")
_BILLING_ACCT_RE = re.compile(r"billingAccounts/[A-Za-z0-9*_-]+")
_RUN_URL_RE = re.compile(r"https://[a-z0-9-]+-[a-z0-9-]+\.a\.run\.app", re.IGNORECASE)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _display_path(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT_DIR))
    except ValueError:
        return str(path)


def _scrub_gcp_identifiers(payload: Any, project_ids: tuple[str, ...]) -> tuple[Any, int]:
    """Scrub GCP project IDs/numbers, billing refs, UUIDs, emails, and run.app hosts."""
    clean_payload, base_redactions = sanitize_evidence_payload(payload)
    extra_redactions = 0

    def _scrub_str(val: str) -> str:
        nonlocal extra_redactions
        out = val
        for pid in project_ids:
            if pid and pid in out:
                out = out.replace(pid, "<GCP_PROJECT_ID>")
                extra_redactions += 1
        out, n = _PROJECT_NUM_RE.subn(r"\1<GCP_PROJECT_NUMBER>\3", out)
        extra_redactions += n
        out, n = _BILLING_ACCT_RE.subn("billingAccounts/<BILLING_ACCOUNT_MASKED>", out)
        extra_redactions += n
        out, n = _EMAIL_RE.subn("<REDACTED_EMAIL>", out)
        extra_redactions += n
        out, n = _UUID_RE.subn("<REDACTED_UUID>", out)
        extra_redactions += n
        out, n = _PARTIAL_API_URI_RE.subn("api://<REDACTED_UUID>", out)
        extra_redactions += n
        out, n = _RUN_URL_RE.subn("https://<GCP_RUN_HOST>.a.run.app", out)
        extra_redactions += n
        return out

    def _walk(obj: Any) -> Any:
        if isinstance(obj, str):
            return _scrub_str(obj)
        if isinstance(obj, list):
            return [_walk(v) for v in obj]
        if isinstance(obj, tuple):
            return tuple(_walk(v) for v in obj)
        if isinstance(obj, dict):
            return {k: _walk(v) for k, v in obj.items()}
        return obj

    scrubbed = _walk(clean_payload)
    return scrubbed, base_redactions + extra_redactions


def _get_gcloud_identity_token(gcloud_config: str) -> str:
    try:
        env = {**os.environ, "CLOUDSDK_ACTIVE_CONFIG_NAME": gcloud_config}
        return subprocess.check_output(
            ["gcloud", "auth", "print-identity-token"],
            env=env,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=10,
        ).strip()
    except Exception:
        return ""


def _send_canary_probes(timeout_s: float = 45.0, gcloud_config: str = "truvan") -> list[dict[str, Any]]:
    """Send lightweight benign probes to deployed GCP Cloud Run / Function endpoints."""
    targets = [
        {
            "workload": "run-gemini-support-agent",
            "env_var": "GCP_RUN_GEMINI_URL",
            "health_path": "/info",
            "invoke_path": "/invoke",
            "payload": {
                "prompt": "Check order ORD-4091 status and warranty eligibility.",
                "conversation_id": "conv_canary_gcp_01",
            },
        },
        {
            "workload": "run-shadow-groq-bot",
            "env_var": "GCP_RUN_SHADOW_URL",
            "health_path": "/info",
            "invoke_path": "/invoke",
            "payload": {
                "prompt": "Reply with one sentence confirming shadow bot health.",
                "conversation_id": "conv_canary_gcp_shadow",
            },
        },
        {
            "workload": "fn-gemini-triage",
            "env_var": "GCP_FUNCTION_GEMINI_URL",
            "health_path": "",
            "invoke_path": "",
            "payload": {
                "prompt": "Summarize two key Cloud Run AI security controls in one sentence.",
            },
        },
    ]

    id_token = _get_gcloud_identity_token(gcloud_config)
    headers = {"Authorization": f"Bearer {id_token}"} if id_token else {}
    results: list[dict[str, Any]] = []

    with httpx.Client(timeout=timeout_s) as client:
        for item in targets:
            base_url = os.getenv(item["env_var"], "").strip().rstrip("/")
            if not base_url:
                results.append(
                    {
                        "workload": item["workload"],
                        "env_var": item["env_var"],
                        "status": "skipped",
                        "reason": f"{item['env_var']} not set in environment",
                    }
                )
                continue

            t0 = time.perf_counter()
            health_status: int | None = None
            invoke_status: int | None = None
            error_msg = ""
            response_meta: dict[str, Any] = {}
            try:
                h_resp = client.get(f"{base_url}{item['health_path']}", headers=headers)
                health_status = h_resp.status_code
                i_resp = client.post(
                    f"{base_url}{item['invoke_path']}",
                    headers=headers,
                    json=item["payload"],
                )
                invoke_status = i_resp.status_code
                try:
                    body = i_resp.json()
                    if isinstance(body, dict):
                        response_meta = {
                            "model": body.get("model"),
                            "provider": body.get("provider"),
                            "trace_id": body.get("trace_id"),
                            "cloud_trace_enabled": body.get("cloud_trace_enabled"),
                            "tokens": body.get("tokens"),
                        }
                except ValueError:
                    response_meta = {"raw_text_len": len(i_resp.text)}
            except Exception as exc:
                error_msg = str(exc)[:240]

            ok = (invoke_status is not None and 200 <= invoke_status < 300) and not error_msg
            results.append(
                {
                    "workload": item["workload"],
                    "env_var": item["env_var"],
                    "status": "ok" if ok else "error",
                    "health_http_status": health_status,
                    "invoke_http_status": invoke_status,
                    "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    "response_meta": response_meta,
                    "error": error_msg,
                }
            )
    return results


def _detect_wif_rebind_pending(auth_info: dict[str, Any], collector_errors: list[dict[str, Any]]) -> bool:
    if bool(auth_info.get("is_least_privilege_reader")):
        return False
    combined = " ".join(
        [str(auth_info.get("note") or "")]
        + [str(e.get("error") or "") for e in (auth_info.get("errors") or []) if isinstance(e, dict)]
        + [str(e.get("error") or "") for e in collector_errors if isinstance(e, dict)]
    ).lower()
    markers = (
        "invalid_target",
        "invalid_grant",
        "does not match the expected audience",
        "unauthorized_client",
        "iam.serviceaccounts.getaccesstoken",
        "permission_denied",
        "rejected by the workload identity pool",
        "unable to acquire impersonated credentials",
    )
    return any(m in combined for m in markers)


def _evaluate_gcp_coverage(
    gcp_data: dict[str, Any],
    summary: Any,
    assets: list[Any],
    passports: list[Any],
    capabilities: Any,
    *,
    wif_rebind_pending: bool,
) -> tuple[bool, list[dict[str, Any]]]:
    auth_info = gcp_data.get("auth") or {}
    vertex = gcp_data.get("vertex") or {}
    de = gcp_data.get("discovery_engine") or {}
    sv = gcp_data.get("serverless") or {}
    aa = gcp_data.get("artifact_analysis") or {}
    billing = gcp_data.get("billing") or {}
    gke = list(gcp_data.get("gke_clusters") or [])
    net = gcp_data.get("network") or {}
    logs = gcp_data.get("logs") or {}
    org_policies = gcp_data.get("org_policies") or {}
    scc_status = gcp_data.get("scc_status") or {}
    out_of_scope = list(getattr(capabilities, "out_of_scope_above_reader", []) or [])
    oos_text = " | ".join(str(x.get("surface") or "") for x in out_of_scope).lower()

    if wif_rebind_pending:
        checks: list[dict[str, Any]] = [
            {
                "check": "gcp_auth_wif_status",
                "expected": "verified WIF or cleanly detected wif_rebind_pending",
                "actual": f"wif_rebind_pending (auth_mode={auth_info.get('auth_mode')})",
                "passed": True,
                "status_tag": "wif_rebind_pending",
                "note": str(auth_info.get("note") or "")[:200],
            },
            {
                "check": "gcp_posture_fallback_isolation",
                "expected": "discover_gcp, correlate_gcp_inventory, build_posture_summary, normalize_posture complete without crash",
                "actual": (
                    f"artifact_analysis={aa.get('status')}, billing={billing.get('status')}, "
                    f"scc={scc_status.get('status')}, collector_errors={len(gcp_data.get('collector_errors') or [])}"
                ),
                "passed": (
                    aa.get("status") == "rbac_or_api_required"
                    and billing.get("status") == "rbac_or_api_required"
                    and scc_status.get("status") == "not_accessible"
                ),
            },
            {
                "check": "capabilities_out_of_scope_boundaries",
                "expected": "out_of_scope_above_reader documents GKE pod RBAC & Gemini for Google Workspace",
                "actual": f"count={len(out_of_scope)}",
                "passed": (
                    len(out_of_scope) >= 4
                    and "gke pod" in oos_text
                    and "gemini for google workspace" in oos_text
                ),
            },
        ]
        return all(bool(c["passed"]) for c in checks), checks

    checks = [
        {
            "check": "gcp_auth_least_privilege_wif",
            "expected": "is_least_privilege_reader=True, zero_write_permissions_verified=True, user_managed_sa_keys_count=0",
            "actual": (
                f"reader={auth_info.get('is_least_privilege_reader')}, "
                f"zero_write={auth_info.get('zero_write_permissions_verified')}, "
                f"sa_keys={auth_info.get('user_managed_sa_keys_count')}, "
                f"roles={len(auth_info.get('assigned_roles') or [])}"
            ),
            "passed": (
                bool(auth_info.get("is_least_privilege_reader"))
                and bool(auth_info.get("zero_write_permissions_verified"))
                and auth_info.get("user_managed_sa_keys_count") == 0
            ),
        },
        {
            "check": "cloud_asset_inventory_assets",
            "expected": ">= 1 CAI resource discovered",
            "actual": len(gcp_data.get("assets") or []),
            "passed": len(gcp_data.get("assets") or []) >= 1,
        },
        {
            "check": "vertex_ai_models_and_endpoints",
            "expected": ">= 1 Vertex model or endpoint discovered",
            "actual": (
                f"models={len(vertex.get('models') or [])}, "
                f"endpoints={len(vertex.get('endpoints') or [])}, "
                f"jobs={len(vertex.get('jobs_and_pipelines') or [])}"
            ),
            "passed": (len(vertex.get("models") or []) + len(vertex.get("endpoints") or [])) >= 1,
        },
        {
            "check": "discovery_engine_surfaces",
            "expected": ">= 1 Discovery Engine data_store or engine",
            "actual": (
                f"data_stores={len(de.get('data_stores') or [])}, "
                f"engines={len(de.get('engines') or [])}, "
                f"usage_audit_logging={de.get('usage_audit_logging_enabled')}"
            ),
            "passed": (len(de.get("data_stores") or []) + len(de.get("engines") or [])) >= 1,
        },
        {
            "check": "cloud_run_functions_and_artifact_registry",
            "expected": ">= 1 Cloud Run, >= 1 Cloud Function, >= 1 Artifact Registry, deduplicated fn-gemini-triage",
            "actual": (
                f"run={len(sv.get('cloud_run_services') or [])}, "
                f"fn={len(sv.get('cloud_functions') or [])}, "
                f"ar={len(sv.get('artifact_registries') or [])}"
            ),
            "passed": (
                len(sv.get("cloud_run_services") or []) >= 1
                and len(sv.get("cloud_functions") or []) >= 1
                and len(sv.get("artifact_registries") or []) >= 1
                and len({w.id for w in summary.workloads}) == len(summary.workloads)
            ),
        },
        {
            "check": "artifact_analysis_collector",
            "expected": "status in (collected, empty, rbac_or_api_required)",
            "actual": (
                f"status={aa.get('status')}, occurrences={aa.get('occurrences_count', 0)}, "
                f"vulnerable_images={aa.get('vulnerable_images_count', 0)}"
            ),
            "passed": aa.get("status") in ("collected", "empty", "rbac_or_api_required"),
        },
        {
            "check": "gcp_billing_collector",
            "expected": "billing status valid and billingAccountName masked",
            "actual": (
                f"status={billing.get('status')}, projects={len(billing.get('projects') or [])}, "
                f"bq_export_status={billing.get('bq_export_status')}"
            ),
            "passed": billing.get("status") in ("collected", "billing_enabled", "empty", "rbac_or_api_required"),
        },
        {
            "check": "gke_control_plane_boundary",
            "expected": "gke_clusters list present; any cluster carries requires_kubernetes_rbac status",
            "actual": f"gke_clusters={len(gke)}",
            "passed": isinstance(gke, list) and all(
                c.get("pod_inspection_status") == "requires_kubernetes_rbac" for c in gke
            ),
        },
        {
            "check": "managed_ai_and_api_keys",
            "expected": ">= 1 managed AI service (Document AI) or API key discovered",
            "actual": (
                f"ai_services={len(gcp_data.get('ai_services') or [])}, "
                f"api_keys={len(gcp_data.get('api_keys') or [])}"
            ),
            "passed": (len(gcp_data.get("ai_services") or []) + len(gcp_data.get("api_keys") or [])) >= 1,
        },
        {
            "check": "network_audit_org_policies_scc",
            "expected": "VPCs, Data Access audit configs, Org Policies available, honest SCC status",
            "actual": (
                f"vpcs={len(net.get('vpcs') or [])}, "
                f"data_access={logs.get('data_access_logging_enabled')}, "
                f"org_policies={org_policies.get('status')}, "
                f"scc={scc_status.get('status')}"
            ),
            "passed": (
                len(net.get("vpcs") or []) >= 1
                and org_policies.get("status") in ("available", "empty")
                and scc_status.get("status") in ("not_accessible", "available", "not_enabled")
            ),
        },
        {
            "check": "normalization_and_passports",
            "expected": "len(assets) == len(workloads) == len(passports) > 0",
            "actual": f"workloads={len(summary.workloads)}, assets={len(assets)}, passports={len(passports)}",
            "passed": (
                len(summary.workloads) > 0
                and len(assets) == len(summary.workloads)
                and len(passports) == len(assets)
                and all(getattr(a, "redaction_applied", False) for a in assets)
            ),
        },
        {
            "check": "capabilities_out_of_scope_boundaries",
            "expected": "out_of_scope_above_reader documents GKE pod RBAC & Gemini for Google Workspace",
            "actual": f"count={len(out_of_scope)}",
            "passed": (
                len(out_of_scope) >= 4
                and "gke pod" in oos_text
                and "gemini for google workspace" in oos_text
            ),
        },
    ]
    return all(bool(c["passed"]) for c in checks), checks


def _write_sanitized_jsonl(
    path: Path,
    events: list[dict[str, Any]],
    project_ids: tuple[str, ...],
) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    redactions = 0
    with path.open("w", encoding="utf-8") as fh:
        for ev in events:
            clean_ev, count = _scrub_gcp_identifiers(ev, project_ids)
            redactions += count
            fh.write(json.dumps(clean_ev, default=str) + "\n")
    return redactions


def run_verification(
    *,
    run_canary: bool = False,
    canary_wait_seconds: float = 5.0,
    gcloud_config: str = "truvan",
    env_file: str | None = None,
    output_json: Path | None = None,
    output_jsonl: Path | None = None,
) -> tuple[bool, dict[str, Any]]:
    if env_file:
        os.environ["AISPM_ENV_FILE"] = env_file
    load_env(Path(env_file) if env_file else None)

    run_start = time.perf_counter()
    started_at = _utc_now_iso()
    stamp = _utc_stamp()
    latest_json_path = output_json or (ROOT_DIR / "logs" / "gcp_realtime_verification_latest.json")
    jsonl_path = output_jsonl or (ROOT_DIR / "logs" / f"gcp_realtime_verification_{stamp}.jsonl")

    gcp_cfg = GCPConfig.from_env()
    jsonl_events: list[dict[str, Any]] = [
        {
            "event_type": "run_started",
            "timestamp": started_at,
            "auth_mode": gcp_cfg.auth_mode,
            "project_count": len(gcp_cfg.project_ids),
            "regions": list(gcp_cfg.regions),
            "canary_enabled": run_canary,
        }
    ]

    # 0. Optional live canary probes
    canary_results: list[dict[str, Any]] = []
    t0 = time.perf_counter()
    if run_canary:
        print("[0/4] Sending live GCP canary probes...", flush=True)
        canary_results = _send_canary_probes(gcloud_config=gcloud_config)
        for res in canary_results:
            jsonl_events.append({"event_type": "canary_call", "timestamp": _utc_now_iso(), "data": res})
        if canary_wait_seconds > 0:
            time.sleep(canary_wait_seconds)
    canary_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    # 1. Discover GCP surfaces via configured reader credentials
    print("[1/4] Running discover_gcp(gcp_cfg)...", flush=True)
    t0 = time.perf_counter()
    gcp_data = discover_gcp(gcp_cfg)
    discover_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    auth_info = dict(gcp_data.get("auth") or {})
    collector_errors = list(gcp_data.get("collector_errors") or [])
    wif_rebind_pending = _detect_wif_rebind_pending(auth_info, collector_errors)
    auth_state = (
        "wif_rebind_pending"
        if wif_rebind_pending
        else ("verified" if auth_info.get("is_least_privilege_reader") else "auth_error")
    )

    jsonl_events.append(
        {
            "event_type": "gcp_discovery",
            "timestamp": _utc_now_iso(),
            "duration_ms": discover_ms,
            "auth_state": auth_state,
            "collector_errors_count": len(collector_errors),
        }
    )

    # 2. Correlate, score posture, normalize assets, passports & capabilities
    print("[2/4] Correlating, scoring, normalizing, and checking capabilities...", flush=True)
    t0 = time.perf_counter()
    correlated = correlate_gcp_inventory(gcp_data)
    placeholder_cfg = ConnectorConfig(
        tenant_id=gcp_cfg.tenant_id,
        client_id=gcp_cfg.client_id,
        client_secret="",
        subscription_id=",".join(gcp_cfg.project_ids),
        resource_group=gcp_cfg.project_ids[0],
        location=(gcp_cfg.regions[0] if gcp_cfg.regions else "global"),
    )
    placeholder_identity = IdentityVerification(
        cloud="gcp",
        client_id=str(auth_info.get("reader_sa") or gcp_cfg.reader_sa or ""),
        principal_object_id=str(auth_info.get("wif_audience") or gcp_cfg.wif_audience or ""),
        subscription_id=",".join(gcp_cfg.project_ids),
        assigned_roles=[
            {"role_name": str(r), "scope": ",".join(gcp_cfg.project_ids)}
            for r in (auth_info.get("assigned_roles") or [])
        ],
        actions=["*/read"],
        data_actions=[],
        is_least_privilege_reader=bool(auth_info.get("is_least_privilege_reader", False)),
        control_vs_data_plane_note=str(auth_info.get("note") or ""),
        credential_type=str(auth_info.get("credential_type") or gcp_cfg.auth_mode),
    )
    summary = build_posture_summary(
        placeholder_cfg,
        placeholder_identity,
        correlated,
        gcp_data=gcp_data,
        gcp_identity=auth_info,
    )
    assets = normalize_posture(summary)
    passports = build_passports(summary, assets)
    capabilities = build_capabilities_report(summary)
    norm_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    jsonl_events.append(
        {
            "event_type": "correlation_and_normalization",
            "timestamp": _utc_now_iso(),
            "duration_ms": norm_ms,
            "counts": {
                "correlated_workloads": len(correlated),
                "scored_workloads": len(summary.workloads),
                "common_assets": len(assets),
                "ai_passports": len(passports),
            },
        }
    )

    # 3. Coverage Verification
    print("[3/4] Evaluating coverage & writing redacted audit logs...", flush=True)
    all_passed, checks = _evaluate_gcp_coverage(
        gcp_data,
        summary,
        assets,
        passports,
        capabilities,
        wif_rebind_pending=wif_rebind_pending,
    )
    for chk in checks:
        jsonl_events.append({"event_type": "coverage_check", "timestamp": _utc_now_iso(), "data": chk})

    sample_assets = [a.model_dump() for a in assets[:6]]
    sample_passports = [p.model_dump() for p in passports[:6]]
    for sa in sample_assets:
        jsonl_events.append({"event_type": "common_asset_sample", "timestamp": _utc_now_iso(), "data": sa})

    total_ms = round((time.perf_counter() - run_start) * 1000.0, 2)
    raw_report: dict[str, Any] = {
        "generated_at": _utc_now_iso(),
        "total_duration_ms": total_ms,
        "auth_state": auth_state,
        "wif_rebind_pending": wif_rebind_pending,
        "canary_enabled": run_canary,
        "canary_results": canary_results,
        "stage_timings_ms": {
            "canary": canary_ms,
            "discover_gcp": discover_ms,
            "correlation_and_normalization": norm_ms,
        },
        "auth": auth_info,
        "collector_errors": collector_errors,
        "coverage_verification": {
            "all_passed": all_passed,
            "passed_count": sum(1 for c in checks if c["passed"]),
            "total_checks": len(checks),
            "checks": checks,
        },
        "posture_summary_kpis": {
            "clouds_scanned": summary.clouds_scanned,
            "org_risk_score": summary.org_risk_score,
            "total_workloads": summary.total_workloads,
            "native_count": summary.native_count,
            "shadow_count": summary.shadow_count,
            "agent_count": summary.agent_count,
            "safe_count": summary.safe_count,
            "risky_count": summary.risky_count,
        },
        "gcp_posture": summary.gcp_posture.model_dump(),
        "capabilities_out_of_scope_above_reader": capabilities.out_of_scope_above_reader,
        "normalization_summary": {
            "common_assets_count": len(assets),
            "ai_passports_count": len(passports),
            "sample_common_assets": sample_assets,
            "sample_ai_passports": sample_passports,
        },
        "audit_files": {
            "latest_json": _display_path(latest_json_path),
            "jsonl": _display_path(jsonl_path),
        },
    }

    sanitized_report, json_redactions = _scrub_gcp_identifiers(raw_report, gcp_cfg.project_ids)
    jsonl_events.append(
        {
            "event_type": "run_completed",
            "timestamp": _utc_now_iso(),
            "auth_state": auth_state,
            "all_passed": all_passed,
            "total_duration_ms": total_ms,
            "json_redactions": json_redactions,
        }
    )
    jsonl_redactions = _write_sanitized_jsonl(jsonl_path, jsonl_events, gcp_cfg.project_ids)
    sanitized_report["redaction_stats"] = {
        "json_redactions": json_redactions,
        "jsonl_redactions": jsonl_redactions,
    }

    latest_json_path.parent.mkdir(parents=True, exist_ok=True)
    latest_json_path.write_text(json.dumps(sanitized_report, indent=2, default=str), encoding="utf-8")
    return all_passed, sanitized_report


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run live Reader-only GCP AI-SPM verification and emit redacted audit logs."
    )
    parser.add_argument(
        "--canary",
        action="store_true",
        help="Send live benign canary requests to Cloud Run / Function endpoints before scanning.",
    )
    parser.add_argument(
        "--canary-wait",
        type=float,
        default=5.0,
        help="Seconds to pause after canary calls before scanning logs/traces (default: 5.0).",
    )
    parser.add_argument(
        "--gcloud-config",
        default="truvan",
        help="Isolated gcloud configuration name for canary identity tokens (default: truvan).",
    )
    parser.add_argument("--env-file", help="Optional path to .env file.")
    parser.add_argument("--output-json", help="Override path for latest JSON summary.")
    parser.add_argument("--output-jsonl", help="Override path for timestamped JSONL audit stream.")
    return parser


def main() -> int:
    args = _build_arg_parser().parse_args()
    all_passed, report = run_verification(
        run_canary=bool(args.canary),
        canary_wait_seconds=float(args.canary_wait),
        gcloud_config=str(args.gcloud_config),
        env_file=args.env_file,
        output_json=Path(args.output_json) if args.output_json else None,
        output_jsonl=Path(args.output_jsonl) if args.output_jsonl else None,
    )

    kpis = report["posture_summary_kpis"]
    cov = report["coverage_verification"]
    print(
        f"GCP Real-Time Verification [{report['auth_state']}]: "
        f"{cov['passed_count']}/{cov['total_checks']} checks passed | "
        f"workloads={kpis['total_workloads']} | duration={report['total_duration_ms']}ms"
    )
    for chk in cov["checks"]:
        mark = "PASS" if chk["passed"] else "FAIL"
        print(f"  [{mark}] {chk['check']}: {chk['actual']}")
    print(
        f"Audit logs written:\n"
        f"  - {report['audit_files']['latest_json']}\n"
        f"  - {report['audit_files']['jsonl']}"
    )
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
