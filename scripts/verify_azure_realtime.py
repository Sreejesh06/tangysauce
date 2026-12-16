#!/usr/bin/env python3
"""Live Azure Real-Time Verification & Audit Harness (`scripts/verify_azure_realtime.py`).

Uses ONLY the Read-Only Service Principal (`Reader` role) configured in `.env`
to execute the full 3-stage Azure AI-SPM discovery pipeline:
  0. Optional `--canary` live HTTP probes against deployed workloads
     (`func-aispm-summarizer-d0c1d4`, `ca-foundry-agent`, `ca-hr-policy-chat`).
  1. `verify_reader_only_access(cfg)` proving `Reader` role with `DataActions == []`.
  2. Stage 1 (`discover_control_plane`), Stage 2 (`mine_application_logs`),
     and Stage 3 (`mine_network_flows`) with `collector_telemetry` capture.
  3. Correlation (`correlate_ai_inventory`), posture scoring (`build_posture_summary`),
     and normalization (`normalize_posture`, `build_passports`).
  4. Coverage assertions against expected `rg-aispm-demo` resource types,
     redaction via `connector/redactor.py`, and structured audit output under `logs/`.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import time
from typing import Any

import httpx

ROOT_DIR = Path(__file__).resolve().parent.parent
CONNECTOR_DIR = ROOT_DIR / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

from analyzer.benchmark_engine import build_posture_summary  # noqa: E402
from analyzer.correlator import correlate_ai_inventory  # noqa: E402
from auth_verifier import verify_reader_only_access  # noqa: E402
from collectors.app_log_miner import mine_application_logs  # noqa: E402
from collectors.arm_discovery import apply_cost_metric_fallback, discover_control_plane  # noqa: E402
from collectors.network_flow_miner import mine_network_flows  # noqa: E402
from collectors.repo_scanner import scan_repository_ai_inventory  # noqa: E402
from config import ConnectorConfig, load_env  # noqa: E402
from eventgrid_handler import EventGridEventStore  # noqa: E402
from normalizer import build_capabilities_report, build_passports, normalize_posture  # noqa: E402
from redactor import sanitize_evidence_payload  # noqa: E402
from registry import DISCOVERED_ARM_RESOURCE_TYPES  # noqa: E402


def _check(name: str, expected: str, actual: Any, passed: bool, samples: Any = None) -> dict[str, Any]:
    return {"check": name, "expected": expected, "actual": actual, "passed": bool(passed), "samples": samples or []}


OPTIONAL_OK_STATUSES = {"collected", "empty", "not_deployed", "rbac_required"}


OPTIONAL_FLAGS = {
    "foundry_agents": "CONNECTOR_ENABLE_FOUNDRY_DATAPLANE",
    "entra_identity": "CONNECTOR_ENABLE_GRAPH_IDENTITY",
    "acr_sbom": "CONNECTOR_ENABLE_ACR_SBOM",
    "aks_gpu": "CONNECTOR_ENABLE_AKS_K8S",
}


def optional_collector_statuses(arm: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Status and note of each opt-in collector, and whether its env flag is on."""
    out: dict[str, dict[str, Any]] = {}
    for key, flag in OPTIONAL_FLAGS.items():
        enabled = os.getenv(flag, "").strip().lower() in ("1", "true", "yes", "on")
        if key == "foundry_agents":
            projects = arm.get("foundry_projects") or []
            statuses = sorted({str(p.get("agent_discovery_status")) for p in projects}) or ["empty"]
            status = "collected" if "collected" in statuses else statuses[0]
            note = "; ".join(sorted({str(p.get("agent_discovery_note") or "") for p in projects}))
        else:
            res = arm.get(key) or {}
            status, note = str(res.get("status") or "missing"), str(res.get("note") or "")
        out[key] = {"enabled": enabled, "status": status, "note": note}
    return out


EXTENDED_GROUPS = ("base", "network", "firewall")


def _first(items: list[dict[str, Any]], pred: Any) -> dict[str, Any] | None:
    return next((x for x in items if pred(x)), None)


def extended_coverage_checks(arm: dict[str, Any], groups: set[str]) -> list[dict[str, Any]]:
    """Checks for the coverage lab (infra/coverage.bicep), one group per deploy phase.

    Each check finds the resource and asserts the fields the collector parsed match
    what the template set, so a passing check proves the parser against the live API.
    """
    checks: list[dict[str, Any]] = []
    if "base" in groups:
        vm = _first(arm.get("compute_apps") or [], lambda a: a.get("type") == "microsoft.compute/virtualmachines")
        checks.append(_check("ext_virtual_machine", "VM found with a system-assigned identity",
                             vm and {"name": vm["name"], "principal_id": bool(vm.get("principal_id"))},
                             bool(vm and vm.get("principal_id")), [vm["name"]] if vm else []))
        reg = _first(arm.get("ml_registries") or [], lambda r: True)
        checks.append(_check("ext_aml_registry", "AML registry found, public_network_access=Enabled",
                             reg and {"name": reg["name"], "public_network_access": reg.get("public_network_access")},
                             bool(reg and str(reg.get("public_network_access")) == "Enabled"), [reg["name"]] if reg else []))
        cos = _first(arm.get("data_stores") or [], lambda d: d.get("store_type") == "cosmosdb")
        checks.append(_check("ext_cosmos_db", "Cosmos DB found, local_auth_disabled=True, public_network_access=Disabled",
                             cos and {k: cos.get(k) for k in ("name", "local_auth_disabled", "public_network_access")},
                             bool(cos and cos.get("local_auth_disabled") is True
                                  and str(cos.get("public_network_access")) == "Disabled"),
                             [cos["name"]] if cos else []))
        res = _first(arm.get("dns_resolvers") or [], lambda r: True)
        checks.append(_check("ext_dns_resolver", "DNS resolver found with its VNet id",
                             res and {"name": res["name"], "vnet": res.get("vnet_id", "").rsplit("/", 1)[-1]},
                             bool(res and res.get("vnet_id")), [res["name"]] if res else []))
    if "network" in groups:
        aks = _first(arm.get("aks_clusters") or [], lambda c: True)
        checks.append(_check("ext_aks_cluster", "AKS found, OIDC issuer and workload identity on, version set",
                             aks and {k: aks.get(k) for k in ("name", "kubernetes_version", "oidc_issuer_enabled",
                                                              "workload_identity_enabled", "private_cluster")},
                             bool(aks and aks.get("oidc_issuer_enabled") and aks.get("workload_identity_enabled")
                                  and aks.get("kubernetes_version")),
                             [aks["name"]] if aks else []))
        agw = _first(arm.get("application_gateways") or [], lambda g: True)
        checks.append(_check("ext_application_gateway", "App Gateway found, sku=Standard_v2, 1 listener, WAF off",
                             agw and {k: agw.get(k) for k in ("name", "sku", "http_listeners_count", "waf_enabled")},
                             bool(agw and agw.get("sku") == "Standard_v2" and agw.get("http_listeners_count") == 1
                                  and agw.get("waf_enabled") is False),
                             [agw["name"]] if agw else []))
    if "firewall" in groups:
        fw = _first(arm.get("azure_firewalls") or [], lambda f: True)
        checks.append(_check("ext_azure_firewall", "Firewall found, sku=Basic, threat intel Alert, policy attached",
                             fw and {k: fw.get(k) for k in ("name", "sku", "threat_intel_mode")}
                             | {"policy": bool(fw.get("firewall_policy_id"))},
                             bool(fw and fw.get("sku") == "Basic" and fw.get("threat_intel_mode") == "Alert"
                                  and fw.get("firewall_policy_id")),
                             [fw["name"]] if fw else []))
    return checks
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

from analyzer.benchmark_engine import build_posture_summary  # noqa: E402
from analyzer.correlator import correlate_ai_inventory  # noqa: E402
from auth_verifier import verify_reader_only_access  # noqa: E402


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _display_path(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT_DIR))
    except ValueError:
        return str(path)


def _send_canary_probes(timeout_s: float = 45.0) -> list[dict[str, Any]]:
    """Send lightweight benign canary calls to Function App, Foundry Agent, and HR Chat."""
    targets = [
        {
            "workload": "func-aispm-summarizer-d0c1d4",
            "env_var": "AZURE_FUNCTION_URL",
            "health_path": "/api/health",
            "invoke_path": "/api/summarize",
            "payload": {
                "prompt": "Summarize in one sentence why Managed Identity is preferred for Azure OpenAI access."
            },
        },
        {
            "workload": "ca-foundry-agent",
            "env_var": "UC6_FOUNDRY_AGENT_URL",
            "health_path": "/health",
            "invoke_path": "/invoke",
            "payload": {
                "prompt": "Check model approval status for 'gpt-4.1-mini' using check_model_approval_status.",
                "conversation_id": "conv_canary_fnd",
            },
        },
        {
            "workload": "ca-hr-policy-chat",
            "env_var": "UC1_HR_CHAT_URL",
            "health_path": "/health",
            "invoke_path": "/invoke",
            "payload": {
                "prompt": "Summarize our annual parental leave policy in one short sentence.",
                "conversation_id": "conv_canary_hr",
            },
        },
    ]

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
                h_resp = client.get(f"{base_url}{item['health_path']}")
                health_status = h_resp.status_code
                i_resp = client.post(f"{base_url}{item['invoke_path']}", json=item["payload"])
                invoke_status = i_resp.status_code
                try:
                    body = i_resp.json()
                    if isinstance(body, dict):
                        response_meta = {
                            "model": body.get("model"),
                            "provider": body.get("provider"),
                            "trace_id": body.get("trace_id"),
                            "tokens": body.get("tokens"),
                            "tools_executed": body.get("tools_executed"),
                            "app_insights_instrumented": body.get("app_insights_instrumented"),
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


def _evaluate_coverage(
    identity: Any,
    arm_data: dict[str, Any],
    summary: Any,
    assets: list[Any],
    passports: list[Any],
    telemetry: list[dict[str, Any]],
    capabilities: Any = None,
) -> tuple[bool, list[dict[str, Any]]]:
    """Verify Reader-only posture, expected RG resource types, enrichments, and telemetry hygiene."""
    compute_apps = arm_data.get("compute_apps") or []
    container_apps = [a for a in compute_apps if a.get("type") == "microsoft.app/containerapps"]
    web_sites = [a for a in compute_apps if a.get("type") == "microsoft.web/sites"]
    function_apps = [a for a in web_sites if a.get("is_function_app")]
    pg_stores = [d for d in (arm_data.get("data_stores") or []) if d.get("store_type") == "postgresql_flexible"]
    kv_list = arm_data.get("key_vaults") or []
    nsg_list = arm_data.get("nsgs") or []
    ai_conns = arm_data.get("ai_connections") or []
    apim_gws = getattr(summary.apim_and_acr_posture, "apim_gateways", []) or []
    sec_ops = getattr(summary, "security_ops_posture", None)
    cost_mgmt = getattr(sec_ops, "cost_management", {}) if sec_ops else {}
    repo_scan = getattr(sec_ops, "repo_scan", {}) if sec_ops else {}

    tel_by_collector: dict[str, list[dict[str, Any]]] = {}
    for t in telemetry:
        tel_by_collector.setdefault(str(t.get("collector") or ""), []).append(t)

    ml_model_workloads = [w for w in summary.workloads if w.workload_kind == "ML_MODEL"]
    ml_model_assets = [a for a in assets if a.asset_type == "model"]
    r15_counts = [
        sum(1 for f in w.findings if f.rule_id == "R15-AML-NO-DRIFT-MONITOR")
        for w in summary.workloads
    ]

    expected_new_arm_types = (
        "microsoft.purview/accounts",
        "microsoft.botservice/botservices",
        "microsoft.logic/workflows",
        "microsoft.databricks/workspaces",
        "microsoft.synapse/workspaces",
        "microsoft.containerinstance/containergroups",
    )
    missing_new_types = [t for t in expected_new_arm_types if t not in DISCOVERED_ARM_RESOURCE_TYPES]

    gh_env_set = bool(os.getenv("CONNECTOR_GITHUB_REPOS", "").strip())
    gh_token_set = bool(os.getenv("GITHUB_TOKEN", "").strip())
    gh_scanned = list(repo_scan.get("github_repos_scanned") or [])
    out_of_scope = list(getattr(capabilities, "out_of_scope_above_reader", []) or [])
    oos_surfaces = " | ".join(str(x.get("surface") or "") for x in out_of_scope).lower()

    checks: list[dict[str, Any]] = [
        {
            "check": "rbac_reader_only",
            "expected": "is_least_privilege_reader=True and data_actions=[]",
            "actual": f"reader={identity.is_least_privilege_reader}, data_actions={len(identity.data_actions)}",
            "passed": bool(identity.is_least_privilege_reader) and len(identity.data_actions) == 0,
            "samples": [r.get("role_name") for r in (identity.assigned_roles or [])],
        },
        {
            "check": "cognitive_services_accounts",
            "expected": ">= 1",
            "actual": len(arm_data.get("ai_accounts") or []),
            "passed": len(arm_data.get("ai_accounts") or []) >= 1,
            "samples": [a.get("name") for a in (arm_data.get("ai_accounts") or [])[:5]],
        },
        {
            "check": "foundry_projects",
            "expected": ">= 1",
            "actual": len(arm_data.get("foundry_projects") or []),
            "passed": len(arm_data.get("foundry_projects") or []) >= 1,
            "samples": [p.get("name") for p in (arm_data.get("foundry_projects") or [])[:5]],
        },
        {
            "check": "aml_workspaces",
            "expected": ">= 1",
            "actual": len(arm_data.get("ml_workspaces") or []),
            "passed": len(arm_data.get("ml_workspaces") or []) >= 1,
            "samples": [w.get("name") for w in (arm_data.get("ml_workspaces") or [])[:5]],
        },
        {
            "check": "container_apps",
            "expected": ">= 1",
            "actual": len(container_apps),
            "passed": len(container_apps) >= 1,
            "samples": [a.get("name") for a in container_apps[:8]],
        },
        {
            "check": "web_and_function_apps",
            "expected": ">= 1 web site and >= 1 function app",
            "actual": f"web_sites={len(web_sites)}, function_apps={len(function_apps)}",
            "passed": len(web_sites) >= 1 and len(function_apps) >= 1,
            "samples": [
                {
                    "name": a.get("name"),
                    "runtime_stack": a.get("runtime_stack"),
                    "function_names": a.get("function_names"),
                    "appsettings_blocked_for_reader": a.get("appsettings_blocked_for_reader"),
                }
                for a in web_sites[:5]
            ],
        },
        {
            "check": "apim_gateways",
            "expected": ">= 1",
            "actual": len(arm_data.get("apim_gateways") or []),
            "passed": len(arm_data.get("apim_gateways") or []) >= 1,
            "samples": [g.get("name") for g in (arm_data.get("apim_gateways") or [])[:5]],
        },
        {
            "check": "container_registries",
            "expected": ">= 1",
            "actual": len(arm_data.get("container_registries") or []),
            "passed": len(arm_data.get("container_registries") or []) >= 1,
            "samples": [r.get("name") for r in (arm_data.get("container_registries") or [])[:5]],
        },
        {
            "check": "search_services",
            "expected": ">= 1",
            "actual": len(arm_data.get("search_services") or []),
            "passed": len(arm_data.get("search_services") or []) >= 1,
            "samples": [s.get("name") for s in (arm_data.get("search_services") or [])[:5]],
        },
        {
            "check": "log_analytics_workspaces",
            "expected": ">= 1",
            "actual": len(arm_data.get("workspaces") or []),
            "passed": len(arm_data.get("workspaces") or []) >= 1,
            "samples": [w.get("name") for w in (arm_data.get("workspaces") or [])[:5]],
        },
        {
            "check": "app_insights_components",
            "expected": ">= 1",
            "actual": len(arm_data.get("app_insights_components") or []),
            "passed": len(arm_data.get("app_insights_components") or []) >= 1,
            "samples": [c.get("name") for c in (arm_data.get("app_insights_components") or [])[:5]],
        },
        {
            "check": "vnets_nsgs_pe_dns_flowlogs",
            "expected": ">= 1 each for vnets, nsgs, private_endpoints, private_dns_zones, flow_logs",
            "actual": (
                f"vnets={len(arm_data.get('vnets') or [])}, "
                f"nsgs={len(nsg_list)}, "
                f"pe={len(arm_data.get('private_endpoints') or [])}, "
                f"dns={len(arm_data.get('private_dns_zones') or [])}, "
                f"flow_logs={len(arm_data.get('flow_logs') or [])}"
            ),
            "passed": (
                len(arm_data.get("vnets") or []) >= 1
                and len(nsg_list) >= 1
                and len(arm_data.get("private_endpoints") or []) >= 1
                and len(arm_data.get("private_dns_zones") or []) >= 1
                and len(arm_data.get("flow_logs") or []) >= 1
                and all("allows_internet_outbound_443" in n for n in nsg_list)
            ),
            "samples": [n.get("name") for n in nsg_list[:5]],
        },
        {
            "check": "storage_accounts",
            "expected": ">= 1",
            "actual": len(arm_data.get("storage_accounts") or []),
            "passed": len(arm_data.get("storage_accounts") or []) >= 1,
            "samples": [s.get("name") for s in (arm_data.get("storage_accounts") or [])[:5]],
        },
        {
            "check": "key_vaults_and_diagnostics",
            "expected": ">= 1 key vault with diagnostic_settings_enabled=True",
            "actual": f"count={len(kv_list)}, diag_on={sum(1 for kv in kv_list if kv.get('diagnostic_settings_enabled'))}",
            "passed": len(kv_list) >= 1 and any(kv.get("diagnostic_settings_enabled") for kv in kv_list),
            "samples": [
                {"name": kv.get("name"), "diagnostic_settings_enabled": kv.get("diagnostic_settings_enabled")}
                for kv in kv_list[:5]
            ],
        },
        {
            "check": "postgresql_data_stores",
            "expected": ">= 1 postgresql_flexible",
            "actual": len(pg_stores),
            "passed": len(pg_stores) >= 1,
            "samples": [d.get("name") for d in pg_stores[:5]],
        },
        {
            "check": "ai_connections_metadata_only",
            "expected": ">= 1 connection (metadata only, zero secret values)",
            "actual": len(ai_conns),
            "passed": len(ai_conns) >= 1,
            "samples": [
                {
                    "name": c.get("name"),
                    "parent_name": c.get("parent_name"),
                    "category": c.get("category"),
                    "auth_type": c.get("auth_type"),
                }
                for c in ai_conns[:8]
            ],
        },
        {
            "check": "defender_pricings_and_ai_plan",
            "expected": ">= 1 pricing plan with Defender for AI plan discovered",
            "actual": (
                f"plans={len(arm_data.get('defender_pricings') or [])}, "
                f"ai_plan={summary.policy_compliance.defender_ai_plan}"
            ),
            "passed": (
                len(arm_data.get("defender_pricings") or []) >= 1
                and str(summary.policy_compliance.defender_ai_plan).lower() not in ("", "unknown", "notfound")
            ),
            "samples": [
                {"name": p.get("name"), "tier": p.get("pricing_tier")}
                for p in (arm_data.get("defender_pricings") or [])
                if str(p.get("pricing_tier") or "").lower() == "standard"
            ][:8],
        },
        {
            "check": "event_grid_topics",
            "expected": ">= 1 Event Grid system/custom topic discovered",
            "actual": len(arm_data.get("event_grid_topics") or []),
            "passed": len(arm_data.get("event_grid_topics") or []) >= 1,
            "samples": [t.get("name") for t in (arm_data.get("event_grid_topics") or [])[:5]],
        },
        {
            "check": "cost_management_ai_spend",
            "expected": "status in (collected, empty, rbac_required, unsupported_offer, degraded[429 -> metric fallback])",
            "actual": (
                f"status={(arm_data.get('cost_management') or {}).get('status')}, "
                f"ai_30d={(arm_data.get('cost_management') or {}).get('total_ai_spend_30d')}, "
                f"rows={len((arm_data.get('cost_management') or {}).get('by_service') or [])}, "
                f"metric_fallback={(arm_data.get('cost_management') or {}).get('fallback_estimated_ai_spend')}"
            ),
            "passed": (arm_data.get("cost_management") or {}).get("status")
            in ("collected", "empty", "rbac_required", "unsupported_offer", "degraded"),
            "samples": ((arm_data.get("cost_management") or {}).get("by_service") or [])[:5],
        },
        {
            "check": "aml_diagnostics_and_repo_scan",
            "expected": "AML workspace diagnostics enabled and repo AI SDK scan completed",
            "actual": (
                f"aml_diag={summary.aml_posture.workspaces_with_diagnostics_count}/{summary.aml_posture.workspaces_count}, "
                f"repo_sdks={len((summary.security_ops_posture.repo_scan or {}).get('ai_sdks_detected') or [])}"
            ),
            "passed": (
                summary.aml_posture.workspaces_with_diagnostics_count >= 1
                and (summary.security_ops_posture.repo_scan or {}).get("status") == "scanned"
            ),
            "samples": ((summary.security_ops_posture.repo_scan or {}).get("ai_sdks_detected") or [])[:8],
        },
        {
            "check": "telemetry_error_isolation",
            "expected": "0 collector_errors and 0 error-status telemetry entries",
            "actual": (
                f"collector_errors={len(arm_data.get('collector_errors') or [])}, "
                f"telemetry_errors={sum(1 for t in telemetry if t.get('status') == 'error')}"
            ),
            "passed": (
                len(arm_data.get("collector_errors") or []) == 0
                and sum(1 for t in telemetry if t.get("status") == "error") == 0
            ),
            "samples": [t for t in telemetry if t.get("status") != "ok"][:10],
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
            "samples": [a.name for a in assets[:8]],
        },
        {
            "check": "apim_policies_and_controls",
            "expected": "apim_policies telemetry ran & gateways expose global_policy/ai_gateway_controls/per-API policy",
            "actual": (
                f"telemetry={[t.get('status') for t in tel_by_collector.get('apim_policies', [])]}, "
                f"gateways={len(apim_gws)}, apis_with_policy_key={sum(1 for g in apim_gws for a in g.get('apis', []) if 'policy' in a)}"
            ),
            "passed": (
                any(t.get("status") in ("ok", "empty") for t in tel_by_collector.get("apim_policies", []))
                and len(apim_gws) >= 1
                and all(
                    isinstance(g.get("global_policy"), dict)
                    and isinstance(g.get("ai_gateway_controls"), dict)
                    and isinstance(g.get("unprotected_ai_apis"), list)
                    and all("policy" in a for a in g.get("apis", []))
                    for g in apim_gws
                )
            ),
            "samples": [
                {
                    "name": g.get("name"),
                    "ai_gateway_controls": g.get("ai_gateway_controls"),
                    "unprotected_ai_apis": g.get("unprotected_ai_apis"),
                }
                for g in apim_gws[:3]
            ],
        },
        {
            "check": "cost_management_per_asset",
            "expected": "cost_management ran cleanly with by_resource/by_asset or fallback schema",
            "actual": (
                f"status={cost_mgmt.get('status')}, by_service={len(cost_mgmt.get('by_service') or [])}, "
                f"by_asset={len(summary.cost_by_asset or [])}, total_actual_cost_30d={summary.total_actual_cost_30d}"
            ),
            "passed": (
                bool(tel_by_collector.get("cost_management"))
                and all(t.get("status") != "error" for t in tel_by_collector.get("cost_management", []))
                and cost_mgmt.get("status") in ("collected", "degraded", "empty", "unsupported_offer", "rbac_required", "disabled", "skipped")
                and isinstance(summary.cost_by_asset, list)
            ),
            "samples": (summary.cost_by_asset or [])[:5],
        },
        {
            "check": "defender_and_sentinel_join",
            "expected": "defender_alerts / SecurityAlert / SecurityIncident ran cleanly and joined onto assets",
            "actual": (
                f"arm_alerts={len(arm_data.get('defender_alerts') or [])}, "
                f"sec_ops_alerts={getattr(sec_ops, 'defender_alerts_count', 0)}, "
                f"sentinel_incidents={getattr(sec_ops, 'sentinel_incidents_count', 0)}"
            ),
            "passed": (
                all(
                    bool(tel_by_collector.get(cname))
                    and all(t.get("status") != "error" for t in tel_by_collector.get(cname, []))
                    for cname in ("defender_alerts", "defender_security_alerts_kql", "sentinel_incidents_kql")
                )
                and sec_ops is not None
                and all(isinstance(a.security_alerts, list) and isinstance(a.sentinel_incidents, list) for a in assets)
            ),
            "samples": [
                t
                for cname in ("defender_alerts", "defender_security_alerts_kql", "sentinel_incidents_kql")
                for t in tel_by_collector.get(cname, [])
            ],
        },
        {
            "check": "aml_model_first_class_promotion",
            "expected": "ML_MODEL workload + asset_type='model' (aispm-risk-classifier) and R15 max once per workload",
            "actual": (
                f"ml_models={len(ml_model_workloads)}, model_assets={len(ml_model_assets)}, "
                f"max_r15_per_workload={max(r15_counts or [0])}"
            ),
            "passed": (
                len(ml_model_workloads) >= 1
                and len(ml_model_assets) >= 1
                and max(r15_counts or [0]) <= 1
                and any("aispm-risk-classifier" in w.name for w in ml_model_workloads)
            ),
            "samples": [{"id": a.asset_id, "name": a.name, "asset_type": a.asset_type} for a in ml_model_assets[:5]],
        },
        {
            "check": "expanded_arm_types_and_zero_errors",
            "expected": "All 6 expanded ARM types registered & queried with 0 collector_errors",
            "actual": (
                f"missing_types={len(missing_new_types)}, collector_errors={len(arm_data.get('collector_errors') or [])}, "
                f"bot_tel={[t.get('status') for t in tel_by_collector.get('bot_service_channels', [])]}"
            ),
            "passed": (
                not missing_new_types
                and len(arm_data.get("collector_errors") or []) == 0
                and bool(tel_by_collector.get("bot_service_channels"))
                and hasattr(summary.data_and_secrets_posture, "purview_accounts")
                and hasattr(summary.data_and_secrets_posture, "databricks_workspaces")
                and hasattr(summary.data_and_secrets_posture, "synapse_workspaces")
                and hasattr(summary.apim_and_acr_posture, "bot_services")
                and hasattr(summary.apim_and_acr_posture, "logic_apps")
                and hasattr(summary.apim_and_acr_posture, "container_instances")
            ),
            "samples": list(expected_new_arm_types),
        },
        {
            "check": "repo_scanner_populated",
            "expected": "repo_scanner telemetry ok, bicep_files_count > 0, github_repos_scanned >= 1 when authenticated",
            "actual": (
                f"status={repo_scan.get('status')}, bicep={repo_scan.get('bicep_files_count', 0)}, "
                f"tf={repo_scan.get('terraform_files_count', 0)}, "
                f"gh_repos={len(gh_scanned)}"
                + (" (GITHUB_TOKEN unset; private repo skipped cleanly)" if (gh_env_set and not gh_token_set and not gh_scanned) else "")
                + f", ado_repos={len(repo_scan.get('ado_repos_scanned') or [])}"
            ),
            "passed": (
                any(t.get("status") == "ok" for t in tel_by_collector.get("repo_scanner", []))
                and repo_scan.get("status") == "scanned"
                and int(repo_scan.get("bicep_files_count") or 0) > 0
                and (not (gh_env_set and gh_token_set) or len(gh_scanned) >= 1)
            ),
            "samples": [
                {
                    "repo": r.get("repo"),
                    "files_scanned": r.get("files_scanned"),
                    "ai_sdks": r.get("ai_sdks"),
                    "bicep_resources": len(r.get("bicep_resources") or []),
                    "terraform_resources": len(r.get("terraform_resources") or []),
                }
                for r in gh_scanned[:3]
            ]
            or [
                {
                    "local_bicep_files": repo_scan.get("bicep_files_count", 0),
                    "local_ai_sdks": repo_scan.get("ai_sdks_detected", []),
                    "github_repos_configured": gh_env_set,
                    "github_token_present": gh_token_set,
                }
            ],
        },
        {
            "check": "capabilities_out_of_scope_boundaries",
            "expected": "out_of_scope_above_reader documents Copilot Studio/Power Platform & Purview DSPM boundaries",
            "actual": f"count={len(out_of_scope)}",
            "passed": (
                len(out_of_scope) >= 4
                and "copilot studio" in oos_surfaces
                and "purview" in oos_surfaces
            ),
            "samples": out_of_scope,
        },
    ]

    all_passed = all(bool(c["passed"]) for c in checks)
    return all_passed, checks


def _write_sanitized_jsonl(path: Path, events: list[dict[str, Any]]) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    redactions = 0
    with path.open("w", encoding="utf-8") as fh:
        for ev in events:
            clean_ev, count = sanitize_evidence_payload(ev)
            redactions += count
            fh.write(json.dumps(clean_ev, default=str) + "\n")
    return redactions


def run_verification(
    *,
    run_canary: bool = False,
    canary_wait_seconds: float = 5.0,
    env_file: str | None = None,
    output_json: Path | None = None,
    output_jsonl: Path | None = None,
    extended: set[str] | None = None,
) -> tuple[bool, dict[str, Any]]:
    if env_file:
        os.environ["AISPM_ENV_FILE"] = env_file
    load_env(Path(env_file) if env_file else None)

    run_start = time.perf_counter()
    started_at = _utc_now_iso()
    stamp = _utc_stamp()
    latest_json_path = output_json or (ROOT_DIR / "logs" / "azure_realtime_verification_latest.json")
    jsonl_path = output_jsonl or (ROOT_DIR / "logs" / f"azure_realtime_verification_{stamp}.jsonl")

    cfg = ConnectorConfig.from_env()
    jsonl_events: list[dict[str, Any]] = [
        {
            "event_type": "run_started",
            "timestamp": started_at,
            "resource_group": cfg.resource_group,
            "location": cfg.location,
            "canary_enabled": run_canary,
        }
    ]

    # 0. Optional live canary probes
    canary_results: list[dict[str, Any]] = []
    t0 = time.perf_counter()
    if run_canary:
        print("[0/5] Sending live canary probes...", flush=True)
        canary_results = _send_canary_probes()
        for res in canary_results:
            jsonl_events.append({"event_type": "canary_call", "timestamp": _utc_now_iso(), "data": res})
        if canary_wait_seconds > 0:
            time.sleep(canary_wait_seconds)
    canary_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    # 1. Verify Reader-only SP RBAC
    print("[1/5] Verifying Reader-only Service Principal RBAC...", flush=True)
    t0 = time.perf_counter()
    identity = verify_reader_only_access(cfg)
    identity_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    jsonl_events.append(
        {
            "event_type": "identity_verified",
            "timestamp": _utc_now_iso(),
            "duration_ms": identity_ms,
            "data": identity.model_dump(),
        }
    )

    collector_telemetry: list[dict[str, Any]] = []

    # 2. Stage 1: Control plane & RBAC
    print("[2/5] Running Stage 1 (discover_control_plane)...", flush=True)
    t0 = time.perf_counter()
    arm_data = discover_control_plane(cfg)
    stage1_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    collector_telemetry.extend(arm_data.get("collector_telemetry") or [])
    arm_counts = {
        k: (len(v) if isinstance(v, (list, dict)) else v)
        for k, v in arm_data.items()
        if k not in ("collector_telemetry", "collector_errors")
    }
    jsonl_events.append(
        {
            "event_type": "stage1_control_plane",
            "timestamp": _utc_now_iso(),
            "duration_ms": stage1_ms,
            "counts": arm_counts,
        }
    )

    ws_ids = [w["customer_id"] for w in arm_data.get("workspaces", []) if w.get("customer_id")]
    aoai_hosts = [
        str(acct.get("endpoint") or "").replace("https://", "").rstrip("/")
        for acct in arm_data.get("ai_accounts", [])
        if acct.get("endpoint")
    ]

    # 3. Stage 2: Application logs & OTel GenAI spans
    print("[3/5] Running Stage 2 (mine_application_logs)...", flush=True)
    t0 = time.perf_counter()
    app_logs = mine_application_logs(cfg, ws_ids, telemetry_out=collector_telemetry)
    apply_cost_metric_fallback(arm_data, app_logs)
    stage2_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    stage2_counts = {
        "aoai_diag_summary": len(app_logs.get("aoai_diag_summary") or []),
        "aoai_metrics": app_logs.get("aoai_metrics") or {},
        "traces_workloads": len(app_logs.get("traces_by_workload") or {}),
        "traces_total": sum(len(v) for v in (app_logs.get("traces_by_workload") or {}).values()),
        "shadow_http_workloads": len(app_logs.get("shadow_http_hits") or {}),
        "console_ai_workloads": len(app_logs.get("console_ai_hits") or {}),
        "activity_resources": len(app_logs.get("activity_by_resource") or {}),
    }
    jsonl_events.append(
        {
            "event_type": "stage2_app_logs",
            "timestamp": _utc_now_iso(),
            "duration_ms": stage2_ms,
            "counts": stage2_counts,
        }
    )

    # 4. Stage 3: Network flows & TLS SNI egress
    print("[4/5] Running Stage 3 (mine_network_flows)...", flush=True)
    t0 = time.perf_counter()
    net_flows = mine_network_flows(cfg, ws_ids, aoai_hosts, telemetry_out=collector_telemetry)
    stage3_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    stage3_counts = {
        "resolved_ai_edge_ips": len(net_flows.get("resolved_ai_edge_ips") or {}),
        "nta_flows": len(net_flows.get("nta_flows") or []),
        "egress_workloads": len(net_flows.get("egress_by_workload") or {}),
        "egress_records_total": sum(len(v) for v in (net_flows.get("egress_by_workload") or {}).values()),
        "firewall_signals": len(net_flows.get("firewall_signals") or []),
        "dns_signals": len(net_flows.get("dns_signals") or []),
    }
    jsonl_events.append(
        {
            "event_type": "stage3_network_flows",
            "timestamp": _utc_now_iso(),
            "duration_ms": stage3_ms,
            "counts": stage3_counts,
        }
    )

    for tel in collector_telemetry:
        jsonl_events.append({"event_type": "collector_telemetry", "timestamp": _utc_now_iso(), "data": tel})

    # 5. Correlation, Posture Summary, Normalization & AI Passports
    print("[5/5] Correlating, scoring, normalizing, and exporting logs...", flush=True)
    t0 = time.perf_counter()
    correlated = correlate_ai_inventory(arm_data, app_logs, net_flows)
    corr_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    t0 = time.perf_counter()
    repo_t0 = time.perf_counter()
    repo_scan_data = scan_repository_ai_inventory()
    collector_telemetry.append(
        {
            "stage": "repo_scan",
            "collector": "repo_scanner",
            "api_or_table": "local+github+ado",
            "api_version": "v1",
            "status": "ok" if repo_scan_data.get("status") == "scanned" else "empty",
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
    jsonl_events.append({"event_type": "collector_telemetry", "timestamp": _utc_now_iso(), "data": collector_telemetry[-1]})
    db_url = os.getenv("CONNECTOR_DATABASE_URL", "").strip() or os.getenv("DATABASE_URL", "").strip()
    is_pg = db_url.startswith(("postgres://", "postgresql://"))
    if is_pg:
        eg_events = []
    else:
        try:
            eg_events = EventGridEventStore().list_recent(limit=50)
        except Exception:
            eg_events = []
    summary = build_posture_summary(
        cfg,
        identity,
        correlated,
        arm_data=arm_data,
        app_logs=app_logs,
        net_flows=net_flows,
        telemetry_out=collector_telemetry,
        repo_scan=repo_scan_data,
        eventgrid_events=eg_events,
    )
    posture_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    t0 = time.perf_counter()
    assets = normalize_posture(summary, arm_data=arm_data)
    passports = build_passports(summary, assets)
    capabilities = build_capabilities_report(
        summary,
        arm_data=arm_data,
        storage_backend="postgresql" if is_pg else "sqlite",
    )
    norm_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    jsonl_events.append(
        {
            "event_type": "correlation_and_normalization",
            "timestamp": _utc_now_iso(),
            "correlation_ms": corr_ms,
            "posture_ms": posture_ms,
            "normalization_ms": norm_ms,
            "counts": {
                "correlated_workloads": len(correlated),
                "scored_workloads": len(summary.workloads),
                "common_assets": len(assets),
                "ai_passports": len(passports),
            },
        }
    )

    # 6. Coverage Verification
    all_passed, checks = _evaluate_coverage(
        identity,
        arm_data,
        summary,
        assets,
        passports,
        collector_telemetry,
        capabilities=capabilities,
    )
    # Coverage-lab groups (infra/deploy_coverage.sh): field-level checks on resources only that lab deploys.
    ext_checks = extended_coverage_checks(arm_data, extended or set())
    if ext_checks:
        checks = [*checks, *ext_checks]
        all_passed = all_passed and all(bool(c["passed"]) for c in ext_checks)
    for chk in checks:
        jsonl_events.append({"event_type": "coverage_check", "timestamp": _utc_now_iso(), "data": chk})

    sample_assets = [a.model_dump() for a in assets[:6]]
    ml_model_samples = [a.model_dump() for a in assets if a.asset_type == "model"][:3]
    sample_passports = [p.model_dump() for p in passports[:6]]
    for sa in sample_assets:
        jsonl_events.append({"event_type": "common_asset_sample", "timestamp": _utc_now_iso(), "data": sa})

    total_ms = round((time.perf_counter() - run_start) * 1000.0, 2)

    raw_report: dict[str, Any] = {
        "generated_at": _utc_now_iso(),
        "total_duration_ms": total_ms,
        "canary_enabled": run_canary,
        "canary_results": canary_results,
        "stage_timings_ms": {
            "canary": canary_ms,
            "identity": identity_ms,
            "stage1_control_plane": stage1_ms,
            "stage2_app_logs": stage2_ms,
            "stage3_network_flows": stage3_ms,
            "correlation": corr_ms,
            "posture_summary": posture_ms,
            "normalization": norm_ms,
        },
        "identity": identity.model_dump(),
        "raw_arm_counts": arm_counts,
        "stage2_app_log_counts": stage2_counts,
        "stage3_network_flow_counts": stage3_counts,
        "collector_telemetry": collector_telemetry,
        "collector_errors": arm_data.get("collector_errors") or [],
        "optional_collectors": optional_collector_statuses(arm_data),
        "coverage_verification": {
            "all_passed": all_passed,
            "passed_count": sum(1 for c in checks if c["passed"]),
            "total_checks": len(checks),
            "checks": checks,
        },
        "posture_summary_kpis": {
            "org_risk_score": summary.org_risk_score,
            "total_workloads": summary.total_workloads,
            "native_count": summary.native_count,
            "shadow_count": summary.shadow_count,
            "agent_count": summary.agent_count,
            "multi_agent_count": summary.multi_agent_count,
            "safe_count": summary.safe_count,
            "risky_count": summary.risky_count,
            "total_tokens_24h": summary.total_tokens_24h,
            "external_egress_bytes_24h": summary.external_egress_bytes_24h,
        },
        "data_and_secrets_posture": summary.data_and_secrets_posture.model_dump(),
        "apim_and_acr_posture": summary.apim_and_acr_posture.model_dump(),
        "runtime_network_posture": summary.runtime_network_posture.model_dump(),
        "foundry_posture": summary.foundry_posture.model_dump(),
        "aml_posture": summary.aml_posture.model_dump(),
        "cognitive_services_posture": summary.cognitive_services_posture.model_dump(),
        "security_ops_posture": summary.security_ops_posture.model_dump(),
        "cost_by_asset": list(summary.cost_by_asset or []),
        "total_actual_cost_30d": summary.total_actual_cost_30d,
        "out_of_scope_above_reader": list(capabilities.out_of_scope_above_reader or []),
        "policy_compliance": summary.policy_compliance.model_dump(),
        "normalization_summary": {
            "common_assets_count": len(assets),
            "ai_passports_count": len(passports),
            "assets_with_knowledge_sources": sum(1 for a in assets if a.knowledge_sources),
            "assets_with_mcp_servers": sum(1 for a in assets if a.mcp_servers),
            "ml_model_assets_count": sum(1 for a in assets if a.asset_type == "model"),
            "sample_common_assets": sample_assets,
            "sample_ml_model_assets": ml_model_samples,
            "sample_ai_passports": sample_passports,
        },
        "audit_files": {
            "latest_json": _display_path(latest_json_path),
            "jsonl": _display_path(jsonl_path),
        },
    }

    sanitized_report, json_redactions = sanitize_evidence_payload(raw_report)
    jsonl_events.append(
        {
            "event_type": "run_completed",
            "timestamp": _utc_now_iso(),
            "all_passed": all_passed,
            "total_duration_ms": total_ms,
            "json_redactions": json_redactions,
        }
    )
    jsonl_redactions = _write_sanitized_jsonl(jsonl_path, jsonl_events)
    sanitized_report["redaction_stats"] = {
        "json_redactions": json_redactions,
        "jsonl_redactions": jsonl_redactions,
    }

    latest_json_path.parent.mkdir(parents=True, exist_ok=True)
    latest_json_path.write_text(json.dumps(sanitized_report, indent=2, default=str), encoding="utf-8")
    return all_passed, sanitized_report


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run live Reader-only Azure 3-stage verification and emit redacted audit logs."
    )
    parser.add_argument(
        "--canary",
        action="store_true",
        help="Send live benign canary requests to Function App, Foundry Agent, and HR Chat before scanning.",
    )
    parser.add_argument(
        "--canary-wait",
        type=float,
        default=5.0,
        help="Seconds to pause after canary calls before querying Log Analytics (default: 5.0).",
    )
    parser.add_argument("--env-file", help="Optional path to .env file.")
    parser.add_argument("--output-json", help="Override path for latest JSON summary.")
    parser.add_argument("--output-jsonl", help="Override path for timestamped JSONL audit stream.")
    parser.add_argument(
        "--extended",
        default="",
        help=f"Comma list of coverage-lab groups to check too: {', '.join(EXTENDED_GROUPS)} (or 'all').",
    )
    return parser


def main() -> int:
    parser = _build_arg_parser()
    args = parser.parse_args()
    groups = {g.strip() for g in str(args.extended).split(",") if g.strip()}
    if "all" in groups:
        groups = set(EXTENDED_GROUPS)
    if unknown := groups - set(EXTENDED_GROUPS):
        parser.error(f"unknown --extended group(s): {', '.join(sorted(unknown))}")
    all_passed, report = run_verification(
        run_canary=bool(args.canary),
        canary_wait_seconds=float(args.canary_wait),
        env_file=args.env_file,
        output_json=Path(args.output_json) if args.output_json else None,
        output_jsonl=Path(args.output_jsonl) if args.output_jsonl else None,
        extended=groups,
    )

    kpis = report["posture_summary_kpis"]
    cov = report["coverage_verification"]
    print(
        f"Azure Real-Time Verification: {cov['passed_count']}/{cov['total_checks']} checks passed | "
        f"workloads={kpis['total_workloads']} (native={kpis['native_count']}, shadow={kpis['shadow_count']}, "
        f"agents={kpis['agent_count']}, risky={kpis['risky_count']}) | "
        f"duration={report['total_duration_ms']}ms"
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
