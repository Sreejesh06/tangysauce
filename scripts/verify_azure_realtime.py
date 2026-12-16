#!/usr/bin/env python3
"""Live Azure verification harness (read-only).

Runs the production pipeline exactly as the API does - `AzureProviderAdapter`
(identity -> Stage 1/2/3 -> correlate -> score) -> normalize -> passports - with
the Reader-only service principal from `.env`, then asserts coverage of the lab's
expected resource types, enrichments, and telemetry hygiene.

Writes a redacted JSON summary and JSONL audit stream under `logs/`.
Exit code 0 only when every check passes.

    python scripts/verify_azure_realtime.py [--env-file PATH] [--extended base,network,firewall]

`--extended` adds field-level checks for the resources `infra/coverage.bicep` deploys,
one group per deploy phase; each check compares parsed fields with what Bicep set.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
CONNECTOR_DIR = ROOT_DIR / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

from config import ConnectorConfig, load_env  # noqa: E402
from normalizer import build_passports  # noqa: E402
from provider_contract import AzureProviderAdapter  # noqa: E402
from redactor import sanitize_evidence_payload  # noqa: E402

# Statuses that mean "the collector worked, or was correctly not applicable".
COST_OK_STATUSES = ("collected", "empty", "rbac_required", "unsupported_offer", "degraded")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _repo_scan() -> dict[str, Any]:
    try:
        from collectors.repo_scanner import scan_repository_ai_inventory
    except ImportError:
        return {"status": "not_available"}
    try:
        return scan_repository_ai_inventory(ROOT_DIR)
    except Exception as exc:  # the scan is advisory; never fail the run on it
        return {"status": "error", "error": str(exc)[:200]}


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


def evaluate_coverage(
    identity: Any,
    arm: dict[str, Any],
    summary: Any,
    assets: list[Any],
    passports: list[Any],
    repo_scan: dict[str, Any],
) -> list[dict[str, Any]]:
    """The 22 lab coverage checks (plus optional_collectors when an opt-in flag is set)."""
    n = lambda key: len(arm.get(key) or [])  # noqa: E731
    names = lambda key, k=5: [x.get("name") for x in (arm.get(key) or [])[:k]]  # noqa: E731
    apps = arm.get("compute_apps") or []
    container_apps = [a for a in apps if a.get("type") == "microsoft.app/containerapps"]
    web_sites = [a for a in apps if a.get("type") == "microsoft.web/sites"]
    function_apps = [a for a in web_sites if a.get("is_function_app")]
    nsgs = arm.get("nsgs") or []
    kvs = arm.get("key_vaults") or []
    pg = [d for d in arm.get("data_stores") or [] if d.get("store_type") == "postgresql_flexible"]
    conns = arm.get("ai_connections") or []
    pricings = arm.get("defender_pricings") or []
    ai_plan = next((p.get("pricing_tier") for p in pricings if str(p.get("name") or "").lower() == "ai"), "NotFound")
    cost = arm.get("cost_management") or {}
    mlw = arm.get("ml_workspaces") or []
    telemetry = arm.get("collector_telemetry") or []
    tel_errors = [t for t in telemetry if t.get("status") == "error"]
    secret_like = [c for c in conns if any(k in c for k in ("credentials", "key", "secret", "password"))]

    checks = [
        _check("rbac_reader_only", "Reader role, DataActions == []",
               f"reader={identity.is_least_privilege_reader}, data_actions={len(identity.data_actions)}",
               identity.is_least_privilege_reader and not identity.data_actions,
               [r.get("role_name") for r in identity.assigned_roles or []]),
        _check("cognitive_services_accounts", ">= 1", n("ai_accounts"), n("ai_accounts") >= 1, names("ai_accounts")),
        _check("foundry_projects", ">= 1", n("foundry_projects"), n("foundry_projects") >= 1, names("foundry_projects")),
        _check("aml_workspaces", ">= 1", len(mlw), len(mlw) >= 1, names("ml_workspaces")),
        _check("container_apps", ">= 1", len(container_apps), len(container_apps) >= 1, [a["name"] for a in container_apps[:8]]),
        _check("web_and_function_apps", ">= 1 web site and >= 1 function app",
               f"web_sites={len(web_sites)}, function_apps={len(function_apps)}",
               web_sites and function_apps,
               [{"name": a["name"], "runtime_stack": a.get("runtime_stack"), "function_names": a.get("function_names")} for a in web_sites[:5]]),
        _check("apim_gateways", ">= 1", n("apim_gateways"), n("apim_gateways") >= 1, names("apim_gateways")),
        _check("container_registries", ">= 1", n("container_registries"), n("container_registries") >= 1, names("container_registries")),
        _check("search_services", ">= 1", n("search_services"), n("search_services") >= 1, names("search_services")),
        _check("log_analytics_workspaces", ">= 1 with customer_id",
               n("workspaces"), any(w.get("customer_id") for w in arm.get("workspaces") or []), names("workspaces")),
        _check("app_insights_components", ">= 1", n("app_insights_components"), n("app_insights_components") >= 1, names("app_insights_components")),
        _check("vnets_nsgs_pe_dns_flowlogs", ">= 1 each of vnets, nsgs, private_endpoints, private_dns_zones, flow_logs",
               f"vnets={n('vnets')}, nsgs={len(nsgs)}, pe={n('private_endpoints')}, dns={n('private_dns_zones')}, flow_logs={n('flow_logs')}",
               all(n(k) >= 1 for k in ("vnets", "nsgs", "private_endpoints", "private_dns_zones", "flow_logs"))
               and all("allows_internet_outbound_443" in x for x in nsgs),
               names("nsgs")),
        _check("storage_accounts", ">= 1", n("storage_accounts"), n("storage_accounts") >= 1, names("storage_accounts")),
        _check("key_vaults_and_diagnostics", ">= 1 key vault with diagnostic settings",
               f"count={len(kvs)}, diag_on={sum(1 for k in kvs if k.get('diagnostic_settings_enabled'))}",
               any(k.get("diagnostic_settings_enabled") for k in kvs), names("key_vaults")),
        _check("postgresql_data_stores", ">= 1 postgresql_flexible", len(pg), len(pg) >= 1, [d["name"] for d in pg]),
        _check("ai_connections_metadata_only", ">= 1 connection, no secret fields",
               f"connections={len(conns)}, secret_like_fields={len(secret_like)}",
               conns and not secret_like,
               [{"name": c.get("name"), "category": c.get("category"), "auth_type": c.get("auth_type")} for c in conns[:8]]),
        _check("defender_pricings_and_ai_plan", ">= 1 plan and the Defender for AI plan present",
               f"plans={len(pricings)}, ai_plan={ai_plan}",
               pricings and str(ai_plan).lower() not in ("", "notfound"),
               [p.get("name") for p in pricings if str(p.get("pricing_tier") or "").lower() == "standard"][:8]),
        _check("event_grid_topics", ">= 1", n("event_grid_topics"), n("event_grid_topics") >= 1, names("event_grid_topics")),
        _check("cost_management_ai_spend", f"status in {COST_OK_STATUSES}",
               f"status={cost.get('status')}, ai_30d={cost.get('total_ai_spend_30d')}, "
               f"metric_fallback={cost.get('fallback_estimated_ai_spend')}",
               cost.get("status") in COST_OK_STATUSES, (cost.get("by_service") or [])[:5]),
        _check("aml_diagnostics_and_repo_scan", "AML diagnostics on and repo AI SDK scan completed",
               f"aml_diag={sum(1 for w in mlw if w.get('diagnostic_settings_enabled'))}/{len(mlw)}, "
               f"repo_scan={repo_scan.get('status')}, sdks={len(repo_scan.get('ai_sdks_detected') or [])}",
               any(w.get("diagnostic_settings_enabled") for w in mlw) and repo_scan.get("status") == "scanned",
               (repo_scan.get("ai_sdks_detected") or [])[:8]),
        _check("telemetry_error_isolation", "0 collector_errors and 0 error-status telemetry rows",
               f"collector_errors={n('collector_errors')}, telemetry_errors={len(tel_errors)}, telemetry_rows={len(telemetry)}",
               n("collector_errors") == 0 and not tel_errors,
               [t for t in telemetry if t.get("status") not in ("ok", "empty")][:10]),
        _check("normalization_and_passports", "len(assets) == len(workloads) == len(passports) > 0, all redacted",
               f"workloads={len(summary.workloads)}, assets={len(assets)}, passports={len(passports)}",
               summary.workloads and len(assets) == len(summary.workloads) == len(passports)
               and all(a.redaction_applied for a in assets),
               [a.name for a in assets[:8]]),
    ]
    optional = optional_collector_statuses(arm)
    if any(o["enabled"] for o in optional.values()):
        # An opt-in collector passes when it either collected or reported a clean,
        # actionable status (role missing, nothing deployed); never a raw failure.
        checks.append(_check(
            "optional_collectors", f"each enabled collector status in {sorted(OPTIONAL_OK_STATUSES)}",
            ", ".join(f"{k}={v['status']}" for k, v in optional.items()),
            all(v["status"] in OPTIONAL_OK_STATUSES for v in optional.values() if v["enabled"]),
            {k: v["note"] for k, v in optional.items()}))
    return checks


def run_verification(
    env_file: str | None = None, out_dir: Path | None = None, extended: set[str] | None = None
) -> tuple[bool, dict[str, Any]]:
    if env_file:
        os.environ["AISPM_ENV_FILE"] = env_file
    load_env(Path(env_file) if env_file else None)
    out_dir = out_dir or ROOT_DIR / "logs"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    cfg = ConnectorConfig.from_env()
    adapter = AzureProviderAdapter()
    timings: dict[str, float] = {}

    def timed(label: str, fn: Any, *a: Any, **kw: Any) -> Any:
        print(f"[{label}]...", flush=True)
        t0 = time.perf_counter()
        try:
            return fn(*a, **kw)
        finally:
            timings[label] = round((time.perf_counter() - t0) * 1000.0, 1)

    run_t0 = time.perf_counter()
    identity = timed("identity", adapter.verify_identity, cfg)
    arm, logs, net = timed("collect", adapter.collect, cfg)
    workloads = timed("correlate", adapter.correlate, arm, logs, net)
    summary = timed("score", adapter.build_summary, cfg, identity, workloads, arm_data=arm)
    assets = timed("normalize", adapter.normalize, summary, arm_data=arm)
    passports = build_passports(summary, assets)
    repo_scan = timed("repo_scan", _repo_scan)
    checks = evaluate_coverage(identity, arm, summary, assets, passports, repo_scan)
    checks += extended_coverage_checks(arm, extended or set())
    all_passed = all(c["passed"] for c in checks)

    stage_ms: dict[str, float] = {}
    for t in arm.get("collector_telemetry") or []:
        stage_ms[t["stage"]] = round(stage_ms.get(t["stage"], 0.0) + float(t.get("duration_ms") or 0), 1)

    report: dict[str, Any] = {
        "generated_at": _utc_now(),
        "total_duration_ms": round((time.perf_counter() - run_t0) * 1000.0, 1),
        "pipeline_timings_ms": timings,
        "collector_time_by_stage_ms": stage_ms,
        "identity": identity.model_dump(),
        "arm_counts": {k: len(v) if isinstance(v, (list, dict)) else v for k, v in arm.items()
                       if k not in ("collector_telemetry", "collector_errors")},
        "collector_telemetry": arm.get("collector_telemetry") or [],
        "collector_errors": arm.get("collector_errors") or [],
        "coverage_verification": {
            "all_passed": all_passed,
            "passed_count": sum(1 for c in checks if c["passed"]),
            "total_checks": len(checks),
            "checks": checks,
        },
        "optional_collectors": optional_collector_statuses(arm),
        "posture_kpis": {
            "org_risk_score": summary.org_risk_score,
            "total_workloads": summary.total_workloads,
            "native_count": summary.native_count,
            "shadow_count": summary.shadow_count,
            "agent_count": summary.agent_count,
            "risky_count": summary.risky_count,
            "total_tokens_24h": summary.total_tokens_24h,
        },
        "sample_assets": [a.model_dump() for a in assets[:6]],
    }
    clean, redactions = sanitize_evidence_payload(report)
    clean["redaction_stats"] = {"json_redactions": redactions}
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "azure_realtime_verification_latest.json").write_text(json.dumps(clean, indent=2, default=str), encoding="utf-8")
    with (out_dir / f"azure_realtime_verification_{stamp}.jsonl").open("w", encoding="utf-8") as fh:
        for ev in [*(clean["collector_telemetry"]), *(clean["coverage_verification"]["checks"])]:
            fh.write(json.dumps(ev, default=str) + "\n")
    return all_passed, clean


def main() -> int:
    ap = argparse.ArgumentParser(description="Read-only live Azure verification of the AI-SPM connector.")
    ap.add_argument("--env-file", help="Path to the .env with the Reader service principal.")
    ap.add_argument("--out-dir", help="Directory for audit output (default: logs/).")
    ap.add_argument("--extended", default="",
                    help=f"Comma list of coverage-lab groups to check too: {', '.join(EXTENDED_GROUPS)} (or 'all').")
    args = ap.parse_args()
    groups = {g.strip() for g in args.extended.split(",") if g.strip()}
    if "all" in groups:
        groups = set(EXTENDED_GROUPS)
    if unknown := groups - set(EXTENDED_GROUPS):
        ap.error(f"unknown --extended group(s): {', '.join(sorted(unknown))}")
    ok, rep = run_verification(args.env_file, Path(args.out_dir) if args.out_dir else None, groups)
    cov, k = rep["coverage_verification"], rep["posture_kpis"]
    print(
        f"Azure Real-Time Verification: {cov['passed_count']}/{cov['total_checks']} checks passed | "
        f"workloads={k['total_workloads']} (native={k['native_count']}, shadow={k['shadow_count']}, "
        f"agents={k['agent_count']}, risky={k['risky_count']}) | duration={rep['total_duration_ms']}ms"
    )
    print(f"  timings: {rep['pipeline_timings_ms']}  collector time by stage: {rep['collector_time_by_stage_ms']}")
    for c in cov["checks"]:
        print(f"  [{'PASS' if c['passed'] else 'FAIL'}] {c['check']}: {c['actual']}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
