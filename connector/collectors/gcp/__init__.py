"""
GCP Multi-Surface Collector Package (`connector/collectors/gcp/__init__.py`).

Single entry point `discover_gcp(cfg) -> dict[str, Any]` orchestrating:
1. Keyless Entra->GCP Workload Identity Federation auth + negative IAM verification (`identity.py`)
2. Cloud Asset Inventory, Managed AI services, API Keys, Org Policies & SCC status (`asset_inventory.py`)
3. Cloud Audit Logs, Data Access audit checks, Cloud Trace OTel spans & stdout egress (`logs_miner.py`)
4. Vertex AI models, endpoints, pipelines/jobs & Agent Engine (`vertex.py`)
5. Discovery Engine / Gemini Enterprise engines, assistants, agents & data stores (`discovery_engine.py`)
6. Cloud Run v2, Cloud Functions v2 & Artifact Registry ML hints (`serverless.py`)
7. VPCs, firewalls, Cloud NAT, PSC, Flow Logs, DNS Policies & egress events (`network.py`)

Every collector runs with strict error isolation so partial permissions never crash a scan.
"""

from __future__ import annotations

from typing import Any, Callable

from collectors.gcp.artifact_analysis import collect_artifact_analysis
from collectors.gcp.asset_inventory import collect_asset_inventory
from collectors.gcp.classification import build_sa_ai_roles
from collectors.gcp.metrics_miner import collect_ai_metrics
from collectors.gcp.auth import (
    GcpRestError,
    build_gcp_credentials,
    cfg_get,
    extract_project_regions,
    get_gcp_access_token,
    parse_project_ids,
    record_collector_error,
    set_default_quota_project,
)
from collectors.gcp.billing import collect_gcp_billing
from collectors.gcp.discovery_engine import collect_discovery_engine
from collectors.gcp.identity import verify_gcp_reader_access
from collectors.gcp.logs_miner import collect_logs_and_traces
from collectors.gcp.network import collect_network_posture
from collectors.gcp.serverless import collect_serverless
from collectors.gcp.vertex import collect_vertex_ai

__all__ = [
    "GcpRestError",
    "build_gcp_credentials",
    "discover_gcp",
    "verify_gcp_reader_access",
]


def _run_isolated(
    collector_name: str,
    fn: Callable[[], dict[str, Any]],
    fallback: dict[str, Any],
    collector_errors: list[dict[str, str]],
) -> dict[str, Any]:
    try:
        result = fn()
        sub_errors = result.pop("collector_errors", [])
        if isinstance(sub_errors, list):
            collector_errors.extend(e for e in sub_errors if isinstance(e, dict))
        return result
    except Exception as exc:
        record_collector_error(collector_errors, collector_name, "collector", exc)
        return fallback


def discover_gcp(cfg: Any) -> dict[str, Any]:
    """Run all GCP collectors with strict error isolation and return the raw GCP inventory."""
    project_ids = parse_project_ids(cfg)
    org_id = str(cfg_get(cfg, "org_id", "") or "").strip()
    collector_errors: list[dict[str, str]] = []

    creds = None
    token = ""
    auth_warning = ""
    try:
        creds, auth_warning = build_gcp_credentials(cfg)
        set_default_quota_project(getattr(creds, "quota_project_id", "") or (project_ids[0] if project_ids else ""))
        token = get_gcp_access_token(creds)
    except Exception as exc:
        record_collector_error(collector_errors, "gcp.auth", str(cfg_get(cfg, "reader_sa", "") or "gcp"), exc)
        auth_info = verify_gcp_reader_access(cfg, creds=creds, token=None, warning=auth_warning)
        collector_errors.extend(auth_info.get("errors") or [])
        return {
            "cloud": "gcp",
            "project_ids": project_ids,
            "org_id": org_id,
            "auth": auth_info,
            "assets": [],
            "vertex": {
                "models": [],
                "endpoints": [],
                "deployments": [],
                "jobs_and_pipelines": [],
                "reasoning_engines": [],
            },
            "discovery_engine": {
                "engines": [],
                "assistants": [],
                "agents": [],
                "data_stores": [],
                "usage_audit_logging_enabled": False,
                "observability": [],
                "privacy_review_resources": [],
            },
            "metrics": {"status": "unavailable", "series": [], "by_workload": {}, "project_totals": {}},
            "iac": {},
            "serverless": {
                "cloud_run_services": [],
                "cloud_functions": [],
                "artifact_registries": [],
            },
            "ai_services": [],
            "gke_clusters": [],
            "api_keys": [],
            "artifact_analysis": {
                "status": "rbac_or_api_required",
                "occurrences_count": 0,
                "vulnerable_images_count": 0,
                "critical_total": 0,
                "high_total": 0,
                "images": {},
                "vulnerable_images": [],
                "note": "GCP authentication failed before Artifact Analysis check.",
            },
            "billing": {
                "status": "rbac_or_api_required",
                "projects": [],
                "bq_export_status": "not_configured",
                "currency": "USD",
                "total_cost_30d": None,
                "by_service": [],
                "by_resource": {},
                "note": "GCP authentication failed before billing check.",
            },
            "network": {
                "vpcs": [],
                "firewall_rules": [],
                "cloud_nats": [],
                "psc_endpoints": [],
                "flow_logs_enabled_subnets": [],
                "dns_policies": [],
                "vpc_flow_events": [],
                "dns_query_events": [],
                "component_states": {},
                "egress_controls": {},
            },
            "logs": {
                "audit_events": [],
                "data_access_logging_enabled": {},
                "otel_traces_by_workload": {},
                "egress_by_workload": {},
                "console_ai_hits": {},
            },
            "org_policies": {"status": "unavailable", "policies": []},
            "scc_status": {
                "status": "not_accessible",
                "scope": f"organizations/{org_id}" if org_id else "project",
                "note": "GCP authentication failed before SCC status check.",
                "findings": [],
            },
            "collector_errors": collector_errors,
        }

    iam_policy_cache: dict[str, dict[str, Any]] = {}
    auth_info = verify_gcp_reader_access(
        cfg,
        creds=creds,
        token=token,
        warning=auth_warning,
        iam_policies_out=iam_policy_cache,
    )
    collector_errors.extend(auth_info.get("errors") or [])

    cai_result = _run_isolated(
        "gcp.asset_inventory",
        lambda: collect_asset_inventory(cfg, token),
        {
            "assets": [],
            "ai_services": [],
            "gke_clusters": [],
            "api_keys": [],
            "org_policies": {"status": "unavailable", "policies": []},
            "scc_status": {
                "status": "not_accessible",
                "scope": f"organizations/{org_id}" if org_id else "project",
                "note": "Asset Inventory collector failed.",
                "findings": [],
            },
        },
        collector_errors,
    )

    regions = extract_project_regions(cfg, cai_result.get("assets") or ())

    logs_result = _run_isolated(
        "gcp.logs_miner",
        lambda: collect_logs_and_traces(cfg, token, iam_policy_by_project=iam_policy_cache),
        {
            "audit_events": [],
            "data_access_logging_enabled": {},
            "otel_traces_by_workload": {},
            "egress_by_workload": {},
            "console_ai_hits": {},
        },
        collector_errors,
    )

    vertex_result = _run_isolated(
        "gcp.vertex",
        lambda: collect_vertex_ai(cfg, token, regions=regions),
        {
            "models": [],
            "endpoints": [],
            "deployments": [],
            "jobs_and_pipelines": [],
            "reasoning_engines": [],
        },
        collector_errors,
    )

    discovery_result = _run_isolated(
        "gcp.discovery_engine",
        lambda: collect_discovery_engine(
            cfg,
            token,
            data_access_logging_enabled=logs_result.get("data_access_logging_enabled") or {},
        ),
        {
            "engines": [],
            "assistants": [],
            "agents": [],
            "data_stores": [],
            "usage_audit_logging_enabled": False,
            "observability": [],
            "privacy_review_resources": [],
        },
        collector_errors,
    )

    artifact_analysis_result = _run_isolated(
        "gcp.artifact_analysis",
        lambda: collect_artifact_analysis(cfg, token, regions=regions),
        {
            "status": "rbac_or_api_required",
            "occurrences_count": 0,
            "vulnerable_images_count": 0,
            "critical_total": 0,
            "high_total": 0,
            "images": {},
            "vulnerable_images": [],
            "note": "Artifact Analysis collector failed.",
        },
        collector_errors,
    )

    billing_result = _run_isolated(
        "gcp.billing",
        lambda: collect_gcp_billing(cfg, token),
        {
            "status": "rbac_or_api_required",
            "projects": [],
            "bq_export_status": "not_configured",
            "currency": "USD",
            "total_cost_30d": None,
            "by_service": [],
            "by_resource": {},
            "note": "Billing collector failed.",
        },
        collector_errors,
    )

    serverless_result = _run_isolated(
        "gcp.serverless",
        lambda: collect_serverless(
            cfg,
            token,
            regions=regions,
            artifact_analysis=artifact_analysis_result,
        ),
        {
            "cloud_run_services": [],
            "cloud_functions": [],
            "artifact_registries": [],
        },
        collector_errors,
    )

    network_result = _run_isolated(
        "gcp.network",
        lambda: collect_network_posture(cfg, token, regions=regions),
        {
            "vpcs": [],
            "firewall_rules": [],
            "cloud_nats": [],
            "psc_endpoints": [],
            "flow_logs_enabled_subnets": [],
            "dns_policies": [],
            "vpc_flow_events": [],
            "dns_query_events": [],
            "component_states": {},
            "egress_controls": {},
        },
        collector_errors,
    )

    metrics_result = _run_isolated("gcp.metrics", lambda: collect_ai_metrics(cfg, token), {"status": "unavailable", "series": [], "by_workload": {}, "project_totals": {}}, collector_errors)
    collector_errors.extend(metrics_result.get("collector_errors") or [])

    result = {
        "cloud": "gcp",
        "project_ids": project_ids,
        "org_id": org_id,
        "auth": auth_info,
        "assets": cai_result.get("assets", []),
        "vertex": vertex_result,
        "discovery_engine": discovery_result,
        "serverless": serverless_result,
        "ai_services": cai_result.get("ai_services", []),
        "gke_clusters": cai_result.get("gke_clusters", []),
        "api_keys": cai_result.get("api_keys", []),
        "artifact_analysis": artifact_analysis_result,
        "billing": billing_result,
        "network": network_result,
        "logs": logs_result,
        "org_policies": cai_result.get("org_policies", {"status": "unavailable", "policies": []}),
        "scc_status": cai_result.get("scc_status", {"status": "not_accessible", "scope": "project", "note": "", "findings": []}),
        "metrics": metrics_result,
        "sa_ai_roles": build_sa_ai_roles(iam_policy_cache),
        "iac": {},
        "collector_errors": collector_errors,
    }
    iac_paths = tuple(cfg_get(cfg, "iac_paths", ()) or ())
    if iac_paths:
        from collectors.gcp.iac_scanner import run_iac_cross_check

        result["iac"] = _run_isolated("gcp.iac_scanner", lambda: run_iac_cross_check(result, iac_paths), {}, collector_errors)
    from integrations.cnapp_siem import run_gcp_integrations

    result["integrations"] = _run_isolated("gcp.integrations", lambda: run_gcp_integrations(result) or {}, {}, collector_errors)
    return result
