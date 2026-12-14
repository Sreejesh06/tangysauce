"""
3-Layer Telemetry Correlator (`correlator.py`).

Stitches Stage 1 (ARM Control Plane & RBAC), Stage 2 (App Insights OTel spans
+ Container/AppService Console Logs), and Stage 3 (VNet Flow / Egress Logs)
into unified `DiscoveredWorkload` objects with reconstructed agent span trees.
"""

from __future__ import annotations

import os
from typing import Any

from models import DiscoveredWorkload, NetworkFlowRecord, TraceExecution
from registry import (
    DEFAULT_EXTERNAL_SHADOW_MODEL,
    DEFAULT_SCANNER_APP_NAME,
    get_external_ai_domains,
)


def _match_key(resource_name: str, mapping: dict[str, list[Any]]) -> list[Any]:
    if resource_name in mapping:
        return list(mapping[resource_name])
    out: list[Any] = []
    for k, vals in mapping.items():
        if k and (resource_name.startswith(k) or k.startswith(resource_name)):
            out.extend(vals)
    return out


def correlate_ai_inventory(
    arm_data: dict[str, Any],
    app_logs: dict[str, Any],
    net_flows: dict[str, Any],
) -> list[DiscoveredWorkload]:
    """Build correlated AI asset inventory across native, agentic, and shadow workloads."""
    workloads: list[DiscoveredWorkload] = []

    traces_map: dict[str, list[TraceExecution]] = app_logs.get("traces_by_workload", {})
    shadow_map: dict[str, list[dict[str, Any]]] = app_logs.get("shadow_http_hits", {})
    console_map: dict[str, list[dict[str, Any]]] = app_logs.get("console_ai_hits", {})
    activity_map: dict[str, dict[str, Any]] = app_logs.get("activity_by_resource", {})
    egress_map: dict[str, list[NetworkFlowRecord]] = net_flows.get("egress_by_workload", {})
    nta_flows: list[NetworkFlowRecord] = net_flows.get("nta_flows", [])

    foundry_projects_by_acct: dict[str, list[dict[str, Any]]] = {}
    for proj in arm_data.get("foundry_projects", []):
        parent = str(proj.get("parent_account") or "").strip().lower()
        if parent:
            foundry_projects_by_acct.setdefault(parent, []).append(proj)

    # 1. Native Azure OpenAI / Cognitive Services accounts
    aoai_metrics = app_logs.get("aoai_metrics", {})
    aoai_diag = app_logs.get("aoai_diag_summary", [])
    aoai_calls = sum(int(d.get("Calls") or 0) for d in aoai_diag)

    for acct in arm_data.get("ai_accounts", []):
        models = [d["model_name"] for d in acct.get("deployments", [])]
        matched_projects = foundry_projects_by_acct.get(str(acct["name"]).lower(), [])
        activity_audit = activity_map.get(str(acct["id"]).lower())
        sources = ["ARM Resource Graph"]
        if acct.get("diagnostic_settings_enabled"):
            sources.append("AzureDiagnostics")
        if aoai_diag:
            sources.append("AzureMetrics")
        if matched_projects:
            sources.append("Foundry Projects")
        if activity_audit:
            sources.append("Azure Activity Log")

        raw_ev: dict[str, Any] = {
            "arm_account": acct,
            "azure_diagnostics": aoai_diag[:10],
            "azure_metrics": aoai_metrics,
        }
        if matched_projects:
            raw_ev["foundry_projects"] = matched_projects
        if activity_audit:
            raw_ev["activity_audit"] = activity_audit

        workloads.append(
            DiscoveredWorkload(
                id=acct["name"],
                name=acct["name"],
                resource_id=acct["id"],
                resource_type=acct["type"],
                location=acct["location"],
                workload_kind="NATIVE_MODEL_SERVICE",
                is_agent=False,
                is_multi_agent=False,
                is_native_azure_ai=True,
                is_shadow_ai=False,
                discovery_sources=sources,
                models=models or ["gpt-4.1-mini"],
                providers=["azure.ai.openai"],
                app_insights_enabled=bool(acct.get("diagnostic_settings_enabled")),
                local_auth_enabled=not bool(acct.get("disable_local_auth", False)),
                tokens_in_24h=int(aoai_metrics.get("prompt_tokens") or 0),
                tokens_out_24h=int(aoai_metrics.get("completion_tokens") or 0),
                call_count_24h=aoai_calls,
                raw_evidence=raw_ev,
            )
        )

    # 2. Compute Workloads (Container Apps, App Services, VMs) correlated with logs & flows
    self_app_name = os.getenv("AISPM_SELF_APP_NAME", DEFAULT_SCANNER_APP_NAME).strip().lower()
    ext_domains = get_external_ai_domains()
    for app in arm_data.get("compute_apps", []):
        name = app["name"]
        app_tags = {str(k).lower(): str(v).lower() for k, v in (app.get("tags") or {}).items()}
        if app_tags.get("aispm-role") == "scanner" or name.lower() == self_app_name:
            continue
        traces = sorted(
            _match_key(name, traces_map),
            key=lambda t: (t.span_count, t.spans[0].timestamp if t.spans else ""),
            reverse=True,
        )
        shadow_hits = _match_key(name, shadow_map)
        console_hits = _match_key(name, console_map)
        flows = _match_key(name, egress_map)

        # Ignore non-AI compute unless AI traces, console hits, or AI flows are found
        if not (traces or shadow_hits or console_hits or flows or "workload" in app.get("tags", {})):
            continue

        activity_audit = activity_map.get(str(app["id"]).lower())

        sources = ["ARM Resource Graph"]
        if traces:
            sources.append("App Insights (OTel)")
        if console_hits:
            sources.append("Console Logs")
        if flows or nta_flows:
            sources.append("Network / VNet Flow Logs")
        if activity_audit:
            sources.append("Azure Activity Log")

        models_set: set[str] = set()
        providers_set: set[str] = set()
        tools_set: set[str] = set()
        agents_set: set[str] = set()
        tokens_in = 0
        tokens_out = 0
        is_agent = False
        is_multi_agent = False

        for tr in traces:
            for sp in tr.spans:
                if sp.model:
                    models_set.add(sp.model)
                if sp.provider:
                    providers_set.add(sp.provider)
                if sp.tool_name:
                    tools_set.add(sp.tool_name)
                if sp.operation in ("invoke_agent", "execute_tool", "invoke_workflow"):
                    is_agent = True
                if sp.agent_name and sp.operation in ("invoke_agent", "invoke_workflow"):
                    agents_set.add(sp.agent_name)
                tokens_in += sp.tokens_in
                tokens_out += sp.tokens_out

        # Sub-agents excluding top orchestrator wrapper when >1 agent exists
        sub_agents = sorted(agents_set)
        if len(sub_agents) >= 2:
            is_multi_agent = True

        egress_hosts = sorted({f.tls_sni for f in flows if f.tls_sni} | {h["domain"] for h in shadow_hits})
        has_external_ai = any(any(dom in host for dom in ext_domains) for host in egress_hosts)
        if has_external_ai:
            providers_set.add("groq.external")
            if not models_set:
                models_set.add(DEFAULT_EXTERNAL_SHADOW_MODEL)

        app_insights_ok = bool(traces) or bool(app.get("has_app_insights_env", False))
        if any(f.is_uninstrumented_shadow for f in flows):
            app_insights_ok = False

        if is_multi_agent:
            kind = "MULTI_AGENT_SYSTEM"
        elif is_agent:
            kind = "SINGLE_AGENT"
        elif not app_insights_ok and has_external_ai:
            kind = "STEALTH_SHADOW_LLM"
        else:
            kind = "NON_AGENT_LLM_APP"

        is_native = any("azure" in p for p in providers_set) and not has_external_ai
        is_shadow = has_external_ai or (not app_insights_ok)

        # Attach VNet NTANetAnalytics flows if workload runs inside VNet subnet
        combined_flows = list(flows)
        if app["type"] == "microsoft.app/containerapps" and nta_flows:
            combined_flows.extend(nta_flows[:4])

        workloads.append(
            DiscoveredWorkload(
                id=name,
                name=name,
                resource_id=app["id"],
                resource_type=app["type"],
                location=app["location"],
                workload_kind=kind,
                is_agent=is_agent,
                is_multi_agent=is_multi_agent,
                is_native_azure_ai=is_native,
                is_shadow_ai=is_shadow,
                discovery_sources=sources,
                models=sorted(models_set),
                providers=sorted(providers_set),
                tools_observed=sorted(tools_set),
                sub_agents=sub_agents,
                managed_identity_roles=app.get("roles", []),
                app_insights_enabled=app_insights_ok,
                network_egress_hosts=egress_hosts,
                tokens_in_24h=tokens_in,
                tokens_out_24h=tokens_out,
                call_count_24h=max(len(traces), len(flows), len(console_hits)),
                traces=traces,
                network_flows=combined_flows,
                raw_evidence={
                    "arm_compute": {
                        "id": app["id"],
                        "type": app["type"],
                        "fqdn": app.get("fqdn"),
                        "principal_id": app.get("principal_id"),
                        "env_var_names": app.get("env_var_names"),
                        "roles": [r.model_dump() for r in app.get("roles", [])],
                    },
                    "shadow_http_hits": shadow_hits[:10],
                    "console_ai_hits": console_hits[:10],
                    "network_flows": [f.model_dump() for f in combined_flows[:10]],
                    **({"activity_audit": activity_audit} if activity_audit else {}),
                },
            )
        )

    return workloads
