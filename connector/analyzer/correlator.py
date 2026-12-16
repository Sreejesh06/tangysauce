"""
3-Layer Telemetry Correlator (`correlator.py`).

Stitches Stage 1 (ARM Control Plane & RBAC), Stage 2 (App Insights OTel spans
+ Container/AppService Console Logs), and Stage 3 (VNet Flow / Egress Logs)
into unified `DiscoveredWorkload` objects with reconstructed agent span trees.
"""

from __future__ import annotations

import os
import re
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


def _match_foundry_projects(acct: dict[str, Any], foundry_projects: list[dict[str, Any]]) -> list[dict[str, Any]]:
    acct_id = str(acct.get("id") or "").strip().lower()
    acct_name = str(acct.get("name") or "").strip().lower()
    matched: list[dict[str, Any]] = []
    for proj in foundry_projects:
        proj_id = str(proj.get("id") or "").strip().lower()
        if acct_id and proj_id.startswith(f"{acct_id}/projects/"):
            matched.append(proj)
        elif not proj_id and acct_name and str(proj.get("parent_account") or "").strip().lower() == acct_name:
            matched.append(proj)
    return matched


def _provider_for_ai_account(acct: dict[str, Any]) -> str:
    cat = str(acct.get("service_category") or "").strip().lower()
    return {
        "azure_ai_foundry": "azure.ai.foundry",
        "azure_openai": "azure.ai.openai",
        "multi_service_ai": "azure.cognitiveservices",
        "speech": "azure.ai.speech",
        "vision": "azure.ai.vision",
        "language": "azure.ai.language",
        "document_intelligence": "azure.ai.documentintelligence",
        "content_safety": "azure.ai.contentsafety",
    }.get(cat, "azure.ai.openai")


def _metrics_for_account(aoai_metrics: dict[str, Any], acct_id_low: str, total_ai_accounts: int) -> dict[str, Any]:
    """Return AzureMetrics totals for one Cognitive Services account.

    Uses the per-resource breakdown from the log miner. Only when no breakdown exists
    (legacy payloads) and the scan holds a single account are the global totals
    attributed to it; otherwise totals would be double counted across accounts.
    """
    by_resource = aoai_metrics.get("by_resource")
    if isinstance(by_resource, dict) and by_resource:
        return dict(by_resource.get(acct_id_low) or {})
    if total_ai_accounts == 1:
        return {k: v for k, v in aoai_metrics.items() if isinstance(v, (int, float)) and not isinstance(v, bool)}
    return {}


def _extract_sub_and_rg(resource_id: str) -> tuple[str, str]:
    rid = str(resource_id or "")
    sub_m = re.search(r"/subscriptions/([^/]+)", rid, re.IGNORECASE)
    rg_m = re.search(r"/resourcegroups/([^/]+)", rid, re.IGNORECASE)
    return (sub_m.group(1).lower() if sub_m else "", rg_m.group(1).lower() if rg_m else "")


def _unique_workload_id(
    raw_name: str,
    resource_id: str,
    name_counts: dict[str, int],
    used_ids: set[str],
) -> str:
    if name_counts.get(raw_name, 0) <= 1 and raw_name not in used_ids:
        used_ids.add(raw_name)
        return raw_name
    sub_id, rg_name = _extract_sub_and_rg(resource_id)
    parts = [p for p in (sub_id[:8], rg_name, raw_name) if p]
    candidate = "-".join(parts) if parts else raw_name
    if candidate in used_ids:
        idx = 2
        while f"{candidate}-{idx}" in used_ids:
            idx += 1
        candidate = f"{candidate}-{idx}"
    used_ids.add(candidate)
    return candidate


def _extract_subnet_key(subnet_id: str) -> tuple[str, str]:
    """Return `(rg/vnet/subnet, subnet_name)` lowercased from an ARM subnet resource ID."""
    raw = str(subnet_id or "").strip().lower()
    if not raw:
        return "", ""
    m = re.search(
        r"/resourcegroups/([^/]+)/providers/microsoft\.network/virtualnetworks/([^/]+)/subnets/([^/]+)",
        raw,
    )
    if m:
        rg, vnet, subnet = m.group(1), m.group(2), m.group(3)
        return f"{rg}/{vnet}/{subnet}", subnet
    if "/subnets/" in raw:
        name = raw.rsplit("/subnets/", 1)[-1]
        return name, name
    return raw, raw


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
    apim_llm_summary: list[dict[str, Any]] = app_logs.get("apim_llm_summary", [])
    egress_map: dict[str, list[NetworkFlowRecord]] = net_flows.get("egress_by_workload", {})
    nta_flows: list[NetworkFlowRecord] = net_flows.get("nta_flows", [])
    azfw_flows: list[NetworkFlowRecord] = net_flows.get("azfw_flows", [])
    all_net_flows = [*nta_flows, *azfw_flows]

    foundry_projects = arm_data.get("foundry_projects", [])

    name_counts: dict[str, int] = {}
    for group_key in ("ai_accounts", "compute_apps", "ml_workspaces", "ml_endpoints"):
        for item in arm_data.get(group_key, []):
            nm = str(item.get("name") or "")
            if nm:
                name_counts[nm] = name_counts.get(nm, 0) + 1
    used_ids: set[str] = set()

    # 1. Native Azure OpenAI / Cognitive Services accounts
    aoai_metrics = app_logs.get("aoai_metrics", {})
    aoai_diag = app_logs.get("aoai_diag_summary", [])
    total_ai_accounts = len(arm_data.get("ai_accounts", []))

    for acct in arm_data.get("ai_accounts", []):
        acct_id_low = str(acct["id"]).lower()
        wl_id = _unique_workload_id(acct["name"], acct["id"], name_counts, used_ids)
        models = [d["model_name"] for d in acct.get("deployments", [])]
        matched_projects = _match_foundry_projects(acct, foundry_projects)
        activity_audit = activity_map.get(acct_id_low)

        acct_diag = [
            d
            for d in aoai_diag
            if (not d.get("_ResourceId") and total_ai_accounts == 1)
            or str(d.get("_ResourceId") or "").strip().lower() == acct_id_low
        ]
        acct_calls = sum(int(d.get("Calls") or 0) for d in acct_diag)
        acct_metrics = _metrics_for_account(aoai_metrics, acct_id_low, total_ai_accounts)
        if not acct_calls and acct_metrics.get("total_calls"):
            acct_calls = int(acct_metrics["total_calls"])

        sources = ["ARM Resource Graph"]
        if acct.get("diagnostic_settings_enabled"):
            sources.append("AzureDiagnostics")
        if acct_metrics:
            sources.append("AzureMetrics")
        if matched_projects:
            sources.append("Foundry Projects")
        if activity_audit:
            sources.append("Azure Activity Log")

        raw_ev: dict[str, Any] = {
            "arm_account": acct,
            "azure_diagnostics": acct_diag[:10],
            "azure_metrics": acct_metrics,
        }
        if matched_projects:
            raw_ev["foundry_projects"] = matched_projects
        if activity_audit:
            raw_ev["activity_audit"] = activity_audit
        if apim_llm_summary:
            matched_apim = [
                row
                for row in apim_llm_summary
                if not row.get("ResourceId")
                or _extract_sub_and_rg(str(row.get("ResourceId") or "")) == _extract_sub_and_rg(acct["id"])
            ]
            if matched_apim:
                raw_ev["apim_llm_summary"] = matched_apim[:10]

        workloads.append(
            DiscoveredWorkload(
                id=wl_id,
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
                models=models,
                providers=[_provider_for_ai_account(acct)],
                app_insights_enabled=bool(acct.get("diagnostic_settings_enabled")),
                local_auth_enabled=not bool(acct.get("disable_local_auth", False)),
                tokens_in_24h=int(acct_metrics.get("prompt_tokens") or 0),
                tokens_out_24h=int(acct_metrics.get("completion_tokens") or 0),
                call_count_24h=acct_calls,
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

        # Attach VNet NTANetAnalytics flows matching workload's VNet subnet when known
        combined_flows = list(flows)
        subnet_key, subnet_name = _extract_subnet_key(str(app.get("vnet_subnet_id") or ""))
        if app["type"] == "microsoft.app/containerapps" and all_net_flows:
            if subnet_key:
                flow_src_ips = {f.src_ip for f in flows if f.src_ip}
                matched_nta = [
                    nf
                    for nf in all_net_flows
                    if (
                        (nf.src_subnet and (nf.src_subnet.lower() == subnet_key or nf.src_subnet.lower().endswith(f"/{subnet_name}") or nf.src_subnet.lower() == subnet_name))
                        or (not nf.src_subnet and (not nf.src_ip or nf.src_ip in flow_src_ips))
                    )
                ]
                combined_flows.extend(matched_nta[:4])
            else:
                combined_flows.extend(all_net_flows[:4])

        wl_id = _unique_workload_id(name, app["id"], name_counts, used_ids)

        workloads.append(
            DiscoveredWorkload(
                id=wl_id,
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
                        "name": name,
                        "type": app["type"],
                        "kind": app.get("kind", ""),
                        "is_function_app": bool(app.get("is_function_app", False)),
                        "location": app.get("location", ""),
                        "resource_group": app.get("resource_group", ""),
                        "fqdn": app.get("fqdn"),
                        "tags": app.get("tags") or {},
                        "principal_id": app.get("principal_id"),
                        "roles": [r.model_dump() for r in app.get("roles", [])],
                        "env_var_names": app.get("env_var_names") or [],
                        "secret_ref_env_names": app.get("secret_ref_env_names") or [],
                        "inline_secret_env_names": app.get("inline_secret_env_names") or [],
                        "container_images": app.get("container_images") or [],
                        "has_app_insights_env": bool(app.get("has_app_insights_env", False)),
                        "ingress_external": app.get("ingress_external"),
                        "vnet_subnet_id": app.get("vnet_subnet_id", ""),
                        "provisioning_state": app.get("provisioning_state", ""),
                        "created_at": app.get("created_at", ""),
                        "updated_at": app.get("updated_at", ""),
                        "created_by": app.get("created_by", ""),
                    },
                    "shadow_http_hits": shadow_hits[:10],
                    "console_ai_hits": console_hits[:10],
                    "network_flows": [f.model_dump() for f in combined_flows[:10]],
                    **({"activity_audit": activity_audit} if activity_audit else {}),
                },
            )
        )

    # 3. Azure ML Workspaces & Online Endpoints (ADR-012)
    for ws in arm_data.get("ml_workspaces", []):
        ws_id_low = str(ws.get("id") or "").lower()
        wl_id = _unique_workload_id(ws["name"], ws["id"], name_counts, used_ids)
        activity_audit = activity_map.get(ws_id_low)
        ws_sources = ["ARM Resource Graph"]
        if activity_audit:
            ws_sources.append("Azure Activity Log")
        workloads.append(
            DiscoveredWorkload(
                id=wl_id,
                name=ws["name"],
                resource_id=ws["id"],
                resource_type=ws["type"],
                location=ws.get("location", ""),
                workload_kind="NATIVE_MODEL_SERVICE",
                is_agent=False,
                is_multi_agent=False,
                is_native_azure_ai=True,
                is_shadow_ai=False,
                discovery_sources=ws_sources,
                models=[],
                providers=["azure.machinelearning"],
                managed_identity_roles=ws.get("roles", []),
                app_insights_enabled=True,
                local_auth_enabled=None,
                raw_evidence={
                    "arm_ml_workspace": ws,
                    **({"activity_audit": activity_audit} if activity_audit else {}),
                },
            )
        )

    for ep in arm_data.get("ml_endpoints", []):
        ep_id_low = str(ep.get("id") or "").lower()
        wl_id = _unique_workload_id(ep["name"], ep["id"], name_counts, used_ids)
        activity_audit = activity_map.get(ep_id_low)
        ep_sources = ["ARM Resource Graph"]
        if activity_audit:
            ep_sources.append("Azure Activity Log")
        auth_mode = str(ep.get("auth_mode") or "").lower()
        local_auth = auth_mode in ("key", "aml_token") if auth_mode else None
        workloads.append(
            DiscoveredWorkload(
                id=wl_id,
                name=ep["name"],
                resource_id=ep["id"],
                resource_type=ep["type"],
                location=ep.get("location", ""),
                workload_kind="NATIVE_MODEL_SERVICE",
                is_agent=False,
                is_multi_agent=False,
                is_native_azure_ai=True,
                is_shadow_ai=False,
                discovery_sources=ep_sources,
                models=[ep["name"]],
                providers=["azure.machinelearning"],
                managed_identity_roles=ep.get("roles", []),
                app_insights_enabled=True,
                local_auth_enabled=local_auth,
                raw_evidence={
                    "arm_ml_endpoint": ep,
                    **({"activity_audit": activity_audit} if activity_audit else {}),
                },
            )
        )

    return workloads
