"""
3-Layer GCP Telemetry Correlator (`connector/analyzer/gcp_correlator.py`).

Stitches Stage 1 (CAI + direct Vertex AI / Discovery Engine / Model Armor / Cloud Run v2
/ GKE GPU / IAM), Stage 2 (Cloud Logging Audit + OTel `gen_ai.*` spans + console hits),
and Stage 3 (Cloud DNS `dns_query` + VPC Flow `gce_subnetwork` egress) into unified
`DiscoveredWorkload` objects.
"""

from __future__ import annotations

import re
from typing import Any

from models import DiscoveredWorkload, NetworkFlowRecord, RoleAssignmentInfo, TraceExecution
from registry import DEFAULT_EXTERNAL_SHADOW_MODEL, get_external_ai_domains


def _match_key(resource_name: str, mapping: dict[str, list[Any]]) -> list[Any]:
    if resource_name in mapping:
        return list(mapping[resource_name])
    out: list[Any] = []
    for k, vals in mapping.items():
        if k and (resource_name.startswith(k) or k.startswith(resource_name)):
            out.extend(vals)
    return out


def _coerce_roles(raw_roles: list[Any]) -> list[RoleAssignmentInfo]:
    out: list[RoleAssignmentInfo] = []
    for r in raw_roles or []:
        if isinstance(r, RoleAssignmentInfo):
            out.append(r)
        elif isinstance(r, dict):
            out.append(RoleAssignmentInfo(**r))
    return out


def _unique_workload_id(
    raw_name: str,
    project_id: str,
    name_counts: dict[str, int],
    used_ids: set[str],
) -> str:
    clean = str(raw_name or "gcp-workload").strip()
    if name_counts.get(clean, 0) <= 1 and clean not in used_ids:
        used_ids.add(clean)
        return clean
    candidate = f"{project_id[:12]}-{clean}" if project_id else clean
    if candidate in used_ids:
        idx = 2
        while f"{candidate}-{idx}" in used_ids:
            idx += 1
        candidate = f"{candidate}-{idx}"
    used_ids.add(candidate)
    return candidate


def _extract_subnet_name(subnet_path: str) -> str:
    raw = str(subnet_path or "").strip().lower()
    if not raw:
        return ""
    if "/subnetworks/" in raw:
        return raw.rsplit("/subnetworks/", 1)[-1]
    return raw.rsplit("/", 1)[-1]


def _match_model_armor(
    project_id: str,
    location: str,
    templates: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    matched: list[dict[str, Any]] = []
    for tpl in templates:
        t_pid = str(tpl.get("project_id") or "")
        t_loc = str(tpl.get("location") or "")
        if t_pid == project_id and (not t_loc or not location or t_loc == location or location == "global"):
            matched.append(tpl)
    return matched


def _summarize_traces(
    traces: list[TraceExecution],
) -> tuple[set[str], set[str], set[str], set[str], int, int, bool, bool]:
    models_set: set[str] = set()
    providers_set: set[str] = set()
    tools_set: set[str] = set()
    agents_set: set[str] = set()
    tokens_in = 0
    tokens_out = 0
    is_agent = False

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

    is_multi_agent = len(agents_set) >= 2
    return models_set, providers_set, tools_set, agents_set, tokens_in, tokens_out, is_agent, is_multi_agent


def correlate_gcp_inventory(
    control_plane: dict[str, Any],
    app_logs: dict[str, Any],
    net_flows: dict[str, Any],
) -> list[DiscoveredWorkload]:
    """Correlate Stage 1-3 GCP signals into `DiscoveredWorkload` inventory."""
    workloads: list[DiscoveredWorkload] = []

    traces_map: dict[str, list[TraceExecution]] = app_logs.get("traces_by_workload", {})
    shadow_map: dict[str, list[dict[str, Any]]] = app_logs.get("shadow_http_hits", {})
    console_map: dict[str, list[dict[str, Any]]] = app_logs.get("console_ai_hits", {})
    activity_map: dict[str, dict[str, Any]] = app_logs.get("activity_by_resource", {})
    redacted_map: dict[str, int] = app_logs.get("collector_redacted_counts", {})

    egress_map: dict[str, list[NetworkFlowRecord]] = net_flows.get("egress_by_workload", {})
    dns_flows: list[NetworkFlowRecord] = net_flows.get("dns_flows", [])
    vpc_flows: list[NetworkFlowRecord] = net_flows.get("vpc_flows", [])
    all_net_flows = [*dns_flows, *vpc_flows]

    model_armor_templates = list(control_plane.get("model_armor_templates") or [])
    data_stores = list(control_plane.get("data_stores") or [])
    ext_domains = get_external_ai_domains()

    # Count names across all candidate GCP AI resources for unique ID assignment
    name_counts: dict[str, int] = {}
    for group_key in (
        "vertex_reasoning_engines",
        "vertex_endpoints",
        "discovery_engines",
        "cloud_run_services",
        "gke_clusters",
    ):
        for item in control_plane.get(group_key, []):
            nm = str(item.get("name") or "")
            if nm:
                name_counts[nm] = name_counts.get(nm, 0) + 1
    used_ids: set[str] = set()

    # 1. Vertex AI Endpoints (Managed Model Service)
    for ep in control_plane.get("vertex_endpoints", []):
        pid = str(ep.get("project_id") or control_plane.get("project_id") or "")
        loc = str(ep.get("location") or "us-central1")
        ep_id_low = str(ep.get("id") or "").lower()
        short = str(ep.get("resource_short_name") or ep["name"]).lower()
        audit = activity_map.get(ep_id_low) or activity_map.get(short)
        guardrails = _match_model_armor(pid, loc, model_armor_templates)

        sources = ["Vertex AI Regional API"]
        if ep.get("logging_enabled") or ep.get("otel_logging_enabled") or (audit and audit.get("data_access_observed")):
            sources.append("Vertex RequestResponse Logging")
        if audit:
            sources.append("Cloud Audit Log")
        if guardrails:
            sources.append("Model Armor")

        models = [
            str(dm.get("display_name") or dm.get("model") or ep["name"])
            for dm in (ep.get("deployed_models") or [])
            if isinstance(dm, dict)
        ] or [ep["name"]]

        wl_id = _unique_workload_id(ep["name"], pid, name_counts, used_ids)
        workloads.append(
            DiscoveredWorkload(
                id=wl_id,
                name=ep["name"],
                resource_id=ep["id"],
                resource_type=ep.get("resource_type", "aiplatform.googleapis.com/Endpoint"),
                location=loc,
                workload_kind="NATIVE_MODEL_SERVICE",
                is_agent=False,
                is_multi_agent=False,
                is_native_azure_ai=False,
                is_shadow_ai=False,
                discovery_sources=sources,
                models=models,
                providers=["gcp.vertex.ai"],
                app_insights_enabled=bool(ep.get("logging_enabled") or ep.get("otel_logging_enabled")),
                local_auth_enabled=False,
                raw_evidence={
                    "gcp_resource": {
                        **ep,
                        "diagnostic_settings_enabled": bool(ep.get("logging_enabled") or ep.get("otel_logging_enabled")),
                        "model_armor_templates": [g["name"] for g in guardrails],
                    },
                    **({"activity_audit": audit} if audit else {}),
                },
            )
        )

    # 2. Vertex AI Reasoning Engines (Agent Engine)
    for re_item in control_plane.get("vertex_reasoning_engines", []):
        pid = str(re_item.get("project_id") or control_plane.get("project_id") or "")
        loc = str(re_item.get("location") or "us-central1")
        re_name = str(re_item["name"])
        short = str(re_item.get("resource_short_name") or re_name).lower()
        traces = _match_key(re_name, traces_map) or _match_key(short, traces_map)
        shadow_hits = _match_key(re_name, shadow_map) or _match_key(short, shadow_map)
        console_hits = _match_key(re_name, console_map) or _match_key(short, console_map)
        flows = _match_key(re_name, egress_map) or _match_key(short, egress_map)
        audit = activity_map.get(str(re_item.get("id") or "").lower()) or activity_map.get(short)
        guardrails = _match_model_armor(pid, loc, model_armor_templates)

        models_set, providers_set, tools_set, agents_set, tok_in, tok_out, _, is_multi = _summarize_traces(traces)
        providers_set.add("gcp.vertex.agent_engine")
        if re_item.get("class_methods"):
            tools_set.update(str(m) for m in re_item["class_methods"])
        if not models_set:
            models_set.add("gemini-2.5-flash")

        egress_hosts = sorted({f.tls_sni for f in flows if f.tls_sni} | {h["domain"] for h in shadow_hits})
        has_external_ai = any(any(dom in host for dom in ext_domains) for host in egress_hosts)
        if has_external_ai:
            providers_set.add("external.ai")

        sources = ["Vertex AI Regional API"]
        if traces:
            sources.append("Cloud Logging (OTel)")
        if console_hits:
            sources.append("Cloud Logging (Console)")
        if flows:
            sources.append("Cloud DNS / VPC Flow Logs")
        if audit:
            sources.append("Cloud Audit Log")
        if guardrails:
            sources.append("Model Armor")

        sub_agents = sorted(agents_set)
        kind = "MULTI_AGENT_SYSTEM" if is_multi else "SINGLE_AGENT"
        wl_id = _unique_workload_id(re_name, pid, name_counts, used_ids)
        red_cnt = redacted_map.get(re_name, 0) + redacted_map.get(short, 0)

        workloads.append(
            DiscoveredWorkload(
                id=wl_id,
                name=re_name,
                resource_id=re_item["id"],
                resource_type=re_item.get("resource_type", "aiplatform.googleapis.com/ReasoningEngine"),
                location=loc,
                workload_kind=kind,
                is_agent=True,
                is_multi_agent=is_multi,
                is_native_azure_ai=False,
                is_shadow_ai=has_external_ai,
                discovery_sources=sources,
                models=sorted(models_set),
                providers=sorted(providers_set),
                tools_observed=sorted(tools_set),
                sub_agents=sub_agents,
                managed_identity_roles=_coerce_roles(re_item.get("roles") or []),
                app_insights_enabled=bool(traces) or bool(audit and audit.get("data_access_observed")) or True,
                network_egress_hosts=egress_hosts,
                tokens_in_24h=tok_in,
                tokens_out_24h=tok_out,
                call_count_24h=max(len(traces), len(flows), len(console_hits)),
                traces=traces,
                network_flows=flows,
                raw_evidence={
                    "gcp_resource": {
                        **re_item,
                        "roles": [r.model_dump() for r in _coerce_roles(re_item.get("roles") or [])],
                        "diagnostic_settings_enabled": bool(traces or (audit and audit.get("data_access_observed"))),
                        "model_armor_templates": [g["name"] for g in guardrails],
                    },
                    "shadow_http_hits": shadow_hits[:10],
                    "console_ai_hits": console_hits[:10],
                    "collector_redacted_count": red_cnt,
                    **({"activity_audit": audit} if audit else {}),
                },
            )
        )

    # 3. Discovery Engine Engines (Enterprise Search / Agent Builder)
    for eng in control_plane.get("discovery_engines", []):
        pid = str(eng.get("project_id") or control_plane.get("project_id") or "")
        loc = str(eng.get("location") or "global")
        ename = str(eng["name"])
        audit = activity_map.get(str(eng.get("id") or "").lower()) or activity_map.get(ename.lower())
        guardrails = _match_model_armor(pid, loc, model_armor_templates)
        linked_ds = [
            ds
            for ds in data_stores
            if ds.get("project_id") == pid
            and (ds.get("name") in (eng.get("data_store_ids") or []) or not eng.get("data_store_ids"))
        ]
        sol = str(eng.get("solution_type") or "").upper()
        is_chat = "CHAT" in sol or bool(eng.get("chat_engine_config"))

        sources = ["Discovery Engine API"]
        if audit:
            sources.append("Cloud Audit Log")
        if guardrails:
            sources.append("Model Armor")

        wl_id = _unique_workload_id(ename, pid, name_counts, used_ids)
        workloads.append(
            DiscoveredWorkload(
                id=wl_id,
                name=ename,
                resource_id=eng["id"],
                resource_type=eng.get("resource_type", "discoveryengine.googleapis.com/Engine"),
                location=loc,
                workload_kind="SINGLE_AGENT" if is_chat else "NON_AGENT_LLM_APP",
                is_agent=is_chat,
                is_multi_agent=False,
                is_native_azure_ai=False,
                is_shadow_ai=False,
                discovery_sources=sources,
                models=["gemini-2.5-flash"],
                providers=["gcp.discovery_engine"],
                tools_observed=["discovery_datastore_search"] if linked_ds else [],
                app_insights_enabled=True,
                raw_evidence={
                    "gcp_resource": {
                        **eng,
                        "diagnostic_settings_enabled": True,
                        "data_stores": linked_ds,
                        "model_armor_templates": [g["name"] for g in guardrails],
                    },
                    **({"activity_audit": audit} if audit else {}),
                },
            )
        )

    # 4. Cloud Run v2 Services
    for svc in control_plane.get("cloud_run_services", []):
        pid = str(svc.get("project_id") or control_plane.get("project_id") or "")
        loc = str(svc.get("location") or "us-central1")
        sname = str(svc["name"])
        svc_labels = {str(k).lower(): str(v).lower() for k, v in (svc.get("labels") or {}).items()}
        if svc_labels.get("aispm-role") == "scanner":
            continue

        traces = sorted(
            _match_key(sname, traces_map),
            key=lambda t: (t.span_count, t.spans[0].timestamp if t.spans else ""),
            reverse=True,
        )
        shadow_hits = _match_key(sname, shadow_map)
        console_hits = _match_key(sname, console_map)
        flows = _match_key(sname, egress_map)
        env_names = [str(e) for e in (svc.get("env_var_names") or [])]
        has_ai_env = any(
            re.search(r"(OPENAI|GROQ|ANTHROPIC|GEMINI|VERTEX|MODEL_ARMOR|LLM|AI_)", e, re.IGNORECASE)
            for e in env_names
        )
        has_ai_label = "workload" in svc_labels or "ai-workload" in svc_labels

        if not (traces or shadow_hits or console_hits or flows or has_ai_env or has_ai_label):
            continue

        audit = activity_map.get(str(svc.get("id") or "").lower()) or activity_map.get(sname.lower())
        guardrails = _match_model_armor(pid, loc, model_armor_templates)
        models_set, providers_set, tools_set, agents_set, tok_in, tok_out, is_agent, is_multi = _summarize_traces(traces)

        subnet_name = _extract_subnet_name(str(svc.get("vpc_subnet_id") or ""))
        combined_flows = list(flows)
        if all_net_flows and subnet_name:
            matched_subnet = [
                nf for nf in all_net_flows if nf.src_subnet and nf.src_subnet.lower() == subnet_name
            ]
            combined_flows.extend(matched_subnet[:4])

        egress_hosts = sorted({f.tls_sni for f in combined_flows if f.tls_sni} | {h["domain"] for h in shadow_hits})
        has_external_ai = any(any(dom in host for dom in ext_domains) for host in egress_hosts)
        if has_external_ai:
            providers_set.add("external.ai")
            if not models_set:
                models_set.add(DEFAULT_EXTERNAL_SHADOW_MODEL)
        if not providers_set:
            providers_set.add("gcp.cloud_run")

        telemetry_ok = bool(traces) or bool(svc.get("has_otel_env", False))
        if any(f.is_uninstrumented_shadow for f in combined_flows):
            telemetry_ok = False

        if is_multi:
            kind = "MULTI_AGENT_SYSTEM"
        elif is_agent:
            kind = "SINGLE_AGENT"
        elif not telemetry_ok and has_external_ai:
            kind = "STEALTH_SHADOW_LLM"
        else:
            kind = "NON_AGENT_LLM_APP"

        is_shadow = has_external_ai or (not telemetry_ok)

        sources = ["Cloud Run v2 API"]
        if traces:
            sources.append("Cloud Logging (OTel)")
        if console_hits:
            sources.append("Cloud Logging (Console)")
        if combined_flows:
            sources.append("Cloud DNS / VPC Flow Logs")
        if audit:
            sources.append("Cloud Audit Log")
        if guardrails:
            sources.append("Model Armor")

        wl_id = _unique_workload_id(sname, pid, name_counts, used_ids)
        red_cnt = redacted_map.get(sname, 0)
        workloads.append(
            DiscoveredWorkload(
                id=wl_id,
                name=sname,
                resource_id=svc["id"],
                resource_type=svc.get("resource_type", "run.googleapis.com/Service"),
                location=loc,
                workload_kind=kind,
                is_agent=is_agent,
                is_multi_agent=is_multi,
                is_native_azure_ai=False,
                is_shadow_ai=is_shadow,
                discovery_sources=sources,
                models=sorted(models_set),
                providers=sorted(providers_set),
                tools_observed=sorted(tools_set),
                sub_agents=sorted(agents_set),
                managed_identity_roles=_coerce_roles(svc.get("roles") or []),
                app_insights_enabled=telemetry_ok,
                network_egress_hosts=egress_hosts,
                tokens_in_24h=tok_in,
                tokens_out_24h=tok_out,
                call_count_24h=max(len(traces), len(combined_flows), len(console_hits)),
                traces=traces,
                network_flows=combined_flows,
                raw_evidence={
                    "gcp_resource": {
                        **svc,
                        "roles": [r.model_dump() for r in _coerce_roles(svc.get("roles") or [])],
                        "fqdn": str(svc.get("uri") or "").replace("https://", "").rstrip("/"),
                        "diagnostic_settings_enabled": telemetry_ok,
                        "model_armor_templates": [g["name"] for g in guardrails],
                    },
                    "shadow_http_hits": shadow_hits[:10],
                    "console_ai_hits": console_hits[:10],
                    "network_flows": [f.model_dump() for f in combined_flows[:10]],
                    "collector_redacted_count": red_cnt,
                    **({"activity_audit": audit} if audit else {}),
                },
            )
        )

    # 5. GKE Clusters with GPU Node Pools (ignore plain non-GPU/non-AI infra clusters)
    for cl in control_plane.get("gke_clusters", []):
        pid = str(cl.get("project_id") or control_plane.get("project_id") or "")
        loc = str(cl.get("location") or "us-central1")
        cname = str(cl["name"])
        traces = _match_key(cname, traces_map)
        flows = _match_key(cname, egress_map)
        has_gpu = bool(cl.get("has_gpu_node_pools", False))
        if not (has_gpu or traces or flows):
            continue

        audit = activity_map.get(str(cl.get("id") or "").lower()) or activity_map.get(cname.lower())
        models_set, providers_set, tools_set, agents_set, tok_in, tok_out, is_agent, is_multi = _summarize_traces(traces)
        providers_set.add("gcp.gke")
        if not models_set and has_gpu:
            models_set.add("self-hosted-gpu-inference")

        sources = ["GKE Clusters API"]
        if traces:
            sources.append("Cloud Logging (OTel)")
        if flows:
            sources.append("Cloud DNS / VPC Flow Logs")
        if audit:
            sources.append("Cloud Audit Log")

        egress_hosts = sorted({f.tls_sni for f in flows if f.tls_sni})
        has_external_ai = any(any(dom in host for dom in ext_domains) for host in egress_hosts)

        wl_id = _unique_workload_id(cname, pid, name_counts, used_ids)
        workloads.append(
            DiscoveredWorkload(
                id=wl_id,
                name=cname,
                resource_id=cl["id"],
                resource_type=cl.get("resource_type", "container.googleapis.com/Cluster"),
                location=loc,
                workload_kind="MULTI_AGENT_SYSTEM" if is_multi else ("SINGLE_AGENT" if is_agent else "NON_AGENT_LLM_APP"),
                is_agent=is_agent,
                is_multi_agent=is_multi,
                is_native_azure_ai=False,
                is_shadow_ai=has_external_ai,
                discovery_sources=sources,
                models=sorted(models_set),
                providers=sorted(providers_set),
                tools_observed=sorted(tools_set),
                sub_agents=sorted(agents_set),
                app_insights_enabled=bool(traces) or bool(cl.get("workload_identity_pool")),
                network_egress_hosts=egress_hosts,
                tokens_in_24h=tok_in,
                tokens_out_24h=tok_out,
                call_count_24h=max(len(traces), len(flows)),
                traces=traces,
                network_flows=flows,
                raw_evidence={
                    "gcp_resource": {
                        **cl,
                        "fqdn": cl.get("endpoint", ""),
                        "vnet_subnet_id": cl.get("subnetwork", ""),
                        "diagnostic_settings_enabled": bool(traces),
                    },
                    **({"activity_audit": audit} if audit else {}),
                },
            )
        )

    return workloads
