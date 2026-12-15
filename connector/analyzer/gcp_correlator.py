"""
3-Layer GCP Telemetry Correlator (`connector/analyzer/gcp_correlator.py`).

Stitches Stage 1 (CAI + direct Vertex AI / Discovery Engine / Model Armor / Cloud Run v2
/ GKE GPU / IAM), Stage 2 (Cloud Logging Audit + OTel `gen_ai.*` spans + console hits),
and Stage 3 (Cloud DNS `dns_query` + VPC Flow egress) into unified
`DiscoveredWorkload` objects.
"""

from __future__ import annotations

import re
from typing import Any

from models import DiscoveredWorkload, NetworkFlowRecord, RoleAssignmentInfo, TraceExecution
from registry import DEFAULT_EXTERNAL_SHADOW_MODEL, get_external_ai_domains

_AI_ENV_HINT_RE = re.compile(
    r"(OPENAI|GROQ|ANTHROPIC|GEMINI|VERTEX|MODEL_ARMOR|LLM|AI_)",
    re.IGNORECASE,
)
_GPU_HINT_RE = re.compile(r"(nvidia|tesla|a100|h100|l4|t4|v100|gpu|accelerator)", re.IGNORECASE)
_SYNTHETIC_UNRESOLVED_HOSTS = {"external-443", "unresolved-443"}


def _normalize_match_token(value: str) -> str:
    return str(value or "").strip().rstrip("/").lower()


def _terminal_segment(value: str) -> str:
    norm = _normalize_match_token(value)
    return norm.rsplit("/", 1)[-1] if norm else ""


def _match_key(resource_name: str, mapping: dict[str, list[Any]]) -> list[Any]:
    """Exact normalized ID or `/`-delimited terminal segment match (never substring/prefix)."""
    if not resource_name or not mapping:
        return []
    if resource_name in mapping:
        return list(mapping[resource_name])
    target_norm = _normalize_match_token(resource_name)
    target_term = _terminal_segment(resource_name)
    out: list[Any] = []
    for k, vals in mapping.items():
        if not k:
            continue
        k_norm = _normalize_match_token(k)
        k_term = _terminal_segment(k)
        if k_norm == target_norm or (target_term and k_term == target_term):
            out.extend(vals)
    return out


def _build_lookup_index(mapping: dict[str, list[Any]]) -> dict[str, list[Any]]:
    """Pre-index telemetry map by normalized ID and terminal `/` segment for O(1) lookup."""
    idx: dict[str, list[Any]] = {}
    for k, vals in mapping.items():
        if not k or not vals:
            continue
        norm = _normalize_match_token(k)
        term = _terminal_segment(k)
        if norm:
            idx.setdefault(norm, []).extend(vals)
        if term and term != norm:
            idx.setdefault(term, []).extend(vals)
    return idx


def _lookup_indexed(resource_name: str, index: dict[str, list[Any]]) -> list[Any]:
    if not resource_name or not index:
        return []
    norm = _normalize_match_token(resource_name)
    term = _terminal_segment(resource_name)
    if norm in index:
        return list(index[norm])
    if term and term in index:
        return list(index[term])
    return []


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


def _norm_cai_id(resource_name: str) -> str:
    return re.sub(r"^//[^/]+/", "", str(resource_name or "").strip()).strip("/").lower()


def _extract_cai_project(item: dict[str, Any], fallback: str) -> str:
    name = str(item.get("name") or "")
    m = re.search(r"projects/([^/]+)", name)
    if m and not m.group(1).isdigit():
        return m.group(1)
    proj_raw = str(item.get("project") or item.get("project_number") or "").strip()
    if proj_raw:
        return proj_raw.removeprefix("projects/")
    if m:
        return m.group(1)
    return fallback


def _extract_cai_location(item: dict[str, Any], fallback: str = "global") -> str:
    loc = str(item.get("location") or "").strip()
    if loc:
        return loc
    name = str(item.get("name") or "")
    m = re.search(r"(?:locations|regions|zones)/([^/]+)", name)
    return m.group(1) if m else fallback


def _match_model_armor(
    project_id: str,
    location: str,
    templates: list[dict[str, Any]],
    floor_settings: list[dict[str, Any]],
    *,
    is_vertex_native: bool = False,
    explicit_refs: list[str] | None = None,
    text_hints: str = "",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Credit Model Armor ONLY on active floorSetting enforcement or explicit template binding."""
    ref_tokens = {str(r).strip().lower() for r in (explicit_refs or []) if str(r).strip()}
    ref_shorts = {r.rsplit("/", 1)[-1] for r in ref_tokens}
    low_hints = text_hints.lower()

    matched_templates: list[dict[str, Any]] = []
    seen_tpl_keys: set[str] = set()
    for tpl in templates:
        t_pid = str(tpl.get("project_id") or "")
        if t_pid and project_id and t_pid != project_id:
            continue
        t_id = str(tpl.get("id") or "").strip().lower()
        t_name = str(tpl.get("name") or "").strip().lower()
        dedupe_k = t_id or t_name
        if dedupe_k in seen_tpl_keys:
            continue
        if (
            (t_id and t_id in ref_tokens)
            or (t_name and (t_name in ref_tokens or t_name in ref_shorts))
            or (t_id and t_id in low_hints)
            or (t_name and f"templates/{t_name}" in low_hints)
        ):
            seen_tpl_keys.add(dedupe_k)
            matched_templates.append(tpl)

    active_floors: list[dict[str, Any]] = []
    if is_vertex_native:
        for fs in floor_settings:
            if not fs.get("active_enforcement"):
                continue
            fs_pid = str(fs.get("project_id") or "")
            fs_scope = str(fs.get("scope") or "")
            scope_matches = (fs_pid == project_id) or fs_scope.startswith(("folders/", "organizations/"))
            if not scope_matches:
                continue
            integrated = [str(s).upper() for s in (fs.get("integrated_services") or [])]
            if not integrated or "AI_PLATFORM" in integrated:
                active_floors.append(fs)

    return matched_templates, active_floors


def _match_api_gateways(
    project_id: str,
    api_gateways: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    return [
        gw
        for gw in api_gateways
        if not gw.get("project_id") or gw.get("project_id") == project_id or str(gw.get("project_id", "")).isdigit()
    ]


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


def _clean_egress_hosts(flows: list[NetworkFlowRecord], shadow_hits: list[dict[str, Any]]) -> list[str]:
    hosts = {
        f.tls_sni
        for f in flows
        if f.tls_sni and f.tls_sni.lower() not in _SYNTHETIC_UNRESOLVED_HOSTS
    } | {str(h.get("domain") or "") for h in shadow_hits if h.get("domain")}
    return sorted(h for h in hosts if h)


def correlate_gcp_inventory(
    control_plane: dict[str, Any],
    app_logs: dict[str, Any],
    net_flows: dict[str, Any],
) -> list[DiscoveredWorkload]:
    """Correlate Stage 1-3 GCP signals into `DiscoveredWorkload` inventory."""
    workloads: list[DiscoveredWorkload] = []

    traces_idx = _build_lookup_index(app_logs.get("traces_by_workload", {}))
    shadow_idx = _build_lookup_index(app_logs.get("shadow_http_hits", {}))
    console_idx = _build_lookup_index(app_logs.get("console_ai_hits", {}))
    activity_map: dict[str, dict[str, Any]] = app_logs.get("activity_by_resource", {})
    redacted_map: dict[str, int] = app_logs.get("collector_redacted_counts", {})

    egress_idx = _build_lookup_index(net_flows.get("egress_by_workload", {}))
    dns_flows: list[NetworkFlowRecord] = net_flows.get("dns_flows", [])
    vpc_flows: list[NetworkFlowRecord] = net_flows.get("vpc_flows", [])
    all_net_flows = [*dns_flows, *vpc_flows]
    flows_by_subnet: dict[str, list[NetworkFlowRecord]] = {}
    for nf in all_net_flows:
        if nf.src_subnet:
            flows_by_subnet.setdefault(nf.src_subnet.lower(), []).append(nf)

    model_armor_templates = list(control_plane.get("model_armor_templates") or [])
    model_armor_floors = list(control_plane.get("model_armor_floor_settings") or [])
    data_stores = list(control_plane.get("data_stores") or [])
    ds_by_project: dict[str, list[dict[str, Any]]] = {}
    for ds in data_stores:
        ds_by_project.setdefault(str(ds.get("project_id") or ""), []).append(ds)

    cai_resources = list(control_plane.get("cai_resources") or [])
    api_gateways: list[dict[str, Any]] = []
    for item in cai_resources:
        atype = str(item.get("assetType") or "")
        if atype.startswith(("apigateway.googleapis.com/", "apigee.googleapis.com/")):
            api_gateways.append(
                {
                    "id": str(item.get("name") or ""),
                    "name": _terminal_segment(str(item.get("name") or "")) or str(item.get("displayName") or ""),
                    "asset_type": atype,
                    "project_id": _extract_cai_project(item, str(control_plane.get("project_id") or "")),
                    "location": _extract_cai_location(item),
                }
            )

    ext_domains = get_external_ai_domains()

    # Count names across deduplicated candidate GCP AI resources for unique ID assignment
    name_counts: dict[str, int] = {}
    pre_seen_norm: set[str] = set()
    pre_seen_tls: set[tuple[str, str, str]] = set()
    for group_key, default_rtype in (
        ("vertex_reasoning_engines", "aiplatform.googleapis.com/ReasoningEngine"),
        ("vertex_endpoints", "aiplatform.googleapis.com/Endpoint"),
        ("discovery_engines", "discoveryengine.googleapis.com/Engine"),
        ("cloud_run_services", "run.googleapis.com/Service"),
        ("gke_clusters", "container.googleapis.com/Cluster"),
    ):
        for item in control_plane.get(group_key, []):
            nm = str(item.get("name") or "")
            if nm:
                name_counts[nm] = name_counts.get(nm, 0) + 1
            norm = _norm_cai_id(str(item.get("id") or ""))
            if norm:
                pre_seen_norm.add(norm)
            rtype = str(item.get("resource_type") or default_rtype).lower()
            loc = str(item.get("location") or "").lower()
            short = str(item.get("resource_short_name") or nm).lower()
            if rtype and short:
                pre_seen_tls.add((rtype, loc, short))
    for item in cai_resources:
        raw_name = str(item.get("name") or "").strip()
        atype = str(item.get("assetType") or "").strip()
        if not raw_name or not atype:
            continue
        if atype.startswith(("apigateway.googleapis.com/", "apigee.googleapis.com/")):
            continue
        if atype in ("compute.googleapis.com/Subnetwork", "discoveryengine.googleapis.com/DataStore"):
            continue
        norm = _norm_cai_id(raw_name)
        loc = _extract_cai_location(item, "global").lower()
        short = _terminal_segment(raw_name)
        if norm in pre_seen_norm or (atype.lower(), loc, short) in pre_seen_tls:
            continue
        pre_seen_norm.add(norm)
        if short:
            pre_seen_tls.add((atype.lower(), loc, short))
        nm = str(item.get("displayName") or short)
        if nm:
            name_counts[nm] = name_counts.get(nm, 0) + 1
    used_ids: set[str] = set()

    seen_norm_ids: set[str] = set()
    seen_type_loc_short: set[tuple[str, str, str]] = set()

    def _register_direct(rid: str, rtype: str, loc: str, short_name: str) -> None:
        norm = _norm_cai_id(rid)
        if norm:
            seen_norm_ids.add(norm)
        if rtype and short_name:
            seen_type_loc_short.add((rtype.lower(), loc.lower(), short_name.lower()))

    # 1. Vertex AI Endpoints (Managed Model Service)
    for ep in control_plane.get("vertex_endpoints", []):
        pid = str(ep.get("project_id") or control_plane.get("project_id") or "")
        loc = str(ep.get("location") or "us-central1")
        ep_id_low = str(ep.get("id") or "").lower()
        short = str(ep.get("resource_short_name") or ep["name"]).lower()
        _register_direct(str(ep.get("id") or ""), "aiplatform.googleapis.com/Endpoint", loc, short)

        audit = activity_map.get(ep_id_low) or activity_map.get(short)
        matched_tpls, active_floors = _match_model_armor(
            pid,
            loc,
            model_armor_templates,
            model_armor_floors,
            is_vertex_native=True,
            explicit_refs=ep.get("referenced_model_armor_templates") or [],
            text_hints=str(ep.get("labels") or ""),
        )
        matched_gws = _match_api_gateways(pid, api_gateways)

        sources = ["Vertex AI Regional API"]
        if ep.get("logging_enabled") or (audit and audit.get("data_access_observed")):
            sources.append("Vertex RequestResponse Logging")
        if audit:
            sources.append("Cloud Audit Log")
        if matched_tpls or active_floors:
            sources.append("Model Armor")
        if matched_gws:
            sources.append("API Gateway / Apigee")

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
                managed_identity_roles=_coerce_roles(ep.get("roles") or []),
                app_insights_enabled=bool(ep.get("logging_enabled")),
                local_auth_enabled=False,
                raw_evidence={
                    "gcp_resource": {
                        **ep,
                        "roles": [r.model_dump() for r in _coerce_roles(ep.get("roles") or [])],
                        "diagnostic_settings_enabled": bool(ep.get("logging_enabled")),
                        "model_armor_templates": [g["name"] for g in matched_tpls],
                        "model_armor_floor_settings": [fs["name"] for fs in active_floors],
                        "api_gateways": matched_gws,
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
        _register_direct(str(re_item.get("id") or ""), "aiplatform.googleapis.com/ReasoningEngine", loc, short)

        traces = _lookup_indexed(re_name, traces_idx) or _lookup_indexed(short, traces_idx)
        shadow_hits = _lookup_indexed(re_name, shadow_idx) or _lookup_indexed(short, shadow_idx)
        console_hits = _lookup_indexed(re_name, console_idx) or _lookup_indexed(short, console_idx)
        flows = _lookup_indexed(re_name, egress_idx) or _lookup_indexed(short, egress_idx)
        audit = activity_map.get(str(re_item.get("id") or "").lower()) or activity_map.get(short)
        hints_blob = " ".join(
            [
                str(re_item.get("labels") or ""),
                *(str(c.get("log") or "") for c in console_hits),
                *(sp.tool_args or "" for tr in traces for sp in tr.spans),
            ]
        )
        matched_tpls, active_floors = _match_model_armor(
            pid,
            loc,
            model_armor_templates,
            model_armor_floors,
            is_vertex_native=True,
            explicit_refs=re_item.get("referenced_model_armor_templates") or [],
            text_hints=hints_blob,
        )
        matched_gws = _match_api_gateways(pid, api_gateways)

        models_set, providers_set, tools_set, agents_set, tok_in, tok_out, _, is_multi = _summarize_traces(traces)
        providers_set.add("gcp.vertex.agent_engine")
        if re_item.get("class_methods"):
            tools_set.update(str(m) for m in re_item["class_methods"])
        if not models_set:
            models_set.add("gemini-2.5-flash")

        egress_hosts = _clean_egress_hosts(flows, shadow_hits)
        has_external_ai = any(any(dom in host for dom in ext_domains) for host in egress_hosts)
        if has_external_ai:
            providers_set.add("external.ai")

        sources = ["Vertex AI Regional API"]
        if re_item.get("git_repository_link"):
            sources.append("Developer Connect Git")
        if traces:
            sources.append("Cloud Logging (OTel)")
        if console_hits:
            sources.append("Cloud Logging (Console)")
        if flows:
            sources.append("Cloud DNS / VPC Flow Logs")
        if audit:
            sources.append("Cloud Audit Log")
        if matched_tpls or active_floors:
            sources.append("Model Armor")
        if matched_gws:
            sources.append("API Gateway / Apigee")

        telemetry_ok = bool(traces) or bool(audit and audit.get("data_access_observed"))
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
                app_insights_enabled=telemetry_ok,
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
                        "diagnostic_settings_enabled": telemetry_ok,
                        "model_armor_templates": [g["name"] for g in matched_tpls],
                        "model_armor_floor_settings": [fs["name"] for fs in active_floors],
                        "api_gateways": matched_gws,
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
        _register_direct(str(eng.get("id") or ""), "discoveryengine.googleapis.com/Engine", loc, ename)

        audit = activity_map.get(str(eng.get("id") or "").lower()) or activity_map.get(ename.lower())
        matched_tpls, active_floors = _match_model_armor(
            pid,
            loc,
            model_armor_templates,
            model_armor_floors,
            is_vertex_native=True,
            explicit_refs=eng.get("referenced_model_armor_templates") or [],
        )
        matched_gws = _match_api_gateways(pid, api_gateways)

        eng_ds_ids = {str(x) for x in (eng.get("data_store_ids") or []) if x}
        linked_ds = [
            ds
            for ds in ds_by_project.get(pid, [])
            if ds.get("name") in eng_ds_ids or ds.get("id") in eng_ds_ids
        ]
        sol = str(eng.get("solution_type") or "").upper()
        is_chat = "CHAT" in sol or bool(eng.get("chat_engine_config"))

        sources = ["Discovery Engine API"]
        if audit:
            sources.append("Cloud Audit Log")
        if matched_tpls or active_floors:
            sources.append("Model Armor")
        if matched_gws:
            sources.append("API Gateway / Apigee")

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
                        "model_armor_templates": [g["name"] for g in matched_tpls],
                        "model_armor_floor_settings": [fs["name"] for fs in active_floors],
                        "api_gateways": matched_gws,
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
        _register_direct(str(svc.get("id") or ""), "run.googleapis.com/Service", loc, sname)

        svc_labels = {str(k).lower(): str(v).lower() for k, v in (svc.get("labels") or {}).items()}
        if svc_labels.get("aispm-role") == "scanner":
            continue

        traces = sorted(
            _lookup_indexed(sname, traces_idx),
            key=lambda t: (t.span_count, t.spans[0].timestamp if t.spans else ""),
            reverse=True,
        )
        shadow_hits = _lookup_indexed(sname, shadow_idx)
        console_hits = _lookup_indexed(sname, console_idx)
        flows = _lookup_indexed(sname, egress_idx)
        env_names = [str(e) for e in (svc.get("env_var_names") or [])]
        has_ai_env = any(_AI_ENV_HINT_RE.search(e) for e in env_names)
        has_ai_label = "workload" in svc_labels or "ai-workload" in svc_labels

        if not (traces or shadow_hits or console_hits or flows or has_ai_env or has_ai_label):
            continue

        audit = activity_map.get(str(svc.get("id") or "").lower()) or activity_map.get(sname.lower())
        hints_blob = " ".join(
            [
                str(svc.get("labels") or ""),
                *(str(c.get("log") or "") for c in console_hits),
                *(sp.tool_args or "" for tr in traces for sp in tr.spans),
            ]
        )
        matched_tpls, active_floors = _match_model_armor(
            pid,
            loc,
            model_armor_templates,
            model_armor_floors,
            is_vertex_native=False,
            explicit_refs=svc.get("referenced_model_armor_templates") or [],
            text_hints=hints_blob,
        )
        matched_gws = _match_api_gateways(pid, api_gateways)
        models_set, providers_set, tools_set, agents_set, tok_in, tok_out, is_agent, is_multi = _summarize_traces(traces)

        subnet_name = _extract_subnet_name(str(svc.get("vpc_subnet_id") or ""))
        combined_flows = list(flows)
        if subnet_name and subnet_name in flows_by_subnet:
            seen_flow_keys = {(f.timestamp, f.dst_ip, f.tls_sni) for f in combined_flows}
            for nf in flows_by_subnet[subnet_name][:8]:
                fk = (nf.timestamp, nf.dst_ip, nf.tls_sni)
                if fk not in seen_flow_keys:
                    seen_flow_keys.add(fk)
                    combined_flows.append(nf)
                if len(combined_flows) >= len(flows) + 4:
                    break

        egress_hosts = _clean_egress_hosts(combined_flows, shadow_hits)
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
        if matched_tpls or active_floors:
            sources.append("Model Armor")
        if matched_gws:
            sources.append("API Gateway / Apigee")

        wl_id = _unique_workload_id(sname, pid, name_counts, used_ids)
        red_cnt = redacted_map.get(sname, 0)
        fqdn = str(svc.get("uri") or "").replace("https://", "").rstrip("/")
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
                        "fqdn": fqdn,
                        "diagnostic_settings_enabled": telemetry_ok,
                        "model_armor_templates": [g["name"] for g in matched_tpls],
                        "model_armor_floor_settings": [fs["name"] for fs in active_floors],
                        "api_gateways": matched_gws,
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
        _register_direct(str(cl.get("id") or ""), "container.googleapis.com/Cluster", loc, cname)

        traces = _lookup_indexed(cname, traces_idx)
        flows = _lookup_indexed(cname, egress_idx)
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

        egress_hosts = _clean_egress_hosts(flows, [])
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

    # 6. Cloud Asset Inventory (CAI) catch-all for Cloud Functions, Cloud Run Jobs,
    # Vertex CustomJob/PipelineJob/NotebookRuntime, GCE GPU VMs, and out-of-region assets
    for item in cai_resources:
        raw_name = str(item.get("name") or "").strip()
        atype = str(item.get("assetType") or "").strip()
        if not raw_name or not atype:
            continue
        if atype.startswith(("apigateway.googleapis.com/", "apigee.googleapis.com/")):
            continue
        if atype in ("compute.googleapis.com/Subnetwork", "discoveryengine.googleapis.com/DataStore"):
            continue

        norm_id = _norm_cai_id(raw_name)
        loc = _extract_cai_location(item, "global")
        short = _terminal_segment(raw_name)
        display_name = str(item.get("displayName") or short or raw_name).strip()
        if norm_id in seen_norm_ids:
            continue
        if (atype.lower(), loc.lower(), short) in seen_type_loc_short:
            continue
        seen_norm_ids.add(norm_id)
        if short:
            seen_type_loc_short.add((atype.lower(), loc.lower(), short))

        pid = _extract_cai_project(item, str(control_plane.get("project_id") or ""))
        labels = item.get("labels") if isinstance(item.get("labels"), dict) else {}
        low_labels = {str(k).lower(): str(v).lower() for k, v in labels.items()}
        add_attrs = item.get("additionalAttributes") if isinstance(item.get("additionalAttributes"), dict) else {}
        attrs_blob = f"{add_attrs} {item.get('description') or ''} {labels}"

        traces = _lookup_indexed(display_name, traces_idx) or _lookup_indexed(short, traces_idx)
        shadow_hits = _lookup_indexed(display_name, shadow_idx) or _lookup_indexed(short, shadow_idx)
        console_hits = _lookup_indexed(display_name, console_idx) or _lookup_indexed(short, console_idx)
        flows = _lookup_indexed(display_name, egress_idx) or _lookup_indexed(short, egress_idx)
        audit = activity_map.get(norm_id) or activity_map.get(short)

        is_vertex_job = atype in {
            "aiplatform.googleapis.com/CustomJob",
            "aiplatform.googleapis.com/PipelineJob",
            "aiplatform.googleapis.com/NotebookRuntime",
            "aiplatform.googleapis.com/Model",
            "aiplatform.googleapis.com/Endpoint",
            "aiplatform.googleapis.com/ReasoningEngine",
            "discoveryengine.googleapis.com/Engine",
        }
        is_serverless_fn_or_job = atype in {
            "cloudfunctions.googleapis.com/Function",
            "cloudfunctions.googleapis.com/CloudFunction",
            "run.googleapis.com/Job",
            "run.googleapis.com/Service",
        }
        is_compute_vm = atype == "compute.googleapis.com/Instance"
        is_gke_cluster = atype == "container.googleapis.com/Cluster"

        has_gpu_attr = bool(
            add_attrs.get("guestAccelerators")
            or _GPU_HINT_RE.search(attrs_blob)
        )
        has_ai_signal = bool(
            traces
            or shadow_hits
            or console_hits
            or flows
            or "workload" in low_labels
            or "ai-workload" in low_labels
            or _AI_ENV_HINT_RE.search(attrs_blob)
        )

        if is_compute_vm and not (has_gpu_attr or has_ai_signal):
            continue
        if is_gke_cluster and not (has_gpu_attr or traces or flows):
            continue
        if is_serverless_fn_or_job and not has_ai_signal:
            continue
        if not (is_vertex_job or is_serverless_fn_or_job or is_compute_vm or is_gke_cluster):
            continue

        models_set, providers_set, tools_set, agents_set, tok_in, tok_out, is_agent, is_multi = _summarize_traces(traces)
        egress_hosts = _clean_egress_hosts(flows, shadow_hits)
        has_external_ai = any(any(dom in host for dom in ext_domains) for host in egress_hosts)
        if has_external_ai:
            providers_set.add("external.ai")

        is_vertex_native = atype.startswith(("aiplatform.googleapis.com/", "discoveryengine.googleapis.com/"))
        matched_tpls, active_floors = _match_model_armor(
            pid,
            loc,
            model_armor_templates,
            model_armor_floors,
            is_vertex_native=is_vertex_native,
            text_hints=attrs_blob,
        )
        matched_gws = _match_api_gateways(pid, api_gateways)

        if atype in ("aiplatform.googleapis.com/Endpoint", "aiplatform.googleapis.com/Model"):
            wk_kind = "NATIVE_MODEL_SERVICE"
            providers_set.add("gcp.vertex.ai")
            if not models_set:
                models_set.add(display_name)
        elif atype == "aiplatform.googleapis.com/ReasoningEngine":
            wk_kind = "MULTI_AGENT_SYSTEM" if is_multi else "SINGLE_AGENT"
            is_agent = True
            providers_set.add("gcp.vertex.agent_engine")
            if not models_set:
                models_set.add("gemini-2.5-flash")
        elif atype in (
            "aiplatform.googleapis.com/CustomJob",
            "aiplatform.googleapis.com/PipelineJob",
            "aiplatform.googleapis.com/NotebookRuntime",
        ):
            wk_kind = "MULTI_AGENT_SYSTEM" if is_multi else ("SINGLE_AGENT" if is_agent else "NON_AGENT_LLM_APP")
            providers_set.add("gcp.vertex.ai")
            if not models_set:
                models_set.add(f"vertex-{short or atype.rsplit('/', 1)[-1].lower()}")
        elif is_compute_vm or is_gke_cluster:
            wk_kind = "MULTI_AGENT_SYSTEM" if is_multi else ("SINGLE_AGENT" if is_agent else "NON_AGENT_LLM_APP")
            providers_set.add("gcp.gke" if is_gke_cluster else "gcp.compute")
            if not models_set:
                models_set.add("self-hosted-gpu-inference")
        else:
            providers_set.add(
                "gcp.cloud_functions"
                if atype.startswith("cloudfunctions.googleapis.com/")
                else ("gcp.cloud_run" if atype.startswith("run.googleapis.com/") else "gcp.discovery_engine")
            )
            if is_multi:
                wk_kind = "MULTI_AGENT_SYSTEM"
            elif is_agent:
                wk_kind = "SINGLE_AGENT"
            elif has_external_ai and not traces:
                wk_kind = "STEALTH_SHADOW_LLM"
            else:
                wk_kind = "NON_AGENT_LLM_APP"
            if not models_set:
                models_set.add(DEFAULT_EXTERNAL_SHADOW_MODEL if has_external_ai else "gemini-2.5-flash")

        telemetry_ok = bool(traces) or bool(audit and audit.get("data_access_observed"))
        is_shadow = has_external_ai or (not telemetry_ok and wk_kind != "NATIVE_MODEL_SERVICE")

        sources = ["Cloud Asset Inventory"]
        if traces:
            sources.append("Cloud Logging (OTel)")
        if console_hits:
            sources.append("Cloud Logging (Console)")
        if flows:
            sources.append("Cloud DNS / VPC Flow Logs")
        if audit:
            sources.append("Cloud Audit Log")
        if matched_tpls or active_floors:
            sources.append("Model Armor")
        if matched_gws:
            sources.append("API Gateway / Apigee")

        wl_id = _unique_workload_id(display_name, pid, name_counts, used_ids)
        red_cnt = redacted_map.get(display_name, 0) + redacted_map.get(short, 0)
        workloads.append(
            DiscoveredWorkload(
                id=wl_id,
                name=display_name,
                resource_id=norm_id or raw_name,
                resource_type=atype,
                location=loc,
                workload_kind=wk_kind,
                is_agent=is_agent,
                is_multi_agent=is_multi,
                is_native_azure_ai=False,
                is_shadow_ai=is_shadow,
                discovery_sources=sources,
                models=sorted(models_set),
                providers=sorted(providers_set),
                tools_observed=sorted(tools_set),
                sub_agents=sorted(agents_set),
                app_insights_enabled=telemetry_ok,
                network_egress_hosts=egress_hosts,
                tokens_in_24h=tok_in,
                tokens_out_24h=tok_out,
                call_count_24h=max(len(traces), len(flows), len(console_hits)),
                traces=traces,
                network_flows=flows,
                raw_evidence={
                    "gcp_resource": {
                        "id": raw_name,
                        "name": display_name,
                        "project_id": pid,
                        "location": loc,
                        "resource_type": atype,
                        "labels": labels,
                        "additional_attributes": add_attrs,
                        "diagnostic_settings_enabled": telemetry_ok,
                        "model_armor_templates": [g["name"] for g in matched_tpls],
                        "model_armor_floor_settings": [fs["name"] for fs in active_floors],
                        "api_gateways": matched_gws,
                    },
                    "shadow_http_hits": shadow_hits[:10],
                    "console_ai_hits": console_hits[:10],
                    "collector_redacted_count": red_cnt,
                    **({"activity_audit": audit} if audit else {}),
                },
            )
        )

    return workloads
