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
from registry import (
    DEFAULT_EXTERNAL_SHADOW_MODEL,
    GCP_AI_INVOCATION_ROLES,
    ML_CONTAINER_IMAGE_MARKERS,
    get_external_ai_domains,
)

_AI_ENV_HINT_RE = re.compile(
    r"(OPENAI|GROQ|ANTHROPIC|GEMINI|VERTEX|MODEL_ARMOR|LLM|AI_|MCP_)",
    re.IGNORECASE,
)
_GPU_HINT_RE = re.compile(r"(nvidia|tesla|a100|h100|l4|t4|v100|gpu|accelerator)", re.IGNORECASE)
_SYNTHETIC_UNRESOLVED_HOSTS = {"external-443", "unresolved-443"}


def _has_ai_execution_role(raw_roles: list[Any]) -> bool:
    for r in raw_roles or []:
        rname = r.role_name if isinstance(r, RoleAssignmentInfo) else str((r or {}).get("role_name") or "")
        if rname.strip().lower() in GCP_AI_INVOCATION_ROLES:
            return True
    return False


def _has_ml_image(images: list[str] | None) -> bool:
    blob = " ".join(str(img or "") for img in (images or [])).lower()
    return any(marker in blob for marker in ML_CONTAINER_IMAGE_MARKERS)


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


def _match_scc_findings(
    rid: str,
    short_name: str,
    scc_findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    if not scc_findings:
        return []
    r_norm = _norm_cai_id(rid)
    s_low = str(short_name or "").strip().lower()
    matched: list[dict[str, Any]] = []
    for f in scc_findings:
        res_name = _norm_cai_id(str(f.get("resource_name") or ""))
        if not res_name:
            continue
        if (r_norm and (r_norm == res_name or res_name.endswith(f"/{s_low}"))) or (s_low and _terminal_segment(res_name) == s_low):
            matched.append(f)
    return matched


def _match_metric_entry(
    rid: str,
    short_name: str,
    metrics_by_resource: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    if not metrics_by_resource:
        return {}
    s_low = str(short_name or "").strip().lower()
    r_term = _terminal_segment(rid)
    return (
        metrics_by_resource.get(s_low)
        or metrics_by_resource.get(r_term)
        or metrics_by_resource.get(_normalize_match_token(rid))
        or {}
    )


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
    managed_ai_usage: dict[str, dict[str, Any]] = app_logs.get("managed_ai_usage", {})
    metrics_map: dict[str, dict[str, Any]] = app_logs.get("metrics_by_resource", {})
    redacted_map: dict[str, int] = app_logs.get("collector_redacted_counts", {})

    egress_idx = _build_lookup_index(net_flows.get("egress_by_workload", {}))
    dns_flows: list[NetworkFlowRecord] = net_flows.get("dns_flows", [])
    vpc_flows: list[NetworkFlowRecord] = net_flows.get("vpc_flows", [])
    nat_flows: list[NetworkFlowRecord] = net_flows.get("nat_flows", [])
    fw_flows: list[NetworkFlowRecord] = net_flows.get("firewall_flows", [])
    all_net_flows = [*dns_flows, *vpc_flows, *nat_flows, *fw_flows]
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

    vpc_sc_perimeters: dict[str, dict[str, Any]] = dict(control_plane.get("vpc_sc_perimeters") or {})
    org_policies = list(control_plane.get("org_policies") or [])
    enforced_org_policies = [p for p in org_policies if p.get("enforced")]
    scc_findings = list(control_plane.get("scc_findings") or [])
    cai_feeds = list(control_plane.get("cai_feeds") or [])
    project_audit_configs: dict[str, dict[str, Any]] = dict(control_plane.get("project_audit_configs") or {})

    cai_resources = list(control_plane.get("cai_resources") or [])
    api_gateways: list[dict[str, Any]] = []
    vertex_knowledge_by_proj: dict[str, list[dict[str, Any]]] = {}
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
        elif atype in (
            "aiplatform.googleapis.com/Index",
            "aiplatform.googleapis.com/Dataset",
            "aiplatform.googleapis.com/Featurestore",
            "aiplatform.googleapis.com/FeatureOnlineStore",
        ):
            k_pid = _extract_cai_project(item, str(control_plane.get("project_id") or ""))
            vertex_knowledge_by_proj.setdefault(k_pid, []).append(
                {
                    "name": str(item.get("displayName") or _terminal_segment(str(item.get("name") or ""))),
                    "asset_type": atype,
                    "id": str(item.get("name") or ""),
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
        ("discovery_agents", "discoveryengine.googleapis.com/Agent"),
        ("cloud_run_services", "run.googleapis.com/Service"),
        ("cloud_functions", "cloudfunctions.googleapis.com/Function"),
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
        if atype.startswith(("apigateway.googleapis.com/", "apigee.googleapis.com/", "dns.googleapis.com/")):
            continue
        if atype in (
            "compute.googleapis.com/Subnetwork",
            "compute.googleapis.com/Network",
            "compute.googleapis.com/Firewall",
            "compute.googleapis.com/FirewallPolicy",
            "compute.googleapis.com/Router",
            "compute.googleapis.com/ForwardingRule",
            "compute.googleapis.com/NetworkAttachment",
            "compute.googleapis.com/ServiceAttachment",
            "discoveryengine.googleapis.com/DataStore",
            "artifactregistry.googleapis.com/Repository",
        ):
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
    claimed_telemetry_keys: set[str] = set()

    def _register_direct(rid: str, rtype: str, loc: str, short_name: str, *, display_name: str = "") -> None:
        norm = _norm_cai_id(rid)
        if norm:
            seen_norm_ids.add(norm)
        if rtype and short_name:
            seen_type_loc_short.add((rtype.lower(), loc.lower(), short_name.lower()))
        for tok in (short_name, display_name, _terminal_segment(rid)):
            clean_tok = _normalize_match_token(tok)
            if clean_tok:
                claimed_telemetry_keys.add(clean_tok)

    def _governance_meta(pid: str, rid: str, short_name: str) -> dict[str, Any]:
        peri = vpc_sc_perimeters.get(pid) or {}
        metric = _match_metric_entry(rid, short_name, metrics_map)
        return {
            "vpc_sc_protected": bool(peri.get("protected", False)),
            "vpc_sc_perimeter": str(peri.get("name") or ""),
            "org_policies": [p["constraint"] for p in enforced_org_policies if not p.get("scope", "").startswith("projects/") or p["scope"] == f"projects/{pid}"][:10],
            "cai_feeds_count": len(cai_feeds),
            "scc_findings": _match_scc_findings(rid, short_name, scc_findings),
            "audit_config_data_access": bool(project_audit_configs.get(pid, {}).get("aiplatform_data_access", False)),
            "monitoring_call_count_24h": int(metric.get("call_count_24h") or 0),
            "last_metric_ts": str(metric.get("last_metric_ts") or ""),
        }

    # 1. Vertex AI Endpoints (Managed Model Service)
    for ep in control_plane.get("vertex_endpoints", []):
        pid = str(ep.get("project_id") or control_plane.get("project_id") or "")
        loc = str(ep.get("location") or "us-central1")
        ep_id_low = str(ep.get("id") or "").lower()
        short = str(ep.get("resource_short_name") or ep["name"]).lower()
        _register_direct(
            str(ep.get("id") or ""),
            "aiplatform.googleapis.com/Endpoint",
            loc,
            short,
            display_name=str(ep.get("name") or ""),
        )

        audit = activity_map.get(ep_id_low) or activity_map.get(short)
        gov = _governance_meta(pid, str(ep.get("id") or ""), short)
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
        if gov["monitoring_call_count_24h"] > 0:
            sources.append("Cloud Monitoring")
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
                cloud="gcp",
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
                call_count_24h=int(gov.get("monitoring_call_count_24h") or 0),
                raw_evidence={
                    "gcp_resource": {
                        **ep,
                        "roles": [r.model_dump() for r in _coerce_roles(ep.get("roles") or [])],
                        "diagnostic_settings_enabled": bool(ep.get("logging_enabled")),
                        "model_armor_templates": [g["name"] for g in matched_tpls],
                        "model_armor_floor_settings": [fs["name"] for fs in active_floors],
                        "api_gateways": matched_gws,
                        "vertex_knowledge_assets": vertex_knowledge_by_proj.get(pid, []),
                        **gov,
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
        _register_direct(
            str(re_item.get("id") or ""),
            "aiplatform.googleapis.com/ReasoningEngine",
            loc,
            short,
            display_name=re_name,
        )

        traces = _lookup_indexed(re_name, traces_idx) or _lookup_indexed(short, traces_idx)
        shadow_hits = _lookup_indexed(re_name, shadow_idx) or _lookup_indexed(short, shadow_idx)
        console_hits = _lookup_indexed(re_name, console_idx) or _lookup_indexed(short, console_idx)
        flows = _lookup_indexed(re_name, egress_idx) or _lookup_indexed(short, egress_idx)
        audit = activity_map.get(str(re_item.get("id") or "").lower()) or activity_map.get(short)
        gov = _governance_meta(pid, str(re_item.get("id") or ""), short)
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
        if gov["monitoring_call_count_24h"] > 0:
            sources.append("Cloud Monitoring")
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
                cloud="gcp",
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
                call_count_24h=max(len(traces), len(flows), len(console_hits), int(gov.get("monitoring_call_count_24h") or 0)),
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
                        "vertex_knowledge_assets": vertex_knowledge_by_proj.get(pid, []),
                        **gov,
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
        _register_direct(
            str(eng.get("id") or ""),
            "discoveryengine.googleapis.com/Engine",
            loc,
            ename,
            display_name=str(eng.get("display_name") or ename),
        )

        audit = activity_map.get(str(eng.get("id") or "").lower()) or activity_map.get(ename.lower())
        gov = _governance_meta(pid, str(eng.get("id") or ""), ename)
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
        de_telemetry_ok = (
            bool(eng.get("observability_enabled"))
            or bool(audit and audit.get("data_access_observed"))
            or bool(project_audit_configs.get(pid, {}).get("discoveryengine_data_access", False))
        )

        sources = ["Discovery Engine API"]
        if eng.get("observability_enabled"):
            sources.append("Discovery Engine ObservabilityConfig")
        if audit:
            sources.append("Cloud Audit Log")
        if matched_tpls or active_floors:
            sources.append("Model Armor")
        if matched_gws or eng.get("agent_gateway"):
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
                cloud="gcp",
                is_agent=is_chat,
                is_multi_agent=False,
                is_native_azure_ai=False,
                is_shadow_ai=False,
                discovery_sources=sources,
                models=["gemini-2.5-flash"],
                providers=["gcp.discovery_engine"],
                tools_observed=["discovery_datastore_search"] if linked_ds else [],
                app_insights_enabled=de_telemetry_ok,
                raw_evidence={
                    "gcp_resource": {
                        **eng,
                        "diagnostic_settings_enabled": de_telemetry_ok,
                        "data_stores": linked_ds,
                        "model_armor_templates": [g["name"] for g in matched_tpls],
                        "model_armor_floor_settings": [fs["name"] for fs in active_floors],
                        "api_gateways": matched_gws,
                        "vertex_knowledge_assets": vertex_knowledge_by_proj.get(pid, []),
                        **gov,
                    },
                    **({"activity_audit": audit} if audit else {}),
                },
            )
        )

    # 3b. Gemini Enterprise Published Agents (Discovery Engine v1alpha)
    for ag in control_plane.get("discovery_agents", []):
        pid = str(ag.get("project_id") or control_plane.get("project_id") or "")
        loc = str(ag.get("location") or "global")
        ag_name = str(ag["name"])
        ag_short = str(ag.get("resource_short_name") or ag_name).lower()
        _register_direct(
            str(ag.get("id") or ""),
            "discoveryengine.googleapis.com/Agent",
            loc,
            ag_short,
            display_name=ag_name,
        )

        traces = _lookup_indexed(ag_name, traces_idx) or _lookup_indexed(ag_short, traces_idx)
        shadow_hits = _lookup_indexed(ag_name, shadow_idx) or _lookup_indexed(ag_short, shadow_idx)
        console_hits = _lookup_indexed(ag_name, console_idx) or _lookup_indexed(ag_short, console_idx)
        flows = _lookup_indexed(ag_name, egress_idx) or _lookup_indexed(ag_short, egress_idx)
        audit = activity_map.get(str(ag.get("id") or "").lower()) or activity_map.get(ag_short)
        gov = _governance_meta(pid, str(ag.get("id") or ""), ag_short)
        matched_tpls, active_floors = _match_model_armor(
            pid,
            loc,
            model_armor_templates,
            model_armor_floors,
            is_vertex_native=True,
        )
        matched_gws = _match_api_gateways(pid, api_gateways)

        ag_ds_ids = {str(x) for x in (ag.get("data_store_ids") or []) if x}
        linked_ds = [
            ds
            for ds in ds_by_project.get(pid, [])
            if ds.get("name") in ag_ds_ids or ds.get("id") in ag_ds_ids
        ]
        models_set, providers_set, tools_set, agents_set, tok_in, tok_out, _, is_multi = _summarize_traces(traces)
        providers_set.add("gcp.gemini_enterprise")
        if linked_ds:
            tools_set.add("discovery_datastore_search")
        if not models_set:
            models_set.add("gemini-2.5-flash")

        egress_hosts = _clean_egress_hosts(flows, shadow_hits)
        has_external_ai = any(any(dom in host for dom in ext_domains) for host in egress_hosts)
        if has_external_ai:
            providers_set.add("external.ai")

        de_telemetry_ok = (
            bool(traces)
            or bool(ag.get("observability_enabled"))
            or bool(audit and audit.get("data_access_observed"))
            or bool(project_audit_configs.get(pid, {}).get("discoveryengine_data_access", False))
        )
        sources = ["Discovery Engine v1alpha API"]
        if ag.get("observability_enabled"):
            sources.append("Discovery Engine ObservabilityConfig")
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
        if matched_gws or ag.get("agent_gateway"):
            sources.append("API Gateway / Apigee")

        wl_id = _unique_workload_id(ag_name, pid, name_counts, used_ids)
        red_cnt = redacted_map.get(ag_name, 0) + redacted_map.get(ag_short, 0)
        workloads.append(
            DiscoveredWorkload(
                id=wl_id,
                name=ag_name,
                resource_id=ag["id"],
                resource_type=ag.get("resource_type", "discoveryengine.googleapis.com/Agent"),
                location=loc,
                workload_kind="MULTI_AGENT_SYSTEM" if is_multi else "SINGLE_AGENT",
                cloud="gcp",
                is_agent=True,
                is_multi_agent=is_multi,
                is_native_azure_ai=False,
                is_shadow_ai=has_external_ai,
                discovery_sources=sources,
                models=sorted(models_set),
                providers=sorted(providers_set),
                tools_observed=sorted(tools_set),
                sub_agents=sorted(agents_set),
                app_insights_enabled=de_telemetry_ok,
                network_egress_hosts=egress_hosts,
                tokens_in_24h=tok_in,
                tokens_out_24h=tok_out,
                call_count_24h=max(len(traces), len(flows), len(console_hits), int(gov.get("monitoring_call_count_24h") or 0)),
                traces=traces,
                network_flows=flows,
                raw_evidence={
                    "gcp_resource": {
                        **ag,
                        "diagnostic_settings_enabled": de_telemetry_ok,
                        "data_stores": linked_ds,
                        "model_armor_templates": [g["name"] for g in matched_tpls],
                        "model_armor_floor_settings": [fs["name"] for fs in active_floors],
                        "api_gateways": matched_gws,
                        **gov,
                    },
                    "shadow_http_hits": shadow_hits[:10],
                    "console_ai_hits": console_hits[:10],
                    "collector_redacted_count": red_cnt,
                    **({"activity_audit": audit} if audit else {}),
                },
            )
        )

    # 4. Cloud Run v2 Services
    for svc in control_plane.get("cloud_run_services", []):
        pid = str(svc.get("project_id") or control_plane.get("project_id") or "")
        loc = str(svc.get("location") or "us-central1")
        sname = str(svc["name"])
        _register_direct(str(svc.get("id") or ""), "run.googleapis.com/Service", loc, sname, display_name=sname)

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
        has_ai_role = _has_ai_execution_role(svc.get("roles") or [])
        has_ml_img = _has_ml_image(svc.get("container_images"))

        if not (traces or shadow_hits or console_hits or flows or has_ai_env or has_ai_label or has_ai_role or has_ml_img):
            continue

        audit = activity_map.get(str(svc.get("id") or "").lower()) or activity_map.get(sname.lower())
        gov = _governance_meta(pid, str(svc.get("id") or ""), sname)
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
        if has_ml_img and not models_set:
            models_set.add("self-hosted-container-inference")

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
        if gov["monitoring_call_count_24h"] > 0:
            sources.append("Cloud Monitoring")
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
                cloud="gcp",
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
                call_count_24h=max(len(traces), len(combined_flows), len(console_hits), int(gov.get("monitoring_call_count_24h") or 0)),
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
                        "has_ai_execution_role": has_ai_role,
                        **gov,
                    },
                    "shadow_http_hits": shadow_hits[:10],
                    "console_ai_hits": console_hits[:10],
                    "network_flows": [f.model_dump() for f in combined_flows[:10]],
                    "collector_redacted_count": red_cnt,
                    **({"activity_audit": audit} if audit else {}),
                },
            )
        )

    # 4b. Cloud Functions v2 (Direct API)
    for fn in control_plane.get("cloud_functions", []):
        pid = str(fn.get("project_id") or control_plane.get("project_id") or "")
        loc = str(fn.get("location") or "us-central1")
        fname = str(fn["name"])
        _register_direct(
            str(fn.get("id") or ""),
            "cloudfunctions.googleapis.com/Function",
            loc,
            fname,
            display_name=fname,
        )

        fn_labels = {str(k).lower(): str(v).lower() for k, v in (fn.get("labels") or {}).items()}
        traces = _lookup_indexed(fname, traces_idx)
        shadow_hits = _lookup_indexed(fname, shadow_idx)
        console_hits = _lookup_indexed(fname, console_idx)
        flows = _lookup_indexed(fname, egress_idx)
        env_names = [str(e) for e in (fn.get("env_var_names") or [])]
        has_ai_env = any(_AI_ENV_HINT_RE.search(e) for e in env_names)
        has_ai_label = "workload" in fn_labels or "ai-workload" in fn_labels
        has_ai_role = _has_ai_execution_role(fn.get("roles") or [])
        has_ml_img = _has_ml_image(fn.get("container_images"))

        if not (traces or shadow_hits or console_hits or flows or has_ai_env or has_ai_label or has_ai_role or has_ml_img):
            continue

        audit = activity_map.get(str(fn.get("id") or "").lower()) or activity_map.get(fname.lower())
        gov = _governance_meta(pid, str(fn.get("id") or ""), fname)
        matched_tpls, active_floors = _match_model_armor(
            pid,
            loc,
            model_armor_templates,
            model_armor_floors,
            is_vertex_native=False,
            explicit_refs=fn.get("referenced_model_armor_templates") or [],
            text_hints=str(fn.get("labels") or ""),
        )
        matched_gws = _match_api_gateways(pid, api_gateways)
        models_set, providers_set, tools_set, agents_set, tok_in, tok_out, is_agent, is_multi = _summarize_traces(traces)

        subnet_name = _extract_subnet_name(str(fn.get("vpc_subnet_id") or ""))
        combined_flows = list(flows)
        if subnet_name and subnet_name in flows_by_subnet:
            seen_flow_keys = {(f.timestamp, f.dst_ip, f.tls_sni) for f in combined_flows}
            for nf in flows_by_subnet[subnet_name][:6]:
                fk = (nf.timestamp, nf.dst_ip, nf.tls_sni)
                if fk not in seen_flow_keys:
                    seen_flow_keys.add(fk)
                    combined_flows.append(nf)

        egress_hosts = _clean_egress_hosts(combined_flows, shadow_hits)
        has_external_ai = any(any(dom in host for dom in ext_domains) for host in egress_hosts)
        if has_external_ai:
            providers_set.add("external.ai")
            if not models_set:
                models_set.add(DEFAULT_EXTERNAL_SHADOW_MODEL)
        if not providers_set:
            providers_set.add("gcp.cloud_functions")

        telemetry_ok = bool(traces) or bool(fn.get("has_otel_env", False))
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

        sources = ["Cloud Functions v2 API"]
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

        wl_id = _unique_workload_id(fname, pid, name_counts, used_ids)
        red_cnt = redacted_map.get(fname, 0)
        fqdn = str(fn.get("uri") or "").replace("https://", "").rstrip("/")
        workloads.append(
            DiscoveredWorkload(
                id=wl_id,
                name=fname,
                resource_id=fn["id"],
                resource_type=fn.get("resource_type", "cloudfunctions.googleapis.com/Function"),
                location=loc,
                workload_kind=kind,
                cloud="gcp",
                is_agent=is_agent,
                is_multi_agent=is_multi,
                is_native_azure_ai=False,
                is_shadow_ai=has_external_ai or (not telemetry_ok),
                discovery_sources=sources,
                models=sorted(models_set),
                providers=sorted(providers_set),
                tools_observed=sorted(tools_set),
                sub_agents=sorted(agents_set),
                managed_identity_roles=_coerce_roles(fn.get("roles") or []),
                app_insights_enabled=telemetry_ok,
                network_egress_hosts=egress_hosts,
                tokens_in_24h=tok_in,
                tokens_out_24h=tok_out,
                call_count_24h=max(len(traces), len(combined_flows), len(console_hits), int(gov.get("monitoring_call_count_24h") or 0)),
                traces=traces,
                network_flows=combined_flows,
                raw_evidence={
                    "gcp_resource": {
                        **fn,
                        "roles": [r.model_dump() for r in _coerce_roles(fn.get("roles") or [])],
                        "fqdn": fqdn,
                        "diagnostic_settings_enabled": telemetry_ok,
                        "model_armor_templates": [g["name"] for g in matched_tpls],
                        "model_armor_floor_settings": [fs["name"] for fs in active_floors],
                        "api_gateways": matched_gws,
                        "has_ai_execution_role": has_ai_role,
                        **gov,
                    },
                    "shadow_http_hits": shadow_hits[:10],
                    "console_ai_hits": console_hits[:10],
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
        _register_direct(str(cl.get("id") or ""), "container.googleapis.com/Cluster", loc, cname, display_name=cname)

        traces = _lookup_indexed(cname, traces_idx)
        flows = _lookup_indexed(cname, egress_idx)
        has_gpu = bool(cl.get("has_gpu_node_pools", False))
        if not (has_gpu or traces or flows):
            continue

        audit = activity_map.get(str(cl.get("id") or "").lower()) or activity_map.get(cname.lower())
        gov = _governance_meta(pid, str(cl.get("id") or ""), cname)
        matched_tpls, active_floors = _match_model_armor(
            pid,
            loc,
            model_armor_templates,
            model_armor_floors,
            is_vertex_native=False,
        )
        matched_gws = _match_api_gateways(pid, api_gateways)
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
        if matched_tpls or active_floors:
            sources.append("Model Armor")
        if matched_gws:
            sources.append("API Gateway / Apigee")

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
                cloud="gcp",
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
                        "model_armor_templates": [g["name"] for g in matched_tpls],
                        "model_armor_floor_settings": [fs["name"] for fs in active_floors],
                        "api_gateways": matched_gws,
                        **gov,
                    },
                    **({"activity_audit": audit} if audit else {}),
                },
            )
        )

    # 6. Cloud Asset Inventory (CAI) catch-all for extended Vertex, Dialogflow, DocumentAI,
    # Speech, BigQuery ML, Artifact Registry ML images, Cloud Functions, Run Jobs, and GPU VMs
    for item in cai_resources:
        raw_name = str(item.get("name") or "").strip()
        atype = str(item.get("assetType") or "").strip()
        if not raw_name or not atype:
            continue
        if atype.startswith(("apigateway.googleapis.com/", "apigee.googleapis.com/", "dns.googleapis.com/")):
            continue
        if atype in (
            "compute.googleapis.com/Subnetwork",
            "compute.googleapis.com/Network",
            "compute.googleapis.com/Firewall",
            "compute.googleapis.com/FirewallPolicy",
            "compute.googleapis.com/Router",
            "compute.googleapis.com/ForwardingRule",
            "compute.googleapis.com/NetworkAttachment",
            "compute.googleapis.com/ServiceAttachment",
            "discoveryengine.googleapis.com/DataStore",
            "artifactregistry.googleapis.com/Repository",
        ):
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
        attrs_blob = f"{add_attrs} {item.get('description') or ''} {labels} {raw_name}"

        traces = _lookup_indexed(display_name, traces_idx) or _lookup_indexed(short, traces_idx)
        shadow_hits = _lookup_indexed(display_name, shadow_idx) or _lookup_indexed(short, shadow_idx)
        console_hits = _lookup_indexed(display_name, console_idx) or _lookup_indexed(short, console_idx)
        flows = _lookup_indexed(display_name, egress_idx) or _lookup_indexed(short, egress_idx)
        audit = activity_map.get(norm_id) or activity_map.get(short)
        gov = _governance_meta(pid, raw_name, short)

        is_vertex_job = atype in {
            "aiplatform.googleapis.com/CustomJob",
            "aiplatform.googleapis.com/PipelineJob",
            "aiplatform.googleapis.com/TrainingPipeline",
            "aiplatform.googleapis.com/BatchPredictionJob",
            "aiplatform.googleapis.com/TuningJob",
            "aiplatform.googleapis.com/NotebookRuntime",
            "aiplatform.googleapis.com/IndexEndpoint",
            "aiplatform.googleapis.com/Featurestore",
            "aiplatform.googleapis.com/FeatureOnlineStore",
            "aiplatform.googleapis.com/Model",
            "aiplatform.googleapis.com/Endpoint",
            "aiplatform.googleapis.com/ReasoningEngine",
            "notebooks.googleapis.com/Instance",
            "discoveryengine.googleapis.com/Engine",
            "discoveryengine.googleapis.com/Assistant",
            "discoveryengine.googleapis.com/Agent",
        }
        is_managed_ai_resource = atype in {
            "dialogflow.googleapis.com/Agent",
            "dialogflow.googleapis.com/KnowledgeBase",
            "documentai.googleapis.com/Processor",
            "speech.googleapis.com/Recognizer",
            "bigquery.googleapis.com/Model",
        }
        is_ml_artifact_image = atype == "artifactregistry.googleapis.com/DockerImage" and any(
            marker in attrs_blob.lower() for marker in ML_CONTAINER_IMAGE_MARKERS
        )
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
            or any(marker in attrs_blob.lower() for marker in ML_CONTAINER_IMAGE_MARKERS)
        )

        if is_compute_vm and not (has_gpu_attr or has_ai_signal):
            continue
        if is_gke_cluster and not (has_gpu_attr or traces or flows):
            continue
        if is_serverless_fn_or_job and not has_ai_signal:
            continue
        if not (is_vertex_job or is_managed_ai_resource or is_ml_artifact_image or is_serverless_fn_or_job or is_compute_vm or is_gke_cluster):
            continue

        for tok in (short, display_name, _terminal_segment(raw_name)):
            clean_tok = _normalize_match_token(tok)
            if clean_tok:
                claimed_telemetry_keys.add(clean_tok)

        models_set, providers_set, tools_set, agents_set, tok_in, tok_out, is_agent, is_multi = _summarize_traces(traces)
        egress_hosts = _clean_egress_hosts(flows, shadow_hits)
        has_external_ai = any(any(dom in host for dom in ext_domains) for host in egress_hosts)
        if has_external_ai:
            providers_set.add("external.ai")

        is_vertex_native = atype.startswith(("aiplatform.googleapis.com/", "discoveryengine.googleapis.com/", "notebooks.googleapis.com/"))
        matched_tpls, active_floors = _match_model_armor(
            pid,
            loc,
            model_armor_templates,
            model_armor_floors,
            is_vertex_native=is_vertex_native,
            text_hints=attrs_blob,
        )
        matched_gws = _match_api_gateways(pid, api_gateways)

        if atype in ("aiplatform.googleapis.com/Endpoint", "aiplatform.googleapis.com/Model", "aiplatform.googleapis.com/IndexEndpoint"):
            wk_kind = "NATIVE_MODEL_SERVICE"
            providers_set.add("gcp.vertex.ai")
            if not models_set:
                models_set.add(display_name)
        elif atype in ("aiplatform.googleapis.com/ReasoningEngine", "discoveryengine.googleapis.com/Agent", "dialogflow.googleapis.com/Agent"):
            wk_kind = "MULTI_AGENT_SYSTEM" if is_multi else "SINGLE_AGENT"
            is_agent = True
            providers_set.add("gcp.dialogflow" if atype.startswith("dialogflow.") else ("gcp.gemini_enterprise" if atype.startswith("discoveryengine.") else "gcp.vertex.agent_engine"))
            if not models_set:
                models_set.add("gemini-2.5-flash")
        elif atype in ("documentai.googleapis.com/Processor", "speech.googleapis.com/Recognizer", "bigquery.googleapis.com/Model"):
            wk_kind = "NATIVE_MODEL_SERVICE"
            providers_set.add(f"gcp.{atype.split('.')[0]}")
            if not models_set:
                models_set.add(display_name if atype == "bigquery.googleapis.com/Model" else f"gcp-{atype.split('.')[0]}-{short or 'model'}")
        elif is_ml_artifact_image:
            wk_kind = "NON_AGENT_LLM_APP"
            providers_set.add("gcp.artifact_registry")
            if not models_set:
                models_set.add(f"container-{short or 'ml-image'}")
        elif is_vertex_job:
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
                cloud="gcp",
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
                call_count_24h=max(len(traces), len(flows), len(console_hits), int(gov.get("monitoring_call_count_24h") or 0)),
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
                        "bigquery_ml_model": display_name if atype == "bigquery.googleapis.com/Model" else "",
                        "ml_image": display_name if is_ml_artifact_image else "",
                        "diagnostic_settings_enabled": telemetry_ok,
                        "model_armor_templates": [g["name"] for g in matched_tpls],
                        "model_armor_floor_settings": [fs["name"] for fs in active_floors],
                        "api_gateways": matched_gws,
                        **gov,
                    },
                    "shadow_http_hits": shadow_hits[:10],
                    "console_ai_hits": console_hits[:10],
                    "collector_redacted_count": red_cnt,
                    **({"activity_audit": audit} if audit else {}),
                },
            )
        )

    # 7. Stateless Managed AI API usage from Cloud Audit Logs (Vision, Language, Translate, etc.)
    emitted_prefixes = {w.resource_type.split("/", 1)[0].lower() for w in workloads if w.resource_type}
    base_pid = str(control_plane.get("project_id") or "")
    for svc_name, usage in sorted(managed_ai_usage.items()):
        svc_prefix = str(svc_name or "").strip().lower()
        if not svc_prefix or svc_prefix in emitted_prefixes:
            continue
        svc_short = svc_prefix.split(".", 1)[0]
        callers = list(usage.get("callers") or [])
        telemetry_ok = bool(usage.get("data_access_observed"))
        gov = _governance_meta(base_pid, f"managed-ai/{svc_prefix}", svc_short)
        wl_id = _unique_workload_id(f"managed-{svc_short}-api", base_pid, name_counts, used_ids)
        workloads.append(
            DiscoveredWorkload(
                id=wl_id,
                name=f"managed-{svc_short}-api",
                resource_id=f"projects/{base_pid or 'default'}/services/{svc_prefix}",
                resource_type=f"{svc_prefix}/ManagedService",
                location="global",
                workload_kind="NATIVE_MODEL_SERVICE",
                cloud="gcp",
                is_agent=False,
                is_multi_agent=False,
                is_native_azure_ai=False,
                is_shadow_ai=not telemetry_ok,
                discovery_sources=["Cloud Audit Log"],
                models=[f"gcp-{svc_short}-api"],
                providers=[f"gcp.{svc_short}"],
                app_insights_enabled=telemetry_ok,
                call_count_24h=int(usage.get("event_count") or 0),
                raw_evidence={
                    "gcp_resource": {
                        "id": f"projects/{base_pid or 'default'}/services/{svc_prefix}",
                        "name": f"managed-{svc_short}-api",
                        "project_id": base_pid,
                        "location": "global",
                        "resource_type": f"{svc_prefix}/ManagedService",
                        "diagnostic_settings_enabled": telemetry_ok,
                        **gov,
                    },
                    "activity_audit": {
                        "caller": callers[0] if callers else "",
                        "callers": callers,
                        "operations": list(usage.get("operations") or []),
                        "last_event": str(usage.get("last_event") or ""),
                        "data_access_observed": telemetry_ok,
                    },
                },
            )
        )

    # 8. Orphan AI Egress / Trace Detection (Shadow VMs/NAT/Firewall sources with no CAI AI resource)
    raw_egress_map: dict[str, list[NetworkFlowRecord]] = net_flows.get("egress_by_workload", {})
    raw_traces_map: dict[str, list[TraceExecution]] = app_logs.get("traces_by_workload", {})
    raw_shadow_map: dict[str, list[dict[str, Any]]] = app_logs.get("shadow_http_hits", {})
    orphan_candidates: dict[str, str] = {}
    for src_map in (raw_egress_map, raw_traces_map, raw_shadow_map):
        for raw_k in src_map:
            norm_k = _normalize_match_token(raw_k)
            term_k = _terminal_segment(raw_k)
            if not norm_k or norm_k in ("unknown-gcp-workload", "unknown"):
                continue
            if norm_k in claimed_telemetry_keys or (term_k and term_k in claimed_telemetry_keys):
                continue
            orphan_candidates.setdefault(norm_k, str(raw_k))

    for norm_k, display_k in sorted(orphan_candidates.items()):
        flows = _lookup_indexed(display_k, egress_idx)
        traces = _lookup_indexed(display_k, traces_idx)
        shadow_hits = _lookup_indexed(display_k, shadow_idx)
        console_hits = _lookup_indexed(display_k, console_idx)
        egress_hosts = _clean_egress_hosts(flows, shadow_hits)
        has_ai_egress = any(
            any(dom in host for dom in ext_domains)
            or "generativelanguage.googleapis.com" in host
            for host in egress_hosts
        )
        if not (has_ai_egress or traces or shadow_hits):
            continue

        models_set, providers_set, tools_set, agents_set, tok_in, tok_out, is_agent, is_multi = _summarize_traces(traces)
        if not providers_set:
            providers_set.add("external.ai" if has_ai_egress else "gcp.compute")
        if not models_set:
            models_set.add("gemini-developer-api" if any("generativelanguage.googleapis.com" in h for h in egress_hosts) else DEFAULT_EXTERNAL_SHADOW_MODEL)

        sources: list[str] = []
        if traces:
            sources.append("Cloud Logging (OTel)")
        if flows:
            sources.append("Cloud DNS / VPC Flow Logs")
        if shadow_hits and "Cloud Logging (OTel)" not in sources:
            sources.append("Cloud Logging (Console)")

        kind = (
            "MULTI_AGENT_SYSTEM"
            if is_multi
            else ("SINGLE_AGENT" if is_agent else ("STEALTH_SHADOW_LLM" if not traces else "NON_AGENT_LLM_APP"))
        )
        wl_id = _unique_workload_id(display_k, base_pid, name_counts, used_ids)
        gov = _governance_meta(base_pid, display_k, display_k)
        workloads.append(
            DiscoveredWorkload(
                id=wl_id,
                name=display_k,
                resource_id=f"projects/{base_pid or 'default'}/shadowSources/{display_k}",
                resource_type="compute.googleapis.com/ObservedEgressSource",
                location="global",
                workload_kind=kind,
                cloud="gcp",
                is_agent=is_agent,
                is_multi_agent=is_multi,
                is_native_azure_ai=False,
                is_shadow_ai=True,
                discovery_sources=sources or ["Cloud DNS / VPC Flow Logs"],
                models=sorted(models_set),
                providers=sorted(providers_set),
                tools_observed=sorted(tools_set),
                sub_agents=sorted(agents_set),
                app_insights_enabled=bool(traces),
                network_egress_hosts=egress_hosts,
                tokens_in_24h=tok_in,
                tokens_out_24h=tok_out,
                call_count_24h=max(len(traces), len(flows), len(console_hits)),
                traces=traces,
                network_flows=flows,
                raw_evidence={
                    "gcp_resource": {
                        "id": display_k,
                        "name": display_k,
                        "project_id": base_pid,
                        "location": "global",
                        "resource_type": "compute.googleapis.com/ObservedEgressSource",
                        "diagnostic_settings_enabled": bool(traces),
                        **gov,
                    },
                    "shadow_http_hits": shadow_hits[:10],
                    "console_ai_hits": console_hits[:10],
                },
            )
        )

    from analyzer.correlator import evaluate_tag_hygiene

    for w in workloads:
        res = (w.raw_evidence or {}).get("gcp_resource") or {}
        w.cloud = "gcp"
        w.service_kind = w.service_kind or w.resource_type.rsplit("/", 1)[-1]
        w.tags, w.missing_governance_tags, w.is_tag_shadow = evaluate_tag_hygiene(res.get("labels"))
    return workloads
