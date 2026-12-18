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

from collectors.azure_dns_logs import attribute_dns_queries, build_unmatched_dns_shadow_workloads
from collectors.purview_ai import attach_purview_ai_evidence
from models import AgentSpanNode, DiscoveredWorkload, NetworkFlowRecord, RoleAssignmentInfo, TraceExecution
from registry import (
    AGENT_TAG_KEYS,
    AI_ENV_HINT_PATTERN,
    COGNITIVE_SERVICE_KIND_MAP,
    DEFAULT_EXTERNAL_SHADOW_MODEL,
    DEFAULT_SCANNER_APP_NAME,
    AWS_PRIVILEGED_MANAGED_POLICIES,
    OWNER_TAG_KEYS,
    REPO_TAG_KEYS,
    get_external_ai_domains,
)


def _match_key(resource_name: str, mapping: dict[str, list[Any]]) -> list[Any]:
    """Match resource names to telemetry buckets: exact wins, prefix needs delimiter, never matches scanner app."""
    clean_name = (resource_name or "").strip()
    low_name = clean_name.lower()
    if not low_name:
        return []
    self_app = os.getenv("AISPM_SELF_APP_NAME", DEFAULT_SCANNER_APP_NAME).strip().lower()
    if self_app and (low_name == self_app or low_name.startswith(f"{self_app}-")):
        return []

    if clean_name in mapping:
        return list(mapping[clean_name])
    for k, vals in mapping.items():
        if k and k.strip().lower() == low_name:
            return list(vals)

    out: list[Any] = []
    delimiters = ("-", "_", "/")
    for k, vals in mapping.items():
        low_k = (k or "").strip().lower()
        if not low_k or (self_app and (low_k == self_app or low_k.startswith(f"{self_app}-"))):
            continue
        if any(
            low_name.startswith(f"{low_k}{d}") or low_k.startswith(f"{low_name}{d}")
            for d in delimiters
        ):
            out.extend(vals)
    return out


def evaluate_tag_hygiene(raw_tags: Any, *, has_explicit_tags_field: bool = True) -> tuple[dict[str, str], list[str], bool]:
    """Check `owner`, `agent`, and `repo` tag groups; return (tags_dict, missing_groups, is_untagged_shadow).

    A resource is a tag shadow only when it has no tags at all (and the payload carried a tags
    field); partially tagged resources report what is missing instead.
    """
    tags = {str(k): str(v) for k, v in raw_tags.items() if str(k).strip()} if isinstance(raw_tags, dict) else {}
    present = {k.lower() for k, v in tags.items() if str(v).strip()}
    missing = [
        label
        for label, keys in (("owner", OWNER_TAG_KEYS), ("agent", AGENT_TAG_KEYS), ("repo", REPO_TAG_KEYS))
        if not present.intersection(keys)
    ]
    return tags, missing, has_explicit_tags_field and not tags


def _build_policy_state_index(arm_data: dict[str, Any]) -> dict[str, str]:
    """Map lowercase ARM resource ID -> aggregated PolicyInsights compliance state."""
    pol = arm_data.get("policy_compliance") or {}
    index: dict[str, str] = {}
    for row in pol.get("states") or []:
        rid = str(row.get("resource_id") or "").strip().lower()
        state = str(row.get("compliance_state") or "").strip()
        if not rid or not state:
            continue
        prev = index.get(rid)
        if prev == "NonCompliant":
            continue
        if state.lower() == "noncompliant":
            index[rid] = "NonCompliant"
        elif state.lower() == "compliant" and prev is None:
            index[rid] = "Compliant"
        elif prev is None:
            index[rid] = state
    return index



def _match_foundry_projects(acct: dict[str, Any], foundry_projects: list[dict[str, Any]]) -> list[dict[str, Any]]:
    acct_id = str(acct.get("id") or "").strip().lower()
    acct_name = str(acct.get("name") or "").strip().lower()
    matched: list[dict[str, Any]] = []
    for proj in foundry_projects:
        proj_id = str(proj.get("id") or "").strip().lower()
        if acct_id and proj_id.startswith(f"{acct_id}/projects/"):
            matched.append(proj)
        elif not proj_id and acct_name and str(proj.get("parent_account") or proj.get("account_name") or "").strip().lower() == acct_name:
            matched.append(proj)
    return matched


_PROVIDER_BY_SERVICE_CATEGORY = {
    "azure_ai_foundry": "azure.ai.foundry",
    "azure_openai": "azure.ai.openai",
    "multi_service_ai": "azure.cognitiveservices",
    "speech": "azure.ai.speech",
    "vision": "azure.ai.vision",
    "language": "azure.ai.language",
    "document_intelligence": "azure.ai.documentintelligence",
    "content_safety": "azure.ai.contentsafety",
}


def _service_category_for_ai_account(acct: dict[str, Any]) -> str:
    raw_kind = str(acct.get("kind") or "OpenAI")
    return str(acct.get("service_category") or COGNITIVE_SERVICE_KIND_MAP.get(raw_kind.lower(), raw_kind.lower()))


def _provider_for_ai_account(acct: dict[str, Any]) -> str:
    cat = _service_category_for_ai_account(acct).strip().lower()
    if cat in _PROVIDER_BY_SERVICE_CATEGORY:
        return _PROVIDER_BY_SERVICE_CATEGORY[cat]
    return f"azure.cognitive.{cat}" if cat else "azure.ai.openai"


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


def _diag_flag(meta: dict[str, Any]) -> bool | None:
    val = meta.get("diagnostic_settings_enabled")
    return bool(val) if val is not None else None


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
    dns_summaries: list[dict[str, Any]] = list(net_flows.get("dns_query_summaries") or [])
    dns_attr: dict[str, Any] = attribute_dns_queries(dns_summaries, arm_data, net_flows) if dns_summaries else {
        "attributed_by_workload": {},
        "evidence_by_workload": {},
        "unmatched_shadow_egress": [],
        "unmatched_flows": [],
    }
    dns_flows_by_workload: dict[str, list[NetworkFlowRecord]] = dns_attr["attributed_by_workload"]
    dns_evidence_by_workload: dict[str, list[dict[str, Any]]] = dns_attr["evidence_by_workload"]
    policy_by_rid = _build_policy_state_index(arm_data)

    foundry_projects = arm_data.get("foundry_projects", [])

    name_counts: dict[str, int] = {}
    for group_key in (
        "ai_accounts",
        "foundry_projects",
        "compute_apps",
        "ml_workspaces",
        "ml_endpoints",
        "apim_gateways",
        "bot_services",
        "logic_apps",
        "databricks_workspaces",
        "synapse_workspaces",
    ):
        for item in arm_data.get(group_key, []) or []:
            nm = str(item.get("name") or "")
            if nm:
                name_counts[nm] = name_counts.get(nm, 0) + 1
    used_ids: set[str] = set()

    def _governance(meta: dict[str, Any]) -> dict[str, Any]:
        tags_dict, missing_tags, is_untagged = evaluate_tag_hygiene(
            meta.get("tags"), has_explicit_tags_field="tags" in meta
        )
        rid_low = str(meta.get("id") or "").lower()
        return {
            "tags": tags_dict,
            "missing_governance_tags": missing_tags,
            "is_tag_shadow": is_untagged,
            "policy_compliance_state": policy_by_rid.get(rid_low)
            or str(meta.get("policy_compliance_state") or "Unknown"),
        }

    # 1. Native Azure OpenAI / Foundry / Cognitive Services accounts
    aoai_metrics = app_logs.get("aoai_metrics", {})
    aoai_diag = app_logs.get("aoai_diag_summary", [])
    ai_accounts = arm_data.get("ai_accounts", [])
    total_ai_accounts = len(ai_accounts)

    for acct in ai_accounts:
        acct_rid = str(acct.get("id") or "")
        acct_id_low = acct_rid.lower()
        wl_id = _unique_workload_id(acct["name"], acct_rid, name_counts, used_ids)
        raw_kind = str(acct.get("kind") or "OpenAI")
        service_cat = _service_category_for_ai_account(acct)
        is_llm_kind = service_cat in ("azure_openai", "azure_ai_foundry", "multi_service_ai")
        models = [d["model_name"] for d in acct.get("deployments", []) if d.get("model_name")]
        if not models and not is_llm_kind:
            models = [f"{service_cat}-service"]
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

        diag_enabled = _diag_flag(acct)
        sources = ["ARM Resource Graph"]
        if diag_enabled:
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
                or _extract_sub_and_rg(str(row.get("ResourceId") or "")) == _extract_sub_and_rg(acct_rid)
            ]
            if matched_apim:
                raw_ev["apim_llm_summary"] = matched_apim[:10]

        gov = _governance(acct)
        workloads.append(
            DiscoveredWorkload(
                id=wl_id,
                name=acct["name"],
                resource_id=acct_rid,
                resource_type=acct["type"],
                location=acct["location"],
                workload_kind="NATIVE_MODEL_SERVICE",
                is_agent=False,
                is_multi_agent=False,
                is_native_azure_ai=True,
                is_shadow_ai=gov["is_tag_shadow"],
                discovery_sources=sources,
                models=models,
                providers=[_provider_for_ai_account(acct)],
                managed_identity_roles=acct.get("roles", []),
                app_insights_enabled=bool(diag_enabled),
                local_auth_enabled=not bool(acct.get("disable_local_auth", False)),
                tokens_in_24h=int(acct_metrics.get("prompt_tokens") or 0),
                tokens_out_24h=int(acct_metrics.get("completion_tokens") or 0),
                call_count_24h=acct_calls,
                service_kind=raw_kind,
                service_category=service_cat,
                diagnostic_settings_enabled=diag_enabled,
                raw_evidence=raw_ev,
                **gov,
            )
        )

    # 1b. Microsoft Foundry projects (ARM accounts/projects; agents only with the data-plane opt-in)
    for proj in foundry_projects:
        proj_rid = str(proj.get("id") or "")
        proj_name = str(proj.get("name") or "")
        if not proj_name or not proj_rid:
            continue
        agents = [a for a in proj.get("agents") or [] if isinstance(a, dict)]
        agent_names = sorted({str(a.get("name") or a.get("id") or "") for a in agents} - {""})
        wl_id = _unique_workload_id(proj_name, proj_rid, name_counts, used_ids)
        activity_audit = activity_map.get(proj_rid.lower())
        sources = ["ARM Resource Graph"]
        if agents:
            sources.append("Foundry Agent Service")
        elif proj.get("agent_discovery_status") == "collected":
            sources.append("Foundry Data-Plane API")
        if activity_audit:
            sources.append("Azure Activity Log")
        gov = _governance(proj)
        workloads.append(
            DiscoveredWorkload(
                id=wl_id,
                name=proj_name,
                resource_id=proj_rid,
                resource_type="microsoft.cognitiveservices/accounts/projects",
                location=str(proj.get("location") or ""),
                workload_kind=(
                    ("MULTI_AGENT_SYSTEM" if len(agent_names) >= 2 else "SINGLE_AGENT") if agents else "NATIVE_MODEL_SERVICE"
                ),
                is_agent=bool(agents),
                is_multi_agent=len(agent_names) >= 2,
                is_native_azure_ai=True,
                is_shadow_ai=gov["is_tag_shadow"],
                discovery_sources=sources,
                models=sorted({str(a.get("model") or "") for a in agents} - {""}),
                providers=["azure.ai.foundry"],
                tools_observed=sorted({str(t) for a in agents for t in a.get("tools") or [] if t}),
                sub_agents=agent_names,
                managed_identity_roles=proj.get("roles", []),
                app_insights_enabled=True,
                service_kind="FoundryProject",
                service_category="azure_ai_foundry",
                raw_evidence={
                    "arm_account": proj,
                    **({"foundry_agents": agents} if agents else {}),
                    **({"activity_audit": activity_audit} if activity_audit else {}),
                },
                **gov,
            )
        )

    # 1c. Azure Machine Learning workspaces (Hub / Project / Classic) and online endpoints (ADR-012)
    for ws in arm_data.get("ml_workspaces", []):
        ws_rid = str(ws.get("id") or "")
        ws_name = str(ws.get("name") or "")
        if not ws_name:
            continue
        wl_id = _unique_workload_id(ws_name, ws_rid, name_counts, used_ids)
        activity_audit = activity_map.get(ws_rid.lower())
        ws_models_set = {str(m.get("name") or "") for m in ws.get("models") or [] if isinstance(m, dict)}
        for ep in ws.get("online_endpoints") or []:
            for dep in ep.get("deployments") or []:
                if dep.get("model"):
                    ws_models_set.add(str(dep["model"]))
        diag_enabled = _diag_flag(ws)
        ws_sources = ["ARM Resource Graph"]
        if diag_enabled:
            ws_sources.append("AzureDiagnostics")
        if ws.get("online_endpoints") or ws.get("models"):
            ws_sources.append("Azure ML ARM API")
        if activity_audit:
            ws_sources.append("Azure Activity Log")
        gov = _governance(ws)
        workloads.append(
            DiscoveredWorkload(
                id=wl_id,
                name=ws_name,
                resource_id=ws_rid,
                resource_type=str(ws.get("type") or "microsoft.machinelearningservices/workspaces"),
                location=str(ws.get("location") or ""),
                workload_kind="NATIVE_MODEL_SERVICE",
                is_agent=False,
                is_multi_agent=False,
                is_native_azure_ai=True,
                is_shadow_ai=gov["is_tag_shadow"],
                discovery_sources=ws_sources,
                models=sorted(ws_models_set - {""}),
                providers=["azure.machinelearning"],
                managed_identity_roles=ws.get("roles", []),
                app_insights_enabled=diag_enabled if diag_enabled is not None else True,
                local_auth_enabled=None,
                service_category="azure_ai_foundry" if ws.get("is_foundry") else "azure_ml_workspace",
                diagnostic_settings_enabled=diag_enabled,
                raw_evidence={
                    "arm_account": ws,
                    **({"activity_audit": activity_audit} if activity_audit else {}),
                },
                **gov,
            )
        )

    for ep in arm_data.get("ml_endpoints", []):
        ep_rid = str(ep.get("id") or "")
        wl_id = _unique_workload_id(ep["name"], ep_rid, name_counts, used_ids)
        activity_audit = activity_map.get(ep_rid.lower())
        ep_sources = ["ARM Resource Graph"]
        if activity_audit:
            ep_sources.append("Azure Activity Log")
        auth_mode = str(ep.get("auth_mode") or "").lower()
        local_auth = auth_mode in ("key", "aml_token") if auth_mode else None
        workloads.append(
            DiscoveredWorkload(
                id=wl_id,
                name=ep["name"],
                resource_id=ep_rid,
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
                service_category="aml_online_endpoint",
                raw_evidence={
                    "arm_ml_endpoint": ep,
                    **({"activity_audit": activity_audit} if activity_audit else {}),
                },
                **_governance(ep),
            )
        )

    # 1d. API Management instances that front AI backends (AI gateways)
    for gw in arm_data.get("apim_gateways", []):
        gw_rid = str(gw.get("id") or "")
        gw_tags = gw.get("tags") if isinstance(gw.get("tags"), dict) else {}
        if not gw_rid or not (gw.get("ai_routes_detected") or "workload" in gw_tags):
            continue
        wl_id = _unique_workload_id(str(gw.get("name") or ""), gw_rid, name_counts, used_ids)
        ai_backends = [b for b in gw.get("backends") or [] if b.get("is_ai_backend")]
        diag_enabled = _diag_flag(gw)
        gov = _governance(gw)
        workloads.append(
            DiscoveredWorkload(
                id=wl_id,
                name=str(gw.get("name") or wl_id),
                resource_id=gw_rid,
                resource_type=str(gw.get("type") or "microsoft.apimanagement/service"),
                location=str(gw.get("location") or ""),
                workload_kind="NON_AGENT_LLM_APP",
                is_native_azure_ai=True,
                is_shadow_ai=gov["is_tag_shadow"],
                discovery_sources=["ARM Resource Graph", "APIM REST (apis/backends)"],
                providers=["azure.apim.ai_gateway"],
                managed_identity_roles=gw.get("roles", []),
                network_egress_hosts=sorted({_host(b.get("url", "")) for b in ai_backends} - {""}),
                app_insights_enabled=bool(diag_enabled) if diag_enabled is not None else bool(gw.get("diagnostics")),
                service_kind="APIM",
                service_category="apim_ai_gateway",
                diagnostic_settings_enabled=diag_enabled,
                raw_evidence={"arm_account": gw},
                **gov,
            )
        )

    # 1e. Azure Bot Services, AI-referencing Logic Apps, Databricks and Synapse workspaces
    for bot in arm_data.get("bot_services", []):
        bot_name = str(bot.get("name") or "")
        if not bot_name:
            continue
        bot_rid = str(bot.get("id") or "")
        diag_enabled = _diag_flag(bot)
        sources = ["ARM Resource Graph"]
        if bot.get("channels"):
            sources.append("Azure Bot Service API")
        if diag_enabled:
            sources.append("AzureDiagnostics")
        gov = _governance(bot)
        workloads.append(
            DiscoveredWorkload(
                id=_unique_workload_id(bot_name, bot_rid, name_counts, used_ids),
                name=bot_name,
                resource_id=bot_rid,
                resource_type=str(bot.get("type") or "microsoft.botservice/botservices"),
                location=str(bot.get("location") or ""),
                workload_kind="SINGLE_AGENT",
                is_agent=True,
                is_multi_agent=False,
                is_native_azure_ai=True,
                is_shadow_ai=gov["is_tag_shadow"],
                discovery_sources=sources,
                models=[],
                providers=["azure.botservice"],
                tools_observed=list(bot.get("channels") or []),
                managed_identity_roles=bot.get("roles", []),
                app_insights_enabled=bool(bot.get("app_insights_key_configured") or diag_enabled),
                local_auth_enabled=not bool(bot.get("disable_local_auth", False)),
                service_kind="AzureBot",
                service_category="azure_bot_service",
                diagnostic_settings_enabled=diag_enabled,
                raw_evidence={"arm_account": bot},
                **gov,
            )
        )

    for la in arm_data.get("logic_apps", []):
        la_name = str(la.get("name") or "")
        if not la_name or not la.get("references_ai"):
            continue
        la_rid = str(la.get("id") or "")
        diag_enabled = _diag_flag(la)
        sources = ["ARM Resource Graph", "Logic Apps Definition Scan"]
        if diag_enabled:
            sources.append("AzureDiagnostics")
        gov = _governance(la)
        workloads.append(
            DiscoveredWorkload(
                id=_unique_workload_id(la_name, la_rid, name_counts, used_ids),
                name=la_name,
                resource_id=la_rid,
                resource_type=str(la.get("type") or "microsoft.logic/workflows"),
                location=str(la.get("location") or ""),
                workload_kind="SINGLE_AGENT",
                is_agent=True,
                is_multi_agent=False,
                is_native_azure_ai=True,
                is_shadow_ai=gov["is_tag_shadow"],
                discovery_sources=sources,
                models=[],
                providers=["azure.logic_apps"],
                tools_observed=list(la.get("ai_references") or []),
                managed_identity_roles=la.get("roles", []),
                app_insights_enabled=bool(diag_enabled),
                service_kind="LogicApp",
                service_category="logic_app_ai",
                diagnostic_settings_enabled=diag_enabled,
                raw_evidence={"arm_account": la},
                **gov,
            )
        )

    for group_key, default_type, provider, svc_kind, svc_cat in (
        ("databricks_workspaces", "microsoft.databricks/workspaces", "azure.databricks", "DatabricksWorkspace", "azure_databricks"),
        ("synapse_workspaces", "microsoft.synapse/workspaces", "azure.synapse", "SynapseWorkspace", "azure_synapse"),
    ):
        for item in arm_data.get(group_key, []):
            item_name = str(item.get("name") or "")
            if not item_name:
                continue
            item_rid = str(item.get("id") or "")
            diag_enabled = _diag_flag(item)
            gov = _governance(item)
            workloads.append(
                DiscoveredWorkload(
                    id=_unique_workload_id(item_name, item_rid, name_counts, used_ids),
                    name=item_name,
                    resource_id=item_rid,
                    resource_type=str(item.get("type") or default_type),
                    location=str(item.get("location") or ""),
                    workload_kind="NATIVE_MODEL_SERVICE",
                    is_native_azure_ai=True,
                    is_shadow_ai=gov["is_tag_shadow"],
                    discovery_sources=["ARM Resource Graph"] + (["AzureDiagnostics"] if diag_enabled else []),
                    providers=[provider],
                    managed_identity_roles=item.get("roles", []),
                    app_insights_enabled=diag_enabled if diag_enabled is not None else True,
                    service_kind=svc_kind,
                    service_category=svc_cat,
                    diagnostic_settings_enabled=diag_enabled,
                    raw_evidence={"arm_account": item},
                    **gov,
                )
            )

    # 1f. Azure ML registered models and training jobs (sub-resources of a workspace)
    ws_lookup = {str(w.get("name") or ""): w for w in arm_data.get("ml_workspaces", []) if w.get("name")}
    for mod in arm_data.get("ml_models") or []:
        mod_name = str(mod.get("name") or "")
        if not mod_name:
            continue
        ws_name = str(mod.get("workspace") or "")
        ws_meta = ws_lookup.get(ws_name) or {}
        wid = f"aml-model--{ws_name}--{mod_name}" if ws_name else f"aml-model--{mod_name}"
        ws_rid = str(ws_meta.get("id") or "")
        mod_rid = str(mod.get("id") or (f"{ws_rid}/models/{mod_name}" if ws_rid else wid))
        workloads.append(
            DiscoveredWorkload(
                id=wid,
                name=mod_name,
                resource_id=mod_rid,
                resource_type="microsoft.machinelearningservices/workspaces/models",
                location=str(mod.get("location") or ws_meta.get("location") or ""),
                workload_kind="ML_MODEL",
                is_native_azure_ai=True,
                discovery_sources=["Azure ML ARM API"],
                models=[mod_name],
                providers=["azure.machinelearning"],
                app_insights_enabled=True,
                service_kind="AMLModel",
                service_category="aml_model",
                raw_evidence={"arm_account": {**mod, "workspace_id": ws_rid}},
            )
        )

    for job in arm_data.get("ml_jobs") or []:
        job_name = str(job.get("name") or "")
        if not job_name:
            continue
        ws_name = str(job.get("workspace") or "")
        ws_meta = ws_lookup.get(ws_name) or {}
        job_type = str(job.get("job_type") or "")
        wid = f"aml-job--{ws_name}--{job_name}" if ws_name else f"aml-job--{job_name}"
        ws_rid = str(ws_meta.get("id") or "")
        job_rid = str(job.get("id") or (f"{ws_rid}/jobs/{job_name}" if ws_rid else wid))
        workloads.append(
            DiscoveredWorkload(
                id=wid,
                name=job_name,
                resource_id=job_rid,
                resource_type="microsoft.machinelearningservices/workspaces/jobs",
                location=str(job.get("location") or ws_meta.get("location") or ""),
                workload_kind="ML_TRAINING_JOB",
                is_native_azure_ai=True,
                discovery_sources=["Azure ML ARM API"],
                models=[],
                providers=["azure.machinelearning"],
                app_insights_enabled=True,
                service_kind=job_type or "AMLJob",
                service_category="aml_job",
                raw_evidence={"arm_account": {**job, "workspace_id": ws_rid}},
            )
        )

    # 2. Compute workloads (Container Apps, App Services, Function Apps, VMs) correlated with logs & flows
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
        dns_flows = _match_key(name, dns_flows_by_workload)
        dns_evidence = _match_key(name, dns_evidence_by_workload)
        flows = [*_match_key(name, egress_map), *dns_flows]

        env_names_list = [str(e) for e in (app.get("env_var_names") or [])]
        has_ai_env_hints = any(AI_ENV_HINT_PATTERN.search(e) for e in env_names_list)

        # Ignore non-AI compute unless AI traces, hits, flows, AI env-var names, or a workload tag exist
        if not (traces or shadow_hits or console_hits or flows or has_ai_env_hints or "workload" in (app.get("tags") or {})):
            continue

        comp_rid = str(app.get("id") or "")
        activity_audit = activity_map.get(comp_rid.lower())

        sources = ["ARM Resource Graph"]
        if traces:
            sources.append("App Insights (OTel)")
        if console_hits:
            sources.append("Console Logs")
        if flows or nta_flows:
            sources.append("Network / VNet Flow Logs")
        if dns_flows:
            sources.append("Azure DNS Query Logs")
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

        # Attach VNet NTANetAnalytics / Azure Firewall flows matching the workload's subnet when known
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

        gov = _governance(app)
        if gov["is_tag_shadow"]:
            is_shadow = True

        comp_kind = str(app.get("kind") or "")
        comp_cat = "function_app" if app.get("is_function_app") or "functionapp" in comp_kind.lower() else (
            "container_app" if app["type"] == "microsoft.app/containerapps" else "web_app"
        )
        wl_id = _unique_workload_id(name, comp_rid, name_counts, used_ids)

        workloads.append(
            DiscoveredWorkload(
                id=wl_id,
                name=name,
                resource_id=comp_rid,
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
                service_category=comp_cat,
                diagnostic_settings_enabled=app.get("diagnostic_settings_enabled"),
                raw_evidence={
                    "arm_compute": {
                        "id": comp_rid,
                        "name": name,
                        "type": app["type"],
                        "kind": comp_kind,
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
                        "policy_compliance_state": app.get("policy_compliance_state", "Unknown"),
                        "runtime_stack": app.get("runtime_stack", ""),
                        "function_names": list(app.get("function_names") or []),
                        "easy_auth_enabled": app.get("easy_auth_enabled"),
                        "easy_auth_unauthenticated_action": app.get("easy_auth_unauthenticated_action", ""),
                        "diagnostic_settings_enabled": app.get("diagnostic_settings_enabled"),
                        "diagnostic_destinations": list(app.get("diagnostic_destinations") or []),
                        "appsettings_blocked_for_reader": bool(app.get("appsettings_blocked_for_reader", False)),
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
                    **({"dns_query_evidence": dns_evidence[:10]} if dns_evidence else {}),
                    **({"activity_audit": activity_audit} if activity_audit else {}),
                },
                **gov,
            )
        )

    # 2b. Unmatched DNS query source IPs become shadow egress workloads (NETFLOW_EGRESS pattern)
    workloads.extend(
        build_unmatched_dns_shadow_workloads(
            dns_attr["unmatched_shadow_egress"],
            arm_data,
            used_ids=used_ids,
        )
    )

    pp_data = arm_data.get("power_platform")
    if isinstance(pp_data, dict):
        from collectors.power_platform import build_power_platform_workloads

        workloads.extend(build_power_platform_workloads(pp_data, used_ids=used_ids))

    apply_governance_context(workloads, arm_data)
    _attach_azure_secops_and_cost(workloads, arm_data, app_logs)
    if isinstance(arm_data.get("purview_ai"), dict):
        attach_purview_ai_evidence(
            workloads,
            arm_data["purview_ai"],
            entra_identity=arm_data.get("entra_identity") if isinstance(arm_data.get("entra_identity"), dict) else None,
        )
    return workloads


def _host(url: str) -> str:
    h = str(url or "").strip().lower()
    h = h.split("://", 1)[1] if "://" in h else h
    return h.split("/", 1)[0].split(":", 1)[0]


_SERVICE_KIND_BY_TYPE = {
    "microsoft.cognitiveservices/accounts/projects": "FoundryProject",
    "microsoft.app/containerapps": "ContainerApp",
    "microsoft.compute/virtualmachines": "VirtualMachine",
    "microsoft.machinelearningservices/workspaces/onlineendpoints": "AMLOnlineEndpoint",
    "microsoft.apimanagement/service": "APIM",
    "microsoft.containerservice/managedclusters": "AKS",
}


def _service_kind(w: DiscoveredWorkload, meta: dict[str, Any]) -> str:
    rtype = w.resource_type.lower()
    kind = str(meta.get("kind") or "")
    if rtype == "microsoft.cognitiveservices/accounts":
        return kind or "CognitiveServices"
    if rtype == "microsoft.web/sites":
        return "FunctionApp" if meta.get("is_function_app") or "functionapp" in kind.lower() else "AppService"
    if rtype == "microsoft.machinelearningservices/workspaces":
        return {"hub": "AIHub", "project": "AIProject"}.get(kind.lower(), "AMLWorkspace")
    return _SERVICE_KIND_BY_TYPE.get(rtype, kind or rtype.rsplit("/", 1)[-1])


def apply_governance_context(workloads: list[DiscoveredWorkload], arm_data: dict[str, Any]) -> None:
    """Fill cloud / service_kind / tags / tag hygiene / policy state from each workload's ARM metadata.

    Values the correlator already set (PolicyInsights index, explicit service kinds) are kept.
    """
    policy_by_rid = _build_policy_state_index(arm_data)
    for w in workloads:
        raw = w.raw_evidence or {}
        meta = next(
            (raw[k] for k in ("arm_account", "arm_compute", "arm_ml_workspace", "arm_ml_endpoint") if isinstance(raw.get(k), dict)),
            {},
        )
        w.cloud = "azure"
        w.service_kind = w.service_kind or _service_kind(w, meta)
        if not w.tags and not w.missing_governance_tags:
            w.tags, w.missing_governance_tags, w.is_tag_shadow = evaluate_tag_hygiene(
                meta.get("tags"), has_explicit_tags_field="tags" in meta
            )
        if not w.policy_compliance_state or w.policy_compliance_state == "Unknown":
            w.policy_compliance_state = policy_by_rid.get(str(w.resource_id or "").lower()) or str(
                meta.get("policy_compliance_state") or "Unknown"
            )


def _normalize_defender_alert_id(raw: Any) -> str:
    """Canonicalize Defender alert IDs across ARM resource IDs and Log Analytics SystemAlertId."""
    text = str(raw or "").strip().rstrip("/")
    if not text:
        return ""
    segment = text.rsplit("/", 1)[-1].strip()
    segment = re.sub(r"^\d+_(?=.+)", "", segment)
    return segment.lower()


def _attach_azure_secops_and_cost(
    workloads: list[DiscoveredWorkload],
    arm_data: dict[str, Any],
    app_logs: dict[str, Any],
) -> None:
    """Attach Defender alerts, Sentinel incidents, and non-duplicated 30d actual spend per workload."""
    arm_alerts = list(arm_data.get("defender_alerts") or [])
    kql_alerts = list((app_logs or {}).get("security_alerts_kql") or [])
    seen_alert_keys: set[tuple[str, ...]] = set()
    all_alerts: list[dict[str, Any]] = []
    for a in [*arm_alerts, *kql_alerts]:
        canon_id = next(
            (
                cid
                for raw in (a.get("system_alert_id"), a.get("vendor_original_id"), a.get("id"), a.get("name"))
                if (cid := _normalize_defender_alert_id(raw))
            ),
            "",
        )
        if canon_id:
            key: tuple[str, ...] = ("id", canon_id)
        else:
            key = (
                "fallback",
                str(a.get("alert_display_name") or "").strip().lower(),
                str(a.get("time_generated_utc") or "").strip(),
            )
        if key not in seen_alert_keys:
            seen_alert_keys.add(key)
            all_alerts.append(a)

    sentinel_incidents = list((app_logs or {}).get("sentinel_incidents_kql") or [])
    cost_mgmt = arm_data.get("cost_management") or {}
    cost_by_res: dict[str, dict[str, Any]] = cost_mgmt.get("by_resource") or {}

    for w in workloads:
        w_rid_low = str(w.resource_id or "").strip().lower()
        w_name_low = str(w.name or "").strip().lower()

        matched_alerts: list[dict[str, Any]] = []
        matched_alert_ids: set[str] = set()
        for a in all_alerts:
            a_rid_low = str(a.get("resource_id") or "").strip().lower()
            entity_low = str(a.get("compromised_entity") or "").strip().lower()
            entity_host = entity_low.split(".", 1)[0] if entity_low else ""
            title_low = str(a.get("alert_display_name") or "").lower()
            is_match = False
            if w_rid_low and a_rid_low and (a_rid_low == w_rid_low):
                is_match = True
            elif w_name_low and (
                entity_low == w_name_low
                or entity_host == w_name_low
                or w_name_low in entity_low
                or w_name_low in title_low
            ):
                is_match = True
            if is_match:
                matched_alerts.append(a)
                for id_key in (a.get("system_alert_id"), a.get("vendor_original_id"), a.get("id"), a.get("name")):
                    if id_key:
                        matched_alert_ids.add(str(id_key).lower())
                        norm = _normalize_defender_alert_id(id_key)
                        if norm:
                            matched_alert_ids.add(norm)
        w.security_alerts = matched_alerts

        matched_incidents: list[dict[str, Any]] = []
        for inc in sentinel_incidents:
            inc_alert_ids: set[str] = set()
            for x in inc.get("alert_ids") or []:
                if x:
                    inc_alert_ids.add(str(x).lower())
                    norm = _normalize_defender_alert_id(x)
                    if norm:
                        inc_alert_ids.add(norm)
            inc_title_low = str(inc.get("title") or "").lower()
            if (inc_alert_ids & matched_alert_ids) or (w_name_low and w_name_low in inc_title_low):
                matched_incidents.append(inc)
        w.sentinel_incidents = matched_incidents

        # Prevent double-counting parent workspace/account spend onto sub-resources (models/jobs/projects)
        is_subresource = (
            w.workload_kind in ("ML_MODEL", "ML_TRAINING_JOB")
            or w.resource_type.lower() == "microsoft.cognitiveservices/accounts/projects"
        )
        if not is_subresource and w_rid_low and w_rid_low in cost_by_res:
            centry = cost_by_res[w_rid_low]
            w.actual_cost_30d = float(centry.get("actual_cost_30d") or centry.get("cost_30d") or 0.0)
            w.cost_currency = str(centry.get("currency") or cost_mgmt.get("currency") or "USD")
            w.cost_source = str(centry.get("source") or "azure_cost_management")


def _coerce_trace(item: Any) -> TraceExecution | None:
    if isinstance(item, TraceExecution):
        return item
    if isinstance(item, dict):
        try:
            return TraceExecution.model_validate(item)
        except Exception:
            spans_raw = item.get("spans") or []
            spans = [AgentSpanNode.model_validate(s) for s in spans_raw if isinstance(s, dict)]
            return TraceExecution(
                operation_id=str(item.get("operation_id") or "gcp-op"),
                conversation_id=str(item.get("conversation_id") or "gcp-conv"),
                span_count=int(item.get("span_count") or len(spans)),
                is_runaway_loop=bool(item.get("is_runaway_loop", False)),
                spans=spans,
            )
    return None


def _coerce_flow(item: Any) -> NetworkFlowRecord | None:
    if isinstance(item, NetworkFlowRecord):
        return item
    if isinstance(item, dict):
        try:
            return NetworkFlowRecord.model_validate(item)
        except Exception:
            return None
    return None


def correlate_gcp_inventory(gcp_data: dict[str, Any]) -> list[DiscoveredWorkload]:
    """Correlate GCP CAI, Vertex, Discovery Engine, Serverless, API Keys, and Logs into DiscoveredWorkload."""
    if not gcp_data:
        return []

    workloads: list[DiscoveredWorkload] = []
    project_ids = list(gcp_data.get("project_ids") or [])
    default_pid = project_ids[0] if project_ids else ""

    logs = gcp_data.get("logs") or {}
    traces_raw: dict[str, list[Any]] = logs.get("otel_traces_by_workload") or {}
    egress_raw: dict[str, list[Any]] = logs.get("egress_by_workload") or {}
    console_map: dict[str, list[dict[str, Any]]] = logs.get("console_ai_hits") or {}
    data_access_map: dict[str, bool] = logs.get("data_access_logging_enabled") or {}

    ext_domains = get_external_ai_domains()

    # 1. Vertex AI Endpoints & Models & Reasoning Engines
    vertex = gcp_data.get("vertex") or {}
    for ep in vertex.get("endpoints") or []:
        name = str(ep.get("name") or "")
        if not name:
            continue
        pid = str(ep.get("project_id") or default_pid)
        rid = str(ep.get("id") or f"projects/{pid}/locations/{ep.get('location', 'global')}/endpoints/{name}")
        tags_dict, missing_tags, is_untagged = evaluate_tag_hygiene(ep.get("labels"), has_explicit_tags_field=True)
        req_log = bool(ep.get("request_response_logging_enabled", False))
        ep_models = [str(m) for m in (ep.get("deployed_models") or []) if m]
        roles: list[RoleAssignmentInfo] = []
        sa = str(ep.get("service_account") or "")
        if sa and "-compute@developer.gserviceaccount.com" in sa:
            roles.append(RoleAssignmentInfo(role_name="Editor (Default Compute SA)", role_guid="roles/editor", scope=pid, is_privileged=True))

        workloads.append(
            DiscoveredWorkload(
                id=f"gcp-{name}",
                name=name,
                resource_id=rid,
                resource_type="aiplatform.googleapis.com/Endpoint",
                location=str(ep.get("location") or "us-central1"),
                workload_kind="NATIVE_MODEL_SERVICE",
                cloud="gcp",
                is_agent=False,
                is_multi_agent=False,
                is_native_azure_ai=False,
                is_shadow_ai=is_untagged,
                discovery_sources=["Cloud Asset Inventory", "Vertex AI API"],
                models=ep_models,
                providers=["gcp.vertex_ai"],
                managed_identity_roles=roles,
                app_insights_enabled=req_log,
                diagnostic_settings_enabled=req_log,
                service_kind="VertexEndpoint",
                service_category="vertex_endpoint",
                tags=tags_dict,
                missing_governance_tags=missing_tags,
                is_tag_shadow=is_untagged,
                raw_evidence={"project_id": pid, "gcp_resource": ep, "data_access_logging_enabled": data_access_map},
            )
        )

    for mod in vertex.get("models") or []:
        name = str(mod.get("name") or "")
        if not name:
            continue
        pid = str(mod.get("project_id") or default_pid)
        rid = str(mod.get("id") or f"projects/{pid}/locations/{mod.get('location', 'global')}/models/{name}")
        tags_dict, missing_tags, is_untagged = evaluate_tag_hygiene(mod.get("labels"), has_explicit_tags_field=True)
        workloads.append(
            DiscoveredWorkload(
                id=f"gcp-model-{name}",
                name=name,
                resource_id=rid,
                resource_type="aiplatform.googleapis.com/Model",
                location=str(mod.get("location") or "us-central1"),
                workload_kind="NATIVE_MODEL_SERVICE",
                cloud="gcp",
                is_shadow_ai=is_untagged,
                discovery_sources=["Cloud Asset Inventory", "Vertex AI API"],
                models=[name],
                providers=["gcp.vertex_ai"],
                app_insights_enabled=bool(data_access_map.get("aiplatform.googleapis.com", False)),
                service_kind="VertexModel",
                service_category="vertex_model",
                tags=tags_dict,
                missing_governance_tags=missing_tags,
                is_tag_shadow=is_untagged,
                raw_evidence={"project_id": pid, "gcp_resource": mod, "data_access_logging_enabled": data_access_map},
            )
        )

    for re_item in vertex.get("reasoning_engines") or []:
        name = str(re_item.get("name") or "")
        if not name:
            continue
        pid = str(re_item.get("project_id") or default_pid)
        rid = str(re_item.get("id") or f"projects/{pid}/locations/{re_item.get('location', 'global')}/reasoningEngines/{name}")
        tags_dict, missing_tags, is_untagged = evaluate_tag_hygiene(re_item.get("labels"), has_explicit_tags_field=True)
        workloads.append(
            DiscoveredWorkload(
                id=f"gcp-agent-{name}",
                name=name,
                resource_id=rid,
                resource_type="aiplatform.googleapis.com/ReasoningEngine",
                location=str(re_item.get("location") or "us-central1"),
                workload_kind="SINGLE_AGENT",
                cloud="gcp",
                is_agent=True,
                is_shadow_ai=is_untagged,
                discovery_sources=["Vertex AI ReasoningEngines API"],
                models=[str(re_item.get("model") or "gemini-2.5-flash")],
                providers=["gcp.vertex_ai"],
                app_insights_enabled=bool(data_access_map.get("aiplatform.googleapis.com", False)),
                service_kind="ReasoningEngine",
                service_category="vertex_agent_engine",
                tags=tags_dict,
                missing_governance_tags=missing_tags,
                is_tag_shadow=is_untagged,
                raw_evidence={"project_id": pid, "gcp_resource": re_item, "data_access_logging_enabled": data_access_map},
            )
        )

    # Promote Vertex jobs/pipelines to first-class ML_TRAINING_JOB workloads
    for job in vertex.get("jobs_and_pipelines") or []:
        jname = str(job.get("name") or "")
        if not jname:
            continue
        pid = str(job.get("project_id") or default_pid)
        jrid = str(job.get("id") or f"projects/{pid}/locations/{job.get('location', 'us-central1')}/trainingPipelines/{jname}")
        tags_dict, missing_tags, is_untagged = evaluate_tag_hygiene(job.get("labels"), has_explicit_tags_field=True)
        workloads.append(
            DiscoveredWorkload(
                id=f"gcp-job-{jname}",
                name=jname,
                resource_id=jrid,
                resource_type=str(job.get("asset_type") or "aiplatform.googleapis.com/TrainingPipeline"),
                location=str(job.get("location") or "us-central1"),
                workload_kind="ML_TRAINING_JOB",
                cloud="gcp",
                is_shadow_ai=is_untagged,
                discovery_sources=["Cloud Asset Inventory", "Vertex AI API"],
                models=[],
                providers=["gcp.vertex_ai"],
                app_insights_enabled=True,
                service_kind="VertexJob",
                service_category="vertex_job",
                tags=tags_dict,
                missing_governance_tags=missing_tags,
                is_tag_shadow=is_untagged,
                raw_evidence={"project_id": pid, "gcp_resource": job},
            )
        )

    # 2. Discovery Engine / Gemini Enterprise
    de = gcp_data.get("discovery_engine") or {}
    de_agents = list(de.get("agents") or [])
    for eng in de.get("engines") or []:
        name = str(eng.get("name") or "")
        if not name:
            continue
        pid = str(eng.get("project_id") or default_pid)
        rid = str(eng.get("id") or f"projects/{pid}/locations/global/engines/{name}")
        tags_dict, missing_tags, is_untagged = evaluate_tag_hygiene(eng.get("labels"), has_explicit_tags_field=True)
        linked_agents = [str(a.get("name") or a.get("id") or "") for a in de_agents if a.get("engine_name") in (None, "", name)]
        usage_log_on = bool(de.get("usage_audit_logging_enabled", False))
        workloads.append(
            DiscoveredWorkload(
                id=f"gcp-de-{name}",
                name=name,
                resource_id=rid,
                resource_type="discoveryengine.googleapis.com/Engine",
                location=str(eng.get("location") or "global"),
                workload_kind="SINGLE_AGENT" if linked_agents else "NATIVE_MODEL_SERVICE",
                cloud="gcp",
                is_agent=bool(linked_agents),
                sub_agents=sorted(set(a for a in linked_agents if a)),
                is_shadow_ai=is_untagged,
                discovery_sources=["Discovery Engine API"],
                providers=["gcp.discovery_engine"],
                app_insights_enabled=usage_log_on,
                diagnostic_settings_enabled=usage_log_on,
                service_kind="DiscoveryEngine",
                service_category="discovery_engine",
                tags=tags_dict,
                missing_governance_tags=missing_tags,
                is_tag_shadow=is_untagged,
                raw_evidence={"project_id": pid, "gcp_resource": eng, "data_access_logging_enabled": data_access_map},
            )
        )

    # 3. Cloud Run Services & Cloud Functions (merge Gen2 backing Cloud Run services into Functions)
    serverless = gcp_data.get("serverless") or {}
    raw_run_services = [dict(s) for s in (serverless.get("cloud_run_services") or []) if isinstance(s, dict)]
    raw_functions = [dict(f) for f in (serverless.get("cloud_functions") or []) if isinstance(f, dict)]
    aa_images: dict[str, dict[str, Any]] = (gcp_data.get("artifact_analysis") or {}).get("images") or {}

    def _canonical_img(uri: str) -> str:
        clean = str(uri or "").strip().lower()
        for prefix in ("https://", "http://"):
            if clean.startswith(prefix):
                clean = clean[len(prefix):]
        if "@sha256:" in clean:
            clean = clean.split("@sha256:", 1)[0]
        elif ":" in clean.rsplit("/", 1)[-1]:
            clean = clean.rsplit(":", 1)[0]
        return clean

    for sdict in (*raw_run_services, *raw_functions):
        if sdict.get("image_vulnerabilities") or not aa_images:
            continue
        for img in sdict.get("container_images") or []:
            matched = aa_images.get(str(img)) or aa_images.get(_canonical_img(str(img)))
            if matched:
                sdict["image_vulnerabilities"] = matched
                break

    fn_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    fn_by_name: dict[str, dict[str, Any]] = {}
    for fn in raw_functions:
        fname = str(fn.get("name") or "")
        if not fname:
            continue
        fpid = str(fn.get("project_id") or default_pid)
        floc = str(fn.get("location") or "")
        fn_by_key[(fpid, floc, fname)] = fn
        fn_by_name.setdefault(fname, fn)

    deduped_run_services: list[dict[str, Any]] = []
    for svc in raw_run_services:
        sname = str(svc.get("name") or "")
        spid = str(svc.get("project_id") or default_pid)
        sloc = str(svc.get("location") or "")
        svc_labels = svc.get("labels") if isinstance(svc.get("labels"), dict) else {}
        matched_fn = fn_by_key.get((spid, sloc, sname))
        if matched_fn is None and str(svc_labels.get("goog-managed-by") or "").lower() == "cloudfunctions":
            matched_fn = fn_by_name.get(sname)

        if matched_fn is not None:
            # Merge backing Cloud Run metadata into the Gen2 Cloud Function instead of emitting a duplicate
            matched_fn["backing_cloud_run_id"] = str(svc.get("id") or "")
            if not matched_fn.get("uri") and svc.get("uri"):
                matched_fn["uri"] = svc.get("uri")
            if not matched_fn.get("vpc_egress") and svc.get("vpc_egress"):
                matched_fn["vpc_egress"] = svc.get("vpc_egress")
            if not matched_fn.get("vpc_connector") and svc.get("vpc_connector"):
                matched_fn["vpc_connector"] = svc.get("vpc_connector")
            if svc.get("allow_unauthenticated"):
                matched_fn["allow_unauthenticated"] = True
            if svc.get("has_cloud_trace_env"):
                matched_fn["has_cloud_trace_env"] = True
            for list_key in (
                "vpc_subnetworks",
                "env_var_names",
                "secret_ref_env_names",
                "inline_secret_env_names",
                "ai_env_hints",
                "container_images",
            ):
                merged_vals = list(dict.fromkeys([*(matched_fn.get(list_key) or []), *(svc.get(list_key) or [])]))
                matched_fn[list_key] = merged_vals
            if not matched_fn.get("labels") and svc_labels:
                matched_fn["labels"] = dict(svc_labels)
            continue

        deduped_run_services.append(svc)

    from collectors.gcp.classification import classify_gcp_serverless
    from collectors.gcp.flow_attribution import attribute_flows

    _net = gcp_data.get("network") or {}
    _flow_attr = attribute_flows(
        list(_net.get("vpc_flow_events") or []),
        list(_net.get("flow_logs_enabled_subnets") or []),
        [*deduped_run_services, *raw_functions],
    )
    _sa_ai_roles: dict[str, list[str]] = gcp_data.get("sa_ai_roles") or {}
    _audit_events = list(logs.get("audit_events") or [])
    _logs_partial = [f"logs_miner:{e.get('collector')}" for e in (logs.get("collector_errors") or []) if isinstance(e, dict)]

    for svc, rtype, svc_cat in [
        *[(s, "run.googleapis.com/Service", "cloud_run") for s in deduped_run_services],
        *[(f, "cloudfunctions.googleapis.com/Function", "cloud_function") for f in raw_functions],
    ]:
        name = str(svc.get("name") or "")
        if not name:
            continue
        pid = str(svc.get("project_id") or default_pid)
        traces = [t for raw_t in _match_key(name, traces_raw) if (t := _coerce_trace(raw_t)) is not None]
        flows = [f for raw_f in _match_key(name, egress_raw) if (f := _coerce_flow(raw_f)) is not None]
        attributed_flows = [
            f for raw_f in _flow_attr["attributed_by_workload"].get(name, []) if (f := _coerce_flow({**raw_f, "source_table": raw_f.get("source_table") or "compute.googleapis.com/vpc_flows"})) is not None
        ]
        flows = [*flows, *attributed_flows]
        console_hits = _match_key(name, console_map)
        ai_hints = list(svc.get("ai_env_hints") or [])
        labels_dict, missing_tags, is_untagged = evaluate_tag_hygiene(svc.get("labels"), has_explicit_tags_field=True)

        _cls, _evidence = classify_gcp_serverless(
            svc, workload_id=name, traces=traces, flows=flows, console_hits=console_hits, sa_ai_roles=_sa_ai_roles,
            audit_events=_audit_events, data_access_map=data_access_map, logs_partial=_logs_partial,
            attributed_flow_count=len([f for f in attributed_flows if f.is_external_ai]),
        )
        _strong_or_cap = any(e.signal_type in ("iam_ai_permissions", "gcp_audit_model_invoke", "gcp_audit_agent_query") for e in _evidence)

        if not (traces or flows or console_hits or ai_hints or svc.get("has_ai_package_hint") or "agent" in labels_dict or "workload" in labels_dict or _strong_or_cap):
            continue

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
                if sp.operation in ("invoke_agent", "execute_tool"):
                    is_agent = True
                if sp.agent_name and sp.operation == "invoke_agent":
                    agents_set.add(sp.agent_name)
                tokens_in += sp.tokens_in
                tokens_out += sp.tokens_out

        sub_agents = sorted(agents_set)
        is_multi = len(sub_agents) >= 2
        egress_hosts = sorted({f.tls_sni for f in flows if f.tls_sni})
        has_external_ai = any(any(d in h for d in ext_domains) for h in egress_hosts) or any(
            "groq" in str(h).lower() or "openai_api_key" in str(h).lower() for h in ai_hints
        )
        if has_external_ai:
            providers_set.add("groq.external")
            if not models_set:
                models_set.add(DEFAULT_EXTERNAL_SHADOW_MODEL)
        elif not providers_set:
            providers_set.add("gcp.vertex_ai")

        trace_ok = bool(traces) or bool(svc.get("has_cloud_trace_env", False))
        if any(f.is_uninstrumented_shadow for f in flows):
            trace_ok = False

        is_agent = is_agent or _cls.is_agentic
        if is_multi:
            wkind = "MULTI_AGENT_SYSTEM"
        elif is_agent:
            wkind = "SINGLE_AGENT"
        elif (not trace_ok and has_external_ai) or is_untagged:
            wkind = "STEALTH_SHADOW_LLM"
        else:
            wkind = "NON_AGENT_LLM_APP"

        roles: list[RoleAssignmentInfo] = []
        sa = str(svc.get("service_account") or "")
        if svc.get("is_default_compute_sa") or ("-compute@developer.gserviceaccount.com" in sa):
            roles.append(RoleAssignmentInfo(role_name="Editor (Default Compute SA)", role_guid="roles/editor", scope=pid, is_privileged=True))
        elif sa:
            roles.append(RoleAssignmentInfo(role_name=f"SA: {sa}", role_guid="serviceAccount", scope=pid, is_privileged=False))

        sources = ["Cloud Asset Inventory"]
        if traces:
            sources.append("Cloud Trace (OTel)")
        if console_hits:
            sources.append("Cloud Logging")
        if flows:
            sources.append("VPC / Egress Logs")

        workloads.append(
            DiscoveredWorkload(
                id=name,
                name=name,
                resource_id=str(svc.get("id") or f"projects/{pid}/locations/{svc.get('location', 'asia-south1')}/{name}"),
                resource_type=rtype,
                location=str(svc.get("location") or "asia-south1"),
                workload_kind=wkind,
                cloud="gcp",
                is_agent=is_agent,
                is_multi_agent=is_multi,
                is_native_azure_ai=False,
                is_shadow_ai=has_external_ai or (not trace_ok) or is_untagged,
                discovery_sources=sources,
                models=sorted(models_set),
                providers=sorted(providers_set),
                tools_observed=sorted(tools_set),
                sub_agents=sub_agents,
                managed_identity_roles=roles,
                app_insights_enabled=trace_ok,
                network_egress_hosts=egress_hosts,
                tokens_in_24h=tokens_in,
                tokens_out_24h=tokens_out,
                call_count_24h=max(len(traces), len(flows), len(console_hits)),
                traces=traces,
                network_flows=flows,
                service_kind=svc_cat,
                service_category=svc_cat,
                tags=labels_dict,
                missing_governance_tags=missing_tags,
                is_tag_shadow=is_untagged,
                raw_evidence={
                    "project_id": pid,
                    "gcp_resource": svc,
                    "console_ai_hits": console_hits[:10],
                    "network_flows": [f.model_dump() for f in flows[:10]],
                    "data_access_logging_enabled": data_access_map,
                    "metrics": ((gcp_data.get("metrics") or {}).get("by_workload") or {}).get(name),
                    "classification": _cls.model_dump(),
                    "evidence": [{"signal": e.signal_type, "strength": e.strength.value, "source": e.source.value, "summary": e.summary} for e in _evidence],
                    "flow_attribution": {"attributed": len(attributed_flows), "mapping_confidence": attributed_flows[0].mapping_confidence if attributed_flows else None},
                },
            )
        )

    # 4. Managed AI Services (Document AI, Vision, Speech, Language)
    for ai_svc in gcp_data.get("ai_services") or []:
        name = str(ai_svc.get("name") or "")
        if not name:
            continue
        pid = str(ai_svc.get("project_id") or default_pid)
        kind = str(ai_svc.get("kind") or "DocumentAI")
        tags_dict, missing_tags, is_untagged = evaluate_tag_hygiene(ai_svc.get("labels"), has_explicit_tags_field=True)
        workloads.append(
            DiscoveredWorkload(
                id=f"gcp-svc-{name}",
                name=name,
                resource_id=str(ai_svc.get("id") or f"projects/{pid}/locations/{ai_svc.get('location', 'us')}/{name}"),
                resource_type=str(ai_svc.get("asset_type") or "documentai.googleapis.com/Processor"),
                location=str(ai_svc.get("location") or "us"),
                workload_kind="NATIVE_MODEL_SERVICE",
                cloud="gcp",
                is_shadow_ai=is_untagged,
                discovery_sources=["Cloud Asset Inventory"],
                models=[f"{kind.lower()}-service"],
                providers=[f"gcp.{kind.lower()}"],
                app_insights_enabled=True,
                service_kind=kind,
                service_category="gcp_managed_ai",
                tags=tags_dict,
                missing_governance_tags=missing_tags,
                is_tag_shadow=is_untagged,
                raw_evidence={"project_id": pid, "gcp_resource": ai_svc},
            )
        )

    # 5. Unrestricted / Generative Language API Keys
    for key in gcp_data.get("api_keys") or []:
        if not (key.get("unrestricted") or key.get("allows_generative_language")):
            continue
        kname = str(key.get("display_name") or key.get("uid") or key.get("name") or "gcp-api-key")
        pid = str(key.get("project_id") or default_pid)
        workloads.append(
            DiscoveredWorkload(
                id=f"gcp-key-{str(key.get('uid') or kname)[:16]}",
                name=kname,
                resource_id=str(key.get("name") or f"projects/{pid}/locations/global/keys/{kname}"),
                resource_type="apikeys.googleapis.com/Key",
                location="global",
                workload_kind="NATIVE_MODEL_SERVICE",
                cloud="gcp",
                is_shadow_ai=bool(key.get("unrestricted")),
                discovery_sources=["API Keys API"],
                providers=["gcp.generativelanguage"],
                local_auth_enabled=True,
                app_insights_enabled=True,
                service_kind="APIKey",
                service_category="gcp_api_key",
                raw_evidence={"project_id": pid, "gcp_resource": key},
            )
        )

    # Attach GCP Billing per-resource cost when available (avoiding double-count on jobs)
    gcp_billing = gcp_data.get("billing") or {}
    gcp_cost_by_res: dict[str, dict[str, Any]] = {
        str(k).lower(): v for k, v in (gcp_billing.get("by_resource") or {}).items() if isinstance(v, dict)
    }

    # Ensure unique DiscoveredWorkload.id across all GCP resources
    unique_workloads: list[DiscoveredWorkload] = []
    seen_ids: set[str] = set()
    for w in workloads:
        if w.id in seen_ids:
            continue
        seen_ids.add(w.id)
        if w.workload_kind not in ("ML_MODEL", "ML_TRAINING_JOB"):
            rid_low = str(w.resource_id or "").strip().lower()
            if rid_low and rid_low in gcp_cost_by_res:
                centry = gcp_cost_by_res[rid_low]
                w.actual_cost_30d = float(centry.get("cost_30d") or centry.get("actual_cost_30d") or 0.0)
                w.cost_currency = str(centry.get("currency") or gcp_billing.get("currency") or "USD")
                w.cost_source = str(centry.get("source") or "gcp_billing_bq_export")
        unique_workloads.append(w)

    # IaC cross-check (R02): attach the managed/unmanaged/unverified status of each live resource (by resource id).
    iac_status = (gcp_data.get("iac") or {}).get("status_by_resource") or {}
    for w in unique_workloads:
        res = w.raw_evidence.get("gcp_resource") if isinstance(w.raw_evidence, dict) else None
        status = iac_status.get(str((res or {}).get("id") or ""))
        if status:
            w.raw_evidence["iac_status"] = status
            if status == "unmanaged":
                w.is_shadow_ai = True

    return unique_workloads


_AWS_RESOURCE_TYPES: dict[tuple[str, str], str] = {
    ("lambda", "function"): "AWS::Lambda::Function",
    ("ec2", "instance"): "AWS::EC2::Instance",
    ("ecs", "service"): "AWS::ECS::Service",
    ("eks", "cluster"): "AWS::EKS::Cluster",
    ("sagemaker", "endpoint"): "AWS::SageMaker::Endpoint",
    ("sagemaker", "notebook_instance"): "AWS::SageMaker::NotebookInstance",
    ("sagemaker", "training_job"): "AWS::SageMaker::TrainingJob",
    ("sagemaker", "processing_job"): "AWS::SageMaker::ProcessingJob",
    ("bedrock", "agent"): "AWS::Bedrock::Agent",
    ("bedrock", "provisioned_throughput"): "AWS::Bedrock::ProvisionedModelThroughput",
    ("agentcore", "runtime"): "AWS::BedrockAgentCore::Runtime",
    ("agentcore", "gateway"): "AWS::BedrockAgentCore::Gateway",
    ("managed_ai", "service"): "AWS::ManagedAI::Resource",
    ("qbusiness", "application"): "AWS::QBusiness::Application",
    # playbook delta
    ("bedrock", "custom_model"): "AWS::Bedrock::CustomModel",
    ("bedrock", "imported_model"): "AWS::Bedrock::ImportedModel",
    ("bedrock", "custom_model_deployment"): "AWS::Bedrock::CustomModelDeployment",
    ("bedrock", "inference_profile"): "AWS::Bedrock::ApplicationInferenceProfile",
    ("bedrock", "marketplace_endpoint"): "AWS::Bedrock::MarketplaceModelEndpoint",
    ("bedrock", "prompt_router"): "AWS::Bedrock::PromptRouter",
    ("bedrock", "flow"): "AWS::Bedrock::Flow",
    ("agentcore", "browser"): "AWS::BedrockAgentCore::BrowserCustom",
    ("agentcore", "code_interpreter"): "AWS::BedrockAgentCore::CodeInterpreterCustom",
    ("agentcore", "harness"): "AWS::BedrockAgentCore::Harness",
    ("sagemaker", "inference_component"): "AWS::SageMaker::InferenceComponent",
    ("sagemaker", "transform_job"): "AWS::SageMaker::TransformJob",
    ("sagemaker", "tuning_job"): "AWS::SageMaker::HyperParameterTuningJob",
    ("sagemaker", "automl_job"): "AWS::SageMaker::AutoMLJob",
    ("sagemaker", "hyperpod_cluster"): "AWS::SageMaker::Cluster",
    ("stepfunctions", "state_machine"): "AWS::StepFunctions::StateMachine",
    ("apprunner", "service"): "AWS::AppRunner::Service",
    ("ecs", "task_definition"): "AWS::ECS::TaskDefinition",
    ("eks", "nodegroup"): "AWS::EKS::Nodegroup",
    ("batch", "job_definition"): "AWS::Batch::JobDefinition",
    ("s3vectors", "vector_bucket"): "AWS::S3Vectors::VectorBucket",
    ("aoss", "vector_collection"): "AWS::OpenSearchServerless::Collection",
    ("qapps", "app"): "AWS::QApps::QApp",
    ("qconnect", "assistant"): "AWS::Wisdom::Assistant",
    ("cross_service", "ai_resource"): "AWS::CrossService::AIResource",
}
_AWS_NATIVE = {("sagemaker", "endpoint"), ("sagemaker", "notebook_instance"), ("sagemaker", "training_job"),
               ("sagemaker", "processing_job"), ("bedrock", "provisioned_throughput"),
               ("managed_ai", "service"), ("qbusiness", "application"),
               ("bedrock", "custom_model"), ("bedrock", "imported_model"), ("bedrock", "custom_model_deployment"),
               ("bedrock", "inference_profile"), ("bedrock", "marketplace_endpoint"), ("bedrock", "prompt_router"), ("bedrock", "flow"),
               ("sagemaker", "inference_component"), ("sagemaker", "transform_job"), ("sagemaker", "tuning_job"),
               ("sagemaker", "automl_job"), ("sagemaker", "hyperpod_cluster"),
               ("s3vectors", "vector_bucket"), ("aoss", "vector_collection"), ("qapps", "app"), ("qconnect", "assistant")}


def correlate_aws_inventory(aws_data: dict[str, Any]) -> list[DiscoveredWorkload]:
    """Merge AWS Stage 1 + 2 + 3 + classification into `DiscoveredWorkload(cloud="aws")`.

    Only workloads classified as confirmed/suspected AI application/agent are emitted.
    `unknown` (incomplete telemetry) and `non_ai` workloads are surfaced via the AWS posture instead.
    """
    if not aws_data:
        return []
    inv = aws_data.get("inventory") or {}
    classified: dict[str, Any] = aws_data.get("classified") or {}
    evidence_by_wl: dict[str, list[dict[str, Any]]] = aws_data.get("evidence_by_workload") or {}
    coverage: dict[str, Any] = aws_data.get("coverage") or {}
    logs = aws_data.get("logs") or {}
    net = aws_data.get("network") or {}
    metrics_by_wl = (aws_data.get("metrics") or {}).get("by_workload") or {}
    iac_status_by_wl = (aws_data.get("iac") or {}).get("status_by_workload") or {}
    account_id = str(aws_data.get("account_id") or "")
    role_policies: dict[str, list[str]] = inv.get("role_policies") or {}
    invocation_logging = (inv.get("bedrock") or {}).get("invocation_logging") or {}
    s3_by_name = {b.get("name"): b for b in inv.get("s3") or []}
    kb_buckets: dict[str, list[str]] = {k.get("id"): list(k.get("bucket_names") or []) for k in (inv.get("bedrock") or {}).get("knowledge_bases") or []}
    assets_by_wl: dict[str, list[dict[str, Any]]] = {}
    for a in net.get("assets") or []:
        if a.get("workload_id"):
            assets_by_wl.setdefault(a["workload_id"], []).append(a)

    workloads: list[DiscoveredWorkload] = []
    seen: set[str] = set()
    for c in aws_data.get("candidates") or []:
        cls = classified.get(c["workload_id"]) or {}
        raw_label = cls.get("classification") or "unknown"
        label = str(getattr(raw_label, "value", raw_label))
        if label in ("unknown", "non_ai"):
            continue
        svc, rtype, res, region = c["service"], c["resource_type"], c.get("resource") or {}, c["region"]
        acct_id = str(c.get("account_id") or account_id)
        traces = [t for raw_t in (logs.get("traces_by_workload") or {}).get(c["workload_id"], []) if (t := _coerce_trace(raw_t)) is not None]
        flows = [f for raw_f in (net.get("egress_by_workload") or {}).get(c["workload_id"], []) if (f := _coerce_flow(raw_f)) is not None]
        evidence = evidence_by_wl.get(c["workload_id"], [])
        cov = coverage.get(c["workload_id"]) or {}

        models: set[str] = set()
        providers: set[str] = set()
        tools: set[str] = set()
        agents: set[str] = set()
        tin = tout = 0
        for tr in traces:
            for sp in tr.spans:
                if sp.model:
                    models.add(sp.model)
                if sp.provider:
                    providers.add(sp.provider)
                if sp.tool_name:
                    tools.add(sp.tool_name)
                if sp.operation == "invoke_agent" and sp.agent_name:
                    agents.add(sp.agent_name)
                tin += sp.tokens_in
                tout += sp.tokens_out
        if res.get("foundation_model"):
            models.add(str(res["foundation_model"]))
        models.update(str(m) for m in res.get("models") or [] if m)
        tools.update(str(g.get("name")) for g in res.get("action_groups") or [] if g.get("name"))
        tools.update(str(e["details"]["tool_name"]) for e in evidence if (e.get("details") or {}).get("tool_name"))
        for e in evidence:
            sig = str(e.get("signal_type") or "")
            if "bedrock" in sig:
                providers.add("aws.bedrock")
            elif "sagemaker" in sig:
                providers.add("aws.sagemaker")
            elif sig == "ai_provider_sdk_log":
                providers.add(str((e.get("details") or {}).get("matched_indicator") or "external").lower() + ".external")
            elif sig == "trace_ai_dependency" and (e.get("details") or {}).get("external"):
                providers.add(str((e.get("details") or {}).get("provider") or "external").lower().replace(" ", "-") + ".external")
        if svc == "bedrock":
            providers.add("aws.bedrock")
        if svc == "sagemaker":
            providers.add("aws.sagemaker")
        if not providers:
            providers.add("aws")

        behaviours = set(cls.get("behaviours") or [])
        is_agent = label.endswith("_agent")
        sub_agents = sorted(agents)
        is_multi = is_agent and (len(sub_agents) >= 2 or "DELEGATION_BETWEEN_AGENTS" in behaviours)
        native = (svc, rtype) in _AWS_NATIVE or (svc == "bedrock" and rtype == "agent")
        egress_hosts = sorted({f.tls_sni for f in flows if f.tls_sni})
        app_seen = bool(cov.get("application_telemetry_inspected")) and any(
            e.get("source") in ("application_telemetry", "aws_audit") for e in evidence
        )
        shadow_net = any(f.is_uninstrumented_shadow for f in flows)
        if "tags" in c:
            tags_dict, missing_tags, untagged = evaluate_tag_hygiene(c.get("tags"), has_explicit_tags_field=True)
        else:
            tags_dict, missing_tags, untagged = {}, [], False
        iac_status = iac_status_by_wl.get(c["workload_id"])

        if is_multi:
            kind = "MULTI_AGENT_SYSTEM"
        elif is_agent:
            kind = "SINGLE_AGENT"
        elif shadow_net and not app_seen and not native:
            kind = "STEALTH_SHADOW_LLM"
        elif native and not is_agent:
            kind = "NATIVE_MODEL_SERVICE"
        else:
            kind = "NON_AGENT_LLM_APP"

        region_log = invocation_logging.get(f"{acct_id}/{region}") or invocation_logging.get(region) or {}
        bedrock_log = region_log.get("enabled")
        if svc == "bedrock":
            logging_on: bool | None = bedrock_log
        elif svc == "sagemaker" and rtype == "endpoint":
            logging_on = bool(res.get("data_capture_enabled")) or bool(cov.get("application_telemetry_inspected"))
        else:
            logging_on = bool(cov.get("application_telemetry_inspected"))
        observes_bedrock = svc == "bedrock" or "aws.bedrock" in providers

        roles: list[RoleAssignmentInfo] = []
        for pol in role_policies.get(c.get("role_arn") or "", []):
            roles.append(RoleAssignmentInfo(role_name=pol, role_guid=pol, scope=c.get("role_arn") or account_id,
                                            is_privileged=pol in AWS_PRIVILEGED_MANAGED_POLICIES))

        wid = f"aws-{svc}-{c['name']}"
        if wid in seen:
            wid = c["workload_id"]
        seen.add(wid)

        kb_ids = [str(k.get("id")) for k in res.get("knowledge_bases") or []]
        kb_bucket_info = []
        for kid in kb_ids:
            for bname in kb_buckets.get(kid, []):
                b = s3_by_name.get(bname) or {}
                kb_bucket_info.append({"bucket": bname, "encrypted": (b.get("encryption") or {}).get("enabled")})

        sources = ["AWS Control Plane"]
        if cov.get("application_telemetry_inspected"):
            sources.append("CloudWatch Logs")
        if cov.get("aws_audit_inspected"):
            sources.append("CloudTrail")
        if flows:
            sources.append("VPC Flow / Route 53 Logs")
        sigs = {str(e.get("signal_type") or "") for e in evidence}
        for sig, label in (("cloudtrail_lake_invoke", "CloudTrail Lake"), ("trace_ai_dependency", "X-Ray / Application Signals"),
                           ("securityhub_ai_inventory", "Security Hub AI Inventory"), ("cross_service_ai_inventory", "Cross-Service Search"),
                           ("ai_billing_attributed", "Cost Explorer"), ("ai_package_detected", "SBOM / Package Inventory")):
            if sig in sigs and label not in sources:
                sources.append(label)

        incomplete = not (cov.get("resource_config_inspected") and cov.get("application_telemetry_inspected")
                          and cov.get("aws_audit_inspected") and not cov.get("partial_failures"))
        workloads.append(
            DiscoveredWorkload(
                id=wid, name=str(c["name"]), resource_id=str(c.get("arn") or c["resource_id"]),
                resource_type=_AWS_RESOURCE_TYPES.get((svc, rtype), f"AWS::{svc}::{rtype}"),
                location=region, workload_kind=kind, cloud="aws", is_agent=is_agent, is_multi_agent=is_multi,
                is_native_azure_ai=False, is_shadow_ai=(kind == "STEALTH_SHADOW_LLM") or untagged or iac_status == "unmanaged",
                discovery_sources=sources, models=sorted(models), providers=sorted(providers),
                tools_observed=sorted(tools), sub_agents=sub_agents, managed_identity_roles=roles,
                app_insights_enabled=bool(logging_on) and not shadow_net,
                diagnostic_settings_enabled=logging_on if native else None,
                network_egress_hosts=egress_hosts, tokens_in_24h=tin, tokens_out_24h=tout,
                call_count_24h=sum(1 for e in evidence if str(e.get("signal_type", "")).endswith(("_invocation_log", "_invoke"))),
                traces=traces, network_flows=flows, service_kind=f"{svc}:{rtype}", service_category=f"aws_{svc}",
                tags=tags_dict, missing_governance_tags=missing_tags, is_tag_shadow=untagged,
                raw_evidence={
                    "project_id": acct_id, "account_id": acct_id, "aws_resource": res,
                    "classification": cls, "evidence_count": len(evidence),
                    "evidence_signals": sorted({str(e.get("signal_type")) for e in evidence}),
                    "evidence": [
                        {
                            "signal": e.get("signal_type") or e.get("signal"),
                            "strength": getattr(e.get("strength"), "value", e.get("strength")),
                            "source": getattr(e.get("source"), "value", e.get("source")),
                            "summary": e.get("summary"),
                        }
                        for e in evidence
                    ],
                    "telemetry_incomplete": incomplete, "telemetry_coverage": cov,
                    "bedrock_invocation_logging_enabled": bedrock_log if observes_bedrock else None,
                    "observes_bedrock": observes_bedrock,
                    "console_ai_hits": (logs.get("console_ai_hits") or {}).get(c["workload_id"], [])[:10],
                    "network_flows": [f.model_dump() for f in flows[:10]],
                    "enis": assets_by_wl.get(c["workload_id"], []),
                    "metrics": metrics_by_wl.get(c["workload_id"], [])[:20], "iac_status": iac_status,
                    "kb_buckets": kb_bucket_info, "role_policies": role_policies.get(c.get("role_arn") or "", []),
                    "network_visibility": net.get("visibility_status"),
                    "cloudtrail_state": ((net.get("component_states") or {}).get("cloudtrail") or {}).get("state", "unavailable"),
                    "flow_logs_state": ((net.get("component_states") or {}).get("vpc_flow_logs") or {}).get("state", "unavailable"),
                    "shared_eni_ids": [
                        a.get("eni_id") for a in net.get("assets") or []
                        if a.get("uncertain") and str(a.get("uncertainty_reason") or "").startswith("Shared Lambda")
                        and svc == "lambda" and a.get("vpc_id") and a.get("vpc_id") == c.get("vpc_id")
                    ],
                    "anomalies": [a for a in net.get("anomalies") or [] if a.get("workload_id") == c["workload_id"]],
                },
            )
        )
    return workloads
