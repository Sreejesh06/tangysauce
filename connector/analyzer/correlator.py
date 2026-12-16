"""
3-Layer Telemetry Correlator (`correlator.py`).

Stitches Stage 1 (ARM Control Plane & RBAC), Stage 2 (App Insights OTel spans
+ Container/AppService Console Logs), and Stage 3 (VNet Flow / Egress Logs)
into unified `DiscoveredWorkload` objects with reconstructed agent span trees.
"""

from __future__ import annotations

import os
from typing import Any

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
    """Check `owner`, `agent`, and `repo` tag groups; return (tags_dict, missing_groups, is_untagged_shadow)."""
    if not isinstance(raw_tags, dict):
        tags: dict[str, str] = {}
    else:
        tags = {str(k): str(v) for k, v in raw_tags.items() if str(k).strip()}

    lower_tags = {k.lower(): v.strip() for k, v in tags.items() if isinstance(v, str) and v.strip()}
    missing: list[str] = []
    if not any(k in lower_tags for k in OWNER_TAG_KEYS):
        missing.append("owner")
    if not any(k in lower_tags for k in AGENT_TAG_KEYS):
        missing.append("agent")
    if not any(k in lower_tags for k in REPO_TAG_KEYS):
        missing.append("repo")

    is_untagged_shadow = has_explicit_tags_field and len(tags) == 0
    return tags, missing, is_untagged_shadow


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
    egress_map: dict[str, list[NetworkFlowRecord]] = net_flows.get("egress_by_workload", {})
    nta_flows: list[NetworkFlowRecord] = net_flows.get("nta_flows", [])
    policy_by_rid = _build_policy_state_index(arm_data)

    # 1. Native Azure OpenAI / Foundry / Cognitive Services accounts
    aoai_metrics = app_logs.get("aoai_metrics", {})
    metrics_by_rid: dict[str, dict[str, int]] = aoai_metrics.get("by_resource") or {}
    aoai_diag = app_logs.get("aoai_diag_summary", [])
    ai_accounts = arm_data.get("ai_accounts", [])

    for acct in ai_accounts:
        acct_rid = str(acct.get("id") or "")
        acct_rid_low = acct_rid.lower()
        raw_kind = str(acct.get("kind") or "OpenAI")
        service_cat = str(
            acct.get("service_category")
            or COGNITIVE_SERVICE_KIND_MAP.get(raw_kind.lower(), raw_kind.lower())
        )
        is_llm_kind = service_cat in ("azure_openai", "azure_ai_foundry", "multi_service_ai")

        models = [d["model_name"] for d in acct.get("deployments", []) if d.get("model_name")]
        if not models and not is_llm_kind:
            models = [f"{service_cat}-service"]

        provider_name = "azure.ai.openai" if service_cat == "azure_openai" else (
            "azure.ai.foundry" if service_cat == "azure_ai_foundry" else f"azure.cognitive.{service_cat}"
        )

        # Attribute diagnostics & metrics to this specific account when _ResourceId is present
        acct_diag = [
            d for d in aoai_diag
            if str(d.get("_ResourceId") or "").strip().lower() == acct_rid_low
        ]
        if not acct_diag and aoai_diag and all(not d.get("_ResourceId") for d in aoai_diag) and len(ai_accounts) == 1:
            acct_diag = aoai_diag

        acct_calls = sum(int(d.get("Calls") or 0) for d in acct_diag)
        if acct_rid_low in metrics_by_rid:
            tok_in = int(metrics_by_rid[acct_rid_low].get("prompt_tokens") or 0)
            tok_out = int(metrics_by_rid[acct_rid_low].get("completion_tokens") or 0)
            if acct_calls == 0:
                acct_calls = int(metrics_by_rid[acct_rid_low].get("total_calls") or 0)
        elif not metrics_by_rid and len(ai_accounts) == 1 and is_llm_kind:
            tok_in = int(aoai_metrics.get("prompt_tokens") or 0)
            tok_out = int(aoai_metrics.get("completion_tokens") or 0)
            if acct_calls == 0:
                acct_calls = int(aoai_metrics.get("total_calls") or 0)
        else:
            tok_in = 0
            tok_out = 0

        diag_enabled = acct.get("diagnostic_settings_enabled")
        sources = ["ARM Resource Graph"]
        if diag_enabled:
            sources.append("AzureDiagnostics")
        if acct_diag or tok_in or tok_out or acct_calls:
            sources.append("AzureMetrics")

        tags_dict, missing_tags, is_untagged = evaluate_tag_hygiene(
            acct.get("tags"),
            has_explicit_tags_field="tags" in acct,
        )

        workloads.append(
            DiscoveredWorkload(
                id=acct["name"],
                name=acct["name"],
                resource_id=acct_rid,
                resource_type=acct["type"],
                location=acct["location"],
                workload_kind="NATIVE_MODEL_SERVICE",
                is_agent=False,
                is_multi_agent=False,
                is_native_azure_ai=True,
                is_shadow_ai=is_untagged,
                discovery_sources=sources,
                models=models,
                providers=[provider_name],
                managed_identity_roles=acct.get("roles", []),
                app_insights_enabled=bool(diag_enabled),
                local_auth_enabled=not bool(acct.get("disable_local_auth", False)),
                tokens_in_24h=tok_in,
                tokens_out_24h=tok_out,
                call_count_24h=acct_calls,
                service_kind=raw_kind,
                service_category=service_cat,
                tags=tags_dict,
                missing_governance_tags=missing_tags,
                is_tag_shadow=is_untagged,
                policy_compliance_state=policy_by_rid.get(acct_rid_low, "Unknown"),
                diagnostic_settings_enabled=bool(diag_enabled) if diag_enabled is not None else None,
                raw_evidence={
                    "arm_account": acct,
                    "azure_diagnostics": acct_diag[:10],
                    "azure_metrics": {"prompt_tokens": tok_in, "completion_tokens": tok_out},
                },
            )
        )

    # 1b. Microsoft Foundry Projects (ARM accounts/projects + optional opt-in agents)
    for proj in arm_data.get("foundry_projects", []):
        proj_rid = str(proj.get("id") or "")
        proj_rid_low = proj_rid.lower()
        proj_name = str(proj.get("name") or "")
        if not proj_name:
            continue
        proj_agents = proj.get("agents") or []
        ag_models = sorted({str(a.get("model") or "") for a in proj_agents if a.get("model")})
        ag_tools = sorted({str(t) for a in proj_agents for t in (a.get("tools") or []) if t})
        ag_names = sorted({str(a.get("name") or a.get("id") or "") for a in proj_agents if a.get("name") or a.get("id")})
        tags_dict, missing_tags, is_untagged = evaluate_tag_hygiene(
            proj.get("tags"),
            has_explicit_tags_field="tags" in proj,
        )
        sources = ["ARM Resource Graph"]
        if proj.get("agent_discovery_status") == "collected":
            sources.append("Foundry Data-Plane API")

        workloads.append(
            DiscoveredWorkload(
                id=f"{proj.get('account_name', 'foundry')}--{proj_name}" if proj.get("account_name") else proj_name,
                name=proj_name,
                resource_id=proj_rid,
                resource_type="microsoft.cognitiveservices/accounts/projects",
                location=str(proj.get("location") or ""),
                workload_kind="SINGLE_AGENT" if proj_agents else "NATIVE_MODEL_SERVICE",
                is_agent=bool(proj_agents),
                is_multi_agent=len(ag_names) >= 2,
                is_native_azure_ai=True,
                is_shadow_ai=is_untagged,
                discovery_sources=sources,
                models=ag_models,
                providers=["azure.ai.foundry"],
                tools_observed=ag_tools,
                sub_agents=ag_names,
                app_insights_enabled=True,
                service_kind="FoundryProject",
                service_category="azure_ai_foundry",
                tags=tags_dict,
                missing_governance_tags=missing_tags,
                is_tag_shadow=is_untagged,
                policy_compliance_state=policy_by_rid.get(proj_rid_low, "Unknown"),
                raw_evidence={"arm_account": proj},
            )
        )

    # 1c. Azure Machine Learning Workspaces (Hub / Project / Classic)
    for ws in arm_data.get("ml_workspaces", []):
        ws_rid = str(ws.get("id") or "")
        ws_rid_low = ws_rid.lower()
        ws_name = str(ws.get("name") or "")
        if not ws_name:
            continue
        ws_models = sorted({str(m.get("name") or "") for m in ws.get("models") or [] if m.get("name")})
        for ep in ws.get("online_endpoints") or []:
            for dep in ep.get("deployments") or []:
                if dep.get("model"):
                    ws_models.append(str(dep["model"]))
        ws_models = sorted(set(ws_models))
        diag_enabled = ws.get("diagnostic_settings_enabled")
        tags_dict, missing_tags, is_untagged = evaluate_tag_hygiene(
            ws.get("tags"),
            has_explicit_tags_field="tags" in ws,
        )
        sources = ["ARM Resource Graph"]
        if diag_enabled:
            sources.append("AzureDiagnostics")
        if ws.get("online_endpoints") or ws.get("models"):
            sources.append("Azure ML ARM API")

        ws_kind = str(ws.get("kind") or "Default")
        workloads.append(
            DiscoveredWorkload(
                id=ws_name,
                name=ws_name,
                resource_id=ws_rid,
                resource_type=str(ws.get("type") or "microsoft.machinelearningservices/workspaces"),
                location=str(ws.get("location") or ""),
                workload_kind="NATIVE_MODEL_SERVICE",
                is_agent=False,
                is_multi_agent=False,
                is_native_azure_ai=True,
                is_shadow_ai=is_untagged,
                discovery_sources=sources,
                models=ws_models,
                providers=["azure.machinelearning"],
                managed_identity_roles=ws.get("roles", []),
                app_insights_enabled=bool(diag_enabled) if diag_enabled is not None else True,
                service_kind=ws_kind,
                service_category="azure_ai_foundry" if ws.get("is_foundry") else "azure_ml_workspace",
                tags=tags_dict,
                missing_governance_tags=missing_tags,
                is_tag_shadow=is_untagged,
                policy_compliance_state=policy_by_rid.get(ws_rid_low, "Unknown"),
                diagnostic_settings_enabled=bool(diag_enabled) if diag_enabled is not None else None,
                raw_evidence={"arm_account": ws},
            )
        )

    # 1d. Azure APIM AI Gateways (when AI routes/backends or workload tags exist)
    for gw in arm_data.get("apim_gateways", []):
        gw_tags_dict, gw_missing_tags, gw_untagged = evaluate_tag_hygiene(
            gw.get("tags"),
            has_explicit_tags_field="tags" in gw,
        )
        if not (gw.get("ai_routes_detected") or "workload" in gw_tags_dict):
            continue
        gw_rid = str(gw.get("id") or "")
        gw_rid_low = gw_rid.lower()
        diag_enabled = gw.get("diagnostic_settings_enabled")
        workloads.append(
            DiscoveredWorkload(
                id=gw["name"],
                name=gw["name"],
                resource_id=gw_rid,
                resource_type=str(gw.get("type") or "microsoft.apimanagement/service"),
                location=str(gw.get("location") or ""),
                workload_kind="NON_AGENT_LLM_APP",
                is_agent=False,
                is_multi_agent=False,
                is_native_azure_ai=True,
                is_shadow_ai=gw_untagged,
                discovery_sources=["ARM Resource Graph", "APIM AI Gateway API"],
                models=[],
                providers=["azure.apim.gateway"],
                managed_identity_roles=gw.get("roles", []),
                app_insights_enabled=bool(diag_enabled) if diag_enabled is not None else bool(gw.get("diagnostics")),
                service_kind="APIM",
                service_category="apim_ai_gateway",
                tags=gw_tags_dict,
                missing_governance_tags=gw_missing_tags,
                is_tag_shadow=gw_untagged,
                policy_compliance_state=policy_by_rid.get(gw_rid_low, "Unknown"),
                diagnostic_settings_enabled=bool(diag_enabled) if diag_enabled is not None else None,
                raw_evidence={"arm_account": gw},
            )
        )

    # 1e. Azure Bot Services, AI-Referencing Logic Apps, Databricks, Synapse, and AML Models/Jobs
    for bot in arm_data.get("bot_services", []):
        bot_name = str(bot.get("name") or "")
        if not bot_name:
            continue
        bot_rid = str(bot.get("id") or "")
        diag_enabled = bot.get("diagnostic_settings_enabled")
        tags_dict, missing_tags, is_untagged = evaluate_tag_hygiene(
            bot.get("tags"), has_explicit_tags_field="tags" in bot
        )
        sources = ["ARM Resource Graph"]
        if bot.get("channels"):
            sources.append("Azure Bot Service API")
        if diag_enabled:
            sources.append("AzureDiagnostics")
        workloads.append(
            DiscoveredWorkload(
                id=bot_name,
                name=bot_name,
                resource_id=bot_rid,
                resource_type=str(bot.get("type") or "microsoft.botservice/botservices"),
                location=str(bot.get("location") or ""),
                workload_kind="SINGLE_AGENT",
                is_agent=True,
                is_multi_agent=False,
                is_native_azure_ai=True,
                is_shadow_ai=is_untagged,
                discovery_sources=sources,
                models=[],
                providers=["azure.botservice"],
                tools_observed=list(bot.get("channels") or []),
                managed_identity_roles=bot.get("roles", []),
                app_insights_enabled=bool(bot.get("app_insights_key_configured") or diag_enabled),
                local_auth_enabled=not bool(bot.get("disable_local_auth", False)),
                service_kind="AzureBot",
                service_category="azure_bot_service",
                tags=tags_dict,
                missing_governance_tags=missing_tags,
                is_tag_shadow=is_untagged,
                policy_compliance_state=policy_by_rid.get(bot_rid.lower(), "Unknown"),
                diagnostic_settings_enabled=bool(diag_enabled) if diag_enabled is not None else None,
                raw_evidence={"arm_account": bot},
            )
        )

    for la in arm_data.get("logic_apps", []):
        la_name = str(la.get("name") or "")
        if not la_name or not la.get("references_ai"):
            continue
        la_rid = str(la.get("id") or "")
        diag_enabled = la.get("diagnostic_settings_enabled")
        tags_dict, missing_tags, is_untagged = evaluate_tag_hygiene(
            la.get("tags"), has_explicit_tags_field="tags" in la
        )
        sources = ["ARM Resource Graph", "Logic Apps Definition Scan"]
        if diag_enabled:
            sources.append("AzureDiagnostics")
        workloads.append(
            DiscoveredWorkload(
                id=la_name,
                name=la_name,
                resource_id=la_rid,
                resource_type=str(la.get("type") or "microsoft.logic/workflows"),
                location=str(la.get("location") or ""),
                workload_kind="SINGLE_AGENT",
                is_agent=True,
                is_multi_agent=False,
                is_native_azure_ai=True,
                is_shadow_ai=is_untagged,
                discovery_sources=sources,
                models=[],
                providers=["azure.logic_apps"],
                tools_observed=list(la.get("ai_references") or []),
                managed_identity_roles=la.get("roles", []),
                app_insights_enabled=bool(diag_enabled) if diag_enabled is not None else False,
                service_kind="LogicApp",
                service_category="logic_app_ai",
                tags=tags_dict,
                missing_governance_tags=missing_tags,
                is_tag_shadow=is_untagged,
                policy_compliance_state=policy_by_rid.get(la_rid.lower(), "Unknown"),
                diagnostic_settings_enabled=bool(diag_enabled) if diag_enabled is not None else None,
                raw_evidence={"arm_account": la},
            )
        )

    for db in arm_data.get("databricks_workspaces", []):
        db_name = str(db.get("name") or "")
        if not db_name:
            continue
        db_rid = str(db.get("id") or "")
        diag_enabled = db.get("diagnostic_settings_enabled")
        tags_dict, missing_tags, is_untagged = evaluate_tag_hygiene(
            db.get("tags"), has_explicit_tags_field="tags" in db
        )
        workloads.append(
            DiscoveredWorkload(
                id=db_name,
                name=db_name,
                resource_id=db_rid,
                resource_type=str(db.get("type") or "microsoft.databricks/workspaces"),
                location=str(db.get("location") or ""),
                workload_kind="NATIVE_MODEL_SERVICE",
                is_native_azure_ai=True,
                is_shadow_ai=is_untagged,
                discovery_sources=["ARM Resource Graph"] + (["AzureDiagnostics"] if diag_enabled else []),
                providers=["azure.databricks"],
                app_insights_enabled=bool(diag_enabled) if diag_enabled is not None else True,
                service_kind="DatabricksWorkspace",
                service_category="azure_databricks",
                tags=tags_dict,
                missing_governance_tags=missing_tags,
                is_tag_shadow=is_untagged,
                policy_compliance_state=policy_by_rid.get(db_rid.lower(), "Unknown"),
                diagnostic_settings_enabled=bool(diag_enabled) if diag_enabled is not None else None,
                raw_evidence={"arm_account": db},
            )
        )

    for syn in arm_data.get("synapse_workspaces", []):
        syn_name = str(syn.get("name") or "")
        if not syn_name:
            continue
        syn_rid = str(syn.get("id") or "")
        diag_enabled = syn.get("diagnostic_settings_enabled")
        tags_dict, missing_tags, is_untagged = evaluate_tag_hygiene(
            syn.get("tags"), has_explicit_tags_field="tags" in syn
        )
        workloads.append(
            DiscoveredWorkload(
                id=syn_name,
                name=syn_name,
                resource_id=syn_rid,
                resource_type=str(syn.get("type") or "microsoft.synapse/workspaces"),
                location=str(syn.get("location") or ""),
                workload_kind="NATIVE_MODEL_SERVICE",
                is_native_azure_ai=True,
                is_shadow_ai=is_untagged,
                discovery_sources=["ARM Resource Graph"] + (["AzureDiagnostics"] if diag_enabled else []),
                providers=["azure.synapse"],
                managed_identity_roles=syn.get("roles", []),
                app_insights_enabled=bool(diag_enabled) if diag_enabled is not None else True,
                service_kind="SynapseWorkspace",
                service_category="azure_synapse",
                tags=tags_dict,
                missing_governance_tags=missing_tags,
                is_tag_shadow=is_untagged,
                policy_compliance_state=policy_by_rid.get(syn_rid.lower(), "Unknown"),
                diagnostic_settings_enabled=bool(diag_enabled) if diag_enabled is not None else None,
                raw_evidence={"arm_account": syn},
            )
        )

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

    # 2. Compute Workloads (Container Apps, App Services, Function Apps, VMs) correlated with logs & flows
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

        env_names_list = [str(e) for e in (app.get("env_var_names") or [])]
        has_ai_env_hints = any(AI_ENV_HINT_PATTERN.search(e) for e in env_names_list)

        # Ignore non-AI compute unless AI traces, hits, flows, Function AI env hints, or workload tag exist
        if not (traces or shadow_hits or console_hits or flows or has_ai_env_hints or "workload" in app.get("tags", {})):
            continue

        sources = ["ARM Resource Graph"]
        if traces:
            sources.append("App Insights (OTel)")
        if console_hits:
            sources.append("Console Logs")
        if flows or nta_flows:
            sources.append("Network / VNet Flow Logs")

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
                if sp.operation in ("invoke_agent", "execute_tool"):
                    is_agent = True
                if sp.agent_name and sp.operation == "invoke_agent":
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

        comp_tags, comp_missing_tags, comp_untagged = evaluate_tag_hygiene(
            app.get("tags"),
            has_explicit_tags_field="tags" in app,
        )
        if comp_untagged:
            is_shadow = True

        comp_rid = str(app.get("id") or "")
        comp_kind = str(app.get("kind") or "")
        comp_cat = "function_app" if app.get("is_function_app") or "functionapp" in comp_kind.lower() else (
            "container_app" if app["type"] == "microsoft.app/containerapps" else "web_app"
        )

        workloads.append(
            DiscoveredWorkload(
                id=name,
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
                service_kind=comp_kind,
                service_category=comp_cat,
                tags=comp_tags,
                missing_governance_tags=comp_missing_tags,
                is_tag_shadow=comp_untagged,
                policy_compliance_state=policy_by_rid.get(comp_rid.lower(), "Unknown"),
                diagnostic_settings_enabled=app.get("diagnostic_settings_enabled"),
                raw_evidence={
                    "arm_compute": {
                        "id": comp_rid,
                        "type": app["type"],
                        "kind": comp_kind,
                        "resource_group": app.get("resource_group", ""),
                        "is_function_app": bool(app.get("is_function_app")),
                        "fqdn": app.get("fqdn"),
                        "ingress_external": app.get("ingress_external"),
                        "vnet_subnet_id": app.get("vnet_subnet_id", ""),
                        "principal_id": app.get("principal_id"),
                        "env_var_names": app.get("env_var_names"),
                        "secret_ref_env_names": app.get("secret_ref_env_names", []),
                        "inline_secret_env_names": app.get("inline_secret_env_names", []),
                        "container_images": app.get("container_images", []),
                        "runtime_stack": app.get("runtime_stack", ""),
                        "function_names": list(app.get("function_names") or []),
                        "easy_auth_enabled": app.get("easy_auth_enabled"),
                        "easy_auth_unauthenticated_action": app.get("easy_auth_unauthenticated_action", ""),
                        "diagnostic_settings_enabled": bool(app.get("diagnostic_settings_enabled", app_insights_ok)),
                        "diagnostic_destinations": list(app.get("diagnostic_destinations") or []),
                        "appsettings_blocked_for_reader": bool(app.get("appsettings_blocked_for_reader", False)),
                        "tags": comp_tags,
                        "roles": [r.model_dump() for r in app.get("roles", [])],
                    },
                    "shadow_http_hits": shadow_hits[:10],
                    "console_ai_hits": console_hits[:10],
                    "network_flows": [f.model_dump() for f in combined_flows[:10]],
                },
            )
        )

    _attach_azure_secops_and_cost(workloads, arm_data, app_logs)
    return workloads


def _attach_azure_secops_and_cost(
    workloads: list[DiscoveredWorkload],
    arm_data: dict[str, Any],
    app_logs: dict[str, Any],
) -> None:
    """Attach Defender alerts, Sentinel incidents, and non-duplicated 30d actual spend per workload."""
    arm_alerts = list(arm_data.get("defender_alerts") or [])
    kql_alerts = list((app_logs or {}).get("security_alerts_kql") or [])
    seen_alert_keys: set[tuple[str, str, str]] = set()
    all_alerts: list[dict[str, Any]] = []
    for a in [*arm_alerts, *kql_alerts]:
        key = (
            str(a.get("system_alert_id") or a.get("id") or ""),
            str(a.get("alert_display_name") or ""),
            str(a.get("time_generated_utc") or ""),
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
                for id_key in (a.get("system_alert_id"), a.get("id"), a.get("name")):
                    if id_key:
                        matched_alert_ids.add(str(id_key).lower())
        w.security_alerts = matched_alerts

        matched_incidents: list[dict[str, Any]] = []
        for inc in sentinel_incidents:
            inc_alert_ids = {str(x).lower() for x in (inc.get("alert_ids") or []) if x}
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
}
_AWS_NATIVE = {("sagemaker", "endpoint"), ("sagemaker", "notebook_instance"), ("sagemaker", "training_job"),
               ("sagemaker", "processing_job"), ("bedrock", "provisioned_throughput"),
               ("managed_ai", "service"), ("qbusiness", "application")}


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
        tags_dict, missing_tags, untagged = evaluate_tag_hygiene(c.get("tags") or {}, has_explicit_tags_field=True)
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
