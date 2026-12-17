"""Azure adapter hooks for the cloud-neutral Common Asset normalizer (`connector/cloud_adapters/azure.py`).

All Azure control-plane, telemetry, credential, exposure, guardrail, provenance, classification,
observability, and capability surface mappings live here so `normalizer.py` and `observability.py`
stay cloud-free.

Security & honesty invariants:
- Names/ids/booleans/counts only — env var values, secret values, and prompt text are never read.
- Attached guardrails reflect actual deployment `raiPolicyName` or APIM AI-gateway policies, never
  unattached built-in account RAI policy catalogs.
- Missing/unreadable telemetry is reported as `None` or `"unknown"`, never as `"on"` or `"safe"`.
- Zero circular imports: never imports `normalizer.py` or `observability.py`.
"""

from __future__ import annotations

import re
from typing import Any

import registry
from cloud_adapters.base import (
    CloudAdapter,
    Confidence,
    Exposure,
    ObsState,
    bool_to_obs_state,
    build_classification_evidence_dict,
    component_to_obs_state,
    default_multi_source_confidence,
)
from collectors.aws.confidence import (
    EvidenceItem,
    EvidenceSource,
    EvidenceStrength,
    TelemetryCoverage,
    classify_workload,
    make_evidence_id,
)
from config import is_foundry_dataplane_enabled, is_power_platform_enabled, is_purview_ai_enabled
from models import DiscoveredWorkload, PostureSummary

_AZURE_AI_HOST_SUFFIXES: tuple[str, ...] = (
    ".openai.azure.com",
    ".cognitiveservices.azure.com",
    ".services.ai.azure.com",
    ".api.cognitive.microsoft.com",
)

_NATIVE_ARM_AI_TYPES: frozenset[str] = frozenset(
    {
        "microsoft.cognitiveservices/accounts",
        "microsoft.cognitiveservices/accounts/projects",
        "microsoft.machinelearningservices/workspaces",
        "microsoft.machinelearningservices/workspaces/onlineendpoints",
        "microsoft.machinelearningservices/workspaces/models",
        "microsoft.machinelearningservices/workspaces/jobs",
        "microsoft.botservice/botservices",
        "microsoft.databricks/workspaces",
        "microsoft.synapse/workspaces",
    }
)

_AI_RBAC_ROLE_TOKENS: tuple[str, ...] = (
    "cognitive services",
    "openai",
    "foundry",
    "azureml",
    "machine learning",
    "ai developer",
    "ai user",
)

_FALLBACK_AI_ENV_HINT_RE = re.compile(
    r"(OPENAI|AOAI|AZURE_OPENAI|GROQ|ANTHROPIC|CLAUDE|GEMINI|FOUNDRY|AI_PROJECT|COHERE|MISTRAL|DEEPSEEK|LANGCHAIN|LITELLM)",
    re.IGNORECASE,
)


def sub_and_rg_from_rid(
    resource_id: str,
    fallback_sub: str = "",
    fallback_rg: str = "",
) -> tuple[str, str]:
    """Extract `(subscription_id, resource_group)` from an Azure ARM resource ID."""
    rid = str(resource_id or "")
    sub_m = re.search(r"/subscriptions/([^/]+)", rid, re.IGNORECASE)
    rg_m = re.search(r"/resourcegroups/([^/]+)", rid, re.IGNORECASE)
    return (
        sub_m.group(1) if sub_m else fallback_sub,
        rg_m.group(1) if rg_m else fallback_rg,
    )


def _host_of(url_or_host: str) -> str:
    h = str(url_or_host or "").strip().lower()
    if "://" in h:
        h = h.split("://", 1)[1]
    return h.split("/", 1)[0].split(":", 1)[0]


def _match_apim_gateways(
    w: DiscoveredWorkload,
    arm_meta: dict[str, Any],
    apim_gateways: list[dict[str, Any]],
    wl_sub: str,
    wl_rg: str,
) -> list[dict[str, Any]]:
    """Match Azure API Management gateways fronting or referenced by this workload."""
    if not apim_gateways:
        return []
    raw = w.raw_evidence or {}
    apim_llm_ids = {
        str(row.get("ResourceId") or "").strip().lower()
        for row in (raw.get("apim_llm_summary") or [])
        if isinstance(row, dict) and row.get("ResourceId")
    }
    env_names = [str(e).upper() for e in (arm_meta.get("env_var_names") or [])]
    has_apim_env = any("APIM" in e or "GATEWAY" in e for e in env_names)
    refs_blob = " ".join(
        [
            *w.network_egress_hosts,
            *(sp.target_host or "" for tr in w.traces for sp in tr.spans),
            *(sp.tool_args or "" for tr in w.traces for sp in tr.spans),
            *(str(c.get("log") or "") for c in (raw.get("console_ai_hits") or []) if isinstance(c, dict)),
            *(r.scope for r in w.managed_identity_roles),
        ]
    ).lower()

    matched: list[dict[str, Any]] = []
    for gw in apim_gateways:
        gw_id = str(gw.get("id") or "").strip().lower()
        gw_name = str(gw.get("name") or "").strip().lower()
        gw_url = str(gw.get("gateway_url") or "").strip().lower()
        gw_host = gw_url.replace("https://", "").replace("http://", "").split("/", 1)[0]
        gw_sub, gw_rg = sub_and_rg_from_rid(gw_id, wl_sub, str(gw.get("resource_group") or ""))
        same_rg = gw_sub.lower() == wl_sub.lower() and gw_rg.lower() == wl_rg.lower()
        if (
            (gw_id and gw_id in apim_llm_ids)
            or (gw_host and gw_host in refs_blob)
            or (gw_name and gw_name in refs_blob)
            or (same_rg and has_apim_env)
        ):
            matched.append(gw)
    return matched


def _match_search_services(
    w: DiscoveredWorkload,
    arm_meta: dict[str, Any],
    search_services: list[dict[str, Any]],
    wl_sub: str,
    wl_rg: str,
) -> list[dict[str, Any]]:
    """Match Azure AI Search services referenced by or colocated with this workload."""
    if not search_services:
        return []
    raw = w.raw_evidence or {}
    env_names = [str(e).upper() for e in (arm_meta.get("env_var_names") or [])]
    has_search_env = any("SEARCH" in e or "RAG" in e for e in env_names)
    has_search_tool = any(
        any(k in t.lower() for k in ("search", "rag", "vector"))
        for t in w.tools_observed
    )
    is_foundry = str(arm_meta.get("service_category") or "").lower() == "azure_ai_foundry"
    refs_blob = " ".join(
        [
            *(sp.target_host or "" for tr in w.traces for sp in tr.spans),
            *(sp.tool_args or "" for tr in w.traces for sp in tr.spans),
            *(str(c.get("log") or "") for c in (raw.get("console_ai_hits") or []) if isinstance(c, dict)),
            *(r.scope for r in w.managed_identity_roles),
        ]
    ).lower()

    matched: list[dict[str, Any]] = []
    for svc in search_services:
        svc_id = str(svc.get("id") or "").strip().lower()
        svc_name = str(svc.get("name") or "").strip().lower()
        svc_sub, svc_rg = sub_and_rg_from_rid(svc_id, wl_sub, str(svc.get("resource_group") or ""))
        same_rg = svc_sub.lower() == wl_sub.lower() and svc_rg.lower() == wl_rg.lower()
        if (
            (svc_id and svc_id in refs_blob)
            or (svc_name and svc_name in refs_blob)
            or (same_rg and (has_search_env or has_search_tool or is_foundry))
        ):
            matched.append(svc)
    return matched


def _deployment_guardrails(
    acct: dict[str, Any],
    model_filter: set[str] | None = None,
) -> list[dict[str, str]]:
    """Guardrails actually attached to an account's deployments (`deployment.raiPolicyName`).

    `rai_policies` on the account is the catalog of policies that *exist* (including the
    built-in Microsoft.Default*/MAIDefault ones); only a deployment's `raiPolicyName` is
    attached and enforced, so that is what we report.
    """
    out: list[dict[str, str]] = []
    for dep in acct.get("deployments") or []:
        if not isinstance(dep, dict):
            continue
        pol = str(dep.get("rai_policy") or "").strip()
        if not pol:
            continue
        dep_name = str(dep.get("name") or "")
        model_name = str(dep.get("model_name") or "")
        if model_filter is not None and not ({dep_name.lower(), model_name.lower()} & model_filter):
            continue
        out.append(
            {
                "type": "azure_rai_policy",
                "name": pol,
                "deployment": dep_name,
                "model": model_name,
                "account": str(acct.get("name") or ""),
            }
        )
    return out


def _build_ai_account_host_index(arm_data: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    """Map every hostname an Azure AI account can be called on to the account metadata."""
    index: dict[str, dict[str, Any]] = {}
    for acct in (arm_data or {}).get("ai_accounts") or []:
        if not isinstance(acct, dict):
            continue
        ep_host = _host_of(str(acct.get("endpoint") or ""))
        if ep_host:
            index[ep_host] = acct
        sub = (ep_host.split(".", 1)[0] if ep_host else "") or str(acct.get("name") or "").lower()
        if sub:
            index.setdefault(f"label:{sub}", acct)
    return index


def _inherited_guardrails(
    w: DiscoveredWorkload,
    host_index: dict[str, dict[str, Any]],
) -> list[dict[str, str]]:
    """Guardrails a calling workload inherits from the Azure AI accounts it egresses to."""
    if not host_index:
        return []
    model_filter = {m.lower() for m in w.models if m} or None
    out: list[dict[str, str]] = []
    seen_accounts: set[str] = set()
    for host in w.network_egress_hosts:
        h = _host_of(host)
        acct = host_index.get(h) or host_index.get(f"label:{h.split('.', 1)[0]}")
        if not acct or not any(h.endswith(sfx) for sfx in _AZURE_AI_HOST_SUFFIXES):
            continue
        acct_id = str(acct.get("id") or "").lower()
        if acct_id in seen_accounts:
            continue
        seen_accounts.add(acct_id)
        matched = _deployment_guardrails(acct, model_filter)
        # Model names in telemetry may not equal deployment names; if nothing matched,
        # the call still went through this account, so every deployment's policy applies.
        out.extend(matched or _deployment_guardrails(acct))
    for g in out:
        g["evidence"] = "egress_to_account"
    return out


def _apim_gateway_guardrails(
    w: DiscoveredWorkload,
    arm_meta: dict[str, Any],
    apim_gateways: list[dict[str, Any]],
) -> list[dict[str, str]]:
    """APIM AI-gateway policies (token limit, content safety, ...) fronting this workload."""
    gateways = apim_gateways or (
        [arm_meta] if w.resource_type.lower() == "microsoft.apimanagement/service" else []
    )
    out: list[dict[str, str]] = []
    for gw in gateways:
        if not isinstance(gw, dict):
            continue
        controls = (
            gw.get("ai_gateway_controls")
            if isinstance(gw.get("ai_gateway_controls"), dict)
            else {}
        )
        if not controls:
            continue
        if not (w.resource_type.lower() == "microsoft.apimanagement/service" or gw.get("ai_routes_detected")):
            continue
        gw_name = str(gw.get("name") or "apim")
        for flag_key, label in (
            ("token_limit_enabled", "llm-token-limit"),
            ("content_safety_enabled", "llm-content-safety"),
            ("emit_token_metric_enabled", "llm-emit-token-metric"),
            ("semantic_cache_enabled", "llm-semantic-cache-lookup"),
            ("rate_limit_enabled", "rate-limit"),
            ("jwt_auth_enabled", "validate-jwt"),
            ("managed_identity_backend_enabled", "authentication-managed-identity"),
        ):
            g_name = f"{gw_name}:{label}"
            if controls.get(flag_key) and not any(g["name"] == g_name for g in out):
                out.append({"type": "apim_ai_gateway", "name": g_name})
    return out


def _make_azure_evidence(
    workload_id: str,
    resource_id: str,
    source: EvidenceSource,
    signal_type: str,
    strength: EvidenceStrength,
    summary: str,
    *,
    seed: str = "",
    details: dict[str, Any] | None = None,
) -> EvidenceItem:
    return EvidenceItem(
        evidence_id=make_evidence_id(workload_id, source, signal_type, seed or summary),
        workload_id=workload_id,
        resource_id=resource_id,
        source=source,
        signal_type=signal_type,
        strength=strength,
        summary=summary,
        details=details or {},
    )


class AzureAdapter(CloudAdapter):
    """Azure control-plane, runtime telemetry, network, guardrail, and observability adapter."""

    cloud: str = "azure"
    primary_method: str = "R01"
    role_credential_kind: str = "managed_identity_role"
    observability_fix_hints: dict[str, str] = {
        "audit": "Enable diagnostic settings on the resource and send to Log Analytics.",
        "application_telemetry": "Enable Application Insights / OpenTelemetry on the app.",
        "network_flow": "Enable VNet flow logs on the workload's VNet.",
        "dns": "Enable Azure DNS Private Resolver security policies or Azure Firewall DNS proxy query logging.",
        "ai_interaction_audit": "Set CONNECTOR_ENABLE_PURVIEW_AI=1 with Graph AuditLogsQuery.Read.All to enable Microsoft Purview AI interaction audit.",
    }

    # ---- scan & workload setup
    def prepare_scan(
        self,
        summary: PostureSummary,
        arm_data: dict[str, Any] | None,
    ) -> dict[str, Any]:
        data = arm_data or {}
        pe_by_target: dict[str, list[dict[str, Any]]] = {}
        for pe in data.get("private_endpoints") or []:
            if not isinstance(pe, dict):
                continue
            for tid in pe.get("target_resource_ids") or []:
                pe_by_target.setdefault(str(tid).strip().lower(), []).append(pe)

        acr_servers = {
            str(r.get("login_server") or "").strip().lower()
            for r in (data.get("container_registries") or [])
            if isinstance(r, dict) and r.get("login_server")
        }
        return {
            "pe_by_target": pe_by_target,
            "search_services": [s for s in (data.get("search_services") or []) if isinstance(s, dict)],
            "apim_gateways": [g for g in (data.get("apim_gateways") or []) if isinstance(g, dict)],
            "acr_servers": acr_servers,
            "defender_pricings": [p for p in (data.get("defender_pricings") or []) if isinstance(p, dict)],
            "ai_host_index": _build_ai_account_host_index(data),
            "nsgs": [n for n in (data.get("nsgs") or []) if isinstance(n, dict)],
            "ai_connections": [c for c in (data.get("ai_connections") or []) if isinstance(c, dict)],
        }

    def resource_meta(self, raw: dict[str, Any]) -> dict[str, Any]:
        meta = (
            raw.get("arm_account")
            or raw.get("arm_compute")
            or raw.get("arm_ml_workspace")
            or raw.get("arm_ml_endpoint")
            or raw.get("power_platform_agent")
            or {}
        )
        return meta if isinstance(meta, dict) else {}

    def extract_tags(self, meta: dict[str, Any]) -> dict[str, str]:
        raw_tags = meta.get("tags")
        return {str(k): str(v) for k, v in raw_tags.items()} if isinstance(raw_tags, dict) else {}

    def tenant_and_scope(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        summary: PostureSummary,
    ) -> tuple[str, str]:
        return sub_and_rg_from_rid(w.resource_id, summary.subscription_id, summary.resource_group)

    def default_team(self, tenant_ref: str, scope: str, summary: PostureSummary) -> str:
        return scope or summary.resource_group

    def prepare_workload(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        tenant_ref: str,
        scope: str,
        scan_ctx: dict[str, Any],
    ) -> dict[str, Any]:
        pe_by_target: dict[str, list[dict[str, Any]]] = scan_ctx.get("pe_by_target") or {}
        acr_servers: set[str] = scan_ctx.get("acr_servers") or set()
        matched_apim = _match_apim_gateways(
            w, meta, scan_ctx.get("apim_gateways") or [], tenant_ref, scope
        )
        matched_search = _match_search_services(
            w, meta, scan_ctx.get("search_services") or [], tenant_ref, scope
        )
        matched_pes = list(pe_by_target.get(str(w.resource_id or "").strip().lower(), []))
        matched_acr = (
            any(
                any(srv in str(img).lower() for srv in acr_servers)
                for img in (meta.get("container_images") or [])
            )
            if acr_servers
            else False
        )
        return {
            "tenant_ref": tenant_ref,
            "scope": scope,
            "matched_apim": matched_apim,
            "matched_search": matched_search,
            "matched_pes": matched_pes,
            "matched_acr": matched_acr,
        }

    # ---- identity, lifecycle & AI content
    def default_model_provider(self, w: DiscoveredWorkload, raw: dict[str, Any]) -> str:
        return "azure.ai.openai" if w.is_native_azure_ai else "external"

    def deployment_source(self, w: DiscoveredWorkload, raw: dict[str, Any]) -> str:
        return "arm_deployment" if w.is_native_azure_ai else "runtime_telemetry"

    def extend_mcp_and_knowledge(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        scan_ctx: dict[str, Any],
        wl_ctx: dict[str, Any],
        mcp_servers: list[dict[str, Any]],
        knowledge_sources: list[dict[str, Any]],
        seen_mcp: set[str],
        seen_ks: set[str],
    ) -> None:
        # 1. APIM MCP gateways
        for gw in wl_ctx.get("matched_apim") or []:
            gw_url = str(gw.get("gateway_url") or "").strip()
            if gw_url and ("mcp" in gw_url.lower() or "/sse" in gw_url.lower()) and gw_url not in seen_mcp:
                seen_mcp.add(gw_url)
                mcp_servers.append(
                    {"name": gw_url, "transport": "apim_gateway", "verified": True}
                )

        # 2. Azure Storage RBAC roles -> azure_blob_storage.
        # Insert ahead of any pre-populated `tool_data_source` entries to preserve golden list ordering.
        storage_entries: list[dict[str, Any]] = []
        for role in w.managed_identity_roles:
            rlow = role.role_name.lower()
            if "storage" in rlow and not rlow.startswith("roles/storage") and role.scope not in seen_ks:
                seen_ks.add(role.scope)
                storage_entries.append(
                    {
                        "name": role.scope.rsplit("/", 1)[-1] or "azure-storage",
                        "kind": "azure_blob_storage",
                        "role": role.role_name,
                    }
                )
        if storage_entries:
            insert_at = next(
                (i for i, item in enumerate(knowledge_sources) if item.get("kind") == "tool_data_source"),
                len(knowledge_sources),
            )
            knowledge_sources[insert_at:insert_at] = storage_entries

        # 3. Matched Azure AI Search services -> azure_ai_search
        for svc in wl_ctx.get("matched_search") or []:
            sname = str(svc.get("name") or "")
            if sname and sname not in seen_ks:
                seen_ks.add(sname)
                knowledge_sources.append({"name": sname, "kind": "azure_ai_search"})

        # 3b. Power Platform / Copilot Studio agent knowledge sources
        pp_meta = raw.get("power_platform_agent") or {}
        if isinstance(pp_meta, dict):
            for ks in pp_meta.get("knowledge_sources") or []:
                if isinstance(ks, dict):
                    ks_name = str(ks.get("name") or ks.get("schemaname") or ks.get("botcomponentid") or "").strip()
                    if ks_name and ks_name not in seen_ks:
                        seen_ks.add(ks_name)
                        knowledge_sources.append(
                            {
                                "name": ks_name,
                                "kind": "copilot_studio_knowledge_source",
                                "target": str(ks.get("schemaname") or ks.get("botcomponentid") or "") or None,
                            }
                        )

        # 4. Foundry / AML project connections (MCP vs knowledge sources)
        ai_connections = scan_ctx.get("ai_connections") or []
        if ai_connections:
            workload_rid = str(w.resource_id or meta.get("id") or "").lower()
            account_rid = str(meta.get("account_id") or "").lower()
            for conn in ai_connections:
                cname = str(conn.get("name") or "")
                if not cname:
                    continue
                parent_id = str(conn.get("parent_resource_id") or "").lower()
                is_shared = bool(conn.get("is_shared_to_all", False))
                belongs = (
                    (workload_rid and parent_id == workload_rid)
                    or (account_rid and parent_id == account_rid)
                    or (workload_rid and parent_id and workload_rid.startswith(f"{parent_id}/"))
                    or (is_shared and w.workload_kind == "NATIVE_MODEL_SERVICE")
                )
                if not belongs:
                    continue
                category = str(conn.get("category") or "ai_connection")
                target = str(conn.get("target") or "")
                auth_type = str(conn.get("auth_type") or "")
                if "mcp" in f"{cname} {category} {target}".lower():
                    if cname not in seen_mcp:
                        seen_mcp.add(cname)
                        mcp_servers.append(
                            {
                                "name": cname,
                                "transport": "ai_connection",
                                "target": target,
                                "auth_type": auth_type,
                                "verified": True,
                            }
                        )
                elif cname not in seen_ks:
                    seen_ks.add(cname)
                    knowledge_sources.append(
                        {
                            "name": cname,
                            "kind": category,
                            "target": target,
                            "auth_type": auth_type,
                        }
                    )

    # ---- access, secrets, network, guardrails, logging
    def extend_credentials(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        secret_env_re: Any,
        creds: list[dict[str, Any]],
    ) -> None:
        # Order preserved for normalizer_azure.json: roles (added by normalizer) -> local key -> secret refs.
        if w.local_auth_enabled:
            creds.append({"kind": "azure_local_api_key", "enabled": True})
        for sref in meta.get("secret_ref_env_names") or []:
            creds.append({"kind": "container_secret_ref", "env_name": str(sref)})

    def extend_secret_locations(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        secret_env_re: Any,
        locations: list[str],
    ) -> None:
        inline_envs = list(meta.get("inline_secret_env_names") or [])
        for env_name in inline_envs:
            locations.append(f"arm_env:{env_name}")
        if not inline_envs and w.resource_type.lower() == "microsoft.web/sites":
            secret_refs_set = set(meta.get("secret_ref_env_names") or [])
            for env_name in meta.get("env_var_names") or []:
                if secret_env_re.search(str(env_name)) and env_name not in secret_refs_set:
                    locations.append(f"app_setting:{env_name}")

    def exposure(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        scan_ctx: dict[str, Any],
        wl_ctx: dict[str, Any],
    ) -> Exposure:
        pe_conns = meta.get("private_endpoint_connections") or []
        matched_pes = wl_ctx.get("matched_pes") or []
        ingress_ext = meta.get("ingress_external")
        pub_net = str(meta.get("public_network_access") or "").strip().lower()
        if meta.get("private_cluster"):
            return "internal_vnet"
        if w.workload_kind == "NATIVE_MODEL_SERVICE":
            if pub_net == "disabled" or pe_conns or matched_pes:
                return "managed_service"
            if pub_net == "enabled" or not pub_net:
                return "public_endpoint"
            return "managed_service"
        if ingress_ext is False or (meta.get("vnet_subnet_id") and not meta.get("fqdn")):
            return "internal_vnet"
        if matched_pes and not meta.get("fqdn"):
            return "internal_vnet"
        return "public_endpoint"

    def extend_network_placement(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        scan_ctx: dict[str, Any],
        wl_ctx: dict[str, Any],
        placement: dict[str, Any],
    ) -> None:
        matched_pes = wl_ctx.get("matched_pes") or []
        if not placement.get("fqdn"):
            placement["fqdn"] = str(
                meta.get("fqdn") or meta.get("endpoint") or meta.get("uri") or meta.get("scoring_uri") or ""
            )
        if not placement.get("vnet_subnet_id"):
            placement["vnet_subnet_id"] = str(meta.get("vnet_subnet_id") or "")
        placement["private_endpoints"] = list(meta.get("private_endpoint_connections") or matched_pes or [])
        placement["easy_auth_enabled"] = meta.get("easy_auth_enabled")
        placement["easy_auth_unauthenticated_action"] = str(meta.get("easy_auth_unauthenticated_action") or "")

        nsgs_list: list[dict[str, Any]] = list(scan_ctx.get("nsgs") or [])
        wl_rg = str(wl_ctx.get("scope") or sub_and_rg_from_rid(w.resource_id)[1] or "")
        nsg_rg = str(meta.get("resource_group") or wl_rg or "").lower()
        relevant_nsgs = [
            n for n in nsgs_list if not nsg_rg or str(n.get("resource_group") or "").lower() == nsg_rg
        ] or nsgs_list
        placement["nsg_allows_internet_outbound_443"] = (
            all(bool(n.get("allows_internet_outbound_443", True)) for n in relevant_nsgs)
            if relevant_nsgs
            else None
        )
        placement["nsg_open_inbound_any_ports"] = sorted(
            {str(p) for n in relevant_nsgs for p in (n.get("open_inbound_any_ports") or [])}
        )
        placement["nsg_custom_outbound_deny_rules"] = sorted(
            {str(r) for n in relevant_nsgs for r in (n.get("custom_outbound_deny_rules") or [])}
        )

    def build_guardrails(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        scan_ctx: dict[str, Any],
        wl_ctx: dict[str, Any],
    ) -> list[dict[str, str]]:
        # Report only attached deployment `raiPolicyName` (never unattached account `rai_policies` catalog),
        # inherited deployment policies for callers egressing to Azure AI accounts, and matched APIM AI policies.
        guardrails: list[dict[str, str]] = []
        if raw.get("arm_account"):
            guardrails.extend(_deployment_guardrails(meta))
        else:
            guardrails.extend(_inherited_guardrails(w, scan_ctx.get("ai_host_index") or {}))

        for g in _apim_gateway_guardrails(w, meta, wl_ctx.get("matched_apim") or []):
            if not any(x["name"] == g["name"] for x in guardrails):
                guardrails.append(g)
        return guardrails

    def extend_invocation_logging(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        logging: dict[str, Any],
    ) -> None:
        logging["diagnostic_settings_enabled"] = bool(
            meta.get("diagnostic_settings_enabled", w.app_insights_enabled)
        )
        logging["runtime_stack"] = str(meta.get("runtime_stack") or "")
        logging["function_names"] = list(meta.get("function_names") or [])
        logging["diagnostic_destinations"] = list(
            meta.get("diagnostic_destinations") or meta.get("diagnostic_workspace_ids") or []
        )
        logging["appsettings_blocked_for_reader"] = bool(meta.get("appsettings_blocked_for_reader", False))
        if isinstance(raw.get("purview_ai"), dict) and raw["purview_ai"]:
            logging["purview_ai_audit"] = raw["purview_ai"]

    # ---- provenance, classification & observability
    def methods_and_confidence(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        *,
        iac_matched: bool,
        embedded_secret_flag: bool,
        has_mcp: bool,
        scan_ctx: dict[str, Any],
        wl_ctx: dict[str, Any],
    ) -> tuple[list[str], Confidence]:
        matched_apim: list[dict[str, Any]] = wl_ctx.get("matched_apim") or []
        matched_pes: list[dict[str, Any]] = wl_ctx.get("matched_pes") or []
        matched_acr = bool(wl_ctx.get("matched_acr", False))
        defender_pricings: list[dict[str, Any]] = scan_ctx.get("defender_pricings") or []
        wl_sub = str(wl_ctx.get("tenant_ref") or sub_and_rg_from_rid(w.resource_id)[0] or "")

        methods: list[str] = ["R01"]
        if iac_matched or meta.get("env_var_names") or w.is_native_azure_ai:
            methods.append("R02")

        ml_markers = getattr(registry, "ML_CONTAINER_IMAGE_MARKERS", ())
        img_blob = " ".join(str(img or "") for img in (meta.get("container_images") or [])).lower()
        has_ml_img = bool(meta.get("ml_image")) or any(marker in img_blob for marker in ml_markers)
        if matched_acr or meta.get("container_images") or has_ml_img:
            methods.append("R03")

        if w.managed_identity_roles or w.local_auth_enabled is not None:
            methods.append("R04")
        if raw.get("activity_audit") or any(
            "activity" in s.lower() or "audit" in s.lower() for s in w.discovery_sources
        ):
            methods.append("R05")

        has_azfw = any(nf.source_table == "AZFWApplicationRule" for nf in w.network_flows)
        has_defender_std = False
        for p in defender_pricings:
            if str(p.get("pricing_tier") or "").strip().lower() != "standard":
                continue
            if str(p.get("name") or "").strip().lower() not in {"ai", "cloudposture"}:
                continue
            p_sub, _ = sub_and_rg_from_rid(str(p.get("id") or ""), wl_sub, "")
            if not wl_sub or not p_sub or p_sub.lower() == wl_sub.lower():
                has_defender_std = True
                break

        if matched_apim or has_defender_std or has_azfw:
            methods.append("R08")
        if any("app insights" in s.lower() or "otel" in s.lower() for s in w.discovery_sources):
            methods.append("R09")
        if any(
            "network" in s.lower() or "vnet" in s.lower() or "dns" in s.lower() or "vpc" in s.lower()
            for s in w.discovery_sources
        ):
            methods.append("R10")
        if has_mcp:
            methods.append("R12")
        if (
            w.app_insights_enabled
            or meta.get("logging_enabled")
            or any(
                any(k in s.lower() for k in ("diagnostics", "console", "metrics", "monitoring", "requestresponse"))
                for s in w.discovery_sources
            )
        ):
            methods.append("R14")
        if w.is_agent or w.tools_observed:
            methods.append("O02")
        if matched_apim:
            methods.append("O07")
        if w.is_shadow_ai or w.network_egress_hosts:
            methods.append("O08")
        if iac_matched:
            methods.append("C01")
        if (
            matched_pes
            or meta.get("private_endpoint_connections")
            or meta.get("private_cluster")
            or meta.get("ingress_external") is False
        ):
            methods.append("C03")
        if embedded_secret_flag or meta.get("secret_ref_env_names") or meta.get("inline_secret_env_names"):
            methods.append("C04")
        if has_defender_std:
            methods.append("C06")

        return list(dict.fromkeys(methods)), default_multi_source_confidence(w)

    def field_evidence_map(
        self,
        w: DiscoveredWorkload,
        methods: list[str],
        confidence: Confidence,
        *,
        iac_matched: bool,
        owner_how: str,
    ) -> dict[str, tuple[list[str], Confidence]]:
        ownership_sources = ["R01"]
        if iac_matched:
            ownership_sources.append("C01")
        if "R05" in methods:
            ownership_sources.append("R05")

        owner_conf: Confidence = "medium" if owner_how in ("upn", "alias_resolved") else "low"
        tools_conf: Confidence = "high" if w.tools_observed else "medium"
        iac_conf: Confidence = "high" if iac_matched else "medium"
        models_methods = (
            ["R01", "R02"]
            if w.is_native_azure_ai
            else ([m for m in methods if m in {"R09", "R14", "O08"}] or ["R01"])
        )
        return {
            "identity": (["R01"], "high"),
            "ownership": (ownership_sources, owner_conf),
            "lifecycle": ([m for m in methods if m in {"R01", "R05", "R09", "R10"}] or ["R01"], confidence),
            "models": (models_methods, confidence),
            "tools": ([m for m in methods if m in {"O02", "R12"}] or ["R01"], tools_conf),
            "access": ([m for m in methods if m in {"R01", "R04", "C04"}] or ["R01"], "high"),
            "network": ([m for m in methods if m in {"R01", "R10", "O08", "C03", "R08"}] or ["R01"], confidence),
            "logging": ([m for m in methods if m in {"R09", "R14"}] or ["R01"], confidence),
            "iac_source": ([m for m in methods if m in {"C01", "R02"}] or ["R01"], iac_conf),
        }

    def classification_evidence(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        scan_ctx: dict[str, Any],
        wl_ctx: dict[str, Any],
    ) -> dict[str, Any]:
        # Respect caller-provided structured evidence if already populated.
        if raw.get("classification") or raw.get("evidence"):
            return build_classification_evidence_dict(
                raw.get("classification"),
                raw.get("evidence"),
                raw_telemetry_incomplete=raw.get("telemetry_incomplete"),
            )

        rid = str(w.resource_id or meta.get("id") or w.id)
        rtype = w.resource_type.lower()
        ev: list[EvidenceItem] = []

        # --- Resource config (names/types/counts only; never values or prompts)
        is_native_arm = bool(
            raw.get("arm_account")
            or raw.get("arm_ml_workspace")
            or raw.get("arm_ml_endpoint")
            or rtype in _NATIVE_ARM_AI_TYPES
            or (rtype == "microsoft.apimanagement/service" and (meta.get("ai_routes_detected") or w.service_category == "apim_ai_gateway"))
            or (rtype == "microsoft.logic/workflows" and (meta.get("references_ai") or w.service_category == "logic_app_ai"))
        )
        if is_native_arm:
            deps = [d for d in (meta.get("deployments") or []) if isinstance(d, dict)]
            dep_note = f" with {len(deps)} deployment(s)" if deps else ""
            ev.append(
                _make_azure_evidence(
                    w.id,
                    rid,
                    EvidenceSource.RESOURCE_CONFIG,
                    "azure_native_ai_resource",
                    EvidenceStrength.STRONG,
                    f"Native Azure AI resource ({w.resource_type or 'ARM'}){dep_note}.",
                    details={"resource_type": w.resource_type, "deployments_count": len(deps)},
                )
            )

        foundry_agents = [a for a in (raw.get("foundry_agents") or []) if isinstance(a, dict)]
        if foundry_agents:
            ev.append(
                _make_azure_evidence(
                    w.id,
                    rid,
                    EvidenceSource.RESOURCE_CONFIG,
                    "agent_framework_log",
                    EvidenceStrength.STRONG,
                    f"Microsoft Foundry project hosts {len(foundry_agents)} configured agent(s).",
                    seed="foundry-agents",
                    details={"agent_count": len(foundry_agents)},
                )
            )

        ai_roles = sorted(
            {
                r.role_name
                for r in w.managed_identity_roles
                if any(tok in r.role_name.lower() for tok in _AI_RBAC_ROLE_TOKENS)
            }
        )
        if ai_roles:
            ev.append(
                _make_azure_evidence(
                    w.id,
                    rid,
                    EvidenceSource.RESOURCE_CONFIG,
                    "iam_ai_permissions",
                    EvidenceStrength.MODERATE,
                    f"Managed identity holds AI RBAC role(s): {', '.join(ai_roles[:6])}.",
                    details={"roles": ai_roles[:20]},
                )
            )

        ml_markers = getattr(registry, "ML_CONTAINER_IMAGE_MARKERS", ())
        images = [str(img) for img in (meta.get("container_images") or []) if img]
        matched_markers = sorted({m for img in images for m in ml_markers if m in img.lower()})
        if meta.get("ml_image") or matched_markers:
            ev.append(
                _make_azure_evidence(
                    w.id,
                    rid,
                    EvidenceSource.RESOURCE_CONFIG,
                    "ml_container_image",
                    EvidenceStrength.MODERATE,
                    f"Container image hints ML/AI runtime ({', '.join(matched_markers[:6]) or 'ml_image'}).",
                    details={"markers": matched_markers[:20]},
                )
            )

        env_pattern = getattr(registry, "AI_ENV_HINT_PATTERN", _FALLBACK_AI_ENV_HINT_RE)
        env_hints = sorted(
            {str(name) for name in (meta.get("env_var_names") or []) if name and env_pattern.search(str(name))}
        )
        if env_hints:
            ev.append(
                _make_azure_evidence(
                    w.id,
                    rid,
                    EvidenceSource.RESOURCE_CONFIG,
                    "ai_env_var_names",
                    EvidenceStrength.WEAK,
                    f"Environment variable names suggest AI configuration: {', '.join(env_hints[:6])}.",
                    details={"environment_variable_names": env_hints[:20]},
                )
            )

        tags_map = w.tags or self.extract_tags(meta)
        matched_tag_keys = sorted(
            {k.lower() for k in tags_map} & {"agent", "agent_id", "agentid", "workload", "ai_agent"}
        )
        if matched_tag_keys:
            ev.append(
                _make_azure_evidence(
                    w.id,
                    rid,
                    EvidenceSource.RESOURCE_CONFIG,
                    "ai_tag_hint",
                    EvidenceStrength.WEAK,
                    f"Governance tag(s) hint AI workload: {', '.join(matched_tag_keys)}.",
                    details={"tag_keys": matched_tag_keys},
                )
            )

        # --- Application telemetry (Application Insights OTel spans + console / shadow HTTP hits)
        agent_spans = 0
        handoff_count = 0
        tool_spans = 0
        failed_tools = 0
        hitl_spans = 0
        model_spans = 0
        mcp_spans = 0
        agent_names: set[str] = set()
        tool_names: set[str] = set()
        span_models: set[str] = set()

        for tr in w.traces:
            for sp in tr.spans:
                op = str(sp.operation or "")
                if op in ("invoke_agent", "invoke_workflow"):
                    agent_spans += 1
                    if sp.agent_name:
                        agent_names.add(sp.agent_name)
                if sp.handoff_from or sp.handoff_to:
                    handoff_count += 1
                if op == "execute_tool" or sp.tool_name:
                    tool_spans += 1
                    if sp.tool_name:
                        tool_names.add(sp.tool_name)
                        if "mcp" in sp.tool_name.lower():
                            mcp_spans += 1
                    if not sp.success:
                        failed_tools += 1
                    if sp.hitl_required is True:
                        hitl_spans += 1
                if sp.model or sp.provider:
                    model_spans += 1
                    if sp.model:
                        span_models.add(sp.model)
                if sp.target_host and ("mcp" in sp.target_host.lower() or "/sse" in sp.target_host.lower()):
                    mcp_spans += 1

        if agent_spans:
            parts = [f"Observed {agent_spans} OTel invoke_agent span(s)"]
            if agent_names:
                parts.append(f"across {len(agent_names)} agent(s)")
            if handoff_count:
                parts.append(f"with {handoff_count} agent_handoff event(s)")
            ev.append(
                _make_azure_evidence(
                    w.id,
                    rid,
                    EvidenceSource.APPLICATION_TELEMETRY,
                    "agent_framework_log",
                    EvidenceStrength.STRONG,
                    " ".join(parts) + ".",
                    seed="otel-invoke-agent",
                    details={"span_count": agent_spans, "handoff_count": handoff_count},
                )
            )
        if tool_spans:
            suffix_parts: list[str] = []
            if tool_names:
                suffix_parts.append(f"({', '.join(sorted(tool_names)[:6])})")
            if hitl_spans:
                suffix_parts.append("human_approval verified")
            if failed_tools:
                suffix_parts.append(f"{failed_tools} tool_error(s)")
            suffix = (" " + "; ".join(suffix_parts)) if suffix_parts else ""
            ev.append(
                _make_azure_evidence(
                    w.id,
                    rid,
                    EvidenceSource.APPLICATION_TELEMETRY,
                    "agent_tool_execution_log",
                    EvidenceStrength.STRONG,
                    f"Observed {tool_spans} OTel execute_tool span(s){suffix}.",
                    seed="otel-execute-tool",
                    details={"span_count": tool_spans, "tools": sorted(tool_names)[:20]},
                )
            )
        if model_spans:
            m_note = f" (models: {', '.join(sorted(span_models)[:6])})" if span_models else ""
            ev.append(
                _make_azure_evidence(
                    w.id,
                    rid,
                    EvidenceSource.APPLICATION_TELEMETRY,
                    "ai_provider_sdk_log",
                    EvidenceStrength.STRONG,
                    f"Observed {model_spans} OTel GenAI model span(s){m_note}.",
                    seed="otel-genai-model",
                    details={"span_count": model_spans, "models": sorted(span_models)[:20]},
                )
            )
        if mcp_spans:
            ev.append(
                _make_azure_evidence(
                    w.id,
                    rid,
                    EvidenceSource.APPLICATION_TELEMETRY,
                    "mcp_tool_event",
                    EvidenceStrength.STRONG,
                    f"Observed {mcp_spans} MCP tool/endpoint span(s).",
                    seed="otel-mcp",
                    details={"span_count": mcp_spans},
                )
            )

        console_hits = raw.get("console_ai_hits") or []
        if console_hits:
            ev.append(
                _make_azure_evidence(
                    w.id,
                    rid,
                    EvidenceSource.APPLICATION_TELEMETRY,
                    "console_ai_marker",
                    EvidenceStrength.MODERATE,
                    f"{len(console_hits)} container/app console log line(s) reference AI endpoints.",
                    details={"hit_count": len(console_hits)},
                )
            )
        shadow_hits = raw.get("shadow_http_hits") or []
        if shadow_hits:
            doms = sorted(
                {str(h.get("domain") or "") for h in shadow_hits if isinstance(h, dict) and h.get("domain")}
            )
            ev.append(
                _make_azure_evidence(
                    w.id,
                    rid,
                    EvidenceSource.APPLICATION_TELEMETRY,
                    "shadow_http_ai_hit",
                    EvidenceStrength.MODERATE,
                    f"{len(shadow_hits)} HTTP dependency hit(s) to AI host(s): {', '.join(doms[:6]) or 'external AI'}.",
                    details={"hit_count": len(shadow_hits), "domains": doms[:10]},
                )
            )

        # --- Azure Diagnostics / Metrics invocation logs
        has_diag_source = any(
            k in s.lower()
            for s in w.discovery_sources
            for k in ("azurediagnostics", "azuremetrics", "diagnostics")
        )
        if has_diag_source and (w.call_count_24h > 0 or w.tokens_in_24h > 0 or bool(raw.get("azure_diagnostics"))):
            ev.append(
                _make_azure_evidence(
                    w.id,
                    rid,
                    EvidenceSource.AZURE_AUDIT,
                    "azure_diagnostics_invocation",
                    EvidenceStrength.STRONG,
                    f"AzureDiagnostics/AzureMetrics recorded {w.call_count_24h} call(s) and {w.tokens_in_24h} prompt token(s) in 24h.",
                    details={"call_count_24h": w.call_count_24h, "tokens_in_24h": w.tokens_in_24h},
                )
            )

        # --- Network metadata (encrypted flows are always WEAK)
        ext_flows = [f for f in w.network_flows if f.is_external_ai]
        egress_hosts = list(w.network_egress_hosts)
        if ext_flows or egress_hosts:
            host_label = ", ".join(egress_hosts[:4]) if egress_hosts else "AI endpoints"
            count_label = (
                f"{len(ext_flows)} external AI flow(s)"
                if ext_flows
                else f"{len(w.network_flows) or len(egress_hosts)} AI egress observation(s)"
            )
            ev.append(
                _make_azure_evidence(
                    w.id,
                    rid,
                    EvidenceSource.NETWORK_METADATA,
                    "network_ai_egress",
                    EvidenceStrength.WEAK,
                    f"{count_label} to {host_label} (metadata only).",
                    details={"external_ai_flows": len(ext_flows), "hosts": egress_hosts[:10]},
                )
            )

        # --- Honest TelemetryCoverage
        diag_explicit = meta.get("diagnostic_settings_enabled")
        if diag_explicit is None:
            diag_explicit = w.diagnostic_settings_enabled
        audit_inspected = bool(diag_explicit) if diag_explicit is not None else bool(w.app_insights_enabled)
        partial_failures: list[str] = []
        if not w.app_insights_enabled:
            partial_failures.append("app_insights_disabled")
        if diag_explicit is False:
            partial_failures.append("diagnostic_settings_disabled")
        if meta.get("appsettings_blocked_for_reader"):
            partial_failures.append("appsettings_blocked_for_reader")

        coverage = TelemetryCoverage(
            resource_config_inspected=True,
            application_telemetry_inspected=bool(w.app_insights_enabled),
            audit_inspected=audit_inspected,
            network_metadata_inspected=bool(w.network_flows)
            or any("network" in s.lower() or "vnet" in s.lower() for s in w.discovery_sources),
            partial_failures=partial_failures,
        )
        classified = classify_workload(w.id, ev, coverage)
        return build_classification_evidence_dict(
            classified.model_dump(),
            [item.model_dump() for item in ev],
        )

    def _ai_interaction_audit_signal_dict(
        self,
        summary: Any,
        asset: Any | None = None,
    ) -> dict[str, Any]:
        label = "AI interaction audit"
        fix_hint = self.observability_fix_hints["ai_interaction_audit"]

        if asset is not None:
            inv: Any = getattr(asset, "invocation_logging", None)
            log: dict[str, Any] = (
                inv.model_dump() if (inv is not None and hasattr(inv, "model_dump")) else dict(inv or {})
            )
            raw = getattr(asset, "raw_evidence", None)
            wl_purview = log.get("purview_ai_audit") or (raw.get("purview_ai") if isinstance(raw, dict) else None) or {}
            if isinstance(wl_purview, dict) and int(wl_purview.get("interaction_count") or 0) > 0:
                cnt = int(wl_purview["interaction_count"])
                return {
                    "signal": "ai_interaction_audit",
                    "label": label,
                    "state": "on",
                    "source": "purview_ai_audit",
                    "note": f"Purview AI interaction audit observed {cnt} interaction(s) for this workload.",
                    "fix_hint": "",
                }

        purview_ai = getattr(summary, "purview_ai", None)
        if not isinstance(purview_ai, dict) or not purview_ai:
            secops = getattr(summary, "security_ops_posture", None)
            purview_ai = getattr(secops, "purview_ai", None) if secops is not None else None
        if not isinstance(purview_ai, dict) or not purview_ai:
            return {
                "signal": "ai_interaction_audit",
                "label": label,
                "state": "off",
                "source": "purview_ai_audit",
                "note": "Purview AI interaction audit is off (CONNECTOR_ENABLE_PURVIEW_AI=1 not enabled).",
                "fix_hint": fix_hint,
            }

        top_status = str(purview_ai.get("status") or "").strip().lower()
        raw_audit_q = purview_ai.get("audit_query")
        audit_q: dict[str, Any] = raw_audit_q if isinstance(raw_audit_q, dict) else {}
        raw_summary = purview_ai.get("summary")
        summary_dict: dict[str, Any] = raw_summary if isinstance(raw_summary, dict) else {}
        audit_status = str(audit_q.get("status") or top_status).strip().lower()
        rec_count = int(
            audit_q.get("record_count")
            or summary_dict.get("total_interactions")
            or 0
        )

        if top_status == "disabled_by_default" or audit_status == "disabled_by_default":
            return {
                "signal": "ai_interaction_audit",
                "label": label,
                "state": "off",
                "source": "purview_ai_audit",
                "note": "Purview AI interaction audit is off (CONNECTOR_ENABLE_PURVIEW_AI=1 not enabled).",
                "fix_hint": fix_hint,
            }
        if audit_status in ("collected", "ok") and rec_count > 0:
            return {
                "signal": "ai_interaction_audit",
                "label": label,
                "state": "on",
                "source": "purview_ai_audit",
                "note": f"Purview AI interaction audit active ({rec_count} record(s) observed in window).",
                "fix_hint": "",
            }
        if audit_status in ("empty", "collected", "ok") and rec_count == 0:
            return {
                "signal": "ai_interaction_audit",
                "label": label,
                "state": "silent",
                "source": "purview_ai_audit",
                "note": "Purview AI interaction audit query succeeded with 0 records in the window.",
                "fix_hint": fix_hint,
            }
        if audit_status in (
            "rbac_required",
            "timeout",
            "filter_rejected",
            "degraded",
            "error",
            "failed",
            "unavailable",
        ):
            return {
                "signal": "ai_interaction_audit",
                "label": label,
                "state": "unknown",
                "source": "purview_ai_audit",
                "note": f"Purview AI interaction audit could not be read ({audit_status}).",
                "fix_hint": fix_hint,
            }
        return {
            "signal": "ai_interaction_audit",
            "label": label,
            "state": "off",
            "source": "purview_ai_audit",
            "note": "Purview AI interaction audit is off.",
            "fix_hint": fix_hint,
        }

    def observability_optional_signals(
        self,
        summary: Any,
        asset: Any | None = None,
    ) -> list[dict[str, Any]]:
        return [self._ai_interaction_audit_signal_dict(summary, asset)]

    def observability_cloud_components(
        self,
        summary: PostureSummary,
    ) -> dict[str, tuple[ObsState, str]]:
        out: dict[str, tuple[ObsState, str]] = {}
        try:
            rn = summary.runtime_network_posture
            out["network_flow"] = (
                component_to_obs_state(rn.vnet_flow_logs.state),
                rn.vnet_flow_logs.note,
            )
            dns_comp = getattr(rn, "dns_query_logs", None)
            if dns_comp is not None:
                out["dns"] = (component_to_obs_state(dns_comp.state), dns_comp.note)
            else:
                out["dns"] = (component_to_obs_state(rn.private_dns.state), rn.private_dns.note)
        except AttributeError:
            pass
        ai_sig = self._ai_interaction_audit_signal_dict(summary)
        out["ai_interaction_audit"] = (ai_sig["state"], str(ai_sig["note"]))
        return out

    def observability_signal_states(
        self,
        asset: Any,
        log: dict[str, Any],
        comp: dict[str, tuple[ObsState, str]],
        managed: bool,
        has_traces: bool,
    ) -> dict[str, tuple[ObsState, str, str]]:
        states: dict[str, tuple[ObsState, str, str]] = {}

        if has_traces:
            states["application_telemetry"] = ("on", "traces", "Agent/LLM spans observed.")
        else:
            flag = log.get("app_insights_enabled")
            states["application_telemetry"] = (
                bool_to_obs_state(flag),
                "app_insights",
                "Application Insights flag." if flag is not None else "",
            )

        diag = log.get("diagnostic_settings_enabled")
        states["audit"] = (bool_to_obs_state(diag), "diagnostic_settings", "")

        for sig in ("network_flow", "dns"):
            if managed:
                states[sig] = ("not_applicable", "", "Managed model API: no workload-level network path.")
            else:
                st, note = comp.get(sig, ("unknown", ""))
                states[sig] = (st, sig, note)

        states["model_invocation_logging"] = (
            bool_to_obs_state(diag) if managed else "not_applicable",
            "diagnostic_settings",
            "",
        )
        return states

    # ---- passport v2 & capabilities
    def cloud_specific(self, w: DiscoveredWorkload, raw: dict[str, Any], asset: Any) -> dict[str, Any]:
        meta = self.resource_meta(raw)
        sub_id, rg_name = sub_and_rg_from_rid(w.resource_id, "", str(meta.get("resource_group") or ""))
        out: dict[str, Any] = {
            "resource_type": w.resource_type,
            "location": w.location,
            "subscription_id": sub_id,
            "resource_group": rg_name,
            "service_kind": w.service_kind,
            "service_category": w.service_category,
            "local_auth_enabled": w.local_auth_enabled,
            "public_network_access": str(meta.get("public_network_access") or ""),
            "diagnostic_settings_enabled": meta.get("diagnostic_settings_enabled"),
        }
        if meta.get("easy_auth_enabled") is not None:
            out["easy_auth_enabled"] = bool(meta["easy_auth_enabled"])
        if meta.get("runtime_stack"):
            out["runtime_stack"] = str(meta["runtime_stack"])
        return out

    def surfaces_covered(
        self,
        summary: PostureSummary,
        arm_data: dict[str, Any] | None,
        discovered_types: list[str],
    ) -> list[dict[str, Any]]:
        data = arm_data or {}
        return [
            {
                "surface": "Azure OpenAI & Cognitive Services",
                "resource_type": "microsoft.cognitiveservices/accounts",
                "active_in_scan": "microsoft.cognitiveservices/accounts" in discovered_types
                or summary.native_count > 0,
            },
            {
                "surface": "Azure AI Foundry / ML Workspaces",
                "resource_type": "microsoft.machinelearningservices/workspaces",
                "active_in_scan": bool(data.get("ml_workspaces"))
                or summary.aml_posture.workspaces_count > 0,
            },
            {
                "surface": "Microsoft Foundry Projects & Opt-In Agents",
                "resource_type": "microsoft.cognitiveservices/accounts/projects",
                "active_in_scan": summary.foundry_posture.projects_count > 0
                or bool(data.get("foundry_projects")),
            },
            {
                "surface": "Azure ML Online Endpoints",
                "resource_type": "microsoft.machinelearningservices/workspaces/onlineendpoints",
                "active_in_scan": bool(data.get("ml_endpoints"))
                or summary.aml_posture.online_endpoints_count > 0,
            },
            {
                "surface": "Azure Container Apps",
                "resource_type": "microsoft.app/containerapps",
                "active_in_scan": "microsoft.app/containerapps" in discovered_types,
            },
            {
                "surface": "Azure App Service & Function Apps",
                "resource_type": "microsoft.web/sites",
                "active_in_scan": "microsoft.web/sites" in discovered_types,
            },
            {
                "surface": "Azure AI Search & Knowledge Stores",
                "resource_type": "microsoft.search/searchservices",
                "active_in_scan": bool(data.get("search_services")),
            },
            {
                "surface": "Azure API Management AI Gateway",
                "resource_type": "microsoft.apimanagement/service",
                "active_in_scan": bool(data.get("apim_gateways")),
            },
            {
                "surface": "Azure Kubernetes Service & Container Registry",
                "resource_type": "microsoft.containerservice/managedclusters",
                "active_in_scan": bool(data.get("aks_clusters") or data.get("container_registries")),
            },
            {
                "surface": "Application Insights OTel & Log Analytics",
                "resource_type": "microsoft.insights/components",
                "active_in_scan": any(w.app_insights_enabled for w in summary.workloads),
            },
            {
                "surface": "VNet Flow Logs & Private Endpoints",
                "resource_type": "microsoft.network/networkwatchers/flowlogs",
                "active_in_scan": any(bool(w.network_flows) for w in summary.workloads)
                or bool(data.get("private_endpoints")),
            },
            {
                "surface": "Azure Policy Compliance (PolicyInsights)",
                "resource_type": "microsoft.policyinsights/policystates",
                "active_in_scan": summary.policy_compliance.status == "available",
            },
            {
                "surface": "Azure Activity Log Change Feed",
                "resource_type": "microsoft.insights/eventtypes/management",
                "active_in_scan": len(summary.activity_feed) > 0,
            },
            {
                "surface": "Azure Firewall, App Gateway & Private DNS",
                "resource_type": "microsoft.network/azurefirewalls",
                "active_in_scan": (
                    summary.runtime_network_posture.azure_firewall.deployed_count > 0
                    or summary.runtime_network_posture.application_gateway.deployed_count > 0
                    or summary.runtime_network_posture.private_dns.deployed_count > 0
                    or summary.runtime_network_posture.dns_query_logs.deployed_count > 0
                ),
            },
            {
                "surface": "Azure Bot Service, Logic Apps & Container Instances",
                "resource_type": "microsoft.botservice/botservices",
                "active_in_scan": (
                    len(summary.apim_and_acr_posture.bot_services) > 0
                    or len(summary.apim_and_acr_posture.logic_apps) > 0
                    or len(summary.apim_and_acr_posture.container_instances) > 0
                ),
            },
            {
                "surface": "Microsoft Purview, Databricks & Synapse Workspaces",
                "resource_type": "microsoft.purview/accounts",
                "active_in_scan": (
                    len(summary.data_and_secrets_posture.purview_accounts) > 0
                    or len(summary.data_and_secrets_posture.databricks_workspaces) > 0
                    or len(summary.data_and_secrets_posture.synapse_workspaces) > 0
                    or (summary.purview_ai or summary.security_ops_posture.purview_ai).get("status") == "collected"
                ),
            },
            {
                "surface": "Defender Alerts, Sentinel Incidents & Cost Management",
                "resource_type": "microsoft.security/alerts",
                "active_in_scan": (
                    summary.security_ops_posture.defender_alerts_count > 0
                    or summary.security_ops_posture.sentinel_incidents_count > 0
                    or len(summary.cost_by_asset) > 0
                    or bool((summary.security_ops_posture.cost_management or {}).get("by_service"))
                ),
            },
        ]

    def optional_dataplanes(self, summary: PostureSummary) -> list[dict[str, Any]]:
        dp_enabled = summary.foundry_posture.dataplane_opt_in_enabled or is_foundry_dataplane_enabled()
        purview_summary = summary.purview_ai or summary.security_ops_posture.purview_ai or {}
        purview_enabled = is_purview_ai_enabled() or (
            isinstance(purview_summary, dict)
            and purview_summary.get("status") not in (None, "", "disabled_by_default")
        )
        pp_summary = summary.security_ops_posture.power_platform or {}
        pp_enabled = is_power_platform_enabled() or (
            isinstance(pp_summary, dict)
            and pp_summary.get("status") not in (None, "", "disabled_by_default")
        )
        pp_scopes = [
            "https://api.powerplatform.com/.default",
            "{dataverse_url}/.default",
            "https://graph.microsoft.com/.default",
        ]
        return [
            {
                "name": "Microsoft Foundry Agent Service Data Plane",
                "env_var": "CONNECTOR_ENABLE_FOUNDRY_DATAPLANE",
                "enabled": dp_enabled,
                "scope": "https://ai.azure.com/.default",
                "rbac_tradeoff_note": summary.foundry_posture.rbac_tradeoff_note,
            },
            {
                "name": "Microsoft Purview DSPM for AI & AI Interaction Audit",
                "env_var": "CONNECTOR_ENABLE_PURVIEW_AI",
                "enabled": purview_enabled,
                "scope": "https://graph.microsoft.com/.default (AuditLogsQuery.Read.All, InformationProtectionPolicy.Read.All, SecurityAlert.Read.All) + https://purview.azure.net/.default",
                "rbac_tradeoff_note": (
                    "Opt-in read-only Graph audit log search job, sensitivity label lookup, Purview DLP/Insider Risk "
                    "alerts_v2, and optional Purview Data Map datasource listing. DSPM for AI dashboard/policies, "
                    "DLP policy inventory, and Insider Risk policies have no public API."
                ),
            },
            {
                "name": "Microsoft Power Platform, Copilot Studio & Agent 365",
                "env_var": "CONNECTOR_ENABLE_POWER_PLATFORM",
                "enabled": pp_enabled,
                "scope": " + ".join(pp_scopes),
                "scopes": pp_scopes,
                "rbac_tradeoff_note": (
                    "Requires Power Platform reader (/tenants/{tenantId}), per-environment Dataverse read-only "
                    "application user (bot, botcomponent, connectionreference, workflow), and Graph read scopes "
                    "(CopilotPackages.Read.All, AgentIdentity.Read.All, AgentIdentityBlueprint.Read.All). "
                    "Power Automate admin flows remain unsupported."
                ),
            },
        ]
