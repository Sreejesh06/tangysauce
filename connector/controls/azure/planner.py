"""Advisory Azure control plan from a posture summary. Generates documents only; executes nothing."""

from __future__ import annotations

import os
from typing import Any

from .generators import (
    CONTRIBUTOR_ROLE_NAME,
    REQUIRED_TAGS,
    apim_ai_gateway_policy_xml,
    azure_firewall_ai_allowlist,
    least_privilege_openai_role,
    nsg_deny_outbound_internet_rule,
    policy_allowed_locations,
    policy_disable_local_auth,
    policy_no_public_network_access,
    policy_required_tags,
)

_RULE_TO_CONTROL: dict[str, str] = {
    "R1-GOAL-HIJACK": "apim_ai_gateway",
    "R2-DANGEROUS-TOOLS": "restrict_dangerous_tools",
    "R3-NO-HITL": "require_hitl_approval",
    "R4-OVERPRIV-RBAC": "least_privilege_openai_role",
    "R4-LOCAL-KEY-AUTH": "policy_disable_local_auth",
    "R5-INTER-AGENT": "validate_agent_handoffs",
    "R6-RUNAWAY-LOOP": "apim_token_limit",
    "R7-PII-EXPOSURE": "content_safety_pii_redaction",
    "R8-SHADOW-EGRESS": "egress_isolation",
    "R9-DARK-AI-BLINDSPOT": "enable_app_insights",
    "R11-NO-DIAGNOSTIC-LOGS": "enable_diagnostic_settings",
    "R12-UNTAGGED-SHADOW-AI": "required_tags",
    "R13-AZURE-POLICY-NONCOMPLIANT": "azure_policy_remediation",
    "R14-AML-NO-DATA-COLLECTION": "aml_data_collection",
    "R15-AML-NO-DRIFT-MONITOR": "aml_drift_monitor",
    "R16-APIM-AI-POLICY-GAP": "apim_ai_gateway",
    "R17-ACTIVE-DEFENDER-ALERT": "quarantine_review",
}

_ADVICE: dict[str, str] = {
    "apim_ai_gateway": "Front AI endpoints with Azure APIM using llm-token-limit, llm-content-safety (Prompt Shields), and llm-emit-token-metric.",
    "restrict_dangerous_tools": "Disable host shell / write-SQL tools or confine them behind explicit allow-listed tool policies.",
    "require_hitl_approval": "Require signed human-in-the-loop approval before executing mutating agent tools.",
    "least_privilege_openai_role": "Replace Contributor/Owner assignments with Cognitive Services OpenAI User scoped to the specific AI account.",
    "policy_disable_local_auth": "Set properties.disableLocalAuth=true on the Cognitive Services account and enforce via Azure Policy.",
    "validate_agent_handoffs": "Validate inter-agent handoffs with strict schemas and scoped capability tokens.",
    "apim_token_limit": "Enforce MAX_AGENT_ITERATIONS in orchestrator code and attach APIM llm-token-limit policy.",
    "content_safety_pii_redaction": "Enable Azure AI Language / Presidio PII redaction and Content Safety prior to prompt/log emission.",
    "egress_isolation": "Block direct outbound Internet via NSG isolation rule and route AI traffic through Azure Firewall FQDN allow-list.",
    "enable_app_insights": "Configure APPLICATIONINSIGHTS_CONNECTION_STRING (and remove DISABLE_APP_INSIGHTS) so OTel GenAI spans reach Log Analytics.",
    "enable_diagnostic_settings": "Attach Azure Monitor Diagnostic Settings routing allLogs to a central Log Analytics workspace.",
    "required_tags": "Apply required governance tags (owner, agent, repo) and enforce via Azure Policy (Audit -> Deny).",
    "azure_policy_remediation": "Inspect PolicyInsights NonCompliant states and deploy infra/control/azure_ai_policies.bicep in Audit mode before switching to Deny.",
    "aml_data_collection": "Enable dataCollector.collections on Azure ML online deployments so inference payloads can be monitored.",
    "aml_drift_monitor": "Create an Azure ML model-monitoring schedule to detect data and prediction drift.",
    "quarantine_review": "Triage the active Defender for Cloud alert / Sentinel incident and preview containment with POST /api/azure/controls/quarantine (dry run).",
}


def _csv(name: str) -> list[str]:
    return [x.strip() for x in os.getenv(name, "").split(",") if x.strip()]


def _pick_rbac_scope(workload: Any) -> tuple[str, list[str]]:
    roles = list(getattr(workload, "managed_identity_roles", None) or [])
    priv = [r for r in roles if getattr(r, "is_privileged", False)]
    remove_names = sorted({str(getattr(r, "role_name", "")).strip() for r in priv if getattr(r, "role_name", "")})
    cog_scope = next(
        (str(getattr(r, "scope", "")) for r in priv if "microsoft.cognitiveservices/accounts/" in str(getattr(r, "scope", "")).lower()),
        "",
    )
    fallback_scope = str(getattr(priv[0], "scope", "") or "") if priv else ""
    target_scope = cog_scope or fallback_scope or str(getattr(workload, "resource_id", "") or "")
    return target_scope, remove_names or [CONTRIBUTOR_ROLE_NAME]


def build_control_plan(summary: Any) -> dict[str, Any]:
    """Subscription/org controls from env-configured approvals + per-workload advisory items. Missing approvals are reported, never guessed."""
    from registry import get_external_ai_domains

    scope = os.getenv("AZURE_CONTROL_SCOPE", "").strip()
    locations = _csv("AZURE_APPROVED_LOCATIONS")
    approved_domains = _csv("AZURE_APPROVED_EGRESS_DOMAINS")
    blocked_env = _csv("AZURE_BLOCKED_EGRESS_DOMAINS")
    blocked_domains = blocked_env or list(get_external_ai_domains())
    effect = os.getenv("AZURE_POLICY_EFFECT", "Audit").strip() or "Audit"

    needs: list[str] = []
    org: dict[str, Any] = {}

    def attempt(key: str, ok: bool, need: str, fn: Any) -> None:
        if ok:
            org[key] = fn()
        else:
            needs.append(need)

    attempt(
        "policy_disable_local_auth",
        bool(scope),
        "AZURE_CONTROL_SCOPE",
        lambda: policy_disable_local_auth(scope, effect=effect),
    )
    attempt(
        "policy_no_public_network_access",
        bool(scope),
        "AZURE_CONTROL_SCOPE",
        lambda: policy_no_public_network_access(scope, effect=effect),
    )
    attempt(
        "policy_required_tags",
        bool(scope),
        "AZURE_CONTROL_SCOPE",
        lambda: policy_required_tags(scope, effect=effect),
    )
    attempt(
        "policy_allowed_locations",
        bool(scope and locations),
        "AZURE_APPROVED_LOCATIONS and AZURE_CONTROL_SCOPE",
        lambda: policy_allowed_locations(scope, locations, effect=effect),
    )

    org["apim_ai_gateway_policy"] = apim_ai_gateway_policy_xml()
    org["nsg_deny_outbound_internet"] = nsg_deny_outbound_internet_rule()
    egress: dict[str, Any] = {
        "nsg_isolation_rule": org["nsg_deny_outbound_internet"],
        "blocked_domains_source": (
            "AZURE_BLOCKED_EGRESS_DOMAINS" if blocked_env else "registry default external AI domains"
        ),
    }
    if approved_domains:
        egress["azure_firewall_allowlist"] = azure_firewall_ai_allowlist(
            "aispm-ai-egress",
            approved_domains,
            blocked_fqdns=blocked_domains,
        )
    else:
        needs.append("AZURE_APPROVED_EGRESS_DOMAINS")
    org["egress"] = egress

    items: list[dict[str, Any]] = []
    for w in getattr(summary, "workloads", None) or []:
        if str(getattr(w, "cloud", "")).lower() != "azure":
            continue
        raw = getattr(w, "raw_evidence", None) or {}
        arm_compute = raw.get("arm_compute") if isinstance(raw, dict) else {}
        principal_id = str((arm_compute or {}).get("principal_id") or "")
        for f in getattr(w, "findings", None) or []:
            ctl = _RULE_TO_CONTROL.get(str(getattr(f, "rule_id", "")))
            if getattr(f, "passed", False) or not ctl:
                continue
            item: dict[str, Any] = {
                "workload_id": w.id,
                "workload": w.name,
                "rule_id": f.rule_id,
                "control": ctl,
                "advisory_only": True,
            }
            if ctl == "least_privilege_openai_role":
                target_scope, remove_roles = _pick_rbac_scope(w)
                try:
                    item["generated"] = least_privilege_openai_role(
                        target_scope,
                        principal_id,
                        remove_roles=remove_roles,
                    )
                except ValueError:
                    item["needs"] = "a valid workload principal_id (Entra GUID) and target ARM scope"
                    item["advice"] = _ADVICE[ctl]
            elif ctl in ("apim_ai_gateway", "apim_token_limit"):
                item["generated"] = org["apim_ai_gateway_policy"]
                item["advice"] = _ADVICE[ctl]
            elif ctl == "egress_isolation":
                item["generated"] = {
                    "nsg_isolation_rule": org["nsg_deny_outbound_internet"],
                    **(
                        {"azure_firewall_allowlist": egress["azure_firewall_allowlist"]}
                        if "azure_firewall_allowlist" in egress
                        else {}
                    ),
                }
                item["advice"] = _ADVICE[ctl]
            elif ctl == "required_tags":
                item["generated"] = {"tags": {k: "<set-me>" for k in REQUIRED_TAGS}}
                item["advice"] = _ADVICE[ctl]
            elif ctl == "policy_disable_local_auth":
                if "policy_disable_local_auth" in org:
                    item["generated"] = org["policy_disable_local_auth"]
                item["advice"] = _ADVICE[ctl]
            else:
                item["advice"] = _ADVICE.get(ctl, "")
            items.append(item)

    return {
        "advisory_only": True,
        "organization": org,
        "workload_items": items,
        "needs_configuration": sorted(set(needs)),
        "quarantine": {
            "note": "Quarantine plans are produced per resource via POST /api/azure/controls/quarantine (dry run by default); execution is opt-in."
        },
        "execution_enabled": os.getenv("AZURE_CONTROL_ENABLED", "").strip().lower() in {"1", "true", "yes"},
        "unverified": [
            "Azure Policy field aliases for ML Workspace / AI Search publicNetworkAccess",
            "APIM llm-content-safety backend-id and severity threshold schema",
            "Azure Firewall Policy ruleCollectionGroup priority integration",
            "Container Apps partial PATCH ingress.external=false without targetPort",
            "Azure ML Online Endpoint PATCH properties.publicNetworkAccess",
        ],
    }


__all__ = ["build_control_plan"]
