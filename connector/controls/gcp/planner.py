"""Advisory GCP control plan from a posture summary. Generates documents only; executes nothing."""

from __future__ import annotations

import os
import re
from typing import Any

from controls.gcp import generators as g

_RULE_TO_CONTROL = {
    "G1-VERTEX-LOGGING-OFF": "vertex_request_logging", "G2-UNLABELLED-SHADOW-AI": "required_labels", "G3-DEFAULT-COMPUTE-SA": "agent_service_account",
    "G4-UNRESTRICTED-API-KEY": "api_key_restriction", "G5-PUBLIC-INVOKER-ALLUSERS": "remove_public_invoker", "G6-MISSING-DATA-ACCESS-LOGS": "data_access_logs",
    "G7-UNMANAGED-AI-RESOURCE": "import_or_decommission",
}
_ADVICE = {
    "vertex_request_logging": "Enable request-response logging on the endpoint (note: this stores prompt/response text in BigQuery; restrict access first).",
    "api_key_restriction": "Restrict the API key to specific APIs (e.g. generativelanguage.googleapis.com) and callers.",
    "remove_public_invoker": "Remove the allUsers / allAuthenticatedUsers run.invoker binding; front the service with IAP or require IAM auth.",
    "data_access_logs": "Enable Data Access audit logs (DATA_READ) for aiplatform.googleapis.com / discoveryengine.googleapis.com.",
    "import_or_decommission": "Import the resource into Terraform (`terraform import`) or decommission it if unauthorised.",
}


def _csv(name: str) -> list[str]:
    return [x.strip() for x in os.getenv(name, "").split(",") if x.strip()]


def _agent_name(raw: str) -> str:
    n = re.sub(r"[^a-z0-9-]+", "-", raw.lower()).strip("-")[:30].rstrip("-")
    return n if len(n) >= 6 else (n + "-agent")[:30]


def build_control_plan(summary: Any) -> dict[str, Any]:
    """Project/org controls from env-configured approvals + per-workload advisory items. Missing approvals are reported, never guessed."""
    from registry import get_external_ai_domains

    services, locations = _csv("GCP_APPROVED_SERVICES"), _csv("GCP_APPROVED_LOCATIONS")
    numbers, policy_id = _csv("GCP_PROJECT_NUMBERS"), os.getenv("GCP_ACCESS_POLICY_ID", "").strip()
    scope, org_id = os.getenv("GCP_CONTROL_SCOPE", "").strip(), os.getenv("GCP_ORG_ID", "").strip()
    blocked = _csv("GCP_BLOCKED_EGRESS_DOMAINS") or list(get_external_ai_domains())
    allowed_domains = _csv("GCP_APPROVED_EGRESS_DOMAINS")
    needs: list[str] = []
    org: dict[str, Any] = {}

    def attempt(key: str, ok: bool, need: str, fn: Any) -> None:
        if ok:
            org[key] = fn()
        else:
            needs.append(need)

    attempt("org_policy_service_usage", bool(services and scope), "GCP_APPROVED_SERVICES and GCP_CONTROL_SCOPE", lambda: g.org_policy_restrict_service_usage(scope, services))
    attempt("org_policy_locations", bool(locations and scope), "GCP_APPROVED_LOCATIONS and GCP_CONTROL_SCOPE", lambda: g.org_policy_resource_locations(scope, locations))
    attempt("custom_constraint_required_labels", bool(org_id), "GCP_ORG_ID", lambda: g.custom_constraint_required_labels(org_id))
    attempt("vpc_sc_perimeter", bool(numbers and policy_id), "GCP_PROJECT_NUMBERS and GCP_ACCESS_POLICY_ID", lambda: g.vpc_sc_perimeter(policy_id, numbers))
    org["model_armor_template"] = g.model_armor_template("aispm-baseline")
    org["egress"] = {
        "ngfw_rules": g.ngfw_fqdn_rules(blocked, allowed_domains=allowed_domains),
        "swp": g.swp_url_list_and_rule("aispm-blocked-ai", blocked),
        "dns_response_policy_rules": g.dns_response_policy_rules(blocked),
        "blocked_domains_source": "GCP_BLOCKED_EGRESS_DOMAINS" if _csv("GCP_BLOCKED_EGRESS_DOMAINS") else "registry default external AI domains",
    }

    items: list[dict[str, Any]] = []
    for w in summary.workloads:
        if str(w.cloud).lower() != "gcp":
            continue
        for f in w.findings:
            ctl = _RULE_TO_CONTROL.get(f.rule_id)
            if f.passed or not ctl:
                continue
            raw = w.raw_evidence or {}
            pid = str(raw.get("project_id") or "")
            item: dict[str, Any] = {"workload_id": w.id, "workload": w.name, "rule_id": f.rule_id, "control": ctl, "advisory_only": True}
            if ctl == "agent_service_account":
                try:
                    item["generated"] = g.agent_service_account(pid, _agent_name(w.name))
                except ValueError:
                    item["needs"] = "a valid project id and agent name"
            elif ctl == "required_labels":
                item["generated"] = {"labels": {k: "<set-me>" for k in g.REQUIRED_LABELS}}
            else:
                item["advice"] = _ADVICE.get(ctl, "")
            items.append(item)
    return {
        "advisory_only": True, "organization": org, "workload_items": items, "needs_configuration": sorted(set(needs)),
        "quarantine": {"note": "Quarantine plans are produced per resource via POST /api/gcp/controls/quarantine (dry run by default); execution is opt-in."},
        "execution_enabled": os.getenv("GCP_CONTROL_ENABLED", "").lower() in {"1", "true", "yes"},
        "unverified": ["Org Policy custom-constraint CEL", "VPC-SC perimeter spec", "Model Armor template fields", "NGFW FQDN rule shape", "SWP rule CEL", "DNS response-policy rule shape"],
    }


__all__ = ["build_control_plan"]
