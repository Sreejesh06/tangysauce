"""Advisory control plan from a posture summary. Generates documents only; executes nothing."""

from __future__ import annotations

import os
from typing import Any

from controls.aws import generators as g

_RULE_TO_CONTROL = {
    "A2-BEDROCK-NO-GUARDRAIL": "bedrock_guardrail", "A15-AGENTCORE-NO-POLICY-ENGINE": "agentcore_policy", "A18-MODEL-NOT-APPROVED": "model_approval_gate",
    "A19-VPC-ENDPOINT-NO-POLICY": "vpc_endpoint_policy", "A6-STEALTH-SHADOW-EGRESS": "egress_allowlist", "A21-OPEN-EGRESS-SECURITY-GROUP": "egress_allowlist",
    "A5-OVERPRIV-EXECUTION-ROLE": "least_privilege_role", "A3-UNENCRYPTED-AI-ENDPOINT": "sagemaker_condition_keys", "A4-PUBLIC-AI-ENDPOINT": "sagemaker_condition_keys",
}


def _csv(name: str) -> list[str]:
    return [x.strip() for x in os.getenv(name, "").split(",") if x.strip()]


def build_control_plan(summary: Any) -> dict[str, Any]:
    """Org-level SCPs from env-configured approvals + per-workload advisory items. Missing approvals are reported, never guessed."""
    regions, models, instances = _csv("AWS_APPROVED_REGIONS"), _csv("AWS_APPROVED_MODELS"), _csv("AWS_APPROVED_SAGEMAKER_INSTANCES")
    denied_services, domains = _csv("AWS_DENIED_MANAGED_AI"), _csv("AWS_APPROVED_EGRESS_DOMAINS")
    needs: list[str] = []
    org: dict[str, Any] = {}

    def attempt(key: str, ok: bool, need: str, fn: Any) -> None:
        if ok:
            org[key] = fn()
        else:
            needs.append(need)

    attempt("scp_unapproved_regions", bool(regions), "AWS_APPROVED_REGIONS", lambda: g.scp_deny_unapproved_regions(regions))
    attempt("scp_bedrock_models", bool(models), "AWS_APPROVED_MODELS", lambda: g.scp_allow_only_bedrock_models(models))
    attempt("scp_sagemaker_instances", bool(instances), "AWS_APPROVED_SAGEMAKER_INSTANCES", lambda: g.scp_restrict_sagemaker_instance_types(instances))
    attempt("scp_managed_ai", bool(denied_services), "AWS_DENIED_MANAGED_AI", lambda: g.scp_deny_managed_ai_services(denied_services))
    org["sagemaker_condition_keys"] = g.sagemaker_condition_key_policy()
    if domains:
        org["dns_firewall"] = g.dns_firewall_allowlist("aispm-egress", domains)
        org["network_firewall"] = g.network_firewall_domain_allowlist("aispm-egress", domains)
    else:
        needs.append("AWS_APPROVED_EGRESS_DOMAINS")
    if models:
        org["vpc_endpoint_policy"] = g.vpc_endpoint_policy(models)
    org["guardrail"] = g.bedrock_guardrail_params("aispm-baseline")

    items: list[dict[str, Any]] = []
    for w in summary.workloads:
        if str(w.cloud).lower() != "aws":
            continue
        for f in w.findings:
            ctl = _RULE_TO_CONTROL.get(f.rule_id)
            if f.passed or not ctl:
                continue
            raw = w.raw_evidence or {}
            acct, region = str(raw.get("account_id") or ""), str(raw.get("region") or (summary.aws_posture.regions or [""])[0] if summary.aws_posture else "")
            item: dict[str, Any] = {"workload_id": w.id, "workload": w.name, "rule_id": f.rule_id, "control": ctl, "advisory_only": True}
            if ctl == "least_privilege_role":
                if models and acct and region:
                    item["policy"] = g.agent_least_privilege_policy(agent_name=w.name.replace(" ", "-")[:63], account_id=acct, region=region, approved_model_ids=models)
                else:
                    item["needs"] = "AWS_APPROVED_MODELS and a known account/region"
            elif ctl == "model_approval_gate" and str(w.resource_id).startswith("arn:aws:sagemaker"):
                item["params"] = g.model_approval_params(str(w.resource_id), "PendingManualApproval")
            elif ctl == "bedrock_guardrail":
                item["params"] = org["guardrail"]
            items.append(item)
    quarantine_hint = {"note": "Quarantine plans are produced per resource via POST /api/aws/controls/quarantine/plan; execution is opt-in."}
    return {"advisory_only": True, "organization": org, "workload_items": items, "needs_configuration": sorted(set(needs)), "quarantine": quarantine_hint,
            "execution_enabled": os.getenv("AWS_CONTROL_ENABLED", "").lower() in {"1", "true", "yes"}}


__all__ = ["build_control_plan"]
