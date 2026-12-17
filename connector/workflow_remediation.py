"""
Remediation & control workflow for one workload (`GET /api/workflow/{id}/remediation`).

Composes what already exists into five steps a reviewer can follow, for any cloud:
    1 advice   - deterministic advisory fix for the top failing rule (offline: never calls an external LLM from this endpoint)
    2 plan     - generated control documents for this workload (Azure, AWS, and GCP control plan items)
    3 dry_run  - the quarantine dry-run endpoint (plus offline preview when derivable)
    4 confirm  - gated execution; only "available" when the server has control enabled AND a token is configured
    5 verify   - re-scan, then move the workload to VERIFIED with an evidence note

Nothing here executes anything. `execution_enabled` tells the UI whether step 4 can ever run on this server;
all clouds require explicit opt-in flags, a control token, a separate write identity, and dry-run fingerprint confirmation.
"""

from __future__ import annotations

import os
import re
from typing import Any

from analyzer.remediation_copilot import _build_structured_fallback, _select_finding, synthesize_assisted_remediation
from models import AssistedRemediationRequest, DiscoveredWorkload, PostureSummary

_FLAGS: dict[str, tuple[str, str, str, str]] = {
    "azure": ("AZURE_CONTROL_ENABLED", "AZURE_CONTROL_TOKEN", "/api/azure/controls/quarantine", "/api/azure/controls/plan"),
    "aws": ("AWS_CONTROL_ENABLED", "AWS_CONTROL_TOKEN", "/api/aws/controls/quarantine", "/api/aws/controls/plan"),
    "gcp": ("GCP_CONTROL_ENABLED", "GCP_CONTROL_TOKEN", "/api/gcp/controls/quarantine", "/api/gcp/controls/plan"),
}

_AZURE_QUARANTINE_KIND_BY_TYPE: dict[str, str] = {
    "microsoft.cognitiveservices/accounts": "cognitive_services_account",
    "microsoft.web/sites": "web_app",
    "microsoft.app/containerapps": "container_app",
    "microsoft.machinelearningservices/workspaces/onlineendpoints": "ml_online_endpoint",
}


def _truthy(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _azure_quarantine_preview(w: DiscoveredWorkload, summary: PostureSummary) -> dict[str, Any] | None:
    """Build an offline, read-only Azure ARM quarantine plan preview (steps + sha256 fingerprint) when supported."""
    kind = _AZURE_QUARANTINE_KIND_BY_TYPE.get(str(w.resource_type or "").strip().lower())
    if not kind:
        return None
    rid = str(w.resource_id or "")
    sub_m = re.search(r"/subscriptions/([^/]+)", rid, re.IGNORECASE)
    rg_m = re.search(r"/resourcegroups/([^/]+)", rid, re.IGNORECASE)
    ws_m = re.search(r"/workspaces/([^/]+)/onlineendpoints/", rid, re.IGNORECASE)
    sub_id = sub_m.group(1) if sub_m else str(summary.subscription_id or "")
    rg_name = rg_m.group(1) if rg_m else str(summary.resource_group or "")
    res_name = rid.rstrip("/").rsplit("/", 1)[-1] if "/" in rid else str(w.name or "")
    ws_name = ws_m.group(1) if ws_m else ""
    from controls.azure import plan_quarantine

    try:
        return plan_quarantine(
            kind=kind,
            subscription_id=sub_id,
            resource_group=rg_name,
            name=res_name,
            workspace_name=ws_name,
        )
    except ValueError:
        return None


def build_remediation_workflow(summary: PostureSummary, workload_id: str, *, demo: bool = False) -> dict[str, Any]:
    w = next((x for x in summary.workloads if x.id == workload_id), None)
    if w is None:
        raise KeyError(f"Workload '{workload_id}' not found")
    cloud = str(w.cloud or "azure").lower()
    finding = _select_finding(w, "", "")

    if cloud in ("aws", "gcp"):
        adv = synthesize_assisted_remediation(summary, AssistedRemediationRequest(workload_id=workload_id))  # offline for AWS/GCP
    else:
        adv = _build_structured_fallback(summary, w, finding, "", [], note="offline advisory (no external LLM from the workflow endpoint)")
    if cloud == "aws":
        cli = adv.aws_cli
        policy = adv.aws_policy
    elif cloud == "gcp":
        cli = adv.gcp_cli or (adv.azure_cli if not adv.azure_cli.lstrip().startswith(("az ", "aws ")) else "")
        policy = adv.gcp_policy or adv.bicep_patch
    else:
        cli = adv.azure_cli
        policy = adv.bicep_patch

    flag_env, token_env, quarantine_path, plan_path = _FLAGS.get(cloud, ("", "", "", ""))
    execution_enabled = bool(flag_env) and _truthy(flag_env) and bool(os.getenv(token_env, ""))
    plan_items: list[dict[str, Any]] = []
    needs: list[str] = []
    dry_run_preview: dict[str, Any] | None = None
    if cloud == "aws":
        from controls.aws import build_control_plan as plan_aws_controls

        plan = plan_aws_controls(summary)
    elif cloud == "gcp":
        from controls.gcp import build_control_plan as plan_gcp_controls

        plan = plan_gcp_controls(summary)
    elif cloud == "azure":
        from controls.azure import build_control_plan as plan_azure_controls

        plan = plan_azure_controls(summary)
        dry_run_preview = _azure_quarantine_preview(w, summary)
    else:
        plan = {}
    if plan:
        plan_items = [i for i in plan.get("workload_items", []) if i.get("workload_id") == workload_id]
        needs = list(plan.get("needs_configuration", []))

    dry_run_step: dict[str, Any] = {
        "step": "dry_run",
        "status": "available" if quarantine_path and not demo else "not_available",
        "endpoint": quarantine_path,
        "method": "POST",
        "default": "dry_run=true",
        "note": "Returns the exact steps and a fingerprint; changes nothing." if quarantine_path else "The connector has no write path for this cloud (advisory only).",
    }
    if dry_run_preview is not None:
        dry_run_step["preview"] = dry_run_preview

    failing = [f for f in w.findings if not f.passed]
    steps = [
        {"step": "advice", "status": "ready", "advisory_only": True, "requires_human_review": True,
         "rule_id": adv.rule_id or (finding.rule_id if finding else ""), "rationale": adv.rationale, "cli": cli, "policy": policy,
         "verification": adv.verification_step, "failing_rules": [f.rule_id for f in failing][:10]},
        {"step": "plan", "status": "ready" if plan_items else ("not_applicable" if not plan else "no_items"),
         "items": plan_items, "needs_configuration": needs, "endpoint": plan_path},
        dry_run_step,
        {"step": "confirm", "status": "available" if execution_enabled and not demo else "disabled",
         "requires": [e for e in (flag_env + "=true" if flag_env else "", token_env + " set" if token_env else "", "dry-run fingerprint as confirm_token", "a dedicated write identity") if e],
         "note": "Execution is opt-in and off unless the server enables it." if quarantine_path else "No execution path for this cloud."},
        {"step": "verify", "status": "manual",
         "note": "Re-scan, confirm the failing rule(s) are gone, then POST /api/workflow/{id}/transition to VERIFIED with an evidence note."},
    ]
    return {"workload_id": workload_id, "name": w.name, "cloud": cloud, "execution_enabled": execution_enabled and not demo,
            "execution_path": "opt_in_quarantine" if quarantine_path else "none", "steps": steps}
