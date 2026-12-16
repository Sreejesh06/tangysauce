"""
Remediation & control workflow for one workload (`GET /api/workflow/{id}/remediation`).

Composes what already exists into five steps a reviewer can follow, for any cloud:
    1 advice   - deterministic advisory fix for the top failing rule (offline: never calls an external LLM from this endpoint)
    2 plan     - generated control documents for this workload (AWS / GCP control plan items; Azure has none)
    3 dry_run  - the quarantine dry-run endpoint, if that cloud has one
    4 confirm  - gated execution; only "available" when the server has control enabled AND a token is configured
    5 verify   - re-scan, then move the workload to VERIFIED with an evidence note

Nothing here executes anything. `execution_enabled` tells the UI whether step 4 can ever run on this server; Azure always reports
"no execution path" because the connector has no Azure write path by design.
"""

from __future__ import annotations

import os
from typing import Any

from analyzer.remediation_copilot import _build_structured_fallback, _select_finding, synthesize_assisted_remediation
from models import AssistedRemediationRequest, PostureSummary

_FLAGS = {"aws": ("AWS_CONTROL_ENABLED", "AWS_CONTROL_TOKEN", "/api/aws/controls/quarantine", "/api/aws/controls/plan"),
          "gcp": ("GCP_CONTROL_ENABLED", "GCP_CONTROL_TOKEN", "/api/gcp/controls/quarantine", "/api/gcp/controls/plan")}


def _truthy(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in {"1", "true", "yes", "on"}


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
    cli = {"azure": adv.azure_cli, "aws": adv.aws_cli, "gcp": adv.gcp_cli}.get(cloud, "")
    policy = {"aws": adv.aws_policy, "gcp": adv.gcp_policy}.get(cloud, adv.bicep_patch)

    flag_env, token_env, quarantine_path, plan_path = _FLAGS.get(cloud, ("", "", "", ""))
    execution_enabled = bool(flag_env) and _truthy(flag_env) and bool(os.getenv(token_env, ""))
    plan_items: list[dict[str, Any]] = []
    needs: list[str] = []
    if cloud == "aws":
        from controls.aws import build_control_plan
        plan = build_control_plan(summary)
    elif cloud == "gcp":
        from controls.gcp import build_control_plan  # type: ignore[no-redef]
        plan = build_control_plan(summary)
    else:
        plan = {}
    if plan:
        plan_items = [i for i in plan.get("workload_items", []) if i.get("workload_id") == workload_id]
        needs = list(plan.get("needs_configuration", []))

    failing = [f for f in w.findings if not f.passed]
    steps = [
        {"step": "advice", "status": "ready", "advisory_only": True, "requires_human_review": True,
         "rule_id": adv.rule_id or (finding.rule_id if finding else ""), "rationale": adv.rationale, "cli": cli, "policy": policy,
         "verification": adv.verification_step, "failing_rules": [f.rule_id for f in failing][:10]},
        {"step": "plan", "status": "ready" if plan_items else ("not_applicable" if not plan else "no_items"),
         "items": plan_items, "needs_configuration": needs, "endpoint": plan_path},
        {"step": "dry_run", "status": "available" if quarantine_path and not demo else "not_available",
         "endpoint": quarantine_path, "method": "POST", "default": "dry_run=true",
         "note": "Returns the exact steps and a fingerprint; changes nothing." if quarantine_path else "The connector has no write path for this cloud (advisory only)."},
        {"step": "confirm", "status": "available" if execution_enabled and not demo else "disabled",
         "requires": [e for e in (flag_env + "=true" if flag_env else "", token_env + " set" if token_env else "", "dry-run fingerprint as confirm_token", "a dedicated write identity") if e],
         "note": "Execution is opt-in and off unless the server enables it." if quarantine_path else "No execution path for this cloud."},
        {"step": "verify", "status": "manual",
         "note": "Re-scan, confirm the failing rule(s) are gone, then POST /api/workflow/{id}/transition to VERIFIED with an evidence note."},
    ]
    return {"workload_id": workload_id, "name": w.name, "cloud": cloud, "execution_enabled": execution_enabled and not demo,
            "execution_path": "opt_in_quarantine" if quarantine_path else "none", "steps": steps}
