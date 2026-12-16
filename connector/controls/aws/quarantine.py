"""
Quarantine plans and the gated executor.

SEPARATION OF DUTIES: discovery uses the read-only `AISPMReader` role. Execution uses a DIFFERENT write role
(`AWS_CONTROL_ROLE_ARN`, assumed with the same required ExternalId). Discovery code never imports this module.

An action runs only when ALL hold:
  1. `AWS_CONTROL_ENABLED=true` (config gate),
  2. `AWS_CONTROL_ROLE_ARN` is set (no write role -> refuse; the read-only role is never used to write),
  3. the request carries `confirm_token` equal to the plan fingerprint returned by a previous dry run (so the caller
     confirms exactly the steps they were shown),
  4. `dry_run=False` (default is dry run),
  5. destructive steps additionally need `allow_destructive=True`.
Quarantine is reversible by default (tag, deny-all inline policy, concurrency 0, stop job). `DeleteEndpoint` is the only
destructive step and is only emitted when `allow_destructive` is requested.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import json
import logging
import os
import re
from typing import Any

log = logging.getLogger("aispm.control")

DENY_ALL = {"Version": "2012-10-17", "Statement": [{"Sid": "AISPMQuarantine", "Effect": "Deny", "Action": "*", "Resource": "*"}]}
TAG_KEY = "aispm:quarantine"
_ARN = re.compile(r"^arn:aws:[a-z0-9-]+:[a-z0-9-]*:\d{12}:.+")
_SUPPORTED = {"lambda_function", "sagemaker_training_job", "sagemaker_notebook", "sagemaker_endpoint", "iam_role", "agentcore_runtime"}


class ControlRefused(Exception):
    """Raised when a gate is not satisfied."""


def control_enabled() -> bool:
    return os.getenv("AWS_CONTROL_ENABLED", "").strip().lower() in {"1", "true", "yes"}


def plan_quarantine(*, kind: str, name: str, region: str, account_id: str, role_name: str = "", allow_destructive: bool = False,
                    isolation_sg_id: str = "") -> dict[str, Any]:
    """Describe (never execute) the steps for quarantining one resource."""
    if kind not in _SUPPORTED:
        raise ValueError(f"Unsupported kind '{kind}'. Supported: {sorted(_SUPPORTED)}")
    if not re.match(r"^[A-Za-z0-9._:/-]{1,256}$", name):
        raise ValueError("Invalid resource name.")
    steps: list[dict[str, Any]] = []
    if role_name:
        if not re.match(r"^[A-Za-z0-9+=,.@_-]{1,64}$", role_name):
            raise ValueError("Invalid role name.")
        steps.append({"op": "iam.put_role_policy", "reversible": True, "params": {"RoleName": role_name, "PolicyName": "AISPMQuarantine", "PolicyDocument": DENY_ALL},
                      "note": "Deny-all inline policy; remove it to restore. (Used instead of detaching policies so nothing is lost.)"})
        steps.append({"op": "iam.tag_role", "reversible": True, "params": {"RoleName": role_name, "Tags": [{"Key": TAG_KEY, "Value": "true"}]}})
    if kind == "lambda_function":
        steps.append({"op": "lambda.put_function_concurrency", "reversible": True, "params": {"FunctionName": name, "ReservedConcurrentExecutions": 0}, "note": "Stops all invocations."})
        if isolation_sg_id:
            if not re.match(r"^sg-[0-9a-f]{8,17}$", isolation_sg_id):
                raise ValueError("Invalid isolation security group id.")
            steps.append({"op": "lambda.swap_security_groups", "reversible": True, "params": {"FunctionName": name, "SecurityGroupIds": [isolation_sg_id]},
                          "note": "Only applied when the function is already VPC-attached; original groups are recorded in the result."})
        steps.append({"op": "lambda.tag_resource", "reversible": True, "params": {"Resource": f"arn:aws:lambda:{region}:{account_id}:function:{name}", "Tags": {TAG_KEY: "true"}}})
    elif kind == "sagemaker_training_job":
        steps.append({"op": "sagemaker.stop_training_job", "reversible": False, "params": {"TrainingJobName": name}, "note": "A stopped job cannot be resumed."})
        steps.append({"op": "sagemaker.add_tags", "reversible": True, "params": {"ResourceArn": f"arn:aws:sagemaker:{region}:{account_id}:training-job/{name}", "Tags": [{"Key": TAG_KEY, "Value": "true"}]}})
    elif kind == "sagemaker_notebook":
        steps.append({"op": "sagemaker.stop_notebook_instance", "reversible": True, "params": {"NotebookInstanceName": name}})
        steps.append({"op": "sagemaker.add_tags", "reversible": True, "params": {"ResourceArn": f"arn:aws:sagemaker:{region}:{account_id}:notebook-instance/{name}", "Tags": [{"Key": TAG_KEY, "Value": "true"}]}})
    elif kind == "sagemaker_endpoint":
        steps.append({"op": "sagemaker.add_tags", "reversible": True, "params": {"ResourceArn": f"arn:aws:sagemaker:{region}:{account_id}:endpoint/{name}", "Tags": [{"Key": TAG_KEY, "Value": "true"}]}})
        if allow_destructive:
            steps.append({"op": "sagemaker.delete_endpoint", "reversible": False, "destructive": True, "params": {"EndpointName": name},
                          "note": "DESTRUCTIVE: endpoint is removed (its config and model are kept, so it can be recreated)."})
    # iam_role / agentcore_runtime: role steps above plus tag only (no runtime stop API is assumed).
    return {"kind": kind, "name": name, "region": region, "account_id": account_id, "steps": steps, "fingerprint": fingerprint(steps)}


def fingerprint(steps: list[dict[str, Any]]) -> str:
    return hashlib.sha256(json.dumps(steps, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _write_session(cfg: Any) -> Any:
    from collectors.aws.auth import AWSSessionManager

    role = os.getenv("AWS_CONTROL_ROLE_ARN", "").strip()
    if not role:
        raise ControlRefused("AWS_CONTROL_ROLE_ARN is not set. Execution needs a dedicated write role; the read-only discovery role is never used to write.")
    if not cfg.external_id:
        raise ControlRefused("AWS_EXTERNAL_ID is required to assume the control role.")
    return AWSSessionManager(dataclasses.replace(cfg, role_arn=role, role_session_name="aispm-control"))


def _run_step(sm: Any, region: str, step: dict[str, Any]) -> dict[str, Any]:
    svc, method = step["op"].split(".", 1)
    p = step["params"]
    if method == "swap_security_groups":
        c = sm.get_client("lambda", region)
        cur = c.get_function_configuration(FunctionName=p["FunctionName"]).get("VpcConfig") or {}
        if not cur.get("SubnetIds"):
            return {"status": "skipped", "detail": "function is not VPC-attached"}
        c.update_function_configuration(FunctionName=p["FunctionName"], VpcConfig={"SubnetIds": cur["SubnetIds"], "SecurityGroupIds": p["SecurityGroupIds"]})
        return {"status": "done", "previous_security_groups": cur.get("SecurityGroupIds", [])}
    client = sm.get_client({"iam": "iam", "lambda": "lambda", "sagemaker": "sagemaker"}[svc], "us-east-1" if svc == "iam" else region)
    args = dict(p)
    if method == "put_role_policy":
        args["PolicyDocument"] = json.dumps(args["PolicyDocument"])
    getattr(client, method)(**args)
    return {"status": "done"}


def execute_quarantine(cfg: Any, plan: dict[str, Any], *, confirm_token: str, dry_run: bool = True, allow_destructive: bool = False,
                       session_manager: Any = None) -> dict[str, Any]:
    """Run (or preview) a plan from `plan_quarantine`. Raises ControlRefused if a gate fails."""
    if not control_enabled():
        raise ControlRefused("Control execution is disabled (set AWS_CONTROL_ENABLED=true).")
    if fingerprint(plan["steps"]) != plan.get("fingerprint"):
        raise ControlRefused("Plan was modified after it was generated.")
    if dry_run:
        return {"dry_run": True, "fingerprint": plan["fingerprint"], "steps": [{"op": s["op"], "reversible": s["reversible"], "status": "would_run"} for s in plan["steps"]],
                "next": "Re-submit with dry_run=false and confirm_token equal to this fingerprint."}
    if not hmac.compare_digest(str(confirm_token), plan["fingerprint"]):
        raise ControlRefused("confirm_token does not match the plan fingerprint from the dry run.")
    if any(s.get("destructive") for s in plan["steps"]) and not allow_destructive:
        raise ControlRefused("Plan contains destructive steps; allow_destructive=true is required.")
    sm = session_manager or _write_session(cfg)
    results: list[dict[str, Any]] = []
    for s in plan["steps"]:
        try:
            out = _run_step(sm, plan["region"], s)
        except Exception as exc:  # noqa: BLE001  one failed step is reported, later steps still run
            out = {"status": "failed", "error": type(exc).__name__}
        results.append({"op": s["op"], **out})
        log.warning("aws-control %s %s %s -> %s", plan["kind"], plan["name"], s["op"], out.get("status"))  # audit trail (no params logged)
    return {"dry_run": False, "fingerprint": plan["fingerprint"], "steps": results}
