"""
GCP quarantine plans and the gated executor.

SEPARATION OF DUTIES: discovery uses the read-only reader identity. Execution uses a DIFFERENT write service account
(`GCP_CONTROL_SA`) impersonated from Application Default Credentials; no key is ever stored. Discovery code never imports this module.
An action runs only when ALL hold:
  1. `GCP_CONTROL_ENABLED=true` (config gate),
  2. `GCP_CONTROL_SA` is set and is NOT the reader identity,
  3. `confirm_token` equals the plan fingerprint from a previous dry run (the caller confirms exactly the calls they saw),
  4. `dry_run=False` (default is dry run),
  5. destructive steps additionally need `allow_destructive=True`,
  6. the target does not carry the label `aispm-protected=true` (checked live before any change).
Every step is a fully-specified REST call, so the fingerprint covers the exact URLs and bodies. The executor refuses any URL that is
not https on a googleapis.com host. Quarantine is reversible by default (label, ingress lock, disable SA, revoke AI roles with the
removed roles recorded); `undeployModel` is the only destructive step.

UNVERIFIED against a live project: Functions v2 `ingressSettings`, `undeployModel` body, and the IAM
read-modify-write flow. Run a dry run, then a real run against a throwaway resource first.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
from typing import Any
from urllib.parse import urlparse

from controls.gcp.generators import LABEL_KEY, PROTECTED_LABEL

log = logging.getLogger("aispm.control.gcp")

_PROJECT = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_LOC = re.compile(r"^[a-z]+(-[a-z]+)?[0-9]?(-[a-z0-9]+)?$")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$")
_SA = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]@[a-z][a-z0-9-]{4,28}[a-z0-9]\.iam\.gserviceaccount\.com$")
_SUPPORTED = {"cloud_run_service", "cloud_function", "vertex_endpoint", "service_account"}
AI_ROLE_PREFIXES = ("roles/aiplatform.", "roles/discoveryengine.", "roles/ml.", "roles/generativelanguage.")


class ControlRefused(Exception):
    """Raised when a gate is not satisfied."""


def control_enabled() -> bool:
    return os.getenv("GCP_CONTROL_ENABLED", "").strip().lower() in {"1", "true", "yes"}


def fingerprint(steps: list[dict[str, Any]]) -> str:
    return hashlib.sha256(json.dumps(steps, sort_keys=True, default=str).encode()).hexdigest()[:16]


def plan_quarantine(*, kind: str, project: str, name: str, location: str = "", allow_destructive: bool = False, deployed_model_id: str = "") -> dict[str, Any]:
    """Describe (never execute) the steps for quarantining one resource."""
    if kind not in _SUPPORTED:
        raise ValueError(f"Unsupported kind '{kind}'. Supported: {sorted(_SUPPORTED)}")
    if not _PROJECT.match(project):
        raise ValueError("Invalid project id.")
    steps: list[dict[str, Any]] = []
    label_body = {"labels": {LABEL_KEY: "true"}}
    if kind == "service_account":
        if not _SA.match(name):
            raise ValueError("Invalid service account email.")
        steps.append({"op": "iam.revoke_ai_roles", "reversible": True, "method": "POST", "project": project, "member": f"serviceAccount:{name}",
                      "note": "Removes AI roles (aiplatform/discoveryengine/ml/generativelanguage) from the project policy; removed roles are recorded for restore."})
        steps.append({"op": "iam.disable_service_account", "reversible": True, "method": "POST", "url": f"https://iam.googleapis.com/v1/projects/{project}/serviceAccounts/{name}:disable", "body": {},
                      "note": "Re-enable with :enable."})
        return {"kind": kind, "name": name, "project": project, "location": "", "steps": steps, "fingerprint": fingerprint(steps)}
    if not _LOC.match(location) or not _NAME.match(name):
        raise ValueError("Invalid location or resource name.")
    if kind == "cloud_run_service":
        url = f"https://run.googleapis.com/v2/projects/{project}/locations/{location}/services/{name}"
        steps.append({"op": "run.patch_service", "reversible": True, "method": "PATCH", "url": url, "merge_labels": True, "params": {"updateMask": "labels,ingress"},
                      "body": {**label_body, "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY"}, "note": "Labels the service and restricts inbound traffic to internal only. Previous labels/ingress recorded."})
    elif kind == "cloud_function":
        url = f"https://cloudfunctions.googleapis.com/v2/projects/{project}/locations/{location}/functions/{name}"
        steps.append({"op": "functions.patch_function", "reversible": True, "method": "PATCH", "url": url, "merge_labels": True,
                      "params": {"updateMask": "labels,serviceConfig.ingressSettings"}, "body": {**label_body, "serviceConfig": {"ingressSettings": "ALLOW_INTERNAL_ONLY"}},
                      "note": "Labels the function and restricts ingress to internal callers."})
    else:  # vertex_endpoint
        url = f"https://{location}-aiplatform.googleapis.com/v1/projects/{project}/locations/{location}/endpoints/{name}"
        steps.append({"op": "vertex.label_endpoint", "reversible": True, "method": "PATCH", "url": url, "merge_labels": True, "params": {"updateMask": "labels"}, "body": label_body})
        if allow_destructive:
            if not _NAME.match(deployed_model_id):
                raise ValueError("deployed_model_id is required for the destructive undeploy step.")
            steps.append({"op": "vertex.undeploy_model", "reversible": False, "destructive": True, "method": "POST", "url": f"{url}:undeployModel",
                          "body": {"deployedModelId": deployed_model_id}, "note": "DESTRUCTIVE: stops serving this deployed model (the model resource is kept and can be redeployed)."})
    return {"kind": kind, "name": name, "project": project, "location": location, "steps": steps, "fingerprint": fingerprint(steps)}


def _safe_url(url: str) -> str:
    p = urlparse(url)
    if p.scheme != "https" or not (p.hostname or "").endswith(".googleapis.com"):
        raise ControlRefused("Refusing to call a non-Google-API URL.")
    return url


def _write_token(cfg: Any) -> str:
    """Short-lived token for the dedicated write service account, impersonated from ADC (no key material)."""
    from google.auth import default as adc_default
    from google.auth import impersonated_credentials

    from collectors.gcp.auth import CLOUD_PLATFORM_SCOPE, get_gcp_access_token

    sa = os.getenv("GCP_CONTROL_SA", "").strip()
    if not sa:
        raise ControlRefused("GCP_CONTROL_SA is not set. Execution needs a dedicated write service account; the read-only identity is never used to write.")
    if sa.lower() == str(getattr(cfg, "reader_sa", "") or "").lower():
        raise ControlRefused("GCP_CONTROL_SA must differ from the read-only reader service account.")
    src, _ = adc_default(scopes=[CLOUD_PLATFORM_SCOPE])
    creds = impersonated_credentials.Credentials(source_credentials=src, target_principal=sa, target_scopes=[CLOUD_PLATFORM_SCOPE])
    return get_gcp_access_token(creds)


def _run_step(token: str, step: dict[str, Any], *, http: Any = None) -> dict[str, Any]:
    from collectors.gcp import auth as a

    get, post, patch = (http.get, http.post, http.patch) if http else (a.gcp_get_json, a.gcp_post_json, a.gcp_patch_json)
    op = step["op"]
    if op == "iam.revoke_ai_roles":
        base = f"https://cloudresourcemanager.googleapis.com/v1/projects/{step['project']}"
        policy = post(f"{base}:getIamPolicy", token, body={"options": {"requestedPolicyVersion": 3}})
        removed: list[str] = []
        for b in policy.get("bindings") or []:
            if str(b.get("role", "")).startswith(AI_ROLE_PREFIXES) and step["member"] in (b.get("members") or []):
                b["members"] = [m for m in b["members"] if m != step["member"]]
                removed.append(b["role"])
        if not removed:
            return {"status": "skipped", "detail": "member holds no AI roles"}
        policy["bindings"] = [b for b in policy["bindings"] if b.get("members")]
        post(f"{base}:setIamPolicy", token, body={"policy": policy})  # etag in the policy makes this a safe read-modify-write
        return {"status": "done", "removed_roles": removed}
    url = _safe_url(step["url"])
    if step.get("merge_labels"):
        cur = get(url, token)
        labels = dict(cur.get("labels") or {})
        if str(labels.get(PROTECTED_LABEL, "")).lower() == "true":
            raise ControlRefused(f"Target carries {PROTECTED_LABEL}=true; refusing to quarantine it.")
        body = {**step["body"], "labels": {**labels, **step["body"]["labels"]}}
        patch(url, token, body=body, params=step.get("params"))
        return {"status": "done", "previous_labels": sorted(labels), "previous_ingress": cur.get("ingress") or (cur.get("serviceConfig") or {}).get("ingressSettings")}
    (patch if step["method"] == "PATCH" else post)(url, token, body=step.get("body"), params=step.get("params"))
    return {"status": "done"}


def execute_quarantine(cfg: Any, plan: dict[str, Any], *, confirm_token: str, dry_run: bool = True, allow_destructive: bool = False,
                       token_provider: Any = None, http: Any = None) -> dict[str, Any]:
    """Run (or preview) a plan from `plan_quarantine`. Raises ControlRefused if a gate fails."""
    if not control_enabled():
        raise ControlRefused("Control execution is disabled (set GCP_CONTROL_ENABLED=true).")
    if fingerprint(plan["steps"]) != plan.get("fingerprint"):
        raise ControlRefused("Plan was modified after it was generated.")
    if dry_run:
        return {"dry_run": True, "fingerprint": plan["fingerprint"], "steps": [{"op": s["op"], "reversible": s["reversible"], "status": "would_run"} for s in plan["steps"]],
                "next": "Re-submit with dry_run=false and confirm_token equal to this fingerprint."}
    if not hmac.compare_digest(str(confirm_token), plan["fingerprint"]):
        raise ControlRefused("confirm_token does not match the plan fingerprint from the dry run.")
    if any(s.get("destructive") for s in plan["steps"]) and not allow_destructive:
        raise ControlRefused("Plan contains destructive steps; allow_destructive=true is required.")
    token = (token_provider or _write_token)(cfg)
    results: list[dict[str, Any]] = []
    for s in plan["steps"]:
        try:
            out = _run_step(token, s, http=http)
        except ControlRefused as exc:
            out = {"status": "refused", "error": str(exc)}
        except Exception as exc:  # noqa: BLE001  one failed step is reported, later steps still run
            out = {"status": "failed", "error": type(exc).__name__}
        results.append({"op": s["op"], **out})
        log.warning("gcp-control %s %s %s -> %s", plan["kind"], plan["name"], s["op"], out.get("status"))  # audit trail (no bodies logged)
        if out.get("status") == "refused":
            break  # a protected target stops the whole plan
    return {"dry_run": False, "fingerprint": plan["fingerprint"], "steps": results}
