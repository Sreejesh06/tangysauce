"""AI-SPM GCP quarantine responder (opt-in, WRITE identity). Pub/Sub-triggered Cloud Function (gen2).

DRY RUN by default: it logs what it would do. Set DRY_RUN=false only after reviewing the logs.
Message (JSON): {"kind": "cloud_run_service"|"cloud_function"|"vertex_endpoint", "project": "...", "location": "...", "name": "..."}
Safety: the project must be in ALLOWED_PROJECTS; a resource labelled aispm-protected=true is never touched; labels are merged,
never replaced; nothing is deleted. UNVERIFIED: INGRESS_TRAFFIC_INTERNAL_ONLY / ingressSettings values against a live project.
"""
import base64
import json
import os
import re

import functions_framework
import google.auth
from google.auth.transport.requests import AuthorizedSession

DRY = os.environ.get("DRY_RUN", "true").lower() != "false"
ALLOWED = {p.strip() for p in os.environ.get("ALLOWED_PROJECTS", "").split(",") if p.strip()}
LABEL = "aispm-quarantine"
PROTECTED = "aispm-protected"
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$")
LOC = re.compile(r"^[a-z]+(-[a-z]+)?[0-9]?(-[a-z0-9]+)?$")
PROJ = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")


def _target(kind, project, location, name):
    if kind == "cloud_run_service":
        return f"https://run.googleapis.com/v2/projects/{project}/locations/{location}/services/{name}", "labels,ingress", {"ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY"}
    if kind == "cloud_function":
        return (f"https://cloudfunctions.googleapis.com/v2/projects/{project}/locations/{location}/functions/{name}", "labels,serviceConfig.ingressSettings",
                {"serviceConfig": {"ingressSettings": "ALLOW_INTERNAL_ONLY"}})
    if kind == "vertex_endpoint":
        return f"https://{location}-aiplatform.googleapis.com/v1/projects/{project}/locations/{location}/endpoints/{name}", "labels", {}
    raise ValueError("unsupported kind")


@functions_framework.cloud_event
def handler(cloud_event):
    raw = base64.b64decode(cloud_event.data["message"]["data"]).decode()
    req = json.loads(raw)
    kind, project, location, name = (str(req.get(k, "")) for k in ("kind", "project", "location", "name"))
    if not (PROJ.match(project) and LOC.match(location) and NAME.match(name)):
        print(json.dumps({"status": "rejected", "reason": "invalid_fields"}))
        return
    if project not in ALLOWED:
        print(json.dumps({"status": "rejected", "reason": "project_not_allowed", "project": project}))
        return
    url, mask, extra = _target(kind, project, location, name)
    if DRY:
        print(json.dumps({"status": "dry_run", "kind": kind, "name": name, "would_patch": mask}))
        return
    creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
    s = AuthorizedSession(creds)
    cur = s.get(url, timeout=15)
    cur.raise_for_status()
    labels = dict(cur.json().get("labels") or {})
    if labels.get(PROTECTED, "").lower() == "true":
        print(json.dumps({"status": "refused", "reason": "protected", "name": name}))
        return
    labels[LABEL] = "true"
    r = s.patch(url, params={"updateMask": mask}, json={"labels": labels, **extra}, timeout=30)
    r.raise_for_status()
    print(json.dumps({"status": "executed", "kind": kind, "name": name}))
