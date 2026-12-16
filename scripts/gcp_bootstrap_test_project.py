"""
Bootstrap (or tear down) a ZERO-COST AI-SPM verification set in YOUR OWN GCP project.

    python scripts/gcp_bootstrap_test_project.py --project <id>            # create
    python scripts/gcp_bootstrap_test_project.py --project <id> --teardown # remove everything it created

Uses Application Default Credentials (your `gcloud auth application-default login`); no keys are created or stored. Every resource is
named `aispm-*` / labelled `project=aispm-test`, creation is idempotent (409 = already there), and nothing here changes the behaviour of
existing workloads:
  - APIs enabled (free): cloudbilling, modelarmor, networksecurity, networkservices
  - Pub/Sub topic `aispm-events`; Cloud Asset feed `aispm-ai-feed`; Logging sink `aispm-ai-audit` (AI audit logs -> the topic)
  - Cloud DNS response policy `aispm-block-ai` with sinkhole rules, attached to NO network (so it affects no traffic)
  - Network firewall policy `aispm-egress` with an FQDN deny rule, associated with NO network
  - Model Armor template `aispm-baseline` (prompt/response logging OFF)
NOT created (they bill): Cloud NAT, NGFW endpoints, Secure Web Proxy, deployed Vertex endpoints, Discovery Engine apps, VMs, GPUs.
Request bodies are built by `controls.gcp.generators`, so this also exercises those generators against the real API.
"""
from __future__ import annotations

import argparse
import sys
import time
import warnings
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "connector"))

from collectors.gcp.auth import (  # noqa: E402
    CLOUD_PLATFORM_SCOPE, GcpRestError, gcp_get_json, gcp_post_json, get_gcp_access_token, set_default_quota_project,
)
from controls.gcp import generators as g  # noqa: E402

LABELS = {"project": "aispm-test"}
TOPIC, FEED, SINK, DNS_POLICY, FW_POLICY, ARMOR = "aispm-events", "aispm-ai-feed", "aispm-ai-audit", "aispm-block-ai", "aispm-egress", "aispm-baseline"
APIS = ["cloudbilling.googleapis.com", "modelarmor.googleapis.com", "networksecurity.googleapis.com", "networkservices.googleapis.com"]
BLOCKED = ["api.openai.com", "api.anthropic.com", "*.openai.com"]
ASSET_TYPES = ["run.googleapis.com/Service", "cloudfunctions.googleapis.com/Function", "aiplatform.googleapis.com/Endpoint"]


def _delete(url: str, token: str) -> None:
    import httpx

    r = httpx.delete(url, headers={"Authorization": f"Bearer {token}", "x-goog-user-project": PROJECT}, timeout=30)
    if r.status_code not in (200, 204, 404):
        raise GcpRestError(f"DELETE {url.split('?')[0]} -> HTTP {r.status_code}: {r.text[:160]}", status_code=r.status_code)


def _put(url: str, token: str, body: dict[str, Any]) -> dict[str, Any]:
    import httpx

    r = httpx.put(url, json=body, headers={"Authorization": f"Bearer {token}", "x-goog-user-project": PROJECT}, timeout=30)
    if r.status_code >= 400:
        raise GcpRestError(f"PUT {url.split('?')[0]} -> HTTP {r.status_code}: {r.text[:200]}", status_code=r.status_code)
    return r.json() if r.content else {}


def step(name: str, fn: Any) -> Any:
    try:
        out = fn()
        print(f"  ok   {name}")
        return out
    except GcpRestError as exc:
        if exc.status_code == 409:
            print(f"  have {name} (already exists)")
            return None
        print(f"  FAIL {name}: {exc}")
        return None


def create(token: str, project: str, number: str) -> None:
    print("APIs")
    op = step("enable APIs", lambda: gcp_post_json(f"https://serviceusage.googleapis.com/v1/projects/{project}/services:batchEnable", token, body={"serviceIds": APIS}))
    for _ in range(30):
        if not op or op.get("done", True) or not op.get("name"):
            break
        time.sleep(3)
        op = gcp_get_json(f"https://serviceusage.googleapis.com/v1/{op['name']}", token)
    print("Pub/Sub + event feeds")
    topic = f"projects/{project}/topics/{TOPIC}"
    step("topic", lambda: _put(f"https://pubsub.googleapis.com/v1/{topic}", token, {"labels": LABELS}))
    sink = step("log sink", lambda: gcp_post_json(
        f"https://logging.googleapis.com/v2/projects/{project}/sinks", token, params={"uniqueWriterIdentity": "true"},
        body={"name": SINK, "destination": f"pubsub.googleapis.com/{topic}", "description": "AI-SPM verification: AI audit logs",
              "filter": '(logName:"cloudaudit.googleapis.com%2Factivity" OR logName:"cloudaudit.googleapis.com%2Fdata_access") AND '
                        'protoPayload.serviceName=("aiplatform.googleapis.com" OR "discoveryengine.googleapis.com" OR "run.googleapis.com")'}))
    writer = (sink or gcp_get_json(f"https://logging.googleapis.com/v2/projects/{project}/sinks/{SINK}", token)).get("writerIdentity", "")
    members = [m for m in (writer, f"serviceAccount:service-{number}@gcp-sa-cloudasset.iam.gserviceaccount.com") if m]

    def grant() -> None:
        pol = gcp_get_json(f"https://pubsub.googleapis.com/v1/{topic}:getIamPolicy", token)
        have = {m for b in pol.get("bindings", []) if b["role"] == "roles/pubsub.publisher" for m in b["members"]}
        add = [m for m in members if m not in have]
        if add:
            pol.setdefault("bindings", []).append({"role": "roles/pubsub.publisher", "members": add})
            gcp_post_json(f"https://pubsub.googleapis.com/v1/{topic}:setIamPolicy", token, body={"policy": pol})
    step("topic publisher grants (sink writer + Cloud Asset agent)", grant)
    step("asset feed", lambda: gcp_post_json(f"https://cloudasset.googleapis.com/v1/projects/{project}/feeds", token, body={
        "feedId": FEED, "feed": {"assetTypes": ASSET_TYPES, "contentType": "RESOURCE", "feedOutputConfig": {"pubsubDestination": {"topic": topic}}}}))
    print("Egress controls (attached to nothing)")
    step("DNS response policy", lambda: gcp_post_json(f"https://dns.googleapis.com/dns/v1/projects/{project}/responsePolicies", token, body={
        "responsePolicyName": DNS_POLICY, "description": "AI-SPM verification: sinkhole external AI domains (no networks attached)"}))
    for rule in g.dns_response_policy_rules(BLOCKED):
        step(f"DNS rule {rule['dnsName']}", lambda r=rule: gcp_post_json(f"https://dns.googleapis.com/dns/v1/projects/{project}/responsePolicies/{DNS_POLICY}/rules", token, body=r))
    step("network firewall policy", lambda: gcp_post_json(f"https://compute.googleapis.com/compute/v1/projects/{project}/global/firewallPolicies", token,
                                                         body={"name": FW_POLICY, "description": "AI-SPM verification (no network association)"}))
    for rule in g.ngfw_fqdn_rules(["api.openai.com", "api.anthropic.com"]):
        step("firewall FQDN rule", lambda r=rule: gcp_post_json(f"https://compute.googleapis.com/compute/v1/projects/{project}/global/firewallPolicies/{FW_POLICY}/addRule", token, body=r))
    print("Model Armor")
    t = g.model_armor_template(ARMOR)
    step("template", lambda: gcp_post_json(f"https://modelarmor.us-central1.rep.googleapis.com/v1/projects/{project}/locations/us-central1/templates", token,
                                          params={"templateId": t["templateId"]}, body=t["template"]))


def teardown(token: str, project: str) -> None:
    print("Teardown")
    for name, url in [
        ("asset feed", f"https://cloudasset.googleapis.com/v1/projects/{project}/feeds/{FEED}"),
        ("log sink", f"https://logging.googleapis.com/v2/projects/{project}/sinks/{SINK}"),
        ("topic", f"https://pubsub.googleapis.com/v1/projects/{project}/topics/{TOPIC}"),
        ("firewall policy", f"https://compute.googleapis.com/compute/v1/projects/{project}/global/firewallPolicies/{FW_POLICY}"),
        ("Model Armor template", f"https://modelarmor.us-central1.rep.googleapis.com/v1/projects/{project}/locations/us-central1/templates/{ARMOR}"),
    ]:
        step(f"delete {name}", lambda u=url: _delete(u, token))
    try:
        rules = gcp_get_json(f"https://dns.googleapis.com/dns/v1/projects/{project}/responsePolicies/{DNS_POLICY}/rules", token).get("responsePolicyRules", [])
        for r in rules:
            step(f"delete DNS rule {r['ruleName']}", lambda n=r["ruleName"]: _delete(f"https://dns.googleapis.com/dns/v1/projects/{project}/responsePolicies/{DNS_POLICY}/rules/{n}", token))
    except GcpRestError:
        pass
    step("delete DNS response policy", lambda: _delete(f"https://dns.googleapis.com/dns/v1/projects/{project}/responsePolicies/{DNS_POLICY}", token))
    print("(APIs are left enabled: enabling is free and other things may depend on them.)")


def main() -> int:
    global PROJECT
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--project", required=True)
    ap.add_argument("--teardown", action="store_true")
    args = ap.parse_args()
    PROJECT = args.project
    from google.auth import default as adc_default

    warnings.simplefilter("ignore")
    creds, _ = adc_default(scopes=[CLOUD_PLATFORM_SCOPE])
    token = get_gcp_access_token(creds)
    set_default_quota_project(PROJECT)
    number = gcp_get_json(f"https://cloudresourcemanager.googleapis.com/v1/projects/{PROJECT}", token)["projectNumber"]
    (teardown if args.teardown else (lambda t, p: create(t, p, number)))(token, PROJECT)
    return 0


PROJECT = ""
if __name__ == "__main__":
    raise SystemExit(main())
