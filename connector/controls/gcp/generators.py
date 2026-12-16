"""
Pure GCP control generators. NO GCP calls, NO side effects: every function returns a request body / policy document for a
human (or the gated executor) to review. Inputs are validated so a hostile value (a service name with a wildcard, a member
`allUsers`, a domain with a path) cannot widen a generated control.

Everything here is UNVERIFIED against a live project: field names and CEL expressions are written from documentation.
Review each with a dry run first (VPC-SC perimeters are emitted as DRY-RUN specs; Org Policy supports `dryRunSpec`).
"""

from __future__ import annotations

import re
from typing import Any

_PROJECT = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_NUMBER = re.compile(r"^\d{6,16}$")
_LOCATION = re.compile(r"^(in:[a-z0-9-]+-locations|[a-z]+(-[a-z]+)?[0-9]?(-[a-z0-9]+)?)$")
_SERVICE = re.compile(r"^[a-z][a-z0-9-]*\.googleapis\.com$")
_DOMAIN = re.compile(r"^(\*\.)?([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\.?$")
_AGENT = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_MEMBER = re.compile(r"^(user|group|serviceAccount|domain):[A-Za-z0-9._%+@-]{3,254}$")
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$")
_SCOPE = re.compile(r"^(projects/[a-z][a-z0-9-]{4,28}[a-z0-9]|folders/\d+|organizations/\d+)$")
LABEL_KEY = "aispm-quarantine"
PROTECTED_LABEL = "aispm-protected"
REQUIRED_LABELS = ("owner", "agent", "repo")
AI_SERVICES_DEFAULT = ("aiplatform.googleapis.com", "discoveryengine.googleapis.com", "storage.googleapis.com")


def _check(values: list[str], rx: re.Pattern[str], what: str) -> list[str]:
    bad = [v for v in values if not rx.match(v)]
    if bad:
        raise ValueError(f"Invalid {what}: {bad[:3]}")
    return list(values)


def _nonempty(values: list[str], what: str) -> list[str]:
    if not values:
        raise ValueError(f"At least one {what} is required (an empty list would lock everything out).")
    return values


# ----------------------------------------------------------------------------- Org Policy (v2)
def org_policy_restrict_service_usage(scope: str, allowed_services: list[str], *, dry_run: bool = True) -> dict[str, Any]:
    """`gcp.restrictServiceUsage` allow-list. Emitted as `dryRunSpec` by default so it only logs violations."""
    _check([scope], _SCOPE, "scope")
    svcs = _check(_nonempty(sorted(set(allowed_services)), "allowed service"), _SERVICE, "service name")
    rules = {"rules": [{"values": {"allowedValues": svcs}}]}
    return {"name": f"{scope}/policies/gcp.restrictServiceUsage", **({"dryRunSpec": rules} if dry_run else {"spec": rules})}


def org_policy_resource_locations(scope: str, allowed_locations: list[str], *, dry_run: bool = True) -> dict[str, Any]:
    _check([scope], _SCOPE, "scope")
    locs = _check(_nonempty(sorted(set(allowed_locations)), "allowed location"), _LOCATION, "location")
    rules = {"rules": [{"values": {"allowedValues": locs}}]}
    return {"name": f"{scope}/policies/gcp.resourceLocations", **({"dryRunSpec": rules} if dry_run else {"spec": rules})}


def custom_constraint_required_labels(org_id: str, resource_type: str = "run.googleapis.com/Service", labels: tuple[str, ...] = REQUIRED_LABELS) -> dict[str, Any]:
    """Custom Org Policy constraint requiring owner/agent/repo labels on create/update. CEL is UNVERIFIED."""
    if not re.match(r"^\d{4,16}$", org_id):
        raise ValueError("Invalid organization id.")
    if not re.match(r"^[a-z]+\.googleapis\.com/[A-Za-z]+$", resource_type):
        raise ValueError("Invalid resource type.")
    _check(list(labels), re.compile(r"^[a-z][a-z0-9_-]{0,62}$"), "label key")
    cond = " && ".join(f"resource.labels.exists(k, k == '{k}')" for k in labels)
    tail = resource_type.rsplit("/", 1)[-1]
    return {"name": f"organizations/{org_id}/customConstraints/custom.require{tail}AiLabels", "resourceTypes": [resource_type], "methodTypes": ["CREATE", "UPDATE"],
            "condition": cond, "actionType": "ALLOW", "displayName": f"{tail} must carry {', '.join(labels)} labels",
            "description": "AI-SPM: every AI workload needs an accountable owner, agent identity and source repo."}


# ----------------------------------------------------------------------------- VPC Service Controls + PSC
def vpc_sc_perimeter(access_policy_id: str, project_numbers: list[str], *, services: list[str] | None = None, name: str = "aispm_ai_perimeter") -> dict[str, Any]:
    """Service perimeter body, created as a DRY-RUN spec (`useExplicitDryRunSpec`): violations are logged, nothing is blocked."""
    if not re.match(r"^\d{1,16}$", access_policy_id):
        raise ValueError("Invalid access policy id.")
    nums = _check(_nonempty(sorted(set(project_numbers)), "project number"), _NUMBER, "project number")
    svcs = _check(list(services or AI_SERVICES_DEFAULT), _SERVICE, "service name")
    if not re.match(r"^[A-Za-z_][A-Za-z0-9_]{0,49}$", name):
        raise ValueError("Invalid perimeter name.")
    spec = {"resources": [f"projects/{n}" for n in nums], "restrictedServices": sorted(set(svcs)),
            "vpcAccessibleServices": {"enableRestriction": True, "allowedServices": ["RESTRICTED-SERVICES"]}}
    return {"name": f"accessPolicies/{access_policy_id}/servicePerimeters/{name}", "title": name, "perimeterType": "PERIMETER_TYPE_REGULAR",
            "useExplicitDryRunSpec": True, "spec": spec}


def psc_googleapis_endpoint(project: str, network: str, region: str, ip_address: str, name: str = "aispm-psc-googleapis") -> dict[str, Any]:
    """Private Service Connect endpoint for Google APIs (so AI API traffic stays on the private path). UNVERIFIED target value."""
    _check([project], _PROJECT, "project")
    if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip_address):
        raise ValueError("Invalid IP address.")
    _check([name, network], _ID, "name")
    return {"name": name, "network": f"projects/{project}/global/networks/{network}", "IPAddress": ip_address, "target": "vpc-sc",
            "loadBalancingScheme": "", "region": region}


# ----------------------------------------------------------------------------- identities
def agent_service_account(project: str, agent_name: str) -> dict[str, Any]:
    """A dedicated least-privilege identity per agent: only `roles/aiplatform.user`, never Editor/Owner."""
    _check([project], _PROJECT, "project")
    _check([agent_name], _AGENT, "agent name")
    email = f"{agent_name}@{project}.iam.gserviceaccount.com"
    return {"create": {"accountId": agent_name, "serviceAccount": {"displayName": f"AI-SPM agent identity: {agent_name}"[:100]}},
            "project_binding": {"role": "roles/aiplatform.user", "members": [f"serviceAccount:{email}"]}, "email": email,
            "notes": ["Grant nothing else by default. Add data access per resource with an IAM condition, not at project level.",
                      "Attach this identity to the Cloud Run service / Reasoning Engine instead of the default Compute service account."]}


def discovery_engine_iam_policy(allowed_members: list[str], role: str = "roles/discoveryengine.viewer") -> dict[str, Any]:
    """`setIamPolicy` body for a data store/engine listing ONLY the given members. Public principals are rejected."""
    members = _check(_nonempty(sorted(set(allowed_members)), "member"), _MEMBER, "member")
    if not re.match(r"^roles/discoveryengine\.[A-Za-z]+$", role):
        raise ValueError("Invalid role.")
    return {"policy": {"bindings": [{"role": role, "members": members}]}}


# ----------------------------------------------------------------------------- Model Armor
def model_armor_template(template_id: str, *, confidence: str = "MEDIUM_AND_ABOVE", log_sanitize_operations: bool = False) -> dict[str, Any]:
    """Model Armor template (prompt-injection/jailbreak, RAI, malicious URI, sensitive-data). Field names UNVERIFIED.

    `logSanitizeOperations` defaults to False: logging sanitised prompts would copy prompt text into Cloud Logging.
    """
    _check([template_id], _ID, "template id")
    if confidence not in {"LOW_AND_ABOVE", "MEDIUM_AND_ABOVE", "HIGH"}:
        raise ValueError("Invalid confidence level.")
    return {"templateId": template_id, "template": {
        "filterConfig": {
            "raiSettings": {"raiFilters": [{"filterType": t, "confidenceLevel": confidence} for t in ("HATE_SPEECH", "HARASSMENT", "DANGEROUS", "SEXUALLY_EXPLICIT")]},
            "piAndJailbreakFilterSettings": {"filterEnforcement": "ENABLED", "confidenceLevel": confidence},
            "maliciousUriFilterSettings": {"filterEnforcement": "ENABLED"},
            "sdpSettings": {"basicConfig": {"filterEnforcement": "ENABLED"}},
        },
        "templateMetadata": {"logTemplateOperations": True, "logSanitizeOperations": bool(log_sanitize_operations)},
    }}


# ----------------------------------------------------------------------------- egress: NGFW / SWP / DNS response policy
def ngfw_fqdn_rules(blocked_domains: list[str], *, allowed_domains: list[str] | None = None, base_priority: int = 1000) -> list[dict[str, Any]]:
    """Network firewall policy rules: allow-list first (lower priority number), then explicit deny for blocked AI domains."""
    deny = _check(sorted({d.rstrip(".").lower() for d in blocked_domains}), _DOMAIN, "domain")
    allow = _check(sorted({d.rstrip(".").lower() for d in (allowed_domains or [])}), _DOMAIN, "domain")
    if not deny and not allow:
        raise ValueError("At least one domain is required.")
    rules: list[dict[str, Any]] = []
    if allow:
        rules.append({"priority": base_priority, "direction": "EGRESS", "action": "allow", "enableLogging": True,
                      "match": {"destFqdns": allow, "layer4Configs": [{"ipProtocol": "tcp", "ports": ["443"]}]}, "description": "AI-SPM approved AI endpoints"})
    if deny:
        rules.append({"priority": base_priority + 10, "direction": "EGRESS", "action": "deny", "enableLogging": True,
                      "match": {"destFqdns": deny, "layer4Configs": [{"ipProtocol": "all"}]}, "description": "AI-SPM unapproved external AI endpoints"})
    return rules


def swp_url_list_and_rule(name: str, blocked_hosts: list[str]) -> dict[str, Any]:
    """Secure Web Proxy URL list + a DENY rule. Rule CEL is UNVERIFIED."""
    _check([name], _ID, "name")
    hosts = _check(_nonempty(sorted({h.rstrip(".").lower() for h in blocked_hosts}), "host"), _DOMAIN, "host")
    matcher = " || ".join(f"host() == '{h}'" for h in hosts)
    return {"url_list": {"name": name, "values": hosts}, "rule": {"name": f"{name}-deny", "enabled": True, "priority": 100, "basicProfile": "DENY", "sessionMatcher": matcher}}


def dns_response_policy_rules(blocked_domains: list[str]) -> list[dict[str, Any]]:
    """Cloud DNS response policy rules sinkholing each domain to 0.0.0.0 (wildcards allowed)."""
    out = []
    for d in _check(_nonempty(sorted({x.rstrip(".").lower() for x in blocked_domains}), "domain"), _DOMAIN, "domain"):
        fqdn = f"{d}."
        out.append({"ruleName": "block-" + re.sub(r"[^a-z0-9]+", "-", d.replace("*.", "wild-")).strip("-")[:60], "dnsName": fqdn,
                    "localData": {"localDatas": [{"name": fqdn, "type": "A", "ttl": 300, "rrdatas": ["0.0.0.0"]}]}})
    return out


def isolation_firewall_rules(project: str, network: str, tag: str = "aispm-quarantine") -> list[dict[str, Any]]:
    """Deny-all ingress+egress rules that apply to instances/Direct-VPC services carrying the isolation network tag."""
    _check([project], _PROJECT, "project")
    _check([network, tag], _ID, "name")
    base = {"network": f"projects/{project}/global/networks/{network}", "targetTags": [tag], "priority": 100, "disabled": False}
    return [{**base, "name": f"{tag}-deny-egress", "direction": "EGRESS", "denied": [{"IPProtocol": "all"}], "destinationRanges": ["0.0.0.0/0"]},
            {**base, "name": f"{tag}-deny-ingress", "direction": "INGRESS", "denied": [{"IPProtocol": "all"}], "sourceRanges": ["0.0.0.0/0"]}]
