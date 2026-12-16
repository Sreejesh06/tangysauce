"""
Pure Azure control generators. NO Azure calls, NO side effects: every function returns an ARM policy/resource
document or APIM XML snippet for a human (or CI/CD) to review. Inputs are strictly validated with anchored regexes
so a malformed or hostile value (wildcard region, ARM expression injection in a tag key, XML breakout in a backend
id, or URL with a path) cannot widen or corrupt a generated control.

Items marked UNVERIFIED use ARM property/alias shapes written from Microsoft Learn documentation and have not been
exercised against a live Azure tenant; review with `az deployment sub what-if` or `Audit` effect before enforcing.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

_UUID_PAT = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
_UUID = re.compile(rf"^{_UUID_PAT}\Z")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,62}\Z")
_LOCATION = re.compile(r"^[a-z][a-z0-9]{2,31}\Z")
_TAG_KEY = re.compile(r"^[A-Za-z0-9_.:-]{1,64}\Z")
_DOMAIN = re.compile(r"^(?:\*\.)?(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\Z")
_ROLE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _-]{1,79}\Z")
_RG_SEGMENT = r"[A-Za-z0-9_-](?:[A-Za-z0-9._()-]{0,88}[A-Za-z0-9_()-])?"
_POLICY_SCOPE = re.compile(
    rf"^(?:/subscriptions/{_UUID_PAT}(?:/resource[Gg]roups/{_RG_SEGMENT})?"
    rf"|/providers/Microsoft\.Management/management[Gg]roups/{_RG_SEGMENT})\Z"
)
_ARM_RESOURCE_SCOPE = re.compile(
    rf"^(?:/subscriptions/{_UUID_PAT}"
    rf"(?:/resource[Gg]roups/{_RG_SEGMENT}"
    rf"(?:/providers/[A-Za-z0-9.]+/[A-Za-z0-9]+/[A-Za-z0-9._-]+(?:/[A-Za-z0-9]+/[A-Za-z0-9._-]+)?)?)?"
    rf"|/providers/Microsoft\.Management/management[Gg]roups/{_RG_SEGMENT})\Z"
)
_PORT_RANGE = re.compile(r"^(?:\*|[0-9]{1,5}(?:-[0-9]{1,5})?)\Z")

TAG_KEY = "aispm:quarantine"
PROTECTED_TAG = "aispm:protected"
REQUIRED_TAGS: tuple[str, ...] = ("owner", "agent", "repo")

POLICY_API_VERSION = "2023-04-01"
APIM_API_VERSION = "2024-05-01"
NETWORK_API_VERSION = "2024-01-01"
RBAC_API_VERSION = "2022-04-01"

COGNITIVE_OPENAI_USER_ROLE_ID = "5e0bd9bd-7b93-4f28-af87-19fc36ad61bd"
COGNITIVE_OPENAI_USER_ROLE_NAME = "Cognitive Services OpenAI User"
CONTRIBUTOR_ROLE_NAME = "Contributor"

_ALLOWED_EFFECTS = {"Audit", "Deny", "Disabled"}
_ALLOWED_PRINCIPAL_TYPES = {"ServicePrincipal", "User", "Group"}
_ALLOWED_NSG_PROTOCOLS = {"*", "Tcp", "Udp", "Icmp"}
_AI_POLICY_RESOURCE_TYPES = [
    "Microsoft.CognitiveServices/accounts",
    "Microsoft.MachineLearningServices/workspaces",
    "Microsoft.Search/searchServices",
]


def _check(values: list[str], rx: re.Pattern[str], what: str) -> list[str]:
    bad = [v for v in values if not isinstance(v, str) or ".." in v or not rx.match(v)]
    if bad:
        raise ValueError(f"Invalid {what}: {bad[:3]}")
    return list(values)


def _nonempty(values: list[str], what: str) -> list[str]:
    if not values:
        raise ValueError(f"At least one {what} is required (an empty list would lock everything out).")
    return values


def _check_scope(scope: str, *, allow_resource: bool = False) -> str:
    rx = _ARM_RESOURCE_SCOPE if allow_resource else _POLICY_SCOPE
    if not isinstance(scope, str) or ".." in scope or not rx.match(scope):
        raise ValueError(f"Invalid Azure ARM scope: {scope!r}")
    return scope


def _check_effect(effect: str) -> str:
    if effect not in _ALLOWED_EFFECTS:
        raise ValueError(f"Invalid Azure Policy effect {effect!r}. Allowed: {sorted(_ALLOWED_EFFECTS)}")
    return effect


def _check_address_prefix(value: str, *, allow_vnet_tag: bool = False) -> str:
    if value == "*" or (allow_vnet_tag and value == "VirtualNetwork"):
        return value
    try:
        ipaddress.IPv4Network(value, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid address prefix: {value!r}") from exc
    if "/" not in value:
        raise ValueError(f"Address prefix must include CIDR mask (e.g. '10.0.0.0/24'): {value!r}")
    return value


def _check_port_range(value: str) -> str:
    if not isinstance(value, str) or not _PORT_RANGE.match(value):
        raise ValueError(f"Invalid destination port range: {value!r}")
    if value == "*":
        return value
    parts = [int(p) for p in value.split("-", 1)]
    if any(p < 1 or p > 65535 for p in parts) or (len(parts) == 2 and parts[0] > parts[1]):
        raise ValueError(f"Invalid destination port range bounds: {value!r}")
    return value


def _policy_bundle(
    *,
    scope: str,
    def_name: str,
    def_display: str,
    category: str,
    policy_rule: dict[str, Any],
    assignment_name: str,
    assignment_display: str,
    effect: str,
    extra_def_params: dict[str, Any] | None = None,
    extra_assign_params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    _check_scope(scope)
    _check([def_name, assignment_name], _NAME, "policy name")
    _check_effect(effect)

    def_params: dict[str, Any] = {
        "effect": {
            "type": "String",
            "defaultValue": "Audit",
            "allowedValues": ["Audit", "Deny", "Disabled"],
        }
    }
    if extra_def_params:
        def_params.update(extra_def_params)

    assign_params: dict[str, Any] = {"effect": {"value": effect}}
    if extra_assign_params:
        assign_params.update(extra_assign_params)

    definition_id = f"{scope}/providers/Microsoft.Authorization/policyDefinitions/{def_name}"
    return {
        "api_version": POLICY_API_VERSION,
        "scope": scope,
        "policy_definition": {
            "name": def_name,
            "type": "Microsoft.Authorization/policyDefinitions",
            "apiVersion": POLICY_API_VERSION,
            "properties": {
                "displayName": def_display,
                "policyType": "Custom",
                "mode": "Indexed",
                "metadata": {"category": category, "version": "1.0.0"},
                "parameters": def_params,
                "policyRule": policy_rule,
            },
        },
        "policy_assignment": {
            "name": assignment_name,
            "type": "Microsoft.Authorization/policyAssignments",
            "apiVersion": POLICY_API_VERSION,
            "properties": {
                "displayName": assignment_display,
                "policyDefinitionId": definition_id,
                "enforcementMode": "Default",
                "parameters": assign_params,
            },
        },
    }


# ----------------------------------------------------------------------------- Azure Policy (Bicep parity)
def policy_disable_local_auth(
    scope: str,
    *,
    effect: str = "Audit",
    assignment_name: str = "aispm-assign-no-local-auth",
) -> dict[str, Any]:
    """Azure Policy definition + assignment equivalent to `disableLocalAuthDef` in `azure_ai_policies.bicep`."""
    rule = {
        "if": {
            "allOf": [
                {"field": "type", "equals": "Microsoft.CognitiveServices/accounts"},
                {"field": "Microsoft.CognitiveServices/accounts/disableLocalAuth", "notEquals": True},
            ]
        },
        "then": {"effect": "[parameters('effect')]"},
    }
    return _policy_bundle(
        scope=scope,
        def_name="aispm-require-disable-local-auth-ai",
        def_display="AI-SPM: Cognitive Services & Foundry accounts should disable local key auth",
        category="Cognitive Services",
        policy_rule=rule,
        assignment_name=assignment_name,
        assignment_display="AI-SPM: Disable local API keys on Cognitive/Foundry",
        effect=effect,
    )


def policy_no_public_network_access(
    scope: str,
    *,
    effect: str = "Audit",
    assignment_name: str = "aispm-assign-no-public-access",
) -> dict[str, Any]:
    """Azure Policy requiring `publicNetworkAccess == Disabled` on Cognitive Services, ML Workspaces, and AI Search.

    UNVERIFIED against a live tenant: confirm provider field aliases via `az provider show --expand resourceTypes/aliases`.
    """
    rule = {
        "if": {
            "anyOf": [
                {
                    "allOf": [
                        {"field": "type", "equals": "Microsoft.CognitiveServices/accounts"},
                        {"field": "Microsoft.CognitiveServices/accounts/publicNetworkAccess", "notEquals": "Disabled"},
                    ]
                },
                {
                    "allOf": [
                        {"field": "type", "equals": "Microsoft.MachineLearningServices/workspaces"},
                        {
                            "field": "Microsoft.MachineLearningServices/workspaces/publicNetworkAccess",
                            "notEquals": "Disabled",
                        },
                    ]
                },
                {
                    "allOf": [
                        {"field": "type", "equals": "Microsoft.Search/searchServices"},
                        {"field": "Microsoft.Search/searchServices/publicNetworkAccess", "notEquals": "Disabled"},
                    ]
                },
            ]
        },
        "then": {"effect": "[parameters('effect')]"},
    }
    return _policy_bundle(
        scope=scope,
        def_name="aispm-require-private-access-ai",
        def_display="AI-SPM: Cognitive Services, AML workspaces & AI Search should disable public network access",
        category="Cognitive Services",
        policy_rule=rule,
        assignment_name=assignment_name,
        assignment_display="AI-SPM: Disable public network access on AI services",
        effect=effect,
    )


def policy_allowed_locations(
    scope: str,
    allowed_locations: list[str],
    *,
    effect: str = "Audit",
    assignment_name: str = "aispm-assign-ai-regions",
) -> dict[str, Any]:
    """Azure Policy restricting AI services (Cognitive Services, ML Workspaces, AI Search) to approved regions."""
    locs = _check(
        _nonempty(sorted({loc.lower() for loc in allowed_locations}), "allowed location"),
        _LOCATION,
        "Azure location",
    )
    rule = {
        "if": {
            "allOf": [
                {"field": "type", "in": list(_AI_POLICY_RESOURCE_TYPES)},
                {"field": "location", "notIn": "[parameters('listOfAllowedLocations')]"},
            ]
        },
        "then": {"effect": "[parameters('effect')]"},
    }
    return _policy_bundle(
        scope=scope,
        def_name="aispm-allowed-regions-ai",
        def_display="AI-SPM: Restrict AI services, ML workspaces & AI Search to approved regions",
        category="General",
        policy_rule=rule,
        assignment_name=assignment_name,
        assignment_display="AI-SPM: Allowed regions for AI resources",
        effect=effect,
        extra_def_params={"listOfAllowedLocations": {"type": "Array"}},
        extra_assign_params={"listOfAllowedLocations": {"value": locs}},
    )


def policy_required_tags(
    scope: str,
    required_tags: list[str] | tuple[str, ...] = REQUIRED_TAGS,
    *,
    effect: str = "Audit",
    assignment_name: str = "aispm-assign-required-tags",
) -> dict[str, Any]:
    """Azure Policy requiring governance tags (default: owner, agent, repo) on AI resources."""
    tags = _check(
        _nonempty(sorted({str(t) for t in required_tags}), "required tag"),
        _TAG_KEY,
        "tag key",
    )
    tag_checks: list[dict[str, Any]] = [{"field": f"tags['{t}']", "exists": False} for t in tags]
    missing_clause: dict[str, Any] = tag_checks[0] if len(tag_checks) == 1 else {"anyOf": tag_checks}
    rule = {
        "if": {
            "allOf": [
                {"field": "type", "in": list(_AI_POLICY_RESOURCE_TYPES)},
                missing_clause,
            ]
        },
        "then": {"effect": "[parameters('effect')]"},
    }
    return _policy_bundle(
        scope=scope,
        def_name="aispm-require-governance-tags-ai",
        def_display=f"AI-SPM: AI resources must carry required governance tags ({', '.join(tags)})",
        category="Tags",
        policy_rule=rule,
        assignment_name=assignment_name,
        assignment_display="AI-SPM: Require governance tags on AI resources",
        effect=effect,
    )


# ----------------------------------------------------------------------------- APIM AI Gateway policy XML
def apim_ai_gateway_policy_xml(
    *,
    tokens_per_minute: int = 10000,
    content_safety_backend_id: str = "aispm-content-safety",
    metric_namespace: str = "aispm-llm",
    shield_prompt: bool = True,
    category_threshold: int = 2,
    require_managed_identity_backend: bool = True,
) -> dict[str, Any]:
    """APIM AI-gateway policy XML using `llm-token-limit`, `llm-content-safety`, and `llm-emit-token-metric`.

    Element names match `connector/collectors/arm_discovery.py:_parse_apim_policy_xml`.
    UNVERIFIED against a live APIM instance: verify backend-id and Content Safety severity thresholds before applying.
    """
    if isinstance(tokens_per_minute, bool) or not isinstance(tokens_per_minute, int) or not (1 <= tokens_per_minute <= 10_000_000):
        raise ValueError("tokens_per_minute must be an integer between 1 and 10000000.")
    if isinstance(category_threshold, bool) or category_threshold not in {0, 2, 4, 6}:
        raise ValueError("category_threshold must be one of 0, 2, 4, 6 (FourSeverityLevels).")
    _check([content_safety_backend_id], _NAME, "content safety backend id")
    _check([metric_namespace], _NAME, "metric namespace")

    shield_attr = "true" if shield_prompt else "false"
    mi_line = (
        '\n    <authentication-managed-identity resource="https://cognitiveservices.azure.com" />'
        if require_managed_identity_backend
        else ""
    )
    xml = (
        "<policies>\n"
        "  <inbound>\n"
        "    <base />\n"
        f'    <llm-token-limit counter-key="@(context.Subscription?.Id ?? context.Request.IpAddress)" '
        f'tokens-per-minute="{tokens_per_minute}" estimate-prompt-tokens="true" />\n'
        f'    <llm-content-safety backend-id="{content_safety_backend_id}" shield-prompt="{shield_attr}">\n'
        '      <categories output-type="FourSeverityLevels">\n'
        f'        <category name="Hate" threshold="{category_threshold}" />\n'
        f'        <category name="SelfHarm" threshold="{category_threshold}" />\n'
        f'        <category name="Sexual" threshold="{category_threshold}" />\n'
        f'        <category name="Violence" threshold="{category_threshold}" />\n'
        "      </categories>\n"
        "    </llm-content-safety>\n"
        f'    <llm-emit-token-metric namespace="{metric_namespace}">\n'
        '      <dimension name="Subscription ID" />\n'
        '      <dimension name="Client IP" value="@(context.Request.IpAddress)" />\n'
        '      <dimension name="API ID" />\n'
        "    </llm-emit-token-metric>"
        f"{mi_line}\n"
        "  </inbound>\n"
        "  <backend>\n"
        "    <base />\n"
        "  </backend>\n"
        "  <outbound>\n"
        "    <base />\n"
        "  </outbound>\n"
        "  <on-error>\n"
        "    <base />\n"
        "  </on-error>\n"
        "</policies>"
    )
    return {
        "api_version": APIM_API_VERSION,
        "format": "rawxml",
        "properties": {"format": "rawxml", "value": xml},
        "xml": xml,
    }


# ----------------------------------------------------------------------------- Network: Azure Firewall + NSG
def azure_firewall_ai_allowlist(
    rule_collection_name: str,
    allowed_fqdns: list[str],
    *,
    source_addresses: list[str] | None = None,
    priority: int = 200,
    blocked_fqdns: list[str] | None = None,
) -> dict[str, Any]:
    """Azure Firewall Policy application-rule allow-list for approved AI FQDNs (and optional explicit deny list).

    UNVERIFIED against a live Azure Firewall Policy: verify priority ranges within your ruleCollectionGroup.
    """
    _check([rule_collection_name], _NAME, "rule collection name")
    if isinstance(priority, bool) or not isinstance(priority, int) or not (100 <= priority <= 65000):
        raise ValueError("priority must be an integer between 100 and 65000.")
    allowed = _check(
        _nonempty(sorted({str(d).rstrip(".").lower() for d in allowed_fqdns}), "allowed FQDN"),
        _DOMAIN,
        "FQDN",
    )
    blocked = _check(
        sorted({str(d).rstrip(".").lower() for d in (blocked_fqdns or [])}),
        _DOMAIN,
        "FQDN",
    )
    if blocked and priority + 10 > 65000:
        raise ValueError("priority must leave room for deny collection (priority + 10 <= 65000).")
    sources = [_check_address_prefix(s) for s in (source_addresses or ["*"])]
    _nonempty(sources, "source address")

    collections: list[dict[str, Any]] = [
        {
            "ruleCollectionType": "FirewallPolicyFilterRuleCollection",
            "name": f"{rule_collection_name}-allow",
            "priority": priority,
            "action": {"type": "Allow"},
            "rules": [
                {
                    "ruleType": "ApplicationRule",
                    "name": "allow-approved-ai-fqdns",
                    "description": "AI-SPM: allow HTTPS egress only to approved AI endpoints.",
                    "protocols": [{"protocolType": "Https", "port": 443}],
                    "targetFqdns": allowed,
                    "sourceAddresses": sources,
                }
            ],
        }
    ]
    if blocked:
        collections.append(
            {
                "ruleCollectionType": "FirewallPolicyFilterRuleCollection",
                "name": f"{rule_collection_name}-deny",
                "priority": priority + 10,
                "action": {"type": "Deny"},
                "rules": [
                    {
                        "ruleType": "ApplicationRule",
                        "name": "deny-unapproved-ai-fqdns",
                        "description": "AI-SPM: deny HTTPS egress to unapproved external AI endpoints.",
                        "protocols": [{"protocolType": "Https", "port": 443}],
                        "targetFqdns": blocked,
                        "sourceAddresses": sources,
                    }
                ],
            }
        )
    return {
        "name": rule_collection_name,
        "type": "Microsoft.Network/firewallPolicies/ruleCollectionGroups",
        "api_version": NETWORK_API_VERSION,
        "properties": {
            "priority": priority,
            "ruleCollections": collections,
        },
    }


def nsg_deny_outbound_internet_rule(
    name: str = "aispm-deny-outbound-internet",
    *,
    priority: int = 200,
    source_address_prefix: str = "VirtualNetwork",
    destination_port_range: str = "*",
    protocol: str = "*",
) -> dict[str, Any]:
    """NSG security rule denying direct outbound Internet egress from an isolated AI workload subnet."""
    _check([name], _NAME, "NSG rule name")
    if isinstance(priority, bool) or not isinstance(priority, int) or not (100 <= priority <= 4096):
        raise ValueError("priority must be an integer between 100 and 4096.")
    src = _check_address_prefix(source_address_prefix, allow_vnet_tag=True)
    port = _check_port_range(destination_port_range)
    if protocol not in _ALLOWED_NSG_PROTOCOLS:
        raise ValueError(f"Invalid NSG protocol {protocol!r}. Allowed: {sorted(_ALLOWED_NSG_PROTOCOLS)}")
    return {
        "name": name,
        "type": "Microsoft.Network/networkSecurityGroups/securityRules",
        "api_version": NETWORK_API_VERSION,
        "properties": {
            "description": "AI-SPM: deny direct outbound Internet egress from isolated AI workload subnet.",
            "protocol": protocol,
            "sourcePortRange": "*",
            "destinationPortRange": port,
            "sourceAddressPrefix": src,
            "destinationAddressPrefix": "Internet",
            "access": "Deny",
            "priority": priority,
            "direction": "Outbound",
        },
    }


# ----------------------------------------------------------------------------- RBAC least privilege
def least_privilege_openai_role(
    scope: str,
    principal_id: str,
    *,
    principal_type: str = "ServicePrincipal",
    remove_roles: list[str] | None = None,
) -> dict[str, Any]:
    """Suggest replacing Contributor/privileged roles with `Cognitive Services OpenAI User` scoped to the AI account."""
    _check_scope(scope, allow_resource=True)
    _check([principal_id], _UUID, "principal id")
    if principal_type not in _ALLOWED_PRINCIPAL_TYPES:
        raise ValueError(f"Invalid principal_type {principal_type!r}. Allowed: {sorted(_ALLOWED_PRINCIPAL_TYPES)}")
    to_remove = _check(
        _nonempty(sorted(set(remove_roles if remove_roles is not None else [CONTRIBUTOR_ROLE_NAME])), "role name"),
        _ROLE_NAME,
        "role name",
    )

    sub_match = re.match(rf"^/subscriptions/({_UUID_PAT})", scope)
    role_def_id = (
        f"/subscriptions/{sub_match.group(1)}/providers/Microsoft.Authorization/roleDefinitions/{COGNITIVE_OPENAI_USER_ROLE_ID}"
        if sub_match
        else f"/providers/Microsoft.Authorization/roleDefinitions/{COGNITIVE_OPENAI_USER_ROLE_ID}"
    )
    return {
        "api_version": RBAC_API_VERSION,
        "scope": scope,
        "recommended_role": {
            "name": COGNITIVE_OPENAI_USER_ROLE_NAME,
            "role_definition_guid": COGNITIVE_OPENAI_USER_ROLE_ID,
            "role_definition_id": role_def_id,
        },
        "replace_overprivileged_roles": to_remove,
        "role_assignment": {
            "type": "Microsoft.Authorization/roleAssignments",
            "apiVersion": RBAC_API_VERSION,
            "properties": {
                "roleDefinitionId": role_def_id,
                "principalId": principal_id,
                "principalType": principal_type,
            },
        },
        "notes": [
            f"Assign '{COGNITIVE_OPENAI_USER_ROLE_NAME}' strictly at the target Cognitive Services account scope instead of '{CONTRIBUTOR_ROLE_NAME}' or 'Owner'.",
            "Remove over-privileged Contributor/Owner assignments after verifying Managed Identity inference succeeds.",
            "Disable local API key authentication (`disableLocalAuth=true`) once all callers authenticate via Entra ID.",
        ],
    }
