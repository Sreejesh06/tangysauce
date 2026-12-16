# OPA Rego CI/CD Policy Gate for Azure ARM JSON templates (compiled from Bicep via `az bicep build`).
# Evaluated with:
#   az bicep build --file infra/main.bicep --stdout > arm.json
#   opa eval -f pretty -d infra/opa -i arm.json 'data.aispm.azure_arm.deny'
# Handles both standard array `resources` and Bicep languageVersion 2.0 symbolic-name object `resources`,
# nested child resources, and nested `Microsoft.Resources/deployments` module templates.
# Unresolved ARM expressions (strings starting with `[`) emit `warn` instead of `deny`.
package aispm.azure_arm

import rego.v1

default approved_locations := [
	"swedencentral",
	"eastus",
	"eastus2",
	"westus2",
	"westeurope",
	"northeurope",
	"uaenorth",
]

approved_locations := [replace(lower(trim_space(loc)), " ", "") | some loc in data.aispm.config.azure_approved_locations] if {
	count(data.aispm.config.azure_approved_locations) > 0
}

default required_tags := ["owner", "agent", "repo"]

required_tags := data.aispm.config.required_tags if {
	count(data.aispm.config.required_tags) > 0
}

cognitive_types := {
	"microsoft.cognitiveservices/accounts",
}

public_network_restricted_types := {
	"microsoft.cognitiveservices/accounts",
	"microsoft.machinelearningservices/workspaces",
	"microsoft.machinelearningservices/registries",
	"microsoft.search/searchservices",
	"microsoft.keyvault/vaults",
}

ai_resource_types := {
	"microsoft.cognitiveservices/accounts",
	"microsoft.machinelearningservices/workspaces",
	"microsoft.machinelearningservices/registries",
	"microsoft.search/searchservices",
}

wildcard_internet_prefixes := {"*", "0.0.0.0/0", "internet", "any"}

wildcard_ports := {"*", "0-65535"}

is_arm_expr(val) if {
	is_string(val)
	startswith(val, "[")
	not startswith(val, "[[")
}

is_arm_resource(r) if {
	is_object(r)
	is_string(r.type)
	is_string(r.name)
	object.get(r, "existing", false) != true
}

has_nonempty_string(obj, key) if {
	is_object(obj)
	val := obj[key]
	is_string(val)
	trim_space(val) != ""
}

str_or(obj, key, _) := obj[key] if {
	has_nonempty_string(obj, key)
}

str_or(obj, key, fallback) := fallback if {
	not has_nonempty_string(obj, key)
}

resource_id(key, r) := sprintf("%s (%s)", [key, r.name]) if {
	is_string(key)
}

resource_id(key, r) := r.name if {
	not is_string(key)
}

resolve_child_type(_, child_type) := lower(child_type) if {
	contains(child_type, "/")
}

resolve_child_type(parent_type, child_type) := lower(sprintf("%s/%s", [parent_type, child_type])) if {
	not contains(child_type, "/")
}

resource_props(r) := r.properties if {
	is_object(r)
	is_object(r.properties)
}

resource_props(r) := {} if {
	is_object(r)
	not is_object(r.properties)
	not is_arm_expr(object.get(r, "properties", {}))
}

is_pna_disabled(val) if {
	is_string(val)
	lower(val) == "disabled"
}

prop_matches_any(props, single_key, _, targets) if {
	val := props[single_key]
	is_string(val)
	not is_arm_expr(val)
	lower(val) in targets
}

prop_matches_any(props, _, list_key, targets) if {
	vals := props[list_key]
	is_array(vals)
	some val in vals
	is_string(val)
	not is_arm_expr(val)
	lower(val) in targets
}

prop_has_arm_expr(props, single_key, _) if {
	is_arm_expr(props[single_key])
}

prop_has_arm_expr(props, _, list_key) if {
	is_arm_expr(props[list_key])
}

prop_has_arm_expr(props, _, list_key) if {
	vals := props[list_key]
	is_array(vals)
	some val in vals
	is_arm_expr(val)
}

nsg_rule_has_expr(props) if {
	some k in {"direction", "access"}
	is_arm_expr(props[k])
}

nsg_rule_has_expr(props) if {
	prop_has_arm_expr(props, "destinationAddressPrefix", "destinationAddressPrefixes")
}

nsg_rule_has_expr(props) if {
	prop_has_arm_expr(props, "destinationPortRange", "destinationPortRanges")
}

nsg_rule_has_expr(props) if {
	prop_has_arm_expr(props, "sourceAddressPrefix", "sourceAddressPrefixes")
}

# Top-level resources: handles both array form and symbolic-name object form (languageVersion 2.0)
all_resources contains item if {
	some key, r in input.resources
	is_arm_resource(r)
	item := {
		"id": resource_id(key, r),
		"type": lower(r.type),
		"resource": r,
	}
}

# Nested child resources declared inside a parent resource's `resources` block
all_resources contains item if {
	some parent
	walk(input, [_, parent])
	is_arm_resource(parent)
	some key, child in parent.resources
	is_arm_resource(child)
	item := {
		"id": sprintf("%s/%s", [parent.name, resource_id(key, child)]),
		"type": resolve_child_type(parent.type, child.type),
		"resource": child,
	}
}

# Resources inside nested deployments (`Microsoft.Resources/deployments` / Bicep modules)
all_resources contains item if {
	some dep
	walk(input, [_, dep])
	is_arm_resource(dep)
	lower(dep.type) == "microsoft.resources/deployments"
	some key, r in dep.properties.template.resources
	is_arm_resource(r)
	item := {
		"id": sprintf("%s/%s", [dep.name, resource_id(key, r)]),
		"type": lower(r.type),
		"resource": r,
	}
}

# Collect both inline NSG securityRules and standalone/nested securityRules resources
arm_nsg_rules contains entry if {
	some item in all_resources
	item.type == "microsoft.network/networksecuritygroups"
	props := resource_props(item.resource)
	rules := object.get(props, "securityRules", [])
	is_array(rules)
	some rule in rules
	is_object(rule)
	rprops := resource_props(rule)
	entry := {
		"id": sprintf("%s/%s", [item.id, str_or(rule, "name", "rule")]),
		"props": rprops,
	}
}

arm_nsg_rules contains entry if {
	some item in all_resources
	item.type == "microsoft.network/networksecuritygroups/securityrules"
	rprops := resource_props(item.resource)
	entry := {
		"id": item.id,
		"props": rprops,
	}
}

# Rule 1: Cognitive Services / AI Services must set properties.disableLocalAuth = true
deny contains msg if {
	some item in all_resources
	item.type in cognitive_types
	props := resource_props(item.resource)
	val := object.get(props, "disableLocalAuth", false)
	not is_arm_expr(val)
	val != true
	msg := sprintf(
		"[R025/R027] %s (%s) must disable static API keys (set properties.disableLocalAuth = true).",
		[item.type, item.id],
	)
}

warn contains msg if {
	some item in all_resources
	item.type in cognitive_types
	is_arm_expr(item.resource.properties)
	msg := sprintf(
		"[R025/R027] %s (%s) uses an unresolved ARM expression for properties; cannot verify disableLocalAuth statically.",
		[item.type, item.id],
	)
}

warn contains msg if {
	some item in all_resources
	item.type in cognitive_types
	props := resource_props(item.resource)
	val := object.get(props, "disableLocalAuth", false)
	is_arm_expr(val)
	msg := sprintf(
		"[R025/R027] %s (%s) uses an unresolved ARM expression '%s' for properties.disableLocalAuth.",
		[item.type, item.id, val],
	)
}

# Rule 2: Public network access must be Disabled on Cognitive/AI Services, ML Workspaces/Registries, AI Search, and Key Vaults
deny contains msg if {
	some item in all_resources
	item.type in public_network_restricted_types
	props := resource_props(item.resource)
	val := object.get(props, "publicNetworkAccess", "Enabled")
	not is_arm_expr(val)
	not is_pna_disabled(val)
	msg := sprintf(
		"[R025/R026] %s (%s) enables public network access; set properties.publicNetworkAccess = 'Disabled'.",
		[item.type, item.id],
	)
}

warn contains msg if {
	some item in all_resources
	item.type in public_network_restricted_types
	is_arm_expr(item.resource.properties)
	msg := sprintf(
		"[R025/R026] %s (%s) uses an unresolved ARM expression for properties; cannot verify publicNetworkAccess statically.",
		[item.type, item.id],
	)
}

warn contains msg if {
	some item in all_resources
	item.type in public_network_restricted_types
	props := resource_props(item.resource)
	val := object.get(props, "publicNetworkAccess", "Enabled")
	is_arm_expr(val)
	msg := sprintf(
		"[R025/R026] %s (%s) uses an unresolved ARM expression '%s' for properties.publicNetworkAccess.",
		[item.type, item.id, val],
	)
}

# Rule 3: Require governance tags (owner, agent, repo) on AI resources
deny contains msg if {
	some item in all_resources
	item.type in ai_resource_types
	raw_tags := object.get(item.resource, "tags", {})
	not is_arm_expr(raw_tags)
	some req_tag in required_tags
	not has_nonempty_string(raw_tags, req_tag)
	msg := sprintf(
		"[R028] %s (%s) is missing required governance tag '%s'.",
		[item.type, item.id, req_tag],
	)
}

warn contains msg if {
	some item in all_resources
	item.type in ai_resource_types
	is_arm_expr(item.resource.tags)
	msg := sprintf(
		"[R028] %s (%s) uses an unresolved ARM expression '%s' for tags; cannot verify required tags statically.",
		[item.type, item.id, item.resource.tags],
	)
}

warn contains msg if {
	some item in all_resources
	item.type in ai_resource_types
	is_object(item.resource.tags)
	some req_tag in required_tags
	val := item.resource.tags[req_tag]
	is_arm_expr(val)
	msg := sprintf(
		"[R028] %s (%s) uses an unresolved ARM expression '%s' for required tag '%s'.",
		[item.type, item.id, val, req_tag],
	)
}

# Rule 4: Enforce approved Azure locations on AI resources
deny contains msg if {
	some item in all_resources
	item.type in ai_resource_types
	raw_loc := object.get(item.resource, "location", "")
	is_string(raw_loc)
	not is_arm_expr(raw_loc)
	loc := replace(lower(trim_space(raw_loc)), " ", "")
	loc != ""
	not loc in approved_locations
	msg := sprintf(
		"[R028] %s (%s) targets unapproved Azure location '%s'.",
		[item.type, item.id, raw_loc],
	)
}

warn contains msg if {
	some item in all_resources
	item.type in ai_resource_types
	is_arm_expr(item.resource.location)
	msg := sprintf(
		"[R028] %s (%s) uses an unresolved ARM expression '%s' for location.",
		[item.type, item.id, item.resource.location],
	)
}

# Rule 5: No NSG rule allowing outbound to Internet on '*' ports
deny contains msg if {
	some entry in arm_nsg_rules
	dir := object.get(entry.props, "direction", "")
	is_string(dir)
	not is_arm_expr(dir)
	lower(dir) == "outbound"
	acc := object.get(entry.props, "access", "")
	is_string(acc)
	not is_arm_expr(acc)
	lower(acc) == "allow"
	prop_matches_any(entry.props, "destinationAddressPrefix", "destinationAddressPrefixes", wildcard_internet_prefixes)
	prop_matches_any(entry.props, "destinationPortRange", "destinationPortRanges", wildcard_ports)
	msg := sprintf(
		"[R029] NSG rule %s allows unrestricted outbound Internet access on '*' ports.",
		[entry.id],
	)
}

# Rule 6: No NSG rule allowing unrestricted inbound Internet access
deny contains msg if {
	some entry in arm_nsg_rules
	dir := object.get(entry.props, "direction", "")
	is_string(dir)
	not is_arm_expr(dir)
	lower(dir) == "inbound"
	acc := object.get(entry.props, "access", "")
	is_string(acc)
	not is_arm_expr(acc)
	lower(acc) == "allow"
	prop_matches_any(entry.props, "sourceAddressPrefix", "sourceAddressPrefixes", wildcard_internet_prefixes)
	msg := sprintf(
		"[R029] NSG rule %s allows unrestricted inbound Internet access.",
		[entry.id],
	)
}

warn contains msg if {
	some item in all_resources
	item.type == "microsoft.network/networksecuritygroups"
	is_arm_expr(item.resource.properties)
	msg := sprintf(
		"[R029] %s (%s) uses an unresolved ARM expression for properties; cannot inspect NSG securityRules statically.",
		[item.type, item.id],
	)
}

warn contains msg if {
	some item in all_resources
	item.type == "microsoft.network/networksecuritygroups"
	props := resource_props(item.resource)
	is_arm_expr(props.securityRules)
	msg := sprintf(
		"[R029] %s (%s) uses an unresolved ARM expression for properties.securityRules.",
		[item.type, item.id],
	)
}

warn contains msg if {
	some item in all_resources
	item.type == "microsoft.network/networksecuritygroups"
	props := resource_props(item.resource)
	rules := object.get(props, "securityRules", [])
	is_array(rules)
	some rule in rules
	is_object(rule)
	is_arm_expr(rule.properties)
	msg := sprintf(
		"[R029] NSG rule %s/%s uses an unresolved ARM expression for properties.",
		[item.id, str_or(rule, "name", "rule")],
	)
}

warn contains msg if {
	some item in all_resources
	item.type == "microsoft.network/networksecuritygroups/securityrules"
	is_arm_expr(item.resource.properties)
	msg := sprintf(
		"[R029] %s (%s) uses an unresolved ARM expression for NSG rule properties.",
		[item.type, item.id],
	)
}

warn contains msg if {
	some entry in arm_nsg_rules
	nsg_rule_has_expr(entry.props)
	msg := sprintf(
		"[R029] NSG rule %s uses an unresolved ARM expression in direction/access/address/port fields.",
		[entry.id],
	)
}
