# OPA Rego CI/CD Policy Gate for Azure AI Resources (`terraform show -json tfplan`).
# Evaluated with:
#   opa eval -f pretty -d infra/opa -i plan.json 'data.aispm.azure.deny'
# Covers Azure AI guardrails for Foundry, AML, Cognitive Services, AI Search,
# Key Vault private access, governance tags, approved regions, and open NSG rules.
package aispm.azure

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

ai_resource_types := {
	"azurerm_cognitive_account",
	"azurerm_ai_services",
	"azurerm_ai_foundry",
	"azurerm_machine_learning_workspace",
	"azurerm_search_service",
}

local_auth_restricted_types := {
	"azurerm_cognitive_account",
	"azurerm_ai_services",
	"azurerm_ai_foundry",
}

public_network_restricted_types := {
	"azurerm_cognitive_account",
	"azurerm_ai_services",
	"azurerm_ai_foundry",
	"azurerm_machine_learning_workspace",
	"azurerm_search_service",
	"azurerm_key_vault",
}

wildcard_internet_prefixes := {"*", "0.0.0.0/0", "internet", "any"}

wildcard_ports := {"*", "0-65535"}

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

rc_name(rc) := str_or(rc.change.after, "name", rc.address)

rule_matches_any(rule, single_key, _, targets) if {
	val := object.get(rule, single_key, "")
	is_string(val)
	lower(val) in targets
}

rule_matches_any(rule, _, list_key, targets) if {
	vals := object.get(rule, list_key, [])
	is_array(vals)
	some val in vals
	is_string(val)
	lower(val) in targets
}

# Helper: extract planned resources being created or updated
planned_resources contains rc if {
	some rc in input.resource_changes
	some action in rc.change.actions
	action in {"create", "update"}
	rc.change.after != null
}

# Helper: collect standalone azurerm_network_security_rule and inline NSG security_rule entries
nsg_rules contains entry if {
	some rc in planned_resources
	rc.type == "azurerm_network_security_rule"
	entry := {
		"address": rc.address,
		"name": rc_name(rc),
		"rule": rc.change.after,
	}
}

nsg_rules contains entry if {
	some rc in planned_resources
	rc.type == "azurerm_network_security_group"
	rules := object.get(rc.change.after, "security_rule", [])
	is_array(rules)
	some rule in rules
	is_object(rule)
	entry := {
		"address": rc.address,
		"name": str_or(rule, "name", rc_name(rc)),
		"rule": rule,
	}
}

# Rule 1: Deny Cognitive / Foundry / AI Services with local key auth enabled
deny contains msg if {
	some rc in planned_resources
	rc.type in local_auth_restricted_types
	object.get(rc.change.after, "local_auth_enabled", true) != false
	msg := sprintf(
		"[R025/R027] %s (%s) must disable static API keys (set local_auth_enabled = false and use Managed Identity).",
		[rc.address, rc_name(rc)],
	)
}

# Rule 2: Deny public network access on AI platforms, AI Search, and Key Vaults
deny contains msg if {
	some rc in planned_resources
	rc.type in public_network_restricted_types
	object.get(rc.change.after, "public_network_access_enabled", true) != false
	msg := sprintf(
		"[R025/R026] %s (%s) enables public network access; require Private Endpoints (public_network_access_enabled = false).",
		[rc.address, rc_name(rc)],
	)
}

# Rule 3: Require governance tags (owner, agent, repo) on AI resources
deny contains msg if {
	some rc in planned_resources
	rc.type in ai_resource_types
	tags := object.get(rc.change.after, "tags", {})
	some req_tag in required_tags
	not has_nonempty_string(tags, req_tag)
	msg := sprintf(
		"[R028] %s (%s) is missing required governance tag '%s' (untagged resources trigger Shadow AI quarantine).",
		[rc.address, rc_name(rc), req_tag],
	)
}

# Rule 4: Enforce approved Azure AI regions
deny contains msg if {
	some rc in planned_resources
	rc.type in ai_resource_types
	raw_loc := object.get(rc.change.after, "location", "")
	is_string(raw_loc)
	loc := replace(lower(trim_space(raw_loc)), " ", "")
	loc != ""
	not loc in approved_locations
	msg := sprintf(
		"[R028] %s (%s) targets unapproved AI region '%s'.",
		[rc.address, rc_name(rc), loc],
	)
}

# Rule 5: Block open inbound Internet rules on NSGs
deny contains msg if {
	some entry in nsg_rules
	dir := object.get(entry.rule, "direction", "")
	is_string(dir)
	lower(dir) == "inbound"
	acc := object.get(entry.rule, "access", "")
	is_string(acc)
	lower(acc) == "allow"
	rule_matches_any(entry.rule, "source_address_prefix", "source_address_prefixes", wildcard_internet_prefixes)
	msg := sprintf(
		"[R029] %s (%s) allows unrestricted inbound Internet access on NSG.",
		[entry.address, entry.name],
	)
}

# Rule 6: Block open outbound Internet rules on '*' ports on NSGs
deny contains msg if {
	some entry in nsg_rules
	dir := object.get(entry.rule, "direction", "")
	is_string(dir)
	lower(dir) == "outbound"
	acc := object.get(entry.rule, "access", "")
	is_string(acc)
	lower(acc) == "allow"
	rule_matches_any(entry.rule, "destination_address_prefix", "destination_address_prefixes", wildcard_internet_prefixes)
	rule_matches_any(entry.rule, "destination_port_range", "destination_port_ranges", wildcard_ports)
	msg := sprintf(
		"[R029] %s (%s) allows unrestricted outbound Internet access on '*' ports on NSG.",
		[entry.address, entry.name],
	)
}
