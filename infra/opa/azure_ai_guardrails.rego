package azure.ai.guardrails

# OPA Rego CI/CD Policy Gate for Azure AI Resources (`terraform plan -json`)
# Covers Landscape View C04 gates for R025 (Foundry), R026 (AML), R027 (Cognitive Services),
# R028 (Azure AI auto-discovery governance tags), and R029 (open NSG/egress).
#
# Usage:
#   terraform plan -out=tfplan.binary && terraform show -json tfplan.binary > tfplan.json
#   opa eval -i tfplan.json -d infra/opa/azure_ai_guardrails.rego "data.azure.ai.guardrails.deny"

import rego.v1

approved_locations := {
	"swedencentral",
	"eastus",
	"eastus2",
	"westus2",
	"westeurope",
	"northeurope",
	"uaenorth",
}

ai_resource_types := {
	"azurerm_cognitive_account",
	"azurerm_ai_services",
	"azurerm_ai_foundry",
	"azurerm_machine_learning_workspace",
	"azurerm_search_service",
}

required_tags := {"owner", "agent", "repo"}

# Helper: extract planned resources being created or updated
planned_resources contains rc if {
	some rc in input.resource_changes
	some action in rc.change.actions
	action in {"create", "update"}
	rc.change.after != null
}

# Rule 1: Deny Cognitive / Foundry / AI Services with local key auth enabled
deny contains msg if {
	some rc in planned_resources
	rc.type in {"azurerm_cognitive_account", "azurerm_ai_services"}
	not rc.change.after.local_auth_enabled == false
	msg := sprintf(
		"[R025/R027] %s (%s) must disable static API keys (set local_auth_enabled = false and use Managed Identity).",
		[rc.address, rc.change.after.name],
	)
}

# Rule 2: Deny public network access on AI platforms and Key Vaults
deny contains msg if {
	some rc in planned_resources
	rc.type in {"azurerm_cognitive_account", "azurerm_ai_services", "azurerm_machine_learning_workspace", "azurerm_key_vault"}
	rc.change.after.public_network_access_enabled != false
	msg := sprintf(
		"[R025/R026] %s (%s) enables public network access; require Private Endpoints (public_network_access_enabled = false).",
		[rc.address, rc.change.after.name],
	)
}

# Rule 3: Require governance tags (owner, agent, repo) on AI resources
deny contains msg if {
	some rc in planned_resources
	rc.type in ai_resource_types
	tags := object.get(rc.change.after, "tags", {})
	some req_tag in required_tags
	not tags[req_tag]
	msg := sprintf(
		"[R028] %s (%s) is missing required governance tag '%s' (untagged resources trigger Shadow AI quarantine).",
		[rc.address, rc.change.after.name, req_tag],
	)
}

# Rule 4: Enforce approved Azure AI regions
deny contains msg if {
	some rc in planned_resources
	rc.type in ai_resource_types
	loc := lower(object.get(rc.change.after, "location", ""))
	loc != ""
	not loc in approved_locations
	msg := sprintf(
		"[R028] %s (%s) targets unapproved AI region '%s'.",
		[rc.address, rc.change.after.name, loc],
	)
}

# Rule 5: Block open inbound Internet rules on NSGs
deny contains msg if {
	some rc in planned_resources
	rc.type == "azurerm_network_security_rule"
	lower(object.get(rc.change.after, "direction", "")) == "inbound"
	lower(object.get(rc.change.after, "access", "")) == "allow"
	lower(object.get(rc.change.after, "source_address_prefix", "")) in {"*", "0.0.0.0/0", "internet", "any"}
	msg := sprintf(
		"[R029] %s (%s) allows unrestricted inbound Internet access on NSG.",
		[rc.address, rc.change.after.name],
	)
}
