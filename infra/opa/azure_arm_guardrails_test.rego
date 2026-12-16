package aispm.azure_arm_test

import rego.v1

import data.aispm.azure_arm

valid_tags := {"owner": "platform", "agent": "hr-assistant", "repo": "ai-apps"}

compliant_cognitive_resource := {
	"type": "Microsoft.CognitiveServices/accounts",
	"apiVersion": "2024-10-01",
	"name": "aoai-prod",
	"location": "swedencentral",
	"tags": valid_tags,
	"properties": {
		"disableLocalAuth": true,
		"publicNetworkAccess": "Disabled",
	},
}

tpl_compliant_array := {
	"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
	"resources": [
		compliant_cognitive_resource,
		{
			"type": "Microsoft.MachineLearningServices/workspaces",
			"apiVersion": "2024-04-01",
			"name": "mlw-prod",
			"location": "eastus",
			"tags": valid_tags,
			"properties": {"publicNetworkAccess": "Disabled"},
		},
		{
			"type": "Microsoft.Search/searchServices",
			"apiVersion": "2024-06-01-preview",
			"name": "srch-prod",
			"location": "eastus2",
			"tags": valid_tags,
			"properties": {"publicNetworkAccess": "disabled"},
		},
		{
			"type": "Microsoft.KeyVault/vaults",
			"apiVersion": "2023-07-01",
			"name": "kv-prod",
			"location": "swedencentral",
			"properties": {"publicNetworkAccess": "Disabled"},
		},
		{
			"type": "Microsoft.Network/networkSecurityGroups",
			"apiVersion": "2024-01-01",
			"name": "nsg-prod",
			"location": "swedencentral",
			"properties": {"securityRules": [
				{
					"name": "allow-https-out",
					"properties": {
						"direction": "Outbound",
						"access": "Allow",
						"destinationAddressPrefix": "Internet",
						"destinationPortRange": "443",
					},
				},
				{
					"name": "deny-all-internet-out",
					"properties": {
						"direction": "Outbound",
						"access": "Deny",
						"destinationAddressPrefix": "Internet",
						"destinationPortRange": "*",
					},
				},
				{
					"name": "allow-vnet-in",
					"properties": {
						"direction": "Inbound",
						"access": "Allow",
						"sourceAddressPrefix": "VirtualNetwork",
						"destinationPortRange": "443",
					},
				},
			]},
		},
	],
}

tpl_local_auth_false := {"resources": [{
	"type": "Microsoft.CognitiveServices/accounts",
	"name": "aoai-keys",
	"location": "swedencentral",
	"tags": valid_tags,
	"properties": {
		"disableLocalAuth": false,
		"publicNetworkAccess": "Disabled",
	},
}]}

tpl_local_auth_omitted := {"resources": [{
	"type": "Microsoft.CognitiveServices/accounts",
	"name": "aoai-default-keys",
	"location": "swedencentral",
	"tags": valid_tags,
	"properties": {"publicNetworkAccess": "Disabled"},
}]}

tpl_public_resources := {"resources": [
	{
		"type": "Microsoft.CognitiveServices/accounts",
		"name": "aoai-pub",
		"location": "swedencentral",
		"tags": valid_tags,
		"properties": {"disableLocalAuth": true, "publicNetworkAccess": "Enabled"},
	},
	{
		"type": "Microsoft.MachineLearningServices/workspaces",
		"name": "mlw-pub",
		"location": "swedencentral",
		"tags": valid_tags,
		"properties": {"publicNetworkAccess": "Enabled"},
	},
	{
		"type": "Microsoft.MachineLearningServices/registries",
		"name": "mlreg-pub",
		"location": "swedencentral",
		"tags": valid_tags,
		"properties": {"publicNetworkAccess": "Enabled"},
	},
	{
		"type": "Microsoft.Search/searchServices",
		"name": "srch-pub",
		"location": "swedencentral",
		"tags": valid_tags,
		"properties": {"publicNetworkAccess": "enabled"},
	},
	{
		"type": "Microsoft.KeyVault/vaults",
		"name": "kv-default-pub",
		"location": "swedencentral",
		"properties": {},
	},
]}

tpl_unapproved_location := {"resources": [{
	"type": "Microsoft.CognitiveServices/accounts",
	"name": "aoai-br",
	"location": "brazilsouth",
	"tags": valid_tags,
	"properties": {"disableLocalAuth": true, "publicNetworkAccess": "Disabled"},
}]}

tpl_missing_tags := {"resources": [{
	"type": "Microsoft.CognitiveServices/accounts",
	"name": "aoai-shadow",
	"location": "swedencentral",
	"tags": {},
	"properties": {"disableLocalAuth": true, "publicNetworkAccess": "Disabled"},
}]}

tpl_nsg_open_outbound := {"resources": [{
	"type": "Microsoft.Network/networkSecurityGroups",
	"name": "nsg-open",
	"location": "swedencentral",
	"properties": {"securityRules": [{
		"name": "allow-all-internet",
		"properties": {
			"direction": "Outbound",
			"access": "Allow",
			"destinationAddressPrefix": "Internet",
			"destinationPortRange": "*",
		},
	}]},
}]}

tpl_nsg_open_inbound := {"resources": [{
	"type": "Microsoft.Network/networkSecurityGroups",
	"name": "nsg-open-in",
	"location": "swedencentral",
	"properties": {"securityRules": [{
		"name": "allow-all-in",
		"properties": {
			"direction": "Inbound",
			"access": "Allow",
			"sourceAddressPrefix": "*",
			"destinationPortRange": "443",
		},
	}]},
}]}

tpl_symbolic_v2_compliant := {
	"languageVersion": "2.0",
	"resources": {
		"aoai": compliant_cognitive_resource,
		"existingAoai": {
			"existing": true,
			"type": "Microsoft.CognitiveServices/accounts",
			"apiVersion": "2024-10-01",
			"name": "shared-aoai",
		},
	},
}

tpl_symbolic_v2_violations := {
	"languageVersion": "2.0",
	"resources": {"aoai": {
		"type": "Microsoft.CognitiveServices/accounts",
		"apiVersion": "2024-10-01",
		"name": "aoai-bad",
		"location": "swedencentral",
		"tags": valid_tags,
		"properties": {
			"disableLocalAuth": false,
			"publicNetworkAccess": "Enabled",
		},
	}},
}

tpl_nested_child_nsg_rule := {"resources": [{
	"type": "Microsoft.Network/networkSecurityGroups",
	"apiVersion": "2024-01-01",
	"name": "nsg-nested",
	"location": "swedencentral",
	"properties": {},
	"resources": [{
		"type": "securityRules",
		"apiVersion": "2024-01-01",
		"name": "allow-egress-wildcard",
		"properties": {
			"direction": "Outbound",
			"access": "Allow",
			"destinationAddressPrefix": "Internet",
			"destinationPortRange": "*",
		},
	}],
}]}

tpl_nested_deployment_module := {"resources": [{
	"type": "Microsoft.Resources/deployments",
	"apiVersion": "2022-09-01",
	"name": "ai-module",
	"properties": {
		"mode": "Incremental",
		"template": {"resources": [{
			"type": "Microsoft.Search/searchServices",
			"apiVersion": "2024-06-01-preview",
			"name": "srch-in-module",
			"location": "swedencentral",
			"tags": valid_tags,
			"properties": {"publicNetworkAccess": "enabled"},
		}]},
	},
}]}

tpl_arm_expressions := {"resources": [
	{
		"type": "Microsoft.CognitiveServices/accounts",
		"apiVersion": "2024-10-01",
		"name": "[format('aoai-{0}', parameters('suffix'))]",
		"location": "[parameters('location')]",
		"tags": "[variables('baseTags')]",
		"properties": {
			"disableLocalAuth": "[parameters('disableLocalAuth')]",
			"publicNetworkAccess": "[parameters('publicNetworkAccess')]",
		},
	},
	{
		"type": "Microsoft.Network/networkSecurityGroups",
		"apiVersion": "2024-01-01",
		"name": "nsg-expr",
		"location": "[parameters('location')]",
		"properties": {"securityRules": [{
			"name": "dynamic-egress",
			"properties": {
				"direction": "Outbound",
				"access": "Allow",
				"destinationAddressPrefix": "[parameters('destPrefix')]",
				"destinationPortRange": "*",
			},
		}]},
	},
]}

tpl_arm_expr_tag_value := {"resources": [{
	"type": "Microsoft.CognitiveServices/accounts",
	"apiVersion": "2024-10-01",
	"name": "aoai-expr-tag",
	"location": "swedencentral",
	"tags": {"owner": "[parameters('ownerTag')]", "agent": "hr-assistant", "repo": "ai-apps"},
	"properties": {"disableLocalAuth": true, "publicNetworkAccess": "Disabled"},
}]}

test_allows_compliant_array_template if {
	count(azure_arm.deny) == 0 with input as tpl_compliant_array
	count(azure_arm.warn) == 0 with input as tpl_compliant_array
}

test_denies_cognitive_local_auth_false if {
	msgs := azure_arm.deny with input as tpl_local_auth_false
	count(msgs) == 1
	some msg in msgs
	contains(msg, "disableLocalAuth")
}

test_denies_cognitive_local_auth_omitted if {
	count(azure_arm.deny) == 1 with input as tpl_local_auth_omitted
}

test_denies_public_network_on_ai_and_keyvault if {
	count(azure_arm.deny) == 5 with input as tpl_public_resources
	count(azure_arm.warn) == 0 with input as tpl_public_resources
}

test_denies_unapproved_location if {
	msgs := azure_arm.deny with input as tpl_unapproved_location
	count(msgs) == 1
	some msg in msgs
	contains(msg, "unapproved Azure location")
}

test_honors_config_approved_locations_override if {
	tpl := {"resources": [compliant_cognitive_resource]}
	count(azure_arm.deny) == 1 with input as tpl with data.aispm.config.azure_approved_locations as ["eastus"]
}

test_denies_missing_required_tags if {
	count(azure_arm.deny) == 3 with input as tpl_missing_tags
}

test_denies_nsg_outbound_internet_wildcard if {
	msgs := azure_arm.deny with input as tpl_nsg_open_outbound
	count(msgs) == 1
	some msg in msgs
	contains(msg, "outbound Internet")
}

test_denies_nsg_inbound_internet_wildcard if {
	msgs := azure_arm.deny with input as tpl_nsg_open_inbound
	count(msgs) == 1
	some msg in msgs
	contains(msg, "inbound Internet")
}

test_allows_symbolic_name_v2_compliant_and_ignores_existing if {
	count(azure_arm.deny) == 0 with input as tpl_symbolic_v2_compliant
	count(azure_arm.warn) == 0 with input as tpl_symbolic_v2_compliant
}

test_denies_symbolic_name_v2_violations if {
	msgs := azure_arm.deny with input as tpl_symbolic_v2_violations
	count(msgs) == 2
	some msg in msgs
	contains(msg, "aoai (aoai-bad)")
}

test_denies_nested_child_nsg_security_rule if {
	count(azure_arm.deny) == 1 with input as tpl_nested_child_nsg_rule
}

test_denies_violation_inside_nested_deployment_module if {
	count(azure_arm.deny) == 1 with input as tpl_nested_deployment_module
}

test_arm_expressions_warn_instead_of_deny if {
	count(azure_arm.deny) == 0 with input as tpl_arm_expressions
	count(azure_arm.warn) == 5 with input as tpl_arm_expressions
}

test_arm_expression_tag_value_warns_instead_of_deny if {
	count(azure_arm.deny) == 0 with input as tpl_arm_expr_tag_value
	count(azure_arm.warn) == 1 with input as tpl_arm_expr_tag_value
}
