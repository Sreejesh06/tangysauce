package aispm.azure_test

import rego.v1

import data.aispm.azure

valid_tags := {"owner": "platform", "agent": "hr-assistant", "repo": "ai-apps"}

plan_compliant_cognitive := {"resource_changes": [{
	"address": "azurerm_cognitive_account.aoai",
	"type": "azurerm_cognitive_account",
	"change": {
		"actions": ["create"],
		"after": {
			"name": "aoai-prod",
			"location": "swedencentral",
			"local_auth_enabled": false,
			"public_network_access_enabled": false,
			"tags": valid_tags,
		},
	},
}]}

plan_local_auth_enabled := {"resource_changes": [{
	"address": "azurerm_cognitive_account.aoai",
	"type": "azurerm_cognitive_account",
	"change": {
		"actions": ["create"],
		"after": {
			"name": "aoai-open-key",
			"location": "swedencentral",
			"local_auth_enabled": true,
			"public_network_access_enabled": false,
			"tags": valid_tags,
		},
	},
}]}

plan_local_auth_omitted := {"resource_changes": [{
	"address": "azurerm_ai_services.foundry",
	"type": "azurerm_ai_services",
	"change": {
		"actions": ["create"],
		"after": {
			"name": "foundry-prod",
			"location": "eastus",
			"public_network_access_enabled": false,
			"tags": valid_tags,
		},
	},
}]}

plan_private_ml_search_kv := {"resource_changes": [
	{
		"address": "azurerm_machine_learning_workspace.mlw",
		"type": "azurerm_machine_learning_workspace",
		"change": {
			"actions": ["create"],
			"after": {
				"name": "mlw-prod",
				"location": "swedencentral",
				"public_network_access_enabled": false,
				"tags": valid_tags,
			},
		},
	},
	{
		"address": "azurerm_search_service.srch",
		"type": "azurerm_search_service",
		"change": {
			"actions": ["create"],
			"after": {
				"name": "srch-prod",
				"location": "eastus2",
				"public_network_access_enabled": false,
				"tags": valid_tags,
			},
		},
	},
	{
		"address": "azurerm_key_vault.kv",
		"type": "azurerm_key_vault",
		"change": {
			"actions": ["create"],
			"after": {
				"name": "kv-prod",
				"location": "swedencentral",
				"public_network_access_enabled": false,
			},
		},
	},
]}

plan_public_mlw := {"resource_changes": [{
	"address": "azurerm_machine_learning_workspace.mlw",
	"type": "azurerm_machine_learning_workspace",
	"change": {
		"actions": ["create"],
		"after": {
			"name": "mlw-public",
			"location": "swedencentral",
			"public_network_access_enabled": true,
			"tags": valid_tags,
		},
	},
}]}

plan_public_search_omitted := {"resource_changes": [{
	"address": "azurerm_search_service.srch",
	"type": "azurerm_search_service",
	"change": {
		"actions": ["create"],
		"after": {
			"name": "srch-default-public",
			"location": "eastus",
			"tags": valid_tags,
		},
	},
}]}

plan_public_kv := {"resource_changes": [{
	"address": "azurerm_key_vault.kv",
	"type": "azurerm_key_vault",
	"change": {
		"actions": ["create"],
		"after": {
			"name": "kv-public",
			"location": "swedencentral",
			"public_network_access_enabled": true,
		},
	},
}]}

plan_missing_tags := {"resource_changes": [{
	"address": "azurerm_cognitive_account.aoai",
	"type": "azurerm_cognitive_account",
	"change": {
		"actions": ["create"],
		"after": {
			"name": "aoai-untagged",
			"location": "swedencentral",
			"local_auth_enabled": false,
			"public_network_access_enabled": false,
			"tags": {"owner": "platform"},
		},
	},
}]}

plan_null_tags := {"resource_changes": [{
	"address": "azurerm_machine_learning_workspace.mlw",
	"type": "azurerm_machine_learning_workspace",
	"change": {
		"actions": ["create"],
		"after": {
			"name": "mlw-null-tags",
			"location": "swedencentral",
			"public_network_access_enabled": false,
			"tags": null,
		},
	},
}]}

plan_unapproved_location := {"resource_changes": [{
	"address": "azurerm_cognitive_account.aoai",
	"type": "azurerm_cognitive_account",
	"change": {
		"actions": ["create"],
		"after": {
			"name": "aoai-au",
			"location": "australiaeast",
			"local_auth_enabled": false,
			"public_network_access_enabled": false,
			"tags": valid_tags,
		},
	},
}]}

plan_nsg_open_inbound := {"resource_changes": [{
	"address": "azurerm_network_security_rule.allow_in",
	"type": "azurerm_network_security_rule",
	"change": {
		"actions": ["create"],
		"after": {
			"name": "allow-internet-in",
			"direction": "Inbound",
			"access": "Allow",
			"source_address_prefix": "Internet",
		},
	},
}]}

plan_nsg_scoped_inbound := {"resource_changes": [{
	"address": "azurerm_network_security_rule.allow_vnet_in",
	"type": "azurerm_network_security_rule",
	"change": {
		"actions": ["create"],
		"after": {
			"name": "allow-vnet-in",
			"direction": "Inbound",
			"access": "Allow",
			"source_address_prefix": "10.0.0.0/8",
		},
	},
}]}

plan_nsg_open_outbound := {"resource_changes": [{
	"address": "azurerm_network_security_rule.allow_out",
	"type": "azurerm_network_security_rule",
	"change": {
		"actions": ["create"],
		"after": {
			"name": "allow-internet-out",
			"direction": "Outbound",
			"access": "Allow",
			"destination_address_prefix": "Internet",
			"destination_port_range": "*",
		},
	},
}]}

plan_nsg_inline_open_outbound := {"resource_changes": [{
	"address": "azurerm_network_security_group.nsg",
	"type": "azurerm_network_security_group",
	"change": {
		"actions": ["create"],
		"after": {
			"name": "nsg-workloads",
			"security_rule": [{
				"name": "allow-all-egress",
				"direction": "Outbound",
				"access": "Allow",
				"destination_address_prefix": "*",
				"destination_port_range": "*",
			}],
		},
	},
}]}

plan_nsg_scoped_outbound := {"resource_changes": [{
	"address": "azurerm_network_security_rule.allow_https_out",
	"type": "azurerm_network_security_rule",
	"change": {
		"actions": ["create"],
		"after": {
			"name": "allow-https-out",
			"direction": "Outbound",
			"access": "Allow",
			"destination_address_prefix": "Internet",
			"destination_port_range": "443",
		},
	},
}]}

plan_nsg_deny_outbound := {"resource_changes": [{
	"address": "azurerm_network_security_rule.deny_out",
	"type": "azurerm_network_security_rule",
	"change": {
		"actions": ["create"],
		"after": {
			"name": "deny-internet-out",
			"direction": "Outbound",
			"access": "Deny",
			"destination_address_prefix": "Internet",
			"destination_port_range": "*",
		},
	},
}]}

plan_delete_only := {"resource_changes": [{
	"address": "azurerm_cognitive_account.old",
	"type": "azurerm_cognitive_account",
	"change": {"actions": ["delete"], "after": null},
}]}

test_allows_compliant_cognitive_account if {
	count(azure.deny) == 0 with input as plan_compliant_cognitive
}

test_denies_cognitive_local_auth_enabled if {
	msgs := azure.deny with input as plan_local_auth_enabled
	count(msgs) == 1
	some msg in msgs
	contains(msg, "local_auth_enabled")
}

test_denies_cognitive_local_auth_omitted if {
	count(azure.deny) == 1 with input as plan_local_auth_omitted
}

test_allows_private_ml_workspace_and_search if {
	count(azure.deny) == 0 with input as plan_private_ml_search_kv
}

test_denies_public_ml_workspace if {
	msgs := azure.deny with input as plan_public_mlw
	count(msgs) == 1
	some msg in msgs
	contains(msg, "public network access")
}

test_denies_public_search_service_when_omitted if {
	count(azure.deny) == 1 with input as plan_public_search_omitted
}

test_denies_public_key_vault if {
	count(azure.deny) == 1 with input as plan_public_kv
}

test_denies_missing_governance_tags if {
	count(azure.deny) == 2 with input as plan_missing_tags
}

test_denies_null_tags_on_ai_resource if {
	count(azure.deny) == 3 with input as plan_null_tags
}

test_denies_unapproved_location if {
	msgs := azure.deny with input as plan_unapproved_location
	count(msgs) == 1
	some msg in msgs
	contains(msg, "unapproved AI region")
}

test_honors_config_approved_locations_override if {
	count(azure.deny) == 1 with input as plan_compliant_cognitive with data.aispm.config.azure_approved_locations as ["eastus"]
}

test_denies_open_inbound_nsg_rule if {
	count(azure.deny) == 1 with input as plan_nsg_open_inbound
}

test_allows_scoped_inbound_nsg_rule if {
	count(azure.deny) == 0 with input as plan_nsg_scoped_inbound
}

test_denies_open_outbound_nsg_rule if {
	count(azure.deny) == 1 with input as plan_nsg_open_outbound
}

test_denies_inline_nsg_open_outbound_rule if {
	count(azure.deny) == 1 with input as plan_nsg_inline_open_outbound
}

test_allows_scoped_outbound_nsg_rule if {
	count(azure.deny) == 0 with input as plan_nsg_scoped_outbound
}

test_allows_deny_outbound_nsg_rule if {
	count(azure.deny) == 0 with input as plan_nsg_deny_outbound
}

test_ignores_deleted_resources if {
	count(azure.deny) == 0 with input as plan_delete_only
}

test_denies_cognitive_local_auth_null if {
	plan := {"resource_changes": [{
		"address": "azurerm_cognitive_account.aoai",
		"type": "azurerm_cognitive_account",
		"change": {
			"actions": ["create"],
			"after": {
				"name": "aoai-null-auth",
				"location": "swedencentral",
				"local_auth_enabled": null,
				"public_network_access_enabled": false,
				"tags": valid_tags,
			},
		},
	}]}
	msgs := azure.deny with input as plan
	count(msgs) == 1
	some msg in msgs
	contains(msg, "local_auth_enabled")
}

test_denies_public_network_access_null if {
	plan := {"resource_changes": [{
		"address": "azurerm_machine_learning_workspace.mlw",
		"type": "azurerm_machine_learning_workspace",
		"change": {
			"actions": ["create"],
			"after": {
				"name": "mlw-null-pna",
				"location": "swedencentral",
				"public_network_access_enabled": null,
				"tags": valid_tags,
			},
		},
	}]}
	msgs := azure.deny with input as plan
	count(msgs) == 1
	some msg in msgs
	contains(msg, "public network access")
}

test_denies_undefined_and_empty_array_tags_on_ai_resource if {
	plan_undef := {"resource_changes": [{
		"address": "azurerm_machine_learning_workspace.mlw",
		"type": "azurerm_machine_learning_workspace",
		"change": {
			"actions": ["create"],
			"after": {
				"name": "mlw-undef-tags",
				"location": "swedencentral",
				"public_network_access_enabled": false,
			},
		},
	}]}
	count(azure.deny) == 3 with input as plan_undef

	plan_arr := {"resource_changes": [{
		"address": "azurerm_machine_learning_workspace.mlw",
		"type": "azurerm_machine_learning_workspace",
		"change": {
			"actions": ["create"],
			"after": {
				"name": "mlw-arr-tags",
				"location": "swedencentral",
				"public_network_access_enabled": false,
				"tags": [],
			},
		},
	}]}
	count(azure.deny) == 3 with input as plan_arr
}
