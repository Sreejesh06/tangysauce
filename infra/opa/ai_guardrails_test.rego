package aispm.terraform_test

import rego.v1

import data.aispm.terraform

plan_open_notebook := {"resource_changes": [{"address": "aws_sagemaker_notebook_instance.n", "type": "aws_sagemaker_notebook_instance", "change": {"actions": ["create"], "after": {"direct_internet_access": "Enabled", "root_access": "Disabled"}}}]}

plan_ok_notebook := {"resource_changes": [{"address": "aws_sagemaker_notebook_instance.n", "type": "aws_sagemaker_notebook_instance", "change": {"actions": ["create"], "after": {"direct_internet_access": "Disabled", "root_access": "Disabled"}}}]}

plan_agent_no_guardrail := {"resource_changes": [{"address": "aws_bedrockagent_agent.a", "type": "aws_bedrockagent_agent", "change": {"actions": ["create"], "after": {"agent_name": "a"}}}]}

test_denies_internet_notebook if {
	count(terraform.deny) == 1 with input as plan_open_notebook
}

test_allows_private_notebook if {
	count(terraform.deny) == 0 with input as plan_ok_notebook
}

test_denies_agent_without_guardrail if {
	some msg in terraform.deny with input as plan_agent_no_guardrail
	contains(msg, "guardrail")
}

test_unapproved_instance_denied if {
	plan := {"resource_changes": [{"address": "x", "type": "aws_sagemaker_endpoint_configuration", "change": {"actions": ["create"], "after": {"production_variants": [{"instance_type": "ml.p4d.24xlarge"}]}}}]}
	count(terraform.deny) == 1 with input as plan with data.aispm.config.approved_instances as ["ml.m5.large"]
}

test_destroy_is_ignored if {
	plan := {"resource_changes": [{"address": "x", "type": "aws_sagemaker_notebook_instance", "change": {"actions": ["delete"], "after": null}}]}
	count(terraform.deny) == 0 with input as plan
}
