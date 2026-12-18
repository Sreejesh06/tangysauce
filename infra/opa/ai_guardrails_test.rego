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

test_denies_sagemaker_model_vpc_config_undefined if {
	plan := {"resource_changes": [{"address": "aws_sagemaker_model.m", "type": "aws_sagemaker_model", "change": {"actions": ["create"], "after": {"enable_network_isolation": true}}}]}
	msgs := terraform.deny with input as plan
	count(msgs) == 1
	some msg in msgs
	contains(msg, "vpc_config")
}

test_denies_sagemaker_model_vpc_config_null if {
	plan := {"resource_changes": [{"address": "aws_sagemaker_model.m", "type": "aws_sagemaker_model", "change": {"actions": ["create"], "after": {"vpc_config": null, "enable_network_isolation": true}}}]}
	msgs := terraform.deny with input as plan
	count(msgs) == 1
	some msg in msgs
	contains(msg, "vpc_config")
}

test_denies_sagemaker_model_vpc_config_empty_array if {
	plan := {"resource_changes": [{"address": "aws_sagemaker_model.m", "type": "aws_sagemaker_model", "change": {"actions": ["create"], "after": {"vpc_config": [], "enable_network_isolation": true}}}]}
	msgs := terraform.deny with input as plan
	count(msgs) == 1
	some msg in msgs
	contains(msg, "vpc_config")
}

test_denies_sagemaker_model_vpc_config_empty_object if {
	plan := {"resource_changes": [{"address": "aws_sagemaker_model.m", "type": "aws_sagemaker_model", "change": {"actions": ["create"], "after": {"vpc_config": {}, "enable_network_isolation": true}}}]}
	msgs := terraform.deny with input as plan
	count(msgs) == 1
	some msg in msgs
	contains(msg, "vpc_config")
}

test_allows_sagemaker_model_with_vpc_and_isolation if {
	plan := {"resource_changes": [{"address": "aws_sagemaker_model.m", "type": "aws_sagemaker_model", "change": {"actions": ["create"], "after": {"vpc_config": [{"security_group_ids": ["sg-1"], "subnets": ["subnet-1"]}], "enable_network_isolation": true}}}]}
	count(terraform.deny) == 0 with input as plan
}

test_denies_sagemaker_model_network_isolation_null if {
	plan := {"resource_changes": [{"address": "aws_sagemaker_model.m", "type": "aws_sagemaker_model", "change": {"actions": ["create"], "after": {"vpc_config": [{"subnets": ["subnet-1"]}], "enable_network_isolation": null}}}]}
	msgs := terraform.deny with input as plan
	count(msgs) == 1
	some msg in msgs
	contains(msg, "network isolation")
}

test_denies_sagemaker_model_network_isolation_undefined if {
	plan := {"resource_changes": [{"address": "aws_sagemaker_model.m", "type": "aws_sagemaker_model", "change": {"actions": ["create"], "after": {"vpc_config": [{"subnets": ["subnet-1"]}]}}}]}
	msgs := terraform.deny with input as plan
	count(msgs) == 1
	some msg in msgs
	contains(msg, "network isolation")
}

test_denies_agent_guardrail_null if {
	plan := {"resource_changes": [{"address": "aws_bedrockagent_agent.a", "type": "aws_bedrockagent_agent", "change": {"actions": ["create"], "after": {"agent_name": "a", "guardrail_configuration": null}}}]}
	msgs := terraform.deny with input as plan
	count(msgs) == 1
	some msg in msgs
	contains(msg, "guardrail")
}

test_denies_agent_guardrail_empty_array if {
	plan := {"resource_changes": [{"address": "aws_bedrockagent_agent.a", "type": "aws_bedrockagent_agent", "change": {"actions": ["create"], "after": {"agent_name": "a", "guardrail_configuration": []}}}]}
	msgs := terraform.deny with input as plan
	count(msgs) == 1
	some msg in msgs
	contains(msg, "guardrail")
}

test_denies_agent_guardrail_empty_object if {
	plan := {"resource_changes": [{"address": "aws_bedrockagent_agent.a", "type": "aws_bedrockagent_agent", "change": {"actions": ["create"], "after": {"agent_name": "a", "guardrail_configuration": {}}}}]}
	msgs := terraform.deny with input as plan
	count(msgs) == 1
	some msg in msgs
	contains(msg, "guardrail")
}

test_allows_agent_with_guardrail if {
	plan := {"resource_changes": [{"address": "aws_bedrockagent_agent.a", "type": "aws_bedrockagent_agent", "change": {"actions": ["create"], "after": {"agent_name": "a", "guardrail_configuration": [{"guardrail_identifier": "gr-1", "guardrail_version": "1"}]}}}]}
	count(terraform.deny) == 0 with input as plan
}

test_denies_bedrock_logging_undefined if {
	plan := {"resource_changes": [{"address": "aws_bedrock_model_invocation_logging_configuration.l", "type": "aws_bedrock_model_invocation_logging_configuration", "change": {"actions": ["create"], "after": {}}}]}
	count(terraform.deny) == 1 with input as plan
}

test_denies_bedrock_logging_null if {
	plan := {"resource_changes": [{"address": "aws_bedrock_model_invocation_logging_configuration.l", "type": "aws_bedrock_model_invocation_logging_configuration", "change": {"actions": ["create"], "after": {"logging_config": null}}}]}
	count(terraform.deny) == 1 with input as plan
}

test_denies_bedrock_logging_empty_array if {
	plan := {"resource_changes": [{"address": "aws_bedrock_model_invocation_logging_configuration.l", "type": "aws_bedrock_model_invocation_logging_configuration", "change": {"actions": ["create"], "after": {"logging_config": []}}}]}
	count(terraform.deny) == 1 with input as plan
}

test_denies_notebook_null_and_undefined_flags if {
	plan_null := {"resource_changes": [{"address": "aws_sagemaker_notebook_instance.n", "type": "aws_sagemaker_notebook_instance", "change": {"actions": ["create"], "after": {"direct_internet_access": null, "root_access": "Disabled"}}}]}
	count(terraform.deny) == 1 with input as plan_null

	plan_undef := {"resource_changes": [{"address": "aws_sagemaker_notebook_instance.n", "type": "aws_sagemaker_notebook_instance", "change": {"actions": ["create"], "after": {"direct_internet_access": "Disabled"}}}]}
	count(terraform.deny) == 1 with input as plan_undef
}

test_denies_guardrail_blocked_input_missing_or_null if {
	plan_null := {"resource_changes": [{"address": "aws_bedrock_guardrail.g", "type": "aws_bedrock_guardrail", "change": {"actions": ["create"], "after": {"blocked_input_messaging": null}}}]}
	count(terraform.deny) == 1 with input as plan_null

	plan_undef := {"resource_changes": [{"address": "aws_bedrock_guardrail.g", "type": "aws_bedrock_guardrail", "change": {"actions": ["create"], "after": {}}}]}
	count(terraform.deny) == 1 with input as plan_undef

	plan_ok := {"resource_changes": [{"address": "aws_bedrock_guardrail.g", "type": "aws_bedrock_guardrail", "change": {"actions": ["create"], "after": {"blocked_input_messaging": "Blocked."}}}]}
	count(terraform.deny) == 0 with input as plan_ok
}
