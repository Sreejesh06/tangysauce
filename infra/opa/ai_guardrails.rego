# OPA CI gate for `terraform show -json tfplan`. Evaluated with:
#   opa eval -f pretty -d infra/opa -i plan.json 'data.aispm.terraform.deny'
# Every rule reads only resource TYPES and configuration flags; it never needs secret values.
package aispm.terraform

import rego.v1

# Config (override with --data): approved regions / model ids / SageMaker instance types.
default approved_regions := []
default approved_models := []
default approved_instances := []
approved_regions := data.aispm.config.approved_regions
approved_models := data.aispm.config.approved_models
approved_instances := data.aispm.config.approved_instances

created(rc) if "create" in rc.change.actions
created(rc) if "update" in rc.change.actions

resources_of(t) := [rc | some rc in input.resource_changes; rc.type == t; created(rc)]

is_missing(obj, _) if {
	not is_object(obj)
}

is_missing(obj, key) if {
	is_object(obj)
	object.get(obj, key, null) == null
}

is_missing(obj, key) if {
	is_object(obj)
	val := object.get(obj, key, null)
	is_array(val)
	count(val) == 0
}

is_missing(obj, key) if {
	is_object(obj)
	val := object.get(obj, key, null)
	is_object(val)
	count(val) == 0
}

is_missing(obj, key) if {
	is_object(obj)
	val := object.get(obj, key, null)
	is_string(val)
	trim_space(val) == ""
}

deny contains msg if {
	some rc in resources_of("aws_sagemaker_endpoint_configuration")
	some pv in rc.change.after.production_variants
	count(approved_instances) > 0
	not pv.instance_type in approved_instances
	msg := sprintf("%s: SageMaker instance type %q is not approved", [rc.address, pv.instance_type])
}

deny contains msg if {
	some rc in resources_of("aws_sagemaker_notebook_instance")
	object.get(rc.change.after, "direct_internet_access", "") != "Disabled"
	msg := sprintf("%s: notebook has direct internet access", [rc.address])
}

deny contains msg if {
	some rc in resources_of("aws_sagemaker_notebook_instance")
	object.get(rc.change.after, "root_access", "") != "Disabled"
	msg := sprintf("%s: notebook grants root access", [rc.address])
}

deny contains msg if {
	some rc in resources_of("aws_sagemaker_model")
	is_missing(rc.change.after, "vpc_config")
	msg := sprintf("%s: SageMaker model has no vpc_config", [rc.address])
}

deny contains msg if {
	some rc in resources_of("aws_sagemaker_model")
	object.get(rc.change.after, "enable_network_isolation", false) != true
	msg := sprintf("%s: SageMaker model must enable network isolation", [rc.address])
}

deny contains msg if {
	some rc in resources_of("aws_bedrockagent_agent")
	is_missing(rc.change.after, "guardrail_configuration")
	msg := sprintf("%s: Bedrock agent has no guardrail_configuration", [rc.address])
}

deny contains msg if {
	some rc in resources_of("aws_bedrockagentcore_agent_runtime")
	rc.change.after.network_configuration[_].network_mode == "PUBLIC"
	msg := sprintf("%s: AgentCore runtime uses PUBLIC network mode", [rc.address])
}

deny contains msg if {
	some rc in resources_of("aws_bedrock_model_invocation_logging_configuration")
	is_missing(rc.change.after, "logging_config")
	msg := sprintf("%s: Bedrock invocation logging has no destination", [rc.address])
}

deny contains msg if {
	some rc in resources_of("aws_security_group")
	some e in rc.change.after.egress
	"0.0.0.0/0" in e.cidr_blocks
	e.protocol == "-1"
	msg := sprintf("%s: security group allows all egress to 0.0.0.0/0", [rc.address])
}

deny contains msg if {
	some rc in resources_of("aws_iam_role_policy")
	policy := json.unmarshal(rc.change.after.policy)
	some s in policy.Statement
	s.Effect == "Allow"
	some a in array_of(s.Action)
	a in {"bedrock:*", "sagemaker:*", "*"}
	msg := sprintf("%s: IAM policy grants wildcard AI action %q", [rc.address, a])
}

deny contains msg if {
	some rc in resources_of("aws_bedrock_guardrail")
	is_missing(rc.change.after, "blocked_input_messaging")
	msg := sprintf("%s: guardrail has no blocked-input message", [rc.address])
}

array_of(x) := x if is_array(x)
array_of(x) := [x] if is_string(x)
