# OPA CI gate for `terraform show -json tfplan` (GCP). Evaluated with:
#   opa eval -f pretty -d infra/opa -i plan.json 'data.aispm.gcp.deny'
# Reads only resource TYPES and configuration flags; never needs secret values. Separate package from aispm.terraform (AWS).
package aispm.gcp

import rego.v1

created(rc) if "create" in rc.change.actions

created(rc) if "update" in rc.change.actions

resources_of(t) := [rc | some rc in input.resource_changes; rc.type == t; created(rc)]

required_labels := {"owner", "agent", "repo"}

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

missing_labels(labels) := required_labels if {
	not is_object(labels)
}

missing_labels(labels) := required_labels - {k | some k, v in labels; is_string(v); trim_space(v) != ""} if {
	is_object(labels)
}

# Open egress to the whole internet
deny contains msg if {
	some rc in resources_of("google_compute_firewall")
	rc.change.after.direction == "EGRESS"
	"0.0.0.0/0" in rc.change.after.destination_ranges
	not is_missing(rc.change.after, "allow")
	msg := sprintf("%s: allows egress to 0.0.0.0/0", [rc.address])
}

# Subnet without VPC flow logs
deny contains msg if {
	some rc in resources_of("google_compute_subnetwork")
	is_missing(rc.change.after, "log_config")
	msg := sprintf("%s: subnetwork has no VPC flow logs (log_config)", [rc.address])
}

# Vertex endpoint without request-response logging
deny contains msg if {
	some rc in resources_of("google_vertex_ai_endpoint")
	is_missing(rc.change.after, "predict_request_response_logging_config")
	msg := sprintf("%s: Vertex endpoint has no predict_request_response_logging_config", [rc.address])
}

# AI workloads must be labelled owner/agent/repo
deny contains msg if {
	some t in {"google_vertex_ai_endpoint", "google_cloud_run_v2_service", "google_cloudfunctions2_function", "google_discovery_engine_search_engine"}
	some rc in resources_of(t)
	missing := missing_labels(object.get(rc.change.after, "labels", {}))
	count(missing) > 0
	msg := sprintf("%s: missing required labels %v", [rc.address, sort(missing)])
}

# Public invokers (allUsers / allAuthenticatedUsers)
public_members := {"allUsers", "allAuthenticatedUsers"}

deny contains msg if {
	some t in {"google_cloud_run_v2_service_iam_member", "google_cloud_run_service_iam_member", "google_cloudfunctions2_function_iam_member"}
	some rc in resources_of(t)
	rc.change.after.member in public_members
	msg := sprintf("%s: grants invoker to %s", [rc.address, rc.change.after.member])
}

deny contains msg if {
	some t in {"google_cloud_run_v2_service_iam_binding", "google_cloudfunctions2_function_iam_binding"}
	some rc in resources_of(t)
	some m in rc.change.after.members
	m in public_members
	msg := sprintf("%s: grants invoker to %s", [rc.address, m])
}

# Default Compute service account on an AI workload
deny contains msg if {
	some rc in resources_of("google_cloud_run_v2_service")
	some tpl in object.get(rc.change.after, "template", [])
	endswith(object.get(tpl, "service_account", ""), "-compute@developer.gserviceaccount.com")
	msg := sprintf("%s: runs as the default Compute service account", [rc.address])
}

# Project-level Editor/Owner granted to a service account
deny contains msg if {
	some t in {"google_project_iam_member", "google_project_iam_binding"}
	some rc in resources_of(t)
	rc.change.after.role in {"roles/editor", "roles/owner"}
	msg := sprintf("%s: grants %s at project level", [rc.address, rc.change.after.role])
}

# Unrestricted API key
deny contains msg if {
	some rc in resources_of("google_apikeys_key")
	is_missing(rc.change.after, "restrictions")
	msg := sprintf("%s: API key has no restrictions", [rc.address])
}
