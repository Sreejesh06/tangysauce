package aispm.gcp_test

import rego.v1

import data.aispm.gcp

fw_open := {"resource_changes": [{"address": "google_compute_firewall.f", "type": "google_compute_firewall", "change": {"actions": ["create"], "after": {"direction": "EGRESS", "destination_ranges": ["0.0.0.0/0"], "allow": [{"protocol": "tcp"}]}}}]}

fw_scoped := {"resource_changes": [{"address": "google_compute_firewall.f", "type": "google_compute_firewall", "change": {"actions": ["create"], "after": {"direction": "EGRESS", "destination_ranges": ["10.0.0.0/8"], "allow": [{"protocol": "tcp"}]}}}]}

fw_deny_rule := {"resource_changes": [{"address": "google_compute_firewall.d", "type": "google_compute_firewall", "change": {"actions": ["create"], "after": {"direction": "EGRESS", "destination_ranges": ["0.0.0.0/0"], "deny": [{"protocol": "all"}]}}}]}

run_unlabelled := {"resource_changes": [{"address": "google_cloud_run_v2_service.s", "type": "google_cloud_run_v2_service", "change": {"actions": ["create"], "after": {"labels": {"owner": "a"}}}}]}

run_labelled := {"resource_changes": [{"address": "google_cloud_run_v2_service.s", "type": "google_cloud_run_v2_service", "change": {"actions": ["create"], "after": {"labels": {"owner": "a", "agent": "b", "repo": "c"}}}}]}

run_default_sa := {"resource_changes": [{"address": "google_cloud_run_v2_service.s", "type": "google_cloud_run_v2_service", "change": {"actions": ["create"], "after": {"labels": {"owner": "a", "agent": "b", "repo": "c"}, "template": [{"service_account": "123-compute@developer.gserviceaccount.com"}]}}}]}

public_invoker := {"resource_changes": [{"address": "google_cloud_run_v2_service_iam_member.p", "type": "google_cloud_run_v2_service_iam_member", "change": {"actions": ["create"], "after": {"member": "allUsers", "role": "roles/run.invoker"}}}]}

editor := {"resource_changes": [{"address": "google_project_iam_member.e", "type": "google_project_iam_member", "change": {"actions": ["create"], "after": {"role": "roles/editor", "member": "serviceAccount:x@p.iam.gserviceaccount.com"}}}]}

vertex_nolog := {"resource_changes": [{"address": "google_vertex_ai_endpoint.e", "type": "google_vertex_ai_endpoint", "change": {"actions": ["create"], "after": {"labels": {"owner": "a", "agent": "b", "repo": "c"}}}}]}

subnet_nolog := {"resource_changes": [{"address": "google_compute_subnetwork.s", "type": "google_compute_subnetwork", "change": {"actions": ["create"], "after": {"name": "s"}}}]}

apikey_open := {"resource_changes": [{"address": "google_apikeys_key.k", "type": "google_apikeys_key", "change": {"actions": ["create"], "after": {"name": "k"}}}]}

delete_only := {"resource_changes": [{"address": "google_compute_firewall.f", "type": "google_compute_firewall", "change": {"actions": ["delete"], "after": null}}]}

test_denies_open_egress if count(gcp.deny) == 1 with input as fw_open

test_allows_scoped_egress if count(gcp.deny) == 0 with input as fw_scoped

test_deny_rule_to_internet_is_fine if count(gcp.deny) == 0 with input as fw_deny_rule

test_denies_missing_labels if count(gcp.deny) == 1 with input as run_unlabelled

test_allows_labelled_run if count(gcp.deny) == 0 with input as run_labelled

test_denies_default_compute_sa if count(gcp.deny) == 1 with input as run_default_sa

test_denies_public_invoker if count(gcp.deny) == 1 with input as public_invoker

test_denies_project_editor if count(gcp.deny) == 1 with input as editor

test_denies_vertex_without_logging if count(gcp.deny) == 1 with input as vertex_nolog

test_denies_subnet_without_flow_logs if count(gcp.deny) == 1 with input as subnet_nolog

test_denies_unrestricted_api_key if count(gcp.deny) == 1 with input as apikey_open

test_ignores_deletes if count(gcp.deny) == 0 with input as delete_only

test_denies_subnet_log_config_null if {
	plan := {"resource_changes": [{"address": "google_compute_subnetwork.s", "type": "google_compute_subnetwork", "change": {"actions": ["create"], "after": {"name": "s", "log_config": null}}}]}
	count(gcp.deny) == 1 with input as plan
}

test_denies_subnet_log_config_empty_array if {
	plan := {"resource_changes": [{"address": "google_compute_subnetwork.s", "type": "google_compute_subnetwork", "change": {"actions": ["create"], "after": {"name": "s", "log_config": []}}}]}
	count(gcp.deny) == 1 with input as plan
}

test_denies_subnet_log_config_empty_object if {
	plan := {"resource_changes": [{"address": "google_compute_subnetwork.s", "type": "google_compute_subnetwork", "change": {"actions": ["create"], "after": {"name": "s", "log_config": {}}}}]}
	count(gcp.deny) == 1 with input as plan
}

test_allows_subnet_with_flow_logs if {
	plan := {"resource_changes": [{"address": "google_compute_subnetwork.s", "type": "google_compute_subnetwork", "change": {"actions": ["create"], "after": {"name": "s", "log_config": [{"aggregation_interval": "INTERVAL_5_SEC"}]}}}]}
	count(gcp.deny) == 0 with input as plan
}

test_denies_vertex_logging_null if {
	plan := {"resource_changes": [{"address": "google_vertex_ai_endpoint.e", "type": "google_vertex_ai_endpoint", "change": {"actions": ["create"], "after": {"labels": {"owner": "a", "agent": "b", "repo": "c"}, "predict_request_response_logging_config": null}}}]}
	count(gcp.deny) == 1 with input as plan
}

test_denies_vertex_logging_empty_array if {
	plan := {"resource_changes": [{"address": "google_vertex_ai_endpoint.e", "type": "google_vertex_ai_endpoint", "change": {"actions": ["create"], "after": {"labels": {"owner": "a", "agent": "b", "repo": "c"}, "predict_request_response_logging_config": []}}}]}
	count(gcp.deny) == 1 with input as plan
}

test_denies_vertex_logging_empty_object if {
	plan := {"resource_changes": [{"address": "google_vertex_ai_endpoint.e", "type": "google_vertex_ai_endpoint", "change": {"actions": ["create"], "after": {"labels": {"owner": "a", "agent": "b", "repo": "c"}, "predict_request_response_logging_config": {}}}}]}
	count(gcp.deny) == 1 with input as plan
}

test_allows_vertex_with_logging if {
	plan := {"resource_changes": [{"address": "google_vertex_ai_endpoint.e", "type": "google_vertex_ai_endpoint", "change": {"actions": ["create"], "after": {"labels": {"owner": "a", "agent": "b", "repo": "c"}, "predict_request_response_logging_config": [{"enabled": true}]}}}]}
	count(gcp.deny) == 0 with input as plan
}

test_denies_api_key_restrictions_null if {
	plan := {"resource_changes": [{"address": "google_apikeys_key.k", "type": "google_apikeys_key", "change": {"actions": ["create"], "after": {"name": "k", "restrictions": null}}}]}
	count(gcp.deny) == 1 with input as plan
}

test_denies_api_key_restrictions_empty_array if {
	plan := {"resource_changes": [{"address": "google_apikeys_key.k", "type": "google_apikeys_key", "change": {"actions": ["create"], "after": {"name": "k", "restrictions": []}}}]}
	count(gcp.deny) == 1 with input as plan
}

test_denies_api_key_restrictions_empty_object if {
	plan := {"resource_changes": [{"address": "google_apikeys_key.k", "type": "google_apikeys_key", "change": {"actions": ["create"], "after": {"name": "k", "restrictions": {}}}}]}
	count(gcp.deny) == 1 with input as plan
}

test_allows_restricted_api_key if {
	plan := {"resource_changes": [{"address": "google_apikeys_key.k", "type": "google_apikeys_key", "change": {"actions": ["create"], "after": {"name": "k", "restrictions": [{"api_targets": [{"service": "aiplatform.googleapis.com"}]}]}}}]}
	count(gcp.deny) == 0 with input as plan
}

test_denies_undefined_null_and_empty_array_labels if {
	plan_undef := {"resource_changes": [{"address": "google_cloud_run_v2_service.s", "type": "google_cloud_run_v2_service", "change": {"actions": ["create"], "after": {}}}]}
	count(gcp.deny) == 1 with input as plan_undef

	plan_null := {"resource_changes": [{"address": "google_cloud_run_v2_service.s", "type": "google_cloud_run_v2_service", "change": {"actions": ["create"], "after": {"labels": null}}}]}
	count(gcp.deny) == 1 with input as plan_null

	plan_arr := {"resource_changes": [{"address": "google_cloud_run_v2_service.s", "type": "google_cloud_run_v2_service", "change": {"actions": ["create"], "after": {"labels": []}}}]}
	count(gcp.deny) == 1 with input as plan_arr
}
