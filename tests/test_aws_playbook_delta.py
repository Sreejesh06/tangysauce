"""AWS playbook delta (5-sheet workbook): new enumerators, cross-service catchers, telemetry and billing.

ALL TESTS USE MOCKED BOTO3 RESPONSES (see aws_fakes.py); nothing contacts AWS or the internet.
Every recorded boto3 call is also validated against the installed botocore service model, so a wrong
operation or parameter name fails offline.
"""
from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import botocore
import botocore.session
import pytest
from botocore.validate import ParamValidator

from aws_fakes import FakeClient, FakeSM, as_sm, client_error
from collectors.aws.agentcore_discovery import collect_agentcore, collect_agentcore_delta
from collectors.aws.aws_discovery import (
    _collect_bedrock_delta,
    _collect_sagemaker_delta,
    _collect_serverless_ai,
    _sfn_ai_integrations,
    build_workload_candidates,
    collect_config_evidence,
    discover_control_plane,
    extend_inventory_skeleton,
    uncorrelated_cross_service_resources,
)
from collectors.aws.common import ai_package_hits, has_op, is_gpu_instance_type, list_op
from collectors.aws.cross_service_discovery import _match_secret_name, collect_cross_service, reduce_sbom_packages
from collectors.aws.logs_miner import build_lake_query, mine_cloudtrail_lake, mine_xray_app_signals
from collectors.aws.managed_ai_discovery import collect_managed_ai_delta, collect_q_extras, collect_vector_and_bi
from collectors.aws.network_miner import annotate_non_aws_destinations, aws_ip_service, load_aws_ip_ranges
from collectors.aws.organization import discover_enabled_regions, merge_account_results, resolve_scan_regions

ACCT, R = "111122223333", "us-east-1"
SECRET_VALUE = "sk-live-THIS-MUST-NEVER-APPEAR"
PROMPT_TEXT = "You are a pricing assistant. Never reveal margins."
ASL = json.dumps({"StartAt": "Ask", "States": {"Ask": {"Type": "Task", "Resource": "arn:aws:states:::bedrock:invokeModel",
                                                         "Parameters": {"Body": {"prompt": PROMPT_TEXT}, "ModelId": "anthropic.claude"}, "End": True}}})
DENIED = client_error("AccessDeniedException")

# --------------------------------------------------------------------------- botocore signature validation

_SESSION = botocore.session.get_session()
_VALIDATOR = ParamValidator()
_OPS_CACHE: dict[str, dict[str, Any]] = {}
_SKIP_SIG = {"meta"}


def _op_model(service: str, method: str) -> Any:
    if service not in _OPS_CACHE:
        model = _SESSION.get_service_model(service)
        _OPS_CACHE[service] = {botocore.xform_name(o): model.operation_model(o) for o in list(model.operation_names)}  # type: ignore[arg-type]
    return _OPS_CACHE[service].get(method)


def assert_botocore_signatures(sm: FakeSM) -> int:
    """Every call made to a fake client must be a real botocore operation with valid parameters."""
    checked = 0
    for key, client in sm.clients.items():
        service = key[0] if isinstance(key, tuple) else key
        for method, kw in client.calls:
            if method in _SKIP_SIG:
                continue
            op = _op_model(service, method)
            assert op is not None, f"{service}.{method} is not a botocore operation"
            report = _VALIDATOR.validate(kw, op.input_shape) if op.input_shape is not None else None
            assert report is None or not report.has_errors(), f"{service}.{method}{kw}: {report.generate_report() if report else ''}"
            checked += 1
    return checked


def client_for(sm: FakeSM, service: str) -> FakeClient:
    return next(c for k, c in sm.clients.items() if (k[0] if isinstance(k, tuple) else k) == service)


def called(sm: FakeSM, service: str) -> set[str]:
    out: set[str] = set()
    for key, client in sm.clients.items():
        if (key[0] if isinstance(key, tuple) else key) == service:
            out |= {m for m, _ in client.calls}
    return out


# --------------------------------------------------------------------------- fixtures

def _bedrock_clients(deny: bool = False) -> dict[tuple[str, str] | str, FakeClient]:
    br = FakeClient({
        "list_custom_models": {"modelSummaries": [{"modelName": "ft-claims", "modelArn": f"arn:aws:bedrock:{R}:{ACCT}:custom-model/ft-claims", "customizationType": "FINE_TUNING", "modelStatus": "Active"}]},
        "list_custom_model_deployments": {"modelDeploymentSummaries": [{"customModelDeploymentName": "ft-dep", "customModelDeploymentArn": f"arn:aws:bedrock:{R}:{ACCT}:custom-model-deployment/d1", "status": "Active"}]},
        "list_imported_models": {"modelSummaries": [{"modelName": "llama-import", "modelArn": f"arn:aws:bedrock:{R}:{ACCT}:imported-model/i1", "modelArchitecture": "llama"}]},
        "list_inference_profiles": {"inferenceProfileSummaries": [
            {"inferenceProfileName": "app-prof", "inferenceProfileArn": f"arn:aws:bedrock:{R}:{ACCT}:application-inference-profile/p1", "type": "APPLICATION",
             "description": PROMPT_TEXT, "models": [{"modelArn": "arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude"}]},
            {"inferenceProfileName": "us.claude", "type": "SYSTEM_DEFINED"}]},  # catalog noise even if the server ignored the filter
        "list_marketplace_model_endpoints": {"marketplaceModelEndpoints": [{"endpointArn": f"arn:aws:sagemaker:{R}:{ACCT}:endpoint/mkt-ep", "status": "REGISTERED"}]},
        "list_prompt_routers": {"promptRouterSummaries": [{"promptRouterName": "router-c", "promptRouterArn": f"arn:aws:bedrock:{R}:{ACCT}:prompt-router/r1", "type": "custom"},
                                                          {"promptRouterName": "default-r", "type": "default"}]},
        "list_automated_reasoning_policies": {"automatedReasoningPolicySummaries": [{"name": "refund-policy", "policyArn": "arn:ar1"}]},
        "list_model_customization_jobs": {"modelCustomizationJobSummaries": [{"jobName": "ft-job", "jobArn": "arn:job1", "status": "Completed"}]},
        "list_model_invocation_jobs": {"invocationJobSummaries": [{"jobName": "batch1", "jobArn": "arn:job2", "status": "Completed",
                                                                   "inputDataConfig": {"s3InputDataConfig": {"s3Uri": "s3://private-bucket/prompts.jsonl"}}}]},
        "list_evaluation_jobs": {"jobSummaries": [{"jobName": "eval1", "jobArn": "arn:job3", "status": "Completed", "jobType": "Automated"}]},
    })
    ag = FakeClient({
        "list_flows": {"flowSummaries": [{"name": "triage-flow", "id": "f1", "arn": f"arn:aws:bedrock:{R}:{ACCT}:flow/f1", "status": "Prepared"}]},
        "list_prompts": {"promptSummaries": [{"name": "pricing", "id": "p1", "arn": "arn:prompt1", "description": PROMPT_TEXT}]},
    })
    if deny:
        br.responses["list_custom_models"] = DENIED
    return {"bedrock": br, "bedrock-agent": ag}


def _agentcore_delta_clients() -> dict[tuple[str, str] | str, FakeClient]:
    return {
        "bedrock-agentcore-control": FakeClient({
            "list_browsers": {"browserSummaries": [{"browserId": "b1", "name": "web-browser", "browserArn": "arn:b1", "status": "READY", "description": PROMPT_TEXT}]},
            "list_code_interpreters": {"codeInterpreterSummaries": [{"codeInterpreterId": "c1", "name": "py-sandbox", "codeInterpreterArn": "arn:c1", "status": "READY"}]},
            "list_evaluators": {"evaluators": [{"evaluatorId": "e1", "evaluatorName": "groundedness", "evaluatorType": "Custom", "evaluatorArn": "arn:e1"},
                                               {"evaluatorId": "e2", "evaluatorName": "builtin-helpfulness", "evaluatorType": "Builtin"}]},
            "list_harnesses": {"harnesses": [{"harnessId": "h1", "harnessName": "support-harness", "arn": "arn:h1", "status": "READY"}]},
            "list_registries": {"registries": [{"registryId": "reg1", "name": "corp-registry", "registryArn": "arn:reg1", "status": "ACTIVE"}]},
            "list_agent_runtimes": {"agentRuntimes": []}, "list_gateways": {"items": []}, "list_memories": {"memories": []},
            "list_workload_identities": {"workloadIdentities": []}, "list_policy_engines": {"policyEngines": []},
        }),
        "agent-registry": FakeClient({"list_discoverable_registry_records": {"registryRecords": [{"recordId": "rec1", "name": "jira-mcp", "recordType": "MCP", "status": "APPROVED"}]}}),
        "bedrock-data-automation": FakeClient({"list_data_automation_projects": {"projects": [{"projectName": "invoices", "projectArn": "arn:bda1", "projectStage": "LIVE"}]}}),
    }


def _sagemaker_delta_client() -> FakeClient:
    return FakeClient({
        "list_inference_components": {"InferenceComponents": [{"InferenceComponentName": "ic1", "InferenceComponentArn": "arn:ic1", "InferenceComponentStatus": "InService", "EndpointName": "ep"}]},
        "list_transform_jobs": {"TransformJobSummaries": [{"TransformJobName": "tj", "TransformJobArn": "arn:tj", "TransformJobStatus": "Completed"}]},
        "list_hyper_parameter_tuning_jobs": {"HyperParameterTuningJobSummaries": [{"HyperParameterTuningJobName": "hpo", "HyperParameterTuningJobArn": "arn:hpo", "HyperParameterTuningJobStatus": "Completed"}]},
        "list_auto_ml_jobs": {"AutoMLJobSummaries": [{"AutoMLJobName": "aml", "AutoMLJobArn": "arn:aml", "AutoMLJobStatus": "Completed"}]},
        "list_clusters": {"ClusterSummaries": [{"ClusterName": "hyperpod-1", "ClusterArn": "arn:hp1", "ClusterStatus": "InService"}]},
        "list_feature_groups": {"FeatureGroupSummaries": [{"FeatureGroupName": "fg", "FeatureGroupArn": "arn:fg", "FeatureGroupStatus": "Created"}]},
        "list_partner_apps": {"Summaries": [{"Name": "lakera", "Arn": "arn:pa", "Type": "lakera-guard", "Status": "Available"}]},
    })


def _serverless_clients() -> dict[tuple[str, str] | str, FakeClient]:
    return {
        "lambda": FakeClient({
            "get_function": {"Configuration": {"FunctionArn": f"arn:aws:lambda:{R}:{ACCT}:function:chat", "PackageType": "Zip",
                                               "Environment": {"Variables": {"OPENAI_API_KEY": SECRET_VALUE}},
                                               "Layers": [{"Arn": f"arn:aws:lambda:{R}:{ACCT}:layer:openai-sdk:3"}]},
                             "Code": {"Location": "https://presigned.example/DO-NOT-STORE", "RepositoryType": "S3"}},
            "get_layer_version": {"Description": "openai langchain", "CompatibleRuntimes": ["python3.12"], "Content": {"Location": "https://presigned.example/LAYER-URL"}},
        }),
        "stepfunctions": FakeClient({
            "list_state_machines": {"stateMachines": [{"stateMachineArn": f"arn:aws:states:{R}:{ACCT}:stateMachine:ask", "name": "ask", "type": "STANDARD"},
                                                      {"stateMachineArn": f"arn:aws:states:{R}:{ACCT}:stateMachine:etl", "name": "etl", "type": "STANDARD"}]},
            "describe_state_machine": lambda **kw: {"definition": ASL if kw["stateMachineArn"].endswith(":ask") else "{}", "roleArn": f"arn:aws:iam::{ACCT}:role/sfn",
                                                    "loggingConfiguration": {"level": "OFF"}},
        }),
        "apprunner": FakeClient({
            "list_services": {"ServiceSummaryList": [{"ServiceName": "rag-api", "ServiceArn": "arn:ar1", "Status": "RUNNING"}]},
            "describe_service": {"Service": {"SourceConfiguration": {"ImageRepository": {"ImageIdentifier": "public.ecr.aws/x/vllm:latest", "ImageConfiguration": {
                "RuntimeEnvironmentVariables": {"ANTHROPIC_API_KEY": SECRET_VALUE}, "RuntimeEnvironmentSecrets": {"HF_TOKEN": "arn:aws:secretsmanager:x"}}}},
                "NetworkConfiguration": {"IngressConfiguration": {"IsPubliclyAccessible": True}}}},
        }),
        "ecr": FakeClient({
            "describe_repositories": {"repositories": [{"repositoryName": "llm-serving", "repositoryArn": "arn:ecr1", "imageScanningConfiguration": {"scanOnPush": True}}]},
            "describe_images": {"imageDetails": [{"imageDigest": "sha256:aaa", "imageTags": ["v1"], "imagePushedAt": "2026-12-01T00:00:00"}]},
            "batch_get_image": {"images": [{"imageManifest": json.dumps({"mediaType": "application/vnd.oci.image.manifest.v1+json", "layers": [{}, {}, {}]})}]},
            "describe_image_scan_findings": {"imageScanFindings": {"findingSeverityCounts": {"HIGH": 2}, "findings": [
                {"name": "CVE-1", "attributes": [{"key": "package_name", "value": "torch"}]},
                {"name": "CVE-2", "attributes": [{"key": "package_name", "value": "openssl"}]}],
                "enhancedFindings": [{"packageVulnerabilityDetails": {"vulnerablePackages": [{"name": "transformers"}]}}]}},
        }),
        "ecs": FakeClient({
            "list_task_definitions": {"taskDefinitionArns": [f"arn:aws:ecs:{R}:{ACCT}:task-definition/ollama:4"]},
            "describe_task_definition": {"taskDefinition": {"containerDefinitions": [{"image": "ollama/ollama:latest", "resourceRequirements": [{"type": "GPU", "value": "1"}],
                                                                                     "environment": [{"name": "OLLAMA_HOST", "value": SECRET_VALUE}]}]}},
        }),
        "eks": FakeClient({
            "list_nodegroups": {"nodegroups": ["gpu-ng"]},
            "describe_nodegroup": {"nodegroup": {"nodegroupArn": "arn:ng1", "instanceTypes": ["p5.48xlarge"], "amiType": "AL2023_x86_64_NVIDIA"}},
        }),
        "batch": FakeClient({
            "describe_compute_environments": {"computeEnvironments": [{"computeEnvironmentName": "trn-ce", "computeEnvironmentArn": "arn:ce1", "computeResources": {"instanceTypes": ["trn1.32xlarge"]}}]},
            "describe_job_definitions": {"jobDefinitions": [{"jobDefinitionName": "train", "jobDefinitionArn": "arn:jd1",
                                                             "containerProperties": {"image": "pytorch/pytorch", "environment": [{"name": "WANDB_KEY", "value": SECRET_VALUE}]}}]},
        }),
    }


# --------------------------------------------------------------------------- helpers

def test_helpers_gpu_packages_and_sdk_guard():
    assert all(is_gpu_instance_type(t) for t in ("p4d.24xlarge", "p5.48xlarge", "g5.xlarge", "g6e.2xlarge", "inf2.xlarge", "trn1.32xlarge"))
    assert not any(is_gpu_instance_type(t) for t in ("m5.large", "t3.micro", "c7g.large", "", None))
    assert ai_package_hits(["torch", "openssl", "langchain-core", "mcp", "libmcpp"]) == ["langchain-core", "mcp", "torch"]

    class OldClient:  # simulates an older botocore model without the operation
        meta = SimpleNamespace(method_to_api_mapping={"list_memories": "ListMemories"})

    assert not has_op(OldClient(), "list_workload_identities")
    E: list = []
    assert list_op(OldClient(), "bedrock-agentcore-control", "list_workload_identities", "x", R, E, []) == []
    assert E and "not available in installed botocore" in E[0]["error"]


def test_workload_identities_guarded_when_sdk_lacks_operation():
    class GuardedClient(FakeClient):
        meta = SimpleNamespace(method_to_api_mapping={"list_agent_runtimes": "ListAgentRuntimes", "list_gateways": "ListGateways", "list_memories": "ListMemories",
                                                      "list_policy_engines": "ListPolicyEngines", "list_tags_for_resource": "ListTagsForResource"})

    c = GuardedClient({"list_agent_runtimes": {"agentRuntimes": []}, "list_gateways": {"items": []}})
    out = collect_agentcore(as_sm(FakeSM({"bedrock-agentcore-control": c})), R, ACCT, [], [])
    assert out["workload_identities"] == [] and "list_workload_identities" not in {m for m, _ in c.calls}


# --------------------------------------------------------------------------- 1. scope prerequisite

def test_list_regions_adds_enabled_opt_in_regions_and_reports_skipped():
    acct = FakeClient({"list_regions": {"Regions": [{"RegionName": "us-east-1", "RegionOptStatus": "ENABLED_BY_DEFAULT"},
                                                    {"RegionName": "me-central-1", "RegionOptStatus": "ENABLED"}]}})
    sm = FakeSM({"account": acct})
    E: list = []
    found = discover_enabled_regions(as_sm(sm), E, [])
    assert found == {"enabled": ["me-central-1", "us-east-1"], "opt_in": ["me-central-1"], "source": "account"}
    assert resolve_scan_regions(["us-east-1"], found, auto=True) == (["us-east-1", "me-central-1"], [])
    assert resolve_scan_regions(["us-east-1"], found, auto=False) == (["us-east-1"], ["me-central-1"])  # never silently skipped
    assert assert_botocore_signatures(sm) >= 1


def test_list_regions_denied_falls_back_to_ssm_names_only():
    ssm = FakeClient({"get_parameters_by_path": {"Parameters": [
        {"Name": "/aws/service/global-infrastructure/regions/ap-east-1", "Value": "ap-east-1"},
        {"Name": "/aws/service/global-infrastructure/regions/eu-west-1", "Value": "eu-west-1"}]}})
    sm = FakeSM({"account": FakeClient({"list_regions": DENIED}), "ssm": ssm})
    P: list = []
    found = discover_enabled_regions(as_sm(sm), [], P)
    assert found["source"] == "ssm" and found["enabled"] == ["ap-east-1", "eu-west-1"]
    assert any(p["operation"] == "account:ListRegions" for p in P)
    assert resolve_scan_regions(["us-east-1"], found, auto=True) == (["us-east-1"], [])  # SSM can't prove enablement: no fan-out
    assert assert_botocore_signatures(sm) == 2


def test_aws_config_all_regions_token(monkeypatch):
    from config import AWSConfig

    monkeypatch.setenv("AWS_REGIONS", "all")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "eu-west-2")
    for k in ("AWS_ROLE_ARN", "AWS_ORG_ENABLED", "AWS_AUTO_REGIONS"):
        monkeypatch.delenv(k, raising=False)
    cfg = AWSConfig.from_env()
    assert cfg.auto_regions and cfg.regions == ("eu-west-2",) and not cfg.sbom_export_enabled and cfg.cost_explorer_enabled


# --------------------------------------------------------------------------- 2. Bedrock & AgentCore

def test_bedrock_delta_collects_all_and_filters_application_and_custom():
    sm = FakeSM(_bedrock_clients())
    out = _collect_bedrock_delta(as_sm(sm), R, ACCT, [], [])
    assert {k: len(v) for k, v in out.items()} == {
        "custom_models": 1, "custom_model_deployments": 1, "imported_models": 1, "inference_profiles": 1, "marketplace_endpoints": 1,
        "prompt_routers": 1, "automated_reasoning_policies": 1, "customization_jobs": 1, "invocation_jobs": 1, "evaluation_jobs": 1, "flows": 1, "prompts": 1}
    assert {m for m, _ in sm.clients["bedrock"].calls} == {
        "list_custom_models", "list_custom_model_deployments", "list_imported_models", "list_inference_profiles", "list_marketplace_model_endpoints",
        "list_prompt_routers", "list_automated_reasoning_policies", "list_model_customization_jobs", "list_model_invocation_jobs", "list_evaluation_jobs"}
    assert {m for m, _ in sm.clients["bedrock-agent"].calls} == {"list_flows", "list_prompts"}
    kws = dict(sm.clients["bedrock"].calls)
    assert kws["list_inference_profiles"]["typeEquals"] == "APPLICATION" and kws["list_prompt_routers"]["type"] == "custom"
    blob = json.dumps(out)
    assert PROMPT_TEXT not in blob and "private-bucket" not in blob and "get_prompt" not in called(sm, "bedrock-agent")
    assert out["prompts"][0]["prompts_ref"].startswith("sha256:")
    assert assert_botocore_signatures(sm) == 12


def test_bedrock_delta_access_denied_is_isolated():
    P: list = []
    out = _collect_bedrock_delta(as_sm(FakeSM(_bedrock_clients(deny=True))), R, ACCT, [], P)
    assert out["custom_models"] == [] and len(out["imported_models"]) == 1
    assert any(p["operation"] == "bedrock:ListCustomModels" for p in P)


def test_agentcore_delta_tools_custom_evaluators_registry_and_bda():
    sm = FakeSM(_agentcore_delta_clients())
    out = collect_agentcore_delta(as_sm(sm), R, ACCT, [], [])
    assert {k: len(v) for k, v in out.items()} == {"browsers": 1, "code_interpreters": 1, "evaluators": 1, "harnesses": 1, "registries": 1,
                                                   "registry_records": 1, "data_automation_projects": 1}
    assert out["evaluators"][0]["name"] == "groundedness"  # Builtin evaluator dropped
    assert out["registry_records"][0]["record_type"] == "MCP" and PROMPT_TEXT not in json.dumps(out)
    assert {"list_browsers", "list_code_interpreters", "list_evaluators", "list_harnesses", "list_registries"} <= called(sm, "bedrock-agentcore-control")
    assert called(sm, "agent-registry") == {"list_discoverable_registry_records"}
    assert called(sm, "bedrock-data-automation") == {"list_data_automation_projects"}
    assert assert_botocore_signatures(sm) == 7


def test_metrics_cover_bedrock_and_agentcore_namespaces():
    from collectors.aws.metrics_miner import AI_METRIC_NAMESPACES, mine_metrics

    assert {"AWS/Bedrock", "AWS/BedrockAgentCore"} <= set(AI_METRIC_NAMESPACES)
    cw = FakeClient({"list_metrics": {"Metrics": []}})
    sm = FakeSM({"cloudwatch": cw})
    mine_metrics(as_sm(sm), [], [R], lookback_hours=1, errors=[], perms=[])
    namespaces = {kw.get("Namespace") for m, kw in cw.calls if m == "list_metrics"}
    assert {"AWS/Bedrock", "AWS/BedrockAgentCore"} <= namespaces
    assert assert_botocore_signatures(sm) >= 2


# --------------------------------------------------------------------------- 3. SageMaker

def test_sagemaker_delta_presence_apis():
    sm = FakeSM({"sagemaker": _sagemaker_delta_client()})
    out = _collect_sagemaker_delta(as_sm(sm), R, ACCT, [], [])
    assert all(len(v) == 1 for v in out.values()) and out["partner_apps"][0]["app_type"] == "lakera-guard"
    assert called(sm, "sagemaker") == {"list_inference_components", "list_transform_jobs", "list_hyper_parameter_tuning_jobs", "list_auto_ml_jobs",
                                       "list_clusters", "list_feature_groups", "list_partner_apps"}
    assert assert_botocore_signatures(sm) == 7


# --------------------------------------------------------------------------- 4. Managed AI / Q / vectors / compute hosts

def test_managed_ai_delta_enumerators_and_usage_jobs():
    sm = FakeSM({
        "comprehend": FakeClient({"list_flywheels": {"FlywheelSummaryList": [{"FlywheelArn": f"arn:aws:comprehend:{R}:{ACCT}:flywheel/fw1", "Status": "ACTIVE"}]},
                                  "list_pii_entities_detection_jobs": {"PiiEntitiesDetectionJobPropertiesList": [{"JobName": "pii1", "JobArn": "arn:pii1", "JobStatus": "COMPLETED",
                                                                                                                 "InputDataConfig": {"S3Uri": "s3://private-bucket/docs"}}]}}),
        "rekognition": FakeClient({"list_collections": {"CollectionIds": ["faces-prod"]}, "list_stream_processors": DENIED}),
        "transcribe": FakeClient({"list_transcription_jobs": {"TranscriptionJobSummaries": [{"TranscriptionJobName": "call-1", "TranscriptionJobStatus": "COMPLETED"}]}}),
        "aiops": FakeClient({"list_investigation_groups": {"investigationGroups": [{"name": "ops-ai", "arn": "arn:aiops1"}]}}),
        "codeguruprofiler": FakeClient({"list_profiling_groups": {"profilingGroups": [{"name": "pg1", "arn": "arn:pg1"}]}}),
    })
    P: list = []
    rows = collect_managed_ai_delta(as_sm(sm), R, ACCT, [], P)
    by = {(r["service"], r["resource_type"]): r for r in rows}
    assert ("comprehend", "flywheel") in by and ("rekognition", "face_collection") in by and ("aiops", "investigation_group") in by
    assert by[("comprehend", "pii_detection_job")]["usage_signal"] and not by[("comprehend", "flywheel")]["usage_signal"]
    assert "private-bucket" not in json.dumps(rows) and any(p["operation"] == "rekognition:ListStreamProcessors" for p in P)
    devops = [kw for m, kw in client_for(sm, "devops-guru").calls if m == "list_insights"]
    assert {d["StatusFilter"]["Ongoing"]["Type"] for d in devops} == {"REACTIVE", "PROACTIVE"}
    expected = {"comprehend": {"list_flywheels", "list_pii_entities_detection_jobs"}, "comprehendmedical": {"list_entities_detection_v2_jobs", "list_phi_detection_jobs"},
                "rekognition": {"list_collections", "list_stream_processors"}, "transcribe": {"list_transcription_jobs", "list_medical_transcription_jobs"},
                "translate": {"list_text_translation_jobs", "list_parallel_data"}, "polly": {"list_speech_synthesis_tasks"},
                "forecast": {"list_dataset_groups", "list_predictors"}, "lookoutequipment": {"list_models"},
                "codeguru-reviewer": {"list_repository_associations"}, "codeguruprofiler": {"list_profiling_groups"}, "devops-guru": {"list_insights"},
                "aiops": {"list_investigation_groups"}}
    for svc, ops in expected.items():
        assert ops <= called(sm, svc), svc
    assert assert_botocore_signatures(sm) >= 19
    # usage jobs are never turned into workload candidates
    inv = extend_inventory_skeleton({"lambda": [], "ec2": [], "ecs": [], "eks": [], "log_groups": [], "managed_ai": rows,
                                     "bedrock": {"agents": [], "provisioned_throughputs": []}, "sagemaker": {"endpoints": [], "notebooks": [], "training_jobs": [], "processing_jobs": []}})
    names = {c["name"] for c in build_workload_candidates(inv, ACCT)}
    assert "comprehend:fw1" in names and not any("pii1" in n or "call-1" in n for n in names)


def test_q_extras_vectors_and_quicksight():
    sm = FakeSM({
        "qapps": FakeClient({"list_q_apps": {"apps": [{"appId": "qa1", "title": "Expense helper", "appArn": "arn:qa1", "isVerified": True}]}}),
        "qconnect": FakeClient({"list_assistants": {"assistantSummaries": [{"assistantId": "as1", "name": "contact-ai", "assistantArn": "arn:as1", "status": "ACTIVE"}]},
                                "list_ai_agents": {"aiAgentSummaries": [{"aiAgentId": "ag1", "name": "self-service", "type": "SELF_SERVICE"}]}}),
        "sso-admin": FakeClient({"list_applications": {"Applications": [
            {"ApplicationArn": "arn:aws:sso::111122223333:application/ssoins-1/apl-q", "ApplicationProviderArn": "arn:aws:sso::aws:applicationProvider/qbusiness", "Name": "Q Business"},
            {"ApplicationArn": "arn:aws:sso::111122223333:application/ssoins-1/apl-slack", "ApplicationProviderArn": "arn:aws:sso::aws:applicationProvider/custom", "Name": "Slack"}]},
            "list_application_assignments": {"ApplicationAssignments": [{"PrincipalId": "u-SECRET-ID", "PrincipalType": "USER"}, {"PrincipalId": "g1", "PrincipalType": "GROUP"}]}}),
        "s3vectors": FakeClient({"list_vector_buckets": {"vectorBuckets": [{"vectorBucketName": "embeddings", "vectorBucketArn": "arn:vb1"}]}}),
        "opensearchserverless": FakeClient({"list_collections": {"collectionSummaries": [{"id": "col-vec1", "name": "vec"}, {"id": "col-log2", "name": "logs"}]},
                                            "batch_get_collection": {"collectionDetails": [{"id": "col-vec1", "name": "vec", "type": "VECTORSEARCH", "arn": "arn:c1"},
                                                                                          {"id": "col-log2", "name": "logs", "type": "TIMESERIES", "arn": "arn:c2"}]}}),
        "quicksight": FakeClient({"list_agents": {"AgentSummaries": [{"AgentId": "qs1", "Name": "sales-agent", "Arn": "arn:qs1"}]},
                                  "list_topics": {"TopicsSummaries": [{"TopicId": "t1", "Name": "revenue", "Arn": "arn:t1"}]}}),
    })
    q = collect_q_extras(as_sm(sm), R, ACCT, [], [], [{"id": "app1", "region": R}], [{"instance_arn": "arn:aws:sso:::instance/ssoins-1"}])
    assert len(q["q_apps"]) == 1 and len(q["qconnect_ai_agents"]) == 1 and [a["name"] for a in q["sso_applications"]] == ["Q Business"]
    assert q["sso_application_assignments"] == [{"application_arn": "arn:aws:sso::111122223333:application/ssoins-1/apl-q", "region": R, "users": 1, "groups": 1}]
    assert "u-SECRET-ID" not in json.dumps(q)  # principal ids are not stored
    v = collect_vector_and_bi(as_sm(sm), R, ACCT, [], [])
    assert [c["name"] for c in v["opensearch_vector_collections"]] == ["vec"] and len(v["s3_vector_buckets"]) == 1
    assert len(v["quicksight_agents"]) == 1 and len(v["quicksight_topics"]) == 1
    assert dict(client_for(sm, "quicksight").calls)["list_agents"]["AwsAccountId"] == ACCT
    assert assert_botocore_signatures(sm) == 10


def test_serverless_container_hosts_names_only():
    sm = FakeSM(_serverless_clients())
    inv = {"lambda": [{"name": "chat", "region": R, "arn": f"arn:aws:lambda:{R}:{ACCT}:function:chat"}],
           "eks": [{"name": "ml-cluster", "region": R}], "ecs": []}
    out = _collect_serverless_ai(as_sm(sm), R, ACCT, [], [], inv)
    blob = json.dumps(out)
    assert SECRET_VALUE not in blob and "presigned" not in blob and PROMPT_TEXT not in blob  # no values, presigned URLs or ASL text
    lam = out["lambda_details"][0]
    assert lam["layers"][0]["name"] == "openai-sdk" and "openai-sdk" in lam["ai_hints"]
    sfn = {s["name"]: s for s in out["state_machines"]}
    assert sfn["ask"]["invokes_ai"] and sfn["ask"]["ai_integrations"] == ["arn:aws:states:::bedrock:invokeModel"] and not sfn["etl"]["invokes_ai"]
    ar = out["app_runner_services"][0]
    assert ar["env_var_names"] == ["ANTHROPIC_API_KEY"] and ar["secret_names"] == ["HF_TOKEN"] and ar["publicly_accessible"] and "vllm" in ar["ai_hints"]
    ecr = out["ecr_repositories"][0]
    assert ecr["ai_packages"] == ["torch", "transformers"] and ecr["manifest"]["layer_count"] == 3 and "openssl" not in json.dumps(ecr)
    assert out["ecs_task_definitions"][0]["gpu"] and out["ecs_task_definitions"][0]["env_var_names"] == ["OLLAMA_HOST"]
    assert out["eks_nodegroups"][0]["gpu"] and out["batch_compute_environments"][0]["gpu"]
    assert out["batch_job_definitions"][0]["env_var_names"] == ["WANDB_KEY"] and "pytorch" in out["batch_job_definitions"][0]["ai_hints"]
    for svc, ops in {"lambda": {"get_function", "get_layer_version"}, "stepfunctions": {"list_state_machines", "describe_state_machine"},
                     "apprunner": {"list_services", "describe_service"}, "ecr": {"describe_repositories", "describe_images", "batch_get_image", "describe_image_scan_findings"},
                     "ecs": {"list_task_definitions", "describe_task_definition"}, "eks": {"list_nodegroups", "describe_nodegroup"},
                     "batch": {"describe_compute_environments", "describe_job_definitions"}}.items():
        assert called(sm, svc) == ops, svc
    assert "get_download_url_for_layer" not in called(sm, "ecr")  # image layers are never downloaded
    assert assert_botocore_signatures(sm) == 17


def test_asl_parser_keeps_integration_prefix_only():
    assert _sfn_ai_integrations(ASL) == ["arn:aws:states:::bedrock:invokeModel"]
    assert _sfn_ai_integrations(json.dumps({"States": {"A": {"Resource": "arn:aws:states:::sagemaker:createTransformJob.sync"}}})) == [
        "arn:aws:states:::sagemaker:createTransformJob.sync"]
    assert _sfn_ai_integrations("") == []


def test_ec2_gpu_and_deep_learning_ami_flags():
    ec2 = FakeClient({"describe_instances": {"Reservations": [{"Instances": [
        {"InstanceId": "i-gpu", "InstanceType": "g6.xlarge", "ImageId": "ami-0123456789abcdef0", "State": {"Name": "running"}},
        {"InstanceId": "i-web", "InstanceType": "t3.small", "ImageId": "ami-0fffffffffffffff0", "State": {"Name": "running"}}]}]}})
    ssm = FakeClient({"get_parameters_by_path": {"Parameters": [{"Name": "/aws/service/deeplearning/ami/x86_64/oss-nvidia/latest/ami-id", "Value": "ami-0123456789abcdef0"}]}})
    sm = FakeSM({"ec2": ec2, "ssm": ssm})
    inv = discover_control_plane(as_sm(sm), [R], ACCT)
    by = {i["id"]: i for i in inv["ec2"]}
    assert by["i-gpu"]["gpu"] and by["i-gpu"]["deep_learning_ami"] and not by["i-web"]["gpu"] and not by["i-web"]["deep_learning_ami"]
    assert dict(ssm.calls)["get_parameters_by_path"]["Path"] == "/aws/service/deeplearning/ami"
    cands = build_workload_candidates(inv, ACCT)
    ev, _ = collect_config_evidence(cands, inv)
    sigs = {(e.resource_id, e.signal_type) for e in ev}
    assert ("i-gpu", "gpu_ml_host") in sigs and ("i-gpu", "deep_learning_ami") in sigs and not any(r == "i-web" for r, _ in sigs)
    assert assert_botocore_signatures(sm) > 50  # the full control-plane pass, incl. every delta op, is botocore-valid


# --------------------------------------------------------------------------- 5. cross-service catchers

def _cross_service_sm() -> FakeSM:
    policy = {"Statement": [{"Effect": "Allow", "Action": ["bedrock:InvokeModel", "s3:GetObject"], "Resource": "arn:aws:s3:::SECRET-RESOURCE/*"}]}
    return FakeSM({
        "securityhub": FakeClient({
            "get_resources_v2": {"Resources": [
                {"ResourceGuid": "g1", "ResourceId": f"arn:aws:bedrock:{R}:{ACCT}:agent/HIDDEN1", "ResourceName": "hidden-agent", "ResourceType": "AwsBedrockAgent",
                 "ResourceCategory": "AI/ML", "ResourceSubCategory": "Managed AI", "ResourceRegion": "ap-south-2"},
                {"ResourceGuid": "g2", "ResourceId": "i-gpu", "ResourceName": "i-gpu", "ResourceCategory": "AI/ML", "ResourceSubCategory": "Self-Hosted AI"}]},
            "get_findings_v2": {"Findings": [{"finding_info": {"uid": "f1", "title": "Bedrock agent without guardrail"}, "severity": "High",
                                              "resources": [{"type": "AwsBedrockAgent", "uid": "arn:x"}], "raw_data": "PAYLOAD-NEVER-KEPT"}]},
        }),
        "resource-explorer-2": FakeClient({"search": {"Resources": [{"Arn": f"arn:aws:sagemaker:{R}:{ACCT}:endpoint/re-only", "Service": "sagemaker", "ResourceType": "sagemaker:endpoint", "Region": R}]}}),
        "config": FakeClient({"describe_configuration_aggregators": {"ConfigurationAggregators": [{"ConfigurationAggregatorName": "org-agg"}]},
                              "select_aggregate_resource_config": {"Results": [json.dumps({"resourceId": "kb1", "resourceType": "AWS::Bedrock::KnowledgeBase", "awsRegion": R, "arn": "arn:kb1"})]}}),
        "resourcegroupstaggingapi": FakeClient({"get_resources": {"ResourceTagMappingList": [{"ResourceARN": f"arn:aws:bedrock:{R}:{ACCT}:agent/A1", "Tags": [{"Key": "owner", "Value": "ml"}]}]}}),
        "inspector2": FakeClient({"list_coverage": {"coveredResources": [{"resourceId": "arn:lambda:chat", "resourceType": "AWS_LAMBDA_FUNCTION", "scanType": "PACKAGE",
                                                                          "scanStatus": {"statusCode": "ACTIVE"}}]},
                                  "create_sbom_export": {"reportId": "rep-1"}, "get_sbom_export": {"reportId": "rep-1", "status": "SUCCEEDED", "format": "CYCLONEDX_1_4"}}),
        "iam": FakeClient({
            "get_account_authorization_details": {"RoleDetailList": [
                {"RoleName": "app-role", "Arn": f"arn:aws:iam::{ACCT}:role/app-role", "RolePolicyList": [{"PolicyName": "inl", "PolicyDocument": json.dumps(policy)}],
                 "AttachedManagedPolicies": []},
                {"RoleName": "admin-role", "Arn": f"arn:aws:iam::{ACCT}:role/admin-role", "RolePolicyList": [],
                 "AttachedManagedPolicies": [{"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}]}],
                "UserDetailList": [], "GroupDetailList": [], "Policies": [], "IsTruncated": False},
            "simulate_principal_policy": {"EvaluationResults": [{"EvalActionName": "bedrock:InvokeModel", "EvalDecision": "allowed"},
                                                                {"EvalActionName": "sagemaker:InvokeEndpoint", "EvalDecision": "implicitDeny"}]},
        }),
        "ssm": FakeClient({
            "get_inventory": {"Entities": [{"Id": "i-gpu", "Data": {"AWS:Application": {"Content": [{"Name": "vllm", "Version": "0.6"}, {"Name": "nginx"}]}}}]},
            "describe_parameters": {"Parameters": [{"Name": "/prod/OPENAI_API_KEY", "Type": "SecureString", "Description": "chat key"},
                                                   {"Name": "/prod/db-host", "Type": "String"}]},
            "get_parameter": {"Parameter": {"Value": SECRET_VALUE}}, "get_parameters": {"Parameters": [{"Value": SECRET_VALUE}]},
        }),
        "secretsmanager": FakeClient({"list_secrets": {"SecretList": [{"Name": "anthropic-prod", "ARN": "arn:sec1", "Description": "Claude key"},
                                                                     {"Name": "rds-password", "ARN": "arn:sec2"}]},
                                      "get_secret_value": {"SecretString": SECRET_VALUE}}),
        "ce": FakeClient({
            "get_dimension_values": {"DimensionValues": [{"Value": "Amazon Bedrock"}, {"Value": "Amazon Translate"}, {"Value": "Amazon EC2"},
                                                         {"Value": "Claude 3.5 Sonnet (Amazon Bedrock Edition)"}]},
            "get_cost_and_usage_with_resources": {"ResultsByTime": [{"Groups": [
                {"Keys": ["Amazon Bedrock", f"arn:aws:bedrock:{R}:{ACCT}:agent/A1"], "Metrics": {"UnblendedCost": {"Amount": "12.5", "Unit": "USD"}}},
                {"Keys": ["Amazon Translate", ""], "Metrics": {"UnblendedCost": {"Amount": "3.25", "Unit": "USD"}}}]}]},
        }),
        "bcm-data-exports": FakeClient({"list_exports": {"Exports": [{"ExportName": "cur2", "ExportArn": "arn:cur2", "ExportStatus": {"StatusCode": "HEALTHY"}}]}}),
    })


def _run_cross(sm: FakeSM, **cfg: Any) -> tuple[dict[str, list[dict[str, Any]]], list, list]:
    from collectors.aws.aws_discovery import _ai_actions_from_policy

    E: list = []
    P: list = []
    out = collect_cross_service(SimpleNamespace(**cfg), as_sm(sm), [R], ACCT, E, P, ai_actions_fn=_ai_actions_from_policy,
                                sbom_loader=cfg.pop("sbom_loader", None) if "sbom_loader" in cfg else None)
    return out, E, P


def test_cross_service_catchers_collect_and_redact():
    sm = _cross_service_sm()
    out, _, _ = _run_cross(sm)
    blob = json.dumps(out)
    assert SECRET_VALUE not in blob and "SECRET-RESOURCE" not in blob and "PAYLOAD-NEVER-KEPT" not in blob
    assert [r["resource_id"] for r in out["securityhub_ai_resources"]][0].endswith("HIDDEN1") and out["securityhub_ai_findings"][0]["id"] == "f1"
    assert out["resource_explorer"][0]["arn"].endswith("re-only") and out["config_aggregate"][0]["aggregator"] == "org-agg"
    assert out["tagged_ai_resources"][0]["tags"] == {"owner": "ml"}
    assert out["inspector_coverage"][0]["resource_type"] == "AWS_LAMBDA_FUNCTION" and out["inspector_sbom_exports"] == []  # SBOM export is opt-in
    roles = {p["name"]: p for p in out["latent_ai_permissions"]}
    assert roles["app-role"]["ai_actions"] == ["bedrock:InvokeModel"] and roles["admin-role"]["privileged_policies"] == ["AdministratorAccess"]
    assert out["simulated_ai_permissions"] == [{"principal_arn": f"arn:aws:iam::{ACCT}:role/admin-role", "allowed_actions": ["bedrock:InvokeModel"], "simulated_actions": 7}]
    assert out["ssm_ai_packages"] == [{"instance_id": "i-gpu", "region": R, "packages": ["vllm"]}]
    names = {s["name"]: s for s in out["secret_names"]}
    assert set(names) == {"/prod/OPENAI_API_KEY", "anthropic-prod"} and all(s["value_read"] is False for s in out["secret_names"])
    assert names["/prod/OPENAI_API_KEY"]["providers"] == ["openai"] and names["anthropic-prod"]["providers"] == ["anthropic"]
    assert {c["service"] for c in out["cost_services"]} == {"Amazon Bedrock", "Amazon Translate", "Claude 3.5 Sonnet (Amazon Bedrock Edition)"}
    stateless = [r for r in out["cost_resources"] if r["untagged_or_stateless"]]
    assert stateless and stateless[0]["service"] == "Amazon Translate" and out["cost_exports"][0]["name"] == "cur2"
    # secret / parameter VALUES are never requested
    assert not ({"get_secret_value", "batch_get_secret_value"} & called(sm, "secretsmanager"))
    assert not ({"get_parameter", "get_parameters"} & called(sm, "ssm"))
    assert "create_sbom_export" not in called(sm, "inspector2")
    for svc, ops in {"securityhub": {"get_resources_v2", "get_findings_v2"}, "resource-explorer-2": {"search"},
                     "config": {"describe_configuration_aggregators", "select_aggregate_resource_config"}, "resourcegroupstaggingapi": {"get_resources"},
                     "inspector2": {"list_coverage"}, "iam": {"get_account_authorization_details", "simulate_principal_policy"},
                     "ssm": {"get_inventory", "describe_parameters"}, "secretsmanager": {"list_secrets"},
                     "ce": {"get_dimension_values", "get_cost_and_usage_with_resources"}, "bcm-data-exports": {"list_exports"}}.items():
        assert called(sm, svc) == ops, svc
    assert assert_botocore_signatures(sm) == 15


def test_sbom_export_is_opt_in_and_reduced_to_ai_package_names():
    sm = _cross_service_sm()
    sbom = {"components": [{"name": "LangChain", "version": "0.3.1"}, {"name": "requests", "version": "2.32"}], "metadata": {"secret": SECRET_VALUE}}
    # enabled without the (required) KMS key: no invalid request, a collector error instead
    out, E, _ = _run_cross(_cross_service_sm(), sbom_export_enabled=True, sbom_export_bucket="sbom-bucket")
    assert out["inspector_sbom_exports"] == [] and any("KMS_KEY" in e["error"] for e in E)
    kms = f"arn:aws:kms:{R}:{ACCT}:key/11111111-2222-3333-4444-555555555555"
    out, _, _ = _run_cross(sm, sbom_export_enabled=True, sbom_export_bucket="sbom-bucket", sbom_export_kms_key=kms, sbom_loader=lambda _row: sbom)
    kw = dict(client_for(sm, "inspector2").calls)["create_sbom_export"]
    assert kw["s3Destination"] == {"bucketName": "sbom-bucket", "keyPrefix": "aispm-sbom/", "kmsKeyArn": kms} and kw["reportFormat"] == "CYCLONEDX_1_4"
    assert out["inspector_sbom_exports"][0]["status"] == "SUCCEEDED"
    assert out["sbom_ai_packages"] == [{"name": "langchain", "version": "0.3.1", "report_id": "rep-1", "region": R}]
    assert SECRET_VALUE not in json.dumps(out) and "requests" not in json.dumps(out["sbom_ai_packages"])
    assert assert_botocore_signatures(sm) == 17
    assert reduce_sbom_packages({"packages": [{"name": "torch", "versionInfo": "2.4"}, {"name": "zlib"}]}) == [{"name": "torch", "version": "2.4"}]


def test_cross_service_denied_everywhere_never_raises():
    sm = FakeSM({svc: FakeClient({op: DENIED for op in ops}) for svc, ops in {
        "securityhub": ["get_resources_v2", "get_findings_v2"], "resource-explorer-2": ["search"], "config": ["describe_configuration_aggregators"],
        "resourcegroupstaggingapi": ["get_resources"], "inspector2": ["list_coverage"], "iam": ["get_account_authorization_details"],
        "ssm": ["get_inventory", "describe_parameters"], "secretsmanager": ["list_secrets"], "ce": ["get_dimension_values"], "bcm-data-exports": ["list_exports"]}.items()})
    out, E, P = _run_cross(sm, cost_explorer_enabled=True)
    assert all(v == [] for v in out.values()) and len(P) >= 10 and len(E) >= 10


def test_cost_explorer_can_be_disabled():
    sm = _cross_service_sm()
    out, _, _ = _run_cross(sm, cost_explorer_enabled=False)
    assert out["cost_services"] == [] and not called(sm, "ce")


def test_secret_name_matcher():
    assert _match_secret_name("prod/OPENAI_API_KEY") == ["openai"]
    assert _match_secret_name("svc-anthropic-key") == ["anthropic"]
    assert _match_secret_name("HF_TOKEN") == ["huggingface"]
    assert _match_secret_name("rds-master-password", "database login") == []


def test_uncorrelated_cross_service_resources_become_candidates():
    inv = extend_inventory_skeleton({"role_policies": {}, "lambda": [], "ec2": [{"id": "i-gpu", "name": "i-gpu", "region": R, "arn": f"arn:aws:ec2:{R}:{ACCT}:instance/i-gpu"}],
                                     "ecs": [], "eks": [], "log_groups": [], "managed_ai": [],
                                     "bedrock": {"agents": [], "provisioned_throughputs": []}, "sagemaker": {"endpoints": [], "notebooks": [], "training_jobs": [], "processing_jobs": []}})
    out, _, _ = _run_cross(_cross_service_sm())
    inv["cross_service"] = out
    missed = uncorrelated_cross_service_resources(inv)
    ids = {m["resource_id"] for m in missed}
    assert f"arn:aws:bedrock:{R}:{ACCT}:agent/HIDDEN1" in ids and "i-gpu" not in ids  # already inventoried EC2 is not duplicated
    cands = build_workload_candidates(inv, ACCT)
    hidden = [c for c in cands if c["service"] == "cross_service" and c["name"] == "hidden-agent"]
    assert hidden and hidden[0]["region"] == "ap-south-2"
    ev, _ = collect_config_evidence(cands, inv)
    sigs = {(e.workload_id, e.signal_type) for e in ev}
    assert (hidden[0]["workload_id"], "cross_service_ai_inventory") in sigs
    gpu = next(c for c in cands if c["service"] == "ec2")
    assert (gpu["workload_id"], "ai_package_detected") in sigs and (gpu["workload_id"], "securityhub_ai_inventory") in sigs


# --------------------------------------------------------------------------- telemetry: CloudTrail Lake / X-Ray / App Signals / ip-ranges

def test_cloudtrail_lake_data_events_attributed_by_role():
    from collectors.aws.confidence import TelemetryCoverage

    ct = FakeClient({
        "list_event_data_stores": {"EventDataStores": [{"EventDataStoreArn": f"arn:aws:cloudtrail:{R}:{ACCT}:eventdatastore/eds-123", "Name": "ai-lake", "Status": "ENABLED"}]},
        "start_query": {"QueryId": "0123abcd-0123-4567-89ab-0123456789ab"},
        "get_query_results": {"QueryStatus": "FINISHED", "QueryResultRows": [[{"eventSource": "bedrock.amazonaws.com"}, {"eventName": "Converse"},
                                                                              {"principal": f"arn:aws:sts::{ACCT}:assumed-role/chat-role/s1"}, {"awsRegion": R}, {"calls": "42"}]]},
    })
    sm = FakeSM({"cloudtrail": ct})
    cands = [{"workload_id": "wl1", "resource_id": "chat", "name": "chat", "role_arn": f"arn:aws:iam::{ACCT}:role/chat-role", "region": R}]
    cov = {"wl1": TelemetryCoverage()}
    res = mine_cloudtrail_lake(as_sm(sm), cands, [R], lookback_hours=24, coverage=cov, errors=[], sleep_fn=lambda _s: None)
    assert res["available"] and res["invocations"][0]["calls"] == 42 and cov["wl1"].aws_audit_inspected
    assert res["evidence"][0].signal_type == "cloudtrail_lake_invoke" and res["evidence"][0].strength.value == "strong"
    q = dict(ct.calls)["start_query"]["QueryStatement"]
    assert "FROM eds-123" in q and "'InvokeModel'" in q and "'Invoke'" in q and "requestParameters" not in q and "responseElements" not in q
    assert assert_botocore_signatures(sm) == 3
    with pytest.raises(ValueError):
        build_lake_query("eds; DROP TABLE x", __import__("datetime").datetime.now())


def test_xray_and_application_signals_catch_non_vpc_external_ai_calls():
    xr = FakeClient({
        "get_service_graph": {"Services": [
            {"ReferenceId": 1, "Name": "chat", "Type": "AWS::Lambda::Function", "Edges": [{"ReferenceId": 2}, {"ReferenceId": 3}]},
            {"ReferenceId": 2, "Name": "api.openai.com", "Type": "remote"},
            {"ReferenceId": 3, "Name": "dynamodb", "Type": "AWS::DynamoDB::Table"}]},
        "get_trace_summaries": {"TraceSummaries": [{"Id": "t1", "HasFault": False, "Http": {"HttpURL": "https://x/?q=" + PROMPT_TEXT}}]},
    })
    sig = FakeClient({
        "list_services": {"ServiceSummaries": [{"KeyAttributes": {"Type": "Service", "Name": "rag-api", "Environment": "prod"}}]},
        "list_service_dependencies": {"ServiceDependencies": [{"DependencyKeyAttributes": {"Type": "RemoteService", "Identifier": "api.anthropic.com"}, "DependencyOperationName": "POST /v1/messages"},
                                                              {"DependencyKeyAttributes": {"Type": "AWS::Resource", "Identifier": "my-table", "ResourceType": "AWS::DynamoDB::Table"}}]},
    })
    sm = FakeSM({"xray": xr, "application-signals": sig})
    cands = [{"workload_id": "wl-chat", "resource_id": "arn:chat", "name": "chat"}, {"workload_id": "wl-rag", "resource_id": "arn:rag", "name": "rag-api"}]
    res = mine_xray_app_signals(as_sm(sm), cands, [R], lookback_hours=6, errors=[])
    deps = {(d["service"], d["dependency"]) for d in res["dependencies"]}
    assert deps == {("chat", "api.openai.com"), ("rag-api", "api.anthropic.com")}
    assert all(d["external"] for d in res["dependencies"]) and res["trace_counts"][0]["traces"] == 1
    assert {e.workload_id for e in res["evidence"]} == {"wl-chat", "wl-rag"} and PROMPT_TEXT not in json.dumps(res, default=str)
    assert 'service("api.openai.com")' in dict(xr.calls)["get_trace_summaries"]["FilterExpression"]
    assert assert_botocore_signatures(sm) == 4


def test_ip_ranges_separate_aws_from_external_destinations():
    doc = {"prefixes": [{"ip_prefix": "52.94.0.0/16", "service": "AMAZON"}, {"ip_prefix": "52.94.10.0/24", "service": "EC2"}],
           "ipv6_prefixes": [{"ipv6_prefix": "2600:1f00::/24", "service": "AMAZON"}]}
    E: list = []
    ranges = load_aws_ip_ranges(E, fetch=lambda: doc)
    assert aws_ip_service("52.94.10.7", ranges) == "EC2" and aws_ip_service("52.94.200.1", ranges) == "AMAZON" and aws_ip_service("104.18.33.45", ranges) is None
    dests = [{"destination": "52.94.10.7", "destination_id": "d1"}, {"destination": "104.18.33.45", "destination_id": "d2", "connection_count": 9},
             {"destination": "10.0.0.5"}, {"destination": "api.openai.com"}]
    non_aws = annotate_non_aws_destinations(dests, ranges)
    assert [d["destination"] for d in non_aws] == ["104.18.33.45"] and dests[0]["aws_owned"] is True and dests[1]["non_aws"] is True
    assert dests[2]["aws_owned"] is None and "aws_owned" not in dests[3]

    def boom() -> dict:
        raise OSError("offline")

    assert load_aws_ip_ranges(E, fetch=boom) == [] and any(e["collector"] == "aws.network.ip_ranges" for e in E)


# --------------------------------------------------------------------------- end to end: discover_aws -> posture -> adapter

def test_discover_aws_end_to_end_with_delta_and_posture():
    from analyzer.benchmark_engine import build_posture_summary
    from analyzer.correlator import correlate_aws_inventory
    from collectors.aws import discover_aws
    from collectors.aws.identity import build_identity_verification
    from config import ConnectorConfig

    sm = _cross_service_sm()
    for k, v in {**_bedrock_clients(), **_agentcore_delta_clients(), **_serverless_clients()}.items():
        sm.clients[k] = v
    sm.clients["sagemaker"] = _sagemaker_delta_client()
    sm.clients["sts"] = FakeClient({"get_caller_identity": {"Account": ACCT, "Arn": f"arn:aws:sts::{ACCT}:assumed-role/R/s"}})
    sm.clients["account"] = FakeClient({"list_regions": {"Regions": [{"RegionName": R, "RegionOptStatus": "ENABLED_BY_DEFAULT"},
                                                                     {"RegionName": "il-central-1", "RegionOptStatus": "ENABLED"}]}})
    sm.clients["eks"].responses.update({"list_clusters": {"clusters": ["ml-cluster"]},
                                        "describe_cluster": {"cluster": {"name": "ml-cluster", "arn": f"arn:aws:eks:{R}:{ACCT}:cluster/ml-cluster", "status": "ACTIVE"}}})
    sm.clients["lambda"].responses["list_functions"] = {"Functions": [{"FunctionName": "chat", "FunctionArn": f"arn:aws:lambda:{R}:{ACCT}:function:chat",
                                                                       "Role": f"arn:aws:iam::{ACCT}:role/chat-role", "Environment": {"Variables": {"OPENAI_API_KEY": SECRET_VALUE}}}]}
    cfg = SimpleNamespace(regions=(R,), role_arn="", external_id="", checkpoint_file="", lookback_hours=1, network_lookback_minutes=5, max_events_per_group=10)
    data = discover_aws(cfg, session_manager=as_sm(sm))
    blob = json.dumps(data, default=str)
    assert SECRET_VALUE not in blob and PROMPT_TEXT not in blob
    inv = data["inventory"]
    assert inv["region_scope"]["skipped_enabled"] == ["il-central-1"] and any(e["collector"] == "aws.region_scope" for e in data["collector_errors"])
    assert inv["bedrock"]["custom_models"] and inv["agentcore"]["harnesses"] and inv["sagemaker"]["hyperpod_clusters"]
    assert inv["serverless_ai"]["state_machines"] and inv["cross_service"]["secret_names"]
    types = {(c["service"], c["resource_type"]) for c in data["candidates"]}
    assert {("bedrock", "custom_model"), ("bedrock", "flow"), ("agentcore", "harness"), ("sagemaker", "hyperpod_cluster"),
            ("stepfunctions", "state_machine"), ("apprunner", "service"), ("eks", "nodegroup"), ("cross_service", "ai_resource")} <= types
    lam = next(c for c in data["candidates"] if c["service"] == "lambda")
    assert "ai_package_detected" in {e["signal_type"] for e in data["evidence_by_workload"][lam["workload_id"]]}
    assert assert_botocore_signatures(sm) > 100

    workloads = correlate_aws_inventory(data)
    rtypes = {w.resource_type for w in workloads}
    assert {"AWS::Bedrock::CustomModel", "AWS::BedrockAgentCore::Harness", "AWS::StepFunctions::StateMachine"} <= rtypes
    cfg_c = ConnectorConfig(tenant_id="", client_id="", client_secret="", subscription_id=ACCT, resource_group="a", location=R)
    summary = build_posture_summary(cfg_c, build_identity_verification({"account_id": ACCT}), workloads, aws_data=data)
    p = summary.aws_posture
    assert p.bedrock.custom_models and p.agentcore.browsers and p.sagemaker.partner_apps and p.compute.state_machines and p.compute.gpu_hosts_count >= 2
    assert p.managed_ai.s3_vector_buckets == [] and p.cross_service.region_scope["source"] == "account"
    assert all(s["value_read"] is False for s in p.cross_service.secret_names) and p.cross_service.ai_spend_14d == 15.75
    assert p.cross_service.uncorrelated_ai_resources and p.cross_service.counts["secret_names"] == 2
    rules = {f["rule"] for f in p.enforcement_findings}
    assert {"AWS-SCOPE-01", "AWS-SECRET-AI-01", "AWS-SPEND-AI-01", "AWS-IAM-AI-01", "AWS-SFN-AI-01"} <= rules
    assert SECRET_VALUE not in p.model_dump_json()


def test_org_merge_keeps_delta_sections_per_account():
    def one(acct: str) -> dict[str, Any]:
        inv = extend_inventory_skeleton({"lambda": [], "bedrock": {"agents": [], "invocation_logging": {}}})
        inv["bedrock"]["custom_models"] = [{"name": f"m-{acct}"}]
        inv["cross_service"]["secret_names"] = [{"name": f"s-{acct}", "value_read": False}]
        inv["region_scope"] = {"enabled": [R], "opt_in": [], "scanned": [R], "skipped_enabled": [], "source": "account"}
        return {"account_id": acct, "regions": [R], "inventory": inv, "candidates": [],
                "logs": {"cloudtrail_lake": {"event_data_stores": [{"name": "eds"}], "invocations": [], "available": True}},
                "network": {"non_aws_destinations": [{"destination": "1.2.3.4"}]}}

    merged = merge_account_results([one("111"), one("222")], [], {"account_id": "111"})
    inv = merged["inventory"]
    assert {m["account_id"] for m in inv["bedrock"]["custom_models"]} == {"111", "222"}
    assert len(inv["cross_service"]["secret_names"]) == 2 and inv["region_scope"]["source"] == "account"
    assert len(merged["logs"]["cloudtrail_lake"]["event_data_stores"]) == 2 and merged["logs"]["cloudtrail_lake"]["available"] is True
    assert {d["account_id"] for d in merged["network"]["non_aws_destinations"]} == {"111", "222"}


def test_external_id_still_required_for_cross_account():
    from collectors.aws import auth as aws_auth

    with pytest.raises(ValueError, match="ExternalId"):
        aws_auth.AWSSessionManager(SimpleNamespace(regions=(R,), profile="", role_arn="arn:aws:iam::1:role/r", external_id="", role_session_name="s"))
