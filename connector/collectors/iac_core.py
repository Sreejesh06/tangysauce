"""Unified, read-only Infrastructure-as-Code (IaC) parser for AI resources.

Parses AI resource declarations across AWS, Azure, and GCP from:
- Terraform HCL (`.tf`), Terraform JSON configuration (`.tf.json`), and
  Terraform plan/state JSON (`terraform show -json` / `terraform plan -json`),
- Azure Bicep (`.bicep`),
- Azure ARM templates (`$schema` containing `deploymentTemplate`),
- AWS CloudFormation YAML/JSON and CDK synthesized templates (`cdk.out/*.template.json`).

Security / privacy invariant:
Only allowlisted AI resource types, resource names (or safe regex patterns for
interpolated names), logical IDs, Terraform addresses, sanitized module source
identifiers, and repo-relative POSIX file paths / line numbers are extracted.
Secret values, env var right-hand sides, prompt/instruction text, parameter
defaults, and raw file contents are never returned or stored.
"""

from __future__ import annotations

import json
import posixpath
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import yaml

from redactor import redact_sensitive_text

# ---------------------------------------------------------------------------
# Canonical AI resource catalog
# ---------------------------------------------------------------------------

# Terraform resource type (lowercase) -> (cloud, canonical_resource_type, name_attrs)
# Note: Generic compute resources (aws_lambda_function, google_cloud_run_*,
# google_cloudfunctions*, azurerm_container_app, etc.) are intentionally omitted
# because they are not AI resources on their own.
_TF_AI_SPECS: dict[str, tuple[str, str, tuple[str, ...]]] = {
    # AWS Bedrock
    "aws_bedrockagent_agent": ("aws", "AWS::Bedrock::Agent", ("agent_name", "name")),
    "aws_bedrockagent_knowledge_base": ("aws", "AWS::Bedrock::KnowledgeBase", ("name",)),
    "aws_bedrock_guardrail": ("aws", "AWS::Bedrock::Guardrail", ("name",)),
    "aws_bedrock_custom_model": ("aws", "AWS::Bedrock::CustomModel", ("custom_model_name", "name")),
    "aws_bedrock_custom_model_deployment": (
        "aws",
        "AWS::Bedrock::CustomModelDeployment",
        ("model_deployment_name", "name"),
    ),
    "aws_bedrock_imported_model": ("aws", "AWS::Bedrock::ImportedModel", ("imported_model_name", "name")),
    "aws_bedrock_provisioned_model_throughput": (
        "aws",
        "AWS::Bedrock::ProvisionedModelThroughput",
        ("provisioned_model_name", "name"),
    ),
    "aws_bedrock_inference_profile": ("aws", "AWS::Bedrock::ApplicationInferenceProfile", ("name",)),
    # UNVERIFIED TF resource name for Bedrock Flow; included alongside verified CFN AWS::Bedrock::Flow.
    "aws_bedrockagent_flow": ("aws", "AWS::Bedrock::Flow", ("name",)),
    "aws_bedrock_flow": ("aws", "AWS::Bedrock::Flow", ("name",)),
    "aws_bedrockagent_prompt": ("aws", "AWS::Bedrock::Prompt", ("name",)),
    # AWS Bedrock AgentCore
    "aws_bedrockagentcore_agent_runtime": (
        "aws",
        "AWS::BedrockAgentCore::Runtime",
        ("agent_runtime_name", "name"),
    ),
    "aws_bedrockagentcore_gateway": ("aws", "AWS::BedrockAgentCore::Gateway", ("name", "gateway_name")),
    "aws_bedrockagentcore_memory": ("aws", "AWS::BedrockAgentCore::Memory", ("name", "memory_name")),
    # UNVERIFIED TF resource name for Bedrock AgentCore PolicyEngine.
    "aws_bedrockagentcore_policy_engine": ("aws", "AWS::BedrockAgentCore::PolicyEngine", ("name",)),
    # AWS SageMaker
    "aws_sagemaker_endpoint": ("aws", "AWS::SageMaker::Endpoint", ("name", "endpoint_name")),
    "aws_sagemaker_model": ("aws", "AWS::SageMaker::Model", ("name", "model_name")),
    "aws_sagemaker_notebook_instance": (
        "aws",
        "AWS::SageMaker::NotebookInstance",
        ("name", "notebook_instance_name"),
    ),
    "aws_sagemaker_domain": ("aws", "AWS::SageMaker::Domain", ("domain_name", "name")),
    "aws_sagemaker_pipeline": (
        "aws",
        "AWS::SageMaker::Pipeline",
        ("pipeline_name", "pipeline_display_name", "name"),
    ),
    "aws_sagemaker_model_package_group": (
        "aws",
        "AWS::SageMaker::ModelPackageGroup",
        ("model_package_group_name", "name"),
    ),
    "aws_sagemaker_cluster": ("aws", "AWS::SageMaker::Cluster", ("cluster_name", "name")),
    "aws_sagemaker_inference_component": (
        "aws",
        "AWS::SageMaker::InferenceComponent",
        ("name", "inference_component_name"),
    ),
    "aws_opensearchserverless_collection": ("aws", "AWS::OpenSearchServerless::Collection", ("name",)),
    "aws_s3vectors_vector_bucket": ("aws", "AWS::S3Vectors::VectorBucket", ("vector_bucket_name", "name")),
    # AWS Managed AI
    "aws_kendra_index": ("aws", "AWS::Kendra::Index", ("name",)),
    "aws_lexv2models_bot": ("aws", "AWS::Lex::Bot", ("name",)),
    "aws_lex_bot": ("aws", "AWS::Lex::Bot", ("name",)),
    "aws_qbusiness_application": ("aws", "AWS::QBusiness::Application", ("display_name", "name")),
    # Azure AI (azurerm provider)
    "azurerm_cognitive_account": ("azure", "Microsoft.CognitiveServices/accounts", ("name",)),
    "azurerm_ai_services": ("azure", "Microsoft.CognitiveServices/accounts", ("name",)),
    "azurerm_cognitive_deployment": ("azure", "Microsoft.CognitiveServices/accounts/deployments", ("name",)),
    "azurerm_cognitive_account_project": ("azure", "Microsoft.CognitiveServices/accounts/projects", ("name",)),
    "azurerm_ai_foundry": ("azure", "Microsoft.MachineLearningServices/workspaces", ("name",)),
    "azurerm_ai_foundry_project": ("azure", "Microsoft.MachineLearningServices/workspaces", ("name",)),
    "azurerm_machine_learning_workspace": ("azure", "Microsoft.MachineLearningServices/workspaces", ("name",)),
    "azurerm_search_service": ("azure", "Microsoft.Search/searchServices", ("name",)),
    "azurerm_bot_service_azure_bot": ("azure", "Microsoft.BotService/botServices", ("name",)),
    "azurerm_bot_channels_registration": ("azure", "Microsoft.BotService/botServices", ("name",)),
    # GCP AI (google provider)
    "google_vertex_ai_endpoint": ("gcp", "google_vertex_ai_endpoint", ("display_name", "name")),
    "google_vertex_ai_reasoning_engine": ("gcp", "google_vertex_ai_reasoning_engine", ("display_name", "name")),
    "google_vertex_ai_index": ("gcp", "google_vertex_ai_index", ("display_name", "name")),
    "google_vertex_ai_index_endpoint": ("gcp", "google_vertex_ai_index_endpoint", ("display_name", "name")),
    "google_vertex_ai_dataset": ("gcp", "google_vertex_ai_dataset", ("display_name", "name")),
    "google_vertex_ai_featurestore": ("gcp", "google_vertex_ai_featurestore", ("name", "display_name")),
    "google_vertex_ai_feature_online_store": (
        "gcp",
        "google_vertex_ai_feature_online_store",
        ("name", "display_name"),
    ),
    "google_discovery_engine_search_engine": (
        "gcp",
        "google_discovery_engine_search_engine",
        ("display_name", "engine_id", "name"),
    ),
    "google_discovery_engine_chat_engine": (
        "gcp",
        "google_discovery_engine_chat_engine",
        ("display_name", "engine_id", "name"),
    ),
    "google_discovery_engine_data_store": (
        "gcp",
        "google_discovery_engine_data_store",
        ("display_name", "data_store_id", "name"),
    ),
    "google_model_armor_template": ("gcp", "google_model_armor_template", ("template_id", "name", "display_name")),
    "google_dialogflow_cx_agent": ("gcp", "google_dialogflow_cx_agent", ("display_name", "name")),
    "google_document_ai_processor": ("gcp", "google_document_ai_processor", ("display_name", "name")),
    "google_workbench_instance": ("gcp", "google_workbench_instance", ("name",)),
    "google_notebooks_instance": ("gcp", "google_notebooks_instance", ("name",)),
}

# CloudFormation resource type -> (canonical_resource_type, name_properties)
_CFN_AI_SPECS: dict[str, tuple[str, tuple[str, ...]]] = {
    "AWS::Bedrock::Agent": ("AWS::Bedrock::Agent", ("AgentName", "Name")),
    "AWS::Bedrock::KnowledgeBase": ("AWS::Bedrock::KnowledgeBase", ("Name",)),
    "AWS::Bedrock::Guardrail": ("AWS::Bedrock::Guardrail", ("Name",)),
    # UNVERIFIED whether AWS CloudFormation exposes AWS::Bedrock::CustomModel directly
    # (vs. ModelCustomizationJob); mapped conservatively for parity with Terraform.
    "AWS::Bedrock::CustomModel": ("AWS::Bedrock::CustomModel", ("ModelName", "CustomModelName", "Name")),
    # UNVERIFIED CFN resource name for ProvisionedModelThroughput; mapped for parity with Terraform.
    "AWS::Bedrock::ProvisionedModelThroughput": (
        "AWS::Bedrock::ProvisionedModelThroughput",
        ("ProvisionedModelName", "Name"),
    ),
    "AWS::Bedrock::ApplicationInferenceProfile": (
        "AWS::Bedrock::ApplicationInferenceProfile",
        ("InferenceProfileName", "Name"),
    ),
    "AWS::Bedrock::InferenceProfile": (
        "AWS::Bedrock::ApplicationInferenceProfile",
        ("InferenceProfileName", "Name"),
    ),
    "AWS::Bedrock::Flow": ("AWS::Bedrock::Flow", ("Name",)),
    "AWS::Bedrock::Prompt": ("AWS::Bedrock::Prompt", ("Name",)),
    "AWS::BedrockAgentCore::Runtime": ("AWS::BedrockAgentCore::Runtime", ("AgentRuntimeName", "Name")),
    "AWS::BedrockAgentCore::Gateway": ("AWS::BedrockAgentCore::Gateway", ("Name", "GatewayName")),
    "AWS::BedrockAgentCore::Memory": ("AWS::BedrockAgentCore::Memory", ("Name", "MemoryName")),
    # UNVERIFIED CFN schema for PolicyEngine; included from design doc guidance.
    "AWS::BedrockAgentCore::PolicyEngine": ("AWS::BedrockAgentCore::PolicyEngine", ("Name",)),
    "AWS::SageMaker::Endpoint": ("AWS::SageMaker::Endpoint", ("EndpointName", "Name")),
    "AWS::SageMaker::Model": ("AWS::SageMaker::Model", ("ModelName", "Name")),
    "AWS::SageMaker::NotebookInstance": ("AWS::SageMaker::NotebookInstance", ("NotebookInstanceName", "Name")),
    "AWS::SageMaker::Domain": ("AWS::SageMaker::Domain", ("DomainName", "Name")),
    "AWS::SageMaker::Pipeline": ("AWS::SageMaker::Pipeline", ("PipelineName", "PipelineDisplayName", "Name")),
    "AWS::SageMaker::ModelPackageGroup": (
        "AWS::SageMaker::ModelPackageGroup",
        ("ModelPackageGroupName", "Name"),
    ),
    "AWS::Kendra::Index": ("AWS::Kendra::Index", ("Name",)),
    "AWS::Lex::Bot": ("AWS::Lex::Bot", ("Name",)),
    "AWS::QBusiness::Application": ("AWS::QBusiness::Application", ("DisplayName", "Name")),
}

# Azure ARM / Bicep resource type (lowercase) -> canonical ARM resource type
_AZURE_AI_TYPES: dict[str, str] = {
    "microsoft.cognitiveservices/accounts": "Microsoft.CognitiveServices/accounts",
    "microsoft.cognitiveservices/accounts/deployments": "Microsoft.CognitiveServices/accounts/deployments",
    "microsoft.cognitiveservices/accounts/projects": "Microsoft.CognitiveServices/accounts/projects",
    "microsoft.machinelearningservices/workspaces": "Microsoft.MachineLearningServices/workspaces",
    "microsoft.machinelearningservices/workspaces/onlineendpoints": (
        "Microsoft.MachineLearningServices/workspaces/onlineEndpoints"
    ),
    "microsoft.search/searchservices": "Microsoft.Search/searchServices",
    "microsoft.botservice/botservices": "Microsoft.BotService/botServices",
}

# GCP Cloud Asset / API type aliases -> canonical google_* type for match_declarations
_GCP_CANONICAL_ALIASES: dict[str, str] = {
    "aiplatform.googleapis.com/endpoint": "google_vertex_ai_endpoint",
    "aiplatform.googleapis.com/reasoningengine": "google_vertex_ai_reasoning_engine",
    "aiplatform.googleapis.com/index": "google_vertex_ai_index",
    "aiplatform.googleapis.com/indexendpoint": "google_vertex_ai_index_endpoint",
    "aiplatform.googleapis.com/dataset": "google_vertex_ai_dataset",
    "aiplatform.googleapis.com/featurestore": "google_vertex_ai_featurestore",
    "aiplatform.googleapis.com/featureonlinestore": "google_vertex_ai_feature_online_store",
    "discoveryengine.googleapis.com/datastore": "google_discovery_engine_data_store",
    "modelarmor.googleapis.com/template": "google_model_armor_template",
    "dialogflow.googleapis.com/agent": "google_dialogflow_cx_agent",
    "documentai.googleapis.com/processor": "google_document_ai_processor",
    "notebooks.googleapis.com/instance": "google_notebooks_instance",
    "run.googleapis.com/service": "run.googleapis.com/Service",
    "cloudfunctions.googleapis.com/function": "cloudfunctions.googleapis.com/Function",
}

# Generic compute catalogs (used ONLY by `parse_compute_iac_files`, never `parse_iac_files`).
_TF_COMPUTE_SPECS: dict[str, tuple[str, str, tuple[str, ...]]] = {
    # AWS
    "aws_lambda_function": ("aws", "AWS::Lambda::Function", ("function_name", "name")),
    "aws_ecs_service": ("aws", "AWS::ECS::Service", ("name",)),
    "aws_ecs_task_definition": ("aws", "AWS::ECS::TaskDefinition", ("family", "name")),
    "aws_eks_cluster": ("aws", "AWS::EKS::Cluster", ("name",)),
    "aws_sfn_state_machine": ("aws", "AWS::StepFunctions::StateMachine", ("name",)),
    "aws_apprunner_service": ("aws", "AWS::AppRunner::Service", ("service_name", "name")),
    # Azure
    "azurerm_container_app": ("azure", "Microsoft.App/containerApps", ("name",)),
    "azurerm_linux_web_app": ("azure", "Microsoft.Web/sites", ("name",)),
    "azurerm_windows_web_app": ("azure", "Microsoft.Web/sites", ("name",)),
    "azurerm_app_service": ("azure", "Microsoft.Web/sites", ("name",)),
    "azurerm_linux_function_app": ("azure", "Microsoft.Web/sites", ("name",)),
    "azurerm_windows_function_app": ("azure", "Microsoft.Web/sites", ("name",)),
    "azurerm_function_app": ("azure", "Microsoft.Web/sites", ("name",)),
    "azurerm_kubernetes_cluster": ("azure", "Microsoft.ContainerService/managedClusters", ("name",)),
    "azurerm_api_management": ("azure", "Microsoft.ApiManagement/service", ("name",)),
    "azurerm_logic_app_workflow": ("azure", "Microsoft.Logic/workflows", ("name",)),
    "azurerm_databricks_workspace": ("azure", "Microsoft.Databricks/workspaces", ("name",)),
    "azurerm_synapse_workspace": ("azure", "Microsoft.Synapse/workspaces", ("name",)),
    # GCP
    "google_cloud_run_service": ("gcp", "run.googleapis.com/Service", ("name",)),
    "google_cloud_run_v2_service": ("gcp", "run.googleapis.com/Service", ("name",)),
    "google_cloudfunctions_function": ("gcp", "cloudfunctions.googleapis.com/Function", ("name",)),
    "google_cloudfunctions2_function": ("gcp", "cloudfunctions.googleapis.com/Function", ("name",)),
    "google_container_cluster": ("gcp", "container.googleapis.com/Cluster", ("name",)),
}

_CFN_COMPUTE_SPECS: dict[str, tuple[str, tuple[str, ...]]] = {
    "AWS::Lambda::Function": ("AWS::Lambda::Function", ("FunctionName", "Name")),
    "AWS::Serverless::Function": ("AWS::Lambda::Function", ("FunctionName", "Name")),
    "AWS::ECS::Service": ("AWS::ECS::Service", ("ServiceName", "Name")),
    "AWS::ECS::TaskDefinition": ("AWS::ECS::TaskDefinition", ("Family", "Name")),
}

_AZURE_COMPUTE_TYPES: dict[str, str] = {
    "microsoft.app/containerapps": "Microsoft.App/containerApps",
    "microsoft.web/sites": "Microsoft.Web/sites",
    "microsoft.containerservice/managedclusters": "Microsoft.ContainerService/managedClusters",
}

# Kubernetes AI CRDs & workload classification
_K8S_AI_CRDS: dict[str, str] = {
    "inferenceservice": "InferenceService",
    "servingruntime": "ServingRuntime",
    "clusterservingruntime": "ClusterServingRuntime",
    "trainedmodel": "TrainedModel",
    "rayservice": "RayService",
    "raycluster": "RayCluster",
    "rayjob": "RayJob",
}

_K8S_WORKLOAD_KINDS: dict[str, str] = {
    "deployment": "Deployment",
    "statefulset": "StatefulSet",
    "daemonset": "DaemonSet",
    "job": "Job",
    "cronjob": "CronJob",
    "pod": "Pod",
}

_K8S_GPU_RESOURCE_KEYS = frozenset(
    {"nvidia.com/gpu", "amd.com/gpu", "google.com/tpu", "habana.ai/gaudi"}
)

_K8S_AI_IMAGE_MARKERS: tuple[str, ...] = (
    "vllm",
    "ollama",
    "text-generation-inference",
    "tritonserver",
    "litellm",
    "sglang",
    "bentoml",
    "localai",
    "llama.cpp",
    "tabbyml",
    "weaviate",
    "qdrant",
    "milvus",
    "chromadb",
)
_K8S_AI_IMAGE_RE = re.compile(
    r"(?:^|[/:_.-])(?:" + "|".join(re.escape(m) for m in _K8S_AI_IMAGE_MARKERS) + r")(?:$|[/:_.-])",
    re.IGNORECASE,
)

# Discovery Engine live type aliases matched safely in `match_declarations`
_GCP_DISCOVERY_ENGINE_FAMILY = frozenset(
    {"google_discovery_engine_search_engine", "google_discovery_engine_chat_engine"}
)

_AI_MODULE_KEYWORDS: tuple[str, ...] = (
    "bedrock",
    "openai",
    "cognitive",
    "vertex",
    "sagemaker",
    "ai-foundry",
    "ai_foundry",
    "aifoundry",
)

_DISCOVERY_ENGINE_PREFIX = "google_discovery_engine_"
_DISCOVERY_ENGINE_ATTRS: tuple[str, ...] = ("display_name", "engine_id", "data_store_id", "name")

_NAME_WILDCARD = "[A-Za-z0-9_.-]+"
_INTERP_SPLIT_RE = re.compile(r"\$\{[^}]+\}|%\{[^}]+\}")
_MAX_RECURSION_DEPTH = 32
_MAX_LOCAL_MODULE_DEPTH = 3

_SAFE_TAG_KEYS = frozenset({
    "owner",
    "team",
    "env",
    "environment",
    "cost_center",
    "service",
    "yor_trace",
    "git_repo",
    "git_org",
    "git_file",
    "git_commit",
    "managed_by",
    "agent",
    "workload",
    "app",
})
_MAX_FOREACH_EXPAND = 32
_FOREACH_TOSET_RE = re.compile(r"toset\s*\(\s*\[([^\]]*)\]\s*\)", re.DOTALL)
_FOREACH_MAP_KEY_RE = re.compile(r"^\s*\"?([A-Za-z0-9._\-]+)\"?\s*=", re.MULTILINE)
_TF_SENSITIVE_IDENT_RE = re.compile(
    r"(?:^|_)(?:"
    r"secrets?|tokens?|passwords?|passwds?|pwd|keys?|credentials?|creds|"
    r"api_?key|access_?key|secret_?key|private_?key|client_?secret|auth_?token|bearer"
    r")(?:_|$)",
    re.IGNORECASE,
)
_TFVARS_SECRET_NAME_RE = re.compile(
    r"(?:secret|token|password|passwd|api[_-]?key|private[_-]?key|client[_-]?secret|"
    r"access[_-]?key|sas[_-]?token|conn[_-]?str|connection[_-]?string|credential)",
    re.IGNORECASE,
)
_SECRET_VALUE_PREFIXES: tuple[str, ...] = ("sk-", "ghp_", "glpat-", "AKIA", "AIza", "-----BEGIN")
_SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_MAX_TFVARS_ALT_VALUES = 8
_TF_META_SKIP_KEYS = frozenset({"source", "version", "providers", "depends_on", "count", "for_each"})


# ---------------------------------------------------------------------------
# Shared normalization & declaration builders
# ---------------------------------------------------------------------------


def _normalize_posix_path(path: str) -> str:
    """Normalize a repo-relative path to POSIX form without leading slashes or `./`."""
    cleaned = str(path or "").strip().replace("\\", "/")
    # Strip Windows drive prefix such as C:/ if passed
    cleaned = re.sub(r"^[A-Za-z]:/", "", cleaned)
    cleaned = re.sub(r"/+", "/", cleaned)
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("/")
    return cleaned


def _make_declaration(
    *,
    cloud: str,
    canonical_resource_type: str,
    iac_format: str,
    source_type: str,
    name: str,
    name_pattern: str,
    resolved: bool,
    logical_id: str,
    address: str,
    file_path: str,
    line: int | None,
    repo_url: str,
    commit_sha: str,
    tags: dict[str, str] | None = None,
    is_dynamic_collection: bool = False,
    security_posture: dict[str, bool] | None = None,
    resource_id_hint: str = "",
    region_or_location: str = "",
    account_or_project_hint: str = "",
    parent_ref: str = "",
    model_name: str = "",
    custom_subdomain_name: str = "",
) -> dict[str, Any]:
    clean_name, _ = redact_sensitive_text(name) if isinstance(name, str) else (name, 0)
    decl: dict[str, Any] = {
        "cloud": cloud,
        "canonical_resource_type": canonical_resource_type,
        "iac_format": iac_format,
        "source_type": source_type,
        "name": clean_name,
        "name_pattern": name_pattern,
        "resolved": resolved,
        "logical_id": logical_id,
        "address": address,
        "file_path": file_path,
        "line": line,
        "repo_url": repo_url,
        "commit_sha": commit_sha,
    }
    if tags:
        clean_tags = {
            k: (redact_sensitive_text(v)[0] if isinstance(v, str) else v)
            for k, v in tags.items()
        }
        decl["tags"] = clean_tags
        decl["owner_hint"] = redact_sensitive_text(clean_tags.get("owner", ""))[0]
        decl["team_hint"] = redact_sensitive_text(clean_tags.get("team", ""))[0]
    if is_dynamic_collection:
        decl["is_dynamic_collection"] = True
    if security_posture:
        clean_posture = {str(k): bool(v) for k, v in security_posture.items() if isinstance(v, bool)}
        if clean_posture:
            decl["security_posture"] = clean_posture
    for opt_key, opt_val in (
        ("resource_id_hint", resource_id_hint),
        ("region_or_location", region_or_location),
        ("account_or_project_hint", account_or_project_hint),
        ("parent_ref", parent_ref),
        ("model_name", model_name),
        ("custom_subdomain_name", custom_subdomain_name),
    ):
        if isinstance(opt_val, str) and opt_val.strip():
            decl[opt_key] = redact_sensitive_text(opt_val.strip())[0]
    return decl


def _extract_static_foreach_keys(raw_for_each: Any) -> list[str]:
    """Extract bounded static literal keys from `for_each = toset([...])` or `{ k = ... }`."""
    if raw_for_each is None:
        return []
    keys: list[str] = []
    if isinstance(raw_for_each, dict):
        for k in raw_for_each.keys():
            ks = str(k).strip()
            if _SAFE_IDENT_RE.match(ks):
                keys.append(ks)
    elif isinstance(raw_for_each, list):
        for item in raw_for_each:
            if isinstance(item, str) and _SAFE_IDENT_RE.match(item.strip()):
                keys.append(item.strip())
    elif isinstance(raw_for_each, str):
        s = raw_for_each.strip()
        m = _FOREACH_TOSET_RE.search(s)
        if m:
            for qm in re.finditer(r"[\"']([A-Za-z0-9._\-]+)[\"']", m.group(1)):
                keys.append(qm.group(1))
        elif s.startswith("{") and s.endswith("}"):
            inner = s[1:-1]
            for km in _FOREACH_MAP_KEY_RE.finditer(inner):
                cand = km.group(1)
                if _SAFE_IDENT_RE.match(cand):
                    keys.append(cand)
    deduped: list[str] = []
    seen: set[str] = set()
    for k in keys:
        if k not in seen:
            seen.add(k)
            deduped.append(k)
        if len(deduped) >= _MAX_FOREACH_EXPAND:
            break
    return deduped


def _extract_tf_scalar_attr(
    attrs: Mapping[str, Any],
    keys: tuple[str, ...],
    *,
    ctx_vars: dict[str, str] | None = None,
    ctx_locals: dict[str, str] | None = None,
    ctx_partial_locals: dict[str, str] | None = None,
    from_hcl: bool = True,
) -> str:
    for key in keys:
        raw = attrs.get(key)
        if not raw or not isinstance(raw, str):
            continue
        cleaned = raw.strip()
        if not cleaned:
            continue
        if cleaned.startswith('"') and cleaned.endswith('"') and len(cleaned) >= 2:
            cleaned = cleaned[1:-1]
        if "${" in cleaned or cleaned.startswith(("var.", "local.")):
            if from_hcl and ctx_vars is not None and ctx_locals is not None and ctx_partial_locals is not None:
                val, _, ok = _resolve_tf_expr_with_ctx(cleaned, ctx_vars, ctx_locals, ctx_partial_locals, {})
                if ok and val and "${" not in val:
                    return val.strip()
            continue
        if re.match(r"^[A-Za-z0-9._:/\-]+$", cleaned):
            return cleaned
    return ""


def _lookup_tf_spec(tf_type: str, *, compute_only: bool = False) -> tuple[str, str, tuple[str, ...]] | None:
    low = tf_type.strip().lower()
    if compute_only:
        return _TF_COMPUTE_SPECS.get(low)
    if low in _TF_AI_SPECS:
        return _TF_AI_SPECS[low]
    if low.startswith(_DISCOVERY_ENGINE_PREFIX):
        return ("gcp", low, _DISCOVERY_ENGINE_ATTRS)
    return None


def _lookup_cfn_spec(cfn_type: str, *, compute_only: bool = False) -> tuple[str, tuple[str, ...]] | None:
    if compute_only:
        return _CFN_COMPUTE_SPECS.get(cfn_type)
    return _CFN_AI_SPECS.get(cfn_type)


def _lookup_azure_type(full_type: str, *, compute_only: bool = False) -> str | None:
    low = full_type.lower()
    if compute_only:
        return _AZURE_COMPUTE_TYPES.get(low)
    return _AZURE_AI_TYPES.get(low)


_K8S_API_VERSION_RE = re.compile(r"^v\d+(?:(?:alpha|beta)\d*)?$", re.IGNORECASE)
_K8S_HOSTED_CLOUDS = frozenset({"kubernetes", "aws", "azure", "gcp"})


def _canonicalize_k8s_api_version_kind(raw: str) -> str | None:
    """Return `kubernetes/<CanonicalKind>` for explicit K8s `apiVersion/Kind` spellings."""
    if not raw or "/" not in raw:
        return None
    low = raw.lower()
    if low.startswith(("microsoft.", "aws::")) or ".googleapis.com/" in low:
        return None
    parts = [p.strip() for p in raw.split("/")]
    if len(parts) == 2:
        version_part, kind_part = parts
        if not _K8S_API_VERSION_RE.fullmatch(version_part):
            return None
    elif len(parts) == 3:
        group_part, version_part, kind_part = parts
        if not group_part or not _K8S_API_VERSION_RE.fullmatch(version_part):
            return None
    else:
        return None
    kind_low = kind_part.lower()
    if kind_low in _K8S_AI_CRDS:
        return f"kubernetes/{_K8S_AI_CRDS[kind_low]}"
    if kind_low in _K8S_WORKLOAD_KINDS:
        return f"kubernetes/{_K8S_WORKLOAD_KINDS[kind_low]}"
    return None


def _canonicalize_resource_type(resource_type: str, *, cloud: str = "") -> str:
    """Resolve TF, CFN, ARM/Bicep, K8s, or canonical spellings to one canonical resource type."""
    raw = str(resource_type or "").strip()
    if not raw:
        return ""
    if raw == "terraform_module":
        return "terraform_module"
    low = raw.lower()
    cloud_low = cloud.lower()

    if cloud_low == "kubernetes" or low.startswith("kubernetes/"):
        kind_part = raw.rsplit("/", 1)[-1]
        kind_low = kind_part.lower()
        if kind_low in _K8S_AI_CRDS:
            return f"kubernetes/{_K8S_AI_CRDS[kind_low]}"
        if kind_low in _K8S_WORKLOAD_KINDS:
            return f"kubernetes/{_K8S_WORKLOAD_KINDS[kind_low]}"
        return f"kubernetes/{kind_part}"

    if low in _AZURE_AI_TYPES:
        return _AZURE_AI_TYPES[low]
    if low in _AZURE_COMPUTE_TYPES:
        return _AZURE_COMPUTE_TYPES[low]
    if raw in _CFN_AI_SPECS:
        return _CFN_AI_SPECS[raw][0]
    if raw in _CFN_COMPUTE_SPECS:
        return _CFN_COMPUTE_SPECS[raw][0]
    for cfn_map in (_CFN_AI_SPECS, _CFN_COMPUTE_SPECS):
        for cfn_key, (canon, _props) in cfn_map.items():
            if cfn_key.lower() == low:
                return canon
    tf_spec = _lookup_tf_spec(low) or _lookup_tf_spec(low, compute_only=True)
    if tf_spec is not None:
        return tf_spec[1]
    if low in _GCP_CANONICAL_ALIASES:
        return _GCP_CANONICAL_ALIASES[low]
    k8s_canon = _canonicalize_k8s_api_version_kind(raw)
    if k8s_canon is not None:
        return k8s_canon
    if cloud_low == "aws":
        if low in {"aws-kendra-index", "kendra:index", "aws::kendra::index"}:
            return "AWS::Kendra::Index"
        if low in {"aws-lex-bot", "lex:bot", "aws::lex::bot"}:
            return "AWS::Lex::Bot"
    if cloud_low == "azure":
        return low
    return raw


def _escape_pattern_literal(text: str) -> str:
    """Escape regex metacharacters in a literal segment while keeping plain `-` readable."""
    return re.escape(text).replace(r"\-", "-")


def _build_template_pattern(
    template: str,
    var_patterns: dict[str, list[str]] | None = None,
) -> str:
    """Convert a string containing `${...}` / `%{...}` into an anchored regex.

    When `var_patterns` supplies safe identifier choices for `${var.<name>}`,
    those tokens compile to `(?:a|b)` alternations; other interpolations compile
    to `_NAME_WILDCARD`. Returns `""` when the template has no static literal
    anchor (e.g. `"${var.name}"`) so an unconstrained wildcard cannot match
    unrelated resources.
    """
    tokens = _INTERP_SPLIT_RE.findall(template)
    parts = _INTERP_SPLIT_RE.split(template)
    if len(parts) <= 1 or not any(parts):
        return ""
    patterns_map = var_patterns or {}
    uses_alternation = any(
        (rm := _TF_INTERP_REF_RE.fullmatch(tok)) is not None
        and rm.group(1) == "var"
        and rm.group(2) in patterns_map
        for tok in tokens
    )
    esc = _escape_pattern_literal if uses_alternation else re.escape
    out: list[str] = ["^"]
    for idx, part in enumerate(parts):
        out.append(esc(part))
        if idx < len(tokens):
            tok = tokens[idx]
            rm = _TF_INTERP_REF_RE.fullmatch(tok)
            if rm and rm.group(1) == "var" and rm.group(2) in patterns_map:
                choices = patterns_map[rm.group(2)]
                out.append("(?:" + "|".join(_escape_pattern_literal(c) for c in choices) + ")")
            else:
                out.append(_NAME_WILDCARD)
    out.append("$")
    return "".join(out)


def _sanitize_module_source(source: str) -> str:
    """Strip credentials and query parameters from module source strings."""
    cleaned = source.strip()
    if "://" in cleaned:
        prefix = ""
        url_part = cleaned
        if "::" in cleaned and cleaned.index("::") < cleaned.index("://"):
            prefix, url_part = cleaned.split("::", 1)
            prefix += "::"
        try:
            parts = urlsplit(url_part)
            host = parts.hostname or ""
            if parts.port:
                host = f"{host}:{parts.port}"
            sanitized = urlunsplit((parts.scheme, host, parts.path, "", ""))
            return f"{prefix}{sanitized}"
        except ValueError:
            # Unparseable URL (e.g. a non-numeric port): never fall back to the raw string,
            # which may carry `user:token@`. Keep only what follows the last `@`.
            url_part = url_part.rsplit("@", 1)[-1] if "@" in url_part else url_part
            return f"{prefix}{url_part.split('?', 1)[0].split('#', 1)[0]}"
    # Strip any query/fragment parameters on non-URL module sources (e.g., git::...?ref=...)
    return cleaned.split("?", 1)[0].split("#", 1)[0]


def _infer_module_cloud(source: str) -> str:
    low = source.lower()
    if any(k in low for k in ("bedrock", "sagemaker", "terraform-aws", "/aws", "aws-")):
        return "aws"
    if any(k in low for k in ("vertex", "discovery-engine", "model-armor", "terraform-google", "/google", "gcp")):
        return "gcp"
    return "azure"


# ---------------------------------------------------------------------------
# Terraform HCL, .tf.json, and Plan JSON parsing
# ---------------------------------------------------------------------------

_TF_RESOURCE_HEAD_RE = re.compile(r'^\s*resource\s+"([A-Za-z0-9_]+)"\s+"([^"]+)"\s*\{')
_TF_MODULE_HEAD_RE = re.compile(r'^\s*module\s+"([^"]+)"\s*\{')
_TF_VARIABLE_HEAD_RE = re.compile(r'^\s*variable\s+"([^"]+)"\s*\{')
_TF_LOCALS_HEAD_RE = re.compile(r"^\s*locals\s*\{")
_TF_ATTR_ASSIGN_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$")
_TF_MAP_ENTRY_RE = re.compile(r'^\s*(?:"([^"]+)"|([A-Za-z_][A-Za-z0-9_-]*))\s*=\s*(.+)$')
_TF_HEREDOC_RE = re.compile(r"<<-?\s*([A-Za-z_][A-Za-z0-9_]*)\s*$")
_TF_FORMAT_RE = re.compile(r"^format\((.+)\)$", re.DOTALL)
_TF_JOIN_RE = re.compile(r"^join\((.+)\)$", re.DOTALL)
_TF_VAR_REF_RE = re.compile(r"^var\.([A-Za-z_][A-Za-z0-9_]*)$")
_TF_LOCAL_REF_RE = re.compile(r"^local\.([A-Za-z_][A-Za-z0-9_]*)$")
_TF_INTERP_REF_RE = re.compile(r"\$\{\s*(var|local)\.([A-Za-z_][A-Za-z0-9_]*)\s*\}")


def _is_sensitive_tf_ident(name: str) -> bool:
    """Return True if a Terraform variable/local identifier looks secret or sensitive."""
    cleaned = str(name or "").strip()
    if not cleaned:
        return True
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", cleaned)
    return bool(_TF_SENSITIVE_IDENT_RE.search(snake) or _TFVARS_SECRET_NAME_RE.search(cleaned))


def _is_safe_scalar_value(val: Any) -> bool:
    """Return True only for safe scalar strings or booleans with no secret markers."""
    if isinstance(val, bool):
        return True
    if not isinstance(val, str):
        return False
    cleaned = val.strip()
    if not cleaned or "${" in cleaned or "%{" in cleaned:
        return False
    if cleaned.startswith(_SECRET_VALUE_PREFIXES):
        return False
    redacted, count = redact_sensitive_text(cleaned)
    if count > 0 or redacted != cleaned:
        return False
    return True


def _unescape_hcl_quoted(raw: str) -> str:
    return raw.replace('\\"', '"').replace("\\\\", "\\")


def _parse_tfvars_hcl(text: str) -> dict[str, str | bool]:
    """Parse top-level safe scalar string/boolean assignments from a `.tfvars` file."""
    out: dict[str, str | bool] = {}
    lines = text.splitlines()
    i = 0
    n = len(lines)
    depth = 0
    bracket_depth = 0
    in_block_comment = False
    heredoc_delim: str | None = None

    while i < n:
        line = lines[i]
        if heredoc_delim is not None:
            if line.strip() == heredoc_delim:
                heredoc_delim = None
            i += 1
            continue
        if in_block_comment:
            _, in_block_comment = _hcl_brace_delta(line, in_block_comment)
            i += 1
            continue

        if depth == 0 and bracket_depth == 0:
            am = _TF_ATTR_ASSIGN_RE.match(line)
            if am:
                vname = am.group(1)
                rhs_raw = _strip_hcl_line_comment(am.group(2)).strip()
                hm = _TF_HEREDOC_RE.search(rhs_raw)
                if hm:
                    heredoc_delim = hm.group(1)
                    i += 1
                    continue
                if not _is_sensitive_tf_ident(vname):
                    low_rhs = rhs_raw.lower()
                    if low_rhs in ("true", "false"):
                        out[vname] = low_rhs == "true"
                    else:
                        qm = re.fullmatch(r'"((?:[^"\\]|\\.)*)"', rhs_raw)
                        if qm:
                            val = _unescape_hcl_quoted(qm.group(1)).strip()
                            if _is_safe_scalar_value(val):
                                out[vname] = val

        b_delta, in_block_comment = _hcl_brace_delta(line, in_block_comment)
        depth = max(0, depth + b_delta)
        stripped = _strip_hcl_line_comment(line)
        in_str = False
        esc = False
        for ch in stripped:
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]":
                bracket_depth = max(0, bracket_depth - 1)
        i += 1
    return out


def _parse_tfvars_json(doc: dict[str, Any]) -> dict[str, str | bool]:
    """Parse safe scalar string/boolean entries from a `.tfvars.json` object."""
    out: dict[str, str | bool] = {}
    for k, v in doc.items():
        vname = str(k).strip()
        if _is_sensitive_tf_ident(vname):
            continue
        if isinstance(v, bool):
            out[vname] = v
        elif isinstance(v, str):
            val = v.strip()
            if _is_safe_scalar_value(val):
                out[vname] = val
    return out


def _classify_tfvars_filename(file_path: str) -> tuple[int, str] | None:
    """Return `(tier, sort_key)` for tfvars files, or `None` if not a tfvars file.

    Tiers:
    - 1: `terraform.tfvars`
    - 2: `terraform.tfvars.json`
    - 3: `*.auto.tfvars`
    - 4: `*.auto.tfvars.json`
    - 5: named `<env>.tfvars` / `<env>.tfvars.json`
    """
    base = posixpath.basename(file_path).lower()
    if base == "terraform.tfvars":
        return (1, base)
    if base == "terraform.tfvars.json":
        return (2, base)
    if base.endswith(".auto.tfvars"):
        return (3, base)
    if base.endswith(".auto.tfvars.json"):
        return (4, base)
    if base.endswith(".tfvars") or base.endswith(".tfvars.json"):
        return (5, base)
    return None


def _parse_hcl_bool_expr(raw_expr: str, ctx_bool_vars: dict[str, bool] | None = None) -> bool | None:
    expr = _strip_hcl_line_comment(raw_expr).strip().rstrip(",")
    low = expr.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    vm = _TF_VAR_REF_RE.match(expr)
    if vm and ctx_bool_vars and vm.group(1) in ctx_bool_vars:
        return ctx_bool_vars[vm.group(1)]
    return None


def _extract_tf_bool_signal(raw_expr: str) -> bool | tuple[str, str] | None:
    """Extract a strict boolean, `("var", name)`, or `("neg_var", name)` reference without retaining raw strings."""
    expr = _strip_hcl_line_comment(raw_expr).strip().rstrip(",")
    negated = False
    while expr.startswith("!"):
        negated = not negated
        expr = expr[1:].strip()
    low = expr.lower()
    if low == "true":
        return not negated
    if low == "false":
        return negated
    vm = _TF_VAR_REF_RE.match(expr)
    if vm and not _is_sensitive_tf_ident(vm.group(1)):
        sig: bool | tuple[str, str] = ("var", vm.group(1))
        return _negate_bool_signal(sig) if negated else sig
    return None


def _extract_tf_var_ref_ident(raw_expr: Any, *, from_hcl: bool) -> str | None:
    """Return `<ident>` for a non-sensitive `var.<ident>` reference (HCL or JSON)."""
    if not isinstance(raw_expr, str):
        return None
    if from_hcl:
        s = _strip_hcl_line_comment(raw_expr).strip().rstrip(",")
        if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
            inner_q = s[1:-1].strip()
            if not (inner_q.startswith("${") and inner_q.endswith("}") and inner_q.count("${") == 1):
                return None
            s = inner_q[2:-1].strip()
        elif s.startswith("${") and s.endswith("}") and s.count("${") == 1:
            s = s[2:-1].strip()
    else:
        s = raw_expr.strip()
        if s.startswith("${") and s.endswith("}") and s.count("${") == 1:
            s = s[2:-1].strip()
    vm = _TF_VAR_REF_RE.match(s)
    if vm and not _is_sensitive_tf_ident(vm.group(1)):
        return vm.group(1)
    return None


def _negate_bool_signal(sig: bool | tuple[str, str] | None) -> bool | tuple[str, str] | None:
    if sig is None:
        return None
    if isinstance(sig, bool):
        return not sig
    kind, ident = sig
    return ("neg_var", ident) if kind == "var" else ("var", ident)


def _resolve_bool_signal(
    sig: bool | tuple[str, str],
    ctx_bool_vars: dict[str, bool],
) -> bool | None:
    if isinstance(sig, bool):
        return sig
    kind, ident = sig
    if ident not in ctx_bool_vars:
        return None
    val = ctx_bool_vars[ident]
    return (not val) if kind == "neg_var" else val


def _extract_tf_posture_from_json(
    attrs: dict[str, Any],
    ctx_bool_vars: dict[str, bool] | None = None,
) -> dict[str, bool]:
    """Extract explicitly declared hardened/weakened boolean controls from a TF JSON/plan map."""
    posture: dict[str, bool] = {}
    bvars = ctx_bool_vars or {}

    def _resolve_json_bool(val: Any) -> bool | None:
        if isinstance(val, bool):
            return val
        if isinstance(val, str):
            s = val.strip()
            if s.startswith("${") and s.endswith("}") and s.count("${") == 1:
                sig = _extract_tf_bool_signal(s[2:-1].strip())
                if sig is not None:
                    return _resolve_bool_signal(sig, bvars)
        return None

    def _non_empty_ref(val: Any) -> bool:
        return isinstance(val, str) and bool(val.strip())

    def _unwrap_block(val: Any) -> dict[str, Any] | None:
        if isinstance(val, dict):
            return val
        if isinstance(val, list) and val and isinstance(val[0], dict):
            return val[0]
        return None

    # local_auth_disabled
    if "local_auth_enabled" in attrs:
        b = _resolve_json_bool(attrs["local_auth_enabled"])
        if b is not None:
            posture["local_auth_disabled"] = not b
    elif "disable_local_auth" in attrs:
        b = _resolve_json_bool(attrs["disable_local_auth"])
        if b is not None:
            posture["local_auth_disabled"] = b
    elif "local_auth_disabled" in attrs:
        b = _resolve_json_bool(attrs["local_auth_disabled"])
        if b is not None:
            posture["local_auth_disabled"] = b

    # public_network_access_disabled
    if "public_network_access_enabled" in attrs:
        b = _resolve_json_bool(attrs["public_network_access_enabled"])
        if b is not None:
            posture["public_network_access_disabled"] = not b
    elif isinstance(attrs.get("public_network_access"), str):
        low = attrs["public_network_access"].strip().lower()
        if low == "disabled":
            posture["public_network_access_disabled"] = True
        elif low == "enabled":
            posture["public_network_access_disabled"] = False
    elif isinstance(attrs.get("direct_internet_access"), str):
        low = attrs["direct_internet_access"].strip().lower()
        if low == "disabled":
            posture["public_network_access_disabled"] = True
        elif low == "enabled":
            posture["public_network_access_disabled"] = False
    elif isinstance(attrs.get("app_network_access_type"), str):
        low = attrs["app_network_access_type"].strip().lower()
        if low == "vpconly":
            posture["public_network_access_disabled"] = True
        elif low == "publicinternetonly":
            posture["public_network_access_disabled"] = False
    elif "endpoint_public_access" in attrs:
        b = _resolve_json_bool(attrs["endpoint_public_access"])
        if b is not None:
            posture["public_network_access_disabled"] = not b
    elif isinstance(attrs.get("ingress"), str):
        low = attrs["ingress"].strip().upper()
        if low == "INGRESS_TRAFFIC_INTERNAL_ONLY":
            posture["public_network_access_disabled"] = True
        elif low == "INGRESS_TRAFFIC_ALL":
            posture["public_network_access_disabled"] = False
    elif isinstance(attrs.get("ingress_settings"), str):
        low = attrs["ingress_settings"].strip().upper()
        if low == "ALLOW_INTERNAL_ONLY":
            posture["public_network_access_disabled"] = True
        elif low == "ALLOW_ALL":
            posture["public_network_access_disabled"] = False
    elif (ingress_blk := _unwrap_block(attrs.get("ingress"))) is not None and "external_enabled" in ingress_blk:
        b = _resolve_json_bool(ingress_blk["external_enabled"])
        if b is not None:
            posture["public_network_access_disabled"] = not b

    # guardrail_attached
    guard_blk = _unwrap_block(attrs.get("guardrail_configuration"))
    if guard_blk and _non_empty_ref(guard_blk.get("guardrail_identifier")):
        posture["guardrail_attached"] = True
    elif _non_empty_ref(attrs.get("guardrail_identifier")) or _non_empty_ref(attrs.get("rai_policy_name")):
        posture["guardrail_attached"] = True

    # network_isolated
    vpc_cfg = _unwrap_block(attrs.get("vpc_config"))
    if vpc_cfg and isinstance(vpc_cfg.get("subnet_ids"), list) and vpc_cfg["subnet_ids"]:
        posture["network_isolated"] = True
    elif _non_empty_ref(attrs.get("subnet_id")) or _non_empty_ref(attrs.get("vpc_id")):
        posture["network_isolated"] = True
    elif _non_empty_ref(attrs.get("network")) or _non_empty_ref(attrs.get("vpc_connector")):
        posture["network_isolated"] = True
    else:
        for bkey in ("private_cluster_enabled", "enable_private_endpoint", "private_endpoint_enabled"):
            if bkey in attrs:
                b = _resolve_json_bool(attrs[bkey])
                if b is not None:
                    posture["network_isolated"] = b
                    break
        if "network_isolated" not in posture:
            nacls = _unwrap_block(attrs.get("network_acls"))
            if nacls and str(nacls.get("default_action") or "").strip().lower() == "deny":
                posture["network_isolated"] = True
            psc = _unwrap_block(attrs.get("private_service_connect_config"))
            if psc and psc.get("enable_private_service_connect") is True:
                posture["network_isolated"] = True
            psc_if = _unwrap_block(attrs.get("psc_interface_config"))
            if psc_if and _non_empty_ref(psc_if.get("network_attachment")):
                posture["network_isolated"] = True
            vpc_acc = _unwrap_block(attrs.get("vpc_access"))
            if vpc_acc and (
                _non_empty_ref(vpc_acc.get("connector"))
                or (isinstance(vpc_acc.get("network_interfaces"), list) and vpc_acc["network_interfaces"])
            ):
                posture["network_isolated"] = True

    # cmk_encrypted
    if (
        _non_empty_ref(attrs.get("kms_key_id"))
        or _non_empty_ref(attrs.get("kms_key_arn"))
        or _non_empty_ref(attrs.get("customer_encryption_key_arn"))
        or _non_empty_ref(attrs.get("customer_managed_key_arn"))
        or _non_empty_ref(attrs.get("kms_key_name"))
    ):
        posture["cmk_encrypted"] = True
    elif _unwrap_block(attrs.get("customer_managed_key")) is not None:
        posture["cmk_encrypted"] = True
    else:
        enc_blk = _unwrap_block(attrs.get("encryption"))
        if enc_blk and _non_empty_ref(enc_blk.get("key_vault_key_id")):
            posture["cmk_encrypted"] = True
        enc_spec = _unwrap_block(attrs.get("encryption_spec"))
        if enc_spec and _non_empty_ref(enc_spec.get("kms_key_name")):
            posture["cmk_encrypted"] = True

    return posture


def _normalize_tag_key(raw_key: str) -> str:
    return raw_key.strip().strip('"').strip("'").lower().replace("-", "_")


def _normalize_k8s_tag_key(raw_key: str) -> str:
    cleaned = raw_key.strip().strip('"').strip("'")
    if "/" in cleaned:
        cleaned = cleaned.rsplit("/", 1)[-1]
    return _normalize_tag_key(cleaned)


def _sanitize_safe_tag_value(raw: Any) -> str | None:
    """Return a trimmed tag value only if it passes redaction unchanged and has no secret markers."""
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if cleaned.startswith(_SECRET_VALUE_PREFIXES):
        return None
    redacted, count = redact_sensitive_text(cleaned)
    if count > 0 or redacted != cleaned:
        return None
    return cleaned


def _strip_hcl_line_comment(text: str) -> str:
    """Strip trailing `#` or `//` comment outside double-quoted strings."""
    in_str = False
    esc = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if esc:
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == '"':
            in_str = not in_str
        elif not in_str:
            if ch == "#":
                return text[:i].rstrip()
            if ch == "/" and i + 1 < n and text[i + 1] == "/":
                return text[:i].rstrip()
        i += 1
    return text.rstrip()


def _hcl_paren_delta(line: str) -> int:
    """Compute parenthesis depth delta for an HCL line (after comment stripping), ignoring strings."""
    delta = 0
    in_str = False
    esc = False
    for ch in line:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "(":
            delta += 1
        elif ch == ")":
            delta -= 1
    return delta


def _hcl_brace_delta(line: str, in_block_comment: bool) -> tuple[int, bool]:
    """Compute brace depth delta for an HCL line, ignoring strings and comments."""
    depth = 0
    in_str = False
    esc = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        nxt = line[i + 1] if i + 1 < n else ""
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == "#":
            break
        if ch == "/" and nxt == "/":
            break
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        i += 1
    return depth, in_block_comment


def _split_hcl_delimited(text: str, delim: str) -> list[str]:
    """Split HCL text on `delim` outside strings, parens, brackets, and braces."""
    parts: list[str] = []
    cur: list[str] = []
    in_str = False
    esc = False
    p_depth = 0
    b_depth = 0
    c_depth = 0
    for ch in text:
        if in_str:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
            cur.append(ch)
        elif ch == "(":
            p_depth += 1
            cur.append(ch)
        elif ch == ")":
            p_depth = max(0, p_depth - 1)
            cur.append(ch)
        elif ch == "[":
            b_depth += 1
            cur.append(ch)
        elif ch == "]":
            b_depth = max(0, b_depth - 1)
            cur.append(ch)
        elif ch == "{":
            c_depth += 1
            cur.append(ch)
        elif ch == "}":
            c_depth = max(0, c_depth - 1)
            cur.append(ch)
        elif ch == delim and p_depth == 0 and b_depth == 0 and c_depth == 0:
            item = "".join(cur).strip()
            if item:
                parts.append(item)
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_hcl_inline_map(raw_expr: str) -> dict[str, str]:
    expr = _strip_hcl_line_comment(raw_expr).strip().rstrip(",")
    if not (expr.startswith("{") and expr.endswith("}")):
        return {}
    inner = expr[1:-1].strip()
    out: dict[str, str] = {}
    for entry in _split_hcl_delimited(inner, ","):
        for sub in _split_hcl_delimited(entry, "\n"):
            m = _TF_MAP_ENTRY_RE.match(sub)
            if m:
                k = m.group(1) or m.group(2)
                out[k] = m.group(3).strip()
    return out


def _resolve_tf_expr_with_ctx(
    raw_expr: str,
    ctx_vars: dict[str, str] | None = None,
    ctx_locals: dict[str, str] | None = None,
    ctx_partial_locals: dict[str, str] | None = None,
    ctx_var_patterns: dict[str, list[str]] | None = None,
) -> tuple[str, str, bool]:
    expr = _strip_hcl_line_comment(raw_expr).strip().rstrip(",")
    if not expr:
        return "", "", False

    vars_map = ctx_vars or {}
    locals_map = ctx_locals or {}
    partial_map = ctx_partial_locals or {}
    var_pats = ctx_var_patterns or {}

    vm = _TF_VAR_REF_RE.match(expr)
    if vm:
        vname = vm.group(1)
        if vname in vars_map:
            val = vars_map[vname]
            return (val, "", True) if val else ("", "", False)
        return "", "", False

    lm = _TF_LOCAL_REF_RE.match(expr)
    if lm:
        lname = lm.group(1)
        if lname in locals_map:
            val = locals_map[lname]
            return (val, "", True) if val else ("", "", False)
        if lname in partial_map:
            return "", _build_template_pattern(partial_map[lname], var_pats), False
        return "", "", False

    m = re.fullmatch(r'"((?:[^"\\]|\\.)*)"', expr)
    if m:
        val = m.group(1)
        if not val:
            return "", "", False
        if "${" in val or "%{" in val:
            def _sub_ref(rm: re.Match[str]) -> str:
                kind, ident = rm.group(1), rm.group(2)
                if kind == "var" and ident in vars_map:
                    return vars_map[ident]
                if kind == "local":
                    if ident in locals_map:
                        return locals_map[ident]
                    if ident in partial_map:
                        return partial_map[ident]
                return rm.group(0)

            substituted = _TF_INTERP_REF_RE.sub(_sub_ref, val)
            if "${" in substituted or "%{" in substituted:
                return "", _build_template_pattern(substituted, var_pats), False
            return substituted, "", True
        return val, "", True

    fm = _TF_FORMAT_RE.match(expr)
    if fm:
        args = _split_hcl_delimited(fm.group(1), ",")
        if args:
            fmt_match = re.fullmatch(r'"((?:[^"\\]|\\.)*)"', args[0].strip())
            if fmt_match:
                fmt_str = fmt_match.group(1)
                arg_vals: list[str] = []
                for raw_arg in args[1:]:
                    av, _, ok = _resolve_tf_expr_with_ctx(raw_arg, vars_map, locals_map, partial_map, var_pats)
                    if ok:
                        arg_vals.append(av)
                    else:
                        arg_vm = _TF_VAR_REF_RE.match(_strip_hcl_line_comment(raw_arg).strip())
                        if arg_vm and arg_vm.group(1) in var_pats:
                            arg_vals.append(f"${{var.{arg_vm.group(1)}}}")
                        else:
                            arg_vals.append("${_}")
                idx_iter = iter(arg_vals)
                rendered = re.sub(r"%[sdv]", lambda _m: next(idx_iter, "${_}"), fmt_str)
                if not rendered:
                    return "", "", False
                if "${" in rendered or "%{" in rendered:
                    return "", _build_template_pattern(rendered, var_pats), False
                return rendered, "", True

    jm = _TF_JOIN_RE.match(expr)
    if jm:
        args = _split_hcl_delimited(jm.group(1), ",")
        if len(args) == 2:
            delim, _, delim_ok = _resolve_tf_expr_with_ctx(args[0], vars_map, locals_map, partial_map, var_pats)
            list_raw = args[1].strip()
            if delim_ok and list_raw.startswith("[") and list_raw.endswith("]"):
                items = _split_hcl_delimited(list_raw[1:-1], ",")
                if items:
                    rendered_items: list[str] = []
                    for item in items:
                        iv, _, iok = _resolve_tf_expr_with_ctx(item, vars_map, locals_map, partial_map, var_pats)
                        if iok:
                            rendered_items.append(iv)
                        else:
                            item_vm = _TF_VAR_REF_RE.match(_strip_hcl_line_comment(item).strip())
                            if item_vm and item_vm.group(1) in var_pats:
                                rendered_items.append(f"${{var.{item_vm.group(1)}}}")
                            else:
                                rendered_items.append("${_}")
                    joined = delim.join(rendered_items)
                    if not joined:
                        return "", "", False
                    if "${" in joined or "%{" in joined:
                        return "", _build_template_pattern(joined, var_pats), False
                    return joined, "", True

    return "", "", False


def _resolve_tf_expr(raw_expr: str) -> tuple[str, str, bool]:
    return _resolve_tf_expr_with_ctx(raw_expr)


def _resolve_tf_json_val(
    val: Any,
    ctx_vars: dict[str, str] | None = None,
    ctx_locals: dict[str, str] | None = None,
    ctx_partial_locals: dict[str, str] | None = None,
    ctx_var_patterns: dict[str, list[str]] | None = None,
) -> tuple[str, str, bool]:
    if not isinstance(val, str) or not val.strip():
        return "", "", False
    s = val.strip()
    if "${" in s or "%{" in s:
        vars_map = ctx_vars or {}
        locals_map = ctx_locals or {}
        partial_map = ctx_partial_locals or {}
        var_pats = ctx_var_patterns or {}
        if s.startswith("${") and s.endswith("}") and s.count("${") == 1:
            inner = s[2:-1].strip()
            vm = _TF_VAR_REF_RE.match(inner)
            if vm:
                vname = vm.group(1)
                if vname in vars_map and vars_map[vname]:
                    return vars_map[vname], "", True
                return "", "", False
            lm = _TF_LOCAL_REF_RE.match(inner)
            if lm:
                lname = lm.group(1)
                if lname in locals_map and locals_map[lname]:
                    return locals_map[lname], "", True
                if lname in partial_map:
                    return "", _build_template_pattern(partial_map[lname], var_pats), False
                return "", "", False

        def _sub_ref(rm: re.Match[str]) -> str:
            kind, ident = rm.group(1), rm.group(2)
            if kind == "var" and ident in vars_map:
                return vars_map[ident]
            if kind == "local":
                if ident in locals_map:
                    return locals_map[ident]
                if ident in partial_map:
                    return partial_map[ident]
            return rm.group(0)

        substituted = _TF_INTERP_REF_RE.sub(_sub_ref, s)
        if "${" in substituted or "%{" in substituted:
            return "", _build_template_pattern(substituted, var_pats), False
        return (substituted, "", True) if substituted else ("", "", False)
    return s, "", True


def _pick_tf_name_from_map(
    attrs: dict[str, Any],
    preferred: tuple[str, ...],
    *,
    from_hcl: bool,
    ctx_vars: dict[str, str] | None = None,
    ctx_locals: dict[str, str] | None = None,
    ctx_partial_locals: dict[str, str] | None = None,
    ctx_var_patterns: dict[str, list[str]] | None = None,
) -> tuple[str, str, bool]:
    for key in preferred:
        if key in attrs:
            raw = attrs[key]
            if from_hcl and isinstance(raw, str):
                return _resolve_tf_expr_with_ctx(raw, ctx_vars, ctx_locals, ctx_partial_locals, ctx_var_patterns)
            return _resolve_tf_json_val(raw, ctx_vars, ctx_locals, ctx_partial_locals, ctx_var_patterns)
    return "", "", False


def _extract_safe_tags_from_json_map(
    container: dict[str, Any],
    *,
    ctx_vars: dict[str, str] | None = None,
    ctx_locals: dict[str, str] | None = None,
    ctx_partial_locals: dict[str, str] | None = None,
    resolve_templates: bool = False,
) -> dict[str, str]:
    safe: dict[str, str] = {}
    for attr_name in ("tags_all", "tags", "labels"):
        raw_map = container.get(attr_name)
        if not isinstance(raw_map, dict):
            continue
        for k, v in raw_map.items():
            if not isinstance(k, str) or not isinstance(v, str):
                continue
            k_norm = _normalize_tag_key(k)
            if k_norm not in _SAFE_TAG_KEYS:
                continue
            if resolve_templates:
                val, _, ok = _resolve_tf_json_val(v, ctx_vars, ctx_locals, ctx_partial_locals)
                if ok and val:
                    safe[k_norm] = val
            else:
                cleaned = v.strip()
                if cleaned and "${" not in cleaned and "%{" not in cleaned:
                    safe[k_norm] = cleaned
    return safe


def _extract_safe_tags_from_hcl(
    attrs: dict[str, str],
    inline_tag_attrs: dict[str, str],
    ctx_vars: dict[str, str],
    ctx_locals: dict[str, str],
    ctx_partial_locals: dict[str, str],
    ctx_local_maps: dict[str, dict[str, str]],
) -> dict[str, str]:
    safe: dict[str, str] = {}

    def _apply_hcl_map(entries: dict[str, str]) -> None:
        for rk, rv in entries.items():
            k_norm = _normalize_tag_key(rk)
            if k_norm not in _SAFE_TAG_KEYS:
                continue
            val, _, ok = _resolve_tf_expr_with_ctx(rv, ctx_vars, ctx_locals, ctx_partial_locals)
            if ok and val:
                safe[k_norm] = val

    def _apply_tag_expr(raw_tag_expr: str) -> None:
        expr_s = raw_tag_expr.strip()
        if not expr_s:
            return
        if expr_s.startswith("merge("):
            inner_m = re.fullmatch(r"merge\((.+)\)", expr_s, re.DOTALL)
            if inner_m:
                for arg in _split_hcl_delimited(inner_m.group(1), ","):
                    _apply_tag_expr(arg)
            return
        if expr_s.startswith("tomap(") and expr_s.endswith(")"):
            _apply_tag_expr(expr_s[6:-1])
            return
        lm = _TF_LOCAL_REF_RE.match(expr_s)
        if lm:
            lmap = ctx_local_maps.get(lm.group(1))
            if lmap:
                safe.update(lmap)
            return
        if expr_s.startswith("{") and expr_s.endswith("}"):
            _apply_hcl_map(_parse_hcl_inline_map(expr_s))

    for attr_key in ("tags", "labels"):
        raw_expr = attrs.get(attr_key, "")
        cleaned = _strip_hcl_line_comment(raw_expr).strip()
        if cleaned:
            _apply_tag_expr(cleaned)

    if inline_tag_attrs:
        _apply_hcl_map(inline_tag_attrs)
    return safe


def _resolve_local_module_dir(caller_dir: str, raw_source: str) -> str | None:
    """Resolve a relative `./` or `../` Terraform module source safely within repo root."""
    src = str(raw_source or "").strip().replace("\\", "/")
    if not src or "\x00" in src or not src.startswith(("./", "../")):
        return None
    joined = f"{caller_dir}/{src}" if caller_dir else src
    norm = posixpath.normpath(joined)
    if norm == ".":
        return ""
    if norm == ".." or norm.startswith("../") or norm.startswith("/"):
        return None
    if ".." in norm.split("/"):
        return None
    return norm


def _parse_hcl_file_blocks(text: str, file_path: str, *, compute_only: bool = False) -> dict[str, Any]:
    """Parse one `.tf` file into raw variables, locals, AI/compute/module candidate blocks."""
    vars_meta: dict[str, dict[str, Any]] = {}
    raw_locals: dict[str, str] = {}
    raw_local_maps: dict[str, dict[str, str]] = {}
    resources: list[dict[str, Any]] = []
    modules: list[dict[str, Any]] = []

    _posture_nested_blocks = frozenset(
        {
            "guardrail_configuration",
            "vpc_config",
            "network_acls",
            "customer_managed_key",
            "encryption",
            "encryption_spec",
            "private_service_connect_config",
            "psc_interface_config",
            "vpc_access",
            "ingress",
        }
    )

    lines = text.splitlines()
    i = 0
    n = len(lines)
    in_block_comment = False

    while i < n:
        line = lines[i]
        if in_block_comment:
            _, in_block_comment = _hcl_brace_delta(line, in_block_comment)
            i += 1
            continue

        rm = _TF_RESOURCE_HEAD_RE.match(line)
        mm = _TF_MODULE_HEAD_RE.match(line) if not rm else None
        vm = _TF_VARIABLE_HEAD_RE.match(line) if (not rm and not mm) else None
        lm = _TF_LOCALS_HEAD_RE.match(line) if (not rm and not mm and not vm) else None
        if not rm and not mm and not vm and not lm:
            _, in_block_comment = _hcl_brace_delta(line, in_block_comment)
            i += 1
            continue

        start_line = i + 1
        depth, in_block_comment = _hcl_brace_delta(line, in_block_comment)
        attrs: dict[str, str] = {}
        inline_tag_attrs: dict[str, str] = {}
        local_map_entries: dict[str, dict[str, str]] = {}
        raw_posture: dict[str, bool | tuple[str, str]] = {}

        if depth <= 0:
            open_idx = line.find("{")
            close_idx = line.rfind("}")
            if open_idx != -1 and close_idx > open_idx:
                inner = line[open_idx + 1 : close_idx].strip()
                for stmt in _split_hcl_delimited(inner, ";"):
                    am = _TF_ATTR_ASSIGN_RE.match(stmt)
                    if am:
                        attrs[am.group(1)] = am.group(2)
                        if lm and am.group(2).strip().startswith("{"):
                            parsed_m = _parse_hcl_inline_map(am.group(2))
                            if parsed_m:
                                local_map_entries[am.group(1)] = parsed_m
            i += 1
        else:
            heredoc_delim: str | None = None
            active_tag_block = False
            active_local_map_key: str | None = None
            active_posture_block: str | None = None
            collecting_tag_merge = False
            tag_merge_key = ""
            tag_merge_parts: list[str] = []
            tag_merge_paren_depth = 0
            i += 1
            while i < n and depth > 0:
                cur = lines[i]
                if heredoc_delim is not None:
                    if cur.strip() == heredoc_delim:
                        heredoc_delim = None
                    i += 1
                    continue

                delta, in_block_comment = _hcl_brace_delta(cur, in_block_comment)
                next_depth = depth + delta

                if not in_block_comment:
                    if collecting_tag_merge:
                        stripped_cur = _strip_hcl_line_comment(cur).strip()
                        if stripped_cur:
                            tag_merge_parts.append(stripped_cur)
                            tag_merge_paren_depth += _hcl_paren_delta(stripped_cur)
                        if tag_merge_paren_depth <= 0:
                            attrs[tag_merge_key] = "\n".join(tag_merge_parts)
                            collecting_tag_merge = False
                            tag_merge_paren_depth = 0
                    elif depth == 1:
                        if rm:
                            blk_m = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\{", cur)
                            if blk_m and blk_m.group(1) in _posture_nested_blocks:
                                bname = blk_m.group(1)
                                if bname == "customer_managed_key":
                                    raw_posture["cmk_encrypted"] = True
                                if delta > 0:
                                    active_posture_block = bname
                                elif delta == 0 and "}" in cur:
                                    inner_blk = cur[cur.find("{") + 1 : cur.rfind("}")]
                                    for stmt in _split_hcl_delimited(inner_blk, ";"):
                                        sam = _TF_ATTR_ASSIGN_RE.match(stmt)
                                        if sam:
                                            sk, srhs = sam.group(1), _strip_hcl_line_comment(sam.group(2)).strip()
                                            if bname == "guardrail_configuration" and sk == "guardrail_identifier" and srhs not in ('""', "null"):
                                                raw_posture["guardrail_attached"] = True
                                            elif bname == "vpc_config" and sk == "subnet_ids" and srhs not in ("[]", "null"):
                                                raw_posture["network_isolated"] = True
                                            elif bname == "network_acls" and sk == "default_action" and srhs.strip('"').lower() == "deny":
                                                raw_posture["network_isolated"] = True
                                            elif bname == "encryption" and sk == "key_vault_key_id" and srhs not in ('""', "null"):
                                                raw_posture["cmk_encrypted"] = True
                                            elif bname == "encryption_spec" and sk == "kms_key_name" and srhs not in ('""', "null"):
                                                raw_posture["cmk_encrypted"] = True
                                            elif bname == "private_service_connect_config" and sk == "enable_private_service_connect" and srhs.lower() == "true":
                                                raw_posture["network_isolated"] = True
                                            elif bname == "psc_interface_config" and sk == "network_attachment" and srhs not in ('""', "null"):
                                                raw_posture["network_isolated"] = True
                                            elif bname == "vpc_access" and sk == "connector" and srhs not in ('""', "null"):
                                                raw_posture["network_isolated"] = True
                                            elif bname == "ingress" and sk == "external_enabled":
                                                sig = _negate_bool_signal(_extract_tf_bool_signal(srhs))
                                                if sig is not None:
                                                    raw_posture["public_network_access_disabled"] = sig
                        am = _TF_ATTR_ASSIGN_RE.match(cur)
                        if am:
                            key, rhs = am.group(1), am.group(2)
                            cleaned_rhs = _strip_hcl_line_comment(rhs).strip()
                            hm = _TF_HEREDOC_RE.search(cleaned_rhs)
                            if hm:
                                heredoc_delim = hm.group(1)
                            elif key not in attrs:
                                attrs[key] = rhs
                                if rm and key in ("tags", "labels"):
                                    if cleaned_rhs.startswith("merge("):
                                        p_delta = _hcl_paren_delta(cleaned_rhs)
                                        if p_delta > 0:
                                            collecting_tag_merge = True
                                            tag_merge_key = key
                                            tag_merge_parts = [cleaned_rhs]
                                            tag_merge_paren_depth = p_delta
                                    elif delta > 0:
                                        active_tag_block = True
                                elif lm:
                                    if delta > 0 and cleaned_rhs.startswith("{"):
                                        active_local_map_key = key
                                        local_map_entries.setdefault(key, {})
                                    elif cleaned_rhs.startswith("{") and cleaned_rhs.endswith("}"):
                                        parsed_m = _parse_hcl_inline_map(cleaned_rhs)
                                        if parsed_m:
                                            local_map_entries[key] = parsed_m
                    elif depth == 2:
                        if active_tag_block and rm:
                            mm_tag = _TF_MAP_ENTRY_RE.match(_strip_hcl_line_comment(cur))
                            if mm_tag and delta == 0:
                                tk = mm_tag.group(1) or mm_tag.group(2)
                                inline_tag_attrs[tk] = mm_tag.group(3).strip()
                        elif active_posture_block and rm:
                            pm = _TF_ATTR_ASSIGN_RE.match(_strip_hcl_line_comment(cur))
                            if pm:
                                pk, prhs = pm.group(1), pm.group(2).strip().rstrip(",")
                                p_unq = prhs.strip('"').strip().lower()
                                if active_posture_block == "guardrail_configuration" and pk == "guardrail_identifier" and prhs not in ('""', "null"):
                                    raw_posture["guardrail_attached"] = True
                                elif active_posture_block == "vpc_config" and pk == "subnet_ids" and prhs not in ("[]", "null"):
                                    raw_posture["network_isolated"] = True
                                elif active_posture_block == "network_acls" and pk == "default_action" and p_unq == "deny":
                                    raw_posture["network_isolated"] = True
                                elif active_posture_block == "encryption" and pk == "key_vault_key_id" and prhs not in ('""', "null"):
                                    raw_posture["cmk_encrypted"] = True
                                elif active_posture_block == "encryption_spec" and pk == "kms_key_name" and prhs not in ('""', "null"):
                                    raw_posture["cmk_encrypted"] = True
                                elif active_posture_block == "private_service_connect_config" and pk == "enable_private_service_connect":
                                    if p_unq == "true":
                                        raw_posture["network_isolated"] = True
                                elif active_posture_block == "psc_interface_config" and pk == "network_attachment" and prhs not in ('""', "null"):
                                    raw_posture["network_isolated"] = True
                                elif active_posture_block == "vpc_access" and pk == "connector" and prhs not in ('""', "null"):
                                    raw_posture["network_isolated"] = True
                                elif active_posture_block == "vpc_access" and pk == "network_interfaces" and prhs not in ("[]", "null"):
                                    raw_posture["network_isolated"] = True
                                elif active_posture_block == "ingress" and pk == "external_enabled":
                                    sig = _negate_bool_signal(_extract_tf_bool_signal(prhs))
                                    if sig is not None:
                                        raw_posture["public_network_access_disabled"] = sig
                        elif active_local_map_key and lm:
                            mm_loc = _TF_MAP_ENTRY_RE.match(_strip_hcl_line_comment(cur))
                            if mm_loc and delta == 0:
                                lk = mm_loc.group(1) or mm_loc.group(2)
                                local_map_entries[active_local_map_key][lk] = mm_loc.group(3).strip()

                if next_depth <= 1:
                    active_tag_block = False
                    active_local_map_key = None
                    active_posture_block = None

                depth = next_depth
                i += 1

        if rm:
            tf_type, tf_label = rm.group(1), rm.group(2)
            spec = _lookup_tf_spec(tf_type, compute_only=compute_only)
            if spec is not None:
                # Top-level posture signals (booleans or var refs only; no raw strings kept).
                if "local_auth_enabled" in attrs:
                    sig = _negate_bool_signal(_extract_tf_bool_signal(attrs["local_auth_enabled"]))
                    if sig is not None:
                        raw_posture["local_auth_disabled"] = sig
                elif "disable_local_auth" in attrs:
                    sig = _extract_tf_bool_signal(attrs["disable_local_auth"])
                    if sig is not None:
                        raw_posture["local_auth_disabled"] = sig
                elif "local_auth_disabled" in attrs:
                    sig = _extract_tf_bool_signal(attrs["local_auth_disabled"])
                    if sig is not None:
                        raw_posture["local_auth_disabled"] = sig

                if "public_network_access_enabled" in attrs:
                    sig = _negate_bool_signal(_extract_tf_bool_signal(attrs["public_network_access_enabled"]))
                    if sig is not None:
                        raw_posture["public_network_access_disabled"] = sig
                elif "public_network_access" in attrs:
                    pv = _strip_hcl_line_comment(attrs["public_network_access"]).strip().strip('"').lower()
                    if pv == "disabled":
                        raw_posture["public_network_access_disabled"] = True
                    elif pv == "enabled":
                        raw_posture["public_network_access_disabled"] = False
                elif "direct_internet_access" in attrs:
                    pv = _strip_hcl_line_comment(attrs["direct_internet_access"]).strip().strip('"').lower()
                    if pv == "disabled":
                        raw_posture["public_network_access_disabled"] = True
                    elif pv == "enabled":
                        raw_posture["public_network_access_disabled"] = False
                elif "app_network_access_type" in attrs:
                    pv = _strip_hcl_line_comment(attrs["app_network_access_type"]).strip().strip('"').lower()
                    if pv == "vpconly":
                        raw_posture["public_network_access_disabled"] = True
                    elif pv == "publicinternetonly":
                        raw_posture["public_network_access_disabled"] = False
                elif "endpoint_public_access" in attrs:
                    sig = _negate_bool_signal(_extract_tf_bool_signal(attrs["endpoint_public_access"]))
                    if sig is not None:
                        raw_posture["public_network_access_disabled"] = sig
                elif "ingress" in attrs:
                    pv = _strip_hcl_line_comment(attrs["ingress"]).strip().strip('"').upper()
                    if pv == "INGRESS_TRAFFIC_INTERNAL_ONLY":
                        raw_posture["public_network_access_disabled"] = True
                    elif pv == "INGRESS_TRAFFIC_ALL":
                        raw_posture["public_network_access_disabled"] = False
                elif "ingress_settings" in attrs:
                    pv = _strip_hcl_line_comment(attrs["ingress_settings"]).strip().strip('"').upper()
                    if pv == "ALLOW_INTERNAL_ONLY":
                        raw_posture["public_network_access_disabled"] = True
                    elif pv == "ALLOW_ALL":
                        raw_posture["public_network_access_disabled"] = False

                for gkey in ("guardrail_identifier", "rai_policy_name"):
                    if gkey in attrs:
                        gv = _strip_hcl_line_comment(attrs[gkey]).strip()
                        if gv and gv not in ('""', "null"):
                            raw_posture["guardrail_attached"] = True

                for nkey in ("subnet_id", "vpc_id", "network", "vpc_connector"):
                    if nkey in attrs:
                        nv = _strip_hcl_line_comment(attrs[nkey]).strip()
                        if nv and nv not in ('""', "null"):
                            raw_posture["network_isolated"] = True
                for bkey in ("private_cluster_enabled", "enable_private_endpoint", "private_endpoint_enabled"):
                    if bkey in attrs:
                        sig = _extract_tf_bool_signal(attrs[bkey])
                        if sig is not None:
                            raw_posture["network_isolated"] = sig

                for ckey in (
                    "kms_key_id",
                    "kms_key_arn",
                    "customer_encryption_key_arn",
                    "customer_managed_key_arn",
                    "kms_key_name",
                ):
                    if ckey in attrs:
                        cv = _strip_hcl_line_comment(attrs[ckey]).strip()
                        if cv and cv not in ('""', "null"):
                            raw_posture["cmk_encrypted"] = True

                resources.append(
                    {
                        "tf_type": tf_type,
                        "tf_label": tf_label,
                        "start_line": start_line,
                        "file_path": file_path,
                        "attrs": attrs,
                        "inline_tag_attrs": inline_tag_attrs,
                        "is_dynamic_collection": ("count" in attrs or "for_each" in attrs),
                        "is_json": False,
                        "raw_posture": raw_posture,
                    }
                )
        elif mm:
            modules.append(
                {
                    "mod_label": mm.group(1),
                    "start_line": start_line,
                    "file_path": file_path,
                    "attrs": attrs,
                    "is_dynamic_collection": ("count" in attrs or "for_each" in attrs),
                    "is_json": False,
                }
            )
        elif vm:
            vname = vm.group(1)
            sens_raw = _strip_hcl_line_comment(attrs.get("sensitive", "")).strip().lower()
            is_sensitive = sens_raw == "true" or _is_sensitive_tf_ident(vname)
            default_val = None
            default_bool: bool | None = None
            if not is_sensitive and "default" in attrs:
                db = _parse_hcl_bool_expr(attrs["default"])
                if db is not None:
                    default_bool = db
                else:
                    dv, _, dok = _resolve_tf_expr_with_ctx(attrs["default"])
                    if dok and dv:
                        default_val = dv
            vars_meta[vname] = {"sensitive": is_sensitive, "default": default_val, "default_bool": default_bool}
        elif lm:
            for lk, lmap in local_map_entries.items():
                if not _is_sensitive_tf_ident(lk):
                    raw_local_maps[lk] = lmap
            for lk, lrhs in attrs.items():
                if lk in local_map_entries or _is_sensitive_tf_ident(lk):
                    continue
                raw_locals[lk] = lrhs

    return {
        "vars_meta": vars_meta,
        "raw_locals": raw_locals,
        "raw_local_maps": raw_local_maps,
        "resources": resources,
        "modules": modules,
    }


def _parse_tf_json_file_blocks(doc: dict[str, Any], file_path: str, *, compute_only: bool = False) -> dict[str, Any]:
    vars_meta: dict[str, dict[str, Any]] = {}
    raw_locals: dict[str, Any] = {}
    raw_local_maps: dict[str, dict[str, Any]] = {}
    resources: list[dict[str, Any]] = []
    modules: list[dict[str, Any]] = []

    var_blocks = doc.get("variable")
    if isinstance(var_blocks, dict):
        var_blocks = [var_blocks]
    if isinstance(var_blocks, list):
        for vb in var_blocks:
            if not isinstance(vb, dict):
                continue
            for vname, cfg in vb.items():
                if isinstance(cfg, list) and cfg and isinstance(cfg[0], dict):
                    cfg = cfg[0]
                if not isinstance(cfg, dict):
                    continue
                sens = cfg.get("sensitive")
                is_sensitive = sens is True or str(sens).strip().lower() == "true" or _is_sensitive_tf_ident(str(vname))
                default_val = None
                default_bool: bool | None = None
                if not is_sensitive:
                    raw_def = cfg.get("default")
                    if isinstance(raw_def, bool):
                        default_bool = raw_def
                    elif isinstance(raw_def, str) and raw_def.strip():
                        dv = raw_def.strip()
                        if "${" not in dv and "%{" not in dv:
                            default_val = dv
                vars_meta[str(vname)] = {
                    "sensitive": is_sensitive,
                    "default": default_val,
                    "default_bool": default_bool,
                }

    loc_blocks = doc.get("locals")
    if isinstance(loc_blocks, dict):
        loc_blocks = [loc_blocks]
    if isinstance(loc_blocks, list):
        for lb in loc_blocks:
            if not isinstance(lb, dict):
                continue
            for lk, lval in lb.items():
                if _is_sensitive_tf_ident(str(lk)):
                    continue
                if isinstance(lval, str):
                    raw_locals[str(lk)] = lval
                elif isinstance(lval, dict):
                    raw_local_maps[str(lk)] = {str(k): v for k, v in lval.items() if isinstance(v, str)}

    res_blocks = doc.get("resource")
    if isinstance(res_blocks, dict):
        res_blocks = [res_blocks]
    if isinstance(res_blocks, list):
        for res_block in res_blocks:
            if not isinstance(res_block, dict):
                continue
            for tf_type, entries in res_block.items():
                spec = _lookup_tf_spec(str(tf_type), compute_only=compute_only)
                if spec is None or not isinstance(entries, dict):
                    continue
                for label, cfg in entries.items():
                    if isinstance(cfg, list) and cfg and isinstance(cfg[0], dict):
                        cfg = cfg[0]
                    if not isinstance(cfg, dict):
                        continue
                    is_dyn = cfg.get("count") is not None or cfg.get("for_each") is not None
                    resources.append(
                        {
                            "tf_type": str(tf_type),
                            "tf_label": str(label),
                            "start_line": None,
                            "file_path": file_path,
                            "attrs": cfg,
                            "inline_tag_attrs": {},
                            "is_dynamic_collection": is_dyn,
                            "is_json": True,
                        }
                    )

    mod_blocks = doc.get("module")
    if isinstance(mod_blocks, dict):
        mod_blocks = [mod_blocks]
    if isinstance(mod_blocks, list):
        for mod_block in mod_blocks:
            if not isinstance(mod_block, dict):
                continue
            for mod_label, cfg in mod_block.items():
                if isinstance(cfg, list) and cfg and isinstance(cfg[0], dict):
                    cfg = cfg[0]
                if not isinstance(cfg, dict):
                    continue
                is_dyn = cfg.get("count") is not None or cfg.get("for_each") is not None
                modules.append(
                    {
                        "mod_label": str(mod_label),
                        "start_line": None,
                        "file_path": file_path,
                        "attrs": cfg,
                        "is_dynamic_collection": is_dyn,
                        "is_json": True,
                    }
                )

    return {
        "vars_meta": vars_meta,
        "raw_locals": raw_locals,
        "raw_local_maps": raw_local_maps,
        "resources": resources,
        "modules": modules,
    }


def _resolve_module_contexts(
    mod_data: dict[str, Any],
    input_overrides: dict[str, str] | None = None,
    bool_overrides: dict[str, bool] | None = None,
    pattern_overrides: dict[str, list[str]] | None = None,
) -> tuple[
    dict[str, str],
    dict[str, str],
    dict[str, str],
    dict[str, dict[str, str]],
    dict[str, bool],
    dict[str, list[str]],
]:
    """Resolve non-secret variables (including tfvars), locals, partial locals, tag maps, bool vars, and multi-env patterns."""
    vars_meta: dict[str, dict[str, Any]] = mod_data["vars_meta"]
    ctx_vars: dict[str, str] = {}
    ctx_bool_vars: dict[str, bool] = {}
    ctx_var_patterns: dict[str, list[str]] = {}

    def _is_blocked_var(vname: str) -> bool:
        meta = vars_meta.get(vname)
        return (meta is not None and bool(meta.get("sensitive"))) or _is_sensitive_tf_ident(vname)

    # 1. variables.tf defaults
    for vname, meta in vars_meta.items():
        if _is_blocked_var(vname):
            continue
        if isinstance(meta.get("default_bool"), bool):
            ctx_bool_vars[vname] = meta["default_bool"]
        elif isinstance(meta.get("default"), str) and meta["default"]:
            ctx_vars[vname] = meta["default"]

    # 2. terraform.tfvars -> terraform.tfvars.json -> sorted *.auto.tfvars -> sorted *.auto.tfvars.json
    auto_resolved_vars: set[str] = set()
    auto_tfvars: list[tuple[int, str, dict[str, str | bool]]] = mod_data.get("tfvars_auto") or []
    for _tier, _sort_key, values in sorted(auto_tfvars, key=lambda item: (item[0], item[1])):
        for vname, val in values.items():
            if _is_blocked_var(vname):
                continue
            if isinstance(val, bool):
                ctx_bool_vars[vname] = val
                ctx_vars.pop(vname, None)
                auto_resolved_vars.add(vname)
            elif isinstance(val, str) and _is_safe_scalar_value(val):
                ctx_vars[vname] = val
                ctx_bool_vars.pop(vname, None)
                auto_resolved_vars.add(vname)

    # 3. Named <env>.tfvars / <env>.tfvars.json (override variable defaults, never auto_tfvars)
    named_tfvars: list[tuple[str, dict[str, str | bool]]] = mod_data.get("tfvars_named") or []
    if named_tfvars:
        collected: dict[str, list[str | bool]] = {}
        for _fname, values in named_tfvars:
            for vname, val in values.items():
                if _is_blocked_var(vname) or vname in auto_resolved_vars:
                    continue
                if isinstance(val, bool) or (isinstance(val, str) and _is_safe_scalar_value(val)):
                    collected.setdefault(vname, []).append(val)
        for vname, vals in collected.items():
            # Deduplicate preserving type (bool vs str) so True != "True"
            uniq: list[str | bool] = []
            for v in vals:
                if not any(type(u) is type(v) and u == v for u in uniq):
                    uniq.append(v)
            if len(uniq) == 1:
                only = uniq[0]
                if isinstance(only, bool):
                    ctx_bool_vars[vname] = only
                    ctx_vars.pop(vname, None)
                elif isinstance(only, str) and only:
                    ctx_vars[vname] = only
                    ctx_bool_vars.pop(vname, None)
            elif (
                2 <= len(uniq) <= _MAX_TFVARS_ALT_VALUES
                and all(isinstance(v, str) and bool(_SAFE_IDENT_RE.fullmatch(v)) for v in uniq)
            ):
                ctx_var_patterns[vname] = sorted(str(v) for v in uniq)
                ctx_vars.pop(vname, None)
                ctx_bool_vars.pop(vname, None)
            elif len(uniq) >= 2:
                # Conflicting values across environments (e.g. dev=false, prod=true): do not keep stale default.
                ctx_bool_vars.pop(vname, None)

    # 4. Explicit module caller input overrides
    if input_overrides:
        for k, v in input_overrides.items():
            if _is_blocked_var(k):
                continue
            if v:
                ctx_vars[k] = v
                ctx_bool_vars.pop(k, None)
                ctx_var_patterns.pop(k, None)

    if bool_overrides:
        for k, bv in bool_overrides.items():
            if _is_blocked_var(k):
                continue
            if isinstance(bv, bool):
                ctx_bool_vars[k] = bv
                ctx_vars.pop(k, None)
                ctx_var_patterns.pop(k, None)

    if pattern_overrides:
        for k, vals in pattern_overrides.items():
            if _is_blocked_var(k):
                continue
            if not isinstance(vals, list):
                continue
            safe_vals = sorted(
                {
                    v.strip()
                    for v in vals
                    if isinstance(v, str)
                    and _is_safe_scalar_value(v.strip())
                    and bool(_SAFE_IDENT_RE.fullmatch(v.strip()))
                }
            )
            if 2 <= len(safe_vals) <= _MAX_TFVARS_ALT_VALUES:
                ctx_var_patterns[k] = safe_vals
                ctx_vars.pop(k, None)
                ctx_bool_vars.pop(k, None)

    raw_locals: dict[str, Any] = mod_data["raw_locals"]
    ctx_locals: dict[str, str] = {}
    ctx_partial_locals: dict[str, str] = {}

    local_deps: dict[str, set[str]] = {}
    for lname, raw_expr in raw_locals.items():
        if isinstance(raw_expr, str):
            local_deps[lname] = {
                m.group(1)
                for m in re.finditer(r"\blocal\.([A-Za-z_][A-Za-z0-9_]*)\b", raw_expr)
                if m.group(1) in raw_locals
            }
        else:
            local_deps[lname] = set()

    cyclic_locals: set[str] = set()
    for start in raw_locals:
        stack_dfs = list(local_deps.get(start, ()))
        seen_dfs: set[str] = set()
        while stack_dfs:
            cur = stack_dfs.pop()
            if cur == start:
                cyclic_locals.add(start)
                break
            if cur not in seen_dfs:
                seen_dfs.add(cur)
                stack_dfs.extend(local_deps.get(cur, ()))

    def _sub_partial(raw_val: str) -> str:
        def _sub(rm: re.Match[str]) -> str:
            kind, ident = rm.group(1), rm.group(2)
            if kind == "var" and ident in ctx_vars:
                return ctx_vars[ident]
            if kind == "local":
                if ident in ctx_locals:
                    return ctx_locals[ident]
                if ident in ctx_partial_locals:
                    return ctx_partial_locals[ident]
            return rm.group(0)

        return _TF_INTERP_REF_RE.sub(_sub, raw_val)

    for _ in range(8):
        changed = False
        for lname, raw_expr in raw_locals.items():
            if lname in cyclic_locals or _is_sensitive_tf_ident(lname):
                continue
            if isinstance(raw_expr, str):
                stripped_raw = _strip_hcl_line_comment(raw_expr).strip().rstrip(",")
                if stripped_raw.startswith('"') or stripped_raw.startswith(("var.", "local.", "format(", "join(")):
                    val, _, ok = _resolve_tf_expr_with_ctx(
                        raw_expr, ctx_vars, ctx_locals, ctx_partial_locals, ctx_var_patterns
                    )
                    if ok and val:
                        if ctx_locals.get(lname) != val:
                            ctx_locals[lname] = val
                            ctx_partial_locals.pop(lname, None)
                            changed = True
                        continue
                    # Capture partially resolved string templates (preserving unresolved placeholders).
                    qm = re.fullmatch(r'"((?:[^"\\]|\\.)*)"', stripped_raw)
                    if qm:
                        subbed = _sub_partial(qm.group(1))
                        if ("${" in subbed or "%{" in subbed) and ctx_partial_locals.get(lname) != subbed:
                            ctx_partial_locals[lname] = subbed
                            changed = True
                    else:
                        lm_ref = _TF_LOCAL_REF_RE.match(stripped_raw)
                        if lm_ref and lm_ref.group(1) in ctx_partial_locals:
                            subbed = ctx_partial_locals[lm_ref.group(1)]
                            if ctx_partial_locals.get(lname) != subbed:
                                ctx_partial_locals[lname] = subbed
                                changed = True
                else:
                    # JSON string local
                    val, _, ok = _resolve_tf_json_val(
                        raw_expr, ctx_vars, ctx_locals, ctx_partial_locals, ctx_var_patterns
                    )
                    if ok and val:
                        if ctx_locals.get(lname) != val:
                            ctx_locals[lname] = val
                            ctx_partial_locals.pop(lname, None)
                            changed = True
                    elif "${" in stripped_raw or "%{" in stripped_raw:
                        subbed = _sub_partial(stripped_raw)
                        if ctx_partial_locals.get(lname) != subbed:
                            ctx_partial_locals[lname] = subbed
                            changed = True
        if not changed:
            break

    ctx_local_maps: dict[str, dict[str, str]] = {}
    for lmap_name, entries in mod_data["raw_local_maps"].items():
        if _is_sensitive_tf_ident(lmap_name) or not isinstance(entries, dict):
            continue
        safe_map: dict[str, str] = {}
        for rk, rv in entries.items():
            k_norm = _normalize_tag_key(str(rk))
            if k_norm not in _SAFE_TAG_KEYS or not isinstance(rv, str):
                continue
            val, _, ok = _resolve_tf_expr_with_ctx(rv, ctx_vars, ctx_locals, ctx_partial_locals, ctx_var_patterns)
            if not ok:
                val, _, ok = _resolve_tf_json_val(rv, ctx_vars, ctx_locals, ctx_partial_locals, ctx_var_patterns)
            if ok and val:
                safe_map[k_norm] = val
        if safe_map:
            ctx_local_maps[lmap_name] = safe_map

    return ctx_vars, ctx_locals, ctx_partial_locals, ctx_local_maps, ctx_bool_vars, ctx_var_patterns


def _emit_tf_module_declarations(
    mod_dir: str,
    tf_modules: dict[str, dict[str, Any]],
    *,
    repo_url: str,
    commit_sha: str,
    out: list[dict[str, Any]],
    visited_dirs: set[str],
    skipped_dirs: set[str] | None = None,
    module_prefix: str = "",
    input_overrides: dict[str, str] | None = None,
    bool_overrides: dict[str, bool] | None = None,
    pattern_overrides: dict[str, list[str]] | None = None,
    depth: int = 0,
    stack: frozenset[str] = frozenset(),
    parent_dynamic: bool = False,
    compute_only: bool = False,
) -> None:
    mod_data = tf_modules.get(mod_dir)
    if mod_data is None:
        return
    visited_dirs.add(mod_dir)

    ctx_vars, ctx_locals, ctx_partial_locals, ctx_local_maps, ctx_bool_vars, ctx_var_patterns = (
        _resolve_module_contexts(
            mod_data,
            input_overrides=input_overrides,
            bool_overrides=bool_overrides,
            pattern_overrides=pattern_overrides,
        )
    )

    for res in mod_data["resources"]:
        tf_type = res["tf_type"]
        tf_label = res["tf_label"]
        spec = _lookup_tf_spec(tf_type, compute_only=compute_only)
        if spec is None:
            continue
        cloud, canonical_type, name_attrs = spec
        is_json = bool(res["is_json"])
        attrs = res["attrs"]
        name, pattern, resolved = _pick_tf_name_from_map(
            attrs,
            name_attrs,
            from_hcl=not is_json,
            ctx_vars=ctx_vars,
            ctx_locals=ctx_locals,
            ctx_partial_locals=ctx_partial_locals,
            ctx_var_patterns=ctx_var_patterns,
        )
        if is_json:
            safe_tags = _extract_safe_tags_from_json_map(
                attrs,
                ctx_vars=ctx_vars,
                ctx_locals=ctx_locals,
                ctx_partial_locals=ctx_partial_locals,
                resolve_templates=True,
            )
            security_posture = _extract_tf_posture_from_json(attrs, ctx_bool_vars)
        else:
            safe_tags = _extract_safe_tags_from_hcl(
                attrs,
                res.get("inline_tag_attrs") or {},
                ctx_vars,
                ctx_locals,
                ctx_partial_locals,
                ctx_local_maps,
            )
            security_posture = {}
            for ctrl, sig in (res.get("raw_posture") or {}).items():
                bval = _resolve_bool_signal(sig, ctx_bool_vars)
                if bval is not None:
                    security_posture[ctrl] = bval
        is_dyn = bool(res.get("is_dynamic_collection")) or parent_dynamic
        region_hint = _extract_tf_scalar_attr(
            attrs, ("location", "region"), ctx_vars=ctx_vars, ctx_locals=ctx_locals, ctx_partial_locals=ctx_partial_locals, from_hcl=not is_json
        )
        acct_hint = _extract_tf_scalar_attr(
            attrs, ("project", "subscription_id", "account_id", "resource_group_name"), ctx_vars=ctx_vars, ctx_locals=ctx_locals, ctx_partial_locals=ctx_partial_locals, from_hcl=not is_json
        )
        parent_ref = _extract_tf_scalar_attr(
            attrs, ("cognitive_account_id", "parent_id", "workspace_id"), ctx_vars=ctx_vars, ctx_locals=ctx_locals, ctx_partial_locals=ctx_partial_locals, from_hcl=not is_json
        )
        custom_subdomain = _extract_tf_scalar_attr(
            attrs, ("custom_subdomain_name",), ctx_vars=ctx_vars, ctx_locals=ctx_locals, ctx_partial_locals=ctx_partial_locals, from_hcl=not is_json
        )
        model_name = ""
        if tf_type.lower() == "azurerm_cognitive_deployment":
            raw_model_blk = attrs.get("model")
            if isinstance(raw_model_blk, dict):
                model_name = _extract_tf_scalar_attr(raw_model_blk, ("name",), from_hcl=not is_json)
            elif isinstance(raw_model_blk, str):
                mm = re.search(r'\bname\s*=\s*"([^"]+)"', raw_model_blk)
                if mm:
                    model_name = mm.group(1)

        if not resolved and "for_each" in attrs:
            fe_keys = _extract_static_foreach_keys(attrs.get("for_each"))
            raw_name_expr = ""
            for na in name_attrs:
                if na in attrs and isinstance(attrs[na], str):
                    raw_name_expr = attrs[na].strip().strip('"')
                    break
            if fe_keys and raw_name_expr and "each.key" in raw_name_expr:
                for fk in fe_keys:
                    expanded = raw_name_expr.replace("${each.key}", fk).replace("each.key", fk)
                    if "${" in expanded or "%{" in expanded:
                        continue
                    out.append(
                        _make_declaration(
                            cloud=cloud,
                            canonical_resource_type=canonical_type,
                            iac_format="terraform",
                            source_type=tf_type,
                            name=expanded,
                            name_pattern="",
                            resolved=True,
                            logical_id="",
                            address=f'{module_prefix}{tf_type}.{tf_label}["{fk}"]',
                            file_path=res["file_path"],
                            line=res["start_line"],
                            repo_url=repo_url,
                            commit_sha=commit_sha,
                            tags=safe_tags or None,
                            is_dynamic_collection=True,
                            security_posture=security_posture or None,
                            region_or_location=region_hint,
                            account_or_project_hint=acct_hint,
                            parent_ref=parent_ref,
                            model_name=model_name,
                            custom_subdomain_name=custom_subdomain,
                        )
                    )
                continue

        out.append(
            _make_declaration(
                cloud=cloud,
                canonical_resource_type=canonical_type,
                iac_format="terraform",
                source_type=tf_type,
                name=name,
                name_pattern=pattern,
                resolved=resolved,
                logical_id="",
                address=f"{module_prefix}{tf_type}.{tf_label}",
                file_path=res["file_path"],
                line=res["start_line"],
                repo_url=repo_url,
                commit_sha=commit_sha,
                tags=safe_tags or None,
                is_dynamic_collection=is_dyn,
                security_posture=security_posture or None,
                region_or_location=region_hint,
                account_or_project_hint=acct_hint,
                parent_ref=parent_ref,
                model_name=model_name,
                custom_subdomain_name=custom_subdomain,
            )
        )

    for mod in mod_data["modules"]:
        mod_label = mod["mod_label"]
        is_json = bool(mod["is_json"])
        attrs = mod["attrs"]
        if is_json:
            src_val, _, src_ok = _resolve_tf_json_val(
                attrs.get("source"), ctx_vars, ctx_locals, ctx_partial_locals, ctx_var_patterns
            )
        else:
            src_val, _, src_ok = _resolve_tf_expr_with_ctx(
                attrs.get("source", ""), ctx_vars, ctx_locals, ctx_partial_locals, ctx_var_patterns
            )
        if not src_ok:
            continue

        mod_addr = f"{module_prefix}module.{mod_label}"
        mod_dyn = bool(mod.get("is_dynamic_collection")) or parent_dynamic
        target_dir = _resolve_local_module_dir(mod_dir, src_val)
        if target_dir is not None and target_dir in tf_modules:
            if target_dir not in stack and depth < _MAX_LOCAL_MODULE_DEPTH:
                child_overrides: dict[str, str] = {}
                child_bool_overrides: dict[str, bool] = {}
                child_pattern_overrides: dict[str, list[str]] = {}
                for ak, av in attrs.items():
                    if ak in _TF_META_SKIP_KEYS or _is_sensitive_tf_ident(ak):
                        continue
                    if is_json:
                        if isinstance(av, bool):
                            child_bool_overrides[ak] = av
                            continue
                        if isinstance(av, str):
                            s_av = av.strip()
                            if s_av.startswith("${") and s_av.endswith("}") and s_av.count("${") == 1:
                                inner_av = s_av[2:-1].strip()
                            else:
                                inner_av = s_av
                            bsig = _extract_tf_bool_signal(inner_av)
                            if isinstance(bsig, tuple):
                                bval = _resolve_bool_signal(bsig, ctx_bool_vars)
                                if bval is not None:
                                    child_bool_overrides[ak] = bval
                                    continue
                            elif isinstance(bsig, bool) and s_av.startswith("${") and s_av.endswith("}"):
                                child_bool_overrides[ak] = bsig
                                continue
                            var_ident = _extract_tf_var_ref_ident(av, from_hcl=False)
                            if var_ident and var_ident in ctx_var_patterns:
                                child_pattern_overrides[ak] = list(ctx_var_patterns[var_ident])
                                continue
                        rv, _, rok = _resolve_tf_json_val(
                            av, ctx_vars, ctx_locals, ctx_partial_locals, ctx_var_patterns
                        )
                    elif isinstance(av, str):
                        bsig = _extract_tf_bool_signal(av)
                        if bsig is not None:
                            bval = _resolve_bool_signal(bsig, ctx_bool_vars)
                            if bval is not None:
                                child_bool_overrides[ak] = bval
                                continue
                        var_ident = _extract_tf_var_ref_ident(av, from_hcl=True)
                        if var_ident and var_ident in ctx_var_patterns:
                            child_pattern_overrides[ak] = list(ctx_var_patterns[var_ident])
                            continue
                        rv, _, rok = _resolve_tf_expr_with_ctx(
                            av, ctx_vars, ctx_locals, ctx_partial_locals, ctx_var_patterns
                        )
                    else:
                        rv, rok = "", False
                    if rok and rv:
                        child_overrides[ak] = rv
                _emit_tf_module_declarations(
                    target_dir,
                    tf_modules,
                    repo_url=repo_url,
                    commit_sha=commit_sha,
                    out=out,
                    visited_dirs=visited_dirs,
                    skipped_dirs=skipped_dirs,
                    module_prefix=f"{mod_addr}.",
                    input_overrides=child_overrides,
                    bool_overrides=child_bool_overrides or None,
                    pattern_overrides=child_pattern_overrides or None,
                    depth=depth + 1,
                    stack=stack | {mod_dir},
                    parent_dynamic=mod_dyn,
                    compute_only=compute_only,
                )
            elif skipped_dirs is not None:
                skipped_dirs.add(target_dir)
            continue

        if compute_only or not any(kw in src_val.lower() for kw in _AI_MODULE_KEYWORDS):
            continue
        sanitized = _sanitize_module_source(src_val)
        out.append(
            _make_declaration(
                cloud=_infer_module_cloud(sanitized),
                canonical_resource_type="terraform_module",
                iac_format="terraform",
                source_type=sanitized,
                name=mod_label,
                name_pattern="",
                resolved=True,
                logical_id="",
                address=mod_addr,
                file_path=mod["file_path"],
                line=mod["start_line"],
                repo_url=repo_url,
                commit_sha=commit_sha,
                is_dynamic_collection=mod_dyn,
            )
        )


def _parse_terraform_hcl(text: str, file_path: str, repo_url: str, commit_sha: str) -> list[dict[str, Any]]:
    parsed = _parse_hcl_file_blocks(text, file_path)
    out: list[dict[str, Any]] = []
    _emit_tf_module_declarations(
        "",
        {"": parsed},
        repo_url=repo_url,
        commit_sha=commit_sha,
        out=out,
        visited_dirs=set(),
    )
    return out


def _parse_terraform_tf_json(doc: dict[str, Any], file_path: str, repo_url: str, commit_sha: str) -> list[dict[str, Any]]:
    parsed = _parse_tf_json_file_blocks(doc, file_path)
    out: list[dict[str, Any]] = []
    _emit_tf_module_declarations(
        "",
        {"": parsed},
        repo_url=repo_url,
        commit_sha=commit_sha,
        out=out,
        visited_dirs=set(),
    )
    return out


def _walk_tf_plan_module(
    module: dict[str, Any],
    file_path: str,
    repo_url: str,
    commit_sha: str,
    out: list[dict[str, Any]],
    depth: int = 0,
    *,
    compute_only: bool = False,
) -> None:
    if depth > _MAX_RECURSION_DEPTH or not isinstance(module, dict):
        return
    mod_addr = str(module.get("address") or "").strip()
    resources = module.get("resources")
    if isinstance(resources, list):
        for r in resources:
            if not isinstance(r, dict):
                continue
            tf_type = str(r.get("type") or "").strip()
            spec = _lookup_tf_spec(tf_type, compute_only=compute_only)
            if spec is None:
                continue
            cloud, canonical_type, name_attrs = spec
            values = r.get("values") if isinstance(r.get("values"), dict) else {}
            name, pattern, resolved = _pick_tf_name_from_map(values, name_attrs, from_hcl=False)
            tf_label = str(r.get("name") or "").strip()
            address = str(r.get("address") or "").strip()
            if not address and tf_type and tf_label:
                address = f"{mod_addr}.{tf_type}.{tf_label}" if mod_addr else f"{tf_type}.{tf_label}"
            safe_tags = _extract_safe_tags_from_json_map(values, resolve_templates=False)
            security_posture = _extract_tf_posture_from_json(values)
            is_dyn = r.get("index") is not None or bool(re.search(r"\[[^\]]+\]$", address))
            rid_hint = str(values.get("arn") or values.get("id") or values.get("self_link") or "").strip()
            region_hint = str(values.get("location") or values.get("region") or "").strip()
            acct_hint = str(values.get("project") or values.get("subscription_id") or values.get("account_id") or values.get("resource_group_name") or "").strip()
            parent_ref = str(values.get("cognitive_account_id") or values.get("parent_id") or values.get("workspace_id") or "").strip()
            custom_subdomain = str(values.get("custom_subdomain_name") or "").strip()
            out.append(
                _make_declaration(
                    cloud=cloud,
                    canonical_resource_type=canonical_type,
                    iac_format="terraform_plan",
                    source_type=tf_type,
                    name=name,
                    name_pattern=pattern,
                    resolved=resolved,
                    logical_id="",
                    address=address,
                    file_path=file_path,
                    line=None,
                    repo_url=repo_url,
                    commit_sha=commit_sha,
                    tags=safe_tags or None,
                    is_dynamic_collection=is_dyn,
                    security_posture=security_posture or None,
                    resource_id_hint=rid_hint,
                    region_or_location=region_hint,
                    account_or_project_hint=acct_hint,
                    parent_ref=parent_ref,
                    custom_subdomain_name=custom_subdomain,
                )
            )
    children = module.get("child_modules")
    if isinstance(children, list):
        for child in children:
            if isinstance(child, dict):
                _walk_tf_plan_module(
                    child, file_path, repo_url, commit_sha, out, depth + 1, compute_only=compute_only
                )


def _parse_terraform_plan_json(
    doc: dict[str, Any],
    file_path: str,
    repo_url: str,
    commit_sha: str,
    *,
    compute_only: bool = False,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    container = doc.get("planned_values")
    if not isinstance(container, dict) or not isinstance(container.get("root_module"), dict):
        container = doc.get("values")
    if isinstance(container, dict) and isinstance(container.get("root_module"), dict):
        _walk_tf_plan_module(
            container["root_module"], file_path, repo_url, commit_sha, out, compute_only=compute_only
        )
        return out

    # Fallback for plan JSON files containing only resource_changes
    changes = doc.get("resource_changes")
    if isinstance(changes, list):
        for rc in changes:
            if not isinstance(rc, dict):
                continue
            tf_type = str(rc.get("type") or "").strip()
            spec = _lookup_tf_spec(tf_type, compute_only=compute_only)
            if spec is None:
                continue
            cloud, canonical_type, name_attrs = spec
            change = rc.get("change") if isinstance(rc.get("change"), dict) else {}
            after = change.get("after") if isinstance(change.get("after"), dict) else {}
            name, pattern, resolved = _pick_tf_name_from_map(after, name_attrs, from_hcl=False)
            tf_label = str(rc.get("name") or "").strip()
            address = str(rc.get("address") or (f"{tf_type}.{tf_label}" if tf_label else "")).strip()
            safe_tags = _extract_safe_tags_from_json_map(after, resolve_templates=False)
            security_posture = _extract_tf_posture_from_json(after)
            is_dyn = rc.get("index") is not None or bool(re.search(r"\[[^\]]+\]$", address))
            rid_hint = str(after.get("arn") or after.get("id") or after.get("self_link") or "").strip()
            region_hint = str(after.get("location") or after.get("region") or "").strip()
            acct_hint = str(after.get("project") or after.get("subscription_id") or after.get("account_id") or after.get("resource_group_name") or "").strip()
            out.append(
                _make_declaration(
                    cloud=cloud,
                    canonical_resource_type=canonical_type,
                    iac_format="terraform_plan",
                    source_type=tf_type,
                    name=name,
                    name_pattern=pattern,
                    resolved=resolved,
                    logical_id="",
                    address=address,
                    file_path=file_path,
                    line=None,
                    repo_url=repo_url,
                    commit_sha=commit_sha,
                    tags=safe_tags or None,
                    is_dynamic_collection=is_dyn,
                    security_posture=security_posture or None,
                    resource_id_hint=rid_hint,
                    region_or_location=region_hint,
                    account_or_project_hint=acct_hint,
                )
            )
    return out


# ---------------------------------------------------------------------------
# Azure Bicep parsing
# ---------------------------------------------------------------------------

_BICEP_RESOURCE_HEAD_RE = re.compile(
    r"^\s*resource\s+([A-Za-z_][A-Za-z0-9_]*)\s+'([^'@]+)@[^']+'\s*(existing\b)?\s*="
)
_BICEP_NAME_PROP_RE = re.compile(r"^\s*name\s*:\s*(.+)$")
_BICEP_FORMAT_RE = re.compile(r"^format\(\s*'((?:[^'\\]|\\.)*)'\s*,")


def _strip_bicep_line_comment(text: str) -> str:
    in_str = False
    esc = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if esc:
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == "'":
            in_str = not in_str
        elif not in_str and ch == "/" and i + 1 < n and text[i + 1] == "/":
            return text[:i].rstrip()
        i += 1
    return text.rstrip()


def _bicep_brace_delta(line: str, in_block_comment: bool) -> tuple[int, bool]:
    depth = 0
    in_str = False
    esc = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        nxt = line[i + 1] if i + 1 < n else ""
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == "'":
                in_str = False
            i += 1
            continue
        if ch == "/" and nxt == "/":
            break
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch == "'":
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        i += 1
    return depth, in_block_comment


def _resolve_bicep_name(raw_expr: str) -> tuple[str, str, bool]:
    expr = _strip_bicep_line_comment(raw_expr).strip()
    if not expr:
        return "", "", False
    m = re.fullmatch(r"'((?:[^'\\]|\\.)*)'", expr)
    if m:
        raw = m.group(1)
        short = raw.rsplit("/", 1)[-1]
        if not short:
            return "", "", False
        if "${" in short:
            return "", _build_template_pattern(short), False
        return short, "", True
    fm = _BICEP_FORMAT_RE.match(expr)
    if fm:
        tmpl = re.sub(r"\{\d+\}", "${_}", fm.group(1)).rsplit("/", 1)[-1]
        if "${" in tmpl:
            return "", _build_template_pattern(tmpl), False
        return (tmpl, "", True) if tmpl else ("", "", False)
    return "", "", False


_BICEP_PROP_KV_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.+)$")
_BICEP_TAG_KV_RE = re.compile(
    r"^\s*(?:'([^']+)'|([A-Za-z_][A-Za-z0-9_-]*))\s*:\s*'((?:[^'\\]|\\.)*)'\s*,?\s*$"
)


def _extract_arm_posture(props: dict[str, Any]) -> dict[str, bool]:
    """Extract explicitly declared security posture booleans from ARM resource properties."""
    posture: dict[str, bool] = {}
    if not isinstance(props, dict):
        return posture

    dla = props.get("disableLocalAuth")
    if isinstance(dla, bool):
        posture["local_auth_disabled"] = dla

    pna = props.get("publicNetworkAccess")
    if isinstance(pna, str):
        low = pna.strip().lower()
        if low == "disabled":
            posture["public_network_access_disabled"] = True
        elif low == "enabled":
            posture["public_network_access_disabled"] = False

    rai = props.get("raiPolicyName")
    if isinstance(rai, str) and rai.strip():
        posture["guardrail_attached"] = True

    api_profile = props.get("apiServerAccessProfile")
    if isinstance(api_profile, dict) and isinstance(api_profile.get("enablePrivateCluster"), bool):
        posture["network_isolated"] = api_profile["enablePrivateCluster"]
    else:
        nacls = props.get("networkAcls")
        if isinstance(nacls, dict) and str(nacls.get("defaultAction") or "").strip().lower() == "deny":
            posture["network_isolated"] = True

    enc = props.get("encryption")
    if isinstance(enc, dict):
        key_src = str(enc.get("keySource") or "").strip().lower()
        kv_props = enc.get("keyVaultProperties")
        if key_src == "microsoft.keyvault" or (isinstance(kv_props, dict) and bool(kv_props)):
            posture["cmk_encrypted"] = True

    cfg = props.get("configuration")
    if isinstance(cfg, dict):
        ingress = cfg.get("ingress")
        if isinstance(ingress, dict) and isinstance(ingress.get("external"), bool):
            posture["public_network_access_disabled"] = not ingress["external"]

    return posture


def _extract_cfn_posture(props: dict[str, Any]) -> dict[str, bool]:
    """Extract explicitly declared security posture booleans from CloudFormation Properties."""
    posture: dict[str, bool] = {}
    if not isinstance(props, dict):
        return posture

    def _is_set(val: Any) -> bool:
        if isinstance(val, str):
            return bool(val.strip())
        if isinstance(val, dict):
            return bool(val)
        return False

    dla = props.get("DisableLocalAuth")
    if isinstance(dla, bool):
        posture["local_auth_disabled"] = dla

    pna = props.get("PublicNetworkAccess")
    if isinstance(pna, str):
        low = pna.strip().lower()
        if low == "disabled":
            posture["public_network_access_disabled"] = True
        elif low == "enabled":
            posture["public_network_access_disabled"] = False
    elif isinstance(props.get("DirectInternetAccess"), str):
        low = props["DirectInternetAccess"].strip().lower()
        if low == "disabled":
            posture["public_network_access_disabled"] = True
        elif low == "enabled":
            posture["public_network_access_disabled"] = False
    elif isinstance(props.get("AppNetworkAccessType"), str):
        low = props["AppNetworkAccessType"].strip().lower()
        if low == "vpconly":
            posture["public_network_access_disabled"] = True
        elif low == "publicinternetonly":
            posture["public_network_access_disabled"] = False

    guard_cfg = props.get("GuardrailConfiguration")
    if isinstance(guard_cfg, dict) and _is_set(guard_cfg.get("GuardrailIdentifier")):
        posture["guardrail_attached"] = True

    vpc_cfg = props.get("VpcConfig")
    if isinstance(vpc_cfg, dict):
        subnets = vpc_cfg.get("SubnetIds")
        if (isinstance(subnets, list) and bool(subnets)) or isinstance(subnets, dict):
            posture["network_isolated"] = True
    if "network_isolated" not in posture and (_is_set(props.get("SubnetId")) or _is_set(props.get("VpcId"))):
        posture["network_isolated"] = True

    if (
        _is_set(props.get("KmsKeyId"))
        or _is_set(props.get("KmsKeyArn"))
        or _is_set(props.get("CustomerEncryptionKeyArn"))
    ):
        posture["cmk_encrypted"] = True

    return posture


def _emit_bicep_frame(
    frame: dict[str, Any],
    file_path: str,
    repo_url: str,
    commit_sha: str,
    out: list[dict[str, Any]],
    *,
    compute_only: bool = False,
) -> None:
    if frame["existing"]:
        return
    full_type = str(frame["full_type"])
    canonical = _lookup_azure_type(full_type, compute_only=compute_only)
    if not canonical:
        return
    name_expr = frame.get("name_expr")
    if isinstance(name_expr, str):
        name, pattern, resolved = _resolve_bicep_name(name_expr)
    else:
        name, pattern, resolved = "", "", False
    security_posture = frame.get("security_posture") or None
    safe_tags = frame.get("safe_tags") or None
    out.append(
        _make_declaration(
            cloud="azure",
            canonical_resource_type=canonical,
            iac_format="bicep",
            source_type=full_type,
            name=name,
            name_pattern=pattern,
            resolved=resolved,
            logical_id="",
            address="",
            file_path=file_path,
            line=int(frame["line"]),
            repo_url=repo_url,
            commit_sha=commit_sha,
            tags=safe_tags,
            security_posture=security_posture,
        )
    )


def _parse_bicep(
    text: str,
    file_path: str,
    repo_url: str,
    commit_sha: str,
    *,
    compute_only: bool = False,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    lines = text.splitlines()
    depth = 0
    in_block_comment = False
    stack: list[dict[str, Any]] = []

    for idx, line in enumerate(lines, start=1):
        if in_block_comment:
            delta, in_block_comment = _bicep_brace_delta(line, in_block_comment)
            depth += delta
            continue

        rm = _BICEP_RESOURCE_HEAD_RE.match(line)
        if rm:
            raw_type = rm.group(2).strip()
            is_existing = bool(rm.group(3))
            if "/" not in raw_type and stack:
                full_type = f"{stack[-1]['full_type']}/{raw_type}"
            else:
                full_type = raw_type
            delta, in_block_comment = _bicep_brace_delta(line, in_block_comment)
            prev_depth = depth
            depth += delta
            frame: dict[str, Any] = {
                "full_type": full_type,
                "existing": is_existing,
                "line": idx,
                "start_depth": prev_depth,
                "body_depth": depth if delta > 0 else prev_depth + 1,
                "opened": delta > 0,
                "name_expr": None,
                "tags_depth": None,
                "safe_tags": {},
                "props_depth": None,
                "nested_prop_block": None,
                "nested_prop_depth": None,
                "sub_nested_prop_block": None,
                "sub_nested_prop_depth": None,
                "security_posture": {},
            }
            if delta == 0 and "{" in line and "}" in line:
                # Single-line resource block
                open_i = line.find("{")
                close_i = line.rfind("}")
                nm = _BICEP_NAME_PROP_RE.match(line[open_i + 1 : close_i].strip())
                if nm:
                    frame["name_expr"] = nm.group(1)
                _emit_bicep_frame(frame, file_path, repo_url, commit_sha, out, compute_only=compute_only)
            else:
                stack.append(frame)
            continue

        delta, in_block_comment = _bicep_brace_delta(line, in_block_comment)
        if stack:
            top = stack[-1]
            cleaned_line = _strip_bicep_line_comment(line)
            if not top["opened"] and "{" in cleaned_line:
                top["opened"] = True
                top["body_depth"] = depth + 1
            elif top["opened"]:
                if depth == top["body_depth"]:
                    if top["name_expr"] is None:
                        nm = _BICEP_NAME_PROP_RE.match(cleaned_line)
                        if nm:
                            top["name_expr"] = nm.group(1)
                    if re.match(r"^\s*tags\s*:\s*\{", cleaned_line):
                        if delta > 0:
                            top["tags_depth"] = depth + 1
                        elif delta == 0 and "}" in cleaned_line:
                            inner_tags = cleaned_line[cleaned_line.find("{") + 1 : cleaned_line.rfind("}")]
                            for seg in inner_tags.split(","):
                                tm = _BICEP_TAG_KV_RE.match(seg)
                                if tm:
                                    tk = _normalize_tag_key(tm.group(1) or tm.group(2))
                                    tv_raw = tm.group(3)
                                    if tk in _SAFE_TAG_KEYS and "${" not in tv_raw:
                                        tv = _sanitize_safe_tag_value(tv_raw)
                                        if tv is not None:
                                            top["safe_tags"][tk] = tv
                    elif re.match(r"^\s*properties\s*:\s*\{", cleaned_line) and delta > 0:
                        top["props_depth"] = depth + 1
                elif top["tags_depth"] is not None and depth == top["tags_depth"]:
                    tm = _BICEP_TAG_KV_RE.match(cleaned_line)
                    if tm:
                        tk = _normalize_tag_key(tm.group(1) or tm.group(2))
                        tv_raw = tm.group(3)
                        if tk in _SAFE_TAG_KEYS and "${" not in tv_raw:
                            tv = _sanitize_safe_tag_value(tv_raw)
                            if tv is not None:
                                top["safe_tags"][tk] = tv
                elif top["props_depth"] is not None and depth == top["props_depth"]:
                    pm = _BICEP_PROP_KV_RE.match(cleaned_line)
                    if pm:
                        pkey = pm.group(1)
                        pval_raw = pm.group(2).strip()
                        pval_low = pval_raw.strip("'").strip().lower()
                        posture = top["security_posture"]
                        if pkey == "disableLocalAuth":
                            if pval_raw.lower() == "true":
                                posture["local_auth_disabled"] = True
                            elif pval_raw.lower() == "false":
                                posture["local_auth_disabled"] = False
                        elif pkey == "publicNetworkAccess":
                            if pval_low == "disabled":
                                posture["public_network_access_disabled"] = True
                            elif pval_low == "enabled":
                                posture["public_network_access_disabled"] = False
                        elif pkey == "raiPolicyName" and pval_raw and pval_raw not in ("''", "null"):
                            posture["guardrail_attached"] = True
                        elif (
                            pkey in ("apiServerAccessProfile", "networkAcls", "encryption", "configuration")
                            and pval_raw.startswith("{")
                            and delta > 0
                        ):
                            top["nested_prop_block"] = pkey
                            top["nested_prop_depth"] = depth + 1
                elif top["nested_prop_block"] and depth == top["nested_prop_depth"]:
                    pm = _BICEP_PROP_KV_RE.match(cleaned_line)
                    if pm:
                        pkey = pm.group(1)
                        pval_raw = pm.group(2).strip()
                        pval_low = pval_raw.strip("'").strip().lower()
                        posture = top["security_posture"]
                        nblk = top["nested_prop_block"]
                        if nblk == "apiServerAccessProfile" and pkey == "enablePrivateCluster":
                            if pval_raw.lower() == "true":
                                posture["network_isolated"] = True
                            elif pval_raw.lower() == "false":
                                posture["network_isolated"] = False
                        elif nblk == "networkAcls" and pkey == "defaultAction" and pval_low == "deny":
                            posture["network_isolated"] = True
                        elif nblk == "encryption":
                            if pkey == "keySource" and pval_low == "microsoft.keyvault":
                                posture["cmk_encrypted"] = True
                            elif pkey == "keyVaultProperties":
                                posture["cmk_encrypted"] = True
                        elif nblk == "configuration" and pkey == "ingress":
                            if pval_raw.startswith("{") and delta > 0:
                                top["sub_nested_prop_block"] = "ingress"
                                top["sub_nested_prop_depth"] = depth + 1
                            elif pval_raw.startswith("{") and delta == 0 and "}" in pval_raw:
                                inner_ing = pval_raw[pval_raw.find("{") + 1 : pval_raw.rfind("}")]
                                ext_m = re.search(r"\bexternal\s*:\s*(true|false)\b", inner_ing, re.IGNORECASE)
                                if ext_m:
                                    posture["public_network_access_disabled"] = ext_m.group(1).lower() == "false"
                elif top["sub_nested_prop_block"] and depth == top["sub_nested_prop_depth"]:
                    pm = _BICEP_PROP_KV_RE.match(cleaned_line)
                    if pm:
                        pkey = pm.group(1)
                        pval_raw = pm.group(2).strip().rstrip(",")
                        posture = top["security_posture"]
                        if top["sub_nested_prop_block"] == "ingress" and pkey == "external":
                            if pval_raw.lower() == "false":
                                posture["public_network_access_disabled"] = True
                            elif pval_raw.lower() == "true":
                                posture["public_network_access_disabled"] = False

        depth += delta

        if stack:
            top = stack[-1]
            if top["sub_nested_prop_depth"] is not None and depth < top["sub_nested_prop_depth"]:
                top["sub_nested_prop_block"] = None
                top["sub_nested_prop_depth"] = None
            if top["nested_prop_depth"] is not None and depth < top["nested_prop_depth"]:
                top["nested_prop_block"] = None
                top["nested_prop_depth"] = None
            if top["props_depth"] is not None and depth < top["props_depth"]:
                top["props_depth"] = None
            if top["tags_depth"] is not None and depth < top["tags_depth"]:
                top["tags_depth"] = None

        while stack and stack[-1]["opened"] and depth <= stack[-1]["start_depth"]:
            finished = stack.pop()
            _emit_bicep_frame(finished, file_path, repo_url, commit_sha, out, compute_only=compute_only)

    return out


# ---------------------------------------------------------------------------
# Azure ARM template JSON parsing
# ---------------------------------------------------------------------------


def _split_arm_args(arg_str: str) -> list[str]:
    """Split top-level comma-separated arguments inside an ARM expression function call."""
    args: list[str] = []
    cur: list[str] = []
    paren_depth = 0
    in_str = False
    i = 0
    n = len(arg_str)
    while i < n:
        ch = arg_str[i]
        if in_str:
            cur.append(ch)
            if ch == "'":
                if i + 1 < n and arg_str[i + 1] == "'":
                    cur.append("'")
                    i += 2
                    continue
                in_str = False
            i += 1
            continue
        if ch == "'":
            in_str = True
            cur.append(ch)
        elif ch == "(":
            paren_depth += 1
            cur.append(ch)
        elif ch == ")":
            paren_depth -= 1
            cur.append(ch)
        elif ch == "," and paren_depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        args.append(tail)
    return args


def _resolve_arm_name(raw_name: Any) -> tuple[str, str, bool]:
    if not isinstance(raw_name, str):
        return "", "", False
    s = raw_name.strip()
    if not s:
        return "", "", False

    # ARM escapes a literal leading '[' as '[['
    if s.startswith("[["):
        short = s[1:].rsplit("/", 1)[-1]
        return (short, "", True) if short else ("", "", False)

    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        cm = re.fullmatch(r"concat\((.+)\)", inner, re.IGNORECASE)
        if cm:
            parts: list[str] = []
            for arg in _split_arm_args(cm.group(1)):
                sm = re.fullmatch(r"'((?:[^']|'')*)'", arg)
                if sm:
                    parts.append(sm.group(1).replace("''", "'"))
                else:
                    parts.append("${_}")
            combined = "".join(parts).rsplit("/", 1)[-1]
            if not combined:
                return "", "", False
            if "${" in combined:
                return "", _build_template_pattern(combined), False
            return "", f"^{re.escape(combined)}$", False

        fm = re.fullmatch(r"format\((.+)\)", inner, re.IGNORECASE)
        if fm:
            args = _split_arm_args(fm.group(1))
            if args:
                sm = re.fullmatch(r"'((?:[^']|'')*)'", args[0])
                if sm:
                    tmpl = re.sub(r"\{\d+\}", "${_}", sm.group(1).replace("''", "'")).rsplit("/", 1)[-1]
                    if not tmpl:
                        return "", "", False
                    if "${" in tmpl:
                        return "", _build_template_pattern(tmpl), False
                    return "", f"^{re.escape(tmpl)}$", False
        return "", "", False

    short = s.rsplit("/", 1)[-1]
    if not short:
        return "", "", False
    if "${" in short:
        return "", _build_template_pattern(short), False
    return short, "", True


def _walk_arm_resources(
    resources: list[Any],
    parent_type: str,
    file_path: str,
    repo_url: str,
    commit_sha: str,
    out: list[dict[str, Any]],
    depth: int = 0,
    *,
    compute_only: bool = False,
) -> None:
    if depth > _MAX_RECURSION_DEPTH:
        return
    for res in resources:
        if not isinstance(res, dict):
            continue
        raw_type = str(res.get("type") or "").strip()
        if not raw_type:
            continue
        if "/" not in raw_type and parent_type:
            full_type = f"{parent_type}/{raw_type}"
        else:
            full_type = raw_type

        canonical = _lookup_azure_type(full_type, compute_only=compute_only)
        if canonical:
            name, pattern, resolved = _resolve_arm_name(res.get("name"))
            props = res.get("properties") if isinstance(res.get("properties"), dict) else {}
            security_posture = _extract_arm_posture(props)
            raw_tags = res.get("tags")
            safe_tags: dict[str, str] = {}
            if isinstance(raw_tags, dict):
                for rk, rv in raw_tags.items():
                    if not isinstance(rk, str) or not isinstance(rv, str):
                        continue
                    kn = _normalize_tag_key(rk)
                    if kn not in _SAFE_TAG_KEYS:
                        continue
                    s_val = rv.strip()
                    if not s_val or s_val.startswith("["):
                        continue
                    clean_val = _sanitize_safe_tag_value(s_val)
                    if clean_val is not None:
                        safe_tags[kn] = clean_val
            out.append(
                _make_declaration(
                    cloud="azure",
                    canonical_resource_type=canonical,
                    iac_format="arm",
                    source_type=full_type,
                    name=name,
                    name_pattern=pattern,
                    resolved=resolved,
                    logical_id="",
                    address="",
                    file_path=file_path,
                    line=None,
                    repo_url=repo_url,
                    commit_sha=commit_sha,
                    tags=safe_tags or None,
                    security_posture=security_posture or None,
                )
            )

        nested = res.get("resources")
        if isinstance(nested, list):
            _walk_arm_resources(
                nested, full_type, file_path, repo_url, commit_sha, out, depth + 1, compute_only=compute_only
            )

        # Support inline nested Microsoft.Resources/deployments templates
        if full_type.lower() == "microsoft.resources/deployments":
            props = res.get("properties")
            if isinstance(props, dict):
                tmpl = props.get("template")
                if isinstance(tmpl, dict) and isinstance(tmpl.get("resources"), list):
                    _walk_arm_resources(
                        tmpl["resources"],
                        "",
                        file_path,
                        repo_url,
                        commit_sha,
                        out,
                        depth + 1,
                        compute_only=compute_only,
                    )


def _parse_arm_json(
    doc: dict[str, Any],
    file_path: str,
    repo_url: str,
    commit_sha: str,
    *,
    compute_only: bool = False,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    resources = doc.get("resources")
    if isinstance(resources, list):
        _walk_arm_resources(resources, "", file_path, repo_url, commit_sha, out, compute_only=compute_only)
    return out


# ---------------------------------------------------------------------------
# AWS CloudFormation YAML / JSON & CDK synthesized templates
# ---------------------------------------------------------------------------


class _CfnLoader(yaml.SafeLoader):
    """Safe YAML loader that tolerates CloudFormation short-form intrinsic tags."""


def _cfn_tag_constructor(loader: yaml.SafeLoader, suffix: str, node: yaml.Node) -> Any:
    if suffix == "Sub":
        if isinstance(node, yaml.ScalarNode):
            return {"Fn::Sub": loader.construct_scalar(node)}
        if isinstance(node, yaml.SequenceNode):
            seq = loader.construct_sequence(node)
            return {"Fn::Sub": seq}
    if suffix == "Join" and isinstance(node, yaml.SequenceNode):
        return {"Fn::Join": loader.construct_sequence(node)}
    return {"__intrinsic__": suffix}


_CfnLoader.add_multi_constructor("!", _cfn_tag_constructor)


def _resolve_cfn_name(val: Any) -> tuple[str, str, bool]:
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return "", "", False
        if "${" in s:
            return "", _build_template_pattern(s), False
        return s, "", True

    if isinstance(val, dict):
        if "Fn::Sub" in val:
            sub = val["Fn::Sub"]
            tmpl = sub[0] if isinstance(sub, list) and sub and isinstance(sub[0], str) else sub
            if isinstance(tmpl, str) and tmpl.strip():
                t = tmpl.strip()
                if "${" in t:
                    return "", _build_template_pattern(t), False
                return t, "", True
            return "", "", False

        if "Fn::Join" in val:
            join = val["Fn::Join"]
            if isinstance(join, list) and len(join) == 2 and isinstance(join[0], str) and isinstance(join[1], list):
                delim, items = join[0], join[1]
                rendered = [it if isinstance(it, str) else "${_}" for it in items]
                joined = delim.join(rendered).strip()
                if not joined:
                    return "", "", False
                if "${" in joined:
                    return "", _build_template_pattern(joined), False
                return joined, "", True
            return "", "", False

    return "", "", False


def _is_cloudformation_doc(doc: dict[str, Any]) -> bool:
    if "AWSTemplateFormatVersion" in doc:
        return True
    resources = doc.get("Resources")
    if isinstance(resources, dict):
        return any(
            isinstance(res, dict) and str(res.get("Type") or "").startswith("AWS::")
            for res in resources.values()
        )
    return False


def _parse_cloudformation(
    doc: dict[str, Any],
    file_path: str,
    repo_url: str,
    commit_sha: str,
    *,
    compute_only: bool = False,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    resources = doc.get("Resources")
    if not isinstance(resources, dict):
        return out
    for logical_id, res in resources.items():
        if not isinstance(res, dict):
            continue
        cfn_type = str(res.get("Type") or "").strip()
        spec = _lookup_cfn_spec(cfn_type, compute_only=compute_only)
        if spec is None:
            continue
        canonical_type, name_props = spec
        props = res.get("Properties") if isinstance(res.get("Properties"), dict) else {}
        name, pattern, resolved = "", "", False
        for prop in name_props:
            if prop in props:
                name, pattern, resolved = _resolve_cfn_name(props[prop])
                break
        security_posture = _extract_cfn_posture(props)
        raw_tags = props.get("Tags")
        safe_tags: dict[str, str] = {}
        if isinstance(raw_tags, list):
            for entry in raw_tags:
                if not isinstance(entry, dict):
                    continue
                rk = entry.get("Key")
                rv = entry.get("Value")
                if not isinstance(rk, str) or not isinstance(rv, str):
                    continue
                kn = _normalize_tag_key(rk)
                if kn not in _SAFE_TAG_KEYS:
                    continue
                clean_val = _sanitize_safe_tag_value(rv)
                if clean_val is not None:
                    safe_tags[kn] = clean_val
        elif isinstance(raw_tags, dict):
            for rk, rv in raw_tags.items():
                if not isinstance(rk, str) or not isinstance(rv, str):
                    continue
                kn = _normalize_tag_key(rk)
                if kn not in _SAFE_TAG_KEYS:
                    continue
                clean_val = _sanitize_safe_tag_value(rv)
                if clean_val is not None:
                    safe_tags[kn] = clean_val
        out.append(
            _make_declaration(
                cloud="aws",
                canonical_resource_type=canonical_type,
                iac_format="cloudformation",
                source_type=cfn_type,
                name=name,
                name_pattern=pattern,
                resolved=resolved,
                logical_id=str(logical_id),
                address="",
                file_path=file_path,
                line=None,
                repo_url=repo_url,
                commit_sha=commit_sha,
                tags=safe_tags or None,
                security_posture=security_posture or None,
            )
        )
    return out


# ---------------------------------------------------------------------------
# Kubernetes manifest parsing (YAML / JSON)
# ---------------------------------------------------------------------------


def _is_k8s_doc(doc: Any) -> bool:
    return (
        isinstance(doc, dict)
        and isinstance(doc.get("apiVersion"), str)
        and bool(doc["apiVersion"].strip())
        and isinstance(doc.get("kind"), str)
        and bool(doc["kind"].strip())
    )


def _extract_k8s_pod_spec(doc: dict[str, Any], kind_low: str) -> dict[str, Any]:
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        return {}
    if kind_low == "pod":
        return spec
    if kind_low == "cronjob":
        job_tmpl = spec.get("jobTemplate")
        if isinstance(job_tmpl, dict):
            jspec = job_tmpl.get("spec")
            if isinstance(jspec, dict):
                tmpl = jspec.get("template")
                if isinstance(tmpl, dict) and isinstance(tmpl.get("spec"), dict):
                    return tmpl["spec"]
        return {}
    tmpl = spec.get("template")
    if isinstance(tmpl, dict) and isinstance(tmpl.get("spec"), dict):
        return tmpl["spec"]
    return {}


def _k8s_positive_resource_qty(raw: Any) -> bool:
    if isinstance(raw, bool):
        return False
    if isinstance(raw, (int, float)):
        return raw > 0
    if isinstance(raw, str):
        cleaned = raw.strip()
        try:
            return float(cleaned) > 0
        except ValueError:
            return False
    return False


def _k8s_pod_spec_is_explicit_ai(pod_spec: dict[str, Any]) -> bool:
    if not pod_spec:
        return False
    for list_key in ("containers", "initContainers"):
        ctrs = pod_spec.get(list_key)
        if not isinstance(ctrs, list):
            continue
        for ctr in ctrs:
            if not isinstance(ctr, dict):
                continue
            image = str(ctr.get("image") or "").strip()
            if image:
                # Strip @digest and :tag before matching image markers
                image_no_digest = image.split("@", 1)[0]
                last_slash = image_no_digest.rfind("/")
                last_colon = image_no_digest.rfind(":")
                image_path = image_no_digest[:last_colon] if last_colon > last_slash else image_no_digest
                if _K8S_AI_IMAGE_RE.search(image_path):
                    return True
            resources = ctr.get("resources")
            if isinstance(resources, dict):
                for section in ("limits", "requests"):
                    rmap = resources.get(section)
                    if not isinstance(rmap, dict):
                        continue
                    for rkey, rval in rmap.items():
                        if str(rkey).strip().lower() in _K8S_GPU_RESOURCE_KEYS and _k8s_positive_resource_qty(rval):
                            return True
    return False


def _parse_kubernetes_doc(
    doc: Any,
    file_path: str,
    repo_url: str,
    commit_sha: str,
    *,
    compute_only: bool = False,
    depth: int = 0,
) -> list[dict[str, Any]]:
    if depth > _MAX_RECURSION_DEPTH or not _is_k8s_doc(doc):
        return []
    kind_raw = str(doc["kind"]).strip()
    kind_low = kind_raw.lower()
    api_version = str(doc["apiVersion"]).strip()

    if kind_low == "list":
        out: list[dict[str, Any]] = []
        items = doc.get("items")
        if isinstance(items, list):
            for item in items:
                out.extend(
                    _parse_kubernetes_doc(
                        item, file_path, repo_url, commit_sha, compute_only=compute_only, depth=depth + 1
                    )
                )
        return out

    metadata = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    name = str(metadata.get("name") or "").strip()
    if not name:
        return []
    namespace = str(metadata.get("namespace") or "").strip()

    canonical_kind = ""
    if kind_low in _K8S_AI_CRDS:
        if compute_only:
            return []
        canonical_kind = _K8S_AI_CRDS[kind_low]
    elif kind_low in _K8S_WORKLOAD_KINDS:
        pod_spec = _extract_k8s_pod_spec(doc, kind_low)
        is_ai = _k8s_pod_spec_is_explicit_ai(pod_spec)
        if compute_only and is_ai:
            return []
        if not compute_only and not is_ai:
            return []
        canonical_kind = _K8S_WORKLOAD_KINDS[kind_low]
    else:
        return []

    safe_tags: dict[str, str] = {}
    for meta_key in ("labels", "annotations"):
        raw_map = metadata.get(meta_key)
        if not isinstance(raw_map, dict):
            continue
        for rk, rv in raw_map.items():
            if not isinstance(rk, str) or not isinstance(rv, str):
                continue
            kn = _normalize_k8s_tag_key(rk)
            if kn not in _SAFE_TAG_KEYS:
                continue
            clean_val = _sanitize_safe_tag_value(rv)
            if clean_val is not None:
                safe_tags[kn] = clean_val

    address = f"{namespace}/{canonical_kind}/{name}" if namespace else f"{canonical_kind}/{name}"
    return [
        _make_declaration(
            cloud="kubernetes",
            canonical_resource_type=f"kubernetes/{canonical_kind}",
            iac_format="kubernetes",
            source_type=f"{api_version}/{kind_raw}",
            name=name,
            name_pattern="",
            resolved=True,
            logical_id="",
            address=address,
            file_path=file_path,
            line=None,
            repo_url=repo_url,
            commit_sha=commit_sha,
            tags=safe_tags or None,
        )
    ]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def _kind_enabled(kind: str, allowed_kinds: set[str] | None) -> bool:
    if allowed_kinds is None:
        return True
    if kind == "terraform":
        return "terraform" in allowed_kinds
    if kind == "terraform_plan":
        return "terraform_plan" in allowed_kinds or "terraform" in allowed_kinds
    if kind == "cloudformation":
        return "cloudformation" in allowed_kinds or "cfn" in allowed_kinds
    if kind == "kubernetes":
        return "kubernetes" in allowed_kinds or "k8s" in allowed_kinds
    return kind in allowed_kinds


def _parse_iac_files_impl(
    files: list[dict[str, Any]],
    *,
    repo_url: str = "",
    commit_sha: str = "",
    iac_kinds: tuple[str, ...] | None = None,
    compute_only: bool = False,
) -> list[dict[str, Any]]:
    declarations: list[dict[str, Any]] = []
    if not isinstance(files, list):
        return declarations

    allowed_kinds: set[str] | None = None
    if iac_kinds is not None:
        allowed_kinds = {str(k).strip().lower() for k in iac_kinds if str(k).strip()}
        if not allowed_kinds:
            return declarations

    repo_str = str(repo_url or "")
    sha_str = str(commit_sha or "")

    tf_modules: dict[str, dict[str, Any]] = {}

    def _ensure_tf_mod(mod_dir: str) -> dict[str, Any]:
        if mod_dir not in tf_modules:
            tf_modules[mod_dir] = {
                "vars_meta": {},
                "raw_locals": {},
                "raw_local_maps": {},
                "resources": [],
                "modules": [],
                "tfvars_auto": [],
                "tfvars_named": [],
            }
        return tf_modules[mod_dir]

    def _merge_tf_blocks(mod_dir: str, blocks: dict[str, Any]) -> None:
        bucket = _ensure_tf_mod(mod_dir)
        bucket["vars_meta"].update(blocks["vars_meta"])
        bucket["raw_locals"].update(blocks["raw_locals"])
        bucket["raw_local_maps"].update(blocks["raw_local_maps"])
        bucket["resources"].extend(blocks["resources"])
        bucket["modules"].extend(blocks["modules"])

    def _record_tfvars(mod_dir: str, file_path: str, values: dict[str, str | bool]) -> None:
        cls = _classify_tfvars_filename(file_path)
        if cls is None or not values:
            return
        tier, sort_key = cls
        bucket = _ensure_tf_mod(mod_dir)
        if tier in (1, 2, 3, 4):
            bucket["tfvars_auto"].append((tier, sort_key, values))
        else:
            bucket["tfvars_named"].append((sort_key, values))

    for item in files:
        if not isinstance(item, dict):
            continue
        raw_path = item.get("path")
        text = item.get("text")
        if not isinstance(raw_path, str) or not isinstance(text, str) or not text.strip():
            continue

        file_path = _normalize_posix_path(raw_path)
        low_path = file_path.lower()

        try:
            if low_path.endswith(".tfvars.json"):
                if not _kind_enabled("terraform", allowed_kinds):
                    continue
                doc = json.loads(text)
                if isinstance(doc, dict):
                    mod_dir = posixpath.dirname(file_path)
                    _record_tfvars(mod_dir, file_path, _parse_tfvars_json(doc))
            elif low_path.endswith(".tfvars"):
                if not _kind_enabled("terraform", allowed_kinds):
                    continue
                mod_dir = posixpath.dirname(file_path)
                _record_tfvars(mod_dir, file_path, _parse_tfvars_hcl(text))
            elif low_path.endswith(".tf.json"):
                if not (_kind_enabled("terraform", allowed_kinds) or _kind_enabled("terraform_plan", allowed_kinds)):
                    continue
                doc = json.loads(text)
                if not isinstance(doc, dict):
                    continue
                if "planned_values" in doc or (
                    isinstance(doc.get("values"), dict) and "root_module" in doc["values"]
                ):
                    if _kind_enabled("terraform_plan", allowed_kinds):
                        declarations.extend(
                            _parse_terraform_plan_json(doc, file_path, repo_str, sha_str, compute_only=compute_only)
                        )
                elif _kind_enabled("terraform", allowed_kinds):
                    mod_dir = posixpath.dirname(file_path)
                    _merge_tf_blocks(mod_dir, _parse_tf_json_file_blocks(doc, file_path, compute_only=compute_only))
            elif low_path.endswith(".tf"):
                if not _kind_enabled("terraform", allowed_kinds):
                    continue
                mod_dir = posixpath.dirname(file_path)
                _merge_tf_blocks(mod_dir, _parse_hcl_file_blocks(text, file_path, compute_only=compute_only))
            elif low_path.endswith(".bicep"):
                if not _kind_enabled("bicep", allowed_kinds):
                    continue
                declarations.extend(_parse_bicep(text, file_path, repo_str, sha_str, compute_only=compute_only))
            elif low_path.endswith(".json"):
                doc = json.loads(text)
                if not isinstance(doc, dict):
                    continue
                if (
                    "planned_values" in doc
                    or (isinstance(doc.get("values"), dict) and "root_module" in doc["values"])
                    or ("terraform_version" in doc and "resource_changes" in doc)
                ):
                    if _kind_enabled("terraform_plan", allowed_kinds):
                        declarations.extend(
                            _parse_terraform_plan_json(doc, file_path, repo_str, sha_str, compute_only=compute_only)
                        )
                elif "deploymenttemplate" in str(doc.get("$schema") or "").lower():
                    if _kind_enabled("arm", allowed_kinds):
                        declarations.extend(_parse_arm_json(doc, file_path, repo_str, sha_str, compute_only=compute_only))
                elif _is_cloudformation_doc(doc):
                    if _kind_enabled("cloudformation", allowed_kinds):
                        declarations.extend(
                            _parse_cloudformation(doc, file_path, repo_str, sha_str, compute_only=compute_only)
                        )
                elif _is_k8s_doc(doc):
                    if _kind_enabled("kubernetes", allowed_kinds):
                        declarations.extend(
                            _parse_kubernetes_doc(doc, file_path, repo_str, sha_str, compute_only=compute_only)
                        )
            elif low_path.endswith((".yaml", ".yml", ".template")):
                if not (_kind_enabled("cloudformation", allowed_kinds) or _kind_enabled("kubernetes", allowed_kinds)):
                    continue
                if text.lstrip().startswith("{"):
                    docs = [json.loads(text)]
                else:
                    try:
                        docs = list(yaml.safe_load_all(text))
                    except yaml.YAMLError:
                        if not _kind_enabled("cloudformation", allowed_kinds):
                            continue
                        single = yaml.load(text, Loader=_CfnLoader)  # noqa: S506 (SafeLoader subclass)
                        docs = [single] if isinstance(single, dict) else []
                for doc in docs:
                    if not isinstance(doc, dict):
                        continue
                    if _is_cloudformation_doc(doc):
                        if _kind_enabled("cloudformation", allowed_kinds):
                            declarations.extend(
                                _parse_cloudformation(doc, file_path, repo_str, sha_str, compute_only=compute_only)
                            )
                    elif _is_k8s_doc(doc):
                        if _kind_enabled("kubernetes", allowed_kinds):
                            declarations.extend(
                                _parse_kubernetes_doc(doc, file_path, repo_str, sha_str, compute_only=compute_only)
                            )
        except Exception:  # noqa: BLE001 — malformed IaC files must never crash parsing
            continue

    if tf_modules and _kind_enabled("terraform", allowed_kinds):
        child_module_dirs: set[str] = set()
        for mod_dir, mod_data in tf_modules.items():
            ctx_vars, ctx_locals, ctx_partial_locals, _, _, ctx_var_patterns = _resolve_module_contexts(mod_data)
            for mod in mod_data["modules"]:
                is_json = bool(mod["is_json"])
                if is_json:
                    src_val, _, src_ok = _resolve_tf_json_val(
                        mod["attrs"].get("source"), ctx_vars, ctx_locals, ctx_partial_locals, ctx_var_patterns
                    )
                else:
                    src_val, _, src_ok = _resolve_tf_expr_with_ctx(
                        mod["attrs"].get("source", ""), ctx_vars, ctx_locals, ctx_partial_locals, ctx_var_patterns
                    )
                if not src_ok:
                    continue
                target_dir = _resolve_local_module_dir(mod_dir, src_val)
                if target_dir is not None and target_dir != mod_dir and target_dir in tf_modules:
                    child_module_dirs.add(target_dir)

        visited_dirs: set[str] = set()
        skipped_dirs: set[str] = set()
        for mod_dir in tf_modules:
            if mod_dir not in child_module_dirs:
                _emit_tf_module_declarations(
                    mod_dir,
                    tf_modules,
                    repo_url=repo_str,
                    commit_sha=sha_str,
                    out=declarations,
                    visited_dirs=visited_dirs,
                    skipped_dirs=skipped_dirs,
                    compute_only=compute_only,
                )
        for mod_dir in tf_modules:
            if mod_dir not in visited_dirs and mod_dir not in skipped_dirs:
                _emit_tf_module_declarations(
                    mod_dir,
                    tf_modules,
                    repo_url=repo_str,
                    commit_sha=sha_str,
                    out=declarations,
                    visited_dirs=visited_dirs,
                    skipped_dirs=skipped_dirs,
                    compute_only=compute_only,
                )

    return declarations


def parse_iac_files(
    files: list[dict[str, Any]],
    *,
    repo_url: str = "",
    commit_sha: str = "",
    iac_kinds: tuple[str, ...] | None = None,
) -> list[dict[str, Any]]:
    """Parse AI resource declarations from an in-memory list of IaC files.

    Each item in `files` is `{"path": "<repo-relative path>", "text": "<content>"}`.
    When `iac_kinds` is provided (e.g. `("terraform",)`), only those IaC kinds are parsed.
    Non-IaC files are ignored and malformed files never raise exceptions.
    Generic non-AI compute resources are never emitted here.
    """
    return _parse_iac_files_impl(
        files,
        repo_url=repo_url,
        commit_sha=commit_sha,
        iac_kinds=iac_kinds,
        compute_only=False,
    )


def parse_compute_iac_files(
    files: Mapping[str, str] | list[dict[str, Any]],
    *,
    repo_url: str = "",
    commit_sha: str = "",
    iac_kinds: tuple[str, ...] | None = None,
) -> list[dict[str, Any]]:
    """Parse generic (non-explicitly-AI) compute declarations across IaC formats.

    Accepts either a mapping `{path: text}` or the `[{"path": ..., "text": ...}]`
    shape used by `parse_iac_files`.
    """
    if isinstance(files, Mapping):
        file_list: list[dict[str, Any]] = [
            {"path": str(path), "text": text}
            for path, text in files.items()
            if isinstance(path, str) and isinstance(text, str)
        ]
    elif isinstance(files, list):
        file_list = files
    else:
        return []
    return _parse_iac_files_impl(
        file_list,
        repo_url=repo_url,
        commit_sha=commit_sha,
        iac_kinds=iac_kinds,
        compute_only=True,
    )


def _types_match(target_type: str, decl_type: str, *, cloud: str) -> bool:
    if decl_type == target_type:
        return True
    if (
        cloud == "gcp"
        and target_type.lower() == "discoveryengine.googleapis.com/engine"
        and decl_type in _GCP_DISCOVERY_ENGINE_FAMILY
    ):
        return True
    return False


def match_declarations(
    declarations: list[dict[str, Any]],
    *,
    cloud: str,
    resource_type: str,
    name: str,
    resource_id: str = "",
    tags: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Type-safe matching of a live AI or compute resource against parsed IaC declarations.

    Matches declarations with the exact same `cloud` AND canonical `resource_type`
    (or verified live Discovery Engine Engine alias). Kubernetes manifests
    (`cloud="kubernetes"`) also match cloud-hosted K8s workloads (`aws`, `azure`,
    `gcp`) strictly when the canonical target type is `kubernetes/<Kind>`.
    Supports Tier-1 `resource_id_hint`, CloudFormation `aws:cloudformation:logical-id`,
    and `yor_trace` tag correlation before resolved-name and `name_pattern` matching.
    Azure names match case-insensitively and support Foundry `<account>/<project>` leaf names.
    Never falls back to type-blind matching.
    """
    target_cloud = str(cloud or "").strip().lower()
    target_type = _canonicalize_resource_type(resource_type, cloud=target_cloud)
    target_name = str(name or "").strip()
    target_rid = str(resource_id or "").strip().lower()
    norm_tags = {str(k).strip().lower(): str(v).strip() for k, v in (tags or {}).items() if str(v).strip()}
    cfn_logical_id = norm_tags.get("aws:cloudformation:logical-id", "")
    yor_trace = norm_tags.get("yor_trace", "")

    if not target_cloud or not target_type or not target_name or not isinstance(declarations, list):
        return []

    is_k8s_target = target_type.startswith("kubernetes/")
    is_azure = target_cloud == "azure"
    target_name_cmp = target_name.lower() if is_azure else target_name
    target_leaf_cmp = target_name_cmp.rsplit("/", 1)[-1] if is_azure and "/" in target_name_cmp else target_name_cmp

    id_matches: list[dict[str, Any]] = []
    exact_matches: list[dict[str, Any]] = []
    pattern_matches: list[dict[str, Any]] = []

    for decl in declarations:
        if not isinstance(decl, dict):
            continue
        decl_cloud = str(decl.get("cloud") or "").strip().lower()
        cloud_ok = decl_cloud == target_cloud or (
            decl_cloud == "kubernetes" and is_k8s_target and target_cloud in _K8S_HOSTED_CLOUDS
        )
        if not cloud_ok:
            continue
        decl_type = _canonicalize_resource_type(
            str(decl.get("canonical_resource_type") or ""), cloud=decl_cloud
        )
        if not _types_match(target_type, decl_type, cloud=target_cloud):
            continue

        # Tier-1 deterministic resource ID / CFN logical ID / yor_trace match
        decl_rid = str(decl.get("resource_id_hint") or "").strip().lower()
        if target_rid and decl_rid and decl_rid == target_rid:
            id_matches.append(decl)
            continue
        decl_logical = str(decl.get("logical_id") or "").strip()
        if cfn_logical_id and decl_logical and decl_logical == cfn_logical_id:
            id_matches.append(decl)
            continue
        decl_tags = decl.get("tags") if isinstance(decl.get("tags"), dict) else {}
        decl_yor = str(decl_tags.get("yor_trace") or "").strip()
        if yor_trace and decl_yor and decl_yor.lower() == yor_trace.lower():
            id_matches.append(decl)
            continue

        decl_name = str(decl.get("name") or "").strip()
        decl_name_cmp = decl_name.lower() if is_azure else decl_name
        decl_leaf_cmp = decl_name_cmp.rsplit("/", 1)[-1] if is_azure and "/" in decl_name_cmp else decl_name_cmp
        if decl.get("resolved") is True and decl_name:
            if decl_name_cmp == target_name_cmp or (is_azure and decl_leaf_cmp == target_leaf_cmp and ("/" in target_name_cmp or "/" in decl_name_cmp)):
                exact_matches.append(decl)
                continue

        pattern = str(decl.get("name_pattern") or "")
        if pattern:
            flags = re.IGNORECASE if is_azure else 0
            try:
                if re.fullmatch(pattern, target_name, flags) or (is_azure and "/" in target_name and re.fullmatch(pattern, target_name.rsplit("/", 1)[-1], flags)):
                    pattern_matches.append(decl)
            except re.error:
                continue

    return id_matches + exact_matches + pattern_matches
