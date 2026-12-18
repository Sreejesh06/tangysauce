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
import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import yaml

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
    # AWS Managed AI
    "aws_kendra_index": ("aws", "AWS::Kendra::Index", ("name",)),
    "aws_lexv2models_bot": ("aws", "AWS::Lex::Bot", ("name",)),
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
}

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
) -> dict[str, Any]:
    return {
        "cloud": cloud,
        "canonical_resource_type": canonical_resource_type,
        "iac_format": iac_format,
        "source_type": source_type,
        "name": name,
        "name_pattern": name_pattern,
        "resolved": resolved,
        "logical_id": logical_id,
        "address": address,
        "file_path": file_path,
        "line": line,
        "repo_url": repo_url,
        "commit_sha": commit_sha,
    }


def _lookup_tf_spec(tf_type: str) -> tuple[str, str, tuple[str, ...]] | None:
    low = tf_type.strip().lower()
    if low in _TF_AI_SPECS:
        return _TF_AI_SPECS[low]
    if low.startswith(_DISCOVERY_ENGINE_PREFIX):
        return ("gcp", low, _DISCOVERY_ENGINE_ATTRS)
    return None


def _canonicalize_resource_type(resource_type: str, *, cloud: str = "") -> str:
    """Resolve TF, CFN, ARM/Bicep, or canonical spellings to one canonical resource type."""
    raw = str(resource_type or "").strip()
    if not raw:
        return ""
    if raw == "terraform_module":
        return "terraform_module"
    low = raw.lower()

    if low in _AZURE_AI_TYPES:
        return _AZURE_AI_TYPES[low]
    if raw in _CFN_AI_SPECS:
        return _CFN_AI_SPECS[raw][0]
    for cfn_key, (canon, _props) in _CFN_AI_SPECS.items():
        if cfn_key.lower() == low:
            return canon
    tf_spec = _lookup_tf_spec(low)
    if tf_spec is not None:
        return tf_spec[1]
    if low in _GCP_CANONICAL_ALIASES:
        return _GCP_CANONICAL_ALIASES[low]
    if cloud.lower() == "azure":
        return low
    return raw


def _build_template_pattern(template: str) -> str:
    """Convert a string containing `${...}` / `%{...}` into an anchored regex.

    Returns `""` when the template has no static literal anchor (e.g. `"${var.name}"`)
    so an unconstrained wildcard cannot match unrelated resources.
    """
    parts = _INTERP_SPLIT_RE.split(template)
    if len(parts) <= 1 or not any(parts):
        return ""
    return "^" + _NAME_WILDCARD.join(re.escape(p) for p in parts) + "$"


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
_TF_ATTR_ASSIGN_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$")
_TF_HEREDOC_RE = re.compile(r"<<-?\s*([A-Za-z_][A-Za-z0-9_]*)\s*$")
_TF_FORMAT_RE = re.compile(r'^format\(\s*"((?:[^"\\]|\\.)*)"\s*,')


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


def _resolve_tf_expr(raw_expr: str) -> tuple[str, str, bool]:
    expr = _strip_hcl_line_comment(raw_expr).strip().rstrip(",")
    if not expr:
        return "", "", False
    m = re.fullmatch(r'"((?:[^"\\]|\\.)*)"', expr)
    if m:
        val = m.group(1)
        if not val:
            return "", "", False
        if "${" in val or "%{" in val:
            return "", _build_template_pattern(val), False
        return val, "", True
    fm = _TF_FORMAT_RE.match(expr)
    if fm:
        tmpl = re.sub(r"%[sdv]", "${_}", fm.group(1))
        return "", _build_template_pattern(tmpl), False
    return "", "", False


def _resolve_tf_json_val(val: Any) -> tuple[str, str, bool]:
    if not isinstance(val, str) or not val.strip():
        return "", "", False
    s = val.strip()
    if "${" in s or "%{" in s:
        return "", _build_template_pattern(s), False
    return s, "", True


def _pick_tf_name_from_map(attrs: dict[str, Any], preferred: tuple[str, ...], *, from_hcl: bool) -> tuple[str, str, bool]:
    for key in preferred:
        if key in attrs:
            raw = attrs[key]
            if from_hcl and isinstance(raw, str):
                return _resolve_tf_expr(raw)
            return _resolve_tf_json_val(raw)
    return "", "", False


def _parse_terraform_hcl(text: str, file_path: str, repo_url: str, commit_sha: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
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
        if not rm and not mm:
            _, in_block_comment = _hcl_brace_delta(line, in_block_comment)
            i += 1
            continue

        start_line = i + 1
        depth, in_block_comment = _hcl_brace_delta(line, in_block_comment)
        attrs: dict[str, str] = {}

        # Handle single-line blocks such as `resource "t" "n" { name = "x" }`
        if depth <= 0:
            open_idx = line.find("{")
            close_idx = line.rfind("}")
            if open_idx != -1 and close_idx > open_idx:
                inner = line[open_idx + 1 : close_idx].strip()
                am = _TF_ATTR_ASSIGN_RE.match(inner)
                if am:
                    attrs[am.group(1)] = am.group(2)
            i += 1
        else:
            heredoc_delim: str | None = None
            i += 1
            while i < n and depth > 0:
                cur = lines[i]
                if heredoc_delim is not None:
                    if cur.strip() == heredoc_delim:
                        heredoc_delim = None
                    i += 1
                    continue
                if not in_block_comment and depth == 1:
                    am = _TF_ATTR_ASSIGN_RE.match(cur)
                    if am:
                        key, rhs = am.group(1), am.group(2)
                        hm = _TF_HEREDOC_RE.search(_strip_hcl_line_comment(rhs))
                        if hm:
                            heredoc_delim = hm.group(1)
                        elif key not in attrs:
                            attrs[key] = rhs
                delta, in_block_comment = _hcl_brace_delta(cur, in_block_comment)
                depth += delta
                i += 1

        if rm:
            tf_type, tf_label = rm.group(1), rm.group(2)
            spec = _lookup_tf_spec(tf_type)
            if spec is None:
                continue
            cloud, canonical_type, name_attrs = spec
            name, pattern, resolved = _pick_tf_name_from_map(attrs, name_attrs, from_hcl=True)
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
                    address=f"{tf_type}.{tf_label}",
                    file_path=file_path,
                    line=start_line,
                    repo_url=repo_url,
                    commit_sha=commit_sha,
                )
            )
        elif mm:
            mod_label = mm.group(1)
            src_raw = attrs.get("source", "")
            src_val, _, src_ok = _resolve_tf_expr(src_raw)
            if not src_ok:
                continue
            src_low = src_val.lower()
            if not any(kw in src_low for kw in _AI_MODULE_KEYWORDS):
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
                    address=f"module.{mod_label}",
                    file_path=file_path,
                    line=start_line,
                    repo_url=repo_url,
                    commit_sha=commit_sha,
                )
            )

    return out


def _parse_terraform_tf_json(doc: dict[str, Any], file_path: str, repo_url: str, commit_sha: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []

    res_blocks = doc.get("resource")
    if isinstance(res_blocks, dict):
        res_blocks = [res_blocks]
    if isinstance(res_blocks, list):
        for res_block in res_blocks:
            if not isinstance(res_block, dict):
                continue
            for tf_type, entries in res_block.items():
                spec = _lookup_tf_spec(str(tf_type))
                if spec is None or not isinstance(entries, dict):
                    continue
                cloud, canonical_type, name_attrs = spec
                for label, cfg in entries.items():
                    if isinstance(cfg, list) and cfg and isinstance(cfg[0], dict):
                        cfg = cfg[0]
                    if not isinstance(cfg, dict):
                        continue
                    name, pattern, resolved = _pick_tf_name_from_map(cfg, name_attrs, from_hcl=False)
                    out.append(
                        _make_declaration(
                            cloud=cloud,
                            canonical_resource_type=canonical_type,
                            iac_format="terraform",
                            source_type=str(tf_type),
                            name=name,
                            name_pattern=pattern,
                            resolved=resolved,
                            logical_id="",
                            address=f"{tf_type}.{label}",
                            file_path=file_path,
                            line=None,
                            repo_url=repo_url,
                            commit_sha=commit_sha,
                        )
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
                src_val = cfg.get("source")
                if not isinstance(src_val, str) or not src_val.strip():
                    continue
                if not any(kw in src_val.lower() for kw in _AI_MODULE_KEYWORDS):
                    continue
                sanitized = _sanitize_module_source(src_val)
                out.append(
                    _make_declaration(
                        cloud=_infer_module_cloud(sanitized),
                        canonical_resource_type="terraform_module",
                        iac_format="terraform",
                        source_type=sanitized,
                        name=str(mod_label),
                        name_pattern="",
                        resolved=True,
                        logical_id="",
                        address=f"module.{mod_label}",
                        file_path=file_path,
                        line=None,
                        repo_url=repo_url,
                        commit_sha=commit_sha,
                    )
                )

    return out


def _walk_tf_plan_module(
    module: dict[str, Any],
    file_path: str,
    repo_url: str,
    commit_sha: str,
    out: list[dict[str, Any]],
    depth: int = 0,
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
            spec = _lookup_tf_spec(tf_type)
            if spec is None:
                continue
            cloud, canonical_type, name_attrs = spec
            values = r.get("values") if isinstance(r.get("values"), dict) else {}
            name, pattern, resolved = _pick_tf_name_from_map(values, name_attrs, from_hcl=False)
            tf_label = str(r.get("name") or "").strip()
            address = str(r.get("address") or "").strip()
            if not address and tf_type and tf_label:
                address = f"{mod_addr}.{tf_type}.{tf_label}" if mod_addr else f"{tf_type}.{tf_label}"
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
                )
            )
    children = module.get("child_modules")
    if isinstance(children, list):
        for child in children:
            if isinstance(child, dict):
                _walk_tf_plan_module(child, file_path, repo_url, commit_sha, out, depth + 1)


def _parse_terraform_plan_json(
    doc: dict[str, Any], file_path: str, repo_url: str, commit_sha: str
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    container = doc.get("planned_values")
    if not isinstance(container, dict) or not isinstance(container.get("root_module"), dict):
        container = doc.get("values")
    if isinstance(container, dict) and isinstance(container.get("root_module"), dict):
        _walk_tf_plan_module(container["root_module"], file_path, repo_url, commit_sha, out)
        return out

    # Fallback for plan JSON files containing only resource_changes
    changes = doc.get("resource_changes")
    if isinstance(changes, list):
        for rc in changes:
            if not isinstance(rc, dict):
                continue
            tf_type = str(rc.get("type") or "").strip()
            spec = _lookup_tf_spec(tf_type)
            if spec is None:
                continue
            cloud, canonical_type, name_attrs = spec
            change = rc.get("change") if isinstance(rc.get("change"), dict) else {}
            after = change.get("after") if isinstance(change.get("after"), dict) else {}
            name, pattern, resolved = _pick_tf_name_from_map(after, name_attrs, from_hcl=False)
            tf_label = str(rc.get("name") or "").strip()
            address = str(rc.get("address") or (f"{tf_type}.{tf_label}" if tf_label else "")).strip()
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


def _emit_bicep_frame(
    frame: dict[str, Any], file_path: str, repo_url: str, commit_sha: str, out: list[dict[str, Any]]
) -> None:
    if frame["existing"]:
        return
    full_type = str(frame["full_type"])
    canonical = _AZURE_AI_TYPES.get(full_type.lower())
    if not canonical:
        return
    name_expr = frame.get("name_expr")
    if isinstance(name_expr, str):
        name, pattern, resolved = _resolve_bicep_name(name_expr)
    else:
        name, pattern, resolved = "", "", False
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
        )
    )


def _parse_bicep(text: str, file_path: str, repo_url: str, commit_sha: str) -> list[dict[str, Any]]:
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
            }
            if delta == 0 and "{" in line and "}" in line:
                # Single-line resource block
                open_i = line.find("{")
                close_i = line.rfind("}")
                nm = _BICEP_NAME_PROP_RE.match(line[open_i + 1 : close_i].strip())
                if nm:
                    frame["name_expr"] = nm.group(1)
                _emit_bicep_frame(frame, file_path, repo_url, commit_sha, out)
            else:
                stack.append(frame)
            continue

        if stack:
            top = stack[-1]
            if not top["opened"] and "{" in _strip_bicep_line_comment(line):
                top["opened"] = True
                top["body_depth"] = depth + 1
            elif top["opened"] and depth == top["body_depth"] and top["name_expr"] is None:
                nm = _BICEP_NAME_PROP_RE.match(line)
                if nm:
                    top["name_expr"] = nm.group(1)

        delta, in_block_comment = _bicep_brace_delta(line, in_block_comment)
        depth += delta

        while stack and stack[-1]["opened"] and depth <= stack[-1]["start_depth"]:
            finished = stack.pop()
            _emit_bicep_frame(finished, file_path, repo_url, commit_sha, out)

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

        canonical = _AZURE_AI_TYPES.get(full_type.lower())
        if canonical:
            name, pattern, resolved = _resolve_arm_name(res.get("name"))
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
                )
            )

        nested = res.get("resources")
        if isinstance(nested, list):
            _walk_arm_resources(nested, full_type, file_path, repo_url, commit_sha, out, depth + 1)

        # Support inline nested Microsoft.Resources/deployments templates
        if full_type.lower() == "microsoft.resources/deployments":
            props = res.get("properties")
            if isinstance(props, dict):
                tmpl = props.get("template")
                if isinstance(tmpl, dict) and isinstance(tmpl.get("resources"), list):
                    _walk_arm_resources(tmpl["resources"], "", file_path, repo_url, commit_sha, out, depth + 1)


def _parse_arm_json(doc: dict[str, Any], file_path: str, repo_url: str, commit_sha: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    resources = doc.get("resources")
    if isinstance(resources, list):
        _walk_arm_resources(resources, "", file_path, repo_url, commit_sha, out)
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


def _parse_cloudformation(doc: dict[str, Any], file_path: str, repo_url: str, commit_sha: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    resources = doc.get("Resources")
    if not isinstance(resources, dict):
        return out
    for logical_id, res in resources.items():
        if not isinstance(res, dict):
            continue
        cfn_type = str(res.get("Type") or "").strip()
        spec = _CFN_AI_SPECS.get(cfn_type)
        if spec is None:
            continue
        canonical_type, name_props = spec
        props = res.get("Properties") if isinstance(res.get("Properties"), dict) else {}
        name, pattern, resolved = "", "", False
        for prop in name_props:
            if prop in props:
                name, pattern, resolved = _resolve_cfn_name(props[prop])
                break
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
            )
        )
    return out


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def parse_iac_files(
    files: list[dict[str, Any]],
    *,
    repo_url: str = "",
    commit_sha: str = "",
) -> list[dict[str, Any]]:
    """Parse AI resource declarations from an in-memory list of IaC files.

    Each item in `files` is `{"path": "<repo-relative path>", "text": "<content>"}`.
    Non-IaC files are ignored and malformed files never raise exceptions.
    """
    declarations: list[dict[str, Any]] = []
    if not isinstance(files, list):
        return declarations

    repo_str = str(repo_url or "")
    sha_str = str(commit_sha or "")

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
            if low_path.endswith(".tf.json"):
                doc = json.loads(text)
                if not isinstance(doc, dict):
                    continue
                if "planned_values" in doc or (
                    isinstance(doc.get("values"), dict) and "root_module" in doc["values"]
                ):
                    declarations.extend(_parse_terraform_plan_json(doc, file_path, repo_str, sha_str))
                else:
                    declarations.extend(_parse_terraform_tf_json(doc, file_path, repo_str, sha_str))
            elif low_path.endswith(".tf"):
                declarations.extend(_parse_terraform_hcl(text, file_path, repo_str, sha_str))
            elif low_path.endswith(".bicep"):
                declarations.extend(_parse_bicep(text, file_path, repo_str, sha_str))
            elif low_path.endswith(".json"):
                doc = json.loads(text)
                if not isinstance(doc, dict):
                    continue
                if (
                    "planned_values" in doc
                    or (isinstance(doc.get("values"), dict) and "root_module" in doc["values"])
                    or ("terraform_version" in doc and "resource_changes" in doc)
                ):
                    declarations.extend(_parse_terraform_plan_json(doc, file_path, repo_str, sha_str))
                elif "deploymenttemplate" in str(doc.get("$schema") or "").lower():
                    declarations.extend(_parse_arm_json(doc, file_path, repo_str, sha_str))
                elif _is_cloudformation_doc(doc):
                    declarations.extend(_parse_cloudformation(doc, file_path, repo_str, sha_str))
            elif low_path.endswith((".yaml", ".yml", ".template")):
                if text.lstrip().startswith("{"):
                    doc = json.loads(text)
                else:
                    doc = yaml.load(text, Loader=_CfnLoader)  # noqa: S506 (SafeLoader subclass)
                if isinstance(doc, dict) and _is_cloudformation_doc(doc):
                    declarations.extend(_parse_cloudformation(doc, file_path, repo_str, sha_str))
        except Exception:  # noqa: BLE001 — malformed IaC files must never crash parsing
            continue

    return declarations


def match_declarations(
    declarations: list[dict[str, Any]],
    *,
    cloud: str,
    resource_type: str,
    name: str,
) -> list[dict[str, Any]]:
    """Type-safe matching of a live AI resource against parsed IaC declarations.

    Matches ONLY declarations with the exact same `cloud` AND canonical
    `resource_type`. Returns exact resolved-name matches first, followed by
    `name_pattern` matches for interpolated names. Never falls back to
    type-blind matching.
    """
    target_cloud = str(cloud or "").strip().lower()
    target_type = _canonicalize_resource_type(resource_type, cloud=target_cloud)
    target_name = str(name or "").strip()
    if not target_cloud or not target_type or not target_name or not isinstance(declarations, list):
        return []

    exact_matches: list[dict[str, Any]] = []
    pattern_matches: list[dict[str, Any]] = []

    for decl in declarations:
        if not isinstance(decl, dict):
            continue
        if str(decl.get("cloud") or "").strip().lower() != target_cloud:
            continue
        decl_type = _canonicalize_resource_type(
            str(decl.get("canonical_resource_type") or ""), cloud=target_cloud
        )
        if decl_type != target_type:
            continue

        decl_name = str(decl.get("name") or "")
        if decl.get("resolved") is True and decl_name and decl_name == target_name:
            exact_matches.append(decl)
            continue

        pattern = str(decl.get("name_pattern") or "")
        if pattern:
            try:
                if re.fullmatch(pattern, target_name):
                    pattern_matches.append(decl)
            except re.error:
                continue

    return exact_matches + pattern_matches
