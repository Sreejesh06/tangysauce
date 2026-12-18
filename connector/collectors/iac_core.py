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
_MAX_LOCAL_MODULE_DEPTH = 3

_SAFE_TAG_KEYS = frozenset({"owner", "team", "env", "environment", "cost_center", "service"})
_TF_SENSITIVE_IDENT_RE = re.compile(
    r"(?:^|_)(?:"
    r"secrets?|tokens?|passwords?|passwds?|pwd|keys?|credentials?|creds|"
    r"api_?key|access_?key|secret_?key|private_?key|client_?secret|auth_?token|bearer"
    r")(?:_|$)",
    re.IGNORECASE,
)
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
    return decl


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
    return bool(_TF_SENSITIVE_IDENT_RE.search(snake))


def _normalize_tag_key(raw_key: str) -> str:
    return raw_key.strip().strip('"').strip("'").lower().replace("-", "_")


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
) -> tuple[str, str, bool]:
    expr = _strip_hcl_line_comment(raw_expr).strip().rstrip(",")
    if not expr:
        return "", "", False

    vars_map = ctx_vars or {}
    locals_map = ctx_locals or {}
    partial_map = ctx_partial_locals or {}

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
            return "", _build_template_pattern(partial_map[lname]), False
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
                return "", _build_template_pattern(substituted), False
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
                    av, _, ok = _resolve_tf_expr_with_ctx(raw_arg, vars_map, locals_map, partial_map)
                    arg_vals.append(av if ok else "${_}")
                idx_iter = iter(arg_vals)
                rendered = re.sub(r"%[sdv]", lambda _m: next(idx_iter, "${_}"), fmt_str)
                if not rendered:
                    return "", "", False
                if "${" in rendered or "%{" in rendered:
                    return "", _build_template_pattern(rendered), False
                return rendered, "", True

    jm = _TF_JOIN_RE.match(expr)
    if jm:
        args = _split_hcl_delimited(jm.group(1), ",")
        if len(args) == 2:
            delim, _, delim_ok = _resolve_tf_expr_with_ctx(args[0], vars_map, locals_map, partial_map)
            list_raw = args[1].strip()
            if delim_ok and list_raw.startswith("[") and list_raw.endswith("]"):
                items = _split_hcl_delimited(list_raw[1:-1], ",")
                if items:
                    rendered_items: list[str] = []
                    for item in items:
                        iv, _, iok = _resolve_tf_expr_with_ctx(item, vars_map, locals_map, partial_map)
                        rendered_items.append(iv if iok else "${_}")
                    joined = delim.join(rendered_items)
                    if not joined:
                        return "", "", False
                    if "${" in joined or "%{" in joined:
                        return "", _build_template_pattern(joined), False
                    return joined, "", True

    return "", "", False


def _resolve_tf_expr(raw_expr: str) -> tuple[str, str, bool]:
    return _resolve_tf_expr_with_ctx(raw_expr)


def _resolve_tf_json_val(
    val: Any,
    ctx_vars: dict[str, str] | None = None,
    ctx_locals: dict[str, str] | None = None,
    ctx_partial_locals: dict[str, str] | None = None,
) -> tuple[str, str, bool]:
    if not isinstance(val, str) or not val.strip():
        return "", "", False
    s = val.strip()
    if "${" in s or "%{" in s:
        vars_map = ctx_vars or {}
        locals_map = ctx_locals or {}
        partial_map = ctx_partial_locals or {}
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
                    return "", _build_template_pattern(partial_map[lname]), False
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
            return "", _build_template_pattern(substituted), False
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
) -> tuple[str, str, bool]:
    for key in preferred:
        if key in attrs:
            raw = attrs[key]
            if from_hcl and isinstance(raw, str):
                return _resolve_tf_expr_with_ctx(raw, ctx_vars, ctx_locals, ctx_partial_locals)
            return _resolve_tf_json_val(raw, ctx_vars, ctx_locals, ctx_partial_locals)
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


def _parse_hcl_file_blocks(text: str, file_path: str) -> dict[str, Any]:
    """Parse one `.tf` file into raw variables, locals, AI/module candidate blocks."""
    vars_meta: dict[str, dict[str, Any]] = {}
    raw_locals: dict[str, str] = {}
    raw_local_maps: dict[str, dict[str, str]] = {}
    resources: list[dict[str, Any]] = []
    modules: list[dict[str, Any]] = []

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
                        elif active_local_map_key and lm:
                            mm_loc = _TF_MAP_ENTRY_RE.match(_strip_hcl_line_comment(cur))
                            if mm_loc and delta == 0:
                                lk = mm_loc.group(1) or mm_loc.group(2)
                                local_map_entries[active_local_map_key][lk] = mm_loc.group(3).strip()

                if next_depth <= 1:
                    active_tag_block = False
                    active_local_map_key = None

                depth = next_depth
                i += 1

        if rm:
            tf_type, tf_label = rm.group(1), rm.group(2)
            spec = _lookup_tf_spec(tf_type)
            if spec is not None:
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
            if not is_sensitive and "default" in attrs:
                dv, _, dok = _resolve_tf_expr_with_ctx(attrs["default"])
                if dok and dv:
                    default_val = dv
            vars_meta[vname] = {"sensitive": is_sensitive, "default": default_val}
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


def _parse_tf_json_file_blocks(doc: dict[str, Any], file_path: str) -> dict[str, Any]:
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
                if not is_sensitive and isinstance(cfg.get("default"), str) and cfg["default"].strip():
                    dv = cfg["default"].strip()
                    if "${" not in dv and "%{" not in dv:
                        default_val = dv
                vars_meta[str(vname)] = {"sensitive": is_sensitive, "default": default_val}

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
                spec = _lookup_tf_spec(str(tf_type))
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
) -> tuple[dict[str, str], dict[str, str], dict[str, str], dict[str, dict[str, str]]]:
    """Resolve non-secret variables, locals, partial locals, and tag maps for one module."""
    vars_meta: dict[str, dict[str, Any]] = mod_data["vars_meta"]
    ctx_vars: dict[str, str] = {}
    for vname, meta in vars_meta.items():
        if meta.get("sensitive") or _is_sensitive_tf_ident(vname):
            continue
        if isinstance(meta.get("default"), str) and meta["default"]:
            ctx_vars[vname] = meta["default"]

    if input_overrides:
        for k, v in input_overrides.items():
            meta = vars_meta.get(k)
            if meta is not None and meta.get("sensitive"):
                continue
            if _is_sensitive_tf_ident(k):
                continue
            if v:
                ctx_vars[k] = v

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
                    val, _, ok = _resolve_tf_expr_with_ctx(raw_expr, ctx_vars, ctx_locals, ctx_partial_locals)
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
                    val, _, ok = _resolve_tf_json_val(raw_expr, ctx_vars, ctx_locals, ctx_partial_locals)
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
            val, _, ok = _resolve_tf_expr_with_ctx(rv, ctx_vars, ctx_locals, ctx_partial_locals)
            if not ok:
                val, _, ok = _resolve_tf_json_val(rv, ctx_vars, ctx_locals, ctx_partial_locals)
            if ok and val:
                safe_map[k_norm] = val
        if safe_map:
            ctx_local_maps[lmap_name] = safe_map

    return ctx_vars, ctx_locals, ctx_partial_locals, ctx_local_maps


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
    depth: int = 0,
    stack: frozenset[str] = frozenset(),
    parent_dynamic: bool = False,
) -> None:
    mod_data = tf_modules.get(mod_dir)
    if mod_data is None:
        return
    visited_dirs.add(mod_dir)

    ctx_vars, ctx_locals, ctx_partial_locals, ctx_local_maps = _resolve_module_contexts(
        mod_data, input_overrides=input_overrides
    )

    for res in mod_data["resources"]:
        tf_type = res["tf_type"]
        tf_label = res["tf_label"]
        spec = _lookup_tf_spec(tf_type)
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
        )
        if is_json:
            safe_tags = _extract_safe_tags_from_json_map(
                attrs,
                ctx_vars=ctx_vars,
                ctx_locals=ctx_locals,
                ctx_partial_locals=ctx_partial_locals,
                resolve_templates=True,
            )
        else:
            safe_tags = _extract_safe_tags_from_hcl(
                attrs,
                res.get("inline_tag_attrs") or {},
                ctx_vars,
                ctx_locals,
                ctx_partial_locals,
                ctx_local_maps,
            )
        is_dyn = bool(res.get("is_dynamic_collection")) or parent_dynamic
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
            )
        )

    for mod in mod_data["modules"]:
        mod_label = mod["mod_label"]
        is_json = bool(mod["is_json"])
        attrs = mod["attrs"]
        if is_json:
            src_val, _, src_ok = _resolve_tf_json_val(
                attrs.get("source"), ctx_vars, ctx_locals, ctx_partial_locals
            )
        else:
            src_val, _, src_ok = _resolve_tf_expr_with_ctx(
                attrs.get("source", ""), ctx_vars, ctx_locals, ctx_partial_locals
            )
        if not src_ok:
            continue

        mod_addr = f"{module_prefix}module.{mod_label}"
        mod_dyn = bool(mod.get("is_dynamic_collection")) or parent_dynamic
        target_dir = _resolve_local_module_dir(mod_dir, src_val)
        if target_dir is not None and target_dir in tf_modules:
            if target_dir not in stack and depth < _MAX_LOCAL_MODULE_DEPTH:
                child_overrides: dict[str, str] = {}
                for ak, av in attrs.items():
                    if ak in _TF_META_SKIP_KEYS or _is_sensitive_tf_ident(ak):
                        continue
                    if is_json:
                        rv, _, rok = _resolve_tf_json_val(av, ctx_vars, ctx_locals, ctx_partial_locals)
                    elif isinstance(av, str):
                        rv, _, rok = _resolve_tf_expr_with_ctx(av, ctx_vars, ctx_locals, ctx_partial_locals)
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
                    depth=depth + 1,
                    stack=stack | {mod_dir},
                    parent_dynamic=mod_dyn,
                )
            elif skipped_dirs is not None:
                skipped_dirs.add(target_dir)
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
            safe_tags = _extract_safe_tags_from_json_map(values, resolve_templates=False)
            is_dyn = r.get("index") is not None or bool(re.search(r"\[[^\]]+\]$", address))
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
            safe_tags = _extract_safe_tags_from_json_map(after, resolve_templates=False)
            is_dyn = rc.get("index") is not None or bool(re.search(r"\[[^\]]+\]$", address))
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


def _kind_enabled(kind: str, allowed_kinds: set[str] | None) -> bool:
    if allowed_kinds is None:
        return True
    if kind == "terraform":
        return "terraform" in allowed_kinds
    if kind == "terraform_plan":
        return "terraform_plan" in allowed_kinds or "terraform" in allowed_kinds
    if kind == "cloudformation":
        return "cloudformation" in allowed_kinds or "cfn" in allowed_kinds
    return kind in allowed_kinds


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
    """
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
            }
        return tf_modules[mod_dir]

    def _merge_tf_blocks(mod_dir: str, blocks: dict[str, Any]) -> None:
        bucket = _ensure_tf_mod(mod_dir)
        bucket["vars_meta"].update(blocks["vars_meta"])
        bucket["raw_locals"].update(blocks["raw_locals"])
        bucket["raw_local_maps"].update(blocks["raw_local_maps"])
        bucket["resources"].extend(blocks["resources"])
        bucket["modules"].extend(blocks["modules"])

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
                if not (_kind_enabled("terraform", allowed_kinds) or _kind_enabled("terraform_plan", allowed_kinds)):
                    continue
                doc = json.loads(text)
                if not isinstance(doc, dict):
                    continue
                if "planned_values" in doc or (
                    isinstance(doc.get("values"), dict) and "root_module" in doc["values"]
                ):
                    if _kind_enabled("terraform_plan", allowed_kinds):
                        declarations.extend(_parse_terraform_plan_json(doc, file_path, repo_str, sha_str))
                elif _kind_enabled("terraform", allowed_kinds):
                    mod_dir = posixpath.dirname(file_path)
                    _merge_tf_blocks(mod_dir, _parse_tf_json_file_blocks(doc, file_path))
            elif low_path.endswith(".tf"):
                if not _kind_enabled("terraform", allowed_kinds):
                    continue
                mod_dir = posixpath.dirname(file_path)
                _merge_tf_blocks(mod_dir, _parse_hcl_file_blocks(text, file_path))
            elif low_path.endswith(".bicep"):
                if not _kind_enabled("bicep", allowed_kinds):
                    continue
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
                    if _kind_enabled("terraform_plan", allowed_kinds):
                        declarations.extend(_parse_terraform_plan_json(doc, file_path, repo_str, sha_str))
                elif "deploymenttemplate" in str(doc.get("$schema") or "").lower():
                    if _kind_enabled("arm", allowed_kinds):
                        declarations.extend(_parse_arm_json(doc, file_path, repo_str, sha_str))
                elif _is_cloudformation_doc(doc):
                    if _kind_enabled("cloudformation", allowed_kinds):
                        declarations.extend(_parse_cloudformation(doc, file_path, repo_str, sha_str))
            elif low_path.endswith((".yaml", ".yml", ".template")):
                if not _kind_enabled("cloudformation", allowed_kinds):
                    continue
                if text.lstrip().startswith("{"):
                    doc = json.loads(text)
                else:
                    doc = yaml.load(text, Loader=_CfnLoader)  # noqa: S506 (SafeLoader subclass)
                if isinstance(doc, dict) and _is_cloudformation_doc(doc):
                    declarations.extend(_parse_cloudformation(doc, file_path, repo_str, sha_str))
        except Exception:  # noqa: BLE001 — malformed IaC files must never crash parsing
            continue

    if tf_modules and _kind_enabled("terraform", allowed_kinds):
        child_module_dirs: set[str] = set()
        for mod_dir, mod_data in tf_modules.items():
            ctx_vars, ctx_locals, ctx_partial_locals, _ = _resolve_module_contexts(mod_data)
            for mod in mod_data["modules"]:
                is_json = bool(mod["is_json"])
                if is_json:
                    src_val, _, src_ok = _resolve_tf_json_val(
                        mod["attrs"].get("source"), ctx_vars, ctx_locals, ctx_partial_locals
                    )
                else:
                    src_val, _, src_ok = _resolve_tf_expr_with_ctx(
                        mod["attrs"].get("source", ""), ctx_vars, ctx_locals, ctx_partial_locals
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
                )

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
