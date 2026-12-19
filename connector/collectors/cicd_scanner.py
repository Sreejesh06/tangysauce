"""
Metadata-only CI/CD pipeline scanner (`connector/collectors/cicd_scanner.py`).

Read-only static analysis of CI/CD pipeline definitions across:
- GitHub Actions (`.github/workflows/*.yml|*.yaml`)
- GitLab CI (`.gitlab-ci.yml` and local files included via `include: local:`, depth <= 3)
- Azure Pipelines (`azure-pipelines.yml|.yaml` and YAML matching Azure Pipelines shape
  under `.azure-pipelines/`, `.ado/`, or `pipelines/`)
- Bitbucket Pipelines (`bitbucket-pipelines.yml|.yaml`)

Detection rules (`CICD1`-`CICD7`):
- `CICD1-PIPELINE-AI-CALL`: inline AI SDK installs, HTTP calls to AI API hosts, or `uses:`
  referencing AI actions (pattern-matched; exact GitHub Marketplace slugs are unverified).
- `CICD2-AI-SECRET-IN-PIPELINE`: AI provider secret/env names referenced via templates or
  configured in platform `secret_names`, excluding non-secret look-alikes and
  `${{ vars.* }}`/`${{ inputs.* }}`. Flags literal assignments with `embedded_secret: True`
  and `severity: "high"` without ever recording the value.
- `CICD3-UNVERIFIED-MODEL-DOWNLOAD`: CLI/script downloads of model weights or ML images.
- `CICD4-AI-INFRA-DEPLOY`: IaC/cloud/K8s deploy steps and GPU runner declarations.
- `CICD5-MISSING-IAC-OPA-GATE`: repo-level check when an IaC deploy step exists with no
  enforcing policy check across repository pipelines (or only soft-failing checks).
- `CICD6-LONGLIVED-CLOUD-KEY` / `CICD6-OIDC-MISCONFIG`: pipeline identity classification
  (`oidc`, `long_lived_key`, `runner_ambient`, `unknown`), static cloud keys, and
  `pull_request_target` + `id-token: write` OIDC hijack risk.
- `CICD7-UNTRUSTED-AI-ACTION-TRIGGER`: untrusted trigger (`pull_request_target`,
  `issue_comment`, `discussion`, `issues`) invoking an AI action with write permissions,
  secrets, or an unpinned ref (not a 40-hex commit SHA).

Privacy invariant (strict):
Never returns or stores secret values, the RHS of env/variable assignments, raw
`run:`/`script:` text, prompt text, customer-specific URL subdomains/paths, or raw YAML
error snippets. Only normalized POSIX paths, 1-based line numbers, job IDs, secret/var
NAMES, canonical package/host/action identifiers, and fixed descriptions are emitted.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import yaml

try:
    from redactor import redact_sensitive_text
except ImportError:  # pragma: no cover - package-relative fallback
    from ..redactor import redact_sensitive_text

# ---------------------------------------------------------------------------
# Constants & Detection Catalogs
# ---------------------------------------------------------------------------

_MAX_YAML_DEPTH = 32
_MAX_YAML_NODES = 50_000
_MAX_GITLAB_INCLUDE_DEPTH = 3
_MAX_NAME_LEN = 120

_GITHUB_WORKFLOW_RE = re.compile(r"^\.github/workflows/[^/]+\.ya?ml$", re.IGNORECASE)
_GITLAB_ROOT_NAMES = frozenset({".gitlab-ci.yml", ".gitlab-ci.yaml"})
_AZURE_ROOT_NAMES = frozenset({"azure-pipelines.yml", "azure-pipelines.yaml"})
_AZURE_COMMON_DIRS = (".azure-pipelines/", ".ado/", "pipelines/")
_BITBUCKET_ROOT_NAMES = frozenset({"bitbucket-pipelines.yml", "bitbucket-pipelines.yaml"})
_BITBUCKET_PIPELINE_SECTIONS = (
    "default",
    "branches",
    "pull-requests",
    "tags",
    "bookmarks",
    "custom",
)
_ML_SERVING_IMAGE_RE = re.compile(
    r"(?:^|[/:\s-])(?:vllm|ollama|text-generation-inference|tritonserver)(?:$|[/:\s-])",
    re.IGNORECASE,
)
_BB_LLM_CLI_PATTERNS: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (
        re.compile(r"\bollama\s+run\b", re.IGNORECASE),
        "llm_cli:ollama_run",
        "Step invokes LLM CLI (ollama run)",
    ),
    (
        re.compile(r"(?:^|[;&|\n])\s*(?:npx\s+)?claude(?:\s+(?!-v\b|--version\b|-h\b|--help\b)\S)", re.IGNORECASE | re.MULTILINE),
        "llm_cli:claude",
        "Step invokes LLM CLI (claude)",
    ),
    (
        re.compile(r"(?:^|[;&|\n])\s*(?:npx\s+)?(?:@openai/)?codex(?:\s+(?!-v\b|--version\b|-h\b|--help\b)\S)", re.IGNORECASE | re.MULTILINE),
        "llm_cli:codex",
        "Step invokes LLM CLI (codex)",
    ),
    (
        re.compile(r"\bopenai\s+(?:api|chat|responses)\b", re.IGNORECASE),
        "llm_cli:openai_cli",
        "Step invokes LLM CLI (openai)",
    ),
    (
        re.compile(r"(?:^|[;&|\n])\s*gemini\s+(?:-p|--prompt)\b", re.IGNORECASE | re.MULTILINE),
        "llm_cli:gemini_cli",
        "Step invokes LLM CLI (gemini)",
    ),
    (
        re.compile(r"\bllm\s+(?:prompt|chat|embed)\b", re.IGNORECASE),
        "llm_cli:llm_cli",
        "Step invokes LLM CLI (llm)",
    ),
    (
        re.compile(
            r"\b(?:python3?(?:\.\d+)?\s+-c|node\s+-e)\b[^\n]*\b(?:openai|anthropic|google\.genai|litellm|langchain|bedrock-runtime)\b",
            re.IGNORECASE,
        ),
        "llm_cli:inline_sdk",
        "Step invokes inline AI SDK code",
    ),
)
_BB_PIPE_POLICY_GATE_RE = re.compile(
    r"(?:^|[/._-])(?:checkov|tfsec|trivy|conftest|opa|kyverno|kics|terrascan|cfn-guard|ps-rule)(?:$|[/._-])",
    re.IGNORECASE,
)
_BB_PIPE_DEPLOY_RULES: tuple[tuple[re.Pattern[str], str, str, str, bool], ...] = (
    (
        re.compile(r"(?:^|[/._-])(?:sagemaker|bedrock|vertex|azure[-_]?ml|az[-_]?ml)(?:$|[/._-])", re.IGNORECASE),
        "cloud_ai",
        "ai_infra_deploy:bitbucket_ai_pipe",
        "Step runs cloud AI deployment pipe",
        True,
    ),
    (
        re.compile(r"(?:^|[/._-])(?:aws-cloudformation-deploy|cloudformation)(?:$|[/._-])", re.IGNORECASE),
        "cloudformation",
        "ai_infra_deploy:aws_cloudformation",
        "Step deploys AWS CloudFormation stack via pipe",
        False,
    ),
    (
        re.compile(r"(?:^|[/._-])(?:aws-eks-kubectl-run|google-gke-kubectl-run|kubectl-run|azure-aks-deploy)(?:$|[/._-])", re.IGNORECASE),
        "kubectl",
        "ai_infra_deploy:kubectl_apply",
        "Step deploys Kubernetes resources via pipe",
        False,
    ),
    (
        re.compile(r"(?:^|[/._-])helm-deploy(?:$|[/._-])", re.IGNORECASE),
        "helm",
        "ai_infra_deploy:helm_deploy",
        "Step deploys Helm chart via pipe",
        False,
    ),
    (
        re.compile(r"(?:^|[/._-])azure-arm-deploy(?:$|[/._-])", re.IGNORECASE),
        "azure_arm",
        "ai_infra_deploy:azure_arm_deploy",
        "Step deploys Azure ARM/Bicep template via pipe",
        False,
    ),
    (
        re.compile(r"(?:^|[/._-])aws-sam-deploy(?:$|[/._-])", re.IGNORECASE),
        "sam",
        "ai_infra_deploy:sam_deploy",
        "Step deploys AWS SAM application via pipe",
        False,
    ),
    (
        re.compile(r"(?:^|[/._-])aws-cdk-deploy(?:$|[/._-])", re.IGNORECASE),
        "cdk",
        "ai_infra_deploy:cdk_deploy",
        "Step deploys AWS CDK stack via pipe",
        False,
    ),
    (
        re.compile(r"(?:^|[/._-])google-cloud-run-deploy(?:$|[/._-])", re.IGNORECASE),
        "gcloud_run",
        "ai_infra_deploy:gcloud_run_deploy",
        "Step deploys GCP Cloud Run service via pipe",
        False,
    ),
    (
        re.compile(r"(?:^|[/._-])terraform(?:$|[/._-])", re.IGNORECASE),
        "terraform",
        "ai_infra_deploy:terraform_apply",
        "Step runs Terraform via pipe",
        False,
    ),
)
_BB_WRITE_TOKEN_NAMES = frozenset(
    {
        "BITBUCKET_ACCESS_TOKEN",
        "BITBUCKET_APP_PASSWORD",
        "BITBUCKET_TOKEN",
        "BB_TOKEN",
        "BB_APP_PASSWORD",
        "GITHUB_TOKEN",
        "GIT_TOKEN",
        "DEPLOY_KEY",
        "DEPLOY_TOKEN",
        "NPM_TOKEN",
        "PYPI_TOKEN",
    }
)

_GITLAB_RESERVED_TOP_KEYS = frozenset(
    {
        "default",
        "include",
        "stages",
        "variables",
        "workflow",
        "spec",
        "image",
        "services",
        "before_script",
        "after_script",
        "cache",
    }
)
_GITLAB_JOB_INDICATOR_KEYS = frozenset(
    {
        "script",
        "before_script",
        "after_script",
        "trigger",
        "extends",
        "stage",
        "image",
        "id_tokens",
        "tags",
        "rules",
        "only",
        "except",
        "needs",
        "artifacts",
        "environment",
    }
)

# Python AI packages (normalized lowercase hyphenated -> canonical token).
_PY_AI_PACKAGES: dict[str, str] = {
    "openai": "openai",
    "azure-openai": "openai",
    "openai-agents": "openai-agents",
    "anthropic": "anthropic",
    "claude-agent-sdk": "claude-agent-sdk",
    "google-genai": "google-genai",
    "google-generativeai": "google-genai",
    "google-adk": "google-adk",
    "google-cloud-aiplatform": "google-cloud-aiplatform",
    "vertexai": "vertexai",
    "langchain": "langchain",
    "langgraph": "langgraph",
    "langsmith": "langsmith",
    "langfuse": "langfuse",
    "crewai": "crewai",
    "autogen": "autogen",
    "pyautogen": "autogen",
    "autogen-agentchat": "autogen",
    "strands-agents": "strands-agents",
    "azure-ai-projects": "azure-ai-projects",
    "azure-ai-inference": "azure-ai-inference",
    "azure-ai-ml": "azure-ai-ml",
    "azure-ai-agents": "azure-ai-agents",
    "azure-ai-evaluation": "azure-ai-evaluation",
    "azure-search-documents": "azure-search-documents",
    "semantic-kernel": "semantic-kernel",
    "groq": "groq",
    "mistralai": "mistralai",
    "cohere": "cohere",
    "torch": "torch",
    "pytorch": "torch",
    "tensorflow": "tensorflow",
    "transformers": "transformers",
    "vllm": "vllm",
    "diffusers": "diffusers",
    "sentence-transformers": "sentence-transformers",
    "llama-index": "llama-index",
    "llamaindex": "llama-index",
    "mcp": "mcp",
    "fastmcp": "fastmcp",
    "litellm": "litellm",
    "dspy": "dspy",
    "dspy-ai": "dspy",
    "pydantic-ai": "pydantic-ai",
    "huggingface-hub": "huggingface-hub",
    "ollama": "ollama",
    "instructor": "instructor",
    "wandb": "wandb",
    "mlflow": "mlflow",
    "agentops": "agentops",
}

_NPM_AI_PACKAGES: dict[str, str] = {
    "openai": "openai",
    "@openai/agents": "openai-agents",
    "@azure/openai": "@azure/openai",
    "@azure/ai-projects": "azure-ai-projects",
    "@azure/ai-inference": "azure-ai-inference",
    "@azure/ai-agents": "azure-ai-agents",
    "@azure-rest/ai-inference": "azure-ai-inference",
    "@azure/search-documents": "azure-search-documents",
    "@anthropic-ai/sdk": "anthropic",
    "@anthropic-ai/claude-agent-sdk": "claude-agent-sdk",
    "langchain": "langchain",
    "@langchain/langgraph": "langgraph",
    "@google/genai": "google-genai",
    "@google/generative-ai": "google-genai",
    "@google/adk": "google-adk",
    "@google-cloud/aiplatform": "google-cloud-aiplatform",
    "@google-cloud/vertexai": "vertexai",
    "@modelcontextprotocol/sdk": "mcp",
    "@mistralai/mistralai": "mistralai",
    "cohere-ai": "cohere",
    "groq-sdk": "groq",
    "llamaindex": "llama-index",
    "@tensorflow/tfjs": "tensorflow",
    "@huggingface/transformers": "transformers",
    "@xenova/transformers": "transformers",
    "@strands-agents/sdk": "strands-agents",
    "@mastra/core": "mastra",
}

_NPM_AI_SCOPES: dict[str, str] = {
    "@anthropic-ai/": "anthropic",
    "@langchain/": "langchain",
    "@ai-sdk/": "vercel-ai",
    "@openai/": "openai",
}

_PIP_INSTALL_RE = re.compile(
    r"(?:^|[;&|\n])\s*(?:\bpython3?(?:\.\d+)?\s+-m\s+pip\s+install|\bpip3?\s+install|\buv\s+pip\s+install|\buv\s+add|\bpoetry\s+add|\bpipx\s+install)\b([^;&|\n]*)",
    re.IGNORECASE | re.MULTILINE,
)
_NPM_INSTALL_RE = re.compile(
    r"(?:^|[;&|\n])\s*(?:\bnpm\s+(?:install|i|add)|\byarn\s+add|\bpnpm\s+(?:add|install)|\bbun\s+(?:add|install))\b([^;&|\n]*)",
    re.IGNORECASE | re.MULTILINE,
)
_PIP_SKIP_ARG_FLAGS = frozenset(
    {
        "-r",
        "--requirement",
        "-c",
        "--constraint",
        "-f",
        "--find-links",
        "-i",
        "--index-url",
        "--extra-index-url",
        "-t",
        "--target",
        "--prefix",
        "--python-version",
        "--platform",
        "--implementation",
        "--abi",
        "-e",
        "--editable",
    }
)
_NPM_SKIP_ARG_FLAGS = frozenset({"--prefix", "--registry", "--workspace", "-w", "--cwd", "--dir"})
_REQ_PKG_NAME_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")

# Canonical AI API hosts (pattern -> canonical public host / wildcard label).
# Wildcard hosts never record customer tenant subdomains in outputs.
_AI_API_HOST_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bapi\.openai\.com\b", re.IGNORECASE), "api.openai.com"),
    (re.compile(r"\bapi\.anthropic\.com\b", re.IGNORECASE), "api.anthropic.com"),
    (re.compile(r"\bgenerativelanguage\.googleapis\.com\b", re.IGNORECASE), "generativelanguage.googleapis.com"),
    (re.compile(r"\bapi\.groq\.com\b", re.IGNORECASE), "api.groq.com"),
    (re.compile(r"\bopenrouter\.ai\b", re.IGNORECASE), "openrouter.ai"),
    (re.compile(r"\bapi-inference\.huggingface\.co\b", re.IGNORECASE), "api-inference.huggingface.co"),
    (re.compile(r"\brouter\.huggingface\.co\b", re.IGNORECASE), "router.huggingface.co"),
    (re.compile(r"\bapi\.mistral\.ai\b", re.IGNORECASE), "api.mistral.ai"),
    (re.compile(r"\bapi\.together\.xyz\b", re.IGNORECASE), "api.together.xyz"),
    (re.compile(r"\bapi\.cohere\.(?:com|ai)\b", re.IGNORECASE), "api.cohere.com"),
    (re.compile(r"\bapi\.deepseek\.com\b", re.IGNORECASE), "api.deepseek.com"),
    (re.compile(r"\bapi\.perplexity\.ai\b", re.IGNORECASE), "api.perplexity.ai"),
    (re.compile(r"\bapi\.fireworks\.ai\b", re.IGNORECASE), "api.fireworks.ai"),
    (re.compile(r"\bapi\.replicate\.com\b", re.IGNORECASE), "api.replicate.com"),
    (re.compile(r"\bapi\.x\.ai\b", re.IGNORECASE), "api.x.ai"),
    (re.compile(r"[A-Za-z0-9_${}-]+\.openai\.azure\.com\b", re.IGNORECASE), "*.openai.azure.com"),
    (re.compile(r"[A-Za-z0-9_${}-]+\.services\.ai\.azure\.com\b", re.IGNORECASE), "*.services.ai.azure.com"),
    (re.compile(r"[A-Za-z0-9_${}-]+\.inference\.ai\.azure\.com\b", re.IGNORECASE), "*.inference.ai.azure.com"),
    (re.compile(r"[A-Za-z0-9_${}-]+\.models\.ai\.azure\.com\b", re.IGNORECASE), "*.models.ai.azure.com"),
    (re.compile(r"\bbedrock-runtime\.[A-Za-z0-9_${}-]+\.amazonaws\.com\b", re.IGNORECASE), "bedrock-runtime.*.amazonaws.com"),
    (re.compile(r"\bbedrock-agent-runtime\.[A-Za-z0-9_${}-]+\.amazonaws\.com\b", re.IGNORECASE), "bedrock-agent-runtime.*.amazonaws.com"),
    (re.compile(r"\bruntime\.sagemaker\.[A-Za-z0-9_${}-]+\.amazonaws\.com\b", re.IGNORECASE), "runtime.sagemaker.*.amazonaws.com"),
    (re.compile(r"[A-Za-z0-9_${}-]+-aiplatform\.googleapis\.com\b", re.IGNORECASE), "*-aiplatform.googleapis.com"),
)

# Exact GitHub Marketplace AI action slugs are unverified; detect via delimited segment
# matching on owner/name with explicit non-AI exclusions and label matches pattern-based.
_AI_ACTION_EXCLUDE_RE = re.compile(
    r"(?:^|[/._-])aws[-_]?copilot(?:$|[/._-])",
    re.IGNORECASE,
)
_AI_ACTION_RE = re.compile(
    r"(?:^github/copilot(?:$|[/._-])|"
    r"(?:^|[/._-])(?:openai|anthropics?|claude|gemini|llm|ai[-_](?:code[-_])?review|coderabbit(?:ai)?)(?:$|[/._-]))",
    re.IGNORECASE,
)
_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+$")


def _is_ai_action_slug(slug: str) -> bool:
    """Return True if an action `owner/name` slug matches an AI-specific pattern without exclusions."""
    if _AI_ACTION_EXCLUDE_RE.search(slug):
        return False
    return bool(_AI_ACTION_RE.search(slug))

# CICD2 secret-name classification (names only; never inspect or store values).
_VALID_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_NON_SECRET_SUFFIXES: tuple[str, ...] = (
    "_MAX_TOKENS",
    "_TOKEN_LIMIT",
    "_TOKENS",
    "_LIMIT",
    "_COUNT",
    "_BUDGET",
    "_QUOTA",
    "_MAX",
    "_MIN",
    "_SIZE",
    "_LENGTH",
    "_MODEL",
    "_MODELS",
    "_ENDPOINT",
    "_SECRET_ARN",
    "_SECRET_NAME",
    "_ARN",
    "_NAME",
    "_ID",
    "_PATH",
    "_URI",
    "_URL",
    "_PARAM",
    "_PARAMETER",
    "_REGION",
    "_PROJECT",
    "_HOST",
    "_BASE",
    "_BASE_URL",
    "_VERSION",
    "_DEPLOYMENT",
    "_ORG",
    "_ORGANIZATION",
    "_ENGINE",
    "_TYPE",
    "_PROVIDER",
    "_MODE",
    "_ENABLED",
    "_FLAG",
    "_TIMEOUT",
    "_RETRIES",
    "_PUBLIC_KEY",
    "_CACHE_KEY",
    "_PARTITION_KEY",
    "_SORT_KEY",
    "_HASH_KEY",
    "_TEMPERATURE",
    "_TOP_P",
    "_WINDOW",
    "_RATE",
)

_AI_SECRET_PROVIDER_RE = re.compile(
    r"(?:^|_)(?:"
    r"OPENAI|AOAI|AZURE_OPENAI|ANTHROPIC|CLAUDE|GEMINI|VERTEX|VERTEX_AI|"
    r"HF|HUGGINGFACE|HUGGING_FACE|COHERE|MISTRAL|REPLICATE|GROQ|DEEPSEEK|"
    r"TOGETHER|FIREWORKS|PERPLEXITY|PPLX|OPENROUTER|BEDROCK|SAGEMAKER|"
    r"FOUNDRY|AI_FOUNDRY|AZURE_AI|LANGCHAIN|LANGSMITH|LANGFUSE|LITELLM|"
    r"WANDB|PINECONE|WEAVIATE|QDRANT|ELEVENLABS|VOYAGE|JINA|XAI|"
    r"GOOGLE_AI|GOOGLE_GENAI"
    r")(?:_|$)",
)
_CREDENTIAL_TOKEN_RE = re.compile(
    r"(?:^|_)(?:API_KEY|API_TOKEN|ACCESS_KEY|ACCESS_TOKEN|AUTH_TOKEN|SECRET_KEY|CLIENT_SECRET|PRIVATE_KEY|SECRET|TOKEN|PASSWORD|PASSWD|KEY)$",
)
_EXACT_AI_SECRET_NAMES = frozenset({"GOOGLE_API_KEY", "AI_API_KEY", "LLM_API_KEY"})

# Template / secret expression extractors.
_GHA_EXPR_BLOCK_RE = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
_GHA_SECRET_TOKEN_RE = re.compile(
    r"\bsecrets(?:\.([A-Za-z_][A-Za-z0-9_]*)|\[['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\])",
    re.IGNORECASE,
)
_GHA_NON_SECRET_CTX_RE = re.compile(
    r"\$\{\{\s*(?:vars|inputs|parameters)\b[^}]*\}\}",
    re.IGNORECASE,
)
_TEMPLATE_EXPR_RE = re.compile(
    r"\$\{\{.*?\}\}|\$\[.*?\]|\$\([A-Za-z_][A-Za-z0-9_.]*\)|\$\{[A-Za-z_][A-Za-z0-9_]*[^}]*\}|\$(?:env:)?[A-Za-z_][A-Za-z0-9_]*",
    re.IGNORECASE,
)
_ADO_VAR_REF_RE = re.compile(r"\$\(([A-Za-z_][A-Za-z0-9_]*)\)")
_SHELL_VAR_REF_RE = re.compile(
    r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:[:?+-][^}]*)?\}|\$(?:env:)?([A-Za-z_][A-Za-z0-9_]*)",
    re.IGNORECASE,
)
_SHELL_ASSIGN_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$")

# CICD3 model download patterns (pattern, signal_tag, human_description).
_MODEL_DOWNLOAD_PATTERNS: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (
        re.compile(r"\b(?:huggingface-cli|hf)\s+download\b", re.IGNORECASE),
        "model_download:huggingface_cli",
        "Step downloads model weights via huggingface-cli/hf download",
    ),
    (
        re.compile(r"\bfrom_pretrained\s*\(", re.IGNORECASE),
        "model_download:from_pretrained",
        "Step loads/downloads pretrained model weights via from_pretrained()",
    ),
    (
        re.compile(r"\bollama\s+pull\b", re.IGNORECASE),
        "model_download:ollama_pull",
        "Step pulls model weights via ollama pull",
    ),
    (
        re.compile(r"\bvllm\s+serve\b", re.IGNORECASE),
        "model_download:vllm_serve",
        "Step fetches/serves model weights via vllm serve",
    ),
    (
        re.compile(r"\bgit\s+(?:lfs\s+)?clone\b[^\n]*\bhuggingface\.co\b", re.IGNORECASE),
        "model_download:git_lfs_huggingface",
        "Step clones model repository from huggingface.co",
    ),
    (
        re.compile(
            r"\b(?:wget|curl|aws\s+s3\s+cp|gsutil\s+cp|gcloud\s+storage\s+cp|az\s+storage\s+blob\s+download)\b"
            r"[^\n]*?(?:https?://|s3://|gs://|--name\s+[\"']?)\S+\.(safetensors|gguf|onnx|pt|ckpt|bin)(?=[?\"'\s;&|]|$)",
            re.IGNORECASE,
        ),
        "model_download:artifact_file",
        "Step downloads raw model weight artifact",
    ),
    (
        re.compile(
            r"\b(?:wget|curl)\b[^\n]*\b(?:huggingface\.co|civitai\.com|kaggle\.com/models)\b",
            re.IGNORECASE,
        ),
        "model_download:model_hub_http",
        "Step downloads model assets from external model hub via curl/wget",
    ),
    (
        re.compile(
            r"\bdocker\s+pull\b[^\n]*(?:^|[/:\s-])(?:vllm|ollama|text-generation-inference|tritonserver)(?:$|[/:\s-])",
            re.IGNORECASE,
        ),
        "model_download:ml_container_image",
        "Step pulls ML/LLM model-serving container image via docker pull",
    ),
)

# CICD4 IaC / AI infra deploy patterns:
# (pattern, deploy_tool, signal_tag, description, is_ai_service_deploy)
_IAC_DEPLOY_PATTERNS: tuple[tuple[re.Pattern[str], str, str, str, bool], ...] = (
    (
        re.compile(r"\bterraform\s+apply\b", re.IGNORECASE),
        "terraform",
        "ai_infra_deploy:terraform_apply",
        "Step runs Terraform apply",
        False,
    ),
    (
        re.compile(r"\btofu\s+apply\b", re.IGNORECASE),
        "tofu",
        "ai_infra_deploy:tofu_apply",
        "Step runs OpenTofu apply",
        False,
    ),
    (
        re.compile(r"\bterragrunt\s+(?:run-all\s+)?apply\b", re.IGNORECASE),
        "terragrunt",
        "ai_infra_deploy:terragrunt_apply",
        "Step runs Terragrunt apply",
        False,
    ),
    (
        re.compile(r"\baz\s+deployment\b(?![^\n]*\b(?:list|show|validate|what-if)\b)", re.IGNORECASE),
        "az_deployment",
        "ai_infra_deploy:az_deployment",
        "Step runs Azure ARM/Bicep deployment (az deployment)",
        False,
    ),
    (
        re.compile(r"\baz\s+ml\b", re.IGNORECASE),
        "az_ml",
        "ai_infra_deploy:az_ml",
        "Step runs Azure Machine Learning CLI (az ml)",
        True,
    ),
    (
        re.compile(r"\baz\s+cognitiveservices\s+account\s+create\b", re.IGNORECASE),
        "az_cognitiveservices",
        "ai_infra_deploy:az_cognitiveservices",
        "Step creates Azure Cognitive Services / AI account",
        True,
    ),
    (
        # Whether `azd` templates contain AI services is not knowable from the CLI invocation alone.
        re.compile(r"\bazd\s+(?:up|deploy|provision)\b", re.IGNORECASE),
        "azd",
        "ai_infra_deploy:azd_up",
        "Step deploys Azure infrastructure via azd up/deploy",
        False,
    ),
    (
        re.compile(r"\baws\s+sagemaker\s+(?!list-|describe-|get-)[a-z][a-z0-9-]*\b", re.IGNORECASE),
        "aws_sagemaker",
        "ai_infra_deploy:aws_sagemaker",
        "Step deploys/modifies AWS SageMaker resources",
        True,
    ),
    (
        re.compile(r"\baws\s+bedrock(?:-[a-z]+)?\s+(?!list-|describe-|get-)[a-z][a-z0-9-]*\b", re.IGNORECASE),
        "aws_bedrock",
        "ai_infra_deploy:aws_bedrock",
        "Step deploys/modifies AWS Bedrock resources",
        True,
    ),
    (
        re.compile(r"\baws\s+cloudformation\s+(?:deploy|create-stack|update-stack)\b", re.IGNORECASE),
        "cloudformation",
        "ai_infra_deploy:aws_cloudformation",
        "Step deploys AWS CloudFormation stack",
        False,
    ),
    (
        re.compile(r"\b(?:npx\s+)?cdk\s+deploy\b", re.IGNORECASE),
        "cdk",
        "ai_infra_deploy:cdk_deploy",
        "Step deploys AWS CDK stack",
        False,
    ),
    (
        re.compile(r"\bsam\s+deploy\b", re.IGNORECASE),
        "sam",
        "ai_infra_deploy:sam_deploy",
        "Step deploys AWS SAM application",
        False,
    ),
    (
        re.compile(r"\bgcloud\s+ai\s+(?!.*\b(?:list|describe)\b)", re.IGNORECASE),
        "gcloud_ai",
        "ai_infra_deploy:gcloud_ai",
        "Step deploys/modifies GCP Vertex AI resources (gcloud ai)",
        True,
    ),
    (
        re.compile(r"\bgcloud\s+run\s+(?:deploy|services\s+replace)\b", re.IGNORECASE),
        "gcloud_run",
        "ai_infra_deploy:gcloud_run_deploy",
        "Step deploys GCP Cloud Run service",
        False,
    ),
    (
        re.compile(r"\bhelm\s+(?:upgrade|install)\b", re.IGNORECASE),
        "helm",
        "ai_infra_deploy:helm_deploy",
        "Step deploys Kubernetes chart via helm upgrade/install",
        False,
    ),
    (
        re.compile(r"\bkubectl\s+apply\b", re.IGNORECASE),
        "kubectl",
        "ai_infra_deploy:kubectl_apply",
        "Step applies Kubernetes manifests via kubectl apply",
        False,
    ),
)

_GPU_LABEL_RE = re.compile(r"(?:^|[^a-z0-9])gpu(?:$|[^a-z])", re.IGNORECASE)

# CICD5 policy gate patterns (scripts & official actions/tasks).
_POLICY_GATE_SCRIPT_RE = re.compile(
    r"(?:"
    r"\bopa\s+(?:eval|test|check)\b|"
    r"\bconftest\b|"
    r"\bcheckov\b|"
    r"\btfsec\b|"
    r"\btrivy\s+(?:config|conf)\b|"
    r"\bkyverno\b|"
    r"\bcfn-guard\b|"
    r"\bkics\b|"
    r"\bterrascan\b|"
    r"\bsnyk\s+iac\b|"
    r"\b(?:invoke-|assert-)?psrule\b"
    r")",
    re.IGNORECASE,
)
_POLICY_GATE_ACTION_PREFIXES = (
    "bridgecrewio/checkov-action",
    "aquasecurity/tfsec-action",
    "checkmarx/kics-github-action",
    "tenable/terrascan-action",
    "snyk/actions/iac",
    "microsoft/ps-rule",
)
_SOFT_FAIL_GATE_RE = re.compile(
    r"(?:--soft-fail\b|\|\|\s*(?:true|:|exit\s+0)\b)",
    re.IGNORECASE,
)

# CICD6 long-lived cloud credentials.
_CLOUD_LONG_LIVED_KEY_NAMES = frozenset(
    {
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AZURE_CREDENTIALS",
        "GCP_SA_KEY",
        "GOOGLE_CREDENTIALS",
        "GCP_CREDENTIALS",
        "GOOGLE_APPLICATION_CREDENTIALS_JSON",
        "ARM_CLIENT_SECRET",
        "AZURE_CLIENT_SECRET",
        "AZURE_PASSWORD",
    }
)

# CICD7 untrusted GitHub Actions triggers & risky write permissions.
_UNTRUSTED_GHA_TRIGGERS = frozenset(
    {
        "pull_request_target",
        "issue_comment",
        "discussion",
        "discussion_comment",
        "issues",
    }
)
_RISKY_WRITE_SCOPES = frozenset(
    {
        "contents",
        "pull-requests",
        "id-token",
        "issues",
        "packages",
        "actions",
    }
)


# ---------------------------------------------------------------------------
# Line-Preserving Safe YAML Composer
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _YamlNode:
    """Line-annotated YAML value wrapper built from `yaml.compose_all`."""

    value: Any
    line: int
    end_line: int
    raw_scalar: str | None = None
    tag: str | None = None


class _YamlBudget:
    """Bounds recursive alias expansion against YAML alias-bomb inputs."""

    __slots__ = ("remaining",)

    def __init__(self, limit: int = _MAX_YAML_NODES) -> None:
        self.remaining = limit

    def consume(self) -> None:
        self.remaining -= 1
        if self.remaining < 0:
            raise ValueError("YAML node expansion limit exceeded")


def _scalar_value(node: yaml.ScalarNode) -> Any:
    tag = node.tag
    raw = node.value
    if tag == "tag:yaml.org,2002:null":
        return None
    if tag == "tag:yaml.org,2002:bool":
        low = raw.lower()
        if low in ("true", "yes", "on", "y"):
            return True
        if low in ("false", "no", "off", "n"):
            return False
    if tag == "tag:yaml.org,2002:int":
        try:
            return int(raw, 0)
        except ValueError:
            return raw
    if tag == "tag:yaml.org,2002:float":
        try:
            return float(raw)
        except ValueError:
            return raw
    return raw


def _convert_yaml_node(node: yaml.Node, depth: int, budget: _YamlBudget) -> _YamlNode:
    if depth > _MAX_YAML_DEPTH:
        raise ValueError("YAML nesting depth limit exceeded")
    budget.consume()
    start_line = (node.start_mark.line + 1) if node.start_mark is not None else 1
    end_line = (node.end_mark.line + 1) if node.end_mark is not None else start_line

    if isinstance(node, yaml.ScalarNode):
        return _YamlNode(
            value=_scalar_value(node),
            line=start_line,
            end_line=end_line,
            raw_scalar=node.value,
            tag=node.tag,
        )

    if isinstance(node, yaml.SequenceNode):
        items = [_convert_yaml_node(child, depth + 1, budget) for child in node.value]
        return _YamlNode(value=items, line=start_line, end_line=end_line, tag=node.tag)

    if isinstance(node, yaml.MappingNode):
        merged: dict[str, _YamlNode] = {}
        explicit: dict[str, _YamlNode] = {}
        for k_node, v_node in node.value:
            if isinstance(k_node, yaml.ScalarNode) and k_node.tag == "tag:yaml.org,2002:merge":
                if isinstance(v_node, yaml.MappingNode):
                    sub = _convert_yaml_node(v_node, depth + 1, budget)
                    if isinstance(sub.value, dict):
                        for mk, mv in sub.value.items():
                            merged.setdefault(mk, mv)
                elif isinstance(v_node, yaml.SequenceNode):
                    for item in v_node.value:
                        if isinstance(item, yaml.MappingNode):
                            sub = _convert_yaml_node(item, depth + 1, budget)
                            if isinstance(sub.value, dict):
                                for mk, mv in sub.value.items():
                                    merged.setdefault(mk, mv)
                continue
            # Preserve raw scalar key text so YAML 1.1 `on:` stays `"on"`, not `True`.
            if isinstance(k_node, yaml.ScalarNode):
                key_str = str(k_node.value)
            else:
                key_str = str(_convert_yaml_node(k_node, depth + 1, budget).value)
            val_wrapped = _convert_yaml_node(v_node, depth + 1, budget)
            # Anchor single-line scalar values to the key's line if start_mark matches.
            k_line = (k_node.start_mark.line + 1) if k_node.start_mark is not None else val_wrapped.line
            if val_wrapped.line < k_line:
                val_wrapped = _YamlNode(
                    value=val_wrapped.value,
                    line=k_line,
                    end_line=max(k_line, val_wrapped.end_line),
                    raw_scalar=val_wrapped.raw_scalar,
                    tag=val_wrapped.tag,
                )
            explicit[key_str] = val_wrapped
        merged.update(explicit)
        return _YamlNode(value=merged, line=start_line, end_line=end_line, tag=node.tag)

    return _YamlNode(value=None, line=start_line, end_line=end_line)


def _parse_yaml_doc(text: str) -> tuple[_YamlNode | None, str | None]:
    """Safely compose YAML with 1-based line tracking; never leaks raw source lines in errors."""
    try:
        docs = list(yaml.compose_all(text, Loader=yaml.SafeLoader))
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        line_hint = f" at line {mark.line + 1}" if mark is not None else ""
        return None, f"YAML parse error ({type(exc).__name__}){line_hint}"
    except Exception as exc:  # pragma: no cover - defensive guard
        return None, f"YAML parse error ({type(exc).__name__})"

    non_empty = [d for d in docs if d is not None]
    if not non_empty:
        return None, None

    budget = _YamlBudget()
    try:
        root = _convert_yaml_node(non_empty[0], 0, budget)
    except ValueError as exc:
        return None, f"YAML structure error ({exc})"
    return root, None


# ---------------------------------------------------------------------------
# Public Helper & Path Utilities
# ---------------------------------------------------------------------------


def is_ai_secret_name(name: str) -> bool:
    """Return True if an env/secret NAME matches an AI provider credential pattern.

    Excludes non-secret look-alikes (`*_MAX_TOKENS`, `*_TOKEN_LIMIT`, `*_COUNT`,
    `*_BUDGET`, `*_MODEL`, `*_ENDPOINT`, `*_SECRET_ARN`, `*_SECRET_NAME`, etc.).
    Operates strictly on identifier names, never on values.
    """
    upper = name.strip().upper()
    if not upper or not _VALID_IDENT_RE.match(upper):
        return False
    if upper in _CLOUD_LONG_LIVED_KEY_NAMES:
        return False
    if any(upper.endswith(sfx) for sfx in _NON_SECRET_SUFFIXES):
        return False
    if upper in _EXACT_AI_SECRET_NAMES:
        return True
    return bool(_AI_SECRET_PROVIDER_RE.search(upper) and _CREDENTIAL_TOKEN_RE.search(upper))


def _normalize_posix_path(raw_path: str) -> str:
    cleaned = raw_path.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("/")
    if not cleaned:
        return ""
    return posixpath.normpath(cleaned)


def _sanitize_repo_url(repo_url: str) -> str:
    """Strip any embedded userinfo/credentials from a repo URL."""
    raw = str(repo_url or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        return raw
    parts = urlsplit(raw)
    host = parts.hostname or ""
    if parts.port:
        host = f"{host}:{parts.port}"
    return urlunsplit((parts.scheme, host, parts.path, "", ""))


def _is_github_workflow_path(path: str) -> bool:
    return bool(_GITHUB_WORKFLOW_RE.match(path))


def _is_azure_root_path(path: str) -> bool:
    base = path.rsplit("/", 1)[-1].lower()
    return base in _AZURE_ROOT_NAMES


def _is_azure_common_path(path: str) -> bool:
    low = path.lower()
    if not low.endswith((".yml", ".yaml")):
        return False
    return any(low.startswith(d) or f"/{d}" in low for d in _AZURE_COMMON_DIRS)


def _is_bitbucket_pipeline_path(path: str) -> bool:
    return path.lower() in _BITBUCKET_ROOT_NAMES


def _looks_like_azure_pipeline(root_map: dict[str, _YamlNode]) -> bool:
    keys = set(root_map.keys())
    # Reject Kubernetes manifests or GitHub Actions workflows.
    if "apiVersion" in keys and "kind" in keys:
        return False
    if "on" in keys and isinstance(root_map.get("jobs") and root_map["jobs"].value, dict):
        return False

    has_ado_top = bool(keys & {"trigger", "pr", "stages", "jobs", "steps"})
    if not has_ado_top:
        return False
    if "pool" in keys:
        return True
    if ("trigger" in keys or "pr" in keys) and bool(keys & {"stages", "jobs", "steps"}):
        return True
    # Check nested Azure step/pool indicators if pool is declared per stage/job.
    for container_key in ("stages", "jobs", "steps"):
        node = root_map.get(container_key)
        if node is None or not isinstance(node.value, list):
            continue
        for item in node.value:
            if isinstance(item.value, dict) and (
                set(item.value.keys()) & {"pool", "vmImage", "task", "bash", "pwsh", "powershell", "script", "deployment"}
            ):
                return True
    return False


def _extract_gitlab_local_includes(root_map: dict[str, _YamlNode]) -> list[str]:
    inc = root_map.get("include")
    if inc is None:
        return []
    raw_paths: list[str] = []

    def _add_local(val: Any) -> None:
        if isinstance(val, str):
            s = val.strip()
            if s and not s.startswith(("http://", "https://")) and s.lower().endswith((".yml", ".yaml")):
                norm = _normalize_posix_path(s)
                if norm and not norm.startswith(".."):
                    raw_paths.append(norm)

    def _visit(node: _YamlNode) -> None:
        if isinstance(node.value, str):
            _add_local(node.value)
        elif isinstance(node.value, list):
            for child in node.value:
                _visit(child)
        elif isinstance(node.value, dict):
            local_node = node.value.get("local")
            if local_node is not None:
                if isinstance(local_node.value, str):
                    _add_local(local_node.value)
                elif isinstance(local_node.value, list):
                    for sub in local_node.value:
                        if isinstance(sub.value, str):
                            _add_local(sub.value)

    _visit(inc)
    # Deduplicate preserving order.
    seen: set[str] = set()
    out: list[str] = []
    for p in raw_paths:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


def _extract_gitlab_trigger_includes(root_map: dict[str, _YamlNode]) -> list[str]:
    """Extract `trigger: include: local:` child pipeline paths from GitLab jobs."""
    out: list[str] = []
    seen: set[str] = set()
    for key, node in root_map.items():
        if key in _GITLAB_RESERVED_TOP_KEYS or not isinstance(node.value, dict):
            continue
        trig = node.value.get("trigger")
        if trig is None or not isinstance(trig.value, dict):
            continue
        for p in _extract_gitlab_local_includes(trig.value):
            if p not in seen:
                seen.add(p)
                out.append(p)
    return out


# ---------------------------------------------------------------------------
# Shared Detection Helpers
# ---------------------------------------------------------------------------


def _normalize_py_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _resolve_py_ai_pkg(dist_name: str) -> str:
    norm = _normalize_py_name(dist_name)
    if norm in _PY_AI_PACKAGES:
        return _PY_AI_PACKAGES[norm]
    for key, canonical in _PY_AI_PACKAGES.items():
        if norm.startswith(f"{key}-"):
            return canonical
    return ""


def _strip_npm_version(spec: str) -> str:
    if spec.startswith("@"):
        head = spec[1:].partition("@")[0]
        return "@" + head
    return spec.split("@", 1)[0]


def _resolve_npm_ai_pkg(pkg: str) -> str:
    name = _strip_npm_version(pkg.strip().lower())
    if name.startswith("@"):
        parts = name.split("/")
        name = "/".join(parts[:2])
    else:
        name = name.split("/")[0]
    if name in _NPM_AI_PACKAGES:
        return _NPM_AI_PACKAGES[name]
    for scope, canonical in _NPM_AI_SCOPES.items():
        if name.startswith(scope):
            return canonical
    return ""


def _strip_shell_comments(script: str) -> str:
    lines: list[str] = []
    for line in script.splitlines():
        if line.lstrip().startswith("#"):
            lines.append("")
        else:
            lines.append(line)
    return "\n".join(lines)


def _join_shell_continuations(script: str) -> str:
    return re.sub(r"\\\s*\n", " ", _strip_shell_comments(script))


def _find_pattern_line(pattern: re.Pattern[str], node: _YamlNode, source_lines: list[str]) -> int:
    start_idx = max(0, node.line - 1)
    end_idx = min(len(source_lines), max(node.end_line, node.line))
    for idx in range(start_idx, end_idx):
        raw_line = source_lines[idx]
        if raw_line.lstrip().startswith("#"):
            continue
        if pattern.search(raw_line):
            return idx + 1
    return node.line


def _extract_sdk_installs(script: str) -> list[str]:
    joined = _join_shell_continuations(script)
    found: set[str] = set()

    for m in _PIP_INSTALL_RE.finditer(joined):
        tokens = m.group(1).split()
        skip_next = False
        for tok in tokens:
            arg = tok.strip("\"'")
            if skip_next:
                skip_next = False
                continue
            if arg in _PIP_SKIP_ARG_FLAGS:
                skip_next = True
                continue
            if not arg or arg.startswith("-") or "/" in arg or arg == "." or arg.endswith((".txt", ".whl", ".toml")):
                continue
            # Stop on shell redirections or comments.
            if arg.startswith(("#", ">", "<")):
                break
            nm = _REQ_PKG_NAME_RE.match(arg)
            if nm:
                canonical = _resolve_py_ai_pkg(nm.group(1))
                if canonical:
                    found.add(canonical)

    for m in _NPM_INSTALL_RE.finditer(joined):
        tokens = m.group(1).split()
        skip_next = False
        for tok in tokens:
            arg = tok.strip("\"'")
            if skip_next:
                skip_next = False
                continue
            if arg in _NPM_SKIP_ARG_FLAGS:
                skip_next = True
                continue
            if not arg or arg.startswith("-") or arg == ".":
                continue
            if arg.startswith(("#", ">", "<")):
                break
            canonical = _resolve_npm_ai_pkg(arg)
            if canonical:
                found.add(canonical)

    return sorted(found)


def _extract_gha_secret_refs(text: str) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for block in _GHA_EXPR_BLOCK_RE.finditer(text):
        inner = block.group(1)
        for m in _GHA_SECRET_TOKEN_RE.finditer(inner):
            name = (m.group(1) or m.group(2) or "").strip()
            if name and name not in seen:
                seen.add(name)
                out.append(name)
    return out


def _is_non_secret_expr_only(text: str) -> bool:
    stripped = text.strip()
    if not stripped:
        return False
    if _extract_gha_secret_refs(stripped):
        return False
    if not _GHA_NON_SECRET_CTX_RE.search(stripped):
        return False
    # If removing ${{ vars.* }} / ${{ inputs.* }} / ${{ parameters.* }} leaves no literal secret content,
    # treat the assignment as a non-secret variable/input reference.
    remainder = _GHA_NON_SECRET_CTX_RE.sub("", stripped).strip()
    return not remainder or bool(_TEMPLATE_EXPR_RE.fullmatch(remainder))


def _is_template_value(text: str) -> bool:
    return bool(_TEMPLATE_EXPR_RE.search(text))


def _is_truthy_bool(node: _YamlNode | None) -> bool:
    if node is None:
        return False
    if isinstance(node.value, bool):
        return node.value
    if isinstance(node.value, str):
        return node.value.strip().lower() == "true"
    return False


def _parse_action_uses(raw_uses: str) -> tuple[str, str] | None:
    """Parse `owner/repo[/path]@ref` into `(safe_slug, ref)`; returns None for local/docker uses."""
    s = raw_uses.strip()
    if not s or s.startswith(("./", "../", "docker://")):
        return None
    slug, _, ref = s.partition("@")
    slug = slug.strip()
    ref = ref.strip()
    if not _SAFE_SLUG_RE.match(slug):
        return None
    return slug, ref


def _action_base_repo(slug: str) -> str:
    parts = slug.split("/")
    return "/".join(parts[:2]).lower() if len(parts) >= 2 else slug.lower()


def _is_gpu_label(text: str) -> bool:
    return bool(_GPU_LABEL_RE.search(text))


# ---------------------------------------------------------------------------
# Per-Pipeline Analysis Context
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _DeployCandidate:
    """Deferred IaC/infra deploy step evaluated once pipeline-level AI evidence is known."""

    tool: str
    sig_tag: str
    line: int | None
    job: str | None
    evidence: str
    dedup_key: tuple[Any, ...]
    is_ai_service: bool


@dataclass
class _PipelineState:
    provider: str
    path: str
    name: str
    source_lines: list[str]
    triggers: list[str]
    jobs: int
    ai_signals: set[str]
    secret_names: set[str]
    rules: set[str]
    findings: list[dict[str, Any]]
    seen_finding_keys: set[tuple[Any, ...]]
    has_oidc: bool = False
    has_long_lived_key: bool = False
    has_runner_ambient: bool = False
    deploys: set[str] = None  # type: ignore[assignment]
    deploy_candidates: list[_DeployCandidate] = None  # type: ignore[assignment]
    iac_deploy_refs: list[tuple[str, int | None, str | None]] = None  # type: ignore[assignment]
    local_reusable_paths: list[str] = None  # type: ignore[assignment]
    has_enforcing_policy_gate: bool = False
    has_bypassed_policy_gate: bool = False

    def __post_init__(self) -> None:
        if self.deploys is None:
            self.deploys = set()
        if self.deploy_candidates is None:
            self.deploy_candidates = []
        if self.iac_deploy_refs is None:
            self.iac_deploy_refs = []
        if self.local_reusable_paths is None:
            self.local_reusable_paths = []

    def record_deploy(
        self,
        *,
        tool: str,
        sig_tag: str,
        line: int | None,
        job: str | None,
        evidence: str,
        dedup_key: tuple[Any, ...],
        is_ai_service: bool,
    ) -> None:
        self.deploys.add(tool)
        self.deploy_candidates.append(
            _DeployCandidate(
                tool=tool,
                sig_tag=sig_tag,
                line=line,
                job=job,
                evidence=evidence,
                dedup_key=dedup_key,
                is_ai_service=is_ai_service,
            )
        )

    def finalize_deploys(self, *, ai_context: bool) -> None:
        """Promote deploy steps to CICD4 only with AI context, same-pipeline AI evidence, or AI-service deploys."""
        has_pipeline_ai = bool(self.rules & {"CICD1", "CICD2", "CICD3"})
        for dep in self.deploy_candidates:
            if ai_context or has_pipeline_ai or dep.is_ai_service:
                self.ai_signals.add(dep.sig_tag)
                self.iac_deploy_refs.append((self.path, dep.line, dep.job))
                self.add_finding(
                    rule_id="CICD4-AI-INFRA-DEPLOY",
                    severity="low",
                    line=dep.line,
                    job=dep.job,
                    evidence=dep.evidence,
                    dedup_key=dep.dedup_key,
                )

    def add_finding(
        self,
        *,
        rule_id: str,
        severity: str,
        line: int | None,
        job: str | None,
        evidence: str,
        dedup_key: tuple[Any, ...],
        embedded_secret: bool = False,
    ) -> None:
        if dedup_key in self.seen_finding_keys:
            return
        self.seen_finding_keys.add(dedup_key)
        short_rule = rule_id.split("-", 1)[0]
        self.rules.add(short_rule)
        entry: dict[str, Any] = {
            "rule_id": rule_id,
            "severity": severity,
            "path": self.path,
            "line": line,
            "job": job,
            "evidence": evidence,
        }
        if embedded_secret:
            entry["embedded_secret"] = True
        self.findings.append(entry)

    def record_long_lived_key(self, key_name: str, line: int | None, job: str | None) -> None:
        self.has_long_lived_key = True
        self.secret_names.add(key_name)
        self.add_finding(
            rule_id="CICD6-LONGLIVED-CLOUD-KEY",
            severity="medium",
            line=line,
            job=job,
            evidence=f"Pipeline references long-lived cloud credential secret: {key_name}",
            dedup_key=("CICD6-LONGLIVED-CLOUD-KEY", job, key_name),
        )

    def record_ai_secret_ref(self, secret_name: str, line: int | None, job: str | None) -> None:
        self.secret_names.add(secret_name)
        self.add_finding(
            rule_id="CICD2-AI-SECRET-IN-PIPELINE",
            severity="medium",
            line=line,
            job=job,
            evidence=f"Pipeline references AI provider secret: {secret_name}",
            dedup_key=("CICD2-AI-SECRET-IN-PIPELINE", job, line, secret_name, False),
        )

    def record_embedded_ai_secret(self, var_name: str, line: int | None, job: str | None) -> None:
        self.secret_names.add(var_name)
        self.add_finding(
            rule_id="CICD2-AI-SECRET-IN-PIPELINE",
            severity="high",
            line=line,
            job=job,
            evidence=f"AI secret env var {var_name} assigned a literal value",
            dedup_key=("CICD2-AI-SECRET-IN-PIPELINE", job, line, var_name, True),
            embedded_secret=True,
        )

    def compute_identity(self) -> str:
        if self.has_long_lived_key:
            return "long_lived_key"
        if self.has_oidc:
            return "oidc"
        if self.has_runner_ambient:
            return "runner_ambient"
        return "unknown"

    def to_summary(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "path": self.path,
            "name": self.name,
            "triggers": sorted(set(self.triggers)),
            "jobs": self.jobs,
            "ai_signals": sorted(self.ai_signals),
            "secret_names": sorted(self.secret_names),
            "deploys": sorted(self.deploys),
            "identity": self.compute_identity(),
            "rules": sorted(self.rules),
        }


# ---------------------------------------------------------------------------
# Generic Script & Env/Variable Scanners
# ---------------------------------------------------------------------------


def _scan_script_node(
    state: _PipelineState,
    script_node: _YamlNode,
    job: str | None,
    *,
    is_bypassed: bool = False,
) -> None:
    if not isinstance(script_node.value, str) or not script_node.value.strip():
        return
    raw_script = script_node.value
    cleaned_script = _strip_shell_comments(raw_script)

    # 1. CICD1: inline AI SDK installs.
    sdks = _extract_sdk_installs(raw_script)
    if sdks:
        install_line = _find_pattern_line(_PIP_INSTALL_RE, script_node, state.source_lines)
        if install_line == script_node.line and not _PIP_INSTALL_RE.search(cleaned_script):
            install_line = _find_pattern_line(_NPM_INSTALL_RE, script_node, state.source_lines)
        for pkg in sdks:
            state.ai_signals.add(f"sdk_install:{pkg}")
        state.add_finding(
            rule_id="CICD1-PIPELINE-AI-CALL",
            severity="low",
            line=install_line,
            job=job,
            evidence=f"Step installs AI SDK(s): {', '.join(sdks)}",
            dedup_key=("CICD1-SDK", job, install_line, tuple(sdks)),
        )

    # 2. CICD1: HTTP/CLI calls to known AI API hosts.
    for host_re, canonical_host in _AI_API_HOST_PATTERNS:
        if host_re.search(cleaned_script):
            line = _find_pattern_line(host_re, script_node, state.source_lines)
            state.ai_signals.add(f"ai_api_host:{canonical_host}")
            state.add_finding(
                rule_id="CICD1-PIPELINE-AI-CALL",
                severity="low",
                line=line,
                job=job,
                evidence=f"Step calls AI API host: {canonical_host}",
                dedup_key=("CICD1-HOST", job, line, canonical_host),
            )

    # 3. CICD2 & CICD6: secrets/variables referenced or literally assigned in scripts.
    # Strip ${{ vars.* }} / ${{ inputs.* }} / ${{ parameters.* }} before scanning variable names.
    script_without_non_secret_ctx = _GHA_NON_SECRET_CTX_RE.sub("", cleaned_script)

    for sec_name in _extract_gha_secret_refs(cleaned_script):
        sec_re = re.compile(rf"\b{re.escape(sec_name)}\b")
        line = _find_pattern_line(sec_re, script_node, state.source_lines)
        if sec_name.upper() in _CLOUD_LONG_LIVED_KEY_NAMES:
            state.record_long_lived_key(sec_name.upper(), line, job)
        elif is_ai_secret_name(sec_name):
            state.record_ai_secret_ref(sec_name, line, job)
        else:
            state.secret_names.add(sec_name)

    # Inline shell assignments: `export OPENAI_API_KEY=literal` vs `$VAR`.
    for raw_line in script_without_non_secret_ctx.splitlines():
        am = _SHELL_ASSIGN_RE.match(raw_line)
        if not am:
            continue
        lhs, rhs = am.group(1), am.group(2).strip()
        if not is_ai_secret_name(lhs):
            continue
        lhs_re = re.compile(rf"\b{re.escape(lhs)}\s*=")
        line = _find_pattern_line(lhs_re, script_node, state.source_lines)
        if _is_non_secret_expr_only(rhs):
            continue
        unquoted = rhs.strip("\"'")
        if not unquoted:
            continue
        if _is_template_value(rhs) or "`" in rhs:
            state.record_ai_secret_ref(lhs, line, job)
        else:
            state.record_embedded_ai_secret(lhs, line, job)

    # $(VAR) and $VAR / ${VAR} / $env:VAR references.
    for ref_name in _extract_script_var_refs(script_without_non_secret_ctx):
        var_re = re.compile(rf"\b{re.escape(ref_name)}\b")
        line = _find_pattern_line(var_re, script_node, state.source_lines)
        if ref_name.upper() in _CLOUD_LONG_LIVED_KEY_NAMES:
            state.record_long_lived_key(ref_name.upper(), line, job)
        elif is_ai_secret_name(ref_name):
            state.record_ai_secret_ref(ref_name, line, job)

    # 4. CICD3: model downloads.
    joined_script = _join_shell_continuations(raw_script)
    for pat, sig_tag, desc in _MODEL_DOWNLOAD_PATTERNS:
        matches = list(pat.finditer(joined_script))
        if not matches:
            continue
        state.ai_signals.add(sig_tag)
        if sig_tag == "model_download:artifact_file":
            # Scan individual source lines so each distinct downloaded weight artifact gets its own line.
            start_idx = max(0, script_node.line - 1)
            end_idx = min(len(state.source_lines), max(script_node.end_line, script_node.line))
            emitted_any = False
            for idx in range(start_idx, end_idx):
                src_line = state.source_lines[idx]
                if src_line.lstrip().startswith("#"):
                    continue
                lm = pat.search(src_line)
                if lm:
                    ext = lm.group(1).lower() if lm.lastindex else "bin"
                    state.add_finding(
                        rule_id="CICD3-UNVERIFIED-MODEL-DOWNLOAD",
                        severity="medium",
                        line=idx + 1,
                        job=job,
                        evidence=f"Step downloads raw model weight artifact (*.{ext})",
                        dedup_key=("CICD3", job, idx + 1, sig_tag, ext),
                    )
                    emitted_any = True
            if not emitted_any:
                first_m = matches[0]
                ext = first_m.group(1).lower() if first_m.lastindex else "bin"
                state.add_finding(
                    rule_id="CICD3-UNVERIFIED-MODEL-DOWNLOAD",
                    severity="medium",
                    line=script_node.line,
                    job=job,
                    evidence=f"Step downloads raw model weight artifact (*.{ext})",
                    dedup_key=("CICD3", job, script_node.line, sig_tag, ext),
                )
        else:
            line = _find_pattern_line(pat, script_node, state.source_lines)
            state.add_finding(
                rule_id="CICD3-UNVERIFIED-MODEL-DOWNLOAD",
                severity="medium",
                line=line,
                job=job,
                evidence=desc,
                dedup_key=("CICD3", job, line, sig_tag),
            )

    # 5. CICD4: IaC / AI infra deploy commands (deferred until pipeline AI evidence is known).
    for pat, deploy_tool, sig_tag, desc, is_ai_service in _IAC_DEPLOY_PATTERNS:
        if pat.search(joined_script):
            line = _find_pattern_line(pat, script_node, state.source_lines)
            state.record_deploy(
                tool=deploy_tool,
                sig_tag=sig_tag,
                line=line,
                job=job,
                evidence=desc,
                dedup_key=("CICD4", job, line, sig_tag),
                is_ai_service=is_ai_service,
            )

    # 6. CICD5: policy gate detection (treat `--soft-fail` and `|| true` as bypassed).
    if _POLICY_GATE_SCRIPT_RE.search(joined_script):
        gate_lines = [ln for ln in joined_script.splitlines() if _POLICY_GATE_SCRIPT_RE.search(ln)]
        enforcing_line = any(not is_bypassed and not _SOFT_FAIL_GATE_RE.search(ln) for ln in gate_lines)
        if enforcing_line:
            state.has_enforcing_policy_gate = True
        else:
            state.has_bypassed_policy_gate = True


def _extract_script_var_refs(script_text: str) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()
    for m in _ADO_VAR_REF_RE.finditer(script_text):
        nm = m.group(1)
        if nm not in seen:
            seen.add(nm)
            names.append(nm)
    for m in _SHELL_VAR_REF_RE.finditer(script_text):
        nm = m.group(1) or m.group(2)
        if nm and nm not in seen:
            seen.add(nm)
            names.append(nm)
    return names


def _scan_env_mapping(
    state: _PipelineState,
    env_node: _YamlNode | None,
    job: str | None,
    *,
    allow_empty_gitlab_decl: bool = False,
    has_oidc: bool = False,
) -> bool:
    """Scan an `env:` / `variables:` / `with:` mapping. Returns True if any `${{ secrets.* }}` is referenced."""
    if env_node is None or not isinstance(env_node.value, dict):
        return False
    saw_any_secret_expr = False
    for key, val_node in env_node.value.items():
        if not isinstance(key, str):
            continue
        # GitLab CI allows `variables: { VAR: { value: "...", description: "..." } }`.
        eff_node = val_node
        if allow_empty_gitlab_decl and isinstance(val_node.value, dict):
            eff_node = val_node.value.get("value") or _YamlNode(value=None, line=val_node.line, end_line=val_node.end_line)

        val_str = ""
        if eff_node.raw_scalar is not None:
            val_str = eff_node.raw_scalar
        elif eff_node.value is not None and not isinstance(eff_node.value, (dict, list)):
            val_str = str(eff_node.value)

        # Check explicit ${{ secrets.X }} references in RHS first.
        gha_secrets = _extract_gha_secret_refs(val_str) if val_str else []
        if gha_secrets:
            saw_any_secret_expr = True
            for sec_name in gha_secrets:
                if sec_name.upper() in _CLOUD_LONG_LIVED_KEY_NAMES:
                    state.record_long_lived_key(sec_name.upper(), eff_node.line, job)
                elif is_ai_secret_name(sec_name):
                    state.record_ai_secret_ref(sec_name, eff_node.line, job)
                else:
                    state.secret_names.add(sec_name)
                    # Also flag if LHS is an AI secret name wired to an ambiguously named secret.
                    if is_ai_secret_name(key):
                        state.record_ai_secret_ref(key, eff_node.line, job)
            continue

        # Explicitly exclude ${{ vars.* }} / ${{ inputs.* }} / ${{ parameters.* }}.
        if _is_non_secret_expr_only(val_str):
            continue

        # Check cloud long-lived key names on LHS or RHS template references.
        if key.upper() in _CLOUD_LONG_LIVED_KEY_NAMES:
            if val_str or allow_empty_gitlab_decl:
                state.record_long_lived_key(key.upper(), eff_node.line, job)
            continue
        if key.upper() == "GOOGLE_APPLICATION_CREDENTIALS" and not has_oidc:
            if val_str.strip() or allow_empty_gitlab_decl:
                state.record_long_lived_key("GOOGLE_APPLICATION_CREDENTIALS", eff_node.line, job)
            continue

        for ref_name in _extract_script_var_refs(val_str):
            if ref_name.upper() in _CLOUD_LONG_LIVED_KEY_NAMES:
                state.record_long_lived_key(ref_name.upper(), eff_node.line, job)
            elif ref_name.upper() == "GOOGLE_APPLICATION_CREDENTIALS" and not has_oidc:
                state.record_long_lived_key("GOOGLE_APPLICATION_CREDENTIALS", eff_node.line, job)
            elif is_ai_secret_name(ref_name):
                state.record_ai_secret_ref(ref_name, eff_node.line, job)

        if not is_ai_secret_name(key):
            continue

        # LHS is an AI provider secret name and RHS is NOT ${{ secrets.* }} / ${{ vars.* }} / ${{ inputs.* }}.
        stripped = val_str.strip()
        if not stripped:
            if allow_empty_gitlab_decl:
                state.record_ai_secret_ref(key, eff_node.line, job)
            continue

        if _is_template_value(stripped):
            state.record_ai_secret_ref(key, eff_node.line, job)
        else:
            # Non-template literal assigned to an AI secret env var -> embedded secret (NEVER store value).
            state.record_embedded_ai_secret(key, eff_node.line, job)

    return saw_any_secret_expr


# ---------------------------------------------------------------------------
# Provider-Specific Scanners
# ---------------------------------------------------------------------------


def _extract_gha_triggers(on_node: _YamlNode | None) -> list[str]:
    if on_node is None:
        return []
    if isinstance(on_node.value, str):
        return [on_node.value.strip()] if on_node.value.strip() else []
    if isinstance(on_node.value, list):
        return [str(item.value).strip() for item in on_node.value if isinstance(item.value, str) and item.value.strip()]
    if isinstance(on_node.value, dict):
        return [k.strip() for k in on_node.value.keys() if k.strip()]
    return []


def _parse_gha_permissions(perm_node: _YamlNode | None) -> tuple[bool, bool, int | None]:
    """Return `(grants_id_token_write, grants_risky_write, id_token_line)` for a `permissions:` node."""
    if perm_node is None:
        return False, False, None
    if isinstance(perm_node.value, str):
        if perm_node.value.strip().lower() == "write-all":
            return True, True, perm_node.line
        return False, False, None
    if isinstance(perm_node.value, dict):
        id_token_write = False
        id_token_line: int | None = None
        risky_write = False
        for scope, level_node in perm_node.value.items():
            lvl = str(level_node.value or "").strip().lower()
            if lvl != "write":
                continue
            scope_low = scope.strip().lower()
            if scope_low == "id-token":
                id_token_write = True
                id_token_line = level_node.line
            if scope_low in _RISKY_WRITE_SCOPES:
                risky_write = True
        return id_token_write, risky_write, id_token_line
    return False, False, None


def _extract_gha_runner_labels(runs_on_node: _YamlNode | None) -> list[str]:
    if runs_on_node is None:
        return []
    labels: list[str] = []
    if isinstance(runs_on_node.value, str):
        labels.append(runs_on_node.value)
    elif isinstance(runs_on_node.value, list):
        for item in runs_on_node.value:
            if isinstance(item.value, str):
                labels.append(item.value)
    elif isinstance(runs_on_node.value, dict):
        for k in ("group", "labels"):
            sub = runs_on_node.value.get(k)
            if sub is not None:
                labels.extend(_extract_gha_runner_labels(sub))
    return labels


_MATRIX_REF_RE = re.compile(r"\bmatrix\.([A-Za-z_][A-Za-z0-9_-]*)\b")


def _extract_gha_matrix_runners(jmap: dict[str, _YamlNode], runner_labels: list[str]) -> list[str]:
    """Expand `${{ matrix.<key> }}` runner references from `strategy.matrix`."""
    strategy = jmap.get("strategy")
    if strategy is None or not isinstance(strategy.value, dict):
        return []
    matrix = strategy.value.get("matrix")
    if matrix is None or not isinstance(matrix.value, dict):
        return []
    referenced_keys: set[str] = set()
    for lbl in runner_labels:
        for m in _MATRIX_REF_RE.finditer(lbl):
            referenced_keys.add(m.group(1))
    if not referenced_keys:
        return []

    expanded: list[str] = []
    for rkey in referenced_keys:
        axis = matrix.value.get(rkey)
        if axis is not None:
            expanded.extend(_extract_gha_runner_labels(axis))
        include_node = matrix.value.get("include")
        if include_node is not None and isinstance(include_node.value, list):
            for inc in include_node.value:
                if isinstance(inc.value, dict) and rkey in inc.value:
                    expanded.extend(_extract_gha_runner_labels(inc.value[rkey]))
    return expanded


def _extract_local_reusable_path(raw_uses: str) -> str | None:
    s = raw_uses.strip()
    if not s.startswith("./"):
        return None
    path_only = s.split("@", 1)[0].strip()
    norm = _normalize_posix_path(path_only)
    if not norm or norm.startswith("..") or ".." in norm.split("/"):
        return None
    if not norm.lower().endswith((".yml", ".yaml")):
        return None
    return norm


def _scan_github_actions(path: str, root: _YamlNode, source_lines: list[str]) -> _PipelineState:
    root_map: dict[str, _YamlNode] = root.value
    name_node = root_map.get("name")
    default_name = path.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    wf_name = (
        str(name_node.value).strip()[:_MAX_NAME_LEN]
        if name_node is not None and isinstance(name_node.value, str) and name_node.value.strip()
        else default_name
    )

    triggers = _extract_gha_triggers(root_map.get("on"))
    jobs_node = root_map.get("jobs")
    jobs_map: dict[str, _YamlNode] = jobs_node.value if (jobs_node and isinstance(jobs_node.value, dict)) else {}

    state = _PipelineState(
        provider="github_actions",
        path=path,
        name=wf_name,
        source_lines=source_lines,
        triggers=triggers,
        jobs=len(jobs_map),
        ai_signals=set(),
        secret_names=set(),
        rules=set(),
        findings=[],
        seen_finding_keys=set(),
    )

    wf_perm_node = root_map.get("permissions")
    has_wf_permissions = wf_perm_node is not None and wf_perm_node.value is not None
    wf_id_token_write, wf_risky_write, wf_id_token_line = _parse_gha_permissions(wf_perm_node)
    wf_has_secrets = _scan_env_mapping(
        state,
        root_map.get("env"),
        None,
        has_oidc=wf_id_token_write or state.has_oidc,
    )
    has_pr_target = "pull_request_target" in triggers
    untrusted_triggers = sorted(t for t in triggers if t in _UNTRUSTED_GHA_TRIGGERS)

    if has_pr_target and wf_id_token_write:
        state.add_finding(
            rule_id="CICD6-OIDC-MISCONFIG",
            severity="high",
            line=wf_id_token_line,
            job=None,
            evidence="Workflow triggered by pull_request_target grants id-token: write (OIDC hijack risk)",
            dedup_key=("CICD6-OIDC-MISCONFIG", None),
        )

    for job_id, job_node in jobs_map.items():
        if not isinstance(job_node.value, dict):
            continue
        jmap = job_node.value
        job_bypassed = _is_truthy_bool(jmap.get("continue-on-error"))

        # Effective permissions: job-level `permissions:` replaces workflow-level when present.
        job_perm_node = jmap.get("permissions")
        has_job_permissions = job_perm_node is not None and job_perm_node.value is not None
        no_permissions_block = not (has_wf_permissions or has_job_permissions)
        if "permissions" in jmap:
            eff_id_token_write, eff_risky_write, job_id_token_line = _parse_gha_permissions(job_perm_node)
            if has_pr_target and eff_id_token_write:
                state.add_finding(
                    rule_id="CICD6-OIDC-MISCONFIG",
                    severity="high",
                    line=job_id_token_line,
                    job=job_id,
                    evidence="Job in pull_request_target workflow grants id-token: write (OIDC hijack risk)",
                    dedup_key=("CICD6-OIDC-MISCONFIG", job_id),
                )
        else:
            eff_id_token_write, eff_risky_write = wf_id_token_write, wf_risky_write
        job_has_oidc = eff_id_token_write or state.has_oidc
        job_has_secrets = _scan_env_mapping(state, jmap.get("env"), job_id, has_oidc=job_has_oidc)

        # Runner labels (GPU + self-hosted ambient identity, including matrix.* expansion).
        runs_on_node = jmap.get("runs-on")
        runner_labels = _extract_gha_runner_labels(runs_on_node)
        runner_labels.extend(_extract_gha_matrix_runners(jmap, runner_labels))
        if any(_is_gpu_label(lbl) for lbl in runner_labels):
            state.ai_signals.add("gpu_runner")
            state.add_finding(
                rule_id="CICD4-AI-INFRA-DEPLOY",
                severity="low",
                line=runs_on_node.line if runs_on_node else job_node.line,
                job=job_id,
                evidence="Job targets a GPU runner (runs-on contains gpu label)",
                dedup_key=("CICD4-GPU", job_id),
            )
        if any(lbl.strip().lower() == "self-hosted" or "self-hosted" in lbl.strip().lower() for lbl in runner_labels):
            state.has_runner_ambient = True

        # Reusable workflow call at job level (`uses:`).
        job_secrets_node = jmap.get("secrets")
        job_passes_secrets = False
        if job_secrets_node is not None:
            if isinstance(job_secrets_node.value, str) and job_secrets_node.value.strip().lower() == "inherit":
                job_passes_secrets = True
            elif isinstance(job_secrets_node.value, dict):
                job_passes_secrets = _scan_env_mapping(state, job_secrets_node, job_id) or bool(job_secrets_node.value)
        job_uses = jmap.get("uses")
        if job_uses is not None and isinstance(job_uses.value, str):
            local_wf = _extract_local_reusable_path(job_uses.value)
            if local_wf and local_wf not in state.local_reusable_paths:
                state.local_reusable_paths.append(local_wf)
            _scan_gha_uses(
                state=state,
                uses_node=job_uses,
                with_node=jmap.get("with"),
                job=job_id,
                eff_id_token_write=eff_id_token_write,
                eff_risky_write=eff_risky_write,
                no_permissions_block=no_permissions_block,
                untrusted_triggers=untrusted_triggers,
                has_secrets=wf_has_secrets or job_has_secrets or job_passes_secrets,
                is_bypassed=job_bypassed,
            )

        steps_node = jmap.get("steps")
        if steps_node is None or not isinstance(steps_node.value, list):
            continue

        for step_node in steps_node.value:
            if not isinstance(step_node.value, dict):
                continue
            smap = step_node.value
            step_bypassed = job_bypassed or _is_truthy_bool(smap.get("continue-on-error"))
            step_env_secrets = _scan_env_mapping(state, smap.get("env"), job_id, has_oidc=job_has_oidc)
            step_with_secrets = _scan_env_mapping(state, smap.get("with"), job_id, has_oidc=job_has_oidc)

            uses_node = smap.get("uses")
            if uses_node is not None and isinstance(uses_node.value, str):
                _scan_gha_uses(
                    state=state,
                    uses_node=uses_node,
                    with_node=smap.get("with"),
                    job=job_id,
                    eff_id_token_write=eff_id_token_write,
                    eff_risky_write=eff_risky_write,
                    no_permissions_block=no_permissions_block,
                    untrusted_triggers=untrusted_triggers,
                    has_secrets=wf_has_secrets or job_has_secrets or step_env_secrets or step_with_secrets,
                    is_bypassed=step_bypassed,
                )

            run_node = smap.get("run")
            if run_node is not None:
                _scan_script_node(state, run_node, job_id, is_bypassed=step_bypassed)

    return state


def _scan_gha_uses(
    *,
    state: _PipelineState,
    uses_node: _YamlNode,
    with_node: _YamlNode | None,
    job: str,
    eff_id_token_write: bool,
    eff_risky_write: bool,
    no_permissions_block: bool,
    untrusted_triggers: list[str],
    has_secrets: bool,
    is_bypassed: bool,
) -> None:
    parsed = _parse_action_uses(str(uses_node.value))
    if parsed is None:
        return
    slug, ref = parsed
    base_repo = _action_base_repo(slug)
    with_map: dict[str, _YamlNode] = with_node.value if (with_node and isinstance(with_node.value, dict)) else {}
    with_keys_lower = {k.lower(): v for k, v in with_map.items()}

    # CICD1 + CICD7: AI action pattern match.
    if _is_ai_action_slug(slug):
        state.ai_signals.add(f"ai_action:{slug} (pattern-based)")
        state.add_finding(
            rule_id="CICD1-PIPELINE-AI-CALL",
            severity="low",
            line=uses_node.line,
            job=job,
            evidence=f"Step uses AI action {slug} (pattern-based match)",
            dedup_key=("CICD1-ACTION", job, uses_node.line, slug),
        )
        if untrusted_triggers:
            reasons: list[str] = []
            if eff_risky_write:
                reasons.append("write permissions")
            if has_secrets:
                reasons.append("secret access")
            if not _SHA40_RE.match(ref):
                reasons.append("unpinned ref (not 40-hex SHA)")
            if reasons:
                trig_str = ", ".join(untrusted_triggers)
                reason_str = ", ".join(reasons)
                state.add_finding(
                    rule_id="CICD7-UNTRUSTED-AI-ACTION-TRIGGER",
                    severity="high",
                    line=uses_node.line,
                    job=job,
                    evidence=(
                        f"Untrusted trigger ({trig_str}) invokes AI action {slug} "
                        f"with {reason_str}"
                    ),
                    dedup_key=("CICD7", job, uses_node.line, slug),
                )
            elif no_permissions_block:
                state.add_finding(
                    rule_id="CICD7-UNTRUSTED-AI-ACTION-TRIGGER",
                    severity="medium",
                    line=uses_node.line,
                    job=job,
                    evidence="workflow sets no permissions; default token may have write access",
                    dedup_key=("CICD7", job, uses_node.line, slug),
                )

    # CICD6: cloud login actions (OIDC vs long-lived static credentials).
    if base_repo == "aws-actions/configure-aws-credentials":
        has_static = "aws-access-key-id" in with_keys_lower or "aws-secret-access-key" in with_keys_lower
        if has_static:
            if "aws-access-key-id" in with_keys_lower:
                state.record_long_lived_key("AWS_ACCESS_KEY_ID", with_keys_lower["aws-access-key-id"].line, job)
            if "aws-secret-access-key" in with_keys_lower:
                state.record_long_lived_key("AWS_SECRET_ACCESS_KEY", with_keys_lower["aws-secret-access-key"].line, job)
        elif eff_id_token_write and "role-to-assume" in with_keys_lower:
            state.has_oidc = True

    elif base_repo == "azure/login":
        if "creds" in with_keys_lower:
            state.record_long_lived_key("AZURE_CREDENTIALS", with_keys_lower["creds"].line, job)
        elif eff_id_token_write and "client-id" in with_keys_lower:
            state.has_oidc = True

    elif base_repo == "google-github-actions/auth":
        if "credentials_json" in with_keys_lower:
            state.record_long_lived_key("GCP_SA_KEY", with_keys_lower["credentials_json"].line, job)
        elif eff_id_token_write and "workload_identity_provider" in with_keys_lower:
            state.has_oidc = True

    # CICD4: IaC deploy actions.
    if base_repo == "azure/arm-deploy":
        state.record_deploy(
            tool="azure_arm",
            sig_tag="ai_infra_deploy:azure_arm_deploy",
            line=uses_node.line,
            job=job,
            evidence="Step deploys Azure ARM/Bicep template via azure/arm-deploy",
            dedup_key=("CICD4-ARM-ACTION", job, uses_node.line),
            is_ai_service=False,
        )

    # CICD5: Official policy-check actions.
    slug_low = slug.lower()
    is_policy_action = any(slug_low.startswith(pref) for pref in _POLICY_GATE_ACTION_PREFIXES)
    if not is_policy_action and base_repo == "aquasecurity/trivy-action":
        scan_type = str((with_keys_lower.get("scan-type") or _YamlNode("", 1, 1)).value or "").strip().lower()
        is_policy_action = scan_type in ("config", "conf")
    if is_policy_action:
        if is_bypassed:
            state.has_bypassed_policy_gate = True
        else:
            state.has_enforcing_policy_gate = True


def _extract_gitlab_triggers(root_map: dict[str, _YamlNode]) -> list[str]:
    triggers: set[str] = set()
    wf = root_map.get("workflow")
    if wf and isinstance(wf.value, dict):
        rules = wf.value.get("rules")
        if rules and isinstance(rules.value, list):
            for r in rules.value:
                if isinstance(r.value, dict):
                    cond = r.value.get("if")
                    if cond and isinstance(cond.value, str):
                        for m in re.finditer(r'\$CI_PIPELINE_SOURCE\s*==\s*["\']([a-z0-9_]+)["\']', cond.value):
                            triggers.add(m.group(1))
    return sorted(triggers)


def _resolve_gitlab_extends(
    job_id: str,
    jmap: dict[str, _YamlNode],
    templates: dict[str, dict[str, _YamlNode]],
    *,
    depth: int = 0,
    seen: frozenset[str] = frozenset(),
) -> dict[str, _YamlNode]:
    if depth > 5 or job_id in seen:
        return jmap
    ext_node = jmap.get("extends")
    if ext_node is None:
        return jmap

    base_names: list[str] = []
    if isinstance(ext_node.value, str) and ext_node.value.strip():
        base_names.append(ext_node.value.strip())
    elif isinstance(ext_node.value, list):
        for item in ext_node.value:
            if isinstance(item.value, str) and item.value.strip():
                base_names.append(item.value.strip())

    if not base_names:
        return jmap

    merged: dict[str, _YamlNode] = {}
    next_seen = seen | {job_id}
    for bname in base_names:
        bmap = templates.get(bname)
        if bmap is None or bname in next_seen:
            continue
        resolved_base = _resolve_gitlab_extends(bname, bmap, templates, depth=depth + 1, seen=next_seen)
        for k, v in resolved_base.items():
            if k in ("variables", "id_tokens") and k in merged and isinstance(merged[k].value, dict) and isinstance(v.value, dict):
                comb = dict(merged[k].value)
                comb.update(v.value)
                merged[k] = _YamlNode(value=comb, line=v.line, end_line=v.end_line, tag=v.tag)
            else:
                merged[k] = v

    for k, v in jmap.items():
        if k in ("variables", "id_tokens") and k in merged and isinstance(merged[k].value, dict) and isinstance(v.value, dict):
            comb = dict(merged[k].value)
            comb.update(v.value)
            merged[k] = _YamlNode(value=comb, line=v.line, end_line=v.end_line, tag=v.tag)
        else:
            merged[k] = v
    return merged


def _scan_gitlab_script_block(
    state: _PipelineState,
    block_node: _YamlNode | None,
    job: str | None,
    *,
    is_bypassed: bool = False,
    templates: dict[str, dict[str, _YamlNode]] | None = None,
    ref_seen: frozenset[tuple[str, str]] = frozenset(),
) -> None:
    if block_node is None:
        return
    if block_node.tag == "!reference" and isinstance(block_node.value, list) and len(block_node.value) == 2:
        if templates is not None and len(ref_seen) < 5:
            ref_job = str(block_node.value[0].value or "").strip()
            ref_sec = str(block_node.value[1].value or "").strip()
            key_pair = (ref_job, ref_sec)
            if ref_job and ref_sec and key_pair not in ref_seen:
                target_map = templates.get(ref_job)
                if target_map and ref_sec in target_map:
                    _scan_gitlab_script_block(
                        state,
                        target_map[ref_sec],
                        job,
                        is_bypassed=is_bypassed,
                        templates=templates,
                        ref_seen=ref_seen | {key_pair},
                    )
        return
    if isinstance(block_node.value, str):
        _scan_script_node(state, block_node, job, is_bypassed=is_bypassed)
    elif isinstance(block_node.value, list):
        for item in block_node.value:
            if item.tag == "!reference":
                _scan_gitlab_script_block(
                    state,
                    item,
                    job,
                    is_bypassed=is_bypassed,
                    templates=templates,
                    ref_seen=ref_seen,
                )
            elif isinstance(item.value, str):
                _scan_script_node(state, item, job, is_bypassed=is_bypassed)
            elif isinstance(item.value, list):
                _scan_gitlab_script_block(
                    state,
                    item,
                    job,
                    is_bypassed=is_bypassed,
                    templates=templates,
                    ref_seen=ref_seen,
                )


def _scan_gitlab_ci(
    path: str,
    root: _YamlNode,
    source_lines: list[str],
    *,
    shared_templates: dict[str, dict[str, _YamlNode]] | None = None,
) -> _PipelineState:
    root_map: dict[str, _YamlNode] = root.value
    default_name = path.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    triggers = _extract_gitlab_triggers(root_map)

    local_templates: dict[str, dict[str, _YamlNode]] = {}
    job_entries: list[tuple[str, _YamlNode]] = []
    active_job_count = 0
    for key, node in root_map.items():
        if key in _GITLAB_RESERVED_TOP_KEYS:
            continue
        if not isinstance(node.value, dict):
            continue
        local_templates[key] = node.value
        if not (set(node.value.keys()) & _GITLAB_JOB_INDICATOR_KEYS) and "variables" not in node.value:
            continue
        job_entries.append((key, node))
        if not key.startswith("."):
            active_job_count += 1

    merged_templates: dict[str, dict[str, _YamlNode]] = dict(shared_templates or {})
    merged_templates.update(local_templates)

    state = _PipelineState(
        provider="gitlab_ci",
        path=path,
        name=default_name,
        source_lines=source_lines,
        triggers=triggers,
        jobs=active_job_count,
        ai_signals=set(),
        secret_names=set(),
        rules=set(),
        findings=[],
        seen_finding_keys=set(),
    )

    # Root-level `default.id_tokens` first so WIF GOOGLE_APPLICATION_CREDENTIALS isn't flagged.
    default_node = root_map.get("default")
    if default_node and isinstance(default_node.value, dict):
        dmap = default_node.value
        id_tokens = dmap.get("id_tokens")
        if id_tokens and isinstance(id_tokens.value, dict) and id_tokens.value:
            state.has_oidc = True

    _scan_env_mapping(
        state,
        root_map.get("variables"),
        None,
        allow_empty_gitlab_decl=True,
        has_oidc=state.has_oidc,
    )

    if default_node and isinstance(default_node.value, dict):
        dmap = default_node.value
        for sk in ("before_script", "after_script"):
            _scan_gitlab_script_block(state, dmap.get(sk), None, templates=merged_templates)
    for sk in ("before_script", "after_script"):
        _scan_gitlab_script_block(state, root_map.get(sk), None, templates=merged_templates)

    for job_id, job_node in job_entries:
        is_hidden = job_id.startswith(".")
        if is_hidden:
            continue

        raw_jmap: dict[str, _YamlNode] = job_node.value
        jmap = _resolve_gitlab_extends(job_id, raw_jmap, merged_templates)

        id_tokens = jmap.get("id_tokens")
        if id_tokens and isinstance(id_tokens.value, dict) and id_tokens.value:
            state.has_oidc = True
            job_has_oidc = True
        else:
            job_has_oidc = state.has_oidc

        _scan_env_mapping(
            state,
            jmap.get("variables"),
            job_id,
            allow_empty_gitlab_decl=True,
            has_oidc=job_has_oidc,
        )

        rules_node = jmap.get("rules")
        if rules_node and isinstance(rules_node.value, list):
            for rule_item in rules_node.value:
                if isinstance(rule_item.value, dict):
                    _scan_env_mapping(
                        state,
                        rule_item.value.get("variables"),
                        job_id,
                        allow_empty_gitlab_decl=True,
                        has_oidc=job_has_oidc,
                    )

        allow_fail = jmap.get("allow_failure")
        job_bypassed = _is_truthy_bool(allow_fail) or (
            allow_fail is not None and isinstance(allow_fail.value, dict) and bool(allow_fail.value)
        )

        tags_node = jmap.get("tags")
        if tags_node and isinstance(tags_node.value, list):
            tag_vals = [str(t.value) for t in tags_node.value if isinstance(t.value, str)]
            # Also expand parallel.matrix values if tags reference matrix variables.
            par_node = jmap.get("parallel")
            if par_node and isinstance(par_node.value, dict):
                mat_node = par_node.value.get("matrix")
                if mat_node and isinstance(mat_node.value, list):
                    for m_entry in mat_node.value:
                        if isinstance(m_entry.value, dict):
                            for mv in m_entry.value.values():
                                if isinstance(mv.value, str):
                                    tag_vals.append(mv.value)
                                elif isinstance(mv.value, list):
                                    tag_vals.extend(str(x.value) for x in mv.value if isinstance(x.value, str))
            if any(_is_gpu_label(t) for t in tag_vals):
                state.ai_signals.add("gpu_runner")
                state.add_finding(
                    rule_id="CICD4-AI-INFRA-DEPLOY",
                    severity="low",
                    line=tags_node.line,
                    job=job_id,
                    evidence="Job targets a GPU runner (GitLab tags contain gpu)",
                    dedup_key=("CICD4-GPU", job_id),
                )

        # Collect trigger hints from `only:` if present.
        only_node = jmap.get("only")
        if only_node and isinstance(only_node.value, list):
            for item in only_node.value:
                if isinstance(item.value, str) and item.value in ("merge_requests", "schedules", "tags", "web", "pushes"):
                    state.triggers.append(item.value)

        for sk in ("before_script", "script", "after_script"):
            _scan_gitlab_script_block(
                state, jmap.get(sk), job_id, is_bypassed=job_bypassed, templates=merged_templates
            )

    return state


def _scan_azure_variables(state: _PipelineState, vars_node: _YamlNode | None, job: str | None) -> None:
    if vars_node is None:
        return
    if isinstance(vars_node.value, dict):
        _scan_env_mapping(state, vars_node, job)
    elif isinstance(vars_node.value, list):
        for item in vars_node.value:
            if not isinstance(item.value, dict):
                continue
            imap = item.value
            name_node = imap.get("name")
            if name_node is None or not isinstance(name_node.value, str):
                continue
            vname = name_node.value.strip()
            val_node = imap.get("value")
            val_str = ""
            if val_node is not None:
                if val_node.raw_scalar is not None:
                    val_str = val_node.raw_scalar
                elif val_node.value is not None and not isinstance(val_node.value, (dict, list)):
                    val_str = str(val_node.value)
            line = val_node.line if val_node is not None else name_node.line

            if _is_non_secret_expr_only(val_str):
                continue
            if vname.upper() in _CLOUD_LONG_LIVED_KEY_NAMES:
                state.record_long_lived_key(vname.upper(), line, job)
                continue
            if not is_ai_secret_name(vname):
                for ref_name in _extract_script_var_refs(val_str):
                    if ref_name.upper() in _CLOUD_LONG_LIVED_KEY_NAMES:
                        state.record_long_lived_key(ref_name.upper(), line, job)
                    elif is_ai_secret_name(ref_name):
                        state.record_ai_secret_ref(ref_name, line, job)
                continue

            stripped = val_str.strip()
            if not stripped:
                continue
            if _is_template_value(stripped):
                state.record_ai_secret_ref(vname, line, job)
            else:
                state.record_embedded_ai_secret(vname, line, job)


def _scan_azure_pool(state: _PipelineState, pool_node: _YamlNode | None, job: str | None) -> None:
    if pool_node is None:
        return
    pool_texts: list[str] = []
    if isinstance(pool_node.value, str):
        pool_texts.append(pool_node.value)
        state.has_runner_ambient = True
    elif isinstance(pool_node.value, dict):
        pmap = pool_node.value
        has_vm_image = "vmImage" in pmap and bool(pmap["vmImage"].value)
        has_custom_name = "name" in pmap and isinstance(pmap["name"].value, str) and bool(pmap["name"].value.strip())
        if has_custom_name and not has_vm_image:
            state.has_runner_ambient = True
        for k in ("name", "vmImage"):
            sub = pmap.get(k)
            if sub and isinstance(sub.value, str):
                pool_texts.append(sub.value)
        demands = pmap.get("demands")
        if demands:
            if isinstance(demands.value, str):
                pool_texts.append(demands.value)
            elif isinstance(demands.value, list):
                pool_texts.extend(str(d.value) for d in demands.value if isinstance(d.value, str))
    if any(_is_gpu_label(t) for t in pool_texts):
        state.ai_signals.add("gpu_runner")
        state.add_finding(
            rule_id="CICD4-AI-INFRA-DEPLOY",
            severity="low",
            line=pool_node.line,
            job=job,
            evidence="Pipeline targets a GPU pool (pool contains gpu label)",
            dedup_key=("CICD4-GPU", job),
        )


def _scan_azure_steps(
    state: _PipelineState,
    steps_node: _YamlNode | None,
    job: str | None,
    *,
    job_bypassed: bool = False,
) -> None:
    if steps_node is None or not isinstance(steps_node.value, list):
        return
    for step_node in steps_node.value:
        if not isinstance(step_node.value, dict):
            continue
        smap = step_node.value
        step_bypassed = job_bypassed or _is_truthy_bool(smap.get("continueOnError"))
        _scan_env_mapping(state, smap.get("env"), job)

        for script_key in ("script", "bash", "pwsh", "powershell"):
            snode = smap.get(script_key)
            if snode is not None:
                _scan_script_node(state, snode, job, is_bypassed=step_bypassed)

        task_node = smap.get("task")
        if task_node is not None and isinstance(task_node.value, str):
            task_name = task_node.value.strip().lower()
            inputs_node = smap.get("inputs")
            imap: dict[str, _YamlNode] = inputs_node.value if (inputs_node and isinstance(inputs_node.value, dict)) else {}
            if inputs_node is not None:
                _scan_env_mapping(state, inputs_node, job)
            for script_input in ("inlineScript", "script", "arguments"):
                in_node = imap.get(script_input)
                if in_node is not None:
                    _scan_script_node(state, in_node, job, is_bypassed=step_bypassed)

            if task_name.startswith("azureresourcemanagertemplatedeployment@"):
                state.record_deploy(
                    tool="azure_arm",
                    sig_tag="ai_infra_deploy:azure_arm_task",
                    line=task_node.line,
                    job=job,
                    evidence="Step runs AzureResourceManagerTemplateDeployment task",
                    dedup_key=("CICD4-ADO-ARM", job, task_node.line),
                    is_ai_service=False,
                )
            elif task_name.startswith("terraformtask") and str((imap.get("command") or _YamlNode("", 1, 1)).value or "").strip().lower() == "apply":
                state.record_deploy(
                    tool="terraform",
                    sig_tag="ai_infra_deploy:terraform_apply",
                    line=task_node.line,
                    job=job,
                    evidence="Step runs Terraform apply task",
                    dedup_key=("CICD4-ADO-TF", job, task_node.line),
                    is_ai_service=False,
                )
            elif task_name.startswith("ps-rule-assert@"):
                if step_bypassed:
                    state.has_bypassed_policy_gate = True
                else:
                    state.has_enforcing_policy_gate = True


def _extract_azure_triggers(root_map: dict[str, _YamlNode]) -> list[str]:
    triggers: list[str] = []
    trig = root_map.get("trigger")
    if trig is not None and trig.value not in (None, False, "none"):
        triggers.append("trigger")
    pr = root_map.get("pr")
    if pr is not None and pr.value not in (None, False, "none"):
        triggers.append("pr")
    sched = root_map.get("schedules")
    if sched is not None and isinstance(sched.value, list) and sched.value:
        triggers.append("schedules")
    return triggers


def _scan_azure_pipelines(path: str, root: _YamlNode, source_lines: list[str]) -> _PipelineState:
    """Scan Azure Pipelines YAML.

    Note: Azure DevOps Service Connection auth schemes (WorkloadIdentityFederation vs
    static ServicePrincipal) cannot be verified from YAML alone without querying the
    ADO Service Endpoints API, so identity stays `unknown` unless static credential
    secrets (`long_lived_key`) or a custom self-hosted pool (`runner_ambient`) appear.
    """
    root_map: dict[str, _YamlNode] = root.value
    name_node = root_map.get("name")
    default_name = path.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    pipe_name = (
        str(name_node.value).strip()[:_MAX_NAME_LEN]
        if name_node is not None and isinstance(name_node.value, str) and name_node.value.strip()
        else default_name
    )

    # Count jobs across stages -> jobs -> steps.
    job_count = 0
    stages_node = root_map.get("stages")
    jobs_node = root_map.get("jobs")
    steps_node = root_map.get("steps")

    if stages_node and isinstance(stages_node.value, list):
        for st in stages_node.value:
            if isinstance(st.value, dict):
                st_jobs = st.value.get("jobs")
                if st_jobs and isinstance(st_jobs.value, list):
                    job_count += sum(1 for j in st_jobs.value if isinstance(j.value, dict))
    elif jobs_node and isinstance(jobs_node.value, list):
        job_count = sum(1 for j in jobs_node.value if isinstance(j.value, dict))
    elif steps_node and isinstance(steps_node.value, list):
        job_count = 1

    state = _PipelineState(
        provider="azure_pipelines",
        path=path,
        name=pipe_name,
        source_lines=source_lines,
        triggers=_extract_azure_triggers(root_map),
        jobs=job_count,
        ai_signals=set(),
        secret_names=set(),
        rules=set(),
        findings=[],
        seen_finding_keys=set(),
    )

    _scan_azure_variables(state, root_map.get("variables"), None)
    _scan_azure_pool(state, root_map.get("pool"), None)

    def _scan_ado_job_list(jlist_node: _YamlNode | None) -> None:
        if jlist_node is None or not isinstance(jlist_node.value, list):
            return
        for idx, jnode in enumerate(jlist_node.value):
            if not isinstance(jnode.value, dict):
                continue
            jmap = jnode.value
            jname_node = jmap.get("job") or jmap.get("deployment")
            jid = (
                str(jname_node.value).strip()
                if jname_node and isinstance(jname_node.value, str) and jname_node.value.strip()
                else f"job_{idx + 1}"
            )
            jbypass = _is_truthy_bool(jmap.get("continueOnError"))
            _scan_azure_variables(state, jmap.get("variables"), jid)
            _scan_azure_pool(state, jmap.get("pool"), jid)
            _scan_azure_steps(state, jmap.get("steps"), jid, job_bypassed=jbypass)
            # Deployment jobs nest steps under strategy.{runOnce,rolling,canary}.deploy.steps.
            strat = jmap.get("strategy")
            if strat and isinstance(strat.value, dict):
                for strat_body in strat.value.values():
                    if isinstance(strat_body.value, dict):
                        for hook in strat_body.value.values():
                            if isinstance(hook.value, dict) and "steps" in hook.value:
                                _scan_azure_steps(state, hook.value.get("steps"), jid, job_bypassed=jbypass)

    if stages_node and isinstance(stages_node.value, list):
        for st in stages_node.value:
            if not isinstance(st.value, dict):
                continue
            stmap = st.value
            _scan_azure_variables(state, stmap.get("variables"), None)
            _scan_azure_pool(state, stmap.get("pool"), None)
            _scan_ado_job_list(stmap.get("jobs"))
    elif jobs_node and isinstance(jobs_node.value, list):
        _scan_ado_job_list(jobs_node)
    elif steps_node and isinstance(steps_node.value, list):
        _scan_azure_steps(state, steps_node, "default")

    return state


def _extract_bitbucket_image_name(image_node: _YamlNode | None) -> tuple[str, int]:
    if image_node is None:
        return "", 1
    if isinstance(image_node.value, str):
        return image_node.value.strip(), image_node.line
    if isinstance(image_node.value, dict):
        name_node = image_node.value.get("name")
        if name_node is not None and isinstance(name_node.value, str):
            return name_node.value.strip(), name_node.line
    return "", image_node.line


def _parse_bitbucket_pipe_slug(raw_pipe: str) -> str:
    """Extract a safe `owner/name` (or registry path) from a Bitbucket `pipe:` image ref."""
    s = raw_pipe.strip()
    if not s:
        return ""
    if s.startswith("docker://"):
        s = s[len("docker://"):]
    # Strip any embedded userinfo if a custom registry URL was supplied.
    if "@" in s and not re.search(r"@sha256:[0-9a-fA-F]+$", s):
        s = s.rsplit("@", 1)[-1]
    # Strip digest or tag suffix.
    s = s.split("@", 1)[0].strip()
    if ":" in s:
        head, tail = s.rsplit(":", 1)
        if "/" not in tail:
            s = head
    if not _SAFE_SLUG_RE.match(s):
        return ""
    return s


def _sanitize_bitbucket_job_name(raw_name: Any, fallback: str) -> str:
    if not isinstance(raw_name, str) or not raw_name.strip():
        return fallback
    cleaned, _ = redact_sensitive_text(raw_name.strip())
    return cleaned[:_MAX_NAME_LEN] or fallback


def _iter_bitbucket_steps(
    items_node: _YamlNode | None,
    *,
    stage_deployment: str = "",
    depth: int = 0,
) -> list[tuple[_YamlNode, bool, str]]:
    """Flatten Bitbucket `step`, `parallel`, and `stage` entries into `(step_node, is_parallel, deployment)`."""
    if items_node is None or not isinstance(items_node.value, list) or depth > 8:
        return []
    out: list[tuple[_YamlNode, bool, str]] = []
    for entry in items_node.value:
        if not isinstance(entry.value, dict):
            continue
        emap = entry.value
        step_node = emap.get("step")
        if step_node is not None and isinstance(step_node.value, dict):
            dep_node = step_node.value.get("deployment")
            dep = str(dep_node.value).strip() if (dep_node and isinstance(dep_node.value, str)) else stage_deployment
            out.append((step_node, False, dep))
            continue

        par_node = emap.get("parallel")
        if par_node is not None:
            sub_list: _YamlNode | None = None
            if isinstance(par_node.value, list):
                sub_list = par_node
            elif isinstance(par_node.value, dict):
                steps_in_par = par_node.value.get("steps")
                if steps_in_par is not None and isinstance(steps_in_par.value, list):
                    sub_list = steps_in_par
            if sub_list is not None:
                for sub_step, _nested_par, sub_dep in _iter_bitbucket_steps(
                    sub_list,
                    stage_deployment=stage_deployment,
                    depth=depth + 1,
                ):
                    out.append((sub_step, True, sub_dep))
            continue

        stage_node = emap.get("stage")
        if stage_node is not None and isinstance(stage_node.value, dict):
            s_dep_node = stage_node.value.get("deployment")
            s_dep = str(s_dep_node.value).strip() if (s_dep_node and isinstance(s_dep_node.value, str)) else stage_deployment
            out.extend(
                _iter_bitbucket_steps(
                    stage_node.value.get("steps"),
                    stage_deployment=s_dep,
                    depth=depth + 1,
                )
            )
    return out


def _scan_bitbucket_image(
    state: _PipelineState,
    image_node: _YamlNode | None,
    job: str | None,
) -> bool:
    img_name, img_line = _extract_bitbucket_image_name(image_node)
    if not img_name or not _ML_SERVING_IMAGE_RE.search(img_name):
        return False
    state.ai_signals.add("model_download:ml_container_image")
    state.add_finding(
        rule_id="CICD3-UNVERIFIED-MODEL-DOWNLOAD",
        severity="medium",
        line=img_line,
        job=job,
        evidence="Pipeline uses ML/LLM model-serving container image",
        dedup_key=("CICD3", job, img_line, "model_download:ml_container_image"),
    )
    return True


def _scan_bitbucket_pipe(
    state: _PipelineState,
    pipe_map: dict[str, _YamlNode],
    pipe_node: _YamlNode,
    job: str,
    *,
    step_has_oidc: bool,
) -> tuple[bool, int | None, bool, bool, bool]:
    """Scan a Bitbucket `pipe:` dict without emitting any raw variable values.

    Returns `(saw_ai_call, ai_line, saw_deploy, saw_write_cred, saw_oidc_token)`.
    """
    raw_pipe = str(pipe_node.value or "").strip()
    pipe_slug = _parse_bitbucket_pipe_slug(raw_pipe)
    pipe_slug_low = pipe_slug.lower()

    saw_ai = False
    ai_line: int | None = None
    saw_deploy = False
    saw_write_cred = False
    saw_oidc_token = step_has_oidc

    if pipe_slug:
        if _is_ai_action_slug(pipe_slug):
            saw_ai = True
            ai_line = pipe_node.line
            state.ai_signals.add(f"ai_pipe:{pipe_slug} (pattern-based)")
            state.add_finding(
                rule_id="CICD1-PIPELINE-AI-CALL",
                severity="low",
                line=pipe_node.line,
                job=job,
                evidence=f"Step uses AI pipe {pipe_slug} (pattern-based match)",
                dedup_key=("CICD1-PIPE", job, pipe_node.line, pipe_slug),
            )
        if _ML_SERVING_IMAGE_RE.search(pipe_slug):
            state.ai_signals.add("model_download:ml_container_image")
            state.add_finding(
                rule_id="CICD3-UNVERIFIED-MODEL-DOWNLOAD",
                severity="medium",
                line=pipe_node.line,
                job=job,
                evidence="Step uses ML/LLM model-serving pipe image",
                dedup_key=("CICD3", job, pipe_node.line, "model_download:ml_container_image"),
            )

    vars_node = pipe_map.get("variables")
    vars_map: dict[str, _YamlNode] = vars_node.value if (vars_node and isinstance(vars_node.value, dict)) else {}

    # Detect OIDC token usage inside pipe variables first so GOOGLE_APPLICATION_CREDENTIALS
    # can be suppressed when cleanly paired with OIDC.
    for vkey, vnode in vars_map.items():
        if not isinstance(vkey, str):
            continue
        vstr = vnode.raw_scalar if vnode.raw_scalar is not None else (
            str(vnode.value) if (vnode.value is not None and not isinstance(vnode.value, (dict, list))) else ""
        )
        if "BITBUCKET_STEP_OIDC_TOKEN" in _extract_script_var_refs(vstr):
            saw_oidc_token = True
            state.has_oidc = True
        if vkey.upper() in ("AWS_OIDC_ROLE_ARN", "AZURE_OIDC_REQUEST_TOKEN", "GCP_WORKLOAD_IDENTITY_PROVIDER") and vstr.strip():
            saw_oidc_token = True
            state.has_oidc = True

    if vars_node is not None:
        _scan_env_mapping(state, vars_node, job, has_oidc=saw_oidc_token)

    for vkey, vnode in vars_map.items():
        if not isinstance(vkey, str):
            continue
        vupper = vkey.strip().upper()
        vstr = vnode.raw_scalar if vnode.raw_scalar is not None else (
            str(vnode.value) if (vnode.value is not None and not isinstance(vnode.value, (dict, list))) else ""
        )
        if vupper in _CLOUD_LONG_LIVED_KEY_NAMES:
            saw_write_cred = True
        elif vupper == "GOOGLE_APPLICATION_CREDENTIALS" and vstr.strip() and not saw_oidc_token:
            state.record_long_lived_key("GOOGLE_APPLICATION_CREDENTIALS", vnode.line, job)
            saw_write_cred = True
        elif vupper in _BB_WRITE_TOKEN_NAMES or vupper.endswith("_WRITE_TOKEN"):
            saw_write_cred = True
            state.secret_names.add(vkey.strip())
        for ref_name in _extract_script_var_refs(vstr):
            ru = ref_name.upper()
            if ru in _CLOUD_LONG_LIVED_KEY_NAMES:
                saw_write_cred = True
            elif ru == "GOOGLE_APPLICATION_CREDENTIALS" and not saw_oidc_token:
                state.record_long_lived_key("GOOGLE_APPLICATION_CREDENTIALS", vnode.line, job)
                saw_write_cred = True
            elif ru in _BB_WRITE_TOKEN_NAMES or ru.endswith("_WRITE_TOKEN"):
                saw_write_cred = True
                state.secret_names.add(ref_name)

    # CICD4: Deploy pipes.
    if pipe_slug_low:
        for pat, deploy_tool, sig_tag, desc, is_ai_service in _BB_PIPE_DEPLOY_RULES:
            if pat.search(pipe_slug_low):
                saw_deploy = True
                state.record_deploy(
                    tool=deploy_tool,
                    sig_tag=sig_tag,
                    line=pipe_node.line,
                    job=job,
                    evidence=desc,
                    dedup_key=("CICD4-PIPE", job, pipe_node.line, sig_tag),
                    is_ai_service=is_ai_service,
                )
                break

        # CICD5: Policy gate pipes (check soft-fail flags in variables without leaking values).
        if _BB_PIPE_POLICY_GATE_RE.search(pipe_slug_low):
            is_trivy = "trivy" in pipe_slug_low
            allow_gate = True
            if is_trivy:
                scan_type_node = next((v for k, v in vars_map.items() if isinstance(k, str) and k.upper() == "SCAN_TYPE"), None)
                if scan_type_node is not None and isinstance(scan_type_node.value, str):
                    allow_gate = scan_type_node.value.strip().lower() in ("config", "conf", "iac")
            if allow_gate:
                soft_fail = False
                for vkey, vnode in vars_map.items():
                    if not isinstance(vkey, str):
                        continue
                    vup = vkey.upper()
                    vstr = vnode.raw_scalar if vnode.raw_scalar is not None else (
                        str(vnode.value) if (vnode.value is not None and not isinstance(vnode.value, (dict, list))) else ""
                    )
                    if vup == "SOFT_FAIL" and _is_truthy_bool(vnode):
                        soft_fail = True
                    elif vup in ("EXTRA_ARGS", "ARGS", "OPTIONS") and _SOFT_FAIL_GATE_RE.search(vstr):
                        soft_fail = True
                if soft_fail:
                    state.has_bypassed_policy_gate = True
                else:
                    state.has_enforcing_policy_gate = True

    return saw_ai, ai_line, saw_deploy, saw_write_cred, saw_oidc_token


def _scan_bitbucket_script_extras(
    state: _PipelineState,
    script_node: _YamlNode,
    job: str,
    *,
    step_has_oidc: bool,
) -> tuple[bool, int | None, bool, bool]:
    """Check Bitbucket script items for LLM CLIs, static cloud LHS assignments, and OIDC refs.

    Returns `(saw_ai_call, ai_line, saw_write_cred, saw_oidc_token)`.
    """
    if not isinstance(script_node.value, str) or not script_node.value.strip():
        return False, None, False, step_has_oidc

    cleaned = _strip_shell_comments(script_node.value)
    joined = _join_shell_continuations(script_node.value)
    saw_ai = False
    ai_line: int | None = None
    saw_write_cred = False
    saw_oidc_token = step_has_oidc

    # Detect $BITBUCKET_STEP_OIDC_TOKEN first so GOOGLE_APPLICATION_CREDENTIALS WIF patterns aren't flagged.
    var_refs = _extract_script_var_refs(cleaned)
    if any(r.upper() == "BITBUCKET_STEP_OIDC_TOKEN" for r in var_refs):
        saw_oidc_token = True
        state.has_oidc = True

    # Detect AI SDK installs and API host calls inside this step for CICD7 correlation.
    if _extract_sdk_installs(script_node.value):
        saw_ai = True
        ai_line = _find_pattern_line(_PIP_INSTALL_RE, script_node, state.source_lines)
        if ai_line == script_node.line and not _PIP_INSTALL_RE.search(cleaned):
            ai_line = _find_pattern_line(_NPM_INSTALL_RE, script_node, state.source_lines)
    for host_re, _canonical in _AI_API_HOST_PATTERNS:
        if host_re.search(cleaned):
            saw_ai = True
            if ai_line is None:
                ai_line = _find_pattern_line(host_re, script_node, state.source_lines)

    # Bitbucket LLM CLI / inline SDK invocation patterns (CICD1).
    for pat, sig_tag, desc in _BB_LLM_CLI_PATTERNS:
        if pat.search(joined):
            line = _find_pattern_line(pat, script_node, state.source_lines)
            saw_ai = True
            if ai_line is None:
                ai_line = line
            state.ai_signals.add(sig_tag)
            state.add_finding(
                rule_id="CICD1-PIPELINE-AI-CALL",
                severity="low",
                line=line,
                job=job,
                evidence=desc,
                dedup_key=("CICD1-CLI", job, line, sig_tag),
            )

    # Check inline shell assignments for long-lived cloud credentials (never emit RHS).
    for raw_line in cleaned.splitlines():
        am = _SHELL_ASSIGN_RE.match(raw_line)
        if not am:
            continue
        lhs, rhs = am.group(1), am.group(2).strip()
        lhs_up = lhs.upper()
        if not rhs.strip("\"'"):
            continue
        lhs_re = re.compile(rf"\b{re.escape(lhs)}\s*=")
        line = _find_pattern_line(lhs_re, script_node, state.source_lines)
        if lhs_up in _CLOUD_LONG_LIVED_KEY_NAMES:
            state.record_long_lived_key(lhs_up, line, job)
            saw_write_cred = True
        elif lhs_up == "GOOGLE_APPLICATION_CREDENTIALS" and not saw_oidc_token:
            state.record_long_lived_key("GOOGLE_APPLICATION_CREDENTIALS", line, job)
            saw_write_cred = True
        elif lhs_up in _BB_WRITE_TOKEN_NAMES or lhs_up.endswith("_WRITE_TOKEN"):
            state.secret_names.add(lhs)
            saw_write_cred = True

    for ref_name in var_refs:
        ru = ref_name.upper()
        if ru in _CLOUD_LONG_LIVED_KEY_NAMES:
            saw_write_cred = True
        elif ru == "GOOGLE_APPLICATION_CREDENTIALS" and not saw_oidc_token:
            var_re = re.compile(rf"\b{re.escape(ref_name)}\b")
            line = _find_pattern_line(var_re, script_node, state.source_lines)
            state.record_long_lived_key("GOOGLE_APPLICATION_CREDENTIALS", line, job)
            saw_write_cred = True
        elif ru in _BB_WRITE_TOKEN_NAMES or ru.endswith("_WRITE_TOKEN"):
            state.secret_names.add(ref_name)
            saw_write_cred = True

    return saw_ai, ai_line, saw_write_cred, saw_oidc_token


def _scan_bitbucket_pipelines(path: str, root: _YamlNode, source_lines: list[str]) -> _PipelineState:
    root_map: dict[str, _YamlNode] = root.value
    default_name = path.rsplit("/", 1)[-1].rsplit(".", 1)[0]

    pipelines_node = root_map.get("pipelines")
    pipelines_map: dict[str, _YamlNode] = (
        pipelines_node.value if (pipelines_node is not None and isinstance(pipelines_node.value, dict)) else {}
    )

    triggers: list[str] = []
    expanded_entries: list[tuple[str, _YamlNode, str]] = []
    for section in _BITBUCKET_PIPELINE_SECTIONS:
        sec_node = pipelines_map.get(section)
        if sec_node is None:
            continue
        if section == "default" and isinstance(sec_node.value, list):
            triggers.append(section)
            for step_node, _is_par, dep in _iter_bitbucket_steps(sec_node):
                expanded_entries.append((section, step_node, dep))
        elif isinstance(sec_node.value, dict):
            triggers.append(section)
            for _pattern, branch_items in sec_node.value.items():
                for step_node, _is_par, dep in _iter_bitbucket_steps(branch_items):
                    expanded_entries.append((section, step_node, dep))

    state = _PipelineState(
        provider="bitbucket_pipelines",
        path=path,
        name=default_name,
        source_lines=source_lines,
        triggers=triggers,
        jobs=len(expanded_entries),
        ai_signals=set(),
        secret_names=set(),
        rules=set(),
        findings=[],
        seen_finding_keys=set(),
    )

    # Top-level image check for ML model-serving containers.
    _scan_bitbucket_image(state, root_map.get("image"), None)

    for idx, (section, step_node, stage_deployment) in enumerate(expanded_entries, start=1):
        smap: dict[str, _YamlNode] = step_node.value
        job_id = _sanitize_bitbucket_job_name(
            smap["name"].value if ("name" in smap and isinstance(smap["name"].value, str)) else None,
            f"step_{idx}",
        )

        # Step image check.
        _scan_bitbucket_image(state, smap.get("image"), job_id)

        # OIDC identity declaration (step `oidc: true` or `$BITBUCKET_STEP_OIDC_TOKEN` / OIDC pipe vars).
        step_has_oidc = _is_truthy_bool(smap.get("oidc"))
        if not step_has_oidc:
            for sk in ("script", "after-script"):
                blk = smap.get(sk)
                if blk is None:
                    continue
                blk_items = [blk] if isinstance(blk.value, str) else (blk.value if isinstance(blk.value, list) else [])
                for it in blk_items:
                    if isinstance(it.value, str):
                        if any(r.upper() == "BITBUCKET_STEP_OIDC_TOKEN" for r in _extract_script_var_refs(_strip_shell_comments(it.value))):
                            step_has_oidc = True
                            break
                    elif isinstance(it.value, dict) and isinstance(it.value.get("variables"), _YamlNode) and isinstance(it.value["variables"].value, dict):
                        for vkey, vnode in it.value["variables"].value.items():
                            if not isinstance(vkey, str):
                                continue
                            vstr = vnode.raw_scalar if vnode.raw_scalar is not None else (
                                str(vnode.value) if (vnode.value is not None and not isinstance(vnode.value, (dict, list))) else ""
                            )
                            if "BITBUCKET_STEP_OIDC_TOKEN" in _extract_script_var_refs(vstr):
                                step_has_oidc = True
                                break
                            if vkey.upper() in ("AWS_OIDC_ROLE_ARN", "AZURE_OIDC_REQUEST_TOKEN", "GCP_WORKLOAD_IDENTITY_PROVIDER") and vstr.strip():
                                step_has_oidc = True
                                break
                        if step_has_oidc:
                            break
                if step_has_oidc:
                    break
        if step_has_oidc:
            state.has_oidc = True

        # Runner labels (self-hosted + GPU).
        runs_on_node = smap.get("runs-on")
        runner_labels = _extract_gha_runner_labels(runs_on_node)
        if any(lbl.strip().lower() in ("self.hosted", "self-hosted") or "self.hosted" in lbl.lower() or "self-hosted" in lbl.lower() for lbl in runner_labels):
            state.has_runner_ambient = True
        if any(_is_gpu_label(lbl) for lbl in runner_labels):
            state.ai_signals.add("gpu_runner")
            state.add_finding(
                rule_id="CICD4-AI-INFRA-DEPLOY",
                severity="low",
                line=runs_on_node.line if runs_on_node else step_node.line,
                job=job_id,
                evidence="Step targets a GPU runner (runs-on contains gpu label)",
                dedup_key=("CICD4-GPU", job_id),
            )

        # Step size GPU markers (e.g. `2x-gpu`, `gpu`).
        size_node = smap.get("size")
        if size_node is not None and isinstance(size_node.value, str) and _is_gpu_label(size_node.value):
            state.ai_signals.add("gpu_runner")
            state.add_finding(
                rule_id="CICD4-AI-INFRA-DEPLOY",
                severity="low",
                line=size_node.line,
                job=job_id,
                evidence="Step requests a GPU runner size",
                dedup_key=("CICD4-GPU", job_id),
            )

        step_saw_ai = False
        step_ai_line: int | None = None
        step_saw_deploy = False
        step_saw_write_cred = False
        step_has_deployment = bool(stage_deployment)

        # Scan `script` and `after-script` string items and `pipe:` dicts.
        for sk in ("script", "after-script"):
            block_node = smap.get(sk)
            if block_node is None:
                continue
            items = [block_node] if isinstance(block_node.value, str) else (
                block_node.value if isinstance(block_node.value, list) else []
            )
            for item in items:
                if isinstance(item.value, str):
                    pre_deploys = len(state.deploy_candidates)
                    _scan_script_node(state, item, job_id)
                    if len(state.deploy_candidates) > pre_deploys:
                        step_saw_deploy = True
                    s_ai, s_ai_line, s_wc, step_has_oidc = _scan_bitbucket_script_extras(
                        state,
                        item,
                        job_id,
                        step_has_oidc=step_has_oidc,
                    )
                    if s_ai:
                        step_saw_ai = True
                        if step_ai_line is None:
                            step_ai_line = s_ai_line
                    if s_wc:
                        step_saw_write_cred = True
                elif isinstance(item.value, dict) and "pipe" in item.value:
                    p_ai, p_ai_line, p_dep, p_wc, step_has_oidc = _scan_bitbucket_pipe(
                        state,
                        item.value,
                        item.value["pipe"],
                        job_id,
                        step_has_oidc=step_has_oidc,
                    )
                    if p_ai:
                        step_saw_ai = True
                        if step_ai_line is None:
                            step_ai_line = p_ai_line
                    if p_dep:
                        step_saw_deploy = True
                    if p_wc:
                        step_saw_write_cred = True

        # CICD7: Untrusted `pull-requests` pipeline invoking AI agents/CLIs/pipes with write/deploy credentials.
        if section == "pull-requests" and step_saw_ai:
            reasons: list[str] = []
            if step_saw_write_cred:
                reasons.append("static/write credentials")
            if step_has_oidc:
                reasons.append("OIDC identity")
            if step_has_deployment:
                reasons.append("deployment target")
            if step_saw_deploy:
                reasons.append("deploy commands/pipes")
            if reasons:
                target_line = step_ai_line if step_ai_line is not None else step_node.line
                state.add_finding(
                    rule_id="CICD7-UNTRUSTED-AI-ACTION-TRIGGER",
                    severity="high",
                    line=target_line,
                    job=job_id,
                    evidence=(
                        f"Untrusted pull-requests pipeline invokes AI agent/CLI/pipe "
                        f"with {', '.join(reasons)}"
                    ),
                    dedup_key=("CICD7-BB", job_id, target_line),
                )

    return state


# ---------------------------------------------------------------------------
# Public Entry Point
# ---------------------------------------------------------------------------


def scan_pipelines(
    files: list[dict[str, Any]],
    *,
    secret_names: list[str] | None = None,
    repo_url: str = "",
    ai_context: bool = False,
) -> dict[str, Any]:
    """Scan repository files for CI/CD AI usage, secrets, model downloads, deploy gates, and identity posture.

    Args:
        files: List of `{"path": "<repo-relative POSIX path>", "text": "<file text>"}` dicts.
            Non-pipeline files are ignored.
        secret_names: Optional list of secret NAMES fetched from platform metadata APIs
            (never secret values). AI-provider secret names are flagged under `CICD2`.
        repo_url: Optional repository URL (credentials stripped if present).
        ai_context: Set True when the repository has AI IaC resources or AI SDKs so generic
            deploy steps (`terraform`, `kubectl`, `helm`, `cdk`, `sam`, `gcloud run`, `azd`)
            promote to `CICD4` AI infra deploy findings.

    Returns:
        JSON-serializable dict:
        `{"pipelines": [...], "findings": [...], "parse_errors": [...]}`
    """
    _ = _sanitize_repo_url(repo_url)

    ordered_files: list[tuple[str, str]] = []
    by_path: dict[str, str] = {}
    for entry in files or []:
        if not isinstance(entry, dict):
            continue
        raw_path = entry.get("path")
        raw_text = entry.get("text")
        if not isinstance(raw_path, str) or not isinstance(raw_text, str):
            continue
        norm = _normalize_posix_path(raw_path)
        if not norm or norm in by_path:
            continue
        by_path[norm] = raw_text
        ordered_files.append((norm, raw_text))

    pipelines_out: list[dict[str, Any]] = []
    findings_out: list[dict[str, Any]] = []
    parse_errors: list[dict[str, str]] = []
    states: list[_PipelineState] = []
    processed: set[str] = set()

    def _parse_one(path: str, text: str) -> _YamlNode | None:
        root, err = _parse_yaml_doc(text)
        if err is not None:
            parse_errors.append({"path": path, "error": err})
            return None
        if root is None:
            return None
        if not isinstance(root.value, dict):
            parse_errors.append({"path": path, "error": "YAML root must be a mapping"})
            return None
        return root

    def _scan_one(
        path: str,
        text: str,
        provider: str,
        parsed_root: _YamlNode | None = None,
        *,
        shared_templates: dict[str, dict[str, _YamlNode]] | None = None,
    ) -> tuple[_YamlNode | None, _PipelineState | None]:
        if path in processed:
            return parsed_root, None
        processed.add(path)

        root = parsed_root if parsed_root is not None else _parse_one(path, text)
        if root is None:
            return None, None

        source_lines = text.splitlines()
        if provider == "github_actions":
            st = _scan_github_actions(path, root, source_lines)
        elif provider == "gitlab_ci":
            st = _scan_gitlab_ci(path, root, source_lines, shared_templates=shared_templates)
        elif provider == "bitbucket_pipelines":
            st = _scan_bitbucket_pipelines(path, root, source_lines)
        else:
            st = _scan_azure_pipelines(path, root, source_lines)

        st.finalize_deploys(ai_context=ai_context)
        states.append(st)
        return root, st

    for path, text in ordered_files:
        if path in processed:
            continue
        if _is_github_workflow_path(path):
            _root, root_st = _scan_one(path, text, "github_actions")
            if root_st is not None and root_st.local_reusable_paths:
                gha_queue: list[tuple[str, int]] = [(rp, 1) for rp in root_st.local_reusable_paths]
                seen_gha: set[str] = {path}
                while gha_queue:
                    rw_path, depth = gha_queue.pop(0)
                    if rw_path in seen_gha or depth > _MAX_GITLAB_INCLUDE_DEPTH:
                        continue
                    seen_gha.add(rw_path)
                    rw_text = by_path.get(rw_path)
                    if rw_text is None:
                        continue
                    _rw_root, rw_st = _scan_one(rw_path, rw_text, "github_actions")
                    if rw_st is not None and depth < _MAX_GITLAB_INCLUDE_DEPTH:
                        for next_rw in rw_st.local_reusable_paths:
                            if next_rw not in seen_gha:
                                gha_queue.append((next_rw, depth + 1))
        elif path.lower() in _GITLAB_ROOT_NAMES:
            root = _parse_one(path, text)
            if root is None:
                processed.add(path)
                continue
            # Collect all reachable local `include: local:` (shared templates) and `trigger: include: local:` (child pipelines).
            parsed_gl: dict[str, tuple[_YamlNode, str]] = {path: (root, text)}
            include_order: list[str] = [path]
            child_roots: list[str] = []
            gl_queue: list[tuple[str, int, bool]] = [
                (inc_p, 1, False) for inc_p in _extract_gitlab_local_includes(root.value)
            ]
            gl_queue.extend((trig_p, 1, True) for trig_p in _extract_gitlab_trigger_includes(root.value))
            seen_gl: set[str] = {path}
            while gl_queue:
                inc_path, depth, is_child = gl_queue.pop(0)
                if inc_path in seen_gl or depth > _MAX_GITLAB_INCLUDE_DEPTH:
                    continue
                seen_gl.add(inc_path)
                inc_text = by_path.get(inc_path)
                if inc_text is None:
                    continue
                inc_root = _parse_one(inc_path, inc_text)
                if inc_root is None:
                    processed.add(inc_path)
                    continue
                parsed_gl[inc_path] = (inc_root, inc_text)
                if is_child:
                    child_roots.append(inc_path)
                else:
                    include_order.append(inc_path)
                if depth < _MAX_GITLAB_INCLUDE_DEPTH:
                    for next_p in _extract_gitlab_local_includes(inc_root.value):
                        if next_p not in seen_gl:
                            gl_queue.append((next_p, depth + 1, is_child))
                    for next_trig in _extract_gitlab_trigger_includes(inc_root.value):
                        if next_trig not in seen_gl:
                            gl_queue.append((next_trig, depth + 1, True))

            # Build shared template table from root + top-level `include: local:` files.
            shared_templates: dict[str, dict[str, _YamlNode]] = {}
            for inc_p in include_order:
                inc_root, _ = parsed_gl[inc_p]
                for k, node in inc_root.value.items():
                    if k not in _GITLAB_RESERVED_TOP_KEYS and isinstance(node.value, dict):
                        shared_templates[k] = node.value

            for inc_p in include_order:
                inc_root, inc_text = parsed_gl[inc_p]
                _scan_one(inc_p, inc_text, "gitlab_ci", parsed_root=inc_root, shared_templates=shared_templates)
            for child_p in child_roots:
                child_root, child_text = parsed_gl[child_p]
                _scan_one(child_p, child_text, "gitlab_ci", parsed_root=child_root)
        elif _is_bitbucket_pipeline_path(path):
            _scan_one(path, text, "bitbucket_pipelines")
        elif _is_azure_root_path(path):
            _scan_one(path, text, "azure_pipelines")
        elif _is_azure_common_path(path):
            root, err = _parse_yaml_doc(text)
            if err is not None:
                parse_errors.append({"path": path, "error": err})
                processed.add(path)
                continue
            if root is not None and isinstance(root.value, dict) and _looks_like_azure_pipeline(root.value):
                _scan_one(path, text, "azure_pipelines", parsed_root=root)

    # Repo-level CICD5 check: IaC deploy without an enforcing policy gate anywhere in `files`.
    all_iac_deploys: list[tuple[_PipelineState, str, int | None, str | None]] = []
    any_enforcing_gate = False
    any_bypassed_gate = False
    for st in states:
        for dep_path, dep_line, dep_job in st.iac_deploy_refs:
            all_iac_deploys.append((st, dep_path, dep_line, dep_job))
        if st.has_enforcing_policy_gate:
            any_enforcing_gate = True
        if st.has_bypassed_policy_gate:
            any_bypassed_gate = True

    if all_iac_deploys and not any_enforcing_gate:
        first_state, dep_path, dep_line, dep_job = all_iac_deploys[0]
        first_state.rules.add("CICD5")
        evidence = (
            "IaC deploy step has only non-enforcing policy check (continue-on-error/allow_failure enabled)"
            if any_bypassed_gate
            else "IaC deploy step found with no enforcing policy gate across repository pipelines"
        )
        first_state.findings.append(
            {
                "rule_id": "CICD5-MISSING-IAC-OPA-GATE",
                "severity": "medium",
                "path": dep_path,
                "line": dep_line,
                "job": dep_job,
                "evidence": evidence,
            }
        )

    # Collect per-pipeline summaries and findings.
    reported_ai_secrets: set[str] = set()
    for st in states:
        pipelines_out.append(st.to_summary())
        findings_out.extend(st.findings)
        for sec in st.secret_names:
            if is_ai_secret_name(sec):
                reported_ai_secrets.add(sec.upper())

    # Platform-API-provided secret names (names only, never values).
    if secret_names:
        seen_platform: set[str] = set()
        for raw_name in secret_names:
            if not isinstance(raw_name, str):
                continue
            cleaned = raw_name.strip()
            upper = cleaned.upper()
            if not cleaned or upper in seen_platform or upper in reported_ai_secrets:
                continue
            if is_ai_secret_name(cleaned):
                seen_platform.add(upper)
                findings_out.append(
                    {
                        "rule_id": "CICD2-AI-SECRET-IN-PIPELINE",
                        "severity": "medium",
                        "path": "",
                        "line": None,
                        "job": None,
                        "evidence": f"Platform secret name matches AI provider pattern: {cleaned}",
                    }
                )

    return {
        "pipelines": pipelines_out,
        "findings": findings_out,
        "parse_errors": parse_errors,
        "deploy_targets": extract_deploy_targets(files),
    }


_TF_APPLY_RE = re.compile(r"\bterraform\s+(?:(?:-chdir=([^\s]+))\s+)?apply\b([^\n]*)", re.IGNORECASE)
_TF_VAR_FILE_RE = re.compile(r"-var-file[=\s]+[\"']?([A-Za-z0-9._/\-]+)[\"']?")
_GCLOUD_RUN_RE = re.compile(r"\bgcloud\s+(?:beta\s+|alpha\s+)?run\s+deploy\s+([A-Za-z0-9][A-Za-z0-9._\-]*)\b([^\n]*)", re.IGNORECASE)
_GCLOUD_PROJECT_RE = re.compile(r"--project[=\s]+[\"']?([a-z][a-z0-9\-]{4,62})[\"']?")
_GCLOUD_REGION_RE = re.compile(r"--region[=\s]+[\"']?([a-z0-9\-]+)[\"']?")
_AWS_LAMBDA_RE = re.compile(r"\baws\s+lambda\s+(?:update-function-code|create-function)\b([^\n]*)", re.IGNORECASE)
_AWS_FN_NAME_RE = re.compile(r"--function-name[=\s]+[\"']?([A-Za-z0-9._\-:]+)[\"']?")
_AWS_REGION_RE = re.compile(r"--region[=\s]+[\"']?([a-z]{2}-[a-z]+-\d+)[\"']?")
_AZ_DEPLOY_RE = re.compile(r"\baz\s+deployment\s+(?:group|sub)\s+create\b([^\n]*)", re.IGNORECASE)
_AZ_RG_RE = re.compile(r"(?:--resource-group|-g)[=\s]+[\"']?([A-Za-z0-9._\-()]+)[\"']?")
_AZ_NAME_RE = re.compile(r"(?:--name|-n)[=\s]+[\"']?([A-Za-z0-9._\-]+)[\"']?")
_HELM_UPGRADE_RE = re.compile(r"\bhelm\s+upgrade\s+(?:--install\s+)?([A-Za-z0-9][A-Za-z0-9._\-]*)\b([^\n]*)", re.IGNORECASE)
_HELM_NS_RE = re.compile(r"(?:--namespace|-n)[=\s]+[\"']?([A-Za-z0-9._\-]+)[\"']?")
_OIDC_AWS_ROLE_RE = re.compile(r"arn:aws[a-z\-]*:iam::(\d{12}):role/([A-Za-z0-9+=,.@_\-/]+)")
_GCP_WIF_PROJECT_RE = re.compile(r"projects/(\d{6,20})/locations/global/workloadIdentityPools/")


def extract_deploy_targets(files: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Extract non-secret CI/CD deployment targets from workflow/pipeline files."""
    targets: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str, str]] = set()

    def _add(
        *,
        kind: str,
        cloud: str,
        target_name: str,
        scope_hint: str,
        region: str,
        pipeline_file: str,
        line: int,
        var_file: str = "",
        working_dir: str = "",
    ) -> None:
        key = (kind, cloud, target_name, scope_hint, pipeline_file)
        if key in seen:
            return
        seen.add(key)
        entry: dict[str, Any] = {
            "kind": kind,
            "cloud": cloud,
            "target_name": target_name,
            "scope_hint": scope_hint,
            "region": region,
            "pipeline_file": pipeline_file,
            "line": line,
        }
        if var_file:
            entry["var_file"] = var_file
        if working_dir:
            entry["working_dir"] = working_dir
        targets.append(entry)

    for entry in files:
        if not isinstance(entry, dict):
            continue
        rel_path = str(entry.get("path") or "").strip().replace("\\", "/")
        text = entry.get("text")
        if not rel_path or not isinstance(text, str) or not rel_path.lower().endswith((".yml", ".yaml")):
            continue
        if not any(
            marker in rel_path.lower()
            for marker in (".github/", ".gitlab-ci", "azure-pipelines", "bitbucket-pipelines", "cloudbuild", "buildspec", "pipelines/", "/ci/")
        ):
            continue

        for lineno, line in enumerate(text.splitlines(), start=1):
            m = _TF_APPLY_RE.search(line)
            if m:
                wd = (m.group(1) or "").strip("\"'")
                vf_m = _TF_VAR_FILE_RE.search(m.group(2) or "")
                vf = vf_m.group(1) if vf_m else ""
                _add(kind="terraform_apply", cloud="multi", target_name="", scope_hint="", region="", pipeline_file=rel_path, line=lineno, var_file=vf, working_dir=wd)
            m = _GCLOUD_RUN_RE.search(line)
            if m:
                tail = m.group(2) or ""
                proj_m = _GCLOUD_PROJECT_RE.search(tail)
                reg_m = _GCLOUD_REGION_RE.search(tail)
                _add(kind="gcloud_run_deploy", cloud="gcp", target_name=m.group(1), scope_hint=proj_m.group(1) if proj_m else "", region=reg_m.group(1) if reg_m else "", pipeline_file=rel_path, line=lineno)
            m = _AWS_LAMBDA_RE.search(line)
            if m:
                tail = m.group(1) or ""
                fn_m = _AWS_FN_NAME_RE.search(tail)
                if fn_m:
                    reg_m = _AWS_REGION_RE.search(tail)
                    _add(kind="aws_lambda_deploy", cloud="aws", target_name=fn_m.group(1), scope_hint="", region=reg_m.group(1) if reg_m else "", pipeline_file=rel_path, line=lineno)
            m = _AZ_DEPLOY_RE.search(line)
            if m:
                tail = m.group(1) or ""
                rg_m = _AZ_RG_RE.search(tail)
                nm_m = _AZ_NAME_RE.search(tail)
                _add(kind="az_deployment", cloud="azure", target_name=nm_m.group(1) if nm_m else "", scope_hint=rg_m.group(1) if rg_m else "", region="", pipeline_file=rel_path, line=lineno)
            m = _HELM_UPGRADE_RE.search(line)
            if m:
                tail = m.group(2) or ""
                ns_m = _HELM_NS_RE.search(tail)
                _add(kind="helm_upgrade", cloud="kubernetes", target_name=m.group(1), scope_hint=ns_m.group(1) if ns_m else "", region="", pipeline_file=rel_path, line=lineno)
            for rm in _OIDC_AWS_ROLE_RE.finditer(line):
                _add(kind="oidc_role", cloud="aws", target_name=rm.group(2), scope_hint=rm.group(1), region="", pipeline_file=rel_path, line=lineno)
            for gm in _GCP_WIF_PROJECT_RE.finditer(line):
                _add(kind="oidc_role", cloud="gcp", target_name="", scope_hint=gm.group(1), region="", pipeline_file=rel_path, line=lineno)

    return targets
