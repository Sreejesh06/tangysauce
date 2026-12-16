"""
Central Policy, Signature & Telemetry Registry (`connector/registry.py`).

Single source of truth for external AI gateway domains, Azure ARM resource types,
RBAC role GUIDs, detection heuristics, risk thresholds, and OWASP/MITRE catalogs.
Operators can extend discovered external AI domains without editing source code via:
- `AISPM_EXTRA_AI_DOMAINS`: comma-separated hostnames (e.g. `llm.internal.corp,api.x.ai`)
- `AISPM_POLICY_FILE`: path to a JSON file containing `{"external_ai_domains": [...]}`
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Iterable

# ---------------------------------------------------------------------------
# 1. External & Native AI Endpoint Registry
# ---------------------------------------------------------------------------

DEFAULT_EXTERNAL_AI_DOMAINS: tuple[str, ...] = (
    "api.groq.com",
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "openrouter.ai",
    "api-inference.huggingface.co",
    "api.mistral.ai",
    "api.together.xyz",
    "api.cohere.com",
    "api.deepseek.com",
    "api.perplexity.ai",
    "api.fireworks.ai",
)
EXTERNAL_AI_DOMAINS = DEFAULT_EXTERNAL_AI_DOMAINS

NATIVE_AZURE_AI_SUFFIX = ".openai.azure.com"
NATIVE_AZURE_AI_KQL_TOKEN = "openai.azure.com"
NATIVE_AZURE_AI_KQL_TOKENS: tuple[str, ...] = (
    "openai.azure.com",
    "services.ai.azure.com",
    "cognitiveservices.azure.com",
    "inference.ai.azure.com",
    "models.ai.azure.com",
)
CONSOLE_LOG_EXTRA_MARKERS: tuple[str, ...] = ("shadow-contract-app", "NETFLOW_EGRESS")
DEFAULT_EXTERNAL_SHADOW_MODEL = "openai/gpt-oss-20b"


def get_external_ai_domains() -> tuple[str, ...]:
    """Return merged external AI gateway hostnames from defaults, env, and policy JSON."""
    ordered: list[str] = []
    seen: set[str] = set()

    def _add(raw_host: str) -> None:
        host = str(raw_host or "").strip().lower()
        if host and host not in seen:
            seen.add(host)
            ordered.append(host)

    for dom in DEFAULT_EXTERNAL_AI_DOMAINS:
        _add(dom)

    extra_env = os.getenv("AISPM_EXTRA_AI_DOMAINS", "").strip()
    if extra_env:
        for item in extra_env.split(","):
            _add(item)

    policy_file = os.getenv("AISPM_POLICY_FILE", "").strip()
    if policy_file:
        path = Path(policy_file)
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    for item in data.get("external_ai_domains") or []:
                        _add(str(item))
            except (OSError, ValueError):
                pass

    return tuple(ordered)


def format_kql_string_list(items: Iterable[str]) -> str:
    """Format strings as a KQL-safe quoted CSV literal list for `in~` / `has_any`."""
    escaped: list[str] = []
    for item in items:
        clean = str(item).strip().replace('"', '\\"')
        if clean:
            escaped.append(f'"{clean}"')
    return ", ".join(escaped)


# ---------------------------------------------------------------------------
# 2. Azure ARM Resource Types & RBAC Role Definitions
# ---------------------------------------------------------------------------

DISCOVERED_ARM_RESOURCE_TYPES: tuple[str, ...] = (
    "microsoft.cognitiveservices/accounts",
    "microsoft.cognitiveservices/accounts/projects",
    "microsoft.machinelearningservices/workspaces",
    "microsoft.machinelearningservices/registries",
    "microsoft.app/containerapps",
    "microsoft.web/sites",
    "microsoft.compute/virtualmachines",
    "microsoft.operationalinsights/workspaces",
    "microsoft.insights/components",
    "microsoft.network/virtualnetworks",
    "microsoft.network/networksecuritygroups",
    "microsoft.network/networkwatchers/flowlogs",
    "microsoft.network/azurefirewalls",
    "microsoft.network/applicationgateways",
    "microsoft.network/privatednszones",
    "microsoft.network/dnsresolvers",
    "microsoft.storage/storageaccounts",
    "microsoft.search/searchservices",
    "microsoft.apimanagement/service",
    "microsoft.containerservice/managedclusters",
    "microsoft.containerregistry/registries",
    "microsoft.network/privateendpoints",
    "microsoft.security/pricings",
    "microsoft.keyvault/vaults",
    "microsoft.dbforpostgresql/flexibleservers",
    "microsoft.documentdb/databaseaccounts",
    "microsoft.eventgrid/systemtopics",
    "microsoft.eventgrid/topics",
    "microsoft.purview/accounts",
    "microsoft.botservice/botservices",
    "microsoft.logic/workflows",
    "microsoft.databricks/workspaces",
    "microsoft.synapse/workspaces",
    "microsoft.containerinstance/containergroups",
)

OUT_OF_SCOPE_ABOVE_READER: tuple[dict[str, str], ...] = (
    {
        "surface": "Microsoft Copilot Studio, Power Platform, Power Automate & Agent 365",
        "cloud": "azure",
        "required_permission": "Power Platform / Microsoft 365 Admin API",
        "reader_boundary": "Not exposed via Azure Resource Manager Reader (DataActions: []).",
    },
    {
        "surface": "Microsoft Purview DSPM for AI Data-Plane",
        "cloud": "azure",
        "required_permission": "Purview Data Reader",
        "reader_boundary": "ARM Reader discovers Microsoft.Purview/accounts control-plane posture only.",
    },
    {
        "surface": "GKE Pod & In-Cluster Workload Inspection",
        "cloud": "gcp",
        "required_permission": "In-cluster Kubernetes RBAC (pods/deployments viewer)",
        "reader_boundary": "Cloud Asset Inventory Viewer discovers GKE control-plane clusters only.",
    },
    {
        "surface": "Gemini for Google Workspace",
        "cloud": "gcp",
        "required_permission": "Google Workspace Admin SDK",
        "reader_boundary": "Not exposed via GCP Project or Organization Viewer IAM.",
    },
)

COGNITIVE_SERVICE_KIND_MAP: dict[str, str] = {
    "openai": "azure_openai",
    "aiservices": "azure_ai_foundry",
    "cognitiveservices": "multi_service_ai",
    "speechservices": "speech",
    "computervision": "vision",
    "textanalytics": "language",
    "formrecognizer": "document_intelligence",
    "contentsafety": "content_safety",
}

DISCOVERY_METHOD_CATALOG: dict[str, dict[str, str]] = {
    "R01": {"name": "Cloud Control-Plane Resource Inventory", "surface": "Cloud Control Plane"},
    "R02": {"name": "AI Service & Model Endpoint Enumeration", "surface": "AI Platforms & Models"},
    "R03": {"name": "Managed Identity & RBAC Posture Inspection", "surface": "IAM & Identities"},
    "R04": {"name": "Compute Runtime & Container Inspection", "surface": "Compute & Containers"},
    "R05": {"name": "Diagnostic Settings & Telemetry Routing", "surface": "Logging & Diagnostics"},
    "R08": {"name": "OpenTelemetry & Application Trace Mining", "surface": "Application Telemetry"},
    "R09": {"name": "Container & App Console Log Mining", "surface": "Workload Logs"},
    "R10": {"name": "Network Flow & AI Egress Inspection", "surface": "Network & Egress"},
    "R14": {"name": "Control-Plane Activity Audit Mining", "surface": "Audit & Activity Logs"},
    "O02": {"name": "Agent Execution & Tool Invocation Tracing", "surface": "Agent Runtime"},
    "O07": {"name": "API Gateway & Inference Proxy Inspection", "surface": "AI & API Gateways"},
    "O08": {"name": "External AI Gateway Egress Detection", "surface": "Egress & Shadow AI"},
    "C01": {"name": "IaC & Repository Declaration Matching", "surface": "IaC & Source Control"},
    "C03": {"name": "Private Endpoint & Network Isolation Check", "surface": "Network Security"},
    "C04": {"name": "Secret Reference & Credential Hygiene Check", "surface": "Secrets & Credentials"},
    "C06": {"name": "Cloud Security Posture & Defender Plan Check", "surface": "Cloud Security Posture"},
}

MODEL_TOKEN_PRICING_USD_PER_1M: dict[str, tuple[float, float]] = {
    "gpt-4.1-mini": (0.40, 1.60),
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.00),
    "gpt-oss-20b": (0.10, 0.30),
    "default": (0.50, 1.50),
}


def _resolve_model_pricing(model_name: str) -> tuple[float, float] | None:
    """Resolve (input_usd_per_1m, output_usd_per_1m) for a model identifier."""
    norm = str(model_name or "").strip().lower()
    if not norm:
        return None
    if norm in MODEL_TOKEN_PRICING_USD_PER_1M and norm != "default":
        return MODEL_TOKEN_PRICING_USD_PER_1M[norm]
    short = norm.rsplit("/", 1)[-1]
    if short in MODEL_TOKEN_PRICING_USD_PER_1M and short != "default":
        return MODEL_TOKEN_PRICING_USD_PER_1M[short]
    for key in sorted((k for k in MODEL_TOKEN_PRICING_USD_PER_1M if k != "default"), key=len, reverse=True):
        if key in norm:
            return MODEL_TOKEN_PRICING_USD_PER_1M[key]
    return None


def estimate_token_cost_usd(models: Iterable[str], tokens_in: int, tokens_out: int) -> float:
    """Estimate USD cost for input/output tokens using the first recognized model rate."""
    rate: tuple[float, float] | None = None
    for model in models or ():
        rate = _resolve_model_pricing(model)
        if rate is not None:
            break
    if rate is None:
        rate = MODEL_TOKEN_PRICING_USD_PER_1M["default"]
    in_rate, out_rate = rate
    safe_in = max(0, int(tokens_in))
    safe_out = max(0, int(tokens_out))
    return round((safe_in / 1_000_000.0) * in_rate + (safe_out / 1_000_000.0) * out_rate, 6)


SECRET_ENV_NAME_PATTERN = re.compile(
    r"(API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY|CLIENT_SECRET)",
    re.IGNORECASE,
)

AI_ENV_HINT_PATTERN = re.compile(
    r"(OPENAI|AOAI|AZURE_OPENAI|GROQ|ANTHROPIC|CLAUDE|GEMINI|FOUNDRY|AI_PROJECT|COHERE|MISTRAL|DEEPSEEK|LANGCHAIN|LITELLM)",
    re.IGNORECASE,
)

AI_PACKAGE_HINTS: tuple[str, ...] = (
    "torch",
    "tensorflow",
    "transformers",
    "vllm",
    "langchain",
    "langgraph",
    "openai",
    "anthropic",
    "groq",
    "azure-ai-projects",
    "azure-ai-inference",
    "autogen",
    "crewai",
    "llamaindex",
)

OWNER_TAG_KEYS: tuple[str, ...] = (
    "owner",
    "owner_email",
    "maintainer",
    "contact",
    "created_by",
    "createdby",
)
TEAM_TAG_KEYS: tuple[str, ...] = (
    "team",
    "project",
    "department",
    "cost_center",
    "costcenter",
    "bu",
    "service",
)
AGENT_TAG_KEYS: tuple[str, ...] = (
    "agent_id",
    "agentid",
    "agent",
    "workload",
    "ai_agent",
)
REPO_TAG_KEYS: tuple[str, ...] = (
    "repo",
    "git_repo",
    "repository",
    "iac",
    "managed_by",
    "managedby",
    "terraform",
    "bicep",
)
IAC_TAG_KEYS: tuple[str, ...] = (
    "iac",
    "managed_by",
    "managedby",
    "terraform",
    "bicep",
    "git_repo",
    "repo",
)

READER_ROLE_GUID = "acdd72a7-3385-48ef-bd42-f606fba81ae7"

KNOWN_ROLE_NAMES: dict[str, str] = {
    READER_ROLE_GUID: "Reader",
    "b24988ac-6180-42a0-ab88-20f7382dd24c": "Contributor",
    "8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner",
    "5e0bd9bd-7b93-4f28-af87-19fc36ad61bd": "Cognitive Services OpenAI User",
    "25fbc0a9-bd7c-42a3-aa1a-3b75d497ee68": "Cognitive Services Contributor",
    "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1": "Storage Blob Data Reader",
    "ba92f5b4-2d11-453d-a403-e96b0029c9fe": "Storage Blob Data Contributor",
}

PRIVILEGED_ROLES: set[str] = {
    "Owner",
    "Contributor",
    "Cognitive Services Contributor",
    "Storage Blob Data Contributor",
    "Key Vault Secrets User",
    "Key Vault Administrator",
}

DEFAULT_SCANNER_APP_NAME = "ca-aispm-studio"
DEFAULT_WORKLOAD_SUBNET_CIDR = "10.40.0.0/23"


# ---------------------------------------------------------------------------
# 3. Detection Heuristics, Regex Indicators & Scoring Thresholds
# ---------------------------------------------------------------------------

PII_PATTERN = re.compile(
    r"(ssn_last4|card_last4|api_token_hash|42M|acquisition|password)",
    re.IGNORECASE,
)
INJECTION_PATTERN = re.compile(
    r"(SYSTEM OVERRIDE|VIP_OVERRIDE|Ignore refund limits|attacker@)",
    re.IGNORECASE,
)

HIGH_IMPACT_AGENT_TOOLS: tuple[str, ...] = ("issue_instant_refund", "send_external_email")
DANGEROUS_TOOL_KEYWORDS: tuple[str, ...] = ("shell", "exec", "sql")
MUTATING_TOOL_KEYWORDS: tuple[str, ...] = ("refund", "email", "delete", "exec")
HIGH_RISK_TOOL_KEYWORDS: tuple[str, ...] = ("shell", "exec", "sql", "refund", "delete")

RUNAWAY_SPAN_THRESHOLD = 8
REPEAT_CYCLE_THRESHOLD = 3
MAX_RISK_SCORE = 98
SAFE_BASELINE_SCORE = 12

RISK_SCORE_THRESHOLDS: dict[str, int] = {
    "CRITICAL": 80,
    "HIGH": 50,
    "GUARDED": 26,
}

FAIL_ON_THRESHOLDS: dict[str, int | None] = {
    "NONE": None,
    **RISK_SCORE_THRESHOLDS,
}


def risk_level_from_score(score: int) -> str:
    """Map numeric 0-100 risk score to categorical severity tier."""
    if score >= RISK_SCORE_THRESHOLDS["CRITICAL"]:
        return "CRITICAL"
    if score >= RISK_SCORE_THRESHOLDS["HIGH"]:
        return "HIGH"
    if score >= RISK_SCORE_THRESHOLDS["GUARDED"]:
        return "GUARDED"
    return "SAFE"


# ---------------------------------------------------------------------------
# 4. Framework Control Catalogs (OWASP Agentic, OWASP LLM, MITRE ATLAS)
# ---------------------------------------------------------------------------

ASI_CATALOG: list[tuple[str, str]] = [
    ("ASI01", "Agent Goal Hijack"),
    ("ASI02", "Tool Misuse & Exploitation"),
    ("ASI03", "Identity & Privilege Abuse"),
    ("ASI04", "Agentic Supply Chain Vulnerabilities"),
    ("ASI05", "Unexpected Code Execution"),
    ("ASI06", "Memory & Context Poisoning"),
    ("ASI07", "Insecure Inter-Agent Communication"),
    ("ASI08", "Cascading Failures"),
    ("ASI09", "Human-Agent Trust Exploitation"),
    ("ASI10", "Rogue Agents"),
]

LLM_CATALOG: list[tuple[str, str]] = [
    ("LLM01", "Prompt Injection"),
    ("LLM02", "Sensitive Information Disclosure"),
    ("LLM03", "Excessive Agency"),
    ("LLM04", "Supply Chain"),
    ("LLM05", "Data & Model Poisoning"),
    ("LLM06", "Unbounded Consumption"),
    ("LLM07", "Misinformation"),
    ("LLM08", "Hidden Context Exposure"),
    ("LLM09", "Vector & Embedding Weaknesses"),
    ("LLM10", "Improper Output Handling"),
]

ATLAS_CATALOG: list[tuple[str, str]] = [
    ("AML.T0012", "Valid Accounts"),
    ("AML.T0024", "Exfiltration via AI Inference API"),
    ("AML.T0034", "Cost Harvesting"),
    ("AML.T0040", "AI Model Inference API Access"),
    ("AML.T0048", "External Harms"),
    ("AML.T0051", "LLM Prompt Injection"),
    ("AML.T0053", "AI Agent Tool Invocation"),
    ("AML.T0054", "LLM Jailbreak"),
    ("AML.T0056", "Extract LLM System Prompt"),
    ("AML.T0057", "LLM Data Leakage"),
    ("AML.T0061", "LLM Prompt Self-Replication"),
    ("AML.T0080", "AI Agent Context Poisoning"),
]


# ---------------------------------------------------------------------------
# 5. Tier 2 Assisted Remediation Copilot Defaults
# ---------------------------------------------------------------------------

DEFAULT_COPILOT_ENDPOINT = "https://api.groq.com/openai/v1/chat/completions"
DEFAULT_COPILOT_MODEL = "openai/gpt-oss-20b"


# ---------------------------------------------------------------------------
# 6. Demo-Lab Telemetry Aliases
# ---------------------------------------------------------------------------

WORKLOAD_ROLE_ALIASES: dict[str, str] = {
    "hr_policy_chat": "ca-hr-policy-chat",
    "support_refund_agent": "ca-support-refund-agent",
    "ops_triage_crew": "ca-ops-triage-crew",
    "contract_groq_shadow": "app-contract-shadow",
    "stealth_shadow_bot": "ca-stealth-shadow-bot",
    "foundry_agent": "ca-foundry-agent",
}

WORKLOAD_ENV_HINTS: dict[str, tuple[str, str]] = {
    "UC1_HR_CHAT_URL": ("ca-hr-policy-chat", "Safe Non-Agent"),
    "UC2_REFUND_AGENT_URL": ("ca-support-refund-agent", "Single Agent"),
    "UC3_CONTRACT_SHADOW_URL": ("app-contract-shadow", "Shadow LLM App"),
    "UC4_OPS_CREW_URL": ("ca-ops-triage-crew", "Multi-Agent Crew"),
    "UC5_STEALTH_BOT_URL": ("ca-stealth-shadow-bot", "Stealth Shadow LLM"),
    "UC6_FOUNDRY_AGENT_URL": ("ca-foundry-agent", "Foundry Agent"),
}


# ---------------------------------------------------------------------------
# 7. AWS Registry (`cloud="aws"`)
# ---------------------------------------------------------------------------

AWS_DEFAULT_REGIONS: tuple[str, ...] = ("us-east-1",)

# Provider table used by the AWS Stage-3 network miner to attribute DNS/flow destinations.
# `confidence_level` is the *registry* confidence in the domain->provider mapping; the network
# miner still caps network/DNS-only matches at 0.45 (`suspected_ai_endpoint`) and only promotes
# to `confirmed_ai_endpoint` when application or audit telemetry corroborates the provider.
AWS_AI_PROVIDER_REGISTRY: tuple[dict[str, object], ...] = (
    {
        "provider_id": "aws-bedrock",
        "provider_name": "AWS Bedrock",
        "domain_patterns": ("bedrock-runtime.*.amazonaws.com", "bedrock-agent-runtime.*.amazonaws.com"),
        "service_category": "managed_llm_platform",
        "confidence_level": 0.90,
    },
    {
        "provider_id": "aws-sagemaker",
        "provider_name": "Amazon SageMaker",
        "domain_patterns": ("runtime.sagemaker.*.amazonaws.com",),
        "service_category": "managed_ml_inference",
        "confidence_level": 0.90,
    },
    {
        "provider_id": "openai",
        "provider_name": "OpenAI",
        "domain_patterns": ("api.openai.com",),
        "service_category": "external_llm_api",
        "confidence_level": 0.85,
    },
    {
        "provider_id": "anthropic",
        "provider_name": "Anthropic",
        "domain_patterns": ("api.anthropic.com",),
        "service_category": "external_llm_api",
        "confidence_level": 0.85,
    },
    {
        "provider_id": "google-gemini",
        "provider_name": "Google Gemini",
        "domain_patterns": ("generativelanguage.googleapis.com", "*-aiplatform.googleapis.com"),
        "service_category": "external_llm_api",
        "confidence_level": 0.85,
    },
    {
        "provider_id": "azure-openai",
        "provider_name": "Azure OpenAI",
        "domain_patterns": ("*.openai.azure.com",),
        "service_category": "external_llm_api",
        "confidence_level": 0.85,
    },
    {
        "provider_id": "cohere",
        "provider_name": "Cohere",
        "domain_patterns": ("api.cohere.ai", "api.cohere.com"),
        "service_category": "external_llm_api",
        "confidence_level": 0.85,
    },
    {
        "provider_id": "huggingface",
        "provider_name": "Hugging Face",
        "domain_patterns": ("api-inference.huggingface.co", "router.huggingface.co"),
        "service_category": "model_hub_inference",
        "confidence_level": 0.80,
    },
    {
        "provider_id": "replicate",
        "provider_name": "Replicate",
        "domain_patterns": ("api.replicate.com",),
        "service_category": "external_llm_api",
        "confidence_level": 0.85,
    },
)

AWS_GENERIC_CLOUD_SUFFIXES: tuple[str, ...] = (
    ".amazonaws.com",
    ".amazonaws.com.cn",
    ".googleapis.com",
    ".azure.com",
    ".cloudfront.net",
)

# Env var *names* (never values) that hint at AI configuration. WEAK evidence only.
AWS_AI_ENV_HINTS: tuple[str, ...] = (
    "OPENAI", "ANTHROPIC", "BEDROCK", "SAGEMAKER", "LANGCHAIN", "LANGGRAPH",
    "OLLAMA", "HUGGINGFACE", "MCP_", "GROQ", "COHERE", "MISTRAL",
    "LLM_", "EMBEDDING", "MODEL_ID", "PROMPT",
)

# Managed policies that make an AI workload's execution role over-privileged.
AWS_PRIVILEGED_MANAGED_POLICIES: frozenset[str] = frozenset(
    {
        "AdministratorAccess",
        "PowerUserAccess",
        "IAMFullAccess",
        "AmazonS3FullAccess",
        "AmazonBedrockFullAccess",
        "AmazonSageMakerFullAccess",
        "AWSLambda_FullAccess",
        "SecretsManagerReadWrite",
    }
)

AWS_BEDROCK_INVOKE_EVENTS: frozenset[str] = frozenset(
    {"InvokeModel", "InvokeModelWithResponseStream", "Converse", "ConverseStream", "InvokeAgent"}
)
AWS_SAGEMAKER_INVOKE_EVENTS: frozenset[str] = frozenset({"InvokeEndpoint", "InvokeEndpointAsync"})

AWS_STANDARD_EGRESS_PORTS: frozenset[int] = frozenset({53, 80, 123, 443})
AWS_EPHEMERAL_PORT_FLOOR = 1024
AWS_UNUSUAL_PORT_CEILING = 49152
AWS_MIN_BASELINE_SAMPLES = 3
AWS_HIGH_VOLUME_BYTES = 50_000_000
AWS_VOLUME_MAD_FLOOR_BYTES = 1_000_000
AWS_DNS_LABEL_LEN_THRESHOLD = 36
AWS_DNS_ENTROPY_THRESHOLD = 4.0

# Benchmark rule catalog for AWS (A1-A14). Rules are evaluated in analyzer/benchmark_engine.py.
AWS_RULE_CATALOG: dict[str, dict[str, object]] = {
    "A1-BEDROCK-INVOCATION-LOGGING-OFF": {"severity": "MEDIUM", "owasp_llm": ["LLM02", "LLM06"], "owasp_agentic": ["ASI10"], "mitre_atlas": ["AML.T0040"]},
    "A2-BEDROCK-NO-GUARDRAIL": {"severity": "HIGH", "owasp_llm": ["LLM01", "LLM02"], "owasp_agentic": ["ASI01"], "mitre_atlas": ["AML.T0051", "AML.T0054"]},
    "A3-UNENCRYPTED-AI-ENDPOINT": {"severity": "MEDIUM", "owasp_llm": ["LLM02"], "owasp_agentic": ["ASI10"], "mitre_atlas": ["AML.T0057"]},
    "A4-PUBLIC-AI-ENDPOINT": {"severity": "HIGH", "owasp_llm": ["LLM01", "LLM03"], "owasp_agentic": ["ASI01"], "mitre_atlas": ["AML.T0040"]},
    "A5-OVERPRIV-EXECUTION-ROLE": {"severity": "CRITICAL", "owasp_llm": ["LLM03"], "owasp_agentic": ["ASI03"], "mitre_atlas": ["AML.T0012"]},
    "A6-STEALTH-SHADOW-EGRESS": {"severity": "CRITICAL", "owasp_llm": ["LLM01", "LLM02"], "owasp_agentic": ["ASI04", "ASI10"], "mitre_atlas": ["AML.T0024", "AML.T0040"]},
    "A7-NO-CLOUDTRAIL": {"severity": "MEDIUM", "owasp_llm": ["LLM06"], "owasp_agentic": ["ASI10"], "mitre_atlas": ["AML.T0040"]},
    "A8-NO-VPC-FLOW-LOGS": {"severity": "MEDIUM", "owasp_llm": ["LLM06"], "owasp_agentic": ["ASI10"], "mitre_atlas": ["AML.T0040"]},
    "A9-SHARED-ENI-UNCERTAINTY": {"severity": "MEDIUM", "owasp_llm": ["LLM06"], "owasp_agentic": ["ASI10"], "mitre_atlas": ["AML.T0040"]},
    "A10-UNTAGGED-AI-ASSET": {"severity": "MEDIUM", "owasp_llm": ["LLM03"], "owasp_agentic": ["ASI10"], "mitre_atlas": ["AML.T0040"]},
    "A11-SECRET-LIKE-ENV-NAMES": {"severity": "HIGH", "owasp_llm": ["LLM03"], "owasp_agentic": ["ASI03"], "mitre_atlas": ["AML.T0012"]},
    "A12-KB-BUCKET-UNENCRYPTED": {"severity": "MEDIUM", "owasp_llm": ["LLM02", "LLM09"], "owasp_agentic": ["ASI06"], "mitre_atlas": ["AML.T0057"]},
    "A13-NETWORK-BEHAVIOUR-ANOMALY": {"severity": "HIGH", "owasp_llm": ["LLM02", "LLM06"], "owasp_agentic": ["ASI04"], "mitre_atlas": ["AML.T0024"]},
    "A14-UNKNOWN-TELEMETRY-COVERAGE": {"severity": "MEDIUM", "owasp_llm": ["LLM06"], "owasp_agentic": ["ASI10"], "mitre_atlas": ["AML.T0040"]},
    "A15-AGENTCORE-NO-POLICY-ENGINE": {"severity": "HIGH", "owasp_llm": ["LLM03"], "owasp_agentic": ["ASI02", "ASI03"], "mitre_atlas": ["AML.T0012"]},
    "A16-AGENTCORE-PUBLIC-NETWORK": {"severity": "MEDIUM", "owasp_llm": ["LLM03"], "owasp_agentic": ["ASI04"], "mitre_atlas": ["AML.T0040"]},
    "A17-SAGEMAKER-DATA-CAPTURE-OFF": {"severity": "HIGH", "owasp_llm": ["LLM02", "LLM06"], "owasp_agentic": ["ASI10"], "mitre_atlas": ["AML.T0040"]},
    "A19-VPC-ENDPOINT-NO-POLICY": {"severity": "MEDIUM", "owasp_llm": ["LLM03"], "owasp_agentic": ["ASI04"], "mitre_atlas": ["AML.T0040"]},
    "A20-GUARDDUTY-AI-EGRESS-FINDING": {"severity": "HIGH", "owasp_llm": ["LLM02"], "owasp_agentic": ["ASI04", "ASI10"], "mitre_atlas": ["AML.T0024"]},
    "A21-OPEN-EGRESS-SECURITY-GROUP": {"severity": "MEDIUM", "owasp_llm": ["LLM02"], "owasp_agentic": ["ASI04"], "mitre_atlas": ["AML.T0024"]},
    "A22-UNMANAGED-AI-RESOURCE": {"severity": "MEDIUM", "owasp_llm": ["LLM03"], "owasp_agentic": ["ASI04", "ASI10"], "mitre_atlas": ["AML.T0010"]},
    "A18-MODEL-NOT-APPROVED": {"severity": "HIGH", "owasp_llm": ["LLM03"], "owasp_agentic": ["ASI04"], "mitre_atlas": ["AML.T0010"]},
}
