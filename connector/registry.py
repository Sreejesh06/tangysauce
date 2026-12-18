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
from typing import Any, Iterable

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
    "microsoft.machinelearningservices/workspaces/onlineendpoints",
    "microsoft.app/containerapps",
    "microsoft.web/sites",
    "microsoft.compute/virtualmachines",
    "microsoft.operationalinsights/workspaces",
    "microsoft.insights/components",
    "microsoft.network/virtualnetworks",
    "microsoft.network/networksecuritygroups",
    "microsoft.network/networkwatchers/flowlogs",
    "microsoft.storage/storageaccounts",
    "microsoft.search/searchservices",
    "microsoft.apimanagement/service",
    "microsoft.containerservice/managedclusters",
    "microsoft.containerregistry/registries",
    "microsoft.network/privateendpoints",
    "microsoft.machinelearningservices/registries",
    "microsoft.network/azurefirewalls",
    "microsoft.network/applicationgateways",
    "microsoft.network/privatednszones",
    "microsoft.network/dnsresolvers",
    "microsoft.network/dnsresolverpolicies",
    "microsoft.network/dnsresolverpolicies/virtualnetworklinks",
    "microsoft.network/dnsresolverpolicies/dnssecurityrules",
    "microsoft.network/dnsresolverdomainlists",
    "microsoft.network/networkinterfaces",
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


DISCOVERED_SECURITY_RESOURCE_TYPES: tuple[str, ...] = (
    "microsoft.security/pricings",
)

OUT_OF_SCOPE_ABOVE_READER: tuple[dict[str, str], ...] = (
    {
        "surface": "Microsoft Copilot Studio, Power Platform & Agent 365 (Opt-In; Power Automate unsupported)",
        "cloud": "azure",
        "status": "opt_in",
        "opt_in_env_var": "CONNECTOR_ENABLE_POWER_PLATFORM",
        "required_permission": (
            "Power Platform reader (/tenants/{tenantId}), per-environment Dataverse read-only application user "
            "(read on bot, botcomponent, connectionreference, workflow), and Microsoft Graph application permissions "
            "CopilotPackages.Read.All, AgentIdentity.Read.All, AgentIdentityBlueprint.Read.All "
            "(optional unstable beta: AgentInstance.Read.All)"
        ),
        "reader_boundary": (
            "Above ARM Reader (DataActions: []); disabled by default and enabled via "
            "CONNECTOR_ENABLE_POWER_PLATFORM=1. Power Automate admin flows remain unsupported "
            "(requires admin-equivalent management app registration with no read-only option)."
        ),
    },
    {
        "surface": "Microsoft Purview DSPM for AI & AI Interaction Audit",
        "cloud": "azure",
        "required_permission": (
            "Opt-in (CONNECTOR_ENABLE_PURVIEW_AI=1): Microsoft Graph AuditLogsQuery.Read.All, "
            "InformationProtectionPolicy.Read.All, SecurityAlert.Read.All; Purview Data Reader "
            "(for optional Data Map datasources)"
        ),
        "reader_boundary": (
            "ARM Reader discovers Microsoft.Purview/accounts control-plane posture only. "
            "AI interaction audit records, sensitivity labels, Purview DLP/Insider Risk alerts, "
            "and Data Map datasources require opt-in Graph/Purview read permissions. "
            "No public API exists for the DSPM for AI dashboard, DSPM recommendations/policies, "
            "Purview DLP policy inventory, or Insider Risk Management policies."
        ),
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
    "R02": {"name": "IaC, Repo & Configuration Inspection", "surface": "IaC & Configuration"},
    "R03": {"name": "Container Registry, Image & SBOM Inspection", "surface": "Supply Chain & Containers"},
    "R04": {"name": "Managed Identity & RBAC Posture Inspection", "surface": "IAM & Identities"},
    "R05": {"name": "Control-Plane Activity & Audit Log Mining", "surface": "Audit & Activity Logs"},
    "R08": {"name": "Security Posture, APIM & Firewall Inspection", "surface": "Security & Gateways"},
    "R09": {"name": "OpenTelemetry & Application Trace Mining", "surface": "Application Telemetry"},
    "R10": {"name": "Network Flow & AI Egress Inspection", "surface": "Network & Egress"},
    "R12": {"name": "MCP Server & Tool Endpoint Discovery", "surface": "Agent Tools & MCP"},
    "R14": {"name": "Invocation, Diagnostic & Console Logging", "surface": "Logging & Diagnostics"},
    "O02": {"name": "Agent Execution & Tool Invocation Tracing", "surface": "Agent Runtime"},
    "O07": {"name": "API Gateway & Inference Proxy Inspection", "surface": "AI & API Gateways"},
    "O08": {"name": "External AI Gateway Egress Detection", "surface": "Egress & Shadow AI"},
    "C01": {"name": "IaC & Repository Declaration Matching", "surface": "IaC & Source Control"},
    "C03": {"name": "Private Endpoint & Network Isolation Check", "surface": "Network Security"},
    "C04": {"name": "Secret Reference & Credential Hygiene Check", "surface": "Secrets & Credentials"},
    "C06": {"name": "Cloud Security Posture & Defender Plan Check", "surface": "Cloud Security Posture"},
}

MODEL_TOKEN_PRICING_USD_PER_1M: dict[str, tuple[float, float]] = {
    "gemini-2.5-pro": (1.25, 10.00),
    "gemini-2.5-flash": (0.30, 2.50),
    "gemini-2.5-flash-lite": (0.10, 0.40),
    "gemini-2.0-flash": (0.10, 0.40),
    "gemini-1.5-pro": (1.25, 5.00),
    "gemini-1.5-flash": (0.075, 0.30),
    "claude-sonnet-4-5": (3.00, 15.00),
    "claude-3-7-sonnet": (3.00, 15.00),
    "claude-3-5-sonnet": (3.00, 15.00),
    "claude-3-5-haiku": (0.80, 4.00),
    "gpt-4.1-mini": (0.40, 1.60),
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.00),
    "gpt-oss-20b": (0.10, 0.30),
    "llama-3.1-8b-instant": (0.05, 0.08),
    "default": (0.50, 1.50),
}


def _parse_pricing_overrides(raw_map: object) -> dict[str, tuple[float, float]]:
    if not isinstance(raw_map, dict):
        return {}
    parsed: dict[str, tuple[float, float]] = {}
    for model_key, val in raw_map.items():
        clean_key = str(model_key or "").strip().lower()
        if not clean_key:
            continue
        if isinstance(val, (list, tuple)) and len(val) >= 2:
            try:
                parsed[clean_key] = (float(val[0]), float(val[1]))
            except (TypeError, ValueError):
                continue
        elif isinstance(val, dict) and ("input" in val or "output" in val):
            try:
                parsed[clean_key] = (float(val.get("input", 0.0)), float(val.get("output", 0.0)))
            except (TypeError, ValueError):
                continue
    return parsed


def get_model_token_pricing() -> tuple[dict[str, tuple[float, float]], str]:
    """Return effective per-1M token USD pricing table and source label."""
    rates = dict(MODEL_TOKEN_PRICING_USD_PER_1M)
    source = "registry.MODEL_TOKEN_PRICING_USD_PER_1M"

    policy_file = os.getenv("AISPM_POLICY_FILE", "").strip()
    if policy_file:
        path = Path(policy_file)
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    overrides = _parse_pricing_overrides(data.get("model_pricing_usd_per_1m"))
                    if overrides:
                        rates.update(overrides)
                        source = "policy_file"
            except (OSError, ValueError):
                pass

    env_json = os.getenv("AISPM_MODEL_PRICING_JSON", "").strip()
    if env_json:
        try:
            raw_env = json.loads(env_json)
            overrides = _parse_pricing_overrides(raw_env)
            if overrides:
                rates.update(overrides)
                source = "env_override"
        except ValueError:
            pass

    return rates, source


def _resolve_model_pricing(
    model_name: str,
    pricing_table: dict[str, tuple[float, float]] | None = None,
) -> tuple[float, float] | None:
    """Resolve (input_usd_per_1m, output_usd_per_1m) for a model identifier."""
    table = pricing_table or MODEL_TOKEN_PRICING_USD_PER_1M
    norm = str(model_name or "").strip().lower()
    if not norm:
        return None
    if norm in table and norm != "default":
        return table[norm]
    short = norm.rsplit("/", 1)[-1]
    if short in table and short != "default":
        return table[short]
    for key in sorted((k for k in table if k != "default"), key=len, reverse=True):
        if key in norm:
            return table[key]
    return None


def estimate_token_cost_with_source(
    models: Iterable[str], tokens_in: int, tokens_out: int
) -> tuple[float, str]:
    """Estimate USD cost and report the pricing source used."""
    table, source = get_model_token_pricing()
    rate: tuple[float, float] | None = None
    for model in models or ():
        rate = _resolve_model_pricing(model, table)
        if rate is not None:
            break
    if rate is None:
        rate = table.get("default", MODEL_TOKEN_PRICING_USD_PER_1M["default"])
    in_rate, out_rate = rate
    safe_in = max(0, int(tokens_in))
    safe_out = max(0, int(tokens_out))
    usd = round((safe_in / 1_000_000.0) * in_rate + (safe_out / 1_000_000.0) * out_rate, 6)
    return usd, source


def estimate_token_cost_usd(models: Iterable[str], tokens_in: int, tokens_out: int) -> float:
    """Estimate USD cost for input/output tokens using the first recognized model rate."""
    return estimate_token_cost_with_source(models, tokens_in, tokens_out)[0]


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


def normalize_tags_dict(
    tags: dict[str, Any] | list[dict[str, Any]] | None,
) -> dict[str, str]:
    """Normalize a tag/label mapping or AWS `[{\"Key\", \"Value\"}]` list into a stripped string dict."""
    out: dict[str, str] = {}
    if isinstance(tags, list):
        for item in tags:
            if not isinstance(item, dict):
                continue
            k = item.get("Key") if item.get("Key") is not None else item.get("key")
            v = item.get("Value") if item.get("Value") is not None else item.get("value")
            if isinstance(k, str) and k.strip() and isinstance(v, str) and v.strip():
                out[k.strip()] = v.strip()
    elif isinstance(tags, dict):
        for tk, tv in tags.items():
            if isinstance(tv, str) and tv.strip():
                out[str(tk)] = tv.strip()
    return out


def resolve_owner_team(
    tags: dict[str, Any] | list[dict[str, Any]] | None,
) -> tuple[str | None, str | None]:
    """Resolve `(owner, team)` case-insensitively from a tag/label dict or AWS Key/Value list.

    `created_by` / `createdby` are excluded from `OWNER_TAG_KEYS` and are never treated as an owner.
    """
    tag_map = normalize_tags_dict(tags)
    if not tag_map:
        return None, None

    lower_tags: dict[str, str] = {}
    for tk, tv in tag_map.items():
        lower_tags.setdefault(tk.strip().lower(), tv)

    owner: str | None = None
    for k in OWNER_TAG_KEYS:
        val = tag_map.get(k) or lower_tags.get(str(k).strip().lower())
        if val:
            owner = val
            break

    team: str | None = None
    for k in TEAM_TAG_KEYS:
        k_low = str(k).strip().lower()
        if k_low == "workload":
            continue
        val = tag_map.get(k) or lower_tags.get(k_low)
        if val:
            team = val
            break

    return owner, team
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
    "53ca6127-db72-4b80-b1b0-d745d6d5456d": "Foundry User",
    "a97b65f3-24c7-4388-baec-2e87135dc908": "Cognitive Services User",
    "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1": "Storage Blob Data Reader",
    "ba92f5b4-2d11-453d-a403-e96b0029c9fe": "Storage Blob Data Contributor",
    "4633458b-17de-408a-b874-0445c86b69e6": "Key Vault Secrets User",
    "00482a5a-887f-4fb3-b363-3b7fe8e74483": "Key Vault Administrator",
}

PRIVILEGED_ROLES: set[str] = {
    "Owner",
    "Contributor",
    "Cognitive Services Contributor",
    "Cognitive Services User",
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


NATIVE_GCP_AI_HOST_SUFFIXES: tuple[str, ...] = (
    "aiplatform.googleapis.com",
    "discoveryengine.googleapis.com",
    "modelarmor.googleapis.com",
    ".rep.googleapis.com",
    ".prediction.vertexai.goog",
    ".run.app",
)


GCP_DISCOVERED_ASSET_TYPES: tuple[str, ...] = (
    "aiplatform.googleapis.com/Endpoint",
    "aiplatform.googleapis.com/Model",
    "aiplatform.googleapis.com/ReasoningEngine",
    "aiplatform.googleapis.com/CustomJob",
    "aiplatform.googleapis.com/PipelineJob",
    "aiplatform.googleapis.com/TrainingPipeline",
    "aiplatform.googleapis.com/BatchPredictionJob",
    "aiplatform.googleapis.com/TuningJob",
    "aiplatform.googleapis.com/NotebookRuntime",
    "aiplatform.googleapis.com/Dataset",
    "aiplatform.googleapis.com/Index",
    "aiplatform.googleapis.com/IndexEndpoint",
    "aiplatform.googleapis.com/Featurestore",
    "aiplatform.googleapis.com/FeatureOnlineStore",
    "notebooks.googleapis.com/Instance",
    "discoveryengine.googleapis.com/Engine",
    "discoveryengine.googleapis.com/Assistant",
    "discoveryengine.googleapis.com/DataStore",
    "dialogflow.googleapis.com/Agent",
    "dialogflow.googleapis.com/KnowledgeBase",
    "documentai.googleapis.com/Processor",
    "speech.googleapis.com/Recognizer",
    "bigquery.googleapis.com/Model",
    "run.googleapis.com/Service",
    "run.googleapis.com/Job",
    "cloudfunctions.googleapis.com/CloudFunction",
    "cloudfunctions.googleapis.com/Function",
    "container.googleapis.com/Cluster",
    "compute.googleapis.com/Instance",
    "compute.googleapis.com/Network",
    "compute.googleapis.com/Subnetwork",
    "compute.googleapis.com/Firewall",
    "compute.googleapis.com/FirewallPolicy",
    "compute.googleapis.com/Router",
    "compute.googleapis.com/ForwardingRule",
    "compute.googleapis.com/NetworkAttachment",
    "compute.googleapis.com/ServiceAttachment",
    "dns.googleapis.com/ManagedZone",
    "dns.googleapis.com/Policy",
    "artifactregistry.googleapis.com/Repository",
    "artifactregistry.googleapis.com/DockerImage",
    "apigateway.googleapis.com/Gateway",
    "apigee.googleapis.com/ApiProxy",
)


GCP_REQUIRED_READ_PERMISSIONS: tuple[str, ...] = (
    "resourcemanager.projects.get",
    "cloudasset.assets.searchAllResources",
)


GCP_OPTIONAL_READ_PERMISSIONS: tuple[str, ...] = (
    "aiplatform.endpoints.list",
    "aiplatform.reasoningEngines.list",
    "run.services.list",
    "cloudfunctions.functions.list",
    "container.clusters.list",
    "compute.instances.list",
    "discoveryengine.engines.list",
    "discoveryengine.assistants.list",
    "discoveryengine.dataStores.list",
    "modelarmor.templates.list",
    "modelarmor.floorSettings.get",
    "logging.logEntries.list",
    "monitoring.timeSeries.list",
    "cloudasset.feeds.list",
    "securitycenter.findings.list",
    "accesscontextmanager.servicePerimeters.get",
    "orgpolicy.policies.list",
    "artifactregistry.repositories.list",
    "resourcemanager.projects.getIamPolicy",
    "serviceusage.services.list",
)


GCP_AI_INVOCATION_ROLES: set[str] = {
    "roles/aiplatform.user",
    "roles/aiplatform.admin",
    "roles/aiplatform.serviceagent",
    "roles/aiplatform.customcodeserviceagent",
    "roles/discoveryengine.user",
    "roles/discoveryengine.editor",
    "roles/discoveryengine.admin",
    "roles/dialogflow.client",
    "roles/dialogflow.admin",
    "roles/documentai.apiuser",
    "roles/documentai.editor",
    "roles/ml.developer",
    "roles/ml.admin",
}


ML_CONTAINER_IMAGE_MARKERS: tuple[str, ...] = (
    "vllm",
    "ollama",
    "text-generation-inference",
    "tgi",
    "tritonserver",
    "pytorch",
    "tensorflow",
    "huggingface",
    "langchain",
    "langgraph",
    "ray-ml",
    "llama",
)


GCP_WRITE_OR_ESCALATION_PERMISSIONS: tuple[str, ...] = (
    "resourcemanager.projects.setIamPolicy",
    "iam.serviceAccounts.actAs",
    "aiplatform.endpoints.deploy",
    "aiplatform.endpoints.update",
    "aiplatform.endpoints.predict",
    "aiplatform.reasoningEngines.create",
    "aiplatform.reasoningEngines.update",
    "run.services.update",
    "container.clusters.update",
    "compute.instances.setIamPolicy",
    "secretmanager.versions.access",
)


GCP_PRIVILEGED_ROLES: set[str] = {
    "roles/owner",
    "roles/editor",
    "roles/iam.securityAdmin",
    "roles/iam.serviceAccountAdmin",
    "roles/iam.serviceAccountTokenCreator",
    "roles/aiplatform.admin",
    "roles/run.admin",
    "roles/container.admin",
    "roles/secretmanager.admin",
    "roles/secretmanager.secretAccessor",
    "roles/storage.admin",
    "roles/bigquery.admin",
    "roles/resourcemanager.projectIamAdmin",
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
