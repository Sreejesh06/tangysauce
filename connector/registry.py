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
    "microsoft.machinelearningservices/workspaces",
    "microsoft.app/containerapps",
    "microsoft.web/sites",
    "microsoft.compute/virtualmachines",
    "microsoft.operationalinsights/workspaces",
    "microsoft.insights/components",
    "microsoft.network/virtualnetworks",
    "microsoft.network/networksecuritygroups",
    "microsoft.network/networkwatchers/flowlogs",
    "microsoft.storage/storageaccounts",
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
}

WORKLOAD_ENV_HINTS: dict[str, tuple[str, str]] = {
    "UC1_HR_CHAT_URL": ("ca-hr-policy-chat", "Safe Non-Agent"),
    "UC2_REFUND_AGENT_URL": ("ca-support-refund-agent", "Single Agent"),
    "UC3_CONTRACT_SHADOW_URL": ("app-contract-shadow", "Shadow LLM App"),
    "UC4_OPS_CREW_URL": ("ca-ops-triage-crew", "Multi-Agent Crew"),
    "UC5_STEALTH_BOT_URL": ("ca-stealth-shadow-bot", "Stealth Shadow LLM"),
}
