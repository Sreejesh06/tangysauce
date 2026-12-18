"""
Evidence-Driven AI Classification & Confidence (`connector/collectors/aws/confidence.py`).

Confidence is bounded and explainable:
- STRONG evidence: base 0.68, up to 0.98 with multi-source corroboration.
- MODERATE-only: capped at 0.65.
- WEAK / network-metadata-only: capped at 0.35.

Honest unknowns: zero AI evidence with incomplete telemetry is `unknown`, never `non_ai`.
"""

from __future__ import annotations

import hashlib
import re
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class EvidenceSource(str, Enum):
    RESOURCE_CONFIG = "resource_config"
    APPLICATION_TELEMETRY = "application_telemetry"
    AWS_AUDIT = "aws_audit"
    GCP_AUDIT = "gcp_audit"
    AZURE_AUDIT = "azure_audit"
    NETWORK_METADATA = "network_metadata"


class EvidenceStrength(str, Enum):
    STRONG = "strong"
    MODERATE = "moderate"
    WEAK = "weak"


class Classification(str, Enum):
    CONFIRMED_AI_APPLICATION = "confirmed_ai_application"
    SUSPECTED_AI_APPLICATION = "suspected_ai_application"
    CONFIRMED_AI_AGENT = "confirmed_ai_agent"
    SUSPECTED_AI_AGENT = "suspected_ai_agent"
    NON_AI = "non_ai"
    UNKNOWN = "unknown"


class Behaviour(str, Enum):
    MODEL_INVOCATION = "MODEL_INVOCATION"
    EXTERNAL_API_ACCESS = "EXTERNAL_API_ACCESS"
    MULTI_STEP_EXECUTION = "MULTI_STEP_EXECUTION"
    TOOL_DISCOVERY = "TOOL_DISCOVERY"
    TOOL_SELECTION = "TOOL_SELECTION"
    TOOL_INVOCATION = "TOOL_INVOCATION"
    STATE_TRANSITIONS = "STATE_TRANSITIONS"
    DELEGATION_BETWEEN_AGENTS = "DELEGATION_BETWEEN_AGENTS"
    DATA_ACCESS = "DATA_ACCESS"
    EXTERNAL_SYSTEM_MODIFICATION = "EXTERNAL_SYSTEM_MODIFICATION"
    FAILED_TOOL_EXECUTION = "FAILED_TOOL_EXECUTION"
    HUMAN_APPROVAL = "HUMAN_APPROVAL"


AGENTIC_BEHAVIOURS = frozenset(
    {
        Behaviour.TOOL_DISCOVERY,
        Behaviour.TOOL_SELECTION,
        Behaviour.TOOL_INVOCATION,
        Behaviour.STATE_TRANSITIONS,
        Behaviour.MULTI_STEP_EXECUTION,
        Behaviour.DELEGATION_BETWEEN_AGENTS,
        Behaviour.EXTERNAL_SYSTEM_MODIFICATION,
        Behaviour.FAILED_TOOL_EXECUTION,
        Behaviour.HUMAN_APPROVAL,
    }
)

STRENGTH_WEIGHTS = {
    EvidenceStrength.STRONG: 0.68,
    EvidenceStrength.MODERATE: 0.35,
    EvidenceStrength.WEAK: 0.15,
}
CONFIRM_THRESHOLD = 0.70


class EvidenceItem(BaseModel):
    evidence_id: str
    workload_id: str
    resource_id: str = ""
    source: EvidenceSource
    signal_type: str
    strength: EvidenceStrength
    summary: str
    observed_at: str = ""
    details: dict[str, Any] = Field(default_factory=dict)


class TelemetryCoverage(BaseModel):
    resource_config_inspected: bool = False
    application_telemetry_inspected: bool = False
    aws_audit_inspected: bool = False
    network_metadata_inspected: bool = False
    audit_inspected: bool | None = None  # cloud-neutral override of `aws_audit_inspected` (set by the GCP classifier)
    partial_failures: list[str] = Field(default_factory=list)

    @property
    def complete(self) -> bool:
        audit = self.aws_audit_inspected if self.audit_inspected is None else self.audit_inspected
        return self.resource_config_inspected and self.application_telemetry_inspected and audit and not self.partial_failures


class ClassifiedWorkload(BaseModel):
    workload_id: str
    classification: Classification
    confidence: float
    behaviours: list[str] = Field(default_factory=list)
    evidence_sources: list[str] = Field(default_factory=list)
    rationale: list[str] = Field(default_factory=list)
    telemetry_complete: bool = False
    is_agentic: bool = False


def make_evidence_id(workload_id: str, source: EvidenceSource, signal: str, seed: str) -> str:
    digest = hashlib.sha256(f"{workload_id}|{source.value}|{signal}|{seed}".encode()).hexdigest()[:16]
    return f"ev-{digest}"


_SIGNAL_TO_BEHAVIOURS: dict[str, tuple[Behaviour, ...]] = {
    "bedrock_invocation_log": (Behaviour.MODEL_INVOCATION,),
    "sagemaker_invocation_log": (Behaviour.MODEL_INVOCATION,),
    "ai_provider_sdk_log": (Behaviour.MODEL_INVOCATION, Behaviour.EXTERNAL_API_ACCESS),
    "cloudtrail_bedrock_invoke": (Behaviour.MODEL_INVOCATION,),
    "cloudtrail_sagemaker_invoke": (Behaviour.MODEL_INVOCATION,),
    "sagemaker_resource": (Behaviour.MODEL_INVOCATION,),
    "bedrock_provisioned_throughput": (Behaviour.MODEL_INVOCATION,),
    "bedrock_agent_resource": (Behaviour.MODEL_INVOCATION, Behaviour.MULTI_STEP_EXECUTION),
    "agentcore_runtime_resource": (Behaviour.MODEL_INVOCATION, Behaviour.MULTI_STEP_EXECUTION),
    "agentcore_gateway_resource": (Behaviour.TOOL_DISCOVERY, Behaviour.TOOL_INVOCATION),
    "managed_ai_resource": (Behaviour.MODEL_INVOCATION,),
    "amazon_q_application": (Behaviour.MODEL_INVOCATION,),
    "bedrock_agent_action_groups": (Behaviour.TOOL_DISCOVERY, Behaviour.TOOL_INVOCATION),
    "agent_framework_log": (Behaviour.MULTI_STEP_EXECUTION, Behaviour.STATE_TRANSITIONS),
    "mcp_tool_event": (Behaviour.TOOL_DISCOVERY, Behaviour.TOOL_INVOCATION),
    "agent_tool_execution_log": (Behaviour.TOOL_SELECTION, Behaviour.TOOL_INVOCATION),
    # AWS playbook delta signals
    "bedrock_native_resource": (Behaviour.MODEL_INVOCATION,),
    "bedrock_flow_resource": (Behaviour.MODEL_INVOCATION,),
    "agentcore_tool_resource": (Behaviour.TOOL_INVOCATION,),
    "agentcore_harness_resource": (Behaviour.MODEL_INVOCATION, Behaviour.MULTI_STEP_EXECUTION),
    "stepfunctions_ai_integration": (Behaviour.MODEL_INVOCATION,),
    "vector_store_resource": (Behaviour.DATA_ACCESS,),
    "cross_service_ai_inventory": (Behaviour.MODEL_INVOCATION,),
    "cloudtrail_lake_invoke": (Behaviour.MODEL_INVOCATION,),
    "trace_ai_dependency": (Behaviour.MODEL_INVOCATION, Behaviour.EXTERNAL_API_ACCESS),
    # GCP signals (collectors/gcp/classification.py)
    "gcp_audit_model_invoke": (Behaviour.MODEL_INVOCATION,),
    "gcp_audit_agent_query": (Behaviour.MODEL_INVOCATION, Behaviour.EXTERNAL_API_ACCESS),  # a client of an agent is not itself an agent
    # Azure signals (cloud_adapters/azure.py)
    "azure_native_ai_resource": (Behaviour.MODEL_INVOCATION,),
    "azure_diagnostics_invocation": (Behaviour.MODEL_INVOCATION,),
}

_DETAIL_PATTERNS: tuple[tuple[Behaviour, re.Pattern[str]], ...] = (
    (Behaviour.DELEGATION_BETWEEN_AGENTS, re.compile(r"\b(delegate_to|agent_handoff|subagent|handoff)\b", re.I)),
    (Behaviour.STATE_TRANSITIONS, re.compile(r"\b(StateGraph|state_transition|checkpoint|langgraph)\b", re.I)),
    (Behaviour.DATA_ACCESS, re.compile(r"\b(s3:GetObject|dynamodb:GetItem|vector_search|rag_retrieve|query_kb|Retrieve)\b", re.I)),
    (
        Behaviour.EXTERNAL_SYSTEM_MODIFICATION,
        re.compile(r"\b(tools/call|actionGroup|write_file|put_item|send_email|create_ticket)\b", re.I),
    ),
    (Behaviour.FAILED_TOOL_EXECUTION, re.compile(r"\b(tool_error|tool_failed|tool_execution_failed|ToolException)\b", re.I)),
    (Behaviour.HUMAN_APPROVAL, re.compile(r"\b(human_approval|approval_required|awaiting_approval|hitl_approved)\b", re.I)),
)


def detect_behaviours(evidence: list[EvidenceItem]) -> list[Behaviour]:
    """Map evidence to the 12 observable agentic behaviours (no chain-of-thought reconstruction)."""
    found: set[Behaviour] = set()
    for item in evidence:
        found.update(_SIGNAL_TO_BEHAVIOURS.get(item.signal_type, ()))
        text = f"{item.summary} {item.details.get('matched_indicator', '')} {item.details.get('event_type', '')}"
        for behaviour, pattern in _DETAIL_PATTERNS:
            if pattern.search(text):
                found.add(behaviour)
    return sorted(found, key=lambda b: b.value)


def has_agentic_evidence(behaviours: list[Behaviour]) -> bool:
    return any(b in AGENTIC_BEHAVIOURS for b in behaviours)


def score_confidence(evidence: list[EvidenceItem]) -> tuple[float, list[str]]:
    """Return (confidence, rationale). Strict caps per evidence class."""
    if not evidence:
        return 0.0, ["No AI-related evidence observed."]
    strong = sum(1 for e in evidence if e.strength == EvidenceStrength.STRONG)
    moderate = sum(1 for e in evidence if e.strength == EvidenceStrength.MODERATE)
    weak = sum(1 for e in evidence if e.strength == EvidenceStrength.WEAK)
    sources = {e.source for e in evidence}

    if strong:
        raw = (
            STRENGTH_WEIGHTS[EvidenceStrength.STRONG]
            + min(0.20, 0.07 * max(0, len(sources) - 1))
            + min(0.12, 0.04 * max(0, strong - 1))
            + min(0.05, 0.03 * moderate)
        )
        return round(min(0.98, raw), 2), [f"{strong} strong signal(s) across {len(sources)} source(s)."]
    if moderate:
        raw = STRENGTH_WEIGHTS[EvidenceStrength.MODERATE] + 0.10 * max(0, moderate - 1) + 0.05 * min(2, weak)
        return round(min(0.65, raw), 2), [f"{moderate} moderate signal(s) without confirmed runtime invocation."]
    raw = min(0.35, STRENGTH_WEIGHTS[EvidenceStrength.WEAK] + 0.05 * max(0, weak - 1))
    if all(e.source == EvidenceSource.NETWORK_METADATA for e in evidence):
        why = "Only network metadata observed; encrypted traffic cannot confirm AI payloads."
    else:
        why = "Only weak configuration/naming hints observed; insufficient for high confidence."
    return round(raw, 2), [why]


def classify_workload(
    workload_id: str, evidence: list[EvidenceItem], coverage: TelemetryCoverage
) -> ClassifiedWorkload:
    """Decide classification strictly from evidence + telemetry coverage."""
    behaviours = detect_behaviours(evidence)
    confidence, rationale = score_confidence(evidence)
    sources = sorted({e.source.value for e in evidence})
    agentic = has_agentic_evidence(behaviours)

    def _result(cls: Classification, why: str) -> ClassifiedWorkload:
        return ClassifiedWorkload(
            workload_id=workload_id,
            classification=cls,
            confidence=confidence,
            behaviours=[b.value for b in behaviours],
            evidence_sources=sources,
            rationale=[why, *rationale],
            telemetry_complete=coverage.complete,
            is_agentic=agentic,
        )

    if not evidence:
        if coverage.complete:
            return _result(Classification.NON_AI, "No AI indicators across inspected config, application telemetry and audit logs.")
        return _result(Classification.UNKNOWN, "No AI evidence, but telemetry/audit coverage is incomplete; cannot classify as non_ai.")

    has_strong = any(e.strength == EvidenceStrength.STRONG for e in evidence)
    confirmed = has_strong and confidence >= CONFIRM_THRESHOLD
    if agentic:
        if confirmed:
            return _result(Classification.CONFIRMED_AI_AGENT, "Strong evidence plus observable agentic behaviour.")
        return _result(Classification.SUSPECTED_AI_AGENT, "Agentic indicators without full strong confirmation.")
    if confirmed:
        return _result(Classification.CONFIRMED_AI_APPLICATION, "Strong model/endpoint evidence; no agentic behaviour observed.")
    return _result(Classification.SUSPECTED_AI_APPLICATION, "Weak or moderate indicators; runtime AI invocation not confirmed.")
