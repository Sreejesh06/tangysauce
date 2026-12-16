"""
Evidence-driven AI/agent classification for GCP serverless workloads (`connector/collectors/gcp/classification.py`).

Reuses the strength/confidence engine of `collectors/aws/confidence.py` so both clouds classify the same way:
STRONG (model/agent actually invoked), MODERATE (capability: AI IAM roles, AI package hints, AI markers in logs),
WEAK (names, env-var NAMES, labels, network metadata). No AI evidence + incomplete telemetry => UNKNOWN, never NON_AI.

Privacy: only role NAMES, audit method NAMES, env var NAMES and counts are used. No prompts, payloads or values.
"""

from __future__ import annotations

from typing import Any

from collectors.aws.confidence import (
    ClassifiedWorkload,
    EvidenceItem,
    EvidenceSource,
    EvidenceStrength,
    TelemetryCoverage,
    classify_workload,
    make_evidence_id,
)

# IAM roles whose presence shows the identity is ALLOWED to call AI services (capability, not usage).
AI_ROLE_PREFIXES: tuple[str, ...] = (
    "roles/aiplatform.", "roles/discoveryengine.", "roles/ml.", "roles/generativelanguage.", "roles/modelarmor.",
    "roles/visionai.", "roles/documentai.", "roles/dialogflow.", "roles/automl.",
)
# Audit method name tokens. UNVERIFIED against live audit logs; matched as substrings of the method name.
MODEL_INVOKE_TOKENS: tuple[str, ...] = ("GenerateContent", "StreamGenerateContent", "Predict", "RawPredict", "ChatCompletions", "Embed", "CountTokens")
AGENT_QUERY_TOKENS: tuple[str, ...] = ("QueryReasoningEngine", "StreamQueryReasoningEngine", "StreamAssist", "AnswerQuery", "ConverseConversation", "AssistService")
AI_AUDIT_SERVICES: tuple[str, ...] = ("aiplatform.googleapis.com", "discoveryengine.googleapis.com", "generativelanguage.googleapis.com")
GCP_ENV_HINTS: tuple[str, ...] = ("GEMINI", "VERTEX", "GENAI", "GOOGLE_API_KEY", "PALM", "LLM_", "EMBEDDING", "MODEL_ID", "PROMPT")


def build_sa_ai_roles(iam_policies: dict[str, dict[str, Any]]) -> dict[str, list[str]]:
    """{service_account_email: sorted AI role names} from project IAM policies. Role names only."""
    out: dict[str, set[str]] = {}
    for policy in (iam_policies or {}).values():
        for b in (policy or {}).get("bindings") or []:
            role = str(b.get("role") or "")
            if not role.startswith(AI_ROLE_PREFIXES):
                continue
            for m in b.get("members") or []:
                if str(m).startswith("serviceAccount:"):
                    out.setdefault(str(m).split(":", 1)[1].lower(), set()).add(role)
    return {k: sorted(v) for k, v in out.items()}


def _ev(workload_id: str, resource_id: str, source: EvidenceSource, signal: str, strength: EvidenceStrength, summary: str, seed: str = "", details: dict[str, Any] | None = None) -> EvidenceItem:
    return EvidenceItem(evidence_id=make_evidence_id(workload_id, source, signal, seed or summary), workload_id=workload_id, resource_id=resource_id,
                        source=source, signal_type=signal, strength=strength, summary=summary, details=details or {})


def classify_gcp_serverless(
    svc: dict[str, Any], *, workload_id: str, traces: list[Any], flows: list[Any], console_hits: list[Any], sa_ai_roles: dict[str, list[str]],
    audit_events: list[dict[str, Any]], data_access_map: dict[str, bool], logs_partial: list[str], attributed_flow_count: int = 0,
) -> tuple[ClassifiedWorkload, list[EvidenceItem]]:
    rid = str(svc.get("id") or workload_id)
    ev: list[EvidenceItem] = []
    sa = str(svc.get("service_account") or "").lower()

    # --- resource config
    hints = sorted({n for n in (svc.get("env_var_names") or []) if any(h in str(n).upper() for h in GCP_ENV_HINTS)}) or list(svc.get("ai_env_hints") or [])
    if hints:
        ev.append(_ev(workload_id, rid, EvidenceSource.RESOURCE_CONFIG, "ai_env_var_names", EvidenceStrength.WEAK, f"Environment variable names suggest AI configuration: {', '.join(hints[:6])}.", details={"environment_variable_names": hints[:20]}))
    if svc.get("has_ai_package_hint"):
        ev.append(_ev(workload_id, rid, EvidenceSource.RESOURCE_CONFIG, "ai_package_hint", EvidenceStrength.MODERATE, "Container image / build hints an AI SDK or framework."))
    labels = svc.get("labels") or {}
    if "agent" in labels or "workload" in labels:
        ev.append(_ev(workload_id, rid, EvidenceSource.RESOURCE_CONFIG, "ai_label_hint", EvidenceStrength.WEAK, "Governance label `agent`/`workload` present."))
    roles = sa_ai_roles.get(sa, []) if sa else []
    if roles:
        ev.append(_ev(workload_id, rid, EvidenceSource.RESOURCE_CONFIG, "iam_ai_permissions", EvidenceStrength.MODERATE, f"Service account holds AI roles: {', '.join(roles[:6])}.", details={"roles": roles[:20]}))

    # --- application telemetry (Cloud Trace OTel spans, stdout AI markers)
    for tr in traces:
        for sp in getattr(tr, "spans", []) or []:
            op = str(getattr(sp, "operation", "") or "")
            if op == "invoke_agent":
                ev.append(_ev(workload_id, rid, EvidenceSource.APPLICATION_TELEMETRY, "agent_framework_log", EvidenceStrength.STRONG, "OTel span `invoke_agent` observed.", seed=f"agent-{getattr(sp, 'agent_name', '')}"))
            elif op == "execute_tool":
                ev.append(_ev(workload_id, rid, EvidenceSource.APPLICATION_TELEMETRY, "agent_tool_execution_log", EvidenceStrength.STRONG, "OTel span `execute_tool` observed.", seed=f"tool-{getattr(sp, 'tool_name', '')}"))
            elif getattr(sp, "model", "") or getattr(sp, "provider", ""):
                ev.append(_ev(workload_id, rid, EvidenceSource.APPLICATION_TELEMETRY, "ai_provider_sdk_log", EvidenceStrength.STRONG, "OTel span with a model/provider observed.", seed=f"m-{getattr(sp, 'model', '')}"))
    if console_hits:
        ev.append(_ev(workload_id, rid, EvidenceSource.APPLICATION_TELEMETRY, "console_ai_marker", EvidenceStrength.MODERATE, f"{len(console_hits)} stdout line(s) mention AI providers/endpoints."))

    # --- cloud audit: the workload's own service account invoking models/agents (Data Access logs)
    invokes = agent_calls = 0
    if sa:
        for e in audit_events:
            if str(e.get("principal_email") or "").lower() != sa or str(e.get("service_name") or "") not in AI_AUDIT_SERVICES:
                continue
            m = str(e.get("method_name") or "")
            if any(t in m for t in AGENT_QUERY_TOKENS):
                agent_calls += 1
            elif any(t in m for t in MODEL_INVOKE_TOKENS):
                invokes += 1
    if agent_calls:
        ev.append(_ev(workload_id, rid, EvidenceSource.GCP_AUDIT, "gcp_audit_agent_query", EvidenceStrength.STRONG, f"Service account called an agent/assistant API {agent_calls} time(s) (audit log)."))
    if invokes:
        ev.append(_ev(workload_id, rid, EvidenceSource.GCP_AUDIT, "gcp_audit_model_invoke", EvidenceStrength.STRONG, f"Service account invoked a model {invokes} time(s) (audit log)."))

    # --- network metadata (encrypted traffic: never more than WEAK)
    ext = [f for f in flows if getattr(f, "is_external_ai", False)]
    if ext or attributed_flow_count:
        ev.append(_ev(workload_id, rid, EvidenceSource.NETWORK_METADATA, "network_ai_egress", EvidenceStrength.WEAK, f"{len(ext) or attributed_flow_count} egress flow(s) to AI endpoints (metadata only)."))

    partial = list(logs_partial)
    if data_access_map.get("aiplatform.googleapis.com") is not True:
        partial.append("data_access_audit_off:aiplatform.googleapis.com")  # model invocations are Data Access events
    coverage = TelemetryCoverage(
        resource_config_inspected=True,
        application_telemetry_inspected=not any(("workload_stdout" in p or "cloud_trace" in p) for p in logs_partial),
        audit_inspected=not any("audit_logs" in p for p in logs_partial), network_metadata_inspected=True, partial_failures=partial,
    )
    return classify_workload(workload_id, ev, coverage), ev
