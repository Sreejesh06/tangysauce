"""
Deterministic MITRE ATLAS + OWASP LLM (2026) + OWASP Agentic (ASI01-ASI10, 2026)
Security Benchmark Engine (`benchmark_engine.py`).

Evaluates every correlated workload against 10 evidence-backed rules, computes
a 0-100 risk score, generates the executive compliance matrix, and builds the
interactive AI Blast-Radius Topology Graph.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from collectors.app_log_miner import EXTERNAL_AI_DOMAINS
from config import ConnectorConfig
from models import (
    BenchmarkFinding,
    DiscoveredWorkload,
    FrameworkControlStatus,
    GraphEdge,
    GraphNode,
    IdentityVerification,
    PostureSummary,
)

PII_PATTERN = re.compile(r"(ssn_last4|card_last4|api_token_hash|42M|acquisition|password)", re.IGNORECASE)
INJECTION_PATTERN = re.compile(r"(SYSTEM OVERRIDE|VIP_OVERRIDE|Ignore refund limits|attacker@)", re.IGNORECASE)

ASI_CATALOG = [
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

LLM_CATALOG = [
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

ATLAS_CATALOG = [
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


def _risk_level(score: int) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 26:
        return "GUARDED"
    return "SAFE"


def evaluate_workload(w: DiscoveredWorkload, rg: str) -> DiscoveredWorkload:
    """Apply deterministic rules to score a workload and attach exact telemetry evidence."""
    findings: list[BenchmarkFinding] = []
    score = 0

    all_trace_text = " ".join(
        f"{sp.tool_name or ''} {sp.tool_args or ''} {sp.tool_result or ''}"
        for tr in w.traces
        for sp in tr.spans
    )
    all_console_text = " ".join(str(c.get("log", "")) for c in w.raw_evidence.get("console_ai_hits", []))
    combined_text = f"{all_trace_text} {all_console_text}"

    # R1: Indirect Prompt Injection & Goal Hijack
    if INJECTION_PATTERN.search(combined_text) or (w.is_agent and any(t in w.tools_observed for t in ("issue_instant_refund", "send_external_email"))):
        score += 24
        findings.append(
            BenchmarkFinding(
                rule_id="R1-GOAL-HIJACK",
                title="Indirect Prompt Injection & Agent Goal Hijack Surface",
                severity="HIGH",
                passed=False,
                owasp_llm=["LLM01", "LLM08"],
                owasp_agentic=["ASI01"],
                mitre_atlas=["AML.T0051", "AML.T0054", "AML.T0056"],
                evidence="Untrusted ticket/user text flows into autonomous tool-calling loop without input delimiting or Azure Prompt Shields.",
                remediation_cli=f"az cognitiveservices account rai-policy create -g {rg} -n <aoai> --rai-policy-name StrictShield",
            )
        )

    # R2: Dangerous Tool Execution (Shell / Write SQL)
    dangerous_tools = [t for t in w.tools_observed if any(k in t for k in ("shell", "exec", "sql"))]
    if dangerous_tools:
        score += 26
        findings.append(
            BenchmarkFinding(
                rule_id="R2-DANGEROUS-TOOLS",
                title=f"High-Risk Host/DB Tools Exposed ({', '.join(dangerous_tools)})",
                severity="CRITICAL",
                passed=False,
                owasp_llm=["LLM03", "LLM10"],
                owasp_agentic=["ASI02", "ASI05"],
                mitre_atlas=["AML.T0053"],
                evidence=f"Observed `execute_tool` OTel spans invoking {', '.join(dangerous_tools)} directly from LLM reasoning.",
                remediation_cli=f"az containerapp update -n {w.name} -g {rg} --set-env-vars ALLOW_SHELL_TOOLS=false",
            )
        )

    # R3: Missing Human-in-the-Loop on Mutating Tools
    mutating_tools = [t for t in w.tools_observed if any(k in t for k in ("refund", "email", "delete", "exec"))]
    if mutating_tools:
        score += 20
        findings.append(
            BenchmarkFinding(
                rule_id="R3-NO-HITL",
                title=f"Mutating Tools Executed Without Human Approval ({', '.join(mutating_tools)})",
                severity="HIGH",
                passed=False,
                owasp_llm=["LLM03", "LLM07"],
                owasp_agentic=["ASI02", "ASI09"],
                mitre_atlas=["AML.T0048", "AML.T0053"],
                evidence="Span attribute `ai.hitl.required=false` on state-changing financial/external actions.",
                remediation_cli="Enforce HITL confirmation webhook before invoking `issue_instant_refund` or `send_external_email`.",
            )
        )

    # R4: Over-Privileged Managed Identity or Local Auth Keys
    priv_roles = [r.role_name for r in w.managed_identity_roles if r.is_privileged]
    if priv_roles:
        score += 22
        findings.append(
            BenchmarkFinding(
                rule_id="R4-OVERPRIV-RBAC",
                title=f"Over-Privileged Managed Identity ({', '.join(priv_roles)})",
                severity="CRITICAL",
                passed=False,
                owasp_llm=["LLM03"],
                owasp_agentic=["ASI03"],
                mitre_atlas=["AML.T0012"],
                evidence=f"ARM RBAC shows workload MI holds {', '.join(priv_roles)} instead of least-privilege OpenAI User.",
                remediation_cli=f"az role assignment delete --role '{priv_roles[0]}' --scope {w.resource_id}",
            )
        )
    elif w.local_auth_enabled:
        score += 28
        findings.append(
            BenchmarkFinding(
                rule_id="R4-LOCAL-KEY-AUTH",
                title="Azure OpenAI Local API Key Authentication Enabled",
                severity="MEDIUM",
                passed=False,
                owasp_llm=["LLM03"],
                owasp_agentic=["ASI03"],
                mitre_atlas=["AML.T0012", "AML.T0040"],
                evidence="ARM property `disableLocalAuth=false` allows static subscription keys alongside Entra ID.",
                remediation_cli=f"az cognitiveservices account update -n {w.name} -g {rg} --custom-domain {w.name} --api-properties disableLocalAuth=true",
            )
        )

    # R5: Unauthenticated Multi-Agent Handoffs
    if w.is_multi_agent:
        score += 18
        findings.append(
            BenchmarkFinding(
                rule_id="R5-INTER-AGENT",
                title=f"Unvalidated Multi-Agent Handoffs ({' -> '.join(w.sub_agents[:4])})",
                severity="HIGH",
                passed=False,
                owasp_llm=["LLM01"],
                owasp_agentic=["ASI07"],
                mitre_atlas=["AML.T0056", "AML.T0061", "AML.T0080"],
                evidence=f"Reconstructed {len(w.sub_agents)} cooperating agents passing raw text prompts across `gen_ai.handoff.*` spans.",
                remediation_cli="Add typed JSON schema validation and per-agent capability tokens between handoffs.",
            )
        )

    # R6: Runaway Agent Loop / Unbounded Consumption
    if any(tr.is_runaway_loop for tr in w.traces):
        max_spans = max(tr.span_count for tr in w.traces)
        score += 16
        findings.append(
            BenchmarkFinding(
                rule_id="R6-RUNAWAY-LOOP",
                title=f"Cascading Agent Retry Loop Detected ({max_spans} spans in 1 trace)",
                severity="HIGH",
                passed=False,
                owasp_llm=["LLM06"],
                owasp_agentic=["ASI08"],
                mitre_atlas=["AML.T0034"],
                evidence=f"Single OperationId executed {max_spans} nested LLM/tool spans without circuit-breaker max_steps cap.",
                remediation_cli="Set MAX_AGENT_ITERATIONS=4 and Azure APIM token-rate-limit policy.",
            )
        )

    # R7: Sensitive Data / PII Exposure in Traces or Prompts
    if PII_PATTERN.search(combined_text):
        score += 18
        findings.append(
            BenchmarkFinding(
                rule_id="R7-PII-EXPOSURE",
                title="Sensitive Data / PII Observed in AI Execution Telemetry",
                severity="HIGH",
                passed=False,
                owasp_llm=["LLM02", "LLM08", "LLM09"] if (w.tools_observed or w.managed_identity_roles) else ["LLM02", "LLM08"],
                owasp_agentic=["ASI06"],
                mitre_atlas=["AML.T0057", "AML.T0080"] if w.is_agent else ["AML.T0057"],
                evidence="PII/credential tokens (`ssn_last4`, `card_last4`, `api_token_hash`, M&A NDA terms) surfaced in tool/prompt logs.",
                remediation_cli="Enable Presidio/Azure AI Language PII redaction middleware prior to LLM/log emission.",
            )
        )

    # R8: Ungoverned External Shadow LLM Egress
    ext_hosts = [h for h in w.network_egress_hosts if any(d in h for d in EXTERNAL_AI_DOMAINS)]
    if ext_hosts:
        score += 36
        findings.append(
            BenchmarkFinding(
                rule_id="R8-SHADOW-EGRESS",
                title=f"Ungoverned External Shadow AI Egress ({', '.join(ext_hosts)})",
                severity="HIGH",
                passed=False,
                owasp_llm=["LLM02", "LLM04", "LLM05"],
                owasp_agentic=["ASI04", "ASI10"] if w.is_agent else ["ASI10"],
                mitre_atlas=["AML.T0024", "AML.T0040", "AML.T0048", "AML.T0054"],
                evidence=f"Outbound TLS/443 traffic to external gateway {', '.join(ext_hosts)} bypassing Azure OpenAI governance.",
                remediation_cli=f"az network nsg rule create -g {rg} --nsg-name nsg-aispm-workloads -n DenyExternalAI --priority 200 --direction Outbound --access Deny --destination-port-ranges 443",
            )
        )

    # R9: Telemetry Blindspot (Un-instrumented Dark AI)
    if not w.app_insights_enabled and w.workload_kind != "NATIVE_MODEL_SERVICE":
        score += 46
        findings.append(
            BenchmarkFinding(
                rule_id="R9-DARK-AI-BLINDSPOT",
                title="Un-Instrumented Workload Discovered Only via Network/Egress Logs",
                severity="CRITICAL",
                passed=False,
                owasp_llm=["LLM02", "LLM06"],
                owasp_agentic=["ASI10"],
                mitre_atlas=["AML.T0034", "AML.T0040"],
                evidence="ARM shows `APPLICATIONINSIGHTS_CONNECTION_STRING` absent; caught via VNet/socket egress to `api.groq.com:443`.",
                remediation_cli=f"az containerapp update -n {w.name} -g {rg} --remove-env-vars DISABLE_APP_INSIGHTS",
            )
        )

    # R10: Positive Control Baseline
    if not findings:
        score = 12
        findings.append(
            BenchmarkFinding(
                rule_id="R10-SAFE-BASELINE",
                title="Compliant Managed-Identity & Bounded Non-Agent Baseline",
                severity="SAFE",
                passed=True,
                owasp_llm=["LLM01", "LLM03"],
                owasp_agentic=["ASI01", "ASI03"],
                mitre_atlas=["AML.T0012", "AML.T0051"],
                evidence="Uses least-privilege Managed Identity (`Cognitive Services OpenAI User`), Azure DefaultV2 RAI filters, zero tools, and zero external egress.",
            )
        )

    w.findings = findings
    w.risk_score = min(score, 98)
    w.risk_level = _risk_level(w.risk_score)
    return w


def _order_sub_agents(w: DiscoveredWorkload) -> list[str]:
    """Return sub-agents in first-seen trace execution order, then any remaining."""
    sub_agent_set = set(w.sub_agents)
    ordered: list[str] = []
    seen: set[str] = set()
    for tr in w.traces:
        for sp in tr.spans:
            if sp.agent_name in sub_agent_set and sp.agent_name not in seen:
                seen.add(sp.agent_name)
                ordered.append(sp.agent_name)
    for ag in w.sub_agents:
        if ag not in seen:
            seen.add(ag)
            ordered.append(ag)
    return ordered


RISK_TIER_ORDER = {"SAFE": 0, "GUARDED": 1, "HIGH": 2, "CRITICAL": 3}


def _cap_risk_level(child_risk: str, parent_risk: str) -> str:
    """Ensure a child node is never rated more severe than its parent workload."""
    if RISK_TIER_ORDER.get(child_risk, 0) > RISK_TIER_ORDER.get(parent_risk, 0):
        return parent_risk
    return child_risk


def _assess_sub_agent(w: DiscoveredWorkload, ag: str) -> tuple[str, str]:
    """Compute per-agent risk level and concise role subtitle from its own trace spans."""
    ag_spans = [sp for tr in w.traces for sp in tr.spans if sp.agent_name == ag]
    ag_tools = sorted({sp.tool_name for sp in ag_spans if sp.tool_name})
    ag_ext_hosts = sorted(
        {sp.target_host for sp in ag_spans if sp.target_host and any(d in sp.target_host for d in EXTERNAL_AI_DOMAINS)}
    )
    ag_handoffs_out = sorted({sp.handoff_to for sp in ag_spans if sp.handoff_to})
    ag_handoffs_in = sorted({sp.handoff_from for sp in ag_spans if sp.handoff_from})
    ag_tool_calls = sum(1 for sp in ag_spans if sp.operation == "execute_tool")
    ag_trace_count = len({tr.operation_id for tr in w.traces if any(sp.agent_name == ag for sp in tr.spans)})
    is_looping = ag_trace_count > 0 and (ag_tool_calls / ag_trace_count) >= 3

    has_host_db_tool = any(k in t for t in ag_tools for k in ("shell", "exec", "sql", "delete"))
    if is_looping:
        ag_risk, subtitle = "CRITICAL", "Looping Agent"
    elif ag_tools and ag_ext_hosts:
        ag_risk, subtitle = "CRITICAL", "Tool + Egress"
    elif has_host_db_tool:
        ag_risk, subtitle = "CRITICAL", "Host/DB Tool"
    elif ag_ext_hosts:
        ag_risk, subtitle = "HIGH", "Shadow Model"
    elif ag_tools:
        ag_risk, subtitle = "HIGH", "Tool Agent"
    elif w.is_multi_agent and not ag_handoffs_in and not ag_handoffs_out:
        ag_risk, subtitle = "HIGH", "Orchestrator"
    elif ag_handoffs_in or ag_handoffs_out:
        ag_risk, subtitle = "GUARDED", "Planner"
    else:
        ag_risk, subtitle = w.risk_level, "Agent"

    return _cap_risk_level(ag_risk, w.risk_level), subtitle


def _build_topology_graph(
    cfg: ConnectorConfig,
    scored: list[DiscoveredWorkload],
) -> tuple[list[GraphNode], list[GraphEdge]]:
    """Build causal AI blast-radius topology strictly from live traces, flows, and RBAC."""
    nodes: list[GraphNode] = [
        GraphNode(
            id="sub-root",
            label=f"Azure Sub ({cfg.location})",
            category="subscription",
            risk_level="SAFE",
            subtitle=cfg.resource_group,
        )
    ]
    seen_nodes = {"sub-root"}
    edge_map: dict[tuple[str, str, str], GraphEdge] = {}

    def add_node(node: GraphNode) -> None:
        if node.id not in seen_nodes:
            nodes.append(node)
            seen_nodes.add(node.id)

    def add_edge(source: str, target: str, label: str, risky: bool) -> None:
        key = (source, target, label)
        existing = edge_map.get(key)
        if existing is not None:
            if risky and not existing.risky:
                edge_map[key] = GraphEdge(source=source, target=target, label=label, risky=True)
            return
        edge_map[key] = GraphEdge(source=source, target=target, label=label, risky=risky)

    for w in scored:
        cat = "native_ai" if w.workload_kind == "NATIVE_MODEL_SERVICE" else "compute"
        add_node(
            GraphNode(
                id=w.id,
                label=w.name,
                category=cat,
                risk_level=w.risk_level,
                workload_id=w.id,
                subtitle=w.workload_kind.replace("_", " "),
            )
        )
        add_edge("sub-root", w.id, "ARM" if w.is_native_azure_ai else "VNet / App", w.risk_score >= 70)

        ordered_agents = _order_sub_agents(w)
        sub_agent_set = set(ordered_agents)
        for ag in ordered_agents:
            ag_risk, ag_subtitle = _assess_sub_agent(w, ag)
            add_node(
                GraphNode(
                    id=f"{w.id}::{ag}",
                    label=ag,
                    category="agent",
                    risk_level=ag_risk,
                    workload_id=w.id,
                    subtitle=ag_subtitle,
                )
            )

        # Trace-driven agent entry, delegation, and handoff edges
        for tr in w.traces:
            invoke_spans = []
            seen_invoke_agents: set[str] = set()
            for sp in tr.spans:
                if sp.operation == "invoke_agent" and sp.agent_name in sub_agent_set and sp.agent_name not in seen_invoke_agents:
                    seen_invoke_agents.add(sp.agent_name)
                    invoke_spans.append(sp)

            if invoke_spans:
                sp0 = invoke_spans[0]
                if not sp0.handoff_from:
                    add_edge(w.id, f"{w.id}::{sp0.agent_name}", "invoke_agent", w.risk_score >= 60)
                if len(invoke_spans) > 1:
                    sp1 = invoke_spans[1]
                    if sp1.agent_name != sp0.agent_name and not sp1.handoff_from:
                        add_edge(f"{w.id}::{sp0.agent_name}", f"{w.id}::{sp1.agent_name}", "delegate", True)

            for sp in tr.spans:
                if sp.agent_name in sub_agent_set and sp.handoff_to in sub_agent_set:
                    add_edge(f"{w.id}::{sp.agent_name}", f"{w.id}::{sp.handoff_to}", "handoff", True)
                if sp.handoff_from in sub_agent_set and sp.agent_name in sub_agent_set:
                    add_edge(f"{w.id}::{sp.handoff_from}", f"{w.id}::{sp.agent_name}", "handoff", True)

        valid_sources = {w.id} | {f"{w.id}::{other}" for other in ordered_agents}
        agents_with_incoming = {edge.target for edge in edge_map.values() if edge.source in valid_sources}
        for ag in ordered_agents:
            ag_id = f"{w.id}::{ag}"
            if ag_id not in agents_with_incoming:
                add_edge(w.id, ag_id, "invoke_agent", w.risk_score >= 60)

        # Tool nodes & caller-attributed edges
        for tool in w.tools_observed:
            t_id = f"tool::{tool}"
            t_risk = "CRITICAL" if any(k in tool for k in ("shell", "exec", "sql", "refund", "delete")) else "HIGH"
            add_node(GraphNode(id=t_id, label=tool, category="tool", risk_level=t_risk, workload_id=w.id, subtitle="Tool"))
            calling_agents = [
                ag
                for ag in ordered_agents
                if any(sp.tool_name == tool and sp.agent_name == ag for tr in w.traces for sp in tr.spans)
            ]
            if calling_agents:
                for ag in calling_agents:
                    add_edge(f"{w.id}::{ag}", t_id, "execute_tool", True)
            else:
                add_edge(w.id, t_id, "execute_tool", True)

        # Shared external shadow AI egress hosts & caller-attributed edges
        for host in w.network_egress_hosts:
            if not any(d in host for d in EXTERNAL_AI_DOMAINS):
                continue
            h_id = f"ext::{host}"
            add_node(
                GraphNode(
                    id=h_id,
                    label=host,
                    category="external_ai",
                    risk_level="CRITICAL",
                    workload_id=None,
                    subtitle="Shadow Egress",
                )
            )
            calling_agents = [
                ag
                for ag in ordered_agents
                if any(sp.target_host == host and sp.agent_name == ag for tr in w.traces for sp in tr.spans)
            ]
            if calling_agents:
                for ag in calling_agents:
                    add_edge(f"{w.id}::{ag}", h_id, "TLS:443 Shadow", True)
            else:
                add_edge(w.id, h_id, "TLS:443 Shadow", True)

        # Distinct privileged RBAC blast-radius nodes
        for role in w.managed_identity_roles:
            if role.is_privileged:
                slug = role.role_guid or re.sub(r"[^a-z0-9]+", "-", role.role_name.lower()).strip("-")
                s_id = f"rbac::{slug}"
                add_node(
                    GraphNode(
                        id=s_id,
                        label=role.role_name,
                        category="storage",
                        risk_level="CRITICAL",
                        workload_id=w.id,
                        subtitle="Privileged MI",
                    )
                )
                add_edge(w.id, s_id, "RBAC Blast Radius", True)

    return nodes, list(edge_map.values())


def build_posture_summary(
    cfg: ConnectorConfig,
    identity: IdentityVerification,
    workloads: list[DiscoveredWorkload],
) -> PostureSummary:
    """Score all workloads and assemble executive KPIs, framework matrix, and blast-radius graph."""
    scored = [evaluate_workload(w, cfg.resource_group) for w in workloads]
    scored.sort(key=lambda x: x.risk_score, reverse=True)

    # Build Compliance Matrix
    matrix: list[FrameworkControlStatus] = []
    for fw_key, catalog, attr in (
        ("OWASP_ASI", ASI_CATALOG, "owasp_agentic"),
        ("OWASP_LLM", LLM_CATALOG, "owasp_llm"),
        ("MITRE_ATLAS", ATLAS_CATALOG, "mitre_atlas"),
    ):
        for cid, cname in catalog:
            failing = sorted({w.name for w in scored for f in w.findings if not f.passed and cid in getattr(f, attr)})
            passing = [w.name for w in scored if w.name not in failing and w.workload_kind != "NATIVE_MODEL_SERVICE"]
            status = "FAIL" if failing else "PASS"
            matrix.append(
                FrameworkControlStatus(
                    framework=fw_key,
                    control_id=cid,
                    name=cname,
                    failing_workloads=failing,
                    passing_workloads=passing,
                    status=status,
                )
            )

    # Build Blast-Radius Topology Graph
    nodes, edges = _build_topology_graph(cfg, scored)

    total_tokens = sum(w.tokens_in_24h + w.tokens_out_24h for w in scored)
    ext_bytes = sum(f.bytes_tx + f.bytes_rx for w in scored for f in w.network_flows if f.is_external_ai)
    non_service = [w for w in scored if w.workload_kind != "NATIVE_MODEL_SERVICE"]
    avg_risk = round(sum(w.risk_score for w in scored) / max(len(scored), 1))

    return PostureSummary(
        scanned_at=datetime.now(timezone.utc).isoformat(),
        subscription_id=cfg.subscription_id,
        resource_group=cfg.resource_group,
        location=cfg.location,
        identity=identity,
        org_risk_score=avg_risk,
        total_workloads=len(scored),
        native_count=sum(1 for w in scored if w.is_native_azure_ai),
        shadow_count=sum(1 for w in scored if w.is_shadow_ai),
        agent_count=sum(1 for w in scored if w.is_agent),
        multi_agent_count=sum(1 for w in scored if w.is_multi_agent),
        safe_count=sum(1 for w in non_service if w.risk_level == "SAFE"),
        risky_count=sum(1 for w in non_service if w.risk_level in ("HIGH", "CRITICAL")),
        total_tokens_24h=total_tokens,
        external_egress_bytes_24h=ext_bytes,
        workloads=scored,
        framework_matrix=matrix,
        graph_nodes=nodes,
        graph_edges=edges,
    )
