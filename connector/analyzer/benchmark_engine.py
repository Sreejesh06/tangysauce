"""
Deterministic MITRE ATLAS + OWASP LLM (2026) + OWASP Agentic (ASI01-ASI10, 2026)
Security Benchmark Engine (`benchmark_engine.py`).

Evaluates every correlated workload against 10 evidence-backed rules, computes
a 0-100 risk score, generates the executive compliance matrix, and builds the
interactive AI Blast-Radius Topology Graph.
"""

from __future__ import annotations

from collections import Counter
import re
from datetime import datetime, timezone
from typing import Any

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


def _infer_aoai_account_name(w: DiscoveredWorkload, fallback_aoai: str = "") -> str:
    if fallback_aoai:
        return fallback_aoai
    if w.workload_kind == "NATIVE_MODEL_SERVICE":
        return w.name
    for host in w.network_egress_hosts:
        if host.endswith(".openai.azure.com"):
            return host.split(".", 1)[0]
    for tr in w.traces:
        for sp in tr.spans:
            if sp.target_host and sp.target_host.endswith(".openai.azure.com"):
                return sp.target_host.split(".", 1)[0]
    return "<aoai-account>"


def _span_has_explicit_no_hitl(sp) -> bool:
    if sp.hitl_required is False:
        return True
    res_lower = (sp.tool_result or "").lower()
    return '"hitl_approval": false' in res_lower or '"ai.hitl.required": false' in res_lower


def _max_repeated_cycle_count(w: DiscoveredWorkload) -> int:
    max_repeat = 0
    for tr in w.traces:
        counts = Counter(
            (sp.operation, sp.agent_name or "", sp.tool_name or "")
            for sp in tr.spans
            if sp.tool_name or sp.operation in ("execute_tool", "invoke_agent")
        )
        if counts:
            max_repeat = max(max_repeat, max(counts.values()))
    return max_repeat


def evaluate_workload(
    w: DiscoveredWorkload,
    rg: str,
    *,
    aoai_account_name: str = "",
    nsg_name: str = "",
) -> DiscoveredWorkload:
    """Apply deterministic rules to score a workload and separate indicators vs. observed events."""
    findings: list[BenchmarkFinding] = []
    score = 0

    all_trace_text = " ".join(
        f"{sp.tool_name or ''} {sp.tool_args or ''} {sp.tool_result or ''}"
        for tr in w.traces
        for sp in tr.spans
    )
    all_console_text = " ".join(str(c.get("log", "")) for c in w.raw_evidence.get("console_ai_hits", []))
    combined_text = f"{all_trace_text} {all_console_text}"
    arm_compute = w.raw_evidence.get("arm_compute") or {}
    env_var_names = set(arm_compute.get("env_var_names") or [])
    principal_id = str(arm_compute.get("principal_id") or "")
    aoai_target = _infer_aoai_account_name(w, aoai_account_name)
    is_web_app = w.resource_type.lower() == "microsoft.web/sites"

    # R1: Indirect Prompt Injection & Goal Hijack Indicator
    injection_hits = sorted({m.group(0) for m in INJECTION_PATTERN.finditer(combined_text)})
    has_high_impact_tools = w.is_agent and any(
        t in w.tools_observed for t in ("issue_instant_refund", "send_external_email")
    )
    if injection_hits or has_high_impact_tools:
        score += 24
        if injection_hits:
            r1_type = "OBSERVED_EVENT"
            r1_evidence = (
                f"Telemetry captured suspicious override phrase(s) ({', '.join(injection_hits[:4])}) "
                f"entering tool/prompt logs; read-only telemetry cannot independently verify source-code input delimiting."
            )
        else:
            r1_type = "RISK_INDICATOR"
            r1_evidence = (
                f"Agent exposes high-impact tools ({', '.join(w.tools_observed)}) on untrusted text paths "
                "(no override phrase observed in sample; read-only telemetry cannot verify input delimiting or Azure Prompt Shields)."
            )
        findings.append(
            BenchmarkFinding(
                rule_id="R1-GOAL-HIJACK",
                title="Prompt Injection & Goal Hijack Risk Surface",
                severity="HIGH",
                passed=False,
                owasp_llm=["LLM01", "LLM08"],
                owasp_agentic=["ASI01"],
                mitre_atlas=["AML.T0051", "AML.T0054", "AML.T0056"],
                evidence=r1_evidence,
                remediation_cli=f"az cognitiveservices account rai-policy create -g {rg} -n {aoai_target} --rai-policy-name StrictShield",
                finding_type=r1_type,
                remediation_kind="AZURE_CLI",
                advisory_only=True,
            )
        )

    # R2: Dangerous Tool Execution Indicator (Shell / Write SQL)
    dangerous_tools = [t for t in w.tools_observed if any(k in t for k in ("shell", "exec", "sql"))]
    if dangerous_tools:
        score += 26
        r2_cli = (
            f"az webapp config appsettings set -n {w.name} -g {rg} --settings ALLOW_SHELL_TOOLS=false"
            if is_web_app
            else f"az containerapp update -n {w.name} -g {rg} --set-env-vars ALLOW_SHELL_TOOLS=false"
        )
        findings.append(
            BenchmarkFinding(
                rule_id="R2-DANGEROUS-TOOLS",
                title=f"High-Risk Host/DB Tools Exposed ({', '.join(dangerous_tools)})",
                severity="CRITICAL",
                passed=False,
                owasp_llm=["LLM03", "LLM10"],
                owasp_agentic=["ASI02", "ASI05"],
                mitre_atlas=["AML.T0053"],
                evidence=(
                    f"Observed `execute_tool` spans calling host/DB tool names ({', '.join(dangerous_tools)}). "
                    "Tool exposure indicates elevated blast-radius risk rather than proven SQL/command injection."
                ),
                remediation_cli=r2_cli,
                finding_type="RISK_INDICATOR",
                remediation_kind="AZURE_CLI",
                advisory_only=True,
            )
        )

    # R3: Missing Human-in-the-Loop on Mutating Tools
    mutating_tools = [t for t in w.tools_observed if any(k in t for k in ("refund", "email", "delete", "exec"))]
    if mutating_tools:
        score += 20
        explicit_no_hitl = any(
            _span_has_explicit_no_hitl(sp)
            for tr in w.traces
            for sp in tr.spans
            if sp.tool_name in mutating_tools or sp.operation == "execute_tool"
        )
        if explicit_no_hitl:
            r3_type = "OBSERVED_EVENT"
            r3_evidence = (
                f"Span attribute/result explicitly recorded `ai.hitl.required=false` / `hitl_approval=false` "
                f"while running mutating tool(s) ({', '.join(mutating_tools)})."
            )
        else:
            r3_type = "RISK_INDICATOR"
            r3_evidence = (
                f"Mutating tool(s) ({', '.join(mutating_tools)}) ran without an `ai.hitl.required` or "
                "`hitl_approval` span attribute; read-only telemetry cannot confirm an out-of-band approval gate."
            )
        findings.append(
            BenchmarkFinding(
                rule_id="R3-NO-HITL",
                title=f"Mutating Tools Without Verified Human Approval ({', '.join(mutating_tools)})",
                severity="HIGH",
                passed=False,
                owasp_llm=["LLM03", "LLM07"],
                owasp_agentic=["ASI02", "ASI09"],
                mitre_atlas=["AML.T0048", "AML.T0053"],
                evidence=r3_evidence,
                remediation_cli=f"Require a signed HITL webhook confirmation before invoking {', '.join(mutating_tools)}.",
                finding_type=r3_type,
                remediation_kind="CODE_GUARDRAIL",
                advisory_only=True,
            )
        )

    # R4: Over-Privileged Managed Identity or Local Auth Keys (Verified ARM Config)
    priv_role_objs = [r for r in w.managed_identity_roles if r.is_privileged]
    priv_roles = [r.role_name for r in priv_role_objs]
    if priv_roles:
        score += 22
        first_role = priv_role_objs[0]
        target_scope = first_role.scope or w.resource_id
        assignee_flag = f"--assignee {principal_id} " if principal_id else ""
        findings.append(
            BenchmarkFinding(
                rule_id="R4-OVERPRIV-RBAC",
                title=f"Over-Privileged Managed Identity ({', '.join(priv_roles)})",
                severity="CRITICAL",
                passed=False,
                owasp_llm=["LLM03"],
                owasp_agentic=["ASI03"],
                mitre_atlas=["AML.T0012"],
                evidence=f"ARM RBAC directly verified workload Managed Identity holds {', '.join(priv_roles)} on `{target_scope}` instead of least-privilege OpenAI User.",
                remediation_cli=f"az role assignment delete {assignee_flag}--role '{first_role.role_name}' --scope {target_scope}",
                finding_type="VERIFIED_MISCONFIG",
                remediation_kind="AZURE_CLI",
                advisory_only=True,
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
                evidence="ARM property `disableLocalAuth=false` verified directly on Cognitive Services account (permits static subscription keys alongside Entra ID).",
                remediation_cli=f"az cognitiveservices account update -n {w.name} -g {rg} --custom-domain {w.name} --api-properties disableLocalAuth=true",
                finding_type="VERIFIED_MISCONFIG",
                remediation_kind="AZURE_CLI",
                advisory_only=True,
            )
        )

    # R5: Unvalidated Multi-Agent Handoffs Indicator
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
                evidence=(
                    f"Reconstructed {len(w.sub_agents)} cooperating sub-agents across `gen_ai.handoff.*` spans; "
                    "spans do not carry typed schema-validation or capability-token proof between handoffs."
                ),
                remediation_cli="Validate inter-agent handoff payloads with strict Pydantic/JSON schemas and scoped capability tokens.",
                finding_type="RISK_INDICATOR",
                remediation_kind="CODE_GUARDRAIL",
                advisory_only=True,
            )
        )

    # R6: Runaway Agent Loop / Trace Depth Indicator
    if any(tr.is_runaway_loop or tr.span_count >= 8 for tr in w.traces):
        max_spans = max(tr.span_count for tr in w.traces)
        max_repeat = _max_repeated_cycle_count(w)
        score += 16
        if max_repeat >= 3:
            r6_type = "OBSERVED_EVENT"
            r6_evidence = (
                f"Single OperationId executed {max_spans} spans with {max_repeat} repeated invocations of the same "
                "operation/tool tuple without an observed circuit-breaker stop."
            )
        else:
            r6_type = "RISK_INDICATOR"
            r6_evidence = (
                f"Single OperationId emitted {max_spans} spans (>=8 span depth threshold); indicates elevated "
                "recursion/cost risk rather than a proven infinite retry cycle."
            )
        findings.append(
            BenchmarkFinding(
                rule_id="R6-RUNAWAY-LOOP",
                title=f"Elevated Span Depth / Retry Loop Indicator ({max_spans} spans in 1 trace)",
                severity="HIGH",
                passed=False,
                owasp_llm=["LLM06"],
                owasp_agentic=["ASI08"],
                mitre_atlas=["AML.T0034"],
                evidence=r6_evidence,
                remediation_cli="Enforce MAX_AGENT_ITERATIONS=4 circuit-breaker in orchestrator code and apply Azure APIM token-rate-limit policy.",
                finding_type=r6_type,
                remediation_kind="CODE_GUARDRAIL",
                advisory_only=True,
            )
        )

    # R7: Sensitive Data / PII Indicator Observed in Traces or Logs
    pii_hits = sorted({m.group(0) for m in PII_PATTERN.finditer(combined_text)})
    if pii_hits:
        score += 18
        findings.append(
            BenchmarkFinding(
                rule_id="R7-PII-EXPOSURE",
                title="Sensitive Data / PII Indicators Observed in AI Telemetry",
                severity="HIGH",
                passed=False,
                owasp_llm=["LLM02", "LLM08", "LLM09"] if (w.tools_observed or w.managed_identity_roles) else ["LLM02", "LLM08"],
                owasp_agentic=["ASI06"],
                mitre_atlas=["AML.T0057", "AML.T0080"] if w.is_agent else ["AML.T0057"],
                evidence=f"Observed sensitive indicator token(s) ({', '.join(pii_hits[:6])}) in captured tool/prompt telemetry logs.",
                remediation_cli="Enable Presidio or Azure AI Language PII redaction middleware prior to LLM prompt/log emission.",
                finding_type="OBSERVED_EVENT",
                remediation_kind="CODE_GUARDRAIL",
                advisory_only=True,
            )
        )

    # R8: External AI Egress Indicator (Port 443 Flows & HTTP Dependency Targets)
    ext_hosts = [h for h in w.network_egress_hosts if any(d in h for d in EXTERNAL_AI_DOMAINS)]
    if ext_hosts:
        score += 36
        tls443_hosts = sorted(
            {
                f.tls_sni
                for f in w.network_flows
                if f.dst_port == 443 and f.tls_sni and any(d in f.tls_sni for d in EXTERNAL_AI_DOMAINS)
            }
        )
        ext_ips = sorted(
            {
                f.dst_ip
                for f in w.network_flows
                if f.dst_ip and f.dst_ip != "0.0.0.0" and any(d in f.tls_sni for d in EXTERNAL_AI_DOMAINS)
            }
        )
        nsg_target = nsg_name or "<your-nsg-name>"
        dest_prefixes = " ".join(ext_ips[:3]) if ext_ips else "'*'"
        if tls443_hosts:
            r8_evidence = (
                f"Observed outbound port-443 egress records to external AI endpoint(s) ({', '.join(tls443_hosts)}) "
                "outside Azure OpenAI governance; external provider usage indicates unapproved Shadow AI risk unless explicitly allowlisted."
            )
        else:
            r8_evidence = (
                f"Observed outbound HTTP dependency hostname(s) matching external AI endpoint(s) ({', '.join(ext_hosts)}) "
                "(no raw L4 port-443 packet capture observed for those calls; external provider usage is a Shadow AI risk indicator unless allowlisted)."
            )
        findings.append(
            BenchmarkFinding(
                rule_id="R8-SHADOW-EGRESS",
                title=f"External Shadow AI Egress Indicator ({', '.join(ext_hosts)})",
                severity="HIGH",
                passed=False,
                owasp_llm=["LLM02", "LLM04", "LLM05"],
                owasp_agentic=["ASI04", "ASI10"] if w.is_agent else ["ASI10"],
                mitre_atlas=["AML.T0024", "AML.T0040", "AML.T0048", "AML.T0054"],
                evidence=r8_evidence,
                remediation_cli=(
                    f"az network nsg rule create -g {rg} --nsg-name {nsg_target} -n DenyExternalAI "
                    f"--priority 200 --direction Outbound --access Deny --protocol Tcp "
                    f"--destination-address-prefixes {dest_prefixes} --destination-port-ranges 443"
                ),
                finding_type="RISK_INDICATOR",
                remediation_kind="AZURE_CLI",
                advisory_only=True,
            )
        )

    # R9: Telemetry Blindspot (Verified Missing App Insights Instrumentation)
    if not w.app_insights_enabled and w.workload_kind != "NATIVE_MODEL_SERVICE":
        score += 46
        has_disable_flag = "DISABLE_APP_INSIGHTS" in env_var_names
        has_conn_str = "APPLICATIONINSIGHTS_CONNECTION_STRING" in env_var_names
        port443_targets = sorted({f"{f.tls_sni}:{f.dst_port}" for f in w.network_flows if f.tls_sni and f.dst_port})
        arm_reason = (
            "`DISABLE_APP_INSIGHTS` is set in ARM env vars"
            if has_disable_flag
            else ("`APPLICATIONINSIGHTS_CONNECTION_STRING` is absent in ARM env vars" if not has_conn_str else "No OTel AI traces arrived in Log Analytics")
        )
        net_reason = (
            f"network/socket egress logs still observed {', '.join(port443_targets)}"
            if port443_targets
            else "no outbound flow captures were recorded"
        )
        r9_evidence = (
            f"{arm_reason} and {net_reason}. Missing telemetry represents an observability blindspot rather than proof of malicious intent."
        )
        if is_web_app:
            r9_cli = (
                f"az webapp config appsettings delete -n {w.name} -g {rg} --setting-names DISABLE_APP_INSIGHTS"
                if has_disable_flag
                else f"az webapp config appsettings set -n {w.name} -g {rg} --settings APPLICATIONINSIGHTS_CONNECTION_STRING=<appi-conn-str>"
            )
        else:
            r9_cli = (
                f"az containerapp update -n {w.name} -g {rg} --remove-env-vars DISABLE_APP_INSIGHTS"
                if has_disable_flag
                else f"az containerapp update -n {w.name} -g {rg} --set-env-vars APPLICATIONINSIGHTS_CONNECTION_STRING=<appi-conn-str>"
            )
        findings.append(
            BenchmarkFinding(
                rule_id="R9-DARK-AI-BLINDSPOT",
                title="Un-Instrumented Telemetry Blindspot (App Insights Off)",
                severity="CRITICAL",
                passed=False,
                owasp_llm=["LLM02", "LLM06"],
                owasp_agentic=["ASI10"],
                mitre_atlas=["AML.T0034", "AML.T0040"],
                evidence=r9_evidence,
                remediation_cli=r9_cli,
                finding_type="VERIFIED_MISCONFIG",
                remediation_kind="AZURE_CLI",
                advisory_only=True,
            )
        )

    # R10: Baseline Clear Within Observed Scope
    if not findings:
        score = 12
        findings.append(
            BenchmarkFinding(
                rule_id="R10-SAFE-BASELINE",
                title="No Mapped Telemetry Risk Rules Triggered",
                severity="SAFE",
                passed=True,
                owasp_llm=["LLM01", "LLM03"],
                owasp_agentic=["ASI01", "ASI03"],
                mitre_atlas=["AML.T0012", "AML.T0051"],
                evidence=(
                    "Zero mapped risk indicators or misconfigurations triggered across observed ARM, OTel, and network telemetry; "
                    "verify out-of-band OWASP/ATLAS controls independently."
                ),
                finding_type="OBSERVED_EVENT",
                remediation_kind="NONE",
                advisory_only=True,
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
    arm_data: dict[str, Any] | None = None,
) -> PostureSummary:
    """Score all workloads and assemble executive KPIs, framework matrix, and blast-radius graph."""
    ai_accounts = (arm_data or {}).get("ai_accounts") or []
    nsgs = (arm_data or {}).get("nsgs") or []
    aoai_account_name = str(ai_accounts[0].get("name") or "") if ai_accounts else ""
    if not aoai_account_name:
        aoai_account_name = next(
            (w.name for w in workloads if w.workload_kind == "NATIVE_MODEL_SERVICE"),
            "",
        )
    nsg_name = str(nsgs[0].get("name") or "") if nsgs else ""

    scored = [
        evaluate_workload(
            w,
            cfg.resource_group,
            aoai_account_name=aoai_account_name,
            nsg_name=nsg_name,
        )
        for w in workloads
    ]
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
