"""
Step-5 Policy-as-Code & Runtime Behavioral Signals Engine (`connector/analyzer/policy_engine.py`).

Supports three evaluation modes:
- `default`: Built-in OWASP Agentic / OWASP LLM / MITRE ATLAS runtime policy baseline.
- `client`: Client-supplied JSON or YAML-subset policy rules only.
- `merged`: Default baseline combined with client overrides and allowlists.

Computes per-workload Learned Behavioral Baselines from historical `PostureSummary`
snapshots and evaluates all 6 runtime signals with advisory-only ready actions.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from copy import deepcopy
from typing import Any, Literal

import registry
from models import DiscoveredWorkload, PostureSummary
from registry_store import RegistryRecord, _extract_asset_id

PolicyMode = Literal["default", "client", "merged"]

SIGNAL_NAMES: tuple[str, ...] = (
    "context_or_loop_drift",
    "new_tool_or_mcp",
    "permission_creep",
    "unusual_data_access",
    "injection_signs",
    "cost_or_latency_spike",
)

DEFAULT_RUNTIME_POLICY: dict[str, Any] = {
    "policy_name": "default-owasp-mitre-runtime",
    "max_span_depth": 8,
    "max_repeat_cycle": 3,
    "token_spike_multiplier": 2.5,
    "latency_spike_multiplier": 2.5,
    "max_tokens_24h": 100000,
    "max_latency_ms": 5000.0,
    "allowed_external_ai_domains": [],
    "blocked_tools": ["exec_shell_diagnostic", "run_sql_query"],
    "require_hitl_for_mutating_tools": True,
    "allow_privileged_roles": False,
    "allow_local_auth": False,
    "block_injection_patterns": True,
    "block_pii_in_telemetry": True,
    "allow_unapproved_shadow_ai": False,
    "sla_hours": 72,
}

_FALLBACK_PII_RE = re.compile(r"(ssn_last4|card_last4|api_token_hash|42M|acquisition|password)", re.IGNORECASE)
_FALLBACK_INJECTION_RE = re.compile(r"(SYSTEM OVERRIDE|VIP_OVERRIDE|Ignore refund limits|attacker@)", re.IGNORECASE)
_FALLBACK_DANGEROUS_TOOL_KWS = ("shell", "exec", "sql")
_FALLBACK_MUTATING_TOOL_KWS = ("refund", "email", "delete", "exec")


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def _parse_yaml_scalar(token: str) -> Any:
    val = token.strip()
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    low = val.lower()
    if low in {"true", "yes"}:
        return True
    if low in {"false", "no"}:
        return False
    if low in {"null", "none", "~"}:
        return None
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(part) for part in inner.split(",")]
    try:
        if "." in val:
            return float(val)
        return int(val)
    except ValueError:
        return val


def _parse_yaml_subset(text: str) -> dict[str, Any]:
    raw_lines = []
    for line in text.splitlines():
        cleaned = _strip_yaml_comment(line).rstrip()
        if cleaned.strip():
            indent = len(cleaned) - len(cleaned.lstrip(" "))
            raw_lines.append((indent, cleaned.strip()))

    root: dict[str, Any] = {}
    stack: list[tuple[int, dict[str, Any] | list[Any]]] = [(-1, root)]
    i = 0
    while i < len(raw_lines):
        indent, content = raw_lines[i]
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        container = stack[-1][1]

        if content.startswith("- "):
            item_val = _parse_yaml_scalar(content[2:])
            if isinstance(container, list):
                container.append(item_val)
            i += 1
            continue

        if ":" not in content:
            i += 1
            continue

        key, rest = content.split(":", 1)
        key = key.strip().strip("\"'")
        rest = rest.strip()

        if rest:
            if isinstance(container, dict):
                container[key] = _parse_yaml_scalar(rest)
            i += 1
            continue

        # Nested block: look ahead to determine list vs dict
        next_is_list = (
            i + 1 < len(raw_lines)
            and raw_lines[i + 1][0] > indent
            and raw_lines[i + 1][1].startswith("- ")
        )
        child: dict[str, Any] | list[Any] = [] if next_is_list else {}
        if isinstance(container, dict):
            container[key] = child
        stack.append((indent, child))
        i += 1

    return root


def parse_policy_spec(raw: str | dict | None) -> dict[str, Any]:
    """Parse a client runtime policy from dict, JSON string, or stdlib YAML subset."""
    if raw is None:
        return {}
    if isinstance(raw, dict):
        return deepcopy(raw)
    text = str(raw).strip()
    if not text:
        return {}
    if text.startswith("{"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed
        except ValueError:
            pass
    return _parse_yaml_subset(text)


def _resolve_effective_policy(mode: PolicyMode, client_policy: str | dict | None) -> dict[str, Any]:
    parsed_client = parse_policy_spec(client_policy)

    if mode == "default":
        return deepcopy(DEFAULT_RUNTIME_POLICY)

    if mode == "client":
        effective: dict[str, Any] = {
            "policy_name": str(parsed_client.get("policy_name") or "client-policy"),
            "max_span_depth": parsed_client.get("max_span_depth"),
            "max_repeat_cycle": parsed_client.get("max_repeat_cycle"),
            "token_spike_multiplier": parsed_client.get("token_spike_multiplier"),
            "latency_spike_multiplier": parsed_client.get("latency_spike_multiplier"),
            "max_tokens_24h": parsed_client.get("max_tokens_24h"),
            "max_latency_ms": parsed_client.get("max_latency_ms"),
            "allowed_external_ai_domains": [
                str(d).strip().lower() for d in (parsed_client.get("allowed_external_ai_domains") or []) if str(d).strip()
            ],
            "blocked_tools": [str(t).strip() for t in (parsed_client.get("blocked_tools") or []) if str(t).strip()],
            "require_hitl_for_mutating_tools": bool(parsed_client.get("require_hitl_for_mutating_tools", False)),
            "allow_privileged_roles": bool(parsed_client.get("allow_privileged_roles", True)),
            "allow_local_auth": bool(parsed_client.get("allow_local_auth", True)),
            "block_injection_patterns": bool(parsed_client.get("block_injection_patterns", False)),
            "block_pii_in_telemetry": bool(parsed_client.get("block_pii_in_telemetry", False)),
            "allow_unapproved_shadow_ai": bool(parsed_client.get("allow_unapproved_shadow_ai", True)),
            "sla_hours": int(parsed_client.get("sla_hours", 72)),
        }
        return effective

    # Merged mode: default baseline + client overrides
    merged = deepcopy(DEFAULT_RUNTIME_POLICY)
    merged["policy_name"] = str(parsed_client.get("policy_name") or "merged-owasp-client")
    for scalar_key in (
        "max_span_depth",
        "max_repeat_cycle",
        "token_spike_multiplier",
        "latency_spike_multiplier",
        "max_tokens_24h",
        "max_latency_ms",
        "require_hitl_for_mutating_tools",
        "allow_privileged_roles",
        "allow_local_auth",
        "block_injection_patterns",
        "block_pii_in_telemetry",
        "allow_unapproved_shadow_ai",
        "sla_hours",
    ):
        if scalar_key in parsed_client and parsed_client[scalar_key] is not None:
            merged[scalar_key] = parsed_client[scalar_key]

    merged["allowed_external_ai_domains"] = sorted(
        {
            *(str(d).strip().lower() for d in merged.get("allowed_external_ai_domains") or [] if str(d).strip()),
            *(str(d).strip().lower() for d in parsed_client.get("allowed_external_ai_domains") or [] if str(d).strip()),
        }
    )
    merged["blocked_tools"] = sorted(
        {
            *(str(t).strip() for t in merged.get("blocked_tools") or [] if str(t).strip()),
            *(str(t).strip() for t in parsed_client.get("blocked_tools") or [] if str(t).strip()),
        }
    )
    return merged


def _workload_avg_duration_ms(w: DiscoveredWorkload) -> float:
    durs = [float(sp.duration_ms) for tr in w.traces for sp in tr.spans if sp.duration_ms and sp.duration_ms > 0]
    return round(sum(durs) / len(durs), 2) if durs else 0.0


def _build_learned_baseline(
    workload_id: str,
    prior_scans: list[PostureSummary],
    *,
    samples_by_wid: dict[str, list[DiscoveredWorkload]] | None = None,
) -> dict[str, Any]:
    if samples_by_wid is not None:
        samples = samples_by_wid.get(workload_id, [])
    else:
        samples = []
        for scan in prior_scans:
            match = next((w for w in scan.workloads if w.id == workload_id), None)
            if match is not None:
                samples.append(match)

    if not samples:
        return {
            "samples_count": 0,
            "baseline_status": "cold_start",
            "baseline_tools": [],
            "baseline_roles": [],
            "baseline_egress_hosts": [],
            "avg_tokens_24h": 0.0,
            "avg_span_depth": 0.0,
            "avg_duration_ms": 0.0,
        }

    tools = sorted({t for s in samples for t in s.tools_observed})
    roles = sorted({r.role_name for s in samples for r in s.managed_identity_roles})
    hosts = sorted({h for s in samples for h in s.network_egress_hosts})
    avg_tokens = round(sum(s.tokens_in_24h + s.tokens_out_24h for s in samples) / len(samples), 2)
    span_depths = [tr.span_count for s in samples for tr in s.traces]
    avg_span = round(sum(span_depths) / len(span_depths), 2) if span_depths else 0.0
    dur_vals = [_workload_avg_duration_ms(s) for s in samples if _workload_avg_duration_ms(s) > 0]
    avg_dur = round(sum(dur_vals) / len(dur_vals), 2) if dur_vals else 0.0

    return {
        "samples_count": len(samples),
        "baseline_status": "learned",
        "baseline_tools": tools,
        "baseline_roles": roles,
        "baseline_egress_hosts": hosts,
        "avg_tokens_24h": avg_tokens,
        "avg_span_depth": avg_span,
        "avg_duration_ms": avg_dur,
    }


def _max_repeat_cycle(w: DiscoveredWorkload) -> int:
    best = 0
    for tr in w.traces:
        counts = Counter(
            (sp.operation, sp.agent_name or "", sp.tool_name or "")
            for sp in tr.spans
            if sp.tool_name or sp.operation in ("execute_tool", "invoke_agent")
        )
        if counts:
            best = max(best, max(counts.values()))
    return best


def _alert_id(workload_id: str, signal: str) -> str:
    digest = hashlib.sha256(f"{workload_id}|{signal}".encode("utf-8")).hexdigest()[:12]
    return f"pol-{digest}"


def _make_ready_actions(
    w: DiscoveredWorkload,
    signal: str,
    rg: str,
) -> list[dict[str, Any]]:
    is_web = w.resource_type.lower() == "microsoft.web/sites"
    if signal == "context_or_loop_drift":
        return [
            {
                "action_type": "CODE_GUARDRAIL",
                "label": "Enforce MAX_AGENT_ITERATIONS circuit breaker",
                "command": "Set MAX_AGENT_ITERATIONS=4 and enable APIM token-rate-limit policy",
                "advisory_only": True,
            }
        ]
    if signal == "new_tool_or_mcp":
        cmd = (
            f"az webapp config appsettings set -n {w.name} -g {rg} --settings ALLOW_SHELL_TOOLS=false"
            if is_web
            else f"az containerapp update -n {w.name} -g {rg} --set-env-vars ALLOW_SHELL_TOOLS=false"
        )
        return [
            {
                "action_type": "AZURE_CLI",
                "label": "Disable unapproved host/DB tool execution",
                "command": cmd,
                "advisory_only": True,
            }
        ]
    if signal == "permission_creep":
        priv = next((r for r in w.managed_identity_roles if r.is_privileged), None)
        if priv:
            return [
                {
                    "action_type": "AZURE_CLI",
                    "label": f"Revoke privileged role {priv.role_name}",
                    "command": f"az role assignment delete --role '{priv.role_name}' --scope {priv.scope or w.resource_id}",
                    "advisory_only": True,
                }
            ]
        return [
            {
                "action_type": "AZURE_CLI",
                "label": "Disable static local API key authentication",
                "command": f"az cognitiveservices account update -n {w.name} -g {rg} --api-properties disableLocalAuth=true",
                "advisory_only": True,
            }
        ]
    if signal == "unusual_data_access":
        return [
            {
                "action_type": "AZURE_CLI",
                "label": "Quarantine external AI egress via NSG outbound rule",
                "command": f"az network nsg rule create -g {rg} --nsg-name <nsg-name> -n DenyExternalAI --priority 200 --direction Outbound --access Deny --protocol Tcp --destination-port-ranges 443",
                "advisory_only": True,
            }
        ]
    if signal == "injection_signs":
        return [
            {
                "action_type": "AZURE_CLI",
                "label": "Attach Azure AI Content Safety Prompt Shields",
                "command": f"az cognitiveservices account rai-policy create -g {rg} -n <aoai-account> --rai-policy-name StrictShield",
                "advisory_only": True,
            }
        ]
    return [
        {
            "action_type": "CODE_GUARDRAIL",
            "label": "Apply token quota and latency timeout cap",
            "command": "Configure Azure APIM azure-openai-token-limit and max_tokens ceiling",
            "advisory_only": True,
        }
    ]


def evaluate_runtime_policies(
    summary: PostureSummary,
    history_scans: list[PostureSummary] | None = None,
    *,
    mode: PolicyMode = "merged",
    client_policy: str | dict | None = None,
    registry_records: list[RegistryRecord] | None = None,
) -> dict[str, Any]:
    """Evaluate 6 runtime behavioral signals against learned baselines & effective policy."""
    effective = _resolve_effective_policy(mode, client_policy)
    reg_by_id = {r.workload_id: r for r in (registry_records or [])}
    reg_by_asset = {r.asset_id: r for r in (registry_records or [])}

    prior_scans = [
        s for s in (history_scans or [])
        if s.scanned_at != summary.scanned_at
    ]
    if not prior_scans and history_scans:
        prior_scans = list(history_scans)

    ext_domains = set(registry.get_external_ai_domains())
    allowed_ext = {str(d).lower() for d in effective.get("allowed_external_ai_domains") or []}
    blocked_tools = {str(t).lower() for t in effective.get("blocked_tools") or []}
    dangerous_kws = getattr(registry, "DANGEROUS_TOOL_KEYWORDS", _FALLBACK_DANGEROUS_TOOL_KWS)
    mutating_kws = getattr(registry, "MUTATING_TOOL_KEYWORDS", _FALLBACK_MUTATING_TOOL_KWS)
    pii_re = getattr(registry, "PII_PATTERN", _FALLBACK_PII_RE)
    inj_re = getattr(registry, "INJECTION_PATTERN", _FALLBACK_INJECTION_RE)

    history_by_wid: dict[str, list[DiscoveredWorkload]] = {}
    for scan in prior_scans:
        for sw in scan.workloads:
            history_by_wid.setdefault(sw.id, []).append(sw)

    workloads_out: list[dict[str, Any]] = []
    alerts: list[dict[str, Any]] = []
    learned_baselines_count = 0

    for w in summary.workloads:
        reg = reg_by_asset.get(_extract_asset_id(w, summary.subscription_id)) or reg_by_id.get(w.id)
        validation_status = reg.validation_status if reg is not None else "PENDING_REVIEW"
        baseline = _build_learned_baseline(w.id, prior_scans, samples_by_wid=history_by_wid)
        if baseline["baseline_status"] == "learned":
            learned_baselines_count += 1

        trace_text = " ".join(
            f"{sp.tool_name or ''} {sp.tool_args or ''} {sp.tool_result or ''}"
            for tr in w.traces
            for sp in tr.spans
        )
        console_text = " ".join(
            str(c.get("log", "")) for c in (w.raw_evidence or {}).get("console_ai_hits", [])
        )
        combined_text = f"{trace_text} {console_text}"

        signals: dict[str, dict[str, Any]] = {}

        # 1. context_or_loop_drift
        max_span_limit = effective.get("max_span_depth")
        max_repeat_limit = effective.get("max_repeat_cycle")
        max_spans = max((tr.span_count for tr in w.traces), default=0)
        max_repeat = _max_repeat_cycle(w)
        has_runaway = any(tr.is_runaway_loop for tr in w.traces)
        loop_reasons: list[str] = []
        if max_span_limit is not None and (max_spans >= int(max_span_limit) or has_runaway):
            loop_reasons.append(f"trace span depth {max_spans} breached threshold {max_span_limit}")
        if max_repeat_limit is not None and max_repeat >= int(max_repeat_limit):
            loop_reasons.append(f"repeated tool/agent cycle ({max_repeat}x >= {max_repeat_limit})")
        if (
            max_span_limit is not None
            and baseline["samples_count"] > 0
            and baseline["avg_span_depth"] > 0
            and max_spans > baseline["avg_span_depth"] * 2.0
        ):
            loop_reasons.append(f"span depth {max_spans} exceeds 2x learned baseline ({baseline['avg_span_depth']})")
        signals["context_or_loop_drift"] = {
            "triggered": bool(loop_reasons),
            "severity": "HIGH" if loop_reasons else "SAFE",
            "reason": "; ".join(loop_reasons) if loop_reasons else "Within span depth and cycle bounds",
            "evidence": f"max_spans={max_spans}, max_repeat={max_repeat}",
            "owasp_agentic": ["ASI08"],
            "mitre_atlas": ["AML.T0034"],
        }

        # 2. new_tool_or_mcp
        new_tools = (
            sorted(set(w.tools_observed) - set(baseline["baseline_tools"]))
            if baseline["samples_count"] > 0
            else []
        )
        blocked_hits = [
            t for t in w.tools_observed
            if t.lower() in blocked_tools or (mode != "client" and any(k in t.lower() for k in dangerous_kws))
        ]
        mutating_no_hitl = [
            t for t in w.tools_observed
            if effective.get("require_hitl_for_mutating_tools")
            and any(k in t.lower() for k in mutating_kws)
            and not any(sp.hitl_required is True and sp.tool_name == t for tr in w.traces for sp in tr.spans)
        ]
        tool_reasons: list[str] = []
        if blocked_hits:
            tool_reasons.append(f"blocked/high-risk tool(s): {', '.join(blocked_hits)}")
        if new_tools:
            tool_reasons.append(f"new tool(s) vs baseline: {', '.join(new_tools)}")
        if mutating_no_hitl:
            tool_reasons.append(f"mutating tool(s) missing verified HITL: {', '.join(mutating_no_hitl)}")
        signals["new_tool_or_mcp"] = {
            "triggered": bool(tool_reasons),
            "severity": "CRITICAL" if blocked_hits else ("HIGH" if tool_reasons else "SAFE"),
            "reason": "; ".join(tool_reasons) if tool_reasons else "No unapproved or drifted tools observed",
            "evidence": f"tools={w.tools_observed}",
            "owasp_agentic": ["ASI02", "ASI05"],
            "mitre_atlas": ["AML.T0053"],
        }

        # 3. permission_creep
        curr_roles = [r.role_name for r in w.managed_identity_roles]
        new_roles = (
            sorted(set(curr_roles) - set(baseline["baseline_roles"]))
            if baseline["samples_count"] > 0
            else []
        )
        priv_roles = [r.role_name for r in w.managed_identity_roles if r.is_privileged]
        perm_reasons: list[str] = []
        if priv_roles and not effective.get("allow_privileged_roles", False):
            perm_reasons.append(f"privileged MI role(s): {', '.join(priv_roles)}")
        if new_roles and not effective.get("allow_privileged_roles", False):
            perm_reasons.append(f"new RBAC role(s) vs baseline: {', '.join(new_roles)}")
        if w.local_auth_enabled is True and not effective.get("allow_local_auth", False):
            perm_reasons.append("local API key authentication enabled")
        signals["permission_creep"] = {
            "triggered": bool(perm_reasons),
            "severity": "CRITICAL" if priv_roles else ("MEDIUM" if perm_reasons else "SAFE"),
            "reason": "; ".join(perm_reasons) if perm_reasons else "Least-privilege RBAC posture maintained",
            "evidence": f"roles={curr_roles}, local_auth={w.local_auth_enabled}",
            "owasp_agentic": ["ASI03"],
            "mitre_atlas": ["AML.T0012"],
        }

        # 4. unusual_data_access
        pii_hits = sorted({m.group(0) for m in pii_re.finditer(combined_text)}) if effective.get("block_pii_in_telemetry") else []
        unallowed_ext = [
            h for h in w.network_egress_hosts
            if any(d in h.lower() for d in ext_domains) and not any(a in h.lower() for a in allowed_ext)
        ]
        new_egress = (
            sorted(set(w.network_egress_hosts) - set(baseline["baseline_egress_hosts"]))
            if baseline["samples_count"] > 0
            else []
        )
        unallowed_new_egress = [h for h in new_egress if not any(a in h.lower() for a in allowed_ext)]
        data_reasons: list[str] = []
        if pii_hits:
            data_reasons.append(f"sensitive/PII indicators in telemetry: {', '.join(pii_hits[:4])}")
        if unallowed_ext:
            data_reasons.append(f"unapproved external AI egress: {', '.join(unallowed_ext)}")
        elif unallowed_new_egress:
            data_reasons.append(f"new egress destination(s) vs baseline: {', '.join(unallowed_new_egress)}")
        if not w.app_insights_enabled and w.workload_kind != "NATIVE_MODEL_SERVICE" and not effective.get("allow_unapproved_shadow_ai", False):
            data_reasons.append("un-instrumented blindspot workload (App Insights disabled)")
        signals["unusual_data_access"] = {
            "triggered": bool(data_reasons),
            "severity": "CRITICAL" if (not w.app_insights_enabled and w.workload_kind != "NATIVE_MODEL_SERVICE") else ("HIGH" if data_reasons else "SAFE"),
            "reason": "; ".join(data_reasons) if data_reasons else "No unapproved data access or external AI egress",
            "evidence": f"egress={w.network_egress_hosts}, pii_hits={len(pii_hits)}",
            "owasp_agentic": ["ASI06", "ASI10"],
            "mitre_atlas": ["AML.T0024", "AML.T0057"],
        }

        # 5. injection_signs
        inj_hits = sorted({m.group(0) for m in inj_re.finditer(combined_text)}) if effective.get("block_injection_patterns") else []
        signals["injection_signs"] = {
            "triggered": bool(inj_hits),
            "severity": "HIGH" if inj_hits else "SAFE",
            "reason": f"override/injection pattern(s) observed: {', '.join(inj_hits[:4])}" if inj_hits else "No prompt injection markers observed",
            "evidence": f"hits={inj_hits}",
            "owasp_agentic": ["ASI01"],
            "mitre_atlas": ["AML.T0051", "AML.T0054"],
        }

        # 6. cost_or_latency_spike
        total_tokens = w.tokens_in_24h + w.tokens_out_24h
        avg_dur = _workload_avg_duration_ms(w)
        tok_mult = effective.get("token_spike_multiplier")
        lat_mult = effective.get("latency_spike_multiplier")
        max_tok = effective.get("max_tokens_24h")
        max_lat = effective.get("max_latency_ms")
        spike_reasons: list[str] = []
        if tok_mult is not None and baseline["avg_tokens_24h"] > 0 and total_tokens > baseline["avg_tokens_24h"] * float(tok_mult):
            spike_reasons.append(f"token volume {total_tokens} exceeds {tok_mult}x baseline ({baseline['avg_tokens_24h']})")
        if lat_mult is not None and baseline["avg_duration_ms"] > 0 and avg_dur > baseline["avg_duration_ms"] * float(lat_mult):
            spike_reasons.append(f"avg latency {avg_dur}ms exceeds {lat_mult}x baseline ({baseline['avg_duration_ms']}ms)")
        if max_tok is not None and total_tokens >= int(max_tok):
            spike_reasons.append(f"24h tokens {total_tokens} >= cap {max_tok}")
        if max_lat is not None and avg_dur >= float(max_lat):
            spike_reasons.append(f"avg latency {avg_dur}ms >= cap {max_lat}ms")
        signals["cost_or_latency_spike"] = {
            "triggered": bool(spike_reasons),
            "severity": "HIGH" if spike_reasons else "SAFE",
            "reason": "; ".join(spike_reasons) if spike_reasons else "Token consumption and latency within baseline",
            "evidence": f"tokens_24h={total_tokens}, avg_duration_ms={avg_dur}",
            "owasp_agentic": ["ASI08"],
            "mitre_atlas": ["AML.T0034"],
        }

        wl_alerts = 0
        for sig_name in SIGNAL_NAMES:
            sig = signals[sig_name]
            if not sig["triggered"]:
                continue
            wl_alerts += 1
            alerts.append(
                {
                    "alert_id": _alert_id(w.id, sig_name),
                    "workload_id": w.id,
                    "workload_name": w.name,
                    "signal": sig_name,
                    "severity": sig["severity"],
                    "title": f"{sig_name.replace('_', ' ').title()} on {w.name}",
                    "detail": sig["reason"],
                    "policy_source": effective.get("policy_name", mode),
                    "owasp_agentic": sig["owasp_agentic"],
                    "mitre_atlas": sig["mitre_atlas"],
                    "ready_actions": _make_ready_actions(w, sig_name, summary.resource_group),
                }
            )

        workloads_out.append(
            {
                "workload_id": w.id,
                "name": w.name,
                "workload_kind": w.workload_kind,
                "validation_status": validation_status,
                "baseline": baseline,
                "signals": signals,
                "alerts_count": wl_alerts,
            }
        )

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "GUARDED": 3, "SAFE": 4}
    alerts.sort(key=lambda a: (sev_rank.get(a["severity"], 9), a["workload_name"], a["signal"]))

    return {
        "mode": mode,
        "effective_policy": effective,
        "summary": {
            "alerts_count": len(alerts),
            "critical_alerts": sum(1 for a in alerts if a["severity"] == "CRITICAL"),
            "workloads_evaluated": len(workloads_out),
            "learned_baselines_count": learned_baselines_count,
        },
        "workloads": workloads_out,
        "alerts": alerts,
    }
