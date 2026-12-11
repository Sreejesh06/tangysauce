"""
Posture Drift & Regression Analyzer (`connector/analyzer/drift_tracker.py`).

Compares two `PostureSummary` snapshots (baseline vs current) and produces a
deterministic `PostureDriftReport` highlighting newly introduced shadow AI,
telemetry regressions, newly exposed agent tools, privilege escalations, and
remediated risks.
"""

from __future__ import annotations

import hashlib

from collectors.app_log_miner import EXTERNAL_AI_DOMAINS
from models import DiscoveredWorkload, DriftEvent, PostureDriftReport, PostureSummary

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "GUARDED": 2, "SAFE": 3, "INFO": 4}
_HIGH_RISK_TOOL_TOKENS = ("shell", "exec", "sql", "refund", "delete")


def _drift_id(drift_type: str, workload_id: str, extra: str = "") -> str:
    digest = hashlib.sha256(f"{drift_type}|{workload_id}|{extra}".encode("utf-8")).hexdigest()[:12]
    return f"drf-{digest}"


def _build_added_event(w: DiscoveredWorkload) -> DriftEvent:
    """Classify a newly discovered workload that did not exist in the baseline scan."""
    if w.workload_kind == "STEALTH_SHADOW_LLM" or (w.is_shadow_ai and not w.app_insights_enabled):
        return DriftEvent(
            drift_id=_drift_id("NEW_STEALTH_SHADOW_AI", w.id),
            drift_type="NEW_STEALTH_SHADOW_AI",
            severity="CRITICAL",
            workload_id=w.id,
            workload_name=w.name,
            title="New un-instrumented Stealth Shadow AI discovered",
            detail=f"{w.name} appeared with App Insights disabled and outbound AI traffic ({', '.join(w.network_egress_hosts) or 'external :443'}).",
            owasp_agentic=["ASI10"],
            mitre_atlas=["AML.T0024", "AML.T0034", "AML.T0040"],
            current_value=f"{w.workload_kind} (score {w.risk_score})",
        )
    if w.is_shadow_ai:
        return DriftEvent(
            drift_id=_drift_id("NEW_SHADOW_AI", w.id),
            drift_type="NEW_SHADOW_AI",
            severity="HIGH",
            workload_id=w.id,
            workload_name=w.name,
            title="New external Shadow AI workload discovered",
            detail=f"{w.name} calls external AI hosts ({', '.join(w.network_egress_hosts) or 'external gateway'}).",
            owasp_agentic=["ASI10"],
            mitre_atlas=["AML.T0024", "AML.T0048"],
            current_value=f"{w.workload_kind} (score {w.risk_score})",
        )
    if w.is_agent:
        return DriftEvent(
            drift_id=_drift_id("NEW_AGENT_WORKLOAD", w.id),
            drift_type="NEW_AGENT_WORKLOAD",
            severity="HIGH" if w.risk_score >= 50 else "GUARDED",
            workload_id=w.id,
            workload_name=w.name,
            title="New autonomous AI agent deployed",
            detail=f"{w.name} observed with tools: {', '.join(w.tools_observed) or 'none'}.",
            owasp_agentic=["ASI01", "ASI02"],
            current_value=f"{w.workload_kind} (score {w.risk_score})",
        )
    return DriftEvent(
        drift_id=_drift_id("WORKLOAD_ADDED", w.id),
        drift_type="WORKLOAD_ADDED",
        severity="GUARDED" if w.risk_score >= 26 else "SAFE",
        workload_id=w.id,
        workload_name=w.name,
        title="New AI resource discovered",
        detail=f"{w.name} ({w.workload_kind}) added to inventory with risk score {w.risk_score}.",
        current_value=f"{w.workload_kind} (score {w.risk_score})",
    )


def _diff_workload_pair(bw: DiscoveredWorkload, cw: DiscoveredWorkload) -> list[DriftEvent]:
    """Compare baseline and current state of a single workload."""
    events: list[DriftEvent] = []

    if bw.app_insights_enabled and not cw.app_insights_enabled:
        events.append(
            DriftEvent(
                drift_id=_drift_id("TELEMETRY_DISABLED_REGRESSION", cw.id),
                drift_type="TELEMETRY_DISABLED_REGRESSION",
                severity="CRITICAL",
                workload_id=cw.id,
                workload_name=cw.name,
                title="Application Insights telemetry disabled",
                detail=f"{cw.name} stopped emitting OTel/App Insights telemetry since the baseline scan.",
                owasp_agentic=["ASI10"],
                mitre_atlas=["AML.T0034"],
                previous_value="enabled",
                current_value="disabled",
            )
        )

    new_ext_hosts = sorted(
        h
        for h in (set(cw.network_egress_hosts) - set(bw.network_egress_hosts))
        if any(dom in h for dom in EXTERNAL_AI_DOMAINS)
    )
    if new_ext_hosts:
        events.append(
            DriftEvent(
                drift_id=_drift_id("NEW_SHADOW_AI", cw.id, ",".join(new_ext_hosts)),
                drift_type="NEW_SHADOW_AI",
                severity="HIGH",
                workload_id=cw.id,
                workload_name=cw.name,
                title="New external AI egress destination observed",
                detail=f"{cw.name} initiated port-443 traffic to external AI host(s): {', '.join(new_ext_hosts)}.",
                owasp_agentic=["ASI10"],
                mitre_atlas=["AML.T0024", "AML.T0048"],
                previous_value=", ".join(bw.network_egress_hosts) or "none",
                current_value=", ".join(cw.network_egress_hosts),
            )
        )

    if not bw.is_agent and cw.is_agent:
        events.append(
            DriftEvent(
                drift_id=_drift_id("NEW_AGENT_WORKLOAD", cw.id, "promoted"),
                drift_type="NEW_AGENT_WORKLOAD",
                severity="HIGH",
                workload_id=cw.id,
                workload_name=cw.name,
                title="Workload escalated from plain LLM to autonomous agent",
                detail=f"{cw.name} now emits invoke_agent/execute_tool spans.",
                owasp_agentic=["ASI01", "ASI02"],
                previous_value=bw.workload_kind,
                current_value=cw.workload_kind,
            )
        )

    new_tools = sorted(set(cw.tools_observed) - set(bw.tools_observed))
    if new_tools:
        is_crit_tool = any(tok in t for t in new_tools for tok in _HIGH_RISK_TOOL_TOKENS)
        events.append(
            DriftEvent(
                drift_id=_drift_id("NEW_TOOLS_EXPOSED", cw.id, ",".join(new_tools)),
                drift_type="NEW_TOOLS_EXPOSED",
                severity="CRITICAL" if is_crit_tool else "HIGH",
                workload_id=cw.id,
                workload_name=cw.name,
                title=f"New agent tools exposed ({', '.join(new_tools)})",
                detail=f"{cw.name} gained {len(new_tools)} new tool capability/capabilities since baseline.",
                owasp_agentic=["ASI02"],
                mitre_atlas=["AML.T0053"],
                previous_value=", ".join(bw.tools_observed) or "none",
                current_value=", ".join(cw.tools_observed),
            )
        )

    base_priv = {r.role_name for r in bw.managed_identity_roles if r.is_privileged}
    curr_priv = {r.role_name for r in cw.managed_identity_roles if r.is_privileged}
    new_priv = sorted(curr_priv - base_priv)
    local_auth_regressed = bw.local_auth_enabled is False and cw.local_auth_enabled is True
    if new_priv or local_auth_regressed:
        reasons: list[str] = []
        if new_priv:
            reasons.append(f"privileged role(s) added: {', '.join(new_priv)}")
        if local_auth_regressed:
            reasons.append("local API key authentication re-enabled")
        events.append(
            DriftEvent(
                drift_id=_drift_id("PRIVILEGE_ESCALATION", cw.id, ",".join(new_priv)),
                drift_type="PRIVILEGE_ESCALATION",
                severity="CRITICAL",
                workload_id=cw.id,
                workload_name=cw.name,
                title="Identity or authentication privilege escalation",
                detail=f"{cw.name}: {'; '.join(reasons)}.",
                owasp_agentic=["ASI03"],
                mitre_atlas=["AML.T0012"],
                previous_value=", ".join(sorted(base_priv)) or "least-privilege",
                current_value=", ".join(sorted(curr_priv)) or "localAuth=true",
            )
        )

    base_failed = {f.rule_id: f for f in bw.findings if not f.passed}
    curr_failed = {f.rule_id: f for f in cw.findings if not f.passed}

    newly_breached_ids = sorted(set(curr_failed) - set(base_failed))
    if newly_breached_ids:
        breached_findings = [curr_failed[rid] for rid in newly_breached_ids]
        sev = "CRITICAL" if any(f.severity == "CRITICAL" for f in breached_findings) else "HIGH"
        asi_ids = sorted({cid for f in breached_findings for cid in f.owasp_agentic})
        atlas_ids = sorted({cid for f in breached_findings for cid in f.mitre_atlas})
        events.append(
            DriftEvent(
                drift_id=_drift_id("NEW_BENCHMARK_BREACH", cw.id, ",".join(newly_breached_ids)),
                drift_type="NEW_BENCHMARK_BREACH",
                severity=sev,
                workload_id=cw.id,
                workload_name=cw.name,
                title=f"New compliance rule breaches ({', '.join(newly_breached_ids)})",
                detail=f"{cw.name} risk score moved from {bw.risk_score} to {cw.risk_score}.",
                owasp_agentic=asi_ids,
                mitre_atlas=atlas_ids,
                previous_value=str(bw.risk_score),
                current_value=str(cw.risk_score),
            )
        )

    resolved_ids = sorted(set(base_failed) - set(curr_failed))
    if resolved_ids:
        events.append(
            DriftEvent(
                drift_id=_drift_id("RISK_RESOLVED", cw.id, ",".join(resolved_ids)),
                drift_type="RISK_RESOLVED",
                severity="SAFE",
                workload_id=cw.id,
                workload_name=cw.name,
                title=f"Remediated rule(s): {', '.join(resolved_ids)}",
                detail=f"{cw.name} resolved {len(resolved_ids)} prior finding(s); risk score {bw.risk_score} → {cw.risk_score}.",
                previous_value=str(bw.risk_score),
                current_value=str(cw.risk_score),
            )
        )

    return events


def _build_headline(
    status: str,
    org_risk_delta: int,
    new_regressions: int,
    resolved: int,
    total_events: int,
) -> str:
    if status == "REGRESSION_DETECTED":
        sign = f"+{org_risk_delta}" if org_risk_delta > 0 else str(org_risk_delta)
        return (
            f"{new_regressions} new posture regression(s) detected since baseline "
            f"(org risk {sign})."
        )
    if status == "IMPROVED":
        return (
            f"{resolved} finding(s) resolved since baseline "
            f"(org risk {org_risk_delta:+d})."
        )
    if total_events > 0:
        return f"{total_events} informational inventory change(s) with steady risk posture."
    return "No posture drift detected since previous scan."


def compare_posture_snapshots(
    current: PostureSummary,
    baseline: PostureSummary | None = None,
    *,
    current_scan_id: int | None = None,
    baseline_scan_id: int | None = None,
    total_scans_recorded: int = 1,
) -> PostureDriftReport:
    """Diff two `PostureSummary` snapshots into an ordered `PostureDriftReport`."""
    if baseline is None:
        return PostureDriftReport(
            has_baseline=False,
            baseline_scan_id=None,
            current_scan_id=current_scan_id,
            baseline_scanned_at=None,
            current_scanned_at=current.scanned_at,
            total_scans_recorded=total_scans_recorded,
            status="BASELINE_ESTABLISHED",
            summary_headline=(
                f"Baseline snapshot #{current_scan_id or 1} captured ({current.total_workloads} workloads). "
                "Re-crawl Azure after changes to track drift."
            ),
            events=[],
        )

    base_map = {w.id: w for w in baseline.workloads}
    curr_map = {w.id: w for w in current.workloads}

    events: list[DriftEvent] = []
    for wid, cw in curr_map.items():
        if wid not in base_map:
            events.append(_build_added_event(cw))
        else:
            events.extend(_diff_workload_pair(base_map[wid], cw))

    for wid, bw in base_map.items():
        if wid not in curr_map:
            was_risky = bw.risk_level in ("HIGH", "CRITICAL")
            events.append(
                DriftEvent(
                    drift_id=_drift_id("WORKLOAD_REMOVED", bw.id),
                    drift_type="WORKLOAD_REMOVED",
                    severity="SAFE" if was_risky else "INFO",
                    workload_id=bw.id,
                    workload_name=bw.name,
                    title="Workload removed from inventory",
                    detail=f"{bw.name} (previously {bw.risk_level}, score {bw.risk_score}) is no longer present.",
                    previous_value=f"{bw.workload_kind} (score {bw.risk_score})",
                    current_value="removed",
                )
            )

    events.sort(key=lambda e: (_SEVERITY_ORDER.get(e.severity, 9), e.workload_name, e.drift_type))

    org_risk_delta = current.org_risk_score - baseline.org_risk_score
    new_regressions = sum(1 for e in events if e.severity in ("CRITICAL", "HIGH"))
    resolved = sum(
        1
        for e in events
        if e.drift_type == "RISK_RESOLVED"
        or (e.drift_type == "WORKLOAD_REMOVED" and e.severity == "SAFE")
    )

    if new_regressions > 0 or org_risk_delta > 0:
        status = "REGRESSION_DETECTED"
    elif resolved > 0 or org_risk_delta < 0:
        status = "IMPROVED"
    else:
        status = "UNCHANGED"

    return PostureDriftReport(
        has_baseline=True,
        baseline_scan_id=baseline_scan_id,
        current_scan_id=current_scan_id,
        baseline_scanned_at=baseline.scanned_at,
        current_scanned_at=current.scanned_at,
        total_scans_recorded=total_scans_recorded,
        org_risk_delta=org_risk_delta,
        workload_count_delta=current.total_workloads - baseline.total_workloads,
        shadow_count_delta=current.shadow_count - baseline.shadow_count,
        agent_count_delta=current.agent_count - baseline.agent_count,
        risky_count_delta=current.risky_count - baseline.risky_count,
        new_regressions_count=new_regressions,
        resolved_count=resolved,
        status=status,
        summary_headline=_build_headline(
            status, org_risk_delta, new_regressions, resolved, len(events)
        ),
        events=events,
    )
