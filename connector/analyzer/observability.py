"""
Cross-cloud observability coverage (`GET /api/observability`, `CommonAssetRecord.observability`, passport `observability` section).

One vocabulary for "can we actually see what this AI workload does?" on Azure, AWS and GCP. Per workload and per cloud, seven signals,
each in exactly one state:

    on              configured AND events/evidence observed (or a verified configuration flag with nothing contradicting it)
    off             verified absent (nothing deployed / logging explicitly disabled)
    silent          deployed/configured but no events were seen in the window - NOT the same as "safe"
    unknown         we could not read it (permissions, partial scan, API disabled) - never shown as on or safe
    not_applicable  the signal does not exist for this kind of workload (e.g. VPC flow for a managed model API)

Rule: missing data is `unknown`, never `on`. Coverage % = on / (signals that apply); silent/unknown/off all count as not covered.
Names, booleans and counts only - no log content, prompts or secret values.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

State = Literal["on", "off", "silent", "unknown", "not_applicable"]
SIGNALS = ("application_telemetry", "audit", "network_flow", "dns", "model_invocation_logging", "metrics", "guardrail_logging")

_FIX_HINT = {
    ("azure", "audit"): "Enable diagnostic settings on the resource and send to Log Analytics.",
    ("azure", "application_telemetry"): "Enable Application Insights / OpenTelemetry on the app.",
    ("azure", "network_flow"): "Enable VNet flow logs on the workload's VNet.",
    ("aws", "audit"): "Enable a multi-region CloudTrail trail with logging on.",
    ("aws", "network_flow"): "Enable VPC flow logs on the workload's VPC/subnet.",
    ("aws", "model_invocation_logging"): "Enable Bedrock model invocation logging (metadata only; keep text delivery off).",
    ("gcp", "audit"): "Enable Data Access audit logs for aiplatform / discoveryengine / run.",
    ("gcp", "network_flow"): "Enable VPC flow logs on the workload's subnet.",
    ("gcp", "dns"): "Enable Cloud DNS query logging on the VPC's DNS policy.",
    ("gcp", "application_telemetry"): "Emit OpenTelemetry GenAI spans (Cloud Trace).",
}


class SignalState(BaseModel):
    signal: str
    state: State
    source: str = ""
    note: str = ""
    fix_hint: str = ""


class ObservabilityCoverage(BaseModel):
    cloud: str
    asset_id: str = ""
    name: str = ""
    signals: list[SignalState] = Field(default_factory=list)
    coverage_pct: float = 0.0
    applicable: int = 0
    on_count: int = 0
    gaps: list[str] = Field(default_factory=list)  # signals that apply but are not "on"


def _component(state: Any, *, none_means: State = "unknown") -> State:
    """Map the three clouds' network/audit component vocabularies onto the shared states."""
    s = str(state or "").lower()
    if s in ("active", "configured"):
        return "on"
    if s in ("partial", "deployed_no_telemetry"):
        return "silent"
    if s == "not_deployed":
        return "off"
    return none_means  # unavailable / not_accessible / missing: cannot tell


def cloud_components(summary: Any, cloud: str) -> dict[str, tuple[State, str]]:
    """Cloud-level states (flow logs, DNS, audit trail) taken from the posture's runtime network section."""
    out: dict[str, tuple[State, str]] = {}
    try:
        if cloud == "azure":
            rn = summary.runtime_network_posture
            out["network_flow"] = (_component(rn.vnet_flow_logs.state), rn.vnet_flow_logs.note)
            out["dns"] = (_component(rn.private_dns.state), rn.private_dns.note)
        elif cloud == "aws":
            rn = summary.aws_posture.runtime_network
            out["network_flow"] = (_component(rn.vpc_flow_logs.state), rn.vpc_flow_logs.note)
            out["dns"] = (_component(rn.route53_resolver_logs.state), rn.route53_resolver_logs.note)
            out["audit"] = (_component(rn.cloudtrail.state), rn.cloudtrail.note)
        elif cloud == "gcp":
            rn = summary.gcp_posture.runtime_network
            out["network_flow"] = (_component(rn.vpc_flow_logs.state), rn.vpc_flow_logs.note)
            out["dns"] = (_component(rn.cloud_dns_logs.state), rn.cloud_dns_logs.note)
    except AttributeError:
        pass
    return out


def _bool_state(val: Any) -> State:
    return "on" if val is True else "off" if val is False else "unknown"


def workload_observability(asset: Any, summary: Any, *, components: dict[str, tuple[State, str]] | None = None) -> ObservabilityCoverage:
    """Coverage for one normalized `CommonAssetRecord` (duck-typed: uses cloud, invocation_logging, guardrails_attached, ...)."""
    cloud = str(getattr(asset, "cloud", "azure") or "azure").lower()
    log: dict[str, Any] = dict(getattr(asset, "invocation_logging", None) or {})
    comp = components if components is not None else cloud_components(summary, cloud)
    managed = getattr(asset, "exposure", "") == "managed_service" or getattr(asset, "asset_type", "") == "model_service"
    sources = [str(s).lower() for s in log.get("sources") or []]
    has_traces = any("trace" in s or "app insights" in s or "applicationinsights" in s or "otel" in s for s in sources) or bool(
        getattr(asset, "field_evidence", {}).get("tools") and "O02" in (getattr(asset, "collected_by", []) or [])
    )

    states: dict[str, tuple[State, str, str]] = {}

    # application telemetry
    if has_traces:
        states["application_telemetry"] = ("on", "traces", "Agent/LLM spans observed.")
    elif cloud == "azure":
        flag = log.get("app_insights_enabled")
        states["application_telemetry"] = (_bool_state(flag), "app_insights", "Application Insights flag." if flag is not None else "")
    else:
        states["application_telemetry"] = ("silent", "traces", "No application spans seen in the window (not instrumented, or no traffic).")

    # audit
    if cloud == "azure":
        diag = log.get("diagnostic_settings_enabled")
        states["audit"] = (_bool_state(diag), "diagnostic_settings", "")
    elif cloud == "aws":
        ct = comp.get("audit") or (_component(log.get("cloudtrail_state")), "")
        states["audit"] = (ct[0], "cloudtrail", ct[1])
    else:
        da = log.get("data_access_logging") or {}
        if not da:
            states["audit"] = ("unknown", "data_access_audit", "Data Access audit config could not be read.")
        elif all(da.values()):
            states["audit"] = ("on", "data_access_audit", "")
        elif any(da.values()):
            states["audit"] = ("silent", "data_access_audit", "Data Access logs enabled for only some AI APIs.")  # partial config
        else:
            states["audit"] = ("off", "data_access_audit", "Data Access logs disabled for AI APIs.")

    # network flow / dns (cloud-level, not applicable to managed model APIs)
    for sig in ("network_flow", "dns"):
        if managed:
            states[sig] = ("not_applicable", "", "Managed model API: no workload-level network path.")
        else:
            st, note = comp.get(sig, ("unknown", ""))
            states[sig] = (st, sig, note)
    if cloud == "aws" and not managed:
        fl = _component(log.get("vpc_flow_logs_state"))
        if fl != "unknown":
            states["network_flow"] = (fl, "vpc_flow_logs", states["network_flow"][2])

    # model invocation logging
    if cloud == "aws":
        b = log.get("bedrock_invocation_logging_enabled")
        states["model_invocation_logging"] = (_bool_state(b) if b is not None else "not_applicable", "bedrock_invocation_logging", "" if b is not None else "Workload does not call Bedrock.")
    elif cloud == "gcp":
        rr = log.get("request_response_logging_enabled")
        states["model_invocation_logging"] = (_bool_state(rr) if rr is not None else "unknown", "vertex_request_response_logging", "")
    else:
        states["model_invocation_logging"] = (_bool_state(log.get("diagnostic_settings_enabled")) if managed else "not_applicable", "diagnostic_settings", "")

    # metrics
    n_calls = int(log.get("call_count_24h") or 0)
    states["metrics"] = ("on", "usage_metrics", "") if (n_calls or log.get("tokens_in_24h")) else ("silent", "usage_metrics", "No usage observed in 24h.")

    # guardrail logging: attaching a guardrail does not prove its activity is logged -> never "on" from the attachment alone
    guards = list(getattr(asset, "guardrails_attached", None) or [])
    states["guardrail_logging"] = ("unknown", "guardrail", "Guardrail attached; activity logging not verified.") if guards else ("off", "guardrail", "No guardrail attached.")

    signals = [SignalState(signal=s, state=states[s][0], source=states[s][1], note=states[s][2],
                           fix_hint=_FIX_HINT.get((cloud, s), "") if states[s][0] not in ("on", "not_applicable") else "") for s in SIGNALS]
    applicable = [s for s in signals if s.state != "not_applicable"]
    on = [s for s in applicable if s.state == "on"]
    return ObservabilityCoverage(
        cloud=cloud, asset_id=str(getattr(asset, "asset_id", "")), name=str(getattr(asset, "name", "")), signals=signals,
        coverage_pct=round(100.0 * len(on) / len(applicable), 1) if applicable else 0.0,
        applicable=len(applicable), on_count=len(on), gaps=[s.signal for s in applicable if s.state != "on"],
    )


def cloud_observability(assets: list[Any], summary: Any) -> dict[str, Any]:
    """Per-cloud rollup + per-workload detail for `GET /api/observability`."""
    by_cloud: dict[str, list[ObservabilityCoverage]] = {}
    for a in assets:
        cloud = str(getattr(a, "cloud", "azure") or "azure").lower()
        by_cloud.setdefault(cloud, [])
    comps = {c: cloud_components(summary, c) for c in by_cloud}
    for a in assets:
        cloud = str(getattr(a, "cloud", "azure") or "azure").lower()
        by_cloud[cloud].append(workload_observability(a, summary, components=comps[cloud]))
    clouds: dict[str, Any] = {}
    for cloud, covs in by_cloud.items():
        per_signal: dict[str, dict[str, int]] = {s: {"on": 0, "off": 0, "silent": 0, "unknown": 0, "not_applicable": 0} for s in SIGNALS}
        for c in covs:
            for s in c.signals:
                per_signal[s.signal][s.state] += 1
        clouds[cloud] = {
            "workloads": len(covs),
            "coverage_pct": round(sum(c.coverage_pct for c in covs) / len(covs), 1) if covs else 0.0,
            "per_signal": per_signal,
            "workload_detail": [c.model_dump() for c in covs],
        }
    allc = [c for covs in by_cloud.values() for c in covs]
    return {
        "overall_coverage_pct": round(sum(c.coverage_pct for c in allc) / len(allc), 1) if allc else 0.0,
        "signals": list(SIGNALS),
        "states": ["on", "off", "silent", "unknown", "not_applicable"],
        "clouds": clouds,
    }
