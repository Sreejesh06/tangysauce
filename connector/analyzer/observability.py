"""
Cross-cloud observability coverage (`GET /api/observability`, `CommonAssetRecord.observability`, passport `observability` section).

One vocabulary for "can we actually see what this AI workload does?" across every registered cloud adapter.
Per workload and per cloud, seven signals, each in exactly one state:

    on              configured AND events/evidence observed (or a verified configuration flag with nothing contradicting it)
    off             verified absent (nothing deployed / logging explicitly disabled)
    silent          deployed/configured but no events were seen in the window - NOT the same as "safe"
    unknown         we could not read it (permissions, partial scan, API disabled) - never shown as on or safe
    not_applicable  the signal does not exist for this kind of workload (e.g. VPC flow for a managed model API)

Rule: missing data is `unknown`, never `on`. Coverage % = on / (signals that apply); silent/unknown/off all count as not covered.
Names, booleans and counts only - no log content, prompts or secret values.
Cloud-specific signal resolution is delegated to `cloud_adapters.adapter_for(cloud)`.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from cloud_adapters import ObsState, adapter_for
from cloud_adapters.base import bool_to_obs_state, component_to_obs_state

State = ObsState
SIGNALS = (
    "application_telemetry",
    "audit",
    "network_flow",
    "dns",
    "model_invocation_logging",
    "metrics",
    "guardrail_logging",
)
OPTIONAL_SIGNALS = ("ai_interaction_audit",)
SIGNAL_LABELS: dict[str, str] = {
    "application_telemetry": "App telemetry",
    "audit": "Audit log",
    "network_flow": "Network flow",
    "dns": "DNS",
    "model_invocation_logging": "Model invocation",
    "metrics": "Usage metrics",
    "guardrail_logging": "Guardrail log",
    "ai_interaction_audit": "AI interaction audit",
}


class SignalState(BaseModel):
    signal: str
    state: State
    source: str = ""
    note: str = ""
    fix_hint: str = ""
    label: str = ""


class ObservabilityCoverage(BaseModel):
    cloud: str
    asset_id: str = ""
    name: str = ""
    signals: list[SignalState] = Field(default_factory=list)
    optional_signals: list[SignalState] = Field(default_factory=list)
    coverage_pct: float = 0.0
    applicable: int = 0
    on_count: int = 0
    gaps: list[str] = Field(default_factory=list)  # signals that apply but are not "on"


def _component(state: Any, *, none_means: State = "unknown") -> State:
    """Map cloud network/audit component vocabularies onto the shared 5 honest states."""
    return component_to_obs_state(state, none_means=none_means)


def _bool_state(val: Any) -> State:
    return bool_to_obs_state(val)


def ai_interaction_audit_signal(
    summary: Any,
    asset: Any | None = None,
    *,
    cloud: str | None = None,
) -> SignalState:
    """Evaluate the optional `AI interaction audit` signal via the workload's cloud adapter."""
    resolved_cloud = str(cloud or getattr(asset, "cloud", None) or "azure").lower()
    for entry in adapter_for(resolved_cloud).observability_optional_signals(summary, asset):
        if entry.get("signal") == "ai_interaction_audit":
            return SignalState(**entry)
    return SignalState(
        signal="ai_interaction_audit",
        label=SIGNAL_LABELS["ai_interaction_audit"],
        state="not_applicable",
        source="purview_ai_audit",
        note="AI interaction audit is not applicable for this cloud provider.",
    )


def cloud_components(summary: Any, cloud: str) -> dict[str, tuple[State, str]]:
    """Cloud-level states (flow logs, DNS, audit trail) delegated to the cloud adapter."""
    return adapter_for(cloud).observability_cloud_components(summary)


def workload_observability(
    asset: Any,
    summary: Any,
    *,
    components: dict[str, tuple[State, str]] | None = None,
    suppress_fix_hints: frozenset[str] = frozenset(),
) -> ObservabilityCoverage:
    """Coverage for one normalized `CommonAssetRecord` (duck-typed across dict and `_RecordPart` models)."""
    cloud = str(getattr(asset, "cloud", "azure") or "azure").lower()
    adapter = adapter_for(cloud)
    inv: Any = getattr(asset, "invocation_logging", None)
    log: dict[str, Any] = inv.model_dump() if (inv is not None and hasattr(inv, "model_dump")) else dict(inv or {})
    comp = components if components is not None else cloud_components(summary, cloud)
    managed = getattr(asset, "exposure", "") == "managed_service" or getattr(asset, "asset_type", "") == "model_service"
    sources = [str(s).lower() for s in log.get("sources") or []]
    has_traces = any("trace" in s or "app insights" in s or "applicationinsights" in s or "otel" in s for s in sources) or bool(
        getattr(asset, "field_evidence", {}).get("tools") and "O02" in (getattr(asset, "collected_by", []) or [])
    )

    states: dict[str, tuple[State, str, str]] = dict(
        adapter.observability_signal_states(asset, log, comp, managed, has_traces)
    )

    # Central invariants enforced identically across every cloud:
    # 1. Managed model APIs never have workload-level network_flow / dns paths.
    if managed:
        for sig in ("network_flow", "dns"):
            states[sig] = ("not_applicable", "", "Managed model API: no workload-level network path.")

    # 2. Usage metrics (24h observed calls/tokens -> on, otherwise silent).
    n_calls = int(log.get("call_count_24h") or 0)
    states["metrics"] = (
        ("on", "usage_metrics", "")
        if (n_calls or log.get("tokens_in_24h"))
        else ("silent", "usage_metrics", "No usage observed in 24h.")
    )

    # 3. Guardrail logging: attaching a guardrail does not prove its activity is logged -> never "on" from attachment alone.
    guards = list(getattr(asset, "guardrails_attached", None) or [])
    states["guardrail_logging"] = (
        ("unknown", "guardrail", "Guardrail attached; activity logging not verified.")
        if guards
        else ("off", "guardrail", "No guardrail attached.")
    )

    fix_hints = adapter.observability_fix_hints
    signals = []
    for sig in SIGNALS:
        st, src, note = states.get(sig, ("unknown", sig, ""))
        hint = (
            fix_hints.get(sig, "")
            if (st not in ("on", "not_applicable") and sig not in suppress_fix_hints)
            else ""
        )
        signals.append(
            SignalState(
                signal=sig,
                label=SIGNAL_LABELS.get(sig, sig),
                state=st,
                source=src,
                note=note,
                fix_hint=hint,
            )
        )

    optional_signals = [SignalState(**d) for d in adapter.observability_optional_signals(summary, asset)]
    applicable = [s for s in signals if s.state != "not_applicable"]
    on = [s for s in applicable if s.state == "on"]
    return ObservabilityCoverage(
        cloud=cloud,
        asset_id=str(getattr(asset, "asset_id", "")),
        name=str(getattr(asset, "name", "")),
        signals=signals,
        optional_signals=optional_signals,
        coverage_pct=round(100.0 * len(on) / len(applicable), 1) if applicable else 0.0,
        applicable=len(applicable),
        on_count=len(on),
        gaps=[s.signal for s in applicable if s.state != "on"],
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
        per_signal: dict[str, dict[str, int]] = {
            s: {"on": 0, "off": 0, "silent": 0, "unknown": 0, "not_applicable": 0}
            for s in SIGNALS
        }
        opt_per_signal: dict[str, dict[str, int]] = {
            s: {"on": 0, "off": 0, "silent": 0, "unknown": 0, "not_applicable": 0}
            for s in OPTIONAL_SIGNALS
        }
        for c in covs:
            for s in c.signals:
                per_signal[s.signal][s.state] += 1
            for s in c.optional_signals:
                if s.signal in opt_per_signal:
                    opt_per_signal[s.signal][s.state] += 1
        clouds[cloud] = {
            "workloads": len(covs),
            "coverage_pct": round(sum(c.coverage_pct for c in covs) / len(covs), 1) if covs else 0.0,
            "per_signal": per_signal,
            "optional_signals": opt_per_signal,
            "tenant_signals": [
                SignalState(**d).model_dump()
                for d in adapter_for(cloud).observability_optional_signals(summary)
            ],
            "workload_detail": [c.model_dump() for c in covs],
        }
    allc = [c for covs in by_cloud.values() for c in covs]
    return {
        "overall_coverage_pct": round(sum(c.coverage_pct for c in allc) / len(allc), 1) if allc else 0.0,
        "signals": list(SIGNALS),
        "optional_signals": list(OPTIONAL_SIGNALS),
        "signal_labels": dict(SIGNAL_LABELS),
        "states": ["on", "off", "silent", "unknown", "not_applicable"],
        "clouds": clouds,
    }
