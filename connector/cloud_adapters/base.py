"""
Cloud-neutral adapter contract for the Common Asset normalizer (`connector/cloud_adapters/base.py`).

The normalizer's per-workload loop is cloud-free: wherever clouds differ it delegates to the
adapter registered for that workload's cloud (`AzureAdapter`, `AwsAdapter`, `GcpAdapter`, or a
fourth cloud added via `register()`).

Design invariants:
- Zero cloud-specific defaults in `base.py` (Azure lives in `azure.py`, AWS in `aws.py`, GCP in `gcp.py`).
- Zero circular imports: `cloud_adapters/*` never imports `normalizer.py`; adapters operate on plain
  dicts/lists/tuples and `normalizer.py` wraps them into typed Pydantic `_RecordPart` / `FieldProvenance` models.
- Privacy & honesty: names/ids/booleans/counts only (never env values, secret values, or prompt text);
  unreadable/missing data is `None` or `"unknown"`, never a positive claim.
"""

from __future__ import annotations

from typing import Any, Literal

from models import DiscoveredWorkload, PostureSummary

Exposure = Literal["public_endpoint", "internal_vnet", "managed_service"]
Confidence = Literal["high", "medium", "low"]
ObsState = Literal["on", "off", "silent", "unknown", "not_applicable"]


def default_multi_source_confidence(w: DiscoveredWorkload) -> Confidence:
    """Multi-source fallback confidence when no structured classifier score is present."""
    has_otel = any("app insights" in s.lower() or "otel" in s.lower() for s in w.discovery_sources)
    has_diag = any(
        k in s.lower() for s in w.discovery_sources for k in ("diagnostics", "requestresponse", "audit")
    )
    if has_otel or ((w.is_native_azure_ai or w.workload_kind == "NATIVE_MODEL_SERVICE") and has_diag):
        return "high"
    if len(w.discovery_sources) >= 2:
        return "medium"
    return "low"


def confidence_from_score(score: float) -> Confidence:
    """Map numeric [0.0, 1.0] classifier confidence to canonical low/medium/high tier."""
    if score >= 0.70:
        return "high"
    if score >= 0.36:
        return "medium"
    return "low"


def component_to_obs_state(state: Any, *, none_means: ObsState = "unknown") -> ObsState:
    """Map cloud network/audit component vocabularies onto the shared 5 honest states."""
    s = str(state or "").lower()
    if s in ("active", "configured"):
        return "on"
    if s in ("partial", "deployed_no_telemetry"):
        return "silent"
    if s == "not_deployed":
        return "off"
    return none_means


def bool_to_obs_state(val: Any) -> ObsState:
    """Map tri-state booleans onto on / off / unknown."""
    return "on" if val is True else "off" if val is False else "unknown"


def derive_evidence_strength(signals: list[dict[str, Any]], explicit: str = "") -> str:
    """Return explicit strength when present, otherwise highest strength observed across signals."""
    if explicit:
        return explicit
    strengths = {str(s.get("strength") or "").lower() for s in signals}
    for level in ("strong", "moderate", "weak"):
        if level in strengths:
            return level
    return ""


def build_classification_evidence_dict(
    cls: dict[str, Any] | None,
    evidence: list[dict[str, Any]] | None,
    *,
    raw_telemetry_incomplete: bool | None = None,
) -> dict[str, Any]:
    """Normalize structured classification + evidence items into the shared passport/record shape."""
    cls_d = cls or {}
    ev_list = list(evidence or [])
    if not cls_d and not ev_list:
        return {}

    signals = [
        {
            "signal": e.get("signal") or e.get("signal_type"),
            "strength": getattr(e.get("strength"), "value", e.get("strength")),
            "source": getattr(e.get("source"), "value", e.get("source")),
            "summary": e.get("summary"),
        }
        for e in ev_list
    ][:20]

    tel_incomplete = (
        (not bool(cls_d.get("telemetry_complete", True)))
        or bool(cls_d.get("telemetry_incomplete"))
        or bool(raw_telemetry_incomplete)
    )
    label_raw = cls_d.get("classification") or cls_d.get("label") or ""
    label = str(getattr(label_raw, "value", label_raw))
    return {
        "classification": label,
        "strength": derive_evidence_strength(signals, str(cls_d.get("strength") or "")),
        "confidence": cls_d.get("confidence"),
        "telemetry_incomplete": tel_incomplete,
        "signals": signals,
    }


class CloudAdapter:
    """Cloud-neutral base adapter. Concrete clouds override hooks where their control/data planes differ."""

    cloud: str = "generic"
    primary_method: str = "R01"
    role_credential_kind: str = "iam_role"
    # Provenance method IDs this cloud adds on top of the 17-entry canonical R*/O*/C* catalog (id -> {name, surface}).
    extra_methods: dict[str, dict[str, str]] = {}
    # Signal -> remediation hint shown in observability views when a signal is not on / not_applicable.
    observability_fix_hints: dict[str, str] = {}

    # ---- scan & workload setup
    def prepare_scan(self, summary: PostureSummary, arm_data: dict[str, Any] | None) -> dict[str, Any]:
        """Build scan-level read-only lookup indexes once before the per-workload loop."""
        return {}

    def resource_meta(self, raw: dict[str, Any]) -> dict[str, Any]:
        """Extract the primary cloud resource metadata dict from `w.raw_evidence`."""
        return {}

    def extract_tags(self, meta: dict[str, Any]) -> dict[str, str]:
        """Extract resource tags/labels as a plain string dict (no values mutated)."""
        raw_tags = meta.get("tags")
        return {str(k): str(v) for k, v in raw_tags.items()} if isinstance(raw_tags, dict) else {}

    def tenant_and_scope(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        summary: PostureSummary,
    ) -> tuple[str, str]:
        """Return `(tenant_ref, scope)` where `scope` is optional (e.g. Azure resource group)."""
        return (summary.subscription_id, "")

    def tenant_ref(self, w: DiscoveredWorkload, raw: dict[str, Any], summary: PostureSummary) -> str:
        """Convenience wrapper returning the tenant identifier (subscription / account / project)."""
        return self.tenant_and_scope(w, raw, self.resource_meta(raw), summary)[0]

    def default_team(self, tenant_ref: str, scope: str, summary: PostureSummary) -> str:
        """Fallback team/project identifier when neither registry nor tags specify one."""
        return scope or tenant_ref

    def prepare_workload(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        tenant_ref: str,
        scope: str,
        scan_ctx: dict[str, Any],
    ) -> dict[str, Any]:
        """Cache per-workload cloud matches once so downstream hooks do not repeat lookups."""
        return {}

    # ---- identity, lifecycle & AI content
    def prompts_ref_hint(self, meta: dict[str, Any]) -> str:
        """Return an already-hashed `sha256:...` prompt reference if the collector captured one."""
        return ""

    def iac_matched(self, raw: dict[str, Any], default: bool) -> bool:
        """Reconcile live cloud IaC cross-check state with local/SCM template matching."""
        return bool(default) or str(raw.get("iac_status") or "").strip().lower() == "managed"

    def extra_activity_timestamps(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
    ) -> list[str]:
        """Return additional ISO timestamps (e.g. monitoring metric timestamps) for `last_activity`."""
        return []

    def default_model_provider(self, w: DiscoveredWorkload, raw: dict[str, Any]) -> str:
        """Fallback provider label when `w.providers` is empty."""
        return "external"

    def deployment_source(self, w: DiscoveredWorkload, raw: dict[str, Any]) -> str:
        """Where model definitions came from (control plane vs runtime telemetry)."""
        return "runtime_telemetry"

    def extend_mcp_and_knowledge(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        scan_ctx: dict[str, Any],
        wl_ctx: dict[str, Any],
        mcp_servers: list[dict[str, Any]],
        knowledge_sources: list[dict[str, Any]],
        seen_mcp: set[str],
        seen_ks: set[str],
    ) -> None:
        """Append cloud-specific MCP servers and knowledge sources (mutating lists and dedup sets)."""
        return None

    # ---- access, secrets, network, guardrails, logging
    def extend_credentials(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        secret_env_re: Any,
        creds: list[dict[str, Any]],
    ) -> None:
        """Append cloud-specific credential references (names/ids/booleans only, never values)."""
        return None

    def extend_secret_locations(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        secret_env_re: Any,
        locations: list[str],
    ) -> None:
        """Append embedded secret location identifiers (excluding managed secret-store refs)."""
        return None

    def exposure(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        scan_ctx: dict[str, Any],
        wl_ctx: dict[str, Any],
    ) -> Exposure:
        """Cloud-neutral exposure fallback (`managed_service` for native model services, else `public_endpoint`)."""
        if w.workload_kind == "NATIVE_MODEL_SERVICE":
            return "managed_service"
        return "public_endpoint"

    def extend_network_placement(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        scan_ctx: dict[str, Any],
        wl_ctx: dict[str, Any],
        placement: dict[str, Any],
    ) -> None:
        """Populate cloud-specific network placement fields on the neutral placement dict."""
        return None

    def build_guardrails(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        scan_ctx: dict[str, Any],
        wl_ctx: dict[str, Any],
    ) -> list[dict[str, str]]:
        """Return attached or inherited guardrails for this workload."""
        return []

    def extend_invocation_logging(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        logging: dict[str, Any],
    ) -> None:
        """Populate cloud-specific invocation/audit logging fields on the neutral logging dict."""
        return None

    # ---- provenance, classification & observability
    def methods_and_confidence(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        *,
        iac_matched: bool,
        embedded_secret_flag: bool,
        has_mcp: bool,
        scan_ctx: dict[str, Any],
        wl_ctx: dict[str, Any],
    ) -> tuple[list[str], Confidence]:
        """Return `(collected_by_methods, confidence)` for this workload."""
        return [self.primary_method], default_multi_source_confidence(w)

    def field_evidence_map(
        self,
        w: DiscoveredWorkload,
        methods: list[str],
        confidence: Confidence,
        *,
        iac_matched: bool,
        owner_how: str,
    ) -> dict[str, tuple[list[str], Confidence]]:
        """Map the 9 field provenance groups onto `(collected_by, confidence)` tuples."""
        primary = [self.primary_method]
        owner_conf: Confidence = "medium" if owner_how in ("upn", "alias_resolved") else "low"
        tools_conf: Confidence = "high" if w.tools_observed else "medium"
        iac_conf: Confidence = "high" if iac_matched else "medium"
        return {
            "identity": (list(primary), "high"),
            "ownership": (list(primary), owner_conf),
            "lifecycle": (list(primary), confidence),
            "models": (list(primary), confidence),
            "tools": ([m for m in methods if m in {"O02", "R12"}] or list(primary), tools_conf),
            "access": (list(primary), "high"),
            "network": ([m for m in methods if m in {self.primary_method, "O08", "C03"}] or list(primary), confidence),
            "logging": (list(primary), confidence),
            "iac_source": ([m for m in methods if m in {"C01"}] or list(primary), iac_conf),
        }

    def classification_evidence(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        scan_ctx: dict[str, Any],
        wl_ctx: dict[str, Any],
    ) -> dict[str, Any]:
        """Return structured classification evidence from `raw['classification']` + `raw['evidence']`."""
        return build_classification_evidence_dict(
            raw.get("classification"),
            raw.get("evidence"),
            raw_telemetry_incomplete=raw.get("telemetry_incomplete"),
        )

    def observability_cloud_components(self, summary: PostureSummary) -> dict[str, tuple[ObsState, str]]:
        """Return cloud-level network/audit component states (`signal -> (state, note)`)."""
        return {}

    def observability_optional_signals(
        self,
        summary: Any,
        asset: Any | None = None,
    ) -> list[dict[str, Any]]:
        """Return optional per-cloud observability signal dicts (`signal`, `label`, `state`, `source`, `note`, `fix_hint`)."""
        return []

    def observability_signal_states(
        self,
        asset: Any,
        log: dict[str, Any],
        comp: dict[str, tuple[ObsState, str]],
        managed: bool,
        has_traces: bool,
    ) -> dict[str, tuple[ObsState, str, str]]:
        """Resolve cloud-dependent observability signals (`signal -> (state, source, note)`)."""
        states: dict[str, tuple[ObsState, str, str]] = {}
        if has_traces:
            states["application_telemetry"] = ("on", "traces", "Agent/LLM spans observed.")
        else:
            states["application_telemetry"] = (
                "silent",
                "traces",
                "No application spans seen in the window (not instrumented, or no traffic).",
            )

        audit_comp = comp.get("audit")
        if audit_comp is not None:
            states["audit"] = (audit_comp[0], "audit", audit_comp[1])
        else:
            states["audit"] = ("unknown", "audit", "Audit logging state could not be verified.")

        for sig in ("network_flow", "dns"):
            if managed:
                states[sig] = ("not_applicable", "", "Managed model API: no workload-level network path.")
            else:
                st, note = comp.get(sig, ("unknown", ""))
                states[sig] = (st, sig, note)

        states["model_invocation_logging"] = (
            ("unknown", "model_invocation_logging", "Model invocation logging state not reported.")
            if managed
            else ("not_applicable", "model_invocation_logging", "")
        )
        return states

    # ---- passport v2 & capabilities
    def cloud_specific(self, w: DiscoveredWorkload, raw: dict[str, Any], asset: Any) -> dict[str, Any]:
        """Facts with no neutral home, for the passport's `cloud_specific[<cloud>]` blob. Names/ids/booleans only."""
        return {"resource_type": w.resource_type, "location": w.location}

    def surfaces_covered(
        self,
        summary: PostureSummary,
        arm_data: dict[str, Any] | None,
        discovered_types: list[str],
    ) -> list[dict[str, Any]]:
        """Return surface coverage rows for `ConnectorCapabilitiesReport`."""
        return []

    def optional_dataplanes(self, summary: PostureSummary) -> list[dict[str, Any]]:
        """Return opt-in data-plane capability entries for `ConnectorCapabilitiesReport`."""
        return []
