from __future__ import annotations

import golden_support as g
from analyzer.observability import SIGNALS, cloud_observability
from normalizer import normalize_posture
from test_harmonisation_adapters import _gcp_summary

STATES = {"on", "off", "silent", "unknown", "not_applicable"}


def test_every_cloud_reports_all_signals_in_known_states():
    for summary in (g.azure_summary(), g.aws_summary(), _gcp_summary()):
        for a in normalize_posture(summary):
            assert [s["signal"] for s in a.observability["signals"]] == list(SIGNALS)
            assert {s["state"] for s in a.observability["signals"]} <= STATES
            assert 0.0 <= a.observability["coverage_pct"] <= 100.0


def test_missing_data_is_never_on():
    # GCP fixture has no traces, no Data Access config, no component states: nothing may be reported "on" for those signals.
    a = {x.name: x for x in normalize_posture(_gcp_summary())}["agent-svc"]
    st = {s["signal"]: s["state"] for s in a.observability["signals"]}
    assert st["audit"] == "unknown" and st["network_flow"] in ("off", "unknown") and st["application_telemetry"] == "silent"
    assert st["guardrail_logging"] == "off"  # no guardrail attached
    assert "audit" in a.observability["gaps"]


def test_managed_model_service_has_no_workload_network_signals():
    summary = g.azure_summary()
    # Same rule as analyzer/observability.py: managed exposure or a model service (public AOAI is `public_endpoint`).
    managed = [a for a in normalize_posture(summary) if a.exposure == "managed_service" or a.asset_type == "model_service"]
    assert managed
    for a in managed:
        st = {s["signal"]: s["state"] for s in a.observability["signals"]}
        assert st["network_flow"] == "not_applicable" and st["dns"] == "not_applicable"


def test_rollup_per_cloud():
    summary = _gcp_summary()
    out = cloud_observability(normalize_posture(summary), summary)
    assert set(out["clouds"]) == {"gcp"} and out["clouds"]["gcp"]["workloads"] == 3
    assert out["clouds"]["gcp"]["per_signal"]["audit"]["unknown"] == 3
