"""Passport v2 sections, exports (json/md/html), cloud-filtered AI-BOM and /api/observability."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import golden_support as g
import main as connector_main
from aibom import build_cyclonedx_aibom
from normalizer import build_passports, normalize_posture
from passport_export import passport_to_html, passport_to_markdown
from test_demo_mode import isolated_demo_env  # noqa: F401
from test_harmonisation_adapters import _gcp_summary

V2 = ("classification_evidence", "network", "observability", "controls", "lineage", "cloud_specific")


def test_passport_v2_sections_for_every_cloud():
    for name, summary in (("azure", g.azure_summary()), ("aws", g.aws_summary()), ("gcp", _gcp_summary())):
        for p in build_passports(summary, normalize_posture(summary)):
            d = p.model_dump()
            assert d["schema_version"] == "2"
            for k in V2:
                assert k in d
            assert d["observability"]["signals"] and d["controls"]["quarantine"]["mode"] in ("advisory_only", "opt_in_dry_run_default")
            assert list(d["cloud_specific"]) == [name]
            assert d["lineage"]["registry"]["sla_hours"] >= 1


def test_quarantine_is_advisory_unless_enabled(monkeypatch):
    monkeypatch.delenv("GCP_CONTROL_ENABLED", raising=False)
    s = _gcp_summary()
    p = build_passports(s, normalize_posture(s))[0]
    assert p.controls["quarantine"]["execution_enabled"] is False and p.controls["quarantine"]["mode"] == "advisory_only"
    monkeypatch.setenv("GCP_CONTROL_ENABLED", "true")
    p = build_passports(s, normalize_posture(s))[0]
    assert p.controls["quarantine"]["execution_enabled"] is True


def test_markdown_and_html_exports_escape_and_redact():
    s = _gcp_summary()
    p = build_passports(s, normalize_posture(s))[0]
    p.name = "<script>alert(1)</script> sk-proj-1234567890abcdef"
    md, htm = passport_to_markdown(p), passport_to_html(p)
    assert "sk-proj-1234567890abcdef" not in md and "sk-proj-1234567890abcdef" not in htm
    assert "<script>" not in htm and "&lt;script&gt;" in htm
    assert "## Observability coverage" in md and "<h2>Controls</h2>" in htm


def test_aibom_cloud_filter_and_properties():
    s = _gcp_summary()
    assets = normalize_posture(s)
    bom = build_cyclonedx_aibom(s, assets, build_passports(s, assets), cloud="gcp")
    apps = [c for c in bom["components"] if c["type"] == "application"]
    assert apps and all({"name": "aispm:cloud", "value": "gcp"} in c["properties"] for c in apps)
    assert any(pp["name"] == "aispm:passport_id" for c in apps for pp in c["properties"])
    assert not [c for c in build_cyclonedx_aibom(s, assets, None, cloud="aws")["components"] if c["type"] == "application"]


def test_api_endpoints_in_demo_mode(isolated_demo_env):  # noqa: F811
    with TestClient(connector_main.app) as client:
        assert client.post("/api/mode", json={"mode": "demo"}).status_code == 200
        ps = client.get("/api/passports").json()
        pid = ps[0]["passport_id"]
        assert client.get(f"/api/passports/{pid}").json()["schema_version"] == "2"
        md = client.get(f"/api/passports/{pid}?format=md")
        assert md.status_code == 200 and md.text.startswith("# AI Passport")
        html = client.get(f"/api/passports/{pid}?format=html")
        assert html.status_code == 200 and "<!doctype html>" in html.text and "text/html" in html.headers["content-type"]
        assert client.get(f"/api/passports/{pid}?format=pdf").status_code == 400
        obs = client.get("/api/observability").json()
        assert "azure" in obs["clouds"] and obs["signals"] and 0 <= obs["overall_coverage_pct"] <= 100
        assert client.get("/api/observability?cloud=gcp").json()["clouds"] == {}
        assert client.get("/api/aibom?cloud=azure").json()["bomFormat"] == "CycloneDX"
