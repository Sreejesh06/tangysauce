"""Unit & API tests for regulatory & assurance compliance crosswalks."""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

from aibom import build_cyclonedx_aibom  # noqa: E402
from compliance_crosswalk import (  # noqa: E402
    build_compliance_summary,
    compliance_control_url,
    resolve_compliance_frameworks,
    workload_compliance_frameworks,
)
import demo_replay  # noqa: E402
import main as connector_main  # noqa: E402
from models import BenchmarkFinding  # noqa: E402
from normalizer import build_passports, normalize_posture  # noqa: E402
from test_demo_mode import isolated_demo_env  # noqa: F401, E402  # pyright: ignore[reportImplicitRelativeImport, reportUnusedImport]
from test_harmonisation_adapters import _gcp_summary  # noqa: E402  # pyright: ignore[reportImplicitRelativeImport, reportPrivateUsage]


def test_finding_validator_populates_crosswalk_across_domains():
    hitl = BenchmarkFinding(
        rule_id="R3-NO-HITL",
        title="No human approval on refund tool",
        severity="HIGH",
        passed=False,
        owasp_llm=["LLM06"],
        owasp_agentic=["ASI09"],
        mitre_atlas=["AML.T0061"],
        evidence="ai.hitl.required=false",
    )
    assert "Art.14" in hitl.compliance_frameworks["eu_ai_act"]
    assert "MANAGE-2.4" in hitl.compliance_frameworks["nist_ai_rmf"]
    assert "A.9.2" in hitl.compliance_frameworks["iso_42001"]
    assert "SOC2-CC6.1" in hitl.compliance_frameworks["privacy_and_assurance"]

    pii = resolve_compliance_frameworks(
        owasp_agentic=["ASI06"],
        owasp_llm=["LLM02"],
        mitre_atlas=["AML.T0051"],
        rule_id="R7-PII-EXPOSURE",
    )
    assert "Art.10" in pii["eu_ai_act"]
    assert "A.7.4" in pii["iso_42001"]
    assert "DPDP-Sec.8(5)" in pii["privacy_and_assurance"]
    assert "HIPAA-164.312(a)(1)" in pii["privacy_and_assurance"]

    url = compliance_control_url("Art.14")
    assert url is not None and url.startswith("https://")


def test_passports_and_aibom_carry_regulatory_crosswalks_for_all_clouds():
    for cloud_name, summary in (
        ("azure", demo_replay.get_demo_active_posture()),
        ("aws", demo_replay.get_demo_aws_posture()),
        ("gcp", _gcp_summary()),
    ):
        assets = normalize_posture(summary)
        passports = build_passports(summary, assets)
        assert passports
        assert any(
            p.compliance_frameworks.get("eu_ai_act")
            and p.compliance_frameworks.get("nist_ai_rmf")
            and p.compliance_frameworks.get("iso_42001")
            for p in passports
        ), f"Expected compliance_frameworks populated for {cloud_name}"

        bom = build_cyclonedx_aibom(summary, assets, passports, cloud=cloud_name)
        app_comps = [c for c in bom["components"] if c["bom-ref"] == assets[0].asset_id or c["type"] in ("application", "platform")]
        assert any(
            prop["name"] == "aispm:eu_ai_act"
            for comp in app_comps
            for prop in comp.get("properties", [])
        ), f"Expected aispm:eu_ai_act AI-BOM property for {cloud_name}"
        if bom["vulnerabilities"]:
            assert any(
                adv["title"].startswith(("Art.", "NIST", "GOVERN", "MAP", "MEASURE", "MANAGE", "A.", "SOC2", "ISO27001", "HIPAA", "DPDP"))
                for v in bom["vulnerabilities"]
                for adv in v.get("advisories", [])
            )


def test_compliance_summary_and_api_endpoint(isolated_demo_env: object) -> None:  # noqa: F811
    summary = demo_replay.get_demo_active_posture()
    comp = build_compliance_summary(summary)
    assert comp["workloads_evaluated"] == summary.total_workloads
    assert set(comp["frameworks"].keys()) == {"eu_ai_act", "nist_ai_rmf", "iso_42001", "privacy_and_assurance"}
    assert 0.0 <= comp["overall_compliance_pct"] <= 100.0
    assert workload_compliance_frameworks(summary.workloads[0]) is not None

    with TestClient(connector_main.app) as client:
        assert client.post("/api/mode", json={"mode": "demo"}).status_code == 200
        res = client.get("/api/compliance")
        assert res.status_code == 200
        body = res.json()
        assert body["cloud_filter"] == "all"
        assert "eu_ai_act" in body["frameworks"]
        assert "nist_ai_rmf" in body["frameworks"]
        assert "iso_42001" in body["frameworks"]
        assert "privacy_and_assurance" in body["frameworks"]

        gcp_res = client.get("/api/compliance?cloud=gcp")
        assert gcp_res.status_code == 200
        assert gcp_res.json()["cloud_filter"] == "gcp"
        assert gcp_res.json()["workloads_evaluated"] == 0
