"""Regression tests for multi-cloud backend-to-UI contracts, packaging, and demo replay."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

from fastapi.testclient import TestClient

import config as connector_config
import demo_replay
import main as connector_main
from aibom import build_cyclonedx_aibom
from analyzer.observability import cloud_observability
from analyzer.remediation_copilot import synthesize_assisted_remediation
from cloud_adapters.azure import AzureAdapter
from history_store import ScanHistoryStore
from models import AssistedRemediationRequest, BenchmarkFinding
from normalizer import build_capabilities_report, build_passports, normalize_posture
from test_demo_mode import isolated_demo_env  # noqa: F401
from test_harmonisation_adapters import _gcp_summary
from workflow_remediation import build_remediation_workflow

ROOT = Path(__file__).resolve().parent.parent


def test_lazy_boto3_import_allows_adapters_and_demo_without_boto3() -> None:
    """Importing confidence, cloud adapters, normalizer, or AWS auth/identity must not eagerly import boto3."""
    script = """
import importlib.abc
import sys

class BlockBoto(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path, target=None):
        if fullname == "boto3" or fullname.startswith("boto3.") or fullname == "botocore" or fullname.startswith("botocore."):
            raise ModuleNotFoundError(f"blocked {fullname}")
        return None

sys.meta_path.insert(0, BlockBoto())
sys.path.insert(0, "connector")

from collectors.aws.confidence import Classification, EvidenceItem, classify_workload
from collectors.aws import auth as aws_auth
from collectors.aws.identity import build_identity_verification
from cloud_adapters.azure import AzureAdapter
from cloud_adapters.gcp import GcpAdapter
import normalizer

assert "boto3" not in sys.modules
assert "botocore" not in sys.modules
assert Classification.UNKNOWN.value == "unknown"
assert AzureAdapter.cloud == "azure"
assert GcpAdapter.cloud == "gcp"
assert callable(build_identity_verification)
assert callable(aws_auth.classify_error)
assert callable(normalizer.normalize_posture)
"""
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Subprocess failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"


def test_pyproject_includes_azure_controls_package() -> None:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    m = re.search(r"packages\s*=\s*\[([^\]]+)\]", text, re.DOTALL)
    assert m is not None
    assert '"azure_aispm.controls.azure"' in m.group(1)


def test_azure_workflow_remediation_returns_control_plan_and_dry_run_preview(
    isolated_demo_env, monkeypatch  # noqa: F811
) -> None:
    monkeypatch.delenv("AZURE_CONTROL_ENABLED", raising=False)
    monkeypatch.delenv("AZURE_CONTROL_TOKEN", raising=False)

    summary = demo_replay.get_demo_active_posture()
    live_wf = build_remediation_workflow(summary, "ca-ops-triage-crew", demo=False)
    assert live_wf["cloud"] == "azure"
    assert live_wf["execution_path"] == "opt_in_quarantine"
    assert live_wf["execution_enabled"] is False

    by_step = {s["step"]: s for s in live_wf["steps"]}
    assert by_step["plan"]["status"] == "ready"
    assert by_step["plan"]["endpoint"] == "/api/azure/controls/plan"
    assert len(by_step["plan"]["items"]) > 0
    assert by_step["dry_run"]["status"] == "available"
    assert by_step["dry_run"]["endpoint"] == "/api/azure/controls/quarantine"
    assert by_step["dry_run"]["preview"]["kind"] == "container_app"
    assert len(by_step["dry_run"]["preview"]["fingerprint"]) == 16
    assert by_step["confirm"]["status"] == "disabled"

    with TestClient(connector_main.app) as client:
        assert client.post("/api/mode", json={"mode": "demo"}).status_code == 200
        resp = client.get("/api/workflow/ca-ops-triage-crew/remediation")
        assert resp.status_code == 200
        body = resp.json()
        assert body["execution_path"] == "opt_in_quarantine"
        assert body["execution_enabled"] is False
        steps = {s["step"]: s for s in body["steps"]}
        assert steps["plan"]["status"] == "ready"
        assert len(steps["plan"]["items"]) > 0
        assert steps["dry_run"]["preview"]["steps"]


def test_aws_and_gcp_remediation_never_emit_azure_cli() -> None:
    aws_summary = demo_replay.get_demo_aws_posture()
    for w in aws_summary.workloads:
        for f in w.findings:
            assert not f.remediation_cli.lstrip().startswith("az "), f"{w.id}/{f.rule_id} leaked Azure CLI: {f.remediation_cli}"
            assert f.remediation_kind != "AZURE_CLI", f"{w.id}/{f.rule_id} had AZURE_CLI kind"
        wf = build_remediation_workflow(aws_summary, w.id)
        advice = wf["steps"][0]
        assert not advice["cli"].lstrip().startswith("az "), f"Workflow advice for {w.id} leaked Azure CLI: {advice['cli']}"
        assert not advice["cli"].lstrip().startswith("gcloud ")
        assert advice["policy"]

    # Defense-in-depth: even if a pre-built AWS finding carries an Azure CLI string, copilot strips it.
    proxy = next(w for w in aws_summary.workloads if w.id == "aws-lambda-proxy-llm-fn")
    corrupted = aws_summary.model_copy(deep=True)
    c_proxy = next(w for w in corrupted.workloads if w.id == proxy.id)
    c_proxy.findings.insert(
        0,
        BenchmarkFinding(
            rule_id="R8-SHADOW-EGRESS",
            title="Corrupted test finding",
            severity="HIGH",
            passed=False,
            evidence="test",
            remediation_cli="az network nsg rule create -g 123456789012 --nsg-name x -n DenyExternalAI",
            remediation_kind="AZURE_CLI",
        ),
    )
    adv = synthesize_assisted_remediation(
        corrupted,
        AssistedRemediationRequest(workload_id=proxy.id, rule_id="R8-SHADOW-EGRESS"),
    )
    assert adv.aws_cli.lstrip().startswith("aws ")
    assert "az network" not in adv.aws_cli
    assert adv.aws_policy

    # GCP workflow & copilot emit gcp_cli / gcp_policy cleanly and never Azure CLI.
    gcp_summary = _gcp_summary()
    gcp_wl = next(w for w in gcp_summary.workloads if w.name == "agent-svc")
    gcp_wf = build_remediation_workflow(gcp_summary, gcp_wl.id)
    gcp_advice = gcp_wf["steps"][0]
    assert gcp_advice["cli"] and not gcp_advice["cli"].lstrip().startswith(("az ", "aws "))
    assert gcp_advice["policy"]


def test_passport_accepts_both_protected_tags_and_honors_azure_control_env(monkeypatch) -> None:
    monkeypatch.delenv("AZURE_CONTROL_ENABLED", raising=False)
    summary = demo_replay.get_demo_active_posture().model_copy(deep=True)
    summary.workloads[0].tags["aispm:protected"] = "true"
    summary.workloads[1].tags["aispm-protected"] = "true"

    assets = normalize_posture(summary)
    passports = {p.name: p for p in build_passports(summary, assets)}
    assert passports[summary.workloads[0].name].controls["quarantine"]["protected"] is True
    assert passports[summary.workloads[1].name].controls["quarantine"]["protected"] is True
    assert passports[summary.workloads[0].name].controls["quarantine"]["supported"] is False
    assert passports[summary.workloads[0].name].controls["quarantine"]["execution_enabled"] is False

    monkeypatch.setenv("AZURE_CONTROL_ENABLED", "true")
    passports_on = {p.name: p for p in build_passports(summary, assets)}
    q = passports_on[summary.workloads[0].name].controls["quarantine"]
    assert q["supported"] is True
    assert q["execution_enabled"] is True
    assert q["mode"] == "opt_in_dry_run_default"


def test_aibom_cloud_filter_eliminates_cross_cloud_vulnerability_leak(
    isolated_demo_env, monkeypatch  # noqa: F811
) -> None:
    monkeypatch.setenv("AISPM_DEMO_INCLUDE_AWS", "1")
    summary = demo_replay.get_demo_active_posture()
    assets = normalize_posture(summary)
    passports = build_passports(summary, assets)

    gcp_bom = build_cyclonedx_aibom(summary, assets, passports, cloud="gcp")
    assert gcp_bom["components"] == []
    assert gcp_bom["services"] == []
    assert gcp_bom["vulnerabilities"] == []

    aws_bom = build_cyclonedx_aibom(summary, assets, passports, cloud="aws")
    aws_refs = {c["bom-ref"] for c in aws_bom["components"]}
    assert aws_refs and aws_bom["vulnerabilities"]
    assert all(a["ref"] in aws_refs for v in aws_bom["vulnerabilities"] for a in v["affects"])

    with TestClient(connector_main.app) as client:
        assert client.post("/api/mode", json={"mode": "demo"}).status_code == 200
        resp = client.get("/api/aibom?cloud=gcp")
        assert resp.status_code == 200
        body = resp.json()
        assert body["components"] == []
        assert body["vulnerabilities"] == []


def test_azure_adapter_dns_fix_hint_and_power_platform_dataplane(monkeypatch) -> None:
    monkeypatch.delenv("CONNECTOR_ENABLE_POWER_PLATFORM", raising=False)

    expected_dns_hint = "Enable Azure DNS Private Resolver security policies or Azure Firewall DNS proxy query logging."
    assert AzureAdapter.observability_fix_hints["dns"] == expected_dns_hint

    summary = demo_replay.get_demo_active_posture().model_copy(deep=True)
    assets = normalize_posture(summary)
    obs = cloud_observability(assets, summary)
    az_details = obs["clouds"]["azure"]["workload_detail"]
    dns_hints = [
        sig["fix_hint"]
        for wl in az_details
        for sig in wl["signals"]
        if sig["signal"] == "dns" and sig["state"] not in ("on", "not_applicable")
    ]
    assert dns_hints and all(h == expected_dns_hint for h in dns_hints)

    # Power Platform optional dataplane has both `scope` (str) and `scopes` (list),
    # and reflects `security_ops_posture.power_platform.status` consistently with Purview.
    summary.security_ops_posture.power_platform = {"status": "collected", "copilot_studio_agents": []}
    caps = build_capabilities_report(summary)
    pp_dp = next(d for d in caps.optional_dataplanes if d["env_var"] == "CONNECTOR_ENABLE_POWER_PLATFORM")
    assert isinstance(pp_dp["scope"], str) and "https://api.powerplatform.com/.default" in pp_dp["scope"]
    assert isinstance(pp_dp["scopes"], list) and "https://api.powerplatform.com/.default" in pp_dp["scopes"]
    assert pp_dp["enabled"] is True


def test_config_respects_explicit_aispm_data_dir_in_repo_checkout(tmp_path, monkeypatch) -> None:
    custom_dir = tmp_path / "custom-data-dir"
    monkeypatch.setenv("AISPM_DATA_DIR", str(custom_dir))
    assert connector_config._is_repo_checkout() is True
    assert connector_config.resolve_data_dir() == custom_dir

    # Also confirm module import with AISPM_DATA_DIR set resolves DEFAULT_DATA_DIR to custom_dir.
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; sys.path.insert(0, 'connector'); import config; print(config.DEFAULT_DATA_DIR)",
        ],
        cwd=str(ROOT),
        env={**connector_config.os.environ, "AISPM_DATA_DIR": str(custom_dir)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert Path(proc.stdout.strip()) == custom_dir


def test_demo_cache_respects_include_aws_and_cloud_filter_and_favicon(
    isolated_demo_env, tmp_path, monkeypatch  # noqa: F811
) -> None:
    store = ScanHistoryStore(db_path=tmp_path / "stale_demo.sqlite3", max_history=20)
    connector_main.app.state.demo_history_store = store

    # Pre-seed stale Azure-only demo history (6 workloads).
    monkeypatch.setenv("AISPM_DEMO_INCLUDE_AWS", "0")
    seeded_az = demo_replay.ensure_demo_history_seeded(store)
    assert seeded_az.total_workloads == 6
    assert seeded_az.clouds_scanned == ["azure"]

    # Now enable AISPM_DEMO_INCLUDE_AWS=1: initial GET /api/posture MUST serve 11 workloads immediately.
    monkeypatch.setenv("AISPM_DEMO_INCLUDE_AWS", "1")
    monkeypatch.setattr(connector_main, "_demo_posture", None)

    with TestClient(connector_main.app) as client:
        assert client.post("/api/mode", json={"mode": "demo"}).status_code == 200
        posture = client.get("/api/posture")
        assert posture.status_code == 200
        body = posture.json()
        assert body["total_workloads"] == 11
        assert body["clouds_scanned"] == ["azure", "aws"]
        assert body["aws_posture"]["enabled"] is True

        # GET /api/posture?cloud=gcp must NOT silently return Azure workloads.
        gcp_resp = client.get("/api/posture?cloud=gcp")
        assert gcp_resp.status_code == 200
        gcp_body = gcp_resp.json()
        assert gcp_body["total_workloads"] == 0
        assert gcp_body["workloads"] == []
        assert gcp_body["clouds_scanned"] == []
        assert gcp_body["gcp_posture"]["enabled"] is False

        # GET /api/posture?cloud=azure must return only Azure workloads.
        az_resp = client.get("/api/posture?cloud=azure")
        assert az_resp.status_code == 200
        az_body = az_resp.json()
        assert az_body["total_workloads"] == 6
        assert all(w["cloud"] == "azure" for w in az_body["workloads"])

        # Favicon returns 204 so browser HTML passport view logs zero 404s.
        fav = client.get("/favicon.ico")
        assert fav.status_code == 204

    # Switching AISPM_DEMO_INCLUDE_AWS back off also refreshes stale multi-cloud cache cleanly.
    monkeypatch.setenv("AISPM_DEMO_INCLUDE_AWS", "0")
    refreshed_az = demo_replay.ensure_demo_history_seeded(store)
    assert refreshed_az.total_workloads == 6
    assert refreshed_az.clouds_scanned == ["azure"]
