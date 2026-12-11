"""Offline tests for `aispm` CLI, packaging config, standalone fallback, and SPA serving."""

from __future__ import annotations

from copy import deepcopy
import json

from fastapi.testclient import TestClient

import azure_aispm
import cli
import config as connector_config
import main as connector_main
from models import (
    BenchmarkFinding,
    DiscoveredWorkload,
    PostureSummary,
)


def _sample_summary(sample_config, sample_identity, risk_score: int, risk_level: str) -> PostureSummary:
    workload = DiscoveredWorkload(
        id="ca-test-workload",
        name="ca-test-workload",
        resource_id="/subscriptions/sub/resourceGroups/rg/providers/Microsoft.App/containerApps/ca-test-workload",
        resource_type="microsoft.app/containerapps",
        location="uaenorth",
        workload_kind="STEALTH_SHADOW_LLM" if risk_score >= 80 else "NON_AGENT_LLM_APP",
        is_shadow_ai=risk_score >= 50,
        discovery_sources=["ARM Resource Graph", "Network / VNet Flow Logs"],
        risk_score=risk_score,
        risk_level=risk_level,
        findings=[
            BenchmarkFinding(
                rule_id="R9-DARK-AI-BLINDSPOT" if risk_score >= 80 else "R10-SAFE-BASELINE",
                title="Test finding",
                severity=risk_level,
                passed=risk_score < 26,
                owasp_agentic=["ASI10"] if risk_score >= 80 else [],
                owasp_llm=["LLM02"] if risk_score >= 80 else [],
                mitre_atlas=["AML.T0034"] if risk_score >= 80 else [],
                evidence="Synthetic test evidence",
            )
        ],
    )
    return PostureSummary(
        scanned_at="2026-12-11T16:00:00Z",
        subscription_id=sample_config.subscription_id,
        resource_group=sample_config.resource_group,
        location=sample_config.location,
        identity=sample_identity,
        org_risk_score=risk_score,
        total_workloads=1,
        native_count=0 if risk_score >= 80 else 1,
        shadow_count=1 if risk_score >= 80 else 0,
        agent_count=0,
        multi_agent_count=0,
        safe_count=1 if risk_level == "SAFE" else 0,
        risky_count=1 if risk_level in ("HIGH", "CRITICAL") else 0,
        total_tokens_24h=120,
        external_egress_bytes_24h=512 if risk_score >= 80 else 0,
        workloads=[workload],
    )


def test_cli_version_flag(capsys):
    rc = cli.main(["--version"])
    out = capsys.readouterr().out.strip()
    assert rc == 0
    assert out == f"azure-aispm {azure_aispm.__version__}"


def test_cli_init_creates_and_protects_env_file(tmp_path, capsys):
    env_file = tmp_path / "nested" / ".env"
    rc1 = cli.main(["init", "--env-file", str(env_file), "--subscription-id", "sub-123"])
    out1 = capsys.readouterr().out
    assert rc1 == 0
    assert env_file.is_file()
    content = env_file.read_text(encoding="utf-8")
    assert "CONNECTOR_SUBSCRIPTION_ID=sub-123" in content
    assert 'az ad sp create-for-rbac --name "aispm-readonly-connector" --role "Reader" --scopes "/subscriptions/sub-123"' in out1

    # Refuses overwrite without --force
    rc2 = cli.main(["init", "--env-file", str(env_file)])
    err2 = capsys.readouterr().err
    assert rc2 == 1
    assert "already exists" in err2

    # Allows overwrite with --force
    rc3 = cli.main(["init", "--env-file", str(env_file), "--subscription-id", "sub-999", "--force"])
    assert rc3 == 0
    assert "CONNECTOR_SUBSCRIPTION_ID=sub-999" in env_file.read_text(encoding="utf-8")


def test_load_env_respects_exported_shell_env(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "CONNECTOR_TENANT_ID=from-file\nAZURE_RESOURCE_GROUP=rg-from-file\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("CONNECTOR_TENANT_ID", "from-shell")
    monkeypatch.delenv("AZURE_RESOURCE_GROUP", raising=False)
    monkeypatch.setenv("AISPM_ENV_FILE", str(env_file))

    connector_config.load_env()
    assert connector_config.os.environ["CONNECTOR_TENANT_ID"] == "from-shell"
    assert connector_config.os.environ["AZURE_RESOURCE_GROUP"] == "rg-from-file"


def test_cli_scan_fail_on_thresholds_and_output(tmp_path, monkeypatch, capsys, sample_config, sample_identity):
    critical_summary = _sample_summary(sample_config, sample_identity, risk_score=82, risk_level="CRITICAL")
    monkeypatch.setattr(cli.main_mod, "execute_live_scan", lambda: deepcopy(critical_summary))

    out_json = tmp_path / "report.json"
    rc_fail = cli.main(["scan", "--fail-on", "CRITICAL", "--output", str(out_json)])
    stdout_table = capsys.readouterr().out
    assert rc_fail == 2
    assert "ca-test-workload" in stdout_table
    assert "CRITICAL" in stdout_table
    assert "ASI10" in stdout_table
    assert json.loads(out_json.read_text(encoding="utf-8"))["org_risk_score"] == 82

    rc_pass = cli.main(["scan", "--fail-on", "NONE", "--format", "json"])
    stdout_json = capsys.readouterr().out
    assert rc_pass == 0
    assert json.loads(stdout_json)["total_workloads"] == 1


def test_cli_verify_identity_exit_codes(monkeypatch, capsys, sample_config, sample_identity):
    monkeypatch.setattr(cli.config.ConnectorConfig, "from_env", classmethod(lambda cls: sample_config))
    monkeypatch.setattr(cli.auth_verifier, "verify_reader_only_access", lambda _cfg: sample_identity)
    assert cli.main(["verify-identity"]) == 0
    assert "Least-Privilege Reader  : True" in capsys.readouterr().out

    non_reader = sample_identity.model_copy(update={"is_least_privilege_reader": False})
    monkeypatch.setattr(cli.auth_verifier, "verify_reader_only_access", lambda _cfg: non_reader)
    assert cli.main(["verify-identity", "--json"]) == 1
    assert '"is_least_privilege_reader": false' in capsys.readouterr().out


def test_standalone_spa_serving_and_missing_workloads(tmp_path, monkeypatch):
    static_dir = tmp_path / "static"
    static_dir.mkdir(parents=True)
    (static_dir / "index.html").write_text("<html><body>AI-SPM UI</body></html>", encoding="utf-8")
    (static_dir / "probe.js").write_text("console.log('ok');", encoding="utf-8")

    monkeypatch.setattr(connector_main, "STATIC_DIR", static_dir)

    def _raise_missing():
        raise ModuleNotFoundError("workloads not packaged")

    monkeypatch.setattr(connector_main, "_import_run_testcases", _raise_missing)

    with TestClient(connector_main.app) as client:
        root_res = client.get("/")
        assert root_res.status_code == 200
        assert "AI-SPM UI" in root_res.text

        spa_res = client.get("/overview")
        assert spa_res.status_code == 200
        assert "AI-SPM UI" in spa_res.text

        file_res = client.get("/probe.js")
        assert file_res.status_code == 200
        assert "console.log('ok');" in file_res.text

        api_missing = client.get("/api/missing")
        assert api_missing.status_code == 404

        tc_list = client.get("/api/testcases")
        assert tc_list.status_code == 200
        assert tc_list.json() == []

        tc_run = client.post("/api/run-testcase/TC-01")
        assert tc_run.status_code == 404
