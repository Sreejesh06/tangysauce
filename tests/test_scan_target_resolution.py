"""Regression tests for multi-cloud target resolution, local repo scan opt-in, and /api/repo-scan caching/demo mode."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import demo_replay
import main as connector_main
from collectors import repo_scanner
from demo_replay import AWS_DEMO_FILE
from history_store import ScanHistoryStore


def _aws_fixture() -> dict:
    return json.loads(AWS_DEMO_FILE.read_text(encoding="utf-8"))


def _stub_azure_collectors(monkeypatch, sample_config, sample_identity) -> None:
    monkeypatch.setattr(connector_main.ConnectorConfig, "from_env", classmethod(lambda cls: sample_config))
    monkeypatch.setattr(connector_main, "verify_reader_only_access", lambda _cfg: sample_identity)
    monkeypatch.setattr(
        connector_main,
        "discover_control_plane",
        lambda _cfg: {"workspaces": [], "ai_accounts": [], "compute_apps": []},
    )
    monkeypatch.setattr(connector_main, "mine_application_logs", lambda _cfg, _ws: {})
    monkeypatch.setattr(connector_main, "mine_network_flows", lambda _cfg, _ws, _hosts: {})


def test_expected_clouds_all_mirrors_configured_providers(monkeypatch) -> None:
    monkeypatch.delenv("GCP_PROJECT_IDS", raising=False)
    monkeypatch.delenv("AWS_REGIONS", raising=False)
    monkeypatch.delenv("AWS_ROLE_ARN", raising=False)
    assert connector_main._expected_clouds("all") == {"azure"}

    monkeypatch.setenv("AWS_REGIONS", "us-east-1")
    assert connector_main._resolve_cloud_target(None) == "all"
    assert connector_main._expected_clouds("all") == {"azure", "aws"}

    monkeypatch.setenv("GCP_PROJECT_IDS", "demo-gcp-proj")
    assert connector_main._expected_clouds("all") == {"azure", "gcp", "aws"}

    monkeypatch.delenv("AWS_REGIONS", raising=False)
    assert connector_main._expected_clouds("all") == {"azure", "gcp"}
    assert connector_main._expected_clouds("gcp") == {"gcp"}
    assert connector_main._expected_clouds("aws") == {"aws"}


def test_all_target_skips_gcp_when_only_aws_is_configured(
    tmp_path, monkeypatch, sample_config, sample_identity
) -> None:
    aws_data = _aws_fixture()
    aws_calls = {"count": 0}

    def fake_discover_aws(_cfg):
        aws_calls["count"] += 1
        return aws_data

    monkeypatch.setenv("AWS_REGIONS", "us-east-1")
    monkeypatch.delenv("GCP_PROJECT_IDS", raising=False)
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    _stub_azure_collectors(monkeypatch, sample_config, sample_identity)
    fake_aws = SimpleNamespace(discover_aws=fake_discover_aws, verify_aws_reader_access=lambda _cfg: aws_data["auth"])
    monkeypatch.setattr(connector_main, "_load_aws_collector", lambda: fake_aws)
    monkeypatch.setattr(connector_main, "_live_posture", None)
    monkeypatch.setattr(connector_main, "_last_platform", None)

    connector_main.app.state.history_store = ScanHistoryStore(db_path=tmp_path / "b1_hist.sqlite3")
    try:
        # Target resolves to "all" because AWS is configured, but GCP is not configured.
        summary = connector_main.execute_live_scan()
        assert summary.clouds_scanned == ["azure", "aws"]
        assert summary.aws_posture.enabled is True
        assert summary.gcp_posture.enabled is False
        assert aws_calls["count"] == 1

        # load_or_scan(cloud="all") should reuse the cached azure+aws posture without rescanning.
        cached = connector_main.load_or_scan(cloud="all")
        assert cached is summary
        assert aws_calls["count"] == 1
    finally:
        connector_main.app.state.history_store = None


def test_explicit_gcp_target_still_requires_gcp_project_ids(
    tmp_path, monkeypatch, sample_config, sample_identity
) -> None:
    monkeypatch.setenv("AWS_REGIONS", "us-east-1")
    monkeypatch.delenv("GCP_PROJECT_IDS", raising=False)
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    _stub_azure_collectors(monkeypatch, sample_config, sample_identity)
    monkeypatch.setattr(connector_main, "_live_posture", None)

    connector_main.app.state.history_store = ScanHistoryStore(db_path=tmp_path / "b1_gcp_hist.sqlite3")
    try:
        with pytest.raises(KeyError, match="GCP_PROJECT_IDS"):
            connector_main.execute_live_scan(cloud="gcp")
    finally:
        connector_main.app.state.history_store = None


def test_live_scan_skips_product_root_when_local_repo_path_unset(
    tmp_path, monkeypatch, sample_config, sample_identity
) -> None:
    monkeypatch.delenv("CONNECTOR_LOCAL_REPO_PATH", raising=False)
    monkeypatch.delenv("CONNECTOR_GITHUB_REPOS", raising=False)
    monkeypatch.delenv("CONNECTOR_ADO_REPOS", raising=False)
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    _stub_azure_collectors(monkeypatch, sample_config, sample_identity)
    monkeypatch.setattr(connector_main, "_live_posture", None)

    connector_main.app.state.history_store = ScanHistoryStore(db_path=tmp_path / "b5_hist.sqlite3")
    try:
        summary = connector_main.execute_live_scan(cloud="azure")
        repo_scan = summary.security_ops_posture.repo_scan
        assert repo_scan["root_dir"] == ""
        assert repo_scan["bicep_files_count"] == 0
        assert repo_scan["terraform_files_count"] == 0
        assert repo_scan["manifests_scanned"] == 0
        assert repo_scan["source_files_scanned"] == 0
        assert repo_scan["ai_sdks_detected"] == []
    finally:
        connector_main.app.state.history_store = None


def test_repo_scan_scans_remote_only_without_local_repo_path(monkeypatch) -> None:
    monkeypatch.delenv("CONNECTOR_LOCAL_REPO_PATH", raising=False)
    monkeypatch.setenv("CONNECTOR_GITHUB_REPOS", "acme/ai-service")
    monkeypatch.delenv("CONNECTOR_ADO_REPOS", raising=False)
    repo_scanner._REMOTE_IAC_CACHE.clear()

    def fail_local_walk(_base):
        raise AssertionError("local filesystem must not be walked when CONNECTOR_LOCAL_REPO_PATH is unset")

    monkeypatch.setattr(repo_scanner, "_iter_repo_files", fail_local_walk)
    monkeypatch.setattr(
        repo_scanner,
        "_scan_github_repos",
        lambda _repos, _tok: [
            {
                "repo": "acme/ai-service",
                "source": "github_api",
                "files_scanned": 2,
                "ai_sdks": ["anthropic"],
                "terraform_resources": 1,
                "bicep_resources": 0,
                "arm_resources": 0,
                "remote_declarations": {
                    "aoai-remote": {
                        "resource_type": "microsoft.cognitiveservices/accounts",
                        "source": "acme/ai-service:main.tf:1",
                    }
                },
            }
        ],
    )

    result = repo_scanner.scan_repository_ai_inventory()
    assert result["status"] == "scanned"
    assert result["root_dir"] == ""
    assert result["bicep_files_count"] == 0
    assert result["manifests_scanned"] == 0
    assert result["ai_sdks_detected"] == ["anthropic"]
    assert result["remote_iac_declarations_count"] == 1
    assert [r["repo"] for r in result["github_repos_scanned"]] == ["acme/ai-service"]


def test_repo_scan_honors_local_repo_path_env_and_explicit_root_arg(
    tmp_path, monkeypatch, sample_config, sample_identity
) -> None:
    env_repo = tmp_path / "customer-env-repo"
    env_repo.mkdir()
    (env_repo / "requirements.txt").write_text("cohere>=5.0\n", encoding="utf-8")

    arg_repo = tmp_path / "explicit-arg-repo"
    arg_repo.mkdir()
    (arg_repo / "requirements.txt").write_text("mistralai>=1.0\n", encoding="utf-8")

    monkeypatch.setenv("CONNECTOR_LOCAL_REPO_PATH", str(env_repo))
    monkeypatch.delenv("CONNECTOR_GITHUB_REPOS", raising=False)
    monkeypatch.delenv("CONNECTOR_ADO_REPOS", raising=False)

    env_result = repo_scanner.scan_repository_ai_inventory()
    assert env_result["status"] == "scanned"
    assert env_result["root_dir"] == "customer-env-repo"
    assert env_result["ai_sdks_detected"] == ["cohere"]

    arg_result = repo_scanner.scan_repository_ai_inventory(arg_repo)
    assert arg_result["status"] == "scanned"
    assert arg_result["root_dir"] == "explicit-arg-repo"
    assert arg_result["ai_sdks_detected"] == ["mistralai"]

    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    _stub_azure_collectors(monkeypatch, sample_config, sample_identity)
    monkeypatch.setattr(connector_main, "_live_posture", None)
    connector_main.app.state.history_store = ScanHistoryStore(db_path=tmp_path / "b5_env_hist.sqlite3")
    try:
        summary = connector_main.execute_live_scan(cloud="azure")
        assert summary.security_ops_posture.repo_scan["root_dir"] == "customer-env-repo"
        assert summary.security_ops_posture.repo_scan["ai_sdks_detected"] == ["cohere"]
    finally:
        connector_main.app.state.history_store = None


FRONTEND_REPO_SCAN_KEYS = {
    "status",
    "bicep_files_count",
    "terraform_files_count",
    "arm_templates_count",
    "remote_iac_declarations_count",
    "ai_sdks_detected",
    "github_repos_scanned",
    "ado_repos_scanned",
    "dockerfiles_count",
}


def test_repo_scan_endpoint_demo_mode_never_scans_disk_or_remotes(tmp_path, monkeypatch) -> None:
    local_repo = tmp_path / "should-not-be-read"
    local_repo.mkdir()
    (local_repo / "requirements.txt").write_text("openai\n", encoding="utf-8")

    monkeypatch.setenv("CONNECTOR_LOCAL_REPO_PATH", str(local_repo))
    monkeypatch.setenv("CONNECTOR_GITHUB_REPOS", "acme/private-repo")
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: True)
    monkeypatch.setattr(connector_main, "_demo_posture", None)

    def forbid_scan(*_args, **_kwargs):
        raise AssertionError("GET /api/repo-scan must not run a live scan in demo mode")

    monkeypatch.setattr(connector_main, "scan_repository_ai_inventory", forbid_scan)

    with TestClient(connector_main.app) as client:
        # Without demo posture repo_scan, returns empty frontend-compatible payload marked as demo.
        resp = client.get("/api/repo-scan")
        assert resp.status_code == 200
        body = resp.json()
        assert FRONTEND_REPO_SCAN_KEYS <= set(body)
        assert body["status"] == "demo"
        assert body["demo"] is True
        assert body["mode"] == "demo"
        assert body["ai_sdks_detected"] == []
        assert body["bicep_files_count"] == 0
        assert body["github_repos_scanned"] == []

        # With demo posture carrying repo_scan data, returns that data without mutating it or scanning.
        demo_summary = demo_replay.get_demo_active_posture()
        demo_repo_payload = {
            "status": "scanned",
            "bicep_files_count": 3,
            "ai_sdks_detected": ["openai"],
            "github_repos_scanned": [{"repo": "demo/repo"}],
        }
        demo_summary = demo_summary.model_copy(
            update={
                "security_ops_posture": demo_summary.security_ops_posture.model_copy(
                    update={"repo_scan": dict(demo_repo_payload)}
                )
            }
        )
        monkeypatch.setattr(connector_main, "_demo_posture", demo_summary)

        resp2 = client.get("/api/repo-scan")
        assert resp2.status_code == 200
        body2 = resp2.json()
        assert FRONTEND_REPO_SCAN_KEYS <= set(body2)
        assert body2["demo"] is True
        assert body2["mode"] == "demo"
        assert body2["bicep_files_count"] == 3
        assert body2["ai_sdks_detected"] == ["openai"]
        assert body2["github_repos_scanned"] == [{"repo": "demo/repo"}]
        assert "demo" not in demo_summary.security_ops_posture.repo_scan


def test_repo_scan_endpoint_live_mode_reuses_last_live_scan_cache(
    tmp_path, monkeypatch, sample_config, sample_identity
) -> None:
    calls = {"count": 0}

    def fake_repo_scan(*_args, **_kwargs):
        calls["count"] += 1
        res = repo_scanner.empty_repo_scan_result(status="scanned", root_dir="customer-app")
        res["ai_sdks_detected"] = [f"sdk-run-{calls['count']}"]
        res["bicep_files_count"] = calls["count"]
        return res

    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    _stub_azure_collectors(monkeypatch, sample_config, sample_identity)
    monkeypatch.setattr(connector_main, "scan_repository_ai_inventory", fake_repo_scan)
    monkeypatch.setattr(connector_main, "_live_posture", None)
    monkeypatch.setattr(connector_main, "_demo_posture", None)

    connector_main.app.state.history_store = ScanHistoryStore(db_path=tmp_path / "b6_live_hist.sqlite3")
    try:
        with TestClient(connector_main.app) as client:
            scan_resp = client.post("/api/scan?cloud=azure")
            assert scan_resp.status_code == 200
            assert calls["count"] == 1

            r1 = client.get("/api/repo-scan")
            r2 = client.get("/api/repo-scan")
            assert r1.status_code == 200 and r2.status_code == 200
            assert calls["count"] == 1
            assert FRONTEND_REPO_SCAN_KEYS <= set(r1.json())
            assert r1.json()["ai_sdks_detected"] == ["sdk-run-1"]
            assert r2.json()["ai_sdks_detected"] == ["sdk-run-1"]
    finally:
        connector_main.app.state.history_store = None


def test_repo_scan_endpoint_live_mode_scans_once_when_no_live_scan_cached(monkeypatch) -> None:
    calls = {"count": 0}

    def fake_repo_scan(*_args, **_kwargs):
        calls["count"] += 1
        res = repo_scanner.empty_repo_scan_result(status="scanned", root_dir="")
        res["ai_sdks_detected"] = ["anthropic"]
        return res

    monkeypatch.delenv("CONNECTOR_LOCAL_REPO_PATH", raising=False)
    monkeypatch.delenv("CONNECTOR_GITHUB_REPOS", raising=False)
    monkeypatch.delenv("CONNECTOR_ADO_REPOS", raising=False)
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    monkeypatch.setattr(connector_main, "scan_repository_ai_inventory", fake_repo_scan)
    monkeypatch.setattr(connector_main, "_live_posture", None)
    if hasattr(connector_main, "_last_repo_scan"):
        monkeypatch.setattr(connector_main, "_last_repo_scan", None)

    with TestClient(connector_main.app) as client:
        r1 = client.get("/api/repo-scan")
        r2 = client.get("/api/repo-scan")
        assert r1.status_code == 200 and r2.status_code == 200
        assert calls["count"] == 1
        assert r1.json()["ai_sdks_detected"] == ["anthropic"]
        assert r2.json()["ai_sdks_detected"] == ["anthropic"]


def test_discover_terraform_declarations_requires_explicit_root_or_local_repo_env(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.delenv("CONNECTOR_LOCAL_REPO_PATH", raising=False)

    def fail_local_walk(_base):
        raise AssertionError("discover_terraform_declarations must not walk local disk without explicit root/env")

    with monkeypatch.context() as ctx:
        ctx.setattr(repo_scanner, "_iter_repo_files", fail_local_walk)
        assert repo_scanner.discover_terraform_declarations() == {}
        assert repo_scanner.discover_terraform_declarations("") == {}

    assert not hasattr(repo_scanner, "ROOT_DIR")

    env_repo = tmp_path / "env-tf"
    env_repo.mkdir()
    (env_repo / "main.tf").write_text(
        'resource "azurerm_cognitive_account" "aoai" {\n  name = "aoai-from-env"\n}\n',
        encoding="utf-8",
    )
    arg_repo = tmp_path / "arg-tf"
    arg_repo.mkdir()
    (arg_repo / "main.tf").write_text(
        'resource "azurerm_cognitive_account" "aoai" {\n  name = "aoai-from-arg"\n}\n',
        encoding="utf-8",
    )

    monkeypatch.setenv("CONNECTOR_LOCAL_REPO_PATH", str(env_repo))
    assert set(repo_scanner.discover_terraform_declarations()) == {"aoai-from-env"}
    assert set(repo_scanner.discover_terraform_declarations(arg_repo)) == {"aoai-from-arg"}


def test_repo_scan_reports_not_configured_and_skipped_telemetry_when_no_source_set(
    tmp_path, monkeypatch, sample_config, sample_identity
) -> None:
    monkeypatch.delenv("CONNECTOR_LOCAL_REPO_PATH", raising=False)
    monkeypatch.delenv("CONNECTOR_GITHUB_REPOS", raising=False)
    monkeypatch.delenv("CONNECTOR_ADO_REPOS", raising=False)

    direct = repo_scanner.scan_repository_ai_inventory()
    assert direct["status"] == "not_configured"
    assert direct["root_dir"] == ""
    assert direct["ai_sdks_detected"] == []

    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    _stub_azure_collectors(monkeypatch, sample_config, sample_identity)
    monkeypatch.setattr(connector_main, "_live_posture", None)
    connector_main.app.state.history_store = ScanHistoryStore(db_path=tmp_path / "item1_hist.sqlite3")
    try:
        summary = connector_main.execute_live_scan(cloud="azure")
        assert summary.security_ops_posture.repo_scan["status"] == "not_configured"
        repo_tel = next(t for t in summary.collector_telemetry if t["stage"] == "repo_scan")
        assert repo_tel["status"] == "skipped"

        # When a real repo source is configured, status remains "scanned" and telemetry "ok".
        configured_repo = tmp_path / "configured-repo"
        configured_repo.mkdir()
        (configured_repo / "requirements.txt").write_text("openai>=1.0\n", encoding="utf-8")
        monkeypatch.setenv("CONNECTOR_LOCAL_REPO_PATH", str(configured_repo))

        summary_cfg = connector_main.execute_live_scan(cloud="azure")
        assert summary_cfg.security_ops_posture.repo_scan["status"] == "scanned"
        repo_tel_cfg = next(t for t in summary_cfg.collector_telemetry if t["stage"] == "repo_scan")
        assert repo_tel_cfg["status"] == "ok"
    finally:
        connector_main.app.state.history_store = None
