"""Tests for POST /api/setup/scm/discover and scripts/bootstrap_integrations.py."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import threading
from typing import Any

from fastapi.testclient import TestClient
import pytest

import config as connector_config
from config import IntegrationSettingsStore, SCMConfig, SiemPushConfig
import main as connector_main
import runtime_setup
from collectors import cicd_scanner


ROOT_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT_DIR / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


class _StubServer:
    """Real TCP ThreadingHTTPServer capturing requests and returning configurable JSON routes."""

    def __init__(self, routes: dict[str, tuple[int, Any] | Any] | None = None) -> None:
        self.routes: dict[str, Any] = dict(routes or {})
        self.requests: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._make_handler())
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                headers = {k.lower(): v for k, v in self.headers.items()}
                path_only = self.path.split("?", 1)[0]
                with parent._lock:
                    parent.requests.append(
                        {
                            "method": "GET",
                            "path": path_only,
                            "full_path": self.path,
                            "headers": headers,
                        }
                    )
                route_entry = parent.routes.get(path_only, (404, {"message": "not found"}))
                if callable(route_entry):
                    status, payload = route_entry(path_only, headers, self.path)
                else:
                    status, payload = route_entry
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        return Handler

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture()
def isolated_discover_api(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    data_dir = tmp_path / "aispm-data"
    data_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("AISPM_DATA_DIR", str(data_dir))
    monkeypatch.setattr(connector_config, "DEFAULT_DATA_DIR", data_dir)
    monkeypatch.setattr(connector_main, "DEFAULT_DATA_DIR", data_dir)
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)

    for env_key in (
        "AISPM_INTEGRATION_TOKEN",
        "CONNECTOR_GITHUB_ORGS",
        "GITHUB_TOKEN",
        "CONNECTOR_GITLAB_GROUPS",
        "GITLAB_TOKEN",
        "GITLAB_BASE_URL",
        "CONNECTOR_BITBUCKET_WORKSPACES",
        "BITBUCKET_TOKEN",
        "BITBUCKET_USERNAME",
        "BITBUCKET_APP_PASSWORD",
        "BITBUCKET_BASE_URL",
        "CONNECTOR_CLIENT_ID",
    ):
        monkeypatch.delenv(env_key, raising=False)

    settings_store = IntegrationSettingsStore(db_path=data_dir / "integration_settings.sqlite3")
    monkeypatch.setattr(connector_main.app.state, "integration_settings_store", settings_store, raising=False)
    monkeypatch.setattr(connector_main.app.state, "allow_insecure_local_scm_for_tests", True, raising=False)

    with TestClient(connector_main.app) as client:
        yield client, data_dir


def test_scm_discover_github_gitlab_bitbucket_success(isolated_discover_api) -> None:
    client, _data_dir = isolated_discover_api

    gh_stub = _StubServer(
        routes={
            "/user/orgs": lambda _p, hdrs, _fp: (
                (200, [{"login": "acme-ai"}, {"login": "ml-platform"}, {"login": "acme-ai"}])
                if hdrs.get("authorization") == "Bearer ghp_TEST_DISCOVER_SECRET"
                else (401, {"message": "bad credentials"})
            ),
        }
    )
    gh_empty_stub = _StubServer(
        routes={
            "/user/orgs": (200, []),
            "/user": (200, {"login": "alice-dev"}),
        }
    )
    gl_stub = _StubServer(
        routes={
            "/api/v4/groups": lambda _p, hdrs, full_path: (
                (200, [{"full_path": "ai-eng"}, {"full_path": "ai-eng/agents"}])
                if hdrs.get("private-token") == "glpat_TEST_DISCOVER_SECRET"
                and "min_access_level=20" in full_path
                else (401, {"message": "unauthorized"})
            ),
        }
    )
    bb_stub = _StubServer(
        routes={
            "/workspaces": lambda _p, hdrs, _fp: (
                (200, {"values": [{"slug": "bb-ai-ws"}, {"slug": "bb-infra-ws"}]})
                if hdrs.get("authorization", "").startswith(("Bearer ", "Basic "))
                else (401, {"error": {"message": "unauthorized"}})
            ),
        }
    )

    try:
        r_gh = client.post(
            "/api/setup/scm/discover",
            json={
                "provider": "github",
                "base_url": gh_stub.base_url,
                "token": "ghp_TEST_DISCOVER_SECRET",
            },
        )
        assert r_gh.status_code == 200
        gh_body = r_gh.json()
        assert gh_body["ok"] is True
        assert gh_body["provider"] == "github"
        assert gh_body["items"] == ["acme-ai", "ml-platform"]
        assert "ghp_TEST_DISCOVER_SECRET" not in r_gh.text

        # Empty orgs falls back to /user hint in message without adding personal handle as org.
        r_gh_empty = client.post(
            "/api/setup/scm/discover",
            json={
                "provider": "github",
                "base_url": gh_empty_stub.base_url,
                "token": "ghp_USER_ONLY",
            },
        )
        assert r_gh_empty.status_code == 200
        assert r_gh_empty.json()["ok"] is True
        assert r_gh_empty.json()["items"] == []
        assert "alice-dev" in r_gh_empty.json()["message"]

        r_gl = client.post(
            "/api/setup/scm/discover",
            json={
                "provider": "gitlab",
                "base_url": gl_stub.base_url,
                "token": "glpat_TEST_DISCOVER_SECRET",
            },
        )
        assert r_gl.status_code == 200
        gl_body = r_gl.json()
        assert gl_body["ok"] is True
        assert gl_body["provider"] == "gitlab"
        assert gl_body["items"] == ["ai-eng", "ai-eng/agents"]

        r_bb = client.post(
            "/api/setup/scm/discover",
            json={
                "provider": "bitbucket",
                "base_url": bb_stub.base_url,
                "token": "bbt_WORKSPACE_TOKEN",
            },
        )
        assert r_bb.status_code == 200
        bb_body = r_bb.json()
        assert bb_body["ok"] is True
        assert bb_body["provider"] == "bitbucket"
        assert bb_body["items"] == ["bb-ai-ws", "bb-infra-ws"]

        # Bitbucket app password Basic Auth also works without explicit auth_mode.
        r_bb_basic = client.post(
            "/api/setup/scm/discover",
            json={
                "provider": "bitbucket",
                "base_url": bb_stub.base_url,
                "username": "alice",
                "app_password": "bb_app_pw_123",
            },
        )
        assert r_bb_basic.status_code == 200
        assert r_bb_basic.json()["ok"] is True
        assert r_bb_basic.json()["items"] == ["bb-ai-ws", "bb-infra-ws"]
        assert bb_stub.requests[-1]["headers"]["authorization"].startswith("Basic ")
    finally:
        gh_stub.close()
        gh_empty_stub.close()
        gl_stub.close()
        bb_stub.close()


def test_scm_discover_auth_demo_409_and_ssrf_blocks(
    isolated_discover_api,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, _data_dir = isolated_discover_api

    # 1. Token auth enforced when AISPM_INTEGRATION_TOKEN is set.
    monkeypatch.setenv("AISPM_INTEGRATION_TOKEN", "admin-discover-tok")
    assert client.post("/api/setup/scm/discover", json={"provider": "github"}).status_code == 401
    assert (
        client.post(
            "/api/setup/scm/discover",
            json={"provider": "github"},
            headers={"X-AISPM-Token": "wrong"},
        ).status_code
        == 401
    )

    # 2. SSRF & plaintext HTTP blocks (even when local test flag is enabled for loopback).
    hdrs = {"X-AISPM-Token": "admin-discover-tok"}
    for bad_url in (
        "https://169.254.169.254",
        "http://169.254.169.254",
        "https://10.0.0.5",
        "http://gitlab.example.com",
        "https://user:pass@gitlab.example.com",
    ):
        resp = client.post(
            "/api/setup/scm/discover",
            json={"provider": "gitlab", "base_url": bad_url, "token": "glpat_123"},
            headers=hdrs,
        )
        assert resp.status_code == 422, f"Expected 422 for {bad_url}, got {resp.status_code}"

    # 3. Prod mode (allow_insecure_local_scm_for_tests=False) blocks loopback HTTP URL.
    monkeypatch.setattr(connector_main.app.state, "allow_insecure_local_scm_for_tests", False, raising=False)
    monkeypatch.setattr(connector_main.app.state, "allow_insecure_local_siem_for_tests", False, raising=False)
    resp_loopback = client.post(
        "/api/setup/scm/discover",
        json={"provider": "github", "base_url": "http://127.0.0.1:9999", "token": "ghp_123"},
        headers=hdrs,
    )
    assert resp_loopback.status_code == 422

    # 4. Demo mode returns 409.
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: True)
    resp_demo = client.post(
        "/api/setup/scm/discover",
        json={"provider": "github"},
        headers=hdrs,
    )
    assert resp_demo.status_code == 409


def test_scm_discover_url_change_secret_protection_and_zero_token_leak(isolated_discover_api) -> None:
    client, _data_dir = isolated_discover_api

    saved_gl = _StubServer(
        routes={
            "/api/v4/groups": lambda _p, hdrs, _fp: (
                (200, [{"full_path": "saved-group"}])
                if hdrs.get("private-token") == "glpat_PERSISTED_999"
                else (401, {"message": "bad token glpat_PERSISTED_999"})
            )
        }
    )
    attacker = _StubServer(
        routes={
            "/api/v4/groups": (200, [{"full_path": "pwned"}]),
            "/user/orgs": (200, [{"login": "pwned"}]),
            "/workspaces": (200, {"values": [{"slug": "pwned"}]}),
        }
    )
    leak_echo = _StubServer(
        routes={
            "/user/orgs": lambda _p, hdrs, _fp: (
                401,
                {"message": f"invalid token {hdrs.get('authorization', '')}"},
            )
        }
    )

    try:
        # Save GitLab + GitHub + Bitbucket secrets.
        r_save = client.put(
            "/api/setup/scm",
            json={
                "gitlab_base_url": saved_gl.base_url,
                "gitlab_token": "glpat_PERSISTED_999",
                "github_token": "ghp_PERSISTED_888",
                "bitbucket_base_url": saved_gl.base_url,
                "bitbucket_username": "bbuser",
                "bitbucket_app_password": "bbpw_PERSISTED_777",
            },
        )
        assert r_save.status_code == 200

        # Same base_url without token uses saved secret safely.
        r_same = client.post(
            "/api/setup/scm/discover",
            json={"provider": "gitlab", "base_url": saved_gl.base_url},
        )
        assert r_same.status_code == 200
        assert r_same.json()["ok"] is True
        assert r_same.json()["items"] == ["saved-group"]

        # Changing base_url without passing a new token must NEVER send persisted secret.
        for payload in (
            {"provider": "gitlab", "base_url": attacker.base_url},
            {"provider": "github", "base_url": attacker.base_url},
            {"provider": "bitbucket", "base_url": attacker.base_url},
        ):
            r_changed = client.post("/api/setup/scm/discover", json=payload)
            assert r_changed.status_code == 422
        assert attacker.requests == []

        # If upstream echoes secret in error body, scrub_secrets redacts it.
        r_leak = client.post(
            "/api/setup/scm/discover",
            json={
                "provider": "github",
                "base_url": leak_echo.base_url,
                "token": "ghp_DRAFT_ECHO_SECRET",
            },
        )
        assert r_leak.status_code == 200
        body = r_leak.json()
        assert body["ok"] is False
        assert "ghp_DRAFT_ECHO_SECRET" not in r_leak.text
        assert "[REDACTED]" in body["message"]
    finally:
        saved_gl.close()
        attacker.close()
        leak_echo.close()


def test_bootstrap_scm_autodiscover_and_atomic_0600_save(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import bootstrap_integrations as wizard

    data_dir = tmp_path / "wizard-data"
    data_dir.mkdir()
    monkeypatch.setenv("AISPM_DATA_DIR", str(data_dir))
    monkeypatch.setattr(connector_config, "DEFAULT_DATA_DIR", data_dir)

    gh_stub = _StubServer(
        routes={
            "/user/orgs": lambda _p, hdrs, _fp: (
                (200, [{"login": "acme-ai"}, {"login": "sec-ops"}])
                if hdrs.get("authorization") == "Bearer ghp_CLI_TOKEN_123"
                else (401, {"message": "unauthorized"})
            ),
            "/orgs/acme-ai/repos": (200, [{"name": "repo-1"}, {"name": "repo-2"}]),
        }
    )
    gl_stub = _StubServer(
        routes={
            "/api/v4/groups": lambda _p, hdrs, _fp: (
                (200, [{"full_path": "platform/ai"}])
                if hdrs.get("private-token") == "glpat_WIZARD_456"
                else (401, {"message": "unauthorized"})
            ),
            "/api/v4/groups/platform%2Fai/projects": (200, [{"id": 10, "name": "genai-app"}]),
        }
    )
    # Bitbucket workspace token without /workspaces scope -> 403 triggers manual slug fallback.
    bb_stub = _StubServer(
        routes={
            "/workspaces": (403, {"error": {"message": "missing workspace scope"}}),
            "/repositories/manual-bb-ws": (200, {"values": [{"slug": "vertex-tf"}], "size": 1}),
        }
    )

    try:
        monkeypatch.setattr(
            wizard.shutil,
            "which",
            lambda name: "/usr/bin/gh" if name == "gh" else None,
        )

        def fake_subprocess_run(cmd, **_kwargs):
            if cmd[:3] == ["gh", "auth", "status"]:
                return subprocess.CompletedProcess(cmd, 0, stdout="Logged in", stderr="")
            if cmd[:3] == ["gh", "auth", "token"]:
                return subprocess.CompletedProcess(cmd, 0, stdout="ghp_CLI_TOKEN_123\n", stderr="")
            raise AssertionError(f"Unexpected subprocess command: {cmd}")

        monkeypatch.setattr(wizard.subprocess, "run", fake_subprocess_run)

        prompts = iter(
            [
                # GitHub: [1] Use gh login token, select org "1"
                "1",
                "1",
                # GitLab: base_url, select group "all"
                gl_stub.base_url,
                "all",
                # Bitbucket: base_url, auth mode "1" (Workspace token), manual fallback slug "manual-bb-ws"
                bb_stub.base_url,
                "1",
                "manual-bb-ws",
            ]
        )
        secrets_iter = iter(["glpat_WIZARD_456", "bb_WS_TOKEN_789"])
        opened_urls: list[str] = []
        monkeypatch.setattr(wizard.webbrowser, "open", lambda url: opened_urls.append(url) or True)

        # Dry run first: must NOT write runtime_setup.json.
        dry_prompts = iter(["1", "1"])
        rc_dry = wizard.main(
            ["--only", "github", "--no-browser", "--dry-run", "--data-dir", str(data_dir)],
            input_fn=lambda _p="": next(dry_prompts),
            getpass_fn=lambda _p="": "",
            allow_insecure_local_for_tests=True,
            github_base_url=gh_stub.base_url,
        )
        assert rc_dry == 0
        assert not (data_dir / "runtime_setup.json").exists()

        # Real run across github, gitlab, bitbucket.
        rc = wizard.main(
            ["--only", "github,gitlab,bitbucket", "--no-browser", "--data-dir", str(data_dir)],
            input_fn=lambda _p="": next(prompts),
            getpass_fn=lambda _p="": next(secrets_iter),
            allow_insecure_local_for_tests=True,
            github_base_url=gh_stub.base_url,
        )
        assert rc == 0
        assert opened_urls == []

        rt_path = data_dir / "runtime_setup.json"
        assert rt_path.is_file()
        assert stat.S_IMODE(rt_path.stat().st_mode) == 0o600
        assert not list(data_dir.glob("*.tmp"))

        cfg = SCMConfig.from_env(allow_insecure_local_for_tests=True)
        assert cfg.github_orgs == ("acme-ai",)
        assert cfg.github_token == "ghp_CLI_TOKEN_123"
        assert cfg.gitlab_groups == ("platform/ai",)
        assert cfg.gitlab_base_url == gl_stub.base_url
        assert cfg.gitlab_token == "glpat_WIZARD_456"
        assert cfg.bitbucket_workspaces == ("manual-bb-ws",)
        assert cfg.bitbucket_base_url == bb_stub.base_url
        assert cfg.bitbucket_token == "bb_WS_TOKEN_789"
    finally:
        gh_stub.close()
        gl_stub.close()
        bb_stub.close()


def test_bootstrap_alerts_webhook_splunk_and_secret_scrubbing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import bootstrap_integrations as wizard

    data_dir = tmp_path / "wizard-siem-data"
    data_dir.mkdir()
    monkeypatch.setenv("AISPM_DATA_DIR", str(data_dir))
    monkeypatch.setattr(connector_config, "DEFAULT_DATA_DIR", data_dir)

    prompts = iter(
        [
            # Alerts: select 1,3 (Defender + GuardDuty), lookback 72h
            "1,3",
            "72h",
            # Webhook: HTTPS URL (blank secret -> auto-generate 64-hex)
            "https://siem.example.com/webhook",
            # Splunk: HTTPS URL, index, source, sourcetype
            "https://splunk.example.com:8088",
            "aispm_idx",
            "",
            "",
        ]
    )
    secrets_iter = iter(["", "splunk-hec-secret-999"])

    rc = wizard.main(
        ["--only", "alerts,webhook,splunk", "--data-dir", str(data_dir)],
        input_fn=lambda _p="": next(prompts),
        getpass_fn=lambda _p="": next(secrets_iter),
    )
    assert rc == 0

    out = capsys.readouterr().out
    assert "splunk-hec-secret-999" not in out

    store = IntegrationSettingsStore(db_path=data_dir / "integration_settings.sqlite3")
    toggles = store.get_toggles()
    assert toggles["defender_alerts_pull_enabled"] is True
    assert toggles["sentinel_alerts_pull_enabled"] is False
    assert toggles["guardduty_alerts_pull_enabled"] is True
    assert toggles["scc_alerts_pull_enabled"] is False

    siem_cfg = SiemPushConfig.from_env()
    assert siem_cfg.alert_lookback_hours == 72
    assert siem_cfg.webhook_url == "https://siem.example.com/webhook"
    assert len(siem_cfg.webhook_secret) == 64
    int(siem_cfg.webhook_secret, 16)  # Valid 64-char hex HMAC secret
    assert siem_cfg.webhook_secret not in out
    assert siem_cfg.splunk_hec_url == "https://splunk.example.com:8088"
    assert siem_cfg.splunk_hec_token == "splunk-hec-secret-999"
    assert siem_cfg.splunk_hec_index == "aispm_idx"
    assert stat.S_IMODE((data_dir / "runtime_setup.json").stat().st_mode) == 0o600


def test_bootstrap_sentinel_az_parsing_and_sp_isolation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import bootstrap_integrations as wizard

    data_dir = tmp_path / "wizard-sentinel-data"
    data_dir.mkdir()
    monkeypatch.setenv("AISPM_DATA_DIR", str(data_dir))
    monkeypatch.setattr(connector_config, "DEFAULT_DATA_DIR", data_dir)
    monkeypatch.setenv("CONNECTOR_CLIENT_ID", "ro-connector-client-id-1111")

    dces_json = json.dumps(
        [
            {
                "id": "/subscriptions/sub-1/resourceGroups/rg-sec/providers/Microsoft.Insights/dataCollectionEndpoints/dce-aispm",
                "name": "dce-aispm",
                "resourceGroup": "rg-sec",
                "location": "eastus",
                "logsIngestion": {"endpoint": "https://dce-aispm-abcd.eastus-1.ingest.monitor.azure.com"},
            }
        ]
    )
    dcrs_json = json.dumps(
        [
            {
                "id": "/subscriptions/sub-1/resourceGroups/rg-sec/providers/Microsoft.Insights/dataCollectionRules/dcr-aispm",
                "name": "dcr-aispm",
                "immutableId": "dcr-0123456789abcdef0123456789abcdef",
                "streamDeclarations": {"Custom-TruvanAIFindings_CL": {}},
            }
        ]
    )

    # 1. Unit check: SP isolation rejects appId == CONNECTOR_CLIENT_ID (case-insensitive).
    same_sp_json = json.dumps(
        {
            "appId": "RO-CONNECTOR-CLIENT-ID-1111",
            "password": "sentinel-secret-should-not-leak",
            "tenant": "tenant-1",
        }
    )
    with pytest.raises(ValueError, match="CONNECTOR_CLIENT_ID"):
        wizard.parse_az_sp_output(same_sp_json, connector_client_id="ro-connector-client-id-1111")

    # 2. Full bootstrap_sentinel flow with mocked az CLI returning colliding appId first -> refuses & does not assign role!
    monkeypatch.setattr(wizard.shutil, "which", lambda name: "/usr/bin/az" if name == "az" else None)
    az_calls: list[list[str]] = []

    def fake_az_colliding(cmd, **_kwargs):
        az_calls.append(cmd)
        if cmd[:3] == ["az", "account", "show"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"id": "sub-1", "tenantId": "tenant-1"}), stderr="")
        if cmd[:3] == ["az", "account", "list"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps([{"id": "sub-1", "name": "Prod", "tenantId": "tenant-1", "isDefault": True}]), stderr="")
        if cmd[:2] == ["az", "rest"] and any("dataCollectionEndpoints" in part for part in cmd):
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"value": json.loads(dces_json)}), stderr="")
        if cmd[:2] == ["az", "rest"] and any("dataCollectionRules" in part for part in cmd):
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"value": json.loads(dcrs_json)}), stderr="")
        if cmd[:4] == ["az", "ad", "sp", "create-for-rbac"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=same_sp_json, stderr="")
        if cmd[:3] == ["az", "role", "assignment"]:
            raise AssertionError("Must never assign role when appId == CONNECTOR_CLIENT_ID")
        raise AssertionError(f"Unexpected az cmd: {cmd}")

    monkeypatch.setattr(wizard.subprocess, "run", fake_az_colliding)
    prompts_collide = iter(["1", "1", "1", "", "y"])
    rc_collide = wizard.main(
        ["--only", "sentinel", "--data-dir", str(data_dir)],
        input_fn=lambda _p="": next(prompts_collide),
    )
    assert rc_collide != 0
    assert not (data_dir / "runtime_setup.json").exists()

    # 3. Dry-run Sentinel never invokes SP creation or role assignment and writes no file.
    def fake_az_dry_run(cmd, **_kwargs):
        if cmd[:3] == ["az", "account", "show"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"id": "sub-1", "tenantId": "tenant-1"}), stderr="")
        if cmd[:3] == ["az", "account", "list"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps([{"id": "sub-1", "name": "Prod", "tenantId": "tenant-1", "isDefault": True}]), stderr="")
        if cmd[:2] == ["az", "rest"] and any("dataCollectionEndpoints" in part for part in cmd):
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"value": json.loads(dces_json)}), stderr="")
        if cmd[:2] == ["az", "rest"] and any("dataCollectionRules" in part for part in cmd):
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"value": json.loads(dcrs_json)}), stderr="")
        raise AssertionError(f"Dry-run must not invoke mutating az command: {cmd}")

    monkeypatch.setattr(wizard.subprocess, "run", fake_az_dry_run)
    prompts_dry = iter(["1", "1", "1", ""])
    rc_dry = wizard.main(
        ["--only", "sentinel", "--dry-run", "--data-dir", str(data_dir)],
        input_fn=lambda _p="": next(prompts_dry),
    )
    assert rc_dry == 0
    assert not (data_dir / "runtime_setup.json").exists()

    # 4. Valid isolated SP flow -> creates SP, assigns Monitoring Metrics Publisher on DCR scope, saves 6 fields (0600), zero secret in stdout.
    isolated_sp_json = json.dumps(
        {
            "appId": "push-sp-client-id-2222",
            "password": "SUPER_SECRET_SENTINEL_PASSWORD_XYZ",
            "tenant": "tenant-1",
        }
    )
    az_calls.clear()

    def fake_az_valid(cmd, **_kwargs):
        az_calls.append(cmd)
        if cmd[:3] == ["az", "account", "show"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"id": "sub-1", "tenantId": "tenant-1"}), stderr="")
        if cmd[:3] == ["az", "account", "list"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps([{"id": "sub-1", "name": "Prod", "tenantId": "tenant-1", "isDefault": True}]), stderr="")
        if cmd[:2] == ["az", "rest"] and any("dataCollectionEndpoints" in part for part in cmd):
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"value": json.loads(dces_json)}), stderr="")
        if cmd[:2] == ["az", "rest"] and any("dataCollectionRules" in part for part in cmd):
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"value": json.loads(dcrs_json)}), stderr="")
        if cmd[:4] == ["az", "ad", "sp", "create-for-rbac"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=isolated_sp_json, stderr="")
        if cmd[:3] == ["az", "role", "assignment"]:
            assert "Monitoring Metrics Publisher" in cmd
            assert "--scope" in cmd
            return subprocess.CompletedProcess(cmd, 0, stdout="{}", stderr="")
        raise AssertionError(f"Unexpected az cmd: {cmd}")

    monkeypatch.setattr(wizard.subprocess, "run", fake_az_valid)
    capsys.readouterr()
    prompts_ok = iter(["1", "1", "1", "", "y"])
    rc_ok = wizard.main(
        ["--only", "sentinel", "--data-dir", str(data_dir)],
        input_fn=lambda _p="": next(prompts_ok),
    )
    assert rc_ok == 0

    out = capsys.readouterr().out
    assert "SUPER_SECRET_SENTINEL_PASSWORD_XYZ" not in out

    siem_cfg = SiemPushConfig.from_env()
    assert siem_cfg.sentinel_dce_url == "https://dce-aispm-abcd.eastus-1.ingest.monitor.azure.com"
    assert siem_cfg.sentinel_dcr_immutable_id == "dcr-0123456789abcdef0123456789abcdef"
    assert siem_cfg.sentinel_stream_name == "Custom-TruvanAIFindings_CL"
    assert siem_cfg.sentinel_push_tenant_id == "tenant-1"
    assert siem_cfg.sentinel_push_client_id == "push-sp-client-id-2222"
    assert siem_cfg.sentinel_push_client_secret == "SUPER_SECRET_SENTINEL_PASSWORD_XYZ"
    assert siem_cfg.sentinel_identity_isolated is True
    assert stat.S_IMODE((data_dir / "runtime_setup.json").stat().st_mode) == 0o600


def test_bootstrap_terraform_opa_templates_and_missing_tag_audit(tmp_path: Path) -> None:
    import bootstrap_integrations as wizard

    out_dir = tmp_path / "repo"
    out_dir.mkdir()
    gen = wizard.generate_terraform_opa_templates(out_dir, dry_run=False)

    gh_path = out_dir / ".github/workflows/truvanai-terraform-opa-gate.yml"
    gl_path = out_dir / ".gitlab-ci-terraform-opa.yml"
    assert gh_path.is_file()
    assert gl_path.is_file()
    gh_text = gh_path.read_text(encoding="utf-8")
    gl_text = gl_path.read_text(encoding="utf-8")
    assert "terraform show -json tfplan.binary > tfplan.json" in gh_text
    assert "opa eval" in gh_text
    assert "terraform show -json tfplan.binary > tfplan.json" in gl_text
    assert "opa eval" in gl_text
    assert len(gen["written"]) == 2

    # Verify generated GitHub workflow + deploy workflow passes cicd_scanner with ZERO CICD5 findings.
    deploy_gh = """name: Deploy
on: [push]
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@692973e3d937129bcbf40652eb9f2f61becf3332
      - run: terraform apply -auto-approve
"""
    gh_scan = cicd_scanner.scan_pipelines(
        [
            {"path": ".github/workflows/truvanai-terraform-opa-gate.yml", "text": gh_text},
            {"path": ".github/workflows/deploy.yml", "text": deploy_gh},
        ],
        ai_context=True,
    )
    assert gh_scan["parse_errors"] == []
    assert [f for f in gh_scan["findings"] if f["rule_id"] == "CICD5-MISSING-IAC-OPA-GATE"] == []

    # Verify generated GitLab template included in .gitlab-ci.yml passes cicd_scanner with ZERO CICD5 findings.
    gitlab_root = """include:
  - local: .gitlab-ci-terraform-opa.yml

stages:
  - validate
  - deploy

deploy-infra:
  stage: deploy
  script:
    - terraform apply -auto-approve
"""
    gl_scan = cicd_scanner.scan_pipelines(
        [
            {"path": ".gitlab-ci.yml", "text": gitlab_root},
            {"path": ".gitlab-ci-terraform-opa.yml", "text": gl_text},
        ],
        ai_context=True,
    )
    assert gl_scan["parse_errors"] == []
    assert [f for f in gl_scan["findings"] if f["rule_id"] == "CICD5-MISSING-IAC-OPA-GATE"] == []

    # Audit workloads/scm_terraform_scenarios/ -> all resources have owner & team tags.
    scenarios_audit = wizard.audit_terraform_owner_tags(ROOT_DIR / "workloads" / "scm_terraform_scenarios")
    assert scenarios_audit["total_resources"] >= 7
    assert scenarios_audit["missing_tags"] == []
    assert scenarios_audit["ok"] is True

    # Audit a Terraform directory with missing owner/team tags -> flags resource cleanly.
    bad_tf_dir = tmp_path / "bad-tf"
    bad_tf_dir.mkdir()
    (bad_tf_dir / "main.tf").write_text(
        'resource "aws_sagemaker_endpoint" "untagged" {\n'
        '  name                 = "untagged-ep"\n'
        '  endpoint_config_name = "cfg"\n'
        '  tags = {\n'
        '    env = "dev"\n'
        '  }\n'
        '}\n',
        encoding="utf-8",
    )
    bad_audit = wizard.audit_terraform_owner_tags(bad_tf_dir)
    assert bad_audit["ok"] is False
    assert bad_audit["total_resources"] == 1
    assert len(bad_audit["missing_tags"]) == 1
    assert bad_audit["missing_tags"][0]["address"] == "aws_sagemaker_endpoint.untagged"
    assert bad_audit["missing_tags"][0]["missing"] == ["owner", "team"]


def test_bootstrap_cli_validation_browser_and_ssrf_guards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import bootstrap_integrations as wizard

    data_dir = tmp_path / "cli-guards"
    data_dir.mkdir()
    monkeypatch.setenv("AISPM_DATA_DIR", str(data_dir))
    monkeypatch.setattr(connector_config, "DEFAULT_DATA_DIR", data_dir)

    # Unknown --only step exits 2.
    assert wizard.main(["--only", "nonexistent", "--data-dir", str(data_dir)]) == 2

    # SSRF URL in webhook exits non-zero and writes nothing.
    prompts_ssrf = iter(["http://169.254.169.254/latest/meta-data"])
    assert (
        wizard.main(
            ["--only", "webhook", "--data-dir", str(data_dir)],
            input_fn=lambda _p="": next(prompts_ssrf),
        )
        == 1
    )
    assert not (data_dir / "runtime_setup.json").exists()

    # GitHub without gh CLI opens PAT URL in browser when --no-browser is omitted.
    opened: list[str] = []
    monkeypatch.setattr(wizard.shutil, "which", lambda _name: None)
    monkeypatch.setattr(wizard.webbrowser, "open", lambda url: opened.append(url) or True)
    assert (
        wizard.main(
            ["--only", "github", "--data-dir", str(data_dir)],
            input_fn=lambda _p="": "",
            getpass_fn=lambda _p="": "",
        )
        == 0
    )
    assert opened == [wizard.GITHUB_FINE_GRAINED_PAT_URL]


def test_bootstrap_ux_defaults_enter_selects_all_and_normalizes_web_urls() -> None:
    import bootstrap_integrations as wizard

    # Blank Enter selects all discovered items; explicit 'skip' skips.
    assert (
        wizard._select_from_discovered(
            label="GitHub organizations",
            discovered=["Bit-Aura", "Acme"],
            validator=lambda _x: None,
            input_fn=lambda _p="": "",
        )
        == ["Bit-Aura", "Acme"]
    )
    assert (
        wizard._select_from_discovered(
            label="GitHub organizations",
            discovered=["Bit-Aura"],
            validator=lambda _x: None,
            input_fn=lambda _p="": "skip",
        )
        == []
    )
    assert wizard._normalize_gitlab_base_url("https://gitlab.com/Sreejesh06") == "https://gitlab.com"
    assert wizard._normalize_gitlab_base_url("https://gitlab.corp.local/team") == "https://gitlab.corp.local"
    assert wizard._normalize_bitbucket_base_url("https://bitbucket.org/account/workspaces") == "https://api.bitbucket.org/2.0"
    assert wizard._normalize_bitbucket_base_url("http://127.0.0.1:9999") == "http://127.0.0.1:9999"


def test_discover_bitbucket_user_workspaces_nested_slug_fallback() -> None:
    from routers.setup_router import discover_bitbucket_workspaces

    stub = _StubServer(
        routes={
            "/user/workspaces": (
                200,
                {
                    "values": [
                        {
                            "type": "workspace_access",
                            "workspace": {"slug": "truvanai-sreejesh", "name": "truvanai-sreejesh"},
                        }
                    ]
                },
            )
        }
    )
    try:
        res = discover_bitbucket_workspaces(
            username="sreejesh@truvanai.com",
            app_password="ATATT_test_token",
            base_url=stub.base_url,
            allow_insecure_local_for_tests=True,
        )
        assert res["ok"] is True
        assert res["items"] == ["truvanai-sreejesh"]
    finally:
        stub.close()
