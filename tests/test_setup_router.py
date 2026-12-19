"""Integration and security tests for click-to-configure setup backend & Stage 2 fixes."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import stat
import threading
import time
from typing import Any

from fastapi.testclient import TestClient
import httpx
import pytest

import config as connector_config
from config import IntegrationSettingsStore, SCMConfig, SiemPushConfig
import main as connector_main
from models import (
    AzureSecurityOpsPosture,
    BenchmarkFinding,
    DiscoveredWorkload,
    IdentityVerification,
    PostureSummary,
)
from registry_store import AIRegistryStore
import runtime_setup


class _StubServer:
    """Real TCP ThreadingHTTPServer capturing requests and returning configurable JSON routes."""

    def __init__(self, routes: dict[str, tuple[int, Any]] | None = None) -> None:
        self.routes: dict[str, tuple[int, Any]] = dict(routes or {})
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

            def _handle(self, method: str) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                raw_body = self.rfile.read(length) if length > 0 else b""
                body_text = raw_body.decode("utf-8", errors="replace")
                headers = {k.lower(): v for k, v in self.headers.items()}
                path_only = self.path.split("?", 1)[0]
                with parent._lock:
                    parent.requests.append(
                        {
                            "method": method,
                            "path": path_only,
                            "full_path": self.path,
                            "headers": headers,
                            "body_text": body_text,
                        }
                    )
                route_entry = parent.routes.get(path_only, (200, {"ok": True}))
                if callable(route_entry):
                    status, payload = route_entry(path_only, headers, body_text)
                else:
                    status, payload = route_entry
                if isinstance(payload, bytes):
                    raw = payload
                    ctype = "text/plain; charset=utf-8"
                else:
                    raw = json.dumps(payload).encode("utf-8")
                    ctype = "application/json"
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                self._handle("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._handle("POST")

        return Handler

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture()
def isolated_setup_api(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    data_dir = tmp_path / "aispm-data"
    data_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("AISPM_DATA_DIR", str(data_dir))
    monkeypatch.setattr(connector_config, "DEFAULT_DATA_DIR", data_dir)
    monkeypatch.setattr(connector_main, "DEFAULT_DATA_DIR", data_dir)
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    monkeypatch.setattr(connector_main, "_code_cicd_cache", None)
    monkeypatch.setattr(connector_main, "_code_cicd_cache_loaded", False)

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
        "CONNECTOR_ADO_ORGS",
        "ADO_PAT",
        "ADO_BEARER_TOKEN",
        "CONNECTOR_LOCAL_REPO_PATH",
        "CONNECTOR_WEBHOOK_URL",
        "CONNECTOR_WEBHOOK_SECRET",
        "SENTINEL_DCE_URL",
        "SENTINEL_DCR_IMMUTABLE_ID",
        "SENTINEL_PUSH_TENANT_ID",
        "SENTINEL_PUSH_CLIENT_ID",
        "SENTINEL_PUSH_CLIENT_SECRET",
        "CONNECTOR_CLIENT_ID",
        "SPLUNK_HEC_URL",
        "SPLUNK_HEC_TOKEN",
    ):
        monkeypatch.delenv(env_key, raising=False)

    settings_store = IntegrationSettingsStore(db_path=data_dir / "integration_settings.sqlite3")
    reg_store = AIRegistryStore(db_path=data_dir / "ai_registry.sqlite3")
    from integrations.siem_push import SiemPushWatermarkStore

    wm_store = SiemPushWatermarkStore(db_path=data_dir / "siem_watermarks.sqlite3")

    monkeypatch.setattr(connector_main.app.state, "integration_settings_store", settings_store, raising=False)
    monkeypatch.setattr(connector_main.app.state, "registry_store", reg_store, raising=False)
    monkeypatch.setattr(connector_main.app.state, "siem_watermark_store", wm_store, raising=False)
    monkeypatch.setattr(connector_main.app.state, "allow_insecure_local_siem_for_tests", True, raising=False)
    monkeypatch.setattr(connector_main.app.state, "allow_insecure_local_scm_for_tests", True, raising=False)

    now_utc = datetime.now(timezone.utc).replace(microsecond=0)

    def _iso(minutes_ago: int = 0) -> str:
        return (now_utc - timedelta(minutes=minutes_ago)).isoformat().replace("+00:00", "Z")

    summary = PostureSummary(
        scanned_at=_iso(0),
        subscription_id="sub-setup-test",
        resource_group="rg-setup-test",
        location="eastus",
        identity=IdentityVerification(
            client_id="ro-client-id",
            principal_object_id="principal-obj-1",
            subscription_id="sub-setup-test",
            assigned_roles=[{"role_name": "Reader"}],
            is_least_privilege_reader=True,
        ),
        org_risk_score=65,
        total_workloads=1,
        native_count=1,
        shadow_count=0,
        agent_count=0,
        multi_agent_count=0,
        safe_count=0,
        risky_count=1,
        total_tokens_24h=0,
        external_egress_bytes_24h=0,
        workloads=[
            DiscoveredWorkload(
                id="aoai-prod-01",
                name="aoai-prod-01",
                resource_id="/subscriptions/sub-setup-test/resourceGroups/rg-setup-test/providers/Microsoft.CognitiveServices/accounts/aoai-prod-01",
                resource_type="Microsoft.CognitiveServices/accounts",
                workload_kind="NATIVE_MODEL_SERVICE",
                location="eastus",
                is_agent=False,
                findings=[
                    BenchmarkFinding(
                        rule_id="C1-PUBLIC-NETWORK",
                        title="Public network access enabled",
                        severity="HIGH",
                        passed=False,
                        evidence="Public network access is enabled; token=whsec_RUNTIME_TEST_SECRET_99",
                    )
                ],
                security_alerts=[
                    {
                        "id": "alert-w-1",
                        "system_alert_id": "guid-w-alert-1",
                        "title": "Unusual OpenAI API key enumeration",
                        "severity": "High",
                        "status": "New",
                        "time_generated_utc": _iso(60),
                        "resource_id": "/subscriptions/sub-setup-test/resourceGroups/rg-setup-test/providers/Microsoft.CognitiveServices/accounts/aoai-prod-01",
                    }
                ],
                sentinel_incidents=[
                    {
                        "id": "inc-w-1",
                        "incident_number": "202",
                        "title": "AI Workload Incident via Alert Link",
                        "status": "Active",
                        "severity": "High",
                        "alert_ids": ["guid-secops-alert-1"],
                        "time_generated_utc": _iso(30),
                    }
                ],
            )
        ],
        security_ops_posture=AzureSecurityOpsPosture(
            defender_alerts=[
                {
                    "id": "alert-secops-1",
                    "system_alert_id": "guid-secops-alert-1",
                    "title": "Suspicious Azure OpenAI prompt injection spike",
                    "severity": "High",
                    "status": "New",
                    "time_generated_utc": _iso(45),
                    "resource_id": "/subscriptions/sub-setup-test/resourceGroups/rg-setup-test/providers/Microsoft.CognitiveServices/accounts/aoai-prod-01",
                }
            ],
            sentinel_incidents=[
                {
                    "id": "inc-secops-1",
                    "incident_number": "101",
                    "title": "Active OpenAI Incident",
                    "status": "Active",
                    "severity": "Medium",
                    "resource_id": "/subscriptions/sub-setup-test/resourceGroups/rg-setup-test/providers/Microsoft.CognitiveServices/accounts/aoai-prod-01",
                    "time_generated_utc": _iso(40),
                }
            ],
        ),
    )
    monkeypatch.setattr(connector_main, "_live_posture", summary)

    with TestClient(connector_main.app) as client:
        yield client, data_dir, settings_store, reg_store, wm_store, summary


def test_runtime_setup_atomic_0600_and_symlink_and_repo_root_guards(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    runtime_setup.update_scm_setup(
        {"github_orgs": ["acme-ai"], "github_token": "ghp_secret_0600_test"},
        data_dir=data_dir,
    )
    target = data_dir / "runtime_setup.json"
    assert target.is_file()
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert not list(data_dir.glob("*.tmp"))

    # Repo root placement is rejected.
    with pytest.raises(runtime_setup.RuntimeSetupError):
        runtime_setup.resolve_runtime_setup_path(runtime_setup.ROOT_DIR)

    # Symlinked target file is rejected on load & save.
    sym_dir = tmp_path / "sym-target-dir"
    sym_dir.mkdir()
    real_other = tmp_path / "elsewhere.json"
    real_other.write_text("{}", encoding="utf-8")
    (sym_dir / "runtime_setup.json").symlink_to(real_other)
    with pytest.raises(runtime_setup.RuntimeSetupError):
        runtime_setup.load_runtime_setup(data_dir=sym_dir)
    with pytest.raises(runtime_setup.RuntimeSetupError):
        runtime_setup.save_runtime_setup({"scm": {}, "alerts": {}, "siem": {}}, data_dir=sym_dir)

    # Symlinked parent directory is rejected.
    sym_parent = tmp_path / "sym-parent"
    sym_parent.symlink_to(data_dir)
    with pytest.raises(runtime_setup.RuntimeSetupError):
        runtime_setup.load_runtime_setup(data_dir=sym_parent)


def test_setup_auth_token_loopback_origin_vite_proxy_cors_and_demo_409(
    isolated_setup_api,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, _data_dir, _settings, _reg, _wm, _summary = isolated_setup_api

    # 1. Token unset: loopback Vite dev proxy (Origin http://localhost:5173 -> Host 127.0.0.1:8000) works.
    async def _run_peer_ip_checks() -> None:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=connector_main.app, client=("127.0.0.1", 54321)),
            base_url="http://127.0.0.1:8000",
        ) as local_client:
            r_vite = await local_client.put(
                "/api/setup/scm",
                json={"github_orgs": ["vite-org"]},
                headers={"Origin": "http://localhost:5173", "Host": "127.0.0.1:8000"},
            )
            assert r_vite.status_code == 200
            assert r_vite.json()["scm"]["github"]["orgs"] == ["vite-org"]

            # Remote CSRF Origin or Referer -> 403 on setup, /api/mode, and /api/cicd-posture/refresh.
            for path, body in (
                ("/api/setup/scm", {"github_orgs": ["evil"]}),
                ("/api/mode", {"mode": "live"}),
                ("/api/cicd-posture/refresh", {}),
            ):
                r_csrf = await local_client.post(
                    path,
                    json=body,
                    headers={"Origin": "https://evil.attacker.com", "Host": "127.0.0.1:8000"},
                )
                assert r_csrf.status_code == 403

            r_ref = await local_client.put(
                "/api/setup/alerts",
                json={"alert_lookback_hours": 24},
                headers={"Referer": "https://evil.attacker.com/phish", "Host": "127.0.0.1:8000"},
            )
            assert r_ref.status_code == 403

        # Remote peer IP -> 403 when token unset.
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=connector_main.app, client=("203.0.113.55", 50000)),
            base_url="http://127.0.0.1:8000",
        ) as remote_client:
            assert (await remote_client.get("/api/setup/overview")).status_code == 403
            assert (await remote_client.post("/api/mode", json={"mode": "live"})).status_code == 403
            assert (await remote_client.post("/api/cicd-posture/refresh")).status_code == 403

    asyncio.run(_run_peer_ip_checks())

    # CORS preflight must NOT allow wildcard or evil origins.
    r_opt = client.options(
        "/api/setup/overview",
        headers={
            "Origin": "https://evil.attacker.com",
            "Access-Control-Request-Method": "PUT",
        },
    )
    assert r_opt.headers.get("access-control-allow-origin") != "*"
    assert r_opt.headers.get("access-control-allow-origin") != "https://evil.attacker.com"

    # 2. Token configured: overview withholds URLs/orgs until unlocked; bad token -> 401.
    monkeypatch.setenv("AISPM_INTEGRATION_TOKEN", "admin-tok-xyz")
    r_locked = client.get("/api/setup/overview")
    assert r_locked.status_code == 200
    locked_body = r_locked.json()
    assert locked_body == {"auth_required": True, "unlocked": False, "demo_mode": False}
    assert "vite-org" not in json.dumps(locked_body)

    assert client.get("/api/setup/overview", headers={"X-AISPM-Token": "wrong"}).status_code == 401
    assert client.put("/api/setup/scm", json={"github_orgs": ["x"]}).status_code == 401
    assert client.post("/api/cicd-posture/refresh").status_code == 401

    r_unlocked = client.get("/api/setup/overview", headers={"X-AISPM-Token": "admin-tok-xyz"})
    assert r_unlocked.status_code == 200
    assert r_unlocked.json()["unlocked"] is True
    assert r_unlocked.json()["scm"]["github"]["orgs"] == ["vite-org"]

    # 3. Demo mode 409 block on ALL /api/setup/* mutations/tests/scans and /api/integrations/settings.
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: True)
    hdrs = {"X-AISPM-Token": "admin-tok-xyz"}
    assert client.put("/api/setup/scm", json={"github_orgs": ["a"]}, headers=hdrs).status_code == 409
    assert client.post("/api/setup/scm/test", json={"provider": "github", "orgs": ["a"]}, headers=hdrs).status_code == 409
    assert client.post("/api/setup/scm/scan", headers=hdrs).status_code == 409
    assert client.put("/api/setup/alerts", json={"defender_alerts_pull_enabled": True}, headers=hdrs).status_code == 409
    assert client.put("/api/setup/siem", json={"siem_push_enabled": True}, headers=hdrs).status_code == 409
    assert client.post("/api/setup/siem/test", json={"sinks": ["webhook"]}, headers=hdrs).status_code == 409
    assert client.put("/api/integrations/settings", json={"siem_push_webhook_enabled": True}, headers=hdrs).status_code == 409
    assert client.patch("/api/integrations/settings", json={"siem_push_webhook_enabled": True}, headers=hdrs).status_code == 409


def test_blank_preserves_secret_clear_tokens_and_url_change_secret_protection(
    isolated_setup_api,
) -> None:
    client, _data_dir, _settings, _reg, _wm, _summary = isolated_setup_api

    gl_saved = _StubServer(
        routes={
            "/api/v4/groups/ai-team/projects": lambda _p, hdrs, _b: (
                (200, [{"id": 1, "name": "agent-1"}, {"id": 2, "name": "agent-2"}])
                if hdrs.get("private-token") == "glpat_SAVED_SECRET_777"
                else (401, {"message": "unauthorized"})
            )
        }
    )
    gl_attacker = _StubServer()
    try:
        # Save GitLab group + secret + base URL.
        r_save = client.put(
            "/api/setup/scm",
            json={
                "gitlab_groups": ["ai-team"],
                "gitlab_base_url": gl_saved.base_url,
                "gitlab_token": "glpat_SAVED_SECRET_777",
            },
        )
        assert r_save.status_code == 200
        body = r_save.json()
        assert body["scm"]["gitlab"]["has_token"] is True
        assert body["scm"]["gitlab"]["token_hint"] == "••••_777"
        assert "glpat_SAVED_SECRET_777" not in json.dumps(body)

        # Blank/omitted token preserves saved secret.
        r_preserve = client.put(
            "/api/setup/scm",
            json={
                "gitlab_groups": ["ai-team", "ai-team/sub"],
                "gitlab_base_url": gl_saved.base_url,
                "gitlab_token": "",
            },
        )
        assert r_preserve.status_code == 200
        assert r_preserve.json()["scm"]["gitlab"]["has_token"] is True
        assert SCMConfig.from_env(allow_insecure_local_for_tests=True).gitlab_token == "glpat_SAVED_SECRET_777"

        # Testing against saved URL with blank token uses saved token and succeeds.
        r_test_ok = client.post(
            "/api/setup/scm/test",
            json={"provider": "gitlab", "groups": ["ai-team"], "base_url": gl_saved.base_url},
        )
        assert r_test_ok.status_code == 200
        test_body = r_test_ok.json()
        assert test_body["ok"] is True
        assert test_body["results"][0]["repo_count"] == 2

        # Changing base_url without supplying a new token MUST NOT send the stored secret!
        r_url_swap = client.post(
            "/api/setup/scm/test",
            json={"provider": "gitlab", "groups": ["ai-team"], "base_url": gl_attacker.base_url},
        )
        assert r_url_swap.status_code == 422
        assert gl_attacker.requests == []

        # SSRF URL on /api/setup/scm/test is rejected with 422.
        r_ssrf = client.post(
            "/api/setup/scm/test",
            json={"provider": "gitlab", "groups": ["ai-team"], "base_url": "https://169.254.169.254"},
        )
        assert r_ssrf.status_code == 422

        # clear_tokens explicitly removes stored secret.
        r_clear = client.put(
            "/api/setup/scm",
            json={"clear_tokens": ["gitlab_token"]},
        )
        assert r_clear.status_code == 200
        assert r_clear.json()["scm"]["gitlab"]["has_token"] is False
        assert SCMConfig.from_env(allow_insecure_local_for_tests=True).gitlab_token == ""
    finally:
        gl_saved.close()
        gl_attacker.close()


def test_siem_setup_isolation_422_url_change_guard_and_test_ocsf_without_toggle(
    isolated_setup_api,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, _data_dir, _settings, _reg, _wm, _summary = isolated_setup_api
    monkeypatch.setenv("CONNECTOR_CLIENT_ID", "ro-sp-client-123")

    wh_saved = _StubServer()
    wh_other = _StubServer()
    try:
        # Sentinel SP isolation conflict -> 422.
        r_conflict = client.put(
            "/api/setup/siem",
            json={
                "sentinel_push_client_id": "RO-SP-CLIENT-123",
                "sentinel_push_tenant_id": "tenant-1",
            },
        )
        assert r_conflict.status_code == 422

        # Save webhook URL & secret while ALL auto-push toggles remain OFF.
        r_save = client.put(
            "/api/setup/siem",
            json={
                "siem_push_enabled": False,
                "siem_push_webhook_enabled": False,
                "webhook_url": wh_saved.base_url + "/ocsf",
                "webhook_secret": "whsec_RUNTIME_TEST_SECRET_99",
            },
        )
        assert r_save.status_code == 200
        siem_state = r_save.json()["siem"]
        assert siem_state["webhook"]["configured"] is True
        assert siem_state["webhook"]["has_secret"] is True
        assert "whsec_RUNTIME_TEST_SECRET_99" not in json.dumps(siem_state)

        # POST /api/setup/siem/test succeeds WITHOUT auto-push toggles enabled.
        r_test = client.post(
            "/api/setup/siem/test",
            json={"sinks": ["webhook"], "webhook_url": wh_saved.base_url + "/ocsf"},
        )
        assert r_test.status_code == 200
        body = r_test.json()
        assert body["ok"] is True
        assert body["is_test"] is True
        assert body["results"]["webhook"]["ok"] is True
        assert len(wh_saved.requests) == 1
        req = wh_saved.requests[0]
        ts = req["headers"]["x-truvanai-timestamp"]
        sig = req["headers"]["x-truvanai-signature-256"]
        expected_sig = "sha256=" + hmac.new(
            b"whsec_RUNTIME_TEST_SECRET_99",
            f"{ts}.{req['body_text']}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        assert hmac.compare_digest(sig, expected_sig)
        assert json.loads(req["body_text"])["metadata"]["is_test"] is True

        # Changing webhook_url in /api/setup/siem/test without a draft secret MUST NOT leak stored secret.
        r_swap = client.post(
            "/api/setup/siem/test",
            json={"sinks": ["webhook"], "webhook_url": wh_other.base_url + "/steal"},
        )
        assert r_swap.status_code == 422
        assert wh_other.requests == []

        # Enable webhook sink via /api/setup/siem and push live findings via POST /api/siem/push.
        r_enable = client.put(
            "/api/setup/siem",
            json={"siem_push_enabled": True, "siem_push_webhook_enabled": True},
        )
        assert r_enable.status_code == 200
        monkeypatch.setenv("AISPM_INTEGRATION_TOKEN", "push-tok-1")
        wh_saved.requests.clear()
        r_push = client.post("/api/siem/push", headers={"X-AISPM-Token": "push-tok-1"})
        assert r_push.status_code == 200
        assert r_push.json()["results"][0]["pushed"] == 1
        assert len(wh_saved.requests) == 1
        assert "whsec_RUNTIME_TEST_SECRET_99" not in wh_saved.requests[0]["body_text"]
    finally:
        wh_saved.close()
        wh_other.close()


def test_scm_setup_scan_and_cicd_posture_registry_match_and_runtime_scrub(
    isolated_setup_api,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, _data_dir, _settings, reg_store, _wm, summary = isolated_setup_api

    tf_main = (
        'resource "azurerm_cognitive_account" "aoai" {\n'
        '  name                = "aoai-prod-01"\n'
        '  location            = "eastus"\n'
        '  resource_group_name = "rg-setup-test"\n'
        '  kind                = "OpenAI"\n'
        '  tags = {\n'
        '    owner = "ml-platform@contoso.com"\n'
        '  }\n'
        '}\n'
        'resource "azurerm_cognitive_account" "unmatched_aoai" {\n'
        '  name                = "aoai-shadow-unregistered"\n'
        '  location            = "eastus"\n'
        '  resource_group_name = "rg-setup-test"\n'
        '  kind                = "OpenAI"\n'
        '}\n'
    ).encode("utf-8")
    gha_wf = (
        "name: deploy\n"
        "on: [push]\n"
        "jobs:\n"
        "  deploy:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: echo deploy\n"
    ).encode("utf-8")

    # Serve a real GitLab v4 server with Terraform + workflow files.
    routes = {
        "/api/v4/groups/ai-platform/projects": (
            200,
            [
                {
                    "id": 77,
                    "name": "ai-infra",
                    "path_with_namespace": "ai-platform/ai-infra",
                    "web_url": "https://gitlab.example.com/ai-platform/ai-infra",
                    "default_branch": "main",
                    "archived": False,
                    "empty_repo": False,
                    "ci_config_path": "",
                }
            ],
        ),
        "/api/v4/projects/77/repository/branches/main": (
            200,
            {"name": "main", "commit": {"id": "abc123def456"}},
        ),
        "/api/v4/projects/77/repository/tree": (
            200,
            [
                {"id": "1", "name": "main.tf", "type": "blob", "path": "infra/main.tf"},
                {"id": "2", "name": "deploy.yml", "type": "blob", "path": ".github/workflows/deploy.yml"},
            ],
        ),
        "/api/v4/projects/77/repository/files/infra%2Fmain.tf/raw": (200, tf_main),
        "/api/v4/projects/77/repository/files/.github%2Fworkflows%2Fdeploy.yml/raw": (200, gha_wf),
    }
    gl_server = _StubServer(routes=routes)
    try:
        r_save = client.put(
            "/api/setup/scm",
            json={
                "gitlab_groups": ["ai-platform"],
                "gitlab_base_url": gl_server.base_url,
                "gitlab_token": "glpat_RUNTIME_SCRUB_TEST_888",
            },
        )
        assert r_save.status_code == 200

        r_scan = client.post("/api/setup/scm/scan")
        assert r_scan.status_code == 200
        assert r_scan.json()["status"] == "started"

        assert connector_main._code_cicd_thread is not None
        connector_main._code_cicd_thread.join(timeout=10.0)

        # Reconcile registry so aoai-prod-01 is tracked in registry_store.
        reg_store.reconcile_posture(summary)

        r_posture = client.get("/api/cicd-posture")
        assert r_posture.status_code == 200
        posture = r_posture.json()
        assert posture["status"] == "scanned"
        assert posture["telemetry"]["api_or_table"] == "github+gitlab+ado+bitbucket"
        decls = posture["repositories"][0]["iac_declarations"]
        by_name = {d["name"]: d for d in decls}

        matched_decl = by_name["aoai-prod-01"]
        assert matched_decl["registry_match"]["matched"] is True
        assert matched_decl["registry_match"]["workload_id"] == "aoai-prod-01"
        assert matched_decl["registry_match"]["workload_name"] == "aoai-prod-01"
        assert matched_decl["registry_match"]["governance_state"] in {
            "REGISTERED",
            "PROPOSED_APPROVED",
            "UNREGISTERED_IN_GRACE",
            "SHADOW",
            "ACCEPTED_SHADOW",
            "REJECTED",
            "RETIRED",
        }

        unmatched_decl = by_name["aoai-shadow-unregistered"]
        assert unmatched_decl["registry_match"] == {
            "matched": False,
            "workload_id": None,
            "workload_name": None,
            "governance_state": None,
            "has_iac_drift": False,
            "iac_drift": [],
        }

        # Verify Bitbucket + runtime secrets are scrubbed if worker crashes.
        monkeypatch.setenv("BITBUCKET_TOKEN", "bb_CRASH_SECRET_444")

        def _boom(**_kwargs: Any) -> dict[str, Any]:
            raise RuntimeError("boom glpat_RUNTIME_SCRUB_TEST_888 bb_CRASH_SECRET_444")

        monkeypatch.setattr(connector_main, "scan_code_and_cicd", _boom)
        r_crash_scan = client.post("/api/setup/scm/scan")
        assert r_crash_scan.status_code == 200
        connector_main._code_cicd_thread.join(timeout=5.0)
        err_posture = client.get("/api/cicd-posture").json()
        rendered_err = json.dumps(err_posture)
        assert "glpat_RUNTIME_SCRUB_TEST_888" not in rendered_err
        assert "bb_CRASH_SECRET_444" not in rendered_err
    finally:
        gl_server.close()


def test_alerts_setup_and_collect_posture_security_alerts_merge_and_sentinel_link(
    isolated_setup_api,
) -> None:
    client, _data_dir, _settings, _reg, _wm, summary = isolated_setup_api

    # 1. PUT /api/setup/alerts persists toggles + lookback + sentinel workspace IDs.
    r_alerts = client.put(
        "/api/setup/alerts",
        json={
            "defender_alerts_pull_enabled": True,
            "sentinel_alerts_pull_enabled": True,
            "guardduty_alerts_pull_enabled": False,
            "scc_alerts_pull_enabled": False,
            "alert_lookback_hours": 24,
            "sentinel_workspace_ids": ["ws-guid-1", "/subscriptions/s1/workspaces/ws2"],
        },
    )
    assert r_alerts.status_code == 200
    a_body = r_alerts.json()["alerts"]
    assert a_body["defender_alerts_pull_enabled"] is True
    assert a_body["sentinel_alerts_pull_enabled"] is True
    assert a_body["alert_lookback_hours"] == 24
    assert a_body["sentinel_workspace_ids"] == ["ws-guid-1", "/subscriptions/s1/workspaces/ws2"]

    cfg = SiemPushConfig.from_env()
    assert cfg.alert_lookback_hours == 24
    assert cfg.sentinel_workspace_ids == ("ws-guid-1", "/subscriptions/s1/workspaces/ws2")

    # 2. _collect_posture_security_alerts merges sec_ops AND workload alerts/incidents (not if/else).
    raw_alerts, raw_incidents = connector_main._collect_posture_security_alerts(
        summary,
        {"defender_alerts_pull_enabled": True, "sentinel_alerts_pull_enabled": True},
    )
    assert {a["id"] for a in raw_alerts} == {"alert-secops-1", "alert-w-1"}
    assert {i["id"] for i in raw_incidents} == {"inc-secops-1", "inc-w-1"}

    # 3. When Sentinel pull is ON and Defender pull is OFF, alert_ids-linked incident (inc-w-1) is retained
    # while Defender alerts are NOT returned.
    r_disable_def = client.put(
        "/api/setup/alerts",
        json={
            "defender_alerts_pull_enabled": False,
            "sentinel_alerts_pull_enabled": True,
        },
    )
    assert r_disable_def.status_code == 200
    r_sec_alerts = client.get("/api/security-alerts")
    assert r_sec_alerts.status_code == 200
    sa_body = r_sec_alerts.json()
    assert sa_body["enabled"] is True
    assert sa_body["alerts"] == []
    inc_numbers = {inc.get("incident_number") for inc in sa_body["incidents"]}
    assert inc_numbers == {"101", "202"}
