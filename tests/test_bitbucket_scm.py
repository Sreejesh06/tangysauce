"""Test-first integration and unit tests for read-only Bitbucket Cloud SCM scanning over real HTTP."""

from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import time
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

import pytest

import config as connector_config
from collectors.code_cicd import config_fingerprint, scan_code_and_cicd
from collectors.scm import fetch_bitbucket_workspace


class _BitbucketTestServer:
    """Thread-safe local HTTP server implementing Bitbucket REST v2.0 routes for tests."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self.routes: dict[str, Any] = {}
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._make_handler())
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}/2.0"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                req_record = {
                    "method": "GET",
                    "path": parsed.path,
                    "raw_path": self.path,
                    "query": parse_qs(parsed.query),
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                }
                with parent._lock:
                    parent.requests.append(req_record)
                    handler_fn = parent.routes.get(parsed.path)

                if handler_fn is None:
                    self._send_json(404, {"error": {"message": "not found"}})
                    return

                result = handler_fn(req_record)
                if callable(result):
                    result = result(req_record)
                status, headers, body = result
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                if isinstance(body, (dict, list)):
                    raw = json.dumps(body).encode("utf-8")
                    self.send_header("Content-Type", "application/json")
                elif isinstance(body, bytes):
                    raw = body
                else:
                    raw = str(body).encode("utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _send_json(self, status: int, payload: Any) -> None:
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
        self._thread.join(timeout=2.0)


@pytest.fixture()
def bb_server() -> Any:
    srv = _BitbucketTestServer()
    try:
        yield srv
    finally:
        srv.close()


def test_bitbucket_workspace_bearer_auth_pagination_branch_tree_and_files(
    bb_server: _BitbucketTestServer,
) -> None:
    token = "bb-workspace-token-PLANTED-123"
    seen_on_repo: list[str] = []

    def repos_handler(req: dict[str, Any]) -> tuple[int, dict[str, str], Any]:
        assert req["headers"].get("authorization") == f"Bearer {token}"
        assert req["query"].get("pagelen") == ["50"]
        page = req["query"].get("page", ["1"])[0]
        if page == "1":
            return (
                200,
                {},
                {
                    "pagelen": 50,
                    "values": [
                        {
                            "slug": "archived-ai",
                            "full_name": "acme-bb/archived-ai",
                            "mainbranch": {"type": "branch", "name": "main"},
                            "archived": True,
                            "links": {"html": {"href": "https://bitbucket.org/acme-bb/archived-ai"}},
                        }
                    ],
                    "next": f"{bb_server.base_url}/repositories/acme-bb?pagelen=50&page=2",
                },
            )
        return (
            200,
            {},
            {
                "pagelen": 50,
                "values": [
                    {
                        "slug": "genai-svc",
                        "full_name": "acme-bb/genai-svc",
                        "mainbranch": {"type": "branch", "name": "main"},
                        "links": {
                            "html": {
                                "href": f"https://user:{token}@bitbucket.org/acme-bb/genai-svc?token={token}#frag"
                            }
                        },
                    }
                ],
            },
        )

    def branch_handler(_req: dict[str, Any]) -> tuple[int, dict[str, str], Any]:
        return (200, {}, {"name": "main", "type": "branch", "target": {"hash": "commit-sha-111"}})

    def src_tree_handler(req: dict[str, Any]) -> tuple[int, dict[str, str], Any]:
        assert req["query"].get("pagelen") == ["100"]
        assert req["query"].get("max_depth") == ["10"]
        page = req["query"].get("page", ["1"])[0]
        if page == "1":
            return (
                200,
                {},
                {
                    "pagelen": 100,
                    "values": [
                        {"path": "infra", "type": "commit_directory"},
                        {"path": "requirements.txt", "type": "commit_file", "size": 25},
                        {"path": ".env", "type": "commit_file", "size": 50},
                        {"path": "node_modules/openai/package.json", "type": "commit_file", "size": 50},
                        {"path": "README.md", "type": "commit_file", "size": 100},
                    ],
                    "next": f"{bb_server.base_url}/repositories/acme-bb/genai-svc/src/commit-sha-111/?pagelen=100&max_depth=10&page=2",
                },
            )
        return (
            200,
            {},
            {
                "pagelen": 100,
                "values": [
                    {"path": "infra/main.tf", "type": "commit_file", "size": 80},
                    {"path": "Dockerfile", "type": "commit_file", "size": 40},
                    {"path": "src/app.py", "type": "commit_file", "size": 30},
                ],
            },
        )

    bb_server.routes["/2.0/repositories/acme-bb"] = repos_handler
    bb_server.routes["/2.0/repositories/acme-bb/genai-svc/refs/branches/main"] = branch_handler
    bb_server.routes["/2.0/repositories/acme-bb/genai-svc/src/commit-sha-111/"] = src_tree_handler
    bb_server.routes["/2.0/repositories/acme-bb/genai-svc/src/commit-sha-111/requirements.txt"] = lambda _r: (
        200,
        {"Content-Type": "text/plain"},
        "openai>=1.30.0\n",
    )
    bb_server.routes["/2.0/repositories/acme-bb/genai-svc/src/commit-sha-111/infra/main.tf"] = lambda _r: (
        200,
        {"Content-Type": "text/plain"},
        'resource "aws_bedrockagent_agent" "bot" {\n  agent_name = "bb-bot"\n}\n',
    )
    bb_server.routes["/2.0/repositories/acme-bb/genai-svc/src/commit-sha-111/Dockerfile"] = lambda _r: (
        200,
        {"Content-Type": "text/plain"},
        "FROM python:3.11\nRUN pip install langchain\n",
    )

    def on_repo(snap: dict[str, Any]) -> dict[str, Any]:
        seen_on_repo.append(snap["full_name"])
        return snap

    result = fetch_bitbucket_workspace(
        "acme-bb",
        token=token,
        base_url=bb_server.base_url,
        on_repo=on_repo,
        allow_insecure_local_for_tests=True,
    )

    assert result["provider"] == "bitbucket"
    assert result["org"] == "acme-bb"
    assert result["errors"] == []
    assert result["truncated"] is False
    assert seen_on_repo == ["acme-bb/archived-ai", "acme-bb/genai-svc"]

    by_name = {r["full_name"]: r for r in result["repos"]}
    assert by_name["acme-bb/archived-ai"]["archived"] is True
    assert by_name["acme-bb/archived-ai"]["files"] == []

    svc = by_name["acme-bb/genai-svc"]
    assert svc["url"] == "https://bitbucket.org/acme-bb/genai-svc"
    assert svc["default_branch"] == "main"
    assert svc["commit_sha"] == "commit-sha-111"
    assert [f["path"] for f in svc["files"]] == ["Dockerfile", "infra/main.tf", "requirements.txt"]

    requested_paths = [r["path"] for r in bb_server.requests]
    assert not any(p.endswith("/.env") or "node_modules" in p or p.endswith("/README.md") for p in requested_paths)
    assert token not in json.dumps(result)


def test_bitbucket_basic_auth_and_secret_scrubbing(bb_server: _BitbucketTestServer) -> None:
    username = "bb-bot-user"
    app_password = "ATBB_PLANTED_APP_PASSWORD_999"
    expected_b64 = base64.b64encode(f"{username}:{app_password}".encode("utf-8")).decode("ascii")

    def repos_handler(req: dict[str, Any]) -> tuple[int, dict[str, str], Any]:
        assert req["headers"].get("authorization") == f"Basic {expected_b64}"
        return (
            200,
            {},
            {
                "values": [
                    {
                        "slug": "bad-repo",
                        "full_name": "secws/bad-repo",
                        "mainbranch": {"name": "main"},
                        "links": {"html": {"href": f"https://{username}:{app_password}@bitbucket.org/secws/bad-repo"}},
                    }
                ]
            },
        )

    bb_server.routes["/2.0/repositories/secws"] = repos_handler
    bb_server.routes["/2.0/repositories/secws/bad-repo/refs/branches/main"] = lambda _r: (
        401,
        {},
        {"error": {"message": f"unauthorized for {expected_b64}"}},
    )
    bb_server.routes["/2.0/repositories/secws/bad-repo/src/main/"] = lambda _r: (
        403,
        {},
        {"error": {"message": f"forbidden {app_password}"}},
    )

    result = fetch_bitbucket_workspace(
        "secws",
        username=username,
        app_password=app_password,
        base_url=bb_server.base_url,
        allow_insecure_local_for_tests=True,
    )

    assert len(result["repos"]) == 1
    assert result["repos"][0]["url"] == "https://bitbucket.org/secws/bad-repo"
    assert len(result["errors"]) >= 1
    dumped = json.dumps(result)
    assert app_password not in dumped
    assert expected_b64 not in dumped


def test_bitbucket_429_retry_after_recovery_and_exhaustion(bb_server: _BitbucketTestServer) -> None:
    attempts = {"repos": 0, "file": 0}

    def repos_handler(_req: dict[str, Any]) -> tuple[int, dict[str, str], Any]:
        attempts["repos"] += 1
        if attempts["repos"] == 1:
            return (429, {"Retry-After": "0"}, {"error": {"message": "rate limited"}})
        return (
            200,
            {},
            {
                "values": [
                    {
                        "slug": "rl-repo",
                        "full_name": "rlws/rl-repo",
                        "mainbranch": {"name": "main"},
                    }
                ]
            },
        )

    def file_handler(_req: dict[str, Any]) -> tuple[int, dict[str, str], Any]:
        attempts["file"] += 1
        if attempts["file"] == 1:
            return (429, {"Retry-After": "0"}, "slow down")
        return (200, {"Content-Type": "text/plain"}, "anthropic>=0.30.0\n")

    bb_server.routes["/2.0/repositories/rlws"] = repos_handler
    bb_server.routes["/2.0/repositories/rlws/rl-repo/refs/branches/main"] = lambda _r: (
        200,
        {},
        {"name": "main", "target": {"hash": "c-rl-1"}},
    )
    bb_server.routes["/2.0/repositories/rlws/rl-repo/src/c-rl-1/"] = lambda _r: (
        200,
        {},
        {"values": [{"path": "requirements.txt", "type": "commit_file", "size": 18}]},
    )
    bb_server.routes["/2.0/repositories/rlws/rl-repo/src/c-rl-1/requirements.txt"] = file_handler

    slept: list[float] = []
    res = fetch_bitbucket_workspace(
        "rlws",
        token="tok",
        base_url=bb_server.base_url,
        sleep_fn=slept.append,
        allow_insecure_local_for_tests=True,
    )
    assert attempts == {"repos": 2, "file": 2}
    assert res["errors"] == []
    assert [f["path"] for f in res["repos"][0]["files"]] == ["requirements.txt"]

    # Budget exhaustion on huge Retry-After stops cleanly without hanging.
    bb_server.routes["/2.0/repositories/rlws-exhaust"] = lambda _r: (
        429,
        {"Retry-After": "9999"},
        {"error": {"message": "too many requests"}},
    )
    exhausted = fetch_bitbucket_workspace(
        "rlws-exhaust",
        token="tok",
        base_url=bb_server.base_url,
        sleep_fn=lambda _: None,
        allow_insecure_local_for_tests=True,
    )
    assert exhausted["truncated"] is True
    assert any(e["status"] == 429 for e in exhausted["errors"])


def test_bitbucket_3xx_redirect_rejected_and_cross_origin_next_rejected(
    bb_server: _BitbucketTestServer,
) -> None:
    evil_server = _BitbucketTestServer()
    try:
        evil_server.routes["/stolen"] = lambda _r: (200, {}, "openai>=1.0\n")
        evil_server.routes["/2.0/repositories/redirws"] = lambda _r: (200, {}, {"values": []})

        bb_server.routes["/2.0/repositories/redirws"] = lambda _r: (
            200,
            {},
            {
                "values": [
                    {"slug": "redir-repo", "full_name": "redirws/redir-repo", "mainbranch": {"name": "main"}},
                    {"slug": "good-repo", "full_name": "redirws/good-repo", "mainbranch": {"name": "main"}},
                ],
                "next": f"{evil_server.base_url}/repositories/redirws?page=2",
            },
        )
        bb_server.routes["/2.0/repositories/redirws/redir-repo/refs/branches/main"] = lambda _r: (
            200,
            {},
            {"name": "main", "target": {"hash": "c-redir"}},
        )
        bb_server.routes["/2.0/repositories/redirws/redir-repo/src/c-redir/"] = lambda _r: (
            200,
            {},
            {"values": [{"path": "requirements.txt", "type": "commit_file", "size": 12}]},
        )
        bb_server.routes["/2.0/repositories/redirws/redir-repo/src/c-redir/requirements.txt"] = lambda _r: (
            302,
            {"Location": f"http://127.0.0.1:{evil_server.port}/stolen"},
            "should not follow",
        )

        bb_server.routes["/2.0/repositories/redirws/good-repo/refs/branches/main"] = lambda _r: (
            200,
            {},
            {"name": "main", "target": {"hash": "c-good"}},
        )
        bb_server.routes["/2.0/repositories/redirws/good-repo/src/c-good/"] = lambda _r: (
            200,
            {},
            {"values": [{"path": "requirements.txt", "type": "commit_file", "size": 12}]},
        )
        bb_server.routes["/2.0/repositories/redirws/good-repo/src/c-good/requirements.txt"] = lambda _r: (
            200,
            {"Content-Type": "text/plain"},
            "groq>=0.9.0\n",
        )

        res = fetch_bitbucket_workspace(
            "redirws",
            token="tok",
            base_url=bb_server.base_url,
            allow_insecure_local_for_tests=True,
        )

        assert evil_server.requests == []
        by_name = {r["full_name"]: r for r in res["repos"]}
        assert by_name["redirws/redir-repo"]["files"] == []
        assert by_name["redirws/redir-repo"]["skipped_files"] == 1
        assert any(e["status"] == 302 for e in by_name["redirws/redir-repo"]["errors"])
        assert [f["path"] for f in by_name["redirws/good-repo"]["files"]] == ["requirements.txt"]
    finally:
        evil_server.close()


def test_bitbucket_oversize_over_1mb_skipped_and_under_1mb_fetched(
    bb_server: _BitbucketTestServer,
) -> None:
    medium_tf = "# " + ("a" * (700 * 1024)) + "\n"
    huge_body = "# " + ("b" * (1024 * 1024 + 32)) + "\n"

    bb_server.routes["/2.0/repositories/sizews"] = lambda _r: (
        200,
        {},
        {"values": [{"slug": "sizes", "full_name": "sizews/sizes", "mainbranch": {"name": "main"}}]},
    )
    bb_server.routes["/2.0/repositories/sizews/sizes/refs/branches/main"] = lambda _r: (
        200,
        {},
        {"name": "main", "target": {"hash": "c-size"}},
    )
    bb_server.routes["/2.0/repositories/sizews/sizes/src/c-size/"] = lambda _r: (
        200,
        {},
        {
            "values": [
                {"path": "infra/medium.tf", "type": "commit_file", "size": len(medium_tf)},
                {"path": "infra/huge_meta.tf", "type": "commit_file", "size": 1024 * 1024 + 1},
                {"path": "infra/huge_body.tf", "type": "commit_file"},
            ]
        },
    )
    bb_server.routes["/2.0/repositories/sizews/sizes/src/c-size/infra/medium.tf"] = lambda _r: (
        200,
        {"Content-Type": "text/plain"},
        medium_tf,
    )
    bb_server.routes["/2.0/repositories/sizews/sizes/src/c-size/infra/huge_meta.tf"] = lambda _r: (
        200,
        {"Content-Type": "text/plain"},
        "should never be requested",
    )
    bb_server.routes["/2.0/repositories/sizews/sizes/src/c-size/infra/huge_body.tf"] = lambda _r: (
        200,
        {"Content-Type": "text/plain"},
        huge_body,
    )

    res = fetch_bitbucket_workspace(
        "sizews",
        token="tok",
        base_url=bb_server.base_url,
        allow_insecure_local_for_tests=True,
    )

    repo = res["repos"][0]
    assert [f["path"] for f in repo["files"]] == ["infra/medium.tf"]
    assert repo["skipped_files"] == 2
    assert not any(r["path"].endswith("huge_meta.tf") for r in bb_server.requests)


def test_bitbucket_error_isolation_and_deadline(bb_server: _BitbucketTestServer) -> None:
    bb_server.routes["/2.0/repositories/isows"] = lambda _r: (
        200,
        {},
        {
            "values": [
                {"slug": "broken", "full_name": "isows/broken", "mainbranch": {"name": "main"}},
                {"slug": "healthy", "full_name": "isows/healthy", "mainbranch": {"name": "main"}},
            ]
        },
    )
    bb_server.routes["/2.0/repositories/isows/broken/refs/branches/main"] = lambda _r: (
        200,
        {},
        {"name": "main", "target": {"hash": "c-brk"}},
    )
    bb_server.routes["/2.0/repositories/isows/broken/src/c-brk/"] = lambda _r: (
        500,
        {},
        {"error": {"message": "internal error"}},
    )
    bb_server.routes["/2.0/repositories/isows/healthy/refs/branches/main"] = lambda _r: (
        200,
        {},
        {"name": "main", "target": {"hash": "c-ok"}},
    )
    bb_server.routes["/2.0/repositories/isows/healthy/src/c-ok/"] = lambda _r: (
        200,
        {},
        {"values": [{"path": "pyproject.toml", "type": "commit_file", "size": 40}]},
    )
    bb_server.routes["/2.0/repositories/isows/healthy/src/c-ok/pyproject.toml"] = lambda _r: (
        200,
        {"Content-Type": "text/plain"},
        '[project]\ndependencies = ["langgraph>=0.2"]\n',
    )

    res = fetch_bitbucket_workspace(
        "isows",
        token="tok",
        base_url=bb_server.base_url,
        allow_insecure_local_for_tests=True,
    )
    by_name = {r["full_name"]: r for r in res["repos"]}
    assert by_name["isows/broken"]["files"] == []
    assert any(e["status"] == 500 for e in by_name["isows/broken"]["errors"])
    assert [f["path"] for f in by_name["isows/healthy"]["files"]] == ["pyproject.toml"]

    # Already-expired deadline must make zero requests and mark truncated.
    before_reqs = len(bb_server.requests)
    dl_res = fetch_bitbucket_workspace(
        "isows",
        token="tok",
        base_url=bb_server.base_url,
        deadline=time.monotonic() - 1.0,
        allow_insecure_local_for_tests=True,
    )
    assert len(bb_server.requests) == before_reqs
    assert dl_res["truncated"] is True
    assert any(e["scope"] == "deadline" for e in dl_res["errors"])


def test_bitbucket_https_enforced_and_workspace_slug_validation(
    bb_server: _BitbucketTestServer,
) -> None:
    # Default allow_insecure_local_for_tests=False rejects http://127.0.0.1
    res_local_denied = fetch_bitbucket_workspace("acme", token="tok", base_url=bb_server.base_url)
    assert res_local_denied["repos"] == []
    assert res_local_denied["errors"][0]["scope"] == "config"
    assert bb_server.requests == []

    # Even with allow_insecure_local_for_tests=True, non-local HTTP and userinfo URLs are rejected.
    res_remote_denied = fetch_bitbucket_workspace(
        "acme",
        token="tok",
        base_url="http://api.bitbucket.org/2.0",
        allow_insecure_local_for_tests=True,
    )
    assert res_remote_denied["repos"] == []
    assert res_remote_denied["errors"][0]["scope"] == "config"

    assert connector_config.is_valid_bitbucket_base_url("https://api.bitbucket.org/2.0") is True
    assert connector_config.is_valid_bitbucket_base_url("http://localhost:8080/2.0") is False
    assert (
        connector_config.is_valid_bitbucket_base_url(
            "http://localhost:8080/2.0",
            allow_insecure_local_for_tests=True,
        )
        is True
    )
    assert (
        connector_config.is_valid_bitbucket_base_url(
            "https://user:secret@api.bitbucket.org/2.0",
            allow_insecure_local_for_tests=True,
        )
        is False
    )

    for bad_ws in ("", " ", ".", "..", "../evil", "ws/sub", "ws?x=1", "ws#frag", "ws%2f", r"ws\sub"):
        bad_res = fetch_bitbucket_workspace(
            bad_ws,
            token="tok",
            base_url=bb_server.base_url,
            allow_insecure_local_for_tests=True,
        )
        assert bad_res["repos"] == []
        assert bad_res["errors"][0]["scope"] == "config"
    assert bb_server.requests == []


def test_bitbucket_config_validation_and_fingerprint(monkeypatch: pytest.MonkeyPatch) -> None:
    for env_name in (
        "CONNECTOR_GITHUB_ORGS",
        "CONNECTOR_GITLAB_GROUPS",
        "CONNECTOR_ADO_ORGS",
        "CONNECTOR_BITBUCKET_WORKSPACES",
        "BITBUCKET_USERNAME",
        "BITBUCKET_APP_PASSWORD",
        "BITBUCKET_TOKEN",
        "BITBUCKET_BASE_URL",
    ):
        monkeypatch.delenv(env_name, raising=False)

    assert connector_config.is_scm_configured() is False

    monkeypatch.setenv("CONNECTOR_BITBUCKET_WORKSPACES", "valid-ws, ../bad, valid_2, valid-ws")
    monkeypatch.setenv("BITBUCKET_USERNAME", "alice")
    monkeypatch.setenv("BITBUCKET_APP_PASSWORD", "ATBB_SECRET_PW_777")
    monkeypatch.setenv("BITBUCKET_TOKEN", "bb_tok_SECRET_888")
    monkeypatch.setenv("BITBUCKET_BASE_URL", "https://bitbucket.example.com/api/2.0/")

    cfg = connector_config.SCMConfig.from_env()
    assert cfg.bitbucket_workspaces == ("valid-ws", "valid_2")
    assert cfg.bitbucket_username == "alice"
    assert cfg.bitbucket_app_password == "ATBB_SECRET_PW_777"
    assert cfg.bitbucket_token == "bb_tok_SECRET_888"
    assert cfg.bitbucket_base_url == "https://bitbucket.example.com/api/2.0"
    assert cfg.is_configured is True
    assert connector_config.is_scm_configured() is True
    assert any(e["provider"] == "bitbucket" for e in cfg.config_errors)

    rendered = f"{repr(cfg)}\n{str(cfg)}"
    assert "ATBB_SECRET_PW_777" not in rendered
    assert "bb_tok_SECRET_888" not in rendered

    # Fingerprint changes on workspace/base_url, ignores secrets/username.
    a = connector_config.SCMConfig(
        bitbucket_workspaces=("ws-a",),
        bitbucket_username="u1",
        bitbucket_app_password="pw1",
        bitbucket_token="t1",
    )
    b = connector_config.SCMConfig(
        bitbucket_workspaces=("ws-a",),
        bitbucket_username="u2",
        bitbucket_app_password="pw2",
        bitbucket_token="t2",
    )
    c = connector_config.SCMConfig(bitbucket_workspaces=("ws-b",))
    d = connector_config.SCMConfig(
        bitbucket_workspaces=("ws-a",),
        bitbucket_base_url="https://bb.internal/2.0",
    )
    assert config_fingerprint(a) == config_fingerprint(b)
    assert config_fingerprint(a) != config_fingerprint(c)
    assert config_fingerprint(a) != config_fingerprint(d)

    # Non-HTTPS BITBUCKET_BASE_URL disables Bitbucket without leaking embedded userinfo.
    monkeypatch.setenv("CONNECTOR_BITBUCKET_WORKSPACES", "valid-ws")
    monkeypatch.setenv("BITBUCKET_BASE_URL", "http://user:PLANTED_URL_PASS@bb.internal/2.0")
    bad_cfg = connector_config.SCMConfig.from_env()
    assert bad_cfg.bitbucket_workspaces == ()
    assert any(e["provider"] == "bitbucket" for e in bad_cfg.config_errors)
    assert "PLANTED_URL_PASS" not in json.dumps(list(bad_cfg.config_errors))


def test_bitbucket_end_to_end_scan_code_and_cicd_over_http(
    bb_server: _BitbucketTestServer,
) -> None:
    bb_token = "bb-e2e-token-SECRET-555"
    planted_prompt = "PLANTED_BB_PROMPT_DO_NOT_LEAK"

    bb_server.routes["/2.0/repositories/e2ews"] = lambda _r: (
        200,
        {},
        {
            "values": [
                {
                    "slug": "agent-app",
                    "full_name": "e2ews/agent-app",
                    "mainbranch": {"name": "main"},
                    "links": {"html": {"href": "https://bitbucket.org/e2ews/agent-app"}},
                },
                {
                    "slug": "plain-api",
                    "full_name": "e2ews/plain-api",
                    "mainbranch": {"name": "main"},
                    "links": {"html": {"href": "https://bitbucket.org/e2ews/plain-api"}},
                },
            ]
        },
    )
    bb_server.routes["/2.0/repositories/e2ews/agent-app/refs/branches/main"] = lambda _r: (
        200,
        {},
        {"name": "main", "target": {"hash": "sha-e2e-1"}},
    )
    bb_server.routes["/2.0/repositories/e2ews/agent-app/src/sha-e2e-1/"] = lambda _r: (
        200,
        {},
        {
            "values": [
                {"path": "requirements.txt", "type": "commit_file", "size": 30},
                {"path": "infra/agent.tf", "type": "commit_file", "size": 150},
                {"path": ".github/workflows/deploy.yml", "type": "commit_file", "size": 220},
            ]
        },
    )
    bb_server.routes["/2.0/repositories/e2ews/agent-app/src/sha-e2e-1/requirements.txt"] = lambda _r: (
        200,
        {"Content-Type": "text/plain"},
        "openai>=1.40.0\n",
    )
    bb_server.routes["/2.0/repositories/e2ews/agent-app/src/sha-e2e-1/infra/agent.tf"] = lambda _r: (
        200,
        {"Content-Type": "text/plain"},
        (
            'resource "aws_bedrockagent_agent" "support" {\n'
            '  agent_name  = "bb-support-agent"\n'
            f'  instruction = "{planted_prompt}"\n'
            "}\n"
        ),
    )
    bb_server.routes["/2.0/repositories/e2ews/agent-app/src/sha-e2e-1/.github/workflows/deploy.yml"] = lambda _r: (
        200,
        {"Content-Type": "text/plain"},
        (
            "name: Deploy\n"
            "on: [push]\n"
            "jobs:\n"
            "  deploy:\n"
            "    runs-on: ubuntu-latest\n"
            "    env:\n"
            "      OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}\n"
            "    steps:\n"
            "      - run: terraform apply -auto-approve\n"
        ),
    )

    bb_server.routes["/2.0/repositories/e2ews/plain-api/refs/branches/main"] = lambda _r: (
        200,
        {},
        {"name": "main", "target": {"hash": "sha-e2e-2"}},
    )
    bb_server.routes["/2.0/repositories/e2ews/plain-api/src/sha-e2e-2/"] = lambda _r: (
        200,
        {},
        {"values": [{"path": "requirements.txt", "type": "commit_file", "size": 15}]},
    )
    bb_server.routes["/2.0/repositories/e2ews/plain-api/src/sha-e2e-2/requirements.txt"] = lambda _r: (
        200,
        {"Content-Type": "text/plain"},
        "flask==3.0.0\n",
    )

    cfg = connector_config.SCMConfig(
        bitbucket_workspaces=("e2ews",),
        bitbucket_token=bb_token,
        bitbucket_base_url=bb_server.base_url,
    )

    # Default scan_code_and_cicd rejects http://127.0.0.1 unless explicitly opted in for local tests.
    denied = scan_code_and_cicd(cfg)
    assert denied["status"] == "error"
    assert denied["repositories"] == []

    result = scan_code_and_cicd(cfg, allow_insecure_local_for_tests=True)
    assert result["status"] == "scanned"
    assert result["errors"] == []
    assert result["summary"]["repositories"] == 2
    assert result["summary"]["ai_repositories"] == 1
    assert result["summary"]["iac_declarations"] == 1
    assert result["summary"]["pipelines"] == 1

    by_name = {r["full_name"]: r for r in result["repositories"]}
    agent_repo = by_name["e2ews/agent-app"]
    assert agent_repo["provider"] == "bitbucket"
    assert agent_repo["org"] == "e2ews"
    assert agent_repo["commit_sha"] == "sha-e2e-1"
    assert agent_repo["ai_sdks"] == ["openai"]
    assert agent_repo["iac_declarations"][0]["canonical_resource_type"] == "AWS::Bedrock::Agent"
    assert "files" not in agent_repo

    serialized = json.dumps(result)
    assert bb_token not in serialized
    assert planted_prompt not in serialized
