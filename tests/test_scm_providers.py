"""Offline unit tests for the read-only SCM fetch layer (GitHub, GitLab, Azure DevOps)."""

from __future__ import annotations

import base64
import json
from typing import Any
from urllib.parse import parse_qs, unquote

import httpx
import pytest

from collectors.scm import (
    fetch_ado_org,
    fetch_github_org,
    fetch_gitlab_group,
    is_relevant_path,
)


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


# ---------------------------------------------------------------------------
# Relevant-path filtering
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        # CI configs
        ".github/workflows/ci.yml",
        ".github/workflows/deploy.yaml",
        ".gitlab-ci.yml",
        "azure-pipelines.yml",
        "azure-pipelines.yaml",
        "services/api/azure-pipelines.yml",
        ".azure-pipelines/build.yml",
        ".ado/release.yaml",
        "pipelines/deploy.yml",
        # IaC
        "main.tf",
        "modules/ai/bedrock.tf",
        "infra/plan.tf.json",
        "infra/main.bicep",
        "cdk.out/AgentStack.template.json",
        "infra/azuredeploy.json",
        "deploy/stack.yaml",
        "cloudformation/bedrock.yml",
        "templates/arm.json",
        "iac/vertex.yaml",
        "arm/foundry.json",
        # Manifests
        "requirements.txt",
        "requirements-dev.txt",
        "backend/requirements_prod.txt",
        "pyproject.toml",
        "package.json",
        "Pipfile",
        "environment.yml",
        "Dockerfile",
        "Dockerfile.gpu",
        "services/worker/Dockerfile-prod",
        ".mcp.json",
        # Leading slash / backslash normalization
        "/infra/main.bicep",
        r"infra\sub\main.tf",
        "./requirements.txt",
    ],
)
def test_is_relevant_path_accepts_expected_files(path: str) -> None:
    assert is_relevant_path(path) is True


@pytest.mark.parametrize(
    "path",
    [
        "",
        "/",
        "infra/",
        "README.md",
        "src/app.py",
        "src/index.ts",
        "package-lock.json",
        "tsconfig.json",
        "locales/en.json",
        "config/settings.yaml",
        ".github/dependabot.yml",
        # Privacy: never fetch .env files
        ".env",
        ".env.local",
        "infra/.env",
        "deploy/.env.json",
        # Vendored / generated directories skipped
        "node_modules/openai/package.json",
        "apps/web/node_modules/pkg/package.json",
        ".venv/lib/requirements.txt",
        "vendor/mod/main.tf",
        "dist/package.json",
        "build/Dockerfile",
        ".terraform/modules/ai/main.tf",
        # Path traversal rejected
        "../secrets/package.json",
        "infra/../../requirements.txt",
    ],
)
def test_is_relevant_path_rejects_irrelevant_and_vendored_files(path: str) -> None:
    assert is_relevant_path(path) is False


# ---------------------------------------------------------------------------
# GitHub REST
# ---------------------------------------------------------------------------


def test_github_pagination_archived_headers_and_secret_names() -> None:
    token = "ghp_PLANTED_GH_TOKEN_987654321"
    planted_secret_val = "sk-live-PLANTED_OPENAI_SECRET_VALUE_999"
    recorded_paths: list[str] = []
    recorded_headers: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        raw_path = request.url.raw_path.decode("ascii").split("?", 1)[0]
        recorded_paths.append(raw_path)
        recorded_headers.append(dict(request.headers))
        path = raw_path
        qs = parse_qs(request.url.query.decode("utf-8"))

        if path == "/orgs/acme/repos":
            assert qs.get("type") == ["all"]
            page = qs.get("page", ["1"])[0]
            if page == "1":
                return httpx.Response(
                    200,
                    json=[
                        {
                            "full_name": "acme/legacy-archived",
                            "html_url": "https://github.com/acme/legacy-archived",
                            "default_branch": "main",
                            "archived": True,
                        }
                    ],
                    headers={
                        "Link": '<https://api.github.com/orgs/acme/repos?type=all&per_page=100&page=2>; rel="next", '
                        '<https://api.github.com/orgs/acme/repos?type=all&per_page=100&page=2>; rel="last"'
                    },
                )
            return httpx.Response(
                200,
                json=[
                    {
                        "full_name": "acme/ai-service",
                        "html_url": "https://github.com/acme/ai-service",
                        "default_branch": "main",
                        "archived": False,
                    }
                ],
            )

        if path == "/repos/acme/ai-service":
            return httpx.Response(
                200,
                json={
                    "full_name": "acme/ai-service",
                    "html_url": "https://github.com/acme/ai-service",
                    "default_branch": "main",
                    "archived": False,
                },
            )

        if path == "/repos/acme/ai-service/commits/main":
            return httpx.Response(
                200,
                json={"sha": "commitsha111", "commit": {"tree": {"sha": "treesha999"}}},
            )

        if path == "/repos/acme/ai-service/git/trees/treesha999":
            assert qs.get("recursive") == ["1"]
            return httpx.Response(
                200,
                json={
                    "sha": "treesha999",
                    "truncated": False,
                    "tree": [
                        {"type": "blob", "path": ".github/workflows/ci.yml", "sha": "b1", "size": 60},
                        {"type": "blob", "path": "infra/my stack.tf", "sha": "b2", "size": 50},
                        {"type": "blob", "path": "requirements.txt", "sha": "b3", "size": 20},
                        {"type": "blob", "path": "node_modules/openai/package.json", "sha": "b4", "size": 40},
                        {"type": "blob", "path": ".env", "sha": "b5", "size": 50},
                        {"type": "blob", "path": "src/main.py", "sha": "b6", "size": 50},
                        {"type": "tree", "path": "infra", "sha": "t1"},
                    ],
                },
            )

        if path.startswith("/repos/acme/ai-service/contents/"):
            if qs.get("ref") != ["commitsha111"]:
                return httpx.Response(404, json={"message": "No commit found for the ref"})
            if path == "/repos/acme/ai-service/contents/.github/workflows/ci.yml":
                return httpx.Response(200, json={"encoding": "base64", "content": _b64("name: ci\non: push\n")})
            if path == "/repos/acme/ai-service/contents/infra/my%20stack.tf":
                return httpx.Response(200, json={"encoding": "base64", "content": _b64('resource "aws_bedrock_guardrail" "g" {}\n')})
            if path == "/repos/acme/ai-service/contents/requirements.txt":
                return httpx.Response(200, json={"encoding": "base64", "content": _b64("openai>=1.0\n")})

        if path == "/repos/acme/ai-service/actions/secrets":
            return httpx.Response(
                200,
                json={
                    "total_count": 2,
                    "secrets": [
                        {"name": "OPENAI_API_KEY", "value": planted_secret_val},
                        {"name": "ANTHROPIC_API_KEY"},
                    ],
                },
            )

        return httpx.Response(404, json={"message": "Not Found"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = fetch_github_org("acme", token, client=client, sleep_fn=lambda _: None)

    assert result["provider"] == "github"
    assert result["org"] == "acme"
    assert result["truncated"] is False
    assert result["errors"] == []
    assert len(result["repos"]) == 2

    by_name = {r["full_name"]: r for r in result["repos"]}

    archived = by_name["acme/legacy-archived"]
    assert archived["archived"] is True
    assert archived["files"] == []
    assert archived["secret_names"] == []
    assert not any("legacy-archived" in p for p in recorded_paths)

    active = by_name["acme/ai-service"]
    assert active["archived"] is False
    assert active["url"] == "https://github.com/acme/ai-service"
    assert active["default_branch"] == "main"
    assert active["commit_sha"] == "commitsha111"
    assert active["commit_sha"] != "treesha999"
    assert [f["path"] for f in active["files"]] == [
        ".github/workflows/ci.yml",
        "infra/my stack.tf",
        "requirements.txt",
    ]
    assert active["secret_names"] == ["ANTHROPIC_API_KEY", "OPENAI_API_KEY"]
    assert active["skipped_files"] == 0
    assert active["errors"] == []

    # Verify required GitHub REST headers on every request
    for hdrs in recorded_headers:
        lower = {k.lower(): v for k, v in hdrs.items()}
        assert lower["accept"] == "application/vnd.github+json"
        assert lower["x-github-api-version"] == "2022-11-28"
        assert lower["authorization"] == f"Bearer {token}"

    # Hard privacy assertions
    assert not any("/actions/variables" in p for p in recorded_paths)
    assert not any(p.endswith("/.env") for p in recorded_paths)
    dumped = json.dumps(result)
    assert token not in dumped
    assert planted_secret_val not in dumped


def test_github_truncated_tree_flagged() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        qs = parse_qs(request.url.query.decode("utf-8"))
        if path == "/orgs/bigorg/repos":
            return httpx.Response(
                200,
                json=[
                    {
                        "full_name": "bigorg/monorepo",
                        "html_url": "https://github.com/bigorg/monorepo",
                        "default_branch": "main",
                        "archived": False,
                    }
                ],
            )
        if path == "/repos/bigorg/monorepo":
            return httpx.Response(200, json={"default_branch": "main", "html_url": "https://github.com/bigorg/monorepo"})
        if path == "/repos/bigorg/monorepo/commits/main":
            return httpx.Response(200, json={"sha": "commit-trunc", "commit": {"tree": {"sha": "tree-trunc"}}})
        if path == "/repos/bigorg/monorepo/git/trees/tree-trunc":
            return httpx.Response(
                200,
                json={
                    "sha": "tree-trunc",
                    "truncated": True,
                    "tree": [{"type": "blob", "path": "pyproject.toml", "sha": "b1", "size": 30}],
                },
            )
        if path == "/repos/bigorg/monorepo/contents/pyproject.toml":
            if qs.get("ref") != ["commit-trunc"]:
                return httpx.Response(404, json={"message": "No commit found for the ref"})
            return httpx.Response(200, json={"encoding": "base64", "content": _b64('[project]\nname = "demo"\n')})
        if path == "/repos/bigorg/monorepo/actions/secrets":
            return httpx.Response(200, json={"secrets": []})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = fetch_github_org("bigorg", "tok", client=client, sleep_fn=lambda _: None)

    assert result["truncated"] is True
    assert result["repos"][0]["truncated"] is True
    assert result["repos"][0]["commit_sha"] == "commit-trunc"
    assert len(result["repos"][0]["files"]) == 1
    assert result["errors"] == []


def test_github_large_file_blob_fallback_and_size_and_file_caps() -> None:
    blob_requests: list[str] = []
    # 304 small tf files + 1 blob-fallback file + 1 oversize-in-tree file = 306 relevant
    tree_entries: list[dict[str, Any]] = [
        {"type": "blob", "path": "infra/a_fallback.tf", "sha": "sha-fallback", "size": 100},
        {"type": "blob", "path": "infra/a_too_big_tree.tf", "sha": "sha-big-tree", "size": 512 * 1024 + 1},
    ]
    for idx in range(304):
        tree_entries.append(
            {"type": "blob", "path": f"infra/f_{idx:03d}.tf", "sha": f"sha-{idx}", "size": 20}
        )

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        qs = parse_qs(request.url.query.decode("utf-8"))
        if path == "/orgs/caporg/repos":
            return httpx.Response(
                200,
                json=[{"full_name": "caporg/huge", "html_url": "https://github.com/caporg/huge", "default_branch": "main", "archived": False}],
            )
        if path == "/repos/caporg/huge":
            return httpx.Response(200, json={"default_branch": "main"})
        if path == "/repos/caporg/huge/commits/main":
            return httpx.Response(200, json={"sha": "commit-cap", "commit": {"tree": {"sha": "tree-cap"}}})
        if path == "/repos/caporg/huge/git/trees/tree-cap":
            return httpx.Response(200, json={"sha": "tree-cap", "truncated": False, "tree": tree_entries})
        if path.startswith("/repos/caporg/huge/contents/"):
            if qs.get("ref") != ["commit-cap"]:
                return httpx.Response(404, json={"message": "No commit found for the ref"})
            if path == "/repos/caporg/huge/contents/infra/a_fallback.tf":
                # Simulate GitHub omitting inline content (encoding: none) -> must fall back to /git/blobs/{sha}
                return httpx.Response(200, json={"sha": "sha-fallback", "encoding": "none", "content": "", "size": 45})
            if path.startswith("/repos/caporg/huge/contents/infra/f_"):
                return httpx.Response(200, json={"encoding": "base64", "content": _b64("# ok\n")})
        if path == "/repos/caporg/huge/git/blobs/sha-fallback":
            blob_requests.append(path)
            return httpx.Response(200, json={"encoding": "base64", "content": _b64('resource "aws_sagemaker_model" "m" {}\n')})
        if path == "/repos/caporg/huge/actions/secrets":
            return httpx.Response(200, json={"secrets": []})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = fetch_github_org("caporg", "tok", client=client, sleep_fn=lambda _: None)

    repo = result["repos"][0]
    assert repo["commit_sha"] == "commit-cap"
    assert blob_requests == ["/repos/caporg/huge/git/blobs/sha-fallback"]
    fetched_paths = {f["path"]: f["text"] for f in repo["files"]}
    assert "infra/a_fallback.tf" in fetched_paths
    assert "aws_sagemaker_model" in fetched_paths["infra/a_fallback.tf"]
    assert "infra/a_too_big_tree.tf" not in fetched_paths
    # 306 total relevant entries: 6 skipped by 300-file cap + 1 skipped by 512 KB cap = 7 skipped, 299 fetched
    assert len(repo["files"]) == 299
    assert repo["skipped_files"] == 7
    assert repo["truncated"] is True
    assert result["truncated"] is True


def test_github_403_too_large_falls_back_to_blob() -> None:
    blob_calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        qs = parse_qs(request.url.query.decode("utf-8"))
        if path == "/orgs/tlorg/repos":
            return httpx.Response(
                200,
                json=[{"full_name": "tlorg/r", "html_url": "https://github.com/tlorg/r", "default_branch": "main", "archived": False}],
            )
        if path == "/repos/tlorg/r":
            return httpx.Response(200, json={"default_branch": "main"})
        if path == "/repos/tlorg/r/commits/main":
            return httpx.Response(200, json={"sha": "commit-tl", "commit": {"tree": {"sha": "tree-tl"}}})
        if path == "/repos/tlorg/r/git/trees/tree-tl":
            return httpx.Response(
                200,
                json={"sha": "tree-tl", "truncated": False, "tree": [{"type": "blob", "path": "infra/large.tf", "sha": "blob123"}]},
            )
        if path == "/repos/tlorg/r/contents/infra/large.tf":
            if qs.get("ref") != ["commit-tl"]:
                return httpx.Response(404, json={"message": "No commit found for the ref"})
            return httpx.Response(403, json={"message": "This API returns blobs up to 1 MB in size.", "errors": [{"code": "too_large"}]})
        if path == "/repos/tlorg/r/git/blobs/blob123":
            blob_calls.append(path)
            return httpx.Response(200, json={"encoding": "base64", "content": _b64('resource "azurerm_ai_foundry" "f" {}\n')})
        if path == "/repos/tlorg/r/actions/secrets":
            return httpx.Response(200, json={"secrets": []})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = fetch_github_org("tlorg", "tok", client=client, sleep_fn=lambda _: None)

    assert blob_calls == ["/repos/tlorg/r/git/blobs/blob123"]
    assert result["errors"] == []
    assert result["repos"][0]["commit_sha"] == "commit-tl"
    assert result["repos"][0]["files"][0]["path"] == "infra/large.tf"
    assert "azurerm_ai_foundry" in result["repos"][0]["files"][0]["text"]


def test_github_commits_failure_falls_back_to_default_branch() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raw_path = request.url.raw_path.decode("ascii").split("?", 1)[0]
        qs = parse_qs(request.url.query.decode("utf-8"))
        if raw_path == "/orgs/fborg/repos":
            return httpx.Response(
                200,
                json=[
                    {
                        "full_name": "fborg/app",
                        "html_url": "https://github.com/fborg/app",
                        "default_branch": "release/v1",
                        "archived": False,
                    }
                ],
            )
        if raw_path == "/repos/fborg/app":
            return httpx.Response(200, json={"default_branch": "release/v1"})
        if raw_path == "/repos/fborg/app/commits/release%2Fv1":
            return httpx.Response(500, json={"message": "Internal Server Error"})
        if raw_path == "/repos/fborg/app/git/trees/release%2Fv1":
            return httpx.Response(
                200,
                json={
                    "sha": "treesha-must-not-be-used-as-ref",
                    "truncated": False,
                    "tree": [{"type": "blob", "path": "requirements.txt", "sha": "b1", "size": 20}],
                },
            )
        if raw_path == "/repos/fborg/app/contents/requirements.txt":
            if qs.get("ref") != ["release/v1"]:
                return httpx.Response(404, json={"message": "No commit found for the ref"})
            return httpx.Response(200, json={"encoding": "base64", "content": _b64("openai>=1.0\n")})
        if raw_path == "/repos/fborg/app/actions/secrets":
            return httpx.Response(200, json={"secrets": []})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = fetch_github_org("fborg", "tok", client=client, sleep_fn=lambda _: None)

    repo = result["repos"][0]
    assert repo["default_branch"] == "release/v1"
    assert repo["commit_sha"] == ""
    assert [f["path"] for f in repo["files"]] == ["requirements.txt"]
    assert any(e["status"] == 500 and "commit" in e["scope"] for e in repo["errors"])
    assert any(e["status"] == 500 and "commit" in e["scope"] for e in result["errors"])


def test_rate_limit_total_wait_budget_caps_sleep() -> None:
    sleeps: list[float] = []

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, headers={"Retry-After": "9999"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = fetch_github_org("budget", "tok", client=client, sleep_fn=sleeps.append)

    assert sum(sleeps) <= 60.0
    assert sleeps == [30.0, 30.0]
    assert result["errors"][0]["status"] == 429


def test_github_size_cap_skips_oversize_files_within_cap() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        qs = parse_qs(request.url.query.decode("utf-8"))
        if path == "/orgs/szorg/repos":
            return httpx.Response(
                200,
                json=[{"full_name": "szorg/app", "html_url": "https://github.com/szorg/app", "default_branch": "main", "archived": False}],
            )
        if path == "/repos/szorg/app":
            return httpx.Response(200, json={"default_branch": "main"})
        if path == "/repos/szorg/app/commits/main":
            return httpx.Response(200, json={"sha": "commit-sz", "commit": {"tree": {"sha": "tree-sz"}}})
        if path == "/repos/szorg/app/git/trees/tree-sz":
            return httpx.Response(
                200,
                json={
                    "sha": "tree-sz",
                    "truncated": False,
                    "tree": [
                        {"type": "blob", "path": "infra/ok.tf", "sha": "b1", "size": 100},
                        {"type": "blob", "path": "infra/big_tree.tf", "sha": "b2", "size": 512 * 1024 + 1},
                        {"type": "blob", "path": "infra/big_body.tf", "sha": "b3"},
                    ],
                },
            )
        if path.startswith("/repos/szorg/app/contents/"):
            if qs.get("ref") != ["commit-sz"]:
                return httpx.Response(404, json={"message": "No commit found for the ref"})
            if path == "/repos/szorg/app/contents/infra/ok.tf":
                return httpx.Response(200, json={"encoding": "base64", "content": _b64("# ok\n")})
            if path == "/repos/szorg/app/contents/infra/big_body.tf":
                return httpx.Response(200, json={"encoding": "base64", "content": _b64("x" * (512 * 1024 + 1))})
        if path == "/repos/szorg/app/actions/secrets":
            return httpx.Response(200, json={"secrets": []})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = fetch_github_org("szorg", "tok", client=client, sleep_fn=lambda _: None)

    repo = result["repos"][0]
    assert repo["commit_sha"] == "commit-sz"
    assert [f["path"] for f in repo["files"]] == ["infra/ok.tf"]
    assert repo["skipped_files"] == 2
    assert repo["errors"] == []


def test_github_403_and_timeout_isolated_per_repo() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        qs = parse_qs(request.url.query.decode("utf-8"))
        if path == "/orgs/iso/repos":
            return httpx.Response(
                200,
                json=[
                    {"full_name": "iso/forbidden", "html_url": "https://github.com/iso/forbidden", "default_branch": "main", "archived": False},
                    {"full_name": "iso/slow", "html_url": "https://github.com/iso/slow", "default_branch": "main", "archived": False},
                    {"full_name": "iso/healthy", "html_url": "https://github.com/iso/healthy", "default_branch": "main", "archived": False},
                ],
            )
        if path.startswith("/repos/iso/forbidden/"):
            return httpx.Response(403, json={"message": "Forbidden"})
        if path.startswith("/repos/iso/slow/"):
            raise httpx.ReadTimeout("timed out reading /repos/iso/slow")
        if path == "/repos/iso/healthy/commits/main":
            return httpx.Response(200, json={"sha": "commit-ok", "commit": {"tree": {"sha": "tree-ok"}}})
        if path == "/repos/iso/healthy/git/trees/tree-ok":
            return httpx.Response(
                200,
                json={"sha": "tree-ok", "truncated": False, "tree": [{"type": "blob", "path": "package.json", "sha": "p1", "size": 30}]},
            )
        if path == "/repos/iso/healthy/contents/package.json":
            if qs.get("ref") != ["commit-ok"]:
                return httpx.Response(404, json={"message": "No commit found for the ref"})
            return httpx.Response(200, json={"encoding": "base64", "content": _b64('{"dependencies":{"openai":"^4.0.0"}}')})
        if path == "/repos/iso/healthy/actions/secrets":
            return httpx.Response(403, json={"message": "Resource not accessible by integration"})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = fetch_github_org("iso", "tok", client=client, sleep_fn=lambda _: None)

    by_name = {r["full_name"]: r for r in result["repos"]}
    assert any(e["status"] == 403 for e in by_name["iso/forbidden"]["errors"])
    assert any(e["status"] is None and "timeout" in e["message"].lower() for e in by_name["iso/slow"]["errors"])

    healthy = by_name["iso/healthy"]
    assert healthy["commit_sha"] == "commit-ok"
    assert len(healthy["files"]) == 1
    assert healthy["secret_names"] == []
    # Secrets 403 becomes an informational note rather than an error
    assert healthy["errors"] == []
    assert result["notes"] == ["secret_names_unavailable: token cannot read Actions secret names"]
    assert len(result["errors"]) >= 2


def test_github_429_retry_after_and_403_ratelimit_reset_retries() -> None:
    attempts = {"org": 0, "tree": 0, "always_429": 0}
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        qs = parse_qs(request.url.query.decode("utf-8"))
        if path == "/orgs/rl/repos":
            attempts["org"] += 1
            if attempts["org"] == 1:
                return httpx.Response(429, headers={"Retry-After": "2"})
            return httpx.Response(
                200,
                json=[
                    {"full_name": "rl/good", "html_url": "https://github.com/rl/good", "default_branch": "main", "archived": False},
                    {"full_name": "rl/exhaust", "html_url": "https://github.com/rl/exhaust", "default_branch": "main", "archived": False},
                ],
            )
        if path == "/repos/rl/good":
            return httpx.Response(200, json={"default_branch": "main"})
        if path == "/repos/rl/good/commits/main":
            return httpx.Response(200, json={"sha": "commit-rl", "commit": {"tree": {"sha": "tree-rl"}}})
        if path == "/repos/rl/good/git/trees/tree-rl":
            attempts["tree"] += 1
            if attempts["tree"] == 1:
                return httpx.Response(
                    403,
                    headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1005"},
                )
            return httpx.Response(
                200,
                json={"sha": "tree-rl", "truncated": False, "tree": [{"type": "blob", "path": ".mcp.json", "sha": "m1", "size": 12}]},
            )
        if path == "/repos/rl/good/contents/.mcp.json":
            if qs.get("ref") != ["commit-rl"]:
                return httpx.Response(404, json={"message": "No commit found for the ref"})
            return httpx.Response(200, json={"encoding": "base64", "content": _b64('{"mcpServers":{}}')})
        if path == "/repos/rl/good/actions/secrets":
            return httpx.Response(200, json={"secrets": []})
        if path == "/repos/rl/exhaust/commits/main":
            attempts["always_429"] += 1
            return httpx.Response(429, headers={"Retry-After": "1"})
        if path == "/repos/rl/exhaust/git/trees/main":
            return httpx.Response(200, json={"sha": "t-empty", "truncated": False, "tree": []})
        if path == "/repos/rl/exhaust/actions/secrets":
            return httpx.Response(200, json={"secrets": []})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = fetch_github_org(
            "rl",
            "tok",
            client=client,
            sleep_fn=sleeps.append,
            now_fn=lambda: 1000.0,
        )

    assert attempts["org"] == 2
    assert attempts["tree"] == 2
    # At most 3 retries => 4 total attempts
    assert attempts["always_429"] == 4
    # First retry slept 2s (Retry-After), second slept 5s (1005 - 1000), then 3 x 1s for exhausted repo
    assert sleeps == [2.0, 5.0, 1.0, 1.0, 1.0]

    by_name = {r["full_name"]: r for r in result["repos"]}
    assert by_name["rl/good"]["commit_sha"] == "commit-rl"
    assert [f["path"] for f in by_name["rl/good"]["files"]] == [".mcp.json"]
    assert by_name["rl/exhaust"]["errors"][0]["status"] == 429


def test_github_max_repos_sets_truncated() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/orgs/many/repos":
            return httpx.Response(
                200,
                json=[
                    {"full_name": f"many/r{i}", "html_url": f"https://github.com/many/r{i}", "default_branch": "main", "archived": True}
                    for i in range(4)
                ],
            )
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = fetch_github_org("many", "tok", max_repos=2, client=client, sleep_fn=lambda _: None)

    assert len(result["repos"]) == 2
    assert result["truncated"] is True


# ---------------------------------------------------------------------------
# GitLab REST v4
# ---------------------------------------------------------------------------


def test_gitlab_subgroup_pagination_ci_config_path_and_no_variables() -> None:
    token = "glpat-PLANTED_GL_TOKEN_554433"
    recorded_urls: list[str] = []
    recorded_headers: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        recorded_urls.append(str(request.url))
        recorded_headers.append(dict(request.headers))
        path = request.url.raw_path.decode("ascii").split("?", 1)[0]
        qs = parse_qs(request.url.query.decode("utf-8"))

        if path == "/api/v4/groups/acme%2Fai-team/projects":
            assert qs.get("include_subgroups") == ["true"]
            assert qs.get("archived") == ["false"]
            page = qs.get("page", ["1"])[0]
            if page == "1":
                return httpx.Response(
                    200,
                    json=[
                        {
                            "id": 101,
                            "path_with_namespace": "acme/ai-team/custom-ci-app",
                            "web_url": "https://gitlab.example.com/acme/ai-team/custom-ci-app",
                            "default_branch": "main",
                            "archived": False,
                            "ci_config_path": "ops/custom-ci.yml",
                        }
                    ],
                    headers={"X-Next-Page": "2"},
                )
            return httpx.Response(
                200,
                json=[
                    {
                        "id": 102,
                        "path_with_namespace": "acme/ai-team/sub/default-ci-app",
                        "web_url": "https://gitlab.example.com/acme/ai-team/sub/default-ci-app",
                        "default_branch": "develop",
                        "archived": False,
                        "ci_config_path": "",
                    }
                ],
                headers={"X-Next-Page": ""},
            )

        if path == "/api/v4/projects/101/repository/branches/main":
            return httpx.Response(200, json={"name": "main", "commit": {"id": "glsha101"}})

        if path == "/api/v4/projects/101/repository/tree":
            assert qs.get("recursive") == ["true"]
            assert qs.get("ref") == ["glsha101"]
            page = qs.get("page", ["1"])[0]
            if page == "1":
                return httpx.Response(
                    200,
                    json=[
                        {"type": "blob", "path": "ops/custom-ci.yml"},
                        {"type": "blob", "path": "vendor/dep/main.tf"},
                    ],
                    headers={"X-Next-Page": "2"},
                )
            return httpx.Response(
                200,
                json=[
                    {"type": "blob", "path": "Dockerfile"},
                    {"type": "blob", "path": "infra/oversize.tf"},
                ],
                headers={"X-Next-Page": ""},
            )

        if path == "/api/v4/projects/101/repository/files/ops%2Fcustom-ci.yml/raw":
            assert qs.get("ref") == ["glsha101"]
            return httpx.Response(200, text="stages:\n  - deploy\n")

        if path == "/api/v4/projects/101/repository/files/Dockerfile/raw":
            assert qs.get("ref") == ["glsha101"]
            return httpx.Response(200, text="FROM python:3.11\nRUN pip install openai\n")

        if path == "/api/v4/projects/101/repository/files/infra%2Foversize.tf/raw":
            assert qs.get("ref") == ["glsha101"]
            return httpx.Response(200, text="z" * (512 * 1024 + 5))

        if path == "/api/v4/projects/102/repository/branches/develop":
            return httpx.Response(200, json={"name": "develop", "commit": {"id": "glsha102"}})

        if path == "/api/v4/projects/102/repository/tree":
            assert qs.get("ref") == ["glsha102"]
            return httpx.Response(
                200,
                json=[
                    {"type": "blob", "path": ".gitlab-ci.yml"},
                    {"type": "blob", "path": ".env"},
                ],
            )

        if path == "/api/v4/projects/102/repository/files/.gitlab-ci.yml/raw":
            assert qs.get("ref") == ["glsha102"]
            return httpx.Response(200, text="test:\n  script:\n    - pytest\n")

        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = fetch_gitlab_group(
            "acme/ai-team",
            token,
            base_url="https://gitlab.example.com",
            client=client,
            sleep_fn=lambda _: None,
        )

    assert result["provider"] == "gitlab"
    assert result["org"] == "acme/ai-team"
    assert result["truncated"] is False
    assert result["errors"] == []
    assert len(result["repos"]) == 2

    by_name = {r["full_name"]: r for r in result["repos"]}
    p1 = by_name["acme/ai-team/custom-ci-app"]
    assert p1["commit_sha"] == "glsha101"
    assert [f["path"] for f in p1["files"]] == ["Dockerfile", "ops/custom-ci.yml"]
    assert p1["skipped_files"] == 1
    assert p1["secret_names"] == []

    p2 = by_name["acme/ai-team/sub/default-ci-app"]
    assert [f["path"] for f in p2["files"]] == [".gitlab-ci.yml"]
    assert p2["secret_names"] == []

    # Verify PRIVATE-TOKEN header on every request and /variables NEVER called
    for hdrs in recorded_headers:
        lower = {k.lower(): v for k, v in hdrs.items()}
        assert lower["private-token"] == token
    assert not any("/variables" in u for u in recorded_urls)
    assert not any(".env" in u for u in recorded_urls)

    dumped = json.dumps(result)
    assert token not in dumped


# ---------------------------------------------------------------------------
# Azure DevOps REST 7.1
# ---------------------------------------------------------------------------


def test_ado_pat_auth_project_repo_enumeration_and_401_isolation() -> None:
    pat = "ado-PLANTED_PAT_TOKEN_778899"
    expected_b64 = base64.b64encode(f":{pat}".encode("utf-8")).decode("ascii")
    recorded_urls: list[str] = []
    recorded_headers: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        recorded_urls.append(str(request.url))
        recorded_headers.append(dict(request.headers))
        path = request.url.raw_path.decode("ascii").split("?", 1)[0]
        qs = parse_qs(request.url.query.decode("utf-8"))

        if path == "/contoso/_apis/projects":
            assert qs.get("api-version") == ["7.1"]
            return httpx.Response(
                200,
                json={"value": [{"id": "p1", "name": "LockedProj"}, {"id": "p2", "name": "AiProj"}]},
            )

        if path == "/contoso/LockedProj/_apis/git/repositories":
            return httpx.Response(401, json={"message": "Unauthorized"})

        if path == "/contoso/AiProj/_apis/git/repositories":
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "r-disabled",
                            "name": "old-repo",
                            "webUrl": "https://dev.azure.com/contoso/AiProj/_git/old-repo",
                            "defaultBranch": "refs/heads/main",
                            "isDisabled": True,
                        },
                        {
                            "id": "r-active",
                            "name": "ml-platform",
                            "webUrl": "https://dev.azure.com/contoso/AiProj/_git/ml-platform",
                            "defaultBranch": "refs/heads/main",
                            "isDisabled": False,
                        },
                    ]
                },
            )

        if path == "/contoso/AiProj/_apis/git/repositories/ml-platform/items":
            if qs.get("recursionLevel") == ["Full"]:
                assert qs.get("versionDescriptor.version") == ["main"]
                return httpx.Response(
                    200,
                    json={
                        "value": [
                            {"path": "/", "isFolder": True, "commitId": "adosha999"},
                            {"path": "/azure-pipelines.yml", "isFolder": False, "commitId": "adosha999"},
                            {"path": "/infra/foundry.bicep", "isFolder": False, "commitId": "adosha999"},
                            {"path": "/node_modules/x/package.json", "isFolder": False, "commitId": "adosha999"},
                            {"path": "/src/app.py", "isFolder": False, "commitId": "adosha999"},
                        ]
                    },
                )
            item_path = unquote(qs.get("path", [""])[0])
            assert qs.get("includeContent") == ["true"]
            if item_path == "/azure-pipelines.yml":
                return httpx.Response(200, json={"content": "trigger:\n  - main\n", "commitId": "adosha999"})
            if item_path == "/infra/foundry.bicep":
                return httpx.Response(200, json={"content": "resource ai 'Microsoft.CognitiveServices/accounts@2024-10-01' = {}\n"})

        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = fetch_ado_org("contoso", pat=pat, client=client, sleep_fn=lambda _: None)

    assert result["provider"] == "azure_devops"
    assert result["org"] == "contoso"
    assert result["truncated"] is False
    # 401 on LockedProj was isolated and recorded
    assert any(e["status"] == 401 and "LockedProj" in e["scope"] for e in result["errors"])

    by_name = {r["full_name"]: r for r in result["repos"]}
    assert by_name["contoso/AiProj/old-repo"]["archived"] is True
    assert by_name["contoso/AiProj/old-repo"]["files"] == []

    active = by_name["contoso/AiProj/ml-platform"]
    assert active["archived"] is False
    assert active["default_branch"] == "main"
    assert active["commit_sha"] == "adosha999"
    assert [f["path"] for f in active["files"]] == ["azure-pipelines.yml", "infra/foundry.bicep"]
    assert active["secret_names"] == []

    # Verify Basic PAT auth header on every call & forbidden endpoints never called
    for hdrs in recorded_headers:
        lower = {k.lower(): v for k, v in hdrs.items()}
        assert lower["authorization"] == f"Basic {expected_b64}"
    assert not any("variablegroups" in u.lower() or "securefiles" in u.lower() for u in recorded_urls)

    dumped = json.dumps(result)
    assert pat not in dumped
    assert expected_b64 not in dumped


def test_ado_bearer_auth_and_single_project_scope() -> None:
    bearer = "eyJ_PLANTED_ADO_BEARER_TOKEN_12345"
    recorded_paths: list[str] = []
    recorded_auth: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        recorded_paths.append(request.url.path)
        recorded_auth.append(request.headers.get("Authorization", ""))
        if request.url.path == "/contoso/OnlyProj/_apis/git/repositories":
            return httpx.Response(
                200,
                json={"value": [{"id": "r1", "name": "svc", "defaultBranch": "refs/heads/main"}]},
            )
        if request.url.path == "/contoso/OnlyProj/_apis/git/repositories/svc/items":
            qs = parse_qs(request.url.query.decode("utf-8"))
            if qs.get("recursionLevel") == ["Full"]:
                return httpx.Response(200, json={"value": [{"path": "/.ado/ci.yaml", "isFolder": False}]})
            return httpx.Response(200, json={"content": "steps: []\n"})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = fetch_ado_org("contoso", bearer=bearer, project="OnlyProj", client=client, sleep_fn=lambda _: None)

    assert "/contoso/_apis/projects" not in recorded_paths
    assert all(a == f"Bearer {bearer}" for a in recorded_auth)
    assert [f["path"] for f in result["repos"][0]["files"]] == [".ado/ci.yaml"]
    assert bearer not in json.dumps(result)


# ---------------------------------------------------------------------------
# Hard privacy: token scrubbing in credentialed URLs & transport errors
# ---------------------------------------------------------------------------


def test_tokens_never_appear_in_urls_or_error_messages() -> None:
    gh_token = "ghp_SUPER_SECRET_LEAK_CHECK_111"
    gl_token = "glpat-SUPER_SECRET_LEAK_CHECK_222"
    ado_pat = "ado_SUPER_SECRET_LEAK_CHECK_333"
    ado_b64 = base64.b64encode(f":{ado_pat}".encode("utf-8")).decode("ascii")

    def gh_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/orgs/leakorg/repos":
            return httpx.Response(
                200,
                json=[
                    {
                        "full_name": "leakorg/r1",
                        "html_url": f"https://x-access-token:{gh_token}@github.com/leakorg/r1?token={gh_token}",
                        "default_branch": "main",
                        "archived": False,
                    }
                ],
            )
        raise httpx.ConnectError(f"failed with token {gh_token}")

    def gl_handler(request: httpx.Request) -> httpx.Response:
        if "/projects" in request.url.path:
            return httpx.Response(
                200,
                json=[
                    {
                        "id": 1,
                        "path_with_namespace": "leakgrp/r1",
                        "web_url": f"https://oauth2:{gl_token}@gitlab.com/leakgrp/r1",
                        "default_branch": "main",
                        "archived": False,
                    }
                ],
            )
        raise httpx.ReadTimeout(f"timeout with {gl_token}")

    def ado_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/_apis/projects"):
            return httpx.Response(200, json={"value": [{"name": "P"}]})
        if request.url.path.endswith("/repositories"):
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "name": "r1",
                            "webUrl": f"https://user:{ado_pat}@dev.azure.com/leakado/P/_git/r1",
                            "defaultBranch": "refs/heads/main",
                        }
                    ]
                },
            )
        raise httpx.ConnectError(f"auth header Basic {ado_b64} and raw {ado_pat}")

    with httpx.Client(transport=httpx.MockTransport(gh_handler)) as c1:
        gh_res = fetch_github_org("leakorg", gh_token, client=c1, sleep_fn=lambda _: None)
    with httpx.Client(transport=httpx.MockTransport(gl_handler)) as c2:
        gl_res = fetch_gitlab_group("leakgrp", gl_token, client=c2, sleep_fn=lambda _: None)
    with httpx.Client(transport=httpx.MockTransport(ado_handler)) as c3:
        ado_res = fetch_ado_org("leakado", pat=ado_pat, client=c3, sleep_fn=lambda _: None)

    gh_dump = json.dumps(gh_res)
    gl_dump = json.dumps(gl_res)
    ado_dump = json.dumps(ado_res)

    assert gh_token not in gh_dump
    assert gh_res["repos"][0]["url"] == "https://github.com/leakorg/r1"
    assert gl_token not in gl_dump
    assert gl_res["repos"][0]["url"] == "https://gitlab.com/leakgrp/r1"
    assert ado_pat not in ado_dump
    assert ado_b64 not in ado_dump
    assert ado_res["repos"][0]["url"] == "https://dev.azure.com/leakado/P/_git/r1"


# ---------------------------------------------------------------------------
# Shared contract: on_repo, deadline, notes
# ---------------------------------------------------------------------------


def test_on_repo_transforms_snapshots_and_handles_callback_errors() -> None:
    seen_gh: list[tuple[str, int]] = []
    seen_gl: list[tuple[str, int]] = []
    seen_ado: list[tuple[str, int]] = []

    def gh_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        qs = parse_qs(request.url.query.decode("utf-8"))
        if path == "/orgs/cborg/repos":
            return httpx.Response(
                200,
                json=[
                    {"full_name": "cborg/r1", "html_url": "https://github.com/cborg/r1", "default_branch": "main", "archived": False},
                    {"full_name": "cborg/r2", "html_url": "https://github.com/cborg/r2", "default_branch": "main", "archived": False},
                ],
            )
        for repo in ("r1", "r2"):
            if path == f"/repos/cborg/{repo}":
                return httpx.Response(200, json={"default_branch": "main"})
            if path == f"/repos/cborg/{repo}/commits/main":
                return httpx.Response(200, json={"sha": f"c-{repo}", "commit": {"tree": {"sha": f"t-{repo}"}}})
            if path == f"/repos/cborg/{repo}/git/trees/t-{repo}":
                return httpx.Response(
                    200,
                    json={"sha": f"t-{repo}", "truncated": False, "tree": [{"type": "blob", "path": "requirements.txt", "sha": "b1", "size": 10}]},
                )
            if path == f"/repos/cborg/{repo}/contents/requirements.txt":
                if qs.get("ref") != [f"c-{repo}"]:
                    return httpx.Response(404)
                return httpx.Response(200, json={"encoding": "base64", "content": _b64(f"openai # {repo}\n")})
            if path == f"/repos/cborg/{repo}/actions/secrets":
                return httpx.Response(200, json={"secrets": []})
        return httpx.Response(404)

    def gl_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.raw_path.decode("ascii").split("?", 1)[0]
        if path == "/api/v4/groups/cbgrp/projects":
            return httpx.Response(
                200,
                json=[
                    {"id": 1, "path_with_namespace": "cbgrp/p1", "web_url": "https://gitlab.com/cbgrp/p1", "default_branch": "main", "archived": False},
                    {"id": 2, "path_with_namespace": "cbgrp/p2", "web_url": "https://gitlab.com/cbgrp/p2", "default_branch": "main", "archived": False},
                ],
            )
        for pid in ("1", "2"):
            if path == f"/api/v4/projects/{pid}/repository/branches/main":
                return httpx.Response(200, json={"name": "main", "commit": {"id": f"glc-{pid}"}})
            if path == f"/api/v4/projects/{pid}/repository/tree":
                return httpx.Response(200, json=[{"type": "blob", "path": "requirements.txt"}])
            if path == f"/api/v4/projects/{pid}/repository/files/requirements.txt/raw":
                return httpx.Response(200, text=f"anthropic # {pid}\n")
        return httpx.Response(404)

    def ado_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        qs = parse_qs(request.url.query.decode("utf-8"))
        if path == "/cbado/Proj/_apis/git/repositories":
            return httpx.Response(
                200,
                json={
                    "value": [
                        {"id": "1", "name": "a1", "defaultBranch": "refs/heads/main"},
                        {"id": "2", "name": "a2", "defaultBranch": "refs/heads/main"},
                    ]
                },
            )
        for repo in ("a1", "a2"):
            if path == f"/cbado/Proj/_apis/git/repositories/{repo}/items":
                if qs.get("recursionLevel") == ["Full"]:
                    return httpx.Response(200, json={"value": [{"path": "/requirements.txt", "isFolder": False}]})
                return httpx.Response(200, json={"content": f"langchain # {repo}\n"})
        return httpx.Response(404)

    def _make_cb(seen: list[tuple[str, int]], fail_on: str):
        def _cb(snap: dict[str, Any]) -> dict[str, Any]:
            seen.append((snap["full_name"], len(snap["files"])))
            if snap["full_name"] == fail_on:
                raise RuntimeError("parser crash")
            return {"full_name": snap["full_name"], "file_count": len(snap["files"]), "parsed": True}

        return _cb

    with httpx.Client(transport=httpx.MockTransport(gh_handler)) as c1:
        gh_res = fetch_github_org("cborg", "tok", client=c1, sleep_fn=lambda _: None, on_repo=_make_cb(seen_gh, "cborg/r1"))
    with httpx.Client(transport=httpx.MockTransport(gl_handler)) as c2:
        gl_res = fetch_gitlab_group("cbgrp", "tok", client=c2, sleep_fn=lambda _: None, on_repo=_make_cb(seen_gl, "cbgrp/p1"))
    with httpx.Client(transport=httpx.MockTransport(ado_handler)) as c3:
        ado_res = fetch_ado_org("cbado", pat="pat", project="Proj", client=c3, sleep_fn=lambda _: None, on_repo=_make_cb(seen_ado, "cbado/Proj/a1"))

    for res, seen, failed_name, ok_name in (
        (gh_res, seen_gh, "cborg/r1", "cborg/r2"),
        (gl_res, seen_gl, "cbgrp/p1", "cbgrp/p2"),
        (ado_res, seen_ado, "cbado/Proj/a1", "cbado/Proj/a2"),
    ):
        assert res["notes"] == []
        assert seen == [(failed_name, 1), (ok_name, 1)]
        failed_entry, ok_entry = res["repos"][0], res["repos"][1]
        assert failed_entry["full_name"] == failed_name
        assert failed_entry["files"] == []
        # Only the exception type is recorded: its message can quote repository file text.
        assert any("RuntimeError" in e["message"] for e in failed_entry["errors"])
        assert not any("parser crash" in e["message"] for e in res["errors"])
        assert ok_entry == {"full_name": ok_name, "file_count": 1, "parsed": True}
        assert "openai #" not in json.dumps(res)
        assert "anthropic #" not in json.dumps(res)
        assert "langchain #" not in json.dumps(res)


def test_deadline_stops_requests_marks_truncated_and_records_one_error(monkeypatch: pytest.MonkeyPatch) -> None:
    import collectors.scm.base as scm_base

    # 1. Already expired deadline before any request starts -> 0 HTTP requests across all providers.
    pre_calls = {"count": 0}

    def fail_if_called(_request: httpx.Request) -> httpx.Response:
        pre_calls["count"] += 1
        return httpx.Response(200, json=[])

    monkeypatch.setattr(scm_base.time, "monotonic", lambda: 100.0)
    with httpx.Client(transport=httpx.MockTransport(fail_if_called)) as client:
        for res in (
            fetch_github_org("dlorg", "tok", client=client, sleep_fn=lambda _: None, deadline=99.0),
            fetch_gitlab_group("dlgrp", "tok", client=client, sleep_fn=lambda _: None, deadline=99.0),
            fetch_ado_org("dlado", pat="pat", client=client, sleep_fn=lambda _: None, deadline=99.0),
        ):
            assert res["truncated"] is True
            assert res["notes"] == []
            assert res["errors"] == [{"scope": "deadline", "status": None, "message": "scan time limit reached"}]
    assert pre_calls["count"] == 0

    # 2. Mid-scan deadline firing after the first file of repo 1 -> stops before file 2 and repo 2.
    now = {"t": 100.0}
    monkeypatch.setattr(scm_base.time, "monotonic", lambda: now["t"])
    gh_calls: list[str] = []

    def gh_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        gh_calls.append(path)
        if path == "/orgs/dlorg/repos":
            return httpx.Response(
                200,
                json=[
                    {"full_name": "dlorg/r1", "html_url": "https://github.com/dlorg/r1", "default_branch": "main", "archived": False},
                    {"full_name": "dlorg/r2", "html_url": "https://github.com/dlorg/r2", "default_branch": "main", "archived": False},
                ],
            )
        if path == "/repos/dlorg/r1":
            return httpx.Response(200, json={"default_branch": "main"})
        if path == "/repos/dlorg/r1/commits/main":
            return httpx.Response(200, json={"sha": "c1", "commit": {"tree": {"sha": "t1"}}})
        if path == "/repos/dlorg/r1/git/trees/t1":
            return httpx.Response(
                200,
                json={
                    "sha": "t1",
                    "truncated": False,
                    "tree": [
                        {"type": "blob", "path": "Dockerfile", "sha": "b1", "size": 10},
                        {"type": "blob", "path": "requirements.txt", "sha": "b2", "size": 10},
                    ],
                },
            )
        if path == "/repos/dlorg/r1/contents/Dockerfile":
            # Advance clock past deadline after first file fetch
            now["t"] = 200.0
            return httpx.Response(200, json={"encoding": "base64", "content": _b64("FROM python:3.11\n")})
        return httpx.Response(200, json={})

    with httpx.Client(transport=httpx.MockTransport(gh_handler)) as client:
        res = fetch_github_org("dlorg", "tok", client=client, sleep_fn=lambda _: None, deadline=150.0)

    assert res["truncated"] is True
    assert not any("requirements.txt" in p for p in gh_calls)
    assert not any("dlorg/r2" in p for p in gh_calls)
    assert not any("/actions/secrets" in p for p in gh_calls)
    deadline_errs = [e for e in res["errors"] if e["scope"] == "deadline"]
    assert deadline_errs == [{"scope": "deadline", "status": None, "message": "scan time limit reached"}]
    assert len(res["repos"]) == 1
    assert [f["path"] for f in res["repos"][0]["files"]] == ["Dockerfile"]

    # 3. Mid-scan deadline on GitLab and ADO between repos
    now["t"] = 100.0
    gl_calls: list[str] = []

    def gl_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.raw_path.decode("ascii").split("?", 1)[0]
        gl_calls.append(path)
        if path == "/api/v4/groups/dlgrp/projects":
            return httpx.Response(
                200,
                json=[
                    {"id": 1, "path_with_namespace": "dlgrp/p1", "web_url": "https://gitlab.com/dlgrp/p1", "default_branch": "main", "archived": False},
                    {"id": 2, "path_with_namespace": "dlgrp/p2", "web_url": "https://gitlab.com/dlgrp/p2", "default_branch": "main", "archived": False},
                ],
            )
        if path == "/api/v4/projects/1/repository/branches/main":
            return httpx.Response(200, json={"name": "main", "commit": {"id": "gl-dl-1"}})
        if path == "/api/v4/projects/1/repository/tree":
            return httpx.Response(200, json=[{"type": "blob", "path": "Dockerfile"}, {"type": "blob", "path": "requirements.txt"}])
        if path == "/api/v4/projects/1/repository/files/Dockerfile/raw":
            now["t"] = 200.0
            return httpx.Response(200, text="FROM python:3.11\n")
        return httpx.Response(200, json=[])

    with httpx.Client(transport=httpx.MockTransport(gl_handler)) as client:
        gl_res = fetch_gitlab_group("dlgrp", "tok", client=client, sleep_fn=lambda _: None, deadline=150.0)

    assert gl_res["truncated"] is True
    assert not any("requirements.txt" in p for p in gl_calls)
    assert not any("/projects/2/" in p for p in gl_calls)
    assert [e for e in gl_res["errors"] if e["scope"] == "deadline"] == [
        {"scope": "deadline", "status": None, "message": "scan time limit reached"}
    ]

    now["t"] = 100.0
    ado_calls: list[str] = []

    def ado_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        qs = parse_qs(request.url.query.decode("utf-8"))
        ado_calls.append(f"{path}?{request.url.query.decode('utf-8')}")
        if path == "/dlado/P/_apis/git/repositories":
            return httpx.Response(
                200,
                json={
                    "value": [
                        {"id": "1", "name": "r1", "defaultBranch": "refs/heads/main"},
                        {"id": "2", "name": "r2", "defaultBranch": "refs/heads/main"},
                    ]
                },
            )
        if path == "/dlado/P/_apis/git/repositories/r1/items":
            if qs.get("recursionLevel") == ["Full"]:
                return httpx.Response(
                    200,
                    json={"value": [{"path": "/Dockerfile", "isFolder": False}, {"path": "/requirements.txt", "isFolder": False}]},
                )
            now["t"] = 200.0
            return httpx.Response(200, json={"content": "FROM python:3.11\n"})
        return httpx.Response(200, json={"value": []})

    with httpx.Client(transport=httpx.MockTransport(ado_handler)) as client:
        ado_res = fetch_ado_org("dlado", pat="pat", project="P", client=client, sleep_fn=lambda _: None, deadline=150.0)

    assert ado_res["truncated"] is True
    assert not any("requirements.txt" in u for u in ado_calls)
    assert not any("/repositories/r2/" in u for u in ado_calls)
    assert [e for e in ado_res["errors"] if e["scope"] == "deadline"] == [
        {"scope": "deadline", "status": None, "message": "scan time limit reached"}
    ]


def test_rate_limit_budget_exhausted_stops_provider_and_caps_requests() -> None:
    # GitHub: 5 repos; 403 with X-RateLimit-Remaining: 0 spends 60s WaitBudget on r0 and stops completely.
    gh_paths: list[str] = []
    gh_sleeps: list[float] = []

    def gh_handler(request: httpx.Request) -> httpx.Response:
        gh_paths.append(request.url.path)
        if request.url.path == "/orgs/rlstop/repos":
            return httpx.Response(
                200,
                json=[
                    {"full_name": f"rlstop/r{i}", "html_url": f"https://github.com/rlstop/r{i}", "default_branch": "main", "archived": False}
                    for i in range(5)
                ],
            )
        return httpx.Response(403, headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "2000"})

    with httpx.Client(transport=httpx.MockTransport(gh_handler)) as c1:
        gh_res = fetch_github_org("rlstop", "tok", client=c1, sleep_fn=gh_sleeps.append, now_fn=lambda: 1000.0)

    assert gh_sleeps == [30.0, 30.0]
    assert len(gh_paths) == 4  # 1 org list + 3 attempts on r0 (2 sleeps + final hit)
    assert not any(f"rlstop/r{i}" in p for i in range(1, 5) for p in gh_paths)
    assert gh_res["truncated"] is True
    gh_rl_errors = [e for e in gh_res["errors"] if e["scope"] == "rate_limit"]
    assert len(gh_rl_errors) == 1
    assert gh_rl_errors[0]["status"] == 403

    # GitLab: 5 projects; 429 spends WaitBudget on p0 and stops completely.
    gl_paths: list[str] = []
    gl_sleeps: list[float] = []

    def gl_handler(request: httpx.Request) -> httpx.Response:
        gl_paths.append(request.url.path)
        if request.url.path == "/api/v4/groups/rlstop/projects":
            return httpx.Response(
                200,
                json=[
                    {"id": i, "path_with_namespace": f"rlstop/p{i}", "web_url": f"https://gitlab.com/rlstop/p{i}", "default_branch": "main", "archived": False}
                    for i in range(5)
                ],
            )
        return httpx.Response(429, headers={"Retry-After": "999"})

    with httpx.Client(transport=httpx.MockTransport(gl_handler)) as c2:
        gl_res = fetch_gitlab_group("rlstop", "tok", client=c2, sleep_fn=gl_sleeps.append)

    assert gl_sleeps == [30.0, 30.0]
    assert len(gl_paths) == 4
    assert not any(f"/projects/{i}/" in p for i in range(1, 5) for p in gl_paths)
    assert gl_res["truncated"] is True
    gl_rl_errors = [e for e in gl_res["errors"] if e["scope"] == "rate_limit"]
    assert len(gl_rl_errors) == 1
    assert gl_rl_errors[0]["status"] == 429

    # Azure DevOps: 5 repos; 429 spends WaitBudget on r0 and stops completely.
    ado_paths: list[str] = []
    ado_sleeps: list[float] = []

    def ado_handler(request: httpx.Request) -> httpx.Response:
        ado_paths.append(request.url.path)
        if request.url.path == "/rlstop/P/_apis/git/repositories":
            return httpx.Response(
                200,
                json={"value": [{"id": str(i), "name": f"r{i}", "defaultBranch": "refs/heads/main"} for i in range(5)]},
            )
        return httpx.Response(429, headers={"Retry-After": "999"})

    with httpx.Client(transport=httpx.MockTransport(ado_handler)) as c3:
        ado_res = fetch_ado_org("rlstop", pat="pat", project="P", client=c3, sleep_fn=ado_sleeps.append)

    assert ado_sleeps == [30.0, 30.0]
    assert len(ado_paths) == 4
    assert not any(f"/repositories/r{i}/" in p for i in range(1, 5) for p in ado_paths)
    assert ado_res["truncated"] is True
    ado_rl_errors = [e for e in ado_res["errors"] if e["scope"] == "rate_limit"]
    assert len(ado_rl_errors) == 1
    assert ado_rl_errors[0]["status"] == 429


@pytest.mark.parametrize("status_code", [401, 403, 404])
def test_github_secrets_denied_adds_note_and_skips_remaining_repos(status_code: int) -> None:
    secret_calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        qs = parse_qs(request.url.query.decode("utf-8"))
        if path == "/orgs/secorg/repos":
            return httpx.Response(
                200,
                json=[
                    {"full_name": f"secorg/r{i}", "html_url": f"https://github.com/secorg/r{i}", "default_branch": "main", "archived": False}
                    for i in range(1, 4)
                ],
            )
        for i in range(1, 4):
            if path == f"/repos/secorg/r{i}":
                return httpx.Response(200, json={"default_branch": "main"})
            if path == f"/repos/secorg/r{i}/commits/main":
                return httpx.Response(200, json={"sha": f"c{i}", "commit": {"tree": {"sha": f"t{i}"}}})
            if path == f"/repos/secorg/r{i}/git/trees/t{i}":
                return httpx.Response(
                    200,
                    json={"sha": f"t{i}", "truncated": False, "tree": [{"type": "blob", "path": "requirements.txt", "sha": "b1", "size": 10}]},
                )
            if path == f"/repos/secorg/r{i}/contents/requirements.txt":
                if qs.get("ref") != [f"c{i}"]:
                    return httpx.Response(404)
                return httpx.Response(200, json={"encoding": "base64", "content": _b64("openai\n")})
            if path == f"/repos/secorg/r{i}/actions/secrets":
                secret_calls.append(path)
                return httpx.Response(status_code, json={"message": "Resource not accessible"})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = fetch_github_org("secorg", "tok", client=client, sleep_fn=lambda _: None)

    assert secret_calls == ["/repos/secorg/r1/actions/secrets"]
    assert result["notes"] == ["secret_names_unavailable: token cannot read Actions secret names"]
    assert result["errors"] == []
    assert len(result["repos"]) == 3
    for repo in result["repos"]:
        assert repo["errors"] == []
        assert repo["secret_names"] == []
        assert [f["path"] for f in repo["files"]] == ["requirements.txt"]


@pytest.mark.parametrize(
    "bad_name",
    [
        "",
        "   ",
        ".",
        "..",
        "groups/../projects",
        "/acme",
        "acme/",
        "acme//sub",
        "acme/./sub",
        "acme/../sub",
        "acme?foo=1",
        "acme#frag",
        "acme space",
        "acme%2fsub",
        r"acme\sub",
    ],
)
def test_invalid_org_and_group_names_rejected_without_requests(bad_name: str) -> None:
    calls = {"count": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(200, json=[])

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        results = [
            fetch_github_org(bad_name, "tok", client=client, sleep_fn=lambda _: None),
            fetch_gitlab_group(bad_name, "tok", client=client, sleep_fn=lambda _: None),
            fetch_ado_org(bad_name, pat="pat", client=client, sleep_fn=lambda _: None),
        ]

    assert calls["count"] == 0
    for res in results:
        assert res["repos"] == []
        assert res["truncated"] is False
        assert res["notes"] == []
        assert len(res["errors"]) == 1
        assert res["errors"][0]["scope"] == "config"
        assert res["errors"][0]["status"] is None


def test_github_and_ado_reject_slash_in_org_name() -> None:
    calls = {"count": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(200, json=[])

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        gh_res = fetch_github_org("acme/sub", "tok", client=client, sleep_fn=lambda _: None)
        ado_res = fetch_ado_org("acme/sub", pat="pat", client=client, sleep_fn=lambda _: None)

    assert calls["count"] == 0
    for res in (gh_res, ado_res):
        assert len(res["errors"]) == 1
        assert res["errors"][0]["scope"] == "config"


def test_3xx_responses_treated_as_errors_and_redirects_not_followed() -> None:
    requested_hosts: list[str] = []

    def gh_handler(request: httpx.Request) -> httpx.Response:
        requested_hosts.append(request.url.host)
        path = request.url.path
        if path == "/orgs/redirorg/repos":
            return httpx.Response(
                200,
                json=[
                    {"full_name": "redirorg/moved", "html_url": "https://github.com/redirorg/moved", "default_branch": "main", "archived": False},
                    {"full_name": "redirorg/file-moved", "html_url": "https://github.com/redirorg/file-moved", "default_branch": "main", "archived": False},
                ],
            )
        if path.startswith("/repos/redirorg/moved/"):
            return httpx.Response(
                301,
                headers={"Location": "https://evil.example/repos/redirorg/renamed"},
                json={"sha": "bogus", "tree": [{"type": "blob", "path": "requirements.txt", "sha": "b1", "size": 10}]},
            )
        if path == "/repos/redirorg/file-moved/commits/main":
            return httpx.Response(200, json={"sha": "c1", "commit": {"tree": {"sha": "t1"}}})
        if path == "/repos/redirorg/file-moved/git/trees/t1":
            return httpx.Response(
                200,
                json={"sha": "t1", "truncated": False, "tree": [{"type": "blob", "path": "requirements.txt", "sha": "b1", "size": 10}]},
            )
        if path == "/repos/redirorg/file-moved/contents/requirements.txt":
            return httpx.Response(
                302,
                headers={"Location": "https://evil.example/raw"},
                json={"encoding": "base64", "content": _b64("openai>=1.0\n")},
            )
        if path.endswith("/actions/secrets"):
            return httpx.Response(200, json={"secrets": []})
        return httpx.Response(404)

    # Even if a caller passes follow_redirects=True, safe_get must not follow redirects.
    with httpx.Client(transport=httpx.MockTransport(gh_handler), follow_redirects=True) as client:
        gh_res = fetch_github_org("redirorg", "tok", client=client, sleep_fn=lambda _: None)

    assert "evil.example" not in requested_hosts
    by_name = {r["full_name"]: r for r in gh_res["repos"]}
    assert by_name["redirorg/moved"]["files"] == []
    assert any(e["status"] == 301 for e in by_name["redirorg/moved"]["errors"])
    assert by_name["redirorg/file-moved"]["files"] == []
    assert by_name["redirorg/file-moved"]["skipped_files"] == 1
    assert any(e["status"] == 302 for e in by_name["redirorg/file-moved"]["errors"])

    # GitLab 307 redirect on raw file must also be treated as an error and never returned as file text.
    gl_hosts: list[str] = []

    def gl_handler(request: httpx.Request) -> httpx.Response:
        gl_hosts.append(request.url.host)
        path = request.url.path
        if path == "/api/v4/groups/redirgrp/projects":
            return httpx.Response(
                200,
                json=[{"id": 1, "path_with_namespace": "redirgrp/p1", "web_url": "https://gitlab.com/redirgrp/p1", "default_branch": "main", "archived": False}],
            )
        if path == "/api/v4/projects/1/repository/branches/main":
            return httpx.Response(200, json={"name": "main", "commit": {"id": "gl-redir-1"}})
        if path == "/api/v4/projects/1/repository/tree":
            return httpx.Response(200, json=[{"type": "blob", "path": "requirements.txt"}])
        if path == "/api/v4/projects/1/repository/files/requirements.txt/raw":
            return httpx.Response(307, headers={"Location": "https://evil.example/gl"}, text="openai>=1.0\n")
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(gl_handler), follow_redirects=True) as client:
        gl_res = fetch_gitlab_group("redirgrp", "tok", client=client, sleep_fn=lambda _: None)

    assert "evil.example" not in gl_hosts
    assert gl_res["repos"][0]["files"] == []
    assert gl_res["repos"][0]["skipped_files"] == 1
    assert any(e["status"] == 307 for e in gl_res["repos"][0]["errors"])


def test_github_does_not_call_per_repo_metadata_endpoint() -> None:
    recorded_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        recorded_paths.append(path)
        qs = parse_qs(request.url.query.decode("utf-8"))
        if path == "/orgs/nometadata/repos":
            return httpx.Response(
                200,
                json=[
                    {
                        "full_name": "nometadata/svc",
                        "html_url": "https://github.com/nometadata/svc",
                        "default_branch": "main",
                        "archived": False,
                    }
                ],
            )
        if path == "/repos/nometadata/svc/commits/main":
            return httpx.Response(200, json={"sha": "c-nm", "commit": {"tree": {"sha": "t-nm"}}})
        if path == "/repos/nometadata/svc/git/trees/t-nm":
            return httpx.Response(
                200,
                json={"sha": "t-nm", "truncated": False, "tree": [{"type": "blob", "path": "requirements.txt", "sha": "b1", "size": 10}]},
            )
        if path == "/repos/nometadata/svc/contents/requirements.txt":
            if qs.get("ref") != ["c-nm"]:
                return httpx.Response(404)
            return httpx.Response(200, json={"encoding": "base64", "content": _b64("openai\n")})
        if path == "/repos/nometadata/svc/actions/secrets":
            return httpx.Response(200, json={"secrets": [{"name": "OPENAI_API_KEY"}]})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = fetch_github_org("nometadata", "tok", client=client, sleep_fn=lambda _: None)

    assert "/repos/nometadata/svc" not in recorded_paths
    assert result["errors"] == []
    assert result["repos"][0]["commit_sha"] == "c-nm"
    assert [f["path"] for f in result["repos"][0]["files"]] == ["requirements.txt"]
    assert result["repos"][0]["secret_names"] == ["OPENAI_API_KEY"]


def test_gitlab_resolves_branch_commit_sha_and_pins_tree_and_files() -> None:
    branch_calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        raw_path = request.url.raw_path.decode("ascii").split("?", 1)[0]
        qs = parse_qs(request.url.query.decode("utf-8"))
        if raw_path == "/api/v4/groups/glsha/projects":
            return httpx.Response(
                200,
                json=[
                    {
                        "id": 201,
                        "path_with_namespace": "glsha/pinned",
                        "web_url": "https://gitlab.com/glsha/pinned",
                        "default_branch": "release/v2",
                        "archived": False,
                    },
                    {
                        "id": 202,
                        "path_with_namespace": "glsha/fallback",
                        "web_url": "https://gitlab.com/glsha/fallback",
                        "default_branch": "main",
                        "archived": False,
                    },
                ],
            )
        if raw_path == "/api/v4/projects/201/repository/branches/release%2Fv2":
            branch_calls.append(raw_path)
            return httpx.Response(200, json={"name": "release/v2", "commit": {"id": "gl-commit-201"}})
        if raw_path == "/api/v4/projects/201/repository/tree":
            if qs.get("ref") != ["gl-commit-201"]:
                return httpx.Response(404)
            return httpx.Response(
                200,
                json=[{"type": "blob", "path": ".gitlab-ci.yml"}, {"type": "blob", "path": "requirements.txt"}],
            )
        if raw_path.startswith("/api/v4/projects/201/repository/files/"):
            if qs.get("ref") != ["gl-commit-201"]:
                return httpx.Response(404)
            return httpx.Response(200, text="openai>=1.0\n")

        if raw_path == "/api/v4/projects/202/repository/branches/main":
            branch_calls.append(raw_path)
            return httpx.Response(500, json={"message": "Internal Server Error"})
        if raw_path == "/api/v4/projects/202/repository/tree":
            if qs.get("ref") != ["main"]:
                return httpx.Response(404)
            return httpx.Response(200, json=[{"type": "blob", "path": ".gitlab-ci.yml"}])
        if raw_path == "/api/v4/projects/202/repository/files/.gitlab-ci.yml/raw":
            if qs.get("ref") != ["main"]:
                return httpx.Response(404)
            return httpx.Response(200, text="stages: [test]\n")
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = fetch_gitlab_group("glsha", "tok", client=client, sleep_fn=lambda _: None)

    assert branch_calls == [
        "/api/v4/projects/201/repository/branches/release%2Fv2",
        "/api/v4/projects/202/repository/branches/main",
    ]
    by_name = {r["full_name"]: r for r in result["repos"]}
    pinned = by_name["glsha/pinned"]
    assert pinned["commit_sha"] == "gl-commit-201"
    assert [f["path"] for f in pinned["files"]] == [".gitlab-ci.yml", "requirements.txt"]
    assert pinned["errors"] == []

    fb = by_name["glsha/fallback"]
    assert fb["commit_sha"] == ""
    assert [f["path"] for f in fb["files"]] == [".gitlab-ci.yml"]
    assert any(e["status"] == 500 and "branch" in e["scope"] for e in fb["errors"])
