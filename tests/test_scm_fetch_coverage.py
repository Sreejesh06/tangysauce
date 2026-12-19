"""Unit tests for SCM path allowlists, GitLab local include traversal, and GitHub user fallback."""

from __future__ import annotations

import base64
import importlib
from urllib.parse import unquote

import httpx
import pytest

from collectors.scm import base as scm_base
from collectors.scm import gitlab as scm_gitlab
from collectors.scm import fetch_github_org, fetch_gitlab_group, is_relevant_path
from collectors.scm.base import CI_DIRS, IAC_DIRS
from collectors.scm.gitlab import _extract_gitlab_local_includes

setup_router_mod = importlib.import_module("routers.setup_router")


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


# ---------------------------------------------------------------------------
# Path allowlists (CI_DIRS, MCP, Bitbucket Pipelines, Terraform .tfvars)
# ---------------------------------------------------------------------------


def test_ci_dirs_contains_expected_directories() -> None:
    assert CI_DIRS == frozenset({".azure-pipelines", ".ado", "pipelines", "ci", ".gitlab"})


def test_iac_dirs_contains_expected_directories() -> None:
    assert IAC_DIRS == frozenset(
        {
            "infra",
            "deploy",
            "cloudformation",
            "templates",
            "iac",
            "arm",
            "k8s",
            "kubernetes",
            "manifests",
            "charts",
            "helm",
            "kustomize",
            "gitops",
            "argocd",
            "flux",
            "terraform",
            "bicep",
            "cdk.out",
        }
    )


@pytest.mark.parametrize(
    "path",
    [
        # Expanded GitLab / CI subdirectories
        "ci/build.yml",
        "ci/deploy.yaml",
        ".gitlab/ci/test.yml",
        ".gitlab/pipeline.yaml",
        "services/api/ci/release.yml",
        # Expanded IaC / Kubernetes / GitOps directories
        "k8s/deployment.yaml",
        "services/api/k8s/ingress.yml",
        "manifests/app.yaml",
        "helm/values.yaml",
        "gitops/argocd/app.yml",
        "cdk.out/stack.template.json",
        "cdk.out/manifest.json",
        # MCP manifests
        ".mcp.json",
        ".cursor/mcp.json",
        ".vscode/mcp.json",
        "apps/web/.cursor/mcp.json",
        "services/api/.vscode/mcp.json",
        # Bitbucket Pipelines (root only)
        "bitbucket-pipelines.yml",
        "bitbucket-pipelines.yaml",
        "/bitbucket-pipelines.yml",
        # Terraform variable files
        "terraform.tfvars",
        "envs/prod.tfvars",
        "prod.tfvars.json",
        "infra/vertex.tfvars.json",
    ],
)
def test_is_relevant_path_accepts_expanded_allowlists(path: str) -> None:
    assert is_relevant_path(path) is True


@pytest.mark.parametrize(
    "path",
    [
        # Non-editor mcp.json rejected
        "mcp.json",
        "config/mcp.json",
        ".cursor/sub/mcp.json",
        # Nested Bitbucket Pipelines rejected
        "sub/bitbucket-pipelines.yml",
        "apps/api/bitbucket-pipelines.yaml",
        # Dotenv files always rejected (even with .tfvars or inside CI/MCP/IaC dirs)
        ".env",
        ".env.local",
        ".env.production",
        ".env.tfvars",
        ".env.tfvars.json",
        "infra/.env.tfvars",
        "k8s/.env",
        "k8s/.env.yaml",
        "ci/.env.yml",
        ".gitlab/.env.yaml",
        ".cursor/.env",
        # Vendored / cache dirs and traversal rejected
        "node_modules/.cursor/mcp.json",
        "node_modules/ci/build.yml",
        "node_modules/k8s/foo.yaml",
        ".terraform/modules/x/vars.tfvars",
        "../prod.tfvars",
        "../bitbucket-pipelines.yml",
        "ci/../../secrets.yml",
    ],
)
def test_is_relevant_path_rejects_disallowed_and_secret_paths(path: str) -> None:
    assert is_relevant_path(path) is False


# ---------------------------------------------------------------------------
# GitLab local include extraction
# ---------------------------------------------------------------------------


def test_extract_gitlab_local_includes_variants_and_dedup() -> None:
    content = """
include:
  - "/templates/base.yml"
  - local: "./templates/deploy.yaml"
  - local: "templates/base.yml"
  - remote: "https://example.com/shared.yml"
  - project: "other/group"
    file: "/ci/other.yml"
  - template: "Security/SAST.gitlab-ci.yml"
  - component: "gitlab.com/components/test@1.0"
  - "https://example.com/raw.yml"
  - "../escape.yml"
  - "sub/../../escape.yaml"
  - ".."
  - "."
  - ""
  - "ci/${ENV}.yml"
  - "ci/$CI_COMMIT_REF_NAME.yml"
  - "node_modules/pkg/ci.yml"
  - ".env"
  - ".env.yml"
  - "templates/.env.yaml"

child_pipeline:
  trigger:
    include:
      - local: "pipelines/child.yml"
      - "pipelines/extra.yaml"
      - artifact: "generated.yml"
        job: "build"

second_child:
  trigger:
    include:
      local: "/pipelines/single.yml"

third_child:
  trigger:
    include: "pipelines/str_child.yml"
"""
    assert _extract_gitlab_local_includes(content) == [
        "templates/base.yml",
        "templates/deploy.yaml",
        "pipelines/child.yml",
        "pipelines/extra.yaml",
        "pipelines/single.yml",
        "pipelines/str_child.yml",
    ]


def test_extract_gitlab_local_includes_handles_string_and_dict_top_level() -> None:
    assert _extract_gitlab_local_includes("include: /shared/a.yml\n") == ["shared/a.yml"]
    assert _extract_gitlab_local_includes("include:\n  local: shared/b.yaml\n") == ["shared/b.yaml"]


@pytest.mark.parametrize(
    "bad_content",
    [
        "",
        "   \n",
        "- item1\n- item2\n",
        "just a string",
        "include: [unclosed",
        "a: 1\n---\nb: 2\n",
    ],
)
def test_extract_gitlab_local_includes_handles_invalid_and_non_dict_yaml(bad_content: str) -> None:
    assert _extract_gitlab_local_includes(bad_content) == []


# ---------------------------------------------------------------------------
# GitLab BFS local include traversal & caps
# ---------------------------------------------------------------------------


def _make_gitlab_handler(
    *,
    files_by_path: dict[str, str],
    custom_ci_path: str = "",
    recorded_fetches: list[str] | None = None,
) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        raw_path = request.url.path
        if raw_path == "/api/v4/groups/acme/projects":
            proj: dict[str, object] = {
                "id": 10,
                "path_with_namespace": "acme/app",
                "web_url": "https://gitlab.example.com/acme/app",
                "default_branch": "main",
                "archived": False,
            }
            if custom_ci_path:
                proj["ci_config_path"] = custom_ci_path
            return httpx.Response(200, json=[proj], headers={"X-Next-Page": ""})
        if raw_path == "/api/v4/projects/10/repository/branches/main":
            return httpx.Response(200, json={"commit": {"id": "sha10"}})
        if raw_path == "/api/v4/projects/10/repository/tree":
            return httpx.Response(
                200,
                json=[{"type": "blob", "path": p} for p in files_by_path],
                headers={"X-Next-Page": ""},
            )
        prefix = "/api/v4/projects/10/repository/files/"
        if raw_path.startswith(prefix) and raw_path.endswith("/raw"):
            encoded = raw_path[len(prefix) : -len("/raw")]
            fpath = unquote(encoded)
            if recorded_fetches is not None:
                recorded_fetches.append(fpath)
            if fpath in files_by_path:
                return httpx.Response(200, text=files_by_path[fpath])
            return httpx.Response(404)
        return httpx.Response(404)

    return httpx.MockTransport(handler)


def test_gitlab_bfs_follows_local_includes_depth_cap_and_cycles() -> None:
    files_by_path = {
        ".gitlab-ci.yml": (
            "include:\n"
            "  - shared/d1.yml\n"
            "  - shared/missing.yml\n"
            "  - ../outside.yml\n"
            "  - .env.yml\n"
            "child:\n"
            "  trigger:\n"
            "    include:\n"
            "      local: triggers/t1.yml\n"
        ),
        "shared/d1.yml": "include:\n  - shared/d2.yml\n  - .gitlab-ci.yml\n",
        "shared/d2.yml": "include:\n  - shared/d3.yml\n  - shared/d1.yml\n",
        "shared/d3.yml": "include:\n  - shared/d4.yml\n",
        "shared/d4.yml": "script:\n  - echo too-deep\n",
        "triggers/t1.yml": "include:\n  - triggers/t1.yml\n",
        ".env.yml": "SECRET=nope\n",
        "README.md": "ignored\n",
    }
    recorded: list[str] = []
    transport = _make_gitlab_handler(files_by_path=files_by_path, recorded_fetches=recorded)
    with httpx.Client(transport=transport) as client:
        res = fetch_gitlab_group(
            "acme",
            "glpat-test",
            base_url="https://gitlab.example.com",
            client=client,
            sleep_fn=lambda _: None,
        )

    assert res["errors"] == []
    assert res["truncated"] is False
    fetched = [f["path"] for f in res["repos"][0]["files"]]
    assert fetched == [
        ".gitlab-ci.yml",
        "shared/d1.yml",
        "shared/d2.yml",
        "shared/d3.yml",
        "triggers/t1.yml",
    ]
    assert "shared/d4.yml" not in recorded
    assert ".env.yml" not in recorded
    assert "shared/missing.yml" not in recorded
    # No duplicate fetches despite cycles
    assert len(recorded) == len(set(recorded))


def test_gitlab_bfs_respects_max_files_per_repo_and_prioritizes_ci_entrypoint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(scm_gitlab, "MAX_FILES_PER_REPO", 2)
    files_by_path = {
        "Dockerfile": "FROM python:3.12\n",
        "ops/custom-ci.yml": "include:\n  - shared/extra.yml\n",
        "shared/extra.yml": "script:\n  - echo hi\n",
    }
    transport = _make_gitlab_handler(files_by_path=files_by_path, custom_ci_path="ops/custom-ci.yml")
    with httpx.Client(transport=transport) as client:
        res = fetch_gitlab_group(
            "acme",
            "glpat-test",
            base_url="https://gitlab.example.com",
            client=client,
            sleep_fn=lambda _: None,
        )

    repo = res["repos"][0]
    assert res["truncated"] is True
    assert repo["truncated"] is True
    assert [f["path"] for f in repo["files"]] == ["Dockerfile", "ops/custom-ci.yml"]
    assert repo["skipped_files"] == 1


def test_gitlab_bfs_respects_max_repo_total_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scm_gitlab, "MAX_REPO_TOTAL_BYTES", 40)
    files_by_path = {
        ".gitlab-ci.yml": "include:\n  - shared/big.yml\n",  # 27 bytes
        "shared/big.yml": "script:\n  - echo twenty-plus-bytes\n",  # 36 bytes -> exceeds 40 total
    }
    transport = _make_gitlab_handler(files_by_path=files_by_path)
    with httpx.Client(transport=transport) as client:
        res = fetch_gitlab_group(
            "acme",
            "glpat-test",
            base_url="https://gitlab.example.com",
            client=client,
            sleep_fn=lambda _: None,
        )

    repo = res["repos"][0]
    assert res["truncated"] is True
    assert repo["truncated"] is True
    assert [f["path"] for f in repo["files"]] == [".gitlab-ci.yml"]
    assert repo["skipped_files"] == 1


def test_gitlab_bfs_respects_max_file_bytes() -> None:
    oversized = "a" * (scm_base.MAX_FILE_BYTES + 10)
    files_by_path = {
        ".gitlab-ci.yml": "include:\n  - shared/huge.yml\n",
        "shared/huge.yml": oversized,
    }
    transport = _make_gitlab_handler(files_by_path=files_by_path)
    with httpx.Client(transport=transport) as client:
        res = fetch_gitlab_group(
            "acme",
            "glpat-test",
            base_url="https://gitlab.example.com",
            client=client,
            sleep_fn=lambda _: None,
        )

    repo = res["repos"][0]
    assert [f["path"] for f in repo["files"]] == [".gitlab-ci.yml"]
    assert repo["skipped_files"] == 1


def test_gitlab_bfs_respects_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 10.0

    def fake_monotonic() -> float:
        return now

    monkeypatch.setattr(scm_base.time, "monotonic", fake_monotonic)
    files_by_path = {
        ".gitlab-ci.yml": "include:\n  - shared/next.yml\n",
        "shared/next.yml": "script:\n  - echo late\n",
    }

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal now
        raw_path = request.url.path
        if raw_path == "/api/v4/groups/acme/projects":
            return httpx.Response(
                200,
                json=[
                    {
                        "id": 10,
                        "path_with_namespace": "acme/app",
                        "web_url": "https://gitlab.example.com/acme/app",
                        "default_branch": "main",
                        "archived": False,
                    }
                ],
                headers={"X-Next-Page": ""},
            )
        if raw_path == "/api/v4/projects/10/repository/branches/main":
            return httpx.Response(200, json={"commit": {"id": "sha10"}})
        if raw_path == "/api/v4/projects/10/repository/tree":
            return httpx.Response(
                200,
                json=[{"type": "blob", "path": p} for p in files_by_path],
                headers={"X-Next-Page": ""},
            )
        prefix = "/api/v4/projects/10/repository/files/"
        if raw_path.startswith(prefix) and raw_path.endswith("/raw"):
            fpath = unquote(raw_path[len(prefix) : -len("/raw")])
            if fpath == ".gitlab-ci.yml":
                # Expire the deadline after serving the root CI file, before BFS chases the include.
                now = 200.0
            return httpx.Response(200, text=files_by_path[fpath])
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        res = fetch_gitlab_group(
            "acme",
            "glpat-test",
            base_url="https://gitlab.example.com",
            client=client,
            sleep_fn=lambda _: None,
            deadline=100.0,
        )

    assert res["truncated"] is True
    assert any(e["scope"] == "deadline" for e in res["errors"])
    assert [f["path"] for f in res["repos"][0]["files"]] == [".gitlab-ci.yml"]


# ---------------------------------------------------------------------------
# GitHub /orgs/ 404 -> /users/{handle}/repos fallback
# ---------------------------------------------------------------------------


def test_github_falls_back_to_users_repos_on_org_404_without_bogus_error() -> None:
    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        path = request.url.path
        page = request.url.params.get("page", "1")
        if path == "/orgs/octocat/repos":
            assert request.url.params.get("type") == "all"
            assert request.url.params.get("per_page") == "100"
            assert page == "1"
            return httpx.Response(404, json={"message": "Not Found"})
        if path == "/users/octocat/repos":
            assert request.url.params.get("type") == "owner"
            assert request.url.params.get("per_page") == "100"
            if page == "1":
                return httpx.Response(
                    200,
                    json=[
                        {
                            "full_name": "octocat/hello",
                            "html_url": "https://github.com/octocat/hello",
                            "default_branch": "main",
                            "archived": False,
                        }
                    ],
                    headers={
                        "Link": '<https://api.github.com/users/octocat/repos?type=owner&per_page=100&page=2>; rel="next"'
                    },
                )
            return httpx.Response(
                200,
                json=[
                    {
                        "full_name": "octocat/world",
                        "html_url": "https://github.com/octocat/world",
                        "default_branch": "main",
                        "archived": True,
                    }
                ],
            )
        if path == "/repos/octocat/hello/commits/main":
            return httpx.Response(200, json={"sha": "c1", "commit": {"tree": {"sha": "t1"}}})
        if path == "/repos/octocat/hello/git/trees/t1":
            return httpx.Response(
                200,
                json={"truncated": False, "tree": [{"type": "blob", "path": ".cursor/mcp.json", "sha": "m1", "size": 2}]},
            )
        if path == "/repos/octocat/hello/contents/.cursor/mcp.json":
            return httpx.Response(200, json={"size": 2, "encoding": "base64", "content": _b64("{}")})
        if path == "/repos/octocat/hello/actions/secrets":
            return httpx.Response(200, json={"secrets": []})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        res = fetch_github_org("octocat", "ghp_tok", client=client, sleep_fn=lambda _: None)

    assert res["errors"] == []
    assert res["truncated"] is False
    assert [r["full_name"] for r in res["repos"]] == ["octocat/hello", "octocat/world"]
    assert [f["path"] for f in res["repos"][0]["files"]] == [".cursor/mcp.json"]
    assert any("/orgs/octocat/repos" in u for u in seen_urls)
    assert any("/users/octocat/repos" in u and "page=1" in u for u in seen_urls)
    assert any("/users/octocat/repos" in u and "page=2" in u for u in seen_urls)


def test_github_preserves_non_404_org_error_without_user_fallback() -> None:
    seen_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_paths.append(request.url.path)
        if request.url.path == "/orgs/broken/repos":
            return httpx.Response(500, json={"message": "Internal Server Error"})
        return httpx.Response(200, json=[])

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        res = fetch_github_org("broken", "ghp_tok", client=client, sleep_fn=lambda _: None)

    assert seen_paths == ["/orgs/broken/repos"]
    assert len(res["errors"]) == 1
    assert res["errors"][0]["status"] == 500


def test_github_records_real_404_when_both_org_and_user_missing() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"message": "Not Found"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        res = fetch_github_org("nobody-here", "ghp_tok", client=client, sleep_fn=lambda _: None)

    assert res["repos"] == []
    assert len(res["errors"]) == 1
    assert res["errors"][0]["status"] == 404
    assert res["errors"][0]["scope"] == "org:nobody-here:repos"


def test_github_authenticated_owner_uses_user_repos_for_private_repos() -> None:
    seen_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        seen_paths.append(path)
        if path == "/orgs/alice-dev/repos":
            assert request.url.params.get("sort") == "pushed"
            assert request.url.params.get("direction") == "desc"
            return httpx.Response(404, json={"message": "Not Found"})
        if path == "/user":
            return httpx.Response(200, json={"login": "Alice-Dev"})
        if path == "/user/repos":
            assert request.url.params.get("affiliation") == "owner"
            assert request.url.params.get("sort") == "pushed"
            assert request.url.params.get("direction") == "desc"
            assert request.url.params.get("per_page") == "100"
            return httpx.Response(
                200,
                json=[
                    {
                        "full_name": "alice-dev/private-agent",
                        "html_url": "https://github.com/alice-dev/private-agent",
                        "default_branch": "main",
                        "private": True,
                        "archived": False,
                    }
                ],
            )
        if path == "/repos/alice-dev/private-agent/commits/main":
            return httpx.Response(200, json={"sha": "c1", "commit": {"tree": {"sha": "t1"}}})
        if path == "/repos/alice-dev/private-agent/git/trees/t1":
            return httpx.Response(
                200,
                json={"truncated": False, "tree": [{"type": "blob", "path": ".mcp.json", "sha": "m1", "size": 2}]},
            )
        if path == "/repos/alice-dev/private-agent/contents/.mcp.json":
            return httpx.Response(200, json={"size": 2, "encoding": "base64", "content": _b64("{}")})
        if path == "/repos/alice-dev/private-agent/actions/secrets":
            return httpx.Response(200, json={"secrets": []})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        res = fetch_github_org("alice-dev", "ghp_tok", client=client, sleep_fn=lambda _: None)

    assert res["errors"] == []
    assert "/users/alice-dev/repos" not in seen_paths
    assert [r["full_name"] for r in res["repos"]] == ["alice-dev/private-agent"]
    assert [f["path"] for f in res["repos"][0]["files"]] == [".mcp.json"]


def test_github_authenticated_different_user_falls_back_to_public_users_repos() -> None:
    seen_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        seen_paths.append(path)
        if path == "/orgs/bob-public/repos":
            return httpx.Response(404, json={"message": "Not Found"})
        if path == "/user":
            return httpx.Response(200, json={"login": "alice-dev"})
        if path == "/users/bob-public/repos":
            assert request.url.params.get("type") == "owner"
            assert request.url.params.get("sort") == "pushed"
            assert request.url.params.get("direction") == "desc"
            return httpx.Response(
                200,
                json=[
                    {
                        "full_name": "bob-public/oss-agent",
                        "html_url": "https://github.com/bob-public/oss-agent",
                        "default_branch": "main",
                        "private": False,
                        "archived": False,
                    }
                ],
            )
        if path == "/repos/bob-public/oss-agent/commits/main":
            return httpx.Response(200, json={"sha": "c1", "commit": {"tree": {"sha": "t1"}}})
        if path == "/repos/bob-public/oss-agent/git/trees/t1":
            return httpx.Response(200, json={"truncated": False, "tree": []})
        if path == "/repos/bob-public/oss-agent/actions/secrets":
            return httpx.Response(200, json={"secrets": []})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        res = fetch_github_org("bob-public", "ghp_tok", client=client, sleep_fn=lambda _: None)

    assert res["errors"] == []
    assert "/user/repos" not in seen_paths
    assert [r["full_name"] for r in res["repos"]] == ["bob-public/oss-agent"]


# ---------------------------------------------------------------------------
# discover_github_orgs additive user_login & validation
# ---------------------------------------------------------------------------


def _patch_discover_transport(monkeypatch: pytest.MonkeyPatch, login: str) -> None:
    real_client = httpx.Client

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/user/orgs":
            return httpx.Response(200, json=[])
        if request.url.path == "/user":
            return httpx.Response(200, json={"login": login})
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        setup_router_mod.httpx,
        "Client",
        lambda **kwargs: real_client(transport=transport, **kwargs),
    )


def test_discover_github_orgs_returns_additive_user_login_with_empty_items(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_discover_transport(monkeypatch, "octocat-dev")
    res = setup_router_mod.discover_github_orgs(
        token="ghp_test_tok",
        base_url="https://api.github.com",
    )

    assert res["ok"] is True
    assert res["provider"] == "github"
    assert res["items"] == []
    assert res["user_login"] == "octocat-dev"
    assert "@octocat-dev" in res["message"]
    assert "personal repositories" in res["message"]


@pytest.mark.parametrize("bad_login", ["", "   ", "../evil", "bad login", "alice/bob", "ghp_secret_tok"])
def test_discover_github_orgs_omits_invalid_or_redacted_user_login(
    monkeypatch: pytest.MonkeyPatch,
    bad_login: str,
) -> None:
    _patch_discover_transport(monkeypatch, bad_login)
    res = setup_router_mod.discover_github_orgs(
        token="ghp_secret_tok",
        base_url="https://api.github.com",
    )

    assert res["ok"] is True
    assert res["provider"] == "github"
    assert res["items"] == []
    assert "user_login" not in res
    assert res["message"] == "Connected, but no GitHub organizations were returned."
