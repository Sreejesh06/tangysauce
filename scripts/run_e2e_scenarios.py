#!/usr/bin/env python3
"""Runnable End-to-End SCM (GitHub, GitLab, Bitbucket) + CI/CD + Terraform IaC Scenario Lab.

Boots three real local `ThreadingHTTPServer` TCP instances implementing GitHub v3,
GitLab v4, and Bitbucket v2.0 REST APIs backed by the real scenario repositories in
`workloads/scm_terraform_scenarios/`, runs `scan_code_and_cicd(...)` against all three,
reconciles extracted Terraform declarations with `AIRegistryStore`, verifies zero
secret/script-body leakage, and prints a summary report.
"""

from __future__ import annotations

import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import tempfile
import threading
from typing import Any, Iterator, Sequence
from urllib.parse import parse_qs, unquote, urlparse

ROOT_DIR = Path(__file__).resolve().parent.parent
CONNECTOR_DIR = ROOT_DIR / "connector"
SCENARIOS_DIR = ROOT_DIR / "workloads" / "scm_terraform_scenarios"

if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

from collectors.code_cicd import scan_code_and_cicd  # noqa: E402
from collectors.scm import fetch_github_org  # noqa: E402
from config import SCMConfig  # noqa: E402
from models import DiscoveredWorkload, IdentityVerification, PostureSummary  # noqa: E402
from registry_store import AIRegistryStore  # noqa: E402


def _walk_repo_files(repo_dir: Path) -> list[tuple[str, bytes]]:
    """Return sorted `(repo_relative_posix_path, raw_bytes)` for all files in `repo_dir`."""
    entries: list[tuple[str, bytes]] = []
    for path in sorted(repo_dir.rglob("*")):
        if path.is_file():
            rel = path.relative_to(repo_dir).as_posix()
            entries.append((rel, path.read_bytes()))
    return entries


def _sha_hex(label: str) -> str:
    return hashlib.sha1(label.encode("utf-8")).hexdigest()


class LocalGitHubServer:
    """Real TCP ThreadingHTTPServer serving GitHub REST v3 API backed by disk repos."""

    def __init__(
        self,
        *,
        org: str,
        repos: dict[str, Path],
        expected_token: str,
        secret_names: Sequence[str] = ("BEDROCK_API_TOKEN", "AWS_DEPLOY_ROLE_ARN"),
    ) -> None:
        self.org = org
        self.repos = dict(repos)
        self.expected_token = expected_token
        self.secret_names = list(secret_names)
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
                parsed = urlparse(self.path)
                headers = {k.lower(): v for k, v in self.headers.items()}
                with parent._lock:
                    parent.requests.append(
                        {"path": parsed.path, "query": parse_qs(parsed.query)}
                    )

                if parent.expected_token and headers.get("authorization") != f"Bearer {parent.expected_token}":
                    self._send_json(401, {"message": "Bad credentials"})
                    return

                path = parsed.path
                org_prefix = f"/orgs/{parent.org}/repos"
                if path == org_prefix:
                    payload = [
                        {
                            "id": 100 + idx,
                            "name": rname,
                            "full_name": f"{parent.org}/{rname}",
                            "html_url": f"https://github.com/{parent.org}/{rname}",
                            "default_branch": "main",
                            "archived": False,
                        }
                        for idx, rname in enumerate(sorted(parent.repos.keys()))
                    ]
                    self._send_json(200, payload)
                    return

                repo_prefix = f"/repos/{parent.org}/"
                if not path.startswith(repo_prefix):
                    self._send_json(404, {"message": "Not Found"})
                    return

                rest = path[len(repo_prefix) :]
                if "/" not in rest:
                    self._send_json(404, {"message": "Not Found"})
                    return
                repo_name, sub = rest.split("/", 1)
                repo_dir = parent.repos.get(repo_name)
                if repo_dir is None:
                    self._send_json(404, {"message": "Not Found"})
                    return

                commit_sha = _sha_hex(f"gh-commit:{parent.org}/{repo_name}")
                tree_sha = _sha_hex(f"gh-tree:{parent.org}/{repo_name}")

                if sub == "commits/main":
                    self._send_json(200, {"sha": commit_sha, "commit": {"tree": {"sha": tree_sha}}})
                    return

                if sub == f"git/trees/{tree_sha}":
                    tree_entries = [
                        {
                            "path": rel,
                            "mode": "100644",
                            "type": "blob",
                            "sha": _sha_hex(f"{repo_name}:{rel}"),
                            "size": len(raw),
                        }
                        for rel, raw in _walk_repo_files(repo_dir)
                    ]
                    self._send_json(200, {"sha": tree_sha, "truncated": False, "tree": tree_entries})
                    return

                if sub.startswith("contents/"):
                    rel_path = unquote(sub[len("contents/") :])
                    file_map = dict(_walk_repo_files(repo_dir))
                    raw = file_map.get(rel_path)
                    if raw is None:
                        self._send_json(404, {"message": "Not Found"})
                        return
                    self._send_json(
                        200,
                        {
                            "name": Path(rel_path).name,
                            "path": rel_path,
                            "sha": _sha_hex(f"{repo_name}:{rel_path}"),
                            "size": len(raw),
                            "encoding": "base64",
                            "content": base64.b64encode(raw).decode("ascii"),
                        },
                    )
                    return

                if sub == "actions/secrets":
                    self._send_json(
                        200,
                        {
                            "total_count": len(parent.secret_names),
                            "secrets": [{"name": n} for n in parent.secret_names],
                        },
                    )
                    return

                self._send_json(404, {"message": "Not Found"})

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


class LocalGitLabServer:
    """Real TCP ThreadingHTTPServer serving GitLab REST v4 API backed by disk repos."""

    def __init__(
        self,
        *,
        group: str,
        repos: dict[str, Path],
        expected_token: str,
    ) -> None:
        self.group = group
        self.repos = dict(repos)
        self.expected_token = expected_token
        self.projects_by_id: dict[str, tuple[str, Path]] = {
            str(200 + idx): (rname, rpath) for idx, (rname, rpath) in enumerate(sorted(self.repos.items()))
        }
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
                parsed = urlparse(self.path)
                headers = {k.lower(): v for k, v in self.headers.items()}
                with parent._lock:
                    parent.requests.append(
                        {"path": parsed.path, "query": parse_qs(parsed.query)}
                    )

                if parent.expected_token and headers.get("private-token") != parent.expected_token:
                    self._send_json(401, {"message": "401 Unauthorized"})
                    return

                path = parsed.path
                if path == f"/api/v4/groups/{parent.group}/projects":
                    projects = []
                    for pid, (rname, rpath) in parent.projects_by_id.items():
                        files_dict = dict(_walk_repo_files(rpath))
                        ci_cfg = "ci/terraform-opa.yml" if "ci/terraform-opa.yml" in files_dict else ""
                        projects.append(
                            {
                                "id": int(pid),
                                "name": rname,
                                "path_with_namespace": f"{parent.group}/{rname}",
                                "web_url": f"https://gitlab.example.com/{parent.group}/{rname}",
                                "default_branch": "main",
                                "archived": False,
                                "empty_repo": False,
                                "ci_config_path": ci_cfg,
                            }
                        )
                    self._send_json(200, projects, extra_headers={"X-Next-Page": ""})
                    return

                proj_prefix = "/api/v4/projects/"
                if not path.startswith(proj_prefix):
                    self._send_json(404, {"message": "404 Not Found"})
                    return

                rest = path[len(proj_prefix) :]
                if "/" not in rest:
                    self._send_json(404, {"message": "404 Not Found"})
                    return
                pid_raw, sub = rest.split("/", 1)
                pid = unquote(pid_raw)
                entry = parent.projects_by_id.get(pid)
                if entry is None:
                    self._send_json(404, {"message": "404 Project Not Found"})
                    return
                rname, rpath = entry
                commit_sha = _sha_hex(f"gl-commit:{parent.group}/{rname}")

                if sub == "repository/branches/main":
                    self._send_json(200, {"name": "main", "commit": {"id": commit_sha}})
                    return

                if sub == "repository/tree":
                    tree = [
                        {
                            "id": _sha_hex(f"{rname}:{rel}"),
                            "name": Path(rel).name,
                            "type": "blob",
                            "path": rel,
                        }
                        for rel, _raw in _walk_repo_files(rpath)
                    ]
                    self._send_json(200, tree, extra_headers={"X-Next-Page": ""})
                    return

                if sub.startswith("repository/files/") and sub.endswith("/raw"):
                    encoded_file = sub[len("repository/files/") : -len("/raw")]
                    rel_path = unquote(encoded_file)
                    raw = dict(_walk_repo_files(rpath)).get(rel_path)
                    if raw is None:
                        self._send_json(404, {"message": "404 File Not Found"})
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return

                self._send_json(404, {"message": "404 Not Found"})

            def _send_json(
                self,
                status: int,
                payload: Any,
                *,
                extra_headers: dict[str, str] | None = None,
            ) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        return Handler

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=2.0)


class LocalBitbucketServer:
    """Real TCP ThreadingHTTPServer serving Bitbucket Cloud REST v2.0 API backed by disk repos."""

    def __init__(
        self,
        *,
        workspace: str,
        repos: dict[str, Path],
        expected_token: str,
    ) -> None:
        self.workspace = workspace
        self.repos = dict(repos)
        self.expected_token = expected_token
        self.requests: list[dict[str, Any]] = []
        self._lock = threading.Lock()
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
                headers = {k.lower(): v for k, v in self.headers.items()}
                with parent._lock:
                    parent.requests.append(
                        {"path": parsed.path, "query": parse_qs(parsed.query)}
                    )

                if parent.expected_token and headers.get("authorization") != f"Bearer {parent.expected_token}":
                    self._send_json(401, {"error": {"message": "Unauthorized"}})
                    return

                path = parsed.path
                ws_prefix = f"/2.0/repositories/{parent.workspace}"
                if path == ws_prefix:
                    values = [
                        {
                            "slug": slug,
                            "full_name": f"{parent.workspace}/{slug}",
                            "mainbranch": {"type": "branch", "name": "main"},
                            "archived": False,
                            "links": {
                                "html": {"href": f"https://bitbucket.org/{parent.workspace}/{slug}"}
                            },
                        }
                        for slug in sorted(parent.repos.keys())
                    ]
                    self._send_json(200, {"pagelen": 50, "values": values})
                    return

                if not path.startswith(f"{ws_prefix}/"):
                    self._send_json(404, {"error": {"message": "Not Found"}})
                    return

                rest = path[len(f"{ws_prefix}/") :]
                if "/" not in rest:
                    self._send_json(404, {"error": {"message": "Not Found"}})
                    return
                slug, sub = rest.split("/", 1)
                repo_dir = parent.repos.get(slug)
                if repo_dir is None:
                    self._send_json(404, {"error": {"message": "Not Found"}})
                    return

                commit_sha = _sha_hex(f"bb-commit:{parent.workspace}/{slug}")
                if sub == "refs/branches/main":
                    self._send_json(
                        200,
                        {"name": "main", "type": "branch", "target": {"hash": commit_sha}},
                    )
                    return

                if sub == f"src/{commit_sha}/":
                    values = [
                        {
                            "path": rel,
                            "type": "commit_file",
                            "size": len(raw),
                        }
                        for rel, raw in _walk_repo_files(repo_dir)
                    ]
                    self._send_json(200, {"pagelen": 100, "values": values})
                    return

                src_prefix = f"src/{commit_sha}/"
                if sub.startswith(src_prefix):
                    rel_path = unquote(sub[len(src_prefix) :])
                    raw = dict(_walk_repo_files(repo_dir)).get(rel_path)
                    if raw is None:
                        self._send_json(404, {"error": {"message": "Not Found"}})
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return

                self._send_json(404, {"error": {"message": "Not Found"}})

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


@contextmanager
def start_scenario_scm_servers(
    *,
    gh_token: str = "ghp_local_e2e_dummy_token_001",
    gl_token: str = "glpat_local_e2e_dummy_token_002",
    bb_token: str = "bb_local_e2e_dummy_token_003",
) -> Iterator[tuple[LocalGitHubServer, LocalGitLabServer, LocalBitbucketServer]]:
    """Start all three local SCM HTTP servers backed by `workloads/scm_terraform_scenarios/`."""
    gh = LocalGitHubServer(
        org="acme-genai-gh",
        repos={"github-aws-genai": SCENARIOS_DIR / "github-aws-genai"},
        expected_token=gh_token,
    )
    gl = LocalGitLabServer(
        group="acme-azure-gl",
        repos={"gitlab-azure-foundry": SCENARIOS_DIR / "gitlab-azure-foundry"},
        expected_token=gl_token,
    )
    bb = LocalBitbucketServer(
        workspace="acme-gcp-bb",
        repos={"bitbucket-gcp-vertex": SCENARIOS_DIR / "bitbucket-gcp-vertex"},
        expected_token=bb_token,
    )
    try:
        yield gh, gl, bb
    finally:
        gh.close()
        gl.close()
        bb.close()


def build_scenario_posture_summary() -> PostureSummary:
    """Construct realistic AWS, Azure, and GCP DiscoveredWorkloads (declared + undeclared)."""
    now_iso = datetime.now(timezone.utc).isoformat()
    workloads = [
        DiscoveredWorkload(
            id="bedrock-agent-support",
            name="acme-genai-prod-support-agent",
            resource_id="arn:aws:bedrock:us-east-1:111122223333:agent/AGNT001",
            resource_type="AWS::Bedrock::Agent",
            location="us-east-1",
            workload_kind="SINGLE_AGENT",
            cloud="aws",
            is_agent=True,
            tags={"owner": "genai-platform@example.com", "team": "applied-ai", "env": "prod"},
            raw_evidence={"aws_resource": {"account_id": "111122223333"}},
        ),
        DiscoveredWorkload(
            id="sm-ep-reranker",
            name="acme-genai-prod-reranker-ep",
            resource_id="arn:aws:sagemaker:us-east-1:111122223333:endpoint/acme-genai-prod-reranker-ep",
            resource_type="AWS::SageMaker::Endpoint",
            location="us-east-1",
            workload_kind="NATIVE_MODEL_SERVICE",
            cloud="aws",
            is_agent=False,
            tags={"owner": "genai-platform@example.com", "team": "applied-ai", "env": "prod"},
            raw_evidence={"aws_resource": {"account_id": "111122223333"}},
        ),
        DiscoveredWorkload(
            id="az-gpt4o-foundry",
            name="gpt4o-foundry-prod",
            resource_id=(
                "/subscriptions/sub-e2e-001/resourceGroups/rg-ai-foundry-prod/"
                "providers/Microsoft.CognitiveServices/accounts/aoai-foundry-prod-01/"
                "deployments/gpt4o-foundry-prod"
            ),
            resource_type="Microsoft.CognitiveServices/accounts/deployments",
            location="eastus2",
            workload_kind="NATIVE_MODEL_SERVICE",
            cloud="azure",
            is_agent=False,
            tags={"owner": "foundry-ops@example.com", "team": "azure-ai-platform", "env": "prod"},
        ),
        DiscoveredWorkload(
            id="gcp-vertex-rag-ep",
            name="gcp-vertex-prod-rag-ep",
            resource_id="projects/gcp-ai-prod/locations/us-central1/endpoints/1234567890",
            resource_type="aiplatform.googleapis.com/Endpoint",
            location="us-central1",
            workload_kind="NATIVE_MODEL_SERVICE",
            cloud="gcp",
            is_agent=False,
            tags={"owner": "vertex-ml@example.com", "team": "search-and-rag", "env": "prod"},
            raw_evidence={"gcp_resource": {"project_id": "gcp-ai-prod"}},
        ),
        DiscoveredWorkload(
            id="shadow-bedrock-rogue",
            name="rogue-untracked-bedrock-agent",
            resource_id="arn:aws:bedrock:us-east-1:111122223333:agent/ROGUE999",
            resource_type="AWS::Bedrock::Agent",
            location="us-east-1",
            workload_kind="STEALTH_SHADOW_LLM",
            cloud="aws",
            is_agent=True,
            is_shadow_ai=True,
            tags={},
            raw_evidence={"aws_resource": {"account_id": "111122223333"}},
        ),
        DiscoveredWorkload(
            id="shadow-vertex-rogue",
            name="rogue-untracked-vertex-ep",
            resource_id="projects/gcp-ai-prod/locations/us-central1/endpoints/9999999999",
            resource_type="aiplatform.googleapis.com/Endpoint",
            location="us-central1",
            workload_kind="STEALTH_SHADOW_LLM",
            cloud="gcp",
            is_agent=False,
            is_shadow_ai=True,
            tags={},
            raw_evidence={"gcp_resource": {"project_id": "gcp-ai-prod"}},
        ),
    ]
    return PostureSummary(
        scanned_at=now_iso,
        subscription_id="sub-e2e-001",
        resource_group="rg-ai-foundry-prod",
        location="eastus2",
        identity=IdentityVerification(
            client_id="e2e-client",
            principal_object_id="e2e-obj",
            subscription_id="sub-e2e-001",
            is_least_privilege_reader=True,
        ),
        org_risk_score=42,
        total_workloads=len(workloads),
        native_count=4,
        shadow_count=2,
        agent_count=2,
        multi_agent_count=0,
        safe_count=4,
        risky_count=2,
        total_tokens_24h=0,
        external_egress_bytes_24h=0,
        workloads=workloads,
        clouds_scanned=["azure", "aws", "gcp"],
    )


def run_scenarios(db_dir: Path | None = None) -> dict[str, Any]:
    """Execute the full live local TCP SCM + CI/CD + Terraform + Registry E2E scenario."""
    gh_token = "ghp_local_e2e_dummy_token_001"
    gl_token = "glpat_local_e2e_dummy_token_002"
    bb_token = "bb_local_e2e_dummy_token_003"
    sentinel_secret_literal = "dummy-nonsecret-placeholder-value-for-e2e"

    with start_scenario_scm_servers(
        gh_token=gh_token,
        gl_token=gl_token,
        bb_token=bb_token,
    ) as (gh_srv, gl_srv, bb_srv):
        cfg = SCMConfig(
            github_orgs=(gh_srv.org,),
            github_token=gh_token,
            gitlab_groups=(gl_srv.group,),
            gitlab_token=gl_token,
            gitlab_base_url=gl_srv.base_url,
            bitbucket_workspaces=(bb_srv.workspace,),
            bitbucket_token=bb_token,
            bitbucket_base_url=bb_srv.base_url,
        )
        scan_result = scan_code_and_cicd(
            cfg,
            fetchers={
                "github": lambda org, tok, **kw: fetch_github_org(
                    org, tok, base_url=gh_srv.base_url, **kw
                ),
            },
            allow_insecure_local_for_tests=True,
        )

    serialized = json.dumps(scan_result)
    for forbidden in (gh_token, gl_token, bb_token, sentinel_secret_literal):
        assert forbidden not in serialized, f"Secret/literal leaked into scan_result: {forbidden}"
    for raw_marker in ("opa eval --fail-defined", "huggingface-cli download", "terraform apply -auto-approve"):
        assert raw_marker not in serialized, f"Raw script/run command leaked into scan_result: {raw_marker}"

    assert scan_result["status"] == "scanned", f"Unexpected scan status: {scan_result}"
    assert scan_result["errors"] == [], f"Unexpected scan errors: {scan_result['errors']}"

    repos = scan_result["repositories"]
    providers = {r["provider"] for r in repos}
    assert providers == {"github", "gitlab", "bitbucket"}, f"Missing SCM providers: {providers}"

    all_decls = [d for r in repos for d in (r.get("iac_declarations") or [])]
    clouds = {d["cloud"] for d in all_decls}
    assert clouds == {"aws", "azure", "gcp"}, f"Missing Terraform clouds: {clouds}"

    finding_prefixes = {
        str(f.get("rule_id") or "").split("-", 1)[0]
        for f in (scan_result.get("findings") or [])
    }
    expected_prefixes = {f"CICD{i}" for i in range(1, 8)}
    assert expected_prefixes.issubset(finding_prefixes), (
        f"Expected CICD1-CICD7, got {sorted(finding_prefixes)}"
    )

    summary = build_scenario_posture_summary()
    if db_dir is None:
        with tempfile.TemporaryDirectory(prefix="aispm_e2e_") as tmp:
            store = AIRegistryStore(db_path=Path(tmp) / "ai_registry.sqlite3")
            records = store.reconcile_posture(summary, extra_declarations=all_decls)
    else:
        db_dir.mkdir(parents=True, exist_ok=True)
        store = AIRegistryStore(db_path=db_dir / "ai_registry.sqlite3")
        records = store.reconcile_posture(summary, extra_declarations=all_decls)

    by_id = {r.workload_id: r for r in records}
    for declared_wid in (
        "bedrock-agent-support",
        "sm-ep-reranker",
        "az-gpt4o-foundry",
        "gcp-vertex-rag-ep",
    ):
        rec = by_id[declared_wid]
        assert rec.governance_state == "PROPOSED_APPROVED", f"{declared_wid} not PROPOSED_APPROVED: {rec}"
        assert rec.iac_matched is True, f"{declared_wid} iac_matched=False"
        assert any(ev.startswith("iac:") for ev in rec.registry_evidence), (
            f"{declared_wid} missing iac: evidence: {rec.registry_evidence}"
        )

    for shadow_wid in ("shadow-bedrock-rogue", "shadow-vertex-rogue"):
        rec = by_id[shadow_wid]
        assert rec.governance_state == "UNREGISTERED_IN_GRACE", f"{shadow_wid} not in grace: {rec}"
        assert rec.iac_matched is False
        assert rec.registry_evidence == []

    return {
        "scan_result": scan_result,
        "declarations": all_decls,
        "records": [r.model_dump() for r in records],
    }


def main() -> int:
    try:
        out = run_scenarios()
    except Exception as exc:
        print(f"[FAIL] E2E scenario lab failed: {exc}", file=sys.stderr)
        return 1

    scan = out["scan_result"]
    summary = scan["summary"]
    decls = out["declarations"]
    records = out["records"]

    print("=== SCM + CI/CD + Terraform IaC E2E Scenario Lab ===")
    print(f"Status          : {scan['status']}")
    print(f"Repositories    : {summary['repositories']} (AI repos: {summary['ai_repositories']})")
    print(f"Pipelines       : {summary['pipelines']}")
    print(f"IaC Declarations: {len(decls)} across clouds={sorted({d['cloud'] for d in decls})}")
    print(f"Findings by Rule: {json.dumps(summary['findings_by_rule'], sort_keys=True)}")
    print("Registry Reconciliation:")
    for rec in records:
        print(
            f"  - {rec['workload_id']}: state={rec['governance_state']} "
            f"iac_matched={rec['iac_matched']} evidence={rec['registry_evidence']}"
        )
    print("Zero-leak check : PASSED (0 tokens, 0 literal secrets, 0 raw script bodies)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
