"""End-to-end integration tests for SCM coverage, MCP manifests, compute IaC promotion, and posture drift."""

from __future__ import annotations

import copy
import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
import httpx
import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
CONNECTOR_DIR = ROOT_DIR / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

import main as connector_main  # noqa: E402
from collectors.code_cicd import (  # noqa: E402
    filter_code_and_cicd,
    scan_code_and_cicd,
    slim_code_cicd_posture,
)
from collectors.scm.github import fetch_github_org  # noqa: E402
from collectors.scm.gitlab import fetch_gitlab_group  # noqa: E402
from config import SCMConfig  # noqa: E402
from models import DiscoveredWorkload, IdentityVerification, PostureSummary  # noqa: E402
from normalizer import CommonAssetRecord, normalize_posture  # noqa: E402
from registry_store import AIRegistryStore  # noqa: E402


def _make_identity() -> IdentityVerification:
    return IdentityVerification(
        authenticated=True,
        tenant_id="tenant-test",
        client_id="client-test",
        principal_object_id="principal-obj-test",
        subscription_id="sub-test",
        roles=["Reader"],
        is_least_privilege=True,
        auth_source="test",
    )


def _make_summary(workloads: list[DiscoveredWorkload], *, scanned_at: str = "2026-12-19T06:00:00+00:00") -> PostureSummary:
    return PostureSummary(
        scanned_at=scanned_at,
        subscription_id="sub-test",
        tenant_id="tenant-test",
        resource_group="rg-ai",
        location="eastus2",
        org_risk_score=0,
        org_risk_level="SAFE",
        shadow_ai_count=0,
        shadow_count=0,
        native_count=0,
        stealth_shadow_count=0,
        agent_count=sum(1 for w in workloads if w.is_agent),
        multi_agent_count=0,
        safe_count=len(workloads),
        risky_count=0,
        total_tokens_24h=0,
        external_egress_bytes_24h=0,
        identity=_make_identity(),
        clouds_scanned=["azure", "aws", "gcp"],
        total_workloads=len(workloads),
        workloads=workloads,
    )


def _make_aws_lambda(name: str, *, subnet_ids: list[str] | None = None) -> DiscoveredWorkload:
    return DiscoveredWorkload(
        id=f"aws-lambda-{name}",
        name=name,
        resource_id=f"arn:aws:lambda:us-east-1:111122223333:function:{name}",
        resource_type="AWS::Lambda::Function",
        location="us-east-1",
        cloud="aws",
        service_kind="lambda:function",
        workload_kind="SINGLE_AGENT",
        is_agent=True,
        discovery_sources=["aws_lambda"],
        models=["anthropic.claude-3-5-sonnet"],
        raw_evidence={
            "account_id": "111122223333",
            "aws_resource": {
                "account_id": "111122223333",
                "subnet_ids": subnet_ids if subnet_ids is not None else [],
            },
        },
    )


def _make_azure_openai(
    name: str,
    *,
    local_auth_enabled: bool,
    public_network_access: str,
    rai_policies: list[str],
    resource_type: str = "Microsoft.CognitiveServices/accounts",
) -> DiscoveredWorkload:
    return DiscoveredWorkload(
        id=f"aoai-{name}",
        name=name,
        resource_id=f"/subscriptions/sub-test/resourceGroups/rg-ai/providers/{resource_type}/{name}",
        resource_type=resource_type,
        location="eastus2",
        cloud="azure",
        service_kind="OpenAI",
        workload_kind="NATIVE_MODEL_SERVICE",
        is_agent=False,
        local_auth_enabled=local_auth_enabled,
        discovery_sources=["arm_discovery"],
        models=["gpt-4o"],
        raw_evidence={
            "arm_account": {
                "name": name,
                "disable_local_auth": not local_auth_enabled,
                "public_network_access": public_network_access,
                "rai_policies": rai_policies,
            }
        },
    )


def test_ten_non_ai_lambdas_plus_one_ai_lambda_and_type_safe_no_cross_match(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tf_blocks = [
        f'''
resource "aws_lambda_function" "svc_{i}" {{
  function_name = "billing-helper-{i}"
  runtime       = "python3.12"
}}
'''
        for i in range(10)
    ]
    tf_blocks.append(
        '''
resource "aws_lambda_function" "ai_router" {
  function_name = "rag-router-ai"
  runtime       = "python3.12"
  vpc_config {
    subnet_ids = ["subnet-private-1"]
  }
}
'''
    )
    # Unrelated S3 bucket sharing the exact same name as an Azure OpenAI workload.
    tf_blocks.append(
        '''
resource "azurerm_cognitive_account" "aoai_same_name" {
  name                          = "shared-name-svc"
  kind                          = "OpenAI"
  public_network_access_enabled = false
}
resource "aws_s3_bucket" "collision" {
  bucket = "shared-name-svc"
}
'''
    )

    def fake_github(org: str, token: str, *, max_repos: int = 200) -> dict[str, Any]:
        return {
            "org": org,
            "errors": [],
            "notes": [],
            "repos": [
                {
                    "full_name": f"{org}/platform-infra",
                    "url": f"https://github.com/{org}/platform-infra",
                    "default_branch": "main",
                    "commit_sha": "sha111",
                    "files": [{"path": "infra/main.tf", "text": "\n".join(tf_blocks)}],
                }
            ],
        }

    cfg = SCMConfig(github_orgs=("acme",), github_token="ghp_test_token")
    scan_res = scan_code_and_cicd(cfg, fetchers={"github": fake_github})

    assert scan_res["status"] == "scanned"
    repo_rec = scan_res["repositories"][0]
    # Generic Lambdas MUST NOT enter iac_declarations or inflate summary["iac_declarations"].
    assert len(repo_rec["compute_iac_declarations"]) == 11
    ai_only_names = [d["name"] for d in repo_rec["iac_declarations"]]
    assert ai_only_names == ["shared-name-svc"]
    assert scan_res["summary"]["iac_declarations"] == 1

    # Live cloud contains 1 known-AI Lambda (weakened: no subnets) and 1 Azure OpenAI account.
    ai_lambda = _make_aws_lambda("rag-router-ai", subnet_ids=[])
    azure_aoai = _make_azure_openai(
        "shared-name-svc",
        local_auth_enabled=True,
        public_network_access="Enabled",
        rai_policies=[],
    )
    # Also test a different resource type sharing name with a compute declaration.
    summary = _make_summary([ai_lambda, azure_aoai])

    reg_store = AIRegistryStore(tmp_path / "registry.sqlite3")
    monkeypatch.setattr(connector_main, "_registry_store", reg_store)
    monkeypatch.setattr(connector_main, "_live_posture", summary)
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    monkeypatch.setattr(connector_main, "_code_cicd_cache", copy.deepcopy(scan_res))
    monkeypatch.setattr(connector_main, "_code_cicd_cache_loaded", True)
    monkeypatch.setattr(
        connector_main,
        "_is_code_cicd_cache_stale",
        lambda _cached: False,
    )
    monkeypatch.setenv("CONNECTOR_GITHUB_ORGS", "acme")
    scan_res["config_fingerprint"] = connector_main.config_fingerprint(
        SCMConfig.from_env(allow_insecure_local_for_tests=False)
    )
    monkeypatch.setattr(connector_main, "_code_cicd_cache", copy.deepcopy(scan_res))

    with TestClient(connector_main.app) as client:
        resp = client.get("/api/cicd-posture")
        assert resp.status_code == 200
        body = resp.json()

    decls = body["repositories"][0]["iac_declarations"]
    by_name_type = {(d.get("name"), d.get("canonical_resource_type")): d for d in decls}

    # Only the 1 AI-matched Lambda is promoted alongside the 1 AI-only cognitive account.
    assert len(decls) == 2
    assert ("rag-router-ai", "AWS::Lambda::Function") in by_name_type
    assert all(not (d.get("name") or "").startswith("billing-helper-") for d in decls)

    promoted_lambda = by_name_type[("rag-router-ai", "AWS::Lambda::Function")]
    assert promoted_lambda["compute_backed_ai"] is True
    assert promoted_lambda["registry_match"]["matched"] is True
    assert promoted_lambda["registry_match"]["workload_name"] == "rag-router-ai"
    assert promoted_lambda["registry_match"]["has_iac_drift"] is True
    assert any(item["control"] == "network_isolated" for item in promoted_lambda["registry_match"]["iac_drift"])

    aoai_decl = by_name_type[("shared-name-svc", "Microsoft.CognitiveServices/accounts")]
    assert aoai_decl["registry_match"]["matched"] is True
    assert aoai_decl["registry_match"]["has_iac_drift"] is True
    assert any(
        item["control"] == "public_network_access_disabled"
        for item in aoai_decl["registry_match"]["iac_drift"]
    )

    assert body["summary"]["iac_declarations"] == 2
    assert body["summary"]["iac_drift_count"] == 2

    # Ensure raw cache was NOT mutated with promoted compute declarations.
    assert len(connector_main._code_cicd_cache["repositories"][0]["iac_declarations"]) == 1

    # Verify type-safe no-cross-match: an S3/Lambda declaration sharing the same name as Azure OpenAI never matches it.
    collision_payload = copy.deepcopy(scan_res)
    collision_payload["repositories"][0]["iac_declarations"] = [
        {
            "cloud": "aws",
            "canonical_resource_type": "AWS::Bedrock::Agent",
            "name": "shared-name-svc",
            "resolved": True,
            "file_path": "infra/other.tf",
            "repo_url": "https://github.com/acme/platform-infra",
            "commit_sha": "sha111",
        }
    ]
    collision_payload["repositories"][0]["compute_iac_declarations"] = []
    annotated_collision = connector_main._annotate_cicd_posture_registry_matches(collision_payload)
    assert annotated_collision["repositories"][0]["iac_declarations"][0]["registry_match"]["matched"] is False
    assert annotated_collision["repositories"][0]["iac_declarations"][0]["registry_match"]["has_iac_drift"] is False


def test_drift_persistence_migration_normalizer_and_compliant_negative(tmp_path: Path) -> None:
    # Build a legacy SQLite ai_registry DB without iac_drift_json to verify non-breaking migration.
    db_path = tmp_path / "legacy_registry.sqlite3"
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE ai_registry (
                workload_id TEXT PRIMARY KEY,
                asset_id TEXT NOT NULL,
                name TEXT NOT NULL,
                workload_kind TEXT NOT NULL,
                is_agent INTEGER NOT NULL,
                iac_matched INTEGER NOT NULL,
                iac_source TEXT NOT NULL,
                validation_status TEXT NOT NULL,
                triage_action TEXT NOT NULL,
                owner TEXT,
                team TEXT,
                first_seen_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                sla_hours INTEGER NOT NULL,
                retired_with_active_traffic INTEGER NOT NULL DEFAULT 0,
                notes TEXT NOT NULL DEFAULT '',
                actor TEXT NOT NULL DEFAULT 'system'
            )
            """
        )
        conn.commit()

    store = AIRegistryStore(db_path)
    now = datetime(2026, 12, 19, 7, 0, 0, tzinfo=timezone.utc)

    drifted_wl = _make_azure_openai(
        "aoai-drifted",
        local_auth_enabled=True,
        public_network_access="Enabled",
        rai_policies=[],
    )
    clean_wl = _make_azure_openai(
        "aoai-clean",
        local_auth_enabled=False,
        public_network_access="Disabled",
        rai_policies=["default-rai"],
    )
    summary = _make_summary([drifted_wl, clean_wl])

    extra_decls = [
        {
            "cloud": "azure",
            "canonical_resource_type": "Microsoft.CognitiveServices/accounts",
            "name": "aoai-drifted",
            "resolved": True,
            "file_path": "infra/main.tf",
            "line": 12,
            "repo_url": "https://github.com/acme/ai-infra",
            "commit_sha": "deadbeef",
            "security_posture": {
                "local_auth_disabled": True,
                "public_network_access_disabled": True,
                "guardrail_attached": True,
            },
        },
        {
            "cloud": "azure",
            "canonical_resource_type": "Microsoft.CognitiveServices/accounts",
            "name": "aoai-clean",
            "resolved": True,
            "file_path": "infra/main.tf",
            "line": 30,
            "repo_url": "https://github.com/acme/ai-infra",
            "commit_sha": "deadbeef",
            "security_posture": {
                "local_auth_disabled": True,
                "public_network_access_disabled": True,
            },
        },
    ]

    records = store.reconcile_posture(summary, reference_now=now, extra_declarations=extra_decls)
    by_name = {r.name: r for r in records}

    drifted_rec = by_name["aoai-drifted"]
    assert drifted_rec.iac_matched is True
    assert drifted_rec.has_iac_drift is True
    drifted_controls = {d["control"] for d in drifted_rec.iac_drift}
    assert drifted_controls == {"local_auth_disabled", "public_network_access_disabled", "guardrail_attached"}

    clean_rec = by_name["aoai-clean"]
    assert clean_rec.iac_matched is True
    assert clean_rec.has_iac_drift is False
    assert clean_rec.iac_drift == []

    # Re-open store and reconcile without extra_declarations -> stored drift must persist.
    reopened = AIRegistryStore(db_path)
    persisted = reopened.get_record(drifted_wl.id, reference_now=now)
    assert persisted is not None
    assert persisted.iac_matched is True
    assert persisted.has_iac_drift is True
    assert {d["control"] for d in persisted.iac_drift} == drifted_controls

    reconciled_again = reopened.reconcile_posture(summary, reference_now=now)
    assert next(r for r in reconciled_again if r.name == "aoai-drifted").has_iac_drift is True

    # Normalizer maps RegistryRecord drift into CommonAssetRecord.iac_source and change_event.
    assets = normalize_posture(summary, registry_records=records)
    assets_by_name = {a.name: a for a in assets}

    drifted_asset = assets_by_name["aoai-drifted"]
    assert drifted_asset.iac_source.has_security_drift is True
    assert {d["control"] for d in drifted_asset.iac_source.security_drift} == drifted_controls
    assert drifted_asset.change_event.has_drift is True
    iac_events = [e for e in drifted_asset.change_event.events if e.get("drift_type") == "IAC_SECURITY_DRIFT"]
    assert len(iac_events) == 1

    clean_asset = assets_by_name["aoai-clean"]
    assert clean_asset.iac_source.has_security_drift is False
    assert clean_asset.iac_source.security_drift == []
    assert clean_asset.change_event.has_drift is False

    # Schema file remains in exact lockstep with model_json_schema().
    schema_on_disk = json.loads((ROOT_DIR / "schemas" / "common_asset_record.schema.json").read_text(encoding="utf-8"))
    assert schema_on_disk == CommonAssetRecord.model_json_schema()


def test_mcp_manifests_bitbucket_tfvars_and_scm_fetchers_end_to_end() -> None:
    secret_val = "sk-live-super-secret-value-987654"

    def fake_github_mcp_and_tfvars(org: str, token: str, *, max_repos: int = 200) -> dict[str, Any]:
        return {
            "org": org,
            "errors": [],
            "notes": [],
            "repos": [
                {
                    "full_name": f"{org}/mcp-only-repo",
                    "url": f"https://github.com/{org}/mcp-only-repo",
                    "default_branch": "main",
                    "commit_sha": "mcp123",
                    "files": [
                        {
                            "path": ".mcp.json",
                            "text": json.dumps(
                                {
                                    "mcpServers": {
                                        "docs-search": {
                                            "url": f"https://mcp.internal.example/sse?token={secret_val}",
                                            "headers": {"Authorization": f"Bearer {secret_val}"},
                                            "env": {"API_KEY": secret_val},
                                        }
                                    }
                                }
                            ),
                        }
                    ],
                },
                {
                    "full_name": f"{org}/tfvars-infra",
                    "url": f"https://github.com/{org}/tfvars-infra",
                    "default_branch": "main",
                    "commit_sha": "tfv123",
                    "files": [
                        {
                            "path": "infra/main.tf",
                            "text": '''
variable "env" {
  type = string
}
resource "azurerm_cognitive_account" "aoai" {
  name = "aispm-${var.env}-aoai"
  kind = "OpenAI"
}
''',
                        },
                        {
                            "path": "infra/prod.tfvars",
                            "text": f'env = "prod"\napi_token = "{secret_val}"\n',
                        },
                    ],
                },
            ],
        }

    def fake_bitbucket(workspace: str, token: str, **_kwargs: Any) -> dict[str, Any]:
        return {
            "org": workspace,
            "errors": [],
            "notes": [],
            "repos": [
                {
                    "full_name": f"{workspace}/bb-agent",
                    "url": f"https://bitbucket.org/{workspace}/bb-agent",
                    "default_branch": "main",
                    "commit_sha": "bb123",
                    "files": [
                        {
                            "path": "bitbucket-pipelines.yml",
                            "text": f'''
pipelines:
  default:
    - step:
        name: Deploy AI Agent
        oidc: true
        script:
          - pip install openai
          - export OPENAI_API_KEY="{secret_val}"
          - export GOOGLE_APPLICATION_CREDENTIALS=/tmp/wif-cred.json
''',
                        }
                    ],
                }
            ],
        }

    cfg = SCMConfig(
        github_orgs=("acme",),
        github_token="ghp_test",
        bitbucket_workspaces=("acme-ws",),
        bitbucket_token="bb_test",
    )
    res = scan_code_and_cicd(cfg, fetchers={"github": fake_github_mcp_and_tfvars, "bitbucket": fake_bitbucket})

    # Secret must never appear anywhere in the serialized output.
    serialized = json.dumps(res)
    assert secret_val not in serialized

    repos_by_name = {r["full_name"]: r for r in res["repositories"]}
    mcp_repo = repos_by_name["acme/mcp-only-repo"]
    assert len(mcp_repo["mcp_servers"]) == 1
    assert mcp_repo["mcp_servers"][0]["name"] == "docs-search"
    assert mcp_repo["mcp_servers"][0]["target_host"] == "mcp.internal.example"
    assert mcp_repo["mcp_servers"][0]["has_env_bindings"] is True
    assert res["summary"]["mcp_servers"] == 1
    # Repo with only MCP servers counts as an AI repository.
    assert res["summary"]["ai_repositories"] == 3

    # Preserved through filter_code_and_cicd and slim_code_cicd_posture.
    filtered = filter_code_and_cicd(res, repo="acme/mcp-only-repo")
    assert filtered["summary"]["mcp_servers"] == 1
    assert len(filtered["repositories"][0]["mcp_servers"]) == 1
    slim = slim_code_cicd_posture(res)
    assert slim["summary"]["mcp_servers"] == 1

    # .tfvars resolved into IaC declaration name.
    tfvars_repo = repos_by_name["acme/tfvars-infra"]
    assert any(d.get("name") == "aispm-prod-aoai" for d in tfvars_repo["iac_declarations"])

    # Bitbucket Pipelines scanned cleanly with OIDC suppressing CICD6.
    bb_repo = repos_by_name["acme-ws/bb-agent"]
    assert bb_repo["pipelines"][0]["provider"] == "bitbucket_pipelines"
    bb_rules = {f["rule_id"].split("-", 1)[0] for f in res["findings"] if f["repo"] == "acme-ws/bb-agent"}
    assert "CICD1" in bb_rules
    assert "CICD2" in bb_rules
    assert "CICD6" not in bb_rules


def test_github_user_fallback_and_gitlab_local_include_integration() -> None:
    import base64
    from urllib.parse import unquote

    # 1) GitHub /orgs/ 404 falls back to /users/{handle}/repos.
    mcp_text = json.dumps({"mcpServers": {"local-tool": {"command": "npx"}}})
    mcp_b64 = base64.b64encode(mcp_text.encode("utf-8")).decode("ascii")

    def gh_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/orgs/alice-dev/repos":
            return httpx.Response(404, json={"message": "Not Found"})
        if path == "/users/alice-dev/repos":
            return httpx.Response(
                200,
                json=[
                    {
                        "full_name": "alice-dev/agent",
                        "html_url": "https://github.com/alice-dev/agent",
                        "default_branch": "main",
                        "archived": False,
                    }
                ],
            )
        if path == "/repos/alice-dev/agent/commits/main":
            return httpx.Response(200, json={"sha": "abc123"})
        if path == "/repos/alice-dev/agent/git/trees/abc123":
            return httpx.Response(200, json={"tree": [{"type": "blob", "path": ".mcp.json", "size": len(mcp_text)}]})
        if path == "/repos/alice-dev/agent/contents/.mcp.json":
            return httpx.Response(200, json={"encoding": "base64", "content": mcp_b64})
        if path == "/repos/alice-dev/agent/actions/secrets":
            return httpx.Response(403, json={"message": "Forbidden"})
        return httpx.Response(404, json={"message": "Not Found"})

    with httpx.Client(transport=httpx.MockTransport(gh_handler)) as gh_client:
        gh_res = fetch_github_org("alice-dev", "ghp_tok", max_repos=5, client=gh_client)
    assert gh_res["errors"] == []
    assert len(gh_res["repos"]) == 1
    assert gh_res["repos"][0]["full_name"] == "alice-dev/agent"
    assert any(f["path"] == ".mcp.json" for f in gh_res["repos"][0]["files"])

    # 2) GitLab local include follows .gitlab/ci/ai.yml and scans it via scan_code_and_cicd.
    blobs = {
        ".gitlab-ci.yml": "include:\n  - local: .gitlab/ci/ai.yml\n",
        ".gitlab/ci/ai.yml": "ai_job:\n  script:\n    - pip install anthropic\n",
    }

    def gl_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/v4/groups/ml-team/projects":
            return httpx.Response(
                200,
                json=[
                    {
                        "id": 7,
                        "path_with_namespace": "ml-team/pipeline",
                        "web_url": "https://gitlab.example/ml-team/pipeline",
                        "default_branch": "main",
                        "archived": False,
                    }
                ],
            )
        if path == "/api/v4/projects/7/repository/branches/main":
            return httpx.Response(200, json={"commit": {"id": "glsha"}})
        if path == "/api/v4/projects/7/repository/tree":
            return httpx.Response(200, json=[{"type": "blob", "path": p} for p in blobs])
        if path.startswith("/api/v4/projects/7/repository/files/") and path.endswith("/raw"):
            encoded = path[len("/api/v4/projects/7/repository/files/") : -len("/raw")]
            decoded = unquote(encoded)
            if decoded in blobs:
                return httpx.Response(200, text=blobs[decoded])
        return httpx.Response(404, json={"message": "Not Found"})

    with httpx.Client(transport=httpx.MockTransport(gl_handler)) as gl_client:
        gl_fetch = fetch_gitlab_group(
            "ml-team",
            "glpat_tok",
            base_url="https://gitlab.example",
            max_repos=5,
            client=gl_client,
        )
    assert gl_fetch["errors"] == []
    fetched_paths = {f["path"] for f in gl_fetch["repos"][0]["files"]}
    assert ".gitlab-ci.yml" in fetched_paths
    assert ".gitlab/ci/ai.yml" in fetched_paths

    cfg = SCMConfig(gitlab_groups=("ml-team",), gitlab_token="glpat_tok", gitlab_base_url="https://gitlab.example")
    scan_res = scan_code_and_cicd(cfg, fetchers={"gitlab": lambda *_a, **_k: gl_fetch})
    assert any(
        f["rule_id"].startswith("CICD1") and f["path"] == ".gitlab/ci/ai.yml"
        for f in scan_res["findings"]
    )


def test_k8s_manifest_matches_cloud_hosted_k8s_workload_and_keeps_non_k8s_isolated(tmp_path: Path) -> None:
    k8s_yaml = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: vllm-srv
spec:
  template:
    spec:
      containers:
        - name: vllm
          image: vllm/vllm-openai:latest
          resources:
            limits:
              nvidia.com/gpu: "1"
---
apiVersion: serving.kserve.io/v1beta1
kind: InferenceService
metadata:
  name: kserve-reranker
spec:
  predictor:
    model:
      modelFormat:
        name: pytorch
"""

    def fake_github(org: str, token: str, *, max_repos: int = 200) -> dict[str, Any]:
        return {
            "org": org,
            "errors": [],
            "notes": [],
            "repos": [
                {
                    "full_name": f"{org}/k8s-ai",
                    "url": f"https://github.com/{org}/k8s-ai",
                    "default_branch": "main",
                    "commit_sha": "k8ssha",
                    "files": [{"path": "k8s/vllm.yaml", "text": k8s_yaml}],
                },
                {
                    "full_name": f"{org}/aws-only",
                    "url": f"https://github.com/{org}/aws-only",
                    "default_branch": "main",
                    "commit_sha": "awssha",
                    "files": [
                        {
                            "path": "infra/main.tf",
                            "text": (
                                'resource "aws_bedrockagent_agent" "cross_cloud" {\n'
                                '  agent_name = "shared-agent"\n'
                                '}\n'
                            ),
                        }
                    ],
                },
            ],
        }

    cfg = SCMConfig(github_orgs=("acme",), github_token="ghp_test")
    scan_res = scan_code_and_cicd(cfg, fetchers={"github": fake_github})
    extra_decls = [
        decl
        for repo in scan_res["repositories"]
        for decl in (repo.get("iac_declarations") or [])
    ]

    eks_vllm = DiscoveredWorkload(
        id="wl-vllm-srv",
        name="vllm-srv",
        resource_id="k8s://prod/default/deployment/vllm-srv",
        resource_type="apps/v1/Deployment",
        location="us-east-1",
        cloud="aws",
        service_kind="eks:deployment",
        workload_kind="SINGLE_AGENT",
        is_agent=False,
        discovery_sources=["eks_k8s"],
        models=["vllm"],
    )
    gke_kserve = DiscoveredWorkload(
        id="wl-kserve-reranker",
        name="kserve-reranker",
        resource_id="k8s://gcp-prod/ml/inferenceservice/kserve-reranker",
        resource_type="serving.kserve.io/v1beta1/InferenceService",
        location="us-central1",
        cloud="gcp",
        service_kind="gke:inferenceservice",
        workload_kind="SINGLE_AGENT",
        is_agent=False,
        discovery_sources=["gke_k8s"],
        models=["reranker"],
    )
    azure_same_name = _make_azure_openai(
        "shared-agent",
        local_auth_enabled=False,
        public_network_access="Disabled",
        rai_policies=["default"],
    )
    # Non-K8s workload with the same name as the K8s Deployment must NOT match the K8s manifest.
    azure_vllm_collision = _make_azure_openai(
        "vllm-srv",
        local_auth_enabled=False,
        public_network_access="Disabled",
        rai_policies=["default"],
    )

    store = AIRegistryStore(tmp_path / "k8s_registry.sqlite3")
    now = datetime(2026, 12, 19, 7, 30, 0, tzinfo=timezone.utc)
    records = store.reconcile_posture(
        _make_summary([eks_vllm, gke_kserve, azure_same_name, azure_vllm_collision]),
        reference_now=now,
        extra_declarations=extra_decls,
    )
    by_id = {r.workload_id: r for r in records}

    assert by_id["wl-vllm-srv"].iac_matched is True
    assert "k8s/vllm.yaml" in by_id["wl-vllm-srv"].iac_source
    assert by_id["wl-kserve-reranker"].iac_matched is True
    assert "k8s/vllm.yaml" in by_id["wl-kserve-reranker"].iac_source
    # Non-K8s cross-cloud and non-K8s name collisions must remain unmatched.
    assert by_id[azure_same_name.id].iac_matched is False
    assert by_id[azure_vllm_collision.id].iac_matched is False


def test_partial_scan_resilience_and_code_cicd_stamp_invalidation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Partial scan with 1 healthy repo + 1 failed repo still extracts healthy repo IaC & detects drift.
    partial_payload = {
        "status": "partial",
        "scanned_at": "2026-12-19T08:00:00+00:00",
        "config_fingerprint": "fp-1",
        "errors": ["repo acme/broken failed: 502"],
        "repositories": [
            {
                "full_name": "acme/healthy-ai",
                "url": "https://github.com/acme/healthy-ai",
                "default_branch": "main",
                "iac_declarations": [
                    {
                        "cloud": "azure",
                        "canonical_resource_type": "microsoft.cognitiveservices/accounts",
                        "name": "aoai-partial-ok",
                        "resolved": True,
                        "name_pattern": "^aoai-partial-ok$",
                        "repo_url": "https://github.com/acme/healthy-ai",
                        "commit_sha": "healthysha",
                        "file_path": "infra/main.tf",
                        "source": "infra/main.tf",
                        "security_posture": {"local_auth_disabled": True},
                    }
                ],
                "compute_iac_declarations": [],
                "mcp_servers": [],
            },
            {
                "full_name": "acme/broken",
                "error": "timeout",
            },
        ],
    }

    extracted = connector_main._extract_code_cicd_iac_declarations(partial_payload)
    assert extracted is not None
    assert len(extracted) == 1
    assert extracted[0]["name"] == "aoai-partial-ok"

    for bad_status in ("", "not_configured", "error", "demo"):
        assert connector_main._extract_code_cicd_iac_declarations({"status": bad_status, "repositories": []}) is None
    assert connector_main._extract_code_cicd_iac_declarations({"status": "partial", "repositories": []}) is None
    assert connector_main._extract_code_cicd_iac_declarations(None) is None

    # Reconcile using partial scan's declarations -> drift detected.
    wl = _make_azure_openai(
        "aoai-partial-ok",
        local_auth_enabled=True,
        public_network_access="Disabled",
        rai_policies=["default"],
    )
    store = AIRegistryStore(tmp_path / "partial_registry.sqlite3")
    records = store.reconcile_posture(
        _make_summary([wl]),
        reference_now=datetime(2026, 12, 19, 8, 5, 0, tzinfo=timezone.utc),
        extra_declarations=extracted,
    )
    assert records[0].iac_matched is True
    assert records[0].has_iac_drift is True
    assert any(d["control"] == "local_auth_disabled" for d in records[0].iac_drift)

    # Stamp invalidates when compute_iac_declarations or mcp_servers counts change.
    cache_state: dict[str, Any] = copy.deepcopy(partial_payload)
    monkeypatch.setattr(connector_main, "_get_cached_code_cicd_unlocked", lambda: cache_state)
    stamp_base = connector_main._get_cached_code_cicd_stamp()
    assert stamp_base == ("partial", "2026-12-19T08:00:00+00:00", "fp-1", 1, 0, 0)

    cache_state["repositories"][0]["compute_iac_declarations"] = [
        {"cloud": "aws", "resource_type": "aws::lambda::function", "name": "fn-1"}
    ]
    stamp_compute = connector_main._get_cached_code_cicd_stamp()
    assert stamp_compute == ("partial", "2026-12-19T08:00:00+00:00", "fp-1", 1, 1, 0)
    assert stamp_compute != stamp_base

    cache_state["repositories"][0]["mcp_servers"] = [{"name": "github-mcp"}]
    stamp_mcp = connector_main._get_cached_code_cicd_stamp()
    assert stamp_mcp == ("partial", "2026-12-19T08:00:00+00:00", "fp-1", 1, 1, 1)
    assert stamp_mcp != stamp_compute


def test_child_module_boolean_posture_override_propagates_to_drift(tmp_path: Path) -> None:
    root_tf = """
module "aoai" {
  source             = "./modules/openai"
  account_name       = "aoai-mod-prod"
  local_auth_enabled = false
}
"""
    child_tf = """
variable "account_name" { type = string }
variable "local_auth_enabled" { type = bool }

resource "azurerm_cognitive_account" "this" {
  name                = var.account_name
  kind                = "OpenAI"
  local_auth_enabled  = var.local_auth_enabled
}
"""

    def fake_github(org: str, token: str, *, max_repos: int = 200) -> dict[str, Any]:
        return {
            "org": org,
            "errors": [],
            "notes": [],
            "repos": [
                {
                    "full_name": f"{org}/tf-modules",
                    "url": f"https://github.com/{org}/tf-modules",
                    "default_branch": "main",
                    "commit_sha": "modsha",
                    "files": [
                        {"path": "infra/main.tf", "text": root_tf},
                        {"path": "infra/modules/openai/main.tf", "text": child_tf},
                    ],
                }
            ],
        }

    scan_res = scan_code_and_cicd(
        SCMConfig(github_orgs=("acme",), github_token="ghp_test"),
        fetchers={"github": fake_github},
    )
    extra_decls = [
        decl
        for repo in scan_res["repositories"]
        for decl in (repo.get("iac_declarations") or [])
    ]
    wl = _make_azure_openai(
        "aoai-mod-prod",
        local_auth_enabled=True,  # drifted vs module override local_auth_enabled = false
        public_network_access="Disabled",
        rai_policies=["default"],
    )
    store = AIRegistryStore(tmp_path / "mod_drift.sqlite3")
    records = store.reconcile_posture(
        _make_summary([wl]),
        reference_now=datetime(2026, 12, 19, 8, 10, 0, tzinfo=timezone.utc),
        extra_declarations=extra_decls,
    )
    rec = records[0]
    assert rec.iac_matched is True
    assert rec.has_iac_drift is True
    assert any(d["control"] == "local_auth_disabled" for d in rec.iac_drift)


def test_k8s_owner_annotation_precedence_and_preservation(tmp_path: Path) -> None:
    k8s_yaml = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: vllm-owned
  annotations:
    owner: ml-ops@company.com
    team: ml-platform
spec:
  template:
    spec:
      containers:
        - name: vllm
          image: vllm/vllm-openai:latest
          resources:
            limits:
              nvidia.com/gpu: "1"
"""
    k8s_yaml_no_owner = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: vllm-owned
spec:
  template:
    spec:
      containers:
        - name: vllm
          image: vllm/vllm-openai:latest
          resources:
            limits:
              nvidia.com/gpu: "1"
"""
    k8s_yaml_updated_owner = k8s_yaml.replace("ml-ops@company.com", "inference-oncall@company.com")

    def _scan_with_yaml(text: str) -> list[dict[str, Any]]:
        def fake_github(org: str, token: str, *, max_repos: int = 200) -> dict[str, Any]:
            return {
                "org": org,
                "errors": [],
                "notes": [],
                "repos": [
                    {
                        "full_name": f"{org}/k8s-owned",
                        "url": f"https://github.com/{org}/k8s-owned",
                        "default_branch": "main",
                        "commit_sha": "k8sown",
                        "files": [{"path": "k8s/vllm.yaml", "text": text}],
                    }
                ],
            }

        res = scan_code_and_cicd(
            SCMConfig(github_orgs=("acme",), github_token="ghp_test"),
            fetchers={"github": fake_github},
        )
        return [d for r in res["repositories"] for d in (r.get("iac_declarations") or [])]

    def _make_eks(tags: dict[str, str] | None = None) -> DiscoveredWorkload:
        return DiscoveredWorkload(
            id="wl-vllm-owned",
            name="vllm-owned",
            resource_id="k8s://prod/default/deployment/vllm-owned",
            resource_type="apps/v1/Deployment",
            location="us-east-1",
            cloud="aws",
            service_kind="eks:deployment",
            workload_kind="SINGLE_AGENT",
            is_agent=False,
            discovery_sources=["eks_k8s"],
            models=["vllm"],
            tags=tags or {},
        )

    store = AIRegistryStore(tmp_path / "k8s_owner.sqlite3")
    t0 = datetime(2026, 12, 19, 8, 0, 0, tzinfo=timezone.utc)
    decls_initial = _scan_with_yaml(k8s_yaml)

    # 1. New row adopts IaC owner_hint -> REGISTERED with owner_source == "iac".
    recs = store.reconcile_posture(_make_summary([_make_eks()]), reference_now=t0, extra_declarations=decls_initial)
    assert recs[0].owner == "ml-ops@company.com"
    assert recs[0].team == "ml-platform"
    assert recs[0].owner_source == "iac"
    assert recs[0].iac_matched is True
    assert recs[0].governance_state == "PROPOSED_APPROVED"

    # 2. Omitting extra_declarations preserves stored owner & owner_source == "iac".
    t1 = datetime(2026, 12, 19, 8, 5, 0, tzinfo=timezone.utc)
    recs = store.reconcile_posture(_make_summary([_make_eks()]), reference_now=t1, extra_declarations=None)
    assert recs[0].owner == "ml-ops@company.com"
    assert recs[0].owner_source == "iac"
    assert recs[0].governance_state == "PROPOSED_APPROVED"

    # 3. Updating IaC owner_hint updates stored owner.
    t2 = datetime(2026, 12, 19, 8, 10, 0, tzinfo=timezone.utc)
    recs = store.reconcile_posture(
        _make_summary([_make_eks()]),
        reference_now=t2,
        extra_declarations=_scan_with_yaml(k8s_yaml_updated_owner),
    )
    assert recs[0].owner == "inference-oncall@company.com"
    assert recs[0].owner_source == "iac"

    # 4. Removing IaC owner_hint clears owner to None / "" and restarts grace clock.
    t3 = datetime(2026, 12, 19, 9, 0, 0, tzinfo=timezone.utc)
    recs = store.reconcile_posture(
        _make_summary([_make_eks()]),
        reference_now=t3,
        extra_declarations=_scan_with_yaml(k8s_yaml_no_owner),
    )
    assert recs[0].owner is None
    assert recs[0].owner_source == ""
    assert recs[0].grace_started_at == t3.isoformat()
    assert recs[0].governance_state == "PROPOSED_APPROVED"

    # 5. Precedence: tag > iac, registry > tag, triage > registry.
    t4 = datetime(2026, 12, 19, 9, 5, 0, tzinfo=timezone.utc)
    recs = store.reconcile_posture(
        _make_summary([_make_eks(tags={"owner": "tag-owner@company.com"})]),
        reference_now=t4,
        extra_declarations=decls_initial,
    )
    assert recs[0].owner == "tag-owner@company.com"
    assert recs[0].owner_source == "tag"

    asset_id = recs[0].asset_id
    t5 = datetime(2026, 12, 19, 9, 10, 0, tzinfo=timezone.utc)
    recs = store.reconcile_posture(
        _make_summary([_make_eks(tags={"owner": "tag-owner@company.com"})]),
        reference_now=t5,
        extra_declarations=decls_initial,
        declared_by_asset={asset_id: {"declared_status": "approved", "owner": "reg-owner@company.com", "source": "cmdb"}},
    )
    assert recs[0].owner == "reg-owner@company.com"
    assert recs[0].owner_source == "registry"

    from registry_store import RegistryTriageRequest

    store.apply_triage(
        "wl-vllm-owned",
        RegistryTriageRequest(action="ASSIGN_OWNER", owner="triage-owner@company.com", team="secops"),
        summary=_make_summary([_make_eks(tags={"owner": "tag-owner@company.com"})]),
        reference_now=datetime(2026, 12, 19, 9, 12, 0, tzinfo=timezone.utc),
    )
    t6 = datetime(2026, 12, 19, 9, 15, 0, tzinfo=timezone.utc)
    recs = store.reconcile_posture(
        _make_summary([_make_eks(tags={"owner": "tag-owner@company.com"})]),
        reference_now=t6,
        extra_declarations=decls_initial,
        declared_by_asset={asset_id: {"declared_status": "approved", "owner": "reg-owner@company.com", "source": "cmdb"}},
    )
    assert recs[0].owner == "triage-owner@company.com"
    assert recs[0].owner_source == "triage"


def test_bicep_arm_cloudformation_owner_hints_reconcile(tmp_path: Path) -> None:
    bicep_text = """
resource aoai 'Microsoft.CognitiveServices/accounts@2023-05-01' = {
  name: 'aoai-bicep-owner'
  location: 'eastus2'
  kind: 'OpenAI'
  tags: {
    owner: 'bicep-team@company.com'
    team: 'azure-ai'
  }
}
"""
    arm_text = json.dumps(
        {
            "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
            "resources": [
                {
                    "type": "Microsoft.CognitiveServices/accounts",
                    "name": "aoai-arm-owner",
                    "kind": "OpenAI",
                    "tags": {"owner": "arm-team@company.com", "team": "platform-arm"},
                }
            ],
        }
    )
    cfn_text = """
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  SupportAgent:
    Type: AWS::Bedrock::Agent
    Properties:
      AgentName: cfn-owned-agent
      Tags:
        Owner: cfn-team@company.com
        Team: bedrock-ops
"""

    def fake_github(org: str, token: str, *, max_repos: int = 200) -> dict[str, Any]:
        return {
            "org": org,
            "errors": [],
            "notes": [],
            "repos": [
                {
                    "full_name": f"{org}/multi-iac",
                    "url": f"https://github.com/{org}/multi-iac",
                    "default_branch": "main",
                    "commit_sha": "multisha",
                    "files": [
                        {"path": "bicep/main.bicep", "text": bicep_text},
                        {"path": "arm/template.json", "text": arm_text},
                        {"path": "cloudformation/agent.yaml", "text": cfn_text},
                    ],
                }
            ],
        }

    scan_res = scan_code_and_cicd(
        SCMConfig(github_orgs=("acme",), github_token="ghp_test"),
        fetchers={"github": fake_github},
    )
    extra_decls = [d for r in scan_res["repositories"] for d in (r.get("iac_declarations") or [])]

    w_bicep = _make_azure_openai(
        "aoai-bicep-owner",
        local_auth_enabled=False,
        public_network_access="Disabled",
        rai_policies=["default"],
    )
    w_arm = _make_azure_openai(
        "aoai-arm-owner",
        local_auth_enabled=False,
        public_network_access="Disabled",
        rai_policies=["default"],
    )
    w_cfn = DiscoveredWorkload(
        id="bedrock-cfn-owned-agent",
        name="cfn-owned-agent",
        resource_id="arn:aws:bedrock:us-east-1:111122223333:agent/CFN123",
        resource_type="AWS::Bedrock::Agent",
        location="us-east-1",
        cloud="aws",
        service_kind="bedrock:agent",
        workload_kind="SINGLE_AGENT",
        is_agent=True,
        discovery_sources=["aws_bedrock"],
        models=["anthropic.claude-3-5-sonnet"],
    )

    store = AIRegistryStore(tmp_path / "multi_iac.sqlite3")
    records = store.reconcile_posture(
        _make_summary([w_bicep, w_arm, w_cfn]),
        reference_now=datetime(2026, 12, 19, 8, 20, 0, tzinfo=timezone.utc),
        extra_declarations=extra_decls,
    )
    by_name = {r.name: r for r in records}

    assert by_name["aoai-bicep-owner"].owner == "bicep-team@company.com"
    assert by_name["aoai-bicep-owner"].team == "azure-ai"
    assert by_name["aoai-bicep-owner"].owner_source == "iac"
    assert by_name["aoai-bicep-owner"].governance_state == "PROPOSED_APPROVED"

    assert by_name["aoai-arm-owner"].owner == "arm-team@company.com"
    assert by_name["aoai-arm-owner"].team == "platform-arm"
    assert by_name["aoai-arm-owner"].owner_source == "iac"

    assert by_name["cfn-owned-agent"].owner == "cfn-team@company.com"
    assert by_name["cfn-owned-agent"].team == "bedrock-ops"
    assert by_name["cfn-owned-agent"].owner_source == "iac"


def test_container_app_and_cloud_run_ingress_drift(tmp_path: Path) -> None:
    tf_text = """
resource "azurerm_container_app" "ai_api" {
  name = "ca-ai-gateway"
  template {
    container {
      name  = "api"
      image = "ghcr.io/acme/openai-gateway:1.0"
    }
  }
  ingress {
    external_enabled = false
    target_port      = 8080
  }
}
"""

    def fake_github(org: str, token: str, *, max_repos: int = 200) -> dict[str, Any]:
        return {
            "org": org,
            "errors": [],
            "notes": [],
            "repos": [
                {
                    "full_name": f"{org}/ingress-ai",
                    "url": f"https://github.com/{org}/ingress-ai",
                    "default_branch": "main",
                    "commit_sha": "ingsha",
                    "files": [{"path": "infra/container_app.tf", "text": tf_text}],
                }
            ],
        }

    scan_res = scan_code_and_cicd(
        SCMConfig(github_orgs=("acme",), github_token="ghp_test"),
        fetchers={"github": fake_github},
    )
    extra_decls = [
        d
        for r in scan_res["repositories"]
        for key in ("iac_declarations", "compute_iac_declarations")
        for d in (r.get(key) or [])
    ]

    ca_wl = DiscoveredWorkload(
        id="ca-ai-gateway",
        name="ca-ai-gateway",
        resource_id="/subscriptions/sub-test/resourceGroups/rg-ai/providers/Microsoft.App/containerApps/ca-ai-gateway",
        resource_type="Microsoft.App/containerApps",
        location="eastus2",
        cloud="azure",
        service_kind="ContainerApp",
        workload_kind="SINGLE_AGENT",
        is_agent=True,
        discovery_sources=["arm_compute"],
        models=["gpt-4o"],
        raw_evidence={"arm_compute": {"ingress_external": True}},
    )
    cr_wl = DiscoveredWorkload(
        id="cr-ai-svc",
        name="cr-ai-svc",
        resource_id="projects/p1/locations/us-central1/services/cr-ai-svc",
        resource_type="run.googleapis.com/Service",
        location="us-central1",
        cloud="gcp",
        service_kind="cloud_run",
        workload_kind="SINGLE_AGENT",
        is_agent=True,
        discovery_sources=["gcp_cai"],
        models=["gemini-1.5-pro"],
        raw_evidence={"gcp_resource": {"ingress": "INGRESS_TRAFFIC_ALL"}},
    )
    cr_decl = {
        "cloud": "gcp",
        "canonical_resource_type": "run.googleapis.com/service",
        "name": "cr-ai-svc",
        "resolved": True,
        "name_pattern": "^cr-ai-svc$",
        "repo_url": "https://github.com/acme/ingress-ai",
        "commit_sha": "ingsha",
        "file_path": "infra/cloudrun.tf",
        "source": "infra/cloudrun.tf",
        "security_posture": {"public_network_access_disabled": True},
    }

    store = AIRegistryStore(tmp_path / "ingress_drift.sqlite3")
    records = store.reconcile_posture(
        _make_summary([ca_wl, cr_wl]),
        reference_now=datetime(2026, 12, 19, 8, 25, 0, tzinfo=timezone.utc),
        extra_declarations=[*extra_decls, cr_decl],
    )
    by_id = {r.workload_id: r for r in records}

    assert by_id["ca-ai-gateway"].iac_matched is True
    assert by_id["ca-ai-gateway"].has_iac_drift is True
    assert any(d["control"] == "public_network_access_disabled" for d in by_id["ca-ai-gateway"].iac_drift)

    assert by_id["cr-ai-svc"].iac_matched is True
    assert by_id["cr-ai-svc"].has_iac_drift is True
    assert any(d["control"] == "public_network_access_disabled" for d in by_id["cr-ai-svc"].iac_drift)


def test_api_registry_iac_summary_and_passport_drift_exports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from normalizer import build_passports
    from passport_export import passport_to_html, passport_to_markdown

    wl = _make_azure_openai(
        "aoai-export-drift",
        local_auth_enabled=True,
        public_network_access="Disabled",
        rai_policies=["default"],
    )
    summary = _make_summary([wl])
    store = AIRegistryStore(tmp_path / "export_registry.sqlite3")
    records = store.reconcile_posture(
        summary,
        reference_now=datetime(2026, 12, 19, 8, 30, 0, tzinfo=timezone.utc),
        extra_declarations=[
            {
                "cloud": "azure",
                "canonical_resource_type": "microsoft.cognitiveservices/accounts",
                "name": "aoai-export-drift",
                "resolved": True,
                "name_pattern": "^aoai-export-drift$",
                "repo_url": "https://github.com/acme/export-ai",
                "commit_sha": "expsha",
                "file_path": "infra/openai.tf",
                "source": "infra/openai.tf",
                "security_posture": {"local_auth_disabled": True},
            }
        ],
    )

    # _summarize_registry_records & /api/registry include iac_matched_count / iac_drift_count.
    reg_summary = connector_main._summarize_registry_records(records)
    assert reg_summary["iac_matched_count"] == 1
    assert reg_summary["iac_drift_count"] == 1

    monkeypatch.setattr(connector_main, "_live_posture", summary)
    monkeypatch.setattr(connector_main, "load_or_scan", lambda cloud=None: summary)
    monkeypatch.setattr(connector_main, "_get_cached_code_cicd_unlocked", lambda: None)
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    connector_main.app.state.registry_store = store
    connector_main._invalidate_normalized_cache()
    try:
        with TestClient(connector_main.app) as client:
            resp = client.get("/api/registry")
        assert resp.status_code == 200
        body = resp.json()
        assert body["summary"]["iac_matched_count"] == 1
        assert body["summary"]["iac_drift_count"] == 1
    finally:
        connector_main.app.state.registry_store = None
        connector_main._invalidate_normalized_cache()

    # AI Passport JSON, Markdown, and HTML exports expose has_iac_security_drift & iac_security_drift.
    assets = normalize_posture(summary, registry_records=records)
    passports = build_passports(summary, assets, records)
    assert len(passports) == 1
    passport = passports[0]
    controls = passport.controls
    assert controls["has_iac_security_drift"] is True
    assert len(controls["iac_security_drift"]) == 1
    assert controls["iac_security_drift"][0]["control"] == "local_auth_disabled"

    md = passport_to_markdown(passport)
    assert "has_iac_security_drift" in md
    assert "iac_security_drift" in md
    assert "local_auth_disabled" in md

    html_doc = passport_to_html(passport)
    assert "has_iac_security_drift" in html_doc
    assert "iac_security_drift" in html_doc
    assert "local_auth_disabled" in html_doc


