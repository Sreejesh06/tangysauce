"""True non-mocked End-to-End tests for GitHub, GitLab, Bitbucket, CI/CD, Terraform IaC, and Registry."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any

from fastapi.testclient import TestClient
import pytest

_ROOT_DIR = Path(__file__).resolve().parent.parent
if str(_ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(_ROOT_DIR))

import collectors.code_cicd as code_cicd_mod
import config as connector_config
import demo_replay
import main as connector_main
from collectors.code_cicd import config_fingerprint, scan_code_and_cicd
from collectors.scm import fetch_bitbucket_workspace, fetch_github_org, fetch_gitlab_group
from history_store import ScanHistoryStore
from registry_store import AIRegistryStore

from scripts.run_e2e_scenarios import (
    SCENARIOS_DIR,
    build_scenario_posture_summary,
    run_scenarios,
    start_scenario_scm_servers,
)


def test_insecure_local_flag_strictly_scoped_to_loopback() -> None:
    """Default rejects local HTTP across all 3 SCMs; allow_insecure_local_for_tests rejects non-local HTTP."""
    gh_default = fetch_github_org("acme", "tok", base_url="http://127.0.0.1:9999")
    assert gh_default["errors"] and "https" in gh_default["errors"][0]["message"]

    gl_default = fetch_gitlab_group("acme", "tok", base_url="http://127.0.0.1:9999")
    assert gl_default["errors"] and "https" in gl_default["errors"][0]["message"]

    bb_default = fetch_bitbucket_workspace("acme", "tok", base_url="http://127.0.0.1:9999/2.0")
    assert bb_default["errors"] and "https" in bb_default["errors"][0]["message"]

    for bad_url in ("http://example.com", "http://user:pw@127.0.0.1:9999"):
        gh_bad = fetch_github_org(
            "acme", "tok", base_url=bad_url, allow_insecure_local_for_tests=True
        )
        assert gh_bad["errors"] and "https" in gh_bad["errors"][0]["message"]

        gl_bad = fetch_gitlab_group(
            "acme", "tok", base_url=bad_url, allow_insecure_local_for_tests=True
        )
        assert gl_bad["errors"] and "https" in gl_bad["errors"][0]["message"]


def test_end_to_end_live_tcp_scms_terraform_cicd_and_registry(tmp_path: Path) -> None:
    """Scan all 3 real HTTP SCM servers, verify Terraform + CICD1-7 + zero-leak + SQLite registry."""
    gh_token = "ghp_e2e_test_token_alpha"
    gl_token = "glpat_e2e_test_token_beta"
    bb_token = "bb_e2e_test_token_gamma"
    literal_secret = "dummy-nonsecret-placeholder-value-for-e2e"

    with start_scenario_scm_servers(
        gh_token=gh_token,
        gl_token=gl_token,
        bb_token=bb_token,
    ) as (gh_srv, gl_srv, bb_srv):
        cfg = connector_config.SCMConfig(
            github_orgs=(gh_srv.org,),
            github_token=gh_token,
            gitlab_groups=(gl_srv.group,),
            gitlab_token=gl_token,
            gitlab_base_url=gl_srv.base_url,
            bitbucket_workspaces=(bb_srv.workspace,),
            bitbucket_token=bb_token,
            bitbucket_base_url=bb_srv.base_url,
        )
        result = scan_code_and_cicd(
            cfg,
            fetchers={
                "github": lambda org, tok, **kw: fetch_github_org(
                    org, tok, base_url=gh_srv.base_url, **kw
                ),
            },
            allow_insecure_local_for_tests=True,
        )

        # Verify real HTTP traffic occurred against all 3 TCP servers.
        assert any(r["path"] == f"/orgs/{gh_srv.org}/repos" for r in gh_srv.requests)
        assert any(r["path"] == f"/api/v4/groups/{gl_srv.group}/projects" for r in gl_srv.requests)
        assert any(r["path"] == f"/2.0/repositories/{bb_srv.workspace}" for r in bb_srv.requests)

    assert result["status"] == "scanned"
    assert result["errors"] == []

    # Strict zero-leakage check (tokens, RHS secret literals, raw run:/script: commands).
    serialized = json.dumps(result)
    for forbidden in (
        gh_token,
        gl_token,
        bb_token,
        literal_secret,
        "bedrock_api_token",
        "opa eval --fail-defined",
        "huggingface-cli download",
        "terraform apply -auto-approve",
    ):
        assert forbidden not in serialized

    repos_by_provider = {r["provider"]: r for r in result["repositories"]}
    assert set(repos_by_provider.keys()) == {"github", "gitlab", "bitbucket"}

    # 1. GitHub AWS GenAI repo: child module, locals, for_each, tags, workflows.
    gh_repo = repos_by_provider["github"]
    assert gh_repo["full_name"] == "acme-genai-gh/github-aws-genai"
    gh_decls = {d["address"]: d for d in gh_repo["iac_declarations"]}
    assert "module.bedrock_agent.aws_bedrockagent_agent.support_agent" in gh_decls
    bedrock_decl = gh_decls["module.bedrock_agent.aws_bedrockagent_agent.support_agent"]
    assert bedrock_decl["cloud"] == "aws"
    assert bedrock_decl["canonical_resource_type"] == "AWS::Bedrock::Agent"
    assert bedrock_decl["name"] == "acme-genai-prod-support-agent"
    assert bedrock_decl["resolved"] is True
    assert bedrock_decl["owner_hint"] == "genai-platform@example.com"
    assert bedrock_decl["team_hint"] == "applied-ai"

    assert "aws_sagemaker_endpoint.reranker" in gh_decls
    sm_decl = gh_decls["aws_sagemaker_endpoint.reranker"]
    assert sm_decl["cloud"] == "aws"
    assert sm_decl["canonical_resource_type"] == "AWS::SageMaker::Endpoint"
    assert sm_decl["name"] == "acme-genai-prod-reranker-ep"
    assert sm_decl["is_dynamic_collection"] is True
    assert sm_decl["owner_hint"] == "genai-platform@example.com"

    # 2. GitLab Azure Foundry repo: locals, tags, include: local:, id_tokens:, GPU runner.
    gl_repo = repos_by_provider["gitlab"]
    assert gl_repo["full_name"] == "acme-azure-gl/gitlab-azure-foundry"
    gl_decls = {d["address"]: d for d in gl_repo["iac_declarations"]}
    assert "azurerm_ai_foundry.hub" in gl_decls
    assert "azurerm_cognitive_account.openai" in gl_decls
    assert "azurerm_cognitive_deployment.gpt4o" in gl_decls
    az_dep = gl_decls["azurerm_cognitive_deployment.gpt4o"]
    assert az_dep["cloud"] == "azure"
    assert az_dep["name"] == "gpt4o-foundry-prod"
    assert az_dep["owner_hint"] == "foundry-ops@example.com"
    assert az_dep["team_hint"] == "azure-ai-platform"

    gl_pipelines = {p["path"]: p for p in gl_repo["pipelines"]}
    assert ".gitlab-ci.yml" in gl_pipelines
    assert "ci/terraform-opa.yml" in gl_pipelines
    assert gl_pipelines[".gitlab-ci.yml"]["identity"] == "oidc"
    assert "gpu_runner" in gl_pipelines[".gitlab-ci.yml"]["ai_signals"]

    # 3. Bitbucket GCP Vertex repo: Vertex AI + Discovery Engine + AI SDKs + .mcp.json.
    bb_repo = repos_by_provider["bitbucket"]
    assert bb_repo["full_name"] == "acme-gcp-bb/bitbucket-gcp-vertex"
    bb_decls = {d["address"]: d for d in bb_repo["iac_declarations"]}
    assert "google_vertex_ai_endpoint.rag_endpoint" in bb_decls
    vertex_decl = bb_decls["google_vertex_ai_endpoint.rag_endpoint"]
    assert vertex_decl["cloud"] == "gcp"
    assert vertex_decl["name"] == "gcp-vertex-prod-rag-ep"
    assert vertex_decl["owner_hint"] == "vertex-ml@example.com"
    assert vertex_decl["team_hint"] == "search-and-rag"

    assert "google_discovery_engine_search_engine.kb_search" in bb_decls
    assert bb_decls["google_discovery_engine_search_engine.kb_search"]["name"] == "gcp-search-prod-kb"

    for expected_sdk in ("google-cloud-aiplatform", "vertexai", "google-genai", "langchain", "mcp"):
        assert expected_sdk in bb_repo["ai_sdks"]

    # 4. CI/CD findings cover CICD1 through CICD7 across GitHub Actions & GitLab CI.
    findings = result["findings"]
    rule_ids = {f["rule_id"] for f in findings}
    prefixes = {rid.split("-", 1)[0] for rid in rule_ids}
    assert prefixes == {"CICD1", "CICD2", "CICD3", "CICD4", "CICD5", "CICD6", "CICD7"}
    assert any(
        f["rule_id"] == "CICD2-AI-SECRET-IN-PIPELINE" and f.get("embedded_secret") is True
        for f in findings
    )
    assert any(
        f["rule_id"] == "CICD5-MISSING-IAC-OPA-GATE" and f["repo"] == "acme-azure-gl/gitlab-azure-foundry"
        for f in findings
    )
    assert not any(
        f["rule_id"] == "CICD5-MISSING-IAC-OPA-GATE" and f["repo"] == "acme-genai-gh/github-aws-genai"
        for f in findings
    )

    # 5. Reconcile extracted Terraform declarations against AWS/Azure/GCP workloads in real SQLite.
    all_decls = [d for r in result["repositories"] for d in (r.get("iac_declarations") or [])]
    store = AIRegistryStore(db_path=tmp_path / "e2e_registry.sqlite3")
    summary = build_scenario_posture_summary()
    records = store.reconcile_posture(summary, extra_declarations=all_decls)
    by_wid = {r.workload_id: r for r in records}

    for wid in ("bedrock-agent-support", "sm-ep-reranker", "az-gpt4o-foundry", "gcp-vertex-rag-ep"):
        rec = by_wid[wid]
        assert rec.governance_state == "PROPOSED_APPROVED"
        assert rec.iac_matched is True
        assert any(ev.startswith("iac:") for ev in rec.registry_evidence)

    for shadow_wid in ("shadow-bedrock-rogue", "shadow-vertex-rogue"):
        rec = by_wid[shadow_wid]
        assert rec.governance_state == "UNREGISTERED_IN_GRACE"
        assert rec.grace_reason == "NO_OWNER"
        assert rec.iac_matched is False
        assert rec.registry_evidence == []


def test_fastapi_endpoints_with_real_tcp_scan_and_sqlite_store(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise real FastAPI TestClient (/api/cicd-posture, /api/registry, /api/posture) with zero mocks."""
    scenario_out = run_scenarios(db_dir=tmp_path / "scenario_db")
    scan_payload = scenario_out["scan_result"]

    monkeypatch.setenv("CONNECTOR_GITHUB_ORGS", "acme-genai-gh")
    monkeypatch.setenv("CONNECTOR_GITLAB_GROUPS", "acme-azure-gl")
    monkeypatch.setenv("CONNECTOR_BITBUCKET_WORKSPACES", "acme-gcp-bb")
    monkeypatch.delenv("GITLAB_BASE_URL", raising=False)
    monkeypatch.delenv("BITBUCKET_BASE_URL", raising=False)

    env_cfg = connector_config.SCMConfig.from_env()
    disk_payload = dict(scan_payload)
    disk_payload["config_fingerprint"] = config_fingerprint(env_cfg)

    cache_dir = tmp_path / "connector_cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    (cache_dir / "code_cicd_latest.json").write_text(json.dumps(disk_payload), encoding="utf-8")

    reg_store = AIRegistryStore(db_path=tmp_path / "api_registry.sqlite3")
    hist_store = ScanHistoryStore(db_path=tmp_path / "api_history.sqlite3")
    summary = build_scenario_posture_summary()
    hist_store.record_scan(summary)

    prev_demo = demo_replay._demo_mode_override
    prev_data_dir = connector_main.DEFAULT_DATA_DIR
    prev_cache = connector_main._code_cicd_cache
    prev_loaded = connector_main._code_cicd_cache_loaded
    prev_live = connector_main._live_posture
    prev_plat = connector_main._last_platform
    prev_reg_override = getattr(connector_main.app.state, "registry_store", None)
    prev_hist_override = getattr(connector_main.app.state, "history_store", None)

    try:
        demo_replay.set_demo_mode(False)
        connector_main.DEFAULT_DATA_DIR = cache_dir
        connector_main._code_cicd_cache = None
        connector_main._code_cicd_cache_loaded = False
        connector_main._live_posture = summary
        connector_main._last_platform = None
        connector_main.app.state.registry_store = reg_store
        connector_main.app.state.history_store = hist_store

        with TestClient(connector_main.app) as client:
            cicd_resp = client.get("/api/cicd-posture")
            assert cicd_resp.status_code == 200
            cicd_data = cicd_resp.json()
            assert cicd_data["status"] == "scanned"
            assert cicd_data["summary"]["repositories"] == 3
            assert cicd_data["summary"]["iac_declarations"] >= 7

            reg_resp = client.get("/api/registry")
            assert reg_resp.status_code == 200
            reg_data = reg_resp.json()
            by_wid = {r["workload_id"]: r for r in reg_data["records"]}
            assert by_wid["bedrock-agent-support"]["governance_state"] == "PROPOSED_APPROVED"
            assert any(
                ev.startswith("iac:") for ev in by_wid["bedrock-agent-support"]["registry_evidence"]
            )
            assert by_wid["az-gpt4o-foundry"]["governance_state"] == "PROPOSED_APPROVED"
            assert by_wid["gcp-vertex-rag-ep"]["governance_state"] == "PROPOSED_APPROVED"
            assert by_wid["shadow-bedrock-rogue"]["governance_state"] == "SHADOW"

            posture_resp = client.get("/api/posture")
            assert posture_resp.status_code == 200
            posture_data = posture_resp.json()
            assert posture_data["code_and_cicd"]["status"] == "scanned"
            assert posture_data["code_and_cicd"]["summary"]["repositories"] == 3
            assert posture_data["governance_summary"]["proposed_approved_count"] == 4
            assert posture_data["governance_summary"]["shadow_count"] == 2
            assert posture_data["governance_summary"]["registered_count"] == 0
    finally:
        demo_replay.set_demo_mode(prev_demo)
        connector_main.DEFAULT_DATA_DIR = prev_data_dir
        connector_main._code_cicd_cache = prev_cache
        connector_main._code_cicd_cache_loaded = prev_loaded
        connector_main._live_posture = prev_live
        connector_main._last_platform = prev_plat
        connector_main.app.state.registry_store = prev_reg_override
        connector_main.app.state.history_store = prev_hist_override
