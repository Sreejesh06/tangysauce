"""Offline integration tests for Code & CI/CD posture config, aggregator, model, and API wiring."""

from __future__ import annotations

import base64
import copy
from datetime import datetime, timedelta, timezone
import json
import threading
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

import config as connector_config
import main as connector_main
from history_store import ScanHistoryStore
from models import PostureSummary


_SCM_ENV_VARS = (
    "CONNECTOR_GITHUB_ORGS",
    "GITHUB_TOKEN",
    "CONNECTOR_GITLAB_GROUPS",
    "GITLAB_TOKEN",
    "GITLAB_BASE_URL",
    "CONNECTOR_ADO_ORGS",
    "ADO_PAT",
    "ADO_BEARER_TOKEN",
    "SCM_MAX_REPOS",
    "SCM_SCAN_TIMEOUT_SECONDS",
    "SCM_REFRESH_HOURS",
)


@pytest.fixture(autouse=True)
def clear_scm_env(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep every test isolated from host SCM env vars and disk cache."""
    for name in _SCM_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(connector_main, "DEFAULT_DATA_DIR", tmp_path / "scm-data")
    monkeypatch.setattr(connector_main, "_code_cicd_cache", None)
    monkeypatch.setattr(connector_main, "_code_cicd_cache_loaded", False)


def _stamp_valid_cache(monkeypatch: pytest.MonkeyPatch, payload: dict[str, Any]) -> None:
    """Configure SCM and stamp `payload` with the matching config fingerprint so it is served."""
    from collectors.code_cicd import config_fingerprint

    monkeypatch.setenv("CONNECTOR_GITHUB_ORGS", "acme")
    payload["config_fingerprint"] = config_fingerprint(connector_config.SCMConfig.from_env())


def _stub_azure_collectors(monkeypatch: pytest.MonkeyPatch, sample_config: Any, sample_identity: Any) -> None:
    monkeypatch.setattr(connector_main.ConnectorConfig, "from_env", classmethod(lambda cls: sample_config))
    monkeypatch.setattr(connector_main, "verify_reader_only_access", lambda _cfg: sample_identity)
    monkeypatch.setattr(
        connector_main,
        "discover_control_plane",
        lambda _cfg: {"workspaces": [], "ai_accounts": [], "compute_apps": []},
    )
    monkeypatch.setattr(connector_main, "mine_application_logs", lambda _cfg, _ws: {})
    monkeypatch.setattr(connector_main, "mine_network_flows", lambda _cfg, _ws, _hosts: {})


# ---------------------------------------------------------------------------
# 1. SCMConfig & is_scm_configured
# ---------------------------------------------------------------------------


def test_scm_config_defaults_and_not_configured() -> None:
    cfg = connector_config.SCMConfig.from_env()
    assert cfg.github_orgs == ()
    assert cfg.github_token == ""
    assert cfg.gitlab_groups == ()
    assert cfg.gitlab_token == ""
    assert cfg.gitlab_base_url == "https://gitlab.com"
    assert cfg.ado_orgs == ()
    assert cfg.ado_pat == ""
    assert cfg.ado_bearer_token == ""
    assert cfg.max_repos == 200
    assert connector_config.is_scm_configured() is False


def test_scm_config_parses_orgs_ado_project_entries_and_hides_tokens(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_file = tmp_path / "scm.env"
    env_file.write_text(
        "\n".join(
            [
                "CONNECTOR_GITHUB_ORGS=acme, beta-org, acme, ",
                "GITHUB_TOKEN=ghp_PLANTED_GH_TOKEN_SECRET_111",
                "CONNECTOR_GITLAB_GROUPS=ml-group, platform/ai",
                "GITLAB_TOKEN=glpat-PLANTED_GL_TOKEN_SECRET_222",
                "GITLAB_BASE_URL=https://gitlab.internal.example/",
                "CONNECTOR_ADO_ORGS=contoso, fabrikam/ai-platform, / , contoso/ml-ops/",
                "ADO_PAT=PLANTED_ADO_PAT_SECRET_333",
                "ADO_BEARER_TOKEN=PLANTED_ADO_BEARER_SECRET_444",
                "SCM_MAX_REPOS=75",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("AISPM_ENV_FILE", str(env_file))

    cfg = connector_config.SCMConfig.from_env()
    assert cfg.github_orgs == ("acme", "beta-org")
    assert cfg.github_token == "ghp_PLANTED_GH_TOKEN_SECRET_111"
    assert cfg.gitlab_groups == ("ml-group", "platform/ai")
    assert cfg.gitlab_token == "glpat-PLANTED_GL_TOKEN_SECRET_222"
    assert cfg.gitlab_base_url == "https://gitlab.internal.example"
    assert cfg.ado_orgs == (
        ("contoso", ""),
        ("fabrikam", "ai-platform"),
        ("contoso", "ml-ops"),
    )
    assert cfg.ado_pat == "PLANTED_ADO_PAT_SECRET_333"
    assert cfg.ado_bearer_token == "PLANTED_ADO_BEARER_SECRET_444"
    assert cfg.max_repos == 75
    assert connector_config.is_scm_configured() is True

    # Tokens must NEVER appear in repr() or str() of SCMConfig.
    rendered = f"{repr(cfg)}\n{str(cfg)}"
    for secret in (
        "ghp_PLANTED_GH_TOKEN_SECRET_111",
        "glpat-PLANTED_GL_TOKEN_SECRET_222",
        "PLANTED_ADO_PAT_SECRET_333",
        "PLANTED_ADO_BEARER_SECRET_444",
    ):
        assert secret not in rendered


@pytest.mark.parametrize("bad_value", ["", "   ", "not-an-int", "12.5", "0", "-42"])
def test_scm_config_invalid_max_repos_falls_back_to_default(
    monkeypatch: pytest.MonkeyPatch, bad_value: str
) -> None:
    monkeypatch.setenv("SCM_MAX_REPOS", bad_value)
    cfg = connector_config.SCMConfig.from_env()
    assert cfg.max_repos == 200


# ---------------------------------------------------------------------------
# 2. scan_code_and_cicd aggregator
# ---------------------------------------------------------------------------


def test_scan_code_and_cicd_not_configured_never_calls_fetchers() -> None:
    from collectors.code_cicd import scan_code_and_cicd

    def forbid_fetch(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise AssertionError("Fetcher must not be called when SCM is not configured")

    result = scan_code_and_cicd(
        fetchers={
            "github": forbid_fetch,
            "gitlab": forbid_fetch,
            "azure_devops": forbid_fetch,
        }
    )
    assert result["status"] == "not_configured"
    assert isinstance(result["scanned_at"], str) and result["scanned_at"]
    assert result["repositories"] == []
    assert result["findings"] == []
    assert result["errors"] == []
    assert result["summary"] == {
        "repositories": 0,
        "ai_repositories": 0,
        "pipelines": 0,
        "iac_declarations": 0,
        "mcp_servers": 0,
        "findings_by_rule": {},
        "high_findings": 0,
    }
    json.dumps(result)


def test_scan_code_and_cicd_multi_provider_aggregation_and_counts() -> None:
    from collectors.code_cicd import scan_code_and_cicd

    github_calls: list[tuple[Any, ...]] = []
    ado_calls: list[tuple[Any, ...]] = []

    def fake_github(org: str, token: str, *, max_repos: int = 200) -> dict[str, Any]:
        github_calls.append((org, token, max_repos))
        return {
            "provider": "github",
            "org": org,
            "repos": [
                {
                    "full_name": "acme/bedrock-agent",
                    "url": "https://github.com/acme/bedrock-agent",
                    "default_branch": "main",
                    "commit_sha": "abc1234",
                    "archived": False,
                    "files": [
                        {
                            "path": ".github/workflows/deploy.yml",
                            "text": (
                                "name: Deploy AI\n"
                                "on: [push]\n"
                                "jobs:\n"
                                "  deploy:\n"
                                "    runs-on: ubuntu-latest\n"
                                "    env:\n"
                                "      OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}\n"
                                "      ANTHROPIC_API_KEY: sk-ant-PLANTED_EMBEDDED_KEY_999\n"
                                "    steps:\n"
                                "      - run: terraform apply -auto-approve\n"
                            ),
                        },
                        {
                            "path": "infra/agent.tf",
                            "text": (
                                'resource "aws_bedrockagent_agent" "support_bot" {\n'
                                '  agent_name  = "support-bot-prod"\n'
                                '  instruction = "PLANTED_AGENT_PROMPT_DO_NOT_LEAK"\n'
                                "}\n"
                            ),
                        },
                        {
                            "path": "requirements.txt",
                            "text": "openai>=1.40.0\nflask==3.0.0\n",
                        },
                        {
                            "path": "src/helper.py",
                            "text": "import anthropic  # non-manifest must not add to ai_sdks\n",
                        },
                    ],
                    "secret_names": ["GROQ_API_KEY"],
                    "skipped_files": 1,
                    "truncated": False,
                    "errors": [],
                },
                {
                    "full_name": "acme/plain-web",
                    "url": "https://github.com/acme/plain-web",
                    "default_branch": "main",
                    "commit_sha": "def5678",
                    "archived": False,
                    "files": [
                        {
                            "path": "requirements.txt",
                            "text": "flask==3.0.0\npytest==8.0.0\n",
                        },
                        {
                            "path": ".github/workflows/ci.yml",
                            "text": (
                                "name: CI\n"
                                "on: [push]\n"
                                "jobs:\n"
                                "  test:\n"
                                "    runs-on: ubuntu-latest\n"
                                "    steps:\n"
                                "      - run: pytest\n"
                            ),
                        },
                    ],
                    "secret_names": [],
                    "skipped_files": 0,
                    "truncated": False,
                    "errors": [],
                },
            ],
            "errors": [],
            "truncated": False,
        }

    def fake_ado(
        org: str,
        *,
        pat: str = "",
        bearer: str = "",
        project: str = "",
        max_repos: int = 200,
    ) -> dict[str, Any]:
        ado_calls.append((org, pat, bearer, project, max_repos))
        return {
            "provider": "azure_devops",
            "org": org,
            "repos": [
                {
                    "full_name": f"{org}/{project}/ml-service",
                    "url": f"https://dev.azure.com/{org}/{project}/_git/ml-service",
                    "default_branch": "main",
                    "commit_sha": "999aaaa",
                    "archived": False,
                    "files": [
                        {
                            "path": "package.json",
                            "text": json.dumps({"dependencies": {"@anthropic-ai/sdk": "^0.30.0"}}),
                        },
                        {
                            "path": "Dockerfile",
                            "text": "FROM python:3.11\nRUN pip install langchain\n",
                        },
                        {
                            "path": "Pipfile",
                            "text": "[packages]\ncohere = '*'\n",
                        },
                        {
                            "path": "environment.yml",
                            "text": "name: ai\ndependencies:\n  - pip:\n      - google-genai>=1.0\n",
                        },
                        {
                            "path": "pyproject.toml",
                            "text": '[project]\ndependencies = ["langgraph>=0.2"]\n',
                        },
                    ],
                    "secret_names": [],
                    "skipped_files": 0,
                    "truncated": True,
                    "errors": [],
                }
            ],
            "errors": [],
            "truncated": True,
        }

    cfg = connector_config.SCMConfig(
        github_orgs=("acme",),
        github_token="ghp_PLANTED_TOKEN_A",
        ado_orgs=(("contoso", "ai-proj"),),
        ado_pat="PLANTED_ADO_PAT_B",
        max_repos=50,
    )

    result = scan_code_and_cicd(cfg, fetchers={"github": fake_github, "azure_devops": fake_ado})

    assert github_calls == [("acme", "ghp_PLANTED_TOKEN_A", 50)]
    assert ado_calls == [("contoso", "PLANTED_ADO_PAT_B", "", "ai-proj", 50)]

    assert result["status"] == "scanned"
    assert result["errors"] == []
    assert len(result["repositories"]) == 3

    by_name = {r["full_name"]: r for r in result["repositories"]}
    bedrock_repo = by_name["acme/bedrock-agent"]
    assert bedrock_repo["provider"] == "github"
    assert bedrock_repo["org"] == "acme"
    assert bedrock_repo["commit_sha"] == "abc1234"
    assert bedrock_repo["archived"] is False
    assert bedrock_repo["skipped_files"] == 1
    assert bedrock_repo["truncated"] is False
    assert bedrock_repo["ai_sdks"] == ["openai"]  # src/helper.py ignored (manifests only)
    assert "files" not in bedrock_repo
    assert len(bedrock_repo["iac_declarations"]) == 1
    assert bedrock_repo["iac_declarations"][0]["canonical_resource_type"] == "AWS::Bedrock::Agent"
    assert bedrock_repo["iac_declarations"][0]["name"] == "support-bot-prod"
    assert bedrock_repo["iac_declarations"][0]["repo_url"] == "https://github.com/acme/bedrock-agent"
    assert bedrock_repo["iac_declarations"][0]["commit_sha"] == "abc1234"
    assert len(bedrock_repo["pipelines"]) == 1
    assert bedrock_repo["findings_count"] == len(
        [f for f in result["findings"] if f["repo"] == "acme/bedrock-agent"]
    )
    assert bedrock_repo["findings_count"] >= 3  # CICD2 (workflow + embedded + platform), CICD4, CICD5

    ado_repo = by_name["contoso/ai-proj/ml-service"]
    assert ado_repo["provider"] == "azure_devops"
    assert ado_repo["truncated"] is True
    assert set(ado_repo["ai_sdks"]) == {"anthropic", "cohere", "google-genai", "langchain", "langgraph"}

    plain_repo = by_name["acme/plain-web"]
    assert plain_repo["ai_sdks"] == []
    assert plain_repo["iac_declarations"] == []
    assert plain_repo["findings_count"] == 0

    # Findings carry provider and repo tags.
    assert result["findings"]
    for finding in result["findings"]:
        assert finding["provider"] == "github"
        assert finding["repo"] == "acme/bedrock-agent"

    summary = result["summary"]
    assert summary["repositories"] == 3
    assert summary["ai_repositories"] == 2  # bedrock-agent + ml-service (plain-web excluded)
    assert summary["pipelines"] == 2  # deploy.yml + ci.yml
    assert summary["iac_declarations"] == 1
    assert summary["findings_by_rule"]["CICD2-AI-SECRET-IN-PIPELINE"] == 3
    assert summary["findings_by_rule"]["CICD4-AI-INFRA-DEPLOY"] == 1
    assert summary["findings_by_rule"]["CICD5-MISSING-IAC-OPA-GATE"] == 1
    assert summary["high_findings"] == 1  # embedded ANTHROPIC_API_KEY literal

    # Strict privacy assertion: no planted token, embedded secret, or prompt text in serialized output.
    serialized = json.dumps(result)
    for forbidden in (
        "ghp_PLANTED_TOKEN_A",
        "PLANTED_ADO_PAT_B",
        "sk-ant-PLANTED_EMBEDDED_KEY_999",
        "PLANTED_AGENT_PROMPT_DO_NOT_LEAK",
    ):
        assert forbidden not in serialized


def test_scan_code_and_cicd_partial_and_total_error_isolation_and_privacy() -> None:
    from collectors.code_cicd import scan_code_and_cicd

    planted_gh_token = "ghp_PLANTED_FAIL_TOKEN_777"
    planted_gl_token = "glpat-PLANTED_OK_TOKEN_888"
    planted_script_secret = "PLANTED_RAW_SCRIPT_SECRET_555"
    planted_manifest_text = "PLANTED_MANIFEST_COMMENT_444"

    def failing_github(org: str, token: str, *, max_repos: int = 200) -> dict[str, Any]:
        raise RuntimeError(f"GitHub API failure for {org} using bearer {token}")

    def ok_gitlab(
        group: str,
        token: str,
        *,
        base_url: str = "https://gitlab.com",
        max_repos: int = 200,
    ) -> dict[str, Any]:
        return {
            "provider": "gitlab",
            "org": group,
            "repos": [
                {
                    "full_name": f"{group}/llm-worker",
                    "url": f"https://oauth2:{token}@gitlab.example.com/{group}/llm-worker?private_token={token}",
                    "default_branch": "main",
                    "commit_sha": "gl111",
                    "archived": False,
                    "files": [
                        {
                            "path": "requirements.txt",
                            "text": f"# {planted_manifest_text}\nopenai>=1.0\n",
                        },
                        {
                            "path": ".gitlab-ci.yml",
                            "text": (
                                "stages: [run]\n"
                                "infer:\n"
                                "  stage: run\n"
                                "  variables:\n"
                                f"    OPENAI_API_KEY: {planted_script_secret}\n"
                                "  script:\n"
                                f"    - echo {planted_script_secret} && pip install openai\n"
                            ),
                        },
                    ],
                    "secret_names": [],
                    "skipped_files": 0,
                    "truncated": False,
                    "errors": [],
                }
            ],
            "errors": [],
            "truncated": False,
        }

    cfg = connector_config.SCMConfig(
        github_orgs=("broken-org",),
        github_token=planted_gh_token,
        gitlab_groups=("ai-team",),
        gitlab_token=planted_gl_token,
        gitlab_base_url="https://gitlab.example.com",
    )

    partial = scan_code_and_cicd(cfg, fetchers={"github": failing_github, "gitlab": ok_gitlab})
    assert partial["status"] == "partial"
    assert len(partial["repositories"]) == 1
    assert partial["repositories"][0]["full_name"] == "ai-team/llm-worker"
    assert partial["repositories"][0]["url"] == "https://gitlab.example.com/ai-team/llm-worker"
    assert len(partial["errors"]) == 1
    assert partial["errors"][0]["provider"] == "github"
    assert partial["errors"][0]["org"] == "broken-org"
    assert "[REDACTED]" in partial["errors"][0]["message"]

    serialized = json.dumps(partial)
    for forbidden in (planted_gh_token, planted_gl_token, planted_script_secret, planted_manifest_text):
        assert forbidden not in serialized

    # When EVERY configured provider fails, status must be "error".
    all_fail_cfg = connector_config.SCMConfig(
        github_orgs=("broken-org",),
        github_token=planted_gh_token,
    )
    errored = scan_code_and_cicd(all_fail_cfg, fetchers={"github": failing_github})
    assert errored["status"] == "error"
    assert errored["repositories"] == []
    assert len(errored["errors"]) == 1
    assert planted_gh_token not in json.dumps(errored)


# ---------------------------------------------------------------------------
# 3. PostureSummary additive model field
# ---------------------------------------------------------------------------


def test_posture_summary_has_additive_code_and_cicd_field(sample_identity: Any) -> None:
    summary = PostureSummary(
        scanned_at="2026-12-18T00:00:00+00:00",
        subscription_id="sub-1",
        resource_group="rg-1",
        location="eastus",
        identity=sample_identity,
        org_risk_score=0,
        total_workloads=0,
        native_count=0,
        shadow_count=0,
        agent_count=0,
        multi_agent_count=0,
        safe_count=0,
        risky_count=0,
        total_tokens_24h=0,
        external_egress_bytes_24h=0,
    )
    assert summary.code_and_cicd == {}


# ---------------------------------------------------------------------------
# 4. GET /api/cicd-posture endpoint & live scan telemetry wiring
# ---------------------------------------------------------------------------


def test_cicd_posture_endpoint_demo_mode_never_scans(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from registry_store import AIRegistryStore

    demo_reg_store = AIRegistryStore(db_path=tmp_path / "demo_ai_registry.sqlite3")
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: True)
    monkeypatch.setattr(connector_main.app.state, "demo_registry_store", demo_reg_store, raising=False)
    monkeypatch.setattr(connector_main, "_demo_posture", None)

    def forbid_scan(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise AssertionError("GET /api/cicd-posture must NEVER run scan_code_and_cicd")

    monkeypatch.setattr(connector_main, "scan_code_and_cicd", forbid_scan)

    with TestClient(connector_main.app) as client:
        resp = client.get("/api/cicd-posture")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "demo"
        assert body["demo"] is True
        assert body["refresh_in_progress"] is False
        assert body["errors"] == []
        assert len(body["repositories"]) == 7
        assert len(body["findings"]) == 7
        assert body["summary"]["repositories"] == 7
        assert body["summary"]["ai_repositories"] == 5
        assert body["summary"]["mcp_servers"] == 4
        assert body["summary"]["iac_declarations"] == 7
        assert body["summary"]["iac_drift_count"] == 2
        assert body["summary"]["high_findings"] == 4


def test_demo_mode_rich_scm_iac_reconciliation_contract(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json as _json
    from pathlib import Path
    from history_store import ScanHistoryStore
    from registry_store import AIRegistryStore

    demo_history = ScanHistoryStore(db_path=tmp_path / "demo_history.sqlite3", max_history=10)
    demo_reg = AIRegistryStore(db_path=tmp_path / "demo_registry.sqlite3")
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: True)
    monkeypatch.setattr(connector_main.app.state, "demo_history_store", demo_history, raising=False)
    monkeypatch.setattr(connector_main.app.state, "demo_registry_store", demo_reg, raising=False)
    monkeypatch.setattr(connector_main, "_demo_posture", None)
    connector_main._invalidate_normalized_cache()

    def forbid_scan(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise AssertionError("Demo mode must never invoke live scan_code_and_cicd")

    monkeypatch.setattr(connector_main, "scan_code_and_cicd", forbid_scan)

    # Hygiene check: zero secret prefixes or em dashes in fixture.
    raw_fixture = (
        Path(__file__).resolve().parent.parent / "connector" / "demo_data" / "code_cicd_demo.json"
    ).read_text(encoding="utf-8")
    for forbidden in ("sk-", "ghp_", "glpat_", "AKIA", "\u2014"):
        assert forbidden not in raw_fixture, f"Forbidden token {forbidden!r} in demo fixture"

    with TestClient(connector_main.app) as client:
        cicd = client.get("/api/cicd-posture").json()
        repos = cicd["repositories"]
        assert {r["provider"] for r in repos} == {"github", "gitlab", "bitbucket", "ado"}

        # 2 hardened zero-false-positive baseline repos have no AI/IaC/MCP/findings.
        baselines = [
            r for r in repos
            if not r["ai_sdks"] and not r["iac_declarations"] and not r["mcp_servers"] and r["findings_count"] == 0
        ]
        assert len(baselines) == 2

        # All 7 CI/CD rule families CICD1..CICD7 present.
        prefixes = {f["rule_id"].split("-", 1)[0] for f in cicd["findings"]}
        assert prefixes == {f"CICD{i}" for i in range(1, 8)}

        # MCP transports cover stdio, sse, and websocket.
        transports = {s["transport"] for r in repos for s in r.get("mcp_servers", [])}
        assert {"stdio", "sse", "websocket"}.issubset(transports)

        # IaC formats cover terraform, bicep, arm, cloudformation, cdk, and kubernetes_yaml.
        all_decls = [d for r in repos for d in r.get("iac_declarations", [])]
        formats = {d["iac_format"] for d in all_decls}
        assert {"terraform", "bicep", "arm", "cloudformation", "cdk", "kubernetes_yaml"}.issubset(formats)

        # Compute promotion: AI-matching Container App promoted; non-AI compute excluded.
        promoted_names = {d["name"] for d in all_decls if d.get("compute_backed_ai") is True}
        assert promoted_names == {"ca-support-refund-agent"}
        assert "ca-billing-nightly-job" not in {d["name"] for d in all_decls}

        # Live drift computed on both Azure OpenAI and Azure Container App ingress.
        drifted_by_name = {
            d["name"]: {item["control"] for item in d["registry_match"]["iac_drift"]}
            for d in all_decls
            if d.get("registry_match", {}).get("has_iac_drift")
        }
        assert drifted_by_name == {
            "aoai-aispm-a1b2c3": {"local_auth_disabled", "public_network_access_disabled"},
            "ca-support-refund-agent": {"public_network_access_disabled"},
        }

        # Filtering by rule works in Demo Mode.
        filtered = client.get("/api/cicd-posture?rule=CICD2").json()
        assert len(filtered["findings"]) == 1
        assert filtered["findings"][0]["rule_id"] == "CICD2-AI-SECRET-IN-PIPELINE"

        # Registry & unified registry show IaC matches, drift, owner inheritance, coverage, and queues.
        reg = client.get("/api/registry").json()
        assert reg["summary"]["iac_matched_count"] == 3
        assert reg["summary"]["iac_drift_count"] == 2
        iac_owned = [r for r in reg["records"] if r["owner_source"] == "iac"]
        assert {r["workload_id"] for r in iac_owned} == {
            "aoai-aispm-a1b2c3",
            "ca-support-refund-agent",
            "ca-hr-policy-chat",
        }
        assert all(r["governance_state"] == "PROPOSED_APPROVED" for r in iac_owned)
        # All 3 shadow workloads stay unmatched by IaC.
        by_wl = {r["workload_id"]: r for r in reg["records"]}
        assert by_wl["ca-ops-triage-crew"]["iac_matched"] is False
        assert by_wl["ca-stealth-shadow-bot"]["iac_matched"] is False
        assert by_wl["app-contract-shadow-a1b2c3"]["iac_matched"] is False

        unified = client.get("/api/registry/unified").json()
        assert unified["scm_coverage"]["azure"]["coverage_level"] == "COMPLETE"
        assert len(unified["declared_not_deployed"]) >= 4
        assert len(unified["external_saas_code_only"]) == 1
        assert unified["external_saas_code_only"][0]["repo"] == "contoso-ai/sales-outreach-saas"

        # Fixture itself parses cleanly as JSON with expected demo keys.
        parsed = _json.loads(raw_fixture)
        assert parsed["demo"] is True and parsed["status"] == "demo"


def test_cicd_posture_endpoint_live_uncached_and_cached_with_filters(
    monkeypatch: pytest.MonkeyPatch, sample_identity: Any
) -> None:
    monkeypatch.setenv("CONNECTOR_GITHUB_ORGS", "acme")
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    monkeypatch.setattr(connector_main, "_live_posture", None)

    def forbid_scan(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise AssertionError("GET /api/cicd-posture must NEVER trigger a live scan")

    monkeypatch.setattr(connector_main, "scan_code_and_cicd", forbid_scan)

    with TestClient(connector_main.app) as client:
        # Uncached live posture -> returns not_configured without calling scanner.
        resp_empty = client.get("/api/cicd-posture")
        assert resp_empty.status_code == 200
        empty_body = resp_empty.json()
        assert empty_body["status"] == "not_configured"
        assert empty_body["repositories"] == []
        assert empty_body["findings"] == []

        # Populate cached _live_posture.code_and_cicd and test unfiltered + filtered queries.
        cached_payload = {
            "status": "scanned",
            "scanned_at": "2026-12-18T10:00:00+00:00",
            "repositories": [
                {
                    "provider": "github",
                    "org": "acme",
                    "full_name": "acme/agent-app",
                    "url": "https://github.com/acme/agent-app",
                    "default_branch": "main",
                    "commit_sha": "aaa111",
                    "archived": False,
                    "ai_sdks": ["openai"],
                    "iac_declarations": [{"canonical_resource_type": "AWS::Bedrock::Agent", "name": "bot-1"}],
                    "pipelines": [
                        {
                            "provider": "github_actions",
                            "path": ".github/workflows/deploy.yml",
                            "name": "Deploy",
                            "triggers": ["push"],
                            "jobs": 1,
                            "ai_signals": ["ai_infra_deploy:terraform_apply"],
                            "secret_names": ["OPENAI_API_KEY"],
                            "identity": "unknown",
                            "rules": ["CICD2", "CICD4"],
                        }
                    ],
                    "findings_count": 2,
                    "truncated": False,
                    "skipped_files": 0,
                    "errors": [],
                },
                {
                    "provider": "gitlab",
                    "org": "ml",
                    "full_name": "ml/model-loader",
                    "url": "https://gitlab.com/ml/model-loader",
                    "default_branch": "main",
                    "commit_sha": "bbb222",
                    "archived": False,
                    "ai_sdks": [],
                    "iac_declarations": [],
                    "pipelines": [
                        {
                            "provider": "gitlab_ci",
                            "path": ".gitlab-ci.yml",
                            "name": ".gitlab-ci",
                            "triggers": ["push"],
                            "jobs": 1,
                            "ai_signals": ["model_download:hf_cli"],
                            "secret_names": [],
                            "identity": "unknown",
                            "rules": ["CICD3"],
                        }
                    ],
                    "findings_count": 1,
                    "truncated": False,
                    "skipped_files": 0,
                    "errors": [],
                },
            ],
            "findings": [
                {
                    "rule_id": "CICD2-AI-SECRET-IN-PIPELINE",
                    "severity": "high",
                    "path": ".github/workflows/deploy.yml",
                    "line": 10,
                    "job": "deploy",
                    "evidence": "AI secret env var OPENAI_API_KEY assigned a literal value",
                    "provider": "github",
                    "repo": "acme/agent-app",
                },
                {
                    "rule_id": "CICD4-AI-INFRA-DEPLOY",
                    "severity": "low",
                    "path": ".github/workflows/deploy.yml",
                    "line": 14,
                    "job": "deploy",
                    "evidence": "Step runs Terraform apply",
                    "provider": "github",
                    "repo": "acme/agent-app",
                },
                {
                    "rule_id": "CICD3-UNVERIFIED-MODEL-DOWNLOAD",
                    "severity": "medium",
                    "path": ".gitlab-ci.yml",
                    "line": 8,
                    "job": "pull",
                    "evidence": "Downloads weights from Hugging Face Hub",
                    "provider": "gitlab",
                    "repo": "ml/model-loader",
                },
            ],
            "summary": {
                "repositories": 2,
                "ai_repositories": 2,
                "pipelines": 2,
                "iac_declarations": 1,
                "findings_by_rule": {
                    "CICD2-AI-SECRET-IN-PIPELINE": 1,
                    "CICD3-UNVERIFIED-MODEL-DOWNLOAD": 1,
                    "CICD4-AI-INFRA-DEPLOY": 1,
                },
                "high_findings": 1,
            },
            "errors": [],
        }
        _stamp_valid_cache(monkeypatch, cached_payload)
        snapshot_before = copy.deepcopy(cached_payload)
        monkeypatch.setattr(connector_main, "_code_cicd_cache", cached_payload)
        monkeypatch.setattr(connector_main, "_code_cicd_cache_loaded", True)

        # Unfiltered cached response
        resp_all = client.get("/api/cicd-posture")
        assert resp_all.status_code == 200
        body_all = resp_all.json()
        assert body_all["status"] == "scanned"
        assert body_all["refresh_in_progress"] is False
        assert len(body_all["repositories"]) == 2
        assert len(body_all["findings"]) == 3

        # ?rule=CICD2 filters findings only
        resp_rule = client.get("/api/cicd-posture", params={"rule": "CICD2"})
        assert resp_rule.status_code == 200
        body_rule = resp_rule.json()
        assert len(body_rule["repositories"]) == 2
        assert [f["rule_id"] for f in body_rule["findings"]] == ["CICD2-AI-SECRET-IN-PIPELINE"]
        assert body_rule["summary"]["findings_by_rule"] == {"CICD2-AI-SECRET-IN-PIPELINE": 1}
        assert body_rule["summary"]["high_findings"] == 1

        # ?repo=acme/agent-app filters both repositories and findings
        resp_repo = client.get("/api/cicd-posture", params={"repo": "acme/agent-app"})
        assert resp_repo.status_code == 200
        body_repo = resp_repo.json()
        assert [r["full_name"] for r in body_repo["repositories"]] == ["acme/agent-app"]
        assert {f["rule_id"] for f in body_repo["findings"]} == {
            "CICD2-AI-SECRET-IN-PIPELINE",
            "CICD4-AI-INFRA-DEPLOY",
        }
        assert body_repo["summary"]["repositories"] == 1

        # Combined ?repo=...&rule=...
        resp_both = client.get("/api/cicd-posture", params={"repo": "acme/agent-app", "rule": "CICD4"})
        assert resp_both.status_code == 200
        body_both = resp_both.json()
        assert [r["full_name"] for r in body_both["repositories"]] == ["acme/agent-app"]
        assert [f["rule_id"] for f in body_both["findings"]] == ["CICD4-AI-INFRA-DEPLOY"]
        assert body_both["summary"]["high_findings"] == 0

        # Cached posture was never mutated by filtering
        assert connector_main._code_cicd_cache == snapshot_before


def test_live_scan_skips_code_cicd_refresh_when_scm_not_configured(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    _stub_azure_collectors(monkeypatch, sample_config, sample_identity)
    monkeypatch.setattr(connector_main, "_live_posture", None)
    monkeypatch.setattr(connector_main, "_last_platform", None)

    def forbid_scan(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise AssertionError("scan_code_and_cicd should not run when SCM is not configured")

    monkeypatch.setattr(connector_main, "scan_code_and_cicd", forbid_scan)
    connector_main.app.state.history_store = ScanHistoryStore(db_path=tmp_path / "cicd_hist.sqlite3")
    try:
        summary = connector_main.execute_live_scan(cloud="azure")
        assert summary.code_and_cicd["status"] == "not_configured"
        assert all(t.get("stage") != "code_cicd" for t in summary.collector_telemetry)
    finally:
        connector_main.app.state.history_store = None


def test_scan_code_and_cicd_provider_error_dict_without_exception() -> None:
    from collectors.code_cicd import scan_code_and_cicd

    def unauthorized_github(org: str, token: str, *, max_repos: int = 200) -> dict[str, Any]:
        return {
            "provider": "github",
            "org": org,
            "repos": [],
            "errors": [{"scope": f"org:{org}:repos", "status": 401, "message": "HTTP 401"}],
            "truncated": False,
        }

    cfg = connector_config.SCMConfig(github_orgs=("locked-org",), github_token="ghp_PLANTED_401_TOK")
    res = scan_code_and_cicd(cfg, fetchers={"github": unauthorized_github})
    assert res["status"] == "error"
    assert res["repositories"] == []
    assert res["errors"] == [
        {
            "provider": "github",
            "org": "locked-org",
            "scope": "org:locked-org:repos",
            "status": 401,
            "message": "HTTP 401",
        }
    ]
    assert "ghp_PLANTED_401_TOK" not in json.dumps(res)


def test_scan_code_and_cicd_end_to_end_with_real_github_fetcher_mock_transport() -> None:
    from collectors.code_cicd import scan_code_and_cicd
    from collectors.scm import fetch_github_org

    planted_token = "ghp_PLANTED_E2E_MOCK_TOKEN_654"
    planted_rhs = "sk-PLANTED_E2E_OPENAI_KEY_321"
    wf_text = (
        "name: AI CI\n"
        "on: [push]\n"
        "jobs:\n"
        "  run:\n"
        "    runs-on: ubuntu-latest\n"
        "    env:\n"
        f"      OPENAI_API_KEY: {planted_rhs}\n"
        "    steps:\n"
        "      - run: pip install openai\n"
    )
    tf_text = 'resource "aws_bedrockagent_agent" "bot" {\n  agent_name = "e2e-bot"\n}\n'
    req_text = "openai>=1.0\n"

    def _b64(s: str) -> str:
        return base64.b64encode(s.encode("utf-8")).decode("ascii")

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/orgs/acme/repos":
            return httpx.Response(
                200,
                json=[
                    {
                        "full_name": "acme/e2e-ai",
                        "html_url": "https://github.com/acme/e2e-ai",
                        "default_branch": "main",
                        "archived": False,
                    }
                ],
            )
        if path == "/repos/acme/e2e-ai":
            return httpx.Response(
                200,
                json={
                    "full_name": "acme/e2e-ai",
                    "html_url": "https://github.com/acme/e2e-ai",
                    "default_branch": "main",
                    "archived": False,
                },
            )
        if path == "/repos/acme/e2e-ai/commits/main":
            return httpx.Response(200, json={"sha": "deadbeef1234", "commit": {"tree": {"sha": "tree1234"}}})
        if path == "/repos/acme/e2e-ai/git/trees/tree1234":
            return httpx.Response(
                200,
                json={
                    "truncated": False,
                    "tree": [
                        {"path": ".github/workflows/ai.yml", "type": "blob", "sha": "s1", "size": len(wf_text)},
                        {"path": "infra/main.tf", "type": "blob", "sha": "s2", "size": len(tf_text)},
                        {"path": "requirements.txt", "type": "blob", "sha": "s3", "size": len(req_text)},
                    ],
                },
            )
        if path == "/repos/acme/e2e-ai/contents/.github/workflows/ai.yml":
            return httpx.Response(200, json={"encoding": "base64", "content": _b64(wf_text), "size": len(wf_text)})
        if path == "/repos/acme/e2e-ai/contents/infra/main.tf":
            return httpx.Response(200, json={"encoding": "base64", "content": _b64(tf_text), "size": len(tf_text)})
        if path == "/repos/acme/e2e-ai/contents/requirements.txt":
            return httpx.Response(200, json={"encoding": "base64", "content": _b64(req_text), "size": len(req_text)})
        if path == "/repos/acme/e2e-ai/actions/secrets":
            return httpx.Response(200, json={"secrets": [{"name": "ANTHROPIC_API_KEY"}]})
        return httpx.Response(404, json={"message": "Not Found"})

    cfg = connector_config.SCMConfig(github_orgs=("acme",), github_token=planted_token)
    with httpx.Client(transport=httpx.MockTransport(handler)) as mock_client:
        result = scan_code_and_cicd(
            cfg,
            fetchers={
                "github": lambda org, tok, *, max_repos=200: fetch_github_org(
                    org, tok, max_repos=max_repos, client=mock_client, sleep_fn=lambda _s: None
                )
            },
        )

    assert result["status"] == "scanned"
    assert result["summary"]["repositories"] == 1
    assert result["summary"]["ai_repositories"] == 1
    assert result["summary"]["iac_declarations"] == 1
    assert result["summary"]["pipelines"] == 1
    assert result["summary"]["high_findings"] == 1
    assert result["repositories"][0]["ai_sdks"] == ["openai"]
    assert result["repositories"][0]["commit_sha"] == "deadbeef1234"
    serialized = json.dumps(result)
    assert planted_token not in serialized
    assert planted_rhs not in serialized


# ---------------------------------------------------------------------------
# Review Item 6: Config validation (GITLAB_BASE_URL & org/group names)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://gitlab.example.com",
        "https://",
        "https:///group",
        "ftp://gitlab.example.com",
        "gitlab.example.com",
        "http://user:PLANTED_URL_PASS@gitlab.example.com",
    ],
)
def test_scm_config_rejects_invalid_gitlab_base_url_and_ignores_gitlab(
    monkeypatch: pytest.MonkeyPatch, bad_url: str
) -> None:
    from collectors.code_cicd import scan_code_and_cicd

    monkeypatch.setenv("CONNECTOR_GITHUB_ORGS", "acme")
    monkeypatch.setenv("CONNECTOR_GITLAB_GROUPS", "ml-team")
    monkeypatch.setenv("GITLAB_BASE_URL", bad_url)

    cfg = connector_config.SCMConfig.from_env()
    assert cfg.github_orgs == ("acme",)
    assert cfg.gitlab_groups == ()
    assert any(e["provider"] == "gitlab" for e in cfg.config_errors)
    assert "PLANTED_URL_PASS" not in json.dumps(list(cfg.config_errors))

    def fake_gh(org: str, token: str, *, max_repos: int = 200) -> dict[str, Any]:
        return {"provider": "github", "org": org, "repos": [], "errors": [], "truncated": False}

    def forbid_gl(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise AssertionError("GitLab fetcher must not be called when GITLAB_BASE_URL is invalid")

    res = scan_code_and_cicd(cfg, fetchers={"github": fake_gh, "gitlab": forbid_gl})
    assert res["status"] == "partial"
    assert any(e["provider"] == "gitlab" for e in res["errors"])
    assert "PLANTED_URL_PASS" not in json.dumps(res)


def test_scm_config_rejects_invalid_org_and_group_names_and_scans_valid_ones(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from collectors.code_cicd import scan_code_and_cicd

    monkeypatch.setenv("CONNECTOR_GITHUB_ORGS", "valid-gh, , ., .., org/../other, /leading-slash")
    monkeypatch.setenv("CONNECTOR_GITLAB_GROUPS", "valid/sub, ., .., a/../b, /abs-group")
    monkeypatch.setenv("CONNECTOR_ADO_ORGS", "valid-ado, valid-org/valid-proj, ., .., org/.., ../proj, /bad-org, /")

    cfg = connector_config.SCMConfig.from_env()
    assert cfg.github_orgs == ("valid-gh",)
    assert cfg.gitlab_groups == ("valid/sub",)
    assert cfg.ado_orgs == (("valid-ado", ""), ("valid-org", "valid-proj"))

    err_providers = {e["provider"] for e in cfg.config_errors}
    assert err_providers == {"github", "gitlab", "azure_devops"}
    assert len(cfg.config_errors) >= 15

    seen_gh: list[str] = []
    seen_gl: list[str] = []
    seen_ado: list[tuple[str, str]] = []

    def fake_gh(org: str, token: str, *, max_repos: int = 200) -> dict[str, Any]:
        seen_gh.append(org)
        return {"provider": "github", "org": org, "repos": [], "errors": [], "truncated": False}

    def fake_gl(
        group: str, token: str, *, base_url: str = "https://gitlab.com", max_repos: int = 200
    ) -> dict[str, Any]:
        seen_gl.append(group)
        return {"provider": "gitlab", "org": group, "repos": [], "errors": [], "truncated": False}

    def fake_ado(
        org: str, *, pat: str = "", bearer: str = "", project: str = "", max_repos: int = 200
    ) -> dict[str, Any]:
        seen_ado.append((org, project))
        return {"provider": "azure_devops", "org": org, "repos": [], "errors": [], "truncated": False}

    res = scan_code_and_cicd(cfg, fetchers={"github": fake_gh, "gitlab": fake_gl, "azure_devops": fake_ado})
    assert seen_gh == ["valid-gh"]
    assert seen_gl == ["valid/sub"]
    assert seen_ado == [("valid-ado", ""), ("valid-org", "valid-proj")]
    assert res["status"] == "partial"
    assert len(res["errors"]) >= 15

    # Direct SCMConfig construction also validates invalid names and records config errors.
    direct_seen: list[str] = []
    direct_cfg = connector_config.SCMConfig(github_orgs=("good-org", "", ".", "..", "x/../y", "/root"))
    direct_res = scan_code_and_cicd(
        direct_cfg,
        fetchers={
            "github": lambda org, tok, *, max_repos=200: (
                direct_seen.append(org) or {"provider": "github", "org": org, "repos": [], "errors": [], "truncated": False}
            )
        },
    )
    assert direct_seen == ["good-org"]
    assert direct_res["status"] == "partial"
    assert len(direct_res["errors"]) == 5


# ---------------------------------------------------------------------------
# Review Item 5: ai_repositories strictly counts AI evidence
# ---------------------------------------------------------------------------


def test_ai_repositories_excludes_cicd5_cicd6_and_non_finding_pipeline_signals() -> None:
    from collectors.code_cicd import summarize_code_and_cicd

    repositories = [
        {
            "full_name": "acme/non-ai-cicd5-cicd6",
            "ai_sdks": [],
            "iac_declarations": [],
            "pipelines": [{"ai_signals": ["ai_infra_deploy:terraform_apply"], "rules": ["CICD5", "CICD6"]}],
        },
        {
            "full_name": "acme/non-ai-cicd6-only",
            "ai_sdks": [],
            "iac_declarations": [],
            "pipelines": [{"ai_signals": [], "rules": ["CICD6"]}],
        },
        {
            "full_name": "acme/non-ai-stale-rule",
            "ai_sdks": [],
            "iac_declarations": [],
            "pipelines": [{"ai_signals": [], "rules": ["CICD4"]}],
        },
        {
            "full_name": "acme/ai-sdk-repo",
            "ai_sdks": ["openai"],
            "iac_declarations": [],
            "pipelines": [],
        },
        {
            "full_name": "acme/ai-iac-repo",
            "ai_sdks": [],
            "iac_declarations": [{"canonical_resource_type": "AWS::Bedrock::Agent"}],
            "pipelines": [],
        },
        {
            "full_name": "acme/ai-cicd1",
            "ai_sdks": [],
            "iac_declarations": [],
            "pipelines": [],
        },
        {
            "full_name": "acme/ai-cicd2",
            "ai_sdks": [],
            "iac_declarations": [],
            "pipelines": [],
        },
        {
            "full_name": "acme/ai-cicd3",
            "ai_sdks": [],
            "iac_declarations": [],
            "pipelines": [],
        },
        {
            "full_name": "acme/ai-cicd4",
            "ai_sdks": [],
            "iac_declarations": [],
            "pipelines": [],
        },
        {
            "full_name": "acme/ai-cicd7",
            "ai_sdks": [],
            "iac_declarations": [],
            "pipelines": [],
        },
    ]
    findings = [
        {"repo": "acme/non-ai-cicd5-cicd6", "rule_id": "CICD5-MISSING-IAC-OPA-GATE", "severity": "medium"},
        {"repo": "acme/non-ai-cicd5-cicd6", "rule_id": "CICD6-LONGLIVED-CLOUD-KEY", "severity": "high"},
        {"repo": "acme/non-ai-cicd6-only", "rule_id": "CICD6-OIDC-MISCONFIG", "severity": "high"},
        {"repo": "acme/ai-cicd1", "rule_id": "CICD1-PIPELINE-AI-CALL", "severity": "low"},
        {"repo": "acme/ai-cicd2", "rule_id": "CICD2-AI-SECRET-IN-PIPELINE", "severity": "medium"},
        {"repo": "acme/ai-cicd3", "rule_id": "CICD3-UNVERIFIED-MODEL-DOWNLOAD", "severity": "medium"},
        {"repo": "acme/ai-cicd4", "rule_id": "CICD4-AI-INFRA-DEPLOY", "severity": "low"},
        {"repo": "acme/ai-cicd7", "rule_id": "CICD7-UNTRUSTED-AI-ACTION-TRIGGER", "severity": "high"},
    ]

    summary = summarize_code_and_cicd(repositories, findings)
    assert summary["repositories"] == 10
    assert summary["ai_repositories"] == 7


# ---------------------------------------------------------------------------
# Review Item 4: Fetcher notes surfaced without triggering "partial" status
# ---------------------------------------------------------------------------


def test_scan_code_and_cicd_surfaces_notes_without_triggering_partial_status() -> None:
    from collectors.code_cicd import empty_code_cicd_result, scan_code_and_cicd

    assert empty_code_cicd_result()["notes"] == []

    planted_token = "ghp_PLANTED_NOTE_TOKEN_444"

    def fake_gh_with_notes(org: str, token: str, *, max_repos: int = 200) -> dict[str, Any]:
        return {
            "provider": "github",
            "org": org,
            "repos": [
                {
                    "full_name": f"{org}/svc",
                    "url": f"https://github.com/{org}/svc",
                    "default_branch": "main",
                    "commit_sha": "aaa111",
                    "archived": False,
                    "files": [{"path": "requirements.txt", "text": "openai>=1.0\n"}],
                    "secret_names": [],
                    "skipped_files": 0,
                    "truncated": False,
                    "errors": [],
                }
            ],
            "errors": [],
            "notes": [
                "secret names unavailable (HTTP 403)",
                f"diagnostics ref {token}",
            ],
            "truncated": False,
        }

    cfg = connector_config.SCMConfig(github_orgs=("acme",), github_token=planted_token)
    res = scan_code_and_cicd(cfg, fetchers={"github": fake_gh_with_notes})
    assert res["status"] == "scanned"
    assert res["errors"] == []
    assert "secret names unavailable (HTTP 403)" in res["notes"]
    assert any("[REDACTED]" in n for n in res["notes"])
    assert planted_token not in json.dumps(res)

    # When an actual error also exists, status becomes "partial" while notes are still surfaced.
    def fake_gh_notes_and_error(org: str, token: str, *, max_repos: int = 200) -> dict[str, Any]:
        payload = fake_gh_with_notes(org, token, max_repos=max_repos)
        payload["errors"] = [{"scope": "repo:acme/svc:tree", "status": 500, "message": "HTTP 500"}]
        return payload

    res_partial = scan_code_and_cicd(cfg, fetchers={"github": fake_gh_notes_and_error})
    assert res_partial["status"] == "partial"
    assert "secret names unavailable (HTTP 403)" in res_partial["notes"]
    assert len(res_partial["errors"]) == 1


# ---------------------------------------------------------------------------
# Review Item 2: Streaming on_repo, deadline, and ai_context forwarding
# ---------------------------------------------------------------------------


def test_scm_config_scan_timeout_seconds_default_and_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    assert connector_config.SCMConfig.from_env().scan_timeout_seconds == 1800

    monkeypatch.setenv("SCM_SCAN_TIMEOUT_SECONDS", "600")
    assert connector_config.SCMConfig.from_env().scan_timeout_seconds == 600

    for bad in ("", "abc", "0", "-10"):
        monkeypatch.setenv("SCM_SCAN_TIMEOUT_SECONDS", bad)
        assert connector_config.SCMConfig.from_env().scan_timeout_seconds == 1800


def test_scan_code_and_cicd_streams_on_repo_passes_deadline_and_ai_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import time
    from collectors import code_cicd
    from collectors.cicd_scanner import scan_pipelines as real_scan_pipelines

    ai_context_calls: list[tuple[str, bool]] = []

    def spy_scan_pipelines(
        files: list[dict[str, Any]],
        *,
        secret_names: list[str] | None = None,
        repo_url: str = "",
        ai_context: bool = False,
    ) -> dict[str, Any]:
        ai_context_calls.append((repo_url, ai_context))
        return real_scan_pipelines(files, secret_names=secret_names, repo_url=repo_url)

    monkeypatch.setattr(code_cicd, "scan_pipelines", spy_scan_pipelines)

    observed_deadlines: list[float | None] = []
    streamed_records: list[dict[str, Any]] = []
    planted_file_body = "PLANTED_STREAMED_FILE_BODY_DROP_ME_987"

    def fake_github(
        org: str,
        token: str,
        *,
        max_repos: int = 200,
        on_repo: Any = None,
        deadline: float | None = None,
    ) -> dict[str, Any]:
        observed_deadlines.append(deadline)
        assert on_repo is not None
        raw_snaps = [
            {
                "full_name": f"{org}/ai-app",
                "url": f"https://github.com/{org}/ai-app",
                "default_branch": "main",
                "commit_sha": "sha1",
                "archived": False,
                "files": [
                    {"path": "requirements.txt", "text": f"# {planted_file_body}\nopenai>=1.0\n"},
                    {
                        "path": ".github/workflows/deploy.yml",
                        "text": "name: Deploy\non: [push]\njobs:\n  d:\n    runs-on: ubuntu-latest\n    steps:\n      - run: terraform apply\n",
                    },
                ],
                "secret_names": [],
                "skipped_files": 0,
                "truncated": False,
                "errors": [],
            },
            {
                "full_name": f"{org}/web-app",
                "url": f"https://github.com/{org}/web-app",
                "default_branch": "main",
                "commit_sha": "sha2",
                "archived": False,
                "files": [
                    {"path": "requirements.txt", "text": "flask==3.0.0\n"},
                    {
                        "path": ".github/workflows/deploy.yml",
                        "text": "name: Deploy\non: [push]\njobs:\n  d:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n",
                    },
                ],
                "secret_names": [],
                "skipped_files": 0,
                "truncated": False,
                "errors": [],
            },
        ]
        repos_out = []
        for snap in raw_snaps:
            parsed = on_repo(snap)
            assert "files" not in parsed
            streamed_records.append(parsed)
            repos_out.append(parsed)
        return {"provider": "github", "org": org, "repos": repos_out, "errors": [], "notes": [], "truncated": False}

    t0 = time.monotonic()
    cfg = connector_config.SCMConfig(github_orgs=("acme",), scan_timeout_seconds=900)
    res = code_cicd.scan_code_and_cicd(cfg, fetchers={"github": fake_github})
    t1 = time.monotonic()

    assert len(observed_deadlines) == 1
    assert observed_deadlines[0] is not None
    assert (t0 + 895.0) <= observed_deadlines[0] <= (t1 + 905.0)
    assert len(streamed_records) == 2
    assert res["status"] == "scanned"
    assert len(res["repositories"]) == 2
    # Each repo must be scanned by scan_pipelines exactly once (no double-parsing) with accurate ai_context.
    assert ai_context_calls == [
        ("https://github.com/acme/ai-app", True),
        ("https://github.com/acme/web-app", False),
    ]
    assert planted_file_body not in json.dumps(res)

    # When deadline has already passed before the second org, do not start the second org and record deadline error.
    calls_order: list[str] = []
    clock_vals = iter([100.0, 100.0, 200.0])  # start=100, deadline=150; before org1=100; before org2=200 >= 150
    monkeypatch.setattr(code_cicd.time, "monotonic", lambda: next(clock_vals, 200.0))

    def first_ok(org: str, token: str, *, max_repos: int = 200, on_repo: Any = None, deadline: float | None = None) -> dict[str, Any]:
        calls_order.append(org)
        return {"provider": "github", "org": org, "repos": [], "errors": [], "notes": [], "truncated": False}

    cfg_two = connector_config.SCMConfig(github_orgs=("org-1", "org-2"), scan_timeout_seconds=50)
    res_dl = code_cicd.scan_code_and_cicd(cfg_two, fetchers={"github": first_ok})
    assert calls_order == ["org-1"]
    assert res_dl["status"] == "partial"
    assert any(e["scope"] == "deadline" and "time limit" in e["message"] for e in res_dl["errors"])


# ---------------------------------------------------------------------------
# Review Item 1: Background refresh, lock, persistence, and decoupled cloud scan
# ---------------------------------------------------------------------------


def test_scm_config_refresh_hours_default_and_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    assert connector_config.SCMConfig.from_env().refresh_hours == 24

    monkeypatch.setenv("SCM_REFRESH_HOURS", "12")
    assert connector_config.SCMConfig.from_env().refresh_hours == 12

    for bad in ("", "bad", "0", "-3"):
        monkeypatch.setenv("SCM_REFRESH_HOURS", bad)
        assert connector_config.SCMConfig.from_env().refresh_hours == 24


def test_cicd_posture_refresh_endpoint_states_concurrency_telemetry_and_persistence(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(connector_main, "DEFAULT_DATA_DIR", tmp_path)
    monkeypatch.setattr(connector_main, "_code_cicd_cache", None)
    monkeypatch.setattr(connector_main, "_code_cicd_cache_loaded", False)

    def forbid_scan(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise AssertionError("scan_code_and_cicd must not be called")

    with TestClient(connector_main.app) as client:
        # Demo mode -> "demo"
        monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: True)
        monkeypatch.setattr(connector_main, "scan_code_and_cicd", forbid_scan)
        r_demo = client.post("/api/cicd-posture/refresh")
        assert r_demo.status_code == 200
        assert r_demo.json() == {"status": "demo"}

        # Live mode, not configured -> "not_configured"
        monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
        r_nc = client.post("/api/cicd-posture/refresh")
        assert r_nc.status_code == 200
        assert r_nc.json() == {"status": "not_configured"}

        # Live mode, configured -> background thread, non-blocking lock, telemetry, atomic persistence
        monkeypatch.setenv("CONNECTOR_GITHUB_ORGS", "acme")
        started_evt = threading.Event()
        release_evt = threading.Event()
        scan_calls = {"count": 0}

        def controlled_scan() -> dict[str, Any]:
            scan_calls["count"] += 1
            started_evt.set()
            assert release_evt.wait(timeout=5.0)
            return {
                "status": "scanned",
                "scanned_at": datetime.now(timezone.utc).isoformat(),
                "repositories": [{"full_name": "acme/ai-api", "provider": "github"}],
                "findings": [{"rule_id": "CICD2-AI-SECRET-IN-PIPELINE", "severity": "medium", "repo": "acme/ai-api"}],
                "summary": {
                    "repositories": 1,
                    "ai_repositories": 1,
                    "pipelines": 1,
                    "iac_declarations": 0,
                    "findings_by_rule": {"CICD2-AI-SECRET-IN-PIPELINE": 1},
                    "high_findings": 0,
                },
                "errors": [],
                "notes": [],
            }

        monkeypatch.setattr(connector_main, "scan_code_and_cicd", controlled_scan)

        r1 = client.post("/api/cicd-posture/refresh")
        assert r1.status_code == 200
        assert r1.json() == {"status": "started"}
        assert started_evt.wait(timeout=5.0)

        # Second concurrent call must return "already_running" and never spawn a second scan.
        r2 = client.post("/api/cicd-posture/refresh")
        assert r2.status_code == 200
        assert r2.json() == {"status": "already_running"}

        # GET while refresh runs reports refresh_in_progress=True and does not block.
        r_mid = client.get("/api/cicd-posture")
        assert r_mid.status_code == 200
        assert r_mid.json()["refresh_in_progress"] is True

        release_evt.set()
        assert connector_main._code_cicd_thread is not None
        connector_main._code_cicd_thread.join(timeout=5.0)
        assert scan_calls["count"] == 1

        # GET after completion serves cached data + telemetry + refresh_in_progress=False.
        r_done = client.get("/api/cicd-posture")
        assert r_done.status_code == 200
        body = r_done.json()
        assert body["status"] == "scanned"
        assert body["refresh_in_progress"] is False
        assert body["telemetry"]["stage"] == "code_cicd"
        assert body["telemetry"]["collector"] == "code_cicd"
        assert body["telemetry"]["status"] == "ok"
        assert body["telemetry"]["row_count"] == 1
        assert body["telemetry"]["note"] == "repos=1, pipelines=1, findings=1"

        # Persisted atomically to DEFAULT_DATA_DIR/code_cicd_latest.json with no leftover .tmp files.
        persisted_path = tmp_path / "code_cicd_latest.json"
        assert persisted_path.is_file()
        assert not list(tmp_path.glob("*.tmp"))

        # Simulate restart: clear in-memory cache and forbid scanner -> lazy-load from disk on GET.
        monkeypatch.setattr(connector_main, "_code_cicd_cache", None)
        monkeypatch.setattr(connector_main, "_code_cicd_cache_loaded", False)
        monkeypatch.setattr(connector_main, "scan_code_and_cicd", forbid_scan)

        r_restart = client.get("/api/cicd-posture")
        assert r_restart.status_code == 200
        restarted = r_restart.json()
        assert restarted["status"] == "scanned"
        assert restarted["refresh_in_progress"] is False
        assert restarted["repositories"] == [{"full_name": "acme/ai-api", "provider": "github"}]
        assert restarted["telemetry"]["status"] == "ok"

        # Background crash survival + token scrubbing + lock release.
        monkeypatch.setenv("GITHUB_TOKEN", "ghp_PLANTED_BG_CRASH_TOKEN_999")

        def crash_scan() -> dict[str, Any]:
            raise RuntimeError("bg boom ghp_PLANTED_BG_CRASH_TOKEN_999")

        monkeypatch.setattr(connector_main, "scan_code_and_cicd", crash_scan)
        r_crash = client.post("/api/cicd-posture/refresh")
        assert r_crash.status_code == 200
        assert r_crash.json() == {"status": "started"}
        assert connector_main._code_cicd_thread is not None
        connector_main._code_cicd_thread.join(timeout=5.0)

        r_after_crash = client.get("/api/cicd-posture")
        err_body = r_after_crash.json()
        assert err_body["status"] == "error"
        assert err_body["refresh_in_progress"] is False
        assert err_body["telemetry"]["status"] == "error"
        assert "ghp_PLANTED_BG_CRASH_TOKEN_999" not in json.dumps(err_body)


def test_cloud_scan_does_not_block_on_code_cicd_and_triggers_refresh_only_when_stale(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    monkeypatch.setattr(connector_main, "DEFAULT_DATA_DIR", tmp_path)
    monkeypatch.setattr(connector_main, "_code_cicd_cache", None)
    monkeypatch.setattr(connector_main, "_code_cicd_cache_loaded", False)
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    _stub_azure_collectors(monkeypatch, sample_config, sample_identity)
    monkeypatch.setattr(connector_main, "_live_posture", None)
    monkeypatch.setattr(connector_main, "_last_platform", None)

    monkeypatch.setenv("CONNECTOR_GITHUB_ORGS", "acme")
    started_evt = threading.Event()
    release_evt = threading.Event()

    def slow_scm_scan() -> dict[str, Any]:
        started_evt.set()
        assert release_evt.wait(timeout=5.0)
        return {
            "status": "scanned",
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "repositories": [{"full_name": "acme/svc", "provider": "github"}],
            "findings": [],
            "summary": {
                "repositories": 1,
                "ai_repositories": 0,
                "pipelines": 0,
                "iac_declarations": 0,
                "findings_by_rule": {},
                "high_findings": 0,
            },
            "errors": [],
            "notes": [],
        }

    monkeypatch.setattr(connector_main, "scan_code_and_cicd", slow_scm_scan)
    connector_main.app.state.history_store = ScanHistoryStore(db_path=tmp_path / "decoupled_hist.sqlite3")
    try:
        # 1) Empty cache: cloud scan returns immediately WITHOUT waiting on release_evt!
        summary1 = connector_main.execute_live_scan(cloud="azure")
        assert all(t.get("stage") != "code_cicd" for t in summary1.collector_telemetry)
        assert started_evt.wait(timeout=5.0)
        release_evt.set()
        assert connector_main._code_cicd_thread is not None
        connector_main._code_cicd_thread.join(timeout=5.0)

        # 2) Fresh cache (< SCM_REFRESH_HOURS): cloud scan does NOT trigger refresh.
        refresh_calls = {"count": 0}

        def spy_refresh() -> dict[str, Any]:
            refresh_calls["count"] += 1
            return {"status": "started"}

        monkeypatch.setattr(connector_main, "refresh_code_and_cicd", spy_refresh)
        connector_main.execute_live_scan(cloud="azure")
        assert refresh_calls["count"] == 0

        # 3) Stale cache (> SCM_REFRESH_HOURS): cloud scan DOES trigger background refresh.
        stale_ts = (datetime.now(timezone.utc) - timedelta(hours=25)).isoformat()
        connector_main._code_cicd_cache["scanned_at"] = stale_ts
        connector_main.execute_live_scan(cloud="azure")
        assert refresh_calls["count"] == 1
    finally:
        release_evt.set()
        if getattr(connector_main, "_code_cicd_thread", None) is not None:
            connector_main._code_cicd_thread.join(timeout=5.0)
        connector_main.app.state.history_store = None


# ---------------------------------------------------------------------------
# Review Item 3: Slim PostureSummary.code_and_cicd in history & /api/posture
# ---------------------------------------------------------------------------


def test_posture_summary_and_api_posture_store_only_slim_code_and_cicd(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    expected_keys = {"status", "scanned_at", "summary", "refresh_in_progress"}
    full_cached = {
        "status": "scanned",
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "repositories": [{"full_name": "acme/agent-app", "provider": "github", "ai_sdks": ["openai"]}],
        "findings": [{"rule_id": "CICD2-AI-SECRET-IN-PIPELINE", "severity": "high", "repo": "acme/agent-app"}],
        "summary": {
            "repositories": 1,
            "ai_repositories": 1,
            "pipelines": 1,
            "iac_declarations": 1,
            "findings_by_rule": {"CICD2-AI-SECRET-IN-PIPELINE": 1},
            "high_findings": 1,
        },
        "errors": [],
        "notes": ["secret names unavailable"],
        "telemetry": {"stage": "code_cicd", "status": "ok"},
    }

    # 1) Direct model validation strips full payload down to the 4 slim keys.
    direct = PostureSummary(
        scanned_at="2026-12-18T10:00:00+00:00",
        subscription_id="sub-1",
        resource_group="rg-1",
        location="eastus",
        identity=sample_identity,
        org_risk_score=0,
        total_workloads=0,
        native_count=0,
        shadow_count=0,
        agent_count=0,
        multi_agent_count=0,
        safe_count=0,
        risky_count=0,
        total_tokens_24h=0,
        external_egress_bytes_24h=0,
        code_and_cicd=copy.deepcopy(full_cached),
    )
    assert set(direct.code_and_cicd.keys()) == expected_keys
    assert "repositories" not in direct.code_and_cicd
    assert "findings" not in direct.code_and_cicd

    # 2) Live scan, persisted history snapshot, and /api/posture keep only the slim 4-key dict,
    #    while /api/cicd-posture serves full repositories and findings.
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    _stub_azure_collectors(monkeypatch, sample_config, sample_identity)
    monkeypatch.setattr(connector_main, "_live_posture", None)
    monkeypatch.setattr(connector_main, "_last_platform", None)
    _stamp_valid_cache(monkeypatch, full_cached)
    monkeypatch.setattr(connector_main, "_code_cicd_cache", copy.deepcopy(full_cached))
    monkeypatch.setattr(connector_main, "_code_cicd_cache_loaded", True)

    store = ScanHistoryStore(db_path=tmp_path / "slim_hist.sqlite3")
    connector_main.app.state.history_store = store
    try:
        summary = connector_main.execute_live_scan(cloud="azure")
        assert set(summary.code_and_cicd.keys()) == expected_keys
        assert summary.code_and_cicd["status"] == "scanned"
        assert summary.code_and_cicd["summary"]["repositories"] == 1
        assert summary.code_and_cicd["refresh_in_progress"] is False

        latest = store.get_latest_two()
        assert latest
        persisted_cicd = latest[0][1].code_and_cicd
        assert set(persisted_cicd.keys()) == expected_keys
        assert "repositories" not in persisted_cicd
        assert "findings" not in persisted_cicd

        with TestClient(connector_main.app) as client:
            r_posture = client.get("/api/posture")
            assert r_posture.status_code == 200
            posture_cicd = r_posture.json()["code_and_cicd"]
            assert set(posture_cicd.keys()) == expected_keys
            assert "repositories" not in posture_cicd
            assert "findings" not in posture_cicd

            r_detail = client.get("/api/cicd-posture")
            assert r_detail.status_code == 200
            detail = r_detail.json()
            assert detail["repositories"] == full_cached["repositories"]
            assert detail["findings"] == full_cached["findings"]
            assert detail["refresh_in_progress"] is False
    finally:
        connector_main.app.state.history_store = None









def test_cached_code_cicd_is_not_served_after_scm_config_changes(monkeypatch: pytest.MonkeyPatch) -> None:
    from collectors.code_cicd import config_fingerprint

    monkeypatch.setenv("CONNECTOR_GITHUB_ORGS", "acme")
    cached = connector_main.empty_code_cicd_result(status="scanned")
    cached["config_fingerprint"] = config_fingerprint(connector_config.SCMConfig.from_env())
    monkeypatch.setattr(connector_main, "_code_cicd_cache", cached)
    monkeypatch.setattr(connector_main, "_code_cicd_cache_loaded", True)
    assert connector_main._get_cached_code_cicd() is not None

    monkeypatch.setenv("CONNECTOR_GITHUB_ORGS", "other-org")
    assert connector_main._get_cached_code_cicd() is None
    monkeypatch.delenv("CONNECTOR_GITHUB_ORGS")
    assert connector_main._get_cached_code_cicd() is None


def test_config_fingerprint_ignores_tokens() -> None:
    from collectors.code_cicd import config_fingerprint

    a = connector_config.SCMConfig(github_orgs=("acme",), github_token="tok-one")
    b = connector_config.SCMConfig(github_orgs=("acme",), github_token="tok-two")
    assert config_fingerprint(a) == config_fingerprint(b)
    assert "tok-one" not in config_fingerprint(a)


def test_rate_limited_provider_skips_its_remaining_orgs() -> None:
    from collectors.code_cicd import scan_code_and_cicd

    called: list[str] = []

    def fake_github(org: str, token: str, **_kw: Any) -> dict[str, Any]:
        called.append(org)
        return {"provider": "github", "org": org, "repos": [], "truncated": True, "notes": [],
                "errors": [{"scope": "rate_limit", "status": 429, "message": "rate limit exhausted"}]}

    cfg = connector_config.SCMConfig(github_orgs=("one", "two", "three"), github_token="t")
    out = scan_code_and_cicd(cfg, fetchers={"github": fake_github})
    assert called == ["one"]
    assert any(e["scope"] == "rate_limit" and e["org"] == "two" for e in out["errors"])


def test_persist_code_cicd_cache_survives_unserializable_payload(tmp_path: Any) -> None:
    connector_main._persist_code_cicd_cache({"bad": {1, 2}})
    data_dir = connector_main._code_cicd_cache_file().parent
    leftovers = list(data_dir.glob(".code_cicd_latest.*.tmp")) if data_dir.exists() else []
    assert leftovers == []


def test_on_repo_error_message_never_carries_exception_text() -> None:
    from collectors.scm.base import finalize_repo_snapshot

    def boom(_snap: dict[str, Any]) -> dict[str, Any]:
        raise ValueError("invalid literal for int(): 'sk-PLANTED-FILE-TEXT'")

    errors: list[dict[str, Any]] = []
    snap = {"full_name": "acme/app", "files": [{"path": "a", "text": "x"}], "errors": []}
    finalize_repo_snapshot(snap, on_repo=boom, errors=errors, secrets=())
    assert "sk-PLANTED-FILE-TEXT" not in json.dumps(errors)


def test_only_invalid_org_names_still_count_as_configured_so_errors_surface(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CONNECTOR_GITHUB_ORGS", "../evil")
    assert connector_config.is_scm_configured() is True
