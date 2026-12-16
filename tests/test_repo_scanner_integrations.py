"""Offline unit tests for Bicep/ARM/Terraform IaC parsing, GitHub/ADO repo scanning, TTL caching, and capability boundaries."""

from __future__ import annotations

import base64
import json

import collectors.repo_scanner as repo_scanner
import registry_store
from normalizer import build_capabilities_report
from conftest import FAKE_SUBSCRIPTION_ID


def test_bicep_arm_and_terraform_hcl_json_parsers():
    bicep_src = """
    resource foundry 'Microsoft.CognitiveServices/accounts@2025-06-01' = {
      name: 'foundry-aispm-${suffix}'
      location: location
    }
    """
    bicep_decls = repo_scanner.parse_bicep_text(bicep_src, "infra/main.bicep")
    assert "foundry-aispm-${suffix}" in bicep_decls
    assert bicep_decls["foundry-aispm-${suffix}"]["resource_type"] == "microsoft.cognitiveservices/accounts"

    arm_json = json.dumps(
        {
            "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
            "resources": [
                {"type": "Microsoft.BotService/botServices", "name": "bot-support-prod"},
                {"type": "Microsoft.Purview/accounts", "name": "purview-gov-prod"},
            ],
        }
    )
    arm_decls = repo_scanner.parse_arm_template_json(arm_json, "infra/template.json")
    assert arm_decls["bot-support-prod"]["resource_type"] == "microsoft.botservice/botservices"
    assert arm_decls["purview-gov-prod"]["resource_type"] == "microsoft.purview/accounts"

    tf_hcl = """
    resource "azurerm_cognitive_account" "aoai" {
      name     = "aoai-tf-prod"
      location = "eastus2"
    }
    resource "google_cloud_run_v2_service" "agent" {
      name     = "run-gemini-tf"
      location = "us-central1"
    }
    """
    hcl_decls = repo_scanner.parse_terraform_hcl(tf_hcl, "infra/main.tf")
    assert hcl_decls["aoai-tf-prod"]["resource_type"] == "microsoft.cognitiveservices/accounts"
    assert hcl_decls["run-gemini-tf"]["resource_type"].lower() == "run.googleapis.com/service"

    tf_json = json.dumps(
        {
            "resource": {
                "azurerm_key_vault": {"kv": {"name": "kv-tf-json"}},
            },
            "resource_changes": [
                {"type": "google_vertex_ai_endpoint", "name": "ep", "change": {"after": {"name": "vertex-ep-plan"}}}
            ],
        }
    )
    json_decls = repo_scanner.parse_terraform_json(tf_json, "infra/plan.tf.json")
    assert json_decls["kv-tf-json"]["resource_type"] == "microsoft.keyvault/vaults"
    assert json_decls["vertex-ep-plan"]["resource_type"].lower() == "aiplatform.googleapis.com/endpoint"


def test_github_and_azure_devops_repo_scanners_and_ttl_cache(monkeypatch, tmp_path):
    repo_scanner._REMOTE_IAC_CACHE.clear()
    calls: list[str] = []

    class FakeResp:
        def __init__(self, status_code: int, payload: dict):
            self.status_code = status_code
            self._payload = payload
            self.text = json.dumps(payload)

        def json(self):
            return self._payload

    class FakeClient:
        def __init__(self, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def get(self, url, **_kwargs):
            calls.append(url)
            if "api.github.com/repos/org/ai-repo/git/trees" in url:
                return FakeResp(
                    200,
                    {
                        "tree": [
                            {"type": "blob", "path": "requirements.txt"},
                            {"type": "blob", "path": "infra/ai.tf"},
                        ]
                    },
                )
            if "api.github.com/repos/org/ai-repo/contents/requirements.txt" in url:
                b64 = base64.b64encode(b"openai>=1.0\nlangchain>=0.3\n").decode("ascii")
                return FakeResp(200, {"content": b64})
            if "api.github.com/repos/org/ai-repo/contents/infra/ai.tf" in url:
                tf = 'resource "azurerm_cognitive_account" "gh_aoai" {\n  name = "aoai-from-github"\n}\n'
                return FakeResp(200, {"content": base64.b64encode(tf.encode("utf-8")).decode("ascii")})
            if "dev.azure.com/myorg/myproj/_apis/git/repositories/infra-repo/items?recursionLevel=Full" in url:
                return FakeResp(
                    200,
                    {
                        "value": [
                            {"path": "/infra/ado.bicep", "isFolder": False},
                            {"path": "/app/pyproject.toml", "isFolder": False},
                        ]
                    },
                )
            if "path=/infra/ado.bicep" in url:
                bicep = "resource adoKv 'Microsoft.KeyVault/vaults@2023-07-01' = {\n  name: 'kv-from-ado'\n}\n"
                return FakeResp(200, {"content": bicep})
            if "path=/app/pyproject.toml" in url:
                return FakeResp(200, {"content": 'dependencies = ["google-genai", "anthropic"]\n'})
            return FakeResp(404, {})

    monkeypatch.setattr(repo_scanner.httpx, "Client", FakeClient)
    monkeypatch.setenv("CONNECTOR_GITHUB_REPOS", "org/ai-repo")
    monkeypatch.setenv("CONNECTOR_ADO_REPOS", "https://dev.azure.com/myorg/myproj/_git/infra-repo")
    monkeypatch.setenv("ADO_PAT", "synthetic-pat-token")

    first = repo_scanner.discover_remote_iac_declarations(force_refresh=True)
    assert first["aoai-from-github"]["source"].startswith("org/ai-repo:infra/ai.tf")
    assert first["kv-from-ado"]["source"].startswith("myorg/myproj/infra-repo:infra/ado.bicep")
    call_count_after_first = len(calls)

    # Second call within 15m TTL must hit cache without HTTP requests
    second = repo_scanner.discover_remote_iac_declarations()
    assert second == first
    assert len(calls) == call_count_after_first

    # Local + remote merge in registry_store.discover_iac_declarations()
    local_bicep = tmp_path / "infra" / "main.bicep"
    local_bicep.parent.mkdir(parents=True, exist_ok=True)
    local_bicep.write_text(
        "resource localSearch 'Microsoft.Search/searchServices@2024-06-01-preview' = {\n  name: 'srch-local'\n}\n",
        encoding="utf-8",
    )
    merged = registry_store.discover_iac_declarations(root_dir=tmp_path)
    assert "srch-local" in merged
    assert "aoai-from-github" in merged
    assert "kv-from-ado" in merged

    inv = repo_scanner.scan_repository_ai_inventory(root_dir=tmp_path)
    assert inv["github_repos_scanned"][0]["ai_sdks"] == ["langchain", "openai"]
    assert inv["ado_repos_scanned"][0]["ai_sdks"] == ["anthropic", "google-genai"]


def test_capabilities_report_documents_out_of_scope_above_reader(sample_config, sample_identity):
    from analyzer.benchmark_engine import build_posture_summary

    summary = build_posture_summary(sample_config, sample_identity, [])
    caps = build_capabilities_report(summary)
    surfaces = {item["surface"] for item in caps.out_of_scope_above_reader}
    assert any("Copilot Studio" in s for s in surfaces)
    assert any("Purview DSPM" in s for s in surfaces)
    assert any("GKE Pod" in s for s in surfaces)
    assert any("Gemini for Google Workspace" in s for s in surfaces)
    assert summary.subscription_id == FAKE_SUBSCRIPTION_ID
