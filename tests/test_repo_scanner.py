from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

import registry_store
from collectors import repo_scanner
from collectors.repo_scanner import discover_terraform_declarations, scan_repository_ai_inventory
from registry_store import (
    discover_iac_declarations,
    match_iac_declaration,
    parse_terraform_hcl,
    parse_terraform_json,
)

SECRET = "sk-THIS-IS-A-FAKE-SECRET-VALUE-123"

TF_MAIN = """
resource "azurerm_cognitive_account" "aoai" {
  name                = "aoai-lab-${var.suffix}"
  location            = "eastus"
  kind                = "OpenAI"
  tags = {
    owner = "team-ai"
  }
}

resource "azurerm_cognitive_deployment" "chat" {
  name                 = "gpt-4o-mini"
  cognitive_account_id = azurerm_cognitive_account.aoai.id
  model {
    format  = "OpenAI"
    name    = "gpt-4o-mini"
    version = "2024-07-18"
  }
}
"""

DEMO_KEYS = {
    "status",
    "root_dir",
    "ai_sdks_detected",
    "dependency_manifests_with_ai",
    "bicep_files_count",
    "terraform_files_count",
    "terraform_declarations_count",
    "dockerfiles_count",
    "github_repos_scanned",
}


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture()
def fake_repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    _write(
        root / "requirements.txt",
        "# deps\nopenai>=1.40\nazure-ai-projects==1.0.0b5\nlangchain-openai\nrequests\n-r other.txt\n",
    )
    _write(
        root / "web" / "package.json",
        json.dumps({"name": "web", "dependencies": {"@azure/openai": "^2.0.0", "react": "18"}}),
    )
    _write(
        root / "Dockerfile",
        "FROM python:3.12-slim\n"
        f"ENV OPENAI_API_KEY={SECRET}\n"
        "RUN pip install --no-cache-dir \\\n    anthropic==0.40 fastapi\n"
        "RUN pip install -r requirements.txt\n",
    )
    _write(root / "infra" / "main.tf", TF_MAIN)
    _write(root / "app" / "agent.py", "import os\nfrom azure.ai.inference import ChatCompletionsClient\n")
    _write(root / "app" / "notes.py", "# import torch is just a comment\nx = 'import vllm'\n")
    # Must be skipped entirely.
    _write(root / "node_modules" / "evil" / "package.json", json.dumps({"dependencies": {"@anthropic-ai/sdk": "1"}}))
    _write(root / "node_modules" / "evil" / "index.js", "require('groq-sdk')\n")
    _write(root / ".venv" / "lib" / "requirements.txt", "vllm\n")
    _write(root / ".git" / "requirements.txt", "dspy\n")
    _write(root / "build" / "main.tf", 'resource "azurerm_key_vault" "kv" {\n  name = "kv-build"\n}\n')
    return root


def test_scan_detects_sdks_and_iac(fake_repo: Path) -> None:
    result = scan_repository_ai_inventory(fake_repo)

    assert DEMO_KEYS <= set(result)
    assert result["status"] == "scanned"
    assert result["root_dir"] == "repo"
    sdks = set(result["ai_sdks_detected"])
    assert {"openai", "azure-ai-projects", "langchain", "@azure/openai", "anthropic", "azure-ai-inference"} <= sdks
    # node_modules / .venv / .git contents are never scanned.
    assert not sdks & {"groq", "vllm", "dspy", "torch"}
    assert "@azure/openai" in result["ai_packages_detected"]
    assert "langchain-openai" in result["ai_packages_detected"]

    files = {m["file"]: m for m in result["dependency_manifests_with_ai"]}
    assert set(files) == {"requirements.txt", "web/package.json", "Dockerfile"}
    assert files["Dockerfile"]["sdks"] == ["anthropic"]
    assert files["web/package.json"]["kind"] == "package_json"
    assert [s["file"] for s in result["source_files_with_ai"]] == ["app/agent.py"]

    assert result["dockerfiles_count"] == 1
    assert result["terraform_files_count"] == 1
    assert result["terraform_declarations_count"] == 2
    decls = {d["name"]: d for d in result["iac_declarations"]}
    assert decls["aoai-lab-${var.suffix}"]["resource_type"] == "microsoft.cognitiveservices/accounts"
    assert decls["gpt-4o-mini"]["resource_type"] == "microsoft.cognitiveservices/accounts/deployments"
    assert decls["gpt-4o-mini"]["source"] == "infra/main.tf:11"
    assert result["ai_iac_declarations_count"] == 2
    assert "kv-build" not in decls


def test_scan_never_leaks_contents_or_secrets(fake_repo: Path) -> None:
    blob = json.dumps(scan_repository_ai_inventory(fake_repo))
    assert SECRET not in blob
    assert "OPENAI_API_KEY" not in blob
    assert str(fake_repo.parent) not in blob  # only relative paths


def test_scan_skips_oversize_files(tmp_path: Path) -> None:
    root = tmp_path / "big"
    _write(root / "requirements.txt", "openai\n" + "#" * (repo_scanner.MAX_FILE_BYTES + 10))
    result = scan_repository_ai_inventory(root)
    assert result["ai_sdks_detected"] == []
    assert result["files_skipped_oversize"] == 1


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks unsupported")
def test_scan_does_not_follow_symlinks_outside_root(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    _write(outside / "requirements.txt", "vllm\n")
    root = tmp_path / "repo"
    root.mkdir()
    try:
        os.symlink(outside / "requirements.txt", root / "requirements.txt")
        os.symlink(outside, root / "linked_dir", target_is_directory=True)
    except OSError:
        pytest.skip("cannot create symlinks")
    result = scan_repository_ai_inventory(root)
    assert result["ai_sdks_detected"] == []
    assert result["manifests_scanned"] == 0


def test_scan_missing_root(tmp_path: Path) -> None:
    result = scan_repository_ai_inventory(tmp_path / "nope")
    assert result["status"] == "not_found"
    assert result["ai_sdks_detected"] == []


def test_pyproject_dependencies(tmp_path: Path) -> None:
    root = tmp_path / "py"
    _write(
        root / "pyproject.toml",
        '[project]\nname = "x"\ndependencies = [\n  "semantic-kernel>=1.0",\n  "httpx",\n]\n'
        '[project.optional-dependencies]\nml = ["torch>=2", "Transformers"]\n'
        '[tool.poetry.dependencies]\npython = "^3.11"\nmcp = "^1.0"\n',
    )
    result = scan_repository_ai_inventory(root)
    assert set(result["ai_sdks_detected"]) == {"semantic-kernel", "torch", "transformers", "mcp"}


def test_terraform_json_and_plan_formats() -> None:
    tfjson = json.dumps(
        {"resource": {"azurerm_cognitive_account": {"aoai": {"name": "aoai-json"}}}}
    )
    plan = json.dumps(
        {
            "resource_changes": [
                {"type": "azurerm_search_service", "name": "srch", "change": {"after": {"name": "srch-plan"}}},
                {"type": "azurerm_key_vault", "name": "gone", "change": {"after": None}},
            ]
        }
    )
    d1 = parse_terraform_json(tfjson, "infra/main.tf.json")
    assert d1["aoai-json"]["resource_type"] == "microsoft.cognitiveservices/accounts"
    assert d1["aoai-json"]["source"] == "infra/main.tf.json:tfjson"
    d2 = parse_terraform_json(plan, "plan.json")
    assert list(d2) == ["srch-plan"]
    assert d2["srch-plan"]["resource_type"] == "microsoft.search/searchservices"
    assert parse_terraform_json("not json", "x") == {}


def test_hcl_parser_keeps_gcp_aliases() -> None:
    decls = parse_terraform_hcl(
        'resource "google_vertex_ai_endpoint" "ep" {\n  display_name = "ep-1"\n}\n', "infra/gcp.tf"
    )
    assert decls["ep-1"]["resource_type"] == "aiplatform.googleapis.com/endpoint"


def test_iac_discovery_matches_azure_terraform(tmp_path: Path) -> None:
    registry_store._IAC_DECL_CACHE.clear()
    root = tmp_path / "proj"
    _write(root / "infra" / "main.tf", TF_MAIN)
    _write(
        root / "infra" / "extra.tf.json",
        json.dumps({"resource": {"azurerm_machine_learning_workspace": {"mlw": {"name": "mlw-lab"}}}}),
    )
    decls = discover_iac_declarations(root_dir=root)
    hit = match_iac_declaration("aoai-lab-7x2k", "microsoft.cognitiveservices/accounts", decls)
    assert hit is not None and hit["symbol"] == "aoai"
    assert match_iac_declaration("mlw-lab", "microsoft.machinelearningservices/workspaces", decls) is not None

    repo_decls = discover_terraform_declarations(root)
    assert set(repo_decls) == {"aoai-lab-${var.suffix}", "gpt-4o-mini", "mlw-lab"}
    assert repo_decls["mlw-lab"]["iac_format"] == "terraform_json"
