"""
Repository & IaC Scanner (`connector/collectors/repo_scanner.py`).

Covers Drive method `R02` across `2.2` Azure, `2.5` Serverless/Containers, and `4.2` Repos:
1. Parses Terraform `.tf` and `.tf.json` files alongside Bicep/ARM templates to map
   declared Azure AI, Foundry, AML, APIM, Search, Function, Container App, Key Vault,
   and PostgreSQL resources into unified IaC declarations.
2. Scans `requirements.txt`, `pyproject.toml`, `package.json`, and `Dockerfile` files
   (locally and optionally via GitHub REST API when `CONNECTOR_GITHUB_REPOS` is set)
   to surface AI/ML SDK dependencies (`openai`, `anthropic`, `langchain`, `azure-ai-projects`,
   `torch`, `transformers`, `vllm`, `mcp`, etc.) without executing untrusted code.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import re
from typing import Any

import httpx

from config import ROOT_DIR

TERRAFORM_AZURE_TYPE_MAP: dict[str, str] = {
    "azurerm_cognitive_account": "microsoft.cognitiveservices/accounts",
    "azurerm_ai_services": "microsoft.cognitiveservices/accounts",
    "azurerm_ai_foundry": "microsoft.machinelearningservices/workspaces",
    "azurerm_ai_foundry_project": "microsoft.machinelearningservices/workspaces",
    "azurerm_cognitive_account_project": "microsoft.cognitiveservices/accounts/projects",
    "azurerm_machine_learning_workspace": "microsoft.machinelearningservices/workspaces",
    "azurerm_search_service": "microsoft.search/searchservices",
    "azurerm_container_app": "microsoft.app/containerapps",
    "azurerm_linux_function_app": "microsoft.web/sites",
    "azurerm_windows_function_app": "microsoft.web/sites",
    "azurerm_function_app": "microsoft.web/sites",
    "azurerm_linux_web_app": "microsoft.web/sites",
    "azurerm_windows_web_app": "microsoft.web/sites",
    "azurerm_api_management": "microsoft.apimanagement/service",
    "azurerm_container_registry": "microsoft.containerregistry/registries",
    "azurerm_kubernetes_cluster": "microsoft.containerservice/managedclusters",
    "azurerm_key_vault": "microsoft.keyvault/vaults",
    "azurerm_storage_account": "microsoft.storage/storageaccounts",
    "azurerm_postgresql_flexible_server": "microsoft.dbforpostgresql/flexibleservers",
    "azurerm_cosmosdb_account": "microsoft.documentdb/databaseaccounts",
    "azurerm_network_security_group": "microsoft.network/networksecuritygroups",
    "azurerm_firewall": "microsoft.network/azurefirewalls",
    "azurerm_private_endpoint": "microsoft.network/privateendpoints",
}

AI_SDK_DEPENDENCY_TOKENS: tuple[str, ...] = (
    "openai",
    "anthropic",
    "langchain",
    "langgraph",
    "crewai",
    "autogen",
    "pyautogen",
    "azure-ai-projects",
    "azure-ai-inference",
    "azure-ai-ml",
    "azure-ai-agents",
    "semantic-kernel",
    "google-genai",
    "google-cloud-aiplatform",
    "vertexai",
    "groq",
    "torch",
    "pytorch",
    "tensorflow",
    "transformers",
    "vllm",
    "diffusers",
    "sentence-transformers",
    "llama-index",
    "mcp",
    "fastmcp",
    "litellm",
    "dspy",
    "pydantic-ai",
)

_TF_RESOURCE_HEADER_RE = re.compile(
    r'^\s*resource\s+"([A-Za-z0-9_]+)"\s+"([A-Za-z0-9_-]+)"\s*\{'
)
_TF_NAME_ATTR_RE = re.compile(r'^\s*name\s*=\s*"([^"]+)"')
_SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    "logs",
    "cache",
}


def _build_name_regex(template_name: str) -> str:
    parts = re.split(r"\$\{[^}]+\}", template_name)
    escaped = "[A-Za-z0-9-]+".join(re.escape(p) for p in parts)
    return f"^{escaped}$"


def parse_terraform_hcl(text: str, rel_path: str) -> dict[str, dict[str, str]]:
    """Extract Azure resource declarations from Terraform HCL text."""
    declarations: dict[str, dict[str, str]] = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        m = _TF_RESOURCE_HEADER_RE.match(line)
        if not m:
            i += 1
            continue
        tf_type = m.group(1)
        symbol = m.group(2)
        start_line = i + 1
        arm_type = TERRAFORM_AZURE_TYPE_MAP.get(tf_type.lower(), "")

        brace_depth = line.count("{") - line.count("}")
        block_lines = [line]
        j = i + 1
        while j < len(lines) and brace_depth > 0:
            nxt = lines[j]
            block_lines.append(nxt)
            brace_depth += nxt.count("{") - nxt.count("}")
            j += 1

        if arm_type:
            res_name = ""
            for blk_line in block_lines[1:]:
                nm = _TF_NAME_ATTR_RE.match(blk_line)
                if nm:
                    res_name = nm.group(1)
                    break
            if res_name:
                declarations[res_name] = {
                    "symbol": symbol,
                    "resource_type": arm_type,
                    "template_name": res_name,
                    "name_pattern": _build_name_regex(res_name),
                    "source": f"{rel_path}:{start_line}",
                    "bicep_file": rel_path,
                    "iac_format": "terraform",
                }
        i = max(j, i + 1)
    return declarations


def parse_terraform_json(text: str, rel_path: str) -> dict[str, dict[str, str]]:
    """Extract Azure resource declarations from `.tf.json` or `terraform show -json` plans."""
    declarations: dict[str, dict[str, str]] = {}
    try:
        raw = json.loads(text)
    except ValueError:
        return declarations
    if not isinstance(raw, dict):
        return declarations

    # Format 1: standard .tf.json {"resource": {"azurerm_cognitive_account": {"sym": {"name": "..."}}}}
    res_block = raw.get("resource")
    if isinstance(res_block, dict):
        for tf_type, entries in res_block.items():
            arm_type = TERRAFORM_AZURE_TYPE_MAP.get(str(tf_type).lower(), "")
            if not arm_type or not isinstance(entries, dict):
                continue
            for symbol, cfg in entries.items():
                if isinstance(cfg, dict) and cfg.get("name"):
                    res_name = str(cfg["name"])
                    declarations[res_name] = {
                        "symbol": str(symbol),
                        "resource_type": arm_type,
                        "template_name": res_name,
                        "name_pattern": _build_name_regex(res_name),
                        "source": f"{rel_path}:tfjson",
                        "bicep_file": rel_path,
                        "iac_format": "terraform_json",
                    }

    # Format 2: terraform plan -json {"resource_changes": [...]}
    for rc in raw.get("resource_changes") or []:
        if not isinstance(rc, dict):
            continue
        tf_type = str(rc.get("type") or "").lower()
        arm_type = TERRAFORM_AZURE_TYPE_MAP.get(tf_type, "")
        if not arm_type:
            continue
        after = (rc.get("change") or {}).get("after") or {}
        res_name = str(after.get("name") or "") if isinstance(after, dict) else ""
        if res_name:
            declarations[res_name] = {
                "symbol": str(rc.get("name") or res_name),
                "resource_type": arm_type,
                "template_name": res_name,
                "name_pattern": _build_name_regex(res_name),
                "source": f"{rel_path}:plan",
                "bicep_file": rel_path,
                "iac_format": "terraform_plan",
            }
    return declarations


def discover_terraform_declarations(root_dir: Path = ROOT_DIR) -> dict[str, dict[str, str]]:
    """Scan `root_dir` for `.tf` and `.tf.json` Azure resource declarations."""
    declarations: dict[str, dict[str, str]] = {}
    base = Path(root_dir)
    if not base.is_dir():
        return declarations
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            try:
                rel = str(fpath.relative_to(base))
            except ValueError:
                rel = str(fpath)
            if fname.endswith(".tf"):
                try:
                    declarations.update(parse_terraform_hcl(fpath.read_text(encoding="utf-8", errors="ignore"), rel))
                except OSError:
                    continue
            elif fname.endswith(".tf.json"):
                try:
                    declarations.update(parse_terraform_json(fpath.read_text(encoding="utf-8", errors="ignore"), rel))
                except OSError:
                    continue
    return declarations


def _detect_sdk_tokens(text: str) -> list[str]:
    low = text.lower()
    found: list[str] = []
    for tok in AI_SDK_DEPENDENCY_TOKENS:
        if re.search(rf"(?<![a-z0-9_-]){re.escape(tok)}(?![a-z0-9_-])", low):
            found.append(tok)
    return sorted(set(found))


def _scan_github_repos(repos_csv: str, token: str) -> list[dict[str, Any]]:
    """Optionally inspect GitHub repo manifest files (`requirements.txt`, `package.json`, `.tf`, `.bicep`)."""
    findings: list[dict[str, Any]] = []
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    repos = [r.strip() for r in repos_csv.split(",") if r.strip() and "/" in r]
    if not repos:
        return findings

    with httpx.Client(timeout=12.0, headers=headers) as client:
        for full_name in repos[:10]:
            try:
                tree_resp = client.get(f"https://api.github.com/repos/{full_name}/git/trees/HEAD?recursive=1")
                if tree_resp.status_code != 200:
                    continue
                tree = (tree_resp.json() or {}).get("tree") or []
                target_paths = [
                    str(item.get("path") or "")
                    for item in tree
                    if item.get("type") == "blob"
                    and (
                        str(item.get("path") or "").endswith(
                            ("requirements.txt", "pyproject.toml", "package.json", "Dockerfile", ".tf", ".bicep")
                        )
                    )
                ][:20]
                repo_sdks: set[str] = set()
                tf_count = 0
                bicep_count = 0
                for p in target_paths:
                    c_resp = client.get(f"https://api.github.com/repos/{full_name}/contents/{p}")
                    if c_resp.status_code != 200:
                        continue
                    c_json = c_resp.json() or {}
                    raw_b64 = str(c_json.get("content") or "")
                    if not raw_b64:
                        continue
                    content = base64.b64decode(raw_b64).decode("utf-8", errors="ignore")
                    repo_sdks.update(_detect_sdk_tokens(content))
                    if p.endswith(".tf"):
                        tf_count += len(parse_terraform_hcl(content, f"{full_name}:{p}"))
                    elif p.endswith(".bicep"):
                        bicep_count += content.count("resource ")
                findings.append(
                    {
                        "repo": full_name,
                        "source": "github_api",
                        "files_scanned": len(target_paths),
                        "ai_sdks": sorted(repo_sdks),
                        "terraform_resources": tf_count,
                        "bicep_resources": bicep_count,
                    }
                )
            except Exception:
                continue
    return findings


def scan_repository_ai_inventory(root_dir: Path = ROOT_DIR) -> dict[str, Any]:
    """Scan local workspace (and optional GitHub repos) for AI SDKs, Dockerfiles, Bicep, and Terraform."""
    base = Path(root_dir)
    sdk_files: list[dict[str, Any]] = []
    all_sdks: set[str] = set()
    bicep_files: list[str] = []
    terraform_files: list[str] = []
    dockerfiles: list[str] = []

    if base.is_dir():
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
            for fname in sorted(filenames):
                fpath = Path(dirpath) / fname
                try:
                    rel = str(fpath.relative_to(base))
                except ValueError:
                    rel = str(fpath)
                if fname.endswith(".bicep"):
                    bicep_files.append(rel)
                elif fname.endswith((".tf", ".tf.json")):
                    terraform_files.append(rel)
                elif fname == "Dockerfile" or fname.startswith("Dockerfile."):
                    dockerfiles.append(rel)

                if fname in ("requirements.txt", "pyproject.toml", "package.json", "Dockerfile") or fname.startswith(
                    "Dockerfile."
                ):
                    try:
                        text = fpath.read_text(encoding="utf-8", errors="ignore")
                    except OSError:
                        continue
                    hits = _detect_sdk_tokens(text)
                    if hits:
                        all_sdks.update(hits)
                        sdk_files.append({"file": rel, "sdks": hits})

    tf_decls = discover_terraform_declarations(base)
    gh_repos_env = os.getenv("CONNECTOR_GITHUB_REPOS", "").strip()
    gh_token = os.getenv("GITHUB_TOKEN", "").strip()
    github_repos = _scan_github_repos(gh_repos_env, gh_token) if gh_repos_env else []
    for gh in github_repos:
        all_sdks.update(gh.get("ai_sdks") or [])

    return {
        "status": "scanned",
        "root_dir": str(base.name),
        "ai_sdks_detected": sorted(all_sdks),
        "dependency_manifests_with_ai": sdk_files[:100],
        "bicep_files_count": len(bicep_files),
        "terraform_files_count": len(terraform_files),
        "terraform_declarations_count": len(tf_decls),
        "dockerfiles_count": len(dockerfiles),
        "github_repos_scanned": github_repos,
    }
