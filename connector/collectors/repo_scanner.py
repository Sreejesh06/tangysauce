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
import time
from typing import Any
from urllib.parse import quote, urlparse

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
    "azurerm_bot_channels_registration": "microsoft.botservice/botservices",
    "azurerm_bot_service_azure_bot": "microsoft.botservice/botservices",
    "azurerm_logic_app_workflow": "microsoft.logic/workflows",
    "azurerm_databricks_workspace": "microsoft.databricks/workspaces",
    "azurerm_synapse_workspace": "microsoft.synapse/workspaces",
    "azurerm_container_group": "microsoft.containerinstance/containergroups",
    "azurerm_purview_account": "microsoft.purview/accounts",
    "google_vertex_ai_endpoint": "aiplatform.googleapis.com/Endpoint",
    "google_cloud_run_v2_service": "run.googleapis.com/Service",
    "google_cloudfunctions2_function": "cloudfunctions.googleapis.com/Function",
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


_BICEP_RESOURCE_HEADER_RE = re.compile(
    r"^\s*resource\s+([A-Za-z_][A-Za-z0-9_]*)\s+'([^'@]+)@[^']+'\s*(?:existing\s*)?="
)
_BICEP_NAME_RE = re.compile(r"^\s*name\s*:\s*'([^']+)'")
_REMOTE_IAC_CACHE: dict[tuple[str, str], tuple[float, dict[str, dict[str, str]]]] = {}
_REMOTE_IAC_TTL_SECONDS = 900.0


def _build_name_regex(template_name: str) -> str:
    parts = re.split(r"\$\{[^}]+\}", template_name)
    escaped = "[A-Za-z0-9-]+".join(re.escape(p) for p in parts)
    return f"^{escaped}$"


def parse_bicep_text(text: str, rel_path: str) -> dict[str, dict[str, str]]:
    """Extract Azure resource declarations from Bicep source text."""
    declarations: dict[str, dict[str, str]] = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        m = _BICEP_RESOURCE_HEADER_RE.match(line)
        if not m:
            i += 1
            continue

        symbol = m.group(1)
        rtype = m.group(2)
        start_line = i + 1

        brace_depth = line.count("{") - line.count("}")
        block_lines = [line]
        j = i + 1
        while j < len(lines) and (brace_depth > 0 or "{" not in "".join(block_lines)):
            nxt = lines[j]
            block_lines.append(nxt)
            brace_depth += nxt.count("{") - nxt.count("}")
            j += 1

        template_name = ""
        for blk_line in block_lines[1:]:
            nm = _BICEP_NAME_RE.match(blk_line)
            if nm:
                template_name = nm.group(1)
                break

        if template_name:
            declarations[template_name] = {
                "symbol": symbol,
                "resource_type": rtype.lower(),
                "template_name": template_name,
                "name_pattern": _build_name_regex(template_name),
                "source": f"{rel_path}:{start_line}",
                "bicep_file": rel_path,
                "iac_format": "bicep",
            }
        i = max(j, i + 1)
    return declarations


def parse_arm_template_json(text: str, rel_path: str) -> dict[str, dict[str, str]]:
    """Extract Azure resource declarations from ARM deploymentTemplate JSON."""
    declarations: dict[str, dict[str, str]] = {}
    try:
        raw = json.loads(text)
    except ValueError:
        return declarations
    if not isinstance(raw, dict):
        return declarations
    schema = str(raw.get("$schema") or "").lower()
    resources = raw.get("resources")
    if "deploymenttemplate" not in schema or not isinstance(resources, list):
        return declarations

    def _walk_arm_resources(res_list: list[Any], idx_prefix: str = "") -> None:
        for idx, res in enumerate(res_list):
            if not isinstance(res, dict):
                continue
            rtype = str(res.get("type") or "").strip().lower()
            raw_name = str(res.get("name") or "").strip()
            if rtype and raw_name and not raw_name.startswith("["):
                short_name = raw_name.rsplit("/", 1)[-1]
                declarations[short_name] = {
                    "symbol": f"arm_{idx_prefix}{idx}",
                    "resource_type": rtype,
                    "template_name": short_name,
                    "name_pattern": _build_name_regex(short_name),
                    "source": f"{rel_path}:arm[{idx_prefix}{idx}]",
                    "bicep_file": rel_path,
                    "iac_format": "arm_template",
                }
            nested = res.get("resources")
            if isinstance(nested, list):
                _walk_arm_resources(nested, f"{idx_prefix}{idx}.")

    _walk_arm_resources(resources)
    return declarations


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


def _extract_declarations_from_text(path: str, content: str, source_prefix: str) -> dict[str, dict[str, str]]:
    rel = f"{source_prefix}:{path}"
    low = path.lower()
    if low.endswith(".tf"):
        return parse_terraform_hcl(content, rel)
    if low.endswith(".tf.json"):
        return parse_terraform_json(content, rel)
    if low.endswith(".bicep"):
        return parse_bicep_text(content, rel)
    if low.endswith(".json"):
        return parse_arm_template_json(content, rel)
    return {}


def _is_scannable_repo_path(path: str) -> bool:
    low = path.lower()
    fname = low.rsplit("/", 1)[-1]
    return (
        fname in ("requirements.txt", "pyproject.toml", "package.json", "dockerfile")
        or fname.startswith("dockerfile.")
        or low.endswith((".tf", ".tf.json", ".bicep", ".json"))
    )


def _scan_github_repos(repos_csv: str, token: str) -> list[dict[str, Any]]:
    """Optionally inspect GitHub repo manifest & IaC files (`requirements.txt`, `.tf`, `.bicep`, ARM JSON)."""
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
                    if item.get("type") == "blob" and _is_scannable_repo_path(str(item.get("path") or ""))
                ][:25]
                repo_sdks: set[str] = set()
                repo_decls: dict[str, dict[str, str]] = {}
                tf_count = 0
                bicep_count = 0
                arm_count = 0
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
                    decls = _extract_declarations_from_text(p, content, full_name)
                    repo_decls.update(decls)
                    if p.lower().endswith((".tf", ".tf.json")):
                        tf_count += len(decls)
                    elif p.lower().endswith(".bicep"):
                        bicep_count += len(decls) or content.count("resource ")
                    elif p.lower().endswith(".json"):
                        arm_count += len(decls)
                findings.append(
                    {
                        "repo": full_name,
                        "source": "github_api",
                        "files_scanned": len(target_paths),
                        "ai_sdks": sorted(repo_sdks),
                        "terraform_resources": tf_count,
                        "bicep_resources": bicep_count,
                        "arm_resources": arm_count,
                        "remote_declarations": repo_decls,
                    }
                )
            except Exception:
                continue
    return findings


def _parse_ado_repo_spec(raw: str) -> tuple[str, str, str] | None:
    """Parse `org/project/repo` or `https://dev.azure.com/{org}/{project}/_git/{repo}`."""
    text = raw.strip().rstrip("/")
    if not text:
        return None
    if text.startswith("https://") or text.startswith("http://"):
        parsed = urlparse(text)
        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) >= 4 and parts[2] == "_git":
            return parts[0], parts[1], parts[3]
        return None
    parts = [p.strip() for p in text.split("/") if p.strip()]
    if len(parts) == 3:
        return parts[0], parts[1], parts[2]
    return None


def _scan_azure_devops_repos(ado_repos_csv: str, pat: str, bearer_token: str) -> list[dict[str, Any]]:
    """Read-only scan of Azure DevOps Git repos for AI SDK manifests and IaC declarations."""
    findings: list[dict[str, Any]] = []
    if not ado_repos_csv.strip():
        return findings

    headers: dict[str, str] = {"Accept": "application/json"}
    if bearer_token:
        headers["Authorization"] = f"Bearer {bearer_token}"
    elif pat:
        b64 = base64.b64encode(f":{pat}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {b64}"

    specs = [s for item in ado_repos_csv.split(",") if (s := _parse_ado_repo_spec(item)) is not None]
    if not specs:
        return findings

    with httpx.Client(timeout=12.0, headers=headers) as client:
        for org, project, repo in specs[:10]:
            label = f"{org}/{project}/{repo}"
            try:
                list_url = (
                    f"https://dev.azure.com/{quote(org)}/{quote(project)}/_apis/git/repositories/"
                    f"{quote(repo)}/items?recursionLevel=Full&api-version=7.1"
                )
                list_resp = client.get(list_url)
                if list_resp.status_code != 200:
                    continue
                items = (list_resp.json() or {}).get("value") or []
                target_paths = [
                    str(it.get("path") or "")
                    for it in items
                    if not it.get("isFolder") and _is_scannable_repo_path(str(it.get("path") or ""))
                ][:25]

                repo_sdks: set[str] = set()
                repo_decls: dict[str, dict[str, str]] = {}
                tf_count = 0
                bicep_count = 0
                arm_count = 0
                for path in target_paths:
                    item_url = (
                        f"https://dev.azure.com/{quote(org)}/{quote(project)}/_apis/git/repositories/"
                        f"{quote(repo)}/items?path={quote(path)}&includeContent=true&api-version=7.1"
                    )
                    c_resp = client.get(item_url)
                    if c_resp.status_code != 200:
                        continue
                    try:
                        c_json = c_resp.json()
                        content = str(c_json.get("content") or "") if isinstance(c_json, dict) else ""
                    except ValueError:
                        content = str(getattr(c_resp, "text", "") or "")
                    if not content:
                        continue
                    repo_sdks.update(_detect_sdk_tokens(content))
                    decls = _extract_declarations_from_text(path.lstrip("/"), content, label)
                    repo_decls.update(decls)
                    if path.lower().endswith((".tf", ".tf.json")):
                        tf_count += len(decls)
                    elif path.lower().endswith(".bicep"):
                        bicep_count += len(decls) or content.count("resource ")
                    elif path.lower().endswith(".json"):
                        arm_count += len(decls)

                findings.append(
                    {
                        "repo": label,
                        "source": "azure_devops_api",
                        "files_scanned": len(target_paths),
                        "ai_sdks": sorted(repo_sdks),
                        "terraform_resources": tf_count,
                        "bicep_resources": bicep_count,
                        "arm_resources": arm_count,
                        "remote_declarations": repo_decls,
                    }
                )
            except Exception:
                continue
    return findings


def discover_remote_iac_declarations(*, force_refresh: bool = False) -> dict[str, dict[str, str]]:
    """Return cached (15m TTL) remote IaC declarations from configured GitHub/Azure DevOps repos."""
    gh_csv = os.getenv("CONNECTOR_GITHUB_REPOS", "").strip()
    ado_csv = os.getenv("CONNECTOR_ADO_REPOS", "").strip()
    if not gh_csv and not ado_csv:
        return {}

    cache_key = (gh_csv, ado_csv)
    now_mono = time.monotonic()
    if not force_refresh:
        cached = _REMOTE_IAC_CACHE.get(cache_key)
        if cached and (now_mono - cached[0]) < _REMOTE_IAC_TTL_SECONDS:
            return dict(cached[1])

    decls: dict[str, dict[str, str]] = {}
    if gh_csv:
        for repo_res in _scan_github_repos(gh_csv, os.getenv("GITHUB_TOKEN", "").strip()):
            decls.update(repo_res.get("remote_declarations") or {})
    if ado_csv:
        for repo_res in _scan_azure_devops_repos(
            ado_csv,
            os.getenv("ADO_PAT", "").strip(),
            os.getenv("ADO_BEARER_TOKEN", "").strip(),
        ):
            decls.update(repo_res.get("remote_declarations") or {})
    _REMOTE_IAC_CACHE[cache_key] = (now_mono, decls)
    return dict(decls)


def scan_repository_ai_inventory(root_dir: Path = ROOT_DIR) -> dict[str, Any]:
    """Scan local workspace (and optional GitHub/Azure DevOps repos) for AI SDKs and IaC."""
    base = Path(root_dir)
    sdk_files: list[dict[str, Any]] = []
    all_sdks: set[str] = set()
    bicep_files: list[str] = []
    terraform_files: list[str] = []
    arm_templates: list[str] = []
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
                elif fname.endswith(".json") and fname not in ("package.json", "package-lock.json", "tsconfig.json"):
                    try:
                        text = fpath.read_text(encoding="utf-8", errors="ignore")
                        if parse_arm_template_json(text, rel):
                            arm_templates.append(rel)
                    except OSError:
                        pass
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

    ado_repos_env = os.getenv("CONNECTOR_ADO_REPOS", "").strip()
    ado_pat = os.getenv("ADO_PAT", "").strip()
    ado_bearer = os.getenv("ADO_BEARER_TOKEN", "").strip()
    ado_repos = _scan_azure_devops_repos(ado_repos_env, ado_pat, ado_bearer) if ado_repos_env else []

    remote_decls: dict[str, dict[str, str]] = {}
    for repo_res in (*github_repos, *ado_repos):
        all_sdks.update(repo_res.get("ai_sdks") or [])
        remote_decls.update(repo_res.get("remote_declarations") or {})

    if gh_repos_env or ado_repos_env:
        _REMOTE_IAC_CACHE[(gh_repos_env, ado_repos_env)] = (time.monotonic(), remote_decls)

    sanitized_gh = [{k: v for k, v in r.items() if k != "remote_declarations"} for r in github_repos]
    sanitized_ado = [{k: v for k, v in r.items() if k != "remote_declarations"} for r in ado_repos]

    return {
        "status": "scanned",
        "root_dir": str(base.name),
        "ai_sdks_detected": sorted(all_sdks),
        "dependency_manifests_with_ai": sdk_files[:100],
        "bicep_files_count": len(bicep_files),
        "terraform_files_count": len(terraform_files),
        "arm_templates_count": len(arm_templates),
        "terraform_declarations_count": len(tf_decls),
        "remote_iac_declarations_count": len(remote_decls),
        "dockerfiles_count": len(dockerfiles),
        "github_repos_scanned": sanitized_gh,
        "ado_repos_scanned": sanitized_ado,
    }
