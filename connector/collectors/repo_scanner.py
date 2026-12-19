"""
Repository AI-inventory scanner (`connector/collectors/repo_scanner.py`).

Covers Drive method `R02` (Repos / IaC) for `2.2` Azure, `2.5` Serverless/Containers and `4.2` Repos:

1. Walks a local checkout and surfaces AI/ML SDK usage from dependency manifests
   (`requirements*.txt`, `pyproject.toml`, `package.json`, `Dockerfile*`) and from
   source imports (`.py`, `.js`, `.mjs`, `.cjs`, `.ts`, `.tsx`).
2. Counts Bicep / Terraform files and parses their declarations through the single
   IaC parser in `registry_store` (`parse_bicep_text`, `parse_terraform_hcl`,
   `parse_terraform_json`); there is no second Terraform parser here. ARM
   deploymentTemplate JSON is parsed by `parse_arm_template_json`.
3. Optionally reads GitHub (`CONNECTOR_GITHUB_REPOS`) and Azure DevOps
   (`CONNECTOR_ADO_REPOS`) repositories over their REST APIs for the same signals;
   remote IaC declarations are cached for 15 minutes.

Safety: files are never executed; nothing outside `root_dir` is read (symlinks that
resolve outside are skipped, directory symlinks are not followed); vendored / build
directories are pruned; files larger than `MAX_FILE_BYTES` are skipped. The result
contains only relative paths, package names and counts, never file contents.
"""

from __future__ import annotations

import base64
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import quote, urlparse

import httpx

from config import get_local_repo_path
from registry_store import parse_bicep_text, parse_terraform_hcl, parse_terraform_json

MAX_FILE_BYTES = 1024 * 1024
MAX_SOURCE_FILES = 5000
MAX_LISTED_FILES = 100

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        "dist",
        "build",
        ".terraform",
        ".next",
        "site-packages",
    }
)

# Canonical SDK tokens (DEMO-compatible) for Python distribution names. A distribution
# matches when its normalised name equals the key or starts with "<key>-".
PY_AI_PACKAGES: dict[str, str] = {
    "openai": "openai",
    "azure-openai": "openai",
    "anthropic": "anthropic",
    "langchain": "langchain",
    "langgraph": "langgraph",
    "crewai": "crewai",
    "autogen": "autogen",
    "pyautogen": "autogen",
    "autogen-agentchat": "autogen",
    "azure-ai-projects": "azure-ai-projects",
    "azure-ai-inference": "azure-ai-inference",
    "azure-ai-ml": "azure-ai-ml",
    "azure-ai-agents": "azure-ai-agents",
    "azure-ai-evaluation": "azure-ai-evaluation",
    "azure-search-documents": "azure-search-documents",
    "semantic-kernel": "semantic-kernel",
    "google-genai": "google-genai",
    "google-generativeai": "google-genai",
    "google-cloud-aiplatform": "google-cloud-aiplatform",
    "vertexai": "vertexai",
    "groq": "groq",
    "mistralai": "mistralai",
    "cohere": "cohere",
    "torch": "torch",
    "pytorch": "torch",
    "tensorflow": "tensorflow",
    "transformers": "transformers",
    "vllm": "vllm",
    "diffusers": "diffusers",
    "sentence-transformers": "sentence-transformers",
    "llama-index": "llama-index",
    "mcp": "mcp",
    "fastmcp": "fastmcp",
    "litellm": "litellm",
    "dspy": "dspy",
    "dspy-ai": "dspy",
    "pydantic-ai": "pydantic-ai",
    "openai-agents": "openai-agents",
    "claude-agent-sdk": "claude-agent-sdk",
    "google-adk": "google-adk",
    "langsmith": "langsmith",
    "langfuse": "langfuse",
    "strands-agents": "strands-agents",
    "huggingface-hub": "huggingface-hub",
    "ollama": "ollama",
    "instructor": "instructor",
    "wandb": "wandb",
    "mlflow": "mlflow",
    "agentops": "agentops",
}

# Exact npm package names; scoped families are handled by NPM_AI_SCOPES.
NPM_AI_PACKAGES: dict[str, str] = {
    "openai": "openai",
    "@azure/openai": "@azure/openai",
    "@azure/ai-projects": "azure-ai-projects",
    "@azure/ai-inference": "azure-ai-inference",
    "@azure/ai-agents": "azure-ai-agents",
    "@azure-rest/ai-inference": "azure-ai-inference",
    "@azure/search-documents": "azure-search-documents",
    "@anthropic-ai/sdk": "anthropic",
    "langchain": "langchain",
    "@langchain/langgraph": "langgraph",
    "@google/genai": "google-genai",
    "@google/generative-ai": "google-genai",
    "@google-cloud/aiplatform": "google-cloud-aiplatform",
    "@google-cloud/vertexai": "vertexai",
    "@modelcontextprotocol/sdk": "mcp",
    "@mistralai/mistralai": "mistralai",
    "cohere-ai": "cohere",
    "groq-sdk": "groq",
    "ai": "vercel-ai",
    "llamaindex": "llama-index",
    "@tensorflow/tfjs": "tensorflow",
    "@huggingface/transformers": "transformers",
    "@xenova/transformers": "transformers",
    "@openai/agents": "openai-agents",
    "@anthropic-ai/claude-agent-sdk": "claude-agent-sdk",
    "@google/adk": "google-adk",
    "@strands-agents/sdk": "strands-agents",
}
NPM_AI_SCOPES: dict[str, str] = {
    "@langchain/": "langchain",
    "@ai-sdk/": "vercel-ai",
}

# Python import roots (dotted prefixes) -> canonical token.
PY_IMPORT_MODULES: dict[str, str] = {
    "openai": "openai",
    "anthropic": "anthropic",
    "langchain": "langchain",
    "langchain_core": "langchain",
    "langchain_community": "langchain",
    "langchain_openai": "langchain",
    "langgraph": "langgraph",
    "crewai": "crewai",
    "autogen": "autogen",
    "autogen_agentchat": "autogen",
    "azure.ai.projects": "azure-ai-projects",
    "azure.ai.inference": "azure-ai-inference",
    "azure.ai.ml": "azure-ai-ml",
    "azure.ai.agents": "azure-ai-agents",
    "azure.ai.evaluation": "azure-ai-evaluation",
    "azure.search.documents": "azure-search-documents",
    "semantic_kernel": "semantic-kernel",
    "google.genai": "google-genai",
    "google.generativeai": "google-genai",
    "google.cloud.aiplatform": "google-cloud-aiplatform",
    "vertexai": "vertexai",
    "groq": "groq",
    "mistralai": "mistralai",
    "cohere": "cohere",
    "torch": "torch",
    "tensorflow": "tensorflow",
    "transformers": "transformers",
    "vllm": "vllm",
    "diffusers": "diffusers",
    "sentence_transformers": "sentence-transformers",
    "llama_index": "llama-index",
    "mcp": "mcp",
    "fastmcp": "fastmcp",
    "litellm": "litellm",
    "dspy": "dspy",
    "pydantic_ai": "pydantic-ai",
}

_PY_SOURCE_EXT = (".py",)
_JS_SOURCE_EXT = (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")

_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_QUOTED_REQ_RE = re.compile(r"""["']\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:[<>=!~;@ ]|["'])""")
_POETRY_KEY_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*=")
_TOML_SECTION_RE = re.compile(r"^\s*\[([^\]]+)\]\s*$")
_PY_IMPORT_RE = re.compile(r"^\s*(?:from\s+([A-Za-z_][\w.]*)\s+import\b|import\s+([A-Za-z_][\w.]*(?:\s*,\s*[A-Za-z_][\w.]*)*))")
_JS_IMPORT_RE = re.compile(r"""(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)["']([^"'\s]+)["']""")
_DOCKER_PIP_RE = re.compile(r"\b(?:pip3?|uv\s+pip|poetry\s+add|pipx)\s+(?:install|add)\b([^&|;\n]*)")
_DOCKER_NPM_RE = re.compile(r"\b(?:npm\s+(?:install|i|add)|yarn\s+add|pnpm\s+(?:add|install))\b([^&|;\n]*)")


def _normalize_py_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _py_token(dist_name: str) -> str:
    norm = _normalize_py_name(dist_name)
    if norm in PY_AI_PACKAGES:
        return PY_AI_PACKAGES[norm]
    for key, token in PY_AI_PACKAGES.items():
        if norm.startswith(f"{key}-"):
            return token
    return ""


def _npm_token(pkg: str) -> str:
    name = pkg.strip().lower()
    if name.startswith("@"):
        parts = name.split("/")
        name = "/".join(parts[:2])
    else:
        name = name.split("/")[0]
    if name in NPM_AI_PACKAGES:
        return NPM_AI_PACKAGES[name]
    for scope, token in NPM_AI_SCOPES.items():
        if name.startswith(scope):
            return token
    return ""


def _strip_npm_version(spec: str) -> str:
    # "@azure/openai@1.0.0" -> "@azure/openai"; "openai@^4" -> "openai"
    if spec.startswith("@"):
        head = spec[1:].partition("@")[0]
        return "@" + head
    return spec.split("@", 1)[0]


def _collect(names: list[str], resolver) -> tuple[set[str], set[str]]:
    tokens: set[str] = set()
    packages: set[str] = set()
    for n in names:
        tok = resolver(n)
        if tok:
            tokens.add(tok)
            packages.add(n.lower())
    return tokens, packages


def _parse_requirements(text: str) -> list[str]:
    names: list[str] = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = _REQ_NAME_RE.match(line)
        if m:
            names.append(m.group(1))
    return names


def _parse_pyproject(text: str) -> list[str]:
    """Collect dependency names from PEP 621 arrays and Poetry dependency tables."""
    names: list[str] = []
    section = ""
    in_dep_array = False
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0]
        sm = _TOML_SECTION_RE.match(line)
        if sm:
            section = sm.group(1).strip().lower()
            in_dep_array = False
            continue
        stripped = line.strip()
        is_poetry_deps = section.startswith("tool.poetry") and section.endswith("dependencies")
        if is_poetry_deps:
            km = _POETRY_KEY_RE.match(line)
            if km and km.group(1).lower() != "python":
                names.append(km.group(1))
            continue
        if section == "project.optional-dependencies" or section == "dependency-groups":
            if "=" in stripped and "[" in stripped:
                in_dep_array = True
                stripped = stripped.split("=", 1)[1]
        elif re.match(r"^(dependencies|requires)\s*=", stripped):
            in_dep_array = True
            stripped = stripped.split("=", 1)[1]
        if in_dep_array:
            names.extend(m.group(1) for m in _QUOTED_REQ_RE.finditer(stripped + " "))
            if "]" in stripped:
                in_dep_array = False
    return names


def _parse_package_json(text: str) -> list[str]:
    try:
        raw = json.loads(text)
    except ValueError:
        return []
    if not isinstance(raw, dict):
        return []
    names: list[str] = []
    for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        block = raw.get(key)
        if isinstance(block, dict):
            names.extend(str(k) for k in block.keys())
    return names


_DOCKER_AI_BASE_RE = re.compile(
    r"^\s*FROM\s+(?:--[^\s]+\s+)?(?:\S*/)?(pytorch|tensorflow|vllm|tritonserver|ollama|huggingface|transformers|text-generation-inference|llamacpp|llama\.cpp|sglang|rayproject|nvidia/cuda)(?:[:@/\s]|$)",
    re.IGNORECASE | re.MULTILINE,
)


def _parse_dockerfile(text: str) -> tuple[list[str], list[str]]:
    # Join line continuations so multi-line RUN instructions are seen whole.
    joined = re.sub(r"\\\s*\n", " ", text)
    py: list[str] = []
    npm: list[str] = []
    for bm in _DOCKER_AI_BASE_RE.finditer(text):
        base_tok = bm.group(1).lower().replace("nvidia/cuda", "cuda").replace("rayproject", "ray")
        py.append(base_tok)
    for m in _DOCKER_PIP_RE.finditer(joined):
        for arg in m.group(1).split():
            arg = arg.strip("\"'")
            if not arg or arg.startswith("-") or "/" in arg or arg.endswith((".txt", ".whl", ".toml")) or arg == ".":
                continue
            nm = _REQ_NAME_RE.match(arg)
            if nm:
                py.append(nm.group(1))
    for m in _DOCKER_NPM_RE.finditer(joined):
        for arg in m.group(1).split():
            arg = arg.strip("\"'")
            if not arg or arg.startswith("-") or arg == ".":
                continue
            npm.append(_strip_npm_version(arg))
    return py, npm


def _py_import_tokens(text: str) -> set[str]:
    tokens: set[str] = set()
    for line in text.splitlines():
        m = _PY_IMPORT_RE.match(line)
        if not m:
            continue
        mods = [m.group(1)] if m.group(1) else [p.strip().split(" ")[0] for p in (m.group(2) or "").split(",")]
        for mod in mods:
            parts = mod.split(".")
            for depth in range(len(parts), 0, -1):
                tok = PY_IMPORT_MODULES.get(".".join(parts[:depth]))
                if tok:
                    tokens.add(tok)
                    break
    return tokens


def _js_import_tokens(text: str) -> set[str]:
    tokens: set[str] = set()
    for m in _JS_IMPORT_RE.finditer(text):
        spec = m.group(1)
        if spec.startswith((".", "/")):
            continue
        tok = _npm_token(spec)
        if tok:
            tokens.add(tok)
    return tokens


def _is_dockerfile(fname: str) -> bool:
    low = fname.lower()
    return low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile")


def _is_requirements(fname: str) -> bool:
    low = fname.lower()
    return low.endswith(".txt") and (low.startswith("requirements") or low.endswith("requirements.txt"))


def _iter_repo_files(base: Path) -> Iterator[tuple[Path, str]]:
    """Yield (path, rel_path) for regular files under `base`, pruning SKIP_DIRS and escapes."""
    base_resolved = base.resolve()
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not (Path(dirpath) / d).is_symlink())
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            try:
                if fpath.is_symlink():
                    fpath.resolve().relative_to(base_resolved)
                if not fpath.is_file():
                    continue
                rel = fpath.relative_to(base).as_posix()
            except (OSError, ValueError, RuntimeError):
                continue
            yield fpath, rel


def _read_capped(fpath: Path, stats: dict[str, int]) -> str | None:
    try:
        if fpath.stat().st_size > MAX_FILE_BYTES:
            stats["files_skipped_oversize"] += 1
            return None
        return fpath.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        stats["files_skipped_unreadable"] += 1
        return None


def _iac_parse(fname: str, text: str, rel: str) -> tuple[str, dict[str, dict[str, str]]]:
    if fname.endswith(".tf.json"):
        return "terraform_json", parse_terraform_json(text, rel)
    if fname.endswith(".tf"):
        return "terraform", parse_terraform_hcl(text, rel)
    return "bicep", parse_bicep_text(text, rel)


def _resolve_local_repo_root(root_dir: Path | str | None) -> Path | None:
    """Resolve an explicit root or `CONNECTOR_LOCAL_REPO_PATH`; return `None` if unconfigured."""
    if root_dir is None:
        return get_local_repo_path()
    if isinstance(root_dir, str) and not root_dir.strip():
        return None
    return Path(root_dir)


def discover_terraform_declarations(root_dir: Path | str | None = None) -> dict[str, dict[str, str]]:
    """Repo-wide Terraform (`.tf`, `.tf.json`) declarations, keyed by resource name.

    Same entry shape as `registry_store.discover_iac_declarations` (which only reads
    `infra/` or `AISPM_IAC_MANIFEST`), plus `iac_format`. Only walks local disk when
    `root_dir` is explicitly passed or `CONNECTOR_LOCAL_REPO_PATH` is set.
    """
    base = _resolve_local_repo_root(root_dir)
    out: dict[str, dict[str, str]] = {}
    if base is None or not base.is_dir():
        return out
    stats = {"files_skipped_oversize": 0, "files_skipped_unreadable": 0}
    for fpath, rel in _iter_repo_files(base):
        if not fpath.name.endswith((".tf", ".tf.json")):
            continue
        text = _read_capped(fpath, stats)
        if text is None:
            continue
        fmt, decls = _iac_parse(fpath.name, text, rel)
        for name, decl in decls.items():
            out[name] = {**decl, "iac_format": fmt}
    return out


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


_REMOTE_IAC_CACHE: dict[tuple[str, str], tuple[float, dict[str, dict[str, str]]]] = {}


_REMOTE_IAC_TTL_SECONDS = 900.0


def _build_name_regex(template_name: str) -> str:
    parts = re.split(r"\$\{[^}]+\}", template_name)
    escaped = "[A-Za-z0-9-]+".join(re.escape(p) for p in parts)
    return f"^{escaped}$"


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


def empty_repo_scan_result(*, status: str = "scanned", root_dir: str = "") -> dict[str, Any]:
    """Return an empty JSON-safe repo-scan payload matching the frontend and telemetry schema."""
    return {
        "status": status,
        "root_dir": root_dir,
        "ai_sdks_detected": [],
        "ai_packages_detected": [],
        "dependency_manifests_with_ai": [],
        "source_files_with_ai": [],
        "source_files_scanned": 0,
        "manifests_scanned": 0,
        "bicep_files_count": 0,
        "terraform_files_count": 0,
        "terraform_declarations_count": 0,
        "iac_declarations_count": 0,
        "iac_declarations": [],
        "ai_iac_declarations_count": 0,
        "dockerfiles_count": 0,
        "arm_templates_count": 0,
        "remote_iac_declarations_count": 0,
        "github_repos_scanned": [],
        "ado_repos_scanned": [],
        "limits": {"max_file_bytes": MAX_FILE_BYTES, "max_source_files": MAX_SOURCE_FILES},
        "files_skipped_oversize": 0,
        "files_skipped_unreadable": 0,
    }


def scan_repository_ai_inventory(root_dir: Path | str | None = None) -> dict[str, Any]:
    """Scan an explicitly configured local repository and/or remote repos for AI SDK usage and IaC.

    Returns a JSON-safe dict with only relative paths, package names and counts.
    Local filesystem scanning only runs when `root_dir` is explicitly passed or
    `CONNECTOR_LOCAL_REPO_PATH` is set; otherwise only configured GitHub
    (`CONNECTOR_GITHUB_REPOS`) and Azure DevOps (`CONNECTOR_ADO_REPOS`) repos
    are scanned.
    """
    resolved_root = _resolve_local_repo_root(root_dir)

    if resolved_root is None:
        if not os.getenv("CONNECTOR_GITHUB_REPOS", "").strip() and not os.getenv("CONNECTOR_ADO_REPOS", "").strip():
            return empty_repo_scan_result(status="not_configured", root_dir="")
        result = empty_repo_scan_result(status="scanned", root_dir="")
        result["ai_sdks_detected"] = sorted(_scan_remote_repos(result))
        return result

    base = resolved_root
    stats = {"files_skipped_oversize": 0, "files_skipped_unreadable": 0}
    result = empty_repo_scan_result(status="scanned", root_dir=base.name)
    if not base.is_dir():
        result["status"] = "not_found"
        result.update(stats)
        result["ai_sdks_detected"] = sorted(_scan_remote_repos(result))
        return result

    all_tokens: set[str] = set()
    all_packages: set[str] = set()
    manifests: list[dict[str, Any]] = []
    sources: list[dict[str, Any]] = []
    iac: dict[str, dict[str, str]] = {}
    tf_names: set[str] = set()
    source_budget = MAX_SOURCE_FILES
    source_truncated = False

    for fpath, rel in _iter_repo_files(base):
        fname = fpath.name
        low = fname.lower()

        if low.endswith((".tf", ".tf.json", ".bicep")):
            if low.endswith(".bicep"):
                result["bicep_files_count"] += 1
            else:
                result["terraform_files_count"] += 1
            text = _read_capped(fpath, stats)
            if text is None:
                continue
            fmt, decls = _iac_parse(low, text, rel)
            for name, decl in decls.items():
                iac[name] = {**decl, "iac_format": fmt}
                if fmt != "bicep":
                    tf_names.add(name)
            continue

        if low.endswith(".json") and low not in _NON_ARM_JSON_FILES:
            text = _read_capped(fpath, stats)
            if text is None:
                continue
            arm_decls = parse_arm_template_json(text, rel)
            if arm_decls:
                result["arm_templates_count"] += 1
                for name, decl in arm_decls.items():
                    iac[name] = {**decl, "iac_format": "arm_template"}
            continue

        kind = ""
        if _is_requirements(fname):
            kind = "requirements"
        elif low == "pyproject.toml":
            kind = "pyproject"
        elif low == "package.json":
            kind = "package_json"
        elif _is_dockerfile(fname):
            kind = "dockerfile"
            result["dockerfiles_count"] += 1

        if kind:
            text = _read_capped(fpath, stats)
            if text is None:
                continue
            result["manifests_scanned"] += 1
            if kind == "requirements":
                tokens, pkgs = _collect(_parse_requirements(text), _py_token)
            elif kind == "pyproject":
                tokens, pkgs = _collect(_parse_pyproject(text), _py_token)
            elif kind == "package_json":
                tokens, pkgs = _collect(_parse_package_json(text), _npm_token)
            else:
                py_names, npm_names = _parse_dockerfile(text)
                tokens, pkgs = _collect(py_names, _py_token)
                t2, p2 = _collect(npm_names, _npm_token)
                tokens |= t2
                pkgs |= p2
            if tokens:
                all_tokens |= tokens
                all_packages |= pkgs
                manifests.append({"file": rel, "kind": kind, "sdks": sorted(tokens), "packages": sorted(pkgs)})
            continue

        if low.endswith(_PY_SOURCE_EXT + _JS_SOURCE_EXT) and not low.endswith(".d.ts"):
            if source_budget <= 0:
                source_truncated = True
                continue
            source_budget -= 1
            text = _read_capped(fpath, stats)
            if text is None:
                continue
            result["source_files_scanned"] += 1
            tokens = _py_import_tokens(text) if low.endswith(_PY_SOURCE_EXT) else _js_import_tokens(text)
            if tokens:
                all_tokens |= tokens
                sources.append({"file": rel, "sdks": sorted(tokens)})

    ai_rt_markers = ("cognitiveservices", "machinelearningservices", "aiplatform", "search/searchservices")
    iac_list = [
        {
            "name": name,
            "resource_type": d.get("resource_type", ""),
            "tf_type": d.get("tf_type", ""),
            "iac_format": d.get("iac_format", ""),
            "source": d.get("source", ""),
        }
        for name, d in sorted(iac.items())
    ]

    result.update(
        {
            "ai_sdks_detected": sorted(all_tokens),
            "ai_packages_detected": sorted(all_packages),
            "dependency_manifests_with_ai": manifests[:MAX_LISTED_FILES],
            "source_files_with_ai": sources[:MAX_LISTED_FILES],
            "source_files_with_ai_count": len(sources),
            "source_scan_truncated": source_truncated,
            "terraform_declarations_count": len(tf_names),
            "iac_declarations_count": len(iac_list),
            "iac_declarations": iac_list[:MAX_LISTED_FILES],
            "ai_iac_declarations_count": sum(
                1 for d in iac_list if any(mk in d["resource_type"] for mk in ai_rt_markers)
            ),
        }
    )
    all_tokens |= _scan_remote_repos(result)
    result["ai_sdks_detected"] = sorted(all_tokens)
    result.update(stats)
    return result


_NON_ARM_JSON_FILES = frozenset({"package.json", "package-lock.json", "tsconfig.json"})


def _scan_remote_repos(result: dict[str, Any]) -> set[str]:
    """Scan configured GitHub / Azure DevOps repos into `result`; returns their AI SDK tokens."""
    gh_repos_env = os.getenv("CONNECTOR_GITHUB_REPOS", "").strip()
    ado_repos_env = os.getenv("CONNECTOR_ADO_REPOS", "").strip()
    if not gh_repos_env and not ado_repos_env:
        return set()
    github_repos = (
        _scan_github_repos(gh_repos_env, os.getenv("GITHUB_TOKEN", "").strip()) if gh_repos_env else []
    )
    ado_repos = (
        _scan_azure_devops_repos(
            ado_repos_env,
            os.getenv("ADO_PAT", "").strip(),
            os.getenv("ADO_BEARER_TOKEN", "").strip(),
        )
        if ado_repos_env
        else []
    )
    tokens: set[str] = set()
    remote_decls: dict[str, dict[str, str]] = {}
    for repo_res in (*github_repos, *ado_repos):
        tokens.update(repo_res.get("ai_sdks") or [])
        remote_decls.update(repo_res.get("remote_declarations") or {})
    _REMOTE_IAC_CACHE[(gh_repos_env, ado_repos_env)] = (time.monotonic(), remote_decls)
    result["remote_iac_declarations_count"] = len(remote_decls)
    result["github_repos_scanned"] = [{k: v for k, v in r.items() if k != "remote_declarations"} for r in github_repos]
    result["ado_repos_scanned"] = [{k: v for k, v in r.items() if k != "remote_declarations"} for r in ado_repos]
    return tokens

