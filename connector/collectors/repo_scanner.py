"""
Repository AI-inventory scanner (`connector/collectors/repo_scanner.py`).

Covers Drive method `R02` (Repos / IaC) for `2.2` Azure, `2.5` Serverless/Containers and `4.2` Repos:

1. Walks a local checkout and surfaces AI/ML SDK usage from dependency manifests
   (`requirements*.txt`, `pyproject.toml`, `package.json`, `Dockerfile*`) and from
   source imports (`.py`, `.js`, `.mjs`, `.cjs`, `.ts`, `.tsx`).
2. Counts Bicep / Terraform files and parses their declarations through the single
   IaC parser in `registry_store` (`parse_bicep_text`, `parse_terraform_hcl`,
   `parse_terraform_json`); there is no second Terraform parser here.

Safety: files are never executed; nothing outside `root_dir` is read (symlinks that
resolve outside are skipped, directory symlinks are not followed); vendored / build
directories are pruned; files larger than `MAX_FILE_BYTES` are skipped. The result
contains only relative paths, package names and counts, never file contents.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Iterator

from config import ROOT_DIR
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


def _parse_dockerfile(text: str) -> tuple[list[str], list[str]]:
    # Join line continuations so multi-line RUN instructions are seen whole.
    joined = re.sub(r"\\\s*\n", " ", text)
    py: list[str] = []
    npm: list[str] = []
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


def discover_terraform_declarations(root_dir: Path = ROOT_DIR) -> dict[str, dict[str, str]]:
    """Repo-wide Terraform (`.tf`, `.tf.json`) declarations, keyed by resource name.

    Same entry shape as `registry_store.discover_iac_declarations` (which only reads
    `infra/` or `AISPM_IAC_MANIFEST`), plus `iac_format`.
    """
    base = Path(root_dir)
    out: dict[str, dict[str, str]] = {}
    if not base.is_dir():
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


def scan_repository_ai_inventory(root_dir: Path = ROOT_DIR) -> dict[str, Any]:
    """Scan a local repository for AI SDK usage and IaC declarations.

    Returns a JSON-safe dict with only relative paths, package names and counts.
    Keys are a superset of DEMO's result (`github_repos_scanned` is always empty:
    remote GitHub scanning is not performed by this offline scanner).
    """
    base = Path(root_dir)
    stats = {"files_skipped_oversize": 0, "files_skipped_unreadable": 0}
    result: dict[str, Any] = {
        "status": "scanned",
        "root_dir": base.name,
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
        "github_repos_scanned": [],
        "limits": {"max_file_bytes": MAX_FILE_BYTES, "max_source_files": MAX_SOURCE_FILES},
    }
    if not base.is_dir():
        result["status"] = "not_found"
        result.update(stats)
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
    result.update(stats)
    return result
