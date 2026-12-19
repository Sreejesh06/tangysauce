"""Unified read-only Code & CI/CD posture aggregator (`connector/collectors/code_cicd.py`).

Wires the read-only SCM org fetchers (`github`, `gitlab`, `azure_devops`), the unified
multi-cloud IaC parser (`iac_core.parse_iac_files`), the metadata-only CI/CD pipeline
scanner (`cicd_scanner.scan_pipelines`), and manifest-only AI SDK detection from
`repo_scanner` into one JSON-serializable posture payload.

Privacy invariant (strict):
Never returns raw repository file contents, secret values, env RHS literals, raw
`run:`/`script:` bodies, or prompt text. Only derived metadata (allowlisted SDK tokens,
IaC declarations, pipeline summaries, rule findings, and token-scrubbed error records)
is returned.
"""

from __future__ import annotations

import copy
import hashlib
import json
import inspect
import re
import time
from datetime import datetime, timezone
from typing import Any, Callable, Iterable

import yaml

from config import (
    SCMConfig,
    parse_ado_org_entry,
    validate_bitbucket_workspace,
    validate_scm_org_name,
)

from .cicd_scanner import scan_pipelines
from .iac_core import parse_compute_iac_files, parse_iac_files
from .mcp_manifest import extract_mcp_servers_from_files
from .repo_scanner import (
    _REQ_NAME_RE,
    _detect_sdk_tokens,
    _npm_token,
    _parse_dockerfile,
    _parse_package_json,
    _parse_pyproject,
    _parse_requirements,
    _py_token,
)
from .scm import fetch_ado_org, fetch_bitbucket_workspace, fetch_github_org, fetch_gitlab_group
from .scm.base import is_valid_scm_base_url, normalize_repo_path, sanitize_web_url, scrub_secrets

_AI_PIPELINE_RULE_PREFIXES: tuple[str, ...] = ("CICD1", "CICD2", "CICD3", "CICD4", "CICD7")
_PIPFILE_KEY_RE = re.compile(r"^\s*['\"]?([A-Za-z0-9][A-Za-z0-9._-]*)['\"]?\s*=")
_TOML_SECTION_RE = re.compile(r"^\s*\[([^\]]+)\]\s*$")


def empty_code_cicd_result(
    *,
    status: str = "not_configured",
    scanned_at: str | None = None,
) -> dict[str, Any]:
    """Return an empty JSON-serializable Code & CI/CD posture payload."""
    return {
        "status": status,
        "scanned_at": scanned_at if scanned_at is not None else datetime.now(timezone.utc).isoformat(),
        "repositories": [],
        "findings": [],
        "summary": {
            "repositories": 0,
            "ai_repositories": 0,
            "pipelines": 0,
            "iac_declarations": 0,
            "mcp_servers": 0,
            "findings_by_rule": {},
            "high_findings": 0,
        },
        "errors": [],
        "notes": [],
    }


def config_fingerprint(cfg: Any) -> str:
    """Short hash of WHICH orgs/groups are configured (never tokens), to detect a config change."""
    scope = {
        "github": sorted(getattr(cfg, "github_orgs", ()) or ()),
        "gitlab": sorted(getattr(cfg, "gitlab_groups", ()) or ()),
        "gitlab_base_url": str(getattr(cfg, "gitlab_base_url", "") or ""),
        "ado": sorted("/".join(x) for x in (getattr(cfg, "ado_orgs", ()) or ())),
        "bitbucket": sorted(getattr(cfg, "bitbucket_workspaces", ()) or ()),
        "bitbucket_base_url": str(getattr(cfg, "bitbucket_base_url", "") or ""),
    }
    return hashlib.sha256(json.dumps(scope, sort_keys=True).encode("utf-8")).hexdigest()[:16]


def slim_code_cicd_posture(
    payload: dict[str, Any] | None,
    *,
    refresh_in_progress: bool = False,
) -> dict[str, Any]:
    """Project a Code & CI/CD posture payload to the slim PostureSummary shape."""
    base = payload if isinstance(payload, dict) and payload else empty_code_cicd_result(status="not_configured")
    raw_summary = base.get("summary")
    summary = copy.deepcopy(raw_summary) if isinstance(raw_summary, dict) else empty_code_cicd_result()["summary"]
    summary.setdefault("mcp_servers", 0)
    return {
        "status": str(base.get("status") or "not_configured"),
        "scanned_at": str(base.get("scanned_at") or ""),
        "summary": summary,
        "refresh_in_progress": bool(refresh_in_progress),
    }


def _manifest_kind(path: str) -> str | None:
    """Classify a repository file path if it is a supported dependency manifest."""
    norm = normalize_repo_path(path)
    if not norm:
        return None
    fname = norm.rsplit("/", 1)[-1].lower()
    if fname.endswith(".txt") and (fname.startswith("requirements") or fname.endswith("requirements.txt")):
        return "requirements"
    if fname == "pyproject.toml":
        return "pyproject"
    if fname == "package.json":
        return "package_json"
    if fname == "pipfile":
        return "pipfile"
    if fname in ("environment.yml", "environment.yaml"):
        return "environment_yml"
    if (
        fname == "dockerfile"
        or (fname.startswith("dockerfile") and not fname.endswith((".md", ".txt", ".png", ".svg")))
        or fname.endswith(".dockerfile")
    ):
        return "dockerfile"
    return None


def _strip_hash_comments(text: str) -> str:
    return "\n".join(line.split("#", 1)[0] for line in text.splitlines())


def _extract_pipfile_sdks(text: str) -> set[str]:
    """Extract canonical AI SDK tokens from a Pipfile without returning raw text."""
    tokens: set[str] = set()
    section = ""
    saw_section = False
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0]
        sec_m = _TOML_SECTION_RE.match(line)
        if sec_m:
            section = sec_m.group(1).strip().lower()
            saw_section = True
            continue
        if saw_section and section not in ("packages", "dev-packages"):
            continue
        km = _PIPFILE_KEY_RE.match(line)
        if km:
            tok = _py_token(km.group(1))
            if tok:
                tokens.add(tok)
    for tok in _detect_sdk_tokens(_strip_hash_comments(text)):
        resolved = _py_token(tok) or tok
        tokens.add(resolved)
    return tokens


def _extract_environment_yml_sdks(text: str) -> set[str]:
    """Extract canonical AI SDK tokens from a conda `environment.yml` file."""
    tokens: set[str] = set()
    parsed: Any = None
    try:
        parsed = yaml.safe_load(text)
    except yaml.YAMLError:
        parsed = None

    if isinstance(parsed, dict) and isinstance(parsed.get("dependencies"), list):
        for entry in parsed["dependencies"]:
            if isinstance(entry, str):
                cleaned = entry.split("#", 1)[0].strip()
                m = _REQ_NAME_RE.match(cleaned)
                if m:
                    tok = _py_token(m.group(1))
                    if tok:
                        tokens.add(tok)
            elif isinstance(entry, dict):
                pip_deps = entry.get("pip")
                if isinstance(pip_deps, list):
                    for dep in pip_deps:
                        if not isinstance(dep, str):
                            continue
                        cleaned = dep.split("#", 1)[0].strip()
                        if not cleaned or cleaned.startswith("-"):
                            continue
                        m = _REQ_NAME_RE.match(cleaned)
                        if m:
                            tok = _py_token(m.group(1))
                            if tok:
                                tokens.add(tok)
    else:
        for tok in _detect_sdk_tokens(_strip_hash_comments(text)):
            resolved = _py_token(tok) or tok
            tokens.add(resolved)
    return tokens


def _extract_manifest_sdks(files: list[dict[str, Any]]) -> list[str]:
    """Extract sorted canonical AI SDK tokens strictly from dependency manifests."""
    tokens: set[str] = set()
    for entry in files:
        if not isinstance(entry, dict):
            continue
        path = entry.get("path")
        text = entry.get("text")
        if not isinstance(path, str) or not isinstance(text, str) or not text.strip():
            continue
        kind = _manifest_kind(path)
        if kind is None:
            continue

        if kind == "requirements":
            for pkg in _parse_requirements(text):
                tok = _py_token(pkg)
                if tok:
                    tokens.add(tok)
        elif kind == "pyproject":
            for pkg in _parse_pyproject(text):
                tok = _py_token(pkg)
                if tok:
                    tokens.add(tok)
        elif kind == "package_json":
            for pkg in _parse_package_json(text):
                tok = _npm_token(pkg)
                if tok:
                    tokens.add(tok)
        elif kind == "dockerfile":
            py_pkgs, npm_pkgs = _parse_dockerfile(text)
            for pkg in py_pkgs:
                tok = _py_token(pkg)
                if tok:
                    tokens.add(tok)
            for pkg in npm_pkgs:
                tok = _npm_token(pkg)
                if tok:
                    tokens.add(tok)
        elif kind == "pipfile":
            tokens.update(_extract_pipfile_sdks(text))
        elif kind == "environment_yml":
            tokens.update(_extract_environment_yml_sdks(text))
    return sorted(tokens)


def _normalize_error_record(
    *,
    provider: str,
    org: str,
    scope: str,
    status: int | None,
    message: str,
    secrets: tuple[str, ...],
) -> dict[str, Any]:
    return {
        "provider": provider,
        "org": org,
        "scope": scope,
        "status": status if isinstance(status, int) else None,
        "message": scrub_secrets(message, secrets),
    }


def _scrub_finding(finding: dict[str, Any], *, provider: str, repo: str, secrets: tuple[str, ...]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in finding.items():
        if isinstance(v, str):
            out[k] = scrub_secrets(v, secrets)
        else:
            out[k] = copy.deepcopy(v)
    out["provider"] = provider
    out["repo"] = repo
    return out


_EXTERNAL_AI_SECRET_NAMES: tuple[tuple[str, str], ...] = (
    ("OPENAI_API_KEY", "openai"),
    ("ANTHROPIC_API_KEY", "anthropic"),
    ("COHERE_API_KEY", "cohere"),
    ("MISTRAL_API_KEY", "mistral"),
    ("HF_TOKEN", "huggingface"),
    ("HUGGINGFACE_TOKEN", "huggingface"),
    ("GROQ_API_KEY", "groq"),
    ("TOGETHER_API_KEY", "together"),
    ("PERPLEXITY_API_KEY", "perplexity"),
    ("REPLICATE_API_TOKEN", "replicate"),
)
_EXTERNAL_AI_HOST_RE = re.compile(
    r"\b(api\.openai\.com|api\.anthropic\.com|api\.cohere\.ai|api\.mistral\.ai|"
    r"api-inference\.huggingface\.co|api\.groq\.com|api\.together\.xyz|api\.perplexity\.ai)\b",
    re.IGNORECASE,
)


def _extract_external_ai_refs(
    files: list[dict[str, Any]],
    *,
    secret_names: list[str],
    mcp_servers: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Extract non-secret indicators of external SaaS AI / remote MCP usage (names/hosts only)."""
    refs: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for sec in secret_names:
        upper = sec.strip().upper()
        for key, provider in _EXTERNAL_AI_SECRET_NAMES:
            if key in upper:
                dedupe = ("secret_name", provider, upper)
                if dedupe not in seen:
                    seen.add(dedupe)
                    refs.append({"kind": "secret_name", "provider": provider, "identifier": upper, "path": ""})
    for entry in files:
        if not isinstance(entry, dict):
            continue
        path = str(entry.get("path") or "")
        text = entry.get("text")
        if not isinstance(text, str):
            continue
        for m in _EXTERNAL_AI_HOST_RE.finditer(text):
            host = m.group(1).lower()
            provider = host.split(".")[1]
            dedupe = ("api_host", provider, host)
            if dedupe not in seen:
                seen.add(dedupe)
                refs.append({"kind": "api_host", "provider": provider, "identifier": host, "path": path})
    for srv in mcp_servers:
        host = str(srv.get("target_host") or "").strip().lower()
        if host and host not in {"localhost", "127.0.0.1", "::1"}:
            dedupe = ("remote_mcp", "mcp", host)
            if dedupe not in seen:
                seen.add(dedupe)
                refs.append({
                    "kind": "remote_mcp",
                    "provider": "mcp",
                    "identifier": host,
                    "name": str(srv.get("name") or ""),
                    "path": str(srv.get("path") or ""),
                    "manifest_sha256": str(srv.get("manifest_sha256") or ""),
                })
    return refs


def _repo_has_ai_signal(repo: dict[str, Any], repo_findings: list[dict[str, Any]]) -> bool:
    """Return True iff repo has AI SDKs, AI IaC declarations, MCP servers, or findings from CICD1/2/3/4/7."""
    if repo.get("ai_sdks"):
        return True
    if repo.get("iac_declarations"):
        return True
    if repo.get("mcp_servers"):
        return True
    for finding in repo_findings:
        rule_id = str(finding.get("rule_id") or "").strip().upper()
        if any(rule_id == p or rule_id.startswith(f"{p}-") for p in _AI_PIPELINE_RULE_PREFIXES):
            return True
    return False


def summarize_code_and_cicd(
    repositories: list[dict[str, Any]],
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compute summary counts from repository metadata records and CI/CD findings."""
    findings_by_repo: dict[str, list[dict[str, Any]]] = {}
    findings_by_rule: dict[str, int] = {}
    high_findings = 0

    for finding in findings:
        if not isinstance(finding, dict):
            continue
        repo_name = str(finding.get("repo") or "")
        findings_by_repo.setdefault(repo_name, []).append(finding)
        rule_id = str(finding.get("rule_id") or "").strip()
        if rule_id:
            findings_by_rule[rule_id] = findings_by_rule.get(rule_id, 0) + 1
        sev = str(finding.get("severity") or "").strip().lower()
        if sev in ("high", "critical"):
            high_findings += 1

    ai_repos = 0
    total_pipelines = 0
    total_iac = 0
    total_mcp = 0
    for repo in repositories:
        if not isinstance(repo, dict):
            continue
        total_pipelines += len(repo.get("pipelines") or [])
        total_iac += len(repo.get("iac_declarations") or [])
        total_mcp += len(repo.get("mcp_servers") or [])
        full_name = str(repo.get("full_name") or "")
        if _repo_has_ai_signal(repo, findings_by_repo.get(full_name, [])):
            ai_repos += 1

    return {
        "repositories": len(repositories),
        "ai_repositories": ai_repos,
        "pipelines": total_pipelines,
        "iac_declarations": total_iac,
        "mcp_servers": total_mcp,
        "findings_by_rule": dict(sorted(findings_by_rule.items())),
        "high_findings": high_findings,
    }


def _finding_matches_rule(rule_id: str, rule_filter: str) -> bool:
    """Return True when `rule_id` matches an exact ID or rule prefix (e.g. `CICD2`)."""
    rid = rule_id.strip().upper()
    flt = rule_filter.strip().upper()
    if not flt:
        return True
    return rid == flt or rid.startswith(f"{flt}-")


def filter_code_and_cicd(
    payload: dict[str, Any],
    *,
    rule: str | None = None,
    repo: str | None = None,
) -> dict[str, Any]:
    """Return a deep-copied Code & CI/CD posture payload filtered by optional `rule` and/or `repo`."""
    out = copy.deepcopy(payload)
    rule_clean = (rule or "").strip()
    repo_clean = (repo or "").strip()
    if not rule_clean and not repo_clean:
        return out

    repositories = [r for r in (out.get("repositories") or []) if isinstance(r, dict)]
    findings = [f for f in (out.get("findings") or []) if isinstance(f, dict)]

    if repo_clean:
        repo_low = repo_clean.lower()
        repositories = [r for r in repositories if str(r.get("full_name") or "").strip().lower() == repo_low]
        findings = [f for f in findings if str(f.get("repo") or "").strip().lower() == repo_low]

    if rule_clean:
        findings = [f for f in findings if _finding_matches_rule(str(f.get("rule_id") or ""), rule_clean)]

    out["repositories"] = repositories
    out["findings"] = findings
    out["summary"] = summarize_code_and_cicd(repositories, findings)
    return out


def _accepts_kwarg(fn: Callable[..., Any], name: str) -> bool:
    """Return True if `fn` accepts keyword argument `name` (directly or via `**kwargs`)."""
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    if name in params:
        return True
    return any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())


def _iter_ado_targets(
    ado_orgs: tuple[Any, ...],
    on_error: Callable[[str, str], None] | None = None,
) -> list[tuple[str, str]]:
    targets: list[tuple[str, str]] = []
    for entry in ado_orgs:
        if isinstance(entry, str):
            reason = validate_scm_org_name(entry)
            if reason is not None:
                if on_error is not None:
                    on_error(entry.strip(), reason)
                continue
            parsed = parse_ado_org_entry(entry)
            if parsed is None:
                if on_error is not None:
                    on_error(entry.strip(), "ADO entry must be 'org' or 'org/project'")
                continue
            targets.append(parsed)
        elif isinstance(entry, (tuple, list)) and len(entry) >= 1:
            org = str(entry[0] or "").strip()
            project = str(entry[1] or "").strip() if len(entry) >= 2 else ""
            combined = f"{org}/{project}" if project else org
            reason = validate_scm_org_name(combined)
            if reason is not None:
                if on_error is not None:
                    on_error(combined, reason)
                continue
            targets.append((org, project))
    return targets


def scan_code_and_cicd(
    cfg: SCMConfig | None = None,
    *,
    fetchers: dict[str, Callable[..., dict[str, Any]]] | None = None,
    allow_insecure_local_for_tests: bool = False,
    extra_secrets: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Scan configured GitHub, GitLab, Azure DevOps, and Bitbucket orgs for AI SDKs, IaC, and CI/CD posture.

    Each org/group fetch runs in isolation so one failing provider never aborts the others.
    Raw repository file contents and secret tokens are never included in the returned dict.
    """
    resolved_cfg = cfg if cfg is not None else SCMConfig.from_env()
    scanned_at = datetime.now(timezone.utc).isoformat()
    if not resolved_cfg.is_configured and not resolved_cfg.config_errors:
        return empty_code_cicd_result(status="not_configured", scanned_at=scanned_at)

    active_fetchers: dict[str, Callable[..., dict[str, Any]]] = {
        "github": fetch_github_org,
        "gitlab": fetch_gitlab_group,
        "azure_devops": fetch_ado_org,
        "bitbucket": fetch_bitbucket_workspace,
    }
    if fetchers:
        active_fetchers.update(fetchers)

    bb_user = getattr(resolved_cfg, "bitbucket_username", "") or ""
    bb_pw = getattr(resolved_cfg, "bitbucket_app_password", "") or ""
    bb_pair = f"{bb_user}:{bb_pw}" if (bb_user and bb_pw) else ""
    raw_secrets = [
        resolved_cfg.github_token,
        resolved_cfg.gitlab_token,
        resolved_cfg.ado_pat,
        resolved_cfg.ado_bearer_token,
        getattr(resolved_cfg, "bitbucket_token", ""),
        bb_pw,
        bb_pair,
    ]
    if extra_secrets:
        raw_secrets.extend(str(s or "") for s in extra_secrets)
    secret_values = tuple(s for s in raw_secrets if s)

    repositories: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []
    top_errors: list[dict[str, Any]] = []
    seen_top_errors: set[tuple[str, str, str, int | None, str]] = set()
    all_notes: list[str] = []
    seen_notes: set[str] = set()
    succeeded_targets = 0

    def _add_note(raw_note: Any) -> None:
        if not isinstance(raw_note, str):
            return
        cleaned = scrub_secrets(raw_note.strip(), secret_values)
        if cleaned and cleaned not in seen_notes:
            seen_notes.add(cleaned)
            all_notes.append(cleaned)

    def _add_top_error(provider: str, org: str, scope: str, status: int | None, message: str) -> None:
        rec = _normalize_error_record(
            provider=provider,
            org=org,
            scope=scope,
            status=status,
            message=message,
            secrets=secret_values,
        )
        key = (rec["provider"], rec["org"], rec["scope"], rec["status"], rec["message"])
        if key not in seen_top_errors:
            seen_top_errors.add(key)
            top_errors.append(rec)

    for cfg_err in resolved_cfg.config_errors:
        if isinstance(cfg_err, dict):
            _add_top_error(
                str(cfg_err.get("provider") or "scm"),
                str(cfg_err.get("org") or ""),
                str(cfg_err.get("scope") or "config"),
                cfg_err.get("status"),
                str(cfg_err.get("message") or ""),
            )

    deadline = time.monotonic() + max(1, int(resolved_cfg.scan_timeout_seconds))

    def _process_snapshot(
        snap: dict[str, Any],
        *,
        provider: str,
        org_label: str,
    ) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]], list[str]]:
        full_name = str(snap.get("full_name") or "").strip()
        clean_url = sanitize_web_url(str(snap.get("url") or ""))
        default_branch = str(snap.get("default_branch") or "")
        commit_sha = str(snap.get("commit_sha") or "")
        archived = bool(snap.get("archived", False))
        files = snap.get("files") if isinstance(snap.get("files"), list) else []
        secret_names = [str(s) for s in (snap.get("secret_names") or []) if isinstance(s, str)]
        skipped_files = int(snap.get("skipped_files") or 0)
        truncated = bool(snap.get("truncated", False))

        snap_notes = [n for n in (snap.get("notes") or []) if isinstance(n, str)]

        iac_declarations = parse_iac_files(files, repo_url=clean_url, commit_sha=commit_sha)
        compute_iac_declarations = parse_compute_iac_files(files, repo_url=clean_url, commit_sha=commit_sha)
        file_map = {
            entry["path"]: entry["text"]
            for entry in files
            if isinstance(entry, dict) and isinstance(entry.get("path"), str) and isinstance(entry.get("text"), str)
        }
        mcp_servers = extract_mcp_servers_from_files(file_map)
        ai_sdks = _extract_manifest_sdks(files)
        ai_context = bool(iac_declarations or ai_sdks or mcp_servers)

        sp_kwargs: dict[str, Any] = {"secret_names": secret_names, "repo_url": clean_url}
        if _accepts_kwarg(scan_pipelines, "ai_context"):
            sp_kwargs["ai_context"] = ai_context
        cicd_res = scan_pipelines(files, **sp_kwargs)
        deploy_targets = [
            t for t in (cicd_res.get("deploy_targets") or []) if isinstance(t, dict)
        ]
        external_ai_refs = _extract_external_ai_refs(files, secret_names=secret_names, mcp_servers=mcp_servers)

        snap_errors: list[dict[str, Any]] = []
        repo_errors: list[dict[str, Any]] = []
        for err in snap.get("errors") or []:
            if not isinstance(err, dict):
                continue
            cleaned_err = {
                "scope": str(err.get("scope") or f"repo:{full_name}"),
                "status": err.get("status") if isinstance(err.get("status"), int) else None,
                "message": scrub_secrets(str(err.get("message") or ""), secret_values),
            }
            repo_errors.append(cleaned_err)
            snap_errors.append(cleaned_err)

        for perr in cicd_res.get("parse_errors") or []:
            if not isinstance(perr, dict):
                continue
            ppath = str(perr.get("path") or "")
            pmsg = scrub_secrets(str(perr.get("error") or ""), secret_values)
            repo_errors.append(
                {
                    "scope": f"pipeline:{ppath}" if ppath else f"pipeline:{full_name}",
                    "status": None,
                    "message": pmsg,
                }
            )

        repo_findings = [
            _scrub_finding(f, provider=provider, repo=full_name, secrets=secret_values)
            for f in (cicd_res.get("findings") or [])
            if isinstance(f, dict)
        ]
        pipelines = [p for p in (cicd_res.get("pipelines") or []) if isinstance(p, dict)]

        repo_record: dict[str, Any] = {
            "provider": provider,
            "org": org_label,
            "full_name": full_name,
            "url": clean_url,
            "default_branch": default_branch,
            "commit_sha": commit_sha,
            "archived": archived,
            "ai_sdks": ai_sdks,
            "mcp_servers": mcp_servers,
            "iac_declarations": iac_declarations,
            "compute_iac_declarations": compute_iac_declarations,
            "pipelines": pipelines,
            "deploy_targets": deploy_targets,
            "external_ai_refs": external_ai_refs,
            "findings_count": len(repo_findings),
            "truncated": truncated,
            "skipped_files": skipped_files,
            "errors": repo_errors,
        }
        return repo_record, repo_findings, snap_errors, snap_notes

    targets: list[tuple[str, str, str, Callable[..., dict[str, Any]], Callable[[dict[str, Any]], dict[str, Any]]]] = []
    for gh_org in resolved_cfg.github_orgs:
        reason = validate_scm_org_name(gh_org)
        if reason is not None:
            _add_top_error("github", str(gh_org).strip(), "config:github_orgs", None, reason)
            continue
        clean_org = gh_org.strip().rstrip("/")
        fn = active_fetchers["github"]
        targets.append(
            (
                "github",
                clean_org,
                f"fetch:github:{clean_org}",
                fn,
                lambda extra, _fn=fn, _org=clean_org: _fn(
                    _org, resolved_cfg.github_token, max_repos=resolved_cfg.max_repos, **extra
                ),
            )
        )
    if resolved_cfg.gitlab_groups:
        gl_valid = is_valid_scm_base_url(
            resolved_cfg.gitlab_base_url,
            allow_insecure_local_for_tests=allow_insecure_local_for_tests,
        )
        if not gl_valid:
            _add_top_error(
                "gitlab",
                "",
                "config:gitlab_base_url",
                None,
                "GITLAB_BASE_URL must use https with a valid host; GitLab scanning disabled",
            )
        else:
            for gl_group in resolved_cfg.gitlab_groups:
                reason = validate_scm_org_name(gl_group)
                if reason is not None:
                    _add_top_error("gitlab", str(gl_group).strip(), "config:gitlab_groups", None, reason)
                    continue
                clean_grp = gl_group.strip().rstrip("/")
                fn = active_fetchers["gitlab"]
                targets.append(
                    (
                        "gitlab",
                        clean_grp,
                        f"fetch:gitlab:{clean_grp}",
                        fn,
                        lambda extra, _fn=fn, _grp=clean_grp: _fn(
                            _grp,
                            resolved_cfg.gitlab_token,
                            base_url=resolved_cfg.gitlab_base_url,
                            max_repos=resolved_cfg.max_repos,
                            **extra,
                        ),
                    )
                )
    for ado_org, ado_project in _iter_ado_targets(
        resolved_cfg.ado_orgs,
        on_error=lambda bad_entry, reason: _add_top_error("azure_devops", bad_entry, "config:ado_orgs", None, reason),
    ):
        fn = active_fetchers["azure_devops"]
        scope_label = f"{ado_org}/{ado_project}" if ado_project else ado_org
        targets.append(
            (
                "azure_devops",
                ado_org,
                f"fetch:azure_devops:{scope_label}",
                fn,
                lambda extra, _fn=fn, _org=ado_org, _proj=ado_project: _fn(
                    _org,
                    pat=resolved_cfg.ado_pat,
                    bearer=resolved_cfg.ado_bearer_token,
                    project=_proj,
                    max_repos=resolved_cfg.max_repos,
                    **extra,
                ),
            )
        )
    bb_workspaces = getattr(resolved_cfg, "bitbucket_workspaces", ()) or ()
    if bb_workspaces:
        bb_base_url = str(getattr(resolved_cfg, "bitbucket_base_url", "") or "")
        if not is_valid_scm_base_url(
            bb_base_url,
            allow_insecure_local_for_tests=allow_insecure_local_for_tests,
        ):
            _add_top_error(
                "bitbucket",
                "",
                "config:bitbucket_base_url",
                None,
                "BITBUCKET_BASE_URL must use https with a valid host; Bitbucket scanning disabled",
            )
        else:
            for bb_ws in bb_workspaces:
                reason = validate_bitbucket_workspace(bb_ws)
                if reason is not None:
                    _add_top_error("bitbucket", str(bb_ws).strip(), "config:bitbucket_workspaces", None, reason)
                    continue
                clean_ws = bb_ws.strip()
                fn = active_fetchers["bitbucket"]
                targets.append(
                    (
                        "bitbucket",
                        clean_ws,
                        f"fetch:bitbucket:{clean_ws}",
                        fn,
                        lambda extra, _fn=fn, _ws=clean_ws, _base=bb_base_url: _fn(
                            _ws,
                            getattr(resolved_cfg, "bitbucket_token", ""),
                            username=getattr(resolved_cfg, "bitbucket_username", ""),
                            app_password=getattr(resolved_cfg, "bitbucket_app_password", ""),
                            base_url=_base,
                            max_repos=resolved_cfg.max_repos,
                            **extra,
                        ),
                    )
                )

    rate_limited_providers: set[str] = set()
    for provider, org_label, fetch_scope, fetcher_fn, invoke in targets:
        if time.monotonic() >= deadline:
            _add_top_error(provider, org_label, "deadline", None, "scan time limit reached")
            break
        if provider in rate_limited_providers:
            _add_top_error(provider, org_label, "rate_limit", None, "skipped: provider rate limit exhausted earlier in this scan")
            continue

        parsed_ids: set[int] = set()
        parsed_full_names: set[str] = set()
        callback_findings: list[dict[str, Any]] = []
        callback_snap_errors: list[dict[str, Any]] = []
        callback_notes: list[str] = []

        def _on_repo(
            snap: dict[str, Any],
            *,
            _provider: str = provider,
            _org_label: str = org_label,
        ) -> dict[str, Any]:
            rec, r_findings, r_snap_errors, r_notes = _process_snapshot(
                snap, provider=_provider, org_label=_org_label
            )
            parsed_ids.add(id(rec))
            if rec["full_name"]:
                parsed_full_names.add(rec["full_name"])
            callback_findings.extend(r_findings)
            callback_snap_errors.extend(r_snap_errors)
            callback_notes.extend(r_notes)
            return rec

        extra_kwargs: dict[str, Any] = {}
        if _accepts_kwarg(fetcher_fn, "on_repo"):
            extra_kwargs["on_repo"] = _on_repo
        if _accepts_kwarg(fetcher_fn, "deadline"):
            extra_kwargs["deadline"] = deadline
        if allow_insecure_local_for_tests and _accepts_kwarg(fetcher_fn, "allow_insecure_local_for_tests"):
            extra_kwargs["allow_insecure_local_for_tests"] = True

        try:
            provider_res = invoke(extra_kwargs)
        except Exception as exc:  # noqa: BLE001 — isolate each SCM org/group fetch
            _add_top_error(provider, org_label, fetch_scope, None, f"{type(exc).__name__}: {exc}")
            continue

        if not isinstance(provider_res, dict):
            _add_top_error(provider, org_label, fetch_scope, None, "unexpected_payload: expected dict")
            continue

        effective_org = str(provider_res.get("org") or org_label)
        provider_errors = provider_res.get("errors") if isinstance(provider_res.get("errors"), list) else []
        for err in provider_errors:
            if isinstance(err, dict):
                _add_top_error(
                    provider,
                    effective_org,
                    str(err.get("scope") or fetch_scope),
                    err.get("status"),
                    str(err.get("message") or ""),
                )

        if any(isinstance(e, dict) and e.get("scope") == "rate_limit" for e in provider_errors):
            rate_limited_providers.add(provider)

        provider_notes = provider_res.get("notes") if isinstance(provider_res.get("notes"), list) else []
        for note in provider_notes:
            _add_note(note)

        raw_repos = provider_res.get("repos") if isinstance(provider_res.get("repos"), list) else []
        if raw_repos or not provider_errors:
            succeeded_targets += 1

        all_findings.extend(callback_findings)
        for snap_err in callback_snap_errors:
            _add_top_error(
                provider,
                effective_org,
                snap_err["scope"],
                snap_err["status"],
                snap_err["message"],
            )
        for note in callback_notes:
            _add_note(note)

        for snap in raw_repos:
            if not isinstance(snap, dict):
                continue
            already_parsed = id(snap) in parsed_ids or (
                "files" not in snap
                and "pipelines" in snap
                and "iac_declarations" in snap
                and str(snap.get("full_name") or "") in parsed_full_names
            )
            if already_parsed:
                snap["org"] = effective_org
                repositories.append(snap)
                continue

            rec, r_findings, r_snap_errors, r_notes = _process_snapshot(
                snap, provider=provider, org_label=effective_org
            )
            all_findings.extend(r_findings)
            for snap_err in r_snap_errors:
                _add_top_error(
                    provider,
                    effective_org,
                    snap_err["scope"],
                    snap_err["status"],
                    snap_err["message"],
                )
            for note in r_notes:
                _add_note(note)
            repositories.append(rec)

    if not top_errors:
        status = "scanned"
    elif repositories or succeeded_targets > 0:
        status = "partial"
    else:
        status = "error"

    summary = summarize_code_and_cicd(repositories, all_findings)
    configured_providers = sorted(
        {
            p
            for p, vals in (
                ("github", resolved_cfg.github_orgs),
                ("gitlab", resolved_cfg.gitlab_groups),
                ("bitbucket", resolved_cfg.bitbucket_workspaces),
                ("azure_devops", resolved_cfg.ado_orgs),
            )
            if vals
        }
    )
    errored_repos = sum(
        1 for r in repositories if isinstance(r, dict) and bool(r.get("errors"))
    )
    truncated_repos = sum(
        1 for r in repositories if isinstance(r, dict) and bool(r.get("truncated"))
    )
    summary["coverage"] = {
        "configured_providers": configured_providers,
        "repos_discovered": len(repositories),
        "repos_scanned": len(repositories) - errored_repos,
        "repos_errored": errored_repos,
        "repos_truncated": truncated_repos,
        "targets_total": len(targets),
        "targets_succeeded": succeeded_targets,
    }

    return {
        "status": status,
        "scanned_at": scanned_at,
        "repositories": repositories,
        "findings": all_findings,
        "summary": summary,
        "errors": top_errors,
        "notes": all_notes,
    }
