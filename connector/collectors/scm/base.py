"""Shared read-only SCM fetch helpers: path filtering, URL/secret scrubbing, and rate-limited HTTP."""

from __future__ import annotations

import base64
import contextlib
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import re
import time
from typing import Any, Callable, Iterator, Mapping, Sequence
from urllib.parse import quote, urlsplit, urlunsplit

import httpx

from net_guard import is_valid_scm_base_url

MAX_FILE_BYTES: int = 512 * 1024
MAX_FILES_PER_REPO: int = 300
MAX_REPO_TOTAL_BYTES: int = 20 * 1024 * 1024
DEFAULT_MAX_REPOS: int = 200
DEFAULT_TIMEOUT_SECONDS: float = 15.0
MAX_RETRIES: int = 3
MAX_SINGLE_SLEEP_SECONDS: float = 30.0
MAX_TOTAL_WAIT_SECONDS: float = 60.0
SAFETY_MAX_PAGES: int = 100
DEADLINE_ERROR_MESSAGE: str = "scan time limit reached"

SKIP_DIRS: frozenset[str] = frozenset(
    {
        "node_modules",
        ".venv",
        "venv",
        "vendor",
        "dist",
        "build",
        ".terraform",
        ".git",
        "__pycache__",
        ".tox",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".next",
        "site-packages",
    }
)

CI_DIRS: frozenset[str] = frozenset({".azure-pipelines", ".ado", "pipelines", "ci", ".gitlab"})
IAC_DIRS: frozenset[str] = frozenset(
    {
        "infra",
        "deploy",
        "cloudformation",
        "templates",
        "iac",
        "arm",
        "k8s",
        "kubernetes",
        "manifests",
        "charts",
        "helm",
        "kustomize",
        "gitops",
        "argocd",
        "flux",
        "terraform",
        "bicep",
        "cdk.out",
    }
)
MANIFEST_EXACT_NAMES: frozenset[str] = frozenset(
    {
        "pyproject.toml",
        "package.json",
        "pipfile",
        "environment.yml",
        "environment.yaml",
        ".mcp.json",
    }
)

_LINK_NEXT_RE = re.compile(r'<([^>]+)>\s*;\s*[^,]*\brel="?next"?', re.IGNORECASE)
_ORG_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def validate_org_name(name: str, *, allow_slash: bool = False) -> str | None:
    """Validate an org or group identifier; return an error reason string or None if valid.

    Rejects empty strings, `.`, `..`, any `.`/`..` path segment, leading/trailing/empty `/`
    segments, and characters outside `[A-Za-z0-9._-]` (`/` allowed only between segments
    when `allow_slash=True`, e.g. GitLab subgroups).
    """
    if not isinstance(name, str) or not name.strip():
        return "org/group name is empty"
    if name != name.strip():
        return "org/group name contains surrounding whitespace"
    if name.startswith("/") or name.endswith("/"):
        return "org/group name must not start or end with '/'"
    if allow_slash:
        for seg in name.split("/"):
            if not seg:
                return "org/group name contains an empty path segment"
            if seg in (".", ".."):
                return f"org/group name contains disallowed segment {seg!r}"
            if not _ORG_SEGMENT_RE.fullmatch(seg):
                return "org/group name contains invalid characters"
        return None
    if name in (".", ".."):
        return f"org/group name {name!r} is disallowed"
    if not _ORG_SEGMENT_RE.fullmatch(name):
        return "org/group name contains invalid characters"
    return None


def normalize_repo_path(path: str) -> str:
    """Normalize a repository path to a safe repo-relative POSIX path, or '' if invalid."""
    raw = (path or "").strip().replace("\\", "/")
    if not raw or raw.endswith("/"):
        return ""
    parts = [seg for seg in raw.split("/") if seg and seg != "."]
    if not parts or any(seg == ".." for seg in parts):
        return ""
    return "/".join(parts)


def is_in_skipped_dir(path: str) -> bool:
    """Return True if `path` is invalid or sits inside a vendored/build/cache directory."""
    norm = normalize_repo_path(path)
    if not norm:
        return True
    dir_parts = norm.split("/")[:-1]
    return any(seg.lower() in SKIP_DIRS for seg in dir_parts)


def is_secret_env_file(path: str) -> bool:
    """Return True if `path` targets a dotenv file (`.env` or `.env.*`), which must never be fetched."""
    norm = normalize_repo_path(path)
    if not norm:
        return False
    fname = norm.rsplit("/", 1)[-1].lower()
    return fname == ".env" or fname.startswith(".env.")


def is_relevant_path(path: str) -> bool:
    """Return True iff `path` is a CI config, IaC definition, or AI-relevant manifest outside vendored dirs."""
    norm = normalize_repo_path(path)
    if not norm:
        return False
    parts = norm.split("/")
    dir_parts = [seg.lower() for seg in parts[:-1]]
    fname = parts[-1].lower()

    if any(seg in SKIP_DIRS for seg in dir_parts):
        return False

    # Hard privacy rule: never fetch .env files regardless of directory.
    if is_secret_env_file(norm):
        return False

    # CI configs
    if len(dir_parts) >= 2 and dir_parts[0] == ".github" and dir_parts[1] in ("workflows", "actions"):
        if fname.endswith((".yml", ".yaml")):
            return True
    if fname in (".gitlab-ci.yml", ".gitlab-ci.yaml", "cloudbuild.yml", "cloudbuild.yaml", "buildspec.yml", "buildspec.yaml"):
        return True
    if fname in ("azure-pipelines.yml", "azure-pipelines.yaml"):
        return True
    if fname in ("bitbucket-pipelines.yml", "bitbucket-pipelines.yaml") and len(dir_parts) == 0:
        return True
    if any(seg in CI_DIRS for seg in dir_parts) and fname.endswith((".yml", ".yaml")):
        return True

    # IaC
    if fname.endswith((".tf", ".tf.json", ".tfvars", ".tfvars.json", ".bicep", ".bicepparam", ".template.json", ".template")):
        return True
    if fname in (
        "template.yml",
        "template.yaml",
        "sam.yml",
        "sam.yaml",
        "serverless.yml",
        "serverless.yaml",
        "azure.yml",
        "azure.yaml",
        "azuredeploy.json",
        "terragrunt.hcl",
        "pulumi.yml",
        "pulumi.yaml",
    ) or (fname.startswith("pulumi.") and fname.endswith((".yml", ".yaml"))):
        return True
    if (fname.startswith(("docker-compose", "compose")) and fname.endswith((".yml", ".yaml"))):
        return True
    if any(seg in IAC_DIRS for seg in dir_parts) and fname.endswith((".json", ".yaml", ".yml")):
        return True

    # Manifests & MCP configs
    if fname.endswith(".txt") and (fname.startswith("requirements") or fname.endswith("requirements.txt")):
        return True
    if fname in (".mcp.json", "claude_desktop_config.json", "langgraph.json", "fastmcp.json") or fname in MANIFEST_EXACT_NAMES:
        return True
    if fname == "mcp.json" and len(dir_parts) >= 1 and dir_parts[-1] in (".cursor", ".vscode"):
        return True
    if fname == "settings.json" and len(dir_parts) >= 1 and dir_parts[-1] == ".claude":
        return True
    if (
        fname == "dockerfile"
        or (fname.startswith("dockerfile") and not fname.endswith((".md", ".txt", ".png", ".svg")))
        or fname.endswith(".dockerfile")
    ):
        return True

    return False


def path_priority_rank(path: str) -> int:
    """Return lower rank for higher-priority reconciliation files (IaC > CI/CD > MCP > generic manifests)."""
    norm = normalize_repo_path(path)
    if not norm:
        return 9
    parts = norm.split("/")
    dir_parts = [seg.lower() for seg in parts[:-1]]
    fname = parts[-1].lower()
    if fname.endswith((".tf", ".tf.json", ".tfvars", ".tfvars.json", ".bicep", ".bicepparam", ".template.json", ".template")) or fname in ("terragrunt.hcl", "azuredeploy.json", "sam.yml", "sam.yaml", "template.yml", "template.yaml"):
        return 0
    if any(seg in IAC_DIRS for seg in dir_parts) and fname.endswith((".json", ".yaml", ".yml")):
        return 1
    if (
        (len(dir_parts) >= 1 and dir_parts[0] == ".github" and fname.endswith((".yml", ".yaml")))
        or fname in (".gitlab-ci.yml", ".gitlab-ci.yaml", "azure-pipelines.yml", "azure-pipelines.yaml", "bitbucket-pipelines.yml", "bitbucket-pipelines.yaml", "cloudbuild.yml", "cloudbuild.yaml", "buildspec.yml", "buildspec.yaml")
        or (any(seg in CI_DIRS for seg in dir_parts) and fname.endswith((".yml", ".yaml")))
    ):
        return 2
    if fname in (".mcp.json", "mcp.json", "claude_desktop_config.json", "langgraph.json", "fastmcp.json") or (fname == "settings.json" and len(dir_parts) >= 1 and dir_parts[-1] == ".claude"):
        return 3
    if fname.endswith("requirements.txt") or fname in MANIFEST_EXACT_NAMES or "dockerfile" in fname or fname.startswith(("docker-compose", "compose")):
        return 4
    return 5


def prioritize_relevant_paths(paths: Sequence[str], *, force: bool = False) -> list[str]:
    """Order candidate repo paths so IaC, CI/CD, and MCP files survive MAX_FILES_PER_REPO truncation.

    When `len(paths) <= MAX_FILES_PER_REPO` and `force` is False, preserves deterministic
    alphabetical order so no relevant files are dropped or unnecessarily reordered.
    """
    if not force and len(paths) <= MAX_FILES_PER_REPO:
        return sorted(paths)
    return sorted(paths, key=lambda p: (path_priority_rank(p), normalize_repo_path(p).lower()))


def sanitize_web_url(url: str) -> str:
    """Strip userinfo, query parameters, and fragments from a web URL so tokens never leak."""
    raw = (url or "").strip()
    if not raw:
        return ""
    parts = urlsplit(raw)
    if not parts.scheme or not parts.hostname:
        return ""
    host = parts.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parts.port}" if parts.port else host
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def scrub_secrets(text: str, secrets: Sequence[str]) -> str:
    """Replace any raw, URL-encoded, or Base64-encoded secret tokens in `text` with `[REDACTED]`."""
    cleaned = str(text or "")
    if not cleaned or not secrets:
        return cleaned
    variants: list[str] = []
    for secret in secrets:
        if not secret:
            continue
        variants.append(secret)
        encoded = quote(secret, safe="")
        if encoded != secret:
            variants.append(encoded)
        b64_raw = base64.b64encode(secret.encode("utf-8")).decode("ascii")
        b64_pat = base64.b64encode(f":{secret}".encode("utf-8")).decode("ascii")
        variants.extend([b64_pat, b64_raw])
    for candidate in sorted(set(variants), key=len, reverse=True):
        if candidate:
            cleaned = cleaned.replace(candidate, "[REDACTED]")
    return cleaned


def make_error(
    scope: str,
    status: int | None,
    message: str,
    *,
    secrets: Sequence[str] = (),
) -> dict[str, Any]:
    """Construct a structured, scrubbed error record."""
    return {
        "scope": scope,
        "status": status,
        "message": scrub_secrets(message, secrets),
    }


def make_repo_snapshot(
    *,
    full_name: str,
    url: str,
    default_branch: str,
    commit_sha: str,
    archived: bool,
    files: list[dict[str, str]],
    secret_names: list[str],
    skipped_files: int,
    errors: list[dict[str, Any]],
    truncated: bool = False,
) -> dict[str, Any]:
    """Construct a JSON-serializable `RepoSnapshot` dict."""
    return {
        "full_name": full_name,
        "url": sanitize_web_url(url),
        "default_branch": default_branch,
        "commit_sha": commit_sha,
        "archived": bool(archived),
        "files": files,
        "secret_names": sorted(set(secret_names)),
        "skipped_files": int(skipped_files),
        "truncated": bool(truncated),
        "errors": errors,
    }


def finalize_repo_snapshot(
    snapshot: dict[str, Any],
    *,
    on_repo: Callable[[dict[str, Any]], dict[str, Any]] | None,
    errors: list[dict[str, Any]],
    secrets: Sequence[str] = (),
) -> dict[str, Any]:
    """Pass a finished `RepoSnapshot` through `on_repo`, isolating exceptions with `files: []`."""
    if on_repo is None:
        return snapshot
    try:
        return on_repo(snapshot)
    except Exception as exc:  # noqa: BLE001
        full_name = str(snapshot.get("full_name") or "unknown")
        err = make_error(
            f"repo:{full_name}:on_repo",
            None,
            f"on_repo_error: {type(exc).__name__}",  # never the message: it can quote file text
            secrets=secrets,
        )
        repo_errs = list(snapshot.get("errors") or [])
        repo_errs.append(err)
        errors.append(dict(err))
        fallback = dict(snapshot)
        fallback["files"] = []
        fallback["errors"] = repo_errs
        return fallback


def make_provider_result(
    *,
    provider: str,
    org: str,
    repos: list[dict[str, Any]],
    errors: list[dict[str, Any]],
    truncated: bool,
    notes: list[str] | None = None,
) -> dict[str, Any]:
    """Construct a JSON-serializable top-level SCM provider result dict."""
    return {
        "provider": provider,
        "org": org,
        "repos": repos,
        "errors": errors,
        "notes": list(notes) if notes else [],
        "truncated": bool(truncated),
    }


@contextlib.contextmanager
def borrow_client(client: httpx.Client | None, *, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> Iterator[httpx.Client]:
    """Yield a caller-supplied `httpx.Client` without closing it, or open and close an owned one."""
    if client is not None:
        yield client
        return
    with httpx.Client(timeout=timeout, follow_redirects=False) as owned:
        yield owned


@dataclass
class WaitBudget:
    """Tracks bounded rate-limit retry sleeps and scan deadline across a single provider fetch."""

    sleep_fn: Callable[[float], None] = time.sleep
    max_single_sleep: float = MAX_SINGLE_SLEEP_SECONDS
    max_total_wait: float = MAX_TOTAL_WAIT_SECONDS
    total_waited: float = 0.0
    deadline: float | None = None
    deadline_hit: bool = False
    rate_limit_exhausted: bool = False
    rate_limit_status: int | None = None

    def is_deadline_exceeded(self) -> bool:
        """Return True once the monotonic scan deadline has been reached."""
        if self.deadline_hit:
            return True
        if self.deadline is not None and time.monotonic() >= self.deadline:
            self.deadline_hit = True
            return True
        return False

    @property
    def stopped(self) -> bool:
        """Return True if a prior check already triggered deadline or rate-limit stop."""
        return self.rate_limit_exhausted or self.deadline_hit

    def should_stop(self) -> bool:
        """Return True when no further HTTP requests may start (deadline or spent rate-limit budget)."""
        return self.rate_limit_exhausted or self.is_deadline_exceeded()

    def remaining(self) -> float:
        return max(0.0, self.max_total_wait - self.total_waited)

    def sleep(self, requested_seconds: float) -> bool:
        """Sleep up to the bounded budget; return False if wait budget or deadline is exceeded."""
        if self.is_deadline_exceeded():
            return False
        req = max(0.0, float(requested_seconds))
        rem = self.remaining()
        if req > 0.0 and rem <= 0.0:
            return False
        delay = min(req, self.max_single_sleep, rem) if req > 0.0 else 0.0
        if self.deadline is not None:
            left = self.deadline - time.monotonic()
            if left <= 0.0 or delay >= left:
                self.deadline_hit = True
                return False
        self.sleep_fn(delay)
        self.total_waited += delay
        return True


def parse_retry_delay(
    headers: Mapping[str, str] | None,
    *,
    now_fn: Callable[[], float] = time.time,
) -> float | None:
    """Parse seconds to wait from `Retry-After` (delta or HTTP-date) or `X-RateLimit-Reset`."""
    if not headers:
        return None
    lower = {str(k).lower(): str(v).strip() for k, v in headers.items()}

    retry_after = lower.get("retry-after")
    if retry_after:
        try:
            return max(0.0, float(retry_after))
        except ValueError:
            pass
        try:
            dt = parsedate_to_datetime(retry_after)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            now_dt = datetime.fromtimestamp(now_fn(), tz=timezone.utc)
            return max(0.0, (dt - now_dt).total_seconds())
        except (TypeError, ValueError, IndexError):
            pass

    reset_raw = lower.get("x-ratelimit-reset")
    if reset_raw:
        try:
            return max(0.0, float(reset_raw) - float(now_fn()))
        except ValueError:
            pass

    return None


def parse_link_next(link_header: str | None, *, allowed_origin: str | None = None) -> str | None:
    """Extract the `rel=\"next\"` URL from an RFC 5988 `Link` header, enforcing same-origin when given."""
    if not link_header:
        return None
    match = _LINK_NEXT_RE.search(link_header)
    if not match:
        return None
    candidate = match.group(1).strip()
    if allowed_origin:
        want = urlsplit(allowed_origin)
        got = urlsplit(candidate)
        if (got.scheme.lower(), got.netloc.lower()) != (want.scheme.lower(), want.netloc.lower()):
            return None
    return candidate


def _is_rate_limited(resp: httpx.Response, *, github_rate_limit: bool) -> bool:
    if resp.status_code == 429:
        return True
    if github_rate_limit and resp.status_code == 403:
        remaining = (resp.headers.get("X-RateLimit-Remaining") or "").strip()
        if remaining == "0":
            return True
        if (resp.headers.get("Retry-After") or "").strip():
            return True
    return False


def safe_get(
    client: httpx.Client,
    url: str,
    *,
    scope: str,
    errors: list[dict[str, Any]],
    headers: Mapping[str, str] | None = None,
    params: Mapping[str, Any] | None = None,
    wait_budget: WaitBudget,
    github_rate_limit: bool = False,
    max_retries: int = MAX_RETRIES,
    secrets: Sequence[str] = (),
    now_fn: Callable[[], float] = time.time,
    return_on_status: frozenset[int] = frozenset(),
) -> httpx.Response | None:
    """Perform an isolated GET with bounded retries on 429 or GitHub rate-limit 403."""
    for attempt in range(max_retries + 1):
        if wait_budget.should_stop():
            return None
        try:
            resp = client.get(url, headers=headers, params=params, follow_redirects=False)
        except httpx.TimeoutException as exc:
            errors.append(make_error(scope, None, f"timeout: {exc}", secrets=secrets))
            return None
        except httpx.HTTPError as exc:
            errors.append(make_error(scope, None, f"http_error: {type(exc).__name__}: {exc}", secrets=secrets))
            return None

        if _is_rate_limited(resp, github_rate_limit=github_rate_limit):
            if attempt < max_retries:
                delay = parse_retry_delay(resp.headers, now_fn=now_fn)
                if delay is None:
                    delay = min(wait_budget.max_single_sleep, float(2**attempt))
                if wait_budget.sleep(delay):
                    continue
                if wait_budget.deadline_hit:
                    return None
                wait_budget.rate_limit_exhausted = True
                wait_budget.rate_limit_status = resp.status_code
                return None
            if wait_budget.remaining() <= 0.0:
                wait_budget.rate_limit_exhausted = True
                wait_budget.rate_limit_status = resp.status_code
                return None
            wait_budget.rate_limit_status = resp.status_code
            errors.append(
                make_error(scope, resp.status_code, f"rate_limited: HTTP {resp.status_code}", secrets=secrets)
            )
            return None

        if resp.status_code in return_on_status:
            return resp

        if 300 <= resp.status_code < 400:
            errors.append(
                make_error(scope, resp.status_code, f"redirect_not_followed: HTTP {resp.status_code}", secrets=secrets)
            )
            return None

        if resp.status_code >= 400:
            errors.append(make_error(scope, resp.status_code, f"HTTP {resp.status_code}", secrets=secrets))
            return None

        return resp

    return None


def decode_json(
    resp: httpx.Response,
    *,
    scope: str,
    errors: list[dict[str, Any]],
    secrets: Sequence[str] = (),
) -> Any | None:
    """Safely parse JSON from an HTTP response, recording an isolated error on failure."""
    try:
        return resp.json()
    except ValueError as exc:
        errors.append(make_error(scope, resp.status_code, f"invalid_json: {exc}", secrets=secrets))
        return None
