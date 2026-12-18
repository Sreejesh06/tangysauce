"""Read-only Bitbucket Cloud REST v2.0 workspace/repo fetcher for AI discovery."""

from __future__ import annotations

import base64
import time
from typing import Any, Callable
from urllib.parse import quote, urlsplit

import httpx

from .base import (
    DEADLINE_ERROR_MESSAGE,
    DEFAULT_MAX_REPOS,
    MAX_FILES_PER_REPO,
    SAFETY_MAX_PAGES,
    WaitBudget,
    borrow_client,
    decode_json,
    finalize_repo_snapshot,
    is_relevant_path,
    make_error,
    make_provider_result,
    make_repo_snapshot,
    normalize_repo_path,
    safe_get,
    sanitize_web_url,
    scrub_secrets,
    validate_org_name,
)

DEFAULT_BITBUCKET_BASE_URL = "https://api.bitbucket.org/2.0"
BITBUCKET_MAX_FILE_BYTES: int = 1024 * 1024


def _is_valid_bitbucket_base_url(
    url: str,
    *,
    allow_insecure_local_for_tests: bool = False,
) -> bool:
    """Return True iff `url` is HTTPS with a host, or local HTTP when explicitly allowed for tests."""
    cleaned = (url or "").strip()
    if not cleaned:
        return False
    try:
        parts = urlsplit(cleaned)
    except ValueError:
        return False
    if parts.username is not None or parts.password is not None:
        return False
    if parts.query or parts.fragment:
        return False
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if not host:
        return False
    if scheme == "https":
        return True
    if allow_insecure_local_for_tests and scheme == "http" and host in ("127.0.0.1", "localhost"):
        return True
    return False


def _bitbucket_headers(*, token: str, username: str, app_password: str) -> dict[str, str]:
    headers: dict[str, str] = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    elif username and app_password:
        encoded = base64.b64encode(f"{username}:{app_password}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {encoded}"
    return headers


def _validate_same_origin_next(
    next_raw: Any,
    *,
    allowed_origin: str,
    scope: str,
    errors: list[dict[str, Any]],
    secrets: tuple[str, ...],
) -> tuple[str | None, bool]:
    """Validate a Bitbucket `next` pagination URL against `allowed_origin`.

    Returns `(next_url, rejected)`. Rejects cross-origin URLs and URLs carrying userinfo.
    """
    if not isinstance(next_raw, str):
        return None, False
    candidate = next_raw.strip()
    if not candidate:
        return None, False
    want = urlsplit(allowed_origin)
    try:
        got = urlsplit(candidate)
    except ValueError:
        errors.append(make_error(scope, None, "invalid_pagination_url", secrets=secrets))
        return None, True
    if (
        got.username is not None
        or got.password is not None
        or (got.scheme.lower(), got.netloc.lower()) != (want.scheme.lower(), want.netloc.lower())
    ):
        errors.append(make_error(scope, None, "cross_origin_pagination_rejected", secrets=secrets))
        return None, True
    return candidate, False


def _extract_mainbranch(item: dict[str, Any]) -> tuple[str, str]:
    """Extract `(branch_name, commit_sha)` from a Bitbucket repo dict's `mainbranch`."""
    mainbranch = item.get("mainbranch")
    if isinstance(mainbranch, dict):
        name = str(mainbranch.get("name") or "").strip()
        target = mainbranch.get("target")
        commit_sha = str(target.get("hash") or "").strip() if isinstance(target, dict) else ""
        return name, commit_sha
    if isinstance(mainbranch, str):
        return mainbranch.strip(), ""
    return str(item.get("default_branch") or "").strip(), ""


def _extract_html_url(item: dict[str, Any], *, workspace: str, repo_slug: str) -> str:
    links = item.get("links")
    html_link = links.get("html") if isinstance(links, dict) else None
    raw_href = html_link.get("href") if isinstance(html_link, dict) else ""
    return str(raw_href or f"https://bitbucket.org/{workspace}/{repo_slug}")


def _list_workspace_repos(
    client: httpx.Client,
    api_base: str,
    workspace: str,
    *,
    max_repos: int,
    headers: dict[str, str],
    wait_budget: WaitBudget,
    errors: list[dict[str, Any]],
    secrets: tuple[str, ...],
    now_fn: Callable[[], float],
) -> tuple[list[dict[str, Any]], bool]:
    repos: list[dict[str, Any]] = []
    truncated = False
    if max_repos <= 0:
        return repos, False

    ws_enc = quote(workspace, safe="")
    next_url: str | None = f"{api_base}/repositories/{ws_enc}?pagelen=50"
    seen_urls: set[str] = set()
    pages = 0
    scope = f"workspace:{workspace}:repos"

    while next_url:
        if wait_budget.should_stop():
            truncated = True
            break
        if next_url in seen_urls or pages >= SAFETY_MAX_PAGES:
            truncated = True
            break
        seen_urls.add(next_url)
        pages += 1

        resp = safe_get(
            client,
            next_url,
            scope=scope,
            errors=errors,
            headers=headers,
            wait_budget=wait_budget,
            secrets=secrets,
            now_fn=now_fn,
        )
        if resp is None:
            break

        data = decode_json(resp, scope=scope, errors=errors, secrets=secrets)
        if not isinstance(data, dict) or not isinstance(data.get("values"), list):
            if data is not None:
                errors.append(
                    make_error(
                        scope,
                        resp.status_code,
                        "unexpected_payload: expected dict with values list",
                        secrets=secrets,
                    )
                )
            break

        validated_next, rejected = _validate_same_origin_next(
            data.get("next"),
            allowed_origin=api_base,
            scope=scope,
            errors=errors,
            secrets=secrets,
        )
        if rejected:
            truncated = True

        for item in data["values"]:
            if not isinstance(item, dict):
                continue
            if len(repos) >= max_repos:
                truncated = True
                return repos, truncated
            repos.append(item)

        if len(repos) >= max_repos and validated_next:
            truncated = True
            break
        next_url = validated_next

    return repos, truncated


def _resolve_branch_commit(
    client: httpx.Client,
    api_base: str,
    ws_enc: str,
    slug_enc: str,
    full_name: str,
    default_branch: str,
    *,
    headers: dict[str, str],
    wait_budget: WaitBudget,
    repo_errors: list[dict[str, Any]],
    secrets: tuple[str, ...],
    now_fn: Callable[[], float],
) -> str:
    """Resolve commit hash via `/refs/branches/{branch}`, returning `""` on failure."""
    if not default_branch:
        return ""
    url = f"{api_base}/repositories/{ws_enc}/{slug_enc}/refs/branches/{quote(default_branch, safe='')}"
    scope = f"repo:{full_name}:branch"
    resp = safe_get(
        client,
        url,
        scope=scope,
        errors=repo_errors,
        headers=headers,
        wait_budget=wait_budget,
        secrets=secrets,
        now_fn=now_fn,
    )
    if resp is None:
        return ""
    data = decode_json(resp, scope=scope, errors=repo_errors, secrets=secrets)
    if not isinstance(data, dict):
        return ""
    target = data.get("target")
    if isinstance(target, dict) and target.get("hash"):
        return str(target["hash"]).strip()
    if data.get("hash"):
        return str(data["hash"]).strip()
    return ""


def _list_repo_src_tree(
    client: httpx.Client,
    api_base: str,
    ws_enc: str,
    slug_enc: str,
    full_name: str,
    ref: str,
    *,
    headers: dict[str, str],
    wait_budget: WaitBudget,
    repo_errors: list[dict[str, Any]],
    secrets: tuple[str, ...],
    now_fn: Callable[[], float],
) -> tuple[dict[str, int | None], bool]:
    """Recursively list relevant repository file paths and sizes via `/src/{commit}/`."""
    by_path: dict[str, int | None] = {}
    repo_truncated = False
    next_url: str | None = (
        f"{api_base}/repositories/{ws_enc}/{slug_enc}/src/{quote(ref, safe='')}/?pagelen=100&max_depth=10"
    )
    seen_urls: set[str] = set()
    pages = 0
    scope = f"repo:{full_name}:tree"

    while next_url:
        if wait_budget.should_stop():
            repo_truncated = True
            break
        if next_url in seen_urls or pages >= SAFETY_MAX_PAGES:
            repo_truncated = True
            break
        seen_urls.add(next_url)
        pages += 1

        resp = safe_get(
            client,
            next_url,
            scope=scope,
            errors=repo_errors,
            headers=headers,
            wait_budget=wait_budget,
            secrets=secrets,
            now_fn=now_fn,
        )
        if resp is None:
            break

        data = decode_json(resp, scope=scope, errors=repo_errors, secrets=secrets)
        if not isinstance(data, dict) or not isinstance(data.get("values"), list):
            if data is not None:
                repo_errors.append(
                    make_error(
                        scope,
                        resp.status_code,
                        "unexpected_payload: expected dict with values list",
                        secrets=secrets,
                    )
                )
            break

        for entry in data["values"]:
            if not isinstance(entry, dict):
                continue
            entry_type = str(entry.get("type") or "").strip().lower()
            if entry_type and entry_type != "commit_file":
                continue
            norm_path = normalize_repo_path(str(entry.get("path") or ""))
            if not norm_path or not is_relevant_path(norm_path):
                continue
            raw_size = entry.get("size")
            size_val = raw_size if isinstance(raw_size, int) and not isinstance(raw_size, bool) else None
            by_path[norm_path] = size_val

        next_url, rejected = _validate_same_origin_next(
            data.get("next"),
            allowed_origin=api_base,
            scope=scope,
            errors=repo_errors,
            secrets=secrets,
        )
        if rejected:
            repo_truncated = True

    return by_path, repo_truncated


def fetch_bitbucket_workspace(
    workspace: str,
    token: str = "",
    *,
    username: str = "",
    app_password: str = "",
    base_url: str = DEFAULT_BITBUCKET_BASE_URL,
    max_repos: int = DEFAULT_MAX_REPOS,
    client: httpx.Client | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    now_fn: Callable[[], float] | None = None,
    on_repo: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    deadline: float | None = None,
    allow_insecure_local_for_tests: bool = False,
) -> dict[str, Any]:
    """Enumerate repositories in a Bitbucket Cloud workspace and fetch AI-relevant files.

    Strictly read-only; enforces HTTPS by default (local HTTP allowed only when
    `allow_insecure_local_for_tests=True`), never follows 3xx redirects, and scrubs all
    tokens/passwords from errors and sanitized URLs.
    """
    workspace_clean = workspace.strip() if isinstance(workspace, str) else ""
    basic_pair = f"{username}:{app_password}" if (username and app_password) else ""
    secrets = tuple(s for s in (token, app_password, basic_pair) if s)

    invalid_reason = validate_org_name(workspace, allow_slash=False)
    if invalid_reason is not None:
        return make_provider_result(
            provider="bitbucket",
            org=workspace_clean,
            repos=[],
            errors=[make_error("config", None, invalid_reason, secrets=secrets)],
            notes=[],
            truncated=False,
        )

    if not _is_valid_bitbucket_base_url(
        base_url,
        allow_insecure_local_for_tests=allow_insecure_local_for_tests,
    ):
        return make_provider_result(
            provider="bitbucket",
            org=workspace_clean,
            repos=[],
            errors=[
                make_error(
                    "config",
                    None,
                    "base_url must use https with a valid host",
                    secrets=secrets,
                )
            ],
            notes=[],
            truncated=False,
        )

    api_base = base_url.strip().rstrip("/")
    headers = _bitbucket_headers(token=token, username=username, app_password=app_password)
    clock = now_fn or time.time
    wait_budget = WaitBudget(sleep_fn=sleep_fn or time.sleep, deadline=deadline)

    errors: list[dict[str, Any]] = []
    notes: list[str] = []
    snapshots: list[dict[str, Any]] = []
    truncated = False

    if max_repos <= 0:
        return make_provider_result(
            provider="bitbucket",
            org=workspace_clean,
            repos=[],
            errors=[],
            notes=notes,
            truncated=False,
        )

    ws_enc = quote(workspace_clean, safe="")

    with borrow_client(client) as http:
        raw_repos, ws_truncated = _list_workspace_repos(
            http,
            api_base,
            workspace_clean,
            max_repos=max_repos,
            headers=headers,
            wait_budget=wait_budget,
            errors=errors,
            secrets=secrets,
            now_fn=clock,
        )
        truncated = truncated or ws_truncated

        for item in raw_repos:
            if wait_budget.should_stop():
                truncated = True
                break

            slug = str(item.get("slug") or "").strip()
            full_name = str(item.get("full_name") or "").strip()
            if not slug and "/" in full_name:
                slug = full_name.split("/", 1)[1].strip()
            if not full_name and slug:
                full_name = f"{workspace_clean}/{slug}"
            if not slug or not full_name or validate_org_name(slug, allow_slash=False) is not None:
                continue

            html_url = sanitize_web_url(_extract_html_url(item, workspace=workspace_clean, repo_slug=slug))
            default_branch, commit_sha = _extract_mainbranch(item)
            archived = bool(item.get("archived", False) or item.get("is_archived", False))

            if archived:
                snap = make_repo_snapshot(
                    full_name=full_name,
                    url=html_url,
                    default_branch=default_branch,
                    commit_sha="",
                    archived=True,
                    files=[],
                    secret_names=[],
                    skipped_files=0,
                    errors=[],
                )
                snapshots.append(finalize_repo_snapshot(snap, on_repo=on_repo, errors=errors, secrets=secrets))
                continue

            slug_enc = quote(slug, safe="")
            repo_errors: list[dict[str, Any]] = []
            repo_truncated = False
            files: list[dict[str, str]] = []
            skipped_files = 0

            if (
                not default_branch
                and "mainbranch" not in item
                and "default_branch" not in item
                and not wait_budget.should_stop()
            ):
                meta_resp = safe_get(
                    http,
                    f"{api_base}/repositories/{ws_enc}/{slug_enc}",
                    scope=f"repo:{full_name}:meta",
                    errors=repo_errors,
                    headers=headers,
                    wait_budget=wait_budget,
                    secrets=secrets,
                    now_fn=clock,
                )
                if meta_resp is not None:
                    meta_data = decode_json(
                        meta_resp,
                        scope=f"repo:{full_name}:meta",
                        errors=repo_errors,
                        secrets=secrets,
                    )
                    if isinstance(meta_data, dict):
                        default_branch, commit_sha = _extract_mainbranch(meta_data)
                        if not html_url:
                            html_url = sanitize_web_url(
                                _extract_html_url(meta_data, workspace=workspace_clean, repo_slug=slug)
                            )

            if default_branch and not wait_budget.should_stop():
                if default_branch in (".", "..") or ".." in default_branch.split("/"):
                    repo_errors.append(
                        make_error(f"repo:{full_name}:branch", None, "invalid default branch name", secrets=secrets)
                    )
                else:
                    if not commit_sha:
                        commit_sha = _resolve_branch_commit(
                            http,
                            api_base,
                            ws_enc,
                            slug_enc,
                            full_name,
                            default_branch,
                            headers=headers,
                            wait_budget=wait_budget,
                            repo_errors=repo_errors,
                            secrets=secrets,
                            now_fn=clock,
                        )
                    if wait_budget.stopped:
                        repo_truncated = True
                    else:
                        ref = commit_sha or default_branch
                        by_path, tree_truncated = _list_repo_src_tree(
                            http,
                            api_base,
                            ws_enc,
                            slug_enc,
                            full_name,
                            ref,
                            headers=headers,
                            wait_budget=wait_budget,
                            repo_errors=repo_errors,
                            secrets=secrets,
                            now_fn=clock,
                        )
                        repo_truncated = repo_truncated or tree_truncated

                        sorted_paths = sorted(by_path.keys())
                        if len(sorted_paths) > MAX_FILES_PER_REPO:
                            skipped_files += len(sorted_paths) - MAX_FILES_PER_REPO
                            sorted_paths = sorted_paths[:MAX_FILES_PER_REPO]
                            repo_truncated = True

                        ref_enc = quote(ref, safe="")
                        for idx, norm_path in enumerate(sorted_paths):
                            if wait_budget.should_stop():
                                skipped_files += len(sorted_paths) - idx
                                repo_truncated = True
                                break
                            size_val = by_path[norm_path]
                            if size_val is not None and size_val > BITBUCKET_MAX_FILE_BYTES:
                                skipped_files += 1
                                continue

                            encoded_path = quote(norm_path, safe="/")
                            file_url = f"{api_base}/repositories/{ws_enc}/{slug_enc}/src/{ref_enc}/{encoded_path}"
                            file_resp = safe_get(
                                http,
                                file_url,
                                scope=f"file:{full_name}:{norm_path}",
                                errors=repo_errors,
                                headers=headers,
                                wait_budget=wait_budget,
                                secrets=secrets,
                                now_fn=clock,
                            )
                            if file_resp is None and wait_budget.stopped:
                                skipped_files += len(sorted_paths) - idx
                                repo_truncated = True
                                break
                            if file_resp is None:
                                skipped_files += 1
                                continue

                            cl_header = (file_resp.headers.get("Content-Length") or "").strip()
                            if cl_header.isdigit() and int(cl_header) > BITBUCKET_MAX_FILE_BYTES:
                                skipped_files += 1
                                continue

                            raw_bytes = file_resp.content
                            if len(raw_bytes) > BITBUCKET_MAX_FILE_BYTES:
                                skipped_files += 1
                                continue

                            files.append({"path": norm_path, "text": raw_bytes.decode("utf-8", errors="replace")})

            truncated = truncated or repo_truncated
            errors.extend(dict(e) for e in repo_errors)
            snap = make_repo_snapshot(
                full_name=full_name,
                url=html_url,
                default_branch=default_branch,
                commit_sha=commit_sha,
                archived=False,
                files=files,
                secret_names=[],
                skipped_files=skipped_files,
                errors=repo_errors,
                truncated=repo_truncated,
            )
            snapshots.append(finalize_repo_snapshot(snap, on_repo=on_repo, errors=errors, secrets=secrets))
            if wait_budget.should_stop():
                truncated = True
                break

    if wait_budget.deadline_hit:
        truncated = True
        errors.append(make_error("deadline", None, DEADLINE_ERROR_MESSAGE))
    if wait_budget.rate_limit_exhausted:
        truncated = True
        errors.append(
            make_error(
                "rate_limit",
                wait_budget.rate_limit_status,
                f"rate limit wait budget exhausted (HTTP {wait_budget.rate_limit_status})",
            )
        )

    return make_provider_result(
        provider="bitbucket",
        org=workspace_clean,
        repos=snapshots,
        errors=errors,
        notes=notes,
        truncated=truncated,
    )


__all__ = [
    "BITBUCKET_MAX_FILE_BYTES",
    "DEFAULT_BITBUCKET_BASE_URL",
    "fetch_bitbucket_workspace",
    "is_relevant_path",
    "normalize_repo_path",
    "sanitize_web_url",
    "scrub_secrets",
]
