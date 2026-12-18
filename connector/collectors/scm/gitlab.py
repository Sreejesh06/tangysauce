"""Read-only GitLab REST v4 group/project fetcher for AI discovery (never calls `/variables`)."""

from __future__ import annotations

import time
from typing import Any, Callable
from urllib.parse import quote, urlsplit

import httpx

from .base import (
    DEADLINE_ERROR_MESSAGE,
    DEFAULT_MAX_REPOS,
    MAX_FILE_BYTES,
    MAX_FILES_PER_REPO,
    SAFETY_MAX_PAGES,
    WaitBudget,
    borrow_client,
    decode_json,
    finalize_repo_snapshot,
    is_in_skipped_dir,
    is_relevant_path,
    is_secret_env_file,
    make_error,
    make_provider_result,
    make_repo_snapshot,
    normalize_repo_path,
    safe_get,
    validate_org_name,
)

DEFAULT_GITLAB_BASE_URL = "https://gitlab.com"


def _is_valid_gitlab_base_url(
    url: str,
    *,
    allow_insecure_local_for_tests: bool = False,
) -> bool:
    """Return True iff `url` is HTTPS with a valid host, or local HTTP when allowed for tests."""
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


def _gitlab_headers(token: str) -> dict[str, str]:
    headers: dict[str, str] = {"Accept": "application/json"}
    if token:
        headers["PRIVATE-TOKEN"] = token
    return headers


def _resolve_local_ci_config_path(raw: str) -> str:
    """Resolve a project's repo-local `ci_config_path`, defaulting to `.gitlab-ci.yml`.

    Remote references (`path@other/project` or URLs) are not local repo files and return `""`.
    """
    cleaned = (raw or "").strip()
    if not cleaned:
        return ".gitlab-ci.yml"
    if "@" in cleaned or "://" in cleaned:
        return ""
    return normalize_repo_path(cleaned)


def _list_group_projects(
    client: httpx.Client,
    api_base: str,
    group: str,
    *,
    max_repos: int,
    headers: dict[str, str],
    wait_budget: WaitBudget,
    errors: list[dict[str, Any]],
    secrets: tuple[str, ...],
    now_fn: Callable[[], float],
) -> tuple[list[dict[str, Any]], bool]:
    projects: list[dict[str, Any]] = []
    truncated = False
    if max_repos <= 0:
        return projects, False

    url = f"{api_base}/groups/{quote(group, safe='')}/projects"
    page = "1"
    seen_pages: set[str] = set()
    page_count = 0

    while page:
        if wait_budget.should_stop():
            truncated = True
            break
        if page in seen_pages or page_count >= SAFETY_MAX_PAGES:
            truncated = True
            break
        seen_pages.add(page)
        page_count += 1

        resp = safe_get(
            client,
            url,
            scope=f"group:{group}:projects",
            errors=errors,
            headers=headers,
            params={
                "include_subgroups": "true",
                "archived": "false",
                "per_page": "100",
                "page": page,
            },
            wait_budget=wait_budget,
            secrets=secrets,
            now_fn=now_fn,
        )
        if resp is None:
            break

        data = decode_json(resp, scope=f"group:{group}:projects", errors=errors, secrets=secrets)
        if not isinstance(data, list):
            if data is not None:
                errors.append(
                    make_error(
                        f"group:{group}:projects",
                        resp.status_code,
                        "unexpected_payload: expected list",
                        secrets=secrets,
                    )
                )
            break

        next_page = (resp.headers.get("X-Next-Page") or "").strip()
        for item in data:
            if not isinstance(item, dict):
                continue
            if len(projects) >= max_repos:
                truncated = True
                return projects, truncated
            projects.append(item)

        if len(projects) >= max_repos and next_page:
            truncated = True
            break
        page = next_page

    return projects, truncated


def _resolve_branch_commit(
    client: httpx.Client,
    api_base: str,
    project_id: str,
    full_name: str,
    default_branch: str,
    *,
    headers: dict[str, str],
    wait_budget: WaitBudget,
    repo_errors: list[dict[str, Any]],
    secrets: tuple[str, ...],
    now_fn: Callable[[], float],
) -> str:
    """Resolve the HEAD commit SHA for `default_branch` via `/repository/branches/{branch}`.

    Returns `""` on failure (after recording an isolated error) so callers fall back to `default_branch`.
    """
    if not default_branch:
        return ""
    url = (
        f"{api_base}/projects/{quote(project_id, safe='')}/repository/branches/"
        f"{quote(default_branch, safe='')}"
    )
    resp = safe_get(
        client,
        url,
        scope=f"repo:{full_name}:branch",
        errors=repo_errors,
        headers=headers,
        wait_budget=wait_budget,
        secrets=secrets,
        now_fn=now_fn,
    )
    if resp is None:
        return ""
    data = decode_json(resp, scope=f"repo:{full_name}:branch", errors=repo_errors, secrets=secrets)
    if not isinstance(data, dict):
        return ""
    commit_obj = data.get("commit")
    if isinstance(commit_obj, dict) and commit_obj.get("id"):
        return str(commit_obj["id"]).strip()
    return ""


def _list_project_tree(
    client: httpx.Client,
    api_base: str,
    project_id: str,
    full_name: str,
    ref: str,
    *,
    headers: dict[str, str],
    wait_budget: WaitBudget,
    repo_errors: list[dict[str, Any]],
    secrets: tuple[str, ...],
    now_fn: Callable[[], float],
) -> tuple[list[str], bool]:
    blob_paths: list[str] = []
    repo_truncated = False
    url = f"{api_base}/projects/{quote(project_id, safe='')}/repository/tree"
    page = "1"
    seen_pages: set[str] = set()
    page_count = 0

    while page:
        if wait_budget.should_stop():
            repo_truncated = True
            break
        if page in seen_pages or page_count >= SAFETY_MAX_PAGES:
            repo_truncated = True
            break
        seen_pages.add(page)
        page_count += 1

        params: dict[str, str] = {"recursive": "true", "per_page": "100", "page": page}
        if ref:
            params["ref"] = ref

        resp = safe_get(
            client,
            url,
            scope=f"repo:{full_name}:tree",
            errors=repo_errors,
            headers=headers,
            params=params,
            wait_budget=wait_budget,
            secrets=secrets,
            now_fn=now_fn,
        )
        if resp is None:
            break

        data = decode_json(resp, scope=f"repo:{full_name}:tree", errors=repo_errors, secrets=secrets)
        if not isinstance(data, list):
            break

        for entry in data:
            if not isinstance(entry, dict) or entry.get("type") != "blob":
                continue
            norm = normalize_repo_path(str(entry.get("path") or ""))
            if norm:
                blob_paths.append(norm)

        page = (resp.headers.get("X-Next-Page") or "").strip()

    return blob_paths, repo_truncated


def fetch_gitlab_group(
    group: str,
    token: str,
    *,
    base_url: str = DEFAULT_GITLAB_BASE_URL,
    max_repos: int = DEFAULT_MAX_REPOS,
    client: httpx.Client | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    now_fn: Callable[[], float] | None = None,
    on_repo: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    deadline: float | None = None,
    allow_insecure_local_for_tests: bool = False,
) -> dict[str, Any]:
    """Enumerate projects in a GitLab group (including subgroups) and fetch AI-relevant files.

    Strictly read-only: never calls `/projects/:id/variables` or `/groups/:id/variables`.
    """
    group_clean = group.strip() if isinstance(group, str) else ""
    secrets = (token,) if token else ()
    invalid_reason = validate_org_name(group, allow_slash=True)
    if invalid_reason is not None:
        return make_provider_result(
            provider="gitlab",
            org=group_clean,
            repos=[],
            errors=[make_error("config", None, invalid_reason, secrets=secrets)],
            notes=[],
            truncated=False,
        )

    if not _is_valid_gitlab_base_url(
        base_url,
        allow_insecure_local_for_tests=allow_insecure_local_for_tests,
    ):
        return make_provider_result(
            provider="gitlab",
            org=group_clean,
            repos=[],
            errors=[make_error("config", None, "base_url must use https with a valid host", secrets=secrets)],
            notes=[],
            truncated=False,
        )

    api_base = f"{base_url.strip().rstrip('/')}/api/v4"
    headers = _gitlab_headers(token)
    clock = now_fn or time.time
    wait_budget = WaitBudget(sleep_fn=sleep_fn or time.sleep, deadline=deadline)

    errors: list[dict[str, Any]] = []
    notes: list[str] = []
    snapshots: list[dict[str, Any]] = []
    truncated = False

    with borrow_client(client) as http:
        raw_projects, group_truncated = _list_group_projects(
            http,
            api_base,
            group_clean,
            max_repos=max_repos,
            headers=headers,
            wait_budget=wait_budget,
            errors=errors,
            secrets=secrets,
            now_fn=clock,
        )
        truncated = truncated or group_truncated

        for proj in raw_projects:
            if wait_budget.should_stop():
                truncated = True
                break

            raw_id = proj.get("id")
            full_name = str(proj.get("path_with_namespace") or proj.get("name") or raw_id or "").strip()
            project_id = str(raw_id) if raw_id is not None else full_name
            if not project_id or not full_name:
                continue

            web_url = str(proj.get("web_url") or f"{base_url.rstrip('/')}/{full_name}")
            default_branch = str(proj.get("default_branch") or "")
            archived = bool(proj.get("archived", False))
            custom_ci_path = _resolve_local_ci_config_path(str(proj.get("ci_config_path") or ""))

            if archived or bool(proj.get("empty_repo", False)):
                snap = make_repo_snapshot(
                    full_name=full_name,
                    url=web_url,
                    default_branch=default_branch,
                    commit_sha="",
                    archived=archived,
                    files=[],
                    secret_names=[],
                    skipped_files=0,
                    errors=[],
                )
                snapshots.append(finalize_repo_snapshot(snap, on_repo=on_repo, errors=errors, secrets=secrets))
                continue

            repo_errors: list[dict[str, Any]] = []
            files: list[dict[str, str]] = []
            skipped_files = 0

            commit_sha = _resolve_branch_commit(
                http,
                api_base,
                project_id,
                full_name,
                default_branch,
                headers=headers,
                wait_budget=wait_budget,
                repo_errors=repo_errors,
                secrets=secrets,
                now_fn=clock,
            )
            if wait_budget.stopped:
                truncated = True
                break

            ref = commit_sha or default_branch
            blob_paths, repo_truncated = _list_project_tree(
                http,
                api_base,
                project_id,
                full_name,
                ref,
                headers=headers,
                wait_budget=wait_budget,
                repo_errors=repo_errors,
                secrets=secrets,
                now_fn=clock,
            )

            relevant_set: set[str] = set()
            for norm_path in blob_paths:
                if is_relevant_path(norm_path):
                    relevant_set.add(norm_path)
                elif (
                    custom_ci_path
                    and norm_path == custom_ci_path
                    and not is_in_skipped_dir(custom_ci_path)
                    and not is_secret_env_file(custom_ci_path)
                ):
                    relevant_set.add(norm_path)

            sorted_paths = sorted(relevant_set)
            if len(sorted_paths) > MAX_FILES_PER_REPO:
                skipped_files += len(sorted_paths) - MAX_FILES_PER_REPO
                sorted_paths = sorted_paths[:MAX_FILES_PER_REPO]
                repo_truncated = True

            for idx, norm_path in enumerate(sorted_paths):
                if wait_budget.should_stop():
                    skipped_files += len(sorted_paths) - idx
                    repo_truncated = True
                    break
                file_url = (
                    f"{api_base}/projects/{quote(project_id, safe='')}/repository/files/"
                    f"{quote(norm_path, safe='')}/raw"
                )
                params = {"ref": ref} if ref else None
                resp = safe_get(
                    http,
                    file_url,
                    scope=f"file:{full_name}:{norm_path}",
                    errors=repo_errors,
                    headers=headers,
                    params=params,
                    wait_budget=wait_budget,
                    secrets=secrets,
                    now_fn=clock,
                )
                if resp is None and wait_budget.stopped:
                    skipped_files += len(sorted_paths) - idx
                    repo_truncated = True
                    break
                if resp is None:
                    skipped_files += 1
                    continue

                cl_header = (resp.headers.get("Content-Length") or "").strip()
                if cl_header.isdigit() and int(cl_header) > MAX_FILE_BYTES:
                    skipped_files += 1
                    continue

                raw_bytes = resp.content
                if len(raw_bytes) > MAX_FILE_BYTES:
                    skipped_files += 1
                    continue

                files.append({"path": norm_path, "text": raw_bytes.decode("utf-8", errors="replace")})

            truncated = truncated or repo_truncated
            errors.extend(dict(e) for e in repo_errors)
            snap = make_repo_snapshot(
                full_name=full_name,
                url=web_url,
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
        provider="gitlab",
        org=group_clean,
        repos=snapshots,
        errors=errors,
        notes=notes,
        truncated=truncated,
    )
