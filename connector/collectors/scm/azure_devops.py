"""Read-only Azure DevOps REST 7.1 org/project/repo fetcher for AI discovery."""

from __future__ import annotations

import base64
import time
from typing import Any, Callable
from urllib.parse import quote

import httpx

from .base import (
    DEADLINE_ERROR_MESSAGE,
    DEFAULT_MAX_REPOS,
    MAX_FILE_BYTES,
    MAX_FILES_PER_REPO,
    MAX_REPO_TOTAL_BYTES,
    SAFETY_MAX_PAGES,
    WaitBudget,
    borrow_client,
    decode_json,
    finalize_repo_snapshot,
    is_relevant_path,
    prioritize_relevant_paths,
    make_error,
    make_provider_result,
    make_repo_snapshot,
    normalize_repo_path,
    safe_get,
    validate_org_name,
)

ADO_API_BASE = "https://dev.azure.com"
ADO_API_VERSION = "7.1"


def _ado_headers(*, pat: str, bearer: str) -> dict[str, str]:
    headers: dict[str, str] = {"Accept": "application/json"}
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    elif pat:
        encoded = base64.b64encode(f":{pat}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {encoded}"
    return headers


def _list_projects(
    client: httpx.Client,
    org: str,
    *,
    headers: dict[str, str],
    wait_budget: WaitBudget,
    errors: list[dict[str, Any]],
    secrets: tuple[str, ...],
    now_fn: Callable[[], float],
) -> tuple[list[str], bool]:
    project_names: list[str] = []
    truncated = False
    url = f"{ADO_API_BASE}/{quote(org, safe='')}/_apis/projects"
    continuation_token = ""
    seen_tokens: set[str] = set()
    pages = 0

    while True:
        if wait_budget.should_stop():
            truncated = True
            break
        if pages >= SAFETY_MAX_PAGES:
            truncated = True
            break
        pages += 1

        params: dict[str, str] = {"api-version": ADO_API_VERSION}
        if continuation_token:
            params["continuationToken"] = continuation_token

        resp = safe_get(
            client,
            url,
            scope=f"org:{org}:projects",
            errors=errors,
            headers=headers,
            params=params,
            wait_budget=wait_budget,
            secrets=secrets,
            now_fn=now_fn,
        )
        if resp is None:
            break

        data = decode_json(resp, scope=f"org:{org}:projects", errors=errors, secrets=secrets)
        if not isinstance(data, dict):
            break

        for entry in data.get("value") or []:
            if isinstance(entry, dict) and entry.get("name"):
                project_names.append(str(entry["name"]))

        next_token = (resp.headers.get("x-ms-continuationtoken") or "").strip()
        if not next_token or next_token in seen_tokens:
            break
        seen_tokens.add(next_token)
        continuation_token = next_token

    return project_names, truncated


def fetch_ado_org(
    org: str,
    *,
    pat: str = "",
    bearer: str = "",
    project: str = "",
    max_repos: int = DEFAULT_MAX_REPOS,
    client: httpx.Client | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    now_fn: Callable[[], float] | None = None,
    on_repo: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    deadline: float | None = None,
) -> dict[str, Any]:
    """Enumerate Azure DevOps projects/repos (REST 7.1) and fetch AI-relevant files.

    Strictly read-only: never calls variable-group or secure-file endpoints.
    """
    org_clean = org.strip() if isinstance(org, str) else ""
    project_clean = project.strip()
    secrets = tuple(s for s in (pat, bearer) if s)
    invalid_reason = validate_org_name(org, allow_slash=False)
    if invalid_reason is not None:
        return make_provider_result(
            provider="azure_devops",
            org=org_clean,
            repos=[],
            errors=[make_error("config", None, invalid_reason, secrets=secrets)],
            notes=[],
            truncated=False,
        )

    headers = _ado_headers(pat=pat, bearer=bearer)
    clock = now_fn or time.time
    wait_budget = WaitBudget(sleep_fn=sleep_fn or time.sleep, deadline=deadline)

    errors: list[dict[str, Any]] = []
    notes: list[str] = []
    snapshots: list[dict[str, Any]] = []
    truncated = False

    if max_repos <= 0:
        return make_provider_result(
            provider="azure_devops",
            org=org_clean,
            repos=[],
            errors=[],
            notes=notes,
            truncated=False,
        )

    with borrow_client(client) as http:
        if wait_budget.is_deadline_exceeded():
            projects: list[str] = []
            truncated = True
        elif project_clean:
            projects = [project_clean]
        else:
            projects, proj_truncated = _list_projects(
                http,
                org_clean,
                headers=headers,
                wait_budget=wait_budget,
                errors=errors,
                secrets=secrets,
                now_fn=clock,
            )
            truncated = truncated or proj_truncated

        org_enc = quote(org_clean, safe="")

        for proj_name in projects:
            if wait_budget.should_stop():
                truncated = True
                break
            if len(snapshots) >= max_repos:
                truncated = True
                break

            proj_enc = quote(proj_name, safe="")
            repos_url = f"{ADO_API_BASE}/{org_enc}/{proj_enc}/_apis/git/repositories"
            repos_resp = safe_get(
                http,
                repos_url,
                scope=f"project:{org_clean}/{proj_name}:repos",
                errors=errors,
                headers=headers,
                params={"api-version": ADO_API_VERSION},
                wait_budget=wait_budget,
                secrets=secrets,
                now_fn=clock,
            )
            if repos_resp is None and wait_budget.stopped:
                truncated = True
                break
            if repos_resp is None:
                continue

            repos_data = decode_json(
                repos_resp,
                scope=f"project:{org_clean}/{proj_name}:repos",
                errors=errors,
                secrets=secrets,
            )
            if not isinstance(repos_data, dict):
                continue

            for repo in repos_data.get("value") or []:
                if wait_budget.should_stop():
                    truncated = True
                    break
                if not isinstance(repo, dict):
                    continue
                if len(snapshots) >= max_repos:
                    truncated = True
                    break

                repo_name = str(repo.get("name") or "").strip()
                repo_ident = repo_name or str(repo.get("id") or "").strip()
                if not repo_ident:
                    continue

                full_name = f"{org_clean}/{proj_name}/{repo_ident}"
                repo_enc = quote(repo_ident, safe="")
                web_url = str(repo.get("webUrl") or f"{ADO_API_BASE}/{org_enc}/{proj_enc}/_git/{repo_enc}")
                default_branch = str(repo.get("defaultBranch") or "").strip().removeprefix("refs/heads/")
                archived = bool(repo.get("isDisabled", False))

                if archived:
                    snap = make_repo_snapshot(
                        full_name=full_name,
                        url=web_url,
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

                repo_errors: list[dict[str, Any]] = []
                repo_truncated = False
                files: list[dict[str, str]] = []
                skipped_files = 0
                commit_sha = ""

                items_url = f"{ADO_API_BASE}/{org_enc}/{proj_enc}/_apis/git/repositories/{repo_enc}/items"
                list_params: dict[str, str] = {"recursionLevel": "Full", "api-version": ADO_API_VERSION}
                if default_branch:
                    list_params["versionDescriptor.version"] = default_branch

                list_resp = safe_get(
                    http,
                    items_url,
                    scope=f"repo:{full_name}:items",
                    errors=repo_errors,
                    headers=headers,
                    params=list_params,
                    wait_budget=wait_budget,
                    secrets=secrets,
                    now_fn=clock,
                )
                if list_resp is None and wait_budget.stopped:
                    truncated = True
                    break
                if list_resp is not None:
                    items_data = decode_json(
                        list_resp, scope=f"repo:{full_name}:items", errors=repo_errors, secrets=secrets
                    )
                    if isinstance(items_data, dict):
                        raw_by_norm: dict[str, str] = {}
                        for it in items_data.get("value") or []:
                            if not isinstance(it, dict):
                                continue
                            if not commit_sha and it.get("commitId"):
                                commit_sha = str(it["commitId"])
                            if it.get("isFolder") or it.get("gitObjectType") == "tree":
                                continue
                            raw_path = str(it.get("path") or "")
                            norm_path = normalize_repo_path(raw_path)
                            if norm_path and is_relevant_path(norm_path):
                                raw_by_norm[norm_path] = raw_path

                        sorted_paths = prioritize_relevant_paths(list(raw_by_norm.keys()))
                        if len(sorted_paths) > MAX_FILES_PER_REPO:
                            skipped_files += len(sorted_paths) - MAX_FILES_PER_REPO
                            sorted_paths = sorted_paths[:MAX_FILES_PER_REPO]
                            repo_truncated = True

                        total_bytes = 0
                        for idx, norm_path in enumerate(sorted_paths):
                            if wait_budget.should_stop() or total_bytes >= MAX_REPO_TOTAL_BYTES:
                                skipped_files += len(sorted_paths) - idx
                                repo_truncated = True
                                break
                            raw_path = raw_by_norm[norm_path]
                            item_params: dict[str, str] = {
                                "path": raw_path,
                                "includeContent": "true",
                                "api-version": ADO_API_VERSION,
                            }
                            if default_branch:
                                item_params["versionDescriptor.version"] = default_branch

                            file_resp = safe_get(
                                http,
                                items_url,
                                scope=f"file:{full_name}:{norm_path}",
                                errors=repo_errors,
                                headers=headers,
                                params=item_params,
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

                            content_text = ""
                            try:
                                item_json = file_resp.json()
                                if isinstance(item_json, dict):
                                    if not commit_sha and item_json.get("commitId"):
                                        commit_sha = str(item_json["commitId"])
                                    raw_content = item_json.get("content")
                                    content_text = str(raw_content) if isinstance(raw_content, str) else ""
                            except ValueError:
                                if len(file_resp.content) > MAX_FILE_BYTES:
                                    skipped_files += 1
                                    continue
                                content_text = file_resp.content.decode("utf-8", errors="replace")

                            content_bytes_len = len(content_text.encode("utf-8"))
                            if content_bytes_len > MAX_FILE_BYTES:
                                skipped_files += 1
                                continue
                            if total_bytes + content_bytes_len > MAX_REPO_TOTAL_BYTES:
                                skipped_files += len(sorted_paths) - idx
                                repo_truncated = True
                                break
                            total_bytes += content_bytes_len

                            files.append({"path": norm_path, "text": content_text})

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

            if wait_budget.should_stop():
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
        provider="azure_devops",
        org=org_clean,
        repos=snapshots,
        errors=errors,
        notes=notes,
        truncated=truncated,
    )
