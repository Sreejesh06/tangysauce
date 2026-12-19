"""Read-only GitHub REST org/repo fetcher for AI discovery (files + secret names only)."""

from __future__ import annotations

import base64
import binascii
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
    is_valid_scm_base_url,
    make_error,
    make_provider_result,
    make_repo_snapshot,
    normalize_repo_path,
    parse_link_next,
    safe_get,
    validate_org_name,
)

GITHUB_API_BASE = "https://api.github.com"
GITHUB_API_VERSION = "2022-11-28"
SECRET_NAMES_UNAVAILABLE_NOTE = "secret_names_unavailable: token cannot read Actions secret names"


def _github_headers(token: str) -> dict[str, str]:
    headers: dict[str, str] = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": GITHUB_API_VERSION,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _decode_github_content(payload: dict[str, Any]) -> bytes | None:
    """Decode GitHub contents/blob payload to raw bytes, or None if content is absent."""
    raw_content = payload.get("content")
    if not isinstance(raw_content, str) or not raw_content:
        return None
    encoding = str(payload.get("encoding") or "base64").strip().lower()
    if encoding == "none":
        return None
    if encoding == "utf-8":
        return raw_content.encode("utf-8")
    return base64.b64decode(raw_content)


def _is_too_large_403(resp: httpx.Response) -> bool:
    if resp.status_code != 403:
        return False
    try:
        body = resp.json()
    except ValueError:
        return False
    if not isinstance(body, dict):
        return False
    errs = body.get("errors")
    if isinstance(errs, list) and any(isinstance(e, dict) and e.get("code") == "too_large" for e in errs):
        return True
    msg = str(body.get("message") or "").lower()
    return "too large" in msg


def _resolve_user_repos_url(
    client: httpx.Client,
    org: str,
    encoded_org: str,
    *,
    api_base: str,
    headers: dict[str, str],
    wait_budget: WaitBudget,
    secrets: tuple[str, ...],
    now_fn: Callable[[], float],
) -> str:
    public_fallback = (
        f"{api_base}/users/{encoded_org}/repos?type=owner&sort=pushed&direction=desc&per_page=100&page=1"
    )
    if "Authorization" not in headers or wait_budget.should_stop():
        return public_fallback
    probe_errors: list[dict[str, Any]] = []
    user_resp = safe_get(
        client,
        f"{api_base}/user",
        scope=f"org:{org}:user_probe",
        errors=probe_errors,
        headers=headers,
        wait_budget=wait_budget,
        github_rate_limit=True,
        secrets=secrets,
        now_fn=now_fn,
        return_on_status=frozenset({401, 403, 404}),
    )
    if user_resp is None or user_resp.status_code != 200:
        return public_fallback
    user_doc = decode_json(user_resp, scope=f"org:{org}:user_probe", errors=probe_errors, secrets=secrets)
    if isinstance(user_doc, dict) and str(user_doc.get("login") or "").strip().lower() == org.strip().lower():
        return f"{api_base}/user/repos?affiliation=owner&sort=pushed&direction=desc&per_page=100&page=1"
    return public_fallback


def _list_org_repos(
    client: httpx.Client,
    org: str,
    *,
    api_base: str = GITHUB_API_BASE,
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

    encoded_org = quote(org, safe="")
    next_url: str | None = f"{api_base}/orgs/{encoded_org}/repos?type=all&sort=pushed&direction=desc&per_page=100&page=1"
    seen_urls: set[str] = set()
    pages = 0
    probed_user_fallback = False

    while next_url:
        if wait_budget.should_stop():
            truncated = True
            break
        if next_url in seen_urls or pages >= SAFETY_MAX_PAGES:
            truncated = True
            break
        seen_urls.add(next_url)
        pages += 1

        if pages == 1 and not probed_user_fallback:
            probe_errors: list[dict[str, Any]] = []
            resp = safe_get(
                client,
                next_url,
                scope=f"org:{org}:repos",
                errors=probe_errors,
                headers=headers,
                wait_budget=wait_budget,
                github_rate_limit=True,
                secrets=secrets,
                now_fn=now_fn,
                return_on_status=frozenset({404}),
            )
            if resp is not None and resp.status_code == 404:
                probed_user_fallback = True
                next_url = _resolve_user_repos_url(
                    client,
                    org,
                    encoded_org,
                    api_base=api_base,
                    headers=headers,
                    wait_budget=wait_budget,
                    secrets=secrets,
                    now_fn=now_fn,
                )
                pages = 0
                continue
            errors.extend(probe_errors)
        else:
            resp = safe_get(
                client,
                next_url,
                scope=f"org:{org}:repos",
                errors=errors,
                headers=headers,
                wait_budget=wait_budget,
                github_rate_limit=True,
                secrets=secrets,
                now_fn=now_fn,
            )
        if resp is None:
            break

        data = decode_json(resp, scope=f"org:{org}:repos", errors=errors, secrets=secrets)
        if not isinstance(data, list):
            if data is not None:
                errors.append(
                    make_error(f"org:{org}:repos", resp.status_code, "unexpected_payload: expected list", secrets=secrets)
                )
            break

        link_next = parse_link_next(resp.headers.get("Link"), allowed_origin=api_base)
        for item in data:
            if not isinstance(item, dict):
                continue
            if len(repos) >= max_repos:
                truncated = True
                return repos, truncated
            repos.append(item)

        if len(repos) >= max_repos and link_next:
            truncated = True
            break
        next_url = link_next

    return repos, truncated


def _fetch_secret_names(
    client: httpx.Client,
    repo_path: str,
    full_name: str,
    *,
    api_base: str = GITHUB_API_BASE,
    headers: dict[str, str],
    wait_budget: WaitBudget,
    repo_errors: list[dict[str, Any]],
    secrets: tuple[str, ...],
    now_fn: Callable[[], float],
) -> tuple[list[str], bool]:
    """Fetch GitHub Actions secret NAMES only. Never calls `/actions/variables`.

    Returns `(names, unavailable)` where `unavailable=True` on HTTP 401/403/404 so the caller
    can emit a single note and skip `/actions/secrets` for remaining repos without recording an error.
    """
    names: list[str] = []
    next_url: str | None = f"{api_base}/repos/{repo_path}/actions/secrets?per_page=100"
    seen_urls: set[str] = set()
    pages = 0

    while next_url and next_url not in seen_urls and pages < SAFETY_MAX_PAGES:
        if wait_budget.should_stop():
            break
        seen_urls.add(next_url)
        pages += 1
        resp = safe_get(
            client,
            next_url,
            scope=f"repo:{full_name}:secrets",
            errors=repo_errors,
            headers=headers,
            wait_budget=wait_budget,
            github_rate_limit=True,
            secrets=secrets,
            now_fn=now_fn,
            return_on_status=frozenset({401, 403, 404}),
        )
        if resp is None:
            break
        if resp.status_code in (401, 403, 404):
            return sorted(set(names)), True
        data = decode_json(resp, scope=f"repo:{full_name}:secrets", errors=repo_errors, secrets=secrets)
        if not isinstance(data, dict):
            break
        for entry in data.get("secrets") or []:
            if isinstance(entry, dict) and entry.get("name"):
                names.append(str(entry["name"]))
        next_url = parse_link_next(resp.headers.get("Link"), allowed_origin=api_base)

    return sorted(set(names)), False


def _fetch_file_bytes(
    client: httpx.Client,
    repo_path: str,
    full_name: str,
    norm_path: str,
    *,
    api_base: str = GITHUB_API_BASE,
    ref: str,
    blob_sha: str,
    headers: dict[str, str],
    wait_budget: WaitBudget,
    repo_errors: list[dict[str, Any]],
    secrets: tuple[str, ...],
    now_fn: Callable[[], float],
) -> tuple[bytes | None, bool]:
    """Fetch one file via `/contents/{path}` with `/git/blobs/{sha}` fallback.

    Returns `(raw_bytes, skipped_oversize)`.
    """
    scope = f"file:{full_name}:{norm_path}"
    encoded_path = quote(norm_path, safe="/")
    params = {"ref": ref} if ref else None
    resp = safe_get(
        client,
        f"{api_base}/repos/{repo_path}/contents/{encoded_path}",
        scope=scope,
        errors=repo_errors,
        headers=headers,
        params=params,
        wait_budget=wait_budget,
        github_rate_limit=True,
        secrets=secrets,
        now_fn=now_fn,
        return_on_status=frozenset({403}),
    )
    if resp is None:
        return None, False

    need_blob_fallback = False
    effective_blob_sha = blob_sha

    if resp.status_code == 403:
        if _is_too_large_403(resp) and effective_blob_sha:
            need_blob_fallback = True
        else:
            repo_errors.append(make_error(scope, 403, "HTTP 403", secrets=secrets))
            return None, False
    else:
        payload = decode_json(resp, scope=scope, errors=repo_errors, secrets=secrets)
        if not isinstance(payload, dict):
            return None, False
        reported_size = payload.get("size")
        if isinstance(reported_size, int) and reported_size > MAX_FILE_BYTES:
            return None, True
        if payload.get("sha") and not effective_blob_sha:
            effective_blob_sha = str(payload["sha"])
        try:
            raw_bytes = _decode_github_content(payload)
        except (ValueError, binascii.Error) as exc:
            repo_errors.append(make_error(scope, resp.status_code, f"decode_error: {exc}", secrets=secrets))
            return None, False
        if raw_bytes is not None:
            if len(raw_bytes) > MAX_FILE_BYTES:
                return None, True
            return raw_bytes, False
        if effective_blob_sha:
            need_blob_fallback = True

    if not need_blob_fallback:
        return None, False

    blob_resp = safe_get(
        client,
        f"{api_base}/repos/{repo_path}/git/blobs/{quote(effective_blob_sha, safe='')}",
        scope=f"{scope}:blob",
        errors=repo_errors,
        headers=headers,
        wait_budget=wait_budget,
        github_rate_limit=True,
        secrets=secrets,
        now_fn=now_fn,
    )
    if blob_resp is None:
        return None, False
    blob_payload = decode_json(blob_resp, scope=f"{scope}:blob", errors=repo_errors, secrets=secrets)
    if not isinstance(blob_payload, dict):
        return None, False
    blob_size = blob_payload.get("size")
    if isinstance(blob_size, int) and blob_size > MAX_FILE_BYTES:
        return None, True
    try:
        raw_bytes = _decode_github_content(blob_payload)
    except (ValueError, binascii.Error) as exc:
        repo_errors.append(make_error(f"{scope}:blob", blob_resp.status_code, f"decode_error: {exc}", secrets=secrets))
        return None, False
    if raw_bytes is None:
        return None, False
    if len(raw_bytes) > MAX_FILE_BYTES:
        return None, True
    return raw_bytes, False


def _resolve_branch_commit(
    client: httpx.Client,
    repo_path: str,
    full_name: str,
    default_branch: str,
    *,
    api_base: str = GITHUB_API_BASE,
    headers: dict[str, str],
    wait_budget: WaitBudget,
    repo_errors: list[dict[str, Any]],
    secrets: tuple[str, ...],
    now_fn: Callable[[], float],
) -> tuple[str, str]:
    """Resolve `(commit_sha, tree_ref)` from `GET /repos/{o}/{r}/commits/{default_branch}`.

    On failure, records an isolated error and falls back to `("", default_branch)` so file
    fetches use `ref=default_branch` without ever storing a tree SHA as `commit_sha`.
    """
    resp = safe_get(
        client,
        f"{api_base}/repos/{repo_path}/commits/{quote(default_branch, safe='')}",
        scope=f"repo:{full_name}:commit",
        errors=repo_errors,
        headers=headers,
        wait_budget=wait_budget,
        github_rate_limit=True,
        secrets=secrets,
        now_fn=now_fn,
    )
    if resp is None:
        return "", default_branch
    data = decode_json(resp, scope=f"repo:{full_name}:commit", errors=repo_errors, secrets=secrets)
    if not isinstance(data, dict):
        return "", default_branch
    commit_sha = str(data.get("sha") or "").strip()
    commit_obj = data.get("commit")
    tree_obj = commit_obj.get("tree") if isinstance(commit_obj, dict) else None
    tree_sha = str(tree_obj.get("sha") or "").strip() if isinstance(tree_obj, dict) else ""
    tree_ref = tree_sha or commit_sha or default_branch
    return commit_sha, tree_ref


def fetch_github_org(
    org: str,
    token: str,
    *,
    base_url: str = GITHUB_API_BASE,
    max_repos: int = DEFAULT_MAX_REPOS,
    client: httpx.Client | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    now_fn: Callable[[], float] | None = None,
    on_repo: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    deadline: float | None = None,
    allow_insecure_local_for_tests: bool = False,
) -> dict[str, Any]:
    """Enumerate repositories in a GitHub org and fetch AI-relevant files and Actions secret names.

    Top-level `errors` includes org-level errors plus a copy of per-repo errors for summary reporting.
    """
    org_clean = org.strip() if isinstance(org, str) else ""
    secrets = (token,) if token else ()
    invalid_reason = validate_org_name(org, allow_slash=False)
    if invalid_reason is not None:
        return make_provider_result(
            provider="github",
            org=org_clean,
            repos=[],
            errors=[make_error("config", None, invalid_reason, secrets=secrets)],
            notes=[],
            truncated=False,
        )

    if not is_valid_scm_base_url(
        base_url,
        allow_insecure_local_for_tests=allow_insecure_local_for_tests,
    ):
        return make_provider_result(
            provider="github",
            org=org_clean,
            repos=[],
            errors=[make_error("config", None, "base_url must use https with a valid host", secrets=secrets)],
            notes=[],
            truncated=False,
        )

    api_base = base_url.strip().rstrip("/")
    headers = _github_headers(token)
    clock = now_fn or time.time
    wait_budget = WaitBudget(sleep_fn=sleep_fn or time.sleep, deadline=deadline)

    errors: list[dict[str, Any]] = []
    notes: list[str] = []
    snapshots: list[dict[str, Any]] = []
    truncated = False
    secrets_unavailable = False

    with borrow_client(client) as http:
        raw_repos, org_truncated = _list_org_repos(
            http,
            org_clean,
            api_base=api_base,
            max_repos=max_repos,
            headers=headers,
            wait_budget=wait_budget,
            errors=errors,
            secrets=secrets,
            now_fn=clock,
        )
        truncated = truncated or org_truncated

        for item in raw_repos:
            if wait_budget.should_stop():
                truncated = True
                break

            full_name = str(item.get("full_name") or "").strip()
            if not full_name and item.get("name"):
                full_name = f"{org_clean}/{item['name']}"
            if "/" not in full_name:
                continue

            html_url = str(item.get("html_url") or f"https://github.com/{full_name}")
            default_branch = str(item.get("default_branch") or "")
            archived = bool(item.get("archived", False))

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

            owner, repo_name = full_name.split("/", 1)
            repo_path = f"{quote(owner, safe='')}/{quote(repo_name, safe='')}"
            repo_errors: list[dict[str, Any]] = []
            repo_truncated = False
            commit_sha = ""
            files: list[dict[str, str]] = []
            secret_names: list[str] = []
            skipped_files = 0

            if default_branch and not wait_budget.should_stop():
                commit_sha, tree_ref = _resolve_branch_commit(
                    http,
                    repo_path,
                    full_name,
                    default_branch,
                    api_base=api_base,
                    headers=headers,
                    wait_budget=wait_budget,
                    repo_errors=repo_errors,
                    secrets=secrets,
                    now_fn=clock,
                )
                if wait_budget.stopped:
                    repo_truncated = True
                else:
                    tree_resp = safe_get(
                        http,
                        f"{api_base}/repos/{repo_path}/git/trees/{quote(tree_ref, safe='')}",
                        scope=f"repo:{full_name}:tree",
                        errors=repo_errors,
                        headers=headers,
                        params={"recursive": "1"},
                        wait_budget=wait_budget,
                        github_rate_limit=True,
                        secrets=secrets,
                        now_fn=clock,
                    )
                    if wait_budget.stopped:
                        repo_truncated = True
                    elif tree_resp is not None:
                        tree_data = decode_json(
                            tree_resp, scope=f"repo:{full_name}:tree", errors=repo_errors, secrets=secrets
                        )
                        if isinstance(tree_data, dict):
                            if bool(tree_data.get("truncated", False)):
                                repo_truncated = True

                            by_path: dict[str, tuple[str, int | None]] = {}
                            for entry in tree_data.get("tree") or []:
                                if not isinstance(entry, dict) or entry.get("type") != "blob":
                                    continue
                                norm_path = normalize_repo_path(str(entry.get("path") or ""))
                                if not norm_path or not is_relevant_path(norm_path):
                                    continue
                                raw_size = entry.get("size")
                                size_val = raw_size if isinstance(raw_size, int) else None
                                by_path[norm_path] = (str(entry.get("sha") or ""), size_val)

                            sorted_paths = prioritize_relevant_paths(list(by_path.keys()))
                            if len(sorted_paths) > MAX_FILES_PER_REPO:
                                skipped_files += len(sorted_paths) - MAX_FILES_PER_REPO
                                sorted_paths = sorted_paths[:MAX_FILES_PER_REPO]
                                repo_truncated = True

                            ref = commit_sha or default_branch
                            total_bytes = 0
                            for idx, norm_path in enumerate(sorted_paths):
                                if wait_budget.should_stop() or total_bytes >= MAX_REPO_TOTAL_BYTES:
                                    skipped_files += len(sorted_paths) - idx
                                    repo_truncated = True
                                    break
                                blob_sha, size_val = by_path[norm_path]
                                if size_val is not None and size_val > MAX_FILE_BYTES:
                                    skipped_files += 1
                                    continue
                                raw_bytes, was_oversize = _fetch_file_bytes(
                                    http,
                                    repo_path,
                                    full_name,
                                    norm_path,
                                    api_base=api_base,
                                    ref=ref,
                                    blob_sha=blob_sha,
                                    headers=headers,
                                    wait_budget=wait_budget,
                                    repo_errors=repo_errors,
                                    secrets=secrets,
                                    now_fn=clock,
                                )
                                if raw_bytes is None and wait_budget.stopped:
                                    skipped_files += len(sorted_paths) - idx
                                    repo_truncated = True
                                    break
                                if was_oversize:
                                    skipped_files += 1
                                    continue
                                if raw_bytes is None:
                                    skipped_files += 1
                                    continue
                                if total_bytes + len(raw_bytes) > MAX_REPO_TOTAL_BYTES:
                                    skipped_files += len(sorted_paths) - idx
                                    repo_truncated = True
                                    break
                                total_bytes += len(raw_bytes)
                                files.append({"path": norm_path, "text": raw_bytes.decode("utf-8", errors="replace")})

            if not wait_budget.should_stop():
                if not secrets_unavailable:
                    secret_names, unavailable = _fetch_secret_names(
                        http,
                        repo_path,
                        full_name,
                        api_base=api_base,
                        headers=headers,
                        wait_budget=wait_budget,
                        repo_errors=repo_errors,
                        secrets=secrets,
                        now_fn=clock,
                    )
                    if unavailable:
                        secrets_unavailable = True
                        notes.append(SECRET_NAMES_UNAVAILABLE_NOTE)
            else:
                repo_truncated = True

            truncated = truncated or repo_truncated
            errors.extend(dict(e) for e in repo_errors)
            snap = make_repo_snapshot(
                full_name=full_name,
                url=html_url,
                default_branch=default_branch,
                commit_sha=commit_sha,
                archived=False,
                files=files,
                secret_names=secret_names,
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
        provider="github",
        org=org_clean,
        repos=snapshots,
        errors=errors,
        notes=notes,
        truncated=truncated,
    )
