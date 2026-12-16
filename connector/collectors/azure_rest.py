"""
Shared Reader-only Azure REST helpers (`connector/collectors/azure_rest.py`).

Uses `httpx` with tokens acquired from the connector's explicit
`ClientSecretCredential` (never falling back to local CLI credentials).
"""

from __future__ import annotations

import random
import time
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx

ARM_SCOPE = "https://management.azure.com/.default"
FOUNDRY_DATAPLANE_SCOPE = "https://ai.azure.com/.default"
_RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}


class AzureRestError(RuntimeError):
    """Structured error from an Azure ARM or data-plane REST call."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def get_bearer_token(cred: Any, scope: str = ARM_SCOPE) -> str | None:
    """Acquire an Entra access token for `scope`, returning None if unsupported."""
    get_token_fn = getattr(cred, "get_token", None)
    if not callable(get_token_fn):
        return None
    try:
        tok = get_token_fn(scope)
        token_str = str(getattr(tok, "token", "") or "").strip()
        return token_str or None
    except Exception:
        return None


def _build_headers(token: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "Content-Type": "application/json",
    }


def _compute_backoff_seconds(
    attempt: int,
    retry_after: str | None = None,
    base_delay: float = 0.4,
    max_delay: float = 8.0,
) -> float:
    """Compute bounded retry delay, honoring numeric Retry-After headers."""
    if retry_after:
        try:
            parsed = float(retry_after.strip())
            if parsed >= 0:
                return min(parsed, 15.0)
        except ValueError:
            pass
    exp = min(max_delay, base_delay * (2**attempt))
    jitter = random.uniform(0.0, min(0.25, base_delay))
    return exp + jitter


def _with_query_param(url: str, key: str, value: str) -> str:
    """Return `url` with query parameter `key` set to `value`."""
    parts = urlsplit(url)
    query_pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != key]
    query_pairs.append((key, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query_pairs), parts.fragment))


def _request_with_retry(
    client: httpx.Client,
    method: str,
    url: str,
    token: str,
    *,
    json_body: dict[str, Any] | None = None,
    max_retries: int = 3,
    base_delay: float = 0.4,
) -> dict[str, Any]:
    """Execute an HTTP request with exponential backoff + jitter on transient failures."""
    headers = _build_headers(token)
    last_exc: Exception | None = None
    last_status: int | None = None

    for attempt in range(max_retries + 1):
        try:
            if method == "POST":
                resp = client.post(url, headers=headers, json=json_body or {})
            else:
                resp = client.get(url, headers=headers)
        except httpx.TransportError as exc:
            last_exc = exc
            if attempt < max_retries:
                time.sleep(_compute_backoff_seconds(attempt, base_delay=base_delay))
                continue
            raise AzureRestError(f"HTTP transport error: {exc}") from exc
        except httpx.HTTPError as exc:
            raise AzureRestError(f"HTTP transport error: {exc}") from exc

        if resp.status_code in _RETRYABLE_STATUS_CODES:
            last_status = resp.status_code
            if attempt < max_retries:
                retry_after = resp.headers.get("Retry-After") if hasattr(resp, "headers") else None
                time.sleep(_compute_backoff_seconds(attempt, retry_after=retry_after, base_delay=base_delay))
                continue
            raise AzureRestError(
                f"HTTP {resp.status_code} for {url.split('?', 1)[0]}",
                status_code=resp.status_code,
            )

        if resp.status_code >= 400:
            raise AzureRestError(
                f"HTTP {resp.status_code} for {url.split('?', 1)[0]}",
                status_code=resp.status_code,
            )

        try:
            data = resp.json()
            return data if isinstance(data, dict) else {"value": data}
        except ValueError as exc:
            raise AzureRestError(f"Invalid JSON response: {exc}", status_code=resp.status_code) from exc

    if last_exc is not None:
        raise AzureRestError(f"HTTP transport error: {last_exc}") from last_exc
    raise AzureRestError(f"HTTP {last_status or 503} for {url.split('?', 1)[0]}", status_code=last_status)


def arm_get_json(
    url: str,
    token: str,
    timeout: float = 12.0,
    client: httpx.Client | None = None,
    max_retries: int = 3,
) -> dict[str, Any]:
    """Execute a GET request against Azure REST with transient retry handling."""
    if client is not None:
        return _request_with_retry(client, "GET", url, token, max_retries=max_retries)
    with httpx.Client(timeout=timeout) as owned_client:
        return _request_with_retry(owned_client, "GET", url, token, max_retries=max_retries)


def arm_get_paginated(
    url: str,
    token: str,
    timeout: float = 12.0,
    max_pages: int = 5,
    max_retries: int = 3,
) -> list[dict[str, Any]]:
    """Follow ARM `nextLink` / `@odata.nextLink` and Foundry `has_more`/`last_id` cursors."""
    items: list[dict[str, Any]] = []
    next_url: str | None = url
    seen_cursors: set[str] = set()
    pages = 0

    with httpx.Client(timeout=timeout) as client:
        while next_url and pages < max_pages:
            payload = arm_get_json(next_url, token, timeout=timeout, client=client, max_retries=max_retries)
            page_items = payload.get("value")
            if page_items is None and isinstance(payload.get("data"), list):
                page_items = payload.get("data")
            if isinstance(page_items, list):
                items.extend(x for x in page_items if isinstance(x, dict))

            next_link = payload.get("nextLink") or payload.get("@odata.nextLink")
            if next_link:
                next_url = str(next_link)
            elif payload.get("has_more") is True and payload.get("last_id"):
                cursor = str(payload["last_id"]).strip()
                if not cursor or cursor in seen_cursors:
                    next_url = None
                else:
                    seen_cursors.add(cursor)
                    next_url = _with_query_param(next_url, "after", cursor)
            else:
                next_url = None
            pages += 1
    return items


def arm_post_json(
    url: str,
    token: str,
    body: dict[str, Any] | None = None,
    timeout: float = 15.0,
    client: httpx.Client | None = None,
    max_retries: int = 3,
) -> dict[str, Any]:
    """Execute a POST request against Azure ARM REST (e.g., PolicyInsights queryResults)."""
    if client is not None:
        return _request_with_retry(client, "POST", url, token, json_body=body, max_retries=max_retries)
    with httpx.Client(timeout=timeout) as owned_client:
        return _request_with_retry(owned_client, "POST", url, token, json_body=body, max_retries=max_retries)
