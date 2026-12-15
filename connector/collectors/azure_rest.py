"""
Shared Reader-only Azure REST helpers (`connector/collectors/azure_rest.py`).

Uses `httpx` with tokens acquired from the connector's explicit
`ClientSecretCredential` (never falling back to local CLI credentials).
"""

from __future__ import annotations

from typing import Any

import httpx

ARM_SCOPE = "https://management.azure.com/.default"
FOUNDRY_DATAPLANE_SCOPE = "https://ai.azure.com/.default"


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


def arm_get_json(url: str, token: str, timeout: float = 12.0) -> dict[str, Any]:
    """Execute a single GET request against Azure REST and return parsed JSON."""
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.get(url, headers=_build_headers(token))
    except httpx.HTTPError as exc:
        raise AzureRestError(f"HTTP transport error: {exc}") from exc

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


def arm_get_paginated(
    url: str,
    token: str,
    timeout: float = 12.0,
    max_pages: int = 5,
) -> list[dict[str, Any]]:
    """Follow ARM `nextLink` / Foundry `last_id` pagination and return combined items."""
    items: list[dict[str, Any]] = []
    next_url: str | None = url
    pages = 0
    while next_url and pages < max_pages:
        payload = arm_get_json(next_url, token, timeout=timeout)
        page_items = payload.get("value")
        if page_items is None and isinstance(payload.get("data"), list):
            page_items = payload.get("data")
        if isinstance(page_items, list):
            items.extend(x for x in page_items if isinstance(x, dict))
        next_link = payload.get("nextLink") or payload.get("@odata.nextLink")
        next_url = str(next_link) if next_link else None
        pages += 1
    return items


def arm_post_json(
    url: str,
    token: str,
    body: dict[str, Any] | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Execute a POST request against Azure ARM REST (e.g., PolicyInsights queryResults)."""
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.post(url, headers=_build_headers(token), json=body or {})
    except httpx.HTTPError as exc:
        raise AzureRestError(f"HTTP transport error: {exc}") from exc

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
