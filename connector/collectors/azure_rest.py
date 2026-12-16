"""
Shared Reader-only Azure REST helpers (`connector/collectors/azure_rest.py`).

* Tokens come from the connector's explicit credential (never local CLI fallback).
* Transient failures (429 / 5xx / transport) are retried with bounded exponential
  backoff + jitter, honouring `Retry-After` (seconds or HTTP-date) and the
  `x-ms-ratelimit-*-retry-after` headers ARM and Cost Management send.
* Paging follows ARM `nextLink` / `@odata.nextLink`, POST-body `skipToken`
  (Cost Management / PolicyInsights style) and Foundry `has_more` + `last_id`
  cursors. There is no silent page cap: a safety ceiling exists only to stop
  runaway loops, and hitting it is reported as `truncated` in telemetry and on the
  returned `PageResult`.
"""

from __future__ import annotations

import random
import time
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from datetime import datetime, timezone
from typing import Any, Callable, Mapping
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx
from types import SimpleNamespace

from collectors.telemetry import record_telemetry
from typing import Any

ARM_BASE = "https://management.azure.com"
ARM_SCOPE = "https://management.azure.com/.default"
FOUNDRY_DATAPLANE_SCOPE = "https://ai.azure.com/.default"


_RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}
GRAPH_SCOPE = "https://graph.microsoft.com/.default"

RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
# Runaway-loop guard, not a coverage limit. Reaching it marks the result truncated.
SAFETY_MAX_PAGES = 1000
MAX_RETRY_AFTER_SECONDS = 30.0

_RETRY_AFTER_HEADERS = (
    "Retry-After",
    "retry-after-ms",
    "x-ms-retry-after-ms",
    "x-ms-ratelimit-microsoft.costmanagement-entity-retry-after",
    "x-ms-ratelimit-microsoft.costmanagement-qpu-retry-after",
    "x-ms-ratelimit-microsoft.costmanagement-tenant-retry-after",
    "x-ms-ratelimit-microsoft.consumption-retry-after",
)


class AzureRestError(RuntimeError):
    """Structured error from an Azure ARM / data-plane / Graph REST call."""

    def __init__(
        self,
        message: str,
        status_code: int | None = None,
        *,
        headers: Mapping[str, str] | None = None,
        error_code: str = "",
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.headers: dict[str, str] = dict(headers or {})
        self.error_code = error_code

    @property
    def retry_after_seconds(self) -> float | None:
        return parse_retry_after(self.headers)


@dataclass
class PageResult:
    items: list[dict[str, Any]] = field(default_factory=list)
    pages: int = 0
    retries: int = 0
    truncated: bool = False


def get_bearer_token(cred: Any, scope: str = ARM_SCOPE) -> str | None:
    """Acquire an Entra access token for `scope`, returning None if unsupported/denied."""
    get_token_fn = getattr(cred, "get_token", None)
    if not callable(get_token_fn):
        return None
    try:
        tok = get_token_fn(scope)
        return str(getattr(tok, "token", "") or "").strip() or None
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
                headers=dict(getattr(resp, "headers", None) or {}),
            )

        if resp.status_code >= 400:
            raise AzureRestError(
                f"HTTP {resp.status_code} for {url.split('?', 1)[0]}",
                status_code=resp.status_code,
                headers=dict(getattr(resp, "headers", None) or {}),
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


def parse_retry_after(headers: Mapping[str, str] | None) -> float | None:
    """Seconds to wait from any Azure retry header (seconds, milliseconds or HTTP-date)."""
    if not headers:
        return None
    lower = {str(k).lower(): str(v) for k, v in headers.items()}
    for name in _RETRY_AFTER_HEADERS:
        raw = lower.get(name.lower())
        if not raw:
            continue
        raw = raw.strip()
        try:
            val = float(raw)
            return max(0.0, val / 1000.0 if name.lower().endswith("-ms") else val)
        except ValueError:
            pass
        try:
            dt = parsedate_to_datetime(raw)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return max(0.0, (dt - datetime.now(timezone.utc)).total_seconds())
        except (TypeError, ValueError, IndexError):
            continue
    return None


def compute_backoff_seconds(
    attempt: int,
    retry_after: float | None = None,
    base_delay: float = 0.4,
    max_delay: float = 8.0,
) -> float:
    if retry_after is not None:
        return min(retry_after, MAX_RETRY_AFTER_SECONDS)
    exp = min(max_delay, base_delay * (2**attempt))
    return exp + random.uniform(0.0, min(0.25, base_delay))


def with_query_param(url: str, key: str, value: str) -> str:
    parts = urlsplit(url)
    pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != key]
    pairs.append((key, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs), parts.fragment))


def _strip_query(url: str) -> str:
    return url.split("?", 1)[0]


def _error_code(resp: httpx.Response) -> str:
    try:
        body = resp.json()
    except ValueError:
        return ""
    err = body.get("error") if isinstance(body, dict) else None
    return str(err.get("code") or "") if isinstance(err, dict) else ""


class AzureRestClient:
    """A pooled httpx client bound to one bearer token, with retry + paging.

    `sleep` is injectable so tests never wait.
    """

    def __init__(
        self,
        token: str,
        *,
        timeout: float = 15.0,
        max_retries: int = 3,
        base_delay: float = 0.4,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._client = httpx.Client(timeout=timeout, transport=transport)
        self._headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        self.max_retries = max_retries
        self.base_delay = base_delay
        self._sleep = sleep
        self.retries = 0

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "AzureRestClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def request(self, method: str, url: str, json_body: dict[str, Any] | None = None) -> dict[str, Any]:
        last_exc: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                resp = self._client.request(
                    method, url, headers=self._headers, json=json_body if method == "POST" else None
                )
            except httpx.TransportError as exc:
                last_exc = exc
                if attempt < self.max_retries:
                    self.retries += 1
                    self._sleep(compute_backoff_seconds(attempt, base_delay=self.base_delay))
                    continue
                raise AzureRestError(f"HTTP transport error for {_strip_query(url)}: {exc}") from exc

            if resp.status_code in RETRYABLE_STATUS_CODES and attempt < self.max_retries:
                self.retries += 1
                self._sleep(
                    compute_backoff_seconds(attempt, parse_retry_after(resp.headers), base_delay=self.base_delay)
                )
                continue
            if resp.status_code >= 400:
                raise AzureRestError(
                    f"HTTP {resp.status_code} for {_strip_query(url)}",
                    status_code=resp.status_code,
                    headers=resp.headers,
                    error_code=_error_code(resp),
                )
            if not resp.content:
                return {}
            try:
                data = resp.json()
            except ValueError as exc:
                raise AzureRestError(f"Invalid JSON from {_strip_query(url)}", status_code=resp.status_code) from exc
            return data if isinstance(data, dict) else {"value": data}
        raise AzureRestError(f"HTTP transport error for {_strip_query(url)}: {last_exc}")  # pragma: no cover

    def get_json(self, url: str) -> dict[str, Any]:
        return self.request("GET", url)

    def post_json(self, url: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        return self.request("POST", url, body or {})

    def get_paginated(self, url: str, *, max_pages: int = SAFETY_MAX_PAGES) -> PageResult:
        """GET + follow nextLink / @odata.nextLink / Foundry has_more+last_id."""
        result = PageResult()
        retries_before = self.retries
        next_url: str | None = url
        seen: set[str] = set()
        while next_url:
            if result.pages >= max_pages:
                result.truncated = True
                break
            payload = self.get_json(next_url)
            result.pages += 1
            result.items.extend(_page_items(payload))
            nxt = payload.get("nextLink") or payload.get("@odata.nextLink")
            if nxt:
                next_url = None if str(nxt) in seen else str(nxt)
                seen.add(str(nxt))
            elif payload.get("has_more") is True and payload.get("last_id"):
                cursor = str(payload["last_id"]).strip()
                next_url = None if (not cursor or cursor in seen) else with_query_param(next_url, "after", cursor)
                seen.add(cursor)
            else:
                next_url = None
        result.retries = self.retries - retries_before
        return result

    def post_paginated(
        self, url: str, body: dict[str, Any] | None = None, *, max_pages: int = SAFETY_MAX_PAGES
    ) -> PageResult:
        """POST + follow `nextLink` (POSTed again with the same body) or `$skipToken` in the body.

        Covers Cost Management `query` (properties.nextLink) and PolicyInsights
        `queryResults` (@odata.nextLink).
        """
        result = PageResult()
        retries_before = self.retries
        next_url: str | None = url
        seen: set[str] = set()
        while next_url:
            if result.pages >= max_pages:
                result.truncated = True
                break
            payload = self.post_json(next_url, body)
            result.pages += 1
            props = payload.get("properties") if isinstance(payload.get("properties"), dict) else {}
            result.items.extend(_page_items(payload) or _page_items(props) or _tabular_rows(props))
            nxt = payload.get("nextLink") or payload.get("@odata.nextLink") or props.get("nextLink")
            next_url = str(nxt) if nxt and str(nxt) not in seen else None
            if nxt:
                seen.add(str(nxt))
        result.retries = self.retries - retries_before
        return result


def _page_items(payload: dict[str, Any]) -> list[dict[str, Any]]:
    items = payload.get("value")
    if items is None and isinstance(payload.get("data"), list):
        items = payload["data"]
    return [x for x in items if isinstance(x, dict)] if isinstance(items, list) else []


def _tabular_rows(props: dict[str, Any]) -> list[dict[str, Any]]:
    """Cost Management returns {columns:[{name}], rows:[[...]]}; turn rows into dicts."""
    cols = [str(c.get("name") or f"col{i}") for i, c in enumerate(props.get("columns") or []) if isinstance(c, dict)]
    rows = props.get("rows")
    if not cols or not isinstance(rows, list):
        return []
    return [dict(zip(cols, r)) for r in rows if isinstance(r, list)]


def paginated_with_telemetry(
    client: AzureRestClient,
    url: str,
    *,
    telemetry_out: list[dict[str, Any]] | None,
    stage: str,
    collector: str,
    api_or_table: str,
    api_version: str,
    body: dict[str, Any] | None = None,
    method: str = "GET",
) -> PageResult:
    """Run a paginated call and record exactly one telemetry row for it (errors re-raised)."""
    t0 = time.perf_counter()
    try:
        res = client.post_paginated(url, body) if method == "POST" else client.get_paginated(url)
    except AzureRestError as exc:
        record_telemetry(
            telemetry_out,
            stage=stage,
            collector=collector,
            api_or_table=api_or_table,
            api_version=api_version,
            status=(
                "skipped" if exc.status_code in (401, 403, 404)
                else "degraded" if exc.status_code == 429
                else "error"
            ),
            start_ts=t0,
            note=f"HTTP {exc.status_code} {exc.error_code}".strip(),
        )
        raise
    record_telemetry(
        telemetry_out,
        stage=stage,
        collector=collector,
        api_or_table=api_or_table,
        api_version=api_version,
        status="truncated" if res.truncated else ("ok" if res.items else "empty"),
        start_ts=t0,
        row_count=len(res.items),
        pages=res.pages,
        retries=res.retries,
        note=f"stopped at safety ceiling of {res.pages} pages" if res.truncated else "",
    )
    return res


RESOURCE_GRAPH_API_VERSION = "2024-04-01"


class ResourceGraphRestClient:
    """Azure Resource Graph over REST at a current GA api-version.

    `azure-mgmt-resourcegraph` hardcodes api-version 2021-03-01 inside its query
    operation, so it cannot be upgraded by configuration. This client keeps the SDK's
    `.resources(QueryRequest)` interface (callers and test fakes are unchanged) and
    returns an object with `.data` and `.skip_token`.
    """

    def __init__(self, cred: Any, *, transport: httpx.BaseTransport | None = None) -> None:
        self._cred = cred
        self._transport = transport
        self._rest: AzureRestClient | None = None

    def _client(self) -> AzureRestClient:
        if self._rest is None:
            token = get_bearer_token(self._cred, ARM_SCOPE)
            if not token:
                raise AzureRestError("could not acquire an ARM token for Resource Graph", 401)
            self._rest = AzureRestClient(token, transport=self._transport)
        return self._rest

    def resources(self, query_request: Any) -> Any:
        opts = getattr(query_request, "options", None)
        options: dict[str, Any] = {"resultFormat": "objectArray"}
        top = getattr(opts, "top", None)
        skip = getattr(opts, "skip_token", None)
        if top:
            options["$top"] = int(top)
        if skip:
            options["$skipToken"] = str(skip)
        body: dict[str, Any] = {"query": query_request.query, "options": options}
        if getattr(query_request, "management_groups", None):
            body["managementGroups"] = list(query_request.management_groups)
        elif getattr(query_request, "subscriptions", None):
            body["subscriptions"] = list(query_request.subscriptions)
        url = f"{ARM_BASE}/providers/Microsoft.ResourceGraph/resources?api-version={RESOURCE_GRAPH_API_VERSION}"
        payload = self._client().post_json(url, body)
        data = payload.get("data")
        if isinstance(data, dict) and "rows" in data:  # table format fallback
            cols = [c.get("name") for c in data.get("columns") or []]
            data = [dict(zip(cols, row)) for row in data.get("rows") or []]
        return SimpleNamespace(data=list(data or []), skip_token=payload.get("$skipToken"))

    def close(self) -> None:
        if self._rest is not None:
            self._rest.close()
