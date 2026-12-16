"""Offline tests for the shared Azure REST layer (retry, Retry-After, paging, telemetry)."""

from __future__ import annotations

import json
from typing import Any, Callable

import httpx
import pytest

from collectors.azure_rest import (
    AzureRestClient,
    AzureRestError,
    paginated_with_telemetry,
    parse_retry_after,
)


def _client(handler: Callable[[httpx.Request], httpx.Response], sleeps: list[float] | None = None, **kw: Any) -> AzureRestClient:
    log = sleeps if sleeps is not None else []
    return AzureRestClient("tok", transport=httpx.MockTransport(handler), sleep=log.append, **kw)


def test_retries_429_honouring_retry_after_then_succeeds():
    calls = {"n": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        assert req.headers["Authorization"] == "Bearer tok"
        if calls["n"] < 3:
            return httpx.Response(429, headers={"Retry-After": "2"})
        return httpx.Response(200, json={"ok": True})

    sleeps: list[float] = []
    with _client(handler, sleeps) as c:
        assert c.get_json("https://management.azure.com/x?api-version=1") == {"ok": True}
        assert c.retries == 2
    assert sleeps == [2.0, 2.0]


def test_exhausted_retries_raise_with_status_headers_and_error_code():
    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            429,
            headers={"x-ms-ratelimit-microsoft.costmanagement-qpu-retry-after": "45"},
            json={"error": {"code": "TooManyRequests"}},
        )

    with _client(handler, max_retries=1) as c, pytest.raises(AzureRestError) as ei:
        c.get_json("https://management.azure.com/x?api-version=1&secret=1")
    err = ei.value
    assert err.status_code == 429 and err.error_code == "TooManyRequests"
    assert err.retry_after_seconds == 45.0
    assert "secret" not in str(err)  # query string never echoed


def test_403_is_not_retried():
    calls = {"n": 0}

    def handler(_req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(403, json={"error": {"code": "AuthorizationFailed"}})

    with _client(handler) as c, pytest.raises(AzureRestError):
        c.get_json("https://management.azure.com/x")
    assert calls["n"] == 1


def test_transport_errors_are_retried():
    calls = {"n": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            raise httpx.ConnectError("boom", request=req)
        return httpx.Response(200, json={"value": []})

    with _client(handler) as c:
        assert c.get_json("https://management.azure.com/x") == {"value": []}


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ({"Retry-After": "7"}, 7.0),
        ({"retry-after-ms": "1500"}, 1.5),
        ({"Retry-After": "Wed, 21 Oct 2015 07:28:00 GMT"}, 0.0),  # in the past -> 0
        ({}, None),
        ({"Retry-After": "soon"}, None),
    ],
)
def test_parse_retry_after(headers, expected):
    assert parse_retry_after(headers) == expected


def test_get_paginated_follows_nextlink_without_page_cap():
    total_pages = 12  # DEMO capped most callers at 1-5 pages

    def handler(req: httpx.Request) -> httpx.Response:
        page = int(req.url.params.get("page", "0"))
        body: dict[str, Any] = {"value": [{"id": f"r{page}"}]}
        if page + 1 < total_pages:
            body["nextLink"] = f"https://management.azure.com/x?page={page + 1}"
        return httpx.Response(200, json=body)

    with _client(handler) as c:
        res = c.get_paginated("https://management.azure.com/x?page=0")
    assert res.pages == total_pages and len(res.items) == total_pages and not res.truncated


def test_get_paginated_foundry_has_more_cursor_and_loop_guard():
    def handler(req: httpx.Request) -> httpx.Response:
        after = req.url.params.get("after")
        if after is None:
            return httpx.Response(200, json={"data": [{"id": "a1"}], "has_more": True, "last_id": "a1"})
        # Misbehaving server repeats the same cursor forever.
        return httpx.Response(200, json={"data": [{"id": "a2"}], "has_more": True, "last_id": "a1"})

    with _client(handler) as c:
        res = c.get_paginated("https://x.services.ai.azure.com/api/projects/p/assistants?api-version=v1")
    assert [i["id"] for i in res.items] == ["a1", "a2"]


def test_safety_ceiling_is_reported_as_truncated_in_telemetry():
    def handler(req: httpx.Request) -> httpx.Response:
        page = int(req.url.params.get("page", "0"))
        return httpx.Response(200, json={"value": [{"id": page}], "nextLink": f"https://m/x?page={page + 1}"})

    tel: list[dict[str, Any]] = []
    with _client(handler) as c:
        orig = c.get_paginated
        c.get_paginated = lambda url: orig(url, max_pages=3)  # type: ignore[method-assign]
        res = paginated_with_telemetry(
            c, "https://m/x?page=0", telemetry_out=tel, stage="control_plane",
            collector="t", api_or_table="T", api_version="v",
        )
    assert res.truncated
    assert tel[0]["status"] == "truncated" and tel[0]["pages"] == 3 and tel[0]["row_count"] == 3


def test_post_paginated_cost_management_rows_and_nextlink():
    seen_bodies: list[dict[str, Any]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen_bodies.append(json.loads(req.content))
        cols = [{"name": "Cost"}, {"name": "ServiceName"}]
        if "skiptoken" not in str(req.url):
            return httpx.Response(200, json={"properties": {
                "columns": cols, "rows": [[1.5, "Azure OpenAI"]],
                "nextLink": "https://management.azure.com/q?api-version=1&$skiptoken=abc",
            }})
        return httpx.Response(200, json={"properties": {"columns": cols, "rows": [[2.0, "Foundry Models"]], "nextLink": None}})

    body = {"type": "ActualCost"}
    with _client(handler) as c:
        res = c.post_paginated("https://management.azure.com/q?api-version=1", body)
    assert res.items == [{"Cost": 1.5, "ServiceName": "Azure OpenAI"}, {"Cost": 2.0, "ServiceName": "Foundry Models"}]
    assert seen_bodies == [body, body]  # the query body is re-sent on every page


def test_post_paginated_policy_insights_odata_nextlink():
    def handler(req: httpx.Request) -> httpx.Response:
        if "page2" in str(req.url):
            return httpx.Response(200, json={"value": [{"resourceId": "b"}]})
        return httpx.Response(200, json={"value": [{"resourceId": "a"}], "@odata.nextLink": "https://m/q?page2=1"})

    with _client(handler) as c:
        res = c.post_paginated("https://m/q")
    assert [i["resourceId"] for i in res.items] == ["a", "b"]


def test_error_telemetry_marks_403_skipped():
    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"error": {"code": "AuthorizationFailed"}})

    tel: list[dict[str, Any]] = []
    with _client(handler) as c, pytest.raises(AzureRestError):
        paginated_with_telemetry(c, "https://m/x", telemetry_out=tel, stage="s", collector="c", api_or_table="T", api_version="v")
    assert tel[0]["status"] == "skipped" and "AuthorizationFailed" in tel[0]["note"]


def test_resource_graph_rest_client_uses_current_api_version_and_pages():
    from types import SimpleNamespace

    from azure.mgmt.resourcegraph.models import QueryRequest, QueryRequestOptions

    from collectors.azure_rest import RESOURCE_GRAPH_API_VERSION, ResourceGraphRestClient

    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen.append({"url": str(request.url), "body": body})
        assert f"api-version={RESOURCE_GRAPH_API_VERSION}" in str(request.url)
        if body["options"].get("$skipToken") == "t2":
            return httpx.Response(200, json={"data": [{"id": "b"}]})
        return httpx.Response(200, json={"data": [{"id": "a"}], "$skipToken": "t2"})

    cred = SimpleNamespace(get_token=lambda *_a, **_k: SimpleNamespace(token="tok"))
    client = ResourceGraphRestClient(cred, transport=httpx.MockTransport(handler))
    first = client.resources(QueryRequest(query="Resources", subscriptions=["s1"], options=QueryRequestOptions(top=1000)))
    second = client.resources(
        QueryRequest(query="Resources", subscriptions=["s1"], options=QueryRequestOptions(top=1000, skip_token=first.skip_token))
    )
    assert RESOURCE_GRAPH_API_VERSION == "2024-04-01"
    assert [r["id"] for r in first.data + second.data] == ["a", "b"]
    assert second.skip_token is None
    assert seen[0]["body"]["subscriptions"] == ["s1"]
    assert seen[0]["body"]["options"] == {"resultFormat": "objectArray", "$top": 1000}
