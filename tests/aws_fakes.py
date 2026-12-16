"""MOCKED boto3 helpers for offline AWS tests. No network, no real AWS account, no real credentials."""
from __future__ import annotations

from typing import Any, Callable

from botocore.exceptions import ClientError


def client_error(code: str, op: str = "Op", msg: str = "mocked") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": msg}}, op)


class FakeClient:
    """Mocked boto3 client: `responses[method]` is a dict, an Exception, or a callable(**kw)."""

    def __init__(self, responses: dict[str, Any] | None = None) -> None:
        self.responses = responses or {}
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def can_paginate(self, _op: str) -> bool:
        return False

    def __getattr__(self, name: str) -> Callable[..., Any]:
        if name.startswith("_"):
            raise AttributeError(name)

        def _call(**kw: Any) -> Any:
            self.calls.append((name, kw))
            r = self.responses.get(name, {})
            if isinstance(r, Exception):
                raise r
            return r(**kw) if callable(r) else r

        return _call


class FakeSM:
    """Mocked AWSSessionManager (structural stand-in; call sites use `as_sm`)."""

    def __init__(self, clients: dict[tuple[str, str] | str, FakeClient] | None = None, regions: tuple[str, ...] = ("us-east-1",),
                 credential_method: str = "sso") -> None:
        self.clients = clients or {}
        self.regions = list(regions)
        self.default_region = self.regions[0]
        self.credential_method = credential_method
        self.assumed_role = False

    @property
    def uses_static_keys(self) -> bool:
        return self.credential_method in {"shared-credentials-file", "env", "iam-user"}

    def get_client(self, service: str, region: str | None = None) -> FakeClient:
        for key in ((service, region or self.default_region), service):
            if key in self.clients:
                return self.clients[key]
        return self.clients.setdefault((service, region or self.default_region), FakeClient())


def as_sm(fake: FakeSM) -> Any:
    """Typing shim: hand a FakeSM to code annotated for `AWSSessionManager`."""
    return fake
