"""Offline unit tests for Azure Service Principal secret expiry and auth posture."""

from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import auth_verifier
from auth_verifier import READER_ROLE_GUID, verify_reader_only_access


def _make_fake_jwt(payload: dict) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"RS256"}').decode("utf-8").rstrip("=")
    body = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("utf-8").rstrip("=")
    return f"{header}.{body}.sig"


def _setup_reader_mocks(monkeypatch, sample_config, *, graph_resp=None):
    oid = "sp-oid-expiry-01"
    scope = f"/subscriptions/{sample_config.subscription_id}"
    fake_token = _make_fake_jwt({"oid": oid})

    class FakeCred:
        def get_token(self, token_scope: str):
            if "graph.microsoft.com" in token_scope and graph_resp is None:
                raise RuntimeError("Graph permission not granted")
            return SimpleNamespace(token=fake_token)

    class FakeAuthClient:
        def __init__(self, _cred, _sub):
            self.role_assignments = SimpleNamespace(
                list_for_scope=lambda _s: [
                    SimpleNamespace(
                        principal_id=oid,
                        role_definition_id=f"{scope}/providers/Microsoft.Authorization/roleDefinitions/{READER_ROLE_GUID}",
                        scope=scope,
                    )
                ]
            )
            self.role_definitions = SimpleNamespace(
                get_by_id=lambda _rid: SimpleNamespace(
                    role_name="Reader",
                    permissions=[SimpleNamespace(actions=["*/read"], data_actions=[])],
                )
            )

    monkeypatch.setattr(sample_config.__class__, "build_credential", lambda self: FakeCred())
    monkeypatch.setattr(auth_verifier, "AuthorizationManagementClient", FakeAuthClient)

    if graph_resp is not None:
        class FakeHttpxClient:
            def __init__(self, **_kw):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def get(self, _url, **_kw):
                return graph_resp

        monkeypatch.setattr(auth_verifier.httpx, "Client", FakeHttpxClient)


def test_secret_expiry_from_env_and_recommended_note(monkeypatch, sample_config):
    future_dt = (datetime.now(timezone.utc) + timedelta(days=30, hours=2)).isoformat()
    monkeypatch.setenv("CONNECTOR_CLIENT_SECRET_EXPIRES", future_dt)
    _setup_reader_mocks(monkeypatch, sample_config)

    res = verify_reader_only_access(sample_config)
    assert res.cloud == "azure"
    assert res.credential_type == "client_secret"
    assert res.secret_expires_at is not None
    assert res.secret_days_remaining == 30
    assert "Workload Identity Federation" in res.recommended_auth_note


def test_secret_expiry_graph_fallback_and_graceful_403(monkeypatch, sample_config):
    monkeypatch.delenv("CONNECTOR_CLIENT_SECRET_EXPIRES", raising=False)
    future_dt = (datetime.now(timezone.utc) + timedelta(days=90, hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ok_resp = SimpleNamespace(
        status_code=200,
        json=lambda: {"passwordCredentials": [{"endDateTime": future_dt}]},
    )
    _setup_reader_mocks(monkeypatch, sample_config, graph_resp=ok_resp)

    res = verify_reader_only_access(sample_config)
    assert res.secret_days_remaining == 90

    # 403 Forbidden from Graph must degrade to None without failing Reader verification
    forbidden_resp = SimpleNamespace(status_code=403, json=lambda: {})
    _setup_reader_mocks(monkeypatch, sample_config, graph_resp=forbidden_resp)
    res_403 = verify_reader_only_access(sample_config)
    assert res_403.is_least_privilege_reader is True
    assert res_403.secret_expires_at is None
    assert res_403.secret_days_remaining is None
