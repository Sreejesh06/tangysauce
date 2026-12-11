"""Unit tests for Reader-only Service Principal verification (`connector/auth_verifier.py`)."""

from __future__ import annotations

import base64
import json
from types import SimpleNamespace

from azure.identity import ClientSecretCredential

import auth_verifier
from auth_verifier import READER_ROLE_GUID, _extract_oid_from_arm_jwt, verify_reader_only_access


def _make_fake_jwt(payload: dict) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"RS256"}').decode("utf-8").rstrip("=")
    body = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("utf-8").rstrip("=")
    return f"{header}.{body}.sig"


def _role_assignment(principal_id: str, role_guid: str, scope: str) -> SimpleNamespace:
    return SimpleNamespace(
        principal_id=principal_id,
        role_definition_id=f"{scope}/providers/Microsoft.Authorization/roleDefinitions/{role_guid}",
        scope=scope,
    )


def _role_definition(name: str, actions: list[str], data_actions: list[str]) -> SimpleNamespace:
    return SimpleNamespace(
        role_name=name,
        permissions=[SimpleNamespace(actions=actions, data_actions=data_actions)],
    )


def test_extract_oid_from_arm_jwt_handles_unpadded_and_malformed_tokens():
    token = _make_fake_jwt({"oid": "principal-oid-123"})
    assert _extract_oid_from_arm_jwt(token) == "principal-oid-123"
    assert _extract_oid_from_arm_jwt("not-a-jwt") == ""


def test_config_builds_explicit_client_secret_credential(sample_config):
    cred = sample_config.build_credential()
    assert isinstance(cred, ClientSecretCredential)


def test_verify_reader_only_access_passes_for_pure_reader(monkeypatch, sample_config):
    oid = "sp-oid-reader-01"
    scope = f"/subscriptions/{sample_config.subscription_id}"
    fake_token = _make_fake_jwt({"oid": oid})

    class FakeCred:
        def get_token(self, _scope: str):
            return SimpleNamespace(token=fake_token)

    class FakeAuthClient:
        def __init__(self, _cred, _sub_id):
            self.role_assignments = SimpleNamespace(
                list_for_scope=lambda _s: [
                    _role_assignment(oid, READER_ROLE_GUID, scope),
                    _role_assignment("other-principal", "b24988ac-6180-42a0-ab88-20f7382dd24c", scope),
                ]
            )
            self.role_definitions = SimpleNamespace(
                get_by_id=lambda _rid: _role_definition("Reader", ["*/read"], [])
            )

    monkeypatch.setattr(sample_config.__class__, "build_credential", lambda self: FakeCred())
    monkeypatch.setattr(auth_verifier, "AuthorizationManagementClient", FakeAuthClient)

    result = verify_reader_only_access(sample_config)
    assert result.is_least_privilege_reader is True
    assert result.principal_object_id == oid
    assert result.actions == ["*/read"]
    assert result.data_actions == []
    assert len(result.assigned_roles) == 1
    assert result.assigned_roles[0]["role_name"] == "Reader"


def test_verify_reader_only_access_rejects_extra_privileged_role(monkeypatch, sample_config):
    oid = "sp-oid-mixed"
    scope = f"/subscriptions/{sample_config.subscription_id}"
    contrib_guid = "b24988ac-6180-42a0-ab88-20f7382dd24c"
    fake_token = _make_fake_jwt({"oid": oid})

    class FakeCred:
        def get_token(self, _scope: str):
            return SimpleNamespace(token=fake_token)

    defs = {
        READER_ROLE_GUID: _role_definition("Reader", ["*/read"], []),
        contrib_guid: _role_definition("Contributor", ["*"], []),
    }

    class FakeAuthClient:
        def __init__(self, _cred, _sub_id):
            self.role_assignments = SimpleNamespace(
                list_for_scope=lambda _s: [
                    _role_assignment(oid, READER_ROLE_GUID, scope),
                    _role_assignment(oid, contrib_guid, scope),
                ]
            )
            self.role_definitions = SimpleNamespace(
                get_by_id=lambda rid: defs[rid.rsplit("/", 1)[-1]]
            )

    monkeypatch.setattr(sample_config.__class__, "build_credential", lambda self: FakeCred())
    monkeypatch.setattr(auth_verifier, "AuthorizationManagementClient", FakeAuthClient)

    result = verify_reader_only_access(sample_config)
    assert result.is_least_privilege_reader is False
    assert len(result.assigned_roles) == 2


def test_verify_reader_only_access_rejects_non_empty_data_actions(monkeypatch, sample_config):
    oid = "sp-oid-data-reader"
    scope = f"/subscriptions/{sample_config.subscription_id}"
    fake_token = _make_fake_jwt({"oid": oid})

    class FakeCred:
        def get_token(self, _scope: str):
            return SimpleNamespace(token=fake_token)

    class FakeAuthClient:
        def __init__(self, _cred, _sub_id):
            self.role_assignments = SimpleNamespace(
                list_for_scope=lambda _s: [_role_assignment(oid, READER_ROLE_GUID, scope)]
            )
            self.role_definitions = SimpleNamespace(
                get_by_id=lambda _rid: _role_definition(
                    "CustomReaderWithData",
                    ["*/read"],
                    ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"],
                )
            )

    monkeypatch.setattr(sample_config.__class__, "build_credential", lambda self: FakeCred())
    monkeypatch.setattr(auth_verifier, "AuthorizationManagementClient", FakeAuthClient)

    result = verify_reader_only_access(sample_config)
    assert result.is_least_privilege_reader is False
    assert result.data_actions


def test_verify_reader_only_access_false_when_no_matching_assignments(monkeypatch, sample_config):
    fake_token = _make_fake_jwt({"oid": "sp-oid-missing"})
    scope = f"/subscriptions/{sample_config.subscription_id}"

    class FakeCred:
        def get_token(self, _scope: str):
            return SimpleNamespace(token=fake_token)

    class FakeAuthClient:
        def __init__(self, _cred, _sub_id):
            self.role_assignments = SimpleNamespace(
                list_for_scope=lambda _s: [_role_assignment("different-oid", READER_ROLE_GUID, scope)]
            )
            self.role_definitions = SimpleNamespace(get_by_id=lambda _rid: None)

    monkeypatch.setattr(sample_config.__class__, "build_credential", lambda self: FakeCred())
    monkeypatch.setattr(auth_verifier, "AuthorizationManagementClient", FakeAuthClient)

    result = verify_reader_only_access(sample_config)
    assert result.is_least_privilege_reader is False
    assert result.assigned_roles == []
