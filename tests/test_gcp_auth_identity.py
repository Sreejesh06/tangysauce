"""Offline tests for GCP WIF authentication and reader-only identity verification."""

from __future__ import annotations

import warnings
from typing import Any
from types import SimpleNamespace

import pytest
from google.auth import exceptions as google_auth_exceptions
from google.auth import identity_pool

from collectors.gcp import auth as gcp_auth
from collectors.gcp import identity as gcp_identity


def _make_gcp_cfg(**overrides) -> SimpleNamespace:
    base = {
        "project_ids": ("arctic-welder-517806-b8",),
        "org_id": "",
        "wif_audience": "//iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/aispm-entra-pool/providers/entra-provider",
        "reader_sa": "sa-aispm-reader@arctic-welder-517806-b8.iam.gserviceaccount.com",
        "auth_mode": "wif_entra",
        "tenant_id": "070bc441-7fa8-4d55-bbd4-75716393495a",
        "client_id": "bb14a85c-80b7-40a2-8f61-e3b1ec0ee0c4",
        "client_secret": "test-placeholder-secret",
        "regions": ("asia-south1", "us-central1"),
        "entra_token_scope": "",
    }
    base.update(overrides)
    return SimpleNamespace(**base)


def test_entra_subject_token_supplier_caches_and_handles_failures(monkeypatch):
    calls: list[str] = []

    class FakeClientSecretCredential:
        def __init__(self, tenant_id: str, client_id: str, client_secret: str):
            self.tenant_id = tenant_id
            self.client_id = client_id
            self.client_secret = client_secret

        def get_token(self, scope: str):
            calls.append(scope)
            return SimpleNamespace(token="entra-oidc-jwt-1", expires_on=9999999999.0)

    monkeypatch.setattr(gcp_auth, "ClientSecretCredential", FakeClientSecretCredential)
    supplier = gcp_auth.EntraSubjectTokenSupplier(
        tenant_id="tid-1",
        client_id="cid-1",
        client_secret="sec-1",
    )

    assert supplier.get_subject_token(None, None) == "entra-oidc-jwt-1"
    assert supplier.get_subject_token(None, None) == "entra-oidc-jwt-1"
    assert calls == ["api://cid-1/.default"]

    class FailingCred:
        def __init__(self, **_kw):
            pass

        def get_token(self, _scope: str):
            raise RuntimeError("aad error")

    monkeypatch.setattr(gcp_auth, "ClientSecretCredential", FailingCred)
    failing_supplier = gcp_auth.EntraSubjectTokenSupplier("tid", "cid", "sec")
    with pytest.raises(google_auth_exceptions.RefreshError):
        failing_supplier.get_subject_token(None, None)


def test_build_gcp_credentials_wif_entra_and_local_dev_warnings(monkeypatch):
    cfg = _make_gcp_cfg()
    creds, warning = gcp_auth.build_gcp_credentials(cfg)
    assert isinstance(creds, identity_pool.Credentials)
    assert warning == ""

    fake_adc = SimpleNamespace(valid=True, token="adc-tok")
    monkeypatch.setattr(gcp_auth, "google_auth_default", lambda scopes=None: (fake_adc, "proj"))
    monkeypatch.setattr(
        gcp_auth.impersonated_credentials,
        "Credentials",
        lambda source_credentials, target_principal, target_scopes: SimpleNamespace(
            source=source_credentials,
            target_principal=target_principal,
            target_scopes=target_scopes,
        ),
    )

    with warnings.catch_warnings(record=True) as caught_imp:
        warnings.simplefilter("always")
        imp_creds, imp_warn = gcp_auth.build_gcp_credentials(_make_gcp_cfg(auth_mode="impersonate"))
    assert imp_creds.target_principal == cfg.reader_sa
    assert "Local-dev warning" in imp_warn
    assert caught_imp

    with warnings.catch_warnings(record=True) as caught_adc:
        warnings.simplefilter("always")
        adc_creds, adc_warn = gcp_auth.build_gcp_credentials(_make_gcp_cfg(auth_mode="adc"))
    assert adc_creds is fake_adc
    assert "Local-dev warning" in adc_warn
    assert caught_adc

    with pytest.raises(ValueError):
        gcp_auth.build_gcp_credentials(_make_gcp_cfg(auth_mode="service_account_key"))


def test_verify_gcp_reader_access_passes_for_least_privilege_wif(monkeypatch):
    cfg = _make_gcp_cfg()
    sa_member = f"serviceAccount:{cfg.reader_sa}"

    def fake_post(url: str, _token: str, *, body=None, **_kw):
        if url.endswith(":testIamPermissions"):
            assert body is not None and body["permissions"] == list(gcp_identity.WRITE_TEST_PERMISSIONS)
            return {"permissions": []}
        if url.endswith(":getIamPolicy"):
            return {
                "bindings": [
                    {"role": "roles/cloudasset.viewer", "members": [sa_member]},
                    {"role": "roles/aiplatform.viewer", "members": [sa_member]},
                    {"role": "roles/owner", "members": ["user:admin@example.com"]},
                ]
            }
        raise AssertionError(f"Unexpected POST {url}")

    def fake_get(url: str, _token: str, *, params=None, **_kw):
        assert "/serviceAccounts/" in url
        assert params == {"keyTypes": "USER_MANAGED"}
        return {"keys": []}

    monkeypatch.setattr(gcp_identity, "gcp_post_json", fake_post)
    monkeypatch.setattr(gcp_identity, "gcp_get_json", fake_get)

    policy_cache: dict[str, dict[str, Any]] = {}
    result = gcp_identity.verify_gcp_reader_access(
        cfg,
        token="gcp-access-tok",
        iam_policies_out=policy_cache,
    )

    assert result["cloud"] == "gcp"
    assert result["auth_mode"] == "wif_entra"
    assert result["credential_type"] == "workload_identity_federation"
    assert result["zero_write_permissions_verified"] is True
    assert result["granted_write_permissions"] == []
    assert result["denied_write_permissions"] == list(gcp_identity.WRITE_TEST_PERMISSIONS)
    assert result["user_managed_sa_keys_count"] == 0
    assert result["is_least_privilege_reader"] is True
    assert [r["role"] for r in result["assigned_roles"]] == [
        "roles/cloudasset.viewer",
        "roles/aiplatform.viewer",
    ]
    assert "arctic-welder-517806-b8" in policy_cache


def test_verify_gcp_reader_access_rejects_write_perms_or_user_keys(monkeypatch):
    cfg = _make_gcp_cfg()
    sa_member = f"serviceAccount:{cfg.reader_sa}"

    monkeypatch.setattr(
        gcp_identity,
        "gcp_post_json",
        lambda url, _tok, **_kw: (
            {"permissions": ["storage.objects.get"]}
            if url.endswith(":testIamPermissions")
            else {"bindings": [{"role": "roles/viewer", "members": [sa_member]}]}
        ),
    )
    monkeypatch.setattr(
        gcp_identity,
        "gcp_get_json",
        lambda _url, _tok, **_kw: {"keys": [{"name": "projects/p/serviceAccounts/s/keys/123"}]},
    )

    result = gcp_identity.verify_gcp_reader_access(cfg, token="gcp-access-tok")
    assert result["zero_write_permissions_verified"] is False
    assert result["granted_write_permissions"] == ["storage.objects.get"]
    assert result["user_managed_sa_keys_count"] == 1
    assert result["is_least_privilege_reader"] is False


def test_verify_gcp_reader_access_handles_test_iam_failure(monkeypatch):
    cfg = _make_gcp_cfg()

    def failing_post(url: str, _tok: str, **_kw):
        if url.endswith(":testIamPermissions"):
            raise gcp_auth.GcpRestError("HTTP 403 permission denied", status_code=403)
        return {"bindings": []}

    monkeypatch.setattr(gcp_identity, "gcp_post_json", failing_post)
    monkeypatch.setattr(gcp_identity, "gcp_get_json", lambda _u, _t, **_kw: {"keys": []})

    result = gcp_identity.verify_gcp_reader_access(cfg, token="gcp-access-tok")
    assert result["zero_write_permissions_verified"] is False
    assert result["is_least_privilege_reader"] is False
    assert len(result["errors"]) == 1
