"""Offline tests for the opt-in Azure collectors (Graph / ACR / AKS) via httpx MockTransport."""

from __future__ import annotations

from typing import Any, Callable
from urllib.parse import unquote

import httpx
import pytest

from collectors import azure_optional as opt
from collectors.azure_rest import AzureRestClient

GRAPH = "https://graph.microsoft.com"
ACR = "myacr.azurecr.io"
KUBE = "https://aks.example:443"
FLAGS = (opt.ENV_GRAPH_IDENTITY, opt.ENV_ACR_SBOM, opt.ENV_AKS_K8S, opt.ENV_ACR_MAX_REPOS,
         "KUBE_API_URL", "KUBE_BEARER_TOKEN", "KUBE_CA_CERT", "KUBECONFIG", "KUBERNETES_SERVICE_HOST")


class _Cred:
    def __init__(self) -> None:
        self.scopes: list[str] = []

    def get_token(self, scope: str) -> Any:
        self.scopes.append(scope)
        return type("T", (), {"token": "entra-secret-token"})()


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch):
    for name in FLAGS:
        monkeypatch.delenv(name, raising=False)


def _graph_client(handler: Callable[[httpx.Request], httpx.Response]) -> AzureRestClient:
    return AzureRestClient("graph-tok", transport=httpx.MockTransport(handler), sleep=lambda _s: None)


def _no_network(_req: httpx.Request) -> httpx.Response:  # pragma: no cover - must never run
    raise AssertionError("no HTTP call expected")


# ---------------------------------------------------------------------------
# Disabled by default
# ---------------------------------------------------------------------------

def test_all_collectors_disabled_by_default_make_no_calls_and_record_skipped():
    tel: list[dict[str, Any]] = []
    cred = _Cred()
    entra = opt.collect_entra_identity_posture(cred, "tid", tel, client=_graph_client(_no_network))
    acr = opt.collect_acr_sbom_inspection(cred, "tid", [{"login_server": ACR}], tel,
                                          transport=httpx.MockTransport(_no_network))
    aks = opt.collect_aks_gpu_workloads([{"name": "aks1"}], tel, transport=httpx.MockTransport(_no_network))

    assert cred.scopes == []
    assert entra == {
        "status": "disabled_by_default", "env_var": "CONNECTOR_ENABLE_GRAPH_IDENTITY",
        "ai_service_principals": [], "ai_applications": [], "oauth_ai_grants": [], "agent_identities": [],
        "note": entra["note"],
    }
    assert set(acr) == {"status", "env_var", "registries_scanned", "images_inspected", "ml_images_detected", "note"}
    assert acr["status"] == "disabled_by_default" and acr["env_var"] == "CONNECTOR_ENABLE_ACR_SBOM"
    assert aks["status"] == "disabled_by_default" and aks["clusters_count"] == 1
    assert set(aks) == {"status", "env_var", "clusters_count", "gpu_pods", "ml_pods", "note"}
    assert [(t["collector"], t["status"], t["stage"]) for t in tel] == [
        ("entra_graph_identity", "skipped", "control_plane"),
        ("acr_oci_sbom", "skipped", "control_plane"),
        ("aks_k8s_gpu", "skipped", "control_plane"),
    ]


@pytest.mark.parametrize("value", ["0", "false", "no", ""])
def test_flag_values_other_than_truthy_stay_off(monkeypatch: pytest.MonkeyPatch, value: str):
    monkeypatch.setenv(opt.ENV_GRAPH_IDENTITY, value)
    assert opt.is_graph_identity_enabled() is False


# ---------------------------------------------------------------------------
# Principal classification
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "ptype,odata,expected",
    [
        ("AgentServicePrincipal", "", "agent_identity"),
        ("AgentUser", "", "agent_identity"),
        ("", "#microsoft.graph.agentIdentity", "agent_identity"),
        ("ManagedIdentity", "", "managed_identity"),
        ("Application", "", "service_principal"),
        ("ServicePrincipal", "", "service_principal"),
        ("User", "", "user"),
        ("Group", "", "group"),
        ("Weird", "", "unknown"),
    ],
)
def test_classify_principal_type(ptype: str, odata: str, expected: str):
    assert opt.classify_principal_type(ptype, odata) == expected


# ---------------------------------------------------------------------------
# Entra / Graph
# ---------------------------------------------------------------------------

def test_entra_happy_path_pages_and_classifies_agent_service_principal(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(opt.ENV_GRAPH_IDENTITY, "1")
    seen: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        url = unquote(str(req.url))
        seen.append(url)
        assert req.headers["Authorization"] == "Bearer graph-tok"
        if "/beta/servicePrincipals/microsoft.graph.agentIdentity" in url:
            return httpx.Response(200, json={"value": [
                {"id": "sp-agent", "displayName": "dup"},  # already found via v1.0: de-duplicated
                {"id": "ag-2", "displayName": "Blueprint agent", "appId": "a2"},
            ]})
        if "/servicePrincipals" in url and "page2" in url:
            return httpx.Response(200, json={"value": [
                {"id": "sp-agent", "appId": "a1", "displayName": "Ops Bot",
                 "servicePrincipalType": "AgentServicePrincipal", "tags": []},
            ]})
        if "/servicePrincipals" in url:
            assert "$top=999" in url
            return httpx.Response(200, json={
                "value": [
                    {"id": "sp-oai", "appId": "a0", "displayName": "Azure OpenAI Gateway",
                     "servicePrincipalType": "Application"},
                    {"id": "sp-hr", "appId": "a9", "displayName": "HR Portal", "servicePrincipalType": "Application"},
                ],
                "@odata.nextLink": f"{GRAPH}/v1.0/servicePrincipals?page2=1",
            })
        if "/applications" in url:
            return httpx.Response(200, json={"value": [
                {"id": "app1", "appId": "a0", "displayName": "openai-chat", "signInAudience": "AzureADMyOrg",
                 "passwordCredentials": [{"keyId": "k1", "hint": "abc", "secretText": None}, {"keyId": "k2"}]},
                {"id": "app2", "displayName": "payroll"},
            ]})
        if "/oauth2PermissionGrants" in url:
            return httpx.Response(200, json={"value": [
                {"id": "g1", "clientId": "sp-oai", "consentType": "AllPrincipals", "scope": "User.Read"},
                {"id": "g2", "clientId": "sp-hr", "scope": "User.Read"},
            ]})
        raise AssertionError(url)

    tel: list[dict[str, Any]] = []
    res = opt.collect_entra_identity_posture(_Cred(), "tid", tel, client=_graph_client(handler))

    assert res["status"] == "collected" and res["tenant_id"] == "tid"
    assert [s["id"] for s in res["ai_service_principals"]] == ["sp-oai", "sp-agent"]  # page 2 followed
    agent = next(s for s in res["ai_service_principals"] if s["id"] == "sp-agent")
    assert agent["principal_kind"] == "agent_identity"
    assert [a["id"] for a in res["agent_identities"]] == ["sp-agent", "ag-2"]
    assert res["ai_applications"] == [{
        "id": "app1", "app_id": "a0", "display_name": "openai-chat", "sign_in_audience": "AzureADMyOrg",
        "secret_count": 2, "created_at": "",
    }]
    assert "hint" not in str(res) and "abc" not in str(res)
    assert [g["id"] for g in res["oauth_ai_grants"]] == ["g1"]
    sp_rows = [t for t in tel if t["api_or_table"] == "graph/servicePrincipals"]
    assert sp_rows[0]["pages"] == 2 and sp_rows[0]["row_count"] == 3 and sp_rows[0]["status"] == "ok"
    assert {t["stage"] for t in tel} == {"control_plane"} and len(tel) == 4


def test_entra_403_returns_rbac_required(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(opt.ENV_GRAPH_IDENTITY, "true")

    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"error": {"code": "Authorization_RequestDenied"}})

    tel: list[dict[str, Any]] = []
    res = opt.collect_entra_identity_posture(_Cred(), "tid", tel, client=_graph_client(handler))
    assert res["status"] == "rbac_required" and res["agent_identities"] == []
    assert len(tel) == 1 and tel[0]["status"] == "skipped" and "403" in tel[0]["note"]


def test_entra_without_graph_token_is_rbac_required(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(opt.ENV_GRAPH_IDENTITY, "1")
    tel: list[dict[str, Any]] = []
    res = opt.collect_entra_identity_posture(object(), "tid", tel)
    assert res["status"] == "rbac_required" and tel[0]["status"] == "skipped"


# ---------------------------------------------------------------------------
# ACR
# ---------------------------------------------------------------------------

def _acr_handler(calls: list[str], *, deny_exchange: bool = False) -> Callable[[httpx.Request], httpx.Response]:
    def handler(req: httpx.Request) -> httpx.Response:
        url = unquote(str(req.url))
        calls.append(f"{req.method} {url}")
        if url.endswith("/oauth2/exchange"):
            if deny_exchange:
                return httpx.Response(401, json={"errors": [{"code": "UNAUTHORIZED"}]})
            body = req.content.decode()
            assert "grant_type=access_token" in body and f"service={ACR}" in body
            return httpx.Response(200, json={"refresh_token": "acr-refresh"})
        if url.endswith("/oauth2/token"):
            return httpx.Response(200, json={"access_token": "acr-access"})
        if "/v2/_catalog" in url:
            if "last=repo-b" in url:
                return httpx.Response(200, json={"repositories": ["web"]})
            return httpx.Response(200, json={"repositories": ["llm-serve", "repo-b"]},
                                  headers={"Link": '</v2/_catalog?last=repo-b&n=100>; rel="next"'})
        if "/tags/list" in url:
            return httpx.Response(200, json={"tags": ["v1", "latest"]})
        if "/manifests/latest" in url:
            if "/llm-serve/" in url:
                return httpx.Response(200, json={"manifests": [
                    {"digest": "sha256:arm", "platform": {"architecture": "arm64"}},
                    {"digest": "sha256:amd", "platform": {"architecture": "amd64"}},
                ]})
            return httpx.Response(200, json={"config": {"digest": "sha256:cfgplain"}, "layers": [{}]})
        if "/manifests/sha256:amd" in url:
            return httpx.Response(200, json={"config": {"digest": "sha256:cfgml"}, "layers": [{}, {}, {}]})
        if "/blobs/sha256:cfgml" in url:
            return httpx.Response(200, json={
                "config": {"Env": ["OPENAI_API_KEY=sk-should-never-leak", "PATH=/usr/bin"],
                           "Cmd": ["python", "-m", "vllm.entrypoints.api_server"]},
                "history": [{"created_by": "RUN pip install torch transformers"}],
            })
        if "/blobs/sha256:cfgplain" in url:
            return httpx.Response(200, json={"config": {"Cmd": ["nginx"]}})
        raise AssertionError(url)

    return handler


def test_acr_happy_path_follows_catalog_link_paging_and_detects_ml(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(opt.ENV_ACR_SBOM, "1")
    calls: list[str] = []
    regs = [{"login_server": ACR, "ai_package_hints": ["langchain"]}]
    tel: list[dict[str, Any]] = []
    res = opt.collect_acr_sbom_inspection(_Cred(), "tid", regs, tel,
                                          transport=httpx.MockTransport(_acr_handler(calls)), sleep=lambda _s: None)

    assert res["status"] == "collected" and res["registries_scanned"] == 1
    assert [i["repository"] for i in res["images_inspected"]] == ["llm-serve", "repo-b", "web"]
    ml = res["ml_images_detected"]
    assert [i["repository"] for i in ml] == ["llm-serve"]
    assert {"vllm", "torch", "transformers"} <= set(ml[0]["ml_packages_detected"])
    assert ml[0]["layers_count"] == 3  # amd64 picked from the index
    assert any("/manifests/sha256:amd" in c for c in calls) and not any("sha256:arm" in c for c in calls)
    assert "sk-should-never-leak" not in str(res) and "acr-refresh" not in str(res) and "entra-secret" not in str(res)
    assert "vllm" in regs[0]["ai_package_hints"] and "langchain" in regs[0]["ai_package_hints"]
    assert len(regs[0]["oci_images_inspected"]) == 3
    assert len(tel) == 1 and tel[0]["status"] == "ok" and tel[0]["row_count"] == 3


def test_acr_explicit_repo_bound_is_reported_as_truncated(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(opt.ENV_ACR_SBOM, "1")
    monkeypatch.setenv(opt.ENV_ACR_MAX_REPOS, "1")
    tel: list[dict[str, Any]] = []
    res = opt.collect_acr_sbom_inspection(_Cred(), "tid", [{"login_server": ACR}], tel,
                                          transport=httpx.MockTransport(_acr_handler([])), sleep=lambda _s: None)
    assert len(res["images_inspected"]) == 1
    assert tel[0]["status"] == "truncated" and "first 1 of 3" in tel[0]["note"]


def test_acr_exchange_denied_is_rbac_required(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(opt.ENV_ACR_SBOM, "1")
    tel: list[dict[str, Any]] = []
    res = opt.collect_acr_sbom_inspection(_Cred(), "tid", [{"login_server": ACR}], tel,
                                          transport=httpx.MockTransport(_acr_handler([], deny_exchange=True)),
                                          sleep=lambda _s: None)
    assert res["status"] == "rbac_required" and res["images_inspected"] == []
    assert tel[0]["status"] == "skipped" and "AcrPull" in tel[0]["note"]


def test_acr_no_registries_is_empty(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(opt.ENV_ACR_SBOM, "1")
    tel: list[dict[str, Any]] = []
    assert opt.collect_acr_sbom_inspection(_Cred(), "tid", [], tel)["status"] == "empty"
    assert tel[0]["status"] == "empty"


# ---------------------------------------------------------------------------
# AKS
# ---------------------------------------------------------------------------

def _pod(name: str, image: str, gpu: str | None = None) -> dict[str, Any]:
    res = {"limits": {"nvidia.com/gpu": gpu}} if gpu else {}
    return {"metadata": {"name": name, "namespace": "ml"},
            "spec": {"serviceAccountName": "trainer", "containers": [{"image": image, "resources": res}]}}


def test_aks_happy_path_follows_continue_token(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(opt.ENV_AKS_K8S, "1")
    monkeypatch.setenv("KUBE_API_URL", KUBE)
    monkeypatch.setenv("KUBE_BEARER_TOKEN", "kube-secret")
    seen: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(str(req.url))
        assert req.headers["Authorization"] == "Bearer kube-secret"
        if req.url.params.get("continue") == "tok2":
            return httpx.Response(200, json={"items": [_pod("web", "nginx:1.27")], "metadata": {}})
        return httpx.Response(200, json={
            "items": [_pod("train", "ghcr.io/org/pytorch-train:2", gpu="2"), _pod("rag", "org/langchain-api:1")],
            "metadata": {"continue": "tok2"},
        })

    tel: list[dict[str, Any]] = []
    res = opt.collect_aks_gpu_workloads([{"name": "aks1"}], tel, transport=httpx.MockTransport(handler),
                                        sleep=lambda _s: None)
    assert len(seen) == 2 and "limit=500" in seen[0]
    assert res["status"] == "collected" and res["clusters_count"] == 1
    assert [p["name"] for p in res["gpu_pods"]] == ["train"] and res["gpu_pods"][0]["gpu_requested"] == 2
    assert [p["name"] for p in res["ml_pods"]] == ["train", "rag"]
    assert tel[0]["pages"] == 2 and tel[0]["status"] == "ok" and "pods=3" in tel[0]["note"]
    assert "kube-secret" not in str(res) + str(tel)


def test_aks_403_is_rbac_required(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(opt.ENV_AKS_K8S, "1")
    monkeypatch.setenv("KUBE_API_URL", KUBE)
    monkeypatch.setenv("KUBE_BEARER_TOKEN", "kube-secret")
    tel: list[dict[str, Any]] = []
    res = opt.collect_aks_gpu_workloads([{"name": "aks1"}], tel,
                                        transport=httpx.MockTransport(lambda r: httpx.Response(403)))
    assert res["status"] == "rbac_required" and "403" in res["note"]
    assert tel[0]["status"] == "skipped"


def test_aks_without_credentials_or_clusters(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(opt.ENV_AKS_K8S, "1")
    assert opt.collect_aks_gpu_workloads([], None)["status"] == "not_deployed"
    assert opt.collect_aks_gpu_workloads([{"name": "aks1"}], None)["status"] == "rbac_required"
