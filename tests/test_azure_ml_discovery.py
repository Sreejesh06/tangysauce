"""Offline unit tests for Azure ML workspace, registry, endpoint, model, and job discovery."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

from analyzer.benchmark_engine import build_posture_summary  # noqa: E402
from analyzer.correlator import correlate_ai_inventory  # noqa: E402
from collectors import arm_discovery  # noqa: E402
from collectors.azure_rest import AzureRestError  # noqa: E402


def test_azure_ml_full_inventory_and_data_collection_checks(monkeypatch, sample_config, sample_identity):
    sub_id = sample_config.subscription_id
    rg = sample_config.resource_group
    sub_prefix = f"/subscriptions/{sub_id}/resourceGroups/{rg}"
    ws_id = f"{sub_prefix}/providers/Microsoft.MachineLearningServices/workspaces/aml-prod-01"
    reg_id = f"{sub_prefix}/providers/Microsoft.MachineLearningServices/registries/aml-reg-01"

    rows = [
        {
            "id": ws_id,
            "name": "aml-prod-01",
            "type": "Microsoft.MachineLearningServices/workspaces",
            "location": "swedencentral",
            "resourceGroup": rg,
            "kind": "Default",
            "tags": {"owner": "mlops@example.com", "agent": "scoring-ws", "repo": "ml-repo"},
            "properties": {"publicNetworkAccess": "Enabled", "hbiWorkspace": False},
        },
        {
            "id": reg_id,
            "name": "aml-reg-01",
            "type": "Microsoft.MachineLearningServices/registries",
            "location": "swedencentral",
            "resourceGroup": rg,
            "tags": {"owner": "mlops@example.com"},
            "properties": {"publicNetworkAccess": "Disabled", "provisioningState": "Succeeded"},
        },
    ]

    class FakeCred:
        def get_token(self, _scope: str):
            return SimpleNamespace(token="arm-token")

    class FakeRGClient:
        def __init__(self, _cred):
            pass

        def resources(self, _req):
            return SimpleNamespace(data=rows)

    class FakeMonClient:
        def __init__(self, _cred, _sub, **_kw):
            self.diagnostic_settings = SimpleNamespace(list=lambda _rid: [])

    class FakeAuthClient:
        def __init__(self, _cred, _sub, **_kw):
            self.role_assignments = SimpleNamespace(list_for_scope=lambda _s: [])
            self.role_definitions = SimpleNamespace()

    def fake_get_paginated(url, _tok, **_kw):
        if "/onlineEndpoints/ep-no-dc/deployments" in url:
            return [
                {
                    "name": "blue",
                    "properties": {
                        "model": "azureml://models/fraud-clf/versions/1",
                        "instanceType": "Standard_DS3_v2",
                        "provisioningState": "Succeeded",
                    },
                }
            ]
        if "/onlineEndpoints/ep-with-dc/deployments" in url:
            return [
                {
                    "name": "green",
                    "properties": {
                        "model": "azureml://models/rag-reranker/versions/2",
                        "dataCollector": {"collections": {"request": {"dataCollectionMode": "enabled"}}},
                    },
                }
            ]
        if "/onlineEndpoints?" in url:
            return [
                {
                    "id": f"{ws_id}/onlineEndpoints/ep-no-dc",
                    "name": "ep-no-dc",
                    "properties": {"authMode": "Key", "publicNetworkAccess": "Enabled", "provisioningState": "Succeeded"},
                },
                {
                    "id": f"{ws_id}/onlineEndpoints/ep-with-dc",
                    "name": "ep-with-dc",
                    "properties": {"authMode": "AMLToken", "publicNetworkAccess": "Disabled", "provisioningState": "Succeeded"},
                },
            ]
        if "/batchEndpoints?" in url:
            return [{"id": f"{ws_id}/batchEndpoints/batch-01", "name": "batch-01", "properties": {"authMode": "AADToken"}}]
        if "/models?" in url:
            return [{"id": f"{ws_id}/models/fraud-clf", "name": "fraud-clf", "properties": {"latestVersion": "1"}}]
        if "/jobs?" in url:
            raise AzureRestError("HTTP 500", status_code=500)
        return []

    monkeypatch.setattr(sample_config.__class__, "build_credential", lambda self: FakeCred())
    monkeypatch.setattr(arm_discovery, "ResourceGraphClient", FakeRGClient)
    monkeypatch.setattr(arm_discovery, "CognitiveServicesManagementClient", lambda _c, _s, **_kw: SimpleNamespace())
    monkeypatch.setattr(arm_discovery, "AzureRestClient", arm_discovery._FunctionRestClient)
    monkeypatch.setattr(arm_discovery, "MonitorManagementClient", FakeMonClient)
    monkeypatch.setattr(arm_discovery, "AuthorizationManagementClient", FakeAuthClient)
    monkeypatch.setattr(arm_discovery, "arm_get_paginated", fake_get_paginated)
    monkeypatch.setattr(arm_discovery, "arm_post_json", lambda *_a, **_kw: {"value": []})

    def fake_get_json(url, _tok, **_kw):
        # Recent jobs are read as one page (get_json), not paginated.
        if "/jobs?" in url:
            raise AzureRestError("HTTP 500", status_code=500)
        return {"value": []}

    monkeypatch.setattr(arm_discovery, "arm_get_json", fake_get_json)

    arm_data = arm_discovery.discover_control_plane(sample_config)
    assert len(arm_data["ml_registries"]) == 1
    assert len(arm_data["ml_online_endpoints"]) == 2
    assert len(arm_data["ml_batch_endpoints"]) == 1
    assert len(arm_data["ml_models"]) == 1
    assert any(e["collector"] == "aml_jobs" for e in arm_data["collector_errors"])

    workloads = correlate_ai_inventory(arm_data, {}, {})
    summary = build_posture_summary(sample_config, sample_identity, workloads, arm_data=arm_data)

    assert summary.aml_posture.workspaces_count == 1
    assert summary.aml_posture.registries_count == 1
    assert summary.aml_posture.online_endpoints_count == 2
    assert summary.aml_posture.batch_endpoints_count == 1
    assert summary.aml_posture.deployments_count == 2
    assert summary.aml_posture.models_count == 1
    assert summary.aml_posture.data_collection_enabled_count == 1
    assert summary.aml_posture.workspaces_with_diagnostics_count == 0

    ws_wl = next(w for w in summary.workloads if w.id == "aml-prod-01")
    rules = {f.rule_id for f in ws_wl.findings}
    assert "R11-NO-DIAGNOSTIC-LOGS" in rules
    assert "R14-AML-NO-DATA-COLLECTION" in rules
