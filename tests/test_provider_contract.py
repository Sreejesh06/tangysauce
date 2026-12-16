"""Contract tests for CloudProviderAdapter, repository Protocols, and CommonAssetRecord schema."""

from __future__ import annotations

import json
import sys
from copy import deepcopy
from pathlib import Path

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

import provider_contract  # noqa: E402
from history_store import ScanHistoryStore  # noqa: E402
from normalizer import CapabilitiesReport, CommonAssetRecord  # noqa: E402
from provider_contract import (  # noqa: E402
    AIRegistryRepository,
    AzureProviderAdapter,
    CloudProviderAdapter,
    ScanHistoryRepository,
)
from registry_store import AIRegistryStore  # noqa: E402


SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schemas" / "common_asset_record.schema.json"


def test_common_asset_record_schema_in_sync():
    assert SCHEMA_PATH.is_file()
    on_disk = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    generated = CommonAssetRecord.model_json_schema()
    assert on_disk == generated
    for required_prop in (
        "asset_id",
        "asset_type",
        "platform",
        "tenant_ref",
        "name",
        "prompts_ref",
        "collected_by",
        "collected_at",
        "field_evidence",
        "redaction_applied",
    ):
        assert required_prop in generated["properties"]


def test_repository_protocols_conformance(tmp_path):
    history_store = ScanHistoryStore(db_path=tmp_path / "hist.sqlite3")
    registry_store = AIRegistryStore(db_path=tmp_path / "reg.sqlite3")
    assert isinstance(history_store, ScanHistoryRepository)
    assert isinstance(registry_store, AIRegistryRepository)


def test_azure_provider_adapter_contract_and_invariants(
    monkeypatch,
    tmp_path,
    sample_config,
    sample_identity,
    synthetic_three_stage_data,
):
    arm_data, app_logs, net_flows = synthetic_three_stage_data
    ws_id = arm_data["workspaces"][0]["customer_id"]
    arm_copy = deepcopy(arm_data)
    arm_copy["ai_accounts"][0]["endpoint"] = "https://aoai-aispm-a1b2c3.openai.azure.com/"

    monkeypatch.setattr(provider_contract, "verify_reader_only_access", lambda _cfg: sample_identity)
    monkeypatch.setattr(provider_contract, "discover_control_plane", lambda _cfg: deepcopy(arm_copy))
    monkeypatch.setattr(
        provider_contract,
        "mine_application_logs",
        lambda _cfg, ws_ids, **_kw: deepcopy(app_logs) if ws_ids == [ws_id] else {},
    )
    monkeypatch.setattr(
        provider_contract,
        "mine_network_flows",
        lambda _cfg, ws_ids, hosts: deepcopy(net_flows) if ws_ids == [ws_id] and hosts else {},
    )

    adapter = AzureProviderAdapter()
    assert isinstance(adapter, CloudProviderAdapter)
    assert adapter.provider_name == "azure"

    ident = adapter.verify_identity(sample_config)
    assert ident.is_least_privilege_reader is True

    cp, logs, flows = adapter.collect(sample_config)
    workloads = adapter.correlate(cp, logs, flows)
    summary = adapter.build_summary(sample_config, ident, workloads, arm_data=cp)

    reg_store = AIRegistryStore(db_path=tmp_path / "reg.sqlite3")
    reg_records = reg_store.reconcile_posture(summary)
    assets = adapter.normalize(summary, registry_records=reg_records, arm_data=cp)
    caps = adapter.build_capabilities(summary, arm_data=cp)

    assert len(assets) == len(summary.workloads)
    assert isinstance(caps, CapabilitiesReport)
    assert caps.platform == "azure"

    for asset in assets:
        assert isinstance(asset, CommonAssetRecord)
        assert asset.platform == "azure"
        assert asset.asset_id.startswith(f"azure:{sample_config.subscription_id}:")
        assert asset.prompts_ref.startswith("sha256:")
        assert asset.redaction_applied is True
        assert "identity" in asset.field_evidence
        assert asset.field_evidence["identity"].collected_by
        assert asset.collected_by
