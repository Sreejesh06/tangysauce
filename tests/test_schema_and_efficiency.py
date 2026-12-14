"""Regression tests for schema alignment, multi-subscription isolation, and scaling efficiency."""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

from aibom import build_cyclonedx_aibom  # noqa: E402
from analyzer.benchmark_engine import build_posture_summary  # noqa: E402
from analyzer.correlator import correlate_ai_inventory  # noqa: E402
from analyzer.drift_tracker import compare_posture_snapshots  # noqa: E402
from analyzer.policy_engine import evaluate_runtime_policies  # noqa: E402
import main as main_mod  # noqa: E402
from models import RoleAssignmentInfo  # noqa: E402
from normalizer import (  # noqa: E402
    CommonAssetRecord,
    _FALLBACK_METHOD_CATALOG,
    build_passports,
    normalize_posture,
)
from registry import DISCOVERY_METHOD_CATALOG  # noqa: E402
from registry_store import AIRegistryStore  # noqa: E402


SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schemas" / "common_asset_record.schema.json"


def test_schema_has_typed_defs_enums_and_method_alignment():
    assert DISCOVERY_METHOD_CATALOG == _FALLBACK_METHOD_CATALOG
    assert set(DISCOVERY_METHOD_CATALOG.keys()) == {
        "R01", "R02", "R03", "R04", "R05", "R08", "R09", "R10", "R12", "R14",
        "O02", "O07", "O08", "C01", "C03", "C04", "C06",
    }

    on_disk = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    generated = CommonAssetRecord.model_json_schema()
    assert on_disk == generated

    defs = generated.get("$defs", {})
    for model_name in (
        "ModelAsset",
        "ToolAsset",
        "McpServerAsset",
        "KnowledgeSourceAsset",
        "CredentialRefAsset",
        "NetworkPlacement",
        "InvocationLogging",
        "IaCSource",
        "ChangeEvent",
    ):
        assert model_name in defs

    props = generated["properties"]
    assert "enum" in props["asset_type"]
    assert "enum" in props["validation_status"]
    assert "enum" in props["risk_level"]
    assert "enum" in props["risk_tier"]


def test_correlator_preserves_arm_compute_and_normalizer_scopes_services_and_exposure(
    sample_config, sample_identity
):
    sub = sample_config.subscription_id
    rg_a = "rg-rag"
    rg_b = "rg-other"
    arm_data = {
        "ai_accounts": [
            {
                "id": f"/subscriptions/{sub}/resourceGroups/{rg_a}/providers/Microsoft.CognitiveServices/accounts/aoai-public",
                "name": "aoai-public",
                "type": "microsoft.cognitiveservices/accounts",
                "location": "eastus2",
                "endpoint": "https://aoai-public.openai.azure.com/",
                "public_network_access": "Enabled",
                "private_endpoint_connections": [],
                "disable_local_auth": False,
                "diagnostic_settings_enabled": True,
                "deployments": [],
                "tags": {},
            },
            {
                "id": f"/subscriptions/{sub}/resourceGroups/{rg_a}/providers/Microsoft.CognitiveServices/accounts/aoai-private",
                "name": "aoai-private",
                "type": "microsoft.cognitiveservices/accounts",
                "location": "eastus2",
                "endpoint": "https://aoai-private.openai.azure.com/",
                "public_network_access": "Disabled",
                "private_endpoint_connections": [{"id": "pe1", "name": "pe1", "status": "Approved"}],
                "disable_local_auth": True,
                "diagnostic_settings_enabled": True,
                "deployments": [],
                "tags": {},
            },
        ],
        "compute_apps": [
            {
                "id": f"/subscriptions/{sub}/resourceGroups/{rg_b}/providers/Microsoft.App/containerApps/ca-inline-secret",
                "name": "ca-inline-secret",
                "type": "microsoft.app/containerapps",
                "kind": "containerapps",
                "is_function_app": False,
                "location": "eastus2",
                "resource_group": rg_b,
                "fqdn": "ca-inline-secret.azurecontainerapps.io",
                "principal_id": "mi-1",
                "roles": [
                    RoleAssignmentInfo(
                        role_name="Custom Privileged Role",
                        role_guid="",
                        scope=f"/subscriptions/{sub}/resourceGroups/{rg_b}",
                        is_privileged=True,
                    )
                ],
                "env_var_names": ["GROQ_API_KEY"],
                "secret_ref_env_names": [],
                "inline_secret_env_names": ["GROQ_API_KEY"],
                "container_images": ["acr1.azurecr.io/app:v1"],
                "has_app_insights_env": False,
                "ingress_external": True,
                "vnet_subnet_id": f"/subscriptions/{sub}/resourceGroups/{rg_b}/providers/Microsoft.Network/virtualNetworks/v1/subnets/s1",
                "provisioning_state": "Succeeded",
                "created_at": "2026-12-01T00:00:00Z",
                "updated_at": "2026-12-02T00:00:00Z",
                "created_by": "ci-bot@example.com",
                "tags": {"workload": "secret-app", "owner": "sec@example.com", "team": "platform"},
            }
        ],
        "search_services": [
            {
                "id": f"/subscriptions/{sub}/resourceGroups/{rg_a}/providers/Microsoft.Search/searchServices/srch-rag",
                "name": "srch-rag",
                "resource_group": rg_a,
            }
        ],
        "apim_gateways": [
            {
                "id": f"/subscriptions/{sub}/resourceGroups/{rg_a}/providers/Microsoft.ApiManagement/service/apim-rag",
                "name": "apim-rag",
                "resource_group": rg_a,
                "gateway_url": "https://apim-rag.azure-api.net/mcp",
            }
        ],
    }

    workloads = correlate_ai_inventory(
        arm_data,
        {"traces_by_workload": {}, "shadow_http_hits": {}, "console_ai_hits": {}},
        {"egress_by_workload": {}, "nta_flows": []},
    )
    # Also verifies benchmark_engine._build_topology_graph handles role_guid="" without NameError
    summary = build_posture_summary(sample_config, sample_identity, workloads, arm_data=arm_data)
    assets = normalize_posture(summary, arm_data=arm_data)
    by_name = {a.name: a for a in assets}

    # Public vs private Azure OpenAI exposure
    assert by_name["aoai-public"].exposure == "public_endpoint"
    assert by_name["aoai-private"].exposure == "managed_service"

    # Container App inline secrets & tags preserved from correlator
    ca = by_name["ca-inline-secret"]
    assert ca.embedded_secret_flag is True
    assert "arm_env:GROQ_API_KEY" in ca.embedded_secret_locations
    assert ca.owner == "sec@example.com"
    assert ca.team_or_project == "platform"
    assert ca.created_at == "2026-12-01T00:00:00Z"
    # Search/APIM in rg_a MUST NOT leak onto ca-inline-secret in rg_b
    assert ca.knowledge_sources == []
    assert ca.mcp_servers == []
    assert "O07" not in ca.collected_by
    assert "infra_posture" not in (workloads[0].raw_evidence or {})


def test_multi_sub_disambiguation_registry_ml_metadata_and_aibom_uniqueness(
    tmp_path, sample_config, sample_identity
):
    sub_a = "11111111-1111-4111-8111-111111111111"
    sub_b = "22222222-2222-4222-8222-222222222222"
    arm_data = {
        "ai_accounts": [
            {
                "id": f"/subscriptions/{sub_a}/resourceGroups/rg-a/providers/Microsoft.CognitiveServices/accounts/aoai-shared-0",
                "name": "aoai-shared-0",
                "type": "microsoft.cognitiveservices/accounts",
                "location": "eastus",
                "endpoint": "https://aoai-shared-0-a.openai.azure.com/",
                "public_network_access": "Enabled",
                "disable_local_auth": False,
                "diagnostic_settings_enabled": True,
                "deployments": [{"name": "d1", "model_name": "gpt-4o"}],
                "tags": {"owner": "owner-a@example.com", "team": "team-a"},
            },
            {
                "id": f"/subscriptions/{sub_b}/resourceGroups/rg-b/providers/Microsoft.CognitiveServices/accounts/aoai-shared-0",
                "name": "aoai-shared-0",
                "type": "microsoft.cognitiveservices/accounts",
                "location": "westus",
                "endpoint": "https://aoai-shared-0-b.openai.azure.com/",
                "public_network_access": "Enabled",
                "disable_local_auth": False,
                "diagnostic_settings_enabled": True,
                "deployments": [{"name": "d2", "model_name": "gpt-4o"}],
                "tags": {"owner": "owner-b@example.com", "team": "team-b"},
            },
        ],
        "ml_workspaces": [
            {
                "id": f"/subscriptions/{sub_b}/resourceGroups/rg-b/providers/Microsoft.MachineLearningServices/workspaces/mlw-0",
                "name": "mlw-0",
                "type": "microsoft.machinelearningservices/workspaces",
                "location": "westus",
                "tags": {"owner": "ml-owner@example.com", "team": "ml-core"},
                "roles": [],
            }
        ],
        "ml_endpoints": [
            {
                "id": f"/subscriptions/{sub_b}/resourceGroups/rg-b/providers/Microsoft.MachineLearningServices/workspaces/mlw-0/onlineEndpoints/mlep-0",
                "name": "mlep-0",
                "type": "microsoft.machinelearningservices/workspaces/onlineendpoints",
                "location": "westus",
                "auth_mode": "Key",
                "tags": {"owner": "ep-owner@example.com", "team": "ml-serving"},
                "roles": [],
            }
        ],
        "compute_apps": [],
    }

    workloads = correlate_ai_inventory(
        arm_data,
        {"traces_by_workload": {}, "shadow_http_hits": {}, "console_ai_hits": {}},
        {"egress_by_workload": {}, "nta_flows": []},
    )
    summary = build_posture_summary(sample_config, sample_identity, workloads, arm_data=arm_data)

    store = AIRegistryStore(db_path=tmp_path / "reg.sqlite3")
    records = store.reconcile_posture(summary)
    assert len(records) == 4
    assert len({r.asset_id for r in records}) == 4
    rec_by_name = {r.name: r for r in records}
    assert rec_by_name["mlw-0"].owner == "ml-owner@example.com"
    assert rec_by_name["mlw-0"].team == "ml-core"
    assert rec_by_name["mlep-0"].owner == "ep-owner@example.com"
    assert rec_by_name["mlep-0"].team == "ml-serving"

    assets = normalize_posture(summary, registry_records=records, arm_data=arm_data)
    assert len({a.asset_id for a in assets}) == 4
    assert {a.tenant_ref for a in assets} == {sub_a, sub_b}

    passports = build_passports(summary, assets, registry_records=records)
    assert len(passports) == 4

    bom = build_cyclonedx_aibom(summary, assets, passports)
    dep_refs = [d["ref"] for d in bom["dependencies"]]
    assert len(dep_refs) == len(set(dep_refs))
    vuln_refs = [v["bom-ref"] for v in bom["vulnerabilities"]]
    assert len(vuln_refs) == len(set(vuln_refs))


def test_reconcile_posture_batched_queries_and_context_cache(
    tmp_path, monkeypatch, sample_config, sample_identity
):
    sub = sample_config.subscription_id
    arm_data = {
        "ai_accounts": [],
        "compute_apps": [
            {
                "id": f"/subscriptions/{sub}/resourceGroups/rg-scale/providers/Microsoft.App/containerApps/ca-scale-{i}",
                "name": f"ca-scale-{i}",
                "type": "microsoft.app/containerapps",
                "location": "eastus2",
                "resource_group": "rg-scale",
                "tags": {"workload": f"scale-{i}"},
                "env_var_names": ["GROQ_API_KEY"] if i % 2 == 0 else ["APPLICATIONINSIGHTS_CONNECTION_STRING"],
                "inline_secret_env_names": ["GROQ_API_KEY"] if i % 2 == 0 else [],
                "has_app_insights_env": i % 2 != 0,
                "roles": [],
            }
            for i in range(100)
        ],
    }
    workloads = correlate_ai_inventory(
        arm_data,
        {"traces_by_workload": {}, "shadow_http_hits": {}, "console_ai_hits": {}},
        {"egress_by_workload": {}, "nta_flows": []},
    )
    summary = build_posture_summary(sample_config, sample_identity, workloads, arm_data=arm_data)
    drift = compare_posture_snapshots(summary, None)
    assert drift.status == "BASELINE_ESTABLISHED"

    db_path = tmp_path / "scale_reg.sqlite3"
    store = AIRegistryStore(db_path=db_path)

    # Count SQL statements executed during cold and warm reconcile_posture for N=100
    sql_statements: list[str] = []
    orig_connect = store._connect

    def traced_connect():
        conn = orig_connect()
        conn.set_trace_callback(sql_statements.append)
        return conn

    monkeypatch.setattr(store, "_connect", traced_connect)
    cold = store.reconcile_posture(summary)
    assert len(cold) == 100
    assert len(sql_statements) <= 5

    sql_statements.clear()
    warm = store.reconcile_posture(summary)
    assert len(warm) == 100
    assert len(sql_statements) <= 5

    # Verify policy evaluation baseline indexing and main._build_normalized_context caching
    pol = evaluate_runtime_policies(summary, [summary.model_copy(update={"scanned_at": "2026-12-01T00:00:00Z"})])
    assert pol["summary"]["learned_baselines_count"] == 100

    main_mod._invalidate_normalized_cache()
    monkeypatch.setattr(main_mod, "_last_arm_data", arm_data)
    main_mod.app.state.registry_store = store
    try:
        c1 = main_mod._build_normalized_context(summary)
        c2 = main_mod._build_normalized_context(summary)
        assert c1 is c2
    finally:
        main_mod.app.state.registry_store = None
        main_mod._invalidate_normalized_cache()
