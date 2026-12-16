"""Cloud adapters: Azure/AWS/GCP records satisfy the same schema invariants and GCP no longer inherits Azure-shaped fields."""
from __future__ import annotations

import golden_support as g
from analyzer.benchmark_engine import build_posture_summary
from analyzer.correlator import correlate_gcp_inventory
from cloud_adapters import adapter_for, all_adapters
from config import ConnectorConfig
from collectors.aws.identity import build_identity_verification
from normalizer import build_passports, normalize_posture

PID = "proj-x"


def _gcp_summary():
    data = {
        "project_ids": [PID],
        "serverless": {"cloud_run_services": [
            {"id": f"projects/{PID}/locations/us-central1/services/agent-svc", "name": "agent-svc", "project_id": PID, "location": "us-central1",
             "has_ai_package_hint": True, "labels": {"owner": "ml", "agent": "true"}, "service_account": "sa@x.iam.gserviceaccount.com",
             "allow_unauthenticated": True, "public_invokers": ["allUsers"], "ingress": "INGRESS_TRAFFIC_ALL",
             "env_var_names": ["OPENAI_API_KEY", "MODEL_ID"], "secret_ref_env_names": [], "vpc_subnetworks": []},
            {"id": f"projects/{PID}/locations/us-central1/services/internal-svc", "name": "internal-svc", "project_id": PID, "location": "us-central1",
             "has_ai_package_hint": True, "labels": {"owner": "ml"}, "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY", "env_var_names": ["GEMINI_API_KEY"],
             "secret_ref_env_names": ["GEMINI_API_KEY"], "vpc_subnetworks": ["snet-a"]}]},
        "vertex": {"endpoints": [{"id": f"projects/{PID}/locations/us-central1/endpoints/1", "name": "ep", "project_id": PID, "labels": {}}]},
    }
    cfg = ConnectorConfig(tenant_id="", client_id="", client_secret="", subscription_id=PID, resource_group=PID, location="us-central1")
    wls = correlate_gcp_inventory(data)
    return build_posture_summary(cfg, build_identity_verification({"account_id": PID}), wls, gcp_data=data)


def test_registry_has_three_clouds_and_unknown_defaults_to_azure():
    assert {a.cloud for a in all_adapters()} >= {"azure", "aws", "gcp"}
    assert adapter_for("GCP").cloud == "gcp" and adapter_for(None).cloud == "azure" and adapter_for("oracle").cloud == "azure"


def test_gcp_records_are_gcp_shaped():
    summary = _gcp_summary()
    assets = {a.name: a for a in normalize_posture(summary)}
    agent, internal = assets["agent-svc"], assets["internal-svc"]
    assert agent.cloud == "gcp" and agent.tenant_ref == PID and agent.asset_id.startswith(f"gcp:{PID}:")
    assert agent.exposure == "public_endpoint" and internal.exposure == "internal_vnet"
    assert any(c["kind"] == "gcp_service_account" for c in agent.credential_refs)
    # env var NAMES only, never values; Secret Manager-backed names are not "embedded"
    assert any(l == "gcp_env:OPENAI_API_KEY" for l in agent.embedded_secret_locations)
    assert not any("GEMINI_API_KEY" in l for l in internal.embedded_secret_locations)
    assert all(not str(v).startswith(("sk-", "AIza")) for c in agent.credential_refs for v in c.values() if isinstance(v, str))
    # Azure NSG data is unknown (None), not "open to the internet"
    assert agent.network_placement["nsg_allows_internet_outbound_443"] is None
    assert "G01" in agent.collected_by and not any(m == "R03" for m in agent.collected_by)
    assert agent.field_evidence["identity"].collected_by == ["G01"]
    for asset in assets.values():
        for group, ev in asset.field_evidence.items():
            assert ev.collected_by, (asset.name, group)
            assert "R01" not in ev.collected_by, (asset.name, group, ev.collected_by)
            assert all(m.startswith(("G", "O", "C", "R")) for m in ev.collected_by), (asset.name, group, ev.collected_by)


def test_schema_invariants_hold_for_every_cloud():
    for name, assets in (("azure", normalize_posture(g.azure_summary())), ("aws", normalize_posture(g.aws_summary())), ("gcp", normalize_posture(_gcp_summary()))):
        assert assets, name
        for a in assets:
            assert a.cloud == name and a.asset_id.startswith(f"{name}:"), (name, a.asset_id)
            assert a.tenant_ref and a.name and a.prompts_ref.startswith("sha256:")
            assert a.exposure in ("public_endpoint", "internal_vnet", "managed_service")
            assert a.collected_by and a.redaction_applied
            assert set(a.field_evidence) >= {"identity", "network", "logging", "iac_source"}


def test_gcp_passports_build():
    summary = _gcp_summary()
    ps = build_passports(summary, normalize_posture(summary))
    assert len(ps) == 3 and all(p.asset_id.startswith("gcp:") for p in ps)
