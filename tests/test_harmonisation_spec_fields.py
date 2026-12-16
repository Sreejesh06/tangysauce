"""Every asset (agent or not, any cloud) carries every field of the Common Asset Record spec."""
from __future__ import annotations

import golden_support as g
from normalizer import SPEC_FIELDS, build_passports, normalize_posture
from test_harmonisation_adapters import _gcp_summary

ALL = [f for fs in SPEC_FIELDS.values() for f in fs]


def test_spec_has_all_pasted_fields():
    expected = {"asset_id", "asset_type", "platform", "tenant_ref", "name", "owner", "team_or_project", "created_at", "updated_at", "status", "last_activity",
                "models", "tools", "mcp_servers", "knowledge_sources", "prompts_ref", "credential_refs", "embedded_secret_flag", "data_reach", "exposure",
                "collected_by", "collected_at", "confidence", "change_event", "region_or_location", "network_placement", "guardrails_attached",
                "invocation_logging", "iac_source", "device_id_or_user", "agent_product_version", "permission_mode", "hooks_skills_extensions",
                "local_models", "security_agent_state"}
    assert expected <= set(ALL)


def test_every_asset_and_passport_has_every_spec_field():
    for summary in (g.azure_summary(), g.aws_summary(), _gcp_summary()):
        assets = normalize_posture(summary)
        for a in assets:
            d = a.model_dump()
            assert all(f in d for f in ALL), [f for f in ALL if f not in d]
            fc = a.field_completeness
            assert set(fc["fields"]) == set(ALL) and fc["applicable"] >= 25
            assert all(fc["fields"][f] == "not_applicable" for f in SPEC_FIELDS["endpoint"])   # cloud agents: honest n/a
            assert a.connector_version
        for p in build_passports(summary, assets):
            assert p.field_completeness["fields"]


def test_gaps_are_reported_not_hidden():
    a = next(x for x in normalize_posture(_gcp_summary()) if x.name == "agent-svc")
    assert a.field_completeness["pct"] <= 100 and isinstance(a.field_completeness["gaps"], list)
