"""Offline end-to-end API and CLI tests for normalized assets, passports, AI-BOM, registry triage, capabilities, and policies."""

from __future__ import annotations

import json
from copy import deepcopy

import pytest
from fastapi.testclient import TestClient

import cli
import main as main_mod
from analyzer.benchmark_engine import build_posture_summary
from analyzer.correlator import correlate_ai_inventory
from history_store import ScanHistoryStore
from registry_store import AIRegistryStore
import demo_replay


@pytest.fixture
def isolated_normalized_stores(
    tmp_path, monkeypatch, sample_config, sample_identity, synthetic_three_stage_data
):
    """Isolate history/registry SQLite stores under `tmp_path` and patch scan loading."""
    arm_data, app_logs, net_flows = synthetic_three_stage_data
    workloads = correlate_ai_inventory(arm_data, app_logs, net_flows)
    baseline = build_posture_summary(sample_config, sample_identity, workloads, arm_data=arm_data)
    baseline = baseline.model_copy(update={"scanned_at": "2026-12-01T09:00:00Z"})
    active = baseline.model_copy(update={"scanned_at": "2026-12-11T09:00:00Z"})

    history = ScanHistoryStore(db_path=tmp_path / "history.sqlite3", max_history=20)
    history.record_scan(baseline)
    history.record_scan(active)
    registry = AIRegistryStore(db_path=tmp_path / "registry.sqlite3")

    monkeypatch.setattr(main_mod, "_live_posture", active)
    monkeypatch.setattr(main_mod, "_last_arm_data", deepcopy(arm_data))
    monkeypatch.setattr(main_mod, "load_or_scan", lambda: deepcopy(active))
    monkeypatch.setattr(cli.main_mod, "execute_live_scan", lambda: deepcopy(active))

    main_mod.app.state.history_store = history
    main_mod.app.state.registry_store = registry

    try:
        yield active, history, registry
    finally:
        main_mod.app.state.history_store = None
        main_mod.app.state.registry_store = None


def test_normalized_assets_passports_aibom_and_capabilities_api(isolated_normalized_stores):
    with TestClient(main_mod.app) as client:
        # /api/assets & /api/assets/{asset_id}
        assets_res = client.get("/api/assets")
        assert assets_res.status_code == 200
        assets = assets_res.json()
        assert len(assets) == 6
        for asset in assets:
            assert asset["platform"] == "azure"
            assert asset["prompts_ref"].startswith("sha256:")
            assert asset["redaction_applied"] is True
            assert "identity" in asset["field_evidence"]
            assert asset["field_evidence"]["identity"]["collected_by"]

        by_name = client.get("/api/assets/ca-support-refund-agent")
        assert by_name.status_code == 200
        full_asset_id = by_name.json()["asset_id"]

        by_full_id = client.get(f"/api/assets/{full_asset_id}")
        assert by_full_id.status_code == 200
        assert by_full_id.json()["name"] == "ca-support-refund-agent"

        assert client.get("/api/assets/nonexistent-asset").status_code == 404

        # /api/passports & /api/passports/{workload_id}
        passports_res = client.get("/api/passports")
        assert passports_res.status_code == 200
        passports = {p["workload_id"]: p for p in passports_res.json()}
        assert len(passports) == 6

        hr_passport = passports["ca-hr-policy-chat"]
        assert hr_passport["classification"] == "NON_AGENT_AI_SYSTEM"
        assert hr_passport["tools_and_mcp"] is None

        refund_passport = passports["ca-support-refund-agent"]
        assert refund_passport["classification"] == "AI_AGENT"
        assert refund_passport["tools_and_mcp"] is not None
        assert refund_passport["cost"]["total_tokens_24h"] > 0
        assert "avg_duration_ms" in refund_passport["latency"]

        crew_passport = passports["ca-ops-triage-crew"]
        assert crew_passport["classification"] == "AI_AGENT"
        assert crew_passport["tools_and_mcp"] is not None

        by_psp_id = client.get(f"/api/passports/{crew_passport['passport_id']}")
        assert by_psp_id.status_code == 200
        assert by_psp_id.json()["workload_id"] == "ca-ops-triage-crew"

        by_wl_id = client.get("/api/passports/ca-hr-policy-chat")
        assert by_wl_id.status_code == 200
        assert by_wl_id.json()["classification"] == "NON_AGENT_AI_SYSTEM"

        assert client.get("/api/passports/nonexistent-passport").status_code == 404

        # /api/aibom
        aibom_res = client.get("/api/aibom")
        assert aibom_res.status_code == 200
        bom = aibom_res.json()
        assert bom["bomFormat"] == "CycloneDX"
        assert bom["specVersion"] == "1.7"
        assert len(bom["components"]) >= 6
        assert len(bom["services"]) >= 1
        assert len(bom["dependencies"]) >= 6
        assert len(bom["vulnerabilities"]) >= 1

        # /api/capabilities
        caps_res = client.get("/api/capabilities")
        assert caps_res.status_code == 200
        caps = caps_res.json()
        assert caps["platform"] == "azure"
        assert caps["identity_posture"]["is_least_privilege_reader"] is True
        assert len(caps["supported_methods"]) >= 10
        assert len(caps["framework_pieces"]) == 9


def test_registry_triage_and_runtime_policy_evaluation_api(isolated_normalized_stores):
    with TestClient(main_mod.app) as client:
        reg_res = client.get("/api/registry")
        assert reg_res.status_code == 200
        reg_body = reg_res.json()
        assert reg_body["summary"]["total"] == 6
        records_by_id = {r["workload_id"]: r for r in reg_body["records"]}
        target_id = "ca-stealth-shadow-bot"
        # Stealth shadow workload with positive shadow signal and no engineering match is immediately SHADOW_AI.
        assert records_by_id[target_id]["governance_state"] == "SHADOW"
        assert records_by_id[target_id]["validation_status"] == "SHADOW_AI"
        initial_overdue = reg_body["summary"]["sla_overdue_count"]

        # ASSIGN_OWNER clears SLA overdue flag and assigns owner/team
        assign_res = client.post(
            f"/api/registry/{target_id}/triage",
            json={
                "action": "ASSIGN_OWNER",
                "owner": "platform-sec@example.com",
                "team": "ai-platform",
                "notes": "Assigned for onboarding review",
            },
        )
        assert assign_res.status_code == 200
        assigned = assign_res.json()
        assert assigned["owner"] == "platform-sec@example.com"
        assert assigned["team"] == "ai-platform"
        assert assigned["governance_state"] == "SHADOW"
        assert assigned["is_sla_overdue"] is True

        # APPROVE transitions validation_status to APPROVED_AI and clears the overdue SLA flag
        approve_res = client.post(
            f"/api/registry/{target_id}/triage",
            json={"action": "APPROVE", "notes": "Approved after instrumentation"},
        )
        assert approve_res.status_code == 200
        approved = approve_res.json()
        assert approved["validation_status"] == "APPROVED_AI"
        assert approved["governance_state"] == "REGISTERED"
        assert approved["is_sla_overdue"] is False

        after_approve = client.get("/api/registry").json()
        if records_by_id[target_id]["is_sla_overdue"]:
            assert after_approve["summary"]["sla_overdue_count"] == initial_overdue - 1

        # RETIRE transitions validation_status to RETIRED
        retire_res = client.post(
            f"/api/registry/{target_id}/triage",
            json={"action": "RETIRE", "notes": "Decommissioned"},
        )
        assert retire_res.status_code == 200
        assert retire_res.json()["validation_status"] == "RETIRED"
        assert retire_res.json()["retired_with_active_traffic"] is True

        # Lookup errors map to 404; validation errors map to 422
        assert (
            client.post(
                "/api/registry/unknown-workload/triage",
                json={"action": "APPROVE"},
            ).status_code
            == 404
        )
        assert (
            client.post(
                f"/api/registry/{target_id}/triage",
                json={"action": "ASSIGN_OWNER", "owner": ""},
            ).status_code
            == 422
        )

        # GET /api/policies/evaluate
        pol_get = client.get("/api/policies/evaluate?mode=default")
        assert pol_get.status_code == 200
        pol_default = pol_get.json()
        assert pol_default["mode"] == "default"
        assert pol_default["summary"]["workloads_evaluated"] == 6
        assert pol_default["summary"]["learned_baselines_count"] >= 1
        assert len(pol_default["alerts"]) >= 1

        # POST /api/policies/evaluate with YAML client policy
        yaml_policy = "\n".join(
            [
                "policy_name: strict-client-yaml",
                "max_span_depth: 5",
                "max_tokens_24h: 1000",
                "allowed_external_ai_domains:",
                "  - api.groq.com",
                "blocked_tools: [exec_shell_diagnostic]",
            ]
        )
        pol_post = client.post(
            "/api/policies/evaluate",
            json={"mode": "client", "client_policy": yaml_policy},
        )
        assert pol_post.status_code == 200
        pol_client = pol_post.json()
        assert pol_client["mode"] == "client"
        assert pol_client["effective_policy"]["policy_name"] == "strict-client-yaml"
        assert "api.groq.com" in pol_client["effective_policy"]["allowed_external_ai_domains"]
        assert pol_client["summary"]["workloads_evaluated"] == 6


def test_cli_export_and_capabilities_demo_mode(isolated_demo_stores, capsys, tmp_path):
    for kind in ("assets", "passports", "aibom", "registry"):
        out_path = tmp_path / f"{kind}.json"
        rc = cli.main(["export", "--demo", "--kind", kind, "--output", str(out_path)])
        assert rc == 0
        stdout_payload = json.loads(capsys.readouterr().out)
        file_payload = json.loads(out_path.read_text(encoding="utf-8"))
        assert stdout_payload == file_payload

        if kind == "assets":
            assert len(stdout_payload) == 6
            assert all(item["platform"] == "azure" for item in stdout_payload)
        elif kind == "passports":
            assert len(stdout_payload) == 6
        elif kind == "aibom":
            assert stdout_payload["bomFormat"] == "CycloneDX"
            assert stdout_payload["specVersion"] == "1.7"
        elif kind == "registry":
            assert stdout_payload["summary"]["total"] == 6
            assert len(stdout_payload["records"]) == 6

    rc_caps_json = cli.main(["capabilities", "--demo", "--json"])
    assert rc_caps_json == 0
    caps_json = json.loads(capsys.readouterr().out)
    assert caps_json["platform"] == "azure"
    assert len(caps_json["framework_pieces"]) == 9

    rc_caps_text = cli.main(["capabilities", "--demo"])
    assert rc_caps_text == 0
    caps_text = capsys.readouterr().out
    assert "Connector Version" in caps_text
    assert "Framework Pieces (9)" in caps_text


def test_cli_export_and_capabilities_live_mock(isolated_normalized_stores, capsys, tmp_path):
    for kind in ("assets", "passports", "aibom", "registry"):
        out_path = tmp_path / f"{kind}.json"
        rc = cli.main(["export", "--kind", kind, "--output", str(out_path)])
        assert rc == 0
        stdout_payload = json.loads(capsys.readouterr().out)
        file_payload = json.loads(out_path.read_text(encoding="utf-8"))
        assert stdout_payload == file_payload

        if kind == "assets":
            assert len(stdout_payload) == 6
            assert all(item["platform"] == "azure" for item in stdout_payload)
        elif kind == "passports":
            assert len(stdout_payload) == 6
        elif kind == "aibom":
            assert stdout_payload["bomFormat"] == "CycloneDX"
            assert stdout_payload["specVersion"] == "1.7"
        elif kind == "registry":
            assert stdout_payload["summary"]["total"] == 6
            assert len(stdout_payload["records"]) == 6

    rc_caps_json = cli.main(["capabilities", "--json"])
    assert rc_caps_json == 0
    caps_json = json.loads(capsys.readouterr().out)
    assert caps_json["platform"] == "azure"
    assert len(caps_json["framework_pieces"]) == 9

    rc_caps_text = cli.main(["capabilities"])
    assert rc_caps_text == 0
    caps_text = capsys.readouterr().out
    assert "Connector Version" in caps_text
    assert "Framework Pieces (9)" in caps_text


@pytest.fixture
def isolated_demo_stores(tmp_path, monkeypatch):
    """Isolate demo history and registry SQLite stores under `tmp_path`."""
    for var in (
        "CONNECTOR_TENANT_ID",
        "CONNECTOR_CLIENT_ID",
        "CONNECTOR_CLIENT_SECRET",
        "CONNECTOR_SUBSCRIPTION_ID",
        "AISPM_DEMO_MODE",
    ):
        monkeypatch.delenv(var, raising=False)
    # `cli --demo` writes these straight into os.environ; registering them with monkeypatch
    # (empty = off) makes teardown remove them so demo mode cannot leak into later tests.
    monkeypatch.setenv("AISPM_DEMO_MODE", "")
    monkeypatch.setenv("AISPM_DEMO_INCLUDE_AWS", "")

    empty_env = tmp_path / ".empty.env"
    empty_env.write_text("", encoding="utf-8")
    monkeypatch.setenv("AISPM_ENV_FILE", str(empty_env))

    demo_replay.set_demo_mode(None)
    monkeypatch.setattr(main_mod, "_demo_posture", None)
    monkeypatch.setattr(main_mod, "_live_posture", None)
    monkeypatch.setattr(main_mod, "_last_arm_data", None)

    demo_history = ScanHistoryStore(db_path=tmp_path / "demo_history.sqlite3", max_history=20)
    demo_registry = AIRegistryStore(db_path=tmp_path / "demo_registry.sqlite3")
    main_mod.app.state.demo_history_store = demo_history
    main_mod.app.state.demo_registry_store = demo_registry

    try:
        yield demo_history, demo_registry
    finally:
        demo_replay.set_demo_mode(None)
        main_mod.app.state.demo_history_store = None
        main_mod.app.state.demo_registry_store = None


def test_normalized_assets_passports_aibom_and_capabilities_api_multicloud(isolated_demo_stores):
    with TestClient(main_mod.app) as client:
        sw = client.post("/api/mode", json={"mode": "demo"})
        assert sw.status_code == 200

        # /api/assets & /api/assets/{asset_id}
        assets_res = client.get("/api/assets")
        assert assets_res.status_code == 200
        assets = assets_res.json()
        assert len(assets) == 6
        for asset in assets:
            assert asset["platform"] == "azure"
            assert asset["prompts_ref"].startswith("sha256:")
            assert asset["redaction_applied"] is True
            assert "identity" in asset["field_evidence"]
            assert asset["field_evidence"]["identity"]["collected_by"]

        by_name = client.get("/api/assets/ca-support-refund-agent")
        assert by_name.status_code == 200
        full_asset_id = by_name.json()["asset_id"]

        by_full_id = client.get(f"/api/assets/{full_asset_id}")
        assert by_full_id.status_code == 200
        assert by_full_id.json()["name"] == "ca-support-refund-agent"

        assert client.get("/api/assets/nonexistent-asset").status_code == 404

        # /api/passports & /api/passports/{workload_id}
        passports_res = client.get("/api/passports")
        assert passports_res.status_code == 200
        passports = {p["workload_id"]: p for p in passports_res.json()}
        assert len(passports) == 6

        hr_passport = passports["ca-hr-policy-chat"]
        assert hr_passport["classification"] == "NON_AGENT_AI_SYSTEM"
        assert hr_passport["tools_and_mcp"] is None

        refund_passport = passports["ca-support-refund-agent"]
        assert refund_passport["classification"] == "AI_AGENT"
        assert refund_passport["tools_and_mcp"] is not None
        assert refund_passport["cost"]["total_tokens_24h"] >= 0
        assert "avg_duration_ms" in refund_passport["latency"]

        crew_passport = passports["ca-ops-triage-crew"]
        assert crew_passport["classification"] == "AI_AGENT"
        assert crew_passport["tools_and_mcp"] is not None

        by_psp_id = client.get(f"/api/passports/{crew_passport['passport_id']}")
        assert by_psp_id.status_code == 200
        assert by_psp_id.json()["workload_id"] == "ca-ops-triage-crew"

        by_wl_id = client.get("/api/passports/ca-hr-policy-chat")
        assert by_wl_id.status_code == 200
        assert by_wl_id.json()["classification"] == "NON_AGENT_AI_SYSTEM"

        assert client.get("/api/passports/nonexistent-passport").status_code == 404

        # /api/aibom
        aibom_res = client.get("/api/aibom")
        assert aibom_res.status_code == 200
        bom = aibom_res.json()
        assert bom["bomFormat"] == "CycloneDX"
        assert bom["specVersion"] == "1.7"
        assert len(bom["components"]) >= 6
        assert len(bom["services"]) >= 1
        assert len(bom["dependencies"]) >= 6
        assert len(bom["vulnerabilities"]) >= 1

        # /api/capabilities
        caps_res = client.get("/api/capabilities")
        assert caps_res.status_code == 200
        caps = caps_res.json()
        assert caps["platform"] == "azure"
        assert caps["identity_posture"]["is_least_privilege_reader"] is True
        assert len(caps["supported_methods"]) >= 10
        assert len(caps["framework_pieces"]) == 9


def test_registry_triage_and_runtime_policy_evaluation_api_multicloud(isolated_demo_stores):
    with TestClient(main_mod.app) as client:
        assert client.post("/api/mode", json={"mode": "demo"}).status_code == 200

        reg_res = client.get("/api/registry")
        assert reg_res.status_code == 200
        reg_body = reg_res.json()
        assert reg_body["summary"]["total"] == 6
        records_by_id = {r["workload_id"]: r for r in reg_body["records"]}
        target_id = "ca-stealth-shadow-bot"
        # Stealth shadow workload with positive shadow signal and no engineering match is immediately SHADOW_AI.
        assert records_by_id[target_id]["governance_state"] == "SHADOW"
        assert records_by_id[target_id]["validation_status"] == "SHADOW_AI"
        initial_overdue = reg_body["summary"]["sla_overdue_count"]

        # ASSIGN_OWNER clears SLA overdue flag and assigns owner/team
        assign_res = client.post(
            f"/api/registry/{target_id}/triage",
            json={
                "action": "ASSIGN_OWNER",
                "owner": "platform-sec@example.com",
                "team": "ai-platform",
                "notes": "Assigned for onboarding review",
            },
        )
        assert assign_res.status_code == 200
        assigned = assign_res.json()
        assert assigned["owner"] == "platform-sec@example.com"
        assert assigned["team"] == "ai-platform"
        assert assigned["governance_state"] == "SHADOW"
        assert assigned["is_sla_overdue"] is True

        # APPROVE transitions validation_status to APPROVED_AI and clears the overdue SLA flag
        approve_res = client.post(
            f"/api/registry/{target_id}/triage",
            json={"action": "APPROVE", "notes": "Approved after instrumentation"},
        )
        assert approve_res.status_code == 200
        approved = approve_res.json()
        assert approved["validation_status"] == "APPROVED_AI"
        assert approved["governance_state"] == "REGISTERED"
        assert approved["is_sla_overdue"] is False

        after_approve = client.get("/api/registry").json()
        if records_by_id[target_id]["is_sla_overdue"]:
            assert after_approve["summary"]["sla_overdue_count"] == initial_overdue - 1

        # RETIRE transitions validation_status to RETIRED
        retire_res = client.post(
            f"/api/registry/{target_id}/triage",
            json={"action": "RETIRE", "notes": "Decommissioned"},
        )
        assert retire_res.status_code == 200
        assert retire_res.json()["validation_status"] == "RETIRED"
        assert retire_res.json()["retired_with_active_traffic"] is True

        # Lookup errors map to 404; validation errors map to 422
        assert (
            client.post(
                "/api/registry/unknown-workload/triage",
                json={"action": "APPROVE"},
            ).status_code
            == 404
        )
        assert (
            client.post(
                f"/api/registry/{target_id}/triage",
                json={"action": "ASSIGN_OWNER", "owner": ""},
            ).status_code
            == 422
        )

        # GET /api/policies/evaluate
        pol_get = client.get("/api/policies/evaluate?mode=default")
        assert pol_get.status_code == 200
        pol_default = pol_get.json()
        assert pol_default["mode"] == "default"
        assert pol_default["summary"]["workloads_evaluated"] == 6
        assert pol_default["summary"]["learned_baselines_count"] >= 1
        assert len(pol_default["alerts"]) >= 1

        # POST /api/policies/evaluate with YAML client policy
        yaml_policy = "\n".join(
            [
                "policy_name: strict-client-yaml",
                "max_span_depth: 5",
                "max_tokens_24h: 1000",
                "allowed_external_ai_domains:",
                "  - api.groq.com",
                "blocked_tools: [exec_shell_diagnostic]",
            ]
        )
        pol_post = client.post(
            "/api/policies/evaluate",
            json={"mode": "client", "client_policy": yaml_policy},
        )
        assert pol_post.status_code == 200
        pol_client = pol_post.json()
        assert pol_client["mode"] == "client"
        assert pol_client["effective_policy"]["policy_name"] == "strict-client-yaml"
        assert "api.groq.com" in pol_client["effective_policy"]["allowed_external_ai_domains"]
        assert pol_client["summary"]["workloads_evaluated"] == 6
