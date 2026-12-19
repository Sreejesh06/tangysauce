"""Security and contract tests for the modular `/api/registry/*` router."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import main as connector_main
from analyzer.benchmark_engine import build_posture_summary
from models import DiscoveredWorkload
from registry_store import AIRegistryStore


@pytest.fixture()
def wired_registry(tmp_path: Path, sample_config: Any, sample_identity: Any, monkeypatch: pytest.MonkeyPatch):
    workloads = [
        DiscoveredWorkload(
            id="dev-tier1",
            name="support-dev",
            resource_id="arn:aws:bedrock:us-east-1:111111111111:agent/support-dev",
            resource_type="AWS::Bedrock::Agent",
            location="us-east-1",
            workload_kind="AI_AGENT",
            cloud="aws",
            is_agent=True,
            tags={"owner": "alice@acme.com", "yor_trace": "trace-tier1"},
        ),
        DiscoveredWorkload(
            id="prod-high",
            name="billing-prod",
            resource_id="arn:aws:bedrock:us-east-1:111111111111:agent/billing-prod",
            resource_type="AWS::Bedrock::Agent",
            location="us-east-1",
            workload_kind="AI_AGENT",
            cloud="aws",
            is_agent=True,
            tags={"owner": "alice@acme.com", "yor_trace": "trace-prod"},
        ),
        DiscoveredWorkload(
            id="tier2-bot",
            name="helper-bot",
            resource_id="/subscriptions/sub-1/resourceGroups/rg-1/providers/Microsoft.CognitiveServices/accounts/helper-bot",
            resource_type="Microsoft.CognitiveServices/accounts",
            location="eastus",
            workload_kind="NATIVE_MODEL_SERVICE",
            cloud="azure",
            tags={"owner": "alice@acme.com"},
        ),
    ]
    summary = build_posture_summary(sample_config, sample_identity, workloads)
    store = AIRegistryStore(db_path=tmp_path / "reg.sqlite3")
    store.upsert_scm_repo_snapshots(
        {
            "status": "scanned",
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "repositories": [
                {
                    "provider": "github",
                    "org": "acme",
                    "full_name": "acme/infra",
                    "default_branch": "main",
                    "commit_sha": "a" * 40,
                    "errors": [],
                    "iac_declarations": [
                        {
                            "cloud": "aws",
                            "canonical_resource_type": "AWS::Bedrock::Agent",
                            "name": "support-dev",
                            "resolved": True,
                            "file_path": "dev.tf",
                            "tags": {"yor_trace": "trace-tier1"},
                            "owner_hint": "alice@acme.com",
                        },
                        {
                            "cloud": "aws",
                            "canonical_resource_type": "AWS::Bedrock::Agent",
                            "name": "billing-prod",
                            "resolved": True,
                            "file_path": "prod.tf",
                            "tags": {"yor_trace": "trace-prod"},
                            "owner_hint": "alice@acme.com",
                        },
                        {
                            "cloud": "azure",
                            "canonical_resource_type": "Microsoft.CognitiveServices/accounts",
                            "name": "helper-bot",
                            "resolved": True,
                            "file_path": "helper.tf",
                            "owner_hint": "alice@acme.com",
                        },
                    ],
                    "external_ai_refs": [],
                }
            ],
        }
    )

    monkeypatch.setattr(connector_main, "DEFAULT_DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(connector_main, "_live_posture", summary)
    monkeypatch.setattr(connector_main, "load_or_scan", lambda cloud=None: summary)
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    monkeypatch.setenv("REGISTRY_ADMIN_TOKEN", "admin-tok")
    connector_main.app.state.registry_store = store
    connector_main._invalidate_normalized_cache()
    try:
        yield summary, store
    finally:
        connector_main.app.state.registry_store = None
        connector_main._invalidate_normalized_cache()


def test_unified_explanation_and_path_asset_id_triage(wired_registry) -> None:
    _summary, _store = wired_registry
    with TestClient(connector_main.app) as client:
        uni = client.get("/api/registry/unified")
        assert uni.status_code == 200
        body = uni.json()
        assert body["summary"]["proposed_approved_count"] == 3
        assert body["enforcement_mode"] == "advisory"
        assert "scm_coverage" in body

        azure_item = next(i for i in body["items"] if i["name"] == "helper-bot")
        aid = azure_item["asset_id"]

        expl = client.get(f"/api/registry/{aid}/explanation")
        assert expl.status_code == 200
        assert expl.json()["governance_state"] == "PROPOSED_APPROVED"
        assert expl.json()["match_tier"] == 2

        # Triage full asset_id AND slash-containing cloud path
        tr = client.post(
            f"/api/registry/{aid}/triage",
            headers={"X-Registry-Admin-Token": "admin-tok"},
            json={"action": "APPROVE", "actor": "bob@acme.com", "notes": "Reviewed"},
        )
        assert tr.status_code == 200
        assert tr.json()["governance_state"] == "REGISTERED"


def test_stakeholders_sod_enforcement_and_demo_409(wired_registry, monkeypatch: pytest.MonkeyPatch) -> None:
    _summary, _store = wired_registry
    with TestClient(connector_main.app) as client:
        # Missing admin token -> 403
        assert (
            client.put(
                "/api/registry/stakeholders",
                json={"enforcement_mode": "enforced", "stakeholders": []},
            ).status_code
            == 403
        )
        # Configure enforced SoD with backup approver
        ok = client.put(
            "/api/registry/stakeholders",
            headers={"X-Registry-Admin-Token": "admin-tok"},
            json={
                "enforcement_mode": "enforced",
                "stakeholders": [
                    {
                        "email": "bob@acme.com",
                        "display_name": "Bob",
                        "role": "approver",
                        "backup_email": "ciso@acme.com",
                        "active": True,
                    }
                ],
            },
        )
        assert ok.status_code == 200
        assert ok.json()["enforcement_mode"] == "enforced"

        # Self-approval -> 409 Conflict naming backup approver
        self_tr = client.post(
            "/api/registry/dev-tier1/triage",
            headers={"X-Registry-Admin-Token": "admin-tok"},
            json={"action": "APPROVE", "owner": "alice@acme.com", "actor": "alice@acme.com"},
        )
        assert self_tr.status_code == 409
        assert "ciso@acme.com" in self_tr.json()["detail"]

        # Bot approver -> 409 Conflict
        bot_tr = client.post(
            "/api/registry/dev-tier1/triage",
            headers={"X-Registry-Admin-Token": "admin-tok"},
            json={"action": "APPROVE", "owner": "alice@acme.com", "actor": "github-actions[bot]"},
        )
        assert bot_tr.status_code == 409

        # Demo mode blocks authority mutations with 409
        monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: True)
        assert (
            client.put(
                "/api/registry/approval-policies",
                headers={"X-Registry-Admin-Token": "admin-tok"},
                json={"policies": []},
            ).status_code
            == 409
        )


def test_bulk_approve_guardrails_and_redacted_audit(wired_registry) -> None:
    _summary, store = wired_registry
    with TestClient(connector_main.app) as client:
        uni = client.get("/api/registry/unified").json()
        ids = {i["name"]: i["asset_id"] for i in uni["items"]}
        res = client.post(
            "/api/registry/bulk-approve",
            headers={"X-Registry-Admin-Token": "admin-tok"},
            json={
                "asset_ids": [ids["support-dev"], ids["billing-prod"], ids["helper-bot"]],
                "actor": "reviewer@acme.com",
                "notes": "Quarterly review sk-1234567890abcdef1234567890",
            },
        )
        assert res.status_code == 200
        body = res.json()
        assert body["approved"] == [ids["support-dev"]]
        reasons = {s["asset_id"]: s["reason"] for s in body["skipped"]}
        assert reasons[ids["billing-prod"]] == "risk_tier_high_requires_individual_review"
        assert reasons[ids["helper-bot"]] == "requires_tier_1_match_ge_0_90"

        audit = client.get("/api/registry/audit")
        assert audit.status_code == 200
        assert "sk-1234567890abcdef1234567890" not in audit.text

        # Standing policy PUT succeeds with admin token
        pol = client.put(
            "/api/registry/approval-policies",
            headers={"X-Registry-Admin-Token": "admin-tok"},
            json={
                "policies": [
                    {
                        "policy_id": "p1",
                        "name": "Tier-1 Dev",
                        "max_risk_tier": "low",
                        "required_match_tier": 1,
                        "review_by": (datetime.now(timezone.utc) + timedelta(days=90)).isoformat(),
                        "enabled": True,
                    }
                ]
            },
        )
        assert pol.status_code == 200
        assert len(store.list_approval_policies()) == 1
