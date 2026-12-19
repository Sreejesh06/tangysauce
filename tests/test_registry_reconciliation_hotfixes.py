"""Regression tests for partial SCM snapshot retention, adapter IaC flags, scan overlay, and workflow states."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

import main as connector_main
from analyzer.benchmark_engine import build_posture_summary
from cloud_adapters.aws import AwsAdapter
from cloud_adapters.base import CloudAdapter
from models import DiscoveredWorkload
from registry_store import AIRegistryStore
from workflow_store import WorkflowStore, derive_state


def _make_aws_workload(wid: str = "wl-aws-1", name: str = "rag-agent") -> DiscoveredWorkload:
    return DiscoveredWorkload(
        id=wid,
        name=name,
        resource_id=f"arn:aws:bedrock:us-east-1:123456789012:agent/{name}",
        resource_type="AWS::Bedrock::Agent",
        location="us-east-1",
        workload_kind="AI_AGENT",
        cloud="aws",
        is_agent=True,
        tags={},
        raw_evidence={"iac_status": "unmanaged"},
    )


def test_cloud_adapter_iac_matched_does_not_clobber_remote_scm_match() -> None:
    raw = {"iac_status": "unmanaged"}
    assert CloudAdapter().iac_matched(raw, True) is True
    assert CloudAdapter().iac_matched(raw, False) is False
    assert AwsAdapter().iac_matched(raw, True) is True
    assert AwsAdapter().iac_matched({"iac_status": "managed"}, False) is True


def test_partial_scm_scan_retains_last_known_good_snapshots(tmp_path: Path) -> None:
    store = AIRegistryStore(db_path=tmp_path / "reg.sqlite3")
    initial = {
        "status": "scanned",
        "scanned_at": "2026-12-19T10:00:00+00:00",
        "repositories": [
            {
                "provider": "github",
                "org": "acme",
                "full_name": "acme/repo-a",
                "default_branch": "main",
                "commit_sha": "a" * 40,
                "errors": [],
                "iac_declarations": [
                    {
                        "cloud": "aws",
                        "canonical_resource_type": "AWS::Bedrock::Agent",
                        "name": "agent-a",
                        "resolved": True,
                    }
                ],
            },
            {
                "provider": "github",
                "org": "acme",
                "full_name": "acme/repo-b",
                "default_branch": "main",
                "commit_sha": "b" * 40,
                "errors": [],
                "iac_declarations": [
                    {
                        "cloud": "aws",
                        "canonical_resource_type": "AWS::Bedrock::Agent",
                        "name": "agent-b",
                        "resolved": True,
                    }
                ],
            },
        ],
    }
    assert store.upsert_scm_repo_snapshots(initial) == 2

    partial = {
        "status": "partial",
        "scanned_at": "2026-12-19T11:00:00+00:00",
        "repositories": [
            {
                "provider": "github",
                "org": "acme",
                "full_name": "acme/repo-a",
                "default_branch": "main",
                "commit_sha": "c" * 40,
                "errors": [],
                "iac_declarations": [
                    {
                        "cloud": "aws",
                        "canonical_resource_type": "AWS::Bedrock::Agent",
                        "name": "agent-a-v2",
                        "resolved": True,
                    }
                ],
            },
            {
                "provider": "github",
                "org": "acme",
                "full_name": "acme/repo-b",
                "default_branch": "main",
                "commit_sha": "",
                "errors": ["rate limited"],
                "iac_declarations": [],
            },
        ],
    }
    assert store.upsert_scm_repo_snapshots(partial) == 1
    snaps = store.load_scm_repo_snapshots()
    by_name = {s["full_name"]: s for s in snaps}
    assert by_name["acme/repo-a"]["stale"] is False
    assert by_name["acme/repo-a"]["iac_declarations"][0]["name"] == "agent-a-v2"
    assert by_name["acme/repo-b"]["stale"] is True
    assert by_name["acme/repo-b"]["iac_declarations"][0]["name"] == "agent-b"

    # Extractor recognizes plural `errors` and merges healthy + stale snapshot declarations.
    merged = connector_main._extract_code_cicd_iac_declarations(partial, stored_snapshots=snaps)
    assert merged is not None
    names = {d["name"] for d in merged}
    assert names == {"agent-a-v2", "agent-b"}

    # All-errored partial scan returns stored snapshots rather than wiping evidence with [].
    all_errored = {
        "status": "partial",
        "scanned_at": "2026-12-19T12:00:00+00:00",
        "repositories": [
            {
                "provider": "github",
                "org": "acme",
                "full_name": "acme/repo-b",
                "errors": ["503 service unavailable"],
                "iac_declarations": [],
            }
        ],
    }
    preserved = connector_main._extract_code_cicd_iac_declarations(all_errored, stored_snapshots=snaps)
    assert preserved is not None
    assert {d["name"] for d in preserved} == {"agent-a-v2", "agent-b"}
    assert connector_main._extract_code_cicd_iac_declarations(all_errored, stored_snapshots=None) is None

    # Complete healthy scan without repo-b MUST NOT resurrect repo-b's old declarations.
    full_without_b = {
        "status": "scanned",
        "scanned_at": "2026-12-19T13:00:00+00:00",
        "repositories": [
            {
                "provider": "github",
                "org": "acme",
                "full_name": "acme/repo-a",
                "default_branch": "main",
                "commit_sha": "d" * 40,
                "errors": [],
                "iac_declarations": [
                    {
                        "cloud": "aws",
                        "canonical_resource_type": "AWS::Bedrock::Agent",
                        "name": "agent-a-v3",
                        "resolved": True,
                    }
                ],
            }
        ],
    }
    store.upsert_scm_repo_snapshots(full_without_b)
    after_full = connector_main._extract_code_cicd_iac_declarations(
        full_without_b, stored_snapshots=store.load_scm_repo_snapshots()
    )
    assert after_full is not None
    assert {d["name"] for d in after_full} == {"agent-a-v3"}
    assert {s["full_name"] for s in store.load_scm_repo_snapshots()} == {"acme/repo-a"}


def test_post_scan_applies_governance_overlay(
    tmp_path: Path, sample_config: Any, sample_identity: Any, monkeypatch: Any
) -> None:
    summary = build_posture_summary(sample_config, sample_identity, [_make_aws_workload()])
    monkeypatch.setattr(connector_main, "DEFAULT_DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    monkeypatch.setattr(connector_main, "execute_live_scan", lambda cloud=None: summary)
    connector_main._invalidate_normalized_cache()
    with TestClient(connector_main.app) as client:
        resp = client.post("/api/scan")
        assert resp.status_code == 200
        body = resp.json()
        assert isinstance(body.get("governance_summary"), dict)
        assert body["governance_summary"]["total"] == 1
        assert body["workloads"][0]["governance_state"] != ""


def test_workflow_flag_shadow_maps_to_shadow_not_rejected(
    tmp_path: Path, sample_config: Any, sample_identity: Any
) -> None:
    store = AIRegistryStore(db_path=tmp_path / "reg.sqlite3")
    wf = WorkflowStore(store)
    summary = build_posture_summary(sample_config, sample_identity, [_make_aws_workload()])
    records = store.reconcile_posture(summary)
    assert len(records) == 1
    wf.record_triage(summary, records[0].workload_id, "FLAG_SHADOW", "reviewer", "unapproved")
    desc = wf.describe(summary, records[0].workload_id)
    assert desc["state"] == "SHADOW"
    rec = store.get_record(records[0].workload_id)
    assert rec is not None
    rec_flagged = rec.model_copy(update={"triage_action": "FLAG_SHADOW"})
    assert derive_state(rec_flagged) == "SHADOW"


def test_triage_and_workflow_transition_enforce_admin_token_when_set(
    tmp_path: Path, sample_config: Any, sample_identity: Any, monkeypatch: Any
) -> None:
    summary = build_posture_summary(sample_config, sample_identity, [_make_aws_workload()])
    store = AIRegistryStore(db_path=tmp_path / "reg.sqlite3")
    monkeypatch.setattr(connector_main, "DEFAULT_DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    monkeypatch.setattr(connector_main, "_live_posture", summary)
    monkeypatch.setattr(connector_main, "load_or_scan", lambda cloud=None: summary)
    monkeypatch.setenv("REGISTRY_ADMIN_TOKEN", "secret-token-123")
    connector_main.app.state.registry_store = store
    connector_main._invalidate_normalized_cache()

    try:
        with TestClient(connector_main.app) as client:
            denied = client.post(
                "/api/registry/wl-aws-1/triage",
                json={"action": "ASSIGN_OWNER", "owner": "alice@example.com"},
            )
            assert denied.status_code == 403
            denied_wf = client.post(
                "/api/workflow/wl-aws-1/transition",
                json={"to_state": "SHADOW", "note": "suspicious"},
            )
            assert denied_wf.status_code == 403
            allowed = client.post(
                "/api/registry/wl-aws-1/triage",
                headers={"X-Registry-Admin-Token": "secret-token-123"},
                json={"action": "ASSIGN_OWNER", "owner": "alice@example.com"},
            )
            assert allowed.status_code == 200
    finally:
        connector_main.app.state.registry_store = None
        connector_main._invalidate_normalized_cache()
