"""Offline API integration tests for AI register import, reconciliation, and export endpoints."""

from __future__ import annotations

import csv
import io
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import demo_replay
import main as connector_main
from analyzer.benchmark_engine import build_posture_summary
from history_store import ScanHistoryStore
from models import DiscoveredWorkload, PostureSummary
from registry_import import MAX_IMPORT_BYTES
from registry_store import AIRegistryStore

TEST_ADMIN_TOKEN = "test-registry-admin-secret-token"
ADMIN_HEADER = {"X-Registry-Admin-Token": TEST_ADMIN_TOKEN}
TEST_SUB_ID = "a1b2c3d4-0000-4000-8000-000000000001"

_ENV_VARS_TO_CLEAR = (
    "REGISTRY_ADMIN_TOKEN",
    "AISPM_OWNER_TAG_REGISTERS",
    "AISPM_IAC_MANIFEST",
    "CONNECTOR_LOCAL_REPO_PATH",
    "CONNECTOR_GITHUB_ORGS",
    "CONNECTOR_GITLAB_GROUPS",
    "CONNECTOR_ADO_ORGS",
)


@pytest.fixture(autouse=True)
def _isolate_import_api_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Isolate each test from host env vars, global caches, and demo mode."""
    for name in _ENV_VARS_TO_CLEAR:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(connector_main, "DEFAULT_DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(connector_main, "_code_cicd_cache", None)
    monkeypatch.setattr(connector_main, "_code_cicd_cache_loaded", False)
    monkeypatch.setattr(connector_main, "_last_platform", None)
    monkeypatch.setattr(connector_main, "_last_arm_data", None)
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    connector_main._invalidate_normalized_cache()


def _make_workload(
    wid: str,
    *,
    name: str | None = None,
    cloud: str = "azure",
    resource_type: str = "microsoft.app/containerapps",
    workload_kind: str = "NON_AGENT_LLM_APP",
    is_agent: bool = False,
    models: list[str] | None = None,
    tags: dict[str, str] | None = None,
    call_count_24h: int = 0,
    raw_evidence: dict[str, Any] | None = None,
) -> DiscoveredWorkload:
    wl_name = name or wid
    rid = f"/subscriptions/{TEST_SUB_ID}/resourceGroups/rg-ai/providers/Microsoft.App/containerApps/{wl_name}"
    location = "uaenorth"
    if cloud == "aws":
        rid = f"arn:aws:bedrock:us-east-1:123456789012:agent/{wl_name}"
        location = "us-east-1"
    elif cloud == "gcp":
        rid = f"projects/proj-ai/locations/us-central1/services/{wl_name}"
        location = "us-central1"
    return DiscoveredWorkload(
        id=wid,
        name=wl_name,
        resource_id=rid,
        resource_type=resource_type,
        location=location,
        workload_kind=workload_kind,
        cloud=cloud,
        is_agent=is_agent,
        models=models if models is not None else ["gpt-4.1-mini"],
        providers=["azure.ai.openai"],
        tags=tags or {},
        call_count_24h=call_count_24h,
        raw_evidence=raw_evidence or {},
    )


def _make_summary(
    sample_config: Any,
    sample_identity: Any,
    workloads: list[DiscoveredWorkload],
    *,
    scanned_at: str | None = None,
) -> PostureSummary:
    summary = build_posture_summary(sample_config, sample_identity, workloads)
    if scanned_at is not None:
        summary = summary.model_copy(update={"scanned_at": scanned_at})
    return summary


def _wire_live_stores(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    summary: PostureSummary,
) -> tuple[ScanHistoryStore, AIRegistryStore]:
    history = ScanHistoryStore(db_path=tmp_path / "history.sqlite3", max_history=10)
    history.record_scan(summary)
    reg = AIRegistryStore(db_path=tmp_path / "registry.sqlite3")
    monkeypatch.setattr(connector_main, "_live_posture", summary)
    monkeypatch.setattr(connector_main, "load_or_scan", lambda cloud=None: summary)
    connector_main.app.state.history_store = history
    connector_main.app.state.registry_store = reg
    return history, reg


def _clear_store_overrides() -> None:
    connector_main.app.state.history_store = None
    connector_main.app.state.registry_store = None
    connector_main._invalidate_normalized_cache()


def _preview_csv(
    client: TestClient,
    csv_text: str,
    *,
    filename: str = "ai-register.csv",
    actor: str = "importer",
) -> dict[str, Any]:
    res = client.post(
        "/api/registry/import/preview",
        json={"format": "csv", "filename": filename, "content": csv_text, "actor": actor},
    )
    assert res.status_code == 200, res.text
    return res.json()


# ---------------------------------------------------------------------------
# 1. Admin token enforcement (unset env -> 403, wrong token -> 403)
# ---------------------------------------------------------------------------


def test_mutating_endpoints_return_403_when_admin_token_unset(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    summary = _make_summary(
        sample_config,
        sample_identity,
        [_make_workload("wl-auth")],
        scanned_at=datetime.now(timezone.utc).isoformat(),
    )
    _wire_live_stores(tmp_path, monkeypatch, summary)
    try:
        with TestClient(connector_main.app) as client:
            # Preview and GETs work with no token even when REGISTRY_ADMIN_TOKEN is unset.
            prev = _preview_csv(client, "name,cloud,owner,status\nwl-auth,azure,a@acme.com,approved\n")
            batch_id = prev["batch_id"]
            assert client.get("/api/registry/import/batches").status_code == 200
            assert client.get("/api/registry/reconciliation").status_code == 200
            assert client.get("/api/registry/export?format=json").status_code == 200

            expected_msg = "registry import is disabled: set REGISTRY_ADMIN_TOKEN"
            for method, path, body in (
                ("POST", f"/api/registry/import/{batch_id}/commit", {"actor": "sec"}),
                ("POST", f"/api/registry/import/{batch_id}/rollback", {"actor": "sec"}),
                ("POST", "/api/registry/entries", {"name": "ChatGPT Enterprise", "actor": "sec"}),
                ("POST", "/api/registry/reconciliation/any-entry/link", {"asset_id": "azure:sub:wl", "actor": "sec"}),
                ("POST", "/api/registry/reconciliation/any-entry/not-same", {"asset_id": "azure:sub:wl", "actor": "sec"}),
            ):
                res = client.request(method, path, json=body, headers=ADMIN_HEADER)
                assert res.status_code == 403, f"{path} returned {res.status_code}: {res.text}"
                assert res.json()["detail"] == expected_msg
    finally:
        _clear_store_overrides()


def test_mutating_endpoints_return_403_with_wrong_or_missing_token(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    monkeypatch.setenv("REGISTRY_ADMIN_TOKEN", TEST_ADMIN_TOKEN)
    summary = _make_summary(
        sample_config,
        sample_identity,
        [_make_workload("wl-auth-wrong")],
        scanned_at=datetime.now(timezone.utc).isoformat(),
    )
    _wire_live_stores(tmp_path, monkeypatch, summary)
    try:
        with TestClient(connector_main.app) as client:
            prev = _preview_csv(client, "name,cloud,owner,status\nwl-auth-wrong,azure,a@acme.com,approved\n")
            batch_id = prev["batch_id"]

            for bad_headers in ({}, {"X-Registry-Admin-Token": "wrong-token"}):
                for path, body in (
                    (f"/api/registry/import/{batch_id}/commit", {"actor": "sec"}),
                    (f"/api/registry/import/{batch_id}/rollback", {"actor": "sec"}),
                    ("/api/registry/entries", {"name": "Claude Team", "actor": "sec"}),
                    ("/api/registry/reconciliation/e1/link", {"asset_id": "azure:sub:wl", "actor": "sec"}),
                    ("/api/registry/reconciliation/e1/not-same", {"asset_id": "azure:sub:wl", "actor": "sec"}),
                ):
                    res = client.post(path, json=body, headers=bad_headers)
                    assert res.status_code == 403, f"{path} with {bad_headers} returned {res.status_code}"
                    # Never echo the expected or submitted secret in the error body.
                    assert TEST_ADMIN_TOKEN not in res.text
                    assert "wrong-token" not in res.text
    finally:
        _clear_store_overrides()


# ---------------------------------------------------------------------------
# 2. Happy path: preview -> commit -> reconciliation -> rollback
# ---------------------------------------------------------------------------


def test_full_import_preview_commit_reconciliation_and_rollback_flow(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    monkeypatch.setenv("REGISTRY_ADMIN_TOKEN", TEST_ADMIN_TOKEN)
    now_iso = datetime.now(timezone.utc).isoformat()
    workloads = [
        _make_workload("ca-hr-assistant", models=["gpt-4.1-mini"]),
        _make_workload("ca-unregistered-bot", models=["gpt-4.1-mini"]),
    ]
    summary = _make_summary(sample_config, sample_identity, workloads, scanned_at=now_iso)
    _wire_live_stores(tmp_path, monkeypatch, summary)
    try:
        with TestClient(connector_main.app) as client:
            # Before any import: has_imports is False
            r_before = client.get("/api/registry/reconciliation")
            assert r_before.status_code == 200
            assert r_before.json()["has_imports"] is False

            csv_body = (
                "name,cloud,subscription,owner,team,status,model,platform\n"
                f"ca-hr-assistant,azure,{TEST_SUB_ID},hr-ai@acme.com,PeopleOps,approved,gpt-4.1-mini,\n"
                f"ca-missing-in-cloud,azure,{TEST_SUB_ID},ops@acme.com,Ops,approved,gpt-4o,\n"
                "ChatGPT Enterprise,, ,legal@acme.com,Legal,approved,,OpenAI SaaS\n"
            )
            prev = _preview_csv(client, csv_body, filename="corp-ai.csv", actor="sec-lead")
            assert prev["status"] == "preview"
            assert prev["filename"] == "corp-ai.csv"
            assert prev["row_count"] == 3
            assert prev["accepted_count"] == 3
            assert prev["rejected_count"] == 0
            assert prev["unknown_columns"] == []
            assert prev["column_mapping"]["subscription"] == "account_ref"
            rows_by_name = {r["entry"]["name"]: r for r in prev["rows"]}
            assert rows_by_name["ca-hr-assistant"]["reconciliation_status"] == "MATCHED"
            assert rows_by_name["ca-hr-assistant"]["matched_asset_id"] == f"azure:{TEST_SUB_ID}:ca-hr-assistant"
            assert rows_by_name["ca-hr-assistant"]["match_tier"] == 2
            assert rows_by_name["ca-missing-in-cloud"]["reconciliation_status"] == "THEIRS_ONLY"
            assert rows_by_name["ChatGPT Enterprise"]["reconciliation_status"] == "DECLARED_EXTERNAL"
            assert prev["summary"]["MATCHED"] == 1
            assert prev["summary"]["OURS_ONLY"] == 1
            assert prev["summary"]["THEIRS_ONLY"] == 1
            assert prev["summary"]["DECLARED_EXTERNAL"] == 1

            # Preview must NOT activate entries or persist absence/auto-links yet.
            r_still_empty = client.get("/api/registry/reconciliation").json()
            assert r_still_empty["has_imports"] is False
            store = connector_main.get_declared_registry_store()
            assert store.list_entries(active_only=True) == []
            assert store.list_links() == []

            # Commit the batch
            batch_id = prev["batch_id"]
            commit_res = client.post(
                f"/api/registry/import/{batch_id}/commit",
                json={"actor": "sec-lead"},
                headers=ADMIN_HEADER,
            )
            assert commit_res.status_code == 200
            assert commit_res.json() == {
                "batch_id": batch_id,
                "status": "committed",
                "accepted_count": 3,
            }

            # Batches list reflects committed status
            batches_res = client.get("/api/registry/import/batches")
            assert batches_res.status_code == 200
            batches = batches_res.json()["batches"]
            assert len(batches) == 1
            assert batches[0]["batch_id"] == batch_id
            assert batches[0]["status"] == "committed"
            assert batches[0]["filename"] == "corp-ai.csv"
            assert batches[0]["source"] == "csv:corp-ai.csv"
            assert batches[0]["actor"] == "sec-lead"

            # Reconciliation now shows MATCHED, OURS_ONLY, THEIRS_ONLY, DECLARED_EXTERNAL
            recon = client.get("/api/registry/reconciliation").json()
            assert recon["has_imports"] is True
            assert recon["summary"]["MATCHED"] == 1
            assert recon["summary"]["OURS_ONLY"] == 1
            assert recon["summary"]["THEIRS_ONLY"] == 1
            assert recon["summary"]["DECLARED_EXTERNAL"] == 1

            items_by_key = {(it["kind"], it["name"]): it for it in recon["items"]}
            assert items_by_key[("entry", "ca-hr-assistant")]["reconciliation_status"] == "MATCHED"
            assert items_by_key[("entry", "ca-hr-assistant")]["governance_state"] == "REGISTERED"
            assert items_by_key[("record", "ca-hr-assistant")]["reconciliation_status"] == "MATCHED"
            assert items_by_key[("record", "ca-hr-assistant")]["governance_state"] == "REGISTERED"
            assert items_by_key[("record", "ca-unregistered-bot")]["reconciliation_status"] == "OURS_ONLY"
            assert items_by_key[("record", "ca-unregistered-bot")]["governance_state"] == "UNREGISTERED_IN_GRACE"
            assert items_by_key[("entry", "ca-missing-in-cloud")]["reconciliation_status"] == "THEIRS_ONLY"
            assert items_by_key[("entry", "ca-missing-in-cloud")]["missed_scans"] == 1
            assert items_by_key[("entry", "ChatGPT Enterprise")]["reconciliation_status"] == "DECLARED_EXTERNAL"

            # Rollback deactivates entries and restores has_imports = False
            rb_res = client.post(
                f"/api/registry/import/{batch_id}/rollback",
                json={"actor": "sec-lead"},
                headers=ADMIN_HEADER,
            )
            assert rb_res.status_code == 200
            assert rb_res.json() == {
                "batch_id": batch_id,
                "status": "rolled_back",
                "deactivated_count": 3,
            }

            recon_after = client.get("/api/registry/reconciliation").json()
            assert recon_after["has_imports"] is False
            assert recon_after["summary"]["MATCHED"] == 0
            assert recon_after["summary"]["OURS_ONLY"] == 0
            assert recon_after["summary"]["THEIRS_ONLY"] == 0
            assert recon_after["summary"]["DECLARED_EXTERNAL"] == 0
    finally:
        _clear_store_overrides()


# ---------------------------------------------------------------------------
# 3. Governance effects: approved+owner -> REGISTERED, rollback -> grace,
#    declared rejected -> REJECTED, Truvan REJECT beats imported approval
# ---------------------------------------------------------------------------


def test_imported_governance_effects_precedence_and_rollback_restores_grace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    monkeypatch.setenv("REGISTRY_ADMIN_TOKEN", TEST_ADMIN_TOKEN)
    monkeypatch.setenv("AISPM_OWNER_TAG_REGISTERS", "false")
    now_iso = datetime.now(timezone.utc).isoformat()
    workloads = [
        _make_workload("wl-approved"),
        _make_workload("wl-decl-rejected"),
        _make_workload("wl-truvan-rejected"),
    ]
    summary = _make_summary(sample_config, sample_identity, workloads, scanned_at=now_iso)
    _wire_live_stores(tmp_path, monkeypatch, summary)
    try:
        with TestClient(connector_main.app) as client:
            # Truvan REJECT on wl-truvan-rejected before import
            tr = client.post(
                "/api/registry/wl-truvan-rejected/triage",
                json={"action": "REJECT", "notes": "Blocked by security review"},
            )
            assert tr.status_code == 200
            assert tr.json()["governance_state"] == "REJECTED"

            # Import declares wl-approved=approved+owner, wl-decl-rejected=rejected, wl-truvan-rejected=approved+owner
            csv_body = (
                "name,cloud,subscription,owner,team,status\n"
                f"wl-approved,azure,{TEST_SUB_ID},alice@acme.com,AI-Platform,approved\n"
                f"wl-decl-rejected,azure,{TEST_SUB_ID},bob@acme.com,Sales,rejected\n"
                f"wl-truvan-rejected,azure,{TEST_SUB_ID},carol@acme.com,Eng,approved\n"
            )
            prev = _preview_csv(client, csv_body, filename="gov.csv")
            batch_id = prev["batch_id"]
            assert (
                client.post(
                    f"/api/registry/import/{batch_id}/commit",
                    json={"actor": "admin"},
                    headers=ADMIN_HEADER,
                ).status_code
                == 200
            )

            reg_body = client.get("/api/registry").json()
            by_id = {r["workload_id"]: r for r in reg_body["records"]}

            # Approved + owner -> REGISTERED with owner_source "registry"
            assert by_id["wl-approved"]["governance_state"] == "REGISTERED"
            assert by_id["wl-approved"]["validation_status"] == "APPROVED_AI"
            assert by_id["wl-approved"]["owner"] == "alice@acme.com"
            assert by_id["wl-approved"]["owner_source"] == "registry"
            assert "registry:csv:gov.csv" in by_id["wl-approved"]["registry_evidence"]

            # Declared rejected -> REJECTED
            assert by_id["wl-decl-rejected"]["governance_state"] == "REJECTED"
            assert by_id["wl-decl-rejected"]["validation_status"] == "REJECTED_AI"

            # Truvan REJECT beats imported approval
            assert by_id["wl-truvan-rejected"]["governance_state"] == "REJECTED"
            assert by_id["wl-truvan-rejected"]["validation_status"] == "REJECTED_AI"

            # Posture overlay agrees
            posture = client.get("/api/posture").json()
            assert posture["governance_summary"]["registered_count"] == 1
            assert posture["governance_summary"]["rejected_count"] == 2

            # Rollback restores grace for wl-approved and wl-decl-rejected, while Truvan REJECT stays REJECTED
            rb = client.post(
                f"/api/registry/import/{batch_id}/rollback",
                json={"actor": "admin"},
                headers=ADMIN_HEADER,
            )
            assert rb.status_code == 200

            reg_after = client.get("/api/registry").json()
            after_by_id = {r["workload_id"]: r for r in reg_after["records"]}
            assert after_by_id["wl-approved"]["governance_state"] == "UNREGISTERED_IN_GRACE"
            assert after_by_id["wl-approved"]["owner"] is None
            assert after_by_id["wl-approved"]["owner_source"] == ""
            assert after_by_id["wl-decl-rejected"]["governance_state"] == "UNREGISTERED_IN_GRACE"
            assert after_by_id["wl-truvan-rejected"]["governance_state"] == "REJECTED"
    finally:
        _clear_store_overrides()


# ---------------------------------------------------------------------------
# 4. Error codes: 409 double commit / invalid rollback, 404 unknown, 413 oversize, 422 garbage
# ---------------------------------------------------------------------------


def test_conflict_409_not_found_404_oversize_413_and_garbage_422(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    monkeypatch.setenv("REGISTRY_ADMIN_TOKEN", TEST_ADMIN_TOKEN)
    summary = _make_summary(
        sample_config,
        sample_identity,
        [_make_workload("wl-err")],
        scanned_at=datetime.now(timezone.utc).isoformat(),
    )
    _wire_live_stores(tmp_path, monkeypatch, summary)
    try:
        with TestClient(connector_main.app) as client:
            prev = _preview_csv(client, "name,cloud\nwl-err,azure\n")
            batch_id = prev["batch_id"]

            # Rolling back a preview batch (not committed) -> 409
            rb_preview = client.post(
                f"/api/registry/import/{batch_id}/rollback",
                json={"actor": "admin"},
                headers=ADMIN_HEADER,
            )
            assert rb_preview.status_code == 409

            # First commit -> 200; double commit -> 409
            assert (
                client.post(
                    f"/api/registry/import/{batch_id}/commit",
                    json={"actor": "admin"},
                    headers=ADMIN_HEADER,
                ).status_code
                == 200
            )
            double_commit = client.post(
                f"/api/registry/import/{batch_id}/commit",
                json={"actor": "admin"},
                headers=ADMIN_HEADER,
            )
            assert double_commit.status_code == 409

            # Unknown batch / entry / asset -> 404
            assert (
                client.post(
                    "/api/registry/import/no-such-batch/commit",
                    json={"actor": "admin"},
                    headers=ADMIN_HEADER,
                ).status_code
                == 404
            )
            assert (
                client.post(
                    "/api/registry/import/no-such-batch/rollback",
                    json={"actor": "admin"},
                    headers=ADMIN_HEADER,
                ).status_code
                == 404
            )
            assert (
                client.post(
                    "/api/registry/reconciliation/no-such-entry/link",
                    json={"asset_id": f"azure:{TEST_SUB_ID}:wl-err", "actor": "admin"},
                    headers=ADMIN_HEADER,
                ).status_code
                == 404
            )
            # Known entry, unknown asset -> 404
            eid = connector_main.get_declared_registry_store().list_entries(active_only=True)[0]["entry_id"]
            assert (
                client.post(
                    f"/api/registry/reconciliation/{eid}/link",
                    json={"asset_id": "azure:sub:does-not-exist", "actor": "admin"},
                    headers=ADMIN_HEADER,
                ).status_code
                == 404
            )

            # 413 oversize (> 5 MB)
            oversize = "name\n" + ("x" * (MAX_IMPORT_BYTES + 1024))
            res_413 = client.post(
                "/api/registry/import/preview",
                json={"format": "csv", "filename": "huge.csv", "content": oversize, "actor": "admin"},
            )
            assert res_413.status_code == 413

            # 422 garbage JSON, unsupported format, empty CSV, manual entry missing name
            assert (
                client.post(
                    "/api/registry/import/preview",
                    json={"format": "json", "filename": "bad.json", "content": "{not valid json!!!", "actor": "admin"},
                ).status_code
                == 422
            )
            assert (
                client.post(
                    "/api/registry/import/preview",
                    json={"format": "xlsx", "filename": "sheet.xlsx", "content": "abc", "actor": "admin"},
                ).status_code
                == 422
            )
            assert (
                client.post(
                    "/api/registry/import/preview",
                    json={"format": "csv", "filename": "empty.csv", "content": "   \n", "actor": "admin"},
                ).status_code
                == 422
            )
            assert (
                client.post(
                    "/api/registry/entries",
                    json={"name": "   ", "owner": "x@acme.com", "actor": "admin"},
                    headers=ADMIN_HEADER,
                ).status_code
                == 422
            )
    finally:
        _clear_store_overrides()


# ---------------------------------------------------------------------------
# 5. Human link and not-same decisions resolve MATCH_CANDIDATE
# ---------------------------------------------------------------------------


def test_link_and_not_same_change_match_candidate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    monkeypatch.setenv("REGISTRY_ADMIN_TOKEN", TEST_ADMIN_TOKEN)
    now_iso = datetime.now(timezone.utc).isoformat()
    workloads = [
        _make_workload("billing-assistant-prod", name="billing-assistant-prod"),
        _make_workload("support-copilot-prod", name="support-copilot-prod"),
    ]
    summary = _make_summary(sample_config, sample_identity, workloads, scanned_at=now_iso)
    _wire_live_stores(tmp_path, monkeypatch, summary)
    try:
        with TestClient(connector_main.app) as client:
            # Slightly different names -> Tier 4 fuzzy MATCH_CANDIDATE (>= 0.85 similarity)
            csv_body = (
                "name,cloud,subscription,owner,status\n"
                f"billing-assistants-prod,azure,{TEST_SUB_ID},fin@acme.com,approved\n"
                f"support-copilots-prod,azure,{TEST_SUB_ID},sup@acme.com,approved\n"
            )
            prev = _preview_csv(client, csv_body, filename="fuzzy.csv")
            batch_id = prev["batch_id"]
            assert (
                client.post(
                    f"/api/registry/import/{batch_id}/commit",
                    json={"actor": "admin"},
                    headers=ADMIN_HEADER,
                ).status_code
                == 200
            )

            recon = client.get("/api/registry/reconciliation").json()
            assert recon["summary"]["MATCH_CANDIDATE"] == 2
            entries_by_name = {
                it["name"]: it for it in recon["items"] if it["kind"] == "entry"
            }
            billing_item = entries_by_name["billing-assistants-prod"]
            support_item = entries_by_name["support-copilots-prod"]
            assert billing_item["reconciliation_status"] == "MATCH_CANDIDATE"
            assert support_item["reconciliation_status"] == "MATCH_CANDIDATE"

            billing_asset = billing_item["candidates"][0]["asset_id"]
            support_asset = support_item["candidates"][0]["asset_id"]

            # Confirm link on billing -> becomes MATCHED_WITH_DRIFT (tier 1 rename drift) and registers workload
            link_res = client.post(
                f"/api/registry/reconciliation/{billing_item['entry_id']}/link",
                json={"asset_id": billing_asset, "actor": "reviewer-1"},
                headers=ADMIN_HEADER,
            )
            assert link_res.status_code == 200
            linked = link_res.json()
            assert linked["entry_id"] == billing_item["entry_id"]
            assert linked["asset_id"] == billing_asset
            assert linked["match_tier"] == 1
            assert linked["reconciliation_status"] in {"MATCHED", "MATCHED_WITH_DRIFT"}
            assert linked["governance_state"] == "REGISTERED"

            # Reject candidate on support ("not-same") -> suppressed forever -> THEIRS_ONLY with no candidates
            reject_res = client.post(
                f"/api/registry/reconciliation/{support_item['entry_id']}/not-same",
                json={"asset_id": support_asset, "actor": "reviewer-1"},
                headers=ADMIN_HEADER,
            )
            assert reject_res.status_code == 200
            rejected = reject_res.json()
            assert rejected["entry_id"] == support_item["entry_id"]
            assert rejected["reconciliation_status"] == "THEIRS_ONLY"
            assert rejected["candidates"] == []

            recon_after = client.get("/api/registry/reconciliation").json()
            assert recon_after["summary"]["MATCH_CANDIDATE"] == 0
    finally:
        _clear_store_overrides()


# ---------------------------------------------------------------------------
# 6. Manual add of an off-cloud tool -> DECLARED_EXTERNAL & has_imports True
# ---------------------------------------------------------------------------


def test_manual_add_off_cloud_tool_is_declared_external_and_sets_has_imports(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    monkeypatch.setenv("REGISTRY_ADMIN_TOKEN", TEST_ADMIN_TOKEN)
    summary = _make_summary(
        sample_config,
        sample_identity,
        [_make_workload("wl-cloud")],
        scanned_at=datetime.now(timezone.utc).isoformat(),
    )
    _wire_live_stores(tmp_path, monkeypatch, summary)
    try:
        with TestClient(connector_main.app) as client:
            assert client.get("/api/registry/reconciliation").json()["has_imports"] is False

            long_actor = "a" * 200
            res = client.post(
                "/api/registry/entries",
                json={
                    "name": "ChatGPT Enterprise",
                    "platform": "OpenAI",
                    "cloud": "",
                    "owner": "legal-ai@acme.com",
                    "team": "Legal",
                    "declared_status": "approved",
                    "business_purpose": "Contract drafting assistant",
                    "actor": long_actor,
                },
                headers=ADMIN_HEADER,
            )
            assert res.status_code == 201
            created = res.json()
            assert created["entry_id"]
            assert created["source"] == "manual"
            assert created["name"] == "ChatGPT Enterprise"
            assert created["cloud"] == ""
            assert created["platform"] == "OpenAI"

            # Audit actor capped at 128 chars
            audit_rows = connector_main.get_declared_registry_store().list_audit()
            assert len(audit_rows) == 1
            assert audit_rows[0]["event_type"] == "entry_add"
            assert len(audit_rows[0]["actor"]) == 128

            recon = client.get("/api/registry/reconciliation").json()
            assert recon["has_imports"] is True
            assert recon["summary"]["DECLARED_EXTERNAL"] == 1
            assert recon["summary"]["OURS_ONLY"] == 1
            ext = next(it for it in recon["items"] if it["kind"] == "entry")
            assert ext["reconciliation_status"] == "DECLARED_EXTERNAL"
            assert ext["entry_id"] == created["entry_id"]
    finally:
        _clear_store_overrides()


# ---------------------------------------------------------------------------
# 7. Export CSV (formula guard + attachment header) and JSON
# ---------------------------------------------------------------------------


def test_export_csv_formula_guard_attachment_header_and_json_format(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    monkeypatch.setenv("REGISTRY_ADMIN_TOKEN", TEST_ADMIN_TOKEN)
    fixed_now = datetime(2026, 12, 18, 10, 0, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(connector_main, "_utc_now", lambda: fixed_now)

    summary = _make_summary(
        sample_config,
        sample_identity,
        [_make_workload("wl-exp")],
        scanned_at=fixed_now.isoformat(),
    )
    _wire_live_stores(tmp_path, monkeypatch, summary)
    try:
        with TestClient(connector_main.app) as client:
            # Add an off-cloud entry with spreadsheet formula payloads in name and business_purpose
            add_res = client.post(
                "/api/registry/entries",
                json={
                    "name": "=CMD|' /C calc'!A0",
                    "platform": "+EvilVendor",
                    "owner": "@admin@acme.com",
                    "business_purpose": "-2+3+cmd",
                    "declared_status": "approved",
                },
                headers=ADMIN_HEADER,
            )
            assert add_res.status_code == 201

            # Default audit actor is "security-reviewer" when omitted
            audit_rows = connector_main.get_declared_registry_store().list_audit()
            assert audit_rows[-1]["actor"] == "security-reviewer"

            csv_res = client.get("/api/registry/export?format=csv")
            assert csv_res.status_code == 200
            assert csv_res.headers["content-type"].startswith("text/csv")
            assert (
                csv_res.headers["content-disposition"]
                == 'attachment; filename="ai-registry-20261218.csv"'
            )

            parsed_csv = list(csv.DictReader(io.StringIO(csv_res.text)))
            assert len(parsed_csv) == 2
            imported_row = next(r for r in parsed_csv if r["source"] == "imported")
            assert imported_row["name"] == "'=CMD|' /C calc'!A0"
            assert imported_row["platform"] == "'+EvilVendor"
            assert imported_row["owner"] == "'@admin@acme.com"
            assert imported_row["business_purpose"] == "'-2+3+cmd"

            discovered_row = next(r for r in parsed_csv if r["source"] == "discovered")
            assert discovered_row["name"] == "wl-exp"
            assert discovered_row["cloud"] == "azure"
            assert discovered_row["account_ref"] == TEST_SUB_ID
            assert discovered_row["reconciliation_status"] == "OURS_ONLY"

            json_res = client.get("/api/registry/export?format=json")
            assert json_res.status_code == 200
            json_body = json_res.json()
            assert "rows" in json_body and len(json_body["rows"]) == 2
            assert {r["source"] for r in json_body["rows"]} == {"discovered", "imported"}
    finally:
        _clear_store_overrides()


# ---------------------------------------------------------------------------
# 8. Unknown column values never appear in any response, export, or database
# ---------------------------------------------------------------------------


def test_planted_unknown_column_value_never_appears_in_responses_export_or_db(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    monkeypatch.setenv("REGISTRY_ADMIN_TOKEN", TEST_ADMIN_TOKEN)
    planted_csv_secret = "PLANTED_SECRET_PROMPT_VALUE_98765"
    planted_manual_secret = "PLANTED_MANUAL_API_KEY_54321"

    summary = _make_summary(
        sample_config,
        sample_identity,
        [_make_workload("wl-safe")],
        scanned_at=datetime.now(timezone.utc).isoformat(),
    )
    _history, reg = _wire_live_stores(tmp_path, monkeypatch, summary)
    try:
        with TestClient(connector_main.app) as client:
            csv_body = (
                "name,cloud,subscription,owner,status,system_prompt\n"
                f"wl-safe,azure,{TEST_SUB_ID},alice@acme.com,approved,{planted_csv_secret}\n"
            )
            prev_res = client.post(
                "/api/registry/import/preview",
                json={"format": "csv", "filename": "secrets.csv", "content": csv_body, "actor": "sec"},
            )
            assert prev_res.status_code == 200
            prev_json = prev_res.json()
            # Column NAME is reported in preview, but VALUE must never appear anywhere.
            assert prev_json["unknown_columns"] == ["system_prompt"]
            assert planted_csv_secret not in prev_res.text

            commit_res = client.post(
                f"/api/registry/import/{prev_json['batch_id']}/commit",
                json={"actor": "sec"},
                headers=ADMIN_HEADER,
            )
            assert commit_res.status_code == 200
            assert planted_csv_secret not in commit_res.text

            manual_res = client.post(
                "/api/registry/entries",
                json={
                    "name": "Internal Helper",
                    "owner": "bob@acme.com",
                    "secret_api_key": planted_manual_secret,
                    "actor": "sec",
                },
                headers=ADMIN_HEADER,
            )
            assert manual_res.status_code == 201
            assert planted_manual_secret not in manual_res.text

            # Check every read / export response
            for url in (
                "/api/registry/import/batches",
                "/api/registry/reconciliation",
                "/api/registry",
                "/api/registry/export?format=csv",
                "/api/registry/export?format=json",
            ):
                r = client.get(url)
                assert r.status_code == 200
                assert planted_csv_secret not in r.text, f"Leaked CSV unknown value in {url}"
                assert planted_manual_secret not in r.text, f"Leaked manual unknown value in {url}"

            # Check every table and cell in SQLite database
            with sqlite3.connect(reg.db_path) as conn:
                tables = [
                    row[0]
                    for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
                ]
                for tbl in tables:
                    for db_row in conn.execute(f"SELECT * FROM {tbl}").fetchall():
                        for cell in db_row:
                            text = str(cell) if cell is not None else ""
                            assert planted_csv_secret not in text, f"Leaked CSV unknown value in {tbl}"
                            assert planted_manual_secret not in text, f"Leaked manual unknown value in {tbl}"
    finally:
        _clear_store_overrides()


# ---------------------------------------------------------------------------
# 9. Caching: GET /api/registry/reconciliation twice calls reconcile once
# ---------------------------------------------------------------------------


def test_reconciliation_endpoint_caches_reconcile_across_consecutive_gets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    monkeypatch.setenv("REGISTRY_ADMIN_TOKEN", TEST_ADMIN_TOKEN)
    summary = _make_summary(
        sample_config,
        sample_identity,
        [_make_workload("wl-cached")],
        scanned_at=datetime.now(timezone.utc).isoformat(),
    )
    _wire_live_stores(tmp_path, monkeypatch, summary)
    try:
        with TestClient(connector_main.app) as client:
            prev = _preview_csv(client, f"name,cloud,subscription,owner,status\nwl-cached,azure,{TEST_SUB_ID},a@acme.com,approved\n")
            assert (
                client.post(
                    f"/api/registry/import/{prev['batch_id']}/commit",
                    json={"actor": "admin"},
                    headers=ADMIN_HEADER,
                ).status_code
                == 200
            )

            calls = {"count": 0}
            orig_reconcile = connector_main.reconcile

            def counting_reconcile(*args: Any, **kwargs: Any) -> dict[str, Any]:
                calls["count"] += 1
                return orig_reconcile(*args, **kwargs)

            monkeypatch.setattr(connector_main, "reconcile", counting_reconcile)

            r1 = client.get("/api/registry/reconciliation")
            r2 = client.get("/api/registry/reconciliation")
            assert r1.status_code == 200
            assert r2.status_code == 200
            assert r1.json() == r2.json()
            assert calls["count"] == 1

            # A declared-store mutation bumps revision and invalidates the cache.
            add = client.post(
                "/api/registry/entries",
                json={"name": "External Tool", "actor": "admin"},
                headers=ADMIN_HEADER,
            )
            assert add.status_code == 201

            r3 = client.get("/api/registry/reconciliation")
            assert r3.status_code == 200
            assert calls["count"] == 2
            assert r3.json()["summary"]["DECLARED_EXTERNAL"] == 1
    finally:
        _clear_store_overrides()


# ---------------------------------------------------------------------------
# 10. Demo mode works without REGISTRY_ADMIN_TOKEN
# ---------------------------------------------------------------------------


def test_demo_mode_import_manual_add_and_rollback_work_without_admin_token(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.undo()
    monkeypatch.delenv("REGISTRY_ADMIN_TOKEN", raising=False)
    monkeypatch.delenv("AISPM_DEMO_INCLUDE_AWS", raising=False)
    monkeypatch.setattr(connector_main, "DEFAULT_DATA_DIR", tmp_path / "demo-data")
    monkeypatch.setattr(connector_main, "_demo_posture", None)
    monkeypatch.setattr(connector_main, "_live_posture", None)
    demo_replay.set_demo_mode(None)
    connector_main._invalidate_normalized_cache()

    demo_hist = ScanHistoryStore(db_path=tmp_path / "demo_hist.sqlite3", max_history=10)
    demo_reg = AIRegistryStore(db_path=tmp_path / "demo_reg.sqlite3")
    connector_main.app.state.demo_history_store = demo_hist
    connector_main.app.state.demo_registry_store = demo_reg
    try:
        with TestClient(connector_main.app) as client:
            assert client.post("/api/mode", json={"mode": "demo"}).status_code == 200

            # Preview + commit + manual add + rollback all succeed with NO X-Registry-Admin-Token
            prev = _preview_csv(client, "name,platform,owner,status\nDemo SaaS AI,OpenAI,demo@acme.com,approved\n")
            batch_id = prev["batch_id"]

            commit_res = client.post(f"/api/registry/import/{batch_id}/commit", json={"actor": "demo-user"})
            assert commit_res.status_code == 200

            manual_res = client.post(
                "/api/registry/entries",
                json={"name": "Demo Manual Tool", "platform": "Anthropic", "owner": "demo@acme.com"},
            )
            assert manual_res.status_code == 201

            recon = client.get("/api/registry/reconciliation")
            assert recon.status_code == 200
            assert recon.json()["has_imports"] is True
            assert recon.json()["summary"]["DECLARED_EXTERNAL"] == 2

            exp = client.get("/api/registry/export?format=csv")
            assert exp.status_code == 200
            assert "Demo Manual Tool" in exp.text

            rb = client.post(f"/api/registry/import/{batch_id}/rollback", json={"actor": "demo-user"})
            assert rb.status_code == 200
            assert rb.json()["deactivated_count"] == 1
    finally:
        demo_replay.set_demo_mode(None)
        connector_main.app.state.demo_history_store = None
        connector_main.app.state.demo_registry_store = None
        connector_main._invalidate_normalized_cache()


# ---------------------------------------------------------------------------
# 11. Absence tracking counts distinct scanned_at values only
# ---------------------------------------------------------------------------


def test_absence_updates_once_per_distinct_scanned_at_and_promotes_possibly_retired(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    monkeypatch.setenv("REGISTRY_ADMIN_TOKEN", TEST_ADMIN_TOKEN)
    t1 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    t2 = t1 + timedelta(days=8)
    clock = {"now": t1}
    monkeypatch.setattr(connector_main, "_utc_now", lambda: clock["now"])

    s1 = _make_summary(sample_config, sample_identity, [_make_workload("wl-present")], scanned_at=t1.isoformat())
    s2 = _make_summary(sample_config, sample_identity, [_make_workload("wl-present")], scanned_at=t2.isoformat())
    current = {"summary": s1}

    history = ScanHistoryStore(db_path=tmp_path / "hist_abs.sqlite3", max_history=10)
    history.record_scan(s1)
    reg = AIRegistryStore(db_path=tmp_path / "reg_abs.sqlite3")
    monkeypatch.setattr(connector_main, "_live_posture", s1)
    monkeypatch.setattr(connector_main, "load_or_scan", lambda cloud=None: current["summary"])
    connector_main.app.state.history_store = history
    connector_main.app.state.registry_store = reg
    try:
        with TestClient(connector_main.app) as client:
            prev = _preview_csv(
                client,
                f"name,cloud,subscription,owner,status\nwl-gone,azure,{TEST_SUB_ID},ops@acme.com,approved\n",
            )
            assert (
                client.post(
                    f"/api/registry/import/{prev['batch_id']}/commit",
                    json={"actor": "admin"},
                    headers=ADMIN_HEADER,
                ).status_code
                == 200
            )

            # First scan t1 -> missed_scans == 1, THEIRS_ONLY
            r1 = client.get("/api/registry/reconciliation").json()
            item1 = next(it for it in r1["items"] if it["kind"] == "entry")
            assert item1["reconciliation_status"] == "THEIRS_ONLY"
            assert item1["missed_scans"] == 1

            # Invalidate cache and re-reconcile SAME scanned_at (t1) -> must stay missed_scans == 1
            connector_main._invalidate_normalized_cache()
            r1_again = client.get("/api/registry/reconciliation").json()
            item1_again = next(it for it in r1_again["items"] if it["kind"] == "entry")
            assert item1_again["missed_scans"] == 1
            assert item1_again["reconciliation_status"] == "THEIRS_ONLY"

            # Advance to a distinct scan t2 (8 days later) -> missed_scans == 2, POSSIBLY_RETIRED
            clock["now"] = t2
            current["summary"] = s2
            history.record_scan(s2)
            connector_main._invalidate_normalized_cache()

            r2 = client.get("/api/registry/reconciliation").json()
            item2 = next(it for it in r2["items"] if it["kind"] == "entry")
            assert item2["missed_scans"] == 2
            assert item2["reconciliation_status"] == "POSSIBLY_RETIRED"
            assert r2["summary"]["POSSIBLY_RETIRED"] == 1

            # Re-reconcile SAME t2 -> must stay missed_scans == 2 (not 3)
            connector_main._invalidate_normalized_cache()
            r2_again = client.get("/api/registry/reconciliation").json()
            item2_again = next(it for it in r2_again["items"] if it["kind"] == "entry")
            assert item2_again["missed_scans"] == 2
    finally:
        _clear_store_overrides()
