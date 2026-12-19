"""Unit tests for DeclaredRegistryStore persistence and imported-registry governance precedence."""

from __future__ import annotations

import json
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

import registry_store  # noqa: E402
from declared_registry_store import DeclaredRegistryStore, StateConflictError  # noqa: E402
from models import DiscoveredWorkload, IdentityVerification, PostureSummary  # noqa: E402
from registry_store import AIRegistryStore, RegistryTriageRequest  # noqa: E402

T0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)


def _make_identity(subscription_id: str = "sub-reg-001") -> IdentityVerification:
    return IdentityVerification(
        client_id="client-reg",
        principal_object_id="obj-reg",
        subscription_id=subscription_id,
        assigned_roles=[],
        actions=["*/read"],
        data_actions=[],
        is_least_privilege_reader=True,
        control_vs_data_plane_note="Reader only",
    )


def _make_workload(
    wid: str,
    *,
    name: str | None = None,
    tags: dict[str, str] | None = None,
    call_count_24h: int = 0,
) -> DiscoveredWorkload:
    w_name = name or wid
    tag_map = dict(tags or {})
    return DiscoveredWorkload(
        id=wid,
        name=w_name,
        resource_id=(
            f"/subscriptions/sub-reg-001/resourceGroups/rg-reg"
            f"/providers/Microsoft.CognitiveServices/accounts/{w_name}"
        ),
        resource_type="Microsoft.CognitiveServices/accounts",
        location="eastus",
        workload_kind="NATIVE_MODEL_SERVICE",
        cloud="azure",
        call_count_24h=call_count_24h,
        tags=tag_map,
        raw_evidence={"arm_account": {"tags": tag_map}},
    )


def _make_summary(
    workloads: list[DiscoveredWorkload],
    *,
    subscription_id: str = "sub-reg-001",
    scanned_at: datetime = T0,
) -> PostureSummary:
    return PostureSummary(
        scanned_at=scanned_at.isoformat(),
        subscription_id=subscription_id,
        resource_group="rg-reg",
        location="eastus",
        identity=_make_identity(subscription_id),
        org_risk_score=10,
        total_workloads=len(workloads),
        native_count=len(workloads),
        shadow_count=0,
        agent_count=0,
        multi_agent_count=0,
        safe_count=len(workloads),
        risky_count=0,
        total_tokens_24h=0,
        external_egress_bytes_24h=0,
        workloads=workloads,
    )


def _make_stores(tmp_path: Path, name: str = "registry.sqlite3") -> tuple[AIRegistryStore, DeclaredRegistryStore]:
    reg = AIRegistryStore(db_path=tmp_path / name)
    declared = DeclaredRegistryStore(reg)
    return reg, declared


# ---------------------------------------------------------------------------
# 1. Preview -> Commit -> Rollback lifecycle with counts and audit trail
# ---------------------------------------------------------------------------


def test_preview_commit_rollback_lifecycle_and_audit(tmp_path: Path) -> None:
    _reg, store = _make_stores(tmp_path, "lifecycle.sqlite3")
    t1 = T0
    t2 = T0 + timedelta(minutes=5)
    t3 = T0 + timedelta(minutes=10)

    preview = store.create_preview_batch(
        source="csv:ai-register.csv",
        filename="ai-register.csv",
        fmt="csv",
        rows=[
            {
                "external_id": "AI-001",
                "name": "Support Copilot",
                "cloud": "azure",
                "account_ref": "sub-reg-001",
                "owner": "alice@acme.com",
                "team": "cx-ai",
                "declared_status": "approved",
            },
            {
                "external_id": "AI-002",
                "name": "Fraud Scorer",
                "cloud": "aws",
                "account_ref": "111122223333",
                "owner": "bob@acme.com",
                "declared_status": "active",
            },
            {
                "external_id": "AI-BAD",
                "name": "   ",
                "cloud": "azure",
            },
        ],
        actor="importer-1",
        reference_now=t1,
    )

    batch_id = preview["batch_id"]
    assert preview["status"] == "preview"
    assert preview["source"] == "csv:ai-register.csv"
    assert preview["filename"] == "ai-register.csv"
    assert preview["format"] == "csv"
    assert preview["row_count"] == 3
    assert preview["accepted_count"] == 2
    assert preview["rejected_count"] == 1
    assert preview["created_at"] == t1.isoformat()
    assert preview["committed_at"] == ""
    assert preview["rolled_back_at"] == ""
    assert preview["actor"] == "importer-1"

    # Preview rows are stored inactive so commit needs no re-upload
    assert [e["name"] for e in preview["entries"]] == ["Support Copilot", "Fraud Scorer"]
    assert store.list_entries(active_only=True) == []
    inactive_entries = store.list_entries(active_only=False)
    assert len(inactive_entries) == 2
    assert all(e["active"] is False and e["batch_id"] == batch_id for e in inactive_entries)
    assert [e["name"] for e in inactive_entries] == ["Fraud Scorer", "Support Copilot"]

    # Commit activates preview entries
    committed = store.commit_batch(batch_id, actor="admin-1", reference_now=t2)
    assert committed["batch_id"] == batch_id
    assert committed["status"] == "committed"
    assert committed["accepted_count"] == 2
    assert committed["committed_at"] == t2.isoformat()

    active_entries = store.list_entries(active_only=True)
    assert len(active_entries) == 2
    assert all(e["active"] is True for e in active_entries)
    by_name = {e["name"]: e for e in active_entries}
    e1_id, e2_id = by_name["Support Copilot"]["entry_id"], by_name["Fraud Scorer"]["entry_id"]
    fetched = store.get_entry(e1_id)
    assert fetched is not None
    assert fetched["name"] == "Support Copilot"
    assert fetched["owner"] == "alice@acme.com"

    # Save auto, confirmed, and rejected links before rollback
    store.save_auto_links(
        {e1_id: {"asset_id": "azure:sub-reg-001:support-copilot", "tier": 2}},
        batch_id=batch_id,
        reference_now=t2,
    )
    store.confirm_link(e2_id, "aws:111122223333:fraud-scorer", actor="reviewer-1", reference_now=t2)
    store.reject_link(e1_id, "azure:sub-reg-001:wrong-app", actor="reviewer-1", reference_now=t2)

    # Rollback deactivates entries, drops auto links from batch, keeps confirmed & rejected links
    rolled_back = store.rollback_batch(batch_id, actor="admin-2", reference_now=t3)
    assert rolled_back["batch_id"] == batch_id
    assert rolled_back["status"] == "rolled_back"
    assert rolled_back["deactivated_count"] == 2
    assert rolled_back["rolled_back_at"] == t3.isoformat()

    assert store.list_entries(active_only=True) == []
    assert len(store.list_entries(active_only=False)) == 2
    assert all(e["active"] is False for e in store.list_entries(active_only=False))

    # Confirmed and rejected links survive rollback; auto link from rolled-back batch is gone
    assert store.confirmed_links() == {e2_id: "aws:111122223333:fraud-scorer"}
    assert store.rejected_pairs() == {(e1_id, "azure:sub-reg-001:wrong-app")}
    assert store.list_links(link_type="auto") == []

    # Batches list reflects final state
    batches = store.list_batches()
    assert len(batches) == 1
    assert batches[0]["batch_id"] == batch_id
    assert batches[0]["status"] == "rolled_back"
    assert batches[0]["row_count"] == 3
    assert batches[0]["accepted_count"] == 2
    assert batches[0]["rejected_count"] == 1

    # Audit log is append-only with monotonic seq and covers every mutation
    audit_rows = store.list_audit()
    assert [r["event_type"] for r in audit_rows] == [
        "import_preview",
        "import_commit",
        "link_confirm",
        "link_reject",
        "import_rollback",
    ]
    assert [r["seq"] for r in audit_rows] == [1, 2, 3, 4, 5]
    assert audit_rows[0]["actor"] == "importer-1"
    assert audit_rows[1]["actor"] == "admin-1"
    assert audit_rows[4]["actor"] == "admin-2"
    assert json.loads(audit_rows[4]["detail_json"])["deactivated_count"] == 2


# ---------------------------------------------------------------------------
# 2. StateConflictError (409) & KeyError (404) guards
# ---------------------------------------------------------------------------


def test_batch_state_conflicts_and_unknown_ids(tmp_path: Path) -> None:
    _reg, store = _make_stores(tmp_path, "conflicts.sqlite3")

    preview = store.create_preview_batch(
        source="json:reg.json",
        filename="reg.json",
        fmt="json",
        rows=[{"name": "Only Entry", "cloud": "azure"}],
        actor="tester",
        reference_now=T0,
    )
    bid = preview["batch_id"]

    # Rollback of a preview batch raises StateConflictError
    with pytest.raises(StateConflictError):
        store.rollback_batch(bid, actor="admin", reference_now=T0)

    # First commit succeeds; double commit raises StateConflictError
    store.commit_batch(bid, actor="admin", reference_now=T0)
    with pytest.raises(StateConflictError):
        store.commit_batch(bid, actor="admin", reference_now=T0)

    # First rollback succeeds; double rollback and re-commit both raise StateConflictError
    store.rollback_batch(bid, actor="admin", reference_now=T0)
    with pytest.raises(StateConflictError):
        store.rollback_batch(bid, actor="admin", reference_now=T0)
    with pytest.raises(StateConflictError):
        store.commit_batch(bid, actor="admin", reference_now=T0)

    # Unknown IDs raise KeyError
    with pytest.raises(KeyError):
        store.commit_batch("nonexistent-batch", actor="admin", reference_now=T0)
    with pytest.raises(KeyError):
        store.rollback_batch("nonexistent-batch", actor="admin", reference_now=T0)
    with pytest.raises(KeyError):
        store.confirm_link("nonexistent-entry", "azure:sub:wl", actor="admin", reference_now=T0)
    with pytest.raises(KeyError):
        store.reject_link("nonexistent-entry", "azure:sub:wl", actor="admin", reference_now=T0)
    assert store.get_entry("nonexistent-entry") is None


# ---------------------------------------------------------------------------
# 3. Manual entries, sanitization, and validation
# ---------------------------------------------------------------------------


def test_add_manual_entry_sanitization_and_validation(tmp_path: Path) -> None:
    _reg, store = _make_stores(tmp_path, "manual.sqlite3")

    with pytest.raises(ValueError, match="name"):
        store.add_manual_entry({"name": "  \x00\n\t  ", "platform": "ChatGPT"}, actor="alice", reference_now=T0)

    long_purpose = "P" * 2500
    long_owner = "o" * 600
    entry = store.add_manual_entry(
        {
            "name": "  ChatGPT\x07 Enterprise  ",
            "platform": "OpenAI\x00",
            "cloud": "",
            "owner": long_owner,
            "business_purpose": long_purpose,
            "declared_status": "APPROVED",
        },
        actor="alice",
        reference_now=T0,
    )

    assert len(entry["entry_id"]) == 32
    assert entry["source"] == "manual"
    assert entry["batch_id"] == ""
    assert entry["active"] is True
    assert entry["name"] == "ChatGPT Enterprise"
    assert entry["platform"] == "OpenAI"
    assert len(entry["owner"]) == 512
    assert len(entry["business_purpose"]) == 2000
    assert entry["declared_status"] == "approved"

    audit_rows = store.list_audit()
    assert len(audit_rows) == 1
    assert audit_rows[0]["event_type"] == "entry_add"
    assert audit_rows[0]["entry_id"] == entry["entry_id"]


# ---------------------------------------------------------------------------
# 4. Links uniqueness, auto preservation, and cross-batch rollback isolation
# ---------------------------------------------------------------------------


def test_links_uniqueness_and_rollback_preserves_confirmed_and_other_batches(tmp_path: Path) -> None:
    reg, store = _make_stores(tmp_path, "links.sqlite3")

    b1 = store.create_preview_batch(
        source="csv:b1.csv",
        filename="b1.csv",
        fmt="csv",
        rows=[{"name": "App One", "cloud": "azure"}, {"name": "App Two", "cloud": "azure"}],
        actor="a",
        reference_now=T0,
    )
    store.commit_batch(b1["batch_id"], actor="a", reference_now=T0)
    b1_entries = store.list_entries(active_only=True, batch_id=b1["batch_id"])
    e1, e2 = b1_entries[0]["entry_id"], b1_entries[1]["entry_id"]

    b2 = store.create_preview_batch(
        source="csv:b2.csv",
        filename="b2.csv",
        fmt="csv",
        rows=[{"name": "App Three", "cloud": "aws"}],
        actor="b",
        reference_now=T0,
    )
    store.commit_batch(b2["batch_id"], actor="b", reference_now=T0)
    e3 = store.list_entries(active_only=True, batch_id=b2["batch_id"])[0]["entry_id"]

    # Confirm (e1, a1) and reject (e2, a2)
    store.confirm_link(e1, "azure:sub:a1", actor="rev", reference_now=T0)
    store.reject_link(e2, "azure:sub:a2", actor="rev", reference_now=T0)

    # save_auto_links must NOT overwrite confirmed or rejected links, and handles batch_id=None
    store.save_auto_links(
        {
            e1: {"asset_id": "azure:sub:a1", "tier": 3},
            e2: {"asset_id": "azure:sub:a2", "tier": 2},
            e3: {"asset_id": "aws:111:a3", "tier": 1},
        },
        batch_id=None,
        reference_now=T0,
    )
    # Also save an auto link for e2 -> different asset a2_alt with batch_id=None
    store.save_auto_links({e2: {"asset_id": "azure:sub:a2_alt", "tier": 2}}, batch_id=None, reference_now=T0)

    assert store.confirmed_links() == {e1: "azure:sub:a1"}
    assert store.rejected_pairs() == {(e2, "azure:sub:a2")}

    # Confirming the same pair again stays unique (no duplicate rows in registry_links)
    store.confirm_link(e1, "azure:sub:a1", actor="rev2", reference_now=T0 + timedelta(minutes=1))
    with sqlite3.connect(reg.db_path) as conn:
        cnt = conn.execute(
            "SELECT COUNT(*) FROM registry_links WHERE entry_id = ? AND asset_id = ?",
            (e1, "azure:sub:a1"),
        ).fetchone()[0]
    assert cnt == 1

    # Rollback b1 removes e2's auto link (even though saved with batch_id=None),
    # keeps e1's confirmed link and e2's rejected link, and keeps b2's e3 auto link!
    store.rollback_batch(b1["batch_id"], actor="admin", reference_now=T0 + timedelta(minutes=2))
    assert store.confirmed_links() == {e1: "azure:sub:a1"}
    assert store.rejected_pairs() == {(e2, "azure:sub:a2")}
    remaining_auto = store.list_links(link_type="auto")
    assert len(remaining_auto) == 1
    assert remaining_auto[0]["entry_id"] == e3
    assert remaining_auto[0]["asset_id"] == "aws:111:a3"

    # Flipping a confirmed pair to rejected on an active entry updates the unique row cleanly
    store.confirm_link(e3, "aws:111:a3", actor="rev3", reference_now=T0 + timedelta(minutes=3))
    assert store.confirmed_links()[e3] == "aws:111:a3"
    store.reject_link(e3, "aws:111:a3", actor="rev3", reference_now=T0 + timedelta(minutes=4))
    assert e3 not in store.confirmed_links()
    assert (e3, "aws:111:a3") in store.rejected_pairs()


# ---------------------------------------------------------------------------
# 5. Distinct-scan absence persistence
# ---------------------------------------------------------------------------


def test_distinct_scan_absence_persistence(tmp_path: Path) -> None:
    db_path = tmp_path / "absence.sqlite3"
    reg = AIRegistryStore(db_path=db_path)
    store = DeclaredRegistryStore(reg)

    e1 = store.add_manual_entry({"name": "Tracked Model", "cloud": "azure"}, actor="ops", reference_now=T0)
    eid = e1["entry_id"]

    # Initial state
    initial = store.absence()
    assert initial[eid] == {
        "last_matched_at": "",
        "missed_scans": 0,
        "first_missed_at": "",
        "last_counted_scan_at": "",
    }

    scan1 = T0.isoformat()
    scan2 = (T0 + timedelta(days=8)).isoformat()
    scan3 = (T0 + timedelta(days=9)).isoformat()

    # First missed scan
    store.save_absence(
        {
            eid: {
                "last_matched_at": "",
                "missed_scans": 1,
                "first_missed_at": scan1,
                "last_counted_scan_at": scan1,
            }
        }
    )
    assert store.absence()[eid]["missed_scans"] == 1
    assert store.absence()[eid]["last_counted_scan_at"] == scan1

    # Second distinct scan persists missed_scans=2 while preserving first_missed_at
    store.save_absence(
        {
            eid: {
                "last_matched_at": "",
                "missed_scans": 2,
                "first_missed_at": scan1,
                "last_counted_scan_at": scan2,
            }
        }
    )

    # Reopen store from disk to verify persistence
    reopened = DeclaredRegistryStore(AIRegistryStore(db_path=db_path))
    persisted = reopened.absence()[eid]
    assert persisted == {
        "last_matched_at": "",
        "missed_scans": 2,
        "first_missed_at": scan1,
        "last_counted_scan_at": scan2,
    }

    # Re-matched on scan 3 resets missed_scans and first_missed_at
    reopened.save_absence(
        {
            eid: {
                "last_matched_at": scan3,
                "missed_scans": 0,
                "first_missed_at": "",
                "last_counted_scan_at": scan3,
            }
        }
    )
    assert reopened.absence()[eid] == {
        "last_matched_at": scan3,
        "missed_scans": 0,
        "first_missed_at": "",
        "last_counted_scan_at": scan3,
    }


# ---------------------------------------------------------------------------
# 6. Audit UNIQUE(seq) conflict retry
# ---------------------------------------------------------------------------


def test_audit_seq_unique_retry_on_conflict(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = tmp_path / "audit_retry.sqlite3"
    reg = AIRegistryStore(db_path=db_path)
    store = DeclaredRegistryStore(reg)

    real_open = registry_store.open_db_connection
    phase = {"mode": "cross_conn"}
    cross_conn_injected = {"done": False}
    savepoint_injected = {"done": False}

    class _RacingAuditConn:
        def __init__(self, inner: sqlite3.Connection) -> None:
            self._inner = inner

        def __enter__(self):
            self._inner.__enter__()
            return self

        def __exit__(self, exc_type, exc, tb):
            return self._inner.__exit__(exc_type, exc, tb)

        def commit(self) -> None:
            self._inner.commit()

        def execute(self, sql: str, params=()):
            norm = " ".join(sql.split()).lower()
            # Race 1 (two real SQLite connections): another writer claims seq=1 after MAX(seq) read
            if (
                phase["mode"] == "cross_conn"
                and not cross_conn_injected["done"]
                and "select coalesce(max(seq), 0)" in norm
            ):
                res = self._inner.execute(sql, params)
                rows = res.fetchall()
                cross_conn_injected["done"] = True
                with sqlite3.connect(db_path) as other:
                    other.execute(
                        "INSERT INTO registry_audit "
                        "(event_id, seq, at, actor, event_type, batch_id, entry_id, asset_id, detail_json) "
                        "VALUES ('raced-ev-1', 1, ?, 'other-worker', 'entry_add', '', 'other-e', '', '{}')",
                        (T0.isoformat(),),
                    )
                    other.commit()

                class _StaticCur:
                    def fetchone(self):
                        return rows[0] if rows else None

                return _StaticCur()

            # Race 2 (inside an open write transaction): savepoint rollback preserves outer entry insert
            if (
                phase["mode"] == "savepoint"
                and not savepoint_injected["done"]
                and norm.startswith("savepoint sp_registry_audit_0")
            ):
                savepoint_injected["done"] = True
                self._inner.execute(
                    "INSERT INTO registry_audit "
                    "(event_id, seq, at, actor, event_type, batch_id, entry_id, asset_id, detail_json) "
                    "VALUES ('raced-ev-3', 3, ?, 'other-pg-tx', 'entry_add', '', 'other-e2', '', '{}')",
                    (T0.isoformat(),),
                )
            return self._inner.execute(sql, params)

        def __getattr__(self, name: str):
            return getattr(self._inner, name)

    monkeypatch.setattr(
        registry_store,
        "open_db_connection",
        lambda backend, **kw: _RacingAuditConn(real_open(backend, **kw)),
    )

    # Race 1: direct audit() collides with seq=1 from a second connection and retries to seq=2
    ev = store.audit("entry_add", actor="alice", entry_id="manual-1", reference_now=T0)
    assert cross_conn_injected["done"] is True
    assert ev["seq"] == 2

    # Race 2: add_manual_entry() collides with seq=3 inside outer tx, rolls back only savepoint, retries to seq=4
    phase["mode"] = "savepoint"
    entry = store.add_manual_entry({"name": "Raced Entry", "cloud": "azure"}, actor="alice", reference_now=T0)
    assert savepoint_injected["done"] is True
    assert entry["active"] is True

    monkeypatch.setattr(registry_store, "open_db_connection", real_open)
    assert store.get_entry(entry["entry_id"]) is not None
    rows = store.list_audit()
    assert [r["seq"] for r in rows] == [1, 2, 3, 4]
    assert rows[0]["event_id"] == "raced-ev-1"
    assert rows[1]["entry_id"] == "manual-1"
    assert rows[2]["event_id"] == "raced-ev-3"
    assert rows[3]["entry_id"] == entry["entry_id"]


# ---------------------------------------------------------------------------
# 7. Unknown keys NEVER stored in ANY table (raw SQL inspection)
# ---------------------------------------------------------------------------


def test_unknown_keys_never_stored_in_any_table(tmp_path: Path) -> None:
    reg, store = _make_stores(tmp_path, "no_unknown_keys.sqlite3")

    preview_row = {
        "name": "Customer Bot",
        "cloud": "azure",
        "owner": "alice@acme.com",
        "system_prompt": "TOP_SECRET_PROMPT_DO_NOT_PERSIST",
        "api_secret": "sk-live-secret-9999",
    }
    preview_row_copy = dict(preview_row)

    manual_row = {
        "name": "Manual Tool",
        "platform": "Claude Enterprise",
        "system_prompt": "ANOTHER_SECRET_SYSTEM_PROMPT",
        "private_notes": "CONFIDENTIAL_VALUE",
    }
    manual_row_copy = dict(manual_row)

    batch = store.create_preview_batch(
        source="csv:sheet.csv",
        filename="sheet.csv",
        fmt="csv",
        rows=[preview_row],
        actor="importer",
        reference_now=T0,
    )
    store.commit_batch(batch["batch_id"], actor="admin", reference_now=T0)
    manual = store.add_manual_entry(manual_row, actor="admin", reference_now=T0)

    # Caller dicts must not have been mutated
    assert preview_row == preview_row_copy
    assert manual_row == manual_row_copy

    eid = store.list_entries(active_only=True, batch_id=batch["batch_id"])[0]["entry_id"]
    store.save_auto_links(
        {eid: {"asset_id": "azure:sub:bot", "tier": 1, "system_prompt": "LINK_SECRET"}},
        batch_id=batch["batch_id"],
        reference_now=T0,
    )
    store.save_absence(
        {
            manual["entry_id"]: {
                "last_matched_at": "",
                "missed_scans": 1,
                "first_missed_at": T0.isoformat(),
                "last_counted_scan_at": T0.isoformat(),
                "system_prompt": "ABSENCE_SECRET",
            }
        }
    )
    store.rollback_batch(batch["batch_id"], actor="admin", reference_now=T0)

    forbidden = (
        "system_prompt",
        "TOP_SECRET_PROMPT_DO_NOT_PERSIST",
        "ANOTHER_SECRET_SYSTEM_PROMPT",
        "LINK_SECRET",
        "ABSENCE_SECRET",
        "api_secret",
        "sk-live-secret-9999",
        "private_notes",
        "CONFIDENTIAL_VALUE",
    )

    with sqlite3.connect(reg.db_path) as conn:
        tables = [
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
        ]
        assert {"registry_entries", "registry_import_batches", "registry_links", "registry_audit"} <= set(tables)
        for table in tables:
            cols = [r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()]
            for col in cols:
                for token in forbidden:
                    assert token not in col, f"Forbidden token {token!r} found in column {table}.{col}"
            raw_rows = conn.execute(f"SELECT * FROM {table}").fetchall()
            for raw_row in raw_rows:
                for cell in raw_row:
                    text = str(cell) if cell is not None else ""
                    for token in forbidden:
                        assert token not in text, f"Forbidden token {token!r} found in {table}: {text!r}"


# ---------------------------------------------------------------------------
# 8. Governance effects in AIRegistryStore.reconcile_posture
# ---------------------------------------------------------------------------


def test_governance_declared_approved_rejected_and_retired(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Strict mode: cloud owner tags alone do NOT register; registry evidence + owner DOES.
    monkeypatch.setenv("AISPM_OWNER_TAG_REGISTERS", "false")
    db_path = tmp_path / "gov_effects.sqlite3"
    reg = AIRegistryStore(db_path=db_path)

    w_approved = _make_workload("wl-approved", tags={})
    w_rejected = _make_workload("wl-rejected", tags={"Owner": "tag-owner@acme.com"})
    w_retired = _make_workload("wl-retired", tags={}, call_count_24h=42)
    summary = _make_summary([w_approved, w_rejected, w_retired], scanned_at=T0)

    declared_by_asset = {
        "azure:sub-reg-001:wl-approved": {
            "source": "csv:ai-register.csv",
            "owner": "reg-owner@acme.com",
            "team": "platform-ai",
            "declared_status": "approved",
        },
        "azure:sub-reg-001:wl-rejected": {
            "source": "csv:ai-register.csv",
            "owner": "",
            "declared_status": "rejected",
        },
        "azure:sub-reg-001:wl-retired": {
            "source": "csv:ai-register.csv",
            "owner": "ret-owner@acme.com",
            "declared_status": "retired",
        },
    }

    recs = {
        r.workload_id: r
        for r in reg.reconcile_posture(
            summary,
            reference_now=T0,
            root_dir=tmp_path,
            declared_by_asset=declared_by_asset,
        )
    }

    # Approved + owner -> REGISTERED with owner_source="registry" and registry:<source> evidence
    rec_app = recs["wl-approved"]
    assert rec_app.governance_state == "REGISTERED"
    assert rec_app.validation_status == "APPROVED_AI"
    assert rec_app.owner == "reg-owner@acme.com"
    assert rec_app.team == "platform-ai"
    assert rec_app.owner_source == "registry"
    assert "registry:csv:ai-register.csv" in rec_app.registry_evidence
    assert rec_app.is_sla_overdue is False

    # Rejected -> REJECTED even when cloud tag owner exists; triage_action stays PENDING_TRIAGE
    rec_rej = recs["wl-rejected"]
    assert rec_rej.governance_state == "REJECTED"
    assert rec_rej.validation_status == "REJECTED_AI"
    assert rec_rej.triage_action == "PENDING_TRIAGE"
    assert rec_rej.is_sla_overdue is False
    assert rec_rej.hours_unassigned == 0.0

    # Retired -> RETIRED with retired_with_active_traffic=True; triage_action stays PENDING_TRIAGE
    rec_ret = recs["wl-retired"]
    assert rec_ret.governance_state == "RETIRED"
    assert rec_ret.validation_status == "RETIRED"
    assert rec_ret.triage_action == "PENDING_TRIAGE"
    assert rec_ret.retired_with_active_traffic is True
    assert rec_ret.is_sla_overdue is False

    # Reopening AIRegistryStore must NOT promote declared-retired into manual triage_action='RETIRE'
    reopened = AIRegistryStore(db_path=db_path)
    ret_after_restart = reopened.get_record("wl-retired", reference_now=T0 + timedelta(hours=100))
    assert ret_after_restart is not None
    assert ret_after_restart.governance_state == "RETIRED"
    assert ret_after_restart.triage_action == "PENDING_TRIAGE"

    rej_after_restart = reopened.get_record("wl-rejected", reference_now=T0 + timedelta(hours=100))
    assert rej_after_restart is not None
    assert rej_after_restart.governance_state == "REJECTED"
    assert rej_after_restart.triage_action == "PENDING_TRIAGE"


def test_governance_precedence_triage_beats_registry_beats_tags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AISPM_OWNER_TAG_REGISTERS", raising=False)
    reg = AIRegistryStore(db_path=tmp_path / "precedence.sqlite3")

    w_truvan_reject = _make_workload("wl-truvan-reject", tags={})
    w_truvan_owner = _make_workload("wl-truvan-owner", tags={})
    w_tag_vs_reg = _make_workload("wl-tag-vs-reg", tags={"Owner": "tag-owner@acme.com"})
    summary = _make_summary([w_truvan_reject, w_truvan_owner, w_tag_vs_reg], scanned_at=T0)

    # First reconcile establishes records
    reg.reconcile_posture(summary, reference_now=T0, root_dir=tmp_path)

    # Truvan triage: REJECT on wl-truvan-reject, ASSIGN_OWNER on wl-truvan-owner
    reg.apply_triage(
        "wl-truvan-reject",
        RegistryTriageRequest(action="REJECT", notes="Denied in Truvan"),
        summary,
        reference_now=T0 + timedelta(hours=1),
        root_dir=tmp_path,
    )
    reg.apply_triage(
        "wl-truvan-owner",
        RegistryTriageRequest(action="ASSIGN_OWNER", owner="triage-owner@acme.com", team="sec"),
        summary,
        reference_now=T0 + timedelta(hours=1),
        root_dir=tmp_path,
    )

    # Import declares: approved+owner on wl-truvan-reject; rejected+other owner on wl-truvan-owner;
    # approved+registry owner on wl-tag-vs-reg (which also has a cloud tag owner)
    declared = {
        "azure:sub-reg-001:wl-truvan-reject": {
            "source": "csv:grc.csv",
            "owner": "reg-owner@acme.com",
            "declared_status": "approved",
        },
        "azure:sub-reg-001:wl-truvan-owner": {
            "source": "csv:grc.csv",
            "owner": "reg-owner@acme.com",
            "declared_status": "rejected",
        },
        "azure:sub-reg-001:wl-tag-vs-reg": {
            "source": "csv:grc.csv",
            "owner": "reg-owner@acme.com",
            "declared_status": "approved",
        },
    }
    recs = {
        r.workload_id: r
        for r in reg.reconcile_posture(
            summary,
            reference_now=T0 + timedelta(hours=2),
            root_dir=tmp_path,
            declared_by_asset=declared,
        )
    }

    # Truvan REJECT beats declared approved
    assert recs["wl-truvan-reject"].governance_state == "REJECTED"
    assert recs["wl-truvan-reject"].validation_status == "REJECTED_AI"

    # Truvan ASSIGN_OWNER owner beats registry owner AND beats declared rejected (accountability without auto-approval)
    assert recs["wl-truvan-owner"].owner == "triage-owner@acme.com"
    assert recs["wl-truvan-owner"].owner_source == "triage"
    assert recs["wl-truvan-owner"].governance_state == "UNREGISTERED_IN_GRACE"
    assert recs["wl-truvan-owner"].validation_status == "PENDING_REVIEW"

    # Imported registry owner beats cloud tag owner
    assert recs["wl-tag-vs-reg"].owner == "reg-owner@acme.com"
    assert recs["wl-tag-vs-reg"].owner_source == "registry"
    assert "registry:csv:grc.csv" in recs["wl-tag-vs-reg"].registry_evidence

    # Later import replacing registry owner updates it cleanly
    recs2 = {
        r.workload_id: r
        for r in reg.reconcile_posture(
            summary,
            reference_now=T0 + timedelta(hours=3),
            root_dir=tmp_path,
            declared_by_asset={
                "azure:sub-reg-001:wl-tag-vs-reg": {
                    "source": "csv:grc-v2.csv",
                    "owner": "new-reg-owner@acme.com",
                    "declared_status": "approved",
                }
            },
        )
    }
    assert recs2["wl-tag-vs-reg"].owner == "new-reg-owner@acme.com"
    assert recs2["wl-tag-vs-reg"].owner_source == "registry"
    assert recs2["wl-tag-vs-reg"].registry_evidence == ["registry:csv:grc-v2.csv"]


def test_governance_rollback_clears_registry_and_restarts_grace_while_none_keeps_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AISPM_OWNER_TAG_REGISTERS", "false")
    reg = AIRegistryStore(db_path=tmp_path / "rollback_gov.sqlite3")

    w_owned = _make_workload("wl-reg-owned", tags={})
    w_rej = _make_workload("wl-reg-rejected", tags={})
    summary = _make_summary([w_owned, w_rej], scanned_at=T0)

    # 1. Reconcile WITH imported entries at T0
    r1 = {
        r.workload_id: r
        for r in reg.reconcile_posture(
            summary,
            reference_now=T0,
            root_dir=tmp_path,
            declared_by_asset={
                "azure:sub-reg-001:wl-reg-owned": {
                    "source": "csv:reg.csv",
                    "owner": "reg-owner@acme.com",
                    "declared_status": "approved",
                },
                "azure:sub-reg-001:wl-reg-rejected": {
                    "source": "csv:reg.csv",
                    "owner": "",
                    "declared_status": "rejected",
                },
            },
        )
    }
    assert r1["wl-reg-owned"].governance_state == "REGISTERED"
    assert r1["wl-reg-owned"].owner == "reg-owner@acme.com"
    assert r1["wl-reg-owned"].owner_source == "registry"
    assert r1["wl-reg-rejected"].governance_state == "REJECTED"

    # 2. Reconcile at T0 + 100h with declared_by_asset=None -> keeps stored registry owner/evidence/rejected!
    t_none = T0 + timedelta(hours=100)
    r_none = {
        r.workload_id: r
        for r in reg.reconcile_posture(
            summary,
            reference_now=t_none,
            root_dir=tmp_path,
            declared_by_asset=None,
        )
    }
    assert r_none["wl-reg-owned"].governance_state == "REGISTERED"
    assert r_none["wl-reg-owned"].owner == "reg-owner@acme.com"
    assert r_none["wl-reg-owned"].owner_source == "registry"
    assert "registry:csv:reg.csv" in r_none["wl-reg-owned"].registry_evidence
    assert r_none["wl-reg-owned"].is_sla_overdue is False
    assert r_none["wl-reg-rejected"].governance_state == "REJECTED"

    # 3. Rollback / unlink: declared_by_asset={} supplied at T0 + 100h -> clears registry state & restarts grace
    r_rb = {
        r.workload_id: r
        for r in reg.reconcile_posture(
            summary,
            reference_now=t_none,
            root_dir=tmp_path,
            declared_by_asset={},
        )
    }
    assert r_rb["wl-reg-owned"].owner is None
    assert r_rb["wl-reg-owned"].owner_source == ""
    assert r_rb["wl-reg-owned"].registry_evidence == []
    assert r_rb["wl-reg-owned"].grace_started_at == t_none.isoformat()
    assert r_rb["wl-reg-owned"].grace_ends_at == (t_none + timedelta(hours=72)).isoformat()
    assert r_rb["wl-reg-owned"].governance_state == "UNREGISTERED_IN_GRACE"
    assert r_rb["wl-reg-owned"].grace_reason == "NO_OWNER"
    assert r_rb["wl-reg-owned"].is_sla_overdue is False

    assert r_rb["wl-reg-rejected"].governance_state == "UNREGISTERED_IN_GRACE"
    assert r_rb["wl-reg-rejected"].grace_started_at == t_none.isoformat()
    assert r_rb["wl-reg-rejected"].is_sla_overdue is False

    # 4. 73h after rollback, grace expires to SHADOW
    r_exp = {
        r.workload_id: r
        for r in reg.reconcile_posture(
            summary,
            reference_now=t_none + timedelta(hours=73),
            root_dir=tmp_path,
            declared_by_asset={},
        )
    }
    assert r_exp["wl-reg-owned"].governance_state == "SHADOW"
    assert r_exp["wl-reg-owned"].shadow_reason == "SLA_EXPIRED_NO_OWNER"
    assert r_exp["wl-reg-owned"].is_sla_overdue is True
    assert r_exp["wl-reg-rejected"].governance_state == "SHADOW"
    assert r_exp["wl-reg-rejected"].is_sla_overdue is True


def test_governance_edge_cases_all_triage_actions_tag_fallback_and_owner_promotion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AISPM_OWNER_TAG_REGISTERS", "false")
    reg = AIRegistryStore(db_path=tmp_path / "edge_gov.sqlite3")

    w_approve = _make_workload("wl-triage-approve", tags={})
    w_retire = _make_workload("wl-triage-retire", tags={})
    w_flag = _make_workload("wl-triage-flag", tags={})
    w_no_owner = _make_workload("wl-decl-no-owner", tags={})
    w_tag_fb = _make_workload("wl-tag-fallback", tags={"Owner": "tag@acme.com"})
    w_promote = _make_workload("wl-promote-reg", tags={})
    summary = _make_summary([w_approve, w_retire, w_flag, w_no_owner, w_tag_fb, w_promote], scanned_at=T0)

    reg.reconcile_posture(summary, reference_now=T0, root_dir=tmp_path)
    reg.apply_triage(
        "wl-triage-approve",
        RegistryTriageRequest(action="APPROVE", owner="sec@acme.com"),
        summary,
        reference_now=T0,
        root_dir=tmp_path,
    )
    reg.apply_triage(
        "wl-triage-retire",
        RegistryTriageRequest(action="RETIRE"),
        summary,
        reference_now=T0,
        root_dir=tmp_path,
    )
    reg.apply_triage(
        "wl-triage-flag",
        RegistryTriageRequest(action="FLAG_SHADOW"),
        summary,
        reference_now=T0,
        root_dir=tmp_path,
    )

    recs = {
        r.workload_id: r
        for r in reg.reconcile_posture(
            summary,
            reference_now=T0 + timedelta(hours=1),
            root_dir=tmp_path,
            declared_by_asset={
                "azure:sub-reg-001:wl-triage-approve": {
                    "source": "csv:r.csv",
                    "declared_status": "rejected",
                },
                "azure:sub-reg-001:wl-triage-retire": {
                    "source": "csv:r.csv",
                    "owner": "reg@acme.com",
                    "declared_status": "approved",
                },
                "azure:sub-reg-001:wl-triage-flag": {
                    "source": "csv:r.csv",
                    "owner": "reg@acme.com",
                    "declared_status": "approved",
                },
                "azure:sub-reg-001:wl-decl-no-owner": {
                    "source": "csv:r.csv",
                    "owner": "",
                    "declared_status": "approved",
                },
                "azure:sub-reg-001:wl-tag-fallback": {
                    "source": "csv:r.csv",
                    "owner": "reg@acme.com",
                    "declared_status": "approved",
                },
                "azure:sub-reg-001:wl-promote-reg": {
                    "source": "csv:r.csv",
                    "owner": "reg@acme.com",
                    "declared_status": "approved",
                },
            },
        )
    }

    # Truvan APPROVE / RETIRE / FLAG_SHADOW beat imported registry
    assert recs["wl-triage-approve"].governance_state == "REGISTERED"
    assert recs["wl-triage-retire"].governance_state == "RETIRED"
    assert recs["wl-triage-flag"].governance_state == "SHADOW"
    assert recs["wl-triage-flag"].shadow_reason == "MANUALLY_FLAGGED"

    # Declared approved without any owner stays in grace (NO_OWNER)
    assert recs["wl-decl-no-owner"].governance_state == "UNREGISTERED_IN_GRACE"
    assert recs["wl-decl-no-owner"].grace_reason == "NO_OWNER"
    assert "registry:csv:r.csv" in recs["wl-decl-no-owner"].registry_evidence

    # Approve reusing registry owner promotes owner_source to 'triage'
    promoted = reg.apply_triage(
        "wl-promote-reg",
        RegistryTriageRequest(action="APPROVE"),
        summary,
        reference_now=T0 + timedelta(hours=2),
        root_dir=tmp_path,
    )
    assert promoted.owner == "reg@acme.com"
    assert promoted.owner_source == "triage"

    # Rollback at T0 + 100h in strict mode:
    # - wl-tag-fallback falls back to cloud tag owner with fresh grace (AWAITING_REGISTRY)
    # - wl-promote-reg keeps promoted triage owner and stays REGISTERED
    t_rb = T0 + timedelta(hours=100)
    after_rb = {
        r.workload_id: r
        for r in reg.reconcile_posture(
            summary,
            reference_now=t_rb,
            root_dir=tmp_path,
            declared_by_asset={},
        )
    }
    assert after_rb["wl-tag-fallback"].owner == "tag@acme.com"
    assert after_rb["wl-tag-fallback"].owner_source == "tag"
    assert after_rb["wl-tag-fallback"].registry_evidence == []
    assert after_rb["wl-tag-fallback"].governance_state == "UNREGISTERED_IN_GRACE"
    assert after_rb["wl-tag-fallback"].grace_reason == "AWAITING_REGISTRY"
    assert after_rb["wl-tag-fallback"].grace_started_at == t_rb.isoformat()

    assert after_rb["wl-promote-reg"].owner == "reg@acme.com"
    assert after_rb["wl-promote-reg"].owner_source == "triage"
    assert after_rb["wl-promote-reg"].governance_state == "REGISTERED"


# ---------------------------------------------------------------------------
# 9. PostgreSQL backend compatibility (fake psycopg dict_row connection)
# ---------------------------------------------------------------------------


class _FakePgCursor:
    def __init__(self, rows: list[dict[str, Any]] | None = None, rowcount: int = 0) -> None:
        self._rows = rows or []
        self.rowcount = rowcount

    def fetchone(self) -> dict[str, Any] | None:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[dict[str, Any]]:
        return list(self._rows)


class _FakePgDeclaredConn:
    """In-memory SQLite-backed fake psycopg connection verifying PostgreSQL %s SQL & dict_row."""

    def __init__(self) -> None:
        self.executed: list[tuple[str, Any]] = []
        self._inner = sqlite3.connect(":memory:")
        self._inner.row_factory = sqlite3.Row

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def commit(self) -> None:
        self._inner.commit()

    def cursor(self):
        return self

    def executemany(self, sql: str, seq_of_params) -> _FakePgCursor:
        for params in seq_of_params:
            self.execute(sql, params)
        return _FakePgCursor()

    def execute(self, sql: str, params=None) -> _FakePgCursor:
        self.executed.append((sql, params))
        assert "?" not in sql, f"Untranslated SQLite placeholder sent to PostgreSQL: {sql}"
        norm = " ".join(sql.split()).lower()

        if "information_schema.columns" in norm:
            tbl = "registry_entries" if "registry_entries" in norm else "ai_registry"
            cols = self._inner.execute(f"PRAGMA table_info({tbl})").fetchall()
            return _FakePgCursor([{"column_name": r["name"]} for r in cols])

        if "information_schema.tables" in norm:
            tbl = self._inner.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'ai_workflow_events'"
            ).fetchone()
            return _FakePgCursor([{"table_name": tbl["name"]}] if tbl else [])

        if norm.startswith("alter table ") and "add column if not exists" in norm:
            # Translate PG IF NOT EXISTS clause for the in-memory SQLite engine
            sql = sql.replace("ADD COLUMN IF NOT EXISTS", "ADD COLUMN")

        sqlite_sql = sql.replace("%s", "?")
        cur = self._inner.execute(sqlite_sql, () if params is None else params)
        rows = [dict(r) for r in cur.fetchall()]
        return _FakePgCursor(rows, rowcount=cur.rowcount)


def test_postgres_declared_registry_store_round_trip(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_pg = _FakePgDeclaredConn()
    monkeypatch.setattr(
        registry_store,
        "open_db_connection",
        lambda backend, **_kw: fake_pg if backend == "postgresql" else None,
    )

    reg = AIRegistryStore(database_url="postgresql://aispm:pass@pg.example.com:5432/aispm")
    store = DeclaredRegistryStore(reg)
    assert reg.backend == "postgresql"
    assert store.backend == "postgresql"

    batch = store.create_preview_batch(
        source="csv:pg.csv",
        filename="pg.csv",
        fmt="csv",
        rows=[{"name": "PG Bot", "cloud": "azure", "owner": "pg-owner@acme.com", "declared_status": "approved"}],
        actor="pg-admin",
        reference_now=T0,
    )
    store.commit_batch(batch["batch_id"], actor="pg-admin", reference_now=T0)
    entries = store.list_entries(active_only=True)
    assert len(entries) == 1
    eid = entries[0]["entry_id"]

    store.confirm_link(eid, "azure:sub-reg-001:pg-bot", actor="pg-rev", reference_now=T0)
    assert store.confirmed_links() == {eid: "azure:sub-reg-001:pg-bot"}

    store.save_absence(
        {
            eid: {
                "last_matched_at": T0.isoformat(),
                "missed_scans": 0,
                "first_missed_at": "",
                "last_counted_scan_at": T0.isoformat(),
            }
        }
    )
    assert store.absence()[eid]["last_matched_at"] == T0.isoformat()

    # Reconcile posture against PostgreSQL with declared_by_asset
    w = _make_workload("pg-bot", tags={})
    recs = reg.reconcile_posture(
        _make_summary([w], scanned_at=T0),
        reference_now=T0,
        declared_by_asset={"azure:sub-reg-001:pg-bot": entries[0]},
    )
    assert len(recs) == 1
    assert recs[0].owner == "pg-owner@acme.com"
    assert recs[0].owner_source == "registry"
    assert recs[0].governance_state == "REGISTERED"

    rb = store.rollback_batch(batch["batch_id"], actor="pg-admin", reference_now=T0 + timedelta(minutes=5))
    assert rb["status"] == "rolled_back"
    assert rb["deactivated_count"] == 1
    assert store.confirmed_links() == {eid: "azure:sub-reg-001:pg-bot"}
    assert [r["event_type"] for r in store.list_audit()] == [
        "import_preview",
        "import_commit",
        "link_confirm",
        "import_rollback",
    ]
    # Confirm every statement sent to PostgreSQL had zero '?' placeholders
    assert len(fake_pg.executed) > 10
    assert all("?" not in sql for sql, _ in fake_pg.executed)


# ---------------------------------------------------------------------------
# 10. Evidence gating, atomic batch updates, parser envelopes, stale preview cleanup, active link guards
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("tag_registers_env", ["false", "true"])
def test_only_approved_status_adds_registry_evidence_in_strict_and_lenient_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tag_registers_env: str
) -> None:
    """Only declared_status='approved' adds registry:<source> evidence; other statuses apply owner only."""
    monkeypatch.setenv("AISPM_OWNER_TAG_REGISTERS", tag_registers_env)
    reg = AIRegistryStore(db_path=tmp_path / f"status_mode_{tag_registers_env}.sqlite3")

    non_approved = ("under_review", "planned", "active", "")
    workloads = [_make_workload(f"wl-{st or 'blank'}", tags={}) for st in non_approved]
    workloads.append(_make_workload("wl-approved", tags={}))
    workloads.append(_make_workload("wl-tag-and-review", tags={"Owner": "tag@acme.com"}))
    summary = _make_summary(workloads, scanned_at=T0)

    declared: dict[str, dict[str, Any]] = {
        f"azure:sub-reg-001:wl-{st or 'blank'}": {
            "source": "csv:r.csv",
            "owner": "o@x",
            "declared_status": st,
        }
        for st in non_approved
    }
    declared["azure:sub-reg-001:wl-approved"] = {
        "source": "csv:r.csv",
        "owner": "o@x",
        "declared_status": "approved",
    }
    declared["azure:sub-reg-001:wl-tag-and-review"] = {
        "source": "csv:r.csv",
        "owner": "o@x",
        "declared_status": "under_review",
    }

    early = {
        r.workload_id: r
        for r in reg.reconcile_posture(
            summary,
            reference_now=T0,
            root_dir=tmp_path,
            declared_by_asset=declared,
        )
    }

    for st in non_approved:
        wid = f"wl-{st or 'blank'}"
        rec = early[wid]
        assert rec.owner == "o@x", st
        assert rec.owner_source == "registry", st
        assert rec.registry_evidence == [], st
        assert rec.governance_state == "UNREGISTERED_IN_GRACE", st
        assert rec.grace_reason == "AWAITING_REGISTRY", st
        assert rec.validation_status == "PENDING_REVIEW", st
        assert rec.is_sla_overdue is False, st

    # Even in lenient mode, a registry owner does NOT count like a cloud tag owner: needs evidence
    rec_tag_rev = early["wl-tag-and-review"]
    assert rec_tag_rev.owner == "o@x"
    assert rec_tag_rev.owner_source == "registry"
    assert rec_tag_rev.registry_evidence == []
    assert rec_tag_rev.governance_state == "UNREGISTERED_IN_GRACE"
    assert rec_tag_rev.grace_reason == "AWAITING_REGISTRY"

    # Only declared_status == "approved" adds registry:<source> evidence and registers with owner
    rec_app = early["wl-approved"]
    assert rec_app.owner == "o@x"
    assert rec_app.owner_source == "registry"
    assert rec_app.registry_evidence == ["registry:csv:r.csv"]
    assert rec_app.governance_state == "REGISTERED"
    assert rec_app.validation_status == "APPROVED_AI"
    assert rec_app.is_sla_overdue is False

    # Past 72h grace, non-approved registry-owned records without evidence expire to SHADOW
    late = {
        r.workload_id: r
        for r in reg.reconcile_posture(
            summary,
            reference_now=T0 + timedelta(hours=73),
            root_dir=tmp_path,
            declared_by_asset=declared,
        )
    }
    for st in non_approved:
        wid = f"wl-{st or 'blank'}"
        rec = late[wid]
        assert rec.governance_state == "SHADOW", st
        assert rec.shadow_reason == "SLA_EXPIRED_UNREGISTERED", st
        assert rec.validation_status == "SHADOW_AI", st
        assert rec.is_sla_overdue is True, st
    assert late["wl-approved"].governance_state == "REGISTERED"


def test_concurrent_commit_and_rollback_atomic_update_prevents_duplicate_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Conditional UPDATE (... AND status = 'preview'|'committed') must reject concurrent races without audit."""
    db_path = tmp_path / "concurrent_batch.sqlite3"
    reg = AIRegistryStore(db_path=db_path)
    store = DeclaredRegistryStore(reg)

    b_commit = store.create_preview_batch(
        source="csv:c.csv",
        filename="c.csv",
        fmt="csv",
        rows=[{"name": "Concurrent Commit App", "cloud": "azure"}],
        actor="importer",
        reference_now=T0,
    )
    b_rollback = store.create_preview_batch(
        source="csv:r.csv",
        filename="r.csv",
        fmt="csv",
        rows=[{"name": "Concurrent Rollback App", "cloud": "azure"}],
        actor="importer",
        reference_now=T0,
    )
    store.commit_batch(b_rollback["batch_id"], actor="admin-init", reference_now=T0)
    audit_count_before_commit_race = len(store.list_audit())

    real_open = registry_store.open_db_connection
    race_cfg = {"active": True, "target_batch": b_commit["batch_id"], "flip_to": "committed", "fired": False}
    seen_update_sql: list[str] = []

    class _ConcurrentBatchConn:
        def __init__(self, inner: sqlite3.Connection) -> None:
            self._inner = inner

        def __enter__(self):
            self._inner.__enter__()
            return self

        def __exit__(self, exc_type, exc, tb):
            return self._inner.__exit__(exc_type, exc, tb)

        def commit(self) -> None:
            self._inner.commit()

        def execute(self, sql: str, params=()):
            norm = " ".join(sql.split()).lower()
            if norm.startswith("update registry_import_batches"):
                seen_update_sql.append(norm)
            if (
                race_cfg["active"]
                and not race_cfg["fired"]
                and "select * from registry_import_batches where batch_id =" in norm
            ):
                res = self._inner.execute(sql, params)
                rows = res.fetchall()
                race_cfg["fired"] = True
                # Simulate another worker committing/rolling back the batch before our UPDATE runs
                with sqlite3.connect(db_path) as other:
                    other.execute(
                        "UPDATE registry_import_batches SET status = ? WHERE batch_id = ?",
                        (race_cfg["flip_to"], race_cfg["target_batch"]),
                    )
                    other.commit()

                class _StaticCur:
                    def fetchone(self):
                        return rows[0] if rows else None

                return _StaticCur()
            return self._inner.execute(sql, params)

        def __getattr__(self, name: str):
            return getattr(self._inner, name)

    monkeypatch.setattr(
        registry_store,
        "open_db_connection",
        lambda backend, **kw: _ConcurrentBatchConn(real_open(backend, **kw)),
    )

    # Race 1: concurrent commit -> raises StateConflictError, writes NO duplicate audit row, leaves entries untouched
    with pytest.raises(StateConflictError):
        store.commit_batch(b_commit["batch_id"], actor="raced-admin", reference_now=T0 + timedelta(minutes=1))
    assert race_cfg["fired"] is True
    assert any("and status = 'preview'" in s for s in seen_update_sql)

    race_cfg["active"] = False
    assert len(store.list_audit()) == audit_count_before_commit_race
    assert store.list_entries(active_only=True, batch_id=b_commit["batch_id"]) == []

    # Race 2: concurrent rollback -> raises StateConflictError, writes NO duplicate audit row, leaves entries intact
    seen_update_sql.clear()
    audit_count_before_rb_race = len(store.list_audit())
    race_cfg.update(
        {"active": True, "target_batch": b_rollback["batch_id"], "flip_to": "rolled_back", "fired": False}
    )
    with pytest.raises(StateConflictError):
        store.rollback_batch(b_rollback["batch_id"], actor="raced-admin-2", reference_now=T0 + timedelta(minutes=2))
    assert race_cfg["fired"] is True
    assert any("and status = 'committed'" in s for s in seen_update_sql)

    race_cfg["active"] = False
    assert len(store.list_audit()) == audit_count_before_rb_race
    assert len(store.list_entries(active_only=True, batch_id=b_rollback["batch_id"])) == 1


def test_create_preview_batch_accepts_parser_envelopes_and_skips_error_rows(tmp_path: Path) -> None:
    """create_preview_batch must accept parser {row, entry, errors, warnings} rows and store only error-free rows."""
    reg, store = _make_stores(tmp_path, "parser_envelopes.sqlite3")

    parser_rows = [
        {
            "row": 1,
            "entry": {
                "external_id": "AI-001",
                "name": "Support Copilot",
                "cloud": "azure",
                "owner": "alice@acme.com",
                "declared_status": "approved",
            },
            "errors": [],
            "warnings": [],
        },
        {
            "row": 2,
            "entry": {
                "external_id": "AI-002",
                "name": "Warned App",
                "cloud": "aws",
                "declared_status": "",
            },
            "errors": [],
            "warnings": ["unrecognized declared_status 'experimental'"],
        },
        {
            "row": 3,
            "entry": {
                "external_id": "AI-001",
                "name": "Support Copilot",
                "cloud": "azure",
                "owner": "dup@acme.com",
            },
            "errors": ["duplicate external_id 'AI-001'"],
            "warnings": [],
        },
        {
            "row": 4,
            "entry": {"name": "", "cloud": "gcp"},
            "errors": ["missing required name"],
            "warnings": [],
        },
        {
            "row": 5,
            "entry": {
                "name": "Sanitized Bot",
                "cloud": "gcp",
                "system_prompt": "SECRET_PROMPT_ENVELOPE",
            },
            "errors": [],
            "warnings": [],
        },
    ]

    batch = store.create_preview_batch(
        source="csv:parsed.csv",
        filename="parsed.csv",
        fmt="csv",
        rows=parser_rows,
        actor="importer",
        reference_now=T0,
    )
    assert batch["row_count"] == 5
    assert batch["accepted_count"] == 3
    assert batch["rejected_count"] == 2
    assert [e["name"] for e in batch["entries"]] == ["Support Copilot", "Warned App", "Sanitized Bot"]

    stored = store.list_entries(active_only=False, batch_id=batch["batch_id"])
    assert len(stored) == 3
    assert {e["name"] for e in stored} == {"Support Copilot", "Warned App", "Sanitized Bot"}
    assert all(e["owner"] != "dup@acme.com" for e in stored)

    # Passing explicit row_count/rejected_count alongside full parser envelopes must not double-count
    batch_explicit = store.create_preview_batch(
        source="csv:parsed2.csv",
        filename="parsed2.csv",
        fmt="csv",
        rows=parser_rows,
        actor="importer",
        row_count=5,
        rejected_count=2,
        reference_now=T0,
    )
    assert batch_explicit["row_count"] == 5
    assert batch_explicit["accepted_count"] == 3
    assert batch_explicit["rejected_count"] == 2

    # Unknown keys inside parser envelopes must never be persisted in any table
    with sqlite3.connect(reg.db_path) as conn:
        for (tbl,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall():
            for row in conn.execute(f"SELECT * FROM {tbl}").fetchall():
                assert "SECRET_PROMPT_ENVELOPE" not in str(row)
                assert "system_prompt" not in str(row)


def test_purge_stale_previews_direct_and_on_new_preview(tmp_path: Path) -> None:
    """Abandoned previews > 24h old are purged along with inactive entries; audit and committed data stay."""
    _reg, store = _make_stores(tmp_path, "purge_previews.sqlite3")

    old_preview = store.create_preview_batch(
        source="csv:abandoned.csv",
        filename="abandoned.csv",
        fmt="csv",
        rows=[{"name": "Abandoned App", "cloud": "azure"}],
        actor="user1",
        reference_now=T0,
    )
    committed = store.create_preview_batch(
        source="csv:committed.csv",
        filename="committed.csv",
        fmt="csv",
        rows=[{"name": "Committed App", "cloud": "azure"}],
        actor="user1",
        reference_now=T0,
    )
    store.commit_batch(committed["batch_id"], actor="admin", reference_now=T0)

    rolled = store.create_preview_batch(
        source="csv:rolled.csv",
        filename="rolled.csv",
        fmt="csv",
        rows=[{"name": "Rolled App", "cloud": "azure"}],
        actor="user1",
        reference_now=T0,
    )
    store.commit_batch(rolled["batch_id"], actor="admin", reference_now=T0)
    store.rollback_batch(rolled["batch_id"], actor="admin", reference_now=T0)

    manual = store.add_manual_entry({"name": "Manual App", "platform": "OpenAI"}, actor="admin", reference_now=T0)

    recent_preview = store.create_preview_batch(
        source="csv:recent.csv",
        filename="recent.csv",
        fmt="csv",
        rows=[{"name": "Recent Preview App", "cloud": "aws"}],
        actor="user2",
        reference_now=T0 + timedelta(hours=20),
    )

    # At exactly 24h, old_preview is not yet strictly older than 24h
    assert store.purge_stale_previews(T0 + timedelta(hours=24)) == 0
    assert store.get_batch(old_preview["batch_id"]) is not None
    assert len(store.list_entries(active_only=False, batch_id=old_preview["batch_id"])) == 1

    # At 25h, old_preview is purged; recent_preview (5h old), committed, rolled, manual, and audit rows survive
    purged = store.purge_stale_previews(T0 + timedelta(hours=25))
    assert purged == 1
    assert store.get_batch(old_preview["batch_id"]) is None
    assert store.list_entries(active_only=False, batch_id=old_preview["batch_id"]) == []
    assert store.get_batch(recent_preview["batch_id"]) is not None
    assert len(store.list_entries(active_only=False, batch_id=recent_preview["batch_id"])) == 1
    assert store.get_batch(committed["batch_id"]) is not None
    assert len(store.list_entries(active_only=True, batch_id=committed["batch_id"])) == 1
    assert store.get_batch(rolled["batch_id"]) is not None
    assert store.get_entry(manual["entry_id"]) is not None
    assert any(
        r["batch_id"] == old_preview["batch_id"] and r["event_type"] == "import_preview"
        for r in store.list_audit()
    )

    # Creating a new preview at T0 + 50h automatically purges recent_preview (30h old > 24h)
    fresh = store.create_preview_batch(
        source="csv:fresh.csv",
        filename="fresh.csv",
        fmt="csv",
        rows=[{"name": "Fresh Preview App", "cloud": "gcp"}],
        actor="user3",
        reference_now=T0 + timedelta(hours=50),
    )
    assert store.get_batch(recent_preview["batch_id"]) is None
    assert store.list_entries(active_only=False, batch_id=recent_preview["batch_id"]) == []
    assert store.get_batch(fresh["batch_id"]) is not None
    assert len(store.list_entries(active_only=False, batch_id=fresh["batch_id"])) == 1
    assert store.get_batch(committed["batch_id"]) is not None


def test_confirm_and_reject_link_require_active_entry(tmp_path: Path) -> None:
    """confirm_link and reject_link must reject inactive (preview or rolled-back) entries with KeyError."""
    _reg, store = _make_stores(tmp_path, "active_links_only.sqlite3")

    preview = store.create_preview_batch(
        source="csv:linkcheck.csv",
        filename="linkcheck.csv",
        fmt="csv",
        rows=[{"name": "Link Guard App", "cloud": "azure"}],
        actor="importer",
        reference_now=T0,
    )
    eid = preview["entries"][0]["entry_id"]

    # Preview entry (active=0) must raise KeyError on both confirm_link and reject_link
    with pytest.raises(KeyError):
        store.confirm_link(eid, "azure:sub-reg-001:wl-1", actor="rev", reference_now=T0)
    with pytest.raises(KeyError):
        store.reject_link(eid, "azure:sub-reg-001:wl-1", actor="rev", reference_now=T0)
    assert store.confirmed_links() == {}
    assert store.rejected_pairs() == set()

    # Once committed (active=1), linking succeeds
    store.commit_batch(preview["batch_id"], actor="admin", reference_now=T0)
    store.confirm_link(eid, "azure:sub-reg-001:wl-1", actor="rev", reference_now=T0)
    assert store.confirmed_links() == {eid: "azure:sub-reg-001:wl-1"}

    # After rollback (active=0 again), new confirm_link / reject_link must raise KeyError
    store.rollback_batch(preview["batch_id"], actor="admin", reference_now=T0 + timedelta(minutes=1))
    audit_before = len(store.list_audit())
    with pytest.raises(KeyError):
        store.confirm_link(eid, "azure:sub-reg-001:wl-2", actor="rev", reference_now=T0 + timedelta(minutes=2))
    with pytest.raises(KeyError):
        store.reject_link(eid, "azure:sub-reg-001:wl-2", actor="rev", reference_now=T0 + timedelta(minutes=2))
    assert len(store.list_audit()) == audit_before
    # Prior confirmed link from before rollback remains preserved
    assert store.confirmed_links() == {eid: "azure:sub-reg-001:wl-1"}
    assert store.rejected_pairs() == set()


# ---------------------------------------------------------------------------
# 11. Re-import supersede-on-commit, rollback reactivation, superseding_map, and 20-preview cap
# ---------------------------------------------------------------------------


def test_reimport_supersedes_and_keeps_single_active_entry_and_registered_governance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Re-importing the same register entry supersedes the prior active entry so no duplicate conflict occurs."""
    monkeypatch.setenv("AISPM_OWNER_TAG_REGISTERS", "false")
    reg, store = _make_stores(tmp_path, "reimport_supersede.sqlite3")
    w = _make_workload("bot", tags={})
    summary = _make_summary([w], scanned_at=T0)

    # First import: commit "bot, azure, approved, a@x.com"
    b1 = store.create_preview_batch(
        source="csv:r.csv",
        filename="r.csv",
        fmt="csv",
        rows=[{"name": "bot", "cloud": "azure", "declared_status": "approved", "owner": "a@x.com"}],
        actor="admin",
        reference_now=T0,
    )
    e1_id = b1["entries"][0]["entry_id"]
    assert store.superseding_map(b1["batch_id"]) == {}
    store.commit_batch(b1["batch_id"], actor="admin", reference_now=T0)

    active_1 = store.list_entries(active_only=True)
    assert [e["entry_id"] for e in active_1] == [e1_id]
    r1 = reg.reconcile_posture(
        summary,
        reference_now=T0,
        root_dir=tmp_path,
        declared_by_asset={"azure:sub-reg-001:bot": active_1[0]},
    )[0]
    assert r1.governance_state == "REGISTERED"
    assert r1.owner == "a@x.com"

    # Second import of the same register (updated owner b@x.com): preview detects superseding map
    t2 = T0 + timedelta(hours=1)
    b2 = store.create_preview_batch(
        source="csv:r-v2.csv",
        filename="r-v2.csv",
        fmt="csv",
        rows=[{"name": "bot", "cloud": "azure", "declared_status": "approved", "owner": "b@x.com"}],
        actor="admin",
        reference_now=t2,
    )
    e2_id = b2["entries"][0]["entry_id"]
    assert store.superseding_map(b2["batch_id"]) == {e2_id: [e1_id]}

    # Unknown preview batch id raises KeyError
    with pytest.raises(KeyError):
        store.superseding_map("nonexistent-batch")

    # Commit second import: e1 becomes inactive with superseded_by_batch=b2; only e2 is active
    c2 = store.commit_batch(b2["batch_id"], actor="admin", reference_now=t2)
    assert c2["status"] == "committed"

    active_2 = store.list_entries(active_only=True)
    assert [e["entry_id"] for e in active_2] == [e2_id]
    assert active_2[0]["owner"] == "b@x.com"
    assert active_2[0]["superseded_by_batch"] == ""

    old_entry = store.get_entry(e1_id)
    assert old_entry is not None
    assert old_entry["active"] is False
    assert old_entry["superseded_by_batch"] == b2["batch_id"]

    # Audit log records entry_superseded for e1 under b2
    superseded_events = [r for r in store.list_audit() if r["event_type"] == "entry_superseded"]
    assert len(superseded_events) == 1
    assert superseded_events[0]["entry_id"] == e1_id
    assert superseded_events[0]["batch_id"] == b2["batch_id"]

    # Reconciling governance with the single active entry keeps REGISTERED (never drops to grace)
    r2 = reg.reconcile_posture(
        summary,
        reference_now=t2,
        root_dir=tmp_path,
        declared_by_asset={"azure:sub-reg-001:bot": active_2[0]},
    )[0]
    assert r2.governance_state == "REGISTERED"
    assert r2.owner == "b@x.com"
    assert r2.owner_source == "registry"


def test_rollback_second_import_restores_superseded_entries_and_audits(tmp_path: Path) -> None:
    """Rolling back a superseding batch deactivates its entries and reactivates entries it superseded."""
    _reg, store = _make_stores(tmp_path, "rollback_restore.sqlite3")

    b1 = store.create_preview_batch(
        source="csv:v1.csv",
        filename="v1.csv",
        fmt="csv",
        rows=[{"name": "bot", "cloud": "azure", "declared_status": "approved", "owner": "v1@x.com"}],
        actor="a1",
        reference_now=T0,
    )
    e1_id = b1["entries"][0]["entry_id"]
    store.commit_batch(b1["batch_id"], actor="a1", reference_now=T0)

    t2 = T0 + timedelta(minutes=10)
    b2 = store.create_preview_batch(
        source="csv:v2.csv",
        filename="v2.csv",
        fmt="csv",
        rows=[{"name": "bot", "cloud": "azure", "declared_status": "approved", "owner": "v2@x.com"}],
        actor="a2",
        reference_now=t2,
    )
    e2_id = b2["entries"][0]["entry_id"]
    store.commit_batch(b2["batch_id"], actor="a2", reference_now=t2)

    t3 = T0 + timedelta(minutes=20)
    b3 = store.create_preview_batch(
        source="csv:v3.csv",
        filename="v3.csv",
        fmt="csv",
        rows=[{"name": "bot", "cloud": "azure", "declared_status": "approved", "owner": "v3@x.com"}],
        actor="a3",
        reference_now=t3,
    )
    e3_id = b3["entries"][0]["entry_id"]
    store.commit_batch(b3["batch_id"], actor="a3", reference_now=t3)

    assert [e["entry_id"] for e in store.list_entries(active_only=True)] == [e3_id]
    assert store.get_entry(e2_id)["superseded_by_batch"] == b3["batch_id"]  # type: ignore[index]
    assert store.get_entry(e1_id)["superseded_by_batch"] == b2["batch_id"]  # type: ignore[index]

    # Rollback v3 -> restores v2 (v1 remains superseded by v2)
    store.rollback_batch(b3["batch_id"], actor="admin", reference_now=T0 + timedelta(minutes=30))
    assert [e["entry_id"] for e in store.list_entries(active_only=True)] == [e2_id]
    assert store.get_entry(e2_id)["superseded_by_batch"] == ""  # type: ignore[index]
    assert store.get_entry(e1_id)["active"] is False  # type: ignore[index]

    # Rollback v2 -> restores v1
    store.rollback_batch(b2["batch_id"], actor="admin", reference_now=T0 + timedelta(minutes=40))
    active_final = store.list_entries(active_only=True)
    assert [e["entry_id"] for e in active_final] == [e1_id]
    assert active_final[0]["owner"] == "v1@x.com"
    assert active_final[0]["superseded_by_batch"] == ""

    restored_events = [r for r in store.list_audit() if r["event_type"] == "entry_restored"]
    assert [(r["entry_id"], r["batch_id"]) for r in restored_events] == [
        (e2_id, b3["batch_id"]),
        (e1_id, b2["batch_id"]),
    ]


def test_supersede_identity_by_external_id_and_by_name_cloud_account_and_migration(tmp_path: Path) -> None:
    """Identity matches by external_id when both have one, else normalized name+cloud+account_ref; migrates old DBs."""
    db_path = tmp_path / "identity_and_migrate.sqlite3"
    reg = AIRegistryStore(db_path=db_path)

    # Simulate an existing DB created before superseded_by_batch existed
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE registry_entries (
                entry_id TEXT PRIMARY KEY,
                batch_id TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT '',
                external_id TEXT NOT NULL DEFAULT '',
                name TEXT NOT NULL,
                cloud TEXT NOT NULL DEFAULT '',
                account_ref TEXT NOT NULL DEFAULT '',
                resource_id TEXT NOT NULL DEFAULT '',
                resource_type TEXT NOT NULL DEFAULT '',
                region TEXT NOT NULL DEFAULT '',
                environment TEXT NOT NULL DEFAULT '',
                owner TEXT NOT NULL DEFAULT '',
                team TEXT NOT NULL DEFAULT '',
                declared_status TEXT NOT NULL DEFAULT '',
                model TEXT NOT NULL DEFAULT '',
                business_purpose TEXT NOT NULL DEFAULT '',
                criticality TEXT NOT NULL DEFAULT '',
                data_classification TEXT NOT NULL DEFAULT '',
                cost_center TEXT NOT NULL DEFAULT '',
                external_ticket_ref TEXT NOT NULL DEFAULT '',
                platform TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 0,
                last_matched_at TEXT NOT NULL DEFAULT '',
                missed_scans INTEGER NOT NULL DEFAULT 0,
                first_missed_at TEXT NOT NULL DEFAULT '',
                last_counted_scan_at TEXT NOT NULL DEFAULT ''
            )
            """
        )
        conn.commit()

    # Opening DeclaredRegistryStore twice must idempotently migrate superseded_by_batch
    store = DeclaredRegistryStore(reg)
    DeclaredRegistryStore(reg)
    with sqlite3.connect(db_path) as conn:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(registry_entries)").fetchall()}
    assert "superseded_by_batch" in cols

    # Seed Batch 1 with:
    # - ext-match: external_id="EXT-1", name="Old Name", cloud="azure", account_ref="sub-1"
    # - ext-distinct: external_id="EXT-2", name="Shared Name", cloud="azure", account_ref="sub-1"
    # - nca-match: external_id="", name="Support-Bot", cloud="azure", account_ref="Sub-A"
    # - nca-diff-acct: external_id="", name="Support-Bot", cloud="azure", account_ref="Sub-B"
    # - nca-diff-cloud: external_id="", name="Support-Bot", cloud="aws", account_ref="Sub-A"
    b1 = store.create_preview_batch(
        source="csv:seed.csv",
        filename="seed.csv",
        fmt="csv",
        rows=[
            {"external_id": "EXT-1", "name": "Old Name", "cloud": "azure", "account_ref": "sub-1"},
            {"external_id": "EXT-2", "name": "Shared Name", "cloud": "azure", "account_ref": "sub-1"},
            {"external_id": "", "name": "Support-Bot", "cloud": "azure", "account_ref": "Sub-A"},
            {"external_id": "", "name": "Support-Bot", "cloud": "azure", "account_ref": "Sub-B"},
            {"external_id": "", "name": "Support-Bot", "cloud": "aws", "account_ref": "Sub-A"},
        ],
        actor="seed",
        reference_now=T0,
    )
    store.commit_batch(b1["batch_id"], actor="seed", reference_now=T0)
    b1_by_key = {
        (e["external_id"], e["name"], e["cloud"], e["account_ref"]): e["entry_id"]
        for e in b1["entries"]
    }
    e_ext1 = b1_by_key[("EXT-1", "Old Name", "azure", "sub-1")]
    e_ext2 = b1_by_key[("EXT-2", "Shared Name", "azure", "sub-1")]
    e_nca_a = b1_by_key[("", "Support-Bot", "azure", "Sub-A")]
    e_nca_b = b1_by_key[("", "Support-Bot", "azure", "Sub-B")]
    e_nca_aws = b1_by_key[("", "Support-Bot", "aws", "Sub-A")]

    # Batch 2:
    # - Same external_id ("ext-1", case-insensitive) with renamed name -> supersedes e_ext1
    # - Different external_id ("EXT-99") with same name+cloud+account as e_ext2 -> MUST NOT supersede e_ext2
    # - Normalized name ("support bot") + cloud "azure" + account "sub-a" -> supersedes ONLY e_nca_a
    b2 = store.create_preview_batch(
        source="csv:update.csv",
        filename="update.csv",
        fmt="csv",
        rows=[
            {"external_id": "ext-1", "name": "Renamed System", "cloud": "azure", "account_ref": "sub-1"},
            {"external_id": "EXT-99", "name": "Shared Name", "cloud": "azure", "account_ref": "sub-1"},
            {"external_id": "", "name": "support bot", "cloud": "azure", "account_ref": "sub-a"},
        ],
        actor="updater",
        reference_now=T0 + timedelta(minutes=5),
    )
    e2_renamed = b2["entries"][0]["entry_id"]
    e2_ext99 = b2["entries"][1]["entry_id"]
    e2_nca = b2["entries"][2]["entry_id"]

    smap = store.superseding_map(b2["batch_id"])
    assert smap == {
        e2_renamed: [e_ext1],
        e2_nca: [e_nca_a],
    }
    assert e2_ext99 not in smap

    store.commit_batch(b2["batch_id"], actor="updater", reference_now=T0 + timedelta(minutes=5))
    active_ids = {e["entry_id"] for e in store.list_entries(active_only=True)}
    assert active_ids == {e2_renamed, e_ext2, e2_ext99, e2_nca, e_nca_b, e_nca_aws}
    assert store.get_entry(e_ext1)["active"] is False  # type: ignore[index]
    assert store.get_entry(e_nca_a)["active"] is False  # type: ignore[index]


def test_open_previews_capped_at_20_purges_oldest(tmp_path: Path) -> None:
    """At most 20 batches stay in status 'preview'; creating a 21st+ purges the oldest previews and entries."""
    _reg, store = _make_stores(tmp_path, "preview_cap.sqlite3")

    # Seed committed batch and manual entry that must NEVER be purged by the preview cap
    committed = store.create_preview_batch(
        source="csv:keep.csv",
        filename="keep.csv",
        fmt="csv",
        rows=[{"name": "Committed Keeper", "cloud": "azure"}],
        actor="admin",
        reference_now=T0,
    )
    store.commit_batch(committed["batch_id"], actor="admin", reference_now=T0)
    manual = store.add_manual_entry({"name": "Manual Keeper", "platform": "OpenAI"}, actor="admin", reference_now=T0)

    # Create 25 open previews within 25 minutes (well under 24h TTL so only the 20-preview cap triggers)
    created_ids: list[str] = []
    for i in range(25):
        b = store.create_preview_batch(
            source=f"csv:p{i}.csv",
            filename=f"p{i}.csv",
            fmt="csv",
            rows=[{"name": f"Preview App {i}", "cloud": "azure"}],
            actor="importer",
            reference_now=T0 + timedelta(minutes=i + 1),
        )
        created_ids.append(b["batch_id"])

    open_previews = [b for b in store.list_batches() if b["status"] == "preview"]
    assert len(open_previews) == 20
    remaining_ids = {b["batch_id"] for b in open_previews}
    # Oldest 5 (indices 0..4) purged; newest 20 (indices 5..24) kept
    assert remaining_ids == set(created_ids[5:])
    for old_bid in created_ids[:5]:
        assert store.get_batch(old_bid) is None
        assert store.list_entries(active_only=False, batch_id=old_bid) == []
    for kept_bid in created_ids[5:]:
        assert len(store.list_entries(active_only=False, batch_id=kept_bid)) == 1

    # Committed batch, manual entry, and append-only audit rows survive intact
    assert store.get_batch(committed["batch_id"]) is not None
    assert len(store.list_entries(active_only=True, batch_id=committed["batch_id"])) == 1
    assert store.get_entry(manual["entry_id"]) is not None
    preview_audits = [r for r in store.list_audit() if r["event_type"] == "import_preview"]
    assert len(preview_audits) == 26  # 1 committed + 25 previews
