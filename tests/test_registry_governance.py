"""Unit tests for registry governance state, 72h grace clock, owner resolution, IaC evidence, and workflow alignment."""

from __future__ import annotations

import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

import registry  # noqa: E402
import registry_store  # noqa: E402
from collectors.iac_core import parse_iac_files  # noqa: E402
from models import DiscoveredWorkload, IdentityVerification, PostureSummary  # noqa: E402
from registry_store import (  # noqa: E402
    AIRegistryStore,
    RegistryRecord,
    RegistryTriageRequest,
    _extract_tags_ownership,
)
from workflow_store import (  # noqa: E402
    WorkflowStore,
    WorkflowTransitionRequest,
    derive_state,
)

T0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)


def _make_identity(subscription_id: str = "sub-gov-001") -> IdentityVerification:
    return IdentityVerification(
        client_id="client-gov",
        principal_object_id="obj-gov",
        subscription_id=subscription_id,
        assigned_roles=[],
        actions=["*/read"],
        data_actions=[],
        is_least_privilege_reader=True,
        control_vs_data_plane_note="Reader only",
    )


def _make_summary(
    workloads: list[DiscoveredWorkload],
    *,
    subscription_id: str = "sub-gov-001",
    scanned_at: datetime = T0,
) -> PostureSummary:
    return PostureSummary(
        scanned_at=scanned_at.isoformat(),
        subscription_id=subscription_id,
        resource_group="rg-gov",
        location="eastus",
        identity=_make_identity(subscription_id),
        org_risk_score=15,
        total_workloads=len(workloads),
        native_count=0,
        shadow_count=sum(1 for w in workloads if w.is_shadow_ai),
        agent_count=sum(1 for w in workloads if w.is_agent),
        multi_agent_count=0,
        safe_count=sum(1 for w in workloads if not w.is_shadow_ai),
        risky_count=sum(1 for w in workloads if w.is_shadow_ai),
        total_tokens_24h=0,
        external_egress_bytes_24h=0,
        workloads=workloads,
    )


def _make_azure_workload(
    wid: str,
    *,
    name: str | None = None,
    resource_type: str = "Microsoft.CognitiveServices/accounts",
    is_shadow_ai: bool = False,
    app_insights_enabled: bool = False,
    tags: dict[str, str] | None = None,
    raw_evidence: dict[str, Any] | None = None,
) -> DiscoveredWorkload:
    w_name = name or wid
    tag_map = dict(tags or {})
    ev = dict(raw_evidence) if raw_evidence is not None else {"arm_account": {"tags": tag_map}}
    return DiscoveredWorkload(
        id=wid,
        name=w_name,
        resource_id=(
            f"/subscriptions/sub-gov-001/resourceGroups/rg-gov"
            f"/providers/{resource_type}/{w_name}"
        ),
        resource_type=resource_type,
        location="eastus",
        workload_kind="NATIVE_MODEL_SERVICE",
        cloud="azure",
        is_shadow_ai=is_shadow_ai,
        app_insights_enabled=app_insights_enabled,
        tags=tag_map,
        raw_evidence=ev,
    )


def _make_aws_workload(
    wid: str,
    *,
    name: str | None = None,
    resource_type: str = "AWS::Bedrock::Agent",
    account_id: str = "111122223333",
    tags: dict[str, str] | None = None,
    aws_resource: dict[str, Any] | None = None,
) -> DiscoveredWorkload:
    w_name = name or wid
    res_meta = dict(aws_resource or {})
    res_meta.setdefault("account_id", account_id)
    return DiscoveredWorkload(
        id=wid,
        name=w_name,
        resource_id=f"arn:aws:bedrock:us-east-1:{account_id}:agent/{w_name}",
        resource_type=resource_type,
        location="us-east-1",
        workload_kind="SINGLE_AGENT",
        cloud="aws",
        is_agent=True,
        tags=dict(tags or {}),
        raw_evidence={"account_id": account_id, "aws_resource": res_meta},
    )


# ---------------------------------------------------------------------------
# 1. Table-driven decision matrix over evaluate_governance
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    (
        "case_id",
        "triage_action",
        "owner",
        "owner_source",
        "registry_evidence",
        "owner_tag_registers",
        "elapsed_hours",
        "expected_state",
        "expected_shadow_reason",
        "expected_grace_reason",
        "expected_validation",
        "expected_overdue",
    ),
    [
        # Rule 1: RETIRE always wins regardless of owner, evidence, strict mode, or elapsed time
        ("retire_no_owner_expired", "RETIRE", None, "", [], True, 200, "RETIRED", "", "", "RETIRED", False),
        ("retire_with_owner_iac", "RETIRE", "a@x.com", "triage", ["iac:m.tf"], False, 1, "RETIRED", "", "", "RETIRED", False),
        # Rule 2: REJECT always wins over FLAG_SHADOW/APPROVE/owner/clock
        ("reject_no_owner_expired", "REJECT", None, "", [], True, 200, "REJECTED", "", "", "REJECTED_AI", False),
        ("reject_with_owner_iac", "REJECT", "a@x.com", "tag", ["iac:m.tf"], True, 10, "REJECTED", "", "", "REJECTED_AI", False),
        # Rule 3: FLAG_SHADOW -> SHADOW / MANUALLY_FLAGGED; NEVER SLA overdue
        ("flag_shadow_in_grace", "FLAG_SHADOW", None, "", [], True, 5, "SHADOW", "MANUALLY_FLAGGED", "", "SHADOW_AI", False),
        ("flag_shadow_past_sla", "FLAG_SHADOW", None, "", [], True, 100, "SHADOW", "MANUALLY_FLAGGED", "", "SHADOW_AI", False),
        ("flag_shadow_with_owner_iac", "FLAG_SHADOW", "a@x.com", "tag", ["iac:m.tf"], True, 5, "SHADOW", "MANUALLY_FLAGGED", "", "SHADOW_AI", False),
        # Rule 4a: triage APPROVE (including legacy ownerless approval) -> REGISTERED
        ("approve_with_owner", "APPROVE", "a@x.com", "triage", ["triage:APPROVE"], False, 100, "REGISTERED", "", "", "APPROVED_AI", False),
        ("approve_legacy_no_owner", "APPROVE", None, "", ["triage:APPROVE"], False, 100, "REGISTERED", "", "", "APPROVED_AI", False),
        # Rule 4b: engineering evidence proposes PROPOSED_APPROVED (never auto-REGISTERED); bare tag only when opt-in enabled
        ("tag_owner_non_strict_no_iac", "PENDING_TRIAGE", "a@x.com", "tag", [], True, 10, "REGISTERED", "", "", "APPROVED_AI", False),
        ("tag_owner_non_strict_past_sla", "PENDING_TRIAGE", "a@x.com", "tag", [], True, 100, "REGISTERED", "", "", "APPROVED_AI", False),
        ("tag_owner_strict_with_iac", "PENDING_TRIAGE", "a@x.com", "tag", ["iac:repo@sha:main.tf"], False, 10, "PROPOSED_APPROVED", "", "AWAITING_APPROVAL", "PENDING_REVIEW", False),
        ("tag_owner_strict_with_iac_past_sla", "PENDING_TRIAGE", "a@x.com", "tag", ["iac:repo@sha:main.tf"], False, 100, "PROPOSED_APPROVED", "", "AWAITING_APPROVAL", "PENDING_REVIEW", False),
        # Rule 4c: ASSIGN_OWNER assigns ownership only; explicit APPROVE/policy/client_registry is required to REGISTER
        ("assign_owner_strict_no_iac", "ASSIGN_OWNER", "a@x.com", "triage", [], False, 100, "SHADOW", "SLA_EXPIRED_UNREGISTERED", "", "SHADOW_AI", True),
        ("assign_owner_non_strict_no_iac", "ASSIGN_OWNER", "a@x.com", "triage", [], True, 5, "UNREGISTERED_IN_GRACE", "", "AWAITING_REGISTRY", "PENDING_REVIEW", False),
        # Rule 5: unmatched inside 72h grace window -> UNREGISTERED_IN_GRACE; IaC evidence -> PROPOSED_APPROVED
        ("no_owner_no_iac_in_grace", "PENDING_TRIAGE", None, "", [], True, 0, "UNREGISTERED_IN_GRACE", "", "NO_OWNER", "PENDING_REVIEW", False),
        ("no_owner_no_iac_71h", "PENDING_TRIAGE", None, "", [], True, 71, "UNREGISTERED_IN_GRACE", "", "NO_OWNER", "PENDING_REVIEW", False),
        ("no_owner_with_iac_in_grace", "PENDING_TRIAGE", None, "", ["iac:repo@sha:main.tf"], True, 24, "PROPOSED_APPROVED", "", "AWAITING_APPROVAL", "PENDING_REVIEW", False),
        ("no_owner_with_iac_strict_in_grace", "PENDING_TRIAGE", None, "", ["iac:repo@sha:main.tf"], False, 24, "PROPOSED_APPROVED", "", "AWAITING_APPROVAL", "PENDING_REVIEW", False),
        ("tag_owner_strict_no_iac_in_grace", "PENDING_TRIAGE", "a@x.com", "tag", [], False, 24, "UNREGISTERED_IN_GRACE", "", "AWAITING_REGISTRY", "PENDING_REVIEW", False),
        # Rule 6: unmatched grace clock expired (>= 72h) -> SHADOW + SLA_EXPIRED_* + is_sla_overdue=True
        ("no_owner_no_iac_exact_72h", "PENDING_TRIAGE", None, "", [], True, 72, "SHADOW", "SLA_EXPIRED_NO_OWNER", "", "SHADOW_AI", True),
        ("no_owner_no_iac_73h", "PENDING_TRIAGE", None, "", [], True, 73, "SHADOW", "SLA_EXPIRED_NO_OWNER", "", "SHADOW_AI", True),
        ("no_owner_with_iac_73h", "PENDING_TRIAGE", None, "", ["iac:repo@sha:main.tf"], True, 73, "PROPOSED_APPROVED", "", "AWAITING_APPROVAL", "PENDING_REVIEW", False),
        ("tag_owner_strict_no_iac_72h", "PENDING_TRIAGE", "a@x.com", "tag", [], False, 72, "SHADOW", "SLA_EXPIRED_UNREGISTERED", "", "SHADOW_AI", True),
        ("tag_owner_strict_no_iac_96h", "PENDING_TRIAGE", "a@x.com", "tag", [], False, 96, "SHADOW", "SLA_EXPIRED_UNREGISTERED", "", "SHADOW_AI", True),
    ],
    ids=lambda val: val if isinstance(val, str) else None,
)
def test_governance_decision_table(
    case_id: str,
    triage_action: str,
    owner: str | None,
    owner_source: str,
    registry_evidence: list[str],
    owner_tag_registers: bool,
    elapsed_hours: int,
    expected_state: str,
    expected_shadow_reason: str,
    expected_grace_reason: str,
    expected_validation: str,
    expected_overdue: bool,
) -> None:
    ref_now = T0 + timedelta(hours=elapsed_hours)
    decision = registry_store.evaluate_governance(
        triage_action=triage_action,
        owner=owner,
        owner_source=owner_source,  # type: ignore[arg-type]
        registry_evidence=registry_evidence,
        owner_tag_registers=owner_tag_registers,
        grace_started_at=T0.isoformat(),
        sla_hours=72,
        reference_now=ref_now,
    )
    assert decision.governance_state == expected_state, case_id
    assert decision.shadow_reason == expected_shadow_reason, case_id
    assert decision.grace_reason == expected_grace_reason, case_id
    assert decision.validation_status == expected_validation, case_id
    assert decision.is_sla_overdue is expected_overdue, case_id
    if expected_state == "UNREGISTERED_IN_GRACE":
        assert decision.grace_ends_at == (T0 + timedelta(hours=72)).isoformat()
    elif expected_state == "PROPOSED_APPROVED":
        assert decision.grace_ends_at == (T0 + timedelta(hours=120)).isoformat()
    else:
        assert decision.grace_ends_at == ""
    if expected_state in {"REGISTERED", "REJECTED", "RETIRED"}:
        assert decision.hours_unassigned == 0.0


# ---------------------------------------------------------------------------
# 2. Cold start: 10 fresh workloads -> all UNREGISTERED_IN_GRACE, 0 SHADOW; +73h -> all SHADOW
# ---------------------------------------------------------------------------


def test_cold_start_ten_fresh_workloads_grace_then_expiry(tmp_path: Path) -> None:
    store = AIRegistryStore(db_path=tmp_path / "cold.sqlite3")
    workloads = [
        _make_azure_workload(f"wl-{i}", is_shadow_ai=(i % 2 == 0), app_insights_enabled=(i % 2 == 1))
        for i in range(10)
    ]
    summary = _make_summary(workloads, scanned_at=T0)

    # First scan at T0: zero SHADOW, all UNREGISTERED_IN_GRACE
    first = store.reconcile_posture(summary, reference_now=T0, root_dir=tmp_path)
    assert len(first) == 10
    assert all(r.governance_state == "UNREGISTERED_IN_GRACE" for r in first)
    assert all(r.grace_reason == "NO_OWNER" for r in first)
    assert all(r.validation_status == "PENDING_REVIEW" for r in first)
    assert all(r.is_sla_overdue is False for r in first)
    assert all(r.grace_started_at == T0.isoformat() for r in first)
    assert all(r.grace_ends_at == (T0 + timedelta(hours=72)).isoformat() for r in first)
    assert sum(1 for r in first if r.governance_state == "SHADOW") == 0

    # At T0 + 73h: all become SHADOW with SLA_EXPIRED_NO_OWNER and is_sla_overdue=True
    expired = store.reconcile_posture(summary, reference_now=T0 + timedelta(hours=73), root_dir=tmp_path)
    assert len(expired) == 10
    assert all(r.governance_state == "SHADOW" for r in expired)
    assert all(r.shadow_reason == "SLA_EXPIRED_NO_OWNER" for r in expired)
    assert all(r.validation_status == "SHADOW_AI" for r in expired)
    assert all(r.is_sla_overdue is True for r in expired)
    assert all(r.hours_unassigned == 73.0 for r in expired)
    assert all(r.grace_ends_at == "" for r in expired)


def test_default_validation_never_marks_shadow_at_first_sight(tmp_path: Path) -> None:
    store = AIRegistryStore(db_path=tmp_path / "first_sight.sqlite3")
    w = _make_azure_workload("wl-new", is_shadow_ai=True, app_insights_enabled=False)
    rec = store.reconcile_posture(_make_summary([w], scanned_at=T0), reference_now=T0, root_dir=tmp_path)[0]
    assert rec.governance_state == "UNREGISTERED_IN_GRACE"
    assert rec.validation_status == "PENDING_REVIEW"
    assert rec.triage_action == "PENDING_TRIAGE"


# ---------------------------------------------------------------------------
# 3. Schema upgrade from old 17-column SQLite table (+ Postgres migration DDL)
# ---------------------------------------------------------------------------


def test_upgrade_from_old_schema_preserves_states_and_starts_grace_at_upgrade_time(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy_upgrade.sqlite3"
    ten_days_ago = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()

    # Exact old CREATE TABLE copied from pre-governance registry_store.py
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE ai_registry (
                workload_id TEXT PRIMARY KEY,
                asset_id TEXT NOT NULL,
                name TEXT NOT NULL,
                workload_kind TEXT NOT NULL,
                is_agent INTEGER NOT NULL,
                iac_matched INTEGER NOT NULL,
                iac_source TEXT NOT NULL,
                validation_status TEXT NOT NULL,
                triage_action TEXT NOT NULL,
                owner TEXT,
                team TEXT,
                first_seen_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                sla_hours INTEGER NOT NULL,
                retired_with_active_traffic INTEGER NOT NULL DEFAULT 0,
                notes TEXT NOT NULL DEFAULT '',
                actor TEXT NOT NULL DEFAULT 'system'
            )
            """
        )
        conn.execute(
            """
            INSERT INTO ai_registry VALUES (
                'azure:sub-gov-001:old-approved', 'azure:sub-gov-001:old-approved', 'old-approved',
                'NON_AGENT_LLM_APP', 0, 0, '', 'APPROVED_AI', 'APPROVE', NULL, NULL,
                ?, ?, 72, 0, 'legacy human approval', 'admin'
            )
            """,
            (ten_days_ago, ten_days_ago),
        )
        conn.execute(
            """
            INSERT INTO ai_registry VALUES (
                'azure:sub-gov-001:old-shadow', 'azure:sub-gov-001:old-shadow', 'old-shadow',
                'NON_AGENT_LLM_APP', 0, 0, '', 'SHADOW_AI', 'PENDING_TRIAGE', NULL, NULL,
                ?, ?, 72, 0, '', 'system'
            )
            """,
            (ten_days_ago, ten_days_ago),
        )
        conn.execute(
            """
            INSERT INTO ai_registry VALUES (
                'azure:sub-gov-001:old-retired', 'azure:sub-gov-001:old-retired', 'old-retired',
                'NON_AGENT_LLM_APP', 0, 0, '', 'RETIRED', 'RETIRE', NULL, NULL,
                ?, ?, 72, 0, 'decommissioned', 'sre'
            )
            """,
            (ten_days_ago, ten_days_ago),
        )
        conn.commit()

    before_upgrade = datetime.now(timezone.utc) - timedelta(seconds=1)
    store = AIRegistryStore(db_path=db_path)
    after_upgrade = datetime.now(timezone.utc) + timedelta(seconds=1)

    approved = store.get_record("old-approved", reference_now=after_upgrade)
    retired = store.get_record("old-retired", reference_now=after_upgrade)
    old_shadow = store.get_record("old-shadow", reference_now=after_upgrade)

    assert approved is not None
    assert approved.governance_state == "REGISTERED"
    assert approved.validation_status == "APPROVED_AI"
    assert approved.owner is None
    assert approved.hours_unassigned == 0.0
    assert approved.is_sla_overdue is False

    assert retired is not None
    assert retired.governance_state == "RETIRED"
    assert retired.validation_status == "RETIRED"
    assert retired.hours_unassigned == 0.0
    assert retired.is_sla_overdue is False

    assert old_shadow is not None
    assert old_shadow.first_seen_at == ten_days_ago
    assert old_shadow.governance_state == "UNREGISTERED_IN_GRACE"
    assert old_shadow.grace_reason == "NO_OWNER"
    assert old_shadow.validation_status == "PENDING_REVIEW"
    assert old_shadow.is_sla_overdue is False
    grace_dt = datetime.fromisoformat(old_shadow.grace_started_at)
    assert before_upgrade <= grace_dt <= after_upgrade

    # 73h after upgrade, the old shadow row finally expires to SHADOW
    old_shadow_late = store.get_record("old-shadow", reference_now=grace_dt + timedelta(hours=73))
    assert old_shadow_late is not None
    assert old_shadow_late.governance_state == "SHADOW"
    assert old_shadow_late.shadow_reason == "SLA_EXPIRED_NO_OWNER"
    assert old_shadow_late.is_sla_overdue is True


def test_postgres_migration_uses_information_schema_and_valid_placeholders(monkeypatch: pytest.MonkeyPatch) -> None:
    executed: list[tuple[str, Any]] = []

    class _Cursor:
        def __init__(self, rows: list[dict[str, Any]] | None = None) -> None:
            self._rows = rows or []

        def fetchall(self) -> list[dict[str, Any]]:
            return list(self._rows)

        def fetchone(self) -> dict[str, Any] | None:
            return self._rows[0] if self._rows else None

    class _FakePg:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def commit(self) -> None:
            pass

        def execute(self, sql: str, params=None) -> _Cursor:
            assert "?" not in sql, f"Raw SQLite placeholder sent to PostgreSQL: {sql}"
            executed.append((sql, params))
            norm = " ".join(sql.split()).lower()
            if "information_schema.columns" in norm:
                # Simulate an old PostgreSQL table missing the 4 new governance columns
                return _Cursor([{"column_name": "workload_id"}, {"column_name": "first_seen_at"}])
            return _Cursor()

    monkeypatch.setattr(
        registry_store,
        "open_db_connection",
        lambda backend, **_kw: _FakePg() if backend == "postgresql" else None,
    )
    store = AIRegistryStore(database_url="postgresql://u:p@localhost:5432/aispm")
    assert store.backend == "postgresql"
    sql_joined = "\n".join(s.lower() for s, _ in executed)
    assert "information_schema.columns" in sql_joined
    for col in ("grace_started_at", "owner_source", "created_by_hint", "registry_evidence"):
        assert f"alter table ai_registry add column" in sql_joined and col in sql_joined


# ---------------------------------------------------------------------------
# 4. Owner resolution: AWS capitalized "Owner" list tags + resolve_owner_team
# ---------------------------------------------------------------------------


def test_resolve_owner_team_case_insensitive_and_excludes_created_by() -> None:
    assert "created_by" not in registry.OWNER_TAG_KEYS
    assert "createdby" not in registry.OWNER_TAG_KEYS

    assert registry.resolve_owner_team({"Owner": "alice@acme.com", "Team": "ml-ops"}) == (
        "alice@acme.com",
        "ml-ops",
    )
    assert registry.resolve_owner_team({"OWNER": "bob@acme.com", "TEAM": "sec"}) == (
        "bob@acme.com",
        "sec",
    )
    assert registry.resolve_owner_team({"owner": "carol@acme.com", "project": "chat"}) == (
        "carol@acme.com",
        "chat",
    )
    assert registry.resolve_owner_team({"created_by": "ci-bot@acme.com", "createdBy": "user@acme.com"}) == (
        None,
        None,
    )


def test_aws_workload_capital_owner_in_list_form_tags_is_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AISPM_OWNER_TAG_REGISTERS", raising=False)
    aws_w = _make_aws_workload(
        "bedrock-support-agent",
        tags={},
        aws_resource={
            "tags": [
                {"Key": "Owner", "Value": "aws-owner@acme.com"},
                {"Key": "Team", "Value": "bedrock-platform"},
            ]
        },
    )
    assert _extract_tags_ownership(aws_w) == ("aws-owner@acme.com", "bedrock-platform")

    store = AIRegistryStore(db_path=tmp_path / "aws.sqlite3")
    records = store.reconcile_posture(_make_summary([aws_w], scanned_at=T0), reference_now=T0, root_dir=tmp_path)
    rec = records[0]
    assert rec.owner == "aws-owner@acme.com"
    assert rec.team == "bedrock-platform"
    assert rec.owner_source == "tag"
    assert rec.governance_state == "UNREGISTERED_IN_GRACE"
    assert rec.validation_status == "PENDING_REVIEW"
    assert rec.is_sla_overdue is False


@pytest.mark.parametrize("env_val", ["false", "0", "no", "FALSE", "No"])
def test_aispm_owner_tag_registers_strict_mode_env_var(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, env_val: str
) -> None:
    monkeypatch.setenv("AISPM_OWNER_TAG_REGISTERS", env_val)
    aws_w = _make_aws_workload(
        "bedrock-strict-agent",
        aws_resource={"tags": [{"Key": "Owner", "Value": "aws-owner@acme.com"}]},
    )
    store = AIRegistryStore(db_path=tmp_path / f"strict_{env_val}.sqlite3")
    in_grace = store.reconcile_posture(_make_summary([aws_w], scanned_at=T0), reference_now=T0 + timedelta(hours=1), root_dir=tmp_path)[0]
    assert in_grace.owner == "aws-owner@acme.com"
    assert in_grace.owner_source == "tag"
    assert in_grace.governance_state == "UNREGISTERED_IN_GRACE"
    assert in_grace.grace_reason == "AWAITING_REGISTRY"
    assert in_grace.validation_status == "PENDING_REVIEW"

    expired = store.reconcile_posture(_make_summary([aws_w], scanned_at=T0), reference_now=T0 + timedelta(hours=73), root_dir=tmp_path)[0]
    assert expired.governance_state == "SHADOW"
    assert expired.shadow_reason == "SLA_EXPIRED_UNREGISTERED"
    assert expired.is_sla_overdue is True


# ---------------------------------------------------------------------------
# 5. created_by is never an owner (lands in created_by_hint)
# ---------------------------------------------------------------------------


def test_created_by_is_never_owner_and_lands_in_created_by_hint(tmp_path: Path) -> None:
    w_arm = _make_azure_workload(
        "aoai-arm-creator",
        tags={},
        raw_evidence={"arm_account": {"tags": {}, "created_by": "creator@acme.com"}},
    )
    w_tag = _make_azure_workload(
        "aoai-tag-creator",
        tags={"created_by": "tag-creator@acme.com"},
        raw_evidence={"arm_account": {"tags": {"created_by": "tag-creator@acme.com"}}},
    )

    assert _extract_tags_ownership(w_arm) == (None, None)
    assert _extract_tags_ownership(w_tag) == (None, None)

    store = AIRegistryStore(db_path=tmp_path / "creator.sqlite3")
    records = {
        r.workload_id: r
        for r in store.reconcile_posture(_make_summary([w_arm, w_tag], scanned_at=T0), reference_now=T0, root_dir=tmp_path)
    }

    assert records["aoai-arm-creator"].owner is None
    assert records["aoai-arm-creator"].owner_source == ""
    assert records["aoai-arm-creator"].created_by_hint == "creator@acme.com"
    assert records["aoai-arm-creator"].governance_state == "UNREGISTERED_IN_GRACE"
    assert records["aoai-arm-creator"].grace_reason == "NO_OWNER"

    assert records["aoai-tag-creator"].owner is None
    assert records["aoai-tag-creator"].owner_source == ""
    assert records["aoai-tag-creator"].created_by_hint == "tag-creator@acme.com"
    assert records["aoai-tag-creator"].governance_state == "UNREGISTERED_IN_GRACE"


# ---------------------------------------------------------------------------
# 6. Tag owner removal restarts grace; triage owner is never cleared
# ---------------------------------------------------------------------------


def test_tag_owner_removed_restarts_grace_while_triage_owner_persists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AISPM_OWNER_TAG_REGISTERS", raising=False)
    store = AIRegistryStore(db_path=tmp_path / "owner_lifecycle.sqlite3")

    w_tag = _make_azure_workload("wl-tag-owned", tags={"Owner": "tag-owner@acme.com"})
    w_triage = _make_azure_workload("wl-triage-owned", tags={})

    # Scan 1 at T0: w_tag gets owner from tag -> REGISTERED; w_triage has no owner -> UNREGISTERED_IN_GRACE
    r1 = {
        r.workload_id: r
        for r in store.reconcile_posture(_make_summary([w_tag, w_triage], scanned_at=T0), reference_now=T0, root_dir=tmp_path)
    }
    assert r1["wl-tag-owned"].owner == "tag-owner@acme.com"
    assert r1["wl-tag-owned"].owner_source == "tag"
    assert r1["wl-tag-owned"].governance_state == "UNREGISTERED_IN_GRACE"

    # Human assigns owner on w_triage at T0 + 2h
    t_assign = T0 + timedelta(hours=2)
    triaged = store.apply_triage(
        "wl-triage-owned",
        RegistryTriageRequest(action="ASSIGN_OWNER", owner="triage-owner@acme.com", team="sec"),
        _make_summary([w_tag, w_triage], scanned_at=T0),
        reference_now=t_assign,
        root_dir=tmp_path,
    )
    assert triaged.owner == "triage-owner@acme.com"
    assert triaged.owner_source == "triage"
    assert triaged.governance_state == "UNREGISTERED_IN_GRACE"

    # Scan 2 at T0 + 100h: cloud tag removed from w_tag; w_triage still has no cloud tags
    t_removed = T0 + timedelta(hours=100)
    w_tag_stripped = _make_azure_workload("wl-tag-owned", tags={})
    r2 = {
        r.workload_id: r
        for r in store.reconcile_posture(
            _make_summary([w_tag_stripped, w_triage], scanned_at=t_removed),
            reference_now=t_removed,
            root_dir=tmp_path,
        )
    }

    # Tag owner cleared and grace restarted at t_removed (NOT immediately SHADOW even though T0 was 100h ago!)
    assert r2["wl-tag-owned"].owner is None
    assert r2["wl-tag-owned"].owner_source == ""
    assert r2["wl-tag-owned"].grace_started_at == t_removed.isoformat()
    assert r2["wl-tag-owned"].grace_ends_at == (t_removed + timedelta(hours=72)).isoformat()
    assert r2["wl-tag-owned"].governance_state == "UNREGISTERED_IN_GRACE"
    assert r2["wl-tag-owned"].grace_reason == "NO_OWNER"
    assert r2["wl-tag-owned"].is_sla_overdue is False

    # Triage owner is NEVER cleared by a tagless scan
    assert r2["wl-triage-owned"].owner == "triage-owner@acme.com"
    assert r2["wl-triage-owned"].owner_source == "triage"
    assert r2["wl-triage-owned"].governance_state == "SHADOW"

    # 73h after tag removal, w_tag_stripped finally expires to SHADOW
    r3 = {
        r.workload_id: r
        for r in store.reconcile_posture(
            _make_summary([w_tag_stripped, w_triage], scanned_at=t_removed + timedelta(hours=73)),
            reference_now=t_removed + timedelta(hours=73),
            root_dir=tmp_path,
        )
    }
    assert r3["wl-tag-owned"].governance_state == "SHADOW"
    assert r3["wl-tag-owned"].shadow_reason == "SLA_EXPIRED_NO_OWNER"
    assert r3["wl-tag-owned"].is_sla_overdue is True
    assert r3["wl-triage-owned"].governance_state == "SHADOW"


# ---------------------------------------------------------------------------
# 7. APPROVE requires owner; REJECT -> REJECTED and sticks across reconciles
# ---------------------------------------------------------------------------


def test_approve_without_owner_raises_value_error_and_reject_persists(tmp_path: Path) -> None:
    store = AIRegistryStore(db_path=tmp_path / "triage.sqlite3")
    w = _make_azure_workload("wl-triage-check", tags={})
    summary = _make_summary([w], scanned_at=T0)
    store.reconcile_posture(summary, reference_now=T0, root_dir=tmp_path)

    # Not-found workload still raises KeyError
    with pytest.raises(KeyError):
        store.apply_triage("does-not-exist", RegistryTriageRequest(action="APPROVE"), summary, reference_now=T0)

    # APPROVE without an owner on request or record raises ValueError
    with pytest.raises(ValueError, match="owner"):
        store.apply_triage("wl-triage-check", RegistryTriageRequest(action="APPROVE"), summary, reference_now=T0)

    # REJECT works without owner, transitions to REJECTED / REJECTED_AI, stops SLA
    rejected = store.apply_triage(
        "wl-triage-check",
        RegistryTriageRequest(action="REJECT", notes="Unauthorized endpoint"),
        summary,
        reference_now=T0 + timedelta(hours=80),
        root_dir=tmp_path,
    )
    assert rejected.triage_action == "REJECT"
    assert rejected.governance_state == "REJECTED"
    assert rejected.validation_status == "REJECTED_AI"
    assert rejected.is_sla_overdue is False
    assert rejected.hours_unassigned == 0.0
    assert rejected.grace_ends_at == ""

    # Stays REJECTED on subsequent reconciles (even past 72h and even if cloud tags appear)
    w_later = _make_azure_workload("wl-triage-check", tags={"Owner": "late-owner@acme.com"})
    after = store.reconcile_posture(
        _make_summary([w_later], scanned_at=T0 + timedelta(hours=120)),
        reference_now=T0 + timedelta(hours=120),
        root_dir=tmp_path,
    )[0]
    assert after.governance_state == "REJECTED"
    assert after.validation_status == "REJECTED_AI"
    assert after.is_sla_overdue is False
    assert after.hours_unassigned == 0.0

    # APPROVE with owner succeeds and records triage:APPROVE evidence
    approved = store.apply_triage(
        "wl-triage-check",
        RegistryTriageRequest(action="APPROVE", owner="sec-lead@acme.com"),
        summary,
        reference_now=T0 + timedelta(hours=121),
        root_dir=tmp_path,
    )
    assert approved.governance_state == "REGISTERED"
    assert approved.validation_status == "APPROVED_AI"
    assert approved.owner == "sec-lead@acme.com"
    assert approved.owner_source == "triage"
    assert "triage:APPROVE" in approved.registry_evidence


# ---------------------------------------------------------------------------
# 8. IaC evidence via extra_declarations (exact cloud+type+name match vs wrong type)
# ---------------------------------------------------------------------------


def test_extra_declarations_matches_same_cloud_type_name_and_rejects_type_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Enable strict mode so only IaC/registry evidence (plus owner) can produce REGISTERED
    monkeypatch.setenv("AISPM_OWNER_TAG_REGISTERS", "false")

    tf_text = '''
resource "aws_bedrockagent_agent" "support" {
  agent_name = "shared-ai-name"
}
'''
    decls = parse_iac_files(
        [{"path": "infra/main.tf", "text": tf_text}],
        repo_url="https://github.com/acme/infra",
        commit_sha="deadbeef1234",
    )
    assert len(decls) == 1

    matching_w = _make_aws_workload(
        "agent-match",
        name="shared-ai-name",
        resource_type="AWS::Bedrock::Agent",
        tags={"Owner": "alice@acme.com"},
    )
    wrong_type_w = _make_aws_workload(
        "kb-mismatch",
        name="shared-ai-name",
        resource_type="AWS::Bedrock::KnowledgeBase",
        tags={"Owner": "alice@acme.com"},
    )

    store = AIRegistryStore(db_path=tmp_path / "iac_evidence.sqlite3")
    records = {
        r.workload_id: r
        for r in store.reconcile_posture(
            _make_summary([matching_w, wrong_type_w], scanned_at=T0),
            reference_now=T0,
            root_dir=tmp_path,
            extra_declarations=decls,
        )
    }

    matched = records["agent-match"]
    expected_src = "https://github.com/acme/infra@deadbeef1234:infra/main.tf"
    assert matched.iac_matched is True
    assert matched.iac_source == expected_src
    assert f"iac:{expected_src}" in matched.registry_evidence
    assert matched.governance_state == "PROPOSED_APPROVED"
    assert matched.validation_status == "PENDING_REVIEW"

    # Same name, different resource type -> no match -> stays UNREGISTERED_IN_GRACE under strict mode
    mismatched = records["kb-mismatch"]
    assert mismatched.iac_matched is False
    assert mismatched.iac_source == ""
    assert mismatched.registry_evidence == []
    assert mismatched.governance_state == "UNREGISTERED_IN_GRACE"
    assert mismatched.grace_reason == "AWAITING_REGISTRY"


# ---------------------------------------------------------------------------
# 9. WorkflowStore: REJECTED records REJECT (not FLAG_SHADOW), legacy FLAG_SHADOW maps to REJECTED, SLA uses record.is_sla_overdue
# ---------------------------------------------------------------------------


def test_workflow_store_reject_uses_reject_action_and_board_uses_record_sla(tmp_path: Path) -> None:
    reg_store = AIRegistryStore(db_path=tmp_path / "wf_gov.sqlite3")
    wf = WorkflowStore(reg_store)

    w_reject = _make_azure_workload("wl-to-reject", tags={})
    w_overdue = _make_azure_workload("wl-overdue", tags={})
    summary = _make_summary([w_reject, w_overdue], scanned_at=T0)

    # Reconcile at T0 + 80h so both start as SLA-expired SHADOW
    reg_store.reconcile_posture(summary, reference_now=T0 + timedelta(hours=80), root_dir=tmp_path)

    # Transition wl-to-reject to REJECTED via workflow
    desc = wf.transition(
        summary,
        "wl-to-reject",
        WorkflowTransitionRequest(to_state="REJECTED", actor="sec-reviewer", note="Not approved"),
    )
    assert desc["state"] == "REJECTED"
    assert desc["sla"]["is_overdue"] is False

    # Underlying registry record must have triage_action == "REJECT" (NOT "FLAG_SHADOW")
    rec = reg_store.get_record("wl-to-reject", reference_now=T0 + timedelta(hours=80))
    assert rec is not None
    assert rec.triage_action == "REJECT"
    assert rec.governance_state == "REJECTED"
    assert rec.validation_status == "REJECTED_AI"
    assert rec.is_sla_overdue is False

    # derive_state maps both REJECT and legacy FLAG_SHADOW rows to REJECTED
    assert derive_state(rec) == "REJECTED"
    legacy_flagged = RegistryRecord(
        workload_id="wl-legacy-flag",
        asset_id="azure:sub-gov-001:wl-legacy-flag",
        name="wl-legacy-flag",
        workload_kind="NON_AGENT_LLM_APP",
        is_agent=False,
        iac_matched=False,
        iac_source="",
        validation_status="SHADOW_AI",
        triage_action="FLAG_SHADOW",
        first_seen_at=T0.isoformat(),
        updated_at=T0.isoformat(),
        hours_unassigned=10.0,
        governance_state="SHADOW",
        shadow_reason="MANUALLY_FLAGGED",
    )
    assert derive_state(legacy_flagged) == "SHADOW"

    # Board SLA counts use record.is_sla_overdue (only wl-overdue is overdue; wl-to-reject is NOT)
    board = wf.board(summary)
    assert board["sla_overdue"] == 1
    rejected_cards = board["cards"]["REJECTED"]
    assert len(rejected_cards) == 1
    assert rejected_cards[0]["workload_id"] == "wl-to-reject"
    assert rejected_cards[0]["is_sla_overdue"] is False


# ---------------------------------------------------------------------------
# 10. Upgrade resilience, IaC evidence preservation, owner promotion, and legacy migration
# ---------------------------------------------------------------------------


def test_interrupted_upgrade_backfills_empty_grace_started_at_on_next_open(tmp_path: Path) -> None:
    """DB with new columns present but empty grace_started_at (interrupted upgrade) must backfill on open."""
    db_path = tmp_path / "interrupted_upgrade.sqlite3"
    ten_days_ago = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()

    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE ai_registry (
                workload_id TEXT PRIMARY KEY,
                asset_id TEXT NOT NULL,
                name TEXT NOT NULL,
                workload_kind TEXT NOT NULL,
                is_agent INTEGER NOT NULL,
                iac_matched INTEGER NOT NULL,
                iac_source TEXT NOT NULL,
                validation_status TEXT NOT NULL,
                triage_action TEXT NOT NULL,
                owner TEXT,
                team TEXT,
                first_seen_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                sla_hours INTEGER NOT NULL,
                retired_with_active_traffic INTEGER NOT NULL DEFAULT 0,
                notes TEXT NOT NULL DEFAULT '',
                actor TEXT NOT NULL DEFAULT 'system',
                grace_started_at TEXT NOT NULL DEFAULT '',
                owner_source TEXT NOT NULL DEFAULT '',
                created_by_hint TEXT,
                registry_evidence TEXT NOT NULL DEFAULT '[]'
            )
            """
        )
        conn.execute(
            """
            INSERT INTO ai_registry VALUES (
                'azure:sub-gov-001:interrupted-shadow', 'azure:sub-gov-001:interrupted-shadow',
                'interrupted-shadow', 'NON_AGENT_LLM_APP', 0, 0, '', 'SHADOW_AI', 'PENDING_TRIAGE',
                NULL, NULL, ?, ?, 72, 0, '', 'system', '', '', NULL, '[]'
            )
            """,
            (ten_days_ago, ten_days_ago),
        )
        conn.commit()

    before_open = datetime.now(timezone.utc) - timedelta(seconds=1)
    store = AIRegistryStore(db_path=db_path)
    after_open = datetime.now(timezone.utc) + timedelta(seconds=1)

    rec = store.get_record("interrupted-shadow", reference_now=after_open)
    assert rec is not None
    assert rec.first_seen_at == ten_days_ago
    assert rec.governance_state == "UNREGISTERED_IN_GRACE"
    assert rec.grace_reason == "NO_OWNER"
    assert rec.is_sla_overdue is False
    grace_dt = datetime.fromisoformat(rec.grace_started_at)
    assert before_open <= grace_dt <= after_open


def test_concurrent_upgrade_tolerates_duplicate_column_and_backfills(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two stores racing on an old-schema DB (one adds columns without backfill) must not crash and must backfill."""
    db_path = tmp_path / "concurrent_upgrade.sqlite3"
    ten_days_ago = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()

    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE ai_registry (
                workload_id TEXT PRIMARY KEY,
                asset_id TEXT NOT NULL,
                name TEXT NOT NULL,
                workload_kind TEXT NOT NULL,
                is_agent INTEGER NOT NULL,
                iac_matched INTEGER NOT NULL,
                iac_source TEXT NOT NULL,
                validation_status TEXT NOT NULL,
                triage_action TEXT NOT NULL,
                owner TEXT,
                team TEXT,
                first_seen_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                sla_hours INTEGER NOT NULL,
                retired_with_active_traffic INTEGER NOT NULL DEFAULT 0,
                notes TEXT NOT NULL DEFAULT '',
                actor TEXT NOT NULL DEFAULT 'system'
            )
            """
        )
        conn.execute(
            """
            INSERT INTO ai_registry VALUES (
                'azure:sub-gov-001:raced-row', 'azure:sub-gov-001:raced-row', 'raced-row',
                'NON_AGENT_LLM_APP', 0, 0, '', 'SHADOW_AI', 'PENDING_TRIAGE',
                NULL, NULL, ?, ?, 72, 0, '', 'system'
            )
            """,
            (ten_days_ago, ten_days_ago),
        )
        conn.commit()

    # Simulate process A having run ALTER TABLE (without backfill) AFTER process B read PRAGMA table_info
    real_open = registry_store.open_db_connection
    injected_race = {"done": False}

    class _RacingConnProxy:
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
            res = self._inner.execute(sql, params)
            if not injected_race["done"] and "pragma table_info(ai_registry)" in sql.lower():
                injected_race["done"] = True
                rows = res.fetchall()
                self._inner.commit()
                # Another connection adds the columns right after PRAGMA table_info returns, without backfilling
                with sqlite3.connect(db_path) as other:
                    other.execute("ALTER TABLE ai_registry ADD COLUMN grace_started_at TEXT NOT NULL DEFAULT ''")
                    other.execute("ALTER TABLE ai_registry ADD COLUMN owner_source TEXT NOT NULL DEFAULT ''")
                    other.execute("ALTER TABLE ai_registry ADD COLUMN created_by_hint TEXT")
                    other.execute("ALTER TABLE ai_registry ADD COLUMN registry_evidence TEXT NOT NULL DEFAULT '[]'")
                    other.commit()

                class _StaticCursor:
                    def fetchall(self):
                        return rows

                return _StaticCursor()
            return res

        def __getattr__(self, name: str):
            return getattr(self._inner, name)

    monkeypatch.setattr(
        registry_store,
        "open_db_connection",
        lambda backend, **kw: _RacingConnProxy(real_open(backend, **kw)),
    )

    before_open = datetime.now(timezone.utc) - timedelta(seconds=1)
    store1 = AIRegistryStore(db_path=db_path)
    after_open = datetime.now(timezone.utc) + timedelta(seconds=1)
    assert injected_race["done"] is True

    # Opening a second store afterwards must also succeed and keep the backfilled clock
    monkeypatch.setattr(registry_store, "open_db_connection", real_open)
    store2 = AIRegistryStore(db_path=db_path)

    r1 = store1.get_record("raced-row", reference_now=after_open)
    r2 = store2.get_record("raced-row", reference_now=after_open)
    assert r1 is not None and r2 is not None
    assert r1.governance_state == "UNREGISTERED_IN_GRACE"
    assert r2.governance_state == "UNREGISTERED_IN_GRACE"
    assert r1.is_sla_overdue is False
    assert r1.grace_started_at == r2.grace_started_at
    grace_dt = datetime.fromisoformat(r1.grace_started_at)
    assert before_open <= grace_dt <= after_open


def test_reconcile_without_extra_declarations_preserves_stored_iac_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reconciling with extra_declarations=None (e.g. workflow board) must not wipe stored IaC evidence."""
    monkeypatch.setenv("AISPM_OWNER_TAG_REGISTERS", "false")

    tf_text = '''
resource "aws_bedrockagent_agent" "support" {
  agent_name = "strict-iac-agent"
}
'''
    decls = parse_iac_files(
        [{"path": "infra/main.tf", "text": tf_text}],
        repo_url="https://github.com/acme/infra",
        commit_sha="deadbeef1234",
    )
    aws_w = _make_aws_workload(
        "strict-iac-agent",
        name="strict-iac-agent",
        resource_type="AWS::Bedrock::Agent",
        tags={"Owner": "alice@acme.com"},
    )
    summary = _make_summary([aws_w], scanned_at=T0)
    store = AIRegistryStore(db_path=tmp_path / "iac_persist.sqlite3")
    wf = WorkflowStore(store)

    # 1. Reconcile WITH declarations -> REGISTERED with iac:... evidence
    expected_src = "https://github.com/acme/infra@deadbeef1234:infra/main.tf"
    r1 = store.reconcile_posture(summary, reference_now=T0, root_dir=tmp_path, extra_declarations=decls)[0]
    assert r1.governance_state == "PROPOSED_APPROVED"
    assert r1.iac_matched is True
    assert r1.iac_source == expected_src
    assert r1.registry_evidence == [f"iac:{expected_src}"]

    # 2. Workflow board reconciles WITHOUT extra_declarations (None) -> must preserve IaC evidence & PROPOSED_APPROVED
    board = wf.board(summary)
    rec_after_board = store.get_record("strict-iac-agent", reference_now=T0 + timedelta(hours=80))
    assert rec_after_board is not None
    assert rec_after_board.governance_state == "PROPOSED_APPROVED"
    assert rec_after_board.is_sla_overdue is False
    assert rec_after_board.iac_matched is True
    assert rec_after_board.iac_source == expected_src
    assert f"iac:{expected_src}" in rec_after_board.registry_evidence
    assert rec_after_board.is_sla_overdue is False

    # 3. Direct reconcile with extra_declarations=None past 72h also preserves it
    r2 = store.reconcile_posture(summary, reference_now=T0 + timedelta(hours=80), root_dir=tmp_path)[0]
    assert r2.governance_state == "PROPOSED_APPROVED"
    assert r2.iac_matched is True
    assert r2.iac_source == expected_src
    assert f"iac:{expected_src}" in r2.registry_evidence

    # 4. Passing an explicit empty declaration list DOES replace/clear the stored IaC evidence
    r3 = store.reconcile_posture(
        summary,
        reference_now=T0 + timedelta(hours=80),
        root_dir=tmp_path,
        extra_declarations=[],
    )[0]
    assert r3.iac_matched is False
    assert r3.iac_source == ""
    assert r3.registry_evidence == []
    assert r3.governance_state == "SHADOW"
    assert r3.shadow_reason == "SLA_EXPIRED_UNREGISTERED"
    assert r3.is_sla_overdue is True


def test_approve_relying_on_tag_owner_promotes_owner_source_to_triage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APPROVE reusing an existing tag owner must set owner_source='triage' so tag removal cannot clear it."""
    monkeypatch.delenv("AISPM_OWNER_TAG_REGISTERS", raising=False)
    store = AIRegistryStore(db_path=tmp_path / "approve_tag_owner.sqlite3")

    w_tagged = _make_azure_workload("wl-approve-tag", tags={"Owner": "tag-owner@acme.com"})
    s1 = _make_summary([w_tagged], scanned_at=T0)
    r1 = store.reconcile_posture(s1, reference_now=T0, root_dir=tmp_path)[0]
    assert r1.owner == "tag-owner@acme.com"
    assert r1.owner_source == "tag"

    # Reviewer approves without re-typing owner (relying on the existing tag owner)
    approved = store.apply_triage(
        "wl-approve-tag",
        RegistryTriageRequest(action="APPROVE", notes="Verified owner"),
        s1,
        reference_now=T0 + timedelta(hours=1),
        root_dir=tmp_path,
    )
    assert approved.owner == "tag-owner@acme.com"
    assert approved.owner_source == "triage"
    assert approved.governance_state == "REGISTERED"

    # Later scan has cloud tag removed -> approved owner must NOT be cleared
    w_untagged = _make_azure_workload("wl-approve-tag", tags={})
    r2 = store.reconcile_posture(
        _make_summary([w_untagged], scanned_at=T0 + timedelta(hours=10)),
        reference_now=T0 + timedelta(hours=10),
        root_dir=tmp_path,
    )[0]
    assert r2.owner == "tag-owner@acme.com"
    assert r2.owner_source == "triage"
    assert r2.governance_state == "REGISTERED"


def test_upgrade_legacy_owner_clears_created_by_and_promotes_real_owner_to_triage(tmp_path: Path) -> None:
    """Upgraded pre-existing owners start as DB 'legacy'; created_by matches clear & restart grace, others become 'triage'."""
    db_path = tmp_path / "legacy_owners.sqlite3"
    ten_days_ago = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()

    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE ai_registry (
                workload_id TEXT PRIMARY KEY,
                asset_id TEXT NOT NULL,
                name TEXT NOT NULL,
                workload_kind TEXT NOT NULL,
                is_agent INTEGER NOT NULL,
                iac_matched INTEGER NOT NULL,
                iac_source TEXT NOT NULL,
                validation_status TEXT NOT NULL,
                triage_action TEXT NOT NULL,
                owner TEXT,
                team TEXT,
                first_seen_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                sla_hours INTEGER NOT NULL,
                retired_with_active_traffic INTEGER NOT NULL DEFAULT 0,
                notes TEXT NOT NULL DEFAULT '',
                actor TEXT NOT NULL DEFAULT 'system'
            )
            """
        )
        conn.execute(
            """
            INSERT INTO ai_registry VALUES (
                'azure:sub-gov-001:wl-from-creator', 'azure:sub-gov-001:wl-from-creator', 'wl-from-creator',
                'NON_AGENT_LLM_APP', 0, 0, '', 'SHADOW_AI', 'PENDING_TRIAGE',
                'Creator@Acme.com', NULL, ?, ?, 72, 0, '', 'system'
            )
            """,
            (ten_days_ago, ten_days_ago),
        )
        conn.execute(
            """
            INSERT INTO ai_registry VALUES (
                'azure:sub-gov-001:wl-real-owner', 'azure:sub-gov-001:wl-real-owner', 'wl-real-owner',
                'NON_AGENT_LLM_APP', 0, 0, '', 'SHADOW_AI', 'ASSIGN_OWNER',
                'real-owner@acme.com', 'ai-sec', ?, ?, 72, 0, '', 'admin'
            )
            """,
            (ten_days_ago, ten_days_ago),
        )
        conn.commit()

    store = AIRegistryStore(db_path=db_path)

    # Upgrade backfill writes 'legacy' for pre-existing owners in the database
    with sqlite3.connect(db_path) as conn:
        sources = dict(conn.execute("SELECT name, owner_source FROM ai_registry").fetchall())
    assert sources == {"wl-from-creator": "legacy", "wl-real-owner": "legacy"}

    # First reconcile sees the workloads:
    # - wl-from-creator has created_by matching 'Creator@Acme.com' (case-insensitive) -> cleared, grace starts now
    # - wl-real-owner has a different created_by -> promoted to owner_source='triage'
    t_scan = datetime.now(timezone.utc) + timedelta(hours=5)
    w_creator = _make_azure_workload(
        "wl-from-creator",
        tags={},
        raw_evidence={"arm_account": {"tags": {}, "created_by": "creator@acme.com"}},
    )
    w_real = _make_azure_workload(
        "wl-real-owner",
        tags={},
        raw_evidence={"arm_account": {"tags": {}, "created_by": "ci-bot@acme.com"}},
    )
    records = {
        r.workload_id: r
        for r in store.reconcile_posture(
            _make_summary([w_creator, w_real], scanned_at=t_scan),
            reference_now=t_scan,
            root_dir=tmp_path,
        )
    }

    rec_creator = records["wl-from-creator"]
    assert rec_creator.owner is None
    assert rec_creator.owner_source == ""
    assert rec_creator.created_by_hint == "creator@acme.com"
    assert rec_creator.grace_started_at == t_scan.isoformat()
    assert rec_creator.governance_state == "UNREGISTERED_IN_GRACE"
    assert rec_creator.grace_reason == "NO_OWNER"
    assert rec_creator.is_sla_overdue is False

    rec_real = records["wl-real-owner"]
    assert rec_real.owner == "real-owner@acme.com"
    assert rec_real.owner_source == "triage"
    assert rec_real.created_by_hint == "ci-bot@acme.com"
    assert rec_real.governance_state in {"UNREGISTERED_IN_GRACE", "PROPOSED_APPROVED"}

    # Verify DB now persists '' and 'triage' (not 'legacy')
    with sqlite3.connect(db_path) as conn:
        sources_after = dict(conn.execute("SELECT name, owner_source FROM ai_registry").fetchall())
    assert sources_after == {"wl-from-creator": "", "wl-real-owner": "triage"}


def test_upgrade_rewrites_workflow_rejected_flag_shadow_to_reject(tmp_path: Path) -> None:
    """Upgrade backfill rewrites FLAG_SHADOW -> REJECT when latest ai_workflow_events.to_state is 'REJECTED'."""
    db_path = tmp_path / "legacy_wf_reject.sqlite3"
    ten_days_ago = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()

    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE ai_registry (
                workload_id TEXT PRIMARY KEY,
                asset_id TEXT NOT NULL,
                name TEXT NOT NULL,
                workload_kind TEXT NOT NULL,
                is_agent INTEGER NOT NULL,
                iac_matched INTEGER NOT NULL,
                iac_source TEXT NOT NULL,
                validation_status TEXT NOT NULL,
                triage_action TEXT NOT NULL,
                owner TEXT,
                team TEXT,
                first_seen_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                sla_hours INTEGER NOT NULL,
                retired_with_active_traffic INTEGER NOT NULL DEFAULT 0,
                notes TEXT NOT NULL DEFAULT '',
                actor TEXT NOT NULL DEFAULT 'system'
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE ai_workflow_events (
                event_id TEXT PRIMARY KEY,
                seq INTEGER NOT NULL,
                workload_id TEXT NOT NULL,
                at TEXT NOT NULL,
                actor TEXT NOT NULL,
                from_state TEXT NOT NULL,
                to_state TEXT NOT NULL,
                note TEXT NOT NULL DEFAULT ''
            )
            """
        )
        for wid in ("wl-wf-rejected", "wl-manual-flag", "wl-reopened-after-reject"):
            aid = f"azure:sub-gov-001:{wid}"
            conn.execute(
                """
                INSERT INTO ai_registry VALUES (
                    ?, ?, ?, 'NON_AGENT_LLM_APP', 0, 0, '', 'SHADOW_AI', 'FLAG_SHADOW',
                    NULL, NULL, ?, ?, 72, 0, '', 'reviewer'
                )
                """,
                (aid, aid, wid, ten_days_ago, ten_days_ago),
            )
        # wl-wf-rejected: latest workflow event is REJECTED -> should rewrite to REJECT
        conn.execute(
            """
            INSERT INTO ai_workflow_events VALUES (
                'ev-1', 1, 'azure:sub-gov-001:wl-wf-rejected', ?, 'reviewer', 'CLASSIFIED', 'REJECTED', 'deny'
            )
            """,
            (ten_days_ago,),
        )
        # wl-reopened-after-reject: was REJECTED at seq 2, then moved to REMEDIATING at seq 3 -> keep FLAG_SHADOW
        conn.execute(
            """
            INSERT INTO ai_workflow_events VALUES (
                'ev-2', 2, 'azure:sub-gov-001:wl-reopened-after-reject', ?, 'reviewer', 'CLASSIFIED', 'REJECTED', 'deny'
            )
            """,
            (ten_days_ago,),
        )
        conn.execute(
            """
            INSERT INTO ai_workflow_events VALUES (
                'ev-3', 3, 'azure:sub-gov-001:wl-reopened-after-reject', ?, 'reviewer', 'REJECTED', 'REMEDIATING', 'fixing'
            )
            """,
            (ten_days_ago,),
        )
        conn.commit()

    store = AIRegistryStore(db_path=db_path)

    wf_rej = store.get_record("wl-wf-rejected")
    manual = store.get_record("wl-manual-flag")
    reopened = store.get_record("wl-reopened-after-reject")

    assert wf_rej is not None
    assert wf_rej.triage_action == "REJECT"
    assert wf_rej.governance_state == "REJECTED"
    assert wf_rej.validation_status == "REJECTED_AI"
    assert wf_rej.is_sla_overdue is False

    assert manual is not None
    assert manual.triage_action == "FLAG_SHADOW"
    assert manual.governance_state == "SHADOW"
    assert manual.shadow_reason == "MANUALLY_FLAGGED"

    assert reopened is not None
    assert reopened.triage_action == "FLAG_SHADOW"
    assert reopened.governance_state == "SHADOW"
    assert reopened.shadow_reason == "MANUALLY_FLAGGED"


def test_grace_clock_starts_when_the_registry_first_sees_an_old_scan(tmp_path: Path) -> None:
    """A workload first learned about from a scan taken 10 days ago still gets its full 72h grace window."""
    store = AIRegistryStore(db_path=tmp_path / "old_scan.sqlite3")
    old_scan_time = T0 - timedelta(days=10)
    summary = _make_summary([_make_azure_workload("wl-old-scan")], scanned_at=old_scan_time)

    (rec,) = store.reconcile_posture(summary, reference_now=T0, root_dir=tmp_path)

    assert rec.first_seen_at == old_scan_time.isoformat()  # when it was observed
    assert rec.grace_started_at == T0.isoformat()  # when the registry learned of it
    assert rec.governance_state == "UNREGISTERED_IN_GRACE"
    assert rec.is_sla_overdue is False
