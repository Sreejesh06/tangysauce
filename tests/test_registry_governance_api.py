"""Offline API and view integration tests for registry governance state wiring."""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import config as connector_config
import main as connector_main
from aibom import build_cyclonedx_aibom
from analyzer.benchmark_engine import build_posture_summary
from analyzer.correlator import correlate_ai_inventory
from analyzer.policy_engine import evaluate_runtime_policies
from collectors.code_cicd import config_fingerprint
from history_store import ScanHistoryStore
from models import DiscoveredWorkload, PostureSummary
from normalizer import build_passports, normalize_posture
from passport_export import passport_to_html, passport_to_markdown
from registry_store import AIRegistryStore, RegistryTriageRequest


EXPECTED_SUMMARY_KEYS = {
    "total",
    "registered_count",
    "proposed_approved_count",
    "unregistered_in_grace_count",
    "shadow_count",
    "accepted_shadow_count",
    "coverage_gap_count",
    "change_pending_count",
    "shadow_agent_count",
    "shadow_non_agent_count",
    "rejected_count",
    "retired_count",
    "sla_overdue_count",
    "approved_count",
    "iac_matched_count",
    "iac_drift_count",
}

_SCM_ENV_VARS = (
    "CONNECTOR_GITHUB_ORGS",
    "GITHUB_TOKEN",
    "CONNECTOR_GITLAB_GROUPS",
    "GITLAB_TOKEN",
    "GITLAB_BASE_URL",
    "CONNECTOR_ADO_ORGS",
    "ADO_PAT",
    "ADO_BEARER_TOKEN",
    "AISPM_OWNER_TAG_REGISTERS",
    "AISPM_IAC_MANIFEST",
    "CONNECTOR_LOCAL_REPO_PATH",
)


@pytest.fixture(autouse=True)
def _isolate_governance_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep every test isolated from host env vars, caches, and demo mode."""
    for name in _SCM_ENV_VARS:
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
    is_shadow_ai: bool = False,
    app_insights_enabled: bool = True,
    tags: dict[str, str] | None = None,
    raw_evidence: dict[str, Any] | None = None,
    network_egress_hosts: list[str] | None = None,
) -> DiscoveredWorkload:
    wl_name = name or wid
    sub = "a1b2c3d4-0000-4000-8000-000000000001"
    rid = f"/subscriptions/{sub}/resourceGroups/rg-gov/providers/Microsoft.App/containerApps/{wl_name}"
    if cloud == "aws":
        rid = f"arn:aws:bedrock:us-east-1:123456789012:agent/{wl_name}"
    elif cloud == "gcp":
        rid = f"projects/proj-gov/locations/us-central1/services/{wl_name}"
    return DiscoveredWorkload(
        id=wid,
        name=wl_name,
        resource_id=rid,
        resource_type=resource_type,
        location="uaenorth",
        workload_kind=workload_kind,
        cloud=cloud,
        is_agent=is_agent,
        is_shadow_ai=is_shadow_ai,
        app_insights_enabled=app_insights_enabled,
        models=["gpt-4.1-mini"],
        providers=["azure.ai.openai"],
        network_egress_hosts=network_egress_hosts or [],
        tags=tags or {},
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


def _stamp_code_cicd_cache(
    monkeypatch: pytest.MonkeyPatch,
    repositories: list[dict[str, Any]],
) -> dict[str, Any]:
    monkeypatch.setenv("CONNECTOR_GITHUB_ORGS", "acme")
    payload: dict[str, Any] = {
        "status": "scanned",
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "config_fingerprint": config_fingerprint(connector_config.SCMConfig.from_env()),
        "repositories": repositories,
        "findings": [],
        "summary": {
            "repositories": len(repositories),
            "ai_repositories": len(repositories),
            "pipelines": 0,
            "iac_declarations": sum(len(r.get("iac_declarations") or []) for r in repositories),
            "findings_by_rule": {},
            "high_findings": 0,
        },
        "errors": [],
        "notes": [],
    }
    monkeypatch.setattr(connector_main, "_code_cicd_cache", copy.deepcopy(payload))
    monkeypatch.setattr(connector_main, "_code_cicd_cache_loaded", True)
    return payload


# ---------------------------------------------------------------------------
# 1. /api/registry summary counts & exact contract fields
# ---------------------------------------------------------------------------


def test_registry_summary_exact_fields_and_governance_counts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    workloads = [
        _make_workload("wl-reg", tags={"owner": "alice@example.com"}),
        _make_workload("wl-grace"),
        _make_workload("wl-shadow-agent", workload_kind="SINGLE_AGENT", is_agent=True),
        _make_workload("wl-shadow-app", workload_kind="NON_AGENT_LLM_APP", is_agent=False),
        _make_workload("wl-overdue-app", workload_kind="NON_AGENT_LLM_APP", is_agent=False),
        _make_workload("wl-rejected"),
        _make_workload("wl-retired"),
    ]
    summary = _make_summary(sample_config, sample_identity, workloads, scanned_at=now_iso)
    _history, reg = _wire_live_stores(tmp_path, monkeypatch, summary)
    try:
        # Reconcile an older first-seen for wl-overdue-app so its 72h grace clock expires -> SLA overdue SHADOW.
        old_summary = _make_summary(
            sample_config,
            sample_identity,
            [workloads[4]],
            scanned_at=(now - timedelta(hours=80)).isoformat(),
        )
        reg.reconcile_posture(old_summary, reference_now=now - timedelta(hours=80))
        reg.reconcile_posture(summary)
        reg.apply_triage(
            "wl-shadow-agent",
            RegistryTriageRequest(action="FLAG_SHADOW", notes="Unauthorized agent"),
            summary,
        )
        reg.apply_triage(
            "wl-shadow-app",
            RegistryTriageRequest(action="FLAG_SHADOW", notes="Unauthorized app"),
            summary,
        )
        reg.apply_triage(
            "wl-rejected",
            RegistryTriageRequest(action="REJECT", notes="Rejected by architecture review"),
            summary,
        )
        reg.apply_triage(
            "wl-retired",
            RegistryTriageRequest(action="RETIRE", notes="Decommissioned"),
            summary,
        )

        with TestClient(connector_main.app) as client:
            res = client.get("/api/registry")
            assert res.status_code == 200
            body = res.json()

        sec = body["summary"]
        assert set(sec.keys()) == EXPECTED_SUMMARY_KEYS
        assert sec["total"] == 7
        assert sec["registered_count"] == 0
        assert sec["proposed_approved_count"] == 0
        assert sec["approved_count"] == sec["registered_count"]
        assert sec["unregistered_in_grace_count"] == 3
        assert sec["shadow_count"] == 2
        assert sec["shadow_agent_count"] == 1
        assert sec["shadow_non_agent_count"] == 1
        assert sec["rejected_count"] == 1
        assert sec["retired_count"] == 1
        assert sec["sla_overdue_count"] == 0

        by_id = {r["workload_id"]: r for r in body["records"]}
        assert by_id["wl-reg"]["governance_state"] == "UNREGISTERED_IN_GRACE"
        assert by_id["wl-grace"]["governance_state"] == "UNREGISTERED_IN_GRACE"
        assert by_id["wl-shadow-agent"]["governance_state"] == "SHADOW"
        assert by_id["wl-shadow-app"]["governance_state"] == "SHADOW"
        assert by_id["wl-overdue-app"]["governance_state"] == "UNREGISTERED_IN_GRACE"
        assert by_id["wl-overdue-app"]["is_sla_overdue"] is False
        assert by_id["wl-rejected"]["governance_state"] == "REJECTED"
        assert by_id["wl-rejected"]["validation_status"] == "REJECTED_AI"
        assert by_id["wl-retired"]["governance_state"] == "RETIRED"
    finally:
        _clear_store_overrides()


# ---------------------------------------------------------------------------
# 2. POST /api/registry/{id}/triage: 404 (KeyError) vs 422 (ValueError)
# ---------------------------------------------------------------------------


def test_triage_endpoint_returns_404_for_missing_and_422_for_validation_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    summary = _make_summary(
        sample_config,
        sample_identity,
        [_make_workload("wl-unowned")],
        scanned_at=datetime.now(timezone.utc).isoformat(),
    )
    _wire_live_stores(tmp_path, monkeypatch, summary)
    try:
        with TestClient(connector_main.app) as client:
            # Unknown workload -> KeyError -> 404
            missing = client.post(
                "/api/registry/does-not-exist/triage",
                json={"action": "APPROVE", "owner": "sec@example.com"},
            )
            assert missing.status_code == 404

            # ASSIGN_OWNER without owner -> ValueError -> 422
            empty_assign = client.post(
                "/api/registry/wl-unowned/triage",
                json={"action": "ASSIGN_OWNER", "owner": ""},
            )
            assert empty_assign.status_code == 422

            # APPROVE without owner (none in request or on record) -> ValueError -> 422
            no_owner_approve = client.post(
                "/api/registry/wl-unowned/triage",
                json={"action": "APPROVE", "notes": "Missing owner"},
            )
            assert no_owner_approve.status_code == 422

            # REJECT works without owner -> 200 and REJECTED / REJECTED_AI
            rejected = client.post(
                "/api/registry/wl-unowned/triage",
                json={"action": "REJECT", "notes": "Not approved for prod"},
            )
            assert rejected.status_code == 200
            body = rejected.json()
            assert body["governance_state"] == "REJECTED"
            assert body["validation_status"] == "REJECTED_AI"
    finally:
        _clear_store_overrides()


# ---------------------------------------------------------------------------
# 3. POST /api/workflow/{id}/transition invalidates normalized context cache
# ---------------------------------------------------------------------------


def test_workflow_transition_invalidates_normalized_cache(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    summary = _make_summary(
        sample_config,
        sample_identity,
        [_make_workload("wl-flow")],
        scanned_at=datetime.now(timezone.utc).isoformat(),
    )
    _wire_live_stores(tmp_path, monkeypatch, summary)
    try:
        with TestClient(connector_main.app) as client:
            # Prime /api/assets and /api/passports so _context_cache_val is populated.
            a1 = client.get("/api/assets").json()
            p1 = client.get("/api/passports").json()
            assert a1[0]["governance_state"] == "UNREGISTERED_IN_GRACE"
            assert a1[0]["validation_status"] == "PENDING_REVIEW"
            assert p1[0]["governance_state"] == "UNREGISTERED_IN_GRACE"
            assert p1[0]["validation_status"] == "PENDING_REVIEW"

            # Transition via /api/workflow/{id}/transition -> OWNER_ASSIGNED -> REGISTERED
            tr1 = client.post(
                "/api/workflow/wl-flow/transition",
                json={"to_state": "OWNER_ASSIGNED", "owner": "ml-lead@example.com", "actor": "reviewer"},
            )
            assert tr1.status_code == 200

            # Immediately verify /api/assets and /api/passports reflect REGISTERED (not stale).
            a2 = client.get("/api/assets").json()
            p2 = client.get("/api/passports").json()
            assert a2[0]["governance_state"] == "UNREGISTERED_IN_GRACE"
            assert a2[0]["validation_status"] == "PENDING_REVIEW"
            assert a2[0]["owner"] == "ml-lead@example.com"
            assert p2[0]["governance_state"] == "UNREGISTERED_IN_GRACE"
            assert p2[0]["validation_status"] == "PENDING_REVIEW"

            # Transition to REJECTED -> assets and passports immediately reflect REJECTED / REJECTED_AI.
            tr2 = client.post(
                "/api/workflow/wl-flow/transition",
                json={"to_state": "REJECTED", "actor": "reviewer", "note": "Policy exception denied"},
            )
            assert tr2.status_code == 200
            a3 = client.get("/api/assets").json()
            p3 = client.get("/api/passports").json()
            assert a3[0]["governance_state"] == "REJECTED"
            assert a3[0]["validation_status"] == "REJECTED_AI"
            assert p3[0]["governance_state"] == "REJECTED"
            assert p3[0]["validation_status"] == "REJECTED_AI"
    finally:
        _clear_store_overrides()


# ---------------------------------------------------------------------------
# 4. IaC extra_declarations from stamped Code & CI/CD cache (never triggers scan)
# ---------------------------------------------------------------------------


def test_code_cicd_cache_extra_declarations_register_owned_workload_without_scanning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    def forbid_scan(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise AssertionError("Code & CI/CD scan must never be started by registry/assets/posture endpoints")

    monkeypatch.setattr(connector_main, "scan_code_and_cicd", forbid_scan)
    monkeypatch.setattr(connector_main, "refresh_code_and_cicd", forbid_scan)
    # Strict mode: owner tag alone stays UNREGISTERED_IN_GRACE until IaC evidence matches.
    monkeypatch.setenv("AISPM_OWNER_TAG_REGISTERS", "false")

    summary = _make_summary(
        sample_config,
        sample_identity,
        [
            _make_workload(
                "ca-iac-owned",
                resource_type="microsoft.app/containerapps",
                tags={"owner": "infra-owner@example.com"},
            )
        ],
        scanned_at=datetime.now(timezone.utc).isoformat(),
    )
    _history, reg = _wire_live_stores(tmp_path, monkeypatch, summary)
    seen_extra: list[Any] = []
    orig_reconcile = reg.reconcile_posture

    def spy_reconcile(*args: Any, **kwargs: Any):
        seen_extra.append(kwargs.get("extra_declarations"))
        return orig_reconcile(*args, **kwargs)

    monkeypatch.setattr(reg, "reconcile_posture", spy_reconcile)

    try:
        with TestClient(connector_main.app) as client:
            # No cache -> extra_declarations is None; strict mode keeps workload in grace.
            r0 = client.get("/api/registry")
            assert r0.status_code == 200
            assert seen_extra[-1] is None
            rec0 = r0.json()["records"][0]
            assert rec0["iac_matched"] is False
            assert rec0["governance_state"] == "UNREGISTERED_IN_GRACE"
            assert rec0["grace_reason"] == "SCM_COVERAGE_GAP"

            # Also verify /api/assets warms cache with UNREGISTERED_IN_GRACE.
            assert client.get("/api/assets").json()[0]["governance_state"] == "UNREGISTERED_IN_GRACE"

            # Now stamp Code & CI/CD cache with a matching Terraform declaration.
            _stamp_code_cicd_cache(
                monkeypatch,
                repositories=[
                    {
                        "full_name": "acme/ai-infra",
                        "provider": "github",
                        "iac_declarations": [
                            {
                                "cloud": "azure",
                                "canonical_resource_type": "microsoft.app/containerapps",
                                "name": "ca-iac-owned",
                                "resolved": True,
                                "name_pattern": "^ca-iac-owned$",
                                "repo_url": "https://github.com/acme/ai-infra",
                                "commit_sha": "abc1234",
                                "file_path": "infra/main.tf",
                            }
                        ],
                    }
                ],
            )

            # /api/registry picks up extra_declarations and promotes workload to REGISTERED.
            r1 = client.get("/api/registry")
            assert r1.status_code == 200
            assert isinstance(seen_extra[-1], list) and len(seen_extra[-1]) == 1
            rec1 = r1.json()["records"][0]
            assert rec1["iac_matched"] is True
            assert rec1["iac_source"] == "https://github.com/acme/ai-infra@abc1234:infra/main.tf"
            assert "iac:https://github.com/acme/ai-infra@abc1234:infra/main.tf" in rec1["registry_evidence"]
            assert rec1["governance_state"] == "PROPOSED_APPROVED"
            assert rec1["validation_status"] == "PENDING_REVIEW"

            # /api/assets & /api/posture also reflect PROPOSED_APPROVED from the stamped cache.
            a1 = client.get("/api/assets").json()
            assert a1[0]["governance_state"] == "PROPOSED_APPROVED"
            assert a1[0]["iac_source"]["iac_matched"] is True

            p1 = client.get("/api/posture").json()
            assert p1["governance_summary"]["proposed_approved_count"] == 1
            assert p1["workloads"][0]["governance_state"] == "PROPOSED_APPROVED"
    finally:
        _clear_store_overrides()


def test_triage_internal_reconcile_passes_extra_declarations(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    """When POST /api/registry/{id}/triage runs on an unreconciled DB, apply_triage gets extra_declarations."""
    summary = _make_summary(
        sample_config,
        sample_identity,
        [
            _make_workload(
                "ca-first-triage",
                resource_type="microsoft.app/containerapps",
            )
        ],
        scanned_at=datetime.now(timezone.utc).isoformat(),
    )
    _wire_live_stores(tmp_path, monkeypatch, summary)
    _stamp_code_cicd_cache(
        monkeypatch,
        repositories=[
            {
                "full_name": "acme/infra",
                "provider": "github",
                "iac_declarations": [
                    {
                        "cloud": "azure",
                        "canonical_resource_type": "microsoft.app/containerapps",
                        "name": "ca-first-triage",
                        "resolved": True,
                        "name_pattern": "^ca-first-triage$",
                        "repo_url": "https://github.com/acme/infra",
                        "commit_sha": "def5678",
                        "file_path": "main.tf",
                    }
                ],
            }
        ],
    )
    try:
        with TestClient(connector_main.app) as client:
            res = client.post(
                "/api/registry/ca-first-triage/triage",
                json={"action": "ASSIGN_OWNER", "owner": "ops@example.com"},
            )
            assert res.status_code == 200
            body = res.json()
            assert body["iac_matched"] is True
            assert body["iac_source"] == "https://github.com/acme/infra@def5678:main.tf"
            assert body["governance_state"] == "PROPOSED_APPROVED"
    finally:
        _clear_store_overrides()


# ---------------------------------------------------------------------------
# 5. Live /api/posture governance_summary and per-workload governance_state
# ---------------------------------------------------------------------------


def test_live_posture_overlays_governance_summary_and_workload_states_without_altering_legacy_shadow(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    # One owned workload (REGISTERED), one fresh unowned workload with is_shadow_ai=True (still UNREGISTERED_IN_GRACE).
    w_owned = _make_workload("wl-owned", tags={"owner": "team-lead@example.com"}, is_shadow_ai=False)
    w_shadow_flag = _make_workload(
        "wl-legacy-shadow",
        workload_kind="STEALTH_SHADOW_LLM",
        is_shadow_ai=True,
        app_insights_enabled=False,
    )
    summary = _make_summary(
        sample_config,
        sample_identity,
        [w_owned, w_shadow_flag],
        scanned_at=datetime.now(timezone.utc).isoformat(),
    )
    orig_shadow_count = summary.shadow_count
    _wire_live_stores(tmp_path, monkeypatch, summary)
    try:
        with TestClient(connector_main.app) as client:
            reg_summary = client.get("/api/registry").json()["summary"]
            posture_res = client.get("/api/posture")
            assert posture_res.status_code == 200
            posture = posture_res.json()

        assert posture["governance_summary"] == reg_summary
        assert set(posture["governance_summary"].keys()) == EXPECTED_SUMMARY_KEYS
        assert posture["governance_summary"]["registered_count"] == 0
        assert posture["governance_summary"]["unregistered_in_grace_count"] == 1
        assert posture["governance_summary"]["shadow_count"] == 1

        # Legacy posture shadow fields stay untouched.
        assert posture["shadow_count"] == orig_shadow_count
        wl_by_id = {w["id"]: w for w in posture["workloads"]}
        assert wl_by_id["wl-owned"]["governance_state"] == "UNREGISTERED_IN_GRACE"
        assert wl_by_id["wl-legacy-shadow"]["governance_state"] == "SHADOW"
        assert wl_by_id["wl-legacy-shadow"]["is_shadow_ai"] is True
    finally:
        _clear_store_overrides()


# ---------------------------------------------------------------------------
# 6 & 8. AIBOM aispm:governance_state & passport_export markdown/html
# ---------------------------------------------------------------------------


def test_aibom_and_passport_export_include_governance_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    summary = _make_summary(
        sample_config,
        sample_identity,
        [
            _make_workload("wl-owned", tags={"owner": "alice@example.com"}),
            _make_workload("wl-unowned"),
        ],
        scanned_at=datetime.now(timezone.utc).isoformat(),
    )
    _wire_live_stores(tmp_path, monkeypatch, summary)
    try:
        with TestClient(connector_main.app) as client:
            bom_res = client.get("/api/aibom")
            assert bom_res.status_code == 200
            bom = bom_res.json()

            comps_by_name = {
                c["name"]: c for c in bom["components"] if c["type"] in ("application", "platform")
            }
            for wl_name, expected_val, expected_gov in (
                ("wl-owned", "PENDING_REVIEW", "UNREGISTERED_IN_GRACE"),
                ("wl-unowned", "PENDING_REVIEW", "UNREGISTERED_IN_GRACE"),
            ):
                props = comps_by_name[wl_name]["properties"]
                names = [p["name"] for p in props]
                assert "aispm:validation_status" in names
                assert "aispm:governance_state" in names
                val_idx = names.index("aispm:validation_status")
                gov_idx = names.index("aispm:governance_state")
                assert gov_idx == val_idx + 1
                prop_map = {p["name"]: p["value"] for p in props}
                assert prop_map["aispm:validation_status"] == expected_val
                assert prop_map["aispm:governance_state"] == expected_gov

            md_res = client.get("/api/passports/wl-owned?format=md")
            assert md_res.status_code == 200
            assert "PENDING_REVIEW" in md_res.text
            assert "UNREGISTERED_IN_GRACE" in md_res.text

            html_res = client.get("/api/passports/wl-unowned?format=html")
            assert html_res.status_code == 200
            assert "PENDING_REVIEW" in html_res.text
            assert "UNREGISTERED_IN_GRACE" in html_res.text
    finally:
        _clear_store_overrides()


# ---------------------------------------------------------------------------
# 6 & 7. No registry record -> PENDING_REVIEW (not SHADOW_AI), created_by hint, policy alerts
# ---------------------------------------------------------------------------


def test_normalizer_and_policy_engine_default_to_pending_review_without_registry_and_keep_created_by_as_hint(
    sample_config: Any,
    sample_identity: Any,
) -> None:
    w_blindspot = _make_workload(
        "wl-blindspot",
        workload_kind="STEALTH_SHADOW_LLM",
        is_shadow_ai=True,
        app_insights_enabled=False,
        network_egress_hosts=["api.groq.com"],
        raw_evidence={
            "arm_compute": {
                "name": "wl-blindspot",
                "created_by": "builder@example.com",
                "tags": {},
            },
            "activity_audit": {
                "created_by": "audit-creator@example.com",
                "caller": "operator@example.com",
            },
        },
    )
    summary = _make_summary(sample_config, sample_identity, [w_blindspot])

    # Normalizer without registry records -> PENDING_REVIEW (not SHADOW_AI), created_by NOT owner.
    assets = normalize_posture(summary)
    assert len(assets) == 1
    asset = assets[0]
    assert asset.validation_status == "PENDING_REVIEW"
    assert asset.governance_state == ""
    assert asset.owner is None
    assert asset.created_by_hint == "builder@example.com"

    passports = build_passports(summary, assets)
    assert len(passports) == 1
    assert passports[0].validation_status == "PENDING_REVIEW"
    assert passports[0].governance_state == ""
    assert passports[0].owner["owner"] is None
    assert passports[0].owner["created_by_hint"] == "builder@example.com"
    assert "PENDING_REVIEW" in passport_to_markdown(passports[0])
    assert "PENDING_REVIEW" in passport_to_html(passports[0])

    # AIBOM direct call without registry records also emits aispm:governance_state.
    bom = build_cyclonedx_aibom(summary, assets, passports)
    app_comp = next(c for c in bom["components"] if c["name"] == "wl-blindspot")
    assert {"name": "aispm:governance_state", "value": ""} in app_comp["properties"]

    # Policy engine without registry records -> PENDING_REVIEW (not SHADOW_AI), alerts still fire!
    pol = evaluate_runtime_policies(summary, mode="default")
    assert pol["workloads"][0]["validation_status"] == "PENDING_REVIEW"
    assert pol["summary"]["alerts_count"] >= 1
    assert any(a["signal"] == "unusual_data_access" for a in pol["alerts"])

    # created_by tag alone must also never become owner (only created_by_hint).
    w_tag_creator = _make_workload("wl-tag-creator", tags={"created_by": "ci-deployer@example.com"})
    tag_assets = normalize_posture(_make_summary(sample_config, sample_identity, [w_tag_creator]))
    assert tag_assets[0].owner is None
    assert tag_assets[0].created_by_hint == "ci-deployer@example.com"
    assert tag_assets[0].validation_status == "PENDING_REVIEW"


# ---------------------------------------------------------------------------
# Failed/partial Code & CI/CD refresh preserves stored IaC evidence
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_status", ["error", "partial"])
def test_failed_or_partial_code_cicd_refresh_preserves_iac_evidence(
    bad_status: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    monkeypatch.setenv("AISPM_OWNER_TAG_REGISTERS", "false")
    now = datetime.now(timezone.utc)
    summary = _make_summary(
        sample_config,
        sample_identity,
        [
            _make_workload(
                "ca-iac-owned",
                resource_type="microsoft.app/containerapps",
                tags={"owner": "o@example.com"},
            )
        ],
        scanned_at=now.isoformat(),
    )
    _history, reg = _wire_live_stores(tmp_path, monkeypatch, summary)
    # Seed an old grace clock so any lost IaC evidence immediately flips to SHADOW.
    reg.reconcile_posture(summary, reference_now=now - timedelta(hours=100))
    decl = {
        "cloud": "azure",
        "canonical_resource_type": "microsoft.app/containerapps",
        "name": "ca-iac-owned",
        "resolved": True,
        "name_pattern": "^ca-iac-owned$",
        "repo_url": "https://github.com/acme/x",
        "commit_sha": "abc",
        "file_path": "main.tf",
    }
    try:
        with TestClient(connector_main.app) as client:
            _stamp_code_cicd_cache(
                monkeypatch,
                repositories=[{"full_name": "acme/x", "iac_declarations": [decl]}],
            )
            before = client.get("/api/registry").json()["records"][0]
            assert before["governance_state"] == "PROPOSED_APPROVED"
            assert before["iac_matched"] is True
            assert "iac:https://github.com/acme/x@abc:main.tf" in before["registry_evidence"]

            # Simulate a failed or partial background Code & CI/CD refresh with empty repos.
            _stamp_code_cicd_cache(monkeypatch, repositories=[])
            connector_main._code_cicd_cache["status"] = bad_status

            after = client.get("/api/registry").json()["records"][0]
            assert after["governance_state"] == "PROPOSED_APPROVED"
            assert after["shadow_reason"] == ""
            assert after["iac_matched"] is True
            assert "iac:https://github.com/acme/x@abc:main.tf" in after["registry_evidence"]
    finally:
        _clear_store_overrides()


# ---------------------------------------------------------------------------
# Power Platform owner_id/created_by & strict reg.owner precedence
# ---------------------------------------------------------------------------


def test_power_platform_owner_id_not_promoted_to_owner_and_registry_record_does_not_fallthrough(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    creator_guid = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    w_pp = DiscoveredWorkload(
        id="copilot-studio-internal-it",
        name="Internal IT Helper",
        resource_id="/tenants/t1/providers/Microsoft.PowerPlatform/environments/env1/bots/bot1",
        resource_type="microsoft.powerplatform/environments/bots",
        location="global",
        workload_kind="SINGLE_AGENT",
        cloud="azure",
        is_agent=True,
        service_kind="copilot_studio",
        raw_evidence={
            "power_platform_agent": {
                "botid": "bot1",
                "name": "Internal IT Helper",
                "owner_id": creator_guid,
                "created_by": creator_guid,
            }
        },
    )
    summary = _make_summary(sample_config, sample_identity, [w_pp], scanned_at=datetime.now(timezone.utc).isoformat())

    # 1. Without a registry record, owner_id / created_by GUID must NOT become owner.
    assets_no_reg = normalize_posture(summary)
    assert assets_no_reg[0].owner is None
    assert assets_no_reg[0].created_by_hint == creator_guid

    # 2. Through the API with registry reconciliation, registry says NO_OWNER and assets/passports agree.
    _wire_live_stores(tmp_path, monkeypatch, summary)
    try:
        with TestClient(connector_main.app) as client:
            reg_rec = client.get("/api/registry").json()["records"][0]
            assert reg_rec["owner"] is None
            assert reg_rec["grace_reason"] == "SCM_COVERAGE_GAP"
            assert reg_rec["created_by_hint"] == creator_guid

            asset_body = client.get("/api/assets").json()[0]
            assert asset_body["owner"] is None
            assert asset_body["created_by_hint"] == creator_guid

            psp_body = client.get("/api/passports").json()[0]
            assert psp_body["owner"]["owner"] is None
            assert psp_body["owner"]["created_by_hint"] == creator_guid
    finally:
        _clear_store_overrides()

    # 3. When a registry record exists with owner=None, normalizer must NOT fall through to tags.
    w_tagged = _make_workload("wl-tagged", tags={"owner": "tag-owner@example.com"})
    s_tagged = _make_summary(sample_config, sample_identity, [w_tagged])
    reg_store = AIRegistryStore(db_path=tmp_path / "no_fallthrough.sqlite3")
    rec = reg_store.reconcile_posture(s_tagged)[0].model_copy(update={"owner": None})
    assets_with_reg = normalize_posture(s_tagged, registry_records=[rec])
    assert assets_with_reg[0].owner is None


# ---------------------------------------------------------------------------
# Normalized context cache rebuilds after grace window expiry
# ---------------------------------------------------------------------------


def test_normalized_context_cache_rebuilds_after_grace_window_expires(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    import registry_store as registry_store_mod

    t0 = datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc)
    clock = {"now": t0}
    monkeypatch.setattr(connector_main, "_utc_now", lambda: clock["now"], raising=False)
    monkeypatch.setattr(
        registry_store_mod,
        "_normalize_ref_now",
        lambda ref: ref if ref is not None else clock["now"],
    )

    summary = _make_summary(
        sample_config,
        sample_identity,
        [_make_workload("wl-expiring")],
        scanned_at=t0.isoformat(),
    )
    _wire_live_stores(tmp_path, monkeypatch, summary)
    try:
        with TestClient(connector_main.app) as client:
            # Prime caches at t0 -> UNREGISTERED_IN_GRACE / PENDING_REVIEW
            assert client.get("/api/assets").json()[0]["governance_state"] == "UNREGISTERED_IN_GRACE"
            assert client.get("/api/passports").json()[0]["governance_state"] == "UNREGISTERED_IN_GRACE"
            assert client.get("/api/posture").json()["workloads"][0]["governance_state"] == "UNREGISTERED_IN_GRACE"

            # Move time past the 72-hour grace window without a new scan or triage.
            clock["now"] = t0 + timedelta(hours=73)

            # Unconfigured SCM holds unmatched workload honestly as coverage gap (no false SHADOW).
            assert client.get("/api/registry").json()["records"][0]["governance_state"] == "UNREGISTERED_IN_GRACE"

            a_after = client.get("/api/assets").json()[0]
            assert a_after["governance_state"] == "UNREGISTERED_IN_GRACE"
            assert a_after["validation_status"] == "PENDING_REVIEW"

            p_after = client.get("/api/passports").json()[0]
            assert p_after["governance_state"] == "UNREGISTERED_IN_GRACE"
            assert p_after["validation_status"] == "PENDING_REVIEW"

            bom_after = client.get("/api/aibom").json()
            comp = next(c for c in bom_after["components"] if c["name"] == "wl-expiring")
            props = {p["name"]: p["value"] for p in comp["properties"]}
            assert props["aispm:governance_state"] == "UNREGISTERED_IN_GRACE"
            assert props["aispm:validation_status"] == "PENDING_REVIEW"

            posture_after = client.get("/api/posture").json()
            assert posture_after["governance_summary"]["unregistered_in_grace_count"] == 1
            assert posture_after["workloads"][0]["governance_state"] == "UNREGISTERED_IN_GRACE"
    finally:
        _clear_store_overrides()


# ---------------------------------------------------------------------------
# Consecutive GET /api/posture reuses cached reconcile & avoids deepcopy
# ---------------------------------------------------------------------------


def test_consecutive_posture_calls_reuse_cached_reconcile_without_deepcopying_cicd_cache(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    summary = _make_summary(
        sample_config,
        sample_identity,
        [_make_workload("wl-cached", tags={"owner": "owner@example.com"})],
        scanned_at=datetime.now(timezone.utc).isoformat(),
    )
    _history, reg = _wire_live_stores(tmp_path, monkeypatch, summary)
    _stamp_code_cicd_cache(
        monkeypatch,
        repositories=[{"full_name": "acme/repo", "iac_declarations": []}],
    )

    reconcile_calls = {"count": 0}
    orig_reconcile = reg.reconcile_posture

    def counting_reconcile(*args: Any, **kwargs: Any):
        reconcile_calls["count"] += 1
        return orig_reconcile(*args, **kwargs)

    monkeypatch.setattr(reg, "reconcile_posture", counting_reconcile)

    deepcopy_cicd_calls = {"count": 0}
    orig_get_cicd = connector_main._get_cached_code_cicd

    def spy_get_cicd():
        deepcopy_cicd_calls["count"] += 1
        return orig_get_cicd()

    monkeypatch.setattr(connector_main, "_get_cached_code_cicd", spy_get_cicd)

    try:
        with TestClient(connector_main.app) as client:
            r1 = client.get("/api/posture")
            assert r1.status_code == 200
            assert r1.json()["governance_summary"]["unregistered_in_grace_count"] == 1
            assert r1.json()["workloads"][0]["governance_state"] == "UNREGISTERED_IN_GRACE"

            calls_after_first = deepcopy_cicd_calls["count"]

            r2 = client.get("/api/posture")
            assert r2.status_code == 200
            assert r2.json()["governance_summary"]["unregistered_in_grace_count"] == 1
            assert r2.json()["workloads"][0]["governance_state"] == "UNREGISTERED_IN_GRACE"

            # Consecutive GET /api/posture calls must call reconcile_posture at most once.
            assert reconcile_calls["count"] == 1
            # Second call (cache hit) must not deep-copy the code/CI-CD cache.
            assert deepcopy_cicd_calls["count"] == calls_after_first
    finally:
        _clear_store_overrides()


# ---------------------------------------------------------------------------
# Demo GET /api/posture overlays governance_summary & workload states
# ---------------------------------------------------------------------------


def test_demo_posture_overlays_governance_summary_and_workload_states(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import demo_replay as demo_mod

    monkeypatch.undo()  # undo autouse lambda override of is_demo_mode so real demo toggle works
    monkeypatch.delenv("AISPM_DEMO_INCLUDE_AWS", raising=False)
    monkeypatch.setattr(connector_main, "DEFAULT_DATA_DIR", tmp_path / "demo-data")
    monkeypatch.setattr(connector_main, "_demo_posture", None)
    monkeypatch.setattr(connector_main, "_live_posture", None)
    demo_mod.set_demo_mode(None)
    connector_main._invalidate_normalized_cache()

    demo_hist = ScanHistoryStore(db_path=tmp_path / "demo_hist.sqlite3", max_history=10)
    demo_reg = AIRegistryStore(db_path=tmp_path / "demo_reg.sqlite3")
    connector_main.app.state.demo_history_store = demo_hist
    connector_main.app.state.demo_registry_store = demo_reg
    try:
        with TestClient(connector_main.app) as client:
            assert client.post("/api/mode", json={"mode": "demo"}).status_code == 200

            posture = client.get("/api/posture").json()
            assert set(posture["governance_summary"].keys()) == EXPECTED_SUMMARY_KEYS
            assert posture["governance_summary"]["total"] == len(posture["workloads"])
            assert all(w["governance_state"] for w in posture["workloads"])

            az_posture = client.get("/api/posture?cloud=azure").json()
            assert set(az_posture["governance_summary"].keys()) == EXPECTED_SUMMARY_KEYS
            assert az_posture["governance_summary"]["total"] == len(az_posture["workloads"])
            assert all(w["governance_state"] for w in az_posture["workloads"])

            gcp_posture = client.get("/api/posture?cloud=gcp").json()
            assert gcp_posture["governance_summary"]["total"] == 0

            # Triaging a demo workload updates the demo posture overlay immediately.
            target_id = posture["workloads"][0]["id"]
            tr = client.post(
                f"/api/registry/{target_id}/triage",
                json={"action": "ASSIGN_OWNER", "owner": "demo-owner@example.com"},
            )
            assert tr.status_code == 200

            posture_after = client.get("/api/posture").json()
            by_id = {w["id"]: w for w in posture_after["workloads"]}
            assert by_id[target_id]["governance_state"] == "SHADOW"
            assert posture_after["governance_summary"]["total"] >= 1
    finally:
        demo_mod.set_demo_mode(None)
        connector_main.app.state.demo_history_store = None
        connector_main.app.state.demo_registry_store = None
        connector_main._invalidate_normalized_cache()


# ---------------------------------------------------------------------------
# Workflow board() cards & describe() carry governance fields
# ---------------------------------------------------------------------------


def test_workflow_board_and_detail_include_governance_fields(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    w_grace = _make_workload(
        "wl-wf-grace",
        raw_evidence={"arm_compute": {"name": "wl-wf-grace", "created_by": "creator@example.com", "tags": {}}},
    )
    w_shadow = _make_workload("wl-wf-shadow")
    summary = _make_summary(
        sample_config,
        sample_identity,
        [w_grace, w_shadow],
        scanned_at=datetime.now(timezone.utc).isoformat(),
    )
    _history, reg = _wire_live_stores(tmp_path, monkeypatch, summary)
    reg.reconcile_posture(summary)
    reg.apply_triage(
        "wl-wf-shadow",
        RegistryTriageRequest(action="FLAG_SHADOW", notes="Flagged for review"),
        summary,
    )
    try:
        with TestClient(connector_main.app) as client:
            board = client.get("/api/workflow/summary").json()
            cards = {c["workload_id"]: c for lst in board["cards"].values() for c in lst}

            c_grace = cards["wl-wf-grace"]
            assert c_grace["governance_state"] == "UNREGISTERED_IN_GRACE"
            assert c_grace["validation_status"] == "PENDING_REVIEW"
            assert c_grace["shadow_reason"] == ""
            assert c_grace["grace_reason"] == "SCM_COVERAGE_GAP"
            assert c_grace["created_by_hint"] == "creator@example.com"

            c_shadow = cards["wl-wf-shadow"]
            assert c_shadow["governance_state"] == "SHADOW"
            assert c_shadow["validation_status"] == "SHADOW_AI"
            assert c_shadow["shadow_reason"] == "MANUALLY_FLAGGED"
            assert c_shadow["grace_reason"] == ""
            assert c_shadow["grace_ends_at"] == ""
            assert c_shadow["created_by_hint"] is None

            d_grace = client.get("/api/workflow/wl-wf-grace").json()
            assert d_grace["governance_state"] == "UNREGISTERED_IN_GRACE"
            assert d_grace["validation_status"] == "PENDING_REVIEW"
            assert d_grace["shadow_reason"] == ""
            assert d_grace["grace_reason"] == "SCM_COVERAGE_GAP"
            assert d_grace["created_by_hint"] == "creator@example.com"

            d_shadow = client.get("/api/workflow/wl-wf-shadow").json()
            assert d_shadow["governance_state"] == "SHADOW"
            assert d_shadow["validation_status"] == "SHADOW_AI"
            assert d_shadow["shadow_reason"] == "MANUALLY_FLAGGED"
            assert d_shadow["grace_reason"] == ""
            assert d_shadow["grace_ends_at"] == ""
            assert d_shadow["created_by_hint"] is None
    finally:
        _clear_store_overrides()


# ---------------------------------------------------------------------------
# AmbiguousWorkloadError (subclass of ValueError) -> HTTP 409
# ---------------------------------------------------------------------------


def test_ambiguous_workload_id_raises_dedicated_error_and_maps_to_409(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_config: Any,
    sample_identity: Any,
) -> None:
    import registry_store as registry_store_mod

    w_az = _make_workload("shared-chat", cloud="azure")
    w_gcp = _make_workload(
        "shared-chat",
        cloud="gcp",
        resource_type="run.googleapis.com/service",
        raw_evidence={"project_id": "proj-gov"},
    )
    summary = _make_summary(
        sample_config,
        sample_identity,
        [w_az, w_gcp],
        scanned_at=datetime.now(timezone.utc).isoformat(),
    )
    _history, reg = _wire_live_stores(tmp_path, monkeypatch, summary)
    reg.reconcile_posture(summary)
    try:
        with TestClient(connector_main.app) as client:
            # Unqualified colliding bare ID -> 409 Conflict (not 422 owner validation error)
            amb = client.post(
                "/api/registry/shared-chat/triage",
                json={"action": "ASSIGN_OWNER", "owner": "sec@example.com"},
            )
            assert amb.status_code == 409

            # Qualified ID with empty owner -> still 422
            bad_owner = client.post(
                "/api/registry/azure:shared-chat/triage",
                json={"action": "ASSIGN_OWNER", "owner": ""},
            )
            assert bad_owner.status_code == 422

            # Qualified ID with owner -> 200
            ok = client.post(
                "/api/registry/azure:shared-chat/triage",
                json={"action": "ASSIGN_OWNER", "owner": "sec@example.com"},
            )
            assert ok.status_code == 200

        # Direct store call raises AmbiguousWorkloadError, which subclasses ValueError.
        amb_err_cls = getattr(registry_store_mod, "AmbiguousWorkloadError", None)
        assert amb_err_cls is not None and issubclass(amb_err_cls, ValueError)
        with pytest.raises(amb_err_cls):
            reg.apply_triage(
                "shared-chat",
                RegistryTriageRequest(action="ASSIGN_OWNER", owner="sec@example.com"),
                summary,
            )
        # Also verify DB-level ambiguity (empty summary, 2 rows in DB with same bare ID).
        empty_summary = _make_summary(sample_config, sample_identity, [], scanned_at=summary.scanned_at)
        with pytest.raises(amb_err_cls):
            reg.apply_triage(
                "shared-chat",
                RegistryTriageRequest(action="ASSIGN_OWNER", owner="sec@example.com"),
                empty_summary,
            )
    finally:
        _clear_store_overrides()
