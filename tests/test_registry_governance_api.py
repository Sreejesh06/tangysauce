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
    "unregistered_in_grace_count",
    "shadow_count",
    "shadow_agent_count",
    "shadow_non_agent_count",
    "rejected_count",
    "retired_count",
    "sla_overdue_count",
    "approved_count",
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
        assert sec["registered_count"] == 1
        assert sec["approved_count"] == sec["registered_count"]
        assert sec["unregistered_in_grace_count"] == 1
        assert sec["shadow_count"] == 3
        assert sec["shadow_agent_count"] == 1
        assert sec["shadow_non_agent_count"] == 2
        assert sec["rejected_count"] == 1
        assert sec["retired_count"] == 1
        assert sec["sla_overdue_count"] == 1

        by_id = {r["workload_id"]: r for r in body["records"]}
        assert by_id["wl-reg"]["governance_state"] == "REGISTERED"
        assert by_id["wl-grace"]["governance_state"] == "UNREGISTERED_IN_GRACE"
        assert by_id["wl-shadow-agent"]["governance_state"] == "SHADOW"
        assert by_id["wl-shadow-app"]["governance_state"] == "SHADOW"
        assert by_id["wl-overdue-app"]["governance_state"] == "SHADOW"
        assert by_id["wl-overdue-app"]["is_sla_overdue"] is True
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
            assert a2[0]["governance_state"] == "REGISTERED"
            assert a2[0]["validation_status"] == "APPROVED_AI"
            assert a2[0]["owner"] == "ml-lead@example.com"
            assert p2[0]["governance_state"] == "REGISTERED"
            assert p2[0]["validation_status"] == "APPROVED_AI"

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
            assert rec0["grace_reason"] == "AWAITING_REGISTRY"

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
            assert rec1["governance_state"] == "REGISTERED"
            assert rec1["validation_status"] == "APPROVED_AI"

            # /api/assets & /api/posture also reflect REGISTERED from the stamped cache.
            a1 = client.get("/api/assets").json()
            assert a1[0]["governance_state"] == "REGISTERED"
            assert a1[0]["iac_source"]["iac_matched"] is True

            p1 = client.get("/api/posture").json()
            assert p1["governance_summary"]["registered_count"] == 1
            assert p1["workloads"][0]["governance_state"] == "REGISTERED"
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
            assert body["governance_state"] == "REGISTERED"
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
        assert posture["governance_summary"]["registered_count"] == 1
        assert posture["governance_summary"]["unregistered_in_grace_count"] == 1
        assert posture["governance_summary"]["shadow_count"] == 0

        # Legacy posture shadow fields stay untouched.
        assert posture["shadow_count"] == orig_shadow_count
        wl_by_id = {w["id"]: w for w in posture["workloads"]}
        assert wl_by_id["wl-owned"]["governance_state"] == "REGISTERED"
        assert wl_by_id["wl-legacy-shadow"]["governance_state"] == "UNREGISTERED_IN_GRACE"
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
                ("wl-owned", "APPROVED_AI", "REGISTERED"),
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
            assert "APPROVED_AI" in md_res.text
            assert "REGISTERED" in md_res.text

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
