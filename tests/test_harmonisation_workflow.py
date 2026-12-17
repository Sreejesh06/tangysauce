from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import golden_support as g
import main as connector_main
from registry_store import AIRegistryStore
from test_demo_mode import isolated_demo_env  # noqa: F401
from test_harmonisation_adapters import _gcp_summary
from workflow_store import ALLOWED, STATES, WorkflowError, WorkflowStore, WorkflowTransitionRequest


@pytest.fixture()
def wf(tmp_path):
    return WorkflowStore(AIRegistryStore(db_path=tmp_path / "reg.sqlite3"))


def _t(to, **kw):
    return WorkflowTransitionRequest(to_state=to, **kw)


def test_state_machine_is_closed_and_every_state_reachable():
    assert set(ALLOWED) == set(STATES) and all(set(v) <= set(STATES) for v in ALLOWED.values())
    seen, todo = {"DISCOVERED"}, ["DISCOVERED"]
    while todo:
        for n in ALLOWED[todo.pop()]:
            if n not in seen:
                seen.add(n); todo.append(n)
    assert seen == set(STATES)


def test_full_lifecycle_for_a_gcp_workload(wf):
    s = _gcp_summary()
    w = next(w for w in s.workloads if w.name == "agent-svc")
    wid = w.id
    # Start ownerless: the registry would otherwise take the owner from the `owner` label.
    w.tags.pop("owner", None)
    ((w.raw_evidence or {}).get("gcp_resource") or {}).get("labels", {}).pop("owner", None)
    d = wf.describe(s, wid)
    assert d["cloud"] == "gcp" and d["state"] in ("CLASSIFIED", "DISCOVERED") and d["events"] == []
    with pytest.raises(WorkflowError):
        wf.transition(s, wid, _t("APPROVED"))           # not allowed / no owner
    with pytest.raises(WorkflowError):
        wf.transition(s, wid, _t("OWNER_ASSIGNED"))     # owner required
    d = wf.transition(s, wid, _t("OWNER_ASSIGNED", owner="ml-team@example.com", actor="alice"))
    assert d["state"] == "OWNER_ASSIGNED" and d["owner"] == "ml-team@example.com" and d["sla"]["is_overdue"] is False
    assert wf.transition(s, wid, _t("APPROVED"))["state"] == "APPROVED"
    assert wf.transition(s, wid, _t("REMEDIATING", note="tighten ingress"))["state"] == "REMEDIATING"
    with pytest.raises(WorkflowError):
        wf.transition(s, wid, _t("VERIFIED"))           # evidence note required
    d = wf.transition(s, wid, _t("VERIFIED", note="re-scan shows ingress internal-only"))
    assert d["state"] == "VERIFIED"
    assert [e["to_state"] for e in d["events"]] == ["OWNER_ASSIGNED", "APPROVED", "REMEDIATING", "VERIFIED"]
    assert [e["seq"] for e in d["events"]] == sorted(e["seq"] for e in d["events"]) and d["events"][0]["actor"] == "alice"
    assert wf.transition(s, wid, _t("RETIRED"))["state"] == "RETIRED"
    with pytest.raises(WorkflowError):
        wf.transition(s, wid, _t("APPROVED"))           # retired is terminal except reopen


def test_unknown_state_and_workload(wf):
    s = _gcp_summary()
    with pytest.raises(WorkflowError):
        wf.transition(s, s.workloads[0].id, _t("NOPE"))
    with pytest.raises(KeyError):
        wf.describe(s, "does-not-exist")


def test_board_counts_cover_all_workloads_and_clouds(wf):
    s = g.azure_summary()
    b = wf.board(s)
    assert sum(b["totals"].values()) == len(s.workloads) and set(b["counts_by_cloud"]) == {"azure"}
    assert b["states"] == list(STATES) and wf.board(s, "gcp")["totals"]["CLASSIFIED"] == 0


def test_api_workflow_and_legacy_triage_logs_event(isolated_demo_env, tmp_path, monkeypatch):  # noqa: F811
    connector_main.app.state.demo_registry_store = AIRegistryStore(db_path=tmp_path / "demo_reg.sqlite3")
    try:
        with TestClient(connector_main.app) as c:
            c.post("/api/mode", json={"mode": "demo"})
            board = c.get("/api/workflow/summary").json()
            card = next(x for lst in board["cards"].values() for x in lst)
            wid = card["workload_id"]
            assert c.get(f"/api/workflow/{wid}").json()["workload_id"] == wid
            assert c.get("/api/workflow/missing-wl").status_code == 404
            bad = c.post(f"/api/workflow/{wid}/transition", json={"to_state": "VERIFIED", "note": "x"})
            assert bad.status_code == 409
            r = c.post(f"/api/registry/{wid}/triage", json={"action": "ASSIGN_OWNER", "owner": "o@example.com"})
            assert r.status_code == 200
            d = c.get(f"/api/workflow/{wid}").json()
            assert d["state"] == "OWNER_ASSIGNED" and d["events"][-1]["to_state"] == "OWNER_ASSIGNED"
    finally:
        connector_main.app.state.demo_registry_store = None


def test_remediation_workflow_is_advisory_and_cloud_aware(monkeypatch):
    from workflow_remediation import build_remediation_workflow
    monkeypatch.delenv("GCP_CONTROL_ENABLED", raising=False)
    monkeypatch.delenv("GCP_CONTROL_TOKEN", raising=False)
    s = _gcp_summary()
    wid = next(w.id for w in s.workloads if w.name == "agent-svc")
    out = build_remediation_workflow(s, wid)
    assert [x["step"] for x in out["steps"]] == ["advice", "plan", "dry_run", "confirm", "verify"]
    assert out["cloud"] == "gcp" and out["execution_enabled"] is False and out["steps"][0]["advisory_only"] is True
    assert out["steps"][2]["endpoint"] == "/api/gcp/controls/quarantine" and out["steps"][3]["status"] == "disabled"
    monkeypatch.setenv("GCP_CONTROL_ENABLED", "true")
    assert build_remediation_workflow(s, wid)["steps"][3]["status"] == "disabled"   # enabled flag alone is not enough: needs a token
    monkeypatch.setenv("GCP_CONTROL_TOKEN", "t")
    assert build_remediation_workflow(s, wid)["execution_enabled"] is True
    assert build_remediation_workflow(s, wid, demo=True)["execution_enabled"] is False


def test_azure_remediation_uses_opt_in_controls_and_never_calls_llm(monkeypatch):
    from workflow_remediation import build_remediation_workflow
    monkeypatch.delenv("AZURE_CONTROL_ENABLED", raising=False)
    monkeypatch.delenv("AZURE_CONTROL_TOKEN", raising=False)
    monkeypatch.setenv("GROQ_API_KEY", "should-not-be-used")
    import analyzer.remediation_copilot as rc
    monkeypatch.setattr(rc.httpx, "post", lambda *a, **k: (_ for _ in ()).throw(AssertionError("external LLM called")), raising=False)
    s = g.azure_summary()
    out = build_remediation_workflow(s, s.workloads[0].id)
    assert out["execution_path"] == "opt_in_quarantine" and out["execution_enabled"] is False
    assert out["steps"][1]["status"] == "ready" and out["steps"][1]["endpoint"] == "/api/azure/controls/plan"
    assert out["steps"][1]["items"]
    assert out["steps"][2]["status"] == "available" and out["steps"][2]["endpoint"] == "/api/azure/controls/quarantine"
    assert out["steps"][2]["preview"]["fingerprint"]
    assert out["steps"][3]["status"] == "disabled"
    monkeypatch.setenv("AZURE_CONTROL_ENABLED", "true")
    monkeypatch.setenv("AZURE_CONTROL_TOKEN", "az-token")
    assert build_remediation_workflow(s, s.workloads[0].id)["execution_enabled"] is True
    assert build_remediation_workflow(s, s.workloads[0].id, demo=True)["execution_enabled"] is False
