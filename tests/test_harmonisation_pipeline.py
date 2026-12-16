from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import main as connector_main
from pipeline_status import PipelineTracker, replay_snapshot
from test_demo_mode import isolated_demo_env  # noqa: F401
from test_harmonisation_adapters import _gcp_summary


def test_stage_ok_failed_and_exception_propagates():
    t = PipelineTracker()
    t.begin(["gcp"])
    with t.stage("gcp", "collect"):
        pass
    with pytest.raises(RuntimeError):
        with t.stage("gcp", "correlate"):
            raise RuntimeError("boom")
    snap = t.snapshot()
    assert snap is not None
    st = snap["clouds"]["gcp"]["stages"]
    assert st["collect"]["status"] == "ok" and st["collect"]["duration_ms"] is not None
    assert st["correlate"] == {"status": "failed", "duration_ms": st["correlate"]["duration_ms"], "note": "RuntimeError"}
    assert st["benchmark"]["status"] == "pending"
    t.fail(RuntimeError("x"))
    after = t.snapshot()
    assert after is not None and after["state"] == "failed"


def test_collector_errors_make_the_run_partial_not_ok():
    s = _gcp_summary()
    s.gcp_posture.collector_errors = [{"collector": "billing", "error": "HTTP 403"}]
    t = PipelineTracker()
    t.begin(["gcp"])
    for stage in ("collect", "correlate", "benchmark", "persist"):
        with t.stage("gcp", stage):
            pass
    t.finish(s)
    snap = t.snapshot()
    assert snap is not None
    assert snap["state"] == "partial" and snap["clouds"]["gcp"]["collector_errors"] == 1
    assert snap["clouds"]["gcp"]["stages"]["collect"]["status"] == "partial" and snap["clouds"]["gcp"]["workloads"] == 3


def test_replay_snapshot_and_api(isolated_demo_env):  # noqa: F811
    snap = replay_snapshot(_gcp_summary())
    assert snap["mode"] == "replay" and snap["clouds"]["gcp"]["stages"]["collect"]["status"] == "ok"
    with TestClient(connector_main.app) as c:
        c.post("/api/mode", json={"mode": "demo"})
        body = c.get("/api/pipeline").json()
        assert body["mode"] == "replay" and "azure" in body["clouds"]
