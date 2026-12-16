from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import golden_support as g
import main as connector_main
from analyzer.causal_graph import build_causal_graph, filter_graph
from normalizer import normalize_posture
from test_demo_mode import isolated_demo_env  # noqa: F401
from test_harmonisation_adapters import _gcp_summary


def _graph(summary):
    return build_causal_graph(summary, normalize_posture(summary))


def test_azure_graph_keeps_every_legacy_node_and_edge():
    s = g.azure_summary()
    cg = _graph(s)
    ids = {n.id for n in cg.nodes}
    assert {n.id for n in s.graph_nodes} <= ids
    pairs = {(e.source, e.target) for e in cg.edges}
    assert {(e.source, e.target) for e in s.graph_edges} <= pairs


def test_every_edge_has_evidence_confidence_and_valid_endpoints():
    for s in (g.azure_summary(), g.aws_summary(), _gcp_summary()):
        cg = _graph(s)
        ids = {n.id for n in cg.nodes}
        assert cg.edges
        for e in cg.edges:
            assert e.source in ids and e.target in ids
            assert e.evidence and 0.0 <= e.confidence <= 1.0, e.id
            if e.evidence_source == "inferred":
                assert e.uncertain


def test_org_root_links_each_cloud_and_gcp_gets_identity_and_models():
    cg = _graph(_gcp_summary())
    assert any(e.source == "org" and e.target == "gcp-root" for e in cg.edges)
    ident = [n for n in cg.nodes if n.kind == "identity"]
    assert ident and any(e.type == "assumes_identity" and e.evidence_source == "iam" for e in cg.edges)
    assert cg.clouds == ["gcp"]


def test_uncertain_flow_attribution_marks_edge_uncertain():
    from models import NetworkFlowRecord
    s = _gcp_summary()
    w = next(x for x in s.workloads if x.name == "agent-svc")
    w.network_egress_hosts = ["api.openai.com"]
    w.network_flows = [NetworkFlowRecord(tls_sni="api.openai.com", is_external_ai=True, mapping_confidence=0.30)]
    from analyzer.benchmark_engine import _build_topology_graph
    from config import ConnectorConfig
    cfg = ConnectorConfig(tenant_id="", client_id="", client_secret="", subscription_id="p", resource_group="p", location="us-central1")
    s.graph_nodes, s.graph_edges = _build_topology_graph(cfg, s.workloads)
    eg = [e for e in _graph(s).edges if e.type == "egresses_to"]
    assert eg and all(e.uncertain and e.evidence_source == "flow" and e.confidence == 0.30 for e in eg)


def test_filter_by_cloud_and_workload():
    s = _gcp_summary()
    cg = _graph(s)
    only = filter_graph(cg, cloud="aws")
    assert [n.id for n in only.nodes] == ["org"]
    wid = next(w.id for w in s.workloads if w.name == "agent-svc")
    sub = filter_graph(cg, workload=wid, depth=2)
    assert wid in {n.id for n in sub.nodes} and len(sub.nodes) < len(cg.nodes) + 1


def test_api_causal_graph_and_legacy_blast_radius(isolated_demo_env):  # noqa: F811
    with TestClient(connector_main.app) as c:
        c.post("/api/mode", json={"mode": "demo"})
        body = c.get("/api/causal-graph").json()
        assert body["nodes"] and body["edges"] and body["blast_radius"]["nodes"]
        assert {"evidence", "confidence", "uncertain", "type"} <= set(body["edges"][0])
        assert c.get("/api/causal-graph?cloud=gcp").json()["edges"] == []
