"""
Cross-cloud causal graph (`GET /api/causal-graph`).

One graph for Azure, AWS and GCP. It starts from the existing blast-radius graph (so Azure topology is unchanged: same nodes, same
edges), then gives every node a neutral `kind`, every edge a neutral `type` plus the evidence behind it, and adds what the legacy
graph never had: identities (AWS role / GCP service account), models, controls (guardrails), observability sources and a shared
`org` root. Evidence is names/ids/counts only.

Every edge answers "how do we know?": `source` is one of trace | audit | flow | iam | inventory | config | inferred, with a
confidence in [0, 1]; `uncertain` is true when the link is a guess (shared ENI/subnet attribution below 0.5, or no trace behind a
tool/agent edge). Uncertain edges are drawn dashed by the UI and never presented as proven.
"""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, Field

from models import DiscoveredWorkload, PostureSummary

NodeKind = Literal["org", "cloud", "identity", "workload", "agent", "model", "tool", "data", "egress", "control", "observability"]
EdgeType = Literal["contains", "assumes_identity", "invokes_model", "calls_tool", "reads_data", "egresses_to", "governed_by", "observed_by", "delegates_to"]
EvidenceSource = Literal["trace", "audit", "flow", "iam", "inventory", "config", "inferred"]

_KIND_BY_CATEGORY: dict[str, NodeKind] = {"subscription": "cloud", "native_ai": "workload", "compute": "workload", "agent": "agent", "tool": "tool", "external_ai": "egress", "storage": "identity"}
_TYPE_BY_LABEL: dict[str, EdgeType] = {"invoke_agent": "delegates_to", "delegate": "delegates_to", "handoff": "delegates_to", "execute_tool": "calls_tool",
                  "TLS:443 Shadow": "egresses_to", "RBAC Blast Radius": "assumes_identity"}
_CLOUD_ROOTS = {"sub-root": "azure", "gcp-root": "gcp", "aws-root": "aws"}


class CausalNode(BaseModel):
    id: str
    label: str
    kind: NodeKind
    cloud: str = ""  # first cloud that owns the node; `clouds` lists all (shared tools / egress hosts span clouds)
    clouds: list[str] = Field(default_factory=list)
    risk_level: str = "SAFE"
    workload_id: str | None = None
    subtitle: str = ""
    attrs: dict[str, Any] = Field(default_factory=dict)


class CausalEdge(BaseModel):
    id: str
    source: str
    target: str
    type: EdgeType
    label: str = ""
    risky: bool = False
    cloud: str = ""
    evidence: list[str] = Field(default_factory=list)
    confidence: float = 0.0
    evidence_source: EvidenceSource = "inferred"
    uncertain: bool = False


class CausalGraph(BaseModel):
    nodes: list[CausalNode] = Field(default_factory=list)
    edges: list[CausalEdge] = Field(default_factory=list)
    clouds: list[str] = Field(default_factory=list)
    stats: dict[str, Any] = Field(default_factory=dict)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(text).lower()).strip("-")


def _span_count(w: DiscoveredWorkload, pred) -> int:
    return sum(1 for tr in w.traces for sp in tr.spans if pred(sp))


def build_causal_graph(summary: PostureSummary, assets: list[Any] | None = None) -> CausalGraph:
    wl = {w.id: w for w in summary.workloads}
    nodes: dict[str, CausalNode] = {}
    edges: dict[tuple[str, str, str], CausalEdge] = {}

    def add_node(n: CausalNode, cloud: str) -> None:
        cur = nodes.get(n.id)
        if cur is None:
            n.cloud = cloud
            n.clouds = [cloud] if cloud else []
            nodes[n.id] = n
        elif cloud and cloud not in cur.clouds:
            cur.clouds.append(cloud)

    def add_edge(src: str, dst: str, typ: EdgeType, label: str, *, risky: bool, cloud: str, evidence: list[str], conf: float, source: EvidenceSource, uncertain: bool = False) -> None:
        key = (src, dst, label or typ)
        cur = edges.get(key)
        if cur is not None:
            cur.risky = cur.risky or risky
            for e in evidence:
                if e not in cur.evidence:
                    cur.evidence.append(e)
            if conf > cur.confidence:
                cur.confidence, cur.evidence_source, cur.uncertain = conf, source, uncertain
            return
        edges[key] = CausalEdge(id=f"{src}|{typ}|{dst}", source=src, target=dst, type=typ, label=label or typ, risky=risky, cloud=cloud,
                                evidence=evidence, confidence=round(conf, 2), evidence_source=source, uncertain=uncertain)

    # org root
    add_node(CausalNode(id="org", label="Organization", kind="org", subtitle="all clouds"), "")

    # 1) legacy blast-radius graph (Azure parity), enriched
    def owner_cloud(node_id: str, workload_id: str | None) -> str:
        if node_id in _CLOUD_ROOTS:
            return _CLOUD_ROOTS[node_id]
        w = wl.get(workload_id or node_id.split("::")[0])
        return str(w.cloud or "azure").lower() if w else ""

    present = {str(w.cloud or "azure").lower() for w in summary.workloads}
    for gn in summary.graph_nodes:
        cloud = owner_cloud(gn.id, gn.workload_id)
        if gn.id in _CLOUD_ROOTS and cloud not in present:
            continue  # the legacy graph always carries an "Azure Sub" root, even for a GCP/AWS-only scan
        kind = _KIND_BY_CATEGORY.get(gn.category, "workload")
        add_node(CausalNode(id=gn.id, label=gn.label, kind=kind, risk_level=gn.risk_level, workload_id=gn.workload_id, subtitle=gn.subtitle), cloud)
        if gn.id in _CLOUD_ROOTS:
            add_edge("org", gn.id, "contains", "contains", risky=False, cloud=cloud, evidence=["subscription/account/project in scope"], conf=1.0, source="inventory")

    for ge in summary.graph_edges:
        src, dst = nodes.get(ge.source), nodes.get(ge.target)
        if src is None or dst is None:
            continue
        typ: EdgeType = _TYPE_BY_LABEL.get(ge.label, "contains")  # root->workload labels (ARM, VNet / App, VPC / ..., GCP AI, AWS AI)
        wid = dst.workload_id or src.workload_id or ge.target.split("::")[0]
        w = wl.get(wid)
        cloud = owner_cloud(ge.source, src.workload_id) or owner_cloud(ge.target, dst.workload_id)
        if typ == "contains":
            add_edge(ge.source, ge.target, "contains", ge.label, risky=ge.risky, cloud=cloud, evidence=["control-plane inventory"], conf=1.0, source="inventory")
        elif typ in ("delegates_to", "calls_tool"):
            tool = dst.label if typ == "calls_tool" else ""
            n = _span_count(w, lambda sp: (sp.tool_name == tool) if tool else sp.operation in ("invoke_agent", "handoff")) if w else 0
            if n:
                add_edge(ge.source, ge.target, typ, ge.label, risky=ge.risky, cloud=cloud, evidence=[f"{n} span(s) in agent traces"], conf=0.9, source="trace")
            else:
                add_edge(ge.source, ge.target, typ, ge.label, risky=ge.risky, cloud=cloud, evidence=["listed by discovery; no trace span observed"], conf=0.5, source="inferred", uncertain=True)
        elif typ == "egresses_to":
            host = dst.label
            fl = [f for f in (w.network_flows if w else []) if (f.tls_sni == host or f.workload_hint == host or host in (f.tls_sni or ""))]
            confs = [f.mapping_confidence for f in fl if f.mapping_confidence is not None]
            spans = _span_count(w, lambda sp: sp.target_host == host) if w else 0
            if spans:
                add_edge(ge.source, ge.target, typ, ge.label, risky=True, cloud=cloud, evidence=[f"{spans} span(s) call {host}"], conf=0.9, source="trace")
            elif confs:
                c = min(confs)
                add_edge(ge.source, ge.target, typ, ge.label, risky=True, cloud=cloud, evidence=[f"{len(fl)} flow(s); attribution confidence {c:.2f}"], conf=c, source="flow", uncertain=c < 0.5)
            else:
                add_edge(ge.source, ge.target, typ, ge.label, risky=True, cloud=cloud, evidence=["egress host observed for the workload"], conf=0.7, source="flow")
        else:  # assumes_identity (privileged role)
            add_edge(ge.source, ge.target, typ, ge.label, risky=ge.risky, cloud=cloud, evidence=["role assignment (IAM/RBAC)"], conf=1.0, source="iam")

    # org -> any cloud root present
    # 2) additions the legacy graph does not have
    asset_by_wid = {a.asset_id.split(":", 2)[-1]: a for a in (assets or [])}
    for w in summary.workloads:
        cloud = str(w.cloud or "azure").lower()
        raw = w.raw_evidence or {}
        meta = raw.get("aws_resource") or raw.get("gcp_resource") or {}
        if w.id not in nodes:
            continue
        # identity (AWS execution role / GCP service account)
        ident = str(meta.get("role_arn") or meta.get("service_account") or "")
        if ident:
            iid = f"identity::{cloud}::{_slug(ident)}"
            add_node(CausalNode(id=iid, label=ident.rsplit("/", 1)[-1] if cloud == "aws" else ident, kind="identity", subtitle="execution role" if cloud == "aws" else "service account",
                                risk_level="HIGH" if meta.get("is_default_compute_sa") else "SAFE", attrs={"is_default_compute_sa": bool(meta.get("is_default_compute_sa"))}), cloud)
            add_edge(w.id, iid, "assumes_identity", "runs as", risky=bool(meta.get("is_default_compute_sa")), cloud=cloud, evidence=["identity attached to the workload (control-plane)"], conf=1.0, source="iam")
        # models
        ev_by_signal = {e.get("signal"): e for e in raw.get("evidence") or []}
        audit_model = ev_by_signal.get("gcp_audit_model_invoke") or ev_by_signal.get("cloudtrail_invoke_model")
        for m in w.models[:8]:
            mid = f"model::{_slug(m)}"
            add_node(CausalNode(id=mid, label=m, kind="model", subtitle=(w.providers[0] if w.providers else "")), cloud)
            if w.traces and any(sp.model == m for tr in w.traces for sp in tr.spans):
                add_edge(w.id, mid, "invokes_model", "invokes", risky=False, cloud=cloud, evidence=["model name on trace spans"], conf=0.9, source="trace")
            elif audit_model:
                add_edge(w.id, mid, "invokes_model", "invokes", risky=False, cloud=cloud, evidence=[str(audit_model.get("summary") or "audit log shows model invocation")[:160]], conf=0.85, source="audit")
            else:
                add_edge(w.id, mid, "invokes_model", "configured model", risky=False, cloud=cloud, evidence=["model in resource configuration (no invocation observed)"], conf=0.6, source="config")
        # controls (guardrails)
        a = asset_by_wid.get(w.id)
        for gr in (a.guardrails_attached if a is not None else []):
            cid = f"control::{_slug(gr.get('type', ''))}::{_slug(gr.get('name', ''))}"
            add_node(CausalNode(id=cid, label=str(gr.get("name")), kind="control", subtitle=str(gr.get("type", "")).replace("_", " ")), cloud)
            add_edge(w.id, cid, "governed_by", "guardrail", risky=False, cloud=cloud, evidence=["guardrail attached in configuration"], conf=1.0, source="config")
        # data (knowledge sources)
        for ks in (a.knowledge_sources if a is not None else [])[:6]:
            did = f"data::{cloud}::{_slug(ks.get('name', ''))}"
            add_node(CausalNode(id=did, label=str(ks.get("name")), kind="data", subtitle=str(ks.get("kind", "")).replace("_", " ")), cloud)
            add_edge(w.id, did, "reads_data", "knowledge source", risky=False, cloud=cloud, evidence=["knowledge source attached in configuration"], conf=0.9, source="config")
        # observability sources (shared per cloud)
        if a is not None and a.observability:
            for s in a.observability.get("signals", []):
                if s["signal"] in ("audit", "network_flow") and s["state"] == "on":
                    oid = f"obs::{cloud}::{s['signal']}"
                    add_node(CausalNode(id=oid, label=f"{cloud.upper()} {s['signal'].replace('_', ' ')}", kind="observability", subtitle="log source"), cloud)
                    add_edge(w.id, oid, "observed_by", "observed by", risky=False, cloud=cloud, evidence=[f"{s['signal']} reports events ({s.get('source') or 'collector'})"], conf=0.9, source="audit" if s["signal"] == "audit" else "flow")
        # IaC drift marker on the node itself (not an edge: unmanaged is not a control)
        if raw.get("iac_status"):
            nodes[w.id].attrs["iac_status"] = raw["iac_status"]
        nodes[w.id].attrs["cloud"] = cloud

    g = CausalGraph(nodes=list(nodes.values()), edges=list(edges.values()))
    g.clouds = sorted({c for n in g.nodes for c in n.clouds})
    g.stats = {
        "nodes": len(g.nodes), "edges": len(g.edges),
        "uncertain_edges": sum(1 for e in g.edges if e.uncertain),
        "cross_cloud_nodes": [n.id for n in g.nodes if len(n.clouds) > 1],
        "by_kind": {k: sum(1 for n in g.nodes if n.kind == k) for k in sorted({n.kind for n in g.nodes})},
    }
    return g


def filter_graph(g: CausalGraph, *, cloud: str | None = None, workload: str | None = None, depth: int = 3) -> CausalGraph:
    """Restrict to one cloud and/or the neighbourhood (undirected, `depth` hops) of one workload. Roots and `org` stay for context."""
    keep = {n.id for n in g.nodes}
    if cloud:
        c = cloud.lower()
        keep = {n.id for n in g.nodes if c in n.clouds or n.kind == "org"}
    if workload:
        ids = {n.id for n in g.nodes if n.workload_id == workload or n.id == workload}
        frontier = set(ids)
        for _ in range(depth):
            nxt: set[str] = set()
            for e in g.edges:
                if e.source in frontier and e.target in keep:
                    nxt.add(e.target)
                if e.target in frontier and e.source in keep:
                    nxt.add(e.source)
            nxt -= ids
            ids |= nxt
            frontier = nxt
        keep &= ids
    out = CausalGraph(nodes=[n for n in g.nodes if n.id in keep], edges=[e for e in g.edges if e.source in keep and e.target in keep])
    out.clouds = sorted({c for n in out.nodes for c in n.clouds})
    out.stats = {"nodes": len(out.nodes), "edges": len(out.edges), "uncertain_edges": sum(1 for e in out.edges if e.uncertain),
                 "cross_cloud_nodes": [n.id for n in out.nodes if len(n.clouds) > 1],
                 "by_kind": {k: sum(1 for n in out.nodes if n.kind == k) for k in sorted({n.kind for n in out.nodes})}}
    return out
