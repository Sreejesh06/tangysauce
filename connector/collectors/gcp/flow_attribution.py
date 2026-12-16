"""
Attribute VPC Flow Log records to a serverless workload (`connector/collectors/gcp/flow_attribution.py`).

Cloud Run / Functions with Direct VPC egress send traffic from IPs in the subnet they are attached to. A flow's source IP is
matched to a subnet CIDR (from the flow-log-enabled subnets already collected), then to the workloads attached to that subnet:
- exactly one workload on the subnet  -> attributed, mapping_confidence 0.75 (never 1.0: the IP is shared by all instances/revisions)
- several workloads on the subnet     -> ambiguous: recorded as candidates, NOT attributed to any single one (confidence 0.3)
- no workload / VPC connector only    -> unattributed (connector CIDR needs the Serverless VPC Access API; not resolved here)
This replaces trust in self-reported `NETFLOW_EGRESS` stdout lines for network-level attribution. Metadata only (IPs, SNI/host guess, bytes).
"""

from __future__ import annotations

import ipaddress
from typing import Any

SINGLE_CONFIDENCE = 0.75
SHARED_CONFIDENCE = 0.30


def attribute_flows(
    flows: list[dict[str, Any]], subnets: list[dict[str, Any]], serverless: list[dict[str, Any]]
) -> dict[str, Any]:
    nets: list[tuple[ipaddress._BaseNetwork, dict[str, Any]]] = []
    for s in subnets:
        try:
            nets.append((ipaddress.ip_network(str(s.get("ip_cidr_range") or ""), strict=False), s))
        except ValueError:
            continue

    by_subnet: dict[tuple[str, str], list[str]] = {}
    connector_only: list[str] = []
    for w in serverless:
        name = str(w.get("name") or "")
        for sn in w.get("vpc_subnetworks") or []:
            by_subnet.setdefault((str(w.get("project_id") or ""), str(sn)), []).append(name)
        if w.get("vpc_connector") and not w.get("vpc_subnetworks"):
            connector_only.append(name)

    attributed: dict[str, list[dict[str, Any]]] = {}
    ambiguous: list[dict[str, Any]] = []
    unattributed = 0
    for f in flows:
        try:
            ip = ipaddress.ip_address(str(f.get("src_ip") or ""))
        except ValueError:
            unattributed += 1
            continue
        subnet = next((s for net, s in nets if ip in net and (not s.get("project_id") or s.get("project_id") == f.get("project_id"))), None)
        names = sorted(set(by_subnet.get((str(f.get("project_id") or ""), str((subnet or {}).get("name") or "")), []))) if subnet else []
        rec = {**f, "subnet": (subnet or {}).get("name", "")}
        if len(names) == 1:
            attributed.setdefault(names[0], []).append({**rec, "workload_hint": names[0], "mapping_confidence": SINGLE_CONFIDENCE})
        elif len(names) > 1:
            ambiguous.append({**rec, "candidates": names, "mapping_confidence": SHARED_CONFIDENCE})
        else:
            unattributed += 1
    return {
        "attributed_by_workload": attributed,
        "ambiguous": ambiguous,
        "unattributed_count": unattributed,
        "connector_only_workloads": sorted(connector_only),
        "note": "Attribution is by source subnet (Direct VPC egress). Shared subnets stay ambiguous; VPC-connector traffic is not attributed.",
    }
