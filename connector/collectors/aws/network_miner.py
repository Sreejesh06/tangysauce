"""
AWS Stage 3: Network Correlation, Directionality & Behaviour Analysis
(`connector/collectors/aws/network_miner.py`).

- Workload -> ENI correlation with explicit confidence/uncertainty:
  EC2 `Attachment.InstanceId` 0.95 | unique Lambda VPC ENI 0.70 | shared Lambda ENI 0.35 (uncertain) |
  unmapped ENI with a private IP 0.20 (uncertain).
- Collects VPC Flow Logs, Route 53 Resolver query logs and AWS Network Firewall logs (CloudWatch).
- Joins DNS `resolved_ips` onto flow `dst_ip` when the flow has no `query_name`.
- Direction-aware flow classification against VPC CIDRs (inbound return-traffic guard).
- Median/MAD baselines (only with >= 3 historical observations) and explainable anomalies.
- Network metadata alone is WEAK evidence (<= 0.35); it can never confirm an AI payload.
"""

from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import json
import math
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from collectors.aws.auth import (
    AWSSessionManager,
    as_dict,
    call_with_retry,
    classify_error,
    paginate_boto3,
    record_collector_error,
)
from collectors.aws.confidence import (
    EvidenceItem,
    EvidenceSource,
    EvidenceStrength,
    TelemetryCoverage,
    make_evidence_id,
)
from collectors.aws.logs_miner import CheckpointStore, _fetch_events, _iso_from_ms
from registry import (
    AWS_AI_PROVIDER_REGISTRY,
    AWS_DNS_ENTROPY_THRESHOLD,
    AWS_DNS_LABEL_LEN_THRESHOLD,
    AWS_EPHEMERAL_PORT_FLOOR,
    AWS_GENERIC_CLOUD_SUFFIXES,
    AWS_HIGH_VOLUME_BYTES,
    AWS_MIN_BASELINE_SAMPLES,
    AWS_STANDARD_EGRESS_PORTS,
    AWS_UNUSUAL_PORT_CEILING,
    AWS_VOLUME_MAD_FLOOR_BYTES,
    get_external_ai_domains,
)

REJECT_ACTIONS = frozenset({"REJECT", "DROP", "BLOCK", "DENY"})
MAX_HISTORY = 500


class NetworkObservation(BaseModel):
    observation_id: str
    source_type: str  # vpc_flow_logs | route53_resolver | network_firewall
    workload_id: str | None = None
    interface_id: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str | None = None
    bytes_transferred: int | None = None
    start_time: str | None = None
    end_time: str | None = None
    action: str | None = None
    query_name: str | None = None
    resolved_ips: list[str] = Field(default_factory=list)
    traffic_direction: str | None = None
    evaluated_port: int | None = None
    port_evaluation_reason: str | None = None


def _hid(prefix: str, seed: str, n: int = 14) -> str:
    return f"{prefix}-{hashlib.sha256(seed.encode()).hexdigest()[:n]}"


def _safe_int(v: Any) -> int | None:
    if v is None or v == "-":
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _epoch_iso(v: Any) -> str | None:
    if v in (None, "", "-"):
        return None
    s = str(v).strip()
    if s.isdigit():
        return datetime.fromtimestamp(int(s), tz=timezone.utc).isoformat()
    return s


# --------------------------------------------------------------------------- ENI -> workload correlation


def _route_table_has_igw(rt: dict[str, Any]) -> bool:
    """Return True if a VPC route table has an active default route pointing to an Internet Gateway."""
    for route in rt.get("Routes") or []:
        if not isinstance(route, dict):
            continue
        if str(route.get("State") or "active").lower() == "blackhole":
            continue
        gw = str(route.get("GatewayId") or "")
        dst_v4 = str(route.get("DestinationCidrBlock") or "")
        dst_v6 = str(route.get("DestinationIpv6CidrBlock") or "")
        if gw.startswith("igw-") and (dst_v4 == "0.0.0.0/0" or dst_v6 == "::/0"):
            return True
    return False


def correlate_enis(
    enis: list[dict[str, Any]],
    cands: list[dict[str, Any]],
    *,
    route_by_subnet: dict[str, str] | None = None,
    main_route_by_vpc: dict[str, str] | None = None,
    nacl_by_subnet: dict[str, str] | None = None,
    igw_by_route_table: dict[str, bool] | None = None,
    region: str = "",
) -> list[dict[str, Any]]:
    """Map every ENI to a workload with explicit confidence and uncertainty flags."""
    route_by_subnet = route_by_subnet or {}
    main_route_by_vpc = main_route_by_vpc or {}
    nacl_by_subnet = nacl_by_subnet or {}
    by_instance = {c["resource_id"]: c for c in cands if c["service"] == "ec2"}
    lambdas_by_vpc: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for c in cands:
        if c["service"] == "lambda" and c.get("vpc_id"):
            lambdas_by_vpc[c["vpc_id"]].append(c)

    assets: list[dict[str, Any]] = []
    for eni in enis:
        eni_id = str(eni.get("NetworkInterfaceId") or "")
        vpc_id = str(eni.get("VpcId") or "")
        subnet = str(eni.get("SubnetId") or "")
        instance_id = as_dict(eni.get("Attachment")).get("InstanceId")
        desc = str(eni.get("Description") or "")
        requester = str(eni.get("RequesterId") or "")
        wl: dict[str, Any] | None = None
        conf, uncertain, reason = 0.0, False, ""
        if instance_id and instance_id in by_instance:
            wl, conf = by_instance[instance_id], 0.95
        else:
            is_lambda_eni = "AWS Lambda VPC ENI" in desc or "lambda" in requester.lower()
            cand_l = lambdas_by_vpc.get(vpc_id, []) if is_lambda_eni else []
            if is_lambda_eni and len(cand_l) == 1:
                wl, conf = cand_l[0], 0.70
            elif is_lambda_eni and len(cand_l) > 1:
                conf, uncertain = 0.35, True
                reason = f"Shared Lambda VPC ENI in {vpc_id} could belong to {len(cand_l)} Lambda functions."
            elif eni.get("PrivateIpAddress"):
                conf, uncertain = 0.20, True
                reason = "ENI has no direct EC2 instance or unique Lambda mapping."
        rt_id = route_by_subnet.get(subnet) or main_route_by_vpc.get(vpc_id)
        has_igw_route = (
            igw_by_route_table.get(rt_id)
            if (igw_by_route_table is not None and rt_id)
            else None
        )
        assets.append(
            {
                "asset_id": _hid("net", f"{region}|{eni_id}", 12),
                "eni_id": eni_id, "vpc_id": vpc_id, "subnet_id": subnet,
                "private_ip": eni.get("PrivateIpAddress"),
                "public_ip": as_dict(eni.get("Association")).get("PublicIp"),
                "security_group_ids": [str(g.get("GroupId")) for g in eni.get("Groups") or [] if g.get("GroupId")],
                "route_table_id": rt_id,
                "has_igw_route": has_igw_route,
                "network_acl_id": nacl_by_subnet.get(subnet),
                "workload_id": wl["workload_id"] if wl else None,
                "workload_name": wl["name"] if wl else None,
                "mapping_confidence": conf, "uncertain": uncertain, "uncertainty_reason": reason or None,
                "region": region, "source": "ec2:DescribeNetworkInterfaces",
            }
        )
    return assets


# --------------------------------------------------------------------------- telemetry parsing


def parse_flow_record(rec: str | dict[str, Any], idx: int = 0) -> NetworkObservation | None:
    """Parse a v2 default-format flow log line or a dict record."""
    if isinstance(rec, str):
        p = rec.strip().split()
        if len(p) < 14 or p[0] == "version":
            return None
        data: dict[str, Any] = {
            "interface_id": p[2], "src_ip": p[3], "dst_ip": p[4], "src_port": _safe_int(p[5]), "dst_port": _safe_int(p[6]),
            "protocol": p[7], "bytes_transferred": _safe_int(p[9]), "start_time": _epoch_iso(p[10]),
            "end_time": _epoch_iso(p[11]), "action": p[12],
        }
    else:
        data = {
            "interface_id": rec.get("interface_id") or rec.get("interface-id"),
            "src_ip": rec.get("src_ip") or rec.get("srcaddr"), "dst_ip": rec.get("dst_ip") or rec.get("dstaddr"),
            "src_port": _safe_int(rec.get("src_port") or rec.get("srcport")),
            "dst_port": _safe_int(rec.get("dst_port") or rec.get("dstport")),
            "protocol": str(rec["protocol"]) if rec.get("protocol") is not None else None,
            "bytes_transferred": _safe_int(rec.get("bytes_transferred") or rec.get("bytes")),
            "start_time": _epoch_iso(rec.get("start_time") or rec.get("start")),
            "end_time": _epoch_iso(rec.get("end_time") or rec.get("end")), "action": rec.get("action"),
            "workload_id": rec.get("workload_id"),
        }
    seed = f"{data.get('interface_id')}|{data.get('src_ip')}|{data.get('dst_ip')}|{data.get('dst_port')}|{data.get('start_time')}|{idx}"
    return NetworkObservation(observation_id=_hid("netobs", f"vpc_flow_logs|{seed}", 16), source_type="vpc_flow_logs", **data)


def parse_resolver_record(rec: dict[str, Any], idx: int = 0) -> NetworkObservation:
    qname = str(rec.get("query_name") or "").rstrip(".")
    ts = str(rec.get("query_timestamp") or rec.get("timestamp") or "")
    answers = [str(a.get("Rdata")) for a in rec.get("answers") or [] if isinstance(a, dict) and a.get("Rdata")]
    return NetworkObservation(
        observation_id=_hid("netobs", f"route53_resolver|{qname}|{rec.get('srcaddr')}|{ts}|{idx}", 16),
        source_type="route53_resolver", workload_id=rec.get("workload_id"), src_ip=rec.get("srcaddr") or rec.get("src_ip"),
        src_port=_safe_int(rec.get("srcport")), protocol=rec.get("transport"), start_time=ts or None, end_time=ts or None,
        query_name=qname or None, resolved_ips=answers,
    )


def parse_firewall_record(rec: dict[str, Any], idx: int = 0) -> NetworkObservation:
    inner = rec.get("event")
    ev: dict[str, Any] = inner if isinstance(inner, dict) else rec
    ts = str(ev.get("timestamp") or rec.get("event_timestamp") or "")
    tls = as_dict(ev.get("tls"))
    sni = tls.get("sni") or as_dict(ev.get("http")).get("hostname")
    return NetworkObservation(
        observation_id=_hid("netobs", f"network_firewall|{ev.get('src_ip')}|{ev.get('dest_ip')}|{sni}|{ts}|{idx}", 16),
        source_type="network_firewall", workload_id=rec.get("workload_id"), src_ip=ev.get("src_ip"),
        dst_ip=ev.get("dest_ip") or ev.get("dst_ip"), src_port=_safe_int(ev.get("src_port")),
        dst_port=_safe_int(ev.get("dest_port") or ev.get("dst_port")), protocol=ev.get("proto"),
        bytes_transferred=_safe_int(as_dict(ev.get("flow")).get("bytes_toserver")), start_time=ts or None, end_time=ts or None,
        action=as_dict(ev.get("alert")).get("action") or ev.get("action") or "allowed", query_name=sni,
    )


def join_dns_to_flows(observations: list[NetworkObservation]) -> int:
    """Fill `query_name` on flows from Route 53 `resolved_ips` -> `dst_ip`. Returns joined count."""
    ip_to_domain: dict[str, str] = {}
    for o in observations:
        if o.source_type == "route53_resolver" and o.query_name:
            for ip in o.resolved_ips:
                ip_to_domain[ip] = o.query_name
    joined = 0
    for o in observations:
        if not o.query_name and o.dst_ip and o.dst_ip in ip_to_domain:
            o.query_name = ip_to_domain[o.dst_ip]
            joined += 1
    return joined


# --------------------------------------------------------------------------- destination classification


def match_provider(domain: str) -> dict[str, Any] | None:
    clean = domain.strip().lower().rstrip(".")
    for entry in AWS_AI_PROVIDER_REGISTRY:
        if any(fnmatch.fnmatch(clean, str(p).lower()) for p in entry["domain_patterns"]):  # type: ignore[union-attr]
            return dict(entry)
    for dom in get_external_ai_domains():  # operator-extended / generic AI gateways
        if clean == dom or clean.endswith("." + dom):
            return {"provider_id": dom, "provider_name": dom, "service_category": "external_llm_api", "confidence_level": 0.80}
    return None


def classify_destination(destination: str, observations: list[NetworkObservation], *, corroborated: bool) -> dict[str, Any]:
    """confirmed only with app/audit corroboration; DNS/network-only matches are `suspected` at 0.45."""
    clean = destination.strip().lower().rstrip(".")
    base = {
        "destination_id": _hid("dest", clean),
        "destination": clean,
        "total_bytes": sum(o.bytes_transferred or 0 for o in observations),
        "connection_count": len(observations),
        "evidence_sources": sorted({o.source_type for o in observations}),
        "workload_ids": sorted({o.workload_id for o in observations if o.workload_id}),
    }
    matched = match_provider(clean)
    if matched:
        if corroborated:
            return {**base, "classification": "confirmed_ai_endpoint", "provider_name": matched["provider_name"],
                    "service_category": matched["service_category"], "confidence": min(0.95, float(matched["confidence_level"]) + 0.05),
                    "rationale": [f"Matched '{matched['provider_name']}' with application/audit corroboration."]}
        return {**base, "classification": "suspected_ai_endpoint", "provider_name": matched["provider_name"],
                "service_category": matched["service_category"], "confidence": 0.45,
                "rationale": [f"Domain matches '{matched['provider_name']}', but DNS/network metadata alone cannot confirm model invocation."]}
    if any(clean.endswith(s) for s in AWS_GENERIC_CLOUD_SUFFIXES):
        return {**base, "classification": "general_cloud_endpoint", "provider_name": "", "service_category": "", "confidence": 0.25,
                "rationale": ["Generic cloud provider domain; non-AI unless corroborated."]}
    return {**base, "classification": "unknown_endpoint", "provider_name": "", "service_category": "", "confidence": 0.15,
            "rationale": ["Destination does not match any known AI provider or cloud domain."]}


# --------------------------------------------------------------------------- direction + behaviour analysis


def parse_networks(cidrs: list[str]) -> list[Any]:
    nets = []
    for c in cidrs or []:
        try:
            nets.append(ipaddress.ip_network(c, strict=False))
        except ValueError:
            continue
    return nets


def _in_nets(ip: str | None, nets: list[Any]) -> bool | None:
    if not ip or not nets:
        return None
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return any(addr in n for n in nets)


def classify_flow_direction(obs: NetworkObservation, nets: list[Any]) -> tuple[str, int | None, str]:
    """Return (direction, evaluated_port, reason). Inbound return traffic is never an outbound-port anomaly."""
    src_int, dst_int = _in_nets(obs.src_ip, nets), _in_nets(obs.dst_ip, nets)
    if src_int is None or dst_int is None:
        return "unknown", None, "Direction unknown: missing IP address or no known VPC CIDR ranges."
    if src_int and not dst_int:
        return "outbound", obs.dst_port, f"Outbound flow from VPC IP {obs.src_ip} to external {obs.dst_ip}; evaluating remote dst_port={obs.dst_port}."
    if not src_int and dst_int:
        if obs.src_port in AWS_STANDARD_EGRESS_PORTS and obs.dst_port is not None and obs.dst_port >= AWS_EPHEMERAL_PORT_FLOOR:
            return "inbound", obs.src_port, f"Inbound return traffic from remote service port {obs.src_port} to local ephemeral port {obs.dst_port}; not an unusual outbound port."
        return "inbound", obs.dst_port, f"Inbound flow to local VPC IP {obs.dst_ip} on dst_port={obs.dst_port}; not evaluated as outbound egress."
    if src_int and dst_int:
        return "internal", obs.dst_port, f"Internal VPC-to-VPC flow between {obs.src_ip} and {obs.dst_ip}."
    return "unknown", None, "Neither source nor destination IP belongs to a known VPC CIDR."


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in Counter(text).values())


def build_baselines(history: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Median/MAD baselines per workload; NEVER built from fewer than 3 observations."""
    by_wl: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for h in history:
        if h.get("workload_id"):
            by_wl[str(h["workload_id"])].append(h)
    out: dict[str, dict[str, Any]] = {}
    for wl, items in by_wl.items():
        if len(items) < AWS_MIN_BASELINE_SAMPLES:
            continue
        vals = [float(i.get("bytes") or 0) for i in items]
        med = statistics.median(vals)
        mad = statistics.median([abs(v - med) for v in vals])
        out[wl] = {
            "workload_id": wl, "sample_count": len(items), "median_bytes": round(med, 2), "mad_bytes": round(mad, 2),
            "known_destinations": sorted({str(i.get("destination") or "") for i in items}),
            "known_ports": sorted({int(i["port"]) for i in items if i.get("port") is not None}),
        }
    return out


def _anomaly(kind: str, seed: str, wl: str | None, dest: str | None, **kw: Any) -> dict[str, Any]:
    return {"anomaly_id": _hid("anom", f"{kind}|{seed}"), "anomaly_type": kind, "workload_id": wl, "destination": dest, **kw}


def analyze_behaviour(
    observations: list[NetworkObservation],
    destinations: dict[str, dict[str, Any]],
    baselines: dict[str, dict[str, Any]],
    *,
    vpc_cidrs: list[str],
) -> list[dict[str, Any]]:
    nets = parse_networks(vpc_cidrs)
    for o in observations:
        if o.source_type in ("vpc_flow_logs", "network_firewall"):
            o.traffic_direction, o.evaluated_port, o.port_evaluation_reason = classify_flow_direction(o, nets)

    out: list[dict[str, Any]] = []
    rejected: dict[str, list[NetworkObservation]] = defaultdict(list)
    for o in observations:
        if (o.action or "").upper() in REJECT_ACTIONS:
            rejected[o.workload_id or o.src_ip or "unknown"].append(o)
    for key, rej in rejected.items():
        if len(rej) >= 3:
            out.append(_anomaly("repeated_rejected_connections", key, rej[0].workload_id, rej[0].dst_ip or rej[0].query_name,
                                observed_behaviour=f"{len(rej)} rejected connections.", confidence=0.85,
                                explanation="Repeated blocked connections may indicate misconfiguration or unauthorized outbound probing.",
                                evidence_ids=[o.observation_id for o in rej]))

    for o in observations:
        if (o.source_type in ("vpc_flow_logs", "network_firewall") and o.traffic_direction == "outbound" and o.evaluated_port is not None
                and o.evaluated_port not in AWS_STANDARD_EGRESS_PORTS and o.evaluated_port < AWS_UNUSUAL_PORT_CEILING):
            out.append(_anomaly("unusual_outbound_port", o.observation_id, o.workload_id, o.dst_ip or o.query_name,
                                observed_behaviour=f"Outbound traffic to non-standard remote port {o.evaluated_port}.", confidence=0.70,
                                explanation=o.port_evaluation_reason or "", traffic_direction="outbound",
                                evaluated_port=o.evaluated_port, evidence_ids=[o.observation_id]))

    seen_dns: set[str] = set()
    for o in observations:
        if o.source_type != "route53_resolver" or not o.query_name:
            continue
        q = o.query_name.rstrip(".").lower()
        if q.endswith(".amazonaws.com") or q.endswith(".amazonaws.com.cn") or q in seen_dns:
            continue
        labels = q.split(".")
        longest = max((len(lb) for lb in labels[:-2]), default=0)
        ent = shannon_entropy(labels[0])
        if longest >= AWS_DNS_LABEL_LEN_THRESHOLD or ent >= AWS_DNS_ENTROPY_THRESHOLD:
            seen_dns.add(q)
            out.append(_anomaly("suspicious_dns_activity", q, o.workload_id, o.query_name,
                                observed_behaviour=f"Long/high-entropy DNS label (len={longest}, entropy={ent:.2f}).", confidence=0.60,
                                explanation="DNS pattern warrants review; DNS metadata alone does not confirm model invocation or exfiltration.",
                                evidence_ids=[o.observation_id]))

    by_dest: dict[tuple[str, str], list[NetworkObservation]] = defaultdict(list)
    for o in observations:
        dest = (o.query_name or o.dst_ip or "").lower()
        if dest and o.source_type != "route53_resolver":
            by_dest[(o.workload_id or o.src_ip or "unknown", dest)].append(o)
    for (wl_key, dest), items in by_dest.items():
        total = sum(o.bytes_transferred or 0 for o in items)
        base = baselines.get(wl_key)
        volume = False
        if base is not None:
            volume = total > base["median_bytes"] + max(3.0 * base["mad_bytes"], float(AWS_VOLUME_MAD_FLOOR_BYTES))
            if dest not in base["known_destinations"]:
                out.append(_anomaly("unexpected_external_destination", f"{wl_key}:{dest}", items[0].workload_id, dest,
                                    observed_behaviour=f"First-seen destination '{dest}'.", confidence=0.70,
                                    explanation="Destination absent from the workload's historical baseline.",
                                    evidence_ids=[o.observation_id for o in items]))
        elif total >= AWS_HIGH_VOLUME_BYTES:
            volume = True
        if volume:
            cls = destinations.get(dest, {}).get("classification")
            kind = "possible_data_exfiltration" if cls in ("unknown_endpoint", "suspected_ai_endpoint") else "unusual_outbound_volume"
            out.append(_anomaly(kind, f"{wl_key}:{dest}", items[0].workload_id, dest,
                                observed_behaviour=f"Transferred {total} bytes across {len(items)} observation(s) to '{dest}'.",
                                confidence=0.68 if kind == "possible_data_exfiltration" else 0.72,
                                explanation="Large outbound transfer. Flow metadata does not reveal payloads; labelled pending application/audit corroboration.",
                                evidence_ids=[o.observation_id for o in items]))
    return out


def build_correlation_edges(assets: list[dict[str, Any]], observations: list[NetworkObservation]) -> list[dict[str, Any]]:
    """interface_id 0.90 -> private_ip 0.75 (0.40 if uncertain) -> workload_id 0.70; capped when evidence is missing."""
    by_eni = {a["eni_id"]: a for a in assets if a.get("eni_id")}
    by_ip = {a["private_ip"]: a for a in assets if a.get("private_ip")}
    by_wl = {a["workload_id"]: a for a in assets if a.get("workload_id")}
    edges = []
    for o in observations:
        asset, conf = None, 0.0
        if o.interface_id and o.interface_id in by_eni:
            asset, conf = by_eni[o.interface_id], 0.90
        elif o.src_ip and o.src_ip in by_ip:
            asset = by_ip[o.src_ip]
            conf = 0.40 if asset["uncertain"] else 0.75
        elif o.workload_id and o.workload_id in by_wl:
            asset, conf = by_wl[o.workload_id], 0.70
        wl = o.workload_id or (asset or {}).get("workload_id")
        missing = []
        if asset is None:
            missing.append("missing_eni_or_ip_asset_mapping")
        if wl is None:
            missing.append("missing_workload_correlation")
        edges.append(
            {
                "correlation_id": _hid("ncorr", f"{o.observation_id}|{wl}|{(asset or {}).get('eni_id', '')}"),
                "workload_id": wl, "eni_id": (asset or {}).get("eni_id") or o.interface_id,
                "observation_id": o.observation_id, "destination": o.query_name or o.dst_ip,
                "outcome": o.action, "confidence": conf if not missing else min(conf or 0.35, 0.75),
                "missing_evidence": missing,
            }
        )
    return edges


# --------------------------------------------------------------------------- collection


def _discover_log_groups(sm: AWSSessionManager, region: str, errors: list[dict[str, str]]) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = {"flow": [], "dns": [], "nfw": []}
    try:
        resp = call_with_retry(sm.get_client("ec2", region).describe_flow_logs, service="ec2", region=region)
        groups["flow"] = sorted({str(f["LogGroupName"]) for f in resp.get("FlowLogs", []) or []
                                 if f.get("LogDestinationType") == "cloud-watch-logs" and f.get("LogGroupName") and f.get("DeliverLogsStatus") == "SUCCESS"})
    except Exception as exc:  # noqa: BLE001
        record_collector_error(errors, "aws.network_miner.describe_flow_logs", region, classify_error(exc, service="ec2", region=region))
    try:
        resp = call_with_retry(sm.get_client("route53resolver", region).list_resolver_query_log_configs, service="route53resolver", region=region)
        for cfg in resp.get("ResolverQueryLogConfigs", []) or []:
            dest = str(cfg.get("DestinationArn") or "")
            if ":log-group:" in dest:
                groups["dns"].append(dest.split(":log-group:", 1)[1].rstrip(":*"))
        groups["dns"] = sorted(set(groups["dns"]))
    except Exception as exc:  # noqa: BLE001
        record_collector_error(errors, "aws.network_miner.list_resolver_query_log_configs", region, classify_error(exc, service="route53resolver", region=region))
    try:
        nfw = sm.get_client("network-firewall", region)
        for fw in call_with_retry(nfw.list_firewalls, service="network-firewall", region=region).get("Firewalls", []) or []:
            cfg = call_with_retry(nfw.describe_logging_configuration, service="network-firewall", region=region, FirewallArn=fw["FirewallArn"])
            for d in as_dict(cfg.get("LoggingConfiguration")).get("LogDestinationConfigs", []) or []:
                if d.get("LogDestinationType") == "CloudWatchLogs" and as_dict(d.get("LogDestination")).get("logGroup"):
                    groups["nfw"].append(str(d["LogDestination"]["logGroup"]))
        groups["nfw"] = sorted(set(groups["nfw"]))
    except Exception as exc:  # noqa: BLE001
        record_collector_error(errors, "aws.network_miner.network_firewall", region, classify_error(exc, service="network-firewall", region=region))
    return groups


def _component(count_deployed: int, events: int, *, ok_note: str, none_note: str, no_events_note: str) -> dict[str, Any]:
    if count_deployed == 0:
        return {"state": "unavailable", "deployed_count": 0, "telemetry_events": 0, "resources": [], "note": none_note}
    if events > 0:
        return {"state": "active", "deployed_count": count_deployed, "telemetry_events": events, "resources": [], "note": ok_note}
    return {"state": "partial", "deployed_count": count_deployed, "telemetry_events": 0, "resources": [], "note": no_events_note}


def collect_network(
    sm: AWSSessionManager,
    cands: list[dict[str, Any]],
    regions: list[str],
    *,
    account_id: str,
    lookback_minutes: int,
    max_events: int,
    checkpoints: CheckpointStore,
    coverage: dict[str, TelemetryCoverage],
    app_corroborated_workloads: set[str],
    trails: list[dict[str, Any]],
    history_path: str = "",
    errors: list[dict[str, str]],
) -> dict[str, Any]:
    """Stage 3 entry point."""
    vpc_cidrs: list[str] = []
    assets: list[dict[str, Any]] = []
    observations: list[NetworkObservation] = []
    vpcs_count = 0
    flow_groups_n = dns_groups_n = nfw_groups_n = 0
    log_groups_found: dict[str, list[str]] = {"flow": [], "dns": [], "nfw": []}
    log_groups_by_region: dict[str, dict[str, list[str]]] = {"flow": {}, "dns": {}, "nfw": {}}
    floor_ms = int((datetime.now(timezone.utc) - timedelta(minutes=lookback_minutes)).timestamp() * 1000)

    for region in regions:
        ec2 = sm.get_client("ec2", region)
        try:
            vpcs = paginate_boto3(ec2, "describe_vpcs", "Vpcs", service="ec2", region=region)
            vpcs_count += len(vpcs)
            for v in vpcs:
                for a in v.get("CidrBlockAssociationSet") or []:
                    if a.get("CidrBlock") and a["CidrBlock"] not in vpc_cidrs:
                        vpc_cidrs.append(str(a["CidrBlock"]))
                if v.get("CidrBlock") and v["CidrBlock"] not in vpc_cidrs:
                    vpc_cidrs.append(str(v["CidrBlock"]))
        except Exception as exc:  # noqa: BLE001
            record_collector_error(errors, "aws.network_miner.describe_vpcs", region, classify_error(exc, service="ec2", region=region))

        route_by_subnet: dict[str, str] = {}
        main_by_vpc: dict[str, str] = {}
        igw_by_route_table: dict[str, bool] = {}
        nacl_by_subnet: dict[str, str] = {}
        try:
            for rt in paginate_boto3(ec2, "describe_route_tables", "RouteTables", service="ec2", region=region):
                rt_id = str(rt.get("RouteTableId") or "")
                if rt_id:
                    igw_by_route_table[rt_id] = _route_table_has_igw(rt)
                for a in rt.get("Associations") or []:
                    if a.get("SubnetId"):
                        route_by_subnet[a["SubnetId"]] = rt.get("RouteTableId")
                    elif a.get("Main"):
                        main_by_vpc[rt.get("VpcId")] = rt.get("RouteTableId")
        except Exception as exc:  # noqa: BLE001
            record_collector_error(errors, "aws.network_miner.describe_route_tables", region, classify_error(exc, service="ec2", region=region))
        try:
            for nacl in paginate_boto3(ec2, "describe_network_acls", "NetworkAcls", service="ec2", region=region):
                for a in nacl.get("Associations") or []:
                    if a.get("SubnetId"):
                        nacl_by_subnet[a["SubnetId"]] = nacl.get("NetworkAclId")
        except Exception as exc:  # noqa: BLE001
            record_collector_error(errors, "aws.network_miner.describe_network_acls", region, classify_error(exc, service="ec2", region=region))
        try:
            enis = paginate_boto3(ec2, "describe_network_interfaces", "NetworkInterfaces", service="ec2", region=region)
            assets += correlate_enis(enis, [c for c in cands if c["region"] == region], route_by_subnet=route_by_subnet,
                                     main_route_by_vpc=main_by_vpc, nacl_by_subnet=nacl_by_subnet,
                                     igw_by_route_table=igw_by_route_table, region=region)
        except Exception as exc:  # noqa: BLE001
            record_collector_error(errors, "aws.network_miner.describe_network_interfaces", region, classify_error(exc, service="ec2", region=region))

    eni_to_wl = {a["eni_id"]: a["workload_id"] for a in assets if a["workload_id"]}
    ip_to_wl = {a["private_ip"]: a["workload_id"] for a in assets if a["workload_id"] and a["private_ip"] and not a["uncertain"]}
    inst_to_wl = {c["resource_id"]: c["workload_id"] for c in cands if c["service"] == "ec2"}

    for region in regions:
        groups = _discover_log_groups(sm, region, errors)
        for _k, _v in groups.items():
            log_groups_found[_k] += [g for g in _v if g not in log_groups_found[_k]]
            log_groups_by_region[_k][region] = list(_v)
        flow_groups_n += len(groups["flow"])
        dns_groups_n += len(groups["dns"])
        nfw_groups_n += len(groups["nfw"])
        logs = sm.get_client("logs", region)
        for kind, names in groups.items():
            for lg in names:
                key = f"{account_id}|{region}|{lg}|{kind}"
                try:
                    events, next_ms = _fetch_events(logs, lg, checkpoints.start_ms(key, floor_ms), max_events, region)
                except Exception as exc:  # noqa: BLE001
                    record_collector_error(errors, f"aws.network_miner.{kind}_logs", lg, classify_error(exc, service="cloudwatch", region=region))
                    continue
                checkpoints.advance(key, next_ms)
                for i, ev in enumerate(events):
                    msg = ev.get("message")
                    if not isinstance(msg, str):
                        continue
                    obs: NetworkObservation | None = None
                    if kind == "flow":
                        obs = parse_flow_record(msg, i)
                        if obs:
                            obs.workload_id = eni_to_wl.get(obs.interface_id or "") or ip_to_wl.get(obs.src_ip or "")
                    else:
                        try:
                            rec = json.loads(msg)
                        except ValueError:
                            continue
                        if not isinstance(rec, dict):
                            continue
                        if kind == "dns":
                            rec["workload_id"] = inst_to_wl.get(as_dict(rec.get("srcids")).get("instance") or "") or ip_to_wl.get(rec.get("srcaddr") or "")
                            obs = parse_resolver_record(rec, i)
                        else:
                            obs = parse_firewall_record(rec, i)
                            obs.workload_id = ip_to_wl.get(obs.src_ip or "")
                    if obs is not None:
                        observations.append(obs)

    join_dns_to_flows(observations)

    by_dest: dict[str, list[NetworkObservation]] = defaultdict(list)
    for o in observations:
        d = (o.query_name or o.dst_ip or "").strip().lower()
        if d:
            by_dest[d].append(o)
    destinations: dict[str, dict[str, Any]] = {}
    for name, obs_list in by_dest.items():
        corroborated = any(o.workload_id in app_corroborated_workloads for o in obs_list if o.workload_id)
        destinations[name] = classify_destination(name, obs_list, corroborated=corroborated)

    history_file = Path(history_path) if history_path else None
    history: list[dict[str, Any]] = []
    if history_file and history_file.is_file():
        try:
            raw = json.loads(history_file.read_text(encoding="utf-8"))
            history = raw if isinstance(raw, list) else []
        except (OSError, ValueError):
            history = []
    baselines = build_baselines(history)
    anomalies = analyze_behaviour(observations, destinations, baselines, vpc_cidrs=vpc_cidrs)
    edges = build_correlation_edges(assets, observations)

    if history_file:
        new = [{"workload_id": o.workload_id, "bytes": o.bytes_transferred or 0, "destination": (o.query_name or o.dst_ip or "").lower(), "port": o.dst_port}
               for o in observations if o.workload_id and o.source_type != "route53_resolver"]
        try:
            history_file.parent.mkdir(parents=True, exist_ok=True)
            history_file.write_text(json.dumps((history + new)[-MAX_HISTORY:]), encoding="utf-8")
        except OSError:
            pass

    # Network metadata is WEAK evidence only (suspected AI endpoint at <= 0.45 destination confidence).
    evidence: list[EvidenceItem] = []
    egress: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for o in observations:
        if o.source_type == "route53_resolver" or not o.workload_id:
            continue
        dest = (o.query_name or o.dst_ip or "").lower()
        dinfo = destinations.get(dest, {})
        cls = dinfo.get("classification", "")
        ai = cls in ("confirmed_ai_endpoint", "suspected_ai_endpoint")
        coverage.setdefault(o.workload_id, TelemetryCoverage()).network_metadata_inspected = True
        egress[o.workload_id].append(
            {
                "timestamp": o.start_time or "", "src_ip": o.src_ip or "", "dst_ip": o.dst_ip or "", "dst_port": o.dst_port or 0,
                "src_port": o.src_port, "tls_sni": o.query_name or "", "bytes_tx": o.bytes_transferred or 0, "bytes_rx": 0,
                "source_table": o.source_type, "workload_hint": o.workload_id, "is_external_ai": ai,
                "is_uninstrumented_shadow": ai and o.workload_id not in app_corroborated_workloads,
                "interface_id": o.interface_id or "", "direction": o.traffic_direction or "", "destination_class": cls,
                "mapping_confidence": next((e["confidence"] for e in edges if e["observation_id"] == o.observation_id), None),
            }
        )
    seen_ev: set[tuple[str, str]] = set()
    for wl, flows in egress.items():
        for f in flows:
            if f["destination_class"] in ("confirmed_ai_endpoint", "suspected_ai_endpoint") and (wl, f["tls_sni"]) not in seen_ev:
                seen_ev.add((wl, f["tls_sni"]))
                res = next((c["resource_id"] for c in cands if c["workload_id"] == wl), "")
                evidence.append(
                    EvidenceItem(
                        evidence_id=make_evidence_id(wl, EvidenceSource.NETWORK_METADATA, "ai_provider_destination", f["tls_sni"]),
                        workload_id=wl, resource_id=res, source=EvidenceSource.NETWORK_METADATA, signal_type="ai_provider_destination",
                        strength=EvidenceStrength.WEAK, observed_at=f["timestamp"],
                        summary=f"Network/DNS metadata shows traffic to AI provider endpoint '{f['tls_sni']}'.",
                        details={"destination": f["tls_sni"], "destination_class": f["destination_class"]},
                    )
                )

    trail_logging = [t for t in trails if t.get("is_logging")]
    multi = [t for t in trail_logging if t.get("is_multi_region")]
    cloudtrail = (
        {"state": "active", "deployed_count": len(trail_logging), "telemetry_events": 0, "resources": trails, "note": "Multi-region CloudTrail trail is logging."}
        if multi else
        {"state": "partial", "deployed_count": len(trails), "telemetry_events": 0, "resources": trails,
         "note": "CloudTrail exists but no multi-region trail is actively logging." if trails else ""}
        if trails else
        {"state": "unavailable", "deployed_count": 0, "telemetry_events": 0, "resources": [], "note": "No CloudTrail trail discovered or accessible."}
    )
    n_flow = sum(1 for o in observations if o.source_type == "vpc_flow_logs")
    n_dns = sum(1 for o in observations if o.source_type == "route53_resolver")
    n_nfw = sum(1 for o in observations if o.source_type == "network_firewall")
    components = {
        "cloudtrail": cloudtrail,
        "vpc_flow_logs": _component(flow_groups_n, n_flow, ok_note=f"VPC Flow Logs active ({n_flow} records).", none_note="No VPC Flow Logs delivering to CloudWatch.", no_events_note="Flow Logs configured; no records in the lookback window."),
        "route53_resolver_logs": _component(dns_groups_n, n_dns, ok_note=f"Resolver query logging active ({n_dns} queries).", none_note="No Route 53 Resolver query logging configured.", no_events_note="Resolver logging configured; no queries in the lookback window."),
        "network_firewall_logs": _component(nfw_groups_n, n_nfw, ok_note=f"Network Firewall logging active ({n_nfw} events).", none_note="No AWS Network Firewall logging configured.", no_events_note="Network Firewall logging configured; no events in the lookback window."),
    }
    available = [components[k]["state"] == "active" for k in ("cloudtrail", "vpc_flow_logs", "route53_resolver_logs")]
    visibility = "active" if all(available) else "partial" if any(s["state"] != "unavailable" for s in components.values()) else "unavailable"
    missing = [k for k, v in components.items() if v["state"] == "unavailable"]
    if not any(a["workload_id"] for a in assets):
        missing.append("workload_eni_correlation")

    return {
        "vpcs_count": vpcs_count, "vpc_cidrs": vpc_cidrs, "assets": assets,
        "observations_count": len(observations), "destinations": list(destinations.values()),
        "anomalies": anomalies, "correlation_edges": edges[:500], "evidence": evidence,
        "egress_by_workload": dict(egress), "component_states": components,
        "visibility_status": visibility, "missing_sources": missing, "log_groups": log_groups_found, "log_groups_by_region": log_groups_by_region,
    }


# --------------------------------------------------------------------------- OL-01 AWS ip-ranges.json correlation

AWS_IP_RANGES_URL = "https://ip-ranges.amazonaws.com/ip-ranges.json"
_IP_RANGES_CACHE: dict[str, Any] = {}


def _default_ip_ranges_fetch() -> dict[str, Any]:
    import urllib.request

    req = urllib.request.Request(AWS_IP_RANGES_URL, headers={"User-Agent": "aispm-connector"})
    with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310 - fixed public AWS URL
        return json.loads(resp.read().decode("utf-8"))


def load_aws_ip_ranges(errors: list[dict[str, str]], *, fetch: Any = None) -> list[tuple[Any, str]]:
    """Public AWS IP ranges as [(network, service)], fetched once per process. A fetch failure is recorded, never raised."""
    if fetch is None and "ranges" in _IP_RANGES_CACHE:
        return _IP_RANGES_CACHE["ranges"]
    try:
        doc = (fetch or _default_ip_ranges_fetch)()
    except Exception as exc:  # noqa: BLE001
        record_collector_error(errors, "aws.network.ip_ranges", AWS_IP_RANGES_URL, exc)
        return []
    out: list[tuple[Any, str]] = []
    for p in (doc or {}).get("prefixes") or []:
        try:
            out.append((ipaddress.ip_network(str(p.get("ip_prefix")), strict=False), str(p.get("service") or "AMAZON")))
        except ValueError:
            continue
    for p in (doc or {}).get("ipv6_prefixes") or []:
        try:
            out.append((ipaddress.ip_network(str(p.get("ipv6_prefix")), strict=False), str(p.get("service") or "AMAZON")))
        except ValueError:
            continue
    if fetch is None:
        _IP_RANGES_CACHE["ranges"] = out
    return out


def aws_ip_service(ip: str, ranges: list[tuple[Any, str]]) -> str | None:
    """Most specific AWS service tag for `ip` (e.g. EC2, CLOUDFRONT), "" when AWS-owned without a tag, None when not AWS."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    best: tuple[int, str] | None = None
    for net, svc in ranges:
        if addr.version == net.version and addr in net:
            score = net.prefixlen + (0 if svc == "AMAZON" else 1)
            if best is None or score > best[0]:
                best = (score, svc)
    return best[1] if best else None


def annotate_non_aws_destinations(destinations: list[dict[str, Any]], ranges: list[tuple[Any, str]]) -> list[dict[str, Any]]:
    """Tag IP-literal destinations as AWS-owned or not. Non-AWS, non-private IPs with no DNS name are returned as the
    candidate set for third-party AI correlation (e.g. hard-coded OpenAI/Anthropic IPs). Classification is never raised
    above `suspected`: an IP alone cannot prove an AI payload."""
    if not ranges:
        return []
    out: list[dict[str, Any]] = []
    for d in destinations:
        dest = str(d.get("destination") or "")
        try:
            addr = ipaddress.ip_address(dest)
        except ValueError:
            continue
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved:
            d["aws_owned"] = None
            continue
        svc = aws_ip_service(dest, ranges)
        d["aws_owned"] = svc is not None
        d["aws_service"] = svc or ""
        if svc is None:
            d["non_aws"] = True
            out.append({"destination": dest, "destination_id": d.get("destination_id"), "total_bytes": d.get("total_bytes", 0),
                        "connection_count": d.get("connection_count", 0), "workload_ids": list(d.get("workload_ids") or []),
                        "classification": d.get("classification") or "unknown_endpoint"})
    return out
