"""
Stage 3 Collector: GCP Cloud DNS & VPC Flow Network Miner (`connector/collectors/gcp_network_miner.py`).

Uses pure REST `POST https://logging.googleapis.com/v2/entries:list` to detect
outbound AI egress (including un-instrumented Shadow AI without OTel) via:
1. Cloud DNS query logs (`resource.type="dns_query"`): inspects `queryName`,
   `structuredRdata[].rvalue` / `rdata` string, `sourceNetwork`, and `vmInstanceName`
   against external AI gateway domains with server-side queryName filtering.
2. VPC Flow Logs (`resource.type="gce_subnetwork" OR resource.type="vpc_flow_logs_config"`,
   `reporter="SRC"`, `dest_port=443`): inspects `jsonPayload.connection`, unidirectional
   `bytes_sent` / `packets_sent`, `src_vpc`, `src_instance`, and `src_gke_details`,
   correlating destination IPs to Cloud DNS answers or edge DNS without flagging
   unresolved generic HTTPS traffic as Shadow AI.
3. Structured `NETFLOW_EGRESS` console markers when emitted by containerized services.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
from datetime import datetime, timedelta, timezone
from typing import Any

from gcp_config import GCPConnectorConfig, GCPHttpClient
from models import NetworkFlowRecord
from registry import NATIVE_GCP_AI_HOST_SUFFIXES, get_external_ai_domains

LOGGING_V2_ENTRIES_LIST_URL = "https://logging.googleapis.com/v2/entries:list"
_VM_INSTANCE_PREFIX_RE = re.compile(r"^\d+\.(.+)$")


def _extract_ip_tokens(raw_val: str) -> list[str]:
    """Split a Cloud DNS rdata string safely into valid IPv4/IPv6 tokens (never char-by-char)."""
    ips: list[str] = []
    for token in re.split(r"[,;\s]+", str(raw_val or "").strip()):
        cleaned = token.strip().rstrip(".")
        if not cleaned:
            continue
        try:
            ipaddress.ip_address(cleaned)
            ips.append(cleaned)
        except ValueError:
            continue
    return ips


def _extract_dns_answer_ips(jp: dict[str, Any]) -> list[str]:
    """Parse `structuredRdata[].rvalue` first, then `rdata` string/list or `answers`."""
    ips: list[str] = []
    seen: set[str] = set()

    def _add_ips(candidates: list[str]) -> None:
        for ip in candidates:
            if ip not in seen:
                seen.add(ip)
                ips.append(ip)

    structured = jp.get("structuredRdata")
    if isinstance(structured, list):
        for item in structured:
            if isinstance(item, dict):
                raw_val = item.get("rvalue") or item.get("rdata") or item.get("data") or ""
                _add_ips(_extract_ip_tokens(str(raw_val)))

    for key in ("rdata", "answers"):
        raw = jp.get(key)
        if raw is None:
            continue
        if isinstance(raw, str):
            _add_ips(_extract_ip_tokens(raw))
        elif isinstance(raw, list):
            for ans in raw:
                if isinstance(ans, dict):
                    raw_val = ans.get("rvalue") or ans.get("rdata") or ans.get("data") or ""
                    _add_ips(_extract_ip_tokens(str(raw_val)))
                elif isinstance(ans, str):
                    _add_ips(_extract_ip_tokens(ans))

    return ips


def _strip_vm_instance_id(raw_vm: str) -> str:
    """Strip Cloud DNS numeric instance-id prefix (`{instanceId}.{vmName}` -> `vmName`)."""
    clean = str(raw_vm or "").strip()
    m = _VM_INSTANCE_PREFIX_RE.match(clean)
    return m.group(1) if m else clean


def _resolve_ai_edge_ips(extra_hosts: list[str] | None = None) -> dict[str, list[str]]:
    """Resolve current DNS A records for known AI gateways (best-effort)."""
    domains = list(get_external_ai_domains()) + [h for h in (extra_hosts or []) if h]
    ip_to_hosts: dict[str, list[str]] = {}
    for host in domains:
        try:
            infos = socket.getaddrinfo(host, 443, family=socket.AF_INET)
            for info in infos:
                ip = info[4][0]
                ip_to_hosts.setdefault(ip, [])
                if host not in ip_to_hosts[ip]:
                    ip_to_hosts[ip].append(host)
        except OSError:
            continue
    return ip_to_hosts


def _is_native_gcp_host(host: str) -> bool:
    low = host.strip().lower()
    return any(low.endswith(sfx) or low == sfx.lstrip(".") for sfx in NATIVE_GCP_AI_HOST_SUFFIXES)


def mine_gcp_network_flows(
    cfg: GCPConnectorConfig,
    client: GCPHttpClient | None = None,
    *,
    ai_hosts: list[str] | None = None,
    hours: int = 24,
) -> dict[str, Any]:
    """Query Cloud Logging v2 for Cloud DNS `dns_query` and VPC Flow egress."""
    own_client = client is None
    http = client or GCPHttpClient(cfg)
    try:
        resource_names = list(cfg.logging_resource_names())
        since_iso = (datetime.now(timezone.utc) - timedelta(hours=max(1, int(hours)))).strftime("%Y-%m-%dT%H:%M:%SZ")
        ext_domains = get_external_ai_domains()
        edge_ip_map = _resolve_ai_edge_ips(ai_hosts)

        dns_flows: list[NetworkFlowRecord] = []
        vpc_flows: list[NetworkFlowRecord] = []
        nat_flows: list[NetworkFlowRecord] = []
        firewall_flows: list[NetworkFlowRecord] = []
        egress_by_workload: dict[str, list[NetworkFlowRecord]] = {}
        dns_ip_to_domain: dict[str, str] = {}

        # 1. Cloud DNS query logs (`resource.type="dns_query"`) with server-side queryName filter
        dns_terms = list(
            dict.fromkeys(
                [
                    *ext_domains,
                    *(s.lstrip(".") for s in NATIVE_GCP_AI_HOST_SUFFIXES),
                    *(str(h).strip().lower() for h in (ai_hosts or []) if str(h).strip()),
                ]
            )
        )
        dns_domain_clauses = " OR ".join(f'jsonPayload.queryName:"{dom}"' for dom in dns_terms)
        dns_filter = (
            f'timestamp >= "{since_iso}" AND resource.type="dns_query"'
            + (f" AND ({dns_domain_clauses})" if dns_domain_clauses else "")
        )
        dns_entries = http.paginate(
            "POST",
            LOGGING_V2_ENTRIES_LIST_URL,
            "entries",
            json_body={
                "resourceNames": resource_names,
                "filter": dns_filter,
                "orderBy": "timestamp desc",
                "pageSize": 250,
            },
            page_token_in_body=True,
        )
        for entry in dns_entries:
            jp = entry.get("jsonPayload") if isinstance(entry.get("jsonPayload"), dict) else {}
            qname = str(jp.get("queryName") or "").strip().rstrip(".").lower()
            if not qname:
                continue
            is_ext = any(dom in qname for dom in ext_domains) and not _is_native_gcp_host(qname)
            is_native = _is_native_gcp_host(qname)
            if not (is_ext or is_native):
                continue

            src_ip = str(jp.get("sourceIP") or "")
            vm_name = _strip_vm_instance_id(str(jp.get("vmInstanceName") or jp.get("workload") or ""))
            res_labels = (entry.get("resource") or {}).get("labels") or {}
            dns_zone = str(res_labels.get("target_name") or "").strip()
            vpc_network = str(jp.get("sourceNetwork") or "").strip()

            answer_ips = _extract_dns_answer_ips(jp)
            for ans_ip in answer_ips:
                dns_ip_to_domain[ans_ip] = qname

            dst_ip = str(jp.get("resolvedIP") or (answer_ips[0] if answer_ips else ""))
            rec = NetworkFlowRecord(
                timestamp=str(entry.get("timestamp") or ""),
                src_ip=src_ip,
                src_subnet="",
                vpc_network=vpc_network,
                dns_zone=dns_zone,
                dst_ip=dst_ip,
                dst_port=443,
                tls_sni=qname,
                flow_count=1,
                source_table="CloudDNS:dns_query",
                workload_hint=vm_name,
                is_external_ai=is_ext,
            )
            dns_flows.append(rec)
            if vm_name:
                egress_by_workload.setdefault(vm_name, []).append(rec)

        # 2. VPC Flow Logs (`gce_subnetwork` or `vpc_flow_logs_config`, `reporter="SRC"`, `dest_port=443`)
        vpc_filter = (
            f'timestamp >= "{since_iso}" '
            'AND (resource.type="gce_subnetwork" OR resource.type="vpc_flow_logs_config") '
            'AND jsonPayload.reporter="SRC" '
            'AND jsonPayload.connection.dest_port=443'
        )
        vpc_entries = http.paginate(
            "POST",
            LOGGING_V2_ENTRIES_LIST_URL,
            "entries",
            json_body={
                "resourceNames": resource_names,
                "filter": vpc_filter,
                "orderBy": "timestamp desc",
                "pageSize": 250,
            },
            page_token_in_body=True,
        )
        for entry in vpc_entries:
            jp = entry.get("jsonPayload") if isinstance(entry.get("jsonPayload"), dict) else {}
            reporter = str(jp.get("reporter") or "SRC").strip().upper()
            if reporter != "SRC":
                continue
            conn = jp.get("connection") if isinstance(jp.get("connection"), dict) else {}
            dest_port = int(conn.get("dest_port") or 443)
            if dest_port != 443:
                continue
            src_ip = str(conn.get("src_ip") or "")
            dst_ip = str(conn.get("dest_ip") or "")
            src_vpc = jp.get("src_vpc") if isinstance(jp.get("src_vpc"), dict) else {}
            res_obj = entry.get("resource") if isinstance(entry.get("resource"), dict) else {}
            res_type = str(res_obj.get("type") or "gce_subnetwork")
            res_labels = res_obj.get("labels") if isinstance(res_obj.get("labels"), dict) else {}
            subnet_name = str(src_vpc.get("subnetwork_name") or res_labels.get("subnetwork_name") or "")
            vpc_network = str(src_vpc.get("vpc_name") or "")

            src_inst = jp.get("src_instance") if isinstance(jp.get("src_instance"), dict) else {}
            vm_name = str(src_inst.get("vm_name") or "").strip()

            gke = jp.get("src_gke_details") if isinstance(jp.get("src_gke_details"), dict) else {}
            gke_cluster_obj = gke.get("cluster") if isinstance(gke.get("cluster"), dict) else {}
            gke_pod_obj = gke.get("pod") if isinstance(gke.get("pod"), dict) else {}
            gke_svc_obj = gke.get("service") if isinstance(gke.get("service"), dict) else {}
            gke_cluster = str(gke_cluster_obj.get("cluster_name") or gke.get("cluster_name") or "").strip()
            gke_pod = str(gke_pod_obj.get("pod_name") or gke.get("pod_name") or "").strip()
            gke_svc = str(gke_svc_obj.get("service_name") or gke.get("service_name") or "").strip()

            wl_hint = vm_name or gke_svc or gke_pod or gke_cluster or str(jp.get("workload") or "").strip()
            workload_keys = list(dict.fromkeys(k for k in (wl_hint, gke_cluster, gke_svc, gke_pod) if k))

            matched_domain = dns_ip_to_domain.get(dst_ip, "")
            if not matched_domain and dst_ip in edge_ip_map:
                matched_domain = edge_ip_map[dst_ip][0]
            raw_sni = str(jp.get("tls_sni") or "").strip().lower()
            sni = (matched_domain or raw_sni).lower()
            is_ext = bool(sni and any(dom in sni for dom in ext_domains) and not _is_native_gcp_host(sni))

            rec = NetworkFlowRecord(
                timestamp=str(entry.get("timestamp") or ""),
                src_ip=src_ip,
                src_subnet=subnet_name,
                vpc_network=vpc_network,
                dst_ip=dst_ip,
                dst_port=dest_port,
                tls_sni=sni,
                bytes_tx=int(jp.get("bytes_sent") or 0),
                bytes_rx=0,
                flow_count=int(jp.get("packets_sent") or 1),
                source_table=f"VPCFlowLogs:{res_type}",
                workload_hint=wl_hint,
                is_external_ai=is_ext,
            )
            vpc_flows.append(rec)
            for wk in workload_keys:
                egress_by_workload.setdefault(wk, []).append(rec)

        # 2b. Cloud NAT Logs (`resource.type="nat_gateway"`, `dest_port=443`) & VPC Firewall Logs (`compute.googleapis.com%2Ffirewall`)
        nat_filter = (
            f'timestamp >= "{since_iso}" '
            'AND resource.type="nat_gateway" '
            'AND jsonPayload.connection.dest_port=443'
        )
        nat_entries = http.paginate(
            "POST",
            LOGGING_V2_ENTRIES_LIST_URL,
            "entries",
            json_body={
                "resourceNames": resource_names,
                "filter": nat_filter,
                "orderBy": "timestamp desc",
                "pageSize": 250,
            },
            page_token_in_body=True,
        )
        for entry in nat_entries:
            jp = entry.get("jsonPayload") if isinstance(entry.get("jsonPayload"), dict) else {}
            conn = jp.get("connection") if isinstance(jp.get("connection"), dict) else {}
            dest_port = int(conn.get("dest_port") or 443)
            if dest_port != 443:
                continue
            src_ip = str(conn.get("src_ip") or "")
            dst_ip = str(conn.get("dest_ip") or "")
            endpoint = jp.get("endpoint") if isinstance(jp.get("endpoint"), dict) else {}
            vpc_obj = jp.get("vpc") if isinstance(jp.get("vpc"), dict) else {}
            vm_name = str(endpoint.get("vm_name") or "").strip()
            subnet_name = str(vpc_obj.get("subnetwork_name") or "")
            vpc_network = str(vpc_obj.get("vpc_name") or "")

            matched_domain = dns_ip_to_domain.get(dst_ip, "")
            if not matched_domain and dst_ip in edge_ip_map:
                matched_domain = edge_ip_map[dst_ip][0]
            sni = matched_domain.lower()
            is_ext = bool(sni and any(dom in sni for dom in ext_domains) and not _is_native_gcp_host(sni))
            is_nat_ai = is_ext or (bool(sni) and _is_native_gcp_host(sni))
            if not is_nat_ai:
                continue

            rec = NetworkFlowRecord(
                timestamp=str(entry.get("timestamp") or ""),
                src_ip=src_ip,
                src_subnet=subnet_name,
                vpc_network=vpc_network,
                dst_ip=dst_ip,
                dst_port=dest_port,
                tls_sni=sni,
                flow_count=1,
                source_table="CloudNAT:nat_gateway",
                workload_hint=vm_name,
                is_external_ai=is_ext,
            )
            nat_flows.append(rec)
            if vm_name:
                egress_by_workload.setdefault(vm_name, []).append(rec)

        fw_filter = (
            f'timestamp >= "{since_iso}" '
            'AND logName:"compute.googleapis.com%2Ffirewall" '
            'AND jsonPayload.connection.dest_port=443'
        )
        fw_entries = http.paginate(
            "POST",
            LOGGING_V2_ENTRIES_LIST_URL,
            "entries",
            json_body={
                "resourceNames": resource_names,
                "filter": fw_filter,
                "orderBy": "timestamp desc",
                "pageSize": 250,
            },
            page_token_in_body=True,
        )
        for entry in fw_entries:
            jp = entry.get("jsonPayload") if isinstance(entry.get("jsonPayload"), dict) else {}
            if jp.get("reporter"):
                # VPC Flow logs carry `reporter`; ignore if not a Firewall Rules log entry
                continue
            conn = jp.get("connection") if isinstance(jp.get("connection"), dict) else {}
            dest_port = int(conn.get("dest_port") or 443)
            if dest_port != 443:
                continue
            src_ip = str(conn.get("src_ip") or "")
            dst_ip = str(conn.get("dest_ip") or "")
            inst = jp.get("instance") if isinstance(jp.get("instance"), dict) else {}
            vpc_obj = jp.get("vpc") if isinstance(jp.get("vpc"), dict) else {}
            res_labels = (entry.get("resource") or {}).get("labels") or {}
            vm_name = str(inst.get("vm_name") or "").strip()
            subnet_name = str(vpc_obj.get("subnetwork_name") or res_labels.get("subnetwork_name") or "")
            vpc_network = str(vpc_obj.get("vpc_name") or "")

            matched_domain = dns_ip_to_domain.get(dst_ip, "")
            if not matched_domain and dst_ip in edge_ip_map:
                matched_domain = edge_ip_map[dst_ip][0]
            sni = matched_domain.lower()
            is_ext = bool(sni and any(dom in sni for dom in ext_domains) and not _is_native_gcp_host(sni))
            if not (is_ext or (sni and _is_native_gcp_host(sni))):
                continue

            rec = NetworkFlowRecord(
                timestamp=str(entry.get("timestamp") or ""),
                src_ip=src_ip,
                src_subnet=subnet_name,
                vpc_network=vpc_network,
                dst_ip=dst_ip,
                dst_port=dest_port,
                tls_sni=sni,
                flow_count=1,
                source_table="VPCFirewall:compute.googleapis.com/firewall",
                workload_hint=vm_name,
                is_external_ai=is_ext,
            )
            firewall_flows.append(rec)
            if vm_name:
                egress_by_workload.setdefault(vm_name, []).append(rec)

        # 3. Structured NETFLOW_EGRESS log entries (Cloud Run / GKE socket telemetry)
        netflow_filter = f'timestamp >= "{since_iso}" AND textPayload:"NETFLOW_EGRESS"'
        nf_entries = http.paginate(
            "POST",
            LOGGING_V2_ENTRIES_LIST_URL,
            "entries",
            json_body={
                "resourceNames": resource_names,
                "filter": netflow_filter,
                "orderBy": "timestamp desc",
                "pageSize": 200,
            },
            page_token_in_body=True,
        )
        for entry in nf_entries:
            line = str(entry.get("textPayload") or "")
            if "NETFLOW_EGRESS " not in line:
                continue
            try:
                payload = json.loads(line.split("NETFLOW_EGRESS ", 1)[1])
            except Exception:
                continue
            res_labels = (entry.get("resource") or {}).get("labels") or {}
            wl = str(payload.get("workload") or res_labels.get("service_name") or "").strip()
            sni = str(payload.get("tls_sni") or "").strip().lower()
            if not wl:
                continue
            is_ext = bool(sni and any(dom in sni for dom in ext_domains) and not _is_native_gcp_host(sni))
            instrumented = bool(payload.get("otel_instrumented", payload.get("app_insights_instrumented", True)))
            rec = NetworkFlowRecord(
                timestamp=str(entry.get("timestamp") or ""),
                src_ip=str(payload.get("src_ip") or ""),
                src_subnet=str(payload.get("src_subnet") or ""),
                dst_ip=str(payload.get("dst_ip") or ""),
                dst_port=int(payload.get("dst_port") or 443),
                tls_sni=sni,
                bytes_tx=int(payload.get("bytes_tx") or 0),
                bytes_rx=int(payload.get("bytes_rx") or 0),
                flow_count=int(payload.get("flow_count") or 1),
                source_table="CloudLogging:NETFLOW_EGRESS",
                workload_hint=wl,
                is_external_ai=is_ext,
                is_uninstrumented_shadow=not instrumented,
            )
            egress_by_workload.setdefault(wl, []).append(rec)

        return {
            "resolved_ai_edge_ips": edge_ip_map,
            "dns_flows": dns_flows,
            "vpc_flows": vpc_flows,
            "nat_flows": nat_flows,
            "firewall_flows": firewall_flows,
            "egress_by_workload": egress_by_workload,
            "permission_warnings": list(http.permission_warnings),
        }
    finally:
        if own_client:
            http.close()
