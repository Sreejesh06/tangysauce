"""
Stage 3 Collector: GCP Cloud DNS & VPC Flow Network Miner (`connector/collectors/gcp_network_miner.py`).

Uses pure REST `POST https://logging.googleapis.com/v2/entries:list` to detect
outbound AI egress (including un-instrumented Shadow AI without OTel) via:
1. Cloud DNS query logs (`resource.type="dns_query"`): inspects `queryName`,
   `sourceIP`, and `vmInstanceName` against external AI gateway domains.
2. VPC Flow Logs (`resource.type="gce_subnetwork"`, `dest_port=443`): inspects
   `jsonPayload.connection`, `bytes_sent` / `bytes_received`, `src_vpc`, and
   `src_instance`, correlating destination IPs to Cloud DNS answers or edge DNS.
3. Structured `NETFLOW_EGRESS` console markers when emitted by containerized services.
"""

from __future__ import annotations

import json
import socket
from datetime import datetime, timedelta, timezone
from typing import Any

from gcp_config import GCPConnectorConfig, GCPHttpClient
from models import NetworkFlowRecord
from registry import NATIVE_GCP_AI_HOST_SUFFIXES, get_external_ai_domains

LOGGING_V2_ENTRIES_LIST_URL = "https://logging.googleapis.com/v2/entries:list"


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
    """Query Cloud Logging v2 for Cloud DNS `dns_query` and VPC Flow `gce_subnetwork` egress."""
    own_client = client is None
    http = client or GCPHttpClient(cfg)
    try:
        projects = cfg.effective_projects()
        resource_names = [f"projects/{pid}" for pid in projects]
        since_iso = (datetime.now(timezone.utc) - timedelta(hours=max(1, int(hours)))).strftime("%Y-%m-%dT%H:%M:%SZ")
        ext_domains = get_external_ai_domains()
        edge_ip_map = _resolve_ai_edge_ips(ai_hosts)

        dns_flows: list[NetworkFlowRecord] = []
        vpc_flows: list[NetworkFlowRecord] = []
        egress_by_workload: dict[str, list[NetworkFlowRecord]] = {}
        dns_ip_to_domain: dict[str, str] = {}

        # 1. Cloud DNS query logs (`resource.type="dns_query"`)
        dns_filter = f'timestamp >= "{since_iso}" AND resource.type="dns_query"'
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
            is_ext = any(dom in qname for dom in ext_domains)
            is_native = _is_native_gcp_host(qname)
            if not (is_ext or is_native):
                continue

            src_ip = str(jp.get("sourceIP") or "")
            vm_name = str(jp.get("vmInstanceName") or jp.get("workload") or "").strip()
            res_labels = (entry.get("resource") or {}).get("labels") or {}
            subnet_hint = str(res_labels.get("target_name") or "")

            for ans in jp.get("rdata") or jp.get("answers") or []:
                ans_ip = str(ans.get("rdata") if isinstance(ans, dict) else ans or "").strip()
                if ans_ip:
                    dns_ip_to_domain[ans_ip] = qname

            rec = NetworkFlowRecord(
                timestamp=str(entry.get("timestamp") or ""),
                src_ip=src_ip,
                src_subnet=subnet_hint,
                dst_ip=str(jp.get("resolvedIP") or ""),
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

        # 2. VPC Flow Logs (`resource.type="gce_subnetwork"`, `dest_port=443`)
        vpc_filter = (
            f'timestamp >= "{since_iso}" '
            'AND resource.type="gce_subnetwork" '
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
            conn = jp.get("connection") if isinstance(jp.get("connection"), dict) else {}
            dest_port = int(conn.get("dest_port") or 443)
            if dest_port != 443:
                continue
            src_ip = str(conn.get("src_ip") or "")
            dst_ip = str(conn.get("dest_ip") or "")
            src_vpc = jp.get("src_vpc") if isinstance(jp.get("src_vpc"), dict) else {}
            res_labels = (entry.get("resource") or {}).get("labels") or {}
            subnet_name = str(src_vpc.get("subnetwork_name") or res_labels.get("subnetwork_name") or "")
            src_inst = jp.get("src_instance") if isinstance(jp.get("src_instance"), dict) else {}
            wl_hint = str(src_inst.get("vm_name") or jp.get("workload") or "").strip()

            matched_domain = dns_ip_to_domain.get(dst_ip, "")
            if not matched_domain and dst_ip in edge_ip_map:
                matched_domain = edge_ip_map[dst_ip][0]
            sni = matched_domain or str(jp.get("tls_sni") or "external-443")
            is_ext = any(dom in sni for dom in ext_domains) or (
                sni == "external-443" and not _is_native_gcp_host(sni)
            )

            rec = NetworkFlowRecord(
                timestamp=str(entry.get("timestamp") or ""),
                src_ip=src_ip,
                src_subnet=subnet_name,
                dst_ip=dst_ip,
                dst_port=dest_port,
                tls_sni=sni,
                bytes_tx=int(jp.get("bytes_sent") or 0),
                bytes_rx=int(jp.get("bytes_received") or 0),
                flow_count=int(jp.get("packets_sent") or 1),
                source_table="VPCFlowLogs:gce_subnetwork",
                workload_hint=wl_hint,
                is_external_ai=is_ext,
            )
            vpc_flows.append(rec)
            if wl_hint:
                egress_by_workload.setdefault(wl_hint, []).append(rec)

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
            is_ext = any(dom in sni for dom in ext_domains)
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
            "egress_by_workload": egress_by_workload,
            "permission_warnings": list(http.permission_warnings),
        }
    finally:
        if own_client:
            http.close()
