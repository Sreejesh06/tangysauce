"""
Stage 3 Collector: Network Flow & DNS/TLS Egress Miner (`network_flow_miner.py`).

Catches Shadow AI workloads that have NO Application Insights / OTel SDK:
1. Resolves live edge IP addresses for external AI gateways (Groq, OpenAI, Anthropic)
   and the tenant's Azure OpenAI endpoint.
2. Queries Azure Traffic Analytics (`NTANetAnalytics`) VNet Flow Logs for Port 443
   egress flows (`FlowType == "ExternalPublic"`) matching known AI edge IPs or
   high-volume TLS egress from AI workload subnets.
3. Queries container/app socket egress logs (`NETFLOW_EGRESS`) to map Layer-4
   IP:443 flows deterministically to TLS SNI FQDNs (`api.groq.com`) and identify
   un-instrumented workloads (`app_insights_instrumented == false`).
"""

from __future__ import annotations

import json
import socket
from typing import Any

from azure.monitor.query import LogsQueryClient

from collectors.app_log_miner import execute_kql_with_telemetry, run_kql
from collectors.azure_dns_logs import mine_azure_dns_query_logs
from config import ConnectorConfig
from models import NetworkFlowRecord
from registry import (
    DEFAULT_WORKLOAD_SUBNET_CIDR,
    NATIVE_AZURE_AI_KQL_TOKENS,
    format_kql_string_list,
    get_external_ai_domains,
)


def _resolve_ai_edge_ips(extra_hosts: list[str]) -> dict[str, list[str]]:
    """Resolve current DNS A records for known AI API gateways."""
    domains = get_external_ai_domains()
    ip_to_hosts: dict[str, list[str]] = {}
    for host in list(domains) + [h for h in extra_hosts if h]:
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


def mine_network_flows(
    cfg: ConnectorConfig,
    workspace_ids: list[str],
    aoai_hosts: list[str],
    telemetry_out: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Query VNet Flow Logs (`NTANetAnalytics`) and correlate with L4/TLS egress records."""
    cred = cfg.build_credential()
    client = LogsQueryClient(cred)
    ext_domains = get_external_ai_domains()
    edge_ip_map = _resolve_ai_edge_ips(aoai_hosts)

    nta_flows: list[NetworkFlowRecord] = []
    azfw_flows: list[NetworkFlowRecord] = []
    egress_by_workload: dict[str, list[NetworkFlowRecord]] = {}
    ext_domains_kql = format_kql_string_list(ext_domains)
    firewall_signals: list[dict[str, Any]] = []
    dns_signals: list[dict[str, Any]] = []

    for ws_id in workspace_ids:
        if not ws_id:
            continue

        # 1. Azure VNet Flow Logs / Traffic Analytics (NTANetAnalytics)
        nta_kql = """
        NTANetAnalytics
        | where TimeGenerated > ago(24h)
        | where SubType == "FlowLog" and DestPort == 443
        | summarize
            FlowCount = count(),
            BytesTx = sum(tolong(BytesSrcToDest)),
            BytesRx = sum(tolong(BytesDestToSrc)),
            LastSeen = max(TimeGenerated)
          by SrcIP, DestIP, DestPort, FlowType, SrcSubnet
        | order by BytesTx desc
        | take 100
        """
        for row in execute_kql_with_telemetry(
            run_kql,
            client,
            ws_id,
            nta_kql,
            telemetry_out=telemetry_out,
            stage="network_flow",
            collector="vnet_flow_logs",
            table_name="NTANetAnalytics",
        ):
            dst_ip = str(row.get("DestIP") or "")
            matched_hosts = edge_ip_map.get(dst_ip, [])
            is_ext = any(h in ext_domains for h in matched_hosts) or str(row.get("FlowType", "")) == "ExternalPublic"
            nta_flows.append(
                NetworkFlowRecord(
                    timestamp=str(row.get("LastSeen", "")),
                    src_ip=str(row.get("SrcIP") or row.get("SrcSubnet") or ""),
                    src_subnet=str(row.get("SrcSubnet") or ""),
                    dst_ip=dst_ip,
                    dst_port=int(row.get("DestPort") or 443),
                    tls_sni=matched_hosts[0] if matched_hosts else "external-443",
                    bytes_tx=int(row.get("BytesTx") or 0),
                    bytes_rx=int(row.get("BytesRx") or 0),
                    flow_count=int(row.get("FlowCount") or 1),
                    source_table="NTANetAnalytics",
                    is_external_ai=is_ext,
                )
            )

        # 1b. Azure Firewall Application Rule logs for FQDN-level AI egress
        if ext_domains_kql:
            azfw_kql = f"""
            AZFWApplicationRule
            | where TimeGenerated > ago(24h)
            | where Fqdn has_any ({ext_domains_kql}) or TargetUrl has_any ({ext_domains_kql})
            | project TimeGenerated, SourceIp, Fqdn = tostring(column_ifexists("Fqdn", "")), TargetUrl = tostring(column_ifexists("TargetUrl", "")), Action = tostring(column_ifexists("Action", ""))
            | order by TimeGenerated desc
            | take 100
            """
            for row in run_kql(client, ws_id, azfw_kql):
                fqdn = str(row.get("Fqdn") or "").strip().lower()
                target_url = str(row.get("TargetUrl") or "").strip().lower()
                matched_dom = next((d for d in ext_domains if d in fqdn or d in target_url), fqdn or "external-ai")
                azfw_flows.append(
                    NetworkFlowRecord(
                        timestamp=str(row.get("TimeGenerated", "")),
                        src_ip=str(row.get("SourceIp") or ""),
                        dst_port=443,
                        tls_sni=matched_dom,
                        flow_count=1,
                        source_table="AZFWApplicationRule",
                        is_external_ai=True,
                    )
                )

        # 2. Socket / TLS SNI egress records from Container Apps & App Service logs
        ca_egress_kql = """
        union isfuzzy=true ContainerAppConsoleLogs_CL, ContainerAppConsoleLogs
        | where TimeGenerated > ago(24h)
        | extend AppRaw = iff(isnotempty(tostring(column_ifexists("ContainerAppName_s", ""))), tostring(column_ifexists("ContainerAppName_s", "")), tostring(column_ifexists("ContainerAppName", ""))),
                 Line = iff(isnotempty(tostring(column_ifexists("Log_s", ""))), tostring(column_ifexists("Log_s", "")), tostring(column_ifexists("Log", "")))
        | where Line startswith "NETFLOW_EGRESS"
        | project TimeGenerated, AppRaw, Line, SourceTable = "ContainerAppConsoleLogs_CL"
        | order by TimeGenerated desc
        | take 200
        """
        web_egress_kql = """
        AppServiceConsoleLogs
        | where TimeGenerated > ago(24h)
        | extend Line = tostring(column_ifexists("ResultDescription", ""))
        | where Line startswith "NETFLOW_EGRESS"
        | project TimeGenerated, AppRaw = tostring(_ResourceId), Line, SourceTable = "AppServiceConsoleLogs"
        | order by TimeGenerated desc
        | take 200
        """
        for collector_name, table_label, egress_kql in (
            ("container_app_egress", "ContainerAppConsoleLogs_CL", ca_egress_kql),
            ("app_service_egress", "AppServiceConsoleLogs", web_egress_kql),
        ):
            for row in execute_kql_with_telemetry(
                run_kql,
                client,
                ws_id,
                egress_kql,
                telemetry_out=telemetry_out,
                stage="network_flow",
                collector=collector_name,
                table_name=table_label,
            ):
                line = str(row.get("Line") or "")
                try:
                    payload = json.loads(line.split("NETFLOW_EGRESS ", 1)[1])
                except Exception:
                    continue
                wl = str(payload.get("workload") or row.get("AppRaw") or "").rsplit("/", 1)[-1]
                sni = str(payload.get("tls_sni") or "")
                is_ext_ai = any(dom in sni for dom in ext_domains)
                instrumented = bool(payload.get("app_insights_instrumented", True))
                table_name = str(row.get("SourceTable") or "ConsoleLogs")
                rec = NetworkFlowRecord(
                    timestamp=str(row.get("TimeGenerated", "")),
                    src_ip=str(payload.get("src_ip") or DEFAULT_WORKLOAD_SUBNET_CIDR),
                    dst_ip=str(payload.get("dst_ip") or ""),
                    dst_port=int(payload.get("dst_port") or 443),
                    tls_sni=sni,
                    bytes_tx=int(payload.get("bytes_tx") or 0),
                    bytes_rx=int(payload.get("bytes_rx") or 0),
                    flow_count=1,
                    source_table=f"{table_name} + VNetFlowCorrelated",
                    workload_hint=wl,
                    is_external_ai=is_ext_ai,
                    is_uninstrumented_shadow=is_ext_ai and not instrumented,
                )
                egress_by_workload.setdefault(wl, []).append(rec)

        # 3. Azure Firewall & DNS query logs (if Firewall / DNS diagnostics are configured)
        fw_kql = """
        AzureDiagnostics
        | where TimeGenerated > ago(24h)
        | where Category in ("AZFWApplicationRule", "AZFWNetworkRule", "AZFWDnsQuery")
        | extend Msg = tostring(column_ifexists("msg_s", "")),
                 Fqdn = tostring(column_ifexists("Fqdn_s", "")),
                 Action = tostring(column_ifexists("Action_s", ""))
        | project TimeGenerated, Category, Fqdn, Action, Msg, _ResourceId
        | take 100
        """
        for row in execute_kql_with_telemetry(
            run_kql,
            client,
            ws_id,
            fw_kql,
            telemetry_out=telemetry_out,
            stage="network_flow",
            collector="azure_firewall_logs",
            table_name="AzureDiagnostics(AZFW)",
        ):
            fqdn = str(row.get("Fqdn") or "")
            msg = str(row.get("Msg") or "")
            is_ai = any(d in f"{fqdn} {msg}".lower() for d in (*ext_domains, *NATIVE_AZURE_AI_KQL_TOKENS))
            firewall_signals.append(
                {
                    "timestamp": str(row.get("TimeGenerated") or ""),
                    "category": str(row.get("Category") or ""),
                    "fqdn": fqdn,
                    "action": str(row.get("Action") or ""),
                    "message": msg[:200],
                    "resource_id": str(row.get("_ResourceId") or ""),
                    "is_ai_domain": is_ai,
                }
            )

        dns_kql = """
        DnsEvents
        | where TimeGenerated > ago(24h)
        | extend Name = tostring(column_ifexists("Name", "")),
                 ClientIP = tostring(column_ifexists("ClientIP", ""))
        | summarize QueryCount = count() by Name, ClientIP
        | take 100
        """
        for row in execute_kql_with_telemetry(
            run_kql,
            client,
            ws_id,
            dns_kql,
            telemetry_out=telemetry_out,
            stage="network_flow",
            collector="dns_events",
            table_name="DnsEvents",
        ):
            qname = str(row.get("Name") or "")
            is_ai = any(d in qname.lower() for d in (*ext_domains, *NATIVE_AZURE_AI_KQL_TOKENS))
            dns_signals.append(
                {
                    "query_name": qname,
                    "client_ip": str(row.get("ClientIP") or ""),
                    "query_count": int(row.get("QueryCount") or 0),
                    "is_ai_domain": is_ai,
                }
            )

    dns_logs_res = mine_azure_dns_query_logs(
        client,
        workspace_ids,
        run_kql_fn=run_kql,
        extra_hosts=aoai_hosts,
        telemetry_out=telemetry_out,
    )
    dns_signals.extend(dns_logs_res["dns_signals"])

    return {
        "resolved_ai_edge_ips": edge_ip_map,
        "nta_flows": nta_flows,
        "azfw_flows": azfw_flows,
        "egress_by_workload": egress_by_workload,
        "firewall_signals": firewall_signals,
        "dns_signals": dns_signals,
        "dns_query_summaries": dns_logs_res["summaries"],
        "dns_query_flows": dns_logs_res["flow_records"],
        "dns_table_status": dns_logs_res["table_status"],
    }
