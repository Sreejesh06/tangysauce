"""
GCP Runtime Network & Egress Telemetry Collector (`connector/collectors/gcp/network.py`).

Collects control-plane networking and runtime egress logs:
- VPC networks, subnetworks (`enableFlowLogs`), firewall rules, Cloud NAT (routers),
  Private Service Connect forwarding rules, and Cloud DNS response/logging policies.
- VPC Flow Logs & Cloud DNS query logs via `logging.googleapis.com/v2/entries:list`,
  matched against known external AI domains and Google AI endpoints.
- Computes honest per-component telemetry states:
  `active | deployed_no_telemetry | not_deployed | not_accessible`.
"""

from __future__ import annotations

import socket
from datetime import datetime, timedelta, timezone
from typing import Any

from collectors.gcp.auth import (
    GcpRestError,
    as_dict,
    gcp_get_json,
    gcp_get_paginated,
    gcp_post_paginated,
    parse_project_ids,
    record_collector_error,
)
from registry import get_external_ai_domains

GOOGLE_AI_HOSTNAMES: tuple[str, ...] = (
    "aiplatform.googleapis.com",
    "generativelanguage.googleapis.com",
    "discoveryengine.googleapis.com",
)


def _resolve_ai_edge_ips() -> dict[str, list[str]]:
    domains = list(get_external_ai_domains()) + list(GOOGLE_AI_HOSTNAMES)
    ip_to_hosts: dict[str, list[str]] = {}
    for host in domains:
        try:
            infos = socket.getaddrinfo(host, 443, family=socket.AF_INET)
            for info in infos:
                ip = str(info[4][0])
                bucket = ip_to_hosts.setdefault(ip, [])
                if host not in bucket:
                    bucket.append(host)
        except OSError:
            continue
    return ip_to_hosts


def _compute_aggregated_list(
    url: str,
    scoped_key: str,
    token: str,
    collector_name: str,
    scope_id: str,
    collector_errors: list[dict[str, str]],
) -> list[dict[str, Any]]:

    out: list[dict[str, Any]] = []
    page_token: str | None = None
    try:
        for _ in range(10):
            params: dict[str, Any] = {"maxResults": 200}
            if page_token:
                params["pageToken"] = page_token
            payload = gcp_get_json(url, token, params=params)
            items_map = payload.get("items")
            if isinstance(items_map, dict):
                for scope_val in items_map.values():
                    if not isinstance(scope_val, dict):
                        continue
                    rows = scope_val.get(scoped_key)
                    if isinstance(rows, list):
                        out.extend(r for r in rows if isinstance(r, dict))
            page_token = str(payload.get("nextPageToken") or "").strip() or None
            if not page_token:
                break
    except GcpRestError as exc:
        if exc.status_code != 404:
            record_collector_error(collector_errors, collector_name, scope_id, exc)
    except Exception as exc:
        record_collector_error(collector_errors, collector_name, scope_id, exc)
    return out


def _query_logging_entries(
    project_id: str,
    log_filter: str,
    token: str,
    collector_name: str,
    collector_errors: list[dict[str, str]],
) -> tuple[list[dict[str, Any]], bool]:
    since_iso = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    full_filter = f'{log_filter} AND timestamp >= "{since_iso}"'
    try:
        entries = gcp_post_paginated(
            "https://logging.googleapis.com/v2/entries:list",
            token,
            list_key="entries",
            body={
                "resourceNames": [f"projects/{project_id}"],
                "filter": full_filter,
                "orderBy": "timestamp desc",
                "pageSize": 200,
            },
            max_pages=2,
        )
        return entries, True
    except GcpRestError as exc:
        record_collector_error(collector_errors, collector_name, f"projects/{project_id}", exc)
        return [], (exc.status_code != 403)
    except Exception as exc:
        record_collector_error(collector_errors, collector_name, f"projects/{project_id}", exc)
        return [], False


def _component_state(
    deployed_count: int,
    telemetry_events: int,
    *,
    telemetry_accessible: bool = True,
    resources: list[dict[str, Any]] | None = None,
    note: str = "",
) -> dict[str, Any]:
    if not telemetry_accessible and deployed_count > 0:
        state = "not_accessible"
    elif deployed_count == 0:
        state = "not_deployed"
    elif telemetry_events > 0:
        state = "active"
    else:
        state = "deployed_no_telemetry"
    return {
        "state": state,
        "deployed_count": deployed_count,
        "telemetry_events_24h": telemetry_events,
        "resources": resources or [],
        "note": note,
    }


def collect_network_posture(
    cfg: Any,
    token: str,
    *,
    regions: list[str] | None = None,
) -> dict[str, Any]:
    """Collect GCP VPCs, firewalls, Cloud NAT, PSC, Flow Logs, DNS Policies, and egress events."""
    # Compute Engine aggregated endpoints cover all regions in one call; `regions` only scopes regional egress controls.
    project_ids = parse_project_ids(cfg)
    collector_errors: list[dict[str, str]] = []
    ext_domains = set(get_external_ai_domains())
    edge_ip_map = _resolve_ai_edge_ips()

    vpcs: list[dict[str, Any]] = []
    firewall_rules: list[dict[str, Any]] = []
    cloud_nats: list[dict[str, Any]] = []
    psc_endpoints: list[dict[str, Any]] = []
    flow_logs_enabled_subnets: list[dict[str, Any]] = []
    dns_policies: list[dict[str, Any]] = []
    vpc_flow_events: list[dict[str, Any]] = []
    dns_query_events: list[dict[str, Any]] = []

    flow_logs_accessible = True
    dns_logs_accessible = True

    for pid in project_ids:
        # 1. VPC Networks
        try:
            raw_vpcs = gcp_get_paginated(
                f"https://compute.googleapis.com/compute/v1/projects/{pid}/global/networks",
                token,
                list_key="items",
            )
            for vpc in raw_vpcs:
                vpcs.append(
                    {
                        "id": str(vpc.get("selfLink") or vpc.get("name") or ""),
                        "name": str(vpc.get("name") or ""),
                        "project_id": pid,
                        "auto_create_subnetworks": bool(vpc.get("autoCreateSubnetworks", False)),
                        "routing_mode": str(
                            ((vpc.get("routingConfig") or {}).get("routingMode")) or ""
                        ),
                        "subnetworks_count": len(vpc.get("subnetworks") or []),
                    }
                )
        except Exception as exc:
            record_collector_error(collector_errors, "gcp.network.vpcs", f"projects/{pid}", exc)

        # 2. Subnets with VPC Flow Logs enabled
        for sub in _compute_aggregated_list(
            f"https://compute.googleapis.com/compute/v1/projects/{pid}/aggregated/subnetworks",
            "subnetworks",
            token,
            "gcp.network.subnetworks",
            f"projects/{pid}",
            collector_errors,
        ):
            if sub.get("enableFlowLogs") is True:
                log_cfg = as_dict(sub.get("logConfig"))
                flow_logs_enabled_subnets.append(
                    {
                        "id": str(sub.get("selfLink") or sub.get("name") or ""),
                        "name": str(sub.get("name") or ""),
                        "project_id": pid,
                        "region": str(sub.get("region") or "").rsplit("/", 1)[-1],
                        "ip_cidr_range": str(sub.get("ipCidrRange") or ""),
                        "aggregation_interval": str(log_cfg.get("aggregationInterval") or ""),
                        "flow_sampling": log_cfg.get("flowSampling"),
                    }
                )

        # 3. Firewall rules
        try:
            raw_fws = gcp_get_paginated(
                f"https://compute.googleapis.com/compute/v1/projects/{pid}/global/firewalls",
                token,
                list_key="items",
            )
            for fw in raw_fws:
                direction = str(fw.get("direction") or "INGRESS")
                dest_ranges = [str(r) for r in (fw.get("destinationRanges") or [])]
                log_cfg = as_dict(fw.get("logConfig"))
                allowed = fw.get("allowed") or []
                is_open_egress = (
                    direction.upper() == "EGRESS"
                    and not bool(fw.get("disabled", False))
                    and "0.0.0.0/0" in dest_ranges
                    and bool(allowed)
                )
                firewall_rules.append(
                    {
                        "id": str(fw.get("selfLink") or fw.get("name") or ""),
                        "name": str(fw.get("name") or ""),
                        "project_id": pid,
                        "network": str(fw.get("network") or "").rsplit("/", 1)[-1],
                        "direction": direction,
                        "priority": int(fw.get("priority") or 1000),
                        "disabled": bool(fw.get("disabled", False)),
                        "source_ranges": [str(r) for r in (fw.get("sourceRanges") or [])],
                        "destination_ranges": dest_ranges,
                        "allowed": allowed,
                        "denied": fw.get("denied") or [],
                        "log_enabled": bool(log_cfg.get("enable", False)),
                        "is_open_egress": is_open_egress,
                    }
                )
        except Exception as exc:
            record_collector_error(collector_errors, "gcp.network.firewalls", f"projects/{pid}", exc)

        # 4. Cloud Routers & Cloud NAT
        for router in _compute_aggregated_list(
            f"https://compute.googleapis.com/compute/v1/projects/{pid}/aggregated/routers",
            "routers",
            token,
            "gcp.network.routers",
            f"projects/{pid}",
            collector_errors,
        ):
            router_name = str(router.get("name") or "")
            router_region = str(router.get("region") or "").rsplit("/", 1)[-1]
            for nat in router.get("nats") or []:
                if not isinstance(nat, dict):
                    continue
                nat_log = as_dict(nat.get("logConfig"))
                cloud_nats.append(
                    {
                        "name": str(nat.get("name") or ""),
                        "router": router_name,
                        "project_id": pid,
                        "region": router_region,
                        "nat_ip_allocate_option": str(nat.get("natIpAllocateOption") or ""),
                        "log_enabled": bool(nat_log.get("enable", False)),
                    }
                )

        # 5. Private Service Connect (PSC) Forwarding Rules
        for fwd in _compute_aggregated_list(
            f"https://compute.googleapis.com/compute/v1/projects/{pid}/aggregated/forwardingRules",
            "forwardingRules",
            token,
            "gcp.network.forwarding_rules",
            f"projects/{pid}",
            collector_errors,
        ):
            target = str(fwd.get("target") or "")
            target_low = target.lower()
            if (
                "serviceattachments" in target_low
                or target_low in ("all-apis", "vpc-sc")
                or str(fwd.get("pscConnectionId") or "")
            ):
                psc_endpoints.append(
                    {
                        "id": str(fwd.get("selfLink") or fwd.get("name") or ""),
                        "name": str(fwd.get("name") or ""),
                        "project_id": pid,
                        "region": str(fwd.get("region") or "global").rsplit("/", 1)[-1],
                        "target": target,
                        "ip_address": str(fwd.get("IPAddress") or ""),
                        "psc_connection_status": str(fwd.get("pscConnectionStatus") or ""),
                    }
                )

        # 6. Cloud DNS Policies
        try:
            raw_dns = gcp_get_paginated(
                f"https://dns.googleapis.com/dns/v1/projects/{pid}/policies",
                token,
                list_key="policies",
            )
            for pol in raw_dns:
                dns_policies.append(
                    {
                        "id": str(pol.get("id") or pol.get("name") or ""),
                        "name": str(pol.get("name") or ""),
                        "project_id": pid,
                        "enable_logging": bool(pol.get("enableLogging", False)),
                        "enable_inbound_forwarding": bool(pol.get("enableInboundForwarding", False)),
                        "networks": [
                            str(n.get("networkUrl") or "").rsplit("/", 1)[-1]
                            for n in (pol.get("networks") or [])
                            if isinstance(n, dict)
                        ],
                    }
                )
        except GcpRestError as exc:
            if exc.status_code != 404:
                record_collector_error(collector_errors, "gcp.network.dns_policies", f"projects/{pid}", exc)
        except Exception as exc:
            record_collector_error(collector_errors, "gcp.network.dns_policies", f"projects/{pid}", exc)

        # 7. VPC Flow Logs via Cloud Logging
        flow_entries, flow_ok = _query_logging_entries(
            pid,
            'logName:"compute.googleapis.com%2Fvpc_flows"',
            token,
            "gcp.network.vpc_flow_logs",
            collector_errors,
        )
        if not flow_ok:
            flow_logs_accessible = False
        for entry in flow_entries:
            payload = as_dict(entry.get("jsonPayload"))
            conn = as_dict(payload.get("connection"))
            dst_ip = str(conn.get("dest_ip") or "")
            dst_port = int(conn.get("dest_port") or 0)
            if dst_port != 443 and dst_ip not in edge_ip_map:
                continue
            matched_hosts = edge_ip_map.get(dst_ip, [])
            is_ext = any(h in ext_domains for h in matched_hosts)
            vpc_flow_events.append(
                {
                    "timestamp": str(entry.get("timestamp") or ""),
                    "project_id": pid,
                    "src_ip": str(conn.get("src_ip") or ""),
                    "dst_ip": dst_ip,
                    "dst_port": dst_port or 443,
                    "tls_sni": ", ".join(matched_hosts) if matched_hosts else "external-443",
                    "bytes_tx": int(payload.get("bytes_sent") or 0),
                    "packets_sent": int(payload.get("packets_sent") or 0),
                    "is_external_ai": is_ext,
                    "is_google_ai": any(h in GOOGLE_AI_HOSTNAMES for h in matched_hosts),
                    "source_table": "compute.googleapis.com/vpc_flows",
                }
            )

        # 8. Cloud DNS Query Logs via Cloud Logging
        dns_entries, dns_ok = _query_logging_entries(
            pid,
            'logName:"dns.googleapis.com%2Fdns_queries"',
            token,
            "gcp.network.dns_query_logs",
            collector_errors,
        )
        if not dns_ok:
            dns_logs_accessible = False
        all_ai_hosts = ext_domains | set(GOOGLE_AI_HOSTNAMES)
        for entry in dns_entries:
            payload = as_dict(entry.get("jsonPayload"))
            qname = str(payload.get("queryName") or "").rstrip(".").lower()
            if not qname:
                continue
            if any(qname == h or qname.endswith(f".{h}") for h in all_ai_hosts):
                dns_query_events.append(
                    {
                        "timestamp": str(entry.get("timestamp") or ""),
                        "project_id": pid,
                        "query_name": qname,
                        "query_type": str(payload.get("queryType") or ""),
                        "response_code": str(payload.get("responseCode") or ""),
                        "source_ip": str(payload.get("sourceIP") or ""),
                        "is_external_ai": any(qname == h or qname.endswith(f".{h}") for h in ext_domains),
                    }
                )

    logged_dns_policies = [p for p in dns_policies if p.get("enable_logging")]
    logged_fws = [fw for fw in firewall_rules if fw.get("log_enabled")]

    component_states = {
        "vpc_flow_logs": _component_state(
            len(flow_logs_enabled_subnets),
            len(vpc_flow_events),
            telemetry_accessible=flow_logs_accessible,
            resources=flow_logs_enabled_subnets,
            note=(
                "Flow logs enabled on subnet(s) with 24h AI/443 telemetry."
                if flow_logs_enabled_subnets and vpc_flow_events
                else (
                    "Flow logs enabled on subnet(s); 0 AI/443 flow entries observed in last 24h."
                    if flow_logs_enabled_subnets
                    else "No subnetworks have VPC Flow Logs enabled."
                )
            ),
        ),
        "cloud_dns_logs": _component_state(
            len(logged_dns_policies),
            len(dns_query_events),
            telemetry_accessible=dns_logs_accessible,
            resources=dns_policies,
            note=(
                "Cloud DNS logging policy active with AI domain queries observed."
                if logged_dns_policies and dns_query_events
                else (
                    "Cloud DNS policy logging enabled; 0 AI domain queries observed in last 24h."
                    if logged_dns_policies
                    else "No Cloud DNS logging policy configured."
                )
            ),
        ),
        "cloud_nat": _component_state(
            len(cloud_nats),
            sum(1 for n in cloud_nats if n.get("log_enabled")),
            resources=cloud_nats,
            note=(
                f"{len(cloud_nats)} Cloud NAT gateway(s) deployed."
                if cloud_nats
                else "No Cloud NAT gateways deployed (budget/serverless direct egress)."
            ),
        ),
        "cloud_firewall": _component_state(
            len(firewall_rules),
            len(logged_fws),
            resources=firewall_rules,
            note=f"{len(firewall_rules)} VPC firewall rule(s); {len(logged_fws)} with logging enabled.",
        ),
        "private_service_connect": _component_state(
            len(psc_endpoints),
            len(psc_endpoints),
            resources=psc_endpoints,
            note=(
                f"{len(psc_endpoints)} Private Service Connect endpoint(s) deployed."
                if psc_endpoints
                else "No Private Service Connect endpoints deployed."
            ),
        ),
    }

    from collectors.gcp.egress_controls import collect_egress_controls

    try:
        egress = collect_egress_controls(cfg, token, regions=list(regions or ()), org_id=str(getattr(cfg, "org_id", "") or ""))
        collector_errors.extend(egress.pop("collector_errors", []))
        component_states.update(egress.pop("component_states", {}))
    except Exception as exc:  # noqa: BLE001  egress controls must never break the base network scan
        record_collector_error(collector_errors, "gcp.network.egress_controls", "collector", exc)
        egress = {}

    return {
        "egress_controls": egress,
        "vpcs": vpcs,
        "firewall_rules": firewall_rules,
        "cloud_nats": cloud_nats,
        "psc_endpoints": psc_endpoints,
        "flow_logs_enabled_subnets": flow_logs_enabled_subnets,
        "dns_policies": dns_policies,
        "vpc_flow_events": vpc_flow_events,
        "dns_query_events": dns_query_events,
        "component_states": component_states,
        "collector_errors": collector_errors,
    }
