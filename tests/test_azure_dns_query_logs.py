"""Offline tests for Azure DNS query logging discovery, KQL mining, attribution, and observability."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from azure.core.exceptions import HttpResponseError
from azure.monitor.query import LogsQueryStatus

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

from analyzer.benchmark_engine import build_posture_summary  # noqa: E402
from analyzer.correlator import correlate_ai_inventory  # noqa: E402
from analyzer.observability import cloud_observability, workload_observability  # noqa: E402
from collectors import arm_discovery, azure_dns_logs, network_flow_miner  # noqa: E402
from collectors.azure_rest import AzureRestError, PageResult  # noqa: E402
from models import DiscoveredWorkload, NetworkFlowRecord  # noqa: E402
from normalizer import normalize_posture  # noqa: E402
from registry import NATIVE_AZURE_AI_KQL_TOKENS, get_external_ai_domains  # noqa: E402


SUB_ID = "a1b2c3d4-0000-4000-8000-000000000001"
RG = "rg-ai-net"
RG_PREFIX = f"/subscriptions/{SUB_ID}/resourceGroups/{RG}"
VNET_ID = f"{RG_PREFIX}/providers/Microsoft.Network/virtualNetworks/vnet-ai"
SUBNET_AI_ID = f"{VNET_ID}/subnets/snet-ai"
SUBNET_SHARED_ID = f"{VNET_ID}/subnets/snet-shared"
POLICY_ID = f"{RG_PREFIX}/providers/Microsoft.Network/dnsResolverPolicies/pol-ai-dns"
FW_ID = f"{RG_PREFIX}/providers/Microsoft.Network/azureFirewalls/azfw-ai"
FW_POLICY_ID = f"{RG_PREFIX}/providers/Microsoft.Network/firewallPolicies/afwp-ai"
LAW_ID = f"{RG_PREFIX}/providers/Microsoft.OperationalInsights/workspaces/law-ai"


class FakeRGClient:
    """Fake Azure Resource Graph client supporting rows or errors."""

    def __init__(self, rows: list[dict[str, Any]] | None = None, *, error: Exception | None = None) -> None:
        self.rows = list(rows or [])
        self.error = error
        self.queries: list[str] = []

    def resources(self, req: Any) -> Any:
        self.queries.append(str(getattr(req, "query", "")))
        if self.error is not None:
            raise self.error
        return SimpleNamespace(data=list(self.rows), skip_token=None)


class FakeRestClient:
    """Fake AzureRestClient routing URLs to canned responses or errors."""

    def __init__(
        self,
        paginated: dict[str, list[dict[str, Any]] | Exception] | None = None,
        json_map: dict[str, dict[str, Any] | Exception] | None = None,
    ) -> None:
        self.paginated = paginated or {}
        self.json_map = json_map or {}
        self.seen_urls: list[str] = []

    def get_paginated(self, url: str, **_kw: Any) -> PageResult:
        self.seen_urls.append(url)
        for pattern, val in self.paginated.items():
            if pattern in url:
                if isinstance(val, Exception):
                    raise val
                return PageResult(items=list(val), pages=1)
        return PageResult(items=[], pages=1)

    def get_json(self, url: str) -> dict[str, Any]:
        self.seen_urls.append(url)
        for pattern, val in self.json_map.items():
            if pattern in url:
                if isinstance(val, Exception):
                    raise val
                return dict(val)
        return {}


class FakeLogsClient:
    """Fake Azure Monitor LogsQueryClient with per-table results or exceptions."""

    def __init__(self, handlers: dict[str, Any]) -> None:
        self.handlers = handlers
        self.queries: list[tuple[str, str]] = []

    def query_workspace(self, *, workspace_id: str, query: str, timespan: Any = None) -> Any:
        self.queries.append((workspace_id, query))
        for table_marker, outcome in self.handlers.items():
            if table_marker in query:
                if isinstance(outcome, Exception):
                    raise outcome
                cols, rows = outcome
                table = SimpleNamespace(
                    columns=[SimpleNamespace(name=c) for c in cols],
                    rows=rows,
                )
                return SimpleNamespace(status=LogsQueryStatus.SUCCESS, tables=[table])
        return SimpleNamespace(status=LogsQueryStatus.SUCCESS, tables=[])


# ---------------------------------------------------------------------------
# 1. Discovery: Resource Graph Primary Path & ARM List Fallback
# ---------------------------------------------------------------------------

def test_discover_dns_resolver_policies_resource_graph_primary_path():
    rg_rows = [
        {
            "id": POLICY_ID,
            "name": "pol-ai-dns",
            "type": "Microsoft.Network/dnsResolverPolicies",
            "subscriptionId": SUB_ID,
            "resourceGroup": RG,
            "location": "eastus2",
            "tags": {"env": "prod"},
            "properties": {"provisioningState": "Succeeded"},
        },
        {
            "id": f"{POLICY_ID}/virtualNetworkLinks/link-vnet-ai",
            "name": "pol-ai-dns/link-vnet-ai",
            "type": "Microsoft.Network/dnsResolverPolicies/virtualNetworkLinks",
            "properties": {
                "virtualNetwork": {"id": VNET_ID},
                "provisioningState": "Succeeded",
            },
        },
        {
            "id": f"{POLICY_ID}/dnsSecurityRules/rule-alert-ai",
            "name": "pol-ai-dns/rule-alert-ai",
            "type": "Microsoft.Network/dnsResolverPolicies/dnsSecurityRules",
            "properties": {
                "priority": 100,
                "action": {"actionType": "Alert"},
                "dnsResolverPolicyRuleState": "Enabled",
                "dnsResolverDomainLists": [
                    {"id": f"{RG_PREFIX}/providers/Microsoft.Network/dnsResolverDomainLists/ai-domains"}
                ],
                "provisioningState": "Succeeded",
            },
        },
        {
            "id": f"{RG_PREFIX}/providers/Microsoft.Network/dnsResolverDomainLists/ai-domains",
            "name": "ai-domains",
            "type": "Microsoft.Network/dnsResolverDomainLists",
            "location": "eastus2",
            "resourceGroup": RG,
            "properties": {"domains": ["api.openai.com.", "api.anthropic.com."], "provisioningState": "Succeeded"},
        },
    ]
    rg_client = FakeRGClient(rows=rg_rows)
    rest_client = FakeRestClient(
        paginated={
            f"{POLICY_ID}/providers/Microsoft.Insights/diagnosticSettings": [
                {
                    "name": "diag-dns",
                    "properties": {
                        "workspaceId": LAW_ID,
                        "logs": [{"category": "DnsResponse", "enabled": True}],
                    },
                }
            ]
        }
    )
    telemetry: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []

    res = azure_dns_logs.discover_dns_resolver_policies(
        rg_client=rg_client,
        rest_client=rest_client,
        subscription_ids=[SUB_ID],
        telemetry_out=telemetry,
        collector_errors=errors,
    )

    assert res["discovery_source"] == "resource_graph"
    assert len(res["policies"]) == 1
    assert len(res["domain_lists"]) == 1
    assert res["domain_lists"][0]["domains_count"] == 2

    pol = res["policies"][0]
    assert pol["id"] == POLICY_ID
    assert pol["linked_vnet_ids"] == [VNET_ID]
    assert len(pol["dns_security_rules"]) == 1
    assert pol["dns_security_rules"][0]["action"] == "Alert"
    assert pol["dns_security_rules"][0]["priority"] == 100
    assert pol["dns_response_logging_enabled"] is True
    assert pol["diagnostic_workspace_ids"] == [LAW_ID]
    # Primary RG path succeeded: ARM subscription list fallback must NOT have been called.
    assert not any("providers/Microsoft.Network/dnsResolverPolicies?" in u for u in rest_client.seen_urls)
    assert errors == []


def test_discover_dns_resolver_policies_arm_fallback_on_empty_rg():
    rg_client = FakeRGClient(rows=[])
    rest_client = FakeRestClient(
        paginated={
            f"/subscriptions/{SUB_ID}/providers/Microsoft.Network/dnsResolverPolicies?api-version=2025-05-01": [
                {
                    "id": POLICY_ID,
                    "name": "pol-ai-dns",
                    "type": "Microsoft.Network/dnsResolverPolicies",
                    "location": "eastus2",
                    "properties": {"provisioningState": "Succeeded"},
                }
            ],
            f"{POLICY_ID}/virtualNetworkLinks?api-version=2025-05-01": [
                {
                    "id": f"{POLICY_ID}/virtualNetworkLinks/link-vnet-ai",
                    "name": "link-vnet-ai",
                    "properties": {"virtualNetwork": {"id": VNET_ID}, "provisioningState": "Succeeded"},
                }
            ],
            f"{POLICY_ID}/dnsSecurityRules?api-version=2025-05-01": [
                {
                    "id": f"{POLICY_ID}/dnsSecurityRules/rule-block-shadow",
                    "name": "rule-block-shadow",
                    "properties": {
                        "priority": 200,
                        "action": {"actionType": "Block"},
                        "dnsSecurityRuleState": "Enabled",
                    },
                }
            ],
            f"{POLICY_ID}/providers/Microsoft.Insights/diagnosticSettings": [
                {
                    "name": "diag-dns",
                    "properties": {
                        "workspaceId": LAW_ID,
                        "logs": [{"category": "DnsResponse", "enabled": True}],
                    },
                }
            ],
        }
    )
    telemetry: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []

    res = azure_dns_logs.discover_dns_resolver_policies(
        rg_client=rg_client,
        rest_client=rest_client,
        subscription_ids=[SUB_ID],
        telemetry_out=telemetry,
        collector_errors=errors,
    )

    assert res["discovery_source"] == "arm_fallback"
    assert len(res["policies"]) == 1
    pol = res["policies"][0]
    assert pol["linked_vnet_ids"] == [VNET_ID]
    assert pol["dns_security_rules"][0]["action"] == "Block"
    assert pol["dns_response_logging_enabled"] is True
    assert any(
        f"/subscriptions/{SUB_ID}/providers/Microsoft.Network/dnsResolverPolicies?api-version=2025-05-01" in u
        for u in rest_client.seen_urls
    )
    assert any(t["collector"] == "dns_resolver_policies_arm" and t["status"] == "ok" for t in telemetry)
    assert errors == []


def test_discover_dns_resolver_policies_arm_fallback_on_rg_error_and_api_isolation():
    # RG fails (e.g. unindexed type / 400), ARM policy list succeeds, child links return 404, diag returns 403.
    rg_client = FakeRGClient(error=AzureRestError("HTTP 400 BadRequest", status_code=400))
    rest_client = FakeRestClient(
        paginated={
            "providers/Microsoft.Network/dnsResolverPolicies?api-version=2025-05-01": [
                {"id": POLICY_ID, "name": "pol-ai-dns", "location": "eastus2", "properties": {}}
            ],
            f"{POLICY_ID}/virtualNetworkLinks": AzureRestError("HTTP 404", status_code=404),
            f"{POLICY_ID}/dnsSecurityRules": AzureRestError("HTTP 429", status_code=429),
            f"{POLICY_ID}/providers/Microsoft.Insights/diagnosticSettings": AzureRestError("HTTP 403", status_code=403),
        }
    )
    telemetry: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []

    res = azure_dns_logs.discover_dns_resolver_policies(
        rg_client=rg_client,
        rest_client=rest_client,
        subscription_ids=[SUB_ID],
        telemetry_out=telemetry,
        collector_errors=errors,
    )

    assert res["discovery_source"] == "arm_fallback"
    assert len(res["policies"]) == 1
    pol = res["policies"][0]
    assert pol["linked_vnet_ids"] == []
    assert pol["dns_security_rules"] == []
    assert pol["dns_response_logging_enabled"] is False

    by_collector = {t["collector"]: t["status"] for t in telemetry}
    assert by_collector["dns_resolver_policies_rg"] == "error"
    assert by_collector["dns_resolver_policies_arm"] == "ok"
    assert by_collector["dns_resolver_policy_vnet_links"] == "skipped"
    assert by_collector["dns_resolver_policy_rules"] == "degraded"
    assert by_collector["dns_resolver_policy_diagnostics"] == "skipped"
    # Expected 404 on child links must not pollute collector_errors.
    assert not any(e["collector"] == "dns_resolver_policy_vnet_links" for e in errors)


# ---------------------------------------------------------------------------
# 2. Diagnostic Settings & Firewall DNS Proxy Parsing
# ---------------------------------------------------------------------------

def test_parse_diagnostic_settings_dns_response_and_azfw_dns_query():
    # DnsResponse enabled vs explicitly disabled vs allLogs categoryGroup
    on_res = azure_dns_logs.parse_diagnostic_settings(
        [{"properties": {"workspaceId": LAW_ID, "logs": [{"category": "DnsResponse", "enabled": True}]}}],
        target_categories=("DnsResponse",),
    )
    assert on_res["category_enabled"] is True
    assert on_res["matched_categories"] == ["DnsResponse"]
    assert on_res["matched_workspace_ids"] == [LAW_ID]

    off_res = azure_dns_logs.parse_diagnostic_settings(
        [{"properties": {"workspaceId": LAW_ID, "logs": [{"category": "DnsResponse", "enabled": False}]}}],
        target_categories=("DnsResponse",),
    )
    assert off_res["has_diagnostic_settings"] is True
    assert off_res["category_enabled"] is False

    all_logs_res = azure_dns_logs.parse_diagnostic_settings(
        [{"properties": {"workspaceId": LAW_ID, "logs": [{"categoryGroup": "allLogs", "enabled": True}]}}],
        target_categories=("DnsResponse",),
    )
    assert all_logs_res["category_enabled"] is True
    assert "categoryGroup:allLogs" in all_logs_res["matched_categories"]

    # AZFWDnsQuery dedicated vs legacy AzureFirewallDnsProxy
    azfw_dedicated = azure_dns_logs.parse_diagnostic_settings(
        [
            {
                "properties": {
                    "workspaceId": LAW_ID,
                    "logAnalyticsDestinationType": "Dedicated",
                    "logs": [{"category": "AZFWDnsQuery", "enabled": True}],
                }
            }
        ],
        target_categories=("AZFWDnsQuery",),
        legacy_categories=("AzureFirewallDnsProxy",),
    )
    assert azfw_dedicated["category_enabled"] is True
    assert azfw_dedicated["legacy_category_enabled"] is False

    azfw_legacy = azure_dns_logs.parse_diagnostic_settings(
        [
            {
                "properties": {
                    "workspaceId": LAW_ID,
                    "logs": [{"category": "AzureFirewallDnsProxy", "enabled": True}],
                }
            }
        ],
        target_categories=("AZFWDnsQuery",),
        legacy_categories=("AzureFirewallDnsProxy",),
    )
    assert azfw_legacy["category_enabled"] is False
    assert azfw_legacy["legacy_category_enabled"] is True
    assert azfw_legacy["matched_legacy_categories"] == ["AzureFirewallDnsProxy"]


def test_enrich_azure_firewall_dns_logging_reads_policy_proxy_and_legacy_diag():
    firewalls: list[dict[str, Any]] = [
        {
            "id": FW_ID,
            "name": "azfw-ai",
            "firewall_policy_id": FW_POLICY_ID,
            "dns_proxy_enabled": None,
        },
        {
            "id": f"{RG_PREFIX}/providers/Microsoft.Network/azureFirewalls/azfw-legacy",
            "name": "azfw-legacy",
            "firewall_policy_id": "",
            "properties": {"additionalProperties": {"Network.DNS.EnableProxy": "true"}},
        },
    ]
    rest = FakeRestClient(
        paginated={
            f"{FW_ID}/providers/Microsoft.Insights/diagnosticSettings": [
                {"properties": {"workspaceId": LAW_ID, "logs": [{"category": "AZFWDnsQuery", "enabled": True}]}}
            ],
            "azfw-legacy/providers/Microsoft.Insights/diagnosticSettings": [
                {"properties": {"workspaceId": LAW_ID, "logs": [{"category": "AzureFirewallDnsProxy", "enabled": True}]}}
            ],
        },
        json_map={
            FW_POLICY_ID: {"properties": {"dnsSettings": {"enableProxy": True}}},
        },
    )
    telemetry: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []

    azure_dns_logs.enrich_azure_firewall_dns_logging(
        firewalls,
        rest_client=rest,
        telemetry_out=telemetry,
        collector_errors=errors,
    )

    assert firewalls[0]["dns_proxy_enabled"] is True
    assert firewalls[0]["azfw_dns_query_logging_enabled"] is True
    assert firewalls[0]["dns_query_logging_enabled"] is True

    assert firewalls[1]["dns_proxy_enabled"] is True
    assert firewalls[1]["azfw_dns_query_logging_enabled"] is False
    assert firewalls[1]["legacy_dns_proxy_logging_enabled"] is True
    assert firewalls[1]["dns_query_logging_enabled"] is False
    assert "AzureDiagnostics" in firewalls[1]["dns_logging_note"]
    assert errors == []


# ---------------------------------------------------------------------------
# 3. All Three Posture Gaps Detected Cleanly
# ---------------------------------------------------------------------------

def test_detect_all_three_dns_posture_gaps_and_clean_state():
    vnet_unlinked = f"{RG_PREFIX}/providers/Microsoft.Network/virtualNetworks/vnet-unlinked"
    arm_data = {
        "vnets": [
            {"id": VNET_ID, "name": "vnet-ai"},
            {"id": vnet_unlinked, "name": "vnet-unlinked"},
        ],
        "dns_resolver_policies": [
            {
                "id": POLICY_ID,
                "name": "pol-ai-dns",
                "linked_vnet_ids": [VNET_ID],
                "dns_response_logging_enabled": False,
            }
        ],
        "azure_firewalls": [
            {
                "id": FW_ID,
                "name": "azfw-ai",
                "dns_proxy_enabled": False,
                "azfw_dns_query_logging_enabled": False,
                "legacy_dns_proxy_logging_enabled": True,
            }
        ],
    }
    workloads = [
        DiscoveredWorkload(
            id="ca-linked",
            name="ca-linked",
            resource_id=f"{RG_PREFIX}/providers/Microsoft.App/containerApps/ca-linked",
            resource_type="microsoft.app/containerapps",
            location="eastus2",
            workload_kind="SINGLE_AGENT",
            raw_evidence={"arm_compute": {"vnet_subnet_id": SUBNET_AI_ID}},
        ),
        DiscoveredWorkload(
            id="ca-unlinked",
            name="ca-unlinked",
            resource_id=f"{RG_PREFIX}/providers/Microsoft.App/containerApps/ca-unlinked",
            resource_type="microsoft.app/containerapps",
            location="eastus2",
            workload_kind="SINGLE_AGENT",
            raw_evidence={"arm_compute": {"vnet_subnet_id": f"{vnet_unlinked}/subnets/snet-apps"}},
        ),
    ]

    gaps = azure_dns_logs.detect_dns_posture_gaps(arm_data, workloads=workloads)
    by_id = {g["gap_id"]: g for g in gaps}

    assert set(by_id.keys()) == {
        "AZURE-DNS-VNET-NO-RESOLVER-POLICY",
        "AZURE-DNS-POLICY-NO-DIAGNOSTICS",
        "AZURE-FIREWALL-NO-DNS-LOGGING",
    }
    assert by_id["AZURE-DNS-VNET-NO-RESOLVER-POLICY"]["resource_name"] == "vnet-unlinked"
    assert by_id["AZURE-DNS-VNET-NO-RESOLVER-POLICY"]["workloads"] == ["ca-unlinked"]
    assert by_id["AZURE-DNS-POLICY-NO-DIAGNOSTICS"]["resource_name"] == "pol-ai-dns"
    assert by_id["AZURE-FIREWALL-NO-DNS-LOGGING"]["resource_name"] == "azfw-ai"
    assert set(by_id["AZURE-FIREWALL-NO-DNS-LOGGING"]["missing_reasons"]) == {
        "dns_proxy_disabled",
        "legacy_diagnostics_only",
    }
    assert all(g["advisory_only"] is True for g in gaps)

    # Remediating all three conditions clears all gaps cleanly.
    arm_clean = {
        "vnets": arm_data["vnets"],
        "dns_resolver_policies": [
            {
                "id": POLICY_ID,
                "name": "pol-ai-dns",
                "linked_vnet_ids": [VNET_ID, vnet_unlinked],
                "dns_response_logging_enabled": True,
            }
        ],
        "azure_firewalls": [
            {
                "id": FW_ID,
                "name": "azfw-ai",
                "dns_proxy_enabled": True,
                "azfw_dns_query_logging_enabled": True,
                "legacy_dns_proxy_logging_enabled": False,
            }
        ],
    }
    assert azure_dns_logs.detect_dns_posture_gaps(arm_clean, workloads=workloads) == []


# ---------------------------------------------------------------------------
# 4. KQL Query Generation, Result Parsing, Privacy Invariants & table_not_present
# ---------------------------------------------------------------------------

def test_kql_generation_and_parsing_for_dns_query_logs_and_azfw_dns_query():
    domains = azure_dns_logs.build_ai_dns_domains(["https://aoai-prod.openai.azure.com/"])
    for ext in get_external_ai_domains():
        assert ext in domains
    for native in NATIVE_AZURE_AI_KQL_TOKENS:
        assert native in domains
    assert "aoai-prod.openai.azure.com" in domains

    dns_kql = azure_dns_logs.build_dns_query_logs_kql(domains, hours=24)
    azfw_kql = azure_dns_logs.build_azfw_dns_query_kql(domains, hours=24)

    # Separate queries, trailing dot normalization, 24h window, AI filter, source IP grouping, no Answer column.
    assert dns_kql.startswith("DNSQueryLogs")
    assert "AZFWDnsQuery" not in dns_kql
    assert 'tolower(trim_end(@"\\.", QueryName))' in dns_kql
    assert "TimeGenerated > ago(24h)" in dns_kql
    assert '"api.openai.com"' in dns_kql
    assert "by SourceIpAddress" in dns_kql
    assert "Answer" not in dns_kql

    assert azfw_kql.startswith("AZFWDnsQuery")
    assert "DNSQueryLogs" not in azfw_kql
    assert 'tolower(trim_end(@"\\.", QueryName))' in azfw_kql
    assert "TimeGenerated > ago(24h)" in azfw_kql
    assert '"api.anthropic.com"' in azfw_kql
    assert "by SourceIp" in azfw_kql
    assert "Answer" not in azfw_kql

    fake_client = FakeLogsClient(
        {
            "DNSQueryLogs": (
                ["SourceIpAddress", "QueryCount", "DistinctDomains", "DistinctDomainCount", "FirstSeen", "LastSeen", "Answer"],
                [
                    [
                        "10.40.1.10",
                        12,
                        ["Api.OpenAI.com.", "aoai-prod.openai.azure.com.", "unrelated.example.com."],
                        3,
                        "2026-12-16T01:00:00Z",
                        "2026-12-16T11:30:00Z",
                        "SECRET_ANSWER_PAYLOAD_MUST_NOT_BE_STORED",
                    ]
                ],
            ),
            "AZFWDnsQuery": (
                ["SourceIp", "QueryCount", "DistinctDomains", "DistinctDomainCount", "FirstSeen", "LastSeen"],
                [
                    [
                        "10.40.9.99",
                        5,
                        json.dumps(["API.GROQ.COM."]),
                        1,
                        "2026-12-16T05:00:00Z",
                        "2026-12-16T12:00:00Z",
                    ]
                ],
            ),
        }
    )
    telemetry: list[dict[str, Any]] = []
    res = azure_dns_logs.mine_azure_dns_query_logs(
        fake_client,
        ["ws-guid-1"],
        extra_hosts=["aoai-prod.openai.azure.com"],
        telemetry_out=telemetry,
    )

    assert len(fake_client.queries) == 2
    assert res["table_status"] == {"DNSQueryLogs": "ok", "AZFWDnsQuery": "ok"}
    assert len(res["summaries"]) == 2

    s_dns = next(s for s in res["summaries"] if s["source_table"] == "DNSQueryLogs")
    assert s_dns["source_ip"] == "10.40.1.10"
    assert s_dns["query_names"] == ["api.openai.com", "aoai-prod.openai.azure.com"]
    assert s_dns["query_count"] == 12
    assert s_dns["first_seen"] == "2026-12-16T01:00:00Z"
    assert s_dns["last_seen"] == "2026-12-16T11:30:00Z"
    assert s_dns["is_external_ai"] is True

    s_fw = next(s for s in res["summaries"] if s["source_table"] == "AZFWDnsQuery")
    assert s_fw["source_ip"] == "10.40.9.99"
    assert s_fw["query_names"] == ["api.groq.com"]
    assert s_fw["query_count"] == 5

    # Privacy guarantee: no Answer payload or non-AI domain stored anywhere.
    serialized = json.dumps(res, default=str)
    assert "SECRET_ANSWER_PAYLOAD_MUST_NOT_BE_STORED" not in serialized
    assert "unrelated.example.com" not in serialized


def test_table_not_present_one_or_both_tables_never_aborts_scan():
    # One table missing (SEM0100), other table succeeds.
    one_missing = FakeLogsClient(
        {
            "DNSQueryLogs": HttpResponseError("BadArgumentError: SEM0100 Failed to resolve table 'DNSQueryLogs'"),
            "AZFWDnsQuery": (
                ["SourceIp", "QueryCount", "DistinctDomains", "DistinctDomainCount", "FirstSeen", "LastSeen"],
                [["10.40.1.25", 3, ["api.anthropic.com."], 1, "2026-12-16T08:00:00Z", "2026-12-16T09:00:00Z"]],
            ),
        }
    )
    tel_one: list[dict[str, Any]] = []
    res_one = azure_dns_logs.mine_azure_dns_query_logs(one_missing, ["ws-1"], telemetry_out=tel_one)
    assert res_one["table_status"] == {"DNSQueryLogs": "table_not_present", "AZFWDnsQuery": "ok"}
    assert len(res_one["summaries"]) == 1
    assert res_one["summaries"][0]["query_names"] == ["api.anthropic.com"]
    assert {t["api_or_table"]: t["status"] for t in tel_one} == {
        "DNSQueryLogs": "table_not_present",
        "AZFWDnsQuery": "ok",
    }

    # Both tables missing -> never aborts, returns empty results and marks both table_not_present.
    both_missing = FakeLogsClient(
        {
            "DNSQueryLogs": HttpResponseError("Semantic error: Failed to resolve table 'DNSQueryLogs'"),
            "AZFWDnsQuery": HttpResponseError("Semantic error: Failed to resolve table 'AZFWDnsQuery'"),
        }
    )
    tel_both: list[dict[str, Any]] = []
    res_both = azure_dns_logs.mine_azure_dns_query_logs(both_missing, ["ws-1"], telemetry_out=tel_both)
    assert res_both["summaries"] == []
    assert res_both["dns_signals"] == []
    assert res_both["table_status"] == {
        "DNSQueryLogs": "table_not_present",
        "AZFWDnsQuery": "table_not_present",
    }


# ---------------------------------------------------------------------------
# 5. Source IP Attribution (Known Workload vs Unmatched Shadow Egress)
# ---------------------------------------------------------------------------

def test_source_ip_attribution_known_workloads_and_unmatched_shadow_egress():
    vm_id = f"{RG_PREFIX}/providers/Microsoft.Compute/virtualMachines/vm-ml-worker"
    arm_data = {
        "subscription_ids": [SUB_ID],
        "vnets": [
            {
                "id": VNET_ID,
                "name": "vnet-ai",
                "location": "eastus2",
                "subnets": [
                    {"id": SUBNET_AI_ID, "name": "snet-ai", "address_prefixes": ["10.40.2.0/24"]},
                    {"id": SUBNET_SHARED_ID, "name": "snet-shared", "address_prefixes": ["10.40.3.0/24"]},
                ],
            }
        ],
        "network_interfaces": [
            {
                "id": f"{RG_PREFIX}/providers/Microsoft.Network/networkInterfaces/nic-vm-ml",
                "name": "nic-vm-ml",
                "virtual_machine_id": vm_id,
                "private_ips": ["10.40.1.10"],
                "subnet_ids": [SUBNET_AI_ID],
            }
        ],
        "compute_apps": [
            {
                "id": vm_id,
                "name": "vm-ml-worker",
                "type": "microsoft.compute/virtualmachines",
                "location": "eastus2",
                "resource_group": RG,
                "tags": {},
                "env_var_names": [],
                "vnet_subnet_id": "",
            },
            {
                "id": f"{RG_PREFIX}/providers/Microsoft.App/containerApps/ca-isolated",
                "name": "ca-isolated",
                "type": "microsoft.app/containerapps",
                "location": "eastus2",
                "resource_group": RG,
                "tags": {},
                "env_var_names": [],
                "vnet_subnet_id": SUBNET_AI_ID,
            },
            {
                "id": f"{RG_PREFIX}/providers/Microsoft.App/containerApps/ca-egress-known",
                "name": "ca-egress-known",
                "type": "microsoft.app/containerapps",
                "location": "eastus2",
                "resource_group": RG,
                "tags": {},
                "env_var_names": [],
                "vnet_subnet_id": "",
            },
            {
                "id": f"{RG_PREFIX}/providers/Microsoft.App/containerApps/ca-shared-1",
                "name": "ca-shared-1",
                "type": "microsoft.app/containerapps",
                "location": "eastus2",
                "resource_group": RG,
                "tags": {},
                "env_var_names": [],
                "vnet_subnet_id": SUBNET_SHARED_ID,
            },
            {
                "id": f"{RG_PREFIX}/providers/Microsoft.App/containerApps/ca-shared-2",
                "name": "ca-shared-2",
                "type": "microsoft.app/containerapps",
                "location": "eastus2",
                "resource_group": RG,
                "tags": {},
                "env_var_names": [],
                "vnet_subnet_id": SUBNET_SHARED_ID,
            },
        ],
        "container_instances": [
            {
                "id": f"{RG_PREFIX}/providers/Microsoft.ContainerInstance/containerGroups/aci-job",
                "name": "aci-job",
                "ip_address": "10.40.1.20",
            }
        ],
    }
    net_flows: dict[str, Any] = {
        "egress_by_workload": {
            "ca-egress-known": [
                NetworkFlowRecord(
                    src_ip="10.40.1.30",
                    tls_sni="api.openai.com",
                    source_table="ContainerAppConsoleLogs_CL + VNetFlowCorrelated",
                    workload_hint="ca-egress-known",
                    is_external_ai=True,
                )
            ]
        },
        "dns_query_summaries": [
            {
                "source_table": "DNSQueryLogs",
                "source_ip": "10.40.1.10",
                "query_names": ["api.openai.com"],
                "query_count": 7,
                "first_seen": "2026-12-16T01:00:00Z",
                "last_seen": "2026-12-16T02:00:00Z",
                "is_external_ai": True,
            },
            {
                "source_table": "DNSQueryLogs",
                "source_ip": "10.40.1.20",
                "query_names": ["api.anthropic.com"],
                "query_count": 4,
                "first_seen": "2026-12-16T01:00:00Z",
                "last_seen": "2026-12-16T02:00:00Z",
                "is_external_ai": True,
            },
            {
                "source_table": "AZFWDnsQuery",
                "source_ip": "10.40.1.30",
                "query_names": ["api.mistral.ai"],
                "query_count": 2,
                "first_seen": "2026-12-16T01:00:00Z",
                "last_seen": "2026-12-16T02:00:00Z",
                "is_external_ai": True,
            },
            {
                "source_table": "DNSQueryLogs",
                "source_ip": "10.40.2.55",
                "query_names": ["api.cohere.com"],
                "query_count": 3,
                "first_seen": "2026-12-16T01:00:00Z",
                "last_seen": "2026-12-16T02:00:00Z",
                "is_external_ai": True,
            },
            {
                "source_table": "DNSQueryLogs",
                "source_ip": "10.40.3.9",
                "query_names": ["api.groq.com"],
                "query_count": 6,
                "first_seen": "2026-12-16T01:00:00Z",
                "last_seen": "2026-12-16T02:00:00Z",
                "is_external_ai": True,
            },
            {
                "source_table": "AZFWDnsQuery",
                "source_ip": "10.99.0.42",
                "query_names": ["api.deepseek.com"],
                "query_count": 9,
                "first_seen": "2026-12-16T03:00:00Z",
                "last_seen": "2026-12-16T04:00:00Z",
                "is_external_ai": True,
            },
        ],
    }

    attr = azure_dns_logs.attribute_dns_queries(net_flows["dns_query_summaries"], arm_data, net_flows)
    assert set(attr["attributed_by_workload"].keys()) == {"vm-ml-worker", "aci-job", "ca-egress-known", "ca-isolated"}
    assert attr["attributed_by_workload"]["vm-ml-worker"][0].mapping_confidence == 0.90
    assert attr["attributed_by_workload"]["ca-egress-known"][0].mapping_confidence == 0.80
    assert attr["attributed_by_workload"]["ca-isolated"][0].mapping_confidence == 0.75

    # Both the ambiguous shared-subnet IP and the completely unknown IP stay unattributed shadow egress.
    unmatched_by_ip = {u["source_ip"]: u for u in attr["unmatched_shadow_egress"]}
    assert set(unmatched_by_ip.keys()) == {"10.40.3.9", "10.99.0.42"}
    assert unmatched_by_ip["10.40.3.9"]["candidate_workloads"] == ["ca-shared-1", "ca-shared-2"]
    assert unmatched_by_ip["10.99.0.42"]["is_external_ai"] is True
    assert all(f.is_uninstrumented_shadow is True for f in attr["unmatched_flows"])

    # Correlator attaches attributed DNS flows to workloads and creates shadow workloads for unmatched IPs.
    workloads = correlate_ai_inventory(arm_data, {}, net_flows)
    by_name = {w.name: w for w in workloads}
    assert "vm-ml-worker" in by_name
    assert "api.openai.com" in by_name["vm-ml-worker"].network_egress_hosts
    assert "Azure DNS Query Logs" in by_name["vm-ml-worker"].discovery_sources

    assert "shadow-egress-10.99.0.42" in by_name
    shadow_wl = by_name["shadow-egress-10.99.0.42"]
    assert shadow_wl.is_shadow_ai is True
    assert shadow_wl.workload_kind == "STEALTH_SHADOW_LLM"
    assert shadow_wl.app_insights_enabled is False
    assert shadow_wl.network_egress_hosts == ["api.deepseek.com"]
    assert shadow_wl.network_flows[0].is_uninstrumented_shadow is True


# ---------------------------------------------------------------------------
# 6. Observability Matrix Azure DNS Logs Signal (on / off / silent)
# ---------------------------------------------------------------------------

def test_observability_matrix_azure_dns_logs_on_off_silent(sample_config, sample_identity):
    compute_wl = DiscoveredWorkload(
        id="ca-agent-01",
        name="ca-agent-01",
        resource_id=f"{RG_PREFIX}/providers/Microsoft.App/containerApps/ca-agent-01",
        resource_type="microsoft.app/containerapps",
        location="eastus2",
        workload_kind="SINGLE_AGENT",
        is_agent=True,
        raw_evidence={"arm_compute": {"vnet_subnet_id": SUBNET_AI_ID}},
    )
    managed_wl = DiscoveredWorkload(
        id="aoai-managed",
        name="aoai-managed",
        resource_id=f"{RG_PREFIX}/providers/Microsoft.CognitiveServices/accounts/aoai-managed",
        resource_type="microsoft.cognitiveservices/accounts",
        location="eastus2",
        workload_kind="NATIVE_MODEL_SERVICE",
        is_native_azure_ai=True,
        raw_evidence={"arm_account": {"public_network_access": "Disabled"}},
    )

    # OFF: Private DNS Resolver + unlogged policy (no DnsResponse) + unlogged firewall -> DNS logs OFF.
    arm_off = {
        "private_dns_zones": [{"id": f"{RG_PREFIX}/providers/Microsoft.Network/privateDnsZones/privatelink.openai.azure.com", "name": "privatelink.openai.azure.com"}],
        "dns_resolvers": [{"id": f"{RG_PREFIX}/providers/Microsoft.Network/dnsResolvers/dnspr-1", "name": "dnspr-1", "vnet_id": VNET_ID}],
        "dns_resolver_policies": [{"id": POLICY_ID, "name": "pol-ai-dns", "linked_vnet_ids": [VNET_ID], "dns_response_logging_enabled": False}],
        "azure_firewalls": [{"id": FW_ID, "name": "azfw-ai", "dns_proxy_enabled": False, "azfw_dns_query_logging_enabled": False}],
    }
    sum_off = build_posture_summary(sample_config, sample_identity, [compute_wl, managed_wl], arm_data=arm_off, net_flows={})
    assert sum_off.runtime_network_posture.dns_query_logs.state == "not_deployed"
    assets_off = normalize_posture(sum_off, arm_data=arm_off)
    obs_off = cloud_observability(assets_off, sum_off)
    assert obs_off["clouds"]["azure"]["per_signal"]["dns"]["off"] == 1
    assert obs_off["clouds"]["azure"]["per_signal"]["dns"]["not_applicable"] == 1

    # SILENT: Policy with DnsResponse enabled, 0 DNS queries in 24h -> DNS logs SILENT.
    arm_silent = {
        "dns_resolver_policies": [{"id": POLICY_ID, "name": "pol-ai-dns", "linked_vnet_ids": [VNET_ID], "dns_response_logging_enabled": True}],
        "azure_firewalls": [],
    }
    sum_silent = build_posture_summary(sample_config, sample_identity, [compute_wl, managed_wl], arm_data=arm_silent, net_flows={})
    assert sum_silent.runtime_network_posture.dns_query_logs.state == "deployed_no_telemetry"
    assets_silent = normalize_posture(sum_silent, arm_data=arm_silent)
    obs_silent = cloud_observability(assets_silent, sum_silent)
    assert obs_silent["clouds"]["azure"]["per_signal"]["dns"]["silent"] == 1
    assert obs_silent["clouds"]["azure"]["per_signal"]["dns"]["on"] == 0

    # ON: Firewall with enableProxy + AZFWDnsQuery AND observed queries -> DNS logs ON.
    arm_on = {
        "dns_resolver_policies": [],
        "azure_firewalls": [{"id": FW_ID, "name": "azfw-ai", "dns_proxy_enabled": True, "azfw_dns_query_logging_enabled": True}],
    }
    net_on = {
        "dns_query_summaries": [
            {
                "source_table": "AZFWDnsQuery",
                "source_ip": "10.40.2.15",
                "query_names": ["api.openai.com"],
                "query_count": 4,
                "first_seen": "2026-12-16T01:00:00Z",
                "last_seen": "2026-12-16T02:00:00Z",
                "is_external_ai": True,
            }
        ]
    }
    sum_on = build_posture_summary(sample_config, sample_identity, [compute_wl, managed_wl], arm_data=arm_on, net_flows=net_on)
    assert sum_on.runtime_network_posture.dns_query_logs.state == "active"
    assert sum_on.runtime_network_posture.dns_query_logs.telemetry_events_24h == 4
    assets_on = normalize_posture(sum_on, arm_data=arm_on)
    ca_asset = next(a for a in assets_on if a.name == "ca-agent-01")
    cov = workload_observability(ca_asset, sum_on)
    dns_sig = next(s for s in cov.signals if s.signal == "dns")
    assert dns_sig.state == "on"
    assert "4 AI queries" in dns_sig.note


# ---------------------------------------------------------------------------
# 7. End-to-End Integration (ARM Discovery -> Network Miner -> Correlator -> Summary)
# ---------------------------------------------------------------------------

def test_end_to_end_azure_dns_logs_pipeline(monkeypatch, sample_config, sample_identity):
    sub_id = sample_config.subscription_id
    rg = sample_config.resource_group
    prefix = f"/subscriptions/{sub_id}/resourceGroups/{rg}"
    vnet_id = f"{prefix}/providers/Microsoft.Network/virtualNetworks/vnet-prod"
    subnet_id = f"{vnet_id}/subnets/snet-vm"
    vm_id = f"{prefix}/providers/Microsoft.Compute/virtualMachines/vm-shadow-ai"
    nic_id = f"{prefix}/providers/Microsoft.Network/networkInterfaces/nic-shadow-ai"
    pol_id = f"{prefix}/providers/Microsoft.Network/dnsResolverPolicies/pol-prod"
    fw_id = f"{prefix}/providers/Microsoft.Network/azureFirewalls/azfw-prod"

    rg_rows = [
        {
            "id": vnet_id,
            "name": "vnet-prod",
            "type": "Microsoft.Network/virtualNetworks",
            "location": "eastus2",
            "resourceGroup": rg,
            "properties": {
                "addressSpace": {"addressPrefixes": ["10.50.0.0/16"]},
                "subnets": [{"id": subnet_id, "name": "snet-vm", "properties": {"addressPrefix": "10.50.1.0/24"}}],
            },
        },
        {
            "id": vm_id,
            "name": "vm-shadow-ai",
            "type": "Microsoft.Compute/virtualMachines",
            "location": "eastus2",
            "resourceGroup": rg,
            "properties": {"networkProfile": {"networkInterfaces": [{"id": nic_id}]}},
        },
        {
            "id": nic_id,
            "name": "nic-shadow-ai",
            "type": "Microsoft.Network/networkInterfaces",
            "location": "eastus2",
            "resourceGroup": rg,
            "properties": {
                "virtualMachine": {"id": vm_id},
                "ipConfigurations": [
                    {"properties": {"privateIPAddress": "10.50.1.14", "subnet": {"id": subnet_id}}}
                ],
            },
        },
        {
            "id": fw_id,
            "name": "azfw-prod",
            "type": "Microsoft.Network/azureFirewalls",
            "location": "eastus2",
            "resourceGroup": rg,
            "properties": {"sku": {"tier": "Standard"}, "dnsSettings": {"enableProxy": False}},
        },
        {
            "id": f"{prefix}/providers/Microsoft.OperationalInsights/workspaces/law-prod",
            "name": "law-prod",
            "type": "Microsoft.OperationalInsights/workspaces",
            "location": "eastus2",
            "resourceGroup": rg,
            "properties": {"customerId": "ws-guid-prod"},
        },
    ]

    class FakeCred:
        def get_token(self, _scope: str) -> Any:
            return SimpleNamespace(token="fake-arm-token")

    def fake_arm_get_paginated(url: str, _tok: str, **_kw: Any) -> list[dict[str, Any]]:
        if "providers/Microsoft.Network/dnsResolverPolicies?" in url:
            return [{"id": pol_id, "name": "pol-prod", "location": "eastus2", "resourceGroup": rg, "properties": {}}]
        if f"{pol_id}/virtualNetworkLinks" in url:
            return [{"id": f"{pol_id}/virtualNetworkLinks/l1", "name": "l1", "properties": {"virtualNetwork": {"id": vnet_id}}}]
        if f"{pol_id}/dnsSecurityRules" in url:
            return []
        if f"{pol_id}/providers/Microsoft.Insights/diagnosticSettings" in url:
            return [{"properties": {"workspaceId": LAW_ID, "logs": [{"category": "DnsResponse", "enabled": True}]}}]
        if f"{fw_id}/providers/Microsoft.Insights/diagnosticSettings" in url:
            return []
        return []

    monkeypatch.setattr(sample_config.__class__, "build_credential", lambda self: FakeCred())
    monkeypatch.setattr(arm_discovery, "ResourceGraphClient", lambda _c: FakeRGClient(rows=rg_rows))
    monkeypatch.setattr(arm_discovery, "CognitiveServicesManagementClient", lambda _c, _s, **_kw: SimpleNamespace())
    monkeypatch.setattr(arm_discovery, "MonitorManagementClient", lambda _c, _s: SimpleNamespace(diagnostic_settings=SimpleNamespace(list=lambda _r: [])))
    monkeypatch.setattr(arm_discovery, "AuthorizationManagementClient", lambda _c, _s: SimpleNamespace(role_assignments=SimpleNamespace(list_for_scope=lambda _s: []), role_definitions=SimpleNamespace()))
    monkeypatch.setattr(arm_discovery, "AzureRestClient", arm_discovery._FunctionRestClient)
    monkeypatch.setattr(arm_discovery, "arm_get_paginated", fake_arm_get_paginated)
    monkeypatch.setattr(arm_discovery, "arm_get_json", lambda *_a, **_kw: {})
    monkeypatch.setattr(arm_discovery, "arm_post_json", lambda *_a, **_kw: {"value": []})

    arm_data = arm_discovery.discover_control_plane(sample_config)
    assert len(arm_data["dns_resolver_policies"]) == 1
    assert arm_data["dns_resolver_policies"][0]["dns_response_logging_enabled"] is True
    assert arm_data["compute_apps"][0]["private_ips"] == ["10.50.1.14"]

    fake_logs = FakeLogsClient(
        {
            "DNSQueryLogs": (
                ["SourceIpAddress", "QueryCount", "DistinctDomains", "DistinctDomainCount", "FirstSeen", "LastSeen"],
                [
                    ["10.50.1.14", 8, ["api.openai.com."], 1, "2026-12-16T01:00:00Z", "2026-12-16T02:00:00Z"],
                    ["10.50.99.9", 3, ["api.groq.com."], 1, "2026-12-16T01:30:00Z", "2026-12-16T02:30:00Z"],
                ],
            ),
            "AZFWDnsQuery": HttpResponseError("SEM0100: Failed to resolve table 'AZFWDnsQuery'"),
        }
    )
    monkeypatch.setattr(network_flow_miner, "LogsQueryClient", lambda _c: fake_logs)
    monkeypatch.setattr(network_flow_miner, "_resolve_ai_edge_ips", lambda _h: {})
    telemetry: list[dict[str, Any]] = []
    net_flows = network_flow_miner.mine_network_flows(sample_config, ["ws-guid-prod"], [], telemetry_out=telemetry)

    assert net_flows["dns_table_status"] == {"DNSQueryLogs": "ok", "AZFWDnsQuery": "table_not_present"}
    assert len(net_flows["dns_query_summaries"]) == 2

    workloads = correlate_ai_inventory(arm_data, {}, net_flows)
    summary = build_posture_summary(sample_config, sample_identity, workloads, arm_data=arm_data, net_flows=net_flows)

    by_name = {w.name: w for w in summary.workloads}
    assert "vm-shadow-ai" in by_name
    assert any(f.rule_id == "R8-SHADOW-EGRESS" for f in by_name["vm-shadow-ai"].findings)
    assert "shadow-egress-10.50.99.9" in by_name
    assert any(f.rule_id == "R8-SHADOW-EGRESS" for f in by_name["shadow-egress-10.50.99.9"].findings)

    rn = summary.runtime_network_posture
    assert rn.dns_query_logs.state == "active"
    assert rn.dns_query_logs.telemetry_events_24h == 11
    assert len(rn.dns_shadow_egress) == 1
    assert rn.dns_shadow_egress[0]["source_ip"] == "10.50.99.9"
    # VNet is linked and policy has DnsResponse, while Firewall lacks enableProxy & AZFWDnsQuery.
    assert [g["gap_id"] for g in rn.dns_posture_gaps] == ["AZURE-FIREWALL-NO-DNS-LOGGING"]

    assets = normalize_posture(summary, arm_data=arm_data)
    vm_asset = next(a for a in assets if a.name == "vm-shadow-ai")
    assert "R10" in vm_asset.collected_by
    obs = cloud_observability(assets, summary)
    assert obs["clouds"]["azure"]["per_signal"]["dns"]["on"] == 2
