"""
Multi-Cloud Provider Adapter & Repository Contracts (`connector/provider_contract.py`).

Defines the non-breaking Python `Protocol` boundary separating provider-specific
collection/correlation (Azure today; AWS/GCP adapters in future connectors) from
provider-neutral normalization, redaction, AI Passport, AI-BOM, Registry/SLA,
and Policy-as-Code modules (`ADR-009`, `ADR-011`).
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from analyzer.benchmark_engine import build_posture_summary
from analyzer.correlator import correlate_ai_inventory
from analyzer.gcp_correlator import correlate_gcp_inventory
from auth_verifier import verify_reader_only_access
from collectors.app_log_miner import mine_application_logs
from collectors.arm_discovery import discover_control_plane
from collectors.azure_enrichers import apply_cost_metric_fallback
from collectors.gcp_discovery import discover_gcp_control_plane
from collectors.gcp_log_miner import mine_gcp_logs
from collectors.gcp_network_miner import mine_gcp_network_flows
from collectors.network_flow_miner import mine_network_flows
from config import ROOT_DIR
from gcp_auth_verifier import verify_gcp_readonly_access
from gcp_config import GCPConnectorConfig, GCPHttpClient
from models import (
    DiscoveredWorkload,
    IdentityVerification,
    PostureDriftReport,
    PostureSummary,
    ScanSnapshotMeta,
)
from normalizer import (
    CapabilitiesReport,
    CommonAssetRecord,
    build_capabilities_report,
    normalize_posture,
)
from registry_store import RegistryRecord, RegistryTriageRequest


@runtime_checkable
class ScanHistoryRepository(Protocol):
    """Repository protocol for historical posture scan snapshots (SQLite -> Postgres)."""

    def record_scan(self, summary: PostureSummary) -> int: ...

    def list_scans(self, limit: int = 20) -> list[ScanSnapshotMeta]: ...

    def get_scan(self, scan_id: int) -> tuple[ScanSnapshotMeta, PostureSummary] | None: ...

    def get_latest_two(self) -> list[tuple[ScanSnapshotMeta, PostureSummary]]: ...

    def count_scans(self) -> int: ...


@runtime_checkable
class AIRegistryRepository(Protocol):
    """Repository protocol for Step-2 IaC validation and SLA registry state."""

    def get_record(
        self,
        workload_id: str,
        *,
        reference_now: datetime | None = None,
    ) -> RegistryRecord | None: ...

    def reconcile_posture(
        self,
        summary: PostureSummary,
        *,
        reference_now: datetime | None = None,
        root_dir: Path | None = None,
        extra_declarations: list[dict[str, Any]] | None = None,
        declared_by_asset: dict[str, dict[str, Any]] | None = None,
        match_outcomes: dict[str, Any] | None = None,
    ) -> list[RegistryRecord]: ...

    def apply_triage(
        self,
        workload_id: str,
        req: RegistryTriageRequest,
        summary: PostureSummary,
        *,
        reference_now: datetime | None = None,
        root_dir: Path | None = None,
        extra_declarations: list[dict[str, Any]] | None = None,
    ) -> RegistryRecord: ...

    def list_audit_events(self, *, asset_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]: ...


@runtime_checkable
class DeclaredRegistryRepository(Protocol):
    """Repository protocol for customer-declared AI registers and import batches."""

    def list_entries(self, *, active_only: bool = True) -> list[dict[str, Any]]: ...

    def get_entry(self, entry_id: str) -> dict[str, Any] | None: ...

    def confirmed_links(self) -> dict[str, list[str]]: ...

    def rejected_pairs(self) -> set[tuple[str, str]]: ...

    def list_batches(self) -> list[dict[str, Any]]: ...


@runtime_checkable
class CloudProviderAdapter(Protocol):
    """Provider adapter contract emitting normalized `PostureSummary` and `CommonAssetRecord`s."""

    provider_name: str

    def verify_identity(self, cfg: Any) -> IdentityVerification: ...

    def collect(self, cfg: Any) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]: ...

    def correlate(
        self,
        control_plane: dict[str, Any],
        app_logs: dict[str, Any],
        net_flows: dict[str, Any],
    ) -> list[DiscoveredWorkload]: ...

    def build_summary(
        self,
        cfg: Any,
        identity: IdentityVerification,
        workloads: list[DiscoveredWorkload],
        *,
        arm_data: dict[str, Any] | None = None,
    ) -> PostureSummary: ...

    def normalize(
        self,
        summary: PostureSummary,
        *,
        drift: PostureDriftReport | None = None,
        registry_records: list[RegistryRecord] | None = None,
        arm_data: dict[str, Any] | None = None,
    ) -> list[CommonAssetRecord]: ...

    def build_capabilities(
        self,
        summary: PostureSummary,
        *,
        arm_data: dict[str, Any] | None = None,
    ) -> CapabilitiesReport: ...


class AzureProviderAdapter:
    """Reference Azure read-only adapter implementing `CloudProviderAdapter`."""

    provider_name: str = "azure"

    def verify_identity(self, cfg: Any) -> IdentityVerification:
        return verify_reader_only_access(cfg)

    def collect(self, cfg: Any) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        """Stage 1 -> 2 -> 3. All per-call telemetry ends up in arm_data["collector_telemetry"]."""
        arm_data = discover_control_plane(cfg)
        telemetry: list[dict[str, Any]] = arm_data.setdefault("collector_telemetry", [])
        ws_ids = [w["customer_id"] for w in arm_data.get("workspaces", []) if w.get("customer_id")]
        aoai_hosts = [
            acct.get("endpoint", "").replace("https://", "").rstrip("/")
            for acct in arm_data.get("ai_accounts", [])
        ]
        app_logs = mine_application_logs(cfg, ws_ids, telemetry_out=telemetry)
        apply_cost_metric_fallback(arm_data, app_logs)
        net_flows = mine_network_flows(cfg, ws_ids, aoai_hosts)
        return arm_data, app_logs, net_flows

    def correlate(
        self,
        control_plane: dict[str, Any],
        app_logs: dict[str, Any],
        net_flows: dict[str, Any],
    ) -> list[DiscoveredWorkload]:
        return correlate_ai_inventory(control_plane, app_logs, net_flows)

    def build_summary(
        self,
        cfg: Any,
        identity: IdentityVerification,
        workloads: list[DiscoveredWorkload],
        *,
        arm_data: dict[str, Any] | None = None,
    ) -> PostureSummary:
        return build_posture_summary(cfg, identity, workloads, arm_data=arm_data)

    def normalize(
        self,
        summary: PostureSummary,
        *,
        drift: PostureDriftReport | None = None,
        registry_records: list[RegistryRecord] | None = None,
        arm_data: dict[str, Any] | None = None,
    ) -> list[CommonAssetRecord]:
        return normalize_posture(
            summary,
            drift=drift,
            registry_records=registry_records,
            arm_data=arm_data,
        )

    def build_capabilities(
        self,
        summary: PostureSummary,
        *,
        arm_data: dict[str, Any] | None = None,
    ) -> CapabilitiesReport:
        return build_capabilities_report(summary, arm_data=arm_data)


class GCPProviderAdapter:
    """Read-only GCP adapter implementing `CloudProviderAdapter` over pure REST."""

    provider_name: str = "gcp"

    def __init__(self, client: GCPHttpClient | None = None) -> None:
        self.client = client

    def verify_identity(self, cfg: Any) -> IdentityVerification:
        if not isinstance(cfg, GCPConnectorConfig):
            raise TypeError("GCPProviderAdapter requires a GCPConnectorConfig instance")
        return verify_gcp_readonly_access(cfg, client=self.client)

    def collect(self, cfg: Any) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        if not isinstance(cfg, GCPConnectorConfig):
            raise TypeError("GCPProviderAdapter requires a GCPConnectorConfig instance")
        own_client = self.client is None
        http = self.client or GCPHttpClient(cfg)
        try:
            cp_data = discover_gcp_control_plane(cfg, client=http)
            app_logs = mine_gcp_logs(cfg, client=http)
            ai_hosts = [
                str(ep.get("endpoint") or "").replace("https://", "").split("/", 1)[0]
                for ep in cp_data.get("vertex_endpoints", [])
                if ep.get("endpoint")
            ]
            net_flows = mine_gcp_network_flows(cfg, client=http, ai_hosts=ai_hosts)
            return cp_data, app_logs, net_flows
        finally:
            if own_client:
                http.close()

    def correlate(
        self,
        control_plane: dict[str, Any],
        app_logs: dict[str, Any],
        net_flows: dict[str, Any],
    ) -> list[DiscoveredWorkload]:
        return correlate_gcp_inventory(control_plane, app_logs, net_flows)

    def build_summary(
        self,
        cfg: Any,
        identity: IdentityVerification,
        workloads: list[DiscoveredWorkload],
        *,
        arm_data: dict[str, Any] | None = None,
    ) -> PostureSummary:
        return build_posture_summary(cfg, identity, workloads, arm_data=arm_data)

    def normalize(
        self,
        summary: PostureSummary,
        *,
        drift: PostureDriftReport | None = None,
        registry_records: list[RegistryRecord] | None = None,
        arm_data: dict[str, Any] | None = None,
    ) -> list[CommonAssetRecord]:
        return normalize_posture(
            summary,
            drift=drift,
            registry_records=registry_records,
            arm_data=arm_data,
            platform="gcp",
        )

    def build_capabilities(
        self,
        summary: PostureSummary,
        *,
        arm_data: dict[str, Any] | None = None,
    ) -> CapabilitiesReport:
        return build_capabilities_report(summary, arm_data=arm_data, platform="gcp")


def export_common_asset_schema(output_path: Path | None = None) -> dict[str, Any]:
    """Generate JSON Schema from `CommonAssetRecord.model_json_schema()`."""
    schema = CommonAssetRecord.model_json_schema()
    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
    return schema
