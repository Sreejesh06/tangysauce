"""
Cloud adapter contract for the Common Asset normalizer (`connector/cloud_adapters/base.py`).

The normalizer's per-workload loop is cloud-free: wherever clouds differ it calls a hook on the adapter for `w.cloud`.
`CloudAdapter` itself implements the Azure behaviour, so the Azure output is exactly what it was before the adapters existed;
`AwsAdapter` / `GcpAdapter` override only the hooks where they differ. Adding a fourth cloud = one new subclass + `register()`.

Rules every adapter follows: names/ids/booleans only (never env values, secret values or prompt text), unreadable data is
`None`/`unknown`, never a positive claim.
"""

from __future__ import annotations

from typing import Any, Literal

from models import DiscoveredWorkload, PostureSummary

Exposure = Literal["public_endpoint", "internal_vnet", "managed_service"]


class CloudAdapter:
    cloud: str = "azure"
    # Provenance method IDs this cloud adds on top of the canonical R*/O*/C* catalog (id -> {name, surface}).
    extra_methods: dict[str, dict[str, str]] = {}

    # ---- identity / ownership
    def tenant_ref(self, w: DiscoveredWorkload, raw: dict[str, Any], summary: PostureSummary) -> str:
        return summary.subscription_id

    def prompts_ref_hint(self, arm_meta: dict[str, Any]) -> str:
        return ""

    def iac_matched(self, raw: dict[str, Any], default: bool) -> bool:
        return default

    def default_team(self, tenant_ref: str, summary: PostureSummary) -> str:
        return summary.resource_group

    # ---- AI content
    def deployment_source(self, w: DiscoveredWorkload, raw: dict[str, Any]) -> str:
        return "arm_deployment" if w.is_native_azure_ai else "runtime_telemetry"

    def extend_knowledge_sources(self, raw: dict[str, Any], knowledge_sources: list[dict[str, Any]]) -> None:
        return None

    # ---- access & secrets
    def extend_credentials(self, w: DiscoveredWorkload, raw: dict[str, Any], arm_meta: dict[str, Any], secret_env_re: Any, creds: list[dict[str, Any]]) -> None:
        return None

    def extend_secret_locations(self, w: DiscoveredWorkload, raw: dict[str, Any], arm_meta: dict[str, Any], secret_env_re: Any, locations: list[str]) -> None:
        return None

    def exposure(self, w: DiscoveredWorkload, arm_meta: dict[str, Any], arm_data: dict[str, Any] | None) -> Exposure:
        pe_conns = arm_meta.get("private_endpoint_connections") or []
        ingress_ext = arm_meta.get("ingress_external")
        pub_net = str(arm_meta.get("public_network_access") or "").lower()
        if w.workload_kind == "NATIVE_MODEL_SERVICE":
            if pub_net == "disabled" or pe_conns:
                return "managed_service"
            return "managed_service" if not w.network_egress_hosts else "public_endpoint"
        if ingress_ext is False or (arm_meta.get("vnet_subnet_id") and not arm_meta.get("fqdn")):
            return "internal_vnet"
        if arm_data and arm_data.get("private_endpoints") and not arm_meta.get("fqdn"):
            return "internal_vnet"
        return "public_endpoint"

    # ---- placement, guardrails, logging
    def extend_network_placement(self, w: DiscoveredWorkload, raw: dict[str, Any], arm_meta: dict[str, Any], placement: dict[str, Any]) -> None:
        return None

    def guardrails_prefix(self, arm_meta: dict[str, Any]) -> list[dict[str, str]]:
        return []

    def extend_invocation_logging(self, w: DiscoveredWorkload, raw: dict[str, Any], logging: dict[str, Any]) -> None:
        return None

    # ---- provenance
    def methods_and_confidence(self, w: DiscoveredWorkload, raw: dict[str, Any], methods: list[str], confidence: str) -> tuple[list[str], str]:
        return methods, confidence

    # ---- passport v2
    def cloud_specific(self, w: DiscoveredWorkload, raw: dict[str, Any], asset: Any) -> dict[str, Any]:
        """Facts with no neutral home, for the passport's `cloud_specific[<cloud>]` blob. Names/ids/booleans only."""
        return {"resource_type": w.resource_type, "location": w.location}
