"""GCP hooks. Before this adapter GCP workloads fell through Azure defaults (Azure NSG/RAI/App-Insights shaped fields); now every
normalized field is derived from the GCP collector evidence. Names/ids/booleans only: env VALUES, secret values and prompt text are
never read (the collectors only keep env var NAMES)."""

from __future__ import annotations

from typing import Any

from cloud_adapters.base import CloudAdapter, Exposure
from models import DiscoveredWorkload, PostureSummary

_NATIVE_KINDS = {"NATIVE_MODEL_SERVICE"}


class GcpAdapter(CloudAdapter):
    cloud = "gcp"
    extra_methods = {
        "G01": {"name": "Cloud Asset Inventory / control-plane inventory", "surface": "control_plane"},
        "G02": {"name": "Cloud Audit Logs (Admin Activity / Data Access)", "surface": "audit"},
        "G03": {"name": "VPC flow log attribution (subnet CIDR -> Direct VPC workload)", "surface": "network"},
        "G04": {"name": "Cloud Monitoring usage metrics", "surface": "metrics"},
        "G05": {"name": "IAM AI-role binding on the workload service account", "surface": "identity"},
        "G06": {"name": "Terraform IaC cross-check (names only)", "surface": "iac"},
    }

    def tenant_ref(self, w: DiscoveredWorkload, raw: dict[str, Any], summary: PostureSummary) -> str:
        return str(raw.get("project_id") or "") or summary.subscription_id

    def iac_matched(self, raw: dict[str, Any], default: bool) -> bool:
        return raw["iac_status"] == "managed" if raw.get("iac_status") else default

    def default_team(self, tenant_ref: str, summary: PostureSummary) -> str:
        return tenant_ref

    def deployment_source(self, w: DiscoveredWorkload, raw: dict[str, Any]) -> str:
        return "gcp_control_plane" if raw.get("gcp_resource") else "runtime_telemetry"

    def extend_credentials(self, w, raw, arm_meta, secret_env_re, creds) -> None:
        sa = str(arm_meta.get("service_account") or "")
        if sa:
            creds.append({"kind": "gcp_service_account", "service_account": sa, "is_default_compute_sa": bool(arm_meta.get("is_default_compute_sa"))})
        for sname in arm_meta.get("env_var_names") or []:
            if secret_env_re.search(str(sname)):
                creds.append({"kind": "gcp_env_var_name", "env_name": str(sname), "value_read": False})

    def extend_secret_locations(self, w, raw, arm_meta, secret_env_re, locations) -> None:
        refs = set(arm_meta.get("secret_ref_env_names") or [])  # names backed by Secret Manager are not "embedded"
        for env_name in arm_meta.get("env_var_names") or []:
            if env_name in refs:
                continue
            if secret_env_re.search(str(env_name)) and not str(env_name).upper().endswith(("_ARN", "_NAME", "_ID", "_PATH", "_REGION", "_ENDPOINT", "_PROJECT")):
                locations.append(f"gcp_env:{env_name}")

    def exposure(self, w, arm_meta, arm_data) -> Exposure:
        if arm_meta.get("allow_unauthenticated") or arm_meta.get("public_invokers"):
            return "public_endpoint"
        if w.workload_kind in _NATIVE_KINDS:
            return "managed_service"
        ingress = str(arm_meta.get("ingress") or "").upper()
        if "INTERNAL" in ingress or arm_meta.get("vpc_subnetworks") or arm_meta.get("vpc_connector"):
            return "internal_vnet"
        return "public_endpoint"

    def extend_network_placement(self, w, raw, arm_meta, placement) -> None:
        # Azure NSG fields do not apply on GCP: report None (unknown) rather than a misleading "all open"/"all closed".
        placement.update(
            {
                "nsg_allows_internet_outbound_443": None,
                "nsg_open_inbound_any_ports": [],
                "nsg_custom_outbound_deny_rules": [],
                "ingress": str(arm_meta.get("ingress") or ""),
                "vpc_egress": str(arm_meta.get("vpc_egress") or ""),
                "vpc_connector": str(arm_meta.get("vpc_connector") or ""),
                "vpc_subnetworks": list(arm_meta.get("vpc_subnetworks") or []),
                "public_invokers": list(arm_meta.get("public_invokers") or []),
                "flow_attribution": raw.get("flow_attribution") or {},
            }
        )

    def guardrails_prefix(self, arm_meta) -> list[dict[str, str]]:
        out: list[dict[str, str]] = []
        for key, kind in (("model_armor_template", "model_armor_template"), ("safety_settings", "vertex_safety_settings")):
            val = arm_meta.get(key)
            if val:
                out.append({"type": kind, "name": str(val if not isinstance(val, (dict, list)) else key)})
        return out

    def extend_invocation_logging(self, w, raw, logging) -> None:
        da = raw.get("data_access_logging_enabled") or {}
        logging.update(
            {
                "data_access_logging": {str(k): bool(v) for k, v in da.items()} if isinstance(da, dict) else {},
                "request_response_logging_enabled": (raw.get("gcp_resource") or {}).get("request_response_logging_enabled"),
                "telemetry_incomplete": bool((raw.get("classification") or {}).get("telemetry_incomplete")),
            }
        )

    def methods_and_confidence(self, w, raw, methods, confidence):
        out = ["G01"]
        src = " ".join(w.discovery_sources).lower()
        if "audit" in src or any(e.get("source") == "gcp_audit" for e in raw.get("evidence") or []):
            out.append("G02")
        if raw.get("flow_attribution", {}).get("attributed") or "flow" in src:
            out.append("G03")
        if raw.get("metrics"):
            out.append("G04")
        if any(e.get("signal") == "iam_ai_permissions" for e in raw.get("evidence") or []):
            out.append("G05")
        if raw.get("iac_status"):
            out.append("G06")
        if w.traces:
            out.append("O02")
        if w.is_shadow_ai or w.network_egress_hosts:
            out.append("O08")
        out = list(dict.fromkeys(out))
        cls_conf = float((raw.get("classification") or {}).get("confidence") or 0.0)
        return out, ("high" if cls_conf >= 0.70 else "medium" if cls_conf >= 0.36 else "low")

    def cloud_specific(self, w, raw, asset):
        meta = raw.get("gcp_resource") or {}
        return {
            "project_id": str(raw.get("project_id") or ""),
            "location": w.location,
            "resource_type": w.resource_type,
            "service_account": str(meta.get("service_account") or ""),
            "is_default_compute_sa": bool(meta.get("is_default_compute_sa")),
            "ingress": str(meta.get("ingress") or ""),
            "iac_status": raw.get("iac_status"),
            "labels": {str(k): str(v) for k, v in (meta.get("labels") or {}).items()},
        }
