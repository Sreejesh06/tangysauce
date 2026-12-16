"""AWS hooks: the logic that used to live in `if cloud_name == "aws"` branches of `normalizer.normalize_posture`, moved verbatim."""

from __future__ import annotations

from typing import Any

from cloud_adapters.base import CloudAdapter, Exposure
from models import DiscoveredWorkload, PostureSummary


class AwsAdapter(CloudAdapter):
    cloud = "aws"

    def tenant_ref(self, w: DiscoveredWorkload, raw: dict[str, Any], summary: PostureSummary) -> str:
        return str(raw.get("project_id") or "") or summary.subscription_id

    def prompts_ref_hint(self, arm_meta: dict[str, Any]) -> str:
        return str(arm_meta.get("prompts_ref") or "")

    def iac_matched(self, raw: dict[str, Any], default: bool) -> bool:
        return raw["iac_status"] == "managed" if raw.get("iac_status") else default  # live AWS vs scanned IaC

    def default_team(self, tenant_ref: str, summary: PostureSummary) -> str:
        return tenant_ref

    def deployment_source(self, w: DiscoveredWorkload, raw: dict[str, Any]) -> str:
        res_cfg = raw.get("aws_resource")
        if res_cfg and (res_cfg.get("foundation_model") or res_cfg.get("models")):
            return "aws_control_plane"
        return super().deployment_source(w, raw)

    def extend_knowledge_sources(self, raw: dict[str, Any], knowledge_sources: list[dict[str, Any]]) -> None:
        for kb in (raw.get("aws_resource") or {}).get("knowledge_bases") or []:
            knowledge_sources.append({"name": str(kb.get("id")), "kind": "bedrock_knowledge_base"})
        for kbk in raw.get("kb_buckets") or []:
            knowledge_sources.append({"name": str(kbk.get("bucket")), "kind": "s3_bucket", "encrypted": kbk.get("encrypted")})

    def extend_credentials(self, w, raw, arm_meta, secret_env_re, creds) -> None:
        if arm_meta.get("role_arn"):
            creds.append({"kind": "aws_execution_role", "role_arn": str(arm_meta["role_arn"]), "attached_policies": list(raw.get("role_policies") or [])})
        for sname in arm_meta.get("env_var_names") or []:
            if secret_env_re.search(str(sname)):
                creds.append({"kind": "aws_env_var_name", "env_name": str(sname), "value_read": False})

    def extend_secret_locations(self, w, raw, arm_meta, secret_env_re, locations) -> None:
        for env_name in arm_meta.get("env_var_names") or []:
            if secret_env_re.search(str(env_name)) and not str(env_name).upper().endswith(("_ARN", "_NAME", "_ID", "_PATH", "_REGION", "_ENDPOINT")):
                locations.append(f"aws_env:{env_name}")

    def exposure(self, w, arm_meta, arm_data) -> Exposure:
        if arm_meta.get("function_url_auth_type") == "NONE" or arm_meta.get("direct_internet_access") == "Enabled" or arm_meta.get("endpoint_public_access") is True:
            return "public_endpoint"
        if w.workload_kind == "NATIVE_MODEL_SERVICE" or arm_meta.get("foundation_model") or arm_meta.get("model_arn"):
            return "managed_service"
        if arm_meta.get("vpc_id") or arm_meta.get("subnet_ids") or arm_meta.get("vpc_subnet_id"):
            return "internal_vnet"
        return "public_endpoint"

    def extend_network_placement(self, w, raw, arm_meta, placement) -> None:
        placement.update(
            {
                "vpc_id": arm_meta.get("vpc_id") or "",
                "subnet_ids": arm_meta.get("subnet_ids") or ([arm_meta["subnet_id"]] if arm_meta.get("subnet_id") else []),
                "security_group_ids": arm_meta.get("security_group_ids") or [],
                "enis": [
                    {"eni_id": e.get("eni_id"), "private_ip": e.get("private_ip"), "mapping_confidence": e.get("mapping_confidence"), "uncertain": e.get("uncertain")}
                    for e in raw.get("enis") or []
                ],
            }
        )

    def guardrails_prefix(self, arm_meta) -> list[dict[str, str]]:
        return [{"type": "bedrock_guardrail", "name": str(arm_meta["guardrail_id"])}] if arm_meta.get("guardrail_id") else []

    def extend_invocation_logging(self, w, raw, logging) -> None:
        logging.update(
            {
                "bedrock_invocation_logging_enabled": raw.get("bedrock_invocation_logging_enabled"),
                "cloudtrail_state": raw.get("cloudtrail_state"),
                "vpc_flow_logs_state": raw.get("flow_logs_state"),
                "telemetry_incomplete": bool(raw.get("telemetry_incomplete")),
            }
        )

    def methods_and_confidence(self, w, raw, methods, confidence):
        methods = ["R01", "R03"] + (["R02"] if w.workload_kind == "NATIVE_MODEL_SERVICE" or w.is_agent else [])
        src_text = " ".join(w.discovery_sources).lower()
        if "cloudwatch" in src_text:
            methods.append("R09")
        if "cloudtrail" in src_text:
            methods.append("R14")
        if "vpc flow" in src_text:
            methods.append("R10")
        if w.traces:
            methods.append("O02")
        if w.is_shadow_ai or w.network_egress_hosts:
            methods.append("O08")
        methods = list(dict.fromkeys(methods))
        cls_conf = float((raw.get("classification") or {}).get("confidence") or 0.0)
        return methods, ("high" if cls_conf >= 0.70 else "medium" if cls_conf >= 0.36 else "low")

    def cloud_specific(self, w, raw, asset):
        meta = raw.get("aws_resource") or {}
        return {
            "account_id": str(raw.get("project_id") or ""),
            "region": w.location,
            "resource_type": w.resource_type,
            "role_arn": str(meta.get("role_arn") or ""),
            "vpc_id": str(meta.get("vpc_id") or ""),
            "cloudtrail_state": raw.get("cloudtrail_state"),
            "telemetry_incomplete": bool(raw.get("telemetry_incomplete")),
        }
