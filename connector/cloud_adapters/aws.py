"""AWS adapter hooks for the cloud-neutral Common Asset normalizer (`connector/cloud_adapters/aws.py`).

All AWS control-plane, telemetry, credential, exposure, provenance, observability, and capability
surface mappings live here so `normalizer.py` and `observability.py` stay cloud-free.

Security & honesty invariants:
- Names/ids/booleans/counts only — env var values, secret values, and prompt text are never read.
- Missing/unreadable telemetry is reported as `None` or `"unknown"`, never as `"on"` or `"safe"`.
- Zero circular imports: never imports `normalizer.py` or `observability.py`.
"""

from __future__ import annotations

from typing import Any

from cloud_adapters.base import (
    CloudAdapter,
    Confidence,
    Exposure,
    ObsState,
    bool_to_obs_state,
    component_to_obs_state,
    confidence_from_score,
    default_multi_source_confidence,
)
from models import DiscoveredWorkload, PostureSummary

_SAFE_POINTER_SUFFIXES = (
    "_ARN",
    "_NAME",
    "_ID",
    "_PATH",
    "_PARAM",
    "_PARAMETER",
    "_REGION",
    "_ENDPOINT",
)


def _collect_aws_env_and_secret_refs(meta: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Collect deduplicated secret-store ref names and env var names across Lambda/AgentCore/ECS.

    Returns `(secret_refs, env_names)` preserving discovery order. Names only; never values.
    """
    secret_refs: list[str] = []
    seen_refs: set[str] = set()
    for raw_ref in [*(meta.get("secret_ref_env_names") or []), *(meta.get("secret_names") or [])]:
        name = str(raw_ref or "").strip()
        if name and name not in seen_refs:
            seen_refs.add(name)
            secret_refs.append(name)

    env_names: list[str] = []
    seen_env: set[str] = set()
    for raw_env in meta.get("env_var_names") or []:
        name = str(raw_env or "").strip()
        if name and name not in seen_env:
            seen_env.add(name)
            env_names.append(name)

    for ct in meta.get("containers") or []:
        if not isinstance(ct, dict):
            continue
        for raw_ref in ct.get("secret_names") or []:
            name = str(raw_ref or "").strip()
            if name and name not in seen_refs:
                seen_refs.add(name)
                secret_refs.append(name)
        for raw_env in ct.get("env_var_names") or []:
            name = str(raw_env or "").strip()
            if name and name not in seen_env:
                seen_env.add(name)
                env_names.append(name)

    return secret_refs, env_names


class AwsAdapter(CloudAdapter):
    cloud: str = "aws"
    primary_method: str = "A01"
    role_credential_kind: str = "aws_iam_role"
    extra_methods: dict[str, dict[str, str]] = {
        "A01": {
            "name": "AWS Control-Plane Inventory (Bedrock / SageMaker / Lambda / EC2 / ECS / EKS / AgentCore)",
            "surface": "control_plane",
        },
        "A02": {
            "name": "AWS CloudTrail Audit & Invocation Events",
            "surface": "audit",
        },
        "A03": {
            "name": "AWS VPC Flow Logs, Route 53 Resolver & ENI Attribution",
            "surface": "network",
        },
        "A04": {
            "name": "AWS CloudWatch Logs & Metrics Mining",
            "surface": "metrics",
        },
        "A05": {
            "name": "AWS IAM Execution Role & Attached Policy Inspection",
            "surface": "identity",
        },
        "A06": {
            "name": "AWS IaC Cross-Check (Terraform / CloudFormation / CDK)",
            "surface": "iac",
        },
        "A07": {
            "name": "AWS Cross-Service AI Catchers (Security Hub AI Inventory / Resource Explorer / Config / Tagging)",
            "surface": "control_plane",
        },
        "A08": {
            "name": "AWS Package & SBOM AI Detection (Lambda Layers / ECR Scans / Inspector / SSM Inventory)",
            "surface": "supply_chain",
        },
        "A09": {
            "name": "AWS Billing AI Spend Attribution (Cost Explorer / Data Exports)",
            "surface": "billing",
        },
        "A10": {
            "name": "AWS CloudTrail Lake Data Events & X-Ray / Application Signals Dependencies",
            "surface": "audit",
        },
    }
    observability_fix_hints: dict[str, str] = {
        "audit": "Enable a multi-region CloudTrail trail with logging on.",
        "network_flow": "Enable VPC flow logs on the workload's VPC/subnet.",
        "model_invocation_logging": (
            "Enable Bedrock model invocation logging (metadata only; keep text delivery off)."
        ),
    }

    # ---- scan & workload setup
    def resource_meta(self, raw: dict[str, Any]) -> dict[str, Any]:
        meta = raw.get("aws_resource")
        return meta if isinstance(meta, dict) else {}

    def extract_tags(self, meta: dict[str, Any]) -> dict[str, str]:
        raw_tags = meta.get("tags")
        return {str(k): str(v) for k, v in raw_tags.items()} if isinstance(raw_tags, dict) else {}

    def tenant_and_scope(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        summary: PostureSummary,
    ) -> tuple[str, str]:
        tenant = str(
            raw.get("project_id")
            or raw.get("account_id")
            or meta.get("account_id")
            or summary.subscription_id
        )
        return (tenant, "")

    def default_team(self, tenant_ref: str, scope: str, summary: PostureSummary) -> str:
        return tenant_ref or scope or summary.subscription_id

    # ---- identity, lifecycle & AI content
    def prompts_ref_hint(self, meta: dict[str, Any]) -> str:
        return str(meta.get("prompts_ref") or "")

    def iac_matched(self, raw: dict[str, Any], default: bool) -> bool:
        return bool(default) or str(raw.get("iac_status") or "").strip().lower() == "managed"

    def default_model_provider(self, w: DiscoveredWorkload, raw: dict[str, Any]) -> str:
        meta = self.resource_meta(raw)
        rt = (w.resource_type or "").lower()
        sk = (w.service_kind or "").lower()
        if "sagemaker" in rt or sk.startswith("sagemaker:"):
            return "aws.sagemaker"
        if (
            "bedrock" in rt
            or sk.startswith(("bedrock:", "agentcore:"))
            or w.workload_kind == "NATIVE_MODEL_SERVICE"
            or meta.get("foundation_model")
            or meta.get("model_arn")
        ):
            return "aws.bedrock"
        return "external"

    def deployment_source(self, w: DiscoveredWorkload, raw: dict[str, Any]) -> str:
        meta = self.resource_meta(raw)
        if meta.get("foundation_model") or meta.get("models"):
            return "aws_control_plane"
        return "runtime_telemetry"

    def extend_mcp_and_knowledge(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        scan_ctx: dict[str, Any],
        wl_ctx: dict[str, Any],
        mcp_servers: list[dict[str, Any]],
        knowledge_sources: list[dict[str, Any]],
        seen_mcp: set[str],
        seen_ks: set[str],
    ) -> None:
        for kb in meta.get("knowledge_bases") or []:
            if not isinstance(kb, dict):
                continue
            kb_id = str(kb.get("id") or "").strip()
            if kb_id and kb_id not in seen_ks:
                seen_ks.add(kb_id)
                knowledge_sources.append({"name": kb_id, "kind": "bedrock_knowledge_base"})
        for kbk in raw.get("kb_buckets") or []:
            if not isinstance(kbk, dict):
                continue
            bucket = str(kbk.get("bucket") or "").strip()
            if bucket and bucket not in seen_ks:
                seen_ks.add(bucket)
                knowledge_sources.append(
                    {"name": bucket, "kind": "s3_bucket", "encrypted": kbk.get("encrypted")}
                )

    # ---- access, secrets, network, guardrails, logging
    def extend_credentials(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        secret_env_re: Any,
        creds: list[dict[str, Any]],
    ) -> None:
        if meta.get("role_arn"):
            creds.append(
                {
                    "kind": "aws_execution_role",
                    "role_arn": str(meta["role_arn"]),
                    "attached_policies": list(raw.get("role_policies") or []),
                }
            )
        secret_refs, env_names = _collect_aws_env_and_secret_refs(meta)
        secret_ref_set = set(secret_refs)
        for sref in secret_refs:
            creds.append(
                {
                    "kind": "aws_secret_manager_ref",
                    "env_name": sref,
                    "value_read": False,
                }
            )
        for sname in env_names:
            if sname not in secret_ref_set and secret_env_re.search(sname):
                creds.append(
                    {
                        "kind": "aws_env_var_name",
                        "env_name": sname,
                        "value_read": False,
                    }
                )

    def extend_secret_locations(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        secret_env_re: Any,
        locations: list[str],
    ) -> None:
        secret_refs, env_names = _collect_aws_env_and_secret_refs(meta)
        secret_ref_set = set(secret_refs)
        seen = set(locations)
        for env_name in env_names:
            if env_name in secret_ref_set:
                continue
            if secret_env_re.search(env_name) and not env_name.upper().endswith(
                _SAFE_POINTER_SUFFIXES
            ):
                loc = f"aws_env:{env_name}"
                if loc not in seen:
                    seen.add(loc)
                    locations.append(loc)

    def exposure(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        scan_ctx: dict[str, Any],
        wl_ctx: dict[str, Any],
    ) -> Exposure:
        enis = [e for e in (raw.get("enis") or []) if isinstance(e, dict)]
        assign_public = meta.get("assign_public_ip")
        assign_public_enabled = (
            assign_public is True or str(assign_public or "").upper() == "ENABLED"
        )
        if (
            meta.get("function_url_auth_type") == "NONE"
            or meta.get("direct_internet_access") == "Enabled"
            or meta.get("endpoint_public_access") is True
            or meta.get("internet_exposed") is True
            or str(meta.get("app_network_access") or "") == "PublicInternetOnly"
            or str(meta.get("network_mode") or "").upper() == "PUBLIC"
            or bool(meta.get("public_ip"))
            or meta.get("publicly_accessible") is True
            or any(bool(e.get("public_ip")) for e in enis)
            or assign_public_enabled
            or bool(meta.get("is_public_subnet"))
            or bool(meta.get("has_igw_route"))
            or any(bool(e.get("has_igw_route")) for e in enis)
        ):
            return "public_endpoint"
        if (
            w.workload_kind == "NATIVE_MODEL_SERVICE"
            or meta.get("foundation_model")
            or meta.get("model_arn")
        ):
            return "managed_service"
        if (
            meta.get("vpc_id")
            or meta.get("subnet_ids")
            or meta.get("vpc_subnet_id")
            or meta.get("subnet_id")
        ):
            return "internal_vnet"
        return "public_endpoint"

    def extend_network_placement(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        scan_ctx: dict[str, Any],
        wl_ctx: dict[str, Any],
        placement: dict[str, Any],
    ) -> None:
        subnet_ids = [str(s) for s in (meta.get("subnet_ids") or []) if s]
        if not subnet_ids:
            single_subnet = meta.get("subnet_id") or meta.get("vpc_subnet_id")
            if single_subnet:
                subnet_ids = [str(single_subnet)]

        enis_out: list[dict[str, Any]] = []
        for e in raw.get("enis") or []:
            if not isinstance(e, dict):
                continue
            item: dict[str, Any] = {
                "eni_id": e.get("eni_id"),
                "private_ip": e.get("private_ip"),
                "mapping_confidence": e.get("mapping_confidence"),
                "uncertain": e.get("uncertain"),
            }
            if e.get("public_ip"):
                item["public_ip"] = str(e["public_ip"])
            if e.get("has_igw_route") is not None:
                item["has_igw_route"] = bool(e["has_igw_route"])
            enis_out.append(item)

        # Azure NSG fields do not apply on AWS: explicitly report unknown (None) / empty lists.
        placement.update(
            {
                "nsg_allows_internet_outbound_443": None,
                "nsg_open_inbound_any_ports": [],
                "nsg_custom_outbound_deny_rules": [],
                "vpc_id": str(meta.get("vpc_id") or ""),
                "subnet_ids": subnet_ids,
                "security_group_ids": [str(sg) for sg in (meta.get("security_group_ids") or []) if sg],
                "enis": enis_out,
            }
        )

    def build_guardrails(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        scan_ctx: dict[str, Any],
        wl_ctx: dict[str, Any],
    ) -> list[dict[str, str]]:
        return (
            [{"type": "bedrock_guardrail", "name": str(meta["guardrail_id"])}]
            if meta.get("guardrail_id")
            else []
        )

    def extend_invocation_logging(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        logging: dict[str, Any],
    ) -> None:
        logging.update(
            {
                "bedrock_invocation_logging_enabled": raw.get("bedrock_invocation_logging_enabled"),
                "cloudtrail_state": raw.get("cloudtrail_state"),
                "vpc_flow_logs_state": raw.get("flow_logs_state"),
                "telemetry_incomplete": bool(raw.get("telemetry_incomplete")),
            }
        )

    # ---- provenance, classification & observability
    def methods_and_confidence(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        *,
        iac_matched: bool,
        embedded_secret_flag: bool,
        has_mcp: bool,
        scan_ctx: dict[str, Any],
        wl_ctx: dict[str, Any],
    ) -> tuple[list[str], Confidence]:
        methods: list[str] = ["A01"]
        src_text = " ".join(w.discovery_sources).lower()
        evidence = [e for e in (raw.get("evidence") or []) if isinstance(e, dict)]

        if "cloudtrail" in src_text or any(e.get("source") == "aws_audit" for e in evidence):
            methods.append("A02")
        if (
            "vpc flow" in src_text
            or "route 53" in src_text
            or bool(raw.get("enis"))
            or bool(w.network_flows)
        ):
            methods.append("A03")
        if "cloudwatch" in src_text or bool(raw.get("metrics")):
            methods.append("A04")
        if (
            bool(meta.get("role_arn"))
            or bool(w.managed_identity_roles)
            or bool(raw.get("role_policies"))
        ):
            methods.append("A05")
        if iac_matched or bool(raw.get("iac_status")):
            methods.append("A06")
        signals = {str(e.get("signal") or "") for e in evidence}
        if signals & {"securityhub_ai_inventory", "cross_service_ai_inventory"}:
            methods.append("A07")
        if signals & {"ai_package_detected", "ai_container_image", "deep_learning_ami"}:
            methods.append("A08")
        if "ai_billing_attributed" in signals:
            methods.append("A09")
        if signals & {"cloudtrail_lake_invoke", "trace_ai_dependency"}:
            methods.append("A10")
        # Strictly gated on traces so observability never falsely reports application_telemetry="on".
        if w.traces:
            methods.append("O02")
        if w.is_shadow_ai or w.network_egress_hosts:
            methods.append("O08")
        secret_refs, _ = _collect_aws_env_and_secret_refs(meta)
        if embedded_secret_flag or secret_refs:
            methods.append("C04")
        if meta.get("guardrail_id"):
            methods.append("C06")

        methods = list(dict.fromkeys(methods))
        cls = raw.get("classification")
        if isinstance(cls, dict) and cls.get("confidence") is not None:
            conf = confidence_from_score(float(cls["confidence"]))
        else:
            conf = default_multi_source_confidence(w)
        return methods, conf

    def field_evidence_map(
        self,
        w: DiscoveredWorkload,
        methods: list[str],
        confidence: Confidence,
        *,
        iac_matched: bool,
        owner_how: str,
    ) -> dict[str, tuple[list[str], Confidence]]:
        owner_conf: Confidence = "medium" if owner_how in ("upn", "alias_resolved") else "low"
        tools_conf: Confidence = "high" if w.tools_observed else "medium"
        iac_conf: Confidence = "high" if iac_matched else "medium"

        ownership_methods = ["A01"]
        if iac_matched and "A06" in methods:
            ownership_methods.append("A06")
        if "A02" in methods:
            ownership_methods.append("A02")

        return {
            "identity": (["A01"], "high"),
            "ownership": (ownership_methods, owner_conf),
            "lifecycle": (
                [m for m in methods if m in {"A01", "A02", "A03", "A04"}] or ["A01"],
                confidence,
            ),
            "models": (
                [m for m in methods if m in {"A01", "A02", "A04", "O08", "A08", "A10"}] or ["A01"],
                confidence,
            ),
            "tools": ([m for m in methods if m in {"O02"}] or ["A01"], tools_conf),
            "access": (
                [m for m in methods if m in {"A01", "A05", "C04"}] or ["A01"],
                "high",
            ),
            "network": (
                [m for m in methods if m in {"A01", "A03", "O08", "C06"}] or ["A01"],
                confidence,
            ),
            "logging": ([m for m in methods if m in {"A02", "A04", "A10"}] or ["A01"], confidence),
            "iac_source": ([m for m in methods if m in {"A06"}] or ["A01"], iac_conf),
        }

    def observability_cloud_components(
        self, summary: PostureSummary
    ) -> dict[str, tuple[ObsState, str]]:
        out: dict[str, tuple[ObsState, str]] = {}
        try:
            rn = summary.aws_posture.runtime_network
            out["network_flow"] = (
                component_to_obs_state(rn.vpc_flow_logs.state),
                rn.vpc_flow_logs.note,
            )
            out["dns"] = (
                component_to_obs_state(rn.route53_resolver_logs.state),
                rn.route53_resolver_logs.note,
            )
            out["audit"] = (
                component_to_obs_state(rn.cloudtrail.state),
                rn.cloudtrail.note,
            )
        except AttributeError:
            pass
        return out

    def observability_signal_states(
        self,
        asset: Any,
        log: dict[str, Any],
        comp: dict[str, tuple[ObsState, str]],
        managed: bool,
        has_traces: bool,
    ) -> dict[str, tuple[ObsState, str, str]]:
        states: dict[str, tuple[ObsState, str, str]] = {}

        if has_traces:
            states["application_telemetry"] = ("on", "traces", "Agent/LLM spans observed.")
        else:
            states["application_telemetry"] = (
                "silent",
                "traces",
                "No application spans seen in the window (not instrumented, or no traffic).",
            )

        ct = comp.get("audit")
        if ct is None or ct[0] == "unknown":
            ct_log = component_to_obs_state(log.get("cloudtrail_state"))
            if ct_log != "unknown":
                ct = (ct_log, ct[1] if ct else "")
        if ct is None:
            ct = (component_to_obs_state(log.get("cloudtrail_state")), "")
        states["audit"] = (ct[0], "cloudtrail", ct[1])

        for sig in ("network_flow", "dns"):
            if managed:
                states[sig] = ("not_applicable", "", "Managed model API: no workload-level network path.")
            else:
                st, note = comp.get(sig, ("unknown", ""))
                states[sig] = (st, sig, note)
        if not managed:
            fl = component_to_obs_state(log.get("vpc_flow_logs_state"))
            if fl != "unknown":
                states["network_flow"] = (fl, "vpc_flow_logs", states["network_flow"][2])

        b = log.get("bedrock_invocation_logging_enabled")
        states["model_invocation_logging"] = (
            bool_to_obs_state(b) if b is not None else "not_applicable",
            "bedrock_invocation_logging",
            "" if b is not None else "Workload does not call Bedrock.",
        )
        return states

    # ---- passport v2 & capabilities
    def cloud_specific(self, w: DiscoveredWorkload, raw: dict[str, Any], asset: Any) -> dict[str, Any]:
        meta = self.resource_meta(raw)
        return {
            "account_id": str(
                raw.get("project_id") or raw.get("account_id") or meta.get("account_id") or ""
            ),
            "region": w.location,
            "resource_type": w.resource_type,
            "role_arn": str(meta.get("role_arn") or ""),
            "vpc_id": str(meta.get("vpc_id") or ""),
            "cloudtrail_state": raw.get("cloudtrail_state"),
            "telemetry_incomplete": bool(raw.get("telemetry_incomplete")),
        }

    def surfaces_covered(
        self,
        summary: PostureSummary,
        arm_data: dict[str, Any] | None,
        discovered_types: list[str],
    ) -> list[dict[str, Any]]:
        aws_posture = summary.aws_posture
        return [
            {
                "surface": "Amazon Bedrock (Models, Agents, Guardrails, Knowledge Bases, Invocation Logging)",
                "resource_type": "AWS::Bedrock::Agent",
                "active_in_scan": (
                    aws_posture.bedrock.agents_count > 0
                    or aws_posture.bedrock.provisioned_throughputs_count > 0
                    or aws_posture.bedrock.guardrails_count > 0
                ),
            },
            {
                "surface": "Amazon SageMaker (Endpoints, Models, Notebooks, Jobs)",
                "resource_type": "AWS::SageMaker::Endpoint",
                "active_in_scan": (
                    aws_posture.sagemaker.endpoints_count > 0
                    or aws_posture.sagemaker.notebooks_count > 0
                    or aws_posture.sagemaker.jobs_count > 0
                ),
            },
            {
                "surface": "Lambda, EC2, ECS & EKS AI Workloads",
                "resource_type": "AWS::Lambda::Function",
                "active_in_scan": (
                    aws_posture.compute.lambda_ai_count > 0
                    or aws_posture.compute.ecs_services_count > 0
                    or aws_posture.compute.eks_clusters_count > 0
                ),
            },
            {
                "surface": "S3 Metadata, CloudWatch Logs & CloudTrail Audit",
                "resource_type": "AWS::CloudTrail::Trail",
                "active_in_scan": aws_posture.enabled
                and (
                    aws_posture.runtime_network.cloudtrail.state != "unavailable"
                    or aws_posture.compute.s3_buckets_count > 0
                ),
            },
            {
                "surface": "Bedrock Custom/Imported Models, Inference Profiles, Prompt Routers, Flows & AgentCore Tools",
                "resource_type": "AWS::Bedrock::CustomModel",
                "active_in_scan": bool(
                    aws_posture.bedrock.custom_models or aws_posture.bedrock.imported_models
                    or aws_posture.bedrock.inference_profiles or aws_posture.bedrock.prompt_routers
                    or aws_posture.bedrock.flows or aws_posture.agentcore.browsers
                    or aws_posture.agentcore.code_interpreters or aws_posture.agentcore.harnesses
                ),
            },
            {
                "surface": "Amazon Q Apps / Q in Connect, Vector Stores (S3 Vectors, OpenSearch VECTORSEARCH) & QuickSight AI",
                "resource_type": "AWS::S3Vectors::VectorBucket",
                "active_in_scan": bool(
                    aws_posture.managed_ai.q_apps or aws_posture.managed_ai.qconnect_assistants
                    or aws_posture.managed_ai.s3_vector_buckets or aws_posture.managed_ai.opensearch_vector_collections
                    or aws_posture.managed_ai.quicksight_agents or aws_posture.managed_ai.quicksight_topics
                ),
            },
            {
                "surface": "Serverless & Container ML Hosts (Lambda Layers, Step Functions, App Runner, ECR, GPU/Neuron EKS/Batch/EC2)",
                "resource_type": "AWS::StepFunctions::StateMachine",
                "active_in_scan": bool(
                    aws_posture.compute.state_machines or aws_posture.compute.app_runner_services
                    or aws_posture.compute.ecr_repositories or aws_posture.compute.gpu_hosts_count
                ),
            },
            {
                "surface": "Cross-Service AI Catchers (Security Hub AI Inventory, Resource Explorer, Config, Inspector, IAM, Secret Names, Billing)",
                "resource_type": "AWS::SecurityHub::Hub",
                "active_in_scan": aws_posture.enabled and any(v > 0 for v in aws_posture.cross_service.counts.values()),
            },
            {
                "surface": "AWS Runtime Network (ENI, VPC Flow Logs, Route 53 Resolver, Network Firewall)",
                "resource_type": "AWS::EC2::NetworkInterface",
                "active_in_scan": aws_posture.enabled
                and aws_posture.runtime_network.visibility_status != "unavailable",
            },
        ]
