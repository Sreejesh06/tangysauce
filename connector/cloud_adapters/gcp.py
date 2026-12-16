"""
Unified GCP CloudAdapter (`connector/cloud_adapters/gcp.py`).

Handles BOTH GCP discovery pipelines without circular imports or Azure fallthrough:
- Pipeline A: multi-cloud `collectors/gcp/*` + `analyzer/correlator.py::correlate_gcp_inventory`
- Pipeline B: single-project `collectors/gcp_discovery.py` + `analyzer/gcp_correlator.py`
  + `provider_contract.py::GCPProviderAdapter`

Privacy & honesty invariants:
- Names, IDs, booleans, and counts only — env VALUES, secret values, and prompt text are never read.
- Missing or unreadable GCP signals stay `None` or `"unknown"`, never reported as `"on"` or open/closed.
"""

from __future__ import annotations

import re
from typing import Any

import registry
from cloud_adapters.base import (
    CloudAdapter,
    Confidence,
    Exposure,
    ObsState,
    bool_to_obs_state,
    build_classification_evidence_dict,
    component_to_obs_state,
    confidence_from_score,
    default_multi_source_confidence,
)
from collectors.aws.confidence import (
    EvidenceItem,
    EvidenceSource,
    EvidenceStrength,
    TelemetryCoverage,
    classify_workload,
    make_evidence_id,
)
from collectors.gcp.classification import AI_ROLE_PREFIXES, GCP_ENV_HINTS
from models import DiscoveredWorkload, PostureSummary

_PROJECT_RID_RE = re.compile(r"projects/([^/]+)")
_NATIVE_KINDS = frozenset({"NATIVE_MODEL_SERVICE"})
_SAFE_SECRET_SUFFIXES: tuple[str, ...] = (
    "_ARN",
    "_NAME",
    "_ID",
    "_PATH",
    "_REGION",
    "_ENDPOINT",
    "_PROJECT",
)
_EXTRA_ENV_HINTS: tuple[str, ...] = ("OPENAI", "ANTHROPIC", "GROQ", "MODEL_ARMOR", "MCP_")
_ALL_AI_ENV_HINTS: tuple[str, ...] = (*GCP_ENV_HINTS, *_EXTRA_ENV_HINTS)

_GCP_NATIVE_AGENT_TYPES = frozenset(
    {
        "aiplatform.googleapis.com/reasoningengine",
        "discoveryengine.googleapis.com/agent",
        "dialogflow.googleapis.com/agent",
    }
)
_GCP_NATIVE_AI_TYPES = frozenset(
    {
        "aiplatform.googleapis.com/endpoint",
        "aiplatform.googleapis.com/model",
        "aiplatform.googleapis.com/reasoningengine",
        "aiplatform.googleapis.com/indexendpoint",
        "aiplatform.googleapis.com/trainingpipeline",
        "aiplatform.googleapis.com/customjob",
        "aiplatform.googleapis.com/pipelinejob",
        "aiplatform.googleapis.com/batchpredictionjob",
        "aiplatform.googleapis.com/tuningjob",
        "aiplatform.googleapis.com/notebookruntime",
        "aiplatform.googleapis.com/featurestore",
        "aiplatform.googleapis.com/featureonlinestore",
        "discoveryengine.googleapis.com/engine",
        "discoveryengine.googleapis.com/agent",
        "discoveryengine.googleapis.com/assistant",
        "dialogflow.googleapis.com/agent",
        "dialogflow.googleapis.com/knowledgebase",
        "documentai.googleapis.com/processor",
        "speech.googleapis.com/recognizer",
        "bigquery.googleapis.com/model",
        "notebooks.googleapis.com/instance",
        "apikeys.googleapis.com/key",
    }
)


def _project_from_rid(resource_id: str, fallback_project: str = "") -> str:
    m = _PROJECT_RID_RE.search(str(resource_id or ""))
    return m.group(1) if m else fallback_project


def _has_model_armor(meta: dict[str, Any]) -> bool:
    return bool(
        meta.get("model_armor_template")
        or meta.get("model_armor_templates")
        or meta.get("model_armor_floor_settings")
    )


def _has_ml_container_evidence(w: DiscoveredWorkload, meta: dict[str, Any]) -> bool:
    ml_markers = getattr(registry, "ML_CONTAINER_IMAGE_MARKERS", ())
    img_blob = " ".join(str(img or "") for img in (meta.get("container_images") or [])).lower()
    return (
        bool(meta.get("has_ai_package_hint"))
        or bool(meta.get("ml_image"))
        or bool(meta.get("has_gpu_node_pools"))
        or w.resource_type == "artifactregistry.googleapis.com/DockerImage"
        or any(marker in img_blob for marker in ml_markers)
    )


class GcpAdapter(CloudAdapter):
    """Unified GCP cloud adapter supporting both multi-cloud and single-project GCP discovery."""

    cloud: str = "gcp"
    primary_method: str = "G01"
    role_credential_kind: str = "gcp_iam_role"
    extra_methods: dict[str, dict[str, str]] = {
        "G01": {"name": "Cloud Asset Inventory / control-plane inventory", "surface": "control_plane"},
        "G02": {"name": "Cloud Audit Logs (Admin Activity / Data Access)", "surface": "audit"},
        "G03": {"name": "VPC flow log attribution (subnet CIDR -> Direct VPC workload)", "surface": "network"},
        "G04": {"name": "Cloud Monitoring usage metrics", "surface": "metrics"},
        "G05": {"name": "IAM AI-role binding on the workload service account", "surface": "identity"},
        "G06": {"name": "Terraform IaC cross-check (names only)", "surface": "iac"},
    }
    observability_fix_hints: dict[str, str] = {
        "audit": "Enable Data Access audit logs for aiplatform / discoveryengine / run.",
        "network_flow": "Enable VPC flow logs on the workload's subnet.",
        "dns": "Enable Cloud DNS query logging on the VPC's DNS policy.",
        "application_telemetry": "Emit OpenTelemetry GenAI spans (Cloud Trace).",
    }

    # ---- scan & workload setup
    def resource_meta(self, raw: dict[str, Any]) -> dict[str, Any]:
        meta = raw.get("gcp_resource")
        return meta if isinstance(meta, dict) else {}

    def extract_tags(self, meta: dict[str, Any]) -> dict[str, str]:
        labels = meta.get("labels")
        if isinstance(labels, dict) and labels:
            return {str(k): str(v) for k, v in labels.items()}
        tags = meta.get("tags")
        if isinstance(tags, dict):
            return {str(k): str(v) for k, v in tags.items()}
        return {}

    def tenant_and_scope(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        summary: PostureSummary,
    ) -> tuple[str, str]:
        project_id = (
            str(raw.get("project_id") or "").strip()
            or str(meta.get("project_id") or "").strip()
            or _project_from_rid(w.resource_id, "")
            or summary.subscription_id
        )
        return (project_id, "")

    def default_team(self, tenant_ref: str, scope: str, summary: PostureSummary) -> str:
        return tenant_ref or scope or summary.resource_group

    # ---- identity, lifecycle & AI content
    def extra_activity_timestamps(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
    ) -> list[str]:
        ts = str(meta.get("last_metric_ts") or "").strip()
        return [ts] if ts else []

    def default_model_provider(self, w: DiscoveredWorkload, raw: dict[str, Any]) -> str:
        return "gcp.vertex.ai" if w.workload_kind in _NATIVE_KINDS else "external"

    def deployment_source(self, w: DiscoveredWorkload, raw: dict[str, Any]) -> str:
        return "gcp_control_plane" if raw.get("gcp_resource") else "runtime_telemetry"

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
        agw = str(meta.get("agent_gateway") or "").strip()
        if agw and agw not in seen_mcp:
            seen_mcp.add(agw)
            mcp_servers.append({"name": agw, "transport": "agent_gateway", "verified": True})

        for env_name in meta.get("env_var_names") or []:
            ev = str(env_name or "").strip()
            if ev and "mcp" in ev.lower() and ev not in seen_mcp:
                seen_mcp.add(ev)
                mcp_servers.append({"name": ev, "transport": "env_binding", "verified": False})

        for role in w.managed_identity_roles:
            rlow = role.role_name.lower()
            if rlow.startswith("roles/storage") and role.scope not in seen_ks:
                seen_ks.add(role.scope)
                knowledge_sources.append(
                    {
                        "name": role.scope.rsplit("/", 1)[-1] or "gcs-storage",
                        "kind": "gcs_bucket",
                        "role": role.role_name,
                    }
                )
            elif (rlow.startswith("roles/bigquery") or "bigquery" in rlow) and role.scope not in seen_ks:
                seen_ks.add(role.scope)
                knowledge_sources.append(
                    {
                        "name": role.scope.rsplit("/", 1)[-1] or "bigquery",
                        "kind": "bigquery_dataset",
                        "role": role.role_name,
                    }
                )

        raw_ds = meta.get("data_stores") or []
        if raw_ds:
            for ds in raw_ds:
                if isinstance(ds, dict):
                    ds_name = str(ds.get("name") or ds.get("display_name") or "").strip()
                else:
                    ds_name = str(ds or "").strip()
                if ds_name and ds_name not in seen_ks:
                    seen_ks.add(ds_name)
                    knowledge_sources.append({"name": ds_name, "kind": "gcp_discovery_datastore"})
        else:
            for ds_id in meta.get("data_store_ids") or []:
                ds_name = str(ds_id or "").strip()
                if ds_name and ds_name not in seen_ks:
                    seen_ks.add(ds_name)
                    knowledge_sources.append({"name": ds_name, "kind": "gcp_discovery_datastore"})

        for vk in meta.get("vertex_knowledge_assets") or []:
            if isinstance(vk, dict):
                vk_name = str(vk.get("name") or "").strip()
                if vk_name and vk_name not in seen_ks:
                    seen_ks.add(vk_name)
                    knowledge_sources.append({"name": vk_name, "kind": "vertex_knowledge_asset"})

        bq_model = str(meta.get("bigquery_ml_model") or "").strip()
        if bq_model and bq_model not in seen_ks:
            seen_ks.add(bq_model)
            knowledge_sources.append({"name": bq_model, "kind": "bigquery_ml_model"})

    # ---- access, secrets, network, guardrails, logging
    def extend_credentials(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        secret_env_re: Any,
        creds: list[dict[str, Any]],
    ) -> None:
        for sref in meta.get("secret_ref_env_names") or []:
            creds.append({"kind": "gcp_secret_manager_ref", "env_name": str(sref)})
        if meta.get("shared_default_service_agent_risk"):
            creds.append({"kind": "gcp_shared_default_service_agent", "is_privileged": True, "enabled": True})
        if meta.get("default_compute_sa_risk"):
            creds.append({"kind": "gcp_default_compute_sa", "is_privileged": True, "enabled": True})
        sa = str(meta.get("service_account") or "").strip()
        if sa:
            creds.append(
                {
                    "kind": "gcp_service_account",
                    "service_account": sa,
                    "is_default_compute_sa": bool(
                        meta.get("is_default_compute_sa") or "-compute@developer.gserviceaccount.com" in sa
                    ),
                }
            )
        seen_env: set[str] = set()
        for sname in meta.get("env_var_names") or []:
            name_s = str(sname)
            if name_s not in seen_env and secret_env_re.search(name_s):
                seen_env.add(name_s)
                creds.append({"kind": "gcp_env_var_name", "env_name": name_s, "value_read": False})

    def extend_secret_locations(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        secret_env_re: Any,
        locations: list[str],
    ) -> None:
        refs = {str(r) for r in (meta.get("secret_ref_env_names") or [])}
        seen = set(locations)
        for env_name in meta.get("inline_secret_env_names") or []:
            name_s = str(env_name)
            if not name_s or name_s in refs:
                continue
            loc = f"gcp_env:{name_s}"
            if loc not in seen:
                seen.add(loc)
                locations.append(loc)
        for env_name in meta.get("env_var_names") or []:
            name_s = str(env_name)
            if not name_s or name_s in refs:
                continue
            if secret_env_re.search(name_s) and not name_s.upper().endswith(_SAFE_SECRET_SUFFIXES):
                loc = f"gcp_env:{name_s}"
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
        if (
            meta.get("allow_unauthenticated")
            or meta.get("public_invokers")
            or meta.get("public_unauthenticated_exposure")
        ):
            return "public_endpoint"
        if meta.get("psc_enabled"):
            return "managed_service"
        if meta.get("private_access_enabled") or meta.get("private_cluster"):
            return "internal_vnet"
        ingress = str(meta.get("ingress") or "").upper()
        ingress_ext = meta.get("ingress_external")
        if meta.get("vpc_sc_protected"):
            if w.workload_kind in _NATIVE_KINDS:
                return "managed_service"
            if ingress_ext is False or "INTERNAL" in ingress:
                return "internal_vnet"
        if w.workload_kind in _NATIVE_KINDS:
            return "managed_service"
        if (
            "INTERNAL" in ingress
            or ingress_ext is False
            or meta.get("vpc_subnetworks")
            or meta.get("vpc_connector")
            or (meta.get("vnet_subnet_id") and not meta.get("fqdn"))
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
        # Azure NSG fields do not apply on GCP: report None (unknown) rather than a misleading "all open"/"all closed".
        placement.update(
            {
                "nsg_allows_internet_outbound_443": None,
                "nsg_open_inbound_any_ports": [],
                "nsg_custom_outbound_deny_rules": [],
                "ingress": str(meta.get("ingress") or ""),
                "vpc_egress": str(meta.get("vpc_egress") or ""),
                "vpc_connector": str(meta.get("vpc_connector") or ""),
                "vpc_subnetworks": list(meta.get("vpc_subnetworks") or []),
                "public_invokers": list(meta.get("public_invokers") or []),
                "flow_attribution": raw.get("flow_attribution") or {},
                "psc_enabled": bool(meta["psc_enabled"]) if meta.get("psc_enabled") is not None else None,
                "vpc_sc_protected": (
                    bool(meta["vpc_sc_protected"]) if meta.get("vpc_sc_protected") is not None else None
                ),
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
        out: list[dict[str, str]] = []
        seen: set[tuple[str, str]] = set()

        def _add(gtype: str, gname: str) -> None:
            if not gname:
                return
            key = (gtype, gname)
            if key not in seen:
                seen.add(key)
                out.append({"type": gtype, "name": gname})

        for key, kind in (
            ("model_armor_template", "model_armor_template"),
            ("safety_settings", "vertex_safety_settings"),
        ):
            val = meta.get(key)
            if val:
                _add(kind, str(val if not isinstance(val, (dict, list)) else key))

        for tpl in meta.get("model_armor_templates") or []:
            _add("gcp_model_armor", str(tpl))
        for fs in meta.get("model_armor_floor_settings") or []:
            _add("gcp_model_armor", str(fs))
        return out

    def extend_invocation_logging(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        logging: dict[str, Any],
    ) -> None:
        raw_da = raw.get("data_access_logging_enabled")
        if isinstance(raw_da, dict) and raw_da:
            da_map: dict[str, bool] = {str(k): bool(v) for k, v in raw_da.items()}
        elif "audit_config_data_access" in meta and meta["audit_config_data_access"] is not None:
            da_map = {"aiplatform.googleapis.com": bool(meta["audit_config_data_access"])}
        else:
            da_map = {}

        rr = meta.get("request_response_logging_enabled")
        if rr is None:
            rr = meta.get("logging_enabled")

        raw_cls = raw.get("classification")
        cls_d: dict[str, Any] = raw_cls if isinstance(raw_cls, dict) else {}
        tel_incomplete = (
            (not bool(cls_d.get("telemetry_complete", True)))
            or bool(cls_d.get("telemetry_incomplete"))
            or bool(raw.get("telemetry_incomplete"))
        )

        logging.update(
            {
                "data_access_logging": da_map,
                "request_response_logging_enabled": rr,
                "telemetry_incomplete": tel_incomplete,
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
        out: list[str] = ["G01"]
        src = " ".join(w.discovery_sources).lower()
        ev_list = [e for e in (raw.get("evidence") or []) if isinstance(e, dict)]
        has_ma = _has_model_armor(meta)

        if (
            "audit" in src
            or bool(raw.get("activity_audit"))
            or any(e.get("source") == "gcp_audit" for e in ev_list)
        ):
            out.append("G02")
        if (
            bool((raw.get("flow_attribution") or {}).get("attributed"))
            or any(k in src for k in ("flow", "vpc", "dns"))
            or bool(w.network_flows)
        ):
            out.append("G03")
        if raw.get("metrics") or meta.get("monitoring_call_count_24h") or "cloud monitoring" in src:
            out.append("G04")
        if (
            any(e.get("signal") == "iam_ai_permissions" or e.get("signal_type") == "iam_ai_permissions" for e in ev_list)
            or bool(meta.get("service_account"))
            or bool(w.managed_identity_roles)
            or bool(meta.get("default_compute_sa_risk"))
            or bool(meta.get("shared_default_service_agent_risk"))
        ):
            out.append("G05")
        if iac_matched or bool(raw.get("iac_status")):
            out.append("G06")

        if (
            iac_matched
            or w.workload_kind in _NATIVE_KINDS
            or bool(meta.get("agent_framework"))
            or bool(meta.get("git_repository_link"))
        ):
            out.append("R02")
        # Strictly gated: only emit R03 when container images / Artifact Registry DockerImage evidence is present.
        if (
            bool(meta.get("container_images"))
            or bool(meta.get("ml_image"))
            or w.resource_type == "artifactregistry.googleapis.com/DockerImage"
        ):
            out.append("R03")
        if has_ma or bool(meta.get("scc_findings")):
            out.append("R08")
        if has_mcp:
            out.append("R12")
        if (
            w.app_insights_enabled
            or bool(meta.get("logging_enabled"))
            or bool(meta.get("request_response_logging_enabled"))
            or bool(meta.get("monitoring_call_count_24h"))
            or bool(meta.get("audit_config_data_access"))
            or any(k in src for k in ("diagnostics", "console", "metrics", "monitoring", "requestresponse"))
        ):
            out.append("R14")
        # Strictly gated on real trace spans so observability never falsely reports application_telemetry="on".
        if w.traces:
            out.append("O02")
        if meta.get("api_gateways"):
            out.append("O07")
        if w.is_shadow_ai or w.network_egress_hosts:
            out.append("O08")
        if iac_matched or raw.get("iac_status") == "managed" or bool(meta.get("org_policies")):
            out.append("C01")
        if (
            bool(meta.get("psc_enabled"))
            or bool(meta.get("private_access_enabled"))
            or bool(meta.get("private_cluster"))
            or bool(meta.get("vpc_sc_protected"))
            or meta.get("ingress_external") is False
        ):
            out.append("C03")
        if embedded_secret_flag or bool(meta.get("secret_ref_env_names")) or bool(meta.get("inline_secret_env_names")):
            out.append("C04")
        if has_ma:
            out.append("C06")

        cls = raw.get("classification")
        if isinstance(cls, dict) and cls.get("confidence") is not None:
            try:
                conf: Confidence = confidence_from_score(float(cls["confidence"]))
            except (TypeError, ValueError):
                conf = default_multi_source_confidence(w)
        else:
            conf = default_multi_source_confidence(w)

        return list(dict.fromkeys(out)), conf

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

        ownership_sources: list[str] = ["G01"]
        if iac_matched:
            for code in ("G06", "C01"):
                if code in methods and code not in ownership_sources:
                    ownership_sources.append(code)
            if "G06" not in ownership_sources and "C01" not in ownership_sources:
                ownership_sources.append("G06")
        if "G02" in methods:
            ownership_sources.append("G02")

        return {
            "identity": (["G01"], "high"),
            "ownership": (ownership_sources, owner_conf),
            "lifecycle": ([m for m in methods if m in {"G01", "G02", "G03", "G04"}] or ["G01"], confidence),
            "models": ([m for m in methods if m in {"G01", "G02", "G04", "R02", "R14", "O08"}] or ["G01"], confidence),
            "tools": ([m for m in methods if m in {"O02", "R12"}] or ["G01"], tools_conf),
            "access": ([m for m in methods if m in {"G01", "G05", "C04"}] or ["G01"], "high"),
            "network": ([m for m in methods if m in {"G01", "G03", "O08", "C03", "R08"}] or ["G01"], confidence),
            "logging": ([m for m in methods if m in {"G02", "G04", "R14"}] or ["G01"], confidence),
            "iac_source": ([m for m in methods if m in {"G06", "C01", "R02"}] or ["G01"], iac_conf),
        }

    def classification_evidence(
        self,
        w: DiscoveredWorkload,
        raw: dict[str, Any],
        meta: dict[str, Any],
        scan_ctx: dict[str, Any],
        wl_ctx: dict[str, Any],
    ) -> dict[str, Any]:
        if raw.get("classification") or raw.get("evidence"):
            return build_classification_evidence_dict(
                raw.get("classification"),
                raw.get("evidence"),
                raw_telemetry_incomplete=raw.get("telemetry_incomplete"),
            )

        rid = str(w.resource_id or meta.get("id") or w.id)
        rtype_low = str(w.resource_type or "").strip().lower()
        ev: list[EvidenceItem] = []
        seen_ev: set[tuple[str, str]] = set()

        def _add_ev(
            source: EvidenceSource,
            signal: str,
            strength: EvidenceStrength,
            summary_text: str,
            seed: str = "",
            details: dict[str, Any] | None = None,
        ) -> None:
            key = (signal, seed or summary_text)
            if key in seen_ev:
                return
            seen_ev.add(key)
            ev.append(
                EvidenceItem(
                    evidence_id=make_evidence_id(w.id, source, signal, seed or summary_text),
                    workload_id=w.id,
                    resource_id=rid,
                    source=source,
                    signal_type=signal,
                    strength=strength,
                    summary=summary_text,
                    details=details or {},
                )
            )

        # Native managed GCP AI resources discovered via control plane
        is_native_ai = (
            rtype_low in _GCP_NATIVE_AI_TYPES
            or rtype_low.endswith("/managedservice")
            or w.workload_kind in _NATIVE_KINDS
        )
        if is_native_ai:
            _add_ev(
                EvidenceSource.RESOURCE_CONFIG,
                "managed_ai_resource",
                EvidenceStrength.STRONG,
                f"Managed GCP AI resource `{w.resource_type}` discovered via control plane.",
                seed=rtype_low,
                details={"resource_type": w.resource_type},
            )
            if rtype_low in _GCP_NATIVE_AGENT_TYPES or (
                rtype_low == "discoveryengine.googleapis.com/engine"
                and (w.is_agent or bool(meta.get("chat_engine_config")))
            ):
                _add_ev(
                    EvidenceSource.RESOURCE_CONFIG,
                    "agent_framework_log",
                    EvidenceStrength.STRONG,
                    f"Managed GCP agent resource `{w.resource_type}` configured for agent orchestration.",
                    seed=f"managed-agent-{rtype_low}",
                    details={"agent_framework": str(meta.get("agent_framework") or "")},
                )
        if meta.get("agent_gateway"):
            _add_ev(
                EvidenceSource.RESOURCE_CONFIG,
                "mcp_tool_event",
                EvidenceStrength.STRONG,
                "GCP agent gateway binding configured on workload.",
                seed=str(meta.get("agent_gateway")),
            )

        # OTel / application trace spans (names/operations only, never prompts or arguments)
        for tr in w.traces:
            for sp in tr.spans:
                op = str(sp.operation or "")
                if op in ("invoke_agent", "invoke_workflow"):
                    _add_ev(
                        EvidenceSource.APPLICATION_TELEMETRY,
                        "agent_framework_log",
                        EvidenceStrength.STRONG,
                        f"OTel span `{op}` observed.",
                        seed=f"agent-{sp.agent_name or ''}",
                    )
                elif op == "execute_tool":
                    _add_ev(
                        EvidenceSource.APPLICATION_TELEMETRY,
                        "agent_tool_execution_log",
                        EvidenceStrength.STRONG,
                        "OTel span `execute_tool` observed.",
                        seed=f"tool-{sp.tool_name or ''}",
                    )
                elif sp.model or sp.provider:
                    _add_ev(
                        EvidenceSource.APPLICATION_TELEMETRY,
                        "ai_provider_sdk_log",
                        EvidenceStrength.STRONG,
                        "OTel span with an AI model/provider observed.",
                        seed=f"model-{sp.model or sp.provider or ''}",
                    )

        # Cloud Audit Data Access invocations
        raw_audit = raw.get("activity_audit")
        audit: dict[str, Any] = raw_audit if isinstance(raw_audit, dict) else {}
        if audit.get("data_access_observed"):
            _add_ev(
                EvidenceSource.GCP_AUDIT,
                "gcp_audit_model_invoke",
                EvidenceStrength.STRONG,
                "Cloud Audit Data Access invocation observed for GCP AI service.",
                seed="data-access-observed",
            )

        # Moderate capability signals: AI IAM roles, ML container/GPU hints, console/shadow markers, monitoring usage
        ai_inv_roles = getattr(registry, "GCP_AI_INVOCATION_ROLES", set())
        ai_roles = sorted(
            {
                r.role_name
                for r in w.managed_identity_roles
                if r.role_name.lower().startswith(AI_ROLE_PREFIXES) or r.role_name.lower() in ai_inv_roles
            }
        )
        if ai_roles:
            _add_ev(
                EvidenceSource.RESOURCE_CONFIG,
                "iam_ai_permissions",
                EvidenceStrength.MODERATE,
                f"Service account holds AI roles: {', '.join(ai_roles[:6])}.",
                seed=",".join(ai_roles[:6]),
                details={"roles": ai_roles[:20]},
            )
        if _has_ml_container_evidence(w, meta):
            _add_ev(
                EvidenceSource.RESOURCE_CONFIG,
                "ai_package_hint",
                EvidenceStrength.MODERATE,
                "Container image, Artifact Registry asset, or GPU pool indicates AI/ML runtime.",
                seed=str(meta.get("ml_image") or w.resource_type),
            )
        console_hits = raw.get("console_ai_hits") or []
        shadow_hits = raw.get("shadow_http_hits") or []
        if console_hits or shadow_hits:
            _add_ev(
                EvidenceSource.APPLICATION_TELEMETRY,
                "console_ai_marker",
                EvidenceStrength.MODERATE,
                f"{len(console_hits) + len(shadow_hits)} application log line(s) reference AI providers/endpoints.",
                seed=f"console-{len(console_hits) + len(shadow_hits)}",
            )
        if meta.get("monitoring_call_count_24h") or raw.get("metrics"):
            _add_ev(
                EvidenceSource.APPLICATION_TELEMETRY,
                "cloud_monitoring_usage",
                EvidenceStrength.MODERATE,
                "Cloud Monitoring usage metrics observed for this AI workload.",
                seed="monitoring-usage",
            )

        # Weak hints: env var NAMES only (never values), labels, encrypted network egress metadata
        env_hints = sorted(
            {
                str(n)
                for n in [*(meta.get("env_var_names") or []), *(meta.get("ai_env_hints") or [])]
                if any(h in str(n).upper() for h in _ALL_AI_ENV_HINTS)
            }
        )
        if env_hints:
            _add_ev(
                EvidenceSource.RESOURCE_CONFIG,
                "ai_env_var_names",
                EvidenceStrength.WEAK,
                f"Environment variable names suggest AI configuration: {', '.join(env_hints[:6])}.",
                seed=",".join(env_hints[:6]),
                details={"environment_variable_names": env_hints[:20]},
            )
        labels = {str(k).lower() for k in self.extract_tags(meta)}
        if labels & {"agent", "workload", "ai-workload"}:
            _add_ev(
                EvidenceSource.RESOURCE_CONFIG,
                "ai_label_hint",
                EvidenceStrength.WEAK,
                "Governance label `agent`/`workload` present.",
                seed="ai-label",
            )
        ext_flows = [f for f in w.network_flows if f.is_external_ai]
        if ext_flows or w.network_egress_hosts:
            _add_ev(
                EvidenceSource.NETWORK_METADATA,
                "network_ai_egress",
                EvidenceStrength.WEAK,
                f"{len(ext_flows) or len(w.network_egress_hosts)} egress flow(s)/host(s) to AI endpoints (metadata only).",
                seed="network-egress",
            )

        # Honest telemetry coverage
        raw_da = raw.get("data_access_logging_enabled")
        if isinstance(raw_da, dict) and raw_da:
            audit_ok = bool(raw_da.get("aiplatform.googleapis.com") is True or all(raw_da.values()))
        elif "audit_config_data_access" in meta:
            audit_ok = bool(meta.get("audit_config_data_access"))
        else:
            audit_ok = bool(audit.get("data_access_observed"))

        app_tel_ok = bool(w.traces or w.app_insights_enabled or meta.get("observability_enabled"))
        net_ok = bool(
            w.network_flows
            or any(k in " ".join(w.discovery_sources).lower() for k in ("dns", "vpc", "flow"))
        )
        partial: list[str] = []
        if not audit_ok:
            partial.append("data_access_audit_off:aiplatform.googleapis.com")
        if not app_tel_ok:
            partial.append("application_telemetry_not_observed")

        coverage = TelemetryCoverage(
            resource_config_inspected=bool(meta),
            application_telemetry_inspected=app_tel_ok,
            audit_inspected=audit_ok,
            network_metadata_inspected=net_ok,
            partial_failures=partial,
        )
        cls_res = classify_workload(w.id, ev, coverage)
        return build_classification_evidence_dict(
            cls_res.model_dump(mode="json"),
            [item.model_dump(mode="json") for item in ev],
            raw_telemetry_incomplete=raw.get("telemetry_incomplete"),
        )

    def observability_cloud_components(self, summary: PostureSummary) -> dict[str, tuple[ObsState, str]]:
        out: dict[str, tuple[ObsState, str]] = {}
        try:
            rn = summary.gcp_posture.runtime_network
            out["network_flow"] = (component_to_obs_state(rn.vpc_flow_logs.state), rn.vpc_flow_logs.note)
            out["dns"] = (component_to_obs_state(rn.cloud_dns_logs.state), rn.cloud_dns_logs.note)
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

        da = log.get("data_access_logging") or {}
        if not da:
            states["audit"] = ("unknown", "data_access_audit", "Data Access audit config could not be read.")
        elif all(da.values()):
            states["audit"] = ("on", "data_access_audit", "")
        elif any(da.values()):
            states["audit"] = ("silent", "data_access_audit", "Data Access logs enabled for only some AI APIs.")
        else:
            states["audit"] = ("off", "data_access_audit", "Data Access logs disabled for AI APIs.")

        for sig in ("network_flow", "dns"):
            if managed:
                states[sig] = ("not_applicable", "", "Managed model API: no workload-level network path.")
            else:
                st, note = comp.get(sig, ("unknown", ""))
                states[sig] = (st, sig, note)

        rr = log.get("request_response_logging_enabled")
        states["model_invocation_logging"] = (
            bool_to_obs_state(rr) if rr is not None else "unknown",
            "vertex_request_response_logging",
            "",
        )
        return states

    # ---- passport v2 & capabilities
    def cloud_specific(self, w: DiscoveredWorkload, raw: dict[str, Any], asset: Any) -> dict[str, Any]:
        meta = self.resource_meta(raw)
        project_id = (
            str(raw.get("project_id") or "").strip()
            or str(meta.get("project_id") or "").strip()
            or _project_from_rid(w.resource_id, "")
        )
        sa = str(meta.get("service_account") or "")
        return {
            "project_id": project_id,
            "location": w.location,
            "resource_type": w.resource_type,
            "service_account": sa,
            "is_default_compute_sa": bool(
                meta.get("is_default_compute_sa")
                or meta.get("default_compute_sa_risk")
                or "-compute@developer.gserviceaccount.com" in sa
            ),
            "ingress": str(meta.get("ingress") or ""),
            "iac_status": raw.get("iac_status"),
            "labels": self.extract_tags(meta),
            "vpc_sc_protected": (
                bool(meta["vpc_sc_protected"]) if meta.get("vpc_sc_protected") is not None else None
            ),
            "psc_enabled": bool(meta["psc_enabled"]) if meta.get("psc_enabled") is not None else None,
        }

    def surfaces_covered(
        self,
        summary: PostureSummary,
        arm_data: dict[str, Any] | None,
        discovered_types: list[str],
    ) -> list[dict[str, Any]]:
        """Multi-cloud GCP posture surface coverage (6 rows)."""
        gcp_posture = summary.gcp_posture
        return [
            {
                "surface": "Vertex AI (Models, Endpoints, Jobs & Agent Engine)",
                "resource_type": "aiplatform.googleapis.com/Endpoint",
                "active_in_scan": (
                    gcp_posture.vertex.models_count > 0
                    or gcp_posture.vertex.endpoints_count > 0
                    or gcp_posture.vertex.reasoning_engines_count > 0
                ),
            },
            {
                "surface": "Gemini Enterprise / Discovery Engine",
                "resource_type": "discoveryengine.googleapis.com/Engine",
                "active_in_scan": (
                    gcp_posture.discovery_engine.engines_count > 0
                    or gcp_posture.discovery_engine.agents_count > 0
                    or gcp_posture.discovery_engine.data_stores_count > 0
                ),
            },
            {
                "surface": "Cloud Run, Cloud Functions & Artifact Registry",
                "resource_type": "run.googleapis.com/Service",
                "active_in_scan": (
                    gcp_posture.serverless.cloud_run_count > 0
                    or gcp_posture.serverless.cloud_functions_count > 0
                    or gcp_posture.serverless.artifact_registries_count > 0
                ),
            },
            {
                "surface": "Document AI, Managed AI Services & API Keys",
                "resource_type": "documentai.googleapis.com/Processor",
                "active_in_scan": len(gcp_posture.ai_services) > 0 or len(gcp_posture.api_keys) > 0,
            },
            {
                "surface": "GCP Runtime Network, Cloud Audit Logs & Org Policies",
                "resource_type": "compute.googleapis.com/Network",
                "active_in_scan": gcp_posture.enabled
                and (gcp_posture.runtime_network.vpcs_count > 0 or len(gcp_posture.audit_feed) > 0),
            },
            {
                "surface": "GCP Artifact Analysis CVEs, Billing & GKE Control Plane",
                "resource_type": "containeranalysis.googleapis.com/Occurrence",
                "active_in_scan": gcp_posture.enabled
                and (
                    bool(gcp_posture.artifact_analysis.get("occurrences_count"))
                    or bool(gcp_posture.billing.get("projects"))
                    or len(gcp_posture.gke_clusters) > 0
                ),
            },
        ]

    def single_project_surfaces_covered(
        self,
        summary: PostureSummary,
        arm_data: dict[str, Any] | None,
        discovered_types: list[str],
    ) -> list[dict[str, Any]]:
        """Single-project GCP scan surface coverage (`platform='gcp'`, 12 rows)."""
        cp = arm_data or {}
        return [
            {
                "surface": "Vertex AI Agent Engine (Reasoning Engines)",
                "resource_type": "aiplatform.googleapis.com/ReasoningEngine",
                "active_in_scan": "aiplatform.googleapis.com/reasoningengine" in discovered_types
                or bool(cp.get("vertex_reasoning_engines")),
            },
            {
                "surface": "Vertex AI Prediction Endpoints",
                "resource_type": "aiplatform.googleapis.com/Endpoint",
                "active_in_scan": "aiplatform.googleapis.com/endpoint" in discovered_types
                or bool(cp.get("vertex_endpoints")),
            },
            {
                "surface": "Discovery Engine & Gemini Enterprise Agents",
                "resource_type": "discoveryengine.googleapis.com/Engine",
                "active_in_scan": "discoveryengine.googleapis.com/engine" in discovered_types
                or "discoveryengine.googleapis.com/agent" in discovered_types
                or bool(
                    cp.get("discovery_engines")
                    or cp.get("discovery_assistants")
                    or cp.get("discovery_agents")
                    or cp.get("data_stores")
                ),
            },
            {
                "surface": "Model Armor Guardrail Policies & Templates",
                "resource_type": "modelarmor.googleapis.com/Template",
                "active_in_scan": bool(
                    cp.get("model_armor_templates") or cp.get("model_armor_floor_settings")
                ),
            },
            {
                "surface": "Cloud Run v2 Services & Jobs",
                "resource_type": "run.googleapis.com/Service",
                "active_in_scan": "run.googleapis.com/service" in discovered_types
                or "run.googleapis.com/job" in discovered_types,
            },
            {
                "surface": "Cloud Run Functions & Vertex Jobs / Notebooks",
                "resource_type": "cloudfunctions.googleapis.com/Function",
                "active_in_scan": any(
                    rt in discovered_types
                    for rt in (
                        "cloudfunctions.googleapis.com/function",
                        "cloudfunctions.googleapis.com/cloudfunction",
                        "aiplatform.googleapis.com/customjob",
                        "aiplatform.googleapis.com/pipelinejob",
                        "aiplatform.googleapis.com/notebookruntime",
                    )
                ),
            },
            {
                "surface": "GKE Clusters & GPU Node Pools / GCE GPUs",
                "resource_type": "container.googleapis.com/Cluster",
                "active_in_scan": "container.googleapis.com/cluster" in discovered_types
                or "compute.googleapis.com/instance" in discovered_types
                or bool(cp.get("gke_clusters")),
            },
            {
                "surface": "Cloud Logging v2 OTel & Audit Logs",
                "resource_type": "logging.googleapis.com/LogEntry",
                "active_in_scan": any(
                    any("cloud logging" in s.lower() or "audit" in s.lower() for s in w.discovery_sources)
                    for w in summary.workloads
                ),
            },
            {
                "surface": "Cloud DNS & VPC Flow / NAT / Firewall Logs",
                "resource_type": "compute.googleapis.com/Subnetwork",
                "active_in_scan": any(bool(w.network_flows) for w in summary.workloads),
            },
            {
                "surface": "Managed AI APIs & BigQuery ML",
                "resource_type": "bigquery.googleapis.com/Model",
                "active_in_scan": any(
                    rt in discovered_types or rt.endswith("/managedservice")
                    for rt in (
                        "bigquery.googleapis.com/model",
                        "dialogflow.googleapis.com/agent",
                        "documentai.googleapis.com/processor",
                        "speech.googleapis.com/recognizer",
                    )
                )
                or any(rt.endswith("/managedservice") for rt in discovered_types),
            },
            {
                "surface": "VPC Service Controls, Org Policy & SCC Posture",
                "resource_type": "accesscontextmanager.googleapis.com/ServicePerimeter",
                "active_in_scan": bool(
                    cp.get("vpc_sc_perimeters") or cp.get("org_policies") or cp.get("scc_findings")
                ),
            },
            {
                "surface": "Cloud Monitoring v3 & Artifact Registry ML Images",
                "resource_type": "monitoring.googleapis.com/TimeSeries",
                "active_in_scan": bool(cp.get("artifact_images"))
                or any(
                    any("cloud monitoring" in s.lower() for s in w.discovery_sources)
                    for w in summary.workloads
                ),
            },
        ]
