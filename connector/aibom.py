"""
CycloneDX 1.7 AI Bill of Materials (AI-BOM) Builder (`connector/aibom.py`).

Generates a deterministic CycloneDX 1.7 JSON document covering discovered AI
applications, machine-learning models (with `modelCard`), agent tools/MCP
libraries, knowledge/data sources, external/native AI services, dependency edges,
and benchmark findings mapped to vulnerability advisories.
"""

from __future__ import annotations

import re
import uuid
from typing import Any

from compliance_crosswalk import compliance_control_url
from models import PostureSummary
from normalizer import AIPassport, CONNECTOR_VERSION, CommonAssetRecord
from redactor import redact_sensitive_text
from registry import NATIVE_GCP_AI_HOST_SUFFIXES


_NATIVE_AZURE_AI_HOST_SUFFIXES: tuple[str, ...] = (
    ".openai.azure.com",
    ".services.ai.azure.com",
    ".cognitiveservices.azure.com",
    ".inference.ml.azure.com",
)


def _is_native_azure_host(host: str) -> bool:
    low = host.strip().lower()
    return any(low.endswith(suffix) for suffix in _NATIVE_AZURE_AI_HOST_SUFFIXES)


def _is_native_gcp_host(host: str) -> bool:
    low = host.strip().lower()
    return any(low.endswith(suffix) or low == suffix.lstrip(".") for suffix in NATIVE_GCP_AI_HOST_SUFFIXES)


def _asset_cloud(asset: CommonAssetRecord) -> str:
    return str(getattr(asset, "cloud", None) or getattr(asset, "platform", None) or "azure").lower()


def _slug(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "-", value.strip()).strip("-").lower() or "item"


def _infer_architecture_family(model_name: str) -> str:
    low = model_name.lower()
    if "gpt" in low:
        return "gpt-transformer"
    if "llama" in low:
        return "llama-transformer"
    if "claude" in low:
        return "claude-transformer"
    if "gemini" in low:
        return "gemini-transformer"
    if "mistral" in low:
        return "mistral-transformer"
    return "transformer"


_CDX_SEVERITY_MAP: dict[str, str] = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "GUARDED": "low",
    "LOW": "low",
    "SAFE": "info",
}


def _advisory_url(tag: str) -> str:
    clean = str(tag or "").strip()
    upper = clean.upper()
    if upper.startswith("LLM"):
        return f"https://genai.owasp.org/llm-top-10/#{clean.lower()}"
    if upper.startswith("ASI"):
        return f"https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications/#{clean.lower()}"
    if upper.startswith("AML."):
        return f"https://atlas.mitre.org/techniques/{clean}"
    reg_url = compliance_control_url(clean)
    if reg_url:
        return reg_url
    return "https://cyclonedx.org/docs/1.7/json/"


def build_cyclonedx_aibom(
    summary: PostureSummary,
    assets: list[CommonAssetRecord],
    passports: list[AIPassport] | None = None,
    cloud: str | None = None,
) -> dict[str, Any]:
    """Build a CycloneDX 1.7 AI-BOM JSON payload from normalized assets & posture (optionally only one cloud)."""
    if cloud:
        wanted = cloud.lower()
        assets = [a for a in assets if _asset_cloud(a) == wanted]
    platform = (
        cloud.lower()
        if cloud
        else (
            assets[0].platform
            if assets
            else ("gcp" if any("googleapis.com" in w.resource_type.lower() or "gcp_resource" in (w.raw_evidence or {}) for w in summary.workloads) else "azure")
        )
    )
    is_gcp = platform == "gcp"
    serial_prefix = "gcp-aispm" if is_gcp else "azure-aispm"
    serial_uuid = uuid.uuid5(
        uuid.NAMESPACE_URL,
        f"{serial_prefix}:{summary.subscription_id}:{summary.scanned_at}",
    )
    passport_by_asset = {p.asset_id: p for p in (passports or [])}

    components: list[dict[str, Any]] = []
    seen_component_refs: set[str] = set()
    services: list[dict[str, Any]] = []
    seen_service_refs: set[str] = set()
    dependencies: list[dict[str, Any]] = []
    seen_dep_refs: set[str] = set()

    def _add_component(comp: dict[str, Any]) -> None:
        ref = comp["bom-ref"]
        if ref not in seen_component_refs:
            seen_component_refs.add(ref)
            components.append(comp)

    def _add_service(svc: dict[str, Any]) -> None:
        ref = svc["bom-ref"]
        if ref not in seen_service_refs:
            seen_service_refs.add(ref)
            services.append(svc)

    root_ref = f"gcp-project:{summary.subscription_id}" if is_gcp else f"azure-sub:{summary.subscription_id}"
    native_trust_zone = "gcp-project" if is_gcp else "azure-subscription"
    root_deps: list[str] = []
    asset_by_wid: dict[str, CommonAssetRecord] = {}

    for asset in assets:
        wid = asset.asset_id.split(":", 2)[2] if asset.asset_id.count(":") >= 2 else asset.name
        asset_by_wid[wid] = asset
        if asset.asset_id not in root_deps:
            root_deps.append(asset.asset_id)
        psp = passport_by_asset.get(asset.asset_id)
        comp_type = "platform" if asset.asset_type == "model_service" else "application"
        gov_state = str(
            getattr(asset, "governance_state", "")
            or (getattr(psp, "governance_state", "") if psp is not None else "")
            or ""
        )
        asset_props: list[dict[str, str]] = [
            {"name": "aispm:asset_type", "value": asset.asset_type},
            {"name": "aispm:validation_status", "value": asset.validation_status},
            {"name": "aispm:governance_state", "value": gov_state},
            {"name": "aispm:reconciliation_state", "value": str(getattr(asset, "reconciliation_state", "") or "")},
            {"name": "aispm:integrity_drift_state", "value": str(getattr(asset, "integrity_drift_state", "") or "IN_SYNC")},
            {"name": "aispm:risk_level", "value": asset.risk_level},
            {"name": "aispm:risk_tier", "value": asset.risk_tier},
            {"name": "aispm:prompts_ref", "value": asset.prompts_ref},
            {"name": "aispm:exposure", "value": asset.exposure},
            {"name": "aispm:iac_matched", "value": str(bool(asset.iac_source.iac_matched)).lower()},
            {"name": "aispm:collected_by", "value": ",".join(asset.collected_by)},
        ]
        asset_props.append({"name": "aispm:cloud", "value": _asset_cloud(asset)})
        asset_props.append({"name": "aispm:tenant_ref", "value": str(asset.tenant_ref or "")})
        observability = getattr(asset, "observability", None) or {}
        if observability:
            asset_props.append(
                {"name": "aispm:observability_coverage_pct", "value": str(observability.get("coverage_pct", 0))}
            )
        if psp is not None:
            asset_props.append({"name": "aispm:classification", "value": psp.classification})
            asset_props.append({"name": "aispm:passport_id", "value": psp.passport_id})
            comp_fw = getattr(psp, "compliance_frameworks", None) or {}
            prop_map = (
                ("eu_ai_act", "aispm:eu_ai_act"),
                ("nist_ai_rmf", "aispm:nist_ai_rmf"),
                ("iso_42001", "aispm:iso_42001"),
                ("privacy_and_assurance", "aispm:privacy_assurance"),
            )
            for fw_key, prop_name in prop_map:
                vals = [str(v) for v in (comp_fw.get(fw_key) or []) if v]
                if vals:
                    asset_props.append({"name": prop_name, "value": ",".join(vals)})

        _add_component(
            {
                "type": comp_type,
                "bom-ref": asset.asset_id,
                "name": asset.name,
                "group": asset.team_or_project or summary.resource_group,
                "version": "1.0.0",
                "properties": asset_props,
            }
        )

        depends_on: list[str] = []

        # ML Models with CycloneDX modelCard
        for m in asset.models:
            mname = str(m.name or "").strip()
            if not mname:
                continue
            mprovider = str(m.provider or "unknown").strip() or "unknown"
            mref = f"model:{_slug(mprovider)}:{_slug(mname)}"
            depends_on.append(mref)
            _add_component(
                {
                    "type": "machine-learning-model",
                    "bom-ref": mref,
                    "name": mname,
                    "version": str(m.version or "latest"),
                    "modelCard": {
                        "modelParameters": {
                            "architectureFamily": _infer_architecture_family(mname),
                            "task": "text-generation",
                        },
                        "properties": [
                            {"name": "provider", "value": mprovider},
                            {"name": "deployment_source", "value": str(m.deployment_source or "telemetry")},
                        ],
                    },
                }
            )

        # Agent Tools
        asset_slug = _slug(asset.asset_id)
        for t in asset.tools:
            tname = str(t.name or "").strip()
            if not tname:
                continue
            tref = f"tool:{asset_slug}:{_slug(tname)}"
            depends_on.append(tref)
            _add_component(
                {
                    "type": "library",
                    "bom-ref": tref,
                    "name": tname,
                    "group": "agent-tool",
                    "properties": [
                        {"name": "risk_category", "value": str(t.risk_category or "standard")},
                        {"name": "call_count", "value": str(t.call_count or 1)},
                    ],
                }
            )

        # MCP Servers
        for mcp in asset.mcp_servers:
            mname = str(mcp.name or "").strip()
            if not mname:
                continue
            mcp_ref = f"mcp:{asset_slug}:{_slug(mname)}"
            depends_on.append(mcp_ref)
            _add_component(
                {
                    "type": "library",
                    "bom-ref": mcp_ref,
                    "name": mname,
                    "group": "mcp-server",
                    "properties": [
                        {"name": "transport", "value": str(mcp.transport or "unknown")},
                    ],
                }
            )

        # Knowledge & Data Sources
        for ks in asset.knowledge_sources:
            kname = str(ks.name or "").strip()
            if not kname:
                continue
            kref = f"data:{asset_slug}:{_slug(kname)}"
            depends_on.append(kref)
            _add_component(
                {
                    "type": "data",
                    "bom-ref": kref,
                    "name": kname,
                    "properties": [
                        {"name": "kind", "value": str(ks.kind or "knowledge_store")},
                    ],
                }
            )

        # Services (Native cloud AI & external endpoints)
        fqdn = str(asset.network_placement.fqdn or "").strip()
        if asset.asset_type == "model_service" and fqdn:
            sref = f"service:{asset_slug}"
            depends_on.append(sref)
            _add_service(
                {
                    "bom-ref": sref,
                    "name": asset.name,
                    "endpoints": [fqdn if fqdn.startswith("http") else f"https://{fqdn}"],
                    "authenticated": True,
                    "x-trust-boundary": False,
                    "trustZone": native_trust_zone,
                    "properties": [
                        {
                            "name": "classification",
                            "value": "native_gcp_ai" if is_gcp else "native_azure_ai",
                        }
                    ],
                }
            )

        for raw_host in asset.network_placement.egress_hosts or []:
            for part in str(raw_host).split(","):
                host_str = part.strip()
                if not host_str:
                    continue
                sref = f"service:ext:{_slug(host_str)}"
                depends_on.append(sref)
                is_native = _is_native_gcp_host(host_str) if is_gcp else _is_native_azure_host(host_str)
                _add_service(
                    {
                        "bom-ref": sref,
                        "name": host_str,
                        "endpoints": [f"https://{host_str}"],
                        "authenticated": True,
                        "x-trust-boundary": not is_native,
                        "trustZone": native_trust_zone if is_native else "external-public",
                        "properties": [
                            {
                                "name": "classification",
                                "value": (
                                    ("native_gcp_ai" if is_gcp else "native_azure_ai")
                                    if is_native
                                    else "external_shadow_ai"
                                ),
                            }
                        ],
                    }
                )

        if asset.asset_id not in seen_dep_refs:
            seen_dep_refs.add(asset.asset_id)
            dependencies.append(
                {
                    "ref": asset.asset_id,
                    "dependsOn": list(dict.fromkeys(depends_on)),
                }
            )

    dependencies.insert(0, {"ref": root_ref, "dependsOn": root_deps})

    # Vulnerabilities from failing BenchmarkFindings
    vulnerabilities: list[dict[str, Any]] = []
    seen_vuln_refs: set[str] = set()
    wanted_cloud = cloud.lower() if cloud else None
    for w in summary.workloads:
        matched_asset = asset_by_wid.get(w.id)
        if wanted_cloud is not None:
            if matched_asset is None or matched_asset.asset_id not in seen_component_refs:
                continue
        default_ref = f"{platform}:{summary.subscription_id}:{w.id}"
        asset_ref = matched_asset.asset_id if matched_asset is not None else default_ref
        w_cloud = str(getattr(w, "cloud", None) or platform).lower()
        source_name = (
            "GCP AI-SPM Benchmark Engine"
            if w_cloud == "gcp"
            else ("AWS AI-SPM Benchmark Engine" if w_cloud == "aws" else "Azure AI-SPM Benchmark Engine")
        )
        for f in w.findings:
            if f.passed:
                continue
            vuln_ref = f"vuln:{_slug(asset_ref)}:{f.rule_id}"
            if vuln_ref in seen_vuln_refs:
                continue
            seen_vuln_refs.add(vuln_ref)
            clean_desc, _ = redact_sensitive_text(f.evidence)
            clean_rec, _ = redact_sensitive_text(f.remediation_cli)
            comp_fw = getattr(f, "compliance_frameworks", None) or {}
            reg_tags = [
                cid
                for fw_key in ("eu_ai_act", "nist_ai_rmf", "iso_42001", "privacy_and_assurance")
                for cid in (comp_fw.get(fw_key) or [])
            ]
            advisories = [
                {"title": tag, "url": _advisory_url(tag)}
                for tag in dict.fromkeys([*f.owasp_llm, *f.owasp_agentic, *f.mitre_atlas, *reg_tags])
            ]
            vulnerabilities.append(
                {
                    "bom-ref": vuln_ref,
                    "id": f.rule_id,
                    "source": {
                        "name": source_name
                    },
                    "ratings": [
                        {
                            "severity": _CDX_SEVERITY_MAP.get(f.severity.upper(), "unknown"),
                            "score": round(w.risk_score / 10.0, 1),
                            "method": "other",
                        }
                    ],
                    "description": clean_desc,
                    "recommendation": clean_rec,
                    "advisories": advisories,
                    "affects": [{"ref": asset_ref}],
                }
            )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": f"urn:uuid:{serial_uuid}",
        "version": 1,
        "metadata": {
            "timestamp": summary.scanned_at,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "gcp-aispm-connector" if is_gcp else "azure-aispm-connector",
                        "version": CONNECTOR_VERSION,
                    }
                ]
            },
            "component": {
                "type": "platform",
                "bom-ref": root_ref,
                "name": root_ref if is_gcp else f"azure-subscription:{summary.subscription_id}",
                "group": summary.resource_group,
            },
            "properties": [
                {"name": "aispm:org_risk_score", "value": str(summary.org_risk_score)},
                {"name": "aispm:total_workloads", "value": str(len(assets) if wanted_cloud is not None else summary.total_workloads)},
            ],
        },
        "components": components,
        "services": services,
        "dependencies": dependencies,
        "vulnerabilities": vulnerabilities,
    }
