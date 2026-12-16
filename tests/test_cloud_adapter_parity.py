"""Cross-cloud adapter parity, base-contract neutrality, schema-sync, and import-boundary tests."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

import cloud_adapters
import golden_support as g
from analyzer.benchmark_engine import build_posture_summary
from analyzer.correlator import (
    correlate_ai_inventory,
    correlate_gcp_inventory as correlate_gcp_multicloud,
)
from analyzer.gcp_correlator import correlate_gcp_inventory as correlate_gcp_single_project
from analyzer.observability import SIGNALS, workload_observability
from cloud_adapters import CloudAdapter, adapter_for, all_adapters
from collectors.aws.identity import build_identity_verification
from config import ConnectorConfig
from models import (
    AgentSpanNode,
    DiscoveredWorkload,
    RoleAssignmentInfo,
    TraceExecution,
)
from normalizer import (
    CommonAssetRecord,
    _canonical_owner,
    _collect_known_upns,
    build_capabilities_report,
    build_passports,
    normalize_posture,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = REPO_ROOT / "schemas" / "common_asset_record.schema.json"
ADAPTERS_DIR = REPO_ROOT / "connector" / "cloud_adapters"


def _minimal_cfg(sub: str = "tenant-1", rg: str = "scope-1", loc: str = "us-east-1") -> ConnectorConfig:
    return ConnectorConfig(
        tenant_id="",
        client_id="",
        client_secret="",
        subscription_id=sub,
        resource_group=rg,
        location=loc,
    )


def _sample_trace(tool_name: str = "lookup_ticket") -> TraceExecution:
    return TraceExecution(
        operation_id="op-trace-1",
        conversation_id="conv-1",
        span_count=2,
        spans=[
            AgentSpanNode(
                timestamp="2026-12-16T10:00:00Z",
                operation="invoke_agent",
                agent_name="SupportAgent",
                model="model-x",
                provider="custom.ai",
                tokens_in=80,
                tokens_out=40,
            ),
            AgentSpanNode(
                timestamp="2026-12-16T10:00:01Z",
                operation="execute_tool",
                agent_name="SupportAgent",
                tool_name=tool_name,
            ),
        ],
    )


# ---------------------------------------------------------------------------
# 1. Cloud-neutral base adapter contract
# ---------------------------------------------------------------------------
def test_base_adapter_is_cloud_neutral_for_fourth_cloud(monkeypatch):
    class DummyCloudAdapter(CloudAdapter):
        cloud = "custom"
        primary_method = "X01"
        role_credential_kind = "custom_role"

    base = CloudAdapter()
    assert base.cloud == "generic"
    assert base.primary_method == "R01"
    assert adapter_for("unknown-cloud").cloud == "azure"

    monkeypatch.setitem(cloud_adapters._REGISTRY, "custom", DummyCloudAdapter())
    assert adapter_for("custom").cloud == "custom"
    assert any(a.cloud == "custom" for a in all_adapters())

    # Include Azure-shaped arm_data & raw_evidence to prove base.py ignores Azure fields.
    azure_noise_arm: dict[str, Any] = {
        "nsgs": [
            {
                "id": "nsg-1",
                "name": "nsg-1",
                "resource_group": "scope-1",
                "allows_internet_outbound_443": True,
                "open_inbound_any_ports": ["22", "443"],
                "custom_outbound_deny_rules": ["deny-443"],
            }
        ],
        "private_endpoints": [
            {"id": "pe-1", "name": "pe-1", "target_resource_ids": ["custom://t1/model-svc"]}
        ],
    }

    native_wl = DiscoveredWorkload(
        id="custom-model-svc",
        name="custom-model-svc",
        cloud="custom",
        resource_id="custom://t1/model-svc",
        resource_type="custom.ai/modelEndpoint",
        location="eu-west-1",
        workload_kind="NATIVE_MODEL_SERVICE",
        models=["custom-llm-1"],
        network_egress_hosts=["api.openai.com"],
        discovery_sources=["Custom Control Plane"],
        raw_evidence={"arm_account": {"public_network_access": "Enabled", "fqdn": "custom.example.com"}},
    )
    app_wl = DiscoveredWorkload(
        id="custom-agent",
        name="custom-agent",
        cloud="custom",
        resource_id="custom://t1/agent-1",
        resource_type="custom.compute/service",
        location="eu-west-1",
        workload_kind="DECLARED_AGENT",
        is_agent=True,
        models=["custom-llm-1"],
        discovery_sources=["Custom Control Plane"],
        managed_identity_roles=[
            RoleAssignmentInfo(
                role_name="CustomAIReader",
                role_guid="role-1",
                scope="custom://t1",
                is_privileged=False,
            )
        ],
    )

    cfg = _minimal_cfg("tenant-custom", "scope-custom", "eu-west-1")
    summary = build_posture_summary(
        cfg,
        build_identity_verification({"account_id": "tenant-custom"}),
        [native_wl, app_wl],
        arm_data=azure_noise_arm,
    )
    assets = {a.name: a for a in normalize_posture(summary, arm_data=azure_noise_arm)}

    native = assets["custom-model-svc"]
    app = assets["custom-agent"]

    assert native.cloud == "custom" and native.platform == "custom"
    # Base exposure() is strictly cloud-neutral (NATIVE_MODEL_SERVICE -> managed_service, else public_endpoint)
    assert native.exposure == "managed_service"
    assert app.exposure == "public_endpoint"

    # Zero Azure NSG leakage and zero Azure arm_deployment leakage
    for asset in (native, app):
        assert asset.network_placement["nsg_allows_internet_outbound_443"] is None
        assert asset.network_placement["nsg_open_inbound_any_ports"] == []
        assert asset.network_placement["nsg_custom_outbound_deny_rules"] == []
        assert all(m.deployment_source == "runtime_telemetry" for m in asset.models)
        assert asset.collected_by == ["X01"]
        for group, ev in asset.field_evidence.items():
            assert ev.collected_by == ["X01"], (asset.name, group, ev.collected_by)
            assert "R01" not in ev.collected_by

    assert any(c["kind"] == "custom_role" for c in app.credential_refs)
    assert not any(c["kind"] == "managed_identity_role" for c in app.credential_refs)

    # Observability and Passport v2 run cleanly for the 4th cloud
    obs_native = workload_observability(native, summary)
    obs_app = workload_observability(app, summary)
    assert [s.signal for s in obs_native.signals] == list(SIGNALS)
    native_states = {s.signal: s.state for s in obs_native.signals}
    app_states = {s.signal: s.state for s in obs_app.signals}
    assert native_states["network_flow"] == "not_applicable" and native_states["dns"] == "not_applicable"
    assert app_states["audit"] == "unknown" and app_states["application_telemetry"] == "silent"

    passports = build_passports(summary, list(assets.values()))
    assert len(passports) == 2
    for p in passports:
        assert p.schema_version == "2"
        assert list(p.cloud_specific) == ["custom"]
        assert p.asset_id.startswith("custom:")


# ---------------------------------------------------------------------------
# 2. Dual-GCP pipeline unification (multi-cloud collectors/gcp/* + single-project gcp_correlator)
# ---------------------------------------------------------------------------
def test_gcp_dual_pipelines_unify_through_gcp_adapter(tmp_path):
    pid = "proj-unify-01"

    # Pipeline A: multi-cloud collectors/gcp/* via analyzer.correlator.correlate_gcp_inventory
    gcp_data = {
        "project_ids": [pid],
        "serverless": {
            "cloud_run_services": [
                {
                    "id": f"projects/{pid}/locations/us-central1/services/agent-no-trace",
                    "name": "agent-no-trace",
                    "project_id": pid,
                    "location": "us-central1",
                    "has_ai_package_hint": True,
                    "labels": {"owner": "ml", "agent": "true"},
                    "service_account": f"sa@{pid}.iam.gserviceaccount.com",
                    "allow_unauthenticated": True,
                    "public_invokers": ["allUsers"],
                    "ingress": "INGRESS_TRAFFIC_ALL",
                    "env_var_names": ["OPENAI_API_KEY", "SECRET_BACKED_KEY"],
                    "secret_ref_env_names": ["SECRET_BACKED_KEY"],
                    "vpc_subnetworks": [],
                },
                {
                    "id": f"projects/{pid}/locations/us-central1/services/agent-with-trace",
                    "name": "agent-with-trace",
                    "project_id": pid,
                    "location": "us-central1",
                    "has_ai_package_hint": True,
                    "labels": {"owner": "ml", "agent": "true"},
                    "service_account": f"sa@{pid}.iam.gserviceaccount.com",
                    "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY",
                    "env_var_names": ["GEMINI_API_KEY"],
                    "secret_ref_env_names": ["GEMINI_API_KEY"],
                    "vpc_subnetworks": ["snet-a"],
                },
            ]
        },
        "logs": {
            "otel_traces_by_workload": {
                "agent-with-trace": [_sample_trace("search_docs").model_dump()],
            }
        },
    }
    cfg_a = _minimal_cfg(pid, pid, "us-central1")
    wls_a = correlate_gcp_multicloud(gcp_data)
    summary_a = build_posture_summary(
        cfg_a, build_identity_verification({"account_id": pid}), wls_a, gcp_data=gcp_data
    )
    assets_a = {a.name: a for a in normalize_posture(summary_a)}

    no_tr = assets_a["agent-no-trace"]
    with_tr = assets_a["agent-with-trace"]
    assert "G01" in no_tr.collected_by and "R03" not in no_tr.collected_by
    assert "O02" not in no_tr.collected_by
    assert "O02" in with_tr.collected_by
    assert {s["signal"]: s["state"] for s in no_tr.observability["signals"]}["application_telemetry"] == "silent"
    assert {s["signal"]: s["state"] for s in with_tr.observability["signals"]}["application_telemetry"] == "on"
    assert no_tr.embedded_secret_locations == ["gcp_env:OPENAI_API_KEY"]
    assert with_tr.embedded_secret_locations == []
    assert any(c["kind"] == "gcp_secret_manager_ref" and c["env_name"] == "GEMINI_API_KEY" for c in with_tr.credential_refs)
    assert no_tr.network_placement["nsg_allows_internet_outbound_443"] is None
    for a in assets_a.values():
        for group, ev in a.field_evidence.items():
            assert "R01" not in ev.collected_by, (a.name, group, ev.collected_by)
    caps_a = build_capabilities_report(summary_a)
    method_ids_a = {m["code"] for m in caps_a.supported_methods}
    assert {"G01", "G02", "G03", "G04", "G05", "G06"} <= method_ids_a

    # Pipeline B: single-project gcp_correlator.correlate_gcp_inventory
    cp_b: dict[str, Any] = {
        "project_id": pid,
        "data_stores": [
            {
                "id": f"projects/{pid}/locations/global/collections/default_collection/dataStores/ds-linked",
                "name": "ds-linked",
                "display_name": "Linked Policies Store",
            }
        ],
        "vertex_endpoints": [
            {
                "id": f"projects/{pid}/locations/us-central1/endpoints/ep-kb",
                "name": "ep-kb",
                "project_id": pid,
                "location": "us-central1",
                "logging_enabled": True,
                "deployed_models": [{"display_name": "gemini-2.5-flash"}],
            }
        ],
        "vertex_reasoning_engines": [
            {
                "id": f"projects/{pid}/locations/us-central1/reasoningEngines/re-silent",
                "name": "re-silent",
                "project_id": pid,
                "location": "us-central1",
                "agent_framework": "langgraph",
                "service_account": f"sa-re@{pid}.iam.gserviceaccount.com",
            },
            {
                "id": f"projects/{pid}/locations/us-central1/reasoningEngines/re-traced",
                "name": "re-traced",
                "project_id": pid,
                "location": "us-central1",
                "agent_framework": "adk",
                "service_account": f"sa-re@{pid}.iam.gserviceaccount.com",
            },
        ],
        "discovery_engines": [
            {
                "id": f"projects/{pid}/locations/global/collections/default_collection/engines/eng-linked",
                "name": "eng-linked",
                "project_id": pid,
                "location": "global",
                "agent_gateway": "https://agw.example.internal/mcp",
                "data_store_ids": ["ds-linked"],
            },
            {
                "id": f"projects/{pid}/locations/global/collections/default_collection/engines/eng-fallback-ds",
                "name": "eng-fallback-ds",
                "project_id": pid,
                "location": "global",
                "data_store_ids": ["ds-unindexed-id"],
            },
        ],
        "cloud_run_services": [
            {
                "id": f"projects/{pid}/locations/us-central1/services/cr-plain-env",
                "name": "cr-plain-env",
                "project_id": pid,
                "location": "us-central1",
                "service_account": f"sa-cr@{pid}.iam.gserviceaccount.com",
                "env_var_names": ["OPENAI_API_KEY", "SM_API_KEY"],
                "secret_ref_env_names": ["SM_API_KEY"],
                "inline_secret_env_names": ["OPENAI_API_KEY", "SM_API_KEY"],
                "allow_unauthenticated": True,
            }
        ],
        "cai_resources": [
            {
                "name": f"//artifactregistry.googleapis.com/projects/{pid}/locations/us-central1/repositories/ml/dockerImages/vllm-server@sha256:abc",
                "assetType": "artifactregistry.googleapis.com/DockerImage",
                "displayName": "vllm-server",
                "location": "us-central1",
            },
            {
                "name": f"//bigquery.googleapis.com/projects/{pid}/datasets/ds1/models/churn-bqml",
                "assetType": "bigquery.googleapis.com/Model",
                "displayName": "churn-bqml",
                "location": "us",
            },
            {
                "name": f"//aiplatform.googleapis.com/projects/{pid}/locations/us-central1/indexes/kb-index",
                "assetType": "aiplatform.googleapis.com/Index",
                "displayName": "kb-index",
                "location": "us-central1",
            },
        ],
    }
    app_logs_b = {"traces_by_workload": {"re-traced": [_sample_trace("query_kb")]}}
    wls_b = correlate_gcp_single_project(cp_b, app_logs_b, {})
    assert wls_b and all(w.cloud == "gcp" for w in wls_b)

    summary_b = build_posture_summary(
        cfg_a, build_identity_verification({"account_id": pid}), wls_b, arm_data=cp_b
    )
    assets_b = {a.name: a for a in normalize_posture(summary_b, arm_data=cp_b, platform="gcp", root_dir=tmp_path)}

    # R03 strict gating: Artifact Registry DockerImage gets R03; Cloud Run without container_images does not
    assert "R03" in assets_b["vllm-server"].collected_by
    assert "R03" not in assets_b["cr-plain-env"].collected_by

    # O02 strict trace gating on agents
    assert "O02" not in assets_b["re-silent"].collected_by
    assert "O02" in assets_b["re-traced"].collected_by
    assert {s["signal"]: s["state"] for s in assets_b["re-silent"].observability["signals"]}["application_telemetry"] == "silent"
    assert {s["signal"]: s["state"] for s in assets_b["re-traced"].observability["signals"]}["application_telemetry"] == "on"

    # extend_mcp_and_knowledge across all 5 sources
    assert any(m.transport == "agent_gateway" for m in assets_b["eng-linked"].mcp_servers)
    assert any(k.kind == "gcp_discovery_datastore" and k.name == "ds-linked" for k in assets_b["eng-linked"].knowledge_sources)
    assert any(k.kind == "gcp_discovery_datastore" and k.name == "ds-unindexed-id" for k in assets_b["eng-fallback-ds"].knowledge_sources)
    assert any(k.kind == "vertex_knowledge_asset" and k.name == "kb-index" for k in assets_b["ep-kb"].knowledge_sources)
    assert any(k.kind == "bigquery_ml_model" and k.name == "churn-bqml" for k in assets_b["churn-bqml"].knowledge_sources)

    # Secret Manager ref exclusion, NSG=None, zero R01 in field_evidence
    assert assets_b["cr-plain-env"].embedded_secret_locations == ["gcp_env:OPENAI_API_KEY"]
    for a in assets_b.values():
        assert a.cloud == "gcp" and a.platform == "gcp"
        assert a.network_placement["nsg_allows_internet_outbound_443"] is None
        for group, ev in a.field_evidence.items():
            assert "R01" not in ev.collected_by, (a.name, group, ev.collected_by)

    caps_b = build_capabilities_report(summary_b, arm_data=cp_b, platform="gcp")
    method_ids_b = {m["code"] for m in caps_b.supported_methods}
    assert {"G01", "G02", "G03", "G04", "G05", "G06"} <= method_ids_b


# ---------------------------------------------------------------------------
# 3. AWS adapter parity (secrets, tightened exposure, A01-A06, honest evidence)
# ---------------------------------------------------------------------------
def test_aws_demo_parity_methods_roles_nsg_and_evidence():
    summary = g.aws_summary()
    assets = {a.name: a for a in normalize_posture(summary)}
    assert len(assets) == 5

    for a in assets.values():
        assert a.cloud == "aws" and a.platform == "aws"
        assert a.network_placement["nsg_allows_internet_outbound_443"] is None
        assert a.network_placement["nsg_open_inbound_any_ports"] == []
        assert a.network_placement["nsg_custom_outbound_deny_rules"] == []
        assert "A01" in a.collected_by
        assert "R01" not in a.collected_by and "R03" not in a.collected_by
        for group, ev in a.field_evidence.items():
            assert ev.collected_by, (a.name, group)
            assert "R01" not in ev.collected_by and "R03" not in ev.collected_by, (a.name, group, ev.collected_by)
        assert not any(c["kind"] == "managed_identity_role" for c in a.credential_refs)

    assert any(c["kind"] == "aws_iam_role" for c in assets["claims-triage-agent"].credential_refs)
    # Trace-less Bedrock agent omits O02 so application_telemetry stays "silent"
    assert "O02" not in assets["hr-helper-agent"].collected_by
    assert {s["signal"]: s["state"] for s in assets["hr-helper-agent"].observability["signals"]}["application_telemetry"] == "silent"
    assert "O02" in assets["claims-triage-agent"].collected_by
    assert {s["signal"]: s["state"] for s in assets["claims-triage-agent"].observability["signals"]}["application_telemetry"] == "on"

    # Honest weak/incomplete classification evidence on network-only shadow workload
    proxy_ev = assets["proxy-llm-fn"].classification_evidence
    assert proxy_ev["strength"] == "weak"
    assert proxy_ev["telemetry_incomplete"] is True
    assert any(s["signal"] == "network_ai_destination" for s in proxy_ev["signals"])

    caps = build_capabilities_report(summary)
    method_ids = {m["code"] for m in caps.supported_methods}
    assert {"A01", "A02", "A03", "A04", "A05", "A06"} <= method_ids


def test_aws_secret_ref_exclusion_and_tightened_exposure():
    acct = "123456789012"
    cfg = _minimal_cfg(acct, acct, "us-east-1")

    def _aws_wl(name: str, kind: str, aws_res: dict[str, Any], raw_extra: dict[str, Any] | None = None) -> DiscoveredWorkload:
        raw: dict[str, Any] = {"project_id": acct, "aws_resource": aws_res}
        if raw_extra:
            raw.update(raw_extra)
        return DiscoveredWorkload(
            id=f"aws-{name}",
            name=name,
            cloud="aws",
            resource_id=f"arn:aws:lambda:us-east-1:{acct}:function:{name}",
            resource_type="AWS::Lambda::Function",
            location="us-east-1",
            workload_kind=kind,
            discovery_sources=["AWS Control Plane"],
            raw_evidence=raw,
        )

    workloads = [
        _aws_wl(
            "lambda-secrets",
            "LLM_APP",
            {
                "vpc_id": "vpc-priv",
                "subnet_ids": ["subnet-priv-1"],
                "env_var_names": ["OPENAI_API_KEY", "GROQ_API_KEY", "OPENAI_API_KEY_ARN", "LLM_SECRET_PARAM"],
                "secret_ref_env_names": ["OPENAI_API_KEY"],
            },
            {"iac_status": "managed"},
        ),
        _aws_wl(
            "ecs-secrets",
            "LLM_APP",
            {
                "vpc_id": "vpc-priv",
                "subnet_ids": ["subnet-priv-2"],
                "containers": [
                    {
                        "name": "worker",
                        "secret_names": ["ANTHROPIC_API_KEY"],
                        "env_var_names": ["ANTHROPIC_API_KEY", "MISTRAL_API_KEY", "MISTRAL_API_KEY_NAME"],
                    }
                ],
            },
        ),
        _aws_wl("pub-ip-meta", "LLM_APP", {"vpc_id": "vpc-1", "public_ip": "54.1.2.3"}),
        _aws_wl(
            "pub-ip-eni",
            "LLM_APP",
            {"vpc_id": "vpc-1", "subnet_ids": ["subnet-1"]},
            {"enis": [{"eni_id": "eni-1", "private_ip": "10.0.1.5", "public_ip": "54.1.2.4"}]},
        ),
        _aws_wl("ecs-assign-pub", "LLM_APP", {"vpc_id": "vpc-1", "assign_public_ip": "ENABLED"}),
        _aws_wl("igw-meta", "LLM_APP", {"vpc_id": "vpc-1", "has_igw_route": True}),
        _aws_wl(
            "igw-eni",
            "LLM_APP",
            {"vpc_id": "vpc-1", "subnet_ids": ["subnet-1"]},
            {"enis": [{"eni_id": "eni-2", "private_ip": "10.0.1.6", "has_igw_route": True}]},
        ),
        _aws_wl("agentcore-public", "DECLARED_AGENT", {"vpc_id": "vpc-1", "network_mode": "PUBLIC"}),
        _aws_wl("public-subnet", "LLM_APP", {"vpc_id": "vpc-1", "is_public_subnet": True}),
        _aws_wl("native-bedrock", "NATIVE_MODEL_SERVICE", {"foundation_model": "anthropic.claude-3-5-sonnet"}),
    ]

    summary = build_posture_summary(
        cfg, build_identity_verification({"account_id": acct}), workloads
    )
    assets = {a.name: a for a in normalize_posture(summary)}

    # Lambda secret ref exclusion + pointer suffix exclusion + A06 IaC provenance
    lam = assets["lambda-secrets"]
    assert lam.exposure == "internal_vnet"
    assert lam.embedded_secret_flag is True
    assert lam.embedded_secret_locations == ["aws_env:GROQ_API_KEY"]
    assert any(c["kind"] == "aws_secret_manager_ref" and c["env_name"] == "OPENAI_API_KEY" for c in lam.credential_refs)
    assert not any(c["kind"] == "aws_env_var_name" and c["env_name"] == "OPENAI_API_KEY" for c in lam.credential_refs)
    assert "A06" in lam.collected_by
    assert "A06" in lam.field_evidence["iac_source"].collected_by

    # ECS container secret_names exclusion + inline container env detection
    ecs = assets["ecs-secrets"]
    assert ecs.exposure == "internal_vnet"
    assert ecs.embedded_secret_flag is True
    assert ecs.embedded_secret_locations == ["aws_env:MISTRAL_API_KEY"]
    assert any(c["kind"] == "aws_secret_manager_ref" and c["env_name"] == "ANTHROPIC_API_KEY" for c in ecs.credential_refs)
    assert all(c.get("value_read") is False for c in ecs.credential_refs if c["kind"] in ("aws_secret_manager_ref", "aws_env_var_name"))

    # Tightened public_endpoint exposure signals vs managed_service
    for pub_name in ("pub-ip-meta", "pub-ip-eni", "ecs-assign-pub", "igw-meta", "igw-eni", "agentcore-public", "public-subnet"):
        assert assets[pub_name].exposure == "public_endpoint", pub_name
    assert assets["native-bedrock"].exposure == "managed_service"


# ---------------------------------------------------------------------------
# 4. Azure adapter parity (exposure, RG isolation, guardrails, UPN owner, evidence)
# ---------------------------------------------------------------------------
def test_azure_adapter_parity_scoping_guardrails_owner_and_evidence(sample_config, sample_identity):
    sub = sample_config.subscription_id
    rg_a, rg_b = "rg-ai-a", "rg-ai-b"
    arm_data: dict[str, Any] = {
        "ai_accounts": [
            {
                "id": f"/subscriptions/{sub}/resourceGroups/{rg_a}/providers/Microsoft.CognitiveServices/accounts/aoai-public",
                "name": "aoai-public",
                "type": "microsoft.cognitiveservices/accounts",
                "location": "eastus2",
                "endpoint": "https://aoai-public.openai.azure.com/",
                "public_network_access": "Enabled",
                "private_endpoint_connections": [],
                "disable_local_auth": False,
                "diagnostic_settings_enabled": True,
                "deployments": [{"name": "gpt-41", "model_name": "gpt-4.1-mini", "rai_policy": "Custom-Strict"}],
                # Unattached built-in catalog policies must NEVER leak onto guardrails_attached
                "rai_policies": ["Microsoft.Default", "Microsoft.DefaultV2", "Custom-Strict"],
                "tags": {},
            },
            {
                "id": f"/subscriptions/{sub}/resourceGroups/{rg_a}/providers/Microsoft.CognitiveServices/accounts/aoai-private",
                "name": "aoai-private",
                "type": "microsoft.cognitiveservices/accounts",
                "location": "eastus2",
                "endpoint": "https://aoai-private.openai.azure.com/",
                "public_network_access": "Disabled",
                "private_endpoint_connections": [{"id": "pe-1", "name": "pe-1", "status": "Approved"}],
                "disable_local_auth": True,
                "diagnostic_settings_enabled": True,
                "deployments": [],
                "rai_policies": ["Microsoft.Default"],
                "tags": {},
            },
        ],
        "compute_apps": [
            {
                "id": f"/subscriptions/{sub}/resourceGroups/{rg_a}/providers/Microsoft.App/containerApps/ca-rg-a",
                "name": "ca-rg-a",
                "type": "microsoft.app/containerapps",
                "location": "eastus2",
                "resource_group": rg_a,
                "fqdn": "ca-rg-a.azurecontainerapps.io",
                "env_var_names": ["APIM_GATEWAY_URL", "AZURE_SEARCH_ENDPOINT"],
                "created_by": "alice@example.com",
                "tags": {"owner": "alice", "workload": "rag-a"},
                "roles": [],
            },
            {
                "id": f"/subscriptions/{sub}/resourceGroups/{rg_b}/providers/Microsoft.App/containerApps/ca-rg-b",
                "name": "ca-rg-b",
                "type": "microsoft.app/containerapps",
                "location": "eastus2",
                "resource_group": rg_b,
                "fqdn": "ca-rg-b.azurecontainerapps.io",
                "env_var_names": ["APIM_GATEWAY_URL", "AZURE_SEARCH_ENDPOINT"],
                "tags": {"owner": "bob", "workload": "rag-b"},
                "roles": [],
            },
        ],
        "search_services": [
            {
                "id": f"/subscriptions/{sub}/resourceGroups/{rg_a}/providers/Microsoft.Search/searchServices/srch-a",
                "name": "srch-a",
                "resource_group": rg_a,
            }
        ],
        "apim_gateways": [
            {
                "id": f"/subscriptions/{sub}/resourceGroups/{rg_a}/providers/Microsoft.ApiManagement/service/apim-a",
                "name": "apim-a",
                "resource_group": rg_a,
                "gateway_url": "https://apim-a.azure-api.net/mcp",
                "ai_routes_detected": True,
                "ai_gateway_controls": {
                    "token_limit_enabled": True,
                    "rate_limit_enabled": True,
                },
            }
        ],
    }

    workloads = correlate_ai_inventory(
        arm_data,
        {"traces_by_workload": {}, "shadow_http_hits": {}, "console_ai_hits": {}},
        {"egress_by_workload": {}, "nta_flows": []},
    )
    # Give ca-rg-a egress to aoai-public to test inherited deployment guardrails
    for w in workloads:
        if w.name == "ca-rg-a":
            w.network_egress_hosts = ["aoai-public.openai.azure.com"]
            w.models = ["gpt-4.1-mini"]

    summary = build_posture_summary(sample_config, sample_identity, workloads, arm_data=arm_data)
    assets = {a.name: a for a in normalize_posture(summary, arm_data=arm_data)}

    # Exposure
    assert assets["aoai-public"].exposure == "public_endpoint"
    assert assets["aoai-private"].exposure == "managed_service"

    # Guardrails: attached deployment only (no unattached catalog), inherited by caller, plus APIM
    assert [gr["name"] for gr in assets["aoai-public"].guardrails_attached] == ["Custom-Strict"]
    assert assets["aoai-private"].guardrails_attached == []
    ca_a_guards = {(gr["type"], gr["name"]) for gr in assets["ca-rg-a"].guardrails_attached}
    assert ("azure_rai_policy", "Custom-Strict") in ca_a_guards
    assert ("apim_ai_gateway", "apim-a:llm-token-limit") in ca_a_guards
    assert ("apim_ai_gateway", "apim-a:rate-limit") in ca_a_guards

    # RG-scoped APIM & Search isolation
    assert any(m.transport == "apim_gateway" for m in assets["ca-rg-a"].mcp_servers)
    assert any(k.kind == "azure_ai_search" and k.name == "srch-a" for k in assets["ca-rg-a"].knowledge_sources)
    assert assets["ca-rg-b"].mcp_servers == []
    assert assets["ca-rg-b"].knowledge_sources == []
    assert assets["ca-rg-b"].guardrails_attached == []

    # Canonical owner UPN resolution (unambiguous resolves; ambiguous does not)
    assert assets["ca-rg-a"].owner == "alice@example.com"
    assert _canonical_owner("alice", _collect_known_upns(arm_data, [])) == ("alice@example.com", "alias_resolved")
    ambig = _collect_known_upns({"x": [{"created_by": "dev@a.com"}, {"created_by": "dev@b.com"}]}, [])
    assert ambig == {}
    assert _canonical_owner("dev", ambig) == ("dev", "unresolved")

    # Structured Azure classification_evidence on demo posture (confirmed agent vs weak shadow bot)
    demo_assets = {a.name: a for a in normalize_posture(g.azure_summary())}
    crew_ev = demo_assets["ca-ops-triage-crew"].classification_evidence
    assert crew_ev["classification"] == "confirmed_ai_agent"
    assert crew_ev["strength"] == "strong"
    assert crew_ev["telemetry_incomplete"] is False
    assert crew_ev["signals"] and all({"signal", "strength", "source", "summary"} <= set(s) for s in crew_ev["signals"])

    stealth_ev = demo_assets["ca-stealth-shadow-bot"].classification_evidence
    assert stealth_ev["classification"] == "suspected_ai_application"
    assert stealth_ev["strength"] == "weak"
    assert stealth_ev["telemetry_incomplete"] is True
    assert stealth_ev["signals"]


# ---------------------------------------------------------------------------
# 5. _RecordPart dual-access (dict + attribute) & exact JSON Schema lock
# ---------------------------------------------------------------------------
def test_record_part_dual_access_and_schema_sync():
    on_disk = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert on_disk == CommonAssetRecord.model_json_schema()

    from test_harmonisation_adapters import _gcp_summary

    for cloud_name, summary in (
        ("azure", g.azure_summary()),
        ("aws", g.aws_summary()),
        ("gcp", _gcp_summary()),
    ):
        assets = normalize_posture(summary)
        assert assets, cloud_name
        for a in assets:
            # Dual access on nested _RecordPart objects
            assert a.network_placement["egress_hosts"] == a.network_placement.egress_hosts
            assert a.network_placement["nsg_allows_internet_outbound_443"] == a.network_placement.nsg_allows_internet_outbound_443
            assert a.invocation_logging["sources"] == a.invocation_logging.sources
            assert a.iac_source["iac_matched"] == a.iac_source.iac_matched
            assert a.change_event["has_drift"] == a.change_event.has_drift
            if a.models:
                assert a.models[0]["name"] == a.models[0].name
            if a.credential_refs:
                assert a.credential_refs[0]["kind"] == a.credential_refs[0].kind
            # Full Pydantic round-trip validation
            validated = CommonAssetRecord.model_validate(a.model_dump())
            assert validated.asset_id == a.asset_id and validated.cloud == cloud_name


# ---------------------------------------------------------------------------
# 6. Import boundary: cloud_adapters/* must never import normalizer or observability
# ---------------------------------------------------------------------------
def test_cloud_adapters_have_no_circular_imports():
    adapter_files = sorted(ADAPTERS_DIR.glob("*.py"))
    assert adapter_files
    forbidden_roots = {"normalizer", "observability"}
    for path in adapter_files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    parts = set(alias.name.split("."))
                    assert not (parts & forbidden_roots), f"{path.name} imports forbidden module {alias.name}"
            elif isinstance(node, ast.ImportFrom):
                mod_parts = set((node.module or "").split("."))
                assert not (mod_parts & forbidden_roots), f"{path.name} imports from forbidden module {node.module}"
                for alias in node.names:
                    assert alias.name not in forbidden_roots, f"{path.name} imports forbidden symbol {alias.name}"
