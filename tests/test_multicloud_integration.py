"""Offline unit tests for Multi-Cloud GCP integration, G1-G6 rules, API, and CLI."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

CONNECTOR_DIR = Path(__file__).resolve().parent.parent / "connector"
if str(CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(CONNECTOR_DIR))

import cli  # noqa: E402
import config as connector_config  # noqa: E402
import main as connector_main  # noqa: E402
from analyzer.benchmark_engine import build_posture_summary  # noqa: E402
from analyzer.correlator import correlate_gcp_inventory  # noqa: E402
from history_store import ScanHistoryStore  # noqa: E402
from normalizer import build_capabilities_report, normalize_posture  # noqa: E402


def _sample_gcp_data() -> dict:
    return {
        "cloud": "gcp",
        "project_ids": ["arctic-welder-517806-b8"],
        "org_id": "377724647044",
        "auth": {
            "cloud": "gcp",
            "auth_mode": "wif_entra",
            "credential_type": "workload_identity_federation",
            "reader_sa": "sa-aispm-reader@arctic-welder-517806-b8.iam.gserviceaccount.com",
            "wif_audience": "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/aispm-entra-pool/providers/entra",
            "project_ids": ["arctic-welder-517806-b8"],
            "is_least_privilege_reader": True,
            "zero_write_permissions_verified": True,
            "denied_write_permissions": ["aiplatform.endpoints.create", "run.services.update"],
            "granted_write_permissions": [],
            "user_managed_sa_keys_count": 0,
            "assigned_roles": ["roles/aiplatform.viewer", "roles/cloudasset.viewer"],
            "warning": "",
            "note": "WIF federated via Entra SP with zero SA keys.",
        },
        "assets": [],
        "vertex": {
            "models": [
                {
                    "id": "projects/arctic-welder-517806-b8/locations/us-central1/models/risk-v1",
                    "name": "risk-v1",
                    "project_id": "arctic-welder-517806-b8",
                    "location": "us-central1",
                    "labels": {"owner": "sreejesh", "agent": "risk-v1", "repo": "cloud-connector"},
                }
            ],
            "endpoints": [
                {
                    "id": "projects/arctic-welder-517806-b8/locations/us-central1/endpoints/ep-no-log",
                    "name": "ep-no-log",
                    "project_id": "arctic-welder-517806-b8",
                    "location": "us-central1",
                    "request_response_logging_enabled": False,
                    "deployed_models": ["gemini-2.5-flash"],
                    "service_account": "12345-compute@developer.gserviceaccount.com",
                    "labels": {"owner": "sreejesh", "agent": "ep-no-log", "repo": "cloud-connector"},
                }
            ],
            "deployments": [],
            "jobs_and_pipelines": [],
            "reasoning_engines": [],
        },
        "discovery_engine": {
            "engines": [
                {
                    "id": "projects/arctic-welder-517806-b8/locations/global/engines/ent-search-01",
                    "name": "ent-search-01",
                    "project_id": "arctic-welder-517806-b8",
                    "location": "global",
                    "labels": {"owner": "sreejesh", "agent": "ent-search-01", "repo": "cloud-connector"},
                }
            ],
            "assistants": [],
            "agents": [{"name": "enterprise-assistant", "engine_name": "ent-search-01"}],
            "data_stores": [{"name": "ds-policies"}],
            "usage_audit_logging_enabled": False,
        },
        "serverless": {
            "cloud_run_services": [
                {
                    "id": "projects/arctic-welder-517806-b8/locations/asia-south1/services/run-gemini-support-agent",
                    "name": "run-gemini-support-agent",
                    "project_id": "arctic-welder-517806-b8",
                    "location": "asia-south1",
                    "service_account": "sa-gemini-agent@arctic-welder-517806-b8.iam.gserviceaccount.com",
                    "is_default_compute_sa": False,
                    "allow_unauthenticated": True,
                    "has_cloud_trace_env": True,
                    "ai_env_hints": ["GOOGLE_CLOUD_PROJECT"],
                    "labels": {"owner": "sreejesh", "agent": "gemini-support", "repo": "cloud-connector"},
                },
                {
                    "id": "projects/arctic-welder-517806-b8/locations/asia-south1/services/run-shadow-groq-bot",
                    "name": "run-shadow-groq-bot",
                    "project_id": "arctic-welder-517806-b8",
                    "location": "asia-south1",
                    "service_account": "12345-compute@developer.gserviceaccount.com",
                    "is_default_compute_sa": True,
                    "allow_unauthenticated": True,
                    "has_cloud_trace_env": False,
                    "ai_env_hints": ["GROQ_API_KEY"],
                    "labels": {},
                },
                {
                    "id": "projects/arctic-welder-517806-b8/locations/asia-south1/services/fn-gemini-triage",
                    "name": "fn-gemini-triage",
                    "project_id": "arctic-welder-517806-b8",
                    "location": "asia-south1",
                    "uri": "https://fn-gemini-triage.a.run.app",
                    "vpc_egress": "PRIVATE_RANGES_ONLY",
                    "service_account": "sa-gemini-agent@arctic-welder-517806-b8.iam.gserviceaccount.com",
                    "is_default_compute_sa": False,
                    "allow_unauthenticated": False,
                    "has_cloud_trace_env": True,
                    "ai_env_hints": ["GOOGLE_CLOUD_PROJECT"],
                    "labels": {"owner": "sreejesh", "agent": "fn-gemini-triage", "repo": "cloud-connector", "goog-managed-by": "cloudfunctions"},
                },
            ],
            "cloud_functions": [
                {
                    "id": "projects/arctic-welder-517806-b8/locations/asia-south1/functions/fn-gemini-triage",
                    "name": "fn-gemini-triage",
                    "project_id": "arctic-welder-517806-b8",
                    "location": "asia-south1",
                    "service_account": "sa-gemini-agent@arctic-welder-517806-b8.iam.gserviceaccount.com",
                    "is_default_compute_sa": False,
                    "allow_unauthenticated": False,
                    "has_cloud_trace_env": True,
                    "ai_env_hints": ["GOOGLE_CLOUD_PROJECT"],
                    "labels": {"owner": "sreejesh", "agent": "fn-gemini-triage", "repo": "cloud-connector"},
                }
            ],
            "artifact_registries": [{"name": "aispm-gcp-repo", "ai_package_hints": ["langchain", "openai"]}],
        },
        "ai_services": [
            {
                "id": "projects/arctic-welder-517806-b8/locations/us/processors/docai-proc",
                "name": "docai-proc",
                "kind": "DocumentAI",
                "asset_type": "documentai.googleapis.com/Processor",
                "project_id": "arctic-welder-517806-b8",
                "location": "us",
                "labels": {"owner": "sreejesh", "agent": "docai", "repo": "cloud-connector"},
            }
        ],
        "api_keys": [
            {
                "name": "projects/arctic-welder-517806-b8/locations/global/keys/key-1",
                "uid": "key-uid-1",
                "display_name": "gemini-dev-unrestricted",
                "project_id": "arctic-welder-517806-b8",
                "restrictions_configured": False,
                "unrestricted": True,
                "allows_generative_language": True,
            }
        ],
        "network": {
            "vpcs": [{"name": "vpc-aispm-gcp"}],
            "firewall_rules": [{"name": "allow-egress"}],
            "cloud_nats": [],
            "psc_endpoints": [],
            "flow_logs_enabled_subnets": [{"name": "snet-asia-south1"}],
            "dns_policies": [{"name": "dns-log-policy"}],
            "vpc_flow_events": [],
            "dns_query_events": [{"query": "aiplatform.googleapis.com"}],
        },
        "logs": {
            "audit_events": [
                {"timestamp": "2026-12-15T15:00:00Z", "caller": "reader@example.com", "method": "CreateEndpoint"}
            ],
            "data_access_logging_enabled": {
                "aiplatform.googleapis.com": False,
                "discoveryengine.googleapis.com": True,
            },
            "otel_traces_by_workload": {
                "run-gemini-support-agent": [
                    {
                        "operation_id": "gcp-trace-1",
                        "conversation_id": "conv-1",
                        "span_count": 2,
                        "spans": [
                            {
                                "timestamp": "2026-12-15T15:01:00Z",
                                "operation": "invoke_agent",
                                "agent_name": "GeminiSupportAgent",
                                "model": "gemini-2.5-flash",
                                "provider": "gcp.vertex_ai",
                                "tokens_in": 100,
                                "tokens_out": 50,
                            },
                            {
                                "timestamp": "2026-12-15T15:01:01Z",
                                "operation": "execute_tool",
                                "agent_name": "GeminiSupportAgent",
                                "tool_name": "lookup_order_status",
                            },
                        ],
                    }
                ]
            },
            "egress_by_workload": {
                "run-shadow-groq-bot": [
                    {
                        "timestamp": "2026-12-15T15:02:00Z",
                        "tls_sni": "api.groq.com",
                        "dst_port": 443,
                        "is_external_ai": True,
                        "is_uninstrumented_shadow": True,
                    }
                ]
            },
            "console_ai_hits": {},
        },
        "org_policies": {"status": "available", "policies": [{"constraint": "iam.disableServiceAccountKeyCreation"}]},
        "scc_status": {
            "status": "not_accessible",
            "scope": "project",
            "note": "Security Command Center requires org-level IAM.",
            "findings": [],
        },
        "collector_errors": [],
    }


def test_gcp_correlation_g1_to_g6_rules_and_normalizer(sample_config, sample_identity):
    gcp_data = _sample_gcp_data()
    gcp_workloads = correlate_gcp_inventory(gcp_data)
    summary = build_posture_summary(
        sample_config,
        sample_identity,
        gcp_workloads,
        gcp_data=gcp_data,
        gcp_identity=gcp_data["auth"],
    )

    assert summary.clouds_scanned == ["gcp"]
    assert summary.gcp_posture.enabled is True
    assert summary.gcp_posture.runtime_network.cloud_nats.state == "not_deployed"
    assert summary.gcp_posture.runtime_network.vpc_flow_logs.state == "deployed_no_telemetry"
    assert summary.gcp_posture.runtime_network.cloud_dns_logs.state == "active"
    assert summary.gcp_posture.runtime_network.firewall_rules.state == "configured"
    assert summary.gcp_posture.runtime_network.firewall_rules.deployed_count == 1
    assert summary.gcp_posture.runtime_network.dns_policies.state == "active"
    assert summary.gcp_posture.runtime_network.dns_policies.deployed_count == 1
    assert summary.gcp_posture.scc_status["status"] == "not_accessible"

    # Every DiscoveredWorkload ID must be unique (Gen2 Cloud Function + backing Cloud Run service deduplicated)
    workload_ids = [w.id for w in summary.workloads]
    assert len(workload_ids) == len(set(workload_ids))
    fn_wls = [w for w in summary.workloads if w.id == "fn-gemini-triage"]
    assert len(fn_wls) == 1
    assert fn_wls[0].resource_type == "cloudfunctions.googleapis.com/Function"
    assert fn_wls[0].raw_evidence["gcp_resource"]["backing_cloud_run_id"].endswith("/services/fn-gemini-triage")

    by_id = {w.id: w for w in summary.workloads}
    assert {f.rule_id for f in by_id["gcp-ep-no-log"].findings} >= {
        "G1-VERTEX-LOGGING-OFF",
        "G3-DEFAULT-COMPUTE-SA",
        "G6-MISSING-DATA-ACCESS-LOGS",
    }
    assert {f.rule_id for f in by_id["run-shadow-groq-bot"].findings} >= {
        "G2-UNLABELLED-SHADOW-AI",
        "G3-DEFAULT-COMPUTE-SA",
        "G5-PUBLIC-INVOKER-ALLUSERS",
        "R8-SHADOW-EGRESS",
        "R9-DARK-AI-BLINDSPOT",
    }
    assert "G4-UNRESTRICTED-API-KEY" in {
        f.rule_id for f in by_id["gcp-key-key-uid-1"].findings
    }
    assert "G5-PUBLIC-INVOKER-ALLUSERS" in {
        f.rule_id for f in by_id["run-gemini-support-agent"].findings
    }

    assets = normalize_posture(summary)
    assert all(a.cloud == "gcp" and a.platform == "gcp" for a in assets)
    assert any(a.asset_id.startswith("gcp:arctic-welder-517806-b8:") for a in assets)

    caps = build_capabilities_report(summary)
    assert caps.platform == "multi-cloud"
    assert caps.gcp_identity_posture["auth_mode"] == "wif_entra"
    assert len(caps.gcp_surfaces_covered) >= 5


def test_multicloud_api_and_cli_endpoints(tmp_path, monkeypatch, sample_config, sample_identity):
    monkeypatch.setenv("GCP_PROJECT_IDS", "arctic-welder-517806-b8")
    monkeypatch.setenv("GCP_AUTH_MODE", "wif_entra")
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    monkeypatch.setattr(connector_main.ConnectorConfig, "from_env", classmethod(lambda cls: sample_config))
    monkeypatch.setattr(connector_main, "verify_reader_only_access", lambda _cfg: sample_identity)
    monkeypatch.setattr(
        connector_main,
        "discover_control_plane",
        lambda _cfg: {"workspaces": [], "ai_accounts": [], "compute_apps": []},
    )
    monkeypatch.setattr(connector_main, "mine_application_logs", lambda _c, _w: {})
    monkeypatch.setattr(connector_main, "mine_network_flows", lambda _c, _w, _h: {})

    gcp_data = _sample_gcp_data()
    fake_gcp_mod = SimpleNamespace(
        discover_gcp=lambda _cfg: gcp_data,
        verify_gcp_reader_access=lambda _cfg: gcp_data["auth"],
    )
    monkeypatch.setattr(connector_main, "_load_gcp_collector", lambda: fake_gcp_mod)
    monkeypatch.setattr(connector_main, "_live_posture", None)

    connector_main.app.state.history_store = ScanHistoryStore(db_path=tmp_path / "mc_hist.sqlite3")
    try:
        with TestClient(connector_main.app) as client:
            id_all = client.get("/api/identity?cloud=all")
            assert id_all.status_code == 200
            assert id_all.json()["azure"]["is_least_privilege_reader"] is True
            assert id_all.json()["gcp"]["auth_mode"] == "wif_entra"

            scan_all = client.post("/api/scan?cloud=all")
            assert scan_all.status_code == 200
            body = scan_all.json()
            assert body["clouds_scanned"] == ["azure", "gcp"]
            assert body["gcp_posture"]["enabled"] is True

            surf = client.get("/api/gcp-surface")
            assert surf.status_code == 200
            assert surf.json()["gcp_posture"]["vertex"]["endpoints_count"] == 1
    finally:
        connector_main.app.state.history_store = None

    # CLI verify-identity --cloud gcp and scan --cloud gcp
    rc_id = cli.main(["verify-identity", "--cloud", "gcp", "--json"])
    assert rc_id == 0
    cfg_check = connector_config.GCPConfig.from_env()
    assert cfg_check.project_ids == ("arctic-welder-517806-b8",)


# ---------------------------------------------------------------------------------------------
# AWS integration. Inputs are MOCKED / SYNTHETIC (connector/demo_data/aws_demo_scan.json), never a live account.
# ---------------------------------------------------------------------------------------------
from analyzer.correlator import correlate_aws_inventory  # noqa: E402
from demo_replay import AWS_DEMO_FILE  # noqa: E402


def _aws_data() -> dict:
    return json.loads(AWS_DEMO_FILE.read_text(encoding="utf-8"))


def _aws_summary(sample_config, sample_identity):
    data = _aws_data()
    return build_posture_summary(
        sample_config, sample_identity, correlate_aws_inventory(data), aws_data=data, aws_identity=data["auth"],
    )


def test_aws_correlation_classification_and_unknown_handling(sample_config, sample_identity):
    data = _aws_data()
    wls = {w.name: w for w in correlate_aws_inventory(data)}
    assert all(w.cloud == "aws" for w in wls.values())
    assert wls["claims-triage-agent"].is_agent and wls["claims-triage-agent"].workload_kind == "SINGLE_AGENT"
    assert wls["fraud-llm-endpoint"].workload_kind == "NATIVE_MODEL_SERVICE"
    assert wls["proxy-llm-fn"].workload_kind == "STEALTH_SHADOW_LLM"  # network-only evidence, no app/audit telemetry
    assert "etl-nightly" not in wls  # non_ai is not emitted as an AI workload


def test_aws_rules_a1_to_a14_and_honest_unknowns(sample_config, sample_identity):
    summary = _aws_summary(sample_config, sample_identity)
    fired = {f.rule_id.split("-")[0] for w in summary.workloads for f in w.findings if not f.passed}
    assert {"A1", "A2", "A3", "A4", "A5", "A6", "A9", "A10", "A11", "A12", "A13", "A14"} <= fired
    proxy = next(w for w in summary.workloads if w.name == "proxy-llm-fn")
    assert any(f.rule_id.startswith("A14") for f in proxy.findings), "incomplete telemetry must never yield a clean PASS"
    # Every AWS finding is advisory only and carries framework mappings
    for w in summary.workloads:
        for f in w.findings:
            if f.rule_id.startswith("A") and not f.passed:
                assert f.advisory_only and f.remediation_cli and (f.owasp_llm or f.owasp_agentic)
    assert summary.clouds_scanned == ["aws"] and summary.aws_posture.enabled
    assert summary.aws_posture.classification_counts.get("non_ai") == 1


def test_aws_secret_values_never_in_posture(sample_config, sample_identity):
    blob = _aws_summary(sample_config, sample_identity).model_dump_json()
    assert "SUPERSECRET" not in blob and "AKIA" not in blob


def test_aws_normalizes_to_common_asset_record(sample_config, sample_identity):
    summary = _aws_summary(sample_config, sample_identity)
    records = normalize_posture(summary)
    assert records and all(r.cloud == "aws" and r.platform == "aws" for r in records)
    agent = next(r for r in records if r.name == "claims-triage-agent")
    assert agent.asset_id.startswith("aws:") and agent.tenant_ref == "123456789012"
    assert agent.prompts_ref == "sha256:9f2c1a77d0be4e31"  # hash only; raw prompt text never stored
    assert agent.invocation_logging["bedrock_invocation_logging_enabled"] is False
    hr = next(r for r in records if r.name == "hr-helper-agent")
    assert any(g.get("type") == "bedrock_guardrail" for g in hr.guardrails_attached)
    caps = build_capabilities_report(summary)
    assert "aws" in caps.clouds_supported and caps.aws_surfaces_covered


def test_aws_api_routes_and_cli(tmp_path, monkeypatch, sample_config, sample_identity):
    data = _aws_data()
    monkeypatch.setenv("AWS_REGIONS", "us-east-1")
    monkeypatch.setattr(connector_main.demo_replay, "is_demo_mode", lambda: False)
    monkeypatch.setattr(connector_main.ConnectorConfig, "from_env", classmethod(lambda cls: sample_config))
    fake_aws = SimpleNamespace(discover_aws=lambda _cfg: data, verify_aws_reader_access=lambda _cfg: data["auth"])
    monkeypatch.setattr(connector_main, "_load_aws_collector", lambda: fake_aws)
    monkeypatch.setattr(connector_main, "_live_posture", None)
    connector_main.app.state.history_store = ScanHistoryStore(db_path=tmp_path / "aws_hist.sqlite3")
    try:
        with TestClient(connector_main.app) as client:
            ident = client.get("/api/identity?cloud=aws")
            assert ident.status_code == 200 and ident.json()["account_id"] == "123456789012"
            scan = client.post("/api/scan?cloud=aws")
            assert scan.status_code == 200
            body = scan.json()
            assert body["clouds_scanned"] == ["aws"] and body["aws_posture"]["bedrock"]["agents_count"] == 2
            assert client.get("/api/aws-surface").json()["aws_posture"]["enabled"] is True
            assert client.get("/api/posture?cloud=aws").status_code == 200
    finally:
        connector_main.app.state.history_store = None
    assert cli.main(["verify-identity", "--cloud", "aws", "--json"]) == 0


def test_aws_config_requires_external_id_with_role(monkeypatch):
    import pytest

    monkeypatch.setenv("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/Reader")
    with pytest.raises(ValueError, match="ExternalId"):
        connector_config.AWSConfig.from_env()  # confused-deputy protection: fail closed
    monkeypatch.setenv("AWS_EXTERNAL_ID", "ext-1")
    assert connector_config.AWSConfig.from_env().external_id == "ext-1"
    assert connector_config.is_aws_configured()
