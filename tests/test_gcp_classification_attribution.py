"""GCP evidence-graded classification, permission-based detection, audit evidence, and flow->workload attribution (mocked data)."""
from __future__ import annotations

from analyzer.benchmark_engine import build_posture_summary
from analyzer.correlator import correlate_gcp_inventory
from collectors.aws.confidence import Classification
from collectors.aws.identity import build_identity_verification
from collectors.gcp.classification import build_sa_ai_roles, classify_gcp_serverless
from collectors.gcp.flow_attribution import attribute_flows
from config import ConnectorConfig

PID = "arctic-welder-517806-b8"
SA1, SA2 = f"agent-a@{PID}.iam.gserviceaccount.com", f"plain@{PID}.iam.gserviceaccount.com"
POLICIES = {PID: {"bindings": [
    {"role": "roles/aiplatform.user", "members": [f"serviceAccount:{SA1}", "user:someone@example.com"]},
    {"role": "roles/storage.objectViewer", "members": [f"serviceAccount:{SA2}"]},
]}}
SUBNETS = [{"name": "snet-a", "project_id": PID, "ip_cidr_range": "10.1.0.0/24"}, {"name": "snet-shared", "project_id": PID, "ip_cidr_range": "10.2.0.0/24"}]


def svc(name, sa, subnets=(), **kw):
    return {"id": f"projects/{PID}/locations/us-central1/services/{name}", "name": name, "project_id": PID, "location": "us-central1",
            "service_account": sa, "vpc_subnetworks": list(subnets), "labels": {}, "env_var_names": [], "ai_env_hints": [], **kw}


def flow(src, dst="142.250.1.1"):
    return {"project_id": PID, "src_ip": src, "dst_ip": dst, "dst_port": 443, "tls_sni": "api.openai.com", "is_external_ai": True, "bytes_tx": 10}


def test_role_names_only_and_service_accounts_only():
    roles = build_sa_ai_roles(POLICIES)
    assert roles == {SA1: ["roles/aiplatform.user"]}  # users and non-AI roles excluded


def test_flow_attribution_single_shared_and_connector():
    serverless = [svc("alpha", SA1, ["snet-a"]), svc("b1", SA2, ["snet-shared"]), svc("b2", SA2, ["snet-shared"]), svc("viaconn", SA2, vpc_connector="projects/p/locations/l/connectors/c")]
    res = attribute_flows([flow("10.1.0.7"), flow("10.2.0.9"), flow("192.168.1.1"), flow("bad")], SUBNETS, serverless)
    a = res["attributed_by_workload"]
    assert list(a) == ["alpha"] and a["alpha"][0]["mapping_confidence"] == 0.75 < 1.0
    assert res["ambiguous"][0]["candidates"] == ["b1", "b2"] and res["ambiguous"][0]["mapping_confidence"] == 0.30
    assert res["unattributed_count"] == 2 and res["connector_only_workloads"] == ["viaconn"]


def test_classification_grades_evidence_and_unknown_when_telemetry_incomplete():
    # permission only -> MODERATE -> suspected, capped, never confirmed
    cls, ev = classify_gcp_serverless(svc("alpha", SA1), workload_id="alpha", traces=[], flows=[], console_hits=[], sa_ai_roles=build_sa_ai_roles(POLICIES),
                                      audit_events=[], data_access_map={"aiplatform.googleapis.com": True}, logs_partial=[])
    assert cls.classification == Classification.SUSPECTED_AI_APPLICATION and cls.confidence <= 0.65 and [e.signal_type for e in ev] == ["iam_ai_permissions"]
    # audit-proven invocation by the workload's own SA -> STRONG -> confirmed, not agentic
    audit = [{"principal_email": SA1, "service_name": "aiplatform.googleapis.com", "method_name": "google.cloud.aiplatform.v1.PredictionService.GenerateContent"}]
    lone, _ = classify_gcp_serverless(svc("alpha", SA1), workload_id="alpha", traces=[], flows=[], console_hits=[], sa_ai_roles={}, audit_events=audit,
                                      data_access_map={"aiplatform.googleapis.com": True}, logs_partial=[])
    assert lone.classification == Classification.SUSPECTED_AI_APPLICATION and lone.confidence == 0.68  # one source is not enough to confirm
    cls2, _ = classify_gcp_serverless(svc("alpha", SA1), workload_id="alpha", traces=[], flows=[], console_hits=[], sa_ai_roles=build_sa_ai_roles(POLICIES), audit_events=audit,
                                      data_access_map={"aiplatform.googleapis.com": True}, logs_partial=[])
    assert cls2.classification == Classification.CONFIRMED_AI_APPLICATION and not cls2.is_agentic and "gcp_audit" in cls2.evidence_sources
    # a CLIENT of an agent API is not itself an agent
    q = [{"principal_email": SA1, "service_name": "aiplatform.googleapis.com", "method_name": "google.cloud.aiplatform.v1.ReasoningEngineExecutionService.QueryReasoningEngine"}]
    assert not classify_gcp_serverless(svc("alpha", SA1), workload_id="alpha", traces=[], flows=[], console_hits=[], sa_ai_roles={}, audit_events=q,
                                       data_access_map={"aiplatform.googleapis.com": True}, logs_partial=[])[0].is_agentic
    # nothing found + Data Access logs off/audit unreadable => UNKNOWN, never NON_AI
    cls3, _ = classify_gcp_serverless(svc("quiet", SA2), workload_id="quiet", traces=[], flows=[], console_hits=[], sa_ai_roles={}, audit_events=[],
                                      data_access_map={}, logs_partial=["logs_miner:gcp.logs_miner.audit_logs"])
    assert cls3.classification == Classification.UNKNOWN
    # a different principal's audit events are not this workload's evidence
    other = [{**audit[0], "principal_email": SA2}]
    assert classify_gcp_serverless(svc("alpha", SA1), workload_id="alpha", traces=[], flows=[], console_hits=[], sa_ai_roles={}, audit_events=other,
                                   data_access_map={"aiplatform.googleapis.com": True}, logs_partial=[])[0].classification == Classification.NON_AI


def test_end_to_end_permission_detection_and_attribution():
    data = {
        "project_ids": [PID], "sa_ai_roles": build_sa_ai_roles(POLICIES),
        "serverless": {"cloud_run_services": [svc("alpha", SA1, ["snet-a"]), svc("plain", SA2, ["snet-a2"])], "cloud_functions": []},
        "network": {"flow_logs_enabled_subnets": SUBNETS, "vpc_flow_events": [flow("10.1.0.7"), flow("10.2.0.9")], "component_states": {}},
        "logs": {"audit_events": [], "data_access_logging_enabled": {"aiplatform.googleapis.com": True}},
    }
    wl = {w.name: w for w in correlate_gcp_inventory(data)}
    assert set(wl) == {"alpha"}  # no AI hint, no traces: found purely by its AI role; "plain" is not AI
    a = wl["alpha"]
    assert a.raw_evidence["classification"]["classification"] == "suspected_ai_application" and not a.is_agent
    assert a.raw_evidence["flow_attribution"] == {"attributed": 1, "mapping_confidence": 0.75}
    assert a.network_flows[0].workload_hint == "alpha" and "VPC / Egress Logs" in a.discovery_sources
    cfg = ConnectorConfig(tenant_id="", client_id="", client_secret="", subscription_id=PID, resource_group=PID, location="us-central1")
    fa = build_posture_summary(cfg, build_identity_verification({"account_id": PID}), list(wl.values()), gcp_data=data).gcp_posture.flow_attribution
    assert fa["attributed_flows"] == 1 and fa["unattributed_flows"] == 1 and fa["attributed_workloads"] == ["alpha"]
