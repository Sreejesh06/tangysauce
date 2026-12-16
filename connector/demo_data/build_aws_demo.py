"""Regenerate `aws_demo_scan.json`, a SYNTHETIC AWS discovery replay (not captured from a live account).

Run from the repo root:  python connector/demo_data/build_aws_demo.py
All account ids, ARNs and IPs are fictitious. Classification is produced by the real confidence engine.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from collectors.aws.aws_discovery import build_workload_candidates, collect_config_evidence  # noqa: E402
from collectors.aws.confidence import (  # noqa: E402
    EvidenceItem, EvidenceSource as S, EvidenceStrength as St, TelemetryCoverage, classify_workload, make_evidence_id,
)

ACCT, R = "123456789012", "us-east-1"
TAGS_OK = {"owner": "claims-platform", "agent": "claims-triage", "repo": "github.com/acme/claims-agent", "team": "claims"}


def lam(name, env, *, vpc="", url_auth=None, tags=None, role=None):
    return {
        "name": name, "arn": f"arn:aws:lambda:{R}:{ACCT}:function:{name}", "region": R, "runtime": "python3.12",
        "role_arn": role or f"arn:aws:iam::{ACCT}:role/{name}-role", "vpc_id": vpc, "subnet_ids": ["subnet-0a1"] if vpc else [],
        "security_group_ids": ["sg-0a1"] if vpc else [], "env_var_names": env, "function_url_auth_type": url_auth,
        "tags": tags or {}, "last_modified": "2026-03-02T10:00:00+00:00",
    }


inv = {
    "lambda": [
        lam("summarizer-fn", ["MODEL_ID", "BEDROCK_REGION", "OPENAI_API_KEY"], vpc="vpc-0abc", url_auth="NONE",
            tags={"owner": "docs-team"}, role=f"arn:aws:iam::{ACCT}:role/summarizer-role"),
        lam("etl-nightly", ["TABLE_NAME", "BUCKET_NAME"], vpc="vpc-0abc", tags={"owner": "data-eng"}),
        lam("proxy-llm-fn", ["UPSTREAM_URL"], vpc="vpc-0abc", tags={}),
    ],
    "bedrock": {
        "foundation_models": [{"model_id": "anthropic.claude-3-5-sonnet-20241022-v2:0", "provider": "Anthropic"}],
        "provisioned_throughputs": [],
        "agents": [
            {"id": "AGT1CLAIMS", "name": "claims-triage-agent", "arn": f"arn:aws:bedrock:{R}:{ACCT}:agent/AGT1CLAIMS", "region": R,
             "status": "PREPARED", "foundation_model": "anthropic.claude-3-5-sonnet-20241022-v2:0", "role_arn": f"arn:aws:iam::{ACCT}:role/claims-agent-role",
             "has_guardrail": False, "guardrail_id": "", "prompts_ref": "sha256:9f2c1a77d0be4e31",
             "action_groups": [{"name": "lookup_policy"}, {"name": "create_ticket"}], "knowledge_bases": [{"id": "KB1CLAIMS"}],
             "tags": TAGS_OK, "created_at": "2026-01-14T09:00:00+00:00", "updated_at": "2026-03-01T12:00:00+00:00"},
            {"id": "AGT2HR", "name": "hr-helper-agent", "arn": f"arn:aws:bedrock:{R}:{ACCT}:agent/AGT2HR", "region": R,
             "status": "PREPARED", "foundation_model": "amazon.nova-pro-v1:0", "role_arn": f"arn:aws:iam::{ACCT}:role/hr-agent-role",
             "has_guardrail": True, "guardrail_id": "gr-hr-0001", "prompts_ref": "sha256:41ab77c30e5d9a10",
             "action_groups": [{"name": "lookup_employee"}], "knowledge_bases": [], "tags": {"owner": "hr", "agent": "hr-helper", "repo": "github.com/acme/hr"},
             "created_at": "2026-02-02T09:00:00+00:00", "updated_at": "2026-02-20T12:00:00+00:00"},
        ],
        "guardrails": [{"id": "gr-hr-0001", "name": "hr-guardrail", "status": "READY", "region": R}],
        "knowledge_bases": [{"id": "KB1CLAIMS", "name": "claims-kb", "status": "ACTIVE", "region": R, "bucket_names": ["acme-claims-docs"]}],
        "invocation_logging": {R: {"enabled": False, "destinations": []}},
    },
    "sagemaker": {
        "endpoints": [{"name": "fraud-llm-endpoint", "arn": f"arn:aws:sagemaker:{R}:{ACCT}:endpoint/fraud-llm-endpoint", "region": R, "status": "InService",
                       "kms_key_id": "", "encrypted": False, "data_capture_enabled": False, "role_arn": f"arn:aws:iam::{ACCT}:role/sm-exec",
                       "tags": {"owner": "risk", "agent": "fraud", "repo": "github.com/acme/fraud"}}],
        "models": [], "notebooks": [], "training_jobs": [], "processing_jobs": [],
    },
    "ec2": [], "ecs": [], "eks": [],
    "s3": [{"name": "acme-claims-docs", "region": R, "encryption": {"enabled": False}, "tags": {"owner": "claims-platform"}}],
    "log_groups": [{"name": "/aws/lambda/summarizer-fn", "region": R}, {"name": "/aws/lambda/proxy-llm-fn", "region": R}],
    "cloudtrail": [{"name": "org-trail", "multi_region": True, "is_logging": True, "region": R}],
    "role_policies": {
        f"arn:aws:iam::{ACCT}:role/summarizer-role": ["AmazonBedrockFullAccess", "AWSLambdaBasicExecutionRole"],
        f"arn:aws:iam::{ACCT}:role/claims-agent-role": ["AmazonBedrockFullAccess"],
        f"arn:aws:iam::{ACCT}:role/hr-agent-role": ["hr-agent-least-priv"],
        f"arn:aws:iam::{ACCT}:role/sm-exec": ["AmazonSageMakerFullAccess", "AdministratorAccess"],
    },
}
inv["lambda"][0]["role_arn"] = f"arn:aws:iam::{ACCT}:role/summarizer-role"

cands = build_workload_candidates(inv, ACCT)
by_name = {c["name"]: c for c in cands}
cfg_ev, coverage = collect_config_evidence(cands, inv)
ev: list[EvidenceItem] = list(cfg_ev)


def add(name, src, sig, strength, summary, details=None):
    c = by_name[name]
    ev.append(EvidenceItem(evidence_id=make_evidence_id(c["workload_id"], src, sig, summary), workload_id=c["workload_id"],
                           resource_id=c["resource_id"], source=src, signal_type=sig, strength=strength, summary=summary,
                           observed_at="2026-03-02T11:00:00+00:00", details=details or {}))


# Application + audit evidence (synthetic)
add("summarizer-fn", S.APPLICATION_TELEMETRY, "bedrock_invocation_log", St.STRONG, "CloudWatch log shows bedrock InvokeModel call.")
add("summarizer-fn", S.AWS_AUDIT, "cloudtrail_bedrock_invoke", St.STRONG, "CloudTrail InvokeModel by summarizer-role.")
add("claims-triage-agent", S.APPLICATION_TELEMETRY, "agent_tool_execution_log", St.STRONG, "Agent executed tool lookup_policy (execution_id=ex-77).", {"tool_name": "lookup_policy"})
add("claims-triage-agent", S.AWS_AUDIT, "cloudtrail_bedrock_invoke", St.STRONG, "CloudTrail InvokeAgent by claims-agent-role.")
add("hr-helper-agent", S.APPLICATION_TELEMETRY, "agent_framework_log", St.MODERATE, "Framework step log observed.")
add("fraud-llm-endpoint", S.AWS_AUDIT, "cloudtrail_sagemaker_invoke", St.STRONG, "CloudTrail InvokeEndpoint on fraud-llm-endpoint.")
add("proxy-llm-fn", S.NETWORK_METADATA, "network_ai_destination", St.WEAK, "Flow/DNS metadata shows traffic to api.openai.com (no application or audit corroboration).",
    {"destination": "api.openai.com"})

for name, c in by_name.items():
    cv = coverage[c["workload_id"]]
    if name in ("summarizer-fn", "claims-triage-agent", "fraud-llm-endpoint"):
        cv.application_telemetry_inspected = True
        cv.aws_audit_inspected = True
    if name == "hr-helper-agent":
        cv.application_telemetry_inspected = True
        cv.aws_audit_inspected = True
    if name == "etl-nightly":
        cv.application_telemetry_inspected = True
        cv.aws_audit_inspected = True
    if name == "proxy-llm-fn":
        cv.partial_failures.append("no CloudWatch log group associated; application telemetry not inspected")
        cv.aws_audit_inspected = True
    cv.network_metadata_inspected = True

by_wl: dict[str, list[EvidenceItem]] = {}
for e in ev:
    by_wl.setdefault(e.workload_id, []).append(e)
classified = {c["workload_id"]: classify_workload(c["workload_id"], by_wl.get(c["workload_id"], []), coverage[c["workload_id"]]) for c in cands}

wl = lambda n: by_name[n]["workload_id"]  # noqa: E731
traces = {wl("claims-triage-agent"): [{
    "operation_id": "ex-77", "conversation_id": "ex-77", "span_count": 3, "is_runaway_loop": False, "trace_id": "tr-77",
    "spans": [
        {"timestamp": "2026-03-02T11:00:00+00:00", "operation": "chat", "agent_name": "claims-triage-agent", "model": "anthropic.claude-3-5-sonnet-20241022-v2:0", "provider": "aws.bedrock", "tokens_in": 1800, "tokens_out": 420, "duration_ms": 2100.0, "execution_id": "ex-77"},
        {"timestamp": "2026-03-02T11:00:03+00:00", "operation": "execute_tool", "agent_name": "claims-triage-agent", "tool_name": "lookup_policy", "tokens_in": 0, "tokens_out": 0, "duration_ms": 340.0, "execution_id": "ex-77"},
        {"timestamp": "2026-03-02T11:00:05+00:00", "operation": "execute_tool", "agent_name": "claims-triage-agent", "tool_name": "create_ticket", "tokens_in": 0, "tokens_out": 0, "duration_ms": 510.0, "execution_id": "ex-77"},
    ], "child_execution_ids": [], "missing_telemetry": [],
}]}
flow = {"timestamp": "2026-03-02T11:10:00+00:00", "src_ip": "10.0.1.45", "dst_ip": "104.18.7.192", "dst_port": 443, "tls_sni": "api.openai.com",
        "bytes_tx": 5_400_000, "bytes_rx": 210_000, "flow_count": 14, "source_table": "vpc_flow_logs+route53_resolver",
        "workload_hint": wl("proxy-llm-fn"), "is_external_ai": True, "is_uninstrumented_shadow": True, "src_port": 49321,
        "interface_id": "eni-0proxy", "direction": "outbound", "destination_class": "suspected_ai_endpoint", "mapping_confidence": 0.70}

def eni(eni_id, ip, name, conf, uncertain, reason=""):
    return {"eni_id": eni_id, "private_ip": ip, "vpc_id": "vpc-0abc", "subnet_id": "subnet-0a1", "workload_id": wl(name) if name else "",
            "mapping_confidence": conf, "uncertain": uncertain, "uncertainty_reason": reason}

net = {
    "vpcs_count": 1, "vpc_cidrs": ["10.0.0.0/16"],
    "assets": [eni("eni-0proxy", "10.0.1.45", "proxy-llm-fn", 0.70, False),
               eni("eni-0shared", "10.0.1.77", "summarizer-fn", 0.35, True, "Shared Lambda ENI used by multiple functions; attribution uncertain.")],
    "destinations": [{"destination": "api.openai.com", "classification": "suspected_ai_endpoint", "confidence": 0.45, "provider": "OpenAI"}],
    "anomalies": [{"workload_id": wl("proxy-llm-fn"), "anomaly_type": "unexpected_external_destination", "severity": "medium",
                   "observed_behaviour": "Workload contacted api.openai.com for the first time against its baseline."}],
    "correlation_edges": [{"edge_type": "interface", "source": "eni-0proxy", "target": wl("proxy-llm-fn"), "confidence": 0.70}],
    "egress_by_workload": {wl("proxy-llm-fn"): [flow]},
    "component_states": {
        "cloudtrail": {"state": "active", "deployed_count": 1, "telemetry_events": 42, "resources": [{"name": "org-trail"}], "note": "Multi-region trail logging."},
        "vpc_flow_logs": {"state": "partial", "deployed_count": 1, "telemetry_events": 120, "resources": [], "note": "Flow logs enabled on 1 of 2 VPC resources."},
        "route53_resolver_logs": {"state": "partial", "deployed_count": 1, "telemetry_events": 9, "resources": [], "note": ""},
        "network_firewall_logs": {"state": "unavailable", "deployed_count": 0, "telemetry_events": 0, "resources": [], "note": "No Network Firewall deployed."},
    },
    "visibility_status": "partial", "missing_sources": ["network_firewall_logs"],
}

data = {
    "cloud": "aws", "synthetic": True, "account_id": ACCT, "regions": [R],
    "auth": {"cloud": "aws", "auth_mode": "assume_role", "credential_type": "assume_role_external_id", "account_id": ACCT,
             "caller_arn": f"arn:aws:sts::{ACCT}:assumed-role/AISPMReader/aispm", "regions": [R], "permission_errors": [],
             "is_least_privilege_reader": True, "zero_write_permissions_verified": True, "privileged_policies": [], "attached_policies": ["ReadOnlyAccess"],
             "uses_static_keys": False, "note": "Synthetic demo identity."},
    "inventory": inv, "candidates": cands,
    "classified": {k: v.model_dump() for k, v in classified.items()},
    "evidence_by_workload": {k: [e.model_dump(mode="json") for e in v] for k, v in by_wl.items()},
    "coverage": {k: v.model_dump() for k, v in coverage.items()},
    "logs": {"traces_by_workload": traces, "console_ai_hits": {}, "audit_events": [
        {"event_time": "2026-03-02T11:00:00+00:00", "event_name": "InvokeAgent", "event_source": "bedrock.amazonaws.com", "principal": "claims-agent-role", "region": R}],
        "uncorrelated_event_count": 0, "cloudtrail_available": True},
    "network": net, "collector_errors": [], "permission_errors": [],
}
out = HERE / "aws_demo_scan.json"
out.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
print("wrote", out, {k: v.classification.value for k, v in classified.items()}.values())
