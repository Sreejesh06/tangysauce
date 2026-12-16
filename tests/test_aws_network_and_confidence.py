"""AWS Stage-3 network correlation + confidence-engine tests.

ALL INPUTS ARE SYNTHETIC / MOCKED. These tests prove the connector's decision logic offline; they do not
exercise a real AWS account, real Flow Logs or real CloudTrail.
"""
from __future__ import annotations

import pytest

from collectors.aws.confidence import (
    Behaviour, Classification, EvidenceItem, EvidenceSource as S, EvidenceStrength as St, TelemetryCoverage, classify_workload,
    detect_behaviours, make_evidence_id, score_confidence,
)
from collectors.aws.network_miner import (
    analyze_behaviour, build_baselines, classify_destination, classify_flow_direction, correlate_enis, join_dns_to_flows,
    parse_flow_record, parse_networks, parse_resolver_record,
)


def _item(sig: str, strength: St, source: S = S.APPLICATION_TELEMETRY, summary: str = "x", **details) -> EvidenceItem:
    return EvidenceItem(evidence_id=make_evidence_id("w", source, sig, summary + str(details)), workload_id="w", source=source,
                        signal_type=sig, strength=strength, summary=summary, details=details)


FULL = TelemetryCoverage(resource_config_inspected=True, application_telemetry_inspected=True, aws_audit_inspected=True)


# ------------------------------------------------------------------ ENI correlation (0.95 / 0.70 / 0.35 / 0.20)
def _cand(wid, svc, rid, vpc="vpc-1"):
    return {"workload_id": wid, "service": svc, "resource_id": rid, "name": wid, "vpc_id": vpc}


def test_eni_correlation_confidences():
    cands = [_cand("ec2w", "ec2", "i-123"), _cand("lam1", "lambda", "arn:l1", "vpc-L"), _cand("lamA", "lambda", "arn:a", "vpc-S"), _cand("lamB", "lambda", "arn:b", "vpc-S")]
    enis = [
        {"NetworkInterfaceId": "eni-ec2", "VpcId": "vpc-1", "PrivateIpAddress": "10.0.0.5", "Attachment": {"InstanceId": "i-123"}},
        {"NetworkInterfaceId": "eni-uniq", "VpcId": "vpc-L", "PrivateIpAddress": "10.1.0.5", "Description": "AWS Lambda VPC ENI-x"},
        {"NetworkInterfaceId": "eni-shared", "VpcId": "vpc-S", "PrivateIpAddress": "10.2.0.5", "Description": "AWS Lambda VPC ENI-y"},
        {"NetworkInterfaceId": "eni-orphan", "VpcId": "vpc-9", "PrivateIpAddress": "10.3.0.5"},
    ]
    a = {x["eni_id"]: x for x in correlate_enis(enis, cands)}
    assert (a["eni-ec2"]["mapping_confidence"], a["eni-ec2"]["workload_id"]) == (0.95, "ec2w") and not a["eni-ec2"]["uncertain"]
    assert (a["eni-uniq"]["mapping_confidence"], a["eni-uniq"]["workload_id"]) == (0.70, "lam1")
    assert a["eni-shared"]["mapping_confidence"] == 0.35 and a["eni-shared"]["uncertain"] and a["eni-shared"]["workload_id"] is None
    assert a["eni-orphan"]["mapping_confidence"] == 0.20 and a["eni-orphan"]["uncertain"]


# ------------------------------------------------------------------ direction-aware port guard
def _flow(src, dst, sp, dp, action="ACCEPT", bytes_=1000, iface="eni-1", wl="w"):
    o = parse_flow_record({"interface_id": iface, "src_ip": src, "dst_ip": dst, "src_port": sp, "dst_port": dp, "protocol": "6",
                           "bytes": bytes_, "start": 1700000000, "end": 1700000060, "action": action, "workload_id": wl})
    assert o is not None
    return o


def test_inbound_return_traffic_is_not_an_outbound_port_anomaly():
    cidrs = ["10.0.0.0/16"]
    nets = parse_networks(cidrs)
    ret = _flow("52.1.2.3", "10.0.1.5", 443, 54321)  # remote 443 -> local ephemeral
    direction, port, reason = classify_flow_direction(ret, nets)
    assert direction == "inbound" and port == 443 and "return traffic" in reason
    assert not [a for a in analyze_behaviour([ret], {}, {}, vpc_cidrs=cidrs) if a["anomaly_type"] == "unusual_outbound_port"]


def test_real_unusual_outbound_port_is_flagged():
    out = _flow("10.0.1.5", "52.1.2.3", 40000, 6667)
    anoms = analyze_behaviour([out], {}, {}, vpc_cidrs=["10.0.0.0/16"])
    hit = [a for a in anoms if a["anomaly_type"] == "unusual_outbound_port"]
    assert hit and hit[0]["evaluated_port"] == 6667


def test_direction_unknown_without_cidrs():
    assert classify_flow_direction(_flow("10.0.1.5", "8.8.8.8", 1, 6667), [])[0] == "unknown"


# ------------------------------------------------------------------ baselines median/MAD, >= 3 samples
def test_baseline_requires_three_samples_and_uses_median_mad():
    two = [{"workload_id": "w", "bytes": 100, "destination": "a", "port": 443}] * 2
    assert build_baselines(two) == {}
    hist = [{"workload_id": "w", "bytes": b, "destination": "a.example", "port": 443} for b in (100, 110, 90, 105)]
    base = build_baselines(hist)["w"]
    assert base["sample_count"] == 4 and base["median_bytes"] == 102.5 and base["known_destinations"] == ["a.example"]


def test_new_destination_vs_baseline_anomaly_only_with_baseline():
    hist = [{"workload_id": "w", "bytes": 100, "destination": "known.example", "port": 443}] * 3
    o = _flow("10.0.1.5", "9.9.9.9", 40000, 443)
    o.query_name = "new.example"
    with_base = analyze_behaviour([o], {}, build_baselines(hist), vpc_cidrs=["10.0.0.0/16"])
    assert any(a["anomaly_type"] == "unexpected_external_destination" for a in with_base)
    assert not any(a["anomaly_type"] == "unexpected_external_destination" for a in analyze_behaviour([o], {}, {}, vpc_cidrs=["10.0.0.0/16"]))


# ------------------------------------------------------------------ DNS join + destination classification
def test_dns_resolved_ips_join_flow_destination_and_classification_needs_corroboration():
    dns = parse_resolver_record({"query_name": "api.openai.com.", "answers": [{"Rdata": "104.18.7.192"}], "srcids": {"instance": "i-1"}})
    flow = _flow("10.0.1.5", "104.18.7.192", 40000, 443)
    assert join_dns_to_flows([dns, flow]) >= 1 and flow.query_name == "api.openai.com"
    uncorroborated = classify_destination("api.openai.com", [flow], corroborated=False)
    assert uncorroborated["classification"] == "suspected_ai_endpoint" and uncorroborated["confidence"] == 0.45
    assert classify_destination("api.openai.com", [flow], corroborated=True)["classification"] == "confirmed_ai_endpoint"
    assert classify_destination("foo.s3.amazonaws.com", [], corroborated=True)["classification"] == "general_cloud_endpoint"
    assert classify_destination("random.example.org", [], corroborated=True)["classification"] == "unknown_endpoint"


# ------------------------------------------------------------------ confidence engine
def test_network_only_evidence_is_weak_and_never_confirmed():
    ev = [_item("network_ai_destination", St.WEAK, S.NETWORK_METADATA)]
    conf, _ = score_confidence(ev)
    res = classify_workload("w", ev, FULL)
    assert conf <= 0.35 and res.classification == Classification.SUSPECTED_AI_APPLICATION


def test_strong_evidence_band_and_confirmation():
    ev = [_item("bedrock_invocation_log", St.STRONG), _item("cloudtrail_bedrock_invoke", St.STRONG, S.AWS_AUDIT)]
    conf, _ = score_confidence(ev)
    assert 0.68 <= conf <= 0.98
    assert classify_workload("w", ev, FULL).classification == Classification.CONFIRMED_AI_APPLICATION


def test_moderate_evidence_capped():
    assert score_confidence([_item("iam_ai_policy", St.MODERATE, S.RESOURCE_CONFIG), _item("x", St.MODERATE, S.RESOURCE_CONFIG),
                             _item("y", St.MODERATE, S.RESOURCE_CONFIG)])[0] <= 0.65


def test_agentic_requires_agentic_behaviour_plus_strong():
    llm_only = [_item("bedrock_invocation_log", St.STRONG), _item("cloudtrail_bedrock_invoke", St.STRONG, S.AWS_AUDIT)]
    assert Behaviour.MODEL_INVOCATION in detect_behaviours(llm_only)
    assert not classify_workload("w", llm_only, FULL).is_agentic  # model calls alone are not agentic
    agent = llm_only + [_item("agent_tool_execution_log", St.STRONG), _item("bedrock_agent_action_groups", St.STRONG, S.RESOURCE_CONFIG)]
    assert classify_workload("w", agent, FULL).classification == Classification.CONFIRMED_AI_AGENT
    weak_agent = [_item("agent_framework_log", St.MODERATE)]
    assert classify_workload("w", weak_agent, FULL).classification == Classification.SUSPECTED_AI_AGENT


def test_twelve_behaviours_exist():
    assert len(list(Behaviour)) == 12


@pytest.mark.parametrize("partial", [True, False])
def test_unknown_vs_non_ai(partial):
    cov = TelemetryCoverage(resource_config_inspected=True, application_telemetry_inspected=not partial, aws_audit_inspected=True)
    assert classify_workload("w", [], cov).classification == (Classification.UNKNOWN if partial else Classification.NON_AI)
