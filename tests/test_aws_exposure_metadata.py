"""Unit tests for AWS exposure metadata propagation and cross-cloud evidence signals.

All inputs are synthetic/mocked; no live AWS or Azure credentials are required.
"""
from __future__ import annotations

from aws_fakes import FakeClient, FakeSM, as_sm
from collectors.aws.aws_discovery import _collect_ecs
from collectors.aws.confidence import (
    Behaviour,
    Classification,
    EvidenceItem,
    EvidenceSource,
    EvidenceStrength,
    TelemetryCoverage,
    classify_workload,
    detect_behaviours,
    has_agentic_evidence,
    make_evidence_id,
)
from collectors.aws.network_miner import _route_table_has_igw, correlate_enis
from models import DiscoveredWorkload


# ------------------------------------------------------------------ VPC route table IGW detection


def test_route_table_has_igw_detects_active_default_routes():
    public_v4 = {
        "RouteTableId": "rtb-pub-v4",
        "Routes": [
            {"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local", "State": "active"},
            {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-0123456789abcdef0", "State": "active"},
        ],
    }
    public_v6 = {
        "RouteTableId": "rtb-pub-v6",
        "Routes": [
            {"DestinationIpv6CidrBlock": "::/0", "GatewayId": "igw-0123456789abcdef0", "State": "active"},
        ],
    }
    assert _route_table_has_igw(public_v4) is True
    assert _route_table_has_igw(public_v6) is True


def test_route_table_has_igw_ignores_private_blackhole_and_non_default_routes():
    private_nat = {
        "RouteTableId": "rtb-priv",
        "Routes": [
            {"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local", "State": "active"},
            {"DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": "nat-0123456789abcdef0", "State": "active"},
        ],
    }
    blackhole_igw = {
        "RouteTableId": "rtb-bh",
        "Routes": [
            {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-deadbeef", "State": "blackhole"},
        ],
    }
    non_default_igw = {
        "RouteTableId": "rtb-scoped",
        "Routes": [
            {"DestinationCidrBlock": "203.0.113.0/24", "GatewayId": "igw-0123456789abcdef0", "State": "active"},
        ],
    }
    assert _route_table_has_igw(private_nat) is False
    assert _route_table_has_igw(blackhole_igw) is False
    assert _route_table_has_igw(non_default_igw) is False


def test_correlate_enis_propagates_has_igw_route_for_public_and_private_tables():
    cands = [
        {"workload_id": "wl-pub", "service": "ec2", "resource_id": "i-pub", "name": "pub-box", "vpc_id": "vpc-1"},
        {"workload_id": "wl-priv", "service": "ec2", "resource_id": "i-priv", "name": "priv-box", "vpc_id": "vpc-1"},
    ]
    enis = [
        {
            "NetworkInterfaceId": "eni-pub",
            "VpcId": "vpc-1",
            "SubnetId": "subnet-pub",
            "PrivateIpAddress": "10.0.1.10",
            "Association": {"PublicIp": "198.51.100.10"},
            "Groups": [{"GroupId": "sg-pub"}],
            "Attachment": {"InstanceId": "i-pub"},
        },
        {
            "NetworkInterfaceId": "eni-priv",
            "VpcId": "vpc-1",
            "SubnetId": "subnet-priv",
            "PrivateIpAddress": "10.0.2.20",
            "Groups": [{"GroupId": "sg-priv"}],
            "Attachment": {"InstanceId": "i-priv"},
        },
        {
            "NetworkInterfaceId": "eni-main-fallback",
            "VpcId": "vpc-1",
            "SubnetId": "subnet-unmapped",
            "PrivateIpAddress": "10.0.3.30",
        },
        {
            "NetworkInterfaceId": "eni-no-rt",
            "VpcId": "vpc-unknown",
            "SubnetId": "subnet-unknown",
            "PrivateIpAddress": "10.9.0.5",
        },
    ]
    igw_map = {"rtb-pub": True, "rtb-priv": False, "rtb-main": False}

    correlated = {
        a["eni_id"]: a
        for a in correlate_enis(
            enis,
            cands,
            route_by_subnet={"subnet-pub": "rtb-pub", "subnet-priv": "rtb-priv"},
            main_route_by_vpc={"vpc-1": "rtb-main"},
            igw_by_route_table=igw_map,
            region="us-east-1",
        )
    }

    assert correlated["eni-pub"]["route_table_id"] == "rtb-pub"
    assert correlated["eni-pub"]["has_igw_route"] is True

    assert correlated["eni-priv"]["route_table_id"] == "rtb-priv"
    assert correlated["eni-priv"]["has_igw_route"] is False

    assert correlated["eni-main-fallback"]["route_table_id"] == "rtb-main"
    assert correlated["eni-main-fallback"]["has_igw_route"] is False

    assert correlated["eni-no-rt"]["route_table_id"] is None
    assert correlated["eni-no-rt"]["has_igw_route"] is None

    # When igw_by_route_table is omitted, has_igw_route stays None instead of guessing False.
    without_igw = {
        a["eni_id"]: a
        for a in correlate_enis(
            enis[:1],
            cands,
            route_by_subnet={"subnet-pub": "rtb-pub"},
            region="us-east-1",
        )
    }
    assert without_igw["eni-pub"]["has_igw_route"] is None


# ------------------------------------------------------------------ ECS awsvpcConfiguration propagation


def test_collect_ecs_propagates_assign_public_ip_and_security_group_ids():
    cluster_arn = "arn:aws:ecs:us-east-1:111122223333:cluster/ai-cluster"
    svc_public_arn = "arn:aws:ecs:us-east-1:111122223333:service/ai-cluster/agent-public"
    svc_private_arn = "arn:aws:ecs:us-east-1:111122223333:service/ai-cluster/agent-private"
    svc_bridge_arn = "arn:aws:ecs:us-east-1:111122223333:service/ai-cluster/agent-bridge"
    td_arn = "arn:aws:ecs:us-east-1:111122223333:task-definition/agent:1"

    ecs = FakeClient(
        {
            "list_clusters": {"clusterArns": [cluster_arn]},
            "list_services": {"serviceArns": [svc_public_arn, svc_private_arn, svc_bridge_arn]},
            "describe_services": {
                "services": [
                    {
                        "serviceName": "agent-public",
                        "serviceArn": svc_public_arn,
                        "status": "ACTIVE",
                        "taskDefinition": td_arn,
                        "networkConfiguration": {
                            "awsvpcConfiguration": {
                                "subnets": ["subnet-pub-1", "subnet-pub-2"],
                                "securityGroups": ["sg-001", "sg-002"],
                                "assignPublicIp": "ENABLED",
                            }
                        },
                        "tags": [{"key": "env", "value": "prod"}],
                    },
                    {
                        "serviceName": "agent-private",
                        "serviceArn": svc_private_arn,
                        "status": "ACTIVE",
                        "taskDefinition": td_arn,
                        "networkConfiguration": {
                            "awsvpcConfiguration": {
                                "subnets": ["subnet-priv-1"],
                                "securityGroups": ["sg-003"],
                                "assignPublicIp": "DISABLED",
                            }
                        },
                    },
                    {
                        "serviceName": "agent-bridge",
                        "serviceArn": svc_bridge_arn,
                        "status": "ACTIVE",
                        "taskDefinition": td_arn,
                    },
                ]
            },
            "describe_task_definition": {
                "taskDefinition": {
                    "taskRoleArn": "arn:aws:iam::111122223333:role/ecs-task",
                    "executionRoleArn": "arn:aws:iam::111122223333:role/ecs-exec",
                    "containerDefinitions": [{"name": "app", "image": "example/agent:1"}],
                }
            },
        }
    )
    sm = FakeSM({("ecs", "us-east-1"): ecs})
    errors: list[dict[str, str]] = []
    partial: list[str] = []

    services = {s["name"]: s for s in _collect_ecs(as_sm(sm), "us-east-1", "111122223333", errors, partial)}

    assert not errors and not partial
    assert services["agent-public"]["assign_public_ip"] == "ENABLED"
    assert services["agent-public"]["security_group_ids"] == ["sg-001", "sg-002"]
    assert services["agent-public"]["subnet_ids"] == ["subnet-pub-1", "subnet-pub-2"]

    assert services["agent-private"]["assign_public_ip"] == "DISABLED"
    assert services["agent-private"]["security_group_ids"] == ["sg-003"]
    assert services["agent-private"]["subnet_ids"] == ["subnet-priv-1"]

    assert services["agent-bridge"]["assign_public_ip"] == ""
    assert services["agent-bridge"]["security_group_ids"] == []
    assert services["agent-bridge"]["subnet_ids"] == []


# ------------------------------------------------------------------ Cross-cloud Azure confidence signals


def test_azure_audit_source_and_signal_behaviour_mappings():
    assert EvidenceSource.AZURE_AUDIT.value == "azure_audit"

    native_ev = EvidenceItem(
        evidence_id=make_evidence_id("wl-az-1", EvidenceSource.RESOURCE_CONFIG, "azure_native_ai_resource", "aoai"),
        workload_id="wl-az-1",
        source=EvidenceSource.RESOURCE_CONFIG,
        signal_type="azure_native_ai_resource",
        strength=EvidenceStrength.STRONG,
        summary="Azure OpenAI resource discovered via ARM",
    )
    diag_ev = EvidenceItem(
        evidence_id=make_evidence_id("wl-az-1", EvidenceSource.AZURE_AUDIT, "azure_diagnostics_invocation", "diag"),
        workload_id="wl-az-1",
        source=EvidenceSource.AZURE_AUDIT,
        signal_type="azure_diagnostics_invocation",
        strength=EvidenceStrength.STRONG,
        summary="Azure Diagnostics logged model completion request",
    )

    assert detect_behaviours([native_ev]) == [Behaviour.MODEL_INVOCATION]
    assert detect_behaviours([diag_ev]) == [Behaviour.MODEL_INVOCATION]
    assert has_agentic_evidence(detect_behaviours([native_ev, diag_ev])) is False

    coverage = TelemetryCoverage(
        resource_config_inspected=True,
        application_telemetry_inspected=True,
        audit_inspected=True,
    )
    classified = classify_workload("wl-az-1", [native_ev, diag_ev], coverage)
    assert classified.classification == Classification.CONFIRMED_AI_APPLICATION
    assert EvidenceSource.AZURE_AUDIT.value in classified.evidence_sources
    assert classified.confidence >= 0.70


# ------------------------------------------------------------------ DiscoveredWorkload cloud field


def test_discovered_workload_cloud_default_and_override():
    base = dict(
        id="wl-1",
        name="demo-ai",
        resource_id="/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/demo",
        resource_type="Microsoft.CognitiveServices/accounts",
        location="eastus",
        workload_kind="NATIVE_MODEL_SERVICE",
    )
    default_wl = DiscoveredWorkload(**base)
    assert default_wl.cloud == "azure"

    aws_wl = DiscoveredWorkload(**{**base, "id": "wl-2", "cloud": "aws"})
    gcp_wl = DiscoveredWorkload(**{**base, "id": "wl-3", "cloud": "gcp"})
    assert aws_wl.cloud == "aws"
    assert gcp_wl.cloud == "gcp"
    assert aws_wl.model_dump()["cloud"] == "aws"
