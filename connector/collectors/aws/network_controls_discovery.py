"""
Network control-plane discovery gaps (read-only): security groups, VPC endpoints (Bedrock / SageMaker / AgentCore
interface endpoints + endpoint policies), NAT gateways, Route 53 Resolver DNS Firewall, WAFv2 web ACLs and
GuardDuty findings filtered to AI / egress anomalies.

Every call is isolated; AccessDenied is recorded and the scan continues. Only metadata is read (VPC endpoint policy
documents are summarised as allow-all / restricted, not stored verbatim).
"""

from __future__ import annotations

import json
from typing import Any

from collectors.aws.auth import AWSSessionManager, as_dict, call_with_retry, paginate_boto3, paginate_manual
from collectors.aws.common import _isolated, iso, tags_to_dict

AI_ENDPOINT_TOKENS: tuple[str, ...] = ("bedrock", "sagemaker", "bedrock-agentcore", "comprehend", "rekognition", "textract", "transcribe", "translate", "kendra", "qbusiness")
GUARDDUTY_AI_EGRESS_TOKENS: tuple[str, ...] = (
    "bedrock", "sagemaker", "exfiltration", "dnsdataexfiltration", "c&cactivity", "backdoor:ec2", "trojan:ec2/dns", "torclient", "cryptocurrency", "impact:",
)
MAX_GUARDDUTY_FINDINGS = 50


def _is_ai_endpoint(service_name: str) -> bool:
    return any(t in service_name.lower() for t in AI_ENDPOINT_TOKENS)


def _policy_summary(doc: Any) -> str:
    """allow_all | restricted | none. The policy text itself is not retained."""
    if not doc:
        return "none"
    try:
        pol = json.loads(doc) if isinstance(doc, str) else doc
    except ValueError:
        return "unparseable"
    for st in as_dict(pol).get("Statement", []) or []:
        st = as_dict(st)
        princ = st.get("Principal")
        if st.get("Effect") == "Allow" and princ in ("*", {"AWS": "*"}) and st.get("Resource") in ("*", ["*"]) and not st.get("Condition"):
            return "allow_all"
    return "restricted"


def _open_egress(perms: list[dict[str, Any]]) -> bool:
    for p in perms or []:
        if p.get("IpProtocol") in ("-1", -1) or (p.get("FromPort") in (0, None) and p.get("ToPort") in (65535, None)):
            if any(r.get("CidrIp") == "0.0.0.0/0" for r in p.get("IpRanges") or []) or any(r.get("CidrIpv6") == "::/0" for r in p.get("Ipv6Ranges") or []):
                return True
    return False


def collect_network_controls(sm: AWSSessionManager, regions: list[str], E: list, P: list) -> dict[str, Any]:
    out: dict[str, Any] = {"security_groups": [], "vpc_endpoints": [], "nat_gateways": [], "dns_firewall": [], "web_acls": [], "guardduty_findings": [], "guardduty_enabled": {}}
    for region in regions:
        ec2 = sm.get_client("ec2", region)
        for sg in _isolated("ec2:DescribeSecurityGroups", lambda: paginate_boto3(ec2, "describe_security_groups", "SecurityGroups", service="ec2", region=region), E, P, region=region, default=[]):
            out["security_groups"].append({
                "id": sg.get("GroupId"), "name": sg.get("GroupName"), "vpc_id": sg.get("VpcId"), "region": region,
                "open_egress": _open_egress(sg.get("IpPermissionsEgress") or []), "ingress_rules": len(sg.get("IpPermissions") or []),
                "open_ingress": any(r.get("CidrIp") == "0.0.0.0/0" for p in sg.get("IpPermissions") or [] for r in p.get("IpRanges") or []),
            })
        for ep in _isolated("ec2:DescribeVpcEndpoints", lambda: paginate_boto3(ec2, "describe_vpc_endpoints", "VpcEndpoints", service="ec2", region=region), E, P, region=region, default=[]):
            svc = str(ep.get("ServiceName") or "")
            out["vpc_endpoints"].append({
                "id": ep.get("VpcEndpointId"), "service_name": svc, "type": ep.get("VpcEndpointType"), "vpc_id": ep.get("VpcId"), "region": region,
                "state": ep.get("State"), "ai_service": _is_ai_endpoint(svc), "private_dns": bool(ep.get("PrivateDnsEnabled")),
                "policy": _policy_summary(ep.get("PolicyDocument")), "security_group_ids": [g.get("GroupId") for g in ep.get("Groups") or []],
                "tags": tags_to_dict(ep.get("Tags")),
            })
        for ng in _isolated("ec2:DescribeNatGateways", lambda: paginate_boto3(ec2, "describe_nat_gateways", "NatGateways", service="ec2", region=region), E, P, region=region, default=[]):
            out["nat_gateways"].append({"id": ng.get("NatGatewayId"), "vpc_id": ng.get("VpcId"), "subnet_id": ng.get("SubnetId"), "state": ng.get("State"), "type": ng.get("ConnectivityType"), "region": region, "created_at": iso(ng.get("CreateTime"))})

        r53 = sm.get_client("route53resolver", region)
        for g in _isolated("route53resolver:ListFirewallRuleGroups", lambda: paginate_manual(r53, "list_firewall_rule_groups", "FirewallRuleGroups", token_param="NextToken", token_response_key="NextToken", service="route53resolver", region=region), E, P, region=region, default=[]):
            gid = str(g.get("Id") or "")
            rules = _isolated("route53resolver:ListFirewallRules", lambda i=gid: paginate_manual(r53, "list_firewall_rules", "FirewallRules", token_param="NextToken", token_response_key="NextToken", service="route53resolver", region=region, FirewallRuleGroupId=i), E, P, region=region, default=[]) if gid else []
            out["dns_firewall"].append({
                "id": gid, "name": g.get("Name"), "region": region, "share_status": g.get("ShareStatus"),
                "rules": [{"name": r.get("Name"), "action": r.get("Action"), "domain_list_id": r.get("FirewallDomainListId"), "priority": r.get("Priority")} for r in rules],
                "has_block_rule": any(str(r.get("Action")) in ("BLOCK", "ALERT") for r in rules),
            })

        waf = sm.get_client("wafv2", region)
        for acl in _isolated("wafv2:ListWebACLs", lambda: paginate_manual(waf, "list_web_acls", "WebACLs", token_param="NextMarker", token_response_key="NextMarker", service="wafv2", region=region, Scope="REGIONAL"), E, P, region=region, default=[]):
            out["web_acls"].append({"id": acl.get("Id"), "name": acl.get("Name"), "arn": acl.get("ARN"), "region": region})

        gd = sm.get_client("guardduty", region)
        detectors = _isolated("guardduty:ListDetectors", lambda: paginate_manual(gd, "list_detectors", "DetectorIds", token_param="NextToken", token_response_key="NextToken", service="guardduty", region=region), E, P, region=region, default=None)
        out["guardduty_enabled"][region] = None if detectors is None else bool(detectors)
        detector_ids: list[str] = list(detectors or [])
        for det in detector_ids[:1]:
            ids = _isolated("guardduty:ListFindings", lambda d=det: paginate_manual(gd, "list_findings", "FindingIds", token_param="NextToken", token_response_key="NextToken", service="guardduty", region=region, max_pages=2, DetectorId=d, FindingCriteria={"Criterion": {"service.archived": {"Eq": ["false"]}}}), E, P, region=region, default=[])
            if not ids:
                continue
            found = _isolated("guardduty:GetFindings", lambda d=det, i=ids[:MAX_GUARDDUTY_FINDINGS]: call_with_retry(gd.get_findings, service="guardduty", region=region, DetectorId=d, FindingIds=i).get("Findings", []), E, P, region=region, default=[])
            for f in found:
                ftype = str(f.get("Type") or "")
                if not any(t in ftype.lower() for t in GUARDDUTY_AI_EGRESS_TOKENS):
                    continue
                res = as_dict(f.get("Resource"))
                out["guardduty_findings"].append({
                    "id": f.get("Id"), "type": ftype, "severity": f.get("Severity"), "title": f.get("Title"), "region": region,
                    "resource_type": res.get("ResourceType"), "resource_id": as_dict(res.get("InstanceDetails")).get("InstanceId") or as_dict(res.get("AccessKeyDetails")).get("PrincipalId") or "",
                    "updated_at": iso(f.get("UpdatedAt")),
                })
    return out


def control_findings(ctrl: dict[str, Any], ai_vpc_ids: set[str]) -> list[dict[str, Any]]:
    """Account-level network control findings (verified-absent only)."""
    out: list[dict[str, Any]] = []
    endpoints: list[dict[str, Any]] = list(ctrl.get("vpc_endpoints") or [])
    for ep in endpoints:
        if ep.get("ai_service") and ep.get("policy") in ("allow_all", "none") and ep.get("type") == "Interface":
            out.append({"rule": "A19-VPC-ENDPOINT-NO-POLICY", "severity": "MEDIUM", "title": "AI VPC endpoint has no restrictive policy",
                        "evidence": f"{ep.get('service_name')} ({ep.get('id')}) policy is {ep.get('policy')}.", "resource": str(ep.get("id")), "advisory_only": True})
    for vpc in sorted(ai_vpc_ids):
        has = any(e.get("vpc_id") == vpc and e.get("ai_service") for e in endpoints)
        if not has and ctrl.get("vpc_endpoints_inspected"):
            out.append({"rule": "A19-VPC-ENDPOINT-NO-POLICY", "severity": "LOW", "title": "AI workloads in a VPC without a Bedrock/SageMaker/AgentCore VPC endpoint",
                        "evidence": f"VPC {vpc} hosts AI workloads but has no AI interface endpoint, so AI API traffic egresses via NAT/internet.", "resource": vpc, "advisory_only": True})
    nats = {n.get("vpc_id") for n in ctrl.get("nat_gateways", [])}
    for sg in ctrl.get("security_groups", []):
        if sg.get("open_egress") and sg.get("vpc_id") in ai_vpc_ids:
            out.append({"rule": "A21-OPEN-EGRESS-SECURITY-GROUP", "severity": "MEDIUM", "title": "Security group allows all outbound traffic in an AI VPC",
                        "evidence": f"{sg.get('id')} permits 0.0.0.0/0 on all ports; NAT present: {sg.get('vpc_id') in nats}.", "resource": str(sg.get("id")), "advisory_only": True})
    for f in ctrl.get("guardduty_findings", []):
        out.append({"rule": "A20-GUARDDUTY-AI-EGRESS-FINDING", "severity": "HIGH" if float(f.get("severity") or 0) >= 7 else "MEDIUM",
                    "title": f"GuardDuty: {f.get('type')}", "evidence": str(f.get("title") or ""), "resource": str(f.get("resource_id") or f.get("id")), "advisory_only": True})
    for region, enabled in (ctrl.get("guardduty_enabled") or {}).items():
        if enabled is False:
            out.append({"rule": "A20-GUARDDUTY-AI-EGRESS-FINDING", "severity": "LOW", "title": "GuardDuty not enabled", "evidence": f"No GuardDuty detector in {region}; AI/egress threat findings unavailable.", "resource": region, "advisory_only": True})
    if ctrl.get("dns_firewall_inspected") and not any(g.get("has_block_rule") for g in ctrl.get("dns_firewall", [])):
        out.append({"rule": "A19-VPC-ENDPOINT-NO-POLICY", "severity": "LOW", "title": "No Route 53 DNS Firewall block rule",
                    "evidence": "No DNS Firewall rule group blocks or alerts on domains, so unapproved AI provider domains resolve freely.", "resource": "", "advisory_only": True})
    return out
