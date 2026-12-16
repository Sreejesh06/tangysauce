"""
Amazon Bedrock AgentCore discovery (`bedrock-agentcore-control`), read-only.

Collects agent runtimes, gateways, memories, workload identities and policy engines.
Security: runtime environment variable NAMES only (values dropped), no instruction/prompt text retained
(a SHA-256 digest is kept as `prompts_ref`). Every call is isolated; AccessDenied never aborts the scan.
"""

from __future__ import annotations

from typing import Any

from collectors.aws.auth import AWSSessionManager, as_dict, call_with_retry, paginate_manual
from collectors.aws.common import _isolated, iso, sha256_ref, tags_to_dict

SERVICE = "bedrock-agentcore-control"


def _list(c: Any, op: str, key: str, region: str, E: list, P: list, **kw: Any) -> list[dict[str, Any]]:
    return _isolated(
        f"{SERVICE}:{op}",
        lambda: paginate_manual(c, op, key, service=SERVICE, region=region, **kw),
        E, P, region=region, default=[],
    )


def _get(c: Any, op: str, region: str, E: list, P: list, **kw: Any) -> dict[str, Any]:
    return as_dict(_isolated(f"{SERVICE}:{op}", lambda: call_with_retry(getattr(c, op), service=SERVICE, region=region, **kw), E, P, region=region, default={}))


def _tags(c: Any, arn: str, region: str, E: list, P: list) -> dict[str, str]:
    if not arn:
        return {}
    r = _isolated(f"{SERVICE}:ListTagsForResource", lambda: call_with_retry(c.list_tags_for_resource, service=SERVICE, region=region, resourceArn=arn), E, [], region=region, default={})
    return tags_to_dict(as_dict(r).get("tags"))


def collect_agentcore(sm: AWSSessionManager, region: str, acct: str, E: list, P: list) -> dict[str, list[dict[str, Any]]]:
    c = sm.get_client(SERVICE, region)
    out: dict[str, list[dict[str, Any]]] = {"runtimes": [], "gateways": [], "memories": [], "workload_identities": [], "policy_engines": []}

    for rt in _list(c, "list_agent_runtimes", "agentRuntimes", region, E, P):
        rid = str(rt.get("agentRuntimeId") or "")
        d = _get(c, "get_agent_runtime", region, E, P, agentRuntimeId=rid) if rid else {}
        arn = str(rt.get("agentRuntimeArn") or d.get("agentRuntimeArn") or "")
        out["runtimes"].append({
            "id": rid, "name": rt.get("agentRuntimeName") or d.get("agentRuntimeName") or rid, "arn": arn, "region": region,
            "status": rt.get("status") or d.get("status"), "role_arn": d.get("roleArn") or "",
            "network_mode": as_dict(d.get("networkConfiguration")).get("networkMode") or "",
            "protocol": as_dict(d.get("protocolConfiguration")).get("serverProtocol") or "",
            "authorizer": "custom_jwt" if d.get("authorizerConfiguration") else "iam",
            # NAMES ONLY: environment variable values are discarded here.
            "env_var_names": sorted(str(k) for k in (d.get("environmentVariables") or {})),
            "prompts_ref": sha256_ref(str(d.get("description") or "")) if d.get("description") else "",
            "created_at": iso(d.get("createdAt")), "updated_at": iso(rt.get("lastUpdatedAt") or d.get("lastUpdatedAt")),
            "tags": _tags(c, arn, region, E, P),
        })

    for gw in _list(c, "list_gateways", "items", region, E, P):
        gid = str(gw.get("gatewayId") or "")
        d = _get(c, "get_gateway", region, E, P, gatewayIdentifier=gid) if gid else {}
        arn = str(d.get("gatewayArn") or gw.get("gatewayArn") or "")
        out["gateways"].append({
            "id": gid, "name": gw.get("name") or d.get("name") or gid, "arn": arn, "region": region,
            "status": gw.get("status") or d.get("status"), "role_arn": d.get("roleArn") or "",
            "authorizer_type": d.get("authorizerType") or "", "protocol_type": d.get("protocolType") or "",
            "policy_engine_arn": as_dict(d.get("policyEngineConfiguration")).get("arn") or "",
            "created_at": iso(d.get("createdAt")), "updated_at": iso(gw.get("updatedAt") or d.get("updatedAt")),
            "tags": _tags(c, arn, region, E, P),
        })

    for m in _list(c, "list_memories", "memories", region, E, P):
        out["memories"].append({"id": m.get("id"), "arn": m.get("arn"), "region": region, "status": m.get("status"), "created_at": iso(m.get("createdAt"))})
    for w in _list(c, "list_workload_identities", "workloadIdentities", region, E, P):
        out["workload_identities"].append({"name": w.get("name"), "arn": w.get("workloadIdentityArn"), "region": region})
    for pe in _list(c, "list_policy_engines", "policyEngines", region, E, P):
        out["policy_engines"].append({"id": pe.get("policyEngineId") or pe.get("id"), "name": pe.get("name"), "arn": pe.get("policyEngineArn") or pe.get("arn"), "region": region, "status": pe.get("status")})
    return out
