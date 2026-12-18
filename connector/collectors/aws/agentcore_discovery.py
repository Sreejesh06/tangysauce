"""
Amazon Bedrock AgentCore discovery (`bedrock-agentcore-control`), read-only.

Collects agent runtimes, gateways, memories, workload identities and policy engines.
Security: runtime environment variable NAMES only (values dropped), no instruction/prompt text retained
(a SHA-256 digest is kept as `prompts_ref`). Every call is isolated; AccessDenied never aborts the scan.
"""

from __future__ import annotations

from typing import Any

from collectors.aws.auth import AWSSessionManager, as_dict, call_with_retry, paginate_manual
from collectors.aws.common import _isolated, has_op, iso, list_op, sha256_ref, tags_to_dict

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
    # ListWorkloadIdentities is absent from some botocore builds: guard instead of failing the whole collector.
    wis = _list(c, "list_workload_identities", "workloadIdentities", region, E, P) if has_op(c, "list_workload_identities") else []
    for w in wis:
        out["workload_identities"].append({"name": w.get("name"), "arn": w.get("workloadIdentityArn"), "region": region})
    for pe in _list(c, "list_policy_engines", "policyEngines", region, E, P):
        out["policy_engines"].append({"id": pe.get("policyEngineId") or pe.get("id"), "name": pe.get("name"), "arn": pe.get("policyEngineArn") or pe.get("arn"), "region": region, "status": pe.get("status")})
    return out


CUSTOM_EVALUATOR_TYPES = frozenset({"Custom", "CustomCode", "CustomDerived", "CUSTOM"})
AGENTCORE_DELTA_KEYS: tuple[str, ...] = (
    "browsers", "code_interpreters", "evaluators", "harnesses", "registries", "registry_records", "data_automation_projects",
)


def collect_agentcore_delta(sm: AWSSessionManager, region: str, acct: str, E: list, P: list) -> dict[str, list[dict[str, Any]]]:
    """Playbook delta: AgentCore built-in tools, custom evaluators, harnesses, agent registry records and BDA projects.

    Summary metadata only (ids, names, status, timestamps). Descriptions are free text written by users, so they
    are hashed into `description_ref` instead of being stored.
    """
    c = sm.get_client(SERVICE, region)
    out: dict[str, list[dict[str, Any]]] = {k: [] for k in AGENTCORE_DELTA_KEYS}

    def ref(text: Any) -> str:
        return sha256_ref(str(text)) if text else ""

    for b in list_op(c, SERVICE, "list_browsers", "browserSummaries", region, E, P, type="CUSTOM"):
        out["browsers"].append({"id": b.get("browserId"), "name": b.get("name") or b.get("browserId"), "arn": b.get("browserArn") or "", "region": region,
                                "status": b.get("status"), "description_ref": ref(b.get("description")), "created_at": iso(b.get("createdAt"))})
    for ci in list_op(c, SERVICE, "list_code_interpreters", "codeInterpreterSummaries", region, E, P, type="CUSTOM"):
        out["code_interpreters"].append({"id": ci.get("codeInterpreterId"), "name": ci.get("name") or ci.get("codeInterpreterId"), "arn": ci.get("codeInterpreterArn") or "",
                                         "region": region, "status": ci.get("status"), "description_ref": ref(ci.get("description")), "created_at": iso(ci.get("createdAt"))})
    # ListEvaluators has no server-side type filter: keep only customer-authored (CUSTOM*) evaluators.
    for ev in list_op(c, SERVICE, "list_evaluators", "evaluators", region, E, P):
        if str(ev.get("evaluatorType") or "") not in CUSTOM_EVALUATOR_TYPES:
            continue
        out["evaluators"].append({"id": ev.get("evaluatorId"), "name": ev.get("evaluatorName") or ev.get("evaluatorId"), "arn": ev.get("evaluatorArn") or "", "region": region,
                                  "evaluator_type": ev.get("evaluatorType"), "level": ev.get("level"), "status": ev.get("status")})
    for h in list_op(c, SERVICE, "list_harnesses", "harnesses", region, E, P):
        out["harnesses"].append({"id": h.get("harnessId"), "name": h.get("harnessName") or h.get("harnessId"), "arn": h.get("arn") or "", "region": region,
                                 "status": h.get("status"), "version": h.get("harnessVersion"), "created_at": iso(h.get("createdAt"))})

    # Agent registry: registries come from the control plane, discoverable records from `agent-registry`.
    reg_client = sm.get_client("agent-registry", region)
    for r in list_op(c, SERVICE, "list_registries", "registries", region, E, P):
        rid = str(r.get("registryId") or "")
        out["registries"].append({"id": rid, "name": r.get("name") or rid, "arn": r.get("registryArn") or "", "region": region, "status": r.get("status"),
                                  "authorizer_type": r.get("authorizerType") or ""})
        if not rid:
            continue
        for rec in list_op(reg_client, "agent-registry", "list_discoverable_registry_records", "registryRecords", region, E, P, registryId=rid):
            out["registry_records"].append({"id": rec.get("recordId"), "name": rec.get("displayName") or rec.get("name") or rec.get("recordId"), "arn": rec.get("recordArn") or "",
                                            "registry_id": rid, "region": region, "record_type": rec.get("recordType"), "status": rec.get("status"),
                                            "version": rec.get("recordVersion")})

    bda = sm.get_client("bedrock-data-automation", region)
    for p in list_op(bda, "bedrock-data-automation", "list_data_automation_projects", "projects", region, E, P):
        out["data_automation_projects"].append({"name": p.get("projectName"), "arn": p.get("projectArn") or "", "region": region, "stage": p.get("projectStage"),
                                                "project_type": p.get("projectType"), "created_at": iso(p.get("creationTime"))})
    return out
