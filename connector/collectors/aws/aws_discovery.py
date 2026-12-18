"""
AWS Stage 1: Read-Only Control-Plane Discovery (`connector/collectors/aws/aws_discovery.py`).

Services: lambda, bedrock (+agents, guardrails, knowledge bases, invocation logging), sagemaker,
ec2, ecs, eks, s3, cloudwatch (log groups) and cloudtrail.

Security rules enforced here:
- Lambda/ECS environment variables: NAMES ONLY, values are never read into the result.
- S3: bucket metadata, encryption and tags ONLY. Object contents are never listed or read.
- Bedrock agent instructions: only a SHA-256 digest (`prompts_ref`) is retained.
Every service/operation is isolated: `AccessDenied` is recorded and the scan continues.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import date, datetime
from typing import Any, Callable

from collectors.aws.auth import (
    AccessDeniedError,
    AWSSessionManager,
    as_dict,
    call_with_retry,
    classify_error,
    extract_error_code,
    paginate_boto3,
    paginate_manual,
    record_collector_error,
)
from collectors.aws.confidence import (
    EvidenceItem,
    EvidenceSource,
    EvidenceStrength,
    TelemetryCoverage,
    make_evidence_id,
)
from collectors.aws.agentcore_discovery import AGENTCORE_DELTA_KEYS, collect_agentcore, collect_agentcore_delta
from collectors.aws.managed_ai_discovery import (
    Q_EXTRA_KEYS,
    VECTOR_BI_KEYS,
    collect_amazon_q,
    collect_identity_center,
    collect_managed_ai,
    collect_managed_ai_delta,
    collect_marketplace,
    collect_q_extras,
    collect_vector_and_bi,
)
from registry import AWS_AI_ENV_HINTS

MAX_S3_BUCKETS = 100
MAX_LOG_GROUPS = 500
WORKLOAD_TYPES: frozenset[tuple[str, str]] = frozenset(
    {
        ("lambda", "function"),
        ("ec2", "instance"),
        ("ecs", "service"),
        ("eks", "cluster"),
        ("sagemaker", "endpoint"),
        ("sagemaker", "notebook_instance"),
        ("sagemaker", "training_job"),
        ("sagemaker", "processing_job"),
        ("bedrock", "agent"),
        ("bedrock", "provisioned_throughput"),
        ("agentcore", "runtime"),
        ("agentcore", "gateway"),
        ("managed_ai", "service"),
        ("qbusiness", "application"),
        # playbook delta
        ("bedrock", "custom_model"), ("bedrock", "imported_model"), ("bedrock", "custom_model_deployment"), ("bedrock", "inference_profile"),
        ("bedrock", "marketplace_endpoint"), ("bedrock", "prompt_router"), ("bedrock", "flow"),
        ("agentcore", "browser"), ("agentcore", "code_interpreter"), ("agentcore", "harness"),
        ("sagemaker", "inference_component"), ("sagemaker", "transform_job"), ("sagemaker", "tuning_job"), ("sagemaker", "automl_job"),
        ("sagemaker", "hyperpod_cluster"),
        ("stepfunctions", "state_machine"), ("apprunner", "service"), ("ecs", "task_definition"), ("eks", "nodegroup"), ("batch", "job_definition"),
        ("s3vectors", "vector_bucket"), ("aoss", "vector_collection"), ("qapps", "app"), ("qconnect", "assistant"),
        ("cross_service", "ai_resource"),
    }
)


from collectors.aws.common import _isolated, get_op, iso, list_op, sha256_ref, tags_to_dict  # noqa: E402,F401
from collectors.aws.common import ai_package_hits, is_gpu_instance_type  # noqa: E402


# --------------------------------------------------------------------------- per-service collectors


def _collect_lambda(sm: AWSSessionManager, region: str, acct: str, E: list, P: list) -> list[dict[str, Any]]:
    client = sm.get_client("lambda", region)
    fns = _isolated("lambda:ListFunctions", lambda: paginate_boto3(client, "list_functions", "Functions", service="lambda", region=region), E, P, region=region, default=[])
    out: list[dict[str, Any]] = []
    for fn in fns:
        arn = str(fn.get("FunctionArn") or "")
        vpc = as_dict(fn.get("VpcConfig"))
        tags = _isolated("lambda:ListTags", lambda a=arn: call_with_retry(client.list_tags, service="lambda", region=region, Resource=a).get("Tags", {}), E, P, region=region, default=None)
        url_auth = None
        url_cfg = _isolated(
            "lambda:GetFunctionUrlConfig",
            lambda n=fn.get("FunctionName"): call_with_retry(client.get_function_url_config, service="lambda", region=region, FunctionName=n),
            [], [], region=region, default={},  # absence of a URL config is normal; not an error
        )
        if url_cfg:
            url_auth = str(url_cfg.get("AuthType") or "")
        fn_rec: dict[str, Any] = {
            "name": fn.get("FunctionName", ""),
            "arn": arn,
            "region": region,
            "runtime": fn.get("Runtime"),
            "role_arn": fn.get("Role"),
            # NAMES ONLY: values are discarded here and never leave this function.
            "env_var_names": sorted(str(k) for k in (as_dict(fn.get("Environment")).get("Variables") or {})),
            "vpc_id": vpc.get("VpcId") or "",
            "subnet_ids": list(vpc.get("SubnetIds") or []),
            "security_group_ids": list(vpc.get("SecurityGroupIds") or []),
            "function_url_auth_type": url_auth,
            "last_modified": iso(fn.get("LastModified")),
        }
        if tags is not None:
            fn_rec["tags"] = tags_to_dict(tags)
        out.append(fn_rec)
    return out


def _collect_bedrock(sm: AWSSessionManager, region: str, acct: str, E: list, P: list) -> dict[str, Any]:
    br = sm.get_client("bedrock", region)
    ag = sm.get_client("bedrock-agent", region)
    res: dict[str, Any] = {
        "foundation_models": [], "provisioned_throughputs": [], "agents": [],
        "guardrails": [], "knowledge_bases": [], "invocation_logging": {},
    }
    models = _isolated("bedrock:ListFoundationModels", lambda: call_with_retry(br.list_foundation_models, service="bedrock", region=region).get("modelSummaries", []), E, P, region=region, default=[])
    res["foundation_models"] = [
        {"model_id": m.get("modelId"), "provider": m.get("providerName"), "region": region} for m in models
    ]
    for p in _isolated("bedrock:ListProvisionedModelThroughputs", lambda: paginate_manual(br, "list_provisioned_model_throughputs", "provisionedModelSummaries", service="bedrock", region=region), E, P, region=region, default=[]):
        res["provisioned_throughputs"].append(
            {
                "name": p.get("provisionedModelName"), "arn": p.get("provisionedModelArn"), "region": region,
                "model_arn": p.get("modelArn"), "status": p.get("status"), "model_units": p.get("modelUnits"),
            }
        )
    for g in _isolated("bedrock:ListGuardrails", lambda: paginate_manual(br, "list_guardrails", "guardrails", service="bedrock", region=region), E, P, region=region, default=[]):
        res["guardrails"].append({"id": g.get("id"), "arn": g.get("arn"), "name": g.get("name"), "status": g.get("status"), "region": region})
    for kb in _isolated("bedrock:ListKnowledgeBases", lambda: paginate_manual(ag, "list_knowledge_bases", "knowledgeBaseSummaries", service="bedrock-agent", region=region), E, P, region=region, default=[]):
        kb_id = str(kb.get("knowledgeBaseId") or "")
        buckets: list[str] = []
        for ds in _isolated("bedrock:ListDataSources", lambda k=kb_id: paginate_manual(ag, "list_data_sources", "dataSourceSummaries", service="bedrock-agent", region=region, knowledgeBaseId=k), E, P, region=region, default=[]):
            det = as_dict(_isolated("bedrock:GetDataSource", lambda k=kb_id, d=ds.get("dataSourceId"): call_with_retry(ag.get_data_source, service="bedrock-agent", region=region, knowledgeBaseId=k, dataSourceId=d).get("dataSource", {}), E, P, region=region, default={}))
            barn = str(as_dict(as_dict(det.get("dataSourceConfiguration")).get("s3Configuration")).get("bucketArn") or "")
            if barn.startswith("arn:aws:s3:::"):
                buckets.append(barn.split(":::", 1)[1].split("/")[0])  # bucket NAME only; no object access
        res["knowledge_bases"].append({"id": kb_id, "name": kb.get("name"), "status": kb.get("status"), "region": region, "bucket_names": buckets})

    summaries = _isolated("bedrock:ListAgents", lambda: paginate_manual(ag, "list_agents", "agentSummaries", service="bedrock-agent", region=region), E, P, region=region, default=[])
    for s in summaries:
        aid = str(s.get("agentId") or "")
        detail = as_dict(_isolated("bedrock:GetAgent", lambda a=aid: call_with_retry(ag.get_agent, service="bedrock-agent", region=region, agentId=a).get("agent", {}), E, P, region=region, default={}))
        groups = _isolated("bedrock:ListAgentActionGroups", lambda a=aid: paginate_manual(ag, "list_agent_action_groups", "actionGroupSummaries", service="bedrock-agent", region=region, agentId=a, agentVersion="DRAFT"), E, P, region=region, default=[])
        kbs = _isolated("bedrock:ListAgentKnowledgeBases", lambda a=aid: paginate_manual(ag, "list_agent_knowledge_bases", "agentKnowledgeBaseSummaries", service="bedrock-agent", region=region, agentId=a, agentVersion="DRAFT"), E, P, region=region, default=[])
        guard = as_dict(detail.get("guardrailConfiguration"))
        arn = str(detail.get("agentArn") or f"arn:aws:bedrock:{region}:{acct}:agent/{aid}")
        tag_resp = _isolated(
            "bedrock:ListTagsForResource",
            lambda a=arn: call_with_retry(ag.list_tags_for_resource, service="bedrock-agent", region=region, resourceArn=a),
            E, P, region=region, default=None,
        )
        agent_rec: dict[str, Any] = {
            "id": aid,
            "name": s.get("agentName") or aid,
            "arn": arn,
            "region": region,
            "status": s.get("agentStatus"),
            "foundation_model": detail.get("foundationModel"),
            "role_arn": detail.get("agentResourceRoleArn"),
            "guardrail_id": guard.get("guardrailIdentifier") or "",
            "has_guardrail": bool(guard.get("guardrailIdentifier")),
            "prompts_ref": sha256_ref(str(detail.get("instruction") or "")) if detail.get("instruction") else "",
            "action_groups": [{"name": g.get("actionGroupName"), "state": g.get("actionGroupState")} for g in groups],
            "knowledge_bases": [{"id": k.get("knowledgeBaseId"), "state": k.get("knowledgeBaseState")} for k in kbs],
            "created_at": iso(detail.get("createdAt")),
            "updated_at": iso(s.get("updatedAt") or detail.get("updatedAt")),
        }
        if isinstance(tag_resp, dict) and isinstance(tag_resp.get("tags"), dict):
            agent_rec["tags"] = tags_to_dict(tag_resp["tags"])
        res["agents"].append(agent_rec)

    def _logging() -> dict[str, Any]:
        cfg = as_dict(call_with_retry(br.get_model_invocation_logging_configuration, service="bedrock", region=region).get("loggingConfig"))
        dests = [k for k in ("cloudWatchConfig", "s3Config") if cfg.get(k)]
        return {"enabled": bool(dests), "destinations": dests, "log_group": str(as_dict(cfg.get("cloudWatchConfig")).get("logGroupName") or "")}

    res["invocation_logging"][region] = _isolated("bedrock:GetModelInvocationLoggingConfiguration", _logging, E, P, region=region, default={"enabled": None, "destinations": []})
    return res


def _collect_sagemaker(sm: AWSSessionManager, region: str, acct: str, E: list, P: list) -> dict[str, list[dict[str, Any]]]:
    c = sm.get_client("sagemaker", region)
    out: dict[str, list[dict[str, Any]]] = {"endpoints": [], "models": [], "notebooks": [], "training_jobs": [], "processing_jobs": []}
    for ep in _isolated("sagemaker:ListEndpoints", lambda: paginate_boto3(c, "list_endpoints", "Endpoints", service="sagemaker", region=region), E, P, region=region, default=[]):
        name = str(ep.get("EndpointName") or "")
        d = as_dict(_isolated("sagemaker:DescribeEndpoint", lambda n=name: call_with_retry(c.describe_endpoint, service="sagemaker", region=region, EndpointName=n), E, P, region=region, default={}))
        cfg_name = str(d.get("EndpointConfigName") or "")
        cfg = as_dict(_isolated("sagemaker:DescribeEndpointConfig", lambda n=cfg_name: call_with_retry(c.describe_endpoint_config, service="sagemaker", region=region, EndpointConfigName=n), E, P, region=region, default={})) if cfg_name else {}
        arn = str(ep.get("EndpointArn") or "")
        tags = _isolated("sagemaker:ListTags", lambda a=arn: call_with_retry(c.list_tags, service="sagemaker", region=region, ResourceArn=a).get("Tags", []), E, P, region=region, default=None)
        ep_rec: dict[str, Any] = {
            "name": name, "arn": arn, "region": region, "status": ep.get("EndpointStatus"),
            "endpoint_config": cfg_name,
            "kms_key_id": cfg.get("KmsKeyId") or "",
            "encrypted": bool(cfg.get("KmsKeyId")) if cfg else None,
            "data_capture_enabled": bool(as_dict(cfg.get("DataCaptureConfig")).get("EnableCapture")) if cfg else None,
            "models": [v.get("ModelName") for v in cfg.get("ProductionVariants", []) or [] if v.get("ModelName")],
            "created_at": iso(ep.get("CreationTime")), "updated_at": iso(ep.get("LastModifiedTime")),
        }
        if tags is not None:
            ep_rec["tags"] = tags_to_dict(tags)
        out["endpoints"].append(ep_rec)
    for m in _isolated("sagemaker:ListModels", lambda: paginate_boto3(c, "list_models", "Models", service="sagemaker", region=region), E, P, region=region, default=[]):
        out["models"].append({"name": m.get("ModelName"), "arn": m.get("ModelArn"), "region": region, "created_at": iso(m.get("CreationTime"))})
    for nb in _isolated("sagemaker:ListNotebookInstances", lambda: paginate_boto3(c, "list_notebook_instances", "NotebookInstances", service="sagemaker", region=region), E, P, region=region, default=[]):
        nname = str(nb.get("NotebookInstanceName") or "")
        d = as_dict(_isolated("sagemaker:DescribeNotebookInstance", lambda n=nname: call_with_retry(c.describe_notebook_instance, service="sagemaker", region=region, NotebookInstanceName=n), E, P, region=region, default={}))
        out["notebooks"].append(
            {
                "name": nname, "arn": nb.get("NotebookInstanceArn"), "region": region, "status": nb.get("NotebookInstanceStatus"),
                "role_arn": d.get("RoleArn"), "direct_internet_access": d.get("DirectInternetAccess"),
                "kms_key_id": d.get("KmsKeyId") or "", "vpc_subnet_id": d.get("SubnetId") or "",
                "created_at": iso(nb.get("CreationTime")),
            }
        )
    for key, op, rk, nk, ak in (
        ("training_jobs", "list_training_jobs", "TrainingJobSummaries", "TrainingJobName", "TrainingJobArn"),
        ("processing_jobs", "list_processing_jobs", "ProcessingJobSummaries", "ProcessingJobName", "ProcessingJobArn"),
    ):
        for j in _isolated(f"sagemaker:{op}", lambda o=op, r=rk: call_with_retry(getattr(c, o), service="sagemaker", region=region, MaxResults=50).get(r, []), E, P, region=region, default=[]):
            out[key].append({"name": j.get(nk), "arn": j.get(ak), "region": region, "status": j.get(nk.replace("Name", "Status")), "created_at": iso(j.get("CreationTime"))})
    return out


def _collect_sagemaker_extras(sm: AWSSessionManager, region: str, acct: str, E: list, P: list, endpoints: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Pipelines, Studio domains, model package groups (+approval status), Model Monitor schedules, lineage."""
    c = sm.get_client("sagemaker", region)
    out: dict[str, list[dict[str, Any]]] = {"pipelines": [], "domains": [], "model_package_groups": [], "model_packages": [], "monitoring_schedules": [], "lineage": []}
    for p in _isolated("sagemaker:ListPipelines", lambda: paginate_manual(c, "list_pipelines", "PipelineSummaries", token_param="NextToken", token_response_key="NextToken", service="sagemaker", region=region), E, P, region=region, default=[]):
        out["pipelines"].append({"name": p.get("PipelineName"), "arn": p.get("PipelineArn"), "region": region, "role_arn": p.get("RoleArn") or "", "last_execution": iso(p.get("LastExecutionTime")), "created_at": iso(p.get("CreationTime"))})
    for d in _isolated("sagemaker:ListDomains", lambda: paginate_manual(c, "list_domains", "Domains", token_param="NextToken", token_response_key="NextToken", service="sagemaker", region=region), E, P, region=region, default=[]):
        did = str(d.get("DomainId") or "")
        dd = as_dict(_isolated("sagemaker:DescribeDomain", lambda i=did: call_with_retry(c.describe_domain, service="sagemaker", region=region, DomainId=i), E, P, region=region, default={})) if did else {}
        out["domains"].append({
            "id": did, "name": d.get("DomainName"), "arn": d.get("DomainArn"), "region": region, "status": d.get("Status"),
            "app_network_access": dd.get("AppNetworkAccessType") or "", "vpc_id": dd.get("VpcId") or "", "kms_key_id": dd.get("KmsKeyId") or "",
            "auth_mode": dd.get("AuthMode") or "", "internet_exposed": dd.get("AppNetworkAccessType") == "PublicInternetOnly" if dd else None,
        })
    for g in _isolated("sagemaker:ListModelPackageGroups", lambda: paginate_manual(c, "list_model_package_groups", "ModelPackageGroupSummaryList", token_param="NextToken", token_response_key="NextToken", service="sagemaker", region=region), E, P, region=region, default=[]):
        gname = str(g.get("ModelPackageGroupName") or "")
        out["model_package_groups"].append({"name": gname, "arn": g.get("ModelPackageGroupArn"), "region": region, "status": g.get("ModelPackageGroupStatus")})
        for mp in _isolated("sagemaker:ListModelPackages", lambda n=gname: paginate_manual(c, "list_model_packages", "ModelPackageSummaryList", token_param="NextToken", token_response_key="NextToken", service="sagemaker", region=region, ModelPackageGroupName=n), E, P, region=region, default=[]):
            marn = str(mp.get("ModelPackageArn") or "")
            owner = marn.split(":")[4] if marn.count(":") >= 5 else ""
            out["model_packages"].append({
                "name": f"{gname}/{mp.get('ModelPackageVersion')}", "group": gname, "arn": marn, "region": region,
                "approval_status": mp.get("ModelApprovalStatus"), "marketplace": bool(owner and owner != acct), "created_at": iso(mp.get("CreationTime")),
            })
    for ms in _isolated("sagemaker:ListMonitoringSchedules", lambda: paginate_manual(c, "list_monitoring_schedules", "MonitoringScheduleSummaries", token_param="NextToken", token_response_key="NextToken", service="sagemaker", region=region), E, P, region=region, default=[]):
        out["monitoring_schedules"].append({"name": ms.get("MonitoringScheduleName"), "arn": ms.get("MonitoringScheduleArn"), "region": region, "status": ms.get("MonitoringScheduleStatus"), "endpoint": ms.get("EndpointName") or ""})
    starts = [str(e["arn"]) for e in endpoints if e.get("arn")][:10] + [m["arn"] for m in out["model_packages"] if m.get("arn")][:10]
    if starts:
        lin = as_dict(_isolated("sagemaker:QueryLineage", lambda: call_with_retry(c.query_lineage, service="sagemaker", region=region, StartArns=starts, Direction="Both", IncludeEdges=True, MaxDepth=3, MaxResults=50), E, P, region=region, default={}))
        names = {v.get("Arn"): v.get("Type") or v.get("LineageType") for v in lin.get("Vertices") or []}
        for e in lin.get("Edges") or []:
            out["lineage"].append({"source": e.get("SourceArn"), "destination": e.get("DestinationArn"), "association_type": e.get("AssociationType"), "source_type": names.get(e.get("SourceArn")), "destination_type": names.get(e.get("DestinationArn"))})
    return out


# --------------------------------------------------------------------------- playbook delta: Bedrock / SageMaker

BEDROCK_DELTA_KEYS: tuple[str, ...] = (
    "custom_models", "custom_model_deployments", "imported_models", "inference_profiles", "marketplace_endpoints", "prompt_routers",
    "automated_reasoning_policies", "customization_jobs", "invocation_jobs", "evaluation_jobs", "flows", "prompts",
)
SAGEMAKER_DELTA_KEYS: tuple[str, ...] = (
    "inference_components", "transform_jobs", "tuning_jobs", "automl_jobs", "hyperpod_clusters", "feature_groups", "partner_apps",
)


def _collect_bedrock_delta(sm: AWSSessionManager, region: str, acct: str, E: list, P: list) -> dict[str, list[dict[str, Any]]]:
    """Bedrock presence APIs from the playbook delta. Summary metadata only: names/ARNs/status/model ARNs.

    Free-text descriptions are hashed (`description_ref`); prompt templates are never fetched (no `GetPrompt`).
    """
    br = sm.get_client("bedrock", region)
    ag = sm.get_client("bedrock-agent", region)
    out: dict[str, list[dict[str, Any]]] = {k: [] for k in BEDROCK_DELTA_KEYS}

    def ref(text: Any) -> str:
        return sha256_ref(str(text)) if text else ""

    for m in list_op(br, "bedrock", "list_custom_models", "modelSummaries", region, E, P):
        out["custom_models"].append({"name": m.get("modelName"), "arn": m.get("modelArn") or "", "region": region, "base_model_arn": m.get("baseModelArn") or "",
                                     "customization_type": m.get("customizationType") or "", "status": m.get("modelStatus") or "",
                                     "owner_account_id": m.get("ownerAccountId") or "", "created_at": iso(m.get("creationTime"))})
    for d in list_op(br, "bedrock", "list_custom_model_deployments", "modelDeploymentSummaries", region, E, P):
        out["custom_model_deployments"].append({"name": d.get("customModelDeploymentName"), "arn": d.get("customModelDeploymentArn") or "", "region": region,
                                                "model_arn": d.get("modelArn") or "", "status": d.get("status") or "", "created_at": iso(d.get("createdAt"))})
    for m in list_op(br, "bedrock", "list_imported_models", "modelSummaries", region, E, P):
        out["imported_models"].append({"name": m.get("modelName"), "arn": m.get("modelArn") or "", "region": region, "architecture": m.get("modelArchitecture") or "",
                                       "created_at": iso(m.get("creationTime"))})
    # APPLICATION profiles are customer-created (SYSTEM_DEFINED cross-region profiles are AWS catalog noise).
    for p in list_op(br, "bedrock", "list_inference_profiles", "inferenceProfileSummaries", region, E, P, typeEquals="APPLICATION"):
        if str(p.get("type") or "APPLICATION") != "APPLICATION":
            continue
        out["inference_profiles"].append({"name": p.get("inferenceProfileName"), "id": p.get("inferenceProfileId") or "", "arn": p.get("inferenceProfileArn") or "",
                                          "region": region, "status": p.get("status") or "", "type": p.get("type") or "APPLICATION",
                                          "models": [str(x.get("modelArn")) for x in p.get("models") or [] if x.get("modelArn")],
                                          "description_ref": ref(p.get("description")), "created_at": iso(p.get("createdAt"))})
    for e in list_op(br, "bedrock", "list_marketplace_model_endpoints", "marketplaceModelEndpoints", region, E, P):
        arn = str(e.get("endpointArn") or "")
        out["marketplace_endpoints"].append({"name": arn.rsplit("/", 1)[-1] or arn, "arn": arn, "region": region, "model_source": e.get("modelSourceIdentifier") or "",
                                             "status": e.get("status") or "", "created_at": iso(e.get("createdAt"))})
    for r in list_op(br, "bedrock", "list_prompt_routers", "promptRouterSummaries", region, E, P, type="custom"):
        if str(r.get("type") or "custom").lower() != "custom":
            continue
        out["prompt_routers"].append({"name": r.get("promptRouterName"), "arn": r.get("promptRouterArn") or "", "region": region, "status": r.get("status") or "",
                                      "models": [str(x.get("modelArn")) for x in r.get("models") or [] if x.get("modelArn")],
                                      "fallback_model": as_dict(r.get("fallbackModel")).get("modelArn") or "", "created_at": iso(r.get("createdAt"))})
    for p in list_op(br, "bedrock", "list_automated_reasoning_policies", "automatedReasoningPolicySummaries", region, E, P):
        out["automated_reasoning_policies"].append({"name": p.get("name"), "id": p.get("policyId") or "", "arn": p.get("policyArn") or "", "region": region,
                                                    "version": p.get("version") or "", "created_at": iso(p.get("createdAt"))})
    for j in list_op(br, "bedrock", "list_model_customization_jobs", "modelCustomizationJobSummaries", region, E, P, max_pages=2):
        out["customization_jobs"].append({"name": j.get("jobName"), "arn": j.get("jobArn") or "", "region": region, "status": j.get("status") or "",
                                          "base_model_arn": j.get("baseModelArn") or "", "custom_model_arn": j.get("customModelArn") or "",
                                          "customization_type": j.get("customizationType") or "", "created_at": iso(j.get("creationTime"))})
    for j in list_op(br, "bedrock", "list_model_invocation_jobs", "invocationJobSummaries", region, E, P, max_pages=2):
        # Batch-inference input/output S3 locations are not retained (bucket contents are never read anyway).
        out["invocation_jobs"].append({"name": j.get("jobName"), "arn": j.get("jobArn") or "", "region": region, "status": j.get("status") or "",
                                       "model_id": j.get("modelId") or "", "role_arn": j.get("roleArn") or "", "created_at": iso(j.get("submitTime"))})
    for j in list_op(br, "bedrock", "list_evaluation_jobs", "jobSummaries", region, E, P, max_pages=2):
        out["evaluation_jobs"].append({"name": j.get("jobName"), "arn": j.get("jobArn") or "", "region": region, "status": j.get("status") or "",
                                       "job_type": j.get("jobType") or "", "models": list(j.get("modelIdentifiers") or [])[:10], "created_at": iso(j.get("creationTime"))})
    for f in list_op(ag, "bedrock-agent", "list_flows", "flowSummaries", region, E, P):
        out["flows"].append({"name": f.get("name"), "id": f.get("id") or "", "arn": f.get("arn") or "", "region": region, "status": f.get("status") or "",
                             "version": f.get("version") or "", "description_ref": ref(f.get("description")), "created_at": iso(f.get("createdAt"))})
    for p in list_op(ag, "bedrock-agent", "list_prompts", "promptSummaries", region, E, P):
        # Prompt Management: only the summary. The template text (GetPrompt) is intentionally never requested.
        out["prompts"].append({"name": p.get("name"), "id": p.get("id") or "", "arn": p.get("arn") or "", "region": region, "version": p.get("version") or "",
                               "prompts_ref": ref(p.get("description")), "created_at": iso(p.get("createdAt"))})
    return out


def _collect_sagemaker_delta(sm: AWSSessionManager, region: str, acct: str, E: list, P: list) -> dict[str, list[dict[str, Any]]]:
    """SageMaker presence APIs from the playbook delta (summaries only; no data/artifact access)."""
    c = sm.get_client("sagemaker", region)
    out: dict[str, list[dict[str, Any]]] = {k: [] for k in SAGEMAKER_DELTA_KEYS}
    specs: tuple[tuple[str, str, str, str, str, str], ...] = (
        ("inference_components", "list_inference_components", "InferenceComponents", "InferenceComponentName", "InferenceComponentArn", "InferenceComponentStatus"),
        ("transform_jobs", "list_transform_jobs", "TransformJobSummaries", "TransformJobName", "TransformJobArn", "TransformJobStatus"),
        ("tuning_jobs", "list_hyper_parameter_tuning_jobs", "HyperParameterTuningJobSummaries", "HyperParameterTuningJobName", "HyperParameterTuningJobArn", "HyperParameterTuningJobStatus"),
        ("automl_jobs", "list_auto_ml_jobs", "AutoMLJobSummaries", "AutoMLJobName", "AutoMLJobArn", "AutoMLJobStatus"),
        ("hyperpod_clusters", "list_clusters", "ClusterSummaries", "ClusterName", "ClusterArn", "ClusterStatus"),
        ("feature_groups", "list_feature_groups", "FeatureGroupSummaries", "FeatureGroupName", "FeatureGroupArn", "FeatureGroupStatus"),
        ("partner_apps", "list_partner_apps", "Summaries", "Name", "Arn", "Status"),
    )
    for key, op, rk, nk, ak, stk in specs:
        for it in list_op(c, "sagemaker", op, rk, region, E, P, token="NextToken", max_pages=3):
            row = {"name": it.get(nk), "arn": it.get(ak) or "", "region": region, "status": it.get(stk) or "", "created_at": iso(it.get("CreationTime"))}
            if key == "inference_components":
                row["endpoint"] = it.get("EndpointName") or ""
            if key == "partner_apps":
                row["app_type"] = it.get("Type") or ""
            out[key].append(row)
    return out


# --------------------------------------------------------------------------- playbook delta: serverless / container AI hosts

SERVERLESS_DELTA_KEYS: tuple[str, ...] = (
    "lambda_details", "state_machines", "app_runner_services", "ecr_repositories", "ecs_task_definitions", "eks_nodegroups",
    "batch_compute_environments", "batch_job_definitions",
)
MAX_LAMBDA_DETAILS = 200
MAX_ECR_REPOS = 50
MAX_TASK_DEFINITIONS = 50
AI_IMAGE_HINTS: tuple[str, ...] = (
    "vllm", "ollama", "tgi", "text-generation-inference", "triton", "huggingface", "pytorch", "tensorflow", "sagemaker",
    "deep-learning-containers", "llama", "mistral", "langchain", "nvidia", "neuron", "comfyui", "stable-diffusion", "openai", "anthropic",
)
_SFN_AI_RE = re.compile(r"(arn:aws[a-z-]*:states:::(bedrock|sagemaker)[:a-zA-Z.]*|arn:aws[a-z-]*:(bedrock|sagemaker):[^\"'\s]*)")


def _image_ai_hints(image: Any) -> list[str]:
    s = str(image or "").lower()
    return sorted({h for h in AI_IMAGE_HINTS if h in s})


def _gpu_requirements(container: dict[str, Any]) -> bool:
    return any(str(r.get("type") or "").upper() == "GPU" for r in container.get("resourceRequirements") or [] if isinstance(r, dict))


def _sfn_ai_integrations(definition: str) -> list[str]:
    """AI service integrations referenced by an ASL definition. The definition itself is never stored."""
    found: set[str] = set()
    for m in _SFN_AI_RE.finditer(definition or ""):
        val = m.group(0)
        # Keep only the integration / service prefix (e.g. `arn:aws:states:::bedrock:invokeModel`), never parameters.
        found.add(val if ":states:::" in val else ":".join(val.split(":")[:3]) + ":*")
    return sorted(found)


def _collect_serverless_ai(sm: AWSSessionManager, region: str, acct: str, E: list, P: list, inv: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Serverless / container ML hosts. NAMES and metadata only.

    - Lambda `GetFunction`: layer ARNs + package-type/image URI; the presigned `Code.Location` URL is discarded, env values never kept.
    - Step Functions: the ASL definition is scanned in memory for bedrock:/sagemaker: integrations, then discarded.
    - App Runner / Batch / ECS: env var and secret NAMES only.
    - ECR: manifest metadata (media type, layer count, size) + scan-finding PACKAGE NAMES only. No layer blobs are downloaded.
    """
    out: dict[str, list[dict[str, Any]]] = {k: [] for k in SERVERLESS_DELTA_KEYS}
    lam = sm.get_client("lambda", region)
    layer_cache: dict[str, dict[str, Any]] = {}
    for fn in [f for f in inv.get("lambda") or [] if f.get("region") == region][:MAX_LAMBDA_DETAILS]:
        name = str(fn.get("name") or "")
        g = get_op(lam, "lambda", "get_function", region, E, P, FunctionName=name)
        if not g:
            continue
        cfg = as_dict(g.get("Configuration"))
        layers: list[dict[str, Any]] = []
        for ly in cfg.get("Layers") or []:
            larn = str(as_dict(ly).get("Arn") or "")
            parts = larn.split(":")
            if len(parts) < 8:
                continue
            lname, lver = parts[6], parts[7]
            if larn not in layer_cache:
                lv = get_op(lam, "lambda", "get_layer_version", region, E, P, LayerName=":".join(parts[:7]), VersionNumber=int(lver) if lver.isdigit() else 0)
                layer_cache[larn] = {
                    "name": lname, "version": lver, "arn": larn,
                    "compatible_runtimes": list(lv.get("CompatibleRuntimes") or []),
                    # `Content.Location` is a presigned download URL: never stored, never followed.
                    "ai_hints": ai_package_hits([lname, *str(lv.get("Description") or "").replace(",", " ").split()]),
                }
            layers.append(layer_cache[larn])
        code = as_dict(g.get("Code"))
        image = str(code.get("ImageUri") or "")
        hints = sorted({h for ly in layers for h in ly["ai_hints"]} | set(_image_ai_hints(image)))
        out["lambda_details"].append({
            "name": name, "arn": cfg.get("FunctionArn") or fn.get("arn") or "", "region": region, "package_type": cfg.get("PackageType") or "",
            "image_uri": image, "layers": layers, "architectures": list(cfg.get("Architectures") or []),
            "tracing_mode": as_dict(cfg.get("TracingConfig")).get("Mode") or "", "ai_hints": hints,
        })

    sfn = sm.get_client("stepfunctions", region)
    for s in list_op(sfn, "stepfunctions", "list_state_machines", "stateMachines", region, E, P, max_pages=5):
        arn = str(s.get("stateMachineArn") or "")
        d = get_op(sfn, "stepfunctions", "describe_state_machine", region, E, P, stateMachineArn=arn) if arn else {}
        integrations = _sfn_ai_integrations(str(d.get("definition") or ""))
        out["state_machines"].append({
            "name": s.get("name"), "arn": arn, "region": region, "type": s.get("type") or "", "role_arn": d.get("roleArn") or "",
            "ai_integrations": integrations, "invokes_ai": bool(integrations),
            "logging_level": as_dict(d.get("loggingConfiguration")).get("level") or "", "tracing": bool(as_dict(d.get("tracingConfiguration")).get("enabled")),
            "created_at": iso(s.get("creationDate")),
        })

    ar = sm.get_client("apprunner", region)
    for s in list_op(ar, "apprunner", "list_services", "ServiceSummaryList", region, E, P, token="NextToken", max_pages=5):
        arn = str(s.get("ServiceArn") or "")
        d = as_dict(get_op(ar, "apprunner", "describe_service", region, E, P, ServiceArn=arn).get("Service")) if arn else {}
        src = as_dict(d.get("SourceConfiguration"))
        img = as_dict(src.get("ImageRepository"))
        icfg = as_dict(img.get("ImageConfiguration")) or as_dict(as_dict(as_dict(src.get("CodeRepository")).get("CodeConfiguration")).get("CodeConfigurationValues"))
        image = str(img.get("ImageIdentifier") or "")
        out["app_runner_services"].append({
            "name": s.get("ServiceName"), "arn": arn, "region": region, "status": s.get("Status") or "", "url": s.get("ServiceUrl") or "",
            "image": image, "ai_hints": _image_ai_hints(image),
            # NAMES ONLY: values of runtime env vars / secrets are dropped here.
            "env_var_names": sorted(str(k) for k in (icfg.get("RuntimeEnvironmentVariables") or {})),
            "secret_names": sorted(str(k) for k in (icfg.get("RuntimeEnvironmentSecrets") or {})),
            "role_arn": as_dict(d.get("InstanceConfiguration")).get("InstanceRoleArn") or "",
            "egress_type": as_dict(as_dict(d.get("NetworkConfiguration")).get("EgressConfiguration")).get("EgressType") or "",
            "publicly_accessible": as_dict(as_dict(d.get("NetworkConfiguration")).get("IngressConfiguration")).get("IsPubliclyAccessible"),
            # Tags are not fetched for App Runner: omit the key (unknown) rather than claim it is untagged.
            "created_at": iso(s.get("CreatedAt")),
        })

    ecr = sm.get_client("ecr", region)
    for repo in list_op(ecr, "ecr", "describe_repositories", "repositories", region, E, P, max_pages=3)[:MAX_ECR_REPOS]:
        rname = str(repo.get("repositoryName") or "")
        images = list_op(ecr, "ecr", "describe_images", "imageDetails", region, E, P, max_pages=1, repositoryName=rname, maxResults=100)
        latest = max(images, key=lambda i: str(iso(i.get("imagePushedAt")))) if images else {}
        digest = str(latest.get("imageDigest") or "")
        manifest: dict[str, Any] = {}
        packages: list[str] = []
        sev: dict[str, Any] = {}
        if digest:
            bg = get_op(ecr, "ecr", "batch_get_image", region, E, P, repositoryName=rname, imageIds=[{"imageDigest": digest}])
            img = as_dict((bg.get("images") or [{}])[0])
            try:
                man = json.loads(str(img.get("imageManifest") or "{}"))
            except ValueError:
                man = {}
            man = man if isinstance(man, dict) else {}
            layers_ = man.get("layers") or man.get("manifests") or []
            manifest = {"media_type": img.get("imageManifestMediaType") or man.get("mediaType") or "", "layer_count": len(layers_) if isinstance(layers_, list) else 0,
                        "annotation_keys": sorted(str(k) for k in as_dict(man.get("annotations")))}
            fs = get_op(ecr, "ecr", "describe_image_scan_findings", region, E, P, repositoryName=rname, imageId={"imageDigest": digest}, maxResults=1000)
            sf = as_dict(fs.get("imageScanFindings"))
            sev = dict(as_dict(sf.get("findingSeverityCounts")))
            names: set[str] = set()
            for f in sf.get("findings") or []:
                for a in as_dict(f).get("attributes") or []:
                    if as_dict(a).get("key") == "package_name":
                        names.add(str(a.get("value") or ""))
            for f in sf.get("enhancedFindings") or []:
                for p in as_dict(as_dict(f).get("packageVulnerabilityDetails")).get("vulnerablePackages") or []:
                    names.add(str(as_dict(p).get("name") or ""))
            packages = ai_package_hits(names)
        hints = sorted(set(_image_ai_hints(rname)) | set(packages))
        out["ecr_repositories"].append({
            "name": rname, "arn": repo.get("repositoryArn") or "", "region": region, "uri": repo.get("repositoryUri") or "",
            "scan_on_push": bool(as_dict(repo.get("imageScanningConfiguration")).get("scanOnPush")), "image_count": len(images),
            "latest_digest": digest, "latest_tags": list(latest.get("imageTags") or [])[:5], "manifest": manifest,
            "finding_severity_counts": sev, "ai_packages": packages, "ai_hints": hints, "created_at": iso(repo.get("createdAt")),
        })

    ecs = sm.get_client("ecs", region)
    used = {str(s.get("task_definition") or "") for s in inv.get("ecs") or []}
    tds = list_op(ecs, "ecs", "list_task_definitions", "taskDefinitionArns", region, E, P, max_pages=3, status="ACTIVE", sort="DESC")
    seen_families: set[str] = set()
    for td_arn in tds:
        family = str(td_arn).rsplit("/", 1)[-1].rsplit(":", 1)[0]
        if family in seen_families or td_arn in used:
            continue
        seen_families.add(family)
        if len(out["ecs_task_definitions"]) >= MAX_TASK_DEFINITIONS:
            break
        td = as_dict(get_op(ecs, "ecs", "describe_task_definition", region, E, P, taskDefinition=td_arn).get("taskDefinition"))
        cts = [as_dict(c) for c in td.get("containerDefinitions") or []]
        images = [str(c.get("image") or "") for c in cts]
        out["ecs_task_definitions"].append({
            "name": family, "arn": td_arn, "region": region, "role_arn": td.get("taskRoleArn") or "",
            "images": images, "gpu": any(_gpu_requirements(c) for c in cts), "ai_hints": sorted({h for i in images for h in _image_ai_hints(i)}),
            "env_var_names": sorted({str(e.get("name")) for c in cts for e in c.get("environment") or []}),
            "secret_names": sorted({str(e.get("name")) for c in cts for e in c.get("secrets") or []}),
        })

    eks = sm.get_client("eks", region)
    for cl in [c for c in inv.get("eks") or [] if c.get("region") == region]:
        cname = str(cl.get("name") or "")
        for ng in list_op(eks, "eks", "list_nodegroups", "nodegroups", region, E, P, clusterName=cname):
            d = as_dict(get_op(eks, "eks", "describe_nodegroup", region, E, P, clusterName=cname, nodegroupName=ng).get("nodegroup"))
            types = [str(t) for t in d.get("instanceTypes") or []]
            ami = str(d.get("amiType") or "")
            out["eks_nodegroups"].append({
                "name": f"{cname}/{ng}", "arn": d.get("nodegroupArn") or "", "cluster": cname, "region": region, "instance_types": types, "ami_type": ami,
                "gpu": any(is_gpu_instance_type(t) for t in types) or any(k in ami.upper() for k in ("GPU", "NVIDIA", "NEURON")),
                "role_arn": d.get("nodeRole") or "", "status": d.get("status") or "", "tags": tags_to_dict(d.get("tags")),
            })

    bt = sm.get_client("batch", region)
    for ce in list_op(bt, "batch", "describe_compute_environments", "computeEnvironments", region, E, P, max_pages=3):
        cr = as_dict(ce.get("computeResources"))
        types = [str(t) for t in cr.get("instanceTypes") or []]
        out["batch_compute_environments"].append({
            "name": ce.get("computeEnvironmentName"), "arn": ce.get("computeEnvironmentArn") or "", "region": region, "state": ce.get("state") or "",
            "instance_types": types, "gpu": any(is_gpu_instance_type(t) for t in types), "image_id": cr.get("imageId") or "",
        })
    for jd in list_op(bt, "batch", "describe_job_definitions", "jobDefinitions", region, E, P, max_pages=3, status="ACTIVE"):
        cp = as_dict(jd.get("containerProperties"))
        image = str(cp.get("image") or "")
        out["batch_job_definitions"].append({
            "name": jd.get("jobDefinitionName"), "arn": jd.get("jobDefinitionArn") or "", "region": region, "image": image,
            "gpu": _gpu_requirements(cp), "ai_hints": _image_ai_hints(image), "role_arn": cp.get("jobRoleArn") or "",
            "env_var_names": sorted(str(e.get("name")) for e in cp.get("environment") or []),
            "secret_names": sorted(str(e.get("name")) for e in cp.get("secrets") or []),
        })
    return out


def extend_inventory_skeleton(inv: dict[str, Any]) -> dict[str, Any]:
    """Add the playbook-delta sections to an inventory (idempotent). Every section is dict[str, list] or a flat list so the
    Organizations merge (one level deep) and older stored scans keep working."""
    for sect, keys in (("bedrock", BEDROCK_DELTA_KEYS), ("sagemaker", SAGEMAKER_DELTA_KEYS), ("agentcore", AGENTCORE_DELTA_KEYS),
                       ("amazon_q", Q_EXTRA_KEYS), ("vector_bi", VECTOR_BI_KEYS), ("serverless_ai", SERVERLESS_DELTA_KEYS)):
        tgt = inv.setdefault(sect, {})
        for k in keys:
            tgt.setdefault(k, [])
    from collectors.aws.cross_service_discovery import CROSS_SERVICE_KEYS  # local: avoids a cycle at import time

    cs = inv.setdefault("cross_service", {})
    for k in CROSS_SERVICE_KEYS:
        cs.setdefault(k, [])
    inv.setdefault("region_scope", {"enabled": [], "opt_in": [], "scanned": [], "skipped_enabled": [], "source": "not_checked"})
    return inv


def _deep_learning_ami_ids(sm: AWSSessionManager, region: str, E: list, P: list) -> set[str]:
    """Official AWS Deep Learning AMI ids from the PUBLIC `/aws/service/deeplearning/ami` namespace (AWS-owned, not customer data)."""
    c = sm.get_client("ssm", region)
    params = list_op(c, "ssm", "get_parameters_by_path", "Parameters", region, E, P, token="NextToken", max_pages=30,
                     Path="/aws/service/deeplearning/ami", Recursive=True, MaxResults=10)
    return {str(p.get("Value")) for p in params if re.fullmatch(r"ami-[0-9a-f]{8,17}", str(p.get("Value") or ""))}


def _collect_ec2(sm: AWSSessionManager, region: str, acct: str, E: list, P: list) -> list[dict[str, Any]]:
    c = sm.get_client("ec2", region)
    res = _isolated("ec2:DescribeInstances", lambda: paginate_boto3(c, "describe_instances", "Reservations", service="ec2", region=region), E, P, region=region, default=[])
    out = []
    for r in res:
        for i in r.get("Instances", []) or []:
            tags = tags_to_dict(i.get("Tags"))
            iid = str(i.get("InstanceId") or "")
            out.append(
                {
                    "name": tags.get("Name") or iid, "id": iid, "arn": f"arn:aws:ec2:{region}:{acct}:instance/{iid}",
                    "region": region, "state": as_dict(i.get("State")).get("Name"), "vpc_id": i.get("VpcId") or "",
                    "subnet_id": i.get("SubnetId") or "", "private_ip": i.get("PrivateIpAddress") or "",
                    "public_ip": i.get("PublicIpAddress") or "",
                    "role_arn": as_dict(i.get("IamInstanceProfile")).get("Arn") or "",
                    "instance_type": i.get("InstanceType") or "", "image_id": i.get("ImageId") or "",
                    "gpu": is_gpu_instance_type(i.get("InstanceType")), "deep_learning_ami": False,
                    "launch_time": iso(i.get("LaunchTime")), "tags": tags,
                }
            )
    return out


def _collect_ecs(sm: AWSSessionManager, region: str, acct: str, E: list, P: list) -> list[dict[str, Any]]:
    c = sm.get_client("ecs", region)
    out: list[dict[str, Any]] = []
    clusters = _isolated("ecs:ListClusters", lambda: paginate_boto3(c, "list_clusters", "clusterArns", service="ecs", region=region), E, P, region=region, default=[])
    for carn in clusters:
        sarns = _isolated("ecs:ListServices", lambda a=carn: paginate_boto3(c, "list_services", "serviceArns", service="ecs", region=region, cluster=a), E, P, region=region, default=[])
        for i in range(0, len(sarns), 10):
            desc = _isolated("ecs:DescribeServices", lambda a=carn, ch=sarns[i : i + 10]: call_with_retry(c.describe_services, service="ecs", region=region, cluster=a, services=ch, include=["TAGS"]).get("services", []), E, P, region=region, default=[])
            for s in desc:
                td_arn = str(s.get("taskDefinition") or "")
                td = as_dict(_isolated("ecs:DescribeTaskDefinition", lambda a=td_arn: call_with_retry(c.describe_task_definition, service="ecs", region=region, taskDefinition=a).get("taskDefinition", {}), E, P, region=region, default={}))
                awsvpc = as_dict(as_dict(s.get("networkConfiguration")).get("awsvpcConfiguration"))
                subnets = awsvpc.get("subnets") or []
                out.append(
                    {
                        "name": s.get("serviceName"), "arn": s.get("serviceArn"), "cluster_arn": carn, "region": region,
                        "status": s.get("status"), "task_definition": td_arn, "subnet_ids": list(subnets),
                        "security_group_ids": list(awsvpc.get("securityGroups") or []),
                        "assign_public_ip": str(awsvpc.get("assignPublicIp") or ""),
                        "role_arn": td.get("taskRoleArn") or "", "execution_role_arn": td.get("executionRoleArn") or "",
                        "containers": [
                            {
                                "name": ct.get("name"), "image": ct.get("image"),
                                "env_var_names": sorted(str(e.get("name")) for e in ct.get("environment", []) or []),
                                "secret_names": sorted(str(e.get("name")) for e in ct.get("secrets", []) or []),
                            }
                            for ct in td.get("containerDefinitions", []) or []
                        ],
                        "tags": tags_to_dict([{"Key": t.get("key"), "Value": t.get("value")} for t in s.get("tags", []) or []]),
                    }
                )
    return out


def _collect_eks(sm: AWSSessionManager, region: str, acct: str, E: list, P: list) -> list[dict[str, Any]]:
    c = sm.get_client("eks", region)
    out = []
    for name in _isolated("eks:ListClusters", lambda: paginate_boto3(c, "list_clusters", "clusters", service="eks", region=region), E, P, region=region, default=[]):
        d = as_dict(_isolated("eks:DescribeCluster", lambda n=name: call_with_retry(c.describe_cluster, service="eks", region=region, name=n).get("cluster", {}), E, P, region=region, default={}))
        vpc = as_dict(d.get("resourcesVpcConfig"))
        out.append(
            {
                "name": name, "arn": d.get("arn") or f"arn:aws:eks:{region}:{acct}:cluster/{name}", "region": region,
                "status": d.get("status"), "role_arn": d.get("roleArn") or "", "vpc_id": vpc.get("vpcId") or "",
                "endpoint_public_access": vpc.get("endpointPublicAccess"), "version": d.get("version"),
                "tags": tags_to_dict(d.get("tags")),
            }
        )
    return out


def _collect_s3(sm: AWSSessionManager, region: str, acct: str, E: list, P: list) -> list[dict[str, Any]]:
    """Bucket metadata/encryption/tags only. Never lists or reads objects."""
    c = sm.get_client("s3", region)
    buckets = _isolated("s3:ListBuckets", lambda: call_with_retry(c.list_buckets, service="s3", region=region).get("Buckets", []), E, P, region=region, default=[])
    out = []
    for b in buckets[:MAX_S3_BUCKETS]:
        n = str(b.get("Name") or "")
        loc = _isolated("s3:GetBucketLocation", lambda x=n: call_with_retry(c.get_bucket_location, service="s3", region=region, Bucket=x).get("LocationConstraint"), E, P, region=region, default=None)
        enc: dict[str, Any]
        try:
            rules = as_dict(call_with_retry(c.get_bucket_encryption, service="s3", region=region, Bucket=n).get("ServerSideEncryptionConfiguration")).get("Rules", [])
            enc = {"enabled": True, "algorithms": [as_dict(as_dict(r).get("ApplyServerSideEncryptionByDefault")).get("SSEAlgorithm") for r in rules]}
        except Exception as exc:  # noqa: BLE001
            code = getattr(exc, "response", {}).get("Error", {}).get("Code", "") if hasattr(exc, "response") else ""
            if code == "ServerSideEncryptionConfigurationNotFoundError":
                enc = {"enabled": False, "algorithms": []}
            else:
                enc = {"enabled": None, "algorithms": []}
                cl = classify_error(exc, service="s3", region=region)
                if isinstance(cl, AccessDeniedError):
                    P.append({"service": "s3", "region": region, "operation": "s3:GetBucketEncryption", "error_code": cl.error_code, "message": cl.message[:160]})
        try:
            tags: dict[str, str] | None = tags_to_dict(call_with_retry(c.get_bucket_tagging, service="s3", region=region, Bucket=n).get("TagSet"))
        except Exception as exc:  # noqa: BLE001 - NoSuchTagSet: no tags; denied/other: unknown
            code = getattr(exc, "error_code", "") or extract_error_code(exc)
            tags = {} if code == "NoSuchTagSet" else None
        b_rec: dict[str, Any] = {"name": n, "arn": f"arn:aws:s3:::{n}", "region": loc or "us-east-1", "created_at": iso(b.get("CreationDate")), "encryption": enc}
        if tags is not None:
            b_rec["tags"] = tags
        out.append(b_rec)
    return out


def _collect_log_groups(sm: AWSSessionManager, region: str, acct: str, E: list, P: list) -> list[dict[str, Any]]:
    c = sm.get_client("logs", region)
    groups = _isolated("cloudwatch:DescribeLogGroups", lambda: paginate_boto3(c, "describe_log_groups", "logGroups", service="cloudwatch", region=region), E, P, region=region, default=[])
    return [
        {"name": g.get("logGroupName"), "arn": g.get("arn"), "region": region, "retention_days": g.get("retentionInDays"), "kms_key_id": g.get("kmsKeyId") or ""}
        for g in groups[:MAX_LOG_GROUPS]
    ]


def _collect_trails(sm: AWSSessionManager, region: str, acct: str, E: list, P: list) -> list[dict[str, Any]]:
    c = sm.get_client("cloudtrail", region)
    trails = _isolated("cloudtrail:DescribeTrails", lambda: call_with_retry(c.describe_trails, service="cloudtrail", region=region).get("trailList", []), E, P, region=region, default=[])
    out = []
    for t in trails:
        arn = str(t.get("TrailARN") or t.get("Name") or "")
        status = as_dict(_isolated("cloudtrail:GetTrailStatus", lambda a=arn: call_with_retry(c.get_trail_status, service="cloudtrail", region=region, Name=a), E, P, region=region, default={}))
        out.append(
            {
                "name": t.get("Name"), "arn": arn, "region": region, "home_region": t.get("HomeRegion"),
                "is_multi_region": bool(t.get("IsMultiRegionTrail")), "is_logging": status.get("IsLogging"),
                "log_file_validation": bool(t.get("LogFileValidationEnabled")),
            }
        )
    return out


def _collect_role_policies(sm: AWSSessionManager, role_arns: set[str], E: list, P: list) -> dict[str, list[str]]:
    iam = sm.get_client("iam")
    out: dict[str, list[str]] = {}
    for arn in sorted(role_arns):
        if ":role/" not in arn:
            continue
        name = arn.rsplit("/", 1)[-1]
        resp = _isolated("iam:ListAttachedRolePolicies", lambda n=name: call_with_retry(iam.list_attached_role_policies, service="iam", region=sm.default_region, RoleName=n), E, P, region=sm.default_region, default=None)
        if resp is not None:
            out[arn] = [str(p.get("PolicyName") or "") for p in resp.get("AttachedPolicies", []) or []]
    return out


AI_ACTION_SERVICES = frozenset({
    "bedrock", "bedrock-agentcore", "sagemaker", "comprehend", "textract", "rekognition", "translate", "polly", "transcribe", "kendra", "lex", "lexv2", "qbusiness",
})


def _ai_actions_from_policy(doc: Any) -> set[str]:
    """Action NAMES only (never resources, conditions or values), limited to AI services. `*` / `svc:*` are kept as written."""
    out: set[str] = set()
    stmts = doc.get("Statement", []) if isinstance(doc, dict) else []
    for st in stmts if isinstance(stmts, list) else [stmts]:
        if not isinstance(st, dict) or st.get("Effect") != "Allow":
            continue
        acts = st.get("Action") or []
        for a in [acts] if isinstance(acts, str) else acts:
            a = str(a)
            if a == "*" or a.split(":")[0].lower() in AI_ACTION_SERVICES:
                out.add(a)
    return out


def _collect_role_ai_actions(sm: AWSSessionManager, role_arns: set[str], E: list, P: list) -> dict[str, list[str]]:
    """Inline policies + customer-managed attached policies -> AI action names per role. AWS-managed policies are recognised by name elsewhere."""
    iam = sm.get_client("iam")
    out: dict[str, list[str]] = {}
    for arn in sorted(role_arns):
        if ":role/" not in arn:
            continue
        name = arn.rsplit("/", 1)[-1]
        acts: set[str] = set()
        names = _isolated("iam:ListRolePolicies", lambda n=name: call_with_retry(iam.list_role_policies, service="iam", region=sm.default_region, RoleName=n), E, P, region=sm.default_region, default=None)
        for pn in (names or {}).get("PolicyNames", [])[:20]:
            doc = _isolated("iam:GetRolePolicy", lambda n=name, p=pn: call_with_retry(iam.get_role_policy, service="iam", region=sm.default_region, RoleName=n, PolicyName=p), E, P, region=sm.default_region, default=None)
            acts |= _ai_actions_from_policy((doc or {}).get("PolicyDocument"))
        att = _isolated("iam:ListAttachedRolePolicies", lambda n=name: call_with_retry(iam.list_attached_role_policies, service="iam", region=sm.default_region, RoleName=n), E, P, region=sm.default_region, default=None)
        for ap in (att or {}).get("AttachedPolicies", [])[:20]:
            parn = str(ap.get("PolicyArn") or "")
            if parn.startswith("arn:aws:iam::aws:"):
                continue
            pol = _isolated("iam:GetPolicy", lambda a=parn: call_with_retry(iam.get_policy, service="iam", region=sm.default_region, PolicyArn=a), E, P, region=sm.default_region, default=None)
            ver = ((pol or {}).get("Policy") or {}).get("DefaultVersionId")
            if ver:
                pv = _isolated("iam:GetPolicyVersion", lambda a=parn, v=ver: call_with_retry(iam.get_policy_version, service="iam", region=sm.default_region, PolicyArn=a, VersionId=v), E, P, region=sm.default_region, default=None)
                acts |= _ai_actions_from_policy(((pv or {}).get("PolicyVersion") or {}).get("Document"))
        if acts:
            out[arn] = sorted(acts)[:50]
    return out


# --------------------------------------------------------------------------- orchestration


def discover_control_plane(sm: AWSSessionManager, regions: list[str], account_id: str) -> dict[str, Any]:
    """Stage 1: collect the full read-only inventory with per-operation isolation."""
    errors: list[dict[str, str]] = []
    perms: list[dict[str, str]] = []
    inv: dict[str, Any] = {
        "lambda": [], "bedrock": {"foundation_models": [], "provisioned_throughputs": [], "agents": [], "guardrails": [], "knowledge_bases": [], "invocation_logging": {}},
        "sagemaker": {"endpoints": [], "models": [], "notebooks": [], "training_jobs": [], "processing_jobs": [],
                      "pipelines": [], "domains": [], "model_package_groups": [], "model_packages": [], "monitoring_schedules": [], "lineage": []},
        "agentcore": {"runtimes": [], "gateways": [], "memories": [], "workload_identities": [], "policy_engines": []},
        "managed_ai": [], "amazon_q": {"applications": [], "identity_center_instances": []}, "marketplace": [],
        "ec2": [], "ecs": [], "eks": [], "s3": [], "log_groups": [], "cloudtrail": [], "role_policies": {}, "role_ai_actions": {},
    }
    extend_inventory_skeleton(inv)
    for region in regions:
        inv["lambda"] += _collect_lambda(sm, region, account_id, errors, perms)
        b = _collect_bedrock(sm, region, account_id, errors, perms)
        for k in ("foundation_models", "provisioned_throughputs", "agents", "guardrails", "knowledge_bases"):
            inv["bedrock"][k] += b[k]
        inv["bedrock"]["invocation_logging"].update(b["invocation_logging"])
        s = _collect_sagemaker(sm, region, account_id, errors, perms)
        for k, v in s.items():
            inv["sagemaker"][k] += v
        sx = _collect_sagemaker_extras(sm, region, account_id, errors, perms, s["endpoints"])
        for k, v in sx.items():
            inv["sagemaker"][k] += v
        ac = collect_agentcore(sm, region, account_id, errors, perms)
        for k, v in ac.items():
            inv["agentcore"][k] += v
        inv["managed_ai"] += collect_managed_ai(sm, region, account_id, errors, perms)
        inv["amazon_q"]["applications"] += collect_amazon_q(sm, region, account_id, errors, perms)["applications"]
        inv["ec2"] += _collect_ec2(sm, region, account_id, errors, perms)
        inv["ecs"] += _collect_ecs(sm, region, account_id, errors, perms)
        inv["eks"] += _collect_eks(sm, region, account_id, errors, perms)
        inv["log_groups"] += _collect_log_groups(sm, region, account_id, errors, perms)
        inv["cloudtrail"] += _collect_trails(sm, region, account_id, errors, perms)
        # ---- playbook delta (all isolated; every list below exists even when the service is denied/unsupported)
        for k, v in _collect_bedrock_delta(sm, region, account_id, errors, perms).items():
            inv["bedrock"][k] += v
        for k, v in _collect_sagemaker_delta(sm, region, account_id, errors, perms).items():
            inv["sagemaker"][k] += v
        for k, v in collect_agentcore_delta(sm, region, account_id, errors, perms).items():
            inv["agentcore"][k] += v
        inv["managed_ai"] += collect_managed_ai_delta(sm, region, account_id, errors, perms)
        for k, v in collect_vector_and_bi(sm, region, account_id, errors, perms).items():
            inv["vector_bi"][k] += v
        for k, v in _collect_serverless_ai(sm, region, account_id, errors, perms, inv).items():
            inv["serverless_ai"][k] += v
        region_ec2 = [i for i in inv["ec2"] if i.get("region") == region]
        if region_ec2:
            dlami = _deep_learning_ami_ids(sm, region, errors, perms)
            for i in region_ec2:
                i["deep_learning_ami"] = bool(i.get("image_id")) and i.get("image_id") in dlami
    inv["s3"] = _collect_s3(sm, regions[0], account_id, errors, perms)  # S3 listing is account-global
    inv["amazon_q"]["identity_center_instances"] = collect_identity_center(sm, regions[0], errors, perms)
    inv["marketplace"] = collect_marketplace(sm, regions[0], errors, perms, inv["sagemaker"]["model_packages"])
    for region in regions:
        for k, v in collect_q_extras(sm, region, account_id, errors, perms, inv["amazon_q"]["applications"],
                                     inv["amazon_q"]["identity_center_instances"] if region == regions[0] else []).items():
            inv["amazon_q"][k] += v

    role_arns: set[str] = {str(x.get("role_arn") or "") for x in inv["lambda"]}
    role_arns |= {str(x.get("role_arn") or "") for x in inv["bedrock"]["agents"]}
    role_arns |= {str(x.get("role_arn") or "") for x in inv["sagemaker"]["notebooks"]}
    role_arns |= {str(x.get("role_arn") or "") for x in inv["agentcore"]["runtimes"] + inv["agentcore"]["gateways"]}
    role_arns |= {str(x.get("role_arn") or "") for x in inv["sagemaker"]["pipelines"] + inv["amazon_q"]["applications"]}
    role_arns |= {str(x.get("role_arn") or "") for x in inv["ecs"]}
    role_arns |= {str(x.get("role_arn") or "") for x in inv["eks"]}
    sv = inv["serverless_ai"]
    role_arns |= {str(x.get("role_arn") or "") for x in sv["state_machines"] + sv["app_runner_services"] + sv["batch_job_definitions"]}
    inv["role_policies"] = _collect_role_policies(sm, {r for r in role_arns if r}, errors, perms)
    inv["role_ai_actions"] = _collect_role_ai_actions(sm, {r for r in role_arns if r}, errors, perms)
    inv["collector_errors"] = errors
    inv["permission_errors"] = perms
    return inv


def _wl_id(service: str, region: str, resource_id: str) -> str:
    return f"wl-{service}-" + hashlib.sha256(f"{service}|{region}|{resource_id}".encode()).hexdigest()[:12]


def _log_groups_for(inv: dict[str, Any], service: str, region: str, name: str) -> list[str]:
    prefixes = {"lambda": "/aws/lambda/", "sagemaker": "/aws/sagemaker/", "ecs": "/aws/ecs/", "eks": "/aws/eks/", "bedrock": "/aws/bedrock/"}
    pre = prefixes.get(service)
    if not pre:
        return []
    return [g["name"] for g in inv["log_groups"] if g.get("region") == region and str(g.get("name", "")).startswith(pre) and name in str(g["name"])]


def build_workload_candidates(inv: dict[str, Any], account_id: str) -> list[dict[str, Any]]:
    """Turn inventory resources into workload candidates (one per compute / AI resource)."""
    cands: list[dict[str, Any]] = []

    def add(service: str, rtype: str, res: dict[str, Any], rid: str, name: str, *, vpc_id: str = "", role: str = "") -> None:
        region = str(res.get("region") or "")
        cand: dict[str, Any] = {
            "workload_id": _wl_id(service, region, rid), "name": name, "service": service, "resource_type": rtype,
            "resource_id": rid, "arn": res.get("arn") or "", "region": region, "account_id": account_id,
            "role_arn": role or res.get("role_arn") or "", "vpc_id": vpc_id or res.get("vpc_id") or "",
            "log_groups": _log_groups_for(inv, service, region, name), "resource": res,
        }
        if "tags" in res and isinstance(res.get("tags"), dict):
            cand["tags"] = res["tags"]
        cands.append(cand)

    for f in inv["lambda"]:
        add("lambda", "function", f, f["arn"] or f["name"], f["name"])
    for i in inv["ec2"]:
        add("ec2", "instance", i, i["id"], i["name"])
    for s in inv["ecs"]:
        add("ecs", "service", s, s["arn"] or s["name"], str(s["name"]))
    for c in inv["eks"]:
        add("eks", "cluster", c, c["arn"], c["name"])
    sm_ = inv["sagemaker"]
    for e in sm_["endpoints"]:
        add("sagemaker", "endpoint", e, e["arn"] or e["name"], e["name"])
    for n in sm_["notebooks"]:
        add("sagemaker", "notebook_instance", n, n["arn"] or n["name"], n["name"])
    for j in sm_["training_jobs"]:
        add("sagemaker", "training_job", j, j["arn"] or str(j["name"]), str(j["name"]))
    for j in sm_["processing_jobs"]:
        add("sagemaker", "processing_job", j, j["arn"] or str(j["name"]), str(j["name"]))
    for a in inv["bedrock"]["agents"]:
        add("bedrock", "agent", a, a["id"], a["name"])
    for p in inv["bedrock"]["provisioned_throughputs"]:
        add("bedrock", "provisioned_throughput", p, p["arn"] or str(p["name"]), str(p["name"]))
    ac = inv.get("agentcore") or {}
    for r in ac.get("runtimes", []):
        add("agentcore", "runtime", r, r["arn"] or r["id"], str(r["name"]))
    for g in ac.get("gateways", []):
        add("agentcore", "gateway", g, g["arn"] or g["id"], str(g["name"]))
    for m in inv.get("managed_ai") or []:
        if m.get("usage_signal"):
            continue  # jobs / insights prove usage, but are not long-lived workloads (shown in the posture instead)
        add("managed_ai", "service", {**m, "service_name": m["service"]}, m["arn"] or m["id"], f"{m['service']}:{m['name']}")
    for q in (inv.get("amazon_q") or {}).get("applications", []):
        add("qbusiness", "application", q, q["arn"], str(q["name"]))
    _add_delta_candidates(inv, add)
    known = {str(c["arn"]) for c in cands if c.get("arn")} | {str(c["resource_id"]) for c in cands}
    for r in uncorrelated_cross_service_resources(inv, known):
        add("cross_service", "ai_resource", r, r["arn"] or r["resource_id"], str(r["name"]))
    return cands


_BEDROCK_DELTA_TYPES: tuple[tuple[str, str], ...] = (
    ("custom_models", "custom_model"), ("imported_models", "imported_model"), ("custom_model_deployments", "custom_model_deployment"),
    ("inference_profiles", "inference_profile"), ("marketplace_endpoints", "marketplace_endpoint"), ("prompt_routers", "prompt_router"), ("flows", "flow"),
)
_SAGEMAKER_DELTA_TYPES: tuple[tuple[str, str], ...] = (
    ("inference_components", "inference_component"), ("transform_jobs", "transform_job"), ("tuning_jobs", "tuning_job"),
    ("automl_jobs", "automl_job"), ("hyperpod_clusters", "hyperpod_cluster"),
)


def _add_delta_candidates(inv: dict[str, Any], add: Callable[..., None]) -> None:
    def rid(r: dict[str, Any]) -> str:
        return str(r.get("arn") or r.get("id") or r.get("name") or "")

    br = inv.get("bedrock") or {}
    for key, rtype in _BEDROCK_DELTA_TYPES:
        for r in br.get(key) or []:
            add("bedrock", rtype, r, rid(r), str(r.get("name") or rid(r)))
    ac = inv.get("agentcore") or {}
    for key, rtype in (("browsers", "browser"), ("code_interpreters", "code_interpreter"), ("harnesses", "harness")):
        for r in ac.get(key) or []:
            add("agentcore", rtype, r, rid(r), str(r.get("name") or rid(r)))
    sg = inv.get("sagemaker") or {}
    for key, rtype in _SAGEMAKER_DELTA_TYPES:
        for r in sg.get(key) or []:
            add("sagemaker", rtype, r, rid(r), str(r.get("name") or rid(r)))
    sv = inv.get("serverless_ai") or {}
    for r in sv.get("state_machines") or []:
        if r.get("invokes_ai"):
            add("stepfunctions", "state_machine", r, rid(r), str(r.get("name")))
    for r in sv.get("app_runner_services") or []:
        add("apprunner", "service", r, rid(r), str(r.get("name")))
    for key, svc, rtype in (("ecs_task_definitions", "ecs", "task_definition"), ("eks_nodegroups", "eks", "nodegroup"), ("batch_job_definitions", "batch", "job_definition")):
        for r in sv.get(key) or []:
            if r.get("gpu") or r.get("ai_hints"):  # only GPU / AI-image hosts; generic compute stays out of the AI inventory
                add(svc, rtype, r, rid(r), str(r.get("name")))
    vb = inv.get("vector_bi") or {}
    for r in vb.get("s3_vector_buckets") or []:
        add("s3vectors", "vector_bucket", r, rid(r), str(r.get("name")))
    for r in vb.get("opensearch_vector_collections") or []:
        add("aoss", "vector_collection", r, rid(r), str(r.get("name")))
    q = inv.get("amazon_q") or {}
    for r in q.get("q_apps") or []:
        add("qapps", "app", r, rid(r), str(r.get("name")))
    for r in q.get("qconnect_assistants") or []:
        add("qconnect", "assistant", r, rid(r), str(r.get("name")))


def _inventory_arns(obj: Any, acc: set[str]) -> set[str]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("arn", "resource_id", "id") and isinstance(v, str) and v:
                acc.add(v)
            elif isinstance(v, (dict, list)) and k != "cross_service":
                _inventory_arns(v, acc)
    elif isinstance(obj, list):
        for v in obj:
            _inventory_arns(v, acc)
    return acc


def uncorrelated_cross_service_resources(inv: dict[str, Any], known: set[str] | None = None) -> list[dict[str, Any]]:
    """AI resources reported by Security Hub (AI/ML) / Resource Explorer / Config that no per-service collector found.

    These are the "missed by enumeration" cases (unsupported region, missing List permission, new resource type)."""
    cs = inv.get("cross_service") or {}
    seen = _inventory_arns({k: v for k, v in inv.items() if k != "cross_service"}, set()) | set(known or set())

    def tail(s: str) -> str:
        return s.rsplit("/", 1)[-1].rsplit(":", 1)[-1] if s.startswith("arn:") else s

    seen_tails = {tail(s) for s in seen if len(tail(s)) > 6}
    out: list[dict[str, Any]] = []
    picked: set[str] = set()
    for key in ("securityhub_ai_resources", "resource_explorer", "config_aggregate"):
        for r in cs.get(key) or []:
            ident = str(r.get("arn") or r.get("resource_id") or "")
            if not ident or ident in seen or ident in picked or tail(ident) in seen_tails:
                continue
            picked.add(ident)
            name = str(r.get("name") or "") or ident.rsplit("/", 1)[-1].rsplit(":", 1)[-1]
            out.append({"arn": ident if ident.startswith("arn:") else "", "resource_id": ident, "name": name, "region": r.get("region") or "",
                        "resource_type": r.get("resource_type") or "", "source": r.get("source") or key, "tags": dict(r.get("tags") or {})})
    return out[:500]


def _delta_config_evidence(c: dict[str, Any], svc: str, rtype: str, res: dict[str, Any], inv: dict[str, Any], put: Callable[..., None]) -> None:
    """Evidence from playbook-delta resources and cross-service catchers. Names/metadata only."""
    S, M = EvidenceStrength.STRONG, EvidenceStrength.MODERATE
    if svc == "bedrock" and rtype == "flow":
        put(c, "bedrock_flow_resource", S, f"Amazon Bedrock Flow '{c['name']}' orchestrates prompts/models.", {"status": res.get("status")})
    elif svc == "bedrock" and rtype in {t for _, t in _BEDROCK_DELTA_TYPES}:
        put(c, "bedrock_native_resource", S, f"Amazon Bedrock {rtype.replace('_', ' ')} '{c['name']}'.", {"resource_type": rtype})
    if svc == "agentcore" and rtype in ("browser", "code_interpreter"):
        put(c, "agentcore_tool_resource", S, f"Bedrock AgentCore {rtype.replace('_', ' ')} tool '{c['name']}' available to agents.", {"resource_type": rtype})
    if svc == "agentcore" and rtype == "harness":
        put(c, "agentcore_harness_resource", S, f"Bedrock AgentCore harness (managed agent loop) '{c['name']}'.", {"version": res.get("version")})
    if svc == "stepfunctions" and res.get("invokes_ai"):
        put(c, "stepfunctions_ai_integration", S, f"Step Functions state machine '{c['name']}' calls AI services.", {"integrations": list(res.get("ai_integrations") or [])[:10]})
    if svc in ("s3vectors", "aoss"):
        put(c, "vector_store_resource", S, f"Vector store '{c['name']}' ({'S3 Vectors' if svc == 's3vectors' else 'OpenSearch Serverless VECTORSEARCH'}).", {"service": svc})
    if svc in ("qapps", "qconnect"):
        put(c, "amazon_q_application", S, f"Amazon Q {'App' if svc == 'qapps' else 'in Connect assistant'} '{c['name']}'.", {"service": svc})
    if svc == "cross_service":
        put(c, "cross_service_ai_inventory", S, f"{res.get('source')} reports AI resource '{c['name']}' that per-service enumeration did not find.",
            {"source": res.get("source"), "resource_type": res.get("resource_type")})
    if res.get("gpu"):
        put(c, "gpu_ml_host", M, f"'{c['name']}' runs on GPU / AWS Neuron accelerated capacity.", {"instance_types": list(res.get("instance_types") or [res.get("instance_type")])[:10]})
    if res.get("deep_learning_ami"):
        put(c, "deep_learning_ami", M, f"Instance '{c['name']}' was launched from an official AWS Deep Learning AMI.", {"image_id": res.get("image_id")})
    if res.get("ai_hints") and svc != "lambda":
        put(c, "ai_container_image", M, f"Image / package names suggest an AI stack: {', '.join(list(res['ai_hints'])[:6])}.", {"ai_hints": list(res["ai_hints"])[:20]})
    # Lambda layers / images (GetFunction + GetLayerVersion), SSM inventory and Security Hub / billing cross-checks.
    sv = inv.get("serverless_ai") or {}
    if svc == "lambda":
        det = next((d for d in sv.get("lambda_details") or [] if d.get("arn") == res.get("arn") or d.get("name") == c["name"]), None)
        if det and det.get("ai_hints"):
            put(c, "ai_package_detected", M, f"Lambda layers / image reference AI packages: {', '.join(det['ai_hints'][:6])}.", {"ai_hints": det["ai_hints"][:20]})
    cs = inv.get("cross_service") or {}
    if svc == "ec2":
        pk = next((p for p in cs.get("ssm_ai_packages") or [] if p.get("instance_id") == c["resource_id"]), None)
        if pk:
            put(c, "ai_package_detected", M, f"SSM Inventory shows AI packages on the host: {', '.join(pk['packages'][:6])}.", {"packages": pk["packages"][:20]})
    ids = {str(c.get("arn") or ""), str(c["resource_id"])} - {""}
    for r in cs.get("securityhub_ai_resources") or []:
        if str(r.get("resource_id") or "") in ids and svc != "cross_service":
            put(c, "securityhub_ai_inventory", M, f"Security Hub AI inventory lists '{c['name']}' ({r.get('sub_category') or r.get('category')}).",
                {"sub_category": r.get("sub_category"), "discovery_type": r.get("discovery_type")})
            break
    for r in cs.get("cost_resources") or []:
        if str(r.get("resource_id") or "") in ids:
            put(c, "ai_billing_attributed", M, f"Billing attributes {r.get('cost')} {r.get('unit')} of {r.get('service')} spend (14d) to '{c['name']}'.",
                {"service": r.get("service"), "cost": r.get("cost")})
            break


def collect_config_evidence(
    cands: list[dict[str, Any]], inv: dict[str, Any]
) -> tuple[list[EvidenceItem], dict[str, TelemetryCoverage]]:
    """Resource-configuration evidence. Env-var NAMES are WEAK; IAM AI policies MODERATE; native AI STRONG."""
    ev: list[EvidenceItem] = []
    cov: dict[str, TelemetryCoverage] = {}
    src = EvidenceSource.RESOURCE_CONFIG

    def put(c: dict[str, Any], signal: str, strength: EvidenceStrength, summary: str, details: dict[str, Any]) -> None:
        ev.append(
            EvidenceItem(
                evidence_id=make_evidence_id(c["workload_id"], src, signal, str(details)[:200]),
                workload_id=c["workload_id"], resource_id=c["resource_id"], source=src,
                signal_type=signal, strength=strength, summary=summary, details=details,
            )
        )

    for c in cands:
        cov[c["workload_id"]] = TelemetryCoverage(resource_config_inspected=True)
        svc, rtype, res = c["service"], c["resource_type"], c["resource"]
        if svc == "sagemaker":
            put(c, "sagemaker_resource", EvidenceStrength.STRONG, f"Provisioned SageMaker {rtype} '{c['name']}'.", {"resource_type": rtype})
        if svc == "bedrock" and rtype == "agent":
            put(c, "bedrock_agent_resource", EvidenceStrength.STRONG, f"Amazon Bedrock Agent '{c['name']}' configured.", {"foundation_model": res.get("foundation_model")})
            if res.get("action_groups"):
                put(c, "bedrock_agent_action_groups", EvidenceStrength.STRONG, f"Bedrock agent exposes {len(res['action_groups'])} action group(s).", {"action_groups": [g.get("name") for g in res["action_groups"]]})
        if svc == "agentcore" and rtype == "runtime":
            put(c, "agentcore_runtime_resource", EvidenceStrength.STRONG, f"Bedrock AgentCore runtime '{c['name']}' deployed.", {"network_mode": res.get("network_mode")})
        if svc == "agentcore" and rtype == "gateway":
            put(c, "agentcore_gateway_resource", EvidenceStrength.STRONG, f"Bedrock AgentCore gateway '{c['name']}' exposes tools to agents.", {"protocol_type": res.get("protocol_type")})
        if svc == "managed_ai":
            put(c, "managed_ai_resource", EvidenceStrength.STRONG, f"Managed AI service resource {res.get('service')}:{res.get('resource_type')} '{res.get('name')}'.", {"service": res.get("service")})
        if svc == "qbusiness":
            put(c, "amazon_q_application", EvidenceStrength.STRONG, f"Amazon Q Business application '{c['name']}'.", {"data_sources": len(res.get("data_sources") or [])})
        if svc == "bedrock" and rtype == "provisioned_throughput":
            put(c, "bedrock_provisioned_throughput", EvidenceStrength.STRONG, f"Bedrock provisioned throughput '{c['name']}'.", {"model_arn": res.get("model_arn")})
        _delta_config_evidence(c, svc, rtype, res, inv, put)
        env_names = list(res.get("env_var_names") or [])
        for ct in res.get("containers") or []:
            env_names += ct.get("env_var_names") or []
        hits = sorted({n for n in env_names if any(h in n.upper() for h in AWS_AI_ENV_HINTS)})
        if hits:
            put(c, "ai_env_var_names", EvidenceStrength.WEAK, f"Environment variable names suggest AI configuration: {', '.join(hits)}.", {"environment_variable_names": hits})
        ai_actions = (inv.get("role_ai_actions") or {}).get(c["role_arn"], [])
        specific = [a for a in ai_actions if a != "*"]
        if specific:
            put(c, "iam_ai_permissions", EvidenceStrength.MODERATE, f"Execution role grants AI service actions: {', '.join(specific[:8])}.", {"actions": specific[:20]})
        policies = (inv.get("role_policies") or {}).get(c["role_arn"], [])
        ai_pol = [p for p in policies if any(t in p.lower() for t in ("bedrock", "sagemaker"))]
        if ai_pol:
            put(c, "iam_ai_policy", EvidenceStrength.MODERATE, f"Execution role has AI-related policies: {', '.join(ai_pol)}.", {"policies": ai_pol})
    return ev, cov
