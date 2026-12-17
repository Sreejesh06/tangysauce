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
from datetime import date, datetime
from typing import Any, Callable

from collectors.aws.auth import (
    AccessDeniedError,
    AWSSessionManager,
    as_dict,
    call_with_retry,
    classify_error,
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
from collectors.aws.agentcore_discovery import collect_agentcore
from collectors.aws.managed_ai_discovery import collect_amazon_q, collect_identity_center, collect_managed_ai, collect_marketplace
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
    }
)


from collectors.aws.common import _isolated, iso, sha256_ref, tags_to_dict  # noqa: E402,F401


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
            code = getattr(exc, "response", {}).get("Error", {}).get("Code", "") if hasattr(exc, "response") else ""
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
    inv["s3"] = _collect_s3(sm, regions[0], account_id, errors, perms)  # S3 listing is account-global
    inv["amazon_q"]["identity_center_instances"] = collect_identity_center(sm, regions[0], errors, perms)
    inv["marketplace"] = collect_marketplace(sm, regions[0], errors, perms, inv["sagemaker"]["model_packages"])

    role_arns: set[str] = {str(x.get("role_arn") or "") for x in inv["lambda"]}
    role_arns |= {str(x.get("role_arn") or "") for x in inv["bedrock"]["agents"]}
    role_arns |= {str(x.get("role_arn") or "") for x in inv["sagemaker"]["notebooks"]}
    role_arns |= {str(x.get("role_arn") or "") for x in inv["agentcore"]["runtimes"] + inv["agentcore"]["gateways"]}
    role_arns |= {str(x.get("role_arn") or "") for x in inv["sagemaker"]["pipelines"] + inv["amazon_q"]["applications"]}
    role_arns |= {str(x.get("role_arn") or "") for x in inv["ecs"]}
    role_arns |= {str(x.get("role_arn") or "") for x in inv["eks"]}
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
        add("managed_ai", "service", {**m, "service_name": m["service"]}, m["arn"] or m["id"], f"{m['service']}:{m['name']}")
    for q in (inv.get("amazon_q") or {}).get("applications", []):
        add("qbusiness", "application", q, q["arn"], str(q["name"]))
    return cands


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
        policies = inv["role_policies"].get(c["role_arn"], [])
        ai_pol = [p for p in policies if any(t in p.lower() for t in ("bedrock", "sagemaker"))]
        if ai_pol:
            put(c, "iam_ai_policy", EvidenceStrength.MODERATE, f"Execution role has AI-related policies: {', '.join(ai_pol)}.", {"policies": ai_pol})
    return ev, cov
