"""
Managed AI services, Amazon Q and Marketplace AI subscriptions, read-only (`managed_ai_discovery.py`).

Managed AI: Comprehend, Rekognition, Textract, Transcribe, Translate, Polly, Lex V2, Kendra, Personalize, Fraud Detector.
Amazon Q: `qbusiness` applications (+indices/data sources) and IAM Identity Center instances (`sso-admin`).
Marketplace: `marketplace-agreement` subscriptions plus SageMaker model packages sourced from the AWS Marketplace.

Only resource metadata is read. Every call is isolated: a missing permission or an unsupported service/region
is recorded and never aborts the scan.
"""

from __future__ import annotations

from typing import Any

from collectors.aws.auth import AWSSessionManager, as_dict, call_with_retry, paginate_manual
from collectors.aws.common import _isolated, get_op, iso, list_op, tags_to_dict

# (service, client name, operation, response key, resource_type, name key, arn key, extra paging)
MANAGED_AI_OPS: tuple[tuple[str, str, str, str, str, str, str], ...] = (
    ("comprehend", "comprehend", "list_endpoints", "EndpointPropertiesList", "endpoint", "EndpointArn", "EndpointArn"),
    ("comprehend", "comprehend", "list_document_classifiers", "DocumentClassifierPropertiesList", "document_classifier", "DocumentClassifierArn", "DocumentClassifierArn"),
    ("comprehend", "comprehend", "list_entity_recognizers", "EntityRecognizerPropertiesList", "entity_recognizer", "EntityRecognizerArn", "EntityRecognizerArn"),
    ("rekognition", "rekognition", "describe_projects", "ProjectDescriptions", "project", "ProjectArn", "ProjectArn"),
    ("textract", "textract", "list_adapters", "Adapters", "adapter", "AdapterName", "AdapterId"),
    ("transcribe", "transcribe", "list_language_models", "Models", "language_model", "ModelName", "ModelName"),
    ("translate", "translate", "list_terminologies", "TerminologyPropertiesList", "terminology", "Name", "Arn"),
    ("polly", "polly", "list_lexicons", "Lexicons", "lexicon", "Name", "Name"),
    ("lex", "lexv2-models", "list_bots", "botSummaries", "bot", "botName", "botId"),
    ("kendra", "kendra", "list_indices", "IndexConfigurationSummaryItems", "index", "Name", "Id"),
    ("personalize", "personalize", "list_dataset_groups", "datasetGroups", "dataset_group", "name", "datasetGroupArn"),
    ("frauddetector", "frauddetector", "get_detectors", "detectors", "detector", "detectorId", "arn"),
)
# Operations that use `nextToken`/`NextToken` differ per service; manual paging tries NextToken first.


def _page(c: Any, op: str, key: str, service: str, region: str, E: list, P: list) -> list[dict[str, Any]]:
    def go() -> list[dict[str, Any]]:
        if hasattr(c, "can_paginate") and c.can_paginate(op):
            out: list[dict[str, Any]] = []
            for page in c.get_paginator(op).paginate():
                out.extend(page.get(key, []) or [])
            return out
        return paginate_manual(c, op, key, token_param="NextToken", token_response_key="NextToken", service=service, region=region)

    return _isolated(f"{service}:{op}", go, E, P, region=region, default=[])


def collect_managed_ai(sm: AWSSessionManager, region: str, acct: str, E: list, P: list) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for service, client_name, op, key, rtype, name_key, arn_key in MANAGED_AI_OPS:
        c = sm.get_client(client_name, region)
        for item in _page(c, op, key, service, region, E, P):
            item = as_dict(item) if isinstance(item, dict) else {name_key: str(item)}
            name = str(item.get(name_key) or item.get("Name") or "")
            ident = str(item.get(arn_key) or name)
            if not name:
                continue
            out.append({
                "service": service, "resource_type": rtype, "name": name.rsplit("/", 1)[-1] if name.startswith("arn:") else name,
                "arn": ident if ident.startswith("arn:") else "", "id": ident, "region": region,
                "status": item.get("Status") or item.get("status") or item.get("botStatus") or "",
                "created_at": iso(item.get("SubmitTime") or item.get("CreationTime") or item.get("creationDateTime") or item.get("CreatedAt")),
            })
    return out


def _normalize_tags(raw: Any) -> dict[str, str]:
    if isinstance(raw, dict):
        return tags_to_dict(raw)
    if isinstance(raw, list):
        return tags_to_dict([
            {"Key": t.get("Key") if "Key" in t else t.get("key"), "Value": t.get("Value") if "Value" in t else t.get("value", "")}
            for t in raw if isinstance(t, dict)
        ])
    return {}


# Playbook delta: (service, client, op, response key, resource_type, name key, id/arn key, token param, kwargs, is_usage_job)
# `is_usage_job` rows prove the service is being USED (jobs) but are not long-lived workloads: they are listed in the
# posture and never turned into workload candidates. Jobs are bounded to one page.
MANAGED_AI_DELTA_OPS: tuple[tuple[str, str, str, str, str, str, str, str, dict[str, Any], bool], ...] = (
    ("comprehend", "comprehend", "list_flywheels", "FlywheelSummaryList", "flywheel", "FlywheelArn", "FlywheelArn", "NextToken", {}, False),
    ("comprehend", "comprehend", "list_pii_entities_detection_jobs", "PiiEntitiesDetectionJobPropertiesList", "pii_detection_job", "JobName", "JobArn", "NextToken", {}, True),
    ("comprehendmedical", "comprehendmedical", "list_entities_detection_v2_jobs", "ComprehendMedicalAsyncJobPropertiesList", "entities_detection_job", "JobName", "JobId", "NextToken", {}, True),
    ("comprehendmedical", "comprehendmedical", "list_phi_detection_jobs", "ComprehendMedicalAsyncJobPropertiesList", "phi_detection_job", "JobName", "JobId", "NextToken", {}, True),
    ("rekognition", "rekognition", "list_collections", "CollectionIds", "face_collection", "CollectionId", "CollectionId", "NextToken", {}, False),
    ("rekognition", "rekognition", "list_stream_processors", "StreamProcessors", "stream_processor", "Name", "Name", "NextToken", {}, False),
    ("transcribe", "transcribe", "list_transcription_jobs", "TranscriptionJobSummaries", "transcription_job", "TranscriptionJobName", "TranscriptionJobName", "NextToken", {}, True),
    ("transcribe", "transcribe", "list_medical_transcription_jobs", "MedicalTranscriptionJobSummaries", "medical_transcription_job", "MedicalTranscriptionJobName", "MedicalTranscriptionJobName", "NextToken", {}, True),
    ("translate", "translate", "list_text_translation_jobs", "TextTranslationJobPropertiesList", "text_translation_job", "JobName", "JobId", "NextToken", {}, True),
    ("translate", "translate", "list_parallel_data", "ParallelDataPropertiesList", "parallel_data", "Name", "Arn", "NextToken", {}, False),
    ("polly", "polly", "list_speech_synthesis_tasks", "SynthesisTasks", "speech_synthesis_task", "TaskId", "TaskId", "NextToken", {}, True),
    ("forecast", "forecast", "list_dataset_groups", "DatasetGroups", "dataset_group", "DatasetGroupName", "DatasetGroupArn", "NextToken", {}, False),
    ("forecast", "forecast", "list_predictors", "Predictors", "predictor", "PredictorName", "PredictorArn", "NextToken", {}, False),
    ("lookoutequipment", "lookoutequipment", "list_models", "ModelSummaries", "model", "ModelName", "ModelArn", "NextToken", {}, False),
    ("codeguru-reviewer", "codeguru-reviewer", "list_repository_associations", "RepositoryAssociationSummaries", "repository_association", "Name", "AssociationArn", "NextToken", {}, False),
    ("codeguruprofiler", "codeguruprofiler", "list_profiling_groups", "profilingGroups", "profiling_group", "name", "arn", "nextToken", {"includeDescription": True}, False),
    ("devops-guru", "devops-guru", "list_insights", "ReactiveInsights", "reactive_insight", "Name", "Id", "NextToken", {"StatusFilter": {"Ongoing": {"Type": "REACTIVE"}}}, True),
    ("devops-guru", "devops-guru", "list_insights", "ProactiveInsights", "proactive_insight", "Name", "Id", "NextToken", {"StatusFilter": {"Ongoing": {"Type": "PROACTIVE"}}}, True),
    ("aiops", "aiops", "list_investigation_groups", "investigationGroups", "investigation_group", "name", "arn", "nextToken", {}, False),
)


def collect_managed_ai_delta(sm: AWSSessionManager, region: str, acct: str, E: list, P: list) -> list[dict[str, Any]]:
    """Managed AI top-level enumerators added by the playbook delta. Job input/output S3 locations are never kept."""
    out: list[dict[str, Any]] = []
    for service, client_name, op, key, rtype, name_key, arn_key, token, kwargs, is_job in MANAGED_AI_DELTA_OPS:
        c = sm.get_client(client_name, region)
        for raw in list_op(c, service, op, key, region, E, P, token=token, max_pages=1 if is_job else 5, **kwargs):
            item = as_dict(raw) if isinstance(raw, dict) else {name_key: str(raw)}
            name = str(item.get(name_key) or "")
            ident = str(item.get(arn_key) or name)
            if not name:
                continue
            out.append({
                "service": service, "resource_type": rtype, "name": name.rsplit("/", 1)[-1] if name.startswith("arn:") else name,
                "arn": ident if ident.startswith("arn:") else "", "id": ident, "region": region,
                "status": str(item.get("Status") or item.get("JobStatus") or item.get("TranscriptionJobStatus") or item.get("TaskStatus") or item.get("State") or item.get("status") or ""),
                "created_at": iso(item.get("CreationTime") or item.get("SubmitTime") or item.get("CreatedAt") or item.get("createdAt")),
                "usage_signal": is_job,  # tags are not fetched here: omit the key (unknown), never {}
            })
    return out


Q_EXTRA_KEYS: tuple[str, ...] = ("q_apps", "qconnect_assistants", "qconnect_ai_agents", "sso_applications", "sso_application_assignments")
VECTOR_BI_KEYS: tuple[str, ...] = ("s3_vector_buckets", "opensearch_vector_collections", "quicksight_agents", "quicksight_topics")
_Q_APP_PROVIDER_HINTS = ("qbusiness", "amazonq", "q-business", "qdeveloper", "q-developer", "codewhisperer", "qapps", "sagemaker", "quicksight")


def collect_q_extras(sm: AWSSessionManager, region: str, acct: str, E: list, P: list, q_applications: list[dict[str, Any]],
                     identity_center_instances: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Amazon Q Apps, Q in Connect assistants/AI agents and workforce (Identity Center) assignments to Q / Studio apps.

    Assignments are reduced to principal TYPE counts: user/group ids are not stored.
    """
    out: dict[str, list[dict[str, Any]]] = {k: [] for k in Q_EXTRA_KEYS}
    qa = sm.get_client("qapps", region)
    for app in [a for a in q_applications if a.get("region") == region and a.get("id")]:
        # Q Apps live inside a Q Business application: `instanceId` is that application id.
        for x in list_op(qa, "qapps", "list_q_apps", "apps", region, E, P, instanceId=str(app["id"])):
            out["q_apps"].append({"id": x.get("appId"), "name": x.get("title") or x.get("appId"), "arn": x.get("appArn") or "", "region": region,
                                  "q_application_id": app["id"], "status": x.get("status") or "", "verified": bool(x.get("isVerified")), "created_at": iso(x.get("createdAt"))})
    qc = sm.get_client("qconnect", region)
    for a in list_op(qc, "qconnect", "list_assistants", "assistantSummaries", region, E, P):
        aid = str(a.get("assistantId") or "")
        out["qconnect_assistants"].append({"id": aid, "name": a.get("name") or aid, "arn": a.get("assistantArn") or "", "region": region, "status": a.get("status") or "",
                                           "type": a.get("type") or "", "kms_key": as_dict(a.get("serverSideEncryptionConfiguration")).get("kmsKeyId") or ""})
        if not aid:
            continue
        for ag in list_op(qc, "qconnect", "list_ai_agents", "aiAgentSummaries", region, E, P, assistantId=aid, origin="CUSTOMER"):
            out["qconnect_ai_agents"].append({"id": ag.get("aiAgentId"), "name": ag.get("name") or ag.get("aiAgentId"), "arn": ag.get("aiAgentArn") or "", "region": region,
                                              "assistant_id": aid, "type": ag.get("type") or "", "status": ag.get("status") or ""})
    sso = sm.get_client("sso-admin", region)
    for inst in [i for i in identity_center_instances if i.get("instance_arn")]:
        for app in list_op(sso, "sso-admin", "list_applications", "Applications", region, E, P, token="NextToken", InstanceArn=str(inst["instance_arn"])):
            provider = str(app.get("ApplicationProviderArn") or "").lower()
            if not any(h in provider for h in _Q_APP_PROVIDER_HINTS):
                continue
            app_arn = str(app.get("ApplicationArn") or "")
            out["sso_applications"].append({"name": app.get("Name") or app_arn, "arn": app_arn, "provider_arn": app.get("ApplicationProviderArn") or "", "region": region,
                                            "status": app.get("Status") or ""})
            assigns = list_op(sso, "sso-admin", "list_application_assignments", "ApplicationAssignments", region, E, P, token="NextToken", ApplicationArn=app_arn)
            out["sso_application_assignments"].append({"application_arn": app_arn, "region": region,
                                                       "users": sum(1 for x in assigns if x.get("PrincipalType") == "USER"),
                                                       "groups": sum(1 for x in assigns if x.get("PrincipalType") == "GROUP")})
    return out


def collect_vector_and_bi(sm: AWSSessionManager, region: str, acct: str, E: list, P: list) -> dict[str, list[dict[str, Any]]]:
    """AI vector stores (S3 Vectors, OpenSearch Serverless VECTORSEARCH) and QuickSight AI agents / Q topics. Metadata only."""
    out: dict[str, list[dict[str, Any]]] = {k: [] for k in VECTOR_BI_KEYS}
    s3v = sm.get_client("s3vectors", region)
    for b in list_op(s3v, "s3vectors", "list_vector_buckets", "vectorBuckets", region, E, P):
        out["s3_vector_buckets"].append({"name": b.get("vectorBucketName"), "arn": b.get("vectorBucketArn") or "", "region": region, "created_at": iso(b.get("creationTime"))})
    aoss = sm.get_client("opensearchserverless", region)
    summaries = list_op(aoss, "opensearchserverless", "list_collections", "collectionSummaries", region, E, P)
    ids = [str(s.get("id")) for s in summaries if s.get("id")]
    for i in range(0, len(ids), 100):
        det = get_op(aoss, "opensearchserverless", "batch_get_collection", region, E, P, ids=ids[i:i + 100])
        for d in det.get("collectionDetails") or []:
            if str(d.get("type") or "").upper() != "VECTORSEARCH":
                continue
            out["opensearch_vector_collections"].append({"id": d.get("id"), "name": d.get("name"), "arn": d.get("arn") or "", "region": region, "status": d.get("status") or "",
                                                         "kms_key": d.get("kmsKeyArn") or "", "created_at": iso(d.get("createdDate"))})
    qs = sm.get_client("quicksight", region)
    for a in list_op(qs, "quicksight", "list_agents", "AgentSummaries", region, E, P, token="NextToken", AwsAccountId=acct):
        out["quicksight_agents"].append({"id": a.get("AgentId"), "name": a.get("Name") or a.get("AgentId"), "arn": a.get("Arn") or "", "region": region, "created_at": iso(a.get("CreatedAt"))})
    for t in list_op(qs, "quicksight", "list_topics", "TopicsSummaries", region, E, P, token="NextToken", AwsAccountId=acct):
        out["quicksight_topics"].append({"id": t.get("TopicId"), "name": t.get("Name") or t.get("TopicId"), "arn": t.get("Arn") or "", "region": region})
    return out


def collect_amazon_q(sm: AWSSessionManager, region: str, acct: str, E: list, P: list) -> dict[str, Any]:
    q = sm.get_client("qbusiness", region)
    apps: list[dict[str, Any]] = []
    for a in _isolated("qbusiness:ListApplications", lambda: paginate_manual(q, "list_applications", "applications", service="qbusiness", region=region, token_param="nextToken", token_response_key="nextToken"), E, P, region=region, default=[]):
        aid = str(a.get("applicationId") or "")
        d = as_dict(_isolated("qbusiness:GetApplication", lambda i=aid: call_with_retry(q.get_application, service="qbusiness", region=region, applicationId=i), E, P, region=region, default={})) if aid else {}
        indices = _isolated("qbusiness:ListIndices", lambda i=aid: paginate_manual(q, "list_indices", "indices", service="qbusiness", region=region, applicationId=i), E, P, region=region, default=[]) if aid else []
        sources: list[dict[str, Any]] = []
        for idx in indices:
            iid = str(idx.get("indexId") or "")
            for ds in _isolated("qbusiness:ListDataSources", lambda i=aid, x=iid: paginate_manual(q, "list_data_sources", "dataSources", service="qbusiness", region=region, applicationId=i, indexId=x), E, P, region=region, default=[]):
                sources.append({"id": ds.get("dataSourceId"), "name": ds.get("displayName"), "type": ds.get("type"), "status": ds.get("status")})
        arn = f"arn:aws:qbusiness:{region}:{acct}:application/{aid}"
        tag_resp = _isolated(
            "qbusiness:ListTagsForResource",
            lambda r=arn: call_with_retry(q.list_tags_for_resource, service="qbusiness", region=region, resourceARN=r),
            E, P, region=region, default=None,
        ) if aid else None
        app_rec: dict[str, Any] = {
            "id": aid, "name": a.get("displayName") or d.get("displayName") or aid, "arn": arn, "region": region,
            "status": a.get("status") or d.get("status"), "role_arn": d.get("roleArn") or "",
            "identity_type": d.get("identityType") or "", "kms_key": as_dict(d.get("encryptionConfiguration")).get("kmsKeyId") or "",
            "indices_count": len(indices), "data_sources": sources, "created_at": iso(a.get("createdAt") or d.get("createdAt")),
        }
        if isinstance(tag_resp, dict) and isinstance(tag_resp.get("tags"), (dict, list)):
            app_rec["tags"] = _normalize_tags(tag_resp["tags"])
        apps.append(app_rec)
    return {"applications": apps}


def collect_identity_center(sm: AWSSessionManager, region: str, E: list, P: list) -> list[dict[str, Any]]:
    """IAM Identity Center instances (used by Q Developer/Q Business). Presence + status only."""
    c = sm.get_client("sso-admin", region)
    inst = _isolated("sso-admin:ListInstances", lambda: paginate_manual(c, "list_instances", "Instances", token_param="NextToken", token_response_key="NextToken", service="sso-admin", region=region), E, P, region=region, default=[])
    return [{"instance_arn": i.get("InstanceArn"), "identity_store_id": i.get("IdentityStoreId"), "status": i.get("Status"), "region": region} for i in inst]


def collect_marketplace(sm: AWSSessionManager, region: str, E: list, P: list, model_packages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Third-party AI subscriptions: Marketplace agreements (best effort) + Marketplace-sourced SageMaker model packages."""
    out: list[dict[str, Any]] = []
    mk = sm.get_client("marketplace-agreement", "us-east-1")
    agreements = _isolated(
        "marketplace-agreement:SearchAgreements",
        lambda: paginate_manual(
            mk, "search_agreements", "agreementViewSummaries", token_param="nextToken", token_response_key="nextToken",
            service="marketplace-agreement", region="us-east-1", catalog="AWSMarketplace",
            filters=[{"name": "PartyType", "values": ["Acceptor"]}, {"name": "AgreementType", "values": ["PurchaseAgreement"]}],
        ),
        E, P, region="us-east-1", default=[],
    )
    for ag in agreements:
        offer = as_dict(ag.get("proposalSummary"))
        out.append({"kind": "agreement", "agreement_id": ag.get("agreementId"), "status": ag.get("status"),
                    "product_id": (as_dict((offer.get("resources") or [{}])[0])).get("id") if offer.get("resources") else "",
                    "start": iso(ag.get("startTime")), "end": iso(ag.get("endTime"))})
    for mp in model_packages:
        if mp.get("marketplace"):
            out.append({"kind": "sagemaker_model_package", "name": mp.get("name"), "arn": mp.get("arn"), "region": mp.get("region"), "approval_status": mp.get("approval_status")})
    return out
