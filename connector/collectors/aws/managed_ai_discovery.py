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
from collectors.aws.common import _isolated, iso, tags_to_dict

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
