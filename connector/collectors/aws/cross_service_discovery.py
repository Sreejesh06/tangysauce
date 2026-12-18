"""
AWS cross-service AI catchers (playbook CS-02..CS-07), read-only (`collectors/aws/cross_service_discovery.py`).

These catch AI that per-service enumerators miss: untagged resources, stateless API use (Translate/Polly/Bedrock FM),
self-hosted models on EC2/ECR/Lambda and third-party AI keys.

- CS-02 Security Hub AI inventory: `securityhub:GetResourcesV2` (ResourceCategory = AI/ML) + `GetFindingsV2` (AI resources).
- CS-03 Cross-service search: `resource-explorer-2:Search`, `config:SelectAggregateResourceConfig`, `tag:GetResources`.
- CS-04 Agentless SBOM: `inspector2:ListCoverage`; `CreateSbomExport`/`GetSbomExport` only when explicitly enabled
  (the export is written to the operator's own bucket; this connector never reads S3 objects).
- CS-05 Latent AI permissions: `iam:GetAccountAuthorizationDetails` (action NAMES only) + bounded `iam:SimulatePrincipalPolicy`.
- CS-06 Host packages & secret NAMES: `ssm:GetInventory`, `ssm:DescribeParameters`, `secretsmanager:ListSecrets`.
  Secret / parameter VALUES are never requested: `GetSecretValue`, `GetParameter(s)` are not called anywhere.
- CS-07 Billing: `ce:GetDimensionValues(SERVICE)`, `ce:GetCostAndUsageWithResources`, `bcm-data-exports:ListExports`.

Every call is isolated; a disabled service, AccessDenied or unsupported region is recorded and never aborts the scan.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from collectors.aws.auth import AWSSessionManager, as_dict, call_with_retry, cfg_get, record_collector_error
from collectors.aws.common import _isolated, ai_package_hits, get_op, iso, list_op

CROSS_SERVICE_KEYS: tuple[str, ...] = (
    "securityhub_ai_resources", "securityhub_ai_findings", "resource_explorer", "config_aggregate", "tagged_ai_resources",
    "inspector_coverage", "inspector_sbom_exports", "sbom_ai_packages", "latent_ai_permissions", "simulated_ai_permissions",
    "ssm_ai_packages", "secret_names", "cost_services", "cost_resources", "cost_exports",
)

AI_RESOURCE_SERVICES: tuple[str, ...] = (
    "bedrock", "bedrock-agentcore", "sagemaker", "comprehend", "comprehendmedical", "kendra", "lex", "qbusiness", "qapps",
    "rekognition", "textract", "transcribe", "translate", "polly", "personalize", "forecast", "frauddetector", "aoss", "s3vectors",
)
AI_CONFIG_TYPES: tuple[str, ...] = (
    "AWS::SageMaker::Endpoint", "AWS::SageMaker::Model", "AWS::SageMaker::NotebookInstance", "AWS::SageMaker::Domain",
    "AWS::SageMaker::Pipeline", "AWS::SageMaker::FeatureGroup", "AWS::SageMaker::InferenceComponent", "AWS::SageMaker::Cluster",
    "AWS::Bedrock::Agent", "AWS::Bedrock::KnowledgeBase", "AWS::Bedrock::Guardrail", "AWS::Bedrock::Flow", "AWS::Bedrock::Prompt",
    "AWS::Bedrock::ApplicationInferenceProfile", "AWS::BedrockAgentCore::Runtime", "AWS::BedrockAgentCore::Gateway",
    "AWS::Kendra::Index", "AWS::Lex::Bot", "AWS::QBusiness::Application", "AWS::Comprehend::Flywheel", "AWS::Rekognition::Project",
)
TAGGING_RESOURCE_FILTERS: tuple[str, ...] = (
    "bedrock", "sagemaker", "bedrock-agentcore", "comprehend", "kendra", "lex", "qbusiness", "rekognition", "aoss", "s3vectors",
)
# Secret / parameter NAME fragments that indicate a third-party (or AWS) AI credential. Matched case-insensitively on NAMES.
AI_SECRET_NAME_HINTS: dict[str, str] = {
    "OPENAI": "openai", "AZURE_OPENAI": "azure-openai", "ANTHROPIC": "anthropic", "CLAUDE": "anthropic", "GEMINI": "google-gemini",
    "GOOGLE_GENAI": "google-gemini", "GENAI": "generic-genai", "HUGGINGFACE": "huggingface", "HF_TOKEN": "huggingface",
    "COHERE": "cohere", "MISTRAL": "mistral", "GROQ": "groq", "TOGETHER": "together", "PERPLEXITY": "perplexity",
    "REPLICATE": "replicate", "DEEPSEEK": "deepseek", "XAI": "xai", "VOYAGE": "voyage", "LANGCHAIN": "langchain",
    "LANGSMITH": "langsmith", "PINECONE": "pinecone", "WEAVIATE": "weaviate", "OLLAMA": "ollama", "LLM": "generic-llm",
    "BEDROCK": "aws-bedrock",
}
AI_COST_SERVICE_HINTS: tuple[str, ...] = (
    "bedrock", "sagemaker", "comprehend", "rekognition", "textract", "transcribe", "translate", "polly", "kendra", "lex",
    "personalize", "forecast", "fraud detector", "amazon q", "codewhisperer", "devops guru", "codeguru", "lookout",
    "claude", "anthropic", "openai", "llama", "mistral", "cohere", "ai21", "stability", "titan", "nova", "deepseek",
)
# Ops simulated against principals whose AI access cannot be read statically (e.g. AWS-managed policies attached).
SIMULATED_AI_ACTIONS: tuple[str, ...] = (
    "bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream", "bedrock:InvokeAgent", "bedrock-agentcore:InvokeAgentRuntime",
    "sagemaker:InvokeEndpoint", "qbusiness:Chat", "comprehend:DetectPiiEntities",
)
SSM_PACKAGE_PREFIXES: tuple[str, ...] = (
    "nvidia", "cuda", "libnccl", "aws-neuronx", "python3-torch", "torch", "tensorflow", "vllm", "ollama", "onnxruntime", "triton",
)
MAX_IAM_PRINCIPALS = 1000
MAX_SIMULATIONS = 25
MAX_SECRETS = 2000


def _match_secret_name(*texts: Any) -> list[str]:
    norm = " ".join(re.sub(r"[^A-Z0-9]+", "_", str(t or "").upper()) for t in texts)
    found: set[str] = set()
    for frag, provider in AI_SECRET_NAME_HINTS.items():
        if re.search(rf"(^|_){frag}(_|$)", norm) or (len(frag) > 5 and frag in norm):
            found.add(provider)
    return sorted(found)


def _decode_policy(doc: Any) -> Any:
    """`GetAccountAuthorizationDetails` documents may arrive URL-encoded JSON strings (raw API) or dicts (boto3)."""
    if isinstance(doc, dict):
        return doc
    try:
        return json.loads(urllib.parse.unquote(str(doc or "")))
    except ValueError:
        return {}


def reduce_sbom_packages(doc: Any) -> list[dict[str, str]]:
    """Reduce a CycloneDX / SPDX SBOM document to AI package {name, version} pairs. The document itself is discarded."""
    d = as_dict(doc)
    rows: list[tuple[str, str]] = []
    for comp in d.get("components") or []:  # CycloneDX
        c = as_dict(comp)
        rows.append((str(c.get("name") or ""), str(c.get("version") or "")))
    for pkg in d.get("packages") or []:  # SPDX
        p = as_dict(pkg)
        rows.append((str(p.get("name") or ""), str(p.get("versionInfo") or "")))
    hits = set(ai_package_hits([n for n, _ in rows]))
    return sorted(({"name": n.lower(), "version": v} for n, v in rows if n.lower() in hits), key=lambda r: (r["name"], r["version"]))


def _ai_service_names(values: list[str]) -> list[str]:
    return [v for v in values if any(h in v.lower() for h in AI_COST_SERVICE_HINTS)]


def _collect_security_hub(sm: AWSSessionManager, region: str, E: list, P: list, out: dict[str, list[dict[str, Any]]], seen: set[str]) -> None:
    sh = sm.get_client("securityhub", region)
    ai_filter = {"CompositeFilters": [{"StringFilters": [{"FieldName": "ResourceCategory", "Filter": {"Value": "AI/ML", "Comparison": "EQUALS"}}]}]}
    for r in list_op(sh, "securityhub", "get_resources_v2", "Resources", region, E, P, token="NextToken", max_pages=5, Filters=ai_filter, MaxResults=100):
        guid = str(r.get("ResourceGuid") or r.get("ResourceId") or "")
        if not guid or guid in seen:
            continue
        seen.add(guid)
        out["securityhub_ai_resources"].append({
            "resource_id": r.get("ResourceId") or "", "name": r.get("ResourceName") or r.get("ResourceId") or "", "resource_type": r.get("ResourceType") or "",
            "category": r.get("ResourceCategory") or "", "sub_category": r.get("ResourceSubCategory") or "", "discovery_type": r.get("DiscoveryType") or "",
            "account_id": r.get("AccountId") or "", "region": r.get("ResourceRegion") or r.get("Region") or region,
            "total_findings": as_dict(r.get("FindingsSummary")).get("TotalFindings"), "source": "securityhub",
        })
    finding_filter = {"CompositeOperator": "OR", "CompositeFilters": [{"Operator": "OR", "StringFilters": [
        {"FieldName": "resources.type", "Filter": {"Value": v, "Comparison": "CONTAINS"}} for v in ("Bedrock", "SageMaker", "AgentCore")
    ]}]}
    for f in list_op(sh, "securityhub", "get_findings_v2", "Findings", region, E, P, token="NextToken", max_pages=2, Filters=finding_filter, MaxResults=100):
        f = as_dict(f)
        info = as_dict(f.get("finding_info"))
        out["securityhub_ai_findings"].append({
            "id": info.get("uid") or as_dict(f.get("metadata")).get("uid") or "", "title": str(info.get("title") or "")[:200], "severity": f.get("severity") or "",
            "status": f.get("status") or "", "product": as_dict(as_dict(f.get("metadata")).get("product")).get("name") or "", "region": region,
            "resource_types": sorted({str(as_dict(x).get("type") or "") for x in f.get("resources") or []} - {""}),
            "resource_ids": sorted({str(as_dict(x).get("uid") or "") for x in f.get("resources") or []} - {""})[:10],
        })


def _collect_search(sm: AWSSessionManager, region: str, E: list, P: list, out: dict[str, list[dict[str, Any]]]) -> None:
    rx = sm.get_client("resource-explorer-2", region)
    query = " ".join(f"service:{s}" for s in AI_RESOURCE_SERVICES)  # same-type filters are OR-ed
    for r in list_op(rx, "resource-explorer-2", "search", "Resources", region, E, P, token="NextToken", max_pages=5, QueryString=query, MaxResults=1000):
        out["resource_explorer"].append({"arn": r.get("Arn") or "", "resource_type": r.get("ResourceType") or "", "service": r.get("Service") or "",
                                         "region": r.get("Region") or "", "account_id": r.get("OwningAccountId") or "", "source": "resource_explorer"})
    cfg = sm.get_client("config", region)
    aggs = list_op(cfg, "config", "describe_configuration_aggregators", "ConfigurationAggregators", region, E, P, token="NextToken", max_pages=1)
    if aggs:
        name = str(aggs[0].get("ConfigurationAggregatorName") or "")
        types = ", ".join(f"'{t}'" for t in AI_CONFIG_TYPES)
        expr = f"SELECT resourceId, resourceName, resourceType, awsRegion, accountId, arn WHERE resourceType IN ({types})"
        for row in list_op(cfg, "config", "select_aggregate_resource_config", "Results", region, E, P, token="NextToken", max_pages=5,
                           Expression=expr, ConfigurationAggregatorName=name, Limit=100):
            try:
                d = json.loads(row) if isinstance(row, str) else as_dict(row)
            except ValueError:
                continue
            out["config_aggregate"].append({"arn": d.get("arn") or "", "resource_id": d.get("resourceId") or "", "name": d.get("resourceName") or d.get("resourceId") or "",
                                            "resource_type": d.get("resourceType") or "", "region": d.get("awsRegion") or "", "account_id": d.get("accountId") or "",
                                            "aggregator": name, "source": "config"})
    tag = sm.get_client("resourcegroupstaggingapi", region)
    for r in list_op(tag, "resourcegroupstaggingapi", "get_resources", "ResourceTagMappingList", region, E, P, token="PaginationToken", max_pages=5,
                     ResourceTypeFilters=list(TAGGING_RESOURCE_FILTERS), ResourcesPerPage=100):
        arn = str(r.get("ResourceARN") or "")
        out["tagged_ai_resources"].append({"arn": arn, "region": region, "service": arn.split(":")[2] if arn.count(":") >= 2 else "",
                                           "tags": {str(t.get("Key")): str(t.get("Value") or "") for t in r.get("Tags") or []}, "source": "tagging_api"})


def _collect_inspector(cfg: Any, sm: AWSSessionManager, region: str, E: list, P: list, out: dict[str, list[dict[str, Any]]],
                       sbom_loader: Callable[[dict[str, Any]], Any] | None) -> None:
    ins = sm.get_client("inspector2", region)
    crit = {"resourceType": [{"comparison": "EQUALS", "value": v} for v in ("AWS_LAMBDA_FUNCTION", "AWS_ECR_CONTAINER_IMAGE", "AWS_EC2_INSTANCE")]}
    for c in list_op(ins, "inspector2", "list_coverage", "coveredResources", region, E, P, max_pages=5, filterCriteria=crit, maxResults=200):
        out["inspector_coverage"].append({"resource_id": c.get("resourceId") or "", "resource_type": c.get("resourceType") or "", "scan_type": c.get("scanType") or "",
                                          "scan_status": as_dict(c.get("scanStatus")).get("statusCode") or "", "region": region})
    bucket = str(cfg_get(cfg, "sbom_export_bucket", "") or "")
    if not (cfg_get(cfg, "sbom_export_enabled", False) and bucket):
        return  # opt-in only: CreateSbomExport starts an export job into the operator's bucket
    kms = str(cfg_get(cfg, "sbom_export_kms_key", "") or "")
    if not kms:  # Inspector requires s3Destination.kmsKeyArn: report the misconfiguration instead of sending an invalid request
        record_collector_error(E, "aws.inspector2.CreateSbomExport", region, "AWS_SBOM_EXPORT_KMS_KEY is required when AWS_SBOM_EXPORT_ENABLED=true")
        return
    dest: dict[str, str] = {"bucketName": bucket, "keyPrefix": str(cfg_get(cfg, "sbom_export_prefix", "") or "aispm-sbom/"), "kmsKeyArn": kms}
    created = get_op(ins, "inspector2", "create_sbom_export", region, E, P, reportFormat="CYCLONEDX_1_4", s3Destination=dest,
                     resourceFilterCriteria={"resourceType": [{"comparison": "EQUALS", "value": v} for v in ("AWS_LAMBDA_FUNCTION", "AWS_ECR_CONTAINER_IMAGE", "AWS_EC2_INSTANCE")]})
    rid = str(created.get("reportId") or "")
    if not rid:
        return
    st = get_op(ins, "inspector2", "get_sbom_export", region, E, P, reportId=rid)
    row = {"report_id": rid, "status": st.get("status") or "IN_PROGRESS", "format": st.get("format") or "CYCLONEDX_1_4", "region": region,
           "bucket": bucket, "error_code": st.get("errorCode") or ""}
    out["inspector_sbom_exports"].append(row)
    # The connector never reads S3 objects. An operator-supplied loader (e.g. an offline pipeline) may hand back the SBOM
    # document; it is reduced to AI package names immediately and the document is dropped.
    if sbom_loader and row["status"] == "SUCCEEDED":
        doc = _isolated("inspector2:SbomLoader", lambda: sbom_loader(row), E, P, region=region, default=None)
        for pkg in reduce_sbom_packages(doc):
            out["sbom_ai_packages"].append({**pkg, "report_id": rid, "region": region})


def _collect_iam(sm: AWSSessionManager, E: list, P: list, out: dict[str, list[dict[str, Any]]], ai_actions_fn: Callable[[Any], set[str]]) -> None:
    region = sm.default_region
    iam = sm.get_client("iam")

    def _pages() -> dict[str, list[dict[str, Any]]]:
        acc: dict[str, list[dict[str, Any]]] = {"UserDetailList": [], "GroupDetailList": [], "RoleDetailList": [], "Policies": []}
        marker: str | None = None
        for _ in range(20):
            kw: dict[str, Any] = {"Filter": ["User", "Role", "Group", "LocalManagedPolicy"], "MaxItems": 1000}
            if marker:
                kw["Marker"] = marker
            resp = call_with_retry(iam.get_account_authorization_details, service="iam", region=region, **kw)
            for k in acc:
                acc[k] += resp.get(k) or []
            marker = resp.get("Marker") if resp.get("IsTruncated") else None
            if not marker:
                break
        return acc

    details = _isolated("iam:GetAccountAuthorizationDetails", _pages, E, P, region=region, default={})
    if not details:
        return
    local_ai: dict[str, set[str]] = {}
    for pol in details.get("Policies") or []:
        acts: set[str] = set()
        for v in pol.get("PolicyVersionList") or []:
            if v.get("IsDefaultVersion"):
                acts |= ai_actions_fn(_decode_policy(v.get("Document")))
        if acts:
            local_ai[str(pol.get("Arn") or "")] = acts
    simulate: list[str] = []
    principals = [("role", r) for r in details.get("RoleDetailList") or []] + [("user", u) for u in details.get("UserDetailList") or []] + \
                 [("group", g) for g in details.get("GroupDetailList") or []]
    for kind, pr in principals[:MAX_IAM_PRINCIPALS]:
        acts: set[str] = set()
        for ip in pr.get("RolePolicyList") or pr.get("UserPolicyList") or pr.get("GroupPolicyList") or []:
            acts |= ai_actions_fn(_decode_policy(ip.get("PolicyDocument")))
        attached = [as_dict(a) for a in pr.get("AttachedManagedPolicies") or []]
        for a in attached:
            acts |= local_ai.get(str(a.get("PolicyArn") or ""), set())
        aws_ai_managed = sorted(str(a.get("PolicyName")) for a in attached if str(a.get("PolicyArn") or "").startswith("arn:aws:iam::aws:")
                                and any(t in str(a.get("PolicyName") or "").lower() for t in ("bedrock", "sagemaker", "comprehend", "rekognition", "amazonq", "qbusiness", "textract", "lex", "kendra")))
        privileged = sorted(str(a.get("PolicyName")) for a in attached if a.get("PolicyName") in ("AdministratorAccess", "PowerUserAccess"))
        arn = str(pr.get("Arn") or "")
        if acts or aws_ai_managed or privileged:
            out["latent_ai_permissions"].append({"principal_arn": arn, "principal_type": kind, "name": pr.get("RoleName") or pr.get("UserName") or pr.get("GroupName") or "",
                                                 "ai_actions": sorted(acts)[:50], "aws_managed_ai_policies": aws_ai_managed, "privileged_policies": privileged,
                                                 "wildcard": "*" in acts})
        # AWS-managed policy documents are not parsed statically: confirm effective AI access with the simulator.
        if kind in ("role", "user") and (aws_ai_managed or privileged) and len(simulate) < MAX_SIMULATIONS:
            simulate.append(arn)
    for arn in simulate:
        res = get_op(iam, "iam", "simulate_principal_policy", region, E, P, PolicySourceArn=arn, ActionNames=list(SIMULATED_AI_ACTIONS))
        allowed = sorted(str(r.get("EvalActionName")) for r in res.get("EvaluationResults") or [] if r.get("EvalDecision") == "allowed")
        if res:
            out["simulated_ai_permissions"].append({"principal_arn": arn, "allowed_actions": allowed, "simulated_actions": len(SIMULATED_AI_ACTIONS)})


def _collect_host_and_secret_names(sm: AWSSessionManager, region: str, E: list, P: list, out: dict[str, list[dict[str, Any]]]) -> None:
    ssm = sm.get_client("ssm", region)
    filters = [{"Key": "AWS:Application.Name", "Values": list(SSM_PACKAGE_PREFIXES), "Type": "BeginWith"}]
    for ent in list_op(ssm, "ssm", "get_inventory", "Entities", region, E, P, token="NextToken", max_pages=5, Filters=filters,
                       ResultAttributes=[{"TypeName": "AWS:Application"}], MaxResults=50):
        content = as_dict(as_dict(ent.get("Data")).get("AWS:Application")).get("Content") or []
        names = {str(as_dict(c).get("Name") or "") for c in content}
        hits = ai_package_hits(names) or sorted(n for n in names if n.lower().startswith(SSM_PACKAGE_PREFIXES))
        if hits:
            out["ssm_ai_packages"].append({"instance_id": ent.get("Id") or "", "region": region, "packages": hits[:50]})
    # NAMES and descriptions only. `GetParameter(s)` / `GetSecretValue` are never called.
    for p in list_op(ssm, "ssm", "describe_parameters", "Parameters", region, E, P, token="NextToken", max_pages=20, MaxResults=50)[:MAX_SECRETS]:
        providers = _match_secret_name(p.get("Name"), p.get("Description"))
        if providers:
            out["secret_names"].append({"store": "ssm_parameter", "name": p.get("Name") or "", "arn": p.get("ARN") or "", "region": region, "type": p.get("Type") or "",
                                        "description": str(p.get("Description") or "")[:200], "providers": providers, "value_read": False,
                                        "last_modified": iso(p.get("LastModifiedDate"))})
    sec = sm.get_client("secretsmanager", region)
    for s in list_op(sec, "secretsmanager", "list_secrets", "SecretList", region, E, P, token="NextToken", max_pages=20, MaxResults=100)[:MAX_SECRETS]:
        providers = _match_secret_name(s.get("Name"), s.get("Description"))
        if providers:
            out["secret_names"].append({"store": "secrets_manager", "name": s.get("Name") or "", "arn": s.get("ARN") or "", "region": region,
                                        "description": str(s.get("Description") or "")[:200], "providers": providers, "value_read": False,
                                        "rotation_enabled": bool(s.get("RotationEnabled")), "last_accessed": iso(s.get("LastAccessedDate"))})


def _collect_cost(cfg: Any, sm: AWSSessionManager, E: list, P: list, out: dict[str, list[dict[str, Any]]]) -> None:
    if not cfg_get(cfg, "cost_explorer_enabled", True):
        return
    region = "us-east-1"  # Cost Explorer and BCM Data Exports are global services homed in us-east-1
    ce = sm.get_client("ce", region)
    today = datetime.now(timezone.utc).date()
    period30 = {"Start": (today - timedelta(days=30)).isoformat(), "End": today.isoformat()}
    resp = get_op(ce, "ce", "get_dimension_values", region, E, P, TimePeriod=period30, Dimension="SERVICE")
    services = _ai_service_names([str(v.get("Value") or "") for v in resp.get("DimensionValues") or []])
    totals: dict[str, float] = {s: 0.0 for s in services}
    if services:
        # Resource-level data covers the last 14 days only (and needs the Cost Explorer resource-level opt-in).
        period14 = {"Start": (today - timedelta(days=13)).isoformat(), "End": today.isoformat()}
        rows = get_op(ce, "ce", "get_cost_and_usage_with_resources", region, E, P, TimePeriod=period14, Granularity="MONTHLY",
                      Filter={"Dimensions": {"Key": "SERVICE", "Values": services}}, Metrics=["UnblendedCost"],
                      GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}, {"Type": "DIMENSION", "Key": "RESOURCE_ID"}])
        by_res: dict[tuple[str, str], float] = {}
        unit = "USD"
        for period in rows.get("ResultsByTime") or []:
            for g in period.get("Groups") or []:
                keys = list(g.get("Keys") or []) + ["", ""]
                m = as_dict(as_dict(g.get("Metrics")).get("UnblendedCost"))
                amt = float(m.get("Amount") or 0.0)
                unit = str(m.get("Unit") or unit)
                by_res[(keys[0], keys[1])] = by_res.get((keys[0], keys[1]), 0.0) + amt
                totals[keys[0]] = totals.get(keys[0], 0.0) + amt
        for (svc, rid), amt in sorted(by_res.items(), key=lambda kv: -kv[1])[:500]:
            out["cost_resources"].append({"service": svc, "resource_id": rid, "cost": round(amt, 4), "unit": unit, "window_days": 14,
                                          "untagged_or_stateless": not rid or rid.lower() in ("", "no resource id")})
    for svc in services:
        out["cost_services"].append({"service": svc, "cost_14d": round(totals.get(svc, 0.0), 4), "seen_in_30d": True})
    bcm = sm.get_client("bcm-data-exports", region)
    for x in list_op(bcm, "bcm-data-exports", "list_exports", "Exports", region, E, P, token="NextToken", max_pages=2):
        st = as_dict(x.get("ExportStatus"))
        out["cost_exports"].append({"name": x.get("ExportName") or "", "arn": x.get("ExportArn") or "", "status": st.get("StatusCode") or "",
                                    "last_refreshed": iso(st.get("LastRefreshedAt"))})


def collect_cross_service(
    cfg: Any, sm: AWSSessionManager, regions: list[str], account_id: str, E: list, P: list, *,
    ai_actions_fn: Callable[[Any], set[str]], sbom_loader: Callable[[dict[str, Any]], Any] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Run CS-02..CS-07. Returns a flat dict of lists so organisation merges stay one level deep."""
    out: dict[str, list[dict[str, Any]]] = {k: [] for k in CROSS_SERVICE_KEYS}
    seen_guid: set[str] = set()
    for region in regions:
        _collect_security_hub(sm, region, E, P, out, seen_guid)
        _collect_inspector(cfg, sm, region, E, P, out, sbom_loader)
        _collect_host_and_secret_names(sm, region, E, P, out)
    # Resource Explorer / Config aggregators / Tagging API are cross-region views from the home region.
    _collect_search(sm, regions[0], E, P, out)
    _collect_iam(sm, E, P, out, ai_actions_fn)
    _collect_cost(cfg, sm, E, P, out)
    return out


__all__ = ["CROSS_SERVICE_KEYS", "collect_cross_service", "reduce_sbom_packages"]
