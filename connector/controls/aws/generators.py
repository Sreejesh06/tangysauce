"""
Pure AWS control generators. NO AWS calls, NO side effects: every function returns a policy document or an API
parameter dict for a human (or the gated executor) to review. All inputs are validated so a malformed or hostile
value (e.g. a model id containing a quote or wildcard) cannot widen a generated policy.

Items marked UNVERIFIED use API/condition-key shapes written from documentation memory and have not been exercised
against a real account; review them with `aws iam simulate-custom-policy` / a sandbox account before enforcing.
"""

from __future__ import annotations

import re
from typing import Any

_REGION = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")
_MODEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:_-]{2,127}$")  # no '*' or '/' on purpose
_INSTANCE = re.compile(r"^ml\.[a-z0-9]+\.[a-z0-9]+$")
_DOMAIN = re.compile(r"^(\*\.)?([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\.?$")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$")
_ACCOUNT = re.compile(r"^\d{12}$")
MANAGED_AI_SERVICES = {"comprehend", "rekognition", "textract", "translate", "polly", "transcribe", "kendra", "lex", "qbusiness", "q"}
# Global services that must stay usable when SCP region-locking, otherwise the account cannot be administered.
GLOBAL_EXEMPT_NOT_ACTIONS = [
    "a4b:*", "account:*", "aws-portal:*", "budgets:*", "ce:*", "cloudfront:*", "cur:*", "globalaccelerator:*", "health:*",
    "iam:*", "organizations:*", "route53:*", "route53domains:*", "sts:*", "support:*", "trustedadvisor:*", "waf:*", "wafv2:*",
]


def _check(values: list[str], rx: re.Pattern[str], what: str) -> list[str]:
    bad = [v for v in values if not rx.match(v)]
    if bad:
        raise ValueError(f"Invalid {what}: {bad[:3]}")
    return list(values)


def _doc(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


# ----------------------------------------------------------------------------- SCPs
def scp_deny_unapproved_regions(approved_regions: list[str]) -> dict[str, Any]:
    regions = _check(approved_regions, _REGION, "region")
    if not regions:
        raise ValueError("At least one approved region is required (an empty list would lock out every region).")
    return _doc({
        "Sid": "AISPMDenyUnapprovedRegions", "Effect": "Deny", "NotAction": GLOBAL_EXEMPT_NOT_ACTIONS, "Resource": "*",
        "Condition": {"StringNotEquals": {"aws:RequestedRegion": regions}},
    })


def scp_allow_only_bedrock_models(approved_model_ids: list[str]) -> dict[str, Any]:
    """Deny invoking any foundation model not on the list. The foundation-model ARN is evaluated for inference
    profiles too, so this also covers cross-region profile invocation."""
    ids = _check(approved_model_ids, _MODEL, "model id")
    if not ids:
        raise ValueError("At least one approved model is required.")
    return _doc({
        "Sid": "AISPMDenyUnapprovedBedrockModels", "Effect": "Deny",
        "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
        "NotResource": [f"arn:aws:bedrock:*::foundation-model/{m}" for m in ids],
    })


def scp_restrict_sagemaker_instance_types(allowed_types: list[str]) -> dict[str, Any]:  # UNVERIFIED key coverage per action
    types = _check(allowed_types, _INSTANCE, "instance type")
    if not types:
        raise ValueError("At least one instance type is required.")
    return _doc({
        "Sid": "AISPMDenyUnapprovedSageMakerInstances", "Effect": "Deny",
        "Action": ["sagemaker:CreateEndpointConfig", "sagemaker:CreateTrainingJob", "sagemaker:CreateProcessingJob",
                   "sagemaker:CreateNotebookInstance", "sagemaker:CreateHyperParameterTuningJob"],
        "Resource": "*", "Condition": {"ForAnyValue:StringNotEquals": {"sagemaker:InstanceTypes": types}},
    })


def scp_deny_managed_ai_services(denied_services: list[str]) -> dict[str, Any]:
    svcs = sorted({s.lower() for s in denied_services})
    unknown = [s for s in svcs if s not in MANAGED_AI_SERVICES]
    if unknown:
        raise ValueError(f"Unsupported managed AI service(s): {unknown}. Allowed: {sorted(MANAGED_AI_SERVICES)}")
    if not svcs:
        raise ValueError("No services given.")
    return _doc({"Sid": "AISPMDenyUnapprovedManagedAI", "Effect": "Deny", "Action": [f"{'qbusiness' if s == 'q' else s}:*" for s in svcs], "Resource": "*"})


# ----------------------------------------------------------------------------- IAM
_TRUST_PRINCIPAL = {
    "agentcore": "bedrock-agentcore.amazonaws.com", "lambda": "lambda.amazonaws.com",
    "bedrock_agent": "bedrock.amazonaws.com", "sagemaker": "sagemaker.amazonaws.com",
}


def agent_trust_policy(kind: str, account_id: str, source_arn: str = "") -> dict[str, Any]:
    """Service trust policy with confused-deputy protection (aws:SourceAccount, optional aws:SourceArn)."""
    if kind not in _TRUST_PRINCIPAL:
        raise ValueError(f"Unsupported workload kind '{kind}'. Allowed: {sorted(_TRUST_PRINCIPAL)}")
    _check([account_id], _ACCOUNT, "account id")
    cond: dict[str, Any] = {"StringEquals": {"aws:SourceAccount": account_id}}
    if source_arn:
        if not source_arn.startswith("arn:aws:") or "*" in source_arn.split(":", 5)[-1][:1]:
            raise ValueError("source_arn must be a specific ARN.")
        cond["ArnLike"] = {"aws:SourceArn": source_arn}
    return _doc({"Effect": "Allow", "Principal": {"Service": _TRUST_PRINCIPAL[kind]}, "Action": "sts:AssumeRole", "Condition": cond})


def agent_least_privilege_policy(*, agent_name: str, account_id: str, region: str, approved_model_ids: list[str],
                                 log_group_prefix: str = "/aws/", s3_read_arns: list[str] | None = None) -> dict[str, Any]:
    """One role per agent: invoke only approved models, write only its own logs, read only named S3 prefixes."""
    _check([agent_name], _NAME, "agent name")
    _check([account_id], _ACCOUNT, "account id")
    _check([region], _REGION, "region")
    models = _check(approved_model_ids, _MODEL, "model id")
    if not models:
        raise ValueError("approved_model_ids is required: refusing to generate an unbounded model-invoke policy.")
    stmts: list[dict[str, Any]] = [
        {"Sid": "InvokeApprovedModelsOnly", "Effect": "Allow", "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
         "Resource": [f"arn:aws:bedrock:{region}::foundation-model/{m}" for m in models]},
        {"Sid": "OwnLogsOnly", "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{region}:{account_id}:log-group:{log_group_prefix}{agent_name}*:*"},
    ]
    reads = [a for a in (s3_read_arns or [])]
    for a in reads:
        if not re.match(r"^arn:aws:s3:::[a-z0-9.-]{3,63}(/[^*\s]*\*?)?$", a) or a in ("arn:aws:s3:::*", "arn:aws:s3:::*/*"):
            raise ValueError(f"S3 read ARN too broad or malformed: {a}")
    if reads:
        stmts.append({"Sid": "ReadNamedDataOnly", "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": reads})
    return _doc(*stmts)


def sagemaker_condition_key_policy() -> dict[str, Any]:  # UNVERIFIED key coverage per action
    """Deny SageMaker resources that are internet-facing, unencrypted or run with root. Attach as SCP or boundary."""
    return _doc(
        {"Sid": "RequireVpc", "Effect": "Deny", "Action": ["sagemaker:CreateModel", "sagemaker:CreateTrainingJob", "sagemaker:CreateProcessingJob"],
         "Resource": "*", "Condition": {"Null": {"sagemaker:VpcSubnets": "true"}}},
        {"Sid": "RequireNetworkIsolation", "Effect": "Deny", "Action": ["sagemaker:CreateModel", "sagemaker:CreateTrainingJob"],
         "Resource": "*", "Condition": {"Bool": {"sagemaker:NetworkIsolation": "false"}}},
        {"Sid": "NoDirectInternetNotebooks", "Effect": "Deny", "Action": "sagemaker:CreateNotebookInstance", "Resource": "*",
         "Condition": {"StringNotEquals": {"sagemaker:DirectInternetAccess": "Disabled"}}},
        {"Sid": "NoRootNotebooks", "Effect": "Deny", "Action": "sagemaker:CreateNotebookInstance", "Resource": "*",
         "Condition": {"StringNotEquals": {"sagemaker:RootAccess": "Disabled"}}},
        {"Sid": "RequireVolumeKms", "Effect": "Deny", "Action": ["sagemaker:CreateTrainingJob", "sagemaker:CreateNotebookInstance", "sagemaker:CreateEndpointConfig"],
         "Resource": "*", "Condition": {"Null": {"sagemaker:VolumeKmsKey": "true"}}},
    )


# ----------------------------------------------------------------------------- Guardrails / AgentCore Policy
def bedrock_guardrail_params(name: str, *, pii_action: str = "ANONYMIZE") -> dict[str, Any]:
    """Parameters for `bedrock.create_guardrail`. Content strengths are HIGH; prompt-attack applies to input only."""
    _check([name], _NAME, "guardrail name")
    if pii_action not in ("BLOCK", "ANONYMIZE"):
        raise ValueError("pii_action must be BLOCK or ANONYMIZE")
    filt = [{"type": t, "inputStrength": "HIGH", "outputStrength": "HIGH"} for t in ("SEXUAL", "VIOLENCE", "HATE", "INSULTS", "MISCONDUCT")]
    filt.append({"type": "PROMPT_ATTACK", "inputStrength": "HIGH", "outputStrength": "NONE"})
    pii = [{"type": t, "action": pii_action} for t in ("EMAIL", "PHONE", "US_SOCIAL_SECURITY_NUMBER", "CREDIT_DEBIT_CARD_NUMBER", "AWS_ACCESS_KEY", "AWS_SECRET_KEY")]
    return {
        "name": name, "description": "Created from an AI-SPM advisory plan",
        "contentPolicyConfig": {"filtersConfig": filt}, "sensitiveInformationPolicyConfig": {"piiEntitiesConfig": pii},
        "blockedInputMessaging": "This request was blocked by policy.", "blockedOutputsMessaging": "This response was blocked by policy.",
    }


def apply_guardrail_params(guardrail_id: str, version: str, text: str, source: str = "INPUT") -> dict[str, Any]:
    """Parameters for `bedrock-runtime.apply_guardrail` (runtime check; the caller supplies the text, we never store it)."""
    if source not in ("INPUT", "OUTPUT"):
        raise ValueError("source must be INPUT or OUTPUT")
    return {"guardrailIdentifier": guardrail_id, "guardrailVersion": version, "source": source, "content": [{"text": {"text": text}}]}


def agentcore_policy_engine_params(name: str) -> dict[str, Any]:  # UNVERIFIED API shape
    _check([name], _NAME, "policy engine name")
    return {"name": name, "description": "Tool-call policy engine (deny by default)"}


def agentcore_tool_allow_policy(gateway_arn: str, allowed_tools: list[str]) -> dict[str, Any]:  # UNVERIFIED API + Cedar schema
    """Parameters for `create_policy`: a Cedar permit that names each allowed tool explicitly. No wildcards."""
    if not gateway_arn.startswith("arn:aws:bedrock-agentcore:"):
        raise ValueError("gateway_arn must be an AgentCore gateway ARN.")
    tools = _check(allowed_tools, _NAME, "tool name")
    if not tools:
        raise ValueError("At least one tool must be listed; an empty allow-list means deny-all and needs no policy.")
    actions = ", ".join(f'AgentCore::Action::"{t}"' for t in tools)
    cedar = f'permit(principal, action in [{actions}], resource == AgentCore::Gateway::"{gateway_arn}");'
    return {"name": "aispm_tool_allowlist", "description": "Explicit tool allow-list", "definition": {"cedar": {"statement": cedar}}}


# ----------------------------------------------------------------------------- SageMaker model approval gate
def model_approval_params(model_package_arn: str, status: str = "PendingManualApproval") -> dict[str, Any]:
    """`sagemaker.update_model_package`. This tool will NEVER generate `Approved`: approval is a human decision."""
    if status not in ("PendingManualApproval", "Rejected"):
        raise ValueError("Only PendingManualApproval or Rejected can be generated; approval stays a human action.")
    if not re.match(r"^arn:aws:sagemaker:[a-z0-9-]+:\d{12}:model-package/.+", model_package_arn):
        raise ValueError("Not a SageMaker model package ARN.")
    return {"ModelPackageArn": model_package_arn, "ModelApprovalStatus": status, "ApprovalDescription": "Set by AI-SPM control (review required)"}


# ----------------------------------------------------------------------------- Network
def dns_firewall_allowlist(name: str, allowed_domains: list[str]) -> dict[str, Any]:
    """Route 53 Resolver DNS Firewall: ALLOW listed domains (priority 100), BLOCK everything else (priority 900)."""
    _check([name], _NAME, "name")
    doms = _check(allowed_domains, _DOMAIN, "domain")
    if not doms:
        raise ValueError("An empty allow-list would block all DNS; refusing.")
    return {
        "rule_group": {"Name": name},
        "domain_lists": [{"Name": f"{name}-allow", "Domains": doms}, {"Name": f"{name}-all", "Domains": ["*"]}],
        "rules": [
            {"Name": f"{name}-allow", "Priority": 100, "Action": "ALLOW", "domain_list": f"{name}-allow"},
            {"Name": f"{name}-block-rest", "Priority": 900, "Action": "BLOCK", "BlockResponse": "NXDOMAIN", "domain_list": f"{name}-all"},
        ],
    }


def network_firewall_domain_allowlist(name: str, allowed_domains: list[str], capacity: int = 100) -> dict[str, Any]:
    """`network-firewall.create_rule_group` parameters (stateful domain allow-list on HTTP host + TLS SNI)."""
    _check([name], _NAME, "name")
    doms = [d[1:] if d.startswith("*.") else d for d in _check(allowed_domains, _DOMAIN, "domain")]  # "*.x.com" -> ".x.com"
    if not doms:
        raise ValueError("An empty allow-list would block all egress; refusing.")
    return {"RuleGroupName": name, "Type": "STATEFUL", "Capacity": capacity,
            "RuleGroup": {"RulesSource": {"RulesSourceList": {"Targets": doms, "TargetTypes": ["HTTP_HOST", "TLS_SNI"], "GeneratedRulesType": "ALLOWLIST"}}}}


def vpc_endpoint_policy(approved_model_ids: list[str], org_id: str = "", region: str = "*") -> dict[str, Any]:
    """Restrictive Bedrock-runtime VPC endpoint policy: approved models only, optionally only principals in the org."""
    models = _check(approved_model_ids, _MODEL, "model id")
    if not models:
        raise ValueError("approved_model_ids is required.")
    stmt: dict[str, Any] = {"Sid": "ApprovedModelsOnly", "Effect": "Allow", "Principal": "*",
                            "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
                            "Resource": [f"arn:aws:bedrock:{region}::foundation-model/{m}" for m in models]}
    if org_id:
        if not re.match(r"^o-[a-z0-9]{10,32}$", org_id):
            raise ValueError("Invalid organization id.")
        stmt["Condition"] = {"StringEquals": {"aws:PrincipalOrgID": org_id}}
    return _doc(stmt)
