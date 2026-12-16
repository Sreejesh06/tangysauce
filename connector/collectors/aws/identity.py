"""
AWS Reader Identity & Permission Verifier (`connector/collectors/aws/identity.py`).

1. `sts:GetCallerIdentity` -> account ID, caller ARN, credential type (never stores keys).
2. Per-service read probes: one `AccessDenied` is recorded per service and never fails the scan.
3. Zero-write proof via `iam:SimulatePrincipalPolicy` on mutating / data-plane actions
   (reported as *unverified*, never as verified, when the simulation itself is denied).
4. Attached managed policies are checked for over-privileged grants.
"""

from __future__ import annotations

from typing import Any, Callable

from collectors.aws.auth import (
    AccessDeniedError,
    AWSSessionManager,
    AwsDiscoveryError,
    call_with_retry,
    cfg_get,
    classify_error,
    record_collector_error,
)
from models import IdentityVerification
from registry import AWS_PRIVILEGED_MANAGED_POLICIES

WRITE_TEST_ACTIONS: tuple[str, ...] = (
    "lambda:UpdateFunctionConfiguration",
    "lambda:InvokeFunction",
    "bedrock:InvokeModel",
    "sagemaker:CreateEndpoint",
    "s3:GetObject",
    "s3:PutObject",
    "iam:PassRole",
    "ec2:RunInstances",
    "secretsmanager:GetSecretValue",
    "kms:Decrypt",
)

CREDENTIAL_TYPE_BY_METHOD: dict[str, str] = {
    "assume-role": "sts_assume_role",
    "sso": "iam_identity_center_sso",
    "iam-role": "instance_role",
    "container-role": "container_role",
    "env": "static_access_key",
    "shared-credentials-file": "static_access_key",
    "config-file": "static_access_key",
}


def _probes(sm: AWSSessionManager, region: str) -> dict[str, Callable[[], Any]]:
    return {
        "lambda": lambda: sm.get_client("lambda", region).list_functions(MaxItems=1),
        "bedrock": lambda: sm.get_client("bedrock", region).list_foundation_models(),
        "sagemaker": lambda: sm.get_client("sagemaker", region).list_endpoints(MaxResults=1),
        "ec2": lambda: sm.get_client("ec2", region).describe_vpcs(MaxResults=5),
        "ecs": lambda: sm.get_client("ecs", region).list_clusters(maxResults=1),
        "eks": lambda: sm.get_client("eks", region).list_clusters(maxResults=1),
        "s3": lambda: sm.get_client("s3", region).list_buckets(),
        "cloudwatch": lambda: sm.get_client("logs", region).describe_log_groups(limit=1),
        "cloudtrail": lambda: sm.get_client("cloudtrail", region).describe_trails(),
    }


def _role_arn_from_caller(arn: str) -> str:
    """`arn:aws:sts::123:assumed-role/Name/sess` -> `arn:aws:iam::123:role/Name`."""
    if ":assumed-role/" in arn:
        head, _, rest = arn.partition(":assumed-role/")
        account = head.split(":")[4] if head.count(":") >= 4 else ""
        return f"arn:aws:iam::{account}:role/{rest.split('/')[0]}"
    if ":role/" in arn:
        return arn
    return ""


def verify_aws_reader_access(cfg: Any, *, session_manager: AWSSessionManager | None = None) -> dict[str, Any]:
    """Verify the AWS reader identity; never raises on per-service denials."""
    errors: list[dict[str, str]] = []
    permission_errors: list[dict[str, str]] = []
    regions = [str(r) for r in (cfg_get(cfg, "regions", ()) or ("us-east-1",))]
    role_arn_cfg = str(cfg_get(cfg, "role_arn", "") or "")

    base: dict[str, Any] = {
        "cloud": "aws",
        "regions": regions,
        "role_arn": role_arn_cfg,
        "external_id_used": bool(cfg_get(cfg, "external_id", "")),
        "tested_write_actions": list(WRITE_TEST_ACTIONS),
        "denied_write_actions": [],
        "granted_write_actions": [],
        "unverified_write_actions": list(WRITE_TEST_ACTIONS),
        "attached_policies": [],
        "privileged_policies": [],
        "permission_errors": permission_errors,
        "service_access": {},
        "warning": "",
        "errors": errors,
    }

    try:
        sm = session_manager or AWSSessionManager(cfg)
        caller = call_with_retry(sm.get_client("sts").get_caller_identity, service="sts", region=sm.default_region)
    except Exception as exc:  # noqa: BLE001
        record_collector_error(errors, "aws.identity", role_arn_cfg or "aws-auth", exc)
        return {
            **base,
            "account_id": "",
            "caller_arn": "",
            "credential_type": "unknown",
            "is_least_privilege_reader": False,
            "zero_write_permissions_verified": False,
            "note": f"AWS authentication failed before verification: {str(exc)[:200]}",
        }

    account_id = str(caller.get("Account") or "")
    caller_arn = str(caller.get("Arn") or "")
    cred_type = CREDENTIAL_TYPE_BY_METHOD.get(sm.credential_method, sm.credential_method or "default_chain")
    warning = ""
    if sm.uses_static_keys:
        warning = (
            "Long-lived static access keys detected. Prefer IAM Identity Center (SSO) or an "
            "STS AssumeRole with ExternalId; this connector never creates or stores keys."
        )

    # Per-service read probes (AccessDenied isolated per service).
    service_access: dict[str, str] = {}
    for svc, probe in _probes(sm, regions[0]).items():
        try:
            probe()
            service_access[svc] = "ok"
        except Exception as exc:  # noqa: BLE001
            c = classify_error(exc, service=svc, region=regions[0])
            service_access[svc] = "denied" if isinstance(c, AccessDeniedError) else "error"
            permission_errors.append(
                {"service": svc, "region": regions[0], "error_code": c.error_code, "message": c.message[:160]}
            )

    # Zero-write proof via SimulatePrincipalPolicy (unverified when the simulation is denied).
    role_arn = _role_arn_from_caller(caller_arn)
    granted: list[str] = []
    denied: list[str] = []
    zero_write_verified = False
    if role_arn:
        try:
            iam = sm.get_client("iam")
            sim = call_with_retry(
                iam.simulate_principal_policy,
                service="iam", region=sm.default_region,
                PolicySourceArn=role_arn, ActionNames=list(WRITE_TEST_ACTIONS),
            )
            for r in sim.get("EvaluationResults", []) or []:
                name = str(r.get("EvalActionName") or "")
                (granted if str(r.get("EvalDecision")) == "allowed" else denied).append(name)
            zero_write_verified = not granted and len(denied) == len(WRITE_TEST_ACTIONS)
        except AwsDiscoveryError as exc:
            record_collector_error(errors, "aws.identity.simulatePrincipalPolicy", role_arn, exc)

        try:
            attached = call_with_retry(
                sm.get_client("iam").list_attached_role_policies,
                service="iam", region=sm.default_region, RoleName=role_arn.rsplit("/", 1)[-1],
            )
            names = [str(p.get("PolicyName") or "") for p in attached.get("AttachedPolicies", []) or []]
            base["attached_policies"] = names
            base["privileged_policies"] = [n for n in names if n in AWS_PRIVILEGED_MANAGED_POLICIES]
        except AwsDiscoveryError as exc:
            record_collector_error(errors, "aws.identity.listAttachedRolePolicies", role_arn, exc)

    least_privilege = zero_write_verified and not base["privileged_policies"] and not sm.uses_static_keys
    unverified = [a for a in WRITE_TEST_ACTIONS if a not in granted and a not in denied]
    note = (
        f"auth={cred_type}, zero_write_permissions={'true' if zero_write_verified else 'unverified/false'}, "
        f"services_ok={sum(1 for v in service_access.values() if v == 'ok')}/{len(service_access)}"
    )
    return {
        **base,
        "account_id": account_id,
        "caller_arn": caller_arn,
        "credential_type": cred_type,
        "service_access": service_access,
        "is_least_privilege_reader": least_privilege,
        "zero_write_permissions_verified": zero_write_verified,
        "granted_write_actions": granted,
        "denied_write_actions": denied,
        "unverified_write_actions": unverified,
        "warning": warning,
        "note": f"AWS reader posture ({note}). No permanent keys stored by the connector.",
    }


def build_identity_verification(auth: dict[str, Any]) -> IdentityVerification:
    """Map the AWS auth report onto the shared `IdentityVerification` contract (`cloud="aws"`)."""
    return IdentityVerification(
        cloud="aws",
        client_id=str(auth.get("caller_arn") or ""),
        principal_object_id=str(auth.get("role_arn") or auth.get("caller_arn") or ""),
        subscription_id=str(auth.get("account_id") or ""),
        assigned_roles=[
            {"role_name": n, "scope": str(auth.get("account_id") or "")} for n in auth.get("attached_policies") or []
        ],
        actions=["*:List*", "*:Describe*", "*:Get*"],
        data_actions=list(auth.get("granted_write_actions") or []),
        is_least_privilege_reader=bool(auth.get("is_least_privilege_reader", False)),
        control_vs_data_plane_note=str(auth.get("note") or ""),
        credential_type=str(auth.get("credential_type") or "default_chain"),
        recommended_auth_note=(
            "Use STS AssumeRole with an ExternalId or IAM Identity Center (SSO); avoid static access keys."
        ),
        account_id=str(auth.get("account_id") or ""),
        caller_arn=str(auth.get("caller_arn") or ""),
        regions=list(auth.get("regions") or []),
        permission_errors=list(auth.get("permission_errors") or []),
    )
