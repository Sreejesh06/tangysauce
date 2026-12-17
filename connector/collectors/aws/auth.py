"""
AWS Authentication, Retry & Pagination Helpers (`connector/collectors/aws/auth.py`).

Credential sources (never permanent keys written by this connector):
1. Default boto3 credential chain (env, container/instance role, SSO cache).
2. Named / IAM Identity Center (SSO) profile via `AWS_PROFILE`.
3. Cross-account STS `AssumeRole` with a REQUIRED `ExternalId` (confused-deputy protection).

All collectors share `paginate_boto3` / `paginate_manual`, which retry throttling errors with
exponential backoff + jitter, and `classify_error`, which separates `AccessDenied` (isolated per
service, never fatal) from throttling, expired credentials and unsupported-region conditions.
"""

from __future__ import annotations

import random
import sys
import threading
import time
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, Callable, TypeVar

if TYPE_CHECKING:
    import boto3
    from botocore.config import Config
    from botocore.exceptions import BotoCoreError

T = TypeVar("T")

THROTTLING_ERROR_CODES = frozenset(
    {
        "Throttling",
        "ThrottlingException",
        "ThrottledException",
        "TooManyRequestsException",
        "RequestLimitExceeded",
        "ProvisionedThroughputExceededException",
        "BandwidthLimitExceeded",
        "EC2ThrottledException",
    }
)
ACCESS_DENIED_ERROR_CODES = frozenset(
    {
        "AccessDenied",
        "AccessDeniedException",
        "UnauthorizedOperation",
        "AuthorizationError",
        "Client.UnauthorizedOperation",
    }
)
EXPIRED_CREDENTIAL_ERROR_CODES = frozenset(
    {
        "ExpiredToken",
        "ExpiredTokenException",
        "RequestExpired",
        "InvalidClientTokenId",
        "UnrecognizedClientException",
    }
)
UNSUPPORTED_ERROR_CODES = frozenset(
    {"OptInRequired", "InvalidAction", "UnknownOperationException", "InvalidRegion", "UnrecognizedClientException_Region"}
)

def _get_boto3() -> Any:
    """Lazily import `boto3` only when live AWS sessions/clients are needed."""
    cached = globals().get("boto3")
    if cached is not None:
        return cached
    try:
        import boto3 as _boto3
    except ModuleNotFoundError as exc:
        raise RuntimeError(
            "boto3 is required for live AWS discovery. Install it with `pip install boto3`."
        ) from exc
    globals()["boto3"] = _boto3
    return _boto3


def _botocore_exceptions() -> Any:
    """Return `botocore.exceptions` if already imported in this process, else `None`."""
    return sys.modules.get("botocore.exceptions")


def _default_boto_config() -> Any:
    cached = globals().get("DEFAULT_BOTO_CONFIG")
    if cached is not None:
        return cached
    try:
        from botocore.config import Config as _BotoConfig
    except ModuleNotFoundError:
        return None
    cfg = _BotoConfig(
        retries={"total_max_attempts": 3, "mode": "adaptive"},
        connect_timeout=5,
        read_timeout=15,
        max_pool_connections=25,
    )
    globals()["DEFAULT_BOTO_CONFIG"] = cfg
    return cfg


def __getattr__(name: str) -> Any:
    if name == "boto3":
        return _get_boto3()
    if name == "DEFAULT_BOTO_CONFIG":
        return _default_boto_config()
    if name == "BotoCoreError":
        from botocore.exceptions import BotoCoreError as _BotoCoreError

        globals()["BotoCoreError"] = _BotoCoreError
        return _BotoCoreError
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

# Static, long-lived credential providers that this connector flags (it never creates them).
STATIC_CREDENTIAL_METHODS = frozenset({"env", "shared-credentials-file", "config-file"})


class AwsDiscoveryError(RuntimeError):
    """Base class for classified AWS errors."""

    def __init__(self, message: str, *, service: str = "", region: str = "", error_code: str = "") -> None:
        super().__init__(message)
        self.message = message
        self.service = service
        self.region = region
        self.error_code = error_code


class AccessDeniedError(AwsDiscoveryError):
    """Caller lacks permission for one operation (isolated; never aborts the scan)."""


class ThrottlingError(AwsDiscoveryError):
    """AWS API throttling that persisted past the retry budget."""


class ExpiredCredentialsError(AwsDiscoveryError):
    """Credentials expired or invalid."""


class UnsupportedError(AwsDiscoveryError):
    """Operation/region not available in this account or region."""


class AssumeRoleError(AwsDiscoveryError):
    """STS AssumeRole failed."""


def cfg_get(cfg: Any, key: str, default: Any = None) -> Any:
    """Read a setting from either a dataclass/object or a plain dict."""
    if isinstance(cfg, dict):
        return cfg.get(key, default)
    return getattr(cfg, key, default)


def as_dict(val: Any) -> dict[str, Any]:
    return val if isinstance(val, dict) else {}


def as_list(val: Any) -> list[Any]:
    return val if isinstance(val, list) else []


def extract_error_code(exc: BaseException) -> str:
    resp = getattr(exc, "response", None)
    if isinstance(resp, dict):
        err = resp.get("Error")
        if isinstance(err, dict):
            return str(err.get("Code") or "")
    return type(exc).__name__


def classify_error(exc: BaseException, *, service: str = "", region: str = "") -> AwsDiscoveryError:
    """Map any boto/botocore exception to a typed `AwsDiscoveryError`."""
    if isinstance(exc, AwsDiscoveryError):
        return exc
    code = extract_error_code(exc)
    msg = str(exc)[:240]
    be = _botocore_exceptions()
    if be is not None:
        if isinstance(exc, be.EndpointConnectionError):  # service has no endpoint in this region (or the network blocks it)
            return UnsupportedError("Service endpoint unreachable: not offered in this region, or blocked by the network.", service=service, region=region, error_code="EndpointUnavailable")
        if isinstance(exc, (be.NoCredentialsError, be.PartialCredentialsError)):
            return ExpiredCredentialsError(msg, service=service, region=region, error_code=code)
        if isinstance(exc, be.ProfileNotFound):
            return ExpiredCredentialsError(msg, service=service, region=region, error_code=code)
    if code in ACCESS_DENIED_ERROR_CODES:
        return AccessDeniedError(msg, service=service, region=region, error_code=code)
    if code in THROTTLING_ERROR_CODES:
        return ThrottlingError(msg, service=service, region=region, error_code=code)
    if code in EXPIRED_CREDENTIAL_ERROR_CODES:
        return ExpiredCredentialsError(msg, service=service, region=region, error_code=code)
    if code in UNSUPPORTED_ERROR_CODES:
        return UnsupportedError(msg, service=service, region=region, error_code=code)
    return AwsDiscoveryError(msg, service=service, region=region, error_code=code)


def record_collector_error(
    collector_errors: list[dict[str, str]],
    collector: str,
    resource_id: str,
    exc: BaseException | str,
) -> None:
    """Append a bounded, non-secret collector error record."""
    code = extract_error_code(exc) if isinstance(exc, BaseException) else ""
    collector_errors.append(
        {
            "collector": collector,
            "resource_id": resource_id,
            "error": (f"{code}: " if code else "") + str(exc)[:220],
        }
    )


def call_with_retry(
    func: Callable[..., T],
    *args: Any,
    max_attempts: int = 4,
    base_delay: float = 0.5,
    max_delay: float = 8.0,
    sleep_fn: Callable[[float], None] = time.sleep,
    service: str = "",
    region: str = "",
    **kwargs: Any,
) -> T:
    """Call `func`, retrying only throttling errors with exponential backoff + jitter."""
    for attempt in range(1, max_attempts + 1):
        try:
            return func(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001 - re-raised classified below
            classified = classify_error(exc, service=service, region=region)
            if isinstance(classified, ThrottlingError) and attempt < max_attempts:
                delay = min(max_delay, base_delay * (2 ** (attempt - 1)) + random.uniform(0.0, 0.25 * base_delay))
                sleep_fn(delay)
                continue
            raise classified from exc
    raise ThrottlingError("Exhausted retry attempts.", service=service, region=region, error_code="Throttling")


def paginate_manual(
    client: Any,
    method_name: str,
    result_key: str,
    *,
    token_param: str = "nextToken",
    token_response_key: str = "nextToken",
    service: str = "",
    region: str = "",
    max_pages: int = 50,
    sleep_fn: Callable[[float], None] = time.sleep,
    **kwargs: Any,
) -> list[Any]:
    """Manually paginate APIs without boto3 paginators (token loop with per-call retry)."""
    method = getattr(client, method_name)
    items: list[Any] = []
    token: str | None = None
    for _ in range(max_pages):
        call_kwargs = dict(kwargs)
        if token:
            call_kwargs[token_param] = token
        resp = call_with_retry(method, service=service, region=region, sleep_fn=sleep_fn, **call_kwargs)
        items.extend(resp.get(result_key, []) or [])
        token = resp.get(token_response_key)
        if not token:
            break
    return items


def paginate_boto3(
    client: Any,
    operation_name: str,
    result_key: str,
    *,
    service: str = "",
    region: str = "",
    sleep_fn: Callable[[float], None] = time.sleep,
    **kwargs: Any,
) -> list[Any]:
    """Collect `result_key` across a boto3 paginator, retrying throttles; falls back to manual paging."""
    if hasattr(client, "can_paginate") and not client.can_paginate(operation_name):
        return paginate_manual(
            client, operation_name, result_key,
            token_param="NextToken", token_response_key="NextToken",
            service=service, region=region, sleep_fn=sleep_fn, **kwargs,
        )

    def _consume() -> list[Any]:
        out: list[Any] = []
        for page in client.get_paginator(operation_name).paginate(**kwargs):
            out.extend(page.get(result_key, []) or [])
        return out

    return call_with_retry(_consume, service=service, region=region, sleep_fn=sleep_fn)


class AWSSessionManager:
    """Read-only boto3 session wrapper with STS AssumeRole (ExternalId required) and cached clients."""

    def __init__(
        self,
        cfg: Any = None,
        *,
        base_session: boto3.Session | None = None,
        boto_config: Config | None = None,
    ) -> None:
        self.regions: list[str] = [str(r) for r in (cfg_get(cfg, "regions", ()) or ("us-east-1",))]
        self.default_region: str = self.regions[0]
        self.profile: str = str(cfg_get(cfg, "profile", "") or "")
        self.role_arn: str = str(cfg_get(cfg, "role_arn", "") or "")
        self.external_id: str = str(cfg_get(cfg, "external_id", "") or "")
        self.role_session_name: str = str(cfg_get(cfg, "role_session_name", "") or "aispm-readonly-connector")
        self.boto_config = boto_config if boto_config is not None else _default_boto_config()
        self.credential_method: str = ""
        self.assumed_role: bool = False
        self._lock = threading.RLock()
        self._clients: dict[tuple[str, str], Any] = {}
        self._session = base_session or self._build_session()

    def _build_session(self) -> boto3.Session:
        if self.role_arn and not self.external_id:
            raise ValueError("Cross-account AssumeRole requires an ExternalId (AWS_EXTERNAL_ID).")
        kwargs: dict[str, Any] = {"region_name": self.default_region}
        if self.profile:
            kwargs["profile_name"] = self.profile
        b3 = _get_boto3()
        be = _botocore_exceptions()
        profile_not_found = getattr(be, "ProfileNotFound", None) if be is not None else None
        try:
            root = b3.Session(**kwargs)
        except Exception as exc:
            if (profile_not_found is not None and isinstance(exc, profile_not_found)) or type(exc).__name__ == "ProfileNotFound":
                raise ExpiredCredentialsError(
                    f"AWS profile '{self.profile}' not found.", service="sts", region=self.default_region,
                    error_code="ProfileNotFound",
                ) from exc
            raise
        creds = root.get_credentials()
        self.credential_method = str(getattr(creds, "method", "") or "")
        if not self.role_arn:
            return root
        return self._assume_role(root)

    def _assume_role(self, root: boto3.Session) -> boto3.Session:
        try:
            sts = root.client("sts", region_name=self.default_region, config=self.boto_config)
            resp = call_with_retry(
                sts.assume_role,
                service="sts",
                region=self.default_region,
                RoleArn=self.role_arn,
                RoleSessionName=self.role_session_name,
                ExternalId=self.external_id,
                DurationSeconds=3600,
            )
            c = resp["Credentials"]
            self.assumed_role = True
            self.credential_method = "assume-role"
            return _get_boto3().Session(
                aws_access_key_id=c["AccessKeyId"],
                aws_secret_access_key=c["SecretAccessKey"],
                aws_session_token=c["SessionToken"],
                region_name=self.default_region,
            )
        except AwsDiscoveryError as exc:
            raise AssumeRoleError(
                f"STS AssumeRole failed for '{self.role_arn}': {exc.message}",
                service="sts", region=self.default_region, error_code=exc.error_code,
            ) from exc

    def child_for_account(self, account_id: str, role_name: str) -> "AWSSessionManager":
        """Assume `role_name` in a member account from THIS manager's session (ExternalId required).

        The child never inherits permanent keys: it holds only the short-lived STS credentials it receives.
        """
        if not self.external_id:
            raise ValueError("Member-account AssumeRole requires an ExternalId.")
        role_arn = f"arn:aws:iam::{account_id}:role/{role_name}"
        try:
            sts = self._session.client("sts", region_name=self.default_region, config=self.boto_config)
            resp = call_with_retry(
                sts.assume_role, service="sts", region=self.default_region,
                RoleArn=role_arn, RoleSessionName=self.role_session_name[:64], ExternalId=self.external_id, DurationSeconds=3600,
            )
        except AwsDiscoveryError as exc:
            raise AssumeRoleError(
                f"STS AssumeRole failed for '{role_arn}': {exc.message}", service="sts", region=self.default_region, error_code=exc.error_code,
            ) from exc
        c = resp["Credentials"]
        session = _get_boto3().Session(
            aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"], aws_session_token=c["SessionToken"],
            region_name=self.default_region,
        )
        child = AWSSessionManager(
            SimpleNamespace(regions=tuple(self.regions), profile="", role_arn=role_arn, external_id=self.external_id, role_session_name=self.role_session_name),
            base_session=session, boto_config=self.boto_config,
        )
        child.assumed_role = True
        child.credential_method = "assume-role"
        return child

    @property
    def uses_static_keys(self) -> bool:
        return self.credential_method in STATIC_CREDENTIAL_METHODS

    def get_client(self, service_name: str, region: str | None = None) -> Any:
        target = region or self.default_region
        key = (service_name, target)
        with self._lock:
            if key not in self._clients:
                self._clients[key] = self._session.client(service_name, region_name=target, config=self.boto_config)
            return self._clients[key]


def build_session_manager(cfg: Any) -> AWSSessionManager:
    """Build the read-only session manager (raises on missing ExternalId / bad profile / failed AssumeRole)."""
    return AWSSessionManager(cfg)


__all__ = [
    "AWSSessionManager",
    "AccessDeniedError",
    "AssumeRoleError",
    "AwsDiscoveryError",
    "BotoCoreError",
    "ExpiredCredentialsError",
    "ThrottlingError",
    "UnsupportedError",
    "as_dict",
    "as_list",
    "build_session_manager",
    "call_with_retry",
    "cfg_get",
    "classify_error",
    "extract_error_code",
    "paginate_boto3",
    "paginate_manual",
    "record_collector_error",
]
