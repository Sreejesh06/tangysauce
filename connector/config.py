"""
Connector Configuration & Explicit Reader-Only Credential Builder.

Intentionally constructs `ClientSecretCredential` strictly from CONNECTOR_*
Service Principal variables instead of `DefaultAzureCredential`, guaranteeing
the connector never falls back to a developer's admin `az login` session.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from azure.identity import ClientSecretCredential

ROOT_DIR = Path(__file__).resolve().parent.parent


def _is_repo_checkout() -> bool:
    return (ROOT_DIR / "connector").is_dir() and (ROOT_DIR / "frontend").is_dir()


def resolve_data_dir() -> Path:
    """Resolve persistent cache/history directory, always honoring explicit `AISPM_DATA_DIR`."""
    explicit = os.getenv("AISPM_DATA_DIR", "").strip()
    if explicit:
        return Path(explicit).expanduser()
    if _is_repo_checkout():
        return Path(__file__).resolve().parent / "cache"
    return Path.home() / ".azure-aispm"


DEFAULT_DATA_DIR = resolve_data_dir()
CACHE_FILE = DEFAULT_DATA_DIR / "latest_scan.json"
HISTORY_DB_FILE = DEFAULT_DATA_DIR / "scan_history.sqlite3"


def load_env(env_path: Path | None = None) -> None:
    candidates: list[Path] = []
    if env_path is not None:
        candidates.append(Path(env_path))
    else:
        env_override = os.getenv("AISPM_ENV_FILE", "").strip()
        if env_override:
            candidates.append(Path(env_override))
        candidates.append(Path.cwd() / ".env")
        if _is_repo_checkout():
            candidates.append(ROOT_DIR / ".env")

    chosen = next((p for p in candidates if p.is_file()), None)
    if chosen is None:
        return

    for line in chosen.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        key = k.strip()
        if key not in os.environ:
            os.environ[key] = v.strip()


def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default
    return raw in ("1", "true", "yes", "on")


def is_foundry_dataplane_enabled() -> bool:
    """Return True only when CONNECTOR_ENABLE_FOUNDRY_DATAPLANE is explicitly opted in."""
    return _env_flag("CONNECTOR_ENABLE_FOUNDRY_DATAPLANE", default=False)


def is_cost_management_enabled() -> bool:
    """Return True unless CONNECTOR_ENABLE_COST_MANAGEMENT is explicitly disabled."""
    return _env_flag("CONNECTOR_ENABLE_COST_MANAGEMENT", default=True)


def is_graph_identity_enabled() -> bool:
    """Return True when CONNECTOR_ENABLE_GRAPH_IDENTITY is opted in (requires Graph read scopes)."""
    return _env_flag("CONNECTOR_ENABLE_GRAPH_IDENTITY", default=False)


def is_acr_sbom_enabled() -> bool:
    """Return True when CONNECTOR_ENABLE_ACR_SBOM is opted in (requires AcrPull role)."""
    return _env_flag("CONNECTOR_ENABLE_ACR_SBOM", default=False)


def is_aks_k8s_enabled() -> bool:
    """Return True when CONNECTOR_ENABLE_AKS_K8S is opted in (requires K8s read-only kubeconfig/RBAC)."""
    return _env_flag("CONNECTOR_ENABLE_AKS_K8S", default=False)


def is_purview_ai_enabled() -> bool:
    """Return True when CONNECTOR_ENABLE_PURVIEW_AI is opted in (requires Graph audit/security read scopes)."""
    return _env_flag("CONNECTOR_ENABLE_PURVIEW_AI", default=False)


def is_power_platform_enabled() -> bool:
    """Return True when CONNECTOR_ENABLE_POWER_PLATFORM is opted in (Power Platform / Dataverse / Graph read roles)."""
    return _env_flag("CONNECTOR_ENABLE_POWER_PLATFORM", default=False)


def is_gcp_configured() -> bool:
    """Return True only when GCP_PROJECT_IDS is configured in env (loads .env first if needed)."""
    load_env()
    return bool(os.getenv("GCP_PROJECT_IDS", "").strip())


def is_aws_configured() -> bool:
    """Return True only when AWS_REGIONS or AWS_ROLE_ARN is configured (loads .env first if needed)."""
    load_env()
    return bool(os.getenv("AWS_REGIONS", "").strip() or os.getenv("AWS_ROLE_ARN", "").strip())


DEFAULT_GITLAB_BASE_URL = "https://gitlab.com"
DEFAULT_SCM_MAX_REPOS = 200
DEFAULT_SCM_SCAN_TIMEOUT_SECONDS = 1800
DEFAULT_SCM_REFRESH_HOURS = 24


def validate_scm_org_name(name: str) -> str | None:
    """Validate an SCM org/group entry; return an error message if invalid, else `None`."""
    cleaned = (name or "").strip()
    if not cleaned:
        return "org/group name must not be empty"
    if cleaned.startswith("/"):
        return "org/group name must not start with '/'"
    if cleaned in (".", ".."):
        return "org/group name must not be '.' or '..'"
    raw_segments = cleaned.split("/")
    if any(seg.strip() in (".", "..") for seg in raw_segments):
        return "org/group name must not contain '.' or '..' segments"
    body = cleaned.rstrip("/")
    if not body or any(not seg.strip() for seg in body.split("/")):
        return "org/group name contains an empty path segment"
    return None


def is_valid_gitlab_base_url(url: str) -> bool:
    """Return True iff `url` uses `https` and has a non-empty host."""
    cleaned = (url or "").strip()
    if not cleaned:
        return False
    try:
        parts = urlsplit(cleaned)
    except ValueError:
        return False
    return parts.scheme.lower() == "https" and bool(parts.hostname)


def _make_scm_config_error(provider: str, org: str, scope: str, message: str) -> dict[str, Any]:
    return {
        "provider": provider,
        "org": org,
        "scope": scope,
        "status": None,
        "message": message,
    }


def _parse_validated_csv(
    raw: str,
    *,
    provider: str,
    scope: str,
    errors: list[dict[str, Any]],
) -> tuple[str, ...]:
    """Split and validate a comma-separated SCM org/group env var, recording config errors."""
    if not (raw or "").strip():
        return ()
    seen: set[str] = set()
    items: list[str] = []
    for part in raw.split(","):
        reason = validate_scm_org_name(part)
        if reason is not None:
            errors.append(_make_scm_config_error(provider, part.strip(), scope, reason))
            continue
        cleaned = part.strip().rstrip("/")
        if cleaned not in seen:
            seen.add(cleaned)
            items.append(cleaned)
    return tuple(items)


def parse_ado_org_entry(entry: str) -> tuple[str, str] | None:
    """Parse an Azure DevOps org specification (`org` or `org/project`) into `(org, project)`."""
    if validate_scm_org_name(entry) is not None:
        return None
    cleaned = entry.strip().rstrip("/")
    if "/" in cleaned:
        org, project = cleaned.split("/", 1)
        org = org.strip()
        project = project.strip()
        if not org or "/" in project:
            return None
        return (org, project)
    return (cleaned, "")


def _parse_positive_int(raw: str | None, default: int) -> int:
    """Parse a positive integer env var, falling back to `default` when blank or invalid."""
    text = (raw or "").strip()
    if not text:
        return default
    try:
        value = int(text)
    except ValueError:
        return default
    return value if value > 0 else default


@dataclass(frozen=True)
class SCMConfig:
    """Read-only SCM org/group configuration for Code & CI/CD posture scanning.

    Secret tokens are marked `repr=False` so they never appear in `repr()` or `str()`.
    """

    github_orgs: tuple[str, ...] = ()
    github_token: str = field(default="", repr=False)
    gitlab_groups: tuple[str, ...] = ()
    gitlab_token: str = field(default="", repr=False)
    gitlab_base_url: str = DEFAULT_GITLAB_BASE_URL
    ado_orgs: tuple[tuple[str, str], ...] = ()
    ado_pat: str = field(default="", repr=False)
    ado_bearer_token: str = field(default="", repr=False)
    max_repos: int = DEFAULT_SCM_MAX_REPOS
    scan_timeout_seconds: int = DEFAULT_SCM_SCAN_TIMEOUT_SECONDS
    refresh_hours: int = DEFAULT_SCM_REFRESH_HOURS
    config_errors: tuple[dict[str, Any], ...] = ()

    @property
    def is_configured(self) -> bool:
        """Return True when at least one GitHub org, GitLab group, or ADO org is configured."""
        return bool(self.github_orgs or self.gitlab_groups or self.ado_orgs)

    @classmethod
    def from_env(cls) -> "SCMConfig":
        """Load SCM configuration from environment variables (loading `.env` first if present)."""
        load_env()
        config_errors: list[dict[str, Any]] = []

        github_orgs = _parse_validated_csv(
            os.getenv("CONNECTOR_GITHUB_ORGS", ""),
            provider="github",
            scope="config:github_orgs",
            errors=config_errors,
        )
        gitlab_groups = _parse_validated_csv(
            os.getenv("CONNECTOR_GITLAB_GROUPS", ""),
            provider="gitlab",
            scope="config:gitlab_groups",
            errors=config_errors,
        )

        ado_seen: set[tuple[str, str]] = set()
        ado_list: list[tuple[str, str]] = []
        raw_ado = os.getenv("CONNECTOR_ADO_ORGS", "")
        if raw_ado.strip():
            for raw_entry in raw_ado.split(","):
                reason = validate_scm_org_name(raw_entry)
                if reason is not None:
                    config_errors.append(
                        _make_scm_config_error("azure_devops", raw_entry.strip(), "config:ado_orgs", reason)
                    )
                    continue
                parsed = parse_ado_org_entry(raw_entry)
                if parsed is None:
                    config_errors.append(
                        _make_scm_config_error(
                            "azure_devops",
                            raw_entry.strip(),
                            "config:ado_orgs",
                            "ADO entry must be 'org' or 'org/project'",
                        )
                    )
                    continue
                if parsed not in ado_seen:
                    ado_seen.add(parsed)
                    ado_list.append(parsed)

        raw_gitlab_url = os.getenv("GITLAB_BASE_URL", "").strip()
        if raw_gitlab_url:
            if not is_valid_gitlab_base_url(raw_gitlab_url):
                # Never echo raw URL in error messages in case credentials were embedded in userinfo.
                config_errors.append(
                    _make_scm_config_error(
                        "gitlab",
                        "",
                        "config:gitlab_base_url",
                        "GITLAB_BASE_URL must use https with a valid host; GitLab scanning disabled",
                    )
                )
                gitlab_groups = ()
                gitlab_base_url = ""
            else:
                gitlab_base_url = raw_gitlab_url.rstrip("/")
        else:
            gitlab_base_url = DEFAULT_GITLAB_BASE_URL

        return cls(
            github_orgs=github_orgs,
            github_token=os.getenv("GITHUB_TOKEN", "").strip(),
            gitlab_groups=gitlab_groups,
            gitlab_token=os.getenv("GITLAB_TOKEN", "").strip(),
            gitlab_base_url=gitlab_base_url,
            ado_orgs=tuple(ado_list),
            ado_pat=os.getenv("ADO_PAT", "").strip(),
            ado_bearer_token=os.getenv("ADO_BEARER_TOKEN", "").strip(),
            max_repos=_parse_positive_int(os.getenv("SCM_MAX_REPOS"), DEFAULT_SCM_MAX_REPOS),
            scan_timeout_seconds=_parse_positive_int(
                os.getenv("SCM_SCAN_TIMEOUT_SECONDS"), DEFAULT_SCM_SCAN_TIMEOUT_SECONDS
            ),
            refresh_hours=_parse_positive_int(
                os.getenv("SCM_REFRESH_HOURS"), DEFAULT_SCM_REFRESH_HOURS
            ),
            config_errors=tuple(config_errors),
        )


def is_scm_configured() -> bool:
    """Return True when any SCM org/group list is non-empty (loads `.env` first if needed)."""
    cfg = SCMConfig.from_env()
    # Invalid org names still count, so their config errors are reported instead of hidden.
    return cfg.is_configured or bool(cfg.config_errors)


@dataclass(frozen=True)
class AWSConfig:
    """AWS connector settings. Never holds permanent access keys (credential chain / SSO / STS only)."""

    regions: tuple[str, ...] = ("us-east-1",)
    profile: str = ""
    role_arn: str = ""
    external_id: str = ""
    role_session_name: str = "aispm-readonly-connector"
    lookback_hours: int = 24
    network_lookback_minutes: int = 60
    checkpoint_file: str = ""
    max_events_per_group: int = 200
    # Organizations multi-account (opt-in). Member accounts are entered via STS AssumeRole with the SAME ExternalId.
    org_enabled: bool = False
    org_role_name: str = "AISPMReader"
    org_account_ids: tuple[str, ...] = ()
    org_exclude_account_ids: tuple[str, ...] = ()
    org_max_accounts: int = 50
    # Optional local IaC paths (Terraform / plan JSON / CloudFormation / CDK synth output) for the shadow-asset cross-check.
    iac_paths: tuple[str, ...] = ()
    # CS-01: add every region enabled for the account (account:ListRegions, incl. opt-in regions) to the scan.
    # Turned on by AWS_REGIONS=all|auto or AWS_AUTO_REGIONS=true. When off, enabled-but-unscanned regions are reported.
    auto_regions: bool = False
    # CS-04: Inspector SBOM export is opt-in (it starts an export job into the operator's own bucket; never read back).
    sbom_export_enabled: bool = False
    sbom_export_bucket: str = ""
    sbom_export_prefix: str = "aispm-sbom/"
    sbom_export_kms_key: str = ""
    # CS-07: Cost Explorer requests are billed (~USD 0.01 each); at most 2 calls per scanned account.
    cost_explorer_enabled: bool = True
    # OL-01: fetch the public https://ip-ranges.amazonaws.com/ip-ranges.json once per process (no account data is sent).
    ip_ranges_enabled: bool = True

    @classmethod
    def from_env(cls) -> "AWSConfig":
        load_env()
        raw_regions = os.getenv("AWS_REGIONS", "").strip() or os.getenv("AWS_DEFAULT_REGION", "").strip()
        tokens = [r.strip() for r in raw_regions.split(",") if r.strip()]
        auto = any(t.lower() in ("all", "auto") for t in tokens) or _env_flag("AWS_AUTO_REGIONS", default=False)
        regions = tuple(t for t in tokens if t.lower() not in ("all", "auto")) or (
            (os.getenv("AWS_DEFAULT_REGION", "").strip() or "us-east-1",) if auto else ("us-east-1",)
        )

        def _int(name: str, default: int) -> int:
            try:
                return max(1, int(os.getenv(name, "") or default))
            except ValueError:
                return default

        cfg = cls(
            regions=regions,
            profile=os.getenv("AWS_PROFILE", "").strip(),
            role_arn=os.getenv("AWS_ROLE_ARN", "").strip(),
            external_id=os.getenv("AWS_EXTERNAL_ID", "").strip(),
            role_session_name=os.getenv("AWS_ROLE_SESSION_NAME", "aispm-readonly-connector").strip()
            or "aispm-readonly-connector",
            lookback_hours=_int("AWS_LOOKBACK_HOURS", 24),
            network_lookback_minutes=_int("AWS_NETWORK_LOOKBACK_MINUTES", 60),
            checkpoint_file=os.getenv("AWS_CHECKPOINT_FILE", "").strip(),
            max_events_per_group=_int("AWS_MAX_EVENTS_PER_GROUP", 200),
            org_enabled=os.getenv("AWS_ORG_ENABLED", "").strip().lower() in {"1", "true", "yes"},
            org_role_name=os.getenv("AWS_ORG_ROLE_NAME", "AISPMReader").strip() or "AISPMReader",
            org_account_ids=tuple(a.strip() for a in os.getenv("AWS_ORG_ACCOUNT_IDS", "").split(",") if a.strip()),
            org_exclude_account_ids=tuple(a.strip() for a in os.getenv("AWS_ORG_EXCLUDE_ACCOUNT_IDS", "").split(",") if a.strip()),
            org_max_accounts=_int("AWS_ORG_MAX_ACCOUNTS", 50),
            iac_paths=tuple(p.strip() for p in os.getenv("AWS_IAC_PATHS", "").split(",") if p.strip()),
            auto_regions=auto,
            sbom_export_enabled=_env_flag("AWS_SBOM_EXPORT_ENABLED", default=False),
            sbom_export_bucket=os.getenv("AWS_SBOM_EXPORT_BUCKET", "").strip(),
            sbom_export_prefix=os.getenv("AWS_SBOM_EXPORT_PREFIX", "aispm-sbom/").strip() or "aispm-sbom/",
            sbom_export_kms_key=os.getenv("AWS_SBOM_EXPORT_KMS_KEY", "").strip(),
            cost_explorer_enabled=_env_flag("AWS_COST_EXPLORER_ENABLED", default=True),
            ip_ranges_enabled=_env_flag("AWS_IP_RANGES_ENABLED", default=True),
        )
        cfg.validate()
        return cfg

    def validate(self) -> None:
        """Cross-account AssumeRole requires an ExternalId (confused-deputy protection)."""
        if self.role_arn and not self.external_id:
            raise ValueError(
                "AWS_ROLE_ARN is set but AWS_EXTERNAL_ID is empty: cross-account AssumeRole requires an ExternalId."
            )
        if self.org_enabled and not self.external_id:
            raise ValueError(
                "AWS_ORG_ENABLED is set but AWS_EXTERNAL_ID is empty: member-account AssumeRole requires an ExternalId."
            )


@dataclass(frozen=True)
class GCPConfig:
    project_ids: tuple[str, ...]
    org_id: str = ""
    wif_audience: str = ""
    reader_sa: str = ""
    auth_mode: str = "wif_entra"  # wif_entra | impersonate | adc
    tenant_id: str = ""
    client_id: str = ""
    client_secret: str = ""
    regions: tuple[str, ...] = ()
    entra_token_scope: str = ""
    iac_paths: tuple[str, ...] = ()  # local Terraform / plan-JSON paths for the shadow-asset cross-check

    @classmethod
    def from_env(cls) -> "GCPConfig":
        load_env()
        raw_projects = os.getenv("GCP_PROJECT_IDS", "")
        projects = tuple(p.strip() for p in raw_projects.split(",") if p.strip())
        if not projects:
            raise KeyError("GCP_PROJECT_IDS")
        raw_regions = os.getenv("GCP_REGIONS", "")
        regions = tuple(r.strip() for r in raw_regions.split(",") if r.strip())
        return cls(
            project_ids=projects,
            org_id=os.getenv("GCP_ORG_ID", "").strip(),
            wif_audience=os.getenv("GCP_WIF_AUDIENCE", "").strip(),
            reader_sa=os.getenv("GCP_READER_SA", "").strip(),
            auth_mode=(os.getenv("GCP_AUTH_MODE", "wif_entra").strip().lower() or "wif_entra"),
            tenant_id=os.getenv("CONNECTOR_TENANT_ID", "").strip(),
            client_id=os.getenv("CONNECTOR_CLIENT_ID", "").strip(),
            client_secret=os.getenv("CONNECTOR_CLIENT_SECRET", "").strip(),
            regions=regions,
            entra_token_scope=os.getenv("GCP_ENTRA_TOKEN_SCOPE", "").strip(),
            iac_paths=tuple(p.strip() for p in os.getenv("GCP_IAC_PATHS", "").split(",") if p.strip()),
        )

    def build_entra_credential(self) -> ClientSecretCredential | None:
        """Build explicit Entra ClientSecretCredential for WIF subject token exchange."""
        if not (self.tenant_id and self.client_id and self.client_secret):
            return None
        return ClientSecretCredential(
            tenant_id=self.tenant_id,
            client_id=self.client_id,
            client_secret=self.client_secret,
        )


@dataclass(frozen=True)
class ConnectorConfig:
    tenant_id: str
    client_id: str
    client_secret: str
    subscription_id: str
    resource_group: str
    location: str
    subscription_ids: tuple[str, ...] = ()
    management_group_id: str = ""
    scope_mode: str = "rg"

    @classmethod
    def from_env(cls) -> "ConnectorConfig":
        load_env()
        primary_sub = os.environ["CONNECTOR_SUBSCRIPTION_ID"]
        raw_sub_ids = os.getenv("CONNECTOR_SUBSCRIPTION_IDS", "").strip()
        sub_list: list[str] = []
        for s in [primary_sub, *(raw_sub_ids.split(",") if raw_sub_ids else [])]:
            clean = s.strip()
            if clean and clean not in sub_list:
                sub_list.append(clean)

        rg_present = "AZURE_RESOURCE_GROUP" in os.environ
        resource_group = os.getenv("AZURE_RESOURCE_GROUP", "rg-aispm-demo").strip()
        mg_id = (os.getenv("AZURE_MANAGEMENT_GROUP_ID", "") or os.getenv("CONNECTOR_MANAGEMENT_GROUP_ID", "")).strip()
        explicit_scope = os.getenv("AISPM_SCOPE_MODE", "").strip().lower()

        if explicit_scope in {"rg", "subscription", "multi_sub", "management_group"}:
            scope_mode = explicit_scope
        elif mg_id:
            scope_mode = "management_group"
        elif len(sub_list) > 1:
            scope_mode = "multi_sub"
        elif rg_present and not resource_group:
            scope_mode = "subscription"
        else:
            scope_mode = "rg"

        if scope_mode in ("rg", "subscription"):
            effective_subs = (primary_sub,)
        else:
            effective_subs = tuple(sub_list)

        return cls(
            tenant_id=os.environ["CONNECTOR_TENANT_ID"],
            client_id=os.environ["CONNECTOR_CLIENT_ID"],
            client_secret=os.environ["CONNECTOR_CLIENT_SECRET"],
            subscription_id=primary_sub,
            resource_group=resource_group,
            location=os.getenv("AZURE_LOCATION", "uaenorth"),
            subscription_ids=effective_subs,
            management_group_id=mg_id,
            scope_mode=scope_mode,
        )

    def build_credential(self) -> ClientSecretCredential:
        """Build an explicit SP credential with zero local-CLI fallback."""
        return ClientSecretCredential(
            tenant_id=self.tenant_id,
            client_id=self.client_id,
            client_secret=self.client_secret,
        )


RESCAN_INTERVAL_ENV = "AISPM_RESCAN_INTERVAL_MINUTES"
RESCAN_CLOUD_ENV = "AISPM_RESCAN_CLOUD"
LOCAL_REPO_PATH_ENV = "CONNECTOR_LOCAL_REPO_PATH"
REGISTRY_ADMIN_TOKEN_ENV = "REGISTRY_ADMIN_TOKEN"
MIN_RESCAN_INTERVAL_MINUTES = 5
RescanCloud = Literal["azure", "aws", "gcp", "all"]


def get_registry_admin_token() -> str:
    """Return configured REGISTRY_ADMIN_TOKEN, or empty string when disabled/unset."""
    load_env()
    return os.getenv(REGISTRY_ADMIN_TOKEN_ENV, "").strip()


def get_local_repo_path() -> Path | None:
    """Return the explicitly configured local repository path (`CONNECTOR_LOCAL_REPO_PATH`), or `None`."""
    load_env()
    raw = os.getenv(LOCAL_REPO_PATH_ENV, "").strip()
    if not raw:
        return None
    return Path(raw).expanduser()


def get_rescan_interval_minutes() -> int:
    """Return the configured periodic rescan interval in minutes (`0` means disabled).

    Positive values below `MIN_RESCAN_INTERVAL_MINUTES` (5) are clamped to 5 to
    prevent overlapping cloud scans. Non-positive or unparseable values disable
    scheduled rescans (`0`).
    """
    load_env()
    raw = os.getenv(RESCAN_INTERVAL_ENV, "").strip()
    if not raw:
        return 0
    try:
        minutes = int(raw)
    except ValueError:
        return 0
    if minutes <= 0:
        return 0
    return max(MIN_RESCAN_INTERVAL_MINUTES, minutes)


def get_rescan_cloud() -> RescanCloud | None:
    """Return `AISPM_RESCAN_CLOUD` (`azure|aws|gcp|all`), or `None` for default live scan behavior."""
    load_env()
    raw = os.getenv(RESCAN_CLOUD_ENV, "").strip().lower()
    if raw == "azure":
        return "azure"
    if raw == "aws":
        return "aws"
    if raw == "gcp":
        return "gcp"
    if raw == "all":
        return "all"
    return None


DEFAULT_NOTIFY_COOLDOWN_HOURS = 24
MIN_NOTIFY_COOLDOWN_HOURS = 1
MAX_NOTIFY_COOLDOWN_HOURS = 720
DEFAULT_SMTP_PORT = 587
NOTIFICATION_CHANNELS: tuple[str, ...] = ("slack", "teams", "webhook", "email")


def _parse_clamped_int(raw: str | None, default: int, *, minimum: int, maximum: int) -> int:
    text = (raw or "").strip()
    if not text:
        return default
    try:
        value = int(text)
    except ValueError:
        return default
    return max(minimum, min(maximum, value))


def _parse_smtp_port(raw: str | None) -> int:
    text = (raw or "").strip()
    if not text:
        return DEFAULT_SMTP_PORT
    try:
        port = int(text)
    except ValueError:
        return DEFAULT_SMTP_PORT
    if 1 <= port <= 65535:
        return port
    return DEFAULT_SMTP_PORT


def _sanitize_studio_base_url(raw: str | None) -> str:
    text = (raw or "").strip().rstrip("/")
    if not text:
        return ""
    try:
        parts = urlsplit(text)
    except ValueError:
        return ""
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return ""
    return text


@dataclass(frozen=True)
class NotificationConfig:
    """Environment-only stakeholder notification settings.

    Channel URLs, webhook secrets, SMTP credentials, and recipient lists are marked
    `repr=False` and are never persisted in the database or returned by API endpoints.
    """

    enabled: bool = False
    cooldown_hours: int = DEFAULT_NOTIFY_COOLDOWN_HOURS
    slack_webhook_url: str = field(default="", repr=False)
    teams_webhook_url: str = field(default="", repr=False)
    webhook_url: str = field(default="", repr=False)
    webhook_secret: str = field(default="", repr=False)
    smtp_host: str = field(default="", repr=False)
    smtp_port: int = DEFAULT_SMTP_PORT
    smtp_username: str = field(default="", repr=False)
    smtp_password: str = field(default="", repr=False)
    smtp_from: str = field(default="", repr=False)
    smtp_to: tuple[str, ...] = field(default=(), repr=False)
    smtp_allow_plaintext: bool = False
    email_owners: bool = False
    allow_private_hosts: bool = False
    studio_base_url: str = ""

    @classmethod
    def from_env(cls) -> "NotificationConfig":
        """Load notification settings strictly from environment variables (loading `.env` first if present)."""
        load_env()
        raw_to = os.getenv("AISPM_NOTIFY_SMTP_TO", "")
        smtp_to = tuple(addr.strip() for addr in raw_to.split(",") if addr.strip())
        return cls(
            enabled=_env_flag("AISPM_NOTIFICATIONS_ENABLED", default=False),
            cooldown_hours=_parse_clamped_int(
                os.getenv("AISPM_NOTIFY_COOLDOWN_HOURS"),
                DEFAULT_NOTIFY_COOLDOWN_HOURS,
                minimum=MIN_NOTIFY_COOLDOWN_HOURS,
                maximum=MAX_NOTIFY_COOLDOWN_HOURS,
            ),
            slack_webhook_url=os.getenv("AISPM_NOTIFY_SLACK_WEBHOOK_URL", "").strip(),
            teams_webhook_url=os.getenv("AISPM_NOTIFY_TEAMS_WEBHOOK_URL", "").strip(),
            webhook_url=os.getenv("AISPM_NOTIFY_WEBHOOK_URL", "").strip(),
            webhook_secret=os.getenv("AISPM_NOTIFY_WEBHOOK_SECRET", "").strip(),
            smtp_host=os.getenv("AISPM_NOTIFY_SMTP_HOST", "").strip(),
            smtp_port=_parse_smtp_port(os.getenv("AISPM_NOTIFY_SMTP_PORT")),
            smtp_username=os.getenv("AISPM_NOTIFY_SMTP_USERNAME", "").strip(),
            smtp_password=os.getenv("AISPM_NOTIFY_SMTP_PASSWORD", "").strip(),
            smtp_from=os.getenv("AISPM_NOTIFY_SMTP_FROM", "").strip(),
            smtp_to=smtp_to,
            smtp_allow_plaintext=_env_flag("AISPM_NOTIFY_SMTP_ALLOW_PLAINTEXT", default=False),
            email_owners=_env_flag("AISPM_NOTIFY_EMAIL_OWNERS", default=False),
            allow_private_hosts=_env_flag("AISPM_NOTIFY_ALLOW_PRIVATE_HOSTS", default=False),
            studio_base_url=_sanitize_studio_base_url(os.getenv("AISPM_STUDIO_BASE_URL")),
        )

    def is_channel_configured(self, channel: str) -> bool:
        ch = str(channel or "").strip().lower()
        if ch == "slack":
            return bool(self.slack_webhook_url)
        if ch == "teams":
            return bool(self.teams_webhook_url)
        if ch == "webhook":
            return bool(self.webhook_url and self.webhook_secret)
        if ch == "email":
            return bool(self.smtp_host and self.smtp_from and (self.smtp_to or self.email_owners))
        return False

    def configured_channel_names(self) -> list[str]:
        return [ch for ch in NOTIFICATION_CHANNELS if self.is_channel_configured(ch)]

    def channel_status(self) -> list[dict[str, Any]]:
        return [{"name": ch, "configured": self.is_channel_configured(ch)} for ch in NOTIFICATION_CHANNELS]

    def secret_values(self) -> tuple[str, ...]:
        """Return sensitive configuration strings for defense-in-depth scrubbing of errors and logs."""
        values: list[str] = []
        for val in (
            self.slack_webhook_url,
            self.teams_webhook_url,
            self.webhook_url,
            self.webhook_secret,
            self.smtp_password,
            self.smtp_username,
            self.smtp_host,
            self.smtp_from,
            *self.smtp_to,
        ):
            if val and val not in values:
                values.append(val)
        return tuple(values)


def get_notification_config() -> NotificationConfig:
    """Return current environment-backed notification configuration."""
    return NotificationConfig.from_env()
