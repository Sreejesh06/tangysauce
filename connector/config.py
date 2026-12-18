"""
Connector Configuration & Explicit Reader-Only Credential Builder.

Intentionally constructs `ClientSecretCredential` strictly from CONNECTOR_*
Service Principal variables instead of `DefaultAzureCredential`, guaranteeing
the connector never falls back to a developer's admin `az login` session.
"""

from __future__ import annotations

from datetime import datetime, timezone
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Literal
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
DEFAULT_BITBUCKET_BASE_URL = "https://api.bitbucket.org/2.0"
DEFAULT_SCM_MAX_REPOS = 200
DEFAULT_SCM_SCAN_TIMEOUT_SECONDS = 1800
DEFAULT_SCM_REFRESH_HOURS = 24
_BITBUCKET_WORKSPACE_RE = re.compile(r"^[A-Za-z0-9._-]+$")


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


def validate_bitbucket_workspace(name: str) -> str | None:
    """Validate a Bitbucket workspace slug against path traversal and invalid characters."""
    cleaned = (name or "").strip()
    if not cleaned:
        return "bitbucket workspace must not be empty"
    if cleaned in (".", "..") or ".." in cleaned:
        return f"bitbucket workspace {cleaned!r} is disallowed"
    if not _BITBUCKET_WORKSPACE_RE.fullmatch(cleaned):
        return "bitbucket workspace contains invalid characters"
    return None


def is_valid_bitbucket_base_url(
    url: str,
    *,
    allow_insecure_local_for_tests: bool = False,
) -> bool:
    """Return True iff `url` uses `https` with a valid host, or local HTTP when allowed for tests."""
    cleaned = (url or "").strip()
    if not cleaned:
        return False
    try:
        parts = urlsplit(cleaned)
    except ValueError:
        return False
    if parts.username is not None or parts.password is not None:
        return False
    if parts.query or parts.fragment:
        return False
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if not host:
        return False
    if scheme == "https":
        return True
    if allow_insecure_local_for_tests and scheme == "http" and host in ("127.0.0.1", "localhost"):
        return True
    return False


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
    validator: Callable[[str], str | None] = validate_scm_org_name,
) -> tuple[str, ...]:
    """Split and validate a comma-separated SCM org/group env var, recording config errors."""
    if not (raw or "").strip():
        return ()
    seen: set[str] = set()
    items: list[str] = []
    for part in raw.split(","):
        reason = validator(part)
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
    bitbucket_workspaces: tuple[str, ...] = ()
    bitbucket_username: str = ""
    bitbucket_app_password: str = field(default="", repr=False)
    bitbucket_token: str = field(default="", repr=False)
    bitbucket_base_url: str = DEFAULT_BITBUCKET_BASE_URL
    max_repos: int = DEFAULT_SCM_MAX_REPOS
    scan_timeout_seconds: int = DEFAULT_SCM_SCAN_TIMEOUT_SECONDS
    refresh_hours: int = DEFAULT_SCM_REFRESH_HOURS
    config_errors: tuple[dict[str, Any], ...] = ()

    @property
    def is_configured(self) -> bool:
        """Return True when at least one GitHub org, GitLab group, ADO org, or Bitbucket workspace is configured."""
        return bool(
            self.github_orgs or self.gitlab_groups or self.ado_orgs or self.bitbucket_workspaces
        )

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

        bitbucket_workspaces = _parse_validated_csv(
            os.getenv("CONNECTOR_BITBUCKET_WORKSPACES", ""),
            provider="bitbucket",
            scope="config:bitbucket_workspaces",
            errors=config_errors,
            validator=validate_bitbucket_workspace,
        )

        raw_bb_url = os.getenv("BITBUCKET_BASE_URL", "").strip()
        if raw_bb_url:
            if not is_valid_bitbucket_base_url(raw_bb_url):
                # Never echo raw URL in error messages in case credentials were embedded in userinfo.
                config_errors.append(
                    _make_scm_config_error(
                        "bitbucket",
                        "",
                        "config:bitbucket_base_url",
                        "BITBUCKET_BASE_URL must use https with a valid host; Bitbucket scanning disabled",
                    )
                )
                bitbucket_workspaces = ()
                bitbucket_base_url = ""
            else:
                bitbucket_base_url = raw_bb_url.rstrip("/")
        else:
            bitbucket_base_url = DEFAULT_BITBUCKET_BASE_URL

        return cls(
            github_orgs=github_orgs,
            github_token=os.getenv("GITHUB_TOKEN", "").strip(),
            gitlab_groups=gitlab_groups,
            gitlab_token=os.getenv("GITLAB_TOKEN", "").strip(),
            gitlab_base_url=gitlab_base_url,
            ado_orgs=tuple(ado_list),
            ado_pat=os.getenv("ADO_PAT", "").strip(),
            ado_bearer_token=os.getenv("ADO_BEARER_TOKEN", "").strip(),
            bitbucket_workspaces=bitbucket_workspaces,
            bitbucket_username=os.getenv("BITBUCKET_USERNAME", "").strip(),
            bitbucket_app_password=os.getenv("BITBUCKET_APP_PASSWORD", "").strip(),
            bitbucket_token=os.getenv("BITBUCKET_TOKEN", "").strip(),
            bitbucket_base_url=bitbucket_base_url,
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

    @classmethod
    def from_env(cls) -> "AWSConfig":
        load_env()
        raw_regions = os.getenv("AWS_REGIONS", "").strip() or os.getenv("AWS_DEFAULT_REGION", "").strip()
        regions = tuple(r.strip() for r in raw_regions.split(",") if r.strip()) or ("us-east-1",)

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
MIN_RESCAN_INTERVAL_MINUTES = 5
RescanCloud = Literal["azure", "aws", "gcp", "all"]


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


# --------------------------------------------------------------------------- #
# Security Alert Pull & OCSF 1.3 SIEM Push Opt-In Settings (Phase 4)
# --------------------------------------------------------------------------- #
DEFAULT_ALERT_LOOKBACK_HOURS = 168
DEFAULT_SENTINEL_STREAM_NAME = "Custom-TruvanAIFindings_CL"
DEFAULT_SPLUNK_SOURCE = "truvanai:aispm"
DEFAULT_SPLUNK_SOURCETYPE = "ocsf:security_finding"
DEFAULT_INTEGRATION_SETTINGS_DB_FILE = DEFAULT_DATA_DIR / "integration_settings.sqlite3"

INTEGRATION_TOGGLE_SPECS: dict[str, str] = {
    "defender_alerts_pull_enabled": "CONNECTOR_ENABLE_DEFENDER_ALERTS",
    "sentinel_alerts_pull_enabled": "CONNECTOR_ENABLE_SENTINEL_INCIDENTS",
    "guardduty_alerts_pull_enabled": "AWS_ENABLE_GUARDDUTY_ALERTS",
    "scc_alerts_pull_enabled": "GCP_ENABLE_SCC_ALERTS",
    "siem_push_enabled": "CONNECTOR_SIEM_PUSH_ENABLED",
    "siem_push_webhook_enabled": "CONNECTOR_WEBHOOK_PUSH_ENABLED",
    "siem_push_sentinel_enabled": "SENTINEL_PUSH_ENABLED",
    "siem_push_splunk_enabled": "SPLUNK_PUSH_ENABLED",
}

INTEGRATION_TOGGLE_ALIASES: dict[str, str] = {
    "defender_alerts_enabled": "defender_alerts_pull_enabled",
    "sentinel_incidents_enabled": "sentinel_alerts_pull_enabled",
    "guardduty_alerts_enabled": "guardduty_alerts_pull_enabled",
    "scc_alerts_enabled": "scc_alerts_pull_enabled",
}


def normalize_integration_toggle_key(key: str) -> str:
    """Resolve canonical or alias integration toggle name; raise `ValueError` if unknown."""
    raw = str(key or "").strip()
    canonical = INTEGRATION_TOGGLE_ALIASES.get(raw, raw)
    if canonical not in INTEGRATION_TOGGLE_SPECS:
        raise ValueError(f"Unknown integration toggle: {raw!r}")
    return canonical


def get_integration_env_defaults() -> dict[str, bool]:
    """Return environment defaults for every integration toggle (strictly OFF by default)."""
    load_env()
    return {
        key: _env_flag(env_var, default=False)
        for key, env_var in INTEGRATION_TOGGLE_SPECS.items()
    }


@dataclass(frozen=True)
class SiemPushConfig:
    """SIEM push sink and alert pull configuration loaded strictly from environment variables.

    Secret fields are marked `repr=False` and are never emitted in `public_summary()`, `repr()`, or `str()`.
    """

    webhook_url: str = ""
    webhook_secret: str = field(default="", repr=False)
    sentinel_dce_url: str = ""
    sentinel_dcr_immutable_id: str = ""
    sentinel_stream_name: str = DEFAULT_SENTINEL_STREAM_NAME
    sentinel_push_tenant_id: str = ""
    sentinel_push_client_id: str = ""
    sentinel_push_client_secret: str = field(default="", repr=False)
    connector_client_id: str = ""
    splunk_hec_url: str = ""
    splunk_hec_token: str = field(default="", repr=False)
    splunk_hec_index: str = ""
    splunk_hec_source: str = DEFAULT_SPLUNK_SOURCE
    splunk_hec_sourcetype: str = DEFAULT_SPLUNK_SOURCETYPE
    alert_lookback_hours: int = DEFAULT_ALERT_LOOKBACK_HOURS
    sentinel_workspace_ids: tuple[str, ...] = ()
    defender_alerts_pull_enabled: bool = False
    sentinel_alerts_pull_enabled: bool = False
    guardduty_alerts_pull_enabled: bool = False
    scc_alerts_pull_enabled: bool = False
    siem_push_enabled: bool = False
    siem_push_webhook_enabled: bool = False
    siem_push_sentinel_enabled: bool = False
    siem_push_splunk_enabled: bool = False

    @property
    def sentinel_identity_isolated(self) -> bool:
        """Return True when Sentinel push uses a configured SP distinct from CONNECTOR_CLIENT_ID."""
        if not self.sentinel_push_client_id:
            return False
        if not self.connector_client_id:
            return True
        return self.sentinel_push_client_id.lower() != self.connector_client_id.lower()

    @classmethod
    def from_env(cls) -> "SiemPushConfig":
        """Load SIEM push and alert pull configuration from environment variables."""
        defaults = get_integration_env_defaults()
        raw_ws = os.getenv("CONNECTOR_SENTINEL_WORKSPACE_IDS", "").strip()
        ws_ids = tuple(part.strip() for part in raw_ws.split(",") if part.strip()) if raw_ws else ()
        return cls(
            webhook_url=os.getenv("CONNECTOR_WEBHOOK_URL", "").strip(),
            webhook_secret=os.getenv("CONNECTOR_WEBHOOK_SECRET", "").strip(),
            sentinel_dce_url=os.getenv("SENTINEL_DCE_URL", "").strip(),
            sentinel_dcr_immutable_id=os.getenv("SENTINEL_DCR_IMMUTABLE_ID", "").strip(),
            sentinel_stream_name=(
                os.getenv("SENTINEL_STREAM_NAME", DEFAULT_SENTINEL_STREAM_NAME).strip()
                or DEFAULT_SENTINEL_STREAM_NAME
            ),
            sentinel_push_tenant_id=(
                os.getenv("SENTINEL_PUSH_TENANT_ID", "") or os.getenv("CONNECTOR_TENANT_ID", "")
            ).strip(),
            sentinel_push_client_id=os.getenv("SENTINEL_PUSH_CLIENT_ID", "").strip(),
            sentinel_push_client_secret=os.getenv("SENTINEL_PUSH_CLIENT_SECRET", "").strip(),
            connector_client_id=os.getenv("CONNECTOR_CLIENT_ID", "").strip(),
            splunk_hec_url=os.getenv("SPLUNK_HEC_URL", "").strip(),
            splunk_hec_token=os.getenv("SPLUNK_HEC_TOKEN", "").strip(),
            splunk_hec_index=os.getenv("SPLUNK_HEC_INDEX", "").strip(),
            splunk_hec_source=(
                os.getenv("SPLUNK_HEC_SOURCE", DEFAULT_SPLUNK_SOURCE).strip() or DEFAULT_SPLUNK_SOURCE
            ),
            splunk_hec_sourcetype=(
                os.getenv("SPLUNK_HEC_SOURCETYPE", DEFAULT_SPLUNK_SOURCETYPE).strip()
                or DEFAULT_SPLUNK_SOURCETYPE
            ),
            alert_lookback_hours=_parse_positive_int(
                os.getenv("CONNECTOR_ALERT_LOOKBACK_HOURS"),
                DEFAULT_ALERT_LOOKBACK_HOURS,
            ),
            sentinel_workspace_ids=ws_ids,
            defender_alerts_pull_enabled=defaults["defender_alerts_pull_enabled"],
            sentinel_alerts_pull_enabled=defaults["sentinel_alerts_pull_enabled"],
            guardduty_alerts_pull_enabled=defaults["guardduty_alerts_pull_enabled"],
            scc_alerts_pull_enabled=defaults["scc_alerts_pull_enabled"],
            siem_push_enabled=defaults["siem_push_enabled"],
            siem_push_webhook_enabled=defaults["siem_push_webhook_enabled"],
            siem_push_sentinel_enabled=defaults["siem_push_sentinel_enabled"],
            siem_push_splunk_enabled=defaults["siem_push_splunk_enabled"],
        )

    def public_summary(self) -> dict[str, dict[str, Any]]:
        """Return non-secret configured status per sink (never exposes URLs, secrets, or tokens)."""
        sentinel_configured = bool(
            self.sentinel_dce_url
            and self.sentinel_dcr_immutable_id
            and self.sentinel_push_tenant_id
            and self.sentinel_push_client_id
            and self.sentinel_push_client_secret
            and self.sentinel_identity_isolated
        )
        return {
            "webhook": {
                "configured": bool(self.webhook_url and self.webhook_secret),
            },
            "sentinel_dcr": {
                "configured": sentinel_configured,
                "identity_isolated": self.sentinel_identity_isolated,
            },
            "splunk_hec": {
                "configured": bool(self.splunk_hec_url and self.splunk_hec_token),
            },
        }


class IntegrationSettingsStore:
    """Dual-backend store (SQLite / PostgreSQL) persisting opt-in integration toggles."""

    def __init__(
        self,
        db_path: Path | None = None,
        *,
        database_url: str | None = None,
    ) -> None:
        import db as connector_db

        self.backend: Literal["postgresql", "sqlite"]
        self.backend, self.database_url = connector_db.resolve_backend(db_path, database_url)
        if db_path is not None:
            self.db_path = Path(db_path)
        elif os.getenv("AISPM_DATA_DIR", "").strip():
            self.db_path = resolve_data_dir() / "integration_settings.sqlite3"
        else:
            self.db_path = DEFAULT_INTEGRATION_SETTINGS_DB_FILE
        if self.backend == "sqlite":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> Any:
        import db as connector_db

        return connector_db.open_db_connection(
            self.backend,
            database_url=self.database_url,
            db_path=self.db_path,
        )

    def _sql(self, sql: str) -> str:
        import db as connector_db

        return connector_db.adapt_sql(sql, self.backend)

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS integration_toggles (
                    key TEXT PRIMARY KEY,
                    enabled INTEGER NOT NULL,
                    updated_at TEXT NOT NULL,
                    updated_by TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def list_overrides(self) -> dict[str, dict[str, Any]]:
        """Return persisted toggle overrides keyed by canonical toggle name."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT key, enabled, updated_at, updated_by FROM integration_toggles"
            ).fetchall()
        out: dict[str, dict[str, Any]] = {}
        for row in rows:
            raw_key = str(row["key"])
            if raw_key not in INTEGRATION_TOGGLE_SPECS:
                continue
            out[raw_key] = {
                "enabled": bool(int(row["enabled"])),
                "updated_at": str(row["updated_at"]),
                "updated_by": str(row["updated_by"]),
            }
        return out

    def get_toggles(self, env_defaults: dict[str, bool] | None = None) -> dict[str, bool]:
        """Merge environment defaults (all False) with persisted overrides."""
        merged = dict(env_defaults) if env_defaults is not None else get_integration_env_defaults()
        for key, meta in self.list_overrides().items():
            merged[key] = bool(meta["enabled"])
        return merged

    def set_toggle(
        self,
        key: str,
        enabled: bool,
        *,
        updated_by: str = "api",
    ) -> dict[str, bool]:
        """Persist a single boolean toggle override and return the updated toggle map."""
        return self.update_toggles({key: enabled}, updated_by=updated_by)

    def update_toggles(
        self,
        updates: dict[str, bool],
        *,
        updated_by: str = "api",
    ) -> dict[str, bool]:
        """Validate and persist one or more boolean integration toggles."""
        normalized: dict[str, bool] = {}
        for raw_key, raw_val in (updates or {}).items():
            canonical = normalize_integration_toggle_key(raw_key)
            if not isinstance(raw_val, bool):
                raise ValueError(f"Integration toggle {canonical!r} must be a boolean")
            normalized[canonical] = raw_val

        if normalized:
            ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            actor = str(updated_by or "api").strip() or "api"
            sql = self._sql(
                """
                INSERT INTO integration_toggles (key, enabled, updated_at, updated_by)
                VALUES (?, ?, ?, ?)
                ON CONFLICT (key) DO UPDATE SET
                    enabled = excluded.enabled,
                    updated_at = excluded.updated_at,
                    updated_by = excluded.updated_by
                """
            )
            with self._connect() as conn:
                for key, enabled in normalized.items():
                    conn.execute(sql, (key, 1 if enabled else 0, ts, actor))
                conn.commit()
        return self.get_toggles()

    def get_public_summary(self, push_config: SiemPushConfig | None = None) -> dict[str, Any]:
        """Return a non-secret public summary of toggles and sink configuration status."""
        cfg = push_config if push_config is not None else SiemPushConfig.from_env()
        env_defaults = get_integration_env_defaults()
        overrides = self.list_overrides()
        toggles = self.get_toggles(env_defaults=env_defaults)
        sinks = cfg.public_summary()
        sinks["webhook"]["enabled"] = bool(toggles["siem_push_webhook_enabled"])
        sinks["sentinel_dcr"]["enabled"] = bool(toggles["siem_push_sentinel_enabled"])
        sinks["splunk_hec"]["enabled"] = bool(toggles["siem_push_splunk_enabled"])
        return {
            "toggles": toggles,
            "env_defaults": env_defaults,
            "lookback_hours": cfg.alert_lookback_hours,
            "sinks": sinks,
            "pull_sources": {
                "defender_alerts": {"enabled": bool(toggles["defender_alerts_pull_enabled"])},
                "sentinel_incidents": {"enabled": bool(toggles["sentinel_alerts_pull_enabled"])},
                "guardduty_alerts": {"enabled": bool(toggles["guardduty_alerts_pull_enabled"])},
                "scc_alerts": {"enabled": bool(toggles["scc_alerts_pull_enabled"])},
            },
            "overrides": overrides,
            "storage_backend": self.backend,
        }


def get_integration_toggles(
    store: IntegrationSettingsStore | None = None,
) -> dict[str, bool]:
    """Return effective integration toggles (env defaults merged with persisted overrides)."""
    active_store = store if store is not None else IntegrationSettingsStore()
    return active_store.get_toggles()
