"""
Connector Configuration & Explicit Reader-Only Credential Builder.

Intentionally constructs `ClientSecretCredential` strictly from CONNECTOR_*
Service Principal variables instead of `DefaultAzureCredential`, guaranteeing
the connector never falls back to a developer's admin `az login` session.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from azure.identity import ClientSecretCredential

ROOT_DIR = Path(__file__).resolve().parent.parent


def _is_repo_checkout() -> bool:
    return (ROOT_DIR / "connector").is_dir() and (ROOT_DIR / "frontend").is_dir()


DEFAULT_DATA_DIR = (
    Path(__file__).resolve().parent / "cache"
    if _is_repo_checkout()
    else Path(os.getenv("AISPM_DATA_DIR", Path.home() / ".azure-aispm"))
)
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
        if not os.environ.get(key):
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


def is_gcp_configured() -> bool:
    """Return True only when GCP_PROJECT_IDS is configured in env (loads .env first if needed)."""
    load_env()
    return bool(os.getenv("GCP_PROJECT_IDS", "").strip())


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

    @classmethod
    def from_env(cls) -> "ConnectorConfig":
        load_env()
        sub_id = os.environ["CONNECTOR_SUBSCRIPTION_ID"]
        raw_subs = os.getenv("CONNECTOR_SUBSCRIPTION_IDS", "").strip()
        parsed_subs = tuple(s.strip() for s in raw_subs.split(",") if s.strip()) if raw_subs else (sub_id,)
        return cls(
            tenant_id=os.environ["CONNECTOR_TENANT_ID"],
            client_id=os.environ["CONNECTOR_CLIENT_ID"],
            client_secret=os.environ["CONNECTOR_CLIENT_SECRET"],
            subscription_id=sub_id,
            resource_group=os.getenv("AZURE_RESOURCE_GROUP", "rg-aispm-demo"),
            location=os.getenv("AZURE_LOCATION", "uaenorth"),
            subscription_ids=parsed_subs,
            management_group_id=os.getenv("CONNECTOR_MANAGEMENT_GROUP_ID", "").strip(),
        )

    def build_credential(self) -> ClientSecretCredential:
        """Build an explicit SP credential with zero local-CLI fallback."""
        return ClientSecretCredential(
            tenant_id=self.tenant_id,
            client_id=self.client_id,
            client_secret=self.client_secret,
        )