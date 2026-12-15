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


def is_foundry_dataplane_enabled() -> bool:
    """Return True only when CONNECTOR_ENABLE_FOUNDRY_DATAPLANE is explicitly opted in."""
    return os.getenv("CONNECTOR_ENABLE_FOUNDRY_DATAPLANE", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )


@dataclass(frozen=True)
class ConnectorConfig:
    tenant_id: str
    client_id: str
    client_secret: str
    subscription_id: str
    resource_group: str
    location: str

    @classmethod
    def from_env(cls) -> "ConnectorConfig":
        load_env()
        return cls(
            tenant_id=os.environ["CONNECTOR_TENANT_ID"],
            client_id=os.environ["CONNECTOR_CLIENT_ID"],
            client_secret=os.environ["CONNECTOR_CLIENT_SECRET"],
            subscription_id=os.environ["CONNECTOR_SUBSCRIPTION_ID"],
            resource_group=os.getenv("AZURE_RESOURCE_GROUP", "rg-aispm-demo"),
            location=os.getenv("AZURE_LOCATION", "uaenorth"),
        )

    def build_credential(self) -> ClientSecretCredential:
        """Build an explicit SP credential with zero local-CLI fallback."""
        return ClientSecretCredential(
            tenant_id=self.tenant_id,
            client_id=self.client_id,
            client_secret=self.client_secret,
        )