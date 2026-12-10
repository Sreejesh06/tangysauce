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
CACHE_FILE = Path(__file__).resolve().parent / "cache" / "latest_scan.json"


def load_env(env_path: Path = ROOT_DIR / ".env") -> None:
    if not env_path.exists():
        return
    for line in env_path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ[k.strip()] = v.strip()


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
