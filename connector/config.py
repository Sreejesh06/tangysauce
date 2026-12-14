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
        if key not in os.environ:
            os.environ[key] = v.strip()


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
        mg_id = os.getenv("AZURE_MANAGEMENT_GROUP_ID", "").strip()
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