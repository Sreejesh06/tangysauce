"""Per-cloud adapters used by the cloud-neutral normalizer. See `base.py`."""

from __future__ import annotations

from cloud_adapters.aws import AwsAdapter
from cloud_adapters.azure import AzureAdapter
from cloud_adapters.base import CloudAdapter, Confidence, Exposure, ObsState
from cloud_adapters.gcp import GcpAdapter

_REGISTRY: dict[str, CloudAdapter] = {}


def register(adapter: CloudAdapter) -> None:
    _REGISTRY[adapter.cloud] = adapter


def adapter_for(cloud: str | None) -> CloudAdapter:
    """Adapter for a cloud name; unknown/empty clouds fall back to Azure (the historical default)."""
    return _REGISTRY.get(str(cloud or "azure").lower(), _REGISTRY["azure"])


def all_adapters() -> list[CloudAdapter]:
    return list(_REGISTRY.values())


for _a in (AzureAdapter(), AwsAdapter(), GcpAdapter()):
    register(_a)

__all__ = [
    "CloudAdapter",
    "Confidence",
    "Exposure",
    "ObsState",
    "adapter_for",
    "all_adapters",
    "register",
]
