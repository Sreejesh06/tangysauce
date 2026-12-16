from __future__ import annotations

from cloud_adapters.base import CloudAdapter


class AzureAdapter(CloudAdapter):
    """Azure is the base behaviour; nothing to override."""

    cloud = "azure"
