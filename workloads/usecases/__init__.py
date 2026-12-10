"""
Shared Azure OpenAI & Groq client helpers for the 5 simulated AI workloads.
"""

from __future__ import annotations

import os
from functools import lru_cache

from azure.identity import DefaultAzureCredential, get_bearer_token_provider
from openai import AzureOpenAI

AOAI_SCOPE = "https://cognitiveservices.azure.com/.default"


@lru_cache(maxsize=1)
def get_aoai_client() -> tuple[AzureOpenAI, str, str]:
    """Return (AzureOpenAI client using Managed Identity, deployment_name, endpoint)."""
    endpoint = os.environ["AOAI_ENDPOINT"].rstrip("/")
    deployment = os.getenv("AOAI_DEPLOYMENT", "gpt-4o-mini")
    credential = DefaultAzureCredential()
    token_provider = get_bearer_token_provider(credential, AOAI_SCOPE)
    client = AzureOpenAI(
        azure_endpoint=endpoint,
        azure_ad_token_provider=token_provider,
        api_version="2024-10-21",
    )
    return client, deployment, endpoint
