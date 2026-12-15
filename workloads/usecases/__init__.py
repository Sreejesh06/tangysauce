"""
Shared Azure OpenAI, Foundry, and Groq client helpers for the AI workloads.
"""

from __future__ import annotations

import os
from functools import lru_cache

from azure.identity import DefaultAzureCredential, get_bearer_token_provider
from openai import AzureOpenAI

DEFAULT_AOAI_SCOPE = "https://cognitiveservices.azure.com/.default"
DEFAULT_GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
DEFAULT_GROQ_MODEL = "openai/gpt-oss-20b"


def get_region_hint() -> str | None:
    """Return configured Azure region from env if present."""
    for key in ("AZURE_LOCATION", "AZURE_REGION"):
        val = os.getenv(key, "").strip()
        if val:
            return val
    return None


@lru_cache(maxsize=1)
def get_aoai_client() -> tuple[AzureOpenAI, str, str]:
    """Return (AzureOpenAI client using Managed Identity, deployment_name, endpoint)."""
    endpoint = os.environ["AOAI_ENDPOINT"].strip().strip('"').strip("'").rstrip("/")
    if not endpoint.startswith(("https://", "http://")):
        raise ValueError(f"AOAI_ENDPOINT must be a valid HTTP(S) URL, got: {endpoint!r}")
    deployment = os.getenv("AOAI_DEPLOYMENT", "gpt-4.1-mini").strip()
    api_version = os.getenv("AOAI_API_VERSION", "2024-10-21").strip()
    scope = os.getenv("AOAI_SCOPE", DEFAULT_AOAI_SCOPE).strip()

    credential = DefaultAzureCredential()
    token_provider = get_bearer_token_provider(credential, scope)
    client = AzureOpenAI(
        azure_endpoint=endpoint,
        azure_ad_token_provider=token_provider,
        api_version=api_version,
    )
    return client, deployment, endpoint


def get_groq_config() -> tuple[str, str, str]:
    """Return (groq_url, groq_model, groq_api_key) from environment config."""
    url = os.getenv("GROQ_URL", DEFAULT_GROQ_URL).strip()
    model = os.getenv("GROQ_MODEL", DEFAULT_GROQ_MODEL).strip()
    api_key = os.environ["GROQ_API_KEY"].strip()
    return url, model, api_key
