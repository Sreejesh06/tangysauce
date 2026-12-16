"""
Shared Vertex AI & Groq configuration helpers for GCP Cloud Run workloads.
"""

from __future__ import annotations

import os
import urllib.request

DEFAULT_GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
DEFAULT_GROQ_MODEL = "openai/gpt-oss-20b"
DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"


def get_gcp_project() -> str:
    """Return configured GCP project ID, falling back to Cloud Run metadata server."""
    project = (
        os.getenv("GOOGLE_CLOUD_PROJECT", "").strip()
        or os.getenv("GCP_PROJECT_ID", "").strip()
    )
    if project:
        return project
    try:
        req = urllib.request.Request(
            "http://metadata.google.internal/computeMetadata/v1/project/project-id",
            headers={"Metadata-Flavor": "Google"},
        )
        with urllib.request.urlopen(req, timeout=2) as resp:
            project = resp.read().decode("utf-8").strip()
    except Exception:
        project = ""
    if not project:
        raise KeyError("Set GOOGLE_CLOUD_PROJECT or GCP_PROJECT_ID")
    return project


def get_gcp_region() -> str:
    """Return configured Vertex AI / Cloud Run region."""
    return (
        os.getenv("GOOGLE_CLOUD_LOCATION", "").strip()
        or os.getenv("GCP_VERTEX_LOCATION", "").strip()
        or os.getenv("GCP_REGION", "").strip()
        or "us-central1"
    )


def get_groq_config() -> tuple[str, str, str]:
    """Return (groq_url, groq_model, groq_api_key) from environment."""
    url = os.getenv("GROQ_URL", DEFAULT_GROQ_URL).strip()
    model = os.getenv("GROQ_MODEL", DEFAULT_GROQ_MODEL).strip()
    api_key = os.environ["GROQ_API_KEY"].strip()
    return url, model, api_key
