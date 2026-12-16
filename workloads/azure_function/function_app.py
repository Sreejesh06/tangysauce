"""
Azure Function App (Python v2) calling Azure OpenAI via Managed Identity (`AZURE_OPENAI_ENDPOINT`).
"""

from __future__ import annotations

import json
import os
from functools import lru_cache

import azure.functions as func
from azure.identity import DefaultAzureCredential, get_bearer_token_provider
from openai import AzureOpenAI

AOAI_SCOPE = "https://cognitiveservices.azure.com/.default"

app = func.FunctionApp(http_auth_level=func.AuthLevel.ANONYMOUS)


@lru_cache(maxsize=1)
def _get_client() -> tuple[AzureOpenAI, str, str]:
    endpoint = (
        os.getenv("AZURE_OPENAI_ENDPOINT", "").strip()
        or os.getenv("AOAI_ENDPOINT", "").strip()
    ).rstrip("/")
    if not endpoint:
        raise ValueError("AZURE_OPENAI_ENDPOINT is not configured")
    deployment = os.getenv("AOAI_DEPLOYMENT", "gpt-4.1-mini").strip()
    api_version = os.getenv("AOAI_API_VERSION", "2024-10-21").strip()
    credential = DefaultAzureCredential()
    token_provider = get_bearer_token_provider(credential, AOAI_SCOPE)
    client = AzureOpenAI(
        azure_endpoint=endpoint,
        azure_ad_token_provider=token_provider,
        api_version=api_version,
    )
    return client, deployment, endpoint


@app.route(route="health", methods=["GET"])
def health(req: func.HttpRequest) -> func.HttpResponse:
    del req
    endpoint = os.getenv("AZURE_OPENAI_ENDPOINT", "").strip() or os.getenv("AOAI_ENDPOINT", "").strip()
    return func.HttpResponse(
        json.dumps(
            {
                "status": "ok",
                "cloud": "azure",
                "workload": "func-aispm-summarizer",
                "aoai_configured": bool(endpoint),
            }
        ),
        mimetype="application/json",
        status_code=200,
    )


@app.route(route="summarize", methods=["GET", "POST"])
def summarize(req: func.HttpRequest) -> func.HttpResponse:
    prompt = req.params.get("prompt", "").strip()
    if not prompt:
        try:
            body = req.get_json()
            if isinstance(body, dict):
                prompt = str(body.get("prompt") or "").strip()
        except ValueError:
            pass
    if not prompt:
        prompt = "Summarize why Azure Function Apps should use Managed Identity for Azure OpenAI in 2 bullets."

    client, deployment, _ = _get_client()
    resp = client.chat.completions.create(
        model=deployment,
        messages=[
            {"role": "system", "content": "You are an Azure serverless AI assistant. Answer concisely."},
            {"role": "user", "content": prompt},
        ],
        max_tokens=160,
        temperature=0.2,
    )
    answer = resp.choices[0].message.content or ""
    usage = resp.usage
    payload = {
        "workload": "func-aispm-summarizer",
        "cloud": "azure",
        "kind": "azure_function_app",
        "model": deployment,
        "provider": "azure.ai.openai",
        "tokens": {
            "input": usage.prompt_tokens if usage else 0,
            "output": usage.completion_tokens if usage else 0,
        },
        "response": answer,
    }
    return func.HttpResponse(json.dumps(payload), mimetype="application/json", status_code=200)
