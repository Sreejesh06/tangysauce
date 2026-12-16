"""
GCP UC2: Un-Instrumented Shadow Groq Bot (`run-shadow-groq-bot`).

Simulates an unlabelled, un-instrumented Cloud Run service calling external
`api.groq.com` using a static `GROQ_API_KEY` with `DISABLE_CLOUD_TRACE=true`
(zero Cloud Trace spans, caught via stdout egress logs and Cloud Run inventory).
"""

from __future__ import annotations

import json
import urllib.request
from typing import Any

from telemetry import log_network_egress
from usecases import get_groq_config


def run(prompt: str, conversation_id: str | None = None) -> dict[str, Any]:
    """Invoke external Groq LLM via stdlib urllib with zero Cloud Trace instrumentation."""
    groq_url, groq_model, api_key = get_groq_config()
    body = json.dumps(
        {
            "model": groq_model,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": 140,
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        groq_url,
        data=body,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": "python-urllib/3.11-gcp-shadow-worker",
        },
        method="POST",
    )

    with urllib.request.urlopen(req, timeout=20) as resp:
        raw = resp.read().decode("utf-8")
        status_code = resp.status

    data = json.loads(raw)
    msg = data["choices"][0]["message"]
    answer = msg.get("content") or msg.get("reasoning") or ""
    usage = data.get("usage") or {}

    log_network_egress(
        workload="run-shadow-groq-bot",
        target_host="api.groq.com",
        dst_port=443,
        bytes_tx=len(body),
        bytes_rx=len(raw),
        status_code=status_code,
        instrumented=False,
    )

    return {
        "workload": "run-shadow-groq-bot",
        "cloud": "gcp",
        "kind": "stealth_shadow_llm",
        "model": groq_model,
        "provider": "groq.external",
        "trace_id": None,
        "cloud_trace_enabled": False,
        "tokens": {
            "input": int(usage.get("prompt_tokens", 0)),
            "output": int(usage.get("completion_tokens", 0)),
        },
        "response": answer,
    }
