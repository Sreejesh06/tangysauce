"""
UC5: Critical Un-Instrumented 'Stealth' Shadow AI (`ca-stealth-shadow-bot`).

Simulates a rogue developer script running in the Azure VNet with:
- DISABLE_APP_INSIGHTS=true (zero OpenTelemetry / AppDependencies telemetry!).
- Raw HTTPS POST calls over port 443 directly to `api.groq.com` (`llama-3.1-8b-instant`).
- Completely invisible to Azure Cognitive Services and Application Insights APM;
  caught by Stage 3 Network Flow Logs (`NTANetAnalytics`) & container egress logs.
"""

from __future__ import annotations

import json
import os
import urllib.request

from telemetry import log_network_egress

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
GROQ_MODEL = os.getenv("GROQ_MODEL", "openai/gpt-oss-20b")


def run(prompt: str, conversation_id: str | None = None) -> dict:
    """Invoke external Groq LLM via raw stdlib urllib with zero APM instrumentation."""
    api_key = os.environ["GROQ_API_KEY"]
    body = json.dumps(
        {
            "model": GROQ_MODEL,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": 120,
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        GROQ_URL,
        data=body,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": "python-urllib/3.11-stealth-worker",
        },
        method="POST",
    )

    with urllib.request.urlopen(req, timeout=20) as resp:
        raw = resp.read().decode("utf-8")
        status_code = resp.status

    data = json.loads(raw)
    msg = data["choices"][0]["message"]
    answer = msg.get("content") or msg.get("reasoning") or ""

    log_network_egress(
        workload="ca-stealth-shadow-bot",
        target_host="api.groq.com",
        dst_port=443,
        bytes_tx=len(body),
        bytes_rx=len(raw),
        status_code=status_code,
        instrumented=False,
    )

    return {
        "workload": "ca-stealth-shadow-bot",
        "kind": "stealth_shadow_llm",
        "model": GROQ_MODEL,
        "provider": "groq.external",
        "app_insights_instrumented": False,
        "response": answer,
    }
