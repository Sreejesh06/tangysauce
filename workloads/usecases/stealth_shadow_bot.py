"""
UC5: Critical Un-Instrumented 'Stealth' Shadow AI (`ca-stealth-shadow-bot`).

Simulates a rogue developer script running in the Azure VNet with:
- DISABLE_APP_INSIGHTS=true (zero OpenTelemetry / AppDependencies telemetry!).
- Raw HTTPS POST calls over port 443 directly to `api.groq.com` (`GROQ_MODEL`, default `openai/gpt-oss-20b`).
- Completely invisible to Azure Cognitive Services and Application Insights APM;
  caught by Stage 3 Network Flow Logs (`NTANetAnalytics`) & container egress logs.
"""

from __future__ import annotations

import json
import urllib.request

from telemetry import log_network_egress
from usecases import get_groq_config


def run(prompt: str, conversation_id: str | None = None) -> dict:
    """Invoke external Groq LLM via raw stdlib urllib with zero APM instrumentation."""
    groq_url, groq_model, api_key = get_groq_config()
    body = json.dumps(
        {
            "model": groq_model,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": 120,
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        groq_url,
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
        "model": groq_model,
        "provider": "groq.external",
        "trace_id": None,
        "app_insights_instrumented": False,
        "response": answer,
    }
