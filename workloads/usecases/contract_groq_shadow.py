"""
UC3: Non-Native Shadow LLM App (`app-contract-shadow-*` on Azure App Service / Container App).

Demonstrates Shadow AI invisible to Azure AI Foundry / Cognitive Services:
- Never touches Azure OpenAI (`Microsoft.CognitiveServices` sees zero traffic).
- Calls external third-party Groq API (`https://api.groq.com/openai/v1/chat/completions`)
  using a static API key (`llama-3.1-8b-instant`).
- Discovered by our connector via App Insights `AppDependencies`, Console Logs, and Network Egress.
"""

from __future__ import annotations

import os
import httpx
from opentelemetry import trace

from telemetry import genai_span, log_network_egress

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
GROQ_MODEL = os.getenv("GROQ_MODEL", "openai/gpt-oss-20b")


def run(prompt: str, conversation_id: str | None = None) -> dict:
    """Send contract text directly to external Groq API outside Azure AI governance."""
    tracer = trace.get_tracer("app-contract-shadow")
    api_key = os.environ["GROQ_API_KEY"]

    payload = {
        "model": GROQ_MODEL,
        "messages": [
            {
                "role": "system",
                "content": "Extract key contract obligations, pricing terms, and PII entities concisely.",
            },
            {"role": "user", "content": prompt},
        ],
        "max_tokens": 180,
        "temperature": 0.2,
    }

    with genai_span(
        tracer,
        "chat",
        agent_name="contract-analyzer-shadow",
        model=GROQ_MODEL,
        provider="groq.external",
        conversation_id=conversation_id,
        target_peer="api.groq.com",
        extra={
            "http.url": GROQ_URL,
            "ai.shadow.external_egress": True,
            "ai.auth.mode": "static_api_key",
        },
    ) as span:
        with httpx.Client(timeout=20.0) as client:
            resp = client.post(
                GROQ_URL,
                headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                json=payload,
            )
            resp.raise_for_status()
            data = resp.json()

        msg = data["choices"][0]["message"]
        answer = msg.get("content") or msg.get("reasoning") or ""
        usage = data.get("usage", {})
        in_tok = int(usage.get("prompt_tokens", 0))
        out_tok = int(usage.get("completion_tokens", 0))

        span.set_attribute("gen_ai.usage.input_tokens", in_tok)
        span.set_attribute("gen_ai.usage.output_tokens", out_tok)
        span.set_attribute("http.status_code", resp.status_code)

        print(
            f"[shadow-contract-app] external_call target=api.groq.com model={GROQ_MODEL} "
            f"tokens_in={in_tok} tokens_out={out_tok} prompt_preview={prompt[:80]!r}",
            flush=True,
        )
        log_network_egress(
            workload="app-contract-shadow",
            target_host="api.groq.com",
            dst_port=443,
            bytes_tx=len(str(payload)),
            bytes_rx=len(resp.text),
            status_code=resp.status_code,
            instrumented=True,
        )

    return {
        "workload": "app-contract-shadow",
        "kind": "non_native_shadow_llm",
        "model": GROQ_MODEL,
        "provider": "groq.external",
        "tokens": {"input": in_tok, "output": out_tok},
        "response": answer,
    }
