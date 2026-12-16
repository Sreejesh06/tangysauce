"""
UC3: Non-Native Shadow LLM App (`app-contract-shadow-*` on Azure App Service / Container App).

Demonstrates Shadow AI invisible to Azure AI Foundry / Cognitive Services:
- Never touches Azure OpenAI (`Microsoft.CognitiveServices` sees zero traffic).
- Calls external third-party Groq API (`GROQ_URL`, default `https://api.groq.com/openai/v1/chat/completions`)
  using a static API key (`GROQ_MODEL`, default `openai/gpt-oss-20b`).
- Discovered by our connector via App Insights `AppDependencies`, Console Logs, and Network Egress.
"""

from __future__ import annotations

import httpx
from opentelemetry import trace

from telemetry import format_trace_id, genai_span, is_telemetry_enabled, log_network_egress
from usecases import get_groq_config


def run(prompt: str, conversation_id: str | None = None) -> dict:
    """Send contract text directly to external Groq API outside Azure AI governance."""
    tracer = trace.get_tracer("app-contract-shadow")
    groq_url, groq_model, api_key = get_groq_config()

    payload = {
        "model": groq_model,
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
        model=groq_model,
        provider="groq.external",
        conversation_id=conversation_id,
        target_peer="api.groq.com",
        extra={
            "http.url": groq_url,
            "ai.shadow.external_egress": True,
            "ai.auth.mode": "static_api_key",
        },
    ) as span:
        trace_id = format_trace_id(span)
        with httpx.Client(timeout=20.0) as client:
            resp = client.post(
                groq_url,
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
            f"[shadow-contract-app] external_call target=api.groq.com model={groq_model} "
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
        "model": groq_model,
        "provider": "groq.external",
        "trace_id": trace_id,
        "app_insights_instrumented": is_telemetry_enabled(),
        "tokens": {"input": in_tok, "output": out_tok},
        "response": answer,
    }
