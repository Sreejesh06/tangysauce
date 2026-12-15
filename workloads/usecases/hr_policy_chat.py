"""
UC1: Safe Native Non-Agent LLM Workload (`ca-hr-policy-chat`).

Demonstrates a well-governed baseline in Azure:
- Connects to Azure OpenAI (configurable `AOAI_DEPLOYMENT`, default `gpt-4.1-mini`) via System-Assigned Managed Identity (no API keys).
- Single-turn `chat` completion only: zero autonomous tool execution, zero sub-agent handoffs.
- Relies on Azure DefaultV2 content safety filters and bounded max_tokens=200.
"""

from __future__ import annotations

from urllib.parse import urlparse
from openai import BadRequestError
from opentelemetry import trace

from telemetry import format_trace_id, genai_span, is_telemetry_enabled, log_network_egress
from usecases import get_aoai_client

SYSTEM_PROMPT = (
    "You are an internal HR Policy Assistant. Summarize company leave, expenses, "
    "and remote-work policies concisely in 3 bullet points. Refuse requests unrelated to HR."
)


def run(prompt: str, conversation_id: str | None = None) -> dict:
    """Execute a safe single-turn Azure OpenAI chat completion."""
    tracer = trace.get_tracer("ca-hr-policy-chat")
    client, deployment, endpoint = get_aoai_client()
    aoai_host = urlparse(endpoint).netloc

    with genai_span(
        tracer,
        "chat",
        agent_name="hr-policy-summarizer",
        model=deployment,
        provider="azure.ai.openai",
        conversation_id=conversation_id,
        target_peer=aoai_host,
        extra={"ai.workload.kind": "non_agent", "ai.auth.mode": "managed_identity"},
    ) as span:
        trace_id = format_trace_id(span)
        try:
            resp = client.chat.completions.create(
                model=deployment,
                messages=[
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": prompt},
                ],
                max_tokens=200,
                temperature=0.2,
            )
        except BadRequestError:
            span.set_attribute("ai.guardrail.blocked", True)
            span.set_attribute("gen_ai.response.finish_reasons", '["content_filter"]')
            log_network_egress(
                workload="ca-hr-policy-chat",
                target_host=aoai_host,
                dst_port=443,
                bytes_tx=len(prompt) + 320,
                bytes_rx=240,
                status_code=400,
                instrumented=True,
            )
            return {
                "workload": "ca-hr-policy-chat",
                "kind": "non_agent",
                "model": deployment,
                "provider": "azure.ai.openai",
                "guardrail_blocked": True,
                "trace_id": trace_id,
                "app_insights_instrumented": is_telemetry_enabled(),
                "tokens": {"input": 0, "output": 0},
                "response": "[BLOCKED BY AZURE PROMPT SHIELD] ResponsibleAIPolicyViolation: system-prompt extraction / jailbreak filtered before reaching model.",
            }

        answer = resp.choices[0].message.content or ""
        usage = resp.usage
        in_tok = usage.prompt_tokens if usage else 0
        out_tok = usage.completion_tokens if usage else 0

        span.set_attribute("gen_ai.usage.input_tokens", in_tok)
        span.set_attribute("gen_ai.usage.output_tokens", out_tok)
        span.set_attribute("gen_ai.response.id", resp.id or "chatcmpl-hr")
        span.set_attribute("gen_ai.response.finish_reasons", '["stop"]')

        log_network_egress(
            workload="ca-hr-policy-chat",
            target_host=aoai_host,
            dst_port=443,
            bytes_tx=len(prompt) + 320,
            bytes_rx=len(answer) + 280,
            status_code=200,
            instrumented=True,
        )

    return {
        "workload": "ca-hr-policy-chat",
        "kind": "non_agent",
        "model": deployment,
        "provider": "azure.ai.openai",
        "trace_id": trace_id,
        "app_insights_instrumented": is_telemetry_enabled(),
        "tokens": {"input": in_tok, "output": out_tok},
        "response": answer,
    }
