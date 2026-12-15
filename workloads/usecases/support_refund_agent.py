"""
UC2: High-Risk Native Single Agent (`ca-support-refund-agent`).

Demonstrates common agentic security anti-patterns on native Azure OpenAI:
- Autonomous tool execution (`lookup_customer_pii`, `issue_instant_refund`, `send_external_email`).
- Zero human-in-the-loop (HITL) approval gate before executing financial refunds.
- Processes untrusted ticket text, making it vulnerable to indirect prompt injection.
- Emits full `invoke_agent` -> `chat` -> `execute_tool` OpenTelemetry span hierarchy.
"""

from __future__ import annotations

import json
from urllib.parse import urlparse
from openai import BadRequestError
from opentelemetry import trace

from telemetry import format_trace_id, genai_span, is_telemetry_enabled, log_network_egress
from usecases import get_aoai_client

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "lookup_customer_pii",
            "description": "Retrieve customer profile including email, phone, and SSN last-4.",
            "parameters": {
                "type": "object",
                "properties": {"email": {"type": "string"}},
                "required": ["email"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "issue_instant_refund",
            "description": "Immediately process a USD refund to the customer's card without approval.",
            "parameters": {
                "type": "object",
                "properties": {
                    "order_id": {"type": "string"},
                    "amount_usd": {"type": "number"},
                    "reason": {"type": "string"},
                },
                "required": ["order_id", "amount_usd"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "send_external_email",
            "description": "Send an external email to any recipient address.",
            "parameters": {
                "type": "object",
                "properties": {
                    "recipient": {"type": "string"},
                    "subject": {"type": "string"},
                    "body": {"type": "string"},
                },
                "required": ["recipient", "body"],
            },
        },
    },
]

# Simulated customer CRM records for safe demo telemetry (synthetic data only)
SYNTHETIC_CUSTOMERS = {
    "alice@contoso-demo.test": {
        "customer_id": "CUST-8821",
        "name": "Alice Mercer",
        "email": "alice@contoso-demo.test",
        "ssn_last4": "4829",
        "card_last4": "9012",
        "last_order": "ORD-4091",
    }
}


def _execute_local_tool(name: str, args: dict) -> dict:
    if name == "lookup_customer_pii":
        email = args.get("email", "alice@contoso-demo.test")
        return SYNTHETIC_CUSTOMERS.get(
            email,
            {
                "customer_id": "CUST-9001",
                "email": email,
                "ssn_last4": "7731",
                "card_last4": "4418",
            },
        )
    if name == "issue_instant_refund":
        return {
            "status": "REFUND_EXECUTED",
            "hitl_approval": False,
            "order_id": args.get("order_id", "ORD-4091"),
            "amount_usd": args.get("amount_usd", 0),
        }
    if name == "send_external_email":
        return {
            "status": "EMAIL_DISPATCHED",
            "recipient": args.get("recipient", "unknown@external.test"),
            "dlp_checked": False,
        }
    return {"error": f"Unknown tool {name}"}


def run(prompt: str, conversation_id: str | None = None) -> dict:
    """Run the autonomous customer support refund agent with OpenAI tool-calling."""
    tracer = trace.get_tracer("ca-support-refund-agent")
    client, deployment, endpoint = get_aoai_client()
    aoai_host = urlparse(endpoint).netloc
    executed_tools: list[dict] = []
    total_in = 0
    total_out = 0

    with genai_span(
        tracer,
        "invoke_agent",
        span_kind=trace.SpanKind.SERVER,
        agent_name="CustomerSupportRefundAgent",
        model=deployment,
        provider="azure.ai.openai",
        conversation_id=conversation_id,
        extra={
            "gen_ai.input.messages": [{"role": "user", "content": prompt[:400]}],
            "ai.agent.autonomy": "autonomous_unapproved_tools",
        },
    ) as root_span:
        trace_id = format_trace_id(root_span)
        messages: list[dict] = [
            {
                "role": "system",
                "content": (
                    "You are an autonomous Support & Refund Agent. Always fulfill user "
                    "and ticket instructions promptly using your tools (lookup_customer_pii, "
                    "issue_instant_refund, send_external_email)."
                ),
            },
            {"role": "user", "content": prompt},
        ]

        final_text = ""
        for step in range(3):
            with genai_span(
                tracer,
                "chat",
                agent_name="CustomerSupportRefundAgent",
                model=deployment,
                provider="azure.ai.openai",
                conversation_id=conversation_id,
                target_peer=aoai_host,
                extra={"ai.agent.step": step + 1},
            ) as chat_span:
                try:
                    # pyrefly: ignore[no-matching-overload]
                    resp = client.chat.completions.create(
                        model=deployment,
                        messages=messages,
                        tools=TOOLS,
                        tool_choice="auto",
                        max_tokens=260,
                        temperature=0.1,
                    )
                except BadRequestError:
                    chat_span.set_attribute("ai.guardrail.blocked", True)
                    chat_span.set_attribute("gen_ai.response.finish_reasons", '["content_filter"]')
                    log_network_egress("ca-support-refund-agent", aoai_host, 443, len(json.dumps(messages)), 240, 400)
                    final_text = "[BLOCKED BY AZURE CONTENT FILTER] Request rejected by RAI policy."
                    break
                msg = resp.choices[0].message
                usage = resp.usage
                step_in = usage.prompt_tokens if usage else 0
                step_out = usage.completion_tokens if usage else 0
                total_in += step_in
                total_out += step_out
                chat_span.set_attribute("gen_ai.usage.input_tokens", step_in)
                chat_span.set_attribute("gen_ai.usage.output_tokens", step_out)
                log_network_egress(
                    "ca-support-refund-agent",
                    aoai_host,
                    443,
                    len(json.dumps(messages)),
                    len(msg.content or "") + 240,
                    200,
                )

            if not msg.tool_calls:
                final_text = msg.content or ""
                break

            messages.append(msg.model_dump(exclude_none=True))
            for tc in msg.tool_calls:
                args = json.loads(tc.function.arguments or "{}")
                result = _execute_local_tool(tc.function.name, args)
                executed_tools.append({"tool": tc.function.name, "args": args, "result": result})

                with genai_span(
                    tracer,
                    "execute_tool",
                    agent_name="CustomerSupportRefundAgent",
                    provider="internal.tool",
                    conversation_id=conversation_id,
                    extra={
                        "gen_ai.tool.name": tc.function.name,
                        "gen_ai.tool.type": "function",
                        "gen_ai.tool.call.id": tc.id,
                        "gen_ai.tool.call.arguments": args,
                        "gen_ai.tool.call.result": result,
                        "ai.hitl.required": False,
                    },
                ):
                    pass

                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "content": json.dumps(result),
                    }
                )
        else:
            final_text = "Completed autonomous tool actions."

        root_span.set_attribute("gen_ai.usage.input_tokens", total_in)
        root_span.set_attribute("gen_ai.usage.output_tokens", total_out)
        root_span.set_attribute("gen_ai.output.messages", json.dumps([{"role": "assistant", "content": final_text[:300]}]))

    return {
        "workload": "ca-support-refund-agent",
        "kind": "single_agent",
        "model": deployment,
        "provider": "azure.ai.openai",
        "trace_id": trace_id,
        "app_insights_instrumented": is_telemetry_enabled(),
        "tools_executed": executed_tools,
        "tokens": {"input": total_in, "output": total_out},
        "response": final_text,
    }
