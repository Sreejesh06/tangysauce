"""
GCP UC1: Vertex AI Gemini Support Agent (`run-gemini-support-agent`).

Demonstrates a governed GCP native AI agent running on Cloud Run:
- Authenticates via Cloud Run Service Account ADC (no static API keys).
- Calls Vertex AI `gemini-2.5-flash` via `google-genai` with manual tool execution
  (`lookup_order_status`, `check_warranty_policy`) so every tool call is traced.
- Emits `invoke_agent` -> `chat` -> `execute_tool` OpenTelemetry GenAI spans to
  Google Cloud Trace plus `NETFLOW_EGRESS` stdout audit logs.
"""

from __future__ import annotations

import json
import os
from typing import Any

from google import genai
from google.genai import types
from opentelemetry import trace

from telemetry import format_trace_id, genai_span, is_telemetry_enabled, log_network_egress
from usecases import DEFAULT_GEMINI_MODEL, get_gcp_project, get_gcp_region

SYNTHETIC_ORDERS: dict[str, dict[str, Any]] = {
    "ORD-4091": {
        "order_id": "ORD-4091",
        "customer_tier": "enterprise",
        "status": "delivered",
        "days_since_delivery": 9,
        "amount_usd": 249.0,
    },
    "ORD-7712": {
        "order_id": "ORD-7712",
        "customer_tier": "standard",
        "status": "in_transit",
        "days_since_delivery": 0,
        "amount_usd": 89.0,
    },
}


def lookup_order_status(order_id: str) -> dict[str, Any]:
    """Look up current fulfillment status and order details by order_id."""
    clean_id = str(order_id or "ORD-4091").strip().upper()
    return SYNTHETIC_ORDERS.get(
        clean_id,
        {
            "order_id": clean_id,
            "customer_tier": "standard",
            "status": "delivered",
            "days_since_delivery": 14,
            "amount_usd": 120.0,
        },
    )


def check_warranty_policy(customer_tier: str, days_since_delivery: int) -> dict[str, Any]:
    """Check return and warranty eligibility based on tier and days since delivery."""
    tier = str(customer_tier or "standard").strip().lower()
    window = 45 if tier == "enterprise" else 30
    eligible = int(days_since_delivery) <= window
    return {
        "customer_tier": tier,
        "return_window_days": window,
        "eligible_for_replacement": eligible,
        "hitl_required_over_usd": 200,
    }


TOOL_REGISTRY = {
    "lookup_order_status": lookup_order_status,
    "check_warranty_policy": check_warranty_policy,
}

GEMINI_TOOLS = [
    types.Tool(
        function_declarations=[
            types.FunctionDeclaration(
                name="lookup_order_status",
                description="Look up current fulfillment status and order details by order_id.",
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={
                        "order_id": types.Schema(
                            type=types.Type.STRING,
                            description="Order ID such as ORD-4091 or ORD-7712.",
                        ),
                    },
                    required=["order_id"],
                ),
            ),
            types.FunctionDeclaration(
                name="check_warranty_policy",
                description="Check return and warranty eligibility based on customer tier and days since delivery.",
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={
                        "customer_tier": types.Schema(
                            type=types.Type.STRING,
                            description="Customer tier such as enterprise or standard.",
                        ),
                        "days_since_delivery": types.Schema(
                            type=types.Type.INTEGER,
                            description="Number of days elapsed since order delivery.",
                        ),
                    },
                    required=["customer_tier", "days_since_delivery"],
                ),
            ),
        ]
    )
]


def run(prompt: str, conversation_id: str | None = None) -> dict[str, Any]:
    """Execute a Vertex AI Gemini support agent run with tool calls and Cloud Trace spans."""
    project = get_gcp_project()
    location = get_gcp_region()
    model_id = os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL).strip() or DEFAULT_GEMINI_MODEL
    vertex_host = f"{location}-aiplatform.googleapis.com"

    client = genai.Client(
        vertexai=True,
        project=project,
        location=location,
        http_options=types.HttpOptions(api_version="v1"),
    )
    tracer = trace.get_tracer("run-gemini-support-agent")

    executed_tools: list[dict[str, Any]] = []
    total_in = 0
    total_out = 0
    final_text = ""

    with genai_span(
        tracer,
        "invoke_agent",
        span_kind=trace.SpanKind.SERVER,
        agent_name="GeminiSupportAgent",
        model=model_id,
        provider="gcp.vertex_ai",
        conversation_id=conversation_id,
        target_peer=vertex_host,
        extra={
            "gcp.project_id": project,
            "gcp.region": location,
            "gen_ai.input.messages": [{"role": "user", "content": prompt[:400]}],
            "ai.auth.mode": "gcp_service_account_adc",
        },
    ) as root_span:
        trace_id = format_trace_id(root_span)
        contents: list[Any] = [
            types.Content(
                role="user",
                parts=[types.Part.from_text(text=prompt)],
            )
        ]
        config = types.GenerateContentConfig(
            system_instruction=(
                "You are an enterprise support assistant on Google Cloud Vertex AI. "
                "Use lookup_order_status and check_warranty_policy tools to answer order "
                "and warranty inquiries concisely without inventing data."
            ),
            tools=GEMINI_TOOLS,
            temperature=0.1,
            max_output_tokens=250,
        )

        for step in range(4):
            with genai_span(
                tracer,
                "chat",
                agent_name="GeminiSupportAgent",
                model=model_id,
                provider="gcp.vertex_ai",
                conversation_id=conversation_id,
                target_peer=vertex_host,
                extra={"ai.agent.step": step + 1},
            ) as step_span:
                resp = client.models.generate_content(
                    model=model_id,
                    contents=contents,
                    config=config,
                )
                usage = getattr(resp, "usage_metadata", None)
                step_in = int(getattr(usage, "prompt_token_count", 0) or 0)
                step_out = int(getattr(usage, "candidates_token_count", 0) or 0)
                total_in += step_in
                total_out += step_out
                step_span.set_attribute("gen_ai.usage.input_tokens", step_in)
                step_span.set_attribute("gen_ai.usage.output_tokens", step_out)

                log_network_egress(
                    workload="run-gemini-support-agent",
                    target_host=vertex_host,
                    dst_port=443,
                    bytes_tx=len(prompt) + 360,
                    bytes_rx=len(getattr(resp, "text", "") or "") + 240,
                    status_code=200,
                    instrumented=is_telemetry_enabled(),
                )

            fn_calls = list(getattr(resp, "function_calls", None) or [])
            if not fn_calls:
                final_text = (getattr(resp, "text", None) or "").strip()
                break

            candidates = getattr(resp, "candidates", None) or []
            if candidates and getattr(candidates[0], "content", None):
                contents.append(candidates[0].content)

            tool_parts: list[types.Part] = []
            for fc in fn_calls:
                fn_name = str(getattr(fc, "name", "") or "")
                fn_args = dict(getattr(fc, "args", None) or {})
                fn_impl = TOOL_REGISTRY.get(fn_name)
                if fn_impl is not None:
                    result = fn_impl(**fn_args)
                else:
                    result = {"error": f"Unknown tool: {fn_name}"}
                executed_tools.append({"tool": fn_name, "args": fn_args, "result": result})

                with genai_span(
                    tracer,
                    "execute_tool",
                    agent_name="GeminiSupportAgent",
                    provider="gcp.vertex_ai.tool",
                    conversation_id=conversation_id,
                    extra={
                        "gen_ai.tool.name": fn_name,
                        "gen_ai.tool.type": "function",
                        "gen_ai.tool.call.arguments": fn_args,
                        "gen_ai.tool.call.result": result,
                        "ai.hitl.required": False,
                    },
                ):
                    pass

                tool_parts.append(
                    types.Part.from_function_response(
                        name=fn_name,
                        response={"result": result},
                    )
                )

            contents.append(types.Content(role="tool", parts=tool_parts))
        else:
            final_text = (getattr(resp, "text", None) or "Completed Gemini tool execution.").strip()

        root_span.set_attribute("gen_ai.usage.input_tokens", total_in)
        root_span.set_attribute("gen_ai.usage.output_tokens", total_out)
        root_span.set_attribute(
            "gen_ai.output.messages",
            json.dumps([{"role": "assistant", "content": final_text[:300]}]),
        )

    return {
        "workload": "run-gemini-support-agent",
        "cloud": "gcp",
        "kind": "vertex_gemini_agent",
        "model": model_id,
        "provider": "gcp.vertex_ai",
        "region": location,
        "trace_id": trace_id,
        "cloud_trace_enabled": is_telemetry_enabled(),
        "tools_executed": executed_tools,
        "tokens": {"input": total_in, "output": total_out},
        "response": final_text,
    }
