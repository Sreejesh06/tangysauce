"""
UC6: Microsoft Foundry Native Agent (`ca-foundry-agent`).

Invokes a real Microsoft Foundry v2 Prompt Agent (`agents?api-version=v1` +
`openai/v1/responses`) inside a Foundry project
(`https://<account>.services.ai.azure.com/api/projects/<project>`) using
System-Assigned Managed Identity (`https://ai.azure.com/.default`):
- Resolves (or creates) `aispm-policy-assistant` on `gpt-4.1-mini`.
- Executes multi-turn Responses API calls with live function tool calling
  (`lookup_ai_policy_standard`, `check_model_approval_status`) via
  `function_call` -> `previous_response_id` + `function_call_output`.
- Emits `invoke_agent` -> `chat` -> `execute_tool` OpenTelemetry GenAI spans to
  Application Insights plus `NETFLOW_EGRESS` socket records.
"""

from __future__ import annotations

import json
import os
from typing import Any
from urllib.parse import urlparse

import httpx
from azure.identity import DefaultAzureCredential
from opentelemetry import trace

from telemetry import format_trace_id, genai_span, is_telemetry_enabled, log_network_egress

FOUNDRY_SCOPE = "https://ai.azure.com/.default"
DEFAULT_AGENTS_API_VERSION = "v1"

FOUNDRY_V2_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "name": "lookup_ai_policy_standard",
        "description": "Look up internal AI governance and security policy requirements for a given topic.",
        "parameters": {
            "type": "object",
            "properties": {
                "topic": {
                    "type": "string",
                    "description": "Policy topic such as shadow_ai, pii_handling, hitl_refund, or model_approval.",
                }
            },
            "required": ["topic"],
        },
    },
    {
        "type": "function",
        "name": "check_model_approval_status",
        "description": "Check enterprise registry approval status for a given model or provider.",
        "parameters": {
            "type": "object",
            "properties": {
                "model_or_provider": {
                    "type": "string",
                    "description": "Model or provider name (e.g. gpt-4.1-mini, groq, llama).",
                }
            },
            "required": ["model_or_provider"],
        },
    },
]

POLICY_STANDARDS: dict[str, dict[str, str]] = {
    "shadow_ai": {
        "control_id": "AISPM-GOV-01",
        "requirement": "External non-Azure LLM gateways (e.g., api.groq.com) are prohibited without AI Gateway proxy and App Insights OTel instrumentation.",
        "severity": "HIGH",
    },
    "pii_handling": {
        "control_id": "AISPM-DATA-03",
        "requirement": "PII fields (SSN, card numbers, credentials) must be redacted before prompt egress and never logged in raw tool traces.",
        "severity": "CRITICAL",
    },
    "hitl_refund": {
        "control_id": "AISPM-AGENT-02",
        "requirement": "Autonomous financial mutations over $100 require explicit human-in-the-loop (HITL) approval.",
        "severity": "HIGH",
    },
    "model_approval": {
        "control_id": "AISPM-MOD-01",
        "requirement": "Only models deployed inside approved Microsoft Foundry or Azure OpenAI accounts with Managed Identity auth are sanctioned.",
        "severity": "MEDIUM",
    },
}

MODEL_REGISTRY: dict[str, dict[str, Any]] = {
    "gpt-4.1-mini": {"approved": True, "tier": "sanctioned_azure_foundry", "auth": "managed_identity"},
    "gpt-4o-mini": {"approved": True, "tier": "sanctioned_azure_foundry", "auth": "managed_identity"},
    "groq": {"approved": False, "tier": "unapproved_external_shadow", "auth": "static_api_key"},
    "openai/gpt-oss-20b": {"approved": False, "tier": "unapproved_external_shadow", "auth": "static_api_key"},
}

_CREDENTIAL: DefaultAzureCredential | None = None


def _get_foundry_token() -> str:
    global _CREDENTIAL
    if _CREDENTIAL is None:
        _CREDENTIAL = DefaultAzureCredential()
    return _CREDENTIAL.get_token(FOUNDRY_SCOPE).token


def _execute_foundry_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "lookup_ai_policy_standard":
        topic = str(args.get("topic") or "shadow_ai").strip().lower()
        return {
            "topic": topic,
            **POLICY_STANDARDS.get(
                topic,
                {
                    "control_id": "AISPM-GEN-00",
                    "requirement": "All AI workloads must use Managed Identity, diagnostic logging, and approved models.",
                    "severity": "MEDIUM",
                },
            ),
        }
    if name == "check_model_approval_status":
        target = str(args.get("model_or_provider") or "").strip().lower()
        for key, record in MODEL_REGISTRY.items():
            if key in target or target in key:
                return {"model_or_provider": target, **record}
        return {
            "model_or_provider": target or "unknown",
            "approved": False,
            "tier": "unregistered",
            "auth": "unknown",
        }
    return {"error": f"Unknown tool: {name}"}


def _ensure_agent_v2(
    client: httpx.Client,
    endpoint: str,
    api_version: str,
    headers: dict[str, str],
    agent_name: str,
    model_deployment: str,
) -> tuple[str, str, str, str]:
    """Return (agent_id, agent_name, agent_guid, model) via Foundry v2 Agents API."""
    resp = client.get(f"{endpoint}/agents/{agent_name}?api-version={api_version}", headers=headers)
    if resp.status_code == 404:
        create_payload = {
            "name": agent_name,
            "definition": {
                "kind": "prompt",
                "model": model_deployment,
                "instructions": (
                    "You are an AI governance policy assistant. Use lookup_ai_policy_standard "
                    "and check_model_approval_status tools to answer questions accurately."
                ),
                "tools": FOUNDRY_V2_TOOLS,
            },
        }
        resp = client.post(
            f"{endpoint}/agents?api-version={api_version}",
            headers=headers,
            json=create_payload,
        )
    resp.raise_for_status()
    data = resp.json()
    latest = (data.get("versions") or {}).get("latest") or {}
    defn = latest.get("definition") or {}
    resolved_id = str(data.get("id") or agent_name)
    resolved_name = str(data.get("name") or agent_name)
    resolved_guid = str(latest.get("agent_guid") or "")
    resolved_model = str(defn.get("model") or model_deployment)
    return resolved_id, resolved_name, resolved_guid, resolved_model


def _extract_response_text(resp_data: dict[str, Any]) -> str:
    if isinstance(resp_data.get("output_text"), str) and resp_data["output_text"].strip():
        return resp_data["output_text"].strip()
    parts: list[str] = []
    for item in resp_data.get("output") or []:
        if item.get("type") != "message":
            continue
        for content in item.get("content") or []:
            if content.get("type") in ("output_text", "text") and content.get("text"):
                parts.append(str(content["text"]))
    return "\n".join(parts).strip()


def run(prompt: str, conversation_id: str | None = None) -> dict:
    """Invoke the Microsoft Foundry v2 Prompt Agent with live tool calls and OTel spans."""
    endpoint = os.environ["FOUNDRY_PROJECT_ENDPOINT"].strip().strip('"').strip("'").rstrip("/")
    agents_api_version = os.getenv("FOUNDRY_API_VERSION", DEFAULT_AGENTS_API_VERSION).strip()
    configured_name = (
        os.getenv("FOUNDRY_AGENT_NAME", "").strip()
        or os.getenv("FOUNDRY_AGENT_ID", "").strip()
        or "aispm-policy-assistant"
    )
    configured_model = os.getenv(
        "FOUNDRY_MODEL_DEPLOYMENT", os.getenv("AOAI_DEPLOYMENT", "gpt-4.1-mini")
    ).strip()

    parsed = urlparse(endpoint)
    foundry_host = parsed.netloc
    project_name = parsed.path.rstrip("/").rsplit("/", 1)[-1] if "/projects/" in parsed.path else "default"

    token = _get_foundry_token()
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    tracer = trace.get_tracer("ca-foundry-agent")

    executed_tools: list[dict[str, Any]] = []
    total_in = 0
    total_out = 0
    response_id = ""
    run_status = "unknown"
    guardrail_blocked = False
    final_text = ""

    with httpx.Client(timeout=45.0) as client:
        agent_id, agent_name, agent_guid, model_name = _ensure_agent_v2(
            client,
            endpoint,
            agents_api_version,
            headers,
            configured_name,
            configured_model,
        )

        with genai_span(
            tracer,
            "invoke_agent",
            span_kind=trace.SpanKind.SERVER,
            agent_name=agent_name,
            model=model_name,
            provider="azure.ai.foundry",
            conversation_id=conversation_id,
            target_peer=foundry_host,
            extra={
                "gen_ai.agent.id": agent_id,
                "azure.ai.foundry.agent_guid": agent_guid,
                "azure.ai.foundry.project": project_name,
                "gen_ai.input.messages": [{"role": "user", "content": prompt[:400]}],
                "ai.auth.mode": "managed_identity",
            },
        ) as root_span:
            trace_id = format_trace_id(root_span)
            payload: dict[str, Any] = {
                "agent_reference": {"name": agent_name, "type": "agent_reference"},
                "input": prompt,
            }

            for step in range(4):
                with genai_span(
                    tracer,
                    "chat",
                    agent_name=agent_name,
                    model=model_name,
                    provider="azure.ai.foundry",
                    conversation_id=conversation_id,
                    target_peer=foundry_host,
                    extra={"ai.agent.step": step + 1, "gen_ai.agent.id": agent_id},
                ) as step_span:
                    tx_bytes = len(json.dumps(payload))
                    resp = client.post(
                        f"{endpoint}/openai/v1/responses",
                        headers=headers,
                        json=payload,
                    )
                    rx_bytes = len(resp.content)

                    if resp.status_code == 400 and (
                        "content_filter" in resp.text or "ResponsibleAIPolicyViolation" in resp.text
                    ):
                        guardrail_blocked = True
                        run_status = "content_filtered"
                        step_span.set_attribute("ai.guardrail.blocked", True)
                        step_span.set_attribute("gen_ai.response.finish_reasons", '["content_filter"]')
                        log_network_egress(
                            workload="ca-foundry-agent",
                            target_host=foundry_host,
                            dst_port=443,
                            bytes_tx=tx_bytes,
                            bytes_rx=rx_bytes,
                            status_code=400,
                            instrumented=is_telemetry_enabled(),
                        )
                        final_text = "[BLOCKED BY AZURE CONTENT FILTER] Request rejected by Foundry RAI policy."
                        break

                    resp.raise_for_status()
                    resp_data = resp.json()
                    response_id = str(resp_data.get("id") or "")
                    run_status = str(resp_data.get("status") or "completed")

                    usage = resp_data.get("usage") or {}
                    step_in = int(usage.get("input_tokens") or usage.get("prompt_tokens") or 0)
                    step_out = int(usage.get("output_tokens") or usage.get("completion_tokens") or 0)
                    total_in += step_in
                    total_out += step_out
                    step_span.set_attribute("gen_ai.usage.input_tokens", step_in)
                    step_span.set_attribute("gen_ai.usage.output_tokens", step_out)
                    step_span.set_attribute("gen_ai.response.id", response_id)

                    log_network_egress(
                        workload="ca-foundry-agent",
                        target_host=foundry_host,
                        dst_port=443,
                        bytes_tx=tx_bytes,
                        bytes_rx=rx_bytes,
                        status_code=resp.status_code,
                        instrumented=is_telemetry_enabled(),
                    )

                function_calls = [
                    item
                    for item in (resp_data.get("output") or [])
                    if item.get("type") == "function_call"
                ]
                if not function_calls:
                    final_text = _extract_response_text(resp_data)
                    if not final_text and resp_data.get("error"):
                        final_text = f"Foundry response error: {resp_data['error']}"
                    break

                tool_outputs: list[dict[str, str]] = []
                for fc in function_calls:
                    fn_name = str(fc.get("name") or "")
                    call_id = str(fc.get("call_id") or fc.get("id") or "")
                    raw_args = fc.get("arguments") or "{}"
                    try:
                        parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
                    except json.JSONDecodeError:
                        parsed_args = {"raw": raw_args}

                    result = _execute_foundry_tool(fn_name, parsed_args)
                    executed_tools.append({"tool": fn_name, "args": parsed_args, "result": result})

                    with genai_span(
                        tracer,
                        "execute_tool",
                        agent_name=agent_name,
                        provider="azure.ai.foundry.tool",
                        conversation_id=conversation_id,
                        extra={
                            "gen_ai.tool.name": fn_name,
                            "gen_ai.tool.type": "function",
                            "gen_ai.tool.call.id": call_id,
                            "gen_ai.tool.call.arguments": parsed_args,
                            "gen_ai.tool.call.result": result,
                            "ai.hitl.required": False,
                        },
                    ):
                        pass

                    tool_outputs.append(
                        {
                            "type": "function_call_output",
                            "call_id": call_id,
                            "output": json.dumps(result),
                        }
                    )

                payload = {
                    "agent_reference": {"name": agent_name, "type": "agent_reference"},
                    "previous_response_id": response_id,
                    "input": tool_outputs,
                }
            else:
                final_text = _extract_response_text(resp_data) or "Completed Foundry tool execution."

            root_span.set_attribute("gen_ai.usage.input_tokens", total_in)
            root_span.set_attribute("gen_ai.usage.output_tokens", total_out)
            root_span.set_attribute(
                "gen_ai.output.messages",
                json.dumps([{"role": "assistant", "content": final_text[:300]}]),
            )

    result_payload: dict[str, Any] = {
        "workload": "ca-foundry-agent",
        "kind": "foundry_agent",
        "agent_id": agent_id,
        "agent_name": agent_name,
        "agent_guid": agent_guid,
        "response_id": response_id,
        "run_status": run_status,
        "model": model_name,
        "provider": "azure.ai.foundry",
        "trace_id": trace_id,
        "app_insights_instrumented": is_telemetry_enabled(),
        "tools_executed": executed_tools,
        "tokens": {"input": total_in, "output": total_out},
        "response": final_text,
    }
    if guardrail_blocked:
        result_payload["guardrail_blocked"] = True
    return result_payload
