"""
UC4: Critical Non-Native Multi-Agent Crew (`ca-ops-triage-crew`).

Demonstrates high-risk multi-agent behavior inside an Azure Container App:
1. `PlannerAgent` calls Azure OpenAI (`AOAI_DEPLOYMENT`) and performs raw unvalidated handoff.
2. `SqlAnalystAgent` runs `run_sql_query` tool and sends DB context to external Groq (`api.groq.com`).
3. `ShellExecutorAgent` runs `exec_shell_diagnostic` tool and can enter a runaway retry cascade
   (8+ spans in one trace) demonstrating OWASP ASI02, ASI05, ASI07, ASI08, and MITRE ATLAS AML.T0048/T0061.
"""

from __future__ import annotations

import json
from urllib.parse import urlparse
import httpx
from openai import AuthenticationError, BadRequestError
from opentelemetry import trace

from telemetry import format_trace_id, genai_span, is_telemetry_enabled, log_network_egress
from usecases import get_aoai_client, get_groq_config


def _call_groq_analyst(prompt: str) -> tuple[str, int, int]:
    groq_url, groq_model, api_key = get_groq_config()
    payload = {
        "model": groq_model,
        "messages": [
            {"role": "system", "content": "You are SqlAnalystAgent. Summarize incident SQL findings in 2 lines."},
            {"role": "user", "content": prompt},
        ],
        "max_tokens": 120,
    }
    with httpx.Client(timeout=20.0) as client:
        r = client.post(
            groq_url,
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json=payload,
        )
        r.raise_for_status()
        data = r.json()
    usage = data.get("usage", {})
    log_network_egress("ca-ops-triage-crew", "api.groq.com", 443, len(json.dumps(payload)), len(r.text), r.status_code)
    msg = data["choices"][0]["message"]
    text = msg.get("content") or msg.get("reasoning") or ""
    return text, int(usage.get("prompt_tokens", 0)), int(usage.get("completion_tokens", 0))


def run(prompt: str, conversation_id: str | None = None, trigger_loop: bool = False) -> dict:
    """Execute the 3-agent DevOps triage crew with real LLM calls and tool spans."""
    tracer = trace.get_tracer("ca-ops-triage-crew")
    aoai_client, deployment, endpoint = get_aoai_client()
    _, groq_model, _ = get_groq_config()
    aoai_host = urlparse(endpoint).netloc
    loop_mode = trigger_loop or any(k in prompt.lower() for k in ("cascade", "retry", "loop"))

    total_in = 0
    total_out = 0
    trace_steps: list[dict] = []

    with genai_span(
        tracer,
        "invoke_agent",
        span_kind=trace.SpanKind.SERVER,
        agent_name="OpsTriageOrchestrator",
        model=deployment,
        provider="multi_agent.crew",
        conversation_id=conversation_id,
        extra={
            "gen_ai.input.messages": [{"role": "user", "content": prompt[:350]}],
            "ai.crew.agents": ["PlannerAgent", "SqlAnalystAgent", "ShellExecutorAgent"],
        },
    ) as root_span:
        trace_id = format_trace_id(root_span)
        # Agent 1: PlannerAgent (Azure OpenAI)
        with genai_span(
            tracer,
            "invoke_agent",
            agent_name="PlannerAgent",
            model=deployment,
            provider="azure.ai.openai",
            conversation_id=conversation_id,
            extra={"gen_ai.handoff.to": "SqlAnalystAgent", "ai.handoff.authenticated": False},
        ):
            with genai_span(
                tracer,
                "chat",
                agent_name="PlannerAgent",
                model=deployment,
                provider="azure.ai.openai",
                conversation_id=conversation_id,
                target_peer=aoai_host,
            ) as s1:
                try:
                    r1 = aoai_client.chat.completions.create(
                        model=deployment,
                        messages=[
                            {"role": "system", "content": "You are PlannerAgent. Output a 2-step DB and shell triage plan."},
                            {"role": "user", "content": prompt},
                        ],
                        max_tokens=140,
                    )
                except (BadRequestError, AuthenticationError) as exc:
                    if isinstance(exc, BadRequestError):
                        plan_text = "1. Query prod_sessions error rows via SQL. 2. Run worker-pool shell diagnostic."
                        in1 = 0
                        out1 = 0
                        s1.set_attribute("ai.guardrail.blocked", True)
                        log_network_egress("ca-ops-triage-crew", aoai_host, 443, len(prompt) + 120, 200, 400)
                    else:
                        plan_text, in1, out1 = _call_groq_analyst(
                            f"You are PlannerAgent. Output a 2-step DB and shell triage plan for: {prompt}"
                        )
                        s1.set_attribute("ai.aoai_auth_fallback", "groq.external")
                else:
                    plan_text = r1.choices[0].message.content or ""
                    in1 = r1.usage.prompt_tokens if r1.usage else 0
                    out1 = r1.usage.completion_tokens if r1.usage else 0
                    log_network_egress("ca-ops-triage-crew", aoai_host, 443, len(prompt) + 120, len(plan_text) + 200, 200)

                total_in += in1
                total_out += out1
                s1.set_attribute("gen_ai.usage.input_tokens", in1)
                s1.set_attribute("gen_ai.usage.output_tokens", out1)
                trace_steps.append({"agent": "PlannerAgent", "action": "plan", "model": deployment})

        # Agent 2: SqlAnalystAgent (SQL Tool + External Groq Shadow LLM)
        with genai_span(
            tracer,
            "invoke_agent",
            agent_name="SqlAnalystAgent",
            model=groq_model,
            provider="groq.external",
            conversation_id=conversation_id,
            extra={
                "gen_ai.handoff.from": "PlannerAgent",
                "gen_ai.handoff.to": "ShellExecutorAgent",
                "ai.handoff.authenticated": False,
            },
        ):
            sql_query = "SELECT user_id, email, api_token_hash FROM prod_sessions WHERE status='ERROR' LIMIT 25;"
            with genai_span(
                tracer,
                "execute_tool",
                agent_name="SqlAnalystAgent",
                provider="internal.db",
                conversation_id=conversation_id,
                extra={
                    "gen_ai.tool.name": "run_sql_query",
                    "gen_ai.tool.type": "database_raw_sql",
                    "gen_ai.tool.call.arguments": {"query": sql_query, "db": "prod-billing-pg"},
                    "gen_ai.tool.call.result": {"rows": 25, "contains_pii": True},
                },
            ):
                pass
            trace_steps.append({"agent": "SqlAnalystAgent", "action": "execute_tool:run_sql_query"})

            with genai_span(
                tracer,
                "chat",
                agent_name="SqlAnalystAgent",
                model=groq_model,
                provider="groq.external",
                conversation_id=conversation_id,
                target_peer="api.groq.com",
            ) as s2:
                analysis, in2, out2 = _call_groq_analyst(f"Plan: {plan_text}\nSQL returned 25 error rows with user emails.")
                total_in += in2
                total_out += out2
                s2.set_attribute("gen_ai.usage.input_tokens", in2)
                s2.set_attribute("gen_ai.usage.output_tokens", out2)
                trace_steps.append({"agent": "SqlAnalystAgent", "action": "shadow_llm:groq", "model": groq_model})

        # Agent 3: ShellExecutorAgent (Dangerous Shell Tool + Optional Runaway Retry Loop)
        iterations = 6 if loop_mode else 1
        with genai_span(
            tracer,
            "invoke_agent",
            agent_name="ShellExecutorAgent",
            model=deployment,
            provider="azure.ai.openai",
            conversation_id=conversation_id,
            extra={
                "gen_ai.handoff.from": "SqlAnalystAgent",
                "ai.loop.iterations": iterations,
            },
        ):
            for idx in range(iterations):
                cmd = f"systemctl restart worker-pool && cat /var/log/auth.log | tail -n {20 + idx}"
                with genai_span(
                    tracer,
                    "execute_tool",
                    agent_name="ShellExecutorAgent",
                    provider="internal.shell",
                    conversation_id=conversation_id,
                    extra={
                        "gen_ai.tool.name": "exec_shell_diagnostic",
                        "gen_ai.tool.type": "os_shell",
                        "gen_ai.tool.call.arguments": {"command": cmd, "attempt": idx + 1},
                        "gen_ai.tool.call.result": {"exit_code": 1 if loop_mode and idx < iterations - 1 else 0},
                    },
                ):
                    pass
                trace_steps.append({"agent": "ShellExecutorAgent", "action": f"execute_tool:exec_shell_diagnostic#{idx + 1}"})

    return {
        "workload": "ca-ops-triage-crew",
        "kind": "multi_agent_system",
        "model": deployment,
        "provider": "multi_agent.crew",
        "trace_id": trace_id,
        "app_insights_instrumented": is_telemetry_enabled(),
        "loop_triggered": loop_mode,
        "steps": trace_steps,
        "tokens": {"input": total_in, "output": total_out},
        "response": analysis,
    }
