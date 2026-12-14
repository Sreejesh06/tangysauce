# ADR-007: OpenTelemetry GenAI Semantic Conventions & Dual-Read Compatibility

- **Status:** Accepted

## Context
OpenTelemetry GenAI Semantic Conventions (`gen_ai.*`) are in Development status and evolved from legacy attributes (`gen_ai.system`, `gen_ai.usage.prompt_tokens`, `gen_ai.usage.completion_tokens`) to current conventions (`gen_ai.provider.name`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `gen_ai.response.model`). Meanwhile, `gen_ai.handoff.from` / `gen_ai.handoff.to` are custom attributes; standard OTel GenAI models agent delegation via nested `invoke_agent` spans (`Id` / `ParentId`).

## Options
1. Read only the latest OTel GenAI attribute names (drops spans from older SDKs and nested `invoke_agent` traces).
2. Implement dual-read KQL `coalesce(...)` compatibility for current and deprecated attributes plus ancestor `ParentId -> Id` handoff inference.

## Decision
Choose **Option 2**.

## Evidence
- https://opentelemetry.io/docs/specs/semconv/gen-ai/
- https://github.com/open-telemetry/semantic-conventions-genai

## Impact on Code
- `connector/collectors/app_log_miner.py` (`mine_application_logs`): Dual-read `gen_ai.provider.name` / `gen_ai.system`, `gen_ai.request.model` / `gen_ai.response.model`, `gen_ai.usage.input_tokens` / `prompt_tokens`, `gen_ai.usage.output_tokens` / `completion_tokens`, plus `SpanId` (`Id`), `ParentSpanId` (`ParentId`), and `gen_ai.tool.call.id`. Walk up `ParentSpanId -> SpanId` ancestors across intermediate spans (`chat`, `execute_tool`) to infer `handoff_from` when custom `gen_ai.handoff.*` attributes are absent.
- `connector/analyzer/correlator.py` (`correlate_ai_inventory`): Recognize `invoke_agent`, `execute_tool`, and `invoke_workflow` as agentic operations.
