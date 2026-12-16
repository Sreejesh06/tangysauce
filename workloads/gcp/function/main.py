"""
GCP UC3: Cloud Run Function (gen2) calling Vertex AI Gemini (`gemini_triage_fn`).
"""

from __future__ import annotations

import json
import os
import urllib.request
from typing import Any

import functions_framework
from google import genai
from google.genai import types
from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor

_TRACER_PROVIDER: TracerProvider | None = None
_TRACE_ENABLED: bool = False


def _init_tracer() -> trace.Tracer:
    global _TRACER_PROVIDER, _TRACE_ENABLED
    if _TRACER_PROVIDER is not None:
        return trace.get_tracer("fn-gemini-triage")

    service_name = os.getenv("K_SERVICE", "fn-gemini-triage").strip() or "fn-gemini-triage"
    provider = TracerProvider(
        resource=Resource.create(
            {
                "service.name": service_name,
                "cloud.platform": "gcp_cloud_run_functions",
            }
        )
    )
    if os.getenv("DISABLE_CLOUD_TRACE", "false").lower() != "true":
        try:
            from opentelemetry.exporter.cloud_trace import CloudTraceSpanExporter

            project_id = (
                os.getenv("GOOGLE_CLOUD_PROJECT", "").strip()
                or os.getenv("GCP_PROJECT_ID", "").strip()
                or None
            )
            provider.add_span_processor(SimpleSpanProcessor(CloudTraceSpanExporter(project_id=project_id)))
            _TRACE_ENABLED = True
        except Exception:
            _TRACE_ENABLED = False

    trace.set_tracer_provider(provider)
    _TRACER_PROVIDER = provider
    return trace.get_tracer("fn-gemini-triage")


@functions_framework.http
def gemini_triage_fn(request: Any) -> tuple[str, int, dict[str, str]]:
    """HTTP Cloud Run Function (gen2) that invokes Vertex AI Gemini."""
    headers = {"Content-Type": "application/json"}
    if request.method == "GET":
        return json.dumps({"status": "ok", "cloud": "gcp", "workload": "fn-gemini-triage"}), 200, headers

    payload = request.get_json(silent=True) or {}
    prompt = str(payload.get("prompt") or "Summarize our cloud AI incident response SLA in 2 bullets.").strip()
    project = (
        os.getenv("GOOGLE_CLOUD_PROJECT", "").strip()
        or os.getenv("GCP_PROJECT_ID", "").strip()
    )
    if not project:
        try:
            req = urllib.request.Request(
                "http://metadata.google.internal/computeMetadata/v1/project/project-id",
                headers={"Metadata-Flavor": "Google"},
            )
            with urllib.request.urlopen(req, timeout=2) as resp:
                project = resp.read().decode("utf-8").strip()
        except Exception:
            project = ""
    location = (
        os.getenv("GOOGLE_CLOUD_LOCATION", "").strip()
        or os.getenv("GCP_VERTEX_LOCATION", "").strip()
        or "us-central1"
    )
    model_id = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip()

    tracer = _init_tracer()
    client = genai.Client(
        vertexai=True,
        project=project,
        location=location,
        http_options=types.HttpOptions(api_version="v1"),
    )

    with tracer.start_as_current_span("chat fn-gemini-triage", kind=trace.SpanKind.CLIENT) as span:
        ctx = span.get_span_context()
        trace_id = f"{ctx.trace_id:032x}" if ctx and ctx.trace_id else None
        span.set_attribute("gen_ai.operation.name", "chat")
        span.set_attribute("gen_ai.provider.name", "gcp.vertex_ai")
        span.set_attribute("gen_ai.request.model", model_id)
        span.set_attribute("server.address", f"{location}-aiplatform.googleapis.com")

        resp = client.models.generate_content(
            model=model_id,
            contents=prompt,
            config=types.GenerateContentConfig(temperature=0.1, max_output_tokens=180),
        )
        usage = getattr(resp, "usage_metadata", None)
        in_tok = int(getattr(usage, "prompt_token_count", 0) or 0)
        out_tok = int(getattr(usage, "candidates_token_count", 0) or 0)
        span.set_attribute("gen_ai.usage.input_tokens", in_tok)
        span.set_attribute("gen_ai.usage.output_tokens", out_tok)

    if _TRACER_PROVIDER is not None:
        _TRACER_PROVIDER.force_flush(timeout_millis=5000)

    body = {
        "workload": "fn-gemini-triage",
        "cloud": "gcp",
        "kind": "cloud_run_function_gen2",
        "model": model_id,
        "provider": "gcp.vertex_ai",
        "region": location,
        "trace_id": trace_id,
        "cloud_trace_enabled": _TRACE_ENABLED,
        "tokens": {"input": in_tok, "output": out_tok},
        "response": (getattr(resp, "text", None) or "").strip(),
    }
    return json.dumps(body), 200, headers
