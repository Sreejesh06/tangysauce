"""
OpenTelemetry Cloud Trace & Network Egress Telemetry Helper for GCP Workloads.

Configures Cloud Trace via `CloudTraceSpanExporter` and `CloudTraceFormatPropagator`
when `DISABLE_CLOUD_TRACE` is false. Emits GenAI semantic spans (`invoke_agent`,
`chat`, `execute_tool`) and structured `NETFLOW_EGRESS` stdout logs.
"""

from __future__ import annotations

import json
import os
import socket
import uuid
from contextlib import contextmanager
from typing import Any, Iterator

from opentelemetry import propagate, trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor

_TRACER_PROVIDER: TracerProvider | None = None
_TELEMETRY_ENABLED: bool = False


def is_telemetry_enabled() -> bool:
    """Return True when Cloud Trace OTel export is active."""
    return _TELEMETRY_ENABLED


def format_trace_id(span: trace.Span | None = None) -> str | None:
    """Return the 32-char lowercase hex Cloud Trace ID, or None."""
    target = span if span is not None else trace.get_current_span()
    ctx = target.get_span_context() if target is not None else None
    if ctx is not None and ctx.trace_id:
        return f"{ctx.trace_id:032x}"
    return None


def init_gcp_telemetry(service_name: str) -> trace.Tracer:
    """Initialize OTel tracer for Cloud Run; disabled when DISABLE_CLOUD_TRACE=true."""
    global _TRACER_PROVIDER, _TELEMETRY_ENABLED
    if _TRACER_PROVIDER is not None:
        return trace.get_tracer(service_name)

    role_name = os.getenv("K_SERVICE", service_name).strip() or service_name
    revision = os.getenv("K_REVISION", "local").strip() or "local"
    resource = Resource.create(
        {
            "service.name": role_name,
            "service.version": revision,
            "cloud.platform": "gcp_cloud_run",
            "workload.role": os.getenv("GCP_WORKLOAD_ROLE", service_name),
        }
    )
    provider = TracerProvider(resource=resource)
    disabled = os.getenv("DISABLE_CLOUD_TRACE", "false").lower() == "true"

    if not disabled:
        try:
            from opentelemetry.exporter.cloud_trace import CloudTraceSpanExporter
            from opentelemetry.propagators.cloud_trace_propagator import CloudTraceFormatPropagator

            project_id = (
                os.getenv("GOOGLE_CLOUD_PROJECT", "").strip()
                or os.getenv("GCP_PROJECT_ID", "").strip()
                or None
            )
            exporter = CloudTraceSpanExporter(project_id=project_id)
            provider.add_span_processor(SimpleSpanProcessor(exporter))
            propagate.set_global_textmap(CloudTraceFormatPropagator())
            _TELEMETRY_ENABLED = True
            print(f"[gcp-telemetry] Cloud Trace OTel enabled for {role_name}", flush=True)
        except Exception as exc:
            _TELEMETRY_ENABLED = False
            print(f"[gcp-telemetry] Cloud Trace init warning for {role_name}: {exc}", flush=True)
    else:
        _TELEMETRY_ENABLED = False
        print(f"[gcp-telemetry] Cloud Trace DISABLED for {role_name} (un-instrumented mode)", flush=True)

    trace.set_tracer_provider(provider)
    _TRACER_PROVIDER = provider
    return trace.get_tracer(service_name)


def flush_telemetry() -> None:
    """Force-flush spans to Cloud Trace at the end of a request."""
    if _TRACER_PROVIDER is not None:
        _TRACER_PROVIDER.force_flush(timeout_millis=5000)


@contextmanager
def genai_span(
    tracer: trace.Tracer,
    operation_name: str,
    *,
    span_kind: trace.SpanKind = trace.SpanKind.CLIENT,
    agent_name: str | None = None,
    model: str | None = None,
    provider: str | None = None,
    conversation_id: str | None = None,
    target_peer: str | None = None,
    extra: dict[str, Any] | None = None,
) -> Iterator[trace.Span]:
    """Emit a GenAI semantic span recognized by Cloud Trace & log miners."""
    conv_id = conversation_id or f"conv_{uuid.uuid4().hex[:12]}"
    span_name = f"{operation_name} {agent_name or model or ''}".strip()

    with tracer.start_as_current_span(span_name, kind=span_kind) as span:
        span.set_attribute("gen_ai.operation.name", operation_name)
        span.set_attribute("gen_ai.conversation.id", conv_id)
        if agent_name:
            span.set_attribute("gen_ai.agent.name", agent_name)
        if model:
            span.set_attribute("gen_ai.request.model", model)
            span.set_attribute("gen_ai.response.model", model)
        if provider:
            span.set_attribute("gen_ai.provider.name", provider)
        if target_peer:
            span.set_attribute("peer.service", target_peer)
            span.set_attribute("server.address", target_peer)
        if extra:
            for key, val in extra.items():
                if val is not None:
                    span.set_attribute(
                        key,
                        json.dumps(val) if isinstance(val, (dict, list)) else str(val),
                    )
        yield span


def log_network_egress(
    workload: str,
    target_host: str,
    dst_port: int,
    bytes_tx: int,
    bytes_rx: int,
    status_code: int,
    instrumented: bool = True,
) -> dict[str, Any]:
    """Resolve live peer IP and emit an L4/TLS egress audit record to container stdout."""
    try:
        dst_ip = socket.gethostbyname(target_host)
    except OSError:
        dst_ip = "0.0.0.0"

    record = {
        "event": "NETFLOW_EGRESS",
        "cloud": "gcp",
        "workload": workload,
        "proto": "TCP",
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "tls_sni": target_host,
        "bytes_tx": bytes_tx,
        "bytes_rx": bytes_rx,
        "status_code": status_code,
        "cloud_trace_instrumented": instrumented,
    }
    print(f"NETFLOW_EGRESS {json.dumps(record)}", flush=True)
    return record
