"""
OpenTelemetry GenAI & Network Egress Telemetry Helper.

Configures Application Insights tracing using official OpenTelemetry GenAI
semantic conventions (gen_ai.operation.name, gen_ai.agent.name, gen_ai.tool.name)
when APPLICATIONINSIGHTS_CONNECTION_STRING is present and DISABLE_APP_INSIGHTS
is false. Also emits structured NETFLOW_EGRESS socket logs for L4/TLS visibility.
"""

from __future__ import annotations

import json
import os
import socket
import uuid
from contextlib import contextmanager
from typing import Any, Iterator

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor

_TRACER_PROVIDER: TracerProvider | None = None
_TELEMETRY_ENABLED: bool = False


def is_telemetry_enabled() -> bool:
    """Return True when Azure Monitor OTel export is active."""
    return _TELEMETRY_ENABLED


def format_trace_id(span: trace.Span | None = None) -> str | None:
    """Return the 32-char lowercase hex trace_id (App Insights OperationId), or None."""
    target = span if span is not None else trace.get_current_span()
    ctx = target.get_span_context() if target is not None else None
    if ctx is not None and ctx.trace_id:
        return f"{ctx.trace_id:032x}"
    return None


def init_telemetry(service_name: str) -> trace.Tracer:
    """Initialize OTel tracer; intentionally disabled if DISABLE_APP_INSIGHTS=true."""
    global _TRACER_PROVIDER, _TELEMETRY_ENABLED
    if _TRACER_PROVIDER is not None:
        return trace.get_tracer(service_name)

    role_name = os.getenv("APP_ROLE_NAME", service_name).strip() or service_name
    resource = Resource.create(
        {
            "service.name": role_name,
            "cloud.role.name": role_name,
            "workload.role": os.getenv("WORKLOAD_ROLE", service_name),
        }
    )
    provider = TracerProvider(resource=resource)

    conn_str = os.getenv("APPLICATIONINSIGHTS_CONNECTION_STRING", "").strip()
    disabled = os.getenv("DISABLE_APP_INSIGHTS", "false").lower() == "true"

    if conn_str and not disabled:
        from azure.monitor.opentelemetry.exporter import AzureMonitorTraceExporter

        exporter = AzureMonitorTraceExporter(connection_string=conn_str)
        # SimpleSpanProcessor exports immediately before scale-to-zero containers sleep.
        provider.add_span_processor(SimpleSpanProcessor(exporter))
        _TELEMETRY_ENABLED = True
        print(f"[telemetry] App Insights OTel enabled for {role_name}", flush=True)
    else:
        _TELEMETRY_ENABLED = False
        print(
            f"[telemetry] App Insights DISABLED for {role_name} (un-instrumented mode)",
            flush=True,
        )

    trace.set_tracer_provider(provider)
    _TRACER_PROVIDER = provider
    return trace.get_tracer(service_name)


def flush_telemetry() -> None:
    """Force-flush spans to Azure Monitor at the end of a request."""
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
    """Emit a GenAI semantic span recognized by Azure Application Insights & KQL miners."""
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
        "workload": workload,
        "proto": "TCP",
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "tls_sni": target_host,
        "bytes_tx": bytes_tx,
        "bytes_rx": bytes_rx,
        "status_code": status_code,
        "app_insights_instrumented": instrumented,
    }
    print(f"NETFLOW_EGRESS {json.dumps(record)}", flush=True)
    return record
