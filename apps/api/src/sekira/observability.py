"""Phase 5 OpenTelemetry tracing and Prometheus metrics.

Tracing is enabled only when ``SEKIRA_OTEL_EXPORTER_OTLP_ENDPOINT`` is set, so
tests and local development pay no exporter cost. Metrics always live in a
process-local Prometheus registry and are exposed by the authenticated
``/metrics`` endpoint. Both surfaces avoid secret-bearing URL/query data.
"""

from __future__ import annotations

from typing import Any, Protocol

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor
from prometheus_client import (
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)

from sekira import __version__


class ObservabilitySettings(Protocol):
    """Settings fields shared by the API and worker."""

    otel_exporter_otlp_endpoint: str
    otel_service_name: str


REGISTRY = CollectorRegistry(auto_describe=True)

HTTP_REQUESTS = Counter(
    "sekira_http_requests_total",
    "HTTP requests handled by the API",
    ("method", "route", "status"),
    registry=REGISTRY,
)
HTTP_DURATION = Histogram(
    "sekira_http_request_duration_seconds",
    "HTTP request duration in seconds",
    ("method", "route"),
    registry=REGISTRY,
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10),
)
AGENT_RUNS = Counter(
    "sekira_agent_runs_total",
    "Agent runs by terminal status",
    ("status",),
    registry=REGISTRY,
)
TOOL_CALLS = Counter(
    "sekira_tool_calls_total",
    "Tool calls by tool and status",
    ("tool", "status"),
    registry=REGISTRY,
)
LLM_CALLS = Counter(
    "sekira_llm_calls_total",
    "LLM provider attempts by model and status",
    ("model", "status"),
    registry=REGISTRY,
)
REPORTS_GENERATED = Counter(
    "sekira_reports_generated_total",
    "Generated reports by format",
    ("format",),
    registry=REGISTRY,
)
AUDIT_CHAIN_VALID = Gauge(
    "sekira_audit_chain_valid",
    "1 when the last audit chain verification passed, 0 otherwise",
    registry=REGISTRY,
)
AUDIT_CHAIN_ROWS = Gauge(
    "sekira_audit_chain_rows",
    "Audit rows checked during the last verification",
    registry=REGISTRY,
)

_TRACER_PROVIDER: TracerProvider | None = None
_TRACER_SIGNATURE: tuple[str, str] | None = None


def record_http_request(*, method: str, route: str, status: int, duration_seconds: float) -> None:
    """Record one completed HTTP request with a bounded route label."""

    HTTP_REQUESTS.labels(method=method, route=route, status=str(status)).inc()
    HTTP_DURATION.labels(method=method, route=route).observe(max(0.0, duration_seconds))


def record_agent_run(status: str) -> None:
    AGENT_RUNS.labels(status=status).inc()


def record_tool_call(tool: str, status: str) -> None:
    TOOL_CALLS.labels(tool=tool[:128] or "unknown", status=status).inc()


def record_llm_call(model: str, status: str) -> None:
    LLM_CALLS.labels(model=model[:128] or "unknown", status=status).inc()


def record_report(format_name: str) -> None:
    REPORTS_GENERATED.labels(format=format_name).inc()


def record_audit_chain(*, valid: bool, rows_checked: int) -> None:
    AUDIT_CHAIN_VALID.set(1 if valid else 0)
    AUDIT_CHAIN_ROWS.set(max(0, rows_checked))


def configure_observability(
    settings: ObservabilitySettings,
    *,
    service_name: str | None = None,
    span_exporter: Any = None,
) -> TracerProvider | None:
    """Configure the OTLP tracer provider once per process/service.

    ``span_exporter`` exists for deterministic tests; production uses the OTLP
    gRPC exporter when an endpoint is configured.
    """

    global _TRACER_PROVIDER, _TRACER_SIGNATURE

    endpoint = settings.otel_exporter_otlp_endpoint.strip()
    if not endpoint and span_exporter is None:
        return _TRACER_PROVIDER
    resolved_service = service_name or settings.otel_service_name
    signature = (resolved_service, endpoint)
    if _TRACER_PROVIDER is not None and signature == _TRACER_SIGNATURE:
        return _TRACER_PROVIDER
    resource = Resource.create({"service.name": resolved_service, "service.version": __version__})
    provider = TracerProvider(resource=resource)
    if span_exporter is not None:
        provider.add_span_processor(SimpleSpanProcessor(span_exporter))
    else:
        from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter

        provider.add_span_processor(
            BatchSpanProcessor(
                OTLPSpanExporter(
                    endpoint=endpoint,
                    insecure=endpoint.startswith("http://"),
                )
            )
        )
    trace.set_tracer_provider(provider)
    _TRACER_PROVIDER = provider
    _TRACER_SIGNATURE = signature
    return provider


def get_tracer(name: str = "sekira") -> trace.Tracer:
    return trace.get_tracer(name)


def shutdown_observability() -> None:
    """Flush and stop the configured tracer provider on process shutdown."""

    global _TRACER_PROVIDER, _TRACER_SIGNATURE
    if _TRACER_PROVIDER is None:
        return
    _TRACER_PROVIDER.shutdown()
    _TRACER_PROVIDER = None
    _TRACER_SIGNATURE = None


def metrics_payload() -> tuple[bytes, str]:
    """Return Prometheus text exposition bytes and its content type."""

    return generate_latest(REGISTRY), "text/plain; version=0.0.4; charset=utf-8"


__all__ = [
    "AUDIT_CHAIN_ROWS",
    "AUDIT_CHAIN_VALID",
    "configure_observability",
    "get_tracer",
    "metrics_payload",
    "record_agent_run",
    "record_audit_chain",
    "record_http_request",
    "record_llm_call",
    "record_report",
    "record_tool_call",
    "shutdown_observability",
]
