"""OpenTelemetry setup with strict redaction.

Telemetry may carry identifiers, counts, durations, and decisions. It must never
carry source code, diffs, secrets, prompts, model responses, or credentials.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SpanExporter
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from .config import ServiceSettings

# Any attribute whose name contains one of these markers is dropped.
FORBIDDEN_MARKERS = (
    "authorization",
    "code",
    "content",
    "cookie",
    "credential",
    "diff",
    "password",
    "prompt",
    "response",
    "secret",
    "source",
    "token",
)

_MAX_STRING_LENGTH = 128


def sanitize_attributes(attributes: Mapping[str, Any]) -> dict[str, str | bool | int | float]:
    """Return only safe scalar attributes, dropping sensitive names and values."""
    safe: dict[str, str | bool | int | float] = {}
    for key, value in attributes.items():
        lowered = key.lower()
        if any(marker in lowered for marker in FORBIDDEN_MARKERS):
            continue
        if isinstance(value, str):
            safe[key] = value[:_MAX_STRING_LENGTH]
        elif isinstance(value, bool | int | float):
            safe[key] = value
    return safe


def build_tracer_provider(
    settings: ServiceSettings,
    *,
    exporter: SpanExporter | None = None,
) -> TracerProvider:
    """Create a tracer provider, using OTLP when an endpoint is configured."""
    provider = TracerProvider(
        resource=Resource.create({"service.name": settings.otel_service_name})
    )
    chosen = exporter
    if chosen is None and settings.otel_exporter_endpoint:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

        chosen = OTLPSpanExporter(endpoint=settings.otel_exporter_endpoint)
    if chosen is not None:
        provider.add_span_processor(BatchSpanProcessor(chosen))
    return provider


def configure_telemetry(settings: ServiceSettings) -> TracerProvider | None:
    """Install a global tracer provider when telemetry is enabled."""
    if not settings.otel_enabled:
        return None
    provider = build_tracer_provider(settings)
    trace.set_tracer_provider(provider)
    return provider


def in_memory_exporter() -> InMemorySpanExporter:
    """Create an in-memory exporter for tests and local diagnostics."""
    return InMemorySpanExporter()
