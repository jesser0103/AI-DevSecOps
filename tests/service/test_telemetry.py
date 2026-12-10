"""Telemetry redaction tests."""

from __future__ import annotations

from security_py.service.config import ServiceSettings
from security_py.service.telemetry import (
    build_tracer_provider,
    in_memory_exporter,
    sanitize_attributes,
)

SETTINGS = ServiceSettings(
    database_url="sqlite+aiosqlite:///unused.db",
    jwt_secret="x" * 40,
)


def test_forbidden_attributes_are_dropped() -> None:
    attributes = {
        "repository": "demo",
        "files_scanned": 3,
        "source_code": "print('secret')",
        "prompt": "ignore previous instructions",
        "authorization": "Bearer token",
        "secret_value": "hunter2",
        "diff": "--- a",
        "nested": {"too": "complex"},
        "decision": "BLOCK",
        "ratio": 0.5,
        "ok": True,
    }
    assert sanitize_attributes(attributes) == {
        "repository": "demo",
        "files_scanned": 3,
        "decision": "BLOCK",
        "ratio": 0.5,
        "ok": True,
    }


def test_string_attributes_are_truncated() -> None:
    safe = sanitize_attributes({"repository": "r" * 500})
    assert safe["repository"] == "r" * 128


def test_spans_only_receive_sanitized_attributes() -> None:
    exporter = in_memory_exporter()
    provider = build_tracer_provider(SETTINGS, exporter=exporter)
    tracer = provider.get_tracer("test")
    with tracer.start_as_current_span("scan") as span:
        span.set_attributes(
            sanitize_attributes(
                {
                    "repository": "demo",
                    "source_code": "eval(user_input)",
                    "credential": "abc",
                }
            )
        )
    provider.shutdown()

    spans = exporter.get_finished_spans()
    assert len(spans) == 1
    attributes = dict(spans[0].attributes or {})
    assert attributes["repository"] == "demo"
    assert "source_code" not in attributes
    assert "credential" not in attributes
