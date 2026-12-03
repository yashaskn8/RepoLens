"""Content-free tracing and durable propagation contract tests."""

from __future__ import annotations

import pytest

from app.observability.semantic import safe_attributes
from app.observability import tracing
from app.observability.tracing import (
    configure_tracing,
    extract_trace_context,
    shutdown_tracing,
    span,
)


def test_malformed_w3c_context_fails_closed() -> None:
    assert extract_trace_context({"traceparent": "not-a-trace"}) == {}
    valid = "00-" + "a" * 32 + "-" + "b" * 16 + "-01"
    assert extract_trace_context({"traceparent": valid, "tracestate": "x" * 800}) == {"traceparent": valid}
    assert extract_trace_context({"traceparent": "00-" + "0" * 32 + "-" + "b" * 16 + "-01"}) == {}
    assert extract_trace_context({"traceparent": valid, "tracestate": "vendor=value"}) == {
        "traceparent": valid,
        "tracestate": "vendor=value",
    }
    assert extract_trace_context({"traceparent": valid, "tracestate": "vendor=value, other=ok"}) == {
        "traceparent": valid,
        "tracestate": "vendor=value,other=ok",
    }


def test_attributes_drop_content_and_redact_secrets() -> None:
    attrs = safe_attributes({
        "prompt": "private source",
        "raw_result": {"secret": "value"},
        "gen_ai.usage.input_tokens": 12,
        "error.type": "Bearer abcdefghijklmnop",
        "gen_ai.provider.name": "gemini",
        "unexpected": "repository source must not be attached",
    })
    assert "prompt" not in attrs
    assert "raw_result" not in attrs
    assert attrs["gen_ai.usage.input_tokens"] == 12
    assert "Bearer" not in attrs["error.type"] or "[REDACTED]" in attrs["error.type"]
    assert attrs["gen_ai.provider.name"] == "gemini"
    assert "unexpected" not in attrs


@pytest.fixture
def sdk_exporter(monkeypatch: pytest.MonkeyPatch):
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(tracing, "_configured", True)
    monkeypatch.setattr(tracing, "_enabled", True)
    monkeypatch.setattr(tracing, "_provider", provider)
    monkeypatch.setattr(tracing, "_tracer", provider.get_tracer("repolens-test", "1"))
    yield exporter
    provider.shutdown()


def test_real_sdk_exports_content_free_standard_spans(sdk_exporter) -> None:
    from opentelemetry.trace import SpanKind

    with span(
        "chat",
        kind=SpanKind.CLIENT,
        attributes={
            "gen_ai.operation.name": "chat",
            "gen_ai.provider.name": "test-provider",
            "gen_ai.request.model": "test-model",
            "repolens.prompt.version": "observability-test/1",
            "gen_ai.usage.input_tokens": 10,
            "repolens.test.digest": "abc",
            "repolens.test.prompt": "must not export",
        },
    ) as current:
        current.set_attribute("repolens.test.output_tokens", 4)
        current.set_attribute("repolens.test.source", "must not export")
    spans = sdk_exporter.get_finished_spans()
    assert len(spans) == 1
    exported = spans[0]
    assert exported.kind is SpanKind.CLIENT
    assert exported.attributes["gen_ai.operation.name"] == "chat"
    assert exported.attributes["gen_ai.provider.name"] == "test-provider"
    assert exported.attributes["repolens.prompt.version"] == "observability-test/1"
    assert exported.attributes["gen_ai.usage.input_tokens"] == 10
    assert exported.attributes["repolens.test.output_tokens"] == 4
    assert "repolens.test.prompt" not in exported.attributes
    assert "repolens.test.source" not in exported.attributes


def test_real_sdk_parent_context_round_trip(sdk_exporter) -> None:
    with span("parent"):
        parent_headers = tracing.current_trace_headers()
    assert parent_headers["traceparent"].startswith("00-")
    with span("child", parent_headers=parent_headers):
        pass
    spans = {item.name: item for item in sdk_exporter.get_finished_spans()}
    assert spans["child"].context.trace_id == spans["parent"].context.trace_id
    assert spans["child"].parent.span_id == int(parent_headers["traceparent"].split("-")[2], 16)


def test_rejected_tool_request_does_not_emit_execution_span(sdk_exporter) -> None:
    from app.agent_tools.registry import AgentToolRegistry

    registry = AgentToolRegistry.__new__(AgentToolRegistry)
    registry._specs = {}
    result = registry.invoke("run_shell", {})
    assert result.errors[0].code == "UNKNOWN_TOOL"
    assert sdk_exporter.get_finished_spans() == ()


def test_tracing_exports_before_and_after_restart(caplog, monkeypatch) -> None:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread
    from types import SimpleNamespace

    from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest

    received = []

    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            received.append((self.path, ExportTraceServiceRequest.FromString(body)))
            self.send_response(200)
            self.send_header("Content-Type", "application/x-protobuf")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_args):
            pass

    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT", "2")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_TRACES_COMPRESSION", "none")
    shutdown_tracing()
    with ThreadingHTTPServer(("127.0.0.1", 0), Receiver) as receiver:
        thread = Thread(target=receiver.serve_forever, daemon=True)
        thread.start()
        try:
            settings = SimpleNamespace(
                OTEL_ENABLED=True,
                OTEL_SERVICE_NAME="repolens-test",
                OTEL_SAMPLE_RATIO=1.0,
                OTEL_EXPORTER_OTLP_ENDPOINT=f"http://127.0.0.1:{receiver.server_port}/v1/traces",
                OTEL_EXPORTER_OTLP_HEADERS="x-repolens-test=synthetic",
            )
            for name in ("before-restart", "after-restart"):
                assert configure_tracing(settings)
                with span(name, attributes={"prompt": "synthetic content"}):
                    pass
                shutdown_tracing()
        finally:
            shutdown_tracing()
            receiver.shutdown()
            thread.join(timeout=2)

    assert all(path == "/v1/traces" for path, _ in received)
    spans = [
        item
        for _, request in received
        for resource in request.resource_spans
        for scope in resource.scope_spans
        for item in scope.spans
    ]
    assert [item.name for item in spans] == ["before-restart", "after-restart"]
    assert all("prompt" not in {attribute.key for attribute in item.attributes} for item in spans)
    assert "Overriding of current TracerProvider is not allowed" not in caplog.text


def test_disabled_tracing_is_idempotent_and_non_failing() -> None:
    shutdown_tracing()
    settings = type("Settings", (), {"OTEL_ENABLED": False})()
    assert configure_tracing(settings) is False
    assert configure_tracing(settings) is False
    with span("test", attributes={"prompt": "must not be recorded"}):
        pass
    shutdown_tracing()


def test_http_duration_uses_standard_seconds_histogram(monkeypatch) -> None:
    from types import SimpleNamespace

    from opentelemetry.sdk.metrics.export import InMemoryMetricReader
    from app.observability import metrics

    reader = InMemoryMetricReader()
    # Exercise the real SDK and application provider configuration, but keep
    # this regression independent of any external Collector or network.
    monkeypatch.setattr(
        "opentelemetry.sdk.metrics.export.PeriodicExportingMetricReader",
        lambda _exporter: reader,
    )
    monkeypatch.setattr(
        "opentelemetry.exporter.otlp.proto.http.metric_exporter.OTLPMetricExporter",
        lambda **_kwargs: object(),
    )
    settings = SimpleNamespace(
        OTEL_ENABLED=True,
        OTEL_METRICS_ENABLED=True,
        OTEL_EXPORTER_OTLP_METRICS_ENDPOINT="http://127.0.0.1:4318/v1/metrics",
        OTEL_SERVICE_NAME="repolens-test",
    )
    metrics.shutdown_metrics()
    try:
        assert metrics.configure_metrics(settings)
        name = "http.server.request.duration"
        dimensions = {"http.request.method": "GET", "http.response.status_class": "2xx"}
        assert metrics.record_metric(name, 0.004, dimensions)
        assert metrics.record_metric(name, 0.008, dimensions)
        data = reader.get_metrics_data()
        assert data is not None
        histogram = next(
            metric
            for resource in data.resource_metrics
            for scope in resource.scope_metrics
            for metric in scope.metrics
            if metric.name == name
        )
        point = histogram.data.data_points[0]
        assert histogram.unit == "s"
        assert tuple(point.explicit_bounds) == metrics.HTTP_DURATION_BUCKETS_SECONDS
        assert point.explicit_bounds[:2] == (0.005, 0.01)
        assert point.bucket_counts[:2] == (1, 1)
        assert point.count == 2
        assert point.sum == pytest.approx(0.012)
    finally:
        metrics.shutdown_metrics()


@pytest.mark.parametrize(
    ("explicit", "fallback", "expected"),
    [
        ("", "http://127.0.0.1:4318/v1/traces", "http://127.0.0.1:4318/v1/metrics"),
        ("", "https://collector.invalid/prefix/?test=1", "https://collector.invalid/prefix/v1/metrics?test=1"),
        ("", "https://collector.invalid/prefix/v1/metrics", "https://collector.invalid/prefix/v1/metrics"),
        ("https://collector.invalid/custom", "http://127.0.0.1:4318/v1/traces", "https://collector.invalid/custom"),
    ],
)
def test_metrics_resolve_signal_endpoint_with_bounded_exporter_timeout(monkeypatch, explicit, fallback, expected):
    from types import SimpleNamespace
    from unittest.mock import Mock

    from app.observability import metrics
    from opentelemetry.sdk.metrics.export import InMemoryMetricReader

    exporter = Mock()
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "")
    monkeypatch.setattr("opentelemetry.exporter.otlp.proto.http.metric_exporter.OTLPMetricExporter", exporter)
    monkeypatch.setattr("opentelemetry.sdk.metrics.export.PeriodicExportingMetricReader", lambda _: InMemoryMetricReader())
    settings = SimpleNamespace(
        OTEL_ENABLED=True, OTEL_METRICS_ENABLED=True,
        OTEL_EXPORTER_OTLP_METRICS_ENDPOINT=explicit, OTEL_EXPORTER_OTLP_ENDPOINT=fallback,
    )
    metrics.shutdown_metrics()
    try:
        assert metrics.configure_metrics(settings)
        assert exporter.call_args.kwargs["endpoint"] == expected
        assert exporter.call_args.kwargs["timeout"] == 10.0
    finally:
        metrics.shutdown_metrics()


def test_operational_metric_catalog_uses_only_bounded_attributes():
    from app.observability.metrics import METRIC_CATALOG

    attributes = {
        "dependency.health": {"name": "redis", "state": "healthy"},
        "dependency.duration": {"name": "postgres"},
        "acquisition.events": {"outcome": "policy_blocked"},
        "scanner.events": {"outcome": "timed_out"},
    }
    for metric, values in attributes.items():
        component, _ = metric.split(".")
        schema = METRIC_CATALOG[f"repolens.{metric}"].allowed_attributes
        assert set(schema) == {f"repolens.{component}.{name}" for name in values}
        for name, value in values.items():
            domain = schema[f"repolens.{component}.{name}"]
            assert value in domain
            assert "private-tenant-or-repository" not in domain
