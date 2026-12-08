"""Content-free OpenTelemetry span and metric helpers for RepoLens A2A."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Iterator

from opentelemetry.trace import SpanKind

from app.observability.metrics import record_metric
from app.observability.semantic import digest
from app.observability.tracing import span


_ALLOWED_OPERATIONS = frozenset({
    "send_message",
    "send_streaming_message",
    "get_task",
    "list_tasks",
    "cancel_task",
    "subscribe_to_task",
    "get_extended_card",
    "get_agent_card",
    "discover",
})
_ALLOWED_BINDINGS = frozenset({"JSONRPC", "HTTP+JSON", "AGENT_CARD"})
_ALLOWED_SERVER_STATUSES = frozenset({"ok", "error", "unauthorized", "rejected"})
_ALLOWED_CLIENT_STATUSES = frozenset({"ok", "error", "blocked", "timeout"})


def _norm_operation(operation: str) -> str:
    return operation if operation in _ALLOWED_OPERATIONS else "send_message"


def _norm_binding(binding: str) -> str:
    return binding if binding in _ALLOWED_BINDINGS else "JSONRPC"


@contextmanager
def a2a_span(
    operation: str,
    *,
    binding: str = "JSONRPC",
    kind: SpanKind = SpanKind.SERVER,
    skill_id: str | None = None,
    task_id: str | None = None,
    tenant_id: str | None = None,
) -> Iterator[Any]:
    """Create a strictly content-free span for A2A operations using hashed identifiers."""
    attrs: dict[str, object] = {
        "repolens.a2a.operation": _norm_operation(operation),
        "repolens.a2a.method": _norm_binding(binding),
    }
    if skill_id:
        attrs["repolens.a2a.name"] = skill_id[:64]
    if task_id:
        attrs["repolens.a2a.digest"] = digest(task_id)[:16]
    if tenant_id:
        attrs["repolens.a2a.id"] = digest(tenant_id)[:16]
    with span(f"repolens.a2a.{_norm_operation(operation)}", kind=kind, attributes=attrs) as active:
        yield active


def record_a2a_server_request(
    *,
    operation: str,
    binding: str,
    status: str,
    duration_seconds: float,
) -> None:
    norm_op = _norm_operation(operation)
    norm_binding = _norm_binding(binding)
    norm_status = status if status in _ALLOWED_SERVER_STATUSES else "error"
    record_metric(
        "repolens.a2a.requests",
        1,
        attributes={
            "repolens.a2a.binding": norm_binding,
            "repolens.a2a.operation": norm_op,
            "repolens.a2a.status": norm_status,
        },
    )
    record_metric(
        "repolens.a2a.request.duration",
        max(0.0, float(duration_seconds)),
        attributes={"repolens.a2a.operation": norm_op},
    )


def record_a2a_client_call(*, operation: str, status: str) -> None:
    norm_op = _norm_operation(operation)
    norm_status = status if status in _ALLOWED_CLIENT_STATUSES else "error"
    record_metric(
        "repolens.a2a.client.calls",
        1,
        attributes={
            "repolens.a2a.operation": norm_op,
            "repolens.a2a.status": norm_status,
        },
    )


__all__ = ["a2a_span", "record_a2a_client_call", "record_a2a_server_request"]
