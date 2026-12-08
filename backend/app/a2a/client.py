"""Policy-restricted outbound A2A Client adapter for discovering and delegating to peer agents."""

from __future__ import annotations

import ipaddress
import socket
from typing import Any, Mapping
from urllib.parse import urlparse
from uuid import uuid4

import httpx
from opentelemetry.trace import SpanKind

from a2a import types as a2a_types
from a2a.client import (
    A2ACardResolver,
    AuthInterceptor,
    Client,
    ClientCallContext,
    ClientConfig,
    ClientFactory,
    CredentialService,
)

from app.a2a.observability import a2a_span, record_a2a_client_call
from app.a2a.proto import data_part, dict_to_struct, sanitize_a2a_payload, struct_to_dict, text_part, value_to_python
from app.core.config import Settings, get_settings
from app.security.redaction import redact_secrets


class A2APeerPolicyError(ValueError):
    """Raised when a remote A2A peer URL or response violates security policy."""


class StaticBearerCredentialService(CredentialService):
    """Supplies an explicit per-client bearer credential only to matching scheme requests."""

    def __init__(self, scheme_name: str, bearer_token: str) -> None:
        self._scheme_name = scheme_name
        self._bearer_token = bearer_token

    async def get_credentials(
        self,
        security_scheme_name: str,
        context: ClientCallContext | None,
    ) -> str | None:
        if security_scheme_name == self._scheme_name:
            return self._bearer_token
        return None


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_loopback: bool) -> bool:
    if ip_obj.is_loopback:
        return not allow_loopback
    return bool(
        ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_peer_agent_url(
    url: str,
    *,
    settings: Settings | None = None,
    allow_loopback: bool | None = None,
) -> str:
    """Validate remote peer agent URL against SSRF, credential smuggling, and plaintext production use."""
    cfg = settings or get_settings()
    if not isinstance(url, str) or not url.strip():
        raise A2APeerPolicyError("Peer agent URL must be a non-empty URL.")

    parsed = urlparse(url.strip())
    if (
        not parsed.scheme
        or not parsed.netloc
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise A2APeerPolicyError("Peer agent URL contains invalid authority or credentials.")

    host = parsed.hostname.strip().casefold()
    loopback_permitted = (
        bool(allow_loopback)
        if allow_loopback is not None
        else (cfg.A2A_ALLOW_LOOPBACK_PEERS and not cfg.is_production)
    )
    if parsed.scheme.casefold() != "https":
        if not (parsed.scheme.casefold() == "http" and loopback_permitted and host in {"127.0.0.1", "localhost", "::1"}):
            raise A2APeerPolicyError("Peer agent URL must use HTTPS (HTTP allowed only for explicitly permitted loopback).")

    try:
        ip_literal = ipaddress.ip_address(host)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        if _is_forbidden_ip(ip_literal, allow_loopback=loopback_permitted):
            raise A2APeerPolicyError("Peer agent IP address is blocked by SSRF policy.")
    else:
        try:
            resolved = socket.getaddrinfo(
                host,
                parsed.port or (443 if parsed.scheme == "https" else 80),
                proto=socket.IPPROTO_TCP,
            )
        except OSError:
            resolved = []
        for _family, _socktype, _proto, _canon, sockaddr in resolved:
            candidate_ip = ipaddress.ip_address(sockaddr[0])
            if _is_forbidden_ip(candidate_ip, allow_loopback=loopback_permitted):
                raise A2APeerPolicyError("Resolved peer agent IP address is blocked by SSRF policy.")

    return parsed._replace(fragment="").geturl().rstrip("/")


def sanitize_peer_response_item(
    item: (
        a2a_types.StreamResponse
        | a2a_types.Task
        | a2a_types.Message
        | a2a_types.TaskStatusUpdateEvent
        | a2a_types.TaskArtifactUpdateEvent
        | tuple[a2a_types.Task, Any]
    ),
) -> dict[str, Any]:
    """Normalize any remote Task/Message/StreamResponse into inert, redacted, size-bounded data.

    Remote peer outputs are untrusted external intelligence and are never promoted
    to confirmed RepoLens findings without local deterministic verification.
    """
    if isinstance(item, a2a_types.StreamResponse):
        kind = item.WhichOneof("payload")
        if kind == "task":
            obj: Any = item.task
        elif kind == "message":
            obj = item.message
        elif kind == "status_update":
            obj = item.status_update
        elif kind == "artifact_update":
            obj = item.artifact_update
        else:
            return {"kind": "unknown", "untrusted_external_peer_data": True}
    else:
        obj = item[0] if isinstance(item, tuple) else item

    if isinstance(obj, a2a_types.TaskStatusUpdateEvent):
        status_msg = None
        if obj.status.HasField("message"):
            status_msg = [_extract_part_summary(part) for part in obj.status.message.parts[:20]]
        return sanitize_a2a_payload(
            {
                "kind": "status_update",
                "task_id": obj.task_id,
                "context_id": obj.context_id,
                "state": a2a_types.TaskState.Name(obj.status.state),
                "status_message": status_msg,
                "metadata": struct_to_dict(obj.metadata) if obj.HasField("metadata") else {},
                "untrusted_external_peer_data": True,
            }
        )

    if isinstance(obj, a2a_types.TaskArtifactUpdateEvent):
        art = obj.artifact
        return sanitize_a2a_payload(
            {
                "kind": "artifact_update",
                "task_id": obj.task_id,
                "context_id": obj.context_id,
                "artifact": {
                    "artifact_id": art.artifact_id,
                    "name": redact_secrets(art.name)[:128],
                    "parts": [_extract_part_summary(part) for part in art.parts[:20]],
                },
                "last_chunk": bool(obj.last_chunk),
                "untrusted_external_peer_data": True,
            }
        )

    if isinstance(obj, a2a_types.Task):
        artifacts_data: list[dict[str, Any]] = []
        for art in obj.artifacts[:20]:
            artifacts_data.append(
                {
                    "artifact_id": art.artifact_id,
                    "name": redact_secrets(art.name)[:128],
                    "parts": [_extract_part_summary(part) for part in art.parts[:20]],
                }
            )
        status_msg = None
        if obj.status.HasField("message"):
            status_msg = [_extract_part_summary(part) for part in obj.status.message.parts[:20]]
        return sanitize_a2a_payload(
            {
                "kind": "task",
                "task_id": obj.id,
                "context_id": obj.context_id,
                "state": a2a_types.TaskState.Name(obj.status.state),
                "status_message": status_msg,
                "artifacts": artifacts_data,
                "metadata": struct_to_dict(obj.metadata) if obj.HasField("metadata") else {},
                "untrusted_external_peer_data": True,
            }
        )

    if isinstance(obj, a2a_types.Message):
        return sanitize_a2a_payload(
            {
                "kind": "message",
                "message_id": obj.message_id,
                "context_id": obj.context_id,
                "task_id": obj.task_id,
                "parts": [_extract_part_summary(part) for part in obj.parts[:20]],
                "metadata": struct_to_dict(obj.metadata) if obj.HasField("metadata") else {},
                "untrusted_external_peer_data": True,
            }
        )

    return {"kind": "unknown", "untrusted_external_peer_data": True}


def _extract_part_summary(part: a2a_types.Part) -> dict[str, Any]:
    kind = part.WhichOneof("content")
    if kind == "text":
        return {"text": redact_secrets(part.text)[:16_384]}
    if kind == "data":
        return {"data": sanitize_a2a_payload(value_to_python(part.data))}
    if kind == "url":
        return {"url": redact_secrets(part.url)[:1024], "media_type": part.media_type}
    return {"raw_bytes": len(part.raw) if kind == "raw" else 0, "media_type": part.media_type}


class RepoLensA2AClient:
    """Standards-compliant outbound A2A client built on official a2a-sdk ClientFactory."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        allow_loopback: bool | None = None,
        httpx_client: httpx.AsyncClient | None = None,
        bearer_token: str | None = None,
        scheme_name: str = "bearerAuth",
        preferred_bindings: list[str] | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._allow_loopback = allow_loopback
        self._external_httpx = httpx_client
        self._bearer_token = bearer_token
        self._scheme_name = scheme_name
        self._preferred_bindings = preferred_bindings or ["JSONRPC", "HTTP+JSON"]

    def _build_httpx(self) -> tuple[httpx.AsyncClient, bool]:
        if self._external_httpx is not None:
            return self._external_httpx, False
        client = httpx.AsyncClient(
            timeout=self._settings.A2A_CLIENT_TIMEOUT_SECONDS,
            follow_redirects=False,
        )
        return client, True

    def _interceptors(self) -> list[AuthInterceptor]:
        if not self._bearer_token:
            return []
        return [AuthInterceptor(StaticBearerCredentialService(self._scheme_name, self._bearer_token))]

    def _build_client(self, card: a2a_types.AgentCard, http_client: httpx.AsyncClient, *, streaming: bool = True) -> Client:
        config = ClientConfig(
            streaming=streaming and bool(card.capabilities.streaming),
            httpx_client=http_client,
            supported_protocol_bindings=list(self._preferred_bindings),
            accepted_output_modes=["application/json", "text/plain"],
        )
        return ClientFactory(config).create(card, interceptors=self._interceptors())

    async def discover_agent_card(self, base_url: str) -> a2a_types.AgentCard:
        try:
            validated_url = validate_peer_agent_url(
                base_url, settings=self._settings, allow_loopback=self._allow_loopback
            )
        except A2APeerPolicyError:
            record_a2a_client_call(operation="discover", status="blocked")
            raise

        http_client, owns_http = self._build_httpx()
        with a2a_span("discover", binding="AGENT_CARD", kind=SpanKind.CLIENT):
            try:
                resolver = A2ACardResolver(httpx_client=http_client, base_url=validated_url)
                card = await resolver.get_agent_card()
                for iface in card.supported_interfaces:
                    if iface.url:
                        validate_peer_agent_url(
                            iface.url, settings=self._settings, allow_loopback=self._allow_loopback
                        )
                record_a2a_client_call(operation="discover", status="ok")
                return card
            except A2APeerPolicyError:
                record_a2a_client_call(operation="discover", status="blocked")
                raise
            except httpx.TimeoutException:
                record_a2a_client_call(operation="discover", status="timeout")
                raise
            except Exception:
                record_a2a_client_call(operation="discover", status="error")
                raise
            finally:
                if owns_http:
                    await http_client.aclose()

    async def send_task(
        self,
        base_url: str,
        *,
        text: str | None = None,
        data: Mapping[str, Any] | None = None,
        skill_id: str | None = None,
        metadata: Mapping[str, Any] | None = None,
        streaming: bool = True,
        return_immediately: bool = False,
    ) -> list[dict[str, Any]]:
        """Discover a validated peer agent and execute SendMessage or SendStreamingMessage."""
        card = await self.discover_agent_card(base_url)
        parts: list[a2a_types.Part] = []
        if text:
            parts.append(text_part(text))
        if data is not None:
            payload = dict(data)
            if skill_id and "skill_id" not in payload:
                payload["skill_id"] = skill_id
            parts.append(data_part(payload))
        elif skill_id:
            parts.append(data_part({"skill_id": skill_id}))

        msg_meta = dict(metadata or {})
        if skill_id:
            msg_meta.setdefault("skill_id", skill_id)

        message = a2a_types.Message(
            message_id=str(uuid4()),
            role=a2a_types.Role.ROLE_USER,
            parts=parts,
            metadata=dict_to_struct(msg_meta),
        )
        req_cfg = a2a_types.SendMessageConfiguration(
            accepted_output_modes=["application/json", "text/plain"],
            return_immediately=return_immediately,
        )

        http_client, owns_http = self._build_httpx()
        with a2a_span(
            "send_streaming_message" if streaming else "send_message",
            binding="JSONRPC",
            kind=SpanKind.CLIENT,
            skill_id=skill_id,
        ):
            try:
                client = self._build_client(card, http_client, streaming=streaming)
                request = a2a_types.SendMessageRequest(
                    message=message,
                    configuration=req_cfg,
                )
                results: list[dict[str, Any]] = []
                async for item in client.send_message(request):
                    results.append(sanitize_peer_response_item(item))
                record_a2a_client_call(operation="send_message", status="ok")
                return results
            except httpx.TimeoutException:
                record_a2a_client_call(operation="send_message", status="timeout")
                raise
            except Exception:
                record_a2a_client_call(operation="send_message", status="error")
                raise
            finally:
                if owns_http:
                    await http_client.aclose()

    async def get_task(self, base_url: str, task_id: str) -> dict[str, Any]:
        card = await self.discover_agent_card(base_url)
        http_client, owns_http = self._build_httpx()
        with a2a_span("get_task", binding="JSONRPC", kind=SpanKind.CLIENT, task_id=task_id):
            try:
                client = self._build_client(card, http_client)
                task = await client.get_task(a2a_types.GetTaskRequest(id=task_id))
                record_a2a_client_call(operation="get_task", status="ok")
                return sanitize_peer_response_item(task)
            except Exception:
                record_a2a_client_call(operation="get_task", status="error")
                raise
            finally:
                if owns_http:
                    await http_client.aclose()

    async def list_tasks(self, base_url: str, *, page_size: int = 20) -> list[dict[str, Any]]:
        card = await self.discover_agent_card(base_url)
        http_client, owns_http = self._build_httpx()
        with a2a_span("list_tasks", binding="JSONRPC", kind=SpanKind.CLIENT):
            try:
                client = self._build_client(card, http_client)
                resp = await client.list_tasks(a2a_types.ListTasksRequest(page_size=page_size))
                record_a2a_client_call(operation="list_tasks", status="ok")
                return [sanitize_peer_response_item(task) for task in resp.tasks]
            except Exception:
                record_a2a_client_call(operation="list_tasks", status="error")
                raise
            finally:
                if owns_http:
                    await http_client.aclose()

    async def cancel_task(self, base_url: str, task_id: str) -> dict[str, Any]:
        card = await self.discover_agent_card(base_url)
        http_client, owns_http = self._build_httpx()
        with a2a_span("cancel_task", binding="JSONRPC", kind=SpanKind.CLIENT, task_id=task_id):
            try:
                client = self._build_client(card, http_client)
                task = await client.cancel_task(a2a_types.CancelTaskRequest(id=task_id))
                record_a2a_client_call(operation="cancel_task", status="ok")
                return sanitize_peer_response_item(task)
            except Exception:
                record_a2a_client_call(operation="cancel_task", status="error")
                raise
            finally:
                if owns_http:
                    await http_client.aclose()


__all__ = [
    "A2APeerPolicyError",
    "RepoLensA2AClient",
    "StaticBearerCredentialService",
    "sanitize_peer_response_item",
    "validate_peer_agent_url",
]
