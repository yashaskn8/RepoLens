"""FastAPI route registration and request handler wiring for RepoLens A2A endpoints."""

from __future__ import annotations

import hashlib
import json
import time

from fastapi import APIRouter, FastAPI, Request, Response
from fastapi.responses import JSONResponse
from google.protobuf.json_format import MessageToDict
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.routing import Mount, Route

from a2a import types as a2a_types
from a2a.server.context import ServerCallContext
from a2a.server.request_handlers import DefaultRequestHandlerV2
from a2a.server.routes import add_a2a_routes_to_fastapi, create_jsonrpc_routes, create_rest_routes
from a2a.utils.constants import AGENT_CARD_WELL_KNOWN_PATH

from app.a2a.auth import RepoLensCallContextBuilder, authenticate_a2a_request, current_user_from_call_context
from app.a2a.card import build_repolens_agent_card
from app.a2a.executor import RepoLensAgentExecutor
from app.a2a.observability import record_a2a_server_request
from app.a2a.task_store import RepoLensA2ATaskStore
from app.core.config import Settings, get_settings


class RepoLensA2ARequestHandler(DefaultRequestHandlerV2):
    """DefaultRequestHandlerV2 adding tenant-safe extended cards and domain cancellation hooks."""

    async def on_cancel_task(
        self,
        params: a2a_types.CancelTaskRequest,
        context: ServerCallContext,
    ) -> a2a_types.Task | None:
        task = await super().on_cancel_task(params, context)
        current_user = current_user_from_call_context(context)
        RepoLensAgentExecutor._cancel_linked_work_item(
            task_id=params.id,
            tenant_id=current_user.id,
            actor_id=current_user.id,
            call_context=context,
        )
        return task


def _agent_card_etag(card_dict: dict) -> str:
    canonical = json.dumps(card_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f'"{hashlib.sha256(canonical).hexdigest()[:32]}"'


def _wrap_authenticated_endpoint(endpoint):
    async def _guarded(request: Request):
        started = time.perf_counter()
        try:
            auth_pair = authenticate_a2a_request(request)
            request.state._a2a_auth = auth_pair
        except StarletteHTTPException as exc:
            record_a2a_server_request(
                operation="get_task" if request.method == "GET" else "send_message",
                binding="HTTP+JSON" if request.url.path.count("/") > 3 else "JSONRPC",
                status="unauthorized",
                duration_seconds=time.perf_counter() - started,
            )
            detail = exc.detail if isinstance(exc.detail, dict) else {"message": str(exc.detail)}
            return JSONResponse(
                status_code=exc.status_code,
                content={"detail": detail},
                headers=dict(exc.headers or {}),
            )
        return await endpoint(request)

    return _guarded


def _protect_routes(routes: list) -> list:
    protected = []
    for route in routes:
        if isinstance(route, Route):
            protected.append(
                Route(
                    path=route.path,
                    endpoint=_wrap_authenticated_endpoint(route.endpoint),
                    methods=sorted(m for m in (route.methods or []) if m != "HEAD") or None,
                    name=route.name,
                )
            )
        else:
            protected.append(route)
    return protected


async def _extended_card_modifier(
    card: a2a_types.AgentCard,
    context: ServerCallContext,
) -> a2a_types.AgentCard:
    current_user = current_user_from_call_context(context)
    base_url = card.provider.url if card.HasField("provider") else "http://127.0.0.1:8000"
    return build_repolens_agent_card(
        base_url,
        include_extended_details=True,
        tenant_id=current_user.id,
    )


def mount_a2a_routes(app: FastAPI, *, settings: Settings | None = None) -> None:
    """Mount A2A well-known discovery, JSON-RPC 2.0, and HTTP+JSON REST routes onto FastAPI."""
    cfg = settings or get_settings()
    if not cfg.A2A_ENABLED:
        return

    api_prefix = "/" + cfg.API_V1_STR.strip("/")
    a2a_prefix = f"{api_prefix}/a2a"
    context_builder = RepoLensCallContextBuilder()
    task_store = RepoLensA2ATaskStore()
    executor = RepoLensAgentExecutor()
    static_card = build_repolens_agent_card("http://127.0.0.1:8000", settings=cfg)
    extended_card = build_repolens_agent_card(
        "http://127.0.0.1:8000",
        settings=cfg,
        include_extended_details=True,
    )

    request_handler = RepoLensA2ARequestHandler(
        agent_executor=executor,
        task_store=task_store,
        agent_card=static_card,
        extended_agent_card=extended_card,
        extended_card_modifier=_extended_card_modifier,
    )

    async def get_public_agent_card(request: Request) -> Response:
        started = time.perf_counter()
        card = build_repolens_agent_card(str(request.base_url), settings=cfg)
        card_dict = MessageToDict(card)
        etag = _agent_card_etag(card_dict)
        headers = {
            "ETag": etag,
            "Cache-Control": "public, max-age=300",
        }
        if_none_match = request.headers.get("if-none-match", "")
        if etag in {tag.strip() for tag in if_none_match.split(",") if tag.strip()}:
            record_a2a_server_request(
                operation="get_agent_card",
                binding="AGENT_CARD",
                status="ok",
                duration_seconds=time.perf_counter() - started,
            )
            return Response(status_code=304, headers=headers)
        record_a2a_server_request(
            operation="get_agent_card",
            binding="AGENT_CARD",
            status="ok",
            duration_seconds=time.perf_counter() - started,
        )
        return JSONResponse(card_dict, headers=headers)

    agent_card_routes = [
        Route(
            path=AGENT_CARD_WELL_KNOWN_PATH,
            endpoint=get_public_agent_card,
            methods=["GET"],
        )
    ]

    jsonrpc_routes = _protect_routes(
        create_jsonrpc_routes(
            request_handler=request_handler,
            rpc_url=a2a_prefix,
            context_builder=context_builder,
            enable_v0_3_compat=cfg.A2A_V03_COMPAT_ENABLED,
        )
    )

    raw_rest_routes = create_rest_routes(
        request_handler=request_handler,
        context_builder=context_builder,
        enable_v0_3_compat=cfg.A2A_V03_COMPAT_ENABLED,
        path_prefix=a2a_prefix,
    )
    # Remove SDK's root `Mount('/{tenant}', ...)` which collides with FastAPI root paths.
    # Base REST endpoints live at /api/v1/a2a/...; tenant-scoped REST paths live at /api/v1/a2a/{tenant}/...
    filtered_rest_routes = _protect_routes(
        [route for route in raw_rest_routes if not (isinstance(route, Mount) and route.path == "/{tenant}")]
    )
    tenant_router = APIRouter()
    tenant_router.routes.extend(
        create_rest_routes(
            request_handler=request_handler,
            context_builder=context_builder,
            enable_v0_3_compat=cfg.A2A_V03_COMPAT_ENABLED,
            path_prefix="",
        )
    )
    # Keep only leaf Route definitions for the explicit /{tenant} prefix mount.
    tenant_leaf_routes = _protect_routes(
        [route for route in tenant_router.routes if isinstance(route, Route)]
    )

    add_a2a_routes_to_fastapi(
        app,
        agent_card_routes=agent_card_routes,
        jsonrpc_routes=jsonrpc_routes,
        rest_routes=filtered_rest_routes,
    )
    app.routes.append(Mount(path=f"{a2a_prefix}/{{tenant}}", routes=tenant_leaf_routes))
    app.state.a2a_request_handler = request_handler
    app.state.a2a_task_store = task_store


__all__ = ["RepoLensA2ARequestHandler", "mount_a2a_routes"]
