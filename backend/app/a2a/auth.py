"""Authentication and strict tenant context binding for RepoLens A2A endpoints."""

from __future__ import annotations

from fastapi import Request
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from a2a.auth.user import User
from a2a.extensions.common import HTTP_EXTENSION_HEADER, get_requested_extensions
from a2a.server.context import ServerCallContext
from a2a.server.routes.common import ServerCallContextBuilder

from app.a2a.db import open_a2a_db_session, resolve_db_override
from app.api.dependencies import verify_csrf
from app.core.config import Settings, get_settings
from app.observability.tracing import extract_trace_context
from app.schemas.auth import CurrentUser
from app.services.auth_service import AuthError, AuthService


_MAX_BEARER_TOKEN_CHARS = 512
_SAFE_MUTATION_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_STRIPPED_STATE_HEADERS = frozenset({"authorization", "cookie", "x-csrf-token"})


class RepoLensA2AUser(User):
    """Authenticated A2A caller identity backed by RepoLens CurrentUser."""

    def __init__(self, current_user: CurrentUser) -> None:
        self.current_user = current_user

    @property
    def is_authenticated(self) -> bool:
        return True

    @property
    def user_name(self) -> str:
        return self.current_user.id


def extract_bearer_token(request: Request) -> str | None:
    """Parse an Authorization: Bearer <token> header strictly when present."""
    raw = request.headers.get("authorization")
    if raw is None:
        return None
    scheme, _, token = raw.strip().partition(" ")
    token = token.strip()
    if (
        scheme.casefold() != "bearer"
        or not token
        or len(token) > _MAX_BEARER_TOKEN_CHARS
        or any(ch.isspace() for ch in token)
    ):
        raise StarletteHTTPException(
            status_code=401,
            detail={
                "error_code": "INVALID_BEARER_TOKEN",
                "message": "Invalid Bearer authorization header",
            },
            headers={"WWW-Authenticate": "Bearer"},
        )
    return token


def authenticate_a2a_request(
    request: Request,
    *,
    db: Session | None = None,
    settings: Settings | None = None,
) -> tuple[CurrentUser, str]:
    """Authenticate an incoming A2A request via Bearer token or CSRF-protected cookie session."""
    cached = getattr(getattr(request, "state", None), "_a2a_auth", None)
    if cached is not None and db is None:
        return cached
    cfg = settings or get_settings()
    override = resolve_db_override(request)
    with open_a2a_db_session(db=db, db_override=override) as session_db:
        bearer_token = extract_bearer_token(request)
        if bearer_token is not None:
            try:
                user, session = AuthService(session_db, cfg).validate_session(bearer_token)
            except AuthError as exc:
                raise StarletteHTTPException(
                    status_code=401,
                    detail={"error_code": exc.error_code, "message": exc.message},
                    headers={"WWW-Authenticate": "Bearer"},
                ) from None
            return (
                CurrentUser(
                    id=user.id,
                    email=user.email,
                    role=user.role,
                    is_active=user.is_active,
                    session_id=session.id,
                ),
                "bearer",
            )

        raw_cookie = request.cookies.get(cfg.AUTH_COOKIE_NAME)
        if raw_cookie:
            if request.method.upper() in _SAFE_MUTATION_METHODS:
                verify_csrf(request=request, db=session_db, settings=cfg)
            try:
                user, session = AuthService(session_db, cfg).validate_session(raw_cookie)
            except AuthError as exc:
                raise StarletteHTTPException(
                    status_code=401,
                    detail={"error_code": exc.error_code, "message": exc.message},
                    headers={"WWW-Authenticate": "Bearer"},
                ) from None
            return (
                CurrentUser(
                    id=user.id,
                    email=user.email,
                    role=user.role,
                    is_active=user.is_active,
                    session_id=session.id,
                ),
                "cookie",
            )

        raise StarletteHTTPException(
            status_code=401,
            detail={"error_code": "AUTH_REQUIRED", "message": "Authentication required"},
            headers={"WWW-Authenticate": "Bearer"},
        )


class RepoLensCallContextBuilder(ServerCallContextBuilder):
    """Build tenant-bound ServerCallContext from authenticated RepoLens requests."""

    def build(self, request: Request) -> ServerCallContext:
        current_user, auth_method = authenticate_a2a_request(request)
        try:
            request.state._a2a_auth = (current_user, auth_method)
        except AttributeError:
            pass
        sanitized_headers = {
            k.lower(): v
            for k, v in request.headers.items()
            if k.lower() not in _STRIPPED_STATE_HEADERS
        }
        trace_context = extract_trace_context(request.headers)
        state = {
            "headers": sanitized_headers,
            "auth_method": auth_method,
            "user_role": current_user.role,
            "session_id": current_user.session_id,
            "request_id": getattr(getattr(request, "state", None), "request_id", None),
            "trace_context": trace_context,
        }
        db_override = resolve_db_override(request)
        if db_override is not None:
            state["_db_override"] = db_override
        return ServerCallContext(
            user=RepoLensA2AUser(current_user),
            tenant=current_user.id,
            state=state,
            requested_extensions=get_requested_extensions(
                request.headers.getlist(HTTP_EXTENSION_HEADER)
            ),
        )


def current_user_from_call_context(context: ServerCallContext | None) -> CurrentUser:
    """Extract authenticated CurrentUser or fail closed with 401."""
    user = getattr(context, "user", None)
    if isinstance(user, RepoLensA2AUser):
        return user.current_user
    raise StarletteHTTPException(
        status_code=401,
        detail={"error_code": "AUTH_REQUIRED", "message": "Authenticated user required"},
        headers={"WWW-Authenticate": "Bearer"},
    )


__all__ = [
    "RepoLensA2AUser",
    "RepoLensCallContextBuilder",
    "authenticate_a2a_request",
    "current_user_from_call_context",
    "extract_bearer_token",
]
