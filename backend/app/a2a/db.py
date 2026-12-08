"""Database session resolution helper supporting production and FastAPI test overrides."""

from __future__ import annotations

from contextlib import contextmanager
import threading
from typing import Any, Callable, Iterator

from sqlalchemy.orm import Session, sessionmaker

from app.api.dependencies import get_db
from app.execution.context import new_execution_session


_OVERRIDE_SESSION_LOCK = threading.RLock()


def resolve_db_override(request_or_context: Any) -> Callable[[], Any] | None:
    """Resolve FastAPI get_db dependency override from a Request or ServerCallContext."""
    app = getattr(request_or_context, "app", None)
    if app is not None:
        overrides = getattr(app, "dependency_overrides", None)
        if isinstance(overrides, dict):
            override = overrides.get(get_db)
            if callable(override):
                return override

    state = getattr(request_or_context, "state", None)
    if isinstance(state, dict):
        override = state.get("_db_override")
        if callable(override):
            return override
    return None


@contextmanager
def open_a2a_db_session(
    *,
    db: Session | None = None,
    db_override: Callable[[], Any] | None = None,
    call_context: Any | None = None,
) -> Iterator[Session]:
    """Yield a SQLAlchemy Session using explicit session, FastAPI override, or execution pool."""
    if db is not None:
        yield db
        return

    override = db_override or resolve_db_override(call_context)
    if override is not None:
        with _OVERRIDE_SESSION_LOCK:
            raw = override()
            test_session: Session | None = None
            try:
                if hasattr(raw, "__next__"):
                    test_session = next(raw)
                elif isinstance(raw, Session):
                    test_session = raw
                if test_session is not None:
                    bind = test_session.get_bind()
                    factory = sessionmaker(
                        autocommit=False,
                        autoflush=False,
                        expire_on_commit=False,
                        bind=bind,
                        join_transaction_mode="create_savepoint",
                    )
                    scoped = factory()
                    try:
                        yield scoped
                    finally:
                        scoped.close()
                    return
            finally:
                if hasattr(raw, "close"):
                    try:
                        raw.close()
                    except Exception:
                        pass

    session = new_execution_session()
    try:
        yield session
    finally:
        session.close()


__all__ = ["open_a2a_db_session", "resolve_db_override"]
