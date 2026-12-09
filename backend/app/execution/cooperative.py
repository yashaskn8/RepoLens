"""Cooperative lifecycle for thread-owned local scans.

Cancelling an asyncio waiter does not stop a running native thread. Signal
the owner, drain its work before reporting cancellation, and retain the
existing SQL lease fence as the publication authority. Native operations
that do not cooperate still depend on their existing bounds.
"""
from __future__ import annotations

import asyncio
from contextvars import ContextVar
from threading import Event
from collections.abc import Awaitable, Callable
from typing import TypeVar

from app.execution.errors import LeaseLost

_T = TypeVar("_T")
_stop_signal: ContextVar[Event | None] = ContextVar("scan_stop_signal", default=None)


def check_stop_requested() -> None:
    signal = _stop_signal.get()
    if signal is not None and signal.is_set():
        raise LeaseLost("scan attempt was asked to stop")


async def run_owned_scan_thread(factory: Callable[[], Awaitable[_T]]) -> _T:
    signal = Event()

    def run() -> _T:
        token = _stop_signal.set(signal)
        try:
            async def owned():
                check_stop_requested()
                return await factory()
            return asyncio.run(owned())
        finally:
            _stop_signal.reset(token)

    task = asyncio.create_task(asyncio.to_thread(run))
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        signal.set()
        # Repeated cancellation must not detach the owner. Its finally blocks
        # close sessions and workspaces before the dispatcher acknowledges stop.
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                if task.done():
                    break
            except Exception:
                break
        if task.done() and not task.cancelled():
            task.exception()
        raise
