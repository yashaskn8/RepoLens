"""Operator commands for LangGraph checkpoint schema initialization."""
from __future__ import annotations

import argparse
import asyncio
import selectors
import sys


def _run_event_loop(coro) -> None:
    if sys.platform == "win32":
        if sys.version_info >= (3, 12):
            asyncio.run(
                coro,
                loop_factory=lambda: asyncio.SelectorEventLoop(selectors.SelectSelector()),
            )
            return
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    asyncio.run(coro)


async def _run(command: str) -> None:
    from app.agents.checkpointer import setup_analysis_checkpointer

    if command != "setup":
        raise ValueError("Unsupported checkpoint command.")
    backend = await setup_analysis_checkpointer()
    print(f"Initialized LangGraph checkpoint schema for backend={backend.value}.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Manage RepoLens LangGraph checkpoint storage.")
    parser.add_argument("command", choices=("setup",))
    args = parser.parse_args()
    try:
        _run_event_loop(_run(args.command))
    except Exception as exc:
        # The migration supervisor reports only this exit code. No database
        # connection string, server message or traceback is emitted.
        if isinstance(exc, ImportError):
            return 10
        if (type(exc).__module__ == "app.agents.checkpointer"
                and type(exc).__name__ == "CheckpointerConfigurationError"):
            return 11
        if isinstance(exc, PermissionError):
            return 12
        if isinstance(exc, OSError):
            return 13
        sqlstate = getattr(exc, "sqlstate", None)
        if sqlstate == "42501":
            return 14
        if sqlstate in {"42P01", "42P07", "42703", "42701"}:
            return 15
        if isinstance(sqlstate, str) and sqlstate.startswith("08"):
            return 16
        return 17
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
