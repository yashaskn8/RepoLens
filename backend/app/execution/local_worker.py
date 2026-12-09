"""Opt-in independent development dispatcher using the canonical durable queue."""

import asyncio

from app.core.config import get_settings
from app.execution.dispatcher import DurableWorkDispatcher


async def run_worker() -> None:
    settings = get_settings()
    if settings.EXECUTION_ROLE != "worker" or settings.is_production:
        raise RuntimeError("Set EXECUTION_ROLE=worker in a development worker terminal.")
    from app.main import app, lifespan
    from app.core.database import engine
    from sqlalchemy import inspect

    if not inspect(engine).has_table("execution_work_items"):
        raise RuntimeError("Apply database migrations before starting the worker.")
    # Reuse the application's runtime initialization and cleanup; no HTTP
    # listener, no additional admission path, no duplicate scan implementation.
    async with lifespan(app):
        task = DurableWorkDispatcher.start()
        if task is None:
            raise RuntimeError("Durable worker dispatcher did not start.")
        await task


def main() -> None:
    try:
        asyncio.run(run_worker())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
