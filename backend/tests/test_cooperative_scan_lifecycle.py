import asyncio
from threading import Event
import pytest

from app.execution.cooperative import check_stop_requested, run_owned_scan_thread


@pytest.mark.asyncio
async def test_owned_scan_thread_drains_before_cancellation_returns():
    started = Event()
    cleaned = Event()

    async def fixture():
        try:
            started.set()
            while True:
                check_stop_requested()
                await asyncio.sleep(0.01)
        finally:
            await asyncio.sleep(0.01)
            cleaned.set()

    task = asyncio.create_task(run_owned_scan_thread(fixture))
    assert await asyncio.to_thread(started.wait, 2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, timeout=2)
    assert cleaned.is_set()
    check_stop_requested()


@pytest.mark.asyncio
async def test_normal_owned_scan_returns_value():
    async def fixture():
        check_stop_requested()
        return 42
    assert await run_owned_scan_thread(fixture) == 42
