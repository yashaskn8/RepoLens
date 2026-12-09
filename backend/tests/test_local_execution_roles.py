"""Local API-only mode must never claim durable work on submission."""

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from app.core.config import Settings
from app.execution.dispatcher import DurableWorkDispatcher


@pytest.mark.asyncio
async def test_api_only_does_not_start_dispatcher_or_claim_on_nudge(monkeypatch):
    monkeypatch.setattr("app.execution.dispatcher.get_settings",
                        lambda: SimpleNamespace(EXECUTION_ROLE="api"))
    with patch.object(DurableWorkDispatcher, "_dispatch_loop") as loop:
        assert DurableWorkDispatcher.start() is None
        assert DurableWorkDispatcher.nudge() is None
        loop.assert_not_called()


def test_split_local_roles_require_persistent_database():
    with pytest.raises(ValueError, match="persistent database"):
        Settings(_env_file=None, ENVIRONMENT="development",
                 EXECUTION_ROLE="api", DATABASE_URL="sqlite:///:memory:")
    assert Settings(_env_file=None, ENVIRONMENT="development",
                    EXECUTION_ROLE="worker", DATABASE_URL="sqlite:///./worker.db").EXECUTION_ROLE == "worker"
