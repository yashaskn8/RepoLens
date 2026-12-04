"""Bounded source-only reachability and model-free defaults."""
import ast
from unittest.mock import Mock

import pytest

from app.analysis.python_correctness import python_correctness_findings
from app.core.config import get_settings
from app.embeddings.adapter import LocalEmbeddingAdapter
from app.indexing.schemas import EmbeddingRequest


@pytest.mark.parametrize("body", [
    "if flag:\n        return\n        time.sleep(1)",
    "while False:\n        time.sleep(1)",
    "for _ in values:\n        break\n        time.sleep(1)",
    "try:\n        return\n        time.sleep(1)\n    finally:\n        pass",
])
def test_unreachable_nested_sleep_is_not_reported(body):
    source = "import time\nasync def f(flag, values):\n    " + body + "\n"
    assert not any(f.rule_id == "ASYNC_BLOCKING_CALL"
                   for f in python_correctness_findings("module.py", ast.parse(source)))


@pytest.mark.parametrize("body", [
    "if flag:\n        time.sleep(1)",
    "while False:\n        pass\n    else:\n        time.sleep(1)",
    "try:\n        return\n    finally:\n        time.sleep(1)",
])
def test_reachable_nested_sleep_is_still_reported(body):
    source = "import time\nasync def f(flag):\n    " + body + "\n"
    assert any(f.rule_id == "ASYNC_BLOCKING_CALL"
               for f in python_correctness_findings("module.py", ast.parse(source)))


@pytest.mark.asyncio
async def test_local_embedding_adapter_blocks_injected_service(monkeypatch):
    monkeypatch.setattr(get_settings(), "AI_EXECUTION_MODE", "DETERMINISTIC")
    service = Mock(model_name="fixture")
    adapter = LocalEmbeddingAdapter(service=service)
    request = EmbeddingRequest(texts=["source"], input_type="query", model="fixture")
    with pytest.raises(RuntimeError, match="disabled by the execution mode"):
        await adapter.embed(request)
    service.embed_queries.assert_not_called()
    service.embed_documents.assert_not_called()
