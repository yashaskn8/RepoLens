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


@pytest.mark.parametrize("body", [
    "False and time.sleep(1)",
    "True or time.sleep(1)",
    "flag and False and time.sleep(1)",
    "flag or True or time.sleep(1)",
    "time.sleep(1) if False else 0",
    "0 if True else time.sleep(1)",
    "assert True, time.sleep(1)",
])
def test_literal_short_circuit_skips_unreachable_expression(body):
    source = "import time\nasync def f(flag):\n    " + body + "\n"
    assert not any(f.rule_id == "ASYNC_BLOCKING_CALL"
                   for f in python_correctness_findings("module.py", ast.parse(source)))


@pytest.mark.parametrize("body", [
    "True and time.sleep(1)",
    "False or time.sleep(1)",
    "flag and time.sleep(1)",
    "time.sleep(1) if flag else 0",
    "assert False, time.sleep(1)",
])
def test_possible_expression_evaluation_is_not_dropped(body):
    source = "import time\nasync def f(flag):\n    " + body + "\n"
    assert any(f.rule_id == "ASYNC_BLOCKING_CALL"
               for f in python_correctness_findings("module.py", ast.parse(source)))


@pytest.mark.parametrize("body", [
    "if flag:\n        return\n    else:\n        raise ValueError()\n    time.sleep(1)",
    "if True:\n        return\n    time.sleep(1)",
    "if False:\n        pass\n    else:\n        return\n    time.sleep(1)",
    "for item in values:\n        if flag:\n            break\n        else:\n            continue\n        time.sleep(1)",
])
def test_terminating_branches_prune_following_statements(body):
    source = "import time\nasync def f(flag, values):\n    " + body + "\n"
    assert not any(f.rule_id == "ASYNC_BLOCKING_CALL"
                   for f in python_correctness_findings("module.py", ast.parse(source)))


def test_nonterminating_branch_remains_possible():
    source = "import time\nasync def f(flag):\n    if flag:\n        return\n    time.sleep(1)\n"
    assert any(f.rule_id == "ASYNC_BLOCKING_CALL"
               for f in python_correctness_findings("module.py", ast.parse(source)))


@pytest.mark.parametrize("body, expected", [
    ("def nested():\n        yield 1\n    return 2", True),
    ("nested = lambda: (yield 1)\n    return 2", True),
    ("yield 1", False),
    ("if False:\n        yield 1", False),
])
def test_coroutine_classification_uses_lexical_yield_scope(body, expected):
    source = "async def work():\n    " + body + "\n\nasync def caller():\n    work()\n"
    findings = list(python_correctness_findings("module.py", ast.parse(source)))
    assert any(f.rule_id == "UNAWAITED_ASYNC_CALL" for f in findings) is expected
