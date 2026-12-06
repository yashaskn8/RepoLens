"""Regression tests for operator-controlled inference restrictions."""

from unittest.mock import AsyncMock, MagicMock

import pytest

from app.core.config import get_settings
from app.llm.adapters import (
    CloudflareAdapter,
    GeminiAdapter,
    GroqAdapter,
    HuggingFaceAdapter,
    MistralAdapter,
    NvidiaAdapter,
    OllamaAdapter,
    OpenRouterAdapter,
)
from app.llm.base import BaseLLMAdapter
from app.llm.exceptions import LLMError
from app.llm.execution_mode import provider_allowed
from app.llm.gateway import CapabilityAIGateway
from app.llm.router import LLMRouter
from app.llm.types import LLMMessage, LLMProvider, LLMRequest, ModelCapability
from app.retrieval.reranker import CohereReranker, QwenReranker
from app.retrieval.schemas import RerankCandidate


def request(**kwargs):
    return LLMRequest(
        messages=[LLMMessage(role="user", content="Classify extracted facts")],
        **kwargs,
    )


@pytest.mark.parametrize("mode", ["DETERMINISTIC", "LOCAL_ONLY", "HYBRID"])
@pytest.mark.parametrize("provider", list(LLMProvider))
def test_provider_mode_matrix(monkeypatch, mode, provider):
    monkeypatch.setattr(get_settings(), "AI_EXECUTION_MODE", mode)
    expected = mode == "HYBRID" or (
        mode == "LOCAL_ONLY" and provider == LLMProvider.OLLAMA
    )
    assert provider_allowed(provider) is expected


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["LOCAL_ONLY", "DETERMINISTIC"])
@pytest.mark.parametrize("adapter_type", [
    CloudflareAdapter, GeminiAdapter, GroqAdapter, HuggingFaceAdapter,
    MistralAdapter, NvidiaAdapter, OpenRouterAdapter,
])
async def test_remote_adapters_refuse_direct_execution(monkeypatch, mode, adapter_type):
    monkeypatch.setattr(get_settings(), "AI_EXECUTION_MODE", mode)
    post = AsyncMock()
    monkeypatch.setattr("httpx.AsyncClient.post", post)
    with pytest.raises(LLMError, match="execution mode"):
        await adapter_type().generate(request())
    post.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["LOCAL_ONLY", "DETERMINISTIC"])
@pytest.mark.parametrize("capability", [None, ModelCapability.CODE_REASONING])
async def test_explicit_cloud_request_blocked_before_cache(monkeypatch, mode, capability):
    monkeypatch.setattr(get_settings(), "AI_EXECUTION_MODE", mode)
    cloud = MagicMock(spec=BaseLLMAdapter)
    cloud.generate = AsyncMock()
    router = LLMRouter(adapters={LLMProvider.NVIDIA: cloud})
    lookup = AsyncMock()
    monkeypatch.setattr(router._response_cache, "lookup", lookup)
    with pytest.raises(LLMError):
        await router.generate(request(provider=LLMProvider.NVIDIA, capability=capability))
    lookup.assert_not_awaited()
    cloud.generate.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["LOCAL_ONLY", "DETERMINISTIC"])
async def test_direct_gateway_cannot_escalate_to_cloud(monkeypatch, mode):
    monkeypatch.setattr(get_settings(), "AI_EXECUTION_MODE", mode)
    cloud = MagicMock(spec=BaseLLMAdapter)
    cloud.generate = AsyncMock()
    gateway = CapabilityAIGateway({LLMProvider.NVIDIA: cloud})
    with pytest.raises(LLMError):
        await gateway.generate(request(capability=ModelCapability.CODE_REASONING))
    cloud.generate.assert_not_awaited()


@pytest.mark.asyncio
async def test_local_model_failure_does_not_fall_back(monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "AI_EXECUTION_MODE", "LOCAL_ONLY")
    monkeypatch.setattr(settings, "LOCAL_LLM_ENABLED", True)
    local = MagicMock(spec=BaseLLMAdapter)
    local.generate = AsyncMock(side_effect=LLMError("Local runtime unavailable"))
    cloud = MagicMock(spec=BaseLLMAdapter)
    cloud.generate = AsyncMock()
    router = LLMRouter(adapters={LLMProvider.OLLAMA: local, LLMProvider.GROQ: cloud})
    with pytest.raises(LLMError):
        await router.generate(request(capability=ModelCapability.CLASSIFICATION, max_tokens=32))
    local.generate.assert_awaited_once()
    cloud.generate.assert_not_awaited()


@pytest.mark.asyncio
async def test_deterministic_blocks_local_adapter(monkeypatch):
    monkeypatch.setattr(get_settings(), "AI_EXECUTION_MODE", "DETERMINISTIC")
    post = AsyncMock()
    monkeypatch.setattr("httpx.AsyncClient.post", post)
    with pytest.raises(LLMError, match="execution mode"):
        await OllamaAdapter(enabled=True).generate(request())
    post.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["LOCAL_ONLY", "DETERMINISTIC"])
async def test_remote_reranking_preserves_original_order(monkeypatch, mode):
    monkeypatch.setattr(get_settings(), "AI_EXECUTION_MODE", mode)
    post = AsyncMock()
    monkeypatch.setattr("httpx.AsyncClient.post", post)
    candidates = [RerankCandidate(chunk_id=str(i), content="source", initial_score=1.0)
                  for i in range(4)]
    expected = [(candidate.chunk_id, None) for candidate in candidates]
    assert await QwenReranker(api_key="test-only").rerank("query", candidates) == expected
    assert await CohereReranker(api_key="test-only").rerank("query", candidates) == expected
    post.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("kwargs", [
    {"capability": ModelCapability.CODE_REASONING},
    {"model": "unqualified-model"},
    {"excluded_providers": [LLMProvider.OLLAMA]},
])
async def test_direct_local_adapter_keeps_capability_and_identity_limits(monkeypatch, kwargs):
    settings = get_settings()
    monkeypatch.setattr(settings, "AI_EXECUTION_MODE", "LOCAL_ONLY")
    monkeypatch.setattr(settings, "LOCAL_LLM_ENABLED", True)
    post = AsyncMock()
    monkeypatch.setattr("httpx.AsyncClient.post", post)
    with pytest.raises(LLMError, match="not admitted"):
        await OllamaAdapter(enabled=True).generate(request(**kwargs))
    post.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("identity", [
    {},
    {"done": True},
    {"model": "local-test"},
    {"model": "different-model", "done": True},
])
async def test_local_mode_requires_explicit_response_identity_and_completion(monkeypatch, identity):
    settings = get_settings()
    monkeypatch.setattr(settings, "AI_EXECUTION_MODE", "LOCAL_ONLY")
    monkeypatch.setattr(settings, "LOCAL_LLM_ENABLED", True)
    monkeypatch.setattr(settings, "OLLAMA_MODEL", "local-test")
    response = MagicMock(status_code=200)
    response.json.return_value = {"message": {"content": "Classification"}, **identity}
    monkeypatch.setattr("httpx.AsyncClient.post", AsyncMock(return_value=response))
    with pytest.raises(LLMError, match="invalid chat response"):
        await OllamaAdapter(enabled=True, model="local-test").generate(
            request(capability=ModelCapability.CLASSIFICATION, max_tokens=32)
        )


def test_model_free_router_never_constructs_default_adapters(monkeypatch):
    from app.llm import router as router_module

    monkeypatch.setattr(get_settings(), "AI_EXECUTION_MODE", "DETERMINISTIC")
    for name in ("GeminiAdapter", "GroqAdapter", "NvidiaAdapter", "HuggingFaceAdapter",
                 "CloudflareAdapter", "MistralAdapter", "OpenRouterAdapter", "OllamaAdapter"):
        monkeypatch.setattr(router_module, name, MagicMock(side_effect=AssertionError("unexpected provider initialization")))
    assert LLMRouter()._adapters == {}


def test_explicit_empty_adapter_map_is_respected(monkeypatch):
    monkeypatch.setattr(get_settings(), "AI_EXECUTION_MODE", "HYBRID")
    assert LLMRouter(adapters={})._adapters == {}
