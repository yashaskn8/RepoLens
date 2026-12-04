"""Offline tests for opt-in, low-risk Ollama execution and fallback."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from app.core.config import Settings
from app.llm.adapters.ollama import OllamaAdapter
from app.llm.base import BaseLLMAdapter
from app.llm.capabilities import ModelCapabilityRegistry
from app.llm.exceptions import LLMError
from app.llm.router import LLMRouter
from app.llm.types import (
    LLMMessage,
    LLMProvider,
    LLMRequest,
    LLMResponse,
    ModelCapability,
    TaskPolicy,
)
from app.schemas.metadata import ModelExecutionMetadata


def _response(provider: LLMProvider, model: str) -> LLMResponse:
    return LLMResponse(
        content="cloud fallback",
        provider=provider,
        model=model,
        metadata=ModelExecutionMetadata(model_name=model, provider=provider.value),
    )


@pytest.mark.asyncio
async def test_ollama_normalizes_chat_response_without_live_server() -> None:
    adapter = OllamaAdapter(enabled=True, model="local-test", timeout=1)
    response = MagicMock(status_code=200)
    response.json.return_value = {
        "model": "local-test@sha256:abc",
        "message": {"role": "assistant", "content": '{"kind":"summary"}'},
        "done": True,
        "done_reason": "stop",
        "prompt_eval_count": 8,
        "eval_count": 4,
    }
    request = LLMRequest(
        messages=[LLMMessage(role="user", content="Summarize facts")],
        json_mode=True,
        max_tokens=64,
    )

    with patch("httpx.AsyncClient.post", new=AsyncMock(return_value=response)) as post:
        result = await adapter.generate(request)

    assert result.provider == LLMProvider.OLLAMA
    assert result.model == "local-test@sha256:abc"
    assert result.metadata.total_tokens == 12
    assert result.metadata.extra_metadata == {
        "local_execution": True,
        "cloud_execution": False,
    }
    payload = post.await_args.kwargs["json"]
    assert payload["stream"] is False
    assert payload["format"] == "json"
    assert payload["options"]["num_predict"] == 64


@pytest.mark.asyncio
async def test_ollama_disabled_fails_before_network() -> None:
    adapter = OllamaAdapter(enabled=False)
    with patch("httpx.AsyncClient.post", new=AsyncMock()) as post:
        with pytest.raises(LLMError, match="disabled") as error:
            await adapter.generate(
                LLMRequest(messages=[LLMMessage(role="user", content="classify")])
            )
    assert error.value.retryable is False
    post.assert_not_awaited()


@pytest.mark.asyncio
async def test_ollama_transport_failure_enters_fast_cooldown() -> None:
    adapter = OllamaAdapter(
        enabled=True,
        timeout=0.1,
        failure_cooldown_seconds=30,
    )
    request = LLMRequest(messages=[LLMMessage(role="user", content="classify")])
    transport = AsyncMock(side_effect=httpx.ConnectError("connection refused"))

    with patch("httpx.AsyncClient.post", new=transport):
        with pytest.raises(LLMError, match="Network connection failure"):
            await adapter.generate(request)
        with pytest.raises(LLMError, match="failure cooldown"):
            await adapter.generate(request)

    assert transport.await_count == 1
    assert adapter.cooldown_remaining_seconds > 0


def test_ollama_rejects_non_loopback_transport() -> None:
    with pytest.raises(ValueError, match="loopback"):
        OllamaAdapter(enabled=True, base_url="https://example.com")


def test_ollama_registry_is_low_risk_and_opt_in() -> None:
    enabled = Settings(_env_file=None, LOCAL_LLM_ENABLED=True)
    registry = ModelCapabilityRegistry.from_settings(enabled)

    assert registry.candidates(ModelCapability.CLASSIFICATION)[0].provider == LLMProvider.OLLAMA
    assert all(
        item.provider != LLMProvider.OLLAMA
        for capability in (
            ModelCapability.SECURITY_REASONING,
            ModelCapability.VERIFICATION,
            ModelCapability.PATCH_GENERATION,
            ModelCapability.REPOSITORY_ANALYSIS,
        )
        for item in registry.candidates(capability)
    )


@pytest.mark.asyncio
async def test_ollama_failure_falls_back_once_to_existing_cloud_route(monkeypatch) -> None:
    settings = Settings(_env_file=None, LOCAL_LLM_ENABLED=True, LLM_MAX_RETRIES=2)
    monkeypatch.setattr("app.llm.router.get_settings", lambda: settings)
    local = OllamaAdapter(enabled=True, failure_cooldown_seconds=30)
    cloud = MagicMock(spec=BaseLLMAdapter)
    cloud.generate = AsyncMock(
        return_value=_response(LLMProvider.CLOUDFLARE, settings.CLOUDFLARE_DEFAULT_MODEL)
    )
    fallback = MagicMock(spec=BaseLLMAdapter)
    router = LLMRouter(
        adapters={
            LLMProvider.OLLAMA: local,
            LLMProvider.CLOUDFLARE: cloud,
            LLMProvider.MISTRAL: fallback,
        }
    )
    request = LLMRequest(
        messages=[LLMMessage(role="user", content="Briefly summarize these facts")]
    )

    with patch(
        "httpx.AsyncClient.post",
        new=AsyncMock(side_effect=httpx.ConnectError("connection refused")),
    ) as local_post:
        result = await router.generate(request)

    assert result.provider == LLMProvider.CLOUDFLARE
    assert local_post.await_count == 1
    cloud.generate.assert_awaited_once()
    fallback.generate.assert_not_awaited()


@pytest.mark.asyncio
async def test_explicit_ollama_rejects_risky_policy_before_cache_or_network() -> None:
    local = OllamaAdapter(enabled=True)
    router = LLMRouter(adapters={LLMProvider.OLLAMA: local})
    request = LLMRequest(
        messages=[LLMMessage(role="user", content="classify these facts")],
        provider=LLMProvider.OLLAMA,
        task_policy=TaskPolicy.SECURITY_REASONING,
    )

    with patch("httpx.AsyncClient.post", new=AsyncMock()) as local_post:
        with pytest.raises(ValueError, match="low-risk"):
            await router.generate(request)

    local_post.assert_not_awaited()


def test_sensitive_simple_prompt_is_not_local_model_eligible() -> None:
    request = LLMRequest(
        messages=[
            LLMMessage(
                role="user",
                content="Briefly classify this GitHub write authorization decision",
            )
        ]
    )

    from app.llm.classifier import TaskClassifier

    assert TaskClassifier.local_model_eligible(request) is False


@pytest.mark.asyncio
async def test_ollama_never_uses_ambient_proxy_for_loopback(monkeypatch) -> None:
    """A local-only model request cannot be silently forwarded via a proxy."""
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.invalid:3128")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    options = {}

    class FakeClient:
        def __init__(self, **kwargs):
            options.update(kwargs)

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def post(self, url, *, json):
            assert url.startswith("http://localhost:")
            return MagicMock(
                status_code=200,
                json=lambda: {
                    "model": "local-test",
                    "message": {"content": "local reply"},
                    "prompt_eval_count": 1,
                    "eval_count": 1,
                },
            )

    monkeypatch.setattr("app.llm.adapters.ollama.httpx.AsyncClient", FakeClient)
    adapter = OllamaAdapter(enabled=True, model="local-test", base_url="http://localhost:11434")
    response = await adapter.generate(
        LLMRequest(messages=[LLMMessage(role="user", content="Summarize a comment")])
    )
    assert response.content == "local reply"
    assert options["trust_env"] is False
    assert options["follow_redirects"] is False


@pytest.mark.asyncio
async def test_ollama_malformed_response_enters_cooldown() -> None:
    from app.llm.exceptions import LLMResponseValidationError

    adapter = OllamaAdapter(enabled=True, failure_cooldown_seconds=15)
    reply = MagicMock(status_code=200)
    reply.json.return_value = {"message": {}}
    request = LLMRequest(messages=[LLMMessage(role="user", content="Summarize facts")])
    with patch("httpx.AsyncClient.post", new=AsyncMock(return_value=reply)) as post:
        with pytest.raises(LLMResponseValidationError):
            await adapter.generate(request)
        with pytest.raises(LLMError, match="failure cooldown"):
            await adapter.generate(request)

    assert post.await_count == 1



@pytest.mark.asyncio
@pytest.mark.parametrize("bad_content", ["not json", "{oops}", '"just a string"', "false"])
async def test_ollama_json_mode_rejects_invalid_or_scalar_response(bad_content) -> None:
    adapter = OllamaAdapter(enabled=True, model="local-test", failure_cooldown_seconds=30)
    response = MagicMock(status_code=200)
    response.json.return_value = {
        "model": "local-test",
        "message": {"role": "assistant", "content": bad_content},
        "done": True,
    }
    request = LLMRequest(
        messages=[LLMMessage(role="user", content="Return JSON facts")],
        json_mode=True,
    )
    with patch("httpx.AsyncClient.post", new=AsyncMock(return_value=response)):
        with pytest.raises(LLMError, match="invalid chat response"):
            await adapter.generate(request)
    assert adapter.cooldown_remaining_seconds > 0


@pytest.mark.parametrize("bad_url", [
    "http://localhost:0",
    "http://localhost:65536",
    "http://localhost:invalid",
    "http://localhost/\n",
])
def test_ollama_rejects_invalid_loopback_ports_and_controls(bad_url) -> None:
    with pytest.raises(ValueError, match="OLLAMA_BASE_URL"):
        OllamaAdapter(enabled=True, base_url=bad_url)


@pytest.mark.asyncio
async def test_ollama_total_deadline_and_budget_are_enforced():
    import asyncio

    adapter = OllamaAdapter(enabled=True, timeout=0.01)
    request = LLMRequest(messages=[LLMMessage(role="user", content="Classify facts")])

    async def slow(*args, **kwargs):
        assert kwargs["json"]["options"]["num_predict"] == request.budget.max_output_tokens
        await asyncio.sleep(1)

    with patch("httpx.AsyncClient.post", new=AsyncMock(side_effect=slow)):
        with pytest.raises(LLMError, match="timed out"):
            await adapter.generate(request)
    assert adapter.cooldown_remaining_seconds > 0


@pytest.mark.asyncio
async def test_ollama_records_provider_phase_timings():
    adapter = OllamaAdapter(enabled=True, model="local-test")
    response = MagicMock(status_code=200)
    response.json.return_value = {
        "model": "local-test", "message": {"content": "classified"}, "done": True,
        "total_duration": 4_000_000_000, "load_duration": 1_000_000_000,
        "prompt_eval_duration": 500_000_000, "eval_duration": 2_000_000_000,
    }
    request = LLMRequest(messages=[LLMMessage(role="user", content="Classify facts")])
    with patch("httpx.AsyncClient.post", new=AsyncMock(return_value=response)):
        result = await adapter.generate(request)
    assert result.metadata.extra_metadata["ollama_timings"] == {
        "total_duration_ms": 4000, "load_duration_ms": 1000,
        "prompt_eval_duration_ms": 500, "eval_duration_ms": 2000,
    }


@pytest.mark.asyncio
async def test_ollama_rejects_explicitly_incomplete_reply():
    adapter = OllamaAdapter(enabled=True)
    response = MagicMock(status_code=200)
    response.json.return_value = {"message": {"content": "partial"}, "done": False}
    request = LLMRequest(messages=[LLMMessage(role="user", content="Classify facts")])
    with patch("httpx.AsyncClient.post", new=AsyncMock(return_value=response)):
        with pytest.raises(LLMError, match="invalid chat response"):
            await adapter.generate(request)


@pytest.mark.asyncio
async def test_ollama_requests_configured_context_window_and_disables_thinking_for_json() -> None:
    adapter = OllamaAdapter(enabled=True, model="local-test", context_window_tokens=8192)
    response = MagicMock(status_code=200)
    response.json.return_value = {
        "model": "local-test",
        "message": {"role": "assistant", "content": '{"ok":true}'},
        "done": True,
        "done_reason": "stop",
        "prompt_eval_count": 10,
        "eval_count": 5,
    }
    schema_request = LLMRequest(
        messages=[LLMMessage(role="user", content="Extract")],
        output_schema={"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"]},
        max_tokens=128,
    )
    plain_request = LLMRequest(
        messages=[LLMMessage(role="user", content="Summarize")],
        max_tokens=128,
    )
    with patch("httpx.AsyncClient.post", new=AsyncMock(return_value=response)) as post:
        await adapter.generate(schema_request)
        schema_payload = post.await_args.kwargs["json"]
        assert schema_payload["options"]["num_ctx"] == 8192
        assert schema_payload["format"] == schema_request.output_schema
        assert schema_payload["think"] is False

        await adapter.generate(plain_request)
        plain_payload = post.await_args.kwargs["json"]
        assert plain_payload["options"]["num_ctx"] == 8192
        assert "think" not in plain_payload
