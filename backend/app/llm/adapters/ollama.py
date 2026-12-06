"""Optional loopback-only Ollama adapter for low-risk local generation."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import time
from typing import Any
from urllib.parse import urlparse

import httpx

from app.core.config import get_settings
from app.llm.base import BaseLLMAdapter
from app.llm.execution_mode import execution_mode, require_provider_allowed
from app.llm.classifier import TaskClassifier
from app.llm.exceptions import (
    LLMError,
    LLMResponseValidationError,
    ProviderFailureCode,
)
from app.llm.types import LLMProvider, LLMRequest, LLMResponse, ModelCapability


def _loopback_base_url(value: str) -> str:
    """Validate that local inference cannot be repurposed as an SSRF transport."""
    if not isinstance(value, str) or value != value.strip() or any(
        ord(char) < 32 or ord(char) == 127 for char in value
    ):
        raise ValueError("OLLAMA_BASE_URL must be an uncredentialed loopback HTTP(S) origin")
    try:
        parsed = urlparse(value)
        hostname = parsed.hostname
        port = parsed.port  # Reject malformed/overflowed explicit port numbers.
    except ValueError:
        raise ValueError("OLLAMA_BASE_URL must be an uncredentialed loopback HTTP(S) origin") from None
    if port is not None and port == 0:
        raise ValueError("OLLAMA_BASE_URL must have a usable loopback port")
    loopback = hostname == "localhost"
    if hostname and not loopback:
        try:
            loopback = ipaddress.ip_address(hostname).is_loopback
        except ValueError:
            loopback = False
    if (
        parsed.scheme not in {"http", "https"}
        or not loopback
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        raise ValueError("OLLAMA_BASE_URL must be an uncredentialed loopback HTTP(S) origin")
    return value.rstrip("/")


class OllamaAdapter(BaseLLMAdapter):
    """Call an operator-managed Ollama server without installing or pulling models."""

    def __init__(
        self,
        *,
        enabled: bool | None = None,
        base_url: str | None = None,
        model: str | None = None,
        timeout: float | None = None,
        failure_cooldown_seconds: float | None = None,
        context_window_tokens: int | None = None,
    ) -> None:
        settings = get_settings()
        self.enabled = settings.LOCAL_LLM_ENABLED if enabled is None else enabled
        configured_url = base_url or settings.OLLAMA_BASE_URL
        self.base_url = (
            _loopback_base_url(configured_url)
            if self.enabled
            else configured_url.rstrip("/")
        )
        self.model = model or settings.OLLAMA_MODEL
        self.timeout = timeout or settings.OLLAMA_TIMEOUT
        self.failure_cooldown_seconds = (
            failure_cooldown_seconds
            if failure_cooldown_seconds is not None
            else settings.OLLAMA_FAILURE_COOLDOWN_SECONDS
        )
        self.context_window_tokens = max(
            1,
            context_window_tokens
            if context_window_tokens is not None
            else settings.OLLAMA_CONTEXT_WINDOW_TOKENS,
        )
        self._cooldown_until = 0.0

    @property
    def provider(self) -> LLMProvider:
        return LLMProvider.OLLAMA

    @property
    def cooldown_remaining_seconds(self) -> float:
        return max(0.0, self._cooldown_until - time.monotonic())

    async def generate(self, request: LLMRequest) -> LLMResponse:
        require_provider_allowed(self.provider)
        model = request.model or self.model
        settings = get_settings()
        if execution_mode() == "LOCAL_ONLY" and (
            not settings.LOCAL_LLM_ENABLED
            or model != settings.OLLAMA_MODEL
            or not TaskClassifier.local_model_eligible(request)
            or request.capability not in {
                None, ModelCapability.CLASSIFICATION, ModelCapability.STRUCTURED_EXTRACTION,
            }
            or LLMProvider.OLLAMA in request.excluded_providers
            or model in request.excluded_models
        ):
            raise self._unavailable("Local model is not admitted by the execution mode.", model)
        if not self.enabled:
            raise self._unavailable("Local Ollama execution is disabled.", model)
        if self.cooldown_remaining_seconds > 0:
            raise self._unavailable("Local Ollama endpoint is in failure cooldown.", model)

        payload: dict[str, Any] = {
            "model": model,
            "messages": [message.model_dump() for message in request.messages],
            "stream": False,
            "options": {
                "temperature": request.temperature,
                "num_ctx": self.context_window_tokens,
            },
        }
        payload["options"]["num_predict"] = (
            request.max_tokens if request.max_tokens is not None else request.budget.max_output_tokens
        )
        if request.json_mode:
            payload["format"] = request.output_schema if request.output_schema is not None else "json"
            # Disable hidden chain-of-thought preamble on thinking-capable local
            # models so structured JSON occupies message.content within num_predict.
            payload["think"] = False

        started = time.perf_counter()
        try:
            # Local inference must not inherit ambient HTTP(S)_PROXY settings:
            # a proxy could redirect nominally loopback traffic to a remote host.
            deadline = request.timeout_seconds or self.timeout
            # HTTP transport timeouts are per operation. Also enforce a total
            # deadline for the whole non-streaming request.
            async with asyncio.timeout(deadline):
                async with httpx.AsyncClient(
                    timeout=deadline,
                    trust_env=False,
                    follow_redirects=False,
                ) as client:
                    response = await client.post(f"{self.base_url}/api/chat", json=payload)
        except (httpx.HTTPError, TimeoutError) as exc:
            self._begin_cooldown()
            normalized = self._normalize_transport_error(exc, model)
            normalized.retryable = False
            raise normalized from exc

        if response.status_code != 200:
            error = self._normalize_http_error(response, model)
            if error.retryable:
                self._begin_cooldown()
                error.retryable = False
            raise error

        try:
            data = response.json()
            if not isinstance(data, dict) or ("done" in data and data["done"] is not True):
                raise ValueError("incomplete chat response")
            if execution_mode() == "LOCAL_ONLY" and (
                data.get("model") != model or data.get("done") is not True
            ):
                raise ValueError("local response must explicitly attest model and completion")
            content = data.get("message", {}).get("content")
            if not isinstance(content, str) or not content.strip():
                raise ValueError("missing message content")
            if request.json_mode:
                # A 200 status does not prove the local model met its JSON
                # contract; invalid structured output must trigger fallback.
                parsed_content = json.loads(content)
                if not isinstance(parsed_content, (dict, list)):
                    raise ValueError("local model returned a non-structured JSON value")
            prompt_tokens = self._nonnegative_int(data.get("prompt_eval_count"))
            completion_tokens = self._nonnegative_int(data.get("eval_count"))
        except Exception as exc:
            # A responding local endpoint can still return unusable data.
            # Treat repeated malformed replies as a provider outage.
            self._begin_cooldown()
            raise LLMResponseValidationError(
                "Ollama returned an invalid chat response.",
                provider=self.provider,
                model=model,
            ) from exc

        timings = {}
        for field in ("total_duration", "load_duration", "prompt_eval_duration", "eval_duration"):
            duration = self._nonnegative_int(data.get(field))
            # Ollama durations are nanoseconds; omit missing or invalid values.
            if duration is not None and duration <= 2**63 - 1:
                timings[field + "_ms"] = duration / 1_000_000
        extra = {"local_execution": True, "cloud_execution": False}
        if timings:
            extra["ollama_timings"] = timings

        return LLMResponse(
            content=content,
            model=str(data.get("model") or model),
            provider=self.provider,
            metadata=self._build_metadata(
                model_name=str(data.get("model") or model),
                execution_time_ms=(time.perf_counter() - started) * 1000.0,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                temperature=request.temperature,
                extra=extra,
            ),
            finish_reason=str(data.get("done_reason") or "stop"),
        )

    def _begin_cooldown(self) -> None:
        self._cooldown_until = time.monotonic() + max(0.0, self.failure_cooldown_seconds)

    def _unavailable(self, message: str, model: str) -> LLMError:
        return LLMError(
            message,
            provider=self.provider,
            model=model,
            retryable=False,
            failure_code=ProviderFailureCode.UNAVAILABLE,
        )

    @staticmethod
    def _nonnegative_int(value: object) -> int | None:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return None
        return value


__all__ = ["OllamaAdapter"]
