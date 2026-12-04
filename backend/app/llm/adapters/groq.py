"""Groq LLM adapter implementing OpenAI-compatible Chat Completions API."""

import time
from typing import Any, Dict, Optional
import httpx

from app.core.config import get_settings
from app.llm.base import BaseLLMAdapter
from app.llm.execution_mode import require_provider_allowed
from app.llm.exceptions import (
    LLMAuthenticationError,
    LLMResponseValidationError,
    ProviderFailureOrigin,
)
from app.llm.types import LLMProvider, LLMRequest, LLMResponse


class GroqAdapter(BaseLLMAdapter):
    """Adapter for Groq API."""

    def __init__(self, api_key: Optional[str] = None, base_url: Optional[str] = None):
        settings = get_settings()
        self.api_key = settings.GROQ_API_KEY if api_key is None else api_key
        self.base_url = (settings.GROQ_BASE_URL if base_url is None else base_url).rstrip("/")

    @property
    def provider(self) -> LLMProvider:
        return LLMProvider.GROQ

    async def generate(self, request: LLMRequest) -> LLMResponse:
        """Send chat completion request to Groq API."""
        require_provider_allowed(self.provider)
        settings = get_settings()
        model = request.model or settings.MODEL_SECURITY_REASONING
        timeout = request.timeout_seconds or settings.LLM_DEFAULT_TIMEOUT

        if not self.api_key:
            raise LLMAuthenticationError(
                "Groq API key is not configured in settings or environment.",
                provider=self.provider,
                model=model,
            )

        messages_payload = [{"role": msg.role, "content": msg.content} for msg in request.messages]

        payload: Dict[str, Any] = {
            "model": model,
            "messages": messages_payload,
            "temperature": request.temperature,
        }
        if request.max_tokens:
            payload["max_tokens"] = request.max_tokens
        if request.json_mode:
            payload["response_format"] = {"type": "json_object"}

        url = f"{self.base_url}/chat/completions"
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }

        start_time = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=timeout) as client:
                response = await client.post(url, json=payload, headers=headers)
        except (httpx.TransportError, TimeoutError) as exc:
            raise self._normalize_transport_error(exc, model) from None

        if response.status_code != 200:
            raise self._normalize_http_error(response, model)
        try:
            data = response.json()
        except Exception:
            raise self._normalize_response_validation_error(response, model) from None

        execution_time_ms = (time.perf_counter() - start_time) * 1000.0

        try:
            choices = data.get("choices", [])
            if not choices:
                raise LLMResponseValidationError("Groq returned empty choices list.", provider=self.provider, model=model)

            choice = choices[0]
            content_text = choice.get("message", {}).get("content", "")
            finish_reason = choice.get("finish_reason")

            usage = data.get("usage", {})
            prompt_tokens = usage.get("prompt_tokens")
            completion_tokens = usage.get("completion_tokens")

            metadata = self._build_metadata(
                model_name=model,
                execution_time_ms=execution_time_ms,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                temperature=request.temperature,
            )

            return LLMResponse(
                content=content_text,
                model=model,
                provider=self.provider,
                metadata=metadata,
                finish_reason=finish_reason,
            )
        except LLMResponseValidationError as exc:
            exc.failure_origin = ProviderFailureOrigin.HTTP
            exc.http_status = response.status_code
            raise
        except Exception:
            raise self._normalize_response_validation_error(response, model) from None
