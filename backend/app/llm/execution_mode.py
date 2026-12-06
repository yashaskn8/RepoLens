"""Operator-owned inference boundary; never derived from a request or repository."""

from app.core.config import get_settings
from app.llm.exceptions import LLMError, ProviderFailureCode
from app.llm.types import LLMProvider


def execution_mode() -> str:
    return get_settings().AI_EXECUTION_MODE


def provider_allowed(provider: LLMProvider) -> bool:
    mode = execution_mode()
    return mode == "HYBRID" or (
        mode == "LOCAL_ONLY" and provider == LLMProvider.OLLAMA
    )


def require_provider_allowed(provider: LLMProvider) -> None:
    if not provider_allowed(provider):
        raise LLMError(
            "Inference provider is disabled by the execution mode.",
            provider=provider,
            failure_code=ProviderFailureCode.UNAVAILABLE,
        )
