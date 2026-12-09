"""Operator-owned inference boundary; never derived from a request or repository."""

from app.core.config import get_settings
from app.llm.exceptions import LLMError, ProviderFailureCode
from app.llm.types import LLMProvider

LOCAL_PROVIDERS: frozenset[LLMProvider] = frozenset({LLMProvider.OLLAMA})


def execution_mode() -> str:
    return get_settings().AI_EXECUTION_MODE


def is_local_provider(provider: LLMProvider) -> bool:
    """Return True if the provider executes locally without remote cloud billing."""
    return provider in LOCAL_PROVIDERS


def local_model_allowed(provider: LLMProvider, model: str) -> bool:
    """Verify whether a local provider/model pair is explicitly admitted by operator config."""
    settings = get_settings()
    if not settings.LOCAL_LLM_ENABLED or not is_local_provider(provider):
        return False
    if provider == LLMProvider.OLLAMA:
        return model == settings.OLLAMA_MODEL
    return True


def provider_allowed(provider: LLMProvider) -> bool:
    mode = execution_mode()
    return mode == "HYBRID" or (
        mode == "LOCAL_ONLY" and is_local_provider(provider)
    )


def require_provider_allowed(provider: LLMProvider) -> None:
    if not provider_allowed(provider):
        raise LLMError(
            "Inference provider is disabled by the execution mode.",
            provider=provider,
            failure_code=ProviderFailureCode.UNAVAILABLE,
        )


def require_model_execution_allowed() -> None:
    """Reject inference entry before routing, context preparation or adapter use."""
    if execution_mode() == "DETERMINISTIC":
        raise LLMError(
            "Model execution is prohibited in DETERMINISTIC mode.",
            failure_code=ProviderFailureCode.UNAVAILABLE,
        )
