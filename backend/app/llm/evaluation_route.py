"""Async-scoped candidate routing for explicit system-evaluation runs.

The override is consumed by the canonical ``LLMRouter``. It never constructs
provider clients, mutates settings, or changes routing in sibling async tasks.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass
from typing import Iterator

from app.llm.types import LLMProvider, LLMRequest, ModelCapability


@dataclass(frozen=True, slots=True)
class EvaluationModelRoute:
    provider: LLMProvider
    model: str
    verifier_provider: LLMProvider | None = None
    verifier_model: str | None = None

    def apply(self, request: LLMRequest) -> LLMRequest:
        """Pin a request to the candidate (or independent verifier) and disable reuse."""
        if (
            self.verifier_provider is not None
            and self.verifier_model is not None
            and request.capability == ModelCapability.VERIFICATION
        ):
            return request.model_copy(update={
                "provider": self.verifier_provider,
                "model": self.verifier_model,
                "allow_escalation": False,
                "cache_mode": "disabled",
            })
        return request.model_copy(update={
            "provider": self.provider,
            "model": self.model,
            "allow_escalation": False,
            "cache_mode": "disabled",
        })


_active_evaluation_route: ContextVar[EvaluationModelRoute | None] = ContextVar(
    "repolens_evaluation_model_route", default=None
)


@contextmanager
def evaluation_model_route(
    provider: LLMProvider | str,
    model: str,
    *,
    verifier_provider: LLMProvider | str | None = None,
    verifier_model: str | None = None,
) -> Iterator[EvaluationModelRoute]:
    """Temporarily pin current async execution to one registered candidate.

    An optional independent verifier provider/model pair may be specified for
    ``ModelCapability.VERIFICATION`` requests while keeping cross-provider
    exclusion intact.
    """
    if not model or len(model) > 256:
        raise ValueError("Evaluation model must be a non-empty bounded identifier.")
    if (verifier_provider is None) != (verifier_model is None):
        raise ValueError("Evaluation verifier requires both verifier_provider and verifier_model.")
    normalized_provider = LLMProvider(provider)
    normalized_verifier_provider: LLMProvider | None = None
    if verifier_provider is not None:
        if not verifier_model or len(verifier_model) > 256:
            raise ValueError("Evaluation verifier model must be a non-empty bounded identifier.")
        normalized_verifier_provider = LLMProvider(verifier_provider)
        if normalized_verifier_provider == normalized_provider:
            raise ValueError(
                "Evaluation verifier provider must differ from the primary candidate provider "
                "to preserve cross-provider verification."
            )
    route = EvaluationModelRoute(
        provider=normalized_provider,
        model=model,
        verifier_provider=normalized_verifier_provider,
        verifier_model=verifier_model,
    )
    token = _active_evaluation_route.set(route)
    try:
        yield route
    finally:
        _active_evaluation_route.reset(token)


def apply_evaluation_model_route(request: LLMRequest) -> LLMRequest:
    """Apply the current evaluation route, if this task is inside its scope."""
    route = _active_evaluation_route.get()
    return route.apply(request) if route is not None else request


def current_evaluation_model_route() -> EvaluationModelRoute | None:
    return _active_evaluation_route.get()


__all__ = [
    "EvaluationModelRoute",
    "apply_evaluation_model_route",
    "current_evaluation_model_route",
    "evaluation_model_route",
]
