"""One opt-in, non-scoring local structured-extraction check through the gateway."""

from __future__ import annotations

import json
from app.core.config import get_settings
from app.llm.evaluation_route import evaluation_model_route
from app.llm.router import get_llm_router
from app.llm.types import (
    AIRequestBudget, LLMMessage, LLMProvider, LLMRequest,
    ModelCapability, ModelCostTier,
)
from app.llm.exceptions import LLMError


async def run_local_smoke(model: str, *, allow_live: bool = False) -> dict:
    if not allow_live:
        raise ValueError("local smoke requires explicit --allow-live")
    settings = get_settings()
    if not settings.LOCAL_LLM_ENABLED or model != settings.OLLAMA_MODEL:
        raise ValueError("select the enabled, configured local model")
    router = get_llm_router()
    spec = router._capability_gateway.registry.get(LLMProvider.OLLAMA, model)
    if spec is None or not spec.enabled or not spec.supports(ModelCapability.STRUCTURED_EXTRACTION):
        raise ValueError("local structured extraction is not admitted")
    schema = {
        "type": "object",
        "properties": {"color": {"type": "string"}, "count": {"type": "integer"}},
        "required": ["color", "count"],
        "additionalProperties": False,
    }
    request = LLMRequest(
        messages=[LLMMessage(
            role="user",
            content='Extract the color and count from: "There are three blue folders." Return JSON only.',
        )],
        capability=ModelCapability.STRUCTURED_EXTRACTION,
        output_schema=schema,
        temperature=0,
        max_tokens=min(256, spec.max_output_tokens),
        budget=AIRequestBudget(
            max_ai_calls=1, max_input_tokens=1024,
            max_output_tokens=min(256, spec.max_output_tokens),
            max_context_tokens=min(2048, spec.context_window_tokens),
            max_escalation_tier=ModelCostTier.FREE,
        ),
        allow_escalation=False,
        cache_mode="disabled",
        timeout_seconds=settings.OLLAMA_TIMEOUT,
    )
    with evaluation_model_route(LLMProvider.OLLAMA, model):
        try:
            response = await router.generate(request)
        except LLMError as exc:
            return {
                "scope": "LOCAL_STRUCTURED_EXTRACTION_SMOKE",
                "status": "FAILED",
                "failure_code": exc.failure_code.value,
                "model": model,
                "full_analysis_accuracy_measured": False,
            }
    metadata = response.metadata
    exact = (
        response.provider == LLMProvider.OLLAMA and response.model == model
        and metadata.provider == LLMProvider.OLLAMA.value and metadata.model_name == model
        and not (metadata.extra_metadata or {}).get("cache_hit")
    )
    correct = json.loads(response.content) == {"color": "blue", "count": 3}
    return {
        "scope": "LOCAL_STRUCTURED_EXTRACTION_SMOKE",
        "status": "PASSED" if exact and correct else "FAILED",
        "exact_model_identity": exact,
        "correct": correct,
        "model": model,
        "latency_ms": metadata.execution_time_ms,
        "input_tokens": metadata.prompt_tokens,
        "output_tokens": metadata.completion_tokens,
        "full_analysis_accuracy_measured": False,
    }
