"""Deterministic execution must not admit or execute embedding/model inference."""
from unittest.mock import AsyncMock, Mock

import pytest

from app.core.config import get_settings
from app.embeddings.service import LocalEmbeddingError, LocalEmbeddingService
from app.indexing.embeddings import (
    CohereEmbeddingAdapter, HuggingFaceEmbeddingAdapter, NvidiaEmbeddingAdapter,
)
from app.indexing.schemas import EmbeddingRequest
from app.llm.admission import AdmissionDecision, admission_for_state, build_admission_plan


@pytest.mark.parametrize("adapter", [NvidiaEmbeddingAdapter, HuggingFaceEmbeddingAdapter, CohereEmbeddingAdapter])
@pytest.mark.asyncio
async def test_direct_remote_embedding_boundary(monkeypatch, adapter):
    monkeypatch.setattr(get_settings(), "AI_EXECUTION_MODE", "DETERMINISTIC")
    post = AsyncMock()
    monkeypatch.setattr("httpx.AsyncClient.post", post)
    request = EmbeddingRequest(texts=["ordinary source"], input_type="query", model="test")
    with pytest.raises(RuntimeError, match="disabled by the execution mode"):
        await adapter(api_key="test-only").embed(request)
    post.assert_not_awaited()


@pytest.mark.parametrize("already_loaded", [False, True])
def test_local_embedding_boundary(monkeypatch, already_loaded):
    monkeypatch.setattr(get_settings(), "AI_EXECUTION_MODE", "DETERMINISTIC")
    loader = Mock(side_effect=AssertionError("model must not be loaded"))
    monkeypatch.setattr("app.embeddings.service._load_sentence_transformer", loader)
    service = LocalEmbeddingService()
    if already_loaded:
        service._model = Mock()
    with pytest.raises(LocalEmbeddingError, match="disabled by the execution mode"):
        service.embed_query("ordinary source")
    loader.assert_not_called()
    if already_loaded:
        service._model.encode.assert_not_called()


@pytest.mark.parametrize("specialist", ["architecture", "bug", "security", "integration"])
def test_admission_respects_operator_mode_even_on_resume(monkeypatch, specialist):
    settings = get_settings()
    monkeypatch.setattr(settings, "AI_EXECUTION_MODE", "HYBRID")
    state = {"source_evidence_available": True, "manifest_summary": {"total_files": 2}}
    old = build_admission_plan(state, specialist)
    assert old.decision == AdmissionDecision.CLOUD_REQUIRED
    monkeypatch.setattr(settings, "AI_EXECUTION_MODE", "DETERMINISTIC")
    for plan in (build_admission_plan(state, specialist),
                 admission_for_state({"ai_admission": {specialist: old.as_dict()}}, specialist)):
        assert plan.decision == AdmissionDecision.DETERMINISTIC_ONLY
        assert plan.unresolved
        assert plan.max_output_tokens == 0
        assert not plan.as_dict()["cloud_authorized"]
