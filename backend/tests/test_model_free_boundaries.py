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


@pytest.mark.asyncio
async def test_deterministic_retrieval_never_prepares_dense_channels(monkeypatch):
    from app.context.runtime import ScanIntelligenceRuntime
    from app.graph.repository_graph import RepositoryGraph
    from app.indexing.schemas import ChunkSymbolKind, CodeChunk, INDEX_VERSION, content_hash
    from app.retrieval.schemas import RetrievalQuery
    from app.retrieval.service import RetrievalService

    settings = get_settings()
    monkeypatch.setattr(settings, "AI_EXECUTION_MODE", "DETERMINISTIC")
    monkeypatch.setattr(settings, "LOCAL_EMBEDDING_ENABLED", True)
    monkeypatch.setattr(settings, "COHERE_API_KEY", "fixture-only")
    prepare = AsyncMock()
    service = RetrievalService(chunks=[], prepare_dense=prepare)
    await service._search_dense("counts", 3)
    prepare.assert_not_awaited()
    assert service.embedding_provider is service.reranker is None

    store = Mock(persistent_index=None)
    store.manifest.commit_sha = "a" * 40
    source = "def counts(): return 42"
    chunk = CodeChunk(chunk_id="counts", commit_sha=store.manifest.commit_sha, file_path="counts.py",
                      language="python", symbol="counts", symbol_kind=ChunkSymbolKind.FUNCTION,
                      start_line=1, end_line=1, content=source, content_hash=content_hash(source),
                      index_version=INDEX_VERSION)
    monkeypatch.setattr("app.context.runtime.build_repository_graph", lambda *_: RepositoryGraph())
    monkeypatch.setattr("app.context.runtime.chunk_manifest", lambda *_: [chunk])
    provider = Mock(default_model="fixture", embed=AsyncMock())
    reranker = Mock(rerank=AsyncMock())
    runtime = await ScanIntelligenceRuntime.build(store, embedding_provider=provider, reranker=reranker)
    results = await runtime.retrieval_service.retrieve(RetrievalQuery(query="counts", use_reranker=True))
    assert results[0].chunk.chunk_id == "counts"
    assert runtime.embedding_provider is runtime.retrieval_service.reranker is None
    provider.embed.assert_not_awaited()
    reranker.rerank.assert_not_awaited()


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
