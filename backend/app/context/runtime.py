"""Canonical ScanIntelligenceRuntime assembling full Phase 2 repository intelligence from EvidenceStore."""

import asyncio
from dataclasses import dataclass
import hashlib
import logging
import os
import stat
from typing import Any, Dict, List, Optional

from app.analysis.store import EvidenceStore
from app.context.engine import ContextEngine
from app.core.config import get_settings
from app.embeddings.adapter import LocalEmbeddingAdapter
from app.graph.builder import build_repository_graph
from app.graph.repository_graph import RepositoryGraph
from app.indexing.chunker import chunk_manifest
from app.indexing.embeddings import (
    EmbeddingProvider,
    HuggingFaceEmbeddingAdapter,
    NvidiaEmbeddingAdapter,
)
from app.indexing.schemas import CodeChunk, EmbeddingRequest
from app.ingestion.attestation import match_attested_bytes
from app.ingestion.schemas import RepositoryManifest
from app.retrieval.reranker import QwenReranker
from app.retrieval.service import RetrievalService
from app.retrieval.vector_index import InMemoryVectorIndex, VectorIndex

logger = logging.getLogger(__name__)


def _vector_is_current(
    entry: Optional[Dict[str, Any]],
    chunk: CodeChunk,
    *,
    model_name: str,
    dimensions: int,
    vector_index_version: str,
    preprocessing_version: str,
) -> bool:
    """Return whether a stored vector is safe to reuse for this exact chunk."""
    if not entry:
        return False

    metadata = entry.get("metadata")
    if not isinstance(metadata, dict):
        return False

    vector = entry.get("vector")
    try:
        stored_dimensions = len(vector)
    except TypeError:
        return False

    stored_dimensions_metadata = metadata.get("dimensions")
    stored_vector_index_version = metadata.get(
        "vector_index_version",
        entry.get("index_version"),
    )
    return (
        stored_dimensions == dimensions
        and metadata.get("content_hash") == chunk.content_hash
        and metadata.get("model") == model_name
        and metadata.get("preprocessing_version") == preprocessing_version
        and (stored_dimensions_metadata is None or stored_dimensions_metadata == dimensions)
        and metadata.get("index_version") == chunk.index_version
        and (
            stored_vector_index_version is None
            or str(stored_vector_index_version) == vector_index_version
        )
    )


def _embedding_provenance(
    chunk: CodeChunk,
    *,
    provider_name: str,
    model_name: str,
    response_provider: str,
    response_model: str,
    dimensions: int,
    vector_index: VectorIndex,
    preprocessing_version: str,
) -> Dict[str, Any]:
    """Build durable provenance needed to validate incremental vector reuse."""
    return {
        "content_hash": chunk.content_hash,
        "commit_sha": chunk.commit_sha,
        "file_path": chunk.file_path,
        "symbol": chunk.symbol,
        "symbol_kind": chunk.symbol_kind.value,
        "start_line": chunk.start_line,
        "end_line": chunk.end_line,
        "provider": provider_name,
        "model": model_name,
        "response_provider": response_provider,
        "response_model": response_model,
        "preprocessing_version": preprocessing_version,
        "dimensions": dimensions,
        "index_version": chunk.index_version,
        "vector_index_version": str(getattr(vector_index, "index_version", "v1")),
        "vector_namespace": str(getattr(vector_index, "namespace", "default")),
    }


def _read_file_contents_from_workspace(manifest: RepositoryManifest, repo_dir: str) -> Dict[str, str]:
    """Safely read non-binary source file contents from a repository workspace."""
    from app.core.path_confinement import PathTraversalError, resolve_safe_path

    file_contents: Dict[str, str] = {}
    if not repo_dir or not os.path.exists(repo_dir):
        return file_contents

    for file_entry in manifest.files:
        if file_entry.is_binary or file_entry.skipped_reason:
            continue

        clean_path = file_entry.path.replace("\\", "/")
        if clean_path.startswith("/") or not clean_path:
            continue
        try:
            full_path_obj = resolve_safe_path(repo_dir, clean_path)
            full_path = str(full_path_obj)
        except PathTraversalError:
            continue

        if os.path.islink(full_path):
            continue
        try:
            maximum = get_settings().MAX_FILE_SIZE_BYTES
            if file_entry.size_bytes > maximum:
                continue
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
            fd = os.open(full_path, flags)
            with os.fdopen(fd, "rb") as source_file:
                opened = os.fstat(source_file.fileno())
                if not stat.S_ISREG(opened.st_mode) or opened.st_size > maximum:
                    continue
                raw = source_file.read(maximum + 1)
            if len(raw) > maximum or len(raw) != opened.st_size:
                continue
            if file_entry.content_sha256:
                matched = match_attested_bytes(
                    raw,
                    expected_size=file_entry.size_bytes,
                    expected_sha256=file_entry.content_sha256,
                )
                if matched is None:
                    continue
                raw = matched
            if b"\x00" in raw:
                continue
            content = raw.decode("utf-8")
            file_contents[file_entry.path] = content
            file_contents[clean_path] = content
        except (OSError, UnicodeError, ValueError) as exc:
            # Host paths and exception messages may disclose credentials.
            logger.warning("Indexing source read unavailable (%s)", type(exc).__name__)

    return file_contents


class ScanIntelligenceRuntime:
    """Canonical repository intelligence runtime assembled from an EvidenceStore.
    
    Constructs the end-to-end intelligence hierarchy:
    RepositoryManifest
        ↓
    RepositoryGraph
        ↓
    symbol-aware CodeChunks (using exact commit SHA)
        ↓
    EmbeddingProvider + VectorIndex
        ↓
    RetrievalService (exact + lexical + dense + graph + RRF reranker fallback)
        ↓
    ContextEngine
    """

    def __init__(
        self,
        evidence_store: EvidenceStore,
        repository_graph: RepositoryGraph,
        chunks: List[CodeChunk],
        vector_index: VectorIndex,
        embedding_provider: Optional[EmbeddingProvider],
        retrieval_service: RetrievalService,
        context_engine: ContextEngine,
        repo_dir: Optional[str] = None,
    ):
        self.evidence_store = evidence_store
        self.manifest = evidence_store.manifest
        self.repository_graph = repository_graph
        self.chunks = chunks
        self._vector_index = vector_index
        self.embedding_provider = embedding_provider
        self.retrieval_service = retrieval_service
        self.context_engine = context_engine
        self.repo_dir = repo_dir

    @property
    def vector_index(self) -> VectorIndex | None:
        if self.retrieval_service is not None:
            return self.retrieval_service.vector_index
        return self._vector_index

    @classmethod
    async def build(
        cls,
        evidence_store: EvidenceStore,
        repo_dir: Optional[str] = None,
        file_contents: Optional[Dict[str, str]] = None,
        embedding_provider: Optional[EmbeddingProvider] = None,
        vector_index: Optional[VectorIndex] = None,
        reranker: Optional[QwenReranker] = None,
        prefer_complete_graph: bool = False,
        disable_external_embeddings: bool = False,
    ) -> "ScanIntelligenceRuntime":
        """Asynchronously assemble the complete repository intelligence runtime from EvidenceStore."""
        manifest = evidence_store.manifest
        persistent_index = getattr(evidence_store, "persistent_index", None)
        if persistent_index is not None:
            # Durable file projections already contain deterministic facts.
            # Source and optional embeddings are demanded by selected queries.
            from app.graph.persistent import PersistentRepositoryGraph
            stats = persistent_index.stats
            active_manifest_complete = bool(
                prefer_complete_graph
                and stats.get("inventory_complete") is True
                and stats.get("manifest_truncated") is False
                and stats.get("partial_files", 0) == 0
                and stats.get("indexed_files") == len(manifest.files)
            )
            # A fully materialized bounded manifest can prove repository-wide
            # endpoint presence/absence and resolve imported request schemas.
            # Very large repositories retain the disk-backed bounded graph.
            repository_graph = (
                build_repository_graph(manifest, evidence_store)
                if active_manifest_complete
                else PersistentRepositoryGraph(persistent_index)
            )
            retrieval_service = RetrievalService(chunks=[], repository_graph=repository_graph,
                embedding_provider=embedding_provider, vector_index=vector_index,
                reranker=reranker, persistent_index=persistent_index)
            context_engine = ContextEngine(evidence_store, repository_graph, retrieval_service)
            return cls(evidence_store, repository_graph, [], retrieval_service.vector_index,
                retrieval_service.embedding_provider, retrieval_service, context_engine, repo_dir)

        # 1. Build RepositoryGraph
        repository_graph = build_repository_graph(manifest, evidence_store)

        # 2. Extract file contents if not already provided
        contents = file_contents or {}
        if not contents and repo_dir:
            contents = _read_file_contents_from_workspace(manifest, repo_dir)

        # 3. Generate symbol-aware CodeChunks using exact commit SHA
        chunks = chunk_manifest(manifest, contents)

        # 4. Resolve EmbeddingProvider
        settings = get_settings()
        deterministic = settings.AI_EXECUTION_MODE == "DETERMINISTIC"
        provider = None if deterministic else embedding_provider
        if not deterministic and provider is None and not disable_external_embeddings:
            if getattr(settings, "LOCAL_EMBEDDING_ENABLED", False):
                provider = LocalEmbeddingAdapter()
            elif getattr(settings, "NVIDIA_API_KEY", None):
                provider = NvidiaEmbeddingAdapter()
            elif getattr(settings, "HUGGINGFACE_API_KEY", None):
                provider = HuggingFaceEmbeddingAdapter()

        namespace = f"scan:{manifest.commit_sha or 'default'}"
        from app.retrieval.vector_index import create_vector_index

        async def prepare_vectors() -> tuple[VectorIndex, EmbeddingProvider | None]:
            active_provider = provider
            try:
                if isinstance(active_provider, LocalEmbeddingAdapter):
                    dim = await asyncio.to_thread(lambda: active_provider.dimensions)
                else:
                    dim = active_provider.dimensions if active_provider else 1536
                model_name = (
                    getattr(active_provider, "default_model", "text-embedding-3-large")
                    if active_provider
                    else "text-embedding-3-large"
                )
                preprocessing_version = (
                    str(getattr(active_provider, "preprocessing_version", "provider-default-v1"))
                    if active_provider
                    else "none"
                )
            except Exception as exc:
                logger.warning(
                    "Embedding provider initialization failed: %s. Gracefully degraded to exact + lexical + graph retrieval.",
                    str(exc),
                )
                active_provider = None
                dim = 1536
                model_name = "none"
                preprocessing_version = "none"
            v_index = vector_index or create_vector_index(
                db_url=getattr(settings, "DATABASE_URL", None),
                dimensions=dim,
                namespace=namespace,
                model_name=model_name,
                enable_pgvector=getattr(settings, "ENABLE_PGVECTOR", False),
            )

            if active_provider and chunks:
                try:
                    provider_name = str(active_provider.provider_name)
                    vector_index_version = str(getattr(v_index, "index_version", "v1"))
                    chunks_to_embed = [
                        chunk
                        for chunk in chunks
                        if not _vector_is_current(
                            v_index.get(chunk.chunk_id),
                            chunk,
                            model_name=model_name,
                            dimensions=dim,
                            vector_index_version=vector_index_version,
                            preprocessing_version=preprocessing_version,
                        )
                    ]

                    # Only missing or stale chunks consume embedding-provider quota.
                    batch_size = 32
                    for i in range(0, len(chunks_to_embed), batch_size):
                        batch = chunks_to_embed[i:i + batch_size]
                        req = EmbeddingRequest(
                            texts=[c.content for c in batch],
                            input_type="passage",
                            model=model_name,
                        )
                        resp = await active_provider.embed(req)
                        embeddings_by_index = {result.index: result for result in resp.embeddings}
                        upserts = []
                        for position, chunk in enumerate(batch):
                            emb_res = embeddings_by_index.get(position)
                            if emb_res is None:
                                logger.warning(
                                    "Embedding provider omitted result %d for chunk '%s'; lexical retrieval remains available.",
                                    position,
                                    chunk.chunk_id,
                                )
                                continue
                            upserts.append(
                                (
                                    chunk.chunk_id,
                                    emb_res.vector,
                                    _embedding_provenance(
                                        chunk,
                                        provider_name=provider_name,
                                        model_name=model_name,
                                        response_provider=resp.provider,
                                        response_model=resp.model,
                                        dimensions=emb_res.dimensions,
                                        vector_index=v_index,
                                        preprocessing_version=(
                                            resp.preprocessing_version or preprocessing_version
                                        ),
                                    ),
                                )
                            )
                        v_index.upsert_batch(upserts)
                except Exception as exc:
                    logger.warning(
                        "Embedding generation encountered an issue: %s. "
                        "Gracefully degraded to exact + lexical + graph multi-channel retrieval.",
                        str(exc),
                    )

            return v_index, active_provider

        defer_local = isinstance(provider, LocalEmbeddingAdapter) and bool(chunks)
        if deterministic:
            v_index = InMemoryVectorIndex(namespace=namespace)
        elif defer_local:
            v_index = vector_index or InMemoryVectorIndex(namespace=namespace, model_name=provider.default_model)
        else:
            v_index, provider = await prepare_vectors()

        # 6. Initialize RetrievalService
        retrieval_service = RetrievalService(
            chunks=chunks,
            vector_index=v_index,
            embedding_provider=provider,
            repository_graph=repository_graph,
            reranker=None if deterministic else reranker or QwenReranker(),
            prepare_dense=prepare_vectors if defer_local else None,
        )

        # 7. Initialize ContextEngine
        context_engine = ContextEngine(
            evidence_store=evidence_store,
            repository_graph=repository_graph,
            retrieval_service=retrieval_service,
        )

        return cls(
            evidence_store=evidence_store,
            repository_graph=repository_graph,
            chunks=chunks,
            vector_index=v_index,
            embedding_provider=provider,
            retrieval_service=retrieval_service,
            context_engine=context_engine,
            repo_dir=repo_dir,
        )


# Global runtime registry for active scans to avoid putting non-msgpack types into checkpointer state
_active_scan_runtimes: Dict[str, ScanIntelligenceRuntime] = {}


def register_scan_runtime(scan_id: str, runtime: ScanIntelligenceRuntime) -> None:
    """Register an active scan runtime by scan_id."""
    _active_scan_runtimes[str(scan_id)] = runtime


def unregister_scan_runtime(scan_id: str) -> None:
    """Unregister an active scan runtime."""
    _active_scan_runtimes.pop(str(scan_id), None)


def get_scan_runtime(scan_id: str) -> Optional[ScanIntelligenceRuntime]:
    """Retrieve active ScanIntelligenceRuntime for a scan."""
    return _active_scan_runtimes.get(str(scan_id))


def get_scan_context_engine(scan_id: str) -> Optional[ContextEngine]:
    """Retrieve ContextEngine for an active scan."""
    rt = get_scan_runtime(scan_id)
    return rt.context_engine if rt else None


from app.agent_tools.registry import AgentToolRegistry
from app.mcp.executor import MCPToolExecutor


@dataclass(frozen=True)
class AnalysisRuntimeContext:
    """Transient repository intelligence runtime context. Never checkpointed."""

    scan_runtime: ScanIntelligenceRuntime
    agent_tools: Optional[AgentToolRegistry] = None
    mcp_executor: Optional[MCPToolExecutor] = None
    # Optional dependency injection for isolated evaluator runs. Production
    # execution leaves this unset and uses the canonical LLMRouter singleton.
    # This object is transient runtime context and is never written to state.
    llm_router: Any = None

    @property
    def context_engine(self) -> ContextEngine:
        return self.scan_runtime.context_engine

    @property
    def repository_graph(self) -> RepositoryGraph:
        return self.scan_runtime.repository_graph

    @property
    def evidence_store(self) -> EvidenceStore:
        return self.scan_runtime.evidence_store


def resolve_analysis_llm_router(runtime: Any = None, fallback: Any = None) -> Any:
    """Resolve an isolated router override, otherwise use RepoLens' canonical singleton."""
    context = getattr(runtime, "context", None) if runtime is not None else None
    injected = getattr(context, "llm_router", None)
    if injected is not None:
        return injected
    if callable(fallback):
        return fallback()
    from app.llm.router import get_llm_router

    return get_llm_router()
