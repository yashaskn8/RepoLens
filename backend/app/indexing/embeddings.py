"""Provider-neutral embedding abstraction and concrete adapters."""

from abc import ABC, abstractmethod
import logging
import math
import time
from typing import List, Optional

import httpx

from app.core.config import get_settings
from app.indexing.schemas import (
    EmbeddingRequest,
    EmbeddingResponse,
    EmbeddingResult,
)

logger = logging.getLogger(__name__)


def _validated_embedding_results(
    vectors: list[tuple[object, object]],
    *,
    expected_count: int,
) -> List[EmbeddingResult]:
    """Reject partial, repeated, non-finite, and inconsistent provider vectors."""
    if not isinstance(vectors, list) or len(vectors) != expected_count or expected_count < 1:
        raise RuntimeError("Embedding provider returned an incomplete result batch.")
    seen: set[int] = set()
    expected_dimensions: int | None = None
    results: List[EmbeddingResult] = []
    for index, vector in vectors:
        if (
            type(index) is not int
            or index < 0
            or index >= expected_count
            or index in seen
            or not isinstance(vector, list)
            or not vector
            or any(
                type(value) not in (int, float) or not math.isfinite(value)
                for value in vector
            )
        ):
            raise RuntimeError("Embedding provider returned malformed vector data.")
        if expected_dimensions is None:
            expected_dimensions = len(vector)
        elif len(vector) != expected_dimensions:
            raise RuntimeError("Embedding provider returned inconsistent vector dimensions.")
        seen.add(index)
        results.append(EmbeddingResult(index=index, vector=vector, dimensions=len(vector)))
    return sorted(results, key=lambda item: item.index)


class EmbeddingProvider(ABC):
    """Abstract interface for embedding providers.

    Concrete adapters must implement ``embed()`` which accepts
    an ``EmbeddingRequest`` and returns an ``EmbeddingResponse``.
    """

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Human-readable provider identifier."""

    @property
    @abstractmethod
    def default_model(self) -> str:
        """Default embedding model ID for this provider."""

    @property
    @abstractmethod
    def dimensions(self) -> int:
        """Output vector dimensionality for the default model."""

    @abstractmethod
    async def embed(self, request: EmbeddingRequest) -> EmbeddingResponse:
        """Generate embedding vectors for the given texts."""


# ---------------------------------------------------------------------------
# NVIDIA NV-EmbedCode Adapter (Primary)
# ---------------------------------------------------------------------------

class NvidiaEmbeddingAdapter(EmbeddingProvider):
    """NVIDIA NIM embedding adapter for nvidia/nv-embedcode-7b-v1.

    Uses the OpenAI-compatible ``/embeddings`` endpoint on the
    NVIDIA NIM base URL with ``input_type`` passthrough.
    """

    MODEL_ID: str = "nvidia/nv-embedcode-7b-v1"
    DIMENSIONS: int = 4096

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
    ):
        settings = get_settings()
        self.api_key = api_key or settings.NVIDIA_API_KEY
        self.base_url = (base_url or settings.NVIDIA_BASE_URL).rstrip("/")

    @property
    def provider_name(self) -> str:
        return "nvidia"

    @property
    def default_model(self) -> str:
        return self.MODEL_ID

    @property
    def dimensions(self) -> int:
        return self.DIMENSIONS

    async def embed(self, request: EmbeddingRequest) -> EmbeddingResponse:
        """Call NVIDIA NIM /embeddings endpoint."""
        if get_settings().AI_EXECUTION_MODE == "DETERMINISTIC":
            raise RuntimeError("Embedding inference is disabled by the execution mode.")
        model = request.model or self.default_model
        url = f"{self.base_url}/embeddings"
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }
        payload = {
            "model": model,
            "input": request.texts,
            "input_type": request.input_type,
            "encoding_format": "float",
        }

        settings = get_settings()
        timeout = settings.LLM_DEFAULT_TIMEOUT

        start = time.perf_counter()
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(url, json=payload, headers=headers)

        elapsed_ms = (time.perf_counter() - start) * 1000.0

        if resp.status_code != 200:
            raise RuntimeError(f"NVIDIA embedding request failed (HTTP {resp.status_code}).")

        try:
            data = resp.json()
            if not isinstance(data, dict) or not isinstance(data.get("data"), list):
                raise ValueError("invalid response")
            indexed = [
                (item.get("index"), item.get("embedding"))
                for item in data["data"]
                if isinstance(item, dict)
            ]
            embeddings = _validated_embedding_results(indexed, expected_count=len(request.texts))
        except (TypeError, ValueError, KeyError):
            raise RuntimeError("NVIDIA embedding provider returned invalid structured output.") from None

        usage = data.get("usage") or {}
        return EmbeddingResponse(
            embeddings=embeddings,
            model=data.get("model", model),
            provider=self.provider_name,
            dimensions=embeddings[0].dimensions if embeddings else self.DIMENSIONS,
            total_tokens=usage.get("total_tokens"),
        )


# ---------------------------------------------------------------------------
# Hugging Face Qwen3-Embedding Fallback Adapter
# ---------------------------------------------------------------------------

class HuggingFaceEmbeddingAdapter(EmbeddingProvider):
    """Hugging Face Inference API adapter for Qwen/Qwen3-Embedding-0.6B fallback."""

    MODEL_ID: str = "Qwen/Qwen3-Embedding-0.6B"
    DIMENSIONS: int = 1024

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
    ):
        settings = get_settings()
        self.api_key = api_key or settings.HUGGINGFACE_API_KEY
        self.base_url = (base_url or settings.HUGGINGFACE_BASE_URL).rstrip("/")

    @property
    def provider_name(self) -> str:
        return "huggingface"

    @property
    def default_model(self) -> str:
        return self.MODEL_ID

    @property
    def dimensions(self) -> int:
        return self.DIMENSIONS

    async def embed(self, request: EmbeddingRequest) -> EmbeddingResponse:
        """Call Hugging Face Inference API /embeddings endpoint."""
        if get_settings().AI_EXECUTION_MODE == "DETERMINISTIC":
            raise RuntimeError("Embedding inference is disabled by the execution mode.")
        model = request.model or self.default_model
        url = f"{self.base_url}/embeddings"
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }
        payload = {
            "model": model,
            "input": request.texts,
            "encoding_format": "float",
        }

        settings = get_settings()
        timeout = settings.LLM_DEFAULT_TIMEOUT

        start = time.perf_counter()
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(url, json=payload, headers=headers)

        elapsed_ms = (time.perf_counter() - start) * 1000.0

        if resp.status_code != 200:
            raise RuntimeError(f"HuggingFace embedding request failed (HTTP {resp.status_code}).")

        try:
            data = resp.json()
            if not isinstance(data, dict) or not isinstance(data.get("data"), list):
                raise ValueError("invalid response")
            indexed = [
                (item.get("index"), item.get("embedding"))
                for item in data["data"]
                if isinstance(item, dict)
            ]
            embeddings = _validated_embedding_results(indexed, expected_count=len(request.texts))
        except (TypeError, ValueError, KeyError):
            raise RuntimeError("Hugging Face embedding provider returned invalid structured output.") from None

        usage = data.get("usage") or {}
        return EmbeddingResponse(
            embeddings=embeddings,
            model=data.get("model", model),
            provider=self.provider_name,
            dimensions=embeddings[0].dimensions if embeddings else self.DIMENSIONS,
            total_tokens=usage.get("total_tokens"),
        )


# ---------------------------------------------------------------------------
# Cohere Embedding Adapter
# ---------------------------------------------------------------------------

class CohereEmbeddingAdapter(EmbeddingProvider):
    """Cohere embedding adapter for embed-english-v3.0 / embed-multilingual-v3.0."""

    MODEL_ID: str = "embed-english-v3.0"
    DIMENSIONS: int = 1024

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
    ):
        settings = get_settings()
        self.api_key = api_key or settings.COHERE_API_KEY
        self.base_url = (base_url or settings.COHERE_BASE_URL).rstrip("/")

    @property
    def provider_name(self) -> str:
        return "cohere"

    @property
    def default_model(self) -> str:
        settings = get_settings()
        return getattr(settings, "COHERE_EMBEDDING_MODEL", self.MODEL_ID)

    @property
    def dimensions(self) -> int:
        return self.DIMENSIONS

    async def embed(self, request: EmbeddingRequest) -> EmbeddingResponse:
        """Call Cohere /embed endpoint."""
        if get_settings().AI_EXECUTION_MODE == "DETERMINISTIC":
            raise RuntimeError("Embedding inference is disabled by the execution mode.")
        settings = get_settings()
        model = request.model or self.default_model
        if not self.api_key:
            raise RuntimeError("Cohere API key is not configured in settings or environment.")

        url = f"{self.base_url}/embed"
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }

        # Map input_type to Cohere v3 semantics
        input_type = "search_query" if request.input_type in ("query", "search_query") else "search_document"
        payload = {
            "model": model,
            "texts": request.texts,
            "input_type": input_type,
            "embedding_types": ["float"],
        }

        timeout = settings.LLM_DEFAULT_TIMEOUT
        start = time.perf_counter()
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(url, json=payload, headers=headers)

        elapsed_ms = (time.perf_counter() - start) * 1000.0

        if resp.status_code != 200:
            raise RuntimeError(f"Cohere embedding request failed (HTTP {resp.status_code}).")

        try:
            data = resp.json()
            if not isinstance(data, dict):
                raise ValueError("invalid response")
            raw_embeddings = data.get("embeddings")
            if isinstance(raw_embeddings, dict):
                raw_embeddings = raw_embeddings.get("float")
            if not isinstance(raw_embeddings, list):
                raise ValueError("invalid vectors")
            embeddings = _validated_embedding_results(
                list(enumerate(raw_embeddings)), expected_count=len(request.texts),
            )
        except (TypeError, ValueError, KeyError):
            raise RuntimeError("Cohere embedding provider returned invalid structured output.") from None

        meta = data.get("meta") or {}
        billed_units = meta.get("billed_units") or {}
        total_tokens = billed_units.get("input_tokens")

        return EmbeddingResponse(
            embeddings=embeddings,
            model=data.get("model", model),
            provider=self.provider_name,
            dimensions=embeddings[0].dimensions if embeddings else self.DIMENSIONS,
            total_tokens=total_tokens,
        )
