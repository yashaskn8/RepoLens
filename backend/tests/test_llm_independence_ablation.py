"""Provider-agnostic LLM-independence, cross-provider equivalence, and ablation assurance tests."""

from __future__ import annotations

import ast
import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from app.agents.verifier import run_verifier_agent
from app.analysis.python_correctness import python_correctness_findings
from app.core.config import get_settings
from app.graph.architecture_summary import summarize_repository_architecture
from app.ingestion.manifest import build_manifest
from app.llm.base import BaseLLMAdapter
from app.llm.capabilities import ModelCapabilityRegistry
from app.llm.exceptions import LLMError, ProviderFailureCode
from app.llm.gateway import CapabilityAIGateway
from app.llm.router import LLMRouter
from app.llm.types import LLMMessage, LLMProvider, LLMRequest, LLMResponse, ModelCapability, TaskPolicy
from app.schemas.enums import FindingStatus, Severity
from app.schemas.evidence import Evidence
from app.schemas.finding import Finding
from app.schemas.metadata import ModelExecutionMetadata


class _StubProviderAdapter(BaseLLMAdapter):
    """Interchangeable provider adapter used to test provider-agnostic routing and equivalence."""

    def __init__(self, provider: LLMProvider, model: str, payload: dict | None = None, fail: bool = False):
        self._provider = provider
        self._model = model
        self._payload = payload or {"label": "correctness", "confidence": "high"}
        self._fail = fail
        self.calls = 0

    @property
    def provider(self) -> LLMProvider:
        return self._provider

    @property
    def default_model(self) -> str:
        return self._model

    async def generate(self, request: LLMRequest) -> LLMResponse:
        self.calls += 1
        if self._fail:
            raise LLMError(
                f"{self._provider.value} unreachable",
                provider=self._provider,
                failure_code=ProviderFailureCode.UNAVAILABLE,
            )
        model_name = request.model or self._model
        return LLMResponse(
            content=json.dumps(self._payload, sort_keys=True),
            provider=self._provider,
            model=model_name,
            metadata=ModelExecutionMetadata(
                provider=self._provider.value,
                model_name=model_name,
                latency_ms=4.0,
                input_tokens=64,
                output_tokens=24,
            ),
        )


def test_deterministic_engine_operates_with_zero_llm_adapters_and_no_ollama(tmp_path: Path, monkeypatch):
    """Core indexing, architecture intelligence, and correctness detection run with 0 registered adapters."""
    settings = get_settings()
    monkeypatch.setattr(settings, "AI_EXECUTION_MODE", "DETERMINISTIC")
    monkeypatch.setattr(settings, "LOCAL_LLM_ENABLED", False)

    # Zero adapters registered in DETERMINISTIC mode — Ollama is neither required nor instantiated.
    router = LLMRouter()
    assert router._adapters == {}

    repo = tmp_path / "no-llm-repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.invalid"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=repo, check=True)
    files = {
        "pkg/core.py": (
            "def add_item(x, items=[]):\n"
            "    items.append(x)\n"
            "    return items\n"
        ),
        "pkg/worker.py": (
            "import time\n"
            "from pkg.core import add_item\n\n"
            "async def handle():\n"
            "    time.sleep(1)\n"
            "    return add_item(1)\n"
        ),
    }
    for rel, text in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

    manifest = build_manifest(str(repo), "https://example.invalid/no-llm/repo", sha)
    intel = summarize_repository_architecture(manifest, graph_coverage={"status": "COMPLETE"})
    assert intel["dependency_hubs"][0]["file_path"] == "pkg/core.py"
    assert intel["dependency_hubs"][0]["imported_by_count"] == 1

    core_findings = list(python_correctness_findings("pkg/core.py", ast.parse(files["pkg/core.py"])))
    worker_findings = list(python_correctness_findings("pkg/worker.py", ast.parse(files["pkg/worker.py"])))
    assert {f.rule_id for f in core_findings} == {"MUTABLE_DEFAULT_MUTATION"}
    assert {f.rule_id for f in worker_findings} == {"ASYNC_BLOCKING_CALL"}


@pytest.mark.asyncio
async def test_cross_provider_interchangeability_and_graceful_degradation(monkeypatch):
    """Identical requests produce equivalent validated output across distinct providers and fail closed when all are down."""
    settings = get_settings()
    monkeypatch.setattr(settings, "AI_EXECUTION_MODE", "HYBRID")
    monkeypatch.setattr(settings, "LOCAL_LLM_ENABLED", False)

    payload = {"category": "correctness", "severity": "medium"}
    adapter_a = _StubProviderAdapter(LLMProvider.GROQ, settings.MODEL_LIGHTWEIGHT_CLASSIFICATION, payload=payload)
    adapter_b = _StubProviderAdapter(LLMProvider.CLOUDFLARE, settings.CLOUDFLARE_DEFAULT_MODEL, payload=payload)

    req = LLMRequest(
        messages=[LLMMessage(role="user", content="Classify finding")],
        capability=ModelCapability.CLASSIFICATION,
        task_policy=TaskPolicy.LIGHTWEIGHT_CLASSIFICATION,
        json_mode=True,
    )

    router_a = LLMRouter(adapters={LLMProvider.GROQ: adapter_a})
    router_b = LLMRouter(adapters={LLMProvider.CLOUDFLARE: adapter_b})
    resp_a = await router_a.generate(req)
    resp_b = await router_b.generate(req)

    # Same canonical output across two distinct interchangeable providers without Ollama!
    assert json.loads(resp_a.content) == json.loads(resp_b.content) == payload
    assert resp_a.provider == LLMProvider.GROQ
    assert resp_b.provider == LLMProvider.CLOUDFLARE
    assert adapter_a.calls == 1 and adapter_b.calls == 1

    # Failover across providers when primary is unavailable -> seamless fallback to secondary.
    failing_primary = _StubProviderAdapter(LLMProvider.GROQ, settings.MODEL_LIGHTWEIGHT_CLASSIFICATION, fail=True)
    healthy_fallback = _StubProviderAdapter(LLMProvider.CLOUDFLARE, settings.CLOUDFLARE_DEFAULT_MODEL, payload=payload)
    router_failover = LLMRouter(adapters={LLMProvider.GROQ: failing_primary, LLMProvider.CLOUDFLARE: healthy_fallback})
    resp_failover = await router_failover.generate(req)
    assert resp_failover.provider == LLMProvider.CLOUDFLARE
    assert json.loads(resp_failover.content) == payload

    # When ALL providers are unavailable, gateway fails closed explicitly (never fabricates a response).
    down_a = _StubProviderAdapter(LLMProvider.GROQ, settings.MODEL_LIGHTWEIGHT_CLASSIFICATION, fail=True)
    down_b = _StubProviderAdapter(LLMProvider.CLOUDFLARE, settings.CLOUDFLARE_DEFAULT_MODEL, fail=True)
    router_down = LLMRouter(adapters={LLMProvider.GROQ: down_a, LLMProvider.CLOUDFLARE: down_b})
    with pytest.raises(LLMError):
        await router_down.generate(req)


@pytest.mark.asyncio
async def test_verifier_ablation_blocks_hallucinated_raw_llm_claims_without_llm(tmp_path: Path, monkeypatch):
    """Prove RepoLens's deterministic verifier rejects ungrounded raw-LLM claims with 0 LLM calls."""
    import uuid

    settings = get_settings()
    monkeypatch.setattr(settings, "AI_EXECUTION_MODE", "DETERMINISTIC")

    # Simulate a raw LLM emitting one hallucinated finding pointing to a nonexistent file/line.
    scan_id = uuid.uuid4()
    hallucinated = Finding(
        scan_id=scan_id,
        title="SQL injection in nonexistent handler",
        description="Raw LLM claims SQL injection on line 999.",
        severity=Severity.HIGH,
        status=FindingStatus.OPEN,
        category="security",
        evidences=[Evidence(file_path="app/does_not_exist.py", start_line=999, end_line=999)],
        source_tool="raw_llm",
    )
    result = await run_verifier_agent({
        "scan_id": str(scan_id),
        "tenant_id": "tenant-ablation",
        "repository_url": "https://example.invalid/ablation/repo",
        "commit_hash": "a" * 40,
        "manifest_summary": {"source_evidence_available": True, "total_files": 1},
        "candidate_findings": [hallucinated],
        "static_findings": [],
        "routes": [],
        "frontend_calls": [],
        "ai_admission": {},
        "model_executions": [],
        "completed_nodes": [],
        "errors": [],
    })
    # Raw unaugmented LLM would publish 1 unsupported HIGH claim; RepoLens rejects it with 0 LLM calls!
    assert result["verified_findings"] == []
    assert len(result["rejected_findings"]) == 1
    assert result["model_executions"] == []
