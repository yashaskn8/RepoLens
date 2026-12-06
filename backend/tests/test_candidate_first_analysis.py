"""Focused tests for deterministic V3 specialist hypotheses and evidence slices."""

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import pytest

from app.agents.bug import run_bug_agent
from app.agents.helpers import parse_llm_findings
from app.agents.revision import _contains_unsupported_new_claims
from app.agents.security import run_security_agent
from app.analysis.store import EvidenceStore
from app.specialist_candidates import (
    build_architecture_candidates,
    build_bug_candidates,
    build_security_flow_candidates,
)
from app.context.prompt import pack_repository_context
from app.context.engine import ContextEngine
from app.context.schemas import ContextBundle
from app.context.slices import build_evidence_slice
from app.graph.repository_graph import RepositoryGraph
from app.graph.schemas import EdgeKind, NodeKind
from app.indexing.schemas import ChunkSymbolKind, CodeChunk, INDEX_VERSION, content_hash
from app.ingestion.schemas import FileEntry, ParsedCall, ParsedSymbol, RepositoryManifest, SymbolKind
from app.retrieval.schemas import RetrievalChannel, RetrievalResult
from app.retrieval.service import RetrievalService
from app.llm.types import LLMProvider, LLMResponse
from app.schemas.metadata import ModelExecutionMetadata


def _chunk(
    chunk_id: str,
    content: str,
    *,
    file_path: str = "app.py",
    symbol: str = "handler",
    commit_sha: str = "a" * 40,
) -> CodeChunk:
    return CodeChunk(
        chunk_id=chunk_id,
        commit_sha=commit_sha,
        file_path=file_path,
        language="python",
        symbol=symbol,
        symbol_kind=ChunkSymbolKind.FUNCTION,
        start_line=1,
        end_line=max(1, len(content.splitlines())),
        content=content,
        content_hash=content_hash(content),
        index_version=INDEX_VERSION,
    )


def test_bug_candidates_detect_proven_swallow_but_not_guarded_handler():
    swallowed = _chunk(
        "chunk:swallow",
        "def load():\n    try:\n        work()\n    except Exception:\n        pass",
        symbol="load",
    )
    handled = _chunk(
        "chunk:handled",
        "def load():\n    try:\n        work()\n    except Exception:\n        raise",
        symbol="load_safe",
    )

    candidates = build_bug_candidates([swallowed, handled])

    assert [candidate.candidate_kind for candidate in candidates] == ["BROAD_EXCEPTION_SWALLOW"]
    assert candidates[0].evidence_refs == ["chunk:chunk:swallow"]


def test_bug_candidates_detect_blocking_call_only_inside_async_function():
    unsafe = _chunk(
        "chunk:async-blocking",
        "async def refresh():\n    time.sleep(2)",
        symbol="refresh",
    )
    safe = _chunk(
        "chunk:async-safe",
        "async def refresh_safe():\n    await asyncio.sleep(2)",
        symbol="refresh_safe",
    )

    candidates = build_bug_candidates([unsafe, safe])

    assert len(candidates) == 1
    assert candidates[0].candidate_kind == "ASYNC_BLOCKING_CALL"
    assert candidates[0].metadata["callee"] == "time.sleep"


def test_python_correctness_candidates_honor_shadowed_names():
    from app.indexing.chunker import chunk_file
    from app.ingestion.parser import parse_file_with_calls
    from app.semantics import build_semantic_program

    source = """import time

async def scheduled():
    time.sleep(1)

async def injected_clock(time):
    time.sleep(2)

async def send():
    return 1

def handle():
    send()

def stringify():
    send = str
    send(1)

class Exception(ValueError):
    pass

def recover():
    try:
        work()
    except Exception:
        pass

def ignore_all():
    try:
        work()
    except:
        pass
"""
    path = "binding_checks.py"
    symbols, calls = parse_file_with_calls(path, "python", source.encode())
    entry = FileEntry(path=path, language="python", lines_count=len(source.splitlines()), symbols=symbols, calls=calls)
    revision = "a" * 40
    manifest = RepositoryManifest(repository_url="https://github.com/example/repo", commit_hash=revision, files=[entry])
    chunks = chunk_file(entry, revision, source)
    program = build_semantic_program(manifest, chunks)
    assert any(assignment.binds_python_name for assignment in program.assignments)
    assert all("binds_python_name" not in assignment.model_dump() for assignment in program.assignments)
    candidates = build_bug_candidates(chunks, manifest=manifest, semantic_program=program)
    assert {(candidate.candidate_kind, candidate.metadata["source_line"]) for candidate in candidates} == {
        ("ASYNC_BLOCKING_CALL", 4),
        ("UNAWAITED_ASYNC_CALL", 13),
        ("BROAD_EXCEPTION_SWALLOW", 31),
    }


@pytest.mark.parametrize(
    ("body", "discard_is_unawaited"),
    [
        ("    yield 1", False),
        ("    if False:\n        yield 1", False),
        ("    async def nested():\n        yield 1\n    return 2", True),
        ("    callback = lambda: (yield 1)\n    return callback", True),
        ("    def nested(value=(yield 1)):\n        return value", False),
        ("    return 2", True),
    ],
)
def test_only_discarded_coroutines_are_unawaited(body, discard_is_unawaited):
    from app.indexing.chunker import chunk_file
    from app.ingestion.parser import parse_file_with_calls

    source = f"async def make_values():\n{body}\n\ndef handle():\n    make_values()"
    path = "result_contract.py"
    symbols, calls = parse_file_with_calls(path, "python", source.encode())
    entry = FileEntry(path=path, language="python", lines_count=len(source.splitlines()), symbols=symbols, calls=calls)
    revision = "a" * 40
    manifest = RepositoryManifest(repository_url="https://github.com/example/repo", commit_hash=revision, files=[entry])
    candidates = build_bug_candidates(chunk_file(entry, revision, source), manifest=manifest)
    assert [candidate.metadata["source_line"] for candidate in candidates
            if candidate.candidate_kind == "UNAWAITED_ASYNC_CALL"] == (
        [len(source.splitlines())] if discard_is_unawaited else []
    )


@pytest.mark.parametrize(
    ("header", "caller", "category", "expected"),
    [
        ("from time import sleep as delay", "async def run():\n    delay(1)", "ASYNC_BLOCKING_CALL", True),
        ("import time as clock", "async def run():\n    clock.sleep(1)", "ASYNC_BLOCKING_CALL", True),
        ("from time import sleep as delay", "async def run(delay):\n    delay(1)", "ASYNC_BLOCKING_CALL", False),
        ("from time import sleep as delay", "async def run():\n    from asyncio import sleep as delay\n    delay(1)", "ASYNC_BLOCKING_CALL", False),
        ("from time import sleep as delay\nfrom asyncio import sleep as delay", "async def run():\n    delay(1)", "ASYNC_BLOCKING_CALL", False),
        ("from time import sleep as delay\ndelay = str", "async def run():\n    delay(1)", "ASYNC_BLOCKING_CALL", False),
        ("from .time import sleep as delay", "async def run():\n    delay(1)", "ASYNC_BLOCKING_CALL", False),
        ("async def submit():\n    return 1", "def run():\n    send = submit\n    send()", "UNAWAITED_ASYNC_CALL", True),
        ("async def submit():\n    yield 1", "def run():\n    send = submit\n    send()", "UNAWAITED_ASYNC_CALL", False),
        ("async def submit():\n    return 1", "def run(submit):\n    send = submit\n    send()", "UNAWAITED_ASYNC_CALL", False),
        ("async def submit():\n    return 1", "def run(flag):\n    if flag:\n        send = submit\n    send()", "UNAWAITED_ASYNC_CALL", False),
        ("async def submit():\n    return 1", "async def run():\n    send = submit\n    await send()", "UNAWAITED_ASYNC_CALL", False),
        ("async def submit():\n    return 1", "def run():\n    send = submit\n    send = str\n    send()", "UNAWAITED_ASYNC_CALL", False),
        ("async def submit():\n    return 1", "def run():\n    send()\n    send = submit", "UNAWAITED_ASYNC_CALL", False),
        ("async def submit():\n    return 1", "def run():\n    send = (submit,)\n    send()", "UNAWAITED_ASYNC_CALL", False),
        ("async def submit():\n    return 1", "def run():\n    send = submit\n    for send in (str,):\n        send()", "UNAWAITED_ASYNC_CALL", False),
        ("async def submit():\n    return 1\nsubmit = str", "def run():\n    send = submit\n    send()", "UNAWAITED_ASYNC_CALL", False),
    ],
)
def test_python_correctness_resolves_unambiguous_aliases(header, caller, category, expected):
    from app.indexing.chunker import chunk_file
    from app.ingestion.parser import parse_file_with_calls

    source = f"{header}\n\n{caller}\n"
    path = "alias_contract.py"
    symbols, calls = parse_file_with_calls(path, "python", source.encode())
    revision = "a" * 40
    entry = FileEntry(path=path, language="python", lines_count=len(source.splitlines()), symbols=symbols, calls=calls)
    manifest = RepositoryManifest(repository_url="https://github.com/example/repo", commit_hash=revision, files=[entry])
    candidates = build_bug_candidates(chunk_file(entry, revision, source), manifest=manifest)
    matches = [candidate for candidate in candidates if candidate.candidate_kind == category]
    if expected:
        assert [candidate.metadata["source_line"] for candidate in matches] == [len(source.splitlines())]
        assert len(matches[0].evidence_refs) >= (2 if category == "UNAWAITED_ASYNC_CALL" else 1)
    else:
        assert not matches


def test_security_flow_candidate_carries_guard_counter_evidence():
    source = "def download(path):\n    safe = resolve_safe_path(root, path)\n    return open(safe)"
    chunk = _chunk("chunk:download", source, symbol="download")
    manifest = RepositoryManifest(
        repository_url="https://github.com/org/repo",
        commit_hash="a" * 40,
        files=[
            FileEntry(
                path="app.py",
                language="python",
                lines_count=3,
                symbols=[
                    ParsedSymbol(
                        name="GET /download",
                        kind=SymbolKind.FASTAPI_ROUTE,
                        start_line=1,
                        end_line=3,
                        details={"handler": "download", "http_method": "GET", "path": "/download"},
                    )
                ],
                calls=[
                    ParsedCall(
                        callee="resolve_safe_path",
                        callee_name="resolve_safe_path",
                        line_number=2,
                        caller_name="download",
                    ),
                    ParsedCall(
                        callee="open",
                        callee_name="open",
                        line_number=3,
                        caller_name="download",
                    ),
                ],
            )
        ],
    )

    candidates = build_security_flow_candidates(manifest, [chunk])

    assert len(candidates) == 1
    assert candidates[0].candidate_kind == "INPUT_TO_FILESYSTEM"
    assert candidates[0].metadata["flow_certainty"] == "POSSIBLE_EDGE"
    assert candidates[0].counter_evidence == ["resolve_safe_path"]


def test_security_source_candidates_detect_dynamic_sql_and_unsafe_cookie_only():
    chunks = [
        _chunk(
            "chunk:sql",
            "def lookup(user_id):\n    cursor.execute(f'SELECT * FROM users WHERE id={user_id}')",
            symbol="lookup",
        ),
        _chunk(
            "chunk:cookie",
            "def session(response, token):\n    response.set_cookie(key='sid', value=token)",
            symbol="session",
        ),
        _chunk(
            "chunk:safe-cookie",
            "def safe(response, token):\n    response.set_cookie(key='sid', value=token, secure=True, httponly=True, samesite='lax')",
            symbol="safe",
        ),
    ]
    manifest = RepositoryManifest(
        repository_url="https://github.com/org/repo",
        commit_hash="a" * 40,
        files=[],
    )

    candidates = build_security_flow_candidates(manifest, chunks)

    assert {candidate.candidate_kind for candidate in candidates} == {
        "DYNAMIC_SQL_CONSTRUCTION",
        "INSECURE_COOKIE_ATTRIBUTES",
    }
    assert all("chunk:safe-cookie" not in candidate.evidence_refs for candidate in candidates)


def test_architecture_cycle_is_candidate_but_acyclic_graph_is_not():
    chunks = [
        _chunk("chunk:a", "from b import value", file_path="a.py", symbol="a"),
        _chunk("chunk:b", "from a import value", file_path="b.py", symbol="b"),
    ]
    cyclic = RepositoryGraph()
    cyclic.add_node("file:a.py", NodeKind.FILE, "a.py", "a.py")
    cyclic.add_node("file:b.py", NodeKind.FILE, "b.py", "b.py")
    cyclic.add_edge("file:a.py", "file:b.py", EdgeKind.IMPORTS)
    cyclic.add_edge("file:b.py", "file:a.py", EdgeKind.IMPORTS)
    acyclic = RepositoryGraph()
    acyclic.add_node("file:a.py", NodeKind.FILE, "a.py", "a.py")
    acyclic.add_node("file:b.py", NodeKind.FILE, "b.py", "b.py")
    acyclic.add_edge("file:a.py", "file:b.py", EdgeKind.IMPORTS)

    cycle_candidates = build_architecture_candidates(cyclic, chunks)

    assert len(cycle_candidates) == 1
    assert cycle_candidates[0].candidate_kind == "DEPENDENCY_CYCLE"
    assert set(cycle_candidates[0].evidence_refs) == {"chunk:chunk:a", "chunk:chunk:b"}
    assert build_architecture_candidates(acyclic, chunks) == []


def test_evidence_slice_is_commit_bound_and_exposes_counter_evidence():
    chunk = _chunk(
        "chunk:download",
        "def download(path):\n    safe = resolve_safe_path(root, path)\n    return open(safe)",
        symbol="download",
    )
    candidate = build_bug_candidates([
        _chunk(
            "chunk:swallow",
            "def load():\n    try:\n        work()\n    except Exception:\n        pass",
            symbol="load",
        )
    ])[0]
    candidate.evidence_refs = [f"chunk:{chunk.chunk_id}"]
    candidate.counter_evidence = ["resolve_safe_path"]
    result = RetrievalResult(
        chunk_id=chunk.chunk_id,
        score=1.0,
        source_channels=[RetrievalChannel.EXACT],
        chunk=chunk,
    )
    packed = pack_repository_context(
        ContextBundle(
            scan_id="scan-1",
            query="download",
            analysis_intent="security",
            relevant_chunks=[result],
        ),
        token_budget=512,
    )

    evidence_slice = build_evidence_slice(
        scan_id="scan-1",
        commit_sha="a" * 40,
        candidate=candidate,
        packed=packed,
    )

    assert evidence_slice is not None
    assert evidence_slice.primary_evidence_refs == ["chunk:chunk:download"]
    assert evidence_slice.counter_evidence_refs == ["chunk:chunk:download"]
    assert build_evidence_slice(
        scan_id="scan-1",
        commit_sha="b" * 40,
        candidate=candidate,
        packed=packed,
    ) is None


def test_revision_rejects_any_unanchored_new_claims():
    assert _contains_unsupported_new_claims({"new_claims": []}) is False
    assert _contains_unsupported_new_claims({}) is False
    assert _contains_unsupported_new_claims({"new_claims": ["new assertion"]}) is True
    assert _contains_unsupported_new_claims({"new_claims": "new assertion"}) is True


def test_candidate_grounding_rejects_cross_hypothesis_evidence():
    metadata = ModelExecutionMetadata(model_name="test-model", provider="test")
    evidence_index = {
        "chunk:one": {
            "kind": "chunk",
            "file_path": "one.py",
            "start_line": 1,
            "end_line": 1,
            "code_snippet": "danger()",
        }
    }
    base = {
        "title": "Candidate",
        "description": "Candidate description",
        "severity": "MEDIUM",
        "category": "correctness",
        "candidate_id": "candidate:one",
        "evidence_refs": ["chunk:one"],
        "source_behavior": "danger is called",
        "trigger_condition": "the path executes",
        "failure_mechanism": "danger fails",
        "impact_claim": "the request fails",
        "counter_evidence_considered": [],
    }

    rejected = parse_llm_findings(
        json.dumps({"findings": [base]}),
        uuid4(),
        "correctness",
        metadata,
        evidence_index,
        candidate_evidence={"candidate:one": {"chunk:two"}},
    )
    accepted = parse_llm_findings(
        json.dumps({"findings": [base]}),
        uuid4(),
        "correctness",
        metadata,
        evidence_index,
        candidate_evidence={"candidate:one": {"chunk:one"}},
    )

    assert rejected == []
    assert len(accepted) == 1
    assert len(accepted[0].model_metadata.extra_metadata["atomic_claims"]) == 5


@pytest.mark.asyncio
async def test_bug_agent_reasons_over_candidate_slice_not_generic_discovery():
    chunk = _chunk(
        "chunk:swallow",
        "def load():\n    try:\n        work()\n    except Exception:\n        pass",
        symbol="load",
    )
    candidate = build_bug_candidates([chunk])[0]
    manifest = RepositoryManifest(
        repository_url="https://github.com/org/repo",
        commit_hash="a" * 40,
        files=[FileEntry(path="app.py", language="python", lines_count=5)],
    )
    context_engine = ContextEngine(
        EvidenceStore(manifest=manifest),
        retrieval_service=RetrievalService(chunks=[chunk]),
    )
    runtime = SimpleNamespace(context=SimpleNamespace(context_engine=context_engine))
    router = AsyncMock()
    router.generate.return_value = LLMResponse(
        content=json.dumps({"confidence": 0.9, "findings": []}),
        model="laguna-test",
        provider=LLMProvider.HUGGINGFACE,
        metadata=ModelExecutionMetadata(model_name="laguna-test", provider="huggingface"),
    )
    state = {
        "scan_id": str(uuid4()),
        "commit_hash": "a" * 40,
        "manifest_summary": {"total_files": 1},
        "routes": [],
        "deterministic_correctness_candidates": [candidate.model_dump(mode="json")],
        "ai_admission": {
            "bug": {
                "decision": "CLOUD_REQUIRED",
                "reason": "candidate unresolved",
                "evidence_count": 1,
                "unresolved": True,
                "priority": 90,
                "max_output_tokens": 1024,
            }
        },
    }

    with patch("app.agents.bug.get_llm_router", return_value=router):
        result = await run_bug_agent(state, runtime)

    request = router.generate.await_args.args[0]
    user_prompt = request.messages[1].content
    assert candidate.candidate_id in user_prompt
    assert candidate.evidence_refs[0] in user_prompt
    assert "logic bug null exception async handling race condition" not in user_prompt
    assert result["candidate_findings"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["defect", "clean", "unknown_citation", "truncated", "large", "test_only"])
async def test_bounded_bug_review_keeps_citations_and_admission_enforced(case):
    comparator = ">" if case == "clean" else ">="
    source = (
        "def reserve(requested, available):\n"
        '    """Reserve any nonnegative request up to the available capacity."""\n'
        f"    if requested < 0 or requested {comparator} available:\n"
        "        return False\n"
        "    return True\n"
    )
    file_path = "tests/test_reservation.py" if case == "test_only" else "capacity.py"
    chunk = _chunk("capacity-reserve", source, file_path=file_path, symbol="reserve")
    assert not build_bug_candidates([chunk])
    retrieval = RetrievalService(chunks=[chunk], embedding_provider=AsyncMock(), reranker=AsyncMock())
    context_engine = ContextEngine(
        EvidenceStore(RepositoryManifest(repository_url="https://github.com/fixture/inventory", commit_hash="a" * 40)),
        retrieval_service=retrieval,
    )
    router = AsyncMock()
    runtime = SimpleNamespace(context=SimpleNamespace(context_engine=context_engine, llm_router=router))

    async def scripted_response(request):
        assert request.max_tokens == 880
        assert request.budget.max_ai_calls == 1
        evidence = json.loads(request.messages[1].content.split("<UNTRUSTED_REPOSITORY_DATA>")[1].split(
            "</UNTRUSTED_REPOSITORY_DATA>",
        )[0])
        assert len(evidence["hypotheses"]) == 1
        candidate = evidence["hypotheses"][0]
        assert "No fault is assumed" in candidate["deterministic_reason"]
        findings = [] if case == "clean" else [{
            "candidate_id": candidate["candidate_id"],
            "title": "Exact-capacity reservation is rejected",
            "description": "The upper bound incorrectly excludes equality.",
            "severity": "LOW",
            "category": "correctness",
            "evidence_refs": ["chunk:unavailable" if case == "unknown_citation" else f"chunk:{chunk.chunk_id}"],
            "source_behavior": "The comparison rejects equality.",
            "trigger_condition": "The nonnegative request equals the available capacity.",
            "failure_mechanism": "The greater-or-equal guard returns False.",
            "impact_claim": "An allowed exact-capacity request fails.",
            "counter_evidence_considered": ["The separate negative-request guard does not apply."],
            "mitigation_guidance": "Use a strict upper-bound check.",
        }]
        return LLMResponse(
            content=json.dumps({"confidence": 0.9, "findings": findings}),
            model="structured-test",
            provider=LLMProvider.NVIDIA,
            metadata=ModelExecutionMetadata(model_name="structured-test", provider="nvidia"),
        )

    router.generate.side_effect = scripted_response
    result = await run_bug_agent({
        "scan_id": str(uuid4()),
        "commit_hash": "a" * 40,
        "source_evidence_available": True,
        "manifest_summary": {
            "total_files": 1,
            "index_authority": {"snapshot_id": "test"},
            "index_coverage": {
                "indexed_files": 65 if case == "large" else 1,
                "inventory_complete": True,
                "manifest_truncated": case == "truncated",
            },
        },
        "deterministic_correctness_candidates": [],
    }, runtime)

    retrieval.embedding_provider.embed.assert_not_awaited()
    retrieval.reranker.rerank.assert_not_awaited()
    if case in {"truncated", "large", "test_only"}:
        router.generate.assert_not_awaited()
    else:
        router.generate.assert_awaited_once()
        assert result["specialist_opportunity"]["candidate_source"] == "SOURCE_REVIEW"
        assert result["specialist_opportunity"]["completion_reason"] == (
            "MODEL_INVALID_OUTPUT" if case == "unknown_citation" else "MODEL_COMPLETED"
        )

    if case == "defect":
        finding, = result["candidate_findings"]
        assert finding.evidences[0].file_path == file_path
        assert finding.evidences[0].start_line == 1
        assert finding.verification_verdict is None
    else:
        assert result["candidate_findings"] == []


@pytest.mark.asyncio
async def test_security_agent_passes_possible_flow_and_guard_to_specialist():
    source = "def download(path):\n    safe = resolve_safe_path(root, path)\n    return open(safe)"
    chunk = _chunk("chunk:download", source, symbol="download")
    manifest = RepositoryManifest(
        repository_url="https://github.com/org/repo",
        commit_hash="a" * 40,
        files=[
            FileEntry(
                path="app.py",
                language="python",
                lines_count=3,
                symbols=[
                    ParsedSymbol(
                        name="GET /download",
                        kind=SymbolKind.FASTAPI_ROUTE,
                        start_line=1,
                        end_line=3,
                        details={"handler": "download"},
                    )
                ],
                calls=[
                    ParsedCall(callee="resolve_safe_path", callee_name="resolve_safe_path", line_number=2, caller_name="download"),
                    ParsedCall(callee="open", callee_name="open", line_number=3, caller_name="download"),
                ],
            )
        ],
    )
    candidate = build_security_flow_candidates(manifest, [chunk])[0]
    context_engine = ContextEngine(
        EvidenceStore(manifest=manifest),
        retrieval_service=RetrievalService(chunks=[chunk]),
    )
    runtime = SimpleNamespace(context=SimpleNamespace(context_engine=context_engine))
    router = AsyncMock()
    router.generate.return_value = LLMResponse(
        content=json.dumps({"confidence": 0.9, "findings": []}),
        model="security-test",
        provider=LLMProvider.GROQ,
        metadata=ModelExecutionMetadata(model_name="security-test", provider="groq"),
    )
    state = {
        "scan_id": str(uuid4()),
        "commit_hash": "a" * 40,
        "static_findings": [],
        "languages": {"python": 1},
        "frameworks": ["FastAPI"],
        "deterministic_security_flow_candidates": [candidate.model_dump(mode="json")],
        "ai_admission": {
            "security": {
                "decision": "CLOUD_REQUIRED",
                "reason": "flow unresolved",
                "evidence_count": 1,
                "unresolved": True,
                "priority": 100,
                "max_output_tokens": 1024,
            }
        },
    }

    with patch("app.agents.security.get_llm_router", return_value=router):
        await run_security_agent(state, runtime)

    user_prompt = router.generate.await_args.args[0].messages[1].content
    assert "POSSIBLE_EDGE" in user_prompt
    assert "resolve_safe_path" in user_prompt
    assert candidate.evidence_refs[0] in user_prompt


def test_security_flow_candidates_admit_unsanitized_cmdi_and_dynamic_sql_variable():
    cmdi_chunk = _chunk(
        "chunk:cmdi",
        "def ping(host):\n    cmd = f'ping -c 1 {host}'\n    return subprocess.run(cmd, shell=True)",
        file_path="app/net.py",
        symbol="ping",
    )
    sanitized_cmdi = _chunk(
        "chunk:sanitized-cmdi",
        "def run_safe(spec):\n    clean = sanitize_external_command(spec)\n    return subprocess.run(clean, shell=True)",
        file_path="app/safe_net.py",
        symbol="run_safe",
    )
    sqli_chunk = _chunk(
        "chunk:sqli-var",
        "def search(name):\n    query = f\"SELECT * FROM t WHERE n = '{name}'\"\n    cursor.execute(query)",
        file_path="app/db.py",
        symbol="search",
    )
    manifest = RepositoryManifest(
        repository_url="https://github.com/org/repo",
        commit_hash="a" * 40,
        files=[],
    )

    candidates = build_security_flow_candidates(manifest, [cmdi_chunk, sanitized_cmdi, sqli_chunk])
    kinds = {(item.candidate_kind, item.metadata.get("file_path")) for item in candidates}
    assert ("INPUT_TO_COMMAND", "app/net.py") in kinds
    assert ("DYNAMIC_SQL_CONSTRUCTION", "app/db.py") in kinds
    assert all(item.metadata.get("file_path") != "app/safe_net.py" for item in candidates)


def test_parse_llm_findings_binds_candidate_kind_to_rule_id():
    metadata = ModelExecutionMetadata(model_name="test-model", provider="test")
    evidence_index = {
        "chunk:one": {
            "kind": "chunk",
            "file_path": "app/workers/event_consumer.py",
            "start_line": 3,
            "end_line": 6,
            "code_snippet": "async def handle(): time.sleep(2.0)",
        }
    }
    payload = {
        "confidence": 0.9,
        "findings": [{
            "candidate_id": "candidate:one",
            "title": "Blocking call in async function",
            "description": "Calls time.sleep inside async def.",
            "severity": "MEDIUM",
            "category": "correctness",
            "evidence_refs": ["chunk:one"],
            "source_behavior": "handle is async",
            "trigger_condition": "handle is awaited",
            "failure_mechanism": "time.sleep blocks event loop",
            "impact_claim": "stalls concurrent tasks",
            "counter_evidence_considered": [],
        }],
    }
    findings = parse_llm_findings(
        json.dumps(payload),
        uuid4(),
        "correctness",
        metadata,
        evidence_index,
        candidate_evidence={"candidate:one": {"chunk:one"}},
        candidate_metadata={"candidate:one": {"candidate_kind": "ASYNC_BLOCKING_CALL"}},
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "ASYNC_BLOCKING_CALL"
    assert findings[0].model_metadata.extra_metadata["candidate_kind"] == "ASYNC_BLOCKING_CALL"
