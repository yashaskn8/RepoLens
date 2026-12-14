import os
import subprocess
from contextlib import contextmanager
from textwrap import dedent
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from app.cli.create_operator import create_or_elevate_operator
from app.core.config import get_settings
from app.core.database import get_db
from app.execution.dispatcher import DurableWorkDispatcher
from app.indexing.persistent import PersistentIndex
from app.ingestion.clone import safe_git_environment
from app.main import app
from app.models.base import Base
from app.models.execution import WorkItemModel
from app.models.intelligence import IndexPinModel
from app.models.scan import ScanModel
from app.services.auth_service import AuthService
from app.services.causal_investigation import CausalInvestigation, _python, investigate
from app.services.source_review import SourceReadError, SourceReference, SourceTarget


def test_python_anchors_skip_annotations_and_report_unsupported_input_domain():
    source = (
        "from __future__ import annotations\n"
        "def average(items: list[dict[str, int]], count: int) -> list[int]:\n"
        "    unused: dict[str, int] = {}\n"
        "    extra: list[tuple[int, int]] = []\n"
        "    other: list[int] = []\n"
        "    return items[0] / count\n"
    )
    report = CausalInvestigation(investigation_id="typed-fixture", revision="a" * 40)
    reference = SourceReference(path="average.py", language="python", start=1, end=6,
                                blob="b" * 40, sha256="c" * 64, projection="index")
    _python(reference, source.encode(), report)

    candidate, = report.candidate_assessments
    assert (candidate.line, candidate.disposition, candidate.reason) == (6, "UNRESOLVED", "PYTHON_PATH_INPUT_DOMAIN_UNSUPPORTED")
    assert candidate.stages == ["SOURCE_VERIFIED", "DISCOVERED", "SCOPE_RESOLVED"]
    assert [(attempt.anchor, attempt.status) for attempt in report.engines] == [(6, "UNSUPPORTED")]
    assert all(item.state == "UNRESOLVED" for item in report.hypotheses)


def test_late_function_gets_path_budget_and_reports_skipped_anchors():
    source = "def unpack(x):\n" + "    item = x[0]\n" * 20 + "def divide(n):\n    return 42 // n\n"
    report = CausalInvestigation(investigation_id="anchors", revision="a" * 40)
    ref = SourceReference(path="calc.py", language="python", start=1, end=23,
                          blob="b"*40, sha256="c"*64, projection="test")
    _python(ref, source.encode(), report)
    assert any(h.code == "ZERO_DIVISOR" and h.location.start == 23 for h in report.hypotheses)
    assert len([e for e in report.engines if e.engine == "PYTHON_PATH_INTERPRETER"]) == 4
    assert report.coverage.skipped_path_anchors == 17


def test_solver_failure_is_visible_even_when_engine_list_is_full(monkeypatch):
    from app.services import causal_investigation as causal
    from app.services.repository_chat import investigation_answer

    def timeout(*args, on_engine, **kwargs):
        on_engine("NATIVE_Z3_REQUEST", 1)
        on_engine("NATIVE_Z3_PARENT_TIMEOUT", 1)

    monkeypatch.setattr(causal, "find_witness", timeout)
    report = CausalInvestigation(investigation_id="timeout", revision="a" * 40)
    report.engines.extend(causal.EngineResult(engine="PYTHON_PATH_INTERPRETER", status="EXECUTED")
                          for _ in range(12))
    ref = SourceReference(path="test.py", language="python", start=1, end=2,
                          blob="b"*40, sha256="c"*64, projection="test")
    _python(ref, b"def safe(x):\n    return x / 2\n", report)
    assert report.hypotheses[0].state == "UNRESOLVED"
    answer = investigation_answer(report, "verification")
    assert any("NATIVE_Z3_PARENT_TIMEOUT" in message for message in answer["details"])


def test_clock_history_discovers_and_replays_a_method_division():
    original = dedent("""
        from collections import deque as Buffer
        from threading import RLock
        from time import monotonic as ticks

        class Rates:
            def __init__(self, count=2):
                self.samples = Buffer(maxlen=8)
                self.minimum = count
                self.guard = RLock()
                self.total = 0

            def measure(self):
                with self.guard:
                    sample = ticks()
                    points = self.samples
                    points.append((sample, self.total))
                    self.total = 0
                    if len(points) < self.minimum:
                        result = 0
                    else:
                        result = sum(value for _, value in points) / (sample - points[0][0])
                    return result
    """).lstrip()

    def analyze(text):
        report = CausalInvestigation(investigation_id="clock-history", revision="a" * 40)
        reference = SourceReference(path="rates.py", language="python", start=1, end=len(text.splitlines()),
                                    blob="b" * 40, sha256="c" * 64, projection="test")
        _python(reference, text.encode(), report)
        return next(item for item in report.candidate_assessments if item.check == "PYTHON_CLOCK_HISTORY"), report

    candidate, report = analyze(original)
    assert candidate.disposition == "CONDITIONAL"
    assert "WITNESS_REPLAYED" in candidate.stages
    witness, = (item for item in report.hypotheses if item.state == "CONDITIONAL")
    assert witness.code == "ZERO_DIVISOR" and witness.function == "measure" and witness.location.start == 21
    assert witness.witness["calls"] == 2

    guarded = original.replace("if len(points) < self.minimum:", "if len(points) < self.minimum or sample == points[0][0]:")
    candidate, report = analyze(guarded)
    assert candidate.disposition == "UNRESOLVED"
    assert "WITNESS_REPLAYED" not in candidate.stages
    assert all(item.state == "UNRESOLVED" for item in report.hypotheses)

    blocked = original.replace("points = self.samples", "unused = unbound_name\n            points = self.samples")
    candidate, report = analyze(blocked)
    assert candidate.reason == "CLOCK_HISTORY_SCOPE_UNSUPPORTED"
    assert all(item.state == "UNRESOLVED" for item in report.hypotheses)


@pytest.fixture
def causal_app(tmp_path, monkeypatch):
    postgres_url = os.environ.get("REPOLENS_POSTGRES_TEST_URL")
    if postgres_url:
        postgres_url = postgres_url.replace("postgresql://", "postgresql+psycopg://", 1)
        schema = "causal_" + uuid4().hex
        engine = create_engine(postgres_url, connect_args={"options": f"-c search_path={schema}"})
    else:
        schema = None
        engine = create_engine(f"sqlite:///{(tmp_path / 'causal.db').as_posix()}")
    with engine.begin() as conn:
        if schema:
            conn.execute(text(f"CREATE SCHEMA {schema}"))
        Base.metadata.create_all(conn)
    sessions = sessionmaker(engine)

    def override_db():
        with sessions() as db:
            yield db

    monkeypatch.setitem(app.dependency_overrides, get_db, override_db)
    try:
        with sessions() as db:
            user = create_or_elevate_operator(db, email="causal@example.com", password="CausalFixturePassword1!")
            session, csrf, _ = AuthService(db).create_session(user)
            with TestClient(app) as client:
                client.cookies.set("repolens_session", session)
                client.cookies.set("repolens_csrf", csrf)
                client.headers["X-CSRF-Token"] = csrf
                yield client, db, sessions
    finally:
        if schema:
            with engine.begin() as conn:
                conn.execute(text(f"DROP SCHEMA {schema} CASCADE"))
        engine.dispose()


def pinned_sources(tmp_path, sources):
    repo = tmp_path / "causal"
    repo.mkdir()

    def git(*arguments):
        return subprocess.check_output(["git", "-C", str(repo), *arguments], text=True,
                                       env=safe_git_environment()).strip()

    git("init", "-q")
    git("config", "user.name", "Causal correctness fixture")
    git("config", "user.email", "fixture@example.com")
    for path, source in sources.items():
        (repo / path).write_text(source, encoding="utf-8")
    git("add", "--", *sources)
    git("commit", "-qm", "Pinned correctness fixture")
    return repo, git, git("rev-parse", "HEAD")


def test_late_proof_survives_full_display_budget(tmp_path, monkeypatch):
    from app.benchmarks.causal_history import investigate_revision
    from app.services import causal_investigation as causal
    from app.services.repository_chat import investigation_answer

    def blocked(*args, **kwargs):
        pytest.fail("Unexpected inference")

    monkeypatch.setattr("app.llm.gateway.CapabilityAIGateway.generate", blocked)
    for adapter in ("NvidiaEmbeddingAdapter", "HuggingFaceEmbeddingAdapter", "CohereEmbeddingAdapter"):
        monkeypatch.setattr(f"app.indexing.embeddings.{adapter}.embed", blocked)
    noisy = "".join(f"def divide{i}(n):\n    return {i+1} // n\n" for i in range(4))
    files = {f"early{i}.py": noisy for i in range(6)}
    files["zrate.py"] = 'def rate(n):\n    """>>> rate(0)\n    0\n    """\n    return 10 // n\n'
    repo, git, revision = pinned_sources(tmp_path, files)
    url = "https://github.com/example/causal-correctness.git"
    report, _ = investigate_revision(repo, url, revision)
    assert report.status == "VERIFIED_STATIC_DEFECT", report.coverage
    assert len(report.hypotheses) == causal.MAX_HYPOTHESES
    assert report.coverage.eligible_files == report.coverage.dispatched_files == len(files)
    assert report.coverage.omitted_hypotheses == 1
    proof = report.hypotheses[0].witness["certificate"]
    assert proof["revision"] == revision
    assert proof["blob"] == git("rev-parse", f"{revision}:zrate.py")
    answer = investigation_answer(report, "cause")
    assert "ZeroDivisionError" in answer["markdown"]
    assert any(c["path"] == "zrate.py" and c["label"] == "Documented output contract"
               for c in answer["citations"])
    monkeypatch.setattr(causal, "MAX_FILES", 2)
    limited, _ = investigate_revision(repo, url, revision)
    assert limited.coverage.dispatched_files == 2
    assert limited.coverage.eligible_files == 7
    assert limited.coverage.inventory_complete
    assert "INVESTIGATION_TIME_OR_FILE_LIMIT" in limited.limitations
    assert limited.status == "CONDITIONAL"


def test_slice_queue_survives_unresolved_detail_limit(tmp_path, monkeypatch):
    from app.benchmarks.causal_history import investigate_revision
    from app.services import causal_investigation as causal

    monkeypatch.setattr(causal, "MAX_CANDIDATE_RECORDS", 5)

    files = {f"early{i}.py": "def identity(n):\n    return n // 1\n" for i in range(10)}
    files.update({
        "measure.py": "from units import scale\ndef measure(total, n):\n    return total / scale(n)\n",
        "units.py": "from factors import offset\ndef scale(n):\n    return offset(n) * 2\n",
        "factors.py": "def offset(n):\n    return n - 1\n",
    })
    repo, _, revision = pinned_sources(tmp_path, files)
    report, _ = investigate_revision(repo, "https://github.com/example/measure.git", revision)
    assert "INVESTIGATION_UNRESOLVED_DETAIL_LIMIT" in report.limitations
    assert report.status == "UNKNOWN"
    result, = report.dependency_slices
    assert report.coverage.omitted_candidates > 0
    assert len(report.candidate_assessments) == 5
    assert (result.path, result.anchor) == ("measure.py", 3)
    assert set(result.certificate["files"]) == {"measure.py", "units.py", "factors.py"}
    assert all(result.certificate["files"][ref.path]["sha256"] == ref.sha256
               for ref in report.evidence if ref.path in result.certificate["files"])


def test_verified_candidate_survives_full_ledger(monkeypatch):
    from app.services import causal_investigation as causal

    monkeypatch.setattr(causal, "MAX_CANDIDATE_RECORDS", 2)
    report = CausalInvestigation(investigation_id="retention", revision="a" * 40)
    for i, state in enumerate(("UNRESOLVED", "CONDITIONAL", "VERIFIED", "UNRESOLVED"), 1):
        causal._record_candidate(report, "unit.py", i, "PYTHON_PATH_INTERPRETER", state, "reason")
    assert {row.line for row in report.candidate_assessments} == {2, 3}
    assert report.coverage.omitted_candidates == 2


@pytest.mark.parametrize("text,lines", [
    ("def f(x, /, *, x): pass\n", (1, 1)),
    ("class A:\n    def f(self, a,\n          a): pass\n", (2, 3)),
    ("if False:\n    draw(x=1,\n         x=2)\n", (2, 3)),
    ("def f(x, *, y): pass\n", None),
    ("draw(x=1, **{'x': 2})\n", None),
    ("draw(x=1)\ndraw(x=2)\n", None),
    ("# coding: latin-1\ndraw(x=1, x=2)\n", None),
    ("return 0\ndraw(x=1, x=2)\n", None),
])
def test_module_binding_proof(text, lines):
    import hashlib
    from app.services import causal_investigation as causal

    raw = text.encode()
    ref = SourceReference(path="module.py", language="python", start=1, end=text.count("\n"),
                          blob=hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest(),
                          sha256=hashlib.sha256(raw).hexdigest(), projection="test")
    for source in (ref, ref.model_copy(update={"blob": "0" * 40}), ref.model_copy(update={"sha256": "0" * 64})):
        report = CausalInvestigation(investigation_id="bindings", revision="a" * 40)
        causal._analyze_file(source, raw, report)
        proofs = [h for h in report.hypotheses if h.state == "VERIFIED_STATIC_DEFECT"]
        if lines is None or source is not ref:
            assert not proofs
            continue
        claim, = proofs
        assert (claim.dependency_lines[0], claim.location.start) == lines
        certificate = claim.witness["certificate"]
        assert certificate["revision"] == report.revision
        assert certificate["sha256"] == ref.sha256
        assert certificate["uncaught"] == "SyntaxError"
        assert certificate["contract"]["kind"] == "PYTHON_BINDING_UNIQUENESS"


@pytest.mark.parametrize("setup,write,read,expected", [
    ("grid = [[2], [3]]\n    row = grid[0]", "row[0] = n", "grid[0][0]", True),
    ("grid = [[2], [3]]\n    row = grid[1]", "row[0] = n", "grid[0][0]", False),
    ("row = [2]\n    grid = [row, row]", "grid[1][0] = n", "grid[0][0]", True),
    ("row = [2]\n    grid = [row, [2]]", "grid[1][0] = n", "grid[0][0]", False),
    ("state = {1: [2]}\n    row = state[1]", "row[0] = n", "state[1][0]", True),
    ("state = {1: 2}\n    alias = state", "alias[1] = n", "state[1]", True),
    ("row = (2,)\n    alias = row", "alias[0] = n", "row[0]", False),
    ("row = [2]\n    alias = row", "alias[0] = unknown(n)", "row[0]", False),
])
def test_documented_mutation_replay(setup, write, read, expected):
    import hashlib
    from app.agent_runtime.deepresolve_output import documented_exception

    text = f'def rate(n):\n    """>>> rate(0)\n    5\n    """\n    {setup}\n    {write}\n    return 10 // {read}\n'
    raw = text.encode()
    ref = SourceReference(path="rates.py", language="python", start=1, end=text.count("\n"),
                          blob=hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest(),
                          sha256=hashlib.sha256(raw).hexdigest(), projection="test")
    report = CausalInvestigation(investigation_id="mutation", revision="a" * 40, evidence=[ref])
    _python(ref, raw, report)
    proofs = [h for h in report.hypotheses if h.state == "VERIFIED_STATIC_DEFECT"]
    assert len(proofs) == int(expected), report.candidate_assessments
    if expected:
        claim, = proofs
        witness = claim.witness.copy()
        proof = witness.pop("certificate")
        assert proof["path_lines"] == [1, 5, 6, 7, 8]
        assert proof["operands"] == [10, 0]
        assert proof["writes"] == [{"line": 7, "key": 0 if "alias[1]" not in write else 1,
                                     "before": 2, "after": 0}]
        assert 7 in claim.dependency_lines
        for invalid in (dict(inputs=[1]), dict(trace=[8]), dict(dependency_lines=[])):
            assert documented_exception(raw, ref, report.revision, {**witness, **invalid}) is None


def test_per_file_detail_limit_cannot_stop_a_later_path(monkeypatch):
    from app.services import causal_investigation as causal

    monkeypatch.setattr(causal, "MAX_HYPOTHESES", 1)
    report = CausalInvestigation(investigation_id="one-file", revision="a" * 40)
    ref = SourceReference(path="maths.py", language="python", start=1, end=4,
                          blob="b" * 40, sha256="c" * 64, projection="test")
    raw = b"def harmless(x):\n    return x // 1\ndef broken(x):\n    return 1 // x\n"
    causal._analyze_file(ref, raw, report)
    claim, = report.hypotheses
    assert claim.code == "ZERO_DIVISOR" and claim.location.start == 4
    assert report.coverage.omitted_hypotheses == 1
    assert report.coverage.skipped_path_anchors == 0


def test_navigation_without_line_cannot_erase_verified_evidence(tmp_path, monkeypatch):
    from app.benchmarks.causal_history import investigate_revision
    from app.services import causal_investigation as causal

    repo, _, revision = pinned_sources(tmp_path, {
        "rate.py": 'def rate(n):\n    """>>> rate(0)\n    0\n    """\n    return 10 // n\n',
        "consumer.py": "from rate import rate\ndef use(n):\n    return rate(n)\n",
    })
    # The navigation API permits edges without call-site metadata.
    def relationships(*args, **kwargs):
        assert kwargs["dependency_paths"] == ["rate.py"]
        base = {"file_path": "consumer.py", "channel": "RECORDED_INCOMING_EDGE"}
        call = {**base, "relationship": "CALLS", "start_line": 3, "end_line": 3}
        return {"source_index_status": "AVAILABLE_PARTIAL", "source_index_limitations": ["NAVIGATION_ONLY"],
                "source_candidates": [{**base, "relationship": "IMPORTS"}, call, call]}

    monkeypatch.setattr(causal, "retrieve_source_locations", relationships)
    report, _ = investigate_revision(repo, "https://github.com/example/edge.git", revision)
    assert report.status == "VERIFIED_STATIC_DEFECT", report.diagnostics
    assert report.coverage.verified_files == 2
    assert "INCOMING_EDGE_LOCATION_UNAVAILABLE" in report.limitations
    edge, = report.dependencies
    assert (edge.path, edge.line, edge.relationship) == ("consumer.py", 3, "CALLS")


def test_repository_priority_uses_pinned_callers_without_a_lexical_hint(monkeypatch):
    from types import SimpleNamespace
    from app.services import causal_investigation as causal

    entries = [SimpleNamespace(path=f"file{i}.py", classification=causal.FileClass.SOURCE.value, size_bytes=100)
               for i in range(101)]
    scan = SimpleNamespace(owner_user_id="tenant", repository_url="repo", commit_hash="a" * 40, id="s")
    index = SimpleNamespace(iter_files=lambda: iter(entries))
    report = CausalInvestigation(investigation_id="priority", revision=scan.commit_hash)

    def incoming(*args, **kwargs):
        assert not kwargs["anchor_texts"]
        assert "file100.py" in kwargs["dependency_paths"]
        return {"source_candidates": [
            {"channel": "RECORDED_INCOMING_EDGE", "file_path": path, "relationship": "CALLS"}
            for path in ("outside.py", "file67.py", "file67.py")]}

    monkeypatch.setattr(causal, "retrieve_source_locations", incoming)
    paths = [path for path, _ in causal._eligible_entries(index, None, scan, None, report)]
    assert paths[0] == "file67.py"
    assert len(paths) == len(entries) == len(set(paths))
    assert "file100.py" in paths[:5]


@pytest.mark.asyncio
@pytest.mark.parametrize("automatic", [False, True])
async def test_continue_investigation_from_durable_result(causal_app, tmp_path, monkeypatch, automatic):
    from app.services import causal_investigation as causal

    client, db, sessions = causal_app
    monkeypatch.setattr(get_settings(), "DEEPRESOLVE_PREVIEW_ENABLED", True)
    monkeypatch.setattr(DurableWorkDispatcher, "nudge", lambda: None)
    files = {f"part{i:03}.py": f"def value{i}(): return {i}\n" for i in range(101)}
    files["part098.py"] = ('def ratio(n):\n    """>>> ratio(0)\n    1\n    """\n'
                           '    row = [2]\n    alias = row\n    alias[0] = n\n    return 2 // row[0]\n')
    repo, _, revision = pinned_sources(tmp_path, files)
    user = client.get("/api/v1/auth/me").json()["id"]
    url = "https://github.com/example/continuation.git"
    scan = ScanModel(owner_user_id=user, repository_url=url, commit_hash=revision, status="COMPLETED")
    db.add(scan)
    db.flush()
    index = PersistentIndex(db, tenant_id=user, repository_url=url, repo_dir=str(repo), commit_sha=revision)
    index.build_manifest()
    index.pin(scan.id)
    db.commit()

    @contextmanager
    def checkout(scan_id, db):
        assert scan_id == scan.id
        yield str(repo)

    monkeypatch.setattr("app.services.source_review.get_snapshot_service",
                        lambda: type("Snapshot", (), {"snapshot_context": staticmethod(checkout)})())
    endpoint = "/api/v1/repository-chat/conversations"
    chat = client.post(endpoint, json={"scan_id": scan.id, "revision": revision}).json()
    results = []
    for version, question in enumerate(("Investigate critical application errors", "Continue the investigation")):
        if automatic and version:
            answer = client.get(f"{endpoint}/{chat['id']}").json()["turns"][-1]["answer"]
            assert answer.get("investigation_job_id") and answer["investigation_job_id"] != job
        else:
            answer = client.post(f"{endpoint}/{chat['id']}/turns", json={
                "request_id": str(uuid4()), "version": version,
                "question": question + (" across the entire repository" if automatic else ""),
            }).json()["turns"][-1]["answer"]
        job = answer["investigation_job_id"]
        assert (await DurableWorkDispatcher.execute_specific(job, session_factory=sessions))["state"] == "SUCCEEDED"
        results.append(client.get(f"/api/v1/jobs/{job}/result").json())
    first, second = results
    assert first["coverage"]["pending_files"] == len(files) - causal.MAX_FILES
    assert second["coverage"]["pending_files"] == 0
    assert second["coverage"]["previously_dispatched"] == causal.MAX_FILES
    assert len(first["evidence"]) + len(second["evidence"]) == len(files)
    assert {e["path"] for batch in results for e in batch["evidence"]} == set(files)
    assert first["status"] == "UNKNOWN"
    assert second["status"] == "VERIFIED_STATIC_DEFECT"
    if automatic:
        turns = client.get(f"{endpoint}/{chat['id']}").json()["turns"]
        assert len(turns) == 1 and turns[0]["answer"]["status"] == "VERIFIED_STATIC_DEFECT"
        assert any("101" in line for line in turns[0]["answer"]["details"])
        follow = client.post(f"{endpoint}/{chat['id']}/turns", json={
            "request_id": str(uuid4()), "version": 1, "question": "Continue the investigation",
        }).json()["turns"][-1]["answer"]
        assert not follow.get("investigation_job_id")
        assert follow["status"] == "VERIFIED_STATIC_DEFECT"
    assert second["hypotheses"][0]["witness"]["certificate"]["writes"][0]["line"] == 7


def test_combined_answers_preserve_dependencies_and_unresolved_work():
    from app.services import causal_investigation as causal
    from app.services.repository_chat import investigation_answer

    first, last = [CausalInvestigation(investigation_id=i, revision="a" * 40, snapshot="s")
                   for i in ("first", "last")]
    first.coverage.unresolved_candidates = 3
    first.coverage.unmodeled_functions = 2
    first.dependencies = [causal.RecordedDependency(path="a.py", line=7, relationship="CALLS")]
    last.dependencies = [causal.RecordedDependency(path="b.py", line=8, relationship="IMPORTS")]
    view = causal.combined_investigation([first, last])
    assert view.coverage.unmodeled_functions == 2
    assert "3 source candidates" in investigation_answer(view, "alternatives")["markdown"]
    assert [c["path"] for c in investigation_answer(view, "impact")["citations"]] == ["a.py", "b.py"]
    assert not last.coverage.unresolved_candidates and len(last.dependencies) == 1


def test_failed_source_reads_do_not_starve_unvisited_files():
    from app.services import causal_investigation as causal
    old = CausalInvestigation(investigation_id="first", revision="a" * 40, snapshot="s")
    old.coverage.scope = "repository"
    old.coverage.eligible_files = 101
    entries = [(f"{i}.py", None) for i in range(101)]
    new = old.model_copy(deep=True)
    work = causal._remaining(entries, old, None)
    for _ in range(72):
        next(work)
    assert old.coverage.pending_files == 101
    resumed = [i for i, _, _ in causal._remaining(entries, new, old)]
    assert resumed == list(range(72, 101)) + list(range(72))


@pytest.mark.parametrize("change", ["snapshot", "revision", "order", "bits"])
def test_stale_frontier_does_not_skip_source(change):
    from app.services import causal_investigation as causal
    old = CausalInvestigation(investigation_id="a", revision="a" * 40, snapshot="s")
    old.coverage.scope = "repository"
    old.coverage.eligible_files = 2
    entries = [("a.py", None), ("b.py", None)]
    list(causal._remaining(entries, old, None))
    new = old.model_copy(deep=True)
    old.coverage.dispatched_mask = "4" if change == "bits" else "1"
    old.coverage.dispatched_files = old.coverage.pending_files = 1
    if change == "order":
        entries.reverse()
    elif change != "bits":
        setattr(old, change, "b" * 40)
    assert len(list(causal._remaining(entries, new, old))) == 2
    assert "INVESTIGATION_FRONTIER_INVALIDATED" in new.limitations


def test_large_inventory_samples_tail_without_exceeding_file_budget(tmp_path):
    from app.benchmarks.causal_history import investigate_revision
    from app.services.causal_investigation import MAX_FILES

    files = {f"library{i:03}.py": f"def f{i}(n):\n    return n + 1\n" for i in range(100)}
    files["zrate.py"] = 'def ratio(n):\n    """>>> ratio(0)\n    0\n    """\n    return 1 // n\n'
    repo, _, revision = pinned_sources(tmp_path, files)
    report, _ = investigate_revision(repo, "https://github.com/example/bounded.git", revision)
    assert report.coverage.dispatched_files == MAX_FILES
    assert report.coverage.eligible_files == len(files)
    assert "INVESTIGATION_TIME_OR_FILE_LIMIT" in report.limitations
    assert report.status == "VERIFIED_STATIC_DEFECT"
    assert report.hypotheses[0].location.path == "zrate.py"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("sources", "expected"),
    [
        ({"average.py": "def average(total, count):\n    return total / count\n"}, "CONDITIONAL"),
        ({"average.py": "import math\ndef mean(items, value):\n    n = len(items)\n    return value / n if n else 0\n"},
         "UNKNOWN"),
        ({"average.py": "from helper import tally\ndef mean(items, value):\n    n = tally(items)\n    return value / n if n else 0\n",
          "helper.py": "def tally(items):\n    return len(items)\n"}, "UNKNOWN"),
        ({"average.py": ("# padded source\n" * 5000 +
                         "def large_mean(items, value):\n    n = len(items)\n    return value / n if n else 0\n")},
         "UNKNOWN"),
        ({"average.py": "def average(total, count):\n    if count == 0:\n        return 0\n    return total / count\n"}, "UNKNOWN"),
        ({"display.ts": "export function display() {\n  const item = null;\n  return item.label;\n}\n"}, "VERIFIED_STATIC_DEFECT"),
        ({"display.ts": "export function display() {\n  const item = null;\n  return item?.label;\n}\n"}, "UNKNOWN"),
        ({"display.ts": "export function display() {\n  const item = null;\n  if (false) { return item.label; }\n  return '';\n}\n"}, "UNKNOWN"),
        ({"display.js": "function display() { const item = null; return item[loadKey()]; }\n"}, "UNKNOWN"),
        ({"display.ts": "function display() { const item = null; { return item.label; const item = 1; } }\n"}, "UNKNOWN"),
        ({"main.py": "from helper import count\ndef average(total, values):\n    return total / count(values)\n",
          "helper.py": "def count(values):\n    return values + 1\n"}, "UNKNOWN"),
        ({"display.js": "export async function display() { const item = null; return item.label; }\n"}, "VERIFIED_STATIC_DEFECT"),
        ({"display.js": "function display() { const item = null; const nested = item?.child; return nested.label; }\n"},
         "VERIFIED_STATIC_DEFECT"),
        ({"display.js": "function display() { let item; if (item) { return item.label; } return ''; }\n"}, "UNKNOWN"),
        ({"average.py": "import io\ndef average():\n    stream = io.StringIO()\n    stream.close()\n    return stream.read()\n"},
         "CONDITIONAL"),
        ({"average.py": "import io\ndef average():\n    stream = io.StringIO()\n    return stream.read()\n"}, "UNKNOWN"),
        ({"average.py": 'import sqlite3\ndef average():\n    store = sqlite3.connect(":memory:", isolation_level=None)\n'
                        '    store.execute("BEGIN")\n    store.execute("BEGIN")\n'}, "CONDITIONAL"),
        ({"average.py": 'import sqlite3\ndef average():\n    store = sqlite3.connect(":memory:", isolation_level=None)\n'
                        '    store.execute("BEGIN")\n    store.rollback()\n    store.execute("BEGIN")\n'}, "UNKNOWN"),
        ({"average.py": 'def average(value: float, digits=2):\n    return format(value, ".%if" % (digits - 3))\n'},
         "CONDITIONAL"),
        ({"average.py": 'def average(value: float, digits=2):\n    return format(value, ".%if" % max(0, digits - 3))\n'},
         "UNKNOWN"),
    ],
)
async def test_investigates_pinned_source_without_a_finding(causal_app, tmp_path, monkeypatch, sources, expected):
    client, db_session, sessions = causal_app
    monkeypatch.setattr(get_settings(), "DEEPRESOLVE_PREVIEW_ENABLED", True)
    monkeypatch.setattr(DurableWorkDispatcher, "nudge", lambda: None)
    async def unexpected_inference(*args, **kwargs):
        pytest.fail("Causal investigation attempted model or embedding inference")

    monkeypatch.setattr("app.llm.gateway.CapabilityAIGateway.generate", unexpected_inference)
    for adapter in ("NvidiaEmbeddingAdapter", "HuggingFaceEmbeddingAdapter", "CohereEmbeddingAdapter"):
        monkeypatch.setattr(f"app.indexing.embeddings.{adapter}.embed", unexpected_inference)
    repo, git, revision = pinned_sources(tmp_path, sources)
    user = client.get("/api/v1/auth/me").json()["id"]
    url = "https://github.com/example/causal-correctness.git"
    scan = ScanModel(owner_user_id=user, repository_url=url, commit_hash=revision, status="COMPLETED")
    db_session.add(scan)
    db_session.commit()
    scan_id = scan.id
    index = PersistentIndex(db_session, tenant_id=user, repository_url=url, repo_dir=str(repo), commit_sha=revision)
    index.build_manifest()
    index.pin(scan_id)
    db_session.commit()
    assert not scan.findings

    @contextmanager
    def checkout(requested_scan, db):
        assert requested_scan == scan_id
        yield str(repo)

    monkeypatch.setattr("app.services.source_review.get_snapshot_service",
                        lambda: type("Snapshot", (), {"snapshot_context": staticmethod(checkout)})())
    endpoint = "/api/v1/repository-chat/conversations"
    chat = client.post(endpoint, json={"scan_id": scan_id, "revision": revision}).json()
    turns = f"{endpoint}/{chat['id']}/turns"
    request = {"request_id": str(uuid4()), "version": 0,
               "question": "Investigate InvoiceLedger thoroughly and identify a critical application error, if one exists."}
    opening = client.post(turns, json=request)
    assert opening.status_code == 200, opening.text
    investigation = opening.json()["turns"][0]["answer"]["investigation_job_id"]
    assert client.post(turns, json=request).json()["turns"][0]["answer"]["investigation_job_id"] == investigation
    completed = await DurableWorkDispatcher.execute_specific(investigation, session_factory=sessions)
    assert completed["state"] == "SUCCEEDED", completed
    result = client.get(f"/api/v1/jobs/{investigation}/result").json()
    assert result["revision"] == revision
    assert result["status"] == expected
    assert result["coverage"]["verified_files"] == len(sources)
    assert result["engines"]
    path = next(iter(sources))
    assert {entry["path"]: entry["blob"] for entry in result["evidence"]} == {
        name: git("rev-parse", f"{revision}:{name}") for name in sources
    }
    protocol_case = sources[path].startswith(("import io", "import sqlite3"))
    numeric_case = 'return format' in sources[path]
    guard_case = "return value / n if n" in sources[path]
    if guard_case:
        proof, = result["disprovals"]
        assert proof["code"] == "ZERO_DIVISOR"
        assert proof["location"]["blob"] == result["evidence"][0]["blob"]
        assert proof["location"]["start"] == len(sources[path].splitlines())
        assert any(row["disposition"] == "DISPROVED" for row in result["candidate_assessments"])
    else:
        assert bool(result["hypotheses"]) == (expected != "UNKNOWN" or (path.endswith(".py") and not protocol_case))
    if numeric_case:
        candidate, = (item for item in result["candidate_assessments"] if item["check"] == "NEGATIVE_FORMAT_PRECISION")
        assert candidate["disposition"] == ("CONDITIONAL" if expected == "CONDITIONAL" else "UNRESOLVED")
        assert bool([item for item in result["hypotheses"] if item["state"] != "UNRESOLVED"]) == (expected == "CONDITIONAL")
    if protocol_case:
        assert any(engine["engine"] == "PYTHON_RESOURCE_PROTOCOL" for engine in result["engines"])
        if expected == "CONDITIONAL":
            assert result["hypotheses"][0]["witness"]["state_line"] == 4
    if len(sources) > 1 and guard_case:
        targeted = investigate(db_session, scan, "targeted-guard", SourceTarget(path=path))
        criterion, = targeted.disprovals
        assert criterion.location.path == path
        assert any(site.path == "helper.py" and site.start == 2
                   and site.blob == git("rev-parse", f"{revision}:helper.py") for site in criterion.dependencies)
        assert targeted.coverage.verified_files == 2
    if len(sources) > 1 and not guard_case:
        certificate, = result["dependency_slices"]
        assert certificate["path"] == "main.py"
        assert certificate["anchor"] == 3
        assert any(site["file_path"] == "helper.py" and site["line"] == 2
                   for site in certificate["certificate"]["sites"])
        assert any(engine["engine"] == "PYTHON_CROSS_MODULE_SLICE" for engine in result["engines"])

    followup = client.post(turns, json={"request_id": str(uuid4()), "version": 1,
                                      "question": "Which function is directly responsible?"})
    assert followup.status_code == 200, followup.text
    answer = followup.json()["turns"][-1]["answer"]
    assert answer["status"] == expected
    assert (path in [item["path"] for item in answer["citations"]]) == (expected != "UNKNOWN" or guard_case)
    if guard_case:
        assert "A zero divisor is ruled out" in answer["markdown"]
        assert any(item["label"] == "Guard proof" and item["ref"] == proof["location"]["blob"]
                   for item in answer["citations"])
    if "let item;" in sources[path]:
        assert "ECMASCRIPT_BEHAVIOR_OUTSIDE_SUPPORTED_SUBSET" not in result["limitations"]
    if expected != "UNKNOWN":
        assert ("average" if path.endswith(".py") else "display") in answer["markdown"]
        if "async function" in sources[path]:
            assert "rejects the returned promise with a TypeError" in answer["markdown"]
    reloaded = client.get(f"{endpoint}/{chat['id']}").json()
    assert reloaded["turns"][0]["answer"]["status"] == expected
    assert reloaded["turns"][1]["answer"] == answer
    assert not scan.findings

    if len(sources) > 1 and not guard_case:
        impact = client.post(turns, json={"request_id": str(uuid4()), "version": 2,
                                         "question": "What other modules are affected?"}).json()["turns"][-1]["answer"]
        assert impact["status"] == "UNKNOWN"
        assert any(item["path"] == "helper.py" and item["ref"] == git("rev-parse", f"{revision}:helper.py")
                   for item in impact["citations"])

    if expected == "VERIFIED_STATIC_DEFECT" and path.endswith(".ts"):
        queued = client.post(turns, json={**request, "request_id": str(uuid4()), "version": 2}).json()
        cancel_id = queued["turns"][-1]["answer"]["investigation_job_id"]
        assert cancel_id != investigation
        assert client.post(f"/api/v1/jobs/{cancel_id}/cancel").json()["state"] == "CANCELLED"
        assert client.get(f"/api/v1/jobs/{cancel_id}/result").status_code == 409

        with monkeypatch.context() as failed_read:
            @contextmanager
            def unavailable(*_args):
                raise SourceReadError("SOURCE_DATABASE_CONTENTION")
                yield

            failed_read.setattr("app.services.causal_investigation.open_verified_index", unavailable)
            degraded = client.post(turns, json={**request, "request_id": str(uuid4()), "version": 3}).json()
            failed_job = degraded["turns"][-1]["answer"]["investigation_job_id"]
            assert (await DurableWorkDispatcher.execute_specific(failed_job, session_factory=sessions))["state"] == "SUCCEEDED"
        verification = {"request_id": str(uuid4()), "version": 4, "question": "Can you independently verify your conclusion?"}
        retry = client.post(turns, json=verification)
        assert retry.status_code == 200, retry.text
        retry_id = retry.json()["turns"][-1]["answer"]["investigation_job_id"]
        assert retry_id != failed_job
        assert client.post(turns, json=verification).json()["turns"][-1]["answer"]["investigation_job_id"] == retry_id
        regenerated = client.post(turns, json={**verification, "request_id": str(uuid4()), "version": 5,
                                               "replace_turn": verification["request_id"]})
        assert regenerated.status_code == 200, regenerated.text
        assert regenerated.json()["turns"][-1]["answer"]["investigation_job_id"] == retry_id
        with sessions() as audit_db:
            assert audit_db.get(WorkItemModel, retry_id).request_payload["retry_of"] == failed_job
        assert (await DurableWorkDispatcher.execute_specific(retry_id, session_factory=sessions))["state"] == "SUCCEEDED"
        recovered = client.get(f"{endpoint}/{chat['id']}").json()["turns"]
        assert recovered[-2]["answer"]["status"] == "UNKNOWN"
        assert recovered[-1]["answer"]["status"] == "VERIFIED_STATIC_DEFECT"
        db_session.query(IndexPinModel).filter_by(tenant_id=user, referrer_id=f"scan:{scan_id}").delete()
        db_session.commit()
        assert client.get(f"/api/v1/jobs/{investigation}/result").status_code == 404
        assert client.get(f"{endpoint}/{chat['id']}").json()["turns"][0]["answer"]["citations"] == []
