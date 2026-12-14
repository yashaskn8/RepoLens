"""Contract tests on authenticated bytes, including conflicting or incomplete bindings."""
import ast
from uuid import uuid4

import pytest

from app.agents.deterministic import scanner_candidates
from app.analysis.core import analyze_core_repository
from app.analysis.python_coroutine_flow import cross_file_coroutine_findings
from app.analysis.python_correctness import CROSS_FILE_COROUTINE_DETECTOR
from app.ingestion.manifest import build_manifest
from app.patching.model_free import build_model_free_patch
from app.patching.verification import replay_python_target
from app.planning.model_free import build_model_free_plan
from app.remediation.capability import remediation_capability
from tests.test_verifier_rigor import _run_verifier


NESTED = """import asyncio as tasks
class Batch:
    async def flush(self):
        async def pause():
            try:
                tasks.sleep(2)
            finally:
                pass
        await pause()
"""


def scan(root, files):
    for name, text in files.items():
        (root / name).write_bytes(text.encode())
    manifest = build_manifest(str(root), repository_url="https://example.invalid/test", commit_hash="c"*40)
    raw = analyze_core_repository(str(root), manifest)
    return manifest, scanner_candidates(raw.findings, scan_id=uuid4(), python_correctness=True)


@pytest.mark.asyncio
async def test_nested_discard_repair_requires_exact_source(tmp_path):
    manifest, (claim,) = scan(tmp_path, {"client.py": NESTED})
    assert claim.evidences[0].start_line == 6
    result = await _run_verifier({"candidate_findings": [claim]}, str(tmp_path))
    (item,) = result["verified_findings"]
    assert item.scanner_observation == {"rewrite_source_sha256": manifest.files[0].content_sha256}
    assert remediation_capability(item, mode="DETERMINISTIC")["patch"]
    plan = build_model_free_plan(item, manifest=manifest)
    stale = item.model_copy(update={"scanner_observation": {"rewrite_source_sha256": "a" * 64}})
    with pytest.raises(ValueError, match="No supported"):
        build_model_free_patch(stale, plan, {"client.py": NESTED}, manifest)
    proposal = build_model_free_patch(item, plan, {"client.py": NESTED}, manifest)
    assert "+                await tasks.sleep(2)" in proposal.unified_diff
    fixed = NESTED.replace("tasks.sleep", "await tasks.sleep")
    assert replay_python_target(item, manifest, str(tmp_path), {"client.py": fixed})
    for other in ("", fixed.replace("sleep(2)", "sleep(0)"), fixed + "extra = 1\n"):
        assert not replay_python_target(item, manifest, str(tmp_path), {"client.py": other})


@pytest.mark.asyncio
@pytest.mark.parametrize("text", [
    NESTED.rstrip("\n"),
    NESTED.replace("tasks.sleep(2)", "tasks.sleep(2)\n                tasks.sleep(0)"),
    NESTED.replace("tasks.sleep(2)", "if self: tasks.sleep(2)"),
])
async def test_source_ineligible_for_exact_edit_keeps_diagnosis_and_plan(tmp_path, text):
    manifest, claims = scan(tmp_path, {"client.py": text})
    assert len(claims) == text.count("tasks.sleep")
    result = await _run_verifier({"candidate_findings": claims}, str(tmp_path))
    assert len(result["verified_findings"]) == len(claims)
    for finding in result["verified_findings"]:
        available = remediation_capability(finding, mode="DETERMINISTIC")
        assert available["research"] and available["plan"] and not available["patch"]
        plan = build_model_free_plan(finding, manifest=manifest)
        finding.scanner_observation = {"rewrite_source_sha256": manifest.files[0].content_sha256}
        with pytest.raises(ValueError, match="No supported"):
            build_model_free_patch(finding, plan, {"client.py": text}, manifest)


@pytest.mark.parametrize("text", [
    NESTED.replace("tasks.sleep", "await tasks.sleep"),
    NESTED.replace("tasks.sleep", "return tasks.sleep"),
    NESTED.replace("tasks.sleep", "other.sleep"),
    NESTED.replace("pause():", "pause(tasks):"),
    NESTED.replace("flush(self)", "flush(self, tasks)"),
    NESTED.replace("sleep(2)", "sleep()"),
    NESTED.replace("sleep(2)", "sleep(2, bad=True)"),
    NESTED + "tasks.sleep = stub\n",
    NESTED + "from fake import *\n",
    NESTED.replace("tasks.sleep(2)", "return\n                tasks.sleep(2)"),
])
def test_wrong_binding_arguments_or_use_cannot_establish_discard(tmp_path, text):
    assert not scan(tmp_path, {"client.py": text})[1]


def test_local_module_and_from_alias(tmp_path):
    direct = NESTED.replace("import asyncio as tasks", "from asyncio import sleep as delay").replace(
        "tasks.sleep(2)", "delay(0)")
    assert len(scan(tmp_path, {"client.py": direct})[1]) == 1
    assert not scan(tmp_path, {"client.py": direct, "asyncio.py": "def sleep(n): return n\n"})[1]


@pytest.mark.asyncio
@pytest.mark.parametrize("setup,call,extra", [
    ("import asyncio", "asyncio.sleep(1)", {}),
    ("async def ping(): pass", "ping()", {}),
    ("from worker import ping", "ping()", {"worker.py": "async def ping(): pass\n"}),
])
@pytest.mark.parametrize("blocked", [
    "while True: pass", "assert False", "try: return\n    finally: pass",
])
async def test_same_call_line_removed_by_compiler_has_no_discard_proof(tmp_path, setup, call, extra, blocked):
    reachable = "pass" + "\n    pass" * blocked.count("\n")
    text = f"{setup}\nasync def send():\n    {reachable}\n    {call}\n"
    _, (claim,) = scan(tmp_path, {"client.py": text, **extra})
    state = {"candidate_findings": [claim.model_copy(deep=True)]}
    assert (await _run_verifier(state, str(tmp_path)))["verified_findings"]
    # The locator and imports still match but no call instruction exists.
    (tmp_path / "client.py").write_bytes(text.replace(f"    {reachable}\n", f"    {blocked}\n").encode())
    result = await _run_verifier({"candidate_findings": [claim]}, str(tmp_path))
    assert not result["verified_findings"] and result["rejected_findings"]


@pytest.mark.asyncio
async def test_attested_location_alone_does_not_prove_callee_return_kind(tmp_path):
    files = {"client.py": "from work import push\nasync def run():\n    push()\n",
             "work.py": "async def push():\n    pass\n"}
    _, (item,) = scan(tmp_path, files)
    assert item.detector_id == CROSS_FILE_COROUTINE_DETECTOR
    # Every locator exists in the new snapshot. The claimed effect does not.
    (tmp_path / "work.py").write_bytes(b"async def push():\n    yield 1\n")
    result = await _run_verifier({"candidate_findings": [item]}, str(tmp_path))
    assert not result["verified_findings"] and result["rejected_findings"]


def test_nested_cross_file_discard_preserves_lexical_scope(tmp_path):
    source = NESTED.replace("import asyncio as tasks", "import worker as tasks")
    module = "async def sleep(n):\n    def events(): yield 1\n    return events()\n"
    _, (item,) = scan(tmp_path, {"client.py": source, "worker.py": module})
    assert item.detector_id == CROSS_FILE_COROUTINE_DETECTOR
    assert [e.file_path for e in item.evidences] == ["client.py", "client.py", "worker.py"]
    assert not scan(tmp_path, {"client.py": source.replace("flush(self)", "flush(self, tasks)")})[1]


def test_repeated_calls_cannot_exclude_a_later_distinct_callee():
    modules = {"a.py": "from common import log\ndef run():\n" + "    log()\n"*148,
               "common.py": "async def log(): pass\n",
               "z.py": "from end import commit\nasync def finish():\n    commit()\n",
               "end.py": "async def commit(): pass\n"}
    trees = {name: ast.parse(text) for name, text in modules.items()}
    results = list(cross_file_coroutine_findings(trees, set(trees)))
    assert len(results) == 128
    assert {item.evidence.file_path for item in results} == {"a.py", "z.py"}


def test_same_callee_in_many_callers_does_not_monopolize_retention():
    files = {f"batch{i}.py": "from task import send\ndef run(): send()\n" for i in range(136)}
    files.update({"task.py": "async def send(): pass\nasync def close(): pass\n",
                  "z.py": "from task import close\nasync def finish(): close()\n"})
    trees = {k: ast.parse(v) for k, v in files.items()}
    kept = list(cross_file_coroutine_findings(trees, set(trees)))
    assert len(kept) == 128
    assert {x.raw_details["supporting_evidence"][-1]["start_line"] for x in kept} == {1, 2}


def test_omitted_caller_uses_complete_index_with_verified_dependency_bytes(tmp_path):
    from app.analysis.indexed_correctness import analyze_omitted_python
    from tests.test_adversarial_qualification_regressions import _build_index_and_manifest, _init_repo

    repo = tmp_path / "repo"
    sha = _init_repo(repo, {
        "a.py": "async def enqueue(n): return n\n",
        "middle.py": "from a import enqueue as queue\ndef forward(value): return queue(value)\n",
        "z.py": "from middle import forward\nasync def finish(): forward(2)\n",
        "zz.py": NESTED,
        "zzz.py": "from middle import forward\nasync def last(): forward(3)\n",
    })
    engine, session, index, manifest = _build_index_and_manifest(tmp_path, repo, sha, manifest_files=1)
    try:
        assert index.stats["inventory_complete"] and index.stats["manifest_truncated"]
        assert [f.path for f in manifest.files] == ["a.py"]
        def run(**kwargs):
            return {x.detector_id for x in analyze_omitted_python(index, manifest, **kwargs)}
        assert run() == {CROSS_FILE_COROUTINE_DETECTOR, "ASYNC_DELAY_DISCARDED"}
        assert index.stats["omitted_python_correctness"]["complete"]
        limited = analyze_omitted_python(index, manifest, max_files=5)
        assert any(f.detector_id == CROSS_FILE_COROUTINE_DETECTOR for f in limited)
        assert not run(max_bytes=1)
        assert index.stats["omitted_python_correctness"]["partial"]
        (repo / "a.py").write_bytes(b"def enqueue(n): return n\n")
        assert run() == {"ASYNC_DELAY_DISCARDED"}
        assert index.stats["omitted_python_correctness"]["partial"]
    finally:
        index.close()
        session.close()
        engine.dispose()


def test_active_delay_in_truncated_manifest_needs_complete_inventory(tmp_path):
    from tests.test_adversarial_qualification_regressions import _build_index_and_manifest, _init_repo

    repo = tmp_path / "repo"
    sha = _init_repo(repo, {"a.py": NESTED, "z.py": "pass\n"})
    engine, session, index, manifest = _build_index_and_manifest(tmp_path, repo, sha, manifest_files=1)
    try:
        assert not analyze_core_repository(str(repo), manifest).findings
        checked = analyze_core_repository(str(repo), manifest, persistent_index=index)
        assert [x.detector_id for x in checked.findings] == ["ASYNC_DELAY_DISCARDED"]
    finally:
        index.close()
        session.close()
        engine.dispose()
