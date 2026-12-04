"""Bounded source proof for synchronous blocking through Python imports."""
import hashlib

import pytest

from app.analysis.core import analyze_core_repository
from app.ingestion.schemas import FileEntry, RepositoryManifest


HELPER = "from time import sleep as delay\ndef persist():\n    delay(0.25)\n"


@pytest.mark.parametrize(("caller", "helper", "should_find"), [
    ("from lib import persist as save\nasync def route(enabled):\n    if enabled:\n        save()\n", HELPER, True),
    ("import lib as store\nasync def route():\n    return store.persist()\n", HELPER, True),
    ("from lib import persist\nasync def route():\n    persist()\n",
     "import time as clock\ndef write():\n    clock.sleep(1)\ndef persist():\n    return write()\n", True),
    ("from lib import persist\nasync def route():\n    persist()\n",
     "from time import sleep\ndef persist():\n    if True:\n        sleep(1)\n", True),
    ("from lib import persist\nasync def route(persist):\n    persist()\n", HELPER, False),
    ("from lib import persist\npersist = alternate\nasync def route():\n    persist()\n", HELPER, False),
    ("from lib import persist\nfrom asyncio import to_thread\nasync def route():\n    await to_thread(persist)\n", HELPER, False),
    ("from lib import persist\nasync def route():\n    if False:\n        persist()\n", HELPER, False),
    ("from lib import persist\nasync def route():\n    for value in []:\n        persist()\n", HELPER, False),
    ("from lib import persist\nasync def route():\n    return None\n    persist()\n", HELPER, False),
    ("from lib import persist\nasync def route():\n    persist('extra')\n", HELPER, False),
    ("from lib import persist\nasync def route():\n    persist()\n",
     "from time import sleep\ndef persist():\n    return persist()\n", False),
    ("from lib import persist\nasync def route():\n    persist()\n",
     "from time import sleep\ndef persist():\n    sleep(1)\n    yield 1\n", False),
    ("from lib import persist\nasync def route():\n    persist()\n",
     "from time import sleep\ndef persist():\n    if unavailable():\n        sleep(1)\n", False),
    ("from lib import persist\nasync def route():\n    persist()\n",
     "from time import sleep\ndef persist():\n    return None\n    sleep(1)\n", False),
    ("from lib import persist\nasync def route():\n    persist()\n",
     "from time import sleep\nsleep = alternate\ndef persist():\n    sleep(1)\n", False),
])
def test_cross_file_blocking_proof(tmp_path, caller, helper, should_find):
    sources = {"caller.py": caller, "lib.py": helper}
    entries = []
    for name, source in sources.items():
        payload = source.encode()
        (tmp_path / name).write_bytes(payload)
        entries.append(FileEntry(path=name, size_bytes=len(payload), language="python",
                                           content_sha256=hashlib.sha256(payload).hexdigest()))
    manifest = RepositoryManifest(repository_url="https://github.com/example/fixture", commit_hash="a" * 40,
                                  files=entries)
    findings = [finding for finding in analyze_core_repository(str(tmp_path), manifest).findings
                if finding.rule_id == "ASYNC_BLOCKING_CALL"]
    assert bool(findings) is should_find
    if should_find:
        finding, = findings
        assert finding.evidence.file_path == "caller.py"
        assert {anchor["file_path"] for anchor in finding.raw_details["supporting_evidence"]} == {"caller.py", "lib.py"}


def test_cross_file_blocking_replays_attested_semantics(tmp_path):
    from uuid import uuid4

    from app.agents.deterministic import scanner_candidates
    from app.agents.verifier import _attest_cross_file_python_proof

    caller = "from lib import persist\nasync def route():\n    persist()\n"
    entries = []
    for name, text in (("caller.py", caller), ("lib.py", HELPER)):
        payload = text.encode()
        (tmp_path / name).write_bytes(payload)
        entries.append(FileEntry(path=name, size_bytes=len(payload), language="python",
                                 content_sha256=hashlib.sha256(payload).hexdigest()))
    revision = "a" * 40
    manifest = RepositoryManifest(repository_url="https://github.com/example/fixture", commit_hash=revision,
                                  files=entries)
    findings = analyze_core_repository(str(tmp_path), manifest).findings
    candidate, = scanner_candidates(findings, scan_id=uuid4(), python_correctness=True)
    assert not _attest_cross_file_python_proof(candidate, str(tmp_path), revision, manifest, caller.encode())
    assert {evidence.file_path for evidence in candidate.evidences} == {"caller.py", "lib.py"}

    # A real source line without the expected binding is insufficient.
    candidate.evidences[-1].start_line = 2
    candidate.evidences[-1].end_line = 2
    assert "does not match" in _attest_cross_file_python_proof(
        candidate, str(tmp_path), revision, manifest, caller.encode(),
    )
