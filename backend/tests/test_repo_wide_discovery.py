"""Phase 7 Repository-Wide Discovery Regression, Cross-Batch Fact Persistence & Budget Tests."""

from __future__ import annotations

import hashlib
import time
import tracemalloc
from types import SimpleNamespace

from app.agent_runtime.repo_screener import screen_repository_inventory
from app.services.causal_investigation import (
    _REVISION_FACT_STORE,
    get_revision_facts,
    record_revision_facts,
)


class _FakeInventory:
    def __init__(self, blobs: dict[str, bytes]) -> None:
        self._blobs = blobs

    def read_object(self, blob_id: str, kind: str = "blob", max_bytes: int = 200_000) -> bytes:
        return self._blobs[blob_id][:max_bytes]


def _make_index_and_entries(files: dict[str, bytes]):
    blobs: dict[str, bytes] = {}
    entries = []
    for path, raw in sorted(files.items()):
        bid = hashlib.sha1(path.encode() + b":" + raw).hexdigest()
        blobs[bid] = raw
        entry = SimpleNamespace(path=path, object_id=bid, size_bytes=len(raw))
        lang = "python" if path.endswith(".py") else "javascript"
        entries.append((path, entry, lang))
    index = SimpleNamespace(inventory=_FakeInventory(blobs))
    return index, entries


def test_misleading_filename_buried_among_250_decoys_surfaces_into_72_file_budget():
    files: dict[str, bytes] = {}
    for i in range(250):
        files[f"pkg/module_{i:03d}.py"] = f"def clean_fn_{i}(x: int) -> int:\n    return x + {i}\n".encode()

    # Buried file with innocent/misleading filename and no obvious keyword signatures!
    files["notes/misc_notes_helper.py"] = (
        "class QuietLedger:\n"
        "    shared_log = []\n"
        "    def __init__(self):\n"
        "        self.bal = 10\n"
        "    def mutate(self, v):\n"
        "        self.shared_log.append(v)\n"
        "        self.bal = -v\n"
        "    def check_invariant(self):\n"
        "        assert self.bal >= 0\n"
    ).encode()

    index, entries = _make_index_and_entries(files)
    summaries, _ = screen_repository_inventory(index, entries, max_file_bytes=192 * 1024)
    top_72 = [s.path for s in summaries[:72]]
    assert "notes/misc_notes_helper.py" in top_72
    hit = next(s for s in summaries if s.path == "notes/misc_notes_helper.py")
    assert hit.has_stateful_class is True
    assert hit.risk_score >= 100


def test_cross_module_python_producer_consumer_paired_across_250_decoys():
    files: dict[str, bytes] = {}
    for i in range(250):
        files[f"lib/util_{i:03d}.py"] = f"def noop_{i}(v):\n    return v\n".encode()

    files["aaa/alpha_data_notes.py"] = (
        "def fetch_records(items):\n"
        "    return [x for x in items if x > 10]\n"
    ).encode()
    files["zzz/zeta_report_notes.py"] = (
        "from aaa.alpha_data_notes import fetch_records\n"
        "def summarize(items):\n"
        "    recs = fetch_records(items)\n"
        "    return sum(recs) / len(recs)\n"
    ).encode()

    index, entries = _make_index_and_entries(files)
    summaries, partners = screen_repository_inventory(index, entries, max_file_bytes=192 * 1024)
    assert "aaa/alpha_data_notes.py" in partners.get("zzz/zeta_report_notes.py", set())
    assert "zzz/zeta_report_notes.py" in partners.get("aaa/alpha_data_notes.py", set())
    top_72 = [s.path for s in summaries[:72]]
    assert "zzz/zeta_report_notes.py" in top_72
    assert "aaa/alpha_data_notes.py" in top_72


def test_revision_bound_fact_store_persists_within_revision_and_isolates_across_revisions():
    _REVISION_FACT_STORE.clear()
    rev1 = "1" * 40
    rev2 = "2" * 40
    record_revision_facts(
        "snap-a",
        rev1,
        {
            "screen_summaries": {"a.py": {"risk_score": 120}},
            "cross_partners": {"a.py": {"b.py"}},
            "scan_causal_conclusions": [{"code": "ZERO_DIVISOR", "path": "a.py", "line": 4}],
        },
    )
    # Second batch on same (snapshot, revision) merges cleanly
    record_revision_facts(
        "snap-a",
        rev1,
        {
            "screen_summaries": {"b.py": {"risk_score": 90}},
            "disproved_sites": {("ZERO_DIVISOR", "c.py", 8)},
        },
    )
    facts_same = get_revision_facts("snap-a", rev1)
    assert set(facts_same["screen_summaries"].keys()) == {"a.py", "b.py"}
    assert "b.py" in facts_same["cross_partners"]["a.py"]
    assert ("ZERO_DIVISOR", "c.py", 8) in facts_same["disproved_sites"]

    # Different revision or snapshot MUST NOT leak prior facts!
    assert get_revision_facts("snap-a", rev2) == {}
    assert get_revision_facts("snap-b", rev1) == {}


def test_300_file_screening_latency_and_memory_within_budget():
    files: dict[str, bytes] = {}
    for i in range(300):
        files[f"svc/mod_{i:03d}.py"] = (
            f"class Service_{i}:\n"
            f"    def compute(self, a: int, b: int) -> int:\n"
            f"        return a + b + {i}\n"
        ).encode()

    index, entries = _make_index_and_entries(files)
    tracemalloc.start()
    t0 = time.perf_counter()
    summaries, _ = screen_repository_inventory(index, entries, max_file_bytes=192 * 1024)
    elapsed = time.perf_counter() - t0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert len(summaries) == 300
    assert elapsed < 3.0, f"300-file screening too slow: {elapsed:.2f}s"
    assert peak_bytes < 30 * 1024 * 1024, f"Peak memory too high: {peak_bytes / (1024*1024):.1f} MiB"
