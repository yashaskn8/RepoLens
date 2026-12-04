"""Coverage contracts for bounded passive Python checking."""

import hashlib
from types import SimpleNamespace

from app.analysis.indexed_correctness import analyze_omitted_python
from app.artifacts.schemas import CoverageStatus
from app.artifacts.scan_provenance import _scanner_coverage, _single_scanner_coverage
from app.ingestion.schemas import FileEntry, RepositoryManifest


def test_indexed_python_distinguishes_exclusion_parse_failure_and_missing_source(tmp_path, monkeypatch):
    files = {
        "good.py": b"def run():\n    return 1\n",
        "syntax.py": b"def malformed(\n",
        "missing.py": b"pass\n",
    }
    records = []
    attestations = {}
    for name, content in files.items():
        if name != "missing.py":
            (tmp_path / name).write_bytes(content)
        records.append(SimpleNamespace(path=name, size_bytes=len(content), projection_id=name))
        attestations[name] = FileEntry(path=name, size_bytes=len(content),
                                       content_sha256=hashlib.sha256(content).hexdigest())
    records.append(SimpleNamespace(path="excluded.py", size_bytes=0, projection_id=None))
    manifest = RepositoryManifest(repository_url="https://github.com/example/demo", commit_hash="a" * 40)
    index = SimpleNamespace(
        tenant_id="tenant", repository_url=manifest.repository_url, commit_sha=manifest.commit_hash,
        repo_dir=str(tmp_path), stats={"inventory_complete": True}, iter_files=lambda: iter(records),
        close=lambda: None,
    )
    monkeypatch.setattr("app.analysis.indexed_correctness.resolve_indexed_evidence_file",
                        lambda _index, _manifest, path, **_kwargs: attestations.get(path))
    assert analyze_omitted_python(index, manifest) == []
    coverage = index.stats["omitted_python_correctness"]
    assert coverage["examined"] == 3
    assert coverage["analyzed"] == 1
    assert coverage["excluded"] == 1
    assert coverage["unsupported"] == 1
    assert coverage["unavailable"] == 1
    assert not coverage["complete"]


def test_incomplete_or_disabled_analyzers_do_not_claim_successful_coverage():
    partial = {"tool": "repolens-indexed-correctness", "status": "COMPLETED",
               "coverage_limitation": "file_limit"}
    disabled = {"tool": "external-scanner", "status": "DISABLED"}
    complete = {"tool": "repolens-core", "status": "COMPLETED"}
    assert _single_scanner_coverage(partial).status is CoverageStatus.TRUNCATED
    assert _single_scanner_coverage(disabled).status is CoverageStatus.SKIPPED
    assert _scanner_coverage([complete, disabled]).status is CoverageStatus.SKIPPED
    summary = _scanner_coverage([partial, disabled, complete])
    assert summary.status is CoverageStatus.TRUNCATED
    assert (summary.discovered_count, summary.analyzed_count, summary.truncated_count,
            summary.skipped_count, summary.failed_count) == (3, 1, 1, 1, 0)
