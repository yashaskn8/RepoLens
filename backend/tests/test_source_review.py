from contextlib import contextmanager
import subprocess

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.indexing.persistent import PersistentIndex
from app.models.base import Base
from app.models.scan import ScanModel
from app.services.source_review import SourceTarget, review_source, target_from_question


@pytest.fixture
def catalog_db(tmp_path):
    engine = create_engine(f"sqlite:///{(tmp_path / 'catalog.db').as_posix()}")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        yield db
    engine.dispose()


def test_review_reads_pinned_revision_without_findings(catalog_db, tmp_path, monkeypatch):
    db_session = catalog_db
    repo = tmp_path / "checkout"
    repo.mkdir()

    def git(*args):
        return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()

    git("init", "-q")
    git("config", "user.email", "source-review@example.com")
    git("config", "user.name", "Source Review Fixture")
    (repo / "totals.py").write_text("def sum_invoices(values):\n    return sum(values)\n", encoding="utf-8")
    (repo / "labels.ts").write_text("export function formatLabel(text: string) {\n  return text.trim();\n}\n", encoding="utf-8")
    (repo / "badge.jsx").write_text("export function Badge() {\n  return <span>Ready</span>;\n}\n", encoding="utf-8")
    git("add", "--", "totals.py", "labels.ts", "badge.jsx")
    git("commit", "-qm", "source review fixture")
    revision = git("rev-parse", "HEAD")
    url = "https://github.com/example/source-review.git"
    scan = ScanModel(owner_user_id="test-owner", repository_url=url, commit_hash=revision, status="COMPLETED")
    db_session.add(scan)
    db_session.flush()
    index = PersistentIndex(db_session, tenant_id="test-owner", repository_url=url, repo_dir=str(repo), commit_sha=revision)
    try:
        index.build_manifest()
        index.pin(scan.id)
    finally:
        index.close()

    @contextmanager
    def checkout(scan_id, db):
        assert scan_id == scan.id
        yield str(repo)

    monkeypatch.setattr("app.services.source_review.get_snapshot_service", lambda: type("Snapshot", (), {"snapshot_context": staticmethod(checkout)})())
    (repo / "totals.py").write_text("def replaced_after_scan(): pass\n", encoding="utf-8")
    result = review_source(db_session, scan, SourceTarget(symbol="sum_invoices"))
    assert result.snapshot == index.snapshot_id
    assert result.status == "VERIFIED_SOURCE"
    assert [(item.path, item.start, item.end) for item in result.evidence] == [("totals.py", 1, 2)]
    assert result.evidence[0].blob == git("rev-parse", f"{revision}:totals.py")
    assert not scan.findings

    ts_result = review_source(db_session, scan, SourceTarget(path="labels.ts", symbol="formatLabel"))
    assert ts_result.status == "VERIFIED_SOURCE"
    assert ts_result.evidence[0].language == "typescript"

    jsx_result = review_source(db_session, scan, SourceTarget(path="badge.jsx", symbol="Badge"))
    assert jsx_result.status == "VERIFIED_SOURCE"
    assert jsx_result.evidence[0].language == "javascript"

    index.release_pin(scan.id)
    monkeypatch.setattr("app.services.source_review.get_snapshot_service", lambda: pytest.fail("unpinned review acquired source"))
    result = review_source(db_session, scan, SourceTarget(path="totals.py"))
    assert result.status == "UNKNOWN"
    assert not result.evidence


def test_follow_up_targets_only_a_named_source_observation():
    assert target_from_question("Verify source `sum_invoices`", {}) == SourceTarget(symbol="sum_invoices")
    assert target_from_question("Can you independently verify that?", {"intent": "source", "anchor": "totals.py"}) == SourceTarget(path="totals.py")
    assert target_from_question("Can you independently verify your conclusion?", {"intent": "critical_review"}) is None
    assert target_from_question("Verify source `../totals.py`", {}) is None
