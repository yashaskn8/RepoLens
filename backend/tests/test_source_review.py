import hashlib
import subprocess
from contextlib import contextmanager

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.indexing.persistent import PersistentIndex
from app.ingestion.clone import safe_git_environment
from app.ingestion.git_inventory import GitInventory, InventoryBound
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
        return subprocess.check_output(["git", "-C", str(repo), *args], text=True,
                                       env=safe_git_environment()).strip()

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


def test_streamed_attestation_checks_full_content_and_recovers_after_digest_failure(tmp_path):
    def git(*args):
        return subprocess.check_output(["git", "-C", str(tmp_path), *args], text=True,
                                       env=safe_git_environment()).strip()

    raw = b"# attested source line\n" * 4200 + b"result = 1\n"
    git("init", "-q")
    (tmp_path / "large.py").write_bytes(raw)
    oid = git("hash-object", "-w", "--no-filters", "large.py")
    inventory = GitInventory(str(tmp_path))
    try:
        with pytest.raises(InventoryBound, match="object_digest_mismatch"):
            inventory.read_attested_blob(oid, size=len(raw), sha256=hashlib.sha256(raw[:-2] + b"3\n").hexdigest())
        with pytest.raises(InventoryBound, match="object_byte_limit"):
            inventory.read_attested_blob(oid, size=len(raw) - 1, sha256=hashlib.sha256(raw).hexdigest())
        assert inventory.read_attested_blob(oid, size=len(raw), sha256=hashlib.sha256(raw).hexdigest()) == raw
    finally:
        inventory.close()


def test_tree_metadata_remains_attested_without_a_source_payload_read(tmp_path, monkeypatch):
    inventory = GitInventory(str(tmp_path))
    monkeypatch.setattr(inventory, "_read_object_raw", lambda *args, **kwargs: b"corrupt tree")
    monkeypatch.setattr(inventory, "read_object", lambda *args, **kwargs: pytest.fail("unexpected payload read"))
    with pytest.raises(InventoryBound, match="object_digest_mismatch"):
        inventory.path_entry("a" * 40, "source.py")
