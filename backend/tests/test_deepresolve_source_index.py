import hashlib
import json
import sqlite3

import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import OperationalError, PendingRollbackError
from sqlalchemy.orm import Session

from app.agent_runtime.deepresolve_source_index import (
    BoundedRead,
    retrieve_source_locations,
)
from app.models.base import Base
from app.models.intelligence import (
    IndexEntryModel,
    IndexFactModel,
    IndexPinModel,
    IndexPostingModel,
    IndexProjectionModel,
    IndexSnapshotModel,
    IndexTreeModel,
)

URL = "https://github.com/example/source-index"
REPOSITORY = hashlib.sha256(json.dumps((URL,), separators=(",", ":")).encode()).hexdigest()
REV = "a" * 40
KEY = "b" * 16


@pytest.fixture
def catalog():
    engine = create_engine("sqlite:///:memory:")
    tables = [m.__table__ for m in (IndexTreeModel, IndexProjectionModel, IndexEntryModel,
              IndexSnapshotModel, IndexPinModel, IndexPostingModel, IndexFactModel)]
    Base.metadata.create_all(engine, tables=tables)
    with Session(engine) as db:
        db.add(IndexTreeModel(id="root", tenant_id="t", repository_id=REPOSITORY,
                              object_id="a" * 40, path="", complete=True))
        db.add(IndexSnapshotModel(id="snap", tenant_id="t", repository_id=REPOSITORY,
                                  commit_sha=REV, policy_digest="p", root_tree_id="root",
                                  status="SEALED", coverage={"entry_limits": {}}))
        db.add(IndexPinModel(tenant_id="t", referrer_id="scan:scan", snapshot_id="snap"))
        for pid, tenant, path, frequency in (("active", "t", "actual.py", 2),
                ("historical", "t", "actual.py", 100), ("foreign", "other", "other.py", 100),
                ("unreachable", "t", "missing.py", 100)):
            db.add(IndexProjectionModel(id=pid, tenant_id=tenant, repository_id=REPOSITORY,
                       content_hash="c" * 64, producer_digest="p", payload={}, payload_bytes=2))
            db.add(IndexPostingModel(projection_id=pid, tenant_id=tenant, repository_id=REPOSITORY,
                       token="invoice", chunk_key=KEY, component="root", path=path, frequency=frequency))
            db.add(IndexFactModel(projection_id=pid, fact_id=KEY, tenant_id=tenant,
                       repository_id=REPOSITORY, kind="CHUNK", lookup="invoice", path=path,
                       payload={"file_path": path, "start_line": 5, "end_line": 10, "content_hash": "d" * 64}))
        db.add(IndexEntryModel(tree_id="root", name="actual.py", path="actual.py",
                object_id="d" * 40, mode="100644", ordinal=1, projection_id="active",
                classification="source", reason="indexed", size_bytes=50))
        db.commit()
        yield db
    engine.dispose()


def retrieve(db, **overrides):
    args = dict(tenant="t", repository_url=URL, revision=REV, scan_id="scan", anchor_texts=("invoice.ts",))
    return retrieve_source_locations(db, **{**args, **overrides})


@pytest.mark.parametrize(("code", "expected"), [
    (sqlite3.SQLITE_INTERRUPT, "SOURCE_INDEX_QUERY_TIMEOUT"),
    (sqlite3.SQLITE_BUSY, "SOURCE_DATABASE_CONTENTION"),
    (None, "SOURCE_INVALID_TRANSACTION"),
])
def test_index_read_failure_reports_safe_diagnostic(catalog, monkeypatch, code, expected):
    def fail(*_args):
        if code is None:
            raise PendingRollbackError("fixture private detail")
        original = sqlite3.OperationalError("fixture private detail")
        original.sqlite_errorcode = code
        raise OperationalError("fixture statement", (), original)

    monkeypatch.setattr(BoundedRead, "rows", fail)
    result = retrieve(catalog)
    assert result["source_index_status"] == "UNAVAILABLE"
    assert result["source_candidates"] == []
    assert expected in result["source_index_limitations"]
    assert "fixture private detail" not in json.dumps(result)


def test_exact_scan_pinned_source_posting(catalog):
    result = retrieve(catalog)
    assert result["source_index_status"] == "AVAILABLE_PARTIAL"
    assert result["source_candidates"] == [{"file_path": "actual.py", "start_line": 5,
        "end_line": 10, "chunk_ref": f"idx:snap:active:{KEY}", "channel": "SOURCE_POSTINGS"}]
    assert "SOURCE_BYTES_NOT_REREAD" in result["source_index_limitations"]


def test_dependency_lookup_keeps_only_active_graph_facts(catalog):
    catalog.add(IndexFactModel(projection_id="active", fact_id="node-one", tenant_id="t", repository_id=REPOSITORY,
        kind="NODE", lookup="invoice", path="actual.py", payload={"id": "invoice", "label": "invoice"}))
    for pid in ("active", "historical"):
        catalog.add(IndexFactModel(projection_id=pid, fact_id="edge-one", tenant_id="t", repository_id=REPOSITORY,
            kind="EDGE", lookup="caller", target="invoice", path="actual.py",
            payload={"kind": "CALLS", "metadata": {"call_site_file": "actual.py", "call_site_line": 14}}))
    catalog.commit()
    result = retrieve(catalog, anchor_texts=("invoice",), dependency_paths=("actual.py",))
    assert result["source_candidates"] == [{"file_path": "actual.py", "chunk_ref": "idx:snap:active:edge-one",
                                            "channel": "RECORDED_INCOMING_EDGE", "relationship": "CALLS",
                                            "start_line": 14, "end_line": 14}]


@pytest.mark.parametrize("overrides", [{"tenant": "other"}, {"scan_id": "wrong"},
    {"revision": "b" * 40}, {"repository_url": URL + "-other"}])
def test_scope_mismatch(catalog, overrides):
    assert retrieve(catalog, **overrides)["source_candidates"] == []


def test_sealed_boundary(catalog):
    snapshot = catalog.get(IndexSnapshotModel, "snap")
    snapshot.coverage = {"entry_limits": {"root": 0}}
    catalog.commit()
    assert retrieve(catalog)["source_candidates"] == []


def test_wrong_producer_and_forged_location(catalog):
    projection = catalog.get(IndexProjectionModel, "active")
    projection.producer_digest = "different"
    catalog.commit()
    assert retrieve(catalog)["source_candidates"] == []
    projection.producer_digest = "p"
    fact = catalog.get(IndexFactModel, ("active", KEY))
    fact.payload = {**fact.payload, "file_path": "different.py"}
    catalog.commit()
    assert retrieve(catalog)["source_candidates"] == []


def test_budget_unavailable(catalog, monkeypatch):
    monkeypatch.setattr("app.agent_runtime.deepresolve_source_index.MAX_QUERIES", 1)
    result = retrieve(catalog)
    assert result["source_index_status"] == "UNAVAILABLE"
    assert result["source_candidates"] == []


def test_unsealed_snapshot_abstains(catalog):
    catalog.get(IndexSnapshotModel, "snap").status = "BUILDING"
    catalog.commit()
    assert retrieve(catalog)["source_index_status"] == "UNAVAILABLE"


def test_exact_symbol_without_posting_and_historical_exclusion(catalog):
    fact = catalog.get(IndexFactModel, ("active", KEY))
    fact.lookup = "get_restore_status"
    fact.payload = {**fact.payload, "symbol": "get_restore_status"}
    stale = catalog.get(IndexFactModel, ("historical", KEY))
    stale.lookup = "get_restore_status"
    stale.payload = {**stale.payload, "symbol": "get_restore_status", "start_line": 80, "end_line": 90}
    catalog.commit()
    result = retrieve(catalog, anchor_texts=("get_restore_status",))
    assert result["source_candidates"] == [{"file_path": "actual.py", "start_line": 5,
        "end_line": 10, "chunk_ref": f"idx:snap:active:{KEY}", "channel": "SOURCE_EXACT_SYMBOL"}]
    assert not retrieve(catalog, tenant="other", anchor_texts=("get_restore_status",))["source_candidates"]


def test_exact_lookup_requires_payload_agreement(catalog):
    fact = catalog.get(IndexFactModel, ("active", KEY))
    fact.lookup = "target"
    fact.payload = {**fact.payload, "symbol": "different"}
    catalog.commit()
    assert not retrieve(catalog, anchor_texts=("target",))["source_candidates"]
