"""Opt-in PostgreSQL persistence, recovery, and pgvector integration proofs."""

from dataclasses import replace
from datetime import datetime, timezone
import os
from pathlib import Path
import subprocess
from uuid import uuid4

import pytest
from alembic import command
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker

from app.graph.persistent import PersistentRepositoryGraph
from app.indexing.facts import search_postings, select_candidates
from app.indexing.persistent import IndexLimits, PersistentIndex
from app.ingestion.git_inventory import InventoryBound
from app.llm import workflow_contracts
from app.models.execution import WorkAttemptModel, WorkItemModel
from app.models.user import UserModel
from tests.test_alembic_migrations import _get_alembic_config


POSTGRES_URL = os.environ.get("REPOLENS_POSTGRES_TEST_URL", "")
pytestmark = [pytest.mark.integration,
    pytest.mark.skipif(not POSTGRES_URL, reason="REPOLENS_POSTGRES_TEST_URL is not configured")]


def _driver_url() -> str:
    if POSTGRES_URL.startswith("postgresql://"):
        return "postgresql+psycopg://" + POSTGRES_URL.removeprefix("postgresql://")
    if POSTGRES_URL.startswith("postgres://"):
        return "postgresql+psycopg://" + POSTGRES_URL.removeprefix("postgres://")
    return POSTGRES_URL


def _repository(path: Path) -> tuple[str, str]:
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "postgres-test@invalid"], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "RepoLens PostgreSQL Test"], check=True)
    (path / "service.py").write_text(
        "import time\nasync def refresh(value):\n    time.sleep(1)\n    return value\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "add", "."], check=True)
    subprocess.run(["git", "-C", str(path), "commit", "-qm", "fixture"], check=True)
    sha = subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"], check=True,
                         capture_output=True, text=True).stdout.strip()
    return str(path), sha


def test_postgres_execution_lineage_preserves_durable_attempt_identity(monkeypatch):
    config = _get_alembic_config(_driver_url())
    command.upgrade(config, "head")
    engine = create_engine(_driver_url())
    try:
        with engine.connect() as connection, connection.begin() as transaction:
            tenant_id, work_id, resource_id = (str(uuid4()) for _ in range(3))
            connection.execute(UserModel.__table__.insert().values(
                id=tenant_id, email=f"{tenant_id}@invalid", password_hash="not-used",
            ))
            connection.execute(WorkItemModel.__table__.insert().values(
                id=work_id, tenant_id=tenant_id, request_id="lineage-request", requested_by=tenant_id,
                policy_snapshot_id="lineage-policy", work_kind="SCAN", resource_type="SCAN", resource_id=resource_id,
                idempotency_key=resource_id, request_digest="a" * 64, resource_profile="SMALL_REPO_SCAN",
                deadline_at=datetime(2030, 1, 1, tzinfo=timezone.utc),
            ))
            first, latest = str(uuid4()), str(uuid4())
            connection.execute(WorkAttemptModel.__table__.insert(), [
                {"id": first, "work_item_id": work_id, "attempt_number": 1,
                 "worker_id": "worker", "policy_snapshot_id": "lineage-policy"},
                {"id": latest, "work_item_id": work_id, "attempt_number": 2,
                 "worker_id": "worker", "policy_snapshot_id": "lineage-policy"},
            ])
            monkeypatch.setattr(
                workflow_contracts, "SessionLocal",
                sessionmaker(bind=connection, join_transaction_mode="create_savepoint"),
            )
            lineage = workflow_contracts.lineage_for_scan(
                resource_id, prompt_template_version="bug/1", output_schema_version=None, evidence={}
            )
            assert (lineage.tenant_id, lineage.work_item_id, lineage.attempt_id) == (tenant_id, work_id, latest)
            assert (lineage.request_id, lineage.policy_snapshot_id) == ("lineage-request", "lineage-policy")
            transaction.rollback()
    finally:
        engine.dispose()


def test_postgres_persistent_index_pin_candidates_reader_writer_and_timeout(tmp_path):
    config = _get_alembic_config(_driver_url())
    command.upgrade(config, "head")
    engine = create_engine(_driver_url(), pool_pre_ping=True, pool_timeout=2)
    sessions = sessionmaker(bind=engine)
    first_db, reader_db = sessions(), sessions()
    repo, sha = _repository(tmp_path / "repo")
    tenant, repository_url = f"pg-test-{uuid4()}", f"benchmark://{uuid4()}"
    limits = replace(IndexLimits(), query_seconds=0.05)
    first = PersistentIndex(first_db, tenant_id=tenant, repository_url=repository_url,
                            repo_dir=repo, commit_sha=sha, limits=limits)
    first.build_manifest()
    first.pin(str(uuid4()), owner_kind="evidence")
    assert select_candidates(first, "bug")
    reader = PersistentIndex(reader_db, tenant_id=tenant, repository_url=repository_url,
                             repo_dir=repo, commit_sha=sha, limits=limits)
    reader.open_snapshot(first.snapshot_id)
    assert PersistentRepositoryGraph(reader).get_node("file:service.py") is not None
    hits = search_postings(reader, "refresh value")
    assert hits
    assert all(reader.load_chunk(chunk_id).file_path == "service.py" for chunk_id, _ in hits)
    first._acquire_writer()
    try:
        contender_db = sessions()
        contender = PersistentIndex(contender_db, tenant_id=tenant, repository_url=repository_url,
                                    repo_dir=repo, commit_sha=sha, limits=limits)
        with pytest.raises(InventoryBound, match="index_writer_busy"):
            contender._acquire_writer()
        contender_db.close()
    finally:
        first._release_writer()
    assert first.query_rows(text("SELECT pg_sleep(0.25)")) == []
    assert first.query_coverage["query_budget_exhausted"]
    assert first.query_rows(text("SELECT 1"))[0][0] == 1
    first_db.close()
    reader_db.close()
    engine.dispose()


@pytest.mark.skipif(os.environ.get("REPOLENS_POSTGRES_TEST_ALLOW_SCHEMA_RESET") != "1",
                    reason="schema reset requires explicit disposable-database authorization")
def test_postgres_migration_round_trip_on_explicit_disposable_database():
    config = _get_alembic_config(_driver_url())
    command.downgrade(config, "base")
    command.upgrade(config, "head")
    engine = create_engine(_driver_url())
    try:
        tables = set(inspect(engine).get_table_names())
        expected = {"index_snapshots", "index_signals"}
        if os.environ.get("ENABLE_PGVECTOR", "").lower() in {"1", "true", "yes", "on"}:
            expected.add("code_embeddings")
        assert expected.issubset(tables)
    finally:
        engine.dispose()


def test_postgres_durable_execution_foreign_key_order_and_savepoint():
    """Require real PostgreSQL FK enforcement for enqueue and lease admission."""
    from app.models.user import UserModel
    from tests.test_execution_platform_kernel import _assert_fk_ordered_execution

    command.upgrade(_get_alembic_config(_driver_url()), "head")
    engine = create_engine(_driver_url(), pool_pre_ping=True, pool_timeout=2)
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    tenant_id = str(uuid4())
    try:
        assert session.get_bind().dialect.name == "postgresql"
        session.add(UserModel(id=tenant_id, email=f"{tenant_id}@invalid.example",
                              password_hash="fixture-only", role="USER"))
        session.flush()
        _assert_fk_ordered_execution(session, tenant_id)
    finally:
        # Keep the fixture's user, work, leases and capacity updates disposable.
        session.rollback()
        session.close()
        engine.dispose()



def test_postgres_durable_execution_concurrent_enqueue_is_idempotent():
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from app.execution.engine import DurableExecutionEngine
    from app.models.execution import RequestBudgetModel, WorkItemModel
    from app.models.user import UserModel
    from tests.test_execution_platform_kernel import _request

    command.upgrade(_get_alembic_config(_driver_url()), "head")
    engine = create_engine(_driver_url(), pool_pre_ping=True, pool_timeout=2,
                           connect_args={"options": "-c statement_timeout=5000"})
    sessions = sessionmaker(bind=engine)
    tenant = str(uuid4())
    request = replace(_request(f"concurrent-{tenant}", resource_id=str(uuid4())),
                      tenant_id=tenant, requested_by=f"user:{tenant}")
    start = Barrier(2, timeout=10)

    def submit():
        with sessions() as db:
            start.wait()
            return DurableExecutionEngine(db).enqueue(request)

    try:
        with sessions.begin() as db:
            db.add(UserModel(id=tenant, email=f"{tenant}@invalid.example",
                             password_hash="fixture-only", role="USER"))
        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [executor.submit(submit) for _ in range(2)]
            results = [future.result(timeout=15) for future in futures]
        assert results[0].work_item_id == results[1].work_item_id
        assert sorted(result.reused for result in results) == [False, True]
        with sessions() as db:
            assert db.query(WorkItemModel).filter_by(tenant_id=tenant).count() == 1
            assert db.query(RequestBudgetModel).filter_by(work_item_id=results[0].work_item_id).count() == 1
    finally:
        with sessions.begin() as db:
            db.query(WorkItemModel).filter_by(tenant_id=tenant).delete()
            db.query(UserModel).filter_by(id=tenant).delete()
        engine.dispose()



def test_postgres_durable_execution_dispatch_respects_production_authority(monkeypatch):
    from app.models.execution import WorkItemModel
    from app.models.user import UserModel
    from tests.test_execution_platform_kernel import _assert_production_dispatch_scope

    command.upgrade(_get_alembic_config(_driver_url()), "head")
    engine = create_engine(_driver_url(), pool_pre_ping=True, pool_timeout=2)
    sessions = sessionmaker(bind=engine, expire_on_commit=False, autoflush=False)
    tenant = str(uuid4())
    try:
        with sessions.begin() as db:
            db.add(UserModel(id=tenant, email=f"{tenant}@invalid.example",
                             password_hash="fixture-only", role="USER"))
        with sessions() as db:
            _assert_production_dispatch_scope(db, monkeypatch, sessions, tenant)
    finally:
        with sessions.begin() as db:
            db.query(WorkItemModel).filter_by(tenant_id=tenant).delete()
            db.query(UserModel).filter_by(id=tenant).delete()
        engine.dispose()
