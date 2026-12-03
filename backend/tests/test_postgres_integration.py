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
