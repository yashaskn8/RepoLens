"""Focused invariants for the shared durable execution authority."""

from datetime import datetime, timedelta, timezone
import hashlib
import threading
from uuid import uuid4

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base
from app.execution import (
    BudgetConsumption,
    DomainOutcome,
    DurableExecutionEngine,
    EnqueueRequest,
    ExecutionState,
    FailureCode,
    IdempotencyConflict,
    RequestBudget,
    ResourceProfile,
    SideEffectClass,
    WorkKind,
)
from app.models.execution import FailureRecordModel, RequestBudgetModel, ResourcePoolModel, WorkItemModel, WorkLeaseModel
from app.models.scan import ScanModel
from app.models.user import UserModel
from app.execution.dispatcher import DurableWorkDispatcher
from app.execution.dispatcher import WorkHandlerResult


class MutableClock:
    def __init__(self) -> None:
        self.value = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.value

    def advance(self, seconds: int) -> None:
        self.value += timedelta(seconds=seconds)


@pytest.fixture
def execution_db():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    session.add(
        UserModel(
            id="tenant-1",
            email="execution@example.com",
            password_hash="not-used",
            role="USER",
        )
    )
    session.commit()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(engine)
        engine.dispose()


def _request(
    key: str,
    *,
    resource_id: str = "scan-1",
    side_effect: SideEffectClass = SideEffectClass.SAFE_RECOMPUTATION,
) -> EnqueueRequest:
    return EnqueueRequest(
        tenant_id="tenant-1",
        request_id=f"request-{key}",
        requested_by="user:tenant-1",
        policy_snapshot_id="policy-sha256:abc",
        work_kind=WorkKind.GITHUB_DELIVERY if side_effect == SideEffectClass.EXTERNAL_SIDE_EFFECT else WorkKind.SCAN,
        resource_type="SCAN",
        resource_id=resource_id,
        idempotency_key=key,
        request_digest=hashlib.sha256(resource_id.encode()).hexdigest(),
        resource_profile=(
            ResourceProfile.GITHUB_WRITE
            if side_effect == SideEffectClass.EXTERNAL_SIDE_EFFECT
            else ResourceProfile.SMALL_REPO_SCAN
        ),
        budget=RequestBudget(
            max_wall_clock_seconds=300,
            max_analyzer_seconds=60,
            max_ai_calls=1,
            max_input_tokens=100,
            max_output_tokens=100,
            max_escalation_tier=1,
            max_retrieval_context_tokens=100,
            max_embedding_calls=1,
            max_report_bytes=1024,
            max_report_pages=10,
        ),
        side_effect_class=side_effect,
        external_idempotency_key=f"github:{resource_id}" if side_effect == SideEffectClass.EXTERNAL_SIDE_EFFECT else None,
    )


def test_idempotent_enqueue_bounded_claim_and_budget_exhaustion(execution_db):
    clock = MutableClock()
    engine = DurableExecutionEngine(execution_db, lease_seconds=30, clock=clock)
    first = engine.enqueue(_request("same-key"))
    duplicate = engine.enqueue(_request("same-key"))
    assert duplicate.work_item_id == first.work_item_id
    assert duplicate.reused is True

    with pytest.raises(IdempotencyConflict):
        engine.enqueue(_request("same-key", resource_id="different-scan"))

    second = engine.enqueue(_request("other-key", resource_id="scan-2"))
    claim = engine.claim_next("worker-a")
    assert claim is not None and claim.work_item_id == first.work_item_id
    assert engine.claim_next("worker-b") is None  # SQLite worker and tenant capacity are database-backed.
    engine.start(claim.work_item_id, claim.lease_token)

    allowed = engine.consume_budget(
        claim.work_item_id,
        claim.lease_token,
        BudgetConsumption(ai_calls=1, input_tokens=80),
    )
    assert allowed.allowed is True
    bounded = engine.consume_budget(
        claim.work_item_id,
        claim.lease_token,
        BudgetConsumption(ai_calls=1),
    )
    assert bounded.allowed is False
    assert bounded.exhausted_dimension == "ai_calls"

    work = execution_db.get(WorkItemModel, first.work_item_id)
    budget = execution_db.query(RequestBudgetModel).filter_by(work_item_id=work.id).one()
    assert work.state == ExecutionState.SUCCEEDED.value
    assert work.domain_outcome == DomainOutcome.BOUNDED.value
    assert work.coverage_summary["status"] == "TRUNCATED"
    assert budget.used_ai_calls == 1
    assert budget.exhausted_dimension == "ai_calls"
    assert all(pool.reserved_units == 0 for pool in execution_db.query(ResourcePoolModel).all())
    assert engine.claim_next("worker-b").work_item_id == second.work_item_id


def test_expiry_retries_safe_work_but_requires_external_reconciliation(execution_db):
    clock = MutableClock()
    engine = DurableExecutionEngine(execution_db, lease_seconds=10, clock=clock)
    safe = engine.enqueue(_request("safe"))
    safe_claim = engine.claim_next("worker-a")
    engine.start(safe.work_item_id, safe_claim.lease_token)
    clock.advance(11)
    recovered = engine.recover_expired()
    assert recovered.retry_wait == 1
    safe_row = execution_db.get(WorkItemModel, safe.work_item_id)
    assert safe_row.state == ExecutionState.RETRY_WAIT.value

    retried = engine.claim_next("worker-b")
    engine.start(retried.work_item_id, retried.lease_token)
    engine.complete(
        retried.work_item_id,
        retried.lease_token,
        outcome=DomainOutcome.DEGRADED,
        coverage_summary={"status": "UNAVAILABLE", "reason": "One optional analyzer was unavailable."},
    )

    external = engine.enqueue(
        _request("external", resource_id="delivery-1", side_effect=SideEffectClass.EXTERNAL_SIDE_EFFECT)
    )
    external_claim = engine.claim_next("worker-c")
    engine.start(external.work_item_id, external_claim.lease_token)
    engine.mark_side_effect_started(
        external.work_item_id,
        external_claim.lease_token,
        external_operation_id="github-request-123",
    )
    clock.advance(11)
    recovered = engine.recover_expired()
    assert recovered.uncertain == 1
    external_row = execution_db.get(WorkItemModel, external.work_item_id)
    assert external_row.state == ExecutionState.FAILED.value
    assert external_row.reconciliation_required is True
    assert engine.claim_next("worker-d") is None


def test_domain_commit_authority_rejects_expired_work_lease(execution_db):
    from app.execution.context import assert_work_item_commit_authority, bind_claim, reset_claim
    from app.execution.errors import LeaseLost

    engine = DurableExecutionEngine(execution_db, lease_seconds=60)
    enqueued = engine.enqueue(_request("commit-fence"))
    claim = engine.claim_next("worker-a")
    engine.start(claim.work_item_id, claim.lease_token)
    lease = execution_db.query(WorkLeaseModel).filter_by(work_item_id=claim.work_item_id).one()
    lease.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    execution_db.commit()
    work = execution_db.get(WorkItemModel, enqueued.work_item_id)

    token = bind_claim(claim)
    try:
        with pytest.raises(LeaseLost, match="lease expired"):
            assert_work_item_commit_authority(execution_db, work, required=True)
    finally:
        reset_claim(token)


def test_domain_commit_authority_requires_exact_claimed_work_item(execution_db):
    from app.execution.context import assert_work_item_commit_authority, bind_claim, reset_claim
    from app.execution.errors import LeaseLost

    engine = DurableExecutionEngine(execution_db, lease_seconds=60)
    first = engine.enqueue(_request("first-report-like-work", resource_id="shared-resource"))
    second = engine.enqueue(_request("second-report-like-work", resource_id="shared-resource"))
    claim = engine.claim_next("worker-a")
    engine.start(claim.work_item_id, claim.lease_token)
    other_work = execution_db.get(WorkItemModel, second.work_item_id)

    token = bind_claim(claim)
    try:
        with pytest.raises(LeaseLost, match="does not own the supplied work item"):
            assert_work_item_commit_authority(execution_db, other_work, required=True)
    finally:
        reset_claim(token)


def test_orphan_reconciliation_trusts_existing_domain_row_over_process_memory(execution_db):
    """An absent process-local task entry cannot terminate SQL-authoritative work."""
    scan_id = str(uuid4())
    execution_db.add(
        ScanModel(
            id=scan_id,
            owner_user_id="tenant-1",
            repository_url="https://github.com/org/repo.git",
            status="RUNNING",
        )
    )
    execution_db.commit()
    engine = DurableExecutionEngine(execution_db, lease_seconds=60)
    enqueued = engine.enqueue(_request("orphan-safety", resource_id=scan_id))
    claim = engine.claim_next("same-process-worker")
    engine.start(enqueued.work_item_id, claim.lease_token)

    reconciled = DurableWorkDispatcher._reconcile_missing_active_work(execution_db, limit=10)

    execution_db.refresh(execution_db.get(WorkItemModel, enqueued.work_item_id))
    assert reconciled == 0
    assert execution_db.get(WorkItemModel, enqueued.work_item_id).state == ExecutionState.RUNNING.value


def test_terminal_execution_reconciliation_closes_stuck_scan(execution_db):
    scan_id = str(uuid4())
    execution_db.add(
        ScanModel(
            id=scan_id,
            owner_user_id="tenant-1",
            repository_url="https://github.com/org/repo.git",
            status="RUNNING",
            model_metadata={"index_coverage": {"indexed_files": 10}},
        )
    )
    execution_db.commit()
    engine = DurableExecutionEngine(execution_db, lease_seconds=60)
    enqueued = engine.enqueue(_request("terminal-reconcile", resource_id=scan_id))
    claim = engine.claim_next("worker-a")
    engine.start(enqueued.work_item_id, claim.lease_token)
    engine.fail(
        enqueued.work_item_id,
        claim.lease_token,
        code=FailureCode.INTERNAL_INVARIANT_VIOLATION,
        public_message="Analysis stopped safely.",
        retryable=False,
    )

    reconciled = DurableWorkDispatcher._reconcile_terminal_scan_statuses(execution_db, limit=10)
    execution_db.expire_all()
    scan = execution_db.get(ScanModel, scan_id)

    assert reconciled == 1
    assert scan.status == "FAILED"
    assert scan.completed_at is not None
    assert scan.model_metadata["failure_code"] == FailureCode.INTERNAL_INVARIANT_VIOLATION.value
    assert scan.model_metadata["index_coverage"] == {"indexed_files": 10}


@pytest.mark.asyncio
async def test_scan_domain_runs_off_dispatcher_event_loop(monkeypatch):
    observed = {}
    dispatcher_thread = threading.get_ident()

    async def fake_scan(**_kwargs):
        observed["thread"] = threading.get_ident()

    monkeypatch.setattr("app.api.routes.scans.execute_background_scan", fake_scan)
    monkeypatch.setattr(DurableWorkDispatcher, "_scan_payload", lambda _scan_id: ("https://github.com/org/repo.git", "main"))
    monkeypatch.setattr(
        DurableWorkDispatcher,
        "_scan_result",
        lambda _scan_id: WorkHandlerResult(
            outcome=DomainOutcome.COMPLETE,
            coverage_summary={"status": "COMPLETE"},
        ),
    )

    result = await DurableWorkDispatcher._execute_domain(
        type("Claim", (), {"work_kind": WorkKind.SCAN, "resource_id": "scan-id"})()
    )

    assert result.outcome == DomainOutcome.COMPLETE
    assert observed["thread"] != dispatcher_thread


def _assert_fk_ordered_execution(session, tenant_id):
    """Exercise actual FK-enforced inserts and savepoint rollback."""
    from dataclasses import replace
    from sqlalchemy import event
    from app.models.execution import WorkAttemptModel, ResourceReservationModel

    service = DurableExecutionEngine(session, auto_commit=False)
    request = replace(_request(f"fk-{uuid4()}", resource_id=str(uuid4())),
                      tenant_id=tenant_id, requested_by=f"user:{tenant_id}")
    enqueued = service.enqueue(request)
    assert not enqueued.reused
    assert service.enqueue(request).reused
    assert session.get(WorkItemModel, enqueued.work_item_id) is not None
    assert session.query(RequestBudgetModel).filter_by(work_item_id=enqueued.work_item_id).count() == 1

    # The dependent insert must fail within the same savepoint as its parent.
    failing = replace(request, idempotency_key=f"failed-{uuid4()}")
    def reject_budget(mapper, connection, target):
        raise RuntimeError("fixture budget insert failure")
    event.listen(RequestBudgetModel, "before_insert", reject_budget)
    try:
        with pytest.raises(RuntimeError, match="fixture budget insert failure"):
            service.enqueue(failing)
    finally:
        event.remove(RequestBudgetModel, "before_insert", reject_budget)
    assert session.query(WorkItemModel).filter_by(
        tenant_id=tenant_id, idempotency_key=failing.idempotency_key).count() == 0
    assert session.query(RequestBudgetModel).filter_by(work_item_id=enqueued.work_item_id).count() == 1

    reserved_before = {pool.id: pool.reserved_units for pool in session.query(ResourcePoolModel)}

    def reject_reservation(mapper, connection, target):
        raise RuntimeError("fixture reservation insert failure")

    event.listen(ResourceReservationModel, "before_insert", reject_reservation)
    try:
        with pytest.raises(RuntimeError, match="fixture reservation insert failure"):
            service.claim_specific(enqueued.work_item_id, "fk-regression-worker")
    finally:
        event.remove(ResourceReservationModel, "before_insert", reject_reservation)
    session.expire_all()
    assert not session.query(WorkAttemptModel).filter_by(work_item_id=enqueued.work_item_id).count()
    assert not session.query(WorkLeaseModel).filter_by(work_item_id=enqueued.work_item_id).count()
    assert not session.query(ResourceReservationModel).filter_by(work_item_id=enqueued.work_item_id).count()
    assert all(pool.reserved_units == reserved_before.get(pool.id, 0)
               for pool in session.query(ResourcePoolModel))

    claim = service.claim_specific(enqueued.work_item_id, "fk-regression-worker")
    assert claim is not None and claim.work_item_id == enqueued.work_item_id
    attempt = session.get(WorkAttemptModel, claim.attempt_id)
    lease = session.query(WorkLeaseModel).filter_by(attempt_id=claim.attempt_id).one()
    assert attempt.work_item_id == lease.work_item_id == enqueued.work_item_id
    assert session.query(ResourceReservationModel).filter_by(lease_id=lease.id).count() > 0
    service.start(claim.work_item_id, claim.lease_token)
    service.complete(claim.work_item_id, claim.lease_token,
                     outcome=DomainOutcome.COMPLETE, coverage_summary={})
    session.expire_all()
    assert session.get(WorkItemModel, claim.work_item_id).state == ExecutionState.SUCCEEDED.value
    assert session.get(WorkLeaseModel, lease.id).state == "RELEASED"
    assert session.query(ResourceReservationModel).filter_by(lease_id=lease.id, state="ACTIVE").count() == 0


def test_enqueue_and_claim_with_foreign_keys_enabled():
    from sqlalchemy import event, text
    engine = create_engine("sqlite:///:memory:", poolclass=StaticPool)

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, record):
        connection.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    try:
        assert session.execute(text("PRAGMA foreign_keys")).scalar_one() == 1
        tenant_id = str(uuid4())
        session.add(UserModel(id=tenant_id, email=f"{tenant_id}@invalid.example",
                              password_hash="fixture-only", role="USER"))
        session.commit()
        _assert_fk_ordered_execution(session, tenant_id)
    finally:
        session.rollback()
        session.close()
        engine.dispose()



@pytest.mark.parametrize("autoflush", [True, False])
def test_production_dispatch_leaves_acquisition_for_an_authorized_replica(execution_db, monkeypatch, autoflush):
    sessions = sessionmaker(bind=execution_db.get_bind(), expire_on_commit=False, autoflush=autoflush)
    _assert_production_dispatch_scope(execution_db, monkeypatch, sessions, "tenant-1")


def _assert_production_dispatch_scope(execution_db, monkeypatch, sessions, tenant):
    from dataclasses import replace
    from types import SimpleNamespace

    from app.execution import dispatcher
    from app.ingestion import acquisition_boundary
    from app.models.execution import ResourceReservationModel

    monkeypatch.setattr(dispatcher, "SessionLocal", sessions)
    monkeypatch.setattr(dispatcher, "get_settings", lambda: SimpleNamespace(
        is_production=True, EXECUTION_LEASE_SECONDS=300,
    ))
    allowed = False
    monkeypatch.setattr(acquisition_boundary, "acquisition_boundary_available", lambda settings: allowed)
    engine = DurableExecutionEngine(execution_db)
    scan = engine.enqueue(replace(_request("pending-scan", resource_id=str(uuid4())), priority=100,
                                  tenant_id=tenant, requested_by=f"user:{tenant}"))
    report = engine.enqueue(replace(_request("report", resource_id=str(uuid4())),
                                   work_kind=WorkKind.REPORT_GENERATION, tenant_id=tenant,
                                   requested_by=f"user:{tenant}", resource_type="REPORT",
                                   resource_profile=ResourceProfile.REPORT_RENDER))

    claim = DurableWorkDispatcher._recover_and_claim(False)
    assert claim is not None and claim.work_item_id == report.work_item_id
    execution_db.expire_all()
    assert execution_db.get(WorkItemModel, scan.work_item_id).state == ExecutionState.QUEUED.value
    assert execution_db.query(ResourceReservationModel).filter_by(work_item_id=scan.work_item_id).count() == 0

    engine.start(claim.work_item_id, claim.lease_token)
    engine.complete(claim.work_item_id, claim.lease_token, outcome=DomainOutcome.COMPLETE, coverage_summary={})
    allowed = True
    claim = DurableWorkDispatcher._recover_and_claim(False)
    assert claim is not None and claim.work_item_id == scan.work_item_id
    engine.start(claim.work_item_id, claim.lease_token)
    engine.complete(claim.work_item_id, claim.lease_token, outcome=DomainOutcome.COMPLETE, coverage_summary={})


def test_scan_authority_records_bound_budget_and_rejects_other_identity(execution_db):
    from app.agent_runtime.execution_authority import scan_execution_authority
    from app.execution.context import bind_claim, reset_claim

    engine = DurableExecutionEngine(execution_db, lease_seconds=60)
    work = engine.enqueue(_request("agent-authority"))
    claim = engine.claim_next("worker-authority")
    engine.start(work.work_item_id, claim.lease_token)
    assert engine.consume_budget(work.work_item_id, claim.lease_token,
                                 BudgetConsumption(analyzer_seconds=3)).allowed
    token = bind_claim(claim)
    try:
        receipt = scan_execution_authority(execution_db, scan_id="scan-1", tenant_id="tenant-1")
        assert receipt["work_item_id"] == work.work_item_id
        assert receipt["attempt_id"] == claim.attempt_id
        assert receipt["budget"]["usage"]["analyzer_seconds"] == 3
        assert receipt["budget"]["limits"]["analyzer_seconds"] == 60
        assert receipt["budget"]["within_recorded_counter_limits"]
        assert not receipt["budget"]["whole_process_resource_compliance_proven"]
        assert scan_execution_authority(execution_db, scan_id="scan-2", tenant_id="tenant-1") is None
        assert scan_execution_authority(execution_db, scan_id="scan-1", tenant_id="other-tenant") is None
    finally:
        reset_claim(token)
