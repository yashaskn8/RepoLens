"""Execution lineage resolves the current attempt without loading ORM entities."""

from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.llm import workflow_contracts
from app.models.execution import WorkAttemptModel


def test_workflow_lineage_keeps_latest_work_and_attempt_on_legacy_schema(monkeypatch):
    engine = create_engine("sqlite://")
    monkeypatch.setattr(workflow_contracts, "SessionLocal", sessionmaker(bind=engine))
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TABLE execution_work_items (id TEXT PRIMARY KEY, tenant_id TEXT, "
            "request_id TEXT, policy_snapshot_id TEXT, resource_type TEXT, resource_id TEXT, created_at DATETIME)"
        )
        attempts = WorkAttemptModel.__table__
        attempts.create(connection)
        connection.exec_driver_sql(
            "INSERT INTO execution_work_items VALUES "
            "('older', 'tenant-one', 'old-request', 'old-policy', 'SCAN', 'subject', '2025-01-01'), "
            "('current', 'tenant-one', 'request', 'policy', 'SCAN', 'subject', '2025-02-01'), "
            "('other-type', 'tenant-two', 'other-request', 'other-policy', 'CHANGE_ANALYSIS', 'subject', '2025-03-01')"
        )
        connection.execute(attempts.insert(), [
            {"id": attempt_id, "work_item_id": work_id, "attempt_number": number,
             "worker_id": "worker", "policy_snapshot_id": "policy"}
            for attempt_id, work_id, number in [
                ("old-job-attempt", "older", 9), ("latest-attempt", "current", 2), ("first-attempt", "current", 1)
            ]
        ])

    statements = []

    @event.listens_for(engine, "before_cursor_execute")
    def count_lineage_queries(connection, cursor, statement, parameters, context, executemany):
        if statement.lstrip().upper().startswith("SELECT"):
            statements.append(statement)

    try:
        lineage = workflow_contracts.lineage_for_scan(
            "subject", prompt_template_version="bug/1", output_schema_version="findings/1", evidence={"x": 1}
        )
        assert lineage.tenant_id == "tenant-one"
        assert lineage.request_id == "request"
        assert lineage.work_item_id == "current"
        assert lineage.attempt_id == "latest-attempt"
        assert lineage.policy_snapshot_id == "policy"
        assert lineage.prompt_template_version == "bug/1"
        assert lineage.output_schema_version == "findings/1"
        assert lineage.evidence_digest == workflow_contracts.evidence_digest({"x": 1})
        assert len(statements) == 1

        without_attempt = workflow_contracts.lineage_for_change_analysis(
            "subject", prompt_template_version="review/1", output_schema_version=None, evidence={}
        )
        assert without_attempt.tenant_id == "tenant-two"
        assert without_attempt.work_item_id == "other-type"
        assert without_attempt.attempt_id is None

        missing_work = workflow_contracts.lineage_for_scan(
            "missing", prompt_template_version="bug/1", output_schema_version=None, evidence={}
        )
        assert missing_work.work_item_id is None
        assert missing_work.evidence_digest == workflow_contracts.evidence_digest({})
    finally:
        engine.dispose()


def test_workflow_lineage_retains_evidence_without_execution_schema(monkeypatch):
    engine = create_engine("sqlite://")
    monkeypatch.setattr(workflow_contracts, "SessionLocal", sessionmaker(bind=engine))
    try:
        lineage = workflow_contracts.lineage_for_scan(
            "subject", prompt_template_version="bug/1", output_schema_version="findings/1", evidence={"x": 1}
        )
        assert lineage.work_item_id is None
        assert lineage.prompt_template_version == "bug/1"
        assert lineage.output_schema_version == "findings/1"
        assert lineage.evidence_digest == workflow_contracts.evidence_digest({"x": 1})
    finally:
        engine.dispose()


def test_workflow_lineage_uses_bound_attempt_database(monkeypatch):
    from types import SimpleNamespace
    from app.execution.context import bind_claim, bind_execution_session_factory, reset_claim, reset_execution_session_factory

    engine = create_engine("sqlite://")
    factory = sessionmaker(bind=engine)
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TABLE execution_work_items (id TEXT PRIMARY KEY, tenant_id TEXT, "
            "request_id TEXT, policy_snapshot_id TEXT, resource_type TEXT, resource_id TEXT, created_at DATETIME)"
        )
        WorkAttemptModel.__table__.create(connection)
        connection.exec_driver_sql(
            "INSERT INTO execution_work_items VALUES "
            "('current', 'tenant-one', 'request', 'policy', 'SCAN', 'subject', '2025-02-01')"
        )

    def reject_default_session():
        raise AssertionError("Nested lineage must use the bound execution database")

    monkeypatch.setattr(workflow_contracts, "SessionLocal", reject_default_session)
    claim_token = bind_claim(SimpleNamespace())
    factory_token = bind_execution_session_factory(factory)
    try:
        lineage = workflow_contracts.lineage_for_scan(
            "subject", prompt_template_version="agent/1", output_schema_version=None, evidence={}
        )
        assert lineage.work_item_id == "current"
        assert lineage.tenant_id == "tenant-one"
    finally:
        reset_execution_session_factory(factory_token)
        reset_claim(claim_token)
        engine.dispose()
