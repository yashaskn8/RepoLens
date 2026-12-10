"""Tests for Phase 3.5K: Database Schema Correctness and Alembic Migrations Authority."""

import os
import importlib
import tempfile
from uuid import UUID, uuid4
import pytest
from alembic import command
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker

from app.models.change_analysis import ChangeAnalysisModel, ChangeImpactModel
from app.models.delivery import DeliveryModel
from app.models.finding import EvidenceModel, FindingModel
from app.models.patch import PatchModel
from app.models.scan import ScanModel
from app.models.workflow_event import WorkflowEventModel
from app.planning.schemas import FixPlan, FixScope, OrderedChangeStep
from app.schemas.enums import (
    ChangeAnalysisStatus,
    ChangeImpactType,
    ChangeRiskLevel,
    DeliveryStatus,
    FindingStatus,
    ImpactVerificationStatus,
    PatchStatus,
    ScanStatus,
    Severity,
    VerificationVerdict,
)
from app.schemas.workflow_event import WorkflowEventType



def _get_alembic_config(db_url: str) -> Config:
    """Create Alembic Config pointing to the backend's alembic.ini with custom test database URL."""
    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    ini_path = os.path.join(base_dir, "alembic.ini")
    cfg = Config(ini_path)
    cfg.set_main_option("sqlalchemy.url", db_url.replace("%", "%%"))
    cfg.set_main_option("script_location", os.path.join(base_dir, "alembic"))
    return cfg


def test_alembic_config_accepts_percent_encoded_database_url():
    db_url = "postgresql+psycopg://user:p%40ss@localhost/database"

    cfg = _get_alembic_config(db_url)

    assert cfg.get_main_option("sqlalchemy.url") == db_url


def test_patch_approval_digest_downgrade_demotes_new_approvals_before_drop():
    migration_path = os.path.join(
        os.path.dirname(__file__), "..", "alembic", "versions",
        "24b9e0a8c1d2_patch_approval_content_binding.py",
    )
    spec = importlib.util.spec_from_file_location("patch_approval_binding_migration", migration_path)
    assert spec is not None and spec.loader is not None
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    engine = create_engine("sqlite:///:memory:")
    try:
        with engine.begin() as connection:
            connection.execute(text(
                "CREATE TABLE patches (status TEXT, approved_by TEXT, approved_at TEXT, approval_digest TEXT)"
            ))
            connection.execute(text(
                "INSERT INTO patches(status, approved_by, approved_at, approval_digest) "
                "VALUES ('APPROVED', 'reviewer', '2026-10-07T00:00:00Z', 'a' || printf('%063d', 0))"
            ))
            with Operations.context(MigrationContext.configure(connection)):
                migration.downgrade()

            row = connection.execute(text(
                "SELECT status, approved_by, approved_at FROM patches"
            )).one()
            assert tuple(row) == ("NEEDS_REVIEW", None, None)
            assert "approval_digest" not in {column["name"] for column in inspect(connection).get_columns("patches")}
    finally:
        engine.dispose()


def test_alembic_upgrade_head_on_empty_db_creates_complete_schema():
    """Verify that 'alembic upgrade head' on a clean empty database creates all required tables,
    columns, foreign keys, and indexes matching the ORM models exactly.
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "test_migration.db")
        db_url = f"sqlite:///{db_path}"

        alembic_cfg = _get_alembic_config(db_url)

        # 1. Run Alembic upgrade to head
        command.upgrade(alembic_cfg, "head")

        # 2. Inspect created schema
        engine = create_engine(db_url)
        try:
            inspector = inspect(engine)

            table_names = set(inspector.get_table_names())
            from app.core.schema_readiness import required_application_tables

            assert required_application_tables().issubset(table_names), (
                "Empty-database migrations did not create every canonical ORM table: "
                f"{required_application_tables() - table_names}"
            )
            expected_tables = {
                "scans",
                "findings",
                "evidences",
                "patches",
                "workflow_events",
                "deliveries",
                "change_analyses",
                "change_impacts",
                "reports",
                "alembic_version",
            }
            assert expected_tables.issubset(table_names), f"Missing tables: {expected_tables - table_names}"

            # 3. Verify 'patches' table columns
            patch_cols = {col["name"]: col for col in inspector.get_columns("patches")}
            expected_patch_cols = {
                "id", "finding_id", "plan_id", "scan_id", "parent_patch_id", "revision_number", "thread_id", "status",
                "machine_verdict", "unified_diff", "files_modified", "explanation", "expected_behavior_change",
                "generated_tests_or_test_plan", "verification_report", "critic_report",
                "user_feedback", "approved_by", "approved_at", "approval_digest", "rejected_reason",
                "model_metadata", "created_at", "updated_at", "fix_plan_snapshot",
            }
            assert expected_patch_cols.issubset(set(patch_cols.keys())), f"Missing patch columns: {expected_patch_cols - set(patch_cols.keys())}"

            # 4. Verify 'findings' table columns
            finding_cols = {col["name"]: col for col in inspector.get_columns("findings")}
            expected_finding_cols = {
                "id", "scan_id", "title", "description", "severity", "status",
                "rule_id", "category", "mitigation_guidance", "verification_verdict",
                "verification_reason", "source_tool", "detector_id", "detector_kind",
                "model_metadata", "created_at", "updated_at",
            }
            assert expected_finding_cols.issubset(set(finding_cols.keys())), f"Missing finding columns: {expected_finding_cols - set(finding_cols.keys())}"

            # 5. Verify 'workflow_events' table columns
            event_cols = {col["name"]: col for col in inspector.get_columns("workflow_events")}
            expected_event_cols = {
                "id", "event_type", "scan_id", "change_analysis_id", "finding_id", "patch_id", "delivery_id", "thread_id", "commit_sha",
                "stage", "tool_name", "provider", "model_name", "message", "metadata_payload", "created_at",
            }
            assert expected_event_cols.issubset(set(event_cols.keys())), f"Missing event columns: {expected_event_cols - set(event_cols.keys())}"

            # 6. Verify 'deliveries' table columns
            delivery_cols = {col["name"]: col for col in inspector.get_columns("deliveries")}
            expected_delivery_cols = {
                "id", "scan_id", "finding_id", "patch_id", "provider", "repository_url",
                "repository_owner", "repository_name", "base_branch", "scanned_base_sha",
                "observed_base_sha", "head_branch", "head_sha", "pr_number", "pr_url",
                "status", "failure_code", "failure_message", "idempotency_key",
                "requested_by", "attempt_count", "last_attempt_at", "created_at",
                "updated_at", "completed_at",
            }
            assert expected_delivery_cols.issubset(set(delivery_cols.keys())), f"Missing delivery columns: {expected_delivery_cols - set(delivery_cols.keys())}"

            # 7. Verify 'change_analyses' table columns
            ca_cols = {col["name"]: col for col in inspector.get_columns("change_analyses")}
            expected_ca_cols = {
                "id", "repository_url", "repository_owner", "repository_name",
                "base_ref", "base_commit_sha", "head_ref", "head_commit_sha",
                "status", "changed_files_count", "changed_symbols_count", "impacted_symbols_count",
                "risk_level", "failure_code", "failure_message", "model_metadata",
                "created_at", "updated_at", "completed_at",
            }
            assert expected_ca_cols.issubset(set(ca_cols.keys())), f"Missing change_analyses columns: {expected_ca_cols - set(ca_cols.keys())}"

            # 8. Verify 'change_impacts' table columns
            ci_cols = {col["name"]: col for col in inspector.get_columns("change_impacts")}
            expected_ci_cols = {
                "id", "analysis_id", "impact_type", "severity", "title", "description",
                "source_file", "source_symbol", "affected_file", "affected_symbol",
                "evidence_payload", "confidence", "verification_status", "created_at",
            }
            assert expected_ci_cols.issubset(set(ci_cols.keys())), f"Missing change_impacts columns: {expected_ci_cols - set(ci_cols.keys())}"

            # 9. Verify 'workflow_events' foreign keys
            event_fks = inspector.get_foreign_keys("workflow_events")
            event_fk_targets = {fk["referred_table"] for fk in event_fks}
            assert "scans" in event_fk_targets
            assert "findings" in event_fk_targets
            assert "patches" in event_fk_targets
            assert "deliveries" in event_fk_targets
            assert "change_analyses" in event_fk_targets

            # 10. Verify 'change_impacts' foreign keys
            ci_fks = inspector.get_foreign_keys("change_impacts")
            ci_fk_targets = {fk["referred_table"] for fk in ci_fks}
            assert "change_analyses" in ci_fk_targets

            # Canonical report document/PDF IDs are the durable authority.
            report_cols = {col["name"]: col for col in inspector.get_columns("reports")}
            assert {"document_artifact_id", "pdf_artifact_id", "document_locator", "payload_locator"}.issubset(
                report_cols
            )
            assert report_cols["document_locator"]["nullable"] is True
            report_fk_targets = {fk["referred_table"] for fk in inspector.get_foreign_keys("reports")}
            assert "artifacts" in report_fk_targets

            # 11. Verify 'deliveries' foreign keys
            del_fks = inspector.get_foreign_keys("deliveries")
            del_fk_targets = {fk["referred_table"] for fk in del_fks}
            assert "scans" in del_fk_targets
            assert "findings" in del_fk_targets
            assert "patches" in del_fk_targets

            # 12. Verify 'deliveries' indexes
            del_indexes = {idx["name"] for idx in inspector.get_indexes("deliveries")}
            assert any("ix_deliveries_id" in idx for idx in del_indexes)
            assert any("ix_deliveries_scan_id" in idx for idx in del_indexes)
            assert any("ix_deliveries_finding_id" in idx for idx in del_indexes)
            assert any("ix_deliveries_patch_id" in idx for idx in del_indexes)
            assert any("ix_deliveries_status" in idx for idx in del_indexes)
            assert any("ix_deliveries_idempotency_key" in idx for idx in del_indexes)

            # 13. Verify 'change_analyses' and 'change_impacts' indexes
            ca_indexes = {idx["name"] for idx in inspector.get_indexes("change_analyses")}
            assert any("ix_change_analyses_id" in idx for idx in ca_indexes)
            assert any("ix_change_analyses_base_commit_sha" in idx for idx in ca_indexes)
            assert any("ix_change_analyses_head_commit_sha" in idx for idx in ca_indexes)
            assert any("ix_change_analyses_status" in idx for idx in ca_indexes)

            ci_indexes = {idx["name"] for idx in inspector.get_indexes("change_impacts")}
            assert any("ix_change_impacts_id" in idx for idx in ci_indexes)
            assert any("ix_change_impacts_analysis_id" in idx for idx in ci_indexes)
            assert any("ix_change_impacts_impact_type" in idx for idx in ci_indexes)


            # 10. Verify ORM read/write compatibility against migrated database
            SessionLocal = sessionmaker(bind=engine)
            db = SessionLocal()

            scan = ScanModel(
                id=str(uuid4()),
                repository_url="https://github.com/fastapi/fastapi",
                status=ScanStatus.COMPLETED.value,
                commit_hash="abcdef1234567890abcdef1234567890abcdef12",
            )
            db.add(scan)

            finding = FindingModel(
                id=str(uuid4()),
                scan_id=scan.id,
                title="Insecure cookie",
                description="Missing flags",
                severity=Severity.HIGH.value,
                status=FindingStatus.OPEN.value,
                verification_verdict=VerificationVerdict.CONFIRMED.value,
                source_tool="semgrep",
                detector_id="python.cookie.missing-httponly",
                detector_kind="static_scanner",
            )
            db.add(finding)

            evidence = EvidenceModel(
                id=str(uuid4()),
                finding_id=finding.id,
                file_path="app/auth.py",
                start_line=1,
                end_line=2,
                code_snippet="set_cookie()",
            )
            db.add(evidence)

            plan_id = uuid4()
            fix_plan = FixPlan(
                id=plan_id,
                finding_id=UUID(finding.id),
                root_cause="Insecure cookie flags",
                objective="Add Secure and HttpOnly flags",
                files_expected_to_change=["app/auth.py"],
                symbols_expected_to_change=[],
                ordered_changes=[
                    OrderedChangeStep(step_number=1, target_file="app/auth.py", description="Add flags", rationale="Security")
                ],
                validation_plan=["pytest"],
                estimated_scope=FixScope.FILE,
            )

            patch = PatchModel(
                id=str(uuid4()),
                finding_id=finding.id,
                plan_id=str(plan_id),
                fix_plan_snapshot=fix_plan.model_dump(mode="json"),
                scan_id=scan.id,
                thread_id=f"remediation-{uuid4()}",
                status=PatchStatus.APPROVED.value,
                machine_verdict="PASSED",
                unified_diff="--- a/auth.py\n+++ b/auth.py\n",
                files_modified=["app/auth.py"],
                explanation="Hardened cookie",
                expected_behavior_change="Flags added",
                verification_report={"status": "PASSED"},
                revision_number=0,
            )
            db.add(patch)

            delivery = DeliveryModel(
                id=str(uuid4()),
                scan_id=scan.id,
                finding_id=finding.id,
                patch_id=patch.id,
                provider="github",
                repository_url="https://github.com/fastapi/fastapi",
                repository_owner="fastapi",
                repository_name="fastapi",
                base_branch="main",
                scanned_base_sha="abcdef1234567890abcdef1234567890abcdef12",
                observed_base_sha="abcdef1234567890abcdef1234567890abcdef12",
                head_branch="repolens/fix-abc-123",
                head_sha="1234567890abcdef1234567890abcdef12345678",
                pr_number=42,
                pr_url="https://github.com/fastapi/fastapi/pull/42",
                status=DeliveryStatus.PR_CREATED.value,
                idempotency_key="key-12345",
                requested_by="security-team",
            )
            db.add(delivery)
            db.commit()

            # Read back and verify relationships and FixPlan JSON round-trip
            persisted_delivery = db.query(DeliveryModel).filter(DeliveryModel.id == delivery.id).first()
            assert persisted_delivery is not None
            assert persisted_delivery.pr_number == 42
            assert persisted_delivery.status == DeliveryStatus.PR_CREATED.value
            assert persisted_delivery.patch.status == PatchStatus.APPROVED.value
            assert persisted_delivery.patch.fix_plan_snapshot is not None
            round_trip_plan = FixPlan.model_validate(persisted_delivery.patch.fix_plan_snapshot)
            assert str(round_trip_plan.id) == persisted_delivery.patch.plan_id
            assert str(round_trip_plan.finding_id) == persisted_delivery.patch.finding_id
            assert persisted_delivery.finding.title == "Insecure cookie"
            assert persisted_delivery.scan.repository_url == "https://github.com/fastapi/fastapi"

            db.close()
        finally:
            engine.dispose()


def test_report_artifact_migration_fails_legacy_ready_rows_closed(tmp_path):
    """Old local-only READY rows become explicitly unavailable after canonicalization."""
    db_path = tmp_path / "legacy_ready_report.db"
    db_url = f"sqlite:///{db_path}"
    config = _get_alembic_config(db_url)
    command.upgrade(config, "20c1d4a7f922")

    owner_id, scan_id, report_id = (str(uuid4()) for _ in range(3))
    now = "2026-09-26 00:00:00"
    engine = create_engine(db_url)
    try:
        with engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO users (id,email,password_hash,role,is_active,failed_login_attempts,created_at,updated_at) "
                    "VALUES (:id,:email,'not-a-login-hash','USER',1,0,:now,:now)"
                ),
                {"id": owner_id, "email": f"legacy-{owner_id}@example.test", "now": now},
            )
            connection.execute(
                text(
                    "INSERT INTO scans (id,owner_user_id,repository_url,status,created_at) "
                    "VALUES (:id,:owner,'https://example.test/repo','COMPLETED',:now)"
                ),
                {"id": scan_id, "owner": owner_id, "now": now},
            )
            connection.execute(
                text(
                    "INSERT INTO reports (id,owner_user_id,scan_id,kind,status,input_digest,evidence_digest,coverage_digest,"
                    "document_digest,document_locator,pdf_digest,payload_locator,payload_size_bytes,page_count,repository_url,"
                    "report_schema_version,renderer_version,analysis_policy_version,application_version,finding_ids,artifact_lineage,"
                    "attempt_count,retryable,requested_at,generated_at,updated_at) VALUES "
                    "(:id,:owner,:scan,'SCAN_SECURITY','READY',:input,:evidence,:coverage,:document,'documents/legacy.json',"
                    ":pdf,'pdf/legacy.pdf',64,1,'https://example.test/repo','1.0','renderer-1','policy-1','1.0.1','[]','[]',"
                    "1,1,:now,:now,:now)"
                ),
                {
                    "id": report_id,
                    "owner": owner_id,
                    "scan": scan_id,
                    "input": "1" * 64,
                    "evidence": "2" * 64,
                    "coverage": "3" * 64,
                    "document": "4" * 64,
                    "pdf": "5" * 64,
                    "now": now,
                },
            )

        command.upgrade(config, "head")
        with engine.connect() as connection:
            row = connection.execute(
                text("SELECT status, retryable, failure_code, document_locator, payload_locator, pdf_artifact_id FROM reports WHERE id=:id"),
                {"id": report_id},
            ).one()
        assert row.status == "FAILED"
        assert row.retryable in (False, 0)
        assert row.failure_code == "LEGACY_ARTIFACT_NOT_CANONICALIZED"
        assert row.document_locator == "documents/legacy.json"
        assert row.payload_locator == "pdf/legacy.pdf"
        assert row.pdf_artifact_id is None
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    "intent_statuses",
    [
        ("PENDING",),
        ("RETRYABLE_FAILURE",),
        ("REGISTERED", "CLEANED", "PENDING"),
        ("REGISTERED", "CLEANED", "RETRYABLE_FAILURE"),
    ],
    ids=["pending", "retryable-failure", "terminal-plus-pending", "terminal-plus-retryable-failure"],
)
def test_publication_intent_migration_refuses_downgrade_with_unresolved_intents(
    tmp_path,
    intent_statuses,
):
    """Rollback must not erase the only recovery record for a possible orphan."""
    case_name = "-".join(status.lower() for status in intent_statuses)
    db_path = tmp_path / f"unresolved-{case_name}.db"
    db_url = f"sqlite:///{db_path}"
    config = _get_alembic_config(db_url)
    command.upgrade(config, "head")
    engine = create_engine(db_url)
    try:
        with engine.begin() as connection:
            for index, intent_status in enumerate(intent_statuses):
                connection.execute(
                    text(
                        "INSERT INTO artifact_publication_intents "
                        "(artifact_id,tenant_id,payload_locator,content_digest,payload_size_bytes,"
                        "media_type,artifact_type,status,created_at) "
                        "VALUES (:id,'tenant-test','local/test',:digest,4,'application/pdf','PDF_REPORT',:status,:now)"
                    ),
                    {
                        "id": f"intent-{index}-{intent_status.lower()}",
                        "digest": "a" * 64,
                        "status": intent_status,
                        "now": "2026-09-26 00:00:00",
                    },
                )

        with pytest.raises(RuntimeError, match="unresolved artifact publication intents"):
            command.downgrade(config, "21d8a4f36c10")

        with engine.connect() as connection:
            revision = connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            retained_statuses = tuple(
                connection.execute(
                    text("SELECT status FROM artifact_publication_intents ORDER BY artifact_id")
                ).scalars()
            )
        assert revision == "22a746f1b809"
        assert retained_statuses == intent_statuses

        # Terminal intents no longer represent an outstanding cleanup/recovery
        # obligation and therefore do not block a controlled schema rollback.
        with engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE artifact_publication_intents "
                    "SET status='CLEANED', resolved_at=:now"
                ),
                {"now": "2026-09-26 00:01:00"},
            )
        command.downgrade(config, "21d8a4f36c10")
        command.upgrade(config, "head")
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    "intent_statuses",
    [
        ("REGISTERED",),
        ("CLEANED",),
        ("REGISTERED", "CLEANED"),
        (),
    ],
    ids=["registered", "cleaned", "terminal-mix", "empty-table"],
)
def test_publication_intent_migration_allows_downgrade_without_unresolved_intents(
    tmp_path,
    intent_statuses,
):
    """Terminal or absent intents do not represent pending recovery work."""
    case_name = "-".join(status.lower() for status in intent_statuses) or "empty"
    db_path = tmp_path / f"terminal-{case_name}.db"
    db_url = f"sqlite:///{db_path}"
    config = _get_alembic_config(db_url)
    command.upgrade(config, "head")
    engine = create_engine(db_url)
    try:
        with engine.begin() as connection:
            for index, intent_status in enumerate(intent_statuses):
                connection.execute(
                    text(
                        "INSERT INTO artifact_publication_intents "
                        "(artifact_id,tenant_id,payload_locator,content_digest,payload_size_bytes,"
                        "media_type,artifact_type,status,created_at) "
                        "VALUES (:id,'tenant-test','local/test',:digest,4,'application/pdf','PDF_REPORT',:status,:now)"
                    ),
                    {
                        "id": f"intent-{index}-{intent_status.lower()}",
                        "digest": "a" * 64,
                        "status": intent_status,
                        "now": "2026-09-26 00:00:00",
                    },
                )

        command.downgrade(config, "21d8a4f36c10")
        with engine.connect() as connection:
            revision = connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            tables = inspect(connection).get_table_names()
        assert revision == "21d8a4f36c10"
        assert "artifact_publication_intents" not in tables

        command.upgrade(config, "head")
        with engine.connect() as connection:
            revision = connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            assert "artifact_publication_intents" in inspect(connection).get_table_names()
            assert "repository_chats" in inspect(connection).get_table_names()
        assert revision == "26d935a83810"
    finally:
        engine.dispose()


def test_alembic_migration_upgrade_downgrade_reupgrade_cycle():
    """Verify upgrade -> downgrade revisions -> upgrade again works cleanly without errors."""
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "test_cycle.db")
        db_url = f"sqlite:///{db_path}"

        alembic_cfg = _get_alembic_config(db_url)
        engine = create_engine(db_url)

        try:
            # 1. Upgrade to head (008_change_analysis_domain)
            command.upgrade(alembic_cfg, "head")
            inspector = inspect(engine)
            assert "change_analyses" in inspector.get_table_names()
            assert "change_impacts" in inspector.get_table_names()
            assert "deliveries" in inspector.get_table_names()
            assert "workflow_events" in inspector.get_table_names()
            assert "patches" in inspector.get_table_names()
            assert "findings" in inspector.get_table_names()
            event_cols_head = {col["name"] for col in inspector.get_columns("workflow_events")}
            assert "change_analysis_id" in event_cols_head

            # 2. Downgrade one revision (008 -> 007: drop change_analyses, change_impacts, change_analysis_id)
            command.downgrade(alembic_cfg, "007_patch_fix_plan_snapshot")
            inspector = inspect(engine)
            assert "change_analyses" not in inspector.get_table_names()
            assert "change_impacts" not in inspector.get_table_names()
            event_cols_007 = {col["name"] for col in inspector.get_columns("workflow_events")}
            assert "change_analysis_id" not in event_cols_007
            patch_cols_007 = {col["name"] for col in inspector.get_columns("patches")}
            assert "fix_plan_snapshot" in patch_cols_007

            # 3. Re-upgrade 007 -> 008 (idempotent re-add)
            command.upgrade(alembic_cfg, "008_change_analysis_domain")
            inspector = inspect(engine)
            assert "change_analyses" in inspector.get_table_names()
            assert "change_impacts" in inspector.get_table_names()
            event_cols_008 = {col["name"] for col in inspector.get_columns("workflow_events")}
            assert "change_analysis_id" in event_cols_008

            # 4. Downgrade two revisions (008 -> 006: drop fix_plan_snapshot)
            command.downgrade(alembic_cfg, "006_deliveries_table")
            inspector = inspect(engine)
            patch_cols_006 = {col["name"] for col in inspector.get_columns("patches")}
            assert "fix_plan_snapshot" not in patch_cols_006
            assert "deliveries" in inspector.get_table_names()

            # 5. Re-upgrade 006 -> 007
            command.upgrade(alembic_cfg, "007_patch_fix_plan_snapshot")
            inspector = inspect(engine)
            patch_cols_007 = {col["name"] for col in inspector.get_columns("patches")}
            assert "fix_plan_snapshot" in patch_cols_007

            # 4. Downgrade to 005_workflow_events_table
            command.downgrade(alembic_cfg, "005_workflow_events_table")
            inspector = inspect(engine)
            assert "deliveries" not in inspector.get_table_names()
            assert "workflow_events" in inspector.get_table_names()
            event_cols_005 = {col["name"] for col in inspector.get_columns("workflow_events")}
            assert "delivery_id" not in event_cols_005

            # 5. Downgrade to 004_patch_machine_verdict
            command.downgrade(alembic_cfg, "004_patch_machine_verdict")
            inspector = inspect(engine)
            assert "workflow_events" not in inspector.get_table_names()
            assert "patches" in inspector.get_table_names()
            patch_cols_004 = {col["name"] for col in inspector.get_columns("patches")}
            assert "machine_verdict" in patch_cols_004

            # 6. Downgrade to 003_phase36_durability_and_provenance
            command.downgrade(alembic_cfg, "003_phase36_durability_and_provenance")
            inspector = inspect(engine)
            patch_cols_003 = {col["name"] for col in inspector.get_columns("patches")}
            assert "machine_verdict" not in patch_cols_003
            assert "parent_patch_id" in patch_cols_003

            # 7. Downgrade to 002_patches_table
            command.downgrade(alembic_cfg, "002_patches_table")
            inspector = inspect(engine)
            patch_cols_002 = {col["name"] for col in inspector.get_columns("patches")}
            assert "parent_patch_id" not in patch_cols_002

            # 8. Downgrade to 001_initial_schema
            command.downgrade(alembic_cfg, "001_initial_schema")
            inspector = inspect(engine)
            assert "patches" not in inspector.get_table_names()
            assert "findings" in inspector.get_table_names()
            assert "scans" in inspector.get_table_names()

            # 9. Downgrade all the way to base
            command.downgrade(alembic_cfg, "base")
            inspector = inspect(engine)
            user_tables = [t for t in inspector.get_table_names() if t != "alembic_version"]
            assert len(user_tables) == 0, f"Expected zero user tables after downgrade to base, got {user_tables}"

            # 10. Re-upgrade all the way to head
            command.upgrade(alembic_cfg, "head")
            inspector = inspect(engine)
            assert {"scans", "findings", "evidences", "patches", "workflow_events", "deliveries"}.issubset(set(inspector.get_table_names()))
            patch_cols_final = {col["name"] for col in inspector.get_columns("patches")}
            assert "fix_plan_snapshot" in patch_cols_final
        finally:
            engine.dispose()


@pytest.mark.asyncio
async def test_production_startup_does_not_mutate_schema_silently():
    """Verify that application lifespan startup does NOT execute Base.metadata.create_all() silently."""
    from app.main import app, lifespan

    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "unmigrated.db")
        db_url = f"sqlite:///{db_path}"

        raw_engine = create_engine(db_url)
        try:
            inspector_before = inspect(raw_engine)
            assert len(inspector_before.get_table_names()) == 0

            # Execute lifespan
            async with lifespan(app):
                pass

            inspector_after = inspect(raw_engine)
            # Verify startup did NOT create tables silently in production
            assert len(inspector_after.get_table_names()) == 0
        finally:
            raw_engine.dispose()


def test_alembic_007_fix_plan_snapshot_orm_read_write():
    """Verify that migration 007 fix_plan_snapshot column supports ORM JSON read/write correctly."""
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "test_007.db")
        db_url = f"sqlite:///{db_path}"

        alembic_cfg = _get_alembic_config(db_url)
        command.upgrade(alembic_cfg, "head")

        engine = create_engine(db_url)
        try:
            SessionLocal = sessionmaker(bind=engine)
            db = SessionLocal()

            scan = ScanModel(
                id=str(uuid4()),
                repository_url="https://github.com/test-org/test-repo",
                status=ScanStatus.COMPLETED.value,
                commit_hash="aabbccdd" * 5,
            )
            db.add(scan)

            finding = FindingModel(
                id=str(uuid4()),
                scan_id=scan.id,
                title="Test finding for 007",
                description="Validates fix_plan_snapshot column",
                severity=Severity.MEDIUM.value,
                status=FindingStatus.OPEN.value,
                verification_verdict="CONFIRMED",
            )
            db.add(finding)

            plan_id = uuid4()
            fix_plan = FixPlan(
                id=plan_id,
                finding_id=UUID(finding.id),
                root_cause="Test root cause",
                objective="Test objective",
                files_expected_to_change=["app/main.py"],
                symbols_expected_to_change=[],
                ordered_changes=[
                    OrderedChangeStep(step_number=1, target_file="app/main.py", description="Fix", rationale="Reason")
                ],
                validation_plan=["Check fix"],
                estimated_scope=FixScope.FILE,
            )
            snapshot_data = fix_plan.model_dump(mode="json")

            # 1. Write patch WITH fix_plan_snapshot
            patch_with = PatchModel(
                id=str(uuid4()),
                finding_id=finding.id,
                plan_id=str(plan_id),
                fix_plan_snapshot=snapshot_data,
                scan_id=scan.id,
                thread_id=f"remediation-{uuid4()}",
                status=PatchStatus.VERIFIED.value,
                machine_verdict="PASSED",
                unified_diff="--- a/app/main.py\n+++ b/app/main.py\n",
                files_modified=["app/main.py"],
                explanation="Test patch",
                expected_behavior_change="Fixed",
            )
            db.add(patch_with)

            # 2. Write patch WITHOUT fix_plan_snapshot (nullable)
            patch_without = PatchModel(
                id=str(uuid4()),
                finding_id=finding.id,
                scan_id=scan.id,
                thread_id=f"remediation-{uuid4()}",
                status=PatchStatus.DRAFT.value,
                machine_verdict="NEEDS_REVIEW",
                unified_diff="--- a/app/main.py\n+++ b/app/main.py\n",
                files_modified=["app/main.py"],
                explanation="Draft patch",
                expected_behavior_change="None",
            )
            db.add(patch_without)
            db.commit()

            # 3. Read back and verify
            loaded_with = db.query(PatchModel).filter(PatchModel.id == patch_with.id).first()
            assert loaded_with is not None
            assert loaded_with.fix_plan_snapshot is not None
            round_trip = FixPlan.model_validate(loaded_with.fix_plan_snapshot)
            assert str(round_trip.id) == loaded_with.plan_id
            assert str(round_trip.finding_id) == loaded_with.finding_id
            assert round_trip.root_cause == "Test root cause"
            assert round_trip.files_expected_to_change == ["app/main.py"]
            assert loaded_with.plan_id == str(plan_id)

            loaded_without = db.query(PatchModel).filter(PatchModel.id == patch_without.id).first()
            assert loaded_without is not None
            assert loaded_without.fix_plan_snapshot is None
            assert loaded_without.plan_id is None

            db.close()
        finally:
            engine.dispose()


def test_alembic_008_change_analysis_domain_orm_read_write():
    """Verify that migration 008 creates change_analyses and change_impacts tables,
    and supports ORM read/write of ChangeAnalysisModel, ChangeImpactModel, and WorkflowEventModel.change_analysis_id.
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "test_008.db")
        db_url = f"sqlite:///{db_path}"

        alembic_cfg = _get_alembic_config(db_url)
        command.upgrade(alembic_cfg, "head")

        engine = create_engine(db_url)
        try:
            SessionLocal = sessionmaker(bind=engine)
            db = SessionLocal()

            analysis_id = str(uuid4())
            base_sha = "1111111111111111111111111111111111111111"
            head_sha = "2222222222222222222222222222222222222222"

            # 1. Create ChangeAnalysisModel
            analysis = ChangeAnalysisModel(
                id=analysis_id,
                repository_url="https://github.com/test-org/test-repo",
                repository_owner="test-org",
                repository_name="test-repo",
                base_ref="main",
                base_commit_sha=base_sha,
                head_ref="feature/branch",
                head_commit_sha=head_sha,
                status=ChangeAnalysisStatus.COMPLETED.value,
                changed_files_count=3,
                changed_symbols_count=6,
                impacted_symbols_count=14,
                risk_level=ChangeRiskLevel.HIGH.value,
                model_metadata={"analyzer": "repolens-v6", "duration_ms": 420},
            )
            db.add(analysis)

            # 2. Create ChangeImpactModel with structured evidence_payload
            impact_id = str(uuid4())
            evidence = {
                "file_path": "app/auth.py",
                "symbol_name": "verify_token",
                "base_line_range": [10, 25],
                "head_line_range": [10, 35],
                "edge_type": "CALLS",
                "caller_file": "app/main.py",
                "caller_symbol": "login_route",
                "breaking": True,
            }
            impact = ChangeImpactModel(
                id=impact_id,
                analysis_id=analysis_id,
                impact_type=ChangeImpactType.API_CONTRACT_CHANGE.value,
                severity=Severity.HIGH.value,
                title="Signature change on verify_token",
                description="Added required parameter 'issuer'",
                source_file="app/auth.py",
                source_symbol="verify_token",
                affected_file="app/main.py",
                affected_symbol="login_route",
                evidence_payload=evidence,
                confidence=1.0,
                verification_status=ImpactVerificationStatus.FACT.value,
            )
            db.add(impact)

            # 3. Create WorkflowEventModel with change_analysis_id and NULL scan_id
            event = WorkflowEventModel(
                event_type=WorkflowEventType.CHANGE_ANALYSIS_COMPLETED.value,
                scan_id=None,
                change_analysis_id=analysis_id,
                stage="analysis",
                message="Analysis completed successfully",
                metadata_payload={"risk_level": "HIGH", "impacts_count": 1},
            )
            db.add(event)
            db.commit()

            # 4. Read back and verify
            loaded_analysis = db.query(ChangeAnalysisModel).filter(ChangeAnalysisModel.id == analysis_id).first()
            assert loaded_analysis is not None
            assert loaded_analysis.repository_owner == "test-org"
            assert loaded_analysis.base_commit_sha == base_sha
            assert loaded_analysis.head_commit_sha == head_sha
            assert loaded_analysis.changed_files_count == 3
            assert loaded_analysis.risk_level == "HIGH"
            assert loaded_analysis.model_metadata["analyzer"] == "repolens-v6"

            assert len(loaded_analysis.impacts) == 1
            loaded_impact = loaded_analysis.impacts[0]
            assert loaded_impact.id == impact_id
            assert loaded_impact.impact_type == ChangeImpactType.API_CONTRACT_CHANGE.value
            assert loaded_impact.evidence_payload["breaking"] is True
            assert loaded_impact.verification_status == "FACT"

            assert len(loaded_analysis.events) == 1
            loaded_event = loaded_analysis.events[0]
            assert loaded_event.event_type == WorkflowEventType.CHANGE_ANALYSIS_COMPLETED.value
            assert loaded_event.change_analysis_id == analysis_id
            assert loaded_event.scan_id is None

            # 5. Verify cascade deletion of impacts and SET NULL on events
            db.delete(loaded_analysis)
            db.commit()

            assert db.query(ChangeImpactModel).filter(ChangeImpactModel.id == impact_id).first() is None
            persisted_event = db.query(WorkflowEventModel).filter(WorkflowEventModel.id == loaded_event.id).first()
            assert persisted_event is not None
            assert persisted_event.change_analysis_id is None

            db.close()
        finally:
            engine.dispose()


def test_a2a_tasks_migration_upgrade_downgrade_cycle():
    """Verify reversible 25c8f1a2b3c4 migration creates and removes a2a_tasks cleanly."""
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "test_a2a_migration.db")
        db_url = f"sqlite:///{db_path}"
        alembic_cfg = _get_alembic_config(db_url)
        engine = create_engine(db_url)
        try:
            command.upgrade(alembic_cfg, "head")
            inspector = inspect(engine)
            assert "a2a_tasks" in inspector.get_table_names()
            cols = {c["name"] for c in inspector.get_columns("a2a_tasks")}
            assert {"id", "tenant_id", "context_id", "skill_id", "state", "work_item_id", "task_payload_json"}.issubset(cols)
            idx_names = {i["name"] for i in inspector.get_indexes("a2a_tasks")}
            assert "ix_a2a_tasks_tenant_context_updated" in idx_names
            assert "ix_a2a_tasks_tenant_state_updated" in idx_names

            command.downgrade(alembic_cfg, "24b9e0a8c1d2")
            assert "a2a_tasks" not in inspect(engine).get_table_names()

            command.upgrade(alembic_cfg, "25c8f1a2b3c4")
            assert "a2a_tasks" in inspect(engine).get_table_names()
        finally:
            engine.dispose()
