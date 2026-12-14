"""Tests for Phase 3B: Root-Cause Fix Planner and Adversarial Plan Validation."""

import json
from unittest.mock import AsyncMock, patch
from uuid import uuid4
import pytest

from app.analysis.store import EvidenceStore
from app.context.engine import ContextEngine
from app.context.schemas import ContextBundle
from app.graph.repository_graph import RepositoryGraph
from app.ingestion.schemas import FileEntry, RepositoryManifest
from app.llm.types import (
    LLMProvider,
    LLMResponse,
    ModelExecutionMetadata,
    TaskPolicy,
)
from app.planning.agent import FixPlannerAgent
from app.planning.schemas import (
    FixPlan,
    FixScope,
    OrderedChangeStep,
    PlanValidationStatus,
)
from app.planning.service import FixPlanningService
from app.planning.validator import validate_fix_plan
from app.research.schemas import ResearchEvidence, ResearchResult, SourceTier
from app.schemas.enums import FindingStatus, Severity, VerificationVerdict
from app.schemas.evidence import Evidence
from app.schemas.finding import Finding


pytestmark = pytest.mark.usefixtures("isolated_finding_lineage")


# =========================================================================
# 1. Adversarial Plan Validation Tests
# =========================================================================

def test_fix_planner_rejects_invented_files():
    """Verify planner rejects plans that reference files not present in the repository."""
    manifest = RepositoryManifest(
        repository_url="https://github.com/org/repo.git",
        commit_hash="1234567890ab",
        total_files=1,
        total_size_bytes=100,
        languages={"python": 1},
        frameworks=[],
        files=[FileEntry(path="app/real_file.py", language="python", size_bytes=100, lines_count=10, symbols=[])],
    )

    finding = Finding(
        id=uuid4(),
        scan_id=uuid4(),
        title="SQL Injection",
        description="SQL injection in query",
        severity=Severity.HIGH,
        verification_verdict=VerificationVerdict.CONFIRMED,
        evidences=[Evidence(file_path="app/real_file.py", start_line=5, end_line=6)],
    )

    # Adversarial Plan targeting invented file
    plan = FixPlan(
        finding_id=finding.id,
        root_cause="Unsanitized user input",
        objective="Sanitize query",
        files_expected_to_change=["app/invented_file.py"],
        ordered_changes=[
            OrderedChangeStep(
                step_number=1,
                target_file="app/invented_file.py",
                description="Modify invented file",
                rationale="Required change",
            )
        ],
        validation_plan=["pytest tests/"],
    )

    report = validate_fix_plan(plan=plan, finding=finding, manifest=manifest)

    assert not report.is_valid
    assert report.status == PlanValidationStatus.REJECTED
    assert any("invented file" in r for r in report.rejection_reasons)


def test_fix_planner_strict_eligibility_validation():
    """Verify validator permits CONFIRMED findings and rejects POSSIBLE, REJECTED, and missing verdicts."""
    def _create_finding(verdict):
        return Finding(
            id=uuid4(),
            scan_id=uuid4(),
            title="Test Finding",
            description="Test Description",
            severity=Severity.HIGH,
            verification_verdict=verdict,
            evidences=[Evidence(file_path="app/main.py", start_line=1, end_line=5)],
        )

    manifest = RepositoryManifest(
        repository_url="https://github.com/fastapi/fastapi",
        commit_hash="1234567890abcdef",
        files=[FileEntry(path="app/main.py", size_bytes=100)],
    )

    def _create_plan(finding_id):
        return FixPlan(
            finding_id=finding_id,
            root_cause="Root cause",
            objective="Fix",
            files_expected_to_change=["app/main.py"],
            ordered_changes=[
                OrderedChangeStep(
                    step_number=1,
                    target_file="app/main.py",
                    description="Fix step",
                    rationale="Fix rationale",
                )
            ],
            validation_plan=["pytest"],
        )

    # 1. CONFIRMED -> allowed
    f_confirmed = _create_finding(VerificationVerdict.CONFIRMED)
    report_confirmed = validate_fix_plan(plan=_create_plan(f_confirmed.id), finding=f_confirmed, manifest=manifest)
    assert report_confirmed.is_valid
    assert report_confirmed.status == PlanValidationStatus.VALID

    # 2. POSSIBLE -> rejected
    f_possible = _create_finding(VerificationVerdict.POSSIBLE)
    report_possible = validate_fix_plan(plan=_create_plan(f_possible.id), finding=f_possible, manifest=manifest)
    assert not report_possible.is_valid
    assert report_possible.status == PlanValidationStatus.REJECTED
    assert any("not eligible for remediation planning" in r for r in report_possible.rejection_reasons)
    assert any("POSSIBLE" in r for r in report_possible.rejection_reasons)

    # 3. REJECTED -> rejected
    f_rejected = _create_finding(VerificationVerdict.REJECTED)
    report_rejected = validate_fix_plan(plan=_create_plan(f_rejected.id), finding=f_rejected, manifest=manifest)
    assert not report_rejected.is_valid
    assert report_rejected.status == PlanValidationStatus.REJECTED
    assert any("not eligible for remediation planning" in r for r in report_rejected.rejection_reasons)
    assert any("REJECTED" in r for r in report_rejected.rejection_reasons)

    # 4. missing verdict -> rejected
    f_missing = _create_finding(None)
    report_missing = validate_fix_plan(plan=_create_plan(f_missing.id), finding=f_missing, manifest=manifest)
    assert not report_missing.is_valid
    assert report_missing.status == PlanValidationStatus.REJECTED
    assert any("not eligible for remediation planning" in r for r in report_missing.rejection_reasons)
    assert any("NONE" in r for r in report_missing.rejection_reasons)


def test_fix_planner_rejects_alias_workarounds():
    """Verify planner rejects solutions that propose adding alias routes to hide contract mismatches."""
    finding = Finding(
        id=uuid4(),
        scan_id=uuid4(),
        title="Route Mismatch on Orders Endpoint",
        description="Frontend calls /submit but backend defines /checkout",
        severity=Severity.HIGH,
        verification_verdict=VerificationVerdict.CONFIRMED,
        evidences=[Evidence(file_path="app/routes.py", start_line=10, end_line=15)],
    )

    # Adversarial Plan proposing forbidden alias workaround
    plan = FixPlan(
        finding_id=finding.id,
        root_cause="Endpoint name mismatch between frontend and backend",
        objective="Add alias route to hide contract mismatch without updating frontend call",
        files_expected_to_change=["app/routes.py"],
        ordered_changes=[
            OrderedChangeStep(
                step_number=1,
                target_file="app/routes.py",
                description="Add alias route /submit that forwards internally to /checkout",
                rationale="Quick fix without touching frontend client",
            )
        ],
        validation_plan=["Test endpoint alias"],
    )

    report = validate_fix_plan(plan=plan, finding=finding)

    assert not report.is_valid
    assert report.status == PlanValidationStatus.REJECTED
    assert any("alias workaround" in r for r in report.rejection_reasons)


def test_fix_planner_rejects_raw_code_generation_in_plan():
    """Verify planner rejects change steps that contain raw code blocks instead of structured instructions."""
    finding = Finding(
        id=uuid4(),
        scan_id=uuid4(),
        title="Zero Division Bug",
        description="Unhandled division",
        severity=Severity.MEDIUM,
        verification_verdict=VerificationVerdict.CONFIRMED,
        evidences=[Evidence(file_path="app/calc.py", start_line=2, end_line=4)],
    )

    plan = FixPlan(
        finding_id=finding.id,
        root_cause="No zero check",
        objective="Add zero check",
        files_expected_to_change=["app/calc.py"],
        ordered_changes=[
            OrderedChangeStep(
                step_number=1,
                target_file="app/calc.py",
                description="```python\ndef calculate(a, b):\n    if b == 0:\n        return 0\n    return a / b\n```",
                rationale="Replace code directly",
            )
        ],
        validation_plan=["pytest"],
    )

    report = validate_fix_plan(plan=plan, finding=finding)

    assert not report.is_valid
    assert report.status == PlanValidationStatus.REJECTED
    assert any("raw code blocks" in r for r in report.rejection_reasons)


# =========================================================================
# 2. FixPlannerAgent & Service Execution Tests
# =========================================================================

@pytest.mark.asyncio
async def test_fix_planner_agent_successful_plan_generation():
    """Verify FixPlannerAgent invokes router and produces valid FixPlan."""
    finding = Finding(
        id=uuid4(),
        scan_id=uuid4(),
        title="Unsanitized SQL Query with Formatted String",
        description="Formatted string in SQL execution allows SQL injection.",
        severity=Severity.HIGH,
        verification_verdict=VerificationVerdict.CONFIRMED,
        evidences=[
            Evidence(
                file_path="app/db/query.py",
                start_line=8,
                end_line=9,
                code_snippet="query = f\"SELECT * FROM accounts WHERE user_id = '{user_id}'\"",
            )
        ],
    )

    context_bundle = ContextBundle(
        scan_id="scan-123",
        query="SQL injection execute_user_query",
        analysis_intent="fix_planning",
        relevant_chunks=[],
    )

    manifest = RepositoryManifest(
        repository_url="https://github.com/org/repo.git",
        commit_hash="abcdef",
        total_files=1,
        total_size_bytes=200,
        languages={"python": 1},
        frameworks=[],
        files=[FileEntry(path="app/db/query.py", language="python", size_bytes=200, lines_count=20, symbols=[])],
    )

    mock_plan_json = """{
        "root_cause": "Direct string interpolation of untrusted user_id parameter into SQLite query statement.",
        "objective": "Replace format-string SQL query with parameterized placeholder syntax.",
        "files_expected_to_change": ["app/db/query.py"],
        "symbols_expected_to_change": ["execute_user_query"],
        "ordered_changes": [
            {
                "step_number": 1,
                "target_file": "app/db/query.py",
                "target_symbol": "execute_user_query",
                "description": "Refactor cursor.execute to use parameterized query with tuple parameters instead of formatted string",
                "rationale": "Ensures database driver safely escapes input, eliminating SQL injection vulnerability"
            }
        ],
        "interfaces_affected": ["execute_user_query signature remains unchanged"],
        "migration_config_impact": null,
        "regression_risks": ["Tuple parameter type mismatch if user_id is not a string/primitive"],
        "validation_plan": ["Run unit test with special SQL metacharacters like quote and semicolon"],
        "estimated_scope": "function",
        "assumptions": ["SQLite database cursor supports standard ? parameterization"]
    }"""

    mock_resp = LLMResponse(
        content=mock_plan_json,
        model="gemini-3.7-flash",
        provider=LLMProvider.GEMINI,
        metadata=ModelExecutionMetadata(
            model_name="gemini-3.7-flash",
            provider="gemini",
            execution_time_ms=40.0,
        ),
    )

    with patch("app.llm.router.LLMRouter.generate", new_callable=AsyncMock) as mock_gen:
        mock_gen.return_value = mock_resp

        agent = FixPlannerAgent()
        plan = await agent.plan(
            finding=finding,
            context_bundle=context_bundle,
            manifest=manifest,
        )

        assert isinstance(plan, FixPlan)
        assert plan.finding_id == finding.id
        assert plan.files_expected_to_change == ["app/db/query.py"]
        assert len(plan.ordered_changes) == 1
        assert plan.estimated_scope == FixScope.FUNCTION
        assert plan.validation_report is not None
        assert plan.validation_report.is_valid
        assert plan.validation_report.status == PlanValidationStatus.VALID


@pytest.mark.asyncio
async def test_fix_planning_service_orchestration():
    """Verify FixPlanningService coordinates ContextEngine, ResearchResult, and FixPlannerAgent."""
    manifest = RepositoryManifest(
        repository_url="https://github.com/org/repo.git",
        commit_hash="abcdef",
        total_files=1,
        total_size_bytes=200,
        languages={"python": 1},
        frameworks=[],
        files=[FileEntry(path="app/routes.py", language="python", size_bytes=200, lines_count=20, symbols=[])],
    )
    evidence_store = EvidenceStore(manifest=manifest)
    context_engine = ContextEngine(evidence_store=evidence_store)

    finding = Finding(
        id=uuid4(),
        scan_id=uuid4(),
        title="Deprecated FastAPI Route Syntax",
        description="on_event deprecated",
        severity=Severity.LOW,
        verification_verdict=VerificationVerdict.CONFIRMED,
        evidences=[Evidence(file_path="app/routes.py", start_line=1, end_line=5)],
    )

    research_res = ResearchResult(
        target_framework="FastAPI",
        detected_version="0.95.0",
        recommended_version="0.115.0",
        migration_summary="Migrate on_event to lifespan",
        repository_impact="Affects app initialization",
        evidences=[
            ResearchEvidence(
                source_url="https://fastapi.tiangolo.com/advanced/events/",
                source_title="Lifespan Events",
                supported_claim="Lifespan replaces on_event",
                source_tier=SourceTier.OFFICIAL_DOCS,
            )
        ],
    )

    mock_plan_json = """{
        "root_cause": "Deprecated startup handler",
        "objective": "Migrate to lifespan",
        "files_expected_to_change": ["app/routes.py"],
        "symbols_expected_to_change": ["startup"],
        "ordered_changes": [
            {
                "step_number": 1,
                "target_file": "app/routes.py",
                "target_symbol": "startup",
                "description": "Convert startup function to asynccontextmanager lifespan handler",
                "rationale": "Adheres to official FastAPI 0.115.0 migration guidelines"
            }
        ],
        "validation_plan": ["pytest tests/"]
    }"""

    mock_resp = LLMResponse(
        content=mock_plan_json,
        model="mock-model",
        provider=LLMProvider.GEMINI,
        metadata=ModelExecutionMetadata(model_name="mock", provider="gemini", execution_time_ms=10.0),
    )

    with patch("app.llm.router.LLMRouter.generate", new_callable=AsyncMock) as mock_gen:
        mock_gen.return_value = mock_resp

        service = FixPlanningService()
        plan = await service.create_fix_plan(
            finding=finding,
            context_engine=context_engine,
            research_result=research_res,
            manifest=manifest,
        )

        assert plan.finding_id == finding.id
        assert plan.validation_report.is_valid


@pytest.mark.parametrize(
    "invalid_kind",
    [
        "wrong_finding",
        "undeclared_file",
        "out_of_order",
        "traversal",
        "absolute_path",
        "windows_drive",
        "invented_file_without_manifest",
    ],
)
def test_fix_plan_rejects_unbound_or_unsafe_changes(invalid_kind):
    """A confirmed finding never authorizes unrelated, invented, or unsafe edits."""
    finding = Finding(
        id=uuid4(),
        scan_id=uuid4(),
        title="Input validation defect",
        description="Untrusted input",
        severity=Severity.HIGH,
        verification_verdict=VerificationVerdict.CONFIRMED,
        evidences=[Evidence(file_path="src/main.py", start_line=1)],
    )
    declared = "src/main.py"
    step_path = declared
    finding_id = finding.id
    step_number = 1
    manifest = RepositoryManifest(
        repository_url="https://github.com/org/repo",
        commit_hash="1" * 40,
        files=[FileEntry(path="src/main.py", size_bytes=20)],
    )
    if invalid_kind == "wrong_finding":
        finding_id = uuid4()
    elif invalid_kind == "undeclared_file":
        step_path = "src/unrelated.py"
    elif invalid_kind == "out_of_order":
        step_number = 2
    elif invalid_kind == "traversal":
        declared = step_path = "../private.py"
    elif invalid_kind == "absolute_path":
        declared = step_path = "/tmp/private.py"
    elif invalid_kind == "windows_drive":
        declared = step_path = "C:\\private.py"
    elif invalid_kind == "invented_file_without_manifest":
        declared = step_path = "src/nonexistent.py"
        manifest = None

    plan = FixPlan(
        finding_id=finding_id,
        root_cause="Missing validation",
        objective="Validate input",
        files_expected_to_change=[declared],
        ordered_changes=[
            OrderedChangeStep(
                step_number=step_number,
                target_file=step_path,
                description="Validate the untrusted input",
                rationale="Prevents invalid input use",
            ),
        ],
        validation_plan=["Run existing unit tests"],
    )
    result = validate_fix_plan(plan=plan, finding=finding, manifest=manifest)
    assert result.status == PlanValidationStatus.REJECTED
    assert not result.is_valid


def test_fix_plan_requires_manifest_membership_even_when_context_lists_other_file():
    """Context retrieval cannot override the authoritative repository manifest."""
    from types import SimpleNamespace
    finding = Finding(
        id=uuid4(),
        scan_id=uuid4(),
        title="Input validation defect",
        description="Untrusted input",
        severity=Severity.HIGH,
        verification_verdict=VerificationVerdict.CONFIRMED,
        evidences=[Evidence(file_path="src/main.py", start_line=1)],
    )
    plan = FixPlan(
        finding_id=finding.id,
        root_cause="Missing validation",
        objective="Validate input",
        files_expected_to_change=["src/fabricated.py"],
        ordered_changes=[OrderedChangeStep(
            step_number=1,
            target_file="src/fabricated.py",
            description="Validate input",
            rationale="Prevents invalid input",
        )],
        validation_plan=["Run tests"],
    )
    manifest = RepositoryManifest(
        repository_url="https://github.com/org/repo",
        commit_hash="1" * 40,
        files=[FileEntry(path="src/main.py", size_bytes=20)],
    )
    context = SimpleNamespace(relevant_chunks=[
        SimpleNamespace(chunk=SimpleNamespace(file_path="src/fabricated.py"))
    ])
    report = validate_fix_plan(plan, finding, manifest=manifest, context_bundle=context)
    assert report.status == PlanValidationStatus.REJECTED
    assert any("invented file" in reason for reason in report.rejection_reasons)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "content",
    [
        "this is not JSON",
        "{}",
        '{"root_cause": "Why", "objective": "Fix"}',
        '{"root_cause": "", "objective": "Fix", "files_expected_to_change": ["src/real.py"], "ordered_changes": [{"step_number": 1, "target_file": "src/real.py", "description": "Fix it", "rationale": "Needed"}], "validation_plan": ["pytest"]}',
        '{"root_cause": "Why", "objective": "Fix", "files_expected_to_change": ["src/real.py"], "ordered_changes": [], "validation_plan": ["pytest"]}',
        '{"root_cause": "Why", "objective": "Fix", "files_expected_to_change": ["src/real.py"], "ordered_changes": [{"step_number": "malformed", "target_file": "src/real.py", "description": "Fix it", "rationale": "Needed"}], "validation_plan": ["pytest"]}',
    ],
)
async def test_fix_planner_rejects_partial_or_invalid_llm_json(content):
    """Malformed AI output must not turn into a fabricated valid repair plan."""
    finding = Finding(
        id=uuid4(), scan_id=uuid4(), title="Unsafe input",
        description="Input not validated", severity=Severity.HIGH,
        verification_verdict=VerificationVerdict.CONFIRMED,
        evidences=[Evidence(file_path="src/real.py", start_line=1)],
    )
    context = ContextBundle(
        scan_id=str(finding.scan_id), query="Unsafe input",
        analysis_intent="fix_planning", relevant_chunks=[],
    )
    model_response = LLMResponse(
        content=content,
        model="mock-model",
        provider=LLMProvider.GEMINI,
        metadata=ModelExecutionMetadata(
            model_name="mock-model", provider="gemini", execution_time_ms=1.0
        ),
    )
    router = AsyncMock()
    router.generate.return_value = model_response
    agent = FixPlannerAgent(router=router)
    manifest = RepositoryManifest(
        repository_url="https://github.com/org/repo",
        commit_hash="1" * 40,
        files=[FileEntry(path="src/real.py", size_bytes=20)],
    )
    with pytest.raises(ValueError, match="invalid FixPlan"):
        await agent.plan(finding=finding, context_bundle=context, manifest=manifest)


@pytest.mark.asyncio
async def test_direct_fix_planner_agent_rejects_unconfirmed_findings():
    """Direct callers cannot bypass FixPlanningService's eligibility guard."""
    finding = Finding(
        id=uuid4(), scan_id=uuid4(), title="Unverified claim",
        description="Missing evidence", severity=Severity.MEDIUM,
        verification_verdict=VerificationVerdict.POSSIBLE,
        evidences=[Evidence(file_path="src/real.py", start_line=1)],
    )
    context = ContextBundle(
        scan_id=str(finding.scan_id), query="Unverified claim",
        analysis_intent="fix_planning", relevant_chunks=[],
    )
    router = AsyncMock()
    with pytest.raises(ValueError, match="verified, confirmed"):
        await FixPlannerAgent(router=router).plan(finding=finding, context_bundle=context)
    router.generate.assert_not_called()


@pytest.mark.asyncio
async def test_fix_planner_ignores_model_supplied_finding_identity_and_validation_status():
    """Untrusted model data cannot forge the finding or mark its own plan valid."""
    finding = Finding(
        id=uuid4(), scan_id=uuid4(), title="Validation defect",
        description="Input is not validated", severity=Severity.HIGH,
        verification_verdict=VerificationVerdict.CONFIRMED,
        evidences=[Evidence(file_path="src/main.py", start_line=1)],
    )
    context = ContextBundle(
        scan_id=str(finding.scan_id), query="Validation defect",
        analysis_intent="fix_planning", relevant_chunks=[],
    )
    response = LLMResponse(
        content=json.dumps({
            "finding_id": str(uuid4()),
            "validation_report": {"status": "VALID", "is_valid": True},
            "root_cause": "Input is unvalidated",
            "objective": "Validate input",
            "files_expected_to_change": ["src/main.py"],
            "ordered_changes": [{
                "step_number": 1, "target_file": "src/main.py",
                "description": "Add validation", "rationale": "Prevents invalid input",
            }],
            "validation_plan": ["Run unit tests"],
        }),
        model="mock-model",
        provider=LLMProvider.GEMINI,
        metadata=ModelExecutionMetadata(
            model_name="mock-model", provider="gemini", execution_time_ms=1.0
        ),
    )
    router = AsyncMock()
    router.generate.return_value = response
    manifest = RepositoryManifest(
        repository_url="https://github.com/org/repo",
        commit_hash="1" * 40,
        files=[FileEntry(path="src/main.py", size_bytes=20)],
    )
    plan = await FixPlannerAgent(router=router).plan(
        finding=finding, context_bundle=context, manifest=manifest
    )
    assert plan.finding_id == finding.id
    assert plan.validation_report.is_valid


@pytest.mark.asyncio
@pytest.mark.parametrize("max_concurrent", [0, -1, None])
async def test_batch_planning_rejects_zero_or_invalid_concurrency(max_concurrent):
    """A zero-capacity semaphore must not deadlock the remediation workflow."""
    service = FixPlanningService(agent=AsyncMock())
    with pytest.raises(ValueError, match="positive integer"):
        await service.batch_plan_fixes(
            findings=[],
            context_engine=AsyncMock(),
            max_concurrent=max_concurrent,
        )
