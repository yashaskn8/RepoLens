"""Tests for Phase 3C: Evidence-Constrained Safe Patch Generation."""

import hashlib
import os
import tempfile
from unittest.mock import AsyncMock, patch
from uuid import uuid4
import pytest

from app.analysis.store import EvidenceStore
from app.context.engine import ContextEngine
from app.context.schemas import ContextBundle
from app.ingestion.schemas import FileEntry, RepositoryManifest
from app.llm.types import (
    LLMProvider,
    LLMResponse,
    ModelExecutionMetadata,
    TaskPolicy,
)
from app.patching.agent import PatchGeneratorAgent
from app.patching.schemas import (
    PatchProposal,
    PatchValidationStatus,
)
from app.patching.service import PatchService
from app.patching.validator import parse_diff_files, validate_patch_proposal
from app.planning.schemas import FixPlan, FixScope, OrderedChangeStep
from app.schemas.enums import FindingStatus, Severity, VerificationVerdict
from app.schemas.evidence import Evidence
from app.schemas.finding import Finding


pytestmark = pytest.mark.usefixtures("isolated_finding_lineage")


# =========================================================================
# 1. Diff Parser & Validation Tests
# =========================================================================

def test_parse_diff_files_extraction():
    """Verify parse_diff_files correctly extracts normalized file targets."""
    sample_diff = (
        "--- a/app/db/query.py\n"
        "+++ b/app/db/query.py\n"
        "@@ -8,2 +8,2 @@\n"
        "-    query = f\"SELECT * FROM accounts WHERE user_id = '{user_id}'\"\n"
        "+    query = \"SELECT * FROM accounts WHERE user_id = ?\"\n"
        "--- a/frontend/src/api.ts\n"
        "+++ b/frontend/src/api.ts\n"
        "@@ -1,2 +1,2 @@\n"
    )
    files = parse_diff_files(sample_diff)
    assert files == ["app/db/query.py", "frontend/src/api.ts"]


def test_validate_patch_proposal_valid_diff():
    """Verify a syntactically correct diff conforming to FixPlan passes validation."""
    finding_id = uuid4()
    plan = FixPlan(
        finding_id=finding_id,
        root_cause="SQL Injection",
        objective="Sanitize SQL query",
        files_expected_to_change=["app/db/query.py"],
        ordered_changes=[
            OrderedChangeStep(
                step_number=1,
                target_file="app/db/query.py",
                description="Use parameterized query",
                rationale="Prevents injection",
            )
        ],
        validation_plan=["pytest tests/"],
    )

    valid_diff = (
        "--- a/app/db/query.py\n"
        "+++ b/app/db/query.py\n"
        "@@ -8,2 +8,2 @@\n"
        "-    query = f\"SELECT * FROM accounts WHERE user_id = '{user_id}'\"\n"
        "+    cursor.execute('SELECT * FROM accounts WHERE user_id = ?', (user_id,))\n"
    )

    proposal = PatchProposal(
        finding_id=finding_id,
        plan_id=plan.id,
        unified_diff=valid_diff,
        files_modified=["app/db/query.py"],
        explanation="Parameterized the SQL query to eliminate SQL injection.",
        expected_behavior_change="Safe query execution.",
    )

    report = validate_patch_proposal(
        proposal=proposal,
        fix_plan=plan,
        repo_files={"app/db/query.py"},
    )

    assert report.is_valid
    assert report.status == PatchValidationStatus.VALID
    assert report.hunks_count == 1
    assert report.parsed_files == ["app/db/query.py"]


def test_validate_patch_proposal_fabricated_path():
    """Verify patch modifying a non-existent file path is rejected."""
    plan = FixPlan(
        finding_id=uuid4(),
        root_cause="Bug",
        objective="Fix",
        files_expected_to_change=["app/real.py"],
        ordered_changes=[OrderedChangeStep(step_number=1, target_file="app/real.py", description="Fix", rationale="Fix")],
        validation_plan=["pytest"],
    )

    fabricated_diff = (
        "--- a/app/nonexistent_fake.py\n"
        "+++ b/app/nonexistent_fake.py\n"
        "@@ -1,2 +1,2 @@\n"
        "-old\n"
        "+new\n"
    )

    proposal = PatchProposal(
        finding_id=plan.finding_id,
        plan_id=plan.id,
        unified_diff=fabricated_diff,
        files_modified=["app/nonexistent_fake.py"],
        explanation="Fake change",
        expected_behavior_change="None",
    )

    report = validate_patch_proposal(
        proposal=proposal,
        fix_plan=plan,
        repo_files={"app/real.py"},
    )

    assert not report.is_valid
    assert report.status == PatchValidationStatus.REJECTED
    assert any("fabricated file" in r for r in report.rejection_reasons)


def test_validate_patch_proposal_unrelated_file_outside_plan():
    """Verify patch modifying a real repo file that was NOT approved in FixPlan is rejected."""
    plan = FixPlan(
        finding_id=uuid4(),
        root_cause="Bug",
        objective="Fix",
        files_expected_to_change=["app/main.py"],
        ordered_changes=[OrderedChangeStep(step_number=1, target_file="app/main.py", description="Fix", rationale="Fix")],
        validation_plan=["pytest"],
    )

    unapproved_diff = (
        "--- a/app/unapproved_helper.py\n"
        "+++ b/app/unapproved_helper.py\n"
        "@@ -1,2 +1,2 @@\n"
        "-old\n"
        "+new\n"
    )

    proposal = PatchProposal(
        finding_id=plan.finding_id,
        plan_id=plan.id,
        unified_diff=unapproved_diff,
        files_modified=["app/unapproved_helper.py"],
        explanation="Unapproved change",
        expected_behavior_change="None",
    )

    report = validate_patch_proposal(
        proposal=proposal,
        fix_plan=plan,
        repo_files={"app/main.py", "app/unapproved_helper.py"},
    )

    assert not report.is_valid
    assert report.status == PatchValidationStatus.REJECTED
    assert any("outside approved FixPlan" in r for r in report.rejection_reasons)


def test_validate_patch_proposal_malformed_diff():
    """Verify malformed diffs without valid headers or change lines are rejected."""
    plan = FixPlan(
        finding_id=uuid4(),
        root_cause="Bug",
        objective="Fix",
        files_expected_to_change=["app/main.py"],
        ordered_changes=[OrderedChangeStep(step_number=1, target_file="app/main.py", description="Fix", rationale="Fix")],
        validation_plan=["pytest"],
    )

    malformed_diff = "Just raw code replacement without diff headers: def foo(): pass"

    proposal = PatchProposal(
        finding_id=plan.finding_id,
        plan_id=plan.id,
        unified_diff=malformed_diff,
        files_modified=["app/main.py"],
        explanation="Malformed",
        expected_behavior_change="None",
    )

    report = validate_patch_proposal(proposal=proposal, fix_plan=plan)

    assert not report.is_valid
    assert report.status == PatchValidationStatus.REJECTED
    assert any("Malformed unified diff" in r for r in report.rejection_reasons)


# =========================================================================
# 2. PatchGeneratorAgent & Service Integration Tests
# =========================================================================

@pytest.mark.asyncio
async def test_patch_generator_agent_execution():
    """Verify PatchGeneratorAgent dispatches to TaskPolicy.PATCH_GENERATION and parses PatchProposal."""
    finding = Finding(
        id=uuid4(),
        scan_id=uuid4(),
        title="SQL Injection Vulnerability",
        description="SQL injection in query.py",
        severity=Severity.HIGH,
        verification_verdict=VerificationVerdict.CONFIRMED,
        evidences=[Evidence(file_path="app/db/query.py", start_line=8, end_line=9)],
    )

    plan = FixPlan(
        finding_id=finding.id,
        root_cause="String formatting in SQL query",
        objective="Parameterize SQL query",
        files_expected_to_change=["app/db/query.py"],
        ordered_changes=[
            OrderedChangeStep(
                step_number=1,
                target_file="app/db/query.py",
                description="Change cursor.execute to parameterized query",
                rationale="Eliminates vulnerability",
            )
        ],
        validation_plan=["pytest tests/"],
    )

    context_bundle = ContextBundle(
        scan_id="scan-123",
        query="SQL injection query.py",
        analysis_intent="patch_generation",
        relevant_chunks=[],
    )

    source_files = {
        "app/db/query.py": (
            "import sqlite3\n\n"
            "def execute_user_query(user_id: str):\n"
            "    conn = sqlite3.connect('app.db')\n"
            "    cursor = conn.cursor()\n"
            "    query = f\"SELECT * FROM accounts WHERE user_id = '{user_id}'\"\n"
            "    cursor.execute(query)\n"
            "    return cursor.fetchall()\n"
        )
    }

    mock_patch_json = """{
        "unified_diff": "--- a/app/db/query.py\\n+++ b/app/db/query.py\\n@@ -6,2 +6,2 @@\\n-    query = f\\"SELECT * FROM accounts WHERE user_id = '{user_id}'\\"\\n-    cursor.execute(query)\\n+    query = \\"SELECT * FROM accounts WHERE user_id = ?\\"\\n+    cursor.execute(query, (user_id,))",
        "explanation": "Replaced f-string SQL query interpolation with parameterized query placeholder (?) and tuple binding.",
        "expected_behavior_change": "SQL query parameters are safely escaped by the database driver.",
        "generated_tests_or_test_plan": ["pytest tests/test_query.py"]
    }"""

    mock_resp = LLMResponse(
        content=mock_patch_json,
        model="Qwen/Qwen3-Coder-Next",
        provider=LLMProvider.HUGGINGFACE,
        metadata=ModelExecutionMetadata(model_name="Qwen/Qwen3-Coder-Next", provider="huggingface", execution_time_ms=30.0),
    )

    with patch("app.llm.router.LLMRouter.generate", new_callable=AsyncMock) as mock_gen:
        mock_gen.return_value = mock_resp

        agent = PatchGeneratorAgent()
        proposal = await agent.generate_patch(
            finding=finding,
            fix_plan=plan,
            context_bundle=context_bundle,
            source_files=source_files,
        )

        assert isinstance(proposal, PatchProposal)
        assert proposal.finding_id == finding.id
        assert proposal.plan_id == plan.id
        assert "app/db/query.py" in proposal.files_modified
        assert proposal.validation_report is not None
        assert proposal.validation_report.is_valid
        assert proposal.validation_report.status == PatchValidationStatus.VALID


@pytest.mark.asyncio
async def test_patch_service_read_only_isolation():
    """Verify PatchService reads source files without mutating the cloned repository."""
    finding = Finding(
        id=uuid4(),
        scan_id=uuid4(),
        title="Logic Bug",
        description="Division by zero",
        severity=Severity.MEDIUM,
        verification_verdict=VerificationVerdict.CONFIRMED,
        evidences=[Evidence(file_path="app/calc.py", start_line=2, end_line=3)],
    )

    plan = FixPlan(
        finding_id=finding.id,
        root_cause="Missing zero check",
        objective="Add zero check",
        files_expected_to_change=["app/calc.py"],
        ordered_changes=[OrderedChangeStep(step_number=1, target_file="app/calc.py", description="Add check", rationale="Fix")],
        validation_plan=["pytest"],
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        calc_path = os.path.join(tmpdir, "app", "calc.py")
        os.makedirs(os.path.dirname(calc_path), exist_ok=True)
        original_content = "def divide(a, b):\n    return a / b\n"
        with open(calc_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(original_content)

        manifest = RepositoryManifest(
            repository_url="https://github.com/org/repo.git",
            commit_hash="abcdef",
            total_files=1,
            total_size_bytes=len(original_content),
            languages={"python": 1},
            frameworks=[],
            files=[FileEntry(path="app/calc.py", language="python", size_bytes=len(original_content), content_sha256=hashlib.sha256(original_content.encode("utf-8")).hexdigest(), lines_count=2, symbols=[])],
        )
        evidence_store = EvidenceStore(manifest=manifest)
        context_engine = ContextEngine(evidence_store=evidence_store)

        mock_patch_json = """{
            "unified_diff": "--- a/app/calc.py\\n+++ b/app/calc.py\\n@@ -1,2 +1,4 @@\\n def divide(a, b):\\n+    if b == 0:\\n+        return 0.0\\n     return a / b",
            "explanation": "Added zero divisor check.",
            "expected_behavior_change": "Returns 0.0 when b is 0.",
            "generated_tests_or_test_plan": ["pytest tests/test_calc.py"]
        }"""

        mock_resp = LLMResponse(
            content=mock_patch_json,
            model="mock",
            provider=LLMProvider.HUGGINGFACE,
            metadata=ModelExecutionMetadata(model_name="mock", provider="huggingface", execution_time_ms=10.0),
        )

        with patch("app.llm.router.LLMRouter.generate", new_callable=AsyncMock) as mock_gen:
            mock_gen.return_value = mock_resp

            service = PatchService()
            proposal = await service.generate_patch_proposal(
                finding=finding,
                fix_plan=plan,
                context_engine=context_engine,
                repo_dir=tmpdir,
                manifest=manifest,
            )

            assert proposal.validation_report.is_valid

            # Verify original file content was NOT modified
            with open(calc_path, "r", encoding="utf-8") as f:
                current_disk_content = f.read()
            assert current_disk_content == original_content


@pytest.mark.asyncio
async def test_patch_service_rejects_plan_for_different_finding_before_reading(tmp_path):
    finding = Finding(
        id=uuid4(), scan_id=uuid4(), title="Bug", description="Bug description",
        severity=Severity.HIGH, verification_verdict=VerificationVerdict.CONFIRMED,
        evidences=[Evidence(file_path="src/main.py", start_line=1)],
    )
    plan = FixPlan(
        finding_id=uuid4(), root_cause="Bug", objective="Fix",
        files_expected_to_change=["src/main.py"],
        ordered_changes=[OrderedChangeStep(
            step_number=1, target_file="src/main.py",
            description="Fix the bug", rationale="Resolve the root cause",
        )], validation_plan=["pytest"],
    )
    with pytest.raises(ValueError, match="different finding"):
        await PatchService().generate_patch_proposal(
            finding, plan, AsyncMock(), str(tmp_path),
        )


@pytest.mark.asyncio
async def test_patch_service_rejects_missing_approved_source_file(tmp_path):
    """A partial source bundle must never produce an ungrounded candidate patch."""
    finding = Finding(
        id=uuid4(), scan_id=uuid4(), title="Bug", description="Bug description",
        severity=Severity.HIGH, verification_verdict=VerificationVerdict.CONFIRMED,
        evidences=[Evidence(file_path="src/main.py", start_line=1)],
    )
    plan = FixPlan(
        finding_id=finding.id, root_cause="Bug", objective="Fix",
        files_expected_to_change=["src/main.py", "src/missing.py"],
        ordered_changes=[
            OrderedChangeStep(
                step_number=1, target_file="src/main.py",
                description="Fix the bug", rationale="Resolve the root cause",
            ),
            OrderedChangeStep(
                step_number=2, target_file="src/missing.py",
                description="Update dependency", rationale="Maintain API",
            ),
        ], validation_plan=["pytest"],
    )
    target = tmp_path / "src" / "main.py"
    target.parent.mkdir()
    target.write_text("x = 1", encoding="utf-8")
    engine = AsyncMock()
    with pytest.raises(ValueError, match="source files are unavailable"):
        await PatchService().generate_patch_proposal(
            finding, plan, engine, str(tmp_path),
        )
    engine.build_context_bundle.assert_not_called()


@pytest.mark.asyncio
async def test_patch_service_rejects_existing_invalid_plan(tmp_path):
    from app.planning.schemas import PlanValidationReport, PlanValidationStatus
    finding = Finding(
        id=uuid4(), scan_id=uuid4(), title="Bug", description="Bug description",
        severity=Severity.HIGH, verification_verdict=VerificationVerdict.CONFIRMED,
        evidences=[Evidence(file_path="src/main.py", start_line=1)],
    )
    plan = FixPlan(
        finding_id=finding.id, root_cause="Bug", objective="Fix",
        files_expected_to_change=["src/main.py"],
        ordered_changes=[OrderedChangeStep(
            step_number=1, target_file="src/main.py",
            description="Fix the bug", rationale="Resolve the root cause",
        )], validation_plan=["pytest"],
        validation_report=PlanValidationReport(
            status=PlanValidationStatus.REJECTED, is_valid=False,
            rejection_reasons=["File outside approved repository scope"],
        ),
    )
    with pytest.raises(ValueError, match="failed deterministic validation"):
        await PatchService().generate_patch_proposal(
            finding, plan, AsyncMock(), str(tmp_path),
        )


@pytest.mark.parametrize(
    "case",
    ["wrong_finding", "wrong_plan", "wrong_files_modified", "unapproved_original", "missing_source"],
)
def test_patch_validator_rejects_identity_and_source_scope_bypasses(case):
    """Diff headers and model-supplied identities cannot grant patch authority."""
    plan = FixPlan(
        finding_id=uuid4(), root_cause="Unsafe input", objective="Validate",
        files_expected_to_change=["src/main.py"],
        ordered_changes=[OrderedChangeStep(
            step_number=1, target_file="src/main.py",
            description="Validate input", rationale="Prevents injection",
        )],
        validation_plan=["pytest"],
    )
    original = "src/main.py"
    modified = ["src/main.py"]
    finding_id = plan.finding_id
    plan_id = plan.id
    known = {"src/main.py"}
    if case == "wrong_finding":
        finding_id = uuid4()
    elif case == "wrong_plan":
        plan_id = uuid4()
    elif case == "wrong_files_modified":
        modified = ["src/other.py"]
    elif case == "unapproved_original":
        original = "../../host-secret.txt"
    elif case == "missing_source":
        known = {"src/other.py"}

    proposal = PatchProposal(
        finding_id=finding_id,
        plan_id=plan_id,
        unified_diff=(
            f"--- a/{original}\n"
            "+++ b/src/main.py\n"
            "@@ -1 +1 @@\n"
            "-old\n"
            "+new\n"
        ),
        files_modified=modified,
        explanation="Fix unsafe input",
        expected_behavior_change="Input is validated",
    )
    report = validate_patch_proposal(proposal, fix_plan=plan, repo_files=known)
    assert report.status == PatchValidationStatus.REJECTED
    assert not report.is_valid


def test_patch_validator_rejects_undeclared_step_file_even_if_file_is_real():
    """An OrderedChangeStep cannot secretly expand approved plan scope."""
    plan = FixPlan(
        finding_id=uuid4(), root_cause="Bug", objective="Fix",
        files_expected_to_change=["src/main.py"],
        ordered_changes=[OrderedChangeStep(
            step_number=1, target_file="src/unapproved.py",
            description="Change helper", rationale="Fix",
        )], validation_plan=["pytest"],
    )
    proposal = PatchProposal(
        finding_id=plan.finding_id, plan_id=plan.id,
        unified_diff=(
            "--- a/src/unapproved.py\n"
            "+++ b/src/unapproved.py\n"
            "@@ -1 +1 @@\n"
            "-old\n"
            "+new\n"
        ),
        files_modified=["src/unapproved.py"],
        explanation="Fix", expected_behavior_change="Fixes bug",
    )
    report = validate_patch_proposal(
        proposal, fix_plan=plan,
        repo_files={"src/main.py", "src/unapproved.py"},
    )
    assert not report.is_valid
    assert any("outside approved FixPlan" in reason for reason in report.rejection_reasons)

@pytest.mark.asyncio
@pytest.mark.parametrize(
    "content",
    [
        "non-json patch content",
        "{}",
        '{"unified_diff": "", "explanation": "Fix", "expected_behavior_change": "Safe", "generated_tests_or_test_plan": ["pytest"]}',
        '{"unified_diff": "--- a/src/main.py\\n+++ b/src/main.py\\n@@ -1 +1 @@\\n-old\\n+new", "explanation": "", "expected_behavior_change": "Safe", "generated_tests_or_test_plan": ["pytest"]}',
    ],
)
async def test_patch_generator_rejects_malformed_model_output(content):
    """Malformed LLM replies cannot become fabricated candidate patches."""
    finding = Finding(
        id=uuid4(), scan_id=uuid4(), title="Bug",
        description="Missing validation", severity=Severity.HIGH,
        verification_verdict=VerificationVerdict.CONFIRMED,
        evidences=[Evidence(file_path="src/main.py", start_line=1)],
    )
    plan = FixPlan(
        finding_id=finding.id, root_cause="Bug", objective="Fix",
        files_expected_to_change=["src/main.py"],
        ordered_changes=[OrderedChangeStep(
            step_number=1, target_file="src/main.py",
            description="Fix input", rationale="Prevent invalid data",
        )], validation_plan=["pytest"],
    )
    model_response = LLMResponse(
        content=content, model="mock-model", provider=LLMProvider.GEMINI,
        metadata=ModelExecutionMetadata(
            model_name="mock-model", provider="gemini", execution_time_ms=1.0,
        ),
    )
    router = AsyncMock()
    router.generate.return_value = model_response
    context = ContextBundle(
        scan_id=str(finding.scan_id), query="Input validation",
        analysis_intent="patch_generation", relevant_chunks=[],
    )
    with pytest.raises(ValueError, match="invalid PatchProposal"):
        await PatchGeneratorAgent(router=router).generate_patch(
            finding, plan, context, source_files={"src/main.py": "old"},
        )


@pytest.mark.asyncio
async def test_patch_generator_direct_call_rejects_unconfirmed_finding():
    finding = Finding(
        id=uuid4(), scan_id=uuid4(), title="Unverified claim",
        description="Missing evidence", severity=Severity.HIGH,
        verification_verdict=VerificationVerdict.POSSIBLE,
        evidences=[Evidence(file_path="src/main.py", start_line=1)],
    )
    plan = FixPlan(
        finding_id=finding.id, root_cause="Bug", objective="Fix",
        files_expected_to_change=["src/main.py"],
        ordered_changes=[OrderedChangeStep(
            step_number=1, target_file="src/main.py",
            description="Fix", rationale="Fix",
        )], validation_plan=["pytest"],
    )
    router = AsyncMock()
    context = ContextBundle(
        scan_id=str(finding.scan_id), query="Claim",
        analysis_intent="patch_generation", relevant_chunks=[],
    )
    with pytest.raises(ValueError, match="confirmed, verified"):
        await PatchGeneratorAgent(router=router).generate_patch(
            finding, plan, context, source_files={"src/main.py": "old"},
        )
    router.generate.assert_not_called()


def test_patch_service_preserves_crlf_source_bytes(tmp_path):
    """Patch generation context must reflect the exact source snapshot newlines."""
    source = tmp_path / "src" / "main.py"
    source.parent.mkdir()
    source.write_bytes(b"first = 1\r\nsecond = 2\r\n")
    result = PatchService()._read_target_files(str(tmp_path), ["src/main.py"])
    assert result == {"src/main.py": "first = 1\r\nsecond = 2\r\n"}


def test_patch_service_rejects_invalid_utf8_without_dropping_bytes(tmp_path):
    """An undecodable source is unavailable, not a lossy source for AI edits."""
    source = tmp_path / "invalid.py"
    source.write_bytes(b"print('ok')\n\xff")
    assert PatchService()._read_target_files(str(tmp_path), ["invalid.py"]) == {}


def test_patch_service_bounds_source_read(tmp_path, monkeypatch):
    """Approved source files cannot bypass the configured source-byte limit."""
    from app.core import config
    source = tmp_path / "large.py"
    source.write_bytes(b"x" * 1024)
    monkeypatch.setattr(config.get_settings(), "MAX_FILE_SIZE_BYTES", 32)
    assert PatchService()._read_target_files(str(tmp_path), ["large.py"]) == {}


def test_parse_diff_files_deletion_identifies_deleted_source():
    """Deletion diff headers must not turn /dev/null into a phantom file."""
    diff = (
        "--- a/src/obsolete.py\n"
        "+++ /dev/null\n"
        "@@ -1 +0,0 @@\n"
        "-old code\n"
    )
    assert parse_diff_files(diff) == ["src/obsolete.py"]


def test_patch_validator_accepts_scoped_file_deletion():
    """A true deletion can be reviewed when the original file is approved."""
    plan = FixPlan(
        finding_id=uuid4(),
        root_cause="Obsolete vulnerable implementation",
        objective="Remove the vulnerable implementation",
        files_expected_to_change=["src/obsolete.py"],
        ordered_changes=[OrderedChangeStep(
            step_number=1,
            target_file="src/obsolete.py",
            description="Remove the obsolete file",
            rationale="The implementation is no longer used",
        )],
        validation_plan=["Verify imports and tests"],
    )
    proposal = PatchProposal(
        finding_id=plan.finding_id,
        plan_id=plan.id,
        unified_diff=(
            "--- a/src/obsolete.py\n"
            "+++ /dev/null\n"
            "@@ -1 +0,0 @@\n"
            "-old code\n"
        ),
        files_modified=["src/obsolete.py"],
        explanation="Remove the obsolete source",
        expected_behavior_change="The vulnerable module is removed",
    )
    report = validate_patch_proposal(
        proposal, fix_plan=plan, repo_files={"src/obsolete.py"},
    )
    assert report.is_valid
    assert report.parsed_files == ["src/obsolete.py"]



@pytest.mark.asyncio
async def test_patch_service_rejects_same_size_snapshot_drift_before_model_call(tmp_path):
    """A changed source file cannot inherit a manifest's original SHA-256 authority."""
    source = tmp_path / "src" / "main.py"
    source.parent.mkdir()
    admitted = b"safe = True\n"
    tampered = b"evil = True\n"
    assert len(admitted) == len(tampered)
    source.write_bytes(tampered)
    finding = Finding(
        id=uuid4(), scan_id=uuid4(), title="Bug", description="Fix bug",
        severity=Severity.HIGH, verification_verdict=VerificationVerdict.CONFIRMED,
        evidences=[Evidence(file_path="src/main.py", start_line=1)],
    )
    plan = FixPlan(
        finding_id=finding.id, root_cause="Bug", objective="Fix",
        files_expected_to_change=["src/main.py"],
        ordered_changes=[OrderedChangeStep(
            step_number=1, target_file="src/main.py",
            description="Fix code", rationale="Resolve issue",
        )], validation_plan=["pytest"],
    )
    manifest = RepositoryManifest(
        repository_url="https://github.com/example/repo",
        commit_hash="a" * 40,
        files=[FileEntry(
            path="src/main.py", size_bytes=len(admitted),
            content_sha256=hashlib.sha256(admitted).hexdigest(),
        )],
    )
    context = AsyncMock()
    generator = AsyncMock()
    service = PatchService(agent=generator)
    with pytest.raises(ValueError, match="differs from the approved repository snapshot"):
        await service.generate_patch_proposal(
            finding, plan, context, str(tmp_path), manifest=manifest,
        )
    context.build_context_bundle.assert_not_called()
    generator.generate_patch.assert_not_called()


@pytest.mark.asyncio
async def test_patch_service_rejects_unattested_manifest_target(tmp_path):
    """A real file not admitted into the source manifest remains out of scope."""
    source = tmp_path / "src" / "main.py"
    source.parent.mkdir()
    source.write_bytes(b"x = 1\n")
    finding = Finding(
        id=uuid4(), scan_id=uuid4(), title="Bug", description="Fix bug",
        severity=Severity.HIGH, verification_verdict=VerificationVerdict.CONFIRMED,
        evidences=[Evidence(file_path="src/main.py", start_line=1)],
    )
    plan = FixPlan(
        finding_id=finding.id, root_cause="Bug", objective="Fix",
        files_expected_to_change=["src/main.py"],
        ordered_changes=[OrderedChangeStep(
            step_number=1, target_file="src/main.py",
            description="Fix", rationale="Resolve issue",
        )], validation_plan=["pytest"],
    )
    manifest = RepositoryManifest(
        repository_url="https://github.com/example/repo",
        commit_hash="a" * 40,
        files=[FileEntry(path="other.py", size_bytes=6)],
    )
    context = AsyncMock()
    with pytest.raises(ValueError, match="not attested"):
        await PatchService().generate_patch_proposal(
            finding, plan, context, str(tmp_path), manifest=manifest,
        )
    context.build_context_bundle.assert_not_called()
