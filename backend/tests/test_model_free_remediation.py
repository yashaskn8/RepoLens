"""Model-free planning must remain evidence-bound and must not call inference."""
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.core.config import get_settings
from app.ingestion.schemas import FileEntry, RepositoryManifest
from app.planning.agent import FixPlannerAgent
from app.planning.model_free import build_model_free_plan, supports_model_free_plan
from app.research.agent import ResearchAgent
from app.research.schemas import ResearchQuery
from app.schemas.enums import Severity, VerificationVerdict
from app.schemas.evidence import Evidence
from app.schemas.finding import Finding


def _finding(**overrides):
    data = dict(
        scan_id=uuid4(), title="Synchronous delay", description="Observed call",
        severity=Severity.MEDIUM, verification_verdict=VerificationVerdict.CONFIRMED,
        detector_kind="static_scanner", detector_id="ASYNC_BLOCKING_CALL",
        source_tool="repolens-python-correctness",
        evidences=[Evidence(file_path="main.py", start_line=2, end_line=2)],
    )
    return Finding(**(data | overrides))


@pytest.mark.asyncio
async def test_supported_plan_without_generation(monkeypatch):
    monkeypatch.setattr(get_settings(), "AI_EXECUTION_MODE", "DETERMINISTIC")
    router = AsyncMock()
    finding = _finding()
    manifest = RepositoryManifest(repository_url="https://github.com/example/repo",
        commit_hash="a" * 40, files=[FileEntry(path="main.py", language="python", lines_count=3)])
    plan = await FixPlannerAgent(router=router).plan(finding, None, manifest=manifest)
    assert plan.finding_id == finding.id
    assert plan.files_expected_to_change == ["main.py"]
    assert plan.validation_report.is_valid
    assert plan.model_metadata is None
    assert plan.assumptions
    router.generate.assert_not_awaited()


@pytest.mark.parametrize("override", [
    {"verification_verdict": VerificationVerdict.POSSIBLE},
    {"source_tool": "other"},
    {"detector_id": "UNKNOWN"},
    {"evidences": []},
])
def test_unsupported_plan_stays_unavailable(override):
    finding = _finding(**override)
    assert not supports_model_free_plan(finding)
    with pytest.raises(ValueError, match="No qualified"):
        build_model_free_plan(finding)


def test_plan_rejects_missing_source():
    manifest = RepositoryManifest(repository_url="https://github.com/example/repo",
        commit_hash="a" * 40, files=[FileEntry(path="other.py")])
    with pytest.raises(ValueError, match="authorized source"):
        build_model_free_plan(_finding(), manifest=manifest)


@pytest.mark.asyncio
async def test_research_explicitly_unavailable_without_model(monkeypatch):
    monkeypatch.setattr(get_settings(), "AI_EXECUTION_MODE", "DETERMINISTIC")
    router = AsyncMock()
    with pytest.raises(RuntimeError, match="no qualified deterministic"):
        await ResearchAgent(router=router).research(ResearchQuery(
            target_framework="General", issue_summary="Check compatibility"))
    router.generate.assert_not_awaited()


@pytest.mark.asyncio
async def test_model_free_planning_service_does_not_require_retrieval(monkeypatch):
    from app.planning.service import FixPlanningService

    monkeypatch.setattr(get_settings(), "AI_EXECUTION_MODE", "DETERMINISTIC")
    context = AsyncMock()
    agent = AsyncMock()
    finding = _finding()
    manifest = RepositoryManifest(repository_url="https://github.com/example/repo",
        commit_hash="a" * 40, files=[FileEntry(path="main.py", language="python", lines_count=3)])
    plan = await FixPlanningService(agent=agent).create_fix_plan(
        finding, context_engine=context, manifest=manifest,
    )
    assert plan.finding_id == finding.id
    assert plan.validation_report.is_valid
    context.build_context_bundle.assert_not_awaited()
    agent.plan.assert_not_awaited()


@pytest.mark.parametrize("metadata", [
    {"is_binary": True}, {"skipped_reason": "excluded"},
    {"language": "text"}, {"lines_count": 1},
])
def test_plan_requires_analyzed_source_and_valid_location(metadata):
    entry = FileEntry(**({"path": "main.py", "language": "python", "lines_count": 3} | metadata))
    manifest = RepositoryManifest(repository_url="https://github.com/example/repo",
        commit_hash="a" * 40, files=[entry])
    with pytest.raises(ValueError, match="authorized source"):
        build_model_free_plan(_finding(), manifest=manifest)

def test_model_free_capabilities_distinguish_plan_patch_and_retired_rule():
    from app.remediation.capability import remediation_capability
    supported = remediation_capability(_finding(), mode="DETERMINISTIC")
    assert supported["research"] and supported["plan"] and supported["patch"]
    assert not supported["revision"]
    mutable = remediation_capability(_finding(detector_id="MUTABLE_DEFAULT_MUTATION"), mode="DETERMINISTIC")
    assert mutable["research"] and mutable["plan"] and mutable["patch"]
    retired = _finding(source_tool="repolens-secret", detector_kind="deterministic_secret",
                       detector_id="iac.security.hardcoded-credentialid",
                       mitigation_guidance="Obsolete guidance")
    for mode in ("DETERMINISTIC", "HYBRID"):
        result = remediation_capability(retired, mode=mode)
        assert not any(result[key] for key in ("research", "plan", "patch", "revision"))
        assert result["guidance"] is None and "Rescan" in result["reason"]


def test_mutable_default_plan_requires_authorized_source():
    finding = _finding(detector_id="MUTABLE_DEFAULT_MUTATION")
    manifest = RepositoryManifest(repository_url="https://github.com/example/repo",
        commit_hash="a" * 40, files=[FileEntry(path="main.py", language="python", lines_count=3)])
    plan = build_model_free_plan(finding, manifest=manifest)
    assert plan.validation_report.is_valid
    assert "shared state" in plan.objective


def test_unsupported_confirmed_finding_has_review_guidance_not_fake_patch():
    from app.remediation.capability import remediation_capability
    finding = _finding(detector_id="UNKNOWN", mitigation_guidance=None)
    result = remediation_capability(finding, mode="DETERMINISTIC")
    assert not any(result[key] for key in ("research", "plan", "patch", "revision"))
    assert "No detector-specific edit" in result["guidance"]
    finding.mitigation_guidance = "Recorded mitigation"
    assert remediation_capability(finding, mode="DETERMINISTIC")["guidance"] == "Recorded mitigation"
