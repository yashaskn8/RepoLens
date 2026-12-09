"""Model-free reference lookup and narrowly scoped patch proposal regressions."""
import hashlib
from uuid import uuid4

import pytest

from app.ingestion.schemas import FileEntry, RepositoryManifest
from app.patching.model_free import build_model_free_patch
from app.planning.model_free import build_model_free_plan
from app.research.model_free import documented_reference
from app.schemas.enums import Severity, VerificationVerdict
from app.schemas.evidence import Evidence
from app.schemas.finding import Finding

SOURCE = "import asyncio\nimport time\n\nasync def run():\n    time.sleep(1)\n"


def fixture(source=SOURCE):
    finding = Finding(scan_id=uuid4(), title="Blocking delay", description="Observed delay",
        severity=Severity.MEDIUM, verification_verdict=VerificationVerdict.CONFIRMED,
        source_tool="repolens-python-correctness", detector_kind="static_scanner",
        detector_id="ASYNC_BLOCKING_CALL", evidences=[Evidence(file_path="main.py", start_line=5, end_line=5)])
    manifest = RepositoryManifest(repository_url="https://github.com/example/project", commit_hash="a"*40,
        files=[FileEntry(path="main.py", language="python", lines_count=len(source.splitlines()), size_bytes=len(source.encode()),
        content_sha256=hashlib.sha256(source.encode()).hexdigest())])
    return finding, manifest, build_model_free_plan(finding, manifest=manifest)


def test_source_attested_patch_proposal():
    finding, manifest, plan = fixture()
    proposal = build_model_free_patch(finding, plan, {"main.py": SOURCE}, manifest)
    assert proposal.validation_report.is_valid
    assert "+    await asyncio.sleep(1)" in proposal.unified_diff
    assert proposal.model_metadata is None
    assert proposal.plan_id == plan.id


@pytest.mark.parametrize("source", [
    SOURCE.replace("import asyncio", "import asyncio as other"),
    SOURCE.replace("run()", "run(asyncio)"),
    SOURCE.replace("time.sleep(1)", "time.sleep(1); print(1)"),
    SOURCE.replace("time.sleep(1)", "time.sleep(2)"),
])
def test_patch_rejects_unsupported_or_changed_source(source):
    finding, manifest, plan = fixture()
    with pytest.raises(ValueError, match="No supported"):
        build_model_free_patch(finding, plan, {"main.py": source}, manifest)


def test_curated_research_is_dated_not_live():
    finding, manifest, _ = fixture()
    result = documented_reference(finding, manifest)
    assert result.recommended_version is None and result.model_metadata is None
    assert len(result.evidences) == 2
    assert "no live lookup" in result.migration_summary
    assert all(x.source_url.startswith("https://docs.python.org/3.12/") for x in result.evidences)


COROUTINE_SOURCE = "async def work():\n    return 1\n\nasync def run():\n    work()\n"


def test_model_free_coroutine_proposal():
    finding, manifest, _ = fixture(COROUTINE_SOURCE)
    finding.detector_id = "UNAWAITED_ASYNC_CALL"
    plan = build_model_free_plan(finding, manifest=manifest)
    proposal = build_model_free_patch(finding, plan, {"main.py": COROUTINE_SOURCE}, manifest)
    assert proposal.validation_report.is_valid
    assert "+    await work()" in proposal.unified_diff
    assert proposal.model_metadata is None


def test_model_free_coroutine_proposal_rejects_sync_caller():
    source = COROUTINE_SOURCE.replace("async def run", "def run")
    finding, manifest, _ = fixture(source)
    finding.detector_id = "UNAWAITED_ASYNC_CALL"
    plan = build_model_free_plan(finding, manifest=manifest)
    with pytest.raises(ValueError, match="No supported"):
        build_model_free_patch(finding, plan, {"main.py": source}, manifest)


@pytest.mark.parametrize("detector", ["UNAWAITED_ASYNC_CALL", "ROUNDING_UNIT_BOUNDARY"])
def test_extended_plans_and_curated_references(detector):
    finding, manifest, _ = fixture()
    finding.detector_id = detector
    plan = build_model_free_plan(finding, manifest=manifest)
    assert plan.validation_report.is_valid
    assert plan.assumptions
    result = documented_reference(finding, manifest)
    assert result.evidences and result.recommended_version is None
    assert result.model_metadata is None


def test_reference_rejects_out_of_range_location():
    finding, manifest, _ = fixture()
    finding.evidences[0].start_line = 100
    with pytest.raises(ValueError, match="authorized manifest"):
        documented_reference(finding, manifest)


def test_mutable_default_candidate_is_source_attested_and_requires_review():
    source = "def collect(items=[]):\n    items.append(1)\n    return items\n"
    finding = Finding(scan_id=uuid4(), title="Shared default", description="Observed mutation",
        severity=Severity.MEDIUM, verification_verdict=VerificationVerdict.CONFIRMED,
        source_tool="repolens-python-correctness", detector_kind="static_scanner",
        detector_id="MUTABLE_DEFAULT_MUTATION",
        evidences=[Evidence(file_path="main.py", start_line=1, end_line=1)])
    manifest = RepositoryManifest(repository_url="https://github.com/example/project", commit_hash="a"*40,
        files=[FileEntry(path="main.py", language="python", lines_count=3, size_bytes=len(source.encode()),
        content_sha256=hashlib.sha256(source.encode()).hexdigest())])
    plan = build_model_free_plan(finding, manifest=manifest)
    proposal = build_model_free_patch(finding, plan, {"main.py": source}, manifest)
    assert proposal.validation_report.is_valid
    assert "+def collect(items=None):" in proposal.unified_diff
    assert "+        items = []" in proposal.unified_diff
    assert "Explicit None" in proposal.expected_behavior_change
    assert proposal.model_metadata is None
    with pytest.raises(ValueError, match="No supported"):
        build_model_free_patch(finding, plan, {"main.py": source.replace("append(1)", "append(2)")}, manifest)


@pytest.mark.parametrize("exception", ["Exception", "BaseException", None])
def test_broad_handler_propagation_candidate(exception):
    header = "except:" if exception is None else f"except {exception}:"
    source = f"def run():\n    try:\n        work()\n    {header}\n        pass\n"
    finding, manifest, _ = fixture(source)
    finding.detector_id = "BROAD_EXCEPTION_SWALLOW"
    finding.evidences[0].start_line = 4
    finding.evidences[0].end_line = 4
    plan = build_model_free_plan(finding, manifest=manifest)
    proposal = build_model_free_patch(finding, plan, {"main.py": source}, manifest)
    assert proposal.validation_report.is_valid
    assert "+        raise" in proposal.unified_diff
    assert "Previously swallowed exceptions" in proposal.expected_behavior_change
    assert proposal.model_metadata is None


@pytest.mark.parametrize("source", [
    "def run():\n    try:\n        work()\n    except ValueError:\n        pass\n",
    "def run():\n    try:\n        work()\n    except Exception:\n        pass # keep comment\n",
    "def run():\n    try:\n        work()\n    except Exception:\n        pass\n        pass\n",
])
def test_handler_candidate_rejects_unsupported_source(source):
    finding, manifest, _ = fixture(source)
    finding.detector_id = "BROAD_EXCEPTION_SWALLOW"
    finding.evidences[0].start_line = 4
    finding.evidences[0].end_line = 4
    plan = build_model_free_plan(finding, manifest=manifest)
    with pytest.raises(ValueError, match="No supported"):
        build_model_free_patch(finding, plan, {"main.py": source}, manifest)


def test_two_independent_evidenced_files_generate_one_atomic_candidate():
    finding, manifest, _ = fixture()
    second = manifest.files[0].model_copy(update={"path": "other.py"})
    manifest.files.append(second)
    finding.evidences.append(Evidence(file_path="other.py", start_line=5, end_line=5))
    plan = build_model_free_plan(finding, manifest=manifest)
    proposal = build_model_free_patch(finding, plan, {"main.py": SOURCE, "other.py": SOURCE}, manifest)
    assert proposal.validation_report.is_valid
    assert set(proposal.files_modified) == {"main.py", "other.py"}
    assert proposal.unified_diff.count("+    await asyncio.sleep(1)") == 2
    with pytest.raises(ValueError, match="No supported"):
        build_model_free_patch(finding, plan, {"main.py": SOURCE, "other.py": SOURCE.replace("sleep(1)", "sleep(2)")}, manifest)


def test_revision_preserves_explicit_none_in_trusted_fixture():
    from app.patching.model_free import REVISION_COMMAND
    from app.patching.applier import apply_unified_diff_to_directory
    from tempfile import TemporaryDirectory
    from pathlib import Path
    source = "def collect(items=[]):\n    items.append(1)\n    return items\n\n\n"
    finding, manifest, _ = fixture(source)
    finding.detector_id = "MUTABLE_DEFAULT_MUTATION"
    finding.evidences[0].start_line = 1
    finding.evidences[0].end_line = 1
    plan = build_model_free_plan(finding, manifest=manifest)
    baseline = build_model_free_patch(finding, plan, {"main.py": source}, manifest)
    revised = build_model_free_patch(finding, plan, {"main.py": source}, manifest, revision_command=REVISION_COMMAND)
    assert revised.validation_report.is_valid and revised.unified_diff != baseline.unified_diff
    expected = "_repolens_missing_default = object()\ndef collect(items=_repolens_missing_default):\n    if items is _repolens_missing_default:\n        items = []\n    items.append(1)\n    return items\n\n\n"
    with TemporaryDirectory() as root:
        path = Path(root) / "main.py"
        path.write_bytes(source.encode())
        patched = apply_unified_diff_to_directory(revised.unified_diff, root)["main.py"]
        assert patched == expected
        # Execute only an exact, test-authored fixture after byte equality.
        original_ns, revised_ns = {}, {}
        exec(source, original_ns)
        exec(expected, revised_ns)
        fn = revised_ns["collect"]
        assert fn() == [1] and fn() == [1]
        given = [2]
        assert fn(given) is given and given == [2, 1]
        for candidate in (original_ns["collect"], fn):
            with pytest.raises(AttributeError):
                candidate(None)
    with pytest.raises(ValueError, match="No supported"):
        build_model_free_patch(finding, plan, {"main.py": source}, manifest, revision_command="arbitrary feedback")
