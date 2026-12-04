"""Offline, explicitly dated official-reference catalog for supported detectors."""
from app.planning.model_free import supports_model_free_plan
from app.research.schemas import ResearchEvidence, ResearchResult, SourceTier

_REFERENCES = {
    "ASYNC_BLOCKING_CALL": (
        ("https://docs.python.org/3.12/library/time.html#time.sleep", "Python 3.12 time documentation", "time.sleep blocks its calling thread."),
        ("https://docs.python.org/3.12/library/asyncio-task.html#asyncio.sleep", "Python 3.12 asyncio task documentation", "Awaiting asyncio.sleep suspends the task and permits other tasks to run."),
    ),
    "BROAD_EXCEPTION_SWALLOW": (
        ("https://docs.python.org/3.12/tutorial/errors.html#handling-exceptions", "Python 3.12 exception handling documentation", "Handle expected exception types specifically and consider propagating unexpected errors."),
    ),
}


def documented_reference(finding, manifest=None):
    if not supports_model_free_plan(finding):
        raise ValueError("No curated deterministic research reference is available.")
    path = finding.evidences[0].file_path
    if manifest is None or not any(
        entry.path == path and not entry.is_binary and entry.skipped_reason is None
        for entry in manifest.files
    ):
        raise ValueError("Research target is absent from the authorized manifest.")
    refs = [ResearchEvidence(source_url=url, source_title=title,
        supported_claim=claim, retrieved_date="2026-12-04", source_tier=SourceTier.OFFICIAL_DOCS)
        for url, title, claim in _REFERENCES[finding.detector_id]]
    return ResearchResult(
        finding_id=finding.id, target_framework="Python",
        migration_summary="Curated official documentation snapshot; no live lookup or version recommendation was performed.",
        repository_impact="The confirmed detector identifies a local correctness concern. Review the cited behavior and validate compatibility with the intended application contract.",
        evidences=refs,
    )
