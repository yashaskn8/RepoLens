"""Offline, explicitly dated official-reference catalog for supported detectors."""
from app.planning.model_free import supports_model_free_plan
from app.research.schemas import ResearchEvidence, ResearchResult, SourceTier

_REFERENCES = {
    "PYTHON_DUPLICATE_BINDING": (
        ("https://docs.python.org/3.12/library/ast.html#ast.parse",
         "Python compilation and abstract syntax trees",
         "A parsed syntax tree can still be rejected when compiled. Verify the compiler diagnostic on the source."),
    ),
    "ASYNC_DELAY_DISCARDED": (
        ("https://docs.python.org/3.12/library/asyncio-task.html#sleeping",
         "Python asyncio sleep",
         "Awaiting asyncio.sleep suspends the current task. Calling it alone does not run the coroutine."),
    ),
    "COROUTINE_PROTOCOL_RETURN": (
        ("https://docs.python.org/3.12/reference/datamodel.html#special-method-names",
         "Python data model and special methods",
         "Python specifies return requirements for special methods independently of their implementation."),
    ),
    "ASYNC_ITERATOR_FACTORY": (
        ("https://docs.python.org/3.12/reference/datamodel.html#asynchronous-iterators",
         "Python asynchronous iterator protocol",
         "Since Python 3.7, __aiter__ must return an asynchronous iterator directly."),
    ),
    "ASYNC_BLOCKING_CALL": (
        ("https://docs.python.org/3.12/library/time.html#time.sleep", "Python 3.12 time documentation", "time.sleep blocks its calling thread."),
        ("https://docs.python.org/3.12/library/asyncio-task.html#asyncio.sleep", "Python 3.12 asyncio task documentation", "Awaiting asyncio.sleep suspends the task and permits other tasks to run."),
    ),
    "UNAWAITED_ASYNC_CALL": (
        ("https://docs.python.org/3.12/library/asyncio-task.html#coroutines", "Python 3.12 coroutine documentation", "Calling a coroutine does not by itself schedule its execution; awaiting it is one supported execution mechanism."),
    ),
    "ROUNDING_UNIT_BOUNDARY": (
        ("https://docs.python.org/3.12/library/string.html#format-specification-mini-language", "Python 3.12 format specification documentation", "Numeric formatting supports precision and rounding; an application-specific unit normalization contract is separate."),
    ),
    "MUTABLE_DEFAULT_MUTATION": (
        ("https://docs.python.org/3.12/reference/compound_stmts.html#function-definitions", "Python 3.12 function definitions", "Default argument expressions are evaluated at definition time; mutations of a shared default can affect subsequent calls."),
    ),
    "BROAD_EXCEPTION_SWALLOW": (
        ("https://docs.python.org/3.12/tutorial/errors.html#handling-exceptions", "Python 3.12 exception handling documentation", "Handle expected exception types specifically and consider propagating unexpected errors."),
    ),
}


def documented_reference(finding, manifest=None):
    if not supports_model_free_plan(finding) or finding.detector_id not in _REFERENCES:
        raise ValueError("No curated deterministic research reference is available.")
    for evidence in finding.evidences:
        if manifest is None or not any(
            entry.path == evidence.file_path and not entry.is_binary and entry.skipped_reason is None
            and entry.language == "python" and 1 <= evidence.start_line <= entry.lines_count
            and (evidence.end_line is None or evidence.start_line <= evidence.end_line <= entry.lines_count)
            for entry in manifest.files
        ):
            raise ValueError("Research target is absent from the authorized manifest.")
    refs = [ResearchEvidence(source_url=url, source_title=title,
        supported_claim=claim,
        retrieved_date="2026-12-12" if finding.detector_id in {
            "ASYNC_ITERATOR_FACTORY", "COROUTINE_PROTOCOL_RETURN", "ASYNC_DELAY_DISCARDED",
            "PYTHON_DUPLICATE_BINDING"} else "2026-12-04",
        source_tier=SourceTier.OFFICIAL_DOCS)
        for url, title, claim in _REFERENCES[finding.detector_id]]
    return ResearchResult(
        finding_id=finding.id, target_framework="Python",
        migration_summary="Curated official documentation snapshot; no live lookup or version recommendation was performed.",
        repository_impact="The confirmed detector identifies a local correctness concern. Review the cited behavior and validate compatibility with the intended application contract.",
        evidences=refs,
    )
