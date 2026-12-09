"""Conservative planning for a small set of source-issued correctness facts."""
from app.planning.schemas import FixPlan, FixScope, OrderedChangeStep
from app.planning.validator import validate_fix_plan
from app.schemas.enums import VerificationVerdict
from app.schemas.finding import Finding

_RULES = {
    "ASYNC_BLOCKING_CALL": (
        "A source-issued detector identifies a synchronous delay in an asynchronous function.",
        "Review the delay and replace it with an awaited asynchronous equivalent where behavior permits.",
        "Verify the delay semantics, cancellation behavior, and asynchronous responsiveness in trusted tests.",
    ),
    "UNAWAITED_ASYNC_CALL": (
        "A source-issued detector identifies a coroutine result discarded without awaiting or scheduling.",
        "Establish the intended execution and task ownership; await the coroutine or use an appropriate owned task where the contract permits.",
        "Verify ordering, exception propagation, cancellation, and caller behavior in trusted tests.",
    ),
    "ROUNDING_UNIT_BOUNDARY": (
        "A source-issued numeric witness shows a rounded quantity reaching its current unit boundary.",
        "Establish the intended output normalization contract before deciding whether to carry into the next unit.",
        "Check values just below, at, and above the boundary, including the declared rounding precision, in trusted tests.",
    ),
    "MUTABLE_DEFAULT_MUTATION": (
        "A source-issued detector identifies mutation of a shared default collection.",
        "Confirm whether shared state is intentional; if not, initialize a fresh collection per call while preserving caller-supplied values.",
        "Verify omitted arguments, explicit arguments, repeated calls and compatibility with the existing signature in trusted tests.",
    ),
    "BROAD_EXCEPTION_SWALLOW": (
        "A source-issued detector identifies a broad handler that discards caught errors.",
        "Review the intended exception contract and handle expected failures explicitly.",
        "Verify expected error handling, propagation, cleanup, and existing caller behavior in trusted tests.",
    ),
}


def supports_model_free_plan(finding: Finding) -> bool:
    return bool(
        finding.verification_verdict == VerificationVerdict.CONFIRMED
        and finding.source_tool == "repolens-python-correctness"
        and finding.detector_kind == "static_scanner"
        and finding.detector_id in _RULES
        and finding.evidences
        and finding.evidences[0].file_path.endswith(".py")
        and finding.evidences[0].start_line is not None
    )


def build_model_free_plan(finding: Finding, *, manifest=None, context_bundle=None, repository_graph=None) -> FixPlan:
    if not supports_model_free_plan(finding):
        raise ValueError("No qualified deterministic fix plan is available for this finding.")
    evidence = finding.evidences[0]
    path = evidence.file_path
    if manifest is None or not any(
        entry.path == path and not entry.is_binary and entry.skipped_reason is None
        and entry.language == "python" and entry.lines_count >= evidence.start_line
        and (evidence.end_line is None or evidence.start_line <= evidence.end_line <= entry.lines_count)
        for entry in manifest.files
    ):
        raise ValueError("Deterministic plan lacks authorized source evidence.")
    root, objective, check = _RULES[finding.detector_id]
    plan = FixPlan(
        finding_id=finding.id,
        root_cause=root,
        objective=objective,
        files_expected_to_change=[path],
        ordered_changes=[OrderedChangeStep(
            step_number=1, target_file=path, description=objective,
            rationale=root,
        )],
        validation_plan=[check],
        estimated_scope=FixScope.FUNCTION,
        assumptions=["A maintainer must confirm the intended behavior before editing."],
        regression_risks=["Behavioral compatibility has not been established by static evidence."],
    )
    plan.validation_report = validate_fix_plan(
        plan=plan, finding=finding, manifest=manifest,
        context_bundle=context_bundle, repository_graph=repository_graph,
    )
    if not plan.validation_report.is_valid:
        raise ValueError("Deterministic plan lacks authorized source evidence.")
    return plan
