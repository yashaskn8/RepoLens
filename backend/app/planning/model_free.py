"""Conservative planning for a small set of source-issued correctness facts."""
from app.planning.schemas import FixPlan, FixScope, OrderedChangeStep
from app.planning.validator import validate_fix_plan
from app.schemas.enums import VerificationVerdict
from app.schemas.finding import Finding
from app.patching.route_repair import supports_route_plan, route_match

_RULES = {
    "PYTHON_DUPLICATE_BINDING": (
        "The source repeats a binding in one Python call or parameter list.",
        "Keep one copy only if the values are identical literals. Review conflicting values and parameter intent.",
        "Recompile the module and verify the affected call or signature with trusted tests.",
    ),
    "ASYNC_DELAY_DISCARDED": (
        "A standalone asyncio delay produces a coroutine without scheduling it.",
        "Await the existing delay in the calling coroutine if the intended behavior is to suspend.",
        "Validate the delay, cancellation, ordering and cleanup behavior in trusted asynchronous tests.",
    ),
    "COROUTINE_PROTOCOL_RETURN": (
        "A synchronous Python protocol receives a coroutine before the method body executes.",
        "Review how to satisfy the return contract and explicitly sequence asynchronous work.",
        "Verify protocol invocation and return type, including initialization and failure paths.",
    ),
    "ASYNC_ITERATOR_FACTORY": (
        "An asynchronous iterator factory creates a coroutine instead of returning an async iterator directly.",
        "Return the iterator immediately if __anext__ already supplies the asynchronous operation.",
        "Check async iteration, exhaustion, explicit calls and compatibility with supported Python versions.",
    ),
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
    if supports_route_plan(finding):
        return True
    return bool(
        finding.verification_verdict == VerificationVerdict.CONFIRMED
        and finding.source_tool == "repolens-python-correctness"
        and finding.detector_kind == "static_scanner"
        and finding.detector_id in _RULES
        and finding.evidences
        and len(finding.evidences) <= 8
        and len({ev.file_path for ev in finding.evidences}) == len(finding.evidences)
        and all(ev.file_path.endswith(".py") and ev.start_line is not None for ev in finding.evidences)
    )


def build_model_free_plan(finding: Finding, *, manifest=None, context_bundle=None, repository_graph=None) -> FixPlan:
    if not supports_model_free_plan(finding):
        raise ValueError("No qualified deterministic fix plan is available for this finding.")
    route = supports_route_plan(finding)
    if route:
        if route_match(finding, manifest) is None:
            raise ValueError("Deterministic plan lacks authorized source evidence for a unique read route.")
        root = "A recorded frontend read request does not match the unique backend read route."
        objective = "Align the literal client method only if the maintainer confirms the response contract."
        check = "Validate the route match and response-body behavior in trusted integration tests."
    else:
        root, objective, check = _RULES[finding.detector_id]
    paths = [ev.file_path for ev in finding.evidences]
    for evidence in finding.evidences:
        if manifest is None or not any(
            entry.path == evidence.file_path and not entry.is_binary and entry.skipped_reason is None
            and entry.language in ({"typescript", "javascript", "tsx", "jsx"} if route else {"python"})
            and 1 <= evidence.start_line <= entry.lines_count
            and (evidence.end_line is None or evidence.start_line <= evidence.end_line <= entry.lines_count)
            for entry in manifest.files
        ):
            raise ValueError("Deterministic plan lacks authorized source evidence.")
    plan = FixPlan(
        finding_id=finding.id, root_cause=root, objective=objective,
        files_expected_to_change=paths,
        ordered_changes=[OrderedChangeStep(step_number=index, target_file=path,
            description=objective, rationale=root) for index, path in enumerate(paths, 1)],
        validation_plan=[check],
        estimated_scope=FixScope.CROSS_FILE if len(paths) > 1 else FixScope.FUNCTION,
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
