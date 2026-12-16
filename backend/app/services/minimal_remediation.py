"""Deterministic minimal causal remediation and correction-scope minimization engine.

Empowers developers with exact, evidence-backed remediation guidance without
LLM-generated code or speculative rewrites:
  - WHY:  Violated mathematical/behavioral invariant & root cause
  - WHERE: Exact origin symbol, fault line, causal slice, and affected graph callers
  - WHEN: Concrete triggering inputs, state trace, or path condition
  - WHAT: Smallest semantically sufficient correction scope (or explicit uncertainty)
  - HOW:  Independent verification checklist & deterministic patch verification

Strictly fail-closed: when a defect is CONDITIONAL, UNRESOLVED, or lacks an
attested proof obligation, the engine reports UNCERTAIN_REMEDIATION_SCOPE and
explains what must be established rather than inventing a fix.
"""

from __future__ import annotations

import ast
import copy
import difflib
import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from app.agent_runtime.deepresolve_contracts import attested_contract_analysis
from app.agent_runtime.deepresolve_invariants import discover_invariant_defects
from app.agent_runtime.evidence_authority import classify_evidence_tier
from app.agent_runtime.semantic_core import detect_python_resource_and_finally_defects
from app.graph.schemas import EdgeKind
from app.services.causal_investigation import SourceReference


@dataclass(frozen=True)
class AffectedDependency:
    caller_node: str
    file_path: str | None
    call_site_line: int | None
    relationship: str


@dataclass(frozen=True)
class MinimalRemediationBrief:
    status: Literal["SOUND_MINIMAL_REMEDIATION", "UNCERTAIN_REMEDIATION_SCOPE"]
    defect_code: str
    why: str
    where: dict[str, Any]
    when: str
    what: dict[str, Any]
    how_to_verify: list[str]
    affected_dependencies: list[AffectedDependency] = field(default_factory=list)
    uncertainty_reasons: list[str] = field(default_factory=list)
    llm_used: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "defect_code": self.defect_code,
            "why": self.why,
            "where": self.where,
            "when": self.when,
            "what": self.what,
            "how_to_verify": self.how_to_verify,
            "affected_dependencies": [asdict(d) for d in self.affected_dependencies],
            "uncertainty_reasons": self.uncertainty_reasons,
            "llm_used": self.llm_used,
        }


@dataclass(frozen=True)
class CorrectionVerification:
    verified: bool
    defect_eliminated: bool
    disproval_established: bool
    introduced_regressions: list[str]
    changed_lines: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_MINIMAL_OBLIGATIONS: dict[str, dict[str, Any]] = {
    "ZERO_DIVISOR": {
        "invariant": "Divisor expression must be provably non-zero on every reaching path.",
        "minimal_change": "Dominate the division with a zero/equality guard (e.g. early return or non-zero branch) without mutating divisor operands between guard and division.",
        "verification": [
            "Execute the triggering input/equal-timestamp boundary and confirm no ZeroDivisionError is raised.",
            "Verify no variable reassignment or container mutation occurs between the guard and the division.",
        ],
    },
    "NEGATIVE_FORMAT_PRECISION": {
        "invariant": "Dynamic precision passed to built-in format() must be a non-negative integer (>= 0).",
        "minimal_change": "Clamp the computed precision expression directly at the format call using unshadowed max(0, expr).",
        "verification": [
            "Invoke the function with the recorded witness inputs and confirm format() succeeds without ValueError.",
            "Confirm higher-precision positive inputs preserve identical formatted output.",
        ],
    },
    "LARGE_INTEGER_ROUNDING": {
        "invariant": "Exact integers at or above 2**53 must not be narrowed to IEEE-754 float before unit-boundary comparisons.",
        "minimal_change": "Guard float(value) strictly behind isinstance(value, str) (or perform boundary comparisons in exact integer arithmetic).",
        "verification": [
            "Test exact integer boundary values (>= 2**53 and 1000**6 / 1024**6) and confirm the unit rollover branch matches exact integer comparison.",
            "Confirm string numeric inputs still parse as before.",
        ],
    },
    "NEGATIVE_TIMEDELTA_NORMALIZATION": {
        "invariant": "Magnitude decomposition of negative timedelta values must normalize the whole timedelta before reading .days and .seconds.",
        "minimal_change": "Normalize with delta = abs(delta) once before reading delta.days or delta.seconds (without reassigning delta afterward).",
        "verification": [
            "Test negative durations (e.g. timedelta(seconds=-1), timedelta(seconds=-3601)) and confirm magnitude matches abs(delta).",
        ],
    },
    "DEPENDENT_STREAM_FINALIZATION_ORDER": {
        "invariant": "Dependent buffered/wrapper streams must flush and close strictly before their backing stream is closed.",
        "minimal_change": "Add a __del__ finalizer on the owning class that unconditionally closes every dependent wrapper stream strictly before closing the backing stream.",
        "verification": [
            "Destroy an owning instance (and test explicit garbage collection) and confirm no ValueError ('I/O operation on closed file') occurs during finalization.",
        ],
    },
    "EMPTY_PREFIX_SEPARATOR": {
        "invariant": "Formatting an optional prefix with a suffix must not emit a leading separator when the prefix is empty.",
        "minimal_change": "Guard the separator interpolation with a positive truthiness check on the prefix variable and emit the unprefixed suffix when empty.",
        "verification": [
            "Call the formatter with an empty prefix ('') and active suffix flag; confirm the returned string has no leading whitespace separator.",
            "Call with a non-empty prefix and confirm the separator is still inserted.",
        ],
    },
    "RESOURCE_CLOSE_BEFORE_OPEN": {
        "invariant": "Child resources started in open() must not be shut down by close() before open() has executed.",
        "minimal_change": "Initialize an explicit boolean lifecycle flag to False in __init__, set it True in open(), and return early in close() when not set.",
        "verification": [
            "Instantiate the owner and call close() without calling open(); confirm child worker/buffer shutdown is skipped cleanly.",
            "Call open() followed by close() and confirm normal child shutdown executes.",
        ],
    },
    "OUTPUT_CONTRACT_VIOLATION": {
        "invariant": "Rendered output must preserve documented terminator and line-boundary contracts across empty and trailing-newline inputs.",
        "minimal_change": "Preserve caller-supplied terminators on empty input (emit marker only for the default terminator) or split lines with newline-preserving boundaries (re.split(r'(?<=\\n)', text) or splitlines(keepends=True)).",
        "verification": [
            "Test empty input with custom terminator (e.g. end='') and verify the exact custom terminator is emitted.",
            "Test 'x' vs 'x\\n' through the decoder and verify the trailing newline boundary is preserved.",
        ],
    },
    "CONTRADICTORY_BRANCH_GUARD": {
        "invariant": "Every conditional branch guard must be satisfiable under valid program inputs.",
        "minimal_change": "Correct the contradictory comparison operator or boolean connective (e.g. replace impossible `and` with `or` or fix inverted bounds).",
        "verification": [
            "Add unit tests exercising inputs both inside and outside the intended boundary and confirm the branch executes when expected.",
        ],
    },
    "DUPLICATE_BRANCH_CONDITION": {
        "invariant": "Each elif branch must test a distinct condition not already subsumed by an earlier branch.",
        "minimal_change": "Replace the duplicate elif condition with the intended distinct predicate or remove the dead branch.",
        "verification": [
            "Verify every branch in the if/elif chain is reachable under a dedicated unit test.",
        ],
    },
    "UNCONDITIONAL_SELF_RECURSION": {
        "invariant": "Every recursive function must have a reachable base case that terminates without recursing.",
        "minimal_change": "Add a dominating base-case guard returning a terminal value before the recursive call.",
        "verification": [
            "Call the function on its base input and a small recursive input and verify bounded termination.",
        ],
    },
    "MUTABLE_DEFAULT_STATE_LEAK": {
        "invariant": "Function default arguments must not share mutable state across independent invocations.",
        "minimal_change": "Default the parameter to None and initialize a fresh container inside the function body (`if param is None: param = []`).",
        "verification": [
            "Invoke the function twice omitting the optional argument and verify the second call starts with an empty container.",
        ],
    },
    "CROSS_BOUNDARY_NONE_DEREFERENCE": {
        "invariant": "Values returned as Optional/None across module boundaries must be narrowed before attribute or subscript access (or the upstream producer must uphold its non-None return contract).",
        "minimal_change": "Restore the violated contract at the responsible boundary: either enforce a non-None return in the upstream producer when its declared contract forbids None, or guard the None case at the consumer before dereferencing.",
        "verification": [
            "Exercise the producer path returning None and verify either the producer raises/returns a valid object per contract or the consumer handles None without AttributeError.",
        ],
    },
    "CROSS_BOUNDARY_ZERO_DIVISOR": {
        "invariant": "A denominator produced across a module boundary must be proven non-zero before division.",
        "minimal_change": "Enforce a positive/non-zero postcondition in the upstream producer if zero is invalid, or guard the zero branch before division at the consumer.",
        "verification": [
            "Test the producer returning 0 and verify the downstream division handles or rejects the zero denominator cleanly.",
        ],
    },
    "UPSTREAM_EMPTY_COLLECTION_ZERO_DIVISOR": {
        "invariant": "Aggregations dividing by len(collection) must remain valid when upstream filters produce an empty collection.",
        "minimal_change": "Establish whether an empty filtered result is an upstream invariant breach or a valid empty domain, then either prevent empty emission upstream or guard `not collection` before dividing by `len(collection)`.",
        "verification": [
            "Run the pipeline with inputs that match zero filter elements and confirm no ZeroDivisionError occurs.",
        ],
    },
    "CROSS_MODULE_CONTRACT_CONTRADICTION": {
        "invariant": "Composed producer postconditions must satisfy downstream consumer preconditions across module boundaries.",
        "minimal_change": "Align the shared interface contract: either tighten the producer's return postcondition or add explicit domain validation at the consumer boundary.",
        "verification": [
            "Add an integration test exercising the exact cross-module call path with the recorded boundary value.",
        ],
    },
    "CACHE_INVALIDATION_ASYMMETRY": {
        "invariant": "Cache write, read, and invalidation paths must derive keys using the exact same normalization function.",
        "minimal_change": "Route both write and invalidation through a single shared key-normalization helper so identical logical keys map identically.",
        "verification": [
            "Store a mixed-case or whitespace-padded key, call invalidate with the same input, and assert the cached entry is evicted.",
        ],
    },
    "PARTIAL_STATE_MUTATION_ON_ERROR": {
        "invariant": "State transitions that can raise validation errors must remain atomic (no persistent fields mutated before validation succeeds, or full rollback on error).",
        "minimal_change": "Move every raising validation check ahead of the first `self.<attr>` mutation (or add explicit rollback in an exception handler).",
        "verification": [
            "Trigger the failing validation branch and assert all object attributes remain identical to their pre-call snapshot.",
        ],
    },
    "SHARED_MUTABLE_ALIAS_CORRUPTION": {
        "invariant": "Encapsulated mutable collections must not share mutable object identity across constructor or read-accessor boundaries.",
        "minimal_change": "Return or store a defensive copy (or immutable view/tuple) at the boundary where the mutable container crosses ownership.",
        "verification": [
            "Mutate the caller's input or returned view and assert the internal object state remains unchanged.",
        ],
    },
    "RETURN_CONTRACT_VIOLATION": {
        "invariant": "Every reachable return path of a function must satisfy its declared non-Optional return type annotation.",
        "minimal_change": "Either return a valid value matching the declared return type on the offending path (or raise an explicit domain error), or widen the return annotation to Optional and update callers.",
        "verification": [
            "Exercise the path that previously returned None and verify the return value satisfies the declared contract.",
        ],
    },
    "TEST_CONTRACT_VIOLATION": {
        "invariant": "Function output must match its corroborated behavioral specification on valid inputs.",
        "minimal_change": "Inspect the minimal divergent expression along the recorded replay trace and correct the logic (or update the test specification if the requirement changed).",
        "verification": [
            "Re-run the recorded test case and verify the returned value equals the expected output.",
        ],
    },
    "UNAWAITED_COROUTINE": {
        "invariant": "Every call to an `async def` coroutine must be awaited or explicitly scheduled so its body executes.",
        "minimal_change": "Await the coroutine call (or schedule it explicitly via a task supervisor) at the recorded call site.",
        "verification": [
            "Run the calling path in an async test with warnings-as-errors and assert the coroutine side effect executes and no RuntimeWarning is emitted.",
        ],
    },
    "RESOURCE_DOUBLE_CLOSE": {
        "invariant": "Once `os.fdopen(fd, ...)` takes ownership of an OS file descriptor inside a `with` block, the `with` context manager closes `fd`; error handlers must never call `os.close(fd)` again.",
        "minimal_change": "Track whether `os.fdopen` succeeded (or close `fd` only in an `except` around `os.fdopen(...)` itself before entering the `with` block) so `os.close(fd)` is never executed after `os.fdopen` takes ownership.",
        "verification": [
            "Simulate a write exception inside the `with os.fdopen(...)` block and assert the original write exception propagates intact without `OSError: [Errno 9] Bad file descriptor`.",
        ],
    },
    "FINALLY_EXCEPTION_MASKING": {
        "invariant": "`finally` cleanup blocks must not execute `throw`/`raise` or `return` that overwrites a pending `try`/`catch` exception or aborts an already-recovered state.",
        "minimal_change": "Never `throw`/`raise`/`return` directly out of `finally` when a `try`/`catch` failure or recovery is in progress: log or attach the cleanup error without discarding the primary outcome, and keep any commit/recovery flag synchronized across both `try` and `catch` recovery branches.",
        "verification": [
            "Inject simultaneous failures in both the `try` body (or post-commit recovery path) and the `finally` cleanup call, and assert the primary domain error or recovered committed response is preserved and post-finally cleanup runs.",
        ],
    },
    "UNSAFE_NAN_COMPARISON": {
        "invariant": "IEEE-754 NaN values must be checked using `Number.isNaN(x)`, never `=== NaN` or `!== NaN`.",
        "minimal_change": "Replace the direct `NaN` equality/inequality comparison with `Number.isNaN(...)`.",
        "verification": [
            "Pass `NaN` and finite numbers into the function and confirm the NaN branch executes as intended.",
        ],
    },
    "ASYNC_PROMISE_EXECUTOR": {
        "invariant": "Promise constructors must not wrap `async` executor functions whose rejections bypass the outer Promise's `reject` handler.",
        "minimal_change": "Remove the redundant `new Promise(async ...)` wrapper and use an `async` function directly (or catch inside a synchronous executor and forward to `reject`).",
        "verification": [
            "Trigger an exception inside the async body and assert the returned Promise rejects cleanly without hanging or emitting an unhandled rejection.",
        ],
    },
    "CROSS_LANGUAGE_MISSING_REQUIRED_FIELD": {
        "invariant": "Cross-service HTTP request payloads must supply every required field declared by the receiving service's Pydantic/API schema.",
        "minimal_change": "Align the cross-language API contract: either include the missing required field(s) in the JS/TS caller payload or make the field optional with an explicit default in the backend schema.",
        "verification": [
            "Run an integration contract test sending the JS/TS client payload against the FastAPI/Pydantic endpoint and assert HTTP 200 instead of HTTP 422.",
        ],
    },
    "CROSS_LANGUAGE_NULLABILITY_VIOLATION": {
        "invariant": "Non-nullable fields declared by a receiving API schema must not receive explicit `null` or `undefined` values from cross-service callers.",
        "minimal_change": "Either supply a valid non-null value in the JS/TS caller payload or widen the backend schema field to `Optional[...]` with safe null handling.",
        "verification": [
            "Send the boundary payload against the backend endpoint validator and assert schema validation succeeds without TypeError/422.",
        ],
    },
    "ACCUMULATION_ROUNDING_DRIFT": {
        "invariant": "Iterative financial/numeric accumulations must conserve totals without compounding per-iteration rounding truncation across elements.",
        "minimal_change": "Accumulate exact/unrounded (or integer minor-unit / Decimal) values inside the loop and round only once at the final output boundary (or track and allocate the rounding remainder explicitly).",
        "verification": [
            "Test the recorded concrete witness inputs comparing iterative totals against exact rational arithmetic and assert zero conservation drift.",
        ],
    },
    "INDIRECT_CACHE_STALENESS": {
        "invariant": "Any method mutating backing state consumed by a cached computation must invalidate or version-bump the dependent cache.",
        "minimal_change": "Invalidate the dependent cache (or increment a cache-version token checked on reads) inside the mutating method whenever the backing state changes.",
        "verification": [
            "Populate the cache via the reader, invoke the mutating method on the backing attribute, re-read the cached value, and assert the updated state is returned.",
        ],
    },
    "FALLBACK_CONTRACT_ENUM_DIVERGENCE": {
        "invariant": "Fallback and alternate producer execution paths must emit values strictly inside the same finite-set/enum contract and keyset cardinality enforced on the primary execution path.",
        "minimal_change": "Align the fallback producer's emitted class labels and map keys with the authoritative contract set (and route fallback outputs through the same contract validator).",
        "verification": [
            "Pass every branch outcome of the fallback function directly into the primary contract normalizer/validator and assert non-null acceptance.",
        ],
    },
    "SILENT_INVALID_INPUT_DROP": {
        "invariant": "Corrupted non-finite numeric inputs (NaN/Infinity) must fail closed with an explicit error or tracked warning rather than silently disappearing from financial or numeric aggregations.",
        "minimal_change": "Add an explicit `else` rejection (or `!Number.isFinite(...)` guard returning/throwing an error) matching the function's existing input validation contract.",
        "verification": [
            "Pass a stream containing a `NaN` or `Infinity` numeric entry alongside valid entries and assert the function returns an explicit error instead of a plausible converged result.",
        ],
    },
    "UNIT_REPRESENTATION_MISMATCH": {
        "invariant": "Numeric quantities crossing function or module boundaries must share identical units (e.g., ms vs seconds, percent vs fraction, minor vs major currency) or convert explicitly.",
        "minimal_change": "Apply the explicit unit conversion factor at the call boundary (or standardize both producer and consumer on the same unit).",
        "verification": [
            "Test a non-zero boundary value (e.g., 1000 ms or 5%) end-to-end across caller and callee and verify the computed magnitude matches the dimensional expectation.",
        ],
    },
    "MULTI_STEP_INVARIANT_VIOLATION": {
        "invariant": "Every reachable sequence of public state transitions from a valid initial state must preserve the class invariant.",
        "minimal_change": "Enforce the missing precondition or state-transition update in the earliest transition step where the invariant stops being inductive.",
        "verification": [
            "Replay the exact recorded multi-step call sequence in a unit test and assert the invariant predicate holds after every intermediate and final step.",
        ],
    },
    "TEST_SPEC_IMPLEMENTATION_CONTRADICTION": {
        "invariant": "Implementation behavior, unit test assertions, and documented specifications must agree on the intended contract.",
        "minimal_change": "Determine from callers and requirements whether the specification or the test/implementation is authoritative, then align the outdated side.",
        "verification": [
            "Confirm callers, specification, and regression tests all agree on the exact witness input.",
        ],
    },
    "CROSS_INSTANCE_SHARED_STATE_CORRUPTION": {
        "invariant": "Mutable instance state must be allocated per instance inside `__init__`, never shared across distinct instances via mutable class-level attributes.",
        "minimal_change": "Initialize the mutable container inside `__init__` (e.g. `self.<attr> = []`) rather than mutating a class-level mutable default.",
        "verification": [
            "Instantiate two independent objects, mutate one via the reported method, and assert the second instance's state remains unchanged.",
        ],
    },
}


def _collect_affected_dependencies(
    repository_graph: Any | None,
    file_path: str,
    function_name: str | None,
) -> list[AffectedDependency]:
    """Use the canonical RepositoryGraph to slice callers/importers impacted by a remediation."""
    if repository_graph is None:
        return []
    affected: list[AffectedDependency] = []
    seen: set[tuple[str, str | None, int | None, str]] = set()
    target_ids: list[str] = [f"file:{file_path}"]
    if function_name:
        for node in repository_graph.get_nodes():
            if node.file_path == file_path and node.label == function_name:
                target_ids.append(node.id)
    for tid in target_ids:
        for edge in repository_graph.get_incoming_edges(tid):
            if edge.kind not in (EdgeKind.CALLS, EdgeKind.IMPORTS, EdgeKind.TESTS):
                continue
            caller = repository_graph.get_node(edge.source)
            cpath = caller.file_path if caller else edge.metadata.get("call_site_file")
            cline = edge.metadata.get("call_site_line") or (caller.start_line if caller else None)
            key = (edge.source, cpath, cline, edge.kind.value)
            if key in seen:
                continue
            seen.add(key)
            affected.append(AffectedDependency(
                caller_node=edge.source,
                file_path=cpath,
                call_site_line=cline,
                relationship=edge.kind.value,
            ))
    affected.sort(key=lambda d: (d.relationship, d.file_path or "", d.call_site_line or 0, d.caller_node))
    return affected[:32]


def _extract_trigger_when(witness: dict[str, Any] | None) -> str:
    if not isinstance(witness, dict):
        return "Triggering inputs were not established by a concrete witness."
    cert = witness.get("certificate") if isinstance(witness.get("certificate"), dict) else witness
    if "inputs" in cert:
        return f"Manifests when invoked with inputs {cert['inputs']}."
    if "original_integer" in cert:
        return f"Manifests on exact integer {cert['original_integer']} (rounded to {cert.get('rounded_integer')} before line {cert.get('comparison_line')})."
    if "finalization_trace" in cert:
        return f"Manifests during finalization sequence: {' -> '.join(cert['finalization_trace'])}."
    if "lifecycle_trace" in cert:
        return f"Manifests on lifecycle sequence: {' -> '.join(cert['lifecycle_trace'])}."
    if "input_pair" in cert:
        return f"Manifests when distinguishing inputs {cert['input_pair']} (collapsed to {cert.get('line_lists')})."
    if "witness_prefix" in cert:
        return f"Manifests when '{cert.get('variable')}' is empty ({cert['witness_prefix']!r}), producing {cert.get('witness_result')!r}."
    if "requested_end" in cert:
        return f"Manifests when invoked with empty positional args and terminator {cert['requested_end']!r} (emits {cert.get('emitted_literal')!r})."
    if "explanation" in cert:
        return cert["explanation"]
    if "invariant" in cert:
        return f"Manifests unconditionally under violated invariant {cert['invariant']}."
    return "Manifests along the attested causal path recorded in the defect certificate."


def build_minimal_remediation(
    *,
    code: str,
    state: str,
    path: str,
    line: int,
    function: str | None,
    condition: str,
    dependency_lines: list[int] | tuple[int, ...] = (),
    witness: dict[str, Any] | None = None,
    repository_graph: Any | None = None,
) -> MinimalRemediationBrief:
    """Derive a deterministic, minimal causal remediation brief for a finding.

    Never fabricates a correction when the defect is unverified (`CONDITIONAL`/`UNRESOLVED`)
    or outside known semantic remediation obligations.
    """
    affected = _collect_affected_dependencies(repository_graph, path, function)
    causal_slice = sorted({line, *(int(ln) for ln in dependency_lines if isinstance(ln, int) and ln > 0)})
    where = {
        "file_path": path,
        "function": function,
        "fault_line": line,
        "causal_slice_lines": causal_slice,
        "affected_caller_count": len(affected),
        "evidence_class": classify_evidence_tier(
            state=state,
            verification_tier=(
                ((witness.get("causal_explanation") or {}).get("root_cause") or {}).get("counterfactual", {}).get("verification_tier")
                if isinstance(witness, dict) and isinstance(witness.get("causal_explanation"), dict)
                else None
            ),
            replay_executed=bool(
                isinstance(witness, dict)
                and isinstance(witness.get("causal_explanation"), dict)
                and (((witness.get("causal_explanation") or {}).get("root_cause") or {}).get("counterfactual") or {}).get("replay_executed") is True
            ),
            has_scoped_proof=(state == "VERIFIED_STATIC_DEFECT"),
        ).value,
    }
    when = _extract_trigger_when(witness)
    obligation = _MINIMAL_OBLIGATIONS.get(code)
    # Specialize OUTPUT_CONTRACT_VIOLATION when certificate specifies range reduction
    cert = witness.get("certificate") if isinstance(witness, dict) and isinstance(witness.get("certificate"), dict) else {}
    contract_kind = (cert.get("contract") or {}).get("kind") if isinstance(cert.get("contract"), dict) else None
    if code == "OUTPUT_CONTRACT_VIOLATION" and contract_kind == "DOCUMENTED_RANGE_REDUCTION":
        obligation = {
            "invariant": "Every point update must preserve the documented associative range reduction over all affected ancestor nodes.",
            "minimal_change": "Update parent/aggregate cells strictly from both current children (rather than monotonic max/min with stale values) so value decreases propagate accurately.",
            "verification": [
                "Compare full and partial subrange queries against a plain reference array after every point update, including when a stored value decreases.",
            ],
        }

    if state != "VERIFIED_STATIC_DEFECT" or obligation is None:
        reasons = []
        if state != "VERIFIED_STATIC_DEFECT":
            reasons.append(f"Finding state is {state}, not VERIFIED_STATIC_DEFECT; external caller contracts or unmodeled runtime state remain unverified.")
        if obligation is None:
            reasons.append(f"No verified minimal correction obligation is registered for defect code {code!r}.")
        what_payload: dict[str, Any] = {
            "scope_kind": "INVESTIGATION_REQUIRED",
            "target_lines": causal_slice,
            "guidance": (
                f"Unverified candidate scope (do not apply a speculative rewrite): {obligation['minimal_change']}"
                if obligation is not None else
                "Do not apply a speculative rewrite. First establish whether the reported condition is reachable under valid caller contracts."
            ),
        }
        if obligation is not None:
            what_payload["invariant_to_restore"] = obligation["invariant"]
        verify_steps = (
            list(obligation["verification"])
            if obligation is not None else
            [
                f"Inspect lines {causal_slice} in {path} and check caller invariants across {len(affected)} recorded dependent edge(s).",
                "Add a targeted unit test reproducing the recorded witness before editing production logic.",
            ]
        )
        return MinimalRemediationBrief(
            status="UNCERTAIN_REMEDIATION_SCOPE",
            defect_code=code,
            why=condition,
            where=where,
            when=when,
            what=what_payload,
            how_to_verify=verify_steps,
            affected_dependencies=affected,
            uncertainty_reasons=reasons,
        )

    verify_steps = list(obligation["verification"])
    if affected:
        caller_files = sorted({d.file_path for d in affected if d.file_path})[:5]
        verify_steps.append(f"Re-verify dependent callers/tests in: {', '.join(caller_files)}.")

    return MinimalRemediationBrief(
        status="SOUND_MINIMAL_REMEDIATION",
        defect_code=code,
        why=f"{condition} Violated invariant: {obligation['invariant']}",
        where=where,
        when=when,
        what={
            "scope_kind": "MINIMAL_LOCAL_CORRECTION",
            "target_lines": causal_slice,
            "invariant_to_restore": obligation["invariant"],
            "guidance": obligation["minimal_change"],
        },
        how_to_verify=verify_steps,
        affected_dependencies=affected,
        uncertainty_reasons=[],
    )


_CONTRACT_FAMILY_CODES = frozenset({
    "ZERO_DIVISOR",
    "NEGATIVE_FORMAT_PRECISION",
    "LARGE_INTEGER_ROUNDING",
    "NEGATIVE_TIMEDELTA_NORMALIZATION",
    "DEPENDENT_STREAM_FINALIZATION_ORDER",
    "EMPTY_PREFIX_SEPARATOR",
    "RESOURCE_CLOSE_BEFORE_OPEN",
    "OUTPUT_CONTRACT_VIOLATION",
})

_STRUCTURAL_INVARIANT_CODES = frozenset({
    "CONTRADICTORY_BRANCH_GUARD",
    "DUPLICATE_BRANCH_CONDITION",
    "UNCONDITIONAL_SELF_RECURSION",
    "MUTABLE_DEFAULT_STATE_LEAK",
    "RESOURCE_DOUBLE_CLOSE",
    "FINALLY_EXCEPTION_MASKING",
})


def _defined_symbols(tree: ast.Module) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            names.add(node.name)
    return names


def _body_without_docstring(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.stmt]:
    body = list(fn.body)
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        return body[1:]
    return body


def _is_trivial_constant_return(stmts: list[ast.stmt]) -> bool:
    if not stmts:
        return True
    if len(stmts) == 1:
        s = stmts[0]
        if isinstance(s, ast.Pass):
            return True
        if isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and s.value.value is Ellipsis:
            return True
        if isinstance(s, ast.Return) and (
            s.value is None
            or isinstance(s.value, (ast.Constant, ast.List, ast.Dict, ast.Tuple, ast.Set))
            and (isinstance(s.value, ast.Constant) or not getattr(s.value, "elts", getattr(s.value, "keys", [1])))
        ):
            return True
    return False


def _count_broad_swallow_handlers(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    count = 0
    for node in ast.walk(fn):
        if not isinstance(node, ast.ExceptHandler):
            continue
        is_broad = node.type is None or (
            isinstance(node.type, ast.Name) and node.type.id in ("Exception", "BaseException")
        )
        if not is_broad:
            continue
        if _is_trivial_constant_return(node.body):
            count += 1
    return count


def _detect_destructive_or_evasive_patch(
    orig_tree: ast.Module,
    patch_tree: ast.Module,
    target_functions: set[str],
) -> str | None:
    """Reject cheat patches that hide defects by stubbing, constant-returning, or swallowing exceptions."""
    orig_map = {
        n.name: n for n in ast.walk(orig_tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    patch_map = {
        n.name: n for n in ast.walk(patch_tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    for fn_name in sorted(target_functions):
        o_fn = orig_map.get(fn_name)
        p_fn = patch_map.get(fn_name)
        if o_fn is None or p_fn is None:
            continue
        o_body = _body_without_docstring(o_fn)
        p_body = _body_without_docstring(p_fn)
        if _is_trivial_constant_return(p_body) and not _is_trivial_constant_return(o_body):
            return (
                f"Patch collapsed `{fn_name}` into a trivial constant return or stubbed out body; "
                "deleting functionality to silence a detector is not proof of correction."
            )
        if _count_broad_swallow_handlers(p_fn) > _count_broad_swallow_handlers(o_fn):
            return (
                f"Patch introduced a broad exception-swallowing handler in `{fn_name}`; "
                "suppressing exceptions does not restore the violated invariant."
            )
        # Reject deleting nearly all AST nodes of a substantial function (>75% logic deletion)
        o_nodes = sum(1 for _ in ast.walk(o_fn))
        p_nodes = sum(1 for _ in ast.walk(p_fn))
        if o_nodes >= 25 and p_nodes < max(6, int(o_nodes * 0.25)):
            return (
                f"Patch deleted over 75% of `{fn_name}`'s AST ({o_nodes} -> {p_nodes} nodes); "
                "destructive deletion cannot verify semantic preservation."
            )
    return None


def _extract_numeric_constants(fn: ast.AST) -> list[int]:
    vals: set[int] = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Constant) and type(n.value) is int and abs(n.value) <= 10_000:
            vals.add(n.value)
        elif (
            isinstance(n, ast.UnaryOp)
            and isinstance(n.op, ast.USub)
            and isinstance(n.operand, ast.Constant)
            and type(n.operand.value) is int
            and abs(n.operand.value) <= 10_000
        ):
            vals.add(-n.operand.value)
    return sorted(vals)


def _extract_guard_numeric_constants(fn: ast.FunctionDef) -> list[int]:
    vals: set[int] = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Compare):
            for sub in ast.walk(n):
                if isinstance(sub, ast.Constant) and type(sub.value) is int and abs(sub.value) <= 10_000:
                    vals.add(sub.value)
                elif (
                    isinstance(sub, ast.UnaryOp)
                    and isinstance(sub.op, ast.USub)
                    and isinstance(sub.operand, ast.Constant)
                    and type(sub.operand.value) is int
                    and abs(sub.operand.value) <= 10_000
                ):
                    vals.add(-sub.operand.value)
    return sorted(vals)


def _synthesize_probe_inputs(
    orig_fn: ast.FunctionDef,
    patch_fn: ast.FunctionDef,
    *,
    max_cases: int = 24,
) -> list[tuple[tuple[Any, ...], dict[str, Any]]]:
    """Deterministically synthesize boundary & interior probe inputs from AST constants and parameter types."""
    pos_args = [*patch_fn.args.posonlyargs, *patch_fn.args.args]
    if patch_fn.args.kwonlyargs:
        return []
    req_count = len(pos_args) - len(patch_fn.args.defaults)
    arity = len(pos_args)
    if arity == 0:
        return [((), {})]
    if arity > 3:
        return []

    guard_consts = sorted(
        set(_extract_guard_numeric_constants(orig_fn))
        | set(_extract_guard_numeric_constants(patch_fn))
    )
    all_consts = sorted(
        set(_extract_numeric_constants(orig_fn))
        | set(_extract_numeric_constants(patch_fn))
    )
    num_pool: list[int] = []
    # Prioritize guard comparison boundaries (c-1, c, c+1) and midpoints so every branch arm is witnessed!
    for a, b in zip(guard_consts, guard_consts[1:]):
        if b - a >= 2:
            num_pool.append((a + b) // 2)
    for c in guard_consts:
        num_pool.extend([c + 1, c - 1, c])
    for a, b in zip(all_consts, all_consts[1:]):
        if b - a >= 2:
            num_pool.append((a + b) // 2)
    for c in all_consts:
        num_pool.extend([c - 1, c, c + 1])
    num_pool.extend([0, 1, 2, -1, 3, 7, 12])
    num_pool = list(dict.fromkeys(num_pool))

    def _cands_for(arg: ast.arg) -> list[Any]:
        ann = ast.unparse(arg.annotation).lower() if arg.annotation is not None else ""
        nm = arg.arg.lower()
        if "bool" in ann:
            return [True, False]
        if "str" in ann or nm in {"s", "text", "name", "key", "prefix", "suffix"}:
            return ["abc", "", "x"]
        if "list" in ann or nm in {"items", "buf", "values", "xs"}:
            return [[1, 2], []]
        if "dict" in ann or nm in {"data", "mapping", "cfg"}:
            return [{"k": 1}, {}]
        if "float" in ann:
            return [float(x) for x in num_pool[:10]]
        return num_pool[:12]

    per_param = [_cands_for(a) for a in pos_args]
    probes: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    seen: set[str] = set()

    def _add(args_t: tuple[Any, ...]) -> None:
        key = repr(args_t)
        if key not in seen and len(probes) < max_cases:
            seen.add(key)
            probes.append((args_t, {}))

    if arity == 1:
        for v in per_param[0]:
            _add((v,))
    elif arity == 2:
        # Cover distinct boundary values for BOTH param 1 and param 0 before hitting max_cases
        for v1 in per_param[1][:6]:
            _add((per_param[0][0], v1))
        p1_reps = [v for v in per_param[1] if v != 0][:2] or per_param[1][:2]
        for v0 in per_param[0][:10]:
            for v1 in p1_reps:
                _add((v0, v1))
    else:
        for v0 in per_param[0][:6]:
            for v1 in per_param[1][:2]:
                for v2 in per_param[2][:2]:
                    _add((v0, v1, v2))
    # Also include omitted-default call when defaults exist (critical for mutable-default checks!)
    if req_count < arity:
        if req_count == 0:
            _add(())
        elif req_count == 1:
            _add((per_param[0][0],))
        elif req_count == 2:
            _add((per_param[0][0], per_param[1][0]))
    return probes


def _normalized_stmt_dumps(stmts: list[ast.stmt]) -> list[str]:
    return [ast.dump(s, include_attributes=False) for s in stmts]


def _find_contradictory_if_indices(fn: ast.FunctionDef, orig_inv: list[Any]) -> set[int]:
    lines = {f.line for f in orig_inv if f.code == "CONTRADICTORY_BRANCH_GUARD" and f.function == fn.name}
    return {idx for idx, s in enumerate(_body_without_docstring(fn)) if isinstance(s, ast.If) and s.lineno in lines}


def _ast_locality_preserved(
    expected_code: str,
    orig_fn: ast.FunctionDef,
    patch_fn: ast.FunctionDef,
    orig_inv: list[Any],
) -> tuple[bool, str]:
    """Verify whether non-defect statements outside the exact defect obligation remain structurally unaltered."""
    o_body = _body_without_docstring(orig_fn)
    p_body = _body_without_docstring(patch_fn)

    if expected_code == "CONTRADICTORY_BRANCH_GUARD":
        bad_idxs = _find_contradictory_if_indices(orig_fn, orig_inv)
        if len(o_body) != len(p_body):
            # Allow clean removal of ONLY the dead contradictory `if` statement
            o_without = [s for i, s in enumerate(o_body) if i not in bad_idxs]
            if _normalized_stmt_dumps(o_without) == _normalized_stmt_dumps(p_body):
                return True, "dead contradictory branch cleanly removed with all other statements preserved"
            return False, "statements outside contradictory branch guard changed"
        for i, (os_, ps_) in enumerate(zip(o_body, p_body)):
            if i in bad_idxs and isinstance(os_, ast.If) and isinstance(ps_, ast.If):
                # Allow changing the contradictory test condition while preserving its body/orelse
                if (
                    _normalized_stmt_dumps(os_.body) == _normalized_stmt_dumps(ps_.body)
                    and _normalized_stmt_dumps(os_.orelse) == _normalized_stmt_dumps(ps_.orelse)
                ):
                    continue
                return False, "statements inside contradictory branch body/orelse changed unexpectedly"
            if ast.dump(os_, include_attributes=False) != ast.dump(ps_, include_attributes=False):
                return False, f"statement outside contradictory guard (index {i}) was modified"
        return True, "all statements outside contradictory guard test preserved"

    if expected_code == "DUPLICATE_BRANCH_CONDITION":
        dup_lines = {f.line for f in orig_inv if f.code == "DUPLICATE_BRANCH_CONDITION" and f.function == orig_fn.name}
        # All top-level statements that do not contain a duplicate elif line must remain identical
        non_dup_o = [s for s in o_body if not any(getattr(n, "lineno", None) in dup_lines for n in ast.walk(s))]
        non_dup_p = [s for s in p_body if not isinstance(s, ast.If)] if len(p_body) == len(o_body) else []
        if len(o_body) == len(p_body):
            for os_, ps_ in zip(o_body, p_body):
                contains_dup = any(getattr(n, "lineno", None) in dup_lines for n in ast.walk(os_))
                if not contains_dup and ast.dump(os_, include_attributes=False) != ast.dump(ps_, include_attributes=False):
                    return False, "statement outside duplicate if/elif chain was modified"
            return True, "all statements outside duplicate elif chain preserved"
        if non_dup_o and _normalized_stmt_dumps(non_dup_o) == _normalized_stmt_dumps(non_dup_p):
            return True, "non-duplicate statements preserved"
        return False, "statements outside duplicate branch chain were modified"

    if expected_code == "FINALLY_EXCEPTION_MASKING":
        if len(o_body) != len(p_body):
            return False, "statements outside try/finally block changed"
        for os_, ps_ in zip(o_body, p_body):
            if isinstance(os_, ast.Try) and isinstance(ps_, ast.Try):
                if _normalized_stmt_dumps(os_.body) != _normalized_stmt_dumps(ps_.body):
                    return False, "try body outside finally block was modified"
                continue
            if ast.dump(os_, include_attributes=False) != ast.dump(ps_, include_attributes=False):
                return False, "statement outside try/finally was modified"
        return True, "try body and sibling statements preserved while removing abrupt finally completion"

    if expected_code == "RESOURCE_DOUBLE_CLOSE":
        # Verify try/with/fdopen structure remains intact (not deleted to silence detector)
        has_fdopen = any(
            isinstance(n, ast.Attribute) and n.attr == "fdopen"
            for n in ast.walk(patch_fn)
        )
        if not has_fdopen:
            return False, "patch removed os.fdopen resource handling instead of fixing double-close ownership"
        return True, "os.fdopen ownership structure preserved without post-ownership os.close"

    if expected_code == "MUTABLE_DEFAULT_STATE_LEAK":
        # Ensure original mutable default param(s) no longer carry mutable literal defaults
        for d in (*patch_fn.args.defaults, *(kd for kd in patch_fn.args.kw_defaults if kd is not None)):
            if isinstance(d, (ast.List, ast.Dict, ast.Set)):
                return False, "mutable default literal still present"
        return True, "mutable default replaced with safe initialization"

    return False, f"no structural locality proof for {expected_code}"


def _verify_structural_positive_obligation(
    expected_code: str,
    orig_tree: ast.Module,
    patch_tree: ast.Module,
    target_functions: set[str],
    path: str,
    orig_inv: list[Any],
    caller_safe_inputs: list[tuple[tuple[Any, ...], dict[str, Any]]] | None,
) -> tuple[bool, list[str], str]:
    """Positive target-specific obligation + behavioral preservation verifier for structural invariants.

    Returns `(verified, introduced_regressions, reason)`.
    NEVER accepts detector silence alone; fails closed with insufficient evidence whenever
    behavioral preservation cannot be positively established.
    """
    from app.agent_runtime.source_bound_semantics import SafeASTExecutor, _Frame

    orig_map = {
        n.name: n for n in ast.walk(orig_tree)
        if isinstance(n, ast.FunctionDef)
    }
    patch_map = {
        n.name: n for n in ast.walk(patch_tree)
        if isinstance(n, ast.FunctionDef)
    }

    for fn_name in sorted(target_functions):
        o_fn = orig_map.get(fn_name)
        p_fn = patch_map.get(fn_name)
        if o_fn is None or p_fn is None:
            return False, [], f"Cannot positively verify structural invariant {expected_code}: target `{fn_name}` missing or async-unmodeled."
        p_body = _body_without_docstring(p_fn)
        if _is_trivial_constant_return(p_body):
            return False, [], f"Cannot positively verify structural invariant {expected_code}: `{fn_name}` was stubbed out."

        probes = list(caller_safe_inputs or []) + _synthesize_probe_inputs(o_fn, p_fn)
        # Deduplicate probes preserving caller-supplied inputs first
        dedup_probes: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        seen_p: set[str] = set()
        for a, kw in probes:
            k = repr((a, sorted(kw.items())))
            if k not in seen_p:
                seen_p.add(k)
                dedup_probes.append((a, kw))

        # 1. Target-specific positive obligation check
        if expected_code == "CONTRADICTORY_BRANCH_GUARD":
            bad_idxs = _find_contradictory_if_indices(o_fn, orig_inv)
            p_ifs = [p_body[i] for i in bad_idxs if i < len(p_body) and isinstance(p_body[i], ast.If)]
            guard_sat_witness = False
            safe_domain_checked = 0

            # Evaluate each probe in fresh isolated executors!
            for s_args, s_kwargs in dedup_probes:
                o_ex = SafeASTExecutor({path: orig_tree}, max_steps=400)
                p_ex = SafeASTExecutor({path: patch_tree}, max_steps=400)
                o_res = o_ex.call_function(path, fn_name, args=s_args, kwargs=s_kwargs)
                p_res = p_ex.call_function(path, fn_name, args=s_args, kwargs=s_kwargs)
                if not (o_res.is_semantically_valid and p_res.is_semantically_valid):
                    continue
                # Check whether the patched guard is True on this probe
                guard_is_true = False
                if p_ifs:
                    g_ex = SafeASTExecutor({path: patch_tree}, max_steps=200)
                    g_fn = g_ex._module_globals.get(path, {}).get(fn_name)
                    if g_fn is not None:
                        try:
                            g_frame = _Frame(path, g_ex._module_globals[path], local_names=g_fn.local_names)
                            g_ex._bind_arguments(g_fn, list(s_args), dict(s_kwargs), g_frame)
                            guard_is_true = any(
                                bool(g_ex._truthy(g_ex._eval_expr(path, if_n.test, g_frame)))
                                for if_n in p_ifs
                            )
                        except Exception:
                            guard_is_true = False
                if guard_is_true:
                    guard_sat_witness = True
                elif o_res.ok:
                    # Non-defect safe input: patched function MUST match original behavior identically!
                    safe_domain_checked += 1
                    if not p_res.ok or p_res.return_value != o_res.return_value:
                        return (
                            False,
                            [f"BEHAVIOR_DRIFT@{fn_name}"],
                            (
                                f"Patch altered observable behavior of `{fn_name}` on safe non-defect input {s_args!r}: "
                                f"original={o_res.return_value!r}, patched={p_res.return_value!r} (outcome={p_res.outcome})."
                            ),
                        )

            loc_ok, loc_reason = _ast_locality_preserved(expected_code, o_fn, p_fn, orig_inv)
            if p_ifs and not guard_sat_witness and safe_domain_checked > 0:
                return (
                    False,
                    [],
                    f"Insufficient evidence: replacement guard in `{fn_name}` was not witnessed as satisfiable on probed inputs.",
                )
            if safe_domain_checked == 0:
                return (
                    False,
                    [],
                    f"Insufficient evidence: could not execute safe non-defect inputs for `{fn_name}` to verify behavioral preservation ({loc_reason}).",
                )
            if not loc_ok and not caller_safe_inputs and safe_domain_checked < 2:
                return (
                    False,
                    [],
                    f"Insufficient evidence: patch modified statements outside contradictory guard in `{fn_name}` ({loc_reason}).",
                )

        elif expected_code == "DUPLICATE_BRANCH_CONDITION":
            loc_ok, loc_reason = _ast_locality_preserved(expected_code, o_fn, p_fn, orig_inv)
            safe_checked = 0
            for s_args, s_kwargs in dedup_probes:
                o_res = SafeASTExecutor({path: orig_tree}, max_steps=400).call_function(path, fn_name, args=s_args, kwargs=s_kwargs)
                p_res = SafeASTExecutor({path: patch_tree}, max_steps=400).call_function(path, fn_name, args=s_args, kwargs=s_kwargs)
                if o_res.is_semantically_valid and o_res.ok and p_res.is_semantically_valid:
                    if not p_res.ok:
                        return False, [f"BEHAVIOR_DRIFT@{fn_name}"], f"Patch introduced exception {p_res.exception_type} on input {s_args!r}."
                    safe_checked += 1
            if not loc_ok:
                return False, [], f"Insufficient evidence: patch modified statements outside duplicate branch chain in `{fn_name}` ({loc_reason})."
            if safe_checked == 0:
                return False, [], f"Insufficient evidence: could not execute safe inputs for `{fn_name}` to verify behavioral preservation."

        elif expected_code == "UNCONDITIONAL_SELF_RECURSION":
            terminated = False
            for s_args, s_kwargs in dedup_probes:
                p_res = SafeASTExecutor({path: patch_tree}, max_steps=400, max_depth=16).call_function(path, fn_name, args=s_args, kwargs=s_kwargs)
                if p_res.is_semantically_valid and p_res.ok:
                    terminated = True
                    break
            if not terminated:
                return (
                    False,
                    [],
                    f"Insufficient evidence: could not positively witness bounded termination of `{fn_name}` after patch.",
                )

        elif expected_code == "MUTABLE_DEFAULT_STATE_LEAK":
            loc_ok, loc_reason = _ast_locality_preserved(expected_code, o_fn, p_fn, orig_inv)
            if not loc_ok:
                return False, [], f"Mutable default invariant not restored in `{fn_name}` ({loc_reason})."
            # Positive isolation proof: call twice omitting the default in ONE executor -> outputs must not accumulate!
            pos_args = [*p_fn.args.posonlyargs, *p_fn.args.args]
            req_n = len(pos_args) - len(p_fn.args.defaults)
            omit_args = tuple(1 for _ in range(req_n))
            iso_ex = SafeASTExecutor({path: patch_tree}, max_steps=400)
            r1 = iso_ex.call_function(path, fn_name, args=omit_args)
            r2 = iso_ex.call_function(path, fn_name, args=omit_args)
            if r1.is_semantically_valid and r2.is_semantically_valid and r1.ok and r2.ok:
                if r1.return_value != r2.return_value:
                    return (
                        False,
                        [f"MUTABLE_DEFAULT_STILL_LEAKS@{fn_name}"],
                        f"Consecutive calls to `{fn_name}{omit_args!r}` still diverge ({r1.return_value!r} vs {r2.return_value!r}).",
                    )
            # Also check explicit-argument behavioral preservation against original
            for s_args, s_kwargs in dedup_probes:
                if len(s_args) < len(pos_args):
                    continue
                o_res = SafeASTExecutor({path: orig_tree}, max_steps=400).call_function(path, fn_name, args=copy.deepcopy(s_args), kwargs=s_kwargs)
                p_res = SafeASTExecutor({path: patch_tree}, max_steps=400).call_function(path, fn_name, args=copy.deepcopy(s_args), kwargs=s_kwargs)
                if o_res.is_semantically_valid and o_res.ok:
                    if not p_res.is_semantically_valid or not p_res.ok or p_res.return_value != o_res.return_value:
                        return (
                            False,
                            [f"BEHAVIOR_DRIFT@{fn_name}"],
                            f"Patch altered explicit-argument behavior of `{fn_name}` on {s_args!r}: original={o_res.return_value!r}, patched={p_res.return_value!r}.",
                        )

        elif expected_code in ("RESOURCE_DOUBLE_CLOSE", "FINALLY_EXCEPTION_MASKING"):
            loc_ok, loc_reason = _ast_locality_preserved(expected_code, o_fn, p_fn, orig_inv)
            if not loc_ok:
                return (
                    False,
                    [],
                    f"Insufficient evidence: patch altered logic outside the `{expected_code}` obligation in `{fn_name}` ({loc_reason}).",
                )
            # When pure Python executable, verify safe non-exceptional inputs match original behavior
            for s_args, s_kwargs in dedup_probes[:6]:
                o_res = SafeASTExecutor({path: orig_tree}, max_steps=400).call_function(path, fn_name, args=s_args, kwargs=s_kwargs)
                p_res = SafeASTExecutor({path: patch_tree}, max_steps=400).call_function(path, fn_name, args=s_args, kwargs=s_kwargs)
                if o_res.is_semantically_valid and o_res.ok:
                    if not p_res.is_semantically_valid or not p_res.ok or p_res.return_value != o_res.return_value:
                        return (
                            False,
                            [f"BEHAVIOR_DRIFT@{fn_name}"],
                            f"Patch altered safe behavior of `{fn_name}` on {s_args!r}: original={o_res.return_value!r}, patched={p_res.return_value!r}.",
                        )

    return (
        True,
        [],
        f"Target structural defect {expected_code} eliminated with positive target-specific obligation & behavioral-preservation verification.",
    )


def verify_minimal_correction(
    original_source: str,
    patched_source: str,
    *,
    path: str,
    expected_code: str,
    revision: str = "a" * 40,
    safe_inputs: list[tuple[tuple[Any, ...], dict[str, Any]]] | None = None,
) -> CorrectionVerification:
    """Deterministically verify that a developer's minimal patch fixes the defect without regressions.

    Strictly fail-closed against detector silence and subtle behavior-changing cheats:
    - Patched source MUST parse cleanly and preserve the original target symbol(s).
    - Every safe-input check runs in fresh isolated `SafeASTExecutor` instances.
    - Contract-family defects MUST establish a positive attested disproval (`disproval_established=True`)
      AND preserve safe-input behavior without drift.
    - Structural invariant defects MUST pass target-specific positive obligation checks AND positive
      behavioral preservation (automatic safe-input differential replay or strict AST locality);
      when preservation cannot be established, fails closed with insufficient evidence.
    """
    def _ref(text: str) -> tuple[SourceReference, bytes]:
        raw = text.encode("utf-8")
        return SourceReference(
            path=path, language="python", start=1, end=max(1, len(text.splitlines())),
            blob=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
            sha256=hashlib.sha256(raw).hexdigest(), projection="remediation-verify",
        ), raw

    diff_lines = [
        line for line in difflib.unified_diff(
            original_source.splitlines(), patched_source.splitlines(), lineterm="",
        )
        if (line.startswith("+") and not line.startswith("+++"))
        or (line.startswith("-") and not line.startswith("---"))
    ]
    changed_lines = len(diff_lines)

    try:
        orig_tree = ast.parse(original_source)
        patch_tree = ast.parse(patched_source)
    except SyntaxError as exc:
        return CorrectionVerification(
            verified=False, defect_eliminated=False, disproval_established=False,
            introduced_regressions=[], changed_lines=changed_lines,
            reason=f"Patched source failed syntax verification ({exc.msg}); silence is not proof of correction.",
        )

    orig_ref, orig_raw = _ref(original_source)
    patch_ref, patch_raw = _ref(patched_source)

    orig_proofs, _ = attested_contract_analysis(orig_raw, orig_ref, revision)
    orig_inv = discover_invariant_defects(orig_raw, orig_ref, revision)
    orig_res = detect_python_resource_and_finally_defects(path, orig_tree)
    orig_codes = (
        {(p.code, p.function) for p in orig_proofs}
        | {(f.code, f.function) for f in orig_inv}
        | {(r.code, r.failure_function) for r in orig_res}
    )
    target_functions = {fn for c, fn in orig_codes if c == expected_code and fn}

    patch_proofs, patch_disprovals = attested_contract_analysis(patch_raw, patch_ref, revision)
    patch_inv = discover_invariant_defects(patch_raw, patch_ref, revision)
    patch_res = detect_python_resource_and_finally_defects(path, patch_tree)
    patch_codes = (
        {(p.code, p.function) for p in patch_proofs}
        | {(f.code, f.function) for f in patch_inv}
        | {(r.code, r.failure_function) for r in patch_res}
    )

    defect_eliminated = not any(c == expected_code for c, _ in patch_codes)
    disproval_established = any(d.code == expected_code for d in patch_disprovals)
    introduced = sorted({f"{c}@{fn}" for c, fn in (patch_codes - orig_codes)})
    preserved_symbols = _defined_symbols(patch_tree)
    missing_targets = sorted(fn for fn in target_functions if fn not in preserved_symbols)

    if not defect_eliminated:
        return CorrectionVerification(
            verified=False, defect_eliminated=False, disproval_established=disproval_established,
            introduced_regressions=introduced, changed_lines=changed_lines,
            reason=f"Target defect {expected_code} is still provably present after the patch.",
        )
    if missing_targets:
        return CorrectionVerification(
            verified=False, defect_eliminated=True, disproval_established=False,
            introduced_regressions=introduced, changed_lines=changed_lines,
            reason=f"Target symbol(s) {missing_targets} disappeared from patched module; deleting or renaming code is not proof of correction.",
        )
    cheat_reason = _detect_destructive_or_evasive_patch(orig_tree, patch_tree, target_functions)
    if cheat_reason is not None:
        return CorrectionVerification(
            verified=False, defect_eliminated=True, disproval_established=False,
            introduced_regressions=introduced, changed_lines=changed_lines,
            reason=cheat_reason,
        )
    if safe_inputs and target_functions:
        from app.agent_runtime.source_bound_semantics import SafeASTExecutor
        for fn_name in sorted(target_functions):
            for s_args, s_kwargs in safe_inputs:
                o_res = SafeASTExecutor({path: orig_tree}, max_steps=400).call_function(path, fn_name, args=copy.deepcopy(s_args), kwargs=copy.deepcopy(s_kwargs))
                p_res = SafeASTExecutor({path: patch_tree}, max_steps=400).call_function(path, fn_name, args=copy.deepcopy(s_args), kwargs=copy.deepcopy(s_kwargs))
                if o_res.is_semantically_valid and o_res.ok:
                    if not p_res.is_semantically_valid or not p_res.ok or p_res.return_value != o_res.return_value:
                        return CorrectionVerification(
                            verified=False, defect_eliminated=True, disproval_established=False,
                            introduced_regressions=[f"BEHAVIOR_DRIFT@{fn_name}"], changed_lines=changed_lines,
                            reason=(
                                f"Patch altered observable behavior of `{fn_name}` on safe input {s_args!r}: "
                                f"original={o_res.return_value!r}, patched={p_res.return_value!r} (outcome={p_res.outcome})."
                            ),
                        )
    if introduced:
        return CorrectionVerification(
            verified=False, defect_eliminated=True, disproval_established=disproval_established,
            introduced_regressions=introduced, changed_lines=changed_lines,
            reason=f"Patch introduced new verified defect(s): {', '.join(introduced)}.",
        )
    if expected_code in _CONTRACT_FAMILY_CODES:
        if not disproval_established:
            return CorrectionVerification(
                verified=False, defect_eliminated=True, disproval_established=False,
                introduced_regressions=[], changed_lines=changed_lines,
                reason=(
                    f"Detector became silent on {expected_code} without establishing a positive attested disproval; "
                    "detector silence is never accepted as proof of correction."
                ),
            )
        # Also verify synthesized non-raising safe inputs when pure-Python executable (catches subtle return drift!)
        preservation_targets = target_functions | {
            d.function for d in patch_disprovals if d.code == expected_code and d.function
        }
        if not safe_inputs and preservation_targets:
            from app.agent_runtime.source_bound_semantics import SafeASTExecutor
            orig_map = {n.name: n for n in ast.walk(orig_tree) if isinstance(n, ast.FunctionDef)}
            patch_map = {n.name: n for n in ast.walk(patch_tree) if isinstance(n, ast.FunctionDef)}
            contract_safe_checked = 0
            contract_exec_tested = 0
            for fn_name in sorted(preservation_targets):
                o_fn, p_fn = orig_map.get(fn_name), patch_map.get(fn_name)
                if o_fn is None or p_fn is None:
                    continue
                for s_args, s_kwargs in _synthesize_probe_inputs(o_fn, p_fn, max_cases=16):
                    o_res = SafeASTExecutor({path: orig_tree}, max_steps=400).call_function(path, fn_name, args=copy.deepcopy(s_args), kwargs=s_kwargs)
                    p_res = SafeASTExecutor({path: patch_tree}, max_steps=400).call_function(path, fn_name, args=copy.deepcopy(s_args), kwargs=s_kwargs)
                    if o_res.is_semantically_valid and o_res.ok:
                        contract_exec_tested += 1
                        if not p_res.is_semantically_valid or not p_res.ok or p_res.return_value != o_res.return_value:
                            return CorrectionVerification(
                                verified=False, defect_eliminated=True, disproval_established=False,
                                introduced_regressions=[f"BEHAVIOR_DRIFT@{fn_name}"], changed_lines=changed_lines,
                                reason=(
                                    f"Patch altered observable behavior of `{fn_name}` on safe input {s_args!r}: "
                                    f"original={o_res.return_value!r}, patched={p_res.return_value!r}."
                                ),
                            )
                        contract_safe_checked += 1
            if expected_code in {"ZERO_DIVISOR", "NEGATIVE_FORMAT_PRECISION"} and contract_safe_checked == 0 and any(
                orig_map.get(fn) and len(orig_map[fn].args.args) <= 2 for fn in preservation_targets
            ):
                # Require positive safe-input behavioral preservation when executable safe probes were attempted or missing
                if contract_exec_tested == 0 and any(
                    not any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) for n in ast.walk(orig_map[fn]))
                    for fn in preservation_targets if fn in orig_map
                ):
                    return CorrectionVerification(
                        verified=False, defect_eliminated=True, disproval_established=False,
                        introduced_regressions=[], changed_lines=changed_lines,
                        reason=f"Insufficient evidence: could not positively confirm safe-input behavior preservation for `{expected_code}`.",
                    )
        return CorrectionVerification(
            verified=True, defect_eliminated=True, disproval_established=True,
            introduced_regressions=[], changed_lines=changed_lines,
            reason=(
                f"Target defect {expected_code} eliminated with {changed_lines} changed line(s), "
                "zero regressions, and a positive attested disproval."
            ),
        )
    if expected_code in _STRUCTURAL_INVARIANT_CODES:
        if not target_functions:
            return CorrectionVerification(
                verified=False, defect_eliminated=True, disproval_established=False,
                introduced_regressions=[], changed_lines=changed_lines,
                reason=f"Cannot positively verify structural invariant {expected_code}: no original target function recorded.",
            )
        ok_struct, struct_regs, struct_reason = _verify_structural_positive_obligation(
            expected_code, orig_tree, patch_tree, target_functions, path, orig_inv, safe_inputs,
        )
        return CorrectionVerification(
            verified=ok_struct,
            defect_eliminated=True,
            disproval_established=ok_struct,
            introduced_regressions=struct_regs,
            changed_lines=changed_lines,
            reason=f"{struct_reason} ({changed_lines} changed line(s)).",
        )
    return CorrectionVerification(
        verified=False, defect_eliminated=True, disproval_established=False,
        introduced_regressions=[], changed_lines=changed_lines,
        reason=f"No positive disproval verifier is registered for {expected_code}; detector silence cannot authorize verification.",
    )
