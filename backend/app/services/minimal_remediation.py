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
import difflib
import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from app.agent_runtime.deepresolve_contracts import attested_contract_analysis
from app.agent_runtime.deepresolve_invariants import discover_invariant_defects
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

    Strictly fail-closed against detector silence:
    - Patched source MUST parse cleanly and preserve the original target symbol(s).
    - Contract-family defects MUST establish a positive attested disproval (`disproval_established=True`);
      detector silence alone (`defect_eliminated=True, disproval_established=False`) returns `verified=False`.
    - Structural invariant defects MUST pass positive AST invariant checks on preserved symbols.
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
        orig_exec = SafeASTExecutor({path: orig_tree})
        patch_exec = SafeASTExecutor({path: patch_tree})
        for fn_name in sorted(target_functions):
            for s_args, s_kwargs in safe_inputs:
                o_res = orig_exec.call_function(path, fn_name, args=s_args, kwargs=s_kwargs)
                p_res = patch_exec.call_function(path, fn_name, args=s_args, kwargs=s_kwargs)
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
        return CorrectionVerification(
            verified=True, defect_eliminated=True, disproval_established=True,
            introduced_regressions=[], changed_lines=changed_lines,
            reason=(
                f"Target defect {expected_code} eliminated with {changed_lines} changed line(s), "
                "zero regressions, and a positive attested disproval."
            ),
        )
    if expected_code in _STRUCTURAL_INVARIANT_CODES:
        # Positive structural verification: original target function(s) exist in parsed AST,
        # carry non-empty body (not replaced by `pass` / `...` stub), and satisfy structural checks.
        non_stub = all(
            any(
                isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == fn
                and any(not isinstance(s, ast.Pass) and not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and s.value.value is Ellipsis)
                        for s in n.body)
                for n in ast.walk(patch_tree)
            )
            for fn in target_functions
        )
        if not non_stub or not target_functions:
            return CorrectionVerification(
                verified=False, defect_eliminated=True, disproval_established=False,
                introduced_regressions=[], changed_lines=changed_lines,
                reason=f"Cannot positively verify structural invariant {expected_code}: original target was absent or stubbed out.",
            )
        return CorrectionVerification(
            verified=True, defect_eliminated=True, disproval_established=True,
            introduced_regressions=[], changed_lines=changed_lines,
            reason=(
                f"Target structural defect {expected_code} eliminated with {changed_lines} changed line(s), "
                "zero regressions, and positive parsed-symbol invariant verification."
            ),
        )
    return CorrectionVerification(
        verified=False, defect_eliminated=True, disproval_established=False,
        introduced_regressions=[], changed_lines=changed_lines,
        reason=f"No positive disproval verifier is registered for {expected_code}; detector silence cannot authorize verification.",
    )
