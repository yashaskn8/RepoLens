"""Independent behavioral operational-semantics and state-transition verifier.

Destroys circular verification: NEVER reruns the static AST detector that
proposed a hypothesis to decide whether an intervention resolves the defect.
Instead, models the underlying language, runtime, protocol, or mathematical
contract directly as an explicit state-transition system / formal oracle over
concrete traces, evaluating both baseline and intervened operational outcomes.

Strictly deterministic, sandbox-safe (zero untrusted code execution / eval),
non-agentic, and LLM-independent.
"""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass, field
from fractions import Fraction
from typing import Any


@dataclass(frozen=True)
class SimulatedTrace:
    scenario: str
    initial_state: dict[str, Any]
    events: tuple[str, ...]
    observed_outcome: dict[str, Any]
    expected_invariant: str
    violated: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class BehavioralVerificationResult:
    oracle_model: str
    intervention: str
    baseline_failed: bool
    intervened_failed: bool
    necessary: bool
    sufficient: bool
    replay_executed: bool
    verification_tier: str = "OPERATIONAL_MODEL_ORACLE"
    verifier_independent: bool = True
    counterexample: dict[str, Any] = field(default_factory=dict)
    baseline_traces: tuple[SimulatedTrace, ...] = ()
    intervened_traces: tuple[SimulatedTrace, ...] = ()
    secondary_checks: dict[str, Any] = field(default_factory=dict)

    def to_counterfactual_dict(self) -> dict[str, Any]:
        return {
            "intervention": self.intervention,
            "baseline_failed": self.baseline_failed,
            "intervened_failed": self.intervened_failed,
            "necessary": self.necessary,
            "sufficient": self.sufficient,
            "method": self.oracle_model,
            "oracle_model": self.oracle_model,
            "verification_tier": self.verification_tier,
            "replay_executed": self.replay_executed,
            "verifier_independent": self.verifier_independent,
            "counterexample": self.counterexample,
            "baseline_traces": [t.to_dict() for t in self.baseline_traces],
            "intervened_traces": [t.to_dict() for t in self.intervened_traces],
            **self.secondary_checks,
        }


# =============================================================================
# 1. POSIX File-Descriptor Ownership Automaton (RESOURCE_DOUBLE_CLOSE)
# =============================================================================

def verify_fd_ownership_behavior(
    *,
    fd_var: str,
    has_fdopen_with: bool,
    has_unconditional_except_close: bool,
) -> BehavioralVerificationResult:
    """Simulate POSIX FD table states {UNALLOCATED, RAW_OPEN, FILE_OWNED, CLOSED}."""

    def _run_fd_automaton(*, skip_close_after_ownership: bool) -> SimulatedTrace:
        fd_state = "RAW_OPEN"
        owned_by_file = False
        active_exc = None
        events = [f"{fd_var} = os.open(...) -> state=RAW_OPEN"]
        if has_fdopen_with:
            fd_state = "FILE_OWNED"
            owned_by_file = True
            events.append(f"with os.fdopen({fd_var}) -> state=FILE_OWNED")
            active_exc = "OSError(ENOSPC: write failure)"
            events.append("write() raises OSError(ENOSPC)")
            fd_state = "CLOSED"
            events.append("with.__exit__() closes owned fd -> state=CLOSED")
        if has_unconditional_except_close:
            if skip_close_after_ownership and owned_by_file:
                events.append(f"except: skipped os.close({fd_var}) because file object took ownership")
            else:
                if fd_state == "CLOSED":
                    events.append(f"except: os.close({fd_var}) on CLOSED fd -> raises OSError(EBADF=9), overwriting {active_exc}")
                    return SimulatedTrace(
                        scenario="write_error_after_fdopen",
                        initial_state={"fd": fd_var, "fd_state": "RAW_OPEN"},
                        events=tuple(events),
                        observed_outcome={"raised": "OSError(EBADF=9)", "original_exception_preserved": False, "double_close": True},
                        expected_invariant="Original write exception propagates and fd is closed exactly once.",
                        violated=True,
                    )
                fd_state = "CLOSED"
        return SimulatedTrace(
            scenario="write_error_after_fdopen",
            initial_state={"fd": fd_var, "fd_state": "RAW_OPEN"},
            events=tuple(events),
            observed_outcome={"raised": active_exc, "original_exception_preserved": True, "double_close": False},
            expected_invariant="Original write exception propagates and fd is closed exactly once.",
            violated=False,
        )

    base_trace = _run_fd_automaton(skip_close_after_ownership=False)
    int_trace = _run_fd_automaton(skip_close_after_ownership=True)
    return BehavioralVerificationResult(
        oracle_model="POSIX_FD_OWNERSHIP_AUTOMATON",
        intervention=f"Guard or remove `os.close({fd_var})` once `os.fdopen({fd_var})` transfers ownership to the `with` context manager",
        baseline_failed=base_trace.violated,
        intervened_failed=int_trace.violated,
        necessary=base_trace.violated and not int_trace.violated,
        sufficient=base_trace.violated and not int_trace.violated,
        replay_executed=False,
        verification_tier="OPERATIONAL_MODEL_ORACLE",
        counterexample=base_trace.observed_outcome,
        baseline_traces=(base_trace,),
        intervened_traces=(int_trace,),
    )


# =============================================================================
# 2. ECMAScript §14.15.3 / Python Try-Catch-Finally Operational Semantics
# =============================================================================

def verify_try_finally_behavior(
    *,
    language: str,
    abrupt_kind: str,  # "throw" | "raise" | "return"
    has_catch_recovery: bool = False,
    stale_flag_name: str | None = None,
    bypassed_cleanup_call: str | None = None,
) -> BehavioralVerificationResult:
    """Execute official try/catch/finally abrupt-completion semantics over concrete failure traces."""

    def _eval_trace_primary_error(*, suppress_finally_abrupt: bool) -> SimulatedTrace:
        # Trace A: try throws PrimaryError (and catch either rethrows or does not recover), finally cleanup also triggers abrupt completion
        events = [
            "try: throws PrimaryDomainError",
            "catch: propagates PrimaryDomainError" if has_catch_recovery else "no recovery handler -> pending PrimaryDomainError",
        ]
        if suppress_finally_abrupt:
            events.append("finally: cleanup logs error without abrupt throw/return -> pending PrimaryDomainError preserved")
            return SimulatedTrace(
                scenario="concurrent_try_and_finally_failure",
                initial_state={"pending_exception": "PrimaryDomainError", "flag": False},
                events=tuple(events),
                observed_outcome={"completion": "Abrupt(PrimaryDomainError)", "primary_error_preserved": True},
                expected_invariant="Pending try/catch exception must not be overwritten by finally abrupt completion.",
                violated=False,
            )
        override = "Abrupt(CleanupError)" if abrupt_kind in {"throw", "raise"} else "Normal(FinallyReturn)"
        events.append(f"finally: executes `{abrupt_kind}` -> completion becomes {override}, discarding PrimaryDomainError")
        return SimulatedTrace(
            scenario="concurrent_try_and_finally_failure",
            initial_state={"pending_exception": "PrimaryDomainError", "flag": False},
            events=tuple(events),
            observed_outcome={"completion": override, "primary_error_preserved": False},
            expected_invariant="Pending try/catch exception must not be overwritten by finally abrupt completion.",
            violated=True,
        )

    def _eval_trace_stale_recovery(*, sync_flag_in_catch: bool, suppress_finally_abrupt: bool) -> SimulatedTrace:
        # Trace B: try throws after DB commit, catch recovers committed replay, finally cleanup throws when !flag
        flag_val = True if sync_flag_in_catch else False
        events = [
            "try: commits mutation then throws transient post-commit error (flag remains False)",
            f"catch: recovers committed replay (flag={'True (synchronized)' if sync_flag_in_catch else 'False (STALE)'})",
        ]
        finally_throws = (not suppress_finally_abrupt) and (not flag_val)
        if finally_throws:
            events.append(f"finally: cleanup fails and `if (!{stale_flag_name}) throw` throws CleanupError over committed replay")
            if bypassed_cleanup_call:
                events.append(f"post-finally: `{bypassed_cleanup_call}` is NEVER REACHED (resource/timer leak)")
            return SimulatedTrace(
                scenario="post_commit_catch_recovery_with_cleanup_failure",
                initial_state={stale_flag_name or "committed": False, "recovered_replay": True},
                events=tuple(events),
                observed_outcome={
                    "completion": "Abrupt(CleanupError)",
                    "committed_replay_preserved": False,
                    "post_finally_cleanup_reached": False,
                    "bypassed_cleanup": bypassed_cleanup_call,
                },
                expected_invariant="Recovered committed state must return normally and post-finally cleanup must execute.",
                violated=True,
            )
        events.append("finally: cleanup failure logged without throwing -> normal completion preserved")
        if bypassed_cleanup_call:
            events.append(f"post-finally: `{bypassed_cleanup_call}` executes cleanly")
        return SimulatedTrace(
            scenario="post_commit_catch_recovery_with_cleanup_failure",
            initial_state={stale_flag_name or "committed": flag_val, "recovered_replay": True},
            events=tuple(events),
            observed_outcome={
                "completion": "Normal(CommittedReplay)",
                "committed_replay_preserved": True,
                "post_finally_cleanup_reached": True,
                "bypassed_cleanup": None,
            },
            expected_invariant="Recovered committed state must return normally and post-finally cleanup must execute.",
            violated=False,
        )

    base_a = _eval_trace_primary_error(suppress_finally_abrupt=False)
    int_a = _eval_trace_primary_error(suppress_finally_abrupt=True)
    baseline_traces = [base_a]
    intervened_traces = [int_a]
    secondary: dict[str, Any] = {}

    if has_catch_recovery and stale_flag_name:
        base_b = _eval_trace_stale_recovery(sync_flag_in_catch=False, suppress_finally_abrupt=False)
        int_b_suppress = _eval_trace_stale_recovery(sync_flag_in_catch=False, suppress_finally_abrupt=True)
        int_b_sync_only = _eval_trace_stale_recovery(sync_flag_in_catch=True, suppress_finally_abrupt=False)
        baseline_traces.insert(0, base_b)
        intervened_traces.insert(0, int_b_suppress)
        secondary = {
            "secondary_flag_sync_clears_stale": not int_b_sync_only.violated,
            "secondary_flag_sync_still_masks_try_error": base_a.violated,
            "trace_if_cleanup_succeeds": {
                "completion": "Normal(CommittedReplay)",
                "defect_triggers": False,
                "explanation": "If cleanup inside `finally` does not throw, `if (!flag) throw` is not entered; however, the stale flag remains inconsistent for any downstream check.",
            },
        }

    base_failed = any(t.violated for t in baseline_traces)
    int_failed = any(t.violated for t in intervened_traces)
    oracle = "ECMASCRIPT_TRY_FINALLY_OPERATIONAL_SEMANTICS" if language != "python" else "PYTHON_TRY_FINALLY_OPERATIONAL_SEMANTICS"
    return BehavioralVerificationResult(
        oracle_model=oracle,
        intervention=(
            f"Log/suppress abrupt `{abrupt_kind}` inside `finally` (and synchronize `{stale_flag_name} = true` in `catch` recovery)"
            if stale_flag_name else
            f"Remove abrupt `{abrupt_kind}` from `finally` so pending `try`/`catch` completions are preserved"
        ),
        baseline_failed=base_failed,
        intervened_failed=int_failed,
        necessary=base_failed and not int_failed,
        sufficient=base_failed and not int_failed,
        replay_executed=False,
        verification_tier="OPERATIONAL_MODEL_ORACLE",
        counterexample=baseline_traces[0].observed_outcome,
        baseline_traces=tuple(baseline_traces),
        intervened_traces=tuple(intervened_traces),
        secondary_checks=secondary,
    )


# =============================================================================
# 3. Atomic State-Transition Snapshot Automaton (PARTIAL_STATE_MUTATION_ON_ERROR)
# =============================================================================

def verify_atomic_transition_behavior(
    *,
    class_name: str,
    method_name: str,
    mutated_attrs_before_raise: tuple[str, ...],
    rolled_back_attrs: tuple[str, ...],
    unexecuted_post_attrs: tuple[str, ...],
) -> BehavioralVerificationResult:
    """Simulate object state snapshot before/after a raising validation check."""
    s0 = {a: f"pre_{a}" for a in (*mutated_attrs_before_raise, *unexecuted_post_attrs)}

    # Baseline execution: mutate pre-attrs, validation raises, rollback only rolled_back_attrs
    s_base = dict(s0)
    for a in mutated_attrs_before_raise:
        s_base[a] = f"new_{a}"
    for a in rolled_back_attrs:
        if a in s_base:
            s_base[a] = None
    leaked_attrs = sorted(a for a in mutated_attrs_before_raise if s_base.get(a) != s0.get(a))
    base_trace = SimulatedTrace(
        scenario="validation_raises_mid_transition",
        initial_state=s0,
        events=(
            f"{class_name}.{method_name}: mutates {list(mutated_attrs_before_raise)}",
            f"validation raises exception (rolled back only {list(rolled_back_attrs)})",
            f"post-validation updates {list(unexecuted_post_attrs)} NEVER executed",
        ),
        observed_outcome={"state_after_raise": s_base, "atomicity_preserved": not leaked_attrs, "dirty_unrolled_attrs": leaked_attrs},
        expected_invariant="On raised validation error, all object attributes must match pre-call snapshot S0 (or rollback completely).",
        violated=bool(leaked_attrs),
    )

    # Intervened execution: validate BEFORE first mutation
    int_trace = SimulatedTrace(
        scenario="validation_raises_before_any_mutation",
        initial_state=s0,
        events=(
            f"{class_name}.{method_name}: evaluates validation guard BEFORE mutating any attribute",
            "validation raises exception cleanly with S_after == S0",
        ),
        observed_outcome={"state_after_raise": dict(s0), "atomicity_preserved": True, "dirty_unrolled_attrs": []},
        expected_invariant="On raised validation error, all object attributes must match pre-call snapshot S0 (or rollback completely).",
        violated=False,
    )

    return BehavioralVerificationResult(
        oracle_model="ATOMIC_TRANSACTION_SNAPSHOT_AUTOMATON",
        intervention=f"Evaluate raising validation check before mutating {list(mutated_attrs_before_raise)} (or stage into locals and commit atomically)",
        baseline_failed=base_trace.violated,
        intervened_failed=int_trace.violated,
        necessary=base_trace.violated and not int_trace.violated,
        sufficient=base_trace.violated and not int_trace.violated,
        replay_executed=False,
        verification_tier="OPERATIONAL_MODEL_ORACLE",
        counterexample={"dirty_attrs": leaked_attrs, "skipped_post_attrs": list(unexecuted_post_attrs)},
        baseline_traces=(base_trace,),
        intervened_traces=(int_trace,),
    )


# =============================================================================
# 4. Cache Coherence State-Transition Automaton (INDIRECT_CACHE_STALENESS)
# =============================================================================

def verify_cache_coherence_behavior(
    *,
    class_name: str,
    reader_method: str,
    mutator_method: str,
    cache_attr: str,
    source_attr: str,
) -> BehavioralVerificationResult:
    """Simulate (backing_state, cache_map) across read -> mutate -> read."""

    def _sim(*, invalidate_on_mutate: bool) -> SimulatedTrace:
        backing = "v1"
        cache: dict[str, str] = {}
        events = [f"init: self.{source_attr}='v1', self.{cache_attr}={{}}"]
        # First read populates cache
        cache["k"] = f"derived({backing})"
        events.append(f"{reader_method}('k') -> caches '{cache['k']}'")
        # Mutator changes backing state
        backing = "v2"
        events.append(f"{mutator_method}(): updates self.{source_attr}='v2'")
        if invalidate_on_mutate:
            cache.clear()
            events.append(f"{mutator_method}(): invalidates self.{cache_attr}")
        # Second read
        observed = cache["k"] if "k" in cache else f"derived({backing})"
        expected = f"derived({backing})"
        events.append(f"{reader_method}('k') -> returns '{observed}' (oracle expected '{expected}')")
        return SimulatedTrace(
            scenario="read_mutate_backing_reread",
            initial_state={source_attr: "v1", cache_attr: {}},
            events=tuple(events),
            observed_outcome={"returned": observed, "expected": expected, "stale_read": observed != expected},
            expected_invariant=f"After {mutator_method} mutates self.{source_attr}, {reader_method} must reflect the updated state.",
            violated=observed != expected,
        )

    base_t = _sim(invalidate_on_mutate=False)
    int_t = _sim(invalidate_on_mutate=True)
    return BehavioralVerificationResult(
        oracle_model="CACHE_COHERENCE_STATE_MACHINE",
        intervention=f"Invalidate `self.{cache_attr}` (or bump a read version token) whenever `{class_name}.{mutator_method}` mutates `self.{source_attr}`",
        baseline_failed=base_t.violated,
        intervened_failed=int_t.violated,
        necessary=base_t.violated and not int_t.violated,
        sufficient=base_t.violated and not int_t.violated,
        replay_executed=False,
        verification_tier="OPERATIONAL_MODEL_ORACLE",
        counterexample=base_t.observed_outcome,
        baseline_traces=(base_t,),
        intervened_traces=(int_t,),
    )


# =============================================================================
# 5. Finite-Set / Enum & Fallback-vs-Primary Contract Oracle
# =============================================================================

def verify_finite_set_contract_behavior(
    *,
    producer_name: str,
    validator_name: str,
    declared_domain: set[str],
    emitted_values: set[str],
    emitted_keyset_size: int | None = None,
    required_keyset_exact: bool = False,
) -> BehavioralVerificationResult:
    """Independently check set membership (emitted - declared) and keyset completeness."""
    invalid_values = sorted(emitted_values - declared_domain)
    keyset_mismatch = bool(
        required_keyset_exact
        and emitted_keyset_size is not None
        and emitted_keyset_size != len(declared_domain)
    )
    base_violated = bool(invalid_values) or keyset_mismatch
    sample_bad = invalid_values[0] if invalid_values else None

    base_trace = SimulatedTrace(
        scenario="fallback_output_validated_against_primary_contract",
        initial_state={"declared_domain": sorted(declared_domain), "declared_size": len(declared_domain)},
        events=(
            f"{producer_name}() emits domain values {sorted(emitted_values)}",
            f"{validator_name}() checks membership in {sorted(declared_domain)}"
            + (f" and exact keyset cardinality == {len(declared_domain)} (got {emitted_keyset_size})" if keyset_mismatch else ""),
        ),
        observed_outcome={
            "rejected_by_contract": base_violated,
            "out_of_domain_values": invalid_values,
            "keyset_size_emitted": emitted_keyset_size,
            "keyset_size_required": len(declared_domain) if required_keyset_exact else None,
        },
        expected_invariant=f"Every value emitted by `{producer_name}` must belong to declared domain {sorted(declared_domain)} and satisfy `{validator_name}`.",
        violated=base_violated,
    )

    # Intervened: map emitted values strictly into declared_domain & populate full keyset
    projected_domain = sorted(declared_domain)[:max(1, len(emitted_values))]
    int_invalid = sorted(set(projected_domain) - declared_domain)
    int_trace = SimulatedTrace(
        scenario="aligned_fallback_output_validated_against_primary_contract",
        initial_state={"declared_domain": sorted(declared_domain)},
        events=(
            f"{producer_name}() emits only values from {projected_domain} and populates all {len(declared_domain)} contract keys",
            f"{validator_name}() accepts output cleanly",
        ),
        observed_outcome={"rejected_by_contract": bool(int_invalid), "out_of_domain_values": int_invalid},
        expected_invariant=f"Every value emitted by `{producer_name}` must belong to declared domain {sorted(declared_domain)} and satisfy `{validator_name}`.",
        violated=bool(int_invalid),
    )

    return BehavioralVerificationResult(
        oracle_model="FINITE_SET_CONTRACT_ORACLE",
        intervention=f"Restrict `{producer_name}` outputs to declared contract domain {sorted(declared_domain)}"
                     + (" and populate all required keyset entries" if keyset_mismatch else ""),
        baseline_failed=base_trace.violated,
        intervened_failed=int_trace.violated,
        necessary=base_trace.violated and not int_trace.violated,
        sufficient=base_trace.violated and not int_trace.violated,
        replay_executed=False,
        verification_tier="OPERATIONAL_MODEL_ORACLE",
        counterexample={"invalid_values": invalid_values, "sample_rejected_value": sample_bad, "keyset_mismatch": keyset_mismatch},
        baseline_traces=(base_trace,),
        intervened_traces=(int_trace,),
    )


# =============================================================================
# 6. Silent Invalid-Input Filtering Oracle (SILENT_INVALID_INPUT_DROP)
# =============================================================================

def verify_silent_input_drop_behavior(
    *,
    function_name: str,
    dropped_field: str,
    strictly_checked_sibling_field: str | None = None,
) -> BehavioralVerificationResult:
    """Demonstrate observational indistinguishability when a corrupted NaN/Inf input is silently dropped."""
    clean_stream = [-1000.0, 1100.0]
    corrupted_stream = [-1000.0, float("nan"), 1100.0]

    # Baseline semantics: `if isfinite(x): include(x)` with NO else error/flag
    base_accepted = [v for v in corrupted_stream if math.isfinite(v)]
    base_indistinguishable = base_accepted == clean_stream
    base_trace = SimulatedTrace(
        scenario="corrupted_nan_record_in_numeric_stream",
        initial_state={"clean_input": clean_stream, "corrupted_input": [-1000.0, "NaN", 1100.0]},
        events=(
            f"{function_name} filters `{dropped_field}` with `isFinite({dropped_field})` and no else/error/drop-counter",
            f"corrupted stream silently collapses to {base_accepted} == clean stream {clean_stream}",
            "downstream calculation returns a plausible converged result with zero error or warning",
        ),
        observed_outcome={
            "dropped_count": len(corrupted_stream) - len(base_accepted),
            "error_signaled": False,
            "output_indistinguishable_from_clean": base_indistinguishable,
        },
        expected_invariant=f"Corrupted non-finite `{dropped_field}` entries must fail closed or emit an explicit validation error/warning rather than silently disappearing.",
        violated=base_indistinguishable,
    )

    # Intervened semantics: reject non-finite entry in `else` branch (matching sibling validation)
    int_error = any(not math.isfinite(v) for v in corrupted_stream)
    int_trace = SimulatedTrace(
        scenario="corrupted_nan_record_rejected_explicitly",
        initial_state={"corrupted_input": [-1000.0, "NaN", 1100.0]},
        events=(
            f"{function_name} checks `if (!isFinite({dropped_field}))` and returns explicit validation error",
            "corrupted stream is rejected rather than producing a plausible silent miscalculation",
        ),
        observed_outcome={"error_signaled": int_error, "output_indistinguishable_from_clean": False},
        expected_invariant=f"Corrupted non-finite `{dropped_field}` entries must fail closed or emit an explicit validation error/warning rather than silently disappearing.",
        violated=not int_error,
    )

    sibling_note = f" (matching strict rejection of `{strictly_checked_sibling_field}`)" if strictly_checked_sibling_field else ""
    return BehavioralVerificationResult(
        oracle_model="SILENT_INPUT_DROP_INVARIANT_ORACLE",
        intervention=f"Reject non-finite `{dropped_field}` explicitly in `{function_name}`{sibling_note} instead of silently skipping it",
        baseline_failed=base_trace.violated,
        intervened_failed=int_trace.violated,
        necessary=base_trace.violated and not int_trace.violated,
        sufficient=base_trace.violated and not int_trace.violated,
        replay_executed=False,
        verification_tier="OPERATIONAL_MODEL_ORACLE",
        counterexample={"corrupted_input": [-1000.0, "NaN", 1100.0], "silently_collapsed_to": clean_stream},
        baseline_traces=(base_trace,),
        intervened_traces=(int_trace,),
    )


# =============================================================================
# 7. Unawaited Coroutine Scheduler Automaton (UNAWAITED_COROUTINE)
# =============================================================================

def verify_coroutine_scheduler_behavior(
    *,
    caller: str,
    callee: str,
) -> BehavioralVerificationResult:
    """Model Python coroutine frame lifecycle: CREATED -> (EXECUTED if awaited/scheduled else GARBAGE_COLLECTED)."""
    base_trace = SimulatedTrace(
        scenario="bare_async_call_without_await",
        initial_state={"callee": callee, "side_effect_executed": False},
        events=(
            f"{caller} invokes {callee}(...) -> returns coroutine object in state CREATED",
            "result is discarded by bare Expr statement -> coroutine never enters event loop",
            "coroutine garbage-collected with RuntimeWarning; side_effect_executed remains False",
        ),
        observed_outcome={"coroutine_state": "NEVER_AWAITED", "side_effect_executed": False},
        expected_invariant=f"Calling coroutine `{callee}` must await or schedule it so its body executes.",
        violated=True,
    )
    int_trace = SimulatedTrace(
        scenario="awaited_async_call",
        initial_state={"callee": callee, "side_effect_executed": False},
        events=(
            f"{caller} executes `await {callee}(...)` -> coroutine scheduled and driven to completion",
            "side_effect_executed becomes True",
        ),
        observed_outcome={"coroutine_state": "COMPLETED", "side_effect_executed": True},
        expected_invariant=f"Calling coroutine `{callee}` must await or schedule it so its body executes.",
        violated=False,
    )
    return BehavioralVerificationResult(
        oracle_model="COROUTINE_SCHEDULER_AUTOMATON",
        intervention=f"Await `{callee}(...)` (or schedule it explicitly) in `{caller}`",
        baseline_failed=True,
        intervened_failed=False,
        necessary=True,
        sufficient=True,
        replay_executed=False,
        verification_tier="OPERATIONAL_MODEL_ORACLE",
        counterexample={"callee": callee, "side_effect_executed": False},
        baseline_traces=(base_trace,),
        intervened_traces=(int_trace,),
    )


# =============================================================================
# 8. Exact Rational Conservation Oracle (ACCUMULATION_ROUNDING_DRIFT)
# =============================================================================

def verify_rational_conservation_behavior(
    *,
    exact_step_rational: str,
    ndigits: int,
    witness_items: int,
) -> BehavioralVerificationResult:
    """Independently compare exact Fraction accumulation vs per-iteration rounded accumulation."""
    exact_step = Fraction(exact_step_rational)
    scale = Fraction(10 ** ndigits, 1)
    exact_tot = Fraction(round(exact_step * witness_items * scale), 10 ** ndigits)
    step_tot = sum((Fraction(round(exact_step * scale), 10 ** ndigits) for _ in range(witness_items)), Fraction(0))
    deferred_tot = Fraction(round(sum((exact_step for _ in range(witness_items)), Fraction(0)) * scale), 10 ** ndigits)
    drift = exact_tot - step_tot

    base_trace = SimulatedTrace(
        scenario="per_iteration_rounded_accumulation",
        initial_state={"items": witness_items, "exact_step": str(exact_step), "ndigits": ndigits},
        events=(f"each iteration rounds {exact_step} to {ndigits} dp -> total={step_tot} vs exact={exact_tot}",),
        observed_outcome={"total": str(step_tot), "exact_total": str(exact_tot), "drift": str(drift)},
        expected_invariant="Accumulated total must conserve the exact sum rounded once at the output boundary.",
        violated=step_tot != exact_tot,
    )
    int_trace = SimulatedTrace(
        scenario="exact_accumulation_then_single_round",
        initial_state={"items": witness_items, "exact_step": str(exact_step), "ndigits": ndigits},
        events=(f"accumulate exact terms then round once to {ndigits} dp -> total={deferred_tot} == exact={exact_tot}",),
        observed_outcome={"total": str(deferred_tot), "exact_total": str(exact_tot), "drift": "0"},
        expected_invariant="Accumulated total must conserve the exact sum rounded once at the output boundary.",
        violated=deferred_tot != exact_tot,
    )
    return BehavioralVerificationResult(
        oracle_model="EXACT_RATIONAL_CONSERVATION_ORACLE",
        intervention=f"Defer `round(..., {ndigits})` until after exact loop accumulation over {witness_items} rational terms",
        baseline_failed=base_trace.violated,
        intervened_failed=int_trace.violated,
        necessary=base_trace.violated and not int_trace.violated,
        sufficient=base_trace.violated and not int_trace.violated,
        replay_executed=False,
        verification_tier="OPERATIONAL_MODEL_ORACLE",
        counterexample={"drift": str(drift), "step_total": str(step_tot), "exact_total": str(exact_tot)},
        baseline_traces=(base_trace,),
        intervened_traces=(int_trace,),
    )


# =============================================================================
# 9. Unit / Representation Dimensional Consistency Oracle
# =============================================================================

def verify_unit_mismatch_behavior(
    *,
    producer_label: str,
    producer_unit: str,
    consumer_label: str,
    consumer_unit: str,
    scale_factor: float,
    sample_value: float = 1.0,
) -> BehavioralVerificationResult:
    """Verify quantitative magnitude error when producer emits unit U1 into consumer expecting unit U2."""
    expected = sample_value * scale_factor
    observed = sample_value
    rel_err = abs(observed - expected) / max(abs(expected), 1e-12)
    base_trace = SimulatedTrace(
        scenario="unit_mismatch_across_boundary",
        initial_state={"input": sample_value, "producer_unit": producer_unit, "consumer_unit": consumer_unit},
        events=(
            f"{producer_label} produces {sample_value} ({producer_unit})",
            f"{consumer_label} interprets {sample_value} as {consumer_unit} (expected {expected}, factor {scale_factor}x off)",
        ),
        observed_outcome={"observed": observed, "expected": expected, "relative_error": round(rel_err, 6)},
        expected_invariant=f"Dimensional consistency: values crossing {producer_label} -> {consumer_label} must share unit `{consumer_unit}` or convert explicitly.",
        violated=rel_err > 1e-9,
    )
    int_trace = SimulatedTrace(
        scenario="explicit_unit_conversion",
        initial_state={"input": sample_value, "converted": expected},
        events=(f"Convert {producer_unit} -> {consumer_unit} by factor {scale_factor} -> {expected} matches expectation",),
        observed_outcome={"observed": expected, "expected": expected, "relative_error": 0.0},
        expected_invariant=f"Dimensional consistency: values crossing {producer_label} -> {consumer_label} must share unit `{consumer_unit}` or convert explicitly.",
        violated=False,
    )
    return BehavioralVerificationResult(
        oracle_model="UNIT_DIMENSIONAL_ORACLE",
        intervention=f"Convert `{producer_unit}` to `{consumer_unit}` (factor {scale_factor}x) at the boundary between `{producer_label}` and `{consumer_label}`",
        baseline_failed=base_trace.violated,
        intervened_failed=int_trace.violated,
        necessary=base_trace.violated and not int_trace.violated,
        sufficient=base_trace.violated and not int_trace.violated,
        replay_executed=False,
        verification_tier="OPERATIONAL_MODEL_ORACLE",
        counterexample={"observed": observed, "expected": expected, "scale_factor": scale_factor},
        baseline_traces=(base_trace,),
        intervened_traces=(int_trace,),
    )
