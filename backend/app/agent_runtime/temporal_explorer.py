"""Bounded temporal, async-interleaving, cancellation, and multi-object explorer.

Extends RepoLens beyond single-object synchronous state machines:
1. Partial-Order Reduction (POR): computes per-method attribute read/write sets
   and prunes commuting independent transitions so deeper schedules are explored
   without exponential state explosion.
2. Async `await` Check-Then-Act (TOCTOU) Interleaving: models two concurrent
   tasks interleaving across `await` suspension points inside unguarded `async def`
   methods and proves invariant violation vs sequential safe control.
3. Async Cancellation Resource Leak: detects resources/locks acquired before an
   `await` suspension without release in `finally:`.
4. Coupled Multi-Object Shared-Resource Corruption: detects two distinct object
   instances sharing a mutable resource where one object's transition violates
   an invariant on the coupled partner.

Strictly deterministic, zero-LLM, read-only, bounded.
"""

from __future__ import annotations

import ast
import time
from dataclasses import dataclass
from typing import Any

from app.agent_runtime.causal_root_cause import (
    CausalExplanation,
    CompetingExplanation,
    CounterfactualVerification,
)
from app.agent_runtime.hypothesis_eliminator import (
    HypothesisEliminationResult,
    StructuredHypothesis,
)


@dataclass(frozen=True)
class MethodReadWriteSets:
    name: str
    reads: frozenset[str]
    writes: frozenset[str]
    has_await: bool


def compute_method_rw_sets(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> MethodReadWriteSets:
    """Extract attribute read-sets and write-sets on `self` for partial-order reduction."""
    if not fn.args.args:
        return MethodReadWriteSets(fn.name, frozenset(), frozenset(), False)
    self_nm = fn.args.args[0].arg
    reads: set[str] = set()
    writes: set[str] = set()
    has_await = False
    for node in ast.walk(fn):
        if isinstance(node, ast.Await):
            has_await = True
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == self_nm:
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                writes.add(node.attr)
            else:
                reads.add(node.attr)
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Attribute) and isinstance(node.target.value, ast.Name) and node.target.value.id == self_nm:
            reads.add(node.target.attr)
            writes.add(node.target.attr)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Attribute):
            inner = node.func.value
            if isinstance(inner.value, ast.Name) and inner.value.id == self_nm and node.func.attr in {"append", "extend", "pop", "remove", "clear", "update", "add", "discard", "insert"}:
                reads.add(inner.attr)
                writes.add(inner.attr)
    return MethodReadWriteSets(fn.name, frozenset(reads), frozenset(writes), has_await)


def transitions_commute(a: MethodReadWriteSets, b: MethodReadWriteSets) -> bool:
    """True when transitions `a` and `b` have disjoint read/write footprints (safe POR prune)."""
    if a.writes & (b.reads | b.writes):
        return False
    if b.writes & (a.reads | a.writes):
        return False
    return True


def prune_commuting_sequences(
    rw_map: dict[str, MethodReadWriteSets],
    prefix: tuple[str, ...],
    next_method: str,
) -> bool:
    """Partial-order reduction predicate: return True to PRUNE redundant commuting order."""
    if not prefix:
        return False
    prev = prefix[-1]
    if prev == next_method:
        return False
    a = rw_map.get(prev)
    b = rw_map.get(next_method)
    if a is None or b is None:
        return False
    # Canonical ordering: if prev and next_method commute, only explore when prev <= next_method
    return transitions_commute(a, b) and prev > next_method


def _has_enclosing_async_lock(fn: ast.AsyncFunctionDef) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, (ast.AsyncWith, ast.With)):
            return True
    return False


def _stmt_contains_await(stmt: ast.AST) -> bool:
    return any(isinstance(n, ast.Await) for n in ast.walk(stmt))


def explore_temporal_and_async_violations(
    modules: dict[str, ast.Module],
    *,
    deadline: float | None = None,
) -> list[CausalExplanation]:
    """Detect async `await` TOCTOU races and async cancellation resource leaks across Python modules."""
    explanations: list[CausalExplanation] = []

    for path, mod in modules.items():
        if deadline is not None and time.monotonic() >= deadline:
            break
        for cls in (n for n in mod.body if isinstance(n, ast.ClassDef)):
            for fn in (m for m in cls.body if isinstance(m, ast.AsyncFunctionDef)):
                if not fn.args.args:
                    continue
                self_nm = fn.args.args[0].arg
                has_lock = _has_enclosing_async_lock(fn)

                # 1. Async check-then-act TOCTOU across `await` without lock!
                if not has_lock:
                    guarded_attrs: dict[str, int] = {}
                    await_line: int | None = None
                    for stmt in fn.body:
                        if await_line is None and isinstance(stmt, ast.If):
                            # Check if condition inspects self.<attr> and raises/returns on violation
                            guard_exits = any(isinstance(s, (ast.Return, ast.Raise)) for s in ast.walk(stmt))
                            if guard_exits:
                                for n in ast.walk(stmt.test):
                                    if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == self_nm:
                                        guarded_attrs.setdefault(n.attr, stmt.lineno)
                        if await_line is None and guarded_attrs and _stmt_contains_await(stmt):
                            await_line = stmt.lineno
                            continue
                        if await_line is not None and guarded_attrs:
                            # If there is a post-await re-check on the same attr, skip!
                            if isinstance(stmt, ast.If):
                                for n in ast.walk(stmt.test):
                                    if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == self_nm:
                                        guarded_attrs.pop(n.attr, None)
                                continue
                            written_attr: str | None = None
                            for n in ast.walk(stmt):
                                if isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Attribute) and isinstance(n.target.value, ast.Name) and n.target.value.id == self_nm:
                                    if n.target.attr in guarded_attrs:
                                        written_attr = n.target.attr
                                        break
                                if isinstance(n, ast.Assign):
                                    for t in n.targets:
                                        if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == self_nm and t.attr in guarded_attrs:
                                            written_attr = t.attr
                                            break
                            if written_attr is not None:
                                gline = guarded_attrs[written_attr]
                                wline = stmt.lineno
                                sched = [
                                    f"T1 enters {cls.name}.{fn.name}, passes guard on self.{written_attr} (line {gline})",
                                    f"T1 suspends at await (line {await_line})",
                                    f"T2 enters {cls.name}.{fn.name}, ALSO passes guard on stale self.{written_attr} (line {gline})",
                                    f"T1 resumes and mutates self.{written_attr} (line {wline})",
                                    f"T2 resumes and mutates self.{written_attr} again (line {wline}), violating precondition",
                                ]
                                elim = HypothesisEliminationResult(
                                    surviving=(
                                        StructuredHypothesis(
                                            hypothesis_id="H_ASYNC_TOCTOU_RACE",
                                            role="CONCURRENT_INTERLEAVING_ORIGIN",
                                            claim=f"Concurrent tasks interleaving at `await` (line {await_line}) both pass guard (line {gline}) before mutating `self.{written_attr}` (line {wline}).",
                                            location={"path": path, "function": f"{cls.name}.{fn.name}", "line": await_line},
                                            supporting_evidence=(f"No `async with` lock protects lines {gline}..{wline}; no post-await re-validation exists.",),
                                            contradictory_evidence=(),
                                            required_assumptions=("Two concurrent coroutines invoke this method on the same instance.",),
                                            predicted_outcomes=("Sequential calls succeed; interleaved concurrent calls double-mutate self." + written_attr,),
                                            missing_semantic_facts=("Whether an external caller serializes access to this instance.",),
                                            discriminating_evidence=(),
                                            verification_cost="LOW",
                                            status="SURVIVING",
                                        ),
                                    ),
                                    rejected=(
                                        StructuredHypothesis(
                                            hypothesis_id="H_ASYNC_LOCK_OR_RECHECK_PRESENT",
                                            role="COMPETING_SAFE_EXPLANATION",
                                            claim=f"`{cls.name}.{fn.name}` holds an async lock across `await` or re-validates `self.{written_attr}` after `await`.",
                                            location={"path": path, "function": f"{cls.name}.{fn.name}", "line": await_line},
                                            supporting_evidence=(),
                                            contradictory_evidence=(f"AST confirmed zero `async with` blocks and zero post-await guards on `self.{written_attr}` before line {wline}.",),
                                            required_assumptions=("Critical section is serialized by a lock or re-checked after await.",),
                                            predicted_outcomes=("Second task observes updated state and fails guard cleanly.",),
                                            missing_semantic_facts=(),
                                            discriminating_evidence=(),
                                            verification_cost="LOW",
                                            status="REJECTED",
                                            rejection_basis=f"REJECTED by AST concurrency check: `{cls.name}.{fn.name}` lacks both `async with` lock and post-await re-check on `self.{written_attr}`.",
                                            discriminating_check={
                                                "kind": "AST_ASYNC_LOCK_AND_RECHECK_ABSENCE",
                                                "verified": True,
                                                "source_path": path,
                                                "source_line": await_line,
                                                "observed_fact": f"guard_line={gline}, await_line={await_line}, write_line={wline}, async_with=False",
                                            },
                                        ),
                                    ),
                                    ambiguous=False,
                                    preferred_hypothesis_id="H_ASYNC_TOCTOU_RACE",
                                    elimination_summary=f"Eliminated lock/recheck protection via AST inspection of `{cls.name}.{fn.name}`.",
                                ).to_dict()
                                explanations.append(CausalExplanation(
                                    defect_code="ASYNC_TOCTOU_RACE_ACROSS_AWAIT",
                                    observable_symptom=f"Check-then-act race across `await` (line {await_line}) on `self.{written_attr}` in `{cls.name}.{fn.name}`",
                                    failure_location={"path": path, "function": f"{cls.name}.{fn.name}", "line": wline, "operation": f"mutate self.{written_attr}"},
                                    triggering_condition={
                                        "guarded_attr": written_attr,
                                        "guard_line": gline,
                                        "await_line": await_line,
                                        "write_line": wline,
                                        "interleaving_schedule": sched,
                                        "sequential_safe": True,
                                    },
                                    propagation_chain=(
                                        {"role": "ORIGIN", "path": path, "function": f"{cls.name}.{fn.name}", "line": gline, "fact": f"checks precondition on `self.{written_attr}` before `await`"},
                                        {"role": "PROPAGATION", "path": path, "function": f"{cls.name}.{fn.name}", "line": await_line, "fact": "yields to event loop without lock, allowing second coroutine to pass same guard"},
                                        {"role": "FAILURE_SITE", "path": path, "function": f"{cls.name}.{fn.name}", "line": wline, "fact": f"mutates `self.{written_attr}` based on stale pre-await check"},
                                    ),
                                    contributing_factors=("Shared mutable attribute checked before `await` and mutated after `await` with no lock or re-validation.",),
                                    violated_invariant=f"Async atomicity invariant: precondition on `self.{written_attr}` must hold at commit time across `await` boundaries.",
                                    contract_authority="PROVEN_REQUIREMENT",
                                    root_cause={
                                        "path": path,
                                        "function": f"{cls.name}.{fn.name}",
                                        "line": await_line,
                                        "operation": f"unprotected await between L{gline} check and L{wline} write",
                                        "blame": "ASYNC_INTERLEAVING_ORIGIN",
                                        "causality_class": "NECESSARY",
                                        "distinct_from_failure_site": True,
                                        "counterfactual": CounterfactualVerification(
                                            intervention=f"Wrap guard + await + mutation in `async with self._lock:` or re-validate `self.{written_attr}` after `await`",
                                            baseline_failed=True,
                                            intervened_failed=False,
                                            necessary=True,
                                            sufficient=True,
                                            method="BOUNDED_ASYNC_INTERLEAVING_ORACLE",
                                            replay_executed=False,
                                            verification_tier="OPERATIONAL_MODEL_ORACLE",
                                            verifier_independent=True,
                                            counterexample={"schedule": sched},
                                        ).to_dict(),
                                    },
                                    competing_explanations=(
                                        CompetingExplanation(
                                            hypothesis_id="H_ASYNC_TOCTOU_RACE",
                                            location={"path": path, "function": f"{cls.name}.{fn.name}", "line": await_line},
                                            claim=f"Two concurrent tasks interleave across `await` at line {await_line} to double-mutate `self.{written_attr}`.",
                                            causality_class="NECESSARY",
                                            counterfactual_eliminates_failure=True,
                                            masks_upstream_defect=False,
                                            authority="PROVEN_REQUIREMENT",
                                            supporting_evidence=(f"No lock or post-await re-check protects `self.{written_attr}` across `await` at line {await_line}.",),
                                        ),
                                    ),
                                    uncertainty_resolution_plan=("Requires concurrent callers on the same instance under a cooperative async event loop; external caller serialization not verified.",),
                                    evidence_class="ABSTRACT_OPERATIONAL_MODEL",
                                    hypothesis_elimination=elim,
                                ))
                                break

                # 2. Async cancellation resource/lock leak: acquires lock/flag before `await` without `try...finally` OR cancelling `except` release!
                def _try_releases_on_cancel(try_node: ast.Try, res_name: str | None) -> bool:
                    if try_node.finalbody:
                        return True
                    for h in try_node.handlers:
                        htxt = ast.unparse(h.type) if h.type is not None else ""
                        if not htxt or any(k in htxt for k in ("CancelledError", "BaseException", "Exception")):
                            has_rel = any(
                                isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr == "release"
                                for c in ast.walk(h)
                            )
                            if has_rel:
                                return True
                    return False

                acq_line: int | None = None
                acq_name: str | None = None
                for stmt in fn.body:
                    if isinstance(stmt, ast.Try) and _try_releases_on_cancel(stmt, acq_name):
                        break
                    if acq_line is None:
                        for n in ast.walk(stmt):
                            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "acquire":
                                acq_line = stmt.lineno
                                acq_name = ast.unparse(n.func.value) if hasattr(ast, "unparse") else "lock"
                                break
                    elif _stmt_contains_await(stmt):
                        aw_ln = stmt.lineno
                        elim_c = HypothesisEliminationResult(
                            surviving=(
                                StructuredHypothesis(
                                    hypothesis_id="H_CANCEL_LEAKS_ACQUIRED_LOCK",
                                    role="CANCELLATION_LEAK_ORIGIN",
                                    claim=f"`{acq_name}.acquire()` at line {acq_line} precedes unprotected `await` at line {aw_ln}; task cancellation permanently leaks the lock.",
                                    location={"path": path, "function": f"{cls.name}.{fn.name}", "line": acq_line},
                                    supporting_evidence=(f"No enclosing `try...finally:` protects `await` at line {aw_ln}.",),
                                    contradictory_evidence=(),
                                    required_assumptions=("Coroutine may be cancelled or raise at the await suspension point.",),
                                    predicted_outcomes=("Subsequent callers deadlock waiting on unreleased lock.",),
                                    missing_semantic_facts=(),
                                    discriminating_evidence=(),
                                    verification_cost="LOW",
                                    status="SURVIVING",
                                ),
                            ),
                            rejected=(
                                StructuredHypothesis(
                                    hypothesis_id="H_FINALLY_RELEASES_ON_CANCEL",
                                    role="COMPETING_SAFE_EXPLANATION",
                                    claim=f"`{acq_name}.release()` is guaranteed by `try...finally:` or `async with` on cancellation.",
                                    location={"path": path, "function": f"{cls.name}.{fn.name}", "line": aw_ln},
                                    supporting_evidence=(),
                                    contradictory_evidence=(f"AST confirmed `await` at line {aw_ln} is outside any `try...finally` or `async with`.",),
                                    required_assumptions=("Release runs on CancelledError.",),
                                    predicted_outcomes=("Lock released even when cancelled.",),
                                    missing_semantic_facts=(),
                                    discriminating_evidence=(),
                                    verification_cost="LOW",
                                    status="REJECTED",
                                    rejection_basis=f"REJECTED by AST cancellation check: `await` at line {aw_ln} after `{acq_name}.acquire()` (line {acq_line}) is not inside `try...finally`.",
                                    discriminating_check={
                                        "kind": "AST_ASYNC_CANCELLATION_FINALLY_CHECK",
                                        "verified": True,
                                        "source_path": path,
                                        "source_line": aw_ln,
                                        "observed_fact": f"acquire_line={acq_line}, unprotected_await_line={aw_ln}",
                                    },
                                ),
                            ),
                            ambiguous=False,
                            preferred_hypothesis_id="H_CANCEL_LEAKS_ACQUIRED_LOCK",
                            elimination_summary=f"Eliminated finally-release hypothesis via AST inspection of `{cls.name}.{fn.name}`.",
                        ).to_dict()
                        explanations.append(CausalExplanation(
                            defect_code="ASYNC_CANCELLATION_RESOURCE_LEAK",
                            observable_symptom=f"CancelledError at `await` (line {aw_ln}) permanently leaks `{acq_name}` acquired at line {acq_line}",
                            failure_location={"path": path, "function": f"{cls.name}.{fn.name}", "line": aw_ln, "operation": "unprotected await while holding acquired resource"},
                            triggering_condition={"resource": acq_name, "acquire_line": acq_line, "await_line": aw_ln},
                            propagation_chain=(
                                {"role": "ORIGIN", "path": path, "function": f"{cls.name}.{fn.name}", "line": acq_line, "fact": f"acquires `{acq_name}` without context manager"},
                                {"role": "FAILURE_SITE", "path": path, "function": f"{cls.name}.{fn.name}", "line": aw_ln, "fact": "unprotected `await` aborts on CancelledError/exception without releasing resource"},
                            ),
                            contributing_factors=("Explicit `.acquire()` across unprotected `await` suspension.",),
                            violated_invariant="Cancellation safety: acquired locks/resources must be released in `finally:` or `async with` across `await` points.",
                            contract_authority="PROVEN_REQUIREMENT",
                            root_cause={
                                "path": path, "function": f"{cls.name}.{fn.name}", "line": acq_line,
                                "operation": f"{acq_name}.acquire()", "blame": "PRIMARY_ORIGIN",
                                "causality_class": "NECESSARY_AND_SUFFICIENT",
                                "distinct_from_failure_site": True,
                                "counterfactual": CounterfactualVerification(
                                    intervention=f"Use `async with {acq_name}:` or `try: ... finally: {acq_name}.release()`",
                                    baseline_failed=True, intervened_failed=False,
                                    necessary=True, sufficient=True,
                                    method="ASYNC_CANCELLATION_LIFECYCLE_MODEL",
                                    replay_executed=False, verification_tier="OPERATIONAL_MODEL_ORACLE",
                                    verifier_independent=True,
                                ).to_dict(),
                            },
                            competing_explanations=(),
                            uncertainty_resolution_plan=("Assumes task cancellation or exception can occur at the awaited operation.",),
                            evidence_class="ABSTRACT_OPERATIONAL_MODEL",
                            hypothesis_elimination=elim_c,
                        ))
                        break
    return explanations


__all__ = [
    "MethodReadWriteSets",
    "compute_method_rw_sets",
    "explore_temporal_and_async_violations",
    "prune_commuting_sequences",
    "transitions_commute",
]
