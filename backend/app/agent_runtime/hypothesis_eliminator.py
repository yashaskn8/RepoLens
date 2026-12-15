"""Deterministic competing-hypothesis elimination and contract-vs-test triangulation.

Attacks confirmation bias and single-cause tunnel vision:
- Explicitly models supporting evidence, contradictory evidence, required
  assumptions, predicted observable outcomes, missing semantic facts,
  discriminating evidence, verification cost, and documented rejection bases.
- Eliminates unsupported hypotheses using actual source contracts, annotations,
  and source-bound multi-factor counterfactual executions.
- Preserves causal ambiguity explicitly when multiple root causes remain
  consistent with all available evidence (including stale tests vs stale specs).

Strictly deterministic, non-agentic, read-only, and LLM-independent.
"""

from __future__ import annotations

import ast
import re
from dataclasses import asdict, dataclass
from typing import Any, Literal

from app.agent_runtime.source_bound_semantics import (
    MultiFactorCounterfactualResult,
    SafeASTExecutor,
)

HypothesisStatus = Literal["SURVIVING", "REJECTED", "AMBIGUOUS"]


@dataclass(frozen=True)
class StructuredHypothesis:
    hypothesis_id: str
    role: str
    claim: str
    location: dict[str, Any]
    supporting_evidence: tuple[str, ...]
    contradictory_evidence: tuple[str, ...]
    required_assumptions: tuple[str, ...]
    predicted_outcomes: tuple[str, ...]
    missing_semantic_facts: tuple[str, ...]
    discriminating_evidence: tuple[str, ...]
    verification_cost: Literal["LOW", "MEDIUM", "HIGH"]
    status: HypothesisStatus
    rejection_basis: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class HypothesisEliminationResult:
    surviving: tuple[StructuredHypothesis, ...]
    rejected: tuple[StructuredHypothesis, ...]
    ambiguous: bool
    preferred_hypothesis_id: str | None
    elimination_summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "surviving": [h.to_dict() for h in self.surviving],
            "rejected": [h.to_dict() for h in self.rejected],
            "ambiguous": self.ambiguous,
            "preferred_hypothesis_id": self.preferred_hypothesis_id,
            "elimination_summary": self.elimination_summary,
        }


def eliminate_producer_vs_consumer_hypotheses(
    *,
    producer_loc: dict[str, Any],
    consumer_loc: dict[str, Any],
    defect_value: str,
    producer_declares_forbids_value: bool,
    producer_explicitly_allows_value: bool,
    producer_annotation: str | None = None,
) -> HypothesisEliminationResult:
    """Eliminate competing producer vs consumer blame hypotheses using explicit contract evidence."""
    if producer_explicitly_allows_value:
        h_prod = StructuredHypothesis(
            hypothesis_id="H_UPSTREAM_PRODUCER_DEFECT",
            role="UPSTREAM_PRODUCER",
            claim=f"Producer `{producer_loc.get('path')}:{producer_loc.get('function')}` violates its contract by emitting {defect_value}.",
            location=producer_loc,
            supporting_evidence=(f"Producer can return {defect_value}.",),
            contradictory_evidence=(f"Producer return annotation `{producer_annotation}` explicitly permits {defect_value}.",),
            required_assumptions=("Producer contract actually forbids the emitted value despite its annotation.",),
            predicted_outcomes=("Callers would fail even if they honored the declared signature.",),
            missing_semantic_facts=(),
            discriminating_evidence=("External specification contradicting the producer's declared return annotation.",),
            verification_cost="LOW",
            status="REJECTED",
            rejection_basis=f"REJECTED: Producer return annotation `{producer_annotation}` explicitly permits {defect_value}; emitting it is contractually legal.",
        )
        h_cons = StructuredHypothesis(
            hypothesis_id="H_DOWNSTREAM_CONSUMER_DEFECT",
            role="DOWNSTREAM_CONSUMER",
            claim=f"Consumer `{consumer_loc.get('path')}:{consumer_loc.get('function')}` omits handling for contractually permitted {defect_value}.",
            location=consumer_loc,
            supporting_evidence=(
                f"Producer explicitly declares `{producer_annotation}`.",
                f"Consumer dereferences/divides without guarding {defect_value}.",
            ),
            contradictory_evidence=(),
            required_assumptions=("Consumer is reachable with inputs where producer returns the boundary value.",),
            predicted_outcomes=(f"Adding a consumer boundary check eliminates failure without breaking producer contract `{producer_annotation}`.",),
            missing_semantic_facts=("Runtime call frequency of the boundary path.",),
            discriminating_evidence=(),
            verification_cost="LOW",
            status="SURVIVING",
        )
        return HypothesisEliminationResult(
            surviving=(h_cons,),
            rejected=(h_prod,),
            ambiguous=False,
            preferred_hypothesis_id=h_cons.hypothesis_id,
            elimination_summary=f"Eliminated upstream producer blame because `{producer_annotation}` explicitly allows {defect_value}; consumer omission survives.",
        )

    if producer_declares_forbids_value:
        h_prod = StructuredHypothesis(
            hypothesis_id="H_UPSTREAM_PRODUCER_DEFECT",
            role="UPSTREAM_PRODUCER",
            claim=f"Producer `{producer_loc.get('path')}:{producer_loc.get('function')}` breaches its declared non-nullable/non-empty contract `{producer_annotation}`.",
            location=producer_loc,
            supporting_evidence=(
                f"Producer declares `{producer_annotation}` forbidding {defect_value}.",
                f"Source path at line {producer_loc.get('line')} returns {defect_value}.",
            ),
            contradictory_evidence=(),
            required_assumptions=("Declared return annotation reflects the intended interface contract.",),
            predicted_outcomes=("Fixing producer prevents failure across ALL downstream consumers.",),
            missing_semantic_facts=("Whether other callers also rely on the non-nullable guarantee.",),
            discriminating_evidence=(),
            verification_cost="LOW",
            status="SURVIVING",
        )
        h_cons = StructuredHypothesis(
            hypothesis_id="H_LOCAL_CONSUMER_GUARD_ONLY",
            role="LOCAL_SYMPTOM_SUPPRESSION",
            claim=f"Consumer `{consumer_loc.get('path')}:{consumer_loc.get('function')}` should merely add a local guard.",
            location=consumer_loc,
            supporting_evidence=(f"Immediate exception occurs at {consumer_loc.get('path')}:{consumer_loc.get('line')}.",),
            contradictory_evidence=(
                f"Producer breaches its own declared contract `{producer_annotation}`; a local consumer guard masks the upstream contract violation for other callers.",
            ),
            required_assumptions=("Producer annotation is stale and all other consumers already guard the value.",),
            predicted_outcomes=("Suppresses local crash while leaving producer contract broken.",),
            missing_semantic_facts=(),
            discriminating_evidence=("Confirm whether producer annotation should be widened to Optional.",),
            verification_cost="LOW",
            status="REJECTED",
            rejection_basis=f"REJECTED as primary root cause: producer violates its own declared `{producer_annotation}` contract; a consumer-only guard masks upstream defect.",
        )
        return HypothesisEliminationResult(
            surviving=(h_prod,),
            rejected=(h_cons,),
            ambiguous=False,
            preferred_hypothesis_id=h_prod.hypothesis_id,
            elimination_summary=f"Eliminated consumer-only blame because producer violates its own `{producer_annotation}` contract; upstream producer defect survives.",
        )

    # Unannotated / ambiguous ownership -> preserve BOTH competing hypotheses honestly!
    h_prod = StructuredHypothesis(
        hypothesis_id="H_UPSTREAM_PRODUCER_DEFECT",
        role="UPSTREAM_PRODUCER",
        claim=f"Producer `{producer_loc.get('path')}:{producer_loc.get('function')}` may be erroneously emitting {defect_value}.",
        location=producer_loc,
        supporting_evidence=(f"Producer can emit {defect_value} at line {producer_loc.get('line')}.",),
        contradictory_evidence=(),
        required_assumptions=(f"Callers require producer never to return {defect_value}.",),
        predicted_outcomes=("Preventing emission upstream protects all callers.",),
        missing_semantic_facts=("Explicit producer return type annotation or unit test specification.",),
        discriminating_evidence=(f"Check tests/docs for `{producer_loc.get('function')}` to determine whether {defect_value} is legal.",),
        verification_cost="LOW",
        status="AMBIGUOUS",
    )
    h_cons = StructuredHypothesis(
        hypothesis_id="H_DOWNSTREAM_CONSUMER_DEFECT",
        role="DOWNSTREAM_CONSUMER",
        claim=f"Consumer `{consumer_loc.get('path')}:{consumer_loc.get('function')}` may be missing a required boundary check for legal {defect_value}.",
        location=consumer_loc,
        supporting_evidence=(f"Consumer fails immediately on {defect_value} at line {consumer_loc.get('line')}.",),
        contradictory_evidence=(),
        required_assumptions=(f"Producer returning {defect_value} is intentional domain behavior.",),
        predicted_outcomes=("Guarding at consumer handles the boundary case without altering producer.",),
        missing_semantic_facts=("Explicit domain contract for producer.",),
        discriminating_evidence=(f"Check callers of `{producer_loc.get('function')}`: if other callers guard {defect_value}, consumer is at fault.",),
        verification_cost="LOW",
        status="AMBIGUOUS",
    )
    return HypothesisEliminationResult(
        surviving=(h_prod, h_cons),
        rejected=(),
        ambiguous=True,
        preferred_hypothesis_id=None,
        elimination_summary="Causal ownership remains AMBIGUOUS: neither producer nor consumer declares an explicit contract deciding whether the emitted boundary value is legal.",
    )


def eliminate_multifactor_hypotheses(
    cf: MultiFactorCounterfactualResult,
    loc_a: dict[str, Any],
    loc_b: dict[str, Any],
) -> HypothesisEliminationResult:
    """Eliminate single-factor hypotheses using actual source-bound 4-quadrant counterfactual outcomes."""
    if cf.structure == "REDUNDANT_OVERDETERMINED":
        rej_a = StructuredHypothesis(
            hypothesis_id="H_FACTOR_A_ALONE_SUFFICIENT",
            role="SINGLE_FACTOR",
            claim=f"Correcting `{cf.factor_a_desc}` alone resolves the failure.",
            location=loc_a,
            supporting_evidence=(f"Factor A independently triggers failure.",),
            contradictory_evidence=(f"Counterexample to sufficiency: source-bound execution after fixing A alone STILL fails ({cf.intervene_a_outcome}).",),
            required_assumptions=("No independent redundant cause exists.",),
            predicted_outcomes=("Fixing A alone would make execution match expected output.",),
            missing_semantic_facts=(),
            discriminating_evidence=(),
            verification_cost="LOW",
            status="REJECTED",
            rejection_basis=f"REJECTED by source-bound counterfactual: fixing A alone still fails ({cf.intervene_a_outcome.get('return_value') or cf.intervene_a_outcome.get('exception_type')}) due to redundant cause B.",
        )
        rej_b = StructuredHypothesis(
            hypothesis_id="H_FACTOR_B_ALONE_SUFFICIENT",
            role="SINGLE_FACTOR",
            claim=f"Correcting `{cf.factor_b_desc}` alone resolves the failure.",
            location=loc_b,
            supporting_evidence=(f"Factor B independently triggers failure.",),
            contradictory_evidence=(f"Counterexample to sufficiency: source-bound execution after fixing B alone STILL fails ({cf.intervene_b_outcome}).",),
            required_assumptions=("No independent redundant cause exists.",),
            predicted_outcomes=("Fixing B alone would make execution match expected output.",),
            missing_semantic_facts=(),
            discriminating_evidence=(),
            verification_cost="LOW",
            status="REJECTED",
            rejection_basis=f"REJECTED by source-bound counterfactual: fixing B alone still fails ({cf.intervene_b_outcome.get('return_value') or cf.intervene_b_outcome.get('exception_type')}) due to redundant cause A.",
        )
        surv = StructuredHypothesis(
            hypothesis_id="H_REDUNDANT_DUAL_CAUSES",
            role="REDUNDANT_CAUSE",
            claim=f"Both `{cf.factor_a_desc}` AND `{cf.factor_b_desc}` independently cause the failure; BOTH must be corrected.",
            location=loc_a,
            supporting_evidence=(cf.summary,),
            contradictory_evidence=(),
            required_assumptions=("Modeled witness inputs lie within valid caller domain.",),
            predicted_outcomes=(f"Jointly fixing A and B restores expected output ({cf.intervene_both_outcome}).",),
            missing_semantic_facts=(),
            discriminating_evidence=(),
            verification_cost="LOW",
            status="SURVIVING",
        )
        return HypothesisEliminationResult(
            surviving=(surv,),
            rejected=(rej_a, rej_b),
            ambiguous=False,
            preferred_hypothesis_id=surv.hypothesis_id,
            elimination_summary="Rejected both single-factor sufficiency hypotheses via source-bound counterfactuals; redundant dual-cause hypothesis survives.",
        )

    if cf.structure == "CANCELING_MASKED_DEFECT":
        rej_clean = StructuredHypothesis(
            hypothesis_id="H_SYSTEM_IS_CORRECT_BASELINE_MATCHES",
            role="FALSE_CLEAN",
            claim="The system is correct because baseline output matches expected output on the probe input.",
            location=loc_a,
            supporting_evidence=(f"Baseline matched expected output ({cf.baseline_outcome}).",),
            contradictory_evidence=(
                f"Fixing factor A alone EXPOSES hidden defect B ({cf.intervene_a_outcome}); "
                f"fixing factor B alone exposes defect A ({cf.intervene_b_outcome}).",
            ),
            required_assumptions=("Each component individually satisfies its contract.",),
            predicted_outcomes=("Fixing one component would preserve correctness.",),
            missing_semantic_facts=(),
            discriminating_evidence=(),
            verification_cost="LOW",
            status="REJECTED",
            rejection_basis="REJECTED by source-bound counterfactual: baseline succeeded only through accidental cancellation of two opposite defects.",
        )
        surv = StructuredHypothesis(
            hypothesis_id="H_DUAL_CANCELING_DEFECTS",
            role="CANCELING_DEFECT",
            claim=f"Two canceling defects (`{cf.factor_a_desc}` and `{cf.factor_b_desc}`) mask each other; fixing only one immediately exposes the other.",
            location=loc_a,
            supporting_evidence=(cf.summary,),
            contradictory_evidence=(),
            required_assumptions=("Both factor interventions represent intended component specifications.",),
            predicted_outcomes=("Fixing BOTH A and B preserves exact contract across all inputs, not just canceling points.",),
            missing_semantic_facts=(),
            discriminating_evidence=(),
            verification_cost="LOW",
            status="SURVIVING",
        )
        return HypothesisEliminationResult(
            surviving=(surv,),
            rejected=(rej_clean,),
            ambiguous=False,
            preferred_hypothesis_id=surv.hypothesis_id,
            elimination_summary="Rejected false-clean baseline hypothesis; proved dual canceling defects where single-factor repair exposes hidden second defect.",
        )

    surv = StructuredHypothesis(
        hypothesis_id=f"H_{cf.structure}",
        role=cf.structure,
        claim=cf.summary,
        location=loc_a,
        supporting_evidence=(cf.summary,),
        contradictory_evidence=(),
        required_assumptions=("Witness inputs satisfy caller preconditions.",),
        predicted_outcomes=(f"Intervention outcome: {cf.intervene_both_outcome or cf.intervene_a_outcome}.",),
        missing_semantic_facts=(),
        discriminating_evidence=(),
        verification_cost="LOW",
        status="SURVIVING",
    )
    return HypothesisEliminationResult(
        surviving=(surv,),
        rejected=(),
        ambiguous=False,
        preferred_hypothesis_id=surv.hypothesis_id,
        elimination_summary=cf.summary,
    )


# =============================================================================
# Contract vs Unit-Test vs Implementation Triangulation (Stale/Buggy Tests!)
# =============================================================================

_DOCTEST_RE = re.compile(r">>>\s*([A-Za-z_]\w*)\(([^)]*)\)\s*\n\s*([^\n]+)")


@dataclass(frozen=True)
class SpecTestConflict:
    code: str
    impl_path: str
    impl_function: str
    impl_line: int
    test_path: str
    test_function: str
    test_line: int
    inputs: tuple[Any, ...]
    impl_actual: Any
    test_expected: Any
    spec_expected: Any
    elimination: HypothesisEliminationResult


def detect_test_vs_spec_contradictions(modules: dict[str, ast.Module]) -> list[SpecTestConflict]:
    """Detect when an implementation AND its unit test agree, yet BOTH contradict an explicit docstring spec.

    Refuses to blindly trust either the unit test or the docstring: preserves BOTH
    `H_IMPL_AND_TEST_ENCODE_BUG` and `H_STALE_DOCSTRING_SPEC` as explicit competing
    hypotheses (`ambiguous=True`) with the exact source-bound concrete witness!
    """
    executor = SafeASTExecutor(modules, max_steps=350)
    # 1. Collect functions with literal doctest examples `>>> fn(args)\nexpected`
    specs: dict[str, tuple[str, ast.FunctionDef, list[tuple[tuple[Any, ...], Any]]]] = {}
    for path, mod in modules.items():
        if "test" in path.lower():
            continue
        for node in mod.body:
            if not isinstance(node, ast.FunctionDef):
                continue
            doc = ast.get_docstring(node) or ""
            examples: list[tuple[tuple[Any, ...], Any]] = []
            for m in _DOCTEST_RE.finditer(doc):
                if m.group(1) != node.name:
                    continue
                try:
                    args_tuple = ast.literal_eval(f"({m.group(2)},)") if m.group(2).strip() else ()
                    exp_val = ast.literal_eval(m.group(3).strip())
                    examples.append((args_tuple, exp_val))
                except Exception:
                    continue
            if examples:
                specs[node.name] = (path, node, examples)

    if not specs:
        return []

    # 2. Find test functions asserting `assert fn(args) == test_expected`
    conflicts: list[SpecTestConflict] = []
    for tpath, tmod in modules.items():
        if "test" not in tpath.lower():
            continue
        for tfn in (n for n in tmod.body if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")):
            for stmt in ast.walk(tfn):
                if not (isinstance(stmt, ast.Assert) and isinstance(stmt.test, ast.Compare)
                        and len(stmt.test.ops) == 1 and isinstance(stmt.test.ops[0], ast.Eq)
                        and isinstance(stmt.test.left, ast.Call) and isinstance(stmt.test.left.func, ast.Name)):
                    continue
                fname = stmt.test.left.func.id
                if fname not in specs:
                    continue
                try:
                    t_args = tuple(ast.literal_eval(a) for a in stmt.test.left.args)
                    t_exp = ast.literal_eval(stmt.test.comparators[0])
                except Exception:
                    continue
                impl_path, impl_fn, examples = specs[fname]
                for s_args, s_exp in examples:
                    if s_args != t_args or s_exp == t_exp:
                        continue
                    # Execute the ACTUAL implementation on the exact witness!
                    res = executor.call_function(impl_path, fname, args=t_args)
                    if not res.ok:
                        continue
                    if res.return_value == t_exp and res.return_value != s_exp:
                        h_bug = StructuredHypothesis(
                            hypothesis_id="H_TEST_AND_IMPL_ENCODE_DEFECT",
                            role="STALE_TEST_OR_SPEC_CONFLICT",
                            claim=f"Both `{impl_path}:{fname}` and `{tpath}:{tfn.name}` return/assert `{t_exp!r}`, violating the documented specification `{s_exp!r}` for input `{t_args!r}`.",
                            location={"path": impl_path, "function": fname, "line": impl_fn.lineno},
                            supporting_evidence=(
                                f"Source-bound AST execution confirmed `{fname}{t_args!r} == {res.return_value!r} != {s_exp!r}`.",
                                f"Unit test `{tpath}:{tfn.name}` (line {stmt.lineno}) asserts the divergent value `{t_exp!r}`.",
                            ),
                            contradictory_evidence=(f"Existing unit test `{tpath}:{tfn.name}` passes against current code.",),
                            required_assumptions=("Documented specification reflects the true product requirement.",),
                            predicted_outcomes=("Aligning implementation to spec will break the stale unit test.",),
                            missing_semantic_facts=("Authoritative external requirement / caller expectation.",),
                            discriminating_evidence=(f"Inspect callers of `{fname}` and issue/PR history to decide whether `{s_exp!r}` or `{t_exp!r}` is authoritative.",),
                            verification_cost="LOW",
                            status="AMBIGUOUS",
                        )
                        h_doc = StructuredHypothesis(
                            hypothesis_id="H_STALE_DOCUMENTATION_SPEC",
                            role="STALE_TEST_OR_SPEC_CONFLICT",
                            claim=f"The implementation and unit test `{tpath}:{tfn.name}` are correct (`{t_exp!r}`), and the docstring example (`{s_exp!r}`) is outdated/misleading.",
                            location={"path": impl_path, "function": fname, "line": impl_fn.lineno},
                            supporting_evidence=(f"Implementation and test `{tpath}:{tfn.name}` agree on `{t_exp!r}`.",),
                            contradictory_evidence=(f"Explicit docstring contract on `{fname}` specifies `{s_exp!r}`.",),
                            required_assumptions=("Unit test encodes the updated intended contract.",),
                            predicted_outcomes=("Updating docstring resolves the contradiction without changing runtime behavior.",),
                            missing_semantic_facts=("Caller reliance on old vs new behavior.",),
                            discriminating_evidence=(f"Audit downstream callers of `{fname}` for assumptions matching `{s_exp!r}` vs `{t_exp!r}`.",),
                            verification_cost="LOW",
                            status="AMBIGUOUS",
                        )
                        elim = HypothesisEliminationResult(
                            surviving=(h_bug, h_doc),
                            rejected=(),
                            ambiguous=True,
                            preferred_hypothesis_id=None,
                            elimination_summary=(
                                f"Unresolved contract contradiction on `{fname}{t_args!r}`: implementation == test (`{t_exp!r}`) "
                                f"but docstring spec expects `{s_exp!r}`. Both `H_TEST_AND_IMPL_ENCODE_DEFECT` and `H_STALE_DOCUMENTATION_SPEC` survive."
                            ),
                        )
                        conflicts.append(SpecTestConflict(
                            code="TEST_SPEC_IMPLEMENTATION_CONTRADICTION",
                            impl_path=impl_path, impl_function=fname, impl_line=impl_fn.lineno,
                            test_path=tpath, test_function=tfn.name, test_line=stmt.lineno,
                            inputs=t_args, impl_actual=res.return_value, test_expected=t_exp, spec_expected=s_exp,
                            elimination=elim,
                        ))
    return conflicts
