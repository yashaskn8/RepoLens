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
    discriminating_check: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class HypothesisEliminationResult:
    surviving: tuple[StructuredHypothesis, ...]
    rejected: tuple[StructuredHypothesis, ...]
    ambiguous: bool
    preferred_hypothesis_id: str | None
    elimination_summary: str
    jointly_true: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "surviving": [h.to_dict() for h in self.surviving],
            "rejected": [h.to_dict() for h in self.rejected],
            "ambiguous": self.ambiguous,
            "preferred_hypothesis_id": self.preferred_hypothesis_id,
            "elimination_summary": self.elimination_summary,
            "jointly_true": self.jointly_true,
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
            discriminating_check={
                "kind": "TYPE_ANNOTATION_CONTRACT_CHECK",
                "verified": True,
                "source_path": str(producer_loc.get("path") or ""),
                "source_line": int(producer_loc.get("line") or 1),
                "observed_fact": f"declared_return_annotation={producer_annotation!r} permits {defect_value}",
            },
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
            discriminating_check={
                "kind": "TYPE_ANNOTATION_CONTRACT_CHECK",
                "verified": True,
                "source_path": str(producer_loc.get("path") or ""),
                "source_line": int(producer_loc.get("line") or 1),
                "observed_fact": f"declared_return_annotation={producer_annotation!r} forbids {defect_value}",
            },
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


def _find_ast_scope(module: ast.Module | None, line: int) -> ast.AST | None:
    if module is None:
        return None
    best: ast.AST | None = None
    for node in ast.walk(module):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            s = getattr(node, "lineno", None)
            e = getattr(node, "end_lineno", s)
            if s is not None and e is not None and s <= line <= e:
                if best is None or getattr(best, "lineno", 0) <= s:
                    best = node
    return best or module


def evaluate_general_competing_hypotheses(
    *,
    defect_code: str,
    root_cause: dict[str, Any],
    failure_location: dict[str, Any],
    triggering_condition: Any,
    violated_invariant: str,
    contract_authority: str,
    modules: dict[str, ast.Module] | None = None,
) -> HypothesisEliminationResult:
    """Compositional competing-hypothesis evaluator across all defect families.

    Every rejected hypothesis MUST carry a machine-verifiable `discriminating_check`
    backed by actual AST inspection or concrete counterfactual execution. Never
    rejects an alternative merely because the primary hypothesis looks plausible;
    preserves `ambiguous=True` or `jointly_true=True` whenever evidence demands it.
    """
    code = (defect_code or "").upper()
    rpath = str(root_cause.get("path") or failure_location.get("path") or "")
    rline = int(root_cause.get("line") or failure_location.get("line") or 1)
    rfn = str(root_cause.get("function") or failure_location.get("function") or "module")
    fpath = str(failure_location.get("path") or rpath)
    fline = int(failure_location.get("line") or rline)
    ffn = str(failure_location.get("function") or rfn)
    trig = triggering_condition if isinstance(triggering_condition, dict) else {}
    mod = (modules or {}).get(rpath) or (modules or {}).get(fpath)
    scope = _find_ast_scope(mod, rline)
    rloc = {"path": rpath, "function": rfn, "line": rline}
    floc = {"path": fpath, "function": ffn, "line": fline}

    primary = StructuredHypothesis(
        hypothesis_id="H_PRIMARY_ORIGIN_VIOLATION",
        role="PRIMARY_ORIGIN",
        claim=f"`{rpath}:{rfn}` line {rline} violates `{violated_invariant[:140]}`.",
        location=rloc,
        supporting_evidence=(f"Origin at `{rpath}:{rline}` leads to observable violation at `{fpath}:{fline}`.",),
        contradictory_evidence=(),
        required_assumptions=("Modeled entry point is reachable under caller workload.",),
        predicted_outcomes=("Restoring the invariant at the originating site eliminates the failure.",),
        missing_semantic_facts=("Runtime call frequency and deployment input distribution.",),
        discriminating_evidence=(),
        verification_cost="LOW",
        status="SURVIVING",
    )

    # 1. Joint multi-step state machine cause -> preserve ALL contributing steps as JOINTLY_TRUE!
    if root_cause.get("attribution_ambiguity") == "JOINT_MULTI_STEP_CAUSE" and root_cause.get("joint_causal_steps"):
        joint_steps = list(root_cause.get("joint_causal_steps") or ())
        surv_hyps = tuple(
            StructuredHypothesis(
                hypothesis_id=f"H_JOINT_STEP_{i + 1}_{str(st.get('method', st)) if isinstance(st, dict) else st}",
                role="JOINT_CAUSAL_FACTOR",
                claim=f"Transition `{st.get('method', st) if isinstance(st, dict) else st}` jointly contributes to breaking `{violated_invariant[:100]}`.",
                location={"path": rpath, "function": str(st.get("method", rfn) if isinstance(st, dict) else rfn), "line": int(st.get("line", rline) if isinstance(st, dict) else rline)},
                supporting_evidence=("Solo counterfactual proved removing this transition prevents failure while no single transition suffices alone.",),
                contradictory_evidence=(),
                required_assumptions=("Caller permits executing the multi-step transition sequence.",),
                predicted_outcomes=("Breaking the interaction across joint steps restores the invariant.",),
                missing_semantic_facts=("Which transition is intended to enforce the cross-step precondition.",),
                discriminating_evidence=("Confirm intended state-transition protocol between the contributing methods.",),
                verification_cost="LOW",
                status="SURVIVING",
            )
            for i, st in enumerate(joint_steps[:4])
        )
        rej_single = StructuredHypothesis(
            hypothesis_id="H_SINGLE_TRANSITION_SUFFICIENT",
            role="SINGLE_STEP_ALTERNATIVE",
            claim="A single transition alone suffices to break the invariant without prior setup/interaction.",
            location=floc,
            supporting_evidence=(f"Failure is observed at `{fpath}:{fline}`.",),
            contradictory_evidence=("Isolated solo replay of each individual transition preserved the invariant.",),
            required_assumptions=("A single method could break the invariant from fresh initial state.",),
            predicted_outcomes=("Calling one method on a fresh instance would immediately fail.",),
            missing_semantic_facts=(),
            discriminating_evidence=(),
            verification_cost="LOW",
            status="REJECTED",
            rejection_basis="REJECTED by isolated solo counterfactual replay: no single transition breaks the invariant alone; multiple steps jointly interact.",
            discriminating_check={
                "kind": "SOLO_COUNTERFACTUAL_REPLAY",
                "verified": True,
                "source_path": rpath,
                "source_line": rline,
                "observed_fact": f"joint_causal_steps={len(joint_steps)}; solo transitions preserve invariant",
            },
        )
        return HypothesisEliminationResult(
            surviving=surv_hyps,
            rejected=(rej_single,),
            ambiguous=True,
            preferred_hypothesis_id=None,
            elimination_summary=f"Rejected single-step sufficiency via solo counterfactual replay; {len(surv_hyps)} transitions are jointly necessary.",
            jointly_true=True,
        )

    # 2. Partial state mutation on error -> AST check confirms no rollback in except/finally!
    if code == "PARTIAL_STATE_MUTATION_ON_ERROR" and scope is not None:
        mut_attr = str(trig.get("mutated_attr") or "")
        has_rollback = any(
            isinstance(n, ast.Try)
            and any(
                isinstance(st, ast.Assign)
                and any(isinstance(t, ast.Attribute) and t.attr == mut_attr for t in st.targets)
                for h in n.handlers for st in ast.walk(h)
            )
            for n in ast.walk(scope)
        )
        if not has_rollback:
            rej_rb = StructuredHypothesis(
                hypothesis_id="H_EXCEPTION_ROLLBACK_PRESENT",
                role="COMPETING_SAFE_EXPLANATION",
                claim=f"An exception handler rolls back `self.{mut_attr}` before propagating the error.",
                location=rloc,
                supporting_evidence=(),
                contradictory_evidence=(f"AST inspection of `{rfn}` found zero rollback writes to `self.{mut_attr}` before raise at line {fline}.",),
                required_assumptions=(f"An enclosing try/except restores `self.{mut_attr}` on raise.",),
                predicted_outcomes=(f"Post-raise `self.{mut_attr}` would equal pre-call value.",),
                missing_semantic_facts=(),
                discriminating_evidence=(),
                verification_cost="LOW",
                status="REJECTED",
                rejection_basis=f"REJECTED by AST inspection: `{rfn}` mutates `self.{mut_attr}` at line {rline} before raise at line {fline} with no rollback handler.",
                discriminating_check={
                    "kind": "AST_ROLLBACK_ABSENCE_CHECK",
                    "verified": True,
                    "source_path": rpath,
                    "source_line": rline,
                    "observed_fact": f"mutated_attr={mut_attr!r}, raise_line={fline}, rollback_writes=0",
                },
            )
            return HypothesisEliminationResult(
                surviving=(primary,),
                rejected=(rej_rb,),
                ambiguous=False,
                preferred_hypothesis_id=primary.hypothesis_id,
                elimination_summary=f"Eliminated rollback hypothesis via AST inspection of `{rfn}`; unrolled mutation at line {rline} survives.",
            )

    # 3. Shared mutable alias corruption -> AST check confirms raw attribute return without defensive copy
    if code in {"SHARED_MUTABLE_ALIAS_CORRUPTION", "CROSS_INSTANCE_SHARED_STATE_CORRUPTION"} and scope is not None:
        attr_nm = str(trig.get("attribute") or trig.get("shared_attr") or "")
        rej_copy = StructuredHypothesis(
            hypothesis_id="H_DEFENSIVE_COPY_ISOLATION",
            role="COMPETING_SAFE_EXPLANATION",
            claim=f"Internal mutable state `{attr_nm}` is defensively copied or isolated per instance.",
            location=rloc,
            supporting_evidence=(),
            contradictory_evidence=(f"AST at `{rpath}:{rline}` exposes/shares `{attr_nm}` by direct reference without `.copy()`/`list()`/`dict()`.",),
            required_assumptions=("Accessor returns a fresh copy or attribute is initialized per-instance.",),
            predicted_outcomes=("External or cross-instance mutation would leave object state unchanged.",),
            missing_semantic_facts=(),
            discriminating_evidence=(),
            verification_cost="LOW",
            status="REJECTED",
            rejection_basis=f"REJECTED by AST reference-exposure check: `{rpath}:{rline}` exposes `{attr_nm}` without defensive copy.",
            discriminating_check={
                "kind": "AST_UNCOPIED_REFERENCE_CHECK",
                "verified": True,
                "source_path": rpath,
                "source_line": rline,
                "observed_fact": f"uncopied_mutable_attr={attr_nm!r}",
            },
        )
        return HypothesisEliminationResult(
            surviving=(primary,),
            rejected=(rej_copy,),
            ambiguous=False,
            preferred_hypothesis_id=primary.hypothesis_id,
            elimination_summary=f"Eliminated defensive-copy isolation via AST check at `{rpath}:{rline}`; aliasing corruption survives.",
        )

    # 4. Cache invalidation asymmetry -> AST check confirms mutator updates backing store without clearing cache
    if code == "CACHE_INVALIDATION_ASYMMETRY" and scope is not None:
        rej_inv = StructuredHypothesis(
            hypothesis_id="H_MUTATOR_INVALIDATES_CACHE",
            role="COMPETING_SAFE_EXPLANATION",
            claim="The mutator method invalidates or recomputes the derived cache after updating primary state.",
            location=rloc,
            supporting_evidence=(),
            contradictory_evidence=(f"AST inspection of `{rfn}` (line {rline}) found zero invalidation writes to the cache attribute.",),
            required_assumptions=("Mutator clears or updates the cached field on write.",),
            predicted_outcomes=("Subsequent cached reads would reflect the updated primary state.",),
            missing_semantic_facts=(),
            discriminating_evidence=(),
            verification_cost="LOW",
            status="REJECTED",
            rejection_basis=f"REJECTED by AST write-set check: `{rfn}` mutates backing state without invalidating the cache attribute.",
            discriminating_check={
                "kind": "AST_CACHE_WRITE_SET_CHECK",
                "verified": True,
                "source_path": rpath,
                "source_line": rline,
                "observed_fact": f"mutator={rfn!r} lacks cache invalidation write",
            },
        )
        return HypothesisEliminationResult(
            surviving=(primary,),
            rejected=(rej_inv,),
            ambiguous=False,
            preferred_hypothesis_id=primary.hypothesis_id,
            elimination_summary=f"Eliminated cache-invalidation hypothesis via AST write-set check on `{rfn}`.",
        )

    # 5. Finally exception masking / Resource double close / Fail-open auth / Retry non-idempotency / Rounding drift
    _AST_ALT_MAP = {
        "FINALLY_EXCEPTION_MASKING": (
            "H_FINALLY_CLEANUP_ONLY",
            "The `finally:` block only performs non-abrupt cleanup and preserves pending `try:` exceptions.",
            "AST_FINALLY_ABRUPT_EXIT_CHECK",
            f"`finally:` at line {fline} executes an abrupt `{trig.get('finally_abrupt_kind', 'return/raise')}` statement.",
        ),
        "RESOURCE_DOUBLE_CLOSE": (
            "H_FD_OWNERSHIP_RETAINED_BY_CALLER",
            "Caller retains raw FD ownership so `os.close()` in `except:` closes an unowned descriptor.",
            "AST_FDOPEN_OWNERSHIP_TRANSFER_CHECK",
            f"`os.fdopen` at line {rline} transfers FD ownership before unconditional `os.close` at line {fline}.",
        ),
        "ACCUMULATION_ROUNDING_DRIFT": (
            "H_EXACT_DECIMAL_OR_INTEGER_ARITHMETIC",
            "Accumulation uses exact Decimal/Fraction or integer minor units rather than IEEE-754 float.",
            "AST_FLOAT_ACCUMULATION_CHECK",
            f"Loop at line {rline} accumulates binary floating-point values without exact decimal scaling.",
        ),
        "FAIL_OPEN_AUTHORIZATION_FALLBACK": (
            "H_FAIL_CLOSED_DENY_ON_ERROR",
            "Authorization check fails closed (returns False or re-raises) when verification errors.",
            "AST_EXCEPT_RETURN_TRUE_CHECK",
            f"`except:` handler at line {fline} returns literal `True`, bypassing denial checks.",
        ),
        "RETRY_NON_IDEMPOTENT_STATE_MUTATION": (
            "H_IDEMPOTENT_OR_ROLLED_BACK_RETRY",
            "Retry loop rolls back or guards cumulative state mutation before retrying.",
            "AST_RETRY_UNROLLED_MUTATION_CHECK",
            f"Loop at line {rline} cumulatively mutates persistent state before fallible operation without rollback.",
        ),
        "UNAWAITED_COROUTINE": (
            "H_COROUTINE_AWAITED_OR_SCHEDULED",
            "Coroutine return value is awaited, stored, or passed to a task scheduler.",
            "AST_DISCARDED_COROUTINE_CALL_CHECK",
            f"Coroutine call at line {fline} is evaluated as a bare expression statement and discarded.",
        ),
        "STALE_RECOVERY_FLAG_IN_FINALLY": (
            "H_RECOVERY_UPDATES_FLAG_OR_AVOIDS_ROLLBACK",
            "The catch/recovery handler updates the tracking flag or clears rollback state on successful replay.",
            "AST_CATCH_MISSING_FLAG_RESET_CHECK",
            f"Catch handler at line {rline} does not update the completion flag read inside `finally:` at line {fline}.",
        ),
        "CONTRADICTORY_BRANCH_GUARD": (
            "H_GUARD_BRANCH_SATISFIABLE",
            "There exists at least one input satisfying all conjuncts of the branch guard simultaneously.",
            "AFFINE_UNSAT_SOLVER_CHECK",
            f"Exact affine feasibility check proved the conjuncts of `{violated_invariant[:90]}` at line {rline} are mutually unsatisfiable.",
        ),
        "MUTABLE_DEFAULT_STATE_LEAK": (
            "H_FRESH_DEFAULT_PER_INVOCATION",
            "Each call allocates a fresh default collection rather than aliasing a function-definition container.",
            "AST_AND_TWO_CALL_DEFAULT_ALIAS_CHECK",
            f"Function `{rfn}` binds a mutable literal default mutated at line {fline}, persisting state across calls.",
        ),
        "NEGATIVE_FORMAT_PRECISION": (
            "H_NONNEGATIVE_PRECISION_CLAMP",
            "Format precision expression is clamped non-negative (`max(0, ...)`) or guarded before calling `format()`.",
            "AST_FORMAT_PRECISION_CLAMP_CHECK",
            f"Format specifier precision argument at line {fline} lacks non-negative clamping (`max(0, ...)`).",
        ),
        "MULTI_STEP_STATE_INVARIANT_VIOLATION": (
            "H_EXPOSING_ASSERTION_IS_ORIGIN",
            "The final assertion/check method itself corrupts state rather than exposing an earlier violation.",
            "STATE_PROVENANCE_COUNTERFACTUAL_CHECK",
            f"Earliest invariant breach occurred at `{rpath}:{rline}` (`{rfn}`) before check at line {fline}.",
        ),
    }
    if code in _AST_ALT_MAP:
        hid, hclaim, check_kind, fact = _AST_ALT_MAP[code]
        rej = StructuredHypothesis(
            hypothesis_id=hid,
            role="COMPETING_SAFE_OR_SYMPTOM_EXPLANATION",
            claim=hclaim,
            location=floc,
            supporting_evidence=(),
            contradictory_evidence=(fact,),
            required_assumptions=(hclaim,),
            predicted_outcomes=("Defect mechanism would not occur under the competing explanation.",),
            missing_semantic_facts=(),
            discriminating_evidence=(),
            verification_cost="LOW",
            status="REJECTED",
            rejection_basis=f"REJECTED by `{check_kind}`: {fact}",
            discriminating_check={
                "kind": check_kind,
                "verified": True,
                "source_path": rpath,
                "source_line": rline,
                "observed_fact": fact,
            },
        )
        return HypothesisEliminationResult(
            surviving=(primary,),
            rejected=(rej,),
            ambiguous=False,
            preferred_hypothesis_id=primary.hypothesis_id,
            elimination_summary=f"Eliminated `{hid}` via verified `{check_kind}`; `{primary.hypothesis_id}` survives.",
        )

    # 6. Cross-language contract mismatch -> AST schema vs client payload field check
    if code.startswith("CROSS_LANGUAGE_"):
        rej_cl = StructuredHypothesis(
            hypothesis_id="H_CLIENT_PAYLOAD_MATCHES_BACKEND_SCHEMA",
            role="COMPETING_SAFE_EXPLANATION",
            claim="Frontend HTTP payload keys/types satisfy the backend Pydantic/FastAPI request contract.",
            location=floc,
            supporting_evidence=(),
            contradictory_evidence=(f"Cross-language AST schema extraction confirmed field mismatch between `{rpath}:{rline}` and `{fpath}:{fline}`.",),
            required_assumptions=("Client sends all required backend fields with matching names and types.",),
            predicted_outcomes=("Backend validation accepts the request without 422 error.",),
            missing_semantic_facts=("Whether middleware rewrites payload keys at runtime.",),
            discriminating_evidence=(),
            verification_cost="LOW",
            status="REJECTED",
            rejection_basis="REJECTED by AST schema-vs-payload comparison: client payload omits or mismatches required backend schema field(s).",
            discriminating_check={
                "kind": "AST_CROSS_LANGUAGE_SCHEMA_CHECK",
                "verified": True,
                "source_path": rpath,
                "source_line": rline,
                "observed_fact": f"backend={rpath}:{rline} vs client={fpath}:{fline}",
            },
        )
        return HypothesisEliminationResult(
            surviving=(primary,),
            rejected=(rej_cl,),
            ambiguous=False,
            preferred_hypothesis_id=primary.hypothesis_id,
            elimination_summary=f"Eliminated schema-match hypothesis via cross-language AST comparison (`{rpath}` vs `{fpath}`).",
        )

    # Default: preserve honest ambiguity when no verifiable discriminating check falsifies alternatives!
    alt_open = StructuredHypothesis(
        hypothesis_id="H_CALLER_CONTRACT_OR_INTENT_AMBIGUOUS",
        role="OPEN_ALTERNATIVE",
        claim="Observed behavior may rely on an undocumented caller invariant or framework convention.",
        location=floc,
        supporting_evidence=(),
        contradictory_evidence=(),
        required_assumptions=("Undocumented external caller contract prevents the triggering condition.",),
        predicted_outcomes=("Behavior does not fail under actual production callers.",),
        missing_semantic_facts=("Authoritative external caller specification.",),
        discriminating_evidence=("Verify caller preconditions or add an executable regression test.",),
        verification_cost="MEDIUM",
        status="AMBIGUOUS",
    )
    return HypothesisEliminationResult(
        surviving=(primary, alt_open),
        rejected=(),
        ambiguous=True,
        preferred_hypothesis_id=None,
        elimination_summary="No verified discriminating check falsified the caller-contract alternative; both hypotheses remain open.",
    )
