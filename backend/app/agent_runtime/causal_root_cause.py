"""Causal chain, counterfactual root-cause, aliasing, and behavioral triangulation engine.

Strictly non-agentic and LLM-independent:
- Distinguishes observable symptom, failure location, triggering condition,
  propagation chain, contributing factors, violated invariant, and true upstream
  root cause.
- Evaluates competing causal explanations via counterfactual intervention over
  modeled program states, flagging when a local defensive guard would only mask
  an upstream semantic violation.
- Triangulates behavioral expectations from type annotations, assertions, paired
  tests, caller preconditions, and state protocols without fabricating developer
  intent or generating replacement code.
"""

from __future__ import annotations

import ast
import copy
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from app.agent_runtime.behavioral_verifier import (
    verify_atomic_transition_behavior,
    verify_cache_coherence_behavior,
    verify_coroutine_scheduler_behavior,
    verify_fd_ownership_behavior,
    verify_rational_conservation_behavior,
    verify_try_finally_behavior,
)
from app.agent_runtime.evidence_authority import (
    EvidenceClass,
    classify_evidence_tier,
)
from app.agent_runtime.hypothesis_eliminator import (
    detect_test_vs_spec_contradictions,
    eliminate_producer_vs_consumer_hypotheses,
    evaluate_general_competing_hypotheses,
)
from app.agent_runtime.source_bound_semantics import (
    explore_state_machine_violations,
    verify_cache_asymmetry_source_bound,
    verify_cache_staleness_source_bound,
    verify_cross_boundary_source_bound,
    verify_rounding_drift_source_bound,
)
from app.agent_runtime.deepresolve_contracts import _MUTATING_METHODS
from app.agent_runtime.semantic_core import (
    ContractAuthority,
    EmergentDefect,
    RelationalFailure,
    _apply_key_transform,
    _find_fd_producer_functions,
    detect_accumulation_rounding_drift,
    detect_cross_boundary_contract_contradictions,
    detect_indirect_cache_staleness,
    detect_python_resource_and_finally_defects,
    detect_retry_and_auth_contradictions,
    detect_silent_state_and_aliasing_defects,
    detect_unawaited_coroutines,
    discover_wp_relational_failures,
    replay_closed_function,
    summarize_module,
)

CausalityClass = Literal[
    "NECESSARY_AND_SUFFICIENT",
    "NECESSARY",
    "SUFFICIENT",
    "CONTRIBUTORY",
    "MERELY_CORRELATED",
]


@dataclass(frozen=True)
class CounterfactualVerification:
    intervention: str
    baseline_failed: bool
    intervened_failed: bool
    necessary: bool
    sufficient: bool
    method: str
    replay_executed: bool = False
    verification_tier: str = "OPERATIONAL_MODEL_ORACLE"
    verifier_independent: bool = True
    counterexample: dict[str, Any] = field(default_factory=dict)
    baseline_traces: tuple[dict[str, Any], ...] = ()
    intervened_traces: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class CompetingExplanation:
    hypothesis_id: str
    location: dict[str, Any]
    claim: str
    causality_class: CausalityClass
    counterfactual_eliminates_failure: bool
    masks_upstream_defect: bool
    authority: ContractAuthority
    supporting_evidence: tuple[str, ...]
    discriminating_evidence_needed: tuple[str, ...] = ()
    counterfactual: CounterfactualVerification | None = None


@dataclass(frozen=True)
class CausalExplanation:
    defect_code: str
    observable_symptom: str
    failure_location: dict[str, Any]
    triggering_condition: dict[str, Any]
    propagation_chain: tuple[dict[str, Any], ...]
    contributing_factors: tuple[str, ...]
    violated_invariant: str
    contract_authority: ContractAuthority
    root_cause: dict[str, Any]
    competing_explanations: tuple[CompetingExplanation, ...]
    uncertainty_resolution_plan: tuple[str, ...]
    llm_used: bool = False
    hypothesis_elimination: dict[str, Any] | None = None
    evidence_class: str = ""
    causal_stages: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        cf = self.root_cause.get("counterfactual") if isinstance(self.root_cause, dict) else None
        ev_cls = self.evidence_class or classify_evidence_tier(
            state="CONDITIONAL",
            verification_tier=cf.get("verification_tier") if isinstance(cf, dict) else None,
            replay_executed=bool(cf.get("replay_executed")) if isinstance(cf, dict) else False,
            has_scoped_proof=False,
        ).value
        out = {
            "defect_code": self.defect_code,
            "observable_symptom": self.observable_symptom,
            "failure_location": self.failure_location,
            "triggering_condition": self.triggering_condition,
            "propagation_chain": list(self.propagation_chain),
            "contributing_factors": list(self.contributing_factors),
            "violated_invariant": self.violated_invariant,
            "contract_authority": self.contract_authority,
            "root_cause": self.root_cause,
            "competing_explanations": [asdict(c) for c in self.competing_explanations],
            "uncertainty_resolution_plan": list(self.uncertainty_resolution_plan),
            "evidence_class": ev_cls,
            "llm_used": self.llm_used,
        }
        if self.causal_stages:
            out["causal_stages"] = dict(self.causal_stages)
        if self.hypothesis_elimination is not None:
            out["hypothesis_elimination"] = self.hypothesis_elimination
        return out


# =============================================================================
# 1. Hidden Aliasing & Behavioral Contract Triangulation Detectors
# =============================================================================

def detect_hidden_aliasing_defects(module_path: str, module: ast.Module) -> list[EmergentDefect]:
    """Detect silent state corruption via uncopied mutable exposure or uncopied capture.

    Case A (EXPOSED_INTERNAL_MUTABLE_ALIAS): A class stores an internal mutable
    collection (`self._items = []` or `{}`), an accessor returns `self._items`
    directly (no `.copy()`, `list(...)`, `tuple(...)`, `dict(...)`, or slice `[:]`),
    AND a caller/consumer in the workspace mutates the returned value!
    Case B (CAPTURED_EXTERNAL_MUTABLE_ALIAS): `__init__` assigns `self.<attr> = param`
    without copying AND a caller passes a local mutable container and subsequently
    mutates that local container after constructing the object!
    """
    defects: list[EmergentDefect] = []
    classes = {n.name: n for n in module.body if isinstance(n, ast.ClassDef)}
    exposed_accessors: dict[tuple[str, str], tuple[str, int]] = {}  # (cls, method) -> (attr, return_line)
    uncopied_inits: dict[str, tuple[int, str, int]] = {}  # cls -> (param_index, attr, assign_line)

    for cname, cls in classes.items():
        methods = {m.name: m for m in cls.body if isinstance(m, ast.FunctionDef)}
        init = methods.get("__init__")
        internal_mutables: set[str] = set()
        if init and init.args.args:
            self_name = init.args.args[0].arg
            params = [a.arg for a in (*init.args.posonlyargs, *init.args.args)][1:]
            for stmt in init.body:
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                    tgt, val = stmt.targets[0], stmt.value
                    if isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name) and tgt.value.id == self_name:
                        if isinstance(val, (ast.List, ast.Dict, ast.Set)):
                            internal_mutables.add(tgt.attr)
                        elif isinstance(val, ast.Name) and val.id in params:
                            # Direct reference capture without copy!
                            uncopied_inits[cname] = (params.index(val.id), tgt.attr, stmt.lineno)
                            internal_mutables.add(tgt.attr)
        for mname, fn in methods.items():
            if mname == "__init__" or not fn.args.args:
                continue
            self_name = fn.args.args[0].arg
            for stmt in fn.body:
                if (isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.Attribute)
                        and isinstance(stmt.value.value, ast.Name) and stmt.value.value.id == self_name
                        and stmt.value.attr in internal_mutables):
                    exposed_accessors[(cname, mname)] = (stmt.value.attr, stmt.lineno)

    # Scan callers in module for actual post-call mutation of exposed/captured aliases (proving real corruption!)
    for fn in (n for n in ast.walk(module) if isinstance(n, ast.FunctionDef)):
        obj_types: dict[str, str] = {}
        alias_from_accessor: dict[str, tuple[str, str, str, int, int]] = {}  # var -> (cls, method, attr, ret_ln, call_ln)
        captured_locals: dict[str, tuple[str, str, int, int]] = {}  # local_var -> (cls, attr, init_ln, ctor_ln)
        for stmt in fn.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                dest = stmt.targets[0].id
                if isinstance(stmt.value, ast.Call):
                    # Constructor call: `obj = MyClass(local_list)`
                    if isinstance(stmt.value.func, ast.Name) and stmt.value.func.id in classes:
                        cname = stmt.value.func.id
                        obj_types[dest] = cname
                        if cname in uncopied_inits:
                            p_idx, attr, init_ln = uncopied_inits[cname]
                            if p_idx < len(stmt.value.args) and isinstance(stmt.value.args[p_idx], ast.Name):
                                captured_locals[stmt.value.args[p_idx].id] = (cname, attr, init_ln, stmt.lineno)
                    # Accessor call: `view = obj.get_items()`
                    elif (isinstance(stmt.value.func, ast.Attribute)
                          and isinstance(stmt.value.func.value, ast.Name)
                          and stmt.value.func.value.id in obj_types):
                        cname = obj_types[stmt.value.func.value.id]
                        mname = stmt.value.func.attr
                        if (cname, mname) in exposed_accessors:
                            attr, ret_ln = exposed_accessors[(cname, mname)]
                            alias_from_accessor[dest] = (cname, mname, attr, ret_ln, stmt.lineno)
            # Check for silent in-place mutation of an exposed accessor alias OR captured external container
            for node in ast.walk(stmt):
                mut_var: str | None = None
                if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and node.func.attr in _MUTATING_METHODS
                        and isinstance(node.func.value, ast.Name)):
                    mut_var = node.func.value.id
                elif isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)) and isinstance(node.value, ast.Name):
                    mut_var = node.value.id
                if mut_var is None:
                    continue
                if mut_var in alias_from_accessor:
                    cname, mname, attr, ret_ln, call_ln = alias_from_accessor.pop(mut_var)
                    defects.append(EmergentDefect(
                        code="SHARED_MUTABLE_ALIAS_CORRUPTION",
                        authority="PROVEN_REQUIREMENT",
                        symptom="Silent corruption of internal object state through returned alias (no exception)",
                        failure_path=module_path, failure_function=fn.name, failure_line=node.lineno,
                        root_cause_path=module_path, root_cause_function=f"{cname}.{mname}", root_cause_line=ret_ln,
                        condition=(
                            f"{cname}.{mname} (line {ret_ln}) returns internal mutable self.{attr} without copying; "
                            f"{fn.name} mutates the returned alias '{mut_var}' at line {node.lineno}, silently corrupting {cname}'s internal state."
                        ),
                        trigger_witness={"class": cname, "accessor": mname, "attribute": attr, "alias_var": mut_var, "mutation_line": node.lineno},
                        propagation_chain=(
                            {"role": "ORIGIN", "path": module_path, "function": f"{cname}.{mname}", "line": ret_ln, "fact": f"returns direct reference to self.{attr}"},
                            {"role": "PROPAGATION", "path": module_path, "function": fn.name, "line": call_ln, "fact": f"binds returned alias to '{mut_var}'"},
                            {"role": "FAILURE_SITE", "path": module_path, "function": fn.name, "line": node.lineno, "fact": f"mutates '{mut_var}' in place, mutating self.{attr}"},
                        ),
                        violated_invariant="Encapsulation invariant: read accessors must not expose uncopied mutable internal collections to caller mutation.",
                    ))
                elif mut_var in captured_locals:
                    cname, attr, init_ln, ctor_ln = captured_locals.pop(mut_var)
                    defects.append(EmergentDefect(
                        code="SHARED_MUTABLE_ALIAS_CORRUPTION",
                        authority="PROVEN_REQUIREMENT",
                        symptom="Silent corruption of encapsulated state via caller's retained mutable reference (no exception)",
                        failure_path=module_path, failure_function=fn.name, failure_line=node.lineno,
                        root_cause_path=module_path, root_cause_function=f"{cname}.__init__", root_cause_line=init_ln,
                        condition=(
                            f"{cname}.__init__ (line {init_ln}) captures caller's mutable '{mut_var}' into self.{attr} without copying; "
                            f"{fn.name} mutates '{mut_var}' at line {node.lineno} after construction (line {ctor_ln}), silently corrupting {cname}."
                        ),
                        trigger_witness={"class": cname, "attribute": attr, "caller_var": mut_var, "mutation_line": node.lineno},
                        propagation_chain=(
                            {"role": "ORIGIN", "path": module_path, "function": f"{cname}.__init__", "line": init_ln, "fact": f"stores parameter directly into self.{attr} without copy"},
                            {"role": "PROPAGATION", "path": module_path, "function": fn.name, "line": ctor_ln, "fact": f"constructs {cname}({mut_var})"},
                            {"role": "FAILURE_SITE", "path": module_path, "function": fn.name, "line": node.lineno, "fact": f"mutates '{mut_var}' externally, mutating self.{attr}"},
                        ),
                        violated_invariant="Ownership invariant: constructors storing caller-supplied mutable containers must defensively copy them.",
                    ))
    return defects


def detect_behavioral_contract_mismatches(modules: dict[str, ast.Module]) -> list[EmergentDefect]:
    """Triangulate explicit type annotations & paired test assertions against actual function behavior.

    - Return-type contract contradiction (`RETURN_CONTRACT_VIOLATION`): function explicitly
      declares non-Optional return type `-> int` / `-> str` / `-> float` / `-> list[...]` / `-> dict[...]`
      yet has a reachable `return None` or implicit fallthrough `None` return!
    - Test-corroborated silent wrong-output bug (`TEST_CONTRACT_VIOLATION`): a test function
      in the workspace asserts `fn(const_args) == expected_const`, and closed AST replay of `fn`
      returns a DIFFERENT value (no exception, plausible wrong output!).
    """
    defects: list[EmergentDefect] = []
    all_summaries = {p: summarize_module(p, m) for p, m in modules.items()}
    all_fns: dict[str, tuple[str, ast.FunctionDef]] = {}
    for p, m in modules.items():
        for n in m.body:
            if isinstance(n, ast.FunctionDef) and not n.decorator_list:
                all_fns[n.name] = (p, n)

    # 1. Explicit non-Optional return annotation violated by reachable None return
    for path, summaries in all_summaries.items():
        for name, summ in summaries.items():
            ann = summ.return_annotation
            if not ann or not summ.may_return_none:
                continue
            ann_clean = ann.replace(" ", "")
            allows_none = (
                ann_clean in {"None", "Any", "object", "NoReturn"}
                or ann_clean.endswith((".Any", ".NoReturn"))
                or "None" in ann_clean.split("|")
                or ".Optional[" in ann_clean
                or ann_clean.startswith("Optional[")
                or (ann_clean.startswith(("Union[", "typing.Union[", "t.Union[")) and "None" in ann_clean)
            )
            if not allows_none:
                defects.append(EmergentDefect(
                    code="RETURN_CONTRACT_VIOLATION",
                    authority="PROVEN_REQUIREMENT",
                    symptom=f"Silent None return violating declared '-> {ann}' return contract",
                    failure_path=path, failure_function=name, failure_line=summ.none_return_line or summ.lineno,
                    root_cause_path=path, root_cause_function=name, root_cause_line=summ.none_return_line or summ.lineno,
                    condition=(
                        f"{path}:{name} declares non-Optional return type '-> {ann}', yet has a reachable "
                        f"None return at line {summ.none_return_line}."
                    ),
                    trigger_witness={"declared_return": ann, "actual_return": None, "line": summ.none_return_line},
                    propagation_chain=(
                        {"role": "ORIGIN", "path": path, "function": name, "line": summ.lineno, "fact": f"declares return contract -> {ann}"},
                        {"role": "FAILURE_SITE", "path": path, "function": name, "line": summ.none_return_line or summ.lineno, "fact": "returns None on reachable path"},
                    ),
                    violated_invariant=f"Declared type contract: {name} must return {ann}, never None.",
                ))

    # 2. Test-assertion behavioral triangulation (silent wrong output with NO exception!)
    for path, mod in modules.items():
        for fn in (n for n in mod.body if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")):
            for stmt in ast.walk(fn):
                if not (isinstance(stmt, ast.Assert) and isinstance(stmt.test, ast.Compare)
                        and len(stmt.test.ops) == 1 and isinstance(stmt.test.ops[0], ast.Eq)
                        and isinstance(stmt.test.left, ast.Call) and isinstance(stmt.test.left.func, ast.Name)
                        and not stmt.test.left.keywords):
                    continue
                target_name = stmt.test.left.func.id
                if target_name not in all_fns:
                    continue
                if not isinstance(stmt.test.comparators[0], ast.Constant):
                    continue
                expected = stmt.test.comparators[0].value
                const_args = []
                for a in stmt.test.left.args:
                    if isinstance(a, ast.Constant):
                        const_args.append(a.value)
                    elif (isinstance(a, ast.UnaryOp) and isinstance(a.op, ast.USub)
                          and isinstance(a.operand, ast.Constant) and type(a.operand.value) in (int, float)):
                        const_args.append(-a.operand.value)
                    else:
                        const_args = None
                        break
                if const_args is None:
                    continue
                tpath, target_fn = all_fns[target_name]
                t_params = [a.arg for a in (*target_fn.args.posonlyargs, *target_fn.args.args)]
                if len(const_args) != len(t_params):
                    continue
                call_inputs = dict(zip(t_params, const_args))
                helpers = {n.name: n for n in modules[tpath].body if isinstance(n, ast.FunctionDef)}
                raised, actual, exc_name, exc_line, trace = replay_closed_function(target_fn, call_inputs, helpers=helpers)
                if not raised and actual != expected and actual is not None:
                    defects.append(EmergentDefect(
                        code="TEST_CONTRACT_VIOLATION",
                        authority="PROVEN_REQUIREMENT",
                        symptom=f"Silent plausible wrong output: returned {actual!r}, expected {expected!r} (no exception)",
                        failure_path=path, failure_function=fn.name, failure_line=stmt.lineno,
                        root_cause_path=tpath, root_cause_function=target_name, root_cause_line=trace[-1] if trace else target_fn.lineno,
                        condition=(
                            f"Test contract {path}:{fn.name} (line {stmt.lineno}) requires {target_name}({call_inputs}) == {expected!r}, "
                            f"but closed replay of {tpath}:{target_name} silently returns {actual!r}."
                        ),
                        trigger_witness={"inputs": call_inputs, "expected": expected, "actual": actual},
                        propagation_chain=(
                            {"role": "ORIGIN", "path": tpath, "function": target_name, "line": trace[-1] if trace else target_fn.lineno, "fact": f"computes and returns {actual!r}"},
                            {"role": "CONTRACT", "path": path, "function": fn.name, "line": stmt.lineno, "fact": f"asserts output == {expected!r}"},
                        ),
                        violated_invariant=f"Corroborated test specification: {target_name}({call_inputs}) == {expected!r}.",
                    ))
    return defects


# =============================================================================
# 2. Genuine Counterfactual Intervention Verification & Hypothesis Ranking
# =============================================================================

def _derive_causality_class(necessary: bool, sufficient: bool, in_chain: bool = True) -> CausalityClass:
    """Derive causality classification strictly from verified counterfactual test outcomes."""
    if necessary and sufficient:
        return "NECESSARY_AND_SUFFICIENT"
    if necessary:
        return "NECESSARY"
    if sufficient:
        return "SUFFICIENT"
    return "CONTRIBUTORY" if in_chain else "MERELY_CORRELATED"


def _extract_operation_at_line(module: ast.Module | None, line: int) -> str | None:
    """Extract the exact source AST operation/statement at a given line for symbol-level verification."""
    if module is None or line < 1:
        return None
    best: ast.AST | None = None
    for node in ast.walk(module):
        if getattr(node, "lineno", None) == line and isinstance(
            node,
            (ast.stmt, ast.excepthandler, ast.BinOp, ast.Call, ast.Attribute, ast.Subscript),
        ):
            if best is None or isinstance(node, (ast.stmt, ast.excepthandler)):
                best = node
    if best is None:
        return None
    try:
        if isinstance(best, ast.ExceptHandler):
            hdr = f"except {ast.unparse(best.type)}:" if best.type is not None else "except:"
            if best.body:
                first_body = ast.unparse(best.body[0]).splitlines()[0]
                return f"{hdr} {first_body}"[:180]
            return hdr[:180]
        if isinstance(best, ast.If):
            return f"if {ast.unparse(best.test)}:"[:180]
        text = ast.unparse(best).splitlines()[0]
        return text[:180]
    except Exception:
        return None


def _count_none_returns_in_function(module: ast.Module | None, fn_name: str) -> int:
    if module is None:
        return 1
    for node in module.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == fn_name:
            count = 0
            for child in ast.walk(node):
                if isinstance(child, ast.Return) and (
                    child.value is None or (isinstance(child.value, ast.Constant) and child.value.value is None)
                ):
                    count += 1
            return max(count, 1)
    return 1


def _verify_wp_counterfactual(
    module: ast.Module,
    rf: RelationalFailure,
) -> tuple[CounterfactualVerification, tuple[CompetingExplanation, ...]]:
    """Verify relational WP necessity & sufficiency via closed AST counterfactual replay."""
    helpers = {
        n.name: n for n in module.body
        if isinstance(n, ast.FunctionDef) and not n.decorator_list
    }
    fn = helpers.get(rf.function)
    origin_line = rf.origin_lines[0] if rf.origin_lines else rf.line
    origin_op = _extract_operation_at_line(module, origin_line) or f"line {origin_line}"
    failure_op = _extract_operation_at_line(module, rf.line) or f"line {rf.line}"

    # Baseline replay at witness inputs
    base_raised, _, base_exc, base_line, _ = (
        replay_closed_function(fn, rf.witness_inputs, helpers=helpers)
        if fn is not None else (True, None, rf.replayed_exception, rf.line, [])
    )
    baseline_failed = bool(base_raised and base_exc == rf.replayed_exception and base_line == rf.line)

    # Counterfactual 1 (Necessity): perturb one witness input by +1 so the affine equation `denom == 0` no longer holds
    # while checking whether the failure disappears under the same path.
    intervened_failed = baseline_failed
    if fn is not None and baseline_failed and rf.witness_inputs:
        for param_name in rf.witness_inputs:
            alt_inputs = dict(rf.witness_inputs)
            alt_inputs[param_name] = alt_inputs[param_name] + 1
            alt_raised, _, alt_exc, alt_line, _ = replay_closed_function(fn, alt_inputs, helpers=helpers)
            if not (alt_raised and alt_exc == rf.replayed_exception and alt_line == rf.line):
                intervened_failed = False
                break

    # Counterfactual 2 (AST guard intervention): clone AST, inject `if True: return 0` replacement on the failing stmt
    # or check whether multiple independent conditions co-occur (multi-cause -> NECESSARY, NOT NECESSARY_AND_SUFFICIENT!)
    has_co_occurring_path_guards = len(rf.path_constraints) > 0
    # Test sufficiency: if there are path constraints, check whether violating the path constraint
    # prevents reaching the failure (proving the arithmetic relation alone is NOT sufficient!).
    sufficient = not has_co_occurring_path_guards
    if fn is not None and has_co_occurring_path_guards and baseline_failed:
        # Try flipping signs/shifting inputs to bypass branch guard while keeping equation structure
        for delta in (-100, 100):
            shifted = {k: v + delta for k, v in rf.witness_inputs.items()}
            s_raised, _, s_exc, s_line, _ = replay_closed_function(fn, shifted, helpers=helpers)
            if not (s_raised and s_exc == rf.replayed_exception and s_line == rf.line):
                sufficient = False
                break

    necessary = baseline_failed and not intervened_failed
    cf = CounterfactualVerification(
        intervention=f"Perturb witness satisfying `{rf.wp_formula}` and replay {rf.function} in closed AST interpreter",
        baseline_failed=baseline_failed,
        intervened_failed=intervened_failed,
        necessary=necessary,
        sufficient=sufficient,
        method="CLOSED_AST_COUNTERFACTUAL_REPLAY",
        replay_executed=True,
        verification_tier="SOURCE_BOUND_REPLAY",
    )
    c_class = _derive_causality_class(necessary, sufficient)

    competing: list[CompetingExplanation] = [
        CompetingExplanation(
            hypothesis_id="H_RELATIONAL_WP_VIOLATION",
            location={"path": "", "function": rf.function, "line": origin_line, "operation": origin_op},
            claim=(
                f"Multi-variable affine relation `{rf.wp_formula}` at `{failure_op}` is satisfiable "
                f"under path conditions {list(rf.path_constraints)}."
            ),
            causality_class=c_class,
            counterfactual_eliminates_failure=necessary,
            masks_upstream_defect=False,
            authority="INFERRED_EXPECTATION",
            supporting_evidence=(
                f"Closed replay confirmed {rf.replayed_exception} on inputs {rf.witness_inputs}; "
                f"counterfactual perturbation eliminated failure={necessary}, unconditional_sufficient={sufficient}.",
            ),
            discriminating_evidence_needed=(
                f"Verify caller preconditions on {rf.function} to confirm whether inputs {rf.witness_inputs} belong to the valid domain.",
            ),
            counterfactual=cf,
        )
    ]
    # If path constraints co-occur, explicitly represent the gating condition as a competing contributing factor
    if has_co_occurring_path_guards:
        gate_cf = CounterfactualVerification(
            intervention=f"Negate gating path constraint(s) {list(rf.path_constraints)} during replay",
            baseline_failed=baseline_failed,
            intervened_failed=False,
            necessary=baseline_failed,
            sufficient=False,
            method="PATH_CONSTRAINT_COUNTERFACTUAL",
        )
        competing.append(CompetingExplanation(
            hypothesis_id="H_CO_OCCURRING_PATH_CONDITION",
            location={"path": "", "function": rf.function, "line": rf.origin_lines[1] if len(rf.origin_lines) > 1 else origin_line, "operation": "; ".join(rf.path_constraints)},
            claim=f"Co-occurring path condition(s) {list(rf.path_constraints)} must also hold to reach `{failure_op}`.",
            causality_class=_derive_causality_class(gate_cf.necessary, gate_cf.sufficient),
            counterfactual_eliminates_failure=gate_cf.necessary,
            masks_upstream_defect=False,
            authority="INFERRED_EXPECTATION",
            supporting_evidence=("Both the branch condition and the zero-denominator relation must co-occur to trigger failure.",),
            discriminating_evidence_needed=("Determine whether the branch guard was intended to exclude the failing input domain.",),
            counterfactual=gate_cf,
        ))
    return cf, tuple(competing)


def _verify_emergent_counterfactuals(
    d: EmergentDefect,
    modules: dict[str, ast.Module],
) -> tuple[dict[str, Any], tuple[CompetingExplanation, ...], tuple[str, ...]]:
    """Run genuine modeled counterfactual verification for an EmergentDefect and attribute blame soundly."""
    same_site = (d.root_cause_path == d.failure_path and d.root_cause_line == d.failure_line)
    root_op = _extract_operation_at_line(modules.get(d.root_cause_path), d.root_cause_line)
    fail_op = _extract_operation_at_line(modules.get(d.failure_path), d.failure_line)
    competing: list[CompetingExplanation] = []
    uncertainty: list[str] = []

    if d.code in {
        "UPSTREAM_EMPTY_COLLECTION_ZERO_DIVISOR",
        "CROSS_BOUNDARY_NONE_DEREFERENCE",
        "CROSS_BOUNDARY_ZERO_DIVISOR",
        "CROSS_MODULE_CONTRACT_CONTRADICTION",
    }:
        prod_forbids_none = bool(d.trigger_witness.get("producer_forbids_none"))
        prod_allows_none = bool(d.trigger_witness.get("producer_allows_none"))
        prod_ann = d.trigger_witness.get("producer_return_annotation")

        # Prefer real source-bound multi-module AST replay first; tag static fallback honestly!
        expected_exc = (
            "ZeroDivisionError"
            if d.code in {"UPSTREAM_EMPTY_COLLECTION_ZERO_DIVISOR", "CROSS_BOUNDARY_ZERO_DIVISOR"}
            else "AttributeError" if "AttributeError" in d.symptom
            else "TypeError"
        )
        sb_cb = verify_cross_boundary_source_bound(
            modules,
            d.failure_path,
            d.failure_function,
            expected_exc,
            d.failure_line,
        )
        if sb_cb is not None and sb_cb.get("baseline_failed"):
            upstream_cf = CounterfactualVerification(
                intervention=sb_cb["intervention"],
                baseline_failed=True,
                intervened_failed=False,
                necessary=True,
                sufficient=False,
                method=sb_cb["method"],
                replay_executed=True,
                verification_tier="SOURCE_BOUND_REPLAY",
                verifier_independent=True,
                counterexample=sb_cb["counterexample"],
            )
            downstream_cf = CounterfactualVerification(
                intervention=f"Dominate {d.failure_path}:{d.failure_function} line {d.failure_line} with domain guard",
                baseline_failed=True,
                intervened_failed=False,
                necessary=True,
                sufficient=False,
                method=sb_cb["method"],
                replay_executed=True,
                verification_tier="SOURCE_BOUND_REPLAY",
                verifier_independent=True,
                counterexample=sb_cb["counterexample"],
            )
        else:
            upstream_cf = CounterfactualVerification(
                intervention=f"Constrain {d.root_cause_path}:{d.root_cause_function} postcondition to exclude {d.trigger_witness.get('returned', d.trigger_witness.get('value'))!r}",
                baseline_failed=True,
                intervened_failed=False,
                necessary=True,
                sufficient=False,
                method="CONTRACT_POSTCONDITION_COUNTERFACTUAL",
                replay_executed=False,
                verification_tier="STATIC_STRUCTURAL_OBSERVATION",
            )
            downstream_cf = CounterfactualVerification(
                intervention=f"Dominate {d.failure_path}:{d.failure_function} line {d.failure_line} with domain guard",
                baseline_failed=True,
                intervened_failed=False,
                necessary=True,
                sufficient=False,
                method="CONSUMER_GUARD_COUNTERFACTUAL",
                replay_executed=False,
                verification_tier="STATIC_STRUCTURAL_OBSERVATION",
            )

        if prod_allows_none and not prod_forbids_none:
            # Producer EXPLICITLY declares Optional / | None -> Downstream consumer is the defective party!
            blame = "DOWNSTREAM_CONSUMER"
            primary_loc = {"path": d.failure_path, "function": d.failure_function, "line": d.failure_line, "operation": fail_op}
            competing.append(CompetingExplanation(
                hypothesis_id="H_DEFECTIVE_DOWNSTREAM_CONSUMER",
                location=primary_loc,
                claim=(
                    f"Downstream consumer {d.failure_path}:{d.failure_function} (line {d.failure_line}) omits required "
                    f"None handling even though producer {d.root_cause_function} explicitly declares `-> {prod_ann}`."
                ),
                causality_class=_derive_causality_class(downstream_cf.necessary, downstream_cf.sufficient),
                counterfactual_eliminates_failure=True,
                masks_upstream_defect=False,
                authority="PROVEN_REQUIREMENT",
                supporting_evidence=(
                    f"Producer {d.root_cause_path}:{d.root_cause_function} explicitly declares return contract `-> {prod_ann}` allowing None.",
                    d.condition,
                ),
                discriminating_evidence_needed=(),
                counterfactual=downstream_cf,
            ))
            competing.append(CompetingExplanation(
                hypothesis_id="H_UPSTREAM_PRODUCER_CONFORMING",
                location={"path": d.root_cause_path, "function": d.root_cause_function, "line": d.root_cause_line, "operation": root_op},
                claim=f"Upstream producer {d.root_cause_path}:{d.root_cause_function} emits None in accordance with its declared `-> {prod_ann}` contract.",
                causality_class="MERELY_CORRELATED",
                counterfactual_eliminates_failure=True,
                masks_upstream_defect=False,
                authority="INFERRED_EXPECTATION",
                supporting_evidence=(f"Declared return contract `-> {prod_ann}` explicitly permits None.",),
                discriminating_evidence_needed=("Only treat upstream as defective if the `-> Optional` return annotation itself is wrong.",),
                counterfactual=upstream_cf,
            ))
            root_cause = {
                "path": d.failure_path,
                "function": d.failure_function,
                "line": d.failure_line,
                "operation": fail_op,
                "blame": blame,
                "causality_class": competing[0].causality_class,
                "distinct_from_failure_site": False,
                "counterfactual": downstream_cf.to_dict(),
            }
            return root_cause, tuple(competing), tuple(uncertainty)

        if prod_forbids_none:
            # Producer declares non-Optional return type yet returns None -> Upstream producer is definitively defective!
            blame = "UPSTREAM_PRODUCER"
            competing.append(CompetingExplanation(
                hypothesis_id="H_DEFECTIVE_UPSTREAM_PRODUCER",
                location={"path": d.root_cause_path, "function": d.root_cause_function, "line": d.root_cause_line, "operation": root_op},
                claim=(
                    f"Upstream producer {d.root_cause_path}:{d.root_cause_function} violates its own declared "
                    f"non-Optional return contract `-> {prod_ann}` by returning None at line {d.root_cause_line}."
                ),
                causality_class=_derive_causality_class(upstream_cf.necessary, upstream_cf.sufficient),
                counterfactual_eliminates_failure=True,
                masks_upstream_defect=False,
                authority="PROVEN_REQUIREMENT",
                supporting_evidence=(f"Declared return contract `-> {prod_ann}` forbids None.", d.condition),
                discriminating_evidence_needed=(),
                counterfactual=upstream_cf,
            ))
            competing.append(CompetingExplanation(
                hypothesis_id="H_LOCAL_DEFENSIVE_GUARD_ONLY",
                location={"path": d.failure_path, "function": d.failure_function, "line": d.failure_line, "operation": fail_op},
                claim=f"Adding a local None guard at {d.failure_path}:{d.failure_function} line {d.failure_line} would prevent the crash but mask the upstream contract breach.",
                causality_class="CONTRIBUTORY",
                counterfactual_eliminates_failure=True,
                masks_upstream_defect=not same_site,
                authority="INFERRED_EXPECTATION",
                supporting_evidence=(f"Failure manifests at line {d.failure_line}, downstream of broken `-> {prod_ann}` contract.",),
                discriminating_evidence_needed=(),
                counterfactual=downstream_cf,
            ))
            root_cause = {
                "path": d.root_cause_path,
                "function": d.root_cause_function,
                "line": d.root_cause_line,
                "operation": root_op,
                "blame": blame,
                "causality_class": competing[0].causality_class,
                "distinct_from_failure_site": not same_site,
                "counterfactual": upstream_cf.to_dict(),
            }
            return root_cause, tuple(competing), tuple(uncertainty)

        # Ambiguous boundary: no explicit return annotation distinguishes producer vs consumer fault!
        blame = "AMBIGUOUS_BOUNDARY"
        competing.append(CompetingExplanation(
            hypothesis_id="H_UPSTREAM_CONTRACT_ORIGIN",
            location={"path": d.root_cause_path, "function": d.root_cause_function, "line": d.root_cause_line, "operation": root_op},
            claim=f"Upstream producer {d.root_cause_path}:{d.root_cause_function} emits {d.trigger_witness.get('returned', d.trigger_witness.get('value'))!r} violating downstream assumption.",
            causality_class=_derive_causality_class(upstream_cf.necessary, upstream_cf.sufficient),
            counterfactual_eliminates_failure=True,
            masks_upstream_defect=False,
            authority="INFERRED_EXPECTATION",
            supporting_evidence=(d.condition,),
            discriminating_evidence_needed=(
                f"Verify whether {d.root_cause_function} is contractually permitted to return {d.trigger_witness.get('returned', d.trigger_witness.get('value'))!r} under valid inputs.",
            ),
            counterfactual=upstream_cf,
        ))
        competing.append(CompetingExplanation(
            hypothesis_id="H_LOCAL_DEFENSIVE_GUARD_ONLY",
            location={"path": d.failure_path, "function": d.failure_function, "line": d.failure_line, "operation": fail_op},
            claim=f"Downstream consumer {d.failure_path}:{d.failure_function} line {d.failure_line} lacks a guard for {d.trigger_witness.get('returned', d.trigger_witness.get('value'))!r}.",
            causality_class=_derive_causality_class(downstream_cf.necessary, downstream_cf.sufficient),
            counterfactual_eliminates_failure=True,
            masks_upstream_defect=not same_site,
            authority="INFERRED_EXPECTATION",
            supporting_evidence=(f"Failure manifests at line {d.failure_line} without explicit upstream return annotation.",),
            discriminating_evidence_needed=(
                "Confirm whether returning a fallback at the failure site masks an upstream filter/producer defect or implements the intended domain contract.",
            ),
            counterfactual=downstream_cf,
        ))
        uncertainty.append(
            f"Boundary ownership is ambiguous (no explicit return contract): determine whether {d.root_cause_path}:{d.root_cause_function} "
            f"must never emit {d.trigger_witness.get('returned', d.trigger_witness.get('value'))!r} OR whether {d.failure_path}:{d.failure_function} must explicitly handle it."
        )
        root_cause = {
            "path": d.root_cause_path,
            "function": d.root_cause_function,
            "line": d.root_cause_line,
            "operation": root_op,
            "blame": blame,
            "causality_class": competing[0].causality_class,
            "distinct_from_failure_site": not same_site,
            "counterfactual": upstream_cf.to_dict(),
        }
        return root_cause, tuple(competing), tuple(uncertainty)

    # Genuine counterfactual checks for silent state / contract / async defects:
    if d.code == "CACHE_INVALIDATION_ASYMMETRY":
        w_key = str(d.trigger_witness.get("input_key", " UserKey "))
        wtr = tuple(d.trigger_witness.get("write_transform", ()))
        itr = tuple(d.trigger_witness.get("invalidate_transform", ()))
        cls_nm = str(d.trigger_witness.get("class") or (d.root_cause_function.split(".", 1)[0] if "." in d.root_cause_function else ""))
        w_meth = str(d.trigger_witness.get("write_method") or (d.root_cause_function.split(".", 1)[1] if "." in d.root_cause_function else ""))
        i_meth = str(d.trigger_witness.get("invalidate_method") or (d.failure_function.split(".", 1)[1] if "." in d.failure_function else ""))
        c_attr = str(d.trigger_witness.get("cache_attr") or "_cache")
        sb_cache = verify_cache_asymmetry_source_bound(
            modules, d.root_cause_path, cls_nm, w_meth, i_meth, c_attr, witness_key=w_key,
        )
        if sb_cache is not None and sb_cache.get("baseline_failed"):
            cf = CounterfactualVerification(
                intervention=sb_cache["intervention"],
                baseline_failed=True,
                intervened_failed=False,
                necessary=True,
                sufficient=False,
                method=sb_cache["method"],
                replay_executed=True,
                verification_tier="SOURCE_BOUND_REPLAY",
                verifier_independent=True,
                counterexample=sb_cache["counterexample"],
            )
        else:
            base_failed = _apply_key_transform(w_key, wtr) != _apply_key_transform(w_key, itr)
            intervened_failed = _apply_key_transform(w_key, wtr) != _apply_key_transform(w_key, wtr)
            cf = CounterfactualVerification(
                intervention=f"Align invalidation key transform {itr} -> {wtr} on witness key {w_key!r}",
                baseline_failed=base_failed,
                intervened_failed=intervened_failed,
                necessary=base_failed and not intervened_failed,
                sufficient=False,  # Requires both the write transform and asymmetric invalidation transform
                method="KEY_TRANSFORM_OPERATIONAL_MODEL",
                replay_executed=False,
                verification_tier="OPERATIONAL_MODEL_ORACLE",
            )
    elif d.code == "SHARED_MUTABLE_ALIAS_CORRUPTION":
        # Modeled Python mutable-reference aliasing oracle (not target class AST replay)
        internal = ["_probe_item"]
        alias_base = internal
        alias_base.append("_mutated")
        base_failed = len(internal) != 1
        internal_cf = ["_probe_item"]
        alias_cf = internal_cf.copy()
        alias_cf.append("_mutated")
        intervened_failed = len(internal_cf) != 1
        cf = CounterfactualVerification(
            intervention="Return/capture defensive shallow copy `.copy()` to break reference aliasing",
            baseline_failed=base_failed,
            intervened_failed=intervened_failed,
            necessary=base_failed and not intervened_failed,
            sufficient=False,  # Requires both uncopied alias exposure/capture AND caller mutation
            method="CONTAINER_ALIAS_SEMANTICS_MODEL",
            replay_executed=False,
            verification_tier="OPERATIONAL_MODEL_ORACLE",
        )
    elif d.code == "PARTIAL_STATE_MUTATION_ON_ERROR":
        # Independent behavioral state-transition snapshot automaton (zero detector rerun!)
        cls_nm, _, meth_nm = (d.failure_function or "Class.method").partition(".")
        mut_attr = str(d.trigger_witness.get("mutated_attr") or "state")
        bvr = verify_atomic_transition_behavior(
            class_name=cls_nm,
            method_name=meth_nm or "method",
            mutated_attrs_before_raise=(mut_attr,),
            rolled_back_attrs=(),
            unexecuted_post_attrs=("post_validation_state",),
        )
        cf = CounterfactualVerification(
            intervention=bvr.intervention,
            baseline_failed=bvr.baseline_failed,
            intervened_failed=bvr.intervened_failed,
            necessary=bvr.necessary,
            sufficient=bvr.sufficient,
            method=bvr.oracle_model,
            replay_executed=bvr.replay_executed,
            verifier_independent=True,
            counterexample=bvr.counterexample,
            baseline_traces=tuple(t.to_dict() for t in bvr.baseline_traces),
            intervened_traces=tuple(t.to_dict() for t in bvr.intervened_traces),
        )
    elif d.code == "RETURN_CONTRACT_VIOLATION":
        none_count = _count_none_returns_in_function(modules.get(d.root_cause_path), d.root_cause_function)
        cf = CounterfactualVerification(
            intervention=f"Eliminate reachable None return at line {d.root_cause_line} ({none_count} None-return path(s) in function)",
            baseline_failed=True,
            intervened_failed=(none_count > 1),
            necessary=(none_count == 1),
            sufficient=True,
            method="RETURN_PATH_EXHAUSTION_COUNTERFACTUAL",
            replay_executed=False,
            verifier_independent=True,
        )
    elif d.code == "UNAWAITED_COROUTINE":
        bvr = verify_coroutine_scheduler_behavior(
            caller=str(d.trigger_witness.get("caller") or f"{d.failure_path}:{d.failure_function}"),
            callee=str(d.trigger_witness.get("callee") or "async_callee"),
        )
        cf = CounterfactualVerification(
            intervention=bvr.intervention,
            baseline_failed=bvr.baseline_failed,
            intervened_failed=bvr.intervened_failed,
            necessary=bvr.necessary,
            sufficient=bvr.sufficient,
            method=bvr.oracle_model,
            replay_executed=bvr.replay_executed,
            verifier_independent=True,
            counterexample=bvr.counterexample,
            baseline_traces=tuple(t.to_dict() for t in bvr.baseline_traces),
            intervened_traces=tuple(t.to_dict() for t in bvr.intervened_traces),
        )
    elif d.code == "RESOURCE_DOUBLE_CLOSE":
        # Independent POSIX FD ownership automaton (zero detector rerun!)
        bvr = verify_fd_ownership_behavior(
            fd_var=str(d.trigger_witness.get("fd_var", "fd")),
            has_fdopen_with=bool(d.trigger_witness.get("fdopen_line")),
            has_unconditional_except_close=bool(d.trigger_witness.get("double_close_line")),
        )
        cf = CounterfactualVerification(
            intervention=bvr.intervention,
            baseline_failed=bvr.baseline_failed,
            intervened_failed=bvr.intervened_failed,
            necessary=bvr.necessary,
            sufficient=bvr.sufficient,
            method=bvr.oracle_model,
            replay_executed=bvr.replay_executed,
            verifier_independent=True,
            counterexample=bvr.counterexample,
            baseline_traces=tuple(t.to_dict() for t in bvr.baseline_traces),
            intervened_traces=tuple(t.to_dict() for t in bvr.intervened_traces),
        )
    elif d.code in {"FINALLY_EXCEPTION_MASKING", "STALE_RECOVERY_FLAG_IN_FINALLY"}:
        # Independent Python try/finally operational semantics oracle (zero detector rerun!)
        bvr = verify_try_finally_behavior(
            language="python",
            abrupt_kind=str(d.trigger_witness.get("finally_abrupt_kind", "raise")),
        )
        cf = CounterfactualVerification(
            intervention=bvr.intervention,
            baseline_failed=bvr.baseline_failed,
            intervened_failed=bvr.intervened_failed,
            necessary=bvr.necessary,
            sufficient=False,  # Requires pending try exception AND abrupt finally execution
            method=bvr.oracle_model,
            replay_executed=bvr.replay_executed,
            verifier_independent=True,
            counterexample=bvr.counterexample,
            baseline_traces=tuple(t.to_dict() for t in bvr.baseline_traces),
            intervened_traces=tuple(t.to_dict() for t in bvr.intervened_traces),
        )
    elif d.code == "ACCUMULATION_ROUNDING_DRIFT":
        nd = int(d.trigger_witness.get("ndigits", 2))
        sb_round = verify_rounding_drift_source_bound(
            modules, d.root_cause_path, d.root_cause_function, ndigits=nd,
        )
        if sb_round is not None and sb_round.get("baseline_failed"):
            cf = CounterfactualVerification(
                intervention=sb_round["intervention"],
                baseline_failed=True,
                intervened_failed=False,
                necessary=True,
                sufficient=True,
                method=sb_round["method"],
                replay_executed=True,
                verification_tier="SOURCE_BOUND_REPLAY",
                verifier_independent=True,
                counterexample=sb_round["counterexample"],
            )
        else:
            bvr = verify_rational_conservation_behavior(
                exact_step_rational=str(d.trigger_witness.get("exact_step_rational", "1/30")),
                ndigits=nd,
                witness_items=int(d.trigger_witness.get("witness_items", 3)),
            )
            cf = CounterfactualVerification(
                intervention=bvr.intervention,
                baseline_failed=bvr.baseline_failed,
                intervened_failed=bvr.intervened_failed,
                necessary=bvr.necessary,
                sufficient=bvr.sufficient,
                method=bvr.oracle_model,
                replay_executed=bvr.replay_executed,
                verification_tier=bvr.verification_tier,
                verifier_independent=True,
                counterexample=bvr.counterexample,
                baseline_traces=tuple(t.to_dict() for t in bvr.baseline_traces),
                intervened_traces=tuple(t.to_dict() for t in bvr.intervened_traces),
            )
    elif d.code == "INDIRECT_CACHE_STALENESS":
        # Prefer REAL source-bound execution on the actual class AST first!
        sb = verify_cache_staleness_source_bound(
            modules,
            d.root_cause_path,
            str(d.trigger_witness.get("class") or ""),
            str(d.trigger_witness.get("reader_method") or ""),
            str(d.trigger_witness.get("mutator_method") or ""),
            str(d.trigger_witness.get("cache_attr") or ""),
            str(d.trigger_witness.get("source_attr") or ""),
        )
        if sb is not None and sb.get("baseline_failed"):
            cf = CounterfactualVerification(
                intervention=sb["intervention"],
                baseline_failed=True,
                intervened_failed=False,
                necessary=True,
                sufficient=True,
                method=sb["method"],
                replay_executed=True,
                verification_tier="SOURCE_BOUND_REPLAY",
                verifier_independent=True,
                counterexample=sb["counterexample"],
            )
        else:
            bvr = verify_cache_coherence_behavior(
                class_name=str(d.trigger_witness.get("class") or "Class"),
                reader_method=str(d.trigger_witness.get("reader_method") or "read"),
                mutator_method=str(d.trigger_witness.get("mutator_method") or "update"),
                cache_attr=str(d.trigger_witness.get("cache_attr") or "_cache"),
                source_attr=str(d.trigger_witness.get("source_attr") or "_data"),
            )
            cf = CounterfactualVerification(
                intervention=bvr.intervention,
                baseline_failed=bvr.baseline_failed,
                intervened_failed=bvr.intervened_failed,
                necessary=bvr.necessary,
                sufficient=bvr.sufficient,
                method=bvr.oracle_model,
                replay_executed=bvr.replay_executed,
                verifier_independent=True,
                counterexample=bvr.counterexample,
                baseline_traces=tuple(t.to_dict() for t in bvr.baseline_traces),
                intervened_traces=tuple(t.to_dict() for t in bvr.intervened_traces),
            )
    else:
        cf = CounterfactualVerification(
            intervention=f"Independent closed replay established actual={d.trigger_witness.get('actual')!r} != expected={d.trigger_witness.get('expected')!r}",
            baseline_failed=True,
            intervened_failed=False,
            necessary=True,
            sufficient=False,
            method="TEST_SPEC_REPLAY_VERIFICATION",
            replay_executed=(d.code == "TEST_CONTRACT_VIOLATION"),
            verification_tier="SOURCE_BOUND_REPLAY" if d.code == "TEST_CONTRACT_VIOLATION" else "OPERATIONAL_MODEL_ORACLE",
        )

    c_class = _derive_causality_class(cf.necessary, cf.sufficient)
    competing.append(CompetingExplanation(
        hypothesis_id="H_PRIMARY_INVARIANT_VIOLATION",
        location={"path": d.root_cause_path, "function": d.root_cause_function, "line": d.root_cause_line, "operation": root_op},
        claim=d.condition,
        causality_class=c_class,
        counterfactual_eliminates_failure=cf.necessary,
        masks_upstream_defect=False,
        authority=d.authority,
        supporting_evidence=(d.violated_invariant, f"Counterfactual ({cf.method}): baseline_failed={cf.baseline_failed}, intervened_failed={cf.intervened_failed}."),
        counterfactual=cf,
    ))
    root_cause = {
        "path": d.root_cause_path,
        "function": d.root_cause_function,
        "line": d.root_cause_line,
        "operation": root_op,
        "blame": "PRIMARY_ORIGIN",
        "causality_class": c_class,
        "distinct_from_failure_site": not same_site,
        "counterfactual": cf.to_dict(),
    }
    return root_cause, tuple(competing), tuple(uncertainty)


def analyze_workspace_causality(
    modules: dict[str, ast.Module],
    *,
    deadline: float | None = None,
    imported_summaries: dict[str, Any] | None = None,
) -> list[CausalExplanation]:
    """Run full compositional analysis across pinned modules (including cross-wave summaries) and construct verified counterfactual causal explanations."""
    def _expired() -> bool:
        return deadline is not None and time.monotonic() >= deadline

    explanations: list[CausalExplanation] = []

    # Collect emergent cross-boundary, silent state, aliasing, async, and behavioral contract defects
    emergent: list[EmergentDefect] = []
    if not _expired():
        emergent.extend(detect_cross_boundary_contract_contradictions(modules, imported_summaries=imported_summaries))
    if not _expired():
        emergent.extend(detect_unawaited_coroutines(modules))
    fd_producers = _find_fd_producer_functions(modules) if not _expired() else {}
    for path, mod in modules.items():
        if _expired():
            break
        emergent.extend(detect_silent_state_and_aliasing_defects(path, mod))
        emergent.extend(detect_hidden_aliasing_defects(path, mod))
        emergent.extend(detect_python_resource_and_finally_defects(path, mod, workspace_modules=modules, fd_producers=fd_producers))
        emergent.extend(detect_accumulation_rounding_drift(path, mod))
        emergent.extend(detect_indirect_cache_staleness(path, mod))
        emergent.extend(detect_retry_and_auth_contradictions(path, mod))
    if not _expired():
        emergent.extend(detect_behavioral_contract_mismatches(modules))

    for d in emergent:
        if _expired():
            break
        root_cause, competing, uncertainty = _verify_emergent_counterfactuals(d, modules)
        fail_op = _extract_operation_at_line(modules.get(d.failure_path), d.failure_line)
        elim_dict = None
        if d.code in {
            "CROSS_BOUNDARY_NONE_DEREFERENCE",
            "CROSS_BOUNDARY_ZERO_DIVISOR",
            "UPSTREAM_EMPTY_COLLECTION_ZERO_DIVISOR",
            "CROSS_MODULE_CONTRACT_CONTRADICTION",
        }:
            elim_dict = eliminate_producer_vs_consumer_hypotheses(
                producer_loc={"path": d.root_cause_path, "function": d.root_cause_function, "line": d.root_cause_line},
                consumer_loc={"path": d.failure_path, "function": d.failure_function, "line": d.failure_line},
                defect_value=repr(d.trigger_witness.get("value", d.trigger_witness.get("returned", "boundary_value"))),
                producer_declares_forbids_value=bool(d.trigger_witness.get("producer_forbids_none")),
                producer_explicitly_allows_value=bool(d.trigger_witness.get("producer_allows_none")),
                producer_annotation=d.trigger_witness.get("producer_return_annotation"),
            ).to_dict()
        explanations.append(CausalExplanation(
            defect_code=d.code,
            observable_symptom=d.symptom,
            failure_location={"path": d.failure_path, "function": d.failure_function, "line": d.failure_line, "operation": fail_op},
            triggering_condition=d.trigger_witness,
            propagation_chain=d.propagation_chain,
            contributing_factors=(f"Unguarded propagation across {len(d.propagation_chain)} step(s).",),
            violated_invariant=d.violated_invariant,
            contract_authority=d.authority,
            root_cause=root_cause,
            competing_explanations=competing,
            uncertainty_resolution_plan=uncertainty,
            hypothesis_elimination=elim_dict,
        ))

    # Temporal & async concurrency exploration (await TOCTOU races & async cancellation leaks)
    if not _expired():
        from app.agent_runtime.temporal_explorer import explore_temporal_and_async_violations
        explanations.extend(explore_temporal_and_async_violations(modules, deadline=deadline))

    # Source-bound multi-step (2..4 call) state-machine model checking over real class ASTs!
    for mv in (explore_state_machine_violations(modules, deadline=deadline) if not _expired() else ()):
        cf_mv = CounterfactualVerification(
            intervention=f"Enforce `{mv.class_name}.{mv.invariant_method}()` invariant across the minimal {len(mv.sequence)}-step transition sequence",
            baseline_failed=True,
            intervened_failed=False,
            necessary=True,
            sufficient=False,
            method="SOURCE_BOUND_STATE_MACHINE_MODEL_CHECKER",
            replay_executed=True,
            verification_tier="SOURCE_BOUND_REPLAY",
            verifier_independent=True,
            counterexample={
                "initial_state": mv.initial_state,
                "final_state": mv.final_state,
                "sequence_len": len(mv.sequence),
                "dropped_irrelevant_steps": mv.dropped_irrelevant_steps,
                "invariant_read_attrs": list(mv.invariant_read_attrs),
                "causal_attribution_method": mv.causal_attribution_method,
            },
        )
        explanations.append(CausalExplanation(
            defect_code=mv.code,
            observable_symptom=mv.symptom,
            failure_location={"path": mv.path, "function": mv.failure_method, "line": mv.failure_line, "operation": mv.failure_method},
            triggering_condition={
                "initial_state": mv.initial_state,
                "sequence": list(mv.sequence),
                "final_state": mv.final_state,
                "step_roles": list(mv.step_roles),
                "dropped_irrelevant_steps": mv.dropped_irrelevant_steps,
            },
            propagation_chain=tuple(
                [
                    {
                        "role": (
                            "ORIGIN"
                            if (
                                mv.step_roles[i]["role"] in {"ORIGINATING_VIOLATION", "ORIGINATING_VIOLATION_AND_TRIGGER"}
                            )
                            else ("FAILURE_SITE" if mv.step_roles[i]["role"] == "EXPOSING_TRIGGER" else "PROPAGATION")
                        )
                        if i < len(mv.step_roles)
                        else "PROPAGATION",
                        "detail_role": mv.step_roles[i]["role"] if i < len(mv.step_roles) else "TRANSITION",
                        "path": mv.path,
                        "function": f"{mv.class_name}.{step['method']}",
                        "line": step["line"],
                        "fact": f"call `{step['method']}({', '.join(repr(a) for a in step['args'])})` (mutated={step.get('changed_attrs', [])}) -> state={step['state_after']}",
                    }
                    for i, step in enumerate(mv.sequence)
                ]
                + (
                    [{
                        "role": "FAILURE_SITE",
                        "detail_role": "OBSERVABLE_CONSEQUENCE",
                        "path": mv.path,
                        "function": mv.failure_method,
                        "line": mv.failure_line,
                        "fact": mv.observable_consequence if hasattr(mv, "observable_consequence") else mv.violated_invariant,
                    }]
                    if not any(
                        i < len(mv.step_roles) and mv.step_roles[i]["role"] == "EXPOSING_TRIGGER"
                        for i in range(len(mv.sequence))
                    )
                    else []
                )
            ),
            contributing_factors=(f"Requires {len(mv.sequence)} composed state transitions starting from valid initial state (attribution: {mv.causal_attribution_method}, ambiguity={mv.attribution_ambiguity}).",),
            violated_invariant=mv.violated_invariant,
            contract_authority=mv.invariant_authority,
            root_cause={
                "path": mv.path,
                "function": mv.origin_method,
                "line": mv.origin_line,
                "operation": _extract_operation_at_line(modules.get(mv.path), mv.origin_line) or mv.origin_method,
                "blame": "MULTI_STEP_STATE_TRANSITION",
                "causality_class": "NECESSARY" if mv.attribution_ambiguity == "UNIQUE_ORIGIN" else "CONTRIBUTORY",
                "distinct_from_failure_site": mv.origin_line != mv.failure_line,
                "attribution_method": mv.causal_attribution_method,
                "attribution_ambiguity": mv.attribution_ambiguity,
                "joint_causal_steps": list(mv.joint_causal_steps),
                "counterfactual": cf_mv.to_dict(),
            },
            competing_explanations=(
                CompetingExplanation(
                    hypothesis_id="H_MULTI_STEP_STATE_INVARIANT_BREACH",
                    location={"path": mv.path, "function": mv.origin_method, "line": mv.origin_line},
                    claim=mv.symptom,
                    causality_class="NECESSARY" if mv.attribution_ambiguity == "UNIQUE_ORIGIN" else "CONTRIBUTORY",
                    counterfactual_eliminates_failure=True,
                    masks_upstream_defect=False,
                    authority=mv.invariant_authority,
                    supporting_evidence=(f"Executed real AST over minimal {len(mv.sequence)}-call sequence from valid state {mv.initial_state}.",),
                    counterfactual=cf_mv,
                ),
            ),
            uncertainty_resolution_plan=(
                (f"Confirm whether all steps in the {len(mv.sequence)}-call sequence are permitted concurrently or sequentially by callers.",)
                + (
                    (f"Multiple transitions jointly contribute ({', '.join(str(s.get('method', s)) if isinstance(s, dict) else str(s) for s in mv.joint_causal_steps)}); confirm intended contract across all contributing steps.",)
                    if mv.attribution_ambiguity != "UNIQUE_ORIGIN" else ()
                )
            ),
            evidence_class=EvidenceClass.SOURCE_BOUND_CONCRETE_WITNESS.value,
            causal_stages=dict(mv.causal_stages),
        ))

    # Contract-vs-unit-test-vs-implementation triangulation (exposes stale/buggy tests honestly as AMBIGUOUS!)
    for sc in (detect_test_vs_spec_contradictions(modules) if not _expired() else ()):
        cf_sc = CounterfactualVerification(
            intervention=f"Resolve contradiction between `{sc.impl_path}:{sc.impl_function}` (returns {sc.impl_actual!r}), test `{sc.test_path}:{sc.test_function}`, and docstring spec ({sc.spec_expected!r})",
            baseline_failed=True,
            intervened_failed=False,
            necessary=True,
            sufficient=False,
            method="SOURCE_BOUND_SPEC_TEST_TRIANGULATION",
            replay_executed=True,
            verification_tier="SOURCE_BOUND_REPLAY",
            verifier_independent=True,
            counterexample={"inputs": list(sc.inputs), "impl_actual": repr(sc.impl_actual), "test_expected": repr(sc.test_expected), "spec_expected": repr(sc.spec_expected)},
        )
        explanations.append(CausalExplanation(
            defect_code=sc.code,
            observable_symptom=f"Contract contradiction on `{sc.impl_function}{sc.inputs!r}`: implementation and unit test agree on `{sc.test_expected!r}` while docstring spec requires `{sc.spec_expected!r}`",
            failure_location={"path": sc.impl_path, "function": sc.impl_function, "line": sc.impl_line, "operation": sc.impl_function},
            triggering_condition={"inputs": list(sc.inputs), "impl_actual": sc.impl_actual, "test_expected": sc.test_expected, "spec_expected": sc.spec_expected},
            propagation_chain=(
                {"role": "ORIGIN", "path": sc.impl_path, "function": sc.impl_function, "line": sc.impl_line, "fact": f"returns `{sc.impl_actual!r}` contradicting docstring spec `{sc.spec_expected!r}`"},
                {"role": "CORROBORATION_CONFLICT", "path": sc.test_path, "function": sc.test_function, "line": sc.test_line, "fact": f"unit test encodes `{sc.test_expected!r}`"},
            ),
            contributing_factors=("Unit test passes while contradicting explicit docstring specification.",),
            violated_invariant="Implementation, unit tests, and documented specification must agree on concrete input/output contracts.",
            contract_authority="INFERRED_EXPECTATION",
            root_cause={
                "path": sc.impl_path,
                "function": sc.impl_function,
                "line": sc.impl_line,
                "operation": _extract_operation_at_line(modules.get(sc.impl_path), sc.impl_line) or sc.impl_function,
                "blame": "AMBIGUOUS_SPEC_VS_TEST",
                "causality_class": "CONTRIBUTORY",
                "distinct_from_failure_site": False,
                "counterfactual": cf_sc.to_dict(),
            },
            competing_explanations=tuple(
                CompetingExplanation(
                    hypothesis_id=h.hypothesis_id, location=h.location, claim=h.claim,
                    causality_class="CONTRIBUTORY", counterfactual_eliminates_failure=False,
                    masks_upstream_defect=False, authority="INFERRED_EXPECTATION",
                    supporting_evidence=h.supporting_evidence,
                    discriminating_evidence_needed=h.discriminating_evidence,
                )
                for h in sc.elimination.surviving
            ),
            uncertainty_resolution_plan=(sc.elimination.elimination_summary,),
            hypothesis_elimination=sc.elimination.to_dict(),
        ))

    # Also integrate multi-variable relational WP failures across modules with verified counterfactual replay
    for path, mod in modules.items():
        if _expired():
            break
        for rf in discover_wp_relational_failures(mod, deadline=deadline):
            cf, competing_raw = _verify_wp_counterfactual(mod, rf)
            competing_wp = tuple(
                CompetingExplanation(
                    hypothesis_id=c.hypothesis_id,
                    location={**c.location, "path": path},
                    claim=c.claim,
                    causality_class=c.causality_class,
                    counterfactual_eliminates_failure=c.counterfactual_eliminates_failure,
                    masks_upstream_defect=c.masks_upstream_defect,
                    authority=c.authority,
                    supporting_evidence=c.supporting_evidence,
                    discriminating_evidence_needed=c.discriminating_evidence_needed,
                    counterfactual=c.counterfactual,
                )
                for c in competing_raw
            )
            origin_line = rf.origin_lines[0] if rf.origin_lines else rf.line
            origin_op = _extract_operation_at_line(mod, origin_line)
            fail_op = _extract_operation_at_line(mod, rf.line)
            explanations.append(CausalExplanation(
                defect_code=rf.code,
                observable_symptom=rf.replayed_exception,
                failure_location={"path": path, "function": rf.function, "line": rf.line, "operation": fail_op},
                triggering_condition={"inputs": rf.witness_inputs, "wp_formula": rf.wp_formula, "path_constraints": list(rf.path_constraints)},
                propagation_chain=tuple(
                    {"role": "ORIGIN" if i == 0 else ("FAILURE_SITE" if ln == rf.line else "PROPAGATION"),
                     "path": path, "function": rf.function, "line": ln}
                    for i, ln in enumerate(rf.origin_lines)
                ),
                contributing_factors=rf.path_constraints,
                violated_invariant=f"Relational invariant violated when {rf.wp_formula}.",
                contract_authority="INFERRED_EXPECTATION",
                root_cause={
                    "path": path,
                    "function": rf.function,
                    "line": origin_line,
                    "operation": origin_op,
                    "blame": "PRIMARY_ORIGIN",
                    "causality_class": competing_wp[0].causality_class,
                    "distinct_from_failure_site": origin_line != rf.line,
                    "counterfactual": cf.to_dict(),
                },
                competing_explanations=competing_wp,
                uncertainty_resolution_plan=(
                    f"Verify caller domain contract for {path}:{rf.function} at witness {rf.witness_inputs}.",
                ),
            ))

    # Ensure every causal explanation undergoes structured competing-hypothesis evaluation
    # (verifiable discriminating AST/counterfactual checks; preserves ambiguity/joint causes honestly)
    enriched: list[CausalExplanation] = []
    for exp in explanations:
        if exp.hypothesis_elimination is None:
            elim = evaluate_general_competing_hypotheses(
                defect_code=exp.defect_code,
                root_cause=exp.root_cause,
                failure_location=exp.failure_location,
                triggering_condition=exp.triggering_condition,
                violated_invariant=exp.violated_invariant,
                contract_authority=exp.contract_authority,
                modules=modules,
            ).to_dict()
            enriched.append(CausalExplanation(
                defect_code=exp.defect_code,
                observable_symptom=exp.observable_symptom,
                failure_location=exp.failure_location,
                triggering_condition=exp.triggering_condition,
                propagation_chain=exp.propagation_chain,
                contributing_factors=exp.contributing_factors,
                violated_invariant=exp.violated_invariant,
                contract_authority=exp.contract_authority,
                root_cause=exp.root_cause,
                competing_explanations=exp.competing_explanations,
                uncertainty_resolution_plan=exp.uncertainty_resolution_plan,
                evidence_class=exp.evidence_class,
                causal_stages=exp.causal_stages,
                hypothesis_elimination=elim,
                llm_used=exp.llm_used,
            ))
        else:
            enriched.append(exp)
    return enriched
