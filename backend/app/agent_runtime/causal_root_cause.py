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
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from app.agent_runtime.deepresolve_contracts import _MUTATING_METHODS
from app.agent_runtime.semantic_core import (
    ContractAuthority,
    EmergentDefect,
    RelationalFailure,
    detect_cross_boundary_contract_contradictions,
    detect_silent_state_and_aliasing_defects,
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

    def to_dict(self) -> dict[str, Any]:
        return {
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
            "llm_used": self.llm_used,
        }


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
                ann_clean in {"None", "Any", "object"}
                or "None" in ann_clean.split("|")
                or ann_clean.startswith(("Optional[", "typing.Optional["))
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
# 2. Counterfactual Root-Cause Analysis & Competing Hypothesis Ranking
# =============================================================================

def analyze_workspace_causality(modules: dict[str, ast.Module]) -> list[CausalExplanation]:
    """Run full compositional analysis across pinned modules and construct counterfactual causal explanations."""
    explanations: list[CausalExplanation] = []

    # Collect emergent cross-boundary, silent state, aliasing, and behavioral contract defects
    emergent: list[EmergentDefect] = []
    emergent.extend(detect_cross_boundary_contract_contradictions(modules))
    for path, mod in modules.items():
        emergent.extend(detect_silent_state_and_aliasing_defects(path, mod))
        emergent.extend(detect_hidden_aliasing_defects(path, mod))
    emergent.extend(detect_behavioral_contract_mismatches(modules))

    for d in emergent:
        same_site = (d.root_cause_path == d.failure_path and d.root_cause_line == d.failure_line)
        competing: list[CompetingExplanation] = []
        uncertainty: list[str] = []

        if d.code in {
            "UPSTREAM_EMPTY_COLLECTION_ZERO_DIVISOR",
            "CROSS_BOUNDARY_NONE_DEREFERENCE",
            "CROSS_BOUNDARY_ZERO_DIVISOR",
            "CROSS_MODULE_CONTRACT_CONTRADICTION",
        }:
            # Counterfactual 1: Upstream producer/filter origin
            competing.append(CompetingExplanation(
                hypothesis_id="H_UPSTREAM_CONTRACT_ORIGIN",
                location={"path": d.root_cause_path, "function": d.root_cause_function, "line": d.root_cause_line},
                claim=f"Upstream producer {d.root_cause_path}:{d.root_cause_function} violates downstream domain assumption.",
                causality_class="NECESSARY_AND_SUFFICIENT",
                counterfactual_eliminates_failure=True,
                masks_upstream_defect=False,
                authority=d.authority,
                supporting_evidence=(d.condition,),
                discriminating_evidence_needed=(
                    f"Verify whether {d.root_cause_function} is contractually permitted to return {d.trigger_witness.get('returned', d.trigger_witness.get('value'))!r} under valid inputs.",
                ),
            ))
            # Counterfactual 2: Local crash-site guard (explicitly flagged as masking if upstream contract is broken!)
            competing.append(CompetingExplanation(
                hypothesis_id="H_LOCAL_DEFENSIVE_GUARD_ONLY",
                location={"path": d.failure_path, "function": d.failure_function, "line": d.failure_line},
                claim=f"Missing defensive guard at {d.failure_path}:{d.failure_function} line {d.failure_line}.",
                causality_class="CONTRIBUTORY",
                counterfactual_eliminates_failure=True,
                masks_upstream_defect=not same_site,
                authority="INFERRED_EXPECTATION",
                supporting_evidence=(f"Failure manifests at line {d.failure_line}.",),
                discriminating_evidence_needed=(
                    "Confirm whether returning a fallback at the failure site hides an upstream empty/None bug or is the intended domain behavior.",
                ),
            ))
            uncertainty.append(
                f"Distinguish whether {d.root_cause_path}:{d.root_cause_function} should never emit the invalid value "
                f"OR whether {d.failure_path}:{d.failure_function} must explicitly handle that domain value."
            )
        else:
            competing.append(CompetingExplanation(
                hypothesis_id="H_PRIMARY_INVARIANT_VIOLATION",
                location={"path": d.root_cause_path, "function": d.root_cause_function, "line": d.root_cause_line},
                claim=d.condition,
                causality_class="NECESSARY_AND_SUFFICIENT",
                counterfactual_eliminates_failure=True,
                masks_upstream_defect=False,
                authority=d.authority,
                supporting_evidence=(d.violated_invariant,),
            ))

        explanations.append(CausalExplanation(
            defect_code=d.code,
            observable_symptom=d.symptom,
            failure_location={"path": d.failure_path, "function": d.failure_function, "line": d.failure_line},
            triggering_condition=d.trigger_witness,
            propagation_chain=d.propagation_chain,
            contributing_factors=(f"Unguarded propagation across {len(d.propagation_chain)} step(s).",),
            violated_invariant=d.violated_invariant,
            contract_authority=d.authority,
            root_cause={
                "path": d.root_cause_path,
                "function": d.root_cause_function,
                "line": d.root_cause_line,
                "causality_class": competing[0].causality_class,
                "distinct_from_failure_site": not same_site,
            },
            competing_explanations=tuple(competing),
            uncertainty_resolution_plan=tuple(uncertainty),
        ))

    # Also integrate multi-variable relational WP failures across modules
    for path, mod in modules.items():
        for rf in discover_wp_relational_failures(mod):
            origin_line = rf.origin_lines[0] if rf.origin_lines else rf.line
            competing_wp = (
                CompetingExplanation(
                    hypothesis_id="H_RELATIONAL_WP_VIOLATION",
                    location={"path": path, "function": rf.function, "line": origin_line},
                    claim=f"Multi-variable affine relation `{rf.wp_formula}` is satisfiable under path conditions {list(rf.path_constraints)}.",
                    causality_class="NECESSARY_AND_SUFFICIENT",
                    counterfactual_eliminates_failure=True,
                    masks_upstream_defect=False,
                    authority="INFERRED_EXPECTATION",
                    supporting_evidence=(f"Closed replay confirmed {rf.replayed_exception} on inputs {rf.witness_inputs}.",),
                    discriminating_evidence_needed=(
                        f"Inspect caller preconditions on {path}:{rf.function} to verify whether inputs {rf.witness_inputs} belong to the valid domain.",
                    ),
                ),
            )
            explanations.append(CausalExplanation(
                defect_code=rf.code,
                observable_symptom=rf.replayed_exception,
                failure_location={"path": path, "function": rf.function, "line": rf.line},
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
                    "causality_class": "NECESSARY_AND_SUFFICIENT",
                    "distinct_from_failure_site": origin_line != rf.line,
                },
                competing_explanations=competing_wp,
                uncertainty_resolution_plan=(
                    f"Verify caller domain contract for {path}:{rf.function} at witness {rf.witness_inputs}.",
                ),
            ))

    return explanations
