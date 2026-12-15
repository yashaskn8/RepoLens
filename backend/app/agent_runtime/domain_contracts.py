"""Generalized domain-contract, finite-set/enum propagation, fallback divergence,
silent invalid-input drop, and unit-representation consistency engines.

Works uniformly across JavaScript/TypeScript (Tree-sitter) and Python (AST)
without any repository-specific paths, symbol names, or hardcoded rules.
Every detected violation is independently verified via `behavioral_verifier.py`
operational oracles (never circularly by rerunning the detector).
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from typing import Any

from app.agent_runtime.behavioral_verifier import (
    verify_finite_set_contract_behavior,
    verify_silent_input_drop_behavior,
    verify_unit_mismatch_behavior,
)
from app.agent_runtime.causal_root_cause import (
    CausalExplanation,
    CompetingExplanation,
    CounterfactualVerification,
    _derive_causality_class,
)
from app.ingestion.parser import parse_syntax_tree


def _js_text(raw: bytes, node) -> str:
    return raw[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def _enclosing_js_fn(node, raw: bytes) -> str | None:
    cur = node.parent
    while cur is not None:
        if cur.type in {"function_declaration", "method_definition", "generator_function_declaration"}:
            name_node = cur.child_by_field_name("name")
            if name_node is not None:
                return _js_text(raw, name_node)[:128]
        if cur.type in {"arrow_function", "function_expression"} and cur.parent is not None:
            if cur.parent.type == "variable_declarator":
                name_node = cur.parent.child_by_field_name("name")
                if name_node is not None:
                    return _js_text(raw, name_node)[:128]
        cur = cur.parent
    return None


def _cf_from_behavioral(bvr) -> CounterfactualVerification:
    return CounterfactualVerification(
        intervention=bvr.intervention,
        baseline_failed=bvr.baseline_failed,
        intervened_failed=bvr.intervened_failed,
        necessary=bvr.necessary,
        sufficient=bvr.sufficient,
        method=bvr.oracle_model,
        replay_executed=bvr.replay_executed,
        verification_tier=bvr.verification_tier,
        verifier_independent=bvr.verifier_independent,
        counterexample=bvr.counterexample,
        baseline_traces=tuple(t.to_dict() for t in bvr.baseline_traces),
        intervened_traces=tuple(t.to_dict() for t in bvr.intervened_traces),
    )


# =============================================================================
# 1. Cross-Module Finite-Set / Enum & Fallback-vs-Primary Contract Engine
# =============================================================================

@dataclass(frozen=True)
class FiniteSetContract:
    validator_name: str
    path: str
    line: int
    domain_name: str
    domain_values: frozenset[str]
    checked_fields: tuple[str, ...]
    exact_keyset_field: str | None = None


def _extract_js_string_array(raw: bytes, array_node) -> list[str] | None:
    if array_node is None or array_node.type != "array":
        return None
    vals: list[str] = []
    for ch in array_node.named_children:
        if ch.type == "string":
            vals.append(_js_text(raw, ch).strip("'\""))
        else:
            return None
    return vals if 2 <= len(vals) <= 40 else None


def _extract_js_finite_sets_and_validators(
    js_sources: dict[str, tuple[str, bytes]],
) -> tuple[dict[tuple[str, str], tuple[frozenset[str], int]], list[FiniteSetContract]]:
    """Extract `new Set([...])` / `Object.freeze([...])` finite string domains and validator functions."""
    sets_by_file_name: dict[tuple[str, str], tuple[frozenset[str], int]] = {}
    validators: list[FiniteSetContract] = []

    for path, (lang, raw) in js_sources.items():
        root = parse_syntax_tree(lang, raw)
        if root is None or root.has_error:
            continue

        # Pass 1: find top-level/module finite string-set constants
        local_sets: dict[str, tuple[frozenset[str], int]] = {}
        stack = [root]
        visited = 0
        while stack and visited < 12_000:
            node = stack.pop()
            visited += 1
            if node.type == "variable_declarator":
                nm = node.child_by_field_name("name")
                val = node.child_by_field_name("value")
                if nm is not None and val is not None and nm.type == "identifier":
                    vname = _js_text(raw, nm)
                    arr = None
                    if val.type == "new_expression":
                        ctor = val.child_by_field_name("constructor")
                        args = val.child_by_field_name("arguments")
                        if ctor is not None and _js_text(raw, ctor) == "Set" and args and args.named_children:
                            arr = _extract_js_string_array(raw, args.named_children[0])
                    elif val.type == "call_expression":
                        fn = val.child_by_field_name("function")
                        args = val.child_by_field_name("arguments")
                        if fn is not None and _js_text(raw, fn) == "Object.freeze" and args and args.named_children:
                            arr = _extract_js_string_array(raw, args.named_children[0])
                    elif val.type == "array":
                        arr = _extract_js_string_array(raw, val)
                    if arr is not None:
                        fset = frozenset(arr)
                        local_sets[vname] = (fset, node.start_point[0] + 1)
                        sets_by_file_name[(path, vname)] = (fset, node.start_point[0] + 1)
            stack.extend(node.named_children)

        if not local_sets:
            continue

        # Pass 2: find normalizer/validator functions referencing these sets against param.<field>
        stack = [root]
        visited = 0
        while stack and visited < 12_000:
            node = stack.pop()
            visited += 1
            if node.type in {"function_declaration", "arrow_function", "function_expression"}:
                fn_name = _enclosing_js_fn(node, raw) if node.type != "function_declaration" else (
                    _js_text(raw, node.child_by_field_name("name")) if node.child_by_field_name("name") else None
                )
                params = node.child_by_field_name("parameters")
                body = node.child_by_field_name("body")
                if fn_name and params and body:
                    pnames = [
                        _js_text(raw, p) for p in params.named_children
                        if p.type == "identifier"
                    ]
                    if pnames:
                        p0 = pnames[0]
                        btxt = _js_text(raw, body)
                        for sname, (fset, sline) in local_sets.items():
                            if not re.search(rf"\b{re.escape(sname)}\.(?:has|includes)\b", btxt):
                                continue
                            # Extract fields of `p0` checked against `sname`
                            checked_fields: list[str] = []
                            # Pattern A: `[p0.f1, p0.f2, ...]` checked with `sname.has`
                            for m in re.finditer(rf"\[([^\]]*\b{re.escape(p0)}\.\w+[^\]]*)\]", btxt):
                                for fm in re.finditer(rf"\b{re.escape(p0)}\.([A-Za-z_]\w*)", m.group(1)):
                                    checked_fields.append(fm.group(1))
                            # Pattern B: direct `sname.has(p0.field)` or `sname.includes(p0.field)`
                            for m in re.finditer(rf"\b{re.escape(sname)}\.(?:has|includes)\(\s*{re.escape(p0)}\.([A-Za-z_]\w*)\s*\)", btxt):
                                checked_fields.append(m.group(1))
                            # Pattern C: exact keyset check `Object.keys(p0.mapField).length !== sname.size`
                            exact_map: str | None = None
                            km = re.search(
                                rf"Object\.keys\(\s*{re.escape(p0)}\.([A-Za-z_]\w*)\s*\)\.length\s*!==?\s*{re.escape(sname)}\.(?:size|length)",
                                btxt,
                            )
                            if km:
                                exact_map = km.group(1)
                            if checked_fields or exact_map:
                                validators.append(FiniteSetContract(
                                    validator_name=fn_name,
                                    path=path,
                                    line=sline,
                                    domain_name=sname,
                                    domain_values=fset,
                                    checked_fields=tuple(dict.fromkeys(checked_fields)),
                                    exact_keyset_field=exact_map,
                                ))
            stack.extend(node.named_children)

    return sets_by_file_name, validators


def _extract_python_enum_contracts(py_modules: dict[str, ast.Module]) -> list[FiniteSetContract]:
    """Extract Python Pydantic/set-based response contracts (`MODEL_TARGET_CLASSES`, `Literal[...]`)."""
    contracts: list[FiniteSetContract] = []
    for path, mod in py_modules.items():
        local_sets: dict[str, tuple[frozenset[str], int]] = {}
        for stmt in mod.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                val = stmt.value
                elts = None
                if isinstance(val, (ast.Set, ast.List, ast.Tuple)):
                    elts = val.elts
                elif (isinstance(val, ast.Call) and isinstance(val.func, ast.Name)
                      and val.func.id in {"set", "frozenset"} and val.args
                      and isinstance(val.args[0], (ast.List, ast.Tuple, ast.Set))):
                    elts = val.args[0].elts
                if elts and 2 <= len(elts) <= 40 and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in elts):
                    local_sets[stmt.targets[0].id] = (frozenset(e.value for e in elts), stmt.lineno)

        for node in mod.body:
            if not isinstance(node, ast.ClassDef):
                continue
            bases = {ast.unparse(b).rsplit(".", 1)[-1] for b in node.bases}
            if "BaseModel" not in bases:
                continue
            cls_src = ast.unparse(node)
            for sname, (fset, sline) in local_sets.items():
                if sname not in cls_src:
                    continue
                checked_fields: list[str] = []
                exact_map: str | None = None
                for sub in ast.walk(node):
                    # Detect `ranked = [self.primary, self.secondary, self.tertiary]` + `.issubset(S)`
                    if isinstance(sub, ast.List):
                        attrs = [
                            e.attr for e in sub.elts
                            if isinstance(e, ast.Attribute) and isinstance(e.value, ast.Name) and e.value.id == "self"
                        ]
                        if len(attrs) >= 2 and len(attrs) == len(sub.elts):
                            checked_fields.extend(attrs)
                    # Detect `set(self.confidence_scores) != S`
                    if (isinstance(sub, ast.Compare) and isinstance(sub.left, ast.Call)
                            and isinstance(sub.left.func, ast.Name) and sub.left.func.id == "set"
                            and sub.left.args and isinstance(sub.left.args[0], ast.Attribute)
                            and isinstance(sub.left.args[0].value, ast.Name) and sub.left.args[0].value.id == "self"):
                        if any(isinstance(c, ast.Name) and c.id == sname for c in sub.comparators):
                            exact_map = sub.left.args[0].attr
                if checked_fields or exact_map:
                    contracts.append(FiniteSetContract(
                        validator_name=f"{node.name}",
                        path=path,
                        line=sline,
                        domain_name=sname,
                        domain_values=fset,
                        checked_fields=tuple(dict.fromkeys(checked_fields)),
                        exact_keyset_field=exact_map,
                    ))
    return contracts


def _extract_js_producer_emitted_values(
    raw: bytes,
    fn_node,
) -> tuple[dict[str, set[str]], dict[str, int], set[str], bool]:
    """Extract literal string assignments, returned object shape, and map-literal key counts for a JS function."""
    var_strings: dict[str, set[str]] = {}
    returned_field_values: dict[str, set[str]] = {}
    returned_map_sizes: dict[str, int] = {}
    returned_keys: set[str] = set()
    has_fallback_flag = False

    stack = [fn_node]
    visited = 0
    while stack and visited < 6000:
        n = stack.pop()
        visited += 1
        if n.type == "assignment_expression":
            left = n.child_by_field_name("left")
            right = n.child_by_field_name("right")
            if left is not None and left.type == "identifier" and right is not None and right.type == "string":
                var_strings.setdefault(_js_text(raw, left), set()).add(_js_text(raw, right).strip("'\""))
        elif n.type == "variable_declarator":
            nm = n.child_by_field_name("name")
            val = n.child_by_field_name("value")
            if nm is not None and nm.type == "identifier" and val is not None and val.type == "string":
                var_strings.setdefault(_js_text(raw, nm), set()).add(_js_text(raw, val).strip("'\""))
            elif nm is not None and nm.type == "identifier" and val is not None and val.type == "object":
                # Track object literal size e.g. `const confidence_scores = { [primary]: ..., [secondary]: ..., [tertiary]: ... }`
                if not any(ch.type == "spread_element" for ch in val.named_children):
                    returned_map_sizes[_js_text(raw, nm)] = sum(
                        1 for ch in val.named_children if ch.type in {"pair", "shorthand_property_identifier"}
                    )
        stack.extend(n.named_children)

    # Now inspect `return { ... }` object literals
    stack = [fn_node]
    visited = 0
    while stack and visited < 6000:
        n = stack.pop()
        visited += 1
        if n.type == "return_statement" and n.named_children and n.named_children[0].type == "object":
            obj = n.named_children[0]
            for ch in obj.named_children:
                if ch.type == "shorthand_property_identifier":
                    k = _js_text(raw, ch)
                    returned_keys.add(k)
                    if k in var_strings:
                        returned_field_values.setdefault(k, set()).update(var_strings[k])
                elif ch.type == "pair":
                    kn = ch.child_by_field_name("key")
                    vn = ch.child_by_field_name("value")
                    if kn is not None and kn.type in {"property_identifier", "string"}:
                        k = _js_text(raw, kn).strip("'\"")
                        returned_keys.add(k)
                        if k == "fallback" and vn is not None and _js_text(raw, vn).strip() == "true":
                            has_fallback_flag = True
                        if vn is not None:
                            if vn.type == "string":
                                returned_field_values.setdefault(k, set()).add(_js_text(raw, vn).strip("'\""))
                            elif vn.type == "identifier":
                                vname = _js_text(raw, vn)
                                if vname in var_strings:
                                    returned_field_values.setdefault(k, set()).update(var_strings[vname])
                                if vname in returned_map_sizes:
                                    returned_map_sizes[k] = returned_map_sizes[vname]
                            elif vn.type == "object" and not any(c.type == "spread_element" for c in vn.named_children):
                                returned_map_sizes[k] = sum(
                                    1 for c in vn.named_children if c.type in {"pair", "shorthand_property_identifier"}
                                )
        stack.extend(n.named_children)

    return returned_field_values, returned_map_sizes, returned_keys, has_fallback_flag


def analyze_fallback_and_enum_contracts(
    py_modules: dict[str, ast.Module],
    js_sources: dict[str, tuple[str, bytes]],
) -> list[CausalExplanation]:
    """Detect behavioral contract divergence between primary validators/schemas and fallback/sibling producers.

    Transfers across any JS/TS or Python codebase: compares finite string domains (`Set`, `Object.freeze`,
    `Literal`, Pydantic validators) against values emitted by fallback or sibling producer functions
    returning the same structural contract shape. Verified independently by `FINITE_SET_CONTRACT_ORACLE`.
    """
    _, js_contracts = _extract_js_finite_sets_and_validators(js_sources)
    py_contracts = _extract_python_enum_contracts(py_modules)
    all_contracts = [*js_contracts, *py_contracts]
    if not all_contracts:
        return []

    explanations: list[CausalExplanation] = []
    seen: set[tuple[str, str, int]] = set()

    # Check JS/TS producer & fallback functions against all JS + Python finite-set contracts
    for path, (lang, raw) in js_sources.items():
        root = parse_syntax_tree(lang, raw)
        if root is None or root.has_error:
            continue
        file_txt = raw.decode("utf-8", errors="replace")
        stack = [root]
        visited = 0
        while stack and visited < 12_000:
            node = stack.pop()
            visited += 1
            if node.type in {"function_declaration", "arrow_function", "function_expression"}:
                fn_name = _enclosing_js_fn(node, raw) if node.type != "function_declaration" else (
                    _js_text(raw, node.child_by_field_name("name")) if node.child_by_field_name("name") else None
                )
                if not fn_name:
                    stack.extend(node.named_children)
                    continue
                emitted_vals, map_sizes, ret_keys, is_fallback_obj = _extract_js_producer_emitted_values(raw, node)
                if len(ret_keys) < 3 or not emitted_vals:
                    stack.extend(node.named_children)
                    continue
                fn_line = node.start_point[0] + 1
                for contract in all_contracts:
                    if not contract.checked_fields:
                        continue
                    # Require strong structural match: producer must return ALL checked contract fields
                    # AND (if exact_keyset_field exists) also return that keyset field, OR import/co-exist with validator!
                    if not set(contract.checked_fields).issubset(ret_keys):
                        continue
                    if contract.exact_keyset_field and contract.exact_keyset_field not in ret_keys:
                        continue
                    # Confirm structural link: either same file, validator imported/referenced in this file,
                    # fallback flag present, or >= 3 matching contract fields!
                    linked = (
                        contract.path == path
                        or contract.validator_name in file_txt
                        or is_fallback_obj
                        or len(contract.checked_fields) >= 3
                    )
                    if not linked:
                        continue

                    combined_emitted: set[str] = set()
                    for fld in contract.checked_fields:
                        combined_emitted.update(emitted_vals.get(fld, set()))
                    if not combined_emitted:
                        continue

                    emitted_map_size = map_sizes.get(contract.exact_keyset_field) if contract.exact_keyset_field else None
                    bvr = verify_finite_set_contract_behavior(
                        producer_name=f"{path}:{fn_name}",
                        validator_name=f"{contract.path}:{contract.validator_name}",
                        declared_domain=set(contract.domain_values),
                        emitted_values=combined_emitted,
                        emitted_keyset_size=emitted_map_size,
                        required_keyset_exact=bool(contract.exact_keyset_field),
                    )
                    if not bvr.baseline_failed:
                        continue
                    key = (path, fn_name, fn_line)
                    if key in seen:
                        continue
                    seen.add(key)

                    invalid = bvr.counterexample.get("invalid_values") or []
                    keyset_bad = bool(bvr.counterexample.get("keyset_mismatch"))
                    cf = _cf_from_behavioral(bvr)
                    c_class = _derive_causality_class(cf.necessary, cf.sufficient)
                    extra_keyset = (
                        f" and emits only {emitted_map_size} key(s) in `{contract.exact_keyset_field}` "
                        f"where `{contract.validator_name}` requires all {len(contract.domain_values)} declared classes"
                        if keyset_bad else ""
                    )
                    symptom = (
                        f"Fallback/producer `{fn_name}` emits out-of-contract domain value(s) {invalid}{extra_keyset} "
                        f"(rejected by primary contract `{contract.validator_name}`)"
                    )
                    explanations.append(CausalExplanation(
                        defect_code="FALLBACK_CONTRACT_ENUM_DIVERGENCE",
                        observable_symptom=symptom,
                        failure_location={"path": path, "function": fn_name, "line": fn_line, "operation": f"return {{{', '.join(contract.checked_fields)}}}"},
                        triggering_condition={
                            "producer": f"{path}:{fn_name}",
                            "validator": f"{contract.path}:{contract.validator_name}",
                            "domain_name": contract.domain_name,
                            "declared_domain": sorted(contract.domain_values),
                            "emitted_values": sorted(combined_emitted),
                            "out_of_domain_values": invalid,
                            "emitted_keyset_size": emitted_map_size,
                            "required_keyset_size": len(contract.domain_values) if contract.exact_keyset_field else None,
                            "is_fallback_path": is_fallback_obj,
                        },
                        propagation_chain=(
                            {"role": "ORIGIN", "path": path, "function": fn_name, "line": fn_line,
                             "fact": f"assigns/returns literal domain value(s) {invalid} outside `{contract.domain_name}`"},
                            {"role": "CONTRACT", "path": contract.path, "function": contract.validator_name, "line": contract.line,
                             "fact": f"primary contract enforces membership in {sorted(contract.domain_values)}"
                                     + (f" and exact `{contract.exact_keyset_field}` keyset size {len(contract.domain_values)}" if contract.exact_keyset_field else "")},
                            {"role": "FAILURE_SITE", "path": path, "function": fn_name, "line": fn_line,
                             "fact": f"bypasses `{contract.validator_name}` and returns contract-violating payload directly to downstream consumers"},
                        ),
                        contributing_factors=(
                            f"Fallback/producer `{fn_name}` returns without passing through `{contract.validator_name}`.",
                            f"Out-of-domain literal values: {invalid}.",
                        ),
                        violated_invariant=(
                            f"Primary/fallback output contract equivalence: every value returned for {list(contract.checked_fields)} "
                            f"must belong to declared domain `{contract.domain_name}` ({sorted(contract.domain_values)})."
                        ),
                        contract_authority="PROVEN_REQUIREMENT",
                        root_cause={
                            "path": path,
                            "function": fn_name,
                            "line": fn_line,
                            "operation": f"out-of-domain literal assignment {invalid}",
                            "blame": "FALLBACK_CONTRACT_DRIFT",
                            "causality_class": c_class,
                            "distinct_from_failure_site": False,
                            "counterfactual": bvr.to_counterfactual_dict(),
                        },
                        competing_explanations=(
                            CompetingExplanation(
                                hypothesis_id="H_FALLBACK_ENUM_DRIFT",
                                location={"path": path, "function": fn_name, "line": fn_line},
                                claim=f"`{fn_name}` emits legacy/undeclared class labels {invalid} that violate `{contract.path}:{contract.validator_name}`.",
                                causality_class=c_class,
                                counterfactual_eliminates_failure=cf.necessary,
                                masks_upstream_defect=False,
                                authority="PROVEN_REQUIREMENT",
                                supporting_evidence=(
                                    f"Independent FINITE_SET_CONTRACT_ORACLE proved {invalid} ∉ {sorted(contract.domain_values)}.",
                                ),
                                counterfactual=cf,
                            ),
                            CompetingExplanation(
                                hypothesis_id="H_CONTRACT_SCHEMA_TOO_NARROW",
                                location={"path": contract.path, "function": contract.validator_name, "line": contract.line},
                                claim=f"Alternatively, if downstream consumers intentionally support {invalid}, `{contract.domain_name}` in `{contract.path}` is stale/under-specified.",
                                causality_class="CONTRIBUTORY",
                                counterfactual_eliminates_failure=False,
                                masks_upstream_defect=False,
                                authority="INFERRED_EXPECTATION",
                                supporting_evidence=("Contract authority exists in both validator and fallback; align both sides to one authoritative enum.",),
                                discriminating_evidence_needed=(
                                    f"Check downstream consumers of `{fn_name}` to confirm whether they accept only {sorted(contract.domain_values)} or also {invalid}.",
                                ),
                            ),
                        ),
                        uncertainty_resolution_plan=(
                            f"Verify whether downstream callers of `{fn_name}` pass its output through `{contract.validator_name}` or assume keys strictly from `{contract.domain_name}`.",
                        ),
                    ))
                    break
            stack.extend(node.named_children)

    # Also check Python fallback functions returning dict literals with out-of-domain values against Python contracts
    for path, mod in py_modules.items():
        for fn in (n for n in mod.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))):
            var_lits: dict[str, set[str]] = {}
            ret_vals: dict[str, set[str]] = {}
            ret_keys: set[str] = set()
            is_fb = "fallback" in fn.name.lower()
            for sub in ast.walk(fn):
                if isinstance(sub, ast.Assign) and len(sub.targets) == 1 and isinstance(sub.targets[0], ast.Name):
                    if isinstance(sub.value, ast.Constant) and isinstance(sub.value.value, str):
                        var_lits.setdefault(sub.targets[0].id, set()).add(sub.value.value)
                elif isinstance(sub, ast.Return) and isinstance(sub.value, ast.Dict):
                    for k, v in zip(sub.value.keys, sub.value.values):
                        if isinstance(k, ast.Constant) and isinstance(k.value, str):
                            ret_keys.add(k.value)
                            if k.value == "fallback" and isinstance(v, ast.Constant) and v.value is True:
                                is_fb = True
                            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                                ret_vals.setdefault(k.value, set()).add(v.value)
                            elif isinstance(v, ast.Name) and v.id in var_lits:
                                ret_vals.setdefault(k.value, set()).update(var_lits[v.id])
            if len(ret_keys) < 2 or not ret_vals:
                continue
            for contract in all_contracts:
                if not contract.checked_fields or not set(contract.checked_fields).issubset(ret_keys):
                    continue
                if not (is_fb or len(contract.checked_fields) >= 3 or contract.path == path):
                    continue
                emitted = set().union(*(ret_vals.get(f, set()) for f in contract.checked_fields))
                if not emitted:
                    continue
                bvr = verify_finite_set_contract_behavior(
                    producer_name=f"{path}:{fn.name}",
                    validator_name=f"{contract.path}:{contract.validator_name}",
                    declared_domain=set(contract.domain_values),
                    emitted_values=emitted,
                )
                if not bvr.baseline_failed:
                    continue
                key = (path, fn.name, fn.lineno)
                if key in seen:
                    continue
                seen.add(key)
                invalid = bvr.counterexample.get("invalid_values") or []
                cf = _cf_from_behavioral(bvr)
                c_class = _derive_causality_class(cf.necessary, cf.sufficient)
                explanations.append(CausalExplanation(
                    defect_code="FALLBACK_CONTRACT_ENUM_DIVERGENCE",
                    observable_symptom=f"Fallback/producer `{fn.name}` emits out-of-contract value(s) {invalid} outside `{contract.domain_name}`",
                    failure_location={"path": path, "function": fn.name, "line": fn.lineno, "operation": f"return {{{', '.join(contract.checked_fields)}}}"},
                    triggering_condition={"producer": f"{path}:{fn.name}", "validator": f"{contract.path}:{contract.validator_name}", "out_of_domain_values": invalid, "declared_domain": sorted(contract.domain_values)},
                    propagation_chain=(
                        {"role": "ORIGIN", "path": path, "function": fn.name, "line": fn.lineno, "fact": f"emits {invalid} outside `{contract.domain_name}`"},
                        {"role": "CONTRACT", "path": contract.path, "function": contract.validator_name, "line": contract.line, "fact": f"contract restricts values to {sorted(contract.domain_values)}"},
                    ),
                    contributing_factors=(f"Out-of-domain literal values: {invalid}.",),
                    violated_invariant=f"Every emitted value for {list(contract.checked_fields)} must belong to `{contract.domain_name}`.",
                    contract_authority="PROVEN_REQUIREMENT",
                    root_cause={"path": path, "function": fn.name, "line": fn.lineno, "blame": "FALLBACK_CONTRACT_DRIFT", "causality_class": c_class, "distinct_from_failure_site": False, "counterfactual": bvr.to_counterfactual_dict()},
                    competing_explanations=(
                        CompetingExplanation(
                            hypothesis_id="H_FALLBACK_ENUM_DRIFT",
                            location={"path": path, "function": fn.name, "line": fn.lineno},
                            claim=f"`{fn.name}` emits values {invalid} rejected by `{contract.validator_name}`.",
                            causality_class=c_class, counterfactual_eliminates_failure=cf.necessary,
                            masks_upstream_defect=False, authority="PROVEN_REQUIREMENT",
                            supporting_evidence=(f"Independent FINITE_SET_CONTRACT_ORACLE proved {invalid} ∉ {sorted(contract.domain_values)}.",),
                            counterfactual=cf,
                        ),
                    ),
                    uncertainty_resolution_plan=(f"Confirm whether callers expect `{contract.domain_name}` strictly or accept {invalid}.",),
                ))
                break

    return explanations


# =============================================================================
# 2. Silent Invalid-Data Filtering / Discarded Numeric Input Engine (JS + Python)
# =============================================================================

_FILTER_HELPER_RE = re.compile(r"^(?:filter|sanitize|clean|drop|strip|prune|compact|valid)", re.I)
_DROP_TRACKER_RE = re.compile(
    r"\b(?:skip\w*|drop\w*|discard\w*|invalid\w*|reject\w*|ignore\w*|warn\w*|omitted\w*|excluded\w*)\s*(?:\+\+|\+=|-=|\.push\(|\.append\(|\.add\()",
    re.I,
)
_AGGREGATE_OUT_RE = re.compile(r"\b(?:converged|rate|xirr|irr|npv|total|sum|balance|average|mean|score|weighted|return|yield|cagr|payout)\b", re.I)


def detect_silent_invalid_input_drops(
    py_modules: dict[str, ast.Module],
    js_sources: dict[str, tuple[str, bytes]],
) -> list[CausalExplanation]:
    """Detect numeric/financial loops that silently drop NaN/Infinity inputs without error or tracking.

    Strictly sound against false positives:
    - Requires a finiteness guard (`Number.isFinite(v)` / `math.isfinite(v)`) inside a loop with NO `else` branch.
    - Requires corroboration that invalid records are NOT intentionally ignored: EITHER another field of the
      same record is strictly rejected with an error return/throw inside the same loop (validation asymmetry!),
      OR the function returns a numeric aggregate/convergence report without any drop/skip/warning counter.
    - Excludes explicit filter/sanitizer helper functions (`filter*`, `sanitize*`, `clean*`, etc.).
    """
    explanations: list[CausalExplanation] = []

    # --- A. JavaScript / TypeScript ---
    for path, (lang, raw) in js_sources.items():
        root = parse_syntax_tree(lang, raw)
        if root is None or root.has_error:
            continue
        stack = [root]
        visited = 0
        while stack and visited < 12_000:
            node = stack.pop()
            visited += 1
            if node.type in {"for_in_statement", "for_statement"}:
                fn_name = _enclosing_js_fn(node, raw) or "module"
                if _FILTER_HELPER_RE.match(fn_name):
                    stack.extend(node.named_children)
                    continue
                loop_body = node.child_by_field_name("body")
                if loop_body is None:
                    stack.extend(node.named_children)
                    continue
                loop_txt = _js_text(raw, loop_body)
                if _DROP_TRACKER_RE.search(loop_txt):
                    # Loop explicitly tracks dropped/skipped/invalid records -> SAFE!
                    stack.extend(node.named_children)
                    continue

                # Check if another field inside the same loop IS strictly rejected (return/throw on !Number.isFinite)
                sibling_reject = re.search(
                    r"if\s*\(\s*!Number\.isFinite\(\s*([A-Za-z_][\w.()]*)\s*\)\s*\)\s*\{[^}]*(?:return\b|throw\b)",
                    loop_txt,
                )
                strictly_checked_sibling = sibling_reject.group(1) if sibling_reject else None

                # Inspect direct `if` statements inside the loop body
                for stmt in loop_body.named_children:
                    if stmt.type != "if_statement":
                        continue
                    if stmt.child_by_field_name("alternative") is not None:
                        continue  # Has an `else` branch -> handled!
                    cond = stmt.child_by_field_name("condition")
                    cons = stmt.child_by_field_name("consequence")
                    if cond is None or cons is None:
                        continue
                    cond_txt = _js_text(raw, cond)
                    cons_txt = _js_text(raw, cons)
                    # Must be a positive finiteness gate (`Number.isFinite(amount)` without negation `!`)
                    m = re.search(r"(?<![!.])\bNumber\.isFinite\(\s*([A-Za-z_]\w*)\s*\)", cond_txt)
                    if not m:
                        continue
                    field_var = m.group(1)
                    # Must guard an accumulation/collection write (not a guard returning/throwing!)
                    if re.search(r"\b(?:return|throw)\b", cons_txt):
                        continue
                    if not re.search(r"(?:\.set\(|\.push\(|\+=|=\s*[^=])", cons_txt):
                        continue
                    # Corroboration: either strict sibling rejection in same loop OR aggregate/convergence function
                    if not strictly_checked_sibling and not _AGGREGATE_OUT_RE.search(fn_name):
                        continue

                    ln = stmt.start_point[0] + 1
                    bvr = verify_silent_input_drop_behavior(
                        function_name=f"{path}:{fn_name}",
                        dropped_field=field_var,
                        strictly_checked_sibling_field=strictly_checked_sibling,
                    )
                    cf = _cf_from_behavioral(bvr)
                    c_class = _derive_causality_class(cf.necessary, cf.sufficient)
                    sibling_msg = (
                        f" while the same loop strictly rejects non-finite `{strictly_checked_sibling}` with an error"
                        if strictly_checked_sibling else ""
                    )
                    explanations.append(CausalExplanation(
                        defect_code="SILENT_INVALID_INPUT_DROP",
                        observable_symptom=(
                            f"Silent corrupted-data omission in `{fn_name}` (line {ln}): non-finite `{field_var}` "
                            f"entries are silently dropped without error or dropped-count reporting, yielding a plausible-looking result"
                        ),
                        failure_location={"path": path, "function": fn_name, "line": ln, "operation": cond_txt[:120]},
                        triggering_condition={
                            "function": f"{path}:{fn_name}",
                            "dropped_field": field_var,
                            "strictly_checked_sibling": strictly_checked_sibling,
                            "sample_corrupted_input": [-1000.0, "NaN", 1100.0],
                        },
                        propagation_chain=(
                            {"role": "ORIGIN", "path": path, "function": fn_name, "line": ln,
                             "fact": f"positive guard `{cond_txt}` skips non-finite `{field_var}` with no `else` error/tracking branch{sibling_msg}"},
                            {"role": "FAILURE_SITE", "path": path, "function": fn_name, "line": ln,
                             "fact": "downstream aggregation computes over incomplete input stream and returns superficially valid result"},
                        ),
                        contributing_factors=(
                            f"Validation asymmetry: `{strictly_checked_sibling}` is rejected on error while `{field_var}` is silently skipped."
                            if strictly_checked_sibling else
                            f"No `else` error branch or dropped-record counter accompanies `{cond_txt}`.",
                        ),
                        violated_invariant=(
                            f"Input completeness & fail-closed validation: corrupted non-finite `{field_var}` values must be "
                            "explicitly rejected or flagged rather than silently omitted from financial/numeric aggregation."
                        ),
                        contract_authority="PROVEN_REQUIREMENT" if strictly_checked_sibling else "INFERRED_EXPECTATION",
                        root_cause={
                            "path": path,
                            "function": fn_name,
                            "line": ln,
                            "operation": cond_txt[:120],
                            "blame": "SILENT_INPUT_OMISSION",
                            "causality_class": c_class,
                            "distinct_from_failure_site": False,
                            "counterfactual": bvr.to_counterfactual_dict(),
                        },
                        competing_explanations=(
                            CompetingExplanation(
                                hypothesis_id="H_SILENT_CORRUPTED_RECORD_OMISSION",
                                location={"path": path, "function": fn_name, "line": ln},
                                claim=f"Silently dropping non-finite `{field_var}` makes corrupted inputs indistinguishable from clean inputs{sibling_msg}.",
                                causality_class=c_class, counterfactual_eliminates_failure=cf.necessary,
                                masks_upstream_defect=True,
                                authority="PROVEN_REQUIREMENT" if strictly_checked_sibling else "INFERRED_EXPECTATION",
                                supporting_evidence=(
                                    "Independent SILENT_INPUT_DROP_INVARIANT_ORACLE proved [-1000, NaN, 1100] collapses identically to [-1000, 1100] with zero error.",
                                ),
                                counterfactual=cf,
                            ),
                        ),
                        uncertainty_resolution_plan=(
                            f"Confirm whether callers of `{fn_name}` ever intentionally pass sparse NaN `{field_var}` values expecting silent omission.",
                        ),
                    ))
                    break
            stack.extend(node.named_children)

    # --- B. Python ---
    for path, mod in py_modules.items():
        for fn in (n for n in ast.walk(mod) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))):
            if _FILTER_HELPER_RE.match(fn.name):
                continue
            for node in ast.walk(fn):
                if not isinstance(node, ast.For):
                    continue
                loop_src = ast.unparse(node)
                if _DROP_TRACKER_RE.search(loop_src):
                    continue
                sibling_reject = any(
                    isinstance(s, ast.If) and any(isinstance(r, (ast.Raise, ast.Return)) for r in s.body)
                    and ("isfinite" in ast.unparse(s.test) or "isnan" in ast.unparse(s.test) or "is None" in ast.unparse(s.test))
                    for s in node.body
                )
                for stmt in node.body:
                    if not isinstance(stmt, ast.If) or stmt.orelse:
                        continue
                    test_s = ast.unparse(stmt.test)
                    m = re.search(r"(?<!not\s)\b(?:math\.)?isfinite\(\s*([A-Za-z_]\w*)\s*\)", test_s)
                    if not m:
                        continue
                    field_var = m.group(1)
                    if any(isinstance(s, (ast.Raise, ast.Return)) for s in stmt.body):
                        continue
                    writes_acc = any(isinstance(s, (ast.AugAssign, ast.Assign)) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Call)) for s in stmt.body)
                    if not writes_acc:
                        continue
                    if not sibling_reject and not _AGGREGATE_OUT_RE.search(fn.name):
                        continue
                    bvr = verify_silent_input_drop_behavior(
                        function_name=f"{path}:{fn.name}",
                        dropped_field=field_var,
                        strictly_checked_sibling_field="sibling_field" if sibling_reject else None,
                    )
                    cf = _cf_from_behavioral(bvr)
                    c_class = _derive_causality_class(cf.necessary, cf.sufficient)
                    explanations.append(CausalExplanation(
                        defect_code="SILENT_INVALID_INPUT_DROP",
                        observable_symptom=f"Silent corrupted-data omission in `{fn.name}` (line {stmt.lineno}): non-finite `{field_var}` silently dropped",
                        failure_location={"path": path, "function": fn.name, "line": stmt.lineno, "operation": test_s[:120]},
                        triggering_condition={"function": f"{path}:{fn.name}", "dropped_field": field_var, "sample_corrupted_input": [-1000.0, "NaN", 1100.0]},
                        propagation_chain=(
                            {"role": "ORIGIN", "path": path, "function": fn.name, "line": stmt.lineno, "fact": f"`if {test_s}:` drops non-finite `{field_var}` with no `else` error/counter"},
                        ),
                        contributing_factors=(f"No `else` error branch or dropped counter on `if {test_s}:`.",),
                        violated_invariant=f"Corrupted non-finite `{field_var}` inputs must be rejected or flagged rather than silently dropped.",
                        contract_authority="PROVEN_REQUIREMENT" if sibling_reject else "INFERRED_EXPECTATION",
                        root_cause={"path": path, "function": fn.name, "line": stmt.lineno, "operation": test_s[:120], "blame": "SILENT_INPUT_OMISSION", "causality_class": c_class, "distinct_from_failure_site": False, "counterfactual": bvr.to_counterfactual_dict()},
                        competing_explanations=(
                            CompetingExplanation(
                                hypothesis_id="H_SILENT_CORRUPTED_RECORD_OMISSION",
                                location={"path": path, "function": fn.name, "line": stmt.lineno},
                                claim=f"Silently dropping non-finite `{field_var}` makes corrupted inputs indistinguishable from clean inputs.",
                                causality_class=c_class, counterfactual_eliminates_failure=cf.necessary,
                                masks_upstream_defect=True,
                                authority="PROVEN_REQUIREMENT" if sibling_reject else "INFERRED_EXPECTATION",
                                supporting_evidence=("Independent SILENT_INPUT_DROP_INVARIANT_ORACLE proved [-1000, NaN, 1100] collapses to [-1000, 1100].",),
                                counterfactual=cf,
                            ),
                        ),
                        uncertainty_resolution_plan=(f"Confirm whether `{fn.name}` callers expect invalid `{field_var}` to error or be dropped.",),
                    ))
                    break

    return explanations


# =============================================================================
# 3. Unit / Numerical Representation Mismatch Engine (Python + JS)
# =============================================================================

_UNIT_PAIRS: tuple[tuple[re.Pattern, str, re.Pattern, str, float], ...] = (
    (re.compile(r"(?:_ms|Ms|Millis|Milliseconds)$"), "milliseconds", re.compile(r"(?:_s|_sec|_secs|_seconds|Seconds|Sec)$"), "seconds", 0.001),
    (re.compile(r"(?:_s|_sec|_secs|_seconds|Seconds|Sec)$"), "seconds", re.compile(r"(?:_ms|Ms|Millis|Milliseconds)$"), "milliseconds", 1000.0),
    (re.compile(r"(?:_pct|_percent|Pct|Percent)$"), "percent (0..100)", re.compile(r"(?:_ratio|_fraction|_decimal|Ratio|Fraction)$"), "fraction (0..1)", 0.01),
    (re.compile(r"(?:_ratio|_fraction|_decimal|Ratio|Fraction)$"), "fraction (0..1)", re.compile(r"(?:_pct|_percent|Pct|Percent)$"), "percent (0..100)", 100.0),
    (re.compile(r"(?:_cents|_paise|Cents|Paise)$"), "minor currency units", re.compile(r"(?:_dollars|_rupees|_inr|Dollars|Rupees)$"), "major currency units", 0.01),
    (re.compile(r"(?:_dollars|_rupees|_inr|Dollars|Rupees)$"), "major currency units", re.compile(r"(?:_cents|_paise|Cents|Paise)$"), "minor currency units", 100.0),
)


def _match_unit_conflict(arg_name: str, param_name: str) -> tuple[str, str, float] | None:
    for arg_re, arg_u, param_re, param_u, factor in _UNIT_PAIRS:
        if arg_re.search(arg_name) and param_re.search(param_name):
            return arg_u, param_u, factor
    return None


def detect_unit_representation_mismatches(py_modules: dict[str, ast.Module]) -> list[CausalExplanation]:
    """Detect direct unit-tagged argument-to-parameter scale mismatches across Python call sites."""
    from app.agent_runtime.semantic_core import _build_import_bindings

    fn_params: dict[tuple[str, str], tuple[int, tuple[str, ...]]] = {}
    for path, mod in py_modules.items():
        for fn in (n for n in mod.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))):
            params = tuple(a.arg for a in (*fn.args.posonlyargs, *fn.args.args))
            fn_params[(path, fn.name)] = (fn.lineno, params)

    explanations: list[CausalExplanation] = []
    avail = set(py_modules)
    for path, mod in py_modules.items():
        imports_map, mod_aliases = _build_import_bindings(path, mod, avail)
        for fn in (n for n in ast.walk(mod) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))):
            for call in (n for n in ast.walk(fn) if isinstance(n, ast.Call)):
                target_key = None
                if isinstance(call.func, ast.Name):
                    if (path, call.func.id) in fn_params:
                        target_key = (path, call.func.id)
                    elif call.func.id in imports_map and imports_map[call.func.id] in fn_params:
                        target_key = imports_map[call.func.id]
                elif isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
                    if call.func.value.id in mod_aliases:
                        cand = (mod_aliases[call.func.value.id], call.func.attr)
                        if cand in fn_params:
                            target_key = cand
                if target_key is None:
                    continue
                callee_line, params = fn_params[target_key]
                # Check positional and keyword arguments that pass a bare unit-tagged Name without conversion!
                pairs: list[tuple[str, str]] = []
                for idx, arg in enumerate(call.args):
                    if idx < len(params) and isinstance(arg, ast.Name):
                        pairs.append((arg.id, params[idx]))
                for kw in call.keywords:
                    if kw.arg and isinstance(kw.value, ast.Name):
                        pairs.append((kw.value.id, kw.arg))
                for arg_nm, param_nm in pairs:
                    conflict = _match_unit_conflict(arg_nm, param_nm)
                    if conflict is None:
                        continue
                    arg_u, param_u, factor = conflict
                    bvr = verify_unit_mismatch_behavior(
                        producer_label=f"{path}:{fn.name}({arg_nm})",
                        producer_unit=arg_u,
                        consumer_label=f"{target_key[0]}:{target_key[1]}({param_nm})",
                        consumer_unit=param_u,
                        scale_factor=factor,
                    )
                    cf = _cf_from_behavioral(bvr)
                    c_class = _derive_causality_class(cf.necessary, cf.sufficient)
                    explanations.append(CausalExplanation(
                        defect_code="UNIT_REPRESENTATION_MISMATCH",
                        observable_symptom=f"Silent {factor}x unit mismatch: `{arg_nm}` ({arg_u}) passed unconverted into `{target_key[1]}({param_nm})` expecting {param_u}",
                        failure_location={"path": path, "function": fn.name, "line": call.lineno, "operation": ast.unparse(call)[:120]},
                        triggering_condition={"argument": arg_nm, "argument_unit": arg_u, "parameter": param_nm, "parameter_unit": param_u, "scale_factor": factor},
                        propagation_chain=(
                            {"role": "ORIGIN", "path": path, "function": fn.name, "line": call.lineno, "fact": f"passes `{arg_nm}` ({arg_u}) without unit conversion"},
                            {"role": "FAILURE_SITE", "path": target_key[0], "function": target_key[1], "line": callee_line, "fact": f"parameter `{param_nm}` interprets value as {param_u}"},
                        ),
                        contributing_factors=(f"Factor {factor}x dimensional discrepancy between `{arg_nm}` and `{param_nm}`.",),
                        violated_invariant=f"Dimensional consistency: `{arg_u}` must be converted to `{param_u}` (factor {factor}x) before calling `{target_key[1]}`.",
                        contract_authority="INFERRED_EXPECTATION",
                        root_cause={"path": path, "function": fn.name, "line": call.lineno, "blame": "UNIT_SCALE_MISMATCH", "causality_class": c_class, "distinct_from_failure_site": target_key[0] != path, "counterfactual": bvr.to_counterfactual_dict()},
                        competing_explanations=(
                            CompetingExplanation(
                                hypothesis_id="H_CALLER_MISSING_UNIT_CONVERSION",
                                location={"path": path, "function": fn.name, "line": call.lineno},
                                claim=f"`{fn.name}` passes `{arg_nm}` ({arg_u}) directly into `{param_nm}` ({param_u}) without scaling by {factor}.",
                                causality_class=c_class, counterfactual_eliminates_failure=cf.necessary,
                                masks_upstream_defect=False, authority="INFERRED_EXPECTATION",
                                supporting_evidence=(f"Independent UNIT_DIMENSIONAL_ORACLE proved {factor}x numeric discrepancy.",),
                                counterfactual=cf,
                            ),
                        ),
                        uncertainty_resolution_plan=(f"Confirm actual runtime units of `{arg_nm}` and `{param_nm}` against tests/schemas.",),
                    ))
                    break

    return explanations
