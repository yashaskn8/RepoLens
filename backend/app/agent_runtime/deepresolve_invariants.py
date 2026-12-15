"""General mathematical & behavioral invariant discovery engine for unseen Python defects.

Derives defect proofs strictly from sound abstract domains (integer interval
satisfiability, propositional contradiction, control-flow reachability, and
mutable-default reaching definitions) without benchmark-specific rules, LLMs,
or execution of untrusted repository code.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from itertools import islice

from app.agent_runtime.deepresolve_contracts import (
    _MUTATING_METHODS,
    _expr_roots,
    _fn_local_bindings,
    _same_expr,
    _stmts_write_or_mutate,
)
from app.agent_runtime.deepresolve_numeric_witness import MAX_AST
from app.agent_runtime.deepresolve_output import _attested_module, _compiles

_MUTABLE_DEFAULT_NODES = (ast.List, ast.Dict, ast.Set)
_MUTATING_METHODS_EXT = _MUTATING_METHODS | {"add", "discard"}


@dataclass(frozen=True)
class InvariantFinding:
    code: str
    function: str
    line: int
    column: int
    condition: str
    dependency_lines: tuple[int, ...]
    certificate: dict


def _is_pure_expr(node: ast.AST) -> bool:
    """True iff node contains only pure value/variable/subscript/arithmetic/compare/bool ops (no calls or walrus)."""
    for child in ast.walk(node):
        if isinstance(child, (ast.Call, ast.NamedExpr, ast.Yield, ast.YieldFrom, ast.Await)):
            return False
    return True


def _int_const(node: ast.AST) -> int | None:
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return node.value
    if (isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub)
            and isinstance(node.operand, ast.Constant) and type(node.operand.value) is int):
        return -node.operand.value
    return None


def _flatten_conjuncts(node: ast.AST) -> list[ast.AST]:
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
        out: list[ast.AST] = []
        for v in node.values:
            out.extend(_flatten_conjuncts(v))
        return out
    return [node]


def _interval_contradiction(conjuncts: list[ast.AST]) -> tuple[str, str] | None:
    """Detect unsatisfiable conjunctions over a pure variable using exact integer interval + equality constraints.

    Returns (variable_key, explanation) when provably unsatisfiable over all real/integer values.
    """
    # Map expr_dump -> bounds: lo (inclusive), hi (inclusive), lo_strict, hi_strict, eqs, neqs
    bounds: dict[str, dict] = {}

    def _entry(key: str) -> dict:
        return bounds.setdefault(key, {
            "lo": None, "lo_strict": False,
            "hi": None, "hi_strict": False,
            "eqs": set(), "neqs": set(),
        })

    def _tighten_lo(b: dict, val: int, strict: bool) -> None:
        if b["lo"] is None or val > b["lo"] or (val == b["lo"] and strict and not b["lo_strict"]):
            b["lo"], b["lo_strict"] = val, strict

    def _tighten_hi(b: dict, val: int, strict: bool) -> None:
        if b["hi"] is None or val < b["hi"] or (val == b["hi"] and strict and not b["hi_strict"]):
            b["hi"], b["hi_strict"] = val, strict

    # 1. Propositional `P and not P` contradiction on pure expressions
    positives: list[ast.AST] = []
    negatives: list[ast.AST] = []
    for c in conjuncts:
        if not _is_pure_expr(c):
            continue
        if isinstance(c, ast.UnaryOp) and isinstance(c.op, ast.Not):
            negatives.append(c.operand)
        else:
            positives.append(c)
    for pos in positives:
        for neg in negatives:
            if _same_expr(pos, neg):
                return ast.dump(pos, include_attributes=False), "Conjunction requires both P and not P simultaneously."

    # 2. Numeric interval / equality unsatisfiability
    for c in conjuncts:
        if not (isinstance(c, ast.Compare) and _is_pure_expr(c) and len(c.ops) == 1 and len(c.comparators) == 1):
            continue
        op, lhs, rhs = c.ops[0], c.left, c.comparators[0]
        # Normalize so variable expression is on the left and int constant is on the right
        rval = _int_const(rhs)
        lval = _int_const(lhs)
        if rval is not None and isinstance(lhs, (ast.Name, ast.Attribute)):
            key = ast.dump(lhs, include_attributes=False)
            b = _entry(key)
            if isinstance(op, ast.Eq):
                b["eqs"].add(rval)
            elif isinstance(op, ast.NotEq):
                b["neqs"].add(rval)
            elif isinstance(op, ast.Lt):
                _tighten_hi(b, rval, True)
            elif isinstance(op, ast.LtE):
                _tighten_hi(b, rval, False)
            elif isinstance(op, ast.Gt):
                _tighten_lo(b, rval, True)
            elif isinstance(op, ast.GtE):
                _tighten_lo(b, rval, False)
        elif lval is not None and isinstance(rhs, (ast.Name, ast.Attribute)):
            key = ast.dump(rhs, include_attributes=False)
            b = _entry(key)
            if isinstance(op, ast.Eq):
                b["eqs"].add(lval)
            elif isinstance(op, ast.NotEq):
                b["neqs"].add(lval)
            elif isinstance(op, ast.Lt):  # lval < rhs => rhs > lval
                _tighten_lo(b, lval, True)
            elif isinstance(op, ast.LtE):  # lval <= rhs => rhs >= lval
                _tighten_lo(b, lval, False)
            elif isinstance(op, ast.Gt):  # lval > rhs => rhs < lval
                _tighten_hi(b, lval, True)
            elif isinstance(op, ast.GtE):  # lval >= rhs => rhs <= lval
                _tighten_hi(b, lval, False)

    for key, b in bounds.items():
        if len(b["eqs"]) > 1:
            vals = sorted(b["eqs"])
            return key, f"Conjunction requires equalities to distinct constants {vals[0]} and {vals[1]}."
        if b["eqs"] & b["neqs"]:
            v = next(iter(b["eqs"] & b["neqs"]))
            return key, f"Conjunction requires both == {v} and != {v}."
        if b["eqs"]:
            v = next(iter(b["eqs"]))
            if b["lo"] is not None and (v < b["lo"] or (v == b["lo"] and b["lo_strict"])):
                return key, f"Equality == {v} contradicts lower bound {'>' if b['lo_strict'] else '>='} {b['lo']}."
            if b["hi"] is not None and (v > b["hi"] or (v == b["hi"] and b["hi_strict"])):
                return key, f"Equality == {v} contradicts upper bound {'<' if b['hi_strict'] else '<='} {b['hi']}."
        if b["lo"] is not None and b["hi"] is not None:
            if b["lo"] > b["hi"] or (b["lo"] == b["hi"] and (b["lo_strict"] or b["hi_strict"])):
                return key, (
                    f"Empty interval: lower bound {'>' if b['lo_strict'] else '>='} {b['lo']} "
                    f"contradicts upper bound {'<' if b['hi_strict'] else '<='} {b['hi']}."
                )
    return None


def _contradictory_and_duplicate_branches(module: ast.Module, source, revision: str) -> list[InvariantFinding]:
    findings: list[InvariantFinding] = []

    def _scan_fn(fn: ast.FunctionDef) -> None:
        for node in ast.walk(fn):
            if not isinstance(node, ast.If):
                continue
            conjuncts = _flatten_conjuncts(node.test)
            contradiction = _interval_contradiction(conjuncts)
            if contradiction is not None:
                key, explanation = contradiction
                findings.append(InvariantFinding(
                    code="CONTRADICTORY_BRANCH_GUARD",
                    function=fn.name,
                    line=node.lineno,
                    column=node.col_offset,
                    condition=f"Branch guard at line {node.lineno} is mathematically unsatisfiable: {explanation}",
                    dependency_lines=(node.lineno,),
                    certificate={
                        "revision": revision, "path": source.path, "blob": source.blob, "sha256": source.sha256,
                        "function": fn.name, "line": node.lineno, "invariant": "INTERVAL_OR_PROPOSITIONAL_UNSAT",
                        "subject": key, "explanation": explanation,
                    },
                ))
            # Check duplicate pure elif chains: `if C: ... elif C: ...`
            seen_tests: list[tuple[ast.AST, int]] = []
            cur: ast.If | None = node
            # Only start at the head of an if/elif chain (skip nested orelse handled from head)
            if any(isinstance(parent, ast.If) and parent.orelse == [node] for parent in ast.walk(fn)):
                continue
            while cur is not None:
                if _is_pure_expr(cur.test):
                    for prev_test, prev_line in seen_tests:
                        if _same_expr(prev_test, cur.test):
                            findings.append(InvariantFinding(
                                code="DUPLICATE_BRANCH_CONDITION",
                                function=fn.name,
                                line=cur.lineno,
                                column=cur.col_offset,
                                condition=(
                                    f"elif guard at line {cur.lineno} repeats the pure condition already checked at "
                                    f"line {prev_line}; this branch is unreachable."
                                ),
                                dependency_lines=(prev_line,),
                                certificate={
                                    "revision": revision, "path": source.path, "blob": source.blob, "sha256": source.sha256,
                                    "function": fn.name, "line": cur.lineno, "prior_line": prev_line,
                                    "invariant": "DUPLICATE_PURE_GUARD",
                                },
                            ))
                            break
                    seen_tests.append((cur.test, cur.lineno))
                if len(cur.orelse) == 1 and isinstance(cur.orelse[0], ast.If):
                    cur = cur.orelse[0]
                else:
                    cur = None

    for node in ast.walk(module):
        if isinstance(node, ast.FunctionDef):
            _scan_fn(node)
    return findings


def _iter_unconditional_expr_nodes(node: ast.AST):
    """Yield AST nodes guaranteed to evaluate unconditionally within a single statement.

    Never descends into nested function/class/lambda definitions, comprehension loop
    bodies, conditional expression branches (`IfExp.body`/`orelse`), or short-circuited
    `BoolOp` operands beyond the first operand.
    """
    stack: list[ast.AST] = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        yield cur
        if isinstance(cur, ast.IfExp):
            stack.append(cur.test)
        elif isinstance(cur, ast.BoolOp):
            if cur.values:
                stack.append(cur.values[0])
        elif isinstance(cur, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            # Only the outermost generator's iterable is unconditionally evaluated;
            # the comprehension element/filters may execute 0 times.
            if cur.generators:
                stack.append(cur.generators[0].iter)
        else:
            stack.extend(ast.iter_child_nodes(cur))


def _unconditional_self_recursion(module: ast.Module, source, revision: str) -> list[InvariantFinding]:
    """Prove unconditional self-recursion when a top-level function calls itself on every path with no base return."""
    findings: list[InvariantFinding] = []
    for fn in (n for n in module.body if isinstance(n, ast.FunctionDef) and not n.decorator_list):
        if fn.name in _fn_local_bindings(fn):
            continue
        # Walk top-level statements before any conditional branching:
        # If an unconditional self-call executes before any Return/Raise/If/For/While/Try,
        # every invocation recurses infinitely until RecursionError!
        for stmt in fn.body:
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                continue
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                # Defining a nested function/class does not invoke its body.
                continue
            if isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith, ast.Match)):
                break
            self_calls = [
                c for c in _iter_unconditional_expr_nodes(stmt)
                if isinstance(c, ast.Call) and isinstance(c.func, ast.Name) and c.func.id == fn.name
            ]
            if self_calls:
                call = self_calls[0]
                findings.append(InvariantFinding(
                    code="UNCONDITIONAL_SELF_RECURSION",
                    function=fn.name,
                    line=call.lineno,
                    column=call.col_offset,
                    condition=(
                        f"Function '{fn.name}' unconditionally invokes itself at line {call.lineno} before any "
                        f"reachable base-case branch, causing deterministic RecursionError."
                    ),
                    dependency_lines=(fn.lineno,),
                    certificate={
                        "revision": revision, "path": source.path, "blob": source.blob, "sha256": source.sha256,
                        "function": fn.name, "line": call.lineno, "invariant": "NO_REACHABLE_BASE_CASE",
                    },
                ))
                break
            if isinstance(stmt, (ast.Return, ast.Raise)):
                break
    return findings


def _mutable_default_state_leaks(module: ast.Module, source, revision: str) -> list[InvariantFinding]:
    """Prove cross-call mutable default argument mutation when a mutable default is mutated before any rebinding."""
    findings: list[InvariantFinding] = []
    for fn in (n for n in ast.walk(module) if isinstance(n, ast.FunctionDef)):
        pos_args = (*fn.args.posonlyargs, *fn.args.args)
        defaults = fn.args.defaults
        mutable_params: dict[str, int] = {}
        for arg, default in zip(pos_args[len(pos_args) - len(defaults):], defaults):
            if isinstance(default, _MUTABLE_DEFAULT_NODES):
                mutable_params[arg.arg] = default.lineno
        for arg, default in zip(fn.args.kwonlyargs, fn.args.kw_defaults):
            if default is not None and isinstance(default, _MUTABLE_DEFAULT_NODES):
                mutable_params[arg.arg] = default.lineno
        if not mutable_params:
            continue

        # Sound reaching-definitions walk across top-level body:
        # Stop tracking a param as soon as it is rebound (`param = ...`).
        # Flag direct mutation (`param.append(...)` or `param[k] = v`) while still bound to the default object!
        live = dict(mutable_params)
        for stmt in fn.body:
            if not live:
                break
            # Check mutations first on the current statement
            for node in ast.walk(stmt):
                mutated_var: str | None = None
                if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and node.func.attr in _MUTATING_METHODS_EXT
                        and isinstance(node.func.value, ast.Name) and node.func.value.id in live):
                    mutated_var = node.func.value.id
                elif (isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del))
                        and isinstance(node.value, ast.Name) and node.value.id in live):
                    mutated_var = node.value.id
                if mutated_var is not None:
                    def_line = live.pop(mutated_var)
                    findings.append(InvariantFinding(
                        code="MUTABLE_DEFAULT_STATE_LEAK",
                        function=fn.name,
                        line=node.lineno,
                        column=node.col_offset,
                        condition=(
                            f"Parameter '{mutated_var}' has a mutable default literal at line {def_line} and is "
                            f"mutated in-place at line {node.lineno} without prior rebinding, leaking state across calls."
                        ),
                        dependency_lines=(def_line,),
                        certificate={
                            "revision": revision, "path": source.path, "blob": source.blob, "sha256": source.sha256,
                            "function": fn.name, "parameter": mutated_var, "default_line": def_line,
                            "mutation_line": node.lineno, "invariant": "MUTABLE_DEFAULT_ALIASING",
                        },
                    ))
            # Kill any param unconditionally rebound at top level (e.g. `items = list(items)` or `if items is None: ...`)
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                live.pop(stmt.targets[0].id, None)
            elif isinstance(stmt, ast.If) and _stmts_write_or_mutate([stmt], set(live)):
                # Conservatively stop tracking params conditionally rebound inside an if-block to avoid false positives.
                for p in list(live):
                    if any(isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and n.id == p for n in ast.walk(stmt)):
                        live.pop(p, None)
    return findings


def discover_invariant_defects(raw: bytes, source, revision: str) -> list[InvariantFinding]:
    """Run all general mathematical and behavioral invariant checks on a pinned Python module."""
    module = _attested_module(raw, source, revision)
    if module is None or not _compiles(module):
        return []
    if len(list(islice(ast.walk(module), MAX_AST * 6 + 1))) > MAX_AST * 6:
        return []
    findings: list[InvariantFinding] = []
    findings.extend(_contradictory_and_duplicate_branches(module, source, revision))
    findings.extend(_unconditional_self_recursion(module, source, revision))
    findings.extend(_mutable_default_state_leaks(module, source, revision))
    return findings
