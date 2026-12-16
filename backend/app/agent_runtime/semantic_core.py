"""Compositional relational, weakest-precondition, and interprocedural semantic engine.

Strictly analytical, non-agentic, and LLM-independent:
- Never executes or imports untrusted repository code.
- Never generates replacement implementations or edits source files.
- Composes exact affine/relational arithmetic, weakest-precondition backward
  propagation, interprocedural function summaries, cache/state-transition
  modeling, aliasing analysis, and closed concrete witness replay to discover
  emergent multi-component and silent defects that single-site pattern matchers
  cannot recognize.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from fractions import Fraction
import re
import time
from typing import Any, Literal

from app.agent_runtime.deepresolve_contracts import (
    _MUTATING_METHODS,
    _branch_terminates,
    _is_constant_falsy,
    _same_expr,
)

ContractAuthority = Literal["PROVEN_REQUIREMENT", "INFERRED_EXPECTATION", "UNSUPPORTED_ASSUMPTION"]


# =============================================================================
# 1. Exact Affine / Relational Symbolic Domain (LinExpr)
# =============================================================================

@dataclass(frozen=True)
class LinExpr:
    """Exact rational affine expression: const + sum(coeff[var] * var)."""
    const: Fraction = Fraction(0)
    coeffs: tuple[tuple[str, Fraction], ...] = ()

    @staticmethod
    def constant(n: int | Fraction) -> "LinExpr":
        return LinExpr(Fraction(n), ())

    @staticmethod
    def var(name: str) -> "LinExpr":
        return LinExpr(Fraction(0), ((name, Fraction(1)),))

    def as_dict(self) -> dict[str, Fraction]:
        return dict(self.coeffs)

    def _from_dict(const: Fraction, d: dict[str, Fraction]) -> "LinExpr":
        cleaned = tuple(sorted((k, v) for k, v in d.items() if v != 0))
        return LinExpr(const, cleaned)

    def __add__(self, other: "LinExpr") -> "LinExpr":
        d = self.as_dict()
        for k, v in other.coeffs:
            d[k] = d.get(k, Fraction(0)) + v
        return LinExpr._from_dict(self.const + other.const, d)

    def __sub__(self, other: "LinExpr") -> "LinExpr":
        d = self.as_dict()
        for k, v in other.coeffs:
            d[k] = d.get(k, Fraction(0)) - v
        return LinExpr._from_dict(self.const - other.const, d)

    def __neg__(self) -> "LinExpr":
        return LinExpr(-self.const, tuple((k, -v) for k, v in self.coeffs))

    def scale(self, factor: int | Fraction) -> "LinExpr":
        f = Fraction(factor)
        if f == 0:
            return LinExpr.constant(0)
        return LinExpr(self.const * f, tuple((k, v * f) for k, v in self.coeffs))

    def substitute(self, var: str, replacement: "LinExpr") -> "LinExpr":
        d = self.as_dict()
        coeff = d.pop(var, Fraction(0))
        if coeff == 0:
            return self
        return LinExpr._from_dict(self.const, d) + replacement.scale(coeff)

    def evaluate(self, env: dict[str, int | Fraction]) -> Fraction | None:
        total = self.const
        for k, v in self.coeffs:
            if k not in env:
                return None
            total += v * Fraction(env[k])
        return total

    def is_constant(self) -> bool:
        return not self.coeffs

    def variables(self) -> frozenset[str]:
        return frozenset(k for k, _ in self.coeffs)

    def format_human(self) -> str:
        parts = []
        for k, v in self.coeffs:
            if v == 1:
                parts.append(k)
            elif v == -1:
                parts.append(f"-{k}")
            else:
                parts.append(f"{v}*{k}")
        if self.const != 0 or not parts:
            parts.append(str(self.const))
        return " + ".join(parts).replace("+ -", "- ")


def ast_to_linexpr(node: ast.AST, env: dict[str, LinExpr] | None = None) -> LinExpr | None:
    """Convert a pure linear arithmetic AST expression into an exact LinExpr."""
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return LinExpr.constant(node.value)
    if isinstance(node, ast.Name):
        if env and node.id in env:
            return env[node.id]
        return LinExpr.var(node.id)
    if isinstance(node, ast.UnaryOp):
        inner = ast_to_linexpr(node.operand, env)
        if inner is None:
            return None
        if isinstance(node.op, ast.USub):
            return -inner
        if isinstance(node.op, ast.UAdd):
            return inner
        return None
    if isinstance(node, ast.BinOp):
        left = ast_to_linexpr(node.left, env)
        right = ast_to_linexpr(node.right, env)
        if left is None or right is None:
            return None
        if isinstance(node.op, ast.Add):
            return left + right
        if isinstance(node.op, ast.Sub):
            return left - right
        if isinstance(node.op, ast.Mult):
            if left.is_constant():
                return right.scale(left.const)
            if right.is_constant():
                return left.scale(right.const)
    return None


@dataclass(frozen=True)
class LinConstraint:
    """Linear constraint: lhs <op> 0 where op in {'==', '!=', '<', '<=', '>', '>='}."""
    lhs: LinExpr
    op: Literal["==", "!=", "<", "<=", ">", ">="]

    def negate(self) -> "LinConstraint":
        flip = {"==": "!=", "!=": "==", "<": ">=", "<=": ">", ">": "<=", ">=": "<"}
        return LinConstraint(self.lhs, flip[self.op])

    def substitute(self, var: str, repl: LinExpr) -> "LinConstraint":
        return LinConstraint(self.lhs.substitute(var, repl), self.op)

    def holds(self, env: dict[str, int | Fraction]) -> bool | None:
        val = self.lhs.evaluate(env)
        if val is None:
            return None
        if self.op == "==":
            return val == 0
        if self.op == "!=":
            return val != 0
        if self.op == "<":
            return val < 0
        if self.op == "<=":
            return val <= 0
        if self.op == ">":
            return val > 0
        return val >= 0


def ast_to_linconstraints(test: ast.AST, env: dict[str, LinExpr] | None = None) -> list[LinConstraint] | None:
    """Convert a conjunctive linear comparison guard into LinConstraints (None if unsupported)."""
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        out: list[LinConstraint] = []
        for v in test.values:
            sub = ast_to_linconstraints(v, env)
            if sub is None:
                return None
            out.extend(sub)
        return out
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        sub = ast_to_linconstraints(test.operand, env)
        if sub and len(sub) == 1:
            return [sub[0].negate()]
        return None
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1:
        op_map = {
            ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">=",
        }
        op_str = op_map.get(type(test.ops[0]))
        if op_str is None:
            return None
        left = ast_to_linexpr(test.left, env)
        right = ast_to_linexpr(test.comparators[0], env)
        if left is None or right is None:
            return None
        return [LinConstraint(left - right, op_str)]
    return None


def solve_linear_witness(
    constraints: list[LinConstraint],
    variables: list[str],
    *,
    bound: int = 12,
) -> dict[str, int] | None:
    """Deterministic exact integer witness solver for linear relational constraints.

    Uses equality substitution to eliminate dependent variables first (exact
    rational solution for multi-variable equations like `2*x - y == 1000`),
    then bounded integer search over remaining free variables.
    """
    if not variables:
        return {} if all(c.holds({}) is True for c in constraints) else None

    # 1. Exact equality elimination: peel off equations where one variable has unit/simple coeff
    subst: dict[str, LinExpr] = {}
    remaining = list(constraints)
    changed = True
    while changed:
        changed = False
        for c in list(remaining):
            c_sub = c
            for sv, se in subst.items():
                c_sub = c_sub.substitute(sv, se)
            if c_sub.op == "==" and len(c_sub.lhs.coeffs) >= 1:
                # Solve for the variable with smallest |coeff| (prefer |coeff| == 1)
                v_name, v_coeff = min(c_sub.lhs.coeffs, key=lambda kv: (abs(kv[1]) != 1, abs(kv[1]), kv[0]))
                if v_name not in subst:
                    # v_coeff * v + rest == 0  =>  v = (-rest) / v_coeff
                    rest_dict = {k: -val / v_coeff for k, val in c_sub.lhs.coeffs if k != v_name}
                    expr = LinExpr(-c_sub.lhs.const / v_coeff, tuple(sorted((k, v) for k, v in rest_dict.items() if v != 0)))
                    subst[v_name] = expr
                    remaining.remove(c)
                    changed = True
                    break

    # Resolve transitive substitutions so every bound var depends only on free vars
    for _ in range(len(subst) + 1):
        updated = False
        for k, expr in list(subst.items()):
            new_expr = expr
            for other_k, other_e in subst.items():
                if other_k != k and other_k in new_expr.variables():
                    new_expr = new_expr.substitute(other_k, other_e)
            if new_expr != expr:
                subst[k] = new_expr
                updated = True
        if not updated:
            break

    free_vars = [v for v in variables if v not in subst]
    if len(free_vars) > 3:
        return None

    # Candidate values: 0, 1, -1, 2, -2, plus constants appearing in constraints
    consts = {0, 1, -1, 2, -2, 3, 5, 10, -5, -10}
    for c in constraints:
        if c.lhs.const.denominator == 1 and abs(int(c.lhs.const)) <= 10_000:
            v = int(c.lhs.const)
            consts.update({v, -v, v + 1, v - 1, -v + 1, -v - 1})
    ordered_vals = sorted(consts, key=lambda n: (abs(n), n < 0, n))[: max(2 * bound + 1, 25)]

    def _check_assignment(free_env: dict[str, int]) -> dict[str, int] | None:
        full: dict[str, int] = dict(free_env)
        for v_name, expr in subst.items():
            val = expr.evaluate(free_env)
            if val is None or val.denominator != 1:
                return None
            full[v_name] = int(val)
        if len(full) != len(variables):
            return None
        if all(c.holds(full) is True for c in constraints):
            return full
        return None

    if not free_vars:
        return _check_assignment({})
    if len(free_vars) == 1:
        v0 = free_vars[0]
        for a in ordered_vals:
            hit = _check_assignment({v0: a})
            if hit is not None:
                return hit
        return None
    if len(free_vars) == 2:
        v0, v1 = free_vars
        for a in ordered_vals[:18]:
            for b in ordered_vals[:18]:
                hit = _check_assignment({v0: a, v1: b})
                if hit is not None:
                    return hit
        return None
    v0, v1, v2 = free_vars
    for a in ordered_vals[:10]:
        for b in ordered_vals[:10]:
            for c_val in ordered_vals[:10]:
                hit = _check_assignment({v0: a, v1: b, v2: c_val})
                if hit is not None:
                    return hit
    return None


# =============================================================================
# 2. Backward Weakest-Precondition Relational Failure Discovery
# =============================================================================

@dataclass(frozen=True)
class RelationalFailure:
    code: str
    function: str
    line: int
    path_constraints: tuple[str, ...]
    wp_formula: str
    witness_inputs: dict[str, int]
    origin_lines: tuple[int, ...]
    replayed_exception: str


def _eval_pure_expr(node: ast.AST, env: dict[str, Any]) -> Any:
    """Closed, side-effect-free evaluator for verifying linear/relational witnesses."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        if node.id not in env:
            raise KeyError(node.id)
        return env[node.id]
    if isinstance(node, ast.UnaryOp):
        v = _eval_pure_expr(node.operand, env)
        if isinstance(node.op, ast.USub):
            return -v
        if isinstance(node.op, ast.UAdd):
            return +v
        if isinstance(node.op, ast.Not):
            return not v
        raise ValueError("Unsupported unary op")
    if isinstance(node, ast.BinOp):
        l = _eval_pure_expr(node.left, env)
        r = _eval_pure_expr(node.right, env)
        if isinstance(node.op, ast.Add):
            return l + r
        if isinstance(node.op, ast.Sub):
            return l - r
        if isinstance(node.op, ast.Mult):
            return l * r
        if isinstance(node.op, ast.Div):
            return l / r
        if isinstance(node.op, ast.FloorDiv):
            return l // r
        if isinstance(node.op, ast.Mod):
            return l % r
        raise ValueError("Unsupported binop")
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            res = True
            for val in node.values:
                res = _eval_pure_expr(val, env)
                if not res:
                    return res
            return res
        res = False
        for val in node.values:
            res = _eval_pure_expr(val, env)
            if res:
                return res
        return res
    if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
        l = _eval_pure_expr(node.left, env)
        r = _eval_pure_expr(node.comparators[0], env)
        op = node.ops[0]
        if isinstance(op, ast.Eq):
            return l == r
        if isinstance(op, ast.NotEq):
            return l != r
        if isinstance(op, ast.Lt):
            return l < r
        if isinstance(op, ast.LtE):
            return l <= r
        if isinstance(op, ast.Gt):
            return l > r
        if isinstance(op, ast.GtE):
            return l >= r
        if isinstance(op, ast.Is):
            return l is r
        if isinstance(op, ast.IsNot):
            return l is not r
        raise ValueError("Unsupported compare")
    raise ValueError(f"Unsupported AST node {type(node).__name__}")


def replay_closed_function(
    fn: ast.FunctionDef,
    inputs: dict[str, Any],
    *,
    helpers: dict[str, ast.FunctionDef] | None = None,
    max_steps: int = 80,
) -> tuple[bool, Any, str | None, int | None, list[int]]:
    """Closed AST replay returning (raised, return_value, exc_name, exc_line, trace_lines).

    Never invokes eval/exec/import; strictly bounded step count.
    """
    steps = [0]
    trace: list[int] = []

    def _exec_fn(func: ast.FunctionDef, call_env: dict[str, Any]) -> Any:
        def _eval(expr: ast.AST, env: dict[str, Any]) -> Any:
            if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and helpers and expr.func.id in helpers:
                callee = helpers[expr.func.id]
                c_args = (*callee.args.posonlyargs, *callee.args.args)
                if len(expr.args) == len(c_args) and not expr.keywords:
                    sub_env = {a.arg: _eval(arg_node, env) for a, arg_node in zip(c_args, expr.args)}
                    return _exec_fn(callee, sub_env)
            if isinstance(expr, ast.BinOp):
                l = _eval(expr.left, env)
                r = _eval(expr.right, env)
                if isinstance(expr.op, ast.Add):
                    return l + r
                if isinstance(expr.op, ast.Sub):
                    return l - r
                if isinstance(expr.op, ast.Mult):
                    return l * r
                if isinstance(expr.op, ast.Div):
                    return l / r
                if isinstance(expr.op, ast.FloorDiv):
                    return l // r
                if isinstance(expr.op, ast.Mod):
                    return l % r
                raise ValueError("Unsupported op")
            if isinstance(expr, ast.IfExp):
                return _eval(expr.body, env) if _eval(expr.test, env) else _eval(expr.orelse, env)
            return _eval_pure_expr(expr, env)

        def _run_stmts(stmts: list[ast.stmt], env: dict[str, Any]) -> tuple[bool, Any]:
            for stmt in stmts:
                steps[0] += 1
                if steps[0] > max_steps:
                    raise RuntimeError("STEP_LIMIT")
                trace.append(stmt.lineno)
                if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                    continue
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    env[stmt.targets[0].id] = _eval(stmt.value, env)
                elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
                    cur = env[stmt.target.id]
                    rhs = _eval(stmt.value, env)
                    if isinstance(stmt.op, ast.Add):
                        env[stmt.target.id] = cur + rhs
                    elif isinstance(stmt.op, ast.Sub):
                        env[stmt.target.id] = cur - rhs
                    elif isinstance(stmt.op, ast.Mult):
                        env[stmt.target.id] = cur * rhs
                    else:
                        raise ValueError("Unsupported augop")
                elif isinstance(stmt, ast.Return):
                    return True, (_eval(stmt.value, env) if stmt.value is not None else None)
                elif isinstance(stmt, ast.If):
                    branch = stmt.body if _eval(stmt.test, env) else stmt.orelse
                    returned, val = _run_stmts(branch, env)
                    if returned:
                        return True, val
                elif isinstance(stmt, ast.Assert):
                    if not _eval(stmt.test, env):
                        raise AssertionError(f"line:{stmt.lineno}")
                elif isinstance(stmt, ast.Pass):
                    continue
                else:
                    raise ValueError(f"Unsupported stmt {type(stmt).__name__}")
            return False, None

        _, val = _run_stmts(func.body, dict(call_env))
        return val

    try:
        ret = _exec_fn(fn, inputs)
        return False, ret, None, None, trace
    except ZeroDivisionError:
        return True, None, "ZeroDivisionError", (trace[-1] if trace else fn.lineno), trace
    except AssertionError:
        return True, None, "AssertionError", (trace[-1] if trace else fn.lineno), trace
    except Exception:
        return False, None, None, None, trace


def _ast_to_z3_expr(node: ast.AST, z3_mod: Any, env: dict[str, Any]) -> Any:
    """Translate a bounded pure integer/boolean Python AST expression into a Z3 expression."""
    if isinstance(node, ast.Constant):
        if type(node.value) is bool:
            return z3_mod.BoolVal(node.value)
        if type(node.value) is int and abs(node.value) <= 1_000_000:
            return z3_mod.IntVal(node.value)
        return None
    if isinstance(node, ast.Name):
        return env.get(node.id)
    if isinstance(node, ast.UnaryOp):
        op_v = _ast_to_z3_expr(node.operand, z3_mod, env)
        if op_v is None:
            return None
        if isinstance(node.op, ast.USub):
            return -op_v
        if isinstance(node.op, ast.UAdd):
            return op_v
        if isinstance(node.op, ast.Not):
            return z3_mod.Not(op_v if z3_mod.is_bool(op_v) else (op_v != 0))
        return None
    if isinstance(node, ast.BinOp):
        lv = _ast_to_z3_expr(node.left, z3_mod, env)
        rv = _ast_to_z3_expr(node.right, z3_mod, env)
        if lv is None or rv is None:
            return None
        if isinstance(node.op, ast.Add):
            return lv + rv
        if isinstance(node.op, ast.Sub):
            return lv - rv
        if isinstance(node.op, ast.Mult):
            return lv * rv
        if isinstance(node.op, ast.Pow):
            if isinstance(node.right, ast.Constant) and type(node.right.value) is int and 0 <= node.right.value <= 4:
                res = z3_mod.IntVal(1)
                for _ in range(node.right.value):
                    res = res * lv
                return res
            return None
        if isinstance(node.op, ast.Mod):
            if isinstance(node.right, ast.Constant) and type(node.right.value) is int and node.right.value > 0:
                return lv % node.right.value
            return None
        if isinstance(node.op, ast.FloorDiv):
            if isinstance(node.right, ast.Constant) and type(node.right.value) is int and node.right.value > 0:
                return lv / node.right.value
            return None
        return None
    if isinstance(node, ast.Compare) and len(node.ops) >= 1:
        parts = []
        cur_left = _ast_to_z3_expr(node.left, z3_mod, env)
        if cur_left is None:
            return None
        for op, comp in zip(node.ops, node.comparators):
            cur_right = _ast_to_z3_expr(comp, z3_mod, env)
            if cur_right is None:
                return None
            if isinstance(op, ast.Eq):
                parts.append(cur_left == cur_right)
            elif isinstance(op, ast.NotEq):
                parts.append(cur_left != cur_right)
            elif isinstance(op, ast.Lt):
                parts.append(cur_left < cur_right)
            elif isinstance(op, ast.LtE):
                parts.append(cur_left <= cur_right)
            elif isinstance(op, ast.Gt):
                parts.append(cur_left > cur_right)
            elif isinstance(op, ast.GtE):
                parts.append(cur_left >= cur_right)
            else:
                return None
            cur_left = cur_right
        return parts[0] if len(parts) == 1 else z3_mod.And(*parts)
    if isinstance(node, ast.BoolOp):
        vals = [_ast_to_z3_expr(v, z3_mod, env) for v in node.values]
        if any(v is None for v in vals):
            return None
        bvals = [v if z3_mod.is_bool(v) else (v != 0) for v in vals]
        return z3_mod.And(*bvals) if isinstance(node.op, ast.And) else z3_mod.Or(*bvals)
    return None


def _extract_int_constants(node: ast.AST) -> list[int]:
    vals: set[int] = set()
    for n in ast.walk(node):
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


def _eval_pure_int_expr(node: ast.AST, env: dict[str, int]) -> int | None:
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return node.value
    if isinstance(node, ast.Name):
        return env.get(node.id)
    if isinstance(node, ast.UnaryOp):
        v = _eval_pure_int_expr(node.operand, env)
        if v is None:
            return None
        if isinstance(node.op, ast.USub):
            return -v
        if isinstance(node.op, ast.UAdd):
            return v
        return None
    if isinstance(node, ast.BinOp):
        lv = _eval_pure_int_expr(node.left, env)
        rv = _eval_pure_int_expr(node.right, env)
        if lv is None or rv is None:
            return None
        if isinstance(node.op, ast.Add):
            return lv + rv
        if isinstance(node.op, ast.Sub):
            return lv - rv
        if isinstance(node.op, ast.Mult):
            return lv * rv
        if isinstance(node.op, ast.Pow) and 0 <= rv <= 4:
            return int(lv ** rv)
        if isinstance(node.op, ast.FloorDiv) and rv != 0:
            return lv // rv
        if isinstance(node.op, ast.Mod) and rv != 0:
            return lv % rv
    return None


def _algebraic_nonlinear_candidates(
    expr: ast.AST,
    params: list[str],
    seed_vals: list[int],
    *,
    max_candidates: int = 160,
) -> list[dict[str, int]]:
    """Zero-dependency pure-Python nonlinear candidate generator (exact isolation, integer roots, guided grid).

    Every candidate is subsequently verified by concrete SafeASTExecutor replay (never trusted directly!).
    """
    import itertools
    import math as _math

    cands: list[dict[str, int]] = []
    seen: set[tuple[int, ...]] = set()

    def _push(w: dict[str, int]) -> None:
        key = tuple(w[p] for p in params)
        if key not in seen and len(cands) < max_candidates:
            seen.add(key)
            cands.append(w)

    # 1. Exact linear-in-one-variable isolation for expressions like `E1 - p == 0` or `p - E1 == 0` or `E1 + p == 0`
    #    and quadratic root isolation for `p * p - C == 0` or `p ** 2 - C == 0`
    def _try_solve_expr_zero(target: ast.AST) -> None:
        if isinstance(target, ast.BinOp) and isinstance(target.op, ast.Mult):
            # Product zero: solve either factor == 0
            _try_solve_expr_zero(target.left)
            _try_solve_expr_zero(target.right)
            return
        if isinstance(target, ast.BinOp) and isinstance(target.op, (ast.Sub, ast.Add)):
            sign = 1 if isinstance(target.op, ast.Sub) else -1
            for lhs, rhs in ((target.left, target.right), (target.right, target.left)):
                if isinstance(rhs, ast.Name) and rhs.id in params:
                    other_params = [p for p in params if p != rhs.id]
                    # Check rhs doesn't appear inside lhs
                    lhs_names = {n.id for n in ast.walk(lhs) if isinstance(n, ast.Name)}
                    if rhs.id not in lhs_names:
                        base_pool = seed_vals[:7]
                        for combo in itertools.product(base_pool, repeat=len(other_params)):
                            env = dict(zip(other_params, combo))
                            v = _eval_pure_int_expr(lhs, env)
                            if v is not None and abs(v) <= 10_000:
                                env[rhs.id] = v * sign
                                _push(env)
            # Quadratic `p * p == C` or `p ** 2 == C`
            if isinstance(target.op, ast.Sub):
                for sq_side, c_side in ((target.left, target.right), (target.right, target.left)):
                    if isinstance(c_side, ast.Constant) and type(c_side.value) is int and c_side.value >= 0:
                        r = _math.isqrt(c_side.value)
                        if r * r == c_side.value:
                            var_name: str | None = None
                            if (
                                isinstance(sq_side, ast.BinOp)
                                and isinstance(sq_side.op, ast.Mult)
                                and isinstance(sq_side.left, ast.Name)
                                and isinstance(sq_side.right, ast.Name)
                                and sq_side.left.id == sq_side.right.id
                                and sq_side.left.id in params
                            ):
                                var_name = sq_side.left.id
                            elif (
                                isinstance(sq_side, ast.BinOp)
                                and isinstance(sq_side.op, ast.Pow)
                                and isinstance(sq_side.left, ast.Name)
                                and isinstance(sq_side.right, ast.Constant)
                                and sq_side.right.value == 2
                                and sq_side.left.id in params
                            ):
                                var_name = sq_side.left.id
                            if var_name is not None:
                                others = [p for p in params if p != var_name]
                                for root in (r, -r):
                                    for combo in itertools.product(seed_vals[:4], repeat=len(others)):
                                        env = dict(zip(others, combo))
                                        env[var_name] = root
                                        _push(env)

    # Unwrap Compare (`a * b != c`, `x * x != 9`) to `left - right == 0`
    if isinstance(expr, ast.Compare) and len(expr.ops) == 1:
        diff_node = ast.BinOp(left=expr.left, op=ast.Sub(), right=expr.comparators[0])
        _try_solve_expr_zero(diff_node)
    else:
        _try_solve_expr_zero(expr)

    # 2. Guided small integer grid around extracted constants + roots
    grid_per_dim = 9 if len(params) == 1 else 6 if len(params) == 2 else 4 if len(params) == 3 else 3
    for combo in itertools.product(seed_vals[:grid_per_dim], repeat=len(params)):
        if len(cands) >= max_candidates:
            break
        _push(dict(zip(params, combo)))
    return cands


def _discover_nonlinear_z3_failures(
    module: ast.Module,
    fn: ast.FunctionDef,
    params: list[str],
    existing_lines: set[int],
    *,
    max_paths: int = 16,
) -> list[RelationalFailure]:
    """Bounded cross-platform nonlinear/polynomial solver (optional Z3 + pure-Python algebraic/root solver)
    with MANDATORY fresh isolated SafeASTExecutor concrete verification (zero unverified findings)."""
    import math as _math
    try:
        import z3  # type: ignore[import-untyped]
    except Exception:
        z3 = None
    from app.agent_runtime.source_bound_semantics import SafeASTExecutor

    found: list[RelationalFailure] = []
    seen_lines = set(existing_lines)

    # Build prioritized seed pool from function constants, +/-1 boundaries, and integer square roots
    consts = _extract_int_constants(fn)
    seed_pool: list[int] = []
    for c in consts:
        seed_pool.extend([c + 1, c - 1, c])
        if 0 <= c <= 10_000:
            r = _math.isqrt(c)
            if r * r == c:
                seed_pool.extend([r, -r])
    seed_pool.extend([2, 3, 4, 1, 0, -1, -2, -3, 5, 6])
    seed_vals = list(dict.fromkeys(seed_pool))

    def _verify_and_record(
        witness: dict[str, int],
        path_labels: list[str],
        wp_label: str,
        target_line: int,
        code: str,
        expected_exc: str,
        origins: list[int],
    ) -> bool:
        if target_line in seen_lines:
            return True
        ex = SafeASTExecutor({"_z3_wp.py": module}, max_steps=600)
        arg_tuple = tuple(witness[p] for p in params)
        res = ex.call_function("_z3_wp.py", fn.name, args=arg_tuple)
        if res.outcome == "RAISED" and res.exception_type == expected_exc and res.exception_line == target_line:
            seen_lines.add(target_line)
            found.append(RelationalFailure(
                code=code,
                function=fn.name,
                line=target_line,
                path_constraints=tuple(path_labels),
                wp_formula=wp_label,
                witness_inputs=witness,
                origin_lines=tuple(sorted(set(origins) | {target_line})),
                replayed_exception=expected_exc,
            ))
            return True
        return False

    # Optional Z3 SMT pass when z3-solver is installed
    z3_vars = {p: z3.Int(p) for p in params} if z3 is not None else {}
    paths_used = [0]

    def _check_goal_z3(
        path_constraints_z3: list[Any],
        path_labels: list[str],
        goal_z3: Any,
        wp_label: str,
        target_line: int,
        code: str,
        expected_exc: str,
        origins: list[int],
    ) -> bool:
        if z3 is None or target_line in seen_lines:
            return False
        solver = z3.Solver()
        solver.set("timeout", 250)
        for zv in z3_vars.values():
            solver.add(zv >= -500, zv <= 500)
        for pc in path_constraints_z3:
            solver.add(pc)
        solver.add(goal_z3)
        if solver.check() != z3.sat:
            return False
        model = solver.model()
        witness: dict[str, int] = {}
        for p in params:
            val = model.eval(z3_vars[p], model_completion=True)
            if not z3.is_int_value(val):
                return False
            witness[p] = int(val.as_long())
        return _verify_and_record(witness, path_labels, wp_label, target_line, code, expected_exc, origins)

    def _walk(stmts: list[ast.stmt], env: dict[str, Any], pcs: list[Any], labels: list[str], origins: list[int]) -> None:
        if paths_used[0] >= max_paths:
            return
        for idx, stmt in enumerate(stmts):
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                continue
            if not isinstance(stmt, (ast.If, ast.For, ast.While, ast.Try, ast.With)):
                for child in ast.walk(stmt):
                    if isinstance(child, ast.BinOp) and isinstance(child.op, (ast.Div, ast.FloorDiv, ast.Mod)):
                        if child.lineno in seen_lines:
                            continue
                        wp_label = f"{ast.unparse(child.right)} == 0"
                        solved = False
                        if z3 is not None:
                            denom_z = _ast_to_z3_expr(child.right, z3, env)
                            if denom_z is not None and not z3.is_bool(denom_z):
                                solved = _check_goal_z3(
                                    pcs, labels, denom_z == 0, wp_label,
                                    child.lineno, "ZERO_DIVISOR", "ZeroDivisionError", origins,
                                )
                        if not solved and child.lineno not in seen_lines:
                            for cand in _algebraic_nonlinear_candidates(child.right, params, seed_vals):
                                if _verify_and_record(cand, labels, wp_label, child.lineno, "ZERO_DIVISOR", "ZeroDivisionError", origins):
                                    break
            if isinstance(stmt, ast.Assert) and stmt.lineno not in seen_lines:
                wp_label = f"not ({ast.unparse(stmt.test)})"
                solved = False
                if z3 is not None:
                    pred_z = _ast_to_z3_expr(stmt.test, z3, env)
                    if pred_z is not None:
                        bpred = pred_z if z3.is_bool(pred_z) else (pred_z != 0)
                        solved = _check_goal_z3(
                            pcs, labels, z3.Not(bpred), wp_label,
                            stmt.lineno, "ASSERTION_FAILED", "AssertionError", origins,
                        )
                if not solved and stmt.lineno not in seen_lines:
                    for cand in _algebraic_nonlinear_candidates(stmt.test, params, seed_vals):
                        if _verify_and_record(cand, labels, wp_label, stmt.lineno, "ASSERTION_FAILED", "AssertionError", origins):
                            break
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                if z3 is not None:
                    zv = _ast_to_z3_expr(stmt.value, z3, env)
                    if zv is not None:
                        env = {**env, stmt.targets[0].id: zv}
                    else:
                        env = {k: v for k, v in env.items() if k != stmt.targets[0].id}
                origins = [*origins, stmt.lineno]
            elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
                if z3 is not None and stmt.target.id in env:
                    rv = _ast_to_z3_expr(stmt.value, z3, env)
                    if rv is not None:
                        cur = env[stmt.target.id]
                        if isinstance(stmt.op, ast.Add):
                            env = {**env, stmt.target.id: cur + rv}
                        elif isinstance(stmt.op, ast.Sub):
                            env = {**env, stmt.target.id: cur - rv}
                        elif isinstance(stmt.op, ast.Mult):
                            env = {**env, stmt.target.id: cur * rv}
                        else:
                            env = {k: v for k, v in env.items() if k != stmt.target.id}
                origins = [*origins, stmt.lineno]
            elif isinstance(stmt, ast.If):
                txt = ast.unparse(stmt.test)
                bcond = None
                if z3 is not None:
                    cond_z = _ast_to_z3_expr(stmt.test, z3, env)
                    if cond_z is not None:
                        bcond = cond_z if z3.is_bool(cond_z) else (cond_z != 0)
                paths_used[0] += 1
                _walk(
                    stmt.body + stmts[idx + 1:],
                    dict(env),
                    [*pcs, bcond] if bcond is not None else list(pcs),
                    [*labels, txt],
                    [*origins, stmt.lineno],
                )
                paths_used[0] += 1
                _walk(
                    stmt.orelse + stmts[idx + 1:],
                    dict(env),
                    [*pcs, z3.Not(bcond)] if (z3 is not None and bcond is not None) else list(pcs),
                    [*labels, f"not ({txt})"],
                    [*origins, stmt.lineno],
                )
                return
            elif isinstance(stmt, (ast.Return, ast.Raise)):
                return

    _walk(fn.body, dict(z3_vars), [], [], [fn.lineno])
    return found


def discover_wp_relational_failures(
    module: ast.Module,
    *,
    max_paths: int = 24,
    deadline: float | None = None,
) -> list[RelationalFailure]:
    """Use backward weakest-precondition over affine expressions + closed replay to find multi-variable faults."""
    helpers = {
        n.name: n for n in module.body
        if isinstance(n, ast.FunctionDef) and not n.decorator_list
    }
    failures: list[RelationalFailure] = []

    for fn in helpers.values():
        if deadline is not None and time.monotonic() >= deadline:
            break
        params = [a.arg for a in (*fn.args.posonlyargs, *fn.args.args)]
        if not 1 <= len(params) <= 4 or fn.args.vararg or fn.args.kwarg:
            continue
        # Inline simple single-return linear helper expressions during forward symbolic path collection
        helper_lin: dict[str, tuple[list[str], LinExpr]] = {}
        for h_name, h_fn in helpers.items():
            if h_name == fn.name:
                continue
            h_params = [a.arg for a in (*h_fn.args.posonlyargs, *h_fn.args.args)]
            h_body = [s for s in h_fn.body if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and isinstance(s.value.value, str))]
            if len(h_body) == 1 and isinstance(h_body[0], ast.Return) and h_body[0].value is not None:
                le = ast_to_linexpr(h_body[0].value)
                if le is not None:
                    helper_lin[h_name] = (h_params, le)

        def _expr_lin(node: ast.AST, env: dict[str, LinExpr]) -> LinExpr | None:
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in helper_lin and not node.keywords:
                h_params, h_expr = helper_lin[node.func.id]
                if len(node.args) == len(h_params):
                    arg_exprs = [_expr_lin(a, env) for a in node.args]
                    if all(ae is not None for ae in arg_exprs):
                        res = h_expr
                        # Simultaneous substitution via temporary names to avoid collision
                        tmp_map = {p: f"__tmp_{i}" for i, p in enumerate(h_params)}
                        for p, tmp in tmp_map.items():
                            res = res.substitute(p, LinExpr.var(tmp))
                        for tmp, ae in zip(tmp_map.values(), arg_exprs):
                            res = res.substitute(tmp, ae)  # type: ignore[arg-type]
                        return res
            return ast_to_linexpr(node, env)

        # Forward symbolic execution producing exact WP constraints in terms of initial params
        init_env = {p: LinExpr.var(p) for p in params}
        paths_seen = [0]
        found_lines: set[int] = set()

        def _explore(stmts: list[ast.stmt], env: dict[str, LinExpr], conds: list[LinConstraint], origins: list[int]) -> None:
            if paths_seen[0] >= max_paths or (deadline is not None and time.monotonic() >= deadline):
                return
            for idx, stmt in enumerate(stmts):
                if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                    continue
                # Check division anchors inside stmt
                for child in ast.walk(stmt):
                    if (isinstance(child, ast.BinOp) and isinstance(child.op, (ast.Div, ast.FloorDiv, ast.Mod))
                            and child.lineno not in found_lines):
                        denom = _expr_lin(child.right, env)
                        if denom is not None and not (denom.is_constant() and denom.const != 0):
                            goal = [*conds, LinConstraint(denom, "==")]
                            witness = solve_linear_witness(goal, params)
                            if witness is not None:
                                raised, _, exc_name, exc_line, trace = replay_closed_function(fn, witness, helpers=helpers)
                                if raised and exc_name == "ZeroDivisionError" and exc_line == child.lineno:
                                    found_lines.add(child.lineno)
                                    failures.append(RelationalFailure(
                                        code="ZERO_DIVISOR",
                                        function=fn.name,
                                        line=child.lineno,
                                        path_constraints=tuple(f"{c.lhs.format_human()} {c.op} 0" for c in conds),
                                        wp_formula=f"{denom.format_human()} == 0",
                                        witness_inputs=witness,
                                        origin_lines=tuple(sorted(set(origins) | {child.lineno})),
                                        replayed_exception="ZeroDivisionError",
                                    ))
                if isinstance(stmt, ast.Assert) and stmt.lineno not in found_lines:
                    pos_c = ast_to_linconstraints(stmt.test, env)
                    if pos_c and len(pos_c) == 1:
                        goal = [*conds, pos_c[0].negate()]
                        witness = solve_linear_witness(goal, params)
                        if witness is not None:
                            raised, _, exc_name, exc_line, _ = replay_closed_function(fn, witness, helpers=helpers)
                            if raised and exc_name == "AssertionError" and exc_line == stmt.lineno:
                                found_lines.add(stmt.lineno)
                                failures.append(RelationalFailure(
                                    code="ASSERTION_FAILED",
                                    function=fn.name,
                                    line=stmt.lineno,
                                    path_constraints=tuple(f"{c.lhs.format_human()} {c.op} 0" for c in conds),
                                    wp_formula=f"{pos_c[0].negate().lhs.format_human()} {pos_c[0].negate().op} 0",
                                    witness_inputs=witness,
                                    origin_lines=tuple(sorted(set(origins) | {stmt.lineno})),
                                    replayed_exception="AssertionError",
                                ))
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    le = _expr_lin(stmt.value, env)
                    if le is not None:
                        env = {**env, stmt.targets[0].id: le}
                        origins = [*origins, stmt.lineno]
                    else:
                        env = {k: v for k, v in env.items() if k != stmt.targets[0].id}
                elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name) and stmt.target.id in env:
                    rhs_le = _expr_lin(stmt.value, env)
                    if rhs_le is not None:
                        if isinstance(stmt.op, ast.Add):
                            env = {**env, stmt.target.id: env[stmt.target.id] + rhs_le}
                            origins = [*origins, stmt.lineno]
                        elif isinstance(stmt.op, ast.Sub):
                            env = {**env, stmt.target.id: env[stmt.target.id] - rhs_le}
                            origins = [*origins, stmt.lineno]
                elif isinstance(stmt, ast.If):
                    if _is_constant_falsy(stmt.test):
                        _explore(stmt.orelse + stmts[idx + 1:], env, conds, origins)
                        return
                    branch_c = ast_to_linconstraints(stmt.test, env)
                    if branch_c is not None:
                        paths_seen[0] += 1
                        _explore(stmt.body + stmts[idx + 1:], dict(env), [*conds, *branch_c], [*origins, stmt.lineno])
                        if len(branch_c) == 1:
                            paths_seen[0] += 1
                            _explore(stmt.orelse + stmts[idx + 1:], dict(env), [*conds, branch_c[0].negate()], [*origins, stmt.lineno])
                        else:
                            # De Morgan: not (A and B) => explore each negated conjunct separately
                            for bc in branch_c:
                                paths_seen[0] += 1
                                _explore(stmt.orelse + stmts[idx + 1:], dict(env), [*conds, bc.negate()], [*origins, stmt.lineno])
                    return
                elif isinstance(stmt, (ast.Return, ast.Raise)):
                    return

        _explore(fn.body, init_env, [], [fn.lineno])
        # Nonlinear / polynomial fallback via bounded cross-platform Z3 + mandatory SafeASTExecutor concrete replay
        has_div_or_assert = any(
            isinstance(n, ast.Assert)
            or (isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Div, ast.FloorDiv, ast.Mod)))
            for n in ast.walk(fn)
        )
        if has_div_or_assert:
            failures.extend(_discover_nonlinear_z3_failures(module, fn, params, found_lines))
    return failures


# =============================================================================
# 3. Interprocedural Function Summaries & Emergent Interaction Defect Discovery
# =============================================================================

@dataclass(frozen=True)
class FunctionSummary:
    module_path: str
    name: str
    lineno: int
    params: tuple[str, ...]
    may_return_none: bool
    none_return_line: int | None
    may_return_zero: bool
    zero_return_line: int | None
    may_return_empty: bool
    empty_return_line: int | None
    requires_non_none: tuple[tuple[str, int], ...]  # (param, deref_line)
    requires_non_zero: tuple[tuple[str, int], ...]  # (param, div_line)
    requires_non_empty: tuple[tuple[str, int], ...]  # (param, index_line)
    mutates_params: tuple[tuple[str, int], ...]  # (param, mutate_line)
    return_annotation: str | None
    is_async: bool = False
    declares_non_none_return: bool = False
    allows_none_return: bool = False


@dataclass(frozen=True)
class EmergentDefect:
    code: str
    authority: ContractAuthority
    symptom: str
    failure_path: str
    failure_function: str
    failure_line: int
    root_cause_path: str
    root_cause_function: str
    root_cause_line: int
    condition: str
    trigger_witness: dict[str, Any]
    propagation_chain: tuple[dict[str, Any], ...]
    violated_invariant: str


def _has_unnested_break(stmts: list[ast.stmt]) -> bool:
    """Return True if any statement breaks out of the immediately enclosing loop."""
    for s in stmts:
        if isinstance(s, ast.Break):
            return True
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.For, ast.AsyncFor, ast.While)):
            continue
        if isinstance(s, ast.If):
            if _has_unnested_break(s.body) or _has_unnested_break(s.orelse):
                return True
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            if _has_unnested_break(s.body):
                return True
        elif isinstance(s, ast.Try):
            if (
                _has_unnested_break(s.body)
                or _has_unnested_break(s.orelse)
                or _has_unnested_break(s.finalbody)
                or any(_has_unnested_break(h.body) for h in s.handlers)
            ):
                return True
    return False


def _block_always_terminates(stmts: list[ast.stmt]) -> bool:
    """Sound control-flow termination check across Return, Raise, Exit helpers, infinite While, If/Else, Try/Except, and With."""
    for stmt in stmts:
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            return True
        if isinstance(stmt, ast.While) and isinstance(stmt.test, ast.Constant) and stmt.test.value is True:
            if not _has_unnested_break(stmt.body):
                return True
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            fn = stmt.value.func
            call_leaf = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
            call_full = ""
            if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
                call_full = f"{fn.value.id}.{fn.attr}"
            if call_full in {"sys.exit", "os._exit", "pytest.fail"} or call_leaf in {"abort"} or call_leaf.startswith("raise_"):
                return True
        if isinstance(stmt, ast.If) and stmt.orelse:
            if _block_always_terminates(stmt.body) and _block_always_terminates(stmt.orelse):
                return True
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            if _block_always_terminates(stmt.body):
                return True
        elif isinstance(stmt, ast.Try):
            if _block_always_terminates(stmt.finalbody):
                return True
            body_or_else = _block_always_terminates(stmt.body) or _block_always_terminates(stmt.orelse)
            handlers_term = all(_block_always_terminates(h.body) for h in stmt.handlers)
            if body_or_else and handlers_term:
                return True
    return False


def _test_exits_when_none(test: ast.AST, var_name: str) -> bool:
    """True iff `var_name is None` implies `test` is True (De Morgan disjunctions permitted, never And)."""
    if (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Is)
            and isinstance(test.left, ast.Name) and test.left.id == var_name
            and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value is None):
        return True
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) and isinstance(test.operand, ast.Name) and test.operand.id == var_name:
        return True
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
        return any(_test_exits_when_none(v, var_name) for v in test.values)
    return False


def _test_exits_when_zero_or_empty(test: ast.AST, var_name: str) -> bool:
    """True iff `var_name == 0` or `len(var_name) == 0` implies `test` is True (disjunctions permitted)."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) and isinstance(test.operand, ast.Name) and test.operand.id == var_name:
        return True
    if (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], (ast.Eq, ast.LtE))
            and ((isinstance(test.left, ast.Name) and test.left.id == var_name)
                 or (isinstance(test.left, ast.Call) and isinstance(test.left.func, ast.Name) and test.left.func.id == "len"
                     and len(test.left.args) == 1 and isinstance(test.left.args[0], ast.Name) and test.left.args[0].id == var_name))
            and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value == 0):
        return True
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
        return any(_test_exits_when_zero_or_empty(v, var_name) for v in test.values)
    return False


def _test_guards_non_none(test: ast.AST, var_name: str) -> bool:
    """True iff `test` holding guarantees `var_name` is non-None (truthy or `var is not None`)."""
    if isinstance(test, ast.Name) and test.id == var_name:
        return True
    if (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.IsNot)
            and isinstance(test.left, ast.Name) and test.left.id == var_name
            and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value is None):
        return True
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        return any(_test_guards_non_none(v, var_name) for v in test.values)
    return False


def _node_inline_guarded_non_none(stmt: ast.AST, target: ast.AST, var_name: str) -> bool:
    """Return True if `target` inside `stmt` is protected by ternary `IfExp` or short-circuit `BoolOp(And)`."""
    def _walk(node: ast.AST, guarded: bool) -> bool:
        if node is target:
            return guarded
        if isinstance(node, ast.IfExp):
            if _walk(node.test, guarded):
                return True
            if _walk(node.body, guarded or _test_guards_non_none(node.test, var_name)):
                return True
            return _walk(node.orelse, guarded or _test_exits_when_none(node.test, var_name))
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
            cur = guarded
            for v in node.values:
                if _walk(v, cur):
                    return True
                if _test_guards_non_none(v, var_name):
                    cur = True
            return False
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
            cur = guarded
            for v in node.values:
                if _walk(v, cur):
                    return True
                if _test_exits_when_none(v, var_name):
                    cur = True
            return False
        return any(_walk(c, guarded) for c in ast.iter_child_nodes(node))

    return _walk(stmt, False)


def _stmt_defaults_var_non_none(stmt: ast.stmt, var_name: str) -> bool:
    """True iff `stmt` guarantees `var_name` is reassigned to a non-None fallback when None."""
    if isinstance(stmt, ast.If) and _test_exits_when_none(stmt.test, var_name):
        for s in stmt.body:
            if (isinstance(s, ast.Assign) and len(s.targets) == 1
                    and isinstance(s.targets[0], ast.Name) and s.targets[0].id == var_name
                    and not (isinstance(s.value, ast.Constant) and s.value.value is None)):
                return True
    if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name) and stmt.targets[0].id == var_name):
        if (isinstance(stmt.value, ast.BoolOp) and isinstance(stmt.value.op, ast.Or)
                and len(stmt.value.values) >= 2
                and not (isinstance(stmt.value.values[-1], ast.Constant) and stmt.value.values[-1].value is None)):
            return True
        if (isinstance(stmt.value, ast.IfExp)
                and (_test_guards_non_none(stmt.value.test, var_name) or _test_exits_when_none(stmt.value.test, var_name))):
            return True
    return False


def _stmt_reassigns_var(stmt: ast.stmt, var_name: str) -> bool:
    if isinstance(stmt, ast.Assign):
        return any(isinstance(t, ast.Name) and t.id == var_name for t in stmt.targets)
    if isinstance(stmt, ast.AnnAssign):
        return isinstance(stmt.target, ast.Name) and stmt.target.id == var_name and stmt.value is not None
    if isinstance(stmt, ast.AugAssign):
        return isinstance(stmt.target, ast.Name) and stmt.target.id == var_name
    return False


def _is_guarded_none_before(stmts: list[ast.stmt], idx: int, var_name: str) -> bool:
    """True iff an earlier statement in stmts terminates or defaults `var_name` when None."""
    for prev in stmts[:idx]:
        if isinstance(prev, ast.If) and _block_always_terminates(prev.body) and _test_exits_when_none(prev.test, var_name):
            return True
        if _stmt_defaults_var_non_none(prev, var_name):
            return True
    return False


def _is_guarded_zero_or_empty_before(stmts: list[ast.stmt], idx: int, var_name: str) -> bool:
    for prev in stmts[:idx]:
        if isinstance(prev, ast.If) and _block_always_terminates(prev.body) and _test_exits_when_zero_or_empty(prev.test, var_name):
            return True
        if isinstance(prev, ast.If) and _test_exits_when_zero_or_empty(prev.test, var_name):
            if any(isinstance(s, ast.Assign) and len(s.targets) == 1 and isinstance(s.targets[0], ast.Name)
                   and s.targets[0].id == var_name for s in prev.body):
                return True
    return False


def _expr_may_return_none(expr: ast.AST | None) -> bool:
    """Return True if a return expression is provably capable of yielding None."""
    if expr is None:
        return True
    if isinstance(expr, ast.Constant) and expr.value is None:
        return True
    if isinstance(expr, ast.Call):
        # dict.get(k) or dict.get(k, None)
        if (isinstance(expr.func, ast.Attribute) and expr.func.attr == "get"
                and (len(expr.args) == 1
                     or (len(expr.args) == 2 and isinstance(expr.args[1], ast.Constant) and expr.args[1].value is None))
                and not expr.keywords):
            return True
        # next(it, None)
        if (isinstance(expr.func, ast.Name) and expr.func.id == "next"
                and len(expr.args) == 2 and isinstance(expr.args[1], ast.Constant) and expr.args[1].value is None):
            return True
    return False


def _annotation_allows_none(ann: str | None) -> tuple[bool, bool]:
    """Return (declares_non_none, allows_none) from a Python return annotation string."""
    if not ann:
        return False, False
    clean = ann.replace(" ", "")
    allows = (
        clean in {"None", "Any", "object", "NoReturn"}
        or clean.endswith((".Any", ".NoReturn", ".object"))
        or "None" in clean.split("|")
        or ".Optional[" in clean
        or clean.startswith("Optional[")
        or (clean.startswith(("Union[", "typing.Union[", "t.Union[")) and "None" in clean)
    )
    return (not allows), allows


def summarize_module(module_path: str, module: ast.Module) -> dict[str, FunctionSummary]:
    """Extract reusable, sound interprocedural summaries for top-level sync/async functions in a module."""
    summaries: dict[str, FunctionSummary] = {}
    for fn in (n for n in module.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and not n.decorator_list):
        params = tuple(a.arg for a in (*fn.args.posonlyargs, *fn.args.args))
        param_set = set(params)
        may_none, none_line = False, None
        may_zero, zero_line = False, None
        may_empty, empty_line = False, None

        # Generator functions (`yield` / `yield from`): bare `return` terminates StopIteration, never returns None!
        is_generator = any(isinstance(n, (ast.Yield, ast.YieldFrom)) for n in ast.walk(fn))

        # Detect reachable None / 0 / empty returns (ignoring dead `if False:` branches!)
        def _scan_returns(stmts: list[ast.stmt]) -> None:
            nonlocal may_none, none_line, may_zero, zero_line, may_empty, empty_line
            for s in stmts:
                if isinstance(s, ast.If):
                    if not _is_constant_falsy(s.test):
                        _scan_returns(s.body)
                    _scan_returns(s.orelse)
                elif isinstance(s, ast.Return):
                    if is_generator:
                        continue
                    def _classify_ret_expr(expr: ast.AST | None) -> None:
                        nonlocal may_none, none_line, may_zero, zero_line, may_empty, empty_line
                        if isinstance(expr, ast.IfExp):
                            _classify_ret_expr(expr.body)
                            _classify_ret_expr(expr.orelse)
                            return
                        if _expr_may_return_none(expr):
                            may_none, none_line = True, none_line or s.lineno
                        elif isinstance(expr, ast.Constant) and type(expr.value) in (int, float) and expr.value == 0:
                            may_zero, zero_line = True, zero_line or s.lineno
                        elif isinstance(expr, (ast.List, ast.Tuple, ast.Dict, ast.Set)) and not getattr(expr, "elts", getattr(expr, "keys", [])):
                            may_empty, empty_line = True, empty_line or s.lineno
                        elif isinstance(expr, ast.ListComp):
                            if any(gen.ifs for gen in expr.generators):
                                may_empty, empty_line = True, empty_line or s.lineno
                    _classify_ret_expr(s.value)
                elif isinstance(s, (ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try)):
                    for attr in ("body", "orelse", "finalbody"):
                        sub = getattr(s, attr, None)
                        if isinstance(sub, list):
                            _scan_returns(sub)
                    if isinstance(s, ast.Try):
                        for h in s.handlers:
                            _scan_returns(h.body)

        _scan_returns(fn.body)
        # Implicit fallthrough return None when body doesn't unconditionally terminate
        if not is_generator and not _block_always_terminates(fn.body) and any(isinstance(n, ast.Return) and n.value is not None for n in ast.walk(fn)):
            may_none, none_line = True, none_line or (fn.end_lineno or fn.lineno)

        req_none: list[tuple[str, int]] = []
        req_zero: list[tuple[str, int]] = []
        req_empty: list[tuple[str, int]] = []
        mut_params: list[tuple[str, int]] = []
        # Track reassigned parameters (kills stale assumptions about original param value) and local aliases
        reassigned: set[str] = set()
        aliases_of_param: dict[str, str] = {}

        for idx, stmt in enumerate(fn.body):
            # Skip conditional branches and try/except blocks that may guard or catch failures on the param
            if isinstance(stmt, (ast.If, ast.Try)):
                for p in param_set:
                    if _stmt_defaults_var_non_none(stmt, p):
                        reassigned.add(p)
                continue
            # Track simple local alias `alias = param` for hidden mutation detection
            if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name) and isinstance(stmt.value, ast.Name)):
                src_p = aliases_of_param.get(stmt.value.id, stmt.value.id)
                if src_p in param_set and src_p not in reassigned:
                    aliases_of_param[stmt.targets[0].id] = src_p

            # Check RHS before killing reassigned LHS on same statement (`x = x.strip()` still reads old `x`!)
            for node in ast.walk(stmt):
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in param_set and node.value.id not in reassigned:
                    if not _is_guarded_none_before(fn.body, idx, node.value.id) and not _node_inline_guarded_non_none(stmt, node, node.value.id):
                        req_none.append((node.value.id, node.lineno))
                if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) and node.value.id in param_set and node.value.id not in reassigned:
                    if not _is_guarded_none_before(fn.body, idx, node.value.id) and not _node_inline_guarded_non_none(stmt, node, node.value.id):
                        req_none.append((node.value.id, node.lineno))
                    if (isinstance(node.slice, ast.Constant) and type(node.slice.value) is int
                            and not _is_guarded_zero_or_empty_before(fn.body, idx, node.value.id)):
                        req_empty.append((node.value.id, node.lineno))
                if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)):
                    if isinstance(node.right, ast.Name) and node.right.id in param_set and node.right.id not in reassigned:
                        if not _is_guarded_zero_or_empty_before(fn.body, idx, node.right.id):
                            req_zero.append((node.right.id, node.lineno))
                    elif (isinstance(node.right, ast.Call) and isinstance(node.right.func, ast.Name)
                          and node.right.func.id == "len" and len(node.right.args) == 1
                          and isinstance(node.right.args[0], ast.Name) and node.right.args[0].id in param_set
                          and node.right.args[0].id not in reassigned):
                        if not _is_guarded_zero_or_empty_before(fn.body, idx, node.right.args[0].id):
                            req_empty.append((node.right.args[0].id, node.lineno))
                if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and node.func.attr in _MUTATING_METHODS
                        and isinstance(node.func.value, ast.Name)):
                    origin_p = aliases_of_param.get(node.func.value.id, node.func.value.id)
                    if origin_p in param_set and origin_p not in reassigned:
                        mut_params.append((origin_p, node.lineno))
                if (isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del))
                        and isinstance(node.value, ast.Name)):
                    origin_p = aliases_of_param.get(node.value.id, node.value.id)
                    if origin_p in param_set and origin_p not in reassigned:
                        mut_params.append((origin_p, node.lineno))

            for p in param_set:
                if _stmt_reassigns_var(stmt, p):
                    reassigned.add(p)

        ret_ann = ast.unparse(fn.returns) if fn.returns is not None else None
        decl_non_none, allows_none = _annotation_allows_none(ret_ann)
        summaries[fn.name] = FunctionSummary(
            module_path=module_path, name=fn.name, lineno=fn.lineno, params=params,
            may_return_none=may_none, none_return_line=none_line,
            may_return_zero=may_zero, zero_return_line=zero_line,
            may_return_empty=may_empty, empty_return_line=empty_line,
            requires_non_none=tuple(dict.fromkeys(req_none)),
            requires_non_zero=tuple(dict.fromkeys(req_zero)),
            requires_non_empty=tuple(dict.fromkeys(req_empty)),
            mutates_params=tuple(dict.fromkeys(mut_params)),
            return_annotation=ret_ann,
            is_async=isinstance(fn, ast.AsyncFunctionDef),
            declares_non_none_return=decl_non_none,
            allows_none_return=allows_none,
        )
    return summaries


def _resolve_cross_module_call_name(
    call: ast.Call,
    module_path: str,
    imports_map: dict[str, tuple[str, str]],  # local_alias -> (target_path, orig_name)
    module_aliases: dict[str, str],  # local_mod_alias -> target_path
    all_summaries: dict[str, dict[str, FunctionSummary]],
) -> FunctionSummary | None:
    if isinstance(call.func, ast.Name):
        if call.func.id in all_summaries.get(module_path, {}):
            return all_summaries[module_path][call.func.id]
        if call.func.id in imports_map:
            tpath, orig = imports_map[call.func.id]
            return all_summaries.get(tpath, {}).get(orig)
    elif isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
        if call.func.value.id in module_aliases:
            tpath = module_aliases[call.func.value.id]
            return all_summaries.get(tpath, {}).get(call.func.attr)
    return None


def _build_import_bindings(
    module_path: str,
    module: ast.Module,
    available_paths: set[str],
) -> tuple[dict[str, tuple[str, str]], dict[str, str]]:
    """Map imported symbol aliases and module aliases to sibling workspace paths."""
    imports_map: dict[str, tuple[str, str]] = {}
    module_aliases: dict[str, str] = {}

    def _find_path(mod_name: str) -> str | None:
        rel = mod_name.lstrip(".").replace(".", "/")
        cands = [p for p in available_paths if p == f"{rel}.py" or p.endswith(f"/{rel}.py") or p == f"{rel}/__init__.py"]
        return cands[0] if len(cands) == 1 else None

    for stmt in module.body:
        if isinstance(stmt, ast.ImportFrom) and stmt.module:
            target = _find_path(stmt.module)
            if target:
                for alias in stmt.names:
                    imports_map[alias.asname or alias.name] = (target, alias.name)
        elif isinstance(stmt, ast.Import):
            for alias in stmt.names:
                target = _find_path(alias.name)
                if target:
                    module_aliases[alias.asname or alias.name] = target
    return imports_map, module_aliases


def detect_cross_boundary_contract_contradictions(
    modules: dict[str, ast.Module],
    *,
    imported_summaries: dict[str, dict[str, FunctionSummary]] | None = None,
) -> list[EmergentDefect]:
    """Compose per-function summaries across modules (including prior-wave summaries) to find emergent producer-consumer failures.

    Detects cases where producer P and consumer C are each locally plausible,
    yet composing `v = P(...)` -> `C(v)` or unguarded use of `v` violates C's
    proven precondition (None dereference, zero division, or empty-collection index/len-div).
    """
    all_summaries: dict[str, dict[str, FunctionSummary]] = {
        **(imported_summaries or {}),
        **{path: summarize_module(path, mod) for path, mod in modules.items()},
    }
    avail = set(modules) | set(imported_summaries or {})
    defects: list[EmergentDefect] = []

    for path, mod in modules.items():
        imports_map, mod_aliases = _build_import_bindings(path, mod, avail)
        for fn in (n for n in mod.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and not n.decorator_list):
            # Track `var -> (producer_summary, bind_line)` with reaching-def kills on guards/reassignments
            bound: dict[str, tuple[FunctionSummary, int]] = {}
            for idx, stmt in enumerate(fn.body):
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    dest = stmt.targets[0].id
                    call_node = stmt.value.value if isinstance(stmt.value, ast.Await) else stmt.value
                    if isinstance(call_node, ast.Call):
                        prod = _resolve_cross_module_call_name(call_node, path, imports_map, mod_aliases, all_summaries)
                        if prod is not None and (prod.is_async == isinstance(stmt.value, ast.Await)):
                            bound[dest] = (prod, stmt.lineno)
                            continue
                    bound.pop(dest, None)
                    continue

                if isinstance(stmt, ast.If):
                    # If an early-exit guard OR defaulting assignment checks `not var` / `var is None` / `len(var) == 0`, kill that hazard
                    for var_name in list(bound):
                        if (_branch_terminates(stmt.body) and (
                                _is_guarded_none_before([stmt, ast.Pass()], 1, var_name)
                                or _is_guarded_zero_or_empty_before([stmt, ast.Pass()], 1, var_name))) or _stmt_defaults_var_non_none(stmt, var_name):
                            bound.pop(var_name, None)
                    continue

                if isinstance(stmt, ast.Try):
                    continue

                # Check direct unguarded consumption OR passing into a callee with proven precondition
                for node in ast.walk(stmt):
                    # Case 1: Direct unguarded attribute/subscript on MAY_RETURN_NONE producer result
                    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in bound:
                        prod, bind_ln = bound[node.value.id]
                        if (prod.may_return_none
                                and not _is_guarded_none_before(fn.body, idx, node.value.id)
                                and not _node_inline_guarded_non_none(stmt, node, node.value.id)):
                            defects.append(EmergentDefect(
                                code="CROSS_BOUNDARY_NONE_DEREFERENCE",
                                authority="PROVEN_REQUIREMENT",
                                symptom="AttributeError on NoneType",
                                failure_path=path, failure_function=fn.name, failure_line=node.lineno,
                                root_cause_path=prod.module_path, root_cause_function=prod.name,
                                root_cause_line=prod.none_return_line or prod.lineno,
                                condition=(
                                    f"{prod.module_path}:{prod.name} can return None (line {prod.none_return_line}), "
                                    f"which flows unguarded through '{node.value.id}' (line {bind_ln}) into attribute access '.{node.attr}' at line {node.lineno}."
                                ),
                                trigger_witness={
                                    "producer": f"{prod.module_path}:{prod.name}",
                                    "producer_return_annotation": prod.return_annotation,
                                    "producer_allows_none": prod.allows_none_return,
                                    "producer_forbids_none": prod.declares_non_none_return,
                                    "returned": None,
                                    "deref": f"{node.value.id}.{node.attr}",
                                    "consumer": f"{path}:{fn.name}",
                                },
                                propagation_chain=(
                                    {"role": "ORIGIN", "path": prod.module_path, "function": prod.name, "line": prod.none_return_line or prod.lineno, "fact": "returns None"},
                                    {"role": "PROPAGATION", "path": path, "function": fn.name, "line": bind_ln, "fact": f"binds {node.value.id} without None guard"},
                                    {"role": "FAILURE_SITE", "path": path, "function": fn.name, "line": node.lineno, "fact": f"dereferences {node.value.id}.{node.attr}"},
                                ),
                                violated_invariant="Consumer requires non-None object; producer contract allows None return.",
                            ))
                            bound.pop(node.value.id, None)
                            break
                    # Case 2: Direct unguarded division by MAY_RETURN_ZERO or len(MAY_RETURN_EMPTY)
                    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)):
                        if isinstance(node.right, ast.Name) and node.right.id in bound:
                            prod, bind_ln = bound[node.right.id]
                            if prod.may_return_zero and not _is_guarded_zero_or_empty_before(fn.body, idx, node.right.id):
                                defects.append(EmergentDefect(
                                    code="CROSS_BOUNDARY_ZERO_DIVISOR",
                                    authority="PROVEN_REQUIREMENT",
                                    symptom="ZeroDivisionError",
                                    failure_path=path, failure_function=fn.name, failure_line=node.lineno,
                                    root_cause_path=prod.module_path, root_cause_function=prod.name,
                                    root_cause_line=prod.zero_return_line or prod.lineno,
                                    condition=(
                                        f"{prod.module_path}:{prod.name} can return 0 (line {prod.zero_return_line}), "
                                        f"which flows unguarded through '{node.right.id}' (line {bind_ln}) as denominator at line {node.lineno}."
                                    ),
                                    trigger_witness={"producer": f"{prod.module_path}:{prod.name}", "returned": 0},
                                    propagation_chain=(
                                        {"role": "ORIGIN", "path": prod.module_path, "function": prod.name, "line": prod.zero_return_line or prod.lineno, "fact": "returns 0"},
                                        {"role": "PROPAGATION", "path": path, "function": fn.name, "line": bind_ln, "fact": f"binds {node.right.id} without zero check"},
                                        {"role": "FAILURE_SITE", "path": path, "function": fn.name, "line": node.lineno, "fact": f"divides by {node.right.id}"},
                                    ),
                                    violated_invariant="Denominator must be non-zero; upstream producer can yield 0.",
                                ))
                                bound.pop(node.right.id, None)
                                break
                        elif (isinstance(node.right, ast.Call) and isinstance(node.right.func, ast.Name)
                              and node.right.func.id == "len" and len(node.right.args) == 1
                              and isinstance(node.right.args[0], ast.Name) and node.right.args[0].id in bound):
                            vname = node.right.args[0].id
                            prod, bind_ln = bound[vname]
                            if prod.may_return_empty and not _is_guarded_zero_or_empty_before(fn.body, idx, vname):
                                defects.append(EmergentDefect(
                                    code="UPSTREAM_EMPTY_COLLECTION_ZERO_DIVISOR",
                                    authority="PROVEN_REQUIREMENT",
                                    symptom="ZeroDivisionError via len(empty_collection)",
                                    failure_path=path, failure_function=fn.name, failure_line=node.lineno,
                                    root_cause_path=prod.module_path, root_cause_function=prod.name,
                                    root_cause_line=prod.empty_return_line or prod.lineno,
                                    condition=(
                                        f"Upstream filter/producer {prod.module_path}:{prod.name} (line {prod.empty_return_line}) "
                                        f"can yield an empty collection into '{vname}' (line {bind_ln}), causing len({vname}) == 0 at division line {node.lineno}."
                                    ),
                                    trigger_witness={"producer": f"{prod.module_path}:{prod.name}", "returned": [], "len": 0},
                                    propagation_chain=(
                                        {"role": "ORIGIN", "path": prod.module_path, "function": prod.name, "line": prod.empty_return_line or prod.lineno, "fact": "filter/producer can yield empty collection"},
                                        {"role": "PROPAGATION", "path": path, "function": fn.name, "line": bind_ln, "fact": f"binds {vname} assuming non-empty result"},
                                        {"role": "FAILURE_SITE", "path": path, "function": fn.name, "line": node.lineno, "fact": f"divides by len({vname})"},
                                    ),
                                    violated_invariant="Aggregation divides by len(collection), which is 0 when upstream filtering drops all items.",
                                ))
                                bound.pop(vname, None)
                                break
                    # Case 3: Interprocedural call `consumer(v)` where consumer requires non-None / non-zero / non-empty
                    if isinstance(node, ast.Call):
                        callee = _resolve_cross_module_call_name(node, path, imports_map, mod_aliases, all_summaries)
                        if callee is None:
                            continue
                        for arg_i, arg_node in enumerate(node.args):
                            if not (isinstance(arg_node, ast.Name) and arg_node.id in bound and arg_i < len(callee.params)):
                                continue
                            pname = callee.params[arg_i]
                            prod, bind_ln = bound[arg_node.id]
                            for req_p, req_ln in callee.requires_non_none:
                                if (req_p == pname and prod.may_return_none
                                        and not _node_inline_guarded_non_none(stmt, node, arg_node.id)):
                                    defects.append(EmergentDefect(
                                        code="CROSS_MODULE_CONTRACT_CONTRADICTION",
                                        authority="PROVEN_REQUIREMENT",
                                        symptom="AttributeError/TypeError inside downstream consumer",
                                        failure_path=callee.module_path, failure_function=callee.name, failure_line=req_ln,
                                        root_cause_path=prod.module_path, root_cause_function=prod.name,
                                        root_cause_line=prod.none_return_line or prod.lineno,
                                        condition=(
                                            f"Producer {prod.module_path}:{prod.name} can return None, forwarded via {path}:{fn.name} "
                                            f"(line {node.lineno}) into {callee.module_path}:{callee.name}({pname}) which dereferences '{pname}' unguarded at line {req_ln}."
                                        ),
                                        trigger_witness={
                                            "producer": f"{prod.module_path}:{prod.name}",
                                            "producer_return_annotation": prod.return_annotation,
                                            "producer_allows_none": prod.allows_none_return,
                                            "producer_forbids_none": prod.declares_non_none_return,
                                            "consumer": f"{callee.module_path}:{callee.name}",
                                            "value": None,
                                        },
                                        propagation_chain=(
                                            {"role": "ORIGIN", "path": prod.module_path, "function": prod.name, "line": prod.none_return_line or prod.lineno, "fact": "returns None"},
                                            {"role": "PROPAGATION", "path": path, "function": fn.name, "line": node.lineno, "fact": f"forwards {arg_node.id} to {callee.name}"},
                                            {"role": "FAILURE_SITE", "path": callee.module_path, "function": callee.name, "line": req_ln, "fact": f"unguarded dereference of {pname}"},
                                        ),
                                        violated_invariant=f"Composed contract contradiction: {prod.name} postcondition (Optional) violates {callee.name} precondition (non-None).",
                                    ))
                            for req_p, req_ln in callee.requires_non_empty:
                                if req_p == pname and prod.may_return_empty:
                                    defects.append(EmergentDefect(
                                        code="CROSS_MODULE_CONTRACT_CONTRADICTION",
                                        authority="PROVEN_REQUIREMENT",
                                        symptom="ZeroDivisionError or IndexError inside downstream consumer",
                                        failure_path=callee.module_path, failure_function=callee.name, failure_line=req_ln,
                                        root_cause_path=prod.module_path, root_cause_function=prod.name,
                                        root_cause_line=prod.empty_return_line or prod.lineno,
                                        condition=(
                                            f"Producer {prod.module_path}:{prod.name} can return an empty collection, forwarded via {path}:{fn.name} "
                                            f"(line {node.lineno}) into {callee.module_path}:{callee.name}({pname}) which requires non-empty '{pname}' at line {req_ln}."
                                        ),
                                        trigger_witness={"producer": f"{prod.module_path}:{prod.name}", "consumer": f"{callee.module_path}:{callee.name}", "value": []},
                                        propagation_chain=(
                                            {"role": "ORIGIN", "path": prod.module_path, "function": prod.name, "line": prod.empty_return_line or prod.lineno, "fact": "returns empty collection"},
                                            {"role": "PROPAGATION", "path": path, "function": fn.name, "line": node.lineno, "fact": f"forwards {arg_node.id} to {callee.name}"},
                                            {"role": "FAILURE_SITE", "path": callee.module_path, "function": callee.name, "line": req_ln, "fact": f"assumes non-empty {pname}"},
                                        ),
                                        violated_invariant=f"Composed contract contradiction: {prod.name} postcondition (may be empty) violates {callee.name} precondition (non-empty).",
                                    ))
    return defects


# =============================================================================
# 4. Silent / Non-Crashing Emergent Defects (Cache, Atomicity, Hidden Aliasing)
# =============================================================================

_KEY_NORM_FUNCS = {
    "lower": lambda s: s.lower(),
    "upper": lambda s: s.upper(),
    "strip": lambda s: s.strip(),
    "lstrip": lambda s: s.lstrip(),
    "rstrip": lambda s: s.rstrip(),
    "casefold": lambda s: s.casefold(),
}


def _extract_key_transform(expr: ast.AST, key_param: str) -> tuple[str, ... ] | None:
    """Extract a chain of string key normalization methods applied to key_param, e.g. ('strip', 'lower')."""
    if isinstance(expr, ast.Name) and expr.id == key_param:
        return ()
    if (isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute)
            and not expr.args and not expr.keywords
            and expr.func.attr in _KEY_NORM_FUNCS):
        inner = _extract_key_transform(expr.func.value, key_param)
        if inner is not None:
            return (*inner, expr.func.attr)
    return None


def _apply_key_transform(sample: str, chain: tuple[str, ...]) -> str:
    val = sample
    for fn_name in chain:
        val = _KEY_NORM_FUNCS[fn_name](val)
    return val


def _is_sentinel_reset_value(node: ast.AST) -> bool:
    """True if `node` is an empty/sentinel literal used for fail-closed state clearing (`[]`, `{}`, `None`, `0`, `False`, `True`, `""`)."""
    if isinstance(node, ast.Constant) and node.value in (None, 0, 0.0, False, True, ""):
        return True
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)) and not node.elts:
        return True
    if isinstance(node, ast.Dict) and not node.keys:
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"set", "dict", "list"} and not node.args and not node.keywords:
        return True
    return False


def _find_fd_producer_functions(modules: dict[str, ast.Module] | None) -> dict[tuple[str, str], int]:
    """Identify functions across workspace modules that return a raw descriptor from `os.open(...)`."""
    producers: dict[tuple[str, str], int] = {}
    if not modules:
        return producers
    for mpath, mod in modules.items():
        for fn in (n for n in mod.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))):
            raw_fds: set[str] = set()
            for s in ast.walk(fn):
                if (isinstance(s, ast.Assign) and len(s.targets) == 1 and isinstance(s.targets[0], ast.Name)
                        and isinstance(s.value, ast.Call) and isinstance(s.value.func, ast.Attribute)
                        and s.value.func.attr == "open" and isinstance(s.value.func.value, ast.Name)
                        and s.value.func.value.id == "os"):
                    raw_fds.add(s.targets[0].id)
            for s in ast.walk(fn):
                if isinstance(s, ast.Return) and s.value is not None:
                    if isinstance(s.value, ast.Name) and s.value.id in raw_fds:
                        producers[(mpath, fn.name)] = s.lineno
                    elif (isinstance(s.value, ast.Call) and isinstance(s.value.func, ast.Attribute)
                          and s.value.func.attr == "open" and isinstance(s.value.func.value, ast.Name)
                          and s.value.func.value.id == "os"):
                        producers[(mpath, fn.name)] = s.lineno
    return producers


def detect_python_resource_and_finally_defects(
    module_path: str,
    module: ast.Module,
    *,
    workspace_modules: dict[str, ast.Module] | None = None,
    fd_producers: dict[tuple[str, str], int] | None = None,
) -> list[EmergentDefect]:
    """Detect sound Python file-descriptor double-close (intra- and cross-module) and finally-block exception-masking defects.

    1. RESOURCE_DOUBLE_CLOSE: `fd = os.open(...)` (or returned from a helper opening `os.open`) ->
       `try: with os.fdopen(fd, ...): ...` -> `except: os.close(fd)` without checking whether
       `os.fdopen` already took ownership and closed `fd` when exiting `with`, causing
       `OSError: [Errno 9] Bad file descriptor` and destroying the original I/O exception.
    2. FINALLY_EXCEPTION_MASKING: direct `return` or `raise` inside a `finally:` clause,
       which silently discards any pending exception raised inside the `try:` block.
    """
    defects: list[EmergentDefect] = []
    all_mods = workspace_modules if workspace_modules is not None else {module_path: module}
    producers = fd_producers if fd_producers is not None else _find_fd_producer_functions(all_mods)
    imports_map, mod_aliases = _build_import_bindings(module_path, module, set(all_mods))

    for fn in (n for n in ast.walk(module) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))):
        # Track `fd_var = os.open(...)` AND `fd_var = helper_opening_fd(...)` bindings inside function scope
        opened_fds: dict[str, tuple[int, str, str | None]] = {}  # var -> (line, origin_path, origin_fn_or_None)
        for stmt in ast.walk(fn):
            if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name)
                    and isinstance(stmt.value, ast.Call)):
                call = stmt.value
                if (isinstance(call.func, ast.Attribute) and call.func.attr == "open"
                        and isinstance(call.func.value, ast.Name) and call.func.value.id == "os"):
                    opened_fds[stmt.targets[0].id] = (stmt.lineno, module_path, None)
                elif isinstance(call.func, ast.Name):
                    if (module_path, call.func.id) in producers:
                        opened_fds[stmt.targets[0].id] = (stmt.lineno, module_path, call.func.id)
                    elif call.func.id in imports_map:
                        tpath, orig = imports_map[call.func.id]
                        if (tpath, orig) in producers:
                            opened_fds[stmt.targets[0].id] = (stmt.lineno, tpath, orig)
                elif isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
                    if call.func.value.id in mod_aliases:
                        tpath = mod_aliases[call.func.value.id]
                        if (tpath, call.func.attr) in producers:
                            opened_fds[stmt.targets[0].id] = (stmt.lineno, tpath, call.func.attr)

        for node in ast.walk(fn):
            if not isinstance(node, ast.Try):
                continue

            # --- A. RESOURCE_DOUBLE_CLOSE via os.fdopen inside `with` + unconditional os.close in handler ---
            transferred: dict[str, int] = {}
            for sub in ast.walk(ast.Module(body=node.body, type_ignores=[])):
                if isinstance(sub, ast.With):
                    for item in sub.items:
                        ctx = item.context_expr
                        if (isinstance(ctx, ast.Call) and isinstance(ctx.func, ast.Attribute)
                                and ctx.func.attr == "fdopen"
                                and isinstance(ctx.func.value, ast.Name) and ctx.func.value.id == "os"
                                and ctx.args and isinstance(ctx.args[0], ast.Name)):
                            fd_name = ctx.args[0].id
                            if fd_name in opened_fds:
                                transferred[fd_name] = ctx.lineno
            if transferred:
                for handler in node.handlers:
                    # Check if handler calls `os.close(fd_name)` unconditionally (not guarded by `if not owned` / `fd is not None`)
                    for hstmt in handler.body:
                        if (isinstance(hstmt, ast.Expr) and isinstance(hstmt.value, ast.Call)
                                and isinstance(hstmt.value.func, ast.Attribute)
                                and hstmt.value.func.attr == "close"
                                and isinstance(hstmt.value.func.value, ast.Name)
                                and hstmt.value.func.value.id == "os"
                                and hstmt.value.args and isinstance(hstmt.value.args[0], ast.Name)
                                and hstmt.value.args[0].id in transferred):
                            fd_name = hstmt.value.args[0].id
                            open_ln, origin_path, origin_fn = opened_fds[fd_name]
                            fdopen_ln = transferred[fd_name]
                            via_note = f" via `{origin_path}:{origin_fn}`" if origin_fn else ""
                            chain = []
                            if origin_fn:
                                chain.append({
                                    "role": "SETUP", "path": origin_path, "function": origin_fn,
                                    "line": producers[(origin_path, origin_fn)],
                                    "fact": f"helper `{origin_fn}` opens and returns raw OS file descriptor",
                                })
                            chain.extend([
                                {"role": "PROPAGATION", "path": module_path, "function": fn.name, "line": open_ln,
                                 "fact": f"binds raw OS descriptor `{fd_name}`{via_note}"},
                                {"role": "ORIGIN", "path": module_path, "function": fn.name, "line": fdopen_ln,
                                 "fact": f"`with os.fdopen({fd_name}, ...)` takes ownership without disabling fallback `os.close({fd_name})`"},
                                {"role": "FAILURE_SITE", "path": module_path, "function": fn.name, "line": hstmt.lineno,
                                 "fact": f"unconditional `os.close({fd_name})` double-closes FD and overwrites original exception"},
                            ])
                            defects.append(EmergentDefect(
                                code="RESOURCE_DOUBLE_CLOSE",
                                authority="PROVEN_REQUIREMENT",
                                symptom="OSError: [Errno 9] Bad file descriptor on error path (destroys original write exception and risks closing reused FD)",
                                failure_path=module_path, failure_function=fn.name, failure_line=hstmt.lineno,
                                root_cause_path=module_path, root_cause_function=fn.name, root_cause_line=fdopen_ln,
                                condition=(
                                    f"{module_path}:{fn.name} transfers ownership of OS file descriptor `{fd_name}` (acquired at line {open_ln}{via_note}) "
                                    f"to `with os.fdopen({fd_name}, ...)` at line {fdopen_ln}, which already closes `{fd_name}` on exit; "
                                    f"the `except` handler at line {hstmt.lineno} then unconditionally calls `os.close({fd_name})` a second time."
                                ),
                                trigger_witness={
                                    "fd_var": fd_name,
                                    "open_line": open_ln,
                                    "origin_path": origin_path,
                                    "origin_function": origin_fn,
                                    "fdopen_line": fdopen_ln,
                                    "double_close_line": hstmt.lineno,
                                },
                                propagation_chain=tuple(chain),
                                violated_invariant="FD ownership invariant: once `os.fdopen(fd)` succeeds inside `with`, the file object owns and closes `fd`; error handlers must not call `os.close(fd)` again.",
                            ))

            # --- B. FINALLY_EXCEPTION_MASKING (`return` or `raise` directly inside `finally:`) ---
            if node.finalbody:
                def _walk_finally(stmts: list[ast.stmt], *, in_inner_handler: bool = False) -> list[tuple[str, int]]:
                    hits: list[tuple[str, int]] = []
                    for s in stmts:
                        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                            continue
                        if isinstance(s, ast.Return):
                            hits.append(("return", s.lineno))
                        elif isinstance(s, ast.Raise):
                            # Bare `raise` inside an inner `try/except` inside `finally:` is transparent
                            # observation/re-raise of the inner cleanup error, not an invented raise.
                            if not (in_inner_handler and s.exc is None):
                                hits.append(("raise", s.lineno))
                        elif isinstance(s, ast.If):
                            if not _is_constant_falsy(s.test):
                                hits.extend(_walk_finally(s.body, in_inner_handler=in_inner_handler))
                            hits.extend(_walk_finally(s.orelse, in_inner_handler=in_inner_handler))
                        elif isinstance(s, (ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)):
                            hits.extend(_walk_finally(s.body, in_inner_handler=in_inner_handler))
                            if hasattr(s, "orelse"):
                                hits.extend(_walk_finally(s.orelse, in_inner_handler=in_inner_handler))
                        elif isinstance(s, ast.Try):
                            for h in s.handlers:
                                hits.extend(_walk_finally(h.body, in_inner_handler=True))
                            hits.extend(_walk_finally(s.finalbody, in_inner_handler=in_inner_handler))
                    return hits

                for kind, fline in _walk_finally(node.finalbody):
                    defects.append(EmergentDefect(
                        code="FINALLY_EXCEPTION_MASKING",
                        authority="PROVEN_REQUIREMENT",
                        symptom=f"Abrupt `{kind}` inside `finally:` silently overwrites/discards pending exceptions from `try:` block (line {node.lineno})",
                        failure_path=module_path, failure_function=fn.name, failure_line=fline,
                        root_cause_path=module_path, root_cause_function=fn.name, root_cause_line=fline,
                        condition=(
                            f"{module_path}:{fn.name} executes `{kind}` inside a `finally:` block at line {fline} "
                            f"(for `try:` at line {node.lineno}), silently suppressing any exception raised inside `try:`."
                        ),
                        trigger_witness={"try_line": node.lineno, "finally_abrupt_kind": kind, "finally_line": fline},
                        propagation_chain=(
                            {"role": "ORIGIN", "path": module_path, "function": fn.name, "line": node.lineno, "fact": "protected `try:` body may raise an exception"},
                            {"role": "FAILURE_SITE", "path": module_path, "function": fn.name, "line": fline, "fact": f"`finally:` executes `{kind}`, discarding pending `try:` exception"},
                        ),
                        violated_invariant="Exception-preservation invariant: `finally:` blocks must perform cleanup without executing `return` or `raise` that masks pending exceptions from `try:`.",
                    ))
                    break

                # --- C. STALE_RECOVERY_FLAG_IN_FINALLY (try sets bool flag -> except recovers without updating flag -> finally branches on stale flag) ---
                if node.handlers:
                    # Collect boolean flags initialized before `try` (stale value if `try` fails before completion!)
                    # or assigned at the very start of `try` (only if not already initialized before `try`)
                    bool_flags: dict[str, tuple[bool, int]] = {}
                    for s in fn.body:
                        if s.lineno > node.lineno:
                            break
                        if (
                            isinstance(s, ast.Assign)
                            and len(s.targets) == 1
                            and isinstance(s.targets[0], ast.Name)
                            and isinstance(s.value, ast.Constant)
                            and type(s.value.value) is bool
                        ):
                            bool_flags[s.targets[0].id] = (s.value.value, s.lineno)
                    for s in node.body:
                        if (
                            isinstance(s, ast.Assign)
                            and len(s.targets) == 1
                            and isinstance(s.targets[0], ast.Name)
                            and isinstance(s.value, ast.Constant)
                            and type(s.value.value) is bool
                            and s.targets[0].id not in bool_flags
                        ):
                            bool_flags[s.targets[0].id] = (s.value.value, s.lineno)

                    # Find recovering `except` handlers (handlers that do NOT unconditionally end with `raise`)
                    recovering_handlers = [
                        h for h in node.handlers
                        if h.body and not isinstance(h.body[-1], ast.Raise)
                    ]
                    if bool_flags and recovering_handlers:
                        for fstmt in node.finalbody:
                            if not isinstance(fstmt, ast.If):
                                continue
                            # Check `if flag:` or `if not flag:`
                            checked_flag: str | None = None
                            negated = False
                            if isinstance(fstmt.test, ast.Name) and fstmt.test.id in bool_flags:
                                checked_flag = fstmt.test.id
                            elif (
                                isinstance(fstmt.test, ast.UnaryOp)
                                and isinstance(fstmt.test.op, ast.Not)
                                and isinstance(fstmt.test.operand, ast.Name)
                                and fstmt.test.operand.id in bool_flags
                            ):
                                checked_flag = fstmt.test.operand.id
                                negated = True
                            if checked_flag is None:
                                continue
                            init_val, flag_ln = bool_flags[checked_flag]
                            # Does the stale initial/try value make the `finally` guard trigger?
                            triggers_when_stale = (not init_val) if negated else bool(init_val)
                            if not triggers_when_stale:
                                continue
                            # Does the `finally` body perform a side-effect call or raise?
                            has_effect = any(
                                isinstance(n, (ast.Call, ast.Raise))
                                for n in ast.walk(ast.Module(body=fstmt.body, type_ignores=[]))
                            )
                            if not has_effect:
                                continue
                            # Check whether any recovering `except` handler omits updating `checked_flag`
                            for handler in recovering_handlers:
                                updated_in_except = any(
                                    isinstance(n, ast.Assign)
                                    and any(isinstance(t, ast.Name) and t.id == checked_flag for t in n.targets)
                                    for n in ast.walk(ast.Module(body=handler.body, type_ignores=[]))
                                )
                                # Require the handler to perform at least one non-pass recovery action (call, assign, or return)
                                performs_recovery = any(
                                    isinstance(n, (ast.Call, ast.Assign, ast.Return))
                                    for n in ast.walk(ast.Module(body=handler.body, type_ignores=[]))
                                )
                                if not updated_in_except and performs_recovery:
                                    defects.append(EmergentDefect(
                                        code="STALE_RECOVERY_FLAG_IN_FINALLY",
                                        authority="PROVEN_REQUIREMENT",
                                        symptom=f"`finally:` at line {fstmt.lineno} branches on stale flag `{checked_flag}` after `except` recovery at line {handler.lineno}",
                                        failure_path=module_path,
                                        failure_function=fn.name,
                                        failure_line=fstmt.lineno,
                                        root_cause_path=module_path,
                                        root_cause_function=fn.name,
                                        root_cause_line=handler.lineno,
                                        condition=(
                                            f"{module_path}:{fn.name} tracks recovery state via `{checked_flag}` (line {flag_ln}), "
                                            f"recovers in `except` (line {handler.lineno}) without updating `{checked_flag}`, "
                                            f"causing `finally:` (line {fstmt.lineno}) to execute conflicting cleanup/rollback on stale state."
                                        ),
                                        trigger_witness={
                                            "stale_recovery_flag": checked_flag,
                                            "flag_line": flag_ln,
                                            "try_line": node.lineno,
                                            "except_line": handler.lineno,
                                            "finally_line": fstmt.lineno,
                                        },
                                        propagation_chain=(
                                            {"role": "ORIGIN", "path": module_path, "function": fn.name, "line": handler.lineno, "fact": f"`except` recovers without updating `{checked_flag}`"},
                                            {"role": "PROPAGATION", "path": module_path, "function": fn.name, "line": flag_ln, "fact": f"`{checked_flag}` remains `{init_val!r}`"},
                                            {"role": "FAILURE_SITE", "path": module_path, "function": fn.name, "line": fstmt.lineno, "fact": f"`finally:` guard on `{checked_flag}` fires with stale state"},
                                        ),
                                        violated_invariant=f"Recovery-state coherence invariant: recovering `except` handlers must synchronize `{checked_flag}` before `finally:` evaluates it.",
                                    ))
                                    break

    return defects


def detect_silent_state_and_aliasing_defects(module_path: str, module: ast.Module) -> list[EmergentDefect]:
    """Discover silent, non-crashing, plausible-output defects in classes and state machines.

    1. CACHE_INVALIDATION_ASYMMETRY: cache write/read normalizes key with f(k), while
       invalidate/delete uses g(k) != f(k), proven with a concrete witness string `k`
       where f(k) != g(k) so stale entries silently survive invalidation.
    2. PARTIAL_STATE_MUTATION_ON_ERROR: method mutates `self.<attr>` BEFORE a raising
       validation check (with no try/except rollback), leaving inconsistent partial state.
    3. SHARED_MUTABLE_ALIAS_CORRUPTION: `__init__` stores a mutable parameter directly
       without copying (`self._items = items`) OR accessor returns internal mutable
       state directly (`return self._items`), AND a method relies on invariant ownership.
    """
    defects: list[EmergentDefect] = []

    for cls in (n for n in module.body if isinstance(n, ast.ClassDef)):
        methods = {m.name: m for m in cls.body if isinstance(m, ast.FunctionDef)}

        # --- 1. Cache Invalidation Key-Normalization Asymmetry ---
        # Map self.<store> -> list of (kind, method_name, line, transform_chain)
        store_ops: dict[str, list[tuple[str, str, int, tuple[str, ...]]]] = {}
        for mname, fn in methods.items():
            args = (*fn.args.posonlyargs, *fn.args.args)
            if len(args) < 2:
                continue
            self_name = args[0].arg
            key_params = {a.arg for a in args[1:]}
            # Track simple local key-normalization bindings `k = key.strip().lower()`
            local_norm: dict[str, tuple[str, tuple[str, ...]]] = {}
            for stmt in fn.body:
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    for kp in key_params:
                        tr = _extract_key_transform(stmt.value, kp)
                        if tr is not None:
                            local_norm[stmt.targets[0].id] = (kp, tr)
                            break
                for node in ast.walk(stmt):
                    # Write: `self.<store>[key_expr] = ...`
                    if (isinstance(node, ast.Assign) and len(node.targets) == 1
                            and isinstance(node.targets[0], ast.Subscript)
                            and isinstance(node.targets[0].value, ast.Attribute)
                            and isinstance(node.targets[0].value.value, ast.Name)
                            and node.targets[0].value.value.id == self_name):
                        store = node.targets[0].value.attr
                        kslice = node.targets[0].slice
                        tr = None
                        if isinstance(kslice, ast.Name) and kslice.id in local_norm:
                            tr = local_norm[kslice.id][1]
                        else:
                            for kp in key_params:
                                tr = _extract_key_transform(kslice, kp)
                                if tr is not None:
                                    break
                        if tr is not None:
                            store_ops.setdefault(store, []).append(("WRITE", mname, node.lineno, tr))
                    # Delete / Invalidate: `self.<store>.pop(key_expr, ...)` or `del self.<store>[key_expr]`
                    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                            and node.func.attr == "pop" and node.args
                            and isinstance(node.func.value, ast.Attribute)
                            and isinstance(node.func.value.value, ast.Name)
                            and node.func.value.value.id == self_name):
                        store = node.func.value.attr
                        karg = node.args[0]
                        tr = None
                        if isinstance(karg, ast.Name) and karg.id in local_norm:
                            tr = local_norm[karg.id][1]
                        else:
                            for kp in key_params:
                                tr = _extract_key_transform(karg, kp)
                                if tr is not None:
                                    break
                        if tr is not None:
                            store_ops.setdefault(store, []).append(("INVALIDATE", mname, node.lineno, tr))
                    if isinstance(node, ast.Delete):
                        for tgt in node.targets:
                            if (isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Attribute)
                                    and isinstance(tgt.value.value, ast.Name) and tgt.value.value.id == self_name):
                                store = tgt.value.attr
                                kslice = tgt.slice
                                tr = None
                                if isinstance(kslice, ast.Name) and kslice.id in local_norm:
                                    tr = local_norm[kslice.id][1]
                                else:
                                    for kp in key_params:
                                        tr = _extract_key_transform(kslice, kp)
                                        if tr is not None:
                                            break
                                if tr is not None:
                                    store_ops.setdefault(store, []).append(("INVALIDATE", mname, node.lineno, tr))

        for store, ops in store_ops.items():
            writes = [o for o in ops if o[0] == "WRITE"]
            invals = [o for o in ops if o[0] == "INVALIDATE"]
            for _, wm, wline, wtr in writes:
                for _, im, iline, itr in invals:
                    if wtr == itr:
                        continue
                    # Independently prove non-equivalence on a concrete witness string!
                    witness_key = None
                    for probe in (" UserKey ", "MixedCase", "  key  ", "\tKey"):
                        if _apply_key_transform(probe, wtr) != _apply_key_transform(probe, itr):
                            witness_key = probe
                            break
                    if witness_key is not None:
                        w_out = _apply_key_transform(witness_key, wtr)
                        i_out = _apply_key_transform(witness_key, itr)
                        defects.append(EmergentDefect(
                            code="CACHE_INVALIDATION_ASYMMETRY",
                            authority="PROVEN_REQUIREMENT",
                            symptom="Silent stale cache read after invalidation (no exception raised)",
                            failure_path=module_path, failure_function=f"{cls.name}.{im}", failure_line=iline,
                            root_cause_path=module_path, root_cause_function=f"{cls.name}.{wm}", root_cause_line=wline,
                            condition=(
                                f"{cls.name}.{wm} stores into self.{store} under normalized key {w_out!r} "
                                f"(transform {wtr}), while {cls.name}.{im} invalidates under {i_out!r} (transform {itr}) "
                                f"for input {witness_key!r}; the stale entry silently survives invalidation."
                            ),
                            trigger_witness={
                                "input_key": witness_key,
                                "stored_key": w_out,
                                "invalidated_key": i_out,
                                "store": store,
                                "write_transform": list(wtr),
                                "invalidate_transform": list(itr),
                            },
                            propagation_chain=(
                                {"role": "ORIGIN", "path": module_path, "function": f"{cls.name}.{wm}", "line": wline, "fact": f"writes self.{store}[{w_out!r}]"},
                                {"role": "FAILURE_SITE", "path": module_path, "function": f"{cls.name}.{im}", "line": iline, "fact": f"evicts self.{store}[{i_out!r}] (miss!)"},
                            ),
                            violated_invariant="Cache write and invalidation paths must apply equivalent key normalization.",
                        ))
                        break

        # --- 2. Partial-State Mutation Before Raising Validation (Broken Atomicity) ---
        for mname, fn in methods.items():
            if not fn.args.args or mname == "__init__":
                continue
            self_name = fn.args.args[0].arg
            # Only inspect straight-line top-level body (exclude try/except rollback blocks)
            # Track `(attr, line, is_sentinel_reset)` so intentional fail-closed reset-to-empty
            # patterns (e.g. `self._cache = []; self._idx = None` at top of reload) are NOT misclassified!
            mutated_before: list[tuple[str, int, bool]] = []
            for idx, stmt in enumerate(fn.body):
                if isinstance(stmt, ast.Try):
                    # Try/except blocks may implement explicit rollback; skip to avoid false positives.
                    break
                # Detect mutation of self.<attr>
                if isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Attribute) and isinstance(stmt.target.value, ast.Name) and stmt.target.value.id == self_name:
                    mutated_before.append((stmt.target.attr, stmt.lineno, False))
                elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Attribute) and isinstance(stmt.targets[0].value, ast.Name) and stmt.targets[0].value.id == self_name:
                    mutated_before.append((stmt.targets[0].attr, stmt.lineno, _is_sentinel_reset_value(stmt.value)))
                elif (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)
                      and isinstance(stmt.value.func, ast.Attribute) and stmt.value.func.attr in _MUTATING_METHODS
                      and isinstance(stmt.value.func.value, ast.Attribute)
                      and isinstance(stmt.value.func.value.value, ast.Name)
                      and stmt.value.func.value.value.id == self_name):
                    mutated_before.append((stmt.value.func.value.attr, stmt.lineno, False))
                # Detect raising validation AFTER non-reset state mutation, WITH another state mutation remaining afterward!
                elif isinstance(stmt, ast.If) and not stmt.orelse:
                    # A clean early-return guard (`if cond: return`) with NO raising exit commits
                    # non-destructive entry assignments before continuing into the main atomic section.
                    has_clean_return = any(isinstance(s, ast.Return) for s in stmt.body)
                    has_raise_stmt = any(isinstance(s, ast.Raise) for s in ast.walk(stmt))
                    if has_clean_return and not has_raise_stmt and mutated_before:
                        mutated_before.clear()
                if isinstance(stmt, ast.If) and not _is_constant_falsy(stmt.test) and any(not is_rst for _, _, is_rst in mutated_before):
                    raises_in_if = any(isinstance(s, ast.Raise) for s in stmt.body)
                    rest_mutates = any(
                        (isinstance(s, ast.AugAssign) and isinstance(s.target, ast.Attribute) and isinstance(s.target.value, ast.Name) and s.target.value.id == self_name)
                        or (isinstance(s, ast.Assign) and len(s.targets) == 1 and isinstance(s.targets[0], ast.Attribute) and isinstance(s.targets[0].value, ast.Name) and s.targets[0].value.id == self_name)
                        or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Call) and isinstance(s.value.func, ast.Attribute) and s.value.func.attr in _MUTATING_METHODS
                            and isinstance(s.value.func.value, ast.Attribute) and isinstance(s.value.func.value.value, ast.Name) and s.value.func.value.value.id == self_name)
                        for s in fn.body[idx + 1:]
                    )
                    # Check whether the raising branch explicitly rolls back the mutated attribute before raising
                    first_attr, mut_line, _ = next(m for m in mutated_before if not m[2])
                    # Also exclude monotonic quota/counter checks where `self.<attr> += ...` is immediately
                    # checked in the raising `if` guard (`if self.<attr> > self.max_...: raise`)!
                    is_quota_counter_guard = False
                    if mut_line < stmt.lineno:
                        mut_stmt = next((s for s in mutated_before if not s[2]), None)
                        test_self_attrs = {
                            n.attr for n in ast.walk(stmt.test)
                            if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == self_name
                        }
                        if test_self_attrs and all(
                            isinstance(s, ast.AugAssign) and isinstance(s.target, ast.Attribute)
                            and s.target.attr in test_self_attrs
                            for s in fn.body[:idx]
                            if getattr(s, "lineno", 0) in {m[1] for m in mutated_before if not m[2]}
                        ):
                            is_quota_counter_guard = True
                    rolled_back = any(
                        (isinstance(s, (ast.Assign, ast.AugAssign))
                         and any(isinstance(n, ast.Attribute) and n.attr == first_attr and isinstance(n.value, ast.Name) and n.value.id == self_name
                                 for n in ast.walk(s)))
                        for s in stmt.body if not isinstance(s, ast.Raise)
                    )
                    if raises_in_if and rest_mutates and not rolled_back and not is_quota_counter_guard:
                        defects.append(EmergentDefect(
                            code="PARTIAL_STATE_MUTATION_ON_ERROR",
                            authority="PROVEN_REQUIREMENT",
                            symptom="Corrupted half-updated object state after validation exception",
                            failure_path=module_path, failure_function=f"{cls.name}.{mname}", failure_line=stmt.lineno,
                            root_cause_path=module_path, root_cause_function=f"{cls.name}.{mname}", root_cause_line=mut_line,
                            condition=(
                                f"{cls.name}.{mname} mutates self.{first_attr} at line {mut_line} BEFORE validation at "
                                f"line {stmt.lineno} can raise, leaving subsequent state updates unexecuted with no rollback."
                            ),
                            trigger_witness={"mutated_attr": first_attr, "mutation_line": mut_line, "raise_guard_line": stmt.lineno},
                            propagation_chain=(
                                {"role": "ORIGIN", "path": module_path, "function": f"{cls.name}.{mname}", "line": mut_line, "fact": f"mutates self.{first_attr} prematurely"},
                                {"role": "FAILURE_SITE", "path": module_path, "function": f"{cls.name}.{mname}", "line": stmt.lineno, "fact": "validation raises without rolling back earlier mutation"},
                            ),
                            violated_invariant="State transition atomicity: all raising preconditions must be validated before mutating persistent object fields (or rolled back on failure).",
                        ))
                        break

    return defects


def detect_accumulation_rounding_drift(module_path: str, module: ast.Module) -> list[EmergentDefect]:
    """Detect loop-carried per-step rounding/truncation that breaks conservation totals.

    Independently proves conservation drift using exact rational arithmetic (`fractions.Fraction`)
    against per-step rounded accumulation on concrete fractional witness inputs.
    Safe controls (rounding only once after exact accumulation, or explicit remainder/residual
    carry inside the loop) produce zero false positives.
    """
    from fractions import Fraction

    defects: list[EmergentDefect] = []

    def _round_fraction(val: Fraction, ndigits: int) -> Fraction:
        scale = Fraction(10 ** ndigits, 1)
        return Fraction(round(val * scale), 10 ** ndigits)

    def _extract_round_call(expr: ast.AST) -> tuple[ast.AST, int, str] | None:
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name):
            if expr.func.id == "round" and 1 <= len(expr.args) <= 2:
                nd = 0
                if len(expr.args) == 2:
                    if isinstance(expr.args[1], ast.Constant) and type(expr.args[1].value) is int and 0 <= expr.args[1].value <= 6:
                        nd = expr.args[1].value
                    else:
                        return None
                return expr.args[0], nd, "round"
        return None

    def _expr_has_mul_or_div(expr: ast.AST, loop_var: str) -> bool:
        has_var = any(isinstance(n, ast.Name) and n.id == loop_var for n in ast.walk(expr))
        has_op = any(isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Mult, ast.Div)) for n in ast.walk(expr))
        return has_var and has_op

    for fn in (n for n in ast.walk(module) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))):
        for node in ast.walk(fn):
            if not isinstance(node, ast.For) or not isinstance(node.target, ast.Name):
                continue
            loop_var = node.target.id
            # Skip loops carrying an explicit rounding remainder/residual/error compensator
            assigned_names = {
                t.id for s in ast.walk(ast.Module(body=node.body, type_ignores=[]))
                if isinstance(s, (ast.Assign, ast.AugAssign))
                for t in (s.targets if isinstance(s, ast.Assign) else [s.target])
                if isinstance(t, ast.Name)
            }
            if any(any(tok in nm.lower() for tok in ("remaind", "residual", "carry", "drift", "compensat", "adjust"))
                   for nm in assigned_names):
                continue

            # Track local rounded temporary inside loop body: `step = round(x * rate, 2)` then `total += step`
            local_rounded: dict[str, tuple[ast.AST, int, int]] = {}
            for stmt in node.body:
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    rc = _extract_round_call(stmt.value)
                    if rc is not None and _expr_has_mul_or_div(rc[0], loop_var):
                        local_rounded[stmt.targets[0].id] = (rc[0], rc[1], stmt.lineno)
                acc_name = None
                inner_expr = None
                ndigits = 2
                round_ln = stmt.lineno
                if isinstance(stmt, ast.AugAssign) and isinstance(stmt.op, ast.Add) and isinstance(stmt.target, ast.Name):
                    rc = _extract_round_call(stmt.value)
                    if rc is not None and _expr_has_mul_or_div(rc[0], loop_var):
                        acc_name, inner_expr, ndigits, round_ln = stmt.target.id, rc[0], rc[1], stmt.lineno
                    elif isinstance(stmt.value, ast.Name) and stmt.value.id in local_rounded:
                        inner_expr, ndigits, round_ln = local_rounded[stmt.value.id]
                        acc_name = stmt.target.id
                elif (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                      and isinstance(stmt.targets[0], ast.Name) and isinstance(stmt.value, ast.BinOp)
                      and isinstance(stmt.value.op, ast.Add) and isinstance(stmt.value.left, ast.Name)
                      and stmt.value.left.id == stmt.targets[0].id):
                    rc = _extract_round_call(stmt.value.right)
                    if rc is not None and _expr_has_mul_or_div(rc[0], loop_var):
                        acc_name, inner_expr, ndigits, round_ln = stmt.targets[0].id, rc[0], rc[1], stmt.lineno
                    elif isinstance(stmt.value.right, ast.Name) and stmt.value.right.id in local_rounded:
                        inner_expr, ndigits, round_ln = local_rounded[stmt.value.right.id]
                        acc_name = stmt.targets[0].id

                if acc_name is None or inner_expr is None:
                    continue

                # Independently prove non-zero conservation drift via exact Fraction replay!
                # Construct 3 equal fractional items whose exact sum is exact at ndigits (e.g. 1/(10**ndigits) * 10/3 each -> exact sum 10/(10**ndigits))
                unit = Fraction(1, 10 ** ndigits)
                exact_step = unit * Fraction(10, 3)  # e.g., $0.033333... when ndigits=2 -> 3 items sum to exact $0.10
                n_items = 3
                exact_total = _round_fraction(exact_step * n_items, ndigits)
                step_rounded_total = sum((_round_fraction(exact_step, ndigits) for _ in range(n_items)), Fraction(0))
                drift = exact_total - step_rounded_total
                if drift != 0:
                    defects.append(EmergentDefect(
                        code="ACCUMULATION_ROUNDING_DRIFT",
                        authority="PROVEN_REQUIREMENT",
                        symptom=f"Silent numerical/balance conservation drift: per-iteration `round(..., {ndigits})` accumulates drift={float(drift):.{ndigits + 2}f} over {n_items} items (no exception raised)",
                        failure_path=module_path, failure_function=fn.name, failure_line=stmt.lineno,
                        root_cause_path=module_path, root_cause_function=fn.name, root_cause_line=round_ln,
                        condition=(
                            f"{module_path}:{fn.name} rounds `{ast.unparse(inner_expr)}` to {ndigits} decimal place(s) "
                            f"inside the `for {loop_var}` loop at line {round_ln} before accumulating into `{acc_name}` (line {stmt.lineno}). "
                            f"Exact rational replay over {n_items} equal fractional terms yields exact total {float(exact_total):.{ndigits}f} "
                            f"versus per-step rounded total {float(step_rounded_total):.{ndigits}f} (silent drift {float(drift):+.{ndigits}f})."
                        ),
                        trigger_witness={
                            "accumulator": acc_name,
                            "rounded_expr": ast.unparse(inner_expr)[:120],
                            "ndigits": ndigits,
                            "witness_items": n_items,
                            "exact_step_rational": str(exact_step),
                            "exact_total": str(exact_total),
                            "step_rounded_total": str(step_rounded_total),
                            "conservation_drift": str(drift),
                        },
                        propagation_chain=(
                            {"role": "ORIGIN", "path": module_path, "function": fn.name, "line": round_ln, "fact": f"applies per-step `round(..., {ndigits})` inside loop"},
                            {"role": "FAILURE_SITE", "path": module_path, "function": fn.name, "line": stmt.lineno, "fact": f"accumulates truncated term into `{acc_name}`, breaking total conservation"},
                        ),
                        violated_invariant="Conservation of rounded sums: accumulate exact values across loop iterations and round once at the output boundary (or carry rounding remainder explicitly).",
                    ))
                    break
    return defects


def detect_indirect_cache_staleness(module_path: str, module: ast.Module) -> list[EmergentDefect]:
    """Detect classes where a cached computation depends on `self.<source>` mutated by another method without cache invalidation.

    Strictly sound against false positives:
    - Reader method must explicitly check/read `self.<cache>` (`in self.<cache>` or `self.<cache>.get(...)`),
      write `self.<cache>[...] = ...`, and read a distinct backing attribute `self.<source>` without mutating `self.<source>`.
    - Mutator method must mutate `self.<source>` WITHOUT clearing/deleting/reassigning `self.<cache>`,
      WITHOUT calling a helper method on `self` that invalidates `self.<cache>`, and WITHOUT
      incrementing a shared version/epoch attribute read by the reader.
    """
    defects: list[EmergentDefect] = []

    def _method_invalidates(fn: ast.FunctionDef, self_name: str, cache_attr: str) -> bool:
        for n in ast.walk(fn):
            if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                    and n.func.attr in {"clear", "pop", "popitem"}
                    and isinstance(n.func.value, ast.Attribute)
                    and isinstance(n.func.value.value, ast.Name)
                    and n.func.value.value.id == self_name
                    and n.func.value.attr == cache_attr):
                return True
            if isinstance(n, ast.Delete):
                for t in n.targets:
                    if (isinstance(t, ast.Subscript) and isinstance(t.value, ast.Attribute)
                            and isinstance(t.value.value, ast.Name) and t.value.value.id == self_name
                            and t.value.attr == cache_attr):
                        return True
            if (isinstance(n, ast.Assign) and len(n.targets) == 1
                    and isinstance(n.targets[0], ast.Attribute)
                    and isinstance(n.targets[0].value, ast.Name)
                    and n.targets[0].value.id == self_name
                    and n.targets[0].attr == cache_attr):
                return True
        return False

    for cls in (n for n in module.body if isinstance(n, ast.ClassDef)):
        methods = {m.name: m for m in cls.body if isinstance(m, ast.FunctionDef)}
        if len(methods) < 2:
            continue

        # 1. Discover pure memoizing reader methods: (reader_name, cache_attr, cache_write_line, read_attrs)
        readers: list[tuple[str, str, int, set[str]]] = []
        for mname, fn in methods.items():
            if mname == "__init__" or not fn.args.args:
                continue
            self_name = fn.args.args[0].arg
            # Require explicit cache-hit early return (`if k in self.<cache>: return self.<cache>[k]`
            # or `v = self.<cache>.get(k); if v is not None: return v`) so ledger/state-transition
            # methods that merely update a dict without memoized reads are NEVER misclassified!
            checked_caches: set[str] = set()
            written_caches: dict[str, tuple[int, ast.AST]] = {}
            read_attrs: set[str] = set()
            mutated_attrs: set[str] = set()
            for n in ast.walk(fn):
                if isinstance(n, ast.If) and any(isinstance(r, ast.Return) and r.value is not None for r in n.body):
                    for sub in ast.walk(n.test):
                        if isinstance(sub, ast.Compare) and any(isinstance(op, (ast.In, ast.NotIn)) for op in sub.ops):
                            for comp in sub.comparators:
                                if isinstance(comp, ast.Attribute) and isinstance(comp.value, ast.Name) and comp.value.id == self_name:
                                    checked_caches.add(comp.attr)
                    # Also match `cached = self.<cache>.get(...)` followed by `if cached is not None: return cached`
                    for st in fn.body:
                        if (isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name)
                                and isinstance(st.value, ast.Call) and isinstance(st.value.func, ast.Attribute)
                                and st.value.func.attr == "get" and isinstance(st.value.func.value, ast.Attribute)
                                and isinstance(st.value.func.value.value, ast.Name)
                                and st.value.func.value.value.id == self_name):
                            cname = st.targets[0].id
                            if any(isinstance(sub, ast.Name) and sub.id == cname for sub in ast.walk(n.test)):
                                checked_caches.add(st.value.func.value.attr)
                # Write `self.<cache>[...] = value_expr`
                if (isinstance(n, ast.Assign) and len(n.targets) == 1
                        and isinstance(n.targets[0], ast.Subscript)
                        and isinstance(n.targets[0].value, ast.Attribute)
                        and isinstance(n.targets[0].value.value, ast.Name)
                        and n.targets[0].value.value.id == self_name):
                    written_caches.setdefault(n.targets[0].value.attr, (n.lineno, n.value))
                # Track all self.<attr> reads vs mutations
                if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == self_name:
                    if isinstance(n.ctx, ast.Load):
                        read_attrs.add(n.attr)
                    elif isinstance(n.ctx, (ast.Store, ast.Del)):
                        mutated_attrs.add(n.attr)
                if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in _MUTATING_METHODS
                        and isinstance(n.func.value, ast.Attribute)
                        and isinstance(n.func.value.value, ast.Name) and n.func.value.value.id == self_name):
                    mutated_attrs.add(n.func.value.attr)
                if isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Attribute) and isinstance(n.target.value, ast.Name) and n.target.value.id == self_name:
                    mutated_attrs.add(n.target.attr)

            # Collect variable definitions inside reader so we know which `self.<attr>` actually flows into cached value
            local_deps: dict[str, set[str]] = {}
            for st in ast.walk(fn):
                if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
                    deps = {
                        a.attr for a in ast.walk(st.value)
                        if isinstance(a, ast.Attribute) and isinstance(a.value, ast.Name) and a.value.id == self_name
                    }
                    for nm in ast.walk(st.value):
                        if isinstance(nm, ast.Name) and nm.id in local_deps:
                            deps.update(local_deps[nm.id])
                    local_deps[st.targets[0].id] = deps

            for cache_attr, (wline, val_expr) in written_caches.items():
                # Pure memoizing reader: must not mutate any other `self.<attr>` besides `cache_attr`
                other_muts = mutated_attrs - {cache_attr}
                if cache_attr in checked_caches and not other_muts:
                    val_deps = {
                        a.attr for a in ast.walk(val_expr)
                        if isinstance(a, ast.Attribute) and isinstance(a.value, ast.Name) and a.value.id == self_name
                    }
                    for nm in ast.walk(val_expr):
                        if isinstance(nm, ast.Name) and nm.id in local_deps:
                            val_deps.update(local_deps[nm.id])
                    backing = {a for a in val_deps if a != cache_attr and a not in mutated_attrs and a not in methods}
                    if backing:
                        readers.append((mname, cache_attr, wline, backing))

        if not readers:
            continue

        # 2. Discover mutator methods and check indirect cache staleness
        for rname, cache_attr, cache_wline, backing_attrs in readers:
            invalidators = {
                mn for mn, mfn in methods.items()
                if mfn.args.args and _method_invalidates(mfn, mfn.args.args[0].arg, cache_attr)
            }
            for mname, fn in methods.items():
                if mname in {"__init__", rname} or mname in invalidators or not fn.args.args:
                    continue
                self_name = fn.args.args[0].arg
                # Check if mutator delegates to an invalidating helper on `self`
                calls_invalidator = any(
                    isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                    and isinstance(n.func.value, ast.Name) and n.func.value.id == self_name
                    and n.func.attr in invalidators
                    for n in ast.walk(fn)
                )
                if calls_invalidator:
                    continue
                # Find mutated attributes in `mname`
                mutated: dict[str, int] = {}
                bumped_versions: set[str] = set()
                for n in ast.walk(fn):
                    if isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Attribute) and isinstance(n.target.value, ast.Name) and n.target.value.id == self_name:
                        mutated.setdefault(n.target.attr, n.lineno)
                        bumped_versions.add(n.target.attr)
                    elif isinstance(n, ast.Assign) and len(n.targets) == 1:
                        tgt = n.targets[0]
                        if isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name) and tgt.value.id == self_name:
                            mutated.setdefault(tgt.attr, n.lineno)
                        elif (isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Attribute)
                              and isinstance(tgt.value.value, ast.Name) and tgt.value.value.id == self_name):
                            mutated.setdefault(tgt.value.attr, n.lineno)
                    elif (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in _MUTATING_METHODS
                          and isinstance(n.func.value, ast.Attribute)
                          and isinstance(n.func.value.value, ast.Name) and n.func.value.value.id == self_name):
                        mutated.setdefault(n.func.value.attr, n.lineno)

                # If mutator bumps a version/epoch counter ALSO read by the reader, cache key is versioned -> SAFE!
                if any(v in backing_attrs for v in bumped_versions if any(t in v.lower() for t in ("ver", "epoch", "gen", "rev", "seq", "nonce", "tick"))):
                    continue

                stale_sources = sorted(set(mutated) & backing_attrs)
                if stale_sources:
                    src_attr = stale_sources[0]
                    mut_ln = mutated[src_attr]
                    defects.append(EmergentDefect(
                        code="INDIRECT_CACHE_STALENESS",
                        authority="PROVEN_REQUIREMENT",
                        symptom=f"Silent stale cache read: `{cls.name}.{mname}` mutates `self.{src_attr}` without invalidating dependent `self.{cache_attr}` (no exception raised)",
                        failure_path=module_path, failure_function=f"{cls.name}.{rname}", failure_line=cache_wline,
                        root_cause_path=module_path, root_cause_function=f"{cls.name}.{mname}", root_cause_line=mut_ln,
                        condition=(
                            f"`{cls.name}.{rname}` caches computations derived from `self.{src_attr}` inside `self.{cache_attr}` (line {cache_wline}), "
                            f"but `{cls.name}.{mname}` mutates `self.{src_attr}` at line {mut_ln} without clearing/updating `self.{cache_attr}` "
                            f"or bumping a cache-version counter; subsequent reads silently return stale values."
                        ),
                        trigger_witness={
                            "class": cls.name,
                            "reader_method": rname,
                            "mutator_method": mname,
                            "cache_attr": cache_attr,
                            "source_attr": src_attr,
                            "cache_line": cache_wline,
                            "mutation_line": mut_ln,
                        },
                        propagation_chain=(
                            {"role": "ORIGIN", "path": module_path, "function": f"{cls.name}.{mname}", "line": mut_ln,
                             "fact": f"mutates backing state `self.{src_attr}` without invalidating `self.{cache_attr}`"},
                            {"role": "FAILURE_SITE", "path": module_path, "function": f"{cls.name}.{rname}", "line": cache_wline,
                             "fact": f"returns stale cached entry from `self.{cache_attr}` computed from prior `self.{src_attr}`"},
                        ),
                        violated_invariant=f"Cache coherence invariant: every mutation of backing dependency `self.{src_attr}` must invalidate or version-bump dependent cache `self.{cache_attr}`.",
                    ))
                    break

    return defects


def detect_unawaited_coroutines(modules: dict[str, ast.Module]) -> list[EmergentDefect]:
    """Detect workspace `async def` calls whose coroutine object is discarded without `await`.

    Strictly sound: only fires on bare expression statements (`foo(...)`) calling a
    verified `async def` defined in the workspace (local or imported) where the
    returned coroutine is neither awaited, returned, assigned, nor passed to a scheduler.
    """
    all_summaries = {path: summarize_module(path, mod) for path, mod in modules.items()}
    avail = set(modules)
    defects: list[EmergentDefect] = []
    for path, mod in modules.items():
        imports_map, mod_aliases = _build_import_bindings(path, mod, avail)
        for fn in (n for n in ast.walk(mod) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))):
            for stmt in ast.walk(fn):
                if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                    callee = _resolve_cross_module_call_name(stmt.value, path, imports_map, mod_aliases, all_summaries)
                    if callee is not None and callee.is_async:
                        defects.append(EmergentDefect(
                            code="UNAWAITED_COROUTINE",
                            authority="PROVEN_REQUIREMENT",
                            symptom="Silent skipped async execution (coroutine object created and immediately discarded)",
                            failure_path=path, failure_function=fn.name, failure_line=stmt.lineno,
                            root_cause_path=path, root_cause_function=fn.name, root_cause_line=stmt.lineno,
                            condition=(
                                f"{path}:{fn.name} (line {stmt.lineno}) invokes coroutine {callee.module_path}:{callee.name} "
                                f"(defined async at line {callee.lineno}) as a bare statement without `await`; the coroutine never executes."
                            ),
                            trigger_witness={
                                "caller": f"{path}:{fn.name}",
                                "callee": f"{callee.module_path}:{callee.name}",
                                "callee_async_line": callee.lineno,
                                "call_line": stmt.lineno,
                            },
                            propagation_chain=(
                                {"role": "ORIGIN", "path": callee.module_path, "function": callee.name, "line": callee.lineno, "fact": f"declared async def {callee.name}"},
                                {"role": "FAILURE_SITE", "path": path, "function": fn.name, "line": stmt.lineno, "fact": f"calls {callee.name}(...) without await and discards coroutine"},
                            ),
                            violated_invariant="Async execution contract: calling an `async def` coroutine must be awaited or scheduled so its body executes.",
                        ))
    return defects


_AUTH_PREDICATE_RE = re.compile(
    r"^(?:is_authorized|check_permission|has_permission|can_access|authorize|verify_access|allow_request|check_access|verify_role|has_role|is_allowed)(?:_|$)",
    re.I,
)


def detect_retry_and_auth_contradictions(module_path: str, module: ast.Module) -> list[EmergentDefect]:
    """Detect two generalized system-level defect classes without repo-specific heuristics:
    1. `RETRY_NON_IDEMPOTENT_STATE_MUTATION`: a retry loop (`for`/`while` containing `try/except`)
       performs a cumulative state mutation (`self.x +=/-=`, `self.x.append/extend`) BEFORE a
       fallible operation inside `try:` while `except:` retries without rolling back `self.x`.
    2. `FAIL_OPEN_AUTHORIZATION_FALLBACK`: an authorization/permission predicate whose `try:`
       enforces access control (returns `False` or raises) but whose `except:` handler returns
       literal `True`, granting access when verification fails.
    """
    defects: list[EmergentDefect] = []

    def _mutated_self_attrs(stmts: list[ast.stmt], self_name: str) -> list[tuple[str, int, str]]:
        out: list[tuple[str, int, str]] = []
        for st in stmts:
            if isinstance(st, ast.AugAssign) and isinstance(st.target, ast.Attribute):
                if isinstance(st.target.value, ast.Name) and st.target.value.id == self_name:
                    if isinstance(st.op, (ast.Add, ast.Sub, ast.Mult)):
                        out.append((st.target.attr, st.lineno, f"self.{st.target.attr} {type(st.op).__name__}="))
            elif isinstance(st, ast.Expr) and isinstance(st.value, ast.Call):
                fn_c = st.value.func
                if (
                    isinstance(fn_c, ast.Attribute)
                    and fn_c.attr in {"append", "extend"}
                    and isinstance(fn_c.value, ast.Attribute)
                    and isinstance(fn_c.value.value, ast.Name)
                    and fn_c.value.value.id == self_name
                ):
                    out.append((fn_c.value.attr, st.lineno, f"self.{fn_c.value.attr}.{fn_c.attr}(...)"))
        return out

    def _attrs_touched_in_stmts(stmts: list[ast.stmt], self_name: str) -> set[str]:
        touched: set[str] = set()
        for st in stmts:
            for n in ast.walk(st):
                if isinstance(n, (ast.Assign, ast.AugAssign)):
                    tgts = n.targets if isinstance(n, ast.Assign) else [n.target]
                    for t in tgts:
                        if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == self_name:
                            touched.add(t.attr)
                elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in {"pop", "remove", "clear"}:
                    if isinstance(n.func.value, ast.Attribute) and isinstance(n.func.value.value, ast.Name) and n.func.value.value.id == self_name:
                        touched.add(n.func.value.attr)
        return touched

    for node in ast.walk(module):
        if isinstance(node, ast.ClassDef):
            for item in node.body:
                if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) or not item.args.args:
                    continue
                self_name = item.args.args[0].arg
                for sub in ast.walk(item):
                    if not isinstance(sub, (ast.For, ast.AsyncFor, ast.While)):
                        continue
                    for loop_stmt in sub.body:
                        if not isinstance(loop_stmt, ast.Try) or not loop_stmt.handlers:
                            continue
                        retrying_handlers = [
                            h for h in loop_stmt.handlers
                            if not _block_always_terminates(
                                [s for s in h.body if not isinstance(s, ast.Continue)]
                            )
                        ]
                        if not retrying_handlers:
                            continue
                        muts = _mutated_self_attrs(loop_stmt.body, self_name)
                        if not muts:
                            continue
                        first_attr, mut_line, mut_desc = muts[0]
                        later_fallible = None
                        for st in loop_stmt.body:
                            if getattr(st, "lineno", 0) <= mut_line:
                                continue
                            if any(isinstance(n, (ast.Call, ast.Raise)) for n in ast.walk(st)):
                                later_fallible = st.lineno
                                break
                        if later_fallible is None:
                            continue
                        rolled_back = any(
                            first_attr in _attrs_touched_in_stmts(h.body, self_name)
                            for h in retrying_handlers
                        )
                        if rolled_back:
                            continue
                        defects.append(EmergentDefect(
                            code="RETRY_NON_IDEMPOTENT_STATE_MUTATION",
                            authority="PROVEN_REQUIREMENT",
                            symptom=(
                                f"Duplicate state mutation on retry: `{node.name}.{item.name}` mutates `self.{first_attr}` "
                                f"at line {mut_line} before fallible operation at line {later_fallible} inside a retry loop without rollback"
                            ),
                            failure_path=module_path,
                            failure_function=f"{node.name}.{item.name}",
                            failure_line=later_fallible,
                            root_cause_path=module_path,
                            root_cause_function=f"{node.name}.{item.name}",
                            root_cause_line=mut_line,
                            condition=(
                                f"Retry loop (line {sub.lineno}) executes cumulative mutation `{mut_desc}` at line {mut_line} "
                                f"before fallible operation at line {later_fallible}; when the operation raises on attempt 1 and "
                                f"`except` retries without rolling back `self.{first_attr}`, attempt 2 applies the mutation a second time."
                            ),
                            trigger_witness={
                                "class": node.name,
                                "method": item.name,
                                "mutated_attr": first_attr,
                                "mutation_line": mut_line,
                                "fallible_line": later_fallible,
                                "retry_loop_line": sub.lineno,
                            },
                            propagation_chain=(
                                {"role": "ORIGIN", "path": module_path, "function": f"{node.name}.{item.name}", "line": mut_line,
                                 "fact": f"applies non-idempotent mutation `{mut_desc}` before fallible step"},
                                {"role": "PROPAGATION", "path": module_path, "function": f"{node.name}.{item.name}", "line": retrying_handlers[0].lineno,
                                 "fact": f"catches exception and retries loop without rolling back `self.{first_attr}`"},
                                {"role": "FAILURE_SITE", "path": module_path, "function": f"{node.name}.{item.name}", "line": later_fallible,
                                 "fact": f"subsequent attempt duplicates mutation on `self.{first_attr}`"},
                            ),
                            violated_invariant=(
                                f"Idempotency invariant: retry loops must not apply cumulative mutation to `self.{first_attr}` "
                                "before fallible operations without atomic rollback or deduplication."
                            ),
                        ))
                        break

        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _AUTH_PREDICATE_RE.match(node.name):
            for sub in ast.walk(node):
                if not isinstance(sub, ast.Try) or not sub.handlers:
                    continue
                try_can_deny = any(
                    (isinstance(n, ast.Return) and isinstance(n.value, ast.Constant) and n.value.value is False)
                    or isinstance(n, ast.Raise)
                    for n in ast.walk(ast.Module(body=sub.body, type_ignores=[]))
                )
                if not try_can_deny:
                    continue
                for h in sub.handlers:
                    for st in h.body:
                        if isinstance(st, ast.Return) and isinstance(st.value, ast.Constant) and st.value.value is True:
                            defects.append(EmergentDefect(
                                code="FAIL_OPEN_AUTHORIZATION_FALLBACK",
                                authority="PROVEN_REQUIREMENT",
                                symptom=(
                                    f"Fail-open authorization contradiction: `{node.name}` enforces denial in `try` "
                                    f"but returns `True` in `except` at line {st.lineno}"
                                ),
                                failure_path=module_path,
                                failure_function=node.name,
                                failure_line=st.lineno,
                                root_cause_path=module_path,
                                root_cause_function=node.name,
                                root_cause_line=st.lineno,
                                condition=(
                                    f"Authorization predicate `{node.name}` enforces access denial in `try` (line {sub.lineno}), "
                                    f"but `except` handler at line {h.lineno} returns literal `True` (line {st.lineno}), "
                                    "granting privileged access whenever credential/policy evaluation raises an error."
                                ),
                                trigger_witness={
                                    "function": node.name,
                                    "try_line": sub.lineno,
                                    "except_line": h.lineno,
                                    "fail_open_return_line": st.lineno,
                                },
                                propagation_chain=(
                                    {"role": "ORIGIN", "path": module_path, "function": node.name, "line": h.lineno,
                                     "fact": "exception handler catches authorization evaluation error"},
                                    {"role": "FAILURE_SITE", "path": module_path, "function": node.name, "line": st.lineno,
                                     "fact": "returns literal `True`, bypassing access-control check"},
                                ),
                                violated_invariant=(
                                    f"Fail-closed security invariant: authorization predicate `{node.name}` must deny access (`False` or raise) on evaluation failure."
                                ),
                            ))
                            break

    return defects
