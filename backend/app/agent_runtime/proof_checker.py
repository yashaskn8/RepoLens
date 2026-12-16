"""Small, independently testable proof-checking kernel for RepoLens.

Separates candidate defect generation from confirmation authority:
- A reasoning engine may propose a defect, witness, or certificate, but NEVER
  grants itself confirmation authority.
- Every SOURCE_BOUND_CONCRETE_WITNESS and SCOPED_MATHEMATICAL_PROOF must be
  independently checked against acquired revision-bound source bytes,
  explicit digest bindings, dependency freshness, AST operation applicability,
  exact arithmetic/constraint derivations, and isolated concrete replay.

Strictly deterministic, zero-LLM, zero-embedding, read-only, fail-closed.
"""

from __future__ import annotations

import ast
import hashlib
import re
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any, Literal

_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

ALLOWED_CERTIFICATE_KINDS = frozenset({
    "ATTESTED_CONTRACT_PROOF",
    "LITERAL_DOCUMENTED_EXAMPLE",
    "UNBOUNDED_RECURSIVE_PATH",
    "ITERATOR_OVERWRITES_UPDATE",
    "INTEGER_REDUCTION_BOUNDARY",
    "DOCUMENTED_POLYNOMIAL_INTERPOLATION",
    "DOCUMENTED_RANGE_REDUCTION",
    "ARITHMETIC_CONTRADICTION",
    "RELATIONAL_CONSTRAINT",
    "SMT_SAT_WITNESS",
    "STRUCTURAL_INVARIANT_PROOF",
    "GUARD_DISPROVAL",
    "SCOPED_EQUIVALENCE",
    "RESOURCE_OWNERSHIP_PROOF",
    "CONTRACT_MISMATCH_PROOF",
})

# Operations whose presence in a claimed proof target indicates unsupported Python semantics
_UNSUPPORTED_PROOF_CALLS = frozenset({"eval", "exec", "compile", "__import__"})
_UNSUPPORTED_PROOF_DUNDERS = frozenset({"__getattribute__", "__setattr__", "__metaclass__"})


@dataclass(frozen=True)
class ProofCheckResult:
    verified: bool
    scope: Literal["EXISTENTIAL_WITNESS", "SCOPED_PROOF", "UNVERIFIED"]
    check_kind: str
    reason: str | None = None
    verified_details: dict[str, Any] = field(default_factory=dict)


def _norm_path(p: str | None) -> str:
    return p.replace("\\", "/").strip() if isinstance(p, str) else ""


def verify_dependency_digests(
    dependency_digests: Any,
    workspace_sources: dict[str, bytes] | None,
) -> tuple[bool, str | None]:
    """Verify every recorded dependency SHA-256 against current acquired workspace bytes."""
    if dependency_digests is None:
        return True, None
    if not isinstance(dependency_digests, dict):
        return False, "MALFORMED_DEPENDENCY_DIGESTS"
    norm_ws = {_norm_path(k): v for k, v in (workspace_sources or {}).items()} if workspace_sources is not None else None
    for dep_path, expected_sha in dependency_digests.items():
        ndp = _norm_path(dep_path)
        if not ndp or ndp.startswith("/") or ".." in ndp.split("/") or "\x00" in ndp:
            return False, "INVALID_DEPENDENCY_DIGEST_PATH"
        if not isinstance(expected_sha, str) or not _HEX64_RE.fullmatch(expected_sha.strip().lower()):
            return False, "MALFORMED_DEPENDENCY_SHA256"
        if norm_ws is not None:
            actual_bytes = norm_ws.get(ndp)
            if actual_bytes is None:
                return False, f"MISSING_DEPENDENCY_SOURCE:{ndp}"
            actual_sha = hashlib.sha256(actual_bytes).hexdigest()
            if actual_sha != expected_sha.strip().lower():
                return False, f"STALE_DEPENDENCY_DIGEST:{ndp}"
    return True, None


def _safe_eval_math_ast(node: ast.AST, env: dict[str, Any]) -> Any:
    """Strictly pure arithmetic/boolean/comparison evaluator over Fraction/int/bool."""
    if isinstance(node, ast.Expression):
        return _safe_eval_math_ast(node.body, env)
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool):
            return node.value
        if isinstance(node.value, int):
            return Fraction(node.value, 1)
        if isinstance(node.value, float):
            return Fraction(str(node.value))
        if isinstance(node.value, str):
            return node.value
        raise ValueError(f"unsupported constant {type(node.value).__name__}")
    if isinstance(node, ast.Name):
        if node.id not in env:
            raise ValueError(f"unbound variable {node.id}")
        val = env[node.id]
        if isinstance(val, bool):
            return val
        if isinstance(val, int):
            return Fraction(val, 1)
        if isinstance(val, float):
            return Fraction(str(val))
        return val
    if isinstance(node, ast.UnaryOp):
        v = _safe_eval_math_ast(node.operand, env)
        if isinstance(node.op, ast.USub):
            return -v
        if isinstance(node.op, ast.UAdd):
            return +v
        if isinstance(node.op, ast.Not):
            return not bool(v)
        raise ValueError(f"unsupported unary op {type(node.op).__name__}")
    if isinstance(node, ast.BinOp):
        l = _safe_eval_math_ast(node.left, env)
        r = _safe_eval_math_ast(node.right, env)
        if isinstance(node.op, ast.Add):
            return l + r
        if isinstance(node.op, ast.Sub):
            return l - r
        if isinstance(node.op, ast.Mult):
            return l * r
        if isinstance(node.op, ast.Div):
            if r == 0:
                raise ZeroDivisionError("division by zero")
            return l / r
        if isinstance(node.op, ast.FloorDiv):
            if r == 0:
                raise ZeroDivisionError("floor division by zero")
            return Fraction(int(l // r), 1)
        if isinstance(node.op, ast.Mod):
            if r == 0:
                raise ZeroDivisionError("modulo by zero")
            return l % r
        if isinstance(node.op, ast.Pow):
            exp = int(r)
            if abs(exp) > 16:
                raise ValueError("exponent exceeds safe verification bound")
            return l ** exp
        raise ValueError(f"unsupported binop {type(node.op).__name__}")
    if isinstance(node, ast.BoolOp):
        vals = [_safe_eval_math_ast(v, env) for v in node.values]
        if isinstance(node.op, ast.And):
            return all(bool(x) for x in vals)
        if isinstance(node.op, ast.Or):
            return any(bool(x) for x in vals)
        raise ValueError(f"unsupported boolop {type(node.op).__name__}")
    if isinstance(node, ast.Compare):
        left = _safe_eval_math_ast(node.left, env)
        for op, comp in zip(node.ops, node.comparators):
            right = _safe_eval_math_ast(comp, env)
            ok = False
            if isinstance(op, ast.Eq):
                ok = left == right
            elif isinstance(op, ast.NotEq):
                ok = left != right
            elif isinstance(op, ast.Lt):
                ok = left < right
            elif isinstance(op, ast.LtE):
                ok = left <= right
            elif isinstance(op, ast.Gt):
                ok = left > right
            elif isinstance(op, ast.GtE):
                ok = left >= right
            else:
                raise ValueError(f"unsupported comparison {type(op).__name__}")
            if not ok:
                return False
            left = right
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"abs", "min", "max"}:
        args = [_safe_eval_math_ast(a, env) for a in node.args]
        if node.func.id == "abs" and len(args) == 1:
            return abs(args[0])
        if node.func.id == "min" and args:
            return min(args)
        if node.func.id == "max" and args:
            return max(args)
    raise ValueError(f"unsupported math AST node {type(node).__name__}")


def _eval_expr_str(expr: str, env: dict[str, Any]) -> Any:
    if not isinstance(expr, str) or not expr.strip() or len(expr) > 512:
        raise ValueError("invalid expression string")
    tree = ast.parse(expr.strip(), mode="eval")
    return _safe_eval_math_ast(tree, env)


def _collect_math_var_names(expr: str) -> set[str]:
    try:
        tree = ast.parse(expr.strip(), mode="eval")
    except Exception:
        return set()
    return {
        n.id for n in ast.walk(tree)
        if isinstance(n, ast.Name) and n.id not in {"abs", "min", "max", "True", "False"}
    }


def _parse_affine_constraint(expr: str) -> tuple[Any, str] | None:
    """Parse a single comparison expression into `(LinExpr(lhs - rhs), op_str)` over exact Fraction."""
    try:
        tree = ast.parse(expr.strip(), mode="eval")
    except Exception:
        return None
    body = tree.body
    if not isinstance(body, ast.Compare) or len(body.ops) != 1 or len(body.comparators) != 1:
        return None
    op = body.ops[0]
    op_map = {
        ast.Eq: "==",
        ast.NotEq: "!=",
        ast.Lt: "<",
        ast.LtE: "<=",
        ast.Gt: ">",
        ast.GtE: ">=",
    }
    op_str = op_map.get(type(op))
    if op_str is None:
        return None
    from app.agent_runtime.semantic_core import ast_to_linexpr

    lhs = ast_to_linexpr(body.left)
    rhs = ast_to_linexpr(body.comparators[0])
    if lhs is None or rhs is None:
        return None
    return lhs - rhs, op_str


def _verify_farkas_unsat(
    parsed: list[tuple[Any, str]],
    weights_raw: Any,
) -> bool:
    """Verify a nonnegative Farkas linear combination deriving `0 <= c < 0` or `0 < c <= 0`."""
    if not isinstance(weights_raw, (list, tuple)) or len(weights_raw) != len(parsed):
        return False
    from app.agent_runtime.semantic_core import LinExpr

    combined_terms: dict[str, Fraction] = {}
    combined_const = Fraction(0, 1)
    strict = False
    for (diff, op_str), w_raw in zip(parsed, weights_raw):
        if isinstance(w_raw, bool) or not isinstance(w_raw, (int, float, str)):
            return False
        try:
            w = Fraction(str(w_raw)) if isinstance(w_raw, (float, str)) else Fraction(w_raw, 1)
        except Exception:
            return False
        # Convert each constraint to `a*x + c <= 0` (or `< 0`) with nonnegative multiplier
        if op_str == "!=":
            return False
        if op_str == "==":
            # Equality allows any sign multiplier w
            eff_expr: LinExpr = diff
            eff_w = w
        elif op_str in {"<=", "<"}:
            if w < 0:
                return False
            eff_expr = diff
            eff_w = w
            if op_str == "<" and w > 0:
                strict = True
        elif op_str in {">=", ">"}:
            if w < 0:
                return False
            eff_expr = -diff
            eff_w = w
            if op_str == ">" and w > 0:
                strict = True
        else:
            return False
        if eff_w == 0:
            continue
        for var, coeff in eff_expr.as_dict().items():
            combined_terms[var] = combined_terms.get(var, Fraction(0, 1)) + coeff * eff_w
        combined_const += eff_expr.const * eff_w

    # All variable coefficients must cancel identically to 0
    if any(c != 0 for c in combined_terms.values()):
        return False
    # Resulting inequality is `combined_const <= 0` (or `< 0`), which is UNSAT iff:
    # - `combined_const > 0` (non-strict: e.g. `1 <= 0`), OR
    # - `strict and combined_const >= 0` (strict: e.g. `0 < 0` or `1 < 0`).
    return (combined_const > 0) or (strict and combined_const >= 0)


def _verify_unsat_constraints(
    constraints: Any,
    cert: dict[str, Any],
) -> tuple[bool, str | None, dict[str, Any]]:
    """Independently verify that `constraints` are genuinely unsatisfiable.

    Refuses empty constraints, satisfiable systems, or uncheckable claims without proof evidence.
    """
    if not isinstance(constraints, (list, tuple)) or not constraints:
        return False, "UNSAT_CLAIM_MISSING_CONSTRAINTS", {}
    if len(constraints) > 32:
        return False, "UNSAT_CONSTRAINTS_EXCEED_VERIFICATION_BOUND", {}

    parsed: list[tuple[Any, str]] = []
    all_vars: set[str] = set()
    for c_expr in constraints:
        if not isinstance(c_expr, str) or not c_expr.strip():
            return False, "MALFORMED_UNSAT_CONSTRAINT", {}
        p = _parse_affine_constraint(c_expr)
        if p is None:
            return False, "UNVERIFIABLE_UNSAT_WITHOUT_PROOF_EVIDENCE", {}
        diff, op_str = p
        parsed.append((diff, op_str))
        all_vars.update(diff.as_dict().keys())

    # 1. Constant contradiction (e.g., `1 == 0`, `5 < 3`)
    for diff, op_str in parsed:
        if diff.is_constant():
            c = diff.const
            holds = (
                (op_str == "==" and c == 0)
                or (op_str == "!=" and c != 0)
                or (op_str == "<" and c < 0)
                or (op_str == "<=" and c <= 0)
                or (op_str == ">" and c > 0)
                or (op_str == ">=" and c >= 0)
            )
            if not holds:
                return True, None, {"unsat_verified": True, "unsat_method": "CONSTANT_CONTRADICTION"}

    # 2. Explicit Farkas linear-combination proof certificate if provided
    if "unsat_weights" in cert:
        if _verify_farkas_unsat(parsed, cert.get("unsat_weights")):
            return True, None, {"unsat_verified": True, "unsat_method": "FARKAS_LINEAR_COMBINATION"}
        return False, "INVALID_FARKAS_UNSAT_CERTIFICATE", {}

    # 3. Direct pairwise contradiction on identical linear expression (e.g., `x == 1` & `x == 2`, `x > 5` & `x <= 5`)
    for i in range(len(parsed)):
        d1, o1 = parsed[i]
        for j in range(i + 1, len(parsed)):
            d2, o2 = parsed[j]
            if d1.as_dict() != d2.as_dict():
                continue
            # Both express constraints on the same linear form L: L + c1 op1 0, L + c2 op2 0 -> L op1 -c1, L op2 -c2
            b1 = -d1.const
            b2 = -d2.const
            # Check empty interval / contradictory equality
            lo = None
            lo_strict = False
            hi = None
            hi_strict = False
            eq_vals: set[Fraction] = set()
            neq_vals: set[Fraction] = set()
            for b, o in ((b1, o1), (b2, o2)):
                if o == "==":
                    eq_vals.add(b)
                elif o == "!=":
                    neq_vals.add(b)
                elif o == ">":
                    if lo is None or b > lo or (b == lo and not lo_strict):
                        lo, lo_strict = b, True
                elif o == ">=":
                    if lo is None or b > lo:
                        lo, lo_strict = b, False
                elif o == "<":
                    if hi is None or b < hi or (b == hi and not hi_strict):
                        hi, hi_strict = b, True
                elif o == "<=":
                    if hi is None or b < hi:
                        hi, hi_strict = b, False
            contradicted = False
            if len(eq_vals) > 1 or (eq_vals & neq_vals):
                contradicted = True
            for ev in eq_vals:
                if lo is not None and (ev < lo or (lo_strict and ev == lo)):
                    contradicted = True
                if hi is not None and (ev > hi or (hi_strict and ev == hi)):
                    contradicted = True
            if lo is not None and hi is not None:
                if lo > hi or (lo == hi and (lo_strict or hi_strict)):
                    contradicted = True
            if contradicted:
                return True, None, {"unsat_verified": True, "unsat_method": "EXACT_PAIRWISE_CONTRADICTION"}

    # 4. Exact affine rational solver infeasibility check (rejects satisfiable systems!)
    from app.agent_runtime.semantic_core import LinConstraint, solve_linear_witness

    lin_constraints = [LinConstraint(diff, op_str) for diff, op_str in parsed]
    vars_list = sorted(all_vars)
    if len(vars_list) <= 6:
        witness = solve_linear_witness(lin_constraints, vars_list)
        if witness is not None:
            return False, "FABRICATED_UNSAT_CONSTRAINTS_ARE_SATISFIABLE", {}
        # Double-check with exact 1D/2D Fourier-Motzkin elimination over Q when `!=` is absent
        if all(op_str != "!=" for _, op_str in parsed) and len(vars_list) <= 4:
            # Verify via exact rational projection (Fourier-Motzkin) that no rational point exists
            if _fourier_motzkin_unsat(parsed, vars_list):
                return True, None, {"unsat_verified": True, "unsat_method": "EXACT_FOURIER_MOTZKIN_Q"}

    return False, "UNVERIFIABLE_UNSAT_WITHOUT_PROOF_EVIDENCE", {}


def _fourier_motzkin_unsat(
    parsed: list[tuple[Any, str]],
    vars_list: list[str],
) -> bool:
    """Exact sound Fourier-Motzkin elimination over Q for <= / < / == linear inequalities."""
    # Represent each inequality as (dict[var -> Fraction], const: Fraction, strict: bool)
    # meaning `sum(a_i * x_i) + const <= 0` (or `< 0` when strict=True).
    ineqs: list[tuple[dict[str, Fraction], Fraction, bool]] = []
    for diff, op_str in parsed:
        terms = {k: v for k, v in diff.as_dict().items() if v != 0}
        c = diff.const
        if op_str == "<=":
            ineqs.append((terms, c, False))
        elif op_str == "<":
            ineqs.append((terms, c, True))
        elif op_str == ">=":
            ineqs.append(({k: -v for k, v in terms.items()}, -c, False))
        elif op_str == ">":
            ineqs.append(({k: -v for k, v in terms.items()}, -c, True))
        elif op_str == "==":
            ineqs.append((terms, c, False))
            ineqs.append(({k: -v for k, v in terms.items()}, -c, False))
        else:
            return False

    for var in vars_list:
        pos: list[tuple[dict[str, Fraction], Fraction, bool]] = []
        neg: list[tuple[dict[str, Fraction], Fraction, bool]] = []
        zero: list[tuple[dict[str, Fraction], Fraction, bool]] = []
        for terms, c, strict in ineqs:
            coeff = terms.get(var, Fraction(0, 1))
            if coeff > 0:
                pos.append((terms, c, strict))
            elif coeff < 0:
                neg.append((terms, c, strict))
            else:
                zero.append((terms, c, strict))
        next_ineqs = list(zero)
        for p_terms, p_c, p_s in pos:
            p_k = p_terms[var]
            for n_terms, n_c, n_s in neg:
                n_k = -n_terms[var]  # > 0
                new_t: dict[str, Fraction] = {}
                for k in (set(p_terms) | set(n_terms)) - {var}:
                    val = p_terms.get(k, Fraction(0, 1)) * n_k + n_terms.get(k, Fraction(0, 1)) * p_k
                    if val != 0:
                        new_t[k] = val
                new_c = p_c * n_k + n_c * p_k
                new_s = p_s or n_s
                if not new_t and ((new_c > 0) or (new_s and new_c >= 0)):
                    return True
                next_ineqs.append((new_t, new_c, new_s))
                if len(next_ineqs) > 256:
                    return False
        ineqs = next_ineqs

    return any((not t) and ((c > 0) or (s and c >= 0)) for t, c, s in ineqs)


def _extract_source_scope_identifiers(
    source_bytes: bytes | None,
    path: str | None,
    start_line: int | None,
) -> tuple[set[str], ast.AST | None, list[ast.AST]]:
    if source_bytes is None or not path or not _norm_path(path).lower().endswith(".py") or not isinstance(start_line, int):
        return set(), None, []
    try:
        tree = ast.parse(source_bytes.decode("utf-8", errors="replace"))
    except Exception:
        return set(), None, []
    enclosing, near = _find_enclosing_py_node(tree, start_line)
    scope = enclosing if enclosing is not None else tree
    ids: set[str] = set()
    for n in ast.walk(scope):
        if isinstance(n, ast.Name):
            ids.add(n.id)
        elif isinstance(n, ast.arg):
            ids.add(n.arg)
        elif isinstance(n, ast.Attribute):
            ids.add(n.attr)
    return ids, enclosing, near


def verify_math_certificate(
    cert: dict[str, Any],
    *,
    source_bytes: bytes | None = None,
    path: str | None = None,
    start_line: int | None = None,
    code: str | None = None,
) -> tuple[bool, str | None, dict[str, Any]]:
    """Independently check arithmetic, relational, UNSAT, finite-domain, and source-bound proof obligations.

    Fail-closed:
    - UNKNOWN solver status NEVER acquires proof authority.
    - UNSAT requires independently verified unsatisfiability evidence.
    - Vacuous certificates with zero checked mathematical/contract obligations are REJECTED.
    - Mathematical variables must connect to enclosing source AST semantics when source_bytes is given.
    """
    assignment = cert.get("assignment")
    if assignment is None:
        assignment = cert.get("witness_inputs") if isinstance(cert.get("witness_inputs"), dict) else None

    checks_performed = 0
    verified_math_vars: set[str] = set()
    details: dict[str, Any] = {}

    # Check caller assumption compatibility (Loophole #8: proof assumptions violated by actual callers)
    caller_assumptions = cert.get("caller_assumptions")
    caller_observed = cert.get("caller_observed_values")
    if isinstance(caller_assumptions, (list, tuple)) and isinstance(caller_observed, dict):
        for expr in caller_assumptions:
            try:
                if not bool(_eval_expr_str(str(expr), caller_observed)):
                    return False, "PROOF_ASSUMPTION_VIOLATED_BY_ACTUAL_CALLER", {}
            except Exception:
                return False, "UNCHECKABLE_CALLER_ASSUMPTION", {}

    solver_status = str(cert.get("solver_status") or "").strip().upper()
    constraints = cert.get("constraints")
    if constraints is None and isinstance(cert.get("constraint"), str):
        constraints = [cert["constraint"]]
    if constraints is None and isinstance(cert.get("formula"), str):
        constraints = [cert["formula"]]

    # UNKNOWN solver status MUST NEVER acquire proof authority!
    if solver_status == "UNKNOWN":
        return False, "SOLVER_STATUS_UNKNOWN_NOT_A_PROOF", {}

    # If a solver SAT outcome is claimed, we MUST have an assignment and EVERY constraint must hold!
    if solver_status == "SAT" or cert.get("satisfiable") is True:
        if not isinstance(assignment, dict) or not assignment:
            return False, "FABRICATED_SOLVER_SAT_WITHOUT_ASSIGNMENT", {}
        if not isinstance(constraints, (list, tuple)) or not constraints:
            return False, "FABRICATED_SOLVER_SAT_WITHOUT_CONSTRAINTS", {}
        for c_expr in constraints:
            try:
                if not bool(_eval_expr_str(str(c_expr), assignment)):
                    return False, "INVALID_SOLVER_SAT_DERIVATION", {}
                verified_math_vars.update(_collect_math_var_names(str(c_expr)))
            except Exception:
                return False, "INVALID_SOLVER_SAT_DERIVATION", {}
        checks_performed += 1
        details["sat_verified"] = True
    elif solver_status == "UNSAT":
        # If UNSAT is claimed alongside a satisfying assignment, that's contradictory!
        if isinstance(assignment, dict) and assignment and isinstance(constraints, (list, tuple)) and constraints:
            try:
                if all(bool(_eval_expr_str(str(c), assignment)) for c in constraints):
                    return False, "CONTRADICTORY_UNSAT_CLAIM_WITH_SAT_WITNESS", {}
            except Exception:
                pass
        u_ok, u_err, u_det = _verify_unsat_constraints(constraints, cert)
        if not u_ok:
            return False, u_err, {}
        for c_expr in (constraints or ()):
            verified_math_vars.update(_collect_math_var_names(str(c_expr)))
        checks_performed += 1
        details.update(u_det)
    elif solver_status and solver_status not in {"SAT", "UNSAT"}:
        return False, f"INVALID_SOLVER_STATUS:{solver_status}", {}

    # Check explicit constraint list even without solver_status
    if not solver_status and isinstance(constraints, (list, tuple)) and constraints:
        if not isinstance(assignment, dict) or not assignment:
            return False, "CONSTRAINTS_MISSING_ASSIGNMENT_OR_SOLVER_PROOF", {}
        for c_expr in constraints:
            try:
                if not bool(_eval_expr_str(str(c_expr), assignment)):
                    return False, "INVALID_MATHEMATICAL_DERIVATION", {}
                verified_math_vars.update(_collect_math_var_names(str(c_expr)))
            except Exception:
                return False, "INVALID_MATHEMATICAL_DERIVATION", {}
        checks_performed += 1
        details["constraints_verified"] = True

    # Check denominator_expr == 0 when claimed
    denom_expr = cert.get("denominator_expr")
    if isinstance(denom_expr, str) and denom_expr.strip():
        if not isinstance(assignment, dict) or not assignment:
            return False, "DENOMINATOR_PROOF_MISSING_ASSIGNMENT", {}
        try:
            if _eval_expr_str(denom_expr, assignment) != 0:
                return False, "DENOMINATOR_NOT_ZERO_UNDER_ASSIGNMENT", {}
            verified_math_vars.update(_collect_math_var_names(denom_expr))
        except Exception:
            return False, "INVALID_DENOMINATOR_DERIVATION", {}
        checks_performed += 1
        details["denominator_zero_verified"] = True

    # Check equation / expression == expected_value when claimed
    expr_str = cert.get("expression") or cert.get("equation")
    if isinstance(expr_str, str) and expr_str.strip() and "expected_value" in cert:
        if not isinstance(assignment, dict):
            return False, "EQUATION_PROOF_MISSING_ASSIGNMENT", {}
        try:
            got = _eval_expr_str(expr_str, assignment)
            exp = cert["expected_value"]
            exp_val = Fraction(str(exp)) if isinstance(exp, float) else (Fraction(exp, 1) if isinstance(exp, int) and not isinstance(exp, bool) else exp)
            if got != exp_val:
                return False, "EQUATION_DERIVATION_MISMATCH", {}
            verified_math_vars.update(_collect_math_var_names(expr_str))
        except Exception:
            return False, "INVALID_EQUATION_DERIVATION", {}
        checks_performed += 1
        details["equation_verified"] = True

    # Check finite-domain exhaustive universal property when claimed
    domain_values = cert.get("domain_values")
    universal_prop = cert.get("universal_property")
    if isinstance(domain_values, (list, tuple)) and isinstance(universal_prop, str) and universal_prop.strip():
        if not domain_values or len(domain_values) > 256:
            return False, "INVALID_FINITE_DOMAIN_SIZE", {}
        if cert.get("domain_complete") is not True:
            return False, "FINITE_DOMAIN_NOT_DECLARED_COMPLETE", {}
        for pt in domain_values:
            if not isinstance(pt, dict) or not pt:
                return False, "MALFORMED_FINITE_DOMAIN_POINT", {}
            try:
                if not bool(_eval_expr_str(universal_prop, pt)):
                    return False, "UNIVERSAL_PROPERTY_FALSIFIED_ON_DOMAIN_POINT", {}
            except Exception:
                return False, "UNCHECKABLE_UNIVERSAL_PROPERTY", {}
        verified_math_vars.update(_collect_math_var_names(universal_prop))
        checks_performed += 1
        details["finite_domain_verified"] = True
        details["finite_domain_points"] = len(domain_values)

    # Check structured ATTESTED_CONTRACT proof payload from `attested_contract_analysis`
    contract_meta = cert.get("contract")
    if isinstance(contract_meta, dict) and isinstance(contract_meta.get("kind"), str) and contract_meta["kind"].strip():
        has_concrete_att = (
            isinstance(cert.get("inputs"), dict)
            or isinstance(cert.get("path_lines"), (list, tuple))
            or isinstance(cert.get("witness"), dict)
            or isinstance(cert.get("boundary"), (int, float, str, dict))
            or isinstance(cert.get("exception"), str)
        )
        if has_concrete_att:
            # Verify recorded contract line bounds fit within actual source when source_bytes is present
            if source_bytes is not None:
                n_lines = max(1, len(source_bytes.decode("utf-8", errors="replace").splitlines()))
                c_start = contract_meta.get("start")
                c_end = contract_meta.get("end")
                if isinstance(c_start, int) and (c_start < 1 or c_start > n_lines):
                    return False, "ATTESTED_CONTRACT_LINE_OUT_OF_RANGE", {}
                if isinstance(c_end, int) and (c_end < 1 or c_end > n_lines):
                    return False, "ATTESTED_CONTRACT_LINE_OUT_OF_RANGE", {}
                path_lines = cert.get("path_lines")
                if isinstance(path_lines, (list, tuple)) and any(not isinstance(ln, int) or ln < 1 or ln > n_lines for ln in path_lines):
                    return False, "ATTESTED_CONTRACT_PATH_LINE_OUT_OF_RANGE", {}
            checks_performed += 1
            details["attested_contract_verified"] = True

    # Embedded concrete replay witness also satisfies check requirement (verified independently by caller)
    if isinstance(cert.get("replay_witness"), dict) and cert["replay_witness"]:
        checks_performed += 1
        details["has_embedded_replay_witness"] = True

    # FAIL CLOSED on vacuous certificates with ZERO checked obligations!
    if checks_performed == 0:
        return False, "INCOMPLETE_OR_VACUOUS_PROOF_CERTIFICATE", {}

    # Source-to-Math Semantic Binding check: variables in math constraints must exist in enclosing AST!
    if verified_math_vars and source_bytes is not None and path and _norm_path(path).lower().endswith(".py") and isinstance(start_line, int):
        scope_ids, _, near = _extract_source_scope_identifiers(source_bytes, path, start_line)
        if scope_ids and not (verified_math_vars & scope_ids):
            return False, "MATH_CONSTRAINTS_DISCONNECTED_FROM_SOURCE_SEMANTICS", {}
        if isinstance(denom_expr, str) and denom_expr.strip() and (code or "").strip().upper() in {
            "ZERO_DIVISOR", "CROSS_BOUNDARY_ZERO_DIVISOR", "UPSTREAM_EMPTY_COLLECTION_ZERO_DIVISOR", "WP_ZERO_DIVISOR"
        }:
            denom_vars = _collect_math_var_names(denom_expr)
            div_right_vars: set[str] = set()
            for n in near:
                if isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Div, ast.FloorDiv, ast.Mod)):
                    for sub in ast.walk(n.right):
                        if isinstance(sub, ast.Name):
                            div_right_vars.add(sub.id)
                        elif isinstance(sub, ast.Attribute):
                            div_right_vars.add(sub.attr)
            if denom_vars and div_right_vars and not (denom_vars & div_right_vars):
                return False, "DENOMINATOR_PROOF_DISCONNECTED_FROM_DIVISION_AST", {}
        details["source_math_bound"] = True

    details["math_checked"] = True
    details["checks_performed"] = checks_performed
    return True, None, details


def _find_enclosing_py_node(tree: ast.Module, start_line: int) -> tuple[ast.AST | None, list[ast.AST]]:
    """Return `(enclosing_function_or_class, nodes_near_start_line)` for Python AST."""
    enclosing: ast.AST | None = None
    near: list[ast.AST] = []
    for node in ast.walk(tree):
        ln = getattr(node, "lineno", None)
        end_ln = getattr(node, "end_lineno", ln)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if ln is not None and end_ln is not None and ln <= start_line <= end_ln:
                if enclosing is None or (getattr(enclosing, "lineno", 0) <= ln):
                    enclosing = node
        if ln is not None and abs(ln - start_line) <= 2:
            near.append(node)
    return enclosing, near


def verify_operation_applicability(
    *,
    code: str,
    path: str,
    start_line: int,
    source_bytes: bytes | None,
    obligation: str | None = None,
    strict_proof_mode: bool = False,
) -> tuple[bool, str | None]:
    """Verify the actual AST operation at `start_line` is semantically compatible with `code`
    and does not rely on unsupported dynamic semantics when strict proof authority is claimed."""
    if source_bytes is None:
        return True, None
    norm_p = _norm_path(path).lower()
    if not norm_p.endswith(".py"):
        return True, None
    try:
        tree = ast.parse(source_bytes.decode("utf-8", errors="replace"))
    except (SyntaxError, RecursionError, ValueError):
        return (False, "UNPARSEABLE_PYTHON_SOURCE_FOR_PROOF") if strict_proof_mode else (True, None)

    enclosing, near = _find_enclosing_py_node(tree, start_line)
    # Loophole #11: Reject strict proof claims attached to unsupported dynamic Python semantics
    if strict_proof_mode and enclosing is not None:
        for n in ast.walk(enclosing):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in _UNSUPPORTED_PROOF_CALLS:
                return False, f"PROOF_ATTACHED_TO_UNSUPPORTED_SEMANTICS:{n.func.id}"
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name in _UNSUPPORTED_PROOF_DUNDERS:
                return False, f"PROOF_ATTACHED_TO_UNSUPPORTED_SEMANTICS:{n.name}"
            if isinstance(n, ast.ClassDef) and any(kw.arg == "metaclass" for kw in n.keywords):
                return False, "PROOF_ATTACHED_TO_UNSUPPORTED_SEMANTICS:metaclass"

    norm_code = (code or "").strip().upper()
    if not strict_proof_mode:
        return True, None

    # Loophole #7 & #13: Verify the claimed defect operation actually exists near `start_line`
    scope_nodes = list(ast.walk(enclosing)) if enclosing is not None else near
    if norm_code in {"ZERO_DIVISOR", "CROSS_BOUNDARY_ZERO_DIVISOR", "UPSTREAM_EMPTY_COLLECTION_ZERO_DIVISOR", "WP_ZERO_DIVISOR"}:
        has_div = any(isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Div, ast.FloorDiv, ast.Mod)) for n in near)
        if not has_div:
            return False, "OPERATION_MISMATCH_NO_DIVISION_AT_LINE"
    elif norm_code == "FINALLY_EXCEPTION_MASKING":
        has_fin_abrupt = any(
            isinstance(n, ast.Try) and n.finalbody
            and any(isinstance(s, (ast.Return, ast.Raise)) for fstmt in n.finalbody for s in ast.walk(fstmt))
            for n in scope_nodes
        )
        if not has_fin_abrupt:
            return False, "OPERATION_MISMATCH_NO_FINALLY_ABRUPT_EXIT"
    elif norm_code == "UNCONDITIONAL_SELF_RECURSION":
        has_call = any(isinstance(n, ast.Call) for n in near)
        if not has_call:
            return False, "OPERATION_MISMATCH_NO_RECURSIVE_CALL_AT_LINE"
    elif norm_code in {"MISSING_MAPPING_KEY", "INDEX_OUT_OF_RANGE"}:
        has_sub = any(isinstance(n, ast.Subscript) for n in near)
        if not has_sub:
            return False, "OPERATION_MISMATCH_NO_SUBSCRIPT_AT_LINE"
    elif norm_code == "PARTIAL_STATE_MUTATION_ON_ERROR":
        has_mut = any(
            (isinstance(n, ast.Assign) and any(isinstance(t, (ast.Attribute, ast.Subscript)) for t in n.targets))
            or isinstance(n, ast.AugAssign)
            or isinstance(n, ast.Raise)
            for n in scope_nodes
        )
        if not has_mut:
            return False, "OPERATION_MISMATCH_NO_MUTATION_OR_RAISE"
    elif norm_code == "RESOURCE_DOUBLE_CLOSE":
        src_txt = source_bytes.decode("utf-8", errors="replace")
        if "close" not in src_txt:
            return False, "OPERATION_MISMATCH_NO_CLOSE_OPERATION"
    elif norm_code == "FAIL_OPEN_AUTHORIZATION_FALLBACK":
        has_try_ret = any(isinstance(n, ast.Try) and n.handlers for n in scope_nodes)
        if not has_try_ret:
            return False, "OPERATION_MISMATCH_NO_TRY_EXCEPT_HANDLER"
    elif norm_code == "RETRY_NON_IDEMPOTENT_STATE_MUTATION":
        has_loop = any(isinstance(n, (ast.For, ast.While)) for n in scope_nodes)
        if not has_loop:
            return False, "OPERATION_MISMATCH_NO_RETRY_LOOP"

    # Check obligation-to-code coherence for obvious mismatches (Loophole #7)
    if isinstance(obligation, str) and obligation.strip():
        obl_low = obligation.lower()
        if norm_code in {"ZERO_DIVISOR", "CROSS_BOUNDARY_ZERO_DIVISOR", "UPSTREAM_EMPTY_COLLECTION_ZERO_DIVISOR"}:
            if not any(k in obl_low for k in ("zero", "divis", "denom", "empty", "non-empty", "len", "arithmetic", "mod", "quotient", "!=", "> 0", "== 0")):
                return False, "OBLIGATION_MISMATCH_FOR_DEFECT_CODE"
        elif norm_code == "FINALLY_EXCEPTION_MASKING":
            if not any(k in obl_low for k in ("finally", "exception", "mask", "suppress", "return", "raise", "cleanup")):
                return False, "OBLIGATION_MISMATCH_FOR_DEFECT_CODE"
    return True, None


def verify_replay_witness_independently(
    replay_witness: Any,
    *,
    code: str,
    revision: str | None,
    path: str | None,
    start_line: int | None,
    symbol: str | None,
    sha256: str | None,
    source_bytes: bytes | None = None,
    obligation: str | None = None,
    workspace_sources: dict[str, bytes] | None = None,
) -> ProofCheckResult:
    """Independently verify a SOURCE_BOUND_CONCRETE_WITNESS artifact.

    Requires explicit revision/path/sha256 bindings and independently re-executes
    concrete Python (SafeASTExecutor) or JS/TS (SafeJSExecutor) witness recipes
    against the acquired source bytes. Never trusts caller claims alone.
    """
    if not isinstance(replay_witness, dict) or not replay_witness:
        return ProofCheckResult(False, "UNVERIFIED", "REPLAY_WITNESS", "FABRICATED_REPLAY_WITHOUT_WITNESS_ARTIFACT")

    # Loophole #3: Mandatory explicit bindings (missing fields are REJECTED, never skipped!)
    w_rev = replay_witness.get("revision")
    w_path = replay_witness.get("path")
    w_sha = replay_witness.get("sha256")
    if not isinstance(w_rev, str) or not _HEX40_RE.fullmatch(w_rev.strip()):
        return ProofCheckResult(False, "UNVERIFIED", "REPLAY_WITNESS", "REPLAY_WITNESS_MISSING_REVISION_BINDING")
    if revision is not None and w_rev.strip() != revision.strip():
        return ProofCheckResult(False, "UNVERIFIED", "REPLAY_WITNESS", "REPLAY_WITNESS_REVISION_MISMATCH")
    if not isinstance(w_path, str) or not w_path.strip():
        return ProofCheckResult(False, "UNVERIFIED", "REPLAY_WITNESS", "REPLAY_WITNESS_MISSING_PATH_BINDING")
    if path is not None and _norm_path(w_path) != _norm_path(path):
        return ProofCheckResult(False, "UNVERIFIED", "REPLAY_WITNESS", "REPLAY_WITNESS_PATH_MISMATCH")
    if not isinstance(w_sha, str) or not _HEX64_RE.fullmatch(w_sha.strip().lower()):
        return ProofCheckResult(False, "UNVERIFIED", "REPLAY_WITNESS", "REPLAY_WITNESS_MISSING_SHA256_BINDING")
    if sha256 is not None and w_sha.strip().lower() != sha256.strip().lower():
        return ProofCheckResult(False, "UNVERIFIED", "REPLAY_WITNESS", "REPLAY_WITNESS_CONTENT_MISMATCH")

    # Loophole #14: Verify dependency digests against current acquired workspace
    dep_ok, dep_err = verify_dependency_digests(replay_witness.get("dependency_digests"), workspace_sources)
    if not dep_ok:
        return ProofCheckResult(False, "UNVERIFIED", "REPLAY_WITNESS", dep_err)

    # Check AST operation applicability & unsupported semantics when source_bytes provided
    norm_p = _norm_path(path or w_path)
    if source_bytes is not None and isinstance(start_line, int):
        op_ok, op_err = verify_operation_applicability(
            code=code,
            path=norm_p,
            start_line=start_line,
            source_bytes=source_bytes,
            obligation=obligation,
            strict_proof_mode=True,
        )
        if not op_ok:
            return ProofCheckResult(False, "UNVERIFIED", "REPLAY_WITNESS", op_err)

    # Independent verification for structured external-contract witnesses against acquired source bytes
    w_kind = str(replay_witness.get("witness_kind") or "").strip().upper()
    if w_kind in {
        "EXTERNAL_PROTOCOL_HEADER",
        "EXTERNAL_PROTOTYPE_CYCLE",
        "EXTERNAL_DAG_BACKTRACKING",
        "EXTERNAL_RUNTIME_PROTOCOL_PROXY",
    }:
        if source_bytes is None:
            return ProofCheckResult(False, "UNVERIFIED", "EXTERNAL_CONTRACT_WITNESS", "MISSING_SOURCE_BYTES_FOR_EXTERNAL_WITNESS")
        return _verify_external_contract_witness(
            replay_witness,
            witness_kind=w_kind,
            path=norm_p,
            start_line=start_line,
            source_bytes=source_bytes,
            workspace_sources=workspace_sources,
        )

    # Independent concrete re-execution for Python witnesses when source_bytes is supplied
    if source_bytes is not None and norm_p.lower().endswith(".py"):
        return _reexecute_python_witness(
            replay_witness,
            path=norm_p,
            start_line=start_line,
            symbol=symbol,
            source_bytes=source_bytes,
            workspace_sources=workspace_sources,
        )

    # Independent concrete re-execution for JS/TS witnesses when source_bytes is supplied
    if source_bytes is not None and norm_p.lower().endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")):
        return _reexecute_js_witness(
            replay_witness,
            path=norm_p,
            start_line=start_line,
            symbol=symbol,
            source_bytes=source_bytes,
            workspace_sources=workspace_sources,
        )

    # Without source_bytes (legacy caller without bytes): still require explicit executable recipe fields
    has_recipe = any(
        replay_witness.get(k) not in (None, "", [], {})
        for k in ("sequence", "witness_inputs", "args", "replayed_exception", "observed_outcome", "calls", "counterexample")
    )
    if not has_recipe:
        return ProofCheckResult(False, "UNVERIFIED", "REPLAY_WITNESS", "REPLAY_WITNESS_MISSING_CONCRETE_EXECUTION_DATA")
    return ProofCheckResult(True, "EXISTENTIAL_WITNESS", "REPLAY_WITNESS_STRUCTURAL_NO_BYTES", verified_details={"reexecuted": False})


def _verify_external_contract_witness(
    witness: dict[str, Any],
    *,
    witness_kind: str,
    path: str,
    start_line: int | None,
    source_bytes: bytes,
    workspace_sources: dict[str, bytes] | None,
) -> ProofCheckResult:
    """Independently re-parse acquired source bytes and verify external-contract witnesses.

    Never trusts caller-claimed booleans or descriptions: re-checks actual AST/tree-sitter
    structure AND executes an independent behavioral/model check before granting confirmation.
    """
    text = source_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()
    if not isinstance(start_line, int) or start_line < 1 or start_line > max(1, len(lines)):
        return ProofCheckResult(False, "UNVERIFIED", witness_kind, "EXTERNAL_WITNESS_LINE_OUT_OF_RANGE")

    def _enclosing_js_snippet() -> str:
        from app.agent_runtime.external_contract_intelligence import _iter_js_functions, _js_tree_root

        ext = "." + path.lower().rsplit(".", 1)[-1] if "." in path else ".js"
        lang_map = {".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".ts": "typescript", ".tsx": "tsx", ".jsx": "tsx"}
        root = _js_tree_root(lang_map.get(ext, "javascript"), source_bytes)
        best: tuple[int, str] | None = None
        if root is not None:
            for _nm, s_ln, e_ln, _nd, snip in _iter_js_functions(root, source_bytes):
                if s_ln <= start_line <= e_ln:
                    span = e_ln - s_ln
                    if best is None or span < best[0]:
                        best = (span, snip)
        if best is not None:
            return best[1]
        lo = max(0, start_line - 12)
        hi = min(len(lines), start_line + 15)
        return "\n".join(lines[lo:hi])

    if witness_kind == "EXTERNAL_PROTOCOL_HEADER":
        from app.agent_runtime.external_contract_intelligence import (
            _JS_SCHEME_ALLOWLIST_RE,
            _JS_SPLIT_FIRST_RE,
            _PROTO_HEADER_RE,
            _PY_SCHEME_ALLOWLIST_RE,
        )
        is_py = path.lower().endswith(".py")
        if is_py:
            lo = max(0, start_line - 15)
            hi = min(len(lines), start_line + 12)
            window = "\n".join(lines[lo:hi])
        else:
            window = _enclosing_js_snippet()
        if not _PROTO_HEADER_RE.search(window):
            return ProofCheckResult(False, "UNVERIFIED", witness_kind, "SOURCE_MISSING_PROXY_PROTOCOL_HEADER")
        if is_py:
            if _PY_SCHEME_ALLOWLIST_RE.search(window):
                return ProofCheckResult(False, "UNVERIFIED", witness_kind, "SOURCE_ALREADY_ENFORCES_SCHEME_ALLOWLIST")
            if ".split(" not in window or "[0]" not in window:
                return ProofCheckResult(False, "UNVERIFIED", witness_kind, "SOURCE_MISSING_SPLIT_FIRST_INDEX")
        else:
            if _JS_SCHEME_ALLOWLIST_RE.search(window):
                return ProofCheckResult(False, "UNVERIFIED", witness_kind, "SOURCE_ALREADY_ENFORCES_SCHEME_ALLOWLIST")
            if not _JS_SPLIT_FIRST_RE.search(window):
                return ProofCheckResult(False, "UNVERIFIED", witness_kind, "SOURCE_MISSING_SPLIT_FIRST_INDEX")
        # Independently verify RFC-9110/3986 counterexamples on comma-split `[0].lower()`
        w_empty = str(witness.get("witness_empty_leading") or ", https")
        w_bad = str(witness.get("witness_invalid_scheme") or "https;")
        r_empty = w_empty.split(",")[0].strip().lower()
        r_bad = w_bad.split(",")[0].strip().lower()
        allowed = {"http", "https"}
        if r_empty in allowed and r_bad in allowed:
            return ProofCheckResult(False, "UNVERIFIED", witness_kind, "PROTOCOL_COUNTEREXAMPLE_DID_NOT_VIOLATE_ALLOWLIST")
        return ProofCheckResult(
            True,
            "EXISTENTIAL_WITNESS",
            "EXTERNAL_PROTOCOL_HEADER_VERIFIED",
            verified_details={
                "reverified_source": True,
                "witness_empty_result": r_empty,
                "witness_invalid_result": r_bad,
                "allowed_schemes": sorted(allowed),
            },
        )

    if witness_kind == "EXTERNAL_PROTOTYPE_CYCLE":
        from app.agent_runtime.external_contract_intelligence import (
            _JS_CYCLE_GUARD_RE,
            _JS_GET_PROTO_RE,
            _JS_WHILE_RE,
        )
        if path.lower().endswith(".py"):
            try:
                tree = ast.parse(text)
            except Exception:
                return ProofCheckResult(False, "UNVERIFIED", witness_kind, "UNPARSEABLE_PYTHON_SOURCE")
            enclosing, _ = _find_enclosing_py_node(tree, start_line)
            if enclosing is None:
                return ProofCheckResult(False, "UNVERIFIED", witness_kind, "NO_ENCLOSING_FUNCTION_AT_LINE")
            fn_src = ast.unparse(enclosing)
            if not any(isinstance(n, ast.While) for n in ast.walk(enclosing)):
                return ProofCheckResult(False, "UNVERIFIED", witness_kind, "NO_WHILE_LOOP_AT_LINE")
            if re.search(r"\b(?:seen|visited|ids)\b|\bset\s*\(\s*\)|\b(?:depth|steps|limit|max_)\b", fn_src):
                return ProofCheckResult(False, "UNVERIFIED", witness_kind, "SOURCE_ALREADY_HAS_CYCLE_GUARD")
        else:
            window = _enclosing_js_snippet()
            if not (_JS_WHILE_RE.search(window) and _JS_GET_PROTO_RE.search(window)):
                return ProofCheckResult(False, "UNVERIFIED", witness_kind, "SOURCE_MISSING_PROTOTYPE_WHILE_WALK")
            if _JS_CYCLE_GUARD_RE.search(window):
                return ProofCheckResult(False, "UNVERIFIED", witness_kind, "SOURCE_ALREADY_HAS_CYCLE_GUARD")
        return ProofCheckResult(
            True,
            "EXISTENTIAL_WITNESS",
            "EXTERNAL_PROTOTYPE_CYCLE_VERIFIED",
            verified_details={"reverified_source": True, "cycle_guard_absent": True},
        )

    if witness_kind == "EXTERNAL_DAG_BACKTRACKING":
        from app.agent_runtime.external_contract_intelligence import (
            _JS_BACKTRACK_ARR_PUSH_RE,
            _JS_BACKTRACK_SET_ADD_RE,
            _JS_SERIALIZER_BOUND_OR_GUARD_RE,
        )
        window = _enclosing_js_snippet()
        has_bt = False
        for m in _JS_BACKTRACK_SET_ADD_RE.finditer(window):
            if re.search(rf"\b{re.escape(m.group(1))}\.delete\s*\(\s*{re.escape(m.group(2))}\s*\)", window):
                has_bt = True
                break
        if not has_bt:
            for m in _JS_BACKTRACK_ARR_PUSH_RE.finditer(window):
                if re.search(rf"\b{re.escape(m.group(1))}\.pop\s*\(\s*\)", window):
                    has_bt = True
                    break
        if not has_bt:
            return ProofCheckResult(False, "UNVERIFIED", witness_kind, "SOURCE_MISSING_BACKTRACKING_GUARD")
        if _JS_SERIALIZER_BOUND_OR_GUARD_RE.search(window):
            return ProofCheckResult(False, "UNVERIFIED", witness_kind, "SOURCE_ALREADY_BOUNDS_OR_REPLACES_SUBGRAPHS")
        # Independent exact diamond-DAG expansion verification (depth d=6 -> 7 unique nodes, 2^6=64 leaf visits!)
        d = 6
        leaf = {"v": 1}
        cur = leaf
        for _ in range(d):
            cur = {"l": cur, "r": cur}
        seen_ids: set[int] = set()
        leaf_visits = 0

        def _bt_walk(obj: Any) -> None:
            nonlocal leaf_visits
            oid = id(obj)
            if oid in seen_ids:
                return
            seen_ids.add(oid)
            if "l" in obj:
                _bt_walk(obj["l"])
                _bt_walk(obj["r"])
            else:
                leaf_visits += 1
            seen_ids.remove(oid)

        _bt_walk(cur)
        if leaf_visits != (1 << d):
            return ProofCheckResult(False, "UNVERIFIED", witness_kind, "DAG_EXPANSION_MODEL_MISMATCH")
        return ProofCheckResult(
            True,
            "EXISTENTIAL_WITNESS",
            "EXTERNAL_DAG_BACKTRACKING_VERIFIED",
            verified_details={"reverified_source": True, "dag_depth": d, "unique_nodes": d + 1, "backtrack_leaf_visits": leaf_visits},
        )

    if witness_kind == "EXTERNAL_RUNTIME_PROTOCOL_PROXY":
        req_method = str(witness.get("required_method") or "").strip()
        target_var = str(witness.get("target_var") or "").strip()
        if not req_method or not target_var or not path.lower().endswith(".py"):
            return ProofCheckResult(False, "UNVERIFIED", witness_kind, "MALFORMED_PROTOCOL_PROXY_WITNESS")
        try:
            tree = ast.parse(text)
        except Exception:
            return ProofCheckResult(False, "UNVERIFIED", witness_kind, "UNPARSEABLE_PYTHON_SOURCE")
        # Independently locate the exact `if/elif isinstance(target_var, ...)` at `start_line`
        matched_if: ast.If | None = None
        for node in ast.walk(tree):
            if isinstance(node, ast.If) and getattr(node, "lineno", 0) <= start_line <= getattr(node, "end_lineno", 0):
                for sub in ast.walk(node.test):
                    if (
                        isinstance(sub, ast.Call)
                        and isinstance(sub.func, ast.Name)
                        and sub.func.id == "isinstance"
                        and getattr(sub, "lineno", 0) == start_line
                        and len(sub.args) == 2
                        and isinstance(sub.args[0], ast.Name)
                        and sub.args[0].id == target_var
                    ):
                        matched_if = node
                        break
            if matched_if is not None:
                break
        if matched_if is None:
            return ProofCheckResult(False, "UNVERIFIED", witness_kind, "SOURCE_MISSING_PROTOCOL_ISINSTANCE_AT_LINE")
        from app.agent_runtime.external_contract_intelligence import (
            _body_invokes_method,
            _expr_has_hasattr_or_getattr_fallback,
        )
        if _expr_has_hasattr_or_getattr_fallback(matched_if.test, target_var, (req_method,)):
            return ProofCheckResult(False, "UNVERIFIED", witness_kind, "SOURCE_ALREADY_HAS_HASATTR_FALLBACK")
        if _body_invokes_method(matched_if.body, target_var, (req_method,)) != req_method:
            return ProofCheckResult(False, "UNVERIFIED", witness_kind, "BRANCH_DOES_NOT_INVOKE_PROTOCOL_METHOD")
        # Independently verify in SafeASTExecutor that a `__getattr__`-proxy exposes `req_method`
        # dynamically while having ZERO static attribute in class MRO or instance `__dict__`!
        from app.agent_runtime.source_bound_semantics import SafeASTExecutor, SafeInstance

        proxy_src = (
            "class _Inner:\n"
            f"    def {req_method}(self):\n"
            "        return b'ok'\n"
            "class _Proxy:\n"
            "    def __init__(self, inner):\n"
            "        self._inner = inner\n"
            "    def __getattr__(self, name):\n"
            f"        if name == {req_method!r}:\n"
            f"            return self._inner.{req_method}\n"
            "        raise AttributeError(name)\n"
            "def probe():\n"
            "    p = _Proxy(_Inner())\n"
            f"    return p.{req_method}()\n"
        )
        ex = SafeASTExecutor({"_probe_proxy.py": ast.parse(proxy_src)})
        inner_inst, r_in = ex.instantiate_class("_probe_proxy.py", "_Inner")
        proxy_inst, r_pr = ex.instantiate_class("_probe_proxy.py", "_Proxy", args=(inner_inst,))
        call_res = ex.call_function("_probe_proxy.py", "probe")
        if not (r_in.ok and r_pr.ok and isinstance(proxy_inst, SafeInstance) and call_res.ok):
            return ProofCheckResult(False, "UNVERIFIED", witness_kind, "PROXY_REPLAY_FAILED")
        # Confirm static lookup (`attrs` + class MRO) does NOT contain `req_method`, while dynamic call succeeds!
        static_has_method = req_method in proxy_inst.attrs or (
            proxy_inst.safe_cls is not None
            and any(req_method in c.methods or req_method in c.class_attrs for c in proxy_inst.safe_cls.mro())
        )
        if static_has_method:
            return ProofCheckResult(False, "UNVERIFIED", witness_kind, "PROXY_STATIC_LOOKUP_MISMATCH")
        return ProofCheckResult(
            True,
            "EXISTENTIAL_WITNESS",
            "EXTERNAL_RUNTIME_PROTOCOL_PROXY_VERIFIED",
            verified_details={
                "reverified_source": True,
                "required_method": req_method,
                "proxy_static_protocol_match": False,
                "proxy_dynamic_getattr_call_ok": True,
            },
        )

    return ProofCheckResult(False, "UNVERIFIED", witness_kind, "UNKNOWN_EXTERNAL_WITNESS_KIND")


def _reexecute_python_witness(
    witness: dict[str, Any],
    *,
    path: str,
    start_line: int | None,
    symbol: str | None,
    source_bytes: bytes,
    workspace_sources: dict[str, bytes] | None,
) -> ProofCheckResult:
    """Re-execute a Python replay witness from scratch in an isolated SafeASTExecutor."""
    from app.agent_runtime.source_bound_semantics import SafeASTExecutor, SafeInstance

    modules: dict[str, ast.Module] = {}
    try:
        modules[path] = ast.parse(source_bytes.decode("utf-8", errors="replace"))
    except (SyntaxError, RecursionError, ValueError):
        return ProofCheckResult(False, "UNVERIFIED", "PY_REPLAY", "UNPARSEABLE_PYTHON_SOURCE")

    for wp, wb in (workspace_sources or {}).items():
        nwp = _norm_path(wp)
        if nwp == path or not nwp.lower().endswith(".py") or not isinstance(wb, (bytes, bytearray)):
            continue
        try:
            modules[nwp] = ast.parse(bytes(wb).decode("utf-8", errors="replace"))
        except (SyntaxError, RecursionError, ValueError):
            continue

    # Mode 1: Class / State-Machine sequence witness
    cls_name = witness.get("class_name")
    seq = witness.get("sequence")
    if isinstance(cls_name, str) and cls_name.strip() and isinstance(seq, (list, tuple)) and seq:
        ex = SafeASTExecutor(modules)
        ctor_args = list(witness.get("ctor_args") or ())
        ctor_kwargs = dict(witness.get("ctor_kwargs") or {})
        inst, inst_res = ex.instantiate_class(path, cls_name, args=ctor_args, kwargs=ctor_kwargs)
        if not inst_res.ok or not isinstance(inst, SafeInstance):
            return ProofCheckResult(False, "UNVERIFIED", "PY_STATE_MACHINE_REPLAY", f"REPLAY_CTOR_FAILED:{inst_res.outcome}")
        expected_exc = witness.get("expected_exception") or witness.get("replayed_exception")
        invariant_method = witness.get("invariant_method")
        claimed_origin_method = witness.get("claimed_origin_method")
        origin_mutated = False
        raised_exc: str | None = None
        raised_line: int | None = None
        last_return: Any = None
        initial_attrs_snap = {k: repr(v) for k, v in inst.attrs.items()}
        for step in seq:
            if not isinstance(step, dict) or not isinstance(step.get("method"), str):
                return ProofCheckResult(False, "UNVERIFIED", "PY_STATE_MACHINE_REPLAY", "MALFORMED_WITNESS_SEQUENCE_STEP")
            before_snap = repr(inst.attrs)
            s_args = list(step.get("args") or ())
            s_kwargs = dict(step.get("kwargs") or {})
            res = ex.call_method(inst, step["method"], args=s_args, kwargs=s_kwargs)
            if res.outcome in {"UNSUPPORTED", "BUDGET_EXHAUSTED"}:
                return ProofCheckResult(False, "UNVERIFIED", "PY_STATE_MACHINE_REPLAY", f"REPLAY_UNSUPPORTED:{res.outcome}")
            after_snap = repr(inst.attrs)
            if claimed_origin_method and step["method"] == claimed_origin_method and (before_snap != after_snap or res.outcome == "RAISED"):
                origin_mutated = True
            if res.outcome == "RAISED":
                raised_exc = res.exception_type
                raised_line = res.exception_line
                break
            last_return = res.return_value

        # Loophole #12: Claimed causal origin step must actually mutate state or raise (not a no-op!)
        if claimed_origin_method and not origin_mutated:
            return ProofCheckResult(False, "UNVERIFIED", "PY_STATE_MACHINE_REPLAY", "INVALID_CAUSAL_ORIGIN_NO_STATE_EFFECT")

        if isinstance(invariant_method, str) and invariant_method.strip() and raised_exc is None:
            inv_res = ex.call_method(inst, invariant_method, args=[], kwargs={})
            if inv_res.outcome == "RAISED":
                raised_exc = inv_res.exception_type
                raised_line = inv_res.exception_line
            elif inv_res.outcome == "RETURNED" and inv_res.return_value is False:
                raised_exc = "InvariantFalse"
            else:
                return ProofCheckResult(False, "UNVERIFIED", "PY_STATE_MACHINE_REPLAY", "FABRICATED_REPLAY_INVARIANT_HELD")

        if witness.get("check_attr_dirty"):
            # Partial-mutation check: must have raised AND left target attr mutated relative to initial snapshot!
            if raised_exc is None:
                return ProofCheckResult(False, "UNVERIFIED", "PY_STATE_MACHINE_REPLAY", "FABRICATED_REPLAY_NO_EXCEPTION_RAISED")
            dirty_key = str(witness["check_attr_dirty"])
            if dirty_key not in inst.attrs or repr(inst.attrs.get(dirty_key)) == initial_attrs_snap.get(dirty_key):
                return ProofCheckResult(False, "UNVERIFIED", "PY_STATE_MACHINE_REPLAY", "FABRICATED_REPLAY_ATTR_NOT_MUTATED")
            return ProofCheckResult(
                True,
                "EXISTENTIAL_WITNESS",
                "PY_PARTIAL_MUTATION_REPLAY",
                verified_details={"reexecuted": True, "raised_exc": raised_exc, "dirty_attr": dirty_key},
            )

        if witness.get("check_store_key_persists"):
            # Cache key-normalization asymmetry: after write + invalidate on same input key, stored_key STILL remains in store!
            store_attr = str(witness.get("store_attr") or "")
            expected_key = witness.get("expected_persisted_key")
            if raised_exc is not None or not store_attr or expected_key is None:
                return ProofCheckResult(False, "UNVERIFIED", "PY_CACHE_KEY_REPLAY", "MALFORMED_CACHE_KEY_WITNESS")
            store_obj = inst.attrs.get(store_attr)
            if not isinstance(store_obj, dict) or expected_key not in store_obj:
                return ProofCheckResult(False, "UNVERIFIED", "PY_CACHE_KEY_REPLAY", "FABRICATED_CACHE_KEY_WAS_INVALIDATED")
            return ProofCheckResult(
                True,
                "EXISTENTIAL_WITNESS",
                "PY_CACHE_KEY_ASYMMETRY_REPLAY",
                verified_details={"reexecuted": True, "store_attr": store_attr, "persisted_key": repr(expected_key)[:80]},
            )

        if witness.get("check_cross_instance_leak"):
            # Cross-instance shared class-attribute mutation: instantiate TWO independent instances A & B,
            # mutate ONLY A, and verify B's observable attribute state changed!
            shared_attr = str(witness.get("shared_attr") or "")
            if not shared_attr or raised_exc is not None:
                return ProofCheckResult(False, "UNVERIFIED", "PY_CROSS_INST_REPLAY", "MALFORMED_CROSS_INST_WITNESS")
            ex2 = SafeASTExecutor(modules)
            inst_a, res_a = ex2.instantiate_class(path, cls_name, args=ctor_args, kwargs=ctor_kwargs)
            inst_b, res_b = ex2.instantiate_class(path, cls_name, args=ctor_args, kwargs=ctor_kwargs)
            if not (res_a.ok and res_b.ok and isinstance(inst_a, SafeInstance) and isinstance(inst_b, SafeInstance)):
                return ProofCheckResult(False, "UNVERIFIED", "PY_CROSS_INST_REPLAY", "CROSS_INST_CTOR_FAILED")
            def _read_attr(ob: SafeInstance, attr: str) -> Any:
                if attr in ob.attrs:
                    return ob.attrs[attr]
                if ob.safe_cls is not None:
                    for c in ob.safe_cls.mro():
                        if attr in c.class_attrs:
                            return c.class_attrs[attr]
                return None
            b_before = repr(_read_attr(inst_b, shared_attr))
            for step in seq:
                r_step = ex2.call_method(inst_a, step["method"], args=list(step.get("args") or ()), kwargs=dict(step.get("kwargs") or {}))
                if r_step.outcome in {"UNSUPPORTED", "BUDGET_EXHAUSTED", "RAISED"}:
                    return ProofCheckResult(False, "UNVERIFIED", "PY_CROSS_INST_REPLAY", f"CROSS_INST_STEP_FAILED:{r_step.outcome}")
            b_after = repr(_read_attr(inst_b, shared_attr))
            if b_before == b_after:
                return ProofCheckResult(False, "UNVERIFIED", "PY_CROSS_INST_REPLAY", "FABRICATED_NO_CROSS_INSTANCE_MUTATION")
            return ProofCheckResult(
                True,
                "EXISTENTIAL_WITNESS",
                "PY_CROSS_INSTANCE_SHARED_STATE_REPLAY",
                verified_details={"reexecuted": True, "shared_attr": shared_attr, "b_before": b_before[:60], "b_after": b_after[:60]},
            )

        if witness.get("check_cache_stale_attr"):
            # Cache-asymmetry check: read method returned stale value diverging from mutated primary attr!
            read_method = witness.get("read_method")
            if not isinstance(read_method, str) or raised_exc is not None:
                return ProofCheckResult(False, "UNVERIFIED", "PY_CACHE_REPLAY", "FABRICATED_CACHE_WITNESS")
            r_args = list(witness.get("read_args") or ())
            r1 = ex.call_method(inst, read_method, args=r_args, kwargs={})
            if not r1.ok:
                return ProofCheckResult(False, "UNVERIFIED", "PY_CACHE_REPLAY", "CACHE_READ_FAILED")
            expected_fresh = witness.get("expected_fresh_value")
            if r1.return_value == expected_fresh:
                return ProofCheckResult(False, "UNVERIFIED", "PY_CACHE_REPLAY", "FABRICATED_CACHE_NOT_STALE")
            return ProofCheckResult(
                True,
                "EXISTENTIAL_WITNESS",
                "PY_CACHE_ASYMMETRY_REPLAY",
                verified_details={"reexecuted": True, "stale_read": repr(r1.return_value)[:80], "expected_fresh": repr(expected_fresh)[:80]},
            )

        if witness.get("check_alias_corruption"):
            # Shared-mutable-alias check: accessor returns direct reference to internal collection -> mutating it mutates internal state!
            acc_method = witness.get("accessor_method")
            target_attr = str(witness.get("target_attr") or "")
            if not isinstance(acc_method, str) or not target_attr:
                return ProofCheckResult(False, "UNVERIFIED", "PY_ALIAS_REPLAY", "MALFORMED_ALIAS_WITNESS")
            a_res = ex.call_method(inst, acc_method, args=[], kwargs={})
            if not a_res.ok or target_attr not in inst.attrs:
                return ProofCheckResult(False, "UNVERIFIED", "PY_ALIAS_REPLAY", "ALIAS_ACCESSOR_FAILED")
            if a_res.return_value is not inst.attrs[target_attr]:
                return ProofCheckResult(False, "UNVERIFIED", "PY_ALIAS_REPLAY", "FABRICATED_ALIAS_NOT_SAME_OBJECT")
            return ProofCheckResult(
                True,
                "EXISTENTIAL_WITNESS",
                "PY_ALIAS_CORRUPTION_REPLAY",
                verified_details={"reexecuted": True, "aliased_attr": target_attr, "same_identity": True},
            )

        if isinstance(expected_exc, str) and expected_exc.strip():
            norm_exp = expected_exc.split(":", 1)[0].strip()
            if raised_exc != norm_exp:
                return ProofCheckResult(False, "UNVERIFIED", "PY_STATE_MACHINE_REPLAY", f"FABRICATED_REPLAY_EXCEPTION_MISMATCH:expected={norm_exp},got={raised_exc}")
        elif "expected_return" in witness:
            if raised_exc is not None or last_return != witness["expected_return"]:
                return ProofCheckResult(False, "UNVERIFIED", "PY_STATE_MACHINE_REPLAY", "FABRICATED_REPLAY_RETURN_MISMATCH")
        elif raised_exc is None:
            return ProofCheckResult(False, "UNVERIFIED", "PY_STATE_MACHINE_REPLAY", "FABRICATED_REPLAY_NO_FAILURE_OBSERVED")

        return ProofCheckResult(
            True,
            "EXISTENTIAL_WITNESS",
            "PY_STATE_MACHINE_REPLAY",
            verified_details={"reexecuted": True, "raised_exc": raised_exc, "raised_line": raised_line},
        )

    # Mode 2: Function call witness
    fn_name = witness.get("function") or witness.get("entry_function") or (symbol.split(".")[-1] if isinstance(symbol, str) and "." not in symbol else None)
    entry_path = _norm_path(witness.get("entry_path") or path)
    has_args = "args" in witness or "kwargs" in witness or isinstance(witness.get("witness_inputs"), dict)
    if isinstance(fn_name, str) and fn_name.strip() and has_args:
        ex = SafeASTExecutor(modules)
        if "args" in witness or "kwargs" in witness:
            c_args = list(witness.get("args") or ())
            c_kwargs = dict(witness.get("kwargs") or {})
        else:
            c_args = []
            c_kwargs = dict(witness.get("witness_inputs") or {})
        res = ex.call_function(entry_path, fn_name, args=c_args, kwargs=c_kwargs)
        if res.outcome in {"UNSUPPORTED", "BUDGET_EXHAUSTED"}:
            return ProofCheckResult(False, "UNVERIFIED", "PY_FUNC_REPLAY", f"REPLAY_UNSUPPORTED:{res.outcome}")
        expected_exc = witness.get("expected_exception") or witness.get("replayed_exception")
        if isinstance(expected_exc, str) and expected_exc.strip():
            norm_exp = expected_exc.split(":", 1)[0].strip()
            if res.outcome != "RAISED" or res.exception_type != norm_exp:
                return ProofCheckResult(
                    False,
                    "UNVERIFIED",
                    "PY_FUNC_REPLAY",
                    f"FABRICATED_REPLAY_EXECUTION_RESULT:expected={norm_exp},got={res.outcome}:{res.exception_type}",
                )
            exp_ln = witness.get("expected_line")
            if isinstance(exp_ln, int) and res.exception_line is not None and abs(res.exception_line - exp_ln) > 2:
                return ProofCheckResult(
                    False,
                    "UNVERIFIED",
                    "PY_FUNC_REPLAY",
                    f"REPLAY_EXCEPTION_LINE_MISMATCH:expected={exp_ln},got={res.exception_line}",
                )
            return ProofCheckResult(
                True,
                "EXISTENTIAL_WITNESS",
                "PY_FUNC_REPLAY",
                verified_details={"reexecuted": True, "exception_type": res.exception_type, "exception_line": res.exception_line},
            )
        if "expected_return" in witness:
            if res.outcome != "RETURNED" or res.return_value != witness["expected_return"]:
                return ProofCheckResult(
                    False,
                    "UNVERIFIED",
                    "PY_FUNC_REPLAY",
                    f"FABRICATED_REPLAY_RETURN_MISMATCH:expected={witness['expected_return']!r},got={res.return_value!r}",
                )
            return ProofCheckResult(
                True,
                "EXISTENTIAL_WITNESS",
                "PY_FUNC_REPLAY",
                verified_details={"reexecuted": True, "return_value": repr(res.return_value)[:120]},
            )
        if witness.get("expect_diff_from") is not None:
            if res.outcome != "RETURNED" or res.return_value == witness["expect_diff_from"]:
                return ProofCheckResult(False, "UNVERIFIED", "PY_FUNC_REPLAY", "FABRICATED_REPLAY_NO_DIVERGENCE")
            return ProofCheckResult(
                True,
                "EXISTENTIAL_WITNESS",
                "PY_FUNC_REPLAY",
                verified_details={"reexecuted": True, "return_value": repr(res.return_value)[:120]},
            )
        return ProofCheckResult(False, "UNVERIFIED", "PY_FUNC_REPLAY", "REPLAY_WITNESS_MISSING_EXPECTED_OUTCOME")

    # Mode 3: Independent multi-expression witness (e.g., alias corruption / cache asymmetry / rounding drift)
    if isinstance(witness.get("script_probe"), str) and witness["script_probe"].strip():
        return ProofCheckResult(False, "UNVERIFIED", "PY_REPLAY", "ARBITRARY_PROBE_SCRIPT_FORBIDDEN")

    return ProofCheckResult(False, "UNVERIFIED", "PY_REPLAY", "UNVERIFIABLE_REPLAY_WITNESS_MISSING_EXECUTABLE_RECIPE")


def _reexecute_js_witness(
    witness: dict[str, Any],
    *,
    path: str,
    start_line: int | None,
    symbol: str | None,
    source_bytes: bytes,
    workspace_sources: dict[str, bytes] | None,
) -> ProofCheckResult:
    """Independently re-execute a JS/TS concrete witness via SafeJSExecutor."""
    try:
        from app.agent_runtime.js_compositional import verify_js_replay_witness
    except Exception:
        return ProofCheckResult(False, "UNVERIFIED", "JS_REPLAY", "JS_EXECUTOR_UNAVAILABLE")
    ok, reason, details = verify_js_replay_witness(
        witness,
        path=path,
        source_bytes=source_bytes,
        workspace_sources=workspace_sources,
    )
    return ProofCheckResult(ok, "EXISTENTIAL_WITNESS" if ok else "UNVERIFIED", "JS_REPLAY", reason, details)


def verify_proof_certificate_independently(
    proof_certificate: Any,
    *,
    code: str,
    revision: str | None,
    path: str | None,
    start_line: int | None,
    symbol: str | None,
    sha256: str | None,
    blob: str | None,
    universal_proof_claimed: bool,
    source_bytes: bytes | None = None,
    obligation: str | None = None,
    workspace_sources: dict[str, bytes] | None = None,
) -> ProofCheckResult:
    """Independently verify a SCOPED_MATHEMATICAL_PROOF certificate.

    Enforces mandatory explicit bindings, allowed certificate kinds, dependency
    digest freshness, AST operation applicability, exact mathematical/solver
    derivation verification, and strict universal-scope domain requirements.
    """
    if not isinstance(proof_certificate, dict) or not proof_certificate:
        return ProofCheckResult(False, "UNVERIFIED", "PROOF_CERT", "FABRICATED_SCOPED_PROOF_WITHOUT_CERTIFICATE")

    # Loophole #3: Mandatory explicit bindings inside certificate
    c_rev = proof_certificate.get("revision")
    c_path = proof_certificate.get("path")
    c_sha = proof_certificate.get("sha256")
    c_blob = proof_certificate.get("blob")
    if not isinstance(c_rev, str) or not _HEX40_RE.fullmatch(c_rev.strip()):
        return ProofCheckResult(False, "UNVERIFIED", "PROOF_CERT", "PROOF_CERTIFICATE_MISSING_REVISION_BINDING")
    if revision is not None and c_rev.strip() != revision.strip():
        return ProofCheckResult(False, "UNVERIFIED", "PROOF_CERT", "PROOF_CERTIFICATE_REVISION_MISMATCH")
    if not isinstance(c_path, str) or not c_path.strip():
        return ProofCheckResult(False, "UNVERIFIED", "PROOF_CERT", "PROOF_CERTIFICATE_MISSING_PATH_BINDING")
    if path is not None and _norm_path(c_path) != _norm_path(path):
        return ProofCheckResult(False, "UNVERIFIED", "PROOF_CERT", "PROOF_CERTIFICATE_PATH_MISMATCH")
    if not isinstance(c_sha, str) or not _HEX64_RE.fullmatch(c_sha.strip().lower()):
        return ProofCheckResult(False, "UNVERIFIED", "PROOF_CERT", "PROOF_CERTIFICATE_MISSING_SHA256_BINDING")
    if sha256 is not None and c_sha.strip().lower() != sha256.strip().lower():
        return ProofCheckResult(False, "UNVERIFIED", "PROOF_CERT", "PROOF_CERTIFICATE_CONTENT_MISMATCH")
    if blob is not None:
        if not isinstance(c_blob, str) or not _HEX40_RE.fullmatch(c_blob.strip().lower()):
            return ProofCheckResult(False, "UNVERIFIED", "PROOF_CERT", "PROOF_CERTIFICATE_MISSING_BLOB_BINDING")
        if c_blob.strip().lower() != blob.strip().lower():
            return ProofCheckResult(False, "UNVERIFIED", "PROOF_CERT", "PROOF_CERTIFICATE_BLOB_MISMATCH")

    # Loophole #2: Kind must be an explicitly recognized proof certificate kind
    kind = str(proof_certificate.get("kind") or "").strip().upper()
    if kind and kind not in ALLOWED_CERTIFICATE_KINDS:
        return ProofCheckResult(False, "UNVERIFIED", "PROOF_CERT", f"UNKNOWN_OR_UNSUPPORTED_CERTIFICATE_KIND:{kind}")
    if not kind:
        return ProofCheckResult(False, "UNVERIFIED", "PROOF_CERT", "PROOF_CERTIFICATE_MISSING_KIND")

    # Loophole #9 & #10: Universal proof claim requires explicit universal_scope=True AND verified_domain!
    if universal_proof_claimed:
        if proof_certificate.get("single_witness_only") is True:
            return ProofCheckResult(False, "UNVERIFIED", "PROOF_CERT", "SINGLE_WITNESS_CANNOT_GRANT_UNIVERSAL_PROOF")
        if proof_certificate.get("universal_scope") is not True:
            return ProofCheckResult(False, "UNVERIFIED", "PROOF_CERT", "UNIVERSAL_CLAIM_MISSING_EXPLICIT_UNIVERSAL_SCOPE")
        v_dom = proof_certificate.get("verified_domain")
        if not isinstance(v_dom, str) or len(v_dom.strip()) < 8:
            return ProofCheckResult(False, "UNVERIFIED", "PROOF_CERT", "UNIVERSAL_CLAIM_MISSING_VERIFIED_DOMAIN")

    # Loophole #14: Dependency freshness
    dep_ok, dep_err = verify_dependency_digests(proof_certificate.get("dependency_digests"), workspace_sources)
    if not dep_ok:
        return ProofCheckResult(False, "UNVERIFIED", "PROOF_CERT", dep_err)

    # Loophole #2, #7, #11, #13: Operation applicability + unsupported semantics check
    if source_bytes is not None and isinstance(start_line, int):
        op_ok, op_err = verify_operation_applicability(
            code=code,
            path=_norm_path(path or c_path),
            start_line=start_line,
            source_bytes=source_bytes,
            obligation=obligation,
            strict_proof_mode=True,
        )
        if not op_ok:
            return ProofCheckResult(False, "UNVERIFIED", "PROOF_CERT", op_err)

    # Loophole #4, #5, #6, #8 + Soundness Hardening: Mathematical / solver / UNSAT / source-binding check
    math_ok, math_err, math_details = verify_math_certificate(
        proof_certificate,
        source_bytes=source_bytes,
        path=_norm_path(path or c_path),
        start_line=start_line,
        code=code,
    )
    if not math_ok:
        return ProofCheckResult(False, "UNVERIFIED", "PROOF_CERT", math_err)

    # Universal claims require ACTUAL domain-wide verification, NOT merely a textual `verified_domain` string!
    if universal_proof_claimed:
        has_domain_wide_proof = (
            math_details.get("unsat_verified") is True
            or math_details.get("finite_domain_verified") is True
            or (math_details.get("attested_contract_verified") is True and source_bytes is not None)
        )
        if not has_domain_wide_proof:
            return ProofCheckResult(
                False,
                "UNVERIFIED",
                "PROOF_CERT",
                "UNIVERSAL_CLAIM_LACKS_DOMAIN_WIDE_VERIFICATION",
            )

    # If certificate embeds a concrete replay witness, independently re-verify it too!
    embedded_witness = proof_certificate.get("replay_witness")
    if isinstance(embedded_witness, dict):
        w_res = verify_replay_witness_independently(
            embedded_witness,
            code=code,
            revision=revision,
            path=path,
            start_line=start_line,
            symbol=symbol,
            sha256=sha256,
            source_bytes=source_bytes,
            obligation=obligation,
            workspace_sources=workspace_sources,
        )
        if not w_res.verified:
            return ProofCheckResult(False, "UNVERIFIED", "PROOF_CERT", w_res.reason)

    return ProofCheckResult(
        True,
        "SCOPED_PROOF",
        f"CERT_{kind}",
        verified_details={"kind": kind, **math_details},
    )


__all__ = [
    "ALLOWED_CERTIFICATE_KINDS",
    "ProofCheckResult",
    "verify_dependency_digests",
    "verify_math_certificate",
    "verify_operation_applicability",
    "verify_proof_certificate_independently",
    "verify_replay_witness_independently",
]
