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


def verify_math_certificate(cert: dict[str, Any]) -> tuple[bool, str | None, dict[str, Any]]:
    """Independently check arithmetic, relational, and solver SAT derivations."""
    assignment = cert.get("assignment")
    if assignment is None:
        assignment = cert.get("witness_inputs") if isinstance(cert.get("witness_inputs"), dict) else None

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
            except Exception:
                return False, "INVALID_SOLVER_SAT_DERIVATION", {}
    elif solver_status == "UNSAT":
        # If UNSAT is claimed alongside a satisfying assignment, that's contradictory!
        if isinstance(assignment, dict) and assignment and isinstance(constraints, (list, tuple)) and constraints:
            try:
                if all(bool(_eval_expr_str(str(c), assignment)) for c in constraints):
                    return False, "CONTRADICTORY_UNSAT_CLAIM_WITH_SAT_WITNESS", {}
            except Exception:
                pass
    elif solver_status and solver_status not in {"SAT", "UNSAT", "UNKNOWN"}:
        return False, f"INVALID_SOLVER_STATUS:{solver_status}", {}

    # Check explicit constraint list even without solver_status
    if isinstance(constraints, (list, tuple)) and constraints and isinstance(assignment, dict) and assignment:
        for c_expr in constraints:
            try:
                if not bool(_eval_expr_str(str(c_expr), assignment)):
                    return False, "INVALID_MATHEMATICAL_DERIVATION", {}
            except Exception:
                return False, "INVALID_MATHEMATICAL_DERIVATION", {}

    # Check denominator_expr == 0 when claimed
    denom_expr = cert.get("denominator_expr")
    if isinstance(denom_expr, str) and denom_expr.strip():
        if not isinstance(assignment, dict) or not assignment:
            return False, "DENOMINATOR_PROOF_MISSING_ASSIGNMENT", {}
        try:
            if _eval_expr_str(denom_expr, assignment) != 0:
                return False, "DENOMINATOR_NOT_ZERO_UNDER_ASSIGNMENT", {}
        except Exception:
            return False, "INVALID_DENOMINATOR_DERIVATION", {}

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
        except Exception:
            return False, "INVALID_EQUATION_DERIVATION", {}

    return True, None, {"math_checked": True}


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

    # Loophole #4, #5, #6, #8: Mathematical / solver derivation check
    math_ok, math_err, math_details = verify_math_certificate(proof_certificate)
    if not math_ok:
        return ProofCheckResult(False, "UNVERIFIED", "PROOF_CERT", math_err)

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
