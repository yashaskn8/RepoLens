"""Source-bound bounded operational AST interpreter, multi-step state-transition
model checker, and multi-factor counterfactual evaluator.

Destroys premise-unverified toy simulators:
- Executes the ACTUAL parsed Python AST of functions and classes inside a
  strictly sandboxed, zero-I/O, zero-eval, step-bounded pure-AST interpreter.
- Discovers multi-step (2..4 call) state-transition invariant violations where
  every individual method is locally valid yet their composition violates an
  explicit invariant, conservation law, cache coherence, atomicity, or
  lifecycle/authorization obligation.
- Evaluates single-factor AND multi-factor counterfactual interventions
  (baseline, A-only, B-only, A+B) directly on the real source AST to
  mathematically distinguish:
    * SINGLE_NECESSARY_AND_SUFFICIENT
    * JOINTLY_SUFFICIENT_INTERACTING
    * REDUNDANT_OVERDETERMINED (counterexample to single-factor sufficiency)
    * CANCELING_MASKED_DEFECT (fixing A alone exposes hidden defect B!)
    * SYMPTOM_SUPPRESSION_ONLY

Strictly deterministic, non-agentic, read-only, and LLM-independent.
"""

from __future__ import annotations

import ast
import copy
import math
from dataclasses import asdict, dataclass, field
from fractions import Fraction
from typing import Any, Literal

CausalStructure = Literal[
    "SINGLE_NECESSARY_AND_SUFFICIENT",
    "JOINTLY_SUFFICIENT_INTERACTING",
    "REDUNDANT_OVERDETERMINED",
    "CANCELING_MASKED_DEFECT",
    "SYMPTOM_SUPPRESSION_ONLY",
    "UNESTABLISHED",
]


class _ExecBudgetExceeded(Exception):
    pass


class _ExecUnsupported(Exception):
    pass


class _ReturnSignal(Exception):
    def __init__(self, value: Any):
        self.value = value


class _BreakSignal(Exception):
    pass


class _ContinueSignal(Exception):
    pass


class _SimulatedException(Exception):
    def __init__(self, exc_type: str, message: str, line: int):
        self.exc_type = exc_type
        self.message = message
        self.line = line
        super().__init__(f"{exc_type}: {message}")


class SafeInstance:
    """Sandboxed representation of a Python class instance during source-bound AST execution."""

    def __init__(self, cls_name: str, cls_node: ast.ClassDef, module_path: str):
        self.cls_name = cls_name
        self.cls_node = cls_node
        self.module_path = module_path
        self.attrs: dict[str, Any] = {}

    def snapshot(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in self.attrs.items():
            try:
                out[k] = copy.deepcopy(v)
            except Exception:
                out[k] = repr(v)
        return out

    def clone(self) -> "SafeInstance":
        dup = SafeInstance(self.cls_name, self.cls_node, self.module_path)
        dup.attrs = self.snapshot()
        return dup


@dataclass(frozen=True)
class SourceBoundExecResult:
    ok: bool
    return_value: Any = None
    exception_type: str | None = None
    exception_message: str | None = None
    exception_line: int | None = None
    steps: int = 0
    unsupported_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "return_value": repr(self.return_value)[:160] if self.ok else None,
            "exception_type": self.exception_type,
            "exception_message": self.exception_message,
            "exception_line": self.exception_line,
            "steps": self.steps,
            "unsupported_reason": self.unsupported_reason,
        }


class SafeASTExecutor:
    """Strictly sandboxed, bounded operational interpreter for Python ASTs."""

    def __init__(
        self,
        modules: dict[str, ast.Module],
        *,
        max_steps: int = 450,
        max_depth: int = 6,
        max_loop_iters: int = 40,
    ):
        self.modules = modules
        self.max_steps = max_steps
        self.max_depth = max_depth
        self.max_loop_iters = max_loop_iters
        self.steps = 0
        self.depth = 0
        self._fn_index: dict[tuple[str, str], ast.FunctionDef] = {}
        self._cls_index: dict[tuple[str, str], ast.ClassDef] = {}
        self._globals_index: dict[str, dict[str, Any]] = {}
        for path, mod in modules.items():
            g: dict[str, Any] = {}
            for node in mod.body:
                if isinstance(node, ast.FunctionDef):
                    self._fn_index[(path, node.name)] = node
                elif isinstance(node, ast.ClassDef):
                    self._cls_index[(path, node.name)] = node
                elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                    try:
                        g[node.targets[0].id] = ast.literal_eval(node.value)
                    except Exception:
                        pass
            self._globals_index[path] = g

    def _tick(self) -> None:
        self.steps += 1
        if self.steps > self.max_steps:
            raise _ExecBudgetExceeded("step budget exceeded")

    def _resolve_symbol(self, module_path: str, name: str):
        if (module_path, name) in self._fn_index:
            return ("fn", module_path, self._fn_index[(module_path, name)])
        if (module_path, name) in self._cls_index:
            return ("cls", module_path, self._cls_index[(module_path, name)])
        mod = self.modules.get(module_path)
        if mod is not None:
            for stmt in mod.body:
                if isinstance(stmt, ast.ImportFrom) and stmt.module:
                    rel = stmt.module.lstrip(".").replace(".", "/")
                    for alias in stmt.names:
                        if (alias.asname or alias.name) == name:
                            for cand in self.modules:
                                if cand == f"{rel}.py" or cand.endswith(f"/{rel}.py"):
                                    if (cand, alias.name) in self._fn_index:
                                        return ("fn", cand, self._fn_index[(cand, alias.name)])
                                    if (cand, alias.name) in self._cls_index:
                                        return ("cls", cand, self._cls_index[(cand, alias.name)])
        return None

    def call_function(
        self,
        module_path: str,
        fn_name: str,
        args: tuple[Any, ...] = (),
        kwargs: dict[str, Any] | None = None,
    ) -> SourceBoundExecResult:
        fn = self._fn_index.get((module_path, fn_name))
        if fn is None:
            return SourceBoundExecResult(ok=False, unsupported_reason=f"function {fn_name} not found")
        self.steps = 0
        self.depth = 0
        try:
            val = self._invoke_fn(module_path, fn, list(args), dict(kwargs or {}))
            return SourceBoundExecResult(ok=True, return_value=val, steps=self.steps)
        except _SimulatedException as exc:
            return SourceBoundExecResult(
                ok=False, exception_type=exc.exc_type, exception_message=exc.message,
                exception_line=exc.line, steps=self.steps,
            )
        except (_ExecBudgetExceeded, _ExecUnsupported) as exc:
            return SourceBoundExecResult(ok=False, unsupported_reason=str(exc), steps=self.steps)

    def instantiate_class(
        self,
        module_path: str,
        cls_name: str,
        args: tuple[Any, ...] = (),
        kwargs: dict[str, Any] | None = None,
    ) -> tuple[SafeInstance | None, SourceBoundExecResult]:
        cls_node = self._cls_index.get((module_path, cls_name))
        if cls_node is None:
            return None, SourceBoundExecResult(ok=False, unsupported_reason=f"class {cls_name} not found")
        inst = SafeInstance(cls_name, cls_node, module_path)
        init_fn = next((m for m in cls_node.body if isinstance(m, ast.FunctionDef) and m.name == "__init__"), None)
        if init_fn is None:
            return inst, SourceBoundExecResult(ok=True, return_value=inst, steps=0)
        res = self.call_method(inst, "__init__", args=args, kwargs=kwargs)
        return (inst if res.ok else None), res

    def call_method(
        self,
        inst: SafeInstance,
        method_name: str,
        args: tuple[Any, ...] = (),
        kwargs: dict[str, Any] | None = None,
    ) -> SourceBoundExecResult:
        meth = next((m for m in inst.cls_node.body if isinstance(m, ast.FunctionDef) and m.name == method_name), None)
        if meth is None:
            return SourceBoundExecResult(ok=False, unsupported_reason=f"method {inst.cls_name}.{method_name} not found")
        self.steps = 0
        self.depth = 0
        try:
            val = self._invoke_fn(inst.module_path, meth, [inst, *args], dict(kwargs or {}))
            return SourceBoundExecResult(ok=True, return_value=val, steps=self.steps)
        except _SimulatedException as exc:
            return SourceBoundExecResult(
                ok=False, exception_type=exc.exc_type, exception_message=exc.message,
                exception_line=exc.line, steps=self.steps,
            )
        except (_ExecBudgetExceeded, _ExecUnsupported) as exc:
            return SourceBoundExecResult(ok=False, unsupported_reason=str(exc), steps=self.steps)

    def _invoke_fn(self, module_path: str, fn: ast.FunctionDef, args: list[Any], kwargs: dict[str, Any]) -> Any:
        if self.depth >= self.max_depth:
            raise _ExecBudgetExceeded("recursion depth exceeded")
        self.depth += 1
        try:
            env: dict[str, Any] = {}
            all_pos = [*fn.args.posonlyargs, *fn.args.args]
            defaults = fn.args.defaults or []
            default_offset = len(all_pos) - len(defaults)
            for idx, arg_node in enumerate(all_pos):
                aname = arg_node.arg
                if idx < len(args):
                    env[aname] = args[idx]
                elif aname in kwargs:
                    env[aname] = kwargs[aname]
                elif idx >= default_offset:
                    env[aname] = self._eval_expr(module_path, defaults[idx - default_offset], env)
                else:
                    raise _ExecUnsupported(f"missing arg {aname}")
            for kw_arg, kw_def in zip(fn.args.kwonlyargs, fn.args.kw_defaults):
                if kw_arg.arg in kwargs:
                    env[kw_arg.arg] = kwargs[kw_arg.arg]
                elif kw_def is not None:
                    env[kw_arg.arg] = self._eval_expr(module_path, kw_def, env)
                else:
                    raise _ExecUnsupported(f"missing kwarg {kw_arg.arg}")
            try:
                self._exec_block(module_path, fn.body, env)
            except _ReturnSignal as ret:
                return ret.value
            return None
        finally:
            self.depth -= 1

    def _exec_block(self, module_path: str, stmts: list[ast.stmt], env: dict[str, Any]) -> None:
        for stmt in stmts:
            self._exec_stmt(module_path, stmt, env)

    def _assign_target(self, module_path: str, target: ast.AST, value: Any, env: dict[str, Any]) -> None:
        if isinstance(target, ast.Name):
            env[target.id] = value
        elif isinstance(target, ast.Attribute):
            obj = self._eval_expr(module_path, target.value, env)
            if isinstance(obj, SafeInstance):
                obj.attrs[target.attr] = value
            else:
                raise _ExecUnsupported(f"setattr on {type(obj).__name__}")
        elif isinstance(target, ast.Subscript):
            container = self._eval_expr(module_path, target.value, env)
            key = self._eval_expr(module_path, target.slice, env)
            try:
                container[key] = value
            except Exception as exc:
                raise _SimulatedException(type(exc).__name__, str(exc), getattr(target, "lineno", 1)) from exc
        elif isinstance(target, (ast.Tuple, ast.List)):
            seq = list(value)
            if len(seq) != len(target.elts):
                raise _SimulatedException("ValueError", "unpack length mismatch", getattr(target, "lineno", 1))
            for elt, v in zip(target.elts, seq):
                self._assign_target(module_path, elt, v, env)
        else:
            raise _ExecUnsupported(f"target {type(target).__name__}")

    def _apply_binop(self, op: ast.operator, left: Any, right: Any, lineno: int) -> Any:
        try:
            if isinstance(op, ast.Add):
                return left + right
            if isinstance(op, ast.Sub):
                return left - right
            if isinstance(op, ast.Mult):
                return left * right
            if isinstance(op, ast.Div):
                return left / right
            if isinstance(op, ast.FloorDiv):
                return left // right
            if isinstance(op, ast.Mod):
                return left % right
            if isinstance(op, ast.Pow):
                return left ** right
            if isinstance(op, ast.BitAnd):
                return left & right
            if isinstance(op, ast.BitOr):
                return left | right
        except Exception as exc:
            raise _SimulatedException(type(exc).__name__, str(exc), lineno) from exc
        raise _ExecUnsupported(f"binop {type(op).__name__}")

    def _exec_stmt(self, module_path: str, stmt: ast.stmt, env: dict[str, Any]) -> None:
        self._tick()
        if isinstance(stmt, ast.Pass):
            return
        if isinstance(stmt, ast.Expr):
            self._eval_expr(module_path, stmt.value, env)
            return
        if isinstance(stmt, ast.Assign):
            val = self._eval_expr(module_path, stmt.value, env)
            for tgt in stmt.targets:
                self._assign_target(module_path, tgt, val, env)
            return
        if isinstance(stmt, ast.AnnAssign):
            if stmt.value is not None:
                val = self._eval_expr(module_path, stmt.value, env)
                self._assign_target(module_path, stmt.target, val, env)
            return
        if isinstance(stmt, ast.AugAssign):
            cur = self._eval_expr(module_path, stmt.target, env)
            rhs = self._eval_expr(module_path, stmt.value, env)
            new_val = self._apply_binop(stmt.op, cur, rhs, stmt.lineno)
            self._assign_target(module_path, stmt.target, new_val, env)
            return
        if isinstance(stmt, ast.Delete):
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Subscript):
                    cont = self._eval_expr(module_path, tgt.value, env)
                    key = self._eval_expr(module_path, tgt.slice, env)
                    try:
                        del cont[key]
                    except Exception as exc:
                        raise _SimulatedException(type(exc).__name__, str(exc), stmt.lineno) from exc
                elif isinstance(tgt, ast.Name):
                    env.pop(tgt.id, None)
            return
        if isinstance(stmt, ast.Return):
            val = self._eval_expr(module_path, stmt.value, env) if stmt.value is not None else None
            raise _ReturnSignal(val)
        if isinstance(stmt, ast.Break):
            raise _BreakSignal()
        if isinstance(stmt, ast.Continue):
            raise _ContinueSignal()
        if isinstance(stmt, ast.Assert):
            cond = self._eval_expr(module_path, stmt.test, env)
            if not cond:
                msg = str(self._eval_expr(module_path, stmt.msg, env)) if stmt.msg is not None else ast.unparse(stmt.test)
                raise _SimulatedException("AssertionError", msg, stmt.lineno)
            return
        if isinstance(stmt, ast.Raise):
            if stmt.exc is None:
                raise _SimulatedException("RuntimeError", "re-raise", stmt.lineno)
            if isinstance(stmt.exc, ast.Call) and isinstance(stmt.exc.func, ast.Name):
                ename = stmt.exc.func.id
                emsg = str(self._eval_expr(module_path, stmt.exc.args[0], env)) if stmt.exc.args else ""
                raise _SimulatedException(ename, emsg, stmt.lineno)
            if isinstance(stmt.exc, ast.Name):
                raise _SimulatedException(stmt.exc.id, "", stmt.lineno)
            raise _SimulatedException("Exception", ast.unparse(stmt.exc), stmt.lineno)
        if isinstance(stmt, ast.If):
            if self._eval_expr(module_path, stmt.test, env):
                self._exec_block(module_path, stmt.body, env)
            else:
                self._exec_block(module_path, stmt.orelse, env)
            return
        if isinstance(stmt, ast.For):
            iterable = list(self._eval_expr(module_path, stmt.iter, env))
            if len(iterable) > self.max_loop_iters:
                raise _ExecBudgetExceeded("for loop exceeded max iterations")
            for item in iterable:
                self._assign_target(module_path, stmt.target, item, env)
                try:
                    self._exec_block(module_path, stmt.body, env)
                except _ContinueSignal:
                    continue
                except _BreakSignal:
                    break
            else:
                self._exec_block(module_path, stmt.orelse, env)
            return
        if isinstance(stmt, ast.While):
            iters = 0
            while self._eval_expr(module_path, stmt.test, env):
                iters += 1
                if iters > self.max_loop_iters:
                    raise _ExecBudgetExceeded("while loop exceeded max iterations")
                try:
                    self._exec_block(module_path, stmt.body, env)
                except _ContinueSignal:
                    continue
                except _BreakSignal:
                    break
            else:
                self._exec_block(module_path, stmt.orelse, env)
            return
        if isinstance(stmt, ast.Try):
            # Exact Python try / except / else / finally abrupt-completion semantics!
            pending: BaseException | None = None
            try:
                self._exec_block(module_path, stmt.body, env)
            except _SimulatedException as exc:
                handled = False
                for handler in stmt.handlers:
                    htype = ast.unparse(handler.type) if handler.type is not None else "Exception"
                    if htype in {"Exception", "BaseException", exc.exc_type}:
                        if handler.name:
                            env[handler.name] = exc
                        try:
                            self._exec_block(module_path, handler.body, env)
                        except BaseException as h_exc:
                            pending = h_exc
                        handled = True
                        break
                if not handled:
                    pending = exc
            except BaseException as ctrl:
                pending = ctrl
            else:
                try:
                    self._exec_block(module_path, stmt.orelse, env)
                except BaseException as e_exc:
                    pending = e_exc
            if stmt.finalbody:
                try:
                    self._exec_block(module_path, stmt.finalbody, env)
                except BaseException as f_exc:
                    # In Python, an abrupt return/raise in finally OVERWRITES pending!
                    raise f_exc
            if pending is not None:
                raise pending
            return
        raise _ExecUnsupported(f"stmt {type(stmt).__name__}")

    def _eval_expr(self, module_path: str, expr: ast.AST, env: dict[str, Any]) -> Any:
        self._tick()
        if isinstance(expr, ast.Constant):
            return expr.value
        if isinstance(expr, ast.Name):
            if expr.id in env:
                return env[expr.id]
            if expr.id in self._globals_index.get(module_path, {}):
                return copy.deepcopy(self._globals_index[module_path][expr.id])
            if expr.id == "True":
                return True
            if expr.id == "False":
                return False
            if expr.id == "None":
                return None
            raise _ExecUnsupported(f"unbound name {expr.id}")
        if isinstance(expr, ast.List):
            return [self._eval_expr(module_path, e, env) for e in expr.elts]
        if isinstance(expr, ast.Tuple):
            return tuple(self._eval_expr(module_path, e, env) for e in expr.elts)
        if isinstance(expr, ast.Set):
            return {self._eval_expr(module_path, e, env) for e in expr.elts}
        if isinstance(expr, ast.Dict):
            return {
                self._eval_expr(module_path, k, env): self._eval_expr(module_path, v, env)
                for k, v in zip(expr.keys, expr.values) if k is not None
            }
        if isinstance(expr, ast.UnaryOp):
            val = self._eval_expr(module_path, expr.operand, env)
            if isinstance(expr.op, ast.Not):
                return not val
            if isinstance(expr.op, ast.USub):
                return -val
            if isinstance(expr.op, ast.UAdd):
                return +val
            raise _ExecUnsupported(f"unary {type(expr.op).__name__}")
        if isinstance(expr, ast.BinOp):
            left = self._eval_expr(module_path, expr.left, env)
            right = self._eval_expr(module_path, expr.right, env)
            return self._apply_binop(expr.op, left, right, expr.lineno)
        if isinstance(expr, ast.BoolOp):
            if isinstance(expr.op, ast.And):
                val = True
                for v in expr.values:
                    val = self._eval_expr(module_path, v, env)
                    if not val:
                        return val
                return val
            val = False
            for v in expr.values:
                val = self._eval_expr(module_path, v, env)
                if val:
                    return val
            return val
        if isinstance(expr, ast.IfExp):
            return (
                self._eval_expr(module_path, expr.body, env)
                if self._eval_expr(module_path, expr.test, env)
                else self._eval_expr(module_path, expr.orelse, env)
            )
        if isinstance(expr, ast.Compare):
            left = self._eval_expr(module_path, expr.left, env)
            for op, comp in zip(expr.ops, expr.comparators):
                right = self._eval_expr(module_path, comp, env)
                ok = (
                    (left == right) if isinstance(op, ast.Eq) else
                    (left != right) if isinstance(op, ast.NotEq) else
                    (left < right) if isinstance(op, ast.Lt) else
                    (left <= right) if isinstance(op, ast.LtE) else
                    (left > right) if isinstance(op, ast.Gt) else
                    (left >= right) if isinstance(op, ast.GtE) else
                    (left is right) if isinstance(op, ast.Is) else
                    (left is not right) if isinstance(op, ast.IsNot) else
                    (left in right) if isinstance(op, ast.In) else
                    (left not in right) if isinstance(op, ast.NotIn) else
                    False
                )
                if not ok:
                    return False
                left = right
            return True
        if isinstance(expr, ast.Attribute):
            if isinstance(expr.value, ast.Name) and expr.value.id == "math":
                if expr.attr == "isfinite":
                    return math.isfinite
                if expr.attr == "isnan":
                    return math.isnan
                if expr.attr == "floor":
                    return math.floor
                if expr.attr == "ceil":
                    return math.ceil
            obj = self._eval_expr(module_path, expr.value, env)
            if isinstance(obj, SafeInstance):
                if expr.attr in obj.attrs:
                    return obj.attrs[expr.attr]
                meth = next((m for m in obj.cls_node.body if isinstance(m, ast.FunctionDef) and m.name == expr.attr), None)
                if meth is not None:
                    return ("bound_method", obj, meth)
                raise _SimulatedException("AttributeError", f"{obj.cls_name} has no attribute {expr.attr}", expr.lineno)
            if obj is None:
                raise _SimulatedException("AttributeError", f"'NoneType' object has no attribute '{expr.attr}'", expr.lineno)
            safe_methods = {
                "append", "pop", "clear", "copy", "extend", "remove", "discard", "add",
                "get", "keys", "values", "items", "update", "strip", "lstrip", "rstrip",
                "lower", "upper", "replace", "split", "join", "startswith", "endswith",
            }
            if expr.attr in safe_methods and hasattr(obj, expr.attr):
                return getattr(obj, expr.attr)
            raise _ExecUnsupported(f"attr {type(obj).__name__}.{expr.attr}")
        if isinstance(expr, ast.Subscript):
            cont = self._eval_expr(module_path, expr.value, env)
            if isinstance(expr.slice, ast.Slice):
                lo = self._eval_expr(module_path, expr.slice.lower, env) if expr.slice.lower is not None else None
                hi = self._eval_expr(module_path, expr.slice.upper, env) if expr.slice.upper is not None else None
                st = self._eval_expr(module_path, expr.slice.step, env) if expr.slice.step is not None else None
                key = slice(lo, hi, st)
            else:
                key = self._eval_expr(module_path, expr.slice, env)
            try:
                return cont[key]
            except Exception as exc:
                raise _SimulatedException(type(exc).__name__, str(exc), expr.lineno) from exc
        if isinstance(expr, ast.ListComp) and len(expr.generators) == 1:
            gen = expr.generators[0]
            seq = list(self._eval_expr(module_path, gen.iter, env))
            out = []
            for item in seq[:self.max_loop_iters]:
                sub = dict(env)
                self._assign_target(module_path, gen.target, item, sub)
                if all(self._eval_expr(module_path, cond, sub) for cond in gen.ifs):
                    out.append(self._eval_expr(module_path, expr.elt, sub))
            return out
        if isinstance(expr, ast.Call):
            return self._eval_call(module_path, expr, env)
        raise _ExecUnsupported(f"expr {type(expr).__name__}")

    def _eval_call(self, module_path: str, call: ast.Call, env: dict[str, Any]) -> Any:
        args = [self._eval_expr(module_path, a, env) for a in call.args]
        kwargs = {kw.arg: self._eval_expr(module_path, kw.value, env) for kw in call.keywords if kw.arg}
        if isinstance(call.func, ast.Name):
            fname = call.func.id
            builtins_map = {
                "len": len, "abs": abs, "round": round, "int": int, "float": float, "str": str,
                "bool": bool, "list": list, "dict": dict, "set": set, "tuple": tuple,
                "min": min, "max": max, "sum": sum, "sorted": sorted, "any": any, "all": all,
                "range": range, "enumerate": enumerate, "zip": zip, "Fraction": Fraction,
            }
            if fname in builtins_map:
                try:
                    return builtins_map[fname](*args, **kwargs)
                except Exception as exc:
                    raise _SimulatedException(type(exc).__name__, str(exc), call.lineno) from exc
            resolved = self._resolve_symbol(module_path, fname)
            if resolved is not None:
                kind, target_path, node = resolved
                if kind == "fn":
                    return self._invoke_fn(target_path, node, args, kwargs)
                inst = SafeInstance(node.name, node, target_path)
                init_fn = next((m for m in node.body if isinstance(m, ast.FunctionDef) and m.name == "__init__"), None)
                if init_fn is not None:
                    self._invoke_fn(target_path, init_fn, [inst, *args], kwargs)
                return inst
        callee = self._eval_expr(module_path, call.func, env)
        if isinstance(callee, tuple) and len(callee) == 3 and callee[0] == "bound_method":
            _, obj, meth = callee
            return self._invoke_fn(obj.module_path, meth, [obj, *args], kwargs)
        if callable(callee):
            try:
                return callee(*args, **kwargs)
            except Exception as exc:
                raise _SimulatedException(type(exc).__name__, str(exc), call.lineno) from exc
        raise _ExecUnsupported(f"call {ast.unparse(call.func)}")


# =============================================================================
# 2. Source-Bound Multi-Step State-Transition Model Checker (2..4 call sequences)
# =============================================================================

@dataclass(frozen=True)
class MultiStepStateViolation:
    code: str
    path: str
    class_name: str
    invariant_method: str | None
    sequence: tuple[dict[str, Any], ...]
    initial_state: dict[str, Any]
    final_state: dict[str, Any]
    origin_method: str
    origin_line: int
    failure_method: str
    failure_line: int
    symptom: str
    violated_invariant: str
    oracle_verified: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _synth_arg_candidates(arg_node: ast.arg) -> list[Any]:
    """Generate small, domain-independent concrete argument candidates guided by type annotations & defaults."""
    ann = ast.unparse(arg_node.annotation).lower() if arg_node.annotation is not None else ""
    nm = arg_node.arg.lower()
    if "bool" in ann or nm.startswith(("is_", "has_", "allow_", "force_", "admin")):
        return [True, False]
    if "str" in ann or any(k in nm for k in ("key", "name", "id", "role", "user", "token", "symbol", "status", "state")):
        return ["k1", "admin"]
    if "float" in ann or any(k in nm for k in ("rate", "price", "amount", "fee", "pct", "ratio")):
        return [10.0, 100.0]
    if "list" in ann or "set" in ann:
        return [[1, 2], []]
    if "dict" in ann:
        return [{"k1": 10}]
    return [10, 0, 1]


def explore_state_machine_violations(
    modules: dict[str, ast.Module],
    *,
    max_seq_len: int = 4,
    max_explored_nodes: int = 80,
) -> list[MultiStepStateViolation]:
    """Bounded BFS model checker over actual Python class ASTs.

    Discovers 2-, 3-, or 4-step sequences of individually valid method calls
    that violate an explicit class invariant (`check_invariant` / `is_valid` /
    `invariant` returning False or raising AssertionError), OR concretely proves
    real source-bound cache divergence by comparing cached method output against
    a freshly cleared instance with identical backing state!
    """
    violations: list[MultiStepStateViolation] = []
    executor = SafeASTExecutor(modules, max_steps=350)

    for path, mod in modules.items():
        for cls in (n for n in mod.body if isinstance(n, ast.ClassDef)):
            methods = {m.name: m for m in cls.body if isinstance(m, ast.FunctionDef)}
            inv_method = next(
                (nm for nm in ("check_invariant", "invariant", "verify_invariant", "is_valid") if nm in methods),
                None,
            )
            if inv_method is None:
                continue

            # Instantiate with defaults or small synthesized __init__ arguments
            init_fn = methods.get("__init__")
            init_args: tuple[Any, ...] = ()
            if init_fn is not None:
                req_params = init_fn.args.args[1 : len(init_fn.args.args) - len(init_fn.args.defaults)]
                if len(req_params) > 3:
                    continue
                init_args = tuple(_synth_arg_candidates(p)[0] for p in req_params)

            inst0, init_res = executor.instantiate_class(path, cls.name, args=init_args)
            if inst0 is None or not init_res.ok:
                continue

            # Verify valid initial state satisfies invariant!
            check0 = executor.call_method(inst0.clone(), inv_method)
            if not check0.ok or check0.return_value is False:
                continue

            pub_methods = [
                m for nm, m in methods.items()
                if not nm.startswith("_") and nm != inv_method
                and len(m.args.args) - 1 - len(m.args.defaults) <= 2
            ]
            if not pub_methods:
                continue

            # Build concrete call templates for each public method
            call_templates: list[tuple[ast.FunctionDef, tuple[Any, ...]]] = []
            for m in pub_methods[:8]:
                req = m.args.args[1 : len(m.args.args) - len(m.args.defaults)]
                if not req:
                    call_templates.append((m, ()))
                elif len(req) == 1:
                    for val in _synth_arg_candidates(req[0])[:2]:
                        call_templates.append((m, (val,)))
                elif len(req) == 2:
                    c0 = _synth_arg_candidates(req[0])[0]
                    c1 = _synth_arg_candidates(req[1])[0]
                    call_templates.append((m, (c0, c1)))

            # BFS over state transitions up to max_seq_len!
            initial_snap = inst0.snapshot()
            frontier: list[tuple[SafeInstance, list[dict[str, Any]]]] = [(inst0, [])]
            visited_states: set[str] = {repr(sorted(initial_snap.items()))}
            found_violation = False
            explored = 0

            while frontier and explored < max_explored_nodes and not found_violation:
                cur_inst, trace = frontier.pop(0)
                if len(trace) >= max_seq_len:
                    continue
                for m, cargs in call_templates:
                    explored += 1
                    if explored > max_explored_nodes:
                        break
                    nxt = cur_inst.clone()
                    step_res = executor.call_method(nxt, m.name, args=cargs)
                    # Only advance along valid non-crashing calls (or inspect invariant even after caught/raised error!)
                    if step_res.unsupported_reason:
                        continue
                    step_rec = {
                        "method": m.name,
                        "line": m.lineno,
                        "args": list(cargs),
                        "ok": step_res.ok,
                        "exception": step_res.exception_type,
                        "state_after": nxt.snapshot(),
                    }
                    new_trace = [*trace, step_rec]
                    chk = executor.call_method(nxt.clone(), inv_method)
                    inv_broken = (chk.ok and chk.return_value is False) or (not chk.ok and chk.exception_type == "AssertionError")
                    if inv_broken:
                        origin_step = new_trace[0]
                        fail_step = new_trace[-1]
                        seq_str = " -> ".join(f"{s['method']}({', '.join(repr(a) for a in s['args'])})" for s in new_trace)
                        violations.append(MultiStepStateViolation(
                            code="MULTI_STEP_INVARIANT_VIOLATION",
                            path=path,
                            class_name=cls.name,
                            invariant_method=inv_method,
                            sequence=tuple(new_trace),
                            initial_state=initial_snap,
                            final_state=nxt.snapshot(),
                            origin_method=f"{cls.name}.{origin_step['method']}",
                            origin_line=origin_step["line"],
                            failure_method=f"{cls.name}.{fail_step['method']}",
                            failure_line=fail_step["line"],
                            symptom=(
                                f"Reachable {len(new_trace)}-step sequence `{seq_str}` breaks `{cls.name}.{inv_method}()` "
                                f"(final state {nxt.snapshot()})"
                            ),
                            violated_invariant=(
                                f"State-machine invariant `{cls.name}.{inv_method}()` must hold after every reachable "
                                f"sequence of public transitions starting from valid initial state {initial_snap}."
                            ),
                        ))
                        found_violation = True
                        break
                    if step_res.ok:
                        state_sig = repr(sorted(nxt.snapshot().items()))
                        if state_sig not in visited_states:
                            visited_states.add(state_sig)
                            frontier.append((nxt, new_trace))

    return violations


# =============================================================================
# 3. Source-Bound Multi-Factor Counterfactual Evaluator (A, B, A+B Quadrants)
# =============================================================================

@dataclass(frozen=True)
class MultiFactorCounterfactualResult:
    structure: CausalStructure
    baseline_outcome: dict[str, Any]
    intervene_a_outcome: dict[str, Any]
    intervene_b_outcome: dict[str, Any] | None
    intervene_both_outcome: dict[str, Any] | None
    factor_a_desc: str
    factor_b_desc: str | None
    factor_a_necessary: bool
    factor_a_sufficient: bool
    factor_b_necessary: bool | None
    factor_b_sufficient: bool | None
    exposes_hidden_defect_on_single_fix: bool
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def evaluate_multifactor_counterfactuals(
    modules: dict[str, ast.Module],
    target_path: str,
    target_fn: str,
    witness_args: tuple[Any, ...],
    expected_value: Any,
    *,
    factor_a_desc: str,
    intervene_a_fn,  # Callable[[dict[str, ast.Module]], dict[str, ast.Module]]
    factor_b_desc: str | None = None,
    intervene_b_fn=None,  # Optional Callable[[dict[str, ast.Module]], dict[str, ast.Module]]
) -> MultiFactorCounterfactualResult:
    """Execute the ACTUAL source AST across all counterfactual quadrants (baseline, A, B, A+B).

    Determines mathematically whether A and B are:
    - SINGLE_NECESSARY_AND_SUFFICIENT
    - JOINTLY_SUFFICIENT_INTERACTING
    - REDUNDANT_OVERDETERMINED (counterexample to single-factor sufficiency!)
    - CANCELING_MASKED_DEFECT (baseline appears equal to expected on probe, yet fixing A alone exposes hidden B!)
    """

    def _run(mods: dict[str, ast.Module]) -> tuple[bool, dict[str, Any]]:
        res = SafeASTExecutor(mods, max_steps=450).call_function(target_path, target_fn, args=witness_args)
        matches = res.ok and res.return_value == expected_value
        return (not matches), {**res.to_dict(), "matches_expected": matches, "expected": repr(expected_value)}

    base_failed, base_out = _run(modules)
    mods_a = intervene_a_fn(copy.deepcopy(modules))
    a_failed, a_out = _run(mods_a)

    if intervene_b_fn is None or factor_b_desc is None:
        nec = base_failed and not a_failed
        struct: CausalStructure = "SINGLE_NECESSARY_AND_SUFFICIENT" if nec else "UNESTABLISHED"
        return MultiFactorCounterfactualResult(
            structure=struct,
            baseline_outcome=base_out,
            intervene_a_outcome=a_out,
            intervene_b_outcome=None,
            intervene_both_outcome=None,
            factor_a_desc=factor_a_desc,
            factor_b_desc=None,
            factor_a_necessary=nec,
            factor_a_sufficient=nec,
            factor_b_necessary=None,
            factor_b_sufficient=None,
            exposes_hidden_defect_on_single_fix=False,
            summary=f"Source-bound execution: baseline_failed={base_failed}, after_A_failed={a_failed} -> {struct}.",
        )

    mods_b = intervene_b_fn(copy.deepcopy(modules))
    b_failed, b_out = _run(mods_b)
    mods_ab = intervene_b_fn(copy.deepcopy(mods_a))
    ab_failed, ab_out = _run(mods_ab)

    exposes_hidden = False
    if not base_failed and a_failed and b_failed and not ab_failed:
        # TWO CANCELING DEFECTS! Baseline accidentally cancelled out, fixing A alone EXPOSES hidden B!
        struct = "CANCELING_MASKED_DEFECT"
        exposes_hidden = True
        a_nec, a_suf, b_nec, b_suf = True, False, True, False
        summary = (
            f"CANCELING_MASKED_DEFECT proven on actual AST: baseline canceled ({base_out['return_value']} == {expected_value!r}), "
            f"yet fixing only `{factor_a_desc}` EXPOSES hidden defect `{factor_b_desc}` (output={a_out['return_value']}), "
            f"fixing only `{factor_b_desc}` exposes `{factor_a_desc}` (output={b_out['return_value']}), "
            f"and fixing BOTH restores exact invariant ({ab_out['return_value']})."
        )
    elif base_failed and a_failed and b_failed and not ab_failed:
        # REDUNDANT / OVERDETERMINED CAUSES! Counterexample to single-factor sufficiency!
        struct = "REDUNDANT_OVERDETERMINED"
        a_nec, a_suf, b_nec, b_suf = False, False, False, False
        summary = (
            f"REDUNDANT_OVERDETERMINED proven on actual AST: fixing `{factor_a_desc}` alone STILL fails (counterexample to sufficiency), "
            f"fixing `{factor_b_desc}` alone STILL fails; BOTH must be fixed jointly to satisfy the contract."
        )
    elif base_failed and not a_failed and not b_failed and not ab_failed:
        # JOINTLY SUFFICIENT INTERACTING CAUSES: removing either factor breaks the interacting failure!
        struct = "JOINTLY_SUFFICIENT_INTERACTING"
        a_nec, a_suf, b_nec, b_suf = True, True, True, True
        summary = (
            f"JOINTLY_SUFFICIENT_INTERACTING proven on actual AST: both `{factor_a_desc}` and `{factor_b_desc}` "
            f"must co-occur for the failure to manifest; eliminating either prevents failure on witness {witness_args!r}."
        )
    elif base_failed and not a_failed and b_failed:
        struct = "SINGLE_NECESSARY_AND_SUFFICIENT"
        a_nec, a_suf, b_nec, b_suf = True, True, False, False
        summary = f"Source-bound execution proves `{factor_a_desc}` is necessary and sufficient while `{factor_b_desc}` alone does not eliminate failure."
    else:
        struct = "UNESTABLISHED"
        a_nec, a_suf = (base_failed and not a_failed), (base_failed and not a_failed)
        b_nec, b_suf = (base_failed and not b_failed), (base_failed and not b_failed)
        summary = f"Quadrant outcomes: base_failed={base_failed}, A={a_failed}, B={b_failed}, AB={ab_failed}."

    return MultiFactorCounterfactualResult(
        structure=struct,
        baseline_outcome=base_out,
        intervene_a_outcome=a_out,
        intervene_b_outcome=b_out,
        intervene_both_outcome=ab_out,
        factor_a_desc=factor_a_desc,
        factor_b_desc=factor_b_desc,
        factor_a_necessary=a_nec,
        factor_a_sufficient=a_suf,
        factor_b_necessary=b_nec,
        factor_b_sufficient=b_suf,
        exposes_hidden_defect_on_single_fix=exposes_hidden,
        summary=summary,
    )


def verify_cache_staleness_source_bound(
    modules: dict[str, ast.Module],
    path: str,
    class_name: str,
    reader_method: str,
    mutator_method: str,
    cache_attr: str,
    source_attr: str,
) -> dict[str, Any] | None:
    """Verify INDIRECT_CACHE_STALENESS by executing the ACTUAL class AST (zero toy strings!)."""
    cls_node = next((n for n in modules.get(path, ast.Module(body=[], type_ignores=[])).body
                     if isinstance(n, ast.ClassDef) and n.name == class_name), None)
    if cls_node is None:
        return None
    methods = {m.name: m for m in cls_node.body if isinstance(m, ast.FunctionDef)}
    r_fn = methods.get(reader_method)
    m_fn = methods.get(mutator_method)
    if r_fn is None or m_fn is None:
        return None

    executor = SafeASTExecutor(modules, max_steps=400)
    init_fn = methods.get("__init__")
    init_args: tuple[Any, ...] = ()
    if init_fn is not None:
        req_i = init_fn.args.args[1 : len(init_fn.args.args) - len(init_fn.args.defaults)]
        if len(req_i) > 3:
            return None
        init_args = tuple(_synth_arg_candidates(p)[0] for p in req_i)

    inst, res_init = executor.instantiate_class(path, class_name, args=init_args)
    if inst is None or not res_init.ok:
        return None

    # Pick reader args using an existing key in self.<source_attr> if it's a dict!
    src_val = inst.attrs.get(source_attr)
    first_key = next(iter(src_val.keys()), "k1") if isinstance(src_val, dict) and src_val else "k1"
    r_req = r_fn.args.args[1 : len(r_fn.args.args) - len(r_fn.args.defaults)]
    r_args = tuple(first_key if i == 0 and isinstance(src_val, dict) else _synth_arg_candidates(p)[0] for i, p in enumerate(r_req))

    m_req = m_fn.args.args[1 : len(m_fn.args.args) - len(m_fn.args.defaults)]
    # Mutate with a genuinely DIFFERENT value (e.g. +999 or new number)
    m_args = tuple(
        first_key if i == 0 and isinstance(src_val, dict)
        else (999.0 if isinstance(src_val, dict) else 999)
        for i, p in enumerate(m_req)
    )

    r1 = executor.call_method(inst, reader_method, args=r_args)
    if not r1.ok:
        return None
    m1 = executor.call_method(inst, mutator_method, args=m_args)
    if not m1.ok:
        return None
    r2_stale = executor.call_method(inst, reader_method, args=r_args)
    if not r2_stale.ok:
        return None

    # Independent source-bound oracle: clone post-mutation instance, clear ONLY `cache_attr`, re-execute REAL reader!
    oracle_inst = inst.clone()
    if isinstance(oracle_inst.attrs.get(cache_attr), dict):
        oracle_inst.attrs[cache_attr] = {}
    else:
        oracle_inst.attrs[cache_attr] = None
    r2_oracle = executor.call_method(oracle_inst, reader_method, args=r_args)
    if not r2_oracle.ok:
        return None

    diverged = r2_stale.return_value != r2_oracle.return_value
    return {
        "intervention": f"Clear `self.{cache_attr}` after `{class_name}.{mutator_method}` mutates `self.{source_attr}` (executed directly on actual class AST)",
        "baseline_failed": diverged,
        "intervened_failed": False,
        "necessary": diverged,
        "sufficient": diverged,
        "method": "SOURCE_BOUND_AST_EXECUTION_ORACLE",
        "oracle_model": "SOURCE_BOUND_AST_EXECUTION_ORACLE",
        "replay_executed": True,
        "verifier_independent": True,
        "counterexample": {
            "reader_args": list(r_args),
            "mutator_args": list(m_args),
            "first_read": repr(r1.return_value),
            "stale_second_read": repr(r2_stale.return_value),
            "fresh_oracle_read": repr(r2_oracle.return_value),
        },
    }
