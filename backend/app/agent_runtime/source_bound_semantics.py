"""Source-bound bounded operational AST interpreter, sound state-transition
model checker with trace-minimized causal attribution, and hardened multi-factor
counterfactual evaluator.

Declared supported semantic subset (sound within this boundary; all other
constructs explicitly fail closed with outcome="UNSUPPORTED" or
outcome="BUDGET_EXHAUSTED" and NEVER become evidence of application defects):
- Python calling convention: posonlyargs, args, *vararg, kwonlyargs, **kwarg,
  definition-time default evaluation (preserving mutable default identity),
  missing/duplicate/excess argument TypeError checks.
- Lexical scoping: nested functions, lambdas, closures (cell references),
  `global`, `nonlocal`, UnboundLocalError on uninitialized locals, isolated
  comprehension scopes (`ListComp`, `SetComp`, `DictComp`).
- Exceptions: Python built-in exception inheritance hierarchy, tuple handlers,
  bare `raise` preserving active exception (or RuntimeError outside except),
  `raise X from Y` chaining, `except E as e:` variable deletion on handler exit,
  exact try/except/else/finally abrupt-completion semantics.
- Iteration & control flow: lazy iterator consumption (`for`, `iter`, `next`,
  `StopIteration`), dict/set size-change-during-iteration detection,
  `break`/`continue`/`return`/`for..else`/`while..else`.
- Classes: single/multi-base MRO method lookup, `@property` read access,
  basic dunder hooks (`__len__`, `__bool__`, `__eq__`, `__add__`, `__sub__`,
  `__getitem__`, `__contains__`), object identity (`is` / `is not`), aliasing.
- Pre-allocation resource guards enforced BEFORE computing exponents, shifts,
  sequence repetition, or oversized containers.

Strictly deterministic, non-agentic, read-only, and LLM-independent.
"""

from __future__ import annotations

import ast
import copy
import itertools
import math
from dataclasses import asdict, dataclass, field
from fractions import Fraction
from typing import Any, Callable, Literal

ExecOutcome = Literal["RETURNED", "RAISED", "UNSUPPORTED", "BUDGET_EXHAUSTED"]

CausalStructure = Literal[
    "SINGLE_NECESSARY_AND_SUFFICIENT",
    "JOINTLY_SUFFICIENT_INTERACTING",
    "REDUNDANT_OVERDETERMINED",
    "CANCELING_MASKED_DEFECT",
    "SYMPTOM_SUPPRESSION_ONLY",
    "REGRESSION_INTRODUCED",
    "UNESTABLISHED",
]

SUPPORTED_SEMANTIC_BOUNDARY: dict[str, Any] = {
    "engine": "SafeASTExecutor",
    "supported": (
        "pure_python_expressions_and_statements",
        "posonly_kwonly_varargs_kwargs_definition_time_defaults",
        "lexical_closures_global_nonlocal_comprehension_scope",
        "builtin_exception_hierarchy_tuple_handlers_bare_reraise_try_except_else_finally",
        "lazy_iteration_and_container_mutation_detection",
        "class_mro_properties_basic_dunders_aliasing",
        "pre_allocation_integer_sequence_and_step_guards",
    ),
    "explicitly_unsupported": (
        "generators_and_yield",
        "async_await_coroutines",
        "arbitrary_context_managers_and_io",
        "dynamic_eval_exec_importlib_reflection",
        "custom_metaclasses_and_non_property_descriptors",
        "external_c_extension_or_stdlib_side_effects",
    ),
}

# Pre-allocation limits (enforced BEFORE expensive allocations/arithmetic)
_MAX_INT_BITS = 256
_MAX_EXPONENT = 64
_MAX_SEQUENCE_LEN = 2_000

# Python built-in exception inheritance graph (child -> parent)
_BUILTIN_EXC_PARENTS: dict[str, str | None] = {
    "BaseException": None,
    "Exception": "BaseException",
    "ArithmeticError": "Exception",
    "ZeroDivisionError": "ArithmeticError",
    "OverflowError": "ArithmeticError",
    "FloatingPointError": "ArithmeticError",
    "LookupError": "Exception",
    "IndexError": "LookupError",
    "KeyError": "LookupError",
    "AssertionError": "Exception",
    "AttributeError": "Exception",
    "EOFError": "Exception",
    "ImportError": "Exception",
    "ModuleNotFoundError": "ImportError",
    "NameError": "Exception",
    "UnboundLocalError": "NameError",
    "OSError": "Exception",
    "FileNotFoundError": "OSError",
    "FileExistsError": "OSError",
    "PermissionError": "OSError",
    "IsADirectoryError": "OSError",
    "NotADirectoryError": "OSError",
    "TimeoutError": "OSError",
    "RuntimeError": "Exception",
    "NotImplementedError": "RuntimeError",
    "RecursionError": "RuntimeError",
    "StopIteration": "Exception",
    "TypeError": "Exception",
    "ValueError": "Exception",
    "UnicodeError": "ValueError",
    "MemoryError": "Exception",
    "SystemExit": "BaseException",
    "KeyboardInterrupt": "BaseException",
}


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
    def __init__(
        self,
        exc_type: str,
        message: str,
        line: int,
        *,
        cause: "_SimulatedException | None" = None,
    ):
        self.exc_type = exc_type
        self.message = message
        self.line = line
        self.cause = cause
        super().__init__(f"{exc_type}: {message}" if message else exc_type)


class _Cell:
    """Mutable cell enabling true Python closure & nonlocal semantics."""
    __slots__ = ("value", "bound")

    def __init__(self, value: Any = None, bound: bool = False):
        self.value = value
        self.bound = bound


class _Frame:
    """Lexical execution frame with Python local/nonlocal/global binding rules."""

    def __init__(
        self,
        module_path: str,
        module_globals: dict[str, Any],
        parent: "_Frame | None" = None,
        *,
        local_names: frozenset[str] = frozenset(),
        global_names: frozenset[str] = frozenset(),
        nonlocal_names: frozenset[str] = frozenset(),
        is_comprehension: bool = False,
    ):
        self.module_path = module_path
        self.module_globals = module_globals
        self.parent = parent
        self.local_names = local_names
        self.global_names = global_names
        self.nonlocal_names = nonlocal_names
        self.is_comprehension = is_comprehension
        self.cells: dict[str, _Cell] = {}

    def _find_enclosing_cell(self, name: str) -> _Cell | None:
        cur = self.parent
        while cur is not None:
            if name in cur.cells:
                return cur.cells[name]
            if name in cur.local_names and name not in cur.global_names and name not in cur.nonlocal_names:
                cell = _Cell(bound=False)
                cur.cells[name] = cell
                return cell
            cur = cur.parent
        return None

    def bind_local(self, name: str, value: Any) -> None:
        if name in self.global_names:
            self.module_globals[name] = value
            return
        if name in self.nonlocal_names:
            cell = self._find_enclosing_cell(name)
            if cell is None:
                raise _ExecUnsupported(f"nonlocal binding {name!r} not found")
            cell.value = value
            cell.bound = True
            return
        cell = self.cells.get(name)
        if cell is None:
            self.cells[name] = _Cell(value, bound=True)
        else:
            cell.value = value
            cell.bound = True

    def delete_name(self, name: str, lineno: int) -> None:
        if name in self.global_names:
            if name not in self.module_globals:
                raise _SimulatedException("NameError", f"name '{name}' is not defined", lineno)
            del self.module_globals[name]
            return
        if name in self.nonlocal_names:
            cell = self._find_enclosing_cell(name)
            if cell is None or not cell.bound:
                raise _SimulatedException("UnboundLocalError", f"cannot access free variable '{name}'", lineno)
            cell.value = None
            cell.bound = False
            return
        cell = self.cells.get(name)
        if cell is None or not cell.bound:
            raise _SimulatedException("UnboundLocalError", f"cannot access local variable '{name}'", lineno)
        cell.value = None
        cell.bound = False

    def lookup(self, name: str, lineno: int) -> tuple[bool, Any]:
        if name in self.global_names:
            if name in self.module_globals:
                return True, self.module_globals[name]
            return False, None
        if name in self.nonlocal_names:
            cell = self._find_enclosing_cell(name)
            if cell is None or not cell.bound:
                raise _SimulatedException("UnboundLocalError", f"free variable '{name}' referenced before assignment", lineno)
            return True, cell.value
        if name in self.cells:
            cell = self.cells[name]
            if not cell.bound:
                raise _SimulatedException("UnboundLocalError", f"local variable '{name}' referenced before assignment", lineno)
            return True, cell.value
        if name in self.local_names:
            raise _SimulatedException("UnboundLocalError", f"local variable '{name}' referenced before assignment", lineno)
        # Walk enclosing lexical frames (closures)
        cur = self.parent
        while cur is not None:
            if name in cur.cells:
                cell = cur.cells[name]
                if not cell.bound:
                    raise _SimulatedException("UnboundLocalError", f"free variable '{name}' referenced before assignment", lineno)
                return True, cell.value
            if name in cur.local_names and name not in cur.global_names and name not in cur.nonlocal_names:
                raise _SimulatedException("UnboundLocalError", f"free variable '{name}' referenced before assignment", lineno)
            cur = cur.parent
        if name in self.module_globals:
            return True, self.module_globals[name]
        return False, None


def _collect_scope_bindings(
    stmts: list[ast.stmt],
    param_names: set[str],
) -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    """Statically determine local, global, and nonlocal names for a function body (matching CPython)."""
    locals_: set[str] = set(param_names)
    globals_: set[str] = set()
    nonlocals_: set[str] = set()

    def _add_target(t: ast.AST) -> None:
        if isinstance(t, ast.Name):
            locals_.add(t.id)
        elif isinstance(t, (ast.Tuple, ast.List)):
            for e in t.elts:
                _add_target(e)
        elif isinstance(t, ast.Starred):
            _add_target(t.value)

    def _walk(nodes: list[ast.stmt]) -> None:
        for s in nodes:
            if isinstance(s, ast.Global):
                globals_.update(s.names)
            elif isinstance(s, ast.Nonlocal):
                nonlocals_.update(s.names)
            elif isinstance(s, ast.Assign):
                for t in s.targets:
                    _add_target(t)
            elif isinstance(s, ast.AnnAssign):
                if isinstance(s.target, ast.Name) and s.simple:
                    locals_.add(s.target.id)
            elif isinstance(s, ast.AugAssign):
                _add_target(s.target)
            elif isinstance(s, ast.Delete):
                for t in s.targets:
                    _add_target(t)
            elif isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                locals_.add(s.name)
            elif isinstance(s, (ast.Import, ast.ImportFrom)):
                for a in s.names:
                    locals_.add((a.asname or a.name).split(".")[0])
            elif isinstance(s, ast.For):
                _add_target(s.target)
                _walk(s.body)
                _walk(s.orelse)
            elif isinstance(s, ast.While):
                _walk(s.body)
                _walk(s.orelse)
            elif isinstance(s, ast.If):
                _walk(s.body)
                _walk(s.orelse)
            elif isinstance(s, ast.Try):
                _walk(s.body)
                for h in s.handlers:
                    if h.name:
                        locals_.add(h.name)
                    _walk(h.body)
                _walk(s.orelse)
                _walk(s.finalbody)
            elif isinstance(s, ast.With):
                for item in s.items:
                    if item.optional_vars is not None:
                        _add_target(item.optional_vars)
                _walk(s.body)

    _walk(stmts)
    locals_ -= globals_
    locals_ -= nonlocals_
    return frozenset(locals_), frozenset(globals_), frozenset(nonlocals_)


class SafeFunction:
    """First-class Python function / lambda with definition-time defaults & lexical closure."""

    def __init__(
        self,
        name: str,
        module_path: str,
        args_spec: ast.arguments,
        body: list[ast.stmt] | ast.expr,
        closure_frame: _Frame | None,
        pos_defaults: list[Any],
        kw_defaults: list[tuple[bool, Any]],
        lineno: int,
        *,
        is_lambda: bool = False,
        decorators: tuple[str, ...] = (),
    ):
        self.name = name
        self.module_path = module_path
        self.args_spec = args_spec
        self.body = body
        self.closure_frame = closure_frame
        self.pos_defaults = pos_defaults
        self.kw_defaults = kw_defaults
        self.lineno = lineno
        self.is_lambda = is_lambda
        self.decorators = decorators
        pnames = {a.arg for a in (*args_spec.posonlyargs, *args_spec.args, *args_spec.kwonlyargs)}
        if args_spec.vararg:
            pnames.add(args_spec.vararg.arg)
        if args_spec.kwarg:
            pnames.add(args_spec.kwarg.arg)
        if is_lambda:
            self.local_names = frozenset(pnames)
            self.global_names = frozenset()
            self.nonlocal_names = frozenset()
        else:
            assert isinstance(body, list)
            self.local_names, self.global_names, self.nonlocal_names = _collect_scope_bindings(body, pnames)


class SafeClass:
    """Sandboxed Python class representation supporting inheritance / MRO and properties."""

    def __init__(
        self,
        name: str,
        module_path: str,
        cls_node: ast.ClassDef,
        bases: tuple["SafeClass | str", ...],
        methods: dict[str, SafeFunction],
        class_attrs: dict[str, Any],
    ):
        self.name = name
        self.module_path = module_path
        self.cls_node = cls_node
        self.bases = bases
        self.methods = methods
        self.class_attrs = class_attrs

    def mro(self) -> list["SafeClass"]:
        visited: set[int] = set()
        order: list[SafeClass] = []

        def _dfs(c: SafeClass) -> None:
            if id(c) in visited:
                return
            visited.add(id(c))
            order.append(c)
            for b in c.bases:
                if isinstance(b, SafeClass):
                    _dfs(b)

        _dfs(self)
        return order

    def lookup_method(self, name: str) -> SafeFunction | None:
        for c in self.mro():
            if name in c.methods:
                return c.methods[name]
        return None

    def lookup_class_attr(self, name: str) -> tuple[bool, Any]:
        for c in self.mro():
            if name in c.class_attrs:
                return True, c.class_attrs[name]
        return False, None


class SafeInstance:
    """Sandboxed representation of a Python class instance during source-bound AST execution."""

    def __init__(
        self,
        cls_name: str,
        cls_node: ast.ClassDef,
        module_path: str,
        safe_cls: SafeClass | None = None,
    ):
        self.cls_name = cls_name
        self.cls_node = cls_node
        self.module_path = module_path
        self.safe_cls = safe_cls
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
        dup = SafeInstance(self.cls_name, self.cls_node, self.module_path, safe_cls=self.safe_cls)
        dup.attrs = self.snapshot()
        return dup


@dataclass(frozen=True)
class SourceBoundExecResult:
    ok: bool
    outcome: ExecOutcome = "RETURNED"
    return_value: Any = None
    exception_type: str | None = None
    exception_message: str | None = None
    exception_line: int | None = None
    exception_cause_type: str | None = None
    steps: int = 0
    unsupported_reason: str | None = None

    @property
    def is_semantically_valid(self) -> bool:
        """True iff execution stayed strictly within supported semantics and budget."""
        return self.outcome in ("RETURNED", "RAISED")

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "outcome": self.outcome,
            "semantically_valid": self.is_semantically_valid,
            "return_value": repr(self.return_value)[:160] if self.ok else None,
            "exception_type": self.exception_type,
            "exception_message": self.exception_message,
            "exception_line": self.exception_line,
            "exception_cause_type": self.exception_cause_type,
            "steps": self.steps,
            "unsupported_reason": self.unsupported_reason,
        }


def _check_alloc_size(size: int, context: str) -> None:
    if size > _MAX_SEQUENCE_LEN:
        raise _ExecBudgetExceeded(f"{context} size {size} exceeds limit {_MAX_SEQUENCE_LEN}")


class SafeASTExecutor:
    """Strictly sandboxed, bounded, CPython-aligned operational interpreter for Python ASTs."""

    def __init__(
        self,
        modules: dict[str, ast.Module],
        *,
        max_steps: int = 500,
        max_depth: int = 8,
        max_loop_iters: int = 64,
    ):
        self.modules = modules
        self.max_steps = max_steps
        self.max_depth = max_depth
        self.max_loop_iters = max_loop_iters
        self.steps = 0
        self.depth = 0
        self._active_exc_stack: list[_SimulatedException] = []
        self._module_globals: dict[str, dict[str, Any]] = {p: {} for p in modules}
        self._fn_index: dict[tuple[str, str], SafeFunction] = {}
        self._cls_index: dict[tuple[str, str], SafeClass] = {}
        self._user_exc_parents: dict[str, str | None] = {}
        self._init_modules()

    def _init_modules(self) -> None:
        # Pass 1: evaluate module-level literal constants and top-level assignments safely
        for path, mod in self.modules.items():
            g = self._module_globals[path]
            for node in mod.body:
                if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                    try:
                        val = ast.literal_eval(node.value)
                        if isinstance(val, (list, tuple, set, dict, str, bytes)) and len(val) > _MAX_SEQUENCE_LEN:
                            continue
                        g[node.targets[0].id] = val
                    except Exception:
                        pass
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                    try:
                        val = ast.literal_eval(node.value)
                        g[node.target.id] = val
                    except Exception:
                        pass
        # Pass 2: build SafeFunction objects with DEFINITION-TIME default evaluation
        for path, mod in self.modules.items():
            mod_frame = _Frame(path, self._module_globals[path])
            for node in mod.body:
                if isinstance(node, ast.FunctionDef):
                    sfn = self._make_function(path, node, mod_frame, allow_unsupported_default=True)
                    if sfn is not None:
                        self._fn_index[(path, node.name)] = sfn
                        self._module_globals[path][node.name] = sfn
        # Pass 3: build SafeClass objects (with bases/MRO & methods)
        raw_classes: dict[tuple[str, str], ast.ClassDef] = {}
        for path, mod in self.modules.items():
            for node in mod.body:
                if isinstance(node, ast.ClassDef):
                    raw_classes[(path, node.name)] = node
        for (path, cname), cnode in raw_classes.items():
            self._build_class(path, cnode, raw_classes, set())

    def _build_class(
        self,
        path: str,
        cnode: ast.ClassDef,
        raw_classes: dict[tuple[str, str], ast.ClassDef],
        visiting: set[tuple[str, str]],
    ) -> SafeClass:
        key = (path, cnode.name)
        if key in self._cls_index:
            return self._cls_index[key]
        visiting.add(key)
        bases: list[SafeClass | str] = []
        for b in cnode.bases:
            bname = b.id if isinstance(b, ast.Name) else ast.unparse(b)
            if bname in _BUILTIN_EXC_PARENTS or bname in self._user_exc_parents:
                self._user_exc_parents[cnode.name] = bname
                bases.append(bname)
            elif (path, bname) in raw_classes and (path, bname) not in visiting:
                bc = self._build_class(path, raw_classes[(path, bname)], raw_classes, visiting)
                bases.append(bc)
                if bname in self._user_exc_parents:
                    self._user_exc_parents[cnode.name] = bname
            else:
                # Cross-module base lookup via ImportFrom
                resolved = self._resolve_raw_import(path, bname)
                if resolved and resolved in raw_classes and resolved not in visiting:
                    bc = self._build_class(resolved[0], raw_classes[resolved], raw_classes, visiting)
                    bases.append(bc)
                else:
                    bases.append(bname)
        mod_frame = _Frame(path, self._module_globals[path])
        methods: dict[str, SafeFunction] = {}
        class_attrs: dict[str, Any] = {}
        for item in cnode.body:
            if isinstance(item, ast.FunctionDef):
                sfn = self._make_function(path, item, mod_frame, allow_unsupported_default=True)
                if sfn is not None:
                    methods[item.name] = sfn
            elif isinstance(item, ast.Assign) and len(item.targets) == 1 and isinstance(item.targets[0], ast.Name):
                try:
                    class_attrs[item.targets[0].id] = ast.literal_eval(item.value)
                except Exception:
                    pass
        scls = SafeClass(cnode.name, path, cnode, tuple(bases), methods, class_attrs)
        self._cls_index[key] = scls
        self._module_globals[path][cnode.name] = scls
        return scls

    def _resolve_raw_import(self, module_path: str, name: str) -> tuple[str, str] | None:
        mod = self.modules.get(module_path)
        if mod is None:
            return None
        for stmt in mod.body:
            if isinstance(stmt, ast.ImportFrom):
                base_dir = module_path.rsplit("/", 1)[0] if "/" in module_path else ""
                if stmt.level and stmt.level > 0:
                    parts = base_dir.split("/") if base_dir else []
                    up = stmt.level - 1
                    if up <= len(parts):
                        prefix = "/".join(parts[: len(parts) - up]) if up > 0 else base_dir
                        rel = (f"{prefix}/" if prefix else "") + (stmt.module.replace(".", "/") if stmt.module else "")
                    else:
                        continue
                elif stmt.module:
                    rel = stmt.module.replace(".", "/")
                else:
                    continue
                for alias in stmt.names:
                    if (alias.asname or alias.name) == name:
                        for cand in self.modules:
                            if (
                                cand == f"{rel}.py"
                                or cand.endswith(f"/{rel}.py")
                                or cand == f"{rel}/__init__.py"
                                or cand.endswith(f"/{rel}/__init__.py")
                                or (not stmt.module and cand == f"{rel}{alias.name}.py")
                            ):
                                return (cand, alias.name)
        return None

    def _make_function(
        self,
        module_path: str,
        node: ast.FunctionDef | ast.Lambda,
        enclosing_frame: _Frame | None,
        *,
        allow_unsupported_default: bool = False,
    ) -> SafeFunction | None:
        is_lam = isinstance(node, ast.Lambda)
        name = "<lambda>" if is_lam else node.name
        decs: list[str] = []
        if not is_lam:
            for d in node.decorator_list:
                decs.append(d.id if isinstance(d, ast.Name) else ast.unparse(d))
        # Reject generators (`yield` / `yield from`) cleanly at call time or mark unsupported
        pos_defs: list[Any] = []
        kw_defs: list[tuple[bool, Any]] = []
        saved_steps = self.steps
        try:
            self.steps = 0
            eval_frame = enclosing_frame or _Frame(module_path, self._module_globals[module_path])
            for d_expr in node.args.defaults:
                pos_defs.append(self._eval_expr(module_path, d_expr, eval_frame))
            for kd_expr in node.args.kw_defaults:
                if kd_expr is None:
                    kw_defs.append((False, None))
                else:
                    kw_defs.append((True, self._eval_expr(module_path, kd_expr, eval_frame)))
        except (_ExecUnsupported, _ExecBudgetExceeded, _SimulatedException):
            if allow_unsupported_default:
                # Keep sentinel so calling without overriding default cleanly yields UNSUPPORTED
                pos_defs = [("__UNSUPPORTED_DEFAULT__",) for _ in node.args.defaults]
                kw_defs = [(kd is not None, ("__UNSUPPORTED_DEFAULT__",)) for kd in node.args.kw_defaults]
            else:
                raise
        finally:
            self.steps = saved_steps
        return SafeFunction(
            name=name,
            module_path=module_path,
            args_spec=node.args,
            body=node.body,
            closure_frame=enclosing_frame,
            pos_defaults=pos_defs,
            kw_defaults=kw_defs,
            lineno=getattr(node, "lineno", 1),
            is_lambda=is_lam,
            decorators=tuple(decs),
        )

    def _tick(self) -> None:
        self.steps += 1
        if self.steps > self.max_steps:
            raise _ExecBudgetExceeded("step budget exceeded")

    def _exc_matches(self, raised_type: str, handler_type: str) -> bool:
        if handler_type in ("BaseException", raised_type):
            return True
        cur: str | None = raised_type
        seen: set[str] = set()
        while cur is not None and cur not in seen:
            if cur == handler_type:
                return True
            seen.add(cur)
            cur = self._user_exc_parents.get(cur, _BUILTIN_EXC_PARENTS.get(cur))
        return False

    def _handler_type_names(self, htype_node: ast.expr | None) -> tuple[str, ...]:
        if htype_node is None:
            return ("BaseException",)
        if isinstance(htype_node, ast.Name):
            return (htype_node.id,)
        if isinstance(htype_node, ast.Tuple):
            names: list[str] = []
            for elt in htype_node.elts:
                if isinstance(elt, ast.Name):
                    names.append(elt.id)
                else:
                    raise _ExecUnsupported(f"dynamic exception tuple element {ast.unparse(elt)}")
            return tuple(names)
        raise _ExecUnsupported(f"dynamic exception handler {ast.unparse(htype_node)}")

    def _resolve_symbol(self, module_path: str, name: str):
        if (module_path, name) in self._fn_index:
            return ("fn", module_path, self._fn_index[(module_path, name)])
        if (module_path, name) in self._cls_index:
            return ("cls", module_path, self._cls_index[(module_path, name)])
        imp = self._resolve_raw_import(module_path, name)
        if imp is not None:
            cand, orig_name = imp
            if (cand, orig_name) in self._fn_index:
                return ("fn", cand, self._fn_index[(cand, orig_name)])
            if (cand, orig_name) in self._cls_index:
                return ("cls", cand, self._cls_index[(cand, orig_name)])
            if orig_name in self._module_globals.get(cand, {}):
                return ("val", cand, self._module_globals[cand][orig_name])
        return None

    def _contains_unsupported_fn_body(self, fn: SafeFunction) -> str | None:
        if fn.is_lambda:
            return None
        assert isinstance(fn.body, list)
        # Check for yield / yield from / await directly inside this function (not nested defs)
        stack: list[ast.AST] = list(fn.body)
        while stack:
            n = stack.pop()
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            if isinstance(n, (ast.Yield, ast.YieldFrom)):
                return "generator functions (yield) are outside supported subset"
            if isinstance(n, ast.Await):
                return "async/await is outside supported subset"
            stack.extend(ast.iter_child_nodes(n))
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
            return SourceBoundExecResult(ok=False, outcome="UNSUPPORTED", unsupported_reason=f"function {fn_name} not found")
        self.steps = 0
        self.depth = 0
        self._active_exc_stack.clear()
        try:
            val = self._invoke_fn(fn, list(args), dict(kwargs or {}))
            return SourceBoundExecResult(ok=True, outcome="RETURNED", return_value=val, steps=self.steps)
        except _SimulatedException as exc:
            return SourceBoundExecResult(
                ok=False,
                outcome="RAISED",
                exception_type=exc.exc_type,
                exception_message=exc.message,
                exception_line=exc.line,
                exception_cause_type=exc.cause.exc_type if exc.cause else None,
                steps=self.steps,
            )
        except _ExecBudgetExceeded as exc:
            return SourceBoundExecResult(ok=False, outcome="BUDGET_EXHAUSTED", unsupported_reason=str(exc), steps=self.steps)
        except _ExecUnsupported as exc:
            return SourceBoundExecResult(ok=False, outcome="UNSUPPORTED", unsupported_reason=str(exc), steps=self.steps)

    def instantiate_class(
        self,
        module_path: str,
        cls_name: str,
        args: tuple[Any, ...] = (),
        kwargs: dict[str, Any] | None = None,
    ) -> tuple[SafeInstance | None, SourceBoundExecResult]:
        scls = self._cls_index.get((module_path, cls_name))
        if scls is None:
            return None, SourceBoundExecResult(ok=False, outcome="UNSUPPORTED", unsupported_reason=f"class {cls_name} not found")
        inst = SafeInstance(cls_name, scls.cls_node, module_path, safe_cls=scls)
        init_fn = scls.lookup_method("__init__")
        if init_fn is None:
            if args or kwargs:
                return None, SourceBoundExecResult(
                    ok=False, outcome="RAISED", exception_type="TypeError",
                    exception_message=f"{cls_name}() takes no arguments", exception_line=scls.cls_node.lineno,
                )
            return inst, SourceBoundExecResult(ok=True, outcome="RETURNED", return_value=inst, steps=0)
        res = self.call_method(inst, "__init__", args=args, kwargs=kwargs)
        return (inst if res.ok else None), res

    def call_method(
        self,
        inst: SafeInstance,
        method_name: str,
        args: tuple[Any, ...] = (),
        kwargs: dict[str, Any] | None = None,
    ) -> SourceBoundExecResult:
        scls = inst.safe_cls or self._cls_index.get((inst.module_path, inst.cls_name))
        meth = scls.lookup_method(method_name) if scls is not None else None
        if meth is None:
            return SourceBoundExecResult(
                ok=False, outcome="UNSUPPORTED", unsupported_reason=f"method {inst.cls_name}.{method_name} not found"
            )
        self.steps = 0
        self.depth = 0
        self._active_exc_stack.clear()
        try:
            if "staticmethod" in meth.decorators:
                call_args = list(args)
            elif "classmethod" in meth.decorators:
                call_args = [scls, *args]
            else:
                call_args = [inst, *args]
            val = self._invoke_fn(meth, call_args, dict(kwargs or {}))
            return SourceBoundExecResult(ok=True, outcome="RETURNED", return_value=val, steps=self.steps)
        except _SimulatedException as exc:
            return SourceBoundExecResult(
                ok=False,
                outcome="RAISED",
                exception_type=exc.exc_type,
                exception_message=exc.message,
                exception_line=exc.line,
                exception_cause_type=exc.cause.exc_type if exc.cause else None,
                steps=self.steps,
            )
        except _ExecBudgetExceeded as exc:
            return SourceBoundExecResult(ok=False, outcome="BUDGET_EXHAUSTED", unsupported_reason=str(exc), steps=self.steps)
        except _ExecUnsupported as exc:
            return SourceBoundExecResult(ok=False, outcome="UNSUPPORTED", unsupported_reason=str(exc), steps=self.steps)

    def _bind_arguments(self, fn: SafeFunction, args: list[Any], kwargs: dict[str, Any], frame: _Frame) -> None:
        spec = fn.args_spec
        posonly = [a.arg for a in spec.posonlyargs]
        regular = [a.arg for a in spec.args]
        all_pos = [*posonly, *regular]
        kwonly = [a.arg for a in spec.kwonlyargs]
        default_offset = len(all_pos) - len(fn.pos_defaults)
        rem_kwargs = dict(kwargs)

        # 1. Check excess positional arguments
        if len(args) > len(all_pos) and spec.vararg is None:
            raise _SimulatedException(
                "TypeError",
                f"{fn.name}() takes {len(all_pos)} positional arguments but {len(args)} were given",
                fn.lineno,
            )

        # 2. Bind positional-only & regular parameters
        for idx, pname in enumerate(all_pos):
            is_posonly = idx < len(posonly)
            if idx < len(args):
                if not is_posonly and pname in rem_kwargs:
                    raise _SimulatedException(
                        "TypeError",
                        f"{fn.name}() got multiple values for argument '{pname}'",
                        fn.lineno,
                    )
                frame.bind_local(pname, args[idx])
            elif not is_posonly and pname in rem_kwargs:
                frame.bind_local(pname, rem_kwargs.pop(pname))
            elif idx >= default_offset:
                dval = fn.pos_defaults[idx - default_offset]
                if isinstance(dval, tuple) and dval == ("__UNSUPPORTED_DEFAULT__",):
                    raise _ExecUnsupported(f"unsupported default expression for parameter '{pname}'")
                frame.bind_local(pname, dval)
            else:
                if is_posonly and pname in rem_kwargs:
                    raise _SimulatedException(
                        "TypeError",
                        f"{fn.name}() got some positional-only arguments passed as keyword arguments: '{pname}'",
                        fn.lineno,
                    )
                raise _SimulatedException(
                    "TypeError",
                    f"{fn.name}() missing required positional argument: '{pname}'",
                    fn.lineno,
                )

        # 3. Bind *vararg
        if spec.vararg is not None:
            frame.bind_local(spec.vararg.arg, tuple(args[len(all_pos):]))

        # 4. Bind keyword-only parameters
        for kw_name, (has_def, kdval) in zip(kwonly, fn.kw_defaults):
            if kw_name in rem_kwargs:
                frame.bind_local(kw_name, rem_kwargs.pop(kw_name))
            elif has_def:
                if isinstance(kdval, tuple) and kdval == ("__UNSUPPORTED_DEFAULT__",):
                    raise _ExecUnsupported(f"unsupported kwonly default expression for '{kw_name}'")
                frame.bind_local(kw_name, kdval)
            else:
                raise _SimulatedException(
                    "TypeError",
                    f"{fn.name}() missing required keyword-only argument: '{kw_name}'",
                    fn.lineno,
                )

        # 5. Bind **kwarg or reject unexpected keyword arguments
        if spec.kwarg is not None:
            frame.bind_local(spec.kwarg.arg, rem_kwargs)
        elif rem_kwargs:
            first_bad = next(iter(rem_kwargs))
            raise _SimulatedException(
                "TypeError",
                f"{fn.name}() got an unexpected keyword argument '{first_bad}'",
                fn.lineno,
            )

    def _invoke_fn(self, fn: SafeFunction, args: list[Any], kwargs: dict[str, Any]) -> Any:
        unsup = self._contains_unsupported_fn_body(fn)
        if unsup:
            raise _ExecUnsupported(unsup)
        if self.depth >= self.max_depth:
            raise _ExecBudgetExceeded("recursion depth exceeded")
        self.depth += 1
        try:
            frame = _Frame(
                fn.module_path,
                self._module_globals[fn.module_path],
                parent=fn.closure_frame,
                local_names=fn.local_names,
                global_names=fn.global_names,
                nonlocal_names=fn.nonlocal_names,
            )
            self._bind_arguments(fn, args, kwargs, frame)
            if fn.is_lambda:
                assert isinstance(fn.body, ast.expr)
                return self._eval_expr(fn.module_path, fn.body, frame)
            assert isinstance(fn.body, list)
            try:
                self._exec_block(fn.module_path, fn.body, frame)
            except _ReturnSignal as ret:
                return ret.value
            return None
        finally:
            self.depth -= 1

    def _exec_block(self, module_path: str, stmts: list[ast.stmt], frame: _Frame) -> None:
        for stmt in stmts:
            self._exec_stmt(module_path, stmt, frame)

    def _assign_target(self, module_path: str, target: ast.AST, value: Any, frame: _Frame) -> None:
        if isinstance(target, ast.Name):
            frame.bind_local(target.id, value)
        elif isinstance(target, ast.Attribute):
            obj = self._eval_expr(module_path, target.value, frame)
            if isinstance(obj, SafeInstance):
                obj.attrs[target.attr] = value
            else:
                raise _ExecUnsupported(f"setattr on {type(obj).__name__}")
        elif isinstance(target, ast.Subscript):
            container = self._eval_expr(module_path, target.value, frame)
            key = self._eval_expr(module_path, target.slice, frame)
            try:
                container[key] = value
            except Exception as exc:
                raise _SimulatedException(type(exc).__name__, str(exc), getattr(target, "lineno", 1)) from exc
        elif isinstance(target, (ast.Tuple, ast.List)):
            try:
                it = iter(value)
            except TypeError as exc:
                raise _SimulatedException("TypeError", str(exc), getattr(target, "lineno", 1)) from exc
            seq: list[Any] = []
            for item in it:
                seq.append(item)
                if len(seq) > _MAX_SEQUENCE_LEN:
                    raise _ExecBudgetExceeded("unpack iterable exceeded size limit")
            starred_idx = next((i for i, e in enumerate(target.elts) if isinstance(e, ast.Starred)), None)
            if starred_idx is None:
                if len(seq) != len(target.elts):
                    raise _SimulatedException("ValueError", "unpack length mismatch", getattr(target, "lineno", 1))
                for elt, v in zip(target.elts, seq):
                    self._assign_target(module_path, elt, v, frame)
            else:
                after = len(target.elts) - starred_idx - 1
                if len(seq) < len(target.elts) - 1:
                    raise _SimulatedException("ValueError", "not enough values to unpack", getattr(target, "lineno", 1))
                for i in range(starred_idx):
                    self._assign_target(module_path, target.elts[i], seq[i], frame)
                star_end = len(seq) - after if after > 0 else len(seq)
                star_node = target.elts[starred_idx]
                assert isinstance(star_node, ast.Starred)
                self._assign_target(module_path, star_node.value, seq[starred_idx:star_end], frame)
                for j in range(after):
                    self._assign_target(module_path, target.elts[starred_idx + 1 + j], seq[star_end + j], frame)
        else:
            raise _ExecUnsupported(f"target {type(target).__name__}")

    def _apply_binop(self, op: ast.operator, left: Any, right: Any, lineno: int) -> Any:
        # Support basic SafeInstance operator overloading (__add__, __sub__)
        if isinstance(left, SafeInstance) and left.safe_cls is not None:
            dunder = "__add__" if isinstance(op, ast.Add) else ("__sub__" if isinstance(op, ast.Sub) else None)
            if dunder is not None:
                m = left.safe_cls.lookup_method(dunder)
                if m is not None:
                    return self._invoke_fn(m, [left, right], {})
            raise _ExecUnsupported(f"unsupported binop {type(op).__name__} on SafeInstance {left.cls_name}")

        # Pre-allocation resource guards BEFORE computing!
        if isinstance(op, ast.Pow):
            if isinstance(left, (int, float)) and isinstance(right, (int, float)):
                if isinstance(right, int) and right > _MAX_EXPONENT and abs(left) > 1:
                    raise _ExecBudgetExceeded(f"exponent {right} exceeds safe limit {_MAX_EXPONENT}")
                if isinstance(left, int) and isinstance(right, int) and right > 0 and left != 0:
                    if left.bit_length() * right > _MAX_INT_BITS:
                        raise _ExecBudgetExceeded(f"power result exceeds {_MAX_INT_BITS}-bit limit")
        elif isinstance(op, ast.LShift):
            if isinstance(left, int) and isinstance(right, int):
                if right > _MAX_INT_BITS or (left != 0 and left.bit_length() + max(right, 0) > _MAX_INT_BITS):
                    raise _ExecBudgetExceeded(f"left shift exceeds {_MAX_INT_BITS}-bit limit")
        elif isinstance(op, ast.Mult):
            if isinstance(left, (str, bytes, list, tuple)) and isinstance(right, int):
                _check_alloc_size(len(left) * max(right, 0), "sequence repeat")
            elif isinstance(right, (str, bytes, list, tuple)) and isinstance(left, int):
                _check_alloc_size(len(right) * max(left, 0), "sequence repeat")
        elif isinstance(op, ast.Add):
            if isinstance(left, (str, bytes, list, tuple)) and isinstance(right, type(left)):
                _check_alloc_size(len(left) + len(right), "sequence concat")

        try:
            if isinstance(op, ast.Add):
                res = left + right
            elif isinstance(op, ast.Sub):
                res = left - right
            elif isinstance(op, ast.Mult):
                res = left * right
            elif isinstance(op, ast.Div):
                res = left / right
            elif isinstance(op, ast.FloorDiv):
                res = left // right
            elif isinstance(op, ast.Mod):
                res = left % right
            elif isinstance(op, ast.Pow):
                res = left ** right
            elif isinstance(op, ast.BitAnd):
                res = left & right
            elif isinstance(op, ast.BitOr):
                res = left | right
            elif isinstance(op, ast.BitXor):
                res = left ^ right
            elif isinstance(op, ast.LShift):
                res = left << right
            elif isinstance(op, ast.RShift):
                res = left >> right
            else:
                raise _ExecUnsupported(f"binop {type(op).__name__}")
        except _ExecUnsupported:
            raise
        except Exception as exc:
            raise _SimulatedException(type(exc).__name__, str(exc), lineno) from exc

        if isinstance(res, int) and not isinstance(res, bool) and res.bit_length() > _MAX_INT_BITS:
            raise _ExecBudgetExceeded(f"integer result exceeds {_MAX_INT_BITS}-bit limit")
        return res

    def _exec_stmt(self, module_path: str, stmt: ast.stmt, frame: _Frame) -> None:
        self._tick()
        if isinstance(stmt, (ast.Pass, ast.Global, ast.Nonlocal)):
            return
        if isinstance(stmt, ast.Expr):
            self._eval_expr(module_path, stmt.value, frame)
            return
        if isinstance(stmt, ast.FunctionDef):
            sfn = self._make_function(module_path, stmt, frame)
            assert sfn is not None
            frame.bind_local(stmt.name, sfn)
            return
        if isinstance(stmt, ast.Assign):
            val = self._eval_expr(module_path, stmt.value, frame)
            for tgt in stmt.targets:
                self._assign_target(module_path, tgt, val, frame)
            return
        if isinstance(stmt, ast.AnnAssign):
            if stmt.value is not None:
                val = self._eval_expr(module_path, stmt.value, frame)
                self._assign_target(module_path, stmt.target, val, frame)
            return
        if isinstance(stmt, ast.AugAssign):
            cur = self._eval_expr(module_path, stmt.target, frame)
            rhs = self._eval_expr(module_path, stmt.value, frame)
            # Preserve Python in-place mutation semantics for lists (`x += y` mutates aliased list!)
            if isinstance(stmt.op, ast.Add) and isinstance(cur, list):
                if not isinstance(rhs, (list, tuple, set, str)):
                    try:
                        rhs_list = list(rhs)
                    except TypeError as exc:
                        raise _SimulatedException("TypeError", str(exc), stmt.lineno) from exc
                else:
                    rhs_list = list(rhs)
                _check_alloc_size(len(cur) + len(rhs_list), "list iadd")
                cur.extend(rhs_list)
                self._assign_target(module_path, stmt.target, cur, frame)
                return
            new_val = self._apply_binop(stmt.op, cur, rhs, stmt.lineno)
            self._assign_target(module_path, stmt.target, new_val, frame)
            return
        if isinstance(stmt, ast.Delete):
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Subscript):
                    cont = self._eval_expr(module_path, tgt.value, frame)
                    key = self._eval_expr(module_path, tgt.slice, frame)
                    try:
                        del cont[key]
                    except Exception as exc:
                        raise _SimulatedException(type(exc).__name__, str(exc), stmt.lineno) from exc
                elif isinstance(tgt, ast.Name):
                    frame.delete_name(tgt.id, stmt.lineno)
                elif isinstance(tgt, ast.Attribute):
                    obj = self._eval_expr(module_path, tgt.value, frame)
                    if isinstance(obj, SafeInstance) and tgt.attr in obj.attrs:
                        del obj.attrs[tgt.attr]
                    elif isinstance(obj, SafeInstance):
                        raise _SimulatedException("AttributeError", f"'{obj.cls_name}' object has no attribute '{tgt.attr}'", stmt.lineno)
                    else:
                        raise _ExecUnsupported(f"delattr on {type(obj).__name__}")
                else:
                    raise _ExecUnsupported(f"del target {type(tgt).__name__}")
            return
        if isinstance(stmt, ast.Return):
            val = self._eval_expr(module_path, stmt.value, frame) if stmt.value is not None else None
            raise _ReturnSignal(val)
        if isinstance(stmt, ast.Break):
            raise _BreakSignal()
        if isinstance(stmt, ast.Continue):
            raise _ContinueSignal()
        if isinstance(stmt, ast.Assert):
            cond = self._eval_expr(module_path, stmt.test, frame)
            if not self._truthy(cond):
                msg = str(self._eval_expr(module_path, stmt.msg, frame)) if stmt.msg is not None else ast.unparse(stmt.test)
                raise _SimulatedException("AssertionError", msg, stmt.lineno)
            return
        if isinstance(stmt, ast.Raise):
            if stmt.exc is None:
                if self._active_exc_stack:
                    raise self._active_exc_stack[-1]
                raise _SimulatedException("RuntimeError", "No active exception to reraise", stmt.lineno)
            cause_exc: _SimulatedException | None = None
            if stmt.cause is not None:
                c_val = self._eval_expr(module_path, stmt.cause, frame)
                if isinstance(c_val, _SimulatedException):
                    cause_exc = c_val
            if isinstance(stmt.exc, ast.Call) and isinstance(stmt.exc.func, ast.Name):
                ename = stmt.exc.func.id
                emsg = str(self._eval_expr(module_path, stmt.exc.args[0], frame)) if stmt.exc.args else ""
                raise _SimulatedException(ename, emsg, stmt.lineno, cause=cause_exc)
            if isinstance(stmt.exc, ast.Name):
                found, bound = frame.lookup(stmt.exc.id, stmt.lineno)
                if found and isinstance(bound, _SimulatedException):
                    raise _SimulatedException(bound.exc_type, bound.message, stmt.lineno, cause=cause_exc or bound.cause)
                raise _SimulatedException(stmt.exc.id, "", stmt.lineno, cause=cause_exc)
            raise _ExecUnsupported(f"dynamic raise expression {ast.unparse(stmt.exc)}")
        if isinstance(stmt, ast.If):
            if self._truthy(self._eval_expr(module_path, stmt.test, frame)):
                self._exec_block(module_path, stmt.body, frame)
            else:
                self._exec_block(module_path, stmt.orelse, frame)
            return
        if isinstance(stmt, ast.For):
            seq_obj = self._eval_expr(module_path, stmt.iter, frame)
            try:
                iterator = iter(seq_obj)
            except TypeError as exc:
                raise _SimulatedException("TypeError", str(exc), stmt.lineno) from exc
            iters = 0
            broke = False
            while True:
                try:
                    item = next(iterator)
                except StopIteration:
                    break
                except RuntimeError as exc:
                    # Catches CPython's "dictionary/set changed size during iteration"!
                    raise _SimulatedException("RuntimeError", str(exc), stmt.lineno) from exc
                iters += 1
                if iters > self.max_loop_iters:
                    raise _ExecBudgetExceeded("for loop exceeded max iterations")
                self._assign_target(module_path, stmt.target, item, frame)
                try:
                    self._exec_block(module_path, stmt.body, frame)
                except _ContinueSignal:
                    continue
                except _BreakSignal:
                    broke = True
                    break
            if not broke:
                self._exec_block(module_path, stmt.orelse, frame)
            return
        if isinstance(stmt, ast.While):
            iters = 0
            broke = False
            while self._truthy(self._eval_expr(module_path, stmt.test, frame)):
                iters += 1
                if iters > self.max_loop_iters:
                    raise _ExecBudgetExceeded("while loop exceeded max iterations")
                try:
                    self._exec_block(module_path, stmt.body, frame)
                except _ContinueSignal:
                    continue
                except _BreakSignal:
                    broke = True
                    break
            if not broke:
                self._exec_block(module_path, stmt.orelse, frame)
            return
        if isinstance(stmt, ast.Try):
            pending: BaseException | None = None
            try:
                self._exec_block(module_path, stmt.body, frame)
            except _SimulatedException as exc:
                handled = False
                for handler in stmt.handlers:
                    htypes = self._handler_type_names(handler.type)
                    if any(self._exc_matches(exc.exc_type, ht) for ht in htypes):
                        handled = True
                        self._active_exc_stack.append(exc)
                        if handler.name:
                            frame.bind_local(handler.name, exc)
                        try:
                            self._exec_block(module_path, handler.body, frame)
                        except BaseException as h_exc:
                            pending = h_exc
                        finally:
                            self._active_exc_stack.pop()
                            # Exact Python 3 semantics: delete `as e` target on exit from except block!
                            if handler.name and handler.name in frame.cells:
                                frame.cells[handler.name].value = None
                                frame.cells[handler.name].bound = False
                        break
                if not handled:
                    pending = exc
            except BaseException as ctrl:
                pending = ctrl
            else:
                try:
                    self._exec_block(module_path, stmt.orelse, frame)
                except BaseException as e_exc:
                    pending = e_exc
            if stmt.finalbody:
                try:
                    self._exec_block(module_path, stmt.finalbody, frame)
                except BaseException as f_exc:
                    # In Python, abrupt return/raise/break/continue in finally overwrites pending!
                    raise f_exc
            if pending is not None:
                raise pending
            return
        raise _ExecUnsupported(f"stmt {type(stmt).__name__}")

    def _truthy(self, val: Any) -> bool:
        if isinstance(val, SafeInstance) and val.safe_cls is not None:
            bm = val.safe_cls.lookup_method("__bool__")
            if bm is not None:
                return bool(self._invoke_fn(bm, [val], {}))
            lm = val.safe_cls.lookup_method("__len__")
            if lm is not None:
                return bool(self._invoke_fn(lm, [val], {}))
            return True
        return bool(val)

    def _eval_expr(self, module_path: str, expr: ast.AST, frame: _Frame) -> Any:
        self._tick()
        if isinstance(expr, ast.Constant):
            return expr.value
        if isinstance(expr, ast.Name):
            if expr.id == "True":
                return True
            if expr.id == "False":
                return False
            if expr.id == "None":
                return None
            found, val = frame.lookup(expr.id, expr.lineno)
            if found:
                return val
            resolved = self._resolve_symbol(module_path, expr.id)
            if resolved is not None:
                return resolved[2]
            if expr.id in _BUILTIN_EXC_PARENTS:
                return ("exc_class", expr.id)
            raise _ExecUnsupported(f"unbound name {expr.id}")
        if isinstance(expr, ast.Lambda):
            return self._make_function(module_path, expr, frame)
        if isinstance(expr, ast.List):
            _check_alloc_size(len(expr.elts), "list literal")
            return [self._eval_expr(module_path, e, frame) for e in expr.elts]
        if isinstance(expr, ast.Tuple):
            _check_alloc_size(len(expr.elts), "tuple literal")
            return tuple(self._eval_expr(module_path, e, frame) for e in expr.elts)
        if isinstance(expr, ast.Set):
            _check_alloc_size(len(expr.elts), "set literal")
            return {self._eval_expr(module_path, e, frame) for e in expr.elts}
        if isinstance(expr, ast.Dict):
            _check_alloc_size(len(expr.keys), "dict literal")
            out_d: dict[Any, Any] = {}
            for k, v in zip(expr.keys, expr.values):
                if k is None:
                    mapping = self._eval_expr(module_path, v, frame)
                    if not isinstance(mapping, dict):
                        raise _SimulatedException("TypeError", "dict unpacking requires mapping", expr.lineno)
                    _check_alloc_size(len(out_d) + len(mapping), "dict unpack")
                    out_d.update(mapping)
                else:
                    out_d[self._eval_expr(module_path, k, frame)] = self._eval_expr(module_path, v, frame)
            return out_d
        if isinstance(expr, ast.JoinedStr):
            parts: list[str] = []
            total = 0
            for v in expr.values:
                if isinstance(v, ast.Constant) and isinstance(v.value, str):
                    s = v.value
                elif isinstance(v, ast.FormattedValue):
                    inner = self._eval_expr(module_path, v.value, frame)
                    fmt = self._eval_expr(module_path, v.format_spec, frame) if v.format_spec is not None else ""
                    try:
                        s = format(inner, fmt)
                    except Exception as exc:
                        raise _SimulatedException(type(exc).__name__, str(exc), expr.lineno) from exc
                else:
                    raise _ExecUnsupported(f"f-string part {type(v).__name__}")
                total += len(s)
                _check_alloc_size(total, "f-string")
                parts.append(s)
            return "".join(parts)
        if isinstance(expr, ast.UnaryOp):
            val = self._eval_expr(module_path, expr.operand, frame)
            try:
                if isinstance(expr.op, ast.Not):
                    return not self._truthy(val)
                if isinstance(expr.op, ast.USub):
                    return -val
                if isinstance(expr.op, ast.UAdd):
                    return +val
                if isinstance(expr.op, ast.Invert):
                    return ~val
            except Exception as exc:
                raise _SimulatedException(type(exc).__name__, str(exc), expr.lineno) from exc
            raise _ExecUnsupported(f"unary {type(expr.op).__name__}")
        if isinstance(expr, ast.BinOp):
            left = self._eval_expr(module_path, expr.left, frame)
            right = self._eval_expr(module_path, expr.right, frame)
            return self._apply_binop(expr.op, left, right, expr.lineno)
        if isinstance(expr, ast.BoolOp):
            if isinstance(expr.op, ast.And):
                val = True
                for v in expr.values:
                    val = self._eval_expr(module_path, v, frame)
                    if not self._truthy(val):
                        return val
                return val
            val = False
            for v in expr.values:
                val = self._eval_expr(module_path, v, frame)
                if self._truthy(val):
                    return val
            return val
        if isinstance(expr, ast.IfExp):
            return (
                self._eval_expr(module_path, expr.body, frame)
                if self._truthy(self._eval_expr(module_path, expr.test, frame))
                else self._eval_expr(module_path, expr.orelse, frame)
            )
        if isinstance(expr, ast.Compare):
            left = self._eval_expr(module_path, expr.left, frame)
            for op, comp in zip(expr.ops, expr.comparators):
                right = self._eval_expr(module_path, comp, frame)
                try:
                    if isinstance(op, ast.Eq):
                        if isinstance(left, SafeInstance) and left.safe_cls and left.safe_cls.lookup_method("__eq__"):
                            ok = self._truthy(self._invoke_fn(left.safe_cls.lookup_method("__eq__"), [left, right], {}))  # type: ignore[arg-type]
                        else:
                            ok = (left == right)
                    elif isinstance(op, ast.NotEq):
                        if isinstance(left, SafeInstance) and left.safe_cls and left.safe_cls.lookup_method("__eq__"):
                            ok = not self._truthy(self._invoke_fn(left.safe_cls.lookup_method("__eq__"), [left, right], {}))  # type: ignore[arg-type]
                        else:
                            ok = (left != right)
                    elif isinstance(op, ast.Lt):
                        ok = (left < right)
                    elif isinstance(op, ast.LtE):
                        ok = (left <= right)
                    elif isinstance(op, ast.Gt):
                        ok = (left > right)
                    elif isinstance(op, ast.GtE):
                        ok = (left >= right)
                    elif isinstance(op, ast.Is):
                        ok = (left is right)
                    elif isinstance(op, ast.IsNot):
                        ok = (left is not right)
                    elif isinstance(op, ast.In):
                        if isinstance(right, SafeInstance) and right.safe_cls and right.safe_cls.lookup_method("__contains__"):
                            ok = self._truthy(self._invoke_fn(right.safe_cls.lookup_method("__contains__"), [right, left], {}))  # type: ignore[arg-type]
                        else:
                            ok = (left in right)
                    elif isinstance(op, ast.NotIn):
                        if isinstance(right, SafeInstance) and right.safe_cls and right.safe_cls.lookup_method("__contains__"):
                            ok = not self._truthy(self._invoke_fn(right.safe_cls.lookup_method("__contains__"), [right, left], {}))  # type: ignore[arg-type]
                        else:
                            ok = (left not in right)
                    else:
                        raise _ExecUnsupported(f"compare {type(op).__name__}")
                except _ExecUnsupported:
                    raise
                except Exception as exc:
                    raise _SimulatedException(type(exc).__name__, str(exc), expr.lineno) from exc
                if not ok:
                    return False
                left = right
            return True
        if isinstance(expr, ast.Attribute):
            if isinstance(expr.value, ast.Name) and expr.value.id == "math":
                if expr.attr in ("isfinite", "isnan", "isinf", "floor", "ceil", "sqrt"):
                    return getattr(math, expr.attr)
                raise _ExecUnsupported(f"math.{expr.attr}")
            obj = self._eval_expr(module_path, expr.value, frame)
            if isinstance(obj, SafeInstance):
                if expr.attr in obj.attrs:
                    return obj.attrs[expr.attr]
                scls = obj.safe_cls or self._cls_index.get((obj.module_path, obj.cls_name))
                if scls is not None:
                    meth = scls.lookup_method(expr.attr)
                    if meth is not None:
                        if "property" in meth.decorators:
                            return self._invoke_fn(meth, [obj], {})
                        if "staticmethod" in meth.decorators:
                            return meth
                        if "classmethod" in meth.decorators:
                            return ("bound_classmethod", scls, meth)
                        return ("bound_method", obj, meth)
                    has_ca, ca_val = scls.lookup_class_attr(expr.attr)
                    if has_ca:
                        return ca_val
                raise _SimulatedException("AttributeError", f"'{obj.cls_name}' object has no attribute '{expr.attr}'", expr.lineno)
            if isinstance(obj, SafeClass):
                meth = obj.lookup_method(expr.attr)
                if meth is not None:
                    return ("bound_classmethod", obj, meth) if "classmethod" in meth.decorators else meth
                has_ca, ca_val = obj.lookup_class_attr(expr.attr)
                if has_ca:
                    return ca_val
                raise _SimulatedException("AttributeError", f"type object '{obj.name}' has no attribute '{expr.attr}'", expr.lineno)
            if obj is None:
                raise _SimulatedException("AttributeError", f"'NoneType' object has no attribute '{expr.attr}'", expr.lineno)
            safe_methods = {
                "append", "pop", "clear", "copy", "extend", "remove", "discard", "add",
                "get", "keys", "values", "items", "update", "setdefault", "strip", "lstrip", "rstrip",
                "lower", "upper", "replace", "split", "join", "startswith", "endswith", "count", "index",
            }
            if expr.attr in safe_methods and hasattr(obj, expr.attr):
                return getattr(obj, expr.attr)
            raise _ExecUnsupported(f"attr {type(obj).__name__}.{expr.attr}")
        if isinstance(expr, ast.Subscript):
            cont = self._eval_expr(module_path, expr.value, frame)
            if isinstance(expr.slice, ast.Slice):
                lo = self._eval_expr(module_path, expr.slice.lower, frame) if expr.slice.lower is not None else None
                hi = self._eval_expr(module_path, expr.slice.upper, frame) if expr.slice.upper is not None else None
                st = self._eval_expr(module_path, expr.slice.step, frame) if expr.slice.step is not None else None
                key: Any = slice(lo, hi, st)
            else:
                key = self._eval_expr(module_path, expr.slice, frame)
            if isinstance(cont, SafeInstance) and cont.safe_cls and cont.safe_cls.lookup_method("__getitem__"):
                return self._invoke_fn(cont.safe_cls.lookup_method("__getitem__"), [cont, key], {})  # type: ignore[arg-type]
            try:
                return cont[key]
            except Exception as exc:
                raise _SimulatedException(type(exc).__name__, str(exc), expr.lineno) from exc
        if isinstance(expr, (ast.ListComp, ast.SetComp, ast.DictComp)):
            return self._eval_comprehension(module_path, expr, frame)
        if isinstance(expr, ast.Call):
            return self._eval_call(module_path, expr, frame)
        raise _ExecUnsupported(f"expr {type(expr).__name__}")

    def _eval_comprehension(
        self,
        module_path: str,
        expr: ast.ListComp | ast.SetComp | ast.DictComp,
        parent_frame: _Frame,
    ) -> Any:
        # Comprehension runs in an isolated child frame (Python 3 semantics: loop vars never leak!)
        # Outer iter expression is evaluated in parent_frame per Python spec!
        gens = expr.generators
        if any(g.is_async for g in gens):
            raise _ExecUnsupported("async comprehension")
        first_iter_obj = self._eval_expr(module_path, gens[0].iter, parent_frame)
        comp_frame = _Frame(module_path, self._module_globals[module_path], parent=parent_frame, is_comprehension=True)
        out_list: list[Any] = []
        out_set: set[Any] = set()
        out_dict: dict[Any, Any] = {}
        total_iters = 0

        def _recurse(gen_idx: int, iter_obj: Any) -> None:
            nonlocal total_iters
            gen = gens[gen_idx]
            try:
                it = iter(iter_obj)
            except TypeError as exc:
                raise _SimulatedException("TypeError", str(exc), expr.lineno) from exc
            while True:
                try:
                    item = next(it)
                except StopIteration:
                    break
                except RuntimeError as exc:
                    raise _SimulatedException("RuntimeError", str(exc), expr.lineno) from exc
                total_iters += 1
                if total_iters > self.max_loop_iters:
                    raise _ExecBudgetExceeded("comprehension exceeded max iterations")
                self._assign_target(module_path, gen.target, item, comp_frame)
                if not all(self._truthy(self._eval_expr(module_path, cond, comp_frame)) for cond in gen.ifs):
                    continue
                if gen_idx + 1 < len(gens):
                    nxt_iter = self._eval_expr(module_path, gens[gen_idx + 1].iter, comp_frame)
                    _recurse(gen_idx + 1, nxt_iter)
                else:
                    if isinstance(expr, ast.ListComp):
                        out_list.append(self._eval_expr(module_path, expr.elt, comp_frame))
                    elif isinstance(expr, ast.SetComp):
                        out_set.add(self._eval_expr(module_path, expr.elt, comp_frame))
                    else:
                        k = self._eval_expr(module_path, expr.key, comp_frame)
                        v = self._eval_expr(module_path, expr.value, comp_frame)
                        out_dict[k] = v

        _recurse(0, first_iter_obj)
        if isinstance(expr, ast.ListComp):
            return out_list
        if isinstance(expr, ast.SetComp):
            return out_set
        return out_dict

    def _eval_call(self, module_path: str, call: ast.Call, frame: _Frame) -> Any:
        # Evaluate positional args (supporting *starred unpacking) and kwargs (supporting **unpacking)
        args: list[Any] = []
        for a in call.args:
            if isinstance(a, ast.Starred):
                star_val = self._eval_expr(module_path, a.value, frame)
                try:
                    star_items = list(star_val)
                except TypeError as exc:
                    raise _SimulatedException("TypeError", str(exc), call.lineno) from exc
                _check_alloc_size(len(args) + len(star_items), "call *args")
                args.extend(star_items)
            else:
                args.append(self._eval_expr(module_path, a, frame))
        kwargs: dict[str, Any] = {}
        for kw in call.keywords:
            if kw.arg is None:
                mval = self._eval_expr(module_path, kw.value, frame)
                if not isinstance(mval, dict):
                    raise _SimulatedException("TypeError", "argument after ** must be a mapping", call.lineno)
                for k, v in mval.items():
                    if not isinstance(k, str):
                        raise _SimulatedException("TypeError", "keywords must be strings", call.lineno)
                    if k in kwargs:
                        raise _SimulatedException("TypeError", f"got multiple values for keyword argument '{k}'", call.lineno)
                    kwargs[k] = v
            else:
                if kw.arg in kwargs:
                    raise _SimulatedException("TypeError", f"keyword argument repeated: '{kw.arg}'", call.lineno)
                kwargs[kw.arg] = self._eval_expr(module_path, kw.value, frame)

        # Safe built-in functions (checked ONLY if not shadowed in lexical or module scope!)
        if isinstance(call.func, ast.Name):
            fname = call.func.id
            shadowed, shadow_val = frame.lookup(fname, call.lineno)
            if not shadowed and fname in _SAFE_BUILTINS:
                return self._call_builtin(fname, args, kwargs, call.lineno)
            if shadowed:
                return self._dispatch_callee(shadow_val, args, kwargs, call.lineno)
            resolved = self._resolve_symbol(module_path, fname)
            if resolved is not None:
                return self._dispatch_callee(resolved[2], args, kwargs, call.lineno)
            if fname in _BUILTIN_EXC_PARENTS:
                msg = str(args[0]) if args else ""
                return _SimulatedException(fname, msg, call.lineno)
            raise _ExecUnsupported(f"unbound callee {fname}")

        callee = self._eval_expr(module_path, call.func, frame)
        return self._dispatch_callee(callee, args, kwargs, call.lineno)

    def _call_builtin(self, fname: str, args: list[Any], kwargs: dict[str, Any], lineno: int) -> Any:
        if fname == "len" and len(args) == 1 and not kwargs and isinstance(args[0], SafeInstance):
            inst = args[0]
            if inst.safe_cls and inst.safe_cls.lookup_method("__len__"):
                return self._invoke_fn(inst.safe_cls.lookup_method("__len__"), [inst], {})  # type: ignore[arg-type]
            raise _SimulatedException("TypeError", f"object of type '{inst.cls_name}' has no len()", lineno)
        if fname == "bool" and len(args) == 1 and not kwargs:
            return self._truthy(args[0])
        if fname == "range":
            try:
                r = range(*args, **kwargs)
            except Exception as exc:
                raise _SimulatedException(type(exc).__name__, str(exc), lineno) from exc
            return r
        if fname in ("list", "tuple", "set") and len(args) == 1 and not kwargs:
            try:
                it = iter(args[0])
            except TypeError as exc:
                raise _SimulatedException("TypeError", str(exc), lineno) from exc
            buf: list[Any] = []
            for item in it:
                buf.append(item)
                if len(buf) > _MAX_SEQUENCE_LEN:
                    raise _ExecBudgetExceeded(f"{fname}() materialization exceeds {_MAX_SEQUENCE_LEN}")
            return buf if fname == "list" else (tuple(buf) if fname == "tuple" else set(buf))
        if fname == "isinstance" and len(args) == 2 and not kwargs:
            obj, typ = args
            if isinstance(obj, SafeInstance) and isinstance(typ, SafeClass):
                return typ in (obj.safe_cls.mro() if obj.safe_cls else [])
            if isinstance(typ, tuple) and all(isinstance(t, type) for t in typ):
                return isinstance(obj, typ)
            if isinstance(typ, type):
                return isinstance(obj, typ)
            raise _ExecUnsupported("isinstance with unsupported class specification")
        try:
            return _SAFE_BUILTINS[fname](*args, **kwargs)
        except Exception as exc:
            raise _SimulatedException(type(exc).__name__, str(exc), lineno) from exc

    def _dispatch_callee(self, callee: Any, args: list[Any], kwargs: dict[str, Any], lineno: int) -> Any:
        if isinstance(callee, SafeFunction):
            return self._invoke_fn(callee, args, kwargs)
        if isinstance(callee, SafeClass):
            inst = SafeInstance(callee.name, callee.cls_node, callee.module_path, safe_cls=callee)
            init_fn = callee.lookup_method("__init__")
            if init_fn is not None:
                self._invoke_fn(init_fn, [inst, *args], kwargs)
            elif args or kwargs:
                raise _SimulatedException("TypeError", f"{callee.name}() takes no arguments", lineno)
            return inst
        if isinstance(callee, tuple) and len(callee) == 3 and callee[0] == "bound_method":
            _, obj, meth = callee
            return self._invoke_fn(meth, [obj, *args], kwargs)
        if isinstance(callee, tuple) and len(callee) == 3 and callee[0] == "bound_classmethod":
            _, scls, meth = callee
            return self._invoke_fn(meth, [scls, *args], kwargs)
        if isinstance(callee, tuple) and len(callee) == 2 and callee[0] == "exc_class":
            msg = str(args[0]) if args else ""
            return _SimulatedException(callee[1], msg, lineno)
        if callable(callee):
            try:
                return callee(*args, **kwargs)
            except Exception as exc:
                raise _SimulatedException(type(exc).__name__, str(exc), lineno) from exc
        raise _ExecUnsupported(f"uncallable target of type {type(callee).__name__}")


_SAFE_BUILTINS: dict[str, Any] = {
    "len": len,
    "abs": abs,
    "round": round,
    "int": int,
    "float": float,
    "str": str,
    "bool": bool,
    "list": list,
    "dict": dict,
    "set": set,
    "tuple": tuple,
    "min": min,
    "max": max,
    "sum": sum,
    "sorted": sorted,
    "any": any,
    "all": all,
    "range": range,
    "enumerate": enumerate,
    "zip": zip,
    "iter": iter,
    "next": next,
    "isinstance": isinstance,
    "Fraction": Fraction,
}


# =============================================================================
# 2. Sound Multi-Step State-Transition Model Checker with Causal Attribution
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
    minimal_sequence: tuple[dict[str, Any], ...] = ()
    dropped_irrelevant_steps: int = 0
    invariant_read_attrs: tuple[str, ...] = ()
    step_roles: tuple[dict[str, Any], ...] = ()
    causal_attribution_method: str = "TRACE_MINIMIZATION_AND_ATTR_BACKWARD_SLICE"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _synth_arg_candidates(arg_node: ast.arg) -> list[Any]:
    """Generate small, domain-independent concrete argument candidates guided by type annotations & defaults."""
    ann = ast.unparse(arg_node.annotation).lower() if arg_node.annotation is not None else ""
    nm = arg_node.arg.lower()
    if "bool" in ann or nm.startswith(("is_", "has_", "allow_", "force_", "admin")):
        return [True, False]
    if "str" in ann or any(k in nm for k in ("key", "name", "id", "role", "user", "token", "symbol", "status", "state", "note", "msg")):
        return ["k1", "admin"]
    if "float" in ann or any(k in nm for k in ("rate", "price", "amount", "fee", "pct", "ratio")):
        return [10.0, 100.0]
    if "list" in ann or "set" in ann:
        return [[1, 2], []]
    if "dict" in ann:
        return [{"k1": 10}]
    return [10, 0, 1]


def _extract_self_read_attrs(fn_node: ast.FunctionDef) -> set[str]:
    """Extract all `self.<attr>` names read inside a method or invariant predicate."""
    if not fn_node.args.args:
        return set()
    self_name = fn_node.args.args[0].arg
    attrs: set[str] = set()
    for n in ast.walk(fn_node):
        if (
            isinstance(n, ast.Attribute)
            and isinstance(n.value, ast.Name)
            and n.value.id == self_name
            and isinstance(n.ctx, ast.Load)
        ):
            attrs.add(n.attr)
    return attrs


def _replay_trace(
    executor: SafeASTExecutor,
    inst0: SafeInstance,
    steps: list[dict[str, Any]],
    inv_method: str | None,
) -> tuple[bool, SafeInstance, list[dict[str, Any]]]:
    """Replay a candidate step sequence from `inst0` and check whether the invariant/assertion breaks."""
    cur = inst0.clone()
    replayed: list[dict[str, Any]] = []
    for st in steps:
        before_snap = cur.snapshot()
        res = executor.call_method(cur, st["method"], args=tuple(st["args"]))
        if not res.is_semantically_valid:
            return False, cur, replayed
        after_snap = cur.snapshot()
        changed_attrs = sorted(
            k for k in set(before_snap) | set(after_snap)
            if before_snap.get(k) != after_snap.get(k)
        )
        rec = {
            "method": st["method"],
            "line": st["line"],
            "args": list(st["args"]),
            "ok": res.ok,
            "outcome": res.outcome,
            "exception": res.exception_type,
            "changed_attrs": changed_attrs,
            "state_after": after_snap,
        }
        replayed.append(rec)
        # Check explicit invariant method OR internal AssertionError in the method itself
        if inv_method is not None:
            chk = executor.call_method(cur.clone(), inv_method)
            if chk.is_semantically_valid and (
                (chk.ok and chk.return_value is False)
                or (chk.outcome == "RAISED" and chk.exception_type == "AssertionError")
            ):
                return True, cur, replayed
        elif res.outcome == "RAISED" and res.exception_type == "AssertionError":
            return True, cur, replayed
        if not res.ok:
            return False, cur, replayed
    return False, cur, replayed


def _minimize_and_attribute_trace(
    executor: SafeASTExecutor,
    inst0: SafeInstance,
    raw_trace: list[dict[str, Any]],
    inv_method: str | None,
    inv_read_attrs: set[str],
) -> tuple[list[dict[str, Any]], int, dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    """Minimize failing trace via greedy delta reduction and attribute originating violation soundly.

    Never blames `trace[0]` merely because it happened first:
    1. Drop every step whose removal STILL reproduces the exact invariant violation.
    2. For each step in the minimal sequence, test whether it is a valid precursor setup step
       vs the step that directly introduces the invalid transition on invariant-relevant attributes.
    """
    current = list(raw_trace)
    dropped = 0
    changed = True
    while changed and len(current) > 1:
        changed = False
        for i in range(len(current)):
            cand = current[:i] + current[i + 1 :]
            if not cand:
                continue
            still_breaks, _, replayed = _replay_trace(executor, inst0, cand, inv_method)
            if still_breaks:
                current = replayed
                dropped += 1
                changed = True
                break

    # Ensure current carries `changed_attrs` from fresh replay
    _, _, minimal = _replay_trace(executor, inst0, current, inv_method)
    if not minimal:
        minimal = current

    # Backward attribute-dependency slicing over the minimal failing sequence!
    # The final step ALWAYS directly triggers/exposes the invariant violation (`EXPOSING_TRIGGER`).
    # Among steps in `minimal`, find the LATEST step that mutates an invariant-relevant attribute
    # (which is the actual transition violating the invariant!), distinguishing earlier necessary
    # setup calls (`PRECURSOR_SETUP`) from the originating violation step (`ORIGINATING_VIOLATION`)!
    step_roles: list[dict[str, Any]] = []
    relevant_indices: list[int] = []
    for idx, st in enumerate(minimal):
        muts = set(st.get("changed_attrs", ()))
        touches_inv = bool(muts & inv_read_attrs) if inv_read_attrs else bool(muts)
        if touches_inv:
            relevant_indices.append(idx)

    fail_idx = len(minimal) - 1
    # If multiple steps exist and the final step itself mutates an invariant-relevant attribute
    # (e.g. deposit(100) -> freeze() -> withdraw(10) where withdraw breaks frozen invariant),
    # then withdraw() is BOTH the originating transition violation AND failure site, while
    # deposit(100) is PRECURSOR_SETUP and freeze() is STATE_CONDITION_ESTABLISHER!
    # If the final step did NOT mutate invariant attrs (e.g. a read/assert method merely exposes
    # corruption created by an earlier mutator), the latest earlier relevant mutator is the origin!
    final_muts = set(minimal[fail_idx].get("changed_attrs", ()))
    if inv_read_attrs and (final_muts & inv_read_attrs):
        origin_idx = fail_idx
    elif relevant_indices:
        earlier = [i for i in relevant_indices if i < fail_idx]
        origin_idx = earlier[-1] if earlier else relevant_indices[-1]
    else:
        origin_idx = fail_idx

    for idx, st in enumerate(minimal):
        muts = list(st.get("changed_attrs", ()))
        if idx == origin_idx and idx == fail_idx:
            role = "ORIGINATING_VIOLATION_AND_TRIGGER"
        elif idx == origin_idx:
            role = "ORIGINATING_VIOLATION"
        elif idx == fail_idx:
            role = "EXPOSING_TRIGGER"
        elif idx in relevant_indices:
            role = "CONTRIBUTING_STATE_TRANSITION"
        else:
            role = "PRECURSOR_SETUP"
        step_roles.append({
            "step_index": idx,
            "method": st["method"],
            "line": st["line"],
            "args": st["args"],
            "changed_attrs": muts,
            "role": role,
        })

    return minimal, dropped, minimal[origin_idx], minimal[fail_idx], step_roles


def explore_state_machine_violations(
    modules: dict[str, ast.Module],
    *,
    max_seq_len: int = 4,
    max_explored_nodes: int = 90,
) -> list[MultiStepStateViolation]:
    """Bounded dependency-aware BFS model checker over actual Python class ASTs.

    Discovers reachable sequences of public method calls that violate EITHER:
    1. An explicit class invariant method (`check_invariant`/`invariant`/`verify_invariant`/`is_valid`), OR
    2. An internal `assert` invariant inside any public method reached after a valid multi-step sequence!

    Attributes causality via trace minimization + backward attribute-dependency slicing
    (NEVER blindly blaming `trace[0]`).
    """
    violations: list[MultiStepStateViolation] = []
    executor = SafeASTExecutor(modules, max_steps=400)

    for path, mod in modules.items():
        for cls in (n for n in mod.body if isinstance(n, ast.ClassDef)):
            methods = {m.name: m for m in cls.body if isinstance(m, ast.FunctionDef)}
            inv_method = next(
                (nm for nm in ("check_invariant", "invariant", "verify_invariant", "is_valid") if nm in methods),
                None,
            )
            has_internal_asserts = any(
                isinstance(sub, ast.Assert)
                for nm, m in methods.items()
                if not nm.startswith("_")
                for sub in ast.walk(m)
            )
            if inv_method is None and not has_internal_asserts:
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

            # Verify valid initial state satisfies explicit invariant
            if inv_method is not None:
                check0 = executor.call_method(inst0.clone(), inv_method)
                if not check0.is_semantically_valid or not check0.ok or check0.return_value is False:
                    continue
                inv_read_attrs = _extract_self_read_attrs(methods[inv_method])
            else:
                inv_read_attrs = set()

            pub_methods = [
                m for nm, m in methods.items()
                if not nm.startswith("_") and nm != inv_method
                and len(m.args.args) - 1 - len(m.args.defaults) <= 2
            ]
            if not pub_methods:
                continue

            # Prioritize state-mutating methods that touch invariant-relevant attributes first!
            def _method_priority(m: ast.FunctionDef) -> tuple[int, str]:
                writes = {
                    n.attr for n in ast.walk(m)
                    if isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Store)
                }
                return (0 if (not inv_read_attrs or (writes & inv_read_attrs)) else 1, m.name)

            pub_methods.sort(key=_method_priority)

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
                    before_snap = nxt.snapshot()
                    step_res = executor.call_method(nxt, m.name, args=cargs)
                    # NEVER let UNSUPPORTED or BUDGET_EXHAUSTED become a defect signal!
                    if not step_res.is_semantically_valid:
                        continue
                    after_snap = nxt.snapshot()
                    changed_attrs = sorted(
                        k for k in set(before_snap) | set(after_snap)
                        if before_snap.get(k) != after_snap.get(k)
                    )
                    step_rec = {
                        "method": m.name,
                        "line": m.lineno,
                        "args": list(cargs),
                        "ok": step_res.ok,
                        "outcome": step_res.outcome,
                        "exception": step_res.exception_type,
                        "changed_attrs": changed_attrs,
                        "state_after": after_snap,
                    }
                    new_trace = [*trace, step_rec]

                    inv_broken = False
                    effective_inv_name = inv_method
                    effective_inv_attrs = inv_read_attrs
                    if inv_method is not None:
                        chk = executor.call_method(nxt.clone(), inv_method)
                        inv_broken = chk.is_semantically_valid and (
                            (chk.ok and chk.return_value is False)
                            or (chk.outcome == "RAISED" and chk.exception_type == "AssertionError")
                        )
                    elif len(new_trace) >= 2 and step_res.outcome == "RAISED" and step_res.exception_type == "AssertionError":
                        # Multi-step sequence triggered an internal method `assert` invariant breach!
                        inv_broken = True
                        effective_inv_name = f"{m.name}:assert@{step_res.exception_line}"
                        effective_inv_attrs = _extract_self_read_attrs(m)

                    if inv_broken:
                        min_seq, dropped, origin_step, fail_step, step_roles = _minimize_and_attribute_trace(
                            executor, inst0, new_trace, inv_method, effective_inv_attrs,
                        )
                        seq_str = " -> ".join(f"{s['method']}({', '.join(repr(a) for a in s['args'])})" for s in min_seq)
                        violations.append(MultiStepStateViolation(
                            code="MULTI_STEP_INVARIANT_VIOLATION",
                            path=path,
                            class_name=cls.name,
                            invariant_method=effective_inv_name,
                            sequence=tuple(min_seq),
                            initial_state=initial_snap,
                            final_state=min_seq[-1]["state_after"],
                            origin_method=f"{cls.name}.{origin_step['method']}",
                            origin_line=origin_step["line"],
                            failure_method=f"{cls.name}.{fail_step['method']}",
                            failure_line=fail_step["line"],
                            symptom=(
                                f"Reachable minimal {len(min_seq)}-step sequence `{seq_str}` breaks "
                                f"`{cls.name}.{effective_inv_name}` (originating transition: `{cls.name}.{origin_step['method']}`; "
                                f"final state {min_seq[-1]['state_after']})"
                            ),
                            violated_invariant=(
                                f"State-machine invariant `{cls.name}.{effective_inv_name}` must hold after every reachable "
                                f"sequence of public transitions starting from valid initial state {initial_snap}."
                            ),
                            minimal_sequence=tuple(min_seq),
                            dropped_irrelevant_steps=dropped,
                            invariant_read_attrs=tuple(sorted(effective_inv_attrs)),
                            step_roles=tuple(step_roles),
                        ))
                        found_violation = True
                        break
                    if step_res.ok:
                        state_sig = repr(sorted(after_snap.items()))
                        if state_sig not in visited_states:
                            visited_states.add(state_sig)
                            frontier.append((nxt, new_trace))

    return violations


# =============================================================================
# 3. Hardened Multi-Factor Counterfactual Evaluator & N-Factor Subset Discovery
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
    execution_valid: bool = True
    invalid_reason: str | None = None
    witness_scope_note: str = "Scoped strictly to the concrete evaluated witness and supported AST subset (not a universal proof)."

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _eval_quadrant(
    mods: dict[str, ast.Module],
    target_path: str,
    target_fn: str,
    witness_args: tuple[Any, ...],
    expected_value: Any,
) -> tuple[bool, bool, dict[str, Any]]:
    """Return (semantically_valid, app_failed, detailed_outcome_dict).

    STRICT INVARIANT: UNSUPPORTED and BUDGET_EXHAUSTED NEVER produce app_failed=True!
    """
    res = SafeASTExecutor(mods, max_steps=500).call_function(target_path, target_fn, args=witness_args)
    if not res.is_semantically_valid:
        return False, False, {
            **res.to_dict(),
            "classification": res.outcome,
            "matches_expected": None,
            "expected": repr(expected_value),
        }
    if res.outcome == "RAISED":
        return True, True, {
            **res.to_dict(),
            "classification": "APPLICATION_EXCEPTION",
            "matches_expected": False,
            "expected": repr(expected_value),
        }
    matches = (res.return_value == expected_value)
    return True, (not matches), {
        **res.to_dict(),
        "classification": "RETURNED_EXPECTED" if matches else "APPLICATION_INVARIANT_VIOLATION",
        "matches_expected": matches,
        "expected": repr(expected_value),
    }


def evaluate_multifactor_counterfactuals(
    modules: dict[str, ast.Module],
    target_path: str,
    target_fn: str,
    witness_args: tuple[Any, ...],
    expected_value: Any,
    *,
    factor_a_desc: str,
    intervene_a_fn: Callable[[dict[str, ast.Module]], dict[str, ast.Module]],
    factor_b_desc: str | None = None,
    intervene_b_fn: Callable[[dict[str, ast.Module]], dict[str, ast.Module]] | None = None,
) -> MultiFactorCounterfactualResult:
    """Execute the ACTUAL source AST across counterfactual quadrants with strict soundness checks.

    Explicitly separates:
    - UNSUPPORTED / BUDGET_EXHAUSTED -> immediately returns UNESTABLISHED (execution_valid=False)
    - REGRESSION_INTRODUCED -> intervention introduces a new application exception
    - SINGLE_NECESSARY_AND_SUFFICIENT / JOINTLY_SUFFICIENT_INTERACTING /
      REDUNDANT_OVERDETERMINED / CANCELING_MASKED_DEFECT (scoped to evaluated witness)
    """
    base_valid, base_failed, base_out = _eval_quadrant(modules, target_path, target_fn, witness_args, expected_value)
    mods_a = intervene_a_fn(copy.deepcopy(modules))
    a_valid, a_failed, a_out = _eval_quadrant(mods_a, target_path, target_fn, witness_args, expected_value)

    if intervene_b_fn is None or factor_b_desc is None:
        if not (base_valid and a_valid):
            reason = f"Unsupported or budget-exhausted quadrant (baseline={base_out['outcome']}, A={a_out['outcome']})"
            return MultiFactorCounterfactualResult(
                structure="UNESTABLISHED",
                baseline_outcome=base_out,
                intervene_a_outcome=a_out,
                intervene_b_outcome=None,
                intervene_both_outcome=None,
                factor_a_desc=factor_a_desc,
                factor_b_desc=None,
                factor_a_necessary=False,
                factor_a_sufficient=False,
                factor_b_necessary=None,
                factor_b_sufficient=None,
                exposes_hidden_defect_on_single_fix=False,
                summary=f"UNESTABLISHED: {reason}. Unsupported execution is never treated as behavioral failure.",
                execution_valid=False,
                invalid_reason=reason,
            )
        # Detect newly introduced exception regression
        if base_out["outcome"] == "RETURNED" and a_out["outcome"] == "RAISED":
            return MultiFactorCounterfactualResult(
                structure="REGRESSION_INTRODUCED",
                baseline_outcome=base_out,
                intervene_a_outcome=a_out,
                intervene_b_outcome=None,
                intervene_both_outcome=None,
                factor_a_desc=factor_a_desc,
                factor_b_desc=None,
                factor_a_necessary=False,
                factor_a_sufficient=False,
                factor_b_necessary=None,
                factor_b_sufficient=None,
                exposes_hidden_defect_on_single_fix=False,
                summary=f"REGRESSION_INTRODUCED: intervention `{factor_a_desc}` raised `{a_out['exception_type']}`.",
            )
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
            summary=f"Source-bound execution on witness {witness_args!r}: baseline_failed={base_failed}, after_A_failed={a_failed} -> {struct}.",
        )

    mods_b = intervene_b_fn(copy.deepcopy(modules))
    b_valid, b_failed, b_out = _eval_quadrant(mods_b, target_path, target_fn, witness_args, expected_value)
    mods_ab = intervene_b_fn(copy.deepcopy(mods_a))
    ab_valid, ab_failed, ab_out = _eval_quadrant(mods_ab, target_path, target_fn, witness_args, expected_value)

    if not (base_valid and a_valid and b_valid and ab_valid):
        reason = (
            f"Unsupported or budget-exhausted quadrant "
            f"(baseline={base_out['outcome']}, A={a_out['outcome']}, B={b_out['outcome']}, AB={ab_out['outcome']})"
        )
        return MultiFactorCounterfactualResult(
            structure="UNESTABLISHED",
            baseline_outcome=base_out,
            intervene_a_outcome=a_out,
            intervene_b_outcome=b_out,
            intervene_both_outcome=ab_out,
            factor_a_desc=factor_a_desc,
            factor_b_desc=factor_b_desc,
            factor_a_necessary=False,
            factor_a_sufficient=False,
            factor_b_necessary=False,
            factor_b_sufficient=False,
            exposes_hidden_defect_on_single_fix=False,
            summary=f"UNESTABLISHED: {reason}. Unsupported execution cannot establish causal necessity or sufficiency.",
            execution_valid=False,
            invalid_reason=reason,
        )

    exposes_hidden = False
    if base_out["outcome"] == "RETURNED" and ab_out["outcome"] == "RAISED":
        struct = "REGRESSION_INTRODUCED"
        a_nec = a_suf = b_nec = b_suf = False
        summary = f"REGRESSION_INTRODUCED: joint intervention raised `{ab_out['exception_type']}`."
    elif not base_failed and a_failed and b_failed and not ab_failed:
        struct = "CANCELING_MASKED_DEFECT"
        exposes_hidden = True
        a_nec, a_suf, b_nec, b_suf = True, False, True, False
        summary = (
            f"CANCELING_MASKED_DEFECT established on witness {witness_args!r}: baseline canceled ({base_out['return_value']} == {expected_value!r}), "
            f"yet fixing only `{factor_a_desc}` EXPOSES hidden defect `{factor_b_desc}` (output={a_out['return_value']}), "
            f"fixing only `{factor_b_desc}` exposes `{factor_a_desc}` (output={b_out['return_value']}), "
            f"and fixing BOTH restores the contract ({ab_out['return_value']})."
        )
    elif base_failed and a_failed and b_failed and not ab_failed:
        struct = "REDUNDANT_OVERDETERMINED"
        a_nec, a_suf, b_nec, b_suf = False, False, False, False
        summary = (
            f"REDUNDANT_OVERDETERMINED established on witness {witness_args!r}: fixing `{factor_a_desc}` alone STILL fails "
            f"(counterexample to sufficiency), fixing `{factor_b_desc}` alone STILL fails; BOTH are required jointly."
        )
    elif base_failed and not a_failed and not b_failed and not ab_failed:
        struct = "JOINTLY_SUFFICIENT_INTERACTING"
        a_nec, a_suf, b_nec, b_suf = True, True, True, True
        summary = (
            f"JOINTLY_SUFFICIENT_INTERACTING established on witness {witness_args!r}: both `{factor_a_desc}` and `{factor_b_desc}` "
            f"must co-occur for the failure to manifest; eliminating either prevents failure on this witness."
        )
    elif base_failed and not a_failed and b_failed:
        struct = "SINGLE_NECESSARY_AND_SUFFICIENT"
        a_nec, a_suf, b_nec, b_suf = True, True, False, False
        summary = f"Witness-scoped execution shows `{factor_a_desc}` eliminates failure while `{factor_b_desc}` alone does not."
    elif base_failed and a_failed and not b_failed:
        struct = "SINGLE_NECESSARY_AND_SUFFICIENT"
        a_nec, a_suf, b_nec, b_suf = False, False, True, True
        summary = f"Witness-scoped execution shows `{factor_b_desc}` eliminates failure while `{factor_a_desc}` alone does not."
    else:
        struct = "UNESTABLISHED"
        a_nec, a_suf = (base_failed and not a_failed), (base_failed and not a_failed)
        b_nec, b_suf = (base_failed and not b_failed), (base_failed and not b_failed)
        summary = f"Quadrant outcomes on witness {witness_args!r}: base_failed={base_failed}, A={a_failed}, B={b_failed}, AB={ab_failed}."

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


def discover_minimal_causal_subsets(
    modules: dict[str, ast.Module],
    target_path: str,
    target_fn: str,
    witness_args: tuple[Any, ...],
    expected_value: Any,
    candidate_interventions: dict[str, Callable[[dict[str, ast.Module]], dict[str, ast.Module]]],
    *,
    max_factors: int = 4,
) -> dict[str, Any]:
    """Bounded N-factor minimal causal subset discovery over actual source AST.

    Evaluates subsets in increasing cardinality (1, 2, ..., k) up to `max_factors`
    and returns all inclusion-minimal sufficient subsets (pruning supersets of
    already-sufficient sets). Strictly fails closed if any evaluated subset is
    UNSUPPORTED or BUDGET_EXHAUSTED.
    """
    names = list(candidate_interventions.keys())[:max_factors]
    base_valid, base_failed, base_out = _eval_quadrant(modules, target_path, target_fn, witness_args, expected_value)
    if not base_valid:
        return {
            "execution_valid": False,
            "baseline_outcome": base_out,
            "minimal_sufficient_subsets": [],
            "order_sensitive_pairs": [],
            "invalid_reason": f"Baseline execution invalid: {base_out['outcome']}",
        }

    minimal_sets: list[tuple[str, ...]] = []
    outcomes: dict[tuple[str, ...], dict[str, Any]] = {(): base_out}
    invalid_subsets: list[str] = []

    for r in range(1, len(names) + 1):
        for subset in itertools.combinations(names, r):
            # Prune supersets of already-found minimal sufficient sets
            if any(set(ms).issubset(subset) for ms in minimal_sets):
                continue
            cur_mods = copy.deepcopy(modules)
            for fname in subset:
                cur_mods = candidate_interventions[fname](cur_mods)
            valid, failed, out = _eval_quadrant(cur_mods, target_path, target_fn, witness_args, expected_value)
            outcomes[subset] = out
            if not valid:
                invalid_subsets.append("+".join(subset))
                continue
            if base_failed and not failed:
                minimal_sets.append(subset)

    return {
        "execution_valid": len(invalid_subsets) == 0,
        "baseline_failed": base_failed,
        "baseline_outcome": base_out,
        "evaluated_subsets": len(outcomes),
        "minimal_sufficient_subsets": [list(s) for s in minimal_sets],
        "invalid_subsets": invalid_subsets,
        "witness_scope_note": f"Minimal sufficient intervention sets scoped to witness {witness_args!r}.",
    }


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

    executor = SafeASTExecutor(modules, max_steps=450)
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

    src_val = inst.attrs.get(source_attr)
    first_key = next(iter(src_val.keys()), "k1") if isinstance(src_val, dict) and src_val else "k1"
    r_req = r_fn.args.args[1 : len(r_fn.args.args) - len(r_fn.args.defaults)]
    r_args = tuple(first_key if i == 0 and isinstance(src_val, dict) else _synth_arg_candidates(p)[0] for i, p in enumerate(r_req))

    m_req = m_fn.args.args[1 : len(m_fn.args.args) - len(m_fn.args.defaults)]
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
        "verification_tier": "SOURCE_BOUND_REPLAY",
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
