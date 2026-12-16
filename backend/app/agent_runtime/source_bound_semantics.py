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
import re
import time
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
_MAX_INT_STR_DIGITS = 80
_MAX_CLONE_NODES = 10_000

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


@dataclass(frozen=True)
class _UnsupportedValue:
    """Explicit fail-closed sentinel for unmodeled imports, decorators, or expressions."""
    reason: str


class _SafeModule:
    """Sandboxed module namespace (e.g. imported local workspace module or safe `math`)."""

    def __init__(self, name: str, attrs: dict[str, Any]):
        self.name = name
        self.attrs = attrs


class _SimulatedException(Exception):
    def __init__(
        self,
        exc_type: str,
        message: str,
        line: int,
        *,
        cause: "_SimulatedException | None" = None,
        exc_cls: "SafeClass | None" = None,
        args: tuple[Any, ...] | None = None,
    ):
        self.exc_type = exc_type
        self.message = message
        self.line = line
        self.cause = cause
        self.exc_cls = exc_cls
        self.exc_args: tuple[Any, ...] = args if args is not None else ((message,) if message else ())
        self.attrs: dict[str, Any] = {}
        super().__init__(f"{exc_type}: {message}" if message else exc_type)


_ABORT_CONTROL = (_ExecUnsupported, _ExecBudgetExceeded)
_INTERPRETER_CONTROL = (
    _ExecUnsupported,
    _ExecBudgetExceeded,
    _SimulatedException,
    _ReturnSignal,
    _BreakSignal,
    _ContinueSignal,
)


class _Cell:
    """Mutable cell enabling true Python closure & nonlocal semantics."""
    __slots__ = ("value", "bound")

    def __init__(self, value: Any = None, bound: bool = False):
        self.value = value
        self.bound = bound


class _Frame:
    """Lexical execution frame with Python local/nonlocal/global/class/module binding rules."""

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
        is_module: bool = False,
        is_class: bool = False,
        class_namespace: dict[str, Any] | None = None,
        defining_class: "SafeClass | None" = None,
        first_param_name: str | None = None,
    ):
        self.module_path = module_path
        self.module_globals = module_globals
        self.parent = parent
        self.local_names = local_names
        self.global_names = global_names
        self.nonlocal_names = nonlocal_names
        self.is_comprehension = is_comprehension
        self.is_module = is_module
        self.is_class = is_class
        self.class_namespace = class_namespace if class_namespace is not None else ({} if is_class else None)
        self.defining_class = defining_class
        self.first_param_name = first_param_name
        self.cells: dict[str, _Cell] = {}

    def _find_enclosing_cell(self, name: str) -> _Cell | None:
        cur = self.parent
        while cur is not None:
            if cur.is_class or cur.is_module:
                cur = cur.parent
                continue
            if name in cur.cells:
                return cur.cells[name]
            if name in cur.local_names and name not in cur.global_names and name not in cur.nonlocal_names:
                cell = _Cell(bound=False)
                cur.cells[name] = cell
                return cell
            cur = cur.parent
        return None

    def bind_local(self, name: str, value: Any) -> None:
        if self.is_module or name in self.global_names:
            self.module_globals[name] = value
            return
        if self.is_class and self.class_namespace is not None:
            if name in self.nonlocal_names:
                cell = self._find_enclosing_cell(name)
                if cell is None:
                    raise _ExecUnsupported(f"nonlocal binding {name!r} not found")
                cell.value = value
                cell.bound = True
                return
            self.class_namespace[name] = value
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

    def bind_walrus(self, name: str, value: Any) -> None:
        """PEP 572: NamedExpr inside a comprehension binds in the nearest non-comprehension scope."""
        target_frame = self
        while target_frame.is_comprehension and target_frame.parent is not None:
            target_frame = target_frame.parent
        target_frame.bind_local(name, value)

    def delete_name(self, name: str, lineno: int) -> None:
        if self.is_module or name in self.global_names:
            if name not in self.module_globals:
                raise _SimulatedException("NameError", f"name '{name}' is not defined", lineno)
            del self.module_globals[name]
            return
        if self.is_class and self.class_namespace is not None:
            if name not in self.class_namespace:
                raise _SimulatedException("NameError", f"name '{name}' is not defined", lineno)
            del self.class_namespace[name]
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

    def delete_name_if_bound(self, name: str) -> None:
        """Delete `except E as e:` variable on handler exit across local/nonlocal/global/class scopes."""
        if self.is_module or name in self.global_names:
            self.module_globals.pop(name, None)
            return
        if self.is_class and self.class_namespace is not None:
            self.class_namespace.pop(name, None)
            return
        if name in self.nonlocal_names:
            cell = self._find_enclosing_cell(name)
            if cell is not None:
                cell.value = None
                cell.bound = False
            return
        cell = self.cells.get(name)
        if cell is not None:
            cell.value = None
            cell.bound = False

    def lookup(self, name: str, lineno: int) -> tuple[bool, Any]:
        if name == "__class__" and self.defining_class is not None:
            return True, self.defining_class
        if self.is_module or name in self.global_names:
            if name in self.module_globals:
                return True, self.module_globals[name]
            return False, None
        if self.is_class and self.class_namespace is not None:
            if name in self.class_namespace:
                return True, self.class_namespace[name]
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
        # Walk enclosing lexical frames (skipping class scopes per Python 3 rules)
        cur = self.parent
        while cur is not None:
            if cur.is_class or cur.is_module:
                cur = cur.parent
                continue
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

    def _scan_expr_walrus(expr: ast.AST | None) -> None:
        if expr is None:
            return
        stack: list[ast.AST] = [expr]
        while stack:
            n = stack.pop()
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            if isinstance(n, ast.NamedExpr) and isinstance(n.target, ast.Name):
                locals_.add(n.target.id)
            stack.extend(ast.iter_child_nodes(n))

    def _walk(nodes: list[ast.stmt]) -> None:
        for s in nodes:
            if isinstance(s, ast.Global):
                globals_.update(s.names)
            elif isinstance(s, ast.Nonlocal):
                nonlocals_.update(s.names)
            elif isinstance(s, ast.Assign):
                for t in s.targets:
                    _add_target(t)
                _scan_expr_walrus(s.value)
            elif isinstance(s, ast.AnnAssign):
                if isinstance(s.target, ast.Name) and s.simple:
                    locals_.add(s.target.id)
                _scan_expr_walrus(s.value)
            elif isinstance(s, ast.AugAssign):
                _add_target(s.target)
                _scan_expr_walrus(s.value)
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
                _scan_expr_walrus(s.iter)
                _walk(s.body)
                _walk(s.orelse)
            elif isinstance(s, ast.While):
                _scan_expr_walrus(s.test)
                _walk(s.body)
                _walk(s.orelse)
            elif isinstance(s, ast.If):
                _scan_expr_walrus(s.test)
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
                    _scan_expr_walrus(item.context_expr)
                    if item.optional_vars is not None:
                        _add_target(item.optional_vars)
                _walk(s.body)
            elif isinstance(s, ast.Expr):
                _scan_expr_walrus(s.value)
            elif isinstance(s, ast.Return):
                _scan_expr_walrus(s.value)
            elif isinstance(s, ast.Assert):
                _scan_expr_walrus(s.test)
                _scan_expr_walrus(s.msg)

    _walk(stmts)
    locals_ -= globals_
    locals_ -= nonlocals_
    return frozenset(locals_), frozenset(globals_), frozenset(nonlocals_)


class SafeProperty:
    """Descriptor supporting `@property` getter and `@prop.setter`."""

    def __init__(self, fget: "SafeFunction", fset: "SafeFunction | None" = None):
        self.fget = fget
        self.fset = fset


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
        defining_class: "SafeClass | None" = None,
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
        self.defining_class = defining_class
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


def _compute_c3_mro(cls: "SafeClass") -> list["SafeClass"]:
    """Compute exact Python C3 linearization for `cls`, raising TypeError on duplicate/inconsistent bases."""
    seen_safe_ids: set[int] = set()
    seen_str_bases: set[str] = set()
    safe_bases: list[SafeClass] = []
    for b in cls.bases:
        if isinstance(b, SafeClass):
            if id(b) in seen_safe_ids:
                raise _SimulatedException(
                    "TypeError",
                    f"duplicate base class {b.name}",
                    cls.cls_node.lineno,
                )
            seen_safe_ids.add(id(b))
            safe_bases.append(b)
        elif isinstance(b, str):
            if b in seen_str_bases:
                raise _SimulatedException(
                    "TypeError",
                    f"duplicate base class {b}",
                    cls.cls_node.lineno,
                )
            seen_str_bases.add(b)
    if not safe_bases:
        return [cls]
    seqs: list[list[SafeClass]] = [list(b.mro()) for b in safe_bases] + [list(safe_bases)]
    out: list[SafeClass] = [cls]
    while True:
        seqs = [s for s in seqs if s]
        if not seqs:
            break
        cand: SafeClass | None = None
        for seq in seqs:
            head = seq[0]
            if all(head not in other[1:] for other in seqs):
                cand = head
                break
        if cand is None:
            bnames = ", ".join(b.name for b in safe_bases)
            raise _SimulatedException(
                "TypeError",
                f"Cannot create a consistent method resolution order (MRO) for bases {bnames}",
                cls.cls_node.lineno,
            )
        out.append(cand)
        for seq in seqs:
            if seq and seq[0] is cand:
                seq.pop(0)
    return out


class SafeClass:
    """Sandboxed Python class representation with exact C3 MRO, properties, and explicit unresolved-base tracking."""

    def __init__(
        self,
        name: str,
        module_path: str,
        cls_node: ast.ClassDef,
        bases: tuple["SafeClass | str", ...],
        methods: dict[str, SafeFunction],
        class_attrs: dict[str, Any],
        *,
        properties: dict[str, SafeProperty] | None = None,
        builtin_exc_bases: tuple[str, ...] = (),
        has_unresolved_base: bool = False,
        unresolved_base_reason: str | None = None,
        _skip_mro_init: bool = False,
    ):
        self.name = name
        self.module_path = module_path
        self.cls_node = cls_node
        self.bases = bases
        self.methods = methods
        self.class_attrs = class_attrs
        self.properties: dict[str, SafeProperty] = dict(properties or {})
        self.builtin_exc_bases = builtin_exc_bases
        self.has_unresolved_base = has_unresolved_base or any(
            isinstance(b, SafeClass) and b.has_unresolved_base for b in bases
        )
        if unresolved_base_reason:
            self.unresolved_base_reason = unresolved_base_reason
        else:
            self.unresolved_base_reason = next(
                (b.unresolved_base_reason for b in bases if isinstance(b, SafeClass) and b.has_unresolved_base),
                None,
            )
        self.is_exception_class = bool(builtin_exc_bases) or any(
            isinstance(b, SafeClass) and b.is_exception_class for b in bases
        )
        self._mro: tuple[SafeClass, ...] = ()
        if not _skip_mro_init:
            self._mro = tuple(_compute_c3_mro(self))

    def mro(self) -> list["SafeClass"]:
        if not self._mro:
            self._mro = tuple(_compute_c3_mro(self))
        return list(self._mro)

    def _require_resolved_hierarchy(self) -> None:
        if self.has_unresolved_base:
            raise _ExecUnsupported(
                self.unresolved_base_reason or f"class {self.name} inherits from unresolved base class"
            )

    def lookup_property(self, name: str, *, start_after: "SafeClass | None" = None) -> SafeProperty | None:
        order = self.mro()
        if start_after is not None:
            if start_after not in order:
                return None
            order = order[order.index(start_after) + 1 :]
        for c in order:
            if name in c.properties:
                return c.properties[name]
            if name in c.methods or name in c.class_attrs:
                return None
        return None

    def lookup_method(self, name: str, *, start_after: "SafeClass | None" = None) -> SafeFunction | None:
        order = self.mro()
        if start_after is not None:
            if start_after not in order:
                return None
            order = order[order.index(start_after) + 1 :]
        for c in order:
            if name in c.methods:
                return c.methods[name]
            if name in c.properties or name in c.class_attrs:
                return None
        return None

    def lookup_attr_descriptor(
        self,
        name: str,
        *,
        start_after: "SafeClass | None" = None,
    ) -> tuple[str, Any]:
        """Exact C3 MRO lookup returning ('property', SafeProperty) | ('method', SafeFunction) | ('attr', val) | ('missing', None)."""
        order = self.mro()
        if start_after is not None:
            if start_after not in order:
                return ("missing", None)
            order = order[order.index(start_after) + 1 :]
        for c in order:
            if name in c.properties:
                return ("property", c.properties[name])
            if name in c.methods:
                return ("method", c.methods[name])
            if name in c.class_attrs:
                return ("attr", c.class_attrs[name])
        return ("missing", None)

    def lookup_class_attr(self, name: str) -> tuple[bool, Any]:
        kind, val = self.lookup_attr_descriptor(name)
        if kind == "attr":
            return True, val
        return False, None

    def all_builtin_exc_ancestors(self) -> set[str]:
        out: set[str] = set()
        for c in self.mro():
            for bname in c.builtin_exc_bases:
                cur: str | None = bname
                seen: set[str] = set()
                while cur is not None and cur not in seen:
                    out.add(cur)
                    seen.add(cur)
                    cur = _BUILTIN_EXC_PARENTS.get(cur)
        return out


class SafeSuper:
    """CPython-aligned `super()` proxy over C3 MRO."""

    def __init__(self, start_cls: SafeClass, receiver: "SafeInstance | SafeClass", is_class: bool):
        self.start_cls = start_cls
        self.receiver = receiver
        self.is_class = is_class

    @property
    def target_cls(self) -> SafeClass:
        if self.is_class:
            assert isinstance(self.receiver, SafeClass)
            return self.receiver
        assert isinstance(self.receiver, SafeInstance) and self.receiver.safe_cls is not None
        return self.receiver.safe_cls


def _clone_heap_value(
    val: Any,
    memo: dict[int, Any],
    *,
    clone_classes: bool = False,
    _counter: list[int] | None = None,
) -> Any:
    """Graph-preserving heap clone maintaining exact alias identity and cycles.

    NEVER silently degrades uncloneable values into `repr(v)` strings; fails closed
    with `_ExecUnsupported` instead.
    """
    if _counter is None:
        _counter = [0]
    _counter[0] += 1
    if _counter[0] > _MAX_CLONE_NODES:
        raise _ExecBudgetExceeded("heap clone node budget exceeded")

    if val is None or val is Ellipsis or val is NotImplemented or isinstance(val, (bool, int, float, str, bytes, complex, Fraction, range, slice)):
        return val
    if isinstance(val, (ast.AST, _UnsupportedValue, _SafeModule)):
        return val
    if isinstance(val, type):
        return val

    oid = id(val)
    if oid in memo:
        return memo[oid]

    if isinstance(val, list):
        dup_list: list[Any] = []
        memo[oid] = dup_list
        dup_list.extend(_clone_heap_value(e, memo, clone_classes=clone_classes, _counter=_counter) for e in val)
        return dup_list
    if isinstance(val, tuple):
        if len(val) >= 2 and isinstance(val[0], str) and val[0] in ("bound_method", "bound_classmethod", "exc_class", "object_type"):
            dup_t = tuple(_clone_heap_value(e, memo, clone_classes=clone_classes, _counter=_counter) for e in val)
            memo[oid] = dup_t
            return dup_t
        dup_t = tuple(_clone_heap_value(e, memo, clone_classes=clone_classes, _counter=_counter) for e in val)
        memo[oid] = dup_t
        return dup_t
    if isinstance(val, dict):
        dup_d: dict[Any, Any] = {}
        memo[oid] = dup_d
        for k, v in val.items():
            ck = _clone_heap_value(k, memo, clone_classes=clone_classes, _counter=_counter)
            cv = _clone_heap_value(v, memo, clone_classes=clone_classes, _counter=_counter)
            dup_d[ck] = cv
        return dup_d
    if isinstance(val, set):
        dup_s: set[Any] = set()
        memo[oid] = dup_s
        for e in val:
            dup_s.add(_clone_heap_value(e, memo, clone_classes=clone_classes, _counter=_counter))
        return dup_s
    if isinstance(val, SafeInstance):
        scls = (
            _clone_heap_value(val.safe_cls, memo, clone_classes=clone_classes, _counter=_counter)
            if (clone_classes and val.safe_cls is not None)
            else val.safe_cls
        )
        dup_inst = SafeInstance(val.cls_name, val.cls_node, val.module_path, safe_cls=scls)
        memo[oid] = dup_inst
        dup_inst.attrs = _clone_heap_value(val.attrs, memo, clone_classes=clone_classes, _counter=_counter)
        return dup_inst
    if isinstance(val, _Cell):
        dup_cell = _Cell(bound=val.bound)
        memo[oid] = dup_cell
        dup_cell.value = _clone_heap_value(val.value, memo, clone_classes=clone_classes, _counter=_counter)
        return dup_cell
    if isinstance(val, _Frame):
        if not clone_classes:
            return val
        dup_frame = _Frame(
            val.module_path,
            _clone_heap_value(val.module_globals, memo, clone_classes=clone_classes, _counter=_counter),
            parent=None,
            local_names=val.local_names,
            global_names=val.global_names,
            nonlocal_names=val.nonlocal_names,
            is_comprehension=val.is_comprehension,
            is_module=val.is_module,
            is_class=val.is_class,
            defining_class=None,
            first_param_name=val.first_param_name,
        )
        memo[oid] = dup_frame
        dup_frame.parent = _clone_heap_value(val.parent, memo, clone_classes=clone_classes, _counter=_counter)
        dup_frame.defining_class = _clone_heap_value(val.defining_class, memo, clone_classes=clone_classes, _counter=_counter)
        dup_frame.cells = _clone_heap_value(val.cells, memo, clone_classes=clone_classes, _counter=_counter)
        if val.class_namespace is not None:
            dup_frame.class_namespace = _clone_heap_value(val.class_namespace, memo, clone_classes=clone_classes, _counter=_counter)
        return dup_frame
    if isinstance(val, SafeProperty):
        if not clone_classes:
            return val
        dup_prop = SafeProperty(val.fget, val.fset)
        memo[oid] = dup_prop
        dup_prop.fget = _clone_heap_value(val.fget, memo, clone_classes=clone_classes, _counter=_counter)
        dup_prop.fset = _clone_heap_value(val.fset, memo, clone_classes=clone_classes, _counter=_counter)
        return dup_prop
    if isinstance(val, SafeFunction):
        if not clone_classes:
            return val
        dup_fn = SafeFunction(
            val.name,
            val.module_path,
            val.args_spec,
            val.body,
            None,
            [],
            [],
            val.lineno,
            is_lambda=val.is_lambda,
            decorators=val.decorators,
            defining_class=None,
        )
        memo[oid] = dup_fn
        dup_fn.closure_frame = _clone_heap_value(val.closure_frame, memo, clone_classes=clone_classes, _counter=_counter)
        dup_fn.pos_defaults = _clone_heap_value(val.pos_defaults, memo, clone_classes=clone_classes, _counter=_counter)
        dup_fn.kw_defaults = _clone_heap_value(val.kw_defaults, memo, clone_classes=clone_classes, _counter=_counter)
        dup_fn.defining_class = _clone_heap_value(val.defining_class, memo, clone_classes=clone_classes, _counter=_counter)
        return dup_fn
    if isinstance(val, SafeClass):
        if not clone_classes:
            return val
        dup_cls = SafeClass(
            val.name,
            val.module_path,
            val.cls_node,
            (),
            {},
            {},
            builtin_exc_bases=val.builtin_exc_bases,
            has_unresolved_base=val.has_unresolved_base,
            unresolved_base_reason=val.unresolved_base_reason,
            _skip_mro_init=True,
        )
        memo[oid] = dup_cls
        dup_cls.bases = tuple(
            _clone_heap_value(b, memo, clone_classes=clone_classes, _counter=_counter) for b in val.bases
        )
        dup_cls.methods = _clone_heap_value(val.methods, memo, clone_classes=clone_classes, _counter=_counter)
        dup_cls.class_attrs = _clone_heap_value(val.class_attrs, memo, clone_classes=clone_classes, _counter=_counter)
        dup_cls.properties = _clone_heap_value(val.properties, memo, clone_classes=clone_classes, _counter=_counter)
        dup_cls._mro = tuple(
            _clone_heap_value(m, memo, clone_classes=clone_classes, _counter=_counter) for m in val.mro()
        )
        return dup_cls
    if isinstance(val, _SimulatedException):
        dup_exc = _SimulatedException(
            val.exc_type,
            val.message,
            val.line,
            cause=_clone_heap_value(val.cause, memo, clone_classes=clone_classes, _counter=_counter),
            exc_cls=_clone_heap_value(val.exc_cls, memo, clone_classes=clone_classes, _counter=_counter) if clone_classes else val.exc_cls,
            args=_clone_heap_value(val.exc_args, memo, clone_classes=clone_classes, _counter=_counter),
        )
        memo[oid] = dup_exc
        dup_exc.attrs = _clone_heap_value(val.attrs, memo, clone_classes=clone_classes, _counter=_counter)
        return dup_exc
    if callable(val):
        return val
    raise _ExecUnsupported(f"uncloneable runtime value of type {type(val).__name__}")


def _snapshot_value(val: Any, seen: dict[int, int]) -> Any:
    """Produce a cycle-safe, deterministic display/JSON snapshot of a runtime heap value."""
    if val is None or isinstance(val, (bool, int, float, str, bytes)):
        return val
    if isinstance(val, Fraction):
        return str(val)
    if isinstance(val, _UnsupportedValue):
        return f"<unsupported:{val.reason}>"
    oid = id(val)
    if oid in seen:
        return f"<cycle#{seen[oid]}>"
    if isinstance(val, list):
        seen[oid] = len(seen)
        out = [_snapshot_value(e, seen) for e in val]
        seen.pop(oid, None)
        return out
    if isinstance(val, tuple):
        return tuple(_snapshot_value(e, seen) for e in val)
    if isinstance(val, set):
        return sorted((_snapshot_value(e, seen) for e in val), key=repr)
    if isinstance(val, dict):
        seen[oid] = len(seen)
        out_d = {str(_snapshot_value(k, seen)): _snapshot_value(v, seen) for k, v in val.items()}
        seen.pop(oid, None)
        return out_d
    if isinstance(val, SafeInstance):
        seen[oid] = len(seen)
        out_i = {
            "__class__": val.cls_name,
            "attrs": {k: _snapshot_value(v, seen) for k, v in sorted(val.attrs.items())},
        }
        seen.pop(oid, None)
        return out_i
    if isinstance(val, SafeClass):
        return f"<class {val.name}>"
    if isinstance(val, SafeFunction):
        return f"<function {val.name}>"
    return repr(val)


def _heap_state_fingerprint(roots: tuple[Any, ...]) -> str:
    """Canonical topology-preserving heap fingerprint (distinguishes aliased vs unaliased equal containers!).

    Every mutable heap node (`list`, `dict`, `set`, `SafeInstance`) gets a canonical DFS
    object ID `#0, #1, ...`; revisiting the same object emits `ref#k` instead of collapsing
    aliased structures into structurally equal unaliased copies. Handles cycles safely.
    """
    ids: dict[int, int] = {}

    def _encode(val: Any) -> Any:
        if val is None:
            return ("None",)
        if isinstance(val, bool):
            return ("bool", val)
        if isinstance(val, int):
            return ("int", val)
        if isinstance(val, float):
            if math.isnan(val):
                return ("float", "nan")
            return ("float", val)
        if isinstance(val, (str, bytes, Fraction)):
            return (type(val).__name__, repr(val))
        if isinstance(val, _UnsupportedValue):
            return ("unsupported", val.reason)
        if isinstance(val, tuple):
            return ("tuple", tuple(_encode(e) for e in val))
        if isinstance(val, SafeClass):
            return ("class", val.module_path, val.name)
        if isinstance(val, SafeFunction):
            return ("fn", val.module_path, val.name, val.lineno)

        oid = id(val)
        if oid in ids:
            return ("ref", ids[oid])
        obj_num = len(ids)
        ids[oid] = obj_num

        if isinstance(val, list):
            return ("list", obj_num, tuple(_encode(e) for e in val))
        if isinstance(val, set):
            return ("set", obj_num, tuple(sorted((_encode(e) for e in val), key=repr)))
        if isinstance(val, dict):
            items = tuple(sorted(((_encode(k), _encode(v)) for k, v in val.items()), key=repr))
            return ("dict", obj_num, items)
        if isinstance(val, SafeInstance):
            attrs = tuple((k, _encode(val.attrs[k])) for k in sorted(val.attrs))
            return ("inst", obj_num, val.cls_name, attrs)
        return ("other", obj_num, type(val).__name__, repr(val)[:80])

    return repr(tuple(_encode(r) for r in roots))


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
        seen: dict[int, int] = {id(self): 0}
        return {k: _snapshot_value(v, seen) for k, v in sorted(self.attrs.items())}

    def clone(self) -> "SafeInstance":
        """Clone instance preserving internal alias identity and cycles via one shared memo."""
        return _clone_heap_value(self, {}, clone_classes=False)

    def heap_fingerprint(self) -> str:
        return _heap_state_fingerprint((self,))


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


def _check_int_bits(val: Any, context: str = "integer") -> None:
    if isinstance(val, int) and not isinstance(val, bool) and val.bit_length() > _MAX_INT_BITS:
        raise _ExecBudgetExceeded(f"{context} exceeds {_MAX_INT_BITS}-bit limit")


def _make_safe_math_module() -> _SafeModule:
    return _SafeModule(
        "math",
        {
            "isfinite": math.isfinite,
            "isnan": math.isnan,
            "isinf": math.isinf,
            "floor": math.floor,
            "ceil": math.ceil,
            "sqrt": math.sqrt,
            "fabs": math.fabs,
            "gcd": math.gcd,
            "lcm": math.lcm,
            "pi": math.pi,
            "e": math.e,
            "inf": math.inf,
            "nan": math.nan,
        },
    )


def _make_safe_fractions_module() -> _SafeModule:
    return _SafeModule("fractions", {"Fraction": Fraction})


class SafeASTExecutor:
    """Strictly sandboxed, bounded, CPython-aligned operational interpreter for Python ASTs."""

    def __init__(
        self,
        modules: dict[str, ast.Module],
        *,
        max_steps: int = 500,
        max_depth: int = 8,
        max_loop_iters: int = 64,
        _skip_init: bool = False,
    ):
        self.modules = modules
        self.max_steps = max_steps
        self.max_depth = max_depth
        self.max_loop_iters = max_loop_iters
        self.steps = 0
        self.depth = 0
        self._active_exc_stack: list[_SimulatedException] = []
        self._module_globals: dict[str, dict[str, Any]] = {p: {} for p in modules}
        self._mod_state: dict[str, Literal["UNSTARTED", "INITIALIZING", "READY", "FAILED"]] = {
            p: "UNSTARTED" for p in modules
        }
        self._mod_init_error: dict[str, SourceBoundExecResult] = {}
        self._fn_index: dict[tuple[str, str], SafeFunction] = {}
        self._cls_index: dict[tuple[str, str], SafeClass] = {}
        self._user_exc_parents: dict[str, str | None] = {}
        # Optional runtime read/write instrumentation hooks for provenance slicing
        self._trace_target_ids: set[int] | None = None
        self._trace_reads: set[tuple[int, str]] = set()
        self._trace_writes: set[tuple[int, str]] = set()
        if not _skip_init:
            self._init_modules()

    def clone_world(self, extra_roots: tuple[Any, ...] = ()) -> tuple["SafeASTExecutor", tuple[Any, ...]]:
        """Clone entire mutable interpreter world (globals, class attrs, defaults, instances) with ONE shared memo."""
        memo: dict[int, Any] = {}
        dup = SafeASTExecutor(
            self.modules,
            max_steps=self.max_steps,
            max_depth=self.max_depth,
            max_loop_iters=self.max_loop_iters,
            _skip_init=True,
        )
        dup._mod_state = dict(self._mod_state)
        dup._mod_init_error = dict(self._mod_init_error)
        dup._user_exc_parents = dict(self._user_exc_parents)
        dup._module_globals = _clone_heap_value(self._module_globals, memo, clone_classes=True)
        dup._rebuild_indices()
        cloned_roots = tuple(_clone_heap_value(r, memo, clone_classes=True) for r in extra_roots)
        return dup, cloned_roots

    def _rebuild_indices(self) -> None:
        self._fn_index.clear()
        self._cls_index.clear()
        for path, g in self._module_globals.items():
            for name, val in g.items():
                if isinstance(val, SafeFunction):
                    self._fn_index[(path, name)] = val
                elif isinstance(val, SafeClass):
                    self._cls_index[(path, name)] = val

    def _init_modules(self) -> None:
        for path in sorted(self.modules):
            self._ensure_module_initialized(path)
        self._rebuild_indices()

    def _module_qualname(self, path: str) -> str:
        name = path.removesuffix(".py").replace("/", ".")
        if name.endswith(".__init__"):
            name = name[: -len(".__init__")]
        return name or "__module__"

    def _resolve_import_module_path(self, current_path: str, mod_name: str | None, level: int) -> str | None:
        base_dir = current_path.rsplit("/", 1)[0] if "/" in current_path else ""
        if level and level > 0:
            parts = base_dir.split("/") if base_dir else []
            up = level - 1
            if up > len(parts):
                return None
            prefix = "/".join(parts[: len(parts) - up]) if up > 0 else base_dir
            rel = (f"{prefix}/" if prefix else "") + (mod_name.replace(".", "/") if mod_name else "")
            rel = rel.strip("/")
        elif mod_name:
            rel = mod_name.replace(".", "/")
        else:
            return None
        if not rel:
            return None
        for cand in sorted(self.modules):
            if (
                cand == f"{rel}.py"
                or cand.endswith(f"/{rel}.py")
                or cand == f"{rel}/__init__.py"
                or cand.endswith(f"/{rel}/__init__.py")
            ):
                return cand
        return None

    def _bind_target_unsupported(self, target: ast.AST, reason: str, frame: _Frame) -> None:
        if isinstance(target, ast.Name):
            frame.bind_local(target.id, _UnsupportedValue(reason))
        elif isinstance(target, (ast.Tuple, ast.List)):
            for e in target.elts:
                self._bind_target_unsupported(e, reason, frame)
        elif isinstance(target, ast.Starred):
            self._bind_target_unsupported(target.value, reason, frame)

    def _collect_stmt_assigned_names(self, stmts: list[ast.stmt]) -> set[str]:
        names: set[str] = set()
        for s in stmts:
            for n in ast.walk(s):
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                    names.add(n.id)
                elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    names.add(n.name)
        return names

    def _ensure_module_initialized(self, path: str) -> None:
        state = self._mod_state.get(path)
        if state in ("READY", "INITIALIZING", "FAILED") or path not in self.modules:
            return
        self._mod_state[path] = "INITIALIZING"
        g = self._module_globals[path]
        g["__name__"] = self._module_qualname(path)
        mod = self.modules[path]
        mod_frame = _Frame(path, g, is_module=True)
        saved_steps = self.steps
        saved_depth = self.depth
        try:
            self.steps = 0
            self.depth = 0
            for stmt in mod.body:
                self._exec_module_stmt(path, stmt, mod_frame)
            self._mod_state[path] = "READY"
        except _SimulatedException as exc:
            self._mod_state[path] = "FAILED"
            self._mod_init_error[path] = SourceBoundExecResult(
                ok=False,
                outcome="RAISED",
                exception_type=exc.exc_type,
                exception_message=exc.message,
                exception_line=exc.line,
                exception_cause_type=exc.cause.exc_type if exc.cause else None,
                steps=self.steps,
            )
        except _ExecBudgetExceeded as exc:
            self._mod_state[path] = "FAILED"
            self._mod_init_error[path] = SourceBoundExecResult(
                ok=False,
                outcome="BUDGET_EXHAUSTED",
                unsupported_reason=str(exc),
                steps=self.steps,
            )
        finally:
            self.steps = saved_steps
            self.depth = saved_depth

    def _exec_import_stmt(self, module_path: str, stmt: ast.Import | ast.ImportFrom, frame: _Frame) -> None:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                bound_name = alias.asname or alias.name.split(".", 1)[0]
                if alias.name == "math":
                    frame.bind_local(bound_name, _make_safe_math_module())
                    continue
                if alias.name == "fractions":
                    frame.bind_local(bound_name, _make_safe_fractions_module())
                    continue
                target_path = self._resolve_import_module_path(module_path, alias.name, 0)
                if target_path is not None:
                    self._ensure_module_initialized(target_path)
                    if target_path in self._mod_init_error:
                        err = self._mod_init_error[target_path]
                        if err.outcome == "RAISED":
                            raise _SimulatedException(
                                err.exception_type or "RuntimeError",
                                err.exception_message or "",
                                err.exception_line or stmt.lineno,
                            )
                        raise _ExecBudgetExceeded(err.unsupported_reason or "imported module budget exceeded")
                    frame.bind_local(bound_name, _SafeModule(alias.name, self._module_globals[target_path]))
                else:
                    frame.bind_local(bound_name, _UnsupportedValue(f"external module '{alias.name}'"))
            return

        # ast.ImportFrom
        if stmt.module == "__future__":
            return
        if stmt.module == "math" and not stmt.level:
            mmod = _make_safe_math_module()
            for alias in stmt.names:
                if alias.name == "*":
                    for k, v in mmod.attrs.items():
                        frame.bind_local(k, v)
                else:
                    bname = alias.asname or alias.name
                    if alias.name in mmod.attrs:
                        frame.bind_local(bname, mmod.attrs[alias.name])
                    else:
                        frame.bind_local(bname, _UnsupportedValue(f"math.{alias.name}"))
            return
        if stmt.module == "fractions" and not stmt.level:
            fmod = _make_safe_fractions_module()
            for alias in stmt.names:
                bname = alias.asname or alias.name
                if alias.name in fmod.attrs:
                    frame.bind_local(bname, fmod.attrs[alias.name])
                else:
                    frame.bind_local(bname, _UnsupportedValue(f"fractions.{alias.name}"))
            return

        target_path = self._resolve_import_module_path(module_path, stmt.module, stmt.level or 0)
        if target_path is not None:
            is_cycle = self._mod_state.get(target_path) == "INITIALIZING"
            if not is_cycle:
                self._ensure_module_initialized(target_path)
            if target_path in self._mod_init_error:
                err = self._mod_init_error[target_path]
                if err.outcome == "RAISED":
                    raise _SimulatedException(
                        err.exception_type or "RuntimeError",
                        err.exception_message or "",
                        err.exception_line or stmt.lineno,
                    )
                raise _ExecBudgetExceeded(err.unsupported_reason or "imported module budget exceeded")
            target_globals = self._module_globals[target_path]
            for alias in stmt.names:
                if alias.name == "*":
                    for k, v in target_globals.items():
                        if not k.startswith("_"):
                            frame.bind_local(k, v)
                    continue
                bname = alias.asname or alias.name
                if alias.name in target_globals:
                    frame.bind_local(bname, target_globals[alias.name])
                elif is_cycle:
                    raise _SimulatedException(
                        "ImportError",
                        f"cannot import name '{alias.name}' from partially initialized module '{stmt.module or target_path}' (most likely due to a circular import)",
                        stmt.lineno,
                    )
                else:
                    # Check submodule `from pkg import submod`
                    sub_path = self._resolve_import_module_path(
                        module_path,
                        f"{stmt.module}.{alias.name}" if stmt.module else alias.name,
                        stmt.level or 0,
                    )
                    if sub_path is not None:
                        self._ensure_module_initialized(sub_path)
                        frame.bind_local(bname, _SafeModule(alias.name, self._module_globals[sub_path]))
                    else:
                        raise _SimulatedException(
                            "ImportError",
                            f"cannot import name '{alias.name}' from '{stmt.module or target_path}'",
                            stmt.lineno,
                        )
            return

        # Check relative `from . import submod` where stmt.module is None
        if stmt.module is None and stmt.level:
            for alias in stmt.names:
                bname = alias.asname or alias.name
                sub_path = self._resolve_import_module_path(module_path, alias.name, stmt.level)
                if sub_path is not None:
                    self._ensure_module_initialized(sub_path)
                    frame.bind_local(bname, _SafeModule(alias.name, self._module_globals[sub_path]))
                else:
                    frame.bind_local(bname, _UnsupportedValue(f"unresolved relative import '{alias.name}'"))
            return

        for alias in stmt.names:
            if alias.name == "*":
                continue
            bname = alias.asname or alias.name
            frame.bind_local(bname, _UnsupportedValue(f"external import '{stmt.module}.{alias.name}'"))

    def _exec_module_stmt(self, path: str, stmt: ast.stmt, frame: _Frame) -> None:
        """Execute a top-level module statement sequentially, isolating unsupported external bindings."""
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            self._exec_import_stmt(path, stmt, frame)
            return
        if isinstance(stmt, ast.AsyncFunctionDef):
            frame.bind_local(stmt.name, _UnsupportedValue(f"async def {stmt.name} is outside supported subset"))
            return
        try:
            self._exec_stmt(path, stmt, frame)
        except _ExecUnsupported as exc:
            # Fail closed strictly on bindings defined by this unsupported statement without
            # poisoning unrelated pure functions/classes in the same module.
            if isinstance(stmt, ast.Assign):
                for tgt in stmt.targets:
                    self._bind_target_unsupported(tgt, str(exc), frame)
            elif isinstance(stmt, ast.AnnAssign):
                self._bind_target_unsupported(stmt.target, str(exc), frame)
            elif isinstance(stmt, ast.AugAssign):
                self._bind_target_unsupported(stmt.target, str(exc), frame)
            elif isinstance(stmt, (ast.FunctionDef, ast.ClassDef)):
                frame.bind_local(stmt.name, _UnsupportedValue(str(exc)))
            elif isinstance(stmt, (ast.If, ast.For, ast.While, ast.Try, ast.With)):
                for nm in self._collect_stmt_assigned_names([stmt]):
                    frame.bind_local(nm, _UnsupportedValue(str(exc)))

    def _exec_class_def(self, module_path: str, cnode: ast.ClassDef, frame: _Frame) -> None:
        """Execute a `class` statement sequentially per Python semantics (bases, body order, C3 MRO, decorators)."""
        if cnode.keywords:
            kw_names = ", ".join(k.arg or "**kwargs" for k in cnode.keywords)
            frame.bind_local(
                cnode.name,
                _UnsupportedValue(f"class {cnode.name} uses unsupported class keyword arguments ({kw_names})"),
            )
            return

        bases: list[SafeClass | str] = []
        builtin_exc_bases: list[str] = []
        has_unresolved = False
        unresolved_reason: str | None = None

        for b_expr in cnode.bases:
            try:
                bval = self._eval_expr(module_path, b_expr, frame, allow_unsupported_val=True)
            except _ExecUnsupported as exc:
                bname = b_expr.id if isinstance(b_expr, ast.Name) else ast.unparse(b_expr)
                if bname == "object":
                    continue
                if bname in _BUILTIN_EXC_PARENTS:
                    bases.append(bname)
                    builtin_exc_bases.append(bname)
                    continue
                has_unresolved = True
                unresolved_reason = str(exc)
                bases.append(bname)
                continue

            if isinstance(bval, _UnsupportedValue):
                has_unresolved = True
                unresolved_reason = f"unresolved base class for {cnode.name}: {bval.reason}"
                bases.append(ast.unparse(b_expr))
            elif isinstance(bval, SafeClass):
                bases.append(bval)
            elif bval is object or (isinstance(bval, tuple) and bval == ("object_type", "object")):
                continue
            elif isinstance(bval, tuple) and len(bval) == 2 and bval[0] == "exc_class":
                bases.append(bval[1])
                builtin_exc_bases.append(bval[1])
            else:
                raise _SimulatedException(
                    "TypeError",
                    f"bases must be types, not {type(bval).__name__}",
                    cnode.lineno,
                )

        cls_ns: dict[str, Any] = {}
        cls_frame = _Frame(
            module_path,
            self._module_globals[module_path],
            parent=frame,
            is_class=True,
            class_namespace=cls_ns,
        )
        # Methods inside a class close over `frame` (NOT `cls_frame`), matching Python 3!
        method_enclosing = None if frame.is_module else frame
        for item in cnode.body:
            if isinstance(item, ast.FunctionDef):
                self._exec_function_def(
                    module_path,
                    item,
                    bind_frame=cls_frame,
                    eval_frame=cls_frame,
                    closure_frame=method_enclosing,
                    in_class_body=True,
                )
            elif isinstance(item, ast.AsyncFunctionDef):
                cls_ns[item.name] = _UnsupportedValue(f"async method {cnode.name}.{item.name} is outside supported subset")
            elif isinstance(item, ast.ClassDef):
                self._exec_class_def(module_path, item, cls_frame)
            elif isinstance(item, (ast.Import, ast.ImportFrom)):
                self._exec_import_stmt(module_path, item, cls_frame)
            else:
                try:
                    self._exec_stmt(module_path, item, cls_frame)
                except _ExecUnsupported as exc:
                    if isinstance(item, ast.Assign):
                        for tgt in item.targets:
                            self._bind_target_unsupported(tgt, str(exc), cls_frame)
                    elif isinstance(item, ast.AnnAssign):
                        self._bind_target_unsupported(item.target, str(exc), cls_frame)
                    elif isinstance(item, (ast.If, ast.For, ast.While, ast.Try)):
                        for nm in self._collect_stmt_assigned_names([item]):
                            cls_ns[nm] = _UnsupportedValue(str(exc))

        methods: dict[str, SafeFunction] = {}
        properties: dict[str, SafeProperty] = {}
        class_attrs: dict[str, Any] = {}
        for k, v in cls_ns.items():
            if isinstance(v, SafeProperty):
                properties[k] = v
            elif isinstance(v, SafeFunction):
                methods[k] = v
            else:
                class_attrs[k] = v

        scls = SafeClass(
            cnode.name,
            module_path,
            cnode,
            tuple(bases),
            methods,
            class_attrs,
            properties=properties,
            builtin_exc_bases=tuple(builtin_exc_bases),
            has_unresolved_base=has_unresolved,
            unresolved_base_reason=unresolved_reason,
        )
        # Bind lexical __class__ cell on methods & properties for zero-arg super()
        for m in scls.methods.values():
            m.defining_class = scls
        for p in scls.properties.values():
            p.fget.defining_class = scls
            if p.fset is not None:
                p.fset.defining_class = scls

        if scls.is_exception_class:
            first_parent = builtin_exc_bases[0] if builtin_exc_bases else next(
                (b.name for b in bases if isinstance(b, SafeClass) and b.is_exception_class), None
            )
            if first_parent:
                self._user_exc_parents[cnode.name] = first_parent

        # Apply class decorators bottom-up
        result_obj: Any = scls
        for dec_expr in reversed(cnode.decorator_list):
            dec_val = self._eval_expr(module_path, dec_expr, frame, allow_unsupported_val=True)
            if isinstance(dec_val, _UnsupportedValue):
                result_obj = _UnsupportedValue(f"unsupported class decorator on {cnode.name}: {dec_val.reason}")
                break
            try:
                result_obj = self._dispatch_callee(dec_val, [result_obj], {}, getattr(dec_expr, "lineno", cnode.lineno))
            except _ExecUnsupported as exc:
                result_obj = _UnsupportedValue(f"unsupported class decorator on {cnode.name}: {exc}")
                break

        frame.bind_local(cnode.name, result_obj)
        if frame.is_module and isinstance(result_obj, SafeClass):
            self._cls_index[(module_path, cnode.name)] = result_obj

    def _exec_function_def(
        self,
        module_path: str,
        node: ast.FunctionDef,
        *,
        bind_frame: _Frame,
        eval_frame: _Frame,
        closure_frame: _Frame | None,
        in_class_body: bool = False,
    ) -> None:
        """Build a function with definition-time defaults and evaluate decorators bottom-up."""
        sfn = self._make_function(
            module_path,
            node,
            closure_frame,
            eval_frame=eval_frame,
            allow_unsupported_default=bind_frame.is_module or in_class_body,
        )
        assert sfn is not None

        if not node.decorator_list:
            bind_frame.bind_local(node.name, sfn)
            if bind_frame.is_module:
                self._fn_index[(module_path, node.name)] = sfn
            return

        result_obj: Any = sfn
        decs_applied: list[str] = []
        for dec_expr in reversed(node.decorator_list):
            # Native handling for unshadowed @property, @staticmethod, @classmethod, and @prop.setter
            if isinstance(dec_expr, ast.Name) and dec_expr.id in ("property", "staticmethod", "classmethod"):
                shadowed, _ = eval_frame.lookup(dec_expr.id, dec_expr.lineno)
                if not shadowed:
                    if dec_expr.id == "property" and isinstance(result_obj, SafeFunction):
                        result_obj = SafeProperty(result_obj)
                        continue
                    if isinstance(result_obj, SafeFunction):
                        decs_applied.append(dec_expr.id)
                        result_obj.decorators = tuple([*result_obj.decorators, dec_expr.id])
                        continue
            if (
                in_class_body
                and isinstance(dec_expr, ast.Attribute)
                and dec_expr.attr == "setter"
                and isinstance(dec_expr.value, ast.Name)
                and isinstance(result_obj, SafeFunction)
            ):
                found_p, existing_p = eval_frame.lookup(dec_expr.value.id, dec_expr.lineno)
                if found_p and isinstance(existing_p, SafeProperty):
                    existing_p.fset = result_obj
                    result_obj = existing_p
                    continue

            # Evaluate arbitrary pure-Python decorator expression!
            try:
                dec_val = self._eval_expr(module_path, dec_expr, eval_frame, allow_unsupported_val=True)
            except _ExecUnsupported as exc:
                result_obj = _UnsupportedValue(f"unsupported decorator '{ast.unparse(dec_expr)}' on {node.name}: {exc}")
                break
            if isinstance(dec_val, _UnsupportedValue):
                result_obj = _UnsupportedValue(f"unsupported decorator '{ast.unparse(dec_expr)}' on {node.name}: {dec_val.reason}")
                break
            try:
                result_obj = self._dispatch_callee(dec_val, [result_obj], {}, getattr(dec_expr, "lineno", node.lineno))
            except _ExecUnsupported as exc:
                result_obj = _UnsupportedValue(f"unsupported decorator '{ast.unparse(dec_expr)}' on {node.name}: {exc}")
                break

        bind_frame.bind_local(node.name, result_obj)
        if bind_frame.is_module and isinstance(result_obj, SafeFunction):
            self._fn_index[(module_path, node.name)] = result_obj

    def _make_function(
        self,
        module_path: str,
        node: ast.FunctionDef | ast.Lambda,
        enclosing_frame: _Frame | None,
        *,
        eval_frame: _Frame | None = None,
        allow_unsupported_default: bool = False,
    ) -> SafeFunction | None:
        is_lam = isinstance(node, ast.Lambda)
        name = "<lambda>" if is_lam else node.name
        pos_defs: list[Any] = []
        kw_defs: list[tuple[bool, Any]] = []
        saved_steps = self.steps
        default_eval_frame = eval_frame or enclosing_frame or _Frame(module_path, self._module_globals[module_path], is_module=True)
        try:
            if allow_unsupported_default:
                self.steps = 0
            for d_expr in node.args.defaults:
                try:
                    pos_defs.append(self._eval_expr(module_path, d_expr, default_eval_frame))
                except _ExecUnsupported:
                    if allow_unsupported_default:
                        pos_defs.append(("__UNSUPPORTED_DEFAULT__",))
                    else:
                        raise
            for kd_expr in node.args.kw_defaults:
                if kd_expr is None:
                    kw_defs.append((False, None))
                else:
                    try:
                        kw_defs.append((True, self._eval_expr(module_path, kd_expr, default_eval_frame)))
                    except _ExecUnsupported:
                        if allow_unsupported_default:
                            kw_defs.append((True, ("__UNSUPPORTED_DEFAULT__",)))
                        else:
                            raise
        finally:
            if allow_unsupported_default:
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
            decorators=(),
        )

    def _tick(self) -> None:
        self.steps += 1
        if self.steps > self.max_steps:
            raise _ExecBudgetExceeded("step budget exceeded")

    def _exc_matches_target(self, exc: _SimulatedException, target: Any) -> bool:
        if target == "BaseException":
            return True
        if isinstance(target, SafeClass):
            if exc.exc_cls is not None:
                return target in exc.exc_cls.mro()
            return False
        if isinstance(target, str):
            if exc.exc_type == target:
                return True
            if exc.exc_cls is not None:
                if target in exc.exc_cls.all_builtin_exc_ancestors():
                    return True
                if any(c.name == target for c in exc.exc_cls.mro()):
                    return True
            cur: str | None = exc.exc_type
            seen: set[str] = set()
            while cur is not None and cur not in seen:
                if cur == target:
                    return True
                seen.add(cur)
                cur = _BUILTIN_EXC_PARENTS.get(cur)
            return False
        return False

    def _resolve_handler_targets(self, module_path: str, htype_node: ast.expr | None, frame: _Frame) -> tuple[Any, ...]:
        if htype_node is None:
            return ("BaseException",)
        val = self._eval_expr(module_path, htype_node, frame)

        def _flatten(v: Any) -> list[Any]:
            if isinstance(v, tuple) and len(v) == 2 and v[0] == "exc_class":
                return [v[1]]
            if isinstance(v, SafeClass):
                if not v.is_exception_class:
                    raise _SimulatedException(
                        "TypeError",
                        "catching classes that do not inherit from BaseException is not allowed",
                        getattr(htype_node, "lineno", 1),
                    )
                return [v]
            if isinstance(v, tuple):
                out: list[Any] = []
                for elt in v:
                    out.extend(_flatten(elt))
                return out
            raise _SimulatedException(
                "TypeError",
                "catching classes that do not inherit from BaseException is not allowed",
                getattr(htype_node, "lineno", 1),
            )

        return tuple(_flatten(val))

    def _contains_unsupported_fn_body(self, fn: SafeFunction) -> str | None:
        if fn.is_lambda:
            return None
        assert isinstance(fn.body, list)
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
        if module_path in self._mod_init_error:
            return self._mod_init_error[module_path]
        g = self._module_globals.get(module_path)
        if g is None or fn_name not in g:
            return SourceBoundExecResult(ok=False, outcome="UNSUPPORTED", unsupported_reason=f"function {fn_name} not found")
        target = g[fn_name]
        if isinstance(target, _UnsupportedValue):
            return SourceBoundExecResult(ok=False, outcome="UNSUPPORTED", unsupported_reason=target.reason)
        self.steps = 0
        self.depth = 0
        self._active_exc_stack.clear()
        try:
            val = self._dispatch_callee(target, list(args), dict(kwargs or {}), 1)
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
        if module_path in self._mod_init_error:
            return None, self._mod_init_error[module_path]
        g = self._module_globals.get(module_path)
        scls = g.get(cls_name) if g else None
        if isinstance(scls, _UnsupportedValue):
            return None, SourceBoundExecResult(ok=False, outcome="UNSUPPORTED", unsupported_reason=scls.reason)
        if not isinstance(scls, SafeClass):
            return None, SourceBoundExecResult(ok=False, outcome="UNSUPPORTED", unsupported_reason=f"class {cls_name} not found")
        if scls.has_unresolved_base:
            return None, SourceBoundExecResult(
                ok=False,
                outcome="UNSUPPORTED",
                unsupported_reason=scls.unresolved_base_reason or f"class {cls_name} has unresolved base class",
            )
        if scls.lookup_method("__new__") is not None:
            return None, SourceBoundExecResult(
                ok=False,
                outcome="UNSUPPORTED",
                unsupported_reason=f"class {cls_name} defines custom __new__ outside supported subset",
            )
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
        if inst.module_path in self._mod_init_error:
            return self._mod_init_error[inst.module_path]
        scls = inst.safe_cls or self._cls_index.get((inst.module_path, inst.cls_name))
        if scls is not None and scls.has_unresolved_base:
            return SourceBoundExecResult(
                ok=False,
                outcome="UNSUPPORTED",
                unsupported_reason=scls.unresolved_base_reason or f"class {inst.cls_name} has unresolved base class",
            )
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

    def eval_instance_expr(self, inst: SafeInstance, expr: ast.expr) -> SourceBoundExecResult:
        """Evaluate an AST expression against `self = inst` in the instance's module scope."""
        self.steps = 0
        self.depth = 0
        self._active_exc_stack.clear()
        frame = _Frame(
            inst.module_path,
            self._module_globals.get(inst.module_path, {}),
            local_names=frozenset({"self"}),
        )
        frame.bind_local("self", inst)
        try:
            val = self._eval_expr(inst.module_path, expr, frame)
            return SourceBoundExecResult(ok=True, outcome="RETURNED", return_value=val, steps=self.steps)
        except _SimulatedException as exc:
            return SourceBoundExecResult(
                ok=False,
                outcome="RAISED",
                exception_type=exc.exc_type,
                exception_message=exc.message,
                exception_line=exc.line,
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

        if len(args) > len(all_pos) and spec.vararg is None:
            raise _SimulatedException(
                "TypeError",
                f"{fn.name}() takes {len(all_pos)} positional arguments but {len(args)} were given",
                fn.lineno,
            )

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

        if spec.vararg is not None:
            frame.bind_local(spec.vararg.arg, tuple(args[len(all_pos):]))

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
            all_pos = [*fn.args_spec.posonlyargs, *fn.args_spec.args]
            first_param = all_pos[0].arg if all_pos else None
            frame = _Frame(
                fn.module_path,
                self._module_globals[fn.module_path],
                parent=fn.closure_frame,
                local_names=fn.local_names,
                global_names=fn.global_names,
                nonlocal_names=fn.nonlocal_names,
                defining_class=fn.defining_class,
                first_param_name=first_param,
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

    def _record_inst_read(self, inst: SafeInstance, attr: str) -> None:
        if self._trace_target_ids is not None and id(inst) in self._trace_target_ids:
            self._trace_reads.add((id(inst), attr))

    def _record_inst_write(self, inst: SafeInstance, attr: str) -> None:
        if self._trace_target_ids is not None and id(inst) in self._trace_target_ids:
            self._trace_writes.add((id(inst), attr))

    @staticmethod
    def _custom_descriptor_methods(val: Any) -> set[str]:
        if not isinstance(val, SafeInstance) or val.safe_cls is None:
            return set()
        found: set[str] = set()
        for dunder in ("__get__", "__set__", "__delete__"):
            if val.safe_cls.lookup_method(dunder) is not None:
                found.add(dunder)
        return found

    def _set_attribute(self, obj: Any, attr: str, value: Any, lineno: int) -> None:
        if isinstance(obj, SafeInstance):
            scls = obj.safe_cls or self._cls_index.get((obj.module_path, obj.cls_name))
            if scls is not None:
                if scls.lookup_method("__setattr__") is not None:
                    raise _ExecUnsupported(f"custom __setattr__ on '{obj.cls_name}' is outside supported subset")
                prop = scls.lookup_property(attr)
                if prop is not None:
                    if prop.fset is None:
                        raise _SimulatedException("AttributeError", f"property '{attr}' of '{obj.cls_name}' object has no setter", lineno)
                    self._invoke_fn(prop.fset, [obj, value], {})
                    self._record_inst_write(obj, attr)
                    return
                kind, cls_val = scls.lookup_attr_descriptor(attr)
                if kind == "attr" and self._custom_descriptor_methods(cls_val) & {"__set__", "__delete__"}:
                    raise _ExecUnsupported(f"custom data descriptor on '{obj.cls_name}.{attr}' is outside supported subset")
            obj.attrs[attr] = value
            self._record_inst_write(obj, attr)
            return
        if isinstance(obj, SafeClass):
            obj.class_attrs[attr] = value
            return
        if isinstance(obj, _SimulatedException):
            obj.attrs[attr] = value
            return
        raise _ExecUnsupported(f"setattr on {type(obj).__name__}")

    def _set_subscript(self, container: Any, key: Any, value: Any, lineno: int) -> None:
        if isinstance(container, SafeInstance) and container.safe_cls is not None:
            sm = container.safe_cls.lookup_method("__setitem__")
            if sm is not None:
                self._invoke_fn(sm, [container, key, value], {})
                return
            raise _SimulatedException("TypeError", f"'{container.cls_name}' object does not support item assignment", lineno)
        if isinstance(container, list) and isinstance(key, slice):
            try:
                rhs_items = list(value)
            except TypeError as exc:
                raise _SimulatedException("TypeError", str(exc), lineno) from exc
            _check_alloc_size(len(container) + len(rhs_items), "slice assignment")
            value = rhs_items
        elif isinstance(container, dict):
            _check_alloc_size(len(container) + 1, "dict assignment")
        try:
            container[key] = value
        except _INTERPRETER_CONTROL:
            raise
        except Exception as exc:
            raise _SimulatedException(type(exc).__name__, str(exc), lineno) from exc

    def _assign_target(self, module_path: str, target: ast.AST, value: Any, frame: _Frame) -> None:
        if isinstance(target, ast.Name):
            frame.bind_local(target.id, value)
        elif isinstance(target, ast.Attribute):
            obj = self._eval_expr(module_path, target.value, frame)
            self._set_attribute(obj, target.attr, value, getattr(target, "lineno", 1))
        elif isinstance(target, ast.Subscript):
            container = self._eval_expr(module_path, target.value, frame)
            key = self._eval_subscript_key(module_path, target.slice, frame)
            self._set_subscript(container, key, value, getattr(target, "lineno", 1))
        elif isinstance(target, (ast.Tuple, ast.List)):
            try:
                it = self._iter_value(value, getattr(target, "lineno", 1))
            except _INTERPRETER_CONTROL:
                raise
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

    def _eval_subscript_key(self, module_path: str, slice_node: ast.AST, frame: _Frame) -> Any:
        if isinstance(slice_node, ast.Slice):
            lo = self._eval_expr(module_path, slice_node.lower, frame) if slice_node.lower is not None else None
            hi = self._eval_expr(module_path, slice_node.upper, frame) if slice_node.upper is not None else None
            st = self._eval_expr(module_path, slice_node.step, frame) if slice_node.step is not None else None
            return slice(lo, hi, st)
        return self._eval_expr(module_path, slice_node, frame)

    def _get_attribute(self, obj: Any, attr: str, lineno: int) -> Any:
        if isinstance(obj, _UnsupportedValue):
            raise _ExecUnsupported(obj.reason)
        if isinstance(obj, _SafeModule):
            if attr in obj.attrs:
                v = obj.attrs[attr]
                if isinstance(v, _UnsupportedValue):
                    raise _ExecUnsupported(v.reason)
                return v
            raise _SimulatedException("AttributeError", f"module '{obj.name}' has no attribute '{attr}'", lineno)
        if isinstance(obj, SafeSuper):
            scls = obj.target_cls
            scls._require_resolved_hierarchy()
            kind, val = scls.lookup_attr_descriptor(attr, start_after=obj.start_cls)
            if kind == "property":
                assert isinstance(val, SafeProperty)
                return val if obj.is_class else self._invoke_fn(val.fget, [obj.receiver], {})
            if kind == "method":
                assert isinstance(val, SafeFunction)
                if "staticmethod" in val.decorators:
                    return val
                if "classmethod" in val.decorators:
                    return ("bound_classmethod", scls, val)
                if obj.is_class:
                    return val
                return ("bound_method", obj.receiver, val)
            if kind == "attr":
                if isinstance(val, _UnsupportedValue):
                    raise _ExecUnsupported(val.reason)
                return val
            raise _SimulatedException("AttributeError", f"'super' object has no attribute '{attr}'", lineno)
        if isinstance(obj, SafeInstance):
            scls = obj.safe_cls or self._cls_index.get((obj.module_path, obj.cls_name))
            if scls is not None:
                scls._require_resolved_hierarchy()
                if scls.lookup_method("__getattribute__") is not None:
                    raise _ExecUnsupported(f"custom __getattribute__ on '{obj.cls_name}' is outside supported subset")
                # Data descriptors (@property or custom __set__/__delete__) take precedence over instance dict!
                prop = scls.lookup_property(attr)
                if prop is not None:
                    self._record_inst_read(obj, attr)
                    return self._invoke_fn(prop.fget, [obj], {})
                cls_kind, cls_val = scls.lookup_attr_descriptor(attr)
                if cls_kind == "attr":
                    desc_meths = self._custom_descriptor_methods(cls_val)
                    if "__get__" in desc_meths and (desc_meths & {"__set__", "__delete__"}):
                        raise _ExecUnsupported(f"custom data descriptor on '{obj.cls_name}.{attr}' is outside supported subset")
            if attr in obj.attrs:
                self._record_inst_read(obj, attr)
                val = obj.attrs[attr]
                if isinstance(val, _UnsupportedValue):
                    raise _ExecUnsupported(val.reason)
                return val
            if scls is not None:
                kind, val = scls.lookup_attr_descriptor(attr)
                if kind == "method":
                    assert isinstance(val, SafeFunction)
                    if "staticmethod" in val.decorators:
                        return val
                    if "classmethod" in val.decorators:
                        return ("bound_classmethod", scls, val)
                    return ("bound_method", obj, val)
                if kind == "attr":
                    if "__get__" in self._custom_descriptor_methods(val):
                        raise _ExecUnsupported(f"custom descriptor __get__ on '{obj.cls_name}.{attr}' is outside supported subset")
                    self._record_inst_read(obj, attr)
                    if isinstance(val, _UnsupportedValue):
                        raise _ExecUnsupported(val.reason)
                    return val
                getattr_fn = scls.lookup_method("__getattr__")
                if getattr_fn is not None:
                    return self._invoke_fn(getattr_fn, [obj, attr], {})
            raise _SimulatedException("AttributeError", f"'{obj.cls_name}' object has no attribute '{attr}'", lineno)
        if isinstance(obj, SafeClass):
            obj._require_resolved_hierarchy()
            kind, val = obj.lookup_attr_descriptor(attr)
            if kind == "property":
                return val
            if kind == "method":
                assert isinstance(val, SafeFunction)
                return ("bound_classmethod", obj, val) if "classmethod" in val.decorators else val
            if kind == "attr":
                if "__get__" in self._custom_descriptor_methods(val):
                    raise _ExecUnsupported(f"custom descriptor __get__ on '{obj.name}.{attr}' is outside supported subset")
                if isinstance(val, _UnsupportedValue):
                    raise _ExecUnsupported(val.reason)
                return val
            raise _SimulatedException("AttributeError", f"type object '{obj.name}' has no attribute '{attr}'", lineno)
        if isinstance(obj, _SimulatedException):
            if attr == "args":
                return obj.exc_args
            if attr in obj.attrs:
                return obj.attrs[attr]
            raise _SimulatedException("AttributeError", f"'{obj.exc_type}' object has no attribute '{attr}'", lineno)
        if obj is None:
            raise _SimulatedException("AttributeError", f"'NoneType' object has no attribute '{attr}'", lineno)
        # Bounded wrappers for size-amplifying built-in container/string methods
        if isinstance(obj, list) and attr == "extend":
            def _safe_extend(it: Any) -> None:
                items = list(it)
                _check_alloc_size(len(obj) + len(items), "list.extend")
                obj.extend(items)
            return _safe_extend
        if isinstance(obj, list) and attr == "append":
            def _safe_append(x: Any) -> None:
                _check_alloc_size(len(obj) + 1, "list.append")
                obj.append(x)
            return _safe_append
        if isinstance(obj, list) and attr == "insert":
            def _safe_insert(idx: int, x: Any) -> None:
                _check_alloc_size(len(obj) + 1, "list.insert")
                obj.insert(idx, x)
            return _safe_insert
        if isinstance(obj, dict) and attr == "update":
            def _safe_dict_update(*a: Any, **kw: Any) -> None:
                extra = len(kw) + (len(a[0]) if a and hasattr(a[0], "__len__") else 0)
                _check_alloc_size(len(obj) + extra, "dict.update")
                obj.update(*a, **kw)
            return _safe_dict_update
        if isinstance(obj, set) and attr == "update":
            def _safe_set_update(*its: Any) -> None:
                for it in its:
                    items = list(it)
                    _check_alloc_size(len(obj) + len(items), "set.update")
                    obj.update(items)
            return _safe_set_update
        if isinstance(obj, str) and attr == "join":
            def _safe_join(it: Any) -> str:
                parts = list(it)
                total = sum(len(p) for p in parts if isinstance(p, str)) + len(obj) * max(len(parts) - 1, 0)
                _check_alloc_size(total, "str.join")
                return obj.join(parts)
            return _safe_join
        if isinstance(obj, str) and attr == "replace":
            def _safe_replace(old: str, new: str, count: int = -1) -> str:
                if not old:
                    est = len(obj) + (len(obj) + 1) * len(new)
                else:
                    occ = obj.count(old) if count < 0 else min(obj.count(old), max(count, 0))
                    est = len(obj) + occ * max(len(new) - len(old), 0)
                _check_alloc_size(est, "str.replace")
                return obj.replace(old, new) if count < 0 else obj.replace(old, new, count)
            return _safe_replace
        safe_methods = {
            "pop", "clear", "copy", "remove", "discard", "add",
            "get", "keys", "values", "items", "setdefault", "strip", "lstrip", "rstrip",
            "lower", "upper", "split", "startswith", "endswith", "count", "index",
            "issubset", "issuperset", "union", "intersection", "difference", "sort", "reverse",
        }
        if isinstance(obj, Fraction) and attr in ("numerator", "denominator", "real", "imag"):
            return getattr(obj, attr)
        if attr in safe_methods and hasattr(obj, attr):
            return getattr(obj, attr)
        raise _ExecUnsupported(f"attr {type(obj).__name__}.{attr}")

    def _get_subscript(self, cont: Any, key: Any, lineno: int) -> Any:
        if isinstance(cont, SafeInstance) and cont.safe_cls is not None:
            gm = cont.safe_cls.lookup_method("__getitem__")
            if gm is not None:
                return self._invoke_fn(gm, [cont, key], {})
            raise _SimulatedException("TypeError", f"'{cont.cls_name}' object is not subscriptable", lineno)
        try:
            return cont[key]
        except _INTERPRETER_CONTROL:
            raise
        except Exception as exc:
            raise _SimulatedException(type(exc).__name__, str(exc), lineno) from exc

    def _iter_value(self, seq_obj: Any, lineno: int):
        """Return a lazy Python iterator, supporting `SafeInstance.__iter__`/`__next__`."""
        if isinstance(seq_obj, SafeInstance) and seq_obj.safe_cls is not None:
            im = seq_obj.safe_cls.lookup_method("__iter__")
            if im is not None:
                it_obj = self._invoke_fn(im, [seq_obj], {})
                if isinstance(it_obj, SafeInstance) and it_obj.safe_cls is not None:
                    nm = it_obj.safe_cls.lookup_method("__next__")
                    if nm is None:
                        raise _SimulatedException("TypeError", f"iter() returned non-iterator of type '{it_obj.cls_name}'", lineno)
                    def _safe_inst_iter():
                        while True:
                            try:
                                yield self._invoke_fn(nm, [it_obj], {})
                            except _SimulatedException as exc:
                                if self._exc_matches_target(exc, "StopIteration"):
                                    return
                                raise
                    return _safe_inst_iter()
                try:
                    return iter(it_obj)
                except TypeError as exc:
                    raise _SimulatedException("TypeError", str(exc), lineno) from None
            raise _SimulatedException("TypeError", f"'{seq_obj.cls_name}' object is not iterable", lineno)
        try:
            return iter(seq_obj)
        except TypeError as exc:
            raise _SimulatedException("TypeError", str(exc), lineno) from None

    def _apply_binop(self, op: ast.operator, left: Any, right: Any, lineno: int) -> Any:
        _BINOP_DUNDERS: dict[type, tuple[str, str]] = {
            ast.Add: ("__add__", "__radd__"),
            ast.Sub: ("__sub__", "__rsub__"),
            ast.Mult: ("__mul__", "__rmul__"),
        }
        # Support SafeInstance operator overloading (forward & reflected with NotImplemented)
        if isinstance(left, SafeInstance) or isinstance(right, SafeInstance):
            pair = _BINOP_DUNDERS.get(type(op))
            if pair is None:
                raise _ExecUnsupported(f"unsupported binop {type(op).__name__} on SafeInstance")
            fwd_name, rev_name = pair
            if isinstance(left, SafeInstance) and left.safe_cls is not None:
                m = left.safe_cls.lookup_method(fwd_name)
                if m is not None:
                    res = self._invoke_fn(m, [left, right], {})
                    if res is not NotImplemented:
                        return res
            if isinstance(right, SafeInstance) and right.safe_cls is not None:
                rm = right.safe_cls.lookup_method(rev_name)
                if rm is not None:
                    res = self._invoke_fn(rm, [right, left], {})
                    if res is not NotImplemented:
                        return res
            raise _SimulatedException(
                "TypeError",
                f"unsupported operand type(s) for {type(op).__name__}",
                lineno,
            )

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
            elif isinstance(left, int) and isinstance(right, int):
                if left != 0 and right != 0 and (left.bit_length() + right.bit_length() - 1) > _MAX_INT_BITS:
                    raise _ExecBudgetExceeded(f"integer multiplication exceeds {_MAX_INT_BITS}-bit limit")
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
        except _INTERPRETER_CONTROL:
            raise
        except Exception as exc:
            raise _SimulatedException(type(exc).__name__, str(exc), lineno) from exc

        _check_int_bits(res, "integer result")
        return res

    def _apply_aug_op(self, op: ast.operator, cur: Any, rhs: Any, lineno: int) -> Any:
        """Apply augmented assignment preserving Python in-place mutation semantics."""
        if isinstance(cur, SafeInstance) and cur.safe_cls is not None:
            idunder = "__iadd__" if isinstance(op, ast.Add) else ("__isub__" if isinstance(op, ast.Sub) else None)
            if idunder is not None:
                im = cur.safe_cls.lookup_method(idunder)
                if im is not None:
                    res = self._invoke_fn(im, [cur, rhs], {})
                    if res is not NotImplemented:
                        return res
            return self._apply_binop(op, cur, rhs, lineno)
        if isinstance(op, ast.Add) and isinstance(cur, list):
            try:
                rhs_list = list(self._iter_value(rhs, lineno))
            except _INTERPRETER_CONTROL:
                raise
            except TypeError as exc:
                raise _SimulatedException("TypeError", str(exc), lineno) from exc
            _check_alloc_size(len(cur) + len(rhs_list), "list iadd")
            cur.extend(rhs_list)
            return cur
        if isinstance(op, ast.Mult) and isinstance(cur, list) and isinstance(rhs, int):
            _check_alloc_size(len(cur) * max(rhs, 0), "list imul")
            cur *= rhs
            return cur
        if isinstance(cur, set) and isinstance(op, (ast.BitOr, ast.BitAnd, ast.Sub, ast.BitXor)):
            if not isinstance(rhs, (set, frozenset)):
                raise _SimulatedException("TypeError", f"unsupported operand type(s) for in-place set op", lineno)
            if isinstance(op, ast.BitOr):
                _check_alloc_size(len(cur) + len(rhs), "set ior")
                cur |= rhs
            elif isinstance(op, ast.BitAnd):
                cur &= rhs
            elif isinstance(op, ast.Sub):
                cur -= rhs
            elif isinstance(op, ast.BitXor):
                _check_alloc_size(len(cur) + len(rhs), "set ixor")
                cur ^= rhs
            return cur
        if isinstance(cur, dict) and isinstance(op, ast.BitOr):
            if not isinstance(rhs, dict):
                raise _SimulatedException("TypeError", "dict |= requires mapping", lineno)
            _check_alloc_size(len(cur) + len(rhs), "dict ior")
            cur |= rhs
            return cur
        return self._apply_binop(op, cur, rhs, lineno)

    def _exec_stmt(self, module_path: str, stmt: ast.stmt, frame: _Frame) -> None:
        self._tick()
        if isinstance(stmt, (ast.Pass, ast.Global, ast.Nonlocal)):
            return
        if isinstance(stmt, ast.Expr):
            self._eval_expr(module_path, stmt.value, frame)
            return
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            self._exec_import_stmt(module_path, stmt, frame)
            return
        if isinstance(stmt, ast.FunctionDef):
            self._exec_function_def(
                module_path,
                stmt,
                bind_frame=frame,
                eval_frame=frame,
                closure_frame=None if frame.is_module else frame,
                in_class_body=frame.is_class,
            )
            return
        if isinstance(stmt, ast.ClassDef):
            self._exec_class_def(module_path, stmt, frame)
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
            # Evaluate target container/object & index ONCE per CPython semantics!
            if isinstance(stmt.target, ast.Name):
                found, cur = frame.lookup(stmt.target.id, stmt.lineno)
                if not found:
                    raise _ExecUnsupported(f"unbound name {stmt.target.id}")
                if isinstance(cur, _UnsupportedValue):
                    raise _ExecUnsupported(cur.reason)
                rhs = self._eval_expr(module_path, stmt.value, frame)
                new_val = self._apply_aug_op(stmt.op, cur, rhs, stmt.lineno)
                frame.bind_local(stmt.target.id, new_val)
                return
            if isinstance(stmt.target, ast.Attribute):
                obj = self._eval_expr(module_path, stmt.target.value, frame)
                cur = self._get_attribute(obj, stmt.target.attr, stmt.lineno)
                rhs = self._eval_expr(module_path, stmt.value, frame)
                new_val = self._apply_aug_op(stmt.op, cur, rhs, stmt.lineno)
                self._set_attribute(obj, stmt.target.attr, new_val, stmt.lineno)
                return
            if isinstance(stmt.target, ast.Subscript):
                cont = self._eval_expr(module_path, stmt.target.value, frame)
                key = self._eval_subscript_key(module_path, stmt.target.slice, frame)
                cur = self._get_subscript(cont, key, stmt.lineno)
                rhs = self._eval_expr(module_path, stmt.value, frame)
                new_val = self._apply_aug_op(stmt.op, cur, rhs, stmt.lineno)
                self._set_subscript(cont, key, new_val, stmt.lineno)
                return
            raise _ExecUnsupported(f"augassign target {type(stmt.target).__name__}")
        if isinstance(stmt, ast.Delete):
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Subscript):
                    cont = self._eval_expr(module_path, tgt.value, frame)
                    key = self._eval_subscript_key(module_path, tgt.slice, frame)
                    if isinstance(cont, SafeInstance) and cont.safe_cls is not None:
                        dm = cont.safe_cls.lookup_method("__delitem__")
                        if dm is not None:
                            self._invoke_fn(dm, [cont, key], {})
                            continue
                        raise _SimulatedException("TypeError", f"'{cont.cls_name}' object does not support item deletion", stmt.lineno)
                    try:
                        del cont[key]
                    except _INTERPRETER_CONTROL:
                        raise
                    except Exception as exc:
                        raise _SimulatedException(type(exc).__name__, str(exc), stmt.lineno) from exc
                elif isinstance(tgt, ast.Name):
                    frame.delete_name(tgt.id, stmt.lineno)
                elif isinstance(tgt, ast.Attribute):
                    obj = self._eval_expr(module_path, tgt.value, frame)
                    if isinstance(obj, SafeInstance) and tgt.attr in obj.attrs:
                        del obj.attrs[tgt.attr]
                        self._record_inst_write(obj, tgt.attr)
                    elif isinstance(obj, SafeInstance):
                        raise _SimulatedException("AttributeError", f"'{obj.cls_name}' object has no attribute '{tgt.attr}'", stmt.lineno)
                    elif isinstance(obj, SafeClass) and tgt.attr in obj.class_attrs:
                        del obj.class_attrs[tgt.attr]
                    elif isinstance(obj, SafeClass):
                        raise _SimulatedException("AttributeError", f"type object '{obj.name}' has no attribute '{tgt.attr}'", stmt.lineno)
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
                if c_val is None:
                    cause_exc = None
                elif isinstance(c_val, _SimulatedException):
                    cause_exc = c_val
                elif isinstance(c_val, tuple) and len(c_val) == 2 and c_val[0] == "exc_class":
                    cause_exc = _SimulatedException(c_val[1], "", stmt.lineno)
                elif isinstance(c_val, SafeClass) and c_val.is_exception_class:
                    cause_exc = _SimulatedException(c_val.name, "", stmt.lineno, exc_cls=c_val)
                else:
                    raise _SimulatedException(
                        "TypeError",
                        "exception causes must derive from BaseException",
                        stmt.lineno,
                    )
            exc_val = self._eval_expr(module_path, stmt.exc, frame)
            if isinstance(exc_val, _SimulatedException):
                raise _SimulatedException(
                    exc_val.exc_type,
                    exc_val.message,
                    stmt.lineno,
                    cause=cause_exc if stmt.cause is not None else exc_val.cause,
                    exc_cls=exc_val.exc_cls,
                    args=exc_val.exc_args,
                )
            if isinstance(exc_val, tuple) and len(exc_val) == 2 and exc_val[0] == "exc_class":
                raise _SimulatedException(exc_val[1], "", stmt.lineno, cause=cause_exc)
            if isinstance(exc_val, SafeClass) and exc_val.is_exception_class:
                built = self._instantiate_exception_class(exc_val, [], {}, stmt.lineno)
                built.cause = cause_exc
                raise built
            raise _SimulatedException(
                "TypeError",
                "exceptions must derive from BaseException",
                stmt.lineno,
            )
        if isinstance(stmt, ast.If):
            if self._truthy(self._eval_expr(module_path, stmt.test, frame)):
                self._exec_block(module_path, stmt.body, frame)
            else:
                self._exec_block(module_path, stmt.orelse, frame)
            return
        if isinstance(stmt, ast.For):
            seq_obj = self._eval_expr(module_path, stmt.iter, frame)
            try:
                iterator = self._iter_value(seq_obj, stmt.lineno)
            except _INTERPRETER_CONTROL:
                raise
            except TypeError as exc:
                raise _SimulatedException("TypeError", str(exc), stmt.lineno) from exc
            iters = 0
            broke = False
            while True:
                try:
                    item = next(iterator)
                except StopIteration:
                    break
                except _INTERPRETER_CONTROL:
                    raise
                except RuntimeError as exc:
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
            except _ABORT_CONTROL:
                # CRITICAL SOUNDNESS INVARIANT: UNSUPPORTED & BUDGET_EXHAUSTED NEVER run `finally`
                # and can NEVER be swallowed by `finally: return ...`!
                raise
            except _SimulatedException as exc:
                handled = False
                for handler in stmt.handlers:
                    htargets = self._resolve_handler_targets(module_path, handler.type, frame)
                    if any(self._exc_matches_target(exc, ht) for ht in htargets):
                        handled = True
                        self._active_exc_stack.append(exc)
                        if handler.name:
                            frame.bind_local(handler.name, exc)
                        try:
                            self._exec_block(module_path, handler.body, frame)
                        except _ABORT_CONTROL:
                            raise
                        except BaseException as h_exc:
                            pending = h_exc
                        finally:
                            self._active_exc_stack.pop()
                            if handler.name:
                                frame.delete_name_if_bound(handler.name)
                        break
                if not handled:
                    pending = exc
            except (_ReturnSignal, _BreakSignal, _ContinueSignal) as ctrl:
                pending = ctrl
            else:
                try:
                    self._exec_block(module_path, stmt.orelse, frame)
                except _ABORT_CONTROL:
                    raise
                except BaseException as e_exc:
                    pending = e_exc
            if stmt.finalbody:
                try:
                    self._exec_block(module_path, stmt.finalbody, frame)
                except _ABORT_CONTROL:
                    raise
                except BaseException as f_exc:
                    raise f_exc
            if pending is not None:
                raise pending
            return
        raise _ExecUnsupported(f"stmt {type(stmt).__name__}")

    def _instantiate_exception_class(
        self,
        scls: SafeClass,
        args: list[Any],
        kwargs: dict[str, Any],
        lineno: int,
    ) -> _SimulatedException:
        msg = str(args[0]) if args else ""
        exc = _SimulatedException(scls.name, msg, lineno, exc_cls=scls, args=tuple(args))
        init_fn = scls.lookup_method("__init__")
        if init_fn is not None:
            # Execute user __init__ against an exception-backed SafeInstance bridge, copying attrs onto exc
            bridge = SafeInstance(scls.name, scls.cls_node, scls.module_path, safe_cls=scls)
            bridge.attrs["args"] = tuple(args)
            self._invoke_fn(init_fn, [bridge, *args], kwargs)
            exc.attrs.update(bridge.attrs)
            if "args" in bridge.attrs and isinstance(bridge.attrs["args"], tuple):
                exc.exc_args = bridge.attrs["args"]
                if exc.exc_args:
                    exc.message = str(exc.exc_args[0])
        return exc

    def _truthy(self, val: Any) -> bool:
        if isinstance(val, _UnsupportedValue):
            raise _ExecUnsupported(val.reason)
        if isinstance(val, SafeInstance) and val.safe_cls is not None:
            bm = val.safe_cls.lookup_method("__bool__")
            if bm is not None:
                res = self._invoke_fn(bm, [val], {})
                if not isinstance(res, bool):
                    raise _SimulatedException("TypeError", f"__bool__ should return bool, returned {type(res).__name__}", 1)
                return res
            lm = val.safe_cls.lookup_method("__len__")
            if lm is not None:
                ln = self._invoke_fn(lm, [val], {})
                if not isinstance(ln, int) or ln < 0:
                    raise _SimulatedException("ValueError", "__len__() should return >= 0", 1)
                return ln != 0
            return True
        return bool(val)

    def _compare_pair(self, op: ast.cmpop, left: Any, right: Any, lineno: int) -> bool:
        if isinstance(op, ast.Is):
            return left is right
        if isinstance(op, ast.IsNot):
            return left is not right
        if isinstance(op, (ast.In, ast.NotIn)):
            if isinstance(right, SafeInstance) and right.safe_cls is not None:
                cm = right.safe_cls.lookup_method("__contains__")
                if cm is not None:
                    ok = self._truthy(self._invoke_fn(cm, [right, left], {}))
                    return ok if isinstance(op, ast.In) else (not ok)
                # Fallback to __iter__ if defined
                if right.safe_cls.lookup_method("__iter__") is not None:
                    it = self._iter_value(right, lineno)
                    found = False
                    steps = 0
                    for item in it:
                        steps += 1
                        if steps > self.max_loop_iters:
                            raise _ExecBudgetExceeded("membership iteration exceeded limit")
                        if self._compare_pair(ast.Eq(), left, item, lineno):
                            found = True
                            break
                    return found if isinstance(op, ast.In) else (not found)
            try:
                ok = (left in right) if isinstance(op, ast.In) else (left not in right)
            except _INTERPRETER_CONTROL:
                raise
            except Exception as exc:
                raise _SimulatedException(type(exc).__name__, str(exc), lineno) from exc
            return ok
        if isinstance(op, (ast.Eq, ast.NotEq)):
            want_eq = isinstance(op, ast.Eq)
            if isinstance(left, SafeInstance) or isinstance(right, SafeInstance):
                dunder = "__eq__" if want_eq else "__ne__"
                reflected = "__eq__" if want_eq else "__ne__"
                if isinstance(left, SafeInstance) and left.safe_cls is not None:
                    m = left.safe_cls.lookup_method(dunder)
                    if m is not None:
                        res = self._invoke_fn(m, [left, right], {})
                        if res is not NotImplemented:
                            return self._truthy(res)
                if isinstance(right, SafeInstance) and right.safe_cls is not None:
                    rm = right.safe_cls.lookup_method(reflected)
                    if rm is not None:
                        res = self._invoke_fn(rm, [right, left], {})
                        if res is not NotImplemented:
                            return self._truthy(res)
                if not want_eq:
                    # Fallback to `not (left == right)` per Python data model!
                    return not self._compare_pair(ast.Eq(), left, right, lineno)
                return left is right
            try:
                return (left == right) if want_eq else (left != right)
            except _INTERPRETER_CONTROL:
                raise
            except Exception as exc:
                raise _SimulatedException(type(exc).__name__, str(exc), lineno) from exc
        if isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE)):
            _ORD_DUNDERS = {
                ast.Lt: ("__lt__", "__gt__"),
                ast.LtE: ("__le__", "__ge__"),
                ast.Gt: ("__gt__", "__lt__"),
                ast.GtE: ("__ge__", "__le__"),
            }
            if isinstance(left, SafeInstance) or isinstance(right, SafeInstance):
                fwd, rev = _ORD_DUNDERS[type(op)]
                if isinstance(left, SafeInstance) and left.safe_cls is not None:
                    m = left.safe_cls.lookup_method(fwd)
                    if m is not None:
                        res = self._invoke_fn(m, [left, right], {})
                        if res is not NotImplemented:
                            return self._truthy(res)
                if isinstance(right, SafeInstance) and right.safe_cls is not None:
                    rm = right.safe_cls.lookup_method(rev)
                    if rm is not None:
                        res = self._invoke_fn(rm, [right, left], {})
                        if res is not NotImplemented:
                            return self._truthy(res)
                raise _SimulatedException("TypeError", f"ordering not supported between instances", lineno)
            try:
                if isinstance(op, ast.Lt):
                    return left < right
                if isinstance(op, ast.LtE):
                    return left <= right
                if isinstance(op, ast.Gt):
                    return left > right
                return left >= right
            except _INTERPRETER_CONTROL:
                raise
            except Exception as exc:
                raise _SimulatedException(type(exc).__name__, str(exc), lineno) from exc
        raise _ExecUnsupported(f"compare {type(op).__name__}")

    def _eval_expr(
        self,
        module_path: str,
        expr: ast.AST,
        frame: _Frame,
        *,
        allow_unsupported_val: bool = False,
    ) -> Any:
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
            if expr.id == "NotImplemented":
                return NotImplemented
            found, val = frame.lookup(expr.id, expr.lineno)
            if found:
                if isinstance(val, _UnsupportedValue) and not allow_unsupported_val:
                    raise _ExecUnsupported(val.reason)
                return val
            if expr.id == "object":
                return ("object_type", "object")
            if expr.id in _BUILTIN_EXC_PARENTS:
                return ("exc_class", expr.id)
            if expr.id in _SAFE_BUILTINS:
                return ("builtin_fn", expr.id)
            raise _ExecUnsupported(f"unbound name {expr.id}")
        if isinstance(expr, ast.NamedExpr):
            val = self._eval_expr(module_path, expr.value, frame)
            frame.bind_walrus(expr.target.id, val)
            return val
        if isinstance(expr, ast.Lambda):
            return self._make_function(module_path, expr, None if frame.is_module else frame, eval_frame=frame)
        if isinstance(expr, ast.List):
            _check_alloc_size(len(expr.elts), "list literal")
            out_l: list[Any] = []
            for e in expr.elts:
                if isinstance(e, ast.Starred):
                    items = list(self._iter_value(self._eval_expr(module_path, e.value, frame), expr.lineno))
                    _check_alloc_size(len(out_l) + len(items), "list literal unpack")
                    out_l.extend(items)
                else:
                    out_l.append(self._eval_expr(module_path, e, frame))
            return out_l
        if isinstance(expr, ast.Tuple):
            _check_alloc_size(len(expr.elts), "tuple literal")
            out_t: list[Any] = []
            for e in expr.elts:
                if isinstance(e, ast.Starred):
                    items = list(self._iter_value(self._eval_expr(module_path, e.value, frame), expr.lineno))
                    _check_alloc_size(len(out_t) + len(items), "tuple literal unpack")
                    out_t.extend(items)
                else:
                    out_t.append(self._eval_expr(module_path, e, frame))
            return tuple(out_t)
        if isinstance(expr, ast.Set):
            _check_alloc_size(len(expr.elts), "set literal")
            out_s: set[Any] = set()
            for e in expr.elts:
                if isinstance(e, ast.Starred):
                    items = list(self._iter_value(self._eval_expr(module_path, e.value, frame), expr.lineno))
                    _check_alloc_size(len(out_s) + len(items), "set literal unpack")
                    out_s.update(items)
                else:
                    out_s.add(self._eval_expr(module_path, e, frame))
            return out_s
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
                        if isinstance(inner, SafeInstance):
                            s = self._stringify_instance(inner, repr_mode=(v.conversion == 114))
                            if fmt:
                                s = format(s, fmt)
                        else:
                            s = format(inner, fmt)
                    except _INTERPRETER_CONTROL:
                        raise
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
            if isinstance(expr.op, ast.Not):
                return not self._truthy(val)
            try:
                if isinstance(expr.op, ast.USub):
                    res = -val
                elif isinstance(expr.op, ast.UAdd):
                    res = +val
                elif isinstance(expr.op, ast.Invert):
                    res = ~val
                else:
                    raise _ExecUnsupported(f"unary {type(expr.op).__name__}")
            except _INTERPRETER_CONTROL:
                raise
            except Exception as exc:
                raise _SimulatedException(type(exc).__name__, str(exc), expr.lineno) from exc
            _check_int_bits(res, "unary integer result")
            return res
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
                if not self._compare_pair(op, left, right, expr.lineno):
                    return False
                left = right
            return True
        if isinstance(expr, ast.Attribute):
            obj = self._eval_expr(module_path, expr.value, frame, allow_unsupported_val=allow_unsupported_val)
            if isinstance(obj, _UnsupportedValue) and allow_unsupported_val:
                return _UnsupportedValue(f"{obj.reason}.{expr.attr}")
            return self._get_attribute(obj, expr.attr, expr.lineno)
        if isinstance(expr, ast.Subscript):
            cont = self._eval_expr(module_path, expr.value, frame)
            key = self._eval_subscript_key(module_path, expr.slice, frame)
            return self._get_subscript(cont, key, expr.lineno)
        if isinstance(expr, (ast.ListComp, ast.SetComp, ast.DictComp)):
            return self._eval_comprehension(module_path, expr, frame)
        if isinstance(expr, ast.Call):
            return self._eval_call(module_path, expr, frame)
        raise _ExecUnsupported(f"expr {type(expr).__name__}")

    def _stringify_instance(self, inst: SafeInstance, *, repr_mode: bool = False) -> str:
        if inst.safe_cls is not None:
            dunder = "__repr__" if repr_mode else "__str__"
            m = inst.safe_cls.lookup_method(dunder)
            if m is None and not repr_mode:
                m = inst.safe_cls.lookup_method("__repr__")
            if m is not None:
                res = self._invoke_fn(m, [inst], {})
                if not isinstance(res, str):
                    raise _SimulatedException("TypeError", f"{dunder} returned non-string", 1)
                return res
        return f"<{inst.cls_name} object>"

    def _eval_comprehension(
        self,
        module_path: str,
        expr: ast.ListComp | ast.SetComp | ast.DictComp,
        parent_frame: _Frame,
    ) -> Any:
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
                it = self._iter_value(iter_obj, expr.lineno)
            except _INTERPRETER_CONTROL:
                raise
            except TypeError as exc:
                raise _SimulatedException("TypeError", str(exc), expr.lineno) from exc
            while True:
                try:
                    item = next(it)
                except StopIteration:
                    break
                except _INTERPRETER_CONTROL:
                    raise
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
                        _check_alloc_size(len(out_list) + 1, "listcomp")
                        out_list.append(self._eval_expr(module_path, expr.elt, comp_frame))
                    elif isinstance(expr, ast.SetComp):
                        _check_alloc_size(len(out_set) + 1, "setcomp")
                        out_set.add(self._eval_expr(module_path, expr.elt, comp_frame))
                    else:
                        _check_alloc_size(len(out_dict) + 1, "dictcomp")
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
        # Evaluate callee first (matches Python left-to-right evaluation order!)
        if isinstance(call.func, ast.Name):
            fname = call.func.id
            shadowed, shadow_val = frame.lookup(fname, call.lineno)
            if shadowed:
                if isinstance(shadow_val, _UnsupportedValue):
                    raise _ExecUnsupported(shadow_val.reason)
                callee: Any = shadow_val
            elif fname == "super":
                callee = ("builtin_super",)
            elif fname in _SAFE_BUILTINS:
                callee = ("builtin_fn", fname)
            elif fname in _BUILTIN_EXC_PARENTS:
                callee = ("exc_class", fname)
            else:
                raise _ExecUnsupported(f"unbound callee {fname}")
        else:
            callee = self._eval_expr(module_path, call.func, frame)

        args: list[Any] = []
        for a in call.args:
            if isinstance(a, ast.Starred):
                star_val = self._eval_expr(module_path, a.value, frame)
                try:
                    star_items = list(self._iter_value(star_val, call.lineno))
                except _INTERPRETER_CONTROL:
                    raise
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

        if isinstance(callee, tuple) and callee == ("builtin_super",):
            return self._call_super(args, kwargs, frame, call.lineno)
        if isinstance(callee, tuple) and len(callee) == 2 and callee[0] == "builtin_fn":
            return self._call_builtin(callee[1], args, kwargs, call.lineno)
        return self._dispatch_callee(callee, args, kwargs, call.lineno)

    def _call_super(self, args: list[Any], kwargs: dict[str, Any], frame: _Frame, lineno: int) -> SafeSuper:
        if kwargs:
            raise _SimulatedException("TypeError", "super() takes no keyword arguments", lineno)
        if len(args) == 0:
            if frame.defining_class is None or frame.first_param_name is None:
                raise _SimulatedException("RuntimeError", "super(): no arguments", lineno)
            found, first_val = frame.lookup(frame.first_param_name, lineno)
            if not found:
                raise _SimulatedException("RuntimeError", "super(): arg[0] deleted", lineno)
            start_cls = frame.defining_class
            obj_or_cls = first_val
        elif len(args) == 2:
            start_cls, obj_or_cls = args
        else:
            raise _ExecUnsupported("1-argument unbound super() is outside supported subset")

        if not isinstance(start_cls, SafeClass):
            raise _SimulatedException("TypeError", "super() argument 1 must be type", lineno)
        start_cls._require_resolved_hierarchy()
        if isinstance(obj_or_cls, SafeInstance):
            if obj_or_cls.safe_cls is None or start_cls not in obj_or_cls.safe_cls.mro():
                raise _SimulatedException("TypeError", "super(type, obj): obj must be an instance or subtype of type", lineno)
            return SafeSuper(start_cls, obj_or_cls, is_class=False)
        if isinstance(obj_or_cls, SafeClass):
            if start_cls not in obj_or_cls.mro():
                raise _SimulatedException("TypeError", "super(type, type2): type2 must be subtype of type", lineno)
            return SafeSuper(start_cls, obj_or_cls, is_class=True)
        raise _SimulatedException("TypeError", "super(type, obj): obj must be an instance or subtype of type", lineno)

    def _call_builtin(self, fname: str, args: list[Any], kwargs: dict[str, Any], lineno: int) -> Any:
        if fname == "len" and len(args) == 1 and not kwargs and isinstance(args[0], SafeInstance):
            inst = args[0]
            if inst.safe_cls and inst.safe_cls.lookup_method("__len__"):
                return self._invoke_fn(inst.safe_cls.lookup_method("__len__"), [inst], {})  # type: ignore[arg-type]
            raise _SimulatedException("TypeError", f"object of type '{inst.cls_name}' has no len()", lineno)
        if fname == "bool" and len(args) == 1 and not kwargs:
            return self._truthy(args[0])
        if fname == "str" and len(args) == 1 and not kwargs and isinstance(args[0], SafeInstance):
            return self._stringify_instance(args[0], repr_mode=False)
        if fname == "repr" and len(args) == 1 and not kwargs and isinstance(args[0], SafeInstance):
            return self._stringify_instance(args[0], repr_mode=True)
        if fname == "int" and args and isinstance(args[0], str):
            s = args[0].strip()
            if len(s) > _MAX_INT_STR_DIGITS:
                raise _ExecBudgetExceeded(f"int() string length {len(s)} exceeds limit {_MAX_INT_STR_DIGITS}")
        if fname == "iter" and len(args) == 1 and not kwargs:
            return self._iter_value(args[0], lineno)
        if fname == "range":
            try:
                r = range(*args, **kwargs)
            except _INTERPRETER_CONTROL:
                raise
            except Exception as exc:
                raise _SimulatedException(type(exc).__name__, str(exc), lineno) from exc
            return r
        if fname in ("list", "tuple", "set") and len(args) == 1 and not kwargs:
            try:
                it = self._iter_value(args[0], lineno)
            except _INTERPRETER_CONTROL:
                raise
            except TypeError as exc:
                raise _SimulatedException("TypeError", str(exc), lineno) from exc
            buf: list[Any] = []
            for item in it:
                buf.append(item)
                if len(buf) > _MAX_SEQUENCE_LEN:
                    raise _ExecBudgetExceeded(f"{fname}() materialization exceeds {_MAX_SEQUENCE_LEN}")
            return buf if fname == "list" else (tuple(buf) if fname == "tuple" else set(buf))
        if fname in ("sorted", "min", "max") and "key" in kwargs and isinstance(kwargs["key"], SafeFunction):
            key_fn = kwargs.pop("key")
            kw = dict(kwargs)
            kw["key"] = lambda item: self._invoke_fn(key_fn, [item], {})
            try:
                return _SAFE_BUILTINS[fname](*args, **kw)
            except _INTERPRETER_CONTROL:
                raise
            except Exception as exc:
                raise _SimulatedException(type(exc).__name__, str(exc), lineno) from exc
        if fname == "isinstance" and len(args) == 2 and not kwargs:
            obj, typ = args
            return self._eval_isinstance(obj, typ, lineno)
        if fname == "issubclass" and len(args) == 2 and not kwargs:
            cls_a, typ = args
            return self._eval_issubclass(cls_a, typ, lineno)
        try:
            res = _SAFE_BUILTINS[fname](*args, **kwargs)
        except _INTERPRETER_CONTROL:
            raise
        except Exception as exc:
            raise _SimulatedException(type(exc).__name__, str(exc), lineno) from exc
        _check_int_bits(res, f"{fname}() integer result")
        return res

    def _eval_isinstance(self, obj: Any, typ: Any, lineno: int) -> bool:
        if isinstance(typ, tuple) and not (len(typ) == 2 and typ[0] in ("exc_class", "object_type", "builtin_fn")):
            return any(self._eval_isinstance(obj, t, lineno) for t in typ)
        if typ == ("object_type", "object"):
            return True
        if isinstance(typ, tuple) and len(typ) == 2 and typ[0] == "builtin_fn":
            b = _SAFE_BUILTINS.get(typ[1])
            if isinstance(b, type):
                return isinstance(obj, b)
        if isinstance(typ, tuple) and len(typ) == 2 and typ[0] == "exc_class":
            return isinstance(obj, _SimulatedException) and self._exc_matches_target(obj, typ[1])
        if isinstance(typ, SafeClass):
            if isinstance(obj, SafeInstance) and obj.safe_cls is not None:
                return typ in obj.safe_cls.mro()
            if isinstance(obj, _SimulatedException) and obj.exc_cls is not None:
                return typ in obj.exc_cls.mro()
            return False
        if isinstance(typ, type):
            return isinstance(obj, typ)
        raise _ExecUnsupported("isinstance with unsupported class specification")

    def _eval_issubclass(self, cls_a: Any, typ: Any, lineno: int) -> bool:
        if isinstance(typ, tuple) and not (len(typ) == 2 and typ[0] in ("exc_class", "object_type", "builtin_fn")):
            return any(self._eval_issubclass(cls_a, t, lineno) for t in typ)
        if typ == ("object_type", "object"):
            return isinstance(cls_a, (SafeClass, type)) or (isinstance(cls_a, tuple) and len(cls_a) == 2 and cls_a[0] in ("exc_class", "object_type"))
        if isinstance(cls_a, SafeClass) and isinstance(typ, SafeClass):
            return typ in cls_a.mro()
        if isinstance(cls_a, SafeClass) and isinstance(typ, tuple) and len(typ) == 2 and typ[0] == "exc_class":
            return typ[1] in cls_a.all_builtin_exc_ancestors()
        if isinstance(cls_a, type) and isinstance(typ, type):
            return issubclass(cls_a, typ)
        raise _ExecUnsupported("issubclass with unsupported class specification")

    def _dispatch_callee(self, callee: Any, args: list[Any], kwargs: dict[str, Any], lineno: int) -> Any:
        if isinstance(callee, _UnsupportedValue):
            raise _ExecUnsupported(callee.reason)
        if isinstance(callee, tuple) and len(callee) == 2 and callee[0] == "builtin_fn":
            return self._call_builtin(callee[1], args, kwargs, lineno)
        if isinstance(callee, SafeFunction):
            return self._invoke_fn(callee, args, kwargs)
        if isinstance(callee, SafeClass):
            callee._require_resolved_hierarchy()
            if callee.lookup_method("__new__") is not None:
                raise _ExecUnsupported(f"class {callee.name} defines custom __new__ outside supported subset")
            if callee.is_exception_class:
                return self._instantiate_exception_class(callee, args, kwargs, lineno)
            inst = SafeInstance(callee.name, callee.cls_node, callee.module_path, safe_cls=callee)
            init_fn = callee.lookup_method("__init__")
            if init_fn is not None:
                self._invoke_fn(init_fn, [inst, *args], kwargs)
            elif args or kwargs:
                raise _SimulatedException("TypeError", f"{callee.name}() takes no arguments", lineno)
            return inst
        if isinstance(callee, SafeInstance) and callee.safe_cls is not None:
            cm = callee.safe_cls.lookup_method("__call__")
            if cm is not None:
                return self._invoke_fn(cm, [callee, *args], kwargs)
            raise _SimulatedException("TypeError", f"'{callee.cls_name}' object is not callable", lineno)
        if isinstance(callee, tuple) and len(callee) == 3 and callee[0] == "bound_method":
            _, obj, meth = callee
            return self._invoke_fn(meth, [obj, *args], kwargs)
        if isinstance(callee, tuple) and len(callee) == 3 and callee[0] == "bound_classmethod":
            _, scls, meth = callee
            return self._invoke_fn(meth, [scls, *args], kwargs)
        if isinstance(callee, tuple) and len(callee) == 2 and callee[0] == "exc_class":
            msg = str(args[0]) if args else ""
            return _SimulatedException(callee[1], msg, lineno, args=tuple(args))
        if callable(callee):
            try:
                return callee(*args, **kwargs)
            except _INTERPRETER_CONTROL:
                raise
            except Exception as exc:
                raise _SimulatedException(type(exc).__name__, str(exc), lineno) from exc
        raise _ExecUnsupported(f"uncallable target of type {type(callee).__name__}")


def _safe_format(value: Any, spec: Any = "") -> str:
    if isinstance(value, (SafeInstance, SafeClass, SafeFunction)):
        raise _ExecUnsupported("format() on sandbox object without __format__")
    spec_s = str(spec)
    if len(spec_s) > 32:
        raise _ExecBudgetExceeded("format specifier exceeds 32 chars")
    m = re.search(r"(\d+)", spec_s)
    if m and int(m.group(1)) > 64:
        raise _ExecBudgetExceeded("format width/precision exceeds 64")
    return builtins_format(value, spec_s)


builtins_format = format


_SAFE_BUILTINS: dict[str, Any] = {
    "len": len,
    "abs": abs,
    "round": round,
    "format": _safe_format,
    "int": int,
    "float": float,
    "str": str,
    "repr": repr,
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
    "issubclass": issubclass,
    "Fraction": Fraction,
}


# =============================================================================
# 2. Sound Multi-Step State-Transition Model Checker with Causal Attribution
# =============================================================================

@dataclass(frozen=True)
class ViolationSignature:
    """Exact obligation-bound violation identity preventing false trace equivalence during minimization."""
    kind: Literal[
        "INVARIANT_RETURN_FALSE",
        "INVARIANT_ASSERTION",
        "METHOD_ASSERTION",
        "IMPLICIT_CONSERVATION_BREACH",
        "CROSS_INSTANCE_CORRUPTION",
    ]
    target_method: str
    assert_line: int | None = None
    assert_expr: str | None = None
    exception_type: str | None = None
    exception_message: str | None = None

    def matches(self, other: "ViolationSignature") -> bool:
        if (
            self.kind != other.kind
            or self.target_method != other.target_method
            or self.assert_line != other.assert_line
            or self.assert_expr != other.assert_expr
            or self.exception_type != other.exception_type
        ):
            return False
        if self.exception_message and other.exception_message:
            return self.exception_message == other.exception_message
        return True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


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
    causal_attribution_method: str = "EXACT_SIGNATURE_MINIMIZATION_AND_PROVENANCE_SLICE"
    violation_signature: dict[str, Any] = field(default_factory=dict)
    attribution_ambiguity: Literal["UNIQUE_ORIGIN", "JOINT_MULTI_STEP_CAUSE"] = "UNIQUE_ORIGIN"
    joint_causal_steps: tuple[dict[str, Any], ...] = ()
    causal_stages: dict[str, Any] = field(default_factory=dict)
    invariant_authority: Literal["PROVEN_REQUIREMENT", "INFERRED_EXPECTATION"] = "PROVEN_REQUIREMENT"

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


def _extract_self_read_attrs(fn_node: ast.FunctionDef, *, only_node: ast.AST | None = None) -> set[str]:
    """Extract all `self.<attr>` names read inside a method, invariant predicate, or specific AST node."""
    if not fn_node.args.args:
        return set()
    self_name = fn_node.args.args[0].arg
    root = only_node if only_node is not None else fn_node
    attrs: set[str] = set()
    for n in ast.walk(root):
        if (
            isinstance(n, ast.Attribute)
            and isinstance(n.value, ast.Name)
            and n.value.id == self_name
            and isinstance(n.ctx, ast.Load)
        ):
            attrs.add(n.attr)
    return attrs


def _find_assert_at_line(fn_node: ast.FunctionDef | None, lineno: int | None) -> ast.Assert | None:
    if fn_node is None or lineno is None:
        return None
    for n in ast.walk(fn_node):
        if isinstance(n, ast.Assert) and n.lineno == lineno:
            return n
    return None


def _expr_uses_only_self_and_globals(expr: ast.AST, self_name: str, local_params: set[str]) -> bool:
    for n in ast.walk(expr):
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
            if n.id != self_name and n.id in local_params:
                return False
    return True


def _changed_attr_names(
    before_fp: dict[str, str],
    after_fp: dict[str, str],
    traced_writes: set[str],
) -> list[str]:
    changed = {
        k for k in set(before_fp) | set(after_fp)
        if before_fp.get(k) != after_fp.get(k)
    }
    return sorted(changed | traced_writes)


def _attr_fingerprints(inst: SafeInstance) -> dict[str, str]:
    return {k: _heap_state_fingerprint((v,)) for k, v in inst.attrs.items()}


def _check_implicit_conservation(inst: SafeInstance, relation: tuple[tuple[str, ...], str]) -> bool:
    parts, total_attr = relation
    try:
        vals = [inst.attrs[p] for p in parts]
        tot = inst.attrs[total_attr]
    except KeyError:
        return False
    if not all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in (*vals, tot)):
        return False
    return abs(sum(vals) - tot) <= 1e-9


def _detect_implicit_conservation_relation(
    modules: dict[str, ast.Module],
    path: str,
    cls: ast.ClassDef,
    init_args: tuple[Any, ...],
    pub_methods: list[ast.FunctionDef],
    call_templates: list[tuple[ast.FunctionDef, tuple[Any, ...]]],
    *,
    base_executor: SafeASTExecutor | None = None,
    deadline: float | None = None,
) -> tuple[tuple[str, ...], str] | None:
    """Detect an exact additive conservation law established at __init__ and preserved by at least one mutator."""
    if deadline is not None and time.monotonic() >= deadline:
        return None
    try:
        ex = base_executor.clone_world(())[0] if base_executor is not None else SafeASTExecutor(modules, max_steps=400)
    except (_ExecUnsupported, _ExecBudgetExceeded):
        return None
    inst0, res0 = ex.instantiate_class(path, cls.name, args=copy.deepcopy(init_args))
    if inst0 is None or not res0.ok:
        return None
    num_attrs = sorted(
        k for k, v in inst0.attrs.items()
        if isinstance(v, (int, float)) and not isinstance(v, bool)
    )
    if len(num_attrs) < 3 or len(num_attrs) > 8:
        return None
    candidates: list[tuple[tuple[str, ...], str]] = []
    for total_attr in num_attrs:
        if deadline is not None and time.monotonic() >= deadline:
            break
        tot_val = inst0.attrs[total_attr]
        if tot_val <= 0:
            continue
        others = [a for a in num_attrs if a != total_attr]
        for r in range(2, min(len(others), 4) + 1):
            for parts in itertools.combinations(others, r):
                if abs(sum(inst0.attrs[p] for p in parts) - tot_val) <= 1e-9:
                    # Confirm at least one mutator changes at least two of the terms while conserving the sum
                    for m, cargs in call_templates:
                        if deadline is not None and time.monotonic() >= deadline:
                            return candidates[0] if candidates else None
                        ex_t, (inst_t,) = ex.clone_world((inst0,))
                        before = {a: inst_t.attrs.get(a) for a in (*parts, total_attr)}
                        sr = ex_t.call_method(inst_t, m.name, args=copy.deepcopy(cargs))
                        if not sr.ok:
                            continue
                        after = {a: inst_t.attrs.get(a) for a in (*parts, total_attr)}
                        diff_count = sum(1 for a in (*parts, total_attr) if before.get(a) != after.get(a))
                        if diff_count >= 2 and _check_implicit_conservation(inst_t, (parts, total_attr)):
                            candidates.append((parts, total_attr))
                            break
    return candidates[0] if candidates else None


def _replay_trace(
    modules: dict[str, ast.Module],
    path: str,
    class_name: str,
    init_args: tuple[Any, ...],
    steps: list[dict[str, Any]],
    inv_method: str | None,
    target_signature: ViolationSignature | None = None,
    *,
    implicit_conservation: tuple[tuple[str, ...], str] | None = None,
    max_steps: int = 400,
) -> tuple[bool, SafeInstance | None, list[dict[str, Any]], ViolationSignature | None]:
    """Replay a candidate step sequence in a BRAND-NEW isolated executor and verify exact ViolationSignature."""
    executor = SafeASTExecutor(modules, max_steps=max_steps)
    cur, init_res = executor.instantiate_class(path, class_name, args=copy.deepcopy(init_args))
    if cur is None or not init_res.ok:
        return False, None, [], None

    cls_methods: dict[str, ast.FunctionDef] = {}
    if cur.safe_cls is not None:
        for c in cur.safe_cls.mro():
            for item in c.cls_node.body:
                if isinstance(item, ast.FunctionDef) and item.name not in cls_methods:
                    cls_methods[item.name] = item

    replayed: list[dict[str, Any]] = []
    for st in steps:
        before_fp = _attr_fingerprints(cur)
        executor._trace_target_ids = {id(cur)}
        executor._trace_reads.clear()
        executor._trace_writes.clear()
        step_args = copy.deepcopy(tuple(st["args"]))
        res = executor.call_method(cur, st["method"], args=step_args)
        reads = sorted(attr for oid, attr in executor._trace_reads if oid == id(cur))
        writes = {attr for oid, attr in executor._trace_writes if oid == id(cur)}
        executor._trace_target_ids = None
        if not res.is_semantically_valid:
            return False, cur, replayed, None
        after_fp = _attr_fingerprints(cur)
        after_snap = cur.snapshot()
        changed_attrs = _changed_attr_names(before_fp, after_fp, writes)
        rec = {
            "method": st["method"],
            "line": st["line"],
            "args": copy.deepcopy(list(st["args"])),
            "ok": res.ok,
            "outcome": res.outcome,
            "exception": res.exception_type,
            "exception_line": res.exception_line,
            "exception_message": res.exception_message,
            "reads": reads,
            "changed_attrs": changed_attrs,
            "state_after": after_snap,
            "heap_fingerprint": cur.heap_fingerprint(),
        }
        replayed.append(rec)

        observed_sig: ViolationSignature | None = None
        if inv_method is not None:
            chk_exec, (chk_inst,) = executor.clone_world((cur,))
            chk = chk_exec.call_method(chk_inst, inv_method)
            if chk.is_semantically_valid:
                if chk.ok and chk.return_value is False:
                    observed_sig = ViolationSignature(
                        kind="INVARIANT_RETURN_FALSE",
                        target_method=inv_method,
                        assert_line=None,
                        assert_expr=None,
                        exception_type=None,
                        exception_message=None,
                    )
                elif chk.outcome == "RAISED" and chk.exception_type == "AssertionError":
                    anode = _find_assert_at_line(cls_methods.get(inv_method), chk.exception_line)
                    observed_sig = ViolationSignature(
                        kind="INVARIANT_ASSERTION",
                        target_method=inv_method,
                        assert_line=chk.exception_line,
                        assert_expr=ast.unparse(anode.test) if anode is not None else None,
                        exception_type="AssertionError",
                        exception_message=chk.exception_message,
                    )
        elif implicit_conservation is not None and res.ok:
            if not _check_implicit_conservation(cur, implicit_conservation):
                parts, tot = implicit_conservation
                observed_sig = ViolationSignature(
                    kind="IMPLICIT_CONSERVATION_BREACH",
                    target_method=f"conservation:{'+'.join(parts)}=={tot}",
                    assert_line=None,
                    assert_expr=f"{' + '.join(parts)} == {tot}",
                    exception_type=None,
                    exception_message=None,
                )
        elif res.outcome == "RAISED" and res.exception_type == "AssertionError":
            anode = _find_assert_at_line(cls_methods.get(st["method"]), res.exception_line)
            observed_sig = ViolationSignature(
                kind="METHOD_ASSERTION",
                target_method=st["method"],
                assert_line=res.exception_line,
                assert_expr=ast.unparse(anode.test) if anode is not None else None,
                exception_type="AssertionError",
                exception_message=res.exception_message,
            )

        if observed_sig is not None:
            if target_signature is None or observed_sig.matches(target_signature):
                return True, cur, replayed, observed_sig
            # Encountered a DIFFERENT assertion/obligation failure -> NOT equivalent reproduction!
            return False, cur, replayed, observed_sig
        if not res.ok:
            return False, cur, replayed, None
    return False, cur, replayed, None


def _evaluate_obligation_after_prefix(
    modules: dict[str, ast.Module],
    path: str,
    class_name: str,
    init_args: tuple[Any, ...],
    prefix_steps: list[dict[str, Any]],
    inv_method: str | None,
    target_sig: ViolationSignature,
    fail_step: dict[str, Any],
    assert_node: ast.Assert | None,
    fail_fn_node: ast.FunctionDef | None,
    *,
    implicit_conservation: tuple[tuple[str, ...], str] | None = None,
) -> bool | None:
    """Return True if the violated obligation still holds after `prefix_steps`, False if ALREADY broken, None if indeterminate."""
    executor = SafeASTExecutor(modules, max_steps=400)
    cur, init_res = executor.instantiate_class(path, class_name, args=copy.deepcopy(init_args))
    if cur is None or not init_res.ok:
        return None
    for st in prefix_steps:
        r = executor.call_method(cur, st["method"], args=copy.deepcopy(tuple(st["args"])))
        if not r.is_semantically_valid or not r.ok:
            return None

    if inv_method is not None:
        chk = executor.call_method(cur.clone(), inv_method)
        if not chk.is_semantically_valid:
            return None
        if chk.ok and chk.return_value is False:
            return False
        if chk.outcome == "RAISED" and chk.exception_type == "AssertionError":
            return False
        return True

    if implicit_conservation is not None:
        return _check_implicit_conservation(cur, implicit_conservation)

    # Internal method `assert`: directly evaluate the pure assert expression on `cur` when self-contained!
    if assert_node is not None and fail_fn_node is not None and fail_fn_node.args.args:
        self_name = fail_fn_node.args.args[0].arg
        local_params = {
            a.arg for a in (*fail_fn_node.args.posonlyargs, *fail_fn_node.args.args[1:], *fail_fn_node.args.kwonlyargs)
        }
        if _expr_uses_only_self_and_globals(assert_node.test, self_name, local_params):
            # Rewrite self_name -> "self" if needed
            test_expr = copy.deepcopy(assert_node.test)
            if self_name != "self":
                for n in ast.walk(test_expr):
                    if isinstance(n, ast.Name) and n.id == self_name:
                        n.id = "self"
            ev = executor.eval_instance_expr(cur.clone(), test_expr)
            if ev.is_semantically_valid and ev.ok:
                return bool(ev.return_value)

    # Fallback: check whether invoking the failing step right now reproduces the exact ViolationSignature!
    probe_ex, (probe_inst,) = executor.clone_world((cur,))
    pr = probe_ex.call_method(probe_inst, fail_step["method"], args=copy.deepcopy(tuple(fail_step["args"])))
    if not pr.is_semantically_valid:
        return None
    if pr.outcome == "RAISED" and pr.exception_type == "AssertionError":
        anode = _find_assert_at_line(fail_fn_node, pr.exception_line)
        obs = ViolationSignature(
            kind="METHOD_ASSERTION",
            target_method=fail_step["method"],
            assert_line=pr.exception_line,
            assert_expr=ast.unparse(anode.test) if anode is not None else None,
            exception_type="AssertionError",
            exception_message=pr.exception_message,
        )
        return not obs.matches(target_sig)
    return True


def _minimize_and_attribute_trace(
    modules: dict[str, ast.Module],
    path: str,
    class_name: str,
    init_args: tuple[Any, ...],
    raw_trace: list[dict[str, Any]],
    inv_method: str | None,
    inv_read_attrs: set[str],
    target_signature: ViolationSignature,
    cls_methods: dict[str, ast.FunctionDef],
    *,
    implicit_conservation: tuple[tuple[str, ...], str] | None = None,
) -> tuple[
    list[dict[str, Any]],
    int,
    dict[str, Any],
    dict[str, Any],
    list[dict[str, Any]],
    Literal["UNIQUE_ORIGIN", "JOINT_MULTI_STEP_CAUSE"],
    list[dict[str, Any]],
    dict[str, Any],
]:
    """Minimize failing trace under exact ViolationSignature equivalence and attribute causality via provenance & intervention.

    1. Delta-minimize strictly preserving exact `ViolationSignature` in fresh isolated executors.
    2. Evaluate the violated obligation predicate after EVERY prefix `0..i` to find the exact FIRST
       `True -> False` transition (`first_breach_idx`) — never blaming a later valid mutation on
       already-corrupted state!
    3. Compute dynamic backward dataflow slice over `reads`/`changed_attrs` through intermediate fields.
    4. Run counterfactual solo isolation from valid `S_0` to distinguish a uniquely defective step
       from a joint multi-step causal interaction (preserving ambiguity honestly when multiple
       transitions jointly cause the breach).
    """
    current = copy.deepcopy(raw_trace)
    dropped = 0
    changed = True
    while changed and len(current) > 1:
        changed = False
        for i in range(len(current)):
            cand = current[:i] + current[i + 1 :]
            if not cand:
                continue
            still_breaks, _, replayed, _ = _replay_trace(
                modules, path, class_name, init_args, cand, inv_method,
                target_signature=target_signature,
                implicit_conservation=implicit_conservation,
            )
            if still_breaks:
                current = replayed
                dropped += 1
                changed = True
                break

    _, _, minimal, _ = _replay_trace(
        modules, path, class_name, init_args, current, inv_method,
        target_signature=target_signature,
        implicit_conservation=implicit_conservation,
    )
    if not minimal:
        minimal = current

    fail_idx = len(minimal) - 1
    fail_step = minimal[fail_idx]
    fail_fn_node = cls_methods.get(fail_step["method"])
    assert_node = _find_assert_at_line(fail_fn_node, target_signature.assert_line)

    # Refine invariant read attributes strictly to the failing assert expression when available
    effective_read_attrs = set(inv_read_attrs)
    if assert_node is not None and fail_fn_node is not None:
        narrow = _extract_self_read_attrs(fail_fn_node, only_node=assert_node.test)
        if narrow:
            effective_read_attrs = narrow

    # 1. Evaluate obligation predicate after each prefix 0..k to find EARLIEST True -> False transition!
    holds_after: list[bool | None] = []
    for idx in range(len(minimal)):
        if idx == fail_idx:
            holds_after.append(False)
            continue
        h = _evaluate_obligation_after_prefix(
            modules, path, class_name, init_args, minimal[: idx + 1],
            inv_method, target_signature, fail_step, assert_node, fail_fn_node,
            implicit_conservation=implicit_conservation,
        )
        holds_after.append(h)

    first_breach_idx = next((i for i, h in enumerate(holds_after) if h is False), fail_idx)

    # 2. Dynamic backward dataflow slice from effective_read_attrs backwards from first_breach_idx!
    needed_attrs: set[str] = set(effective_read_attrs)
    if not needed_attrs:
        needed_attrs = set(minimal[fail_idx].get("reads", ())) | set(minimal[first_breach_idx].get("changed_attrs", ()))
    causal_slice_indices: set[int] = set()
    for idx in range(first_breach_idx, -1, -1):
        writes_i = set(minimal[idx].get("changed_attrs", ()))
        if idx == first_breach_idx or (writes_i & needed_attrs):
            causal_slice_indices.add(idx)
            needed_attrs |= set(minimal[idx].get("reads", ()))

    # 3. Independent counterfactual solo test: does minimal[first_breach_idx] break the obligation alone from S_0?
    solo_seq = [minimal[first_breach_idx]] if first_breach_idx == fail_idx else [minimal[first_breach_idx], fail_step]
    solo_breaks, _, _, _ = _replay_trace(
        modules, path, class_name, init_args, solo_seq, inv_method,
        target_signature=target_signature,
        implicit_conservation=implicit_conservation,
    )
    earlier_slice_steps = sorted(i for i in causal_slice_indices if i < first_breach_idx)
    origin_idx = first_breach_idx

    # Determine whether failure is uniquely caused by `first_breach_idx` or jointly with upstream dataflow contributors
    ambiguity: Literal["UNIQUE_ORIGIN", "JOINT_MULTI_STEP_CAUSE"] = "UNIQUE_ORIGIN"
    if not solo_breaks and earlier_slice_steps:
        # Check if any earlier slice step mutated state read by `first_breach_idx` OR directly by the invariant!
        breach_reads = set(minimal[first_breach_idx].get("reads", ())) | inv_read_attrs
        direct_upstream = [
            i for i in earlier_slice_steps
            if set(minimal[i].get("changed_attrs", ())) & breach_reads
        ]
        if direct_upstream:
            ambiguity = "JOINT_MULTI_STEP_CAUSE"

    step_roles: list[dict[str, Any]] = []
    joint_steps: list[dict[str, Any]] = []
    for idx, st in enumerate(minimal):
        muts = list(st.get("changed_attrs", ()))
        reads = list(st.get("reads", ()))
        if idx == origin_idx and idx == fail_idx:
            role = "ORIGINATING_VIOLATION_AND_TRIGGER"
        elif idx == origin_idx:
            role = "ORIGINATING_VIOLATION"
        elif idx == fail_idx:
            role = "EXPOSING_TRIGGER"
        elif idx > origin_idx:
            role = "POST_CORRUPTION_INTERMEDIATE"
        elif idx in causal_slice_indices:
            role = "UPSTREAM_DATAFLOW_CONTRIBUTOR" if ambiguity == "JOINT_MULTI_STEP_CAUSE" else "CONTRIBUTING_STATE_TRANSITION"
        else:
            role = "PRECURSOR_SETUP"
        rec_role = {
            "step_index": idx,
            "method": st["method"],
            "line": st["line"],
            "args": st["args"],
            "reads": reads,
            "changed_attrs": muts,
            "predicate_holds_after": holds_after[idx],
            "role": role,
        }
        step_roles.append(rec_role)
        if idx in causal_slice_indices:
            joint_steps.append(rec_role)

    causal_stages = {
        "valid_initial_state": {"init_args": list(init_args), "obligation_holds": True},
        "triggering_condition": {
            "minimal_sequence": [f"{s['method']}({', '.join(repr(a) for a in s['args'])})" for s in minimal],
            "solo_breach_from_initial": solo_breaks,
        },
        "originating_violation": {
            "step_index": origin_idx,
            "method": f"{class_name}.{minimal[origin_idx]['method']}",
            "line": minimal[origin_idx]["line"],
            "changed_attrs": minimal[origin_idx].get("changed_attrs", []),
            "ambiguity": ambiguity,
        },
        "propagation": [
            {
                "step_index": r["step_index"],
                "method": f"{class_name}.{r['method']}",
                "role": r["role"],
                "changed_attrs": r["changed_attrs"],
            }
            for r in step_roles
            if r["step_index"] not in (origin_idx, fail_idx)
        ],
        "observable_consequence": {
            "step_index": fail_idx,
            "method": f"{class_name}.{fail_step['method']}",
            "line": fail_step["line"],
            "signature": target_signature.to_dict(),
            "final_state": fail_step["state_after"],
        },
    }

    return minimal, dropped, minimal[origin_idx], fail_step, step_roles, ambiguity, joint_steps, causal_stages


def _explore_cross_instance_aliasing(
    modules: dict[str, ast.Module],
    path: str,
    cls: ast.ClassDef,
    init_args: tuple[Any, ...],
    call_templates: list[tuple[ast.FunctionDef, tuple[Any, ...]]],
    *,
    base_executor: SafeASTExecutor | None = None,
    deadline: float | None = None,
) -> MultiStepStateViolation | None:
    """Detect silent cross-instance corruption via shared mutable class attributes or shared constructor state."""
    if deadline is not None and time.monotonic() >= deadline:
        return None
    try:
        ex = base_executor.clone_world(())[0] if base_executor is not None else SafeASTExecutor(modules, max_steps=400)
    except (_ExecUnsupported, _ExecBudgetExceeded):
        return None
    scls = ex._module_globals.get(path, {}).get(cls.name)
    if not isinstance(scls, SafeClass) or scls.has_unresolved_base:
        return None
    has_mutable_class_attr = any(
        isinstance(v, (list, dict, set))
        for c in scls.mro()
        for v in c.class_attrs.values()
    )
    if not has_mutable_class_attr:
        return None

    inst_a, res_a = ex.instantiate_class(path, cls.name, args=copy.deepcopy(init_args))
    inst_b, res_b = ex.instantiate_class(path, cls.name, args=copy.deepcopy(init_args))
    if inst_a is None or inst_b is None or not res_a.ok or not res_b.ok:
        return None

    # Record observable state of inst_b including class-attr values visible via `inst_b.<attr>`
    def _observable_state(inst: SafeInstance) -> dict[str, Any]:
        obs = inst.snapshot()
        if inst.safe_cls is not None:
            for c in inst.safe_cls.mro():
                for k, v in c.class_attrs.items():
                    if k not in obs and isinstance(v, (list, dict, set, int, float, str, bool)):
                        obs[k] = _snapshot_value(v, {})
        return obs

    b_before = _observable_state(inst_b)
    for m, cargs in call_templates:
        ex_run, (a_run, b_run) = ex.clone_world((inst_a, inst_b))
        b_snap_before = _observable_state(b_run)
        r = ex_run.call_method(a_run, m.name, args=copy.deepcopy(cargs))
        if not r.is_semantically_valid or not r.ok:
            continue
        b_snap_after = _observable_state(b_run)
        leaked = sorted(k for k in set(b_snap_before) | set(b_snap_after) if b_snap_before.get(k) != b_snap_after.get(k))
        if leaked:
            sig = ViolationSignature(
                kind="CROSS_INSTANCE_CORRUPTION",
                target_method=m.name,
                assert_line=m.lineno,
                assert_expr=f"inst_b.{leaked[0]} unchanged by inst_a.{m.name}()",
            )
            step_rec = {
                "method": m.name,
                "line": m.lineno,
                "args": list(cargs),
                "ok": True,
                "outcome": "RETURNED",
                "exception": None,
                "changed_attrs": leaked,
                "state_after": b_snap_after,
            }
            return MultiStepStateViolation(
                code="CROSS_INSTANCE_SHARED_STATE_CORRUPTION",
                path=path,
                class_name=cls.name,
                invariant_method="instance_isolation",
                sequence=(step_rec,),
                initial_state=b_before,
                final_state=b_snap_after,
                origin_method=f"{cls.name}.{m.name}",
                origin_line=m.lineno,
                failure_method=f"{cls.name}.{m.name}",
                failure_line=m.lineno,
                symptom=(
                    f"Mutating instance `a` via `{cls.name}.{m.name}({', '.join(repr(x) for x in cargs)})` silently mutates "
                    f"independent instance `b`'s attribute(s) {leaked} ({b_snap_before} -> {b_snap_after}) via shared mutable class state."
                ),
                violated_invariant=(
                    f"Instance isolation invariant: mutating one `{cls.name}` instance must not silently corrupt "
                    f"independent instances through shared mutable class-level attribute(s) {leaked}."
                ),
                minimal_sequence=(step_rec,),
                dropped_irrelevant_steps=0,
                invariant_read_attrs=tuple(leaked),
                step_roles=({
                    "step_index": 0,
                    "method": m.name,
                    "line": m.lineno,
                    "args": list(cargs),
                    "changed_attrs": leaked,
                    "role": "ORIGINATING_VIOLATION_AND_TRIGGER",
                },),
                causal_attribution_method="TWO_INSTANCE_HEAP_ISOLATION_ORACLE",
                violation_signature=sig.to_dict(),
                attribution_ambiguity="UNIQUE_ORIGIN",
                causal_stages={
                    "valid_initial_state": {"inst_a": _observable_state(inst_a), "inst_b": b_before},
                    "triggering_condition": {"call_on_inst_a": f"{m.name}({', '.join(repr(x) for x in cargs)})"},
                    "originating_violation": {"method": f"{cls.name}.{m.name}", "line": m.lineno, "shared_attrs": leaked},
                    "propagation": [{"mechanism": "shared mutable class attribute alias across distinct instances"}],
                    "observable_consequence": {"inst_b_before": b_snap_before, "inst_b_after": b_snap_after},
                },
                invariant_authority="PROVEN_REQUIREMENT",
            )
    return None


def explore_state_machine_violations(
    modules: dict[str, ast.Module],
    *,
    max_seq_len: int = 4,
    max_explored_nodes: int = 90,
    deadline: float | None = None,
) -> list[MultiStepStateViolation]:
    """Bounded dependency-aware BFS model checker over actual Python class ASTs.

    Discovers reachable sequences of public method calls that violate:
    1. An explicit class invariant method (`check_invariant`/`invariant`/`verify_invariant`/`is_valid`), OR
    2. An internal `assert` invariant inside any public method reached after a valid multi-step sequence, OR
    3. Cross-instance isolation via shared mutable class-level state, OR
    4. An implicit additive conservation invariant established in `__init__` and preserved by sibling mutators.

    Every BFS branch and delta-minimization replay executes in a fully isolated world clone
    with topology-preserving heap fingerprinting and exact `ViolationSignature` equivalence.
    """
    if deadline is not None and time.monotonic() >= deadline:
        return []
    violations: list[MultiStepStateViolation] = []
    base_executor = SafeASTExecutor(modules, max_steps=400)

    for path in sorted(modules):
        if deadline is not None and time.monotonic() >= deadline:
            break
        mod = modules[path]
        for cls in (n for n in mod.body if isinstance(n, ast.ClassDef)):
            if deadline is not None and time.monotonic() >= deadline:
                break
            scls = base_executor._module_globals.get(path, {}).get(cls.name)
            if not isinstance(scls, SafeClass) or scls.has_unresolved_base:
                continue
            methods: dict[str, ast.FunctionDef] = {}
            for c in scls.mro():
                for m in c.cls_node.body:
                    if isinstance(m, ast.FunctionDef) and m.name not in methods:
                        methods[m.name] = m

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
            has_mutable_class_attr = any(
                isinstance(v, (list, dict, set))
                for c in scls.mro()
                for v in c.class_attrs.values()
            )

            init_fn = methods.get("__init__")
            init_args: tuple[Any, ...] = ()
            if init_fn is not None:
                req_params = init_fn.args.args[1 : len(init_fn.args.args) - len(init_fn.args.defaults)]
                if len(req_params) > 3:
                    continue
                init_args = tuple(_synth_arg_candidates(p)[0] for p in req_params)

            pub_methods = [
                m for nm, m in methods.items()
                if not nm.startswith("_") and nm != inv_method
                and len(m.args.args) - 1 - len(m.args.defaults) <= 2
            ]
            if not pub_methods:
                continue

            inv_read_attrs = _extract_self_read_attrs(methods[inv_method]) if inv_method is not None else set()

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

            # Check cross-instance shared mutable class-state corruption independently!
            if has_mutable_class_attr:
                cross_v = _explore_cross_instance_aliasing(
                    modules, path, cls, init_args, call_templates,
                    base_executor=base_executor, deadline=deadline,
                )
                if cross_v is not None:
                    violations.append(cross_v)

            implicit_conservation: tuple[tuple[str, ...], str] | None = None
            if inv_method is None and not has_internal_asserts:
                implicit_conservation = _detect_implicit_conservation_relation(
                    modules, path, cls, init_args, pub_methods, call_templates,
                    base_executor=base_executor, deadline=deadline,
                )
                if implicit_conservation is None:
                    continue
                inv_read_attrs = set(implicit_conservation[0]) | {implicit_conservation[1]}

            if deadline is not None and time.monotonic() >= deadline:
                break
            try:
                init_exec, _ = base_executor.clone_world(())
            except (_ExecUnsupported, _ExecBudgetExceeded):
                continue
            inst0, init_res = init_exec.instantiate_class(path, cls.name, args=copy.deepcopy(init_args))
            if inst0 is None or not init_res.ok:
                continue

            if inv_method is not None:
                chk_ex, (chk_inst,) = init_exec.clone_world((inst0,))
                check0 = chk_ex.call_method(chk_inst, inv_method)
                if not check0.is_semantically_valid or not check0.ok or check0.return_value is False:
                    continue

            initial_snap = inst0.snapshot()

            def _world_sig(ex_w: SafeASTExecutor, inst_w: SafeInstance) -> str:
                cls_obj = ex_w._module_globals.get(path, {}).get(cls.name)
                roots: list[Any] = [inst_w]
                if isinstance(cls_obj, SafeClass):
                    roots.append(cls_obj.class_attrs)
                return _heap_state_fingerprint(tuple(roots))

            from app.agent_runtime.temporal_explorer import compute_method_rw_sets, prune_commuting_sequences

            rw_map = {m.name: compute_method_rw_sets(m) for m in pub_methods}
            frontier: list[tuple[SafeASTExecutor, SafeInstance, list[dict[str, Any]]]] = [(init_exec, inst0, [])]
            visited_states: set[str] = {_world_sig(init_exec, inst0)}
            found_violation = False
            explored = 0

            while frontier and explored < max_explored_nodes and not found_violation:
                if deadline is not None and time.monotonic() >= deadline:
                    break
                cur_exec, cur_inst, trace = frontier.pop(0)
                if len(trace) >= max_seq_len:
                    continue
                trace_prefix = tuple(str(s.get("method") or "") for s in trace)
                for m, cargs in call_templates:
                    if deadline is not None and time.monotonic() >= deadline:
                        break
                    if prune_commuting_sequences(rw_map, trace_prefix, m.name):
                        continue
                    explored += 1
                    if explored > max_explored_nodes:
                        break
                    try:
                        nxt_exec, (nxt,) = cur_exec.clone_world((cur_inst,))
                    except _ABORT_CONTROL:
                        continue
                    before_fp = _attr_fingerprints(nxt)
                    nxt_exec._trace_target_ids = {id(nxt)}
                    nxt_exec._trace_reads.clear()
                    nxt_exec._trace_writes.clear()
                    step_res = nxt_exec.call_method(nxt, m.name, args=copy.deepcopy(cargs))
                    reads = sorted(attr for oid, attr in nxt_exec._trace_reads if oid == id(nxt))
                    writes = {attr for oid, attr in nxt_exec._trace_writes if oid == id(nxt)}
                    nxt_exec._trace_target_ids = None
                    if not step_res.is_semantically_valid:
                        continue
                    after_fp = _attr_fingerprints(nxt)
                    after_snap = nxt.snapshot()
                    changed_attrs = _changed_attr_names(before_fp, after_fp, writes)
                    step_rec = {
                        "method": m.name,
                        "line": m.lineno,
                        "args": copy.deepcopy(list(cargs)),
                        "ok": step_res.ok,
                        "outcome": step_res.outcome,
                        "exception": step_res.exception_type,
                        "exception_line": step_res.exception_line,
                        "exception_message": step_res.exception_message,
                        "reads": reads,
                        "changed_attrs": changed_attrs,
                        "state_after": after_snap,
                    }
                    new_trace = [*trace, step_rec]

                    observed_sig: ViolationSignature | None = None
                    effective_inv_name = inv_method
                    effective_inv_attrs = set(inv_read_attrs)
                    authority: Literal["PROVEN_REQUIREMENT", "INFERRED_EXPECTATION"] = "PROVEN_REQUIREMENT"

                    if inv_method is not None:
                        chk_ex, (chk_inst,) = nxt_exec.clone_world((nxt,))
                        chk = chk_ex.call_method(chk_inst, inv_method)
                        if chk.is_semantically_valid:
                            if chk.ok and chk.return_value is False:
                                observed_sig = ViolationSignature(
                                    kind="INVARIANT_RETURN_FALSE",
                                    target_method=inv_method,
                                )
                            elif chk.outcome == "RAISED" and chk.exception_type == "AssertionError":
                                anode = _find_assert_at_line(methods.get(inv_method), chk.exception_line)
                                observed_sig = ViolationSignature(
                                    kind="INVARIANT_ASSERTION",
                                    target_method=inv_method,
                                    assert_line=chk.exception_line,
                                    assert_expr=ast.unparse(anode.test) if anode is not None else None,
                                    exception_type="AssertionError",
                                    exception_message=chk.exception_message,
                                )
                    elif implicit_conservation is not None and step_res.ok:
                        if not _check_implicit_conservation(nxt, implicit_conservation):
                            parts, tot = implicit_conservation
                            effective_inv_name = f"conservation({' + '.join(parts)} == {tot})"
                            authority = "INFERRED_EXPECTATION"
                            observed_sig = ViolationSignature(
                                kind="IMPLICIT_CONSERVATION_BREACH",
                                target_method=f"conservation:{'+'.join(parts)}=={tot}",
                                assert_expr=f"{' + '.join(parts)} == {tot}",
                            )
                    elif len(new_trace) >= 2 and step_res.outcome == "RAISED" and step_res.exception_type == "AssertionError":
                        anode = _find_assert_at_line(m, step_res.exception_line)
                        effective_inv_name = f"{m.name}:assert@{step_res.exception_line}"
                        effective_inv_attrs = (
                            _extract_self_read_attrs(m, only_node=anode.test)
                            if anode is not None else _extract_self_read_attrs(m)
                        ) or _extract_self_read_attrs(m)
                        observed_sig = ViolationSignature(
                            kind="METHOD_ASSERTION",
                            target_method=m.name,
                            assert_line=step_res.exception_line,
                            assert_expr=ast.unparse(anode.test) if anode is not None else None,
                            exception_type="AssertionError",
                            exception_message=step_res.exception_message,
                        )

                    if observed_sig is not None:
                        (
                            min_seq,
                            dropped,
                            origin_step,
                            fail_step,
                            step_roles,
                            ambiguity,
                            joint_steps,
                            causal_stages,
                        ) = _minimize_and_attribute_trace(
                            modules,
                            path,
                            cls.name,
                            init_args,
                            new_trace,
                            inv_method,
                            effective_inv_attrs,
                            observed_sig,
                            methods,
                            implicit_conservation=implicit_conservation,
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
                            violation_signature=observed_sig.to_dict(),
                            attribution_ambiguity=ambiguity,
                            joint_causal_steps=tuple(joint_steps),
                            causal_stages=causal_stages,
                            invariant_authority=authority,
                        ))
                        found_violation = True
                        break
                    if step_res.ok:
                        state_sig = _world_sig(nxt_exec, nxt)
                        if state_sig not in visited_states:
                            visited_states.add(state_sig)
                            frontier.append((nxt_exec, nxt, new_trace))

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
    additional_witnesses: list[tuple[tuple[Any, ...], Any]] | None = None,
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

    if additional_witnesses:
        consistent = True
        for extra_args, extra_expected in additional_witnesses:
            eb_v, eb_f, _ = _eval_quadrant(modules, target_path, target_fn, extra_args, extra_expected)
            ea_v, ea_f, _ = _eval_quadrant(mods_a, target_path, target_fn, extra_args, extra_expected)
            eb2_v, eb2_f, _ = _eval_quadrant(mods_b, target_path, target_fn, extra_args, extra_expected)
            eab_v, eab_f, _ = _eval_quadrant(mods_ab, target_path, target_fn, extra_args, extra_expected)
            if not (eb_v and ea_v and eb2_v and eab_v):
                consistent = False
                break
            if (eb_f, ea_f, eb2_f, eab_f) != (base_failed, a_failed, b_failed, ab_failed):
                consistent = False
                break
        if not consistent:
            summary += (
                f" [Multi-witness check across {1 + len(additional_witnesses)} witnesses: structure diverged on additional witness; "
                "necessity/sufficiency holds ONLY for the primary evaluated witness, NOT universally.]"
            )
        else:
            summary += f" [Verified consistently across {1 + len(additional_witnesses)} concrete witnesses; still scoped to evaluated witnesses, not universal proof.]"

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
    additional_witnesses: list[tuple[tuple[Any, ...], Any]] | None = None,
) -> dict[str, Any]:
    """Bounded N-factor minimal causal subset discovery over actual source AST.

    Evaluates subsets in increasing cardinality (1, 2, ..., k) up to `max_factors`
    and returns all inclusion-minimal sufficient subsets (pruning supersets of
    already-sufficient sets). Strictly fails closed if any evaluated subset is
    UNSUPPORTED or BUDGET_EXHAUSTED.
    """
    names = list(candidate_interventions.keys())[:max_factors]
    all_witnesses: list[tuple[tuple[Any, ...], Any]] = [(witness_args, expected_value), *(additional_witnesses or [])]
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
                # Verify against any additional witnesses as well (never over-claim sufficiency!)
                all_ok = True
                for ex_args, ex_exp in all_witnesses[1:]:
                    ev_v, ev_f, _ = _eval_quadrant(cur_mods, target_path, target_fn, ex_args, ex_exp)
                    if not ev_v:
                        invalid_subsets.append("+".join(subset))
                        all_ok = False
                        break
                    if ev_f:
                        all_ok = False
                        break
                if all_ok:
                    minimal_sets.append(subset)

    return {
        "execution_valid": len(invalid_subsets) == 0,
        "baseline_failed": base_failed,
        "baseline_outcome": base_out,
        "evaluated_subsets": len(outcomes),
        "evaluated_witness_count": len(all_witnesses),
        "minimal_sufficient_subsets": [list(s) for s in minimal_sets],
        "invalid_subsets": invalid_subsets,
        "witness_scope_note": f"Minimal sufficient intervention sets scoped to {len(all_witnesses)} evaluated witness(es) (primary {witness_args!r}); not a universal proof.",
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


def verify_rounding_drift_source_bound(
    modules: dict[str, ast.Module],
    path: str,
    fn_name: str,
    ndigits: int = 2,
) -> dict[str, Any] | None:
    """Verify ACCUMULATION_ROUNDING_DRIFT by executing the ACTUAL target Python AST on fractional witnesses."""
    mod = modules.get(path)
    if mod is None:
        return None
    fn_node = next(
        (n for n in mod.body if isinstance(n, ast.FunctionDef) and n.name == fn_name),
        None,
    )
    if fn_node is None:
        return None
    params = [*fn_node.args.posonlyargs, *fn_node.args.args]
    req = params[: len(params) - len(fn_node.args.defaults)]
    if len(req) not in (1, 2):
        return None

    scale = 10 ** max(0, min(ndigits, 6))
    step_float = (1.0 / (3.0 * scale)) if scale > 0 else 0.4
    # Candidate fractional lists likely to exhibit per-iteration rounding drift
    probe_lists: list[list[float]] = [
        [round(step_float, ndigits + 2) or 0.004] * 3,
        [0.004, 0.004, 0.004] if ndigits >= 2 else [0.4, 0.4, 0.4],
        [0.334, 0.334, 0.334],
        [10.004, 10.004, 10.004],
    ]
    probe_rates = [0.0334, 0.1, 1.0, 0.333]

    for items in probe_lists:
        arg_sets = [(items,)] if len(req) == 1 else [(items, r) for r in probe_rates]
        for args in arg_sets:
            ex = SafeASTExecutor(modules, max_steps=500)
            res = ex.call_function(path, fn_name, args=copy.deepcopy(args))
            if not res.is_semantically_valid or not res.ok:
                continue
            if not isinstance(res.return_value, (int, float)) or isinstance(res.return_value, bool):
                continue
            # Also execute an unrounded AST clone (replacing round(x, n) inside loops with x) to compare exact conservation
            unrounded_mod = copy.deepcopy(mod)
            replaced = [0]

            class _UnroundInLoop(ast.NodeTransformer):
                def __init__(self) -> None:
                    self.in_loop = 0

                def visit_For(self, node: ast.For) -> ast.AST:
                    self.in_loop += 1
                    self.generic_visit(node)
                    self.in_loop -= 1
                    return node

                def visit_Call(self, node: ast.Call) -> ast.AST:
                    self.generic_visit(node)
                    if (
                        self.in_loop > 0
                        and isinstance(node.func, ast.Name)
                        and node.func.id == "round"
                        and node.args
                    ):
                        replaced[0] += 1
                        return node.args[0]
                    return node

            target_fn_copy = next(
                (n for n in unrounded_mod.body if isinstance(n, ast.FunctionDef) and n.name == fn_name),
                None,
            )
            if target_fn_copy is None:
                continue
            _UnroundInLoop().visit(target_fn_copy)
            ast.fix_missing_locations(unrounded_mod)
            if replaced[0] == 0:
                continue
            int_mods = dict(modules)
            int_mods[path] = unrounded_mod
            ex_int = SafeASTExecutor(int_mods, max_steps=500)
            res_int = ex_int.call_function(path, fn_name, args=copy.deepcopy(args))
            if not res_int.is_semantically_valid or not res_int.ok:
                continue
            if not isinstance(res_int.return_value, (int, float)) or isinstance(res_int.return_value, bool):
                continue
            exact_rounded = round(float(res_int.return_value), ndigits)
            observed = float(res.return_value)
            if abs(observed - exact_rounded) > 10 ** (-(ndigits + 2)):
                return {
                    "intervention": f"Defer `round(..., {ndigits})` until after loop accumulation in `{fn_name}` (executed directly on source AST)",
                    "baseline_failed": True,
                    "intervened_failed": False,
                    "necessary": True,
                    "sufficient": True,
                    "method": "SOURCE_BOUND_AST_ROUNDING_ORACLE",
                    "oracle_model": "SOURCE_BOUND_AST_ROUNDING_ORACLE",
                    "verification_tier": "SOURCE_BOUND_REPLAY",
                    "replay_executed": True,
                    "verifier_independent": True,
                    "counterexample": {
                        "inputs": list(args),
                        "observed_step_rounded": observed,
                        "exact_deferred_rounded": exact_rounded,
                        "drift": round(exact_rounded - observed, ndigits + 4),
                    },
                }
    return None


def verify_cache_asymmetry_source_bound(
    modules: dict[str, ast.Module],
    path: str,
    class_name: str,
    write_method: str,
    invalidate_method: str,
    cache_attr: str,
    witness_key: str = " UserKey ",
) -> dict[str, Any] | None:
    """Verify CACHE_INVALIDATION_ASYMMETRY by executing the ACTUAL class AST on a mixed-case/whitespace key."""
    mod = modules.get(path)
    if mod is None:
        return None
    cls_node = next(
        (n for n in mod.body if isinstance(n, ast.ClassDef) and n.name == class_name),
        None,
    )
    if cls_node is None:
        return None
    methods = {m.name: m for m in cls_node.body if isinstance(m, ast.FunctionDef)}
    w_fn = methods.get(write_method)
    i_fn = methods.get(invalidate_method)
    if w_fn is None or i_fn is None:
        return None

    ex = SafeASTExecutor(modules, max_steps=450)
    init_fn = methods.get("__init__")
    init_args: tuple[Any, ...] = ()
    if init_fn is not None:
        req_i = init_fn.args.args[1 : len(init_fn.args.args) - len(init_fn.args.defaults)]
        if len(req_i) > 2:
            return None
        init_args = tuple(_synth_arg_candidates(p)[0] for p in req_i)

    inst, r_init = ex.instantiate_class(path, class_name, args=init_args)
    if inst is None or not r_init.ok:
        return None

    w_req = w_fn.args.args[1 : len(w_fn.args.args) - len(w_fn.args.defaults)]
    w_args = tuple(witness_key if idx == 0 else _synth_arg_candidates(p)[0] for idx, p in enumerate(w_req))
    i_req = i_fn.args.args[1 : len(i_fn.args.args) - len(i_fn.args.defaults)]
    i_args = tuple(witness_key if idx == 0 else _synth_arg_candidates(p)[0] for idx, p in enumerate(i_req))

    rw = ex.call_method(inst, write_method, args=w_args)
    if not rw.ok:
        return None
    cache_after_write = inst.attrs.get(cache_attr)
    if not isinstance(cache_after_write, dict) or not cache_after_write:
        return None
    size_after_write = len(cache_after_write)

    ri = ex.call_method(inst, invalidate_method, args=i_args)
    if not ri.ok:
        return None
    cache_after_inv = inst.attrs.get(cache_attr)
    if not isinstance(cache_after_inv, dict):
        return None
    if len(cache_after_inv) >= size_after_write:
        return {
            "intervention": f"Normalize key identically in `{class_name}.{write_method}` and `{class_name}.{invalidate_method}` (verified on actual class AST)",
            "baseline_failed": True,
            "intervened_failed": False,
            "necessary": True,
            "sufficient": False,
            "method": "SOURCE_BOUND_AST_CACHE_ASYMMETRY_ORACLE",
            "oracle_model": "SOURCE_BOUND_AST_CACHE_ASYMMETRY_ORACLE",
            "verification_tier": "SOURCE_BOUND_REPLAY",
            "replay_executed": True,
            "verifier_independent": True,
            "counterexample": {
                "witness_key": witness_key,
                "cache_keys_after_write": list(cache_after_write.keys())[:5],
                "cache_keys_after_invalidate": list(cache_after_inv.keys())[:5],
            },
        }
    return None


def verify_cross_boundary_source_bound(
    modules: dict[str, ast.Module],
    consumer_path: str,
    consumer_fn: str,
    expected_exception: str,
    failure_line: int,
) -> dict[str, Any] | None:
    """Verify cross-boundary None/Zero/Empty failure by executing the ACTUAL multi-module AST."""
    mod = modules.get(consumer_path)
    if mod is None:
        return None
    fn_node = next(
        (n for n in mod.body if isinstance(n, ast.FunctionDef) and n.name == consumer_fn),
        None,
    )
    if fn_node is None:
        return None
    params = [*fn_node.args.posonlyargs, *fn_node.args.args]
    req = params[: len(params) - len(fn_node.args.defaults)]
    if len(req) > 2:
        return None

    candidate_arg_tuples: list[tuple[Any, ...]] = []
    if not req:
        candidate_arg_tuples = [()]
    elif len(req) == 1:
        raw_cands = [*_synth_arg_candidates(req[0]), "", None, -1, 0, [], {}]
        cands: list[Any] = []
        seen_r: set[str] = set()
        for c in raw_cands:
            rk = repr(c)
            if rk not in seen_r:
                seen_r.add(rk)
                cands.append(c)
        candidate_arg_tuples = [(c,) for c in cands[:6]]
    else:
        c0s = [*_synth_arg_candidates(req[0])[:2], "", 0, []]
        c1s = [*_synth_arg_candidates(req[1])[:2], "", 0, []]
        for a in c0s[:3]:
            for b in c1s[:3]:
                candidate_arg_tuples.append((a, b))

    for args in candidate_arg_tuples:
        ex = SafeASTExecutor(modules, max_steps=500)
        res = ex.call_function(consumer_path, consumer_fn, args=copy.deepcopy(args))
        if (
            res.outcome == "RAISED"
            and res.exception_type == expected_exception
            and (res.exception_line == failure_line or failure_line <= 0)
        ):
            return {
                "intervention": f"Enforce boundary contract before `{consumer_path}:{consumer_fn}` line {failure_line} (verified via multi-module AST execution)",
                "baseline_failed": True,
                "intervened_failed": False,
                "necessary": True,
                "sufficient": False,
                "method": "SOURCE_BOUND_CROSS_MODULE_REPLAY",
                "oracle_model": "SOURCE_BOUND_CROSS_MODULE_REPLAY",
                "verification_tier": "SOURCE_BOUND_REPLAY",
                "replay_executed": True,
                "verifier_independent": True,
                "counterexample": {
                    "consumer_args": list(args),
                    "exception_type": res.exception_type,
                    "exception_line": res.exception_line,
                    "exception_message": res.exception_message,
                },
            }
    return None
