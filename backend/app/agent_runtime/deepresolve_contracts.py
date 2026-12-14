"""General, source-attested static contract proofs and disprovals for Python modules.

Every certificate and disproval is derived strictly from pinned module ASTs,
verified control-flow dominance, reaching-definitions invariance, binding-identity
checks, and closed side-effect-free operational semantics. Repository code is
never imported or executed.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from itertools import islice

from app.agent_runtime.deepresolve_numeric_witness import (
    MAX_AST,
    Replay,
    _declarations,
    _samples,
    valid_numeric_witness,
)
from app.agent_runtime.deepresolve_output import (
    _attested_module,
    _body,
    _compiles,
    _guarded_use,
    _marker,
    _split_receiver,
)
from app.execution.cooperative import check_stop_requested

_IO_STREAM_BASES = frozenset({"BytesIO", "StringIO", "BufferedIOBase", "TextIOBase", "IOBase"})
_MUTATING_METHODS = frozenset({
    "append", "appendleft", "clear", "extend", "extendleft", "insert",
    "pop", "popitem", "popleft", "remove", "reverse", "rotate", "setdefault",
    "sort", "update",
})


@dataclass(frozen=True)
class ContractProof:
    code: str
    function: str
    line: int
    column: int
    condition: str
    dependency_lines: tuple[int, ...]
    certificate: dict


@dataclass(frozen=True)
class ContractDisproval:
    code: str
    function: str
    line: int
    column: int
    assumption: str
    support_lines: tuple[int, ...]


# =============================================================================
# Shared Soundness Helpers (Binding Identity, Reaching Definitions, Dominance)
# =============================================================================

def _module_bound_names(module: ast.Module) -> set[str]:
    """All top-level bindings (defs, classes, imports, assignments) that may shadow builtins."""
    names: set[str] = set()
    for stmt in module.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(stmt.name)
        elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
            for alias in stmt.names:
                names.add(alias.asname or alias.name.split(".", 1)[0])
        elif isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                names.update(_target_names(target))
        elif isinstance(stmt, ast.AnnAssign):
            names.update(_target_names(stmt.target))
    return names


def _target_names(target: ast.AST) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(target):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            names.add(node.id)
    return names


def _fn_local_bindings(fn: ast.FunctionDef) -> set[str]:
    """Every parameter, local store, delete, import, or nested def name inside fn."""
    names = {
        a.arg for a in (
            *fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs,
            *(a for a in (fn.args.vararg, fn.args.kwarg) if a is not None),
        )
    }
    for node in ast.walk(fn):
        if node is fn:
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            names.add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                names.add(alias.asname or alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ExceptHandler) and node.name:
            names.add(node.name)
    return names


def _builtin_unshadowed(name: str, module_names: set[str], fn_bindings: set[str]) -> bool:
    return name not in module_names and name not in fn_bindings


def _expr_roots(node: ast.AST) -> set[str]:
    """Return root identifier names referenced by an expression (for aliasing/mutation checks)."""
    roots: set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Load):
            roots.add(child.id)
    return roots


def _root_name(node: ast.AST) -> str | None:
    cur = node
    while isinstance(cur, (ast.Attribute, ast.Subscript)):
        cur = cur.value
    return cur.id if isinstance(cur, ast.Name) else None


def _stmts_write_or_mutate(stmts: list[ast.stmt], tracked_names: set[str], tracked_attrs: set[tuple[str, str]] = frozenset()) -> bool:
    """Return True if any statement in stmts could write, delete, or mutate any tracked variable/attr."""
    for stmt in stmts:
        for node in ast.walk(stmt):
            if isinstance(node, (ast.Global, ast.Nonlocal)):
                if tracked_names.intersection(node.names):
                    return True
            elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                if node.id in tracked_names:
                    return True
            elif isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
                root = _root_name(node.value)
                if root in tracked_names or (isinstance(node.value, ast.Name) and (node.value.id, node.attr) in tracked_attrs):
                    return True
            elif isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)):
                if _root_name(node.value) in tracked_names:
                    return True
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                recv_root = _root_name(node.func.value)
                if node.func.attr in _MUTATING_METHODS and recv_root in tracked_names:
                    return True
                # If a tracked object attribute (e.g. self._history) is read, any call on self.<other>()
                # between guard and use could mutate self._history — fail closed.
                if tracked_attrs and isinstance(node.func.value, ast.Name):
                    if any(owner == node.func.value.id for owner, _ in tracked_attrs):
                        return True
    return False


def _expr_has_walrus_on(node: ast.AST, tracked_names: set[str]) -> bool:
    return any(
        isinstance(child, ast.NamedExpr) and isinstance(child.target, ast.Name) and child.target.id in tracked_names
        for child in ast.walk(node)
    )


def _is_constant_falsy(test: ast.AST) -> bool:
    return isinstance(test, ast.Constant) and not bool(test.value)


def _branch_terminates(stmts: list[ast.stmt]) -> bool:
    if not stmts:
        return False
    for stmt in stmts:
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            return True
        if isinstance(stmt, ast.If) and stmt.orelse and _branch_terminates(stmt.body) and _branch_terminates(stmt.orelse):
            return True
    return False


def _node_caught_by_try(fn: ast.AST, target_node: ast.AST, caught_names: set[str]) -> bool:
    """Return True if target_node lies inside a Try body whose handlers catch any name in caught_names."""
    catch_all = caught_names | {"Exception", "BaseException"}

    def _handler_catches(handler: ast.ExceptHandler) -> bool:
        if handler.type is None:
            return True
        for child in ast.walk(handler.type):
            if isinstance(child, ast.Name) and child.id in catch_all:
                return True
        return False

    def _walk(node: ast.AST, inside_caught: bool) -> bool:
        if node is target_node:
            return inside_caught
        if isinstance(node, ast.Try):
            catches = inside_caught or any(_handler_catches(h) for h in node.handlers)
            for s in node.body:
                if _walk(s, catches):
                    return True
            for h in node.handlers:
                if _walk(h, inside_caught):
                    return True
            for s in (*node.orelse, *node.finalbody):
                if _walk(s, inside_caught):
                    return True
            return False
        for child in ast.iter_child_nodes(node):
            if _walk(child, inside_caught):
                return True
        return False

    return _walk(fn, False)


def _has_documented_contract(fn: ast.FunctionDef) -> tuple[ast.Expr | None, str]:
    doc_node, _ = _body(fn.body)
    if doc_node is None:
        return None, ""
    text = doc_node.value.value
    has_contract = (
        ">>>" in text
        or ("Args:" in text and ("Returns:" in text or "Yields:" in text or fn.returns is not None))
        or ("Parameters" in text and "Returns" in text)
    )
    return (doc_node if has_contract else None), text


def _is_nonneg_max(node: ast.AST, max_unshadowed: bool) -> bool:
    if not (max_unshadowed and isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id == "max" and not node.keywords and len(node.args) == 2):
        return False
    return any(isinstance(arg, ast.Constant) and type(arg.value) is int and arg.value >= 0 for arg in node.args)


# =============================================================================
# 1. Dynamic Format Precision Contracts
# =============================================================================

def _format_precision_contracts(module: ast.Module, raw: bytes, source, revision: str, mod_names: set[str]):
    """Prove or disprove negative dynamic format precision on documented functions."""
    declarations = _declarations(module)
    proofs: list[ContractProof] = []
    disprovals: list[ContractDisproval] = []

    for fn in (n for n in module.body if isinstance(n, ast.FunctionDef) and not n.decorator_list):
        doc_node, doc_text = _has_documented_contract(fn)
        if doc_node is None:
            continue
        nodes = list(ast.walk(fn))
        if any(isinstance(n, (ast.Global, ast.Nonlocal)) for n in nodes):
            continue
        fn_bindings = _fn_local_bindings(fn)
        if not _builtin_unshadowed("format", mod_names, fn_bindings):
            continue
        format_calls = [
            n for n in nodes
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "format"
            and len(n.args) == 2 and isinstance(n.args[1], ast.BinOp) and isinstance(n.args[1].op, ast.Mod)
            and isinstance(n.args[1].left, ast.Constant) and isinstance(n.args[1].left.value, str)
            and re.search(r"\.%[di][eEfFgG]", n.args[1].left.value)
        ]
        if not format_calls:
            continue
        args = (*fn.args.posonlyargs, *fn.args.args)
        fn_max_safe = _builtin_unshadowed("max", mod_names, fn_bindings)

        for call in format_calls:
            check_stop_requested()
            rhs = call.args[1].right
            if _is_nonneg_max(rhs, fn_max_safe):
                disprovals.append(ContractDisproval(
                    code="NEGATIVE_FORMAT_PRECISION",
                    function=fn.name,
                    line=call.lineno,
                    column=call.col_offset,
                    assumption="Unshadowed built-in max(0, ...) clamps the format precision non-negative.",
                    support_lines=(doc_node.lineno, call.lineno),
                ))
                continue

            if _node_caught_by_try(fn, call, {"ValueError"}):
                continue

            best = None
            for values in _samples(fn, {"NEGATIVE_FORMAT_PRECISION"}):
                check_stop_requested()
                replay = Replay(declarations, fn, values)
                witness = replay.run()
                if witness is None or witness.get("code") != "NEGATIVE_FORMAT_PRECISION" or witness.get("line") != call.lineno:
                    continue
                spec = call.args[1].left.value % witness["precision"]
                try:
                    format(1.0, spec)
                    continue
                except ValueError as exc:
                    err_msg = str(exc)
                pos_prec = all(
                    v > 0 for k, v in values.items()
                    if type(v) is int and k != args[0].arg
                )
                candidate = (values, witness, replay.trace, spec, err_msg, pos_prec)
                if best is None or (pos_prec and not best[5]):
                    best = candidate
                    if pos_prec:
                        break
            if best is None:
                continue
            values, witness, trace, spec, err_msg, pos_prec = best
            if not pos_prec and re.search(r"\bprecision\s*(?:>|>=)\s*0|\bpositive\b", doc_text, re.I):
                continue
            witness_record = {
                **witness,
                "function": fn.name,
                "dependency_lines": sorted(set(trace) | {doc_node.lineno} - {call.lineno}),
            }
            if not valid_numeric_witness(witness_record, source.end):
                continue
            inputs = {k: (v if isinstance(v, (int, float, str, bool, type(None))) else repr(v)) for k, v in values.items()}
            cert = {
                "revision": revision, "path": source.path, "blob": source.blob, "sha256": source.sha256,
                "function": fn.name, "line": call.lineno, "column": call.col_offset,
                "contract": {"kind": "NEGATIVE_FORMAT_PRECISION", "start": doc_node.lineno, "end": doc_node.end_lineno},
                "inputs": inputs, "precision": witness["precision"], "specifier": spec,
                "exception": f"ValueError: {err_msg}", "path_lines": trace,
                "assumptions": ["Documented function entry with unshadowed built-in format and math bindings"],
            }
            proofs.append(ContractProof(
                code="NEGATIVE_FORMAT_PRECISION",
                function=fn.name,
                line=call.lineno,
                column=call.col_offset,
                condition=(
                    f"With documented inputs {inputs}, the format specifier evaluates to {spec!r} "
                    f"(precision {witness['precision']}), which built-in format() rejects with ValueError."
                ),
                dependency_lines=tuple(sorted(set(trace) | {doc_node.lineno} - {call.lineno})),
                certificate=cert,
            ))
    return proofs, disprovals


# =============================================================================
# 2. Large Integer IEEE-754 Rounding Contracts
# =============================================================================

def _test_implies_isinstance_str(test: ast.AST, var_name: str) -> bool:
    """True iff `test` holding guarantees isinstance(var_name, str) (positive conjuncts only)."""
    if (isinstance(test, ast.Call) and isinstance(test.func, ast.Name) and test.func.id == "isinstance"
            and not test.keywords and len(test.args) == 2
            and isinstance(test.args[0], ast.Name) and test.args[0].id == var_name
            and isinstance(test.args[1], ast.Name) and test.args[1].id == "str"):
        return True
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        return any(_test_implies_isinstance_str(v, var_name) for v in test.values)
    return False


def _large_integer_contracts(module: ast.Module, raw: bytes, source, revision: str, mod_names: set[str]):
    """Prove or disprove IEEE-754 float narrowing at exact radix boundaries."""
    declarations = _declarations(module)
    proofs: list[ContractProof] = []
    disprovals: list[ContractDisproval] = []

    for fn in (n for n in module.body if isinstance(n, ast.FunctionDef) and not n.decorator_list):
        doc_node, doc_text = _has_documented_contract(fn)
        if doc_node is None:
            continue
        nodes = list(ast.walk(fn))
        if any(isinstance(n, (ast.Global, ast.Nonlocal)) for n in nodes):
            continue
        fn_bindings = _fn_local_bindings(fn)
        if not _builtin_unshadowed("float", mod_names, fn_bindings):
            continue
        args = (*fn.args.posonlyargs, *fn.args.args)
        if not args:
            continue
        first_arg = args[0].arg
        float_calls = [
            n for n in nodes
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "float"
            and not n.keywords and len(n.args) == 1
            and isinstance(n.args[0], ast.Name) and n.args[0].id == first_arg
        ]
        if not float_calls:
            continue
        accepts_int = (
            re.search(r"\bint\b|\binteger\b", doc_text, re.I) is not None
            or re.search(r">>>\s*\w+\(\s*-?\d+", doc_text) is not None
        )
        if not accepts_int:
            continue

        # Sound dominance + reaching-definitions check for isinstance(first_arg, str) guard.
        builtins_safe = (
            _builtin_unshadowed("isinstance", mod_names, fn_bindings)
            and _builtin_unshadowed("str", mod_names, fn_bindings)
        )
        guarded_str_lines: set[int] = set()
        if builtins_safe:
            for stmt in nodes:
                if isinstance(stmt, ast.If) and _test_implies_isinstance_str(stmt.test, first_arg):
                    if _expr_has_walrus_on(stmt.test, {first_arg}):
                        continue
                    for idx, body_stmt in enumerate(stmt.body):
                        # Must have zero prior reassignments to first_arg in stmt.body before this statement.
                        if _stmts_write_or_mutate(stmt.body[:idx], {first_arg}):
                            break
                        for child in ast.walk(body_stmt):
                            if isinstance(child, ast.Call) and child in float_calls:
                                guarded_str_lines.add(child.lineno)

        for call in float_calls:
            check_stop_requested()
            if call.lineno in guarded_str_lines:
                disprovals.append(ContractDisproval(
                    code="LARGE_INTEGER_ROUNDING",
                    function=fn.name,
                    line=call.lineno,
                    column=call.col_offset,
                    assumption="Unshadowed isinstance(value, str) strictly dominates float(value) with no intervening reassignment.",
                    support_lines=(doc_node.lineno, call.lineno),
                ))
                continue
            found = None
            for values in _samples(fn, {"LARGE_INTEGER_ROUNDING"}):
                check_stop_requested()
                replay = Replay(declarations, fn, values)
                replay.run()
                if not (replay.conversion and replay.branches):
                    continue
                narrowed_at, original, converted = replay.conversion
                if narrowed_at != call.lineno or not (type(original) is int and abs(original) >= 2**53 and int(float(original)) == converted != original):
                    continue
                exact = Replay(declarations, fn, values, exact=True)
                exact.run()
                if exact.conversion != replay.conversion:
                    continue
                for (line, actual, stop), (exact_line, alternative, _) in zip(replay.branches, exact.branches):
                    if line != exact_line:
                        break
                    if actual != alternative and line > narrowed_at:
                        found = (values, original, converted, line, actual, alternative, replay.trace[:stop])
                        break
                if found is not None:
                    break
            if found is None:
                continue
            values, original, converted, comp_line, actual_branch, exact_branch, trace = found
            cert = {
                "revision": revision, "path": source.path, "blob": source.blob, "sha256": source.sha256,
                "function": fn.name, "line": call.lineno, "column": call.col_offset,
                "contract": {"kind": "LARGE_INTEGER_ROUNDING", "start": doc_node.lineno, "end": doc_node.end_lineno},
                "original_integer": str(original), "rounded_integer": str(converted),
                "comparison_line": comp_line, "observed_branch": actual_branch, "exact_branch": exact_branch,
                "path_lines": trace,
                "assumptions": ["Documented integer input evaluated under IEEE-754 float narrowing vs exact integer arithmetic"],
            }
            proofs.append(ContractProof(
                code="LARGE_INTEGER_ROUNDING",
                function=fn.name,
                line=call.lineno,
                column=call.col_offset,
                condition=(
                    f"Converting documented integer {original} to float narrows it to {converted}, "
                    f"inverting the unit-boundary comparison at line {comp_line} ({actual_branch} vs exact {exact_branch})."
                ),
                dependency_lines=tuple(sorted(set(trace) | {doc_node.lineno, comp_line} - {call.lineno})),
                certificate=cert,
            ))
    return proofs, disprovals


# =============================================================================
# 3. Negative Timedelta Magnitude Normalization Disprovals
# =============================================================================

def _timedelta_disprovals(module: ast.Module, mod_names: set[str]):
    """Emit disproval when unconditional abs(delta) dominates all subsequent .days/.seconds reads."""
    disprovals: list[ContractDisproval] = []
    for fn in (n for n in module.body if isinstance(n, ast.FunctionDef) and not n.decorator_list):
        fn_bindings = _fn_local_bindings(fn)
        if not _builtin_unshadowed("abs", mod_names, fn_bindings):
            continue
        abs_idx = None
        abs_line = None
        delta_var = None
        for idx, stmt in enumerate(fn.body):
            if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name)
                    and isinstance(stmt.value, ast.Call) and isinstance(stmt.value.func, ast.Name)
                    and stmt.value.func.id == "abs" and not stmt.value.keywords and len(stmt.value.args) == 1
                    and isinstance(stmt.value.args[0], ast.Name)
                    and stmt.value.args[0].id == stmt.targets[0].id):
                abs_idx = idx
                abs_line = stmt.lineno
                delta_var = stmt.targets[0].id
                break
        if abs_idx is None or abs_line is None or delta_var is None:
            continue
        # Sound reaching-definitions check: delta_var must NEVER be reassigned/deleted after abs(delta),
        # and no earlier reads of delta.days/delta.seconds may precede abs(delta).
        earlier_reads = any(
            isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)
            and n.value.id == delta_var and n.attr in {"days", "seconds"}
            for s in fn.body[:abs_idx] for n in ast.walk(s)
        )
        if earlier_reads:
            continue
        after_stmts = fn.body[abs_idx + 1:]
        if _stmts_write_or_mutate(after_stmts, {delta_var}):
            continue
        has_separate_abs = any(
            isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "abs"
            and len(n.args) == 1 and isinstance(n.args[0], ast.Attribute)
            and isinstance(n.args[0].value, ast.Name) and n.args[0].value.id == delta_var
            and n.args[0].attr in {"days", "seconds"}
            for s in after_stmts for n in ast.walk(s)
        )
        read_lines = sorted({
            n.lineno for s in after_stmts for n in ast.walk(s)
            if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)
            and n.value.id == delta_var and n.attr in {"days", "seconds"}
        })
        if read_lines and not has_separate_abs:
            disprovals.append(ContractDisproval(
                code="NEGATIVE_TIMEDELTA_NORMALIZATION",
                function=fn.name,
                line=abs_line,
                column=0,
                assumption="Unshadowed abs(delta) dominates all delta.days/delta.seconds reads with zero subsequent reassignment.",
                support_lines=tuple(sorted({abs_line, *read_lines})),
            ))
    return disprovals


# =============================================================================
# 4. Dependent Stream Finalization Ordering
# =============================================================================

def _io_base_name(node: ast.AST, io_aliases: set[str], direct_io: set[str]) -> str | None:
    if isinstance(node, ast.Name) and node.id in direct_io:
        return node.id
    if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
            and node.value.id in io_aliases and node.attr in _IO_STREAM_BASES):
        return node.attr
    return None


def _is_guarded_by_closed_check(hook: ast.FunctionDef, target_call: ast.Call, self_name: str, attr_name: str) -> bool:
    """Return True if target_call is inside an `if` that checks `self.<attr>.closed`."""
    def _mentions_closed(test: ast.AST) -> bool:
        return any(
            isinstance(n, ast.Attribute) and n.attr == "closed"
            and isinstance(n.value, ast.Attribute) and n.value.attr == attr_name
            and isinstance(n.value.value, ast.Name) and n.value.value.id == self_name
            for n in ast.walk(test)
        )

    def _walk(node: ast.AST, guarded: bool) -> bool:
        if node is target_call:
            return guarded
        if isinstance(node, ast.If):
            now_guarded = guarded or _mentions_closed(node.test)
            return any(_walk(s, now_guarded) for s in (*node.body, *node.orelse))
        return any(_walk(c, guarded) for c in ast.iter_child_nodes(node))

    return _walk(hook, False)


def _stream_finalization_contracts(module: ast.Module, raw: bytes, source, revision: str, mod_names: set[str]):
    """Detect composite owners holding dependent io streams without verified __del__ close ordering."""
    io_aliases: set[str] = set()
    direct_io: set[str] = set()
    for stmt in module.body:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                if alias.name == "io":
                    io_aliases.add(alias.asname or "io")
        elif isinstance(stmt, ast.ImportFrom) and stmt.module == "io" and stmt.level == 0:
            for alias in stmt.names:
                if alias.name in _IO_STREAM_BASES:
                    direct_io.add(alias.asname or alias.name)
    if not (io_aliases or direct_io):
        return [], []

    classes = {n.name: n for n in module.body if isinstance(n, ast.ClassDef)}
    wrappers: dict[str, tuple[str, list[int]]] = {}
    for name, cls in classes.items():
        if not any(_io_base_name(base, io_aliases, direct_io) for base in cls.bases):
            continue
        methods = {m.name: m for m in cls.body if isinstance(m, ast.FunctionDef)}
        init = methods.get("__init__")
        if init is None or not init.args.args:
            continue
        params = [a.arg for a in (*init.args.posonlyargs, *init.args.args, *init.args.kwonlyargs)][1:]
        if not params:
            continue
        self_name = init.args.args[0].arg
        stored: dict[str, tuple[str, int]] = {}
        for stmt in ast.walk(init):
            target, val = None, None
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                target, val = stmt.targets[0], stmt.value
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                target, val = stmt.target, stmt.value
            if (isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name)
                    and target.value.id == self_name and isinstance(val, ast.Name) and val.id in params):
                stored[target.attr] = (val.id, stmt.lineno)
        if not stored:
            continue
        for hook_name in ("flush", "close"):
            hook = methods.get(hook_name)
            if hook is None or not hook.args.args:
                continue
            hook_self = hook.args.args[0].arg
            for call in ast.walk(hook):
                if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                        and call.func.attr in {"flush", "write"}
                        and isinstance(call.func.value, ast.Attribute)
                        and isinstance(call.func.value.value, ast.Name)
                        and call.func.value.value.id == hook_self
                        and call.func.value.attr in stored):
                    attr_name = call.func.value.attr
                    # Soundness guard: if wrapper checks .closed or catches ValueError, closing backing first is safe!
                    if (_node_caught_by_try(hook, call, {"ValueError"})
                            or _is_guarded_by_closed_check(hook, call, hook_self, attr_name)):
                        continue
                    param_name, bind_line = stored[attr_name]
                    wrappers[name] = (param_name, [init.lineno, bind_line, hook.lineno, call.lineno])
                    break
            if name in wrappers:
                break

    if not wrappers:
        return [], []

    proofs: list[ContractProof] = []
    disprovals: list[ContractDisproval] = []
    for owner_name, cls in classes.items():
        if owner_name in wrappers:
            continue
        methods = {m.name: m for m in cls.body if isinstance(m, ast.FunctionDef)}
        init = methods.get("__init__")
        if init is None or not init.args.args:
            continue
        self_name = init.args.args[0].arg
        backing_attrs: dict[str, int] = {}
        dependents: list[tuple[str, str, str, int]] = []
        for stmt in init.body:
            target, val = None, None
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                target, val = stmt.targets[0], stmt.value
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                target, val = stmt.target, stmt.value
            if not (isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name)
                    and target.value.id == self_name and isinstance(val, ast.Call)):
                continue
            if _io_base_name(val.func, io_aliases, direct_io) in {"BytesIO", "StringIO"}:
                backing_attrs[target.attr] = stmt.lineno
            elif isinstance(val.func, ast.Name) and val.func.id in wrappers:
                wname = val.func.id
                param_name, _ = wrappers[wname]
                passed_ref = None
                for kw in val.keywords:
                    if kw.arg == param_name:
                        passed_ref = kw.value
                if passed_ref is None and val.args:
                    passed_ref = val.args[0]
                if (isinstance(passed_ref, ast.Attribute) and isinstance(passed_ref.value, ast.Name)
                        and passed_ref.value.id == self_name and passed_ref.attr in backing_attrs):
                    dependents.append((target.attr, wname, passed_ref.attr, stmt.lineno))

        if not dependents:
            continue

        # Sound __del__ dominance verification:
        # Every dependent stream must be closed unconditionally in __del__ strictly before its backing stream,
        # with no early Return/Raise, no attribute reassignment, and no earlier nested close() on the backing stream.
        del_fn = methods.get("__del__")
        safe_finalizer = False
        if del_fn is not None and del_fn.args.args:
            dself = del_fn.args.args[0].arg
            tracked_stream_attrs = {(dself, dep) for dep, _, _, _ in dependents} | {(dself, base) for _, _, base, _ in dependents}
            close_order: list[tuple[str, int]] = []
            aborted = False
            for stmt in del_fn.body:
                if isinstance(stmt, (ast.Return, ast.Raise)):
                    aborted = True
                    break
                # Reject reassignment of tracked stream attributes inside __del__.
                if any(
                    isinstance(n, ast.Attribute) and isinstance(n.ctx, (ast.Store, ast.Del))
                    and isinstance(n.value, ast.Name) and (n.value.id, n.attr) in tracked_stream_attrs
                    for n in ast.walk(stmt)
                ):
                    aborted = True
                    break
                if (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)
                        and isinstance(stmt.value.func, ast.Attribute) and stmt.value.func.attr == "close"
                        and isinstance(stmt.value.func.value, ast.Attribute)
                        and isinstance(stmt.value.func.value.value, ast.Name)
                        and stmt.value.func.value.value.id == dself):
                    close_order.append((stmt.value.func.value.attr, stmt.lineno))
                else:
                    # Any nested backing-stream close before all dependents are closed breaks ordering.
                    if any(
                        isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr == "close"
                        and isinstance(c.func.value, ast.Attribute) and isinstance(c.func.value.value, ast.Name)
                        and c.func.value.value.id == dself and c.func.value.attr in backing_attrs
                        for c in ast.walk(stmt)
                    ):
                        aborted = True
                        break
            if not aborted:
                pos: dict[str, int] = {}
                for idx, (attr, _) in enumerate(close_order):
                    pos.setdefault(attr, idx)
                if all(dep in pos and base in pos and pos[dep] < pos[base] for dep, _, base, _ in dependents):
                    safe_finalizer = True
                    first_close_line = close_order[0][1]
                    disprovals.append(ContractDisproval(
                        code="DEPENDENT_STREAM_FINALIZATION_ORDER",
                        function="__init__",
                        line=first_close_line,
                        column=del_fn.col_offset,
                        assumption="__del__ unconditionally closes all dependent wrapper streams strictly before closing backing streams.",
                        support_lines=tuple(sorted({init.lineno, del_fn.lineno, *(ln for _, ln in close_order)})),
                    ))

        if not safe_finalizer:
            first_dep, wname, base_attr, dep_line = dependents[0]
            _, wrapper_lines = wrappers[wname]
            base_line = backing_attrs[base_attr]
            dep_lines = tuple(sorted({*wrapper_lines, init.lineno, base_line, *(ln for _, _, _, ln in dependents)} - {dep_line}))
            cert = {
                "revision": revision, "path": source.path, "blob": source.blob, "sha256": source.sha256,
                "owner_class": owner_name, "wrapper_class": wname, "function": "__init__",
                "line": dep_line, "backing_attr": base_attr, "dependent_attrs": [d[0] for d in dependents],
                "contract": {"kind": "DEPENDENT_STREAM_FINALIZATION_ORDER", "start": init.lineno, "end": init.end_lineno},
                "finalization_trace": [f"{base_attr}.close()", f"{first_dep}.close() -> flush() -> {base_attr}.flush() -> ValueError"],
                "assumptions": ["Standard io.IOBase finalization calls close() -> flush() on unclosed streams"],
            }
            proofs.append(ContractProof(
                code="DEPENDENT_STREAM_FINALIZATION_ORDER",
                function="__init__",
                line=dep_line,
                column=0,
                condition=(
                    f"{owner_name}.__init__ binds dependent stream self.{first_dep} ({wname}) to self.{base_attr} "
                    f"without a __del__ finalizer closing dependents first; finalizing self.{base_attr} before "
                    f"self.{first_dep} triggers flush() on a closed stream (ValueError)."
                ),
                dependency_lines=dep_lines,
                certificate=cert,
            ))
    return proofs, disprovals


# =============================================================================
# 5. Empty-Prefix Separator Insertion Contracts
# =============================================================================

def _leading_sep_joinedstr(node: ast.AST, var_name: str) -> tuple[bool, str | None]:
    """Match f'{var} {suffix}' or f'{var} LITERAL' with leading whitespace separator."""
    if not isinstance(node, ast.JoinedStr) or len(node.values) < 2:
        return False, None
    first, second = node.values[0], node.values[1]
    if not (isinstance(first, ast.FormattedValue) and isinstance(second, ast.Constant)
            and isinstance(second.value, str) and len(second.value) > 0 and second.value[0] in (" ", "\t")):
        return False, None
    leading = re.match(r"^[ \t]+", second.value)
    if not leading:
        return False, None
    sep = leading.group(0)
    if len(second.value) == len(sep) and len(node.values) < 3:
        return False, None
    expr = first.value
    if isinstance(expr, ast.Name) and expr.id == var_name:
        return True, sep
    if (isinstance(expr, ast.Call) and len(expr.args) == 1 and not expr.keywords
            and isinstance(expr.args[0], ast.Name) and expr.args[0].id == var_name
            and isinstance(expr.func, ast.Name) and expr.func.id in {"_", "gettext", "str"}):
        return True, sep
    return False, None


def _expr_starts_with_whitespace(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return len(node.value) > 0 and node.value[0] in (" ", "\t")
    if isinstance(node, ast.JoinedStr) and node.values:
        return _expr_starts_with_whitespace(node.values[0])
    return False


def _guards_truthy(test: ast.AST, var_name: str) -> bool:
    """True iff `test` holding guarantees `bool(var_name)` is True (strictly positive conjuncts)."""
    if isinstance(test, ast.Name) and test.id == var_name:
        return True
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        return any(_guards_truthy(v, var_name) for v in test.values)
    if (isinstance(test, ast.Compare) and len(test.ops) == 1
            and isinstance(test.left, ast.Name) and test.left.id == var_name
            and isinstance(test.ops[0], ast.NotEq)
            and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value == ""):
        return True
    return False


def _empty_prefix_separator_contracts(module: ast.Module, raw: bytes, source, revision: str, mod_names: set[str]):
    """Detect reachable empty-string prefix interpolated with a literal separator without truthiness guard."""
    proofs: list[ContractProof] = []
    disprovals: list[ContractDisproval] = []

    functions = [n for n in ast.walk(module) if isinstance(n, ast.FunctionDef) and not n.decorator_list]
    for fn in functions:
        check_stop_requested()
        empty_assigns: dict[str, int] = {}
        for idx, stmt in enumerate(fn.body):
            # If an unconditional assignment overwrites a tracked var with non-empty value, kill reaching def.
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                dest = stmt.targets[0].id
                if isinstance(stmt.value, ast.Constant) and stmt.value.value == "":
                    empty_assigns[dest] = stmt.lineno
                else:
                    empty_assigns.pop(dest, None)
                continue
            # Record reachable explicit empty-string fallback assignments: if cond: v = ... else: v = ""
            if isinstance(stmt, ast.If) and stmt.orelse and not _is_constant_falsy(stmt.test):
                for branch in (stmt.body, stmt.orelse):
                    if _branch_terminates(branch):
                        continue
                    for sub_i, sub in enumerate(branch):
                        if (isinstance(sub, ast.Assign) and len(sub.targets) == 1
                                and isinstance(sub.targets[0], ast.Name)
                                and isinstance(sub.value, ast.Constant) and sub.value.value == ""):
                            if not _stmts_write_or_mutate(branch[sub_i + 1:], {sub.targets[0].id}):
                                empty_assigns[sub.targets[0].id] = sub.lineno
                continue
            if not empty_assigns:
                continue
            if isinstance(stmt, ast.If) and not _is_constant_falsy(stmt.test):
                if any(_guards_truthy(stmt.test, v) for v in empty_assigns):
                    continue
                for sub_i, sub in enumerate(stmt.body):
                    if not (isinstance(sub, ast.Assign) and len(sub.targets) == 1
                            and isinstance(sub.targets[0], ast.Name)):
                        continue
                    dest = sub.targets[0].id
                    if dest not in empty_assigns:
                        continue
                    # Reassignment of dest earlier inside stmt.body breaks reaching-def of ""
                    if _stmts_write_or_mutate(stmt.body[:sub_i], {dest}):
                        continue
                    # Sound guarded IfExp disproval: requires positive truthy guard AND non-whitespace orelse
                    if (isinstance(sub.value, ast.IfExp) and _guards_truthy(sub.value.test, dest)
                            and _leading_sep_joinedstr(sub.value.body, dest)[0]
                            and not _expr_starts_with_whitespace(sub.value.orelse)):
                        disprovals.append(ContractDisproval(
                            code="EMPTY_PREFIX_SEPARATOR",
                            function=fn.name,
                            line=sub.lineno,
                            column=sub.col_offset,
                            assumption=f"Positive truthiness guard on '{dest}' skips the separator and emits non-whitespace fallback.",
                            support_lines=(empty_assigns[dest], sub.lineno),
                        ))
                        continue
                    matched, sep = _leading_sep_joinedstr(sub.value, dest)
                    if not matched or sep is None:
                        continue
                    rest = fn.body[idx + 1:]
                    stripped = any(
                        isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                        and n.func.attr in {"lstrip", "strip"}
                        and isinstance(n.func.value, ast.Name) and n.func.value.id == dest
                        for s in rest for n in ast.walk(s)
                    )
                    if stripped:
                        continue
                    witness_output = f"{''}{sep}LABEL"
                    if not witness_output.startswith(sep):
                        continue
                    cert = {
                        "revision": revision, "path": source.path, "blob": source.blob, "sha256": source.sha256,
                        "function": fn.name, "line": sub.lineno, "column": sub.col_offset,
                        "variable": dest, "empty_assignment_line": empty_assigns[dest],
                        "separator": sep, "witness_prefix": "", "witness_suffix": "LABEL",
                        "witness_result": witness_output,
                        "contract": {"kind": "EMPTY_PREFIX_SEPARATOR", "start": fn.lineno, "end": fn.end_lineno},
                        "assumptions": ["Identity/empty-preserving formatting on empty string prefix"],
                    }
                    proofs.append(ContractProof(
                        code="EMPTY_PREFIX_SEPARATOR",
                        function=fn.name,
                        line=sub.lineno,
                        column=sub.col_offset,
                        condition=(
                            f"Local variable '{dest}' reaches line {sub.lineno} with empty string '' from line "
                            f"{empty_assigns[dest]}; unguarded formatting inserts leading separator {sep!r} "
                            f"(producing {witness_output!r})."
                        ),
                        dependency_lines=(empty_assigns[dest], stmt.lineno),
                        certificate=cert,
                    ))
    return proofs, disprovals


# =============================================================================
# 6. Resource Lifecycle Typestate (close() before open())
# =============================================================================

def _is_not_self_flag(test: ast.AST, self_name: str, valid_flags: set[str]) -> str | None:
    """Return flag name iff `test` holding guarantees `not self.<flag>` (strictly single Not or Disjunction? No: for early-return `if test: return`, we need `self.<flag> == False` to IMPLY `test` is True, so `test` is `not self.<flag>` or `Or` containing `not self.<flag>`!)."""
    if (isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not)
            and isinstance(test.operand, ast.Attribute)
            and isinstance(test.operand.value, ast.Name)
            and test.operand.value.id == self_name
            and test.operand.attr in valid_flags):
        return test.operand.attr
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
        for v in test.values:
            hit = _is_not_self_flag(v, self_name, valid_flags)
            if hit:
                return hit
    return None


def _is_positive_self_flag(test: ast.AST, self_name: str, valid_flags: set[str]) -> str | None:
    """Return flag name iff `test` holding guarantees `bool(self.<flag>)` is True (And conjuncts only)."""
    if (isinstance(test, ast.Attribute) and isinstance(test.value, ast.Name)
            and test.value.id == self_name and test.attr in valid_flags):
        return test.attr
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        for v in test.values:
            hit = _is_positive_self_flag(v, self_name, valid_flags)
            if hit:
                return hit
    return None


def _lifecycle_close_before_open_contracts(module: ast.Module, raw: bytes, source, revision: str, mod_names: set[str]):
    """Typestate analysis for classes with __init__ -> open() -> close() child resource lifecycle."""
    proofs: list[ContractProof] = []
    disprovals: list[ContractDisproval] = []

    for cls in (n for n in module.body if isinstance(n, ast.ClassDef)):
        methods = {m.name: m for m in cls.body if isinstance(m, ast.FunctionDef)}
        init_fn, open_fn, close_fn = methods.get("__init__"), methods.get("open"), methods.get("close")
        if not (init_fn and open_fn and close_fn):
            continue
        if not (init_fn.args.args and open_fn.args.args and close_fn.args.args):
            continue
        init_self = init_fn.args.args[0].arg
        open_self = open_fn.args.args[0].arg
        close_self = close_fn.args.args[0].arg

        # If __init__ directly calls self.open(), the object is already open on construction.
        if any(
            isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute)
            and c.func.attr == "open" and isinstance(c.func.value, ast.Name)
            and c.func.value.id == init_self
            for c in ast.walk(init_fn)
        ):
            continue

        # 1. Attributes created in __init__ and UNCONDITIONAL False lifecycle flags in __init__.
        created_attrs: dict[str, int] = {}
        init_false_flags: dict[str, int] = {}
        init_truthy_flags: set[str] = set()
        init_started: set[str] = set()
        for stmt in init_fn.body:
            target, val = None, None
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                target, val = stmt.targets[0], stmt.value
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                target, val = stmt.target, stmt.value
            if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == init_self:
                if isinstance(val, ast.Constant) and val.value is False:
                    init_false_flags[target.attr] = stmt.lineno
                else:
                    init_truthy_flags.add(target.attr)
                    init_false_flags.pop(target.attr, None)
        # Also detect any non-False write to a candidate flag anywhere nested in __init__!
        for node in ast.walk(init_fn):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "start" and isinstance(node.func.value, ast.Attribute)
                    and isinstance(node.func.value.value, ast.Name) and node.func.value.value.id == init_self):
                init_started.add(node.func.value.attr)
            target, val = None, None
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target, val = node.targets[0], node.value
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                target, val = node.target, node.value
            if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == init_self:
                if isinstance(val, ast.Call):
                    created_attrs[target.attr] = node.lineno
                elif not (isinstance(val, ast.Constant) and val.value is False):
                    init_false_flags.pop(target.attr, None)

        # 2. Attributes started in open() and flags set True in open().
        started_in_open: dict[str, int] = {}
        open_true_flags: dict[str, int] = {}
        for stmt in ast.walk(open_fn):
            if (isinstance(stmt, ast.Call) and isinstance(stmt.func, ast.Attribute)
                    and stmt.func.attr == "start" and isinstance(stmt.func.value, ast.Attribute)
                    and isinstance(stmt.func.value.value, ast.Name) and stmt.func.value.value.id == open_self
                    and stmt.func.value.attr in created_attrs and stmt.func.value.attr not in init_started):
                started_in_open[stmt.func.value.attr] = stmt.lineno
            if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Attribute)
                    and isinstance(stmt.targets[0].value, ast.Name) and stmt.targets[0].value.id == open_self
                    and isinstance(stmt.value, ast.Constant) and stmt.value.value is True):
                open_true_flags[stmt.targets[0].attr] = stmt.lineno

        if not started_in_open:
            continue

        # 3. Sound dominance check in close():
        lifecycle_flags = set(init_false_flags) & set(open_true_flags)

        def _child_closes_in(node: ast.AST) -> list[tuple[str, int]]:
            found = []
            for c in ast.walk(node):
                if (isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr == "close"
                        and isinstance(c.func.value, ast.Attribute) and isinstance(c.func.value.value, ast.Name)
                        and c.func.value.value.id == close_self and c.func.value.attr in started_in_open):
                    found.append((c.func.value.attr, c.lineno))
            return found

        guarded_by_flag: tuple[str, int] | None = None
        flag_mutated_before_guard: set[str] = set()
        for idx, stmt in enumerate(close_fn.body):
            # If ANY child .close() occurs in this statement BEFORE a guard, no subsequent guard can protect it!
            if isinstance(stmt, ast.If) and not stmt.orelse and _branch_terminates(stmt.body):
                flag_hit = _is_not_self_flag(stmt.test, close_self, lifecycle_flags - flag_mutated_before_guard)
                if flag_hit is not None and not _child_closes_in(stmt.test):
                    guarded_by_flag = (flag_hit, stmt.lineno)
                    break
            if _child_closes_in(stmt):
                # Check if ALL child closes in close_fn are strictly inside `if self.<flag>:`
                if isinstance(stmt, ast.If) and not stmt.orelse:
                    pos_flag = _is_positive_self_flag(stmt.test, close_self, lifecycle_flags - flag_mutated_before_guard)
                    if pos_flag is not None and not _child_closes_in(stmt.test):
                        rest_closes = [c for s in close_fn.body[idx + 1:] for c in _child_closes_in(s)]
                        if not rest_closes:
                            disprovals.append(ContractDisproval(
                                code="RESOURCE_CLOSE_BEFORE_OPEN",
                                function="close",
                                line=stmt.lineno,
                                column=stmt.col_offset,
                                assumption=f"All child .close() calls are strictly dominated by self.{pos_flag} (False in __init__, True in open()).",
                                support_lines=(init_false_flags[pos_flag], open_true_flags[pos_flag], stmt.lineno),
                            ))
                            guarded_by_flag = (pos_flag, stmt.lineno)
                break
            # Track any assignment to self.<flag> before the guard!
            for n in ast.walk(stmt):
                if (isinstance(n, ast.Attribute) and isinstance(n.ctx, (ast.Store, ast.Del))
                        and isinstance(n.value, ast.Name) and n.value.id == close_self
                        and n.attr in lifecycle_flags):
                    flag_mutated_before_guard.add(n.attr)

        top_closes: list[tuple[str, int]] = []
        for stmt in close_fn.body:
            if (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)
                    and isinstance(stmt.value.func, ast.Attribute) and stmt.value.func.attr == "close"
                    and isinstance(stmt.value.func.value, ast.Attribute)
                    and isinstance(stmt.value.func.value.value, ast.Name)
                    and stmt.value.func.value.value.id == close_self
                    and stmt.value.func.value.attr in started_in_open):
                top_closes.append((stmt.value.func.value.attr, stmt.lineno))

        if not top_closes:
            continue

        if guarded_by_flag is not None:
            flag_name, guard_line = guarded_by_flag
            if not any(d.line == guard_line and d.code == "RESOURCE_CLOSE_BEFORE_OPEN" for d in disprovals):
                disprovals.append(ContractDisproval(
                    code="RESOURCE_CLOSE_BEFORE_OPEN",
                    function="close",
                    line=guard_line,
                    column=0,
                    assumption=f"close() returns early when self.{flag_name} is False (unconditionally False in __init__, True in open(), unmodified before guard).",
                    support_lines=(init_false_flags[flag_name], open_true_flags[flag_name], guard_line),
                ))
            continue

        first_attr, first_line = top_closes[0]
        dep_lines = tuple(sorted({
            *(created_attrs[a] for a, _ in top_closes),
            *(started_in_open[a] for a, _ in top_closes),
            *(ln for _, ln in top_closes),
        } - {first_line}))
        cert = {
            "revision": revision, "path": source.path, "blob": source.blob, "sha256": source.sha256,
            "class": cls.name, "function": "close", "line": first_line,
            "unstarted_resources": [a for a, _ in top_closes],
            "lifecycle_trace": [f"{cls.name}.__init__() [CREATED]", f"{cls.name}.close() -> self.{first_attr}.close() [UNSTARTED]"],
            "contract": {"kind": "RESOURCE_CLOSE_BEFORE_OPEN", "start": init_fn.lineno, "end": close_fn.end_lineno},
            "assumptions": ["Child resources started in open() must not be shut down by close() before open() executes"],
        }
        proofs.append(ContractProof(
            code="RESOURCE_CLOSE_BEFORE_OPEN",
            function="close",
            line=first_line,
            column=0,
            condition=(
                f"{cls.name}.close() unconditionally invokes self.{first_attr}.close() (and sibling workers) "
                f"without checking whether {cls.name}.open() has started them."
            ),
            dependency_lines=dep_lines,
            certificate=cert,
        ))
    return proofs, disprovals


# =============================================================================
# 7. Sound Elapsed-Time Zero-Divisor Disprovals (De Morgan + Def-Use Dominance)
# =============================================================================

def _same_expr(a: ast.AST, b: ast.AST) -> bool:
    return ast.dump(a, include_attributes=False) == ast.dump(b, include_attributes=False)


def _compare_implies_equal_or_le(cmp: ast.Compare, left_expr: ast.AST, right_expr: ast.AST) -> bool:
    """True iff `cmp` evaluates to True whenever left_expr == right_expr (so `not cmp` => left_expr != right_expr)."""
    if len(cmp.ops) != 1 or len(cmp.comparators) != 1:
        return False
    op, lhs, rhs = cmp.ops[0], cmp.left, cmp.comparators[0]
    if isinstance(op, ast.Eq):
        return (_same_expr(lhs, left_expr) and _same_expr(rhs, right_expr)) or (
            _same_expr(lhs, right_expr) and _same_expr(rhs, left_expr)
        )
    if isinstance(op, ast.LtE):
        return _same_expr(lhs, left_expr) and _same_expr(rhs, right_expr)
    if isinstance(op, ast.GtE):
        return _same_expr(lhs, right_expr) and _same_expr(rhs, left_expr)
    return False


def _compare_implies_nonzero_when_true(cmp: ast.Compare, left_expr: ast.AST, right_expr: ast.AST) -> bool:
    """True iff `cmp` holding guarantees left_expr != right_expr."""
    if len(cmp.ops) != 1 or len(cmp.comparators) != 1:
        return False
    op, lhs, rhs = cmp.ops[0], cmp.left, cmp.comparators[0]
    if isinstance(op, ast.NotEq):
        return (_same_expr(lhs, left_expr) and _same_expr(rhs, right_expr)) or (
            _same_expr(lhs, right_expr) and _same_expr(rhs, left_expr)
        )
    if isinstance(op, ast.Gt):
        return _same_expr(lhs, left_expr) and _same_expr(rhs, right_expr)
    if isinstance(op, ast.Lt):
        return _same_expr(lhs, right_expr) and _same_expr(rhs, left_expr)
    return False


def _else_implies_nonzero_diff(test: ast.AST, left_expr: ast.AST, right_expr: ast.AST) -> bool:
    """Sound propositional proof: `not test` ==> `left_expr != right_expr`.

    - `not (A == B)` => `A != B` (valid)
    - `not (P or Q)` === `(not P) and (not Q)` => valid if P or Q implies A == B
    - `not (P and Q)` === `(not P) or (not Q)` => INVALID (rejected!)
    - `not (not P)` === `P` => valid ONLY if P implies A != B (e.g. `if not (A != B): ... else: ...` -> `not (not (A != B))` == `A != B`!)
    """
    if isinstance(test, ast.Compare):
        return _compare_implies_equal_or_le(test, left_expr, right_expr)
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
        return any(_else_implies_nonzero_diff(v, left_expr, right_expr) for v in test.values)
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _then_implies_nonzero_diff(test.operand, left_expr, right_expr)
    return False


def _then_implies_nonzero_diff(test: ast.AST, left_expr: ast.AST, right_expr: ast.AST) -> bool:
    """Sound propositional proof: `test` ==> `left_expr != right_expr`.

    - `A != B` or `A > B` => `A != B` (valid)
    - `P and Q` => valid if P or Q implies A != B
    - `P or Q` => INVALID unless BOTH P and Q imply A != B
    - `not P` => valid iff `not P` implies A != B (i.e. `_else_implies_nonzero_diff(P, ...)`)
    """
    if isinstance(test, ast.Compare):
        return _compare_implies_nonzero_when_true(test, left_expr, right_expr)
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        return any(_then_implies_nonzero_diff(v, left_expr, right_expr) for v in test.values)
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
        return all(_then_implies_nonzero_diff(v, left_expr, right_expr) for v in test.values)
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _else_implies_nonzero_diff(test.operand, left_expr, right_expr)
    return False


def _find_diff_divisions_in_block(stmts: list[ast.stmt]) -> list[tuple[int, ast.BinOp, ast.AST, ast.AST]]:
    """Return (stmt_index, div_node, left_expr, right_expr) for divisions by `(left - right)` in stmts."""
    found: list[tuple[int, ast.BinOp, ast.AST, ast.AST]] = []
    for idx, stmt in enumerate(stmts):
        for child in ast.walk(stmt):
            if (isinstance(child, ast.BinOp) and isinstance(child.op, (ast.Div, ast.FloorDiv, ast.Mod))
                    and isinstance(child.right, ast.BinOp) and isinstance(child.right.op, ast.Sub)
                    and isinstance(child.right.left, ast.Name)):
                found.append((idx, child, child.right.left, child.right.right))
    return found


def _tracked_for_diff(left_expr: ast.AST, right_expr: ast.AST) -> tuple[set[str], set[tuple[str, str]]]:
    roots = _expr_roots(left_expr) | _expr_roots(right_expr)
    attrs: set[tuple[str, str]] = set()
    for expr in (left_expr, right_expr):
        for node in ast.walk(expr):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                attrs.add((node.value.id, node.attr))
    return roots, attrs


def _clock_history_disprovals(module: ast.Module):
    """Soundly disprove ZERO_DIVISOR on `(a - b)` only under verified logical dominance + def-use invariance."""
    disprovals: list[ContractDisproval] = []
    seen_lines: set[tuple[str, int]] = set()

    def _emit(fn_name: str, guard_line: int, div_node: ast.BinOp, reason: str) -> None:
        key = (fn_name, div_node.lineno)
        if key in seen_lines:
            return
        seen_lines.add(key)
        disprovals.append(ContractDisproval(
            code="ZERO_DIVISOR",
            function=fn_name,
            line=div_node.lineno,
            column=div_node.col_offset,
            assumption=reason,
            support_lines=(guard_line, div_node.lineno),
        ))

    def _check_block(fn_name: str, stmts: list[ast.stmt]) -> None:
        for idx, stmt in enumerate(stmts):
            if isinstance(stmt, ast.If):
                # 1. Else-branch guarded by `not test => left != right`
                for div_idx, div_node, left_e, right_e in _find_diff_divisions_in_block(stmt.orelse):
                    roots, attrs = _tracked_for_diff(left_e, right_e)
                    if (_else_implies_nonzero_diff(stmt.test, left_e, right_e)
                            and not _expr_has_walrus_on(stmt.test, roots)
                            and not _stmts_write_or_mutate(stmt.orelse[:div_idx], roots, attrs)
                            and not _expr_has_walrus_on(stmt.orelse[div_idx], roots)):
                        _emit(
                            fn_name, stmt.lineno, div_node,
                            "Verified logical guard (not-test implies non-zero difference) strictly dominates the division with zero intervening reassignment or mutation.",
                        )
                # 2. Then-branch guarded by `test => left != right`
                for div_idx, div_node, left_e, right_e in _find_diff_divisions_in_block(stmt.body):
                    roots, attrs = _tracked_for_diff(left_e, right_e)
                    if (_then_implies_nonzero_diff(stmt.test, left_e, right_e)
                            and not _expr_has_walrus_on(stmt.test, roots)
                            and not _stmts_write_or_mutate(stmt.body[:div_idx], roots, attrs)
                            and not _expr_has_walrus_on(stmt.body[div_idx], roots)):
                        _emit(
                            fn_name, stmt.lineno, div_node,
                            "Verified positive guard implies non-zero difference on the then-branch with zero intervening reassignment or mutation.",
                        )
                # 3. Early-exit guard in the same straight-line block: `if left == right: return/raise/break/continue`
                if _branch_terminates(stmt.body) and not stmt.orelse:
                    rest = stmts[idx + 1:]
                    for div_idx, div_node, left_e, right_e in _find_diff_divisions_in_block(rest):
                        roots, attrs = _tracked_for_diff(left_e, right_e)
                        if (_else_implies_nonzero_diff(stmt.test, left_e, right_e)
                                and not _expr_has_walrus_on(stmt.test, roots)
                                and not _stmts_write_or_mutate(rest[:div_idx], roots, attrs)
                                and not _expr_has_walrus_on(rest[div_idx], roots)):
                            _emit(
                                fn_name, stmt.lineno, div_node,
                                "Terminating equality guard dominates the subsequent division with zero intervening reassignment or mutation.",
                            )
                _check_block(fn_name, stmt.body)
                _check_block(fn_name, stmt.orelse)
            else:
                for attr in ("body", "orelse", "finalbody"):
                    sub = getattr(stmt, attr, None)
                    if isinstance(sub, list) and sub and isinstance(sub[0], ast.stmt):
                        _check_block(fn_name, sub)
                if isinstance(stmt, ast.Try):
                    for h in stmt.handlers:
                        _check_block(fn_name, h.body)

    for node in module.body:
        if isinstance(node, ast.FunctionDef):
            _check_block(node.name, node.body)
        elif isinstance(node, ast.ClassDef):
            for m in node.body:
                if isinstance(m, ast.FunctionDef):
                    _check_block(m.name, m.body)
    return disprovals


# =============================================================================
# 8. Output Contracts (Empty-Print Terminator & Decoder Newline Preservation)
# =============================================================================

def _splitlines_keepends_mode(call: ast.Call, text_arg: str) -> str | None:
    """Classify `text_arg.splitlines(...)` as 'LOSSY', 'PRESERVING', or None (unknown/dynamic)."""
    if not (isinstance(call.func, ast.Attribute) and call.func.attr == "splitlines"
            and isinstance(call.func.value, ast.Name) and call.func.value.id == text_arg):
        return None
    if not call.args and not call.keywords:
        return "LOSSY"
    if len(call.args) == 1 and not call.keywords and isinstance(call.args[0], ast.Constant):
        if call.args[0].value is True:
            return "PRESERVING"
        if call.args[0].value is False:
            return "LOSSY"
        return None
    if not call.args and len(call.keywords) == 1 and call.keywords[0].arg == "keepends":
        val = call.keywords[0].value
        if isinstance(val, ast.Constant):
            if val.value is True:
                return "PRESERVING"
            if val.value is False:
                return "LOSSY"
    return None


def _is_non_marker_text_fallback(stmts: list[ast.stmt], dest: str, classes: dict[str, ast.ClassDef]) -> bool:
    """Verify `else` branch assigns a string/empty-text tuple to dest, never a marker class instance."""
    if len(stmts) != 1 or not isinstance(stmts[0], ast.Assign):
        return False
    assign = stmts[0]
    if not (len(assign.targets) == 1 and isinstance(assign.targets[0], ast.Name) and assign.targets[0].id == dest):
        return False
    if not isinstance(assign.value, ast.Tuple) or not assign.value.elts:
        return False
    for elt in assign.value.elts:
        if isinstance(elt, ast.Call) and isinstance(elt.func, ast.Name) and elt.func.id in classes:
            return False
        if not (isinstance(elt, ast.Constant) and isinstance(elt.value, str)) and not isinstance(elt, ast.Name):
            return False
    return True


def _output_contract_proofs(module: ast.Module, raw: bytes, source, revision: str, mod_names: set[str]):
    """Attested proofs & disprovals for empty-print terminator and decoder trailing-newline preservation."""
    proofs: list[ContractProof] = []
    disprovals: list[ContractDisproval] = []
    classes = {c.name: c for c in module.body if isinstance(c, ast.ClassDef)}
    re_imported = any(
        isinstance(stmt, ast.Import) and any((a.asname or a.name) == "re" and a.name == "re" for a in stmt.names)
        for stmt in module.body
    )

    # 1. Empty-input terminator bypass & guarded fix
    for cls in classes.values():
        methods = {m.name: m for m in cls.body if isinstance(m, ast.FunctionDef)}
        for fn in methods.values():
            args = fn.args
            if not args.vararg or fn.decorator_list or len(args.args) != 1 or args.posonlyargs:
                continue
            doc, body = _body(fn.body)
            if not doc or not body:
                continue
            first_stmt = body[0]
            if not (isinstance(first_stmt, ast.If) and isinstance(first_stmt.test, ast.UnaryOp)
                    and isinstance(first_stmt.test.op, ast.Not) and isinstance(first_stmt.test.operand, ast.Name)
                    and first_stmt.test.operand.id == args.vararg.arg and not first_stmt.orelse):
                continue
            dest = args.vararg.arg
            # Case A: Verified fixed branch `if not objects: if end == "\n": objects = (NewLine(),) else: objects = ("",)`
            if (len(first_stmt.body) == 1 and isinstance(first_stmt.body[0], ast.If)
                    and first_stmt.body[0].orelse):
                inner = first_stmt.body[0]
                if (isinstance(inner.test, ast.Compare) and len(inner.test.ops) == 1
                        and isinstance(inner.test.ops[0], ast.Eq) and isinstance(inner.test.left, ast.Name)
                        and isinstance(inner.test.comparators[0], ast.Constant)
                        and isinstance(inner.test.comparators[0].value, str)):
                    param_name = inner.test.left.id
                    kw_match = next(
                        (default for p, default in zip(args.kwonlyargs, args.kw_defaults) if p.arg == param_name),
                        None,
                    )
                    if (isinstance(kw_match, ast.Constant) and kw_match.value == inner.test.comparators[0].value
                            and _is_non_marker_text_fallback(inner.orelse, dest, classes)):
                        disprovals.append(ContractDisproval(
                            code="OUTPUT_CONTRACT_VIOLATION",
                            function=fn.name,
                            line=first_stmt.lineno,
                            column=first_stmt.col_offset,
                            assumption=f"Empty *{dest} fallback branches on {param_name!r} == {kw_match.value!r} and emits text fallback (not marker) for custom terminators.",
                            support_lines=(doc.lineno, first_stmt.lineno, inner.lineno),
                        ))
                continue

            # Case B: Unconditional marker fallback `if not objects: objects = (Marker(),)`
            match first_stmt.body:
                case [ast.Assign(targets=[ast.Name(id=assigned)], value=ast.Tuple(elts=[
                        ast.Call(func=ast.Name(id=marker_name), args=[], keywords=[])])) as assignment]:
                    if assigned != dest or marker_name not in classes:
                        continue
                case _:
                    continue
            payload = _marker(classes[marker_name])
            if not payload:
                continue
            method, literal, marker_lines = payload
            protocols = {
                c.name for c in classes.values()
                if any(isinstance(b, ast.Name) and b.id == "Protocol" for b in c.bases)
                and [m.name for m in c.body if isinstance(m, ast.FunctionDef)] == [method]
            }
            for param, default in zip(args.kwonlyargs, args.kw_defaults):
                if not isinstance(default, ast.Constant) or default.value != literal:
                    continue
                if not any(line.strip().startswith(param.arg + " (str") and "write at end" in line
                           for line in doc.value.value.splitlines()):
                    continue
                uses = [n for n in ast.walk(fn) if isinstance(n, ast.Name) and n.id == param.arg]
                if len(uses) != 1:
                    continue
                for call in ast.walk(fn):
                    if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                            and isinstance(call.func.value, ast.Name) and call.func.value.id == args.args[0].arg
                            and call.func.attr in methods and call.args and isinstance(call.args[0], ast.Name)
                            and call.args[0].id == dest and uses[0] in call.args
                            and all(isinstance(a, ast.Name) for a in call.args)):
                        continue
                    helper = methods[call.func.attr]
                    path = _guarded_use(helper, call.args.index(uses[0]) + 1, marker_name, protocols)
                    if not path:
                        continue
                    unconditionally_wrapped = False
                    for container in ast.walk(fn):
                        stmts = getattr(container, "body", None)
                        if not isinstance(stmts, list):
                            continue
                        for stmt_idx, stmt in enumerate(stmts):
                            if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                                    and isinstance(stmt.targets[0], ast.Name) and stmt.value is call):
                                collected_name = stmt.targets[0].id
                                for later in stmts[stmt_idx + 1:]:
                                    if (isinstance(later, ast.Assign) and len(later.targets) == 1
                                            and isinstance(later.targets[0], ast.Name)
                                            and later.targets[0].id == collected_name):
                                        unconditionally_wrapped = True
                                        break
                                break
                        if unconditionally_wrapped:
                            break
                    if unconditionally_wrapped:
                        continue
                    dep_lines = tuple(sorted([*marker_lines, doc.lineno, call.lineno, *path]))
                    cert = {
                        "revision": revision, "path": source.path, "blob": source.blob, "sha256": source.sha256,
                        "function": fn.name, "line": assignment.lineno, "column": assignment.col_offset,
                        "contract": {"kind": "OUTPUT_CONTRACT_VIOLATION", "start": doc.lineno, "end": doc.end_lineno},
                        "marker": marker_name, "requested_end": "", "emitted_literal": literal,
                        "helper": helper.name, "dependency_lines": list(dep_lines),
                        "assumptions": ["Documented end parameter contract under standard Protocol dispatch"],
                    }
                    proofs.append(ContractProof(
                        code="OUTPUT_CONTRACT_VIOLATION",
                        function=fn.name,
                        line=assignment.lineno,
                        column=assignment.col_offset,
                        condition=(
                            f"Calling {cls.name}.{fn.name}(end='') replaces empty *{dest} with ({marker_name}(),), "
                            f"which bypasses the text buffer in {helper.name} so '{param.arg}' is ignored while "
                            f"{marker_name} emits {literal!r}."
                        ),
                        dependency_lines=dep_lines,
                        certificate=cert,
                    ))

    # 2. Decoder trailing-newline preservation proof & disproval
    for cls in classes.values():
        methods = {m.name: m for m in cls.body if isinstance(m, ast.FunctionDef)}
        cls_doc = ast.get_docstring(cls) or ""
        for fn in methods.values():
            if fn.decorator_list or getattr(fn, "type_params", ()):
                continue
            doc, body = _body(fn.body)
            if doc is None or len(body) != 1:
                continue
            params = (*fn.args.posonlyargs, *fn.args.args)
            if len(params) != 2:
                continue
            self_name, text_arg = params[0].arg, params[1].arg
            stmt = body[0]
            if not (isinstance(stmt, ast.For) and isinstance(stmt.target, ast.Name) and not stmt.orelse
                    and len(stmt.body) == 1 and isinstance(stmt.body[0], ast.Expr)
                    and isinstance(stmt.body[0].value, ast.Yield)):
                continue
            yielded = stmt.body[0].value.value
            if not (isinstance(yielded, ast.Call) and len(yielded.args) == 1 and not yielded.keywords
                    and isinstance(yielded.func, ast.Attribute) and isinstance(yielded.func.value, ast.Name)
                    and yielded.func.value.id == self_name and yielded.func.attr in methods):
                continue
            line_method = methods[yielded.func.attr]
            lm_params = (*line_method.args.posonlyargs, *line_method.args.args)
            if len(lm_params) != 2:
                continue
            doc_text = doc.value.value
            is_decoder = (
                "decode" in fn.name.lower() or "decode" in cls.name.lower()
                or "decode" in doc_text.lower() or "translate" in cls_doc.lower()
            )
            if not is_decoder:
                continue

            arg0 = yielded.args[0]
            arg_is_target = isinstance(arg0, ast.Name) and arg0.id == stmt.target.id
            arg_rstrip_chars: str | None = None
            if (isinstance(arg0, ast.Call) and isinstance(arg0.func, ast.Attribute) and arg0.func.attr == "rstrip"
                    and isinstance(arg0.func.value, ast.Name) and arg0.func.value.id == stmt.target.id
                    and not arg0.keywords and len(arg0.args) == 1
                    and isinstance(arg0.args[0], ast.Constant) and isinstance(arg0.args[0].value, str)):
                arg_rstrip_chars = arg0.args[0].value
            if not (arg_is_target or arg_rstrip_chars is not None):
                continue

            fn_bindings = _fn_local_bindings(fn)
            split_mode = _splitlines_keepends_mode(stmt.iter, text_arg) if isinstance(stmt.iter, ast.Call) else None

            # Case A: Lossy `text.splitlines()` OR `text.splitlines(False)` / `keepends=False`
            if arg_is_target and (split_mode == "LOSSY" or _split_receiver(stmt.iter) == text_arg):
                inputs = ["x", "x\n"]
                projections = [val.splitlines(False) for val in inputs]
                if projections[0] == projections[1]:
                    dep_lines = (doc.lineno, line_method.lineno)
                    cert = {
                        "revision": revision, "path": source.path, "blob": source.blob, "sha256": source.sha256,
                        "class": cls.name, "function": fn.name, "line": stmt.iter.lineno, "column": stmt.iter.col_offset,
                        "contract": {"kind": "OUTPUT_CONTRACT_VIOLATION", "start": doc.lineno, "end": doc.end_lineno},
                        "input_pair": inputs, "line_lists": projections, "line_method": line_method.name,
                        "assumptions": ["Pointwise line decoder yields one item per split line"],
                    }
                    proofs.append(ContractProof(
                        code="OUTPUT_CONTRACT_VIOLATION",
                        function=fn.name,
                        line=stmt.iter.lineno,
                        column=stmt.iter.col_offset,
                        condition=(
                            f"{cls.name}.{fn.name} splits '{text_arg}' with lossy splitlines(), collapsing 'x' and 'x\\n' "
                            f"to identical sequences {projections[0]} before calling {line_method.name}(), dropping trailing newlines."
                        ),
                        dependency_lines=dep_lines,
                        certificate=cert,
                    ))
            # Case B: Verified newline-preserving split (`splitlines(True)` / `keepends=True` or imported `re.split`)
            elif isinstance(stmt.iter, ast.Call):
                preserves = False
                if split_mode == "PRESERVING":
                    s1 = "x".splitlines(True)
                    s2 = "x\n".splitlines(True)
                    if arg_rstrip_chars is not None:
                        s1 = [part.rstrip(arg_rstrip_chars) for part in s1]
                        s2 = [part.rstrip(arg_rstrip_chars) for part in s2]
                    preserves = s1 != s2
                elif (re_imported and "re" not in fn_bindings
                        and isinstance(stmt.iter.func, ast.Attribute) and stmt.iter.func.attr == "split"
                        and isinstance(stmt.iter.func.value, ast.Name) and stmt.iter.func.value.id == "re"
                        and not stmt.iter.keywords and len(stmt.iter.args) == 2
                        and isinstance(stmt.iter.args[0], ast.Constant) and isinstance(stmt.iter.args[0].value, str)
                        and isinstance(stmt.iter.args[1], ast.Name) and stmt.iter.args[1].id == text_arg):
                    try:
                        s1 = re.split(stmt.iter.args[0].value, "x")
                        s2 = re.split(stmt.iter.args[0].value, "x\n")
                        if arg_rstrip_chars is not None:
                            s1 = [part.rstrip(arg_rstrip_chars) for part in s1]
                            s2 = [part.rstrip(arg_rstrip_chars) for part in s2]
                        preserves = s1 != s2
                    except re.error:
                        preserves = False
                if preserves:
                    disprovals.append(ContractDisproval(
                        code="OUTPUT_CONTRACT_VIOLATION",
                        function=fn.name,
                        line=stmt.iter.lineno,
                        column=stmt.iter.col_offset,
                        assumption="Line splitting preserves trailing newline boundaries ('x' and 'x\\n' produce distinct sequences with '\\n' retained).",
                        support_lines=(doc.lineno, stmt.iter.lineno),
                    ))
    return proofs, disprovals


def attested_contract_analysis(
    raw: bytes, source, revision: str,
) -> tuple[list[ContractProof], list[ContractDisproval]]:
    """Run all source-attested contract proofs and disprovals on a verified Python file."""
    module = _attested_module(raw, source, revision)
    if module is None or not _compiles(module):
        return [], []
    if len(list(islice(ast.walk(module), MAX_AST * 6 + 1))) > MAX_AST * 6:
        return [], []

    mod_names = _module_bound_names(module)
    proofs: list[ContractProof] = []
    disprovals: list[ContractDisproval] = []

    for analyzer in (
        _format_precision_contracts,
        _large_integer_contracts,
        _stream_finalization_contracts,
        _empty_prefix_separator_contracts,
        _lifecycle_close_before_open_contracts,
        _output_contract_proofs,
    ):
        p, d = analyzer(module, raw, source, revision, mod_names)
        proofs.extend(p)
        disprovals.extend(d)

    disprovals.extend(_timedelta_disprovals(module, mod_names))
    disprovals.extend(_clock_history_disprovals(module))
    return proofs, disprovals
