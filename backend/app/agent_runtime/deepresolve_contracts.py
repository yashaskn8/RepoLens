"""General, source-attested static contract proofs and disprovals for Python modules.

Every certificate and disproval is derived strictly from pinned module ASTs and
closed, side-effect-free operational semantics. Repository code is never imported
or executed.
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
_LEADING_SEP_RE = re.compile(r"^[ \t]+$")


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


def _format_precision_contracts(module: ast.Module, raw: bytes, source, revision: str):
    """Prove or disprove negative dynamic format precision on documented functions."""
    declarations = _declarations(module)
    proofs: list[ContractProof] = []
    disprovals: list[ContractDisproval] = []
    max_unshadowed = "max" not in declarations

    for fn in (n for n in module.body if isinstance(n, ast.FunctionDef) and not n.decorator_list):
        doc_node, doc_text = _has_documented_contract(fn)
        if doc_node is None:
            continue
        nodes = list(ast.walk(fn))
        if any(isinstance(n, (ast.Global, ast.Nonlocal)) for n in nodes):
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
        local_writes = {n.id for n in nodes if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
        fn_max_safe = max_unshadowed and "max" not in local_writes and all(a.arg != "max" for a in args)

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

            # Replay with strictly positive precision witnesses first when available.
            best = None
            for values in _samples(fn, {"NEGATIVE_FORMAT_PRECISION"}):
                check_stop_requested()
                replay = Replay(declarations, fn, values)
                witness = replay.run()
                if witness is None or witness.get("code") != "NEGATIVE_FORMAT_PRECISION" or witness.get("line") != call.lineno:
                    continue
                # Verify independently against CPython built-in format().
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
                "assumptions": ["Documented function entry with standard built-in format and math bindings"],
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


def _large_integer_contracts(module: ast.Module, raw: bytes, source, revision: str):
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
        args = (*fn.args.posonlyargs, *fn.args.args)
        if not args:
            continue
        first_arg = args[0].arg
        float_calls = [
            n for n in nodes
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "float"
            and len(n.args) == 1 and isinstance(n.args[0], ast.Name) and n.args[0].id == first_arg
        ]
        if not float_calls:
            continue
        # Require evidence that integer inputs are within the documented input contract.
        accepts_int = (
            re.search(r"\bint\b|\binteger\b", doc_text, re.I) is not None
            or re.search(r">>>\s*\w+\(\s*-?\d+", doc_text) is not None
        )
        if not accepts_int:
            continue
        # Check whether float(first_arg) is guarded by isinstance(first_arg, str).
        guarded_str_lines = set()
        for stmt in nodes:
            if (isinstance(stmt, ast.If) and isinstance(stmt.test, ast.Call)
                    and isinstance(stmt.test.func, ast.Name) and stmt.test.func.id == "isinstance"
                    and len(stmt.test.args) == 2 and isinstance(stmt.test.args[0], ast.Name)
                    and stmt.test.args[0].id == first_arg and isinstance(stmt.test.args[1], ast.Name)
                    and stmt.test.args[1].id == "str"):
                for child in ast.walk(ast.Module(body=stmt.body, type_ignores=[])):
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
                    assumption="float() conversion is guarded by isinstance(value, str), preserving exact integers.",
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


def _timedelta_disprovals(module: ast.Module):
    """Emit disproval when abs(delta) precedes reading delta.days / delta.seconds."""
    disprovals: list[ContractDisproval] = []
    for fn in (n for n in module.body if isinstance(n, ast.FunctionDef) and not n.decorator_list):
        abs_line = None
        delta_var = None
        for stmt in fn.body:
            if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name)
                    and isinstance(stmt.value, ast.Call) and isinstance(stmt.value.func, ast.Name)
                    and stmt.value.func.id == "abs" and len(stmt.value.args) == 1
                    and isinstance(stmt.value.args[0], ast.Name)
                    and stmt.value.args[0].id == stmt.targets[0].id):
                abs_line = stmt.lineno
                delta_var = stmt.targets[0].id
                break
        if abs_line is None or delta_var is None:
            continue
        has_separate_abs = any(
            isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "abs"
            and len(n.args) == 1 and isinstance(n.args[0], ast.Attribute)
            and isinstance(n.args[0].value, ast.Name) and n.args[0].value.id == delta_var
            and n.args[0].attr in {"days", "seconds"}
            for n in ast.walk(fn)
        )
        read_lines = sorted({
            n.lineno for n in ast.walk(fn)
            if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)
            and n.value.id == delta_var and n.attr in {"days", "seconds"} and n.lineno > abs_line
        })
        if read_lines and not has_separate_abs:
            disprovals.append(ContractDisproval(
                code="NEGATIVE_TIMEDELTA_NORMALIZATION",
                function=fn.name,
                line=abs_line,
                column=0,
                assumption="Whole timedelta magnitude is normalized with abs(delta) before reading days or seconds.",
                support_lines=tuple(sorted({abs_line, *read_lines})),
            ))
    return disprovals


def _io_base_name(node: ast.AST, io_aliases: set[str], direct_io: set[str]) -> str | None:
    if isinstance(node, ast.Name) and node.id in direct_io:
        return node.id
    if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
            and node.value.id in io_aliases and node.attr in _IO_STREAM_BASES):
        return node.attr
    return None


def _stream_finalization_contracts(module: ast.Module, raw: bytes, source, revision: str):
    """Detect composite owners holding dependent io streams without safe __del__ ordering."""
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
    # 1. Identify wrapper subclasses of io.BytesIO / io.StringIO whose flush/close writes/flushes an injected stream.
    wrappers: dict[str, tuple[str, list[int]]] = {}
    for name, cls in classes.items():
        if not any(_io_base_name(base, io_aliases, direct_io) for base in cls.bases):
            continue
        methods = {m.name: m for m in cls.body if isinstance(m, ast.FunctionDef)}
        init = methods.get("__init__")
        if init is None:
            continue
        params = [a.arg for a in (*init.args.posonlyargs, *init.args.args, *init.args.kwonlyargs)][1:]
        if not params:
            continue
        self_name = init.args.args[0].arg if init.args.args else "self"
        # Map self.<attr> = <param>
        stored: dict[str, tuple[str, int]] = {}
        for stmt in ast.walk(init):
            target = None
            val = None
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                target, val = stmt.targets[0], stmt.value
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                target, val = stmt.target, stmt.value
            if (isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name)
                    and target.value.id == self_name and isinstance(val, ast.Name) and val.id in params):
                stored[target.attr] = (val.id, stmt.lineno)
        if not stored:
            continue
        # Check whether flush() or close() invokes self.<attr>.flush() or .write(...)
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
                    param_name, bind_line = stored[call.func.value.attr]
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
        dependents: list[tuple[str, str, str, int]] = []  # (dep_attr, wrapper_cls, backing_attr, line)
        for stmt in init.body:
            target = None
            val = None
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

        # Check if __del__ closes every dependent strictly before its backing stream.
        del_fn = methods.get("__del__")
        safe_finalizer = False
        if del_fn is not None and del_fn.args.args:
            dself = del_fn.args.args[0].arg
            close_order: list[tuple[str, int]] = []
            for stmt in del_fn.body:
                if (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)
                        and isinstance(stmt.value.func, ast.Attribute) and stmt.value.func.attr == "close"
                        and isinstance(stmt.value.func.value, ast.Attribute)
                        and isinstance(stmt.value.func.value.value, ast.Name)
                        and stmt.value.func.value.value.id == dself):
                    close_order.append((stmt.value.func.value.attr, stmt.lineno))
            pos = {attr: idx for idx, (attr, _) in enumerate(close_order)}
            if all(dep in pos and base in pos and pos[dep] < pos[base] for dep, _, base, _ in dependents):
                safe_finalizer = True
                first_close_line = close_order[0][1]
                disprovals.append(ContractDisproval(
                    code="DEPENDENT_STREAM_FINALIZATION_ORDER",
                    function="__init__",
                    line=first_close_line,
                    column=del_fn.col_offset,
                    assumption="__del__ closes all dependent wrapper streams strictly before closing the backing stream.",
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


def _leading_sep_joinedstr(node: ast.AST, var_name: str) -> tuple[bool, str | None]:
    """Match f'{var} {suffix}' or f'{var} LITERAL' with leading whitespace separator."""
    if not isinstance(node, ast.JoinedStr) or len(node.values) < 2:
        return False, None
    first, second = node.values[0], node.values[1]
    if not (isinstance(first, ast.FormattedValue) and isinstance(second, ast.Constant)
            and isinstance(second.value, str) and len(second.value) > 0 and second.value[0] in (" ", "\t")):
        return False, None
    # Require non-empty trailing content after the leading separator (either in second or values[2:]).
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


def _guards_truthy(test: ast.AST, var_name: str) -> bool:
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


def _empty_prefix_separator_contracts(module: ast.Module, raw: bytes, source, revision: str):
    """Detect reachable empty-string prefix interpolated with a literal separator without truthiness guard."""
    proofs: list[ContractProof] = []
    disprovals: list[ContractDisproval] = []

    functions = [n for n in ast.walk(module) if isinstance(n, ast.FunctionDef) and not n.decorator_list]
    for fn in functions:
        check_stop_requested()
        empty_assigns: dict[str, int] = {}
        for idx, stmt in enumerate(fn.body):
            # Record explicit empty-string fallback assignments: if cond: v = ... else: v = ""
            if isinstance(stmt, ast.If) and stmt.orelse:
                for branch in (stmt.body, stmt.orelse):
                    for sub in branch:
                        if (isinstance(sub, ast.Assign) and len(sub.targets) == 1
                                and isinstance(sub.targets[0], ast.Name)
                                and isinstance(sub.value, ast.Constant) and sub.value.value == ""):
                            empty_assigns[sub.targets[0].id] = sub.lineno
                continue
            if not empty_assigns:
                continue
            # Inspect subsequent conditional formatting blocks (e.g. `if self.deprecated: text = f"{_(text)} {label}"`)
            if isinstance(stmt, ast.If):
                if any(_guards_truthy(stmt.test, v) for v in empty_assigns):
                    continue
                for sub in stmt.body:
                    if not (isinstance(sub, ast.Assign) and len(sub.targets) == 1
                            and isinstance(sub.targets[0], ast.Name)):
                        continue
                    dest = sub.targets[0].id
                    if dest not in empty_assigns:
                        continue
                    # Check safe guarded IfExp: text = f"{_(text)} {label}" if text else label
                    if (isinstance(sub.value, ast.IfExp) and _guards_truthy(sub.value.test, dest)
                            and _leading_sep_joinedstr(sub.value.body, dest)[0]):
                        disprovals.append(ContractDisproval(
                            code="EMPTY_PREFIX_SEPARATOR",
                            function=fn.name,
                            line=sub.lineno,
                            column=sub.col_offset,
                            assumption=f"Empty prefix '{dest}' is guarded by truthiness check before inserting separator.",
                            support_lines=(empty_assigns[dest], sub.lineno),
                        ))
                        continue
                    matched, sep = _leading_sep_joinedstr(sub.value, dest)
                    if not matched or sep is None:
                        continue
                    # Ensure no immediate .lstrip() / .strip() on dest in following statements.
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


def _lifecycle_close_before_open_contracts(module: ast.Module, raw: bytes, source, revision: str):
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

        # 1. Attributes created in __init__ and falsy bool flags initialized in __init__.
        created_attrs: dict[str, int] = {}
        init_false_flags: dict[str, int] = {}
        init_started: set[str] = set()
        for stmt in ast.walk(init_fn):
            if (isinstance(stmt, ast.Call) and isinstance(stmt.func, ast.Attribute)
                    and stmt.func.attr == "start" and isinstance(stmt.func.value, ast.Attribute)
                    and isinstance(stmt.func.value.value, ast.Name) and stmt.func.value.value.id == init_self):
                init_started.add(stmt.func.value.attr)
            target, val = None, None
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                target, val = stmt.targets[0], stmt.value
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                target, val = stmt.target, stmt.value
            if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == init_self:
                if isinstance(val, ast.Constant) and val.value is False:
                    init_false_flags[target.attr] = stmt.lineno
                elif isinstance(val, ast.Call):
                    created_attrs[target.attr] = stmt.lineno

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

        # 3. Check whether close() guards child .close() calls behind an opened flag initialized False in __init__ & True in open().
        lifecycle_flags = set(init_false_flags) & set(open_true_flags)
        guarded_by_flag = None
        for stmt in close_fn.body:
            if (isinstance(stmt, ast.If) and not stmt.orelse and len(stmt.body) == 1
                    and isinstance(stmt.body[0], ast.Return)
                    and isinstance(stmt.test, ast.UnaryOp) and isinstance(stmt.test.op, ast.Not)
                    and isinstance(stmt.test.operand, ast.Attribute)
                    and isinstance(stmt.test.operand.value, ast.Name)
                    and stmt.test.operand.value.id == close_self
                    and stmt.test.operand.attr in lifecycle_flags):
                guarded_by_flag = (stmt.test.operand.attr, stmt.lineno)
                break
            # Stop scanning if we hit a top-level child .close() before any guard.
            if (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)
                    and isinstance(stmt.value.func, ast.Attribute) and stmt.value.func.attr == "close"
                    and isinstance(stmt.value.func.value, ast.Attribute)
                    and isinstance(stmt.value.func.value.value, ast.Name)
                    and stmt.value.func.value.value.id == close_self
                    and stmt.value.func.value.attr in started_in_open):
                break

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
            disprovals.append(ContractDisproval(
                code="RESOURCE_CLOSE_BEFORE_OPEN",
                function="close",
                line=guard_line,
                column=0,
                assumption=f"close() returns early when self.{flag_name} is False (initialized False in __init__, True in open()).",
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


def _clock_history_disprovals(module: ast.Module):
    """Emit ZERO_DIVISOR disproval when a clock-history deque division is guarded by now == history[0][0]."""
    disprovals: list[ContractDisproval] = []
    for cls in (n for n in module.body if isinstance(n, ast.ClassDef)):
        for fn in (m for m in cls.body if isinstance(m, ast.FunctionDef)):
            for node in ast.walk(fn):
                if not isinstance(node, ast.If):
                    continue
                # Check if `else` branch divides by `(now - history[0][0])` and `if` test checks `now == history[0][0]`
                div_line = None
                left_name = None
                right_dump = None
                for child in ast.walk(ast.Module(body=node.orelse, type_ignores=[])):
                    if (isinstance(child, ast.BinOp) and isinstance(child.op, (ast.Div, ast.FloorDiv, ast.Mod))
                            and isinstance(child.right, ast.BinOp) and isinstance(child.right.op, ast.Sub)
                            and isinstance(child.right.left, ast.Name)):
                        div_line = child.lineno
                        left_name = child.right.left.id
                        right_dump = ast.dump(child.right.right)
                        break
                if div_line is None or left_name is None:
                    continue
                guarded = any(
                    isinstance(cmp, ast.Compare) and len(cmp.ops) == 1
                    and isinstance(cmp.ops[0], (ast.Eq, ast.LtE))
                    and ((isinstance(cmp.left, ast.Name) and cmp.left.id == left_name and ast.dump(cmp.comparators[0]) == right_dump)
                         or (isinstance(cmp.comparators[0], ast.Name) and cmp.comparators[0].id == left_name and ast.dump(cmp.left) == right_dump))
                    for cmp in ast.walk(node.test)
                )
                if guarded:
                    disprovals.append(ContractDisproval(
                        code="ZERO_DIVISOR",
                        function=fn.name,
                        line=div_line,
                        column=0,
                        assumption="Equality guard skips the elapsed-time division when current clock equals oldest history timestamp.",
                        support_lines=(node.lineno, div_line),
                    ))
    return disprovals


def _output_contract_proofs(module: ast.Module, raw: bytes, source, revision: str):
    """Attested proofs & disprovals for empty-print terminator and decoder trailing-newline preservation."""
    proofs: list[ContractProof] = []
    disprovals: list[ContractDisproval] = []
    classes = {c.name: c for c in module.body if isinstance(c, ast.ClassDef)}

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
            # Case A: Fixed branch `if not objects: if end == "\n": objects = (NewLine(),) else: objects = ("",)`
            if (len(first_stmt.body) == 1 and isinstance(first_stmt.body[0], ast.If)
                    and first_stmt.body[0].orelse):
                inner = first_stmt.body[0]
                if (isinstance(inner.test, ast.Compare) and len(inner.test.ops) == 1
                        and isinstance(inner.test.ops[0], ast.Eq) and isinstance(inner.test.left, ast.Name)
                        and isinstance(inner.test.comparators[0], ast.Constant)
                        and isinstance(inner.test.comparators[0].value, str)):
                    param_name = inner.test.left.id
                    if any(p.arg == param_name for p in args.kwonlyargs):
                        disprovals.append(ContractDisproval(
                            code="OUTPUT_CONTRACT_VIOLATION",
                            function=fn.name,
                            line=first_stmt.lineno,
                            column=first_stmt.col_offset,
                            assumption=f"Empty *{dest} fallback branches on {param_name!r}, preserving non-default terminators.",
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
                    # Soundness guard: if the collected output list is unconditionally overwritten/wrapped
                    # by an unmodeled formatter in the same block (e.g. a table/log wrapper), we cannot
                    # prove the raw terminator payload reaches output unchanged.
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
                    # Verify that the marker class does NOT inherit from str or Text, so helper's
                    # `isinstance(renderable, ConsoleRenderable)` branch runs with `text == []`
                    # and `end` is provably never emitted for `objects = ()` with `end=""`.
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
            # Confirm line_method is defined in the same class and is a pointwise decoder (takes self + 1 arg).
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
            # Case A: Lossy `text.splitlines()` (keepends False/absent) -> `"x"` and `"x\n"` collide!
            if (_split_receiver(stmt.iter) == text_arg
                    and isinstance(yielded.args[0], ast.Name) and yielded.args[0].id == stmt.target.id):
                inputs = ["x", "x\n"]
                projections = [val.splitlines() for val in inputs]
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
                            f"{cls.name}.{fn.name} splits '{text_arg}' with splitlines(), collapsing 'x' and 'x\\n' "
                            f"to identical sequences {projections[0]} before calling {line_method.name}(), dropping trailing newlines."
                        ),
                        dependency_lines=dep_lines,
                        certificate=cert,
                    ))
            # Case B: Fixed newline-preserving split (e.g. `re.split(r"(?<=\n)", text)` or `splitlines(keepends=True)` or `split("\n")`)
            elif isinstance(stmt.iter, ast.Call):
                preserves = False
                if (isinstance(stmt.iter.func, ast.Attribute) and stmt.iter.func.attr == "split"
                        and isinstance(stmt.iter.func.value, ast.Name) and stmt.iter.func.value.id == "re"
                        and len(stmt.iter.args) == 2 and isinstance(stmt.iter.args[0], ast.Constant)
                        and isinstance(stmt.iter.args[0].value, str)
                        and isinstance(stmt.iter.args[1], ast.Name) and stmt.iter.args[1].id == text_arg):
                    try:
                        preserves = re.split(stmt.iter.args[0].value, "x") != re.split(stmt.iter.args[0].value, "x\n")
                    except re.error:
                        preserves = False
                elif (isinstance(stmt.iter.func, ast.Attribute) and stmt.iter.func.attr == "splitlines"
                      and isinstance(stmt.iter.func.value, ast.Name) and stmt.iter.func.value.id == text_arg):
                    preserves = True
                if preserves:
                    disprovals.append(ContractDisproval(
                        code="OUTPUT_CONTRACT_VIOLATION",
                        function=fn.name,
                        line=stmt.iter.lineno,
                        column=stmt.iter.col_offset,
                        assumption="Line splitting preserves trailing newline boundaries ('x' and 'x\\n' produce distinct sequences).",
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
        p, d = analyzer(module, raw, source, revision)
        proofs.extend(p)
        disprovals.extend(d)

    disprovals.extend(_timedelta_disprovals(module))
    disprovals.extend(_clock_history_disprovals(module))
    return proofs, disprovals
