"""Source proofs for a bounded subset of Python correctness defects."""

import ast
import dis
import hashlib
import json
from collections.abc import Iterable, Iterator
from inspect import CO_ASYNC_GENERATOR, CO_COROUTINE, CO_GENERATOR, Parameter, Signature
from types import CodeType

from app.ingestion.parser import python_scope_bindings
from app.schemas.enums import Severity
from app.schemas.evidence import Evidence
from app.schemas.static_finding import StaticFinding


PYTHON_CORRECTNESS_SOURCE = "repolens-python-correctness"
CROSS_FILE_COROUTINE_DETECTOR = "python.correctness.cross-file-discarded-coroutine"
PROTOCOL_RULES = frozenset({"ASYNC_ITERATOR_FACTORY", "COROUTINE_PROTOCOL_RETURN"})
BINDING_RULE = "PYTHON_DUPLICATE_BINDING"
EXACT_REWRITES = frozenset({"ASYNC_ITERATOR_FACTORY", "ASYNC_DELAY_DISCARDED", BINDING_RULE})
RANGE_RULE = "DOCUMENTED_RANGE_REDUCTION"
CALL_RULE = "LITERAL_DOCUMENTED_EXAMPLE"
DURATION_RULE = "NEGATIVE_TIMEDELTA_NORMALIZATION"
IMPORT_RULES = frozenset({CALL_RULE, DURATION_RULE})
REPLAY_RULES = {
    DURATION_RULE: (
        "The elapsed time unit depends on the direction of the interval",
        "Normalize the entire interval before reading components. Check equal distances in both directions.",
    ),
    "SINGLE_SAMPLE_INTERVAL": (
        "The first sample gives a zero elapsed interval",
        "Require a distinct earlier sample before evaluating a rate. Check the initial call and equal readings.",
    ),
    CALL_RULE: (
        "A documented call raises before returning its stated result",
        "Check the documented input and the divisor on the recorded path. Verify the intended result with a regression test.",
    ),
    "INTEGER_REDUCTION_BOUNDARY": (
        "An integer reduction divides by zero at a defined boundary",
        "Handle the zero operand before dividing and check both argument orders against the integer operation.",
    ),
    "ITERATOR_OVERWRITES_UPDATE": (
        "The next iteration discards an update to the loop index",
        "Use an explicit cursor if the update should determine the next position, or remove the unused assignment.",
    ),
    "DOCUMENTED_POLYNOMIAL_INTERPOLATION": (
        "Zero pivot for a valid polynomial fit",
        "Choose a nonzero pivot before dividing and check that the fitted polynomial passes through every point.",
    ),
    "UNBOUNDED_RECURSIVE_PATH": (
        "Recursive call has no reachable exit on a documented input",
        "Check the input domain before recursing and ensure each step approaches a reachable stopping condition.",
    ),
}
CERTIFICATE_RULES = frozenset({RANGE_RULE, *REPLAY_RULES})
# These data-model operations require an immediate result of a specific type.
# __anext__, __aenter__, etc. are intentionally absent: they accept awaitables.
_IMMEDIATE_RESULTS = {
    "__aiter__": "an asynchronous iterator on Python 3.7+",
    "__iter__": "an iterator", "__init__": "None", "__len__": "an integer",
    "__bool__": "a bool", "__hash__": "an integer", "__str__": "a string",
    "__repr__": "a string", "__index__": "an integer",
}
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_SCOPE_BOUNDARIES = (*_FUNCTIONS, ast.ClassDef, ast.Lambda, ast.GeneratorExp,
                     ast.ListComp, ast.SetComp, ast.DictComp)


def _suite_terminates(nodes: Iterable[ast.AST]) -> bool:
    # Restrict this proof to simple, structured branches. In particular,
    # try/finally and loop exits require separate control-flow reasoning.
    for node in nodes:
        if isinstance(node, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            return True
        if isinstance(node, ast.If):
            if isinstance(node.test, ast.Constant):
                if _suite_terminates(node.body if node.test.value else node.orelse):
                    return True
            elif node.orelse and _suite_terminates(node.body) and _suite_terminates(node.orelse):
                return True
    return False


def _contains_own_yield(function: ast.AsyncFunctionDef) -> bool:
    """Classify the lexical function, not nested function bodies.

    Unreachable yield still changes coroutine classification at compile time.
    Definition-time defaults and decorators belong to the containing scope.
    """
    pending = list(function.body)
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.Yield, ast.YieldFrom)):
            return True
        if isinstance(node, (*_FUNCTIONS, ast.ClassDef)):
            pending.extend(child for child in ast.iter_child_nodes(node) if not isinstance(child, ast.stmt))
        elif isinstance(node, ast.Lambda):
            pending.append(node.args)
        else:
            pending.extend(ast.iter_child_nodes(node))
    return False


def _reachable(nodes: Iterable[ast.AST]) -> Iterator[ast.AST]:
    for node in nodes:
        yield node
        if _suite_terminates((node,)):
            break


def _body_nodes(body: list[ast.stmt], *, include_definitions: bool = False) -> Iterator[ast.AST]:
    pending: list[ast.AST] = list(reversed(list(_reachable(body))))
    while pending:
        node = pending.pop()
        if include_definitions and isinstance(node, _FUNCTIONS):
            yield node  # The caller enters the body separately with its own lexical scope.
        if not isinstance(node, _SCOPE_BOUNDARIES):
            yield node
            if isinstance(node, ast.BoolOp):
                # Only literal short-circuit conditions are decided here.
                # Unknown operands retain both possible evaluation paths.
                operands = []
                for operand in node.values:
                    operands.append(operand)
                    if isinstance(operand, ast.Constant):
                        if ((isinstance(node.op, ast.And) and not operand.value)
                            or (isinstance(node.op, ast.Or) and operand.value)):
                            break
                pending.extend(reversed(operands))
            elif isinstance(node, ast.IfExp) and isinstance(node.test, ast.Constant):
                pending.append(node.body if node.test.value else node.orelse)
            elif isinstance(node, ast.Assert) and isinstance(node.test, ast.Constant) and node.test.value:
                pass
            elif isinstance(node, (ast.If, ast.While)) and isinstance(node.test, ast.Constant):
                pending.extend(reversed(list(_reachable(node.body if node.test.value else node.orelse))))
            else:
                children = []
                for _, value in ast.iter_fields(node):
                    if isinstance(value, list):
                        # Statement suites have independent control flow. A
                        # terminating statement cannot make later statements
                        # in the same suite reachable.
                        children.extend(_reachable(item for item in value if isinstance(item, ast.AST)))
                    elif isinstance(value, ast.AST):
                        children.append(value)
                pending.extend(reversed(children))


def _signature(args: ast.arguments) -> Signature:
    positional = [*args.posonlyargs, *args.args]
    first_default = len(positional) - len(args.defaults)
    parameters = [
        Parameter(arg.arg,
                  Parameter.POSITIONAL_ONLY if i < len(args.posonlyargs) else Parameter.POSITIONAL_OR_KEYWORD,
                  default=None if i >= first_default else Parameter.empty)
        for i, arg in enumerate(positional)
    ]
    if args.vararg:
        parameters.append(Parameter(args.vararg.arg, Parameter.VAR_POSITIONAL))
    parameters.extend(Parameter(arg.arg, Parameter.KEYWORD_ONLY,
                                default=None if default is not None else Parameter.empty)
                      for arg, default in zip(args.kwonlyargs, args.kw_defaults))
    if args.kwarg:
        parameters.append(Parameter(args.kwarg.arg, Parameter.VAR_KEYWORD))
    return Signature(parameters)


def _call_binds(call: ast.Call, signature: Signature) -> bool:
    names = [keyword.arg for keyword in call.keywords]
    if None in names or len(names) != len(set(names)) or any(isinstance(arg, ast.Starred) for arg in call.args):
        return False
    try:
        signature.bind(*call.args, **{name: None for name in names})
    except TypeError:
        return False
    return True


def _positive_sleep_argument(call: ast.Call) -> bool:
    if len(call.args) != 1 or call.keywords or not isinstance(call.args[0], ast.Constant):
        return False
    seconds = call.args[0].value
    return type(seconds) in (float, int) and 0 < seconds <= 86_400


def _function_scope(function: ast.FunctionDef | ast.AsyncFunctionDef):
    bindings = python_scope_bindings(function.body)
    args = function.args
    bindings.update(arg.arg for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg)
                    if arg is not None)
    return bindings


def discarded_calls(tree: ast.Module):
    """Collect statement calls with every lexical function binding that can hide an import."""
    pending = [(fn, None, 1) for fn in _reachable(tree.body) if isinstance(fn, _FUNCTIONS)]
    for cls in _reachable(tree.body):
        if isinstance(cls, ast.ClassDef):
            pending.extend((fn, None, 1) for fn in _reachable(cls.body) if isinstance(fn, _FUNCTIONS))
    while pending:
        fn, outer, depth = pending.pop()
        local = _function_scope(fn)
        if outer is not None:
            local |= outer
        for node in _body_nodes(fn.body, include_definitions=True):
            if isinstance(node, _FUNCTIONS) and depth < 6:
                pending.append((node, local, depth + 1))
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
                yield fn, local, node


def asyncio_import_available(paths: Iterable[str]) -> bool:
    return not any(
        {"asyncio", "asyncio.py", "asyncio.pyc", "asyncio.pyd", "asyncio.so"}.intersection(
            path.replace("\\", "/").lower().split("/"))
        for path in paths
    )


def unshadowed_asyncio(manifest) -> bool:
    if manifest is None or getattr(getattr(manifest, "analysis_scope", None), "truncated", False):
        return False
    return asyncio_import_available(entry.path for entry in manifest.files)


def compiled_discard_sites(code: CodeType) -> set[tuple[int, int, int, int]]:
    """Exact call spans whose return values the compiler actually discards.

    A necessary condition only. An emitted branch can still be infeasible.
    """
    result = set()
    pending = [code]
    while pending:
        current = pending.pop()
        pending.extend(c for c in current.co_consts if isinstance(c, CodeType))
        previous = None
        for op in dis.get_instructions(current):
            if (op.opname == "POP_TOP" and previous is not None
                    and previous.opname in {"CALL", "CALL_KW", "CALL_FUNCTION_EX"}):
                pos = previous.positions
                if pos and None not in pos:
                    result.add((pos.lineno, pos.end_lineno, pos.col_offset, pos.end_col_offset))
            previous = op
    return result


def discard_site(call: ast.Call):
    return (call.lineno, call.end_lineno, call.col_offset, call.end_col_offset)


def discarded_delay_findings(path, tree, *, verified_text=None):
    """A standard asyncio delay returns a coroutine. The caller must consume it."""
    imports = {}
    for stmt in _reachable(tree.body):
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                if alias.name == "asyncio":
                    imports[alias.asname or "asyncio", "sleep"] = stmt.lineno
        elif isinstance(stmt, ast.ImportFrom) and not stmt.level and stmt.module == "asyncio":
            for alias in stmt.names:
                if alias.name == "sleep":
                    imports[alias.asname or "sleep", ""] = stmt.lineno
    if not imports:
        return
    roots = {name for name, _ in imports}
    module = python_scope_bindings(tree.body)
    if module["*"]:
        return
    for item in ast.walk(tree):
        if (isinstance(item, ast.Global) and roots.intersection(item.names)
                or isinstance(item, ast.Attribute) and item.attr == "sleep" and not isinstance(item.ctx, ast.Load)
                or isinstance(item, ast.Name) and item.id in {"exec", "setattr", "delattr", "globals"}):
            return
    sites = None
    for fn, local, stmt in discarded_calls(tree):
        call = stmt.value
        if not isinstance(fn, ast.AsyncFunctionDef) or stmt.end_lineno != stmt.lineno:
            continue
        if isinstance(call.func, ast.Name):
            root, member = call.func.id, ""
        elif isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
            root, member = call.func.value.id, call.func.attr
        else:
            continue
        imported = imports.get((root, member))
        if (imported is None or imported >= fn.lineno or root.startswith("__") or local[root]
                or module[root] != 1 or len(call.args) != 1 or call.keywords
                or not isinstance(call.args[0], ast.Constant) or type(call.args[0].value) not in (int, float)
                or not 0 <= call.args[0].value <= 86400):
            continue
        if sites is None:
            try:
                code = compile(verified_text if verified_text is not None else tree, "<repository>",
                               "exec", dont_inherit=True, optimize=0)
                sites = compiled_discard_sites(code)
            except (SyntaxError, ValueError, OverflowError, RecursionError):
                return
        if discard_site(call) not in sites:
            continue
        yield _finding(path, stmt, "ASYNC_DELAY_DISCARDED", "Async delay is discarded",
                       f"The standard asyncio.sleep import at line {imported} creates a coroutine here. "
                       "This standalone expression discards it without suspending the caller.",
                       "Await the delay in this asynchronous function if suspension is intended.")


def delay_repair_holds(before: str, after: str, line: int) -> bool:
    """Require exactly the original call as the operand of a single added await."""
    original = before.split("\n")
    if not 1 <= line <= len(original):
        return False
    statement = original[line - 1]
    offset = len(statement) - len(statement.lstrip(" \t"))
    original[line - 1] = statement[:offset] + "await " + statement[offset:]
    if "\n".join(original) != after:
        return False
    try:
        tree = ast.parse(after)
        compile(tree, "<patched>", "exec", dont_inherit=True, optimize=0)
        awaited = [n for n in ast.walk(tree) if isinstance(n, ast.Expr) and n.lineno == line
                   and isinstance(n.value, ast.Await) and isinstance(n.value.value, ast.Call)]
        if len(awaited) != 1:
            return False
        awaited[0].value = awaited[0].value.value
        return ast.dump(tree) == ast.dump(ast.parse(before))
    except (SyntaxError, ValueError, RecursionError, OverflowError):
        return False


def _finding(path: str, node: ast.AST, rule: str, title: str, description: str, mitigation: str) -> StaticFinding:
    return StaticFinding(
        tool=PYTHON_CORRECTNESS_SOURCE, source_tool=PYTHON_CORRECTNESS_SOURCE,
        rule_id=rule, detector_id=rule, detector_kind="static_scanner", title=title,
        description=description, severity=Severity.MEDIUM, category="correctness",
        evidence=Evidence(file_path=path, start_line=node.lineno, end_line=node.lineno),
        mitigation=mitigation, confidence="HIGH",
    )


def _compiled_methods(module: str | ast.Module):
    """Read compiler metadata only. Never load, import or execute a target."""
    try:
        code = compile(module, "<repository>", "exec", dont_inherit=True, optimize=0)
    except (SyntaxError, TypeError, ValueError, OverflowError, RecursionError):
        return {}
    mask = CO_COROUTINE | CO_GENERATOR | CO_ASYNC_GENERATOR
    return {
        (cls.co_name, cls.co_firstlineno): {
            (method.co_name, method.co_firstlineno): method.co_flags & mask
            for method in cls.co_consts if isinstance(method, CodeType)
        }
        for cls in code.co_consts if isinstance(cls, CodeType)
    }


def _identity_iterator(cls, factory, flags) -> bool:
    advance = next((fn for fn in cls.body if isinstance(fn, ast.AsyncFunctionDef)
                    and fn.name == "__anext__"), None)
    if (advance is None or advance.decorator_list or len(factory.body) != 1
            or python_scope_bindings(cls.body)["__anext__"] != 1
            or flags.get(("__anext__", advance.lineno)) != CO_COROUTINE):
        return False
    statement = factory.body[0]
    args = [*factory.args.posonlyargs, *factory.args.args]
    if (not args or not isinstance(statement, ast.Return)
            or not isinstance(statement.value, ast.Name) or statement.value.id != args[0].arg):
        return False
    try:
        _signature(advance.args).bind(None)
    except (TypeError, ValueError):
        return False
    return True


def protocol_findings(path: str, tree: ast.Module, *, verified_text: str | None = None) -> Iterator[StaticFinding]:
    """Prove a return-kind mismatch only for directly bound, ordinary classes."""
    sites = [(cls, fn) for cls in _reachable(tree.body) if isinstance(cls, ast.ClassDef)
             and not (cls.decorator_list or cls.keywords or cls.bases or getattr(cls, "type_params", ()))
             for fn in _reachable(cls.body) if isinstance(fn, ast.AsyncFunctionDef)
             and fn.name in _IMMEDIATE_RESULTS and not fn.decorator_list]
    if not sites:
        return
    module = python_scope_bindings(tree.body)
    last_star = 0
    explicit_factory = False
    changed = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and any(a.name == "*" for a in node.names):
            last_star = max(last_star, node.lineno)
        if isinstance(node, ast.Attribute) and node.attr == "__aiter__":
            explicit_factory = True
        if isinstance(node, ast.Name) and node.id in {"setattr", "delattr", "exec", "locals", "globals"}:
            return
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
            changed.add(node.attr)
        if isinstance(node, ast.Global):
            changed.update(node.names)
    compiled = _compiled_methods(verified_text if verified_text is not None else tree)
    current = None
    for cls, fn in sites:
        if cls is not current:
            current = cls
            members = python_scope_bindings(cls.body)
            flags = compiled.get((cls.name, cls.lineno), {})
        if (cls.lineno < last_star or module[cls.name] != 1 or members[fn.name] != 1 or members["__new__"]
                or changed.intersection({cls.name, fn.name, "__new__"})):
            continue
        try:
            signature = _signature(fn.args)
            if fn.name == "__init__":
                signature.bind_partial(None)
            else:
                signature.bind(None)
        except (TypeError, ValueError):
            continue
        if verified_text is None and _contains_own_yield(fn):
            continue
        # Recompile from independently attested bytes at publication. This
        # catches unreachable yields, invalid scopes and eliminated definitions.
        if flags.get((fn.name, fn.lineno)) != CO_COROUTINE:
            continue
        rule = "COROUTINE_PROTOCOL_RETURN"
        if (fn.name == "__aiter__" and not explicit_factory and "__anext__" not in changed
                and _identity_iterator(cls, fn, flags)):
            rule = "ASYNC_ITERATOR_FACTORY"
        yield _finding(path, fn, rule, "Python protocol receives a coroutine",
                       f"Calling {cls.name}.{fn.name} as defined produces a coroutine before its body runs. "
                       f"The Python protocol requires {_IMMEDIATE_RESULTS[fn.name]} immediately. "
                       "Normal protocol dispatch with matching arguments raises TypeError.",
                       "Return the required value synchronously and move awaiting to an asynchronous operation.")


def iterator_repair_holds(before: str, after: str, line: int) -> bool:
    """Check the exact edit and the result contract, even if the detector goes silent."""
    original = before.split("\n")
    updated = after.split("\n")
    index = line - 1
    if (not 0 <= index < len(original) or len(original) != len(updated)
            or original[:index] != updated[:index] or original[index+1:] != updated[index+1:]
            or not updated[index].lstrip().startswith("def __aiter__(")
            or original[index] != updated[index].replace("def __aiter__(", "async def __aiter__(", 1)):
        return False
    tree = ast.parse(after)
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and (node.attr == "__aiter__" or
                (node.attr == "__anext__" and isinstance(node.ctx, (ast.Store, ast.Del)))):
            return False
    for cls in tree.body:
        if not isinstance(cls, ast.ClassDef):
            continue
        for factory in cls.body:
            if isinstance(factory, ast.FunctionDef) and factory.name == "__aiter__" and factory.lineno == line:
                flags = _compiled_methods(after).get((cls.name, cls.lineno), {})
                return flags.get(("__aiter__", line)) == 0 and _identity_iterator(cls, factory, flags)
    return False


def binding_findings(path, tree, *, verified_text=None):
    from app.agent_runtime.deepresolve_output import binding_diagnostic, duplicate_binding

    candidate = duplicate_binding(ast.walk(tree))
    if not candidate or (verified_text is not None and not binding_diagnostic(verified_text, candidate)):
        return
    kind, _, first, line, column = candidate
    anchor = next(n for n in ast.walk(tree) if isinstance(n, (ast.keyword, ast.arg))
                  and n.lineno == line and n.col_offset == column)
    yield _finding(path, anchor, BINDING_RULE, "Python rejects a repeated binding",
                   f"The {kind} at line {line} repeats the name at line {first}. "
                   "Python raises SyntaxError before this module executes.",
                   "Resolve the repeated binding and check the intended arguments before use.")


def _literal_keyword_edit(source, line):
    """Only adjacent, byte-identical literal arguments. AST offsets count UTF-8 bytes."""
    tree = ast.parse(source)
    raw = source.split("\n")[line - 1].encode()
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call):
            continue
        for left, right in zip(call.keywords, call.keywords[1:]):
            if (not left.arg or left.arg != right.arg or not isinstance(left.value, ast.Constant)
                    or not left.lineno == left.end_lineno == right.lineno == right.end_lineno == line):
                continue
            if (raw[left.col_offset:left.end_col_offset] == raw[right.col_offset:right.end_col_offset]
                    and raw[left.end_col_offset:right.col_offset].strip() == b","):
                return (raw[:left.end_col_offset] + raw[right.end_col_offset:]).decode()
    return None


def binding_repair_holds(before, after, line):
    """Compile the proposed bytes and compare the entire AST outside one redundant literal."""
    from app.agent_runtime.deepresolve_output import binding_diagnostic, duplicate_binding

    try:
        tree = ast.parse(before)
        candidate = duplicate_binding(ast.walk(tree))
        if (not candidate or candidate[0] != "keyword" or candidate[2] != line or candidate[3] != line
                or not binding_diagnostic(before, candidate)):
            return False
        original = before.split("\n")
        original[line - 1] = _literal_keyword_edit(before, line)
        if original[line - 1] is None or "\n".join(original) != after:
            return False
        compile(after, "<patched>", "exec", dont_inherit=True, optimize=0)
        for call in ast.walk(tree):
            if isinstance(call, ast.Call):
                for index, kw in enumerate(call.keywords):
                    if (kw.lineno, kw.col_offset) == (line, candidate[4]) and index > 0:
                        if ast.dump(kw) != ast.dump(call.keywords[index - 1]):
                            return False
                        del call.keywords[index]
                        return ast.dump(tree) == ast.dump(ast.parse(after))
    except (SyntaxError, ValueError, TypeError, OverflowError, RecursionError, IndexError):
        return False
    return False


def exact_rewrite(source: str, rule: str, line: int) -> str | None:
    """Preview the supported edit without normalizing unrelated bytes."""
    if not source.endswith("\n") or "\r" in source or "\x00" in source:
        return None
    lines = source.split("\n")
    if not 1 <= line < len(lines):
        return None
    old = lines[line - 1]
    if rule == "ASYNC_DELAY_DISCARDED":
        offset = len(old) - len(old.lstrip(" \t"))
        lines[line - 1] = old[:offset] + "await " + old[offset:]
        check = delay_repair_holds
    elif rule == "ASYNC_ITERATOR_FACTORY":
        lines[line - 1] = old.replace("async def __aiter__(", "def __aiter__(", 1)
        check = iterator_repair_holds
    elif rule == BINDING_RULE:
        edit = _literal_keyword_edit(source, line)
        if edit is None:
            return None
        lines[line - 1] = edit
        check = binding_repair_holds
    else:
        return None
    proposed = "\n".join(lines)
    return proposed if check(source, proposed, line) else None


def _certified(item: StaticFinding, proof: dict) -> StaticFinding:
    encoded = json.dumps(proof, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    item.raw_details["certificate_sha256"] = hashlib.sha256(encoded).hexdigest()
    return item


def source_tree(text: str) -> ast.Module:
    tree = ast.parse(text)
    raw = text.encode("utf-8")
    if len(raw) <= 65536 and "coding" not in "\n".join(text.split("\n", 2)[:2]):
        tree._source_sha256 = hashlib.sha256(raw).hexdigest()
    return tree


def imported_observations(path, tree, present, load):
    from app.agent_runtime.deepresolve_module_slice import identity_summary
    from app.agent_runtime.deepresolve_numeric_witness import duration_observations

    for proof in duration_observations(tree, lambda wrapper: identity_summary(path, tree, wrapper, present, load)):
        proof["source_sha256"] = tree._source_sha256
        yield proof


def imported_call_findings(path, tree, paths, load):
    from app.agent_runtime.deepresolve_module_slice import Unsupported, link_imported_calls
    from app.agent_runtime.deepresolve_output import documented_failures, replay_candidate, replay_explanation

    if not getattr(tree, "_source_sha256", None) or not replay_candidate(tree):
        return
    for proof in imported_observations(path, tree, paths.__contains__, load):
        support = proof["support"]
        location = next(n for n in ast.walk(tree) if isinstance(n, ast.Call) and n.lineno == proof["line"])
        title, mitigation = REPLAY_RULES[DURATION_RULE]
        item = _finding(path, location, DURATION_RULE, title, replay_explanation(proof), mitigation)
        item.raw_details["supporting_evidence"] = [
            dict(file_path=file, start_line=site, end_line=site)
            for file, site in ((path, proof["returns"][0]), (path, support["binding"]),
                               (support["path"], support["lines"][0]))
        ]
        yield _certified(item, proof)
    try:
        linked = link_imported_calls(path, tree, paths, load)
    except (Unsupported, SyntaxError, TypeError, ValueError, OverflowError, RecursionError):
        return
    if linked is None:
        return
    module, dep, other, binding, offset = linked
    for proof in documented_failures(module, entry_limit=offset):
        trace = proof["path_lines"]
        crossing = next((i for i, site in enumerate(trace) if site > offset), None)
        if not crossing:
            continue  # The taken path did not actually cross the boundary.
        remote = proof["line"] > offset
        unit = other if remote else tree
        line = proof["line"] - (offset if remote else 0)
        location = next((n for n in ast.walk(unit) if isinstance(n, (ast.expr, ast.stmt))
                         and n.lineno == line and n.col_offset == proof["column"]), None)
        if location is None:
            continue
        proof["sources"] = {path: tree._source_sha256, dep: other._source_sha256}
        proof["entry"] = path
        proof["dependency_offset"] = offset
        title, mitigation = REPLAY_RULES[CALL_RULE]
        description = replay_explanation(dict(proof, line=line))
        item = _finding(dep if remote else path, location, CALL_RULE, title, description, mitigation)
        # Cite the executed statement on the other side of the call. If the
        # callee fails on entry, repeating its first line loses an anchor when
        # canonical source grounding removes duplicate locations.
        other_site = (path, trace[crossing - 1]) if remote else (dep, trace[crossing] - offset)
        item.raw_details["supporting_evidence"] = [
            dict(file_path=file, start_line=site, end_line=site)
            for file, site in ((path, proof["contract"]["example"]), (path, binding), other_site)
        ]
        yield _certified(item, proof)


def replay_findings(path: str, tree: ast.Module) -> Iterator[StaticFinding]:
    from app.agent_runtime.deepresolve_output import replay_candidate, replay_explanation, replay_observations

    if not replay_candidate(tree):
        return

    for proof in replay_observations(tree):
        proof["source_ast_sha256"] = hashlib.sha256(ast.dump(tree, include_attributes=True).encode()).hexdigest()
        rule = proof["contract"]["kind"]
        title, mitigation = REPLAY_RULES[rule]
        location = next(n for n in ast.walk(tree) if isinstance(n, (ast.expr, ast.stmt))
                        and n.lineno == proof["line"] and n.col_offset == proof.get("column", n.col_offset))
        yield _certified(_finding(path, location, rule, title, replay_explanation(proof), mitigation), proof)


def range_findings(path: str, tree: ast.Module) -> Iterator[StaticFinding]:
    if not any(isinstance(cls, ast.ClassDef) and ">>>" in (ast.get_docstring(cls) or "") for cls in tree.body):
        return
    from app.agent_runtime.deepresolve_output import range_observation

    proof = range_observation(tree, [])
    if not proof:
        return
    contract = proof["contract"]
    size = proof["calls"][0]["args"][0]
    value = proof["calls"][1]["args"][1]
    line = proof["line"]
    item = _finding(
        path, next(node for node in ast.walk(tree) if isinstance(node, ast.Return) and node.lineno == line),
        RANGE_RULE, "Documented range result disagrees with replay",
        f"After setting each of {size} positions to {value} on a fresh instance, the documented "
        f"{contract['operation']} over [0, {size}) is {proof['expected']}. "
        f"{proof['function']} returned {proof['actual']} in bounded replay. "
        f"See the update contract at line {contract['setter']} and the query at line {contract['start']}.",
        "Check the update and query against a plain array after every write, including partial ranges.",
    )
    yield _certified(item, proof)


def python_correctness_findings(path: str, tree: ast.Module, *, stdlib_asyncio=False) -> Iterator[StaticFinding]:
    yield from binding_findings(path, tree)
    if stdlib_asyncio:
        yield from discarded_delay_findings(path, tree)
    yield from protocol_findings(path, tree)
    yield from range_findings(path, tree)
    yield from replay_findings(path, tree)
    module_bindings = python_scope_bindings(tree.body)
    global_declarations = set()
    sleep_rebound = False
    wildcard_import = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Global):
            global_declarations.update(node.names)
        elif isinstance(node, ast.ImportFrom):
            wildcard_import |= any(alias.name == "*" for alias in node.names)
        elif isinstance(node, ast.Attribute) and node.attr == "sleep" and isinstance(node.ctx, (ast.Store, ast.Del)):
            sleep_rebound = True

    def stable(name: str, expected: int) -> bool:
        return not wildcard_import and name not in global_declarations and module_bindings[name] == expected

    sleep_imports = {}
    coroutines = {}
    for statement in tree.body:
        if isinstance(statement, ast.Import) and not sleep_rebound:
            for alias in statement.names:
                name = alias.asname or alias.name
                if alias.name == "time" and stable(name, 1):
                    sleep_imports[(name, "sleep")] = statement.end_lineno
        elif (isinstance(statement, ast.ImportFrom) and statement.module == "time" and not statement.level
              and not sleep_rebound):
            for alias in statement.names:
                name = alias.asname or alias.name
                if alias.name == "sleep" and stable(name, 1):
                    sleep_imports[(name, "")] = statement.end_lineno
        elif (isinstance(statement, ast.AsyncFunctionDef) and stable(statement.name, 1)
              and not statement.decorator_list
              and not _contains_own_yield(statement)):
            try:
                coroutines[statement.name] = (statement.lineno, _signature(statement.args))
            except ValueError:
                continue

    functions = [statement for statement in tree.body if isinstance(statement, _FUNCTIONS)]
    discard_sites = None
    # A method body in a module-level class resolves nonlocals against the
    # module rather than the class namespace. Do not descend into nested
    # functions or classes, whose lexical bindings need additional proof.
    for statement in tree.body:
        if isinstance(statement, ast.ClassDef):
            functions.extend(member for member in statement.body if isinstance(member, _FUNCTIONS))
    for function in functions:
        local = _function_scope(function)
        # Detect provably mutated mutable default arguments (list/dict/set literal
        # default that is mutated in the reachable body before any rebinding).
        pos_args = [*function.args.posonlyargs, *function.args.args]
        mutable_defaults: dict[str, tuple[int, str]] = {}
        defaults_offset = len(pos_args) - len(function.args.defaults)
        for idx, default in enumerate(function.args.defaults):
            arg = pos_args[defaults_offset + idx]
            if isinstance(default, ast.List):
                mutable_defaults[arg.arg] = (default.lineno, "list")
            elif isinstance(default, ast.Dict):
                mutable_defaults[arg.arg] = (default.lineno, "dict")
            elif isinstance(default, ast.Set) or (
                isinstance(default, ast.Call) and isinstance(default.func, ast.Name)
                and default.func.id in {"list", "dict", "set"} and not default.args and not default.keywords
                and stable(default.func.id, 0)
            ):
                kind_name = default.func.id if isinstance(default, ast.Call) else "set"
                mutable_defaults[arg.arg] = (default.lineno, kind_name)
        for arg, default in zip(function.args.kwonlyargs, function.args.kw_defaults):
            if default is None:
                continue
            if isinstance(default, ast.List):
                mutable_defaults[arg.arg] = (default.lineno, "list")
            elif isinstance(default, ast.Dict):
                mutable_defaults[arg.arg] = (default.lineno, "dict")
            elif isinstance(default, ast.Set):
                mutable_defaults[arg.arg] = (default.lineno, "set")
        if mutable_defaults:
            mutating_arities = {
                "list": {"append": {1}, "extend": {1}, "insert": {2}, "pop": {0, 1},
                         "remove": {1}, "clear": {0}, "reverse": {0}, "sort": {0}},
                "dict": {"update": {1}, "pop": {1, 2}, "popitem": {0}, "clear": {0},
                         "setdefault": {1, 2}},
                "set": {"add": {1}, "discard": {1}, "remove": {1}, "pop": {0},
                        "clear": {0}, "update": {1}},
            }
            rebound_params: set[str] = set()
            for node in _body_nodes(function.body):
                if isinstance(node, ast.Assign):
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name) and tgt.id in mutable_defaults:
                            rebound_params.add(tgt.id)
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                    if node.target.id in mutable_defaults:
                        rebound_params.add(node.target.id)
            reported_mutable: set[str] = set()
            for node in _body_nodes(function.body):
                mutated_name: str | None = None
                if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and isinstance(node.func.value, ast.Name)
                        and node.func.value.id in mutable_defaults
                        and not node.keywords and not any(isinstance(arg, ast.Starred) for arg in node.args)
                        and len(node.args) in mutating_arities[mutable_defaults[node.func.value.id][1]].get(node.func.attr, ())):
                    mutated_name = node.func.value.id
                elif isinstance(node, ast.Assign):
                    for tgt in node.targets:
                        if (isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Name)
                                and tgt.value.id in mutable_defaults and mutable_defaults[tgt.value.id][1] in {"list", "dict"}):
                            mutated_name = tgt.value.id
                            break
                elif (isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name)
                      and node.target.id in mutable_defaults):
                    kind = mutable_defaults[node.target.id][1]
                    if ((kind == "list" and isinstance(node.op, (ast.Add, ast.Mult)))
                            or (kind in {"dict", "set"} and isinstance(node.op, ast.BitOr))
                            or (kind == "set" and isinstance(node.op, (ast.BitAnd, ast.BitXor, ast.Sub)))):
                        mutated_name = node.target.id
                if mutated_name and mutated_name not in rebound_params and mutated_name not in reported_mutable:
                    reported_mutable.add(mutated_name)
                    _, kind_name = mutable_defaults[mutated_name]
                    yield _finding(
                        path, function, "MUTABLE_DEFAULT_MUTATION",
                        f"Mutable default argument '{mutated_name}' is mutated across calls",
                        (
                            f"Parameter '{mutated_name}' defaults to a mutable {kind_name} in '{function.name}' "
                            f"and is mutated at line {node.lineno}, leaking state across separate invocations."
                        ),
                        (
                            f"Use '{mutated_name}: {kind_name} | None = None' and initialize "
                            f"'{mutated_name} = {kind_name}() if {mutated_name} is None else {mutated_name}' inside the function body."
                        ),
                    )
        # Build parent map & cleanup/test context for context-sensitive BROAD_EXCEPTION_SWALLOW
        _CLEANUP_CALL_NAMES = frozenset({
            "close", "unlink", "remove", "rmtree", "shutdown", "terminate", "kill",
            "cancel", "join", "release", "flush", "dispose", "clear", "rmdir", "disconnect",
        })
        _finally_tries: set[int] = set()
        for _n in _body_nodes(function.body):
            if isinstance(_n, ast.Try) and _n.finalbody:
                for _sub in _body_nodes(_n.finalbody):
                    if isinstance(_sub, ast.Try):
                        _finally_tries.add(id(_sub))
        _is_cleanup_fn = function.name in {"__del__", "__exit__", "__aexit__", "close", "cleanup", "teardown", "tearDown"}
        _is_test_fn = function.name.startswith("test_")
        _fn_has_assert = any(
            isinstance(_n, ast.Assert)
            or (isinstance(_n, ast.Call) and isinstance(_n.func, ast.Attribute) and _n.func.attr.startswith("assert"))
            for _n in _body_nodes(function.body)
        )

        def _is_intentional_suppression_context(try_node: ast.Try) -> bool:
            # 1. Optional-import / capability probe: try body only performs import(s)
            if try_node.body and all(isinstance(s, (ast.Import, ast.ImportFrom)) for s in try_node.body):
                return True
            # 2. Best-effort resource cleanup inside finally/teardown or pure cleanup calls
            if id(try_node) in _finally_tries or _is_cleanup_fn:
                return True
            calls_in_try = [c for c in _body_nodes(try_node.body) if isinstance(c, ast.Call)]
            if calls_in_try and all(
                isinstance(c.func, ast.Attribute) and c.func.attr in _CLEANUP_CALL_NAMES
                for c in calls_in_try
            ) and not any(isinstance(s, ast.Raise) for s in _body_nodes(try_node.body)):
                return True
            # 3. Expected-exception test harness: test function that intentionally invokes a failing
            #    operation inside try/except pass and asserts on captured state/side-effects afterward!
            if _is_test_fn and _fn_has_assert:
                # Only treat as expected-exception test harness if try is directly in test body
                # and an assert statement follows it (not silently burying an unasserted error!)
                for idx, stmt in enumerate(function.body):
                    if stmt is try_node:
                        if any(
                            isinstance(after, ast.Assert)
                            or any(isinstance(sub, ast.Assert) for sub in _body_nodes([after]))
                            for after in function.body[idx + 1:]
                        ):
                            return True
            return False

        for node in _body_nodes(function.body):
            if isinstance(node, ast.Try) and any(isinstance(child, (ast.Call, ast.Raise))
                                                for child in _body_nodes(node.body)):
                for handler in node.handlers:
                    broad = handler.type is None or (
                        isinstance(handler.type, ast.Name)
                        and handler.type.id in {"Exception", "BaseException"}
                        and stable(handler.type.id, 0)
                        and not local[handler.type.id]
                    )
                    if broad and not node.orelse and all(isinstance(statement, ast.Pass) for statement in handler.body):
                        if not _is_intentional_suppression_context(node):
                            yield _finding(path, handler, "BROAD_EXCEPTION_SWALLOW", "Broad exception handler discards errors",
                                           "The broad handler only executes pass when protected operations raise a caught exception.",
                                           "Handle the expected exception explicitly, or propagate it to the caller.")
                    if broad:
                        break

            if isinstance(node, ast.Call) and isinstance(function, ast.AsyncFunctionDef):
                callee = node.func
                if isinstance(callee, ast.Name):
                    root, member = callee.id, ""
                elif isinstance(callee, ast.Attribute) and isinstance(callee.value, ast.Name):
                    root, member = callee.value.id, callee.attr
                else:
                    continue
                import_line = sleep_imports.get((root, member))
                if (import_line is not None and import_line < function.lineno and not local[root]
                    and _positive_sleep_argument(node)):
                    yield _finding(path, node, "ASYNC_BLOCKING_CALL", "Synchronous sleep in async code",
                                   "The async function directly invokes time.sleep, which blocks the executing thread when reached.",
                                   "Use an awaited asynchronous sleep for a non-blocking delay.")

            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name):
                name = node.value.func.id
                target = coroutines.get(name)
                if target and target[0] < function.lineno and not local[name] and _call_binds(node.value, target[1]):
                    if discard_sites is None:
                        try:
                            code = compile(tree, "<repository>", "exec", dont_inherit=True, optimize=0)
                            discard_sites = compiled_discard_sites(code)
                        except (SyntaxError, ValueError, OverflowError, RecursionError):
                            discard_sites = set()
                    if discard_site(node.value) not in discard_sites:
                        continue
                    yield _finding(path, node, "UNAWAITED_ASYNC_CALL", "Coroutine result is discarded",
                                   "The standalone call creates a coroutine and discards it without awaiting or scheduling it.",
                                   "Await the coroutine in async code or schedule it with a task owner.")

    # This proof reports the observed representation condition, without claiming
    # the application promised a normalized unit convention.
    from app.analysis.python_numeric_witness import rounded_unit_witnesses
    for line, value, rendered, unit, radix in rounded_unit_witnesses(tree):
        yield StaticFinding(
            tool=PYTHON_CORRECTNESS_SOURCE, source_tool=PYTHON_CORRECTNESS_SOURCE,
            rule_id="ROUNDING_UNIT_BOUNDARY", detector_id="ROUNDING_UNIT_BOUNDARY",
            detector_kind="static_scanner", title="Rounded quantity reaches its unit boundary",
            description=(f"For input {value:g} with the declared defaults, the formatted quantity "
                         f"{rendered} reaches base {radix} while retaining unit {unit!r}; "
                         "a higher unit exists in the same source table."),
            severity=Severity.LOW, category="correctness",
            evidence=Evidence(file_path=path, start_line=line, end_line=line),
            mitigation="If normalized output is required, carry the rounded quantity into the next unit.",
            confidence="HIGH",
        )
