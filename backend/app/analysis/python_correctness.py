"""Source proofs for a bounded subset of Python correctness defects."""

import ast
from collections.abc import Iterable, Iterator
from inspect import Parameter, Signature

from app.ingestion.parser import python_scope_bindings
from app.schemas.enums import Severity
from app.schemas.evidence import Evidence
from app.schemas.static_finding import StaticFinding


PYTHON_CORRECTNESS_SOURCE = "repolens-python-correctness"
CROSS_FILE_COROUTINE_DETECTOR = "python.correctness.cross-file-discarded-coroutine"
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


def _body_nodes(body: list[ast.stmt]) -> Iterator[ast.AST]:
    pending: list[ast.AST] = list(reversed(list(_reachable(body))))
    while pending:
        node = pending.pop()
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


def _finding(path: str, node: ast.AST, rule: str, title: str, description: str, mitigation: str) -> StaticFinding:
    return StaticFinding(
        tool=PYTHON_CORRECTNESS_SOURCE, source_tool=PYTHON_CORRECTNESS_SOURCE,
        rule_id=rule, detector_id=rule, detector_kind="static_scanner", title=title,
        description=description, severity=Severity.MEDIUM, category="correctness",
        evidence=Evidence(file_path=path, start_line=node.lineno, end_line=node.lineno),
        mitigation=mitigation, confidence="HIGH",
    )


def python_correctness_findings(path: str, tree: ast.Module) -> Iterator[StaticFinding]:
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
