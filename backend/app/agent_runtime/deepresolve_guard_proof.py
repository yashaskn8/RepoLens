"""Bounded backward proof of specific Python operation preconditions."""

import ast
from dataclasses import dataclass
from itertools import islice

from app.agent_runtime.deepresolve_module_slice import (
    ModuleSite,
    resolve_repository_module,
    valid_path,
)
from app.agent_runtime.deepresolve_slice import MAX_SOURCE, Unsupported
from app.execution.cooperative import check_stop_requested

MAX_NODES = 16_000
MAX_OPERATIONS = 96
MAX_PROOFS = 12
MAX_LOOKUPS = 16
INTEGER_OPS = (ast.Div, ast.FloorDiv, ast.Mod)
SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda, ast.comprehension)


@dataclass(frozen=True)
class GuardProof:
    code: str
    line: int
    column: int
    function: str
    assumption: str
    support: tuple[ModuleSite, ...]


@dataclass(frozen=True)
class Guard:
    expression: ast.expr
    taken: bool


def _is_name(node, name):
    return isinstance(node, ast.Name) and node.id == name


def _named_call(node, name, argc):
    return isinstance(node, ast.Call) and _is_name(node.func, name) and len(node.args) == argc and not node.keywords


def _writes(node, name):
    return any(
        (isinstance(item, ast.Name) and item.id == name and isinstance(item.ctx, (ast.Store, ast.Del)))
        or (isinstance(item, ast.alias) and (item.asname or item.name.split('.')[0]) in {name, "*"})
        or (isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and item.name == name)
        or (isinstance(item, ast.ExceptHandler) and item.name == name)
        or (isinstance(item, ast.arg) and item.arg == name)
        or (isinstance(item, (ast.MatchAs, ast.MatchStar)) and item.name == name)
        or (isinstance(item, ast.MatchMapping) and item.rest == name)
        for item in ast.walk(node)
    )


def _unshadowed(tree, fn, name):
    args = (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs, fn.args.vararg, fn.args.kwarg)
    return not any(arg is not None and arg.arg == name for arg in args) and not _writes(tree, name)


def _route(node, parents):
    """Return the enclosing function and the ordered prefixes reaching this expression."""
    chunks = []
    while node in parents:
        parent, field, siblings, position = parents[node]
        before = siblings[:position]
        steps = list(before) if before and isinstance(before[0], ast.stmt) else []
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if field != "body" or parent.decorator_list:
                return None, []
            chunks.append(steps)
            return parent, [step for chunk in reversed(chunks) for step in chunk]
        if isinstance(parent, SCOPES + (ast.Try, ast.TryStar, ast.With, ast.AsyncWith, ast.Match,
                                        ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            return None, []
        if isinstance(parent, (ast.If, ast.IfExp)) and field in {"body", "orelse"}:
            steps.insert(0, Guard(parent.test, field == "body"))
        if isinstance(parent, (ast.For, ast.AsyncFor, ast.While)) and field in {"body", "orelse"}:
            # A previous iteration may have changed an outer definition or guard.
            steps.insert(0, parent)
        if isinstance(parent, ast.BoolOp) and before:
            steps.extend(Guard(expr, isinstance(parent.op, ast.And)) for expr in before)
        if isinstance(parent, ast.BinOp) and field == "right":
            steps.append(parent.left)
        chunks.append(steps)
        node = parent
    return None, []


def _as_guard(step):
    if isinstance(step, Guard):
        return step
    if (isinstance(step, ast.If) and not step.orelse and len(step.body) == 1
            and isinstance(step.body[0], (ast.Return, ast.Continue, ast.Break, ast.Raise))):
        return Guard(step.test, False)
    return None


def _atoms(node, taken):
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        yield from _atoms(node.operand, not taken)
    elif isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And) == taken:
        for child in node.values:
            yield from _atoms(child, taken)
    else:
        yield node, taken


NEGATED = {ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.Gt: ast.LtE, ast.GtE: ast.Lt, ast.Lt: ast.GtE, ast.LtE: ast.Gt}
REVERSED = {ast.Eq: ast.Eq, ast.NotEq: ast.NotEq, ast.Gt: ast.Lt, ast.GtE: ast.LtE, ast.Lt: ast.Gt, ast.LtE: ast.GtE}


def _integer_comparison(node, taken, matches):
    if not isinstance(node, ast.Compare) or len(node.ops) != 1:
        return None, None
    left, right = node.left, node.comparators[0]
    op = type(node.ops[0])
    if not taken:
        op = NEGATED.get(op)
    if matches(right):
        left, right, op = right, left, REVERSED.get(op)
    if matches(left) and isinstance(right, ast.Constant) and type(right.value) is int:
        return op, right.value
    return None, None


def _nonzero(node, taken, name):
    if _is_name(node, name):
        return taken
    op, limit = _integer_comparison(node, taken, lambda operand: _is_name(operand, name))
    return op is not None and (
        (op is ast.NotEq and limit == 0)
        or (op is ast.Gt and limit >= 0)
        or (op is ast.GtE and limit > 0)
        or (op is ast.Lt and limit <= 0)
        or (op is ast.LtE and limit < 0)
        or (op is ast.Eq and limit != 0)
    )


def _presence(node, taken, name, key):
    return (
        isinstance(node, ast.Compare) and len(node.ops) == 1
        and type(node.ops[0]) is (ast.In if taken else ast.NotIn)
        and isinstance(node.left, ast.Constant) and type(node.left.value) is str and node.left.value == key
        and _is_name(node.comparators[0], name)
    )


def _matches_length(node, name):
    return _named_call(node, "len", 1) and _is_name(node.args[0], name)


def _sequence_bound(node, taken, name, offset):
    op, limit = _integer_comparison(node, taken, lambda operand: _matches_length(operand, name))
    return (op is ast.Gt and limit >= offset) or (op in (ast.GtE, ast.Eq) and limit > offset)


def _imported_integer(path, tree, fn, value, load, exists):
    if not isinstance(value, ast.Call) or not isinstance(value.func, ast.Name) or value.keywords:
        return ()
    name = value.func.id
    imports = [(stmt, alias) for stmt in tree.body if isinstance(stmt, ast.ImportFrom) and stmt.module
               for alias in stmt.names if (alias.asname or alias.name) == name]
    if len(imports) != 1 or _writes(fn, name):
        return ()
    stmt, alias = imports[0]
    # Check assignments and duplicate definitions separately from the intended import.
    if any(_writes(item, name) for item in tree.body if item is not stmt):
        return ()
    try:
        target = resolve_repository_module("." * stmt.level + stmt.module, path, exists,
                                           lambda path: load(path) == b"")
        raw = load(target)
        if not isinstance(raw, bytes) or len(raw) > MAX_SOURCE:
            return ()
        helper = ast.parse(raw.decode("utf-8"))
        if any(not isinstance(item, ast.FunctionDef) for item in helper.body):
            return ()
        match = [item for item in helper.body if item.name == alias.name]
        if len(match) != 1:
            return ()
        callee, = match
        args = callee.args
        names = [arg.arg for arg in (*args.posonlyargs, *args.args)]
        if (callee.decorator_list or callee.returns or getattr(callee, "type_params", ())
                or args.defaults or args.kwonlyargs or args.vararg or args.kwarg
                or any(arg.annotation for arg in (*args.posonlyargs, *args.args))
                or len(names) != len(value.args) or len(callee.body) != 1
                or not isinstance(callee.body[0], ast.Return)
                or any(not isinstance(arg, (ast.Constant, ast.Name)) for arg in value.args)):
            return ()
        result = callee.body[0].value
        if ((isinstance(result, ast.Constant) and type(result.value) is int)
                or (_named_call(result, "len", 1) and isinstance(result.args[0], ast.Name)
                    and result.args[0].id in names and _unshadowed(helper, callee, "len"))):
            return (ModuleSite(path, stmt.lineno),
                    ModuleSite(target, callee.body[0].lineno, ((path, value.lineno, value.col_offset),)))
    except (Unsupported, SyntaxError, RecursionError, UnicodeError):
        pass
    return ()


def _divisor_support(path, tree, fn, op, prefix, load, exists):
    if not isinstance(op.right, ast.Name):
        return ()
    name = op.right.id
    if _writes(op.left, name):
        return ()
    guard_line = None
    for step in reversed(prefix):
        guard = _as_guard(step)
        if guard:
            if _writes(guard.expression, name):
                return ()
            if any(_nonzero(node, taken, name) for node, taken in _atoms(guard.expression, guard.taken)):
                guard_line = guard.expression.lineno
            continue
        if not _writes(step, name):
            continue
        if (guard_line is None or not isinstance(step, ast.Assign) or len(step.targets) != 1
                or not _is_name(step.targets[0], name)):
            return ()
        value = step.value
        sites = (ModuleSite(path, step.lineno), ModuleSite(path, guard_line))
        if ((isinstance(value, ast.Constant) and type(value.value) is int)
                or (_named_call(value, "len", 1) and _unshadowed(tree, fn, "len"))):
            return sites
        extra = _imported_integer(path, tree, fn, value, load, exists)
        return (*sites, *extra) if extra else ()
    return ()


def _collection_support(path, tree, fn, op, prefix):
    if not isinstance(op.value, ast.Name) or not isinstance(op.ctx, ast.Load):
        return None, ()
    index = op.slice
    if isinstance(index, ast.Constant):
        key = index.value
    elif (isinstance(index, ast.UnaryOp) and isinstance(index.op, ast.USub)
          and isinstance(index.operand, ast.Constant) and type(index.operand.value) is int):
        key = -index.operand.value
    else:
        return None, ()
    name = op.value.id
    if type(key) is str:
        code = "MISSING_MAPPING_KEY"
        matches = lambda node, taken: _presence(node, taken, name, key)
    elif type(key) is int and _unshadowed(tree, fn, "len"):
        code = "INDEX_OUT_OF_RANGE"
        # Index -k needs at least k elements. Index k needs at least k + 1.
        offset = key if key >= 0 else -key - 1
        matches = lambda node, taken: _sequence_bound(node, taken, name, offset)
    else:
        return None, ()
    for step in reversed(prefix):
        guard = _as_guard(step)
        if guard is None:
            break
        # Only the last evaluated fact can be used without modeling intervening tests.
        last, taken = list(_atoms(guard.expression, guard.taken))[-1]
        if matches(last, taken):
            return code, (ModuleSite(path, guard.expression.lineno),)
        # Unmodeled tests may have side effects on the collection.
        break
    return None, ()


def guard_proofs(path, tree, *, load, exists):
    """Identify bounded, operation-specific proofs with explicit runtime assumptions."""
    nodes = list(islice(ast.walk(tree), MAX_NODES + 1))
    if len(nodes) > MAX_NODES:
        return []
    parents = {}
    for parent in nodes:
        for field, child in ast.iter_fields(parent):
            if isinstance(child, list):
                for position, item in enumerate(child):
                    if isinstance(item, ast.AST):
                        parents[item] = (parent, field, child, position)
            elif isinstance(child, ast.AST):
                parents[child] = (parent, field, (), 0)
    available = {}

    def present(target):
        if target not in available:
            if not valid_path(target) or len(available) >= MAX_LOOKUPS:
                raise Unsupported()
            available[target] = exists(target)
        return available[target]

    operations = (node for node in nodes if isinstance(node, ast.Subscript)
                  or isinstance(node, ast.BinOp) and isinstance(node.op, INTEGER_OPS))
    proofs = []
    for op in islice(operations, MAX_OPERATIONS):
        check_stop_requested()
        fn, prefix = _route(op, parents)
        if fn is None or any(isinstance(node, (ast.Global, ast.Nonlocal)) for node in ast.walk(fn)):
            continue
        if isinstance(op, ast.BinOp):
            code = "ZERO_DIVISOR"
            support = _divisor_support(path, tree, fn, op, prefix, load, present)
            assumption = "The traced divisor is an ordinary Python integer and the operation uses built-in numeric semantics under the recorded, unchanged bindings."
        else:
            code, support = _collection_support(path, tree, fn, op, prefix)
            assumption = ("The receiver is the same built-in dict with plain string keys and a stable key set through the read."
                          if code == "MISSING_MAPPING_KEY"
                          else "The receiver is an ordinary built-in list or tuple with stable length through the read.")
        if support:
            proofs.append(GuardProof(code, op.lineno, op.col_offset, fn.name, assumption, tuple(sorted(set(support)))))
            if len(proofs) >= MAX_PROOFS:
                break
    return proofs
