"""Bounded backward value-dependence slice for a closed, straight-line Python subset.

No evaluation or import of target code. Unsupported syntax abstains. A slice
is navigation evidence, not a claim that a runtime error must occur.
"""
import ast
from dataclasses import dataclass

MAX_SOURCE = 65_536
MAX_AST = 3_000
MAX_STEPS = 256
MAX_DEPTH = 4
MAX_SITES = 64


class Unsupported(ValueError):
    pass


@dataclass(frozen=True, order=True)
class Site:
    line: int
    context: tuple[tuple[int, int], ...] = ()


def backward_slice(source: str, anchor_line: int) -> tuple[Site, ...]:
    """Trace assignments, arguments and returns with distinct call-site contexts."""
    if not isinstance(source, str) or len(source) > MAX_SOURCE or type(anchor_line) is not int or anchor_line < 1:
        return ()
    try:
        tree = ast.parse(source)
        if sum(1 for _ in ast.walk(tree)) > MAX_AST:
            return ()
        functions = {}
        for stmt in tree.body:
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                continue
            if isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__" and stmt.level == 0 and all(a.name == "annotations" for a in stmt.names):
                continue
            if not isinstance(stmt, ast.FunctionDef) or stmt.name in functions or stmt.decorator_list:
                return ()
            a = stmt.args
            if (a.defaults or a.kw_defaults or a.kwonlyargs or a.vararg or a.kwarg
                    or stmt.returns is not None or getattr(stmt, "type_params", [])
                    or any(arg.annotation is not None for arg in (*a.posonlyargs, *a.args))):
                return ()
            if len({body.lineno for body in stmt.body}) != len(stmt.body):
                return ()
            functions[stmt.name] = stmt
        owners = [fn for fn in functions.values() if any(s.lineno == anchor_line for s in fn.body)]
        if len(owners) != 1:
            return ()
        steps = 0

        def tick():
            nonlocal steps
            steps += 1
            if steps > MAX_STEPS:
                raise Unsupported()

        def combine(*sets):
            result = frozenset().union(*sets)
            if len(result) > MAX_SITES:
                raise Unsupported()
            return result

        def parameters(fn):
            a = fn.args
            if a.defaults or a.kwonlyargs or a.vararg or a.kwarg or a.kw_defaults:
                raise Unsupported()
            names = [arg.arg for arg in (*a.posonlyargs, *a.args)]
            if len(names) > 32 or len(set(names)) != len(names) or set(names).intersection(functions):
                raise Unsupported()
            return names

        def run(fn, bindings, context, stack, target=None):
            tick()
            if fn.name in stack or len(context) > MAX_DEPTH:
                raise Unsupported()
            names = parameters(fn)
            if len(names) != len(bindings):
                raise Unsupported()
            env = dict(zip(names, bindings))
            # Require a closed straight-line body, including statements after
            # the anchor: Python's lexical locals are function-wide.
            for stmt in fn.body:
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    if stmt.targets[0].id in functions:
                        raise Unsupported()
                elif isinstance(stmt, ast.Return) and stmt.value is not None:
                    pass
                elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                    pass
                else:
                    raise Unsupported()
            if not fn.body or not isinstance(fn.body[-1], ast.Return) or any(isinstance(s, ast.Return) for s in fn.body[:-1]):
                raise Unsupported()

            def value(node):
                tick()
                if isinstance(node, ast.Constant) and type(node.value) in (int, float, str, bool, type(None)):
                    return frozenset()
                if isinstance(node, ast.Name) and node.id in env:
                    return env[node.id]
                if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub, ast.Not)):
                    return value(node.operand)
                if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod)):
                    return combine(value(node.left), value(node.right))
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in functions and not node.keywords:
                    args = [value(arg) for arg in node.args]
                    call_context = context + ((node.lineno, node.col_offset),)
                    return combine(run(functions[node.func.id], args, call_context, stack + (fn.name,)),
                                   frozenset({Site(node.lineno, context)}))
                raise Unsupported()

            for stmt in fn.body:
                tick()
                if isinstance(stmt, ast.Expr):
                    continue
                deps = combine(value(stmt.value), frozenset({Site(stmt.lineno, context)}))
                if stmt.lineno == target:
                    return deps
                if isinstance(stmt, ast.Return):
                    if target is not None:
                        raise Unsupported()
                    return deps
                env[stmt.targets[0].id] = deps
            raise Unsupported()

        owner = owners[0]
        return tuple(sorted(run(owner, [frozenset() for _ in parameters(owner)], (), (), anchor_line)))
    except (Unsupported, SyntaxError, RecursionError, ValueError, TypeError):
        return ()
