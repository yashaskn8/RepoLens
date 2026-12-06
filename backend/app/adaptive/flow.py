"""Finite, conservative intraprocedural return-type abstraction.

The domain is a primitive type or unknown. Joining unequal or missing
bindings yields unknown. No target expressions are evaluated or executed.
"""
import ast

MAX_NODES = 4096
MAX_STEPS = 512
MAX_DEPTH = 16
MAX_BINDINGS = 128


class UnsupportedFlow(ValueError):
    pass


def infer_returns(function, literal, *, resolve_call=None, include_implicit=False):
    """Return (line, abstract type) pairs for a restricted acyclic function.

    Unsupported statements invalidate this function rather than preserving
    potentially stale bindings. Unknown return expressions are explicit.
    """
    steps = 0
    returns = []

    def tick():
        nonlocal steps
        steps += 1
        if steps > MAX_STEPS:
            raise UnsupportedFlow("flow step budget")

    def value(node, env):
        if isinstance(node, ast.Name):
            return env.get(node.id, "unknown")
        if resolve_call is not None:
            if isinstance(node, ast.Call):
                return resolve_call(node)
            if not isinstance(node, ast.Constant):
                raise UnsupportedFlow("unsupported semantic expression")
        return literal(node)

    def bind(env, name, kind):
        env[name] = kind
        if len(env) > MAX_BINDINGS:
            raise UnsupportedFlow("flow binding budget")

    def join(left, right):
        if left is None:
            return right
        if right is None:
            return left
        return {name: left[name] if left[name] == right.get(name) else "unknown"
                for name in left.keys() & right.keys()}

    def block(statements, env, depth):
        if depth > MAX_DEPTH:
            raise UnsupportedFlow("flow nesting budget")
        for statement in statements:
            tick()
            if env is None:
                break
            if isinstance(statement, ast.Return):
                returns.append((statement.lineno, "none" if statement.value is None
                                else value(statement.value, env)))
                env = None
            elif isinstance(statement, ast.Assign):
                if (not all(isinstance(target, ast.Name) for target in statement.targets)
                        or not isinstance(statement.value, (ast.Name, ast.Constant) +
                                          ((ast.Call,) if resolve_call is not None else ()))):
                    raise UnsupportedFlow("unsupported assignment")
                kind = value(statement.value, env)
                for target in statement.targets:
                    bind(env, target.id, kind)
            elif isinstance(statement, ast.If):
                if isinstance(statement.test, ast.Constant) and type(statement.test.value) is bool:
                    env = block(statement.body if statement.test.value else statement.orelse,
                                env, depth + 1)
                elif isinstance(statement.test, ast.Name):
                    if resolve_call is not None and value(statement.test, env) == "unknown":
                        raise UnsupportedFlow("unresolved branch truthiness")
                    env = join(block(statement.body, dict(env), depth + 1),
                               block(statement.orelse, dict(env), depth + 1))
                else:
                    raise UnsupportedFlow("unsupported branch condition")
            elif isinstance(statement, ast.Pass):
                continue
            elif isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant) and isinstance(statement.value.value, str):
                continue
            else:
                raise UnsupportedFlow("unsupported statement")
        return env

    # A generator has different return semantics even when yield is unreachable.
    for count, node in enumerate(ast.walk(function), 1):
        if count > MAX_NODES:
            raise UnsupportedFlow("flow AST budget")
        if isinstance(node, (ast.Yield, ast.YieldFrom, ast.Global, ast.Nonlocal,
                             ast.NamedExpr, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node is not function:
            raise UnsupportedFlow("unsupported scope or generator")
    remaining = block(function.body, {}, 0)
    if include_implicit and remaining is not None:
        returns.append((function.lineno, "none"))
    return sorted(returns)
