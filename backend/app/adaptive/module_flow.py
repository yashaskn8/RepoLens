"""Argument-sensitive primitive abstraction for module-return/2.

Only type and truthiness are retained. No target function or operator executes.
An unresolved binding/condition invalidates the summary instead of guessing.
"""
import ast
from dataclasses import dataclass

from app.adaptive.flow import MAX_NODES, MAX_STEPS, MAX_DEPTH, MAX_BINDINGS, UnsupportedFlow

MAX_PARAMETERS = 4


@dataclass(frozen=True)
class AbstractValue:
    kind: str
    truth: bool | None = None


UNKNOWN = AbstractValue("unknown")
NONE = AbstractValue("none", False)


def parameters(function):
    args = function.args
    if args.vararg or args.kwarg or args.kwonlyargs or args.defaults:
        raise UnsupportedFlow("unsupported parameter shape")
    names = tuple(arg.arg for arg in (*args.posonlyargs, *args.args))
    if len(names) > MAX_PARAMETERS or len(set(names)) != len(names):
        raise UnsupportedFlow("parameter budget or ambiguity")
    return names


def infer_argument_returns(function, literal, resolve_call, arguments=None):
    names = parameters(function)
    if arguments is None:
        arguments = (UNKNOWN,) * len(names)
    if len(arguments) != len(names):
        raise UnsupportedFlow("argument count mismatch")
    env = dict(zip(names, arguments))
    for count, node in enumerate(ast.walk(function), 1):
        if count > MAX_NODES:
            raise UnsupportedFlow("flow AST budget")
        if isinstance(node, (ast.Yield, ast.YieldFrom, ast.Global, ast.Nonlocal,
                             ast.NamedExpr, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node is not function:
            raise UnsupportedFlow("unsupported scope or generator")
    steps = 0

    def tick():
        nonlocal steps
        steps += 1
        if steps > MAX_STEPS:
            raise UnsupportedFlow("flow step budget")

    def value(node, depth):
        tick()
        if depth > MAX_DEPTH:
            raise UnsupportedFlow("expression depth budget")
        if isinstance(node, ast.Constant):
            kind = literal(node)
            # Builtin primitive constants alone have known, side-effect-free truth.
            if kind == "unknown" or type(node.value) not in (type(None), bool, int, float, str):
                return UNKNOWN
            return AbstractValue(kind, bool(node.value))
        if isinstance(node, ast.Name):
            if node.id not in env:
                raise UnsupportedFlow("unresolved binding")
            return env[node.id]
        if isinstance(node, ast.Call):
            if node.keywords or len(node.args) > MAX_PARAMETERS:
                raise UnsupportedFlow("unsupported call arguments")
            values = tuple(value(arg, depth+1) for arg in node.args)
            return resolve_call(node, values)
        raise UnsupportedFlow("unsupported semantic expression")

    def block(statements, depth):
        if depth > MAX_DEPTH:
            raise UnsupportedFlow("flow nesting budget")
        for statement in statements:
            tick()
            if isinstance(statement, ast.Return):
                return (statement.lineno, NONE if statement.value is None else value(statement.value, 0))
            if isinstance(statement, ast.Assign):
                if not all(isinstance(target, ast.Name) for target in statement.targets):
                    raise UnsupportedFlow("unsupported assignment")
                assigned = value(statement.value, 0)
                for target in statement.targets:
                    env[target.id] = assigned
                if len(env) > MAX_BINDINGS:
                    raise UnsupportedFlow("flow binding budget")
            elif isinstance(statement, ast.If):
                condition = value(statement.test, 0)
                if condition.truth is None:
                    raise UnsupportedFlow("uncertain branch condition")
                result = block(statement.body if condition.truth else statement.orelse, depth+1)
                if result is not None:
                    return result
            elif isinstance(statement, ast.Pass):
                continue
            elif isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant) and isinstance(statement.value.value, str):
                continue
            else:
                raise UnsupportedFlow("unsupported statement")
        return None

    result = block(function.body, 0)
    return (result if result is not None else (function.lineno, NONE),)
