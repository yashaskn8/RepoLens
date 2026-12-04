"""Bounded source-only witness for rounded quantities that cross a unit boundary.

No repository modules, functions, or bytecode are executed. Unsupported
syntax or bindings abstain. The finding describes an observable formatting
condition, not an inferred application requirement.
"""
from __future__ import annotations

import ast
import math
import operator
import re


class Unsupported(ValueError):
    pass


_FORMAT = re.compile(r"%\.[0-6]f")
_BUILTINS = {"abs": abs, "float": float, "int": int, "min": min, "max": max, "len": len}
_OPS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Div: operator.truediv,
    ast.Mult: operator.mul, ast.Pow: operator.pow, ast.Mod: operator.mod,
    ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt,
    ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge,
}


def _bounded(value):
    if type(value) in (int, float) and (abs(value) > 1e30 or not math.isfinite(value)):
        raise Unsupported()
    if isinstance(value, (str, tuple, list, dict)) and len(value) > 256:
        raise Unsupported()
    return value


def _value(node, env, log_names):
    if isinstance(node, ast.Constant):
        if type(node.value) not in (str, int, float, bool, type(None)):
            raise Unsupported()
        return _bounded(node.value)
    if isinstance(node, ast.Name) and node.id in env:
        return env[node.id]
    if isinstance(node, (ast.Tuple, ast.List)):
        return _bounded(tuple(_value(item, env, log_names) for item in node.elts))
    if isinstance(node, ast.Dict):
        return _bounded({_value(k, env, log_names): _value(v, env, log_names)
                         for k, v in zip(node.keys, node.values)})
    if isinstance(node, ast.IfExp):
        branch = node.body if _value(node.test, env, log_names) else node.orelse
        return _value(branch, env, log_names)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.Not, ast.USub)):
        value = _value(node.operand, env, log_names)
        return not value if isinstance(node.op, ast.Not) else _bounded(-value)
    if isinstance(node, ast.BoolOp):
        for item in node.values:
            value = _value(item, env, log_names)
            if bool(value) == isinstance(node.op, ast.Or):
                return value
        return value
    if isinstance(node, ast.Subscript):
        return _bounded(_value(node.value, env, log_names)[_value(node.slice, env, log_names)])
    if isinstance(node, ast.Compare) and len(node.ops) == 1:
        return _OPS[type(node.ops[0])](_value(node.left, env, log_names),
                                       _value(node.comparators[0], env, log_names))
    if isinstance(node, ast.BinOp):
        left, right = (_value(part, env, log_names) for part in (node.left, node.right))
        if isinstance(node.op, ast.Pow):
            if type(left) not in (int, float) or type(right) is not int or not 0 <= right <= 12:
                raise Unsupported()
        elif isinstance(node.op, ast.Mod) and isinstance(left, str):
            if not _FORMAT.fullmatch(left) or type(right) not in (int, float):
                raise Unsupported()
        elif isinstance(node.op, ast.Add) and type(left) is type(right) is str:
            pass
        elif type(left) not in (int, float) or type(right) not in (int, float):
            raise Unsupported()
        return _bounded(_OPS[type(node.op)](left, right))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and not node.keywords:
        name = node.func.id
        if name in env:
            raise Unsupported()
        call = math.log if name in log_names else _BUILTINS.get(name)
        if call is None or len(node.args) > 3:
            raise Unsupported()
        return _bounded(call(*(_value(arg, env, log_names) for arg in node.args)))
    raise Unsupported()


def _module(tree):
    env, logs = {}, set()
    for stmt in tree.body:
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
            continue
        if isinstance(stmt, ast.ImportFrom) and stmt.level == 0 and stmt.module == "__future__":
            if all(a.name == "annotations" for a in stmt.names):
                continue
        if isinstance(stmt, ast.ImportFrom) and stmt.level == 0 and stmt.module == "math":
            if all(a.name == "log" and (a.asname or a.name) not in env for a in stmt.names):
                logs.update(a.asname or a.name for a in stmt.names)
                continue
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            name = stmt.targets[0].id
            if name in env or name in logs or name in _BUILTINS:
                raise Unsupported()
            env[name] = _bounded(ast.literal_eval(stmt.value))
            continue
        if isinstance(stmt, ast.FunctionDef) and not stmt.decorator_list:
            if stmt.name in env or stmt.name in logs or stmt.name in _BUILTINS:
                raise Unsupported()
            # Do not permit defaults that execute source-level expressions.
            for default in (*stmt.args.defaults, *stmt.args.kw_defaults):
                if default is not None:
                    ast.literal_eval(default)
            env[stmt.name] = None
            continue
        raise Unsupported()
    return env, logs


def _rollover(node, env, logs):
    if not isinstance(node, ast.BinOp) or not isinstance(node.op, ast.Add):
        return None
    fmt, suffix = node.left, node.right
    if not isinstance(fmt, ast.BinOp) or not isinstance(fmt.op, ast.Mod) or not isinstance(suffix, ast.Subscript):
        return None
    div = fmt.right
    if not isinstance(div, ast.BinOp) or not isinstance(div.op, ast.Div):
        return None
    power = div.right
    if not isinstance(power, ast.BinOp) or not isinstance(power.op, ast.Pow):
        return None
    radix, exponent = _value(power.left, env, logs), _value(power.right, env, logs)
    units, idx = _value(suffix.value, env, logs), _value(suffix.slice, env, logs)
    raw, spec = _value(div, env, logs), _value(fmt.left, env, logs)
    if (type(radix) is not int or radix < 10 or type(exponent) is not int
        or type(idx) is not int or exponent < 1 or idx not in (exponent, exponent - 1)
        or not isinstance(units, (tuple, str)) or not 0 <= idx < len(units) - 1
        or type(units[idx]) is not str or type(units[idx + 1]) is not str
        or not units[idx] or not units[idx + 1] or units[idx] == units[idx + 1]
        or not isinstance(spec, str) or not _FORMAT.fullmatch(spec)):
        return None
    rendered = spec % raw
    if abs(raw) < radix <= abs(float(rendered)):
        return node.lineno, rendered, units[idx], radix
    return None


def _run(statements, env, logs, assigned):
    for stmt in statements:
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
            continue
        if isinstance(stmt, ast.If):
            result = _run(stmt.body if _value(stmt.test, env, logs) else stmt.orelse, env, logs, assigned)
            if result is not None:
                return result
            continue
        if isinstance(stmt, ast.Return) and stmt.value is not None:
            if isinstance(stmt.value, ast.Name) and stmt.value.id in assigned:
                node, prior_env = assigned[stmt.value.id]
                return True, _rollover(node, prior_env, logs)
            return True, _rollover(stmt.value, env, logs)
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target, node = stmt.targets[0], stmt.value
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            target, node = stmt.target, stmt.value
        else:
            raise Unsupported()
        if not isinstance(target, ast.Name):
            raise Unsupported()
        value = _value(node, env, logs)
        assigned[target.id] = (node, dict(env))
        env[target.id] = value
    return None


def rounded_unit_witnesses(tree: ast.Module):
    """Yield a bounded concrete source-derived condition, once per function."""
    nodes = list(ast.walk(tree))
    if len(nodes) > 2500 or not any(isinstance(n, ast.Mod) for n in nodes):
        return
    try:
        module, logs = _module(tree)
    except (ValueError, TypeError, SyntaxError, RecursionError, OverflowError):
        return
    for fn in tree.body:
        if not isinstance(fn, ast.FunctionDef) or len(list(ast.walk(fn))) > 350:
            continue
        args = fn.args
        params = [*args.posonlyargs, *args.args]
        if not params or len(params) != len(args.defaults) + 1 or args.vararg or args.kwarg or args.kwonlyargs:
            continue
        # Require the actual source to contain the numerical formatting shape.
        if not any(isinstance(n, ast.BinOp) and isinstance(n.op, ast.Mod) for n in ast.walk(fn)):
            continue
        try:
            defaults = {p.arg: _value(d, module, logs) for p, d in zip(params[1:], args.defaults)}
        except (ValueError, TypeError, KeyError, OverflowError):
            continue
        bases = sorted({n.value for n in ast.walk(fn) if isinstance(n, ast.Constant)
                        and type(n.value) is int and 10 <= n.value <= 65536})[:8]
        for radix in bases:
            for delta in (1, 0.01):
                input_value = radix * radix - delta
                try:
                    result = _run(fn.body, {**module, **defaults, params[0].arg: input_value}, logs, {})
                except (ValueError, TypeError, KeyError, IndexError, ArithmeticError, RecursionError):
                    continue
                if result and result[1]:
                    line, rendered, unit, actual_radix = result[1]
                    if actual_radix == radix:
                        yield line, input_value, rendered, unit, actual_radix
                        break
            else:
                continue
            break
