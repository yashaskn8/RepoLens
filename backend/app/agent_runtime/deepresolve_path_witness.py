"""Bounded primitive-value path interpretation; never executes target code."""
import ast
import operator
import math
from itertools import product

from app.agent_runtime.deepresolve_affine import candidates
from app.agent_runtime.deepresolve_interval import candidates as interval_candidates

MAX_VALUE = 1_000_000
MAX_STEPS = 192
MAX_SAMPLES = 128
CODES = {"ZERO_DIVISOR", "INDEX_OUT_OF_RANGE", "NONE_ARITHMETIC", "MISSING_MAPPING_KEY", "UNBOUND_LOCAL", "NONE_SUBSCRIPT", "ASSERTION_FAILED"}
OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
       ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod}
COMPARE = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt,
           ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge}


class Unsupported(ValueError):
    pass


class Fault(Exception):
    def __init__(self, code, node, deps):
        self.code, self.line, self.column, self.deps = code, node.lineno, node.col_offset, deps


def find_witness(source, anchor):
    """Find one conditional failure at the exact anchor, not a runtime diagnosis."""
    if not isinstance(source, str) or len(source) > 65536 or type(anchor) is not int or anchor < 1:
        return None
    try:
        tree = ast.parse(source)
        if sum(1 for _ in ast.walk(tree)) > 3000:
            return None
        functions = []
        for stmt in tree.body:
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                continue
            if not isinstance(stmt, ast.FunctionDef) or stmt.decorator_list or stmt.returns is not None or getattr(stmt, 'type_params', []):
                return None
            a = stmt.args
            if a.defaults or a.kw_defaults or a.kwonlyargs or a.vararg or a.kwarg or any(p.annotation is not None for p in (*a.posonlyargs, *a.args)):
                return None
            functions.append(stmt)
        if len({f.name for f in functions}) != len(functions):
            return None
        owners = [f for f in functions if f.lineno < anchor <= f.end_lineno]
        if len(owners) != 1:
            return None
        fn = owners[0]
        names = [p.arg for p in (*fn.args.posonlyargs, *fn.args.args)]
        if len(names) > 2 or len(set(names)) != len(names):
            return None
        allowed = (ast.FunctionDef, ast.arguments, ast.arg, ast.Assign, ast.Return, ast.If, ast.Assert,
                   ast.Name, ast.Load, ast.Store, ast.Constant, ast.Tuple, ast.List, ast.Dict, ast.Subscript, ast.BoolOp, ast.And, ast.Or, ast.Is, ast.IsNot,
                   ast.BinOp, ast.UnaryOp, ast.USub, ast.UAdd, ast.Not, ast.Compare,
                   *OPS, ast.Div, *COMPARE)
        if any(not isinstance(n, allowed) or (isinstance(n, ast.FunctionDef) and n is not fn) for n in ast.walk(fn)):
            return None
        statements = [n for n in ast.walk(fn) if isinstance(n, ast.stmt)]
        if len({n.lineno for n in statements}) != len(statements):
            return None
        local_names = set(names)
        for stmt in statements:
            if isinstance(stmt, ast.Assign):
                if len(stmt.targets) != 1 or not isinstance(stmt.targets[0], ast.Name):
                    return None
                local_names.add(stmt.targets[0].id)
        if any(isinstance(stmt, ast.Assert) and stmt.msg is not None and
               not isinstance(stmt.msg, ast.Constant) for stmt in statements):
            return None
        constants = {n.value for n in ast.walk(fn) if isinstance(n, ast.Constant)
                     and type(n.value) is int and abs(n.value) <= MAX_VALUE}
        constants.update(-n.operand.value for n in ast.walk(fn) if isinstance(n, ast.UnaryOp)
                         and isinstance(n.op, ast.USub) and isinstance(n.operand, ast.Constant)
                         and type(n.operand.value) is int and abs(n.operand.value) <= MAX_VALUE)
        boundaries = sorted(constants, key=lambda n: (abs(n), n))[:16]
        samples = list(dict.fromkeys([0, 1, -1, 2, -2] + boundaries +
                       [v + d for v in boundaries for d in (-1, 1) if abs(v+d) <= MAX_VALUE]))[:32]
        # Fairly visit both dimensions rather than exhaust the first argument's row.
        assignments = sorted(product(range(len(samples)), repeat=len(names)),
                             key=lambda row: (max(row, default=0), sum(row), row))[:MAX_SAMPLES]
    except (SyntaxError, ValueError, RecursionError):
        return None

    try:
        guided = candidates(fn, names, anchor, MAX_VALUE)
        nonlinear = interval_candidates(fn, names, anchor, MAX_VALUE)
    except (RecursionError, ArithmeticError):
        guided, nonlinear = (), ()
    sampled = (tuple(samples[i] for i in indices) for indices in assignments)
    for values in dict.fromkeys((*guided, *nonlinear, *sampled)):
        env = {n: (v, frozenset()) for n, v in zip(names, values)}
        steps, trace = 0, []
        conditions = set()

        def tick():
            nonlocal steps
            steps += 1
            if steps > MAX_STEPS:
                raise Unsupported()

        def value(node):
            tick()
            if isinstance(node, ast.Constant) and (node.value is None or type(node.value) is bool or (type(node.value) is int and abs(node.value) <= MAX_VALUE)):
                return node.value, frozenset()
            if isinstance(node, ast.Name):
                if node.id in env:
                    return env[node.id]
                if node.id in local_names:
                    raise Fault("UNBOUND_LOCAL", node, frozenset())
            if isinstance(node, (ast.Tuple, ast.List)) and len(node.elts) <= 32:
                items = [value(n) for n in node.elts]
                if any(type(v) not in (int, bool, type(None)) for v, _ in items):
                    raise Unsupported()
                return tuple(v for v, _ in items), frozenset().union(*(d for _, d in items))
            if isinstance(node, ast.Dict) and len(node.keys) <= 32 and all(k is not None for k in node.keys):
                items = {}
                deps = frozenset()
                for key, item in zip(node.keys, node.values):
                    k, dk = value(key)
                    v, dv = value(item)
                    if type(k) is not int or type(v) not in (int, bool, type(None)):
                        raise Unsupported()
                    items[k] = v
                    deps |= dk | dv
                return items, deps
            if isinstance(node, ast.BoolOp):
                deps = frozenset()
                for expr in node.values:
                    v, d = value(expr)
                    deps |= d
                    if (isinstance(node.op, ast.And) and not v) or (isinstance(node.op, ast.Or) and v):
                        return v, deps
                return v, deps
            if isinstance(node, ast.UnaryOp):
                v, d = value(node.operand)
                if isinstance(node.op, ast.Not):
                    return not v, d
                if type(v) is int:
                    return (-v if isinstance(node.op, ast.USub) else v), d
            if isinstance(node, ast.Compare) and len(node.ops) == 1:
                a, da = value(node.left)
                b, db = value(node.comparators[0])
                if isinstance(node.ops[0], (ast.Is, ast.IsNot)) and (a is None or b is None):
                    return (a is b) if isinstance(node.ops[0], ast.Is) else (a is not b), da | db
                if type(node.ops[0]) in COMPARE and (type(a) is type(b) is int or (isinstance(node.ops[0], (ast.Eq, ast.NotEq)) and type(a) in (int, bool, type(None)) and type(b) in (int, bool, type(None)))):
                    return COMPARE[type(node.ops[0])](a, b), da | db
            if isinstance(node, ast.BinOp):
                a, da = value(node.left)
                b, db = value(node.right)
                if (a is None and type(b) in (int, type(None))) or (b is None and type(a) is int):
                    raise Fault('NONE_ARITHMETIC', node, da | db)
                if type(a) in (int, float) and type(b) in (int, float):
                    if isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)) and b == 0:
                        raise Fault('ZERO_DIVISOR', node, db)
                    if type(node.op) in OPS or isinstance(node.op, ast.Div):
                        out = operator.truediv(a, b) if isinstance(node.op, ast.Div) else OPS[type(node.op)](a, b)
                        if math.isfinite(out) and abs(out) <= MAX_VALUE:
                            return out, da | db
            if isinstance(node, ast.Subscript):
                seq, ds = value(node.value)
                idx, di = value(node.slice)
                if seq is None:
                    raise Fault('NONE_SUBSCRIPT', node, ds)
                if type(seq) is dict and type(idx) is int:
                    if idx not in seq:
                        raise Fault('MISSING_MAPPING_KEY', node, ds | di)
                    return seq[idx], ds | di
                if type(seq) is tuple and type(idx) is int:
                    if not -len(seq) <= idx < len(seq):
                        raise Fault('INDEX_OUT_OF_RANGE', node, ds | di)
                    return seq[idx], ds | di
            raise Unsupported()

        def suite(body, control=frozenset()):
            for stmt in body:
                tick()
                trace.append(stmt.lineno)
                if isinstance(stmt, ast.If):
                    test, deps = value(stmt.test)
                    conditions.update(deps | {stmt.lineno})
                    if suite(stmt.body if test else stmt.orelse, control | deps | {stmt.lineno}):
                        return True
                elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    v, deps = value(stmt.value)
                    env[stmt.targets[0].id] = (v, deps | control | {stmt.lineno})
                elif isinstance(stmt, ast.Assert):
                    test, deps = value(stmt.test)
                    if not test:
                        raise Fault("ASSERTION_FAILED", stmt, deps)
                    conditions.update(deps | {stmt.lineno})
                elif isinstance(stmt, ast.Return):
                    if stmt.value is not None:
                        value(stmt.value)
                    return True
                else:
                    raise Unsupported()
            return False

        try:
            suite(fn.body)
        except Fault as fault:
            if fault.line == anchor and trace[-1] == anchor:
                return {'code': fault.code, 'line': anchor, 'column': fault.column,
                        'inputs': list(values), 'trace': trace, 'dependency_lines': sorted((fault.deps | conditions) - {anchor})}
        except (Unsupported, RecursionError, ArithmeticError):
            continue
    return None


def valid_witness(witness, anchor, line_count):
    if not isinstance(witness, dict) or set(witness) != {'code', 'line', 'column', 'inputs', 'trace', 'dependency_lines'}:
        return False
    code, line, column, inputs, trace, deps = (witness[k] for k in ('code', 'line', 'column', 'inputs', 'trace', 'dependency_lines'))
    return (isinstance(code, str) and code in CODES and type(line) is int and line == anchor
            and type(column) is int and 0 <= column <= 65536 and isinstance(inputs, list)
            and len(inputs) <= 2 and all(type(v) is int and abs(v) <= MAX_VALUE for v in inputs)
            and isinstance(trace, list) and 1 <= len(trace) <= MAX_STEPS and trace[-1] == anchor
            and all(type(n) is int and 1 <= n <= line_count for n in trace)
            and len(set(trace)) == len(trace) and trace == sorted(trace)
            and isinstance(deps, list) and len(deps) <= MAX_STEPS
            and all(type(n) is int and n in trace[:-1] for n in deps) and deps == sorted(set(deps)))
