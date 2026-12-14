"""Bounded affine integer path candidates. Every candidate requires concrete replay.

Not a general SMT solver: unsupported expressions and exhausted budgets give
no candidates, never a proof of safety. No target code is executed.
"""
import ast
from itertools import combinations
from math import gcd

MAX_PATHS = 48
MAX_CONSTRAINTS = 24
MAX_CANDIDATES = 32
MAX_SOLVES = 64
MAX_COEFFICIENT = 10**9


def bounded(row):
    return row if max(map(abs, row)) <= MAX_COEFFICIENT else None


def affine(node, env, resolve=None):
    if resolve and isinstance(node, ast.Call):
        return resolve(node, env)
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return bounded((0, 0, node.value))
    if isinstance(node, ast.Name):
        return env.get(node.id)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        a = affine(node.operand, env, resolve)
        return bounded(tuple(-v for v in a)) if a is not None and isinstance(node.op, ast.USub) else a
    if isinstance(node, ast.BinOp):
        a, b = affine(node.left, env, resolve), affine(node.right, env, resolve)
        if a is None or b is None:
            return None
        if isinstance(node.op, ast.Add):
            return bounded(tuple(x+y for x, y in zip(a, b)))
        if isinstance(node.op, ast.Sub):
            return bounded(tuple(x-y for x, y in zip(a, b)))
        if isinstance(node.op, ast.Mult):
            if a[:2] == (0, 0):
                return bounded(tuple(a[2]*v for v in b))
            if b[:2] == (0, 0):
                return bounded(tuple(b[2]*v for v in a))
    return None


def neg(row):
    return tuple(-v for v in row)


def strict(row):
    return (row[0], row[1], row[2]+1)


def branches(node, env, truth, resolve=None):
    """Conjunction alternatives expressed as integer affine <= 0 rows."""
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return branches(node.operand, env, not truth, resolve)
    if isinstance(node, ast.Compare) and len(node.ops) == 1:
        a, b = affine(node.left, env, resolve), affine(node.comparators[0], env, resolve)
        if a is None or b is None:
            return ((),)
        row = tuple(x-y for x, y in zip(a, b))
        op = type(node.ops[0])
        if not truth:
            op = {ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.Lt: ast.GtE,
                  ast.Gt: ast.LtE, ast.LtE: ast.Gt, ast.GtE: ast.Lt}.get(op)
        if op is ast.Eq:
            return ((row, neg(row)),)
        if op is ast.NotEq:
            return ((strict(row),), (strict(neg(row)),))
        if op is ast.Lt:
            return ((strict(row),),)
        if op is ast.Gt:
            return ((strict(neg(row)),),)
        if op is ast.LtE:
            return ((row,),)
        if op is ast.GtE:
            return ((neg(row),),)
        return ((),)
    if isinstance(node, ast.BoolOp):
        # Only retain conjunctions. Other alternatives are overapproximated.
        if (isinstance(node.op, ast.And) and truth) or (isinstance(node.op, ast.Or) and not truth):
            rows = []
            for child in node.values:
                options = branches(child, env, truth, resolve)
                if len(options) != 1:
                    return ((),)
                rows.extend(options[0])
                if len(rows) > MAX_CONSTRAINTS:
                    return ((),)
            return (tuple(rows),)
        return ((),)
    row = affine(node, env, resolve)
    if row is not None:
        return ((strict(row),), (strict(neg(row)),)) if truth else ((row, neg(row)),)
    return ((),)


def recurrent_path(fn, call, frame, actual):
    """Prove closure of the first recursive edge for every integer iteration t >= 0.

    The concrete entry and successor propose a direction. Substituting entry + t*delta
    into the source must reproduce entry + (t+1)*delta and preserve every guard.
    """
    params = [a.arg for a in fn.args.args]
    if (call.keywords or len(actual) != len(params) or not isinstance(call.func, ast.Name)
            or call.func.id != fn.name or fn.args.defaults):
        return None
    entry, delta = {}, {}
    for name, expr, value in zip(params, call.args, actual, strict=True):
        first = frame[name]
        if type(first) is type(value) is int:
            entry[name], delta[name] = first, value-first
        elif not (type(first) is list and first is value and isinstance(expr, ast.Name) and expr.id == name):
            return None
    if not entry:
        return None
    env = {name: (delta[name], 0, value) for name, value in entry.items()}
    body = fn.body[1:] if ast.get_docstring(fn) is not None else fn.body
    guards = []
    while body and isinstance(body[0], ast.If):
        test = body[0].test
        if (body[0].orelse or not isinstance(test, ast.Compare) or len(test.ops) != 1
                or not isinstance(test.ops[0], (ast.Eq, ast.NotEq, ast.Lt, ast.Gt, ast.LtE, ast.GtE))
                or affine(test.left, env) is None or affine(test.comparators[0], env) is None):
            return None
        # Empty constraint rows in the search solver denote overapproximation.
        # They cannot discharge this universal proof.
        if not any(rows and all(slope <= 0 and other == 0 and intercept <= 0
                                for slope, other, intercept in rows)
                   for rows in branches(test, env, False)):
            return None
        guards.append(test.lineno)
        body = body[1:]
    width = None
    if body and isinstance(body[0], ast.For):
        loop = body[0]
        iterator = loop.iter
        if (not isinstance(loop.target, ast.Name) or loop.target.id in params
                or not isinstance(iterator, ast.Call) or not isinstance(iterator.func, ast.Name)
                or iterator.func.id != "range" or len(iterator.args) != 2 or iterator.keywords):
            return None
        start, end = (affine(expr, env) for expr in iterator.args)
        if not start or not end or start[2] >= end[2] or start[0] > end[0]:
            return None
        width = [end[2]-start[2], end[0]-start[0]]
        env[loop.target.id] = start
        guards.append(loop.lineno)
        body = loop.body
    for statement in body:
        if not isinstance(statement, (ast.Expr, ast.Return)):
            return None
        expr = statement.value
        if expr is call:
            break
        if (not isinstance(statement, ast.Expr) or not isinstance(expr, ast.Call)
                or not isinstance(expr.func, ast.Attribute) or expr.func.attr != "append"
                or not isinstance(expr.func.value, ast.Name) or type(frame.get(expr.func.value.id)) is not list
                or len(expr.args) != 1 or expr.keywords or affine(expr.args[0], env) is None):
            return None
    else:
        return None
    for name, expr in zip(params, call.args, strict=True):
        if name in entry and affine(expr, env) != (delta[name], 0, entry[name]+delta[name]):
            return None
    return dict(entry=entry, delta=delta, guards=guards, range_width=width)


def interval(rows, bound):
    lo, hi = -bound, bound
    for a, c in rows:
        if a > 0:
            hi = min(hi, (-c)//a)
        elif a < 0:
            lo = max(lo, -(c//a))
        elif c > 0:
            return None
    return (lo, hi) if lo <= hi else None


def bezout(a, b):
    x, y, u, v = 1, 0, 0, 1
    while b:
        q, r = divmod(a, b)
        a, b, x, y, u, v = b, r, u, v, x-q*u, y-q*v
    return a, x, y


def solve(rows, dimensions, bound):
    """Exact on one dimension or a two-variable equality; heuristic otherwise."""
    if dimensions == 0:
        return [()] if all(c <= 0 for _, _, c in rows) else []
    if dimensions == 1:
        limits = interval([(a, c) for a, _, c in rows], bound)
        return [(v,) for v in points(limits)] if limits else []
    rows = (*rows, (1, 0, -bound), (-1, 0, -bound), (0, 1, -bound), (0, -1, -bound))
    equalities = [r for r in rows if r[:2] != (0, 0) and neg(r) in rows]
    if equalities:
        a, b, c = equalities[0]
        g = gcd(a, b)
        if c % g:
            return []
        _, u, v = bezout(abs(a), abs(b))
        x, y = u*(-c//g)*(1 if a >= 0 else -1), v*(-c//g)*(1 if b >= 0 else -1)
        dx, dy = b//g, -a//g
        # The parameter may be large even when both resulting coordinates are small.
        limits = interval([(i*dx+j*dy, i*x+j*y+k) for i,j,k in rows], 10**21)
        if limits is None:
            return []
        lo, hi = limits
        ts = list(points(limits))
        for base, delta in ((x, dx), (y, dy)):
            if delta:
                center = (-base)//delta
                ts.extend(max(lo, min(hi, t)) for t in (center, center+1))
        return [(x+dx*t, y+dy*t) for t in dict.fromkeys(ts)]
    # For inequality-only paths, probe integer neighbors of rational vertices.
    xs = {0, -bound, bound}
    for (a,b,c), (d,e,f) in combinations(rows, 2):
        determinant = a*e-b*d
        if determinant:
            x = (b*f-c*e)//determinant
            xs.update((x-1,x,x+1,x+2))
    result = []
    for x in sorted((v for v in xs if abs(v) <= bound), key=lambda v: (abs(v),v)):
        limits = interval([(b,a*x+c) for a,b,c in rows], bound)
        if limits:
            result.extend((x,y) for y in points(limits))
        if len(result) >= MAX_CANDIDATES:
            break
    return result[:MAX_CANDIDATES]


def points(limits):
    lo, hi = limits
    return tuple(dict.fromkeys((max(lo,min(hi,0)),lo,hi)))


def candidates(fn, names, anchor, bound, functions=None):
    """Collect affine constraints for paths toward the anchor and zero divisors."""
    env = {name: (int(i==0), int(i==1), 0) for i,name in enumerate(names)}
    pending = [(tuple(fn.body), env, ())]
    result = {}
    visited = solves = 0
    summaries = {}
    pending_calls = set()
    fuel = MAX_PATHS

    def resolve(call, caller):
        """Compose straight-line summaries in the caller's symbolic coordinates.

        This only proposes inputs. The unmodified source is replayed separately,
        including argument evaluation, effects and guard outcomes.
        """
        nonlocal fuel
        if (fuel <= 0 or not functions or not isinstance(call.func, ast.Name)
                or call.func.id in caller or call.keywords):
            return None
        helper = functions.get(call.func.id)
        if not helper or helper in pending_calls or len(pending_calls) >= 8:
            return None
        args = helper.args
        params = [p.arg for p in (*args.posonlyargs, *args.args)]
        if args.kwonlyargs or args.vararg or args.kwarg or len(params) != len(call.args):
            return None
        fuel -= 1
        actual = tuple(affine(arg, caller, resolve) for arg in call.args)
        if None in actual:
            return None
        key = helper, actual
        if key in summaries:
            return summaries[key]
        local = dict(zip(params, actual, strict=True))
        pending_calls.add(helper)
        try:
            for stmt in helper.body:
                if fuel <= 0:
                    return None
                fuel -= 1
                if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
                    continue
                if isinstance(stmt, ast.Return):
                    summaries[key] = affine(stmt.value, local, resolve)
                    return summaries[key]
                if not (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                        and isinstance(stmt.targets[0], ast.Name)):
                    return None
                local[stmt.targets[0].id] = affine(stmt.value, local, resolve)
            return None
        finally:
            pending_calls.remove(helper)

    def collect(rows):
        nonlocal solves
        if solves >= MAX_SOLVES or len(result) >= MAX_CANDIDATES:
            return
        solves += 1
        for value in solve(rows, len(names), bound):
            result[value] = None
            if len(result) >= MAX_CANDIDATES:
                break

    while pending and visited < MAX_PATHS and solves < MAX_SOLVES and len(result) < MAX_CANDIDATES:
        body, env, rows = pending.pop()
        visited += 1
        if not body or len(rows) > MAX_CONSTRAINTS:
            continue
        stmt, tail = body[0], body[1:]
        if stmt.lineno == anchor:
            for node in ast.walk(stmt):
                if isinstance(node, ast.BinOp) and node.lineno == anchor and isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)):
                    row = affine(node.right, env, resolve)
                    if row is not None:
                        collect((*rows, row, neg(row)))
            if isinstance(stmt, ast.Assert):
                for extra in branches(stmt.test, env, False, resolve):
                    collect(rows+extra)
            else:
                collect(rows)
            continue
        if isinstance(stmt, ast.Assert):
            for extra in branches(stmt.test, env, True, resolve):
                if len(pending) < MAX_PATHS:
                    pending.append((tail, env.copy(), rows+extra))
        elif isinstance(stmt, ast.If):
            for truth in (False, True):
                chosen = stmt.body if truth else stmt.orelse
                # Do not explore branches whose first statement is beyond the anchor.
                if chosen and chosen[0].lineno > anchor:
                    continue
                for extra in branches(stmt.test,env,truth,resolve):
                    if len(pending) < MAX_PATHS:
                        pending.append((tuple(chosen)+tail,env.copy(),rows+extra))
        elif isinstance(stmt, ast.Assign):
            if len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                updated = env.copy()
                updated[stmt.targets[0].id] = affine(stmt.value,env,resolve)
                pending.append((tail,updated,rows))
        elif not isinstance(stmt, ast.Return):
            continue
    return tuple(result)[:MAX_CANDIDATES]
