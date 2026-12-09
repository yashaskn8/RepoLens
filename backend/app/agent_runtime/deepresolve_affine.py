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


def affine(node, env):
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return bounded((0, 0, node.value))
    if isinstance(node, ast.Name):
        return env.get(node.id)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        a = affine(node.operand, env)
        return bounded(tuple(-v for v in a)) if a is not None and isinstance(node.op, ast.USub) else a
    if isinstance(node, ast.BinOp):
        a, b = affine(node.left, env), affine(node.right, env)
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


def branches(node, env, truth):
    """Conjunction alternatives expressed as integer affine <= 0 rows."""
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return branches(node.operand, env, not truth)
    if isinstance(node, ast.Compare) and len(node.ops) == 1:
        a, b = affine(node.left, env), affine(node.comparators[0], env)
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
                options = branches(child, env, truth)
                if len(options) != 1:
                    return ((),)
                rows.extend(options[0])
                if len(rows) > MAX_CONSTRAINTS:
                    return ((),)
            return (tuple(rows),)
        return ((),)
    row = affine(node, env)
    if row is not None:
        return ((strict(row),), (strict(neg(row)),)) if truth else ((row, neg(row)),)
    return ((),)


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


def candidates(fn, names, anchor, bound):
    """Collect affine constraints for paths toward the anchor and zero divisors."""
    env = {name: (int(i==0), int(i==1), 0) for i,name in enumerate(names)}
    pending = [(tuple(fn.body), env, ())]
    result = {}
    visited = solves = 0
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
                    row = affine(node.right, env)
                    if row is not None:
                        collect((*rows, row, neg(row)))
            if isinstance(stmt, ast.Assert):
                for extra in branches(stmt.test, env, False):
                    collect(rows+extra)
            else:
                collect(rows)
            continue
        if isinstance(stmt, ast.Assert):
            for extra in branches(stmt.test, env, True):
                if len(pending) < MAX_PATHS:
                    pending.append((tail, env.copy(), rows+extra))
        elif isinstance(stmt, ast.If):
            for truth in (False, True):
                chosen = stmt.body if truth else stmt.orelse
                # Do not explore branches whose first statement is beyond the anchor.
                if chosen and chosen[0].lineno > anchor:
                    continue
                for extra in branches(stmt.test,env,truth):
                    if len(pending) < MAX_PATHS:
                        pending.append((tuple(chosen)+tail,env.copy(),rows+extra))
        elif isinstance(stmt, ast.Assign):
            if len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                updated = env.copy()
                updated[stmt.targets[0].id] = affine(stmt.value,env)
                pending.append((tail,updated,rows))
        elif not isinstance(stmt, ast.Return):
            continue
    return tuple(result)[:MAX_CANDIDATES]
