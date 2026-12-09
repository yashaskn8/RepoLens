"""Bounded quadratic integer interval refinement for candidate generation.

Only candidate inputs are returned. No negative result proves program safety.
The caller must replay every candidate in the primitive path interpreter.
"""
import ast

MAX_STATES = 48
MAX_CONSTRAINTS = 24
MAX_BOXES = 768
MAX_RESULTS = 24
MAX_PER_GOAL = 4
MAX_COEFFICIENT = 10**9
MONOMIALS = ((0, 0), (1, 0), (0, 1), (2, 0), (1, 1), (0, 2))
COMPARISONS = {ast.Eq: 'eq', ast.NotEq: 'ne', ast.Lt: 'lt', ast.LtE: 'le', ast.Gt: 'gt', ast.GtE: 'ge'}
INVERSE = {'eq': 'ne', 'ne': 'eq', 'lt': 'ge', 'le': 'gt', 'gt': 'le', 'ge': 'lt'}


def bounded(coefficients):
    return coefficients if max(map(abs, coefficients)) <= MAX_COEFFICIENT else None


def polynomial(node, env):
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return bounded((node.value, 0, 0, 0, 0, 0))
    if isinstance(node, ast.Name):
        return env.get(node.id)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        value = polynomial(node.operand, env)
        if value is not None:
            return tuple(-v for v in value) if isinstance(node.op, ast.USub) else value
    if not isinstance(node, ast.BinOp) or not isinstance(node.op, (ast.Add, ast.Sub, ast.Mult)):
        return None
    left, right = polynomial(node.left, env), polynomial(node.right, env)
    if left is None or right is None:
        return None
    if isinstance(node.op, (ast.Add, ast.Sub)):
        sign = 1 if isinstance(node.op, ast.Add) else -1
        return bounded(tuple(a + sign*b for a, b in zip(left, right)))
    values = [0] * 6
    for (i, j), a in zip(MONOMIALS, left):
        for (k, l), b in zip(MONOMIALS, right):
            if not a or not b:
                continue
            if i+j+k+l > 2:
                return None
            values[MONOMIALS.index((i+k, j+l))] += a*b
    return bounded(tuple(values))


def relation(node, env, truth):
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return relation(node.operand, env, not truth)
    if isinstance(node, ast.Compare) and len(node.ops) == 1 and type(node.ops[0]) in COMPARISONS:
        left, right = polynomial(node.left, env), polynomial(node.comparators[0], env)
        if left is not None and right is not None:
            row = bounded(tuple(a-b for a, b in zip(left, right)))
            op = COMPARISONS[type(node.ops[0])]
            if row is not None:
                return (((row, op if truth else INVERSE[op]),),)
        return ((),)
    if isinstance(node, ast.BoolOp):
        children = [relation(child, env, truth) for child in node.values]
        conjunction = (isinstance(node.op, ast.And) and truth) or (isinstance(node.op, ast.Or) and not truth)
        if not conjunction:
            return tuple(row for child in children for row in child)[:MAX_STATES]
        combined = [()]
        for child in children:
            combined = [a+b for a in combined for b in child if len(a)+len(b) <= MAX_CONSTRAINTS][:MAX_STATES]
        return tuple(combined)
    row = polynomial(node, env)
    return (((row, 'ne' if truth else 'eq'),),) if row is not None else ((),)


def square(lo, hi):
    return (0 if lo <= 0 <= hi else min(lo*lo, hi*hi), max(lo*lo, hi*hi))


def bounds(row, box):
    """Conservative interval enclosure for a degree-two integer polynomial."""
    (a, b), (c, d) = box
    cross = (a*c, a*d, b*c, b*d)
    ranges = ((1, 1), (a, b), (c, d), square(a, b), (min(cross), max(cross)), square(c, d))
    low = high = 0
    for coefficient, (lo, hi) in zip(row, ranges):
        low += min(coefficient*lo, coefficient*hi)
        high += max(coefficient*lo, coefficient*hi)
    return low, high


def possible(lo, hi, op):
    if op == 'eq':
        return lo <= 0 <= hi
    if op == 'ne':
        return lo != 0 or hi != 0
    if op == 'lt':
        return lo < 0
    if op == 'le':
        return lo <= 0
    if op == 'gt':
        return hi > 0
    return hi >= 0


def solve(rows, dimensions, bound, budget):
    """Refine interval boxes; return only exact satisfying candidate points."""
    active = [any(row[1] or row[3] or row[4] for row, _ in rows),
              any(row[2] or row[4] or row[5] for row, _ in rows)]
    stack = [tuple((-bound, bound) if i < dimensions and active[i] else (0, 0) for i in range(2))]
    found = {}
    while stack and budget[0] > 0 and len(found) < MAX_PER_GOAL:
        budget[0] -= 1
        box = stack.pop()
        if not all(possible(*bounds(row, box), op) for row, op in rows):
            continue
        point = tuple(max(lo, min(hi, 0)) for lo, hi in box)
        exact = tuple((n, n) for n in point)
        if all(possible(*bounds(row, exact), op) for row, op in rows):
            found[point[:dimensions]] = None
        dimension = max(range(2), key=lambda i: box[i][1]-box[i][0])
        lo, hi = box[dimension]
        if lo == hi:
            continue
        mid = (lo+hi)//2
        # The nearest-to-zero side is explored first; both remain eligible.
        halves = sorted(((lo, mid), (mid+1, hi)), key=lambda pair: abs(max(pair[0], min(pair[1], 0))), reverse=True)
        for half in halves:
            changed = list(box)
            changed[dimension] = half
            stack.append(tuple(changed))
    return tuple(found)


def candidates(fn, names, anchor, bound):
    """Collect nonlinear path/failure constraints without replacing affine search."""
    if len(names) > 2:
        return ()
    env = {name: (0, int(i == 0), int(i == 1), 0, 0, 0) for i, name in enumerate(names)}
    pending = [(tuple(fn.body), env, ())]
    budget = [MAX_BOXES]
    result = {}
    visited = 0

    def collect(rows):
        if len(rows) > MAX_CONSTRAINTS or not any(any(row[3:]) for row, _ in rows):
            return
        for point in solve(rows, len(names), bound, budget):
            if len(result) < MAX_RESULTS:
                result[point] = None

    while pending and visited < MAX_STATES and budget[0] > 0 and len(result) < MAX_RESULTS:
        body, env, rows = pending.pop()
        visited += 1
        if not body or len(rows) > MAX_CONSTRAINTS:
            continue
        stmt, tail = body[0], body[1:]
        if stmt.lineno > anchor:
            continue
        if stmt.lineno == anchor:
            for node in ast.walk(stmt):
                if isinstance(node, ast.BinOp) and node.lineno == anchor and isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)):
                    row = polynomial(node.right, env)
                    if row is not None:
                        collect((*rows, (row, 'eq')))
            if isinstance(stmt, ast.Assert):
                for extra in relation(stmt.test, env, False):
                    collect(rows+extra)
            else:
                collect(rows)
            continue
        if isinstance(stmt, (ast.If, ast.Assert)):
            paths = ((False, stmt.orelse), (True, stmt.body)) if isinstance(stmt, ast.If) else ((True, ()),)
            for truth, chosen in paths:
                if chosen and chosen[0].lineno > anchor:
                    continue
                for extra in relation(stmt.test, env, truth):
                    if len(pending) < MAX_STATES:
                        pending.append((tuple(chosen)+tail, env.copy(), rows+extra))
        elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            updated = env.copy()
            updated[stmt.targets[0].id] = polynomial(stmt.value, env)
            pending.append((tail, updated, rows))
    return tuple(result)
