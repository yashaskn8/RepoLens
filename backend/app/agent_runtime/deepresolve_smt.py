"""Optional Z3 candidate generation for a bounded integer expression subset.

A candidate is never a confirmed cause or safety proof. The existing primitive
interpreter must replay the exact fault. No repository text becomes solver
commands, variable names, arguments, executable code, or library paths.
"""
import ast
import json
import os
from pathlib import Path
import subprocess
import sys

MAX_STATES = 48
MAX_GOALS = 8
MAX_EXPR = 512
MAX_CONSTRAINTS = 16
OPS = {ast.Add: '+', ast.Sub: '-', ast.Mult: '*', ast.FloorDiv: 'div', ast.Mod: 'mod'}
COMPARE = {ast.Eq: '=', ast.NotEq: '=', ast.Lt: '<', ast.LtE: '<=', ast.Gt: '>', ast.GtE: '>='}


def form(op, *args):
    if any(arg is None for arg in args):
        return None
    result = '(' + op + ' ' + ' '.join(args) + ')'
    return result if len(result) <= MAX_EXPR else None


def integer(node, env):
    if isinstance(node, ast.Constant) and type(node.value) is int and abs(node.value) <= 1_000_000:
        return str(node.value) if node.value >= 0 else form('-', str(-node.value))
    if isinstance(node, ast.Name):
        return env.get(node.id)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        expr = integer(node.operand, env)
        return form('-', expr) if isinstance(node.op, ast.USub) else expr
    if isinstance(node, ast.BinOp) and type(node.op) in OPS:
        # Python integer floor division and modulo match SMT-LIB semantics
        # for positive divisors. Other divisors/float arithmetic abstain.
        if isinstance(node.op, (ast.FloorDiv, ast.Mod)) and not (
                isinstance(node.right, ast.Constant) and type(node.right.value) is int and node.right.value > 0):
            return None
        return form(OPS[type(node.op)], integer(node.left, env), integer(node.right, env))
    return None


def condition(node, env):
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return form('not', condition(node.operand, env))
    if isinstance(node, ast.BoolOp):
        return form('and' if isinstance(node.op, ast.And) else 'or', *(condition(child, env) for child in node.values))
    if isinstance(node, ast.Compare) and len(node.ops) == 1 and type(node.ops[0]) in COMPARE:
        expr = form(COMPARE[type(node.ops[0])], integer(node.left, env), integer(node.comparators[0], env))
        return form('not', expr) if isinstance(node.ops[0], ast.NotEq) else expr
    if isinstance(node, ast.Constant) and type(node.value) is bool:
        return '(= 0 0)' if node.value else '(= 0 1)'
    return form('not', form('=', integer(node, env), '0'))


def goals_for(fn, names, anchor):
    pending = [(tuple(fn.body), {name: f'v{i}' for i, name in enumerate(names)}, ())]
    goals = {}
    for _ in range(MAX_STATES):
        if not pending or len(goals) >= MAX_GOALS:
            break
        body, env, rows = pending.pop()
        if not body or len(rows) >= MAX_CONSTRAINTS:
            continue
        stmt, tail = body[0], body[1:]
        if stmt.lineno > anchor:
            continue
        if stmt.lineno == anchor:
            for node in ast.walk(stmt):
                if isinstance(node, ast.BinOp) and node.lineno == anchor and isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)):
                    expr = form('=', integer(node.right, env), '0')
                    if expr is not None:
                        goals[rows + (expr,)] = None
            if isinstance(stmt, ast.Assert):
                expr = form('not', condition(stmt.test, env))
                if expr is not None:
                    goals[rows + (expr,)] = None
            elif rows:
                goals[rows] = None
            continue
        if isinstance(stmt, (ast.If, ast.Assert)):
            expr = condition(stmt.test, env)
            if expr is None:
                continue
            branches = ((form('not', expr), stmt.orelse), (expr, stmt.body)) if isinstance(stmt, ast.If) else ((expr, ()),)
            for constraint, chosen in branches:
                if constraint is not None and (not chosen or chosen[0].lineno <= anchor) and len(pending) < MAX_STATES:
                    pending.append((tuple(chosen) + tail, env.copy(), rows + (constraint,)))
        elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            updated = env.copy()
            updated[stmt.targets[0].id] = integer(stmt.value, env)
            pending.append((tail, updated, rows))
        elif isinstance(stmt, ast.Pass):
            pending.append((tail, env, rows))
    return tuple(goals)[:MAX_GOALS]


def candidates(fn, names, anchor, bound):
    """Opt-in Linux solver. Missing, malformed, timed-out and unknown results abstain."""
    if os.environ.get('REPOLENS_DEEPRESOLVE_SMT') != '1' or sys.platform != 'linux' or not 1 <= len(names) <= 2:
        return ()
    try:
        goals = goals_for(fn, names, anchor)
        if not goals:
            return ()
        request = json.dumps(dict(goals=goals, dimensions=len(names), bound=bound)).encode('ascii')
        if len(request) > 65_536:
            return ()
        worker = Path(__file__).resolve().with_name('deepresolve_smt_worker.py')
        proc = subprocess.run([sys.executable, '-I', '-S', str(worker)], input=request,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd=str(worker.parent),
                              env={'PATH': '/usr/bin:/bin', 'LANG': 'C'}, timeout=2, check=False)
        if proc.returncode or len(proc.stdout) > 2048:
            return ()
        result = json.loads(proc.stdout)
        if not isinstance(result, list) or len(result) > MAX_GOALS:
            return ()
        return tuple(dict.fromkeys(tuple(row) for row in result if isinstance(row, list) and len(row) == len(names)
                                   and all(type(v) is int and abs(v) <= bound for v in row)))
    except (OSError, ValueError, TypeError, RecursionError, subprocess.TimeoutExpired):
        return ()
