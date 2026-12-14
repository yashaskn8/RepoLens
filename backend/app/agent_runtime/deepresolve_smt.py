"""Optional Z3 candidate generation for a bounded integer expression subset.

A candidate is never a confirmed cause or safety proof. The existing primitive
interpreter must replay the exact fault. No repository text becomes solver
commands, variable names, arguments, executable code, or library paths.
"""
import ast
import json
import os
from pathlib import Path
import re
import subprocess
import sys

MAX_STATES = 48
MAX_GOALS = 8
MAX_EXPR = 512
MAX_CONSTRAINTS = 16
OUTCOMES = {'SAT', 'UNSAT', 'UNKNOWN', 'SOLVER_TIMEOUT', 'RESOURCE_LIMIT', 'INVALID_CONSTRAINT', 'INVALID_MODEL'}
OPS = {ast.Add: '+', ast.Sub: '-', ast.Mult: '*'}
COMPARE = {ast.Eq: '=', ast.NotEq: '=', ast.Lt: '<', ast.LtE: '<=', ast.Gt: '>', ast.GtE: '>='}
# Match only the generated division terms with a single input dividend.
DIVMOD_EQUALITY = re.compile(
    r'\(= (?P<negated>\(- )?\((?P<operation>div|mod) '
    r'(?P<dividend>v[01]|\(- v[01]\)) (?P<divisor>[1-9][0-9]*)\)(?(negated)\)) '
    r'(?P<value>[0-9]+|\(- [0-9]+\))\)'
)


def form(op, *args):
    if any(arg is None for arg in args):
        return None
    result = '(' + op + ' ' + ' '.join(args) + ')'
    return result if len(result) <= MAX_EXPR else None


def literal(node):
    sign = 1
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        sign = -1 if isinstance(node.op, ast.USub) else 1
        node = node.operand
    if isinstance(node, ast.Constant) and type(node.value) is int and abs(node.value) <= 1_000_000:
        return sign * node.value
    return None


def numeral(value):
    return str(value) if value >= 0 else form('-', str(-value))


def divmod_equality(dividend, divisor, quotient, remainder):
    if not (0 <= remainder < divisor if divisor > 0 else divisor < remainder <= 0):
        return '(= 0 1)'
    return form('=', dividend, form('+', form('*', numeral(divisor), numeral(quotient)), numeral(remainder)))


def merge_divmod_equalities(rows):
    """Join equivalent constant div/mod facts emitted on separate path edges."""
    pairs = {}
    for index, row in enumerate(rows):
        match = DIVMOD_EQUALITY.fullmatch(row)
        if match is None:
            continue
        sign, operation, dividend, divisor, value = match.groups()
        negative_divisor = dividend.startswith('(- ')
        if bool(sign) != (negative_divisor and operation == 'mod'):
            continue
        if negative_divisor:
            dividend = dividend[3:-1]
        divisor = int(divisor) * (-1 if negative_divisor else 1)
        value = -int(value[3:-1]) if value.startswith('(- ') else int(value)
        pairs.setdefault((dividend, divisor), {}).setdefault(operation, (index, value))

    replacements = {}
    for (dividend, divisor), pair in pairs.items():
        if not {'div', 'mod'} <= pair.keys():
            continue
        quotient_index, quotient = pair['div']
        remainder_index, remainder = pair['mod']
        replacements[min(quotient_index, remainder_index)] = divmod_equality(dividend, divisor, quotient, remainder)
        replacements[max(quotient_index, remainder_index)] = None
    return tuple(term for index, row in enumerate(rows) if (term := replacements.get(index, row)) is not None)


def integer(node, env):
    value = literal(node)
    if value is not None:
        return numeral(value)
    if isinstance(node, ast.Name):
        return env.get(node.id)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        expr = integer(node.operand, env)
        return form('-', expr) if isinstance(node.op, ast.USub) else expr
    if isinstance(node, ast.BinOp):
        if type(node.op) in OPS:
            return form(OPS[type(node.op)], integer(node.left, env), integer(node.right, env))
        if isinstance(node.op, (ast.FloorDiv, ast.Mod)):
            divisor = literal(node.right)
            if not divisor:
                return None
            # Python floors a negative divisor by negating the dividend. Its remainder has the divisor's sign.
            left = integer(node.left, env)
            if divisor < 0:
                left = form('-', left)
            if isinstance(node.op, ast.FloorDiv):
                return form('div', left, str(abs(divisor)))
            remainder = form('mod', left, str(abs(divisor)))
            return form('-', remainder) if divisor < 0 else remainder
    return None


def conjunction(nodes, env):
    terms = []
    pending = list(reversed(nodes))
    while pending:
        node = pending.pop()
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
            pending.extend(reversed(node.values))
        else:
            terms.append(node)
        if len(terms) + len(pending) > MAX_CONSTRAINTS:
            return form('and', *(condition(node, env) for node in nodes))

    pairs = {}
    for index, term in enumerate(terms):
        if not isinstance(term, ast.Compare) or len(term.ops) != 1 or not isinstance(term.ops[0], ast.Eq):
            continue
        for operation, expected in ((term.left, term.comparators[0]), (term.comparators[0], term.left)):
            if not isinstance(operation, ast.BinOp) or not isinstance(operation.op, (ast.FloorDiv, ast.Mod)):
                continue
            divisor, value = literal(operation.right), literal(expected)
            if not divisor or value is None:
                continue
            dividend = integer(operation.left, env)
            if dividend is not None:
                pairs.setdefault((dividend, divisor), {}).setdefault(type(operation.op), (index, value))

    replacements = {}
    for (dividend, divisor), pair in pairs.items():
        if ast.FloorDiv not in pair or ast.Mod not in pair:
            continue
        qi, quotient = pair[ast.FloorDiv]
        ri, remainder = pair[ast.Mod]
        # A quotient and sign-correct remainder uniquely determine the dividend.
        equality = divmod_equality(dividend, divisor, quotient, remainder)
        if equality is not None:
            replacements[min(qi, ri)] = equality
            replacements[max(qi, ri)] = ''

    expressions = [replacements[i] if i in replacements else condition(term, env) for i, term in enumerate(terms)]
    expressions = [expr for expr in expressions if expr != '']
    return expressions[0] if len(expressions) == 1 else form('and', *expressions)


def condition(node, env):
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return form('not', condition(node.operand, env))
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            return conjunction(node.values, env)
        return form('or', *(condition(child, env) for child in node.values))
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
                predicate = condition(stmt.test, env)
                if predicate is not None:
                    inverse = predicate[5:-1] if predicate.startswith('(not ') else form('not', predicate)
                    if inverse is not None:
                        goals[merge_divmod_equalities(rows + (inverse,))] = None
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


def candidates(fn, names, anchor, bound, *, on_engine=None):
    """Opt-in Linux solver. Missing, malformed, timed-out and unknown results abstain."""
    def emit(outcome, count=1):
        if on_engine is not None:
            on_engine(f'NATIVE_Z3_{outcome}', count)

    if os.environ.get('REPOLENS_DEEPRESOLVE_SMT') != '1':
        return ()
    if sys.platform != 'linux':
        emit('SOLVER_UNAVAILABLE')
        return ()
    if not 1 <= len(names) <= 2:
        emit('UNSUPPORTED_EXPRESSION')
        return ()
    try:
        goals = goals_for(fn, names, anchor)
        if not goals:
            emit('UNSUPPORTED_EXPRESSION')
            return ()
        request = json.dumps(dict(goals=goals, dimensions=len(names), bound=bound)).encode('ascii')
        if len(request) > 65_536:
            emit('INVALID_CONSTRAINT')
            return ()
        emit('REQUEST')
        worker = Path(__file__).resolve().with_name('deepresolve_smt_worker.py')
        proc = subprocess.run([sys.executable, '-I', '-S', str(worker)], input=request,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd=str(worker.parent),
                              env={'PATH': '/usr/bin:/bin', 'LANG': 'C'}, timeout=5, check=False)
        if proc.returncode:
            emit('WORKER_FAILURE')
            return ()
        if len(proc.stdout) > 2048:
            emit('INVALID_RESPONSE')
            return ()
        result = json.loads(proc.stdout)
        if not isinstance(result, dict) or set(result) != {'outcomes', 'models'}:
            emit('INVALID_RESPONSE')
            return ()
        outcomes, models = result['outcomes'], result['models']
        if outcomes == ['SOLVER_UNAVAILABLE'] and models == []:
            emit('SOLVER_UNAVAILABLE')
            return ()
        if (not isinstance(outcomes, list) or len(outcomes) != len(goals)
                or any(not isinstance(item, str) or item not in OUTCOMES for item in outcomes)
                or not isinstance(models, list) or len(models) != outcomes.count('SAT')):
            emit('INVALID_RESPONSE')
            return ()
        emit('EVALUATED', len(models))
        for outcome in dict.fromkeys(outcomes):
            emit(outcome, outcomes.count(outcome))
        if any(not isinstance(row, list) or len(row) != len(names)
               or any(type(v) is not int or abs(v) > bound for v in row) for row in models):
            emit('INVALID_MODEL')
            return ()
        return tuple(dict.fromkeys(tuple(row) for row in models))
    except subprocess.TimeoutExpired:
        emit('PARENT_TIMEOUT')
    except OSError:
        emit('WORKER_FAILURE')
    except (ValueError, TypeError, RecursionError):
        emit('INVALID_RESPONSE')
    return ()
