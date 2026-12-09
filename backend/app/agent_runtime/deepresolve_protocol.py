"""Closed, bounded standard-library protocol model; no target code or I/O."""
import ast
from dataclasses import dataclass
from itertools import product

CODES = {'STREAM_CLOSED', 'LOCK_UNLOCKED_RELEASE', 'LOCAL_LOCK_REACQUIRE',
         'CONNECTION_CLOSED', 'TRANSACTION_ALREADY_ACTIVE', 'TRANSACTION_NOT_ACTIVE'}
MODULES = {'io', 'threading', 'sqlite3'}
MAX_STEPS = 96
MAX_RESOURCES = 16


class Unsupported(ValueError):
    pass


@dataclass
class Resource:
    kind: str
    state: str
    origin: int
    state_line: int


class Failure(Exception):
    def __init__(self, code, resource, line, column):
        self.code, self.resource, self.line, self.column = code, resource, line, column


def find_protocol_witness(source, anchor):
    """Conditional witness under standard-library binding/legacy SQLite assumptions."""
    if not isinstance(source, str) or len(source) > 65536 or type(anchor) is not int or anchor < 1:
        return None
    try:
        tree = ast.parse(source)
        if sum(1 for _ in ast.walk(tree)) > 3000:
            return None
        imports, functions = {}, {}
        for stmt in tree.body:
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                continue
            if isinstance(stmt, ast.Import):
                for item in stmt.names:
                    name = item.asname or item.name
                    if item.name not in MODULES or name in imports or name in functions:
                        return None
                    imports[name] = item.name
            elif isinstance(stmt, ast.FunctionDef):
                a = stmt.args
                if (stmt.name in imports or stmt.name in functions or stmt.decorator_list or stmt.returns is not None
                        or getattr(stmt, 'type_params', []) or a.defaults or a.kw_defaults or a.kwonlyargs
                        or a.vararg or a.kwarg or any(x.annotation is not None for x in (*a.posonlyargs, *a.args))):
                    return None
                functions[stmt.name] = stmt
            else:
                return None
        owners = [f for f in functions.values() if f.lineno < anchor <= f.end_lineno]
        if len(owners) != 1 or not imports:
            return None
        fn = owners[0]
        names = [a.arg for a in (*fn.args.posonlyargs, *fn.args.args)]
        allowed = (ast.FunctionDef, ast.arguments, ast.arg, ast.Assign, ast.Name, ast.Store, ast.Load,
                   ast.Call, ast.Attribute, ast.Constant, ast.keyword, ast.Expr, ast.Return, ast.If,
                   ast.UnaryOp, ast.Not, ast.Pass, ast.With, ast.withitem)
        if len(names) > 2 or any(not isinstance(n, allowed) or isinstance(n, ast.FunctionDef) and n is not fn for n in ast.walk(fn)):
            return None
        statements = [n for n in ast.walk(fn) if isinstance(n, ast.stmt)]
        if len({n.lineno for n in statements}) != len(statements):
            return None
        local_names = set(names) | {n.id for n in ast.walk(fn) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
        if local_names & imports.keys():
            return None
    except (SyntaxError, ValueError, RecursionError):
        return None

    for inputs in product((0, 1), repeat=len(names)):
        env = dict(zip(names, inputs))
        trace, controls = [], set()
        resources = 0

        def value(node, line):
            nonlocal resources
            if isinstance(node, ast.Constant) and type(node.value) in (int, bool, str, type(None)):
                return node.value
            if isinstance(node, ast.Name) and node.id in env:
                return env[node.id]
            if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
                result = value(node.operand, line)
                if type(result) in (int, bool):
                    return not result
                raise Unsupported()
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute) or not isinstance(node.func.value, ast.Name):
                raise Unsupported()
            if node.lineno != line:
                raise Unsupported()
            owner, method = node.func.value.id, node.func.attr
            if owner in imports:
                module = imports[owner]
                args = node.args
                if module == 'io' and method == 'StringIO' and not node.keywords and not args:
                    kind, state = 'stream', 'open'
                elif module == 'threading' and method == 'Lock' and not node.keywords and not args:
                    kind, state = 'lock', 'unlocked'
                elif (module == 'sqlite3' and method == 'connect' and len(args) == 1
                      and isinstance(args[0], ast.Constant) and args[0].value == ':memory:'
                      and len(node.keywords) == 1 and node.keywords[0].arg == 'isolation_level'
                      and isinstance(node.keywords[0].value, ast.Constant) and node.keywords[0].value.value is None):
                    kind, state = 'transaction', 'idle'
                else:
                    raise Unsupported()
                resources += 1
                if resources > MAX_RESOURCES:
                    raise Unsupported()
                return Resource(kind, state, line, line)
            resource = env.get(owner)
            if not isinstance(resource, Resource) or node.keywords:
                raise Unsupported()
            def transition(state):
                resource.state, resource.state_line = state, line
            def fail(code):
                raise Failure(code, resource, line, node.col_offset)
            if resource.kind == 'stream' and method in {'close', 'read', 'getvalue'} and not node.args:
                if method == 'close':
                    transition('closed')
                elif resource.state == 'closed':
                    fail('STREAM_CLOSED')
                else:
                    return ''  # Only newly created empty streams are supported.
            elif resource.kind == 'lock' and method in {'acquire', 'release'} and not node.args:
                if method == 'acquire':
                    if resource.state == 'locked':
                        fail('LOCAL_LOCK_REACQUIRE')
                    transition('locked')
                    return True
                if resource.state == 'unlocked':
                    fail('LOCK_UNLOCKED_RELEASE')
                transition('unlocked')
            elif resource.kind == 'transaction':
                if method in {'close', 'commit', 'rollback'} and not node.args:
                    if resource.state == 'closed':
                        if method != 'close':
                            fail('CONNECTION_CLOSED')
                    else:
                        transition('closed' if method == 'close' else 'idle')
                elif method == 'execute' and len(node.args) == 1 and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    command = node.args[0].value.strip().upper()
                    if command not in {'BEGIN', 'COMMIT', 'ROLLBACK'}:
                        raise Unsupported()
                    if resource.state == 'closed':
                        fail('CONNECTION_CLOSED')
                    if command == 'BEGIN' and resource.state == 'active':
                        fail('TRANSACTION_ALREADY_ACTIVE')
                    if command != 'BEGIN' and resource.state == 'idle':
                        fail('TRANSACTION_NOT_ACTIVE')
                    transition('active' if command == 'BEGIN' else 'idle')
                    # A returned cursor is intentionally not modeled.
                    return resource
                else:
                    raise Unsupported()
            else:
                raise Unsupported()
            return None

        def suite(body):
            for stmt in body:
                if len(trace) >= MAX_STEPS:
                    raise Unsupported()
                trace.append(stmt.lineno)
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    # Do not mistake a returned cursor for a connection.
                    if isinstance(stmt.value, ast.Call) and isinstance(stmt.value.func, ast.Attribute) and stmt.value.func.attr == 'execute':
                        raise Unsupported()
                    env[stmt.targets[0].id] = value(stmt.value, stmt.lineno)
                elif isinstance(stmt, ast.Expr):
                    value(stmt.value, stmt.lineno)
                elif isinstance(stmt, ast.If):
                    test = value(stmt.test, stmt.lineno)
                    if type(test) not in (int, bool):
                        raise Unsupported()
                    controls.add(stmt.lineno)
                    if suite(stmt.body if test else stmt.orelse):
                        return True
                elif isinstance(stmt, ast.With) and len(stmt.items) == 1:
                    item = stmt.items[0]
                    resource = value(item.context_expr, stmt.lineno)
                    if not isinstance(resource, Resource) or resource.kind != 'stream' or resource.state != 'open' or not isinstance(item.optional_vars, ast.Name):
                        raise Unsupported()
                    env[item.optional_vars.id] = resource
                    returned = suite(stmt.body)
                    resource.state, resource.state_line = 'closed', stmt.lineno
                    if returned:
                        return True
                elif isinstance(stmt, ast.Return):
                    if stmt.value is not None:
                        value(stmt.value, stmt.lineno)
                    return True
                elif not isinstance(stmt, ast.Pass):
                    raise Unsupported()
            return False

        try:
            suite(fn.body)
        except Failure as failure:
            if failure.line == anchor and trace[-1] == anchor:
                r = failure.resource
                return {'code': failure.code, 'line': anchor, 'column': failure.column, 'inputs': list(inputs), 'trace': trace,
                        'origin_line': r.origin, 'state_line': r.state_line,
                        'dependency_lines': sorted((controls | {r.origin, r.state_line}) - {anchor})}
        except (Unsupported, RecursionError, ArithmeticError):
            continue
    return None


def valid_protocol_witness(witness, anchor, line_count):
    if not isinstance(witness, dict) or set(witness) != {'code', 'line', 'column', 'inputs', 'trace', 'origin_line', 'state_line', 'dependency_lines'}:
        return False
    code, trace, inputs, deps = (witness[k] for k in ('code', 'trace', 'inputs', 'dependency_lines'))
    origin, state = witness['origin_line'], witness['state_line']
    return (isinstance(code, str) and code in CODES and type(witness['line']) is int and witness['line'] == anchor
            and type(witness['column']) is int and 0 <= witness['column'] <= 65536
            and isinstance(trace, list) and 1 <= len(trace) <= MAX_STEPS and trace[-1] == anchor
            and all(type(n) is int and 1 <= n <= line_count for n in trace) and trace == sorted(set(trace))
            and type(origin) is int and type(state) is int and origin in trace and state in trace and origin <= state < anchor
            and isinstance(inputs, list) and len(inputs) <= 2 and all(type(n) is int and n in (0, 1) for n in inputs)
            and isinstance(deps, list) and all(type(n) is int and n in trace[:-1] for n in deps)
            and deps == sorted(set(deps)) and {origin, state}.issubset(deps))
