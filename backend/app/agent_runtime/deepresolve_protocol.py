"""Closed, bounded standard-library protocol model; no target code or I/O."""
import ast
from dataclasses import dataclass, field
from itertools import product

CODES = {'STREAM_CLOSED', 'DEPENDENT_STREAM_FINALIZATION_ORDER', 'LOCK_UNLOCKED_RELEASE', 'LOCAL_LOCK_REACQUIRE',
         'CONNECTION_CLOSED', 'TRANSACTION_ALREADY_ACTIVE', 'TRANSACTION_NOT_ACTIVE'}
MODULES = {'io', 'threading', 'sqlite3'}
MAX_STEPS = 96
MAX_RESOURCES = 16
MAX_CALL_DEPTH = 4


class Unsupported(ValueError):
    pass


@dataclass
class Resource:
    kind: str
    state: str
    origin: int
    state_line: int
    backing: "Resource | None" = None
    pending_bytes: int = 0
    write_line: int | None = None
    text: str = ''


@dataclass
class Instance:
    methods: dict[str, ast.FunctionDef]
    attributes: dict = field(default_factory=dict)


@dataclass(frozen=True)
class BoundMethod:
    receiver: Instance
    definition: ast.FunctionDef


@dataclass(frozen=True)
class Returned:
    value: object


class Failure(Exception):
    def __init__(self, code, resource, line, column):
        self.code, self.resource, self.line, self.column = code, resource, line, column


def _simple_signature(node):
    args = node.args
    return not (node.decorator_list or node.returns is not None or getattr(node, 'type_params', [])
                or args.defaults or args.kw_defaults or args.kwonlyargs or args.vararg or args.kwarg
                or any(arg.annotation is not None for arg in (*args.posonlyargs, *args.args)))


def _doc_literal(node):
    return isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)


def _local_bindings(function):
    return ({a.arg for a in (*function.args.posonlyargs, *function.args.args)}
            | {n.id for n in ast.walk(function) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)})


def find_protocol_witness(source, anchor, *, on_stage=None):
    """Conditional witness under standard-library binding/legacy SQLite assumptions."""
    if not isinstance(source, str) or len(source) > 65536 or type(anchor) is not int or anchor < 1:
        return None
    try:
        tree = ast.parse(source)
        if sum(1 for _ in ast.walk(tree)) > 3000:
            return None
        imports, functions, classes = {}, {}, {}
        for stmt in tree.body:
            if _doc_literal(stmt):
                continue
            if isinstance(stmt, ast.Import):
                for item in stmt.names:
                    name = item.asname or item.name
                    if item.name not in MODULES or name in imports or name in functions or name in classes:
                        return None
                    imports[name] = item.name
            elif isinstance(stmt, ast.FunctionDef):
                if stmt.name in imports or stmt.name in functions or stmt.name in classes or not _simple_signature(stmt):
                    return None
                functions[stmt.name] = stmt
            elif isinstance(stmt, ast.ClassDef):
                if (stmt.name in imports or stmt.name in functions or stmt.name in classes
                        or stmt.bases or stmt.keywords or stmt.decorator_list or getattr(stmt, 'type_params', [])):
                    return None
                methods = {}
                for method in stmt.body:
                    if _doc_literal(method):
                        continue
                    if (not isinstance(method, ast.FunctionDef) or not _simple_signature(method)
                            or method.name in methods or (method.name.startswith('__') and method.name != '__init__')
                            or not (*method.args.posonlyargs, *method.args.args)):
                        return None
                    methods[method.name] = method
                classes[stmt.name] = methods
            else:
                return None
        owners = [f for f in functions.values() if f.lineno < anchor <= f.end_lineno]
        if len(owners) != 1 or not imports:
            return None
        fn = owners[0]
        if on_stage is not None:
            on_stage("SCOPE_RESOLVED")
        names = [a.arg for a in (*fn.args.posonlyargs, *fn.args.args)]
        allowed = (ast.FunctionDef, ast.arguments, ast.arg, ast.Assign, ast.Name, ast.Store, ast.Load,
                   ast.Call, ast.Attribute, ast.Constant, ast.keyword, ast.Expr, ast.Return, ast.If,
                   ast.UnaryOp, ast.Not, ast.Pass, ast.With, ast.withitem, ast.Try)
        if len(names) > 2:
            return None
        for function in (fn, *(method for methods in classes.values() for method in methods.values())):
            nodes = list(ast.walk(function))
            if any(not isinstance(n, allowed) or isinstance(n, ast.FunctionDef) and n is not function for n in nodes):
                return None
            statements = [n for n in nodes if isinstance(n, ast.stmt)]
            if len({n.lineno for n in statements}) != len(statements):
                return None
    except (SyntaxError, ValueError, RecursionError):
        return None

    def replay(inputs):
        env = dict(zip(names, inputs))
        trace, controls = [], set()
        resources = 0
        steps = 0
        local_names = _local_bindings(fn)
        active = []
        object_sites = set()

        def call_method(method, arguments, line):
            nonlocal env, local_names
            definition = method.definition
            params = (*definition.args.posonlyargs, *definition.args.args)
            if len(params) != len(arguments) + 1 or len(active) >= MAX_CALL_DEPTH:
                raise Unsupported()
            outer, outer_locals = env, local_names
            env = dict(zip((param.arg for param in params), [method.receiver, *arguments], strict=True))
            local_names = _local_bindings(definition)
            active.append(active[0] if active else line)
            object_sites.add(definition.lineno)
            try:
                result = suite(definition.body)
                return result.value if result is not None else None
            finally:
                active.pop()
                env, local_names = outer, outer_locals

        def object_member(owner, name):
            if not isinstance(owner, Instance) or name.startswith('__'):
                raise Unsupported()
            if name in owner.attributes:
                return owner.attributes[name]
            if name in owner.methods and name != '__init__':
                return BoundMethod(owner, owner.methods[name])
            raise Unsupported()

        def value(node, line):
            nonlocal resources
            if isinstance(node, ast.Constant) and type(node.value) in (int, bool, str, bytes, type(None)):
                return node.value
            if isinstance(node, ast.Name) and node.id in env:
                return env[node.id]
            if isinstance(node, ast.Attribute):
                return object_member(value(node.value, line), node.attr)
            if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
                result = value(node.operand, line)
                if type(result) in (int, bool):
                    return not result
                raise Unsupported()
            if not isinstance(node, ast.Call) or node.lineno != line:
                raise Unsupported()
            if not active and line == anchor and on_stage is not None:
                on_stage("ANCHOR_REACHED")
            effective_line = active[0] if active else line
            if isinstance(node.func, ast.Name):
                name = node.func.id
                if node.keywords:
                    raise Unsupported()
                if name in classes and name not in local_names:
                    arguments = [value(arg, line) for arg in node.args]
                    resources += 1
                    if resources > MAX_RESOURCES:
                        raise Unsupported()
                    instance = Instance(classes[name])
                    initializer = instance.methods.get('__init__')
                    if initializer is None:
                        if arguments:
                            raise Unsupported()
                    elif call_method(BoundMethod(instance, initializer), arguments, line) is not None:
                        raise Unsupported()
                    return instance
                reference = env.get(name)
                if isinstance(reference, BoundMethod):
                    return call_method(reference, [value(arg, line) for arg in node.args], line)
                raise Unsupported()
            if not isinstance(node.func, ast.Attribute):
                raise Unsupported()
            owner, method = node.func.value, node.func.attr
            if isinstance(owner, ast.Name) and owner.id in imports and owner.id not in local_names:
                module = imports[owner.id]
                args = node.args
                backing = None
                if module == 'io' and method == 'StringIO' and not node.keywords and not args:
                    kind, state = 'stream', 'open'
                elif module == 'io' and method == 'BytesIO' and not node.keywords and not args:
                    kind, state = 'binary_stream', 'open'
                elif module == 'io' and method == 'BufferedWriter' and not node.keywords and len(args) == 1:
                    backing = value(args[0], line)
                    if not isinstance(backing, Resource) or backing.kind != 'binary_stream' or backing.state != 'open':
                        raise Unsupported()
                    kind, state = 'buffered_writer', 'open'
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
                return Resource(kind, state, effective_line, effective_line, backing)
            resource = value(owner, line)
            if isinstance(resource, Instance):
                member = object_member(resource, method)
                if node.keywords or not isinstance(member, BoundMethod):
                    raise Unsupported()
                return call_method(member, [value(arg, line) for arg in node.args], line)
            if not isinstance(resource, Resource) or node.keywords:
                raise Unsupported()
            def transition(state):
                resource.state, resource.state_line = state, effective_line
            def fail(code):
                raise Failure(code, resource, line, node.col_offset)
            if resource.kind == 'stream' and method in {'close', 'read', 'getvalue', 'write', 'flush'}:
                if method == 'write':
                    if len(node.args) != 1:
                        raise Unsupported()
                    content = value(node.args[0], line)
                    if type(content) is not str or len(content) + len(resource.text) > 128:
                        raise Unsupported()
                    if resource.state == 'closed':
                        fail('STREAM_CLOSED')
                    resource.text += content
                    return len(content)
                if node.args:
                    raise Unsupported()
                if method == 'close':
                    transition('closed')
                elif resource.state == 'closed':
                    fail('STREAM_CLOSED')
                elif method == 'getvalue':
                    return resource.text
                elif method == 'read':
                    return ''  # No supported operation moves the cursor backward.
            elif resource.kind == 'binary_stream' and method == 'close' and not node.args:
                transition('closed')
            elif resource.kind == 'buffered_writer':
                backing = resource.backing
                if method == 'write' and len(node.args) == 1 and isinstance(node.args[0], ast.Constant):
                    data = node.args[0].value
                    if (type(data) is not bytes or not data or resource.state != 'open' or backing.state != 'open'
                            or resource.pending_bytes + len(data) > 4096):
                        raise Unsupported()
                    resource.pending_bytes += len(data)
                    resource.write_line = effective_line
                    return len(data)
                if method not in {'flush', 'close'} or node.args:
                    raise Unsupported()
                if backing.state == 'closed':
                    # BufferedWriter.close() returns immediately when its backing stream is already closed.
                    if method == 'close':
                        return None
                    if resource.state == 'open' and resource.pending_bytes:
                        fail('DEPENDENT_STREAM_FINALIZATION_ORDER')
                    raise Unsupported()
                resource.pending_bytes = 0
                resource.write_line = None
                if method == 'close':
                    transition('closed')
                    backing.state, backing.state_line = 'closed', effective_line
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
                    # A returned cursor is distinct from the connection; its
                    # operations and truth tests are outside this model.
                    return object()
                else:
                    raise Unsupported()
            else:
                raise Unsupported()
            return None

        def suite(body):
            nonlocal steps
            for stmt in body:
                steps += 1
                if steps > MAX_STEPS:
                    if on_stage is not None:
                        on_stage("BUDGET_EXHAUSTED")
                    raise Unsupported()
                if active:
                    object_sites.add(stmt.lineno)
                else:
                    trace.append(stmt.lineno)
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                    assigned = value(stmt.value, stmt.lineno)
                    target = stmt.targets[0]
                    if isinstance(target, ast.Name):
                        env[target.id] = assigned
                    elif isinstance(target, ast.Attribute) and not target.attr.startswith('__'):
                        receiver = value(target.value, stmt.lineno)
                        if not isinstance(receiver, Instance):
                            raise Unsupported()
                        receiver.attributes[target.attr] = assigned
                    else:
                        raise Unsupported()
                elif isinstance(stmt, ast.Expr):
                    value(stmt.value, stmt.lineno)
                elif isinstance(stmt, ast.If):
                    test = value(stmt.test, stmt.lineno)
                    if type(test) not in (int, bool):
                        raise Unsupported()
                    controls.add(active[0] if active else stmt.lineno)
                    returned = suite(stmt.body if test else stmt.orelse)
                    if returned is not None:
                        return returned
                elif isinstance(stmt, ast.With) and len(stmt.items) == 1:
                    item = stmt.items[0]
                    resource = value(item.context_expr, stmt.lineno)
                    if not isinstance(resource, Resource) or resource.kind != 'stream' or resource.state != 'open' or not isinstance(item.optional_vars, ast.Name):
                        raise Unsupported()
                    env[item.optional_vars.id] = resource
                    try:
                        returned = suite(stmt.body)
                    except Failure:
                        resource.state, resource.state_line = 'closed', active[0] if active else stmt.lineno
                        raise
                    resource.state, resource.state_line = 'closed', active[0] if active else stmt.lineno
                    if returned is not None:
                        return returned
                elif isinstance(stmt, ast.Try) and stmt.finalbody and not stmt.handlers and not stmt.orelse:
                    try:
                        returned = suite(stmt.body)
                    except Failure:
                        cleanup = suite(stmt.finalbody)
                        if cleanup is not None:
                            return cleanup
                        raise
                    cleanup = suite(stmt.finalbody)
                    if cleanup is not None or returned is not None:
                        return cleanup if cleanup is not None else returned
                elif isinstance(stmt, ast.Return):
                    return Returned(value(stmt.value, stmt.lineno) if stmt.value is not None else None)
                elif not isinstance(stmt, ast.Pass):
                    raise Unsupported()
            return None

        try:
            if on_stage is not None:
                on_stage("SEMANTICALLY_MODELED")
                on_stage("PATH_EXPLORED")
            suite(fn.body)
            if on_stage is not None:
                on_stage("PATH_COMPLETED")
        except Failure as failure:
            if failure.line == anchor and trace[-1] == anchor:
                if on_stage is not None:
                    on_stage("WITNESS_GENERATED")
                    on_stage("WITNESS_REPLAYED")
                r = failure.resource
                object_evidence = {"object_sites": sorted(object_sites)} if object_sites else {}
                if failure.code == 'DEPENDENT_STREAM_FINALIZATION_ORDER':
                    backing = r.backing
                    return {'code': failure.code, 'line': anchor, 'column': failure.column, 'inputs': list(inputs),
                            'trace': trace, 'origin_line': r.origin, 'state_line': backing.state_line,
                            'backing_origin_line': backing.origin, 'write_line': r.write_line,
                            'dependency_lines': sorted((controls | {r.origin, backing.origin, r.write_line, backing.state_line}) - {anchor}),
                            **object_evidence}
                return {'code': failure.code, 'line': anchor, 'column': failure.column, 'inputs': list(inputs), 'trace': trace,
                        'origin_line': r.origin, 'state_line': r.state_line,
                        'dependency_lines': sorted((controls | {r.origin, r.state_line}) - {anchor}), **object_evidence}
        except (Unsupported, RecursionError, ArithmeticError):
            if on_stage is not None:
                on_stage("PATH_BLOCKED")
        return None

    for inputs in product((0, 1), repeat=len(names)):
        witness = replay(inputs)
        if witness is not None:
            return witness
    return None


def valid_protocol_witness(witness, anchor, line_count):
    fields = {'code', 'line', 'column', 'inputs', 'trace', 'origin_line', 'state_line', 'dependency_lines'}
    if not isinstance(witness, dict):
        return False
    dependent = witness.get('code') == 'DEPENDENT_STREAM_FINALIZATION_ORDER'
    required = fields | ({'backing_origin_line', 'write_line'} if dependent else set())
    if not required <= set(witness) <= required | {'object_sites'}:
        return False
    sites = witness.get('object_sites', [])
    if 'object_sites' in witness and (not isinstance(sites, list) or not 1 <= len(sites) <= 2 * MAX_STEPS
                                     or any(type(line) is not int or not 1 <= line <= line_count for line in sites)
                                     or sites != sorted(set(sites))):
        return False
    code, trace, inputs, deps = (witness[k] for k in ('code', 'trace', 'inputs', 'dependency_lines'))
    origin, state = witness['origin_line'], witness['state_line']
    valid = (isinstance(code, str) and code in CODES and type(witness['line']) is int and witness['line'] == anchor
            and type(witness['column']) is int and 0 <= witness['column'] <= 65536
            and isinstance(trace, list) and 1 <= len(trace) <= MAX_STEPS and trace[-1] == anchor
            and all(type(n) is int and 1 <= n <= line_count for n in trace) and trace == sorted(set(trace))
            and type(origin) is int and type(state) is int and origin in trace and state in trace and origin <= state < anchor
            and isinstance(inputs, list) and len(inputs) <= 2 and all(type(n) is int and n in (0, 1) for n in inputs)
            and isinstance(deps, list) and all(type(n) is int and n in trace[:-1] for n in deps)
            and deps == sorted(set(deps)) and {origin, state}.issubset(deps))
    if not valid or not dependent:
        return valid
    backing, written = witness['backing_origin_line'], witness['write_line']
    return (type(backing) is int and type(written) is int
            and backing <= origin < written < state < anchor and {backing, written}.issubset(deps))
