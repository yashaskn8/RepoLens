"""Finite two-worker lock scheduling, for a closed Python source subset.

No target code or thread is executed. A deadlock witness is conditional on
standard threading bindings and invocation of the recorded launcher.
"""
import ast
from collections import deque

MAX_ACTIONS = 8
MAX_STATES = 256
CODE = 'TWO_WORKER_LOCK_CYCLE'


def transition(workers, state, worker):
    p, q, a, b = state
    positions, owners = [p, q], [a, b]
    if positions[worker] >= len(workers[worker]):
        return None
    action = workers[worker][positions[worker]]
    lock = action['lock']
    if action['op'] == 'acquire':
        if owners[lock] != -1:
            return None
        owners[lock] = worker
    else:
        if owners[lock] != worker:
            return None
        owners[lock] = -1
    positions[worker] += 1
    return (*positions, *owners)


def blocked(workers, state):
    result = []
    for worker in (0, 1):
        position = state[worker]
        if position >= len(workers[worker]):
            return None
        action = workers[worker][position]
        if action['op'] != 'acquire' or state[2 + action['lock']] != 1-worker:
            return None
        result.append(action['line'])
    return result


def valid_actions(workers, line_count):
    if not isinstance(workers, list) or len(workers) != 2:
        return False
    seen = set()
    for actions in workers:
        if not isinstance(actions, list) or not 2 <= len(actions) <= MAX_ACTIONS:
            return False
        held = set()
        previous = 0
        for action in actions:
            if (not isinstance(action, dict) or set(action) != {'op', 'lock', 'line'}
                    or action['op'] not in ('acquire', 'release') or type(action['lock']) is not int
                    or action['lock'] not in (0, 1) or type(action['line']) is not int
                    or not previous < action['line'] <= line_count or action['line'] in seen):
                return False
            lock = action['lock']
            if action['op'] == 'acquire':
                if lock in held:
                    return False
                held.add(lock)
            else:
                if lock not in held:
                    return False
                held.remove(lock)
            previous = action['line']
            seen.add(previous)
        if held:
            return False
    return True


def search(workers, anchor):
    initial = (0, 0, -1, -1)
    queue = deque([(initial, ())])
    seen = {initial}
    while queue:
        state, schedule = queue.popleft()
        waiting = blocked(workers, state)
        if waiting is not None and anchor in waiting:
            return list(schedule), waiting
        for worker in (0, 1):
            next_state = transition(workers, state, worker)
            if next_state is None or next_state in seen:
                continue
            if len(seen) >= MAX_STATES:
                return None
            seen.add(next_state)
            queue.append((next_state, (*schedule, worker)))
    return None


def find_concurrency_witness(source, anchor):
    if not isinstance(source, str) or len(source) > 65536 or type(anchor) is not int or anchor < 1:
        return None
    try:
        tree = ast.parse(source)
        if sum(1 for _ in ast.walk(tree)) > 3000:
            return None
        imports, functions = [], {}
        for stmt in tree.body:
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                continue
            if isinstance(stmt, ast.Import) and len(stmt.names) == 1 and stmt.names[0].name == 'threading':
                imports.append(stmt.names[0].asname or 'threading')
            elif isinstance(stmt, ast.FunctionDef):
                args = stmt.args
                if (stmt.name in functions or stmt.decorator_list or stmt.returns is not None
                        or getattr(stmt, 'type_params', []) or args.defaults or args.kw_defaults or args.kwonlyargs
                        or args.vararg or args.kwarg or any(p.annotation is not None for p in (*args.posonlyargs, *args.args))
                        or len({s.lineno for s in stmt.body}) != len(stmt.body)):
                    return None
                functions[stmt.name] = stmt
            else:
                return None
        if len(imports) != 1 or len(functions) != 3 or imports[0] in functions:
            return None
        module = imports[0]
        launchers = [f for f in functions.values() if not f.args.posonlyargs and not f.args.args]
        if len(launchers) != 1:
            return None
        launcher = launchers[0]
        body = launcher.body
        if len(body) != 8:
            return None

        def call(node, owner, method):
            return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name) and node.func.value.id == owner
                    and node.func.attr == method and node.lineno == node.func.lineno)

        def assignment(stmt, method):
            if (not isinstance(stmt, ast.Assign) or len(stmt.targets) != 1 or not isinstance(stmt.targets[0], ast.Name)
                    or not call(stmt.value, module, method) or stmt.value.lineno != stmt.lineno):
                raise ValueError()
            return stmt.targets[0].id, stmt.value

        locks = []
        for stmt in body[:2]:
            name, node = assignment(stmt, 'Lock')
            if node.args or node.keywords:
                return None
            locks.append(name)
        threads, workers = [], []
        targets = set()
        for stmt in body[2:4]:
            name, node = assignment(stmt, 'Thread')
            if node.args or len(node.keywords) != 2 or {k.arg for k in node.keywords} != {'target', 'args'}:
                return None
            kw = {k.arg: k.value for k in node.keywords}
            target, values = kw['target'], kw['args']
            if (not isinstance(target, ast.Name) or target.id not in functions or target.id == launcher.name
                    or target.id in targets or not isinstance(values, ast.Tuple) or len(values.elts) != 2
                    or any(not isinstance(v, ast.Name) for v in values.elts)
                    or {v.id for v in values.elts} != set(locks)):
                return None
            targets.add(target.id)
            threads.append(name)
            fn = functions[target.id]
            parameters = [a.arg for a in (*fn.args.posonlyargs, *fn.args.args)]
            if len(parameters) != 2 or len(set(parameters)) != 2 or len(fn.body) > MAX_ACTIONS:
                return None
            binding = dict(zip(parameters, (locks.index(v.id) for v in values.elts)))
            actions = []
            for instruction in fn.body:
                if not isinstance(instruction, ast.Expr) or not isinstance(instruction.value, ast.Call):
                    return None
                op = instruction.value
                if (not isinstance(op.func, ast.Attribute) or not isinstance(op.func.value, ast.Name)
                        or op.func.value.id not in binding or op.func.attr not in ('acquire', 'release')
                        or op.args or op.keywords or op.lineno != instruction.lineno):
                    return None
                actions.append(dict(op=op.func.attr, lock=binding[op.func.value.id], line=instruction.lineno))
            workers.append(actions)
        if len(set(locks + threads)) != 4 or set(locks + threads) & ({module} | functions.keys()):
            return None
        for index, method in ((4, 'start'), (6, 'join')):
            called = []
            for stmt in body[index:index+2]:
                if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Call):
                    return None
                node = stmt.value
                owner = node.func.value.id if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) else None
                if owner not in threads or not call(node, owner, method) or node.args or node.keywords or node.lineno != stmt.lineno:
                    return None
                called.append(owner)
            if set(called) != set(threads):
                return None
        if not valid_actions(workers, len(source.splitlines())):
            return None
        result = search(workers, anchor)
        if result is None:
            return None
        schedule, waiting = result
        return {'code': CODE, 'line': anchor, 'launcher_lines': [s.lineno for s in body],
                'workers': workers, 'schedule': schedule, 'blocked_lines': waiting}
    except (SyntaxError, ValueError, TypeError, RecursionError, IndexError):
        return None


def valid_concurrency_witness(witness, anchor, line_count):
    if not isinstance(witness, dict) or set(witness) != {'code', 'line', 'launcher_lines', 'workers', 'schedule', 'blocked_lines'}:
        return False
    workers, schedule, launch, waiting = (witness[k] for k in ('workers', 'schedule', 'launcher_lines', 'blocked_lines'))
    if (witness['code'] != CODE or type(witness['line']) is not int or witness['line'] != anchor
            or not valid_actions(workers, line_count) or not isinstance(launch, list) or len(launch) != 8
            or any(type(n) is not int or not 1 <= n <= line_count for n in launch) or launch != sorted(set(launch))
            or set(launch) & {a['line'] for w in workers for a in w}
            or not isinstance(schedule, list) or not 1 <= len(schedule) <= 2*MAX_ACTIONS
            or any(type(n) is not int or n not in (0, 1) for n in schedule)
            or not isinstance(waiting, list) or len(waiting) != 2 or any(type(n) is not int for n in waiting)):
        return False
    state = (0, 0, -1, -1)
    for worker in schedule:
        state = transition(workers, state, worker)
        if state is None:
            return False
    return blocked(workers, state) == waiting and anchor in waiting
