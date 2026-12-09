"""Bounded primitive-value path interpretation; never executes target code."""
import ast
import operator
import math
from itertools import chain, product

from app.agent_runtime.deepresolve_affine import candidates
from app.agent_runtime.deepresolve_interval import candidates as interval_candidates
from app.agent_runtime.deepresolve_smt import candidates as smt_candidates

MAX_VALUE = 1_000_000
MAX_STEPS = 192
MAX_SAMPLES = 128
MAX_LOOP_ITERATIONS = 16
CODES = {"ZERO_DIVISOR", "INDEX_OUT_OF_RANGE", "NONE_ARITHMETIC", "MISSING_MAPPING_KEY", "UNBOUND_LOCAL", "NONE_SUBSCRIPT", "ASSERTION_FAILED"}
# Fixed exception hierarchy for the primitive operations modeled below.
FAULT_TYPES = {
    "ZERO_DIVISOR": {"ZeroDivisionError", "ArithmeticError"},
    "INDEX_OUT_OF_RANGE": {"IndexError", "LookupError"},
    "NONE_ARITHMETIC": {"TypeError"},
    "MISSING_MAPPING_KEY": {"KeyError", "LookupError"},
    "UNBOUND_LOCAL": {"UnboundLocalError", "NameError"},
    "NONE_SUBSCRIPT": {"TypeError"},
    "ASSERTION_FAILED": {"AssertionError"},
}
HANDLER_TYPES = {"Exception", "BaseException"} | set().union(*FAULT_TYPES.values())
OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
       ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod}
COMPARE = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt,
           ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge}


class Unsupported(ValueError):
    pass


class Fault(Exception):
    def __init__(self, code, node, deps):
        self.code, self.line, self.column, self.deps = code, node.lineno, node.col_offset, deps
        self.trace_index = None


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
        allowed = (ast.FunctionDef, ast.arguments, ast.arg, ast.Assign, ast.AugAssign, ast.Return, ast.If, ast.Assert, ast.While, ast.For,
                   ast.Break, ast.Continue, ast.Pass, ast.Call, ast.Try, ast.ExceptHandler,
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
            elif isinstance(stmt, ast.AugAssign):
                if not isinstance(stmt.target, ast.Name) or type(stmt.op) not in (*OPS, ast.Div):
                    return None
                local_names.add(stmt.target.id)
        loop_headers = {stmt.lineno for stmt in statements if isinstance(stmt, (ast.While, ast.For))}
        range_calls = set()
        for stmt in statements:
            if isinstance(stmt, ast.For):
                if not isinstance(stmt.target, ast.Name):
                    return None
                local_names.add(stmt.target.id)
                if isinstance(stmt.iter, ast.Call):
                    if (not isinstance(stmt.iter.func, ast.Name) or stmt.iter.func.id != "range"
                            or stmt.iter.keywords or not 1 <= len(stmt.iter.args) <= 3):
                        return None
                    range_calls.add(id(stmt.iter))
        if (any(isinstance(node, ast.Call) and id(node) not in range_calls for node in ast.walk(fn))
                or (range_calls and ("range" in local_names or any(f.name == "range" for f in functions)))):
            return None
        handlers = {}
        for stmt in statements:
            if not isinstance(stmt, ast.Try):
                continue
            if not stmt.finalbody and not stmt.handlers:
                return None
            for index, handler in enumerate(stmt.handlers):
                if handler.name is not None:
                    return None
                if handler.type is None:
                    if index != len(stmt.handlers) - 1:
                        return None
                    names_to_catch = {"BaseException"}
                else:
                    nodes = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
                    if not nodes or any(not isinstance(n, ast.Name) or n.id not in HANDLER_TYPES for n in nodes):
                        return None
                    names_to_catch = {n.id for n in nodes}
                    if names_to_catch & (local_names | {f.name for f in functions}):
                        return None
                handlers[id(handler)] = names_to_catch
        recorded_lines = [n.lineno for n in ast.walk(fn) if isinstance(n, (ast.stmt, ast.ExceptHandler))]
        if len(set(recorded_lines)) != len(recorded_lines):
            return None
        # Parse-only ASTs can include invalid break/continue statements. Reject
        # them before interpreting any path, including unreachable branches.
        def valid_suite(body, in_loop=False):
            for stmt in body:
                if isinstance(stmt, (ast.Break, ast.Continue)) and not in_loop:
                    return False
                if isinstance(stmt, (ast.For, ast.While)):
                    if not valid_suite(stmt.body, True) or not valid_suite(stmt.orelse, in_loop):
                        return False
                elif isinstance(stmt, ast.Try):
                    if not all(valid_suite(body, in_loop) for body in (stmt.body, stmt.orelse, stmt.finalbody, *(h.body for h in stmt.handlers))):
                        return False
                elif isinstance(stmt, ast.If) and not (valid_suite(stmt.body, in_loop) and valid_suite(stmt.orelse, in_loop)):
                    return False
            return True
        if not valid_suite(fn.body):
            return None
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
    # Start the optional native solver only if existing candidates did not
    # reproduce the anchor. Preserve their existing deterministic order.
    def additional():
        yield from ((values, True) for values in smt_candidates(fn, names, anchor, MAX_VALUE))

    seen = set()
    for values, from_smt in chain(((values, False) for values in dict.fromkeys((*guided, *nonlinear, *sampled))), additional()):
        if values in seen:
            continue
        seen.add(values)
        env = {n: (v, frozenset()) for n, v in zip(names, values)}
        steps, trace = 0, []
        conditions = set()
        handled_faults = []
        finalizer_entries = []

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

        def iterate(node):
            if isinstance(node, ast.Call):
                tick()
                args = [value(arg) for arg in node.args]
                if any(type(v) is not int for v, _ in args):
                    raise Unsupported()
                try:
                    return range(*(v for v, _ in args)), frozenset().union(*(d for _, d in args))
                except ValueError:
                    raise Unsupported() from None
            values, deps = value(node)
            if type(values) is not tuple:
                raise Unsupported()
            return values, deps

        def suite(body, control=frozenset()):
            for stmt in body:
                tick()
                trace.append(stmt.lineno)
                if isinstance(stmt, ast.If):
                    test, deps = value(stmt.test)
                    conditions.update(deps | {stmt.lineno})
                    signal = suite(stmt.body if test else stmt.orelse, control | deps | {stmt.lineno})
                    if signal is not None:
                        return signal
                elif isinstance(stmt, ast.Try):
                    signal = None
                    pending_fault = None
                    try:
                        try:
                            signal = suite(stmt.body, control | {stmt.lineno})
                        except Fault as fault:
                            types = FAULT_TYPES[fault.code] | {"Exception", "BaseException"}
                            handler = next((h for h in stmt.handlers if handlers[id(h)] & types), None)
                            if handler is None:
                                raise
                            index = fault.trace_index if fault.trace_index is not None else len(trace) - 1
                            if index < 0 or trace[index] != fault.line:
                                raise Unsupported()
                            tick()
                            record = {"code": fault.code, "line": fault.line, "handler_line": handler.lineno}
                            if index != len(trace) - 1:
                                record.update(fault_index=index, handler_index=len(trace))
                            trace.append(handler.lineno)
                            handled_faults.append(record)
                            caught = fault.deps | {stmt.lineno, fault.line, handler.lineno}
                            conditions.update(caught)
                            signal = suite(handler.body, control | caught)
                        else:
                            if signal is None:
                                signal = suite(stmt.orelse, control | {stmt.lineno})
                    except Fault as fault:
                        if not stmt.finalbody:
                            raise
                        if fault.trace_index is None:
                            if not trace or trace[-1] != fault.line:
                                raise Unsupported()
                            fault.trace_index = len(trace) - 1
                        pending_fault = fault
                    # An analysis limitation is not a Python exception. Never
                    # run a finalizer to hide an Unsupported or budget failure.
                    if stmt.finalbody:
                        finalizer_entries.append(len(trace))
                        cleanup_control = control | {stmt.lineno}
                        if pending_fault is not None:
                            cleanup_control |= pending_fault.deps | {pending_fault.line}
                            conditions.update(cleanup_control)
                        cleanup_signal = suite(stmt.finalbody, cleanup_control)
                        if cleanup_signal is not None:
                            signal = cleanup_signal
                            pending_fault = None
                        if pending_fault is not None:
                            raise pending_fault
                    if signal is not None:
                        return signal
                elif isinstance(stmt, (ast.While, ast.For)):
                    header = stmt.lineno
                    if isinstance(stmt, ast.For):
                        items, deps = iterate(stmt.iter)
                        iterator = iter(items)
                    iterations = 0
                    broken = False
                    while True:
                        if iterations:
                            tick()
                            trace.append(header)
                        if isinstance(stmt, ast.While):
                            test, deps = value(stmt.test)
                            conditions.update(deps | {header})
                            if not test:
                                break
                        else:
                            conditions.update(deps | {header})
                            try:
                                item = next(iterator)
                            except StopIteration:
                                break
                        if iterations >= MAX_LOOP_ITERATIONS:
                            raise Unsupported()
                        iterations += 1
                        loop_control = control | deps | {header}
                        if isinstance(stmt, ast.For):
                            if type(item) not in (int, bool, type(None)) or (type(item) is int and abs(item) > MAX_VALUE):
                                raise Unsupported()
                            env[stmt.target.id] = (item, loop_control)
                        signal = suite(stmt.body, loop_control)
                        if signal == "return":
                            return signal
                        if signal == "break":
                            broken = True
                            break
                        # A continue advances the nearest enclosing loop.
                    if not broken:
                        signal = suite(stmt.orelse, control | deps | {header})
                        if signal is not None:
                            return signal
                elif isinstance(stmt, (ast.Break, ast.Continue)):
                    conditions.update(control | {stmt.lineno})
                    return "break" if isinstance(stmt, ast.Break) else "continue"
                elif isinstance(stmt, ast.Pass):
                    pass
                elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    v, deps = value(stmt.value)
                    env[stmt.targets[0].id] = (v, deps | control | {stmt.lineno})
                elif isinstance(stmt, ast.AugAssign):
                    previous, _ = value(stmt.target)
                    if type(previous) not in (int, float, type(None)):
                        raise Unsupported()
                    # Only primitive numeric in-place operations are modeled.
                    expr = ast.copy_location(ast.BinOp(left=stmt.target, op=stmt.op, right=stmt.value), stmt)
                    v, deps = value(expr)
                    env[stmt.target.id] = (v, deps | control | {stmt.lineno})
                elif isinstance(stmt, ast.Assert):
                    test, deps = value(stmt.test)
                    if not test:
                        raise Fault("ASSERTION_FAILED", stmt, deps)
                    conditions.update(deps | {stmt.lineno})
                elif isinstance(stmt, ast.Return):
                    if stmt.value is not None:
                        value(stmt.value)
                    return "return"
                else:
                    raise Unsupported()
            return None

        try:
            suite(fn.body)
        except Fault as fault:
            index = fault.trace_index if fault.trace_index is not None else len(trace) - 1
            if fault.line == anchor and index >= 0 and trace[index] == anchor:
                witness = {'code': fault.code, 'line': anchor, 'column': fault.column,
                           'inputs': list(values), 'trace': trace, 'dependency_lines': sorted((fault.deps | conditions) - {anchor})}
                headers = sorted(loop_headers.intersection(trace))
                if headers:
                    witness['loop_headers'] = headers
                if handled_faults:
                    witness['handled_faults'] = handled_faults
                if finalizer_entries:
                    witness['finalizer_entries'] = finalizer_entries
                if index != len(trace) - 1:
                    witness['fault_index'] = index
                if from_smt:
                    witness['candidate_solver'] = 'Z3_NATIVE'
                return witness
        except (Unsupported, RecursionError, ArithmeticError):
            continue
    return None


def valid_witness(witness, anchor, line_count):
    fields = {'code', 'line', 'column', 'inputs', 'trace', 'dependency_lines'}
    if not isinstance(witness, dict) or not fields <= set(witness) <= fields | {'loop_headers', 'handled_faults', 'finalizer_entries', 'fault_index', 'candidate_solver'}:
        return False
    code, line, column, inputs, trace, deps = (witness[k] for k in ('code', 'line', 'column', 'inputs', 'trace', 'dependency_lines'))
    basic = (isinstance(code, str) and code in CODES and type(line) is int and line == anchor
            and type(column) is int and 0 <= column <= 65536 and isinstance(inputs, list)
            and len(inputs) <= 2 and all(type(v) is int and abs(v) <= MAX_VALUE for v in inputs)
            and isinstance(trace, list) and 1 <= len(trace) <= MAX_STEPS
            and all(type(n) is int and 1 <= n <= line_count for n in trace)
            and isinstance(deps, list) and len(deps) <= MAX_STEPS
            and all(type(n) is int and n in trace and n != anchor for n in deps) and deps == sorted(set(deps)))
    if not basic or ('candidate_solver' in witness and witness['candidate_solver'] != 'Z3_NATIVE'):
        return False
    entries = witness.get('finalizer_entries', [])
    if ('finalizer_entries' in witness and (not isinstance(entries, list) or not entries
            or len(entries) > MAX_STEPS or any(type(i) is not int or not 1 <= i < len(trace) for i in entries)
            or entries != sorted(set(entries)))):
        return False
    fault_index = witness.get('fault_index', len(trace) - 1)
    if (type(fault_index) is not int or not 0 <= fault_index < len(trace) or trace[fault_index] != anchor
            or ('fault_index' in witness and (fault_index == len(trace) - 1 or not any(i > fault_index for i in entries)))):
        return False
    if 'handled_faults' in witness:
        records = witness['handled_faults']
        if not isinstance(records, list) or not 1 <= len(records) <= MAX_STEPS:
            return False
        cursor = 0
        for record in records:
            fields = {'code', 'line', 'handler_line'}
            if (not isinstance(record, dict) or set(record) not in (fields, fields | {'fault_index', 'handler_index'})
                    or not isinstance(record['code'], str) or record['code'] not in CODES
                    or type(record['line']) is not int or type(record['handler_line']) is not int
                    or not 1 <= record['line'] < record['handler_line'] <= line_count):
                return False
            if 'fault_index' in record:
                i, j = record['fault_index'], record['handler_index']
                if (type(i) is not int or type(j) is not int or not 0 <= i < j-1 < len(trace)-1
                        or j < cursor or trace[i] != record['line'] or trace[j] != record['handler_line']
                        or not any(i < k < j for k in entries)):
                    return False
                cursor = j + 1
            else:
                match = next((i for i in range(cursor, len(trace)-1)
                              if (trace[i], trace[i+1]) == (record['line'], record['handler_line'])), None)
                if match is None:
                    return False
                cursor = match + 2
    if 'loop_headers' not in witness:
        return len(set(trace)) == len(trace) and trace == sorted(trace)
    headers = witness['loop_headers']
    if (not isinstance(headers, list) or not 1 <= len(headers) <= MAX_STEPS
            or any(type(n) is not int or n not in trace for n in headers)
            or headers != sorted(set(headers))):
        return False
    # Repeated/backward transitions must be recorded loop-header revisits.
    # The source digest and trusted scan-time interpreter establish semantics;
    # this read-time check validates only the certificate shape.
    seen = set()
    for i, line in enumerate(trace):
        if i and line <= trace[i-1] and (line not in headers or line not in seen):
            return False
        seen.add(line)
    return True
