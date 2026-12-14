"""Bounded primitive-value path interpretation; never executes target code."""
import ast
import math
import operator
from itertools import chain, islice, product

from app.agent_runtime.deepresolve_affine import candidates
from app.agent_runtime.deepresolve_function_scope import (
    MAX_MODULE_NODES,
    MAX_PARAMETERS,
    ScopeUnavailable,
    closed_functions,
    literal_integer,
    select_function,
)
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
STRING_TRANSFORMS = {"strip": str.strip, "lstrip": str.lstrip, "rstrip": str.rstrip}


def is_string_transform(node):
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr in STRING_TRANSFORMS and not node.args and not node.keywords)


class Unsupported(ValueError):
    pass


class Fault(Exception):
    def __init__(self, code, node, deps, operands=None):
        self.code, self.line, self.column, self.deps = code, node.lineno, node.col_offset, deps
        self.operands = operands
        self.trace_index = None


def find_witness(source, anchor, *, on_engine=None, on_unsupported=None, scoped_tree=None, on_stage=None,
                 documented_inputs=(), exact_inputs=None, entry_anchor=None, on_execution=None):
    """Find one conditional failure at the exact anchor, not a runtime diagnosis."""
    scoped = scoped_tree is not None
    stages = set()
    lexical_locals = set()

    def mark(stage):
        if on_stage is not None and stage not in stages:
            stages.add(stage)
            on_stage(stage)

    if not isinstance(source, str) or len(source) > (192 * 1024 if scoped else 65536) or type(anchor) is not int or anchor < 1:
        return None
    try:
        tree = scoped_tree if scoped else ast.parse(source)
        max_nodes = MAX_MODULE_NODES if scoped else 3000
        if next(islice(ast.walk(tree), max_nodes, None), None) is not None:
            mark("BUDGET_EXHAUSTED")
            return None
        functions = closed_functions(tree)
        if not scoped and not functions:
            raise ScopeUnavailable("PYTHON_PATH_MODULE_SHAPE_UNSUPPORTED")
        fn, lexical_locals = select_function(tree, entry_anchor or anchor, HANDLER_TYPES | {"range", "len"}, mark,
                                              allow_calls=bool(functions))
        # A free-standing positional witness cannot express a keyword-only
        # call. The documented entry has an independently checked binding.
        if fn.args.kwonlyargs and exact_inputs is None:
            raise ScopeUnavailable("PYTHON_PATH_FUNCTION_ENTRY_UNSUPPORTED")
        names = [p.arg for p in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs)]
        if len(set(names)) != len(names) or "__debug__" in names:
            return None
        # Global and lexical hazards have been resolved above. Walk only the
        # demanded prefix, and interpret expression support on the taken path.
        nodes = list(ast.walk(fn))
        annotations = {part for node in nodes if isinstance(node, ast.AnnAssign) for part in ast.walk(node.annotation)}
        nodes = [node for node in nodes if node not in annotations]
        if any(isinstance(n, (ast.NamedExpr, ast.TryStar, ast.Delete, ast.Import, ast.ImportFrom))
               for n in nodes):
            return None
        statements = [n for n in nodes if isinstance(n, ast.stmt)]
        if len({n.lineno for n in statements}) != len(statements):
            return None
        local_names = set(names) | lexical_locals
        for stmt in statements:
            if isinstance(stmt, ast.Assign):
                if len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Subscript):
                    continue
                if len(stmt.targets) != 1 or not isinstance(stmt.targets[0], ast.Name):
                    return None
                local_names.add(stmt.targets[0].id)
            elif isinstance(stmt, ast.AnnAssign):
                if not isinstance(stmt.target, ast.Name) or stmt.value is None:
                    return None
                local_names.add(stmt.target.id)
            elif isinstance(stmt, ast.AugAssign):
                if not isinstance(stmt.target, (ast.Name, ast.Subscript)) or type(stmt.op) not in (*OPS, ast.Div):
                    return None
                if isinstance(stmt.target, ast.Name):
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
        def primitive_len(node):
            return (isinstance(node.func, ast.Name) and node.func.id == "len"
                    and node.func.id not in local_names and len(node.args) == 1 and not node.keywords)

        if range_calls and ("range" in local_names or "range" in functions):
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
                    if names_to_catch & (local_names | set(functions)):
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
        if not valid_suite(functions.get(fn.name, fn).body):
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
        # Keep the original two-dimensional exploration bound. Other arguments
        # are concrete (documented, defaulted, or fixed for this sample).
        live = {n.id for n in nodes if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
        axes = [i for i, name in enumerate(names) if name in live][:2]
        seed = [0] * len(names)
        if fn.name in functions:
            entry = functions[fn.name].args
            positional = [*entry.posonlyargs, *entry.args]
            defaults = [None] * (len(positional)-len(entry.defaults)) + entry.defaults + entry.kw_defaults
            for i, default in enumerate(defaults):
                if default is None:
                    continue
                number = literal_integer(default)
                if number is None or abs(number) > MAX_VALUE:
                    return None
                seed[i] = number
        assignments = sorted(product(range(len(samples)), repeat=len(axes)),
                             key=lambda row: (max(row, default=0), sum(row), row))[:MAX_SAMPLES]
    except ScopeUnavailable as exc:
        if on_unsupported is not None:
            on_unsupported(str(exc))
        return None
    except (SyntaxError, ValueError, RecursionError):
        return None

    mark("SEMANTICALLY_MODELED")
    try:
        guided = candidates(fn, names, anchor, MAX_VALUE, functions) if len(names) <= 2 and exact_inputs is None else ()
        if on_engine is not None:
            on_engine("AFFINE_CANDIDATES", len(guided))
        nonlinear = interval_candidates(fn, names, anchor, MAX_VALUE) if len(names) <= 2 and exact_inputs is None else ()
        if on_engine is not None:
            on_engine("NONLINEAR_INTERVAL_CANDIDATES", len(nonlinear))
    except (RecursionError, ArithmeticError):
        guided, nonlinear = (), ()
    def sampled():
        for indices in assignments:
            values = seed.copy()
            for axis, index in zip(axes, indices, strict=True):
                values[axis] = samples[index]
            yield tuple(values)
    # Start the optional native solver only if existing candidates did not
    # reproduce the anchor. Preserve their existing deterministic order.
    def additional():
        if len(names) > 2:
            return
        native = smt_candidates(fn, names, anchor, MAX_VALUE) if on_engine is None else smt_candidates(
            fn, names, anchor, MAX_VALUE, on_engine=on_engine,
        )
        yield from ((values, True) for values in native)

    plans = {}

    def resolve_helper(name):
        if name not in functions:
            raise Unsupported()
        if name not in plans:
            original = functions[name]
            try:
                callee, lexical = select_function(tree, original.end_lineno, HANDLER_TYPES | {"range", "len"},
                                                   mark, allow_calls=True, definition=original)
            except ScopeUnavailable as exc:
                raise Unsupported() from exc
            # A handler needs its own dispatch table. Never guess which caller
            # receives an exception from a partially modeled handler.
            if any(isinstance(n, (ast.Try, ast.TryStar, ast.NamedExpr, ast.Import, ast.ImportFrom, ast.Delete))
                   for n in ast.walk(callee)) or not valid_suite(callee.body):
                raise Unsupported()
            plans[name] = callee, lexical
        return plans[name]

    def replay(values, from_smt):
        nonlocal local_names
        env = {n: (v, frozenset()) for n, v in zip(names, values)}
        returned = (None, frozenset())
        call_sites, execution, stores = [], [], []
        # Retain the actual container with its last writes so object IDs cannot
        # be reused after rebinding. A fresh heap belongs to each input path.
        writes = {}

        def read_deps(container, key):
            if type(container) is list:
                key %= len(container)
            return writes.get((id(container), key), (None, frozenset()))[1]
        steps, trace = 0, []
        conditions = set()
        handled_faults = []
        finalizer_entries = []

        def tick():
            nonlocal steps
            steps += 1
            if steps > MAX_STEPS:
                mark("BUDGET_EXHAUSTED")
                raise Unsupported()

        def invoke(node):
            nonlocal env, local_names, returned, trace, conditions
            if not isinstance(node.func, ast.Name) or node.func.id in local_names:
                raise Unsupported()
            if len(call_sites) >= 8:
                mark("BUDGET_EXHAUSTED")
                raise Unsupported()
            # Resolve the callee *before* evaluating arguments. Do not trust a
            # matching spelling if there is any shadowing or rebinding.
            callee, lexical = resolve_helper(node.func.id)
            args = functions[callee.name].args
            params = [a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)]
            positional = len(args.posonlyargs) + len(args.args)
            if len(node.args) > positional or len(set(params)) != len(params):
                raise Unsupported()
            actual = {name: value(arg) for name, arg in zip(params, node.args)}
            for kw in node.keywords:
                if kw.arg not in params[len(args.posonlyargs):] or kw.arg in actual:
                    raise Unsupported()
                actual[kw.arg] = value(kw.value)
            defaults = [None] * (positional - len(args.defaults)) + args.defaults + args.kw_defaults
            for name, default in zip(params, defaults, strict=True):
                if default is not None and name not in actual:
                    actual[name] = value(default)
            if len(actual) != len(params):
                raise Unsupported()
            if any(arg.annotation is not None and type(actual[arg.arg][0]) is not int
                   for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs)):
                raise Unsupported()
            prior = env, local_names, returned, trace, conditions
            call_sites.append(node.lineno)
            # Each call owns its locals. Arguments and results keep references
            # into the same per-path heap, including writes through aliases.
            env, local_names, returned, trace, conditions = actual, lexical, (None, frozenset()), [], set()
            try:
                signal = suite(callee.body)
                if signal not in (None, "return"):
                    raise Unsupported()
                result, deps = returned
                return result, (deps | conditions | {node.lineno}) & set(prior[3])
            finally:
                call_sites.pop()
                env, local_names, returned, trace, conditions = prior

        def binary(node, a, da, b, db):
            if scoped and type(a) is type(b) is str and isinstance(node.op, ast.Add) and len(a) + len(b) <= 128:
                return a + b, da | db
            if (a is None and type(b) in (int, type(None))) or (b is None and type(a) is int):
                raise Fault('NONE_ARITHMETIC', node, da | db)
            if type(a) in (int, float) and type(b) in (int, float):
                if isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)) and b == 0:
                    raise Fault('ZERO_DIVISOR', node, db, (a, b))
                if type(node.op) in OPS or isinstance(node.op, ast.Div):
                    out = operator.truediv(a, b) if isinstance(node.op, ast.Div) else OPS[type(node.op)](a, b)
                    if math.isfinite(out) and abs(out) <= MAX_VALUE:
                        return out, da | db
            raise Unsupported()

        def value(node):
            tick()
            if node.lineno == anchor and isinstance(node, (ast.Subscript, ast.BinOp)):
                mark("ANCHOR_REACHED")
            if isinstance(node, ast.Constant) and (node.value is None or type(node.value) is bool
                    or (type(node.value) is int and abs(node.value) <= MAX_VALUE)
                    or (scoped and type(node.value) is str and len(node.value) <= 128)):
                return node.value, frozenset()
            if isinstance(node, ast.Name):
                if node.id in env:
                    return env[node.id]
                if node.id in local_names:
                    raise Fault("UNBOUND_LOCAL", node, frozenset())
            if isinstance(node, (ast.Tuple, ast.List)) and len(node.elts) <= 32:
                items = [value(n) for n in node.elts]
                if any(type(v) not in (int, bool, type(None), list, tuple, dict) for v, _ in items):
                    raise Unsupported()
                build = list if isinstance(node, ast.List) else tuple
                return build(v for v, _ in items), frozenset().union(*(d for _, d in items))
            if isinstance(node, ast.Dict) and len(node.keys) <= 32 and all(k is not None for k in node.keys):
                items = {}
                deps = frozenset()
                for key, item in zip(node.keys, node.values):
                    k, dk = value(key)
                    v, dv = value(item)
                    if (type(k) is not int and not (scoped and type(k) is str)) or type(v) not in (int, bool, type(None), list, tuple, dict):
                        raise Unsupported()
                    items[k] = v
                    deps |= dk | dv
                return items, deps
            if isinstance(node, ast.IfExp):
                truth, deps = value(node.test)
                conditions.update(deps | {node.lineno})
                result, reached = value(node.body if truth else node.orelse)
                return result, deps | reached | {node.lineno}
            if isinstance(node, ast.Call) and primitive_len(node):
                collection, deps = value(node.args[0])
                if type(collection) in (list, tuple, dict, str):
                    return len(collection), deps
                raise Unsupported()
            if scoped and is_string_transform(node):
                receiver, deps = value(node.func.value)
                if type(receiver) is str:
                    return STRING_TRANSFORMS[node.func.attr](receiver), deps
            if isinstance(node, ast.Call):
                return invoke(node)
                raise Unsupported()
            if scoped and isinstance(node, ast.FormattedValue):
                item, deps = value(node.value)
                if node.format_spec is None and node.conversion in (-1, ord("s")) and type(item) in (int, bool, str, type(None)):
                    return str(item), deps
                raise Unsupported()
            if scoped and isinstance(node, ast.JoinedStr):
                items = [value(item) for item in node.values]
                if all(type(item) is str for item, _ in items) and sum(len(item) for item, _ in items) <= 128:
                    return "".join(item for item, _ in items), frozenset().union(*(deps for _, deps in items))
                raise Unsupported()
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
                if type(v) is int and isinstance(node.op, (ast.USub, ast.UAdd)):
                    return (-v if isinstance(node.op, ast.USub) else v), d
            if isinstance(node, ast.Compare) and len(node.ops) == 1:
                a, da = value(node.left)
                b, db = value(node.comparators[0])
                if isinstance(node.ops[0], (ast.Is, ast.IsNot)) and (a is None or b is None):
                    return (a is b) if isinstance(node.ops[0], ast.Is) else (a is not b), da | db
                if scoped and type(a) is type(b) is str and isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
                    return COMPARE[type(node.ops[0])](a, b), da | db
                if type(node.ops[0]) in COMPARE and (type(a) is type(b) is int or (isinstance(node.ops[0], (ast.Eq, ast.NotEq)) and type(a) in (int, bool, type(None)) and type(b) in (int, bool, type(None)))):
                    return COMPARE[type(node.ops[0])](a, b), da | db
                if scoped and isinstance(node.ops[0], (ast.In, ast.NotIn)) and type(b) in (list, tuple, dict) and type(a) in (int, str):
                    if type(b) is list:
                        for i in range(len(b)):
                            db |= read_deps(b, i)
                    return (a in b) == isinstance(node.ops[0], ast.In), da | db
            if isinstance(node, ast.BinOp):
                a, da = value(node.left)
                b, db = value(node.right)
                return binary(node, a, da, b, db)
            if isinstance(node, ast.Subscript):
                seq, ds = value(node.value)
                idx, di = value(node.slice)
                if seq is None:
                    raise Fault('NONE_SUBSCRIPT', node, ds)
                if type(seq) is dict and (type(idx) is int or (scoped and type(idx) is str)):
                    if idx not in seq:
                        raise Fault('MISSING_MAPPING_KEY', node, ds | di)
                    return seq[idx], ds | di | read_deps(seq, idx)
                if type(seq) in (list, tuple) and type(idx) is int:
                    if not -len(seq) <= idx < len(seq):
                        raise Fault('INDEX_OUT_OF_RANGE', node, ds | di)
                    return seq[idx], ds | di | read_deps(seq, idx)
            raise Unsupported()

        def iterate(node):
            if isinstance(node, ast.Call):
                tick()
                if (not isinstance(node.func, ast.Name) or node.func.id != "range" or node.keywords
                        or "range" in local_names or "range" in functions or not 1 <= len(node.args) <= 3):
                    raise Unsupported()
                args = [value(arg) for arg in node.args]
                if any(type(v) is not int for v, _ in args):
                    raise Unsupported()
                try:
                    return range(*(v for v, _ in args)), frozenset().union(*(d for _, d in args))
                except ValueError:
                    raise Unsupported() from None
            values, deps = value(node)
            if type(values) not in (list, tuple):
                raise Unsupported()
            return values, deps

        def suite(body, control=frozenset()):
            nonlocal returned
            for stmt in body:
                tick()
                trace.append(stmt.lineno)
                if on_execution is not None:
                    execution.append(stmt.lineno)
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
                                if type(items) is list:
                                    deps |= read_deps(items, iterations)
                            except StopIteration:
                                break
                        if iterations >= MAX_LOOP_ITERATIONS:
                            mark("BUDGET_EXHAUSTED")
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
                elif ((isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                       and isinstance(stmt.targets[0], ast.Subscript))
                      or isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Subscript)):
                    augmented = isinstance(stmt, ast.AugAssign)
                    target = stmt.target if augmented else stmt.targets[0]
                    # Ordinary assignment evaluates the RHS first. Augmented
                    # assignment must load the existing cell exactly once first.
                    if not augmented:
                        v, dv = value(stmt.value)
                    obj, do = value(target.value)
                    key, dk = value(target.slice)
                    if type(obj) is list and type(key) is int:
                        if not -len(obj) <= key < len(obj):
                            raise Fault("INDEX_OUT_OF_RANGE", target, do | dk if augmented else do | dk | dv)
                        key %= len(obj)
                    elif not (type(obj) is dict and type(key) in (int, str) and key in obj):
                        raise Unsupported()
                    if augmented:
                        previous = obj[key]
                        origins = read_deps(obj, key)
                        if type(previous) is not int:
                            raise Unsupported()
                        v, dv = binary(stmt, previous, origins, *value(stmt.value))
                    if type(v) not in (int, bool, type(None)):
                        raise Unsupported()
                    if on_execution is not None:
                        stores.append({"line": stmt.lineno, "key": key, "before": obj[key], "after": v})
                    obj[key] = v
                    writes[id(obj), key] = obj, do | dk | dv | control | {stmt.lineno, *call_sites}
                elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    v, deps = value(stmt.value)
                    env[stmt.targets[0].id] = (v, deps | control | {stmt.lineno})
                elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
                    previous, origins = value(stmt.target)
                    if type(previous) not in (int, float, type(None)):
                        raise Unsupported()
                    # Only primitive numeric in-place operations are modeled.
                    v, deps = binary(stmt, previous, origins, *value(stmt.value))
                    env[stmt.target.id] = (v, deps | control | {stmt.lineno})
                elif isinstance(stmt, ast.Assert):
                    test, deps = value(stmt.test)
                    if stmt.lineno == anchor:
                        mark("ANCHOR_REACHED")
                    if not test:
                        raise Fault("ASSERTION_FAILED", stmt, deps)
                    conditions.update(deps | {stmt.lineno})
                elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                    entry, deps = value(stmt.value)
                    env[stmt.target.id] = entry, deps | control | {stmt.lineno}
                elif isinstance(stmt, ast.Return):
                    returned = value(stmt.value) if stmt.value is not None else (None, frozenset())
                    return "return"
                elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                    value(stmt.value)
                else:
                    raise Unsupported()
            return None

        try:
            mark("PATH_EXPLORED")
            suite(fn.body)
            mark("PATH_COMPLETED")
            if on_execution is not None and exact_inputs is not None:
                on_execution({"trace": execution, "writes": stores, "result": returned[0]})
        except Fault as fault:
            if on_execution is not None and exact_inputs is not None:
                on_execution({"trace": execution, "writes": stores, "code": fault.code,
                              "line": fault.line, "column": fault.column, "operands": fault.operands})
            index = fault.trace_index if fault.trace_index is not None else len(trace) - 1
            if fault.line == anchor and index >= 0 and trace[index] == anchor:
                witness = {'code': fault.code, 'line': anchor, 'column': fault.column,
                           'inputs': list(values), 'trace': trace,
                           'dependency_lines': sorted((fault.deps | conditions) & set(trace) - {anchor})}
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
                mark("WITNESS_GENERATED")
                mark("WITNESS_REPLAYED")
                return witness
        except (Unsupported, RecursionError, ArithmeticError):
            mark("PATH_BLOCKED")
        return None

    if exact_inputs is not None:
        if (type(exact_inputs) not in (list, tuple) or len(exact_inputs) != len(names)
                or any(type(v) is not int or abs(v) > MAX_VALUE for v in exact_inputs)):
            return None
        # A certificate checker must not substitute a different, easier search result.
        return replay(tuple(exact_inputs), False)
    seen = set()
    preferred = ((v,) for v in documented_inputs if len(names) == 1 and type(v) is int and abs(v) <= MAX_VALUE)
    ordered = dict.fromkeys((*preferred, *guided, *nonlinear, *sampled()))
    for values, from_smt in chain(((values, False) for values in ordered), additional()):
        if values in seen:
            continue
        seen.add(values)
        witness = replay(values, from_smt)
        if witness is not None:
            return witness
        if from_smt and on_engine is not None:
            on_engine('NATIVE_Z3_WITNESS_REJECTED', 1)
    return None


def valid_witness(witness, anchor, line_count, *, expected_inputs=None):
    fields = {'code', 'line', 'column', 'inputs', 'trace', 'dependency_lines'}
    if not isinstance(witness, dict) or not fields <= set(witness) <= fields | {'loop_headers', 'handled_faults', 'finalizer_entries', 'fault_index', 'candidate_solver'}:
        return False
    code, line, column, inputs, trace, deps = (witness[k] for k in ('code', 'line', 'column', 'inputs', 'trace', 'dependency_lines'))
    basic = (isinstance(code, str) and code in CODES and type(line) is int and line == anchor
            and type(column) is int and 0 <= column <= 65536 and isinstance(inputs, list)
            and (len(inputs) <= 2 or (expected_inputs is not None and len(inputs) <= MAX_PARAMETERS))
            and (expected_inputs is None or inputs == expected_inputs)
            and all(type(v) is int and abs(v) <= MAX_VALUE for v in inputs)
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
