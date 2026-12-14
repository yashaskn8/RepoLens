"""Replay one clock-fed deque update prefix across serial method calls."""

import ast
import math
import re
import threading
from collections import deque

from app.agent_runtime.deepresolve_function_scope import ModuleBindings, passive_signature
from app.agent_runtime.deepresolve_numeric_witness import (
    MAX_STEPS,
    NUMERIC_TYPES,
    Replay,
    Unsupported,
    _declarations,
)
from app.execution.cooperative import check_stop_requested

CLOCKS = {"time.time", "time.monotonic", "time.perf_counter"}
CLOCK_READING = 1_000.0
MAX_CALLS = 16
MAX_HISTORY = 128


def _bound_symbol(node, declarations):
    if isinstance(node, ast.Name):
        kind, value = declarations.get(node.id, (None, None))
        return value if kind == "symbol" else None
    if isinstance(node, ast.Attribute) and (owner := _bound_symbol(node.value, declarations)):
        return f"{owner}.{node.attr}"
    return None


def _assignment(node):
    if isinstance(node, ast.Assign) and len(node.targets) == 1:
        return node.targets[0], node.value
    if isinstance(node, ast.AnnAssign) and node.value is not None:
        return node.target, node.value
    return None, None


def _field(node, receiver):
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == receiver:
        return node.attr
    return None


def _result_expression(stmt):
    _, value = _assignment(stmt)
    if isinstance(stmt, (ast.Return, ast.Expr)):
        value = stmt.value
    return value


def _division(stmt):
    value = _result_expression(stmt)
    if isinstance(value, ast.Call) and value.args and not value.keywords:
        value = value.args[0]
    if (isinstance(value, ast.BinOp) and isinstance(value.op, (ast.Div, ast.FloorDiv, ast.Mod))
            and isinstance(value.right, ast.BinOp) and isinstance(value.right.op, ast.Sub)
            and isinstance(value.right.left, ast.Name) and isinstance(value.right.right, ast.Subscript)
            and isinstance(value.right.right.value, ast.Subscript)):
        return value
    return None


def _member(cls, name):
    members = ModuleBindings()
    matches = []
    for item in cls.body:
        target, _ = _assignment(item)
        if isinstance(item, ast.FunctionDef) and item.name == name or isinstance(target, ast.Name) and target.id == name:
            matches.append(item)
        else:
            members.visit(item)
    if len(matches) != 1 or members.namespace or members.names & {name, "__getattr__", "__getattribute__", "__new__"}:
        raise Unsupported()
    return matches[0]


class ClockReplay(Replay):
    def __init__(self, declarations, method, receiver, constructor, initializers):
        super().__init__(declarations, method, {})
        self.receiver = receiver
        self.constructor = constructor
        self.initializers = initializers
        self.fields = {}
        self.output_aliases = {}
        self.field_sites = set()
        self.clock_reads = 0
        self.appends = 0

    def field(self, name):
        if name not in self.fields:
            node = self.initializers.get(name)
            self.field_sites.add(getattr(node, "lineno", self.constructor.function.lineno))
            if (isinstance(node, ast.Call) and _bound_symbol(node.func, self.declarations) == "collections.deque"
                    and not node.args and len(node.keywords) == 1 and node.keywords[0].arg == "maxlen"):
                size = self.constructor.value(node.keywords[0].value)
                if type(size) is not int or not 1 <= size <= MAX_HISTORY:
                    raise Unsupported()
                self.fields[name] = deque(maxlen=size)
            else:
                value = self.constructor.value(node)
                if type(value) not in NUMERIC_TYPES:
                    raise Unsupported()
                self.fields[name] = value
        return self.fields[name]

    def value(self, node):
        if name := _field(node, self.receiver):
            return self.field(name)
        if isinstance(node, ast.Subscript):
            collection, position = self.value(node.value), self.value(node.slice)
            if type(collection) in {deque, tuple} and type(position) is int:
                return collection[position]
            raise Unsupported()
        return super().value(node)

    def call(self, node):
        binding = _bound_symbol(node.func, self.declarations)
        root = node.func.value if isinstance(node.func, ast.Attribute) else node.func
        if isinstance(root, ast.Name) and root.id in self.locals:
            binding = None
        if binding in CLOCKS and not node.args and not node.keywords:
            self.clock_reads += 1
            return CLOCK_READING
        if (not isinstance(node.func, ast.Name) or node.func.id in self.locals or node.func.id in self.declarations
                or len(node.args) != 1 or node.keywords):
            raise Unsupported()
        argument, = node.args
        if node.func.id == "len":
            collection = self.value(argument)
            if type(collection) in {deque, tuple}:
                return len(collection)
        if node.func.id == "sum" and isinstance(argument, ast.GeneratorExp) and len(argument.generators) == 1:
            generator, = argument.generators
            if (not generator.ifs and not generator.is_async and isinstance(generator.target, ast.Tuple)
                    and isinstance(argument.elt, ast.Name) and all(isinstance(item, ast.Name) for item in generator.target.elts)):
                names = [item.id for item in generator.target.elts]
                collection = self.value(generator.iter)
                if (len(set(names)) == len(names) and argument.elt.id in names and type(collection) is deque
                        and all(type(item) is tuple and len(item) == len(names) for item in collection)):
                    return sum(item[names.index(argument.elt.id)] for item in collection)
        raise Unsupported()

    def output_class(self, node):
        if isinstance(node, ast.Name):
            cls = self.output_aliases.get(node.id)
            if cls is not None:
                return cls
            raise Unsupported()
        name = _field(node, self.receiver)
        if name in self.fields:
            raise Unsupported()
        initializer = self.initializers.get(name)
        if (isinstance(initializer, ast.Call) and isinstance(initializer.func, ast.Name)
                and not initializer.args and not initializer.keywords):
            kind, cls = self.declarations.get(initializer.func.id, (None, None))
            if kind == "declaration" and isinstance(cls, ast.ClassDef) and not (cls.bases or cls.keywords or cls.decorator_list):
                self.field_sites.add(initializer.lineno)
                return cls
        raise Unsupported()

    def bind_unused(self, target, value):
        self.output_aliases.pop(target, None)
        if isinstance(value, ast.Constant):
            return
        if _field(value, self.receiver):
            self.output_aliases[target] = self.output_class(value)
            return
        if isinstance(value, ast.Attribute) and not isinstance(_member(self.output_class(value.value), value.attr), ast.FunctionDef):
            return
        raise Unsupported()

    def check_result_binding(self, stmt):
        call = _result_expression(stmt)
        if not isinstance(call, ast.Call):
            return
        if not isinstance(call.func, ast.Attribute):
            raise Unsupported()
        member = _member(self.output_class(call.func.value), call.func.attr)
        if not isinstance(member, ast.FunctionDef) or (member.decorator_list and (
                "classmethod" in self.declarations or any(not isinstance(item, ast.Name) or item.id != "classmethod"
                                                           for item in member.decorator_list))):
            raise Unsupported()
        self.trace.append(member.lineno)

    def step(self, stmt, needed):
        self.tick()
        target, value = _assignment(stmt)
        if isinstance(target, ast.Name):
            if target.id in needed:
                self.values[target.id] = self.value(value)
            else:
                self.bind_unused(target.id, value)
            self.trace.append(stmt.lineno)
            return
        if name := _field(target, self.receiver):
            result = self.value(value)
            if type(result) not in NUMERIC_TYPES:
                raise Unsupported()
            self.fields[name] = result
        elif (isinstance(stmt, ast.Expr) and isinstance(node := stmt.value, ast.Call) and isinstance(node.func, ast.Attribute)
              and node.func.attr == "append" and len(node.args) == 1 and not node.keywords):
            collection = self.value(node.func.value)
            item = self.value(node.args[0])
            if type(collection) is not deque or type(item) is not tuple or any(type(part) not in NUMERIC_TYPES for part in item):
                raise Unsupported()
            collection.append(item)
            self.appends += 1
        elif not isinstance(stmt, ast.Pass):
            raise Unsupported()
        self.trace.append(stmt.lineno)


def _initializer_model(cls, method, declarations):
    if (cls.keywords or cls.decorator_list or getattr(cls, "type_params", ())
            or any(_bound_symbol(base, declarations) != "threading.Thread" for base in cls.bases)
            or len(cls.bases) > 1):
        raise Unsupported()
    methods = {item.name: item for item in cls.body if isinstance(item, ast.FunctionDef)}
    if (any(not isinstance(item, ast.FunctionDef) and not (isinstance(item, ast.Expr) and isinstance(item.value, ast.Constant))
            for item in cls.body) or any(name.startswith("__") and name != "__init__" for name in methods)
            or len(methods) != sum(isinstance(item, ast.FunctionDef) for item in cls.body)
            or declarations.get(cls.name) != ("declaration", cls)):
        raise Unsupported()
    init = methods.get("__init__")
    if init is None or init.decorator_list or method.decorator_list:
        raise Unsupported()
    args = (*method.args.posonlyargs, *method.args.args)
    init_args = (*init.args.posonlyargs, *init.args.args)
    if len(args) != 1 or not init_args or method.args.kwonlyargs or method.args.vararg or method.args.kwarg:
        raise Unsupported()
    defaults = {}
    for param, default in zip(init_args[len(init_args) - len(init.args.defaults):], init.args.defaults, strict=True):
        if isinstance(default, ast.Constant) and type(default.value) in NUMERIC_TYPES:
            defaults[param.arg] = default.value
    receiver = args[0].arg
    init_receiver = init_args[0].arg
    for node, protected in ((init, defaults.keys() | {init_receiver}), (method, {receiver})):
        if any(isinstance(item, (ast.Global, ast.Nonlocal)) or isinstance(item, ast.Name)
               and isinstance(item.ctx, (ast.Store, ast.Del)) and item.id in protected for item in ast.walk(node)):
            raise Unsupported()
    initializers = {}
    for stmt in init.body:
        target, value = _assignment(stmt)
        if name := _field(target, init_receiver):
            if name in initializers:
                raise Unsupported()
            initializers[name] = value
    declared_fields = [_field(node, init_receiver) for node in ast.walk(init)
                       if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del))]
    if sorted(name for name in declared_fields if name) != sorted(initializers):
        raise Unsupported()
    return receiver, Replay(declarations, init, defaults), initializers


def _replay(cls, method, block, pivot, target, divide, declarations, *, initial=None):
    receiver, constructor, initializers = _initializer_model(cls, method, declarations)
    if initial is not None:
        constructor.values.update(initial)
    body = method.body
    if block is not None:
        item, = block.items
        initializer = initializers.get(_field(item.context_expr, receiver))
        if (item.optional_vars is not None or not isinstance(initializer, ast.Call) or initializer.args or initializer.keywords
                or _bound_symbol(initializer.func, declarations) not in {"threading.Lock", "threading.RLock"}):
            raise Unsupported()
        body = block.body
    branch = pivot if isinstance(pivot, ast.If) else None
    before = body[:body.index(pivot)]
    after = body[body.index(pivot) + 1:]
    append_calls = [stmt.value for stmt in before if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)]
    if len(append_calls) != 1 or not isinstance(append_calls[0].func, ast.Attribute):
        raise Unsupported()
    reads = [divide, append_calls[0]] + ([branch.test] if branch else [])
    needed = {node.id for root in reads for node in ast.walk(root) if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)}
    for stmt in reversed(before):
        dest, expression = _assignment(stmt)
        if _field(dest, receiver) or isinstance(dest, ast.Name) and dest.id in needed:
            needed.update(node.id for node in ast.walk(expression) if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load))
    clock = ClockReplay(declarations, method, receiver, constructor, initializers)
    for calls in range(1, (MAX_CALLS if initial is None else 1) + 1):
        check_stop_requested()
        clock.values.clear()
        clock.output_aliases.clear()
        clock.steps = MAX_STEPS
        for stmt in before:
            clock.step(stmt, needed)
        if clock.clock_reads != calls or clock.appends != calls:
            raise Unsupported()
        selected = (branch.body if clock.value(branch.test) else branch.orelse) if branch else [pivot]
        if branch:
            clock.trace.append(branch.lineno)
        for stmt in selected:
            if stmt is target:
                clock.check_result_binding(stmt)
                numerator, elapsed = clock.value(divide.left), clock.value(divide.right)
                if type(numerator) not in NUMERIC_TYPES or type(elapsed) not in NUMERIC_TYPES:
                    raise Unsupported()
                if elapsed == 0:
                    return {"code": "ZERO_DIVISOR", "line": divide.lineno, "function": method.name,
                            **({"operands": [numerator, elapsed]} if initial is not None else {}),
                            "calls": calls, "clock_reading": CLOCK_READING, "divisor": elapsed,
                            "dependency_lines": sorted((set(clock.trace) | clock.field_sites | {method.lineno}
                                                        | ({block.lineno} if block else set())) - {divide.lineno})}
                return None
            clock.step(stmt, needed)
        aliases = {name for name, value in clock.values.items() if type(value) is deque}
        if any(_field(node, receiver) in clock.fields or isinstance(node, ast.Name) and node.id in aliases
               for stmt in after for node in ast.walk(stmt)):
            raise Unsupported()
    return None


def _sites(tree):
    declarations = _declarations(tree)
    if not (CLOCKS | {"time"}).intersection(value for kind, value in declarations.values() if kind == "symbol"):
        return
    if not any((kind, value) == ("symbol", "collections.deque") for kind, value in declarations.values()):
        return
    if "*" in declarations:
        return
    effects = ModuleBindings()
    effects.visit(tree)
    if effects.namespace:
        return
    remaining = 2
    for cls in (node for node in tree.body if isinstance(node, ast.ClassDef)):
        for method in (node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name != "__init__"):
            if any(isinstance(node, (ast.Global, ast.Nonlocal)) for node in ast.walk(method)):
                continue
            block = method.body[0] if len(method.body) == 1 and isinstance(method.body[0], ast.With) else None
            if block is not None and len(block.items) != 1:
                continue
            for pivot in block.body if block else method.body:
                possible = [*pivot.body, *pivot.orelse] if isinstance(pivot, ast.If) else [pivot]
                for target in possible:
                    divide = _division(target)
                    if divide is None:
                        continue
                    params = (cls, method, block, pivot, target, divide, declarations)
                    yield params
                    remaining -= 1
                    if not remaining:
                        return


def _durations(init, defaults, declarations):
    """Accept only unqualified, documented, positive time quantities.

    An equality probe is dimensionally justified only when both operands
    describe durations in the same unit. Never infer a unit from a name.
    """
    doc = ast.get_docstring(init) or ""
    params = init.args
    if (params.posonlyargs or params.vararg or params.kwarg or params.kwonlyargs
            or len(params.args) > 9 or len(doc) > 2048 or not doc):
        raise Unsupported()
    described = {}
    for line in doc.splitlines():
        match = re.fullmatch(r":param (\w+):\s+([\w '\-]+)\.?", line.strip())
        if not match or match[1] in described:
            raise Unsupported()
        described[match[1]] = match[2].lower()
    if described.keys() != {p.arg for p in params.args[1:]}:
        raise Unsupported()
    units, opaque = {}, {}
    for param in params.args[1:]:
        name, hint = param.arg, param.annotation
        if name not in defaults:
            kind = _bound_symbol(hint, declarations)
            if kind not in {"typing.TextIO", "pathlib.PurePath"}:
                raise Unsupported()
            opaque[name] = kind
            continue
        number = defaults[name]
        if (type(number) not in {int, float} or not isinstance(hint, ast.Name)
                or hint.id != type(number).__name__ or not 0 < number <= 1_000_000):
            raise Unsupported()
        # Only an unqualified unit phrase is a contract. Trailing qualifiers
        # such as "strictly shorter ..." cannot be ignored as harmless prose.
        quantity = re.fullmatch(
            r"(?:(?:sampling |waiting |history |sample |refresh |update )?"
            r"(?:period|interval|duration|length|time|window|delay) in |number of )"
            r"(millisecond|second|minute|hour)s?"
            r"(?: between [a-z]+| before [a-z]+(?: a [a-z]+)?| until [a-z]+(?: [a-z]+)? is [a-z]+"
            r"| of how long (?:[a-z]+ ){1,4}is [a-z]+)?", described[name])
        if not quantity:
            raise Unsupported()
        units[name] = quantity[1]
    return units, opaque


def _quotient(node):
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "int"
            and not node.keywords and len(node.args) == 1):
        node = node.args[0]
        if (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div)
                and isinstance(node.left, ast.Name) and isinstance(node.right, ast.Name)):
            return node.left.id, node.right.id
    raise Unsupported()


def _passive_output(cls):
    # Empty construction, ordinary attributes, no user descriptor lookup.
    if cls.bases or cls.keywords or cls.decorator_list:
        return False
    names = set()
    for stmt in cls.body:
        if isinstance(stmt, ast.FunctionDef):
            key = stmt.name
            if not passive_signature(stmt) or len(stmt.decorator_list) > 1 or any(not isinstance(d, ast.Name)
                    or d.id not in {"staticmethod", "classmethod"} for d in stmt.decorator_list):
                return False
        else:
            field, value = _assignment(stmt)
            if not isinstance(field, ast.Name):
                return False
            if isinstance(value, ast.IfExp):
                if not (isinstance(value.test, ast.Name) and isinstance(value.body, ast.Constant)
                        and isinstance(value.orelse, ast.Constant)):
                    return False
            elif isinstance(value, ast.Call):
                if (not isinstance(value.func, ast.Name) or value.func.id not in {"tuple", "list"}
                        or value.keywords or len(value.args) != 1 or not isinstance(value.args[0], ast.GeneratorExp)
                        or any(isinstance(n, ast.Call) and not (
                            isinstance(n.func, ast.Name) and n.func.id in {"tuple", "list"}
                            or isinstance(n.func, ast.Attribute) and n.func.attr == "parse")
                            for n in ast.walk(value))):
                    return False
            else:
                try:
                    ast.literal_eval(value)
                except (ValueError, TypeError, RecursionError, SyntaxError):
                    return False
            key = field.id
        if key in names or key.startswith("__"):
            return False
        names.add(key)
    return True


def _initial_state(cls, fields, constructor, boundary):
    """Discharge all straight-line construction effects, even unused fields."""
    init, declarations = constructor.function, constructor.declarations
    args = constructor.values.copy()
    units, opaque = _durations(init, args, declarations)
    duration, period = _quotient(fields.get(boundary))
    if duration not in units or period == duration or units[duration] != units.get(period):
        raise Unsupported()
    if type(args[period]) is not float:
        raise Unsupported()
    args[period] = float(args[duration])
    body = init.body[1:]
    if cls.bases:
        if not body or ast.unparse(body[0]) != "super().__init__(daemon=True)":
            raise Unsupported()
        body = body[1:]
        if fields.keys() & set(dir(threading.Thread)):
            raise Unsupported()
    if len(body) != len(fields) or len(init.args.defaults) != len(args):
        raise Unsupported()
    if fields.keys() & {fn.name for fn in cls.body if isinstance(fn, ast.FunctionDef)}:
        raise Unsupported()
    if {p.arg for p in init.args.args} & (declarations.keys() | {"int", "super"}):
        raise Unsupported()
    buffers, values = {}, {}
    for key, expr in fields.items():
        if key.startswith("__"):
            raise Unsupported()
        if isinstance(expr, ast.Constant) and type(expr.value) in {int, float} and abs(expr.value) <= 1_000_000:
            values[key] = expr.value
        elif isinstance(expr, ast.Name) and expr.id in args.keys() | opaque.keys():
            continue
        elif isinstance(expr, ast.Call):
            kind = _bound_symbol(expr.func, declarations)
            if (kind == "collections.deque" and not expr.args and len(expr.keywords) == 1
                    and expr.keywords[0].arg == "maxlen"):
                span, delta = _quotient(expr.keywords[0].value)
                if delta != period or units.get(span) != units[period]:
                    raise Unsupported()
                size = math.trunc(args[span] / args[delta])
                if not 1 <= size <= MAX_HISTORY:
                    raise Unsupported()
                buffers[key] = size
            elif key == boundary:
                continue
            elif expr.args or expr.keywords:
                raise Unsupported()
            elif kind not in {"threading.Lock", "threading.RLock", "threading.Event"}:
                binding, obj = declarations.get(getattr(expr.func, "id", None), (None, None))
                if binding != "declaration" or not isinstance(obj, ast.ClassDef) or not _passive_output(obj):
                    raise Unsupported()
        else:
            raise Unsupported()
    return args, opaque, buffers, values, (duration, period)


def _first_sample(cls, method, block, pivot, target, divide, declarations):
    """An algebraic singleton proof independent of the numeric clock model."""
    receiver, constructor, fields = _initializer_model(cls, method, declarations)
    if (method.name.startswith("_") or ast.get_docstring(cls) or ast.get_docstring(method)
            or not isinstance(pivot, ast.If) or target not in pivot.body + pivot.orelse
            or divide.lineno != divide.end_lineno or len(fields) > 24):
        return
    if declarations.keys() & {"int", "float", "len", "sum", "tuple", "list", "staticmethod",
                               "classmethod", "super", "__builtins__", "__getattr__"}:
        return
    body = block.body if block else method.body
    defs, append = {}, None
    before = body[:body.index(pivot)]
    for stmt in before:
        dest, expr = _assignment(stmt)
        if isinstance(dest, ast.Name) and dest.id not in defs and dest.id != receiver:
            defs[dest.id] = expr
        elif _field(dest, receiver) in fields and isinstance(expr, ast.Constant) and type(expr.value) is int:
            if not isinstance(fields[dest.attr], ast.Constant):
                return
        elif (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)
                and isinstance(stmt.value.func, ast.Attribute) and stmt.value.func.attr == "append"
                and append is None):
            append = stmt.value
        else:
            return
    guard = pivot.test
    taken = target in pivot.body
    if isinstance(guard, ast.UnaryOp) and isinstance(guard.op, ast.Not):
        guard, taken = guard.operand, not taken
    if isinstance(guard, ast.Name):
        guard = defs.get(guard.id)
    # Independently require the singleton case to take this exact arm.
    if (not isinstance(guard, ast.Compare) or len(guard.ops) != 1
            or not isinstance(guard.ops[0], ast.GtE if taken else ast.Lt)
            or not isinstance(guard.left, ast.Call) or not isinstance(guard.left.func, ast.Name)
            or guard.left.func.id != "len" or len(guard.left.args) != 1 or guard.left.keywords
            or append is None or len(append.args) != 1 or append.keywords or append.lineno >= guard.lineno):
        return
    boundary = _field(guard.comparators[0], receiver)
    args, opaque, buffers, values, pair = _initial_state(cls, fields, constructor, boundary)
    tick = divide.right.left.id
    index = divide.right.right
    origin = index.value.value
    if not isinstance(origin, ast.Name) or _field(defs.get(origin.id), receiver) not in buffers:
        return

    def same(node, name):
        return isinstance(node, ast.Name) and node.id == name

    stamp = defs.get(tick)
    event = append.args[0]
    if (not isinstance(stamp, ast.Call) or _bound_symbol(stamp.func, declarations) not in CLOCKS
            or stamp.lineno >= append.lineno or stamp.args or stamp.keywords
            or not same(append.func.value, origin.id) or not same(guard.left.args[0], origin.id)
            or not isinstance(event, ast.Tuple) or len(event.elts) != 2 or not same(event.elts[0], tick)
            or any(not isinstance(n, ast.Constant) or type(n.value) is not int or n.value != 0
                   for n in (index.slice, index.value.slice))):
        return
    # Check the reduction against the singleton's concrete payload. A sampled
    # clock value is never admissible evidence for the numerator.
    payload = _field(event.elts[1], receiver)
    total = divide.left
    if (payload not in values or not isinstance(total, ast.Call) or not same(total.func, "sum")
            or len(total.args) != 1 or total.keywords or not isinstance(total.args[0], ast.GeneratorExp)):
        return
    reduction = total.args[0]
    iterator, = reduction.generators
    if (not isinstance(iterator.target, ast.Tuple) or len(iterator.target.elts) != 2
            or not isinstance(iterator.target.elts[1], ast.Name)
            or not same(reduction.elt, iterator.target.elts[1].id) or not same(iterator.iter, origin.id)
            or iterator.ifs or iterator.is_async):
        return
    amount = values[payload]
    for stmt in before:
        if isinstance(stmt, ast.Expr) and stmt.value is append:
            break
        dest, expr = _assignment(stmt)
        if _field(dest, receiver) == payload:
            amount = expr.value
    selected = pivot.body if target in pivot.body else pivot.orelse
    if any(not isinstance(_assignment(s)[0], ast.Name) or _assignment(s)[0].id in {*defs, receiver}
           or not isinstance(_assignment(s)[1], (ast.Constant, ast.Attribute)) for s in selected[:selected.index(target)]):
        return
    if (any(isinstance(n, (ast.Yield, ast.YieldFrom, ast.NamedExpr, ast.Import, ast.ImportFrom,
                           ast.Delete, ast.Global, ast.Nonlocal))
            for fn in (method, constructor.function) for n in ast.walk(fn))
            or receiver in declarations or receiver in {"sum", "len"}):
        return
    proof = _replay(cls, method, block, pivot, target, divide, declarations, initial=args)
    if not proof or proof["calls"] != 1 or proof["operands"] != [amount, 0.0]:
        return
    init = constructor.function
    return dict(function=method.name, line=divide.lineno, column=divide.col_offset, calls=1, clock_reads=1,
                operation=type(divide.op).__name__, operands=proof["operands"], uncaught="ZeroDivisionError",
                contract=dict(kind="SINGLE_SAMPLE_INTERVAL", start=init.body[0].lineno, end=init.body[0].end_lineno,
                              example=method.lineno, arguments=args, same_duration=list(pair), stored_only=opaque),
                initial_state={"buffers": buffers, "numbers": values},
                guards=[guard.lineno], dependency_lines=proof["dependency_lines"],
                path_lines=[*(s.lineno for s in init.body[1:]), *([block.lineno] if block else []),
                            *(s.lineno for s in before), pivot.lineno,
                            *(s.lineno for s in selected[:selected.index(target)+1])],
                identity=[stamp.lineno, append.lineno, divide.lineno],
                assumptions=["Fresh public instance, ordinary standard-library bindings and one finite clock reading"],
                unsupported=[])


def first_sample_observations(tree):
    # An ordinary loaded module must preserve the class and all globals.
    # Class bodies and top-level effects execute before the first public call.
    declarations = _declarations(tree)
    for stmt in tree.body:
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            continue
        if isinstance(stmt, ast.ClassDef):
            if stmt.bases and any(_bound_symbol(base, declarations) != "threading.Thread" for base in stmt.bases):
                return
            if (stmt.decorator_list or stmt.keywords or not _passive_output(stmt)
                    and any(not isinstance(m, ast.FunctionDef) or m.decorator_list or not passive_signature(m)
                            for m in stmt.body)):
                return
            continue
        if (isinstance(stmt, ast.If) and _bound_symbol(stmt.test, declarations) == "typing.TYPE_CHECKING"
                and not stmt.orelse):
            continue
        dest, expr = _assignment(stmt)
        if isinstance(dest, ast.Name) and (isinstance(expr, ast.Constant)
                or isinstance(expr, ast.Call) and not expr.args and not expr.keywords
                and _bound_symbol(expr.func, declarations) == "string.Formatter"):
            continue
        if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Constant):
            return
    for params in _sites(tree):
        try:
            if proof := _first_sample(*params):
                yield proof
        except (Unsupported, ArithmeticError, IndexError, KeyError, TypeError, ValueError, RecursionError):
            continue


def clock_history_candidates(tree):
    """Repeated calls still require assumptions about time and intervening effects."""
    for params in _sites(tree):
        line = params[-2].lineno
        try:
            first = _replay(*params)
            replayed = first if first is not None and _replay(*params) == first else None
            yield line, "WITNESS_REPLAYED" if replayed else "CONSTANT_CLOCK_REPLAY_NO_WITNESS", replayed
        except (Unsupported, ArithmeticError, IndexError, TypeError, ValueError, RecursionError):
            yield line, "CLOCK_HISTORY_SCOPE_UNSUPPORTED", None
