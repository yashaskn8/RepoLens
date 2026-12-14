"""Bounded call frames for the numeric replay. Only owned values enter the store."""
import ast
import itertools
import operator

from app.agent_runtime.deepresolve_function_scope import ModuleBindings, closed_functions, integer_signature, literal_integer
from app.agent_runtime.deepresolve_numeric_witness import (
    Break,
    Replay,
    Return,
    Unsupported,
    Witness,
    _bound,
)
from app.execution.cooperative import check_stop_requested


class Receiver:
    def __init__(self, cls):
        self.cls = cls
        self.fields = {}


class Continue(Exception):
    pass


class FrameReplay(Replay):
    MAX_DEPTH = 12
    MAX_FUEL = 4096
    MAX_ITERATIONS = 128

    def __init__(self, module, *, observe=None):
        super().__init__({}, module, {})
        self.observe = observe
        self.overwrites = []
        self.steps = self.MAX_FUEL
        self.locals = set()
        self.depth = self.peak = 0
        self.writes = []
        self.origins = {}
        self.reads = []
        self.read_override = None
        self.return_line = None
        self.methods = {}
        self.functions = {}
        self.classes = {}
        if observe == "contract":
            self.functions = closed_functions(module)
            self.checked = set()
            self.effects = []
            return
        names = {"int", "staticmethod", "len", "min", "max", "sum", "range", "__debug__", "__name__",
                 "all", "tuple", "list", "str"}
        for node in module.body:
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
                continue
            if isinstance(node, ast.If) and ast.unparse(node.test) == "__name__ == '__main__'" and not node.orelse:
                continue
            if (observe and isinstance(node, ast.ImportFrom) and not node.level
                    and (node.module == "__future__" and all(a.name == "annotations" for a in node.names)
                         or node.module == "itertools" and all(a.name in vars(itertools) for a in node.names))
                    and all(not a.asname and a.name not in names and not a.name.startswith("_")
                            and a.name.isidentifier() for a in node.names)):
                names.update(a.name for a in node.names)
                continue
            if not isinstance(node, (ast.FunctionDef, ast.ClassDef)) or node.name in names:
                raise Unsupported("DYNAMIC_MODULE")
            names.add(node.name)
            if isinstance(node, ast.FunctionDef):
                if node.decorator_list:
                    raise Unsupported("DECORATED_FUNCTION")
                self.functions[node.name] = node
                continue
            if node.decorator_list or node.bases or node.keywords or getattr(node, "type_params", ()):
                raise Unsupported("DYNAMIC_CLASS")
            self.classes[node.name] = node
            methods = self.methods[node] = {}
            for method in node.body:
                if isinstance(method, ast.Expr) and isinstance(method.value, ast.Constant):
                    continue
                if (not isinstance(method, ast.FunctionDef) or method.name in methods or method.name in names
                        or method.name.startswith("__") and method.name != "__init__"):
                    raise Unsupported("AMBIGUOUS_MEMBER")
                if method.decorator_list and (method.name == "__init__" or len(method.decorator_list) != 1
                        or not isinstance(method.decorator_list[0], ast.Name)
                        or method.decorator_list[0].id != "staticmethod"):
                    raise Unsupported("DESCRIPTOR")
                # Python rewrites identifiers in a class's lexical context.
                # A bare lookup of the unmangled global could call another function.
                if any(name.startswith("__") and not name.endswith("__")
                       for child in ast.walk(method)
                       for name in (getattr(child, "id", ""), getattr(child, "arg", "") or "")):
                    raise Unsupported("PRIVATE_BINDING")
                methods[method.name] = method
        for fn in [*self.functions.values(), *(f for group in self.methods.values() for f in group.values())]:
            self._check_function(fn)

    def _check_function(self, fn):
        args = fn.args
        params = (*args.posonlyargs, *args.args, *args.kwonlyargs)
        if (self.observe != "contract" and (args.posonlyargs or args.kwonlyargs)
                or args.vararg or args.kwarg or getattr(fn, "type_params", ())
                or len(params) > 8 or len({a.arg for a in params}) != len(params)
                or any(d is not None and literal_integer(d) is None for d in (*args.defaults, *args.kw_defaults))
                or any(a is not None and not (isinstance(a, ast.Name) and a.id == "int"
                       or self.observe and ast.unparse(a) in {"str", "list[int]", "list[list[int]]"}
                       or isinstance(a, ast.Constant) and a.value is None)
                       for a in (fn.returns, *(arg.annotation for arg in params)))):
            raise Unsupported("SIGNATURE")
        if any(isinstance(n, (ast.Yield, ast.YieldFrom, ast.Global, ast.Nonlocal, ast.NamedExpr,
                              ast.AsyncFunctionDef, ast.Import, ast.ImportFrom, ast.Try, ast.TryStar, ast.Match,
                              ast.ClassDef, ast.Delete, ast.With)) or isinstance(n, ast.FunctionDef) and n is not fn
               for n in ast.walk(fn)):
            raise Unsupported("DYNAMIC_BINDING")

    def tick(self):
        if self.steps <= 0:
            raise Unsupported("STEP_LIMIT")
        if self.steps % 128 == 0:
            check_stop_requested()
        super().tick()

    def invoke(self, fn, args, keywords=None):
        self.tick()
        if self.observe == "contract" and fn not in self.checked:
            if self.functions.get(fn.name) is not fn:
                raise Unsupported("UNRESOLVED_BINDING")
            self._check_function(fn)
            self.checked.add(fn)
        if self.depth >= self.MAX_DEPTH:
            raise Unsupported("CALL_DEPTH")
        try:
            call = integer_signature(fn.args).bind(*args, **(keywords or {}))
            call.apply_defaults()
        except (TypeError, ValueError) as exc:
            raise Unsupported("CALL_BINDING") from exc
        bound = {name: _bound(value) for name, value in call.arguments.items()}
        previous = self.function, self.values, self.locals
        self.function, self.values = fn, bound
        lexical = ModuleBindings()
        for stmt in fn.body:
            lexical.visit(stmt)
        self.locals = set(bound) | lexical.names
        self.depth += 1
        self.peak = max(self.peak, self.depth)
        try:
            body = fn.body[1:] if self.observe == "contract" and ast.get_docstring(fn) is not None else fn.body
            self.suite(body)
        except Return as result:
            return result.args[0]
        except Break as exc:
            raise Unsupported("INVALID_BREAK") from exc
        finally:
            self.function, self.values, self.locals = previous
            self.depth -= 1
        return None

    def construct(self, name, args, keywords=None):
        receiver = Receiver(self.classes[name])
        fn = self.methods[receiver.cls]["__init__"]
        if self.invoke(fn, [receiver, *args], keywords) is not None:
            raise Unsupported("CONSTRUCTOR_RESULT")
        return receiver

    def member(self, receiver, name):
        if type(receiver) is not Receiver or name in receiver.fields or name.startswith("__"):
            raise Unsupported("DISPATCH")
        method = self.methods[receiver.cls][name]
        return method, [] if method.decorator_list else [receiver]

    def method(self, receiver, name, args):
        fn, prefix = self.member(receiver, name)
        return self.invoke(fn, prefix + args)

    def call(self, node):
        if isinstance(node.func, ast.Attribute):
            owner = self.value(node.func.value)
            if (self.observe and type(owner) is list and node.func.attr == "append"
                    and len(node.args) == 1 and not node.keywords and len(owner) < self.MAX_ITERATIONS):
                item = self.value(node.args[0])
                if type(item) is not int:
                    raise Unsupported("LIST_ELEMENT")
                owner.append(item)
                return None
            fn, prefix = self.member(owner, node.func.attr)
            name = None
        elif isinstance(node.func, ast.Name) and node.func.id not in self.locals:
            name = node.func.id
            fn, prefix = self.functions.get(name), []
            if self.observe == "contract" and fn is None and name not in ("len", "range"):
                raise Unsupported("UNRESOLVED_CALLEE")
        else:
            raise Unsupported("INDIRECT_CALL")
        if (name == "all" and len(node.args) == 1 and isinstance(node.args[0], ast.GeneratorExp)
                and not node.keywords):
            return self.comprehension(node.args[0])
        args = [self.value(arg) for arg in node.args]
        kwargs = {}
        for kw in node.keywords:
            if kw.arg is None or kw.arg in kwargs:
                raise Unsupported("UNPACKING")
            kwargs[kw.arg] = self.value(kw.value)
        if fn:
            if self.observe == "recursion" and fn is self.function:
                raise Witness((fn, node, self.values, args))
            return self.invoke(fn, prefix + args, kwargs)
        if name in self.classes:
            return self.construct(name, args, kwargs)
        if kwargs:
            raise Unsupported("BUILTIN_KEYWORD")
        if name == "tuple" and len(args) == 1 and type(args[0]) in (list, tuple):
            return _bound(tuple(args[0]))
        if name == "len" and len(args) == 1 and type(args[0]) in (tuple, list, dict, set, str):
            return len(args[0])
        if name == "range" and 1 <= len(args) <= 3 and all(type(a) is int for a in args):
            sequence = range(*args)
            if len(sequence) <= self.MAX_ITERATIONS:
                return tuple(sequence)
        if name in ("min", "max", "sum"):
            items = args[0] if len(args) == 1 else args
            if (type(items) in (list, tuple) and items and all(type(a) is int for a in items)
                    and (name != "sum" or len(args) == 1)):
                result = _bound({"min": min, "max": max, "sum": sum}[name](items))
                # Check the relation independently of the chosen primitive.
                if name == "sum":
                    residual = result
                    for item in items:
                        residual -= item
                    valid = residual == 0
                else:
                    valid = result in items and all(
                        result >= item if name == "max" else result <= item for item in items)
                if type(result) is not int or not valid:
                    raise Unsupported("REDUCTION_POSTCONDITION")
                return result
        raise Unsupported("BUILTIN")

    def comprehension(self, node):
        generators = node.generators
        if len(generators) > 3 or any(g.is_async or not isinstance(g.target, (ast.Name, ast.Tuple)) for g in generators):
            raise Unsupported("COMPREHENSION_TARGET")
        first = self.value(generators[0].iter)
        previous = self.values, self.locals
        names = {n.id for g in generators for n in ast.walk(g.target) if isinstance(n, ast.Name)}
        self.values = {k: v for k, v in self.values.items() if k not in names}
        self.locals = self.locals | names
        result = {} if isinstance(node, ast.DictComp) else set() if isinstance(node, ast.SetComp) else []

        def collect(level, items):
            if type(items) not in (tuple, list, dict) or len(items) > self.MAX_ITERATIONS:
                raise Unsupported("COMPREHENSION_ITERABLE")
            gen = generators[level]
            for item in items:
                self.tick()
                self.assign(gen.target, item)
                if not all(self.value(test) for test in gen.ifs):
                    continue
                if level + 1 < len(generators):
                    if collect(level + 1, self.value(generators[level + 1].iter)) is False:
                        return False
                elif isinstance(node, ast.GeneratorExp):
                    if not self.value(node.elt):  # all() short circuits in evaluation order.
                        return False
                elif isinstance(node, ast.SetComp):
                    value = self.value(node.elt)
                    if not (type(value) is int or type(value) is tuple and all(type(i) is int for i in value)):
                        raise Unsupported("SET_ELEMENT")
                    result.add(value)
                    if len(result) > self.MAX_ITERATIONS:
                        raise Unsupported("SET_LIMIT")
                elif isinstance(node, ast.ListComp):
                    result.append(self.value(node.elt))
                else:
                    key = self.value(node.key)
                    if type(key) is not int:
                        raise Unsupported("COMPREHENSION_KEY")
                    result[key] = self.value(node.value)
                _bound(result)

        try:
            completed = collect(0, first)
            return completed is not False if isinstance(node, ast.GeneratorExp) else result
        finally:
            self.values, self.locals = previous

    def value(self, node):
        if self.observe == "contract" and isinstance(node, ast.Dict):
            self.tick()
            if len(node.keys) > 32 or None in node.keys:
                raise Unsupported("DICT_BUILD")
            result = {}
            for key, child in zip(node.keys, node.values, strict=True):
                index = self.value(key)
                if type(index) is not int:
                    raise Unsupported("DICT_KEY")
                result[index] = self.value(child)
            return result
        if isinstance(node, (ast.ListComp, ast.DictComp, ast.SetComp)):
            return self.comprehension(node)
        if isinstance(node, ast.Attribute):
            self.tick()
            owner = self.value(node.value)
            if type(owner) is Receiver and not node.attr.startswith("__"):
                return owner.fields[node.attr]
            raise Unsupported("ATTRIBUTE")
        if isinstance(node, ast.Subscript):
            self.tick()
            owner, key = self.value(node.value), self.value(node.slice)
            if type(owner) in (list, tuple, dict, str) and type(key) is int:
                value = owner[key]
                slot = key + len(owner) if type(owner) is list and key < 0 else key
                origin = self.origins.get((id(owner), slot))
                if origin is not None and origin[0] is owner:
                    self.reads.append(dict(write=origin[1], read=node.lineno, index=slot, value=value))
                    if self.read_override is not None:
                        ordinal, edge, replacement = self.read_override
                        if ordinal == len(self.reads) and edge == self.reads[-1]:
                            self.read_override = None
                            return replacement
                return value
            raise Unsupported("SUBSCRIPT")
        if isinstance(node, ast.BinOp):
            self.tick()
            left, right = self.value(node.left), self.value(node.right)
            if type(left) is type(right) is int:
                if self.observe == "division" and isinstance(node.op, ast.Div):
                    # Capture both operands at the first division, before any later effect.
                    raise Witness((node, left, right, self.values))
                if self.observe in ("arithmetic", "contract") and not right and isinstance(node.op, (ast.Mod, ast.FloorDiv, ast.Div)):
                    raise Witness((node, left, right))
                if isinstance(node.op, ast.Pow) and 0 <= right <= 16 and abs(left) <= 1 << 16:
                    return _bound(left ** right)
            if isinstance(node.op, ast.Mult) and type(left) is list and type(right) is int and 0 <= right <= 128 and len(left)*right <= 128:
                return left * right
            op = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
                  ast.BitAnd: operator.and_, ast.BitOr: operator.or_, ast.FloorDiv: operator.floordiv,
                  ast.Mod: operator.mod}.get(type(node.op))
            if op and type(left) is type(right) is int:
                return _bound(op(left, right))
            raise Unsupported("OPERATOR")
        if isinstance(node, ast.Compare):
            self.tick()
            if len(node.ops) != 1:
                raise Unsupported("COMPARE")
            a, b = self.value(node.left), self.value(node.comparators[0])
            op = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le,
                  ast.Gt: operator.gt, ast.GtE: operator.ge}.get(type(node.ops[0]))
            if op and type(a) is type(b) and type(a) in (int, str):
                return op(a, b)
            raise Unsupported("COMPARE")
        return super().value(node)

    def assign(self, target, value):
        if isinstance(target, ast.Tuple) and type(value) in (tuple, list) and len(target.elts) == len(value):
            if any(not isinstance(part, ast.Name) and not (self.observe and isinstance(part, ast.Attribute))
                   for part in target.elts):
                raise Unsupported("UNPACK_TARGET")
            for part, item in zip(target.elts, value, strict=True):
                self.assign(part, item)
        elif isinstance(target, ast.Attribute):
            obj = self.value(target.value)
            if type(obj) is not Receiver or target.attr.startswith("__") or target.attr in self.methods[obj.cls]:
                raise Unsupported("FIELD")
            obj.fields[target.attr] = value
        elif isinstance(target, ast.Subscript):
            obj, key = self.value(target.value), self.value(target.slice)
            self._store(target, obj, key, value)
        elif isinstance(target, ast.Name):
            self.values[target.id] = value
        else:
            raise Unsupported("TARGET")

    def _store(self, target, obj, key, value):
        if type(obj) not in (dict, list) or type(key) is not int or type(value) is not int:
            raise Unsupported("STORE")
        if type(obj) is dict and key not in obj:
            raise Unsupported("DICT_RESIZE")
        slot = key + len(obj) if type(obj) is list and key < 0 else key
        if self.observe == "contract":
            if type(obj[key]) is not int:
                raise Unsupported("STORE")
            self.effects.append({"line": target.lineno, "key": slot, "before": obj[key], "after": value})
        obj[key] = value
        self.origins[id(obj), slot] = (obj, target.lineno)
        self.writes.append((target.lineno, key, value))

    def suite(self, body):
        for stmt in body:
            if self.observe == "contract" and isinstance(stmt, ast.AugAssign):
                self.tick()
                self.trace.append(stmt.lineno)
                target = stmt.target
                if isinstance(target, ast.Subscript):
                    obj, key = self.value(target.value), self.value(target.slice)
                    if type(obj) not in (dict, list) or type(key) is not int:
                        raise Unsupported("STORE")
                    prior = obj[key]
                elif isinstance(target, ast.Name):
                    prior = self.value(target)
                else:
                    raise Unsupported("STORE")
                if type(prior) is not int:
                    raise Unsupported("STORE")
                expr = ast.copy_location(ast.BinOp(left=ast.Constant(prior), op=stmt.op, right=stmt.value), stmt)
                result = self.value(expr)
                if isinstance(target, ast.Subscript):
                    self._store(target, obj, key, result)
                else:
                    self.assign(target, result)
                continue
            if isinstance(stmt, ast.Return):
                self.tick()
                self.trace.append(stmt.lineno)
                value = None if stmt.value is None else self.value(stmt.value)
                if self.depth == 1:
                    self.return_line = stmt.lineno
                raise Return(value)
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                self.tick()
                self.trace.append(stmt.lineno)
                self.assign(stmt.target, self.value(stmt.value))
            elif isinstance(stmt, ast.Continue):
                self.tick()
                self.trace.append(stmt.lineno)
                raise Continue()
            elif isinstance(stmt, ast.For) and not stmt.orelse:
                self.tick()
                self.trace.append(stmt.lineno)
                values = self.value(stmt.iter)
                if type(values) is not tuple or len(values) > 20:
                    raise Unsupported("LOOP_LIMIT")
                for ordinal, item in enumerate(values):
                    if (self.observe == "loop" and self.depth == 1 and ordinal
                            and isinstance(stmt.target, ast.Name) and isinstance(stmt.iter, ast.Call)
                            and isinstance(stmt.iter.func, ast.Name) and stmt.iter.func.id == "range"):
                        prior = self.values[stmt.target.id]
                        if type(prior) is int and prior not in (item, values[ordinal-1]):
                            self.overwrites.append((stmt, self.trace[-1], values[ordinal-1], prior, item))
                    self.assign(stmt.target, item)
                    try:
                        self.suite(stmt.body)
                    except Continue:
                        continue
                    except Break:
                        break
            elif isinstance(stmt, ast.While) and not stmt.orelse:
                self.tick()
                self.trace.append(stmt.lineno)
                count = 0
                while self.value(stmt.test):
                    count += 1
                    if count > self.MAX_ITERATIONS:
                        raise Unsupported("LOOP_LIMIT")
                    try:
                        self.suite(stmt.body)
                    except Continue:
                        continue
                    except Break:
                        break
            elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                self.tick()
                self.trace.append(stmt.lineno)
                self.value(stmt.value)
            else:
                super().suite([stmt])

    def record_temporal(self, node):
        pass
