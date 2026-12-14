"""Bounded replay of primitive Python numeric and duration operations.

Repository expressions are AST data. Only owned primitive values and an explicit
standard-library operation table participate in replay.
"""

import ast
import math
import operator
import re
from datetime import timedelta
from itertools import islice

from app.execution.cooperative import check_stop_requested

MAX_AST = 3000
MAX_STEPS = 256
MAX_CANDIDATES = 12
PRIORITY = {"NEGATIVE_FORMAT_PRECISION": 0, "NEGATIVE_TIMEDELTA_NORMALIZATION": 1, "LARGE_INTEGER_ROUNDING": 2}
NUMERIC_TYPES = (int, float, bool)
BINOPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv,
          ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod, ast.Pow: operator.pow}
COMPARE = {ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge,
           ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.In: lambda a, b: a in b,
           ast.NotIn: lambda a, b: a not in b, ast.Is: operator.is_, ast.IsNot: operator.is_not}
BUILTINS = {"abs", "enumerate", "float", "format", "int", "isinstance", "max", "min", "str", "bool"}
MODULES = {"math": {"floor": math.floor, "log10": math.log10, "isfinite": math.isfinite},
           "datetime": {"timedelta": timedelta}}
TYPE_BINDINGS = {"int": int, "float": float, "str": str, "bool": bool, "datetime.timedelta": timedelta}
PRECISION_TEMPLATE = re.compile(r"\.%[di][eEfFgG]")
BAD_PRECISION = re.compile(r"\.(-[1-9][0-9]{0,3})[eEfFgG]")


class Unsupported(ValueError):
    pass


class Return(Exception):
    pass


class Break(Exception):
    pass


class Witness(Exception):
    def __init__(self, data):
        self.data = data


def _literal(node):
    value = ast.literal_eval(node)
    if isinstance(value, (dict, tuple, list)) and len(value) > 32:
        raise Unsupported()
    return value


def _bound(value):
    if type(value) is int and value.bit_length() > 128:
        raise Unsupported()
    if type(value) is float and not math.isfinite(value):
        raise Unsupported()
    if type(value) in (str, tuple, list, dict) and len(value) > 128:
        raise Unsupported()
    return value


def _declarations(tree):
    bindings = {}
    for stmt in tree.body:
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            for alias in stmt.names:
                token = alias.name if isinstance(stmt, ast.Import) else f"{stmt.module}.{alias.name}"
                name = alias.asname or alias.name.split(".")[0]
                if isinstance(stmt, ast.ImportFrom) and stmt.level:
                    token = None
                bindings.setdefault(name, []).append(("symbol", token))
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bindings.setdefault(stmt.name, []).append(("declaration", stmt))
        else:
            for nested in (node for node in ast.walk(stmt) if isinstance(node, (ast.Import, ast.ImportFrom))):
                for alias in nested.names:
                    bindings.setdefault(alias.asname or alias.name.split(".")[0], []).append(("unknown", None))
            for target in (node for node in ast.walk(stmt) if isinstance(node, (ast.Attribute, ast.Subscript))
                           and isinstance(node.ctx, (ast.Store, ast.Del))):
                owner = target.value
                while isinstance(owner, (ast.Attribute, ast.Subscript)):
                    owner = owner.value
                if isinstance(owner, ast.Name):
                    bindings.setdefault(owner.id, []).append(("unknown", None))
            for name in {node.id for node in ast.walk(stmt) if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)}:
                literal = stmt.value if isinstance(stmt, ast.Assign) and all(isinstance(t, ast.Name) for t in stmt.targets) else None
                bindings.setdefault(name, []).append(("literal", literal))
    return {name: records[0] if len(records) == 1 else ("unknown", None) for name, records in bindings.items()}


class Replay:
    def __init__(self, declarations, function, values, *, exact=False):
        self.declarations = declarations
        self.function = function
        self.values = dict(values)
        self.locals = set(values) | {node.id for node in ast.walk(function)
                                     if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)}
        self.exact = exact
        self.steps = MAX_STEPS
        self.trace = []
        self.branches = []
        self.conversion = None
        self.temporal = {}
        self.reached = set()

    def tick(self):
        self.steps -= 1
        if self.steps < 0:
            raise Unsupported()

    def binding(self, node):
        if isinstance(node, ast.Name) and node.id not in self.locals:
            if node.id in self.declarations:
                kind, token = self.declarations[node.id]
                return token if kind == "symbol" else None
            return node.id if node.id in BUILTINS else None
        if isinstance(node, ast.Attribute):
            module = self.binding(node.value)
            if module in MODULES and node.attr in MODULES[module]:
                return f"{module}.{node.attr}"
        return None

    def enum(self, node):
        if not isinstance(node, ast.Name) or node.id in self.locals:
            return None
        kind, definition = self.declarations.get(node.id, (None, None))
        if (kind != "declaration" or not isinstance(definition, ast.ClassDef) or definition.keywords
                or len(definition.bases) != 1 or self.binding(definition.bases[0]) != "enum.Enum"
                or any(self.binding(decorator) != "functools.total_ordering" for decorator in definition.decorator_list)):
            return None
        members, values = set(), set()
        for stmt in definition.body:
            if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name)
                    and isinstance(stmt.value, ast.Constant) and type(stmt.value.value) is int):
                members.add(stmt.targets[0].id)
                values.add(stmt.value.value)
            elif not (isinstance(stmt, ast.FunctionDef) and stmt.name == "__lt__"):
                return None
        return members if len(members) == len(values) else None

    def value(self, node):
        self.tick()
        if isinstance(node, ast.Constant) and type(node.value) in (*NUMERIC_TYPES, str, type(None)):
            return _bound(node.value)
        if isinstance(node, ast.Name):
            if node.id in self.values:
                return self.values[node.id]
            if node.id not in self.locals:
                kind, literal = self.declarations.get(node.id, (None, None))
                if kind == "literal" and literal is not None:
                    return _literal(literal)
            raise Unsupported()
        if isinstance(node, (ast.Tuple, ast.List)):
            items = [self.value(item) for item in node.elts]
            return _bound(tuple(items) if isinstance(node, ast.Tuple) else items)
        if isinstance(node, ast.IfExp):
            return self.value(node.body if self.value(node.test) else node.orelse)
        if isinstance(node, ast.BoolOp):
            for item in node.values:
                result = self.value(item)
                if bool(result) == isinstance(node.op, ast.Or):
                    break
            return result
        if isinstance(node, ast.UnaryOp):
            result = self.value(node.operand)
            if isinstance(node.op, ast.Not):
                return not result
            if type(result) in NUMERIC_TYPES and isinstance(node.op, (ast.USub, ast.UAdd)):
                return -result if isinstance(node.op, ast.USub) else +result
        if isinstance(node, ast.BinOp):
            left, right = self.value(node.left), self.value(node.right)
            if isinstance(node.op, ast.Mod) and type(left) is str and PRECISION_TEMPLATE.fullmatch(left) and type(right) is int:
                return _bound(left % right)
            if type(left) in NUMERIC_TYPES and type(right) in NUMERIC_TYPES and type(node.op) in BINOPS:
                if isinstance(node.op, ast.Pow) and (abs(right) > 128 or abs(left) > 1 << 20):
                    raise Unsupported()
                return _bound(BINOPS[type(node.op)](left, right))
        if isinstance(node, ast.Compare):
            left = self.value(node.left)
            for op, rhs in zip(node.ops, node.comparators, strict=True):
                right = self.value(rhs)
                if type(op) not in COMPARE:
                    raise Unsupported()
                if isinstance(op, (ast.Is, ast.IsNot)) and not (left is None or right is None or type(left) is bool or type(right) is bool):
                    raise Unsupported()
                if not COMPARE[type(op)](left, right):
                    return False
                left = right
            return True
        if isinstance(node, ast.Attribute):
            members = self.enum(node.value)
            if members is not None and node.attr in members:
                return ("enum", node.value.id, node.attr)
            value = self.value(node.value)
            if type(value) is timedelta and node.attr in {"days", "seconds", "microseconds"}:
                return getattr(value, node.attr)
        if isinstance(node, ast.Subscript):
            key = self.value(node.slice)
            members = self.enum(node.value)
            if members is not None and type(key) is str and key in members:
                return ("enum", node.value.id, key)
            collection = self.value(node.value)
            if type(collection) in (tuple, list, str, dict):
                return _bound(collection[key])
        if isinstance(node, ast.Call):
            return self.call(node)
        raise Unsupported()

    def call(self, node):
        name = self.binding(node.func)
        if node.keywords:
            raise Unsupported()
        if name == "isinstance" and len(node.args) == 2:
            expected = TYPE_BINDINGS.get(self.binding(node.args[1]))
            if expected is not None:
                return isinstance(self.value(node.args[0]), expected)
        if isinstance(node.func, ast.Attribute) and node.func.attr == "upper" and not node.args:
            value = self.value(node.func.value)
            if type(value) is str:
                return _bound(value.upper())
        values = [self.value(arg) for arg in node.args]
        if name in {"int", "float", "abs"} and len(values) == 1:
            item = values[0]
            if type(item) in NUMERIC_TYPES:
                if name == "float" and type(item) is int and float(item) != item:
                    if self.conversion is not None:
                        raise Unsupported()
                    self.conversion = (node.lineno, item, int(float(item)))
                    self.reached.add(("LARGE_INTEGER_ROUNDING", node.lineno))
                    if self.exact:
                        return item
                return _bound({"int": int, "float": float, "abs": abs}[name](item))
            if name == "abs" and type(item) is timedelta:
                return abs(item)
        if name in {"min", "max"} and values and all(type(item) in NUMERIC_TYPES for item in values):
            return min(values) if name == "min" else max(values)
        if (name == "enumerate" and 1 <= len(values) <= 2 and type(values[0]) in (str, tuple, list)
                and len(values[0]) <= 20 and (len(values) == 1 or type(values[1]) is int)):
            return tuple(enumerate(*values))
        if name and name.startswith("math.") and len(values) == 1 and type(values[0]) in NUMERIC_TYPES:
            return _bound(MODULES["math"][name.split(".")[1]](values[0]))
        if name == "format" and len(values) == 2 and type(values[0]) in NUMERIC_TYPES and type(values[1]) is str:
            self.reached.add(("NEGATIVE_FORMAT_PRECISION", node.lineno))
            match = BAD_PRECISION.fullmatch(values[1])
            if match:
                try:
                    format(*values)
                except ValueError:
                    raise Witness({"code": "NEGATIVE_FORMAT_PRECISION", "line": node.lineno,
                                   "precision": int(match[1])}) from None
            if re.fullmatch(r"\.[0-9]{1,2}[eEfFgG]", values[1]):
                return _bound(format(*values))
        raise Unsupported()

    def assign(self, target, value):
        if isinstance(target, ast.Name):
            self.values[target.id] = value
        elif isinstance(target, ast.Tuple) and type(value) is tuple and len(target.elts) == len(value):
            for part, item in zip(target.elts, value, strict=True):
                self.assign(part, item)
        else:
            raise Unsupported()

    def suite(self, body):
        for stmt in body:
            self.tick()
            self.trace.append(stmt.lineno)
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
                continue
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                self.assign(stmt.targets[0], self.value(stmt.value))
                self.record_temporal(stmt.value)
            elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
                expr = ast.BinOp(left=stmt.target, op=stmt.op, right=stmt.value)
                self.assign(stmt.target, self.value(expr))
            elif isinstance(stmt, ast.If):
                taken = bool(self.value(stmt.test))
                self.branches.append((stmt.lineno, taken, len(self.trace)))
                self.suite(stmt.body if taken else stmt.orelse)
            elif isinstance(stmt, ast.For) and not stmt.orelse:
                values = self.value(stmt.iter)
                if type(values) is not tuple or len(values) > 20:
                    raise Unsupported()
                for item in values:
                    self.assign(stmt.target, item)
                    try:
                        self.suite(stmt.body)
                    except Break:
                        break
            elif isinstance(stmt, ast.Break):
                raise Break()
            elif isinstance(stmt, ast.Return):
                raise Return(self.result(stmt.value))
            elif not isinstance(stmt, ast.Pass):
                raise Unsupported()

    def result(self, node):
        return self.value(node) if node is not None else None

    def record_temporal(self, node):
        if (not isinstance(node, ast.Call) or self.binding(node.func) != "abs" or len(node.args) != 1
                or not isinstance(attr := node.args[0], ast.Attribute) or attr.attr not in {"days", "seconds"}
                or not isinstance(attr.value, ast.Name)):
            return
        delta = self.value(attr.value)
        if type(delta) is not timedelta:
            return
        self.reached.add(("NEGATIVE_TIMEDELTA_NORMALIZATION", node.lineno))
        fields = self.temporal.setdefault((attr.value.id, delta), {})
        fields[attr.attr] = node.lineno
        if len(fields) == 2 and delta < timedelta():
            exact = abs(delta)
            observed = (abs(delta.days), abs(delta.seconds))
            expected = (exact.days, exact.seconds)
            if observed != expected:
                first, second = sorted(fields.values())
                raise Witness({"code": "NEGATIVE_TIMEDELTA_NORMALIZATION", "line": first,
                               "paired_line": second, "input_seconds": delta.total_seconds(),
                               "observed_components": list(observed), "magnitude_components": list(expected)})

    def run(self):
        try:
            self.suite(self.function.body)
        except Witness as found:
            return found.data
        except (Unsupported, Return, Break, ValueError, TypeError, ArithmeticError, KeyError, IndexError, RecursionError):
            pass
        return None


def duration_candidate(fn):
    """Require an explicit, directionless magnitude contract for timedelta input."""
    if not isinstance(fn, ast.FunctionDef) or fn.name.startswith("_") or fn.decorator_list:
        return False
    args = fn.args
    if not args.args or args.posonlyargs or args.kwonlyargs or args.vararg or args.kwarg:
        return False
    doc = " ".join((ast.get_docstring(fn) or "").lower().split())
    if not doc or len(doc) > 4096 or "elapsed" not in doc:
        return False
    parameter = re.escape(args.args[0].arg.lower())
    return bool(re.search(rf"\b{parameter}\s*\((?:datetime\.)?timedelta(?:\)|,)", doc)
                and re.search(r"\b(?:without tense|does not add tense|independent of (?:sign|direction))\b", doc)
                and not re.search(r"\b(?:positive|nonnegative|negative|signed|except|only|must|precondition|"
                                  r"asymmetric|future|past|reject|unsigned|before|after|non-negative|requires?)\b", doc))


class _DurationReplay(Replay):
    """Continue beyond a representation mismatch to a bounded return site."""

    def record_temporal(self, node):
        try:
            super().record_temporal(node)
        except Witness as violation:
            self.mismatch = violation.data

    def call(self, node):
        if self.exact and self.binding(node.func) == "abs" and not node.keywords and len(node.args) == 1:
            attr = node.args[0]
            if (isinstance(attr, ast.Attribute) and attr.attr in {"days", "seconds"}
                    and isinstance(attr.value, ast.Name)):
                delta = self.value(attr.value)
                if type(delta) is timedelta:
                    self.intervened.append(node.lineno)
                    return getattr(abs(delta), attr.attr)
        return super().call(node)

    def result(self, node):
        wrapper = None
        if isinstance(node, ast.Call):
            if (not isinstance(node.func, ast.Name) or node.func.id in self.locals
                    or len(node.args) != 1 or node.keywords):
                raise Unsupported()
            wrapper, node = node.func.id, node.args[0]
        if not isinstance(node, ast.Constant) or type(node.value) is not str:
            raise Unsupported()
        match = re.fullmatch(r"(?:an?|one|1) (second|minute|hour|day|week)", node.value.lower())
        if not match:
            raise Unsupported()
        return wrapper, int(timedelta(**{match[1]+"s": 1}).total_seconds())


def _duration_violation(fn, declarations, resolve, seconds):
    args = fn.args
    domain = args.args[0].annotation
    variants = (domain.left, domain.right) if (isinstance(domain, ast.BinOp)
                                                and isinstance(domain.op, ast.BitOr)) else (domain,)
    binding = Replay(declarations, fn, {})
    if (domain is not None and not any(binding.binding(hint) == "datetime.timedelta" for hint in variants)
            or fn.returns is not None and binding.binding(fn.returns) != "str"):
        return
    if (len(args.defaults) != len(args.args)-1 or len(args.args) > 5
            or any(not isinstance(d, ast.Constant) or type(d.value) not in {bool, str, int, type(None)}
                   for d in args.defaults)
            or any(isinstance(n, (ast.Yield, ast.YieldFrom, ast.Nonlocal, ast.Global, ast.NamedExpr,
                                   ast.AsyncFunctionDef, ast.ClassDef, ast.Import, ast.ImportFrom, ast.Delete))
                   or isinstance(n, ast.FunctionDef) and n is not fn for n in ast.walk(fn))):
        return
    data = {p.arg: d.value for p, d in zip(args.args[1:], args.defaults, strict=True)}
    runs, results = [], []
    for signed, intervene in ((-seconds, False), (seconds, False), (-seconds, True)):
        values = {args.args[0].arg: timedelta(seconds=signed), **data}
        run = _DurationReplay(declarations, fn, values, exact=intervene)
        run.mismatch = None
        run.intervened = []
        try:
            run.suite(fn.body)
        except Return as end:
            results.append(end.args[0])
            runs.append(run)
        else:
            return
    mismatch = runs[0].mismatch
    if (not mismatch or mismatch["input_seconds"] != -seconds or runs[1].mismatch
            or runs[2].intervened != [mismatch["line"], mismatch["paired_line"]]):
        return
    wrapper, observed = results[0]
    # Independent of Python's normalized days and seconds, the specified
    # elapsed magnitude is the absolute difference of two instants.
    expected = abs(int(mismatch["input_seconds"]))
    if observed == expected or results[1:] != [(wrapper, expected)] * 2:
        return
    support = {}
    if wrapper and (not resolve or not (support := resolve(wrapper))):
        return
    return dict(**mismatch, function=fn.name, actual_seconds=observed, expected_seconds=expected,
                contract=dict(kind=mismatch["code"], start=fn.body[0].lineno, end=fn.body[0].end_lineno,
                              example=fn.lineno),
                returns=[run.trace[-1] for run in runs], traces=[run.trace for run in runs],
                guards=[line for line, _, _ in runs[0].branches], support=support, unsupported=[],
                assumptions=["Ordinary module bindings and a fresh thread with the default locale"]
                            if support else ["Ordinary module bindings"])


def duration_observations(tree, resolve=None):
    from app.agent_runtime.deepresolve_function_scope import passive_signature
    from app.agent_runtime.deepresolve_output import _compiles

    candidates = [fn for fn in tree.body if duration_candidate(fn)]
    if not candidates or not _compiles(tree):
        return
    declarations = _declarations(tree)
    if "*" in declarations or "__builtins__" in declarations:
        return
    for stmt in tree.body:
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            continue
        if isinstance(stmt, ast.FunctionDef) and not stmt.decorator_list and passive_signature(stmt):
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
            continue
        if isinstance(stmt, ast.Assign) and all(isinstance(k, ast.Name) for k in stmt.targets):
            try:
                ast.literal_eval(stmt.value)
            except (ValueError, TypeError, RecursionError, SyntaxError):
                return
            continue
        if isinstance(stmt, ast.ClassDef) and Replay(declarations, tree, {}).enum(ast.Name(id=stmt.name)):
            continue
        return
    for fn in candidates[:MAX_CANDIDATES]:
        if declarations.get(fn.name) != ("declaration", fn):
            continue
        for seconds in (1, 60, 3600):
            check_stop_requested()
            try:
                proof = _duration_violation(fn, declarations, resolve, seconds)
                if proof and bool(proof["support"]) == bool(resolve) and valid_numeric_witness(
                        dict(proof, dependency_lines=proof["traces"][0]), fn.end_lineno):
                    yield proof
                    break
            except (Unsupported, Break, ArithmeticError, LookupError, TypeError, ValueError, RecursionError):
                continue


def _samples(function, codes):
    args = (*function.args.posonlyargs, *function.args.args)
    if not 1 <= len(args) <= 4 or function.args.vararg or function.args.kwarg or function.args.kwonlyargs:
        return
    defaults = [1] * (len(args) - len(function.args.defaults))
    for node in function.args.defaults:
        if not isinstance(node, ast.Constant) or type(node.value) not in (*NUMERIC_TYPES, str, type(None)):
            return
        defaults.append(node.value)
    seeds = [tuple(defaults)]
    if "NEGATIVE_FORMAT_PRECISION" in codes:
        for quantity in (1, 10, 100, 1000):
            for precision in (0, 1, 2):
                tail = [precision if type(default) is int else default for default in defaults[1:]]
                seeds.append((quantity, *tail))
    if "LARGE_INTEGER_ROUNDING" in codes:
        boundaries = []
        radices = {node.value for node in ast.walk(function) if isinstance(node, ast.Constant)
                   and type(node.value) is int and 2 <= node.value <= 4096}
        for base in sorted(radices)[:8]:
            for exponent in range(2, 25):
                boundary = base ** exponent
                if boundary.bit_length() > 110:
                    break
                if boundary >= 1 << 53:
                    boundaries.append(boundary)
        for offset in (0, -1, 1):
            seeds.extend((boundary + offset, *defaults[1:]) for boundary in boundaries)
    if "NEGATIVE_TIMEDELTA_NORMALIZATION" in codes:
        seeds.extend((timedelta(seconds=seconds), *defaults[1:]) for seconds in (-1, -60, -3601, -86401))
    for seed in islice(dict.fromkeys(seeds), 256):
        yield {arg.arg: value for arg, value in zip(args, seed, strict=True)}


def numeric_witnesses(source):
    """Return bounded evidence and anchor dispositions for supported failure classes."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, RecursionError):
        return [], []
    if len(list(islice(ast.walk(tree), MAX_AST + 1))) > MAX_AST:
        return [], []
    if any(isinstance(node, ast.ImportFrom) and any(alias.name == "*" for alias in node.names) for node in tree.body):
        return [], []
    declarations = _declarations(tree)
    plans = []
    for function in (node for node in tree.body if isinstance(node, ast.FunctionDef) and not node.decorator_list):
        nodes = list(ast.walk(function))
        if any(isinstance(node, (ast.Global, ast.Nonlocal)) for node in nodes):
            continue
        candidates = set()
        for node in (item for item in nodes if isinstance(item, ast.Call) and isinstance(item.func, ast.Name)):
            if node.func.id == "format" and len(node.args) == 2 and isinstance(node.args[1], ast.BinOp):
                candidates.add(("NEGATIVE_FORMAT_PRECISION", node.lineno))
            elif node.func.id == "float" and len(node.args) == 1 and isinstance(node.args[0], ast.Name):
                candidates.add(("LARGE_INTEGER_ROUNDING", node.lineno))
            elif (node.func.id == "abs" and len(node.args) == 1 and isinstance(node.args[0], ast.Attribute)
                  and node.args[0].attr in {"days", "seconds"}):
                candidates.add(("NEGATIVE_TIMEDELTA_NORMALIZATION", node.lineno))
        if candidates:
            plans.append((function, sorted(candidates, key=lambda item: (PRIORITY[item[0]], item[1]))))
    # Specific operation shapes get a share of the bounded replay budget even
    # when inexpensive casts appear earlier in the source file.
    plans.sort(key=lambda plan: (PRIORITY[plan[1][0][0]], plan[0].lineno))
    witnesses, dispositions = [], []
    for function, candidates in plans:
        remaining = MAX_CANDIDATES - len(dispositions)
        if remaining <= 0:
            dispositions.append({"line": function.lineno, "code": "NUMERIC_ANCHOR_BUDGET", "state": "BUDGET_LIMIT"})
            break
        omitted = len(candidates) > remaining
        candidates = set(candidates[:remaining])
        reached, found_at = set(), set()
        codes = {code for code, _ in candidates}
        for values in _samples(function, codes):
            check_stop_requested()
            replay = Replay(declarations, function, values)
            witness = replay.run()
            trace = replay.trace
            reached.update(replay.reached)
            if replay.conversion and replay.branches:
                narrowed_at, original, converted = replay.conversion
                exact = Replay(declarations, function, values, exact=True)
                exact.run()
                if exact.conversion == replay.conversion:
                    for (line, actual, stop), (exact_line, alternative, _) in zip(replay.branches, exact.branches):
                        if line != exact_line:
                            break
                        if actual != alternative:
                            if witness is None and line > narrowed_at:
                                witness = {"code": "LARGE_INTEGER_ROUNDING", "line": narrowed_at, "comparison_line": line,
                                           "original_integer": str(original), "rounded_integer": str(converted),
                                           "observed_branch": actual, "exact_branch": alternative}
                                trace = trace[:stop]
                            break
            if witness is None:
                continue
            identity = witness["code"], witness["line"]
            if identity not in candidates or identity in found_at:
                continue
            found_at.add(identity)
            witness["function"] = function.name
            witness["inputs"] = [str(item) if type(item) is int and abs(item) >= 2**53 else item
                                 if type(item) in (*NUMERIC_TYPES, type(None)) else {"timedelta_seconds": item.total_seconds()}
                                 if type(item) is timedelta else {"use_declared_default": True} for item in values.values()]
            witness["dependency_lines"] = sorted(set(trace) - {witness["line"]})
            witnesses.append(witness)
            if found_at == candidates:
                break
        for code, line in sorted(candidates, key=lambda item: (item[1], item[0])):
            state = "WITNESS" if (code, line) in found_at else "NO_WITNESS" if (code, line) in reached else "NOT_REACHED"
            dispositions.append({"line": line, "code": code, "state": state})
        if omitted:
            dispositions.append({"line": function.lineno, "code": "NUMERIC_ANCHOR_BUDGET", "state": "BUDGET_LIMIT"})
            break
    return witnesses, dispositions


def valid_numeric_witness(witness, line_count):
    """Check numeric invariants independently of AST path exploration."""
    if not (1 <= witness["line"] <= line_count and all(1 <= line <= line_count for line in witness["dependency_lines"])):
        return False
    code = witness["code"]
    if code == "NEGATIVE_FORMAT_PRECISION":
        return -9999 <= witness["precision"] < 0
    if code == "LARGE_INTEGER_ROUNDING":
        integer = int(witness["original_integer"])
        return (abs(integer) >= 2**53 and int(float(integer)) == int(witness["rounded_integer"]) != integer
                and witness["observed_branch"] != witness["exact_branch"]
                and witness["comparison_line"] in witness["dependency_lines"])
    if code == "NEGATIVE_TIMEDELTA_NORMALIZATION":
        delta = timedelta(seconds=witness["input_seconds"])
        magnitude = abs(delta)
        return (delta < timedelta() and witness["paired_line"] in witness["dependency_lines"]
                and witness["observed_components"] == [abs(delta.days), abs(delta.seconds)]
                and witness["magnitude_components"] == [magnitude.days, magnitude.seconds]
                and witness["observed_components"] != witness["magnitude_components"])
    return False
