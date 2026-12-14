"""Source-bound Python observations and independent arithmetic and control-flow checks."""

import ast
import hashlib
import json
import math
import operator
import re
import sys
from dataclasses import dataclass
from doctest import DocTestParser
from itertools import islice, pairwise

from app.agent_runtime.deepresolve_function_scope import integer_signature
from app.agent_runtime.deepresolve_path_witness import MAX_VALUE

MAX_OBSERVATIONS = 4
MAX_EXAMPLE_BYTES = 4096
MAX_EXAMPLE_STRING = 64


@dataclass(frozen=True)
class OutputObservation:
    function: str
    line: int
    witness: dict


def _split_receiver(node):
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "splitlines" and isinstance(node.func.value, ast.Name)):
        return None
    if not node.args and not node.keywords:
        return node.func.value.id
    values = node.args if not node.keywords else [item.value for item in node.keywords]
    if (len(values) == 1 and isinstance(values[0], ast.Constant) and values[0].value is False
            and (not node.keywords or not node.args and node.keywords[0].arg == "keepends")):
        return node.func.value.id
    return None


def _body(nodes):
    if (nodes and isinstance(nodes[0], ast.Expr) and isinstance(nodes[0].value, ast.Constant)
            and type(nodes[0].value.value) is str):
        return nodes[0], nodes[1:]
    return None, nodes


def _literal_contracts(fn, doc, kind):
    if doc is None or len(doc.value.value) > MAX_EXAMPLE_BYTES:
        return None
    try:
        examples = DocTestParser().get_examples(doc.value.value)
    except ValueError:
        return None
    if len(examples) > 8:
        return None
    contracts = {}
    for example in examples:
        # Doctest examples share a namespace. An opaque example could rebind
        # the function or change how any following expectation is evaluated.
        if example.options or len(example.source) > 256 or len(example.want) > 256:
            return None
        try:
            expression = ast.parse(example.source.strip(), mode="eval").body
            expected = ast.parse(example.want.strip(), mode="eval").body
        except (SyntaxError, ValueError):
            return None
        if not (isinstance(expression, ast.Call) and isinstance(expression.func, ast.Name)
                and expression.func.id == fn.name and len(expression.args) == 1 and not expression.keywords
                and isinstance(expression.args[0], ast.Constant) and isinstance(expected, ast.Constant)):
            return None
        value, expected = expression.args[0].value, expected.value
        if type(value) is not kind or type(expected) is not kind:
            return None
        if kind is str and max(len(value), len(expected)) > MAX_EXAMPLE_STRING:
            return None
        if kind is int and max(abs(value), abs(expected)) > MAX_VALUE:
            return None
        if value in contracts and contracts[value] != expected:
            return None
        contracts[value] = expected
    return contracts


def _utf8_header(raw):
    # Accept an explicit UTF-8 cookie without consulting arbitrary codecs.
    return all(b"coding" not in line or re.fullmatch(
        rb"[ \t]*#[ \t]*(?:-\*-[ \t]*)?coding[:=][ \t]*(?i:utf-8)(?:[ \t]*-\*-)?[ \t\r]*", line
    ) for line in raw.split(b"\n", 2)[:2])


def _attested_module(raw, source, revision):
    if (not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", revision)
            or source.language != "python" or source.start != 1 or not source.projection
            or source.end != raw.count(b"\n") + int(not raw.endswith(b"\n"))
            or hashlib.sha256(raw).hexdigest() != source.sha256):
        return None
    digest = hashlib.sha1 if len(source.blob) == 40 else hashlib.sha256
    if digest(b"blob %d\0" % len(raw) + raw).hexdigest() != source.blob:
        return None
    try:
        if not _utf8_header(raw):
            return None
        return ast.parse(raw.decode("utf-8"))
    except (SyntaxError, ValueError, TypeError, OverflowError, RecursionError, LookupError):
        return None


def duplicate_binding(nodes):
    """Only repeated explicit names in one call or one signature."""
    for node in nodes:
        if isinstance(node, ast.Call):
            names = node.keywords
            kind = "keyword"
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            args = node.args
            names = (*args.posonlyargs, *args.args, args.vararg, *args.kwonlyargs, args.kwarg)
            kind = "parameter"
        else:
            continue
        seen = {}
        for item in names:
            if item is None or item.arg is None:
                continue
            if item.arg in seen:
                return kind, item.arg, seen[item.arg], item.lineno, item.col_offset
            seen[item.arg] = item.lineno
    return None


def binding_diagnostic(text, candidate):
    """Require the compiler to independently identify the same binding and byte column."""
    raw = text.encode("utf-8")
    if not candidate or len(raw) > 65536 or not _utf8_header(raw) or "\ufffd" in text:
        return False
    kind, name, _, line, column = candidate
    diagnostic = (f"keyword argument repeated: {name}" if kind == "keyword"
                  else f"duplicate argument '{name}' in function definition")
    try:
        compile(text, "<verified-source>", "exec", dont_inherit=True, optimize=0)
    except SyntaxError as error:
        # These compiler diagnostics carry the AST byte offset, one-based.
        # Fail closed on a different offset convention or diagnostic.
        return error.msg == diagnostic and error.lineno == line and error.offset == column + 1
    except (ValueError, OverflowError, RecursionError):
        return False
    return False


def binding_certificate(raw, source, revision, candidate):
    """Require the independent compiler diagnostic on the exact pinned source. Never run code."""
    if not candidate or len(raw) > 65536 or not source.path.endswith(".py"):
        return None
    module = _attested_module(raw, source, revision)
    if (module is None or duplicate_binding(ast.walk(module)) != candidate
            or not binding_diagnostic(raw.decode("utf-8"), candidate)):
        return None
    kind, _, first, line, column = candidate
    return {"revision": revision, "path": source.path, "blob": source.blob, "sha256": source.sha256,
            "contract": {"kind": "PYTHON_BINDING_UNIQUENESS", "start": first, "end": line,
                         "binding": kind, "authority": sys.implementation.name,
                         "version": list(sys.version_info[:3])},
            "initial_state": "module compilation", "path_lines": [first, line],
            "uncaught": "SyntaxError", "column": column,
            "assumptions": ["Source used as a Python module on the recorded interpreter"],
            "unsupported": []}


def _range_contract(cls):
    """Recognize an explicit point setter and a named half-open reduction, never a class name."""
    methods = [item for item in cls.body if isinstance(item, ast.FunctionDef)]
    initial, setters, readers = [], [], []
    for fn in methods:
        args = fn.args.args[1:]
        doc = ast.get_docstring(fn) or ""
        if not doc.strip() or fn.decorator_list or fn.args.defaults:
            continue
        lines = [line.strip() for line in doc.splitlines() if line.strip()]
        if fn.name == "__init__" and len(args) == 1:
            if not isinstance(args[0].annotation, ast.Name) or args[0].annotation.id != "int":
                continue
            size_spec = rf"{re.escape(args[0].arg)}:\s*(?i:(?:size|length) of (?:the )?(?:array|sequence|list))"
            descriptions = [s for s in lines if s not in {"Parameters:", "Returns:", "None"}]
            if descriptions and re.fullmatch(r"Create empty [\w ]+ with specified size", descriptions[0]):
                descriptions.pop(0)
            if len(descriptions) == 1 and re.fullmatch(size_spec, descriptions[0]):
                initial.append(fn)
            continue
        if len(args) != 2 or not all(isinstance(a.annotation, ast.Name) and a.annotation.id == "int" for a in args):
            continue
        a, b = (re.escape(arg.arg) for arg in args)
        if re.fullmatch(rf"(?i:set) {a} (?i:to) {b}(?: in O\([\w ^()+*]+\))?\.?", lines[0]):
            allowed = {"Parameters:", "Returns:", "None", f"{a}: index to update", f"{b}: value to set"}
            if all(line in allowed for line in lines[1:]):
                setters.append(fn)
        match = re.fullmatch(rf"(?i:(maximum|minimum|sum)(?: value)? of (?:the )?range) \[{a},\s*{b}\)\.?", lines[-1])
        if match and isinstance(fn.returns, ast.Name) and fn.returns.id == "int":
            op = match[1].lower()
            allowed = {"Parameters:", "Returns:", f"{a}: left index of query range (inclusive)",
                       f"{b}: right index of query range (exclusive)"}
            if all(line in allowed or re.fullmatch(rf"Answer the query of {op} range \[\w+,\s*\w+\) in O\([\w ^()+*]+\)", line)
                   for line in lines[:-1]):
                readers.append((fn, op))
    if len(initial) == len(setters) == len(readers) == 1:
        return initial[0], setters[0], *readers[0]
    return None


def _range_examples(cls, init, setter, reader, op):
    """Only seed sizes and values from literal constructor/update calls on the same object."""
    doc = ast.get_docstring(cls)
    if not doc or len(doc) > MAX_EXAMPLE_BYTES or re.search(r"(?i)one[- ]based|1[- ]based", doc):
        return
    seed = None
    seeds = []
    known = {}
    for ex in DocTestParser().parse(doc):
        if isinstance(ex, str):
            # Do not infer that a free-form condition on the class is harmless.
            for line in map(str.strip, ex.splitlines()):
                if not line or re.fullmatch(r"-+|More info: https?://\S+", line):
                    continue
                if (line.replace(" ", "") != cls.name
                        and not (ast.get_docstring(init) or "").startswith(f"Create empty {line} with specified size\n")):
                    return
            continue
        if ex.options or len(ex.source) > 256:
            return
        statement, = ast.parse(ex.source).body
        match statement:
            case ast.Assign(targets=[ast.Name(id=alias)], value=ast.Call(
                    func=ast.Name(id=name), args=[ast.Constant(value=size)], keywords=[])):
                if name != cls.name or type(size) is not int or size <= 0 or ex.want:
                    return
                seed = alias, size
                known.clear()
            case ast.Expr(value=ast.Call(func=ast.Attribute(value=ast.Name(id=owner), attr=method),
                    args=[ast.Constant(value=index), ast.Constant(value=value)], keywords=[])):
                if not seed or owner != seed[0] or type(index) is not int or type(value) is not int or not 0 <= index < seed[1]:
                    return
                if method == setter.name and not ex.want:
                    known[index] = value
                    if seed[1] <= 16 and 0 < value <= MAX_VALUE:
                        seeds.append((seed[1], value))
                elif method == reader.name and index < value <= seed[1] and re.fullmatch(r"-?\d+", ex.want.strip()):
                    # Reject examples inconsistent with even a zero-filled
                    # array. Never rely on padding for the proof itself.
                    items = [v for k, v in known.items() if index <= k < value]
                    if len(items) < value - index:
                        items.append(0)
                    if {"maximum": max, "minimum": min, "sum": sum}[op](items) != int(ex.want):
                        return
                else:
                    return
            case _:
                return
    yield from seeds


def range_violation(raw, source, revision, tree, limitations):
    """Bind the shared range proof to the immutable investigation snapshot."""
    if len(raw) > 65536 or not _range_candidate(tree):
        return None
    module = _attested_module(raw, source, revision)
    if module is not None and (proof := range_observation(module, limitations)):
        return dict(revision=revision, path=source.path, blob=source.blob, sha256=source.sha256, **proof)
    return None


def _range_candidate(module):
    classes = [c for c in module.body if isinstance(c, ast.ClassDef)]
    return len(classes) == 1 and bool(ast.get_docstring(classes[0])) and _range_contract(classes[0])


def range_observation(module, limitations):
    """Bounded point updates and a documented query. Publication must recheck the source."""
    from app.agent_runtime.deepresolve_frames import FrameReplay
    from app.agent_runtime.deepresolve_function_scope import MAX_MODULE_NODES
    from app.agent_runtime.deepresolve_numeric_witness import Unsupported

    contract = _range_candidate(module)
    if not contract or next(islice(ast.walk(module), MAX_MODULE_NODES, None), None) is not None:
        return None
    # A module-level precondition can restrict otherwise plausible class examples.
    if ast.get_docstring(module) or duplicate_binding(ast.walk(module)):
        return None
    try:
        compile(module, "<verified-source>", "exec", dont_inherit=True, optimize=0)
        cls, = [c for c in module.body if isinstance(c, ast.ClassDef)]
        init, setter, reader, op = contract
        if any(re.search(r"\b(?:unless|except|invalid|undefined|restricted|requires?|only|must|reserved|unsupported)\b",
                         ast.get_docstring(item) or "", re.I) for item in (cls, init, setter, reader)):
            return None
        reducer = {"maximum": max, "minimum": min, "sum": sum}[op]
        for size, value in list(dict.fromkeys(_range_examples(cls, init, setter, reader, op)))[:8]:
            # Overwrite every cell. No assumption about initialization or zero padding.
            spec = [value] * size
            expected = reducer(spec)
            if type(expected) is not int or expected != (size * value if op == "sum" else value):
                raise Unsupported("CONTRACT_POSTCONDITION")
            calls = [dict(line=init.lineno, args=[size])]
            calls.extend(dict(line=setter.lineno, args=[i, item]) for i, item in enumerate(spec))
            calls.append(dict(line=reader.lineno, args=[0, size]))

            def replay(override=None, *, size=size, spec=spec):
                machine = FrameReplay(module)
                receiver = machine.construct(cls.name, [size])
                for i, item in enumerate(spec):
                    if machine.method(receiver, setter.name, [i, item]) is not None:
                        raise Unsupported("SETTER_RETURN")
                machine.reads.clear()
                machine.read_override = override
                return machine, machine.method(receiver, reader.name, [0, size])

            machine, actual = replay()
            if type(actual) is not int or actual == expected:
                continue
            # One bounded intervention, never used to decide whether a defect exists.
            # Reading the same number as the result is not proof of influence.
            influential = None
            for ordinal, edge in enumerate(machine.reads, 1):
                if edge["value"] != actual:
                    continue
                try:
                    trial, result = replay((ordinal, edge, expected))
                    if trial.read_override is None and type(result) is int and result == expected:
                        influential = edge
                except (Unsupported, ValueError, TypeError, IndexError, KeyError, ArithmeticError, RecursionError):
                    pass
                break
            return dict(influential_read=influential,
                        function=reader.name, line=machine.return_line, calls=calls,
                        contract=dict(kind="DOCUMENTED_RANGE_REDUCTION", operation=op,
                                      start=reader.body[0].lineno, end=reader.body[0].end_lineno,
                                      setter=setter.body[0].lineno, constructor=init.body[0].lineno),
                        actual=actual, expected=expected, path_lines=machine.trace, writes=machine.writes,
                        reads=machine.reads, peak_depth=machine.peak, steps=machine.MAX_FUEL-machine.steps,
                        depth_limit=machine.MAX_DEPTH, step_limit=machine.MAX_FUEL,
                        assumptions=["Direct serial calls on a fresh instance with standard builtins"],
                        unsupported=[])
    except (Unsupported, ValueError, TypeError, KeyError, IndexError, ArithmeticError, RecursionError, SyntaxError) as exc:
        limitations.append("RECEIVER_" + (str(exc) if isinstance(exc, Unsupported) and exc.args else "UNSUPPORTED"))
    return None


def _fits_points(expression, points):
    """Validate a small exact polynomial, without evaluating an example as Python."""
    if type(expression) is not str or len(expression) > 256:
        return False
    equation = re.fullmatch(r"[a-zA-Z]\(x\)=(.+)", expression.replace(" ", ""))
    if not equation:
        return False
    coefficients = {}
    for term in re.sub(r"(?<=[x0-9])-(?=[x0-9])", "+-", equation[1]).split("+"):
        monomial = re.fullmatch(r"x\^([0-9])\*(-?[0-9]{1,9})(?:\.0+)?", term)
        if monomial:
            degree, coefficient = map(int, monomial.groups())
        elif standard := re.fullmatch(r"(-?[0-9]{1,9})(?:\.0+)?(?:\*x(?:\^([0-9]))?)?", term):
            coefficient = int(standard[1])
            degree = int(standard[2] or ("1" if "x" in term else "0"))
        else:
            return False
        if degree >= len(points) or degree in coefficients:
            return False
        coefficients[degree] = coefficient
    return all(sum(c * x**d for d, c in coefficients.items()) == y for x, y in points)


def _interpolation_example(fn):
    """Require a point schema and consistent constant AND nonconstant worked fits."""
    doc = ast.get_docstring(fn, clean=False)
    if (not doc or len(doc.encode()) > MAX_EXAMPLE_BYTES or "polynomial" not in doc.lower()
            or len(fn.args.args) != 1 or fn.args.defaults
            or not fn.args.args[0].annotation or ast.unparse(fn.args.args[0].annotation) != "list[list[int]]"
            or not fn.returns or ast.unparse(fn.returns) != "str"):
        return None
    parts = DocTestParser().parse(doc)
    prose = " ".join(p for p in parts if isinstance(p, str)).lower()
    # An extra qualifier, domain restriction or unknown prose is not a contract.
    if (re.search(r"[<>=≠≤≥]", prose) or not re.search(r"\[\s*x\s*,\s*y\s*\]", prose)
            or not re.search(r"\bpoints?\b", prose)
            or not re.search(r"\b(?:fit|fitting|interpolating) polynomial\b|\bfit a polynomial\b", doc.lower())):
        return None
    vocabulary = {"a", "an", "the", "is", "of", "two", "dimensional", "matrix", "list", "pair", "pairs",
                  "x", "y", "point", "points", "to", "use", "number", "you", "want", "fit", "fitting",
                  "interpolating", "polynomial", "through", "integer", "with", "distinct", "values", "coordinates"}
    if set(re.findall(r"\w+", prose)) - vocabulary - {fn.args.args[0].arg.lower()}:
        return None
    seed = None
    varying = False
    examples = [p for p in parts if not isinstance(p, str)]
    if not 2 <= len(examples) <= 16:
        return None
    for example in examples:
        call = ast.parse(example.source.strip(), mode="eval").body
        if (example.options or not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name)
                or call.func.id != fn.name or len(call.args) != 1 or call.keywords):
            return None
        points = ast.literal_eval(call.args[0])
        if type(points) is not list or len(points) > 8:
            return None
        if not points or not all(type(p) is list and len(p) == 2 for p in points):
            if example.exc_msg and example.exc_msg.startswith("ValueError:"):
                continue
            return None
        if not all(type(i) is int and abs(i) <= 1024 for pair in points for i in pair):
            return None
        xs = {x for x, _ in points}
        if len(xs) != len(points):
            if example.exc_msg and example.exc_msg.startswith("ValueError:"):
                continue
            if len(xs) == 1 and ast.literal_eval(example.want) == f"x={points[0][0]}":
                continue
            return None
        if example.exc_msg or not _fits_points(ast.literal_eval(example.want), points):
            return None
        if len({y for _, y in points}) > 1:
            varying = True
        elif not seed and len(points) > 1 and points[0][0]:
            seed = (points, fn.body[0].lineno + example.lineno)
    return seed if varying else None


def _matrix_ratio(module, fn, points):
    """Check the first division against cells reconstructed from the mathematical basis."""
    from app.agent_runtime.deepresolve_frames import FrameReplay
    from app.agent_runtime.deepresolve_numeric_witness import Witness

    machine = FrameReplay(module, observe="division")
    try:
        machine.invoke(fn, [[pair[:] for pair in points]])
    except Witness as observation:
        node, left, right, frame = observation.data
    else:
        return None
    if (machine.peak != 1 or not any(isinstance(s, ast.Assign) and s.value is node for s in ast.walk(fn))):
        return None
    # Reconstruct through multiplication independently of the replayed power operator.
    ascending = [[math.prod([x]*d) for d in range(len(points))] for x, _ in points]
    descending = [row[::-1] for row in ascending]
    cells = []
    basis = None
    for operand, actual in ((node.left, left), (node.right, right)):
        if (not isinstance(operand, ast.Subscript) or not isinstance(operand.value, ast.Subscript)
                or not isinstance(operand.value.value, ast.Name)):
            return None
        matrix = frame[operand.value.value.id]
        if basis is None:
            basis = ascending if matrix == ascending else descending
        if matrix != basis:
            return None
        indices = [frame[i.id] if isinstance(i, ast.Name) else ast.literal_eval(i)
                   for i in (operand.value.slice, operand.slice)]
        if (not all(type(i) is int and 0 <= i < len(points) for i in indices)
                or basis[indices[0]][indices[1]] != actual):
            return None
        cells.append(indices)
    return node, cells, [left, right], machine


def point_observation(module):
    """Translation preserves distinct abscissae and a constant interpolant."""
    from app.agent_runtime.deepresolve_function_scope import MAX_MODULE_NODES

    functions = [n for n in module.body if isinstance(n, ast.FunctionDef)]
    if (len(functions) != 1 or ast.get_docstring(module) or any(isinstance(n, ast.ClassDef) for n in module.body)
            or next(islice(ast.walk(module), MAX_MODULE_NODES, None), None) is not None):
        return None
    fn = functions[0]
    try:
        if not (example := _interpolation_example(fn)):
            return None
        compile(module, "<verified-source>", "exec", dont_inherit=True, optimize=0)
        control, line = example
        points = [[x - control[0][0], y] for x, y in control]
        determinant = math.prod(x - z for i, (x, _) in enumerate(points) for z, _ in points[:i])
        if not determinant or any(y != control[0][1] for _, y in points):
            return None
        original = _matrix_ratio(module, fn, control)
        shifted = _matrix_ratio(module, fn, points)
        if not original or not shifted or original[:2] != shifted[:2] or not original[2][1]:
            return None
        node, cells, operands, machine = shifted
        operator.truediv(*original[2])
        try:
            operator.truediv(*operands)
        except ZeroDivisionError:
            return dict(function=fn.name, line=node.lineno, column=node.col_offset, cells=cells,
                        inputs=points, control_inputs=control, nonzero_control=original[2], operands=operands,
                        contract=dict(kind="DOCUMENTED_POLYNOMIAL_INTERPOLATION", start=fn.body[0].lineno,
                                      end=fn.body[0].end_lineno, example=line, constant=control[0][1],
                                      difference_product=determinant),
                        uncaught="ZeroDivisionError", path_lines=machine.trace, branches=machine.branches,
                        steps=machine.MAX_FUEL-machine.steps, step_limit=machine.MAX_FUEL,
                        assumptions=["Direct call with fresh integer pairs and standard Python builtins"],
                        unsupported=[])
    except (SyntaxError, ValueError, TypeError, IndexError, KeyError, ArithmeticError, RecursionError):
        return None
    return None


def _integer_calls(fn, *, limit=4096):
    doc = ast.get_docstring(fn, clean=False)
    if not doc or len(doc.encode()) > MAX_EXAMPLE_BYTES:
        return
    for example in DocTestParser().get_examples(doc)[:16]:
        if example.options or len(example.source) > 256:
            break
        try:
            expr = ast.parse(example.source.strip(), mode="eval").body
            if (not isinstance(expr, ast.Call) or not isinstance(expr.func, ast.Name)
                    or expr.func.id != fn.name or any(not kw.arg for kw in expr.keywords)):
                break
            args = [ast.literal_eval(arg) for arg in expr.args]
            kwargs = {kw.arg: ast.literal_eval(kw.value) for kw in expr.keywords}
            if (len(kwargs) != len(expr.keywords)
                    or any(type(x) is not int or abs(x) > limit for x in (*args, *kwargs.values()))):
                break
            yield args, kwargs, example, fn.body[0].lineno + example.lineno
        except (ValueError, SyntaxError, TypeError):
            break


_INTEGER_REDUCTIONS = {
    "greatest common divisor": (math.gcd, lambda n: n),
    "least common multiple": (math.lcm, lambda n: 0),
    "sum": (operator.add, lambda n: n),
    "product": (operator.mul, lambda n: 0),
    "maximum": (max, lambda n: n),
    "minimum": (min, lambda n: 0),
}


def _integer_spec(fn):
    """An unqualified binary integer operation, with checkable worked examples."""
    doc = ast.get_docstring(fn, clean=False)
    if (not doc or len(doc.encode()) > MAX_EXAMPLE_BYTES or not fn.returns or fn.decorator_list
            or len(fn.args.args) != 2 or fn.args.defaults or fn.args.kwonlyargs or fn.args.posonlyargs
            or fn.args.kwarg or fn.args.vararg or getattr(fn, "type_params", ())
            or any(not isinstance(a, ast.Name) or a.id != "int"
                   for a in (fn.returns, *(arg.annotation for arg in fn.args.args)))):
        return None
    parts = DocTestParser().parse(doc)
    # Bibliographic links are never fetched or used as executable specifications.
    prose = " ".join(line.strip() for s in parts if isinstance(s, str) for line in s.splitlines()
                     if line.strip() and not re.fullmatch(r"(?:Learn more:\s*)?https?://\S+", line.strip(), re.IGNORECASE))
    spec = re.fullmatch(r"(?:find|compute|calculate|return|determine) (?:the )?([a-z ]+) of two (?:integers|numbers)\.?",
                        " ".join(prose.lower().split()))
    if not spec or spec[1] not in _INTEGER_REDUCTIONS:
        return None
    operation = _INTEGER_REDUCTIONS[spec[1]][0]
    examples = list(_integer_calls(fn))
    if not 2 <= len(examples) == sum(not isinstance(p, str) for p in parts):
        return None
    controls = {}
    for args, kwargs, example, line in examples:
        if len(args) != 2 or kwargs or example.exc_msg or min(args) < 0:
            return None
        expected = ast.literal_eval(example.want)
        if type(expected) is not int or operation(*args) != expected:
            return None
        controls[tuple(args)] = line
    if len({operation(*pair) for pair in controls}) < 2:
        return None
    return spec[1], controls


def _integer_peer(module, peer, controls, inputs, oracle):
    """Separate direct agreement from a normal-result identity with an opaque factor."""
    from app.agent_runtime.deepresolve_frames import FrameReplay
    from app.agent_runtime.deepresolve_function_scope import (
        ScopeUnavailable,
        select_function,
    )

    try:
        select_function(module, peer.end_lineno, set(), lambda _: None)
    except ScopeUnavailable as reason:
        if str(reason) != "PYTHON_PATH_GLOBAL_BINDING_UNSUPPORTED":
            return None
    else:
        closed = ast.Module(body=[peer], type_ignores=[])
        for args in [*controls, inputs]:
            value = FrameReplay(closed, observe="calls").invoke(peer, list(args))
            if type(value) is not int or value != oracle(*args):
                return None
        return "REPLAYED"
    # A declarative quotient/product identity can independently constrain the
    # result for *every* nonzero integer divisor. Never assume the imported
    # operation returns, or replace its runtime behavior with a known function.
    if len(peer.body) != 2 or not isinstance(peer.body[1], ast.Return):
        return None
    expr = peer.body[1].value
    args = [a.arg for a in peer.args.args]
    imports = {a.asname or a.name for n in module.body if isinstance(n, ast.ImportFrom)
               for a in n.names}
    if not isinstance(expr, ast.BinOp) or not isinstance(expr.op, ast.Mult):
        return None
    for div, factor in ((expr.left, expr.right), (expr.right, expr.left)):
        if (not isinstance(div, ast.BinOp) or not isinstance(div.op, ast.FloorDiv)
                or not isinstance(div.left, ast.Name) or not isinstance(factor, ast.Name)
                or {div.left.id, factor.id} != set(args)):
            continue
        divisor = div.right
        if (isinstance(divisor, ast.Call) and isinstance(divisor.func, ast.Name)
                and divisor.func.id in imports and divisor.func.id not in args and not divisor.keywords
                and len(divisor.args) == 2 and all(isinstance(a, ast.Name) for a in divisor.args)
                and {a.id for a in divisor.args} == set(args)
                and 0 in inputs and oracle(*inputs) == 0):
            return "ZERO_FOR_ANY_DEFINED_INTEGER_QUOTIENT"
    return None


def _integer_observation(module, functions):
    """Check a zero-law counterexample with two separate source interpreters."""
    from app.agent_runtime.deepresolve_frames import FrameReplay
    from app.agent_runtime.deepresolve_function_scope import (
        ScopeUnavailable,
        select_function,
    )
    from app.agent_runtime.deepresolve_numeric_witness import Unsupported, Witness
    from app.agent_runtime.deepresolve_path_witness import find_witness, valid_witness

    if ast.get_docstring(module) or not 2 <= len(functions) <= 32:
        return None
    specs = {f: spec for f in functions if (spec := _integer_spec(f))}
    if len(specs) < 2:
        return None
    for node in module.body:
        if isinstance(node, ast.If) and ast.unparse(node.test) == "__name__ == '__main__'" and not node.orelse:
            continue
        if isinstance(node, (ast.ImportFrom, ast.Import)) and all(a.name != "*" for a in node.names):
            continue
        if isinstance(node, ast.FunctionDef) and not node.decorator_list and not node.args.defaults:
            continue
        if (isinstance(node, ast.ClassDef) and not node.decorator_list and not node.keywords
                and all(isinstance(s, ast.FunctionDef) and not s.decorator_list
                        or isinstance(s, ast.Assign) and not any(isinstance(n, ast.Call) for n in ast.walk(s.value))
                        for s in node.body)):
            continue
        return None
    for fn, (operation, controls) in specs.items():
        # Don't extrapolate a domain from a name, a type hint or one implementation.
        peers = [f for f, (op, other) in specs.items() if f is not fn and f.name != fn.name
                 and op == operation and len(controls.keys() & other.keys()) >= 2
                 and ast.dump(ast.Module(body=f.body[1:], type_ignores=[]))
                 != ast.dump(ast.Module(body=fn.body[1:], type_ignores=[]))]
        if not peers or not any(isinstance(n, (ast.Div, ast.FloorDiv, ast.Mod)) for n in ast.walk(fn)):
            continue
        compile(module, "<verified-source>", "exec", dont_inherit=True, optimize=0)
        try:
            # No external call, decorator, free name or module-dependent expression
            # is allowed into the arithmetic replay. A peer supplies a second
            # declaration, never an assumed return value for an imported helper.
            select_function(module, fn.end_lineno, set(), lambda _: None)
        except ScopeUnavailable:
            continue
        closed = ast.Module(body=[fn], type_ignores=[])
        oracle, identity = _INTEGER_REDUCTIONS[operation]
        for pair in controls:
            try:
                result = FrameReplay(closed, observe="arithmetic").invoke(fn, list(pair))
            except (Witness, Unsupported, KeyError, IndexError, ArithmeticError, TypeError):
                break
            if type(result) is not int or result != oracle(*pair):
                break
        else:
            for pair, line in list(controls.items())[:4]:
                if min(pair) <= 0:
                    continue
                for inputs in ([0, pair[1]], [pair[0], 0]):
                    expected = identity(max(inputs))
                    if expected != oracle(*inputs):
                        continue
                    machine = FrameReplay(closed, observe="arithmetic")
                    try:
                        machine.invoke(fn, inputs)
                    except Witness as failure:
                        node, left, right = failure.data
                    except (Unsupported, KeyError, IndexError, ArithmeticError, TypeError):
                        continue
                    else:
                        continue
                    witness = find_witness(ast.unparse(module), node.lineno, scoped_tree=module, exact_inputs=inputs)
                    if (not valid_witness(witness, node.lineno, max(s.end_lineno for s in module.body))
                            or witness["code"] != "ZERO_DIVISOR" or witness["column"] != node.col_offset
                            or witness["inputs"] != inputs or witness["trace"] != machine.trace[1:]):
                        continue
                    corroboration = _integer_peer(module, peers[0], specs[peers[0]][1], inputs, oracle)
                    if not corroboration:
                        continue
                    return dict(function=fn.name, line=node.lineno, column=node.col_offset, inputs=inputs,
                                operands=[left, right], operator=type(node.op).__name__, uncaught="ZeroDivisionError",
                                contract=dict(kind="INTEGER_REDUCTION_BOUNDARY", operation=operation,
                                              start=fn.body[0].lineno, end=fn.body[0].end_lineno, example=line,
                                              peer=peers[0].body[0].lineno, corroboration=corroboration,
                                              expected=expected),
                                path_witness=witness, path_lines=machine.trace, steps=machine.MAX_FUEL-machine.steps,
                                guards=[peers[0].body[0].lineno, *witness["dependency_lines"]],
                                step_limit=machine.MAX_FUEL, unsupported=[],
                                assumptions=["Direct call on built-in integers under the declared integer operation"])
    return None


def _recursive_observation(module, functions):
    from app.agent_runtime.deepresolve_affine import recurrent_path
    from app.agent_runtime.deepresolve_frames import FrameReplay
    from app.agent_runtime.deepresolve_numeric_witness import Unsupported, Witness

    if not any(isinstance(c, ast.Call) and isinstance(c.func, ast.Name) and c.func.id == f.name
               for f in functions for c in ast.walk(f)):
        return None
    compile(module, "<verified-source>", "exec", dont_inherit=True, optimize=0)
    budget = 16
    for public in functions:
        for args, kwargs, example, line in _integer_calls(public):
            if not budget:
                return None
            budget -= 1
            machine = FrameReplay(module, observe="recursion")
            try:
                machine.invoke(public, args, kwargs)
            except Witness as reached:
                fn, call, frame, actual = reached.data
                proof = recurrent_path(fn, call, frame, actual)
                if not proof:
                    continue
                expected = (example.exc_msg or "").partition(":")[0].strip()
                if expected and expected != "RecursionError":
                    continue
                return dict(**proof, function=fn.name, line=call.lineno, column=call.col_offset,
                            entry_function=public.name, example=line, args=args, kwargs=kwargs,
                            contract=dict(kind="UNBOUNDED_RECURSIVE_PATH", start=public.body[0].lineno,
                                          end=public.body[0].end_lineno, example=line,
                                          documented_exception=expected or None),
                            path_lines=machine.trace, steps=machine.MAX_FUEL-machine.steps,
                            step_limit=machine.MAX_FUEL, unsupported=[],
                            assumptions=["Direct call with standard builtins, without external interruption"])
            except (Unsupported, ArithmeticError, KeyError, IndexError, TypeError):
                continue
    return None


def _literal_receivers(cls, fn):
    """A documented constructor and a parameterless call on that same instance."""
    doc = ast.get_docstring(fn, clean=False)
    if not doc or len(doc.encode()) > MAX_EXAMPLE_BYTES:
        return
    examples = DocTestParser().get_examples(doc)
    for setup, example in zip(examples[:8:2], examples[1:8:2]):
        if setup.options or example.options or setup.want or example.exc_msg:
            return
        statement, = ast.parse(setup.source).body
        call = ast.parse(example.source.strip(), mode="eval").body
        if (not isinstance(statement, ast.Assign) or len(statement.targets) != 1
                or not isinstance(statement.targets[0], ast.Name) or statement.targets[0].id == cls.name
                or not isinstance(statement.value, ast.Call) or not isinstance(statement.value.func, ast.Name)
                or statement.value.func.id != cls.name or not isinstance(call, ast.Call)
                or not isinstance(call.func, ast.Attribute) or call.func.attr != fn.name
                or not isinstance(call.func.value, ast.Name) or call.func.value.id != statement.targets[0].id
                or call.args or call.keywords):
            return
        init = statement.value
        args = [ast.literal_eval(a) for a in init.args]
        kwargs = {kw.arg: ast.literal_eval(kw.value) for kw in init.keywords}
        values = args + list(kwargs.values())
        if (None in kwargs or len(kwargs) != len(init.keywords)
                or not all(type(v) is str and 0 < len(v) <= 20 for v in values)):
            return
        yield args, kwargs, example, fn.body[0].lineno + example.lineno


def _entry_call(statement):
    if (isinstance(statement, ast.Expr)
            or isinstance(statement, ast.Assign) and len(statement.targets) == 1
            and isinstance(statement.targets[0], ast.Name)):
        if isinstance(statement.value, ast.Call):
            return statement.value
    return None


def _module_entry(module, cls, fn):
    """Bind the first direct source call after definitions and immutable literals only."""
    import builtins

    constants, declarations = {}, []
    reserved = set(vars(builtins)) | {n.name for n in module.body if isinstance(n, (ast.ClassDef, ast.FunctionDef))}

    def literal(value):
        item = constants[value.id] if isinstance(value, ast.Name) else ast.literal_eval(value)
        if (type(item) is int and abs(item) <= 4096) or (type(item) is str and 0 < len(item) <= 20):
            return item
        raise ValueError("Unsupported source argument")

    for i, stmt in enumerate(module.body[:64]):
        if isinstance(stmt, ast.ImportFrom) and stmt.module != "__future__":
            return
        if (isinstance(stmt, (ast.FunctionDef, ast.ClassDef, ast.ImportFrom))
                or isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)):
            declarations.append(stmt)
            continue
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            name = stmt.targets[0].id
            if name in reserved or name in constants:
                return
            if not isinstance(stmt.value, ast.Call):
                constants[name] = literal(stmt.value)
                continue
        call = _entry_call(stmt)
        owner = cls or fn
        if (owner not in declarations or not call or not isinstance(call.func, ast.Name)
                or call.func.id != owner.name or any(kw.arg is None for kw in call.keywords)):
            return
        line = stmt.lineno
        if cls:
            if not isinstance(stmt, ast.Assign) or i + 1 >= len(module.body):
                return
            use = _entry_call(module.body[i+1])
            if (not use or not isinstance(use.func, ast.Attribute) or use.func.attr != fn.name
                    or not isinstance(use.func.value, ast.Name) or use.func.value.id != stmt.targets[0].id
                    or use.args or use.keywords):
                return
            line = use.lineno
        args = [literal(arg) for arg in call.args]
        kwargs = {kw.arg: literal(kw.value) for kw in call.keywords}
        # The caller compiles the intact module. Evaluate only the prefix in scope
        # at this call, without importing the target or running later statements.
        yield ast.Module(body=declarations, type_ignores=[]), args, kwargs, None, line, stmt.lineno, line
        return


def _loop_entries(module, cls, fn):
    if any(_entry_call(stmt) for stmt in module.body[:64]):
        yield from _module_entry(module, cls, fn)
    elif ">>>" in (ast.get_docstring(fn, clean=False) or ""):
        examples = _literal_receivers(cls, fn) if cls else _integer_calls(fn)
        for args, kwargs, example, line in examples:
            yield module, args, kwargs, example, line, fn.body[0].lineno, fn.body[0].end_lineno


def _compiler_rebind(code, fn, loop, line):
    """Only a dead store that jumps directly to the iterator and its next store."""
    import dis
    from types import CodeType

    children = [v for v in code.co_consts if isinstance(v, CodeType)]
    functions = children + [v for c in children for v in c.co_consts if isinstance(v, CodeType)]
    target, = [c for c in functions if (c.co_name, c.co_firstlineno) == (fn.name, fn.lineno)]
    instructions = list(dis.get_instructions(target))
    offsets = {ins.offset: i for i, ins in enumerate(instructions)}
    for store, jump in pairwise(instructions):
        if (store.opname != "STORE_FAST" or store.argval != loop.target.id
                or not store.positions or store.positions.lineno != line or jump.opname != "JUMP_BACKWARD"):
            continue
        index = offsets[jump.argval]
        iterator, rebind = instructions[index:index+2]
        if (iterator.opname == "FOR_ITER" and rebind.opname == "STORE_FAST"
                and rebind.argval == store.argval and rebind.positions and rebind.positions.lineno == loop.lineno):
            return True
    return False


def _loop_observation(module):
    import string

    from app.agent_runtime.deepresolve_frames import FrameReplay
    from app.agent_runtime.deepresolve_numeric_witness import Unsupported

    functions = [(None, f) for f in module.body if isinstance(f, ast.FunctionDef)]
    functions += [(cls, f) for cls in module.body if isinstance(cls, ast.ClassDef)
                  for f in cls.body if isinstance(f, ast.FunctionDef)]
    budget = 16
    for cls, fn in functions:
        loops = [node for node in fn.body if isinstance(node, ast.For) and isinstance(node.target, ast.Name)]
        stores = {}
        for loop in loops:
            name = loop.target.id
            writes = [n for s in loop.body for n in ast.walk(s)
                      if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and n.id == name]
            if (len(writes) == 1 and not loop.orelse and not any(
                    isinstance(n, ast.Name) and n.id == name
                    for s in fn.body if s.lineno > loop.end_lineno for n in ast.walk(s))):
                stores[loop] = writes[0].lineno
        if not stores:
            continue
        code = compile(module, "<verified-source>", "exec", dont_inherit=True, optimize=0)
        for scope, args, kwargs, example, line, start, end in _loop_entries(module, cls, fn):
            if example is not None and example.exc_msg:
                continue
            trials = [(args, kwargs)]
            if cls and all(type(v) is str and v for v in (*args, *kwargs.values())):
                # Keep shape and alphabet, vary one independent string at a time.
                values = args + list(kwargs.values())
                for i, value in enumerate(values):
                    chars = string.ascii_uppercase if value.isupper() else string.ascii_lowercase
                    fresh = next((c for c in chars if not any(c in s for s in values)), None)
                    if fresh and value.isascii() and value.isalpha():
                        changed = values[:]
                        changed[i] = fresh * len(value)
                        trials.append((changed[:len(args)], dict(zip(kwargs, changed[len(args):], strict=True))))
            for index, (pos, named) in enumerate(trials):
                if not budget:
                    return None
                budget -= 1
                try:
                    machine = FrameReplay(scope, observe="loop")
                    if cls:
                        instance = machine.construct(cls.name, pos, named)
                        machine.overwrites.clear()
                        result = machine.method(instance, fn.name, [])
                    else:
                        result = machine.invoke(fn, pos, named)
                except (Unsupported, TypeError, ArithmeticError, IndexError, KeyError):
                    break
                if not index and example is not None and result != ast.literal_eval(example.want):
                    break
                for loop, site, current, assigned, following in machine.overwrites:
                    if stores.get(loop) != site or not _compiler_rebind(code, fn, loop, site):
                        continue
                    return dict(function=fn.name, line=site, loop=loop.lineno, variable=loop.target.id,
                                current=current, assigned=assigned, next=following, compiler_rebind=True,
                                args=pos, kwargs=named, transformed=bool(index), guards=[loop.lineno],
                                contract=dict(kind="ITERATOR_OVERWRITES_UPDATE", start=start, end=end,
                                              example=line, source_call=example is None),
                                path_lines=machine.trace, steps=machine.MAX_FUEL-machine.steps,
                                step_limit=machine.MAX_FUEL, unsupported=[],
                                assumptions=["Fresh inputs, ordinary range iteration and standard builtins"])
    return None


def replay_candidate(module):
    from app.agent_runtime.deepresolve_numeric_witness import duration_candidate

    if any(duration_candidate(n) for n in module.body):
        return True
    if (any(isinstance(n, ast.ClassDef) for n in module.body)
            and any(isinstance(n, ast.ImportFrom) and n.module == "collections"
                    and any(a.name == "deque" for a in n.names) for n in module.body)):
        return True
    direct = any(_entry_call(stmt) for stmt in module.body[:64])
    return any(isinstance(fn, ast.FunctionDef) and (
        ">>>" in (ast.get_docstring(fn, clean=False) or "")
        or direct and any(isinstance(stmt, ast.For) for stmt in fn.body))
        for owner in module.body for fn in (owner.body if isinstance(owner, ast.ClassDef) else (owner,)))


def _compiles(module):
    try:
        compile(module, "<verified-source>", "exec", dont_inherit=True, optimize=0)
        return True
    except (SyntaxError, TypeError, ValueError, RecursionError, OverflowError):
        return False


def replay_observations(module):
    from app.agent_runtime.deepresolve_function_scope import MAX_MODULE_NODES
    from app.agent_runtime.deepresolve_numeric_witness import duration_observations

    if next(islice(ast.walk(module), MAX_MODULE_NODES, None), None) is not None:
        return
    # ast.parse permits invalid control transfers and duplicate arguments.
    # Compilation validates scopes without evaluating the resulting code.
    if not _compiles(module):
        return
    functions = [n for n in module.body if isinstance(n, ast.FunctionDef)]
    yield from duration_observations(module)
    if any(isinstance(n, ast.ClassDef) for n in module.body):
        from app.agent_runtime.deepresolve_clock_history import first_sample_observations
        yield from first_sample_observations(module)
    if any(isinstance(n, (ast.BinOp, ast.AugAssign)) and isinstance(n.op, (ast.Div, ast.FloorDiv, ast.Mod))
           for n in ast.walk(module)):
        yield from documented_failures(module)
    if (any("polynomial" in (ast.get_docstring(n) or "").lower() for n in functions)
            and (proof := point_observation(module))):
        yield proof
    for check in (lambda: _recursive_observation(module, functions), lambda: _loop_observation(module),
                  lambda: _integer_observation(module, functions)):
        try:
            if proof := check():
                yield proof
        except (SyntaxError, ValueError, TypeError, IndexError, KeyError, ArithmeticError, RecursionError):
            continue


def replay_violations(raw, source, revision, tree):
    if len(raw) <= 65536 and replay_candidate(tree):
        module = _attested_module(raw, source, revision)
        if module is not None:
            for proof in replay_observations(module):
                yield dict(revision=revision, path=source.path, blob=source.blob, sha256=source.sha256, **proof)


def replay_explanation(proof):
    contract = proof["contract"]
    if contract["kind"] == "NEGATIVE_TIMEDELTA_NORMALIZATION":
        return (f"The elapsed magnitude of {proof['input_seconds']} seconds is {proof['expected_seconds']} second(s). "
                f"Taking magnitudes of normalized fields separately at lines {proof['line']} and "
                f"{proof['paired_line']} leads to the {proof['actual_seconds']}-second unit at line {proof['returns'][0]}. "
                "Both the positive control and normalizing the full interval select the expected unit.")
    if contract["kind"] == "SINGLE_SAMPLE_INTERVAL":
        a, b = contract["same_duration"]
        start, append, use = proof["identity"]
        return (f"At the documented boundary {a} = {b} = {contract['arguments'][a]}, the first call to "
                f"{proof['function']} reads the clock once at line {start} and stores it at line {append}. "
                f"Line {use} subtracts that same sample from itself, raising ZeroDivisionError.")
    if contract["kind"] == "LITERAL_DOCUMENTED_EXAMPLE":
        return (f"The call at line {contract['example']} requires a normal return of {contract['expected']}. "
                f"Independent replays reached {proof['operation']} with operands {proof['operands']} "
                f"at line {proof['line']}, raising {proof['uncaught']} before the documented return.")
    if contract["kind"] == "INTEGER_REDUCTION_BOUNDARY":
        return (f"The two integer specifications at lines {contract['start']} and {contract['peer']} "
                f"require the {contract['operation']} of {proof['inputs']}, which is {contract['expected']}. "
                f"The {proof['operator']} operation with operands {proof['operands']} raises ZeroDivisionError.")
    if contract["kind"] == "ITERATOR_OVERWRITES_UPDATE":
        return (f"The loop at line {proof['loop']} assigns {proof['variable']} = {proof['assigned']} "
                f"at position {proof['current']}. The iterator immediately overwrites that value with "
                f"{proof['next']} before any read. This assignment cannot change the next position.")
    if contract["kind"] == "UNBOUNDED_RECURSIVE_PATH":
        expectation = (" The example records RecursionError." if contract["documented_exception"] else "")
        return (f"The call at line {proof['example']} reaches {proof['function']} with {proof['entry']}. "
                f"Each recursive call changes the integer state by {proof['delta']}. "
                "The same recursive edge remains reachable at every depth, so the stack grows "
                f"until a runtime limit intervenes.{expectation}")
    return (f"Translating the example at line {contract['example']} to {proof['inputs']} preserves "
            f"distinct x values and the constant polynomial y = {contract['constant']}. "
            f"The matrix is nonsingular, but the division {proof['operands'][0]} / 0 raises "
            "an uncaught ZeroDivisionError.")


def documented_inputs(module):
    """Bounded search hints only. Admission re-parses the pinned bytes independently."""
    if len(module.body) != 1 or not isinstance(module.body[0], ast.FunctionDef):
        return ()
    fn = module.body[0]
    doc, _ = _body(fn.body)
    return tuple(_literal_contracts(fn, doc, int) or ())


def _normal_integer_calls(fn):
    """All examples must describe consistent calls, including omitted defaults."""
    doc = ast.get_docstring(fn, clean=False)
    if not doc or ">>>" not in doc or len(doc.encode()) > MAX_EXAMPLE_BYTES:
        return ()
    if re.search(r"\b(?:must|only|invalid|except|unless|requires?|unsupported|preconditions?|raises?)\b", doc, re.IGNORECASE):
        return ()
    examples = DocTestParser().get_examples(doc)
    if not 1 <= len(examples) <= 8:
        return ()
    parameters = (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs)
    if any(a.annotation and not (isinstance(a.annotation, ast.Name) and a.annotation.id == "int")
           for a in parameters):
        return ()
    signature = integer_signature(fn.args)
    calls = list(_integer_calls(fn, limit=MAX_VALUE))
    if len(calls) != len(examples):
        return ()
    contracts = {}
    for args, keywords, example, line in calls:
        if len(example.want) > 256 or not example.want.strip() or example.exc_msg:
            return ()
        expected = ast.literal_eval(example.want.strip())
        bound = signature.bind(*args, **keywords)
        bound.apply_defaults()
        key = tuple(bound.arguments.values())
        if (type(expected) is not int or abs(expected) > MAX_VALUE
                or any(type(v) is not int or abs(v) > MAX_VALUE for v in key)):
            return ()
        if key in contracts and contracts[key][-1] != expected:
            return ()
        contracts[key] = (args, keywords, dict(bound.arguments), line, expected)
    return contracts.values()


def documented_failures(module, *, entry_limit=None):
    """Require independent caller binding, executed control flow, heap effects and operands.

    FrameReplay discovers the first exception. The path interpreter receives
    only the source, the entry location and independently bound public inputs.
    An unsupported prefix, handler or disagreement prevents confirmation.
    """
    from app.agent_runtime.deepresolve_frames import FrameReplay
    from app.agent_runtime.deepresolve_function_scope import closed_functions
    from app.agent_runtime.deepresolve_numeric_witness import Unsupported, Witness
    from app.agent_runtime.deepresolve_path_witness import find_witness, valid_witness

    functions = closed_functions(module)
    if not functions:
        return
    errors = (ArithmeticError, KeyError, IndexError, TypeError, SyntaxError, ValueError, RecursionError, Unsupported)
    seen = set()
    remaining = 16
    for fn in functions.values():
        if entry_limit is not None and fn.lineno > entry_limit:
            continue
        try:
            calls = _normal_integer_calls(fn)
        except errors:
            continue
        for args, keywords, bound, example, expected in calls:
            if not remaining:
                return
            remaining -= 1
            try:
                machine = FrameReplay(module, observe="contract")
                try:
                    machine.invoke(fn, args, keywords)
                    continue
                except Witness as raised:
                    op, left, right = raised.data
                if type(left) is not int or type(right) is not int or right != 0:
                    continue
                if op.lineno in seen or op.lineno != op.end_lineno:
                    continue
                # Check the same call, never substitute a nearby sampled witness.
                inputs = list(bound.values())
                executions = []
                witness = find_witness("", op.lineno, scoped_tree=module, exact_inputs=inputs,
                                       entry_anchor=op.lineno if fn.lineno < op.lineno <= fn.end_lineno else fn.end_lineno,
                                       on_execution=executions.append)
                if len(executions) != 1:
                    continue
                checked = executions[0]
                if (checked.get("code") != "ZERO_DIVISOR" or checked["line"] != op.lineno
                        or checked["column"] != op.col_offset or checked["operands"] != (left, right)
                        or any(type(v) is not int for v in checked["operands"])
                        or checked["trace"] != machine.trace or checked["writes"] != machine.effects):
                    continue
                owner, = (f for f in functions.values() if f.lineno <= op.lineno <= f.end_lineno)
                if owner is fn:
                    if not valid_witness(witness, op.lineno, fn.end_lineno, expected_inputs=inputs):
                        continue
                elif witness is not None or machine.peak <= 1:
                    continue
                doc = fn.body[0]
                seen.add(op.lineno)
                yield {
                    "function": owner.name, "entry_function": fn.name, "line": op.lineno, "column": op.col_offset,
                    "contract": {"kind": "LITERAL_DOCUMENTED_EXAMPLE", "start": doc.lineno, "end": doc.end_lineno,
                                 "example": example, "expected": expected},
                    "initial_state": bound, "inputs": inputs, "path_lines": [fn.lineno, *machine.trace],
                    "guards": [row[0] for row in machine.branches],
                    "steps": machine.MAX_FUEL - machine.steps, "step_limit": machine.MAX_FUEL,
                    **({"path_witness": witness} if witness is not None else {}),
                    **({"writes": machine.effects} if machine.effects else {}),
                    "operation": type(op.op).__name__, "operands": [left, right], "uncaught": "ZeroDivisionError",
                    "assumptions": ["Direct documented call with built-in integers and ordinary module bindings"],
                    "unsupported": [],
                }
            except errors:
                continue


def documented_exception(raw, source, revision, witness):
    """Reacquire the exact call from attested bytes. Reject even type-only changes."""
    module = _attested_module(raw, source, revision)
    if module is None or not isinstance(witness, dict) or not _compiles(module):
        return None
    for proof in documented_failures(module):
        if "path_witness" not in proof:
            continue
        try:
            if json.dumps(proof["path_witness"], sort_keys=True) == json.dumps(witness, sort_keys=True, allow_nan=False):
                return dict(revision=revision, path=source.path, blob=source.blob, sha256=source.sha256, **proof)
        except (TypeError, ValueError, RecursionError):
            return None
    return None


def _documented_join(fn, doc, statement, args):
    if (len(args) != 1 or fn.args.defaults or fn.args.kwonlyargs or fn.args.vararg or fn.args.kwarg
            or not isinstance(statement, ast.Return)):
        return None
    call = statement.value
    if not (isinstance(call, ast.Call) and len(call.args) == 1 and not call.keywords
            and isinstance(call.func, ast.Attribute) and call.func.attr == "join"
            and isinstance(call.func.value, ast.Constant) and type(call.func.value.value) is str
            and len(call.func.value.value) <= MAX_EXAMPLE_STRING and _split_receiver(call.args[0]) == args[0]):
        return None
    contracts = _literal_contracts(fn, doc, str)
    if not contracts:
        return None
    for value, expected in contracts.items():
        actual = call.func.value.value.join(value.splitlines())
        if actual != expected and len(actual) <= MAX_EXAMPLE_STRING:
            return OutputObservation(fn.name, statement.lineno, {
                "contract": {"kind": "LITERAL_DOCUMENTED_EXAMPLE", "start": doc.lineno, "end": doc.end_lineno},
                "input": value, "expected": expected, "actual": actual,
            })
    return None


def _line_projection(fn, statement, args):
    if not (isinstance(statement, ast.For) and isinstance(statement.target, ast.Name) and not statement.orelse
            and len(statement.body) == 1 and isinstance(statement.body[0], ast.Expr)
            and isinstance(statement.body[0].value, ast.Yield) and _split_receiver(statement.iter) in args):
        return None
    item = statement.target.id
    value = statement.body[0].value.value
    if isinstance(value, ast.Call):
        member = value.func
        if not (len(value.args) == 1 and not value.keywords and isinstance(member, ast.Attribute)
                and isinstance(member.value, ast.Name) and args and member.value.id == args[0]
                and args[0] not in (item, _split_receiver(statement.iter))):
            return None
        value = value.args[0]
    if not isinstance(value, ast.Name) or value.id != item:
        return None
    inputs = ["x", "x\n"]
    projections = [value.splitlines() for value in inputs]
    if projections[0] != projections[1]:
        return None
    return OutputObservation(fn.name, statement.iter.lineno, {"input_pair": inputs, "line_lists": projections})


def _marker(cls):
    """Resolve a closed default repeat count and literal yielded payload."""
    if cls.bases or cls.decorator_list or cls.keywords:
        return
    _, methods = _body(cls.body)
    if len(methods) != 2 or any(not isinstance(m, ast.FunctionDef) or m.decorator_list for m in methods):
        return
    init, emit = methods
    if init.name != "__init__" or len(init.args.args) != 2 or not emit.args.args:
        return
    match init.body, init.args.defaults, emit.body:
        case ([ast.Assign(targets=[ast.Attribute(value=ast.Name(id=obj), attr=field)], value=ast.Name(id=arg))],
              [ast.Constant(value=count)],
              [ast.Expr(value=ast.Yield(value=ast.Call(func=ast.Name(), keywords=[], args=[
                  ast.BinOp(left=ast.Constant(value=text), op=ast.Mult(),
                            right=ast.Attribute(value=ast.Name(id=receiver), attr=attr))])))]):
            if (type(count) is int and 0 < count <= MAX_EXAMPLE_STRING and type(text) is str
                    and 0 < len(text) * count <= MAX_EXAMPLE_STRING and field == attr
                    and [obj, arg] == [a.arg for a in init.args.args] and receiver == emit.args.args[0].arg):
                return emit.name, text * count, [init.lineno, init.body[0].lineno, emit.body[0].lineno]


def _guarded_use(helper, position, marker, protocol_names):
    """Find a sole option read behind a pending-list guard on a dispatch path."""
    params = helper.args.args
    if helper.decorator_list or helper.args.posonlyargs or position >= len(params):
        return
    uses = [n for n in ast.walk(helper) if isinstance(n, ast.Name) and n.id == params[position].arg]
    if len(uses) != 1:
        return
    empty = {}
    guards = {}
    for stmt in helper.body:
        match stmt:
            case ast.AnnAssign(target=ast.Name(id=name), value=ast.List(elts=[])) | ast.Assign(
                    targets=[ast.Name(id=name)], value=ast.List(elts=[])):
                empty[name] = stmt.lineno
            case ast.FunctionDef(decorator_list=[], body=[ast.If(test=ast.Name(id=name), orelse=[]) as guard]):
                if name in empty and uses[0] in ast.walk(guard):
                    guards[stmt.name] = (name, guard)
            case ast.For(target=ast.Name(id=item), iter=ast.Name(id=seq)) if seq == params[1].arg:
                for node in ast.walk(stmt):
                    match node:
                        case ast.If(test=ast.Call(func=ast.Name(id="isinstance"), args=[
                                ast.Name(id=subject), ast.Name(id=kind)]), body=[
                                ast.Expr(value=ast.Call(func=ast.Name(id=flush), args=[], keywords=[])), *_]):
                            if subject == item and kind in {marker, *protocol_names} and flush in guards:
                                pending, gate = guards[flush]
                                if pending in empty:
                                    return [helper.lineno, empty[pending], gate.lineno, node.lineno]
            case ast.Assign(targets=[ast.Name(id=alias)], value=ast.Attribute(
                    value=ast.Name(id=source), attr="append")) if source in empty:
                # A bound append method is not a mutation until it is used.
                empty[alias] = empty[source]
            case _:
                touched = {n.id for n in ast.walk(stmt) if isinstance(n, ast.Name)}
                invalid = {empty[name] for name in touched.intersection(empty)}
                empty = {k: v for k, v in empty.items() if v not in invalid}


def _empty_outputs(tree):
    classes = {c.name: c for c in tree.body if isinstance(c, ast.ClassDef)}
    for cls in classes.values():
        methods = {m.name: m for m in cls.body if isinstance(m, ast.FunctionDef)}
        for fn in methods.values():
            args = fn.args
            if not args.vararg or fn.decorator_list or len(args.args) != 1 or args.posonlyargs:
                continue
            doc, body = _body(fn.body)
            if not doc or not body:
                continue
            match body[0]:
                case ast.If(test=ast.UnaryOp(op=ast.Not(), operand=ast.Name(id=test)), orelse=[], body=[
                        ast.Assign(targets=[ast.Name(id=dest)], value=ast.Tuple(elts=[
                            ast.Call(func=ast.Name(id=name), args=[], keywords=[])])) as assignment]):
                    if test != args.vararg.arg or dest != test or name not in classes:
                        continue
                case _:
                    continue
            payload = _marker(classes[name])
            if not payload:
                continue
            method, literal, lines = payload
            protocols = {c.name for c in classes.values()
                         if any(isinstance(b, ast.Name) and b.id == "Protocol" for b in c.bases)
                         and [m.name for m in c.body if isinstance(m, ast.FunctionDef)] == [method]}
            for param, default in zip(args.kwonlyargs, args.kw_defaults):
                if not isinstance(default, ast.Constant) or default.value != literal:
                    continue
                if not any(line.strip().startswith(param.arg + " (str") and "write at end" in line
                           for line in doc.value.value.splitlines()):
                    continue
                uses = [n for n in ast.walk(fn) if isinstance(n, ast.Name) and n.id == param.arg]
                if len(uses) != 1:
                    continue
                for call in ast.walk(fn):
                    if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                            and isinstance(call.func.value, ast.Name) and call.func.value.id == args.args[0].arg
                            and call.func.attr in methods and call.args and isinstance(call.args[0], ast.Name)
                            and call.args[0].id == dest and uses[0] in call.args
                            and all(isinstance(a, ast.Name) for a in call.args)):
                        continue
                    helper = methods[call.func.attr]
                    path = _guarded_use(helper, call.args.index(uses[0]) + 1, name, protocols)
                    if path:
                        # Project only the guarded read and the marker's payload.
                        # Dispatch and downstream rendering remain assumptions.
                        yield OutputObservation(fn.name, assignment.lineno, {
                            "requested_length": 0,
                            "fallback_length": len(literal),
                            "assumed_pending_empty": True,
                            "dependency_lines": sorted([*lines, doc.lineno, call.lineno, *path]),
                        })


def output_observations(tree):
    """Inspect source syntax and owned literal values. Repository callables never execute."""
    _, module_body = _body(tree.body)
    for fn in ast.walk(tree):
        if not isinstance(fn, ast.FunctionDef) or fn.decorator_list or getattr(fn, "type_params", ()):
            continue
        doc, body = _body(fn.body)
        if len(body) != 1:
            continue
        params = (*fn.args.posonlyargs, *fn.args.args)
        args = tuple(arg.arg for arg in params)
        observation = _line_projection(fn, body[0], args)
        # An example is authoritative here only for the actual, unshadowed
        # standalone definition with a closed built-in implementation.
        if (observation is None and module_body == [fn]
                and all(annotation is None or isinstance(annotation, ast.Name) and annotation.id == "str"
                        for annotation in (fn.returns, *(arg.annotation for arg in params)))):
            observation = _documented_join(fn, doc, body[0], args)
        if observation is not None:
            yield observation
    yield from _empty_outputs(tree)
