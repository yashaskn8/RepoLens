"""Offline checks of public development witnesses. No scanner imports or target execution."""

import ast
import dis
import hashlib
import itertools
import math
import types


def one(tree, kind, line):
    (node,) = (n for n in ast.walk(tree) if isinstance(n, kind) and n.lineno == line)
    return node


def fenwick(tree, proof, _):
    # The ordinary worker records individual writes and reads. Independently
    # reconstruct interval contents, including the final value from each write.
    calls = proof["calls"]
    (n,) = calls[0]["args"]
    assert 1 <= n <= 1000 and proof["contract"]["operation"] == "maximum"
    links = proof["influential_read"]
    write = one(tree, ast.Assign, links["write"])
    read = one(tree, ast.Assign, links["read"])
    assert isinstance(write.value, ast.Call) and write.value.func.id == "max"
    assert len(write.value.args) == 3 and all(isinstance(v, ast.Name) for v in write.value.args)
    assert isinstance(write.targets[0], ast.Subscript) and read.value.func.id == "max"
    assert ast.dump(write.targets[0].value) == ast.dump(read.value.args[1].value)
    assert any(n.lineno == proof["line"] for n in ast.walk(tree) if isinstance(n, ast.Return))
    actual, values = {}, [None] * n
    for call in calls[1:-1]:
        index, value = call["args"]
        assert 0 <= index < n and type(value) is int
        values[index] = value
        while index < n:
            left = (index + 1) & index
            actual[index] = value if left == index else max(value, left, index)
            index |= index + 1
    lo, hi = calls[-1]["args"]
    assert 0 <= lo < hi <= n and None not in values
    i = links["index"]
    assert hi - 1 == i and (i & (i + 1)) > lo
    assert actual[i] == links["value"] and links in proof["reads"]
    assert [write.lineno, i, actual[i]] in proof["writes"]
    expected = max(values[lo:hi])
    result, right = 0, hi - 1
    while lo <= right:
        prev = (right & (right + 1)) - 1
        if lo <= prev:
            result, right = max(result, actual[right]), prev
        else:
            result, right = max(result, values[right]), right - 1
    assert expected == proof["expected"] != proof["actual"] == result
    return write.lineno, {"read": read.lineno, "actual": result, "expected": expected}


def linear(node, env):
    if isinstance(node, ast.Name):
        return env[node.id]
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return node.value
    assert isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub))
    sign = 1 if isinstance(node.op, ast.Add) else -1
    return linear(node.left, env) + sign * linear(node.right, env)


def recursion(tree, proof, _):
    entry, function = [
        next(f for f in tree.body if isinstance(f, ast.FunctionDef) and f.name == name)
        for name in (proof["entry_function"], proof["function"])
    ]
    initial = entry.body[-2].value
    assert initial.func.id == function.name and isinstance(entry.body[1].value, ast.List)
    example = ast.get_docstring(entry, clean=False)
    contract = proof["contract"]
    assert contract["documented_exception"] == "RecursionError" and "RecursionError" in example
    base, loop = function.body
    assert isinstance(base, ast.If) and not base.orelse and isinstance(base.body[-1], ast.Return)
    (op,) = base.test.ops
    assert isinstance(op, ast.Eq) and isinstance(loop, ast.For) and loop.iter.func.id == "range"
    lo, hi = loop.iter.args
    assert loop.body[0].value.func.attr == "append"
    call = loop.body[1].value
    assert (
        call.func.id == function.name and call.lineno == proof["line"] and call.col_offset == proof["column"]
    )
    names = [a.arg for a in function.args.args]
    args = dict(zip(names, initial.args, strict=True))
    current = {k: linear(args[k], proof["kwargs"]) for k in proof["entry"]}
    assert current == proof["entry"] and proof["delta"].keys() == current.keys()
    # Affine-only syntax means two points determine the exact intercept and
    # slope. Require the base guard to diverge and the first branch to persist.
    margins, widths = [], []
    for depth in (0, 1):
        env = {k: v + depth * proof["delta"][k] for k, v in current.items()}
        margins.append(linear(base.test.left, env) - linear(base.test.comparators[0], env))
        env[loop.target.id] = linear(lo, env)
        widths.append(linear(hi, env) - env[loop.target.id])
        for k, arg in zip(names, call.args, strict=True):
            if k in current:
                assert linear(arg, env) == env[k] + proof["delta"][k]
    assert margins[0] and margins[0] * (margins[1] - margins[0]) >= 0
    assert widths[1] >= widths[0] > 0 and proof["range_width"] == [widths[0], widths[1] - widths[0]]
    return call.lineno, {"base_distances": margins, "widths": widths, "documented_stack_exhaustion": True}


def search(tree, proof, _):
    # Compile for disassembly only. The module and its functions are never run.
    code = compile(tree, "<source>", "exec", dont_inherit=True, optimize=0)
    (method,) = (
        f
        for cls in code.co_consts
        if isinstance(cls, types.CodeType)
        for f in cls.co_consts
        if isinstance(f, types.CodeType) and f.co_name == proof["function"]
    )
    ins = list(dis.get_instructions(method))
    (loc,) = (
        i for i, n in enumerate(ins) if n.opname == "STORE_FAST" and n.positions.lineno == proof["line"]
    )
    jump = ins[loc + 1]
    assert jump.opname == "JUMP_BACKWARD"
    (target,) = (i for i, n in enumerate(ins) if n.offset == jump.argval)
    assert ins[target].opname == "FOR_ITER" and ins[target].positions.lineno == proof["loop"]
    store = ins[target + 1]
    assert store.opname == "STORE_FAST" and store.argval == ins[loc].argval == proof["variable"]
    assert proof["compiler_rebind"] is True
    (init,) = (n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "__init__")
    params = [a.arg for a in init.args.args[1:]]
    inputs = dict(zip(params, proof["args"]))
    inputs.update(proof["kwargs"])
    text, pattern = (inputs[k] for k in params)
    assert isinstance(text, str) and isinstance(pattern, str) and len(text) > len(pattern) > 0
    mismatch = next(i for i in reversed(range(len(pattern))) if pattern[i] != text[i])
    shift = mismatch - pattern.rfind(text[mismatch])
    iterator = iter(range(len(text) - len(pattern) + 1))
    assert (
        next(iterator) == proof["current"] and next(iterator) == proof["next"] != proof["assigned"] == shift
    )
    return proof["line"], {"assigned": shift, "next_iteration": proof["next"], "effect": "lost skip"}


def integer(tree, proof, files):
    x, y = proof["inputs"]
    assert type(x) is int and type(y) is int and x == 0 and y > 0
    witness = proof["path_witness"]
    assert (
        witness["inputs"] == [x, y] and witness["line"] == proof["line"] and witness["code"] == "ZERO_DIVISOR"
    )
    (expr,) = (
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.BinOp)
        and n.lineno == witness["line"]
        and n.col_offset == proof["column"]
        and isinstance(n.op, ast.Mod)
    )
    (fn,) = (n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == proof["function"])
    assert expr.right.id == fn.args.args[0].arg and expr.left.id == fn.body[2].targets[0].id
    assert proof["operands"] == [max(x, y), x] and proof["uncaught"] == "ZeroDivisionError"
    # Follow the peer implementation's real import. Only its zero-input base
    # case is needed. A missing helper or divergent formula fails the review.
    (peer,) = (
        n
        for n in tree.body
        if isinstance(n, ast.FunctionDef) and n.body[0].lineno == proof["contract"]["peer"]
    )
    formula = peer.body[1].value
    assert isinstance(formula.op, ast.Mult) and isinstance(formula.left.op, ast.FloorDiv)
    call = formula.left.right
    assert (
        [arg.id for arg in call.args]
        == [a.arg for a in peer.args.args]
        == [formula.left.left.id, formula.right.id]
    )
    (imp,) = (
        n for n in tree.body if isinstance(n, ast.ImportFrom) and any(a.name == call.func.id for a in n.names)
    )
    path = imp.module.replace(".", "/") + ".py"
    (helper,) = (
        f for f in ast.parse(files[path]).body if isinstance(f, ast.FunctionDef) and f.name == call.func.id
    )
    result = helper.body[1].value
    assert isinstance(result, ast.IfExp) and isinstance(result.test.ops[0], ast.Eq)
    assert result.test.left.id == helper.args.args[0].arg and result.test.comparators[0].value == 0
    assert result.body.func.id == "abs" and result.body.args[0].id == helper.args.args[1].arg
    assert math.gcd(x, y) == abs(y) and x // abs(y) * y == math.lcm(x, y) == proof["contract"]["expected"]
    return expr.lineno, {
        "operands": [max(x, y), x],
        "peer": math.lcm(x, y),
        "dependency": path,
        "base_case": helper.body[1].lineno,
    }


def polynomial(tree, proof, _):
    pts = proof["inputs"]
    size = len(pts)
    assert 2 <= size <= 6 and len({x for x, y in pts}) == size
    assert all(y == proof["contract"]["constant"] for x, y in pts)
    matrix = [[x**degree for degree in reversed(range(size))] for x, y in pts]
    determinant = 0
    for order in itertools.permutations(range(size)):
        inversions = sum(x > y for i, x in enumerate(order) for y in order[i + 1 :])
        determinant += (-1) ** inversions * math.prod(matrix[i][j] for i, j in enumerate(order))
    assert determinant and abs(determinant) == abs(proof["contract"]["difference_product"])
    assert proof["cells"] == [[1, 0], [0, 0]]
    assert [matrix[1][0], matrix[0][0]] == proof["operands"] and matrix[0][0] == 0
    expr = one(tree, ast.BinOp, proof["line"])
    assert isinstance(expr.op, ast.Div) and expr.col_offset == proof["column"]
    assert expr.left.value.value.id == expr.right.value.value.id
    assert expr.right.value.slice.id == expr.right.slice.id == expr.left.slice.id != expr.left.value.slice.id
    assert proof["uncaught"] == "ZeroDivisionError"
    return expr.lineno, {"determinant": determinant, "ratio": proof["operands"]}


CHECKS = {
    "DOCUMENTED_RANGE_REDUCTION": fenwick,
    "UNBOUNDED_RECURSIVE_PATH": recursion,
    "ITERATOR_OVERWRITES_UPDATE": search,
    "INTEGER_REDUCTION_BOUNDARY": integer,
    "DOCUMENTED_POLYNOMIAL_INTERPOLATION": polynomial,
}


def verify_python(path, rule, line, proof, files):
    tree = ast.parse(files[path])
    assert proof["contract"]["kind"] == rule and proof["line"] == line
    assert proof["unsupported"] == [] and proof["assumptions"] and line in proof["path_lines"]
    assert 0 < proof["steps"] <= proof["step_limit"]
    if "source_ast_sha256" in proof:
        assert (
            hashlib.sha256(ast.dump(tree, include_attributes=True).encode()).hexdigest()
            == proof["source_ast_sha256"]
        )
    return CHECKS[rule](tree, proof, files)
