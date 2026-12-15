"""Phase 3 Independent Differential, Property-Based, and Metamorphic Semantic Qualification Suite.

Verifies SafeASTExecutor and RepoLens's Python semantic foundation directly against live CPython
across all 13 required semantic domains, a seeded 140-program differential fuzzer (asserting zero
silent semantic divergences), and all 6 required metamorphic invariance properties.
"""

from __future__ import annotations

import ast
import hashlib
import math
import random
from typing import Any

import pytest

from app.agent_runtime.deepresolve_contracts import attested_contract_analysis
from app.agent_runtime.deepresolve_invariants import discover_invariant_defects
from app.agent_runtime.semantic_core import detect_python_resource_and_finally_defects
from app.agent_runtime.source_bound_semantics import (
    SafeASTExecutor,
    SafeInstance,
    _heap_state_fingerprint,
    explore_state_machine_violations,
)
from app.services.causal_investigation import SourceReference


def _make_ref(path: str, source: str) -> tuple[SourceReference, bytes]:
    raw = source.encode("utf-8")
    return (
        SourceReference(
            path=path,
            language="python",
            start=1,
            end=max(1, len(source.splitlines())),
            blob=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
            sha256=hashlib.sha256(raw).hexdigest(),
            projection="phase3-qual",
        ),
        raw,
    )


def _cpython_run(source: str, fn_name: str, args: tuple[Any, ...] = (), kwargs: dict[str, Any] | None = None) -> tuple[str, Any]:
    ns: dict[str, Any] = {}
    try:
        exec(compile(source, "<cpython_ref>", "exec"), ns)
    except Exception as exc:
        return ("RAISED", type(exc).__name__)
    try:
        val = ns[fn_name](*args, **(kwargs or {}))
        return ("RETURNED", val)
    except Exception as exc:
        return ("RAISED", type(exc).__name__)


def _safe_run(source: str, fn_name: str, args: tuple[Any, ...] = (), kwargs: dict[str, Any] | None = None, *, max_steps: int = 3000) -> tuple[str, Any]:
    tree = ast.parse(source)
    ex = SafeASTExecutor({"mod.py": tree}, max_steps=max_steps)
    res = ex.call_function("mod.py", fn_name, args=args, kwargs=kwargs or {})
    if res.outcome == "RETURNED":
        return ("RETURNED", res.return_value)
    if res.outcome == "RAISED":
        return ("RAISED", res.exception_type)
    return (res.outcome, res.unsupported_reason)


def _values_match(a: Any, b: Any) -> bool:
    if type(a) is bool or type(b) is bool:
        return type(a) is type(b) and a == b
    if isinstance(a, float) and isinstance(b, float):
        if math.isnan(a) and math.isnan(b):
            return True
        return math.isclose(a, b, rel_tol=1e-12, abs_tol=1e-12)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_values_match(x, y) for x, y in zip(a, b))
    if isinstance(a, tuple) and isinstance(b, tuple):
        return len(a) == len(b) and all(_values_match(x, y) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return set(a.keys()) == set(b.keys()) and all(_values_match(a[k], b[k]) for k in a)
    if isinstance(a, set) and isinstance(b, set):
        return a == b
    return a == b


# =============================================================================
# PART 1: Live CPython Differential Qualification across ALL 13 Semantic Domains
# =============================================================================

@pytest.mark.parametrize(
    "case_id,source,fn_name,args",
    [
        # 1. Binding & lexical scope
        (
            "scope_legb_nonlocal_global",
            """
G = 10
def entry(x):
    outer = x + G
    def inner():
        nonlocal outer
        outer += 5
        return outer
    a = inner()
    b = inner()
    return (a, b, outer)
""",
            "entry",
            (3,),
        ),
        (
            "scope_unbound_local_error",
            """
X = 100
def entry():
    y = X
    X = 1
    return y
""",
            "entry",
            (),
        ),
        (
            "scope_comp_isolation_and_walrus",
            """
def entry(xs):
    i = 99
    ys = [y for i in xs if (y := i * 2) > 4]
    return (i, y, ys)
""",
            "entry",
            ([1, 2, 3, 4],),
        ),
        (
            "scope_builtin_shadowing",
            """
len = lambda x: 777
def entry(xs):
    return len(xs)
""",
            "entry",
            ([1, 2, 3],),
        ),
        # 2. Module initialization
        (
            "mod_init_default_before_rebind",
            """
BASE = 10
def f(x=BASE):
    return x + BASE
BASE = 25
def entry():
    return f()
""",
            "entry",
            (),
        ),
        (
            "mod_init_mutable_default_capture",
            """
def acc(v, box=[]):
    box.append(v)
    return list(box)
def entry():
    a = acc(1)
    b = acc(2)
    return (a, b)
""",
            "entry",
            (),
        ),
        (
            "mod_init_function_rebinding_and_decorators",
            """
def add_ten(fn):
    def wrapped(x):
        return fn(x) + 10
    return wrapped

def double(fn):
    def wrapped(x):
        return fn(x) * 2
    return wrapped

@add_ten
@double
def calc(x):
    return x + 1

def entry(v):
    return calc(v)
""",
            "entry",
            (4,),
        ),
        (
            "mod_init_conditional_branch",
            """
FLAG = False
if FLAG:
    def pick():
        return "yes"
else:
    def pick():
        return "no"
def entry():
    return pick()
""",
            "entry",
            (),
        ),
        # 3. Function invocation
        (
            "call_posonly_kwonly_varargs_property",
            """
class Box:
    def __init__(self, v):
        self._v = v
    @property
    def val(self):
        return self._v
    @val.setter
    def val(self, nv):
        self._v = nv * 2
    @classmethod
    def make(cls, v):
        return cls(v + 1)
    @staticmethod
    def combine(a, /, b, *args, scale=1, **kw):
        return (a + b + sum(args) + sum(kw.values())) * scale

def entry():
    b = Box.make(4)
    b.val = b.val + 3
    return (b.val, Box.combine(1, 2, 3, 4, scale=2, extra=5))
""",
            "entry",
            (),
        ),
        # 4. Object identity & aliasing
        (
            "alias_shared_list_and_class_state",
            """
class Shared:
    bucket = []
    def __init__(self):
        x = [1]
        self.a = x
        self.b = x

def entry():
    s1 = Shared()
    s2 = Shared()
    s1.a.append(2)
    s1.bucket.append("k")
    return (s1.a is s1.b, list(s1.b), s1.bucket is s2.bucket, list(s2.bucket))
""",
            "entry",
            (),
        ),
        # 5. Inheritance & C3 MRO
        (
            "mro_diamond_super_cooperative",
            """
class A:
    def trace(self):
        return ["A"]
class B(A):
    def trace(self):
        return ["B"] + super().trace()
class C(A):
    def trace(self):
        return ["C"] + super().trace()
class D(B, C):
    def trace(self):
        return ["D"] + super().trace()

def entry():
    d = D()
    return (d.trace(), isinstance(d, C), issubclass(D, A))
""",
            "entry",
            (),
        ),
        (
            "mro_inconsistent_hierarchy_type_error",
            """
class X:
    pass
class Y:
    pass
class A(X, Y):
    pass
class B(Y, X):
    pass
class C(A, B):
    pass
def entry():
    return 1
""",
            "entry",
            (),
        ),
        (
            "mro_duplicate_base_type_error",
            """
class A:
    pass
class B(A, A):
    pass
def entry():
    return 1
""",
            "entry",
            (),
        ),
        # 6. Exceptions
        (
            "exc_multibase_raise_from_else_finally",
            """
class AppErr(ValueError, KeyError):
    pass

def entry(flag):
    log = []
    try:
        if flag == 1:
            raise AppErr("boom") from RuntimeError("cause")
        log.append("ok")
    except KeyError:
        log.append("caught_key")
    else:
        log.append("else")
    finally:
        log.append("finally")
    return log
""",
            "entry",
            (1,),
        ),
        # 7. Control flow & termination
        (
            "cf_loop_else_break_chained_cmp",
            """
def entry(xs):
    out = []
    for x in xs:
        if 2 < x < 6:
            out.append(("mid", x))
            break
    else:
        out.append(("no_break", 0))
    n = 0
    while n < 3:
        n += 1
    else:
        out.append(("while_else", n))
    return out
""",
            "entry",
            ([1, 2, 6, 7],),
        ),
        # 8. Arithmetic & numerical representations
        (
            "arith_neg_floor_mod_bool_math_fraction",
            """
import math
from fractions import Fraction

def entry():
    a = -7 // 3
    b = -7 % 3
    c = (True + True) * 5
    d = Fraction(1, 3) + Fraction(1, 6)
    return (a, b, c, d.numerator, d.denominator, math.floor(-2.3), math.ceil(2.1))
""",
            "entry",
            (),
        ),
        # 9. Container semantics & single-eval AugAssign
        (
            "container_augassign_single_eval_inplace_mul_sets_dicts",
            """
def entry():
    calls = []
    arr = [10, 20, 30]
    def idx():
        calls.append(1)
        return 1
    arr[idx()] += 5
    alias = arr
    arr *= 2
    s = {1, 2}
    s |= {2, 3}
    s &= {2, 3, 4}
    d = {"a": 1}
    d |= {"b": 2}
    return (len(calls), alias is arr, arr, sorted(s), d["a"] + d["b"], arr[::-2])
""",
            "entry",
            (),
        ),
        # 10. Dunder protocol dispatch
        (
            "dunder_add_radd_eq_len_getitem_call",
            """
class Vec:
    def __init__(self, x):
        self.x = x
    def __add__(self, other):
        if isinstance(other, Vec):
            return Vec(self.x + other.x)
        return NotImplemented
    def __radd__(self, other):
        if isinstance(other, int):
            return Vec(other + self.x)
        return NotImplemented
    def __len__(self):
        return abs(self.x)
    def __call__(self, m):
        return self.x * m

def entry():
    v = 5 + Vec(3) + Vec(2)
    return (v.x, len(v), v(4))
""",
            "entry",
            (),
        ),
    ],
)
def test_differential_cpython_13_domains(case_id: str, source: str, fn_name: str, args: tuple[Any, ...]):
    cp_kind, cp_val = _cpython_run(source, fn_name, args=args)
    sa_kind, sa_val = _safe_run(source, fn_name, args=args)
    assert sa_kind == cp_kind, f"{case_id}: SafeASTExecutor={sa_kind}({sa_val!r}) != CPython={cp_kind}({cp_val!r})"
    if cp_kind == "RETURNED":
        assert _values_match(sa_val, cp_val), f"{case_id}: SafeASTExecutor={sa_val!r} != CPython={cp_val!r}"
    else:
        assert sa_val == cp_val, f"{case_id}: SafeASTExecutor exc={sa_val!r} != CPython exc={cp_val!r}"


def test_domain_2_and_5_fail_closed_boundaries():
    # Unresolved base class must NOT fabricate a valid outcome
    src_unresolved = """
class Child(UnknownExternalBase):
    def f(self):
        return 1
def entry():
    return Child().f()
"""
    kind, reason = _safe_run(src_unresolved, "entry")
    assert kind == "UNSUPPORTED", f"Expected UNSUPPORTED for unresolved base, got {kind}: {reason}"

    # Unmodeled external decorator must NOT silently drop the decorator
    src_dec = """
@external_decorator
def f(x):
    return x + 1
def entry():
    return f(2)
"""
    kind_d, reason_d = _safe_run(src_dec, "entry")
    assert kind_d == "UNSUPPORTED", f"Expected UNSUPPORTED for unmodeled decorator, got {kind_d}: {reason_d}"

    # Metaclass kwarg must fail closed
    src_meta = """
class M(metaclass=SomeMeta):
    pass
def entry():
    return M()
"""
    kind_m, reason_m = _safe_run(src_meta, "entry")
    assert kind_m == "UNSUPPORTED", f"Expected UNSUPPORTED for metaclass, got {kind_m}: {reason_m}"


def test_domain_6_and_8_abort_never_swallowed_and_prealloc_bombs():
    # Infinite loop inside try/finally with `finally: return` MUST still abort as BUDGET_EXHAUSTED
    src_loop = """
def entry():
    try:
        while True:
            pass
    finally:
        return "swallowed"
"""
    kind, _ = _safe_run(src_loop, "entry", max_steps=100)
    assert kind == "BUDGET_EXHAUSTED", f"finally:return must never swallow BUDGET_EXHAUSTED, got {kind}"

    # Unsupported op inside try/finally with `finally: return` MUST still abort as UNSUPPORTED
    src_unsup = """
def entry():
    try:
        return eval("1+1")
    finally:
        return 42
"""
    kind_u, _ = _safe_run(src_unsup, "entry")
    assert kind_u == "UNSUPPORTED", f"finally:return must never swallow UNSUPPORTED, got {kind_u}"

    # Memory-bomb pre-allocation defenses (must abort BEFORE allocating!)
    for bomb_src in (
        "def entry():\n    return 2 ** 1000000\n",
        "def entry():\n    return 1 << 50000\n",
        "def entry():\n    return [0] * 100000000\n",
        "def entry():\n    return 'a' * 100000000\n",
        "def entry():\n    return int('9' * 200)\n",
    ):
        kind_b, _ = _safe_run(bomb_src, "entry")
        assert kind_b == "BUDGET_EXHAUSTED", f"Bomb was not blocked pre-allocation: {bomb_src!r} -> {kind_b}"


def test_domain_4_and_10_alias_clone_cycles_fingerprint_and_isolation():
    src = """
class Node:
    def __init__(self, v):
        self.v = v
        self.left = None
        self.right = None

def make_aliased():
    n = Node(1)
    shared = [10]
    n.left = shared
    n.right = shared
    n.self_ref = n
    return n

def make_distinct():
    n = Node(1)
    n.left = [10]
    n.right = [10]
    n.self_ref = n
    return n
"""
    tree = ast.parse(src)
    ex1 = SafeASTExecutor({"m.py": tree})
    r1 = ex1.call_function("m.py", "make_aliased")
    r2 = ex1.call_function("m.py", "make_distinct")
    assert r1.ok and r2.ok
    n1: SafeInstance = r1.return_value
    n2: SafeInstance = r2.return_value

    # Clone preserves cyclic identity and shared list alias!
    c1 = n1.clone()
    assert c1.attrs["self_ref"] is c1
    assert c1.attrs["left"] is c1.attrs["right"]
    assert c1.attrs["left"] is not n1.attrs["left"]
    c1.attrs["left"].append(99)
    assert c1.attrs["right"] == [10, 99]
    assert n1.attrs["left"] == [10]

    # Distinct alias topologies MUST NOT collapse to the same state fingerprint!
    fp_aliased = _heap_state_fingerprint((n1,))
    fp_distinct = _heap_state_fingerprint((n2,))
    assert fp_aliased != fp_distinct

    # Snapshot handles cyclic graphs without RecursionError
    snap = n1.snapshot()
    assert isinstance(snap, dict) and snap["v"] == 1


def test_domain_11_12_13_resource_contract_and_interprocedural_cross_module():
    # Domain 11: Resource ownership
    res_src = """
import os
def bad_fd(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT)
    try:
        with os.fdopen(fd, "w") as f:
            f.write("x")
    except Exception:
        os.close(fd)
        raise
"""
    res_findings = detect_python_resource_and_finally_defects("res.py", ast.parse(res_src))
    assert any(f.code == "RESOURCE_DOUBLE_CLOSE" for f in res_findings)

    # Domain 12: Contract evaluation + positive disproval
    buggy_fmt = (
        'def fmt(value: float, precision: int = 1) -> str:\n'
        '    """Format.\n\n    Args:\n        value: v\n        precision: p\n    Returns:\n        s\n    """\n'
        '    return format(value, ".%if" % (precision - 3))\n'
    )
    fixed_fmt = buggy_fmt.replace("(precision - 3)", "max(0, precision - 3)")
    ref_b, raw_b = _make_ref("c.py", buggy_fmt)
    ref_f, raw_f = _make_ref("c.py", fixed_fmt)
    proofs_b, _ = attested_contract_analysis(raw_b, ref_b, "a" * 40)
    proofs_f, dis_f = attested_contract_analysis(raw_f, ref_f, "a" * 40)
    assert any(p.code == "NEGATIVE_FORMAT_PRECISION" for p in proofs_b)
    assert not any(p.code == "NEGATIVE_FORMAT_PRECISION" for p in proofs_f)
    assert any(d.code == "NEGATIVE_FORMAT_PRECISION" for d in dis_f)

    # Domain 13: Interprocedural cross-module execution + import cycle handling
    mod_a = """
import mod_b
def entry(x):
    return mod_b.helper(x) + mod_b.OFFSET
"""
    mod_b = """
OFFSET = 7
def helper(v):
    return v * 3
"""
    ex = SafeASTExecutor({"mod_a.py": ast.parse(mod_a), "mod_b.py": ast.parse(mod_b)})
    res = ex.call_function("mod_a.py", "entry", args=(5,))
    assert res.ok and res.return_value == 22

    # Import cycle between two modules must terminate deterministically without RecursionError
    cyc_a = "import cyc_b\nA = 1\ndef entry():\n    return A + cyc_b.B\n"
    cyc_b = "import cyc_a\nB = 2\n"
    ex_cyc = SafeASTExecutor({"cyc_a.py": ast.parse(cyc_a), "cyc_b.py": ast.parse(cyc_b)})
    r_cyc = ex_cyc.call_function("cyc_a.py", "entry")
    assert r_cyc.ok and r_cyc.return_value == 3


# =============================================================================
# PART 2: Seeded Property-Based Differential Fuzzer (>= 120 programs, 0 divergences)
# =============================================================================

def _gen_expr(rng: random.Random, vars_: list[str], depth: int = 0) -> str:
    if depth >= 2 or rng.random() < 0.35:
        if rng.random() < 0.5 and vars_:
            return rng.choice(vars_)
        return str(rng.choice([-5, -3, -1, 0, 1, 2, 3, 4, 7]))
    kind = rng.choice(["arith", "cmp", "bool", "unary"])
    if kind == "arith":
        op = rng.choice(["+", "-", "*", "//", "%"])
        lhs = _gen_expr(rng, vars_, depth + 1)
        rhs = _gen_expr(rng, vars_, depth + 1)
        return f"({lhs} {op} {rhs})"
    if kind == "cmp":
        op = rng.choice(["<", "<=", ">", ">=", "==", "!="])
        lhs = _gen_expr(rng, vars_, depth + 1)
        rhs = _gen_expr(rng, vars_, depth + 1)
        return f"(1 if ({lhs} {op} {rhs}) else 0)"
    if kind == "bool":
        op = rng.choice(["and", "or"])
        lhs = _gen_expr(rng, vars_, depth + 1)
        rhs = _gen_expr(rng, vars_, depth + 1)
        return f"({lhs} {op} {rhs})"
    return f"(-({_gen_expr(rng, vars_, depth + 1)}))"


def _generate_fuzz_programs(seed: int = 20261215, count: int = 140) -> list[tuple[str, str, tuple[Any, ...]]]:
    rng = random.Random(seed)
    progs: list[tuple[str, str, tuple[Any, ...]]] = []
    for idx in range(count):
        family = idx % 6
        a, b, c = rng.randint(-5, 6), rng.randint(-5, 6), rng.randint(-3, 5)
        if family == 0:
            # Arithmetic, floor/mod, comparisons, short-circuit
            e1 = _gen_expr(rng, ["a", "b", "c"])
            e2 = _gen_expr(rng, ["a", "b", "c"])
            src = f"def entry(a, b, c):\n    x = {e1}\n    y = {e2}\n    return (x, y)\n"
            progs.append((f"arith_{idx}", src, (a, b, c)))
        elif family == 1:
            # Control flow loops, break/continue/else
            limit = rng.randint(2, 6)
            stop = rng.randint(0, 6)
            skip = rng.randint(0, 5)
            src = (
                f"def entry(a, b, c):\n"
                f"    acc = a\n"
                f"    for i in range({limit}):\n"
                f"        if i == {skip}:\n"
                f"            continue\n"
                f"        acc = acc + i * b\n"
                f"        if i == {stop}:\n"
                f"            break\n"
                f"    else:\n"
                f"        acc += c\n"
                f"    return acc\n"
            )
            progs.append((f"loop_{idx}", src, (a, b, c)))
        elif family == 2:
            # Lexical closures, nonlocal, default capture
            d0 = rng.randint(-4, 5)
            d1 = rng.randint(-4, 5)
            src = (
                f"G = {d0}\n"
                f"def entry(a, b, c):\n"
                f"    cur = a + G\n"
                f"    def step(x, k=G):\n"
                f"        nonlocal cur\n"
                f"        cur = cur + x + k\n"
                f"        return cur\n"
                f"    r1 = step(b)\n"
                f"    r2 = step(c, {d1})\n"
                f"    return (r1, r2, cur)\n"
            )
            progs.append((f"scope_{idx}", src, (a, b, c)))
        elif family == 3:
            # Aliasing, container mutation, in-place ops
            src = (
                f"def entry(a, b, c):\n"
                f"    xs = [a, b]\n"
                f"    ys = xs\n"
                f"    zs = list(xs)\n"
                f"    xs.append(c)\n"
                f"    ys[0] += 3\n"
                f"    d = {{'k': a, 'm': b}}\n"
                f"    d['k'] = d.get('m', 0) + c\n"
                f"    return (xs is ys, xs is zs, list(ys), zs, d['k'])\n"
            )
            progs.append((f"alias_{idx}", src, (a, b, c)))
        elif family == 4:
            # Diamond inheritance & cooperative super()
            m1 = rng.randint(1, 5)
            m2 = rng.randint(1, 5)
            m3 = rng.randint(1, 5)
            src = (
                f"class Root:\n"
                f"    def f(self, x):\n"
                f"        return x + {m1}\n"
                f"class Left(Root):\n"
                f"    def f(self, x):\n"
                f"        return super().f(x) + {m2}\n"
                f"class Right(Root):\n"
                f"    def f(self, x):\n"
                f"        return super().f(x) * {m3}\n"
                f"class Join(Left, Right):\n"
                f"    def f(self, x):\n"
                f"        return super().f(x) + 1\n"
                f"def entry(a, b, c):\n"
                f"    return Join().f(a + b - c)\n"
            )
            progs.append((f"mro_{idx}", src, (a, b, c)))
        else:
            # Try / except / else / finally
            raise_exc = rng.choice(["ValueError", "KeyError", "ZeroDivisionError"])
            catch_exc = rng.choice(["ValueError", "KeyError", "LookupError", "ArithmeticError"])
            override_fin = rng.random() < 0.25
            fin_line = "        return -99\n" if override_fin else "        out.append('fin')\n"
            src = (
                f"def entry(a, b, c):\n"
                f"    out = []\n"
                f"    try:\n"
                f"        if a > b:\n"
                f"            raise {raise_exc}('e')\n"
                f"        out.append(c)\n"
                f"    except {catch_exc}:\n"
                f"        out.append('caught')\n"
                f"    else:\n"
                f"        out.append('else')\n"
                f"    finally:\n"
                f"{fin_line}"
                f"    return out\n"
            )
            progs.append((f"exc_{idx}", src, (a, b, c)))
    return progs


def test_seeded_property_based_differential_fuzzer_zero_silent_divergences():
    programs = _generate_fuzz_programs(seed=20261215, count=140)
    assert len(programs) == 140
    semantically_executed = 0
    for case_id, src, args in programs:
        cp_kind, cp_val = _cpython_run(src, "entry", args=args)
        sa_kind, sa_val = _safe_run(src, "entry", args=args)
        if sa_kind in ("UNSUPPORTED", "BUDGET_EXHAUSTED"):
            continue
        semantically_executed += 1
        assert sa_kind == cp_kind, (
            f"Silent divergence on {case_id}: SafeASTExecutor={sa_kind}({sa_val!r}) "
            f"!= CPython={cp_kind}({cp_val!r})\nSource:\n{src}\nArgs: {args}"
        )
        if cp_kind == "RETURNED":
            assert _values_match(sa_val, cp_val), (
                f"Return value divergence on {case_id}: SafeASTExecutor={sa_val!r} "
                f"!= CPython={cp_val!r}\nSource:\n{src}\nArgs: {args}"
            )
        else:
            assert sa_val == cp_val, (
                f"Exception type divergence on {case_id}: SafeASTExecutor={sa_val!r} "
                f"!= CPython={cp_val!r}\nSource:\n{src}\nArgs: {args}"
            )
    # Must achieve strong real semantic execution coverage (not trivial bailouts!)
    assert semantically_executed >= 120, f"Too few fuzzed programs executed: {semantically_executed}/140"


# =============================================================================
# PART 3: All 6 Required Metamorphic Invariance Properties
# =============================================================================

def test_metamorphic_1_renaming_irrelevant_symbols_preserves_conclusions():
    src_a = """
def helper_alpha(v):
    return v + 1

def check_bounds(x: int) -> int:
    unused_tmp = helper_alpha(x)
    if x > 10 and x < 5:
        return -1
    return unused_tmp
"""
    src_b = """
def renamed_aux_fn(q):
    return q + 1

def check_bounds(x: int) -> int:
    renamed_local = renamed_aux_fn(x)
    if x > 10 and x < 5:
        return -1
    return renamed_local
"""
    ref_a, raw_a = _make_ref("m.py", src_a)
    ref_b, raw_b = _make_ref("m.py", src_b)
    inv_a = discover_invariant_defects(raw_a, ref_a, "a" * 40)
    inv_b = discover_invariant_defects(raw_b, ref_b, "a" * 40)
    assert {(f.code, f.function) for f in inv_a} == {(f.code, f.function) for f in inv_b}
    assert _safe_run(src_a, "check_bounds", (7,)) == _safe_run(src_b, "check_bounds", (7,))


def test_metamorphic_2_reordering_independent_operations_invents_no_defects():
    src_a = """
def compute(a: int, b: int) -> int:
    x = a + 1
    y = b * 2
    if a == b:
        return 0
    return (x + y) // (a - b)
"""
    src_b = """
def compute(a: int, b: int) -> int:
    y = b * 2
    x = a + 1
    if a == b:
        return 0
    return (x + y) // (a - b)
"""
    ref_a, raw_a = _make_ref("m.py", src_a)
    ref_b, raw_b = _make_ref("m.py", src_b)
    proofs_a, dis_a = attested_contract_analysis(raw_a, ref_a, "a" * 40)
    proofs_b, dis_b = attested_contract_analysis(raw_b, ref_b, "a" * 40)
    assert {(p.code, p.function) for p in proofs_a} == {(p.code, p.function) for p in proofs_b} == set()
    assert {(d.code, d.function) for d in dis_a} == {(d.code, d.function) for d in dis_b}
    for args in ((5, 2), (3, 3), (-4, 1)):
        assert _safe_run(src_a, "compute", args) == _safe_run(src_b, "compute", args)


def test_metamorphic_3_equivalent_expressions_retain_equivalent_semantics():
    pairs = [
        (
            "def f(a, b):\n    return not (a > 0 and b > 0)\n",
            "def f(a, b):\n    return (not (a > 0)) or (not (b > 0))\n",
        ),
        (
            "def f(a, b):\n    return 0 < a < b\n",
            "def f(a, b):\n    return (0 < a) and (a < b)\n",
        ),
        (
            "def f(a, b):\n    return (a + b) * 2\n",
            "def f(a, b):\n    return (a + b) + (a + b)\n",
        ),
    ]
    for src1, src2 in pairs:
        for args in ((-2, 3), (0, 5), (2, 5), (6, 2)):
            assert _safe_run(src1, "f", args) == _safe_run(src2, "f", args)


def test_metamorphic_4_irrelevant_setup_ops_do_not_change_root_cause_attribution():
    base_src = """
class Vault:
    def __init__(self):
        self.balance = 100
        self.log = []

    def corrupt(self):
        self.balance = -50

    def audit(self):
        assert self.balance >= 0
"""
    with_noise_src = """
class Vault:
    def __init__(self):
        self.balance = 100
        self.log = []
        self.tag = "ok"

    def noop_ping(self):
        self.tag = "pinged"

    def record_note(self):
        self.log.append("note")

    def corrupt(self):
        self.balance = -50

    def audit(self):
        assert self.balance >= 0
"""
    v_base = explore_state_machine_violations({"v.py": ast.parse(base_src)})
    v_noise = explore_state_machine_violations({"v.py": ast.parse(with_noise_src)})
    assert v_base and v_noise
    assert v_base[0].origin_method == "Vault.corrupt"
    assert v_noise[0].origin_method == "Vault.corrupt"
    assert v_base[0].failure_method == "Vault.audit"
    assert v_noise[0].failure_method == "Vault.audit"


def test_metamorphic_5_reordering_file_discovery_preserves_verified_defects():
    mod_main = """
import mod_util
class Acc:
    def __init__(self):
        self.total = 10
    def break_it(self):
        self.total = mod_util.bad_delta()
    def check_invariant(self):
        assert self.total >= 0
"""
    mod_util = """
def bad_delta():
    return -5
"""
    tree_main = ast.parse(mod_main)
    tree_util = ast.parse(mod_util)
    v_order_1 = explore_state_machine_violations({"mod_main.py": tree_main, "mod_util.py": tree_util})
    v_order_2 = explore_state_machine_violations({"mod_util.py": tree_util, "mod_main.py": tree_main})
    assert len(v_order_1) == len(v_order_2) >= 1
    assert v_order_1[0].origin_method == v_order_2[0].origin_method == "Acc.break_it"
    assert v_order_1[0].failure_method == v_order_2[0].failure_method


def test_metamorphic_6_equivalent_programs_never_get_contradictory_proof_outcomes():
    # Two semantically equivalent guarded division implementations: neither may get a proof while the other gets a disproval
    equiv_1 = """
def safe_ratio(a: int, b: int) -> float:
    if a == b:
        return 0.0
    return a / (a - b)
"""
    equiv_2 = """
def safe_ratio(a: int, b: int) -> float:
    if b == a:
        return 0.0
    return a / (a - b)
"""
    ref1, raw1 = _make_ref("e1.py", equiv_1)
    ref2, raw2 = _make_ref("e2.py", equiv_2)
    p1, d1 = attested_contract_analysis(raw1, ref1, "a" * 40)
    p2, d2 = attested_contract_analysis(raw2, ref2, "a" * 40)
    # Neither may emit ZERO_DIVISOR proof; both must agree on ZERO_DIVISOR disproval
    assert not any(p.code == "ZERO_DIVISOR" for p in p1)
    assert not any(p.code == "ZERO_DIVISOR" for p in p2)
    assert any(d.code == "ZERO_DIVISOR" for d in d1)
    assert any(d.code == "ZERO_DIVISOR" for d in d2)
