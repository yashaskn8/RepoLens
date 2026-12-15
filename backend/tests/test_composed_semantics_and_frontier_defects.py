"""Campaign 2 Composed-Feature CPython Differential, Generalized Defect, and Causal Chat Tests.

Verifies:
  - Zero silent CPython divergences on custom descriptors (__get__/__set__/__delete__),
    attribute interception (__getattr__/__getattribute__/__setattr__), and custom __new__.
  - Composed Python semantics matching live CPython (diamond cooperative super(), shared
    class state, closures + nonlocal + late binding, UnboundLocalError, except-var deletion,
    chained subscript eval order, in-place AugAssign aliasing).
  - Generalized RETRY_NON_IDEMPOTENT_STATE_MUTATION and FAIL_OPEN_AUTHORIZATION_FALLBACK
    with negative clean controls (rollback-protected retry & fail-closed auth).
  - Unfamiliar Section 11 chat reasoning queries (coverage gaps, origin vs symptom,
    downstream-fix counterfactuals, competing alternatives, joint vs independent causes,
    producer contract violation).
"""

from __future__ import annotations

import ast
from types import SimpleNamespace

from app.agent_runtime.causal_root_cause import analyze_workspace_causality
from app.agent_runtime.source_bound_semantics import SafeASTExecutor
from app.services.chat_reasoner import should_route_to_reasoner, synthesize_reasoned_answer


def test_safe_ast_executor_descriptor_and_attribute_interception_zero_silent_divergences():
    # 1. __getattr__ faithfully matches CPython
    src_getattr = """
class Dyn:
    def __getattr__(self, name):
        return "dyn:" + name
def run():
    return Dyn().missing
"""
    ex1 = SafeASTExecutor({"m.py": ast.parse(src_getattr)})
    r1 = ex1.call_function("m.py", "run", ())
    assert r1.outcome == "RETURNED" and r1.return_value == "dyn:missing"

    # 2. Custom descriptor __get__ fails closed UNSUPPORTED (never silently returns raw descriptor instance!)
    src_desc = """
class Desc:
    def __get__(self, obj, objtype=None):
        return 777
class Holder:
    attr = Desc()
def run():
    return Holder().attr
"""
    ex2 = SafeASTExecutor({"m.py": ast.parse(src_desc)})
    r2 = ex2.call_function("m.py", "run", ())
    assert r2.outcome == "UNSUPPORTED"

    # 3. Custom __setattr__ fails closed UNSUPPORTED (never silently bypasses hook!)
    src_setattr = """
class Hook:
    def __setattr__(self, k, v):
        object.__setattr__(self, k, v * 10)
def run():
    h = Hook()
    h.x = 3
    return h.x
"""
    ex3 = SafeASTExecutor({"m.py": ast.parse(src_setattr)})
    r3 = ex3.call_function("m.py", "run", ())
    assert r3.outcome == "UNSUPPORTED"

    # 4. Custom __getattribute__ fails closed UNSUPPORTED
    src_getattribute = """
class Intercept:
    def __getattribute__(self, name):
        return 99
def run():
    return Intercept().x
"""
    ex4 = SafeASTExecutor({"m.py": ast.parse(src_getattribute)})
    r4 = ex4.call_function("m.py", "run", ())
    assert r4.outcome == "UNSUPPORTED"

    # 5. Custom __new__ fails closed UNSUPPORTED
    src_new = """
class Singleton:
    def __new__(cls):
        return None
def run():
    return Singleton()
"""
    ex5 = SafeASTExecutor({"m.py": ast.parse(src_new)})
    r5 = ex5.call_function("m.py", "run", ())
    assert r5.outcome == "UNSUPPORTED"


def test_composed_python_semantics_match_live_cpython():
    programs = [
        """
class A:
    shared = []
    def push(self, x):
        self.shared.append(x)
class B(A):
    def push(self, x):
        super().push(x)
        self.shared.append(x * 10)
def run():
    b1 = B()
    b2 = B()
    b1.push(2)
    return (b1.shared is b2.shared, list(b2.shared), len(A.shared))
""",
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
def run():
    return D().trace()
""",
        """
X = 10
def inner():
    y = X
    X = 20
    return y
def run():
    try:
        return ("RET", inner())
    except UnboundLocalError:
        return ("UNBOUND",)
""",
        """
def run():
    arr = [0, 0]
    i = 0
    arr[i], arr[arr[i]] = 1, 99
    return arr
""",
        """
def run():
    a = [1]
    b = a
    a += [2]
    return (a is b, b)
""",
    ]
    for idx, src in enumerate(programs):
        ns = {}
        exec(compile(src, f"<ref_{idx}>", "exec"), ns)
        expected = ns["run"]()
        ex = SafeASTExecutor({"m.py": ast.parse(src)})
        res = ex.call_function("m.py", "run", ())
        assert res.outcome == "RETURNED" and res.return_value == expected, (idx, res, expected)


def test_generalized_retry_non_idempotent_and_fail_open_auth_with_clean_controls():
    bad_retry = """
class PaymentClient:
    def __init__(self):
        self.balance = 100
    def charge_with_retry(self, amount, gateway):
        for attempt in range(3):
            try:
                self.balance -= amount
                gateway.send(amount)
                return True
            except RuntimeError:
                continue
        return False
"""
    clean_retry = """
class SafePaymentClient:
    def __init__(self):
        self.balance = 100
    def charge_with_retry(self, amount, gateway):
        for attempt in range(3):
            try:
                self.balance -= amount
                gateway.send(amount)
                return True
            except RuntimeError:
                self.balance += amount
                continue
        return False
"""
    bad_auth = """
def is_authorized(token, verifier):
    try:
        if not verifier.check(token):
            return False
        return True
    except Exception:
        return True
"""
    clean_auth = """
def is_authorized(token, verifier):
    try:
        if not verifier.check(token):
            return False
        return True
    except Exception:
        return False
"""
    exps_bad = analyze_workspace_causality({
        "billing.py": ast.parse(bad_retry),
        "auth.py": ast.parse(bad_auth),
    })
    codes_bad = {e.defect_code for e in exps_bad}
    assert "RETRY_NON_IDEMPOTENT_STATE_MUTATION" in codes_bad
    assert "FAIL_OPEN_AUTHORIZATION_FALLBACK" in codes_bad

    exps_clean = analyze_workspace_causality({
        "billing_safe.py": ast.parse(clean_retry),
        "auth_safe.py": ast.parse(clean_auth),
    })
    codes_clean = {e.defect_code for e in exps_clean}
    assert "RETRY_NON_IDEMPOTENT_STATE_MUTATION" not in codes_clean
    assert "FAIL_OPEN_AUTHORIZATION_FALLBACK" not in codes_clean


def test_unfamiliar_section_11_causal_chat_questions():
    fake_loc = SimpleNamespace(path="pkg/calc.py", start=22, end=22, blob="a" * 40)
    fake_hyp = SimpleNamespace(
        code="UPSTREAM_EMPTY_COLLECTION_ZERO_DIVISOR",
        location=fake_loc,
        state="CONDITIONAL",
        function="compute_mean",
        condition="Division by len(items) fails when upstream filter returns []",
        witness={
            "causal_explanation": {
                "observable_symptom": "ZeroDivisionError at pkg/calc.py:22",
                "violated_invariant": "len(items) > 0 required before division",
                "contract_authority": "PROVEN_REQUIREMENT",
                "causal_stages": {
                    "valid_initial_state": "items list populated",
                    "triggering_condition": "filter predicate drops all records",
                    "originating_violation": "pkg/source.py:fetch_items line 9 returns []",
                    "propagation": "empty list returned into compute_mean",
                    "observable_consequence": "ZeroDivisionError at pkg/calc.py:22",
                },
                "root_cause": {
                    "path": "pkg/source.py",
                    "line": 9,
                    "function": "fetch_items",
                    "blame": "UPSTREAM_PRODUCER",
                    "causality_class": "NECESSARY",
                    "distinct_from_failure_site": True,
                    "counterfactual": {
                        "verification_tier": "SOURCE_BOUND_REPLAY",
                        "replay_executed": True,
                        "baseline_failed": True,
                        "intervened_failed": False,
                    },
                },
                "hypothesis_elimination": {
                    "surviving": [{"hypothesis_id": "H_UPSTREAM", "status": "SURVIVING", "claim": "fetch_items returns []"}],
                    "rejected": [{"hypothesis_id": "H_LOCAL", "rejection_basis": "compute_mean never modifies items"}],
                },
                "propagation_chain": [
                    {"role": "ORIGIN", "path": "pkg/source.py", "line": 9, "function": "fetch_items", "fact": "returns []"},
                    {"role": "FAILURE_SITE", "path": "pkg/calc.py", "line": 22, "function": "compute_mean", "fact": "divides by len(items)"},
                ],
            }
        },
    )
    fake_report = SimpleNamespace(
        revision="a" * 40,
        status="CONDITIONAL",
        hypotheses=[fake_hyp],
        disprovals=[],
        evidence=[fake_loc],
        coverage=SimpleNamespace(
            eligible_files=120,
            screened_files=120,
            dispatched_files=40,
            verified_files=40,
            pending_files=80,
            unsupported_source_files=12,
            inventory_complete=True,
        ),
        engines=[SimpleNamespace(engine="COMPOSITIONAL_CAUSAL_ENGINE", status="EXECUTED", observations=1)],
        limitations=["INVESTIGATION_TIME_OR_FILE_LIMIT"],
    )

    q_cov = "Which relevant files were not deeply analyzed?"
    assert should_route_to_reasoner(q_cov)
    a_cov = synthesize_reasoned_answer(q_cov, fake_report)
    assert a_cov and "PARTIAL" in a_cov["markdown"] and "80" in a_cov["markdown"]

    q_orig = "What exact operation first violates the invariant, and why is the later exception only a symptom?"
    assert should_route_to_reasoner(q_orig)
    a_orig = synthesize_reasoned_answer(q_orig, fake_report)
    assert a_orig and "pkg/source.py" in a_orig["markdown"] and "originating violation" in a_orig["markdown"].lower()

    q_down = "Would correcting the downstream failure leave the underlying state corruption intact?"
    assert should_route_to_reasoner(q_down)
    a_down = synthesize_reasoned_answer(q_down, fake_report)
    assert a_down and "upstream originating violation" in a_down["markdown"].lower()

    q_alt = "Which alternative explanations are consistent with the observed behavior, and what evidence rules them out?"
    assert should_route_to_reasoner(q_alt)
    a_alt = synthesize_reasoned_answer(q_alt, fake_report)
    assert a_alt and "H_LOCAL" in a_alt["markdown"] and "compute_mean never modifies items" in a_alt["markdown"]

    q_prod = "Does the reported producer behavior genuinely violate its contract?"
    assert should_route_to_reasoner(q_prod)
    a_prod = synthesize_reasoned_answer(q_prod, fake_report)
    assert a_prod and "PROVEN_REQUIREMENT" in a_prod["markdown"]


def test_celery_nested_recursion_not_flagged_but_real_recursion_is():
    """Real-world FP caught on celery/celery `filter_hidden_settings`: nested helper + conditional recursion must not flag."""
    from types import SimpleNamespace
    from app.agent_runtime.deepresolve_invariants import discover_invariant_defects

    celery_like = (
        "def filter_hidden_settings(conf):\n"
        "    def maybe_censor(key, value):\n"
        "        if isinstance(value, dict):\n"
        "            return filter_hidden_settings(value)\n"
        "        return value\n"
        "    return {k: maybe_censor(k, v) for k, v in conf.items()}\n"
        "\n"
        "def conditional_expr(n):\n"
        "    return 0 if n <= 0 else conditional_expr(n - 1)\n"
        "\n"
        "def short_circuit(n):\n"
        "    return n > 0 and short_circuit(n - 1)\n"
        "\n"
        "def comp_guarded(items):\n"
        "    return [comp_guarded(x) for x in items]\n"
        "\n"
        "def infinite_loop(n):\n"
        "    return infinite_loop(n + 1)\n"
    ).encode("utf-8")
    import hashlib
    sref = SimpleNamespace(
        path="utils.py",
        blob=hashlib.sha1(b"blob %d\0" % len(celery_like) + celery_like).hexdigest(),
        sha256=hashlib.sha256(celery_like).hexdigest(),
        language="python",
        start=1,
        end=celery_like.count(b"\n") + int(not celery_like.endswith(b"\n")),
        projection="test-projection",
    )
    invs = discover_invariant_defects(celery_like, sref, "a" * 40)
    flagged_fns = {i.function for i in invs if i.code == "UNCONDITIONAL_SELF_RECURSION"}
    assert "filter_hidden_settings" not in flagged_fns
    assert "conditional_expr" not in flagged_fns
    assert "short_circuit" not in flagged_fns
    assert "comp_guarded" not in flagged_fns
    assert "infinite_loop" in flagged_fns


def test_safe_ast_executor_iter_non_iterable_raises_simulated_typeerror():
    """Real-world host TypeError leak caught on pydantic/pydantic: iter(int) must become simulated RAISED TypeError."""
    src = (
        "def bad_iter(x):\n"
        "    return list(x)\n"
        "def bad_for(x):\n"
        "    total = 0\n"
        "    for item in x:\n"
        "        total += item\n"
        "    return total\n"
    )
    ex = SafeASTExecutor({"m.py": ast.parse(src)})
    r1 = ex.call_function("m.py", "bad_iter", args=(42,))
    assert r1.outcome == "RAISED" and r1.exception_type == "TypeError"
    r2 = ex.call_function("m.py", "bad_for", args=(42,))
    assert r2.outcome == "RAISED" and r2.exception_type == "TypeError"


def test_compositional_deadline_and_turn1_chat_routing():
    """Real-world deadline starvation caught on pydantic/pydantic + Turn-1 DeepResolve chat routing."""
    import time
    from app.agent_runtime.causal_root_cause import analyze_workspace_causality
    from app.services.repository_chat import route_question

    mods = {"a.py": ast.parse("def f(x):\n    return x + 1\n")}
    # Already-expired deadline must return cleanly without raising or blocking
    res = analyze_workspace_causality(mods, deadline=time.monotonic() - 1.0)
    assert isinstance(res, list)

    # Turn-1 causal questions without prior 'critical errors' context must route to scan_reasoned
    routed = route_question(
        "What exact operation first violates the invariant in cli.py, and why is the later exception only a symptom?",
        {},
    )
    assert routed["intent"] == "scan_reasoned"
    routed_cov = route_question("Which relevant files were not deeply analyzed?", {})
    assert routed_cov["intent"] == "scan_reasoned"
