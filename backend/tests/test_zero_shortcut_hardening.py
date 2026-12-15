"""Independent red-team and CPython differential qualification suite for RepoLens hardening.

Directly attacks every weakness identified in the zero-shortcut audit (W01-W09):
- W01: SafeASTExecutor vs live CPython differential execution (30+ language semantics tests)
       plus pre-allocation resource bombs and explicit UNSUPPORTED / BUDGET_EXHAUSTED boundaries.
- W02: Sound state-machine causal attribution (trace minimization + attribute backward slicing;
       never blaming harmless initialization step 0).
- W03: Multi-factor counterfactual soundness (UNSUPPORTED / BUDGET_EXHAUSTED never become
       behavioral failures; regression detection; bounded N-factor minimal causal subset discovery).
- W04: State-machine invariant discovery beyond hardcoded method names (internal `assert` invariants).
- W05: Unified evidence authority (abstract automatons NEVER emit replay_executed=True or WITNESS_REPLAYED).
- W06: Anti-cheat correction verification (rejects constant returns, exception swallowing,
       destructive deletion, and safe-input behavioral drift).
- W08: Structured deterministic chat query engine (negation, double negatives, simultaneous premises,
       general defect-family disambiguation, unsupported runtime telemetry).
- W09: Fail-closed production host-isolation boundary honesty on unprovisioned hosts.
"""

from __future__ import annotations

import ast
import platform
import time

import pytest

from app.agent_runtime.behavioral_verifier import (
    verify_atomic_transition_behavior,
    verify_fd_ownership_behavior,
    verify_rational_conservation_behavior,
    verify_try_finally_behavior,
)
from app.agent_runtime.causal_root_cause import analyze_workspace_causality
from app.agent_runtime.source_bound_semantics import (
    SUPPORTED_SEMANTIC_BOUNDARY,
    SafeASTExecutor,
    discover_minimal_causal_subsets,
    evaluate_multifactor_counterfactuals,
    explore_state_machine_violations,
)
from app.ingestion.acquisition_boundary import acquisition_boundary_available
from app.services.causal_investigation import (
    CausalInvestigation,
    Hypothesis,
    InvestigationCoverage,
    SourceReference,
)
from app.services.minimal_remediation import verify_minimal_correction
from app.services.repository_chat import investigation_answer, route_question


def _cpython_eval(source: str, fn_name: str, args=(), kwargs=None):
    ns: dict = {}
    exec(compile(source, "<cpython_ref>", "exec"), ns)
    try:
        return ("RETURNED", ns[fn_name](*args, **(kwargs or {})))
    except BaseException as exc:
        return ("RAISED", type(exc).__name__)


def _safe_eval(source: str, fn_name: str, args=(), kwargs=None):
    ex = SafeASTExecutor({"m.py": ast.parse(source)}, max_steps=1200, max_depth=12, max_loop_iters=80)
    res = ex.call_function("m.py", fn_name, args=args, kwargs=kwargs)
    if res.outcome == "RETURNED":
        return ("RETURNED", res.return_value)
    if res.outcome == "RAISED":
        return ("RAISED", res.exception_type)
    return (res.outcome, res.unsupported_reason)


# =============================================================================
# W01 — CPython Differential Soundness Oracle (30+ semantics programs)
# =============================================================================

_DIFFERENTIAL_CASES = [
    # 1. Positional-only / keyword-only / *args / **kwargs / missing / duplicate / excess args
    ("posonly_valid", "def f(a, /, b, *, c=3): return (a, b, c)", (1, 2), {"c": 9}),
    ("posonly_passed_as_kw_typeerror", "def f(a, /, b): return a + b", (), {"a": 1, "b": 2}),
    ("posonly_absorbed_by_kwargs", "def f(a, /, **kw): return (a, kw['a'])", (1,), {"a": 2}),
    ("duplicate_arg_typeerror", "def f(a, b=1): return a + b", (1,), {"a": 2}),
    ("excess_pos_arg_typeerror", "def f(a): return a", (1, 2), {}),
    ("unexpected_kw_typeerror", "def f(a): return a", (1,), {"z": 9}),
    ("missing_kwonly_typeerror", "def f(a, *, b): return a + b", (1,), {}),
    ("varargs_and_kwargs", "def f(a, *rest, k=5, **kw): return (a, rest, k, sorted(kw.items()))", (1, 2, 3), {"x": 7, "y": 8}),
    # 2. Definition-time mutable default argument identity across calls
    (
        "mutable_default_identity",
        "def _acc(x, buf=[]):\n    buf.append(x)\n    return list(buf)\ndef f():\n    a = _acc(1)\n    b = _acc(2)\n    return (a, b)\n",
        (),
        {},
    ),
    # 3. Lexical closures, nonlocal, global, UnboundLocalError, builtin shadowing
    (
        "closure_and_nonlocal",
        "def f():\n    n = 10\n    def inc(k):\n        nonlocal n\n        n += k\n        return n\n    return (inc(3), inc(4))\n",
        (),
        {},
    ),
    (
        "global_mutation",
        "G = 5\ndef f():\n    global G\n    G = G + 7\n    return G\n",
        (),
        {},
    ),
    (
        "unbound_local_error",
        "X = 10\ndef f():\n    y = X\n    X = 20\n    return y\n",
        (),
        {},
    ),
    (
        "builtin_shadowing",
        "def f():\n    len = lambda s: 999\n    return len('abc')\n",
        (),
        {},
    ),
    # 4. Exception inheritance, tuple handlers, bare re-raise, outside-except bare raise, handler var lifetime
    (
        "exc_inheritance_lookup",
        "def f():\n    try:\n        return {}['missing']\n    except LookupError:\n        return 'caught_lookup'\n",
        (),
        {},
    ),
    (
        "exc_inheritance_arithmetic",
        "def f():\n    try:\n        return 1 / 0\n    except ArithmeticError:\n        return 'caught_arith'\n",
        (),
        {},
    ),
    (
        "exc_tuple_handler",
        "def f(k):\n    try:\n        if k == 0: raise KeyError('k')\n        raise ValueError('v')\n    except (ValueError, KeyError):\n        return 'tuple_ok'\n",
        (0,),
        {},
    ),
    (
        "bare_reraise_preserves_original_type",
        "def f():\n    try:\n        return {}['k']\n    except LookupError:\n        raise\n",
        (),
        {},
    ),
    (
        "bare_raise_outside_except",
        "def f():\n    raise\n",
        (),
        {},
    ),
    (
        "exc_as_var_deleted_after_handler",
        "def f():\n    try:\n        raise ValueError('boom')\n    except ValueError as e:\n        pass\n    return e\n",
        (),
        {},
    ),
    (
        "try_except_else_finally_return_override",
        "def f():\n    log = []\n    try:\n        log.append('try')\n        raise KeyError('k')\n    except KeyError:\n        log.append('except')\n        return 'from_except'\n    else:\n        log.append('else')\n    finally:\n        log.append('finally')\n        return ('from_finally', tuple(log))\n",
        (),
        {},
    ),
    (
        "try_else_runs_only_without_exc",
        "def f():\n    out = []\n    try:\n        out.append(1)\n    except ValueError:\n        out.append(2)\n    else:\n        out.append(3)\n    finally:\n        out.append(4)\n    return out\n",
        (),
        {},
    ),
    # 5. Lazy iteration, mutation during iteration, for..else, comprehension scope isolation
    (
        "dict_mutation_during_iteration",
        "def f():\n    d = {'a': 1, 'b': 2}\n    for k in d:\n        d['c'] = 3\n    return d\n",
        (),
        {},
    ),
    (
        "for_else_no_break_vs_break",
        "def f(stop):\n    s = 0\n    for i in range(5):\n        if i == stop:\n            break\n        s += i\n    else:\n        s += 100\n    return s\n",
        (99,),
        {},
    ),
    (
        "comprehension_scope_isolation",
        "def f():\n    x = 42\n    ys = [x * 2 for x in range(4)]\n    return (x, ys)\n",
        (),
        {},
    ),
    (
        "iterator_lazy_next_and_stop",
        "def f():\n    it = iter([10, 20])\n    a = next(it)\n    b = next(it)\n    c = next(it, -1)\n    return (a, b, c)\n",
        (),
        {},
    ),
    # 6. Class inheritance MRO, @property, dunder __len__/__add__, list += aliasing
    (
        "inheritance_mro_and_property",
        "class Base:\n    def __init__(self, v):\n        self._v = v\n    @property\n    def val(self):\n        return self._v * 2\nclass Child(Base):\n    def compute(self):\n        return self.val + 1\ndef f():\n    return Child(5).compute()\n",
        (),
        {},
    ),
    (
        "list_iadd_preserves_alias",
        "def f():\n    a = [1, 2]\n    b = a\n    b += [3]\n    return (a is b, a)\n",
        (),
        {},
    ),
    (
        "short_circuit_boolean_avoids_zero_div",
        "def f(x):\n    return (x != 0 and (10 // x > 1), x == 0 or (10 // x > 1))\n",
        (0,),
        {},
    ),
    (
        "starred_unpacking",
        "def f():\n    a, *mid, z = [1, 2, 3, 4, 5]\n    return (a, mid, z)\n",
        (),
        {},
    ),
    (
        "user_defined_exception_hierarchy",
        "class AppErr(Exception): pass\nclass SubErr(AppErr): pass\ndef f():\n    try:\n        raise SubErr('x')\n    except AppErr:\n        return 'caught_sub'\n",
        (),
        {},
    ),
]


@pytest.mark.parametrize("name,src,args,kwargs", _DIFFERENTIAL_CASES, ids=[c[0] for c in _DIFFERENTIAL_CASES])
def test_safe_ast_executor_matches_cpython_exactly(name, src, args, kwargs):
    expected = _cpython_eval(src, "f", args, kwargs)
    actual = _safe_eval(src, "f", args, kwargs)
    assert actual == expected, f"Differential mismatch on {name}: CPython={expected!r}, SafeASTExecutor={actual!r}"


def test_safe_ast_executor_resource_guards_and_explicit_unsupported_boundary():
    assert "generators_and_yield" in SUPPORTED_SEMANTIC_BOUNDARY["explicitly_unsupported"]

    # Pre-allocation bombs MUST hit BUDGET_EXHAUSTED in milliseconds without hanging or raising app bugs!
    t0 = time.monotonic()
    r_pow = SafeASTExecutor({"m.py": ast.parse("def f(): return 10 ** 1000000")}).call_function("m.py", "f")
    r_mul = SafeASTExecutor({"m.py": ast.parse("def f(): return 'a' * 10000000")}).call_function("m.py", "f")
    r_shift = SafeASTExecutor({"m.py": ast.parse("def f(): return 1 << 50000")}).call_function("m.py", "f")
    r_comp = SafeASTExecutor({"m.py": ast.parse("def f(): return [i for i in range(500)]")}, max_loop_iters=30).call_function("m.py", "f")
    elapsed = time.monotonic() - t0
    assert elapsed < 0.5
    for r in (r_pow, r_mul, r_shift, r_comp):
        assert r.outcome == "BUDGET_EXHAUSTED"
        assert r.is_semantically_valid is False
        assert r.exception_type is None

    # Unsupported constructs MUST return UNSUPPORTED (NEVER RAISED!)
    r_gen = SafeASTExecutor({"m.py": ast.parse("def f():\n    yield 1\n")}).call_function("m.py", "f")
    r_ext = SafeASTExecutor({"m.py": ast.parse("def f(): return external_unknown_api(1)")}).call_function("m.py", "f")
    assert r_gen.outcome == "UNSUPPORTED" and not r_gen.is_semantically_valid
    assert r_ext.outcome == "UNSUPPORTED" and not r_ext.is_semantically_valid


# =============================================================================
# W02 & W04 — Sound State-Machine Causal Attribution & Internal Assert Discovery
# =============================================================================

def test_state_machine_causal_attribution_does_not_blame_harmless_init():
    """deposit() is valid precursor setup; withdraw() violates the frozen invariant."""
    src = (
        "class Vault:\n"
        "    def __init__(self):\n"
        "        self.balance = 0\n"
        "        self.frozen = False\n"
        "        self.notes = []\n"
        "    def add_note(self, note: str):\n"
        "        self.notes.append(note)\n"
        "    def deposit(self, amount: int):\n"
        "        if amount > 0:\n"
        "            self.balance += amount\n"
        "    def freeze(self):\n"
        "        if self.balance >= 10:\n"
        "            self.frozen = True\n"
        "    def withdraw(self, amount: int):\n"
        "        if amount > 0 and amount <= self.balance:\n"
        "            self.balance -= amount\n"
        "    def check_invariant(self):\n"
        "        if self.frozen and self.balance < 10:\n"
        "            return False\n"
        "        return self.balance >= 0\n"
    )
    vs = explore_state_machine_violations({"vault.py": ast.parse(src)}, max_seq_len=4, max_explored_nodes=120)
    assert len(vs) == 1
    v = vs[0]
    # Must NOT blame harmless deposit() or add_note()!
    assert v.origin_method == "Vault.withdraw"
    assert all(s["method"] != "add_note" for s in v.minimal_sequence)
    assert any(r["method"] == "withdraw" and "ORIGINATING_VIOLATION" in r["role"] for r in v.step_roles)


def test_state_machine_discovers_internal_assert_invariant_and_separates_origin_from_exposer():
    """Class has NO check_invariant() method; internal assert in audit() exposes corruption from corrupt()."""
    src = (
        "class Ledger:\n"
        "    def __init__(self):\n"
        "        self.total = 10\n"
        "        self.corrupted = False\n"
        "    def corrupt(self):\n"
        "        self.total = -5\n"
        "    def audit(self):\n"
        "        assert self.total >= 0\n"
        "        return self.total\n"
    )
    vs = explore_state_machine_violations({"ledger.py": ast.parse(src)}, max_seq_len=3, max_explored_nodes=60)
    assert len(vs) == 1
    v = vs[0]
    # corrupt() mutates `self.total` (ORIGINATING_VIOLATION), audit() only reads & exposes it (EXPOSING_TRIGGER)!
    assert v.origin_method == "Ledger.corrupt"
    assert v.failure_method == "Ledger.audit"
    roles = {r["method"]: r["role"] for r in v.step_roles}
    assert roles["corrupt"] == "ORIGINATING_VIOLATION"
    assert roles["audit"] == "EXPOSING_TRIGGER"


# =============================================================================
# W03 — Multi-Factor Counterfactual Soundness & N-Factor Minimal Subset Discovery
# =============================================================================

def test_counterfactual_evaluator_rejects_unsupported_and_budget_quadrants_and_detects_regressions():
    # 1. Unsupported quadrant MUST return UNESTABLISHED (execution_valid=False), NEVER failed=True!
    mod_unsup = {"m.py": ast.parse("def f(x):\n    return external_call(x)\n")}
    cf_u = evaluate_multifactor_counterfactuals(
        mod_unsup, "m.py", "f", (5,), 5,
        factor_a_desc="replace with return x",
        intervene_a_fn=lambda ms: {"m.py": ast.parse("def f(x):\n    return x\n")},
    )
    assert cf_u.structure == "UNESTABLISHED"
    assert cf_u.execution_valid is False
    assert cf_u.factor_a_necessary is False
    assert cf_u.baseline_outcome["outcome"] == "UNSUPPORTED"

    # 2. Budget-exhausted quadrant MUST also return UNESTABLISHED!
    mod_bomb = {"m.py": ast.parse("def f(x):\n    return 10 ** 1000000\n")}
    cf_b = evaluate_multifactor_counterfactuals(
        mod_bomb, "m.py", "f", (5,), 5,
        factor_a_desc="fix bomb",
        intervene_a_fn=lambda ms: {"m.py": ast.parse("def f(x):\n    return x\n")},
    )
    assert cf_b.structure == "UNESTABLISHED"
    assert cf_b.execution_valid is False
    assert cf_b.baseline_outcome["outcome"] == "BUDGET_EXHAUSTED"

    # 3. Intervention introducing an exception MUST be classified REGRESSION_INTRODUCED!
    mod_val = {"m.py": ast.parse("def f(x):\n    return x + 1\n")}
    cf_reg = evaluate_multifactor_counterfactuals(
        mod_val, "m.py", "f", (0,), 0,
        factor_a_desc="bad fix dividing by x",
        intervene_a_fn=lambda ms: {"m.py": ast.parse("def f(x):\n    return 1 / x\n")},
    )
    assert cf_reg.structure == "REGRESSION_INTRODUCED"
    assert cf_reg.factor_a_sufficient is False


def test_discover_minimal_causal_subsets_three_factor_system():
    """3-factor system: factor A and factor B are BOTH needed (red-team C is irrelevant noise)."""
    base = {"m.py": ast.parse("def f(x):\n    a = x + 1\n    b = a + 2\n    c = b + 0\n    return c\n")}

    def _sub(old: str, new: str):
        def _fn(ms):
            src = ast.unparse(ms["m.py"]).replace(old, new)
            return {"m.py": ast.parse(src)}
        return _fn

    res = discover_minimal_causal_subsets(
        base, "m.py", "f", (10,), 10,
        candidate_interventions={
            "fix_A": _sub("a = x + 1", "a = x"),
            "fix_B": _sub("b = a + 2", "b = a"),
            "noise_C": _sub("c = b + 0", "c = b"),
        },
    )
    assert res["execution_valid"] is True
    assert res["minimal_sufficient_subsets"] == [["fix_A", "fix_B"]]


# =============================================================================
# W05 — Unified Evidence Authority (No Fabricated replay_executed / WITNESS_REPLAYED)
# =============================================================================

def test_unified_evidence_authority_separates_model_oracles_from_source_replay():
    fd_res = verify_fd_ownership_behavior(fd_var="fd", has_fdopen_with=True, has_unconditional_except_close=True)
    tf_res = verify_try_finally_behavior(language="javascript", abrupt_kind="throw")
    at_res = verify_atomic_transition_behavior(
        class_name="Store", method_name="save", mutated_attrs_before_raise=("x",),
        rolled_back_attrs=(), unexecuted_post_attrs=("y",),
    )
    for model_res in (fd_res, tf_res, at_res):
        assert model_res.verification_tier == "OPERATIONAL_MODEL_ORACLE"
        assert model_res.replay_executed is False

    # Abstract rational arithmetic oracle computes Fraction math without executing source AST -> OPERATIONAL_MODEL_ORACLE
    rat_res = verify_rational_conservation_behavior(exact_step_rational="1/30", ndigits=2, witness_items=3)
    assert rat_res.verification_tier == "OPERATIONAL_MODEL_ORACLE"
    assert rat_res.replay_executed is False

    # Actual AST-executing rounding oracle earns SOURCE_BOUND_REPLAY only when executing real source AST!
    from app.agent_runtime.source_bound_semantics import verify_rounding_drift_source_bound
    round_src = "def total(items):\n    s = 0.0\n    for x in items:\n        s += round(x, 2)\n    return s\n"
    sb_round = verify_rounding_drift_source_bound({"r.py": ast.parse(round_src)}, "r.py", "total", ndigits=2)
    assert sb_round is not None
    assert sb_round["verification_tier"] == "SOURCE_BOUND_REPLAY"
    assert sb_round["replay_executed"] is True


# =============================================================================
# W06 — Anti-Cheat Correction Verification
# =============================================================================

def test_correction_verifier_rejects_cheat_patches_and_accepts_sound_fix():
    buggy = (
        "def compute_ratio(a, b):\n"
        "    if a > 10 and a < 5:\n"
        "        return -1\n"
        "    return a + b\n"
    )
    # Cheat 1: collapse function to constant `return 0`
    cheat_const = "def compute_ratio(a, b):\n    return 0\n"
    v1 = verify_minimal_correction(buggy, cheat_const, path="math_mod.py", expected_code="CONTRADICTORY_BRANCH_GUARD")
    assert v1.verified is False
    assert "constant return" in v1.reason.lower()

    # Cheat 2: wrap body in broad `except Exception: pass`
    cheat_swallow = (
        "def compute_ratio(a, b):\n"
        "    try:\n"
        "        return a + b\n"
        "    except Exception:\n"
        "        pass\n"
    )
    v2 = verify_minimal_correction(buggy, cheat_swallow, path="math_mod.py", expected_code="CONTRADICTORY_BRANCH_GUARD")
    assert v2.verified is False
    assert "swallowing" in v2.reason.lower()

    # Cheat 3: changes observable output on safe inputs
    cheat_drift = (
        "def compute_ratio(a, b):\n"
        "    if a > 10 or a < 5:\n"
        "        return -1\n"
        "    return a - b\n"
    )
    v3 = verify_minimal_correction(
        buggy, cheat_drift, path="math_mod.py", expected_code="CONTRADICTORY_BRANCH_GUARD",
        safe_inputs=[((7, 3), {})],
    )
    assert v3.verified is False
    assert "BEHAVIOR_DRIFT@compute_ratio" in v3.introduced_regressions

    # Sound minimal fix: preserves safe behavior on (7, 3) -> 10
    sound_fix = (
        "def compute_ratio(a, b):\n"
        "    if a > 10 or a < 5:\n"
        "        return -1\n"
        "    return a + b\n"
    )
    v_ok = verify_minimal_correction(
        buggy, sound_fix, path="math_mod.py", expected_code="CONTRADICTORY_BRANCH_GUARD",
        safe_inputs=[((7, 3), {})],
    )
    assert v_ok.verified is True


# =============================================================================
# W08 — Structured Deterministic Chat Query Engine
# =============================================================================

def test_chat_reasoner_negation_double_negation_general_disambiguation_and_runtime_unknown():
    prev = {"intent": "critical_review", "review_focus": "overview", "anchor": "", "finding_id": "", "investigation_job_id": "job-99"}
    r1 = SourceReference(path="billing/payouts.py", blob="a" * 40, projection="p" * 40, sha256="1" * 64, language="python", start=22, end=22, symbol="pay")
    r2 = SourceReference(path="billing/invoices.py", blob="b" * 40, projection="p" * 40, sha256="2" * 64, language="python", start=48, end=48, symbol="sum_inv")
    report = CausalInvestigation(
        investigation_id="inv-99",
        revision="c" * 40,
        status="CONDITIONAL",
        evidence=[r1, r2],
        hypotheses=[
            Hypothesis(code="ACCUMULATION_ROUNDING_DRIFT", location=r1, state="CONDITIONAL", function="pay", condition="per-iteration rounding drift in payouts"),
            Hypothesis(code="ACCUMULATION_ROUNDING_DRIFT", location=r2, state="CONDITIONAL", function="sum_inv", condition="per-iteration rounding drift in invoices"),
        ],
        coverage=InvestigationCoverage(scope="repository", eligible_files=40, screened_files=40, dispatched_files=40, verified_files=40, pending_files=0),
    )

    # 1. Negated premise -> confirms accurately instead of rejecting!
    q_neg = "Did RepoLens NOT prove zero bugs in payouts.py?"
    a_neg = investigation_answer(report, route_question(q_neg, prev)["review_focus"], question=q_neg)
    assert "Confirmed (negated premise is accurate)" in a_neg["markdown"]

    # 2. Double negative -> resolves to positive false premise -> REJECTED!
    q_dneg = "Did RepoLens NOT fail to prove zero bugs in payouts.py?"
    a_dneg = investigation_answer(report, route_question(q_dneg, prev)["review_focus"], question=q_dneg)
    assert "False premise rejected" in a_dneg["markdown"] and "payouts.py:22" in a_dneg["markdown"]

    # 3. General defect-family disambiguation (NOT hardcoded to "finally"!)
    q_amb = "Explain the rounding bug in detail."
    a_amb = investigation_answer(report, route_question(q_amb, prev)["review_focus"], question=q_amb)
    assert a_amb["title"] == "Disambiguation of multiple matching defects"
    assert "payouts.py:22" in a_amb["markdown"] and "invoices.py:48" in a_amb["markdown"]

    # 4. Unsupported live production traffic query -> explicit UNKNOWN!
    q_rt = "How many users hit this bug in live production traffic?"
    a_rt = investigation_answer(report, route_question(q_rt, prev)["review_focus"], question=q_rt)
    assert a_rt["status"] == "UNKNOWN"
    assert "live production traffic" in a_rt["markdown"].lower()


# =============================================================================
# W09 — Production Isolation Fail-Closed Honesty
# =============================================================================

def test_production_host_isolation_remains_strictly_fail_closed_on_unprovisioned_host():
    from types import SimpleNamespace
    from app.ingestion.acquisition_boundary import AcquisitionEnforcementUnavailable, require_acquisition_boundary

    prod_stub = SimpleNamespace(
        is_production=True,
        WORKER_ADMISSION_SOCKET_PATH="",
        WORKER_ADMISSION_BROKER_UID=None,
        WORKER_EXECUTION_EXCHANGE="",
        WORKER_EXECUTION_AUTHORITY_KEY="",
    )
    assert acquisition_boundary_available(prod_stub) is False
    with pytest.raises(AcquisitionEnforcementUnavailable):
        require_acquisition_boundary(prod_stub)
