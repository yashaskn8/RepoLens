"""Phases 5 & 6 Frontier Generalized Root-Cause Intelligence & Unfamiliar Mechanism Tests.

Tests difficult unfamiliar software failure mechanisms with paired clean negative controls:
- Nonlinear numerical relationships (Z3-discovered & SafeASTExecutor-verified)
- Python & JS transaction recovery stale-flag inconsistencies across try/except/finally
- Multi-instance shared mutable class-state aliasing
- Assertion-free implicit conservation invariant violations
- Delayed state corruption with post-corruption intermediate mutations
- Multiple jointly contributing root causes (preserved ambiguity, no fabricated single origin)
- Canceling/masked defects & multi-witness counterfactual consistency
- Correct components whose composition fails (cross-module & cross-language)
- Incorrect tests contradicting explicit docstring specifications
"""

from __future__ import annotations

import ast
import copy

from app.agent_runtime.causal_root_cause import analyze_workspace_causality
from app.agent_runtime.cross_language_contracts import analyze_cross_language_contracts
from app.agent_runtime.semantic_core import (
    detect_python_resource_and_finally_defects,
    discover_wp_relational_failures,
)
from app.agent_runtime.source_bound_semantics import (
    discover_minimal_causal_subsets,
    evaluate_multifactor_counterfactuals,
    explore_state_machine_violations,
)
from app.analysis.javascript_correctness import javascript_semantic_defects


def test_nonlinear_z3_relational_discovery_and_clean_control():
    # Quadratic / multiplicative denominator unreachable by linear affine solver!
    buggy = """
def harmonic_load(a: int, b: int, c: int) -> float:
    if a > 1 and b > 1:
        return 100.0 / (a * b - c)
    return 0.0
"""
    hits = discover_wp_relational_failures(ast.parse(buggy))
    assert hits, "Expected Z3 nonlinear solver + SafeASTExecutor replay to find a*b - c == 0"
    w = hits[0].witness_inputs
    assert w["a"] > 1 and w["b"] > 1 and w["a"] * w["b"] == w["c"]
    assert hits[0].replayed_exception == "ZeroDivisionError"

    # Quadratic assertion violation: x*x - 4 == 0 -> x in {-2, 2}
    buggy_quad = """
def check_curve(x: int) -> int:
    if x > 0:
        assert x * x != 9
    return x
"""
    hits_q = discover_wp_relational_failures(ast.parse(buggy_quad))
    assert hits_q and hits_q[0].code == "ASSERTION_FAILED"
    assert hits_q[0].witness_inputs["x"] == 3

    # Clean negative control: strictly positive sum of squares + 1 is NEVER zero!
    clean = """
def safe_quad(a: int, b: int) -> float:
    return 100.0 / (a * a + b * b + 1)
"""
    assert discover_wp_relational_failures(ast.parse(clean)) == []


def test_python_and_js_stale_recovery_flag_in_finally_and_clean_controls():
    py_buggy = """
def transfer_funds(session, amount):
    committed = False
    try:
        session.begin()
        session.debit(amount)
        committed = True
    except RuntimeError:
        session.fallback_commit(amount)
    finally:
        if not committed:
            session.abort()
"""
    py_hits = detect_python_resource_and_finally_defects("tx.py", ast.parse(py_buggy))
    stale = [d for d in py_hits if d.code == "STALE_RECOVERY_FLAG_IN_FINALLY"]
    assert stale, f"Expected STALE_RECOVERY_FLAG_IN_FINALLY, got {py_hits}"
    assert stale[0].trigger_witness["stale_recovery_flag"] == "committed"
    assert stale[0].root_cause_line < stale[0].failure_line

    # Clean Python control 1: except synchronizes `committed = True`
    py_clean_sync = py_buggy.replace(
        "session.fallback_commit(amount)",
        "session.fallback_commit(amount)\n        committed = True",
    )
    assert not [d for d in detect_python_resource_and_finally_defects("tx.py", ast.parse(py_clean_sync)) if d.code == "STALE_RECOVERY_FLAG_IN_FINALLY"]

    # Clean Python control 2: except re-raises (so rollback in finally IS intended!)
    py_clean_reraise = py_buggy.replace(
        "session.fallback_commit(amount)",
        "session.log_error()\n        raise",
    )
    assert not [d for d in detect_python_resource_and_finally_defects("tx.py", ast.parse(py_clean_reraise)) if d.code == "STALE_RECOVERY_FLAG_IN_FINALLY"]

    # JS transaction recovery stale-flag consistency
    js_buggy = b"""
async function commitOrder(session) {
  let committed = false;
  try {
    await session.write();
    committed = true;
  } catch (err) {
    await session.recover();
  } finally {
    if (!committed) {
      throw new Error("uncommitted");
    }
  }
}
"""
    js_hits = javascript_semantic_defects("javascript", js_buggy, file_path="order.js")
    assert any(h.stale_recovery_flag for h in js_hits)


def test_multi_instance_shared_class_state_aliasing_and_clean_control():
    buggy = """
class TenantRegistry:
    active_tokens = []

    def __init__(self):
        self.owner = "t"

    def register(self, token):
        self.active_tokens.append(token)
"""
    v_bug = explore_state_machine_violations({"reg.py": ast.parse(buggy)})
    assert any(v.code == "CROSS_INSTANCE_SHARED_STATE_CORRUPTION" for v in v_bug)

    clean = """
class TenantRegistry:
    def __init__(self):
        self.active_tokens = []

    def register(self, token):
        self.active_tokens.append(token)
"""
    v_clean = explore_state_machine_violations({"reg.py": ast.parse(clean)})
    assert not any(v.code == "CROSS_INSTANCE_SHARED_STATE_CORRUPTION" for v in v_clean)


def test_assertion_free_conservation_violation_and_clean_control():
    buggy = """
class SplitVault:
    def __init__(self):
        self.primary = 100
        self.reserve = 50
        self.total = 150

    def deposit_reserve(self, delta):
        self.reserve += delta
        self.total += delta

    def drift_primary(self, delta):
        self.primary += delta
"""
    v_bug = explore_state_machine_violations({"vault.py": ast.parse(buggy)})
    assert v_bug
    assert v_bug[0].invariant_authority == "INFERRED_EXPECTATION"
    assert v_bug[0].origin_method == "SplitVault.drift_primary"

    clean = """
class SplitVault:
    def __init__(self):
        self.primary = 100
        self.reserve = 50
        self.total = 150

    def deposit_reserve(self, delta):
        self.reserve += delta
        self.total += delta

    def deposit_primary(self, delta):
        self.primary += delta
        self.total += delta
"""
    v_clean = explore_state_machine_violations({"vault.py": ast.parse(clean)})
    assert not v_clean


def test_delayed_corruption_and_joint_cause_ambiguity_preservation():
    # Delayed corruption: earlier transition breaks invariant; later benign transition also writes same attr
    delayed_src = """
class Account:
    def __init__(self):
        self.balance = 100

    def bad_debit(self):
        self.balance = -25

    def add_bonus(self):
        self.balance += 5

    def audit(self):
        assert self.balance >= 0
"""
    v_del = explore_state_machine_violations({"acc.py": ast.parse(delayed_src)})
    assert v_del
    assert v_del[0].origin_method == "Account.bad_debit"
    assert v_del[0].causal_stages.get("originating_violation")

    # Joint multi-step cause: neither step alone breaks invariant -> ambiguity MUST be preserved!
    joint_src = """
class RateLimiter:
    def __init__(self):
        self.rate = 10
        self.used = 0

    def shrink_limit(self):
        self.rate = 2

    def consume(self):
        self.used = 5

    def verify(self):
        assert self.used <= self.rate
"""
    v_joint = explore_state_machine_violations({"rl.py": ast.parse(joint_src)})
    assert v_joint
    assert v_joint[0].attribution_ambiguity == "JOINT_MULTI_STEP_CAUSE"
    assert len(v_joint[0].joint_causal_steps) >= 2


def test_multi_witness_counterfactuals_and_canceling_defects():
    # Two canceling defects: step1 adds +1 instead of +2, step2 adds +3 instead of +2 -> sum happens to match!
    src = """
def step1(x):
    return x + 1

def step2(y):
    return y + 3

def pipeline(x):
    return step2(step1(x))
"""
    mods = {"pipe.py": ast.parse(src)}

    def fix_a(m):
        out = copy.deepcopy(m)
        out["pipe.py"] = ast.parse(ast.unparse(out["pipe.py"]).replace("return x + 1", "return x + 2"))
        return out

    def fix_b(m):
        out = copy.deepcopy(m)
        out["pipe.py"] = ast.parse(ast.unparse(out["pipe.py"]).replace("return y + 3", "return y + 2"))
        return out

    res = evaluate_multifactor_counterfactuals(
        mods, "pipe.py", "pipeline", (10,), 14,
        factor_a_desc="fix step1 (+1 -> +2)",
        intervene_a_fn=fix_a,
        factor_b_desc="fix step2 (+3 -> +2)",
        intervene_b_fn=fix_b,
        additional_witnesses=[((0,), 4), ((-5,), -1)],
    )
    assert res.structure == "CANCELING_MASKED_DEFECT"
    assert res.exposes_hidden_defect_on_single_fix is True
    assert "3 concrete witnesses" in res.summary

    # Multi-witness minimal causal subset discovery
    buggy_sub = """
def compute(x):
    a = x - 1
    b = a * 2
    return b
"""
    m_sub = {"sub.py": ast.parse(buggy_sub)}

    def fix_1(m):
        out = copy.deepcopy(m)
        out["sub.py"] = ast.parse(buggy_sub.replace("a = x - 1", "a = x + 1"))
        return out

    def fix_2(m):
        out = copy.deepcopy(m)
        out["sub.py"] = ast.parse(buggy_sub.replace("b = a * 2", "b = a * 2 + 4"))
        return out

    sub_res = discover_minimal_causal_subsets(
        m_sub, "sub.py", "compute", (3,), 8,
        {"fix_a": fix_1, "fix_b": fix_2},
        additional_witnesses=[((5,), 12)],
    )
    assert sub_res["execution_valid"] is True
    assert sub_res["evaluated_witness_count"] == 2
    assert ["fix_a"] in sub_res["minimal_sufficient_subsets"]


def test_cross_language_and_spec_vs_test_contradictions():
    py_api = """
from pydantic import BaseModel
from fastapi import FastAPI
app = FastAPI()

class InvoiceReq(BaseModel):
    account_id: str
    total_cents: int

@app.post("/api/invoices")
def create_invoice(req: InvoiceReq):
    return {"ok": True}
"""
    ts_client = b"""
export async function submitInvoice() {
  return fetch("/api/invoices", {
    method: "POST",
    body: JSON.stringify({ accountId: "acc_1", total_cents: 500 }),
  });
}
"""
    cross_exps, _ = analyze_cross_language_contracts(
        {"api.py": ast.parse(py_api)},
        {"client.ts": ("typescript", ts_client)},
    )
    assert cross_exps, "Expected cross-language field mismatch (accountId vs account_id)"

    # Spec vs test contradiction
    impl_src = '''
def discount(price: int) -> int:
    """Apply 10% discount.
    >>> discount(100)
    90
    """
    return price - 5
'''
    test_src = """
from pricing import discount
def test_discount():
    assert discount(100) == 95
"""
    exps = analyze_workspace_causality({
        "pricing.py": ast.parse(impl_src),
        "test_pricing.py": ast.parse(test_src),
    })
    assert any(e.defect_code == "TEST_SPEC_IMPLEMENTATION_CONTRADICTION" for e in exps)
