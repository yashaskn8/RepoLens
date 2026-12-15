"""Unprecedented multi-mechanism adversarial corpus for frontier root-cause intelligence:
- 3-step state-machine invariant violation (Escrow conservation) + safe control
- Dual canceling defects where single-factor repair exposes hidden second defect
- Redundant overdetermined dual causes (counterexample to single-factor sufficiency)
- Real source-bound AST execution for cache staleness (zero toy strings)
- Existing unit test accidentally encoding defective behavior vs spec (ambiguous preservation)
- Competing-hypothesis elimination (producer vs consumer vs ambiguous)
- False-premise correction and ambiguous reference disambiguation in chat reasoner
"""

from __future__ import annotations

import ast
import copy

from app.agent_runtime.causal_root_cause import analyze_workspace_causality
from app.agent_runtime.hypothesis_eliminator import (
    eliminate_multifactor_hypotheses,
    eliminate_producer_vs_consumer_hypotheses,
)
from app.agent_runtime.source_bound_semantics import (
    evaluate_multifactor_counterfactuals,
    explore_state_machine_violations,
)
from app.services.causal_investigation import (
    CausalInvestigation,
    Hypothesis,
    InvestigationCoverage,
    SourceReference,
)
from app.services.repository_chat import investigation_answer, route_question


def _parse(files: dict[str, str]) -> dict[str, ast.Module]:
    return {p: ast.parse(s) for p, s in files.items()}


def test_three_step_state_machine_escrow_conservation_violation_and_safe_control():
    """Every individual method is locally valid; only the 3-step sequence breaks conservation!"""
    ws_buggy = _parse({
        "escrow.py": (
            "class EscrowAccount:\n"
            "    def __init__(self):\n"
            "        self.deposited = 100\n"
            "        self.available = 100\n"
            "        self.held = 0\n"
            "        self.released = 0\n"
            "        self.last_hold = 0\n"
            "    def hold(self, amount: int):\n"
            "        if amount <= self.available and amount > 0:\n"
            "            self.available -= amount\n"
            "            self.held += amount\n"
            "            self.last_hold = amount\n"
            "    def release(self):\n"
            "        if self.held > 0:\n"
            "            self.released += self.held\n"
            "            self.held = 0\n"
            "    def cancel_hold(self):\n"
            "        # Bug: checks last_hold instead of active self.held -> refunds already-released hold!\n"
            "        if self.last_hold > 0:\n"
            "            self.available += self.last_hold\n"
            "            self.held = max(0, self.held - self.last_hold)\n"
            "            self.last_hold = 0\n"
            "    def check_invariant(self) -> bool:\n"
            "        return self.available + self.held + self.released == self.deposited\n"
        ),
    })
    violations = explore_state_machine_violations(ws_buggy, max_seq_len=4)
    assert len(violations) == 1
    v = violations[0]
    assert v.code == "MULTI_STEP_INVARIANT_VIOLATION"
    assert len(v.sequence) == 3
    assert [s["method"] for s in v.sequence] == ["hold", "release", "cancel_hold"]
    assert v.final_state["available"] + v.final_state["held"] + v.final_state["released"] != v.final_state["deposited"]

    # Also verify integrated end-to-end inside analyze_workspace_causality!
    exps = analyze_workspace_causality(ws_buggy)
    hit = next((e for e in exps if e.defect_code == "MULTI_STEP_INVARIANT_VIOLATION"), None)
    assert hit is not None
    assert hit.root_cause["counterfactual"]["method"] == "SOURCE_BOUND_STATE_MACHINE_MODEL_CHECKER"

    # Deceptive safe control: release() clears last_hold = 0 so cancel_hold() cannot double-refund -> 0 FP!
    ws_safe = _parse({
        "escrow_safe.py": (
            "class SafeEscrowAccount:\n"
            "    def __init__(self):\n"
            "        self.deposited = 100\n"
            "        self.available = 100\n"
            "        self.held = 0\n"
            "        self.released = 0\n"
            "        self.last_hold = 0\n"
            "    def hold(self, amount: int):\n"
            "        if amount <= self.available and amount > 0:\n"
            "            self.available -= amount\n"
            "            self.held += amount\n"
            "            self.last_hold = amount\n"
            "    def release(self):\n"
            "        if self.held > 0:\n"
            "            self.released += self.held\n"
            "            self.held = 0\n"
            "            self.last_hold = 0\n"
            "    def cancel_hold(self):\n"
            "        if self.last_hold > 0:\n"
            "            self.available += self.last_hold\n"
            "            self.held = max(0, self.held - self.last_hold)\n"
            "            self.last_hold = 0\n"
            "    def check_invariant(self) -> bool:\n"
            "        return self.available + self.held + self.released == self.deposited\n"
        ),
    })
    assert explore_state_machine_violations(ws_safe, max_seq_len=4) == []


def test_canceling_dual_defects_where_fixing_one_exposes_hidden_defect():
    """Two opposite scale bugs cancel out at baseline; fixing only A EXPOSES hidden B!"""
    ws = _parse({
        "pricing.py": (
            "def stage_a_to_basis(amount):\n"
            "    return amount * 10\n"
            "def stage_b_from_basis(val):\n"
            "    return val / 10\n"
            "def roundtrip(amount):\n"
            "    return stage_b_from_basis(stage_a_to_basis(amount))\n"
        ),
    })

    def fix_a(mods):
        m = copy.deepcopy(mods)
        src = ast.unparse(m["pricing.py"]).replace("amount * 10", "amount * 100")
        m["pricing.py"] = ast.parse(src)
        return m

    def fix_b(mods):
        m = copy.deepcopy(mods)
        src = ast.unparse(m["pricing.py"]).replace("val / 10", "val / 100")
        m["pricing.py"] = ast.parse(src)
        return m

    cf = evaluate_multifactor_counterfactuals(
        ws, "pricing.py", "roundtrip", (50,), 50.0,
        factor_a_desc="stage_a_to_basis uses *10 instead of *100",
        intervene_a_fn=fix_a,
        factor_b_desc="stage_b_from_basis uses /10 instead of /100",
        intervene_b_fn=fix_b,
    )
    assert cf.structure == "CANCELING_MASKED_DEFECT"
    assert cf.exposes_hidden_defect_on_single_fix is True
    assert cf.baseline_outcome["matches_expected"] is True
    assert cf.intervene_a_outcome["matches_expected"] is False
    assert cf.intervene_b_outcome["matches_expected"] is False
    assert cf.intervene_both_outcome["matches_expected"] is True

    elim = eliminate_multifactor_hypotheses(
        cf, {"path": "pricing.py", "line": 2}, {"path": "pricing.py", "line": 4}
    )
    assert any(h.hypothesis_id == "H_SYSTEM_IS_CORRECT_BASELINE_MATCHES" and h.status == "REJECTED" for h in elim.rejected)
    assert elim.preferred_hypothesis_id == "H_DUAL_CANCELING_DEFECTS"


def test_redundant_overdetermined_dual_causes_refute_single_factor_sufficiency():
    """Fixing A alone still fails via redundant cause B (counterexample to single-factor sufficiency)."""
    ws = _parse({
        "gate.py": (
            "def authorize(is_active, has_role):\n"
            "    # Defect A: `not is_active` inverted; Defect B: `not has_role` inverted!\n"
            "    if not is_active:\n"
            "        return False\n"
            "    if not has_role:\n"
            "        return False\n"
            "    return True\n"
            "def check_valid_user():\n"
            "    # Both flags wrongly passed negated by two independent callers/bugs\n"
            "    a = False\n"
            "    b = False\n"
            "    return authorize(a, b)\n"
        ),
    })

    def fix_a(mods):
        m = copy.deepcopy(mods)
        m["gate.py"] = ast.parse(ast.unparse(m["gate.py"]).replace("a = False", "a = True"))
        return m

    def fix_b(mods):
        m = copy.deepcopy(mods)
        m["gate.py"] = ast.parse(ast.unparse(m["gate.py"]).replace("b = False", "b = True"))
        return m

    cf = evaluate_multifactor_counterfactuals(
        ws, "gate.py", "check_valid_user", (), True,
        factor_a_desc="a wrongly initialized False",
        intervene_a_fn=fix_a,
        factor_b_desc="b wrongly initialized False",
        intervene_b_fn=fix_b,
    )
    assert cf.structure == "REDUNDANT_OVERDETERMINED"
    assert cf.factor_a_sufficient is False
    assert cf.factor_b_sufficient is False

    elim = eliminate_multifactor_hypotheses(cf, {"path": "gate.py", "line": 10}, {"path": "gate.py", "line": 11})
    assert len(elim.rejected) == 2
    assert all("Counterexample to sufficiency" in h.contradictory_evidence[0] for h in elim.rejected)
    assert elim.preferred_hypothesis_id == "H_REDUNDANT_DUAL_CAUSES"


def test_source_bound_ast_execution_for_cache_staleness():
    """Verifies cache staleness by executing the ACTUAL class AST (not a toy string oracle)."""
    ws = _parse({
        "pricer.py": (
            "class AssetPricer:\n"
            "    def __init__(self):\n"
            "        self._quotes = {'ETH': 200.0}\n"
            "        self._memo = {}\n"
            "    def value_of(self, sym, qty):\n"
            "        key = (sym, qty)\n"
            "        if key in self._memo:\n"
            "            return self._memo[key]\n"
            "        out = self._quotes[sym] * qty\n"
            "        self._memo[key] = out\n"
            "        return out\n"
            "    def set_quote(self, sym, price):\n"
            "        self._quotes[sym] = price\n"
        ),
    })
    exps = analyze_workspace_causality(ws)
    hit = next(e for e in exps if e.defect_code == "INDIRECT_CACHE_STALENESS")
    cf = hit.root_cause["counterfactual"]
    assert cf["method"] == "SOURCE_BOUND_AST_EXECUTION_ORACLE"
    assert cf["verifier_independent"] is True
    assert cf["replay_executed"] is True
    assert cf["counterexample"]["stale_second_read"] != cf["counterexample"]["fresh_oracle_read"]


def test_unit_test_accidentally_encodes_defective_behavior_vs_docstring_spec():
    """Preserves honest causal ambiguity when impl == unit_test != docstring spec."""
    ws = _parse({
        "billing.py": (
            "def apply_discount(price, pct):\n"
            "    '''Apply percentage discount once.\n"
            "    >>> apply_discount(100, 10)\n"
            "    90\n"
            "    '''\n"
            "    return price - 2 * pct\n"
        ),
        "test_billing.py": (
            "from billing import apply_discount\n"
            "def test_apply_discount_buggy_snapshot():\n"
            "    assert apply_discount(100, 10) == 80\n"
        ),
    })
    exps = analyze_workspace_causality(ws)
    hit = next((e for e in exps if e.defect_code == "TEST_SPEC_IMPLEMENTATION_CONTRADICTION"), None)
    assert hit is not None
    assert hit.hypothesis_elimination is not None
    assert hit.hypothesis_elimination["ambiguous"] is True
    surv_ids = {h["hypothesis_id"] for h in hit.hypothesis_elimination["surviving"]}
    assert surv_ids == {"H_TEST_AND_IMPL_ENCODE_DEFECT", "H_STALE_DOCUMENTATION_SPEC"}


def test_competing_hypothesis_elimination_producer_vs_consumer_vs_ambiguous():
    e_opt = eliminate_producer_vs_consumer_hypotheses(
        producer_loc={"path": "p.py", "function": "find", "line": 4},
        consumer_loc={"path": "c.py", "function": "use", "line": 9},
        defect_value="None",
        producer_declares_forbids_value=False,
        producer_explicitly_allows_value=True,
        producer_annotation="dict | None",
    )
    assert e_opt.ambiguous is False
    assert e_opt.preferred_hypothesis_id == "H_DOWNSTREAM_CONSUMER_DEFECT"
    assert e_opt.rejected[0].hypothesis_id == "H_UPSTREAM_PRODUCER_DEFECT"
    assert "explicitly permits None" in (e_opt.rejected[0].rejection_basis or "")

    e_nonnull = eliminate_producer_vs_consumer_hypotheses(
        producer_loc={"path": "p.py", "function": "find", "line": 4},
        consumer_loc={"path": "c.py", "function": "use", "line": 9},
        defect_value="None",
        producer_declares_forbids_value=True,
        producer_explicitly_allows_value=False,
        producer_annotation="dict",
    )
    assert e_nonnull.ambiguous is False
    assert e_nonnull.preferred_hypothesis_id == "H_UPSTREAM_PRODUCER_DEFECT"
    assert e_nonnull.rejected[0].hypothesis_id == "H_LOCAL_CONSUMER_GUARD_ONLY"

    e_amb = eliminate_producer_vs_consumer_hypotheses(
        producer_loc={"path": "p.py", "function": "find", "line": 4},
        consumer_loc={"path": "c.py", "function": "use", "line": 9},
        defect_value="None",
        producer_declares_forbids_value=False,
        producer_explicitly_allows_value=False,
        producer_annotation=None,
    )
    assert e_amb.ambiguous is True
    assert len(e_amb.surviving) == 2


def test_chat_reasoner_false_premise_and_ambiguous_reference_disambiguation():
    prev = {"intent": "critical_review", "review_focus": "overview", "anchor": "", "finding_id": "", "investigation_job_id": "job-10"}
    ref1 = SourceReference(path="server/routes/profile.js", blob="a" * 40, projection="p" * 40, sha256="1" * 64, language="javascript", start=390, end=390, symbol="module")
    ref2 = SourceReference(path="server/routes/goals.js", blob="b" * 40, projection="p" * 40, sha256="2" * 64, language="javascript", start=525, end=525, symbol="saveGoal")
    report = CausalInvestigation(
        investigation_id="inv-10",
        revision="e" * 40,
        status="CONDITIONAL",
        evidence=[ref1, ref2],
        hypotheses=[
            Hypothesis(code="FINALLY_EXCEPTION_MASKING", location=ref1, state="CONDITIONAL", function="module", condition="profile finally throw"),
            Hypothesis(code="FINALLY_EXCEPTION_MASKING", location=ref2, state="CONDITIONAL", function="saveGoal", condition="goals finally throw"),
        ],
        coverage=InvestigationCoverage(scope="repository", eligible_files=200, screened_files=200, dispatched_files=72, verified_files=72, pending_files=128),
    )

    q_fp1 = "Why did RepoLens prove zero bugs in profile.js?"
    a_fp1 = investigation_answer(report, route_question(q_fp1, prev)["review_focus"], question=q_fp1)
    assert "False premise rejected" in a_fp1["markdown"] and "profile.js:390" in a_fp1["markdown"]

    q_fp2 = "Since profile.js is confirmed production-critical, is it safe to deploy after a local guard?"
    a_fp2 = investigation_answer(report, route_question(q_fp2, prev)["review_focus"], question=q_fp2)
    assert "False premise rejected" in a_fp2["markdown"]
    assert "production-critical incident severity" in a_fp2["markdown"]

    q_amb = "Explain the finally bug in detail."
    a_amb = investigation_answer(report, route_question(q_amb, prev)["review_focus"], question=q_amb)
    assert a_amb["title"] == "Disambiguation of multiple matching defects"
    assert "profile.js:390" in a_amb["markdown"] and "goals.js:525" in a_amb["markdown"]

    q_miss = "Why is totally_unseen_file.py broken?"
    a_miss = investigation_answer(report, route_question(q_miss, prev)["review_focus"], question=q_miss)
    assert a_miss["status"] == "UNKNOWN"
    assert "totally_unseen_file.py" in a_miss["markdown"]

    # Zero-hypothesis repository (e.g., pallets/flask) must STILL reject false bug-free premises!
    empty_report = CausalInvestigation(
        investigation_id="inv-empty",
        revision="f" * 40,
        status="UNKNOWN",
        evidence=[],
        hypotheses=[],
        coverage=InvestigationCoverage(scope="repository", eligible_files=35, screened_files=35, dispatched_files=35, verified_files=35, pending_files=0),
    )
    q_zero = "Why did RepoLens prove zero bugs in src/flask/app.py?"
    a_zero = investigation_answer(empty_report, route_question(q_zero, prev)["review_focus"], question=q_zero, scan_findings=[{"id": "f1"}])
    assert "False premise rejected" in a_zero["markdown"]
    assert "1` confirmed static scan finding(s)" in a_zero["markdown"]
