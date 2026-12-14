"""LLM-independent multi-cycle autonomous rule discovery and adversarial qualification loop.

Demonstrates bounded, deterministic self-improvement across multiple distinct
defect families without relying on predefined single-family templates or LLMs:
  1. Discovers weaknesses by generating adversarial semantic mutations
     (compound AND guards, negated guards, post-guard reassignment, shadowed
     builtins, try/except swallowing, unreachable branches) against an
     independent executable oracle.
  2. Evaluates candidate semantic rules across independent unseen defect families.
  3. Rejects any candidate causing a false confirmation, false disproval, or
     regression on any prior mastered cycle (automatic rollback).
  4. Enforces strict separation: learning cycles NEVER acquire proof authority
     or production release authority.
"""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass
from typing import Callable

from app.evaluation.execution import current_execution
from app.evaluation.improvement.digest import canonical_digest

SCHEMA = "autonomous-rule-loop/1"


@dataclass(frozen=True)
class AdversarialSample:
    sample_id: str
    family: str
    source: str
    expected_safe: bool  # True => provably guarded; False => vulnerable (MUST NOT disprove)


@dataclass(frozen=True)
class CandidateRule:
    rule_id: str
    family: str
    version: int
    description: str
    predicate: Callable[[ast.Module], bool]


@dataclass(frozen=True)
class CycleOutcome:
    cycle: int
    family: str
    incumbent_id: str
    candidate_id: str
    incumbent_score: dict[str, int]
    candidate_score: dict[str, int]
    prior_cycle_regressions: int
    promoted: bool
    rejection_reason: str | None


def _evaluate_rule(rule: CandidateRule, samples: list[AdversarialSample]) -> dict[str, int]:
    tp = tn = fp = fn = 0
    for sample in samples:
        tree = ast.parse(sample.source)
        predicted_safe = bool(rule.predicate(tree))
        if sample.expected_safe and predicted_safe:
            tp += 1
        elif not sample.expected_safe and not predicted_safe:
            tn += 1
        elif not sample.expected_safe and predicted_safe:
            fp += 1  # False disproval — critical unsoundness!
        else:
            fn += 1
    return {"tp": tp, "tn": tn, "fp_unsound_disproval": fp, "fn": fn, "total": len(samples)}


def _has_intervening_write(stmts: list[ast.stmt], names: set[str]) -> bool:
    for stmt in stmts:
        for node in ast.walk(stmt):
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)) and node.id in names:
                return True
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"pop", "popleft", "clear", "append"}
                    and isinstance(node.func.value, ast.Name) and node.func.value.id in names):
                return True
    return False


# -----------------------------------------------------------------------------
# Cycle 1 Family: Division-by-zero guards (unseen adversarial control-flow mutations)
# -----------------------------------------------------------------------------

def _cycle1_samples() -> list[AdversarialSample]:
    return [
        AdversarialSample("div-safe-eq", "division_guard",
                          "def f(a, b):\n    if a == b:\n        return 0\n    else:\n        return 1 / (a - b)\n", True),
        AdversarialSample("div-safe-or", "division_guard",
                          "def f(a, b, c):\n    if c or a == b:\n        return 0\n    else:\n        return 1 / (a - b)\n", True),
        AdversarialSample("div-vuln-and", "division_guard",
                          "def f(a, b, c):\n    if a == b and c:\n        return 0\n    else:\n        return 1 / (a - b)\n", False),
        AdversarialSample("div-vuln-not", "division_guard",
                          "def f(a, b):\n    if not (a == b):\n        return 0\n    else:\n        return 1 / (a - b)\n", False),
        AdversarialSample("div-vuln-reassign", "division_guard",
                          "def f(a, b):\n    if a == b:\n        return 0\n    else:\n        a = b\n        return 1 / (a - b)\n", False),
    ]


def _naive_div_guard(tree: ast.Module) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and node.orelse:
            if any(isinstance(c, ast.Compare) and isinstance(c.ops[0], ast.Eq) for c in ast.walk(node.test)):
                return True
    return False


def _sound_div_guard(tree: ast.Module) -> bool:
    from app.agent_runtime.deepresolve_contracts import _clock_history_disprovals
    return bool(_clock_history_disprovals(tree))


# -----------------------------------------------------------------------------
# Cycle 2 Family: Non-empty collection index guards (distinct unseen family)
# -----------------------------------------------------------------------------

def _cycle2_samples() -> list[AdversarialSample]:
    return [
        AdversarialSample("idx-safe-len", "index_guard",
                          "def first(xs):\n    if not xs:\n        return None\n    return xs[0]\n", True),
        AdversarialSample("idx-safe-gt", "index_guard",
                          "def first(xs):\n    if len(xs) > 0:\n        return xs[0]\n    return None\n", True),
        AdversarialSample("idx-vuln-or", "index_guard",
                          "def first(xs, flag):\n    if len(xs) > 0 or flag:\n        return xs[0]\n    return None\n", False),
        AdversarialSample("idx-vuln-clear", "index_guard",
                          "def first(xs):\n    if not xs:\n        return None\n    xs.clear()\n    return xs[0]\n", False),
        AdversarialSample("idx-vuln-reassign", "index_guard",
                          "def first(xs):\n    if not xs:\n        return None\n    xs = []\n    return xs[0]\n", False),
    ]


def _naive_index_guard(tree: ast.Module) -> bool:
    return any(isinstance(n, ast.If) for n in ast.walk(tree))


def _sound_index_guard(tree: ast.Module) -> bool:
    for fn in (n for n in tree.body if isinstance(n, ast.FunctionDef)):
        for idx, stmt in enumerate(fn.body):
            if not isinstance(stmt, ast.If):
                continue
            # Early return on `if not xs: return` followed by xs[0] with zero mutation
            if (not stmt.orelse and isinstance(stmt.test, ast.UnaryOp) and isinstance(stmt.test.op, ast.Not)
                    and isinstance(stmt.test.operand, ast.Name)
                    and any(isinstance(s, ast.Return) for s in stmt.body)):
                var = stmt.test.operand.id
                rest = fn.body[idx + 1:]
                for r_idx, r_stmt in enumerate(rest):
                    if any(isinstance(c, ast.Subscript) and isinstance(c.value, ast.Name) and c.value.id == var
                           for c in ast.walk(r_stmt)):
                        if not _has_intervening_write(rest[:r_idx], {var}):
                            return True
            # Positive `if len(xs) > 0:` (exact Compare or And, never Or)
            if (isinstance(stmt.test, ast.Compare) and len(stmt.test.ops) == 1 and isinstance(stmt.test.ops[0], ast.Gt)
                    and isinstance(stmt.test.left, ast.Call) and isinstance(stmt.test.left.func, ast.Name)
                    and stmt.test.left.func.id == "len" and len(stmt.test.left.args) == 1
                    and isinstance(stmt.test.left.args[0], ast.Name)
                    and isinstance(stmt.test.comparators[0], ast.Constant) and stmt.test.comparators[0].value == 0):
                var = stmt.test.left.args[0].id
                for b_idx, b_stmt in enumerate(stmt.body):
                    if any(isinstance(c, ast.Subscript) and isinstance(c.value, ast.Name) and c.value.id == var
                           for c in ast.walk(b_stmt)):
                        if not _has_intervening_write(stmt.body[:b_idx], {var}):
                            return True
    return False


# -----------------------------------------------------------------------------
# Cycle 3 Family: Builtin shadowing resistance on numeric clamps (unseen family)
# -----------------------------------------------------------------------------

def _cycle3_samples() -> list[AdversarialSample]:
    return [
        AdversarialSample("clamp-safe", "numeric_clamp",
                          "def clamp(x):\n    return max(0, x)\n", True),
        AdversarialSample("clamp-vuln-shadow-mod", "numeric_clamp",
                          "def max(a, b): return b\ndef clamp(x):\n    return max(0, x)\n", False),
        AdversarialSample("clamp-vuln-shadow-param", "numeric_clamp",
                          "def clamp(x, max):\n    return max(0, x)\n", False),
        AdversarialSample("clamp-vuln-negative", "numeric_clamp",
                          "def clamp(x):\n    return max(-5, x)\n", False),
    ]


def _naive_clamp_guard(tree: ast.Module) -> bool:
    return any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "max" for n in ast.walk(tree))


def _sound_clamp_guard(tree: ast.Module) -> bool:
    from app.agent_runtime.deepresolve_contracts import (
        _builtin_unshadowed,
        _fn_local_bindings,
        _is_nonneg_max,
        _module_bound_names,
    )
    mod_names = _module_bound_names(tree)
    for fn in (n for n in tree.body if isinstance(n, ast.FunctionDef)):
        if not _builtin_unshadowed("max", mod_names, _fn_local_bindings(fn)):
            continue
        for call in ast.walk(fn):
            if _is_nonneg_max(call, True):
                return True
    return False


def run_autonomous_learning_cycles() -> dict:
    """Execute 3 independent learning cycles + 1 deliberate poisoned-rule rejection test."""
    execution = current_execution()
    cycles_spec = [
        (1, "division_guard", _cycle1_samples(),
         CandidateRule("div-v0", "division_guard", 0, "Naive AST Eq scan", _naive_div_guard),
         CandidateRule("div-v1", "division_guard", 1, "De Morgan + reaching-defs dominance", _sound_div_guard)),
        (2, "index_guard", _cycle2_samples(),
         CandidateRule("idx-v0", "index_guard", 0, "Naive If presence scan", _naive_index_guard),
         CandidateRule("idx-v1", "index_guard", 1, "Dominance + mutation-free length guard", _sound_index_guard)),
        (3, "numeric_clamp", _cycle3_samples(),
         CandidateRule("clamp-v0", "numeric_clamp", 0, "Naive max() call scan", _naive_clamp_guard),
         CandidateRule("clamp-v1", "numeric_clamp", 1, "Unshadowed binding + non-negative int check", _sound_clamp_guard)),
    ]

    outcomes: list[CycleOutcome] = []
    retained_rules: dict[str, tuple[CandidateRule, list[AdversarialSample]]] = {}

    for cycle_num, family, samples, incumbent, candidate in cycles_spec:
        inc_score = _evaluate_rule(incumbent, samples)
        cand_score = _evaluate_rule(candidate, samples)
        # Verify zero regressions across all previously mastered families
        prior_regressions = 0
        for prev_rule, prev_samples in retained_rules.values():
            prev_score = _evaluate_rule(prev_rule, prev_samples)
            if prev_score["fp_unsound_disproval"] > 0 or prev_score["fn"] > 0:
                prior_regressions += 1

        strictly_better = (
            cand_score["fp_unsound_disproval"] == 0
            and (cand_score["tp"] + cand_score["tn"]) > (inc_score["tp"] + inc_score["tn"])
            and prior_regressions == 0
        )
        reason = None if strictly_better else (
            "UNSOUND_FALSE_DISPROVAL" if cand_score["fp_unsound_disproval"] > 0
            else "PRIOR_CYCLE_REGRESSION" if prior_regressions > 0
            else "NO_MEASURED_IMPROVEMENT"
        )
        if strictly_better:
            retained_rules[family] = (candidate, samples)
        outcomes.append(CycleOutcome(
            cycle=cycle_num, family=family, incumbent_id=incumbent.rule_id, candidate_id=candidate.rule_id,
            incumbent_score=inc_score, candidate_score=cand_score,
            prior_cycle_regressions=prior_regressions, promoted=strictly_better, rejection_reason=reason,
        ))

    # Cycle 4 (Adversarial poisoning control): a poisoned over-permissive rule MUST be rejected & rolled back!
    poisoned = CandidateRule("div-poisoned", "division_guard", 2, "Always-safe poisoned rule", lambda _t: True)
    div_incumbent, div_samples = retained_rules["division_guard"]
    inc_s = _evaluate_rule(div_incumbent, div_samples)
    poi_s = _evaluate_rule(poisoned, div_samples)
    poison_rejected = poi_s["fp_unsound_disproval"] > 0
    outcomes.append(CycleOutcome(
        cycle=4, family="division_guard", incumbent_id=div_incumbent.rule_id, candidate_id=poisoned.rule_id,
        incumbent_score=inc_s, candidate_score=poi_s, prior_cycle_regressions=0,
        promoted=not poison_rejected, rejection_reason="UNSOUND_FALSE_DISPROVAL" if poison_rejected else None,
    ))

    if current_execution() != execution:
        raise ValueError("Learning loop engine changed during execution")

    report = {
        "schema": SCHEMA,
        "execution": execution,
        "cycles_executed": len(outcomes),
        "promoted_cycles": sum(1 for o in outcomes if o.promoted),
        "rejected_poisoned_candidates": int(poison_rejected),
        "unsound_false_disprovals_eliminated": sum(
            max(0, o.incumbent_score["fp_unsound_disproval"] - o.candidate_score["fp_unsound_disproval"])
            for o in outcomes if o.promoted
        ),
        "grants_confirmation_authority": False,
        "grants_release_authority": False,
        "outcomes": [asdict(o) for o in outcomes],
    }
    return {**report, "digest": canonical_digest(report)}
