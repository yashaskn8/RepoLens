"""Adversarial evaluation of compositional semantic, causal, and emergent-defect intelligence.

Tests 10 genuinely unfamiliar multi-component, silent, non-crashing, and relational
defects alongside 10 deceptive safe controls that look superficially suspicious.
Measures precision, recall, false confirmations, upstream root-cause accuracy,
and computation speed with zero LLM calls and zero execution of untrusted code.
"""

from __future__ import annotations

import ast
import time

from app.agent_runtime.causal_root_cause import analyze_workspace_causality


def _parse_workspace(files: dict[str, str]) -> dict[str, ast.Module]:
    return {path: ast.parse(src) for path, src in files.items()}


# =============================================================================
# 10 Unfamiliar Emergent, Multi-Component, Relational & Silent Defects
# =============================================================================

POSITIVE_SCENARIOS = [
    (
        "multi_var_wp_across_helper",
        {
            "discount.py": (
                "def adjust(a, b):\n"
                "    return a - 2 * b\n"
                "def compute_rate(base, rebate):\n"
                "    if base > 0 and rebate > 0:\n"
                "        fee = adjust(base, rebate)\n"
                "        effective = base + fee - rebate\n"
                "        return 1000 // effective\n"
                "    return 0\n"
            ),
        },
        "ZERO_DIVISOR",
        "discount.py",
        False,  # same file
    ),
    (
        "compound_and_demorgan_wp_bypass",
        {
            "quota.py": (
                "def allocate(a, b, c):\n"
                "    if a == b and c > 5:\n"
                "        return 0\n"
                "    return 100 // (a - b)\n"
            ),
        },
        "ZERO_DIVISOR",
        "quota.py",
        False,
    ),
    (
        "cross_module_3file_none_contradiction",
        {
            "store.py": (
                "def find_user(users, uid):\n"
                "    if uid not in users:\n"
                "        return None\n"
                "    return users[uid]\n"
            ),
            "formatter.py": (
                "def format_badge(user):\n"
                "    return user.name.upper()\n"
            ),
            "router.py": (
                "from store import find_user\n"
                "from formatter import format_badge\n"
                "def handle(users, uid):\n"
                "    u = find_user(users, uid)\n"
                "    return format_badge(u)\n"
            ),
        },
        "CROSS_MODULE_CONTRACT_CONTRADICTION",
        "store.py",
        True,  # root cause (store.py) is distinct from failure site (formatter.py)!
    ),
    (
        "upstream_filtered_empty_collection_zero_divisor",
        {
            "filters.py": (
                "def active_scores(scores):\n"
                "    return [s for s in scores if s > 0]\n"
            ),
            "metrics.py": (
                "from filters import active_scores\n"
                "def average_active(scores):\n"
                "    active = active_scores(scores)\n"
                "    return sum(active) / len(active)\n"
            ),
        },
        "UPSTREAM_EMPTY_COLLECTION_ZERO_DIVISOR",
        "filters.py",
        True,  # root cause (filters.py) distinct from failure site (metrics.py)!
    ),
    (
        "silent_cache_invalidation_key_asymmetry",
        {
            "cache.py": (
                "class SessionCache:\n"
                "    def __init__(self):\n"
                "        self._store = {}\n"
                "    def put(self, key, value):\n"
                "        norm = key.strip().lower()\n"
                "        self._store[norm] = value\n"
                "    def invalidate(self, key):\n"
                "        self._store.pop(key, None)\n"
            ),
        },
        "CACHE_INVALIDATION_ASYMMETRY",
        "cache.py",
        True,
    ),
    (
        "silent_partial_state_mutation_on_error",
        {
            "ledger.py": (
                "class AccountLedger:\n"
                "    def __init__(self, balance):\n"
                "        self.balance = balance\n"
                "        self.transferred = 0\n"
                "    def transfer(self, amount, limit):\n"
                "        self.balance -= amount\n"
                "        if amount > limit:\n"
                "            raise ValueError('exceeds limit')\n"
                "        self.transferred += amount\n"
            ),
        },
        "PARTIAL_STATE_MUTATION_ON_ERROR",
        "ledger.py",
        True,
    ),
    (
        "silent_exposed_internal_mutable_alias",
        {
            "acl.py": (
                "class RoleRegistry:\n"
                "    def __init__(self):\n"
                "        self._roles = []\n"
                "    def roles(self):\n"
                "        return self._roles\n"
                "def audit():\n"
                "    reg = RoleRegistry()\n"
                "    view = reg.roles()\n"
                "    view.append('admin')\n"
            ),
        },
        "SHARED_MUTABLE_ALIAS_CORRUPTION",
        "acl.py",
        True,
    ),
    (
        "silent_captured_external_mutable_alias",
        {
            "snapshot.py": (
                "class ConfigSnapshot:\n"
                "    def __init__(self, flags):\n"
                "        self._flags = flags\n"
                "def boot():\n"
                "    flags = ['strict']\n"
                "    snap = ConfigSnapshot(flags)\n"
                "    flags.clear()\n"
                "    return snap\n"
            ),
        },
        "SHARED_MUTABLE_ALIAS_CORRUPTION",
        "snapshot.py",
        True,
    ),
    (
        "silent_non_optional_return_contract_violation",
        {
            "pricing.py": (
                "def discount_cents(tier: int) -> int:\n"
                "    if tier == 1:\n"
                "        return 100\n"
            ),
        },
        "RETURN_CONTRACT_VIOLATION",
        "pricing.py",
        False,
    ),
    (
        "silent_plausible_wrong_output_test_triangulation",
        {
            "converter.py": (
                "def celsius_to_fahrenheit(c):\n"
                "    return c * 9 // 5 + 30\n"
            ),
            "test_converter.py": (
                "from converter import celsius_to_fahrenheit\n"
                "def test_freezing_point():\n"
                "    assert celsius_to_fahrenheit(0) == 32\n"
            ),
        },
        "TEST_CONTRACT_VIOLATION",
        "converter.py",
        True,
    ),
]


# =============================================================================
# 10 Deceptive Safe Negative Controls (MUST Produce ZERO False Confirmations!)
# =============================================================================

NEGATIVE_CONTROLS = [
    (
        "safe_algebraically_nonzero_across_helper",
        {
            "safe_discount.py": (
                "def adjust(a, b):\n"
                "    return 2 * b - a\n"
                "def compute_rate(base, rebate):\n"
                "    if base > 0 and rebate > 0:\n"
                "        fee = adjust(base, rebate)\n"
                "        effective = base + fee - rebate\n"
                "        return 1000 // effective\n"
                "    return 0\n"
            ),
        },
    ),
    (
        "safe_guarded_multivar_division",
        {
            "safe_math.py": (
                "def ratio(a, b):\n"
                "    if a + b == 0:\n"
                "        return 0\n"
                "    return 100 // (a + b)\n"
            ),
        },
    ),
    (
        "safe_unreachable_dead_branch_division",
        {
            "dead.py": (
                "def f(a):\n"
                "    if False:\n"
                "        return 1 // (a - a)\n"
                "    return a\n"
            ),
        },
    ),
    (
        "safe_cross_module_guarded_none",
        {
            "store.py": (
                "def find_user(users, uid):\n"
                "    if uid not in users:\n"
                "        return None\n"
                "    return users[uid]\n"
            ),
            "formatter.py": (
                "def format_badge(user):\n"
                "    return user.name.upper()\n"
            ),
            "router.py": (
                "from store import find_user\n"
                "from formatter import format_badge\n"
                "def handle(users, uid):\n"
                "    u = find_user(users, uid)\n"
                "    if u is None:\n"
                "        return 'guest'\n"
                "    return format_badge(u)\n"
            ),
        },
    ),
    (
        "safe_upstream_filtered_guarded_empty",
        {
            "filters.py": (
                "def active_scores(scores):\n"
                "    return [s for s in scores if s > 0]\n"
            ),
            "metrics.py": (
                "from filters import active_scores\n"
                "def average_active(scores):\n"
                "    active = active_scores(scores)\n"
                "    if not active:\n"
                "        return 0.0\n"
                "    return sum(active) / len(active)\n"
            ),
        },
    ),
    (
        "safe_symmetric_cache_normalization",
        {
            "cache.py": (
                "class SessionCache:\n"
                "    def __init__(self):\n"
                "        self._store = {}\n"
                "    def put(self, key, value):\n"
                "        self._store[key.strip().lower()] = value\n"
                "    def invalidate(self, key):\n"
                "        self._store.pop(key.strip().lower(), None)\n"
            ),
        },
    ),
    (
        "safe_validate_before_mutate_transaction",
        {
            "ledger.py": (
                "class AccountLedger:\n"
                "    def __init__(self, balance):\n"
                "        self.balance = balance\n"
                "        self.transferred = 0\n"
                "    def transfer(self, amount, limit):\n"
                "        if amount > limit:\n"
                "            raise ValueError('exceeds limit')\n"
                "        self.balance -= amount\n"
                "        self.transferred += amount\n"
            ),
        },
    ),
    (
        "safe_explicit_rollback_before_raise",
        {
            "ledger.py": (
                "class AccountLedger:\n"
                "    def __init__(self, balance):\n"
                "        self.balance = balance\n"
                "        self.transferred = 0\n"
                "    def transfer(self, amount, limit):\n"
                "        self.balance -= amount\n"
                "        if amount > limit:\n"
                "            self.balance += amount\n"
                "            raise ValueError('exceeds limit')\n"
                "        self.transferred += amount\n"
            ),
        },
    ),
    (
        "safe_defensive_copy_breaks_aliasing",
        {
            "safe_alias.py": (
                "class SafeRegistry:\n"
                "    def __init__(self, flags):\n"
                "        self._flags = list(flags)\n"
                "    def flags(self):\n"
                "        return list(self._flags)\n"
                "def use():\n"
                "    initial = ['strict']\n"
                "    reg = SafeRegistry(initial)\n"
                "    initial.clear()\n"
                "    view = reg.flags()\n"
                "    view.append('admin')\n"
            ),
        },
    ),
    (
        "safe_optional_return_contract",
        {
            "pricing.py": (
                "def discount_cents(tier: int) -> int | None:\n"
                "    if tier == 1:\n"
                "        return 100\n"
                "    return None\n"
            ),
        },
    ),
    (
        "safe_disjunctive_none_guard_and_try_with_return",
        {
            "loader.py": (
                "def load_cfg(raw) -> dict:\n"
                "    try:\n"
                "        return {'ok': raw}\n"
                "    except ValueError:\n"
                "        raise RuntimeError('bad')\n"
                "def maybe_get(d, k):\n"
                "    return None if k not in d else d[k]\n"
                "def use(d, k, ready):\n"
                "    val = maybe_get(d, k)\n"
                "    if val is None or not ready:\n"
                "        return ''\n"
                "    return val.strip()\n"
            ),
        },
    ),
    (
        "safe_ternary_and_shortcircuit_none_guards",
        {
            "shortcircuit.py": (
                "def lookup(d, k):\n"
                "    return None if k not in d else d[k]\n"
                "def read_safe(d, k):\n"
                "    item = lookup(d, k)\n"
                "    a = item.value if item else None\n"
                "    b = item and item.value\n"
                "    return a, b\n"
            ),
        },
    ),
    (
        "safe_passing_test_triangulation",
        {
            "converter.py": (
                "def celsius_to_fahrenheit(c):\n"
                "    return c * 9 // 5 + 32\n"
            ),
            "test_converter.py": (
                "from converter import celsius_to_fahrenheit\n"
                "def test_freezing_point():\n"
                "    assert celsius_to_fahrenheit(0) == 32\n"
            ),
        },
    ),
]


def test_frontier_adversarial_20_case_scorecard():
    started = time.perf_counter()
    tp = fn = root_cause_hits = distinct_root_hits = distinct_root_total = 0

    for name, files, expected_code, expected_root_path, expect_distinct_root in POSITIVE_SCENARIOS:
        explanations = analyze_workspace_causality(_parse_workspace(files))
        matching = [e for e in explanations if e.defect_code == expected_code]
        assert matching, f"MISSED positive scenario '{name}': got {[e.defect_code for e in explanations]}"
        exp = matching[0]
        tp += 1
        assert exp.llm_used is False
        assert exp.observable_symptom and exp.violated_invariant and exp.propagation_chain
        assert exp.competing_explanations
        if exp.root_cause["path"] == expected_root_path:
            root_cause_hits += 1
        if expect_distinct_root:
            distinct_root_total += 1
            assert exp.root_cause["distinct_from_failure_site"] is True, f"{name} failed to distinguish root cause from failure site"
            distinct_root_hits += 1

    fp = 0
    for name, files in NEGATIVE_CONTROLS:
        explanations = analyze_workspace_causality(_parse_workspace(files))
        if explanations:
            fp += len(explanations)
            raise AssertionError(f"FALSE CONFIRMATION on safe control '{name}': {[e.to_dict() for e in explanations]}")

    elapsed_ms = (time.perf_counter() - started) * 1000
    assert tp == 10 and fn == 0 and fp == 0
    assert root_cause_hits == 10
    assert distinct_root_hits == distinct_root_total == 7
    # Intelligence per unit of computation: all 20 multi-module scenarios must complete well under 1 second!
    assert elapsed_ms < 1000, f"Too slow: {elapsed_ms:.1f}ms"


def test_counterfactual_explanation_flags_local_guard_as_masking_upstream_defect():
    ws = _parse_workspace({
        "filters.py": "def only_valid(items):\n    return [x for x in items if x > 10]\n",
        "stats.py": (
            "from filters import only_valid\n"
            "def mean_valid(items):\n"
            "    valid = only_valid(items)\n"
            "    return sum(valid) / len(valid)\n"
        ),
    })
    exps = analyze_workspace_causality(ws)
    assert len(exps) == 1
    exp = exps[0]
    assert exp.root_cause["path"] == "filters.py"
    assert exp.failure_location["path"] == "stats.py"
    by_id = {c.hypothesis_id: c for c in exp.competing_explanations}
    assert by_id["H_UPSTREAM_CONTRACT_ORIGIN"].causality_class == "NECESSARY_AND_SUFFICIENT"
    assert by_id["H_UPSTREAM_CONTRACT_ORIGIN"].masks_upstream_defect is False
    assert by_id["H_LOCAL_DEFENSIVE_GUARD_ONLY"].masks_upstream_defect is True
    assert exp.uncertainty_resolution_plan
