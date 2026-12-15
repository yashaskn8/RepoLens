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
    # Both upstream emission AND unguarded consumer are necessary (neither alone is sufficient without the other!)
    assert by_id["H_UPSTREAM_CONTRACT_ORIGIN"].causality_class == "NECESSARY"
    assert by_id["H_UPSTREAM_CONTRACT_ORIGIN"].counterfactual is not None
    assert by_id["H_UPSTREAM_CONTRACT_ORIGIN"].counterfactual.necessary is True
    assert by_id["H_UPSTREAM_CONTRACT_ORIGIN"].counterfactual.sufficient is False
    assert by_id["H_UPSTREAM_CONTRACT_ORIGIN"].masks_upstream_defect is False
    assert by_id["H_LOCAL_DEFENSIVE_GUARD_ONLY"].masks_upstream_defect is True
    assert exp.root_cause["blame"] == "AMBIGUOUS_BOUNDARY"
    assert exp.uncertainty_resolution_plan


def test_distinguishes_defective_upstream_producer_from_defective_downstream_consumer():
    # Case 1: Producer declares non-Optional `-> dict` yet returns None -> UPSTREAM_PRODUCER is defective!
    ws_upstream = _parse_workspace({
        "repo.py": (
            "def fetch_account(store, key) -> dict:\n"
            "    if key in store:\n"
            "        return store[key]\n"
            "    return None\n"
        ),
        "billing.py": (
            "from repo import fetch_account\n"
            "def bill(store, key):\n"
            "    acct = fetch_account(store, key)\n"
            "    return acct.balance\n"
        ),
    })
    exps_up = [e for e in analyze_workspace_causality(ws_upstream) if e.defect_code == "CROSS_BOUNDARY_NONE_DEREFERENCE"]
    assert len(exps_up) == 1
    assert exps_up[0].root_cause["blame"] == "UPSTREAM_PRODUCER"
    assert exps_up[0].root_cause["path"] == "repo.py"
    assert exps_up[0].root_cause["distinct_from_failure_site"] is True
    by_id_up = {c.hypothesis_id: c for c in exps_up[0].competing_explanations}
    assert by_id_up["H_DEFECTIVE_UPSTREAM_PRODUCER"].authority == "PROVEN_REQUIREMENT"
    assert by_id_up["H_LOCAL_DEFENSIVE_GUARD_ONLY"].masks_upstream_defect is True

    # Case 2: Producer explicitly declares `-> dict | None` -> DOWNSTREAM_CONSUMER is defective!
    ws_downstream = _parse_workspace({
        "repo.py": (
            "def fetch_account(store, key) -> dict | None:\n"
            "    if key in store:\n"
            "        return store[key]\n"
            "    return None\n"
        ),
        "billing.py": (
            "from repo import fetch_account\n"
            "def bill(store, key):\n"
            "    acct = fetch_account(store, key)\n"
            "    return acct.balance\n"
        ),
    })
    exps_dn = [e for e in analyze_workspace_causality(ws_downstream) if e.defect_code == "CROSS_BOUNDARY_NONE_DEREFERENCE"]
    assert len(exps_dn) == 1
    assert exps_dn[0].root_cause["blame"] == "DOWNSTREAM_CONSUMER"
    assert exps_dn[0].root_cause["path"] == "billing.py"
    by_id_dn = {c.hypothesis_id: c for c in exps_dn[0].competing_explanations}
    assert by_id_dn["H_DEFECTIVE_DOWNSTREAM_CONSUMER"].authority == "PROVEN_REQUIREMENT"
    assert by_id_dn["H_UPSTREAM_PRODUCER_CONFORMING"].causality_class == "MERELY_CORRELATED"


def test_verified_wp_counterfactual_distinguishes_multi_cause_from_unconditional():
    # Multi-cause: requires BOTH `mode > 0` AND `a - 2 * b == 0` -> NECESSARY, NOT NECESSARY_AND_SUFFICIENT!
    ws_multi = _parse_workspace({
        "multi.py": (
            "def ratio(mode, a, b):\n"
            "    if mode > 0:\n"
            "        denom = a - 2 * b\n"
            "        return 100 / denom\n"
            "    return 0\n"
        ),
    })
    exps_m = analyze_workspace_causality(ws_multi)
    assert len(exps_m) == 1
    assert exps_m[0].root_cause["causality_class"] == "NECESSARY"
    assert exps_m[0].root_cause["counterfactual"]["baseline_failed"] is True
    assert exps_m[0].root_cause["counterfactual"]["intervened_failed"] is False
    assert len(exps_m[0].competing_explanations) == 2

    # Unconditional: zero path constraints -> genuinely NECESSARY_AND_SUFFICIENT!
    ws_uncond = _parse_workspace({
        "uncond.py": (
            "def inv(x):\n"
            "    return 10 / (x - 3)\n"
        ),
    })
    exps_u = analyze_workspace_causality(ws_uncond)
    assert len(exps_u) == 1
    assert exps_u[0].root_cause["causality_class"] == "NECESSARY_AND_SUFFICIENT"


def test_unawaited_coroutine_detection_and_safe_async_controls():
    ws_bug = _parse_workspace({
        "ledger.py": (
            "async def sync_portfolio(uid):\n"
            "    return uid\n"
        ),
        "routes.py": (
            "from ledger import sync_portfolio\n"
            "async def refresh(uid):\n"
            "    sync_portfolio(uid)\n"
            "    return True\n"
        ),
    })
    exps = [e for e in analyze_workspace_causality(ws_bug) if e.defect_code == "UNAWAITED_COROUTINE"]
    assert len(exps) == 1
    assert exps[0].failure_location["path"] == "routes.py"
    assert exps[0].root_cause["causality_class"] == "NECESSARY_AND_SUFFICIENT"

    ws_safe = _parse_workspace({
        "ledger.py": (
            "async def sync_portfolio(uid):\n"
            "    return uid\n"
        ),
        "routes.py": (
            "from ledger import sync_portfolio\n"
            "async def refresh(uid):\n"
            "    await sync_portfolio(uid)\n"
            "    return True\n"
        ),
    })
    assert not [e for e in analyze_workspace_causality(ws_safe) if e.defect_code == "UNAWAITED_COROUTINE"]


def test_sound_parameter_defaulting_and_try_except_zero_false_positives():
    ws_safe = _parse_workspace({
        "producer.py": "def maybe_cfg(d, k):\n    return d.get(k)\n",
        "consumer.py": (
            "from producer import maybe_cfg\n"
            "def use_default(cfg):\n"
            "    if cfg is None:\n"
            "        cfg = {}\n"
            "    return cfg.get('a')\n"
            "def use_try(d, k):\n"
            "    val = maybe_cfg(d, k)\n"
            "    try:\n"
            "        return val.strip()\n"
            "    except AttributeError:\n"
            "        return ''\n"
            "def use_reassigned(d, k):\n"
            "    val = maybe_cfg(d, k)\n"
            "    if val is None:\n"
            "        val = 'fallback'\n"
            "    return val.strip()\n"
        ),
    })
    assert analyze_workspace_causality(ws_safe) == []


def test_seven_mandatory_chat_questions_route_and_render_causal_intelligence():
    from app.services.causal_investigation import CausalInvestigation, Hypothesis, SourceReference
    from app.services.repository_chat import investigation_answer, route_question

    questions = [
        "What are the most critical errors in this repository?",
        "What is the actual root cause of the most serious defect?",
        "Which files, functions and dependencies contribute to this defect?",
        "Under exactly what conditions does the defect occur?",
        "Could the apparent failure location be hiding an upstream problem?",
        "What is the smallest necessary correction scope, without generating replacement code?",
        "What evidence establishes that your conclusion is correct, and what remains uncertain?",
    ]
    prev = {}
    focuses = []
    for i, q in enumerate(questions):
        ctx = route_question(q, prev)
        assert ctx["intent"] == "critical_review", f"Q{i+1} fell out of critical_review: {ctx}"
        focuses.append(ctx["review_focus"])
        prev = {**ctx, "investigation_job_id": "job-1"}
    assert focuses == ["overview", "cause", "subject", "conditions", "upstream", "repair", "verification"]

    ws = _parse_workspace({
        "filters.py": "def only_valid(items):\n    return [x for x in items if x > 10]\n",
        "stats.py": (
            "from filters import only_valid\n"
            "def mean_valid(items):\n"
            "    valid = only_valid(items)\n"
            "    return sum(valid) / len(valid)\n"
        ),
    })
    exp = analyze_workspace_causality(ws)[0]
    src = SourceReference(path="stats.py", language="python", start=4, end=4, blob="a" * 40, sha256="b" * 64, projection="test")
    report = CausalInvestigation(
        investigation_id="job-1", revision="c" * 40, status="CONDITIONAL",
        evidence=[src],
        hypotheses=[Hypothesis(
            code=exp.defect_code, location=src, state="CONDITIONAL", function="mean_valid",
            condition=exp.violated_invariant, dependency_lines=[3],
            witness={"causal_explanation": exp.to_dict()},
        )],
    )
    answers = {f: investigation_answer(report, f) for f in focuses}
    assert "filters.py" in answers["cause"]["markdown"]
    assert "Propagation chain" in answers["subject"]["markdown"]
    assert "Triggering conditions" in answers["conditions"]["markdown"]
    assert "mask the upstream defect" in answers["upstream"]["markdown"] or "upstream origin" in answers["upstream"]["markdown"]
    assert "No replacement implementation" in answers["repair"]["markdown"]
    assert "What remains uncertain" in answers["verification"]["markdown"]


def test_python_fd_double_close_and_finally_masking_and_sentinel_reset_safe_control():
    ws_defects = _parse_workspace({
        "io_bridge.py": (
            "import os\n"
            "def write_atomic(path, data):\n"
            "    fd = os.open(path, os.O_WRONLY | os.O_CREAT)\n"
            "    try:\n"
            "        with os.fdopen(fd, 'w') as h:\n"
            "            h.write(data)\n"
            "    except Exception:\n"
            "        os.close(fd)\n"
            "        raise\n"
            "def read_checked(path):\n"
            "    try:\n"
            "        return open(path).read()\n"
            "    finally:\n"
            "        if path == 'bad':\n"
            "            raise ValueError('changed')\n"
        ),
    })
    exps = analyze_workspace_causality(ws_defects)
    codes = {e.defect_code for e in exps}
    assert "RESOURCE_DOUBLE_CLOSE" in codes
    assert "FINALLY_EXCEPTION_MASKING" in codes

    # Safe control: intentional fail-closed sentinel reset before reload validation -> 0 FP!
    ws_safe_reset = _parse_workspace({
        "store.py": (
            "class VectorStore:\n"
            "    def _reload(self, pointer, gen):\n"
            "        self._items = []\n"
            "        self._dim = 0\n"
            "        self._gen = None\n"
            "        self._dirty = True\n"
            "        if pointer and gen is None:\n"
            "            raise RuntimeError('corrupt')\n"
            "        self._items = [1]\n"
        ),
    })
    assert analyze_workspace_causality(ws_safe_reset) == []


def test_javascript_semantic_finally_masking_stale_flag_nan_and_async_executor():
    from app.analysis.javascript_correctness import javascript_semantic_defects

    js_buggy = (
        b"async function saveProfile(session, req) {\n"
        b"  let committed = false;\n"
        b"  let replay = null;\n"
        b"  try {\n"
        b"    await session.withTransaction(async () => {});\n"
        b"    committed = true;\n"
        b"  } catch (err) {\n"
        b"    replay = await recover(req);\n"
        b"    if (!replay) throw err;\n"
        b"  } finally {\n"
        b"    try {\n"
        b"      await session.endSession();\n"
        b"    } catch (e) {\n"
        b"      if (!committed) throw e;\n"
        b"    }\n"
        b"  }\n"
        b"  if (x === NaN) return 0;\n"
        b"  return new Promise(async (resolve) => resolve(replay));\n"
        b"}\n"
    )
    defects = javascript_semantic_defects("javascript", js_buggy, file_path="routes/profile.js")
    by_code = {d.code: d for d in defects}
    assert "FINALLY_EXCEPTION_MASKING" in by_code
    assert by_code["FINALLY_EXCEPTION_MASKING"].stale_recovery_flag is True
    assert "UNSAFE_NAN_COMPARISON" in by_code
    assert "ASYNC_PROMISE_EXECUTOR" in by_code

    js_safe = (
        b"async function safeSave(session) {\n"
        b"  try {\n"
        b"    await session.withTransaction(async () => {});\n"
        b"  } finally {\n"
        b"    try { await session.endSession(); } catch (e) { console.warn(e); }\n"
        b"  }\n"
        b"  if (Number.isNaN(x)) return 0;\n"
        b"}\n"
    )
    assert javascript_semantic_defects("javascript", js_safe, file_path="routes/safe.js") == []
