"""Tests for general mathematical & behavioral invariant defect discovery on unseen families."""

from __future__ import annotations

import hashlib

from app.agent_runtime.deepresolve_invariants import discover_invariant_defects
from app.services.causal_investigation import SourceReference


def _ref(path: str, text: str) -> tuple[SourceReference, bytes]:
    raw = text.encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    return SourceReference(
        path=path, language="python", start=1, end=max(1, len(text.splitlines())),
        blob=blob, sha256=digest, projection="invariant-test",
    ), raw


def test_contradictory_interval_and_propositional_guards_with_controls():
    buggy = (
        "def check_bounds(x, flag):\n"
        "    if x > 10 and x < 5:\n"
        "        return 'unreachable_interval'\n"
        "    if x == 1 and x == 2:\n"
        "        return 'unreachable_eq'\n"
        "    if flag and not flag:\n"
        "        return 'unreachable_prop'\n"
        "    return 'ok'\n"
    )
    ref, raw = _ref("bounds.py", buggy)
    findings = discover_invariant_defects(raw, ref, "a" * 40)
    assert [f.code for f in findings] == [
        "CONTRADICTORY_BRANCH_GUARD",
        "CONTRADICTORY_BRANCH_GUARD",
        "CONTRADICTORY_BRANCH_GUARD",
    ]

    # Sound controls: satisfiable interval & impure call checks must NEVER false-confirm!
    safe = (
        "def check_safe(x, get_flag):\n"
        "    if x >= 5 and x <= 10:\n"
        "        return 'valid_range'\n"
        "    if get_flag() and not get_flag():\n"
        "        return 'impure_stateful_call'\n"
        "    return 'ok'\n"
    )
    ref, raw = _ref("safe_bounds.py", safe)
    assert discover_invariant_defects(raw, ref, "a" * 40) == []


def test_duplicate_elif_condition_and_impure_control():
    buggy = (
        "def classify(x):\n"
        "    if x < 0:\n"
        "        return 'neg'\n"
        "    elif x < 0:\n"
        "        return 'dead'\n"
        "    return 'nonneg'\n"
    )
    ref, raw = _ref("dup.py", buggy)
    findings = discover_invariant_defects(raw, ref, "a" * 40)
    assert [f.code for f in findings] == ["DUPLICATE_BRANCH_CONDITION"]
    assert findings[0].line == 4

    safe = (
        "def classify_impure(next_val):\n"
        "    if next_val() < 0:\n"
        "        return 'first'\n"
        "    elif next_val() < 0:\n"
        "        return 'second'\n"
        "    return 'other'\n"
    )
    ref, raw = _ref("safe_dup.py", safe)
    assert discover_invariant_defects(raw, ref, "a" * 40) == []


def test_unconditional_self_recursion_and_base_case_control():
    buggy = (
        "def spin(n):\n"
        "    return spin(n - 1)\n"
    )
    ref, raw = _ref("rec.py", buggy)
    findings = discover_invariant_defects(raw, ref, "a" * 40)
    assert [f.code for f in findings] == ["UNCONDITIONAL_SELF_RECURSION"]

    safe = (
        "def countdown(n):\n"
        "    if n <= 0:\n"
        "        return 0\n"
        "    return countdown(n - 1)\n"
    )
    ref, raw = _ref("safe_rec.py", safe)
    assert discover_invariant_defects(raw, ref, "a" * 40) == []


def test_mutable_default_state_leak_and_rebound_control():
    buggy = (
        "def collect(item, bucket=[]):\n"
        "    bucket.append(item)\n"
        "    return bucket\n"
    )
    ref, raw = _ref("leak.py", buggy)
    findings = discover_invariant_defects(raw, ref, "a" * 40)
    assert [f.code for f in findings] == ["MUTABLE_DEFAULT_STATE_LEAK"]

    safe_none = (
        "def collect_safe(item, bucket=None):\n"
        "    if bucket is None:\n"
        "        bucket = []\n"
        "    bucket.append(item)\n"
        "    return bucket\n"
    )
    ref, raw = _ref("safe_leak.py", safe_none)
    assert discover_invariant_defects(raw, ref, "a" * 40) == []

    safe_rebound = (
        "def collect_copy(item, bucket=[]):\n"
        "    bucket = list(bucket)\n"
        "    bucket.append(item)\n"
        "    return bucket\n"
    )
    ref, raw = _ref("safe_copy.py", safe_rebound)
    assert discover_invariant_defects(raw, ref, "a" * 40) == []
