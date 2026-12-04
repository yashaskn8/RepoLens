"""Bounded advisory learning tests with synthetic reviewed source fixtures."""
import hashlib
from dataclasses import replace

import pytest

from app.adaptive.core import Example, LocalKnowledge, digest, extract_facts, synthesize


def facts(repo, body, serial):
    source = (f"# fixture {serial}\n" + body).encode()
    return extract_facts(source, repository=digest(repo), revision="a"*40,
                         path_digest=digest("module.py"),
                         expected_digest=hashlib.sha256(source).hexdigest())


def corpus(partition, suffix):
    cases = [
        ("def f() -> int:\n    return None\n", "positive"),
        ("async def f() -> int:\n    return None\n", "positive"),
        ("def f() -> int:\n    return 2\n", "negative"),
        ("def f() -> None:\n    return None\n", "negative"),
        ("def f():\n    return None\n", "ambiguous"),
    ]
    return [Example(facts(f"{suffix}-{i%2}", body, f"{suffix}-{i}")[0], label,
                    digest([suffix, i]), partition)
            for i, (body, label) in enumerate(cases)]


def test_end_to_end_advisory_learning_and_replay(tmp_path):
    dev = corpus("development", "dev")
    val = corpus("validation", "val")
    target = facts("new", "async def f() -> int:\n    return None\n", "unseen")
    db = LocalKnowledge(tmp_path / "knowledge.db", digest("owner"))
    assert db.evaluate(target) == {"version": None, "advisories": []}
    for e in dev:
        db.record(e)
    proposal = db.propose()
    assert proposal
    with pytest.raises(ValueError, match="qualification missing"):
        db.activate(proposal, digest("fake"), digest("approval"))
    for e in val:
        db.record(e)
    report = db.validate(proposal)
    assert report["passed"]
    assert report["metrics"] == {"tp": 2, "fn": 0, "fp": 0, "tn": 2, "ambiguous_matches": 0}
    version = db.activate(proposal, report["qualification_digest"], digest("approval"))
    assert db.evaluate(target)["advisories"][0]["status"] == "ADVISORY_ONLY"
    assert db.evaluate(target, version) == db.evaluate(target)
    rolled = db.rollback(version, digest("rollback"))
    assert rolled != version
    assert db.evaluate(target, version)["version"] == version
    db.close()
    db = LocalKnowledge(tmp_path / "knowledge.db", digest("owner"))
    assert db.evaluate(target)["version"] == rolled
    db.close()


def test_scope_separation_and_duplicate_feedback(tmp_path):
    a = LocalKnowledge(tmp_path / "db", digest("a"))
    b = LocalKnowledge(tmp_path / "db", digest("b"))
    example = corpus("development", "dev")[0]
    a.record(example)
    a.record(example)
    assert len(a.examples("development")) == 1
    assert b.examples("development") == []
    with pytest.raises(ValueError, match="contradictory"):
        a.record(replace(example, label="negative"))
    with pytest.raises(ValueError, match="unknown version"):
        b.evaluate([], version=1)
    a.close()
    b.close()


def test_synthesis_no_candidate_for_conflicting_features():
    dev = corpus("development", "dev")
    dev[2] = replace(dev[2], fact=replace(dev[0].fact, source_digest=digest("different")))
    assert synthesize(dev) is None


def test_validation_overlap_rejected(tmp_path):
    db = LocalKnowledge(tmp_path / "db", digest("a"))
    dev = corpus("development", "dev")
    for e in dev:
        db.record(e)
    proposal = db.propose()
    val = corpus("validation", "val")
    val[0] = replace(val[0], fact=replace(val[0].fact, repository=dev[0].fact.repository))
    for e in val:
        db.record(e)
    with pytest.raises(ValueError, match="overlaps"):
        db.validate(proposal)
    db.close()


def test_validation_counterexample_blocks_activation(tmp_path):
    db = LocalKnowledge(tmp_path / "db", digest("a"))
    for e in corpus("development", "dev"):
        db.record(e)
    proposal = db.propose()
    val = corpus("validation", "val")
    val[2] = replace(val[2], fact=replace(val[2].fact, returned="none"))
    for e in val:
        db.record(e)
    report = db.validate(proposal)
    assert not report["passed"]
    with pytest.raises(ValueError, match="not passed"):
        db.activate(proposal, report["qualification_digest"], digest("approve"))
    db.close()


def test_digest_and_budget_guards():
    with pytest.raises(ValueError, match="digest mismatch"):
        extract_facts(b"def f(): return 1", repository=digest("r"),
                      revision="a"*40, path_digest=digest("f"), expected_digest=digest("wrong"))
    with pytest.raises(ValueError, match="budget"):
        extract_facts(b"x"*131073, repository=digest("r"),
                      revision="a"*40, path_digest=digest("f"), expected_digest=digest("wrong"))


def test_only_structural_facts_no_literal_or_names():
    result = facts("repo", "def private_name() -> str:\n    return 'private value'\n", "one")
    assert result[0].annotation == "str"
    assert result[0].returned == "str"
    assert "private" not in repr(result)
