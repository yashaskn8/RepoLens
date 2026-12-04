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
    db.seal_validation(proposal, db.corpus_digest(val))
    for e in val:
        db.record(e)
    report = db.validate(proposal)
    assert report["passed"]
    assert report["disabled_metrics"] == {"tp": 0, "fn": 2, "fp": 0, "tn": 2, "ambiguous_matches": 0}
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
    db.seal_validation(proposal, db.corpus_digest(val))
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
    db.seal_validation(proposal, db.corpus_digest(val))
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


def test_validation_commitment_freezes_candidate_and_corpus(tmp_path):
    dev = corpus("development", "dev")
    val = corpus("validation", "val")
    db = LocalKnowledge(tmp_path / "db", digest("owner"))
    for e in dev:
        db.record(e)
    old = db.propose()
    extra = corpus("development", "extra")[0]
    db.record(extra)
    proposal = db.propose()
    assert old != proposal
    with pytest.raises(ValueError, match="seal required"):
        db.record(val[0])
    with pytest.raises(ValueError, match="development corpus changed"):
        db.seal_validation(old, db.corpus_digest(val))
    db.seal_validation(proposal, db.corpus_digest(val))
    db.seal_validation(proposal, db.corpus_digest(list(reversed(val))))
    assert db.propose() == proposal
    with pytest.raises(ValueError, match="already frozen"):
        db.seal_validation(proposal, digest("replacement"))
    with pytest.raises(ValueError, match="development frozen"):
        db.record(corpus("development", "late")[0])
    db.record(dev[0])  # idempotent retry
    for e in val[:-1]:
        db.record(e)
    with pytest.raises(ValueError, match="does not match seal"):
        db.validate(proposal)
    db.record(val[-1])
    result = db.validate(proposal)
    assert result["passed"]
    assert db.validate(proposal) == result
    db.record(val[0])  # idempotent retry after qualification
    with pytest.raises(ValueError, match="already qualified"):
        db.record(corpus("validation", "late")[0])
    db.close()


def test_legacy_disclosure_cannot_be_resealed(tmp_path):
    db = LocalKnowledge(tmp_path / "db", digest("owner"))
    for e in corpus("development", "dev"):
        db.record(e)
    proposal = db.propose()
    val = corpus("validation", "val")
    # Simulate data persisted by the previous schema, not a public API bypass.
    from dataclasses import asdict
    from app.adaptive.core import canonical
    with db.db:
        for e in val:
            db.db.execute("INSERT INTO observations VALUES (?,?,?,?)",
                          (db.scope, e.fact.identity, e.partition, canonical(asdict(e))))
    with pytest.raises(ValueError, match="already disclosed"):
        db.seal_validation(proposal, db.corpus_digest(val))
    with pytest.raises(ValueError, match="no matching validation seal"):
        db.validate(proposal)
    with pytest.raises(ValueError, match="development frozen"):
        db.record(corpus("development", "late")[0])
    db.close()


def test_validation_seal_persists_and_is_scope_local(tmp_path):
    path = tmp_path / "db"
    val = corpus("validation", "val")
    a = LocalKnowledge(path, digest("a"))
    b = LocalKnowledge(path, digest("b"))
    for db in (a, b):
        for e in corpus("development", "dev"):
            db.record(e)
    proposal = a.propose()
    assert b.propose() == proposal
    a.seal_validation(proposal, a.corpus_digest(val))
    a.close()
    a = LocalKnowledge(path, digest("a"))
    with pytest.raises(ValueError, match="seal required"):
        b.record(val[0])
    for e in val:
        a.record(e)
    assert a.validate(proposal)["passed"]
    a.close()
    b.close()
