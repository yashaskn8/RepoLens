"""An advisory may generalize to unseen type pairs, never to a confirmed defect."""
from dataclasses import replace

import pytest

from app.adaptive.core import (
    HARDENED_FLOW_VOCABULARY, Example, Fact, LocalKnowledge, digest, passes, qualify, synthesize,
)


def samples(partition):
    # No single return kind or annotation selects the mismatches. Repeating an
    # observed literal in a second file must not manufacture a new family.
    dev = partition == "development"
    labels = [
        ("str", "int"), ("int", "str"), ("none", "bool"),
        ("int", "int"), ("str", "str"), ("float", "int"),
    ] if dev else [
        ("bool", "none"), ("float", "str"), ("none", "float"),
        ("bool", "bool"), ("none", "none"), ("int", "bool"),
    ]
    labels.append(("unknown", "none" if dev else "str"))
    return [
        Example(Fact(digest([partition, i % 2]), "e" * 40, digest([partition, i]), digest("code.py"),
                     i+1, a, b, "sync", HARDENED_FLOW_VOCABULARY),
                "positive" if i < 3 else "negative" if i < 6 else "ambiguous",
                digest(["review", partition, i]), partition)
        for i, (a, b) in enumerate(labels)
    ]


def test_learns_relation_from_reviewed_errors_without_peeking_at_validation(tmp_path):
    dev = samples("development")
    candidate = synthesize(dev)
    assert candidate is not None
    val = samples("validation")
    assert candidate.identity == synthesize(dev[::-1]).identity
    assert passes(qualify(candidate, dev, val))
    broken = [*val[:4], replace(val[4], label="positive"), *val[5:]]
    assert not passes(qualify(candidate, dev, broken))
    with pytest.raises(ValueError, match="family"):
        qualify(candidate, dev, [replace(val[0], fact=replace(val[0].fact, annotation="str", returned="int")), *val[1:]])
    db = LocalKnowledge(tmp_path / "advisory.db", digest("scope"), digest("experiment"))
    try:
        for example in dev:
            db.record(example)
        proposal = db.propose()
        db.seal_validation(proposal, db.corpus_digest(val))
        for example in val:
            db.record(example)
        report = db.validate(proposal)
        assert report["passed"] and report["metrics"]["tp"] == 3
        assert db.evaluate([val[0].fact])["advisories"] == []
        with pytest.raises(ValueError):
            db.activate(proposal, digest("unqualified"), digest("approval"))
        version = db.activate(proposal, report["qualification_digest"], digest("offline approval"))
        assert db.evaluate([val[0].fact])["advisories"][0]["status"] == "ADVISORY_ONLY"
        db.disable(digest("withdrawal"))
        assert db.evaluate([val[0].fact])["advisories"] == []
        db.rollback(version, digest("restore"))
        assert db.evaluate([val[0].fact])["advisories"]
    finally:
        db.close()


def test_counterevidence_prevents_relation():
    dev = samples("development")
    assert synthesize([*dev[:2], replace(dev[2], label="negative"), *dev[3:]]) is None
