"""Adversarial controls for actual, observed negatives and closed scoring."""
from dataclasses import replace

import pytest

from app.adaptive.core import digest
from app.adaptive.snapshot_holdout import _score
from tests.test_adaptive_core import corpus


def _inputs():
    cases = corpus("validation", "evaluation")
    return cases, {e.fact.identity for e in cases}, {e.fact.identity for e in cases if e.label == "positive"}


def test_no_evidence_of_observations_cannot_prove_true_negatives():
    cases, _, matches = _inputs()
    score = _score(cases, matches)
    assert score["tn"] == 0 and score["precision"] is score["recall"] is None


def test_observed_complete_and_independent_sample():
    cases, observed, matches = _inputs()
    score = _score(cases, matches, observed=observed, complete=True)
    assert (score["tp"], score["tn"]) == (2, 2)
    assert score["precision"] == score["recall"] == score["f1"] == 1
    assert not score["blockers"]


@pytest.mark.parametrize("damage", ["extra", "absent", "partial", "repeat", "overlap", "ambiguous", "positive"])
def test_fail_closed_for_incomplete_or_contaminated_results(damage):
    cases, observed, matches = _inputs()
    prior = []
    if damage == "extra":
        new = {digest(n) for n in range(1000)}
        matches.update(new)
        observed.update(new)
    elif damage == "absent":
        observed.difference_update(e.fact.identity for e in cases if e.label == "negative")
    elif damage == "repeat":
        clone = replace(cases[0], fact=replace(cases[0].fact, source_digest=digest("renamed"),
                                                  repository=digest("fork")), review_digest=digest("clone"))
        cases.append(clone)
        matches.add(clone.fact.identity)
        observed.add(clone.fact.identity)
    elif damage == "overlap":
        prior = corpus("development", "unrelated-file-names")
    elif damage == "ambiguous":
        matches.add(cases[-1].fact.identity)
    elif damage == "positive":
        matches.remove(cases[0].fact.identity)
        observed.remove(cases[0].fact.identity)
    score = _score(cases, matches, observed=observed, complete=damage != "partial", prior=prior)
    assert score["precision"] is score["recall"] is score["f1"] is None
    assert score["blockers"]
    if damage == "absent":
        assert score["tn"] == 0 and score["missing_negatives"] == 2
    if damage == "positive":
        assert score["fn"] == 1
    if damage == "extra":
        assert score["unreviewed"] == 1000 and score["fp"] == 0
    if damage == "repeat":
        assert score["duplicate_families"] == 1 and score["positive_families"] == 2
    if damage == "overlap":
        assert score["exposed_families"] == 5


def test_cannot_match_an_unobserved_fact():
    cases, observed, matches = _inputs()
    with pytest.raises(ValueError, match="unobserved"):
        _score(cases, matches | {digest("invented")}, observed=observed, complete=True)


def test_revision_and_candidate_observation_checks_are_separate():
    from types import SimpleNamespace as NS

    from app.benchmarks.causal_history import score_case

    case = dict(before="b"*40, before_lines=[4, 5], path="entry.py", function="produce",
                cause_code="ERROR", upstream="fixture", id="case")
    loc = NS(path="other.py", start=1)
    claim = NS(location=loc, state="VERIFIED_STATIC_DEFECT")
    coverage = NS(omitted_hypotheses=0, omitted_candidates=0, pending_files=0, analyzed_bytes=100)
    report = NS(revision=case["before"], evidence=[NS(path="entry.py", end=8, sha256="a"*64, blob="f"*40)],
                hypotheses=[claim]*1000, disprovals=[], candidate_assessments=[], status="UNKNOWN",
                limitations=[], engines=[], coverage=coverage)
    scored = score_case(case, "before", report, 0.1)
    assert scored["source_verified"] and not scored["observation_complete"]
    assert scored["unreviewed_confirmations"] == 1000
    assert scored["confirmed_match_count"] == 0
    report.revision = "f"*40
    with pytest.raises(ValueError, match="revision mismatch"):
        score_case(case, "before", report, 0.1)


def test_engine_binding_uses_the_executing_code_and_dependency_hashes(monkeypatch):
    from app.adaptive.holdout import holdout_statement
    from app.evaluation import execution

    fields = dict(owner=digest("owner"), version=1, proposal=digest("rule"), corpus=digest("set"),
                  custody_evidence=digest("custody"))
    current = execution.measure_engine()
    signed = holdout_statement(**fields, engine_revision="b"*40)
    assert signed["execution"] == current and current["identity"] != signed["engine_revision"]
    with pytest.raises(ValueError, match="revision mismatch"):
        holdout_statement(**fields, engine_revision="a"*64)
    monkeypatch.setattr(execution, "measure_dependencies", lambda: "f"*64)
    with pytest.raises(ValueError, match="Installed code changed"):
        execution.measure_engine(refresh=True)
