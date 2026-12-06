"""Compare a qualified successor with its incumbent on one sealed validation corpus.

This is paired reviewed-fact evidence, not independent final holdout accuracy.
Thresholds are deliberately fixed before validation and no rule is retuned here.
"""
from app.adaptive.core import _checked, assess, digest, example_payload, passes

MIN_CORRECTED_CASES = 2
MIN_CORRECTED_REPOSITORIES = 2
MIN_F1_GAIN_PERCENT_POINTS = 5


def compare_rules(incumbent, candidate, validation):
    _checked(validation, "validation")
    if incumbent.vocabulary != candidate.vocabulary or any(
            e.fact.vocabulary != candidate.vocabulary for e in validation):
        raise ValueError("comparison vocabulary mismatch")
    before, after = assess(incumbent, validation), assess(candidate, validation)
    corrected = []
    regressed = []
    for example in validation:
        expected = example.label == "positive"
        old_correct = incumbent.matches(example.fact) == expected
        new_correct = candidate.matches(example.fact) == expected
        if new_correct and not old_correct:
            corrected.append(example)
        if old_correct and not new_correct:
            regressed.append(example)
    def fraction(metrics):
        numerator = 2 * metrics["tp"]
        denominator = numerator + metrics["fp"] + metrics["fn"]
        return numerator, denominator or 1
    bn, bd = fraction(before)
    an, ad = fraction(after)
    # Integer arithmetic prevents a rounding edge from admitting a tie.
    gain_numerator = an * bd - bn * ad
    gain_denominator = ad * bd
    repositories = len({e.fact.repository for e in corrected})
    accepted = (passes(after) and not regressed
        and len(corrected) >= MIN_CORRECTED_CASES
        and repositories >= MIN_CORRECTED_REPOSITORIES
        and 100 * gain_numerator >= MIN_F1_GAIN_PERCENT_POINTS * gain_denominator)
    return {"policy": "paired-reviewed-improvement/1",
        "classification": "VALIDATION_COMPARISON_ONLY",
        "incumbent_metrics": before, "candidate_metrics": after,
        "incumbent_f1": bn / bd, "candidate_f1": an / ad,
        "f1_gain": gain_numerator / gain_denominator,
        "corrected_cases": len(corrected), "corrected_repositories": repositories,
        "regressed_cases": len(regressed), "accepted": accepted,
        "minimum_corrected_cases": MIN_CORRECTED_CASES,
        "minimum_corrected_repositories": MIN_CORRECTED_REPOSITORIES,
        "minimum_f1_gain_percentage_points": MIN_F1_GAIN_PERCENT_POINTS}


def retention_metrics(incumbent, candidate, development):
    """Protect previously reviewed development behavior without using old holdouts."""
    _checked(development, "development")
    if incumbent.vocabulary != candidate.vocabulary or any(
            e.fact.vocabulary != candidate.vocabulary for e in development):
        raise ValueError("retention vocabulary mismatch")
    regressions = sum(incumbent.matches(e.fact) == (e.label == "positive")
        and candidate.matches(e.fact) != (e.label == "positive") for e in development)
    return {"reviewed_cases": len(development),
            "repositories": len({e.fact.repository for e in development}),
            "regressed_cases": regressions}


def inheritance_metrics(prior, successor):
    """Require exact reviewed development examples to survive the next cycle."""
    _checked(prior, "development")
    _checked(successor, "development")
    old = {digest(example_payload(example)) for example in prior}
    new = {digest(example_payload(example)) for example in successor}
    return {"prior_examples": len(old), "successor_examples": len(new),
            "inherited_examples": len(old & new), "missing_examples": len(old - new)}


def compare_qualified(knowledge, *, scope, proposal, qualification, baseline_version,
                      retain_development=True, require_inheritance=True):
    """Caller holds a read/write snapshot; compare only exact verified corpora."""
    if knowledge.experiment is None or not knowledge.db.in_transaction:
        raise ValueError("managed comparison snapshot required")
    if type(baseline_version) is not int or baseline_version < 1:
        raise ValueError("active baseline version required")
    candidate = knowledge._qualified_rule(proposal, qualification, scope)
    successor_development, validation = knowledge._verify_qualified_corpus(
        scope, proposal, qualification, include_development=True)
    baseline = knowledge._registry_version(baseline_version)
    if baseline[2] is None:
        raise ValueError("active baseline version required")
    incumbent = knowledge._qualified_rule(baseline[2], baseline[3], baseline[1])
    development, _ = knowledge._verify_qualified_corpus(
        baseline[1], baseline[2], baseline[3], include_development=True)
    report = {**compare_rules(incumbent, candidate, validation),
        "owner": knowledge.owner, "scope": scope, "proposal": proposal,
        "qualification": qualification, "baseline_version": baseline_version,
        "baseline_proposal": baseline[2], "baseline_qualification": baseline[3],
        "validation": knowledge.corpus_digest(validation)}
    if retain_development:
        retention = retention_metrics(incumbent, candidate, development)
        report.update({"policy": "paired-reviewed-improvement/2",
            "retention_development": knowledge.corpus_digest(development),
            "retention": retention,
            "accepted": report["accepted"] and retention["regressed_cases"] == 0})
        if require_inheritance:
            inherited = inheritance_metrics(development, successor_development)
            report.update({"policy": "paired-reviewed-improvement/3",
                "successor_development": knowledge.corpus_digest(successor_development),
                "inheritance": inherited,
                "accepted": report["accepted"] and inherited["missing_examples"] == 0})
    return {**report, "comparison_digest": digest(report)}
