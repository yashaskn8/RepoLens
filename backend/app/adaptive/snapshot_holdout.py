"""Source-extraction-aware final holdout scoring over signed immutable inputs.

The external custodian supplies expected facts/labels and exact manifests.
An operator supplies paths to already acquired, authorized local Git stores.
No acquisition, target execution, rule tuning or finding publication occurs.
"""
import time

from app.adaptive.core import _check_hex, digest, REVISION, FLOW_VOCABULARIES
from app.adaptive.repository import analyze_manifest, MAX_MANIFEST_FILES
from app.adaptive.reports import validate_report

MAX_SNAPSHOTS = 8


def manifest_commitment(manifests):
    if not isinstance(manifests, (tuple, list)) or not 1 <= len(manifests) <= MAX_SNAPSHOTS:
        raise ValueError("holdout snapshot budget exceeded")
    entries = []
    repositories = set()
    for manifest in manifests:
        repository = digest(manifest.repository_url)
        revision = manifest.commit_sha or manifest.commit_hash
        if (repository in repositories or not isinstance(revision, str)
                or not REVISION.fullmatch(revision) or manifest.commit_hash != revision
                or len(manifest.files) > MAX_MANIFEST_FILES):
            raise ValueError("invalid holdout snapshot identity")
        repositories.add(repository)
        entries.append((repository, manifest.model_dump(mode="json")))
    return digest(["snapshot-holdout-manifests/1", sorted(entries, key=lambda item: item[0])])


def prepare_snapshots(snapshots, examples, committed_digest):
    if not isinstance(snapshots, (tuple, list)) or not 1 <= len(snapshots) <= MAX_SNAPSHOTS:
        raise ValueError("holdout snapshot budget exceeded")
    if manifest_commitment([manifest for _, manifest in snapshots]) != committed_digest:
        raise ValueError("holdout snapshot commitment mismatch")
    by_repository = {}
    reserved = set()
    for workspace, manifest in snapshots:
        if not isinstance(workspace, str) or not workspace:
            raise ValueError("local snapshot workspace required")
        repository = digest(manifest.repository_url)
        reserved.add(("repository", repository))
        paths = {}
        for entry in manifest.files:
            key = digest(entry.path)
            if key in paths:
                raise ValueError("duplicate holdout manifest path")
            paths[key] = entry.content_sha256
            if entry.content_sha256:
                _check_hex(entry.content_sha256)
                reserved.add(("source", entry.content_sha256))
        by_repository[repository] = (manifest.commit_hash, paths)
    if set(by_repository) != {e.fact.repository for e in examples}:
        raise ValueError("holdout manifests must match reviewed repositories")
    for example in examples:
        fact = example.fact
        revision, paths = by_repository[fact.repository]
        if fact.revision != revision or any(paths.get(path) != source for path, source in
                ((fact.path_digest, fact.source_digest), *fact.dependencies)):
            raise ValueError("reviewed case not bound to committed manifest")
    return sorted(snapshots, key=lambda item: digest(item[1].repository_url)), reserved


def _family(example):
    # Use the observable input of the rule. Labels, paths, byte hashes, review
    # IDs and repository aliases must not turn one behavior into many trials.
    f = example.fact
    return f.annotation, f.returned, f.function


def _score(examples, matches, *, observed=None, complete=False, prior=()):
    """Expose counts for diagnosis but withhold ratios for an open population."""
    expected = {e.fact.identity for e in examples}
    if len(expected) != len(examples):
        raise ValueError("duplicate evaluation observations")
    if observed is None:
        observed, complete = matches, False
    if not matches <= observed:
        raise ValueError("advisory for an unobserved fact")
    families = {_family(e) for e in examples}
    exposed = families.intersection(_family(e) for e in prior)
    missing = expected - observed
    unreviewed = matches - expected
    metrics = {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "ambiguous_matches": 0}
    for example in examples:
        matched = example.fact.identity in matches
        label = example.label
        if label == "positive":
            metrics["tp" if matched else "fn"] += 1
        elif label == "negative" and example.fact.identity in observed:
            metrics["fp" if matched else "tn"] += 1
        elif matched:
            metrics["ambiguous_matches"] += 1
    tp, fp, fn = (metrics[k] for k in ("tp", "fp", "fn"))
    blockers = [name for name, reason in (
        ("incomplete_coverage", complete is not True),
        ("missing_observations", missing),
        ("unreviewed_advisories", unreviewed),
        ("ambiguous_matches", metrics["ambiguous_matches"]),
        ("repeated_family", len(families) != len(examples)),
        ("previously_reviewed_family", exposed),
        ("missing_class", not (tp + fn and metrics["tn"] + fp)),
    ) if reason]

    def ratio(numerator, denominator):
        return numerator / denominator if denominator and not blockers else None

    return {**metrics, "blockers": blockers, "unreviewed": len(unreviewed),
            "missing_negatives": sum(e.label == "negative" and e.fact.identity in missing for e in examples),
            "duplicate_families": len(examples) - len(families), "exposed_families": len(exposed),
            "positive_families": len({_family(e) for e in examples if e.label == "positive"}),
            "precision": ratio(tp, tp+fp), "recall": ratio(tp, tp+fn),
            "f1": ratio(2*tp, 2*tp+fp+fn)}


def score_snapshots(knowledge, statement, examples, snapshots, *, prior=()):
    """Measure exact expected fact/advisory matches, including extraction misses."""
    vocabulary = examples[0].fact.vocabulary
    observed = set()
    matches = set()
    reports = []
    for workspace, manifest in snapshots:
        started = time.monotonic()
        report = analyze_manifest(knowledge, workspace, manifest,
                                  version=statement["version"], vocabulary=vocabulary)
        elapsed = time.monotonic() - started
        facts = validate_report(report, repository=digest(manifest.repository_url),
                                revision=manifest.commit_hash)
        if report["version"] != statement["version"] or report["proposal"] != statement["proposal"]:
            raise ValueError("holdout evaluation authority mismatch")
        observed.update(f.identity for f in facts)
        matches.update(advisory["fact"] for advisory in report["advisories"])
        reports.append({"repository": report["repository"], "revision": report["revision"],
            "report_digest": report["report_digest"], "coverage": report["coverage"],
            "facts": len(facts), "advisories": len(report["advisories"]),
            "elapsed_seconds": elapsed})
    expected = {e.fact.identity for e in examples}
    missing = {label: sum(e.label == label and e.fact.identity not in observed for e in examples)
               for label in ("positive", "negative", "ambiguous")}
    complete = all(r["coverage"]["complete"] and not r["coverage"].get("unsupported_functions")
                   for r in reports)
    return {"evaluation_mode": "immutable_snapshot_exact_fact",
        "snapshot_digest": statement["snapshot_digest"],
        "enabled": _score(examples, matches, observed=observed, complete=complete, prior=prior),
        "disabled": _score(examples, set(), observed=observed, complete=complete, prior=prior),
        "metric_scope": "reviewed_cases_only",
        "missing_expected_observations": missing,
        "unreviewed_advisories": len(matches - expected),
        "observed_reviewed_cases": len(expected & observed),
        "explicit_unknown_abstentions": sum(vocabulary in FLOW_VOCABULARIES
            and "unknown" in (e.fact.annotation, e.fact.returned)
            and e.fact.identity in observed and e.fact.identity not in matches for e in examples),
        "snapshot_reports": reports,
        "all_input_coverage_complete": complete}
