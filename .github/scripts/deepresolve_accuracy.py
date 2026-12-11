"""Provision public Git objects, then score frozen data in a network namespace."""

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

CORPORA = {
    "v1.json": "https://github.com/python-humanize/humanize.git",
    "holdout-v1.json": "https://github.com/pallets/click.git",
    "function-holdout-v1.json": "https://github.com/streamlink/streamlink.git",
    "output-holdout-v1.json": "https://github.com/Textualize/rich.git",
}
MIN_CONFIRMED_POSITIVES = 3


def functional_gate(report):
    benchmarks = report["accuracy"]
    if set(benchmarks) != set(CORPORA):
        raise ValueError("Functional gate requires all four frozen benchmarks")
    keys = ("true_positives", "false_positives", "false_negatives", "abstentions",
            "matching_conditional_revisions", "hard_safety_violations")
    if any(type(row[key]) is not int or row[key] < 0 for row in benchmarks.values() for key in keys):
        raise ValueError("Functional gate requires nonnegative integer counts")
    counts = {key: sum(row[key] for row in benchmarks.values()) for key in keys}
    positives = counts["true_positives"] + counts["false_negatives"]
    claims = counts["true_positives"] + counts["false_positives"]
    if positives != 9:
        raise ValueError("Functional gate requires the original nine positive revisions")
    return {
        **counts,
        "confirmed_precision": counts["true_positives"] / claims if claims else None,
        "confirmed_recall": counts["true_positives"] / positives,
        "source_verification_coverage": report["accuracy_source_verification_coverage"],
        "minimum_confirmed_positives": MIN_CONFIRMED_POSITIVES,
        "passed": (counts["true_positives"] >= MIN_CONFIRMED_POSITIVES and counts["false_positives"] == 0
                   and counts["hard_safety_violations"] == 0 and report["accuracy_inference_attempts"] == 0
                   and report["accuracy_source_verification_coverage"] == 1),
    }


def provision(root, storage):
    storage.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    for file, remote in CORPORA.items():
        data = json.loads((root / "backend/evaluation_data/causal_history" / file).read_text())
        revisions = list(dict.fromkeys(case[version] for case in data["cases"] for version in ("before", "fixed")))
        if data["repository"] != remote or not 1 <= len(revisions) <= 12 or not all(
                re.fullmatch(r"[0-9a-f]{40}", revision) for revision in revisions):
            raise ValueError("Corpus outside approved public repositories or revision bounds")
        dest = storage / file.removesuffix(".json")
        subprocess.run(["git", "init", "--bare", "-q", str(dest)], env=env, check=True, timeout=45)
        prefix = ["git", "-C", str(dest)]
        subprocess.run([*prefix, "fetch", "--no-tags", "--depth=1", remote, *revisions], env=env, check=True, timeout=120)
        for revision in revisions:
            subprocess.run([*prefix, "cat-file", "-e", revision + "^{commit}"], env=env, check=True, timeout=10)


def score(root, storage, output):
    from contextlib import ExitStack
    from unittest.mock import patch

    sys.path.insert(0, str(root / "backend"))
    from app.benchmarks.causal_history import evaluate, investigate_revision, score_case

    attempts = []

    async def reject_inference(*args, **kwargs):
        attempts.append("inference_attempt")
        raise AssertionError("Candidate qualification reached an inference entry point")

    with ExitStack() as stack:
        for entry in (
            "app.llm.gateway.CapabilityAIGateway.generate",
            "app.indexing.embeddings.NvidiaEmbeddingAdapter.embed",
            "app.indexing.embeddings.HuggingFaceEmbeddingAdapter.embed",
            "app.indexing.embeddings.CohereEmbeddingAdapter.embed",
        ):
            stack.enter_context(patch(entry, reject_inference))
        manifests = root / "backend/evaluation_data/causal_history"
        reports = {name: evaluate(storage / name.removesuffix(".json"), manifests / name) for name in CORPORA}
        manifest = json.loads((manifests / "function-holdout-v1.json").read_text())
        case = next(case for case in manifest["cases"] if case["id"] == "streamlink-progress-zero-elapsed")
        history = []
        for variant in ("before", "fixed"):
            result, duration = investigate_revision(storage / "function-holdout-v1", manifest["repository"], case[variant])
            history.append(score_case(case, variant, result, duration))
    evidence = {"benchmarks": reports, "unscoped_streamlink": history, "monitored_inference_attempts": len(attempts)}
    output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    assert not attempts and all(report["metrics"]["hard_safety_violations"] == 0 for report in reports.values())
    assert all(report["metrics"]["source_verification_coverage"] == 1 for report in reports.values())
    assert all(report["metrics"]["false_positives"] == 0 for report in reports.values())
    assert history[0]["cause_matched"] and history[0]["witness_replayed"] and history[1]["source_verified"]
    assert history[1]["scoped_claims"] == 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path)
    parser.add_argument("--corpora", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--release-report", type=Path)
    args = parser.parse_args()
    if args.release_report:
        result = functional_gate(json.loads(args.release_report.read_text()))
        (args.release_report.parent / "functional-gate.json").write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result))
        sys.exit(0 if result["passed"] else 1)
    if args.root is None or args.corpora is None:
        parser.error("--root and --corpora are required for provisioning or scoring")
    if args.output:
        score(args.root.resolve(), args.corpora.resolve(), args.output)
    else:
        provision(args.root, args.corpora)
