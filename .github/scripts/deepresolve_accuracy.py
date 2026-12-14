"""Provision public Git objects, then score frozen data in a network namespace."""

import argparse
import hashlib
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
FROZEN = {
    "v1.json": "90cbaeac1961cf7f18931d3ddcbefcfba32f7df2ea78edcf432810a659914a3e",
    "holdout-v1.json": "59484f33e21ced71ef4e6226fe98aa93fa02f280715185a65f504c6b73c4cdd0",
    "function-holdout-v1.json": "1a1f907eadfe22bd21117eca5c054abc136cd2e8d22227231cd0b2598e021277",
    "output-holdout-v1.json": "dac01e38988cb7fa66ca3b2abe8f3e83cd0eeea62732f4249aa330143d40aa5f",
}


def _fingerprint(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def _engine(root):
    backend = root / "backend"
    return _fingerprint({p.relative_to(backend).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                         for p in (backend / "app").rglob("*.py")})


def _integrity(reports, manifests, execution):
    """Bind paired observations to the frozen corpus before reducing private data."""
    seen = set()
    totals = {}
    blocks = {"incomplete": 0, "unreviewed": 0, "duplicate_confirmations": 0}
    if set(reports) != set(FROZEN):
        raise ValueError("Missing historical corpus")
    for name, report in reports.items():
        raw = (manifests / name).read_bytes()
        if (hashlib.sha256(raw).hexdigest() != FROZEN[name] or report["manifest_sha256"] != FROZEN[name]
                or report["execution"] != execution):
            raise ValueError("Historical input or runtime mismatch")
        specs = [(case, side) for case in json.loads(raw)["cases"] for side in ("before", "fixed")]
        rows = report["revisions"]
        for (case, side), row in zip(specs, rows, strict=True):
            key = (name, case["id"], side)
            if (key in seen or row["id"] != case["id"] or row["variant"] != side
                    or row["revision"] != case[side]):
                raise ValueError("Missing, duplicate or substituted observation")
            seen.add(key)
            blocks["incomplete"] += int(row["observation_complete"] is not True or row["source_verified"] is not True)
            blocks["unreviewed"] += row["unreviewed_confirmations"]
            blocks["duplicate_confirmations"] += max(0, row["confirmed_match_count"] - 1)
        positives = sum(r["variant"] == "before" and r["confirmed_match_count"] > 0 for r in rows)
        metrics = report["metrics"]
        if (positives != metrics["true_positives"] or len(specs)//2 - positives != metrics["false_negatives"]
                or sum(r["static_confirmations"] for r in rows) - sum(
                    r["confirmed_match_count"] for r in rows if r["variant"] == "before") != metrics["false_positives"]):
            raise ValueError("Historical counts disagree with observations")
        totals[name] = {key: metrics[key] for key in ("true_positives", "false_positives", "false_negatives",
                        "abstentions", "matching_conditional_revisions", "hard_safety_violations")}
    return {"execution": execution, "manifests": FROZEN, "observations": len(seen), "blockers": blocks,
            "results_sha256": _fingerprint(reports), "counts_sha256": _fingerprint(totals)}


def release_decision(report, root):
    """Aggregate thresholds alone cannot authorize a release."""
    result = functional_gate(report)
    audit = report.get("accuracy_integrity", {})
    execution = audit.get("execution", {})
    blocks = audit.get("blockers", {})
    results_sha = audit.get("results_sha256")
    raw_benchmarks = report.get("benchmarks")
    benchmarks_match = (
        isinstance(results_sha, str)
        and bool(re.fullmatch(r"[0-9a-f]{64}", results_sha))
        and (raw_benchmarks is None or _fingerprint(raw_benchmarks) == results_sha)
    )
    unscoped = report.get("unscoped_streamlink")
    unscoped_ok = (
        unscoped is None
        or (
            isinstance(unscoped, list)
            and len(unscoped) == 2
            and unscoped[0].get("cause_matched") is True
            and unscoped[0].get("unreviewed_confirmations", 0) == 0
            and unscoped[1].get("scoped_claims") == 0
            and unscoped[1].get("unreviewed_confirmations", 0) == 0
        )
    )
    verified = (audit.get("manifests") == FROZEN and audit.get("observations") == 18
                and audit.get("counts_sha256") == _fingerprint(report["accuracy"])
                and benchmarks_match and unscoped_ok
                and execution.get("engine") == _engine(root)
                and execution.get("identity") == _fingerprint({k: v for k, v in execution.items() if k != "identity"})
                and set(blocks) == {"incomplete", "unreviewed", "duplicate_confirmations"}
                and all(type(v) is int and v == 0 for v in blocks.values()))
    if not verified:
        result.update(confirmed_precision=None, confirmed_recall=None, passed=False)
    return {**result, "observation_integrity": verified, "blockers": blocks, "engine_digest": execution.get("engine")}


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
    inf_attempts = report["accuracy_inference_attempts"]
    src_cov = report["accuracy_source_verification_coverage"]
    inf_ok = type(inf_attempts) is int and inf_attempts == 0
    cov_ok = (type(src_cov) in (int, float)) and src_cov == 1
    return {
        **counts,
        "confirmed_precision": counts["true_positives"] / claims if claims else None,
        "confirmed_recall": counts["true_positives"] / positives,
        "source_verification_coverage": src_cov,
        "inference_attempts": inf_attempts,
        "minimum_confirmed_positives": MIN_CONFIRMED_POSITIVES,
        "passed": (counts["true_positives"] >= MIN_CONFIRMED_POSITIVES and counts["false_positives"] == 0
                   and counts["hard_safety_violations"] == 0 and inf_ok and cov_ok),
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
    from app.evaluation.execution import measure_engine

    execution = measure_engine()
    if execution["engine"] != _engine(root):
        raise ValueError("Executing engine differs from qualification root")

    attempts = []

    async def reject_inference(*args, **kwargs):
        attempts.append("inference_attempt")
        raise AssertionError("Candidate qualification reached an inference entry point")

    with ExitStack() as stack:
        for entry in (
            "app.llm.gateway.CapabilityAIGateway.generate",
            "app.llm.router.LLMRouter.generate",
            "app.embeddings.service.LocalEmbeddingService._ensure_loaded",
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
    if measure_engine(refresh=True) != execution:
        raise ValueError("Candidate changed during execution")
    evidence = {"benchmarks": reports, "unscoped_streamlink": history, "monitored_inference_attempts": len(attempts),
                "integrity": _integrity(reports, manifests, execution)}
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
        result = release_decision(json.loads(args.release_report.read_text()), (args.root or Path.cwd()).resolve())
        (args.release_report.parent / "functional-gate.json").write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result))
        sys.exit(0 if result["passed"] else 1)
    if args.root is None or args.corpora is None:
        parser.error("--root and --corpora are required for provisioning or scoring")
    if args.output:
        score(args.root.resolve(), args.corpora.resolve(), args.output)
    else:
        provision(args.root, args.corpora)
