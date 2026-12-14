"""Adversarial offline qualification. Run against an existing complete set of receipts."""

import copy
import os
from pathlib import Path

import pytest
from qualify import canonical, corpus, digest, load, qualify, read_archive, review


@pytest.fixture(scope="module")
def folder():
    return Path(os.environ["FUNCTIONAL_RECEIPTS"])


@pytest.fixture(scope="module")
def candidate():
    return os.environ["FUNCTIONAL_CANDIDATE"]


@pytest.fixture(scope="module")
def saved(folder):
    spec = corpus()
    pin = spec["cases"][2]["original"]
    archive = load(folder / "archive-sources.json")[pin["commit"]]
    files = read_archive(folder.parent, archive, pin)
    return load(folder / "full-2original.json"), pin, files, spec["repository"]


def test_whole_set(folder, candidate):
    summary = qualify(folder, candidate)
    assert (summary["tp"], summary["tn"], summary["fp"], summary["fn"]) == (5, 5, 0, 0)
    assert summary["inference_attempts"] == summary["unsupported_confirmations"] == 0


@pytest.mark.parametrize(
    "fault",
    [
        "mixed_candidate",
        "relabel_both",
        "impossible_trace",
        "missing_observation",
        "wrong_dependencies",
        "wrong_revision",
        "omitted_blob",
        "tampered_source",
        "false_inference",
        "unavailable_tail",
        "wrong_line",
        "missing_attestation",
        "unverified",
        "invented_rule",
        "bad_span",
        "forged_shift",
        "forged_divisor",
        "forged_matrix",
        "forged_write",
    ],
)
def test_refuse_changed_evidence(saved, candidate, fault):
    source, pin, original, url = saved
    r = copy.deepcopy(source)
    files = original.copy()
    first = r["attestation"][0]
    if fault == "mixed_candidate":
        r["body_sha256"] = "0" * 64
    elif fault == "relabel_both":
        candidate = r["body_sha256"] = "0" * 64
    elif fault == "impossible_trace":
        proof = r["proofs"].pop(first["digest"])
        proof["path_lines"].append(-1)
        first["digest"] = digest(canonical(proof))
        r["proofs"][first["digest"]] = proof
    elif fault == "missing_observation":
        r["coverage"]["index_coverage"]["inventory_complete"] = False
    elif fault == "wrong_dependencies":
        r.setdefault("execution", {})["packages"] = "0" * 64
    elif fault == "wrong_revision":
        r["completed_revision"] = "0" * 40
    elif fault == "omitted_blob":
        files.pop(next(iter(files)))
    elif fault == "tampered_source":
        files[first["path"]] += b"\n"
    elif fault == "false_inference":
        r["inference_attempts"] += 1
    elif fault == "unavailable_tail":
        r["coverage"]["index_coverage"]["omitted_python_correctness"]["unavailable"] = 1
    elif fault == "wrong_line":
        r["findings"][0]["sites"][0][1] += 1
    elif fault == "missing_attestation":
        r["attestation"].pop()
    elif fault == "unverified":
        first["accepted"] = False
    elif fault == "invented_rule":
        r["findings"][-1]["rule"] = "made_up"
    elif fault == "bad_span":
        key = "selected_bytes_sha256" if "selected_bytes_sha256" in first else "file_sha256"
        first[key] = "0" * 64
    else:
        # Re-hash the dishonest witness so only an independent check can reject it.
        rule, field, value = {
            "forged_shift": ("ITERATOR_OVERWRITES_UPDATE", "assigned", 9),
            "forged_divisor": ("INTEGER_REDUCTION_BOUNDARY", "operands", [2, 1]),
            "forged_matrix": ("DOCUMENTED_POLYNOMIAL_INTERPOLATION", "operands", [7, 0]),
            "forged_write": ("DOCUMENTED_RANGE_REDUCTION", "actual", 8),
        }[fault]
        (row,) = (a for a in r["attestation"] if a["detector"] == rule)
        proof = r["proofs"].pop(row["digest"])
        proof[field] = value
        row["digest"] = digest(canonical(proof))
        r["proofs"][row["digest"]] = proof
    with pytest.raises(AssertionError):
        review(r, pin, files, url, candidate)
