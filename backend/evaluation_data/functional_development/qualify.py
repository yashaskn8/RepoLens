"""Offline qualification of the ten version-2 development receipts, never a release gate."""

import argparse
import hashlib
import json
import re
import sys
import zipfile
from pathlib import Path

import yaml

if __package__:
    from .evidence import verify_python
else:
    from evidence import verify_python

HERE = Path(__file__).resolve().parent
if not __package__:
    sys.path.insert(0, str(HERE.parents[1]))
MANIFEST_SHA256 = "f5282d9758f6a8cd47677db4f6cfe5c51a34cea6891d1f2b84c3ae41d3e37a04"
SIDES = ("original", "corrected")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def load(path):
    return json.loads(path.read_bytes())


def corpus():
    if not __debug__:
        raise RuntimeError("Qualification requires enabled assertions")
    current, old = load(HERE / "v2.json"), load(HERE / "v1-result.json")
    assert digest((json.dumps(current, indent=2) + "\n").encode()) == MANIFEST_SHA256
    assert digest((json.dumps(old, indent=2) + "\n").encode()) == current["supersedes_result_sha256"]
    changes = []
    for new, previous in zip(current["cases"], old["cases"], strict=True):
        assert new["path"] == previous["path"]
        if [new[side]["commit"] for side in SIDES] != previous["revisions"]:
            changes.append(new["obligation"])
    assert changes == ["ITERATOR_OVERWRITES_UPDATE"]
    return current


def git_id(kind, data):
    return hashlib.sha1(kind + b" %d\0" % len(data) + data).hexdigest()


def git_tree(entries):
    files = {}
    folders = {}
    for path, attrs in entries.items():
        folder, sep, remaining = path.partition("/")
        if sep:
            folders.setdefault(folder, {})[remaining] = attrs
        else:
            files[path] = attrs
    for folder, nested in folders.items():
        files[folder + "/"] = ("40000", git_tree(nested))
    body = b"".join(
        mode.encode("ascii") + b" " + name.rstrip("/").encode() + b"\0" + bytes.fromhex(oid)
        for name, (mode, oid) in sorted(files.items())
    )
    return git_id(b"tree", body)


def read_archive(root, record, pin):
    archive = (root / record["archive"]).resolve()
    assert archive.is_relative_to(root.resolve()) and archive.stat().st_size <= 24 * 1024**2
    assert digest(archive.read_bytes()) == record["zip_sha256"]
    entries, files = {}, {}
    with zipfile.ZipFile(archive) as z:
        assert z.comment.decode("ascii") == pin["commit"]
        assert sum(f.file_size for f in z.infolist()) < 64 * 1024**2
        for info in z.infolist():
            if info.is_dir():
                continue
            prefix, _, path = info.filename.partition("/")
            assert prefix.endswith("-" + pin["commit"]) and path not in files
            assert path and not {"", ".", ".."}.intersection(path.split("/"))
            raw = z.read(info)
            mode = "100755" if info.external_attr >> 16 & 0o111 else "100644"
            entries[path] = mode, git_id(b"blob", raw)
            files[path] = raw
    assert len(files) == record["files"] and git_tree(entries) == pin["tree"]
    return files


def workflow_lines(raw):
    # Accept only a literal workflow job step with the recorded source position.
    def mapping(node):
        return {key.value: value for key, value in node.value}

    jobs = mapping(yaml.compose(raw, Loader=yaml.BaseLoader))["jobs"]
    lines = set()
    for job in mapping(jobs).values():
        steps = mapping(job).get("steps")
        if steps:
            for step in steps.value:
                ref = mapping(step).get("uses")
                if ref and re.fullmatch(r"[\w.-]+/[\w./-]+@v\d+(?:\.\d+)*", ref.value):
                    lines.add(ref.start_mark.line + 1)
    return lines


def check_results(receipt, files):
    from app.analysis.python_correctness import range_findings, replay_findings, source_tree

    observed, attestations, checks = set(), {}, []
    for row in receipt["attestation"]:
        key = row["path"], row["line"], row["detector"]
        assert row["accepted"] is True and key not in attestations
        attestations[key] = row
    assert len(receipt["proofs"]) == len(attestations)
    assert {a["digest"] for a in attestations.values()} == set(receipt["proofs"])
    workflow = {}
    for finding in receipt["findings"]:
        assert finding["model"] is False and finding["verdict"] == "CONFIRMED"
        ((path, line, end),) = finding["sites"]
        key = path, line, finding["rule"]
        assert key not in observed and path in files and end == line and line >= 1
        observed.add(key)
        if finding["tool"] == "repolens-workflow-security":
            assert finding["rule"] == "github-actions.mutable-action-reference"
            assert re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", path)
            if path not in workflow:
                workflow[path] = workflow_lines(files[path])
            assert line in workflow[path]
            continue
        assert finding["tool"] == "repolens-python-correctness" and finding["category"] == "correctness"
        row = attestations.pop(key)
        # Schema 2 called the verifier's selected-line hash "file_sha256".
        # Whole-blob digests are checked separately for the complete snapshot.
        span = files[path].splitlines(keepends=True)[line - 1]
        assert digest(span) == row.get("selected_bytes_sha256", row.get("file_sha256"))
        proof = receipt["proofs"][row["digest"]]
        assert digest(canonical(proof)) == row["digest"]
        # Independently check the obligation, then require byte-exact replay
        # of the entire certificate, including steps outside its causal core.
        cause, evidence = verify_python(path, finding["rule"], line, proof, files)
        tree = source_tree(files[path].decode("utf-8"))
        assert any(item.rule_id == key[2] and item.evidence.start_line == line
                   and item.raw_details.get("certificate_sha256") == row["digest"]
                   for discover in (range_findings, replay_findings) for item in discover(path, tree))
        checks.append(
            {
                "path": path,
                "line": line,
                "cause": cause,
                "rule": key[2],
                "proof": row["digest"],
                "independent_check": evidence,
                "assumptions": proof["assumptions"],
            }
        )
    assert not attestations
    return checks, len(observed) - len(checks)


def review(receipt, pin, files, url, candidate):
    from app.evaluation.execution import measure_engine

    if not __debug__:
        raise RuntimeError("Qualification requires enabled assertions")
    execution = measure_engine()
    assert candidate == execution["engine"] and receipt.get("execution") == execution
    assert receipt["schema"] == 3 and receipt["repository"] == url
    assert receipt["body_sha256"] == candidate and receipt["request_status"] == 202
    assert receipt["status"] == "COMPLETED" and receipt["mode"] == "DETERMINISTIC"
    assert receipt["revision"] == receipt["completed_revision"] == pin["commit"]
    assert receipt["inference_attempts"] == 0
    (snapshot,) = receipt["snapshots"]
    coverage = receipt["coverage"]["index_coverage"]
    assert snapshot["tree"] == pin["tree"] and coverage["inventory_complete"] is True
    assert len(files) == snapshot["files"] == coverage["discovered_files"]
    assert snapshot["bytes"] == sum(map(len, files.values()))
    assert snapshot["python"] == sum(path.endswith(".py") for path in files)
    assert set(files) == set(snapshot["verified_blobs"])
    for path, raw in files.items():
        assert snapshot["verified_blobs"][path] == [git_id(b"blob", raw), digest(raw)], path
    tail = coverage["omitted_python_correctness"]
    assert tail["complete"] and not tail["unavailable"] and tail["examined"] == tail["analyzed"]
    assert not tail["stop_reason"] and not coverage["stop_reason"]
    checks, workflow_count = check_results(receipt, files)
    return {
        "revision": pin["commit"],
        "tree": pin["tree"],
        "scan_id": receipt["scan_id"],
        "files_verified": len(files),
        "python": snapshot["python"],
        "indexed": coverage["indexed_files"],
        "partial_extractions": coverage["partial_files"],
        "graph_complete": receipt["coverage"]["graph_complete"],
        "excluded": coverage["excluded_by_reason"],
        "omitted_python_analyzed": tail["analyzed"],
        "seconds": round(receipt["seconds"], 3),
        "process_peak_rss_bytes": receipt["process_peak_rss"],
        "python_checks": checks,
        "workflow_checks": workflow_count,
        "inference_attempts": receipt["inference_attempts"],
        "confirmed": len(receipt["findings"]),
    }


def qualify(folder, candidate):
    from app.evaluation.execution import measure_engine

    manifest = corpus()
    execution = measure_engine()
    assert candidate == execution["engine"]
    archives = load(folder / "archive-sources.json")
    scans, seen, repeats = [], set(), {}
    assert re.fullmatch("[a-f0-9]{64}", candidate)
    for index, case in enumerate(manifest["cases"]):
        original_blobs, unaffected = None, None
        for side in SIDES:
            pin = case[side]
            rev = pin["commit"]
            meta = load(folder / (rev + ".metadata.json"))
            assert (meta["sha"], meta["tree"]) == (rev, pin["tree"])
            if side == "corrected":
                assert meta["parents"] == [case["original"]["commit"]]
                assert {"path": case["path"], "blob": pin["blob"], "state": "modified"} in meta["changes"]
            files = read_archive(folder.parent, archives[rev], pin)
            assert git_id(b"blob", files[case["path"]]) == pin["blob"]
            path = folder / f"full-{index}{side}.json"
            receipt = load(path)
            scan = review(receipt, pin, files, manifest["repository"], candidate)
            assert scan["scan_id"] and scan["scan_id"] not in seen
            seen.add(scan["scan_id"])
            results = digest(canonical(sorted(receipt["findings"], key=canonical))) + digest(
                canonical(receipt["proofs"])
            )
            assert repeats.setdefault(rev, results) == results
            target = [c for c in scan["python_checks"] if c["path"] == case["path"]]
            blobs = receipt["snapshots"][0]["verified_blobs"]
            other = sorted(canonical(f) for f in receipt["findings"] if f["sites"][0][0] != case["path"])
            if side == "original":
                original_blobs, unaffected = blobs, other
                (check,) = target
                assert (check["rule"], check["line"], check["cause"]) == (
                    case["obligation"],
                    case["observation_line"],
                    case["cause_line"],
                )
            else:
                assert not target, target
                assert set(original_blobs) == set(blobs)
                assert {p for p in blobs if blobs[p] != original_blobs[p]} == {case["path"]}
                assert other == unaffected
                assert [c for c in scans[-1]["python_checks"] if c["path"] != case["path"]] == scan[
                    "python_checks"
                ]
            scans.append(
                {
                    **scan,
                    "side": side,
                    "target": case["path"],
                    "target_matches": len(target),
                    "receipt_sha256": digest(path.read_bytes()),
                    "zip_sha256": archives[rev]["zip_sha256"],
                }
            )
    positives = sum(s["target_matches"] for s in scans if s["side"] == "original")
    false_positives = sum(s["target_matches"] for s in scans if s["side"] == "corrected")
    assert len(seen) == 10 and len(repeats) == 9
    assert measure_engine(refresh=True) == execution
    return {
        "execution": execution,
        "benchmark": "functional-development-v2",
        "manifest_sha256": MANIFEST_SHA256,
        "app_python_sha256": candidate,
        "scope": manifest["scope"],
        "scans": len(seen),
        "unique_revisions": len(repeats),
        "tp": positives,
        "fp": false_positives,
        "fn": len(manifest["cases"]) - positives,
        "tn": len(manifest["cases"]) - false_positives,
        "inference_attempts": sum(s["inference_attempts"] for s in scans),
        "files_verified": sum(s["files_verified"] for s in scans),
        "python_confirmations_reviewed": sum(len(s["python_checks"]) for s in scans),
        "workflow_observations_reviewed": sum(s["workflow_checks"] for s in scans),
        "unsupported_confirmations": sum(
            s["confirmed"] - len(s["python_checks"]) - s["workflow_checks"] for s in scans
        ),
        "seconds": round(sum(s["seconds"] for s in scans), 3),
        "peak_rss_bytes": max(s["process_peak_rss_bytes"] for s in scans),
        "results": scans,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("candidate", help="SHA-256 of the frozen application file map")
    args = parser.parse_args()
    result = qualify(args.folder, args.candidate)
    with (args.folder / "qualification.json").open("x", encoding="utf-8") as out:
        json.dump(result, out, indent=2, allow_nan=False)
    print(json.dumps({k: v for k, v in result.items() if k != "results"}, indent=2))
