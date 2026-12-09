"""Read-only focused evaluation of independently reviewed historical cases.

This is a targeted negative regression, not a whole-repository accuracy score.
It never imports or executes code from the scanned workspace.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from time import perf_counter

from app.analysis.core import _hardcoded_credential_findings
from app.analysis.dependency_context import PythonPinIndex, exact_pypi_pin_note


KNOWN_NEGATIVES = {
    "server/openapi.yaml": {2783, 2786, 2787, 2798},
    "k8s/secrets.example.yaml": {20, 22, 23, 26, 32},
}


def measure(workspace: Path):
    outcomes = []
    for relative, lines in KNOWN_NEGATIVES.items():
        file = (workspace / relative).resolve(strict=True)
        if not file.is_relative_to(workspace.resolve()) or file.stat().st_size > 1_048_576:
            raise ValueError("Fixture source unavailable or outside supported bounds")
        source = file.read_text(encoding="utf-8")
        started = perf_counter()
        findings = _hardcoded_credential_findings(relative, source)
        elapsed = perf_counter() - started
        for line in sorted(lines):
            flagged = any(
                item.evidence.start_line <= line <= (item.evidence.end_line or item.evidence.start_line)
                for item in findings if item.evidence.start_line is not None
            )
            outcomes.append({"file": relative, "line": line, "false_positive": flagged,
                             "file_detection_seconds": elapsed})
    return {"scope": "nine historically reviewed negative credential cases",
            "cases": outcomes, "negative_cases": len(outcomes),
            "false_positives": sum(item["false_positive"] for item in outcomes),
            "recall": None, "precision": None, "f1": None}


def pin_lookup_measurement():
    source = "\n".join(f"fixture-package-{i}==1.0" for i in range(400))
    observations = [{"ecosystem": "PyPI", "pkg_name": f"fixture-package-{i}", "installed": "1.0"}
                    for i in range(200)]
    started = perf_counter()
    repeated = [exact_pypi_pin_note("requirements.txt", source, item) for item in observations]
    repeated_time = perf_counter() - started
    started = perf_counter()
    index = PythonPinIndex("requirements.txt", source)
    indexed = [index.note(item) for item in observations]
    indexed_time = perf_counter() - started
    if indexed != repeated or any(note is None for note in indexed):
        raise AssertionError("Indexed lookup changed results")
    return {"scope": "synthetic dependency lookup only", "declarations": 400,
            "queries": 200, "repeated_parse_seconds": repeated_time,
            "indexed_parse_and_lookup_seconds": indexed_time,
            "outputs_equal": True}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("workspace", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    report = {"wealthgenie": measure(args.workspace), "lookup_latency": pin_lookup_measurement()}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return int(report["wealthgenie"]["false_positives"] != 0)


if __name__ == "__main__":
    raise SystemExit(main())
