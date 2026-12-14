"""Offline differential regressions. Prior outcomes affect order, never expectations."""
from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID

from app.evaluation.improvement.digest import canonical_digest

SCHEMA = "semantic-regress/1"
TRANSFORMS = ("signed_default", "positional_only", "keyword_only", "helper", "alias", "loop", "mapping")
SIZE = 1 << len(TRANSFORMS)
OUTCOMES = {"MATCH", "MISS", "WRONG_LOCATION", "FALSE_CONFIRMATION"}


def _schedule(previous: Path | None, pairs: int):
    if not 1 <= pairs <= SIZE:
        raise ValueError(f"Choose between 1 and {SIZE} regression pairs")
    prior, digest = {}, None
    if previous is not None:
        if not previous.is_file() or previous.stat().st_size > 65536:
            raise ValueError("Invalid prior receipt")
        report = json.loads(previous.read_bytes())
        if not isinstance(report, dict) or report.get("schema") != SCHEMA:
            raise ValueError("Unsupported receipt schema")
        digest = report.pop("digest", None)
        rows = report.get("observations")
        if digest != canonical_digest(report) or not isinstance(rows, list) or not 1 <= len(rows) <= SIZE:
            raise ValueError("Invalid receipt digest or size")
        for row in rows:
            if not isinstance(row, dict) or row.keys() != {"id", "outcome"}:
                raise ValueError("Invalid regression row")
            key, outcome = row["id"], row["outcome"]
            if (type(key) is not int or key not in range(SIZE) or key in prior
                    or not isinstance(outcome, str) or outcome not in OUTCOMES):
                raise ValueError("Invalid regression key or outcome")
            prior[key] = outcome
    failures = sorted(k for k, v in prior.items() if v != "MATCH")
    # A missed combination generates nearby counterexamples by flipping one
    # transformation. Unvisited cases precede previous successes.
    neighbors = {key ^ (1 << bit) for key in failures for bit in range(len(TRANSFORMS))}
    order = sorted(range(SIZE), key=lambda k: (k not in failures, k in prior, k not in neighbors, k.bit_count(), k))
    return order[:pairs], digest


def _example(mask: int, guard: bool):
    signed, positional, keyword, helper, alias, loop, mapping = (
        bool(mask & (1 << bit)) for bit in range(len(TRANSFORMS)))
    point = -37 if signed else 37
    head = "x: int" + (", /" if positional else "") + (", *" if keyword else "")
    args = f"{head}, pivot: int = {point}"
    lines = ["import math"]
    if helper:
        lines.extend(["def distance(a, b):", "    return a - b"])
    lines.extend([f"def scale({args}) -> int:", f'    """>>> scale({point})', '    0', '    """'])
    field = "{0: x}" if mapping else "[x]"
    lines.extend([f"    cell = {field}", "    ref = cell" if alias else "    ref = 1"])
    obj = "ref" if alias else "cell"
    lines.append(f"    {obj}[0] = distance(x, pivot)" if helper else f"    {obj}[0] -= pivot")
    if loop:
        lines.extend(["    for step in range(2):", "        cell[0] *= step + 1"])
    if guard:
        lines.extend(["    if cell[0] == 0:", "        return 0"])
    lines.append("    return 91 // cell[0]")
    # This is a separately authored arithmetic oracle. No generated source
    # is compiled for execution or handed to a Python import loader.
    divisor = point - point
    expected = 0 if guard and not divisor else None
    return "\n".join(lines) + "\n", len(lines) if expected is None else None


def run_regressions(previous: Path | None, pairs: int) -> dict:
    from app.agents.deterministic import scanner_candidates
    from app.agents.verifier import _attest_python_contract, _attest_repository_evidence
    from app.analysis.core import analyze_core_repository
    from app.analysis.python_correctness import CALL_RULE
    from app.evaluation.execution import current_execution
    from app.ingestion.manifest import build_manifest

    order, digest = _schedule(previous, pairs)
    execution = current_execution()
    cases = {f"sample_{k}_{side}.py": _example(k, bool(side)) for k in order for side in (0, 1)}
    revision = canonical_digest(cases)
    observations = []
    with TemporaryDirectory(prefix="repolens-regress-") as scratch:
        for path, (text, _) in cases.items():
            (Path(scratch) / path).write_bytes(text.encode())
        manifest = build_manifest(scratch, repository_url="https://example.invalid/public-dev", commit_hash=revision)
        paths = {f.path for f in manifest.files}
        if paths != cases.keys() or manifest.analysis_scope.truncated:
            raise ValueError("Regression manifest is incomplete")
        raw = analyze_core_repository(scratch, manifest)
        found = {p: [] for p in cases}
        for claim in scanner_candidates(raw.findings, scan_id=UUID(int=0), python_correctness=True):
            event = claim.evidences[0]
            source, _ = _attest_repository_evidence(scratch, event.file_path, event.start_line, event.end_line,
                                                     revision, manifest)
            if source is not None and _attest_python_contract(claim, source, paths, complete_manifest=True):
                found[event.file_path].append((claim.detector_id, event.start_line))
        for key in order:
            original, control = (f"sample_{key}_{i}.py" for i in (0, 1))
            correct = [(CALL_RULE, cases[original][1])]
            if found[control]:
                outcome = "FALSE_CONFIRMATION"
            elif not found[original]:
                outcome = "MISS"
            elif found[original] != correct:
                outcome = "WRONG_LOCATION"
            else:
                outcome = "MATCH"
            observations.append(dict(id=key, outcome=outcome))
    counts = [row["outcome"] for row in observations]
    if current_execution() != execution:
        raise ValueError("Regression engine changed during the run")
    report = dict(schema=SCHEMA, execution=execution, previous_digest=digest, source_digest=revision, transforms=TRANSFORMS,
                  observations=observations, confirmed=counts.count("MATCH"),
                  false_confirmations=counts.count("FALSE_CONFIRMATION"), misses=counts.count("MISS"),
                  mislocalized=counts.count("WRONG_LOCATION"), complete=len(order) == SIZE,
                  scope="Generated public development regressions only. Never authorizes release.")
    return {**report, "digest": canonical_digest(report)}
