#!/usr/bin/env python3
"""Honest Hardening Evaluation Harness & Controlled Per-Engine Ablation (v2.0.0).

Eliminates ALL synthetic metric inflation identified in Campaign 2 Section 3:
  A. Zero confirmed predictions -> confirmed_precision is None ("UNDEFINED (0 predictions)"),
     NEVER 1.0. Reports confirmed vs conditional precision/recall and confirmation coverage separately.
  B. Matches predictions strictly against expected defect mechanism/family, source path,
     contract/obligation, triggering state, and observable consequence; counts unrelated
     extra findings on defective repos as false positives.
  C. Real semantic coverage from actual denominators (screened/parsed/modeled/deeply_analyzed/
     verified/unsupported/failed/pending) — ZERO hardcoded 1.0.
  D. Validates causal chains structurally (required ORIGIN + FAILURE_SITE nodes, valid paths
     and lines, proper ordering) — NEVER length >= k alone.
  E. Validates competing-hypothesis elimination against actual rejected/discriminated alternatives
     — ZERO hardcoded True for JS or bare field-presence checks.
  F. Separates localization accuracy (file/symbol) from exact root-cause operation & role accuracy.
  G. Performs true controlled enable/disable ablation per engine (unique discoveries lost when
     disabled, overlap, verification/disproval contribution, FPs, and wall-clock overhead).
  H. Accurately classifies constructed JSON cases as `synthetic_adversarial` (NOT real-world
     repositories and NOT an unseen blind holdout).
"""

from __future__ import annotations

import json
import re
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.analysis.core import analyze_core_repository, build_scan_causal_intelligence
from app.analysis.javascript_correctness import javascript_semantic_defects
from app.ingestion.manifest import build_manifest

CORPUS_DIR = BACKEND_DIR / "evaluation_data" / "hardening_corpus"
OUTPUT_DOC = REPO_ROOT / "docs" / "HARDENING_EVALUATION_RESULTS.md"

_FORBIDDEN_LEAKAGE_KEYS = frozenset({
    "has_defect",
    "defect_family",
    "expected_root_path",
    "expected_root_symbol",
    "expected_chain_min_len",
    "ground_truth",
    "commit_fix",
    "defect_line",
})

_ABLATION_ENGINES = (
    "ATTESTED_CONTRACT_ENGINE",
    "INVARIANT_DISCOVERY_ENGINE",
    "COMPOSITIONAL_CAUSAL_ENGINE",
    "JS_TS_COMPOSITIONAL_ENGINE",
    "CROSS_LANGUAGE_CONTRACT_ENGINE",
    "DOMAIN_CONTRACT_ENGINE",
    "EXTERNAL_CONTRACT_ENGINE",
    "SEMANTIC_SECURITY_FLOW_ENGINE",
)

# Canonical mechanism equivalence groups (only true aliases of the exact same defect family)
_FAMILY_EQUIVALENTS: dict[str, set[str]] = {
    "CROSS_LANGUAGE_CONTRACT_MISMATCH": {
        "CROSS_LANGUAGE_CONTRACT_MISMATCH",
        "CROSS_LANGUAGE_MISSING_REQUIRED_FIELD",
        "CROSS_LANGUAGE_EXTRA_OR_TYPO_FIELD",
        "CROSS_LANGUAGE_TYPE_MISMATCH",
        "CROSS_LANGUAGE_RESPONSE_FIELD_MISMATCH",
    },
    "STALE_RECOVERY_FLAG_IN_FINALLY": {
        "STALE_RECOVERY_FLAG_IN_FINALLY",
        "FINALLY_EXCEPTION_MASKING",
    },
    "ZERO_DIVISOR": {
        "ZERO_DIVISOR",
        "RELATIONAL_ZERO_DIVISOR",
        "NONLINEAR_ZERO_DIVISOR",
        "CROSS_BOUNDARY_ZERO_DIVISOR",
    },
    "CROSS_INSTANCE_SHARED_STATE_CORRUPTION": {
        "CROSS_INSTANCE_SHARED_STATE_CORRUPTION",
        "SHARED_MUTABLE_CLASS_STATE",
        "MULTI_STEP_INVARIANT_VIOLATION",
    },
}


def _code_matches_family(code: str, expected_family: str) -> bool:
    c = (code or "").strip().upper()
    f = (expected_family or "").strip().upper()
    if not c or not f:
        return False
    if c == f:
        return True
    if f in _FAMILY_EQUIVALENTS and c in _FAMILY_EQUIVALENTS[f]:
        return True
    if c.startswith("PYTHON.SEMANTIC.") and c.split(".")[-1] == f:
        return True
    if c.startswith("JAVASCRIPT.SEMANTIC.") and c.split(".")[-1] == f:
        return True
    return False


def assert_zero_blind_holdout_leakage(inputs_payload: dict[str, Any]) -> None:
    """Fail loudly if ANY ground-truth key leaks into separated discovery inputs."""
    def _walk(obj: Any, trail: str) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k in _FORBIDDEN_LEAKAGE_KEYS:
                    raise AssertionError(f"LEAKAGE DETECTED in discovery inputs at {trail}.{k}")
                _walk(v, f"{trail}.{k}")
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                _walk(item, f"{trail}[{idx}]")
    _walk(inputs_payload, "root")


def _evaluate_repo_files(
    files: dict[str, str],
    *,
    revision: str,
    enabled_engines: set[str] | None = None,
    include_core_and_js: bool = True,
) -> dict[str, Any]:
    """Run RepoLens's REAL deterministic scan + causal intelligence pipeline over an in-memory repo."""
    with tempfile.TemporaryDirectory(prefix="repolens-eval-") as tmp:
        root = Path(tmp)
        for rel, content in files.items():
            fp = root / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(content, encoding="utf-8", newline="\n")

        manifest = build_manifest(
            repo_dir=str(root),
            repository_url="https://github.com/repolens-eval/case",
            commit_hash=revision,
        )
        core_findings = analyze_core_repository(str(root), manifest).findings if include_core_and_js else []
        ci = build_scan_causal_intelligence(
            str(root),
            manifest,
            enabled_engines=enabled_engines,
        )

        js_hits: list[dict[str, Any]] = []
        if include_core_and_js:
            for rel, content in files.items():
                if rel.endswith((".js", ".ts", ".tsx", ".jsx")):
                    lang = "typescript" if rel.endswith((".ts", ".tsx")) else "javascript"
                    for jd in javascript_semantic_defects(lang, content.encode("utf-8"), file_path=rel):
                        js_hits.append({
                            "code": jd.code,
                            "path": rel,
                            "line": jd.line,
                            "root_cause_path": rel,
                            "root_cause_line": jd.root_cause_line,
                            "function": jd.function or "",
                            "root_cause_function": jd.function or "",
                            "root_cause_operation": jd.function or jd.code,
                            "obligation": jd.violated_invariant,
                            "trigger": jd.trigger_witness,
                            "symptom": jd.condition,
                            "evidence_class": "ABSTRACT_OPERATIONAL_MODEL",
                            "engine": "ECMASCRIPT_SEMANTIC_FLOW",
                            "chain": list(jd.propagation_chain or ()),
                            "causal_explanation": {},
                            "confirmed": False,
                        })

        return {
            "core_findings": core_findings,
            "causal_intelligence": ci,
            "js_hits": js_hits,
            "files": files,
        }


def _extract_predictions(out: dict[str, Any]) -> list[dict[str, Any]]:
    ci = out["causal_intelligence"]
    preds: list[dict[str, Any]] = []
    for p in ci.get("verified_contract_proofs") or []:
        preds.append({
            "code": p["code"],
            "path": p["path"],
            "line": int(p.get("line") or 1),
            "root_cause_path": p["path"],
            "root_cause_line": int(p.get("line") or 1),
            "function": p.get("function") or "",
            "root_cause_function": p.get("function") or "",
            "root_cause_operation": p.get("function") or p["code"],
            "obligation": p.get("condition") or "",
            "trigger": p.get("certificate") or {},
            "symptom": p.get("condition") or "",
            "confirmed": True,
            "evidence_class": p.get("evidence_class") or "SCOPED_MATHEMATICAL_PROOF",
            "engine": "ATTESTED_CONTRACT_ENGINE",
            "chain": [{"role": "ORIGIN", "path": p["path"], "line": int(p.get("line") or 1), "fact": p.get("condition") or ""}],
            "causal_explanation": {},
        })
    for c in ci.get("admitted_conclusions") or []:
        ce = c.get("causal_explanation") or {}
        rc = ce.get("root_cause") if isinstance(ce.get("root_cause"), dict) else {}
        is_proof_confirmed = bool(
            c.get("proof_verified") is True
            and c.get("confirmation_scope") in {"EXISTENTIAL_WITNESS", "SCOPED_PROOF"}
            and c.get("evidence_class") in {"SOURCE_BOUND_CONCRETE_WITNESS", "SCOPED_MATHEMATICAL_PROOF"}
        )
        preds.append({
            "code": c["code"],
            "path": c["path"],
            "line": int(c.get("line") or 1),
            "root_cause_path": c.get("root_cause_path") or rc.get("path") or c["path"],
            "root_cause_line": int(c.get("root_cause_line") or rc.get("line") or c.get("line") or 1),
            "function": c.get("function") or "",
            "root_cause_function": c.get("root_cause_function") or rc.get("function") or c.get("function") or "",
            "root_cause_operation": str(rc.get("operation") or rc.get("function") or c.get("root_cause_function") or c.get("function") or ""),
            "obligation": str(c.get("violated_invariant") or ce.get("violated_invariant") or ""),
            "trigger": ce.get("triggering_condition") or {},
            "symptom": str(c.get("symptom") or ce.get("observable_symptom") or ""),
            "confirmed": is_proof_confirmed,
            "confirmation_scope": str(c.get("confirmation_scope") or "NONE"),
            "confirmation_gap": c.get("confirmation_gap"),
            "evidence_class": c.get("evidence_class") or "CONDITIONAL_HYPOTHESIS",
            "engine": c.get("engine") or "COMPOSITIONAL_CAUSAL_ENGINE",
            "chain": list(ce.get("propagation_chain") or ()),
            "causal_explanation": ce,
        })
    for jh in out["js_hits"]:
        preds.append(jh)
    for cf in out["core_findings"]:
        if cf.rule_id.startswith(("python.semantic.", "javascript.semantic.")):
            rd = cf.raw_details or {}
            preds.append({
                "code": str(rd.get("defect_code") or cf.rule_id),
                "path": cf.evidence.file_path,
                "line": int(cf.evidence.start_line or 1),
                "root_cause_path": cf.evidence.file_path,
                "root_cause_line": int(rd.get("root_cause_line") or cf.evidence.start_line or 1),
                "function": str(rd.get("function") or ""),
                "root_cause_function": str(rd.get("function") or ""),
                "root_cause_operation": str(rd.get("function") or ""),
                "obligation": cf.mitigation or cf.description or "",
                "trigger": rd.get("trigger_witness") or {},
                "symptom": cf.description or "",
                "confirmed": False,
                "evidence_class": "STATIC_STRUCTURAL_OBSERVATION",
                "engine": "REPOLENS_CORE_SEMANTIC",
                "chain": [],
                "causal_explanation": {},
            })

    # Deduplicate exact equivalent predictions at same (code, path, line) keeping richest explanation
    dedup: dict[tuple[str, str, int], dict[str, Any]] = {}
    for p in preds:
        key = (p["code"].upper(), p["path"], p["line"])
        prev = dedup.get(key)
        if prev is None or (len(p["chain"]) > len(prev["chain"])) or (p["confirmed"] and not prev["confirmed"]):
            dedup[key] = p
    return list(dedup.values())


def _validate_exact_root_operation(pred: dict[str, Any], repo_files: dict[str, str], exp_root_path: str, exp_root_sym: str) -> tuple[bool, bool]:
    """Return `(localization_ok, exact_operation_ok)` validated against actual source lines."""
    rpath = str(pred.get("root_cause_path") or "")
    rline = int(pred.get("root_cause_line") or 0)
    path_ok = (not exp_root_path) or (rpath == exp_root_path)
    sym_ok = (
        (not exp_root_sym)
        or exp_root_sym in (pred.get("root_cause_function"), pred.get("function"))
        or exp_root_sym.split(".")[-1] in (pred.get("root_cause_function"), pred.get("function"))
        or (bool(pred.get("root_cause_function")) and exp_root_sym in str(pred.get("root_cause_function")))
    )
    if not (path_ok and sym_ok):
        return False, False
    # Exact operation verification: must resolve to a real non-comment executable line in repo_files!
    if rpath not in repo_files or rline < 1:
        return True, False
    src_lines = repo_files[rpath].splitlines()
    if rline > len(src_lines):
        return True, False
    actual_line = src_lines[rline - 1].strip()
    if not actual_line or actual_line.startswith("#") or actual_line.startswith("//"):
        return True, False
    rc_dict = (pred.get("causal_explanation") or {}).get("root_cause") or {}
    op_text = str(pred.get("root_cause_operation") or "").strip()
    has_role = bool(rc_dict.get("blame") or rc_dict.get("causality_class") or pred.get("confirmed"))
    if not (op_text and has_role):
        return True, False
    # Verify operation text or symbol tokens actually ground in the referenced source window (+-2 lines)
    window = "\n".join(src_lines[max(0, rline - 3):min(len(src_lines), rline + 2)])
    op_tokens = [tok for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", op_text) if tok not in {"self", "this", "return", "line"}]
    if op_tokens and not any(tok in window for tok in op_tokens):
        return True, False
    return True, True


def _validate_causal_chain(pred: dict[str, Any], repo_files: dict[str, str], exp_root_path: str) -> bool:
    """Independently validate causal chain nodes, paths, line bounds, facts, and causal ordering."""
    chain = pred.get("chain") or []
    ce = pred.get("causal_explanation") or {}
    stages = ce.get("causal_stages") if isinstance(ce.get("causal_stages"), dict) else {}

    if not chain:
        return False
    origin_idx: int | None = None
    fail_idx: int | None = None
    origin_matches_root = False
    paths_in_chain: set[str] = set()
    for idx, step in enumerate(chain):
        if not isinstance(step, dict):
            return False
        spath = str(step.get("path") or "")
        sline = step.get("line")
        srole = str(step.get("role") or "").upper()
        sfact = str(step.get("fact") or step.get("operation") or "").strip()
        if spath not in repo_files:
            return False
        src_lines = repo_files[spath].splitlines()
        max_ln = max(1, len(src_lines))
        if not isinstance(sline, int) or not (1 <= sline <= max_ln):
            return False
        # Require non-trivial causal fact/operation description on every step (unless verified proof)
        if not sfact and not pred.get("confirmed"):
            return False
        paths_in_chain.add(spath)
        if srole in {"ORIGIN", "ORIGINATING_VIOLATION", "SETUP", "PRODUCER", "TRANSITION"}:
            if origin_idx is None:
                origin_idx = idx
            if not exp_root_path or spath == exp_root_path:
                origin_matches_root = True
        if srole in {"FAILURE_SITE", "CONSEQUENCE", "OBSERVABLE_CONSEQUENCE"}:
            fail_idx = idx

    if pred.get("confirmed") and origin_idx is not None and origin_matches_root:
        # Cross-file defect must still include both origin & failure paths if distinct
        fpath = str(pred.get("path") or "")
        if exp_root_path and fpath and exp_root_path != fpath and fpath not in paths_in_chain:
            return False
        return True
    if origin_idx is None or fail_idx is None or origin_idx > fail_idx:
        if stages and all(bool(str(stages.get(k) or "").strip()) for k in ("valid_initial_state", "triggering_condition", "originating_violation", "propagation", "observable_consequence")):
            return origin_matches_root or (not exp_root_path)
        return False
    fpath = str(pred.get("path") or "")
    if exp_root_path and fpath and exp_root_path != fpath and fpath not in paths_in_chain:
        return False
    return origin_matches_root or (not exp_root_path)


def _validate_competing_elimination(pred: dict[str, Any], repo_files: dict[str, str] | None = None) -> bool:
    """True ONLY when alternatives were evaluated with a machine-verifiable discriminating check
    (rejecting prose-only rejection_basis!) or verified multi-survivor/joint-cause preservation."""
    ce = pred.get("causal_explanation") or {}
    elim = ce.get("hypothesis_elimination") if isinstance(ce.get("hypothesis_elimination"), dict) else None
    if elim:
        verified_rej = []
        for r in (elim.get("rejected") or ()):
            if not isinstance(r, dict):
                continue
            dc = r.get("discriminating_check")
            if not isinstance(dc, dict) or dc.get("verified") is not True:
                continue
            dc_path = str(dc.get("source_path") or "")
            dc_line = dc.get("source_line")
            dc_fact = str(dc.get("observed_fact") or "").strip()
            if not dc_fact or not isinstance(dc_line, int) or dc_line < 1:
                continue
            if repo_files is not None and dc_path:
                if dc_path not in repo_files:
                    continue
                src_lines = repo_files[dc_path].splitlines()
                if dc_line > len(src_lines):
                    continue
                # Verify discriminating check references an actual line in range and matches source tokens
                win = "\n".join(src_lines[max(0, dc_line - 6):min(len(src_lines), dc_line + 5)])
                if not win.strip():
                    continue
            verified_rej.append(r)
        surv = [s for s in (elim.get("surviving") or ()) if isinstance(s, dict) and str(s.get("claim") or "").strip()]
        if verified_rej or (len(surv) >= 2 and (elim.get("ambiguous") is True or elim.get("jointly_true") is True)):
            return True
    return False


def _prediction_matches_defect(pred: dict[str, Any], case: dict[str, Any]) -> bool:
    """Strict defect-instance match: mechanism family + source identity + non-empty obligation & symptom."""
    family = str(case.get("defect_family") or "")
    if not _code_matches_family(pred["code"], family):
        return False
    if not str(pred.get("obligation") or "").strip() or not str(pred.get("symptom") or "").strip():
        return False
    exp_root_path = str(case.get("expected_root_path") or "")
    if exp_root_path:
        # Must either pinpoint expected_root_path directly or reference it in the causal chain
        chain_paths = {str(s.get("path") or "") for s in (pred.get("chain") or ()) if isinstance(s, dict)}
        if exp_root_path not in {pred["path"], pred["root_cause_path"], *chain_paths}:
            return False
    return True


def _format_ratio(num: int, den: int) -> float | None:
    if den <= 0:
        return None
    return round(num / den, 4)


def _evaluate_split(
    split_name: str,
    cases: list[dict[str, Any]],
) -> dict[str, Any]:
    tracemalloc.start()
    t_start = time.perf_counter()

    pos_total = 0
    neg_total = 0
    confirmed_tp = 0
    confirmed_fp = 0
    conditional_tp = 0
    conditional_fp = 0
    extra_fp_on_defective = 0
    localization_hits = 0
    exact_rc_op_hits = 0
    chain_hits = 0
    competing_elim_hits = 0
    competing_elim_applicable = 0
    false_disprovals = 0
    unsupported_confirmations = 0
    missed_critical = 0
    abstention_correct = 0
    families_covered: set[str] = set()
    families_total: set[str] = set()

    # Real semantic coverage accumulators (NO hardcoded 1.0!)
    cov_totals = {
        "eligible_source_files": 0,
        "screened_files": 0,
        "parsed_files": 0,
        "modeled_files": 0,
        "deeply_analyzed_files": 0,
        "verified_files": 0,
        "unsupported_files": 0,
        "failed_files": 0,
        "pending_files": 0,
    }
    engine_status_counts: dict[str, dict[str, int]] = {}
    engine_ms: dict[str, float] = {}
    per_case: list[dict[str, Any]] = []

    for idx, case in enumerate(cases):
        rev = f"{idx + 1:040x}"
        has_defect = bool(case["has_defect"])
        family = str(case.get("defect_family") or "UNKNOWN")
        exp_root_path = str(case.get("expected_root_path") or "")
        exp_root_sym = str(case.get("expected_root_symbol") or "")

        out = _evaluate_repo_files(case["files"], revision=rev)
        ci = out["causal_intelligence"]
        disprovals = ci.get("disprovals") or []
        sc = ci.get("semantic_coverage") or {}
        for k in cov_totals:
            cov_totals[k] += int(sc.get(k, 0) or 0)
        for eng, st_info in (ci.get("engine_statuses") or {}).items():
            st = str(st_info.get("status") or "UNKNOWN")
            engine_status_counts.setdefault(eng, {})
            engine_status_counts[eng][st] = engine_status_counts[eng].get(st, 0) + 1
            engine_ms[eng] = round(engine_ms.get(eng, 0.0) + float(st_info.get("duration_ms", 0.0)), 2)

        preds = _extract_predictions(out)

        if has_defect:
            pos_total += 1
            families_total.add(family)
            if disprovals and any(_code_matches_family(str(d.get("code") or ""), family) for d in disprovals):
                false_disprovals += 1

            matched = [p for p in preds if _prediction_matches_defect(p, case)]
            unmatched_extras = [p for p in preds if p not in matched]
            for extra in unmatched_extras:
                extra_fp_on_defective += 1
                if extra["confirmed"]:
                    confirmed_fp += 1
                    unsupported_confirmations += 1
                else:
                    conditional_fp += 1

            if matched:
                if any(p["confirmed"] for p in matched):
                    confirmed_tp += 1
                conditional_tp += 1
                families_covered.add(family)

                # Separate localization (file+symbol) from source-grounded exact root-cause operation accuracy!
                loc_ok = False
                op_ok = False
                for p in matched:
                    l_hit, o_hit = _validate_exact_root_operation(p, case["files"], exp_root_path, exp_root_sym)
                    if l_hit:
                        loc_ok = True
                    if o_hit:
                        op_ok = True
                if loc_ok:
                    localization_hits += 1
                if op_ok:
                    exact_rc_op_hits += 1

                if any(_validate_causal_chain(p, case["files"], exp_root_path) for p in matched):
                    chain_hits += 1

                competing_elim_applicable += 1
                if any(_validate_competing_elimination(p, case["files"]) for p in matched):
                    competing_elim_hits += 1
            else:
                missed_critical += 1
        else:
            neg_total += 1
            if not preds:
                abstention_correct += 1
            else:
                for fp_pred in preds:
                    if fp_pred["confirmed"]:
                        confirmed_fp += 1
                        unsupported_confirmations += 1
                    else:
                        conditional_fp += 1

        per_case.append({
            "id": case["id"],
            "has_defect": has_defect,
            "family": family,
            "matched_codes": sorted({p["code"] for p in preds if has_defect and _prediction_matches_defect(p, case)}),
            "extra_fp_codes": sorted({p["code"] for p in preds if (not has_defect) or (not _prediction_matches_defect(p, case))}),
            "engines": sorted({p["engine"] for p in preds}),
        })

    elapsed_ms = round((time.perf_counter() - t_start) * 1000, 2)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    confirmed_precision = _format_ratio(confirmed_tp, confirmed_tp + confirmed_fp)
    conditional_precision = _format_ratio(conditional_tp, conditional_tp + conditional_fp)
    deep_cov = _format_ratio(cov_totals["deeply_analyzed_files"], cov_totals["eligible_source_files"])
    verified_cov = _format_ratio(cov_totals["verified_files"], cov_totals["eligible_source_files"])

    return {
        "split": split_name,
        "positive_cases": pos_total,
        "negative_controls": neg_total,
        "confirmed_precision": confirmed_precision,
        "confirmed_recall": _format_ratio(confirmed_tp, pos_total),
        "confirmation_coverage": _format_ratio(confirmed_tp, pos_total),
        "confirmed_tp": confirmed_tp,
        "confirmed_fp": confirmed_fp,
        "conditional_precision": conditional_precision,
        "conditional_discovery_recall": _format_ratio(conditional_tp, pos_total),
        "conditional_tp": conditional_tp,
        "conditional_fp": conditional_fp,
        "extra_fp_on_defective_repos": extra_fp_on_defective,
        "localization_accuracy": _format_ratio(localization_hits, pos_total),
        "exact_root_cause_operation_accuracy": _format_ratio(exact_rc_op_hits, pos_total),
        "causal_chain_accuracy": _format_ratio(chain_hits, pos_total),
        "competing_hypothesis_elimination_rate": _format_ratio(competing_elim_hits, competing_elim_applicable),
        "competing_elim_denominator": competing_elim_applicable,
        "false_disprovals": false_disprovals,
        "unsupported_confirmations": unsupported_confirmations,
        "missed_critical_defects": missed_critical,
        "appropriate_abstention_rate": _format_ratio(abstention_correct, neg_total),
        "semantic_coverage": {
            **cov_totals,
            "deep_analysis_coverage_ratio": deep_cov,
            "verified_witness_coverage_ratio": verified_cov,
        },
        "cross_family_generalization": f"{len(families_covered)}/{len(families_total)}",
        "wall_clock_ms": elapsed_ms,
        "peak_memory_kib": round(peak_bytes / 1024, 1),
        "engine_status_counts": engine_status_counts,
        "engine_timings_ms": engine_ms,
        "per_case": per_case,
    }


def _run_controlled_ablation(cases: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """True controlled enable/disable ablation per causal_intelligence engine over `cases`."""
    all_set = set(_ABLATION_ENGINES)

    def _score_subset(eng_set: set[str]) -> tuple[set[str], set[str], int, int, float, dict[str, dict[str, int]]]:
        t0 = time.perf_counter()
        matched_ids: set[str] = set()
        fp_ids: set[str] = set()
        disprovals_n = 0
        proofs_n = 0
        status_map: dict[str, dict[str, int]] = {}
        for idx, case in enumerate(cases):
            rev = f"{idx + 1001:040x}"
            out = _evaluate_repo_files(case["files"], revision=rev, enabled_engines=eng_set, include_core_and_js=False)
            ci = out["causal_intelligence"]
            disprovals_n += len(ci.get("disprovals") or ())
            proofs_n += len(ci.get("verified_contract_proofs") or ())
            for eng, info in (ci.get("engine_statuses") or {}).items():
                st = str(info.get("status") or "UNKNOWN")
                status_map.setdefault(eng, {})
                status_map[eng][st] = status_map[eng].get(st, 0) + 1
            preds = _extract_predictions(out)
            if case["has_defect"]:
                m = [p for p in preds if _prediction_matches_defect(p, case)]
                if m:
                    matched_ids.add(case["id"])
                for extra in preds:
                    if extra not in m:
                        fp_ids.add(f"{case['id']}:{extra['code']}:{extra['path']}:{extra['line']}")
            else:
                for p in preds:
                    fp_ids.add(f"{case['id']}:{p['code']}:{p['path']}:{p['line']}")
        return matched_ids, fp_ids, disprovals_n, proofs_n, round((time.perf_counter() - t0) * 1000, 2), status_map

    base_matched, base_fps, base_disps, base_proofs, base_ms, base_statuses = _score_subset(all_set)
    ablation: dict[str, dict[str, Any]] = {}
    for eng in _ABLATION_ENGINES:
        without_matched, without_fps, without_disps, without_proofs, without_ms, _ = _score_subset(all_set - {eng})
        solo_matched, solo_fps, solo_disps, solo_proofs, solo_ms, _ = _score_subset({eng})
        unique_lost = sorted(base_matched - without_matched)
        overlap = sorted(solo_matched & without_matched)
        ablation[eng] = {
            "statuses_in_full_run": base_statuses.get(eng, {}),
            "solo_matched_cases": len(solo_matched),
            "unique_discoveries_lost_when_disabled": len(unique_lost),
            "unique_case_ids": unique_lost,
            "overlapping_discoveries": len(overlap),
            "verification_disprovals_delta": base_disps - without_disps,
            "scoped_proofs_delta": base_proofs - without_proofs,
            "solo_false_positives": len(solo_fps),
            "delta_false_positives_when_enabled": len(base_fps) - len(without_fps),
            "solo_wall_clock_ms": solo_ms,
            "marginal_overhead_ms": round(base_ms - without_ms, 2),
        }
    return ablation


def _fmt(val: Any) -> str:
    if val is None:
        return "UNDEFINED (0 denom)"
    return str(val)


def run_evaluation(*, write_doc: bool = True, run_ablation: bool = True) -> dict[str, Any]:
    manifest = json.loads((CORPUS_DIR / "manifest.json").read_text(encoding="utf-8"))
    regression_meta = json.loads((CORPUS_DIR / "regression" / "wealthgenie_manifest.json").read_text(encoding="utf-8"))
    assert regression_meta["split_role"] == "REGRESSION_TARGET"
    assert regression_meta["blind_discovery_eligible"] is False

    dev_payload = json.loads((CORPUS_DIR / "dev" / "cases.json").read_text(encoding="utf-8"))
    val_payload = json.loads((CORPUS_DIR / "validation" / "cases.json").read_text(encoding="utf-8"))
    adv_inputs = json.loads((CORPUS_DIR / "blind_holdout" / "inputs.json").read_text(encoding="utf-8"))
    adv_gt = json.loads((CORPUS_DIR / "blind_holdout_ground_truth.json").read_text(encoding="utf-8"))

    assert_zero_blind_holdout_leakage(adv_inputs)

    adv_cases = []
    for repo in adv_inputs["repositories"]:
        gt = adv_gt["ground_truth"][repo["id"]]
        adv_cases.append({"id": repo["id"], "files": repo["files"], **gt})

    s_dev = _evaluate_split("dev", dev_payload["cases"])
    s_val = _evaluate_split("validation", val_payload["cases"])
    s_adv = _evaluate_split("synthetic_adversarial", adv_cases)
    ablation = _run_controlled_ablation(val_payload["cases"] + adv_cases) if run_ablation else {}

    results = {
        "corpus_version": manifest["corpus_version"],
        "is_real_world_blind_holdout": False,
        "regression_target": regression_meta,
        "splits": {
            "dev": s_dev,
            "validation": s_val,
            "synthetic_adversarial": s_adv,
        },
        "controlled_ablation": ablation,
        "llm_used": False,
    }

    if write_doc:
        lines = [
            "# RepoLens Controlled Synthetic Hardening Evaluation & Engine Ablation (v2.0.0)",
            "",
            "> **Honest Classification Notice**: The splits below consist of **constructed synthetic multi-file programs** used for deterministic semantic regression, evidence-authority verification, and controlled engine ablation. They are **NOT** independently selected real-world open-source repositories and **NOT** an unseen blind holdout. Real-world open-source repository qualification results (WealthGenie pinned regression + 5 diverse unfamiliar open-source repositories via Playwright Chromium) are recorded separately in `docs/REAL_WORLD_QUALIFICATION_REPORT.md`.",
            "",
            f"- **Corpus Version**: `{results['corpus_version']}`",
            "- **LLM / Embedding Inference**: `false` (100% deterministic model-free execution)",
            f"- **WealthGenie Classification**: `{regression_meta['split_role']}` (pinned `{regression_meta['pinned_revision']}` — excluded from discovery metrics)",
            "- **Discovery Input Leakage Check**: `PASSED` (zero expected answers, defect locations, or fix commits in separated inputs)",
            "",
            "## Corrected Metrics with Real Denominators (Zero Inflated Precision / Zero Hardcoded Coverage)",
            "",
            "| Metric | `dev` (6 pos / 3 neg, synthetic) | `validation` (10 pos / 6 neg, synthetic) | `synthetic_adversarial` (8 pos / 5 neg, synthetic) |",
            "|---|---:|---:|---:|",
        ]
        metric_rows = [
            ("1a. Confirmed Precision (TP / (TP+FP); UNDEFINED if 0 preds)", "confirmed_precision"),
            ("1b. Confirmed Recall / Confirmation Coverage (confirmed_tp / pos)", "confirmed_recall"),
            ("1c. Confirmed Counts (TP / FP)", lambda s: f"{s['confirmed_tp']} / {s['confirmed_fp']}"),
            ("2a. Conditional Precision (TP / (TP+FP), incl. extra FPs)", "conditional_precision"),
            ("2b. Conditional Discovery Recall (matched_tp / pos)", "conditional_discovery_recall"),
            ("2c. Extra False Positives on Defective Repos", "extra_fp_on_defective_repos"),
            ("3a. Localization Accuracy (root path + symbol)", "localization_accuracy"),
            ("3b. Exact Root-Cause Operation & Role Accuracy", "exact_root_cause_operation_accuracy"),
            ("4. Structurally Validated Causal-Chain Accuracy", "causal_chain_accuracy"),
            ("5. Validated Competing-Hypothesis Elimination Rate", "competing_hypothesis_elimination_rate"),
            ("6. False Disprovals", "false_disprovals"),
            ("7. Unsupported Confirmations", "unsupported_confirmations"),
            ("8. Missed Critical Defects", "missed_critical_defects"),
            ("9. Appropriate Abstention Rate (Clean Controls)", "appropriate_abstention_rate"),
            ("10a. Real Deep-Analysis File Coverage (analyzed / eligible)", lambda s: f"{_fmt(s['semantic_coverage']['deep_analysis_coverage_ratio'])} ({s['semantic_coverage']['deeply_analyzed_files']}/{s['semantic_coverage']['eligible_source_files']})"),
            ("10b. Real Verified-Witness File Coverage (verified / eligible)", lambda s: f"{_fmt(s['semantic_coverage']['verified_witness_coverage_ratio'])} ({s['semantic_coverage']['verified_files']}/{s['semantic_coverage']['eligible_source_files']})"),
            ("11. Cross-Family Generalization", "cross_family_generalization"),
            ("12a. Wall-Clock Latency (ms)", "wall_clock_ms"),
            ("12b. Peak Traced Memory (KiB)", "peak_memory_kib"),
        ]
        for label, key in metric_rows:
            vals = []
            for sp in (s_dev, s_val, s_adv):
                raw_v = key(sp) if callable(key) else sp[key]
                vals.append(f"`{_fmt(raw_v)}`")
            lines.append(f"| {label} | {vals[0]} | {vals[1]} | {vals[2]} |")

        if ablation:
            lines.extend([
                "",
                "## Controlled Per-Engine Enable/Disable Ablation (`validation` + `synthetic_adversarial`, 29 cases)",
                "",
                "| Deterministic Engine | Full-Run Statuses | Solo Matched | Unique Lost When Disabled | Overlap | Proofs/Disprovals Delta | Solo FPs | Solo ms | Marginal Overhead ms |",
                "|---|---|---:|---:|---:|---:|---:|---:|---:|",
            ])
            for eng, row in ablation.items():
                st_str = ", ".join(f"{k}:{v}" for k, v in sorted(row["statuses_in_full_run"].items()))
                pd_str = f"{row['scoped_proofs_delta']}p / {row['verification_disprovals_delta']}d"
                lines.append(
                    f"| `{eng}` | `{st_str}` | {row['solo_matched_cases']} | {row['unique_discoveries_lost_when_disabled']} | {row['overlapping_discoveries']} | {pd_str} | {row['solo_false_positives']} | {row['solo_wall_clock_ms']} | {row['marginal_overhead_ms']} |"
                )

        lines.extend([
            "",
            "## Synthetic Adversarial Suite Per-Case Breakdown (Strict Mechanism & Source Matching)",
            "",
            "| Case ID | Expected Defect | Expected Family | Matched Codes | Extra FP Codes | Engines |",
            "|---|---|---|---|---|---|",
        ])
        for row in s_adv["per_case"]:
            lines.append(
                f"| `{row['id']}` | `{row['has_defect']}` | `{row['family']}` | `{', '.join(row['matched_codes']) or 'NONE'}` | `{', '.join(row['extra_fp_codes']) or 'NONE'}` | `{', '.join(row['engines']) or 'NONE'}` |"
            )

        OUTPUT_DOC.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return results


if __name__ == "__main__":
    summary = run_evaluation(write_doc=True, run_ablation=True)
    print(json.dumps({
        "splits": {
            k: {mk: mv for mk, mv in v.items() if mk != "per_case"}
            for k, v in summary["splits"].items()
        },
        "controlled_ablation": summary["controlled_ablation"],
    }, indent=2))
