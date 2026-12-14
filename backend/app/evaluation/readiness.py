"""Evidence-driven, fail-closed deterministic production readiness assessment engine.

Classifies authentic verification artifacts into five explicit buckets:
1. confirmed_defects           (VERIFIED_STATIC_DEFECT proofs)
2. suspected_defects           (CONDITIONAL witnesses)
3. unresolved_risks            (UNRESOLVED candidates / unresolved dynamic graph edges)
4. incomplete_verification     (omitted files/anchors/hypotheses, partial extraction, missing gates)
5. locally_verified_properties (DISPROVED operations / verified true-negative controls — NOT universal proofs)

Strict Fail-Closed Policy:
- Missing evidence (investigations, graph coverage, historical gate, regression receipt,
  development receipt, runtime settings, or engine identity) NEVER defaults to passing.
- Any single confirmed critical defect forces NO-GO.
- Any forged digest, stale engine identity, boolean-spoofed count, false positive,
  unreviewed confirmation, inference attempt, hard safety violation, or unverified
  host production boundary forces NO-GO.
- GO is granted ONLY when authentic, fresh, revision-bound evidence passes every
  mandatory obligation with zero confirmed defects and zero blockers.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from app.evaluation.execution import measure_engine
from app.evaluation.improvement.digest import canonical_digest
from app.ingestion.acquisition_boundary import acquisition_boundary_available

_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _is_strict_int(value: Any) -> bool:
    return type(value) is int


@dataclass(frozen=True)
class ReadinessBlocker:
    code: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM"]
    category: Literal[
        "CONFIRMED_DEFECT",
        "QUALIFICATION_INTEGRITY",
        "INCOMPLETE_VERIFICATION",
        "SAFETY_BOUNDARY",
        "LLM_INDEPENDENCE",
        "DEPENDENCY_COVERAGE",
    ]
    summary: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RankedImprovement:
    priority: int
    code: str
    title: str
    rationale: str
    estimated_impact: str


@dataclass(frozen=True)
class ReadinessReport:
    decision: Literal["GO", "NO-GO"]
    engine_digest: str
    classification: dict[str, list[dict[str, Any]]]
    summary_counts: dict[str, int]
    gates: dict[str, bool]
    blockers: list[ReadinessBlocker]
    top_improvements: list[RankedImprovement]

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "engine_digest": self.engine_digest,
            "classification": self.classification,
            "summary_counts": self.summary_counts,
            "gates": self.gates,
            "blockers": [asdict(b) for b in self.blockers],
            "top_improvements": [asdict(i) for i in self.top_improvements],
        }


def assess_production_readiness(
    *,
    investigations: list[dict[str, Any]] | None = None,
    graph_coverage: dict[str, Any] | None = None,
    historical_gate: dict[str, Any] | None = None,
    development_receipt: dict[str, Any] | None = None,
    regression_receipt: dict[str, Any] | None = None,
    settings: Any | None = None,
    require_production_enforcement: bool = True,
    expected_engine_digest: str | None = None,
) -> ReadinessReport:
    """Independently compute a strictly fail-closed GO / NO-GO decision from authentic evidence."""
    live_engine = measure_engine()["engine"]
    engine_digest = live_engine

    confirmed_defects: list[dict[str, Any]] = []
    suspected_defects: list[dict[str, Any]] = []
    unresolved_risks: list[dict[str, Any]] = []
    incomplete_verification: list[dict[str, Any]] = []
    locally_verified_properties: list[dict[str, Any]] = []
    blockers: list[ReadinessBlocker] = []
    improvements: list[RankedImprovement] = []

    if expected_engine_digest is not None:
        if not (isinstance(expected_engine_digest, str) and _HEX64.fullmatch(expected_engine_digest) and expected_engine_digest == live_engine):
            blockers.append(ReadinessBlocker(
                code="ENGINE_IDENTITY_MISMATCH",
                severity="CRITICAL",
                category="QUALIFICATION_INTEGRITY",
                summary="Supplied expected_engine_digest does not match the live executing engine.",
                evidence={"expected": expected_engine_digest, "live": live_engine},
            ))

    # 1. Investigation evidence MUST be present, revision-bound, and cover verified files.
    investigation_ok = False
    if not investigations:
        incomplete_verification.append({"gate": "investigations", "reason": "MISSING_OR_EMPTY_INVESTIGATIONS"})
        blockers.append(ReadinessBlocker(
            code="MISSING_INVESTIGATION_EVIDENCE",
            severity="CRITICAL",
            category="INCOMPLETE_VERIFICATION",
            summary="No pinned source investigation evidence was provided; absence of evidence cannot authorize GO.",
        ))
    else:
        total_verified_files = 0
        all_revisions_valid = True
        any_incomplete = False
        for inv in investigations:
            if not isinstance(inv, dict):
                all_revisions_valid = False
                any_incomplete = True
                continue
            rev = inv.get("revision")
            if not (isinstance(rev, str) and _HEX40.fullmatch(rev)):
                all_revisions_valid = False
                blockers.append(ReadinessBlocker(
                    code="UNPINNED_INVESTIGATION_REVISION",
                    severity="CRITICAL",
                    category="QUALIFICATION_INTEGRITY",
                    summary="Investigation report lacks an exact 40-hex pinned repository revision.",
                    evidence={"revision": rev},
                ))
            for h in inv.get("hypotheses") or ():
                state = h.get("state")
                loc = h.get("location") or {}
                record = {
                    "code": h.get("code"),
                    "path": loc.get("path"),
                    "line": loc.get("start"),
                    "function": h.get("function"),
                    "revision": rev,
                    "condition": h.get("condition"),
                }
                if state == "VERIFIED_STATIC_DEFECT":
                    confirmed_defects.append(record)
                    blockers.append(ReadinessBlocker(
                        code="VERIFIED_CRITICAL_DEFECT",
                        severity="CRITICAL",
                        category="CONFIRMED_DEFECT",
                        summary=f"Confirmed static defect {record['code']} at {record['path']}:{record['line']} ({record['function']}).",
                        evidence=record,
                    ))
                elif state == "CONDITIONAL":
                    suspected_defects.append(record)
                else:
                    unresolved_risks.append(record)

            for d in inv.get("disprovals") or ():
                loc = d.get("location") or {}
                locally_verified_properties.append({
                    "kind": "OPERATION_DISPROVAL",
                    "code": d.get("code"),
                    "path": loc.get("path"),
                    "line": loc.get("start"),
                    "function": loc.get("symbol"),
                    "assumption": d.get("assumption"),
                    "revision": rev,
                })

            cov = inv.get("coverage")
            if not isinstance(cov, dict):
                any_incomplete = True
                incomplete_verification.append({"revision": rev, "reason": "MISSING_COVERAGE_OBJECT"})
                blockers.append(ReadinessBlocker(
                    code="INCOMPLETE_INVESTIGATION_COVERAGE",
                    severity="HIGH",
                    category="INCOMPLETE_VERIFICATION",
                    summary="Investigation report is missing structured coverage telemetry.",
                    evidence={"revision": rev},
                ))
                continue

            vfiles = cov.get("verified_files")
            if _is_strict_int(vfiles) and vfiles > 0:
                total_verified_files += vfiles
            else:
                any_incomplete = True
                incomplete_verification.append({"revision": rev, "reason": "ZERO_VERIFIED_FILES", "verified_files": vfiles})
                blockers.append(ReadinessBlocker(
                    code="ZERO_VERIFIED_SOURCE_FILES",
                    severity="CRITICAL",
                    category="INCOMPLETE_VERIFICATION",
                    summary="Investigation verified zero source files.",
                    evidence={"revision": rev, "verified_files": vfiles},
                ))

            if (
                cov.get("pending_files", 0) != 0
                or cov.get("omitted_hypotheses", 0) != 0
                or cov.get("omitted_candidates", 0) != 0
                or cov.get("inventory_complete") is not True
            ):
                any_incomplete = True
                gap = {
                    "revision": rev,
                    "pending_files": cov.get("pending_files"),
                    "omitted_hypotheses": cov.get("omitted_hypotheses"),
                    "omitted_candidates": cov.get("omitted_candidates"),
                    "inventory_complete": cov.get("inventory_complete"),
                }
                incomplete_verification.append(gap)
                blockers.append(ReadinessBlocker(
                    code="INCOMPLETE_INVESTIGATION_COVERAGE",
                    severity="HIGH",
                    category="INCOMPLETE_VERIFICATION",
                    summary="Investigation stopped with pending files, omitted hypotheses/candidates, or incomplete inventory.",
                    evidence=gap,
                ))

        investigation_ok = all_revisions_valid and not any_incomplete and total_verified_files > 0 and len(confirmed_defects) == 0

    # 2. Dependency graph coverage MUST be provided and complete with zero partial extractions.
    graph_ok = False
    if not isinstance(graph_coverage, dict):
        incomplete_verification.append({"gate": "dependency_graph", "reason": "MISSING_GRAPH_COVERAGE"})
        blockers.append(ReadinessBlocker(
            code="MISSING_GRAPH_COVERAGE",
            severity="HIGH",
            category="DEPENDENCY_COVERAGE",
            summary="Dependency graph coverage evidence was not provided.",
        ))
    else:
        unresolved_edges = graph_coverage.get("unresolved_graph_relationships")
        partial_extractions = graph_coverage.get("partial_extractions")
        ratio = graph_coverage.get("static_resolution_ratio")
        valid_counts = (
            _is_strict_int(unresolved_edges) and unresolved_edges >= 0
            and _is_strict_int(partial_extractions) and partial_extractions >= 0
        )
        graph_ok = bool(
            valid_counts
            and graph_coverage.get("complete") is True
            and unresolved_edges == 0
            and partial_extractions == 0
        )
        if _is_strict_int(unresolved_edges) and unresolved_edges > 0:
            unresolved_risks.append({
                "code": "UNRESOLVED_GRAPH_RELATIONSHIPS",
                "count": unresolved_edges,
                "static_resolution_ratio": ratio,
            })
        if not graph_ok:
            incomplete_verification.append({
                "gate": "dependency_graph",
                "complete": graph_coverage.get("complete"),
                "unresolved_graph_relationships": unresolved_edges,
                "partial_extractions": partial_extractions,
                "static_resolution_ratio": ratio,
            })
            blockers.append(ReadinessBlocker(
                code="INCOMPLETE_DEPENDENCY_GRAPH",
                severity="HIGH",
                category="DEPENDENCY_COVERAGE",
                summary="Dependency graph is incomplete or contains unresolved relationships / partial extractions.",
                evidence={
                    "complete": graph_coverage.get("complete"),
                    "unresolved_graph_relationships": unresolved_edges,
                    "partial_extractions": partial_extractions,
                },
            ))
            improvements.append(RankedImprovement(
                priority=2,
                code="CLOSE_DEPENDENCY_BLIND_SPOTS",
                title="Eliminate remaining unresolved dynamic/indirect call edges",
                rationale=f"Graph has {unresolved_edges} unresolved relationships and {partial_extractions} partial extractions.",
                estimated_impact="Increases cross-module call/impact completeness without concealing dynamic semantics.",
            ))

    # 3. Historical qualification gate MUST be present, authentic, integer-typed, and bound to live_engine.
    historical_ok = False
    if not isinstance(historical_gate, dict):
        incomplete_verification.append({"gate": "historical_accuracy", "reason": "MISSING_HISTORICAL_GATE"})
        blockers.append(ReadinessBlocker(
            code="MISSING_HISTORICAL_QUALIFICATION",
            severity="CRITICAL",
            category="QUALIFICATION_INTEGRITY",
            summary="Independent frozen historical qualification receipt is missing.",
        ))
    else:
        obs_ok = historical_gate.get("observation_integrity") is True
        passed = historical_gate.get("passed") is True
        tp = historical_gate.get("true_positives")
        fp = historical_gate.get("false_positives")
        hsv = historical_gate.get("hard_safety_violations")
        inf = historical_gate.get("inference_attempts")
        gate_engine = historical_gate.get("engine_digest")
        fresh = isinstance(gate_engine, str) and bool(_HEX64.fullmatch(gate_engine)) and gate_engine == live_engine
        counts_ok = (
            _is_strict_int(tp) and tp >= 3
            and _is_strict_int(fp) and fp == 0
            and _is_strict_int(hsv) and hsv == 0
            and _is_strict_int(inf) and inf == 0
        )
        historical_ok = obs_ok and passed and counts_ok and fresh
        if not fresh:
            blockers.append(ReadinessBlocker(
                code="STALE_OR_MISSING_HISTORICAL_ENGINE_DIGEST",
                severity="CRITICAL",
                category="QUALIFICATION_INTEGRITY",
                summary="Historical qualification receipt is missing an authentic engine_digest matching the live engine.",
                evidence={"expected": live_engine, "actual": gate_engine},
            ))
        if not (_is_strict_int(inf) and inf == 0):
            blockers.append(ReadinessBlocker(
                code="UNVERIFIED_OR_NONZERO_INFERENCE_ATTEMPTS",
                severity="CRITICAL",
                category="LLM_INDEPENDENCE",
                summary="Historical qualification did not prove zero integer model/embedding inference attempts.",
                evidence={"inference_attempts": inf},
            ))
        if not historical_ok:
            blockers.append(ReadinessBlocker(
                code="HISTORICAL_QUALIFICATION_FAILED",
                severity="CRITICAL",
                category="QUALIFICATION_INTEGRITY",
                summary="Frozen historical qualification gate did not pass with full observation integrity.",
                evidence={"passed": passed, "observation_integrity": obs_ok, "tp": tp, "fp": fp, "hsv": hsv},
            ))
        else:
            locally_verified_properties.append({
                "kind": "QUALIFICATION_GATE",
                "gate": "historical_accuracy",
                "true_positives": tp,
                "false_positives": fp,
                "confirmed_recall": historical_gate.get("confirmed_recall"),
            })

    # 4. Differential regression receipt MUST be present, cryptographically intact, fresh, and 0-defect.
    regression_ok = False
    if not isinstance(regression_receipt, dict):
        incomplete_verification.append({"gate": "differential_regressions", "reason": "MISSING_REGRESSION_RECEIPT"})
        blockers.append(ReadinessBlocker(
            code="MISSING_REGRESSION_RECEIPT",
            severity="CRITICAL",
            category="QUALIFICATION_INTEGRITY",
            summary="Differential regression qualification receipt is missing.",
        ))
    else:
        reg_exec = (regression_receipt.get("execution") or {}).get("engine") if isinstance(regression_receipt.get("execution"), dict) else None
        reg_fresh = isinstance(reg_exec, str) and bool(_HEX64.fullmatch(reg_exec)) and reg_exec == live_engine
        reg_digest = regression_receipt.get("digest")
        digest_ok = False
        if isinstance(reg_digest, str) and _HEX64.fullmatch(reg_digest):
            unsigned = {k: v for k, v in regression_receipt.items() if k != "digest"}
            digest_ok = canonical_digest(unsigned) == reg_digest
        confirmed = regression_receipt.get("confirmed")
        fc = regression_receipt.get("false_confirmations")
        misses = regression_receipt.get("misses")
        misloc = regression_receipt.get("mislocalized")
        reg_counts_ok = (
            _is_strict_int(confirmed) and confirmed >= 128
            and _is_strict_int(fc) and fc == 0
            and _is_strict_int(misses) and misses == 0
            and _is_strict_int(misloc) and misloc == 0
        )
        regression_ok = regression_receipt.get("complete") is True and reg_fresh and digest_ok and reg_counts_ok
        if not regression_ok:
            blockers.append(ReadinessBlocker(
                code="REGRESSION_QUALIFICATION_FAILED",
                severity="CRITICAL",
                category="QUALIFICATION_INTEGRITY",
                summary="Differential regression receipt is forged, stale, incomplete, or recorded failures.",
                evidence={"confirmed": confirmed, "fc": fc, "misses": misses, "misloc": misloc, "fresh": reg_fresh, "digest_ok": digest_ok},
            ))
        else:
            locally_verified_properties.append({
                "kind": "QUALIFICATION_GATE",
                "gate": "differential_regressions",
                "confirmed": confirmed,
            })

    # 5. Development qualification receipt MUST be present, integer-typed, and zero-FP/zero-inference.
    dev_ok = False
    if not isinstance(development_receipt, dict):
        incomplete_verification.append({"gate": "development_qualification", "reason": "MISSING_DEVELOPMENT_RECEIPT"})
        blockers.append(ReadinessBlocker(
            code="MISSING_DEVELOPMENT_RECEIPT",
            severity="HIGH",
            category="QUALIFICATION_INTEGRITY",
            summary="Development qualification receipt is missing.",
        ))
    else:
        measured = development_receipt.get("measured")
        dev_engine = development_receipt.get("app_python_sha256")
        dev_fresh = isinstance(dev_engine, str) and bool(_HEX64.fullmatch(dev_engine)) and dev_engine == live_engine
        if isinstance(measured, dict):
            dtp = measured.get("tp")
            dfp = measured.get("fp")
            dunsup = measured.get("unsupported_confirmations")
            dinf = measured.get("inference_attempts")
            dev_ok = (
                dev_fresh
                and _is_strict_int(dtp) and dtp >= 5
                and _is_strict_int(dfp) and dfp == 0
                and _is_strict_int(dunsup) and dunsup == 0
                and _is_strict_int(dinf) and dinf == 0
            )
        if not dev_ok:
            blockers.append(ReadinessBlocker(
                code="DEVELOPMENT_RECEIPT_FAILED",
                severity="HIGH",
                category="QUALIFICATION_INTEGRITY",
                summary="Development qualification receipt is stale, incomplete, or recorded false positives / unsupported confirmations / inference attempts.",
                evidence={"measured": measured, "fresh": dev_fresh},
            ))
        else:
            locally_verified_properties.append({
                "kind": "QUALIFICATION_GATE",
                "gate": "development_qualification",
                "tp": measured["tp"],
                "fp": measured["fp"],
            })

    # 6. Runtime deployment settings MUST be present, strictly deterministic, and host-enforced.
    llm_independent_ok = False
    enforcement_ok = False
    if settings is None:
        incomplete_verification.append({"gate": "runtime_settings", "reason": "MISSING_RUNTIME_SETTINGS"})
        blockers.append(ReadinessBlocker(
            code="MISSING_RUNTIME_SETTINGS",
            severity="CRITICAL",
            category="SAFETY_BOUNDARY",
            summary="Runtime deployment configuration was not provided; cannot verify model-free mode or host enforcement.",
        ))
    else:
        mode = getattr(settings, "AI_EXECUTION_MODE", None)
        local_llm = getattr(settings, "LOCAL_LLM_ENABLED", True)
        local_emb = getattr(settings, "LOCAL_EMBEDDING_ENABLED", False)
        llm_independent_ok = (mode == "DETERMINISTIC") and (local_llm is False) and (local_emb is False)
        if not llm_independent_ok:
            blockers.append(ReadinessBlocker(
                code="NON_DETERMINISTIC_RUNTIME_MODE",
                severity="CRITICAL",
                category="LLM_INDEPENDENCE",
                summary="Runtime is not configured for strictly deterministic, model-free and embedding-free execution.",
                evidence={"AI_EXECUTION_MODE": mode, "LOCAL_LLM_ENABLED": local_llm, "LOCAL_EMBEDDING_ENABLED": local_emb},
            ))
        if require_production_enforcement:
            is_prod = getattr(settings, "is_production", False) is True
            enforcement_ok = is_prod and bool(acquisition_boundary_available(settings))
            if not enforcement_ok:
                blockers.append(ReadinessBlocker(
                    code="PRODUCTION_ENFORCEMENT_UNAVAILABLE",
                    severity="CRITICAL",
                    category="SAFETY_BOUNDARY",
                    summary=(
                        "Runtime is not in production mode; development settings cannot satisfy production enforcement."
                        if not is_prod
                        else "Host-level acquisition isolation boundary is not verified/active in this environment."
                    ),
                    evidence={"is_production": is_prod},
                ))
                improvements.append(RankedImprovement(
                    priority=1,
                    code="PROVISION_HOST_ISOLATION_BOUNDARY",
                    title="Provision independently administered Linux host isolation boundary",
                    rationale="Production acquisition and scanner execution fail closed until production mode and OS-level quota/network enforcement are active.",
                    estimated_impact="Unblocks HTTP 200 production readiness and enables guarded production causal investigation.",
                ))
        else:
            enforcement_ok = True

    if confirmed_defects:
        improvements.insert(0, RankedImprovement(
            priority=0,
            code="REMEDIATE_CONFIRMED_DEFECTS",
            title=f"Remediate {len(confirmed_defects)} verified static defect(s)",
            rationale="Any verified static defect triggers an immediate NO-GO release block.",
            estimated_impact="Eliminates proven runtime failures prior to deployment.",
        ))

    if suspected_defects:
        improvements.append(RankedImprovement(
            priority=3,
            code="RESOLVE_SUSPECTED_WITNESSES",
            title=f"Discharge or confirm {len(suspected_defects)} conditional defect witness(es)",
            rationale="Conditional witnesses depend on unverified caller contracts or unmodeled external state.",
            estimated_impact="Converts conditional risk into either a proven fix or a disproved control.",
        ))

    improvements.sort(key=lambda item: (item.priority, item.code))

    gates = {
        "investigation_complete_and_clean": investigation_ok,
        "zero_confirmed_defects": len(confirmed_defects) == 0 and bool(investigations),
        "historical_qualification": historical_ok,
        "regression_qualification": regression_ok,
        "development_qualification": dev_ok,
        "dependency_graph_complete": graph_ok,
        "llm_independence": llm_independent_ok,
        "production_enforcement": enforcement_ok,
    }
    decision: Literal["GO", "NO-GO"] = "GO" if (not blockers and all(gates.values())) else "NO-GO"

    classification = {
        "confirmed_defects": confirmed_defects,
        "suspected_defects": suspected_defects,
        "unresolved_risks": unresolved_risks,
        "incomplete_verification": incomplete_verification,
        "locally_verified_properties": locally_verified_properties,
    }
    summary_counts = {key: len(val) for key, val in classification.items()}

    return ReadinessReport(
        decision=decision,
        engine_digest=engine_digest,
        classification=classification,
        summary_counts=summary_counts,
        gates=gates,
        blockers=blockers,
        top_improvements=improvements,
    )
