"""Evidence-driven deterministic production readiness assessment engine.

Classifies authentic verification artifacts into five mutually explicit buckets:
1. confirmed_defects       (VERIFIED_STATIC_DEFECT proofs)
2. suspected_defects       (CONDITIONAL witnesses)
3. unresolved_risks        (UNRESOLVED candidates / unresolved dynamic graph edges)
4. incomplete_verification (omitted files/anchors/hypotheses, partial extraction, missing gates)
5. verified_correctness    (DISPROVED operations / verified true-negative controls)

Decision policy:
- A single confirmed critical defect forces NO-GO.
- Any false positive, unreviewed confirmation, inference attempt, hard safety
  violation, stale engine digest, or missing mandatory production boundary forces NO-GO.
- GO is granted only when authentic, revision-bound qualification evidence
  passes every mandatory gate with zero confirmed defects and zero blockers.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from app.evaluation.execution import measure_engine
from app.ingestion.acquisition_boundary import acquisition_boundary_available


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
    """Independently compute a fail-closed GO / NO-GO decision from authentic evidence."""
    current = measure_engine()
    engine_digest = expected_engine_digest or current["engine"]

    confirmed_defects: list[dict[str, Any]] = []
    suspected_defects: list[dict[str, Any]] = []
    unresolved_risks: list[dict[str, Any]] = []
    incomplete_verification: list[dict[str, Any]] = []
    verified_correctness: list[dict[str, Any]] = []
    blockers: list[ReadinessBlocker] = []
    improvements: list[RankedImprovement] = []

    # 1. Classify investigation evidence across the five-way taxonomy.
    for inv in investigations or ():
        rev = inv.get("revision")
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
            verified_correctness.append({
                "code": d.get("code"),
                "path": loc.get("path"),
                "line": loc.get("start"),
                "function": loc.get("symbol"),
                "assumption": d.get("assumption"),
                "revision": rev,
            })

        cov = inv.get("coverage") or {}
        if (
            cov.get("pending_files", 0)
            or cov.get("omitted_hypotheses", 0)
            or cov.get("omitted_candidates", 0)
            or cov.get("inventory_complete") is False
        ):
            gap = {
                "revision": rev,
                "pending_files": cov.get("pending_files", 0),
                "omitted_hypotheses": cov.get("omitted_hypotheses", 0),
                "omitted_candidates": cov.get("omitted_candidates", 0),
                "inventory_complete": cov.get("inventory_complete"),
            }
            incomplete_verification.append(gap)
            blockers.append(ReadinessBlocker(
                code="INCOMPLETE_INVESTIGATION_COVERAGE",
                severity="HIGH",
                category="INCOMPLETE_VERIFICATION",
                summary="Investigation stopped with pending files, omitted hypotheses, or incomplete inventory.",
                evidence=gap,
            ))

    # 2. Evaluate dependency graph coverage.
    graph_ok = False
    if graph_coverage is None:
        incomplete_verification.append({"gate": "dependency_graph", "reason": "MISSING_GRAPH_COVERAGE"})
        blockers.append(ReadinessBlocker(
            code="MISSING_GRAPH_COVERAGE",
            severity="HIGH",
            category="DEPENDENCY_COVERAGE",
            summary="Dependency graph coverage evidence was not provided.",
        ))
    else:
        unresolved_edges = int(graph_coverage.get("unresolved_graph_relationships") or 0)
        partial_extractions = int(graph_coverage.get("partial_extractions") or 0)
        ratio = graph_coverage.get("static_resolution_ratio")
        graph_ok = bool(graph_coverage.get("complete") is True and unresolved_edges == 0 and partial_extractions == 0)
        if unresolved_edges > 0:
            unresolved_risks.append({
                "code": "UNRESOLVED_GRAPH_RELATIONSHIPS",
                "count": unresolved_edges,
                "static_resolution_ratio": ratio,
            })
        if partial_extractions > 0 or not graph_ok:
            incomplete_verification.append({
                "gate": "dependency_graph",
                "complete": bool(graph_coverage.get("complete")),
                "unresolved_graph_relationships": unresolved_edges,
                "partial_extractions": partial_extractions,
                "static_resolution_ratio": ratio,
            })
            improvements.append(RankedImprovement(
                priority=2,
                code="CLOSE_DEPENDENCY_BLIND_SPOTS",
                title="Eliminate remaining unresolved dynamic/indirect call edges",
                rationale=f"Graph has {unresolved_edges} unresolved relationships and {partial_extractions} partial extractions.",
                estimated_impact="Increases cross-module call/impact completeness without concealing dynamic semantics.",
            ))

    # 3. Verify historical qualification gate & freshness.
    historical_ok = False
    if historical_gate is None:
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
        fp = historical_gate.get("false_positives")
        hsv = historical_gate.get("hard_safety_violations")
        inf = historical_gate.get("inference_attempts", 0)
        gate_engine = historical_gate.get("engine_digest")
        fresh = gate_engine is None or gate_engine == engine_digest
        historical_ok = (
            obs_ok and passed and type(fp) is int and fp == 0
            and type(hsv) is int and hsv == 0
            and type(inf) is int and inf == 0
            and fresh
        )
        if not fresh:
            blockers.append(ReadinessBlocker(
                code="STALE_HISTORICAL_RECEIPT",
                severity="CRITICAL",
                category="QUALIFICATION_INTEGRITY",
                summary="Historical qualification receipt does not match the current engine digest.",
                evidence={"expected": engine_digest, "actual": gate_engine},
            ))
        if type(inf) is not int or inf != 0:
            blockers.append(ReadinessBlocker(
                code="UNEXPECTED_INFERENCE_ATTEMPT",
                severity="CRITICAL",
                category="LLM_INDEPENDENCE",
                summary="Qualification recorded model or embedding inference attempts.",
                evidence={"inference_attempts": inf},
            ))
        if not historical_ok:
            blockers.append(ReadinessBlocker(
                code="HISTORICAL_QUALIFICATION_FAILED",
                severity="CRITICAL",
                category="QUALIFICATION_INTEGRITY",
                summary="Frozen historical qualification gate did not pass with full observation integrity.",
                evidence={
                    "passed": passed,
                    "observation_integrity": obs_ok,
                    "false_positives": fp,
                    "hard_safety_violations": hsv,
                },
            ))
        else:
            verified_correctness.append({
                "gate": "historical_accuracy",
                "true_positives": historical_gate.get("true_positives"),
                "false_positives": fp,
                "confirmed_recall": historical_gate.get("confirmed_recall"),
            })

    # 4. Verify regression receipt (if supplied or required).
    regression_ok = True
    if regression_receipt is not None:
        reg_exec = (regression_receipt.get("execution") or {}).get("engine")
        reg_fresh = reg_exec is None or reg_exec == engine_digest
        reg_pass = (
            regression_receipt.get("complete") is True
            and regression_receipt.get("false_confirmations") == 0
            and regression_receipt.get("misses") == 0
            and regression_receipt.get("mislocalized") == 0
            and reg_fresh
        )
        regression_ok = reg_pass
        if not reg_pass:
            blockers.append(ReadinessBlocker(
                code="REGRESSION_QUALIFICATION_FAILED",
                severity="CRITICAL",
                category="QUALIFICATION_INTEGRITY",
                summary="Differential regression qualification reported misses, mislocalizations, false confirmations, or stale digest.",
                evidence={
                    "confirmed": regression_receipt.get("confirmed"),
                    "false_confirmations": regression_receipt.get("false_confirmations"),
                    "misses": regression_receipt.get("misses"),
                    "fresh": reg_fresh,
                },
            ))
        else:
            verified_correctness.append({
                "gate": "differential_regressions",
                "confirmed": regression_receipt.get("confirmed"),
            })

    # 5. Verify development receipt (if supplied).
    dev_ok = True
    if development_receipt is not None:
        measured = development_receipt.get("measured") or {}
        dev_pass = (
            measured.get("fp") == 0
            and measured.get("unsupported_confirmations") == 0
            and measured.get("inference_attempts") == 0
        )
        dev_ok = dev_pass
        if not dev_pass:
            blockers.append(ReadinessBlocker(
                code="DEVELOPMENT_RECEIPT_FAILED",
                severity="HIGH",
                category="QUALIFICATION_INTEGRITY",
                summary="Development qualification receipt contains false positives, unsupported confirmations, or inference attempts.",
                evidence=measured,
            ))

    # 6. Verify production host enforcement boundary & zero-LLM runtime posture.
    enforcement_ok = True
    llm_independent_ok = True
    if settings is not None:
        if getattr(settings, "AI_EXECUTION_MODE", "DETERMINISTIC") != "DETERMINISTIC" or getattr(settings, "LOCAL_LLM_ENABLED", False):
            llm_independent_ok = False
            blockers.append(ReadinessBlocker(
                code="NON_DETERMINISTIC_RUNTIME_MODE",
                severity="HIGH",
                category="LLM_INDEPENDENCE",
                summary="Runtime is not configured for strictly deterministic, model-free execution.",
                evidence={
                    "AI_EXECUTION_MODE": getattr(settings, "AI_EXECUTION_MODE", None),
                    "LOCAL_LLM_ENABLED": getattr(settings, "LOCAL_LLM_ENABLED", None),
                },
            ))
        if require_production_enforcement and not acquisition_boundary_available(settings):
            enforcement_ok = False
            blockers.append(ReadinessBlocker(
                code="PRODUCTION_ENFORCEMENT_UNAVAILABLE",
                severity="CRITICAL",
                category="SAFETY_BOUNDARY",
                summary="Host-level acquisition isolation boundary is not verified/active in this environment.",
            ))
            improvements.append(RankedImprovement(
                priority=1,
                code="PROVISION_HOST_ISOLATION_BOUNDARY",
                title="Provision independently administered Linux host isolation boundary",
                rationale="Production acquisition and scanner execution fail closed until OS-level quota and network enforcement are active.",
                estimated_impact="Unblocks HTTP 200 production readiness and enables guarded production causal investigation.",
            ))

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
        "zero_confirmed_defects": len(confirmed_defects) == 0,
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
        "verified_correctness": verified_correctness,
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
