"""Model-free agent coverage harness over the canonical shared scan pipeline.

No new scanners, duplicated parsing, provider calls, network hops or SQL
sessions. An agent receipt records the actual engine observed and its
limitations, not an assertion of full correctness. All inputs are trusted
runtime projections, never repository instructions.
"""
from app.schemas.static_finding import ToolStatus

AGENT_IDS = frozenset({
    "orchestrator", "repository", "security", "correctness", "architecture",
    "dependency", "performance", "integration", "infrastructure", "concurrency",
    "verification", "severity", "integrity", "report", "remediation", "resource",
})


def inference_evidence_conflicts(state):
    if state.get("execution_mode_at_start") not in (None, "DETERMINISTIC"):
        return True
    if state.get("model_executions"):
        return True
    budget = state.get("ai_cloud_budget") or {}
    return any(budget.get(key, 0) != 0 for key in ("used_cloud_calls", "used_cloud_tokens"))


def build_agent_report(state, scanners, metadata):
    completed = set(state.get("completed_nodes") or ())
    agents = {}

    def receipt(agent, engine, status, **metrics):
        agents[agent] = {"engine": engine, "status": status, **metrics}

    def node(agent, engine, name, **metrics):
        receipt(agent, engine, "OBSERVED" if name in completed else "NOT_OBSERVED", **metrics)

    def scanner_group(agent, engine, names):
        results = {}
        for name in names:
            result = scanners.get(name)
            if result is not None:
                results[name] = {"status": result.status.value,
                                 "diagnostic_present": bool(result.error_message),
                                 "observations": len(result.findings)}
            else:
                results[name] = {"status": "NOT_OBSERVED"}
        status = "OBSERVED" if all(r["status"] == ToolStatus.COMPLETED.value and not r.get("diagnostic_present")
                                   for r in results.values()) else "LIMITED"
        receipt(agent, engine, status, tools=results)

    node("orchestrator", "LangGraph + durable execution", "mapper",
         workflow_status=state.get("status"))
    node("repository", "Shared AST manifest and persistent index", "mapper",
         files=metadata.get("total_files"))
    scanner_group("security", "Core and external static checks", ("repolens-core", "semgrep", "trivy"))
    node("correctness", "Python correctness checks and indexed candidates", "bug",
         candidate_count=len(state.get("deterministic_correctness_candidates") or []))
    node("architecture", "Relationship graph and structural candidate selection", "architecture",
         candidate_count=len(state.get("deterministic_architecture_candidates") or []),
         limitation="Structural candidates are not independently proven design defects.")
    scanner_group("dependency", "OSV, Trivy and ChainBrain", ("osv", "trivy", "chainbrain"))
    scanner_group("infrastructure", "Workflow and configuration checks", ("repolens-workflow-security", "trivy"))
    node("integration", "Deterministic route-contract matcher", "integration")
    # Reuse existing correctness observations; do not run another source pass.
    performance = concurrency = 0
    for result in scanners.values():
        if result.status != ToolStatus.COMPLETED:
            continue
        for finding in result.findings:
            detector = finding.detector_id or finding.rule_id
            if detector == "ASYNC_BLOCKING_CALL":
                performance += 1
            if detector in {"ASYNC_BLOCKING_CALL", "UNAWAITED_ASYNC_CALL"}:
                concurrency += 1
    receipt("performance", "Existing asynchronous correctness detectors", "LIMITED",
            blocking_delay_observations=performance, runtime_profile_executed=False)
    receipt("concurrency", "Existing coroutine correctness detectors", "LIMITED",
            coroutine_observations=concurrency, synchronization_proof_complete=False)
    node("verification", "Source attestation and rule-specific verification", "verifier",
         unresolved=metadata.get("unresolved_verification", {}).get("count"))
    receipt("severity", "Scanner severity and supported contextual priority", "LIMITED",
            limitation="Universal contextual risk calibration is not established.")
    receipt("integrity", "Canonical finding publication", "OBSERVED",
            counts=metadata.get("verification_summary"))
    receipt("report", "Structured scan metadata", "OBSERVED",
            workflow_status=state.get("status"))
    receipt("remediation", "Model-free planning and patch validation", "NOT_REQUESTED",
            limitation="Separate human-approved workflow; only supported rewrites.")
    receipt("resource", "Durable budgets and index coverage", "OBSERVED" if metadata.get("index_coverage") else "LIMITED",
            index_coverage_recorded=bool(metadata.get("index_coverage")))
    records = state.get("model_executions")
    return {"schema": "deterministic-agents/1",
            "model_execution_records": len(records) if isinstance(records, list) else None,
            "inference_attempts_measured": False,
            "agents": agents}


def candidate_role(finding):
    """Single owner for each normalized candidate; not a semantic verdict."""
    if finding.source_tool == "repolens-python-correctness":
        detector = finding.detector_id
        if detector == "ASYNC_BLOCKING_CALL":
            return "performance"
        if detector in {"UNAWAITED_ASYNC_CALL", "CROSS_FILE_UNAWAITED_ASYNC_CALL"}:
            return "concurrency"
        return "correctness"
    if finding.category in {"dependency", "vulnerability"}:
        return "dependency"
    if finding.category == "misconfiguration":
        return "infrastructure"
    return "security"


def route_model_free_candidates(raw, *, scan_id, python_correctness=False):
    """Use canonical normalization once, then dispatch by specialist ownership.

    The existing verifier consumes the original candidate order. Role
    ownership never raises confidence, alters severity, or drops a candidate.
    """
    from app.agents.deterministic import scanner_candidates
    candidates = scanner_candidates(raw, scan_id=scan_id, python_correctness=python_correctness)
    groups = {}
    for candidate in candidates:
        groups.setdefault(candidate_role(candidate), []).append(candidate)
    return candidates, groups
