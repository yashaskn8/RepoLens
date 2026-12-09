"""Model-free agent coverage harness over the canonical shared scan pipeline.

No new scanners, duplicated parsing, provider calls, network hops or SQL
sessions. An agent receipt records the actual engine observed and its
limitations, not an assertion of full correctness. All inputs are trusted
runtime projections, never repository instructions.
"""
from collections import Counter
from math import isfinite
from app.analysis.python_correctness import CROSS_FILE_COROUTINE_DETECTOR, PYTHON_CORRECTNESS_SOURCE
from app.schemas.static_finding import ToolStatus

AGENT_IDS = frozenset({
    "orchestrator", "repository", "security", "correctness", "architecture",
    "dependency", "performance", "integration", "infrastructure", "concurrency",
    "verification", "severity", "integrity", "report", "remediation", "resource",
})


def inference_evidence_conflicts(state):
    if state.get("execution_mode_at_start") not in (None, "DETERMINISTIC"):
        return True
    records = state.get("model_executions", [])
    if not isinstance(records, list) or records:
        return True
    budget = state.get("ai_cloud_budget", {})
    if not isinstance(budget, dict):
        return True
    if any(type(budget.get(key, 0)) is not int or budget.get(key, 0) != 0
           for key in ("used_cloud_calls", "used_cloud_tokens")):
        return True
    trace = state.get("workflow_trace", [])
    if not isinstance(trace, list):
        return True
    for event in trace:
        if not isinstance(event, dict):
            return True
        count = event.get("model_execution_count", 0)
        identities = event.get("model_identities", [])
        if type(count) is not int or count != 0 or not isinstance(identities, list) or identities:
            return True
    return False


def graph_observations(graph):
    """Bounded structural consistency check, not runtime reachability analysis."""
    if graph is None:
        return {"status": "NOT_OBSERVED"}
    if len(graph.nodes) > 100_000 or len(graph.edges) > 500_000:
        return {"status": "LIMITED", "reason": "Graph observation budget"}
    nodes = {node.id: node for node in graph.nodes}
    edges = set()
    incoming = Counter()
    outgoing = Counter()
    dangling = 0
    for edge in graph.edges:
        if edge.source not in nodes or edge.target not in nodes:
            dangling += 1
            continue
        key = (edge.source, edge.target, edge.kind)
        if key in edges:
            continue
        edges.add(key)
        if edge.kind.value == "IMPORTS":
            outgoing[edge.source] += 1
            incoming[edge.target] += 1
    duplicate_nodes = len(graph.nodes) - len(nodes)
    counts_match = graph.total_nodes == len(graph.nodes) and graph.total_edges == len(graph.edges)
    return {"status": "OBSERVED" if graph.complete and not dangling and not duplicate_nodes and counts_match else "LIMITED",
            "nodes": len(nodes), "distinct_relationships": len(edges),
            "dangling_relationships": dangling, "duplicate_node_ids": duplicate_nodes,
            "reported_counts_match": counts_match,
            "maximum_observed_import_fan_in": max(incoming.values(), default=0),
            "maximum_observed_import_fan_out": max(outgoing.values(), default=0),
            "runtime_reachability_proven": False}


def build_agent_report(state, scanners, metadata, *, graph=None, scan_id=None, commit_sha=None):
    completed = set(state.get("completed_nodes") or ())
    traces = {}
    for event in state.get("workflow_trace") or []:
        if isinstance(event, dict) and isinstance(event.get("node"), str):
            traces.setdefault(event["node"], []).append(event)
    agents = {}

    def receipt(agent, engine, status, **metrics):
        agents[agent] = {"engine": engine, "status": status, **metrics}

    def node(agent, engine, name, **metrics):
        events = traces.get(name, [])
        durations = [event.get("duration_ms") for event in events]
        valid_durations = all(type(value) in (int, float) and isfinite(value) and value >= 0 for value in durations)
        status = "NOT_OBSERVED"
        if name in completed:
            status = "OBSERVED" if events and valid_durations and all(event.get("status") == "COMPLETED" for event in events) else "LIMITED"
        receipt(agent, engine, status, trace_events=len(events),
                elapsed_ms=sum(durations) if events and valid_durations else None, **metrics)

    def scanner_group(agent, engine, names):
        results = {}
        for name in names:
            result = scanners.get(name)
            if result is not None and result.tool == name:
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
    structure = graph_observations(graph)
    receipt("architecture", "Relationship graph consistency and coupling metrics", structure["status"],
            structural_metrics=structure,
            candidate_count=len(state.get("deterministic_architecture_candidates") or []),
            limitation="Structural relationships are not independently proven design defects.")
    scanner_group("dependency", "OSV, Trivy and ChainBrain", ("osv-scanner", "trivy", "chainbrain"))
    scanner_group("infrastructure", "Workflow and configuration checks", ("repolens-workflow-security", "trivy"))
    node("integration", "Deterministic route-contract matcher", "integration")
    # Reuse existing correctness observations; do not run another source pass.
    performance = concurrency = 0
    for name, result in scanners.items():
        if result.tool != name or result.status != ToolStatus.COMPLETED or result.error_message:
            continue
        for finding in result.findings:
            if finding.source_tool != PYTHON_CORRECTNESS_SOURCE:
                continue
            detector = finding.detector_id or finding.rule_id
            if detector == "ASYNC_BLOCKING_CALL":
                performance += 1
            if detector in {"ASYNC_BLOCKING_CALL", "UNAWAITED_ASYNC_CALL", CROSS_FILE_COROUTINE_DETECTOR}:
                concurrency += 1
    receipt("performance", "Existing asynchronous correctness detectors", "LIMITED",
            blocking_delay_observations=performance, runtime_profile_executed=False)
    receipt("concurrency", "Existing coroutine correctness detectors", "LIMITED",
            coroutine_observations=concurrency, synchronization_proof_complete=False)
    node("verification", "Source attestation and rule-specific verification", "verifier",
         unresolved=metadata.get("unresolved_verification", {}).get("count"))
    receipt("severity", "Scanner severity and supported contextual priority", "LIMITED",
            limitation="Universal contextual risk calibration is not established.")
    summary = metadata.get("verification_summary")
    receipt("integrity", "Canonical finding publication", "OBSERVED" if isinstance(summary, dict)
            and type(summary.get("canonical_confirmed_findings")) is int
            and summary.get("excluded_noncanonical_findings") == 0 else "LIMITED",
            counts=summary)
    receipt("report", "Structured scan metadata", "OBSERVED",
            workflow_status=state.get("status"))
    receipt("remediation", "Model-free planning and patch validation", "NOT_REQUESTED",
            limitation="Separate human-approved workflow; only supported rewrites.")
    index = metadata.get("index_coverage")
    index_recorded = isinstance(index, dict) and bool(index)
    receipt("resource", "Durable budgets and index coverage", "LIMITED",
            index_coverage_recorded=index_recorded,
            manifest_truncated=index.get("manifest_truncated") if index_recorded else None,
            limitation="Index statistics alone do not establish whole-process resource-budget compliance.")
    records = state.get("model_executions")
    return {"schema": "deterministic-agents/2", "scan_id": scan_id, "commit_sha": commit_sha,
            "model_execution_records": len(records) if isinstance(records, list) else None,
            "inference_attempts_measured": False,
            "agents": agents}


def candidate_role(finding):
    """Single owner for each normalized candidate; not a semantic verdict."""
    if finding.source_tool == PYTHON_CORRECTNESS_SOURCE:
        detector = finding.detector_id
        if detector == "ASYNC_BLOCKING_CALL":
            return "performance"
        if detector in {"UNAWAITED_ASYNC_CALL", CROSS_FILE_COROUTINE_DETECTOR}:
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
