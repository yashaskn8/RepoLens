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

# Scope is an acceptance contract, not an assertion that a specialist ran.
AGENT_AUTHORITIES = {
    "orchestrator": "Durable execution state",
    "repository": "Exact repository revision",
    "security": "Registered detector evidence",
    "correctness": "Supported semantic proof",
    "architecture": "Graph consistency",
    "dependency": "Version-specific advisory evidence",
    "performance": "Measured or statically supported observations",
    "integration": "API and schema contracts",
    "infrastructure": "Configuration evidence",
    "concurrency": "Supported asynchronous behavior analysis",
    "verification": "Independent source attestation",
    "severity": "Evidence-backed risk classification",
    "integrity": "Canonical publication records",
    "resource": "Recorded execution budgets",
    "report": "Validated execution receipts",
    "remediation": "Deterministic patch verification",
}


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
    duplicate_relationships = 0
    for edge in graph.edges:
        if edge.source not in nodes or edge.target not in nodes:
            dangling += 1
            continue
        key = (edge.source, edge.target, edge.kind)
        if key in edges:
            duplicate_relationships += 1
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
            "duplicate_relationships": duplicate_relationships,
            "reported_counts_match": counts_match,
            "maximum_observed_import_fan_in": max(incoming.values(), default=0),
            "maximum_observed_import_fan_out": max(outgoing.values(), default=0),
            "runtime_reachability_proven": False}


def _nonnegative_count(value):
    return type(value) is int and value >= 0


def _recorded_zero_model_provenance(state):
    budget = state.get("ai_cloud_budget")
    trace = state.get("workflow_trace")
    return (
        state.get("execution_mode_at_start") == "DETERMINISTIC"
        and state.get("model_executions") == []
        and isinstance(budget, dict)
        and all(key in budget for key in ("used_cloud_calls", "used_cloud_tokens"))
        and isinstance(trace, list) and bool(trace)
        and all(isinstance(event, dict) and "model_execution_count" in event
                and "model_identities" in event for event in trace)
        and not inference_evidence_conflicts(state)
    )


def build_agent_report(state, scanners, metadata, *, graph=None, scan_id=None, commit_sha=None,
                       reused_from_scan_id=None, execution_authority=None, canonical_facts=None):
    raw_completed = state.get("completed_nodes")
    completed = set(item for item in raw_completed if isinstance(item, str)) if isinstance(raw_completed, list) else set()
    raw_trace = state.get("workflow_trace")
    traces = {}
    for event in raw_trace if isinstance(raw_trace, list) else []:
        if isinstance(event, dict) and isinstance(event.get("node"), str):
            traces.setdefault(event["node"], []).append(event)
    agents = {}

    def receipt(agent, engine, status, **metrics):
        agents[agent] = {"engine": engine, "status": status, "required_authority": AGENT_AUTHORITIES[agent], **metrics}

    def node(agent, engine, name, **metrics):
        events = traces.get(name, [])
        durations = [event.get("duration_ms") for event in events]
        valid_durations = all(type(value) in (int, float) and isfinite(value) and value >= 0 for value in durations)
        status = "NOT_OBSERVED"
        if name in completed or events:
            status = "OBSERVED" if name in completed and events and valid_durations and all(event.get("status") == "COMPLETED" for event in events) else "LIMITED"
        receipt(agent, engine, status, trace_events=len(events),
                elapsed_ms=sum(durations) if events and valid_durations else None, **metrics)

    def scanner_group(agent, engine, names):
        results = {}
        for name in names:
            result = scanners.get(name)
            if result is not None and result.tool == name:
                valid = (result.status == ToolStatus.COMPLETED and not result.error_message
                         and type(result.execution_time_ms) in (int, float)
                         and isfinite(result.execution_time_ms) and result.execution_time_ms >= 0
                         and all(finding.tool == name for finding in result.findings))
                results[name] = {"status": result.status.value,
                                 "diagnostic_present": bool(result.error_message),
                                 "observations": len(result.findings) if valid else None,
                                 "observation_integrity": valid}
            else:
                results[name] = {"status": "NOT_OBSERVED"}
        status = "OBSERVED" if all(r.get("observation_integrity") is True for r in results.values()) else "LIMITED"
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
            if finding.tool != name or finding.source_tool != PYTHON_CORRECTNESS_SOURCE:
                continue
            detector = finding.detector_id or finding.rule_id
            if detector == "ASYNC_BLOCKING_CALL":
                performance += 1
            if detector in {"ASYNC_BLOCKING_CALL", "UNAWAITED_ASYNC_CALL", "ASYNC_DELAY_DISCARDED",
                            "ASYNC_ITERATOR_FACTORY", "COROUTINE_PROTOCOL_RETURN", CROSS_FILE_COROUTINE_DETECTOR}:
                concurrency += 1
    receipt("performance", "Existing asynchronous correctness detectors", "LIMITED",
            blocking_delay_observations=performance, runtime_profile_executed=False)
    receipt("concurrency", "Existing coroutine correctness detectors", "LIMITED",
            coroutine_observations=concurrency, synchronization_proof_complete=False)
    unresolved = metadata.get("unresolved_verification")
    unresolved_count = unresolved.get("count") if isinstance(unresolved, dict) else None
    node("verification", "Source attestation and rule-specific verification", "verifier",
         unresolved=unresolved_count if _nonnegative_count(unresolved_count) else None)
    receipt("severity", "Scanner severity and supported contextual priority", "LIMITED",
            limitation="Universal contextual risk calibration is not established.")
    summary = metadata.get("verification_summary")
    valid_counts = (isinstance(summary, dict)
                    and _nonnegative_count(summary.get("canonical_confirmed_findings"))
                    and _nonnegative_count(summary.get("excluded_noncanonical_findings"))
                    and summary["excluded_noncanonical_findings"] == 0)
    workflow_completed = state.get("status") == "COMPLETED"
    receipt("integrity", "Canonical finding publication",
            "OBSERVED" if valid_counts and workflow_completed and reused_from_scan_id is None else "LIMITED",
            counts=summary)
    receipt("report", "Structured scan metadata", "OBSERVED" if workflow_completed and valid_counts else "LIMITED",
            workflow_status=state.get("status"))
    receipt("remediation", "Model-free planning and patch validation", "NOT_REQUESTED",
            limitation="Separate human-approved workflow; only supported rewrites.")
    index = metadata.get("index_coverage")
    index_recorded = isinstance(index, dict) and bool(index)
    receipt("resource", "Durable budgets and index coverage", "LIMITED",
            index_coverage_recorded=index_recorded,
            manifest_truncated=index.get("manifest_truncated") if index_recorded else None,
            limitation="Index statistics alone do not establish whole-process resource-budget compliance.")
    # The claim and ledger snapshot are obtained from the execution database,
    # not from scanner output or caller-provided repository content.
    if execution_authority is not None:
        agents["orchestrator"]["durable_attempt"] = {
            key: execution_authority[key] for key in ("work_item_id", "attempt_id", "work_state")
        }
        agents["resource"]["budget_ledger"] = execution_authority["budget"]
        agents["resource"]["budget_ledger_recorded"] = True
    else:
        agents["resource"]["budget_ledger_recorded"] = False

    # Reuse never claims specialist re-execution. OBSERVED remains a coverage
    # classification rather than a semantic proof or certification.
    for agent, row in agents.items():
        row["authority_state"] = "LIMITED" if row["status"] in ("OBSERVED", "LIMITED") else row["status"]
    if execution_authority is not None and agents["orchestrator"]["status"] == "OBSERVED":
        agents["orchestrator"]["authority_state"] = "RECORDED"
    if execution_authority is not None:
        agents["resource"]["authority_state"] = "RECORDED"
    if structure["status"] == "OBSERVED" and not structure.get("duplicate_relationships"):
        agents["architecture"]["authority_state"] = "RECORDED"
    if (agents["repository"]["status"] == "OBSERVED"
            and isinstance(commit_sha, str) and len(commit_sha) in (40, 64)
            and all(ch in "0123456789abcdef" for ch in commit_sha)
            and metadata.get("repository_revision_artifact_id")):
        agents["repository"]["authority_state"] = "RECORDED"
        agents["repository"]["revision_artifact_id"] = metadata["repository_revision_artifact_id"]
    if (agents["integration"]["status"] == "OBSERVED"
            and metadata.get("contract_artifact_id")
            and isinstance(metadata.get("route_contract_coverage"), dict)):
        agents["integration"]["authority_state"] = "RECORDED"
        agents["integration"]["contract_artifact_id"] = metadata["contract_artifact_id"]
    # These are publication-path validated detector facts, not candidate counts.
    # Missing inventory cannot establish that any specialist proved a finding.
    if (reused_from_scan_id is None and workflow_completed and valid_counts
            and isinstance(canonical_facts, list)
            and len(canonical_facts) == summary["canonical_confirmed_findings"]):
        role_counts = Counter(candidate_role(fact) for fact in canonical_facts)
        for role in ("security", "correctness", "integration", "infrastructure",
                     "performance", "concurrency", "dependency"):
            agents[role]["published_detector_facts"] = role_counts[role]
            if role_counts[role] and role != "dependency":
                agents[role]["authority_state"] = "RECORDED"
        agents["integrity"]["authority_state"] = "RECORDED"
        if agents["verification"]["status"] == "OBSERVED":
            agents["verification"]["authority_state"] = "RECORDED"
        if agents["report"]["status"] == "OBSERVED":
            agents["report"]["authority_state"] = "RECORDED"
    if reused_from_scan_id is None and isinstance(unresolved, dict):
        observations = unresolved.get("observations")
        if isinstance(observations, list):
            advisory_count = sum(isinstance(item, dict)
                and item.get("source_tool") in ("trivy", "osv", "osv-scanner")
                and item.get("advisory_range_state") in ("RANGE_MATCH", "NO_RANGE_MATCH")
                for item in observations)
            priority_count = sum(isinstance(item, dict)
                and item.get("source_tool") == "trivy"
                and item.get("contextual_priority") in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
                for item in observations)
            agents["dependency"]["recorded_advisory_range_results"] = advisory_count
            agents["severity"]["recorded_contextual_priorities"] = priority_count
            if advisory_count:
                agents["dependency"]["authority_state"] = "RECORDED"
            if priority_count:
                agents["severity"]["authority_state"] = "RECORDED"
    records = state.get("model_executions")
    return {"schema": "deterministic-agents/2", "scan_id": scan_id, "commit_sha": commit_sha,
            "execution_scope": "EXACT_REUSE" if reused_from_scan_id is not None else "WORKFLOW",
            "origin_scan_id": reused_from_scan_id,
            "model_execution_records": len(records) if isinstance(records, list) else None,
            "zero_model_provenance_recorded": _recorded_zero_model_provenance(state),
            "inference_attempts_measured": False,
            "agents": agents}


def candidate_role(finding):
    """Single owner for each normalized candidate; not a semantic verdict."""
    if finding.source_tool == PYTHON_CORRECTNESS_SOURCE:
        detector = finding.detector_id
        if detector == "ASYNC_BLOCKING_CALL":
            return "performance"
        if detector in {"UNAWAITED_ASYNC_CALL", "ASYNC_DELAY_DISCARDED", CROSS_FILE_COROUTINE_DETECTOR}:
            return "concurrency"
        return "correctness"
    if getattr(finding, "detector_kind", None) == "contract_matcher" or finding.category == "integration":
        return "integration"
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
