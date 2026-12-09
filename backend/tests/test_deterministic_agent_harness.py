"""Deterministic agent harness and inference boundary tests."""
import pytest
from app.agent_runtime.deterministic_harness import AGENT_IDS, build_agent_report, inference_evidence_conflicts
from app.core.config import get_settings
from app.llm.execution_mode import require_model_execution_allowed
from app.llm.exceptions import LLMError
from app.schemas.static_finding import ScannerResult, ToolStatus


def test_report_never_claims_missing_engine_completed():
    result = build_agent_report({"completed_nodes": ["mapper", "bug"], "model_executions": []},
        {"trivy": ScannerResult(tool="trivy", status=ToolStatus.COMPLETED, error_message="Partial")},
        {"total_files": 2})
    assert set(result["agents"]) == AGENT_IDS
    assert result["agents"]["security"]["status"] == "LIMITED"
    assert result["agents"]["verification"]["status"] == "NOT_OBSERVED"
    assert result["agents"]["remediation"]["status"] == "NOT_REQUESTED"
    assert result["model_execution_records"] == 0
    assert not result["inference_attempts_measured"]


def test_model_free_provenance_and_mode_gate(monkeypatch):
    monkeypatch.setattr(get_settings(), "AI_EXECUTION_MODE", "DETERMINISTIC")
    with pytest.raises(LLMError):
        require_model_execution_allowed()
    assert inference_evidence_conflicts({"execution_mode_at_start": "HYBRID"})
    assert inference_evidence_conflicts({"model_executions": [object()]})
    assert inference_evidence_conflicts({"ai_cloud_budget": {"used_cloud_calls": 1}})
    assert not inference_evidence_conflicts({"execution_mode_at_start": "DETERMINISTIC",
                                             "model_executions": [], "ai_cloud_budget": {"used_cloud_calls": 0}})


@pytest.mark.asyncio
async def test_router_and_gateway_refuse_before_request_routing(monkeypatch):
    from app.llm.router import LLMRouter
    from app.llm.gateway import CapabilityAIGateway
    monkeypatch.setattr(get_settings(), "AI_EXECUTION_MODE", "DETERMINISTIC")
    # The operator-owned boundary precedes request or adapter access.
    with pytest.raises(LLMError):
        await LLMRouter.generate(None, None)
    with pytest.raises(LLMError):
        await CapabilityAIGateway.generate(None, None)


def test_role_routing_preserves_all_normalized_candidates():
    from uuid import uuid4
    from app.agent_runtime.deterministic_harness import route_model_free_candidates
    from app.schemas.static_finding import StaticFinding
    from app.schemas.evidence import Evidence
    from app.schemas.enums import Severity
    raw = [StaticFinding(tool="fixture", title=category, description="fixture",
                         severity=Severity.INFO, category=category,
                         evidence=Evidence(file_path="fixture.py", start_line=1, end_line=1))
           for category in ("sast", "dependency", "misconfiguration")]
    candidates, groups = route_model_free_candidates(raw, scan_id=uuid4())
    assert [candidate.category for candidate in candidates] == ["sast", "dependency", "misconfiguration"]
    assert set(groups) == {"security", "dependency", "infrastructure"}
    assert sum(map(len, groups.values())) == len(candidates)


def test_receipts_require_actual_successful_trace():
    report = build_agent_report({"completed_nodes": ["mapper", "verifier"],
        "workflow_trace": [{"node": "mapper", "status": "COMPLETED", "duration_ms": 2.0},
                           {"node": "verifier", "status": "COMPLETED_WITH_ERRORS", "duration_ms": 1.0}]},
        {}, {})
    assert report["agents"]["repository"]["status"] == "OBSERVED"
    assert report["agents"]["repository"]["elapsed_ms"] == 2.0
    assert report["agents"]["verification"]["status"] == "LIMITED"
    assert report["agents"]["integrity"]["status"] == "LIMITED"


def test_graph_metrics_do_not_claim_runtime_reachability():
    from app.graph.schemas import RepositoryGraphData, GraphNode, GraphEdge, NodeKind, EdgeKind
    from app.agent_runtime.deterministic_harness import graph_observations
    nodes = [GraphNode(id="a", kind=NodeKind.FILE, label="a"),
             GraphNode(id="b", kind=NodeKind.FILE, label="b")]
    edge = GraphEdge(source="a", target="b", kind=EdgeKind.IMPORTS)
    graph = RepositoryGraphData(nodes=nodes, edges=[edge], total_nodes=2, total_edges=1, complete=True)
    result = graph_observations(graph)
    assert result["status"] == "OBSERVED"
    assert result["maximum_observed_import_fan_in"] == 1
    assert result["runtime_reachability_proven"] is False
    graph.complete = False
    assert graph_observations(graph)["status"] == "LIMITED"


def test_trace_model_provenance_disagrees_with_zero_model_count():
    assert inference_evidence_conflicts({"model_executions": [],
        "workflow_trace": [{"model_execution_count": 1}]})


@pytest.mark.parametrize("state", [
    {"model_executions": {}},
    {"ai_cloud_budget": []},
    {"ai_cloud_budget": {"used_cloud_calls": False}},
    {"workflow_trace": {}},
    {"workflow_trace": [{"model_execution_count": False}]},
    {"workflow_trace": [{"model_identities": ""}]},
])
def test_malformed_inference_receipts_are_not_valid_zero_counts(state):
    assert inference_evidence_conflicts(state)


def test_report_uses_actual_osv_tool_identity_and_conservative_resource_scope():
    names = ("osv-scanner", "trivy", "chainbrain")
    scanners = {name: ScannerResult(tool=name, status=ToolStatus.COMPLETED) for name in names}
    result = build_agent_report({}, scanners, {"index_coverage": {"manifest_truncated": True}})
    assert result["agents"]["dependency"]["status"] == "OBSERVED"
    assert result["agents"]["resource"]["status"] == "LIMITED"
    assert result["agents"]["resource"]["manifest_truncated"] is True


@pytest.mark.parametrize("duration", [None, -1, float("nan"), float("inf"), True])
def test_invalid_elapsed_time_cannot_support_observed_receipt(duration):
    report = build_agent_report({"completed_nodes": ["mapper"],
        "workflow_trace": [{"node": "mapper", "status": "COMPLETED", "duration_ms": duration}]},
        {}, {})
    assert report["agents"]["repository"]["status"] == "LIMITED"
    assert report["agents"]["repository"]["elapsed_ms"] is None


def test_cross_file_coroutine_uses_canonical_specialist_owner():
    from types import SimpleNamespace
    from app.analysis.python_correctness import CROSS_FILE_COROUTINE_DETECTOR, PYTHON_CORRECTNESS_SOURCE
    from app.agent_runtime.deterministic_harness import candidate_role
    assert candidate_role(SimpleNamespace(source_tool=PYTHON_CORRECTNESS_SOURCE,
        detector_id=CROSS_FILE_COROUTINE_DETECTOR)) == "concurrency"

@pytest.mark.parametrize("summary", [
    {"canonical_confirmed_findings": -1, "excluded_noncanonical_findings": 0},
    {"canonical_confirmed_findings": 1, "excluded_noncanonical_findings": False},
    {"canonical_confirmed_findings": 1, "excluded_noncanonical_findings": 1},
    {"canonical_confirmed_findings": True, "excluded_noncanonical_findings": 0},
])
def test_invalid_counts_do_not_support_integrity_receipts(summary):
    report = build_agent_report({"status": "COMPLETED"}, {}, {"verification_summary": summary})
    assert report["agents"]["integrity"]["status"] == "LIMITED"
    assert report["agents"]["report"]["status"] == "LIMITED"


def test_exact_reuse_does_not_claim_specialist_execution():
    report = build_agent_report({"status": "COMPLETED", "model_executions": []}, {},
        {"verification_summary": {"canonical_confirmed_findings": 1, "excluded_noncanonical_findings": 0}},
        reused_from_scan_id="source")
    assert report["execution_scope"] == "EXACT_REUSE"
    assert report["origin_scan_id"] == "source"
    assert report["agents"]["correctness"]["status"] == "NOT_OBSERVED"
    assert report["agents"]["verification"]["status"] == "NOT_OBSERVED"
    assert report["agents"]["integrity"]["status"] == "LIMITED"
    assert not report["zero_model_provenance_recorded"]


def test_missing_completion_and_missing_model_provenance_stay_explicit():
    report = build_agent_report({"model_executions": []}, {}, {})
    assert report["agents"]["report"]["status"] == "LIMITED"
    assert not report["zero_model_provenance_recorded"]
    assert not report["inference_attempts_measured"]
    state = {"execution_mode_at_start": "DETERMINISTIC", "model_executions": [],
             "ai_cloud_budget": {"used_cloud_calls": 0, "used_cloud_tokens": 0},
             "workflow_trace": [{"model_execution_count": 0, "model_identities": []}]}
    assert build_agent_report(state, {}, {})["zero_model_provenance_recorded"]
    state["workflow_trace"][0].pop("model_execution_count")
    assert not build_agent_report(state, {}, {})["zero_model_provenance_recorded"]


def test_scanner_receipt_cannot_count_mismatched_tool_observation():
    from app.schemas.static_finding import StaticFinding
    from app.schemas.evidence import Evidence
    from app.schemas.enums import Severity
    finding = StaticFinding(tool="other", title="Synthetic", description="Synthetic",
                            severity=Severity.INFO, evidence=Evidence(file_path="fixture.py"))
    results = {name: ScannerResult(tool=name, status=ToolStatus.COMPLETED)
               for name in ("osv-scanner", "trivy", "chainbrain")}
    results["trivy"].findings.append(finding)
    report = build_agent_report({}, results, {})
    assert report["agents"]["dependency"]["status"] == "LIMITED"
    assert report["agents"]["dependency"]["tools"]["trivy"]["observations"] is None

def test_every_agent_has_explicit_authority_without_invented_pass():
    from app.agent_runtime.deterministic_harness import AGENT_AUTHORITIES
    report = build_agent_report({}, {}, {})
    assert set(AGENT_AUTHORITIES) == AGENT_IDS == set(report["agents"])
    for name, receipt in report["agents"].items():
        assert receipt["required_authority"] == AGENT_AUTHORITIES[name]
        assert receipt["authority_state"] != "RECORDED"
    assert report["agents"]["resource"]["budget_ledger_recorded"] is False


def test_recorded_execution_ledger_is_not_whole_process_compliance():
    report = build_agent_report(
        {"completed_nodes": ["mapper"], "workflow_trace": [
            {"node": "mapper", "status": "COMPLETED", "duration_ms": 1.0}]}, {}, {},
        execution_authority={"work_item_id": "work", "attempt_id": "attempt", "work_state": "RUNNING",
                             "budget": {"whole_process_resource_compliance_proven": False}},
    )
    assert report["agents"]["orchestrator"]["authority_state"] == "RECORDED"
    assert report["agents"]["resource"]["authority_state"] == "RECORDED"
    assert not report["agents"]["resource"]["budget_ledger"]["whole_process_resource_compliance_proven"]


def test_authority_requires_actual_publication_inventory():
    from types import SimpleNamespace
    state = {"status": "COMPLETED"}
    meta = {"verification_summary": {"canonical_confirmed_findings": 1,
                                     "excluded_noncanonical_findings": 0}}
    missing = build_agent_report(state, {}, meta, canonical_facts=[])
    assert missing["agents"]["performance"]["authority_state"] != "RECORDED"
    actual = SimpleNamespace(source_tool="repolens-python-correctness",
                             detector_id="ASYNC_BLOCKING_CALL", category="correctness")
    recorded = build_agent_report(state, {}, meta, canonical_facts=[actual])
    assert recorded["agents"]["performance"]["published_detector_facts"] == 1
    assert recorded["agents"]["performance"]["authority_state"] == "RECORDED"
    assert recorded["agents"]["performance"]["runtime_profile_executed"] is False
    assert recorded["agents"]["integrity"]["authority_state"] == "RECORDED"
