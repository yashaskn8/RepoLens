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
