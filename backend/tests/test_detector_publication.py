"""Defensive publication checks with harmless synthetic detector observations."""
from uuid import uuid4
from app.agents.deterministic import scanner_candidates
from app.schemas.static_finding import StaticFinding
from app.schemas.evidence import Evidence
from app.schemas.enums import Severity
from app.services.detector_publication import DetectorPublicationIndex
from app.analysis.authority import REQUIRED_ANALYSIS_AUTHORITIES, authority_digest, compatibility_digest


def test_detector_publication_matches_actual_observation_and_claim():
    scan = uuid4()
    observed = StaticFinding(tool="fixture", rule_id="fixture.check",
        title="Synthetic observation", description="Synthetic fixture", severity=Severity.INFO,
        evidence=Evidence(file_path="fixture.py", start_line=1, end_line=1))
    candidate = scanner_candidates([observed], scan_id=scan)[0]
    gate = DetectorPublicationIndex([observed], [], scan)
    assert gate.supports(candidate)
    assert not gate.supports(candidate.model_copy(update={"scan_id": uuid4()}))
    assert not gate.supports(candidate.model_copy(update={"severity": Severity.HIGH}))
    assert not DetectorPublicationIndex([], [], scan).supports(candidate)


def test_incomplete_scanner_authority_disables_reuse():
    values = {key: "known" for key in REQUIRED_ANALYSIS_AUTHORITIES}
    assert authority_digest(values)
    assert compatibility_digest(values)
    values["scanner_config"] = None
    assert authority_digest(values) is None
    assert compatibility_digest(values) is None


def test_contract_publication_accepts_only_neutral_recorded_fact():
    from app.agents.deterministic import contract_candidates
    from app.graph.schemas import ContractMatchStatus, RouteContractMatch
    from app.services.detector_publication import neutral_contract_claim
    scan = uuid4()
    match = RouteContractMatch(frontend_request_id="fixture", frontend_method="GET",
        frontend_url="/fixture", frontend_file="fixture.ts", frontend_line=1,
        status=ContractMatchStatus.UNMATCHED_FRONTEND_REQUEST)
    candidate = contract_candidates([match], scan_id=scan)[0]
    candidate.title, candidate.description = neutral_contract_claim(candidate)
    candidate.severity = Severity.INFO
    candidate.mitigation_guidance = None
    gate = DetectorPublicationIndex([], [match], scan)
    assert gate.supports(candidate)
    assert not gate.supports(candidate.model_copy(update={"description": "Unrelated conclusion"}))
