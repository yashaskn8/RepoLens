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
    assert not gate.supports(candidate.model_copy(update={"severity": Severity.HIGH}))
    assert not DetectorPublicationIndex([], [], scan).supports(candidate)


def test_incomplete_scanner_authority_disables_reuse():
    values = {key: "known" for key in REQUIRED_ANALYSIS_AUTHORITIES}
    assert authority_digest(values)
    assert compatibility_digest(values)
    values["scanner_config"] = None
    assert authority_digest(values) is None
    assert compatibility_digest(values) is None
