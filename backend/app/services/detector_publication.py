"""Bind deterministic publication to this scan's actual normalized analyzer output.

A source locator and a detector name alone are not proof of detector provenance.
This boundary does not establish exploitability. It independently checks the
detector identity and every evidence locator before canonical source grounding.
"""
from app.agents.deterministic import scanner_candidates, contract_candidates


KINDS = {"static_scanner", "deterministic_secret", "contract_matcher"}


def neutral_contract_claim(finding):
    evidence = finding.evidences[0]
    detector = str(finding.detector_id or "").strip()
    if len(detector) > 256:
        detector = detector[:256] + "...[truncated]"
    return ("Deterministic frontend/API contract mismatch",
            "RepoLens route-contract analysis detected a mismatch at "
            f"{evidence.file_path}:{evidence.start_line}. Detector reference: {detector}.")


def _key(finding):
    def locator(evidence):
        return (evidence.file_path.replace("\\", "/"), evidence.start_line,
                evidence.end_line if evidence.end_line is not None else evidence.start_line)
    return (finding.source_tool, finding.detector_id, finding.detector_kind,
            tuple(sorted((locator(evidence) for evidence in finding.evidences),
                         key=lambda item: (item[0], item[1] or 0, item[2] or 0))))


class DetectorPublicationIndex:
    def __init__(self, static_findings, contracts, scan_id):
        self._scan_id = scan_id
        raw = list(static_findings)
        candidates = scanner_candidates(raw, scan_id=scan_id)
        candidates += scanner_candidates(raw, scan_id=scan_id, python_correctness=True)
        candidates += contract_candidates(contracts, scan_id=scan_id)
        self._observations = {}
        for finding in candidates:
            key = _key(finding)
            self._observations.setdefault(key, []).append(finding)

    def supports(self, finding):
        if finding.scan_id != self._scan_id:
            return False
        if finding.detector_kind not in KINDS:
            return True  # other claims retain their existing independent verification gate
        matches = self._observations.get(_key(finding), ())
        if not matches:
            return False
        if finding.detector_kind == "contract_matcher":
            # Contract prose is independently normalized in the verifier.
            title, description = neutral_contract_claim(finding)
            return (getattr(finding.severity, "value", finding.severity) == "INFO"
                    and finding.category == "integration"
                    and finding.title == title and finding.description == description
                    and finding.mitigation_guidance is None)
        # The scanner's normalized claim must survive unchanged. Source evidence
        # is independently rebuilt by canonicalize_repository_evidences.
        return any(
            finding.title == original.title
            and finding.description == original.description
            and finding.severity == original.severity
            and finding.category == original.category
            and finding.mitigation_guidance == original.mitigation_guidance
            for original in matches
        )
