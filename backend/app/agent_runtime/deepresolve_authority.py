"""Verify canonical artifact identity and bytes before DeepResolve navigation."""
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Callable

from app.agent_runtime.deepresolve_projection import Location, investigate

MAX_BYTES = 8 * 1024 * 1024


class AuthorityUnavailable(ValueError):
    pass


@dataclass(frozen=True)
class Record:
    artifact_id: str
    tenant: str
    repository: str
    revision: str
    kind: str
    digest: str
    size: int
    parents: frozenset[str]
    payload: bytes


def run(*, tenant: str, repository: str, revision: str, finding_id: str,
        graph_id: str, contract_id: str, finding_artifact_id: str,
        claim_id: str, evidence_ids: tuple[str, ...], revision_artifact_id: str, analyzer_id: str,
        locations: tuple[Location, ...], evidence_payloads: tuple[dict, ...],
        detector_kind: str | None, source_tool: str | None, detector_id: str | None,
        load: Callable[[str], Record]) -> dict:
    """Load only server-selected IDs; caller checks active references and tombstones."""
    if (not tenant or not repository or not re.fullmatch(r"[0-9a-f]{40}", revision)
            or not 1 <= len(locations) <= 8 or len(evidence_ids) != len(locations)
            or len(evidence_payloads) != len(locations)
            or len(set(evidence_ids)) != len(evidence_ids)):
        raise AuthorityUnavailable("INVALID_SUBJECT")

    def read(ident, kind):
        if not isinstance(ident, str) or not ident or len(ident) > 128:
            raise AuthorityUnavailable("INVALID_ARTIFACT_ID")
        record = load(ident)
        if (record.artifact_id != ident or record.tenant != tenant or record.repository != repository
                or record.revision != revision or record.kind != kind):
            raise AuthorityUnavailable("ARTIFACT_SCOPE_MISMATCH")
        if (record.size != len(record.payload) or not 0 < record.size <= MAX_BYTES
                or hashlib.sha256(record.payload).hexdigest() != record.digest):
            raise AuthorityUnavailable("ARTIFACT_INTEGRITY_FAILURE")
        try:
            data = json.loads(record.payload.decode("utf-8"))
        except (ValueError, UnicodeError, RecursionError) as exc:
            raise AuthorityUnavailable("INVALID_ARTIFACT_PAYLOAD") from exc
        if not isinstance(data, dict):
            raise AuthorityUnavailable("INVALID_ARTIFACT_PAYLOAD")
        return record, data

    finding, f = read(finding_artifact_id, "FINDING")
    claim, c = read(claim_id, "CLAIM")
    if (f.get("finding_id") != finding_id or c.get("finding_id") != finding_id
            or c.get("verification_verdict") not in ("CONFIRMED", "VerificationVerdict.CONFIRMED")
            or finding.parents != {claim_id} or claim.parents != set(evidence_ids)):
        raise AuthorityUnavailable("FINDING_LINEAGE_MISMATCH")
    common_parents = {revision_artifact_id, analyzer_id}
    if len(common_parents) != 2 or not all(common_parents):
        raise AuthorityUnavailable("INVALID_ANALYSIS_LINEAGE")
    for ident, location, expected in zip(evidence_ids, locations, evidence_payloads):
        evidence, payload = read(ident, "EVIDENCE")
        if evidence.parents != common_parents:
            raise AuthorityUnavailable("EVIDENCE_LINEAGE_MISMATCH")
        if (payload != expected or payload.get("file_path") != location.file_path
                or payload.get("start_line") != location.start_line or payload.get("end_line") != location.end_line):
            raise AuthorityUnavailable("EVIDENCE_MISMATCH")
    graph, g = read(graph_id, "SYMBOL_INDEX")
    contract, c = read(contract_id, "CONTRACT")
    if graph.parents != common_parents or contract.parents != common_parents | {graph_id}:
        raise AuthorityUnavailable("GRAPH_LINEAGE_MISMATCH")
    return investigate(snapshot=revision, expected_snapshot=revision, graph=g, contract=c,
                       locations=locations, detector_kind=detector_kind, source_tool=source_tool,
                       detector_id=detector_id, graph_artifact_id=graph_id, contract_artifact_id=contract_id)
