"""Verify canonical artifact identity and bytes before DeepResolve navigation."""
import hashlib
import json
import math
import re
from dataclasses import dataclass
from typing import Callable

from app.agent_runtime.deepresolve_projection import Location, investigate
from app.agent_runtime.deepresolve_source_proof import apply_proof

MAX_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 16 * 1024 * 1024
MAX_METADATA_BYTES = 256 * 1024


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
    parents: frozenset[tuple[str, str]]
    payload: bytes


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise AuthorityUnavailable("DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def _reject_constant(value):
    raise AuthorityUnavailable("NONFINITE_JSON_VALUE")


def _finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise AuthorityUnavailable("NONFINITE_JSON_VALUE")
    return number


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

    ids = (graph_id, contract_id, finding_artifact_id, claim_id,
           revision_artifact_id, analyzer_id, *evidence_ids)
    if any(not isinstance(ident, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", ident)
           for ident in ids) or len(set(ids)) != len(ids):
        raise AuthorityUnavailable("INVALID_ARTIFACT_IDENTITIES")
    total_bytes = 0

    def read(ident, kind):
        nonlocal total_bytes
        if not isinstance(ident, str) or not ident or len(ident) > 128:
            raise AuthorityUnavailable("INVALID_ARTIFACT_ID")
        try:
            record = load(ident)
        except (KeyError, OSError) as exc:
            raise AuthorityUnavailable("ARTIFACT_UNAVAILABLE") from exc
        if (record.artifact_id != ident or record.tenant != tenant or record.repository != repository
                or record.revision != revision or record.kind != kind):
            raise AuthorityUnavailable("ARTIFACT_SCOPE_MISMATCH")
        maximum = MAX_BYTES if kind in {"SYMBOL_INDEX", "CONTRACT"} else MAX_METADATA_BYTES
        if (type(record.size) is not int or not isinstance(record.payload, bytes)
                or record.size != len(record.payload) or not 0 < record.size <= maximum
                or hashlib.sha256(record.payload).hexdigest() != record.digest):
            raise AuthorityUnavailable("ARTIFACT_INTEGRITY_FAILURE")
        total_bytes += record.size
        if total_bytes > MAX_TOTAL_BYTES:
            raise AuthorityUnavailable("AGGREGATE_ARTIFACT_BUDGET")
        try:
            data = json.loads(record.payload.decode("utf-8"), object_pairs_hook=_unique_object,
                              parse_constant=_reject_constant, parse_float=_finite_float)
        except (ValueError, UnicodeError, RecursionError) as exc:
            raise AuthorityUnavailable("INVALID_ARTIFACT_PAYLOAD") from exc
        if not isinstance(data, dict):
            raise AuthorityUnavailable("INVALID_ARTIFACT_PAYLOAD")
        return record, data

    ancestor, revision_data = read(revision_artifact_id, "REPOSITORY_REVISION")
    analyzer, analyzer_data = read(analyzer_id, "ANALYZER_RUN")
    repository_digest = revision_data.get("repository_url_digest")
    if (ancestor.parents or analyzer.parents != {("DERIVED_FROM", revision_artifact_id)}
            or revision_data.get("commit_sha") != revision
            or not isinstance(repository_digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", repository_digest)
            or repository_digest[:32] != repository
            or not isinstance(analyzer_data.get("manifest"), dict)
            or not isinstance(analyzer_data.get("scanners"), list)):
        raise AuthorityUnavailable("INVALID_ANALYSIS_LINEAGE")

    finding, f = read(finding_artifact_id, "FINDING")
    claim, c = read(claim_id, "CLAIM")
    if (f.get("finding_id") != finding_id or c.get("finding_id") != finding_id
            or c.get("verification_verdict") not in ("CONFIRMED", "VerificationVerdict.CONFIRMED")
            or finding.parents != {("DERIVED_FROM", claim_id)}
            or claim.parents != {("DERIVED_FROM", ident) for ident in evidence_ids}):
        raise AuthorityUnavailable("FINDING_LINEAGE_MISMATCH")
    common_parents = {("DERIVED_FROM", revision_artifact_id), ("PRODUCED_BY", analyzer_id)}
    if revision_artifact_id == analyzer_id or not revision_artifact_id or not analyzer_id:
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
    if graph.parents != common_parents or contract.parents != common_parents | {("DERIVED_FROM", graph_id)}:
        raise AuthorityUnavailable("GRAPH_LINEAGE_MISMATCH")
    result = investigate(snapshot=revision, expected_snapshot=revision, graph=g, contract=c,
                       locations=locations, detector_kind=detector_kind, source_tool=source_tool,
                       detector_id=detector_id, graph_artifact_id=graph_id, contract_artifact_id=contract_id)
    invalid = {"INVALID_GRAPH", "INVALID_PROJECTION", "INVALID_LOCATION", "GRAPH_UNAVAILABLE_OR_LIMITED", "SNAPSHOT_MISMATCH", "EVIDENCE_UNAVAILABLE"}
    if len(locations) == 1 and not invalid.intersection(result["limitations"]):
        apply_proof(result, f.get("deepresolve_source_proof"), expected=evidence_payloads[0],
                    location=locations[0], detector_kind=detector_kind, source_tool=source_tool,
                    detector_id=detector_id, rule_id=f.get("rule_id"), finding_ref=finding_artifact_id,
                    evidence_ref=evidence_ids[0])
    return result
