"""Read-only preview over a completed scan's canonical artifacts."""
import hashlib
import re

from app.agent_runtime.deepresolve_authority import MAX_BYTES, AuthorityUnavailable, Record, run
from app.agent_runtime.deepresolve_projection import Location
from app.agent_runtime.deepresolve_source_index import retrieve_source_locations
from app.artifacts.scan_provenance import repository_identity
from app.artifacts.service import CanonicalArtifactService
from app.models.artifact import ArtifactReferenceModel, ArtifactReferenceReleaseModel
from app.models.finding import EvidenceModel
from app.security.redaction import redact_secrets
from app.services.finding_grounding import is_canonical_confirmed_finding


def _mapping(value):
    if not isinstance(value, dict):
        raise AuthorityUnavailable("MISSING_METADATA")
    return value


def _identifier(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 128:
        raise AuthorityUnavailable("INVALID_ARTIFACT_ID")
    return value


def inspect_finding(db, *, finding, scan, tenant):
    if (scan.owner_user_id != tenant or scan.status != "COMPLETED"
            or finding.scan_id != scan.id or finding.verification_verdict != "CONFIRMED"
            or not re.fullmatch(r"[0-9a-f]{40}", scan.commit_hash or "")):
        raise AuthorityUnavailable("INVALID_SUBJECT")
    evidences = (db.query(EvidenceModel).filter(EvidenceModel.finding_id == finding.id)
                 .order_by(EvidenceModel.id).limit(9).all())
    if not 1 <= len(evidences) <= 8 or not is_canonical_confirmed_finding(
            {"verification_verdict": finding.verification_verdict, "evidences": evidences},
            expected_commit_sha=scan.commit_hash):
        raise AuthorityUnavailable("EVIDENCE_UNAVAILABLE")
    meta = _mapping(scan.model_metadata)
    fm = _mapping(finding.model_metadata)
    provenance = _mapping(fm.get("provenance") or _mapping(fm.get("extra_metadata") or {}).get("provenance"))
    graph_id = _identifier(meta.get("symbol_index_artifact_id"))
    contract_id = _identifier(meta.get("contract_artifact_id"))
    revision_id = _identifier(meta.get("repository_revision_artifact_id"))
    analyzer_id = _identifier(meta.get("analyzer_run_artifact_id"))
    finding_id = _identifier(provenance.get("finding_artifact_id"))
    claim_id = _identifier(provenance.get("claim_artifact_id"))
    by_evidence = _mapping(provenance.get("evidence_artifact_by_id"))
    if set(by_evidence) != {str(ev.id) for ev in evidences}:
        raise AuthorityUnavailable("EVIDENCE_MAPPING_MISMATCH")
    evidence_ids = tuple(_identifier(by_evidence[str(ev.id)]) for ev in evidences)
    repo = repository_identity(scan.repository_url)
    authority = CanonicalArtifactService(db)
    policy = None

    def active_reference(ident, kind, subject):
        reference = (db.query(ArtifactReferenceModel)
            .outerjoin(ArtifactReferenceReleaseModel, ArtifactReferenceReleaseModel.reference_id == ArtifactReferenceModel.id)
            .filter(ArtifactReferenceModel.tenant_id == tenant,
                    ArtifactReferenceModel.artifact_id == ident,
                    ArtifactReferenceModel.referrer_kind == kind,
                    ArtifactReferenceModel.referrer_id == subject,
                    ArtifactReferenceReleaseModel.id.is_(None)).first())
        if reference is None:
            raise AuthorityUnavailable("REFERENCE_UNAVAILABLE")

    def record(ident):
        row = authority.registry.get(tenant_id=tenant, artifact_id=ident, include_tombstoned=False)
        if (row.repository_id != repo or row.revision_id != scan.commit_hash
                or (policy is not None and row.policy_snapshot_id != policy)):
            raise AuthorityUnavailable("ARTIFACT_SCOPE_MISMATCH")
        return row

    for ident in (graph_id, contract_id, revision_id, analyzer_id):
        active_reference(ident, "SCAN", scan.id)
    active_reference(finding_id, "FINDING", finding.id)
    revision = record(revision_id)
    policy = revision.policy_snapshot_id
    analyzer = record(analyzer_id)
    if (revision.artifact_type.value != "REPOSITORY_REVISION" or analyzer.artifact_type.value != "ANALYZER_RUN"
            or {edge.related_artifact_id for edge in analyzer.lineage} != {revision_id}):
        raise AuthorityUnavailable("INVALID_ANALYSIS_LINEAGE")

    def load(ident):
        row = record(ident)
        if row.media_type != "application/json" or not 0 < row.payload_size_bytes <= MAX_BYTES:
            raise AuthorityUnavailable("ARTIFACT_SIZE_OR_TYPE")
        with authority.store.get(row.payload_locator) as stream:
            payload = stream.read(row.payload_size_bytes + 1)
        return Record(row.artifact_id, row.tenant_id, row.repository_id, row.revision_id,
                      row.artifact_type.value, row.content_digest, row.payload_size_bytes,
                      frozenset((edge.relation.value, edge.related_artifact_id) for edge in row.lineage), payload)

    expected = tuple({
        "evidence_id": str(ev.id), "file_path": ev.file_path, "start_line": ev.start_line, "end_line": ev.end_line,
        "snippet_digest": hashlib.sha256(ev.code_snippet.encode("utf-8")).hexdigest(),
        "context_digest": hashlib.sha256(ev.context_notes.encode("utf-8")).hexdigest(),
    } for ev in evidences)
    result = run(tenant=tenant, repository=repo, revision=scan.commit_hash, finding_id=finding.id,
                 graph_id=graph_id, contract_id=contract_id, finding_artifact_id=finding_id,
                 claim_id=claim_id, evidence_ids=evidence_ids, revision_artifact_id=revision_id, analyzer_id=analyzer_id,
                 locations=tuple(Location(ev.file_path, ev.start_line, ev.end_line) for ev in evidences),
                 evidence_payloads=expected, detector_kind=finding.detector_kind,
                 source_tool=finding.source_tool, detector_id=finding.detector_id, load=load)
    source = retrieve_source_locations(db, tenant=tenant, repository_url=scan.repository_url,
        revision=scan.commit_hash, scan_id=scan.id,
        anchor_texts=tuple(redact_secrets((ev.code_snippet or "")[:1024] + " " + ev.file_path)
                           for ev in evidences))
    result.update(source)
    for candidate in result["candidates"] + result["hybrid_candidates"] + result["source_candidates"]:
        candidate["file_path"] = redact_secrets(candidate["file_path"])
    if result.get("source_slice"):
        result["source_slice"]["file_path"] = redact_secrets(result["source_slice"]["file_path"])
    if result.get("cross_module_slice"):
        for site in result["cross_module_slice"]["sites"]:
            site["file_path"] = redact_secrets(site["file_path"])
            for call in site["context"]:
                call[0] = redact_secrets(call[0])
    if result.get("conditional_failure"):
        result["conditional_failure"]["file_path"] = redact_secrets(result["conditional_failure"]["file_path"])
    if result.get("concurrency_witness"):
        result["concurrency_witness"]["file_path"] = redact_secrets(result["concurrency_witness"]["file_path"])
    # No source code, user instructions, or model-generated content is returned.
    return {**result, "finding_id": finding.id, "revision": scan.commit_hash,
            "analysis_mode": "DETERMINISTIC_PREVIEW"}
