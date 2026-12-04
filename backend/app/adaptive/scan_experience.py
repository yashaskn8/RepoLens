"""Import operator-authorized, completed application scan evidence for review.

This is an offline administrative boundary, not a user-facing API. The SQL
session is the trusted application store; caller-authored JSON is not accepted.
"""
from uuid import UUID

from sqlalchemy import select

from app.adaptive.core import Fact, MAX_CAPTURES, MAX_CAPTURE_BYTES, MAX_FACTS, canonical, digest
from app.adaptive.scan_bridge import POLICY, scan_owner_scope
from app.models.scan import ScanModel
from app.schemas.enums import ScanStatus


def import_completed_scan(knowledge, session, *, owner_user_id: str, scan_id: str):
    """Capture source-bound development evidence, without assigning any labels."""
    owner = scan_owner_scope(owner_user_id)
    if knowledge.owner != owner or knowledge.experiment is None:
        raise ValueError("registry owner mismatch")
    scan_id = str(UUID(scan_id))
    table = ScanModel.__table__
    row = session.execute(select(table.c.repository_url, table.c.commit_hash,
        table.c.model_metadata).where(table.c.id == scan_id,
        table.c.owner_user_id == owner_user_id,
        table.c.status == ScanStatus.COMPLETED.value)).one_or_none()
    if row is None:
        raise ValueError("completed owned scan unavailable")
    metadata = row.model_metadata
    envelope = metadata.get("adaptive_analysis") if isinstance(metadata, dict) else None
    if (not isinstance(envelope, dict) or envelope.get("policy") != POLICY
            or envelope.get("status") != "completed"
            or envelope.get("classification") != "ADVISORY_ONLY"
            or envelope.get("owner") != owner):
        raise ValueError("scan advisory report unavailable")
    report = envelope.get("report")
    if not isinstance(report, dict) or len(canonical(report)) > MAX_CAPTURE_BYTES:
        raise ValueError("invalid scan report")
    payload = {k: v for k, v in report.items() if k != "report_digest"}
    if (digest(payload) != report.get("report_digest")
            or report.get("repository") != digest(row.repository_url)
            or report.get("revision") != row.commit_hash
            or report.get("policy") != "manifest-advisory/1"
            or report.get("classification") != "ADVISORY_ONLY"):
        raise ValueError("scan report identity mismatch")
    data = report.get("facts")
    if not isinstance(data, list) or not 1 <= len(data) <= MAX_FACTS:
        raise ValueError("scan fact budget or empty evidence")
    facts = [Fact(**item) for item in data]
    if (len({fact.identity for fact in facts}) != len(facts)
            or any(f.repository != report["repository"] or f.revision != report["revision"] for f in facts)):
        raise ValueError("scan fact identity mismatch")
    with knowledge.db:
        knowledge.db.execute("BEGIN IMMEDIATE")
        if knowledge._review_policy() is None:
            raise ValueError("signed review policy required")
        if knowledge._seal() or knowledge.examples("validation"):
            raise ValueError("development frozen after validation seal or disclosure")
        knowledge.verify_scan_version(report.get("version"))
        expected = knowledge.evaluate(facts, report["version"])
        if expected["advisories"] != report.get("advisories") or expected.get("proposal") != report.get("proposal"):
            raise ValueError("scan advisory evaluation mismatch")
        # Reserve exact repository/source identities as development even before
        # review, so exposed scan evidence cannot become a managed holdout.
        knowledge._register_experiment()
        keys = {("repository", f.repository) for f in facts}
        keys.update(("source", f.source_digest) for f in facts)
        for kind, value in sorted(keys):
            existing = knowledge.db.execute(
                "SELECT partition FROM registry_evidence WHERE owner=? AND kind=? AND value=?",
                (owner, kind, value)).fetchone()
            if existing and existing[0] != "development":
                raise ValueError("scan evidence overlaps an existing experiment holdout")
            if existing is None:
                knowledge.db.execute("INSERT INTO registry_evidence VALUES (?,?,?,?,?)",
                    (owner, kind, value, "development", knowledge.scope))
        identity = report["report_digest"]
        origin = (owner, knowledge.scope, identity, scan_id)
        exists = knowledge.db.execute(
            "SELECT 1 FROM scan_capture_origins WHERE owner=? AND scope=? AND report=? AND scan_id=?",
            origin).fetchone()
        if not exists:
            count = knowledge.db.execute(
                "SELECT count(*) FROM scan_capture_origins WHERE owner=?", (owner,)).fetchone()[0]
            if count >= MAX_CAPTURES:
                raise ValueError("scan origin budget exceeded")
            knowledge._store_capture(report)
            knowledge.db.execute("INSERT INTO scan_capture_origins VALUES (?,?,?,?)", origin)
        else:
            knowledge._store_capture(report)
    return {"report_digest": identity, "scan_id": scan_id, "fact_count": len(facts),
            "partition": "development", "review_required": True}
