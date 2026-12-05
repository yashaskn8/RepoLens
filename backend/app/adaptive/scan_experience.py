"""Import operator-authorized, completed application scan evidence for review.

This is an offline administrative boundary, not a user-facing API. The SQL
session is the trusted application store; caller-authored JSON is not accepted.
"""
from uuid import UUID

from sqlalchemy import or_, select

from app.adaptive.core import MAX_CAPTURES, VOCABULARY, VOCABULARIES, digest
from app.adaptive.reports import validate_report
from app.adaptive.scan_bridge import POLICY, scan_owner_scope
from app.models.scan import ScanModel
from app.schemas.enums import ScanStatus


def import_completed_scan(knowledge, session, *, owner_user_id: str, scan_id: str,
                          expected_vocabulary=None):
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
    if not row.commit_hash:
        raise ValueError("scan revision unavailable")
    validate_report(report, repository=digest(row.repository_url), revision=row.commit_hash)
    reports = [report]
    if "portfolio" in envelope:
        from app.adaptive.portfolio import validate_portfolio
        reports = validate_portfolio(envelope["portfolio"], primary=report)
    if expected_vocabulary is not None:
        matches = [component for component in reports
                   if component.get("vocabulary", VOCABULARY) == expected_vocabulary]
        if expected_vocabulary not in VOCABULARIES or len(matches) != 1:
            raise ValueError("scan vocabulary mismatch")
        report = matches[0]
    facts = validate_report(report)
    if not facts:
        raise ValueError("scan fact budget or empty evidence")
    with knowledge.db:
        knowledge.db.execute("BEGIN IMMEDIATE")
        if knowledge._review_policy() is None:
            raise ValueError("signed review policy required")
        if knowledge._seal() or knowledge.examples("validation"):
            raise ValueError("development frozen after validation seal or disclosure")
        disclosed = []
        for component in reports:
            component_facts = validate_report(component)
            knowledge.verify_scan_version(component.get("version"))
            active_vocabulary = knowledge.version_vocabulary(component["version"])
            if active_vocabulary is not None and component.get("vocabulary", VOCABULARY) != active_vocabulary:
                raise ValueError("scan approved vocabulary mismatch")
            expected = knowledge.evaluate(component_facts, component["version"])
            if expected["advisories"] != component.get("advisories") or expected.get("proposal") != component.get("proposal"):
                raise ValueError("scan advisory evaluation mismatch")
            disclosed.extend(component_facts)
        # All displayed profiles were disclosed together. Reserve every source
        # as development even when only one profile is captured for review.
        knowledge._register_experiment()
        keys = {("repository", report["repository"])}
        keys.update(("source", source) for f in disclosed for source in f.source_digests)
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
        previous = knowledge.db.execute(
            "SELECT report FROM scan_capture_origins WHERE owner=? AND scope=? AND scan_id=?",
            (owner, knowledge.scope, scan_id)).fetchall()
        if previous and previous != [(identity,)]:
            raise ValueError("completed scan origin changed")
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


MAX_IMPORT_BATCH = 16


def import_completed_batch(knowledge, session, *, owner_user_id, limit=8, vocabulary=None, after=None):
    """Discover a bounded batch of eligible, not-yet-imported completed scans.

    Durable origin records are the checkpoint: no timestamp cursor can skip
    a late-committed scan. The application session remains read-only. Each
    import rechecks eligibility and verifies the signed qualification.
    """
    owner = scan_owner_scope(owner_user_id)
    if knowledge.owner != owner or knowledge.experiment is None:
        raise ValueError("registry owner mismatch")
    if type(limit) is not int or not 1 <= limit <= MAX_IMPORT_BATCH:
        raise ValueError("invalid import batch limit")
    if vocabulary is not None and vocabulary not in VOCABULARIES:
        raise ValueError("invalid import vocabulary")
    if after is not None:
        after = str(UUID(after))
    with knowledge.db:
        knowledge.db.execute("BEGIN IMMEDIATE")
        knowledge._namespace_check()
        knowledge._require_unrevoked()
        if knowledge._review_policy() is None:
            raise ValueError("signed review policy required")
        if knowledge._seal() or knowledge.examples("validation"):
            raise ValueError("development frozen after validation seal or disclosure")
        imported = knowledge.db.execute(
            "SELECT DISTINCT scan_id FROM scan_capture_origins WHERE owner=? AND scope=? LIMIT ?",
            (owner, knowledge.scope, MAX_CAPTURES + 1)).fetchall()
        if len(imported) > MAX_CAPTURES:
            raise ValueError("scan origin budget exceeded")
    table = ScanModel.__table__
    # The JSON predicate is only a discovery optimization. The individual
    # import verifies every field again and cannot trust query eligibility.
    query = select(table.c.id).where(
        table.c.owner_user_id == owner_user_id,
        table.c.status == ScanStatus.COMPLETED.value,
        table.c.model_metadata["adaptive_analysis"]["status"].as_string() == "completed")
    if imported:
        query = query.where(table.c.id.not_in([row[0] for row in imported]))
    if vocabulary is not None:
        from sqlalchemy import and_
        from app.adaptive.portfolio import MAX_PROFILES
        envelope = table.c.model_metadata["adaptive_analysis"]
        components = [envelope["report"]]
        components.extend(envelope["portfolio"]["reports"][index] for index in range(1, MAX_PROFILES))
        predicates = []
        for component in components:
            profile = component["vocabulary"].as_string()
            match = or_(profile == VOCABULARY, profile.is_(None)) if vocabulary == VOCABULARY else profile == vocabulary
            predicates.append(and_(component["version"].as_integer().is_not(None), match))
        query = query.where(or_(*predicates))
    if after is not None:
        query = query.where(table.c.id > after)
    candidates = session.execute(query.order_by(table.c.id).limit(limit + 1)).scalars().all()
    results = []
    for scan_id in candidates[:limit]:
        try:
            result = import_completed_scan(knowledge, session, owner_user_id=owner_user_id, scan_id=scan_id,
                                           expected_vocabulary=vocabulary)
        except (ValueError, TypeError, KeyError):
            # Retain the candidate for retry. A failed or malformed report
            # must never be silently marked processed or become a label.
            results.append({"scan_id": scan_id, "status": "blocked"})
        else:
            results.append({**result, "status": "imported"})
    return {"selected": len(results), "imported": sum(r["status"] == "imported" for r in results),
            "blocked": sum(r["status"] == "blocked" for r in results),
            "more_candidates": len(candidates) > limit, "results": results,
            "next_after": candidates[limit - 1] if len(candidates) > limit else None}
