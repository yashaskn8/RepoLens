"""One-shot, signed final evaluation of pinned advisory knowledge.

An external custodian must actually control fresh labels and repository families.
A distinct key and a commitment are mechanical checks, not proof of independence.
No learning, finding publication, rule activation or target code execution occurs.
"""
import json

from app.adaptive.core import (_check_hex, _checked, assess, canonical, digest,
                               REVISION, FLOW_VOCABULARIES)
from app.adaptive.experience import public_key, verify_statement
from app.adaptive.keyring import load_history

MAX_FINAL_HOLDOUTS = 16


def _custodian(knowledge):
    row = knowledge.db.execute("SELECT public_key FROM holdout_custodians WHERE owner=?",
                                (knowledge.owner,)).fetchone()
    if row is None:
        raise ValueError("final holdout custodian required")
    if any(row[0] in keys.values() for keys in load_history(knowledge)):
        raise ValueError("custodian must be separate from learning roles")
    return row[0]


def enroll_custodian(knowledge, key):
    """Operator-pinned public trust root; enrollment does not prove independence."""
    public_key(key)
    if knowledge.experiment is None:
        raise ValueError("managed experiment required")
    with knowledge.db:
        knowledge.db.execute("BEGIN IMMEDIATE")
        knowledge._namespace_check()
        knowledge._require_unrevoked()
        history = load_history(knowledge)
        if set(history[-1]) != {"development", "validation", "approval"}:
            raise ValueError("enrolled learning roles required")
        if any(key in keys.values() for keys in history):
            raise ValueError("custodian must be separate from learning roles")
        existing = knowledge.db.execute("SELECT public_key FROM holdout_custodians WHERE owner=?",
                                        (knowledge.owner,)).fetchone()
        if existing is not None:
            if existing[0] != key:
                raise ValueError("custodian already frozen")
            return
        knowledge.db.execute("INSERT INTO holdout_custodians VALUES (?,?)", (knowledge.owner, key))


def holdout_statement(*, owner, version, proposal, corpus, engine_revision, custody_evidence,
                      snapshot_digest=None):
    for value in (owner, proposal, corpus, custody_evidence):
        _check_hex(value)
    if type(version) is not int or not 1 <= version < 2**63:
        raise ValueError("invalid holdout version")
    if not isinstance(engine_revision, str) or not REVISION.fullmatch(engine_revision):
        raise ValueError("pinned engine revision required")
    statement = {"type": "repolens-adaptive-final-holdout/1", "owner": owner,
            "version": version, "proposal": proposal, "corpus": corpus,
            "engine_revision": engine_revision, "custody_evidence": custody_evidence}
    if snapshot_digest is not None:
        _check_hex(snapshot_digest)
        statement["type"] = "repolens-adaptive-snapshot-holdout/1"
        statement["snapshot_digest"] = snapshot_digest
    return statement


def _target(knowledge, statement):
    knowledge.verify_scan_version(statement["version"])
    version, scope, proposal, qualification = knowledge._registry_version(statement["version"])
    if proposal is None or proposal != statement["proposal"]:
        raise ValueError("holdout proposal mismatch")
    return knowledge._qualified_rule(proposal, qualification, scope)


def commit_holdout(knowledge, *, version, proposal, corpus, engine_revision,
                   custody_evidence, signature, snapshot_digest=None):
    if knowledge.experiment is None:
        raise ValueError("managed experiment required")
    statement = holdout_statement(owner=knowledge.owner, version=version, proposal=proposal,
        corpus=corpus, engine_revision=engine_revision, custody_evidence=custody_evidence,
        snapshot_digest=snapshot_digest)
    with knowledge.db:
        knowledge.db.execute("BEGIN IMMEDIATE")
        knowledge._namespace_check()
        knowledge._require_unrevoked()
        identity = verify_statement(_custodian(knowledge), statement, signature)
        _target(knowledge, statement)
        payload = canonical({"statement": statement, "signature": signature})
        row = knowledge.db.execute("SELECT commitment FROM final_holdouts WHERE owner=? AND id=?",
                                    (knowledge.owner, identity)).fetchone()
        if row is not None:
            if row[0] != payload:
                raise ValueError("holdout identity mismatch")
            return identity
        if knowledge.db.execute("SELECT 1 FROM final_holdouts WHERE owner=? AND (proposal=? OR corpus=?)",
                                (knowledge.owner, proposal, corpus)).fetchone():
            raise ValueError("final holdout already committed")
        if knowledge.db.execute("SELECT 1 FROM registry_seals WHERE owner=? AND validation_digest=?",
                                (knowledge.owner, corpus)).fetchone():
            raise ValueError("holdout corpus already committed")
        count = knowledge.db.execute("SELECT count(*) FROM final_holdouts WHERE owner=?",
                                     (knowledge.owner,)).fetchone()[0]
        if count >= MAX_FINAL_HOLDOUTS:
            raise ValueError("final holdout budget exceeded")
        knowledge.db.execute("INSERT INTO final_holdouts VALUES (?,?,?,?,?,NULL)",
                             (knowledge.owner, identity, proposal, corpus, payload))
        # Prevent the exact commitment from being repurposed as tuning evidence.
        knowledge.db.execute("INSERT INTO registry_seals VALUES (?,?,?)",
                             (knowledge.owner, corpus, identity))
        return identity


def _metrics(rule, examples):
    if rule is None:
        metrics = {"tp": 0, "fp": 0,
                   "tn": sum(e.label == "negative" for e in examples),
                   "fn": sum(e.label == "positive" for e in examples),
                   "ambiguous_matches": 0}
    else:
        metrics = assess(rule, examples)
    tp, fp, fn = (metrics[k] for k in ("tp", "fp", "fn"))
    def ratio(numerator, denominator):
        return numerator / denominator if denominator else None
    return {**metrics, "precision": ratio(tp, tp+fp), "recall": ratio(tp, tp+fn),
            "f1": ratio(2*tp, 2*tp+fp+fn)}


def evaluate_holdout(knowledge, identity, examples, *, engine_revision, snapshots=None):
    """Consume a signed commitment once. Persist metrics and reserve evidence IDs."""
    _check_hex(identity)
    if knowledge.experiment is None:
        raise ValueError("managed experiment required")
    examples = list(examples)
    _checked(examples, "validation")
    with knowledge.db:
        knowledge.db.execute("BEGIN IMMEDIATE")
        knowledge._namespace_check()
        knowledge._require_unrevoked()
        row = knowledge.db.execute("SELECT proposal,corpus,commitment,result FROM final_holdouts WHERE owner=? AND id=?",
                                    (knowledge.owner, identity)).fetchone()
        if row is None:
            raise ValueError("final holdout commitment unavailable")
        if row[3] is not None:
            raise ValueError("final holdout already evaluated")
        data = json.loads(row[2])
        statement = data["statement"]
        expected = holdout_statement(owner=knowledge.owner, version=statement["version"],
            proposal=row[0], corpus=row[1], engine_revision=statement["engine_revision"],
            custody_evidence=statement["custody_evidence"], snapshot_digest=statement.get("snapshot_digest"))
        if statement != expected or verify_statement(_custodian(knowledge), statement, data["signature"]) != identity:
            raise ValueError("final holdout signature mismatch")
        if engine_revision != statement["engine_revision"]:
            raise ValueError("holdout engine revision mismatch")
        if knowledge.corpus_digest(examples) != row[1]:
            raise ValueError("final holdout corpus mismatch")
        rule = _target(knowledge, statement)
        if any(e.fact.vocabulary != rule.vocabulary for e in examples):
            raise ValueError("holdout vocabulary mismatch")
        keys = {("repository", e.fact.repository) for e in examples}
        keys.update(("source", source) for e in examples for source in e.fact.source_digests)
        keys.update(("review", e.review_digest) for e in examples)
        snapshot_mode = "snapshot_digest" in statement
        if snapshot_mode != (snapshots is not None):
            raise ValueError("committed evaluation mode mismatch")
        if snapshot_mode:
            from app.adaptive.snapshot_holdout import prepare_snapshots, score_snapshots
            snapshots, reserved = prepare_snapshots(snapshots, examples, statement["snapshot_digest"])
            keys.update(reserved)
        for kind, value in sorted(keys):
            if knowledge.db.execute("SELECT 1 FROM registry_evidence WHERE owner=? AND kind=? AND value=?",
                                    (knowledge.owner, kind, value)).fetchone():
                raise ValueError("final holdout evidence already disclosed")
        for kind, value in sorted(keys):
            knowledge.db.execute("INSERT INTO registry_evidence VALUES (?,?,?,?,?)",
                (knowledge.owner, kind, value, "validation", identity))
        snapshot_result = score_snapshots(knowledge, statement, examples, snapshots) if snapshot_mode else None
        report = {"classification": "ADVISORY_EVALUATION_ONLY",
            "commitment": identity, "version": statement["version"], "proposal": row[0],
            "engine_revision": engine_revision, "corpus": row[1], "cases": len(examples),
            "repositories": len({e.fact.repository for e in examples}),
            "enabled": _metrics(rule, examples), "disabled": _metrics(None, examples),
            "unknown_facts": sum("unknown" in (e.fact.annotation, e.fact.returned) for e in examples),
            "explicit_unknown_abstentions": sum(rule.vocabulary in FLOW_VOCABULARIES
                and "unknown" in (e.fact.annotation, e.fact.returned) for e in examples),
            "independence": "external_custody_not_verified",
            "runtime_revision_attestation": "caller_supplied"}
        if snapshot_result is not None:
            report.update(snapshot_result)
        report["report_digest"] = digest(report)
        knowledge.db.execute("UPDATE final_holdouts SET result=? WHERE owner=? AND id=?",
                             (canonical(report), knowledge.owner, identity))
        return report


def read_holdout(knowledge, identity):
    _check_hex(identity)
    row = knowledge.db.execute("SELECT result FROM final_holdouts WHERE owner=? AND id=?",
                                (knowledge.owner, identity)).fetchone()
    if row is None or row[0] is None:
        raise ValueError("final holdout result unavailable")
    report = json.loads(row[0])
    if report.get("commitment") != identity or digest({k: v for k, v in report.items() if k != "report_digest"}) != report.get("report_digest"):
        raise ValueError("final holdout report mismatch")
    return report
