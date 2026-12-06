"""Bounded, operator-scheduled advancement of one signed learning experiment.

Acquisition, synthesis, and qualification may advance automatically. The
reviewer labels, validation seal, and activation remain separate explicit
authorities. A cycle never creates labels or activates a rule.
"""
from app.adaptive.core import (
    MAX_ACTIVATIONS,
    MAX_CAPTURES,
    MAX_EXAMPLES,
    MAX_RULES,
    VOCABULARY,
    VOCABULARIES,
    _checked,
)
from app.adaptive.keyring import load_history
from app.adaptive.scan_bridge import scan_owner_scope
from app.adaptive.scan_experience import import_completed_batch


def _read_state(knowledge, vocabulary):
    """Read signed evidence in one consistent snapshot; no registry writes."""
    with knowledge.db:
        knowledge.db.execute("BEGIN")
        knowledge._namespace_check()
        knowledge._require_unrevoked()
        if set(load_history(knowledge)[-1]) != {"development", "validation", "approval"}:
            raise ValueError("signed learning roles required")
        development = knowledge.examples("development")
        validation = knowledge.examples("validation")
        if any(e.fact.vocabulary != vocabulary for e in (*development, *validation)):
            raise ValueError("learning cycle vocabulary mismatch")
        seal = knowledge._seal()
        current = knowledge._registry_version(None)
        cursor = knowledge.db.execute(
            "SELECT vocabulary,after_id FROM learning_cycle_cursors WHERE scope=?",
            (knowledge.scope,)).fetchone()
        if cursor is not None and cursor[0] != vocabulary:
            raise ValueError("learning cycle vocabulary already pinned")
        return development, validation, seal, current, cursor[1] if cursor else None


def _read_capacity(knowledge, development, validation):
    base = {
        "development_exhausted": len(development) >= MAX_EXAMPLES,
        "validation_exhausted": len(validation) >= MAX_EXAMPLES,
    }
    db = getattr(knowledge, "db", None)
    if db is None:
        return base
    experiments_used = db.execute(
        "SELECT count(*) FROM registry_experiments WHERE owner=?",
        (knowledge.owner,),
    ).fetchone()[0]
    activations_used = db.execute(
        "SELECT count(*) FROM registry_versions WHERE owner=?",
        (knowledge.owner,),
    ).fetchone()[0]
    captures_used = db.execute(
        "SELECT count(*) FROM captured_reports WHERE owner=?",
        (knowledge.owner,),
    ).fetchone()[0]
    return {
        **base,
        "experiments_remaining": max(0, MAX_RULES - experiments_used),
        "active_activations_remaining": max(0, MAX_ACTIVATIONS - 1 - activations_used),
        "captures_remaining": max(0, MAX_CAPTURES - captures_used),
    }


def advance_learning_cycle(knowledge, session, *, owner_user_id, vocabulary, limit=8):
    """Advance at most one bounded batch and one synthesis/qualification.

    Safe to run repeatedly from an operator-owned scheduler. Do not expose this
    operation to repository content or unauthenticated application clients.
    """
    if knowledge.experiment is None or knowledge.owner != scan_owner_scope(owner_user_id):
        raise ValueError("registry owner mismatch")
    if vocabulary not in VOCABULARIES:
        raise ValueError("invalid learning cycle vocabulary")
    development, validation, seal, current, after = _read_state(knowledge, vocabulary)
    report = {"policy": "adaptive-learning-cycle/1", "experiment": knowledge.experiment,
              "vocabulary": vocabulary, "activation": "explicit_signed_approval_required"}

    def state(name, **fields):
        return {**report, "status": name, "development_count": len(development),
                "validation_count": len(validation),
                "development_capacity_remaining": MAX_EXAMPLES - len(development),
                "validation_capacity_remaining": MAX_EXAMPLES - len(validation),
                "registry_capacity": _read_capacity(knowledge, development, validation), **fields}

    if seal:
        if knowledge.corpus_digest(validation) != seal[1]:
            return state("awaiting_validation_reviews", proposal=seal[0])
        qualification = knowledge.validate(seal[0])
        if not qualification["passed"]:
            return state("rejected_requires_fresh_experiment", qualification=qualification)
        with knowledge.db:
            knowledge.db.execute("BEGIN")
            current = knowledge._registry_version(None)
            if current is not None:
                knowledge.verify_scan_version(current[0])
            if (current and current[2] == seal[0]
                    and current[3] == qualification["qualification_digest"]):
                return state("active", qualification=qualification, version=current[0])
            if current and current[2] is not None:
                if knowledge.version_vocabulary(current[0]) == vocabulary:
                    from app.adaptive.improvement import compare_qualified
                    comparison = compare_qualified(knowledge, scope=knowledge.scope,
                        proposal=seal[0], qualification=qualification["qualification_digest"],
                        baseline_version=current[0])
                    if not comparison["accepted"]:
                        return state("no_significant_improvement", qualification=qualification,
                                     comparison=comparison)
                    return state("awaiting_signed_advance", qualification=qualification,
                                 comparison=comparison)
        return state("awaiting_signed_approval", qualification=qualification)

    if validation:
        raise ValueError("unsealed validation evidence")
    if len(development) >= MAX_EXAMPLES:
        # A full development corpus can still yield a candidate, but must not
        # collect additional captures it cannot accommodate as reviewed facts.
        _checked(development, "development")
        proposal = knowledge.propose()
        if proposal is None:
            return state("development_capacity_exhausted")
        return state("awaiting_validation_seal", proposal=proposal)
    if session is None:
        raise ValueError("application read session required")
    # Advance the discovery cursor even past blocked entries; wrap on exhaustion.
    # Origins, not cursor state, determine idempotency. Late commits are found
    # on the next traversal. Cursor changes are only a scheduling optimization.
    batch = import_completed_batch(knowledge, session, owner_user_id=owner_user_id,
                                   limit=limit, vocabulary=vocabulary, after=after)
    with knowledge.db:
        knowledge.db.execute("BEGIN IMMEDIATE")
        knowledge._register_experiment()
        existing = knowledge.db.execute(
            "SELECT vocabulary,after_id FROM learning_cycle_cursors WHERE scope=?",
            (knowledge.scope,)).fetchone()
        if existing is not None and existing[0] != vocabulary:
            raise ValueError("learning cycle vocabulary already pinned")
        if existing is None:
            knowledge.db.execute("INSERT INTO learning_cycle_cursors VALUES (?,?,?)",
                                 (knowledge.scope, vocabulary, batch["next_after"]))
        elif existing[1] == after:
            knowledge.db.execute("UPDATE learning_cycle_cursors SET after_id=? WHERE scope=?",
                                 (batch["next_after"], knowledge.scope))
    development, validation, seal, current, _ = _read_state(knowledge, vocabulary)
    if seal:
        return state("validation_sealed_concurrently", proposal=seal[0], acquisition=batch)
    # Do not convert malformed or unverified observations into a wait state.
    counts = {label: sum(e.label == label for e in development)
              for label in ("positive", "negative", "ambiguous")}
    if (counts["positive"] < 2 or counts["negative"] < 2 or counts["ambiguous"] < 1
            or len({e.fact.repository for e in development}) < 2):
        return state("awaiting_development_reviews", acquisition=batch, labels=counts)
    _checked(development, "development")
    proposal = knowledge.propose()
    if proposal is None:
        return state("no_supported_candidate", acquisition=batch, labels=counts)
    return state("awaiting_validation_seal", acquisition=batch, labels=counts,
                 proposal=proposal)
