"""Externally attested repair outcomes for development-only learning.

Two separately enrolled roles must sign: validation attests the exact repair
outcome, development assigns the original observation's label. A signature
authenticates the attestation, not the actual execution or independence of
the verifier. No patch is applied and no finding or approval is created.
"""
from app.adaptive.core import _check_hex
from app.adaptive.experience import review_statement, verify_statement
from app.adaptive.keyring import key_for


def outcome_statement(*, owner, scope, report, fact, original_source,
                      candidate_source, handoff, verification_evidence, epoch=None):
    for identity in (owner, scope, report, fact, original_source, candidate_source,
                     handoff, verification_evidence):
        _check_hex(identity)
    if original_source == candidate_source:
        raise ValueError("repair outcome requires changed source")
    if epoch is not None and (type(epoch) is not int or not 1 <= epoch <= 32):
        raise ValueError("invalid key epoch")
    return {"type": "repolens-adaptive-verified-repair-outcome/1", "owner": owner,
            "scope": scope, "report": report, "fact": fact, "original_source": original_source,
            "candidate_source": candidate_source, "handoff": handoff,
            "verification_evidence": verification_evidence, "status": "verified", "epoch": epoch}


def feedback_statement(*, owner, scope, report, fact, label, partition, evidence, epoch=None):
    if partition != "development":
        raise ValueError("repair feedback is development only")
    return {**review_statement(owner=owner, scope=scope, report=report, fact=fact,
            label=label, partition=partition, evidence=evidence, epoch=epoch),
            "type": "repolens-adaptive-remediation-feedback/1"}


def verify_outcome(outcome, *, owner, scope, report, observation, history, current):
    if not isinstance(outcome, dict) or set(outcome) != {"statement", "signature"}:
        raise ValueError("invalid repair outcome envelope")
    statement = outcome["statement"]
    fields = {"type", "owner", "scope", "report", "fact", "original_source",
              "candidate_source", "handoff", "verification_evidence", "status", "epoch"}
    if not isinstance(statement, dict) or set(statement) != fields:
        raise ValueError("invalid repair outcome statement")
    expected = outcome_statement(owner=owner, scope=scope, report=report,
        fact=observation.identity, original_source=observation.source_digest,
        candidate_source=statement["candidate_source"], handoff=statement["handoff"],
        verification_evidence=statement["verification_evidence"], epoch=statement["epoch"])
    if statement != expected:
        raise ValueError("repair outcome identity mismatch")
    key = key_for(history, "validation", statement["epoch"], current=current)
    return verify_statement(key, statement, outcome["signature"])
