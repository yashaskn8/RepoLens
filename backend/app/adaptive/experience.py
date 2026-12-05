"""Detached, domain-separated review attestations for the local adaptive registry.

Keys are explicitly enrolled by the trusted operator. No private keys are stored.
This is not HTTP authentication or a claim of independent reviewer custody.
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from app.adaptive.core import _check_hex, canonical, digest


def public_key(value):
    _check_hex(value)
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(value))


def _epoch_statement(statement, epoch):
    # Existing signatures have exactly their original canonical byte representation.
    if epoch is None:
        return statement
    if type(epoch) is not int or not 1 <= epoch <= 32:
        raise ValueError("invalid key epoch")
    return {**statement, "type": statement["type"].replace("/1", "/2"), "epoch": epoch}


def review_statement(*, owner, scope, report, fact, label, partition, evidence, epoch=None):
    for value in (owner, scope, report, fact, evidence):
        _check_hex(value)
    if label not in {"positive", "negative", "ambiguous"}:
        raise ValueError("invalid reviewed label")
    if partition not in {"development", "validation"}:
        raise ValueError("invalid partition")
    return _epoch_statement({"type": "repolens-adaptive-review/1", "owner": owner, "scope": scope,
            "report": report, "fact": fact, "label": label,
            "partition": partition, "evidence": evidence}, epoch)


def verify_statement(key, statement, signature):
    if (not isinstance(signature, str) or len(signature) != 128
            or any(c not in "0123456789abcdef" for c in signature)):
        raise ValueError("invalid review signature")
    try:
        public_key(key).verify(bytes.fromhex(signature), canonical(statement).encode("ascii"))
    except InvalidSignature as exc:
        raise ValueError("invalid review signature") from exc
    return digest({"statement": statement, "signature": signature})


def approval_statement(*, owner, scope, action, expected_version, proposal,
                       qualification, target_version, evidence, epoch=None):
    """Canonical, domain-separated authorization of one registry transition."""
    for value in (owner, scope, evidence):
        _check_hex(value)
    for version in (expected_version, target_version):
        if version is not None and (type(version) is not int or not 1 <= version < 2**63):
            raise ValueError("invalid approval version")
    if action in {"activate", "advance"}:
        _check_hex(proposal)
        _check_hex(qualification)
        if action == "advance" and expected_version is None:
            raise ValueError("active baseline version required")
        if target_version is not None:
            raise ValueError("unexpected rollback target")
    elif action == "rollback":
        if target_version is None or proposal is not None or qualification is not None:
            raise ValueError("invalid rollback approval")
    elif action == "disable":
        if any(x is not None for x in (proposal, qualification, target_version)):
            raise ValueError("invalid disable approval")
    else:
        raise ValueError("unsupported approval action")
    return _epoch_statement({"type": "repolens-adaptive-approval/1", "owner": owner, "scope": scope,
            "action": action, "expected_version": expected_version, "proposal": proposal,
            "qualification": qualification, "target_version": target_version,
            "evidence": evidence}, epoch)


def revocation_statement(*, owner, expected_version, evidence, epoch=None):
    """Owner-wide emergency freeze, authorized by two distinct enrolled roles."""
    _check_hex(owner)
    _check_hex(evidence)
    if expected_version is not None and (type(expected_version) is not int or not 1 <= expected_version < 2**63):
        raise ValueError("invalid revocation version")
    return _epoch_statement({"type": "repolens-adaptive-revocation/1", "owner": owner,
            "expected_version": expected_version, "evidence": evidence}, epoch)
