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


def review_statement(*, owner, scope, report, fact, label, partition, evidence):
    for value in (owner, scope, report, fact, evidence):
        _check_hex(value)
    if label not in {"positive", "negative", "ambiguous"}:
        raise ValueError("invalid reviewed label")
    if partition not in {"development", "validation"}:
        raise ValueError("invalid partition")
    return {"type": "repolens-adaptive-review/1", "owner": owner, "scope": scope,
            "report": report, "fact": fact, "label": label,
            "partition": partition, "evidence": evidence}


def verify_statement(key, statement, signature):
    if (not isinstance(signature, str) or len(signature) != 128
            or any(c not in "0123456789abcdef" for c in signature)):
        raise ValueError("invalid review signature")
    try:
        public_key(key).verify(bytes.fromhex(signature), canonical(statement).encode("ascii"))
    except InvalidSignature as exc:
        raise ValueError("invalid review signature") from exc
    return digest({"statement": statement, "signature": signature})
