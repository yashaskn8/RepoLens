"""Bounded, signed key history for the operator-provisioned adaptive registry.

Original enrollment keys remain trust roots. Two unaffected current role keys
and the replacement key sign each transition. Historical evidence is verified
against its original epoch, never against a caller-selected arbitrary key.
"""
import json

from app.adaptive.core import _check_hex, canonical, digest
from app.adaptive.experience import public_key, verify_statement

ROLES = ("development", "validation", "approval")
MAX_ROTATIONS = 32


def rotation_statement(*, owner, expected_epoch, role, replacement, evidence):
    _check_hex(owner)
    _check_hex(evidence)
    public_key(replacement)
    if type(expected_epoch) is not int or not 0 <= expected_epoch < MAX_ROTATIONS:
        raise ValueError("invalid rotation epoch")
    if role not in ROLES:
        raise ValueError("invalid rotation role")
    return {"type": "repolens-adaptive-key-rotation/1", "owner": owner,
            "expected_epoch": expected_epoch, "role": role,
            "replacement": replacement, "evidence": evidence}


def _transition(keys, used, statement, signatures):
    role = statement["role"]
    replacement = statement["replacement"]
    if set(keys) != set(ROLES) or len(set(keys.values())) != 3:
        raise ValueError("three distinct enrolled keys required")
    if replacement in used:
        raise ValueError("replacement key must be new to this owner")
    unaffected = set(ROLES) - {role}
    if not isinstance(signatures, dict) or set(signatures) != unaffected | {"replacement"}:
        raise ValueError("two unaffected roles and replacement proof required")
    for signer in sorted(unaffected):
        verify_statement(keys[signer], statement, signatures[signer])
    verify_statement(replacement, statement, signatures["replacement"])
    return {**keys, role: replacement}


def load_history(knowledge):
    policy = knowledge._review_policy()
    if policy is None:
        return [{}]
    keys = dict(zip(ROLES[:2], policy))
    approver = knowledge.db.execute("SELECT approval_key FROM approval_policies WHERE owner=?",
                                    (knowledge.owner,)).fetchone()
    if approver is not None:
        keys["approval"] = approver[0]
    for key in keys.values():
        public_key(key)
    if len(set(keys.values())) != len(keys):
        raise ValueError("distinct enrolled keys required")
    history = [keys]
    if not knowledge._has_table("policy_rotations"):
        return history
    rows = knowledge.db.execute(
        "SELECT epoch,id,payload FROM policy_rotations WHERE owner=? ORDER BY epoch LIMIT ?",
        (knowledge.owner, MAX_ROTATIONS + 1)).fetchall()
    if len(rows) > MAX_ROTATIONS:
        raise ValueError("rotation history budget exceeded")
    used = set(keys.values())
    for epoch, identity, payload in rows:
        data = json.loads(payload)
        statement = data["statement"]
        signatures = data["signatures"]
        expected = rotation_statement(owner=knowledge.owner, expected_epoch=len(history)-1,
            role=statement["role"], replacement=statement["replacement"], evidence=statement["evidence"])
        if (epoch != len(history) or data != {"statement": statement, "signatures": signatures}
                or statement != expected or digest(data) != identity):
            raise ValueError("rotation history mismatch")
        keys = _transition(keys, used, statement, signatures)
        used.add(statement["replacement"])
        history.append(keys)
    return history


def key_for(history, role, epoch, *, current=False):
    index = 0 if epoch is None else epoch
    if (type(index) is not int or not 0 <= index < len(history)
            or (epoch is not None and index == 0)):
        raise ValueError("unknown key epoch")
    if current and index != len(history)-1:
        raise ValueError("stale key epoch")
    if role not in history[index]:
        raise ValueError("role key unavailable")
    return history[index][role]


def rotate(knowledge, *, expected_epoch, role, replacement, evidence, signatures):
    if knowledge.experiment is None:
        raise ValueError("managed experiment required")
    statement = rotation_statement(owner=knowledge.owner, expected_epoch=expected_epoch,
                                   role=role, replacement=replacement, evidence=evidence)
    with knowledge.db:
        knowledge.db.execute("BEGIN IMMEDIATE")
        knowledge._namespace_check()
        knowledge._require_unrevoked()
        history = load_history(knowledge)
        if expected_epoch != len(history)-1:
            raise ValueError("stale rotation epoch")
        used = {key for keys in history for key in keys.values()}
        if knowledge._has_table("holdout_custodians"):
            custodian = knowledge.db.execute("SELECT public_key FROM holdout_custodians WHERE owner=?",
                                             (knowledge.owner,)).fetchone()
            if custodian is not None:
                used.add(custodian[0])
        _transition(history[-1], used, statement, signatures)
        payload = {"statement": statement, "signatures": signatures}
        identity = digest(payload)
        knowledge.db.execute("INSERT INTO policy_rotations VALUES (?,?,?,?)",
                             (knowledge.owner, expected_epoch+1, identity, canonical(payload)))
        return {"epoch": expected_epoch+1, "rotation": identity}
