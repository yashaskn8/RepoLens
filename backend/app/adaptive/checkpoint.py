"""External, operator-pinned adaptive authority checkpoint.

The checkpoint file is trusted only when provisioned outside the registry and
repository workspaces by a separately authorized operator. It detects rollback
of the anchored authority history, not rollback of arbitrary development data.
"""
import json
from pathlib import Path

from app.adaptive.core import MAX_ACTIVATIONS, digest
from app.adaptive.keyring import MAX_ROTATIONS, load_history
from app.ingestion.manifest import _is_link_or_reparse_point

MAX_CHECKPOINT_BYTES = 4096
POLICY = "adaptive-authority-checkpoint/1"


def _rows(knowledge, query, limit):
    # Hash receipt payloads individually; do not retain arbitrarily large rows.
    result = []
    for row in knowledge.db.execute(query, (knowledge.owner, limit + 1)):
        if len(result) >= limit:
            raise ValueError("checkpoint history budget exceeded")
        values = []
        for value in row:
            if isinstance(value, str):
                if len(value) > MAX_CHECKPOINT_BYTES:
                    raise ValueError("checkpoint field budget exceeded")
                values.append(digest(value))
            else:
                values.append(value)
        result.append(values)
    return result


def authority_checkpoint(knowledge):
    """Export an exact authority snapshot inside an existing SQLite transaction."""
    if knowledge.experiment is None or not knowledge.db.in_transaction:
        raise ValueError("managed registry read snapshot required")
    knowledge._namespace_check()
    history = load_history(knowledge)
    if set(history[-1]) != {"development", "validation", "approval"}:
        raise ValueError("enrolled authority required")
    current = knowledge._registry_version(None)
    revoked = knowledge.is_revoked()
    if current is not None and not revoked:
        knowledge.verify_scan_version(current[0])
    state = {
        "keys": history,
        "versions": _rows(knowledge,
            "SELECT version,scope,rule_id,qualification_digest,approval_digest FROM registry_versions "
            "WHERE owner=? ORDER BY version LIMIT ?", MAX_ACTIVATIONS + 1),
        "approvals": _rows(knowledge,
            "SELECT version,id,payload FROM approval_receipts WHERE owner=? ORDER BY version LIMIT ?",
            MAX_ACTIVATIONS + 1),
        "rotations": _rows(knowledge,
            "SELECT epoch,id,payload FROM policy_rotations WHERE owner=? ORDER BY epoch LIMIT ?",
            MAX_ROTATIONS) if knowledge._has_table("policy_rotations") else [],
        "revocations": _rows(knowledge,
            "SELECT id,payload FROM policy_revocations WHERE owner=? LIMIT ?", 1)
            if knowledge._has_table("policy_revocations") else [],
        "custodian": _rows(knowledge,
            "SELECT public_key FROM holdout_custodians WHERE owner=? LIMIT ?", 1)
            if knowledge._has_table("holdout_custodians") else [],
    }
    return {"policy": POLICY, "owner": knowledge.owner,
            "version": current[0] if current else None, "epoch": len(history) - 1,
            "revoked": revoked, "authority_digest": digest(state)}


def require_checkpoint(knowledge, directory, *, registry_root, workspace_root):
    """Compare against a separately mounted, read-only operator checkpoint."""
    root = Path(directory)
    if not root.is_absolute() or _is_link_or_reparse_point(str(root)):
        raise ValueError("invalid checkpoint directory")
    root = root.resolve(strict=True)
    if (not root.is_dir() or (workspace_root is not None and (
            root.is_relative_to(workspace_root) or workspace_root.is_relative_to(root)))
            or root.is_relative_to(registry_root) or registry_root.is_relative_to(root)):
        raise ValueError("checkpoint directory must be separate")
    path = root / (knowledge.owner + ".json")
    if (_is_link_or_reparse_point(str(path)) or not path.is_file()
            or path.resolve(strict=True).parent != root):
        raise ValueError("checkpoint not provisioned")
    with path.open("rb") as stream:
        raw = stream.read(MAX_CHECKPOINT_BYTES + 1)
    if len(raw) > MAX_CHECKPOINT_BYTES:
        raise ValueError("checkpoint budget exceeded")
    expected = json.loads(raw)
    actual = authority_checkpoint(knowledge)
    # Compare canonical encodings to distinguish JSON booleans from integers.
    if digest(expected) != digest(actual):
        raise ValueError("authority checkpoint mismatch")
    return actual
