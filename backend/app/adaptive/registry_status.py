"""Authenticated-owner registry status projection.

The application remains a read-only consumer of separately provisioned
authority. This view contains no private paths, raw labels, keys or receipts.
"""
from pathlib import Path
import sqlite3

from app.adaptive.core import LocalKnowledge, MAX_RULES, MAX_EXAMPLES, _check_hex, digest
from app.adaptive.checkpoint import require_checkpoint
from app.adaptive.keyring import load_history
from app.adaptive.scan_bridge import scan_owner_scope
from app.ingestion.manifest import _is_link_or_reparse_point


def _state(status, **fields):
    return {"classification": "ADVISORY_REGISTRY_STATUS_ONLY", "status": status,
            "administration": "operator_signed_cli", **fields}


def registry_status(*, directory, checkpoint_directory, require_external_checkpoint, owner_user_id):
    if not directory:
        return _state("disabled")
    db = None
    try:
        owner = scan_owner_scope(owner_user_id)
        root = Path(directory)
        if not root.is_absolute() or _is_link_or_reparse_point(str(root)):
            raise ValueError("invalid registry location")
        root = root.resolve(strict=True)
        path = root / (owner + ".sqlite3")
        if not root.is_dir() or _is_link_or_reparse_point(str(path)) or not path.is_file():
            raise ValueError("registry unavailable")
        if path.resolve(strict=True).parent != root:
            raise ValueError("invalid registry path")
        db = LocalKnowledge(path, owner, digest("status-reader/1"), read_only=True)
        db.db.execute("BEGIN")
        if db.is_revoked():
            return _state("revoked")
        if require_external_checkpoint and not checkpoint_directory:
            return _state("unavailable")
        if checkpoint_directory:
            require_checkpoint(db, checkpoint_directory, registry_root=root, workspace_root=None)
        current = db._registry_version(None)
        history = load_history(db)
        if current is not None:
            db.verify_scan_version(current[0])
        version = current[0] if current else None
        vocabulary = db.version_vocabulary(version)
        rows = db.db.execute(
            "SELECT experiment,scope FROM registry_experiments WHERE owner=? ORDER BY experiment LIMIT ?",
            (owner, MAX_RULES+1)).fetchall()
        if len(rows) > MAX_RULES:
            raise ValueError("experiment budget exceeded")
        experiments = []
        for experiment, scope in rows:
            _check_hex(experiment)
            if scope != digest(["experiment/1", owner, experiment]):
                raise ValueError("invalid experiment identity")
            counts = {}
            for partition in ("development", "validation"):
                count = db.db.execute(
                    "SELECT count(*) FROM observations WHERE scope=? AND partition=?",
                    (scope, partition)).fetchone()[0]
                if not 0 <= count <= MAX_EXAMPLES:
                    raise ValueError("observation budget exceeded")
                counts[partition] = count
            seal = db.db.execute("SELECT proposal FROM validation_seals WHERE scope=?",
                                 (scope,)).fetchone()
            qualified = False
            if seal:
                qualification = db.db.execute(
                    "SELECT qualification_digest FROM qualifications WHERE scope=? AND rule_id=?",
                    (scope, seal[0])).fetchone()
                if qualification:
                    try:
                        db._qualified_rule(seal[0], qualification[0], scope)
                        qualified = True
                    except (ValueError, KeyError, TypeError):
                        qualified = False
            experiments.append({"experiment": experiment, "development_count": counts["development"],
                "validation_count": counts["validation"], "sealed": seal is not None,
                "recorded_qualification_passed": qualified,
                "current": bool(current and current[2] is not None and current[1] == scope)})
        return _state("available", version=version, vocabulary=vocabulary,
            active=vocabulary is not None, current_authority_verified=current is not None,
            externally_anchored=bool(checkpoint_directory), key_epoch=len(history)-1,
            roles_enrolled=sorted(history[-1]), experiments=experiments)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, sqlite3.Error):
        return _state("unavailable")
    finally:
        if db is not None:
            db.close()
