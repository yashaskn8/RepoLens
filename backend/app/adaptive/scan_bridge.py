"""Opt-in scan worker bridge; advisory output is never scanner evidence.

The server operator provisions per-owner SQLite registries outside workspaces.
No HTTP request controls database paths, reviewer keys or experiment identity.
"""
from pathlib import Path
import sqlite3

from app.adaptive.core import LocalKnowledge, VOCABULARIES, digest
from app.adaptive.reports import validate_report
from app.adaptive.repository import analyze_manifest
from app.ingestion.manifest import _is_link_or_reparse_point

POLICY = "scan-advisory/1"


def scan_owner_scope(owner_user_id: str) -> str:
    if not isinstance(owner_user_id, str) or not owner_user_id.strip():
        raise ValueError("scan owner required")
    return digest(["scan-owner/1", owner_user_id])


def _status(state, reason):
    return {"policy": POLICY, "classification": "ADVISORY_ONLY",
            "status": state, "reason": reason}


def analyze_scan_advisories(*, directory, owner_user_id, workspace, manifest,
                            previous=None, checkpoint_directory="", require_external_checkpoint=False,
                            collection_vocabulary="", multilingual_portfolio=False,
                            use_semantic_cache=False, cache_stats=None):
    """Read only a server-provisioned owner registry; pin one approved version.

    A persisted successful report is replayed instead of silently refreshing a
    historical scan after a registry update. No user-facing write API is added.
    """
    if not directory:
        return _status("disabled", "not_configured")
    if not owner_user_id:
        return _status("unavailable", "owner_required")
    owner = scan_owner_scope(owner_user_id)
    repository = digest(manifest.repository_url)
    revision = manifest.commit_sha or manifest.commit_hash
    if isinstance(previous, dict) and previous.get("status") == "completed":
        try:
            report = previous["report"]
            if (previous["policy"] != POLICY or previous["owner"] != owner
                    or previous.get("classification") != "ADVISORY_ONLY"):
                raise ValueError("historical report mismatch")
            validate_report(report, repository=repository, revision=revision)
            if report["version"] is None:
                raise ValueError("historical report has no approved version")
            if "portfolio" in previous:
                from app.adaptive.portfolio import validate_portfolio
                validate_portfolio(previous["portfolio"], primary=report)
            return previous
        except (KeyError, TypeError, ValueError):
            return _status("unavailable", "historical_report_invalid")
    db = None
    try:
        root = Path(directory)
        if not root.is_absolute() or _is_link_or_reparse_point(str(root)):
            return _status("unavailable", "invalid_registry_directory")
        root = root.resolve(strict=True)
        workspace_root = Path(workspace).resolve(strict=True)
        if not root.is_dir() or root.is_relative_to(workspace_root):
            return _status("unavailable", "invalid_registry_directory")
        path = root / (owner + ".sqlite3")
        if _is_link_or_reparse_point(str(path)) or not path.is_file():
            return _status("unavailable", "registry_not_provisioned")
        if path.resolve(strict=True).parent != root:
            return _status("unavailable", "invalid_registry_path")
        db = LocalKnowledge(path, owner, digest("scan-reader/1"), read_only=True)
        # Hold a read snapshot across version selection and evaluation.
        db.db.execute("BEGIN")
        if db.is_revoked():
            return _status("disabled", "policy_revoked")
        if (require_external_checkpoint or multilingual_portfolio) and not checkpoint_directory:
            return _status("unavailable", "authority_checkpoint_required")
        if checkpoint_directory:
            from app.adaptive.checkpoint import require_checkpoint
            try:
                require_checkpoint(db, checkpoint_directory, registry_root=root,
                                   workspace_root=workspace_root)
            except (OSError, ValueError, TypeError, KeyError, sqlite3.Error):
                return _status("unavailable", "authority_checkpoint_invalid")
        pinned = db.evaluate([])
        if pinned["version"] is None:
            return _status("disabled", "no_approved_version")
        db.verify_scan_version(pinned["version"])
        # A signed disabled version may collect development observations in a
        # new vocabulary. It cannot produce learned advisories. A live rule
        # always retains its exact approved vocabulary.
        if collection_vocabulary and collection_vocabulary not in VOCABULARIES:
            return _status("unavailable", "invalid_collection_vocabulary")
        vocabulary = None
        if pinned.get("proposal") is None and collection_vocabulary:
            vocabulary = collection_vocabulary
        cache = None
        if use_semantic_cache:
            from app.adaptive.semantic_cache import process_cache
            cache = process_cache()
        if multilingual_portfolio and pinned.get("proposal") is not None:
            from app.adaptive.portfolio import analyze_portfolio, read_attestation
            portfolio = analyze_portfolio(db, workspace, manifest,
                                          attestation=read_attestation(checkpoint_directory, owner),
                                          semantic_cache=cache, cache_stats=cache_stats)
            report = portfolio["reports"][0]
            validate_report(report, repository=repository, revision=revision)
            return {"policy": POLICY, "classification": "ADVISORY_ONLY", "status": "completed",
                    "owner": owner, "report": report, "portfolio": portfolio}
        report = analyze_manifest(db, workspace, manifest, version=pinned["version"],
                                  vocabulary=vocabulary, semantic_cache=cache, cache_stats=cache_stats)
        validate_report(report, repository=repository, revision=revision)
        return {"policy": POLICY, "classification": "ADVISORY_ONLY", "status": "completed",
                "owner": owner, "report": report}
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, sqlite3.Error):
        return _status("unavailable", "registry_or_snapshot_invalid")
    finally:
        if db is not None:
            db.close()
