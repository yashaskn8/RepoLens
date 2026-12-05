"""Opt-in scan worker bridge; advisory output is never scanner evidence.

The server operator provisions per-owner SQLite registries outside workspaces.
No HTTP request controls database paths, reviewer keys or experiment identity.
"""
import os
from pathlib import Path
import re
import sqlite3
import stat

from app.adaptive.core import LocalKnowledge, digest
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


def _read_external_anchor(directory, owner, registry_root, workspace_root):
    from app.execution.isolated_scan import _bounded_file

    root = Path(directory)
    if (os.name != "posix" or os.geteuid() == 0 or not root.is_absolute() or root != root.resolve(strict=True)
            or any(root.is_relative_to(other) or other.is_relative_to(root)
                   for other in (registry_root, workspace_root))):
        raise ValueError("external registry anchor requires a separate canonical directory")
    for ancestor in (root, *root.parents):
        info = ancestor.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("external registry anchor directory is not protected")
    data = _bounded_file(root / (owner + ".sha256"), 65, root_owned=True)
    if not re.fullmatch(rb"[0-9a-f]{64}\n?", data):
        raise ValueError("invalid external registry anchor")
    return data.rstrip(b"\n").decode("ascii")


def analyze_scan_advisories(*, directory, owner_user_id, workspace, manifest,
                            previous=None, require_anchor=False, anchor_directory=""):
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
            return previous
        except (KeyError, TypeError, ValueError):
            return _status("unavailable", "historical_report_invalid")
    if require_anchor and not anchor_directory:
        return _status("unavailable", "registry_anchor_required")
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
        pinned = db.evaluate([])
        if pinned["version"] is None:
            return _status("disabled", "no_approved_version")
        anchor = None
        if anchor_directory:
            anchor = _read_external_anchor(anchor_directory, owner, root, workspace_root)
            if db.registry_anchor() != anchor:
                return _status("unavailable", "registry_anchor_mismatch")
        else:
            db.verify_scan_version(pinned["version"])
        report = analyze_manifest(db, workspace, manifest, version=pinned["version"])
        if anchor is not None and anchor != _read_external_anchor(anchor_directory, owner, root, workspace_root):
            return _status("unavailable", "registry_anchor_changed")
        validate_report(report, repository=repository, revision=revision)
        return {"policy": POLICY, "classification": "ADVISORY_ONLY", "status": "completed",
                "owner": owner, "report": report}
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, sqlite3.Error):
        return _status("unavailable", "registry_or_snapshot_invalid")
    finally:
        if db is not None:
            db.close()
