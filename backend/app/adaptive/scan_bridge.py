"""Opt-in scan worker bridge; advisory output is never scanner evidence.

The server operator provisions per-owner SQLite registries outside workspaces.
No HTTP request controls database paths, reviewer keys or experiment identity.
"""
import json
from pathlib import Path
import sqlite3

from app.adaptive.core import LocalKnowledge, MAX_CAPTURE_BYTES, digest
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
                            previous=None):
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
            payload = {k: v for k, v in report.items() if k != "report_digest"}
            if (previous["policy"] != POLICY or previous["owner"] != owner
                    or report["repository"] != repository or report["revision"] != revision
                    or digest(payload) != report["report_digest"]):
                raise ValueError("historical report mismatch")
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
        pinned = db.evaluate([])
        if pinned["version"] is None:
            return _status("disabled", "no_approved_version")
        db.verify_scan_version(pinned["version"])
        report = analyze_manifest(db, workspace, manifest, version=pinned["version"])
        if len(json.dumps(report, sort_keys=True, ensure_ascii=True)) > MAX_CAPTURE_BYTES:
            return _status("unavailable", "report_budget")
        return {"policy": POLICY, "classification": "ADVISORY_ONLY", "status": "completed",
                "owner": owner, "report": report}
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, sqlite3.Error):
        return _status("unavailable", "registry_or_snapshot_invalid")
    finally:
        if db is not None:
            db.close()
