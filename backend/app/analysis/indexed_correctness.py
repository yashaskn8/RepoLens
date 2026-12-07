"""Bounded source-only deterministic checks for files omitted from the active manifest."""

import ast
import hashlib
from pathlib import Path
import time

from app.analysis.core import (
    _authorization_header_findings,
    _hardcoded_credential_findings,
    _python_taint_flow_findings,
)
from app.analysis.python_correctness import python_correctness_findings
from app.schemas.static_finding import StaticFinding
from app.indexing.persistent import PersistentIndex
from app.ingestion.attestation import match_attested_bytes
from app.ingestion.schemas import RepositoryManifest


def analyze_omitted_python(
    index: PersistentIndex,
    manifest: RepositoryManifest,
    *,
    max_files: int = 25_000,
    max_bytes: int = 128 * 1024 * 1024,
    deadline_seconds: float = 120.0,
) -> list[StaticFinding]:
    """Extend single-file deterministic security & correctness coverage across omitted indexed files."""
    findings: list[StaticFinding] = []
    coverage = {
        "examined": 0, "analyzed": 0, "source_bytes": 0,
        "unavailable": 0, "stop_reason": None, "complete": False,
        "max_files": max_files, "max_bytes": max_bytes,
    }
    index.stats["omitted_python_correctness"] = coverage
    if (
        str(manifest.commit_sha or manifest.commit_hash) != index.commit_sha
        or manifest.repository_url != index.repository_url
    ):
        coverage["stop_reason"] = "snapshot_mismatch"
        return findings
    admitted = {entry.path for entry in manifest.files}
    root = Path(index.repo_dir).resolve(strict=True)
    deadline = time.monotonic() + deadline_seconds
    try:
        for entry in index.iter_files():
            if time.monotonic() >= deadline:
                coverage["stop_reason"] = "time_limit"
                break
            if entry.path in admitted or not entry.projection_id:
                continue
            is_py = entry.path.endswith(".py")
            suffix = Path(entry.path).suffix.lower()
            is_cfg = suffix in {".tf", ".tfvars", ".yaml", ".yml", ".toml", ".ini", ".conf", ".rules", ".tpl", ".mako", ".sh", ".bash"}
            if not is_py and not is_cfg:
                continue
            if coverage["examined"] >= max_files:
                coverage["stop_reason"] = "file_limit"
                break
            if coverage["source_bytes"] + entry.size_bytes > max_bytes:
                coverage["stop_reason"] = "byte_limit"
                break
            coverage["examined"] += 1
            coverage["source_bytes"] += entry.size_bytes
            try:
                raw = index.inventory.read_object(
                    entry.object_id, kind="blob", max_bytes=index.limits.max_file_bytes,
                )
                if len(raw) != entry.size_bytes:
                    raise ValueError("blob size differs from indexed entry")
                # Also verify workspace parity when the file is checked out on disk.
                path = (root / entry.path).resolve()
                if path.is_relative_to(root) and path.is_file():
                    read_cap = min(index.limits.max_file_bytes, max(entry.size_bytes * 2, entry.size_bytes))
                    with path.open("rb") as stream:
                        disk_raw = stream.read(read_cap + 1)
                    blob_sha = hashlib.sha256(raw).hexdigest()
                    if match_attested_bytes(
                        disk_raw,
                        expected_size=entry.size_bytes,
                        expected_sha256=blob_sha,
                    ) is None:
                        raise ValueError("workspace source differs from indexed bytes")
                text = raw.decode("utf-8")
                if is_py:
                    tree = ast.parse(text)
                    findings.extend(python_correctness_findings(entry.path, tree))
                    findings.extend(_authorization_header_findings(entry.path, text, tree, gateway_auth_visible=False))
                    findings.extend(_python_taint_flow_findings(entry.path, tree))
                if is_cfg:
                    findings.extend(_hardcoded_credential_findings(entry.path, text))
                coverage["analyzed"] += 1
            except (OSError, ValueError, SyntaxError, UnicodeError, RecursionError):
                coverage["unavailable"] += 1
        else:
            coverage["complete"] = (
                index.stats.get("inventory_complete") is True
                and not coverage["unavailable"]
            )
    except (OSError, RuntimeError, ValueError, KeyError):
        coverage["stop_reason"] = "index_unavailable"
    finally:
        index.close()
    return findings
