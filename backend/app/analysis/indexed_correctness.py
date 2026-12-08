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
    work_unit_limit: int | None = None,
    resume_after_path: str | None = None,
) -> list[StaticFinding]:
    """Extend single-file deterministic security & correctness coverage across omitted indexed files.

    Traversal follows stable sorted path order with deterministic work-unit boundaries
    (``work_unit_limit``, ``max_files``, ``max_bytes``) and explicit resumable cursor state
    (``resume_after_path`` / ``resume_cursor``). ``deadline_seconds`` remains a mandatory
    operational safety cap; when tripped, ``deterministic_boundary`` is recorded as ``False``
    and ``partial`` as ``True`` so incomplete wall-clock runs are never equated with complete runs.
    """
    findings: list[StaticFinding] = []
    effective_file_limit = min(max_files, work_unit_limit) if work_unit_limit is not None else max_files
    coverage = {
        "examined": 0, "analyzed": 0, "source_bytes": 0,
        "unavailable": 0, "stop_reason": None, "complete": False,
        "partial": False, "deterministic_boundary": True,
        "resume_after_path": resume_after_path, "resume_cursor": resume_after_path,
        "skipped_before_cursor": 0,
        "max_files": max_files, "max_bytes": max_bytes,
        "work_unit_limit": work_unit_limit,
    }
    index.stats["omitted_python_correctness"] = coverage
    if (
        str(manifest.commit_sha or manifest.commit_hash) != index.commit_sha
        or manifest.repository_url != index.repository_url
    ):
        coverage["stop_reason"] = "snapshot_mismatch"
        coverage["partial"] = True
        return findings
    admitted = {entry.path for entry in manifest.files}
    root = Path(index.repo_dir).resolve(strict=True)
    deadline = time.monotonic() + deadline_seconds
    _CFG_SUFFIXES = frozenset({
        ".tf", ".tfvars", ".yaml", ".yml", ".toml", ".ini",
        ".conf", ".rules", ".tpl", ".mako", ".sh", ".bash",
    })
    try:
        # Collect eligible omitted entries in strict canonical path order so deterministic
        # work budgets and resume cursors never depend on tree-walk interleaving.
        candidates = []
        for entry in index.iter_files():
            if entry.path in admitted or not entry.projection_id:
                continue
            is_py = entry.path.endswith(".py")
            suffix = Path(entry.path).suffix.lower()
            is_cfg = suffix in _CFG_SUFFIXES
            if not is_py and not is_cfg:
                continue
            candidates.append((entry.path, entry, is_py, is_cfg))
        candidates.sort(key=lambda item: item[0])

        for entry_path, entry, is_py, is_cfg in candidates:
            if resume_after_path is not None and entry_path <= resume_after_path:
                coverage["skipped_before_cursor"] += 1
                continue
            if coverage["examined"] >= effective_file_limit:
                coverage["stop_reason"] = (
                    "work_unit_limit"
                    if work_unit_limit is not None and work_unit_limit <= max_files
                    else "file_limit"
                )
                coverage["partial"] = True
                break
            if coverage["source_bytes"] + entry.size_bytes > max_bytes:
                coverage["stop_reason"] = "byte_limit"
                coverage["partial"] = True
                break
            if time.monotonic() >= deadline:
                coverage["stop_reason"] = "time_limit"
                coverage["partial"] = True
                coverage["deterministic_boundary"] = False
                break
            coverage["examined"] += 1
            coverage["source_bytes"] += entry.size_bytes
            try:
                raw = index.inventory.read_object(
                    entry.object_id, kind="blob", max_bytes=index.limits.max_file_bytes,
                )
                if len(raw) != entry.size_bytes:
                    raise ValueError("blob size differs from indexed entry")
                # Verify workspace parity when the file is checked out on disk.
                # Fast-path exact byte equality avoids two SHA-256 passes on unchanged LF files.
                path = (root / entry_path).resolve()
                if path.is_relative_to(root) and path.is_file():
                    read_cap = min(index.limits.max_file_bytes, max(entry.size_bytes * 2, entry.size_bytes))
                    with path.open("rb") as stream:
                        disk_raw = stream.read(read_cap + 1)
                    if disk_raw != raw:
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
                    findings.extend(python_correctness_findings(entry_path, tree))
                    findings.extend(_authorization_header_findings(entry_path, text, tree, gateway_auth_visible=False))
                    findings.extend(_python_taint_flow_findings(entry_path, tree))
                if is_cfg:
                    findings.extend(_hardcoded_credential_findings(entry_path, text))
                coverage["analyzed"] += 1
            except (OSError, ValueError, SyntaxError, UnicodeError, RecursionError):
                coverage["unavailable"] += 1
            coverage["resume_cursor"] = entry_path
        else:
            coverage["complete"] = (
                index.stats.get("inventory_complete") is True
                and not coverage["unavailable"]
            )
            coverage["partial"] = not coverage["complete"]
    except (OSError, RuntimeError, ValueError, KeyError):
        coverage["stop_reason"] = "index_unavailable"
        coverage["partial"] = True
        coverage["deterministic_boundary"] = False
    finally:
        index.close()
    findings.sort(key=lambda f: (f.detector_id, f.evidence.file_path, f.evidence.start_line))
    return findings
