"""Bounded source-only correctness checks for files omitted from the active manifest."""

import ast
import hashlib
from pathlib import Path
import time

from app.analysis.python_correctness import python_correctness_findings
from app.schemas.static_finding import StaticFinding
from app.indexing.persistent import PersistentIndex
from app.ingestion.schemas import RepositoryManifest
from app.indexing.evidence_authority import resolve_indexed_evidence_file


def analyze_omitted_python(
    index: PersistentIndex, manifest: RepositoryManifest,
) -> list[StaticFinding]:
    """Extend single-file proof coverage without enlarging the model context."""
    findings: list[StaticFinding] = []
    coverage = {
        "examined": 0, "analyzed": 0, "source_bytes": 0,
        "excluded": 0, "unsupported": 0, "unavailable": 0,
        "stop_reason": None, "complete": False,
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
    deadline = time.monotonic() + 20.0
    max_files, max_bytes = 512, 8 * 1024 * 1024
    try:
        for entry in index.iter_files():
            if time.monotonic() >= deadline:
                coverage["stop_reason"] = "time_limit"
                break
            if entry.path in admitted or not entry.path.endswith(".py"):
                continue
            if not entry.projection_id:
                coverage["excluded"] += 1
                continue
            if coverage["examined"] >= max_files:
                coverage["stop_reason"] = "file_limit"
                break
            if coverage["source_bytes"] + entry.size_bytes > max_bytes:
                coverage["stop_reason"] = "byte_limit"
                break
            coverage["examined"] += 1
            coverage["source_bytes"] += entry.size_bytes
            file = resolve_indexed_evidence_file(
                index, manifest, entry.path, repo_dir=str(root),
                commit_sha=index.commit_sha, tenant_id=index.tenant_id,
            )
            if file is None:
                coverage["unavailable"] += 1
                continue
            try:
                path = (root / file.path).resolve(strict=True)
                if path.relative_to(root).as_posix() != file.path or not path.is_file():
                    raise ValueError("noncanonical workspace path")
                with path.open("rb") as stream:
                    raw = stream.read(file.size_bytes + 1)
                if len(raw) != file.size_bytes or hashlib.sha256(raw).hexdigest() != file.content_sha256:
                    raise ValueError("workspace source differs from indexed bytes")
                tree = ast.parse(raw.decode("utf-8"))
                findings.extend(python_correctness_findings(file.path, tree))
                coverage["analyzed"] += 1
            except (SyntaxError, UnicodeError, RecursionError):
                coverage["unsupported"] += 1
            except (OSError, ValueError):
                coverage["unavailable"] += 1
        else:
            coverage["complete"] = (
                index.stats.get("inventory_complete") is True
                and not any(coverage[key] for key in ("excluded", "unsupported", "unavailable"))
            )
    except (OSError, RuntimeError, ValueError, KeyError):
        coverage["stop_reason"] = "index_unavailable"
    finally:
        index.close()
    return findings
