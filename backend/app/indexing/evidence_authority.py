"""Per-reference sealed-index evidence authority shared by verifier and persistence."""

import hashlib
from pathlib import Path, PurePosixPath

from app.indexing.persistent import PersistentIndex
from app.ingestion.classification import FileClass, classify_file
from app.ingestion.schemas import FileEntry, RepositoryManifest

CHAINBRAIN_SCANNER_ONLY_LOCKFILES = frozenset({"package-lock.json", "requirements.lock"})


def resolve_indexed_evidence_file(
    index: PersistentIndex | None,
    manifest: RepositoryManifest,
    path: str,
    *,
    repo_dir: str,
    commit_sha: str,
    tenant_id: str,
) -> FileEntry | None:
    """Never substitute a different revision, workspace, tenant, or repository.

    Only an omitted entry may use this path. Consumers still enforce their
    existing workspace confinement, source digest and line-range checks.
    """
    if index is None or not tenant_id:
        return None
    if str(manifest.commit_sha or manifest.commit_hash) != commit_sha:
        return None
    try:
        if Path(index.repo_dir).resolve(strict=True) != Path(repo_dir).resolve(strict=True):
            return None
        return index.attested_file_entry(
            path, tenant_id=tenant_id, repository_url=manifest.repository_url,
            commit_sha=commit_sha,
        )
    except (OSError, RuntimeError, ValueError, TypeError, KeyError):
        return None


def resolve_indexed_metadata_file(
    index: PersistentIndex, manifest: RepositoryManifest, path: str, *,
    repo_dir: str, commit_sha: str, tenant_id: str, max_bytes: int,
) -> FileEntry | None:
    """Attest supported scanner-only metadata without a behavioral projection."""
    if (not tenant_id or index.tenant_id != tenant_id or index.repository_url != manifest.repository_url
            or index.commit_sha != commit_sha or str(manifest.commit_sha or manifest.commit_hash) != commit_sha
            or index.building or PurePosixPath(path).name not in CHAINBRAIN_SCANNER_ONLY_LOCKFILES):
        return None
    try:
        if Path(index.repo_dir).resolve(strict=True) != Path(repo_dir).resolve(strict=True):
            return None
        snapshot = index.snapshot()
        if (snapshot.status != "SEALED" or snapshot.tenant_id != tenant_id or snapshot.repository_id != index.repository_id
                or snapshot.commit_sha != commit_sha or snapshot.policy_digest != index.producer
                or snapshot.coverage.get("inventory_complete") is not True):
            return None
        index.inventory.validate_path(path)
        entry = index.file_entry(path)
        if (entry is None or entry.path != path or entry.classification != FileClass.LOCKFILE.value
                or entry.mode not in {"100644", "100755"} or len(path.encode("utf-8")) > index.limits.max_path_bytes):
            return None
        byte_limit = min(max_bytes, index.limits.max_file_bytes)
        commit = index.inventory.read_verified_object(commit_sha, kind="commit", max_bytes=262_144)
        header = commit.split(b"\n", 1)[0]
        if not header.startswith(b"tree "):
            return None
        tree_entry = index.inventory.path_entry(header[5:].decode("ascii"), path)
        if (tree_entry is None or tree_entry.kind != "blob" or tree_entry.mode != entry.mode
                or tree_entry.object_id != entry.object_id):
            return None
        raw = index.inventory.read_verified_object(entry.object_id, kind="blob", max_bytes=byte_limit)
        if (not raw or (entry.size_bytes and entry.size_bytes != len(raw))
                or classify_file(path, language=None, sample=raw[:2048], mode=entry.mode).classification != FileClass.LOCKFILE):
            return None
        return FileEntry(path=path, size_bytes=len(raw), content_sha256=hashlib.sha256(raw).hexdigest())
    except (OSError, RuntimeError, ValueError, TypeError, KeyError):
        return None
