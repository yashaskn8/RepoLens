"""Per-reference sealed-index evidence authority shared by verifier and persistence."""

from pathlib import Path

from app.ingestion.schemas import FileEntry, RepositoryManifest
from app.indexing.persistent import PersistentIndex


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
