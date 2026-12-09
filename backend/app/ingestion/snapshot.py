"""Canonical repository snapshot rehydration service for exact-commit workspace reproduction.

Guarantees:
- HTTPS GitHub repositories only.
- Shallow and fetch-efficient checkout pinned to the exact persisted commit SHA.
- Verification that HEAD == persisted commit SHA before returning workspace.
- shell=False for all git subprocess operations.
- Zero submodules recursion (-c submodule.recurse=false).
- Zero untrusted repository code execution.
- Caller owns workspace strictly through context manager / service lifecycle.
- Guaranteed cleanup on success, cancellation, or failure.
- Zero permanent retention of cloned repositories on disk.
"""

from contextlib import asynccontextmanager, contextmanager
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
from typing import AsyncIterator, Iterator, Optional, Tuple
from uuid import UUID

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.ingestion.acquisition_boundary import require_local_acquisition
from app.ingestion.clone import (
    CloneTimeoutError,
    IngestionError,
    InvalidRepositoryURLError,
    RepositoryResourceLimitError,
    _run_clone_with_object_budget,
    safe_git_environment,
    validate_git_branch_name,
    validate_github_url,
    validate_repository_tree_budget,
)
from app.models.scan import ScanModel

logger = logging.getLogger(__name__)


class SnapshotError(Exception):
    """Base exception for snapshot service errors."""
    pass


class ScanNotFoundError(SnapshotError):
    """Raised when the specified scan_id does not exist in the database."""
    pass


class SnapshotMetadataError(SnapshotError):
    """Raised when scan metadata is missing or insufficient to rehydrate (e.g. missing commit SHA)."""
    pass


class SnapshotRehydrationError(SnapshotError):
    """Raised when git operations fail during snapshot materialization."""
    pass


class SnapshotVerificationError(SnapshotError):
    """Raised when rehydrated workspace HEAD does not match the persisted commit SHA."""
    pass


class RepositorySnapshotService:
    """Canonical service for materializing exact-commit repository snapshots."""

    def __init__(self, settings=None):
        self.settings = settings or get_settings()

    def _run_git_cmd(
        self,
        args: list[str],
        cwd: Optional[str] = None,
        timeout: int = 60,
        askpass: tuple[str, str] | None = None,
        object_budgeted: bool = False,
        repository_dir: Optional[str] = None,
    ) -> Tuple[int, str, str]:
        """Execute a git command with shell=False and strict security flags."""
        base_cmd = [
            "git",
            "-c", "core.symlinks=false",
            # Rehydrated source bytes must match the exact Git snapshot used by
            # the manifest and source-evidence attestation on every platform.
            "-c", "core.autocrlf=false",
            "-c", "submodule.recurse=false",
            "-c", "credential.helper=",
        ]
        full_cmd = base_cmd + args

        env = safe_git_environment()
        env.update({
            "GIT_TRACE": "",
            "GIT_TRACE_CURL": "",
            "GIT_CURL_VERBOSE": "",
            "GIT_TRACE_PACKET": "",
            "GIT_TRACE_SETUP": "",
        })
        if args and args[0] == "checkout":
            env.update(GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="")
        if askpass is not None:
            script_path, token = askpass
            env["GIT_ASKPASS"] = f'"{sys.executable}" "{script_path}"'
            env["REPOLENS_GITHUB_APP_TOKEN"] = token

        if object_budgeted:
            try:
                res = _run_clone_with_object_budget(
                    full_cmd,
                    environment=env,
                    repository_dir=repository_dir or cwd or os.getcwd(),
                    cwd=cwd,
                    timeout_seconds=timeout,
                    max_git_object_bytes=int(self.settings.MAX_GIT_OBJECT_BYTES),
                )
            except (CloneTimeoutError, RepositoryResourceLimitError) as exc:
                raise SnapshotRehydrationError(
                    "Bounded Git acquisition failed its configured resource guard."
                ) from exc
        else:
            res = subprocess.run(
                full_cmd,
                cwd=cwd,
                env=env,
                shell=False,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        from app.security.redaction import redact_secrets
        if askpass is not None:
            return res.returncode, "", "[authenticated Git operation failed]" if res.returncode else ""
        return res.returncode, redact_secrets(res.stdout.strip())[:2048], redact_secrets(res.stderr.strip())[:2048]

    def materialize_snapshot_from_metadata(
        self,
        repository_url: str,
        commit_hash: str,
        branch: Optional[str] = None,
        installation_token: Optional[str] = None,
    ) -> str:
        """Materialize an isolated temporary workspace containing EXACTLY the specified commit SHA.
        
        Args:
            repository_url: Public GitHub HTTPS URL.
            commit_hash: 40-character hex commit SHA.
            branch: Optional branch name originally requested.
            
        Returns:
            Absolute path to temporary workspace directory.
        Raises:
            InvalidRepositoryURLError, SnapshotMetadataError, SnapshotRehydrationError, SnapshotVerificationError
        """
        # 1. Validate inputs
        normalized_url = validate_github_url(repository_url)
        askpass_directory: Optional[str] = None
        askpass: tuple[str, str] | None = None
        cleaned_sha = (commit_hash or "").strip()
        if not re.match(r"^[0-9a-fA-F]{40}$", cleaned_sha):
            raise SnapshotMetadataError(f"Invalid or non-40-character commit SHA for snapshot: '{commit_hash}'")

        # Snapshot rehydration is also remote Git acquisition. Do not allow it
        # to bypass the production gate used by initial scans.
        require_local_acquisition(self.settings)

        # 2. Create isolated temporary workspace directory
        workspace_path = tempfile.mkdtemp(prefix="repolens_snapshot_")

        try:
            if installation_token is not None:
                if not self.settings.GITHUB_APP_ENABLED or not isinstance(installation_token, str):
                    raise SnapshotMetadataError("GitHub App repository access is not configured.")
                if not installation_token or len(installation_token) > 4096 or any(
                    ord(char) < 33 or ord(char) > 126 for char in installation_token
                ):
                    raise SnapshotMetadataError("GitHub App repository credential is invalid.")
                askpass_directory = tempfile.mkdtemp(prefix="repolens_askpass_")
                askpass_script = os.path.join(askpass_directory, "askpass.py")
                with open(askpass_script, "w", encoding="utf-8", newline="\n") as handle:
                    handle.write(
                        "import os, sys\n"
                        "prompt = sys.argv[1].lower() if len(sys.argv) > 1 else ''\n"
                        "if 'username' in prompt:\n"
                        "    print('x-access-token')\n"
                        "elif 'password' in prompt:\n"
                        "    print(os.environ.get('REPOLENS_GITHUB_APP_TOKEN', ''))\n"
                        "else:\n"
                        "    print('')\n"
                    )
                askpass = (askpass_script, installation_token)

            def run_git(
                args: list[str], *, cwd: str, timeout: int, object_budgeted: bool = False
            ) -> Tuple[int, str, str]:
                # Only bounded fetch may use network credentials; checkout is offline.
                uses_transport = bool(args and args[0] == "fetch")
                return self._run_git_cmd(
                    args,
                    cwd=cwd,
                    timeout=timeout,
                    askpass=askpass if askpass is not None and uses_transport else None,
                    object_budgeted=object_budgeted,
                    repository_dir=workspace_path,
                )

            timeout = getattr(self.settings, "CLONE_TIMEOUT_SECONDS", 120)

            # 3. Initialize empty git repository with security options
            code, out, err = run_git(["init"], cwd=workspace_path, timeout=15)
            if code != 0:
                raise SnapshotRehydrationError(f"git init failed in workspace: {err}")

            # 4. Add remote origin
            code, out, err = run_git(["remote", "add", "origin", normalized_url], cwd=workspace_path, timeout=15)
            if code != 0:
                raise SnapshotRehydrationError(f"git remote add failed: {err}")

            # 5. Fetch specific commit SHA (shallow depth=1)
            fetch_code, fetch_out, fetch_err = run_git(
                ["fetch", "--depth=1", "--no-recurse-submodules", "origin", cleaned_sha],
                cwd=workspace_path,
                timeout=timeout,
                object_budgeted=True,
            )

            # If GitHub refuses a raw SHA fetch, try only the explicitly named
            # branch at a fixed shallow depth. Never fetch tags or arbitrary
            # origin history as a recovery fallback.
            if fetch_code != 0:
                logger.warning(
                    f"Direct fetch of SHA {cleaned_sha} failed ({fetch_err[:256]}). Attempting fallback fetch..."
                )
                fallback_code = 1
                if branch:
                    try:
                        cleaned_branch = validate_git_branch_name(branch)
                    except IngestionError:
                        cleaned_branch = None
                    if cleaned_branch is not None:
                        fallback_code, _, _ = run_git(
                            ["fetch", "--depth=50", "--no-recurse-submodules", "origin", cleaned_branch],
                            cwd=workspace_path,
                            timeout=timeout,
                            object_budgeted=True,
                        )
                if fallback_code != 0:
                    raise SnapshotRehydrationError("Could not fetch the exact requested commit within the bounded ref policy.")

            try:
                validate_repository_tree_budget(
                    workspace_path,
                    cleaned_sha,
                    max_files=int(self.settings.MAX_REPO_FILES),
                    max_file_bytes=int(getattr(self.settings, "MAX_ACQUIRED_BLOB_BYTES", self.settings.MAX_FILE_SIZE_BYTES)),
                    max_total_bytes=int(getattr(self.settings, "MAX_ACQUIRED_REPOSITORY_BYTES", self.settings.MAX_TOTAL_SOURCE_BYTES)),
                    max_git_object_bytes=int(self.settings.MAX_GIT_OBJECT_BYTES),
                    timeout_seconds=min(int(timeout), 60),
                )
            except RepositoryResourceLimitError as exc:
                raise SnapshotRehydrationError(str(exc)) from exc

            # 6. Checkout exact commit SHA (detached HEAD)
            co_code, co_out, co_err = run_git(
                ["checkout", "--detach", cleaned_sha],
                cwd=workspace_path,
                timeout=30,
                object_budgeted=True,
            )
            if co_code != 0:
                raise SnapshotRehydrationError(
                    f"Failed to checkout exact commit {cleaned_sha} for {normalized_url}: {co_err[:512]}"
                )

            # 7. Verify HEAD == persisted commit SHA
            rev_code, current_head, rev_err = run_git(["rev-parse", "HEAD"], cwd=workspace_path, timeout=10)
            if rev_code != 0:
                raise SnapshotVerificationError(f"Could not verify repository HEAD SHA: {rev_err}")

            # Exact 40-character case-insensitive comparison
            if current_head.lower() != cleaned_sha.lower():
                raise SnapshotVerificationError(
                    f"Snapshot HEAD verification mismatch: expected exact SHA {cleaned_sha}, got {current_head}"
                )

            logger.info(
                f"Successfully materialized exact snapshot for {normalized_url} at commit {current_head} in {workspace_path}"
            )
            return workspace_path

        except Exception:
            # Guaranteed cleanup on failure
            self.release_snapshot(workspace_path)
            raise
        finally:
            if askpass_directory and os.path.exists(askpass_directory):
                shutil.rmtree(askpass_directory, ignore_errors=True)

    def materialize_snapshot(self, scan_id: str | UUID, db: Optional[Session] = None) -> str:
        """Materialize snapshot by looking up the scan record in database."""
        owns_db = db is None
        session = db or SessionLocal()

        try:
            scan_id_str = str(scan_id)
            scan = session.query(ScanModel).filter(ScanModel.id == scan_id_str).first()
            if not scan:
                raise ScanNotFoundError(f"Scan with ID '{scan_id_str}' not found.")

            if not scan.repository_url:
                raise SnapshotMetadataError(f"Scan '{scan_id_str}' has no repository URL.")

            if not scan.commit_hash or scan.commit_hash == "unknown":
                raise SnapshotMetadataError(
                    f"Scan '{scan_id_str}' has no recorded commit SHA (value: '{scan.commit_hash}')."
                )

            if self.settings.is_production:
                workspace_path = self._materialize_production_snapshot(session=session, scan=scan)
                if workspace_path is not None:
                    return workspace_path

            return self.materialize_snapshot_from_metadata(
                repository_url=scan.repository_url,
                commit_hash=scan.commit_hash,
                branch=scan.branch,
            )
        finally:
            if owns_db:
                session.close()

    def _materialize_production_snapshot(self, *, session: Session, scan: ScanModel) -> Optional[str]:
        """Materialize a scan snapshot in production exclusively via verified canonical
        artifact storage or the isolated acquisition broker — never via local Git fetch.
        """
        from pathlib import Path
        from app.artifacts.registry import ArtifactRegistry
        from app.artifacts.service import get_artifact_store
        from app.execution.context import current_claim
        from app.execution.snapshot_handoff import MAX_BUNDLE_BYTES, identity, materialize_snapshot as extract_handoff
        from app.models.execution import WorkAttemptModel, WorkItemModel

        metadata = scan.model_metadata if isinstance(scan.model_metadata, dict) else {}
        artifact_id = metadata.get("source_snapshot_artifact_id")
        tenant_id = str(scan.owner_user_id or "")
        normalized_url = validate_github_url(scan.repository_url)
        cleaned_sha = (scan.commit_hash or "").strip()

        # 1. Offline canonical artifact rehydration (zero network egress, digest & binding verified)
        if artifact_id and tenant_id:
            try:
                store = get_artifact_store(self.settings)
                registry = ArtifactRegistry(session, store=store)
                record = registry.get(
                    tenant_id=tenant_id,
                    artifact_id=str(artifact_id),
                    include_tombstoned=False,
                )
                if (
                    record.revision_id == cleaned_sha
                    and store.verify_digest(record.payload_locator, record.content_digest)
                ):
                    work_item = (
                        session.query(WorkItemModel)
                        .filter(WorkItemModel.work_kind == "SCAN", WorkItemModel.resource_id == scan.id)
                        .order_by(WorkItemModel.created_at.desc())
                        .first()
                    )
                    attempt = (
                        session.query(WorkAttemptModel)
                        .filter(WorkAttemptModel.work_item_id == work_item.id)
                        .order_by(WorkAttemptModel.attempt_number.desc())
                        .first()
                        if work_item is not None
                        else None
                    )
                    if attempt is not None:
                        workspace_path = tempfile.mkdtemp(prefix="repolens_snapshot_artifact_")
                        archive_dir = tempfile.mkdtemp(prefix="repolens_snapshot_zip_")
                        try:
                            archive_path = Path(archive_dir) / "source.zip"
                            with store.get(record.payload_locator) as stream:
                                raw = stream.read(MAX_BUNDLE_BYTES + 1)
                            if len(raw) > MAX_BUNDLE_BYTES:
                                raise SnapshotRehydrationError("Canonical source archive exceeds size bound.")
                            archive_path.write_bytes(raw)
                            expected_binding = identity(
                                tenant=tenant_id,
                                job=str(attempt.id),
                                repository=normalized_url,
                                commit=cleaned_sha,
                            )
                            extract_handoff(
                                archive_path,
                                record.content_digest,
                                expected_binding,
                                Path(workspace_path),
                                restore_git=True,
                            )
                            return workspace_path
                        except Exception:
                            self.release_snapshot(workspace_path)
                            raise
                        finally:
                            shutil.rmtree(archive_dir, ignore_errors=True)
            except Exception as exc:
                logger.warning("Canonical snapshot artifact rehydration unavailable (%s)", type(exc).__name__)

        # 2. Isolated worker acquisition fallback when a live broker exchange and active lease exist
        if getattr(self.settings, "WORKER_EXECUTION_EXCHANGE", ""):
            claim = current_claim()
            if claim is not None:
                from app.execution.isolated_scan import IsolatedScanExecution
                from app.execution.worker_admission_socket import WorkerBrokerClient

                isolated = IsolatedScanExecution(
                    self.settings,
                    WorkerBrokerClient(self.settings),
                    scan_id=claim.resource_id,
                    tenant_id=claim.tenant_id,
                    repository=normalized_url,
                    work_kind=claim.work_kind,
                )
                workspace_path = tempfile.mkdtemp(prefix="repolens_snapshot_isolated_")
                archive_dir = tempfile.mkdtemp(prefix="repolens_snapshot_dl_")
                try:
                    isolated.acquire(
                        Path(workspace_path),
                        Path(archive_dir) / "source.zip",
                        commit=cleaned_sha,
                        branch=None,
                    )
                    return workspace_path
                except Exception:
                    self.release_snapshot(workspace_path)
                    raise
                finally:
                    shutil.rmtree(archive_dir, ignore_errors=True)

        # 3. No verified production path -> fall through to require_local_acquisition() (fails closed)
        return None

    def release_snapshot(self, workspace_path: Optional[str]) -> None:
        """Guaranteed cleanup of temporary workspace."""
        if workspace_path and os.path.exists(workspace_path):
            try:
                shutil.rmtree(workspace_path, ignore_errors=True)
                logger.debug(f"Released snapshot workspace: {workspace_path}")
            except Exception as exc:
                logger.warning(f"Error during workspace cleanup for '{workspace_path}': {exc}")

    @contextmanager
    def snapshot_context(
        self,
        scan_id: str | UUID,
        db: Optional[Session] = None,
    ) -> Iterator[str]:
        """Synchronous context manager guaranteeing workspace cleanup."""
        workspace = self.materialize_snapshot(scan_id, db=db)
        try:
            yield workspace
        finally:
            self.release_snapshot(workspace)

    @asynccontextmanager
    async def open_snapshot(
        self,
        scan_id: str | UUID,
        db: Optional[Session] = None,
    ) -> AsyncIterator[str]:
        """Asynchronous context manager guaranteeing workspace cleanup."""
        import asyncio
        workspace = await asyncio.to_thread(self.materialize_snapshot, scan_id, db)
        try:
            yield workspace
        finally:
            await asyncio.to_thread(self.release_snapshot, workspace)


# Global singleton instance
_default_snapshot_service: Optional[RepositorySnapshotService] = None


def get_snapshot_service() -> RepositorySnapshotService:
    """Retrieve singleton RepositorySnapshotService."""
    global _default_snapshot_service
    if _default_snapshot_service is None:
        _default_snapshot_service = RepositorySnapshotService()
    return _default_snapshot_service
