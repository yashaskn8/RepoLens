"""Tests for Phase 3.5A: Durable exact-commit repository snapshot rehydration service."""

import os
import subprocess
from unittest.mock import MagicMock, patch
from uuid import uuid4
import pytest

from app.ingestion.clone import InvalidRepositoryURLError
from app.ingestion.snapshot import (
    RepositorySnapshotService,
    ScanNotFoundError,
    SnapshotMetadataError,
    SnapshotRehydrationError,
    SnapshotVerificationError,
    get_snapshot_service,
)
from app.models.scan import ScanModel
from app.schemas.enums import ScanStatus


@pytest.fixture(autouse=True)
def mocked_snapshot_tests_skip_git_tree_subprocess(monkeypatch):
    """Keep snapshot lifecycle tests hermetic while retaining command assertions."""
    monkeypatch.setattr(
        "app.ingestion.snapshot.validate_repository_tree_budget",
        lambda *_args, **_kwargs: (0, 0),
    )

    def mocked_bounded_git(
        command,
        *,
        environment,
        repository_dir,
        cwd=None,
        timeout_seconds,
        max_git_object_bytes,
    ):
        # Route the mocked executor back through subprocess.run so existing
        # command-specific doubles still verify fetch/checkout behavior.
        return subprocess.run(
            command,
            cwd=cwd,
            env=environment,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )

    monkeypatch.setattr(
        "app.ingestion.snapshot._run_clone_with_object_budget", mocked_bounded_git
    )


# =========================================================================
# 1. URL & Metadata Validation Tests
# =========================================================================


def test_materialize_snapshot_rejects_invalid_url():
    """Verify snapshot materialization rejects non-HTTPS or malformed GitHub URLs."""
    service = RepositorySnapshotService()

    with pytest.raises(InvalidRepositoryURLError):
        service.materialize_snapshot_from_metadata(
            repository_url="http://github.com/insecure/repo",
            commit_hash="a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
        )

    with pytest.raises(InvalidRepositoryURLError):
        service.materialize_snapshot_from_metadata(
            repository_url="https://gitlab.com/other/repo",
            commit_hash="a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
        )


def test_materialize_snapshot_rejects_missing_or_malformed_sha():
    """Verify snapshot materialization rejects missing, empty, or non-hex commit SHAs."""
    service = RepositorySnapshotService()

    with pytest.raises(SnapshotMetadataError):
        service.materialize_snapshot_from_metadata(
            repository_url="https://github.com/owner/repo",
            commit_hash="",
        )

    with pytest.raises(SnapshotMetadataError):
        service.materialize_snapshot_from_metadata(
            repository_url="https://github.com/owner/repo",
            commit_hash="not-a-valid-sha-xyz",
        )


@pytest.mark.parametrize("admission_available", [False, True])
def test_production_snapshot_fails_closed_before_workspace_or_git(monkeypatch, admission_available):
    from types import SimpleNamespace

    from app.ingestion.acquisition_boundary import AcquisitionEnforcementUnavailable

    monkeypatch.setattr(
        "app.ingestion.acquisition_boundary.acquisition_boundary_available",
        lambda _settings: admission_available,
    )
    service = RepositorySnapshotService(settings=SimpleNamespace(is_production=True))
    monkeypatch.setattr(
        "app.ingestion.snapshot.tempfile.mkdtemp",
        lambda **_kwargs: pytest.fail("production must fail before allocating a workspace"),
    )
    monkeypatch.setattr(
        "app.ingestion.snapshot._run_clone_with_object_budget",
        lambda *_args, **_kwargs: pytest.fail("production must fail before Git starts"),
    )
    monkeypatch.setattr(
        "app.ingestion.snapshot.subprocess.run",
        lambda *_args, **_kwargs: pytest.fail("production must fail before Git starts"),
    )

    with pytest.raises(AcquisitionEnforcementUnavailable) as exc_info:
        service.materialize_snapshot_from_metadata(
            repository_url="https://github.com/owner/repo",
            commit_hash="a" * 40,
        )
    assert exc_info.value.failure_code == "ACQUISITION_ENFORCEMENT_UNAVAILABLE"
    from app.governance.taxonomy import FailureCode, safe_failure

    assert safe_failure(exc_info.value).code == FailureCode.ACQUISITION_ENFORCEMENT_UNAVAILABLE


def test_snapshot_fetch_and_checkout_use_shared_bounded_git_executor(monkeypatch):
    from types import SimpleNamespace

    target_sha = "e1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0"
    settings = SimpleNamespace(
        is_production=False,
        GITHUB_APP_ENABLED=False,
        CLONE_TIMEOUT_SECONDS=45,
        MAX_GIT_OBJECT_BYTES=987_654,
        MAX_REPO_FILES=5_000,
        MAX_FILE_SIZE_BYTES=1_048_576,
        MAX_TOTAL_SOURCE_BYTES=52_428_800,
    )
    service = RepositorySnapshotService(settings=settings)
    bounded_calls = []
    tree_checks = []

    def bounded_git(command, **kwargs):
        bounded_calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, "", "")

    def local_git(command, **kwargs):
        output = target_sha if command[-2:] == ["rev-parse", "HEAD"] else ""
        return subprocess.CompletedProcess(command, 0, output, "")

    monkeypatch.setattr("app.ingestion.snapshot._run_clone_with_object_budget", bounded_git)
    monkeypatch.setattr("app.ingestion.snapshot.subprocess.run", local_git)
    monkeypatch.setattr(
        "app.ingestion.snapshot.validate_repository_tree_budget",
        lambda *args, **kwargs: tree_checks.append(kwargs) or (1, 10),
    )

    workspace = service.materialize_snapshot_from_metadata(
        repository_url="https://github.com/owner/repo",
        commit_hash=target_sha,
    )
    try:
        assert [
            "fetch" if "fetch" in call[0] else "checkout" for call in bounded_calls
        ] == ["fetch", "checkout"]
        assert all(call[1]["repository_dir"] == workspace for call in bounded_calls)
        assert all(call[1]["max_git_object_bytes"] == 987_654 for call in bounded_calls)
        assert tree_checks[0]["max_git_object_bytes"] == 987_654
    finally:
        service.release_snapshot(workspace)


def test_materialize_snapshot_nonexistent_scan_id(db_session):
    """Verify ScanNotFoundError is raised when scan_id does not exist."""
    service = RepositorySnapshotService()
    non_existent = uuid4()

    with pytest.raises(ScanNotFoundError):
        service.materialize_snapshot(scan_id=non_existent, db=db_session)


def test_materialize_snapshot_scan_missing_commit_sha(db_session):
    """Verify SnapshotMetadataError is raised when scan record has no commit hash."""
    service = RepositorySnapshotService()
    scan_id = str(uuid4())

    scan_model = ScanModel(
        id=scan_id,
        repository_url="https://github.com/owner/repo.git",
        commit_hash=None,
        status=ScanStatus.PENDING.value,
    )
    db_session.add(scan_model)
    db_session.commit()

    with pytest.raises(SnapshotMetadataError):
        service.materialize_snapshot(scan_id=scan_id, db=db_session)


# =========================================================================
# 2. Exact Commit SHA Rehydration & Verification Tests
# =========================================================================


def test_exact_sha_rehydration_success(monkeypatch):
    """Verify exact SHA rehydration executes safe git commands and verifies HEAD SHA."""
    service = RepositorySnapshotService()
    target_sha = "e1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0"
    created_paths = []
    monkeypatch.setenv("GITHUB_TOKEN", "red-team-ambient-secret")
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "filter.poison.smudge")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "poison-command")
    monkeypatch.setenv("GIT_DIR", "C:/foreign/.git")
    command_order = []

    monkeypatch.setattr(
        "app.ingestion.snapshot.validate_repository_tree_budget",
        lambda *_args, **_kwargs: command_order.append("preflight") or (0, 0),
    )

    def mock_subprocess_run(cmd, *args, **kwargs):
        # Verify shell=False on all calls
        assert kwargs.get("shell") is False
        cmd_str = " ".join(cmd)
        # Verify security flags
        assert "core.symlinks=false" in cmd_str
        assert "core.autocrlf=false" in cmd_str
        assert "submodule.recurse=false" in cmd_str
        assert kwargs["env"]["GIT_CONFIG_NOSYSTEM"] == "1"
        assert kwargs["env"]["GIT_CONFIG_GLOBAL"] == os.devnull
        assert kwargs["env"]["GIT_LFS_SKIP_SMUDGE"] == "1"
        assert not {
            "GITHUB_TOKEN", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0", "GIT_DIR"
        }.intersection(kwargs["env"])

        # Mock git commands
        if "fetch" in cmd:
            command_order.append("fetch")
            assert not any(arg.startswith("--filter=") for arg in cmd)
            assert "--tags" not in cmd
        elif "checkout --detach" in cmd_str:
            command_order.append("checkout")
        if "rev-parse HEAD" in cmd_str:
            command_order.append("rev-parse")
            return MagicMock(returncode=0, stdout=target_sha, stderr="")
        return MagicMock(returncode=0, stdout="", stderr="")

    with patch("subprocess.run", side_effect=mock_subprocess_run):
        workspace = service.materialize_snapshot_from_metadata(
            repository_url="https://github.com/fastapi/fastapi",
            commit_hash=target_sha,
            branch="main",
        )
        created_paths.append(workspace)

        assert os.path.exists(workspace)
        assert "repolens_snapshot_" in workspace

        # Cleanup
        service.release_snapshot(workspace)
        assert not os.path.exists(workspace)
        assert command_order == ["fetch", "preflight", "checkout", "rev-parse"]


def test_mismatched_sha_rejection_and_cleanup():
    """Verify SnapshotVerificationError is raised and directory cleaned up if HEAD != commit SHA."""
    service = RepositorySnapshotService()
    target_sha = "e1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0"
    different_sha = "9999999999999999999999999999999999999999"
    created_workspaces = []

    def mock_subprocess_run(cmd, *args, **kwargs):
        cmd_str = " ".join(cmd)
        if "rev-parse HEAD" in cmd_str:
            # Return unexpected SHA
            return MagicMock(returncode=0, stdout=different_sha, stderr="")
        return MagicMock(returncode=0, stdout="", stderr="")

    with patch("subprocess.run", side_effect=mock_subprocess_run):
        with pytest.raises(SnapshotVerificationError) as exc_info:
            workspace = service.materialize_snapshot_from_metadata(
                repository_url="https://github.com/fastapi/fastapi",
                commit_hash=target_sha,
            )
            created_workspaces.append(workspace)

        assert "mismatch" in str(exc_info.value).lower()
        # Verify no directory leaked
        for w in created_workspaces:
            assert not os.path.exists(w)


def test_checkout_failure_raises_and_cleans_up():
    """Verify SnapshotRehydrationError is raised and workspace cleaned up when git checkout fails."""
    service = RepositorySnapshotService()
    target_sha = "e1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0"

    def mock_subprocess_run(cmd, *args, **kwargs):
        cmd_str = " ".join(cmd)
        if "checkout --detach" in cmd_str:
            return MagicMock(returncode=128, stdout="", stderr="fatal: reference is not a tree")
        return MagicMock(returncode=0, stdout="", stderr="")

    with patch("subprocess.run", side_effect=mock_subprocess_run):
        with pytest.raises(SnapshotRehydrationError) as exc_info:
            service.materialize_snapshot_from_metadata(
                repository_url="https://github.com/fastapi/fastapi",
                commit_hash=target_sha,
            )

        assert "Failed to checkout exact commit" in str(exc_info.value)


# =========================================================================
# 3. Context Manager Lifecycle & Guaranteed Cleanup Tests
# =========================================================================


def test_sync_snapshot_context_manager_lifecycle(db_session):
    """Verify synchronous context manager provides workspace and guarantees cleanup."""
    service = RepositorySnapshotService()
    target_sha = "e1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0"
    scan_id = str(uuid4())

    scan_model = ScanModel(
        id=scan_id,
        repository_url="https://github.com/fastapi/fastapi.git",
        commit_hash=target_sha,
        status=ScanStatus.COMPLETED.value,
    )
    db_session.add(scan_model)
    db_session.commit()

    captured_workspace = None

    def mock_subprocess_run(cmd, *args, **kwargs):
        cmd_str = " ".join(cmd)
        if "rev-parse HEAD" in cmd_str:
            return MagicMock(returncode=0, stdout=target_sha, stderr="")
        return MagicMock(returncode=0, stdout="", stderr="")

    with patch("subprocess.run", side_effect=mock_subprocess_run):
        with service.snapshot_context(scan_id=scan_id, db=db_session) as ws:
            captured_workspace = ws
            assert os.path.exists(ws)

        # After exiting context manager, workspace should be deleted
        assert not os.path.exists(captured_workspace)


@pytest.mark.asyncio
async def test_async_snapshot_context_manager_lifecycle(db_session):
    """Verify asynchronous context manager provides workspace and guarantees cleanup."""
    service = RepositorySnapshotService()
    target_sha = "e1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0"
    scan_id = str(uuid4())

    scan_model = ScanModel(
        id=scan_id,
        repository_url="https://github.com/fastapi/fastapi.git",
        commit_hash=target_sha,
        status=ScanStatus.COMPLETED.value,
    )
    db_session.add(scan_model)
    db_session.commit()

    captured_workspace = None

    def mock_subprocess_run(cmd, *args, **kwargs):
        cmd_str = " ".join(cmd)
        if "rev-parse HEAD" in cmd_str:
            return MagicMock(returncode=0, stdout=target_sha, stderr="")
        return MagicMock(returncode=0, stdout="", stderr="")

    with patch("subprocess.run", side_effect=mock_subprocess_run):
        async with service.open_snapshot(scan_id=scan_id, db=db_session) as ws:
            captured_workspace = ws
            assert os.path.exists(ws)

        # After exiting async context manager, workspace should be deleted
        assert not os.path.exists(captured_workspace)


def test_singleton_accessor():
    """Verify get_snapshot_service returns singleton instance."""
    s1 = get_snapshot_service()
    s2 = get_snapshot_service()
    assert s1 is s2
    assert isinstance(s1, RepositorySnapshotService)


def test_snapshot_rehydration_does_not_fetch_malformed_fallback_ref():
    """Persisted Git refs are untrusted and must not bypass scan branch validation."""
    service = RepositorySnapshotService()
    executed = []

    def fake_git(args, **kwargs):
        executed.append(list(args))
        if args[0] == "fetch":
            return 1, "", "GitHub refused this commit"
        return 0, "", ""

    with patch.object(service, "_run_git_cmd", side_effect=fake_git):
        with pytest.raises(SnapshotRehydrationError, match="Could not fetch the exact requested commit"):
            service.materialize_snapshot_from_metadata(
                repository_url="https://github.com/fastapi/fastapi",
                commit_hash="a" * 40,
                branch="feature..invalid",
            )
    assert len([cmd for cmd in executed if cmd[0] == "fetch"]) == 1

