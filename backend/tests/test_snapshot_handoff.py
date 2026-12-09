"""Real local Git-object fixture; no network or scanner downloads."""
import hashlib
import os
from pathlib import Path
import subprocess
from uuid import uuid4

import pytest

from app.execution.snapshot_handoff import (
    HandoffError, identity, materialize_snapshot, publish_snapshot,
)


def git(root, *args):
    env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    return subprocess.run(["git", "-c", "core.hooksPath=" + os.devnull,
                           "-c", "commit.gpgsign=false", *args], cwd=root, env=env,
                          check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def bundle(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init")
    (root / "tracked.py").write_bytes(b"value = 1\n")
    git(root, "add", "tracked.py")
    git(root, "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
        "commit", "-m", "fixture")
    sha = git(root, "rev-parse", "HEAD")
    # Export must ignore working-tree modifications and untracked files.
    (root / "tracked.py").write_bytes(b"value = 2\n")
    (root / "untracked").write_text("not committed")
    binding = identity(str(uuid4()), str(uuid4()), "https://github.com/example/fixture.git", sha)
    artifact = tmp_path / "snapshot.zip"
    receipt = publish_snapshot(str(root), binding, artifact)
    return root, binding, artifact, receipt


def test_exact_revision_and_no_git_metadata(bundle, tmp_path):
    root, binding, artifact, receipt = bundle
    assert receipt["sha256"] == hashlib.sha256(artifact.read_bytes()).hexdigest()
    dst = tmp_path / "dst"
    dst.mkdir()
    manifest = materialize_snapshot(artifact, receipt["sha256"], binding, dst)
    assert manifest["coverage"] == "REGULAR_BLOBS_ONLY"
    assert (dst / "tracked.py").read_bytes() == b"value = 1\n"
    assert not (dst / ".git").exists()
    assert not (dst / "untracked").exists()
    # The same source and identity produce identical bytes.
    other = tmp_path / "second.zip"
    assert publish_snapshot(str(root), binding, other)["sha256"] == receipt["sha256"]
    with pytest.raises(HandoffError, match="already exists"):
        publish_snapshot(str(root), binding, artifact)


def test_worker_archive_restores_original_git_identity_without_checkout(bundle, tmp_path):
    from app.ingestion.git_inventory import GitInventory

    source, binding, _, _ = bundle
    artifact = tmp_path / "canonical.zip"
    expected = publish_snapshot(str(source), binding, artifact, include_git=True)
    ready = tmp_path / "workspace"
    ready.mkdir()
    result = materialize_snapshot(artifact, expected["sha256"], binding, ready, restore_git=True)
    assert result["identity"] == binding
    assert git(ready, "rev-parse", "HEAD") == binding["commit"]
    assert not (ready / ".git" / "config").exists()
    assert not (ready / ".git" / "objects" / "info" / "alternates").exists()
    inventory = GitInventory(str(ready))
    try:
        tree = inventory.root_tree(binding["commit"])
        entry = inventory.path_entry(tree, "tracked.py")
        assert inventory.read_object(entry.object_id, kind="blob", max_bytes=30) == b"value = 1\n"
    finally:
        inventory.close()
    assert (ready / "tracked.py").read_bytes() == b"value = 1\n"

    scanner = tmp_path / "scan"
    scanner.mkdir()
    materialize_snapshot(artifact, expected["sha256"], binding, scanner)
    assert not (scanner / ".git").exists()


def test_source_only_handoff_cannot_feed_canonical_git_index(bundle, tmp_path):
    _, binding, artifact, receipt = bundle
    destination = tmp_path / "index-workspace"
    destination.mkdir()
    with pytest.raises(HandoffError, match="Git provenance"):
        materialize_snapshot(artifact, receipt["sha256"], binding, destination, restore_git=True)
    assert not list(destination.iterdir())


def test_wrong_digest_and_wrong_tenant_fail_before_extraction(bundle, tmp_path):
    _, binding, artifact, receipt = bundle
    dst = tmp_path / "dst"
    dst.mkdir()
    with pytest.raises(HandoffError, match="digest"):
        materialize_snapshot(artifact, "0" * 64, binding, dst)
    assert not list(dst.iterdir())
    with pytest.raises(HandoffError, match="binding"):
        materialize_snapshot(artifact, receipt["sha256"],
                             {**binding, "tenant": str(uuid4())}, dst)
    assert not list(dst.iterdir())


def test_tampered_artifact_fails_closed(bundle, tmp_path):
    _, binding, artifact, receipt = bundle
    changed = tmp_path / "changed.zip"
    changed.write_bytes(artifact.read_bytes() + b"tampered")
    dst = tmp_path / "dst"
    dst.mkdir()
    with pytest.raises(HandoffError, match="digest"):
        materialize_snapshot(changed, receipt["sha256"], binding, dst)


def test_manifest_path_constraints():
    from app.execution.snapshot_handoff import _path
    for value in ("../outside", "/outside", "x/.git/config", "x\\y", "x//y", "C:foo"):
        with pytest.raises(HandoffError):
            _path(value)


def test_conflicting_paths_are_rejected():
    from app.execution.snapshot_handoff import _register_path
    for first, second in (("a", "a/b"), ("a/b", "a"), ("A/x", "a/y"), ("a", "A")):
        paths, dirs, spelling = set(), set(), {}
        _register_path(first, paths, dirs, spelling)
        with pytest.raises(HandoffError):
            _register_path(second, paths, dirs, spelling)


def test_undeclared_entry_is_rejected_before_any_extraction(bundle, tmp_path):
    from zipfile import ZipFile
    from app.execution.snapshot_handoff import _write
    _, binding, artifact, _ = bundle
    modified = tmp_path / "extra.zip"
    modified.write_bytes(artifact.read_bytes())
    with ZipFile(modified, "a") as archive:
        _write(archive, "source/undeclared.py", b"unverified")
    digest = hashlib.sha256(modified.read_bytes()).hexdigest()
    dst = tmp_path / "dst"
    dst.mkdir()
    with pytest.raises(HandoffError, match="Undeclared"):
        materialize_snapshot(modified, digest, binding, dst)
    assert not list(dst.iterdir())


def test_manifest_duplicate_keys_are_rejected():
    from app.execution.snapshot_handoff import _unique_object
    with pytest.raises(HandoffError, match="Duplicate"):
        _unique_object([("version", 1), ("version", 1)])


def test_non_zip_with_matching_digest_is_rejected(bundle, tmp_path):
    _, binding, _, _ = bundle
    artifact = tmp_path / "malformed.zip"
    artifact.write_bytes(b"not an archive")
    dst = tmp_path / "dst"
    dst.mkdir()
    with pytest.raises(HandoffError, match="Malformed"):
        materialize_snapshot(artifact, hashlib.sha256(artifact.read_bytes()).hexdigest(), binding, dst)
    assert not list(dst.iterdir())


def test_bounded_bundle_copy_checks_size_and_digest(monkeypatch):
    from io import BytesIO
    from app.execution import snapshot_handoff

    monkeypatch.setattr(snapshot_handoff, "MAX_BUNDLE_BYTES", 4)
    target = BytesIO()
    assert snapshot_handoff.copy_bounded_bundle(BytesIO(b"1234"), target) == hashlib.sha256(b"1234").hexdigest()
    assert target.getvalue() == b"1234"
    with pytest.raises(HandoffError, match="size"):
        snapshot_handoff.copy_bounded_bundle(BytesIO(b"12345"), BytesIO())
