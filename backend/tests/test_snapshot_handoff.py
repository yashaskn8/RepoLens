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
