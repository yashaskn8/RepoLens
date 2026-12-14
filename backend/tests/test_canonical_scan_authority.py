"""Ensure the runtime and compatibility key helpers share one authority digest."""
from pathlib import Path

import pytest

from app.analysis.authority import authority_digest, runtime_authorities
from app.analysis.reuse import exact_reuse_key


def test_exact_runtime_identity_is_canonical():
    values = runtime_authorities(
        repository_url="https://github.com/example/repo", commit_sha="a" * 40,
        tenant_id="tenant-a", policy_snapshot_id="policy", scanner_summary=None,
    )
    expected = authority_digest(values)
    assert expected is not None
    assert exact_reuse_key(
        tenant_id=values["tenant"], repository_id=values["repository"],
        commit_sha=values["commit"], authorities=values,
    ) == expected
    assert exact_reuse_key(
        tenant_id=values["tenant"], repository_id=values["repository"],
        commit_sha=values["commit"], authorities={**values, "verifier": None},
    ) is None


@pytest.mark.parametrize("module", [
    "deepresolve_output.py", "deepresolve_frames.py", "deepresolve_numeric_witness.py",
    "deepresolve_function_scope.py", "deepresolve_path_witness.py",
])
def test_receiver_proof_dependencies_invalidate_scan_reuse(monkeypatch, module):
    def identity():
        return authority_digest(runtime_authorities(
            repository_url="https://example.invalid/test", commit_sha="b" * 40,
            tenant_id="tenant", policy_snapshot_id="policy", scanner_summary=None,
        ))

    before = identity()
    read = Path.read_bytes
    monkeypatch.setattr(Path, "read_bytes", lambda path: read(path) + (b"\n# change" if path.name == module else b""))
    after = identity()
    assert before and after and before != after
