"""Ensure the runtime and compatibility key helpers share one authority digest."""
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
