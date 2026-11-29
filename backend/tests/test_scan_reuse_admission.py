"""Regression checks for conservative reuse and dormant-path admission."""

from types import SimpleNamespace

import pytest

from app.analysis.reuse import ReuseDecision
from app.services import scan_reuse


def _scan(id, *, tenant="tenant-a", repository="https://github.com/example/repo", commit="a" * 40):
    return SimpleNamespace(
        id=id,
        owner_user_id=tenant,
        repository_url=repository,
        commit_hash=commit,
        status="COMPLETED",
        model_metadata={
            "analysis_authority_fingerprint": "exact",
            "analysis_compatibility_fingerprint": "compatible",
        },
        findings=[SimpleNamespace(id="one"), SimpleNamespace(id="two")],
    )


@pytest.mark.parametrize("target", [
    _scan("target", tenant="tenant-b"),
    _scan("target", repository="https://github.com/example/other"),
    _scan("target", commit="b" * 40),
    _scan("source"),
])
def test_exact_copy_rejects_scope_mismatch(target):
    with pytest.raises(ValueError, match="matching recorded"):
        scan_reuse.copy_exact_verified_findings(
            None, source_scan=_scan("source"), target_scan=target,
            authority_fingerprint="exact",
        )


def test_exact_copy_rejects_unrecorded_authority():
    target = _scan("target")
    target.model_metadata = {}
    with pytest.raises(ValueError, match="matching recorded"):
        scan_reuse.copy_exact_verified_findings(
            None, source_scan=_scan("source"), target_scan=target,
            authority_fingerprint="exact",
        )


def _incremental(source, target, **kwargs):
    return scan_reuse.copy_incremental_verified_findings(
        None, source_scan=source, target_scan=target, repo_dir="not-read",
        previous_authority_fingerprint="compatible",
        current_authority_fingerprint="compatible", **kwargs,
    )


def test_incremental_default_is_fail_closed():
    with pytest.raises(ValueError, match="complete change discovery"):
        _incremental(_scan("source"), _scan("target", commit="b" * 40))


def test_incremental_cannot_override_actual_tenant_identity():
    with pytest.raises(ValueError, match="matching recorded"):
        _incremental(_scan("source"), _scan("target", tenant="tenant-b", commit="b" * 40),
                     scope_complete=True, tenant_matches=True)


def test_every_incremental_candidate_receives_same_change_scope(monkeypatch):
    seen = []

    def revalidate(finding, **kwargs):
        seen.append((tuple(kwargs["changed_files"]), tuple(kwargs["changed_symbols"]), tuple(kwargs["changed_dependencies"])))
        return ReuseDecision(False, "fresh analysis")

    monkeypatch.setattr(scan_reuse, "revalidate_finding", revalidate)
    result = _incremental(
        _scan("source"), _scan("target", commit="b" * 40), scope_complete=True,
        changed_files=iter(["src.py"]), changed_symbols=iter(["symbol"]), changed_dependencies=iter(["dep"]),
    )
    assert seen == [(("src.py",), ("symbol",), ("dep",))] * 2
    assert result["copied"] == 0
    assert result["rejected"] == 2
