"""Adversarial tests for cross-tenant/cross-repo fact cache isolation (Section 13)
and deterministic causal scheduler status/completeness/error honesty (Section 6).
"""

from __future__ import annotations

import threading
from pathlib import Path

from app.analysis.core import build_scan_causal_intelligence
from app.ingestion.manifest import build_manifest
from app.services.causal_investigation import (
    get_revision_facts,
    invalidate_revision_facts,
    record_revision_facts,
)


def test_revision_fact_store_strict_isolation_across_tenants_repos_versions_and_policies():
    rev = "e" * 40
    snap = "snap-shared-id"
    invalidate_revision_facts(snapshot=snap, revision=rev)

    record_revision_facts(
        snap,
        rev,
        {
            "scan_causal_conclusions": [
                {"code": "ZERO_DIVISOR", "path": "app/calc.py", "line": 10, "evidence_class": "SOURCE_BOUND_CONCRETE_WITNESS", "state": "CONDITIONAL"}
            ],
            "scan_semantic_flows": [
                {"source_file": "app/in.py", "source_line": 2, "sink_file": "app/out.py", "sink_line": 8, "sink_kind": "SQL"}
            ],
            "disproved_sites": {("ZERO_DIVISOR", "app/calc.py", 10)},
        },
        tenant_id="tenant-A",
        repository_url="https://github.com/org-a/repo-one.git",
        engine_version="v1",
        policy_digest="policy-strict",
    )

    # 1. Cross-tenant isolation: tenant-B CANNOT read tenant-A's facts even on identical snapshot+revision+repo!
    assert get_revision_facts(snap, rev, tenant_id="tenant-B", repository_url="https://github.com/org-a/repo-one", engine_version="v1", policy_digest="policy-strict") == {}

    # 2. Cross-repository isolation: same commit SHA in repo-two CANNOT inherit repo-one's facts or disprovals!
    assert get_revision_facts(snap, rev, tenant_id="tenant-A", repository_url="https://github.com/org-a/repo-two", engine_version="v1", policy_digest="policy-strict") == {}

    # 3. Engine-version and policy-digest isolation
    assert get_revision_facts(snap, rev, tenant_id="tenant-A", repository_url="https://github.com/org-a/repo-one", engine_version="v2", policy_digest="policy-strict") == {}
    assert get_revision_facts(snap, rev, tenant_id="tenant-A", repository_url="https://github.com/org-a/repo-one", engine_version="v1", policy_digest="policy-relaxed") == {}

    # 4. Normalized URL match works for exact boundary
    hit = get_revision_facts(snap, rev, tenant_id="tenant-A", repository_url="https://github.com/org-a/repo-one/", engine_version="v1", policy_digest="policy-strict")
    assert len(hit["scan_causal_conclusions"]) == 1
    assert len(hit["scan_semantic_flows"]) == 1
    assert ("ZERO_DIVISOR", "app/calc.py", 10) in hit["disproved_sites"]

    # 5. Returned snapshot is a deep copy: caller mutation MUST NOT poison cache!
    hit["scan_causal_conclusions"].clear()
    hit["disproved_sites"].clear()
    hit2 = get_revision_facts(snap, rev, tenant_id="tenant-A", repository_url="https://github.com/org-a/repo-one", engine_version="v1", policy_digest="policy-strict")
    assert len(hit2["scan_causal_conclusions"]) == 1
    assert ("ZERO_DIVISOR", "app/calc.py", 10) in hit2["disproved_sites"]

    # 6. Partial/weaker batch MUST NOT overwrite stronger evidence or wipe non-empty flows!
    record_revision_facts(
        snap,
        rev,
        {
            "scan_causal_conclusions": [
                {"code": "ZERO_DIVISOR", "path": "app/calc.py", "line": 10, "evidence_class": "UNRESOLVED_EVIDENCE", "state": "UNRESOLVED"}
            ],
            "scan_semantic_flows": [],
        },
        tenant_id="tenant-A",
        repository_url="https://github.com/org-a/repo-one",
        engine_version="v1",
        policy_digest="policy-strict",
    )
    after_weak = get_revision_facts(snap, rev, tenant_id="tenant-A", repository_url="https://github.com/org-a/repo-one", engine_version="v1", policy_digest="policy-strict")
    assert after_weak["scan_causal_conclusions"][0]["evidence_class"] == "SOURCE_BOUND_CONCRETE_WITNESS"
    assert len(after_weak["scan_semantic_flows"]) == 1

    # 7. Invalidation clears matching boundary cleanly
    removed = invalidate_revision_facts(tenant_id="tenant-A", repository_url="https://github.com/org-a/repo-one")
    assert removed >= 1
    assert get_revision_facts(snap, rev, tenant_id="tenant-A", repository_url="https://github.com/org-a/repo-one", engine_version="v1", policy_digest="policy-strict") == {}


def test_revision_fact_store_concurrent_writers_are_thread_safe():
    rev = "f" * 40
    snap = "snap-concurrent"
    invalidate_revision_facts(snapshot=snap, revision=rev)
    errors: list[Exception] = []

    def _worker(tid: int) -> None:
        try:
            for i in range(25):
                record_revision_facts(
                    snap,
                    rev,
                    {"screen_summaries": {f"mod_{tid}_{i}.py": {"risk_score": i}}},
                    tenant_id=f"tenant-{tid}",
                    repository_url="https://github.com/org/concurrent",
                )
                got = get_revision_facts(
                    snap,
                    rev,
                    tenant_id=f"tenant-{tid}",
                    repository_url="https://github.com/org/concurrent",
                )
                assert f"mod_{tid}_{i}.py" in got["screen_summaries"]
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    invalidate_revision_facts(snapshot=snap, revision=rev)


def test_causal_intelligence_scheduler_exposes_explicit_statuses_errors_and_real_coverage(tmp_path: Path, monkeypatch):
    # Create a repo where 3 files exist, cap max_files=2 so coverage is honestly PARTIAL!
    (tmp_path / "a_producer.py").write_text("def fetch_rows(flag):\n    return [] if not flag else [1]\n", encoding="utf-8")
    (tmp_path / "b_consumer.py").write_text("from a_producer import fetch_rows\ndef avg(flag):\n    rows = fetch_rows(flag)\n    return sum(rows) / len(rows)\n", encoding="utf-8")
    (tmp_path / "c_extra.py").write_text("def noop(x):\n    return x + 1\n", encoding="utf-8")

    manifest = build_manifest(
        repo_dir=str(tmp_path),
        repository_url="https://github.com/org/scheduler-test",
        commit_hash="1" * 40,
    )

    # Simulate SEMANTIC_SECURITY_FLOW_ENGINE raising an internal exception —
    # MUST report status="FAILED" (NEVER masquerade as 0 findings / COMPLETED!)
    import app.semantics as sem_mod
    monkeypatch.setattr(sem_mod, "analyze_security_flows", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("boom")))

    ci = build_scan_causal_intelligence(
        str(tmp_path),
        manifest,
        max_files=2,
        tenant_id="tenant-sched",
    )

    # 1. Partner co-scheduling selected BOTH producer and consumer within max_files=2!
    assert ci["files_analyzed"] == 2
    assert any(c["code"] == "UPSTREAM_EMPTY_COLLECTION_ZERO_DIVISOR" for c in ci["admitted_conclusions"])

    # 2. Failed engine is honestly reported as FAILED, never hidden as COMPLETED with 0 findings!
    es = ci["engine_statuses"]
    assert es["SEMANTIC_SECURITY_FLOW_ENGINE"]["status"] == "FAILED"
    assert es["SEMANTIC_SECURITY_FLOW_ENGINE"]["error"] == "RuntimeError"
    assert "ENGINE_FAILED:SEMANTIC_SECURITY_FLOW_ENGINE" in ci["limitations"]

    # 3. Non-applicable JS cross-language engine is honestly NOT_APPLICABLE!
    assert es["CROSS_LANGUAGE_CONTRACT_ENGINE"]["status"] == "NOT_APPLICABLE"

    # 4. Real semantic coverage reports PARTIAL (2/3 eligible files deeply analyzed, 1 pending)!
    sc = ci["semantic_coverage"]
    assert sc["eligible_source_files"] == 3
    assert sc["deeply_analyzed_files"] == 2
    assert sc["pending_files"] == 1
    assert sc["semantic_completeness_status"] == "PARTIAL"
    assert sc["semantic_coverage_ratio"] == round(2 / 3, 4)

    # 5. Controlled enable/disable ablation flag works cleanly (`NOT_SCHEDULED` for disabled engines)
    ci_abl = build_scan_causal_intelligence(
        str(tmp_path),
        manifest,
        max_files=3,
        enabled_engines={"ATTESTED_CONTRACT_ENGINE"},
    )
    assert ci_abl["engine_statuses"]["COMPOSITIONAL_CAUSAL_ENGINE"]["status"] == "NOT_SCHEDULED"
    assert ci_abl["engine_statuses"]["ATTESTED_CONTRACT_ENGINE"]["status"] == "COMPLETED"
