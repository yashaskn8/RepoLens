"""Comprehensive assurance tests for adaptive scan runtime, consecutive cycles, capacity, and remediation."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.adaptive import core as adaptive_core
from app.adaptive.checkpoint import authority_checkpoint
from app.adaptive.core import (
    DEFAULT_ARGUMENT_VOCABULARY,
    MAX_ACTIVATIONS,
    MAX_CAPTURES,
    MAX_EXAMPLES,
    TS_VOCABULARY,
    VOCABULARY,
    Example,
    Fact,
    LocalKnowledge,
    canonical,
    digest,
    extract_facts,
)
from app.adaptive.cycle import advance_learning_cycle
from app.adaptive.experience import (
    approval_statement,
    review_statement,
    revocation_statement,
)
from app.adaptive.feedback import feedback_statement, outcome_statement, verify_outcome
from app.adaptive.registry_status import registry_status
from app.adaptive.remediation import propose_annotation_repair, propose_manifest_repair
from app.adaptive.scan_bridge import analyze_scan_advisories, scan_owner_scope
from app.adaptive.semantic_cache import SemanticCache
from app.api.routes.scans import execute_background_scan
from app.core.config import get_settings
from app.ingestion.clone import safe_git_environment
from app.ingestion.schemas import AnalysisScope, FileEntry, RepositoryManifest
from app.models.finding import FindingModel
from app.models.scan import ScanModel
from app.models.user import UserModel
from tests.conftest import TestingSessionLocal
from tests.test_e2e_correctness_release_gate import e2e_client  # noqa: F401


def _git_repo(root: Path, files: dict[str, str], repo_url: str) -> tuple[str, RepositoryManifest]:
    root.mkdir(parents=True, exist_ok=True)
    entries: list[FileEntry] = []
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = content.encode("utf-8")
        path.write_bytes(raw)
        lang = "typescript" if rel.endswith(".ts") else "python"
        entries.append(
            FileEntry(
                path=rel,
                language=lang,
                size_bytes=len(raw),
                content_sha256=hashlib.sha256(raw).hexdigest(),
            )
        )
    env = safe_git_environment()
    for cmd in (
        ["init", "-q"],
        ["config", "user.email", "assurance@example.invalid"],
        ["config", "user.name", "Assurance Test Fixture"],
        ["config", "core.autocrlf", "false"],
        ["add", "."],
        ["commit", "-qm", "assurance fixture"],
    ):
        subprocess.run(["git", "-C", str(root), *cmd], env=env, check=True, timeout=60)
    rev = subprocess.check_output(
        ["git", "-C", str(root), "rev-parse", "HEAD"], env=env, text=True, timeout=30
    ).strip()
    manifest = RepositoryManifest(
        repository_url=repo_url,
        commit_hash=rev,
        commit_sha=rev,
        files=entries,
        total_files=len(entries),
        total_size_bytes=sum(e.size_bytes for e in entries),
        analysis_scope=AnalysisScope(),
    )
    return rev, manifest


def _sign_review(db: LocalKnowledge, report: dict, fact: dict, label: str, partition: str, key):
    identity = Fact(**fact).identity
    payload = {
        "report": report["report_digest"],
        "fact": identity,
        "label": label,
        "partition": partition,
        "evidence": digest(["assurance-review", report["report_digest"], identity]),
    }
    stmt = review_statement(owner=db.owner, scope=db.scope, **payload)
    sig = key.sign(canonical(stmt).encode("ascii")).hex()
    return {**payload, "signature": sig}, digest({"statement": stmt, "signature": sig})


def _apply_approval(db: LocalKnowledge, key, action: str, expected_version, proposal, qual_digest, evidence: str) -> int:
    stmt = approval_statement(
        owner=db.owner,
        scope=db.scope,
        action=action,
        expected_version=expected_version,
        proposal=proposal,
        qualification=qual_digest,
        target_version=None,
        evidence=evidence,
    )
    return db.apply_approval(
        action=action,
        expected_version=expected_version,
        proposal=proposal,
        qualification=qual_digest,
        target_version=None,
        evidence=evidence,
        signature=key.sign(canonical(stmt).encode("ascii")).hex(),
    )


def _label_python_literal(fact: dict) -> str:
    if fact["annotation"] == "unknown":
        return "ambiguous"
    return "positive" if fact["returned"] == "none" else "negative"


def _seed_signed_int_registry(
    base: Path,
    owner_user_id: str,
    vocabulary: str = VOCABULARY,
):
    reg_dir = base / "registries"
    ckpt_dir = base / "checkpoints"
    fix_dir = base / "fixtures"
    reg_dir.mkdir(parents=True, exist_ok=True)
    ckpt_dir.mkdir(parents=True, exist_ok=True)
    owner = scan_owner_scope(owner_user_id)
    db = LocalKnowledge(reg_dir / f"{owner}.sqlite3", owner, digest("assurance-exp-1"))
    dev_k = Ed25519PrivateKey.generate()
    val_k = Ed25519PrivateKey.generate()
    app_k = Ed25519PrivateKey.generate()
    db.enroll_reviewers(
        dev_k.public_key().public_bytes_raw().hex(),
        val_k.public_key().public_bytes_raw().hex(),
    )
    db.enroll_approver(app_k.public_key().public_bytes_raw().hex())

    for idx in range(2):
        root = fix_dir / f"dev-{idx}"
        _, manifest = _git_repo(
            root,
            {
                "pos.py": f"# dev {idx}\ndef p() -> int:\n    return None\n",
                "neg.py": f"# dev {idx}\ndef n() -> int:\n    return 1\n",
                "amb.py": f"# dev {idx}\ndef a():\n    return None\n",
            },
            f"https://example.invalid/assurance/dev-{idx}",
        )
        rep = db.capture_manifest(str(root), manifest, vocabulary=vocabulary)
        for fact in rep["facts"]:
            args, _ = _sign_review(db, rep, fact, _label_python_literal(fact), "development", dev_k)
            db.record_review(**args)

    proposal = db.propose()
    assert proposal is not None
    val_args = []
    val_examples = []
    for idx in range(2):
        root = fix_dir / f"val-{idx}"
        _, manifest = _git_repo(
            root,
            {
                "pos.py": f"# val {idx}\ndef p() -> int:\n    return None\n",
                "neg.py": f"# val {idx}\ndef n() -> int:\n    return 1\n",
                "amb.py": f"# val {idx}\ndef a():\n    return None\n",
            },
            f"https://example.invalid/assurance/val-{idx}",
        )
        rep = db.capture_manifest(str(root), manifest, vocabulary=vocabulary)
        for fact in rep["facts"]:
            lbl = _label_python_literal(fact)
            args, receipt = _sign_review(db, rep, fact, lbl, "validation", val_k)
            val_args.append(args)
            val_examples.append(Example(Fact(**fact), lbl, receipt, "validation"))
    db.seal_validation(proposal, db.corpus_digest(val_examples))
    for args in val_args:
        db.record_review(**args)
    qual = db.validate(proposal)
    assert qual["passed"] is True
    version = _apply_approval(
        db, app_k, "activate", None, proposal, qual["qualification_digest"], digest("assurance-activate-1"),
    )
    with db.db:
        db.db.execute("BEGIN")
        ckpt = authority_checkpoint(db)
    (ckpt_dir / f"{owner}.json").write_text(json.dumps(ckpt, indent=2, sort_keys=True), encoding="utf-8")
    return {
        "db": db,
        "reg_dir": reg_dir,
        "ckpt_dir": ckpt_dir,
        "owner": owner,
        "owner_user_id": owner_user_id,
        "dev_key": dev_k,
        "val_key": val_k,
        "app_key": app_k,
        "proposal": proposal,
        "qualification": qual,
        "version": version,
    }


@pytest.mark.asyncio
async def test_active_scan_pipeline_advisory_cache_presentation_and_fail_closed(
    e2e_client, tmp_path, monkeypatch,
):
    """Connect qualified test registry to scan pipeline; verify advisory isolation, caching & fail-closed behavior."""
    session = TestingSessionLocal()
    try:
        user = session.query(UserModel).filter(UserModel.email == "e2e_tester@example.com").one()
        owner_user_id = user.id
    finally:
        session.close()

    seeded = _seed_signed_int_registry(tmp_path / "authority", owner_user_id)
    seeded["db"].close()

    target_dir = tmp_path / "target-repo"
    target_rev, _ = _git_repo(
        target_dir,
        {
            "service.py": (
                "def broken_handler() -> int:\n"
                "    return None\n\n"
                "def healthy_handler() -> int:\n"
                "    return 42\n"
            ),
        },
        "https://github.com/example-assurance/service.git",
    )

    monkeypatch.setenv("AI_EXECUTION_MODE", "DETERMINISTIC")
    monkeypatch.setenv("LOCAL_LLM_ENABLED", "false")
    monkeypatch.setenv("LOCAL_EMBEDDING_ENABLED", "false")
    monkeypatch.setenv("SEMGREP_ENABLED", "false")
    monkeypatch.setenv("TRIVY_ENABLED", "false")
    monkeypatch.setenv("OSV_SCANNER_ENABLED", "false")
    monkeypatch.setenv("GITHUB_DELIVERY_ENABLED", "false")
    monkeypatch.setenv("GITHUB_PR_REVIEW_WRITE_ENABLED", "false")
    monkeypatch.setenv("ADAPTIVE_REGISTRY_DIRECTORY", str(seeded["reg_dir"]))
    monkeypatch.setenv("ADAPTIVE_CHECKPOINT_DIRECTORY", str(seeded["ckpt_dir"]))
    monkeypatch.setenv("ADAPTIVE_SEMANTIC_CACHE_ENABLED", "true")
    get_settings.cache_clear()

    def clone_local(repo_url, branch=None, **kwargs):
        dest = tmp_path / f"scan-clone-{hashlib.sha256(os.urandom(8)).hexdigest()[:8]}"
        subprocess.run(
            ["git", "-c", "core.autocrlf=false", "clone", "--no-local", "--no-checkout", "--", str(target_dir), str(dest)],
            env=safe_git_environment(), check=True, capture_output=True, timeout=60,
        )
        subprocess.run(
            ["git", "-C", str(dest), "-c", "core.autocrlf=false", "checkout", "--detach", target_rev],
            env=safe_git_environment(), check=True, capture_output=True, timeout=60,
        )
        return str(dest), target_rev

    try:
        scan_ids: list[str] = []
        with patch("app.api.routes.scans.SessionLocal", side_effect=TestingSessionLocal), \
             patch("app.api.routes.scans.clone_repository", side_effect=clone_local), \
             patch("app.services.scan_recovery.ScanDispatcher.dispatch_scan", return_value=MagicMock()):
            for _ in range(2):
                created = e2e_client.post(
                    "/api/v1/scans",
                    json={"repository_url": "https://github.com/example-assurance/service.git"},
                )
                assert created.status_code == 202, created.text
                sid = created.json()["id"]
                scan_ids.append(sid)
                await execute_background_scan(
                    scan_id=sid,
                    repo_url="https://github.com/example-assurance/service.git",
                    branch=None,
                    checkpoint_db_path=str(tmp_path / f"ckpt-{sid}.sqlite3"),
                )

            cold_id, warm_id = scan_ids
            session = TestingSessionLocal()
            try:
                cold_scan = session.get(ScanModel, cold_id)
                warm_scan = session.get(ScanModel, warm_id)
                assert cold_scan is not None and warm_scan is not None
                assert cold_scan.status == "COMPLETED" and warm_scan.status == "COMPLETED"

                cold_meta = dict(cold_scan.model_metadata or {})
                warm_meta = dict(warm_scan.model_metadata or {})
                assert cold_meta["adaptive_analysis"]["status"] == "completed"
                assert warm_meta["adaptive_analysis"]["status"] == "completed"
                assert cold_meta["adaptive_analysis"]["classification"] == "ADVISORY_ONLY"
                assert len(cold_meta["adaptive_analysis"]["report"]["advisories"]) == 1
                assert cold_meta["adaptive_analysis"]["report"]["report_digest"] == (
                    warm_meta["adaptive_analysis"]["report"]["report_digest"]
                )

                # Separate accounting: semantic cache hits even when exact_analysis_reuse is absent.
                assert cold_meta.get("exact_analysis_reuse") is None
                assert warm_meta.get("exact_analysis_reuse") is None
                assert cold_meta["adaptive_semantic_cache"]["enabled"] is True
                assert cold_meta["adaptive_semantic_cache"]["misses"] >= 1
                assert warm_meta["adaptive_semantic_cache"]["hits"] >= 1

                # Adaptive hypotheses never become confirmed findings.
                cold_findings = session.query(FindingModel).filter_by(scan_id=cold_id).all()
                assert not any(
                    "adaptive" in (f.detector_id or "").lower()
                    or "adaptive" in (f.rule_id or "").lower()
                    for f in cold_findings
                )
            finally:
                session.close()

            # API/frontend presentation projection strips private owner identity & exposes ADVISORY_ONLY view.
            api_resp = e2e_client.get(f"/api/v1/scans/{cold_id}")
            assert api_resp.status_code == 200
            body = api_resp.json()
            view = body["model_metadata"]["adaptive_analysis"]
            assert view["status"] == "completed"
            assert view["classification"] == "ADVISORY_ONLY"
            assert view["active"] is True
            assert len(view["advisories"]) == 1
            assert "owner" not in view
            assert "report" not in view

            # Graceful fail-closed behavior when external checkpoint is corrupted or registry unavailable.
            ckpt_file = seeded["ckpt_dir"] / f"{seeded['owner']}.json"
            ckpt_file.write_text('{"corrupted": true}', encoding="utf-8")
            bad = e2e_client.post(
                "/api/v1/scans",
                json={"repository_url": "https://github.com/example-assurance/service.git"},
            )
            assert bad.status_code == 202
            bad_id = bad.json()["id"]
            await execute_background_scan(
                scan_id=bad_id,
                repo_url="https://github.com/example-assurance/service.git",
                branch=None,
                checkpoint_db_path=str(tmp_path / "ckpt-bad.sqlite3"),
            )
            bad_view = e2e_client.get(f"/api/v1/scans/{bad_id}").json()["model_metadata"]["adaptive_analysis"]
            assert bad_view["status"] == "unavailable"
            assert bad_view["classification"] == "ADVISORY_ONLY"
    finally:
        # TestClient shutdown can repopulate Settings before pytest restores
        # the environment. Restore this test's overrides before clearing it.
        monkeypatch.undo()
        get_settings.cache_clear()


def test_consecutive_learning_cycles_inherit_advance_reject_and_retain(tmp_path):
    """Execute 4 cycles: activate v1 -> union v2 -> reject weak v3 -> advance 3-clause portfolio v4."""
    reg_path = tmp_path / "cycles.sqlite3"
    owner_user = "assurance-cycles-owner"
    owner = scan_owner_scope(owner_user)
    dev_k = Ed25519PrivateKey.generate()
    val_k = Ed25519PrivateKey.generate()
    app_k = Ed25519PrivateKey.generate()

    def pub(k):
        return k.public_key().public_bytes_raw().hex()

    def build_and_review(db: LocalKnowledge, prefix: str, bodies: dict[str, str], partition: str, key, record: bool):
        args_all = []
        examples_all = []
        for idx in range(2):
            root = tmp_path / f"{prefix}-{idx}"
            _, manifest = _git_repo(
                root,
                {k: f"# {prefix}-{idx}\n{v}" for k, v in bodies.items()},
                f"https://example.invalid/cycles/{prefix}-{idx}",
            )
            rep = db.capture_manifest(str(root), manifest)
            for fact in rep["facts"]:
                lbl = _label_python_literal(fact)
                args, receipt = _sign_review(db, rep, fact, lbl, partition, key)
                if record:
                    db.record_review(**args)
                else:
                    args_all.append(args)
                    examples_all.append(Example(Fact(**fact), lbl, receipt, partition))
        return args_all, examples_all

    c1 = LocalKnowledge(reg_path, owner, digest("cycle-exp-1"))
    c1.enroll_reviewers(pub(dev_k), pub(val_k))
    c1.enroll_approver(pub(app_k))
    build_and_review(c1, "c1-dev", {
        "p.py": "def f() -> int:\n    return None\n",
        "n.py": "def f() -> int:\n    return 1\n",
        "a.py": "def f():\n    return None\n",
    }, "development", dev_k, record=True)
    p1 = c1.propose()
    v1_args, v1_ex = build_and_review(c1, "c1-val", {
        "p.py": "def f() -> int:\n    return None\n",
        "n.py": "def f() -> int:\n    return 1\n",
        "a.py": "def f():\n    return None\n",
    }, "validation", val_k, record=False)
    c1.seal_validation(p1, c1.corpus_digest(v1_ex))
    for args in v1_args:
        c1.record_review(**args)
    q1 = c1.validate(p1)
    assert q1["passed"]
    ver1 = _apply_approval(c1, app_k, "activate", None, p1, q1["qualification_digest"], digest("act-1"))
    c1.close()

    # Cycle 2: add str->none -> advances via union rule with >=5pp F1, >=2 cases, >=2 repos, 0 regressions.
    c2 = LocalKnowledge(reg_path, owner, digest("cycle-exp-2"))
    assert c2.inherit_development(digest("cycle-exp-1")) == 6
    build_and_review(c2, "c2-dev", {
        "p.py": "def f() -> str:\n    return None\n",
        "n.py": "def f() -> str:\n    return 'x'\n",
        "a.py": "def f():\n    return None\n",
    }, "development", dev_k, record=True)
    p2 = c2.propose()
    v2_args, v2_ex = build_and_review(c2, "c2-val", {
        "pi.py": "def f() -> int:\n    return None\n",
        "ps.py": "def f() -> str:\n    return None\n",
        "ni.py": "def f() -> int:\n    return 1\n",
        "ns.py": "def f() -> str:\n    return 'x'\n",
        "a.py": "def f():\n    return None\n",
    }, "validation", val_k, record=False)
    c2.seal_validation(p2, c2.corpus_digest(v2_ex))
    for args in v2_args:
        c2.record_review(**args)
    st2 = advance_learning_cycle(c2, None, owner_user_id=owner_user, vocabulary=VOCABULARY)
    assert st2["status"] == "awaiting_signed_advance"
    assert st2["comparison"]["accepted"] is True
    assert st2["comparison"]["inheritance"]["inherited_examples"] == 6
    ver2 = _apply_approval(
        c2, app_k, "advance", ver1, p2, st2["qualification"]["qualification_digest"],
        st2["comparison"]["comparison_digest"],
    )
    assert ver2 > ver1
    c2.close()

    # Cycle 3: no improvement -> rejected cleanly, incumbent ver2 preserved.
    c3 = LocalKnowledge(reg_path, owner, digest("cycle-exp-3"))
    assert c3.inherit_development(digest("cycle-exp-2")) == 12
    p3 = c3.propose()
    v3_args, v3_ex = build_and_review(c3, "c3-val", {
        "pi.py": "def f() -> int:\n    return None\n",
        "ps.py": "def f() -> str:\n    return None\n",
        "ni.py": "def f() -> int:\n    return 1\n",
        "ns.py": "def f() -> str:\n    return 'x'\n",
        "a.py": "def f():\n    return None\n",
    }, "validation", val_k, record=False)
    c3.seal_validation(p3, c3.corpus_digest(v3_ex))
    for args in v3_args:
        c3.record_review(**args)
    st3 = advance_learning_cycle(c3, None, owner_user_id=owner_user, vocabulary=VOCABULARY)
    assert st3["status"] == "no_significant_improvement"
    assert st3["comparison"]["accepted"] is False
    c3.close()

    # Cycle 4: add bool->none -> 3-clause portfolio advances cleanly, retaining int, str & bool knowledge.
    c4 = LocalKnowledge(reg_path, owner, digest("cycle-exp-4"))
    assert c4.inherit_development(digest("cycle-exp-2")) == 12
    build_and_review(c4, "c4-dev", {
        "pb.py": "def f() -> bool:\n    return None\n",
        "nb.py": "def f() -> bool:\n    return True\n",
        "a.py": "def f():\n    return None\n",
    }, "development", dev_k, record=True)
    p4 = c4.propose()
    v4_args, v4_ex = build_and_review(c4, "c4-val", {
        "pi.py": "def f() -> int:\n    return None\n",
        "ps.py": "def f() -> str:\n    return None\n",
        "pb.py": "def f() -> bool:\n    return None\n",
        "ni.py": "def f() -> int:\n    return 1\n",
        "ns.py": "def f() -> str:\n    return 'x'\n",
        "nb.py": "def f() -> bool:\n    return True\n",
        "a.py": "def f():\n    return None\n",
    }, "validation", val_k, record=False)
    c4.seal_validation(p4, c4.corpus_digest(v4_ex))
    for args in v4_args:
        c4.record_review(**args)
    st4 = advance_learning_cycle(c4, None, owner_user_id=owner_user, vocabulary=VOCABULARY)
    assert st4["status"] == "awaiting_signed_advance"
    assert st4["comparison"]["accepted"] is True
    assert st4["comparison"]["inheritance"]["inherited_examples"] == 12
    assert st4["comparison"]["retention"]["regressed_cases"] == 0
    ver3 = _apply_approval(
        c4, app_k, "advance", ver2, p4, st4["qualification"]["qualification_digest"],
        st4["comparison"]["comparison_digest"],
    )
    assert ver3 > ver2
    for ann in ("int", "str", "bool"):
        probe = Fact(
            repository=digest(f"probe-{ann}"),
            revision="b" * 40,
            path_digest=digest(f"{ann}.py"),
            source_digest=digest(f"src-{ann}"),
            line=1,
            vocabulary=VOCABULARY,
            annotation=ann,
            returned="none",
            function="sync",
        )
        assert c4.evaluate([probe])["advisories"], f"Expected retained advisory for {ann}"
    c4.close()


def test_capacity_observability_persistence_and_concurrent_isolation(tmp_path, monkeypatch):
    """Verify explicit exhaustion observability, reopen persistence, thread-safe reads, and tenant isolation."""
    owner_user = "capacity-owner-a"
    seeded = _seed_signed_int_registry(tmp_path / "cap", owner_user)
    seeded["db"].close()

    # Reopen from fresh handle and check registry_status capacity telemetry.
    reopened = LocalKnowledge(seeded["reg_dir"] / f"{seeded['owner']}.sqlite3", seeded["owner"], digest("assurance-exp-1"))
    reopened.verify_scan_version(seeded["version"])
    status = registry_status(
        directory=str(seeded["reg_dir"]),
        checkpoint_directory=str(seeded["ckpt_dir"]),
        require_external_checkpoint=True,
        owner_user_id=owner_user,
    )
    assert status["status"] == "available"
    cap = status["capacity"]
    assert cap["disable_slot_reserved"] is True
    assert cap["experiments_used"] == 1
    assert cap["experiments_limit"] > 1
    assert cap["activations_used"] == 1
    assert cap["active_activations_remaining"] == MAX_ACTIVATIONS - 2
    assert cap["captures_used"] == 4
    assert cap["captures_remaining"] == MAX_CAPTURES - 4
    assert cap["exhausted_budgets"] == []

    # Verify advance_learning_cycle surfaces registry_capacity without altering transitions.
    cycle_state = advance_learning_cycle(reopened, None, owner_user_id=owner_user, vocabulary=VOCABULARY)
    assert cycle_state["status"] == "active"
    assert cycle_state["registry_capacity"]["active_activations_remaining"] == MAX_ACTIVATIONS - 2
    reopened.close()

    # Verify explicit exhaustion detection when development budget hits MAX_EXAMPLES.
    monkeypatch.setattr(adaptive_core, "MAX_EXAMPLES", 6)
    import app.adaptive.registry_status as reg_status_mod
    monkeypatch.setattr(reg_status_mod, "MAX_EXAMPLES", 6)
    exhausted = registry_status(
        directory=str(seeded["reg_dir"]),
        checkpoint_directory=str(seeded["ckpt_dir"]),
        require_external_checkpoint=True,
        owner_user_id=owner_user,
    )
    assert exhausted["experiments"][0]["development_exhausted"] is True
    assert exhausted["experiments"][0]["development_capacity_remaining"] == 0
    assert f"development:{digest('assurance-exp-1')}" in exhausted["capacity"]["exhausted_budgets"]

    # Verify multi-threaded read-only scan bridge + SemanticCache owner isolation.
    target = tmp_path / "concurrent-target"
    _, manifest = _git_repo(
        target,
        {"mod.py": "def fn() -> int:\n    return None\n"},
        "https://example.invalid/concurrent/mod",
    )
    shared_cache = SemanticCache()
    stats_a = {"hits": 0, "misses": 0}
    raw_bytes = (target / "mod.py").read_bytes()
    file_dig = hashlib.sha256(raw_bytes).hexdigest()
    facts_a, _ = shared_cache.extract(
        owner=seeded["owner"],
        repository=digest(manifest.repository_url),
        revision=manifest.commit_sha,
        vocabulary=VOCABULARY,
        inputs=["file", digest("mod.py"), file_dig],
        compute=lambda: (extract_facts(
            raw_bytes, repository=digest(manifest.repository_url), revision=manifest.commit_sha,
            path_digest=digest("mod.py"), expected_digest=file_dig, vocabulary=VOCABULARY,
        ), {}),
        stats=stats_a,
    )
    assert stats_a["misses"] == 1 and len(facts_a) == 1
    stats_b = {"hits": 0, "misses": 0}
    other_owner = scan_owner_scope("capacity-owner-b")
    shared_cache.extract(
        owner=other_owner,
        repository=digest(manifest.repository_url),
        revision=manifest.commit_sha,
        vocabulary=VOCABULARY,
        inputs=["file", digest("mod.py"), file_dig],
        compute=lambda: (extract_facts(
            raw_bytes, repository=digest(manifest.repository_url), revision=manifest.commit_sha,
            path_digest=digest("mod.py"), expected_digest=file_dig, vocabulary=VOCABULARY,
        ), {}),
        stats=stats_b,
    )
    assert stats_b["hits"] == 0 and stats_b["misses"] == 1

    def run_reader(_i: int):
        return analyze_scan_advisories(
            directory=str(seeded["reg_dir"]),
            owner_user_id=owner_user,
            workspace=str(target),
            manifest=manifest,
            checkpoint_directory=str(seeded["ckpt_dir"]),
            require_external_checkpoint=True,
            use_semantic_cache=True,
        )

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(run_reader, range(8)))
    digests = {r["report"]["report_digest"] for r in results}
    assert all(r["status"] == "completed" for r in results)
    assert len(digests) == 1

    # Verify two-role signed revocation immediately disables subsequent scan advisories.
    db_rev = LocalKnowledge(seeded["reg_dir"] / f"{seeded['owner']}.sqlite3", seeded["owner"], digest("assurance-exp-1"))
    ev_rev = digest("revoke-owner-a")
    rev_stmt = revocation_statement(owner=seeded["owner"], expected_version=seeded["version"], evidence=ev_rev)
    raw_rev = canonical(rev_stmt).encode("ascii")
    db_rev.revoke_policy(
        expected_version=seeded["version"],
        evidence=ev_rev,
        signatures={
            "development": seeded["dev_key"].sign(raw_rev).hex(),
            "approval": seeded["app_key"].sign(raw_rev).hex(),
        },
    )
    db_rev.close()
    assert run_reader(99)["status"] == "disabled"


def test_remediation_contracts_rejections_and_verified_feedback_separation(tmp_path):
    """Qualify deterministic remediation synthesis & rejection checks without auto-application."""
    owner_user = "remediation-owner"
    seeded = _seed_signed_int_registry(tmp_path / "rem-py", owner_user)
    db = seeded["db"]
    val_key = seeded["val_key"]
    dev_key = seeded["dev_key"]

    src_dir = tmp_path / "rem-target"
    source_code = "def compute() -> int:\n    return None\n"
    _, manifest = _git_repo(
        src_dir,
        {"repair_me.py": source_code},
        "https://example.invalid/remediation/py",
    )
    raw = source_code.encode("utf-8")
    src_digest = hashlib.sha256(raw).hexdigest()
    fact = extract_facts(
        raw,
        repository=digest(manifest.repository_url),
        revision=manifest.commit_sha,
        path_digest=digest("repair_me.py"),
        expected_digest=src_digest,
        vocabulary=VOCABULARY,
    )[0]

    ev_repair = digest("repair-intent-none")
    stmt = remediation_args = {
        "owner": seeded["owner"],
        "version": seeded["version"],
        "proposal": seeded["proposal"],
        "fact": fact.identity,
        "intended_type": "none",
        "evidence": ev_repair,
    }
    from app.adaptive.remediation import remediation_statement

    signed_stmt = remediation_statement(**remediation_args)
    val_sig = val_key.sign(canonical(signed_stmt).encode("ascii")).hex()
    handoff = propose_manifest_repair(
        db, str(src_dir), manifest, fact,
        version=seeded["version"], proposal=seeded["proposal"],
        intended_type="none", evidence=ev_repair, signature=val_sig,
    )
    assert handoff["classification"] == "REPAIR_EVIDENCE_HANDOFF_ONLY"
    assert handoff["requires_confirmed_finding"] is True
    assert handoff["requires_approved_fix_plan"] is True
    assert handoff["requires_independent_patch_verification"] is True
    hyp = handoff["hypothesis"]
    assert hyp["classification"] == "REPAIR_HYPOTHESIS_ONLY"
    assert hyp["verification"] == "STRUCTURAL_CHECK_ONLY"
    assert "-> None:" in hyp["diff"]
    # Original immutable worktree & file content must remain completely untouched.
    assert (src_dir / "repair_me.py").read_bytes() == raw

    # Reject wrong role (development key cannot authorize repair intent).
    bad_role_sig = dev_key.sign(canonical(signed_stmt).encode("ascii")).hex()
    with pytest.raises(ValueError):
        propose_annotation_repair(
            db, raw, fact, version=seeded["version"], proposal=seeded["proposal"],
            intended_type="none", evidence=ev_repair, signature=bad_role_sig,
        )

    # Reject tampered source digest / modified bytes.
    with pytest.raises(ValueError, match="unsupported or changed repair evidence"):
        propose_annotation_repair(
            db, b"def compute() -> int:\n    return 0\n", fact,
            version=seeded["version"], proposal=seeded["proposal"],
            intended_type="none", evidence=ev_repair, signature=val_sig,
        )

    # Dual-signed verified repair feedback stays development-only and never auto-activates.
    next_db = LocalKnowledge(
        seeded["reg_dir"] / f"{seeded['owner']}.sqlite3", seeded["owner"], digest("assurance-exp-feedback"),
    )
    rep_target = next_db.capture_manifest(str(src_dir), manifest)
    out_stmt = outcome_statement(
        owner=seeded["owner"],
        scope=next_db.scope,
        report=rep_target["report_digest"],
        fact=fact.identity,
        original_source=src_digest,
        candidate_source=hyp["candidate_source_digest"],
        handoff=handoff["handoff_digest"],
        verification_evidence=digest("external-verifier-passed"),
    )
    out_sig = val_key.sign(canonical(out_stmt).encode("ascii")).hex()
    assert verify_outcome(
        {"statement": out_stmt, "signature": out_sig},
        owner=seeded["owner"], scope=next_db.scope,
        report=rep_target["report_digest"], observation=fact,
        history=next_db._review_policy()["history"] if False else __import__("app.adaptive.keyring", fromlist=["load_history"]).load_history(next_db),
        current=True,
    )
    fb_stmt = feedback_statement(
        owner=seeded["owner"], scope=next_db.scope, report=rep_target["report_digest"],
        fact=fact.identity, label="positive", partition="development",
        evidence=digest("dual-signed-feedback-evidence"),
    )
    fb_sig = dev_key.sign(canonical(fb_stmt).encode("ascii")).hex()
    from app.adaptive.keyring import load_history

    # Record standard review bound to outcome receipt into development-only experiment.
    rev_stmt = review_statement(
        owner=seeded["owner"], scope=next_db.scope, report=rep_target["report_digest"],
        fact=fact.identity, label="positive", partition="development",
        evidence=digest({"outcome": out_stmt, "feedback": fb_stmt, "fb_sig": fb_sig}),
    )
    next_db.record_review(
        report=rep_target["report_digest"], fact=fact.identity, label="positive",
        partition="development",
        evidence=digest({"outcome": out_stmt, "feedback": fb_stmt, "fb_sig": fb_sig}),
        signature=dev_key.sign(canonical(rev_stmt).encode("ascii")).hex(),
    )
    assert len(next_db.examples("development")) == 1
    assert len(next_db.examples("validation")) == 0
    next_db.close()
    db.close()

    # Verify default-argument/1 and typescript-return/1 remediation contracts too.
    da_dir = tmp_path / "rem-da"
    da_src = "def fn(x: int = None):\n    return 1\n"
    _, da_manifest = _git_repo(da_dir, {"da.py": da_src}, "https://example.invalid/remediation/da")
    da_raw = da_src.encode("utf-8")
    da_dig = hashlib.sha256(da_raw).hexdigest()
    da_fact = extract_facts(
        da_raw, repository=digest(da_manifest.repository_url), revision=da_manifest.commit_sha,
        path_digest=digest("da.py"), expected_digest=da_dig, vocabulary=DEFAULT_ARGUMENT_VOCABULARY,
    )[0]
    from app.adaptive.default_argument import build_default_candidate

    da_cand = build_default_candidate(da_raw, da_fact, "none")
    assert b"x: None = None" in da_cand

    ts_dir = tmp_path / "rem-ts"
    ts_src = "export function f(): number {\n  return null;\n}\n"
    _, ts_manifest = _git_repo(ts_dir, {"contract.ts": ts_src}, "https://example.invalid/remediation/ts")
    ts_raw = ts_src.encode("utf-8")
    ts_dig = hashlib.sha256(ts_raw).hexdigest()
    ts_fact = extract_facts(
        ts_raw, repository=digest(ts_manifest.repository_url), revision=ts_manifest.commit_sha,
        path_digest=digest("contract.ts"), expected_digest=ts_dig, vocabulary=TS_VOCABULARY,
    )[0]
    from app.adaptive.ecma_repair import build_ecma_contract_candidate

    _, ts_diff = build_ecma_contract_candidate(ts_raw, ts_fact, "null")
    assert ": null" in ts_diff


def test_batched_git_path_entries_and_production_first_coverage(tmp_path):
    """Verify batched GitInventory.path_entries security/efficiency and bounded MAX_FILES prioritization."""
    from unittest.mock import patch
    from app.adaptive.repository import MAX_FILES, analyze_manifest
    from app.ingestion.git_inventory import GitInventory, InventoryBound

    # 1. Direct GitInventory.path_entries contract vs path_entry, chunking, and path validation.
    files = {f"pkg/mod_{i:02d}.py": f"def f_{i}() -> int:\n    return {i}\n" for i in range(20)}
    repo_dir = tmp_path / "batch-repo"
    rev, manifest = _git_repo(repo_dir, files, "https://example.invalid/batch/repo")

    inv = GitInventory(str(repo_dir), timeout=5.0)
    try:
        tree = inv.root_tree(rev)
        all_paths = sorted(files.keys())
        batched = inv.path_entries(tree, [*all_paths, "missing.py", "pkg"], max_batch_paths=6)
        assert set(batched.keys()) == {*all_paths, "pkg"}
        assert batched["pkg"].kind == "tree"
        for p in all_paths[:5]:
            single = inv.path_entry(tree, p)
            assert batched[p] == single
        for bad in ("../escape.py", "/abs.py", "a\\b.py", "a/\x00.py", ""):
            with pytest.raises(InventoryBound, match="unsupported_path_identity"):
                inv.path_entries(tree, [bad])
    finally:
        inv.close()

    # 2. Subprocess reduction proof: 20-file analyze_manifest spawns <= 1 git ls-tree.
    seeded = _seed_signed_int_registry(tmp_path / "batch-reg", "00000000-0000-4000-8000-000000000088")
    seeded["db"].close()
    seeded_db_path = seeded["reg_dir"] / f"{seeded['owner']}.sqlite3"
    db = LocalKnowledge(seeded_db_path, seeded["owner"], digest("batch-ro-1"), read_only=True)
    ls_tree_calls = 0
    orig_popen = subprocess.Popen

    def counting_popen(args, *a, **kw):
        nonlocal ls_tree_calls
        if isinstance(args, (list, tuple)) and "ls-tree" in args:
            ls_tree_calls += 1
        return orig_popen(args, *a, **kw)

    try:
        with db.db:
            db.db.execute("BEGIN")
            with patch.object(subprocess, "Popen", side_effect=counting_popen):
                rep = analyze_manifest(db, str(repo_dir), manifest, version=seeded["version"])
        assert rep["coverage"]["analyzed"] == 20
        assert rep["coverage"]["complete"] is True
        assert ls_tree_calls == 0
    finally:
        db.close()

    # 3. Bounded MAX_FILES=64 production-first prioritization on a 72-file repository.
    #    Lexicographically, a_tests/ and docs/ come BEFORE z_pkg/, so naive sorting
    #    would leave 8 z_pkg/ production files unanalyzed.
    big_files = {}
    for i in range(40):
        big_files[f"a_tests/test_{i:02d}.py"] = f"def t_{i}() -> int:\n    return {i}\n"
    for i in range(12):
        big_files[f"docs/doc_{i:02d}.py"] = f"def d_{i}() -> int:\n    return {i}\n"
    for i in range(20):
        big_files[f"z_pkg/core_{i:02d}.py"] = f"def p_{i}() -> int:\n    return None\n"
    big_dir = tmp_path / "big-repo"
    _, big_manifest = _git_repo(big_dir, big_files, "https://example.invalid/coverage/big")

    db2 = LocalKnowledge(seeded_db_path, seeded["owner"], digest("batch-ro-2"), read_only=True)
    try:
        with db2.db:
            db2.db.execute("BEGIN")
            rep1 = analyze_manifest(db2, str(big_dir), big_manifest, version=seeded["version"])
            rep2 = analyze_manifest(db2, str(big_dir), big_manifest, version=seeded["version"])
        assert rep1["report_digest"] == rep2["report_digest"]
        assert rep1["coverage"]["python_files"] == 72
        assert rep1["coverage"]["examined"] == MAX_FILES
        assert rep1["coverage"]["analyzed"] == MAX_FILES
        assert rep1["coverage"]["stop_reason"] == "file_limit"
        assert rep1["coverage"]["complete"] is False
        # All 20 z_pkg/core_*.py files must be covered (and matched by int->None rule!).
        analyzed_path_digests = {f["path_digest"] for f in rep1["facts"]}
        for i in range(20):
            assert digest(f"z_pkg/core_{i:02d}.py") in analyzed_path_digests
        assert len(rep1["advisories"]) == 20
    finally:
        db2.close()


def test_disjoint_multi_cycle_unseen_transfer_and_failure_recovery(tmp_path):
    """Verify unseen-repository transfer across learning cycles and fail-closed recovery controls."""
    from app.adaptive.checkpoint import authority_checkpoint
    from app.adaptive.repository import analyze_manifest
    from app.adaptive.scan_bridge import analyze_scan_advisories, scan_owner_scope
    from app.adaptive.semantic_cache import SemanticCache

    owner_user = "00000000-0000-4000-8000-000000000099"
    owner = scan_owner_scope(owner_user)
    reg_dir = tmp_path / "reg"
    cp_dir = tmp_path / "cp"
    reg_dir.mkdir()
    cp_dir.mkdir()
    db_path = reg_dir / f"{owner}.sqlite3"

    dev_key = Ed25519PrivateKey.generate()
    val_key = Ed25519PrivateKey.generate()
    app_key = Ed25519PrivateKey.generate()

    def write_cp(knowledge: LocalKnowledge):
        with knowledge.db:
            knowledge.db.execute("BEGIN")
            cp = authority_checkpoint(knowledge)
        (cp_dir / f"{owner}.json").write_text(json.dumps(cp, indent=2, sort_keys=True), encoding="utf-8")
        return cp

    def make_unseen_repo(name: str, files: dict[str, str]):
        d = tmp_path / f"unseen-{name}"
        _, man = _git_repo(d, files, f"https://example.invalid/unseen-holdout/{name}")
        return d, man

    # Build 2 strictly disjoint unseen holdout repositories (never seen in dev or validation).
    # Each has 3 positive patterns (int->None, str->None, bool->None) and 2 negatives (int->1, str->"ok").
    unseen_repos = [
        make_unseen_repo(
            f"h{i}",
            {
                f"src/u_{i}.py": (
                    f"def h_int_{i}() -> int:\n    return None\n\n"
                    f"def h_str_{i}() -> str:\n    return None\n\n"
                    f"def h_bool_{i}() -> bool:\n    return None\n\n"
                    f"def h_ok_int_{i}() -> int:\n    return {i + 1}\n\n"
                    f"def h_ok_str_{i}() -> str:\n    return 'ok-{i}'\n"
                )
            },
        )
        for i in range(2)
    ]

    def eval_unseen(db_ro: LocalKnowledge, version):
        tp = fp = fn = tn = 0
        for repo_dir, man in unseen_repos:
            with db_ro.db:
                db_ro.db.execute("BEGIN")
                rep = analyze_manifest(db_ro, str(repo_dir), man, version=version)
            advised = {a["fact"] for a in rep["advisories"]}
            for f in rep["facts"]:
                fid = Fact(**f).identity
                expected_pos = f["returned"] == "none" and f["annotation"] in {"int", "str", "bool"}
                pred_pos = fid in advised
                if expected_pos and pred_pos:
                    tp += 1
                elif not expected_pos and pred_pos:
                    fp += 1
                elif expected_pos and not pred_pos:
                    fn += 1
                else:
                    tn += 1
        prec = tp / (tp + fp) if (tp + fp) else None
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec and (prec + rec)) else 0.0
        return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": prec, "recall": rec, "f1": f1}

    def sign_rev(db_obj, rep, fact, label, partition, key):
        fid = Fact(**fact).identity
        payload = {
            "report": rep["report_digest"], "fact": fid, "label": label,
            "partition": partition, "evidence": digest(["eval-rev", rep["report_digest"], fid, partition]),
        }
        stmt = review_statement(owner=db_obj.owner, scope=db_obj.scope, **payload)
        return {**payload, "signature": key.sign(canonical(stmt).encode("ascii")).hex()}

    def run_cycle(exp_name, inherit_from, dev_specs, val_specs, positive_anns, action, expected_ver):
        c_db = LocalKnowledge(db_path, owner, digest(exp_name))
        if inherit_from is None:
            pass  # reviewers & approver already enrolled before baseline evaluation
        else:
            c_db.inherit_development(digest(inherit_from))
        for idx, (tag, code) in enumerate(dev_specs):
            d = tmp_path / f"{exp_name}-dev-{idx}"
            _, man = _git_repo(d, {f"dev_{tag}.py": code}, f"https://example.invalid/dev/{exp_name}/{tag}")
            rep = c_db.capture_manifest(str(d), man)
            for f in rep["facts"]:
                if f["annotation"] == "unknown":
                    lbl = "ambiguous"
                elif f["returned"] == "none" and f["annotation"] in positive_anns:
                    lbl = "positive"
                else:
                    lbl = "negative"
                c_db.record_review(**sign_rev(c_db, rep, f, lbl, "development", dev_key))
        prop = c_db.propose()
        assert prop is not None
        val_examples = []
        val_args = []
        for idx, (tag, code) in enumerate(val_specs):
            d = tmp_path / f"{exp_name}-val-{idx}"
            _, man = _git_repo(d, {f"val_{tag}.py": code}, f"https://example.invalid/val/{exp_name}/{tag}")
            rep = c_db.capture_manifest(str(d), man)
            for f in rep["facts"]:
                if f["annotation"] == "unknown":
                    lbl = "ambiguous"
                elif f["returned"] == "none" and f["annotation"] in positive_anns:
                    lbl = "positive"
                else:
                    lbl = "negative"
                args = sign_rev(c_db, rep, f, lbl, "validation", val_key)
                stmt = review_statement(
                    owner=c_db.owner, scope=c_db.scope,
                    **{k: v for k, v in args.items() if k != "signature"},
                )
                receipt = digest({"statement": stmt, "signature": args["signature"]})
                val_examples.append(Example(Fact(**f), lbl, receipt, "validation"))
                val_args.append(args)
        c_db.seal_validation(prop, c_db.corpus_digest(val_examples))
        for args in val_args:
            c_db.record_review(**args)
        qual = c_db.validate(prop)
        assert qual["passed"] is True
        ev = digest(f"approve-{exp_name}")
        if action == "activate":
            app_stmt = approval_statement(
                owner=c_db.owner, scope=c_db.scope, action="activate", expected_version=expected_ver,
                proposal=prop, qualification=qual["qualification_digest"], target_version=None, evidence=ev,
            )
            ver = c_db.apply_approval(
                action="activate", expected_version=expected_ver, proposal=prop,
                qualification=qual["qualification_digest"], target_version=None,
                evidence=ev, signature=app_key.sign(canonical(app_stmt).encode("ascii")).hex(),
            )
        else:
            st = advance_learning_cycle(c_db, None, owner_user_id=owner_user, vocabulary=VOCABULARY)
            assert st["status"] == "awaiting_signed_advance"
            assert st["comparison"]["accepted"] is True
            ev = st["comparison"]["comparison_digest"]
            app_stmt = approval_statement(
                owner=c_db.owner, scope=c_db.scope, action="advance", expected_version=expected_ver,
                proposal=prop, qualification=st["qualification"]["qualification_digest"], target_version=None, evidence=ev,
            )
            ver = c_db.apply_approval(
                action="advance", expected_version=expected_ver, proposal=prop,
                qualification=st["qualification"]["qualification_digest"], target_version=None,
                evidence=ev, signature=app_key.sign(canonical(app_stmt).encode("ascii")).hex(),
            )
        write_cp(c_db)
        c_db.close()
        return ver

    # Baseline (no approved version yet): evaluate before Cycle 1 activation.
    init_db = LocalKnowledge(db_path, owner, digest("c0-init"))
    init_db.enroll_reviewers(
        dev_key.public_key().public_bytes_raw().hex(),
        val_key.public_key().public_bytes_raw().hex(),
    )
    init_db.enroll_approver(app_key.public_key().public_bytes_raw().hex())
    init_db.close()
    ro0 = LocalKnowledge(db_path, owner, digest("eval-ro-0"), read_only=True)
    try:
        m0 = eval_unseen(ro0, None)
    finally:
        ro0.close()

    # Cycle 1: int -> None
    v1 = run_cycle(
        "c1", None,
        [(f"a{i}", f"def f{i}() -> int:\n    return None\ndef g{i}() -> int:\n    return {i}\ndef u{i}():\n    return None\n") for i in range(2)],
        [(f"v{i}", f"def fv{i}() -> int:\n    return None\ndef gv{i}() -> int:\n    return {i}\ndef uv{i}():\n    return None\n") for i in range(2)],
        {"int"}, "activate", None,
    )
    # Cycle 2: int | str -> None (inherits c1)
    v2 = run_cycle(
        "c2", "c1",
        [(f"s{i}", f"def fs{i}() -> str:\n    return None\ndef gs{i}() -> str:\n    return 's{i}'\n") for i in range(2)],
        [(f"vs{i}", f"def fvs{i}() -> int:\n    return None\ndef fvs2_{i}() -> str:\n    return None\ndef gvs{i}() -> str:\n    return 'v{i}'\ndef uvs{i}():\n    return None\n") for i in range(2)],
        {"int", "str"}, "advance", v1,
    )
    # Cycle 3: int | str | bool -> None (inherits c2)
    v3 = run_cycle(
        "c3", "c2",
        [(f"b{i}", f"def fb{i}() -> bool:\n    return None\ndef gb{i}() -> bool:\n    return True\n") for i in range(2)],
        [(f"vb{i}", f"def fvb1_{i}() -> int:\n    return None\ndef fvb2_{i}() -> str:\n    return None\ndef fvb3_{i}() -> bool:\n    return None\ndef gvb{i}() -> bool:\n    return False\ndef uvb{i}():\n    return None\n") for i in range(2)],
        {"int", "str", "bool"}, "advance", v2,
    )

    ro = LocalKnowledge(db_path, owner, digest("eval-ro"), read_only=True)
    try:
        m1 = eval_unseen(ro, v1)
        m2 = eval_unseen(ro, v2)
        m3 = eval_unseen(ro, v3)
    finally:
        ro.close()

    # Strictly monotonic transfer to unseen disjoint repositories with 0 FP and 0 regressions!
    assert (m0["tp"], m0["fp"], m0["fn"], m0["tn"]) == (0, 0, 6, 4)
    assert (m1["tp"], m1["fp"], m1["fn"], m1["tn"]) == (2, 0, 4, 4)
    assert (m2["tp"], m2["fp"], m2["fn"], m2["tn"]) == (4, 0, 2, 4)
    assert (m3["tp"], m3["fp"], m3["fn"], m3["tn"]) == (6, 0, 0, 4)
    assert m0["f1"] < m1["f1"] < m2["f1"] < m3["f1"] == 1.0

    # Failure recovery controls (Phase F):
    # (a) Stale cache invalidation on new commit & changed blob + owner isolation
    cache = SemanticCache()
    mut_dir = tmp_path / "mut-repo"
    _, man_a = _git_repo(
        mut_dir,
        {"keep.py": "def keep() -> int:\n    return None\n", "edit.py": "def edit() -> int:\n    return 1\n"},
        "https://example.invalid/recovery/mut",
    )
    ro2 = LocalKnowledge(db_path, owner, digest("cache-check"), read_only=True)
    try:
        s1 = {"hits": 0, "misses": 0}
        with ro2.db:
            ro2.db.execute("BEGIN")
            rep_a = analyze_manifest(ro2, str(mut_dir), man_a, version=v3, semantic_cache=cache, cache_stats=s1)
        assert s1 == {"hits": 0, "misses": 2}
        assert len(rep_a["advisories"]) == 1
        # Commit an edit changing edit.py from safe -> None return; keep.py unchanged.
        (mut_dir / "edit.py").write_text("def edit() -> int:\n    return None\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(mut_dir), "add", "edit.py"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(mut_dir), "commit", "-m", "break edit"], check=True, capture_output=True)
        rev_b = subprocess.check_output(["git", "-C", str(mut_dir), "rev-parse", "HEAD"], text=True).strip()
        from app.ingestion.manifest import build_manifest
        man_b = build_manifest(str(mut_dir), "https://example.invalid/recovery/mut", rev_b)
        s2 = {"hits": 0, "misses": 0}
        with ro2.db:
            ro2.db.execute("BEGIN")
            rep_b = analyze_manifest(ro2, str(mut_dir), man_b, version=v3, semantic_cache=cache, cache_stats=s2)
        assert s2 == {"hits": 1, "misses": 1}  # keep.py hit, edit.py missed & re-extracted!
        assert len(rep_b["advisories"]) == 2
    finally:
        ro2.close()

    # (b) Stale checkpoint fails closed
    cp_file = cp_dir / f"{owner}.json"
    saved_cp = cp_file.read_text(encoding="utf-8")
    stale = json.loads(saved_cp)
    stale["version"] = v1
    cp_file.write_text(json.dumps(stale), encoding="utf-8")
    res_stale = analyze_scan_advisories(
        directory=str(reg_dir), owner_user_id=owner_user, workspace=str(unseen_repos[0][0]),
        manifest=unseen_repos[0][1], checkpoint_directory=str(cp_dir), require_external_checkpoint=True,
    )
    assert res_stale["status"] == "unavailable" and res_stale["reason"] == "authority_checkpoint_invalid"
    cp_file.write_text(saved_cp, encoding="utf-8")

    # (c) Partial/invalid mutation rolls back without corrupting DB state
    bad_db = LocalKnowledge(db_path, owner, digest("c-partial"))
    with pytest.raises(ValueError):
        bad_db.record_review(
            report=digest("missing-report"), fact=digest("missing-fact"),
            label="positive", partition="development", evidence=digest("bad"), signature="00" * 64,
        )
    assert bad_db.evaluate([])["version"] == v3
    bad_db.close()

    # (d) Corrupted registry file fails closed cleanly
    corrupt_dir = tmp_path / "corrupt-reg"
    corrupt_dir.mkdir()
    (corrupt_dir / f"{owner}.sqlite3").write_bytes(b"not a valid sqlite database" * 16)
    res_corrupt = analyze_scan_advisories(
        directory=str(corrupt_dir), owner_user_id=owner_user, workspace=str(unseen_repos[0][0]),
        manifest=unseen_repos[0][1], checkpoint_directory=str(cp_dir), require_external_checkpoint=True,
    )
    assert res_corrupt["status"] == "unavailable" and res_corrupt["reason"] == "registry_or_snapshot_invalid"

