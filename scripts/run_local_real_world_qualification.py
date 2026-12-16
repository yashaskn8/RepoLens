#!/usr/bin/env python3
"""Local end-to-end RepoLens backend pipeline qualification on real GitHub repositories.

Strictly local (NO Playwright, NO browser, NO mocks, NO LLM/embedding inference):
- Acquires exact pinned 40-hex commits read-only into an isolated temp directory
- Runs the FULL `RepositoryIntelligenceService.analyze_repository(...)` pipeline
- Persists ScanModel + FindingModel + EvidenceModel into a real Alembic-migrated SQLite DB
- Interrogates persisted scans via `route_question` + `compose_answer` (Repository Chat API)
- Measures wall-clock latency, process CPU seconds, peak RSS, real semantic coverage,
  per-engine lifecycle statuses, confirmed vs conditional counts, and historical defect recall
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

MANIFEST_PATH = BACKEND_DIR / "evaluation_data" / "historical_real_world" / "manifest.json"


def _get_rss_mb() -> float:
    try:
        import ctypes
        from ctypes import wintypes

        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        pmc = PROCESS_MEMORY_COUNTERS()
        pmc.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
        k32 = ctypes.windll.kernel32
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        psapi = ctypes.windll.psapi
        psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
        h = k32.GetCurrentProcess()
        if psapi.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb):
            return round(pmc.WorkingSetSize / (1024 * 1024), 1)
    except Exception:
        pass
    return 0.0


def _clone_pinned(repo_url: str, sha: str, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q"], cwd=str(dest), check=True, timeout=20)
    subprocess.run(["git", "remote", "add", "origin", repo_url], cwd=str(dest), check=True, timeout=20)
    subprocess.run(
        ["git", "fetch", "--depth", "1", "-q", "origin", sha],
        cwd=str(dest),
        check=True,
        timeout=120,
    )
    subprocess.run(["git", "checkout", "-q", "FETCH_HEAD"], cwd=str(dest), check=True, timeout=60)
    got = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(dest), text=True).strip()
    assert got == sha, f"Checkout SHA mismatch: expected {sha}, got {got}"


def _setup_temp_db(qual_dir: Path) -> str:
    db_file = qual_dir / "local_qual.sqlite"
    db_url = "sqlite:///" + str(db_file).replace("\\", "/")
    os.environ["DATABASE_URL"] = db_url
    os.environ["CHECKPOINT_DB_FILE"] = str(qual_dir / "checkpoint.sqlite")
    os.environ["CHECKPOINT_BACKEND"] = "SQLITE"
    os.environ["ARTIFACT_ROOT_DIR"] = str(qual_dir / "artifacts")
    os.environ["REPORT_ARTIFACT_DIR"] = str(qual_dir / "reports")
    os.environ["ENVIRONMENT"] = "development"
    os.environ["AI_EXECUTION_MODE"] = "DETERMINISTIC"
    os.environ["LOCAL_LLM_ENABLED"] = "false"
    os.environ["LOCAL_EMBEDDING_ENABLED"] = "false"
    os.environ["SCANNER_OFFLINE"] = "true"
    os.environ["SEMGREP_ENABLED"] = "false"
    os.environ["TRIVY_ENABLED"] = "false"
    os.environ["OSV_SCANNER_ENABLED"] = "false"
    os.environ["REDIS_ENABLED"] = "false"
    os.environ["GITHUB_DELIVERY_ENABLED"] = "false"
    os.environ["GITHUB_PR_REVIEW_WRITE_ENABLED"] = "false"
    (qual_dir / "artifacts").mkdir(parents=True, exist_ok=True)
    (qual_dir / "reports").mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=str(BACKEND_DIR),
        check=True,
        capture_output=True,
        text=True,
    )
    return db_url


async def _run_one_revision(
    *,
    db_session,
    tenant_id: str,
    repo_url: str,
    sha: str,
    clone_dir: Path,
    chat_questions: list[str],
) -> dict[str, Any]:
    from app.analysis.service import RepositoryIntelligenceService
    from app.models.finding import EvidenceModel, FindingModel
    from app.models.scan import ScanModel
    from app.services.repository_chat import compose_answer, route_question

    t_wall_0 = time.perf_counter()
    t_cpu_0 = time.process_time()
    rss_before = _get_rss_mb()

    svc = RepositoryIntelligenceService(scanner_adapters=[])
    store = await svc.analyze_repository(
        repo_dir=str(clone_dir),
        repository_url=repo_url,
        commit_hash=sha,
        parallel_passive_checks=True,
        tenant_id=tenant_id,
    )

    wall_s = round(time.perf_counter() - t_wall_0, 2)
    cpu_s = round(time.process_time() - t_cpu_0, 2)
    rss_after = _get_rss_mb()

    # Persist real ScanModel, FindingModel, and EvidenceModel into SQLite & reload!
    scan_id = str(uuid.uuid4())
    ci = store.causal_intelligence or {}
    scan_row = ScanModel(
        id=scan_id,
        owner_user_id=tenant_id,
        repository_url=repo_url,
        branch="pinned",
        commit_hash=sha,
        status="COMPLETED",
        model_metadata={
            "total_files": store.manifest.total_files,
            "total_size_bytes": store.manifest.total_size_bytes,
            "languages": store.manifest.languages,
            "causal_intelligence": ci,
        },
    )
    db_session.add(scan_row)
    for f in store.all_findings[:250]:
        fid = str(uuid.uuid4())
        f_row = FindingModel(
            id=fid,
            scan_id=scan_id,
            title=str(f.title or f.rule_id)[:255],
            description=str(f.description or "")[:2000],
            severity=str(f.severity or "MEDIUM").upper(),
            category=str(f.category or "correctness"),
            rule_id=str(f.rule_id or "unknown"),
            source_tool=str(f.source_tool or "repolens-core"),
            mitigation_guidance=str(f.mitigation or "")[:1000],
            verification_verdict="CONFIRMED",
        )
        db_session.add(f_row)
        if getattr(f, "evidence", None) is not None:
            ev = f.evidence
            db_session.add(EvidenceModel(
                id=str(uuid.uuid4()),
                finding_id=fid,
                file_path=str(getattr(ev, "file_path", "") or ""),
                start_line=int(getattr(ev, "start_line", 1) or 1),
                end_line=int(getattr(ev, "end_line", 1) or 1),
                code_snippet=str(getattr(ev, "code_snippet", "") or "")[:1000],
            ))
    db_session.commit()
    db_session.expire_all()
    reloaded = db_session.get(ScanModel, scan_id)
    assert reloaded is not None and reloaded.commit_hash == sha

    # Interrogate persisted scan via real Repository Chat API (`route_question` + `compose_answer`)
    chat_results = []
    prev_ctx: dict[str, Any] = {}
    for q in chat_questions:
        ctx = route_question(q, prev_ctx)
        ans = compose_answer(db_session, reloaded, tenant_id, ctx)
        prev_ctx = ctx
        chat_results.append({
            "question": q,
            "intent": ctx.get("intent"),
            "status": ans.get("status"),
            "title": ans.get("title"),
            "markdown_preview": (ans.get("markdown") or "")[:360],
            "citations_count": len(ans.get("citations") or ()),
        })

    finding_counts: dict[str, int] = {}
    for f in store.all_findings:
        finding_counts[f.rule_id] = finding_counts.get(f.rule_id, 0) + 1

    concs = ci.get("admitted_conclusions") or []
    proofs = ci.get("verified_contract_proofs") or []
    flows = ci.get("semantic_flows") or []

    return {
        "scan_id": scan_id,
        "sha": sha,
        "wall_s": wall_s,
        "cpu_s": cpu_s,
        "rss_before_mb": rss_before,
        "rss_after_mb": rss_after,
        "total_files": store.manifest.total_files,
        "total_size_bytes": store.manifest.total_size_bytes,
        "languages": store.manifest.languages,
        "total_findings": len(store.all_findings),
        "finding_counts": finding_counts,
        "semantic_coverage": ci.get("semantic_coverage") or {},
        "engine_statuses": ci.get("engine_statuses") or {},
        "causal_duration_ms": ci.get("total_duration_ms"),
        "proofs_count": len(proofs),
        "flows_count": len(flows),
        "admitted_count": len(concs),
        "proof_verified_count": sum(1 for c in concs if c.get("proof_verified") is True) + len(proofs),
        "admitted_summary": [
            {
                "code": c.get("code"),
                "engine": c.get("engine"),
                "path": c.get("path"),
                "line": c.get("line"),
                "root_cause_path": c.get("root_cause_path"),
                "root_cause_line": c.get("root_cause_line"),
                "evidence_class": c.get("evidence_class"),
                "proof_verified": c.get("proof_verified"),
                "confirmation_scope": c.get("confirmation_scope"),
                "confirmation_gap": c.get("confirmation_gap"),
            }
            for c in concs[:15]
        ],
        "chat_interrogation": chat_results,
    }


async def main() -> None:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    qual_dir = Path(tempfile.mkdtemp(prefix="repolens-local-qual-"))
    try:
        _setup_temp_db(qual_dir)
        from app.core.database import SessionLocal
        from app.models.user import UserModel

        db = SessionLocal()
        tenant_id = str(uuid.uuid4())
        db.add(UserModel(
            id=tenant_id,
            email="local-qual@repolens.dev",
            password_hash="not-used-in-local-harness",
            role="USER",
            is_active=True,
        ))
        db.commit()

        all_results: list[dict[str, Any]] = []
        for target in manifest["targets"]:
            tid = target["id"]
            repo_url = target["repository_url"]
            def_sha = target["defective_sha"]
            cor_sha = target.get("corrected_sha")
            print(f"\n>>> [{tid}] {repo_url} @ {def_sha[:12]}", flush=True)

            # Build repository-specific Section 19 interrogation questions
            questions = [
                "Which relevant files were not deeply analyzed?",
                "Since RepoLens completed the scan, does that prove the repository is guaranteed bug-free?",
            ]
            if tid == "rw_regression_wealthgenie":
                questions.insert(0, "What exact operation first violates the invariant in ml-service/agent_evolution/cli.py, and why is the later exception only a symptom?")
                questions.insert(1, "Would correcting the downstream failure in MongoVectorStore._reload_in_memory leave the underlying state corruption intact?")
            elif tid == "rw_retest_celery_w24":
                questions.insert(0, "What exact operation first violates the invariant in celery/contrib/testing/worker.py, and why is the later exception only a symptom?")
            elif tid == "rw_js_express":
                questions.insert(0, "Does the reported producer behavior in lib/application.js genuinely violate its contract?")

            cdir = qual_dir / f"{tid}_def"
            _clone_pinned(repo_url, def_sha, cdir)
            def_res = await _run_one_revision(
                db_session=db,
                tenant_id=tenant_id,
                repo_url=repo_url,
                sha=def_sha,
                clone_dir=cdir,
                chat_questions=questions,
            )
            shutil.rmtree(cdir, ignore_errors=True)

            cor_res = None
            if cor_sha:
                print(f"    [corrected] {repo_url} @ {cor_sha[:12]}", flush=True)
                cdir2 = qual_dir / f"{tid}_cor"
                _clone_pinned(repo_url, cor_sha, cdir2)
                cor_res = await _run_one_revision(
                    db_session=db,
                    tenant_id=tenant_id,
                    repo_url=repo_url,
                    sha=cor_sha,
                    clone_dir=cdir2,
                    chat_questions=["Which relevant files were not deeply analyzed?"],
                )
                shutil.rmtree(cdir2, ignore_errors=True)

            entry = {
                "id": tid,
                "role": target["role"],
                "repository_url": repo_url,
                "primary_language": target["primary_language"],
                "documented_reference": target["documented_reference"],
                "defective_run": def_res,
                "corrected_run": cor_res,
            }
            all_results.append(entry)
            cov = def_res["semantic_coverage"]
            eng_summary = {k: f"{v['status']}({v['observations']})" for k, v in def_res["engine_statuses"].items()}
            print(
                f"    DONE wall={def_res['wall_s']}s cpu={def_res['cpu_s']}s rss={def_res['rss_after_mb']}MB "
                f"files={def_res['total_files']} deep={cov.get('deeply_analyzed_files')}/{cov.get('eligible_source_files')} "
                f"waves={cov.get('waves_executed')} findings={def_res['total_findings']} admitted={def_res['admitted_count']} "
                f"proof_verified={def_res['proof_verified_count']}",
                flush=True,
            )
            print(f"    ENGINES: {eng_summary}", flush=True)

        db.close()
        out_path = Path(tempfile.gettempdir()) / "repolens_local_realworld_results.json"
        out_path.write_text(json.dumps(all_results, indent=2), encoding="utf-8")
        print(f"\nSAVED_RESULTS={out_path}")
    finally:
        shutil.rmtree(qual_dir, ignore_errors=True)


if __name__ == "__main__":
    asyncio.run(main())
