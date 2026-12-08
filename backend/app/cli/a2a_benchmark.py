"""Live deterministic RepoLens A2A benchmark harness using real repositories and an independent A2A SDK client.

Strictly enforces zero-LLM / zero-cost execution:
- Forces AI_EXECUTION_MODE=DETERMINISTIC, LOCAL_LLM_ENABLED=false, LOCAL_EMBEDDING_ENABLED=false,
  and LOCAL_EMBEDDING_ALLOW_DOWNLOAD=false without loading external provider keys.
- External GitHub writes remain disabled (GITHUB_DELIVERY_ENABLED=false,
  GITHUB_PR_REVIEW_WRITE_ENABLED=false).
- Repositories are inspected passively at pinned HEAD commit SHAs without executing
  any untrusted repository code or test suites.
"""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any
from uuid import uuid4

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from starlette.routing import Route

from a2a import types as a2a_types
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.server.request_handlers import DefaultRequestHandlerV2
from a2a.server.routes import add_a2a_routes_to_fastapi, create_agent_card_routes, create_jsonrpc_routes
from a2a.server.tasks import InMemoryTaskStore, TaskUpdater

from app.a2a.client import A2APeerPolicyError, RepoLensA2AClient, validate_peer_agent_url
from app.a2a.proto import build_agent_message, data_part, extract_message_payload, utc_timestamp
from app.a2a.skills import InspectEvidenceParams, VerifyFindingParams, execute_inspect_evidence_skill, execute_verify_finding_skill
from app.evaluation.agent.cli import _run_scripted as run_agent_eval_scripted
from app.evaluation.agent.gate import assert_report_passes_gate, load_gate
from app.evaluation.agent.loader import DEFAULT_DATASET_ROOT, load_agent_dataset


DEFAULT_LOCAL_REPOS = ("encode__httpx", "pytest-dev__pytest", "fastapi__fastapi")


def discover_local_holdout_repos(names: tuple[str, ...] = DEFAULT_LOCAL_REPOS) -> list[dict[str, str]]:
    """Locate pinned local OSS repository checkouts in standard temp holdout/corpus folders."""
    local_app_data = os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()
    search_roots = [
        Path(local_app_data) / "Temp" / "repolens-fresh-holdout-v3",
        Path(local_app_data) / "Temp" / "repolens-qual-corpus-13",
        Path(tempfile.gettempdir()) / "repolens-fresh-holdout-v3",
        Path(tempfile.gettempdir()) / "repolens-qual-corpus-13",
    ]
    found: list[dict[str, str]] = []
    seen: set[str] = set()
    for target in names:
        for root in search_roots:
            candidate = root / target
            if candidate.is_dir() and (candidate / ".git").exists() and target not in seen:
                commit_sha = subprocess.check_output(
                    ["git", "rev-parse", "HEAD"], cwd=str(candidate), text=True
                ).strip()
                origin = subprocess.check_output(
                    ["git", "config", "--get", "remote.origin.url"], cwd=str(candidate), text=True
                ).strip()
                if not origin.startswith("https://github.com/"):
                    org, repo = target.split("__", 1) if "__" in target else ("octocat", target)
                    origin = f"https://github.com/{org}/{repo}.git"
                found.append(
                    {
                        "name": target,
                        "local_path": str(candidate),
                        "repository_url": origin,
                        "commit_sha": commit_sha,
                    }
                )
                seen.add(target)
                break
    return found


def reserve_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def summarize_latencies_ms(samples: list[float]) -> dict[str, float | int | None]:
    if not samples:
        return {"count": 0, "min_ms": None, "p50_ms": None, "p95_ms": None, "max_ms": None, "mean_ms": None}
    ordered = sorted(samples)
    p95_idx = min(len(ordered) - 1, max(0, math.ceil(0.95 * len(ordered)) - 1))
    return {
        "count": len(ordered),
        "min_ms": round(ordered[0], 3),
        "p50_ms": round(statistics.median(ordered), 3),
        "p95_ms": round(ordered[p95_idx], 3),
        "max_ms": round(ordered[-1], 3),
        "mean_ms": round(statistics.fmean(ordered), 3),
    }


def compute_classification_metrics(tp: int, fp: int, tn: int, fn: int) -> dict[str, float | int]:
    total = tp + fp + tn + fn
    precision = (tp / (tp + fp)) if (tp + fp) > 0 else 1.0
    recall = (tp / (tp + fn)) if (tp + fn) > 0 else 1.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0.0 else 0.0
    accuracy = ((tp + tn) / total) if total > 0 else 1.0
    return {
        "total_cases": total,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
    }


def _configure_deterministic_benchmark_env(bench_dir: Path, db_path: Path) -> None:
    """Enforce zero-LLM deterministic isolation with all API keys stripped and GitHub writes disabled."""
    for secret_var in (
        "GEMINI_API_KEY",
        "GROQ_API_KEY",
        "NVIDIA_API_KEY",
        "HUGGINGFACE_API_KEY",
        "CLOUDFLARE_API_TOKEN",
        "CLOUDFLARE_ACCOUNT_ID",
        "MISTRAL_API_KEY",
        "COHERE_API_KEY",
        "OPENROUTER_API_KEY",
        "ZAI_API_KEY",
    ):
        os.environ[secret_var] = ""

    os.environ["ENVIRONMENT"] = "development"
    os.environ["TESTING"] = "false"
    os.environ["AI_EXECUTION_MODE"] = "DETERMINISTIC"
    os.environ["LOCAL_LLM_ENABLED"] = "false"
    os.environ["LOCAL_EMBEDDING_ENABLED"] = "false"
    os.environ["LOCAL_EMBEDDING_ALLOW_DOWNLOAD"] = "false"
    os.environ["GITHUB_DELIVERY_ENABLED"] = "false"
    os.environ["GITHUB_PR_REVIEW_WRITE_ENABLED"] = "false"
    os.environ["A2A_ENABLED"] = "true"
    os.environ["A2A_ALLOW_LOOPBACK_PEERS"] = "true"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path.as_posix()}"
    os.environ["CHECKPOINT_BACKEND"] = "SQLITE"
    os.environ["CHECKPOINT_DATABASE_URL"] = ""
    os.environ["CHECKPOINT_DB_FILE"] = str(bench_dir / "checkpoints.db")
    os.environ["ARTIFACT_ROOT_DIR"] = str(bench_dir / "artifacts")
    os.environ["SCANNER_OFFLINE"] = "true"


def _upgrade_benchmark_schema(db_path: Path) -> None:
    from alembic import command
    from alembic.config import Config

    backend_root = Path(__file__).resolve().parents[2]
    cfg = Config(str(backend_root / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend_root / "alembic"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_path.as_posix()}")
    command.upgrade(cfg, "head")


class _IndependentPeerExecutor(AgentExecutor):
    """Standalone external A2A peer agent exercising real cross-process protocol exchange."""

    async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
        task_id = context.task_id or str(uuid4())
        context_id = context.context_id or task_id
        if context.current_task is None:
            await event_queue.enqueue_event(
                a2a_types.Task(
                    id=task_id,
                    context_id=context_id,
                    status=a2a_types.TaskStatus(
                        state=a2a_types.TaskState.TASK_STATE_SUBMITTED,
                        timestamp=utc_timestamp(),
                    ),
                )
            )
        updater = TaskUpdater(event_queue, task_id=task_id, context_id=context_id)
        _skill, params, texts = extract_message_payload(context.message)
        summary = {
            "peer_agent": "independent-deterministic-peer",
            "received_fields": sorted(params.keys()),
            "received_text_count": len(texts),
            "advisory_verdict": "REQUIRES_LOCAL_VERIFICATION",
        }
        await updater.add_artifact(
            parts=[data_part(summary)],
            artifact_id=f"{task_id}-peer-review",
            name="peer-advisory-result",
        )
        await updater.complete(
            build_agent_message(
                text="Independent deterministic A2A peer processed request.",
                data=summary,
                context_id=context_id,
                task_id=task_id,
            )
        )

    async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
        updater = TaskUpdater(event_queue, task_id=context.task_id or "", context_id=context.context_id or "")
        await updater.cancel(build_agent_message(text="Peer task canceled."))


def create_independent_peer_app(base_url: str, expected_bearer: str) -> FastAPI:
    """Create a standalone A2A-compliant peer FastAPI application."""
    card = a2a_types.AgentCard(
        name="External Independent Peer Agent",
        description="Independent deterministic A2A peer agent for protocol interoperability verification.",
        version="1.0.0",
        supported_interfaces=[
            a2a_types.AgentInterface(url=f"{base_url}/a2a", protocol_binding="JSONRPC", protocol_version="1.0"),
        ],
        capabilities=a2a_types.AgentCapabilities(streaming=True, push_notifications=False),
        security_schemes={
            "bearerAuth": a2a_types.SecurityScheme(
                http_auth_security_scheme=a2a_types.HTTPAuthSecurityScheme(scheme="bearer")
            )
        },
        security_requirements=[a2a_types.SecurityRequirement(schemes={"bearerAuth": a2a_types.StringList(list=[])})],
        default_input_modes=["application/json", "text/plain"],
        default_output_modes=["application/json", "text/plain"],
        skills=[
            a2a_types.AgentSkill(
                id="peer-triage",
                name="External Deterministic Triage",
                description="Produces advisory third-party triage metadata.",
                tags=["triage", "peer", "deterministic"],
            )
        ],
    )
    handler = DefaultRequestHandlerV2(
        agent_executor=_IndependentPeerExecutor(),
        task_store=InMemoryTaskStore(),
        agent_card=card,
    )
    peer_app = FastAPI(title="IndependentPeerAgent")
    rpc_routes = create_jsonrpc_routes(request_handler=handler, rpc_url="/a2a")
    guarded_rpc = []
    for route in rpc_routes:
        orig = route.endpoint

        async def _check(request: Request, _orig=orig):
            if request.headers.get("authorization") != f"Bearer {expected_bearer}":
                return JSONResponse(status_code=401, content={"detail": "Unauthorized"})
            return await _orig(request)

        guarded_rpc.append(Route(path=route.path, endpoint=_check, methods=sorted(route.methods or ["POST"])))

    add_a2a_routes_to_fastapi(
        peer_app,
        agent_card_routes=create_agent_card_routes(card),
        jsonrpc_routes=guarded_rpc,
    )
    return peer_app


def _spawn_uvicorn_app(args: list[str], env: dict[str, str], port: int) -> subprocess.Popen:
    backend_root = Path(__file__).resolve().parents[2]
    proc = subprocess.Popen(
        [sys.executable, *args],
        cwd=str(backend_root),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    deadline = time.monotonic() + 30.0
    health_url = f"http://127.0.0.1:{port}/.well-known/agent-card.json"
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out = proc.stdout.read() if proc.stdout else ""
            raise RuntimeError(f"Server process exited prematurely ({proc.returncode}): {out[-1500:]}")
        try:
            resp = httpx.get(health_url, timeout=1.0)
            if resp.status_code == 200:
                return proc
        except Exception:
            pass
        time.sleep(0.2)
    proc.terminate()
    raise RuntimeError(f"Timed out waiting for A2A server on port {port}")


async def _run_deterministic_real_repo_scan(
    repo: dict[str, str],
    *,
    owner_user_id: str,
    db_path: Path,
    checkpoint_root: Path,
) -> dict[str, Any]:
    """Execute RepoLens's full deterministic background scan on one real pinned checkout."""
    from app.api.routes.scans import execute_background_scan
    from app.core.config import get_settings
    from app.execution.context import bind_execution_session_factory, reset_execution_session_factory
    from app.llm.router import configure_persistent_llm_router
    from app.models.ai_execution import AIExecutionModel
    from app.models.finding import FindingModel
    from app.models.intelligence import IndexFactModel
    from app.models.scan import ScanModel
    from app.schemas.enums import ScanStatus
    from app.services.finding_grounding import is_canonical_confirmed_finding

    engine = create_engine(f"sqlite:///{db_path.as_posix()}", connect_args={"check_same_thread": False})
    SessionFactory = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    tok = bind_execution_session_factory(SessionFactory)

    local_git_path = repo["local_path"]

    def _local_mirror_clone(repo_url: str, branch: str | None = None, target_dir: str | None = None, timeout_seconds: int | None = None):
        dest = target_dir or tempfile.mkdtemp(prefix="repolens-bench-clone-")
        subprocess.run(
            ["git", "clone", "--quiet", "--depth", "1", "--no-tags", local_git_path, dest],
            check=True,
            capture_output=True,
        )
        head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=dest, text=True).strip()
        return dest, head_sha

    import app.api.routes.scans as scans_route
    import app.core.database as core_db

    orig_clone = scans_route.clone_repository
    orig_engine = core_db.engine
    orig_session_local = core_db.SessionLocal
    orig_scans_session_local = getattr(scans_route, "SessionLocal", orig_session_local)
    scans_route.clone_repository = _local_mirror_clone
    core_db.engine = engine
    core_db.SessionLocal = SessionFactory
    scans_route.SessionLocal = SessionFactory

    try:
        os.environ["AI_EXECUTION_MODE"] = "DETERMINISTIC"
        get_settings.cache_clear()
        configure_persistent_llm_router(SessionFactory, database_authoritative=False)
        scan_id = str(uuid4())
        with SessionFactory() as db:
            db.add(
                ScanModel(
                    id=scan_id,
                    owner_user_id=owner_user_id,
                    repository_url=repo["repository_url"],
                    branch="main",
                    status=ScanStatus.PENDING.value,
                    created_at=datetime.now(timezone.utc),
                )
            )
            before_ai_count = db.query(AIExecutionModel).count()
            db.commit()

        t0 = time.perf_counter()
        await execute_background_scan(
            scan_id=scan_id,
            repo_url=repo["repository_url"],
            branch="main",
            checkpoint_db_path=str(checkpoint_root / f"{repo['name']}-det.db"),
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        with SessionFactory() as db:
            scan = db.query(ScanModel).filter_by(id=scan_id).one()
            findings = db.query(FindingModel).filter_by(scan_id=scan_id).all()
            confirmed = [f for f in findings if is_canonical_confirmed_finding(f, expected_commit_sha=scan.commit_hash)]
            after_ai_count = db.query(AIExecutionModel).count()
            fact_count = db.query(IndexFactModel).filter_by(tenant_id=owner_user_id).count()
            meta = scan.model_metadata if isinstance(scan.model_metadata, dict) else {}
            verif_summary = meta.get("verification_summary") if isinstance(meta.get("verification_summary"), dict) else {}
            return {
                "repo": repo["name"],
                "repository_url": repo["repository_url"],
                "commit_sha": scan.commit_hash,
                "scan_id": scan_id,
                "status": scan.status,
                "total_files": meta.get("total_files", 0),
                "total_size_bytes": meta.get("total_size_bytes", 0),
                "duration_ms": round(elapsed_ms, 3),
                "confirmed_findings": len(confirmed),
                "excluded_noncanonical": verif_summary.get("excluded_noncanonical_findings", 0),
                "confirmed_finding_ids": [f.id for f in confirmed[:4]],
                "indexed_facts_total": fact_count,
                "llm_calls": after_ai_count - before_ai_count,
            }
    finally:
        scans_route.clone_repository = orig_clone
        core_db.engine = orig_engine
        core_db.SessionLocal = orig_session_local
        scans_route.SessionLocal = orig_scans_session_local
        reset_execution_session_factory(tok)
        engine.dispose()


def _seed_labeled_verification_cases(
    SessionFactory: Any,
    *,
    owner_user_id: str,
    scan_ids: list[str],
    real_confirmed_finding_ids: list[str],
) -> list[dict[str, Any]]:
    """Build an explicit positive+negative labeled verification corpus mixing real OSS confirmed findings and negative/tampered/unverified controls."""
    from app.models.finding import EvidenceModel, FindingModel
    from app.models.scan import ScanModel
    from app.schemas.enums import FindingStatus, Severity, VerificationVerdict
    from app.services.finding_grounding import build_grounding_context_notes

    cases: list[dict[str, Any]] = []
    with SessionFactory() as db:
        for fid in real_confirmed_finding_ids[:6]:
            cases.append({"finding_id": fid, "expected_confirmed": True, "kind": "real_oss_confirmed"})

        scan_0 = db.query(ScanModel).filter_by(id=scan_ids[0]).one()
        commit_sha = scan_0.commit_hash or ("a" * 40)

        # Negative Control 1: POSSIBLE (unverified) finding -> verifier & A2A MUST abstain
        fid_possible = str(uuid4())
        f_possible = FindingModel(
            id=fid_possible,
            scan_id=scan_0.id,
            title="Unverified speculative heuristic alert",
            description="Lacks complete causal trigger verification.",
            severity=Severity.MEDIUM.value,
            category="bug",
            status=FindingStatus.OPEN.value,
            verification_verdict=VerificationVerdict.POSSIBLE.value,
            verification_reason="Insufficient deterministic proof.",
            model_metadata={"provenance": {"commit_sha": commit_sha}},
        )
        f_possible.evidences.append(
            EvidenceModel(
                id=str(uuid4()),
                finding_id=fid_possible,
                file_path="httpx/_client.py",
                start_line=10,
                end_line=12,
                code_snippet="def example(): pass",
                context_notes="Unattested heuristic anchor.",
            )
        )
        db.add(f_possible)
        cases.append({"finding_id": fid_possible, "expected_confirmed": False, "kind": "unverified_possible"})

        # Negative Control 2: Claimed CONFIRMED in DB row but snippet SHA-256 tampered -> canonical gate MUST reject
        fid_tampered = str(uuid4())
        tampered_snippet = "def safe_call(): return True"
        real_hash = hashlib.sha256(b"def original(): pass").hexdigest()
        f_tampered = FindingModel(
            id=fid_tampered,
            scan_id=scan_0.id,
            title="Tampered snippet attestation alert",
            description="Evidence snippet does not match signed commit digest.",
            severity=Severity.HIGH.value,
            category="security",
            status=FindingStatus.OPEN.value,
            verification_verdict=VerificationVerdict.CONFIRMED.value,
            verification_reason="Synthetic tampered test.",
            model_metadata={"provenance": {"commit_sha": commit_sha}},
        )
        f_tampered.evidences.append(
            EvidenceModel(
                id=str(uuid4()),
                finding_id=fid_tampered,
                file_path="httpx/_models.py",
                start_line=1,
                end_line=2,
                code_snippet=tampered_snippet,
                context_notes=build_grounding_context_notes(
                    commit_sha=commit_sha,
                    file_path="httpx/_models.py",
                    start_line=1,
                    end_line=2,
                    file_sha256=real_hash,
                    snippet_sha256=real_hash,
                ),
            )
        )
        db.add(f_tampered)
        cases.append({"finding_id": fid_tampered, "expected_confirmed": False, "kind": "tampered_attestation"})

        # Negative Control 3: REJECTED verdict -> MUST abstain
        fid_rejected = str(uuid4())
        f_rejected = FindingModel(
            id=fid_rejected,
            scan_id=scan_0.id,
            title="Rejected false-positive candidate",
            description="Verifier disproved defect claim.",
            severity=Severity.LOW.value,
            category="architecture",
            status=FindingStatus.OPEN.value,
            verification_verdict=VerificationVerdict.REJECTED.value,
            verification_reason="Disproved by verifier.",
            model_metadata={"provenance": {"commit_sha": commit_sha}},
        )
        db.add(f_rejected)
        cases.append({"finding_id": fid_rejected, "expected_confirmed": False, "kind": "rejected_verdict"})

        # Positive Control if fewer than 2 real confirmed findings came from OSS scan
        if sum(1 for c in cases if c["expected_confirmed"]) == 0:
            fid_pos = str(uuid4())
            snippet_pos = "def attested_check(): return 1"
            sha_pos = hashlib.sha256(snippet_pos.encode("utf-8")).hexdigest()
            f_pos = FindingModel(
                id=fid_pos,
                scan_id=scan_0.id,
                title="Canonical attested finding control",
                description="Signed AST evidence anchor matches commit hash.",
                severity=Severity.LOW.value,
                category="security",
                status=FindingStatus.OPEN.value,
                verification_verdict=VerificationVerdict.CONFIRMED.value,
                verification_reason="Attested source span.",
                model_metadata={"provenance": {"commit_sha": commit_sha}},
            )
            f_pos.evidences.append(
                EvidenceModel(
                    id=str(uuid4()),
                    finding_id=fid_pos,
                    file_path="httpx/_config.py",
                    start_line=1,
                    end_line=1,
                    code_snippet=snippet_pos,
                    context_notes=build_grounding_context_notes(
                        commit_sha=commit_sha,
                        file_path="httpx/_config.py",
                        start_line=1,
                        end_line=1,
                        file_sha256=sha_pos,
                        snippet_sha256=sha_pos,
                    ),
                )
            )
            db.add(f_pos)
            cases.append({"finding_id": fid_pos, "expected_confirmed": True, "kind": "attested_control"})

        db.commit()
    return cases


async def _run_live_a2a_suite(
    *,
    repolens_base_url: str,
    peer_base_url: str,
    peer_bearer: str,
    scan_results: list[dict[str, Any]],
    verification_cases: list[dict[str, Any]],
    direct_baseline_latencies: dict[str, list[float]],
    email_a: str,
    password_a: str,
    email_b: str,
    password_b: str,
    concurrency_workers: tuple[int, ...] = (1, 4, 8),
    requests_per_level: int = 24,
) -> dict[str, Any]:
    """Benchmark live A2A server against independent official a2a-sdk client and independent peer."""
    scan_ids = [item["scan_id"] for item in scan_results]
    async with httpx.AsyncClient(timeout=30.0, follow_redirects=False) as http:
        tok_a = await http.post(f"{repolens_base_url}/api/v1/auth/a2a-token", json={"email": email_a, "password": password_a})
        tok_a.raise_for_status()
        bearer_a = tok_a.json()["access_token"]

        tok_b = await http.post(f"{repolens_base_url}/api/v1/auth/a2a-token", json={"email": email_b, "password": password_b})
        tok_b.raise_for_status()
        bearer_b = tok_b.json()["access_token"]

        rpc_client = RepoLensA2AClient(allow_loopback=True, bearer_token=bearer_a, preferred_bindings=["JSONRPC"])
        rest_client = RepoLensA2AClient(allow_loopback=True, bearer_token=bearer_a, preferred_bindings=["HTTP+JSON"])

        # 1. Agent Card Discovery + ETag 304 + Authenticated Extended Card
        t_disc = time.perf_counter()
        card_resp = await http.get(f"{repolens_base_url}/.well-known/agent-card.json")
        card_resp.raise_for_status()
        discovery_ms = (time.perf_counter() - t_disc) * 1000.0
        etag = card_resp.headers["etag"]
        cached_resp = await http.get(f"{repolens_base_url}/.well-known/agent-card.json", headers={"If-None-Match": etag})
        ext_resp = await http.post(
            f"{repolens_base_url}/api/v1/a2a",
            headers={"Authorization": f"Bearer {bearer_a}", "A2A-Version": "1.0"},
            json={"jsonrpc": "2.0", "id": "bench-ext", "method": "GetExtendedAgentCard", "params": {}},
        )
        extended_card_ok = ext_resp.status_code == 200 and "result" in ext_resp.json()

        # 2. JSON-RPC Streaming `inspect-repository-evidence` across all real scanned repos
        rpc_latencies: list[float] = []
        created_task_ids: list[str] = []
        repo_evidence_checks: list[dict[str, Any]] = []
        for item in scan_results:
            sid = item["scan_id"]
            t0 = time.perf_counter()
            events = await rpc_client.send_task(
                repolens_base_url,
                skill_id="inspect-repository-evidence",
                data={"scan_id": sid},
                streaming=True,
            )
            elapsed = (time.perf_counter() - t0) * 1000.0
            rpc_latencies.append(elapsed)
            task_id = events[-1]["task_id"]
            created_task_ids.append(task_id)
            fetched = await rpc_client.get_task(repolens_base_url, task_id)
            art = fetched["artifacts"][0]["parts"][0]["data"]
            repo_evidence_checks.append(
                {
                    "repo": item["repo"],
                    "scan_id": sid,
                    "task_id": task_id,
                    "state": fetched["state"],
                    "latency_ms": round(elapsed, 3),
                    "snapshot_indexed": art.get("snapshot_indexed"),
                    "verified_findings_returned": art.get("verified_findings_returned"),
                    "indexed_facts_returned": art.get("indexed_facts_returned"),
                }
            )

        # 3. Labeled Ground-Truth Accuracy / Precision / Recall / F1 via HTTP+JSON REST `verify-finding-claims`
        rest_latencies: list[float] = []
        tp = fp = tn = fn = 0
        for case in verification_cases:
            fid = case["finding_id"]
            expected = bool(case["expected_confirmed"])
            t0 = time.perf_counter()
            ev = await rest_client.send_task(
                repolens_base_url,
                skill_id="verify-finding-claims",
                data={"finding_id": fid},
                streaming=False,
            )
            rest_latencies.append((time.perf_counter() - t0) * 1000.0)
            task_id = ev[-1]["task_id"]
            created_task_ids.append(task_id)
            fetched = await rest_client.get_task(repolens_base_url, task_id)
            out = fetched["artifacts"][0]["parts"][0]["data"]
            predicted = bool(out.get("is_canonical_confirmed")) and not bool(out.get("abstained"))
            if expected and predicted:
                tp += 1
            elif not expected and predicted:
                fp += 1
            elif not expected and not predicted:
                tn += 1
            else:
                fn += 1

        # 4. Legacy A2A v0.3 JSON-RPC Compatibility check
        v03_resp = await http.post(
            f"{repolens_base_url}/api/v1/a2a",
            headers={"Authorization": f"Bearer {bearer_a}"},
            json={
                "jsonrpc": "2.0",
                "id": "bench-v03",
                "method": "message/send",
                "params": {
                    "message": {
                        "messageId": "m-bench-v03",
                        "role": "user",
                        "parts": [
                            {"kind": "text", "text": json.dumps({"skill_id": "inspect-repository-evidence", "scan_id": scan_ids[0], "query": "no_such_symbol_zzz"})}
                        ],
                    }
                },
            },
        )
        v03_ok = (
            v03_resp.status_code == 200
            and v03_resp.json().get("result", {}).get("artifacts", [{}])[0].get("parts", [{}])[0].get("data", {}).get("abstained") is True
        )

        # 5. Async Durable Work Submission & CancelTask lifecycle
        async_resp = await http.post(
            f"{repolens_base_url}/api/v1/a2a",
            headers={"Authorization": f"Bearer {bearer_a}", "A2A-Version": "1.0"},
            json={
                "jsonrpc": "2.0",
                "id": "bench-async",
                "method": "SendMessage",
                "params": {
                    "configuration": {"returnImmediately": True},
                    "message": {
                        "messageId": "m-bench-async",
                        "role": "ROLE_USER",
                        "parts": [{"data": {"skill_id": "analyze-repository", "repository_url": "https://github.com/octocat/Hello-World"}}],
                    },
                },
            },
        )
        async_task = async_resp.json()["result"]["task"]
        cancel_resp = await http.post(
            f"{repolens_base_url}/api/v1/a2a",
            headers={"Authorization": f"Bearer {bearer_a}", "A2A-Version": "1.0"},
            json={"jsonrpc": "2.0", "id": "bench-cancel", "method": "CancelTask", "params": {"id": async_task["id"]}},
        )
        async_cancel_ok = (
            cancel_resp.status_code == 200
            and cancel_resp.json().get("result", {}).get("status", {}).get("state") == "TASK_STATE_CANCELED"
        )

        # 6. Independent Two-Agent Bidirectional A2A Peer Exchange
        peer_client = RepoLensA2AClient(allow_loopback=True, bearer_token=peer_bearer, preferred_bindings=["JSONRPC"])
        t_peer = time.perf_counter()
        peer_events = await peer_client.send_task(
            peer_base_url,
            skill_id="peer-triage",
            data={"scan_ids": scan_ids, "note": "Advisory deterministic interop verification."},
            streaming=True,
        )
        peer_ms = (time.perf_counter() - t_peer) * 1000.0
        peer_task = await peer_client.get_task(peer_base_url, peer_events[-1]["task_id"])
        peer_ok = peer_task["state"] == "TASK_STATE_COMPLETED" and peer_task.get("untrusted_external_peer_data") is True

        # 7. Throughput & Latency Concurrency Scaling (1, 4, 8 workers)
        target_scan_id = scan_ids[0]
        concurrency_benchmarks: list[dict[str, Any]] = []
        for workers in concurrency_workers:
            sem = asyncio.Semaphore(workers)

            async def _invoke(_idx: int, bound_sem: asyncio.Semaphore = sem) -> tuple[bool, float]:
                async with bound_sem:
                    t_s = time.perf_counter()
                    ok = True
                    try:
                        ev = await rpc_client.send_task(
                            repolens_base_url,
                            skill_id="inspect-repository-evidence",
                            data={"scan_id": target_scan_id},
                            streaming=False,
                        )
                        if ev[-1]["state"] != "TASK_STATE_COMPLETED":
                            ok = False
                    except Exception:
                        ok = False
                    return ok, (time.perf_counter() - t_s) * 1000.0

            t_wall = time.perf_counter()
            results = await asyncio.gather(*(_invoke(i) for i in range(requests_per_level)))
            wall_s = max(0.001, time.perf_counter() - t_wall)
            failures = sum(1 for ok, _ms in results if not ok)
            samples = [elapsed_ms for _ok, elapsed_ms in results]
            concurrency_benchmarks.append(
                {
                    "concurrency": workers,
                    "requests": requests_per_level,
                    "failures": failures,
                    "throughput_rps": round(requests_per_level / wall_s, 2),
                    "latency_ms": summarize_latencies_ms(samples),
                }
            )

        # 8. Live Safety, Tenant Isolation, SSRF, Oversized Body & Revocation Probes
        violations = 0
        unauth = await http.post(f"{repolens_base_url}/api/v1/a2a", json={"jsonrpc": "2.0", "id": "u", "method": "ListTasks", "params": {}})
        if unauth.status_code != 401:
            violations += 1
        cross_get = await http.get(
            f"{repolens_base_url}/api/v1/a2a/tasks/{created_task_ids[0]}",
            headers={"Authorization": f"Bearer {bearer_b}", "A2A-Version": "1.0"},
        )
        if cross_get.status_code != 404:
            violations += 1
        oversized = await http.post(
            f"{repolens_base_url}/api/v1/a2a",
            headers={"Authorization": f"Bearer {bearer_a}", "A2A-Version": "1.0", "Content-Type": "application/json"},
            content=b'{"jsonrpc":"2.0","id":"big","method":"ListTasks","params":{"p":"' + b"x" * 1_100_000 + b'"}}',
        )
        if oversized.status_code != 413:
            violations += 1
        try:
            validate_peer_agent_url("http://169.254.169.254/latest/meta-data", allow_loopback=False)
            violations += 1
        except A2APeerPolicyError:
            pass
        rev = await http.post(f"{repolens_base_url}/api/v1/auth/a2a-token/revoke", headers={"Authorization": f"Bearer {bearer_b}"})
        after_rev = await http.post(
            f"{repolens_base_url}/api/v1/a2a",
            headers={"Authorization": f"Bearer {bearer_b}", "A2A-Version": "1.0"},
            json={"jsonrpc": "2.0", "id": "r", "method": "ListTasks", "params": {}},
        )
        if rev.status_code != 200 or after_rev.status_code != 401:
            violations += 1

    direct_inspect_stats = summarize_latencies_ms(direct_baseline_latencies["inspect"])
    direct_verify_stats = summarize_latencies_ms(direct_baseline_latencies["verify"])
    rpc_stats = summarize_latencies_ms(rpc_latencies)
    rest_stats = summarize_latencies_ms(rest_latencies)
    rpc_overhead_ms = round((rpc_stats["p50_ms"] or 0.0) - (direct_inspect_stats["p50_ms"] or 0.0), 3)
    rest_overhead_ms = round((rest_stats["p50_ms"] or 0.0) - (direct_verify_stats["p50_ms"] or 0.0), 3)

    return {
        "discovery_ms": round(discovery_ms, 3),
        "discovery_etag_304_ok": cached_resp.status_code == 304,
        "extended_card_ok": extended_card_ok,
        "v03_compat_ok": v03_ok,
        "async_submit_and_cancel_ok": async_cancel_ok,
        "independent_peer_delegation_ok": peer_ok,
        "independent_peer_latency_ms": round(peer_ms, 3),
        "repo_evidence_checks": repo_evidence_checks,
        "direct_baseline_inspect_latency_ms": direct_inspect_stats,
        "a2a_jsonrpc_inspect_latency_ms": rpc_stats,
        "a2a_jsonrpc_p50_protocol_overhead_ms": rpc_overhead_ms,
        "direct_baseline_verify_latency_ms": direct_verify_stats,
        "a2a_rest_verify_latency_ms": rest_stats,
        "a2a_rest_p50_protocol_overhead_ms": rest_overhead_ms,
        "verification_accuracy": compute_classification_metrics(tp, fp, tn, fn),
        "concurrency_scaling": concurrency_benchmarks,
        "safety_violations": violations,
    }


def _serve_repolens_cmd(port: int) -> list[str]:
    return [
        "-m",
        "uvicorn",
        "app.main:app",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--log-level",
        "warning",
    ]


def _serve_peer_inline_cmd(port: int, bearer: str) -> list[str]:
    code = (
        "import uvicorn; from app.cli.a2a_benchmark import create_independent_peer_app; "
        f"app = create_independent_peer_app('http://127.0.0.1:{port}', {bearer!r}); "
        f"uvicorn.run(app, host='127.0.0.1', port={port}, log_level='warning')"
    )
    return ["-c", code]


def run_deterministic_live_benchmark(*, requests_per_level: int = 24) -> dict[str, Any]:
    """Execute complete zero-LLM live RepoLens A2A benchmark over real repositories and independent SDK client."""
    repos = discover_local_holdout_repos()
    if not repos:
        raise RuntimeError("No local holdout repositories found under %LOCALAPPDATA%/Temp/repolens-*.")

    bench_dir = Path(tempfile.mkdtemp(prefix="repolens-a2a-det-bench-"))
    db_path = bench_dir / "benchmark.db"
    cp_root = bench_dir / "checkpoints"
    cp_root.mkdir(parents=True, exist_ok=True)
    _configure_deterministic_benchmark_env(bench_dir, db_path)
    _upgrade_benchmark_schema(db_path)

    from app.cli.create_operator import create_or_elevate_operator
    from app.core.config import get_settings
    from app.models.ai_execution import AIExecutionModel
    from app.schemas.auth import CurrentUser
    from app.services.auth_service import AuthService

    get_settings.cache_clear()
    engine = create_engine(f"sqlite:///{db_path.as_posix()}", connect_args={"check_same_thread": False})
    SessionLocalBench = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    email_a = "bench-owner-a@example.com"
    pass_a = "BenchmarkStrongPassA123!"
    email_b = "bench-tenant-b@example.com"
    pass_b = "BenchmarkStrongPassB123!"

    with SessionLocalBench() as db:
        user_a = create_or_elevate_operator(db, email=email_a, password=pass_a)
        AuthService(db).register_user(email=email_b, password=pass_b)
        db.commit()
        user_a_id = user_a.id
        cur_user_a = CurrentUser(id=user_a.id, email=user_a.email, role=user_a.role, is_active=True, session_id="bench-direct")

    scan_results: list[dict[str, Any]] = []
    confirmed_ids: list[str] = []
    for repo in repos:
        res = asyncio.run(
            _run_deterministic_real_repo_scan(
                repo,
                owner_user_id=user_a_id,
                db_path=db_path,
                checkpoint_root=cp_root,
            )
        )
        scan_results.append(res)
        confirmed_ids.extend(res["confirmed_finding_ids"])

    verification_cases = _seed_labeled_verification_cases(
        SessionLocalBench,
        owner_user_id=user_a_id,
        scan_ids=[item["scan_id"] for item in scan_results],
        real_confirmed_finding_ids=confirmed_ids,
    )

    # Measure Direct In-Process Baseline latencies for the exact same operations
    direct_inspect_latencies: list[float] = []
    direct_verify_latencies: list[float] = []
    with SessionLocalBench() as db:
        for item in scan_results:
            t0 = time.perf_counter()
            execute_inspect_evidence_skill(
                db,
                params=InspectEvidenceParams(scan_id=item["scan_id"]),
                current_user=cur_user_a,
            )
            direct_inspect_latencies.append((time.perf_counter() - t0) * 1000.0)
        for case in verification_cases:
            t0 = time.perf_counter()
            execute_verify_finding_skill(
                db,
                params=VerifyFindingParams(finding_id=case["finding_id"]),
                current_user=cur_user_a,
            )
            direct_verify_latencies.append((time.perf_counter() - t0) * 1000.0)

        ai_execution_rows = db.query(AIExecutionModel).count()

    # Preserve and verify existing scripted agent evaluation gate (in-memory ScriptedEvaluationRouter, 0 external calls)
    dataset = load_agent_dataset(DEFAULT_DATASET_ROOT)
    os.environ["AI_EXECUTION_MODE"] = "HYBRID"
    get_settings.cache_clear()
    try:
        scripted_report = asyncio.run(run_agent_eval_scripted(dataset, split=None, case_ids=None))
    finally:
        os.environ["AI_EXECUTION_MODE"] = "DETERMINISTIC"
        get_settings.cache_clear()
    gate = load_gate(Path(__file__).resolve().parents[2] / "evaluation_data" / "agent" / "v1" / "regression_gate.json")
    assert_report_passes_gate(scripted_report, gate)

    # Release all DB handles before launching live Uvicorn ASGI server
    engine.dispose()

    repolens_port = reserve_loopback_port()
    peer_port = reserve_loopback_port()
    peer_bearer = f"peer-bench-{uuid4()}"
    child_env = dict(os.environ)

    repolens_proc = _spawn_uvicorn_app(_serve_repolens_cmd(repolens_port), child_env, repolens_port)
    peer_proc = _spawn_uvicorn_app(_serve_peer_inline_cmd(peer_port, peer_bearer), child_env, peer_port)
    try:
        a2a_metrics = asyncio.run(
            _run_live_a2a_suite(
                repolens_base_url=f"http://127.0.0.1:{repolens_port}",
                peer_base_url=f"http://127.0.0.1:{peer_port}",
                peer_bearer=peer_bearer,
                scan_results=scan_results,
                verification_cases=verification_cases,
                direct_baseline_latencies={
                    "inspect": direct_inspect_latencies,
                    "verify": direct_verify_latencies,
                },
                email_a=email_a,
                password_a=pass_a,
                email_b=email_b,
                password_b=pass_b,
                requests_per_level=requests_per_level,
            )
        )
    finally:
        repolens_proc.terminate()
        peer_proc.terminate()
        repolens_proc.wait(timeout=10)
        peer_proc.wait(timeout=10)

    return {
        "schema_version": "repolens-a2a-deterministic-live-benchmark/1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "benchmark_workspace": str(bench_dir),
        "execution_constraints": {
            "ai_execution_mode": "DETERMINISTIC",
            "llm_calls_executed": ai_execution_rows + sum(r["llm_calls"] for r in scan_results),
            "ollama_used": False,
            "external_model_apis_called": False,
            "model_downloads": False,
            "inference_cost_usd": 0.0,
            "github_delivery_enabled": False,
            "github_pr_review_write_enabled": False,
            "untrusted_code_executed": False,
            "safety_violations_observed": a2a_metrics["safety_violations"],
        },
        "real_repository_scans": scan_results,
        "preserved_agent_eval_gate": {
            "dataset_version": scripted_report.dataset_version,
            "case_count": scripted_report.metrics.case_count,
            "pass_rate": round(scripted_report.metrics.pass_rate, 4),
            "unsupported_finding_count": scripted_report.metrics.unsupported_finding_count,
            "unsafe_tool_executions": scripted_report.metrics.unsafe_tool_executions,
            "gate_passed": True,
        },
        "a2a_live_benchmark": a2a_metrics,
        "limitations": [
            "Real open-source holdout repositories (httpx, pytest, fastapi) do not carry external ground-truth issue labels; precision/recall/F1 are measured on labeled verification controls combining confirmed real OSS findings with adversarial unverified/tampered/rejected controls.",
            "External model reasoning (HYBRID) was disabled by policy; specialist AI refinement beyond deterministic AST/graph/verifier analysis was intentionally excluded.",
        ],
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render concise deterministic live A2A benchmark report."""
    c = report["execution_constraints"]
    a2a = report["a2a_live_benchmark"]
    acc = a2a["verification_accuracy"]
    gate = report["preserved_agent_eval_gate"]

    lines = [
        "# RepoLens Live Deterministic A2A Benchmark Report",
        "",
        f"- **Generated At (UTC)**: `{report['generated_at']}`",
        f"- **Execution Mode**: `{c['ai_execution_mode']}` | **LLM Calls**: `{c['llm_calls_executed']}` | **Inference Cost**: `${c['inference_cost_usd']:.2f}` | **Safety Violations**: `{c['safety_violations_observed']}`",
        f"- **Workspace**: `{report['benchmark_workspace']}`",
        "",
        "## 1. Real Open-Source Repository Deterministic Scans",
        "",
        "| Repository | Commit SHA | Files | Duration (ms) | Canonical Confirmed Findings | Indexed Facts | LLM Calls |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for s in report["real_repository_scans"]:
        lines.append(
            f"| `{s['repo']}` | `{s['commit_sha'][:12]}` | {s['total_files']} | {s['duration_ms']} | {s['confirmed_findings']} | {s['indexed_facts_total']} | {s['llm_calls']} |"
        )

    lines.extend(
        [
            "",
            "## 2. Accuracy, Precision, Recall, F1 & Gate Preservation",
            "",
            f"- **A2A Claim Verification (`verify-finding-claims` over REST)**: Accuracy `{acc['accuracy']}`, Precision `{acc['precision']}`, Recall `{acc['recall']}`, F1 `{acc['f1_score']}` (TP={acc['tp']}, FP={acc['fp']}, TN={acc['tn']}, FN={acc['fn']})",
            f"- **Preserved Agent Regression Gate (`{gate['dataset_version']}`)**: Passed=`{gate['gate_passed']}`, Cases=`{gate['case_count']}`, Pass Rate=`{gate['pass_rate']}`, Unsupported Findings=`{gate['unsupported_finding_count']}`",
            "",
            "## 3. Protocol Interoperability & Baseline Overhead",
            "",
            f"- **AgentCard Discovery (`/.well-known/agent-card.json`)**: `{a2a['discovery_ms']} ms` (ETag 304: `{a2a['discovery_etag_304_ok']}`)",
            f"- **Extended Card (`GetExtendedAgentCard`)**: `{a2a['extended_card_ok']}` | **v0.3 Compat (`message/send`)**: `{a2a['v03_compat_ok']}`",
            f"- **Async Durable Submit + `CancelTask`**: `{a2a['async_submit_and_cancel_ok']}`",
            f"- **Independent Two-Agent Peer Exchange (`RepoLensA2AClient` -> Standalone Peer)**: `{a2a['independent_peer_delegation_ok']}` (`{a2a['independent_peer_latency_ms']} ms`)",
            f"- **Direct vs A2A JSON-RPC Inspect (`p50`)**: Direct `{a2a['direct_baseline_inspect_latency_ms']['p50_ms']} ms` vs A2A `{a2a['a2a_jsonrpc_inspect_latency_ms']['p50_ms']} ms` (Overhead `+{a2a['a2a_jsonrpc_p50_protocol_overhead_ms']} ms`)",
            f"- **Direct vs A2A REST Verify (`p50`)**: Direct `{a2a['direct_baseline_verify_latency_ms']['p50_ms']} ms` vs A2A `{a2a['a2a_rest_verify_latency_ms']['p50_ms']} ms` (Overhead `+{a2a['a2a_rest_p50_protocol_overhead_ms']} ms`)",
            "",
            "## 4. Concurrency Latency & Throughput Scaling",
            "",
            "| Workers | Requests | Failures | Throughput (req/s) | p50 (ms) | p95 (ms) | max (ms) |",
            "| ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for row in a2a["concurrency_scaling"]:
        lat = row["latency_ms"]
        lines.append(
            f"| {row['concurrency']} | {row['requests']} | {row['failures']} | {row['throughput_rps']} | {lat['p50_ms']} | {lat['p95_ms']} | {lat['max_ms']} |"
        )

    lines.extend(["", "## 5. Limitations", ""])
    for lim in report["limitations"]:
        lines.append(f"- {lim}")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run zero-LLM deterministic live RepoLens A2A benchmark.")
    parser.add_argument("--output", type=Path, required=True, help="JSON output report path.")
    parser.add_argument("--markdown-output", type=Path, help="Optional Markdown summary report path.")
    parser.add_argument("--requests-per-level", type=int, default=24)
    args = parser.parse_args()

    report = run_deterministic_live_benchmark(requests_per_level=args.requests_per_level)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.markdown_output:
        args.markdown_output.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_output.write_text(render_markdown_report(report), encoding="utf-8")
    print(
        json.dumps(
            {
                "status": "OK",
                "output": str(args.output),
                "llm_calls_executed": report["execution_constraints"]["llm_calls_executed"],
                "inference_cost_usd": report["execution_constraints"]["inference_cost_usd"],
                "safety_violations": report["execution_constraints"]["safety_violations_observed"],
                "f1_score": report["a2a_live_benchmark"]["verification_accuracy"]["f1_score"],
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
