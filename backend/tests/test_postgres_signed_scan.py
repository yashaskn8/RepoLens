"""Disposable signed worker exchange feeding the real PostgreSQL scan pipeline."""

import asyncio
from hashlib import sha256
import json
import logging
import os
from pathlib import Path
from types import SimpleNamespace
from time import time
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from app.agents import checkpointer, graph
from app.analysis.adapters.semgrep import SemgrepAdapter
from app.api.routes import health, scans
from app.artifacts import service
from app.artifacts.lifecycle import ArtifactPublicationIntentReconciler
from app.artifacts.store import LocalArtifactStore
from app.core import config
from app.core.database import get_db
from app.execution import application, context, cooperative, dispatcher, isolated_scan, worker_admission_socket
from app.execution.snapshot_handoff import identity, publish_snapshot
from app.execution.worker_admission import WorkerAdmission, receipt_payload
from app.execution.worker_contracts import WorkerIdentity, WorkerRequest
from app.models.user import UserModel
from app.schemas.static_finding import ScannerResult, ToolStatus
from app.services.auth_service import AuthService
from tests.test_postgres_integration import _driver_url, _get_alembic_config, _repository, pytestmark as postgres_marks
from tests.test_snapshot_handoff import git

pytestmark = postgres_marks


def _sign(path, key, payload):
    path.write_text(json.dumps({"payload": payload.hex(), "signature": key.sign(payload).hex()}))


@pytest.fixture
def deterministic_settings(monkeypatch):
    for name, value in {
        "AI_EXECUTION_MODE": "DETERMINISTIC", "LOCAL_LLM_ENABLED": "false",
        "LOCAL_EMBEDDING_ENABLED": "false", "LOCAL_EMBEDDING_ALLOW_DOWNLOAD": "false",
    }.items():
        monkeypatch.setenv(name, value)
    settings = config.get_settings
    settings.cache_clear()
    try:
        yield settings()
    finally:
        settings.cache_clear()


def test_postgres_signed_scan_lifecycle(tmp_path, monkeypatch, deterministic_settings):
    """Use a fixture scheduler, real Git handoff, admission signatures and SQL fencing."""
    from alembic import command
    from langgraph.checkpoint.postgres import PostgresSaver

    owner = _driver_url()
    command.upgrade(_get_alembic_config(owner), "head")
    with PostgresSaver.from_conn_string(checkpointer.normalize_postgres_checkpoint_url(owner)) as saver:
        saver.setup()
    runtime = os.getenv("REPOLENS_LIFECYCLE_RUNTIME_TEST_URL")
    engine = create_engine(runtime or owner, pool_pre_ping=True)
    if runtime:
        with engine.connect() as db:
            assert db.execute(text(
                "SELECT current_user, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls "
                "FROM pg_roles WHERE rolname=current_user"
            )).one() == ("repolens_runtime", False, False, False, False)
    monkeypatch.setattr(logging.getLogger(scans.__name__), "disabled", False)
    monkeypatch.setattr(logging.getLogger(dispatcher.__name__), "disabled", False)
    sessions = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    repo, _ = _repository(tmp_path / "repo")
    nested = Path(repo) / "pkg"
    nested.mkdir()
    (nested / "helper.py").write_text("def marker():\n    return 42\n", encoding="utf-8")
    git(repo, "add", "pkg/helper.py")
    git(repo, "commit", "-m", "nested source fixture")
    commit = git(repo, "rev-parse", "HEAD")
    exchange = tmp_path / "exchange"
    (exchange / "requests").mkdir(parents=True)
    (exchange / "delivery").mkdir()
    key = Ed25519PrivateKey.generate()
    cfg = deterministic_settings.model_copy(update={
        "ENVIRONMENT": "production", "AI_EXECUTION_MODE": "DETERMINISTIC", "LOCAL_EMBEDDING_ENABLED": False,
        "DATABASE_URL": runtime or owner, "CHECKPOINT_DATABASE_URL": None, "CHECKPOINT_BACKEND": "POSTGRES",
        "WORKER_EXECUTION_EXCHANGE": str(exchange), "WORKER_EXECUTION_AUTHORITY_KEY": key.public_key().public_bytes_raw().hex(),
        "ARTIFACT_ROOT_DIR": str(tmp_path / "canonical"), "ARTIFACT_STORAGE_BACKEND": "local",
        "ARTIFACT_DEPLOYMENT_MODE": "single_persistent_local", "SEMGREP_ENABLED": True, "TRIVY_ENABLED": True, "OSV_SCANNER_ENABLED": True,
    })
    for module in (config, scans, dispatcher, service, health, checkpointer, graph, application):
        monkeypatch.setattr(module, "get_settings", lambda: cfg)
    monkeypatch.setattr(scans, "SessionLocal", sessions)
    monkeypatch.setattr(dispatcher, "SessionLocal", sessions)
    monkeypatch.setattr(context, "new_execution_session", sessions)
    monkeypatch.setattr(dispatcher.DurableWorkDispatcher, "nudge", lambda: None)
    if os.name != "posix":
        # Windows executes the application, Git, crypto and SQL. The hosted
        # Linux lane exercises the unchanged no-follow exchange implementation.
        monkeypatch.setattr(isolated_scan, "os", SimpleNamespace(name="posix", link=os.link))
        monkeypatch.setattr(isolated_scan, "_bounded_file", lambda path, limit: path.read_bytes())

        def fixture_copy(path, target, limit, check):
            # Windows fixture transport only; production uses the POSIX no-follow path.
            check()
            raw = path.read_bytes()
            assert 0 < len(raw) <= limit
            with target.open("xb") as output:
                output.write(raw)
            return isolated_scan.sha256(raw).hexdigest()

        monkeypatch.setattr(isolated_scan, "_copy_worker_artifact", fixture_copy)

        class DispatcherAsyncio:
            def __getattr__(self, name):
                return getattr(asyncio, name)

            @staticmethod
            def run(coroutine):
                with asyncio.Runner(loop_factory=asyncio.SelectorEventLoop) as runner:
                    return runner.run(coroutine)

        # psycopg requires a selector loop on Windows, including the nested scan loop.
        monkeypatch.setattr(dispatcher, "asyncio", DispatcherAsyncio())
        monkeypatch.setattr(cooperative, "asyncio", DispatcherAsyncio())

    controls = {"memory_limit": 1024**3, "host_pid_limit": 256, "cpu_quota": 1000, "cpu_period": 1000,
                "network_policy_sha256": "a" * 64}
    assets = {"binary_sha256": "b" * 64, "config_sha256": "c" * 64}
    admissions, jobs, cleaned, results = {}, {}, [], {}
    allowed = False
    net_boundary = isolated_scan._REQUIRED_PRODUCTION_PROFILES
    monkeypatch.setattr(isolated_scan, "production_worker_profiles", lambda settings: net_boundary if allowed else frozenset())

    def options(request):
        profile = {"image": "registry.invalid/repolens/fixture@sha256:" + "d" * 64, "require_live_controls": True}
        if request.profile == "acquisition":
            return {**profile, "proxy_ip": "10.96.0.20"}
        return {**profile, **assets, **({"database_sha256": "e" * 64} if request.scanner != "semgrep" else {})}

    class Scheduler:
        def _submit_worker_manifest(self, manifest, profile, run_id):
            nonlocal allowed
            request = WorkerRequest.model_validate_json((exchange / "requests" / f"{run_id}.json").read_bytes())
            job = WorkerIdentity(profile, run_id, str(uuid4()))
            folder = exchange / "delivery" / run_id
            if request.branch == "missing":
                allowed = False
                with sessions() as db:
                    state, count = db.execute(text(
                        "SELECT w.state, count(r.id) FROM execution_work_items w "
                        "LEFT JOIN execution_resource_reservations r ON r.work_item_id=w.id AND r.state='ACTIVE' "
                        "WHERE w.id=(SELECT work_item_id FROM execution_attempts WHERE id=:attempt) GROUP BY w.state"
                    ), {"attempt": request.job}).one()
                assert state == "RUNNING" and count > 0
                assert client.get("/health/ready").status_code == 503
                assert client.get("/health/live").status_code == 200
                before = durable_counts()
                assert post_scan("refused-after-withdrawal").status_code == 503
                assert durable_counts() == before
                jobs[run_id] = (request, "FAILED")
                payload = isolated_scan.delivery_payload(request, job.uid, "result", failed=True, host_controls=controls)
                _sign(folder / "result.json", key, payload)
                return job

            binding = identity(request.tenant, request.job, request.repository, commit)
            if profile == "acquisition":
                path = folder / "artifact"
                receipt = publish_snapshot(repo, binding, path, include_git=True)
                claims = {"commit": commit, "sha256": receipt["sha256"]}
                results["coverage"] = receipt["coverage"]
            else:
                tool = "osv-scanner" if request.scanner == "osv" else request.scanner
                digests = {k: v for k, v in options(request).items() if k.endswith("_sha256")}
                findings = []
                if tool == "semgrep":
                    findings = SemgrepAdapter().parse_output(json.dumps({"results": [{
                        "check_id": "disposable-python-call", "path": "service.py",
                        "start": {"line": 3}, "end": {"line": 3},
                        "extra": {"message": "Controlled fixture marker", "severity": "INFO", "lines": "    time.sleep(1)"},
                    }]}), repo)
                raw = json.dumps({"identity": binding, "run_id": run_id, "snapshot_sha256": request.digest,
                     "coverage": results["coverage"], "scanner_artifacts": digests, "production_certification": False,
                     "result": ScannerResult(tool=tool, status=ToolStatus.COMPLETED, findings=findings).model_dump(mode="json")}).encode()
                (folder / "artifact").write_bytes(raw)
                claims = {"sha256": sha256(raw).hexdigest(), "scanner_artifacts": digests}
                results[tool] = (job, claims["sha256"])
            jobs[run_id] = (request, "COMPLETED")
            _sign(folder / "result.json", key, isolated_scan.delivery_payload(
                request, job.uid, "result", host_controls=controls, **claims))
            return job

        def status(self, job):
            return {"state": jobs[job.run_id][1]}

        def cancel(self, job):
            request, _ = jobs.pop(job.run_id)
            cleaned.append(job.run_id)
            _sign(exchange / "delivery" / job.run_id / "cleanup.json", key,
                  isolated_scan.delivery_payload(request, job.uid, "cleanup", verified=True))

    class Provider:
        def submit(self, request, payload, signature):
            return admissions[request.run_id].submit(request, payload, signature)

        def recover(self, request):
            return admissions[request.run_id].recover(request)

        def status(self, request, uid):
            return admissions[request.run_id].status(request, uid)

        def cancel(self, request, uid):
            return admissions[request.run_id].cancel(request, uid)

    scheduler = Scheduler()
    original_wait = isolated_scan.IsolatedScanExecution._wait

    def controller_wait(execution, path, limit):
        if path.name == "admission.json":
            run_id = path.parent.name
            request = WorkerRequest.model_validate_json((exchange / "requests" / f"{run_id}.json").read_bytes())
            path.parent.mkdir()
            opts = options(request)
            admissions[run_id] = WorkerAdmission(scheduler, key.public_key(), tmp_path / "broker.sqlite",
                                                 controls["network_policy_sha256"], **opts)
            now = int(time())
            _sign(path, key, receipt_payload(request, opts, controls["network_policy_sha256"], now, now + 20))
        return original_wait(execution, path, limit)

    monkeypatch.setattr(worker_admission_socket, "WorkerBrokerClient", lambda settings: Provider())
    monkeypatch.setattr(isolated_scan.IsolatedScanExecution, "_wait", controller_wait)

    api = FastAPI()
    api.include_router(health.router)
    api.include_router(scans.router, prefix="/api/v1")

    def database():
        with sessions() as db:
            yield db
    api.dependency_overrides[get_db] = database

    tenant = str(uuid4())
    with sessions() as db:
        user = UserModel(id=tenant, email=f"{tenant}@invalid.example", password_hash="fixture-only", role="USER")
        db.add(user)
        db.flush()
        session, csrf, _ = AuthService(db).create_session(user)

    def durable_counts():
        with sessions() as db:
            return db.execute(text(
                "SELECT count(DISTINCT w.id), count(r.id) FROM execution_work_items w "
                "LEFT JOIN execution_resource_reservations r ON r.work_item_id=w.id WHERE w.tenant_id=:tenant"
            ), {"tenant": tenant}).one()

    def post_scan(key, **payload):
        return client.post("/api/v1/scans", json={"repository_url": "https://github.com/example/fixture", **payload},
                           headers={"Idempotency-Key": key, "X-CSRF-Token": csrf})

    async def run_scan(scan_id):
        claim = dispatcher.DurableWorkDispatcher._recover_and_claim(False)
        assert claim and claim.resource_id == scan_id
        await dispatcher.DurableWorkDispatcher._run_claim(claim)

    with TestClient(api, base_url="https://testserver",
                    backend_options={"loop_factory": asyncio.SelectorEventLoop}) as client:
        client.cookies.set("repolens_session", session)
        client.cookies.set("repolens_csrf", csrf)
        assert client.get("/health/live").status_code == 200
        assert client.get("/health/ready").status_code == 503
        assert post_scan("refused-before-authority").status_code == 503
        allowed = True
        assert client.get("/health/ready").status_code == 200
        response = post_scan("signed-fixture-scan")
        assert response.status_code == 202, response.json()
        scan_id = response.json()["id"]
        with asyncio.Runner(loop_factory=asyncio.SelectorEventLoop) as runner:
            runner.run(run_scan(scan_id))
        scan = client.get(f"/api/v1/scans/{scan_id}").json()
        assert scan["status"] == "COMPLETED", scan.get("model_metadata", {}).get("error")
        assert scan["commit_hash"] == commit
        assert len(cleaned) == 4 and not jobs
        meta = scan["model_metadata"]
        with sessions() as db:
            row = db.execute(text(
                "SELECT content_digest, revision_id, media_type, payload_locator FROM artifacts WHERE id=:id AND tenant_id=:tenant"
            ), {"id": meta["source_snapshot_artifact_id"], "tenant": tenant}).one()
            request = next(WorkerRequest.model_validate_json(path.read_bytes()) for path in (exchange / "requests").glob("*.json")
                           if json.loads(path.read_bytes())["profile"] == "acquisition")
            source = (exchange / "delivery" / request.run_id / "artifact").read_bytes()
            assert row[:3] == (sha256(source).hexdigest(), commit, "application/zip")
            with LocalArtifactStore(Path(cfg.ARTIFACT_ROOT_DIR)).get(row.payload_locator) as stored:
                assert stored.read(len(source) + 1) == source
            assert db.execute(text(
                "SELECT count(*) FROM index_snapshots s JOIN index_pins p ON p.snapshot_id=s.id "
                "AND p.tenant_id=s.tenant_id WHERE s.commit_sha=:commit AND s.status='SEALED' "
                "AND s.tenant_id=:tenant AND p.referrer_id=:owner"
            ), {"commit": commit, "tenant": tenant, "owner": f"scan:{scan_id}"}).scalar_one() > 0
            for tool in ("semgrep", "trivy", "osv-scanner"):
                scanner = next(item for item in meta["scanner_coverage"] if item["tool"] == tool)
                assert scanner["status"] == "COMPLETED"
                assert scanner["findings_count"] == (1 if tool == "semgrep" else 0)
                job, digest = results[tool]
                proof = scanner["isolated_execution"]
                assert (proof["job_uid"], proof["run_id"], proof["result_sha256"], proof["cleanup_verified"]) == (
                    job.uid, job.run_id, digest, True)
                assert proof["source_sha256"] == row.content_digest
                assert db.execute(text("SELECT artifact_type, revision_id FROM artifacts WHERE id=:id"),
                                  {"id": meta["scanner_artifact_ids"][tool]}).one() == ("SCANNER", commit)
        published_snapshot = scans.publish_worker_snapshot
        aborted = []

        def abort_after_artifact(*args, **kwargs):
            aborted.append(published_snapshot(*args, **kwargs))
            raise RuntimeError("Disposable fault after atomic payload write")

        with monkeypatch.context() as fault:
            fault.setattr(scans, "publish_worker_snapshot", abort_after_artifact)
            response = post_scan("signed-fixture-persistence-failure")
            assert response.status_code == 202
            aborted_id = response.json()["id"]
            with asyncio.Runner(loop_factory=asyncio.SelectorEventLoop) as runner:
                runner.run(run_scan(aborted_id))
        assert client.get(f"/api/v1/scans/{aborted_id}").json()["status"] == "FAILED"
        artifact_id, = aborted
        store = LocalArtifactStore(Path(cfg.ARTIFACT_ROOT_DIR))
        with sessions.begin() as db:
            assert db.execute(text("SELECT count(*) FROM artifacts WHERE id=:id"),
                              {"id": artifact_id}).scalar_one() == 0
            assert db.execute(text("SELECT count(*) FROM artifact_references WHERE referrer_id=:id"),
                              {"id": aborted_id}).scalar_one() == 0
            status, locator = db.execute(text(
                "SELECT status, payload_locator FROM artifact_publication_intents WHERE artifact_id=:id"
            ), {"id": artifact_id}).one()
            assert status == "PENDING" and store.exists(locator)
        from datetime import timedelta
        with sessions.begin() as db:
            result = ArtifactPublicationIntentReconciler(db, store=store, grace_period=timedelta()).reconcile()
            assert result.discarded >= 1
        assert not store.exists(locator)
        assert len(cleaned) == 5 and not jobs

        response = post_scan("signed-fixture-failure", branch="missing")
        assert response.status_code == 202, response.json()
        failed_id = response.json()["id"]
        with asyncio.Runner(loop_factory=asyncio.SelectorEventLoop) as runner:
            runner.run(run_scan(failed_id))
        assert client.get(f"/api/v1/scans/{failed_id}").json()["status"] == "FAILED"
        assert len(cleaned) == 6 and not jobs
        with sessions() as db:
            assert db.execute(text(
                "SELECT w.state, count(r.id) FROM execution_work_items w "
                "LEFT JOIN execution_resource_reservations r ON r.work_item_id=w.id AND r.state='ACTIVE' "
                "WHERE w.resource_id=:resource GROUP BY w.state"
            ), {"resource": failed_id}).one() == ("FAILED", 0)
    engine.dispose()
