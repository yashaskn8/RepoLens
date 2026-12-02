"""Measure authenticated scan-list reads against a disposable SQLite database."""
import argparse
import asyncio
from collections import Counter
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import importlib.metadata
import json
import logging
import math
import os
from pathlib import Path
import platform
import statistics
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter, process_time
from uuid import NAMESPACE_URL, uuid5

from httpx import ASGITransport, AsyncClient
from sqlalchemy import event

COMMIT = "a" * 40
SNIPPET = "value = 1"
PASSWORD = "Synthetic load fixture 42!"
SQL_SAMPLE = ContextVar("scan_list_sample", default=None)


def stable_id(name):
    return str(uuid5(NAMESPACE_URL, f"repolens-qualification/{name}"))


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def percentile(values, proportion):
    return sorted(values)[math.ceil(len(values) * proportion) - 1]


async def run(directory, args):
    os.environ.update(
        ENVIRONMENT="development", TESTING="true", DATABASE_URL=f"sqlite:///{directory / 'database.db'}",
        AUTH_COOKIE_SECURE="true", GITHUB_DELIVERY_ENABLED="false", GITHUB_PR_REVIEW_WRITE_ENABLED="false",
        LOCAL_LLM_ENABLED="false", OTEL_ENABLED="false", OTEL_METRICS_ENABLED="false", REDIS_URL="",
    )
    logging.disable(logging.CRITICAL)
    from alembic import command
    from alembic.config import Config
    from app.core.database import engine, SessionLocal
    from app.main import app
    from app.models.finding import EvidenceModel, FindingModel
    from app.models.scan import ScanModel
    from app.services.finding_grounding import build_grounding_context_notes

    @event.listens_for(engine, "before_cursor_execute")
    def before_sql(conn, cursor, statement, parameters, context, executemany):
        sample = SQL_SAMPLE.get()
        if sample is not None:
            context.qualification_started = perf_counter()
            words = statement.casefold().split()
            table_at = words.index("from") + 1 if "from" in words else 0
            operation = words[1] if words[0] == "update" else words[table_at]
            sample["tables"][operation] += 1

    @event.listens_for(engine, "after_cursor_execute")
    def after_sql(conn, cursor, statement, parameters, context, executemany):
        sample = SQL_SAMPLE.get()
        if sample is not None:
            sample["db_seconds"] += perf_counter() - context.qualification_started

    async def account(client, email):
        request = {"email": email, "password": PASSWORD}
        created = await client.post("/api/v1/auth/register", json=request)
        assert created.status_code == 201, (created.status_code, created.text)
        signed_in = await client.post("/api/v1/auth/login", json=request)
        assert signed_in.status_code == 200, signed_in.status_code
        assert signed_in.json()["id"] == created.json()["id"]
        return signed_in.json()["id"]

    try:
        command.upgrade(Config("alembic.ini"), "head")
        async with (
            AsyncClient(transport=ASGITransport(app=app), base_url="https://testserver") as client,
            AsyncClient(transport=ASGITransport(app=app), base_url="https://testserver") as outsider,
        ):
            assert (await outsider.get("/api/v1/scans")).status_code == 401
            owner_id = await account(client, "qualification-owner@example.com")
            outsider_id = await account(outsider, "qualification-outsider@example.com")
            with SessionLocal() as db:
                created_at = datetime(2025, 1, 1, tzinfo=timezone.utc)
                for scan_number in range(args.scans + 1):
                    scan_id = stable_id(f"scan/{scan_number}")
                    db.add(ScanModel(
                        id=scan_id, owner_user_id=owner_id if scan_number < args.scans else outsider_id,
                        repository_url=f"https://github.com/fixture/repository-{scan_number}.git",
                        status="COMPLETED", branch="main", commit_hash=COMMIT,
                        created_at=created_at + timedelta(seconds=scan_number),
                    ))
                    for finding_index in range(args.findings):
                        finding_id = stable_id(f"scan/{scan_number}/finding/{finding_index}")
                        db.add(FindingModel(
                            id=finding_id, scan_id=scan_id, title="Synthetic finding",
                            description="Synthetic reviewed evidence", severity="LOW", status="OPEN",
                            verification_verdict="POSSIBLE" if finding_index % 6 == 5 else "CONFIRMED",
                        ))
                        path = "example.py"
                        notes = build_grounding_context_notes(
                            commit_sha=("b" * 40 if finding_index % 6 == 3 else COMMIT),
                            file_path=path, start_line=1, end_line=1,
                            file_sha256=sha256(SNIPPET.encode()).hexdigest(),
                            snippet_sha256=sha256(SNIPPET.encode()).hexdigest(),
                        )
                        db.add(EvidenceModel(
                            id=stable_id(f"{finding_id}/evidence"), finding_id=finding_id, file_path=path,
                            start_line=1, end_line=1,
                            code_snippet="value = 2" if finding_index % 6 == 4 else SNIPPET, context_notes=notes,
                        ))
                db.commit()

            owner_scan_ids = [stable_id(f"scan/{i}") for i in reversed(range(args.scans))]
            outside_id = stable_id(f"scan/{args.scans}")
            assert (await client.get(f"/api/v1/scans/{outside_id}")).status_code == 404
            assert (await outsider.get(f"/api/v1/scans/{owner_scan_ids[0]}")).status_code == 404
            outsider_list = (await outsider.get("/api/v1/scans")).json()
            assert [entry["id"] for entry in outsider_list] == [outside_id]
            expected_count = sum(index % 6 < 3 for index in range(args.findings))
            expected_ids = owner_scan_ids[:args.page]
            route = f"/api/v1/scans?limit={args.page}"
            baseline_response = await client.get(route)
            assert baseline_response.status_code == 200
            expected_shape = [(scan_id, expected_count) for scan_id in expected_ids]
            fixed_payload = [(row["id"], row["findings_count"]) for row in baseline_response.json()]
            assert fixed_payload == expected_shape, fixed_payload
            assert all(row["findings"] == [] for row in baseline_response.json())

            async def request():
                sample = {"tables": Counter(), "db_seconds": 0.0}
                scope = SQL_SAMPLE.set(sample)
                started = perf_counter()
                try:
                    response = await client.get(route)
                    wall_seconds = perf_counter() - started
                finally:
                    SQL_SAMPLE.reset(scope)
                assert response.status_code == 200
                payload = [(row["id"], row["findings_count"]) for row in response.json()]
                assert payload == expected_shape
                return {"latency_ms": wall_seconds * 1000, "sql_ms": sample["db_seconds"] * 1000,
                        "sql_by_table": dict(sample["tables"]), "sql": sum(sample["tables"].values()),
                        "body_bytes": len(response.content)}

            results = {}
            for concurrency in args.concurrency:
                async def batch(per_worker):
                    async def worker():
                        return [await request() for _ in range(per_worker)]
                    return [row for workload in await asyncio.gather(*(worker() for _ in range(concurrency)))
                            for row in workload]

                await batch(3)
                trials = []
                for _ in range(args.trials):
                    start_wall, start_cpu = perf_counter(), process_time()
                    samples = await batch(args.requests_per_worker)
                    wall_seconds, cpu_seconds = perf_counter() - start_wall, process_time() - start_cpu
                    latencies = [row["latency_ms"] for row in samples]
                    sql_times = [row["sql_ms"] for row in samples]
                    trials.append({"wall_seconds": wall_seconds, "cpu_seconds": cpu_seconds,
                                   "requests_per_second": len(samples) / wall_seconds,
                                   "p50_ms": percentile(latencies, 0.5), "p95_ms": percentile(latencies, 0.95),
                                   "p99_ms": percentile(latencies, 0.99),
                                   "median_sql_ms": statistics.median(sql_times), "samples": samples})
                results[str(concurrency)] = trials
            return {"response_identity": digest(fixed_payload), "own_scans_per_page": len(expected_ids),
                    "canonical_findings_per_scan": expected_count, "cross_tenant_detail_404": True,
                    "anonymous_401": True, "trials_by_concurrency": results}
    finally:
        engine.dispose()


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--scans", type=int, default=36)
    parser.add_argument("--findings", type=int, default=12)
    parser.add_argument("--page", type=int, default=20)
    parser.add_argument("--trials", type=int, default=5)
    parser.add_argument("--requests-per-worker", type=int, default=12)
    parser.add_argument("--concurrency", type=int, nargs="+", default=[1, 4, 8])
    args = parser.parse_args()
    if not 1 <= args.page <= min(args.scans, 100):
        parser.error("--page must be between 1 and 100 and fit the owned scan count")
    if min(args.findings, args.trials, args.requests_per_worker, *args.concurrency) < 1:
        parser.error("Findings, trials, request count, and concurrency must be positive")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], encoding="utf-8").strip()
    diff = subprocess.check_output(["git", "diff", "--binary", "HEAD"])
    start = perf_counter()
    with TemporaryDirectory(prefix="repolens-api-qualification-", dir=args.output.parent) as directory:
        report = await run(Path(directory), args)
    report.update({
        "scope": "real authenticated ASGI scan-list reads through the app with preseeded synthetic records",
        "revision": revision, "tracked_diff_sha256": sha256(diff).hexdigest(),
        "python": platform.python_version(), "os": platform.platform(), "cpu": platform.processor(),
        "packages": {name: importlib.metadata.version(name) for name in ("fastapi", "httpx", "sqlalchemy")},
        "database": "disposable migrated SQLite file, auth and evidence checks active",
        "fixture": {"owned_scans": args.scans, "foreign_scans": 1, "findings_per_scan": args.findings,
                    "page_size": args.page, "query_sessions": "fresh dependency-managed DB session per request"},
        "trials_per_arm": args.trials, "requests_per_worker": args.requests_per_worker,
        "warmups_per_worker": 3, "duration_seconds": perf_counter() - start,
    })
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    asyncio.run(main())
