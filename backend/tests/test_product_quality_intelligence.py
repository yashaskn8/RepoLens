"""Focused regression tests for product intelligence quality and real-defect remediation."""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

import pytest

from app.analysis.python_correctness import python_correctness_findings
from app.agents.mapper import run_repository_mapper
from app.graph.architecture_summary import summarize_repository_architecture
from app.ingestion.manifest import build_manifest
from app.ingestion.parser import parse_file
from app.ingestion.schemas import SymbolKind


def test_non_web_decorators_do_not_produce_false_fastapi_routes():
    """Ensure @mock.patch / @cache.get are not misclassified as FastAPI routes while real routes still match."""
    cli_source = (
        "from unittest import mock\n\n"
        "@mock.patch('click.termui.open')\n"
        "@mock.patch('os.environ', {})\n"
        "def test_cli_behavior(m1, m2):\n"
        "    return 1\n"
    )
    cli_symbols = parse_file("tests/test_cli.py", "python", cli_source.encode("utf-8"))
    assert not any(sym.kind == SymbolKind.FASTAPI_ROUTE for sym in cli_symbols)

    web_source = (
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n\n"
        "@app.get('/health')\n"
        "def health():\n"
        "    return {'ok': True}\n\n"
        "@app.post('/items')\n"
        "def create_item():\n"
        "    return {'id': 1}\n"
    )
    web_symbols = parse_file("app/main.py", "python", web_source.encode("utf-8"))
    routes = [sym for sym in web_symbols if sym.kind == SymbolKind.FASTAPI_ROUTE]
    assert {r.name for r in routes} == {"GET /health", "POST /items"}


@pytest.mark.asyncio
async def test_architecture_intelligence_summary_hubs_cycles_and_entrypoints(tmp_path: Path):
    """Verify deterministic module inventory, fan-in hubs, internal cycles, and enriched mapper overview."""
    repo = tmp_path / "arch-repo"
    files = {
        "src/core/config.py": "DEFAULT_TIMEOUT = 30\n",
        "src/core/service.py": "from src.core.config import DEFAULT_TIMEOUT\nfrom src.core.worker import run_worker\ndef start(): return DEFAULT_TIMEOUT\n",
        "src/core/worker.py": "from src.core.config import DEFAULT_TIMEOUT\nfrom src.core.service import start\ndef run_worker(): return DEFAULT_TIMEOUT\n",
        "src/api/main.py": (
            "from fastapi import FastAPI\n"
            "from src.core.config import DEFAULT_TIMEOUT\n"
            "app = FastAPI()\n\n"
            "@app.get('/status')\n"
            "def status(): return {'t': DEFAULT_TIMEOUT}\n"
        ),
        "tests/test_service.py": "def test_ok(): assert True\n",
    }
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.invalid"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=repo, check=True)
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

    manifest = build_manifest(str(repo), "https://example.invalid/arch/repo", sha)
    intel = summarize_repository_architecture(manifest, graph_coverage={"status": "PARTIAL"})

    assert intel["schema"] == "architecture-intelligence/1"
    assert intel["internal_import_edges"] >= 5
    # src/core/config.py is imported by 3 internal files -> top hub.
    assert intel["dependency_hubs"][0]["file_path"] == "src/core/config.py"
    assert intel["dependency_hubs"][0]["imported_by_count"] == 3
    # Internal cycle between service.py and worker.py detected even with partial graph status.
    assert intel["dependency_cycle_count"] == 1
    assert set(intel["dependency_cycles"][0]["files"]) == {"src/core/service.py", "src/core/worker.py"}
    assert any(ep["path"] == "src/api/main.py" and ep["kind"] == "http_routes" for ep in intel["entrypoints"])
    # Core modules appear ahead of tests.
    assert intel["top_modules"][0]["module"] in {"src/core", "src/api"}

    mapped = await run_repository_mapper({
        "manifest_summary": {"total_files": len(files), "architecture_intelligence": intel},
        "languages": {"python": 5},
        "frameworks": [],
        "routes": [{"kind": "FASTAPI_ROUTE", "path": "/status"}],
        "frontend_calls": [],
    })
    overview = mapped["architecture_overview"]
    assert "Core modules:" in overview
    assert "src/core/config.py (3 dependents)" in overview
    assert "Internal dependency cycles detected: 1" in overview


def test_mutated_mutable_default_argument_detection_and_clean_controls():
    """Verify high-precision MUTABLE_DEFAULT_MUTATION detection with zero false positives on clean patterns."""
    buggy = (
        "def collect(item, bucket=[]):\n"
        "    bucket.append(item)\n"
        "    return bucket\n\n"
        "def memo(key, val, store={}):\n"
        "    store[key] = val\n"
        "    return store\n"
    )
    findings = list(python_correctness_findings("pkg/state.py", ast.parse(buggy)))
    rules = [(f.rule_id, f.evidence.start_line) for f in findings]
    assert ("MUTABLE_DEFAULT_MUTATION", 1) in rules
    assert ("MUTABLE_DEFAULT_MUTATION", 5) in rules
    assert all("None" in f.mitigation for f in findings)

    clean = (
        "def read_only(items=[]):\n"
        "    return len(items)\n\n"
        "def rebound(item, bucket=[]):\n"
        "    bucket = list(bucket)\n"
        "    bucket.append(item)\n"
        "    return bucket\n\n"
        "def proper(item, bucket=None):\n"
        "    if bucket is None:\n"
        "        bucket = []\n"
        "    bucket.append(item)\n"
        "    return bucket\n"
    )
    clean_findings = list(python_correctness_findings("pkg/clean.py", ast.parse(clean)))
    assert clean_findings == []


def test_end_to_end_real_defect_remediation_verify_test_and_rollback(tmp_path: Path):
    """End-to-end real defect lifecycle: detect root cause -> apply patch -> verify pytest passes -> rollback."""
    repo = tmp_path / "real-defect-repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "dev@example.invalid"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Dev"], cwd=repo, check=True)

    buggy_code = (
        "def collect_events(event, sink=[]):\n"
        "    sink.append(event)\n"
        "    return sink\n"
    )
    test_code = (
        "from events import collect_events\n\n"
        "def test_separate_calls_do_not_leak_state():\n"
        "    first = collect_events('a')\n"
        "    second = collect_events('b')\n"
        "    assert first == ['a']\n"
        "    assert second == ['b']\n"
    )
    (repo / "events.py").write_text(buggy_code, encoding="utf-8")
    (repo / "test_events.py").write_text(test_code, encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "buggy baseline"], cwd=repo, check=True)
    baseline_rev = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

    # 1. Confirm the real defect fails tests before remediation.
    before = subprocess.run([sys.executable, "-m", "pytest", "-q"], cwd=repo, capture_output=True, text=True)
    assert before.returncode != 0

    # 2. Confirm RepoLens deterministically identifies exact root cause, line, and remediation.
    findings = list(python_correctness_findings("events.py", ast.parse(buggy_code)))
    assert len(findings) == 1
    assert findings[0].rule_id == "MUTABLE_DEFAULT_MUTATION"
    assert findings[0].evidence.file_path == "events.py"
    assert findings[0].evidence.start_line == 1

    # 3. Apply the grounded unified diff patch using git apply.
    patch_text = (
        "--- a/events.py\n"
        "+++ b/events.py\n"
        "@@ -1,3 +1,5 @@\n"
        "-def collect_events(event, sink=[]):\n"
        "+def collect_events(event, sink=None):\n"
        "+    if sink is None:\n"
        "+        sink = []\n"
        "     sink.append(event)\n"
        "     return sink\n"
    )
    applied = subprocess.run(["git", "apply", "-"], input=patch_text, cwd=repo, text=True, capture_output=True)
    assert applied.returncode == 0, applied.stderr

    # 4. Confirm post-remediation tests pass AND analyzer reports zero findings.
    after = subprocess.run([sys.executable, "-m", "pytest", "-q"], cwd=repo, capture_output=True, text=True)
    assert after.returncode == 0, after.stdout + after.stderr
    after_findings = list(python_correctness_findings("events.py", ast.parse((repo / "events.py").read_text(encoding="utf-8"))))
    assert after_findings == []

    # 5. Confirm clean rollback restores exact original revision and baseline failure.
    subprocess.run(["git", "checkout", "--", "events.py"], cwd=repo, check=True)
    assert subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip() == baseline_rev
    assert (repo / "events.py").read_text(encoding="utf-8") == buggy_code
