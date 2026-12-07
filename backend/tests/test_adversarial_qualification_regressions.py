"""Regression tests for adversarial real-world qualification fixes.

Covers architecture classification, Python HTTP client vs browser fetch separation,
TOML dependency parsing, SQL taint precision (ternary control-only conditions,
allowlist guards, non-SQL execute, deduplication), probe-else exception handling,
CRLF worktree cryptographic attestation & tamper rejection, Python submodule import
cycle resolution, and zero-ls-tree GitInventory reading.
"""
from __future__ import annotations

import asyncio
import hashlib
import subprocess
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.agents.mapper import run_repository_mapper
from app.analysis.core import analyze_core_repository
from app.analysis.indexed_correctness import analyze_omitted_python
from app.graph.architecture_summary import summarize_repository_architecture
from app.indexing.persistent import IndexLimits, PersistentIndex
from app.ingestion.attestation import match_attested_bytes
from app.ingestion.detector import detect_frameworks
from app.ingestion.git_inventory import GitInventory
from app.ingestion.parser import parse_file_with_calls
from app.ingestion.schemas import SymbolKind
from app.models import Base
from app.services.finding_grounding import canonicalize_repository_evidences


def _git(repo: Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(repo), *args],
        text=True,
        stderr=subprocess.STDOUT,
        timeout=30,
    ).strip()


def _init_repo(root: Path, files: dict[str, str], *, crlf_worktree: bool = False) -> str:
    root.mkdir(parents=True, exist_ok=True)
    _git(root, "init", "-q", "-b", "main")
    _git(root, "config", "user.email", "test@repolens.local")
    _git(root, "config", "user.name", "RepoLens Test")
    _git(root, "config", "core.autocrlf", "false")
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode("utf-8"))
    _git(root, "add", ".")
    _git(root, "commit", "-q", "-m", "snapshot")
    if crlf_worktree:
        for rel, content in files.items():
            (root / rel).write_bytes(content.replace("\n", "\r\n").encode("utf-8"))
    return _git(root, "rev-parse", "HEAD")


def _build_index_and_manifest(tmp_path: Path, repo_dir: Path, commit_sha: str, **limit_kwargs):
    db_path = tmp_path / f"idx_{commit_sha[:8]}.db"
    engine = create_engine("sqlite:///" + db_path.as_posix())
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    session = Session()
    idx = PersistentIndex(
        session,
        tenant_id="reg-test",
        repository_url="https://github.com/repolens-test/sample",
        repo_dir=str(repo_dir),
        commit_sha=commit_sha,
        limits=IndexLimits(**limit_kwargs) if limit_kwargs else IndexLimits(),
    )
    manifest = idx.build_manifest(branch="HEAD")
    return engine, session, idx, manifest


def test_python_requests_not_classified_as_frontend_or_fetch_call(tmp_path: Path):
    repo = tmp_path / "pylib"
    src = (
        "import requests\n"
        "def fetch_remote(url: str):\n"
        "    return requests.get(url).json()\n"
        "def post_remote(client, payload):\n"
        "    return client.post('https://example.invalid/api', json=payload)\n"
    )
    sha = _init_repo(repo, {
        "pyproject.toml": (
            '[project]\nname = "pylib"\nversion = "1.0.0"\n'
            'description = "Not a React or FastAPI app"\n'
            'dependencies = ["requests>=2.31"]\n'
            '[project.optional-dependencies]\ndocs = ["fastapi"]\n'
        ),
        "src/pylib/client.py": src,
    })
    symbols, _calls = parse_file_with_calls("src/pylib/client.py", "python", src.encode("utf-8"))
    assert not any(s.kind in (SymbolKind.FETCH_CALL, SymbolKind.AXIOS_CALL) for s in symbols)
    detected_names = {f.name for f in detect_frameworks(str(repo))}
    assert "FastAPI" not in detected_names and "React" not in detected_names

    engine, session, idx, manifest = _build_index_and_manifest(tmp_path, repo, sha)
    try:
        arch = summarize_repository_architecture(manifest, {"status": "INDEXED"})
        mapper = asyncio.run(run_repository_mapper({
            "manifest_summary": {
                "total_files": manifest.total_files,
                "total_size_bytes": manifest.total_size_bytes,
                "architecture_intelligence": arch,
            },
            "languages": manifest.languages,
            "frameworks": [f.name for f in manifest.frameworks],
            "routes": [],
            "frontend_calls": [],
            "static_findings": [],
        }))
        overview = mapper["architecture_overview"]
        assert "Python library or framework" in overview
        assert "Frontend application" not in overview
        assert "Full-stack" not in overview
    finally:
        idx.close()
        session.close()
        engine.dispose()


def test_sql_taint_precision_ternary_allowlist_non_sql_and_dedup(tmp_path: Path):
    repo = tmp_path / "sqltaint"
    sha = _init_repo(repo, {
        "db.py": (
            "def vulnerable(cursor, user_id):\n"
            "    sql = f'SELECT * FROM users WHERE id = {user_id}'\n"
            "    return cursor.execute(sql)\n"
            "\n"
            "def safe_ternary(cursor, readonly):\n"
            "    return cursor.execute(\n"
            "        'SET TRANSACTION %s' % ('READ ONLY' if readonly else 'READ WRITE')\n"
            "    )\n"
            "\n"
            "def safe_allowlist(cursor, table):\n"
            "    if table not in {'users', 'orders'}:\n"
            "        raise ValueError('bad table')\n"
            "    return cursor.execute(f'SELECT * FROM {table}')\n"
            "\n"
            "def safe_non_sql(executor, job_id):\n"
            "    return executor.execute(f'run:{job_id}')\n"
        ),
    })
    engine, session, idx, manifest = _build_index_and_manifest(tmp_path, repo, sha)
    try:
        res = analyze_core_repository(str(repo), manifest)
        sqli = [f for f in res.findings if f.rule_id == "python.security.sql-injection-dynamic"]
        assert len(sqli) == 1
        assert sqli[0].evidence.file_path == "db.py"
        assert sqli[0].evidence.start_line == 3
    finally:
        idx.close()
        session.close()
        engine.dispose()


def test_broad_exception_swallow_excludes_probe_with_else(tmp_path: Path):
    repo = tmp_path / "exc"
    sha = _init_repo(repo, {
        "handlers.py": (
            "def bad(fn):\n"
            "    try:\n"
            "        fn()\n"
            "    except Exception:\n"
            "        pass\n"
            "\n"
            "def good_probe(fn):\n"
            "    try:\n"
            "        res = fn()\n"
            "    except Exception:\n"
            "        pass\n"
            "    else:\n"
            "        return res\n"
        ),
    })
    engine, session, idx, manifest = _build_index_and_manifest(tmp_path, repo, sha)
    try:
        res = analyze_core_repository(str(repo), manifest)
        swallows = [f for f in res.findings if f.rule_id == "BROAD_EXCEPTION_SWALLOW"]
        assert len(swallows) == 1
        assert swallows[0].evidence.start_line == 4
    finally:
        idx.close()
        session.close()
        engine.dispose()


def test_crlf_worktree_attestation_accepts_lossless_crlf_and_rejects_tampering(tmp_path: Path):
    lf_bytes = b"def bad(fn):\n    try:\n        fn()\n    except Exception:\n        pass\n"
    crlf_bytes = lf_bytes.replace(b"\n", b"\r\n")
    tampered_bytes = crlf_bytes + b"# tampered\r\n"
    sha256 = hashlib.sha256(lf_bytes).hexdigest()

    assert match_attested_bytes(lf_bytes, expected_size=len(lf_bytes), expected_sha256=sha256) == lf_bytes
    assert match_attested_bytes(crlf_bytes, expected_size=len(lf_bytes), expected_sha256=sha256) == lf_bytes
    assert match_attested_bytes(tampered_bytes, expected_size=len(lf_bytes), expected_sha256=sha256) is None

    repo = tmp_path / "crlf_repo"
    sha = _init_repo(repo, {"mod.py": lf_bytes.decode("utf-8")}, crlf_worktree=True)
    engine, session, idx, manifest = _build_index_and_manifest(tmp_path, repo, sha)
    try:
        res = analyze_core_repository(str(repo), manifest)
        assert len(res.findings) == 1
        grounded = canonicalize_repository_evidences(
            evidences=[res.findings[0].evidence],
            repo_dir=str(repo),
            manifest=manifest,
            commit_sha=sha,
        )
        assert len(grounded) == 1
        # Tamper worktree after indexing — attestation must reject!
        (repo / "mod.py").write_bytes(tampered_bytes)
        tampered_res = analyze_core_repository(str(repo), manifest)
        assert tampered_res.findings == []
        tampered_grounded = canonicalize_repository_evidences(
            evidences=[res.findings[0].evidence],
            repo_dir=str(repo),
            manifest=manifest,
            commit_sha=sha,
        )
        assert tampered_grounded == []
    finally:
        idx.close()
        session.close()
        engine.dispose()


def test_architecture_summary_resolves_from_pkg_import_submodule_cycles(tmp_path: Path):
    repo = tmp_path / "cyc"
    sha = _init_repo(repo, {
        "pkg/__init__.py": "",
        "pkg/a.py": "from pkg import b\ndef fa(): return b.fb()\n",
        "pkg/b.py": "from pkg import c\ndef fb(): return c.fc()\n",
        "pkg/c.py": "import pkg.a as mod_a\ndef fc(): return mod_a.fa()\n",
    })
    engine, session, idx, manifest = _build_index_and_manifest(tmp_path, repo, sha)
    try:
        arch = summarize_repository_architecture(manifest, {"status": "INDEXED"})
        cycles = arch.get("dependency_cycles") or []
        assert len(cycles) >= 1
        flat = set(cycles[0]["files"])
        assert {"pkg/a.py", "pkg/b.py", "pkg/c.py"}.issubset(flat)
    finally:
        idx.close()
        session.close()
        engine.dispose()


def test_omitted_python_covers_taint_and_correctness_under_crlf(tmp_path: Path):
    repo = tmp_path / "omitted"
    sha = _init_repo(repo, {
        "a_first.py": "X = 1\n",
        "z_omitted.py": (
            "def bad_sql(cursor, uid):\n"
            "    cursor.execute(f'SELECT * FROM t WHERE id={uid}')\n"
            "def bad_exc(fn):\n"
            "    try:\n"
            "        fn()\n"
            "    except Exception:\n"
            "        pass\n"
        ),
    }, crlf_worktree=True)
    engine, session, idx, manifest = _build_index_and_manifest(
        tmp_path, repo, sha, manifest_files=1,
    )
    try:
        assert idx.stats.get("manifest_truncated") is True
        omitted = analyze_omitted_python(idx, manifest)
        rules = {f.rule_id for f in omitted}
        assert "python.security.sql-injection-dynamic" in rules
        assert "BROAD_EXCEPTION_SWALLOW" in rules
        assert idx.stats["omitted_python_correctness"]["unavailable"] == 0
        assert idx.stats["omitted_python_correctness"]["complete"] is True
    finally:
        idx.close()
        session.close()
        engine.dispose()


def test_git_inventory_reads_trees_without_ls_tree_subprocess(tmp_path: Path):
    repo = tmp_path / "inv"
    sha = _init_repo(repo, {"pkg/a.py": "def x():\n    return 1\n"})
    inv = GitInventory(str(repo))
    try:
        root_oid = inv.root_tree(sha)
        entry = inv.path_entry(root_oid, "pkg/a.py")
        assert entry is not None and entry.kind == "blob"
        blob = inv.read_object(entry.object_id, kind="blob", max_bytes=1024)
        assert b"return 1" in blob
    finally:
        inv.close()


def test_single_non_utf8_file_is_excluded_without_aborting_repo_inventory(tmp_path: Path):
    repo = tmp_path / "latin1_repo"
    sha = _init_repo(repo, {
        "a_good.py": "def alpha():\n    return 1\n",
        "z_good.py": "def omega():\n    return 2\n",
    })
    (repo / "m_latin1.py").write_bytes(b"# -*- coding: latin-1 -*-\nNAME = 'caf\xe9'\n")
    _git(repo, "add", "m_latin1.py")
    _git(repo, "commit", "-q", "-m", "add latin1 fixture")
    sha2 = _git(repo, "rev-parse", "HEAD")

    engine, session, idx, manifest = _build_index_and_manifest(tmp_path, repo, sha2)
    try:
        assert idx.stats["inventory_complete"] is True
        assert idx.stats["stop_reason"] is None
        assert idx.stats["indexed_files"] == 2
        assert idx.stats["excluded_by_reason"].get("unsupported_source_encoding") == 1
        assert {f.path for f in manifest.files} == {"a_good.py", "z_good.py"}
    finally:
        idx.close()
        session.close()
        engine.dispose()


def test_recursive_pydantic_models_serialize_without_circular_reference(tmp_path: Path):
    repo = tmp_path / "recursive_schema"
    sha = _init_repo(repo, {
        "schemas.py": (
            "from pydantic import BaseModel\n"
            "\n"
            "class TreeNode(BaseModel):\n"
            "    name: str\n"
            "    children: list['TreeNode'] = []\n"
            "\n"
            "class MutualA(BaseModel):\n"
            "    bs: list['MutualB'] = []\n"
            "\n"
            "class MutualB(BaseModel):\n"
            "    a_items: list[MutualA] = []\n"
        ),
    })
    engine, session, idx, manifest = _build_index_and_manifest(tmp_path, repo, sha)
    try:
        assert idx.stats["inventory_complete"] is True
        assert idx.stats["indexed_files"] == 1
        dumped = manifest.model_dump(mode="json")
        assert len(dumped["files"]) == 1
    finally:
        idx.close()
        session.close()
        engine.dispose()


def test_iac_hardcoded_secret_filters_shell_paths_env_and_keeps_real_secrets(tmp_path: Path):
    repo = tmp_path / "iac_secrets"
    sha = _init_repo(repo, {
        "infra/prod.tfvars": (
            'db_password = "ProdS3cr3tValue9988!"\n'
            'ssh_private_key = "~/.ssh/id_ed25519"\n'
            'gcp_credentials = "deploy/service-account.json"\n'
        ),
        "scripts/bootstrap.sh": (
            'ASSUME_ROLE_CREDENTIALS=$(aws sts assume-role --role-arn arn:aws:iam::123:role/x)\n'
            'redis_password=$(uuidgen)\n'
            'ADMIN_PASSWORD="$RUNTIME_ADMIN_PASSWORD"\n'
        ),
        "helm/templates/_helpers.tpl": (
            "_redis_password = quote(env('REDIS_PASSWORD', ''), safe='')\n"
        ),
        ".github/workflows/ci.yml": (
            "env:\n"
            "  POSTGRES_PASSWORD: localdevdb\n"
            "  APP_SECRET_KEY: not-a-secret\n"
            "  PROD_API_KEY: ghp_RealLeakedToken1234567890abcdef\n"
        ),
        "docker-compose.yml": (
            "environment:\n"
            "  EXAMPLES_PASSWORD: localdev\n"
        ),
    })
    engine, session, idx, manifest = _build_index_and_manifest(tmp_path, repo, sha)
    try:
        res = analyze_core_repository(str(repo), manifest)
        secret_hits = {(f.evidence.file_path, f.evidence.start_line, f.rule_id) for f in res.findings if f.category == "secret"}
        assert secret_hits == {
            ("infra/prod.tfvars", 1, "iac.security.hardcoded-db_password"),
            (".github/workflows/ci.yml", 4, "iac.security.hardcoded-prod_api_key"),
        }
    finally:
        idx.close()
        session.close()
        engine.dispose()


def test_open_snapshot_and_pin_do_not_collide_with_active_writer_lease(tmp_path: Path):
    import pytest
    from app.indexing.facts import search_postings
    from app.ingestion.git_inventory import InventoryBound

    repo = tmp_path / "conc_lease"
    sha = _init_repo(repo, {
        "svc.py": "def compute_total(amount):\n    return amount * 2\n",
    })
    db_path = tmp_path / "conc.db"
    engine = create_engine("sqlite:///" + db_path.as_posix())
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    s_writer = Session()
    s_reader = Session()
    s_contender = Session()
    writer = PersistentIndex(s_writer, tenant_id="t-conc", repository_url="https://github.com/conc/repo", repo_dir=str(repo), commit_sha=sha)
    reader = PersistentIndex(s_reader, tenant_id="t-conc", repository_url="https://github.com/conc/repo", repo_dir=str(repo), commit_sha=sha)
    contender = PersistentIndex(s_contender, tenant_id="t-conc", repository_url="https://github.com/conc/repo", repo_dir=str(repo), commit_sha=sha)
    try:
        writer.build_manifest(branch="HEAD")
        snap_id = writer.snapshot_id
        # Hold exclusive writer lease to simulate an active indexing job.
        writer._acquire_writer()
        # A competing writer must still be fenced.
        with pytest.raises(InventoryBound, match="index_writer_busy"):
            contender._acquire_writer()
        # Concurrent readers and pinners must succeed without writer-lease contention.
        reader.open_snapshot(snap_id)
        hits = search_postings(reader, "compute_total", limit=4, examined_limit=64)
        assert len(hits) >= 1
        reader.pin("concurrent-report", owner_kind="report")
        reader.pin("concurrent-report", owner_kind="report")  # Idempotent repeat
        assert reader.release_pin("concurrent-report", owner_kind="report") == 1
    finally:
        writer._release_writer()
        writer.close()
        reader.close()
        contender.close()
        s_writer.close()
        s_reader.close()
        s_contender.close()
        engine.dispose()
