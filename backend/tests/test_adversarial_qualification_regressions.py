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


def test_h05_h06_cross_file_coroutine_resolves_beyond_128_modules_and_across_truncated_manifest(tmp_path: Path):
    """H05+H06: Bounded LRU on-demand loader resolves cross-file coroutines past 128 modules
    and across a truncated active manifest when PersistentIndex inventory is complete.
    """
    from app.analysis.python_correctness import CROSS_FILE_COROUTINE_DETECTOR
    from app.analysis.python_coroutine_flow import _CoroutineFlow
    from app.indexing.persistent import IndexLimits

    # Create 160 modules (well beyond legacy _MAX_CROSS_FILE_MODULES=128) with a multi-hop
    # caller at the very end ('z_caller.py') calling through 'z_bridge.py' into 'z_sink.py'.
    files = {f"mod_{i:03d}.py": f"def helper_{i}(x):\n    return x + {i}\n" for i in range(160)}
    files["z_sink.py"] = "async def send_audit(event):\n    return event\n"
    files["z_bridge.py"] = (
        "from z_sink import send_audit as _dispatch\n"
        "def forward_audit(payload):\n"
        "    return _dispatch(payload)\n"
    )
    files["z_caller.py"] = (
        "import z_bridge as bridge\n"
        "def trigger():\n"
        "    bridge.forward_audit('evt')\n"
    )
    # Also place a gateway-auth config outside the truncated 40-file active manifest
    files["z_gateway_ingress.yaml"] = "annotations:\n  nginx.ingress.kubernetes.io/auth-url: https://auth.example/verify\n"

    repo = tmp_path / "large_cross_file"
    sha = _init_repo(repo, files)

    # 1. Untruncated manifest (>160 Python modules, exceeds legacy 128 cap)
    db_path1 = tmp_path / "full.db"
    eng1 = create_engine("sqlite:///" + db_path1.as_posix())
    Base.metadata.create_all(eng1)
    s1 = sessionmaker(bind=eng1)()
    idx1 = PersistentIndex(s1, tenant_id="t-h06", repository_url="https://github.com/h06/repo", repo_dir=str(repo), commit_sha=sha)
    try:
        manifest1 = idx1.build_manifest(branch="HEAD")
        assert idx1.stats["manifest_truncated"] is False
        res1 = analyze_core_repository(str(repo), manifest1, persistent_index=idx1)
        cross1 = [f for f in res1.findings if f.detector_id == CROSS_FILE_COROUTINE_DETECTOR]
        assert len(cross1) == 1
        assert cross1[0].evidence.file_path == "z_caller.py"
        ev_paths = {a["file_path"] for a in cross1[0].raw_details["supporting_evidence"]}
        assert ev_paths == {"z_caller.py", "z_bridge.py", "z_sink.py"}
    finally:
        idx1.close()
        s1.close()
        eng1.dispose()

    # 2. Truncated active manifest (manifest_files=30) with complete PersistentIndex:
    # 'a_caller.py' IS in the active manifest, while 'z_bridge.py' and 'z_sink.py' are OUTSIDE it!
    files["a_caller.py"] = (
        "from z_bridge import forward_audit\n"
        "def run_early():\n"
        "    forward_audit('cross-boundary')\n"
    )
    repo2 = tmp_path / "trunc_cross_file"
    sha2 = _init_repo(repo2, files)
    db_path2 = tmp_path / "trunc.db"
    eng2 = create_engine("sqlite:///" + db_path2.as_posix())
    Base.metadata.create_all(eng2)
    s2 = sessionmaker(bind=eng2)()
    idx2 = PersistentIndex(
        s2, tenant_id="t-h05", repository_url="https://github.com/h05/repo",
        repo_dir=str(repo2), commit_sha=sha2,
        limits=IndexLimits(manifest_files=30),
    )
    try:
        manifest2 = idx2.build_manifest(branch="HEAD")
        assert idx2.stats["inventory_complete"] is True
        assert idx2.stats["manifest_truncated"] is True
        active_paths = {f.path for f in manifest2.files}
        assert "a_caller.py" in active_paths
        assert "z_bridge.py" not in active_paths
        assert "z_sink.py" not in active_paths

        res2 = analyze_core_repository(str(repo2), manifest2, persistent_index=idx2)
        cross2 = [f for f in res2.findings if f.detector_id == CROSS_FILE_COROUTINE_DETECTOR]
        assert len(cross2) == 1
        assert cross2[0].evidence.file_path == "a_caller.py"
        ev_paths2 = {a["file_path"] for a in cross2[0].raw_details["supporting_evidence"]}
        assert ev_paths2 == {"a_caller.py", "z_bridge.py", "z_sink.py"}
    finally:
        idx2.close()
        s2.close()
        eng2.dispose()

    # 3. Verify LRU cache strictly bounds retained ASTs regardless of total module count
    import ast as _ast
    flow = _CoroutineFlow({}, {f"m{i}.py" for i in range(80)}, module_loader=lambda _p: _ast.parse("x = 1\n"), max_loaded_modules=20)
    for i in range(80):
        assert flow.get_module(f"m{i}.py") is not None
    assert len(flow._cache) == 20


def test_h07_omitted_analysis_deterministic_work_units_resume_and_partial_flag(tmp_path: Path):
    """H07: Repeated analysis under equivalent deterministic work_unit_limit yields identical
    findings, resumes cleanly from resume_cursor with zero loss/duplication, and flags
    wall-clock interruption explicitly as partial & non-deterministic.
    """
    from app.analysis.indexed_correctness import analyze_omitted_python
    from app.indexing.persistent import IndexLimits

    files = {"a_keep.py": "def ok():\n    return 1\n"}
    for i in range(12):
        files[f"pkg/mod_{i:02d}.py"] = (
            "def bad(x):\n"
            "    try:\n"
            "        return int(x)\n"
            "    except Exception:\n"
            "        pass\n"
        )
    repo = tmp_path / "omitted_det"
    sha = _init_repo(repo, files)
    db_path = tmp_path / "omitted.db"
    eng = create_engine("sqlite:///" + db_path.as_posix())
    Base.metadata.create_all(eng)
    Session = sessionmaker(bind=eng)
    s = Session()
    idx = PersistentIndex(
        s, tenant_id="t-h07", repository_url="https://github.com/h07/repo",
        repo_dir=str(repo), commit_sha=sha, limits=IndexLimits(manifest_files=1),
    )
    try:
        manifest = idx.build_manifest(branch="HEAD")
        assert idx.stats["manifest_truncated"] is True

        # Two runs under the same deterministic work_unit_limit=5 produce identical findings & cursor
        run_a = analyze_omitted_python(idx, manifest, work_unit_limit=5, deadline_seconds=60.0)
        cov_a = dict(idx.stats["omitted_python_correctness"])
        run_b = analyze_omitted_python(idx, manifest, work_unit_limit=5, deadline_seconds=60.0)
        cov_b = dict(idx.stats["omitted_python_correctness"])
        assert cov_a["stop_reason"] == "work_unit_limit"
        assert cov_a["partial"] is True
        assert cov_a["complete"] is False
        assert cov_a["deterministic_boundary"] is True
        assert cov_a["resume_cursor"] == cov_b["resume_cursor"]
        assert [(f.evidence.file_path, f.rule_id) for f in run_a] == [(f.evidence.file_path, f.rule_id) for f in run_b]

        # Resume in chunks until complete -> zero lost, zero duplicated findings!
        collected = list(run_a)
        cursor = cov_a["resume_cursor"]
        while not idx.stats["omitted_python_correctness"]["complete"]:
            batch = analyze_omitted_python(idx, manifest, work_unit_limit=5, resume_after_path=cursor, deadline_seconds=60.0)
            collected.extend(batch)
            cursor = idx.stats["omitted_python_correctness"]["resume_cursor"]
        full_paths = [f.evidence.file_path for f in collected]
        assert len(full_paths) == 12
        assert len(set(full_paths)) == 12
        assert idx.stats["omitted_python_correctness"]["complete"] is True
        assert idx.stats["omitted_python_correctness"]["partial"] is False

        # Wall-clock safety stop must explicitly mark deterministic_boundary=False & partial=True
        analyze_omitted_python(idx, manifest, deadline_seconds=0.0)
        cov_timeout = dict(idx.stats["omitted_python_correctness"])
        assert cov_timeout["stop_reason"] == "time_limit"
        assert cov_timeout["complete"] is False
        assert cov_timeout["partial"] is True
        assert cov_timeout["deterministic_boundary"] is False
    finally:
        idx.close()
        s.close()
        eng.dispose()


def test_h08_classification_excludes_generated_snapshots_and_archives_in_tests():
    """H08: General-purpose classification excludes .ambr/.snap snapshots and binary archives
    even when located under tests/, while preserving real test source & config files.
    """
    from app.ingestion.classification import FileClass, classify_file

    ambr = classify_file("tests/components/demo/snapshots/test_init.ambr", language=None)
    assert not ambr.eligible and ambr.classification == FileClass.GENERATED and ambr.reason == "generated_snapshot"

    snap = classify_file("frontend/__tests__/App.test.tsx.snap", language=None)
    assert not snap.eligible and snap.classification == FileClass.GENERATED

    tar = classify_file("tests/fixtures/backup.tar", language=None)
    assert not tar.eligible and tar.classification == FileClass.BINARY

    py_test = classify_file("tests/components/demo/test_init.py", language="python")
    assert py_test.eligible and py_test.classification == FileClass.TEST


def test_h09_search_postings_uses_primary_key_lookup_and_preserves_tenant_isolation(tmp_path: Path):
    """H09: Verify SQLite uses PK lookup on index_postings and index_facts (not full repo index scan)
    and preserves strict tenant isolation across concurrent tenants in the same DB.
    """
    import sqlite3
    from app.indexing.facts import search_postings

    repo = tmp_path / "pk_repo"
    sha = _init_repo(repo, {
        "svc/billing.py": "def reconcile_invoice(invoice_id):\n    return invoice_id * 2\n",
        "svc/other.py": "def helper_noop():\n    return 0\n",
    })
    db_path = tmp_path / "pk.db"
    eng = create_engine("sqlite:///" + db_path.as_posix())
    Base.metadata.create_all(eng)
    s = sessionmaker(bind=eng)()
    idx_a = PersistentIndex(s, tenant_id="tenant-a", repository_url="https://github.com/a/repo", repo_dir=str(repo), commit_sha=sha)
    idx_b = PersistentIndex(s, tenant_id="tenant-b", repository_url="https://github.com/b/repo", repo_dir=str(repo), commit_sha=sha)
    try:
        idx_a.build_manifest(branch="HEAD")
        idx_b.build_manifest(branch="HEAD")
        idx_a.open_snapshot(idx_a.snapshot_id)
        hits_a = search_postings(idx_a, "reconcile_invoice", limit=8, examined_limit=64)
        assert hits_a and all(idx_a.snapshot_id in cid for cid, _ in hits_a)
        assert not any(idx_b.snapshot_id in cid for cid, _ in hits_a)

        # Verify SQLite EXPLAIN QUERY PLAN uses primary key autoindex, never ix_index_posting_seek / ix_index_fact_lookup
        conn = sqlite3.connect(str(db_path))
        try:
            plan_post = " ".join(
                row[3] for row in conn.execute(
                    "EXPLAIN QUERY PLAN SELECT projection_id, token, chunk_key, frequency, tenant_id, repository_id "
                    "FROM index_postings WHERE (projection_id, token, chunk_key) IN (VALUES ('p','t','c'))"
                ).fetchall()
            )
            plan_fact = " ".join(
                row[3] for row in conn.execute(
                    "EXPLAIN QUERY PLAN SELECT projection_id, fact_id, lookup, tenant_id, repository_id, kind "
                    "FROM index_facts WHERE (projection_id, fact_id) IN (VALUES ('p','f'))"
                ).fetchall()
            )
            assert "sqlite_autoindex_index_postings_1" in plan_post
            assert "ix_index_posting_seek" not in plan_post
            assert "sqlite_autoindex_index_facts_1" in plan_fact
            assert "ix_index_fact_lookup" not in plan_fact
        finally:
            conn.close()
    finally:
        idx_a.close()
        idx_b.close()
        s.close()
        eng.dispose()


def test_h02_production_snapshot_rehydration_fails_closed_without_canonical_artifact_or_broker(tmp_path: Path, monkeypatch):
    """H02: Production RepositorySnapshotService.materialize_snapshot must never execute local Git fetch."""
    from types import SimpleNamespace
    import pytest
    from app.ingestion.acquisition_boundary import AcquisitionEnforcementUnavailable
    from app.ingestion.snapshot import RepositorySnapshotService
    from app.models.scan import ScanModel
    from app.models.user import UserModel

    db_path = tmp_path / "snap_prod.db"
    eng = create_engine("sqlite:///" + db_path.as_posix())
    Base.metadata.create_all(eng)
    s = sessionmaker(bind=eng)()
    try:
        user = UserModel(id="00000000-0000-4000-8000-000000000001", email="ops@repolens.invalid", password_hash="x")
        scan = ScanModel(
            id="00000000-0000-4000-8000-000000000002",
            owner_user_id=user.id,
            repository_url="https://github.com/example/repo",
            commit_hash="a" * 40,
            branch="main",
            status="COMPLETED",
            model_metadata={},
        )
        s.add_all([user, scan])
        s.commit()

        prod_settings = SimpleNamespace(
            is_production=True,
            WORKER_EXECUTION_EXCHANGE="",
            GITHUB_APP_ENABLED=False,
        )
        svc = RepositorySnapshotService(settings=prod_settings)
        with pytest.raises(AcquisitionEnforcementUnavailable):
            svc.materialize_snapshot(scan.id, db=s)
    finally:
        s.close()
        eng.dispose()


def test_h02_production_snapshot_rehydrates_offline_from_verified_canonical_artifact(tmp_path: Path, monkeypatch):
    """H02: When a verified canonical snapshot archive exists in ArtifactRegistry, production
    materialize_snapshot rehydrates completely offline without invoking local git fetch.
    """
    from datetime import datetime, timezone
    from types import SimpleNamespace
    from uuid import uuid4
    import app.artifacts.service as artifact_service
    from app.artifacts.scan_provenance import publish_repository_revision, publish_worker_snapshot
    from app.artifacts.store import LocalArtifactStore
    from app.execution.snapshot_handoff import identity, publish_snapshot
    from app.ingestion.snapshot import RepositorySnapshotService
    from app.models.execution import WorkAttemptModel, WorkItemModel
    from app.models.scan import ScanModel
    from app.models.user import UserModel

    repo = tmp_path / "src_repo"
    sha = _init_repo(repo, {"pkg/app.py": "def run():\n    return 42\n"})
    store = LocalArtifactStore(tmp_path / "canonical_store")
    monkeypatch.setattr(artifact_service, "get_artifact_store", lambda settings=None: store)

    db_path = tmp_path / "snap_offline.db"
    eng = create_engine("sqlite:///" + db_path.as_posix())
    Base.metadata.create_all(eng)
    s = sessionmaker(bind=eng)()
    workspace = None
    try:
        user_id = str(uuid4())
        scan_id = str(uuid4())
        work_id = str(uuid4())
        attempt_id = str(uuid4())
        repo_url = "https://github.com/example/offline-rehydrate.git"
        s.add(UserModel(id=user_id, email="rehydrate@repolens.invalid", password_hash="x"))
        scan = ScanModel(
            id=scan_id,
            owner_user_id=user_id,
            repository_url=repo_url,
            commit_hash=sha,
            branch="main",
            status="COMPLETED",
            model_metadata={},
        )
        s.add(scan)
        s.add(WorkItemModel(
            id=work_id, tenant_id=user_id, request_id="req-h02", requested_by=user_id,
            policy_snapshot_id="policy-h02", work_kind="SCAN", resource_type="SCAN", resource_id=scan_id,
            idempotency_key=scan_id, request_digest="b" * 64, resource_profile="SMALL_REPO_SCAN",
            deadline_at=datetime(2030, 1, 1, tzinfo=timezone.utc),
        ))
        s.add(WorkAttemptModel(
            id=attempt_id, work_item_id=work_id, attempt_number=1,
            worker_id="worker-h02", policy_snapshot_id="policy-h02",
        ))
        s.commit()

        archive_path = tmp_path / "handoff.zip"
        binding = identity(tenant=user_id, job=attempt_id, repository=repo_url, commit=sha)
        publish_snapshot(str(repo), binding, archive_path, include_git=True)

        rev_id = publish_repository_revision(s, scan=scan, commit_sha=sha, resolved_branch="main")
        snap_art_id = publish_worker_snapshot(
            s, scan=scan, path=archive_path, commit_sha=sha, revision_artifact_id=rev_id, coverage="REGULAR_BLOBS_ONLY",
        )
        scan.model_metadata = {"source_snapshot_artifact_id": snap_art_id}
        s.commit()

        prod_settings = SimpleNamespace(
            is_production=True,
            WORKER_EXECUTION_EXCHANGE="",
            GITHUB_APP_ENABLED=False,
        )
        svc = RepositorySnapshotService(settings=prod_settings)
        workspace = svc.materialize_snapshot(scan.id, db=s)
        assert (Path(workspace) / "pkg" / "app.py").read_text(encoding="utf-8") == "def run():\n    return 42\n"
    finally:
        if workspace:
            RepositorySnapshotService(settings=SimpleNamespace(is_production=False)).release_snapshot(workspace)
        s.close()
        eng.dispose()
