import hashlib
import json
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest

from app.ingestion import clone
from app.execution import staging_workers
from app.execution.worker_admission import WorkerRequest
from app.schemas.static_finding import ScannerResult, ToolStatus


def test_staging_git_proxy_does_not_inherit_ambient_proxies(monkeypatch):
    monkeypatch.setattr(clone, "get_settings", lambda: SimpleNamespace(is_production=False))
    monkeypatch.setenv("REPOLENS_STAGING_PUBLIC_GIT", "1")
    monkeypatch.setenv("REPOLENS_STAGING_GIT_PROXY", "10.96.0.20")
    monkeypatch.setenv("ALL_PROXY", "http://unexpected.invalid:3128")
    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setenv("SSL_CERT_FILE", "/unapproved/roots")
    env = clone.safe_git_environment()
    assert env["HTTPS_PROXY"] == "http://10.96.0.20:3128"
    assert env["GIT_ALLOW_PROTOCOL"] == "https"
    assert env["GIT_CONFIG_KEY_0"] == "http.followRedirects"
    assert env["GIT_CONFIG_VALUE_0"] == "false"
    assert env["GIT_CONFIG_KEY_1"] == "http.sslVerify"
    assert env["GIT_CONFIG_VALUE_1"] == "true"
    assert "ALL_PROXY" not in env and "NO_PROXY" not in env
    assert "SSL_CERT_FILE" not in env


def test_production_never_accepts_staging_proxy(monkeypatch):
    monkeypatch.setattr(clone, "get_settings", lambda: SimpleNamespace(is_production=True))
    monkeypatch.setenv("REPOLENS_STAGING_PUBLIC_GIT", "1")
    monkeypatch.setenv("REPOLENS_STAGING_GIT_PROXY", "10.96.0.20")
    monkeypatch.setenv("HTTPS_PROXY", "http://unexpected.invalid:3128")
    assert "HTTPS_PROXY" not in clone.safe_git_environment()


def test_staging_missing_proxy_fails_closed(monkeypatch):
    monkeypatch.setattr(clone, "get_settings", lambda: SimpleNamespace(is_production=False))
    monkeypatch.setenv("REPOLENS_STAGING_PUBLIC_GIT", "1")
    monkeypatch.delenv("REPOLENS_STAGING_GIT_PROXY", raising=False)
    with pytest.raises(clone.IngestionError):
        clone.safe_git_environment()


@pytest.mark.parametrize("case", [
    "valid", "digest", "run", "tenant", "snapshot", "assets", "coverage", "tool", "failed", "duplicate",
])
def test_scanner_result_handoff_requires_exact_binding_and_completed_result(case):
    from app.execution.worker_results import verify_scanner_result

    binding = {"tenant": str(uuid4()), "job": str(uuid4()),
               "repository": "https://github.com/example/repo.git", "commit": "a" * 40}
    request = WorkerRequest(profile="scanner", run_id=str(uuid4()), scanner="osv", digest="b" * 64, **binding)
    assets = {"binary_sha256": "c" * 64, "config_sha256": "d" * 64, "database_sha256": "e" * 64}
    document = {"identity": dict(binding), "run_id": request.run_id, "snapshot_sha256": request.digest,
                "coverage": "PARTIAL", "scanner_artifacts": dict(assets), "production_certification": False,
                "result": ScannerResult(tool="osv-scanner", status=ToolStatus.COMPLETED).model_dump(mode="json")}
    if case == "run":
        document["run_id"] = str(uuid4())
    elif case == "tenant":
        document["identity"]["tenant"] = str(uuid4())
    elif case == "snapshot":
        document["snapshot_sha256"] = "f" * 64
    elif case == "assets":
        document["scanner_artifacts"]["database_sha256"] = "f" * 64
    elif case == "coverage":
        document["coverage"] = "REGULAR_BLOBS_ONLY"
    elif case == "tool":
        document["result"]["tool"] = "trivy"
    elif case == "failed":
        document["result"]["status"] = "FAILED"
    raw = json.dumps(document).encode()
    if case == "duplicate":
        raw = b'{"run_id":"other",' + raw[1:]
    digest = "0" * 64 if case == "digest" else hashlib.sha256(raw).hexdigest()
    kwargs = {"request": request, "result_sha256": digest, "scanner_artifacts": assets, "source_coverage": "PARTIAL"}
    if case == "valid":
        assert verify_scanner_result(raw, **kwargs).tool == "osv-scanner"
    else:
        with pytest.raises(ValueError, match="Scanner result"):
            verify_scanner_result(raw, **kwargs)


@pytest.mark.asyncio
async def test_scanner_refuses_to_start_with_writable_or_mismatched_prepared_input(tmp_path, monkeypatch):
    args = SimpleNamespace(tenant=str(uuid4()), job=str(uuid4()), run_id=str(uuid4()),
                           repository="https://github.com/example/repo.git",
                           commit="a" * 40, digest="b" * 64,
                           scanner="semgrep", bundle=tmp_path / "source.zip")
    executable = tmp_path / "scanner"
    rules = tmp_path / "rules"
    executable.write_bytes(b"offline executable")
    rules.write_bytes(b"offline rules")
    args.binary_sha256 = hashlib.sha256(executable.read_bytes()).hexdigest()
    args.config_sha256 = hashlib.sha256(rules.read_bytes()).hexdigest()
    monkeypatch.setattr(staging_workers.OfflineSemgrep, "tool_path", str(executable))
    monkeypatch.setattr(staging_workers.OfflineSemgrep, "config_path", str(rules))
    monkeypatch.setattr(staging_workers, "_SCAN_INPUT", tmp_path)
    materialize = Mock(return_value={"coverage": "PARTIAL"})
    monkeypatch.setattr(staging_workers, "materialize_snapshot", materialize)
    run = AsyncMock()
    monkeypatch.setattr(staging_workers.OfflineSemgrep, "scan", run)
    staging_workers.prepare_scan(args)
    materialize.assert_called_once()

    readonly = Mock(return_value=False)
    monkeypatch.setattr(staging_workers, "_mounted_read_only", readonly)
    with pytest.raises(RuntimeError, match="read-only"):
        await staging_workers.scan(args)
    readonly.return_value = True
    with pytest.raises(RuntimeError, match="binding"):
        await staging_workers.scan(SimpleNamespace(**{**vars(args), "digest": "c" * 64}))
    with pytest.raises(RuntimeError, match="binding"):
        await staging_workers.scan(SimpleNamespace(**{**vars(args), "run_id": str(uuid4())}))
    rules.write_bytes(b"unexpected rules")
    with pytest.raises(RuntimeError, match="configuration digest"):
        await staging_workers.scan(args)
    rules.write_bytes(b"offline rules")
    readonly.side_effect = lambda path: path != executable
    with pytest.raises(RuntimeError, match="binary.*read-only"):
        await staging_workers.scan(args)
    readonly.side_effect = None
    with pytest.raises(RuntimeError, match="binary digest"):
        await staging_workers.scan(SimpleNamespace(**{**vars(args), "binary_sha256": "c" * 64}))
    run.assert_not_awaited()
    run.return_value.model_dump = Mock(return_value={"findings": []})
    result = await staging_workers.scan(args)
    assert result["coverage"] == "PARTIAL"
    assert result["snapshot_sha256"] == args.digest
    assert result["run_id"] == args.run_id
    assert result["production_certification"] is False
    assert result["scanner_artifacts"] == {"binary_sha256": args.binary_sha256, "config_sha256": args.config_sha256}
    run.assert_awaited_once_with(str(tmp_path / "repository"))


@pytest.mark.asyncio
@pytest.mark.parametrize("tool, databases", [
    ("trivy", {"db/metadata.json": b"verified metadata", "db/trivy.db": b"test vulnerability index"}),
    ("osv", {"osv-scalibr/PyPI/all.zip": b"test offline index", "osv-scalibr/npm/all.zip": b"test index"}),
])
async def test_offline_scanner_starts_only_with_approved_database_bytes(tmp_path, monkeypatch, tool, databases):
    database = tmp_path / "database"
    for relative, data in databases.items():
        path = database / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    expected = hashlib.sha256(json.dumps({path: hashlib.sha256(data).hexdigest() for path, data in databases.items()},
                                         sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    executable = tmp_path / "scanner"
    rules = tmp_path / "rules"
    executable.write_bytes(b"fixed binary")
    rules.write_bytes(b"fixed rules")
    adapter = {"trivy": staging_workers.OfflineTrivy, "osv": staging_workers.OfflineOSV}[tool]
    monkeypatch.setattr(adapter, "tool_path", str(executable))
    monkeypatch.setattr(adapter, "config_path", str(rules))
    monkeypatch.setattr(adapter, "database_path", database, raising=False)
    monkeypatch.setattr(staging_workers, "_SCAN_INPUT", tmp_path)
    monkeypatch.setattr(staging_workers, "materialize_snapshot", Mock(return_value={"coverage": "PARTIAL"}))
    monkeypatch.setattr(staging_workers, "_mounted_read_only", lambda path: True)
    result = Mock()
    result.model_dump.return_value = {"findings": []}
    run = AsyncMock(return_value=result)
    monkeypatch.setattr(adapter, "scan", run)
    args = SimpleNamespace(tenant=str(uuid4()), job=str(uuid4()), run_id=str(uuid4()),
                           repository="https://github.com/example/repo.git",
                           commit="a" * 40, digest="b" * 64, scanner=tool, bundle=tmp_path / "source.zip",
                           binary_sha256=hashlib.sha256(executable.read_bytes()).hexdigest(),
                           config_sha256=hashlib.sha256(rules.read_bytes()).hexdigest(), database_sha256=None)
    staging_workers.prepare_scan(args)
    with pytest.raises(RuntimeError, match="database.*digest"):
        await staging_workers.scan(args)
    args.database_sha256 = expected
    test_file = database / next(iter(databases))
    test_file.write_bytes(b"changed data")
    with pytest.raises(RuntimeError, match="database.*digest"):
        await staging_workers.scan(args)
    test_file.write_bytes(next(iter(databases.values())))
    monkeypatch.setattr(staging_workers, "_mounted_read_only", lambda path: path != test_file)
    with pytest.raises(RuntimeError, match="database.*read-only"):
        await staging_workers.scan(args)
    run.assert_not_awaited()
    monkeypatch.setattr(staging_workers, "_mounted_read_only", lambda path: True)
    admitted = await staging_workers.scan(args)
    assert admitted["scanner_artifacts"]["database_sha256"] == expected
    run.assert_awaited_once()


@pytest.mark.parametrize("status", list(ToolStatus))
def test_scan_job_fails_when_adapter_did_not_complete(tmp_path, monkeypatch, capsys, status):
    output = tmp_path / "result.json"
    monkeypatch.setattr(staging_workers, "get_settings", lambda: SimpleNamespace(is_production=False))
    monkeypatch.setattr(staging_workers, "scan", AsyncMock(return_value={
        "result": ScannerResult(tool="semgrep", status=status).model_dump(mode="json"),
        "production_certification": False,
    }))
    monkeypatch.setattr(sys, "argv", [
        "staging_workers", "scan", "--tenant", str(uuid4()), "--job", str(uuid4()), "--run-id", str(uuid4()),
        "--repository", "https://github.com/example/repo.git", "--commit", "a" * 40,
        "--digest", "b" * 64, "--binary-sha256", "c" * 64, "--config-sha256", "d" * 64,
        "--scanner", "semgrep", "--output", str(output),
    ])
    exit_code = staging_workers.main()
    assert exit_code == (0 if status == ToolStatus.COMPLETED else 1)
    assert json.loads(output.read_text())["result"]["status"] == status.value
    assert json.loads(capsys.readouterr().out)["scanner_status"] == status.value


def test_worker_artifact_copy_is_bounded_and_digest_checked(tmp_path):
    import hashlib
    import os
    from app.execution.isolated_scan import _copy_worker_artifact
    from app.execution.worker_contracts import IsolationBrokerError

    if os.name != "posix":
        pytest.skip("production exchange requires POSIX no-follow file descriptors")
    source = tmp_path / "source"
    source.write_bytes(b"1234")
    target = tmp_path / "target"
    assert _copy_worker_artifact(source, target, 4, lambda: None) == hashlib.sha256(b"1234").hexdigest()
    assert target.read_bytes() == b"1234"
    with pytest.raises(IsolationBrokerError, match="size"):
        _copy_worker_artifact(source, tmp_path / "rejected", 3, lambda: None)
    assert not (tmp_path / "rejected").exists()
