"""Real passive acquisition and offline scanner entrypoints for staging.

Invoke only from an operator-controlled isolated worker. The public API never
calls this module. Development settings are required by the existing local
acquisition/scanner authorities; this does not authorize production use.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import hmac
from itertools import islice
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
from time import monotonic, sleep

from app.analysis.adapters.semgrep import SemgrepAdapter
from app.analysis.adapters.trivy import TrivyAdapter
from app.analysis.adapters.osv import OSVScannerAdapter
from app.core.config import get_settings
from app.execution.worker_contracts import worker_uuid
from app.execution.snapshot_handoff import identity, materialize_snapshot, publish_snapshot
from app.ingestion.clone import clone_repository, validate_github_url
from app.ingestion.snapshot import RepositorySnapshotService
from app.schemas.static_finding import ToolStatus

_SCAN_INPUT = Path("/scan-input")
_SCAN_MARKER_BYTES = 4096
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_SEMGREP_LAUNCHER = Path("/opt/repolens/semgrep/bin/semgrep")
_SEMGREP_ARM64_ENGINE_SHA256 = "5bd23efe47241bbd153e54dd2d4feed7bc2cdf757c208c854557f092ab4e3b27"
_SEMGREP_ARM64_ENGINE_BYTES = 275385648
_DATABASE_BYTES = 2 * 1024**3
_OSV_ECOSYSTEM = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._()+-]{0,63}\Z")


class _OfflineMixin:
    @property
    def is_enabled(self):
        return True

    def _process_environment(self):
        env = super()._process_environment()
        env.update(HOME="/scratch", XDG_CACHE_HOME="/scratch/cache")
        return env

    async def _execute_command(self, cmd, cwd, timeout_seconds=None):
        # Do not let a repository become the process's config-discovery cwd.
        return await super()._execute_command(cmd, str(Path(cwd).parent), timeout_seconds)


class OfflineSemgrep(_OfflineMixin, SemgrepAdapter):
    @property
    def tool_path(self):
        return str(_SEMGREP_LAUNCHER)

    @property
    def config_path(self):
        return "/opt/repolens/rules/semgrep.yml"

    def _build_command(self, repo_dir):
        rules = Path("/opt/repolens/rules/semgrep.yml")
        if not rules.is_file():
            raise RuntimeError("Offline rules unavailable")
        return [self.tool_path, "scan", "--json", "--config", str(rules),
                "--quiet", "--novcs", "--no-git-ignore", "--metrics=off", "--disable-version-check", repo_dir]


class OfflineTrivy(_OfflineMixin, TrivyAdapter):
    config_path = "/opt/repolens/rules/trivy.yaml"
    database_path = Path("/opt/repolens/scanner-data/trivy")

    @property
    def tool_path(self):
        return "/usr/local/bin/trivy"

    def _build_command(self, repo_dir):
        return [self.tool_path, "fs", "--config", self.config_path,
                "--cache-dir", str(self.database_path), "--cache-backend", "memory", "--scanners", "vuln",
                "--skip-db-update", "--skip-java-db-update", "--skip-check-update",
                "--offline-scan", "--format", "json", "--quiet", repo_dir]


class OfflineOSV(_OfflineMixin, OSVScannerAdapter):
    config_path = "/opt/repolens/rules/osv.toml"
    database_path = Path("/opt/repolens/scanner-data/osv")

    @property
    def tool_path(self):
        return "/usr/local/bin/osv-scanner"

    def _process_environment(self):
        env = super()._process_environment()
        env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] = str(self.database_path)
        env["OSV_SCALIBR_LOCAL_DB_CACHE_DIRECTORY"] = str(self.database_path)
        return env

    def _build_command(self, repo_dir):
        return [self.tool_path, "scan", "source", "--offline", "--no-resolve",
                "--no-call-analysis=go", "--no-ignore", "--recursive",
                "--config", self.config_path, "--format", "json", repo_dir]


def acquire(args):
    if os.environ.get("REPOLENS_STAGING_PUBLIC_GIT") != "1":
        raise RuntimeError("Staging acquisition requires the restricted proxy transport")
    url = validate_github_url(args.repository)
    # Exact revision rehydration uses the existing canonical snapshot path.
    if args.commit:
        service = RepositorySnapshotService()
        workspace = service.materialize_snapshot_from_metadata(url, args.commit, args.branch)
        commit = args.commit.lower()
    else:
        workspace, commit = clone_repository(url, args.branch)
    try:
        return publish_snapshot(workspace, identity(args.tenant, args.job, url, commit.lower()),
                                Path(args.output), include_git=True)
    finally:
        shutil.rmtree(workspace, ignore_errors=False)


def prepare_scan(args) -> None:
    """Validate and extract in the init container before the scanner starts."""
    binding = identity(args.tenant, args.job, validate_github_url(args.repository), args.commit)
    run_id = worker_uuid(args.run_id)
    root = _SCAN_INPUT / "repository"
    root.mkdir(mode=0o700)
    manifest = materialize_snapshot(Path(args.bundle), args.digest, binding, root)
    marker = {"identity": binding, "run_id": run_id, "snapshot_sha256": args.digest,
              "coverage": manifest["coverage"]}
    with (_SCAN_INPUT / "ready.json").open("x", encoding="utf-8") as stream:
        json.dump(marker, stream, sort_keys=True)


def _mounted_read_only(path: Path) -> bool:
    return os.name == "posix" and bool(os.statvfs(path).f_flag & os.ST_RDONLY)


def _hash_scanner_asset(path: Path, label: str, max_bytes: int) -> tuple[str, int]:
    if path.is_symlink() or not path.is_file() or not _mounted_read_only(path):
        raise RuntimeError(f"Scanner {label} requires a regular, read-only file")
    with path.open("rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        if not 0 < size <= max_bytes:
            raise RuntimeError(f"Scanner {label} size is outside its bounds")
        return hashlib.file_digest(stream, "sha256").hexdigest(), size


def _verify_scanner_digest(actual: str, digest: str, label: str) -> str:
    if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
        raise RuntimeError(f"Approved scanner {label} digest is required")
    if not hmac.compare_digest(actual, digest):
        raise RuntimeError(f"Scanner {label} digest does not match")
    return actual


def _verify_scanner_asset(path: Path, digest: str, label: str, max_bytes: int) -> str:
    actual, _ = _hash_scanner_asset(path, label, max_bytes)
    return _verify_scanner_digest(actual, digest, label)


def verify_scanner_binary(tool: str, path: Path, digest: str) -> str:
    if tool == "semgrep" and path == _SEMGREP_LAUNCHER:
        return _verify_scanner_digest(semgrep_executable_digest(path), digest, "binary")
    return _verify_scanner_asset(path, digest, "binary", 256 * 1024**2)


def semgrep_executable_digest(launcher: Path) -> str:
    root = launcher.parent.parent
    engine = root / "lib/python3.12/site-packages/semgrep/bin/semgrep-core"
    engine_digest, engine_size = _hash_scanner_asset(engine, "Semgrep engine", _SEMGREP_ARM64_ENGINE_BYTES)
    if engine_size != _SEMGREP_ARM64_ENGINE_BYTES:
        raise RuntimeError("Approved Semgrep engine size does not match")
    _verify_scanner_digest(engine_digest, _SEMGREP_ARM64_ENGINE_SHA256, "Semgrep engine")
    executable_digests = [
        _hash_scanner_asset(path, "Semgrep launcher", 64 * 1024)[0]
        for path in (launcher, launcher.with_name("pysemgrep"))
    ]
    return hashlib.sha256(bytes.fromhex("".join([*executable_digests, engine_digest]))).hexdigest()


def _immutable_directory(path: Path) -> None:
    if path.is_symlink() or not path.is_dir() or not _mounted_read_only(path):
        raise RuntimeError("Scanner database requires a read-only directory")


def scanner_database_digest(tool: str, root: Path) -> str:
    """Hash the exact immutable database files read by the approved offline profile."""
    _immutable_directory(root)
    if tool == "trivy":
        _immutable_directory(root / "db")
        files = [root / "db/trivy.db", root / "db/metadata.json"]
        java = root / "java-db"
        if java.exists() or java.is_symlink():
            _immutable_directory(java)
            files += [java / "trivy-java.db", java / "metadata.json"]
    elif tool == "osv":
        cache = root / "osv-scalibr"
        _immutable_directory(cache)
        ecosystems = list(islice(cache.iterdir(), 49))
        if not 1 <= len(ecosystems) <= 48 or any(not _OSV_ECOSYSTEM.fullmatch(path.name) for path in ecosystems):
            raise RuntimeError("Scanner database ecosystem set is invalid")
        for path in ecosystems:
            _immutable_directory(path)
        files = [path / "all.zip" for path in ecosystems]
    else:
        raise ValueError("Unknown scanner database profile")
    hashes = {}
    remaining = _DATABASE_BYTES
    for path in files:
        digest, size = _hash_scanner_asset(path, "database", remaining)
        hashes[path.relative_to(root).as_posix()] = digest
        remaining -= size
    return hashlib.sha256(json.dumps(hashes, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


async def scan(args):
    binding = identity(args.tenant, args.job, validate_github_url(args.repository), args.commit)
    run_id = worker_uuid(args.run_id)
    root = _SCAN_INPUT / "repository"
    if root.is_symlink() or not root.is_dir() or not _mounted_read_only(root):
        raise RuntimeError("Prepared scanner source requires a read-only mount")
    marker_path = _SCAN_INPUT / "ready.json"
    if marker_path.is_symlink() or not marker_path.is_file() or not _mounted_read_only(marker_path):
        raise RuntimeError("Prepared scanner binding is unavailable")
    with marker_path.open("rb") as stream:
        encoded = stream.read(_SCAN_MARKER_BYTES + 1)
    if len(encoded) > _SCAN_MARKER_BYTES:
        raise RuntimeError("Prepared scanner binding exceeds its size limit")
    marker = json.loads(encoded)
    if (not isinstance(marker, dict) or set(marker) != {"identity", "run_id", "snapshot_sha256", "coverage"}
            or marker.get("identity") != binding
            or marker.get("run_id") != run_id
            or marker.get("snapshot_sha256") != args.digest
            or marker.get("coverage") not in ("PARTIAL", "REGULAR_BLOBS_ONLY")):
        raise RuntimeError("Prepared scanner binding does not match")
    adapter = {"semgrep": OfflineSemgrep, "trivy": OfflineTrivy, "osv": OfflineOSV}[args.scanner]()
    scanner_artifacts = {
        "binary_sha256": verify_scanner_binary(args.scanner, Path(adapter.tool_path), args.binary_sha256),
        "config_sha256": _verify_scanner_asset(Path(adapter.config_path), args.config_sha256, "configuration", 8 * 1024**2),
    }
    if args.scanner in {"trivy", "osv"}:
        database = getattr(args, "database_sha256", None)
        if not isinstance(database, str) or not _SHA256.fullmatch(database):
            raise RuntimeError("Approved scanner database digest is required")
        actual = scanner_database_digest(args.scanner, adapter.database_path)
        scanner_artifacts["database_sha256"] = _verify_scanner_digest(actual, database, "database")
    result = await adapter.scan(str(root))
    return {**marker, "scanner_artifacts": scanner_artifacts,
            "production_certification": False, "result": result.model_dump(mode="json")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("acquire", "prepare-scan", "scan"):
        p = sub.add_parser(action)
        p.add_argument("--tenant", required=True)
        p.add_argument("--job", required=True)
        p.add_argument("--repository", required=True)
        p.add_argument("--commit", required=action != "acquire")
        if action != "prepare-scan":
            p.add_argument("--output", required=True)
        if action == "acquire":
            p.add_argument("--branch")
        else:
            p.add_argument("--run-id", required=True)
            p.add_argument("--digest", required=True)
        if action == "prepare-scan":
            p.add_argument("--bundle", required=True)
        if action == "scan":
            p.add_argument("--scanner", choices=("semgrep", "trivy", "osv"), required=True)
            p.add_argument("--binary-sha256", required=True)
            p.add_argument("--config-sha256", required=True)
            p.add_argument("--database-sha256")
    args = parser.parse_args()
    # Separate operator-only staging entrypoint; never alter existing gates.
    if get_settings().is_production:
        parser.error("Staging worker cannot run with production settings")
    try:
        if args.action == "acquire":
            # Only content-free artifact metadata is printed.
            print(json.dumps(acquire(args), sort_keys=True))
        elif args.action == "prepare-scan":
            prepare_scan(args)
        else:
            result = asyncio.run(scan(args))
            scanner_status = ToolStatus(result["result"]["status"])
            # Findings stay on a private operator-provisioned result volume.
            output = Path(args.output)
            temp = None
            try:
                with tempfile.NamedTemporaryFile(dir=output.parent, prefix=".result-",
                                                 mode="w", encoding="utf-8", delete=False) as f:
                    temp = Path(f.name)
                    json.dump(result, f, sort_keys=True)
                    f.flush()
                    os.fsync(f.fileno())
                if os.name == "posix":
                    os.chmod(temp, 0o400)
                os.link(temp, output)
            finally:
                if temp is not None:
                    temp.unlink(missing_ok=True)
            print(json.dumps({"worker_result_written": True,
                              "scanner_status": scanner_status.value,
                              "production_certification": False}))
            # A persisted diagnostic does not make the Kubernetes Job successful.
            return 0 if scanner_status == ToolStatus.COMPLETED else 1
    except Exception:
        print("Staging worker failed; result is not authoritative.")
        return 1
    return 0


def _await_host_grant() -> None:
    deadline = monotonic() + 75
    while monotonic() < deadline:
        try:
            attributes = Path("/scratch/.repolens-host-grant").lstat()
        except FileNotFoundError:
            sleep(0.2)
            continue
        if (stat.S_ISREG(attributes.st_mode) and attributes.st_uid == 0
                and not attributes.st_mode & 0o222 and attributes.st_size == 0):
            return
        raise RuntimeError("Worker host grant is invalid")
    raise RuntimeError("Worker host grant was not delivered")


if __name__ == "__main__":
    if sys.platform == "linux":
        import resource

        resource.setrlimit(resource.RLIMIT_NPROC, (32, 32))
    if os.environ.get("REPOLENS_WORKER_REQUIRE_HOST_GRANT") == "1":
        _await_host_grant()
    raise SystemExit(main())
