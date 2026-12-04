"""Comprehensive tests for deterministic static analysis scanner adapters (Phase 3.5F).

Each scanner (Semgrep, Trivy, OSV) is tested for:
  - no findings (accepted exit code, empty results)
  - findings present (accepted exit code, parseable output)
  - unavailable executable
  - timeout (subprocess.TimeoutExpired)
  - invalid JSON output
  - actual tool failure exit code (rejected exit code)

Also tests:
  - RepositoryIntelligenceService handling of one scanner failure
  - bounded stderr capture
"""

import json
import io
import os
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch, PropertyMock
import pytest

from app.analysis.adapters import OSVScannerAdapter, SemgrepAdapter, TrivyAdapter
from app.analysis.base import ScannerOutputError, _bound_stderr
from app.analysis.schemas import ScannerResult, ToolStatus
from app.analysis.service import RepositoryIntelligenceService
from app.analysis.base import BaseScannerAdapter
from app.schemas.enums import Severity


@pytest.mark.asyncio
async def test_scanner_subprocess_receives_minimal_environment(monkeypatch):
    """External scanner processes must not inherit application credentials."""
    monkeypatch.setenv("PATH", os.environ.get("PATH", ""))
    monkeypatch.setenv("TEMP", "C:/temp")
    for key in (
        "GITHUB_TOKEN",
        "GITHUB_APP_PRIVATE_KEY_PEM",
        "GROQ_API_KEY",
        "DATABASE_URL",
        "REDIS_URL",
        "OTEL_EXPORTER_OTLP_HEADERS",
        "HTTPS_PROXY",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_KEY_0",
        "GIT_CONFIG_VALUE_0",
    ):
        monkeypatch.setenv(key, "must-not-reach-scanner")

    captured = {}

    class FakeProcess:
        def __init__(self, **kwargs):
            captured.update(kwargs)
            self.stdout = io.BytesIO(b"{}")
            self.stderr = io.BytesIO(b"")
            self.returncode = 0
            self.finished = False

        def wait(self, timeout=None):
            self.finished = True
            return self.returncode

        def poll(self):
            return self.returncode if self.finished else None

        def kill(self):
            self.finished = True

    def fake_popen(*args, **kwargs):
        captured.update(kwargs)
        return FakeProcess(**kwargs)

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    def fake_process_tree_start(tree, command, **kwargs):
        tree.process = subprocess.Popen(command, **kwargs)
        return tree.process

    monkeypatch.setattr(
        "app.ingestion.clone._GitProcessTreeGuard.start",
        fake_process_tree_start,
    )

    def fake_process_tree_close(tree):
        # This fixture has no OS process or process group; cleanup semantics are
        # covered by the real-process-tree tests in test_scanner_process_isolation.
        tree.process = None

    monkeypatch.setattr(
        "app.ingestion.clone._GitProcessTreeGuard.close",
        fake_process_tree_close,
    )
    adapter = SemgrepAdapter()
    result = await adapter._execute_command(["semgrep"], cwd=".", timeout_seconds=1)

    assert result == (0, "{}", "")
    child_env = captured["env"]
    assert child_env["PATH"] == os.environ["PATH"]
    assert child_env["TEMP"] == "C:/temp"
    assert child_env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert child_env["GIT_LFS_SKIP_SMUDGE"] == "1"
    assert not set(child_env) & {
        "GITHUB_TOKEN",
        "GITHUB_APP_PRIVATE_KEY_PEM",
        "GROQ_API_KEY",
        "DATABASE_URL",
        "REDIS_URL",
        "OTEL_EXPORTER_OTLP_HEADERS",
        "HTTPS_PROXY",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_KEY_0",
        "GIT_CONFIG_VALUE_0",
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("stream_name", "limit_name", "sys_stream"),
    [
        ("stdout", "MAX_SCANNER_STDOUT_BYTES", "stdout"),
        ("stderr", "MAX_SCANNER_STDERR_BYTES", "stderr"),
    ],
)
async def test_scanner_subprocess_output_is_byte_bounded(monkeypatch, stream_name, limit_name, sys_stream):
    import app.analysis.base as scanner_base

    monkeypatch.setattr(scanner_base, limit_name, 1024)
    output_code = "import sys; sys.%s.write('x' * 10000)" % sys_stream
    adapter = SemgrepAdapter()

    with pytest.raises(ScannerOutputError, match="output exceeded the configured byte limit"):
        await adapter._execute_command([sys.executable, "-c", output_code], cwd=".", timeout_seconds=5)


# ---------------------------------------------------------------------------
#  Fixture data
# ---------------------------------------------------------------------------

SEMGREP_NO_FINDINGS = json.dumps({"results": [], "errors": []})

SEMGREP_WITH_FINDINGS = json.dumps({
    "results": [
        {
            "check_id": "python.jwt.security.unverified-jwt-decode.unverified-jwt-decode",
            "path": "src/auth/jwt.py",
            "start": {"line": 42, "col": 5},
            "end": {"line": 42, "col": 40},
            "extra": {
                "message": "jwt.decode without verify=False allows forged signatures.",
                "severity": "ERROR",
                "lines": "jwt.decode(token, verify=False)",
                "metadata": {
                    "category": "security",
                    "confidence": "HIGH",
                    "fix": "jwt.decode(token, key=SECRET, algorithms=['HS256'])",
                },
            },
        }
    ]
})

TRIVY_NO_FINDINGS = json.dumps({"Results": []})

TRIVY_WITH_FINDINGS = json.dumps({
    "Results": [
        {
            "Target": "package-lock.json",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2023-45857",
                    "PkgName": "axios",
                    "InstalledVersion": "0.21.1",
                    "FixedVersion": "1.6.0",
                    "Severity": "CRITICAL",
                    "Title": "Axios Cross-Site Request Forgery Vulnerability",
                    "Description": "Axios before 1.6.0 allows CSRF token bypass.",
                    "PrimaryURL": "https://nvd.nist.gov/vuln/detail/CVE-2023-45857",
                }
            ],
        }
    ]
})

OSV_NO_FINDINGS = json.dumps({"results": []})

OSV_WITH_FINDINGS = json.dumps({
    "results": [
        {
            "source": {"path": "requirements.txt"},
            "packages": [
                {
                    "package": {"name": "urllib3", "version": "1.26.4", "ecosystem": "PyPI"},
                    "vulnerabilities": [
                        {
                            "id": "GHSA-q2x7-8rv6-6q7h",
                            "summary": "urllib3 Proxy-Authorization Header Injection",
                            "aliases": ["CVE-2023-43804"],
                            "database_specific": {"severity": "HIGH"},
                        }
                    ],
                }
            ],
        }
    ]
})

INVALID_JSON = "this is { not valid json ]]]"


# ---------------------------------------------------------------------------
#  Helper: mock _execute_command to simulate scanner subprocess
# ---------------------------------------------------------------------------

def _make_execute_mock(returncode: int, stdout: str, stderr: str = ""):
    """Create an async mock for _execute_command returning (returncode, stdout, stderr)."""

    async def _mock_execute(cmd, cwd, timeout_seconds=None):
        return returncode, stdout, stderr

    return _mock_execute


def _make_timeout_mock():
    """Create an async mock for _execute_command that raises subprocess.TimeoutExpired."""

    async def _mock_execute(cmd, cwd, timeout_seconds=None):
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=60)

    return _mock_execute


# ===========================================================================
#  SEMGREP TESTS
# ===========================================================================

class TestSemgrepAdapter:

    @pytest.mark.asyncio
    async def test_no_findings(self):
        adapter = SemgrepAdapter()
        with patch.object(adapter, "is_available", return_value=True), \
             patch.object(adapter, "_execute_command", _make_execute_mock(0, SEMGREP_NO_FINDINGS)):
            result = await adapter.scan("/tmp/repo")

        assert result.status == ToolStatus.COMPLETED
        assert len(result.findings) == 0

    @pytest.mark.asyncio
    async def test_findings_present(self):
        adapter = SemgrepAdapter()
        with patch.object(adapter, "is_available", return_value=True), \
             patch.object(adapter, "_execute_command", _make_execute_mock(0, SEMGREP_WITH_FINDINGS)):
            result = await adapter.scan("/tmp/repo")

        assert result.status == ToolStatus.COMPLETED
        assert len(result.findings) == 1
        f = result.findings[0]
        assert f.tool == "semgrep"
        assert f.rule_id == "python.jwt.security.unverified-jwt-decode.unverified-jwt-decode"
        assert f.severity == Severity.HIGH
        assert f.category == "security"

    @pytest.mark.asyncio
    async def test_findings_exit_code_1(self):
        """Semgrep with --error returns exit code 1 when findings exist — still COMPLETED."""
        adapter = SemgrepAdapter()
        with patch.object(adapter, "is_available", return_value=True), \
             patch.object(adapter, "_execute_command", _make_execute_mock(1, SEMGREP_WITH_FINDINGS)):
            result = await adapter.scan("/tmp/repo")

        assert result.status == ToolStatus.COMPLETED
        assert len(result.findings) == 1

    @pytest.mark.asyncio
    async def test_unavailable_executable(self):
        adapter = SemgrepAdapter()
        with patch.object(adapter, "is_available", return_value=False):
            result = await adapter.scan("/tmp/repo")

        assert result.status == ToolStatus.UNAVAILABLE
        assert "Optional semgrep scanner is unavailable" in result.error_message
        assert "built-in deterministic analysis continues" in result.error_message
        assert len(result.findings) == 0

    @pytest.mark.asyncio
    async def test_timeout(self):
        adapter = SemgrepAdapter()
        with patch.object(adapter, "is_available", return_value=True), \
             patch.object(adapter, "_execute_command", _make_timeout_mock()):
            result = await adapter.scan("/tmp/repo")

        assert result.status == ToolStatus.TIMEOUT
        assert "timed out" in result.error_message

    @pytest.mark.asyncio
    async def test_invalid_json(self):
        adapter = SemgrepAdapter()
        with patch.object(adapter, "is_available", return_value=True), \
             patch.object(adapter, "_execute_command", _make_execute_mock(0, INVALID_JSON)):
            result = await adapter.scan("/tmp/repo")

        assert result.status == ToolStatus.INVALID_OUTPUT
        assert "Invalid JSON" in result.error_message

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "payload",
        [
            '{"results":[null]}',
            '{"results":[{}]}',
            '{"results":[{"start":null,"extra":{}}]}',
            '{"results":[{"start":{},"end":{},"extra":null}]}',
        ],
    )
    async def test_malformed_finding_entry_is_not_silently_dropped(self, payload):
        adapter = SemgrepAdapter()
        with patch.object(adapter, "is_available", return_value=True), patch.object(
            adapter, "_execute_command", _make_execute_mock(0, payload)
        ):
            result = await adapter.scan("/tmp/repo")

        assert result.status == ToolStatus.INVALID_OUTPUT
        assert "Malformed result entry" in result.error_message

    @pytest.mark.asyncio
    async def test_failure_exit_code(self):
        """Exit code 2+ is a real error, not findings."""
        adapter = SemgrepAdapter()
        with patch.object(adapter, "is_available", return_value=True), \
             patch.object(adapter, "_execute_command", _make_execute_mock(2, "", stderr="semgrep: fatal config error")):
            result = await adapter.scan("/tmp/repo")

        assert result.status == ToolStatus.FAILED
        assert "unexpected code 2" in result.error_message
        assert result.diagnostic_stderr is not None
        assert "fatal config error" in result.diagnostic_stderr

    @pytest.mark.asyncio
    async def test_unavailable_without_local_config_path(self, tmp_path):
        """Semgrep must fail closed as UNAVAILABLE when no local config path exists."""
        adapter = SemgrepAdapter()
        settings = SimpleNamespace(
            SEMGREP_ENABLED=True,
            SEMGREP_PATH="semgrep",
            SEMGREP_CONFIG_PATH="",
        )
        with patch("app.analysis.base.shutil.which", return_value="/usr/bin/semgrep"), \
             patch("app.analysis.adapters.semgrep.get_settings", return_value=settings), \
             patch.object(adapter, "_execute_command") as mock_exec:
            assert adapter.is_available() is False
            result = await adapter.scan(str(tmp_path))

        assert result.status == ToolStatus.UNAVAILABLE
        mock_exec.assert_not_called()

    def test_available_and_command_with_local_config_path(self, tmp_path):
        """Semgrep becomes available and uses the configured local rules path."""
        rules_file = tmp_path / "rules.yml"
        rules_file.write_text("rules: []\n", encoding="utf-8")
        adapter = SemgrepAdapter()
        settings = SimpleNamespace(
            SEMGREP_ENABLED=True,
            SEMGREP_PATH="semgrep",
            SEMGREP_CONFIG_PATH=str(rules_file),
        )
        with patch("app.analysis.base.shutil.which", return_value="/usr/bin/semgrep"), \
             patch("app.analysis.adapters.semgrep.get_settings", return_value=settings):
            assert adapter.is_available() is True
            cmd = adapter._build_command(str(tmp_path))

        assert "--config" in cmd
        assert cmd[cmd.index("--config") + 1] == str(rules_file)
        assert "--metrics=off" in cmd


# ===========================================================================
#  TRIVY TESTS
# ===========================================================================

class TestTrivyAdapter:

    @pytest.mark.asyncio
    async def test_no_findings(self):
        adapter = TrivyAdapter()
        with patch.object(adapter, "is_available", return_value=True), \
             patch.object(adapter, "_execute_command", _make_execute_mock(0, TRIVY_NO_FINDINGS)):
            result = await adapter.scan("/tmp/repo")

        assert result.status == ToolStatus.COMPLETED
        assert len(result.findings) == 0

    @pytest.mark.asyncio
    async def test_findings_present(self):
        adapter = TrivyAdapter()
        with patch.object(adapter, "is_available", return_value=True), \
             patch.object(adapter, "_execute_command", _make_execute_mock(0, TRIVY_WITH_FINDINGS)):
            result = await adapter.scan("/tmp/repo")

        assert result.status == ToolStatus.COMPLETED
        assert len(result.findings) == 1
        f = result.findings[0]
        assert f.tool == "trivy"
        assert f.rule_id == "CVE-2023-45857"
        assert f.severity == Severity.CRITICAL
        assert "Upgrade axios to version 1.6.0" in f.mitigation

    @pytest.mark.asyncio
    async def test_unavailable_executable(self):
        adapter = TrivyAdapter()
        with patch.object(adapter, "is_available", return_value=False):
            result = await adapter.scan("/tmp/repo")

        assert result.status == ToolStatus.UNAVAILABLE
        assert len(result.findings) == 0

    @pytest.mark.asyncio
    async def test_timeout(self):
        adapter = TrivyAdapter()
        with patch.object(adapter, "is_available", return_value=True), \
             patch.object(adapter, "_execute_command", _make_timeout_mock()):
            result = await adapter.scan("/tmp/repo")

        assert result.status == ToolStatus.TIMEOUT
        assert "timed out" in result.error_message

    @pytest.mark.asyncio
    async def test_invalid_json(self):
        adapter = TrivyAdapter()
        with patch.object(adapter, "is_available", return_value=True), \
             patch.object(adapter, "_execute_command", _make_execute_mock(0, INVALID_JSON)):
            result = await adapter.scan("/tmp/repo")

        assert result.status == ToolStatus.INVALID_OUTPUT
        assert "Invalid JSON" in result.error_message

    @pytest.mark.asyncio
    async def test_failure_exit_code(self):
        """Trivy only accepts exit code 0. Any non-zero = FAILED."""
        adapter = TrivyAdapter()
        with patch.object(adapter, "is_available", return_value=True), \
             patch.object(adapter, "_execute_command", _make_execute_mock(1, "", stderr="trivy: database download failed")):
            result = await adapter.scan("/tmp/repo")

        assert result.status == ToolStatus.FAILED
        assert "unexpected code 1" in result.error_message
        assert result.diagnostic_stderr is not None
        assert "database download failed" in result.diagnostic_stderr


# ===========================================================================
#  OSV-SCANNER TESTS
# ===========================================================================

class TestOSVScannerAdapter:

    @pytest.mark.asyncio
    async def test_no_findings(self):
        adapter = OSVScannerAdapter()
        with patch.object(adapter, "is_available", return_value=True), \
             patch.object(adapter, "_execute_command", _make_execute_mock(0, OSV_NO_FINDINGS)):
            result = await adapter.scan("/tmp/repo")

        assert result.status == ToolStatus.COMPLETED
        assert len(result.findings) == 0

    @pytest.mark.asyncio
    async def test_findings_present(self):
        adapter = OSVScannerAdapter()
        with patch.object(adapter, "is_available", return_value=True), \
             patch.object(adapter, "_execute_command", _make_execute_mock(1, OSV_WITH_FINDINGS)):
            result = await adapter.scan("/tmp/repo")

        assert result.status == ToolStatus.COMPLETED
        assert len(result.findings) == 1
        f = result.findings[0]
        assert f.tool == "osv-scanner"
        assert f.rule_id == "GHSA-q2x7-8rv6-6q7h"
        assert f.severity == Severity.HIGH
        assert f.category == "dependency"

    @pytest.mark.asyncio
    async def test_unavailable_executable(self):
        adapter = OSVScannerAdapter()
        with patch.object(adapter, "is_available", return_value=False):
            result = await adapter.scan("/tmp/repo")

        assert result.status == ToolStatus.UNAVAILABLE
        assert len(result.findings) == 0

    @pytest.mark.asyncio
    async def test_timeout(self):
        adapter = OSVScannerAdapter()
        with patch.object(adapter, "is_available", return_value=True), \
             patch.object(adapter, "_execute_command", _make_timeout_mock()):
            result = await adapter.scan("/tmp/repo")

        assert result.status == ToolStatus.TIMEOUT
        assert "timed out" in result.error_message

    @pytest.mark.asyncio
    async def test_invalid_json(self):
        adapter = OSVScannerAdapter()
        with patch.object(adapter, "is_available", return_value=True), \
             patch.object(adapter, "_execute_command", _make_execute_mock(0, INVALID_JSON)):
            result = await adapter.scan("/tmp/repo")

        assert result.status == ToolStatus.INVALID_OUTPUT
        assert "Invalid JSON" in result.error_message

    @pytest.mark.asyncio
    async def test_failure_exit_code(self):
        """Exit code 128 is a fatal error for osv-scanner."""
        adapter = OSVScannerAdapter()
        with patch.object(adapter, "is_available", return_value=True), \
             patch.object(adapter, "_execute_command", _make_execute_mock(128, "", stderr="osv-scanner: fatal internal error")):
            result = await adapter.scan("/tmp/repo")

        assert result.status == ToolStatus.FAILED
        assert "unexpected code 128" in result.error_message
        assert result.diagnostic_stderr is not None


# ===========================================================================
#  BOUNDED STDERR TESTS
# ===========================================================================

class TestBoundedStderr:

    def test_empty_stderr_returns_none(self):
        assert _bound_stderr("") is None
        assert _bound_stderr(None) is None
        assert _bound_stderr("   \n  ") is None

    def test_normal_stderr_preserved(self):
        err = "Warning: some deprecation notice"
        assert _bound_stderr(err) == err

    def test_long_stderr_truncated(self):
        err = "x" * 5000
        bounded = _bound_stderr(err)
        assert len(bounded) < 5000
        assert bounded.endswith("... [truncated]")

    @pytest.mark.asyncio
    async def test_stderr_captured_in_completed_result(self):
        """Stderr from successful scan is preserved in diagnostic_stderr."""
        adapter = SemgrepAdapter()
        with patch.object(adapter, "is_available", return_value=True), \
             patch.object(adapter, "_execute_command",
                          _make_execute_mock(0, SEMGREP_NO_FINDINGS, stderr="some diagnostics")):
            result = await adapter.scan("/tmp/repo")

        assert result.status == ToolStatus.COMPLETED
        assert result.diagnostic_stderr == "some diagnostics"


# ===========================================================================
#  INTELLIGENCE SERVICE: SCANNER FAILURE ISOLATION
# ===========================================================================

class TestIntelligenceServiceFailureIsolation:

    @pytest.mark.asyncio
    async def test_one_scanner_failure_does_not_hide_others(self):
        """If one scanner fails, others still produce results and failure is recorded."""
        import os
        import tempfile

        with tempfile.TemporaryDirectory(prefix="intel_svc_fail_test_") as tmp_dir:
            with open(os.path.join(tmp_dir, "app.py"), "w", encoding="utf-8") as f:
                f.write("def compute(x):\n    return x * 2\n")

            # Working scanner
            mock_semgrep = AsyncMock(spec=BaseScannerAdapter)
            mock_semgrep.tool_name = "semgrep"
            mock_semgrep.scan.return_value = ScannerResult(
                tool="semgrep",
                status=ToolStatus.COMPLETED,
                findings=[],
            )

            # Crashing scanner — unhandled exception
            mock_trivy = AsyncMock(spec=BaseScannerAdapter)
            mock_trivy.tool_name = "trivy"
            mock_trivy.scan.side_effect = RuntimeError("segfault simulation")

            # Failed scanner — proper FAILED result
            mock_osv = AsyncMock(spec=BaseScannerAdapter)
            mock_osv.tool_name = "osv-scanner"
            mock_osv.scan.return_value = ScannerResult(
                tool="osv-scanner",
                status=ToolStatus.FAILED,
                error_message="osv-scanner exited with unexpected code 128.",
            )

            service = RepositoryIntelligenceService(
                scanner_adapters=[mock_semgrep, mock_trivy, mock_osv]
            )
            evidence_store = await service.analyze_repository(
                repo_dir=tmp_dir,
                repository_url="https://github.com/org/test-repo",
                commit_hash="abc123",
                branch="main",
            )

            # Semgrep completed cleanly
            assert evidence_store.scanner_results["semgrep"].status == ToolStatus.COMPLETED

            # Trivy exception was converted to FAILED (not missing or crash)
            assert "trivy" in evidence_store.scanner_results
            assert evidence_store.scanner_results["trivy"].status == ToolStatus.FAILED
            assert "RuntimeError" in evidence_store.scanner_results["trivy"].error_message
            assert "segfault simulation" not in evidence_store.scanner_results["trivy"].error_message

            # OSV recorded as FAILED
            assert evidence_store.scanner_results["osv-scanner"].status == ToolStatus.FAILED

    @pytest.mark.asyncio
    async def test_failed_scanner_not_counted_as_clean(self):
        """A FAILED scanner must not contribute findings (= false clean)."""
        import os
        import tempfile

        with tempfile.TemporaryDirectory(prefix="intel_svc_clean_test_") as tmp_dir:
            with open(os.path.join(tmp_dir, "app.py"), "w", encoding="utf-8") as f:
                f.write("x = 1\n")

            mock_scanner = AsyncMock(spec=BaseScannerAdapter)
            mock_scanner.tool_name = "semgrep"
            mock_scanner.scan.return_value = ScannerResult(
                tool="semgrep",
                status=ToolStatus.FAILED,
                error_message="Process died.",
            )

            service = RepositoryIntelligenceService(scanner_adapters=[mock_scanner])
            evidence_store = await service.analyze_repository(
                repo_dir=tmp_dir,
                repository_url="https://github.com/org/test-repo",
                commit_hash="abc123",
            )

            # FAILED scanner should be recorded as FAILED, not COMPLETED
            assert evidence_store.scanner_results["semgrep"].status == ToolStatus.FAILED
            # No findings from FAILED scanner (EvidenceStore only indexes COMPLETED)
            assert len(evidence_store.all_findings) == 0


# ===========================================================================
#  SCANNER OUTPUT ERROR
# ===========================================================================

class TestScannerOutputError:

    def test_parse_output_raises_on_invalid_json_semgrep(self):
        adapter = SemgrepAdapter()
        with pytest.raises(ScannerOutputError, match="Invalid JSON"):
            adapter.parse_output(INVALID_JSON, "/tmp/repo")

    def test_parse_output_raises_on_invalid_json_trivy(self):
        adapter = TrivyAdapter()
        with pytest.raises(ScannerOutputError, match="Invalid JSON"):
            adapter.parse_output(INVALID_JSON, "/tmp/repo")

    def test_parse_output_raises_on_invalid_json_osv(self):
        adapter = OSVScannerAdapter()
        with pytest.raises(ScannerOutputError, match="Invalid JSON"):
            adapter.parse_output(INVALID_JSON, "/tmp/repo")

    def test_parse_output_raises_on_wrong_type_semgrep(self):
        """If root JSON is an array instead of object, raise ScannerOutputError."""
        adapter = SemgrepAdapter()
        with pytest.raises(ScannerOutputError, match="Expected JSON object"):
            adapter.parse_output(json.dumps([1, 2, 3]), "/tmp/repo")

    def test_parse_output_raises_on_wrong_type_osv(self):
        adapter = OSVScannerAdapter()
        with pytest.raises(ScannerOutputError, match="Expected JSON object"):
            adapter.parse_output(json.dumps([1, 2, 3]), "/tmp/repo")

    @pytest.mark.parametrize(
        ("adapter_type", "payload", "message"),
        [
            (SemgrepAdapter, {"version": "1"}, "Expected 'results'"),
            (SemgrepAdapter, {"results": {}}, "Expected 'results'"),
            (OSVScannerAdapter, {"results": None}, "Expected 'results'"),
            (OSVScannerAdapter, {"source": {}}, "Expected 'results'"),
            (TrivyAdapter, {"SchemaVersion": 2}, "Expected 'Results'"),
            (TrivyAdapter, {"Results": {}}, "Expected 'Results'"),
        ],
    )
    def test_parse_output_rejects_missing_or_malformed_finding_collection(
        self, adapter_type, payload, message
    ):
        adapter = adapter_type()
        with pytest.raises(ScannerOutputError, match=message):
            adapter.parse_output(json.dumps(payload), "/tmp/repo")

    def test_trivy_accepts_list_format(self):
        """Trivy output may be a list of result objects (legacy format) — no error."""
        adapter = TrivyAdapter()
        findings = adapter.parse_output(json.dumps([{"Target": "f.txt"}]), "/tmp/repo")
        assert findings == []  # valid structure, no vulns


@pytest.mark.asyncio
async def test_scanner_exception_does_not_echo_secret_to_result(monkeypatch, tmp_path):
    from app.analysis.base import BaseScannerAdapter
    from app.analysis.schemas import StaticFinding

    class BrokenScanner(BaseScannerAdapter):
        @property
        def tool_name(self):
            return "broken-scanner"

        @property
        def tool_path(self):
            return "python"

        @property
        def is_enabled(self):
            return True

        def is_available(self):
            return True

        def _build_command(self, _repo_dir):
            return ["python", "-V"]

        def parse_output(self, _text, _repo_dir) -> list[StaticFinding]:
            return []

    async def fail(*_args, **_kwargs):
        raise RuntimeError("SECRET_MUST_NEVER_BE_LOGGED")

    scanner = BrokenScanner()
    monkeypatch.setattr(scanner, "_execute_command", fail)
    result = await scanner.scan(str(tmp_path))
    assert result.status.value == "FAILED"
    assert "SECRET_MUST_NEVER_BE_LOGGED" not in (result.error_message or "")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "adapter_type,payload",
    [
        (TrivyAdapter, {"Results": [None]}),
        (TrivyAdapter, {"Results": [{"Target": "requirements.txt", "Vulnerabilities": {}}]}),
        (TrivyAdapter, {"Results": [{"Target": "source.py", "Secrets": [None]}]}),
        (OSVScannerAdapter, {"results": [None]}),
        (OSVScannerAdapter, {"results": [{"source": {}, "packages": {}}]}),
        (OSVScannerAdapter, {"results": [{"source": {}, "packages": [{"vulnerabilities": [None]}]}]}),
    ],
)
async def test_malformed_nested_scanner_output_is_invalid_not_execution_failure(adapter_type, payload):
    """Nested malformed JSON is rejected explicitly and cannot report clean coverage."""
    adapter = adapter_type()
    with patch.object(adapter, "is_available", return_value=True), patch.object(
        adapter, "_execute_command", _make_execute_mock(0, json.dumps(payload))
    ):
        result = await adapter.scan("/tmp/repo")

    assert result.status == ToolStatus.INVALID_OUTPUT
    assert result.findings == []


@pytest.mark.asyncio
async def test_trivy_null_vulnerability_sections_are_valid_empty_results():
    """Trivy uses JSON null for sections with no vulnerability/secret matches."""
    adapter = TrivyAdapter()
    payload = {"Results": [{
        "Target": "requirements.txt",
        "Vulnerabilities": None,
        "Secrets": None,
        "Misconfigurations": None,
    }]}
    with patch.object(adapter, "is_available", return_value=True), patch.object(
        adapter, "_execute_command", _make_execute_mock(0, json.dumps(payload))
    ):
        result = await adapter.scan("/tmp/repo")

    assert result.status == ToolStatus.COMPLETED
    assert result.findings == []

@pytest.mark.parametrize(
    "adapter,output",
    [
        (SemgrepAdapter, {"results": [{"check_id": "rule", "path": "../../etc/passwd", "start": {"line": 1}, "end": {"line": 1}, "extra": {"message": "bad"}}], "errors": []}),
        (TrivyAdapter, {"Results": [{"Target": "../../etc/passwd", "Vulnerabilities": []}]}),
        (OSVScannerAdapter, {"results": [{"source": {"path": "../../etc/passwd"}, "packages": []}]}),
        (TrivyAdapter, {"Results": [{"Target": "C:\\\\Windows\\\\system.ini", "Vulnerabilities": []}]}),
    ],
)
def test_scanner_rejects_repository_escape_paths(adapter, output, tmp_path):
    """Scanner JSON is untrusted; findings must never reference host paths."""
    with pytest.raises(ScannerOutputError):
        adapter().parse_output(json.dumps(output), str(tmp_path))


def test_scanner_rejects_absolute_path_outside_snapshot(tmp_path):
    from app.analysis.base import confined_scanner_path
    outside = str(tmp_path.parent / "outside-source.py")
    with pytest.raises(ScannerOutputError):
        confined_scanner_path("semgrep", outside, str(tmp_path))


def test_scanner_normalizes_ordinary_nested_evidence_path(tmp_path):
    from app.analysis.base import confined_scanner_path
    assert confined_scanner_path("semgrep", "src/components/example.py", str(tmp_path)) == "src/components/example.py"
    assert confined_scanner_path("trivy", str(tmp_path / "requirements.txt"), str(tmp_path)) == "requirements.txt"


def test_scanner_rejects_internal_symlink_to_outside(tmp_path):
    from app.analysis.base import confined_scanner_path
    outside = tmp_path.parent / ("outside-for-" + tmp_path.name)
    outside.mkdir()
    try:
        link = tmp_path / "external"
        try:
            link.symlink_to(outside, target_is_directory=True)
        except (NotImplementedError, OSError):
            pytest.skip("Symlink creation not supported by test environment")
        with pytest.raises(ScannerOutputError):
            confined_scanner_path("semgrep", "external/secret.py", str(tmp_path))
    finally:
        outside.rmdir()


@pytest.mark.parametrize(
    "adapter_type,payload",
    [
        (TrivyAdapter, {"Results": [], "Errors": [{"message": "private host path"}]}),
        (TrivyAdapter, {"Results": [], "Errors": {"unexpected": "error"}}),
        (OSVScannerAdapter, {"results": [], "errors": [{"message": "private host path"}]}),
        (OSVScannerAdapter, {"results": [], "errors": "scanner database unavailable"}),
    ],
)
def test_scanner_json_error_sections_cannot_report_clean(adapter_type, payload, tmp_path):
    """Partial scanner coverage must be rejected even with zero result entries."""
    with pytest.raises(ScannerOutputError):
        adapter_type().parse_output(json.dumps(payload), str(tmp_path))


@pytest.mark.parametrize(
    "adapter_type,payload",
    [
        (TrivyAdapter, {"Results": [], "Errors": []}),
        (OSVScannerAdapter, {"results": [], "errors": []}),
    ],
)
def test_scanner_empty_error_sections_allow_true_clean_result(adapter_type, payload, tmp_path):
    assert adapter_type().parse_output(json.dumps(payload), str(tmp_path)) == []


def test_trivy_versioned_empty_report_can_omit_results(tmp_path):
    report = {"SchemaVersion": 2, "Trivy": {"Version": "0.77.0"},
              "ReportID": "test-report", "CreatedAt": "2026-12-04T00:00:00Z",
              "ArtifactName": str(tmp_path), "ArtifactType": "filesystem"}
    adapter = TrivyAdapter()
    assert adapter.parse_output(json.dumps(report), str(tmp_path)) == []
    for changes in ({"ArtifactName": str(tmp_path / "other")}, {"ArtifactType": "container_image"},
                    {"SchemaVersion": True}, {"Results": None}, {"Results": {}},
                    {"Trivy": {}}, {"ReportID": ""}, {"CreatedAt": ""},
                    {"Errors": [{"message": "incomplete scan"}]}):
        with pytest.raises(ScannerOutputError):
            adapter.parse_output(json.dumps({**report, **changes}), str(tmp_path))
