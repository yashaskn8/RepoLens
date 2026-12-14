"""Abstract base adapter for deterministic analysis tools (Semgrep, Trivy, OSV-Scanner)."""

from abc import ABC, abstractmethod
import asyncio
import os
import shutil
import subprocess
import threading
import time
from typing import FrozenSet, List, Optional, Tuple

from app.analysis.schemas import ScannerResult, StaticFinding, ToolStatus, _MAX_DIAGNOSTIC_STDERR_CHARS
from app.core.config import get_settings
from app.schemas.enums import Severity


class ScannerOutputError(Exception):
    """Raised when scanner stdout cannot be parsed into expected machine-readable format."""

    def __init__(self, tool: str, reason: str):
        self.tool = tool
        self.reason = reason
        super().__init__(f"{tool}: {reason}")


_SCANNER_ENV_ALLOWLIST = frozenset({
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "CURL_CA_BUNDLE",
})

# Scanner JSON can be substantial, but hostile repositories must not be able to
# make RepoLens buffer unbounded child-process output in memory.
MAX_SCANNER_STDOUT_BYTES = 20 * 1024 * 1024
MAX_SCANNER_STDERR_BYTES = 1024 * 1024
_SCANNER_PIPE_READ_BYTES = 64 * 1024


def safe_scanner_environment() -> dict[str, str]:
    """Return the minimal process environment needed by scanner binaries.

    Scanners inspect attacker-controlled repository trees. They do not need
    RepoLens provider, GitHub App, database, Redis, or OTLP credentials. Do not
    inherit those values into external analysis processes. Proxy variables are
    deliberately excluded because authenticated proxy URLs are also secrets.
    """
    env = {
        key: value
        for key, value in os.environ.items()
        if key.upper() in _SCANNER_ENV_ALLOWLIST
    }
    env.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_LFS_SKIP_SMUDGE": "1",
        "NO_COLOR": "1",
    })
    return env


def external_scanner_execution_allowed(settings=None) -> bool:
    """Return whether this application can execute its external scanner path."""
    active_settings = settings or get_settings()
    # Configured profiles alone do not supply bound scanner results to the
    # application. Its adapters still support only local execution.
    return not bool(getattr(active_settings, "is_production", False))


def _bound_stderr(stderr: Optional[str]) -> Optional[str]:
    """Truncate stderr to bounded length, stripping trailing whitespace."""
    if not stderr or not stderr.strip():
        return None
    from app.security.redaction import redact_secrets

    bounded = redact_secrets(stderr.strip())[:_MAX_DIAGNOSTIC_STDERR_CHARS]
    if len(stderr.strip()) > _MAX_DIAGNOSTIC_STDERR_CHARS:
        bounded += "\n... [truncated]"
    return bounded



def confined_scanner_path(tool: str, raw_path: str, repository_dir: str) -> str:
    """Accept only paths under the scanned root; never trust scanner-reported names.

    This is lexical and filesystem confinement, not evidence verification:
    the evidence verifier separately checks that the file/line actually exists
    in the pinned snapshot. Keep malformed scanner coverage non-authoritative.
    """
    import ntpath
    import posixpath

    if (
        not isinstance(raw_path, str)
        or not raw_path
        or any(ord(char) < 32 or ord(char) == 127 for char in raw_path)
    ):
        raise ScannerOutputError(tool, "Invalid scanner evidence path")

    normalized = raw_path.replace("\\", "/")
    if ".." in normalized.split("/") or ntpath.splitdrive(raw_path)[0] and os.name != "nt":
        raise ScannerOutputError(tool, "Scanner evidence path escapes repository")

    # os.path.isabs recognizes the host platform. Reject foreign absolute
    # paths rather than interpreting Windows roots as relative paths on Linux.
    if ntpath.isabs(raw_path) and not os.path.isabs(raw_path):
        raise ScannerOutputError(tool, "Scanner evidence path escapes repository")

    root = os.path.realpath(repository_dir)
    if os.path.isabs(raw_path):
        candidate = os.path.realpath(raw_path)
    else:
        relative = posixpath.normpath(normalized)
        if relative in {".", ""} or relative.startswith("/"):
            raise ScannerOutputError(tool, "Invalid scanner evidence path")
        candidate = os.path.realpath(os.path.join(root, relative.replace("/", os.sep)))

    try:
        if os.path.commonpath((root, candidate)) != root:
            raise ScannerOutputError(tool, "Scanner evidence path escapes repository")
    except ValueError:
        raise ScannerOutputError(tool, "Scanner evidence path escapes repository") from None

    relative = os.path.relpath(candidate, root).replace("\\", "/")
    if relative in {".", ".."} or relative.startswith("../"):
        raise ScannerOutputError(tool, "Scanner evidence path escapes repository")
    return relative

class BaseScannerAdapter(ABC):
    """Abstract interface and safe command execution base for deterministic scanners."""

    @property
    @abstractmethod
    def tool_name(self) -> str:
        """Name of the scanner tool."""
        pass

    @property
    @abstractmethod
    def tool_path(self) -> str:
        """Configured executable path or name."""
        pass

    @property
    @abstractmethod
    def is_enabled(self) -> bool:
        """Check if scanner is enabled in settings."""
        pass

    _missing_inventory_code: int | None = None

    @property
    def _accepted_exit_codes(self) -> FrozenSet[int]:
        """Exit codes that indicate the scanner process completed normally.

        Default is {0}. Concrete adapters (e.g. Semgrep, OSV) override to specify
        their custom exit codes (such as 1 for findings present).
        Any exit code NOT in this set is treated as a tool failure.
        """
        return frozenset({0})

    def is_available(self) -> bool:
        """Check if the scanner executable is available on the host PATH."""
        return shutil.which(self.tool_path) is not None

    def _normalize_severity(self, raw_severity: Optional[str]) -> Severity:
        """Normalize tool-specific severity string to canonical Severity enum."""
        if not raw_severity:
            return Severity.INFO

        s = raw_severity.strip().upper()
        if s in ("CRITICAL", "FATAL"):
            return Severity.CRITICAL
        elif s in ("HIGH", "ERROR"):
            return Severity.HIGH
        elif s in ("MEDIUM", "MODERATE", "WARNING", "WARN"):
            return Severity.MEDIUM
        elif s in ("LOW", "NOTE"):
            return Severity.LOW
        elif s in ("INFO", "INFORMATIONAL", "UNKNOWN"):
            return Severity.INFO
        return Severity.INFO

    def _process_environment(self) -> dict[str, str]:
        return safe_scanner_environment()

    async def _execute_command(
        self,
        cmd: List[str],
        cwd: str,
        timeout_seconds: Optional[int] = None,
    ) -> Tuple[int, str, str]:
        """Execute a fixed command with shell=False in a separate thread, enforcing timeout.

        Raises subprocess.TimeoutExpired on timeout (NOT asyncio.TimeoutError).
        """
        settings = get_settings()
        if bool(getattr(settings, "is_production", False)):
            raise RuntimeError(
                "Direct local scanner subprocesses are forbidden in production; "
                "dispatch via the isolated worker admission broker."
            )
        if not external_scanner_execution_allowed(settings):
            raise RuntimeError(
                "External scanner execution is unavailable without a quota-enforced worker boundary."
            )
        timeout = timeout_seconds or settings.SCANNER_TIMEOUT_SECONDS
        cancellation_requested = threading.Event()

        def _run() -> Tuple[int, str, str]:
            # Reuse the repository's established cross-platform process-tree
            # boundary (POSIX session / Windows Job Object). Scanners inspect
            # hostile trees and may themselves start helper processes.
            from app.ingestion.clone import _GitProcessTreeGuard

            if cancellation_requested.is_set():
                raise RuntimeError("Scanner command was cancelled before process start")
            process_tree = _GitProcessTreeGuard()
            process = process_tree.start(
                cmd,
                cwd=cwd,
                env=self._process_environment(),
                shell=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            output_limit_hit = threading.Event()
            captured: dict[str, bytearray] = {"stdout": bytearray(), "stderr": bytearray()}
            termination_lock = threading.Lock()
            termination_succeeded = threading.Event()

            def terminate_process_tree() -> None:
                with termination_lock:
                    if termination_succeeded.is_set():
                        return
                    if process.poll() is not None:
                        # The root may exit between writing the bounded output
                        # and the drain thread observing it. close() below still
                        # kills any surviving descendants in the owned boundary.
                        termination_succeeded.set()
                        return
                    try:
                        process_tree.terminate()
                    except Exception:
                        # The main thread performs a serialized cleanup retry
                        # before any scanner result can be accepted.
                        return
                    else:
                        termination_succeeded.set()

            def drain(name: str, stream, limit: int) -> None:
                try:
                    while True:
                        chunk = stream.read(_SCANNER_PIPE_READ_BYTES)
                        if not chunk:
                            return
                        remaining = limit - len(captured[name])
                        captured[name].extend(chunk[: max(remaining, 0)])
                        if len(chunk) > remaining:
                            output_limit_hit.set()
                            terminate_process_tree()
                            return
                finally:
                    stream.close()

            assert process.stdout is not None and process.stderr is not None
            readers = (
                threading.Thread(
                    target=drain,
                    args=("stdout", process.stdout, MAX_SCANNER_STDOUT_BYTES),
                    daemon=True,
                ),
                threading.Thread(
                    target=drain,
                    args=("stderr", process.stderr, MAX_SCANNER_STDERR_BYTES),
                    daemon=True,
                ),
            )
            for reader in readers:
                reader.start()
            timed_out = False
            cancelled = False
            deadline = time.monotonic() + timeout
            try:
                while process.poll() is None:
                    if cancellation_requested.is_set():
                        cancelled = True
                        terminate_process_tree()
                        break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        timed_out = True
                        terminate_process_tree()
                        break
                    try:
                        process.wait(timeout=min(remaining, 0.05))
                    except subprocess.TimeoutExpired:
                        continue
            finally:
                cleanup_error: Exception | None = None
                with termination_lock:
                    try:
                        if process.poll() is None and not termination_succeeded.is_set():
                            process_tree.terminate()
                        process_tree.close()
                    except Exception as exc:
                        cleanup_error = exc
                    finally:
                        # Prevent a drain thread that just observed output
                        # overflow from racing against a closed Job Object.
                        termination_succeeded.set()
                for reader in readers:
                    reader.join(timeout=2)
                if process.poll() is None:
                    raise RuntimeError("Scanner process termination could not be confirmed") from cleanup_error
                if cleanup_error is not None:
                    raise RuntimeError("Scanner process-tree cleanup could not be confirmed") from cleanup_error
            if output_limit_hit.is_set():
                raise ScannerOutputError(self.tool_name, "child output exceeded the configured byte limit")
            if timed_out:
                raise subprocess.TimeoutExpired(cmd, timeout)
            if cancelled:
                return process.returncode, "", ""
            stdout = bytes(captured["stdout"]).decode("utf-8", errors="replace")
            stderr = bytes(captured["stderr"]).decode("utf-8", errors="replace")
            return process.returncode, stdout, stderr

        worker = asyncio.create_task(asyncio.to_thread(_run))
        try:
            return await asyncio.shield(worker)
        except asyncio.CancelledError as cancellation_error:
            cancellation_requested.set()
            try:
                await asyncio.shield(worker)
            except Exception as cleanup_error:
                raise RuntimeError("Scanner process-tree cleanup failed during cancellation") from cleanup_error
            raise cancellation_error

    @abstractmethod
    def parse_output(self, raw_json_str: str, repo_dir: str) -> List[StaticFinding]:
        """Parse tool JSON output into canonical StaticFinding items.

        MUST raise ScannerOutputError if the output cannot be parsed into
        the expected machine-readable format (e.g. invalid JSON, wrong schema).
        Returning an empty list is valid only when the output is well-formed
        but contains no findings.
        """
        pass

    @property
    def requires_structured_output(self) -> bool:
        """Indicate whether this scanner produces structured machine-readable JSON output.

        When True, empty or whitespace-only stdout with an accepted exit code is treated
        as ToolStatus.INVALID_OUTPUT rather than clean zero findings.
        """
        return True

    async def scan(self, repo_dir: str) -> ScannerResult:
        """Execute scanner on repository directory and return structured ScannerResult.

        A result is COMPLETED only when:
        - the process completed under a known-valid exit code; AND
        - expected machine-readable output was successfully parsed.
        """
        if not self.is_enabled:
            return ScannerResult(
                tool=self.tool_name,
                status=ToolStatus.DISABLED,
                error_message=f"{self.tool_name} is disabled in configuration.",
            )

        settings = get_settings()
        if bool(getattr(settings, "is_production", False)) or not external_scanner_execution_allowed(settings):
            return ScannerResult(
                tool=self.tool_name,
                status=ToolStatus.UNAVAILABLE,
                error_message=(
                    "External scanner execution is unavailable in production until a worker "
                    "enforces CPU, memory, PID, workspace, egress, and crash-cleanup limits. "
                    "RepoLens built-in deterministic analysis continues; this scanner's "
                    "specialized coverage is not included."
                ),
            )

        if not self.is_available():
            return ScannerResult(
                tool=self.tool_name,
                status=ToolStatus.UNAVAILABLE,
                error_message=(
                    f"Optional {self.tool_name} scanner is unavailable in this deployment. "
                    "RepoLens built-in deterministic analysis continues; this scanner's "
                    "specialized coverage is not included."
                ),
            )

        start_time = time.perf_counter()
        try:
            cmd = self._build_command(repo_dir)
            returncode, stdout, stderr = await self._execute_command(cmd, cwd=repo_dir)
            execution_time_ms = (time.perf_counter() - start_time) * 1000.0
            bounded_stderr = _bound_stderr(stderr)

            # --- Exit code validation ---
            if returncode not in self._accepted_exit_codes:
                missing_inventory = self._missing_inventory_code is not None and returncode == self._missing_inventory_code
                return ScannerResult(
                    tool=self.tool_name,
                    status=ToolStatus.FAILED,
                    coverage_reason="NO_PACKAGES_FOUND" if missing_inventory else None,
                    error_message=(
                        f"{self.tool_name} exited with unexpected code {returncode}. "
                        f"Accepted codes: {sorted(self._accepted_exit_codes)}."
                    ) + (" No packages found. Dependency coverage is unverified." if missing_inventory else ""),
                    execution_time_ms=execution_time_ms,
                    diagnostic_stderr=bounded_stderr,
                )

            # --- Parse output ---
            if not stdout.strip():
                if self.requires_structured_output:
                    return ScannerResult(
                        tool=self.tool_name,
                        status=ToolStatus.INVALID_OUTPUT,
                        error_message=f"{self.tool_name} returned empty/blank stdout when valid JSON output was required.",
                        execution_time_ms=execution_time_ms,
                        diagnostic_stderr=bounded_stderr,
                    )
                findings: List[StaticFinding] = []
            else:
                # parse_output raises ScannerOutputError on invalid format
                findings = self.parse_output(stdout, repo_dir)

            return ScannerResult(
                tool=self.tool_name,
                status=ToolStatus.COMPLETED,
                findings=findings,
                execution_time_ms=execution_time_ms,
                diagnostic_stderr=bounded_stderr,
            )

        except subprocess.TimeoutExpired:
            execution_time_ms = (time.perf_counter() - start_time) * 1000.0
            return ScannerResult(
                tool=self.tool_name,
                status=ToolStatus.TIMEOUT,
                error_message=f"{self.tool_name} execution timed out.",
                execution_time_ms=execution_time_ms,
            )

        except ScannerOutputError as exc:
            execution_time_ms = (time.perf_counter() - start_time) * 1000.0
            return ScannerResult(
                tool=self.tool_name,
                status=ToolStatus.INVALID_OUTPUT,
                error_message=(
                    f"Failed to parse {self.tool_name} output: "
                    + ("Invalid JSON" if "Invalid JSON" in exc.reason
                       else "Malformed result entry" if "Malformed result entry" in exc.reason
                       else "Result target is not a repository file" if exc.reason in {
                           "Invalid scanner evidence path", "Scanner evidence path escapes repository"}
                       else "Results array absent or invalid" if exc.reason == "Expected 'Results' to be a JSON array"
                       else "Scanner reported errors" if exc.reason == "Trivy reported scan errors; coverage may be incomplete"
                       else "Unexpected output structure" if exc.reason == "Expected JSON object or array"
                       else "Scanner output exceeded limit" if exc.reason == "child output exceeded the configured byte limit"
                       else "Invalid structured scanner output")
                ),
                execution_time_ms=execution_time_ms,
            )

        except Exception as exc:
            execution_time_ms = (time.perf_counter() - start_time) * 1000.0
            return ScannerResult(
                tool=self.tool_name,
                status=ToolStatus.FAILED,
                error_message=f"Failed to execute {self.tool_name} ({type(exc).__name__}).",
                execution_time_ms=execution_time_ms,
            )

    @abstractmethod
    def _build_command(self, repo_dir: str) -> List[str]:
        """Construct safe command line arguments array with shell=False."""
        pass
