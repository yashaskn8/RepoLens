"""Semgrep deterministic static analysis adapter."""

import json
import os
from typing import FrozenSet, List
from app.analysis.base import BaseScannerAdapter, ScannerOutputError, confined_scanner_path
from app.analysis.schemas import StaticFinding
from app.core.config import get_settings
from app.schemas.evidence import Evidence


class SemgrepAdapter(BaseScannerAdapter):
    """Adapter for Semgrep SAST scanner.

    Exit code semantics:
      0 — scan completed (no findings, or findings present without --error)
      1 — findings present (when --error flag is used; we don't use --error,
          but accept 1 defensively since some configs enable it)
      ≥2 — fatal error (invalid config, internal crash, etc.)
    """

    @property
    def tool_name(self) -> str:
        return "semgrep"

    @property
    def tool_path(self) -> str:
        return get_settings().SEMGREP_PATH

    @property
    def is_enabled(self) -> bool:
        return get_settings().SEMGREP_ENABLED

    @property
    def config_path(self) -> str:
        return get_settings().SEMGREP_CONFIG_PATH.strip()

    def is_available(self) -> bool:
        # Semgrep 1.x rejects '--config auto' when '--metrics=off' (exit code 2),
        # and offline execution requires an explicit local rules path.
        return super().is_available() and bool(self.config_path and os.path.exists(self.config_path))

    @property
    def _accepted_exit_codes(self) -> FrozenSet[int]:
        return frozenset({0, 1})

    def _build_command(self, repo_dir: str) -> List[str]:
        return [
            self.tool_path,
            "--json",
            "--config",
            self.config_path or "auto",
            "--quiet",
            "--no-git-ignore",
            "--metrics=off",
            "--disable-version-check",
            repo_dir,
        ]

    def parse_output(self, raw_json_str: str, repo_dir: str) -> List[StaticFinding]:
        """Parse Semgrep JSON output into canonical StaticFinding objects.

        Raises ScannerOutputError if JSON is malformed or missing expected structure.
        """
        findings: List[StaticFinding] = []
        if not raw_json_str or not raw_json_str.strip():
            return findings

        try:
            data = json.loads(raw_json_str)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ScannerOutputError(self.tool_name, f"Invalid JSON: {exc}") from exc

        if not isinstance(data, dict):
            raise ScannerOutputError(self.tool_name, f"Expected JSON object, got {type(data).__name__}")

        if "results" not in data or not isinstance(data["results"], list):
            raise ScannerOutputError(self.tool_name, "Expected 'results' to be a JSON array")
        errors = data.get("errors", [])
        if not isinstance(errors, list):
            raise ScannerOutputError(self.tool_name, "Expected 'errors' to be a JSON array")
        if errors:
            # Semgrep can return usable matches alongside parse/config failures.
            # Treat any diagnostic as incomplete coverage rather than publishing
            # an authoritative clean result from only the successfully scanned files.
            raise ScannerOutputError(
                self.tool_name,
                f"Semgrep reported {len(errors)} scan error(s); results may be incomplete",
            )
        results = data["results"]
        for index, item in enumerate(results):
            try:
                if not isinstance(item, dict):
                    raise TypeError("result entry must be an object")
                check_id = item.get("check_id")
                raw_path = item.get("path")
                raw_start = item.get("start")
                raw_end = item.get("end")
                extra = item.get("extra")
                if (
                    not isinstance(check_id, str)
                    or not check_id
                    or not isinstance(raw_path, str)
                    or not raw_path
                    or not isinstance(raw_start, dict)
                    or not isinstance(raw_end, dict)
                    or not isinstance(extra, dict)
                    or not isinstance(extra.get("message"), str)
                    or not isinstance(raw_start.get("line"), int)
                    or not isinstance(raw_end.get("line"), int)
                    or raw_start["line"] < 1
                    or raw_end["line"] < raw_start["line"]
                ):
                    raise TypeError("result entry is missing required fields")
                rel_path = confined_scanner_path(self.tool_name, raw_path, repo_dir)

                start_line = raw_start["line"]
                end_line = raw_end["line"]

                message = extra.get("message", "Semgrep rule match")
                raw_severity = extra.get("severity")
                lines_snippet = extra.get("lines")
                metadata = extra.get("metadata", {})

                category = metadata.get("category", "sast")
                confidence = metadata.get("confidence")

                evidence = Evidence(
                    file_path=rel_path,
                    start_line=start_line,
                    end_line=end_line,
                    code_snippet=lines_snippet,
                    context_notes=message,
                )

                findings.append(
                    StaticFinding(
                        tool=self.tool_name,
                        rule_id=check_id,
                        title=check_id.split(".")[-1].replace("-", " ").title() if "." in check_id else check_id,
                        description=message,
                        severity=self._normalize_severity(raw_severity),
                        category=category,
                        evidence=evidence,
                        mitigation=metadata.get("fix") or metadata.get("remediation"),
                        confidence=confidence.upper() if confidence else None,
                        source_tool="semgrep",
                        detector_id=check_id,
                        detector_kind="static_scanner",
                        raw_details={"check_id": check_id, "metadata": metadata},
                    )
                )
            except Exception:
                # A malformed result must not be silently discarded: doing so
                # could turn scanner errors into a false clean repository.
                raise ScannerOutputError(
                    self.tool_name,
                    f"Malformed result entry at index {index}",
                ) from None

        return findings
