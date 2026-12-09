"""Trivy deterministic security and vulnerability analysis adapter."""

import json
import os
from typing import FrozenSet, List
from app.analysis.base import BaseScannerAdapter, ScannerOutputError, confined_scanner_path
from app.analysis.schemas import StaticFinding
from app.core.config import get_settings
from app.schemas.evidence import Evidence


class TrivyAdapter(BaseScannerAdapter):
    """Adapter for Trivy filesystem scanner (vulnerabilities, misconfigurations, secrets).

    Exit code semantics:
      0 — scan completed successfully (findings may or may not be present)
      We do NOT use --exit-code, so Trivy returns 0 in both cases.
      Any non-zero exit code indicates a real tool error.
    """

    @property
    def tool_name(self) -> str:
        return "trivy"

    @property
    def tool_path(self) -> str:
        return get_settings().TRIVY_PATH

    @property
    def is_enabled(self) -> bool:
        return get_settings().TRIVY_ENABLED

    @property
    def _accepted_exit_codes(self) -> FrozenSet[int]:
        return frozenset({0})

    def is_available(self) -> bool:
        settings = get_settings()
        if settings.SCANNER_OFFLINE:
            cache = settings.TRIVY_CACHE_DIR
            if not os.path.isabs(cache) or not os.path.isfile(os.path.join(cache, "db", "trivy.db")):
                return False
        return super().is_available()

    def _build_command(self, repo_dir: str) -> List[str]:
        settings = get_settings()
        if settings.SCANNER_OFFLINE:
            return [
                self.tool_path, "fs", "--cache-dir", settings.TRIVY_CACHE_DIR,
                "--offline-scan", "--skip-db-update", "--skip-java-db-update",
                "--skip-check-update", "--scanners", "vuln,secret,misconfig",
                "--format", "json", "--quiet", repo_dir,
            ]
        return [
            self.tool_path,
            "fs",
            "--format",
            "json",
            "--quiet",
            repo_dir,
        ]

    def parse_output(self, raw_json_str: str, repo_dir: str) -> List[StaticFinding]:
        """Parse Trivy JSON output into canonical StaticFinding objects.

        Raises ScannerOutputError if JSON is malformed or has unexpected structure.
        """
        findings: List[StaticFinding] = []
        if not raw_json_str or not raw_json_str.strip():
            return findings

        try:
            data = json.loads(raw_json_str)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ScannerOutputError(self.tool_name, f"Invalid JSON: {exc}") from exc

        # Trivy output may be a dict with "Results" or a list of result objects
        if isinstance(data, dict):
            # Trivy v0.77.0 declares Results with json:",omitempty".
            # Only accept omission in a versioned report for the scanned root.
            if "Results" not in data:
                artifact = data.get("ArtifactName")
                version = data.get("Trivy")
                if (
                    type(data.get("SchemaVersion")) is not int or data["SchemaVersion"] != 2
                    or data.get("ArtifactType") not in ("filesystem", "repository")
                    or not isinstance(artifact, str) or not os.path.isabs(artifact)
                    or os.path.realpath(artifact) != os.path.realpath(repo_dir)
                    or not isinstance(version, dict)
                    or not isinstance(version.get("Version"), str) or not version["Version"]
                    or not isinstance(data.get("ReportID"), str) or not data["ReportID"]
                    or not isinstance(data.get("CreatedAt"), str) or not data["CreatedAt"]
                ):
                    raise ScannerOutputError(self.tool_name, "Expected 'Results' to be a JSON array")
                results = []
            elif not isinstance(data["Results"], list):
                raise ScannerOutputError(self.tool_name, "Expected 'Results' to be a JSON array")
            else:
                results = data["Results"]
            reported_errors = data.get("Errors")
            if reported_errors is not None and (
                not isinstance(reported_errors, list) or bool(reported_errors)
            ):
                raise ScannerOutputError(
                    self.tool_name, "Trivy reported scan errors; coverage may be incomplete"
                )
        elif isinstance(data, list):
            results = data
        else:
            raise ScannerOutputError(self.tool_name, f"Expected JSON object or array, got {type(data).__name__}")

        for target_index, target_res in enumerate(results):
            if not isinstance(target_res, dict):
                raise ScannerOutputError(self.tool_name, f"Malformed result entry at index {target_index}")
            # Trivy legitimately emits null for absent vulnerability sections.
            # Malformed non-array sections must never become an apparent clean scan.
            for section in ("Vulnerabilities", "Secrets", "Misconfigurations"):
                value = target_res.get(section)
                if value is not None and (
                    not isinstance(value, list) or any(not isinstance(item, dict) for item in value)
                ):
                    raise ScannerOutputError(
                        self.tool_name, f"Malformed result entry at index {target_index}: {section}"
                    )
            raw_target = target_res.get("Target", "repository")
            if not isinstance(raw_target, str) or not raw_target:
                raise ScannerOutputError(self.tool_name, f"Malformed result entry at index {target_index}: Target")
            rel_target = confined_scanner_path(self.tool_name, raw_target, repo_dir)

            # 1. Process Vulnerabilities
            for vuln in target_res.get("Vulnerabilities") or []:
                vuln_id = vuln.get("VulnerabilityID", "UNKNOWN-CVE")
                pkg_name = vuln.get("PkgName", "package")
                installed_ver = vuln.get("InstalledVersion", "")
                fixed_ver = vuln.get("FixedVersion", "")
                title = vuln.get("Title") or f"{vuln_id} in {pkg_name} {installed_ver}"
                desc = vuln.get("Description") or f"Vulnerability {vuln_id} detected in {pkg_name} ({installed_ver})."
                raw_sev = vuln.get("Severity")
                primary_url = vuln.get("PrimaryURL")

                mitigation = f"Upgrade {pkg_name} to version {fixed_ver}" if fixed_ver else None
                if primary_url:
                    mitigation = f"{mitigation} (Ref: {primary_url})" if mitigation else f"Reference: {primary_url}"

                evidence = Evidence(
                    file_path=rel_target,
                    start_line=None,
                    end_line=None,
                    code_snippet=f"{pkg_name}=={installed_ver}",
                    context_notes=f"Installed version: {installed_ver}, Fixed version: {fixed_ver or 'N/A'}",
                )

                findings.append(
                    StaticFinding(
                        tool=self.tool_name,
                        rule_id=vuln_id,
                        title=title,
                        description=desc,
                        severity=self._normalize_severity(raw_sev),
                        category="vulnerability",
                        evidence=evidence,
                        mitigation=mitigation,
                        source_tool="trivy",
                        detector_id=vuln_id,
                        detector_kind="static_scanner",
                        raw_details={"pkg_name": pkg_name, "installed": installed_ver, "fixed": fixed_ver,
                                     "ecosystem": target_res.get("Type", "")},
                    )
                )

            # 2. Process Secrets
            for secret in target_res.get("Secrets") or []:
                rule_id = secret.get("RuleID", "exposed-secret")
                title = secret.get("Title", f"Exposed Secret: {rule_id}")
                raw_sev = secret.get("Severity", "CRITICAL")
                start_line = secret.get("StartLine")
                end_line = secret.get("EndLine")
                code = secret.get("Code") or {}
                if not isinstance(code, dict):
                    raise ScannerOutputError(self.tool_name, "Malformed result entry: Secrets.Code")
                code_lines = code.get("Lines") or []
                if not isinstance(code_lines, list) or any(not isinstance(line, dict) for line in code_lines):
                    raise ScannerOutputError(self.tool_name, "Malformed result entry: Secrets.Code.Lines")
                snippet = "\n".join([line.get("Content", "") for line in code_lines]) if code_lines else secret.get("Match")

                evidence = Evidence(
                    file_path=rel_target,
                    start_line=start_line,
                    end_line=end_line,
                    code_snippet=snippet,
                    context_notes="Hardcoded secret or credential token detected.",
                )

                findings.append(
                    StaticFinding(
                        tool=self.tool_name,
                        rule_id=rule_id,
                        title=title,
                        description="Hardcoded credential or private secret key found in source code.",
                        severity=self._normalize_severity(raw_sev),
                        category="secret",
                        evidence=evidence,
                        mitigation="Revoke the credential immediately and migrate to secure environment variables or secret management.",
                        source_tool="trivy",
                        detector_id=rule_id,
                        detector_kind="deterministic_secret",
                        raw_details={"rule_id": rule_id},
                    )
                )

            # 3. Process Misconfigurations
            for misconf in target_res.get("Misconfigurations") or []:
                rule_id = misconf.get("ID", "misconfiguration")
                title = misconf.get("Title", f"Misconfiguration: {rule_id}")
                desc = misconf.get("Description") or misconf.get("Message", "")
                raw_sev = misconf.get("Severity")
                resolution = misconf.get("Resolution")

                # Trivy reports resource identity and line ranges in CauseMetadata.
                # These are proposed locators, not independent semantic proof.
                cause = misconf.get("CauseMetadata") or {}
                if not isinstance(cause, dict):
                    raise ScannerOutputError(self.tool_name, "Malformed result entry: Misconfigurations.CauseMetadata")
                start = cause.get("StartLine")
                end = cause.get("EndLine")
                if type(start) is not int or start < 1:
                    start = end = None
                elif type(end) is not int or end < start:
                    end = None
                resource = cause.get("Resource")
                if not isinstance(resource, str):
                    resource = None
                evidence = Evidence(
                    file_path=rel_target,
                    start_line=start,
                    end_line=end,
                    context_notes=misconf.get("Message", "Infrastructure misconfiguration"),
                )

                findings.append(
                    StaticFinding(
                        tool=self.tool_name,
                        rule_id=rule_id,
                        title=title,
                        description=desc,
                        severity=self._normalize_severity(raw_sev),
                        category="misconfiguration",
                        evidence=evidence,
                        mitigation=resolution,
                        raw_details={"id": rule_id, "resource": resource,
                                     "start_line": start, "end_line": end},
                    )
                )

        return findings
