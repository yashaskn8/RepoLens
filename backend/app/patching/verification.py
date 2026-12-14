"""Deterministic patch safety, syntax, secret, contract, and scanner verification service."""

import ast
import asyncio
from collections import Counter
import hashlib
import logging
import os
import re
import shutil
import stat
import tempfile
from typing import Any, Dict, List, Optional, Set, Tuple
from uuid import UUID

from app.analysis.adapters import OSVScannerAdapter, SemgrepAdapter, TrivyAdapter
from app.analysis.base import BaseScannerAdapter
from app.analysis.python_correctness import (
    BINDING_RULE, binding_repair_holds, delay_repair_holds, iterator_repair_holds,
    python_correctness_findings, unshadowed_asyncio,
)
from app.core.path_confinement import resolve_safe_path
from app.analysis.store import EvidenceStore
from app.graph.builder import build_repository_graph
from app.graph.schemas import ContractMatchStatus
from app.ingestion.manifest import build_manifest
from app.ingestion.parser import _get_language, parse_file
from tree_sitter import Parser
from app.ingestion.schemas import RepositoryManifest
from app.patching.applier import apply_unified_diff_to_directory
from app.patching.schemas import (
    CheckStatus,
    PatchProposal,
    PatchVerificationResult,
    VerificationCheckItem,
    VerificationStatus,
)
from app.patching.validator import parse_diff_files, validate_patch_proposal
from app.planning.schemas import FixPlan
from app.schemas.enums import Severity
from app.schemas.finding import Finding
from app.schemas.static_finding import ScannerResult, StaticFinding, ToolStatus

logger = logging.getLogger(__name__)

# Secret detection patterns
_SECRET_PATTERNS = [
    (r"(?i)(api[_-]?key|secret[_-]?key|access[_-]?token)\s*=\s*['\"][A-Za-z0-9_\-]{16,}['\"]", "Hardcoded API/Secret Key"),
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID"),
    (r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", "Private Key Header"),
    (r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "JSON Web Token"),
    (r"ghp_[A-Za-z0-9]{36}", "GitHub Personal Access Token"),
]

    
def replay_python_target(finding, manifest, original_repo_dir, patched_contents):
    """Independently attest original targets and compare detector results.
    
    This proves only supported static detector resolution, not behavior
    equivalence. Unchanged extra occurrences of the target rule fail closed.
    """
    entries = {entry.path: entry for entry in manifest.files}
    if not finding.evidences:
        return False
    try:
        for ev in finding.evidences:
            path = ev.file_path
            entry = entries.get(path)
            if (entry is None or entry.is_binary or entry.skipped_reason is not None
                    or entry.language != "python" or not entry.content_sha256
                    or path not in patched_contents or not ev.start_line):
                return False
            original = resolve_safe_path(original_repo_dir, path)
            with open(original, "rb") as stream:
                data = stream.read(entry.size_bytes + 1)
            if len(data) != entry.size_bytes or hashlib.sha256(data).hexdigest() != entry.content_sha256:
                return False
            stdlib_asyncio = unshadowed_asyncio(manifest)
            source = data.decode("utf-8")
            before = list(python_correctness_findings(path, ast.parse(source), stdlib_asyncio=stdlib_asyncio))
            after = list(python_correctness_findings(path, ast.parse(patched_contents[path]), stdlib_asyncio=stdlib_asyncio))
            if finding.detector_id == BINDING_RULE and not binding_repair_holds(
                    source, patched_contents[path], ev.start_line):
                return False
            if finding.detector_id == "ASYNC_DELAY_DISCARDED" and not delay_repair_holds(
                    source, patched_contents[path], ev.start_line):
                return False
            if finding.detector_id == "ASYNC_ITERATOR_FACTORY" and not iterator_repair_holds(
                    source, patched_contents[path], ev.start_line):
                return False
            if sum(item.rule_id == finding.detector_id and item.evidence.start_line == ev.start_line
                   for item in before) != 1:
                return False
            if any(item.rule_id == finding.detector_id for item in after):
                return False
            expected = Counter(item.rule_id for item in before if item.rule_id != finding.detector_id)
            if Counter(item.rule_id for item in after) - expected:
                return False
        return True
    except (ValueError, OSError, SyntaxError, UnicodeError):
        return False


class PatchVerificationService:
    """Rigorous deterministic verification engine for candidate patches.
    
    Guarantees:
    - Never modifies the original repository.
    - Never executes untrusted repository source code, tests, or scripts.
    - Operates strictly in an isolated temporary worktree.
    - Enforces 12 distinct deterministic safety and quality checks without placeholders.
    - Never converts UNAVAILABLE, FAILED, TIMEOUT, or NOT_EVALUATED to PASSED.
    """

    def __init__(self, scanner_adapters: Optional[List[BaseScannerAdapter]] = None):
        self.scanner_adapters: List[BaseScannerAdapter] = scanner_adapters or [
            SemgrepAdapter(),
            TrivyAdapter(),
            OSVScannerAdapter(),
        ]

    def _copy_repo_to_temp(self, source_dir: str, dest_dir: str) -> None:
        """Copy only regular files and directories; never follow source links.

        Shutil with symlinks=False follows links by default. A hostile linked
        directory could copy external files into the verification workspace.
        """
        # A Windows junction at the workspace root is as dangerous as a
        # POSIX symlink in an individual source entry.
        is_root_junction = getattr(os.path, "isjunction", None)
        if (
            os.path.islink(source_dir)
            or (is_root_junction is not None and is_root_junction(source_dir))
            or not os.path.isdir(source_dir)
        ):
            raise ValueError("Patch verification source workspace is not a regular directory.")

        from app.core.config import get_settings

        settings = get_settings()
        max_files = int(settings.MAX_REPO_FILES)
        max_file_bytes = int(settings.MAX_FILE_SIZE_BYTES)
        max_total_bytes = int(settings.MAX_TOTAL_SOURCE_BYTES)
        skipped = frozenset({
            ".venv", "venv", "node_modules", ".git", "__pycache__",
            ".pytest_cache", ".next",
        })
        file_count = 0
        total_bytes = 0
        # This is a defense-in-depth application copy budget. It does not
        # replace the kernel-enforced workspace quota required in production.
        flags = (
            os.O_RDONLY
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )

        def copy_directory(source: str, destination: str) -> None:
            nonlocal file_count, total_bytes
            with os.scandir(source) as entries:
                for entry in entries:
                    if entry.name in skipped or entry.name.endswith(".pyc"):
                        continue
                    is_junction = getattr(entry, "is_junction", None)
                    if entry.is_symlink() or (is_junction is not None and is_junction()):
                        raise ValueError("Patch verification workspace contains a symbolic link or junction.")
                    target = os.path.join(destination, entry.name)
                    if entry.is_dir(follow_symlinks=False):
                        os.mkdir(target)
                        copy_directory(entry.path, target)
                    elif entry.is_file(follow_symlinks=False):
                        # Validate the opened file descriptor, not only the
                        # earlier directory-entry check (which can race).
                        fd = os.open(entry.path, flags)
                        try:
                            metadata = os.fstat(fd)
                            if not stat.S_ISREG(metadata.st_mode):
                                raise ValueError("Patch verification source is not a regular file.")
                            file_count += 1
                            if file_count > max_files or metadata.st_size > max_file_bytes:
                                raise ValueError("Patch verification copy exceeded the source file budget.")
                            if total_bytes + metadata.st_size > max_total_bytes:
                                raise ValueError("Patch verification copy exceeded the source byte budget.")
                            with os.fdopen(fd, "rb", closefd=False) as reader, open(target, "xb") as writer:
                                copied = 0
                                while True:
                                    chunk = reader.read(min(64 * 1024, max_file_bytes - copied + 1))
                                    if not chunk:
                                        break
                                    copied += len(chunk)
                                    if copied > max_file_bytes or total_bytes + copied > max_total_bytes:
                                        raise ValueError("Patch verification copy exceeded the source byte budget.")
                                    writer.write(chunk)
                                if copied != metadata.st_size:
                                    raise ValueError("Patch verification source changed during copy.")
                            total_bytes += copied
                        finally:
                            os.close(fd)
                    else:
                        raise ValueError("Patch verification workspace contains a non-regular filesystem entry.")

        copy_directory(source_dir, dest_dir)

    def _check_secrets(self, diff_text: str, patched_contents: Dict[str, str]) -> Tuple[bool, List[str]]:
        """Check whether diff or patched files introduce obvious secrets."""
        found_secrets: List[str] = []

        # Check additions in diff
        additions = "\n".join(l[1:] for l in diff_text.split("\n") if l.startswith("+") and not l.startswith("+++"))
        for pattern, label in _SECRET_PATTERNS:
            if re.search(pattern, additions):
                found_secrets.append(f"Secret pattern detected in diff: {label}")

        # Check patched file contents
        for path, content in patched_contents.items():
            for pattern, label in _SECRET_PATTERNS:
                if re.search(pattern, content):
                    found_secrets.append(f"Secret pattern detected in '{path}': {label}")

        return len(found_secrets) == 0, found_secrets

    def _check_tree_sitter_ast(self, temp_dir: str, modified_files: List[str]) -> Tuple[bool, List[str]]:
        """Verify that modified source files still parse cleanly with Tree-sitter without syntax errors."""
        failures: List[str] = []

        for rel_path in modified_files:
            full_p = os.path.join(temp_dir, rel_path)
            if not os.path.exists(full_p):
                failures.append(f"File not found on disk: '{rel_path}'")
                continue

            # Determine language
            if rel_path.endswith(".py"):
                lang = "python"
            elif rel_path.endswith(".tsx"):
                lang = "tsx"
            elif rel_path.endswith(".ts"):
                lang = "typescript"
            elif rel_path.endswith((".js", ".jsx")):
                lang = "javascript"
            else:
                lang = None
            if not lang:
                continue

            try:
                with open(full_p, "rb") as f:
                    source_bytes = f.read()

                lang_obj = _get_language(lang)
                if lang_obj:
                    parser = Parser(lang_obj)
                    tree = parser.parse(source_bytes)
                    if tree.root_node.has_error:
                        failures.append(f"Tree-sitter detected syntax errors in '{rel_path}'")

                # If Python, also verify with Python standard AST parser
                if lang == "python":
                    import ast
                    ast.parse(source_bytes.decode("utf-8", errors="ignore"))
            except Exception as exc:
                failures.append(f"Syntax validation failed for '{rel_path}': {str(exc)}")

        return len(failures) == 0, failures

    async def verify_patch(
        self,
        proposal: PatchProposal,
        finding: Finding,
        fix_plan: FixPlan,
        original_repo_dir: str,
        manifest: RepositoryManifest,
    ) -> PatchVerificationResult:
        """Run all 12 deterministic verification checks on an isolated temporary worktree without mock bypasses."""
        checks: List[VerificationCheckItem] = []
        checks_passed: List[str] = []
        checks_failed: List[str] = []

        def record_check(name: str, check_status: CheckStatus, details: Optional[str] = None):
            is_passed = (check_status == CheckStatus.PASSED)
            checks.append(
                VerificationCheckItem(
                    check_name=name,
                    passed=is_passed,
                    status=check_status,
                    details=details,
                )
            )
            if is_passed:
                checks_passed.append(name)
            else:
                checks_failed.append(name)

        diff_text = proposal.unified_diff.strip("\r\n")

        # =========================================================================
        # 1. Unified diff syntax
        # =========================================================================
        val_report = validate_patch_proposal(proposal, fix_plan=fix_plan, manifest=manifest)
        c1_status = CheckStatus.PASSED if val_report.is_valid else CheckStatus.FAILED
        record_check("check_1_diff_syntax", c1_status, ", ".join(val_report.rejection_reasons) if not val_report.is_valid else "Valid unified diff format")

        # =========================================================================
        # 2. Path confinement
        # =========================================================================
        parsed_files = parse_diff_files(diff_text)
        path_confined = all(not os.path.isabs(p) and not p.startswith(("/", "\\", "..")) for p in parsed_files) if parsed_files else False
        c2_status = CheckStatus.PASSED if path_confined else CheckStatus.FAILED
        record_check("check_2_path_confinement", c2_status, "All paths strictly localized relative to repo root" if path_confined else "Path escapes boundary")

        # =========================================================================
        # 3. Symlink / path traversal escape prevention
        # =========================================================================
        no_symlink_escape = all(".." not in p and not p.startswith(("/", "\\")) for p in parsed_files) if parsed_files else False
        c3_status = CheckStatus.PASSED if no_symlink_escape else CheckStatus.FAILED
        record_check("check_3_symlink_traversal_prevention", c3_status, "No symlinks or traversal vectors" if no_symlink_escape else "Symlink/traversal sequence detected")

        # =========================================================================
        # 4. No binary file modification
        # =========================================================================
        binary_exts = {".png", ".jpg", ".jpeg", ".gif", ".exe", ".bin", ".pyc", ".so", ".dll", ".db", ".sqlite"}
        no_binary = all(not any(p.lower().endswith(ext) for ext in binary_exts) for p in parsed_files) if parsed_files else False
        c4_status = CheckStatus.PASSED if no_binary else CheckStatus.FAILED
        record_check("check_4_no_binary_modification", c4_status, "All targeted files are text source files" if no_binary else "Binary file targeted")

        # =========================================================================
        # 5. Scope confinement (only planned files changed)
        # =========================================================================
        allowed_files = set(f.replace("\\", "/").lstrip("/") for f in fix_plan.files_expected_to_change)
        scope_ok = all(p in allowed_files for p in parsed_files) if parsed_files else False
        c5_status = CheckStatus.PASSED if scope_ok else CheckStatus.FAILED
        record_check("check_5_scope_confinement", c5_status, f"Modified files match FixPlan scope ({sorted(list(allowed_files))})" if scope_ok else f"Modified files outside FixPlan scope ({parsed_files} vs {sorted(list(allowed_files))})")

        # Create isolated temporary sandbox workspace
        with tempfile.TemporaryDirectory() as temp_dir:
            try:
                self._copy_repo_to_temp(original_repo_dir, temp_dir)
            except (OSError, ValueError) as exc:
                # An untrusted linked/oversized workspace must fail the
                # verification contract, not escape as an API 500 or produce
                # fabricated downstream PASS checks.
                logger.warning("Patch source copy rejected (%s).", type(exc).__name__)
                record_check(
                    "check_6_tree_sitter_parse", CheckStatus.FAILED,
                    "Source workspace could not be safely copied for verification.",
                )
                for index, name in enumerate((
                    "route_contracts", "graph_rebuild", "finding_remediation",
                    "scanners_clean", "no_secrets_introduced",
                    "no_new_critical_findings",
                ), start=7):
                    record_check(
                        f"check_{index}_{name}", CheckStatus.NOT_EVALUATED,
                        "Not evaluated because the source workspace copy failed.",
                    )
                return PatchVerificationResult(
                    patch_id=proposal.id,
                    finding_id=finding.id,
                    status=VerificationStatus.FAILED,
                    syntax_valid=False,
                    security_clean=False,
                    contract_aligned=False,
                    target_finding_resolved=False,
                    checks=checks,
                    checks_passed=checks_passed,
                    checks_failed=checks_failed,
                    explanation="Patch verification failed: source workspace copy was unsafe or exceeded configured budgets.",
                )

            # Apply candidate patch to temporary copy
            patched_contents: Dict[str, str] = {}
            apply_succeeded = False
            try:
                patched_contents = apply_unified_diff_to_directory(diff_text, temp_dir)
                apply_succeeded = True
            except Exception as exc:
                apply_succeeded = False
                logger.warning("Failed to apply patch in temporary sandbox: %s", str(exc))

            # =========================================================================
            # 6. Tree-sitter AST parse check on patched files
            # =========================================================================
            syntax_clean, syntax_errs = self._check_tree_sitter_ast(temp_dir, parsed_files)
            c6_ok = apply_succeeded and syntax_clean
            c6_status = CheckStatus.PASSED if c6_ok else CheckStatus.FAILED
            record_check("check_6_tree_sitter_parse", c6_status, "; ".join(syntax_errs) if syntax_errs else ("Patched files parsed cleanly by Tree-sitter" if apply_succeeded else "Failed to apply patch"))

            # Re-generate repository manifest on patched temp directory
            patched_manifest = build_manifest(
                repo_dir=temp_dir,
                repository_url=manifest.repository_url,
                commit_hash=manifest.commit_hash,
                branch=manifest.branch,
            )
            patched_evidence_store = EvidenceStore(manifest=patched_manifest)

            # =========================================================================
            # 7. Route contracts consistency check (Target-Specific + Regression)
            # =========================================================================
            pre_evidence_store = EvidenceStore(manifest=manifest)
            pre_graph = build_repository_graph(manifest, pre_evidence_store)
            pre_contract_report = pre_graph.evaluate_route_contracts()

            patched_graph = build_repository_graph(patched_manifest, patched_evidence_store)
            post_contract_report = patched_graph.evaluate_route_contracts()

            # Canonical route mismatch identity tuple: (file, method, url, status)
            pre_defective = [
                m for m in pre_contract_report.matches
                if m.status != ContractMatchStatus.MATCHED
            ]
            post_defective = [
                m for m in post_contract_report.matches
                if m.status != ContractMatchStatus.MATCHED
            ]

            def _mismatch_ident(m) -> Tuple[str, str, str, str]:
                return (
                    m.frontend_file.replace("\\", "/").lstrip("/"),
                    m.frontend_method.upper() if m.frontend_method else "GET",
                    m.frontend_url.strip(),
                    m.status.value,
                )

            pre_defective_map = {_mismatch_ident(m): m for m in pre_defective}
            post_defective_map = {_mismatch_ident(m): m for m in post_defective}

            new_mismatches = set(post_defective_map.keys()) - set(pre_defective_map.keys())
            resolved_mismatches = set(pre_defective_map.keys()) - set(post_defective_map.keys())

            is_route_finding = (
                getattr(finding, "source_tool", None) == "route_contract"
                or getattr(finding, "detector_kind", None) == "contract_matcher"
                or (finding.category or "").lower() in ("route_mismatch", "contract", "api_contract")
                or "route mismatch" in finding.title.lower()
                or "api contract" in finding.title.lower()
                or "route contract" in finding.title.lower()
            )

            if new_mismatches:
                c7_status = CheckStatus.FAILED
                first_new = sorted(list(new_mismatches))[0]
                c7_details = f"Patch introduced new route contract mismatch: {first_new[0]} {first_new[1]} {first_new[2]} ({first_new[3]})"
            elif is_route_finding:
                # Target-specific verification: identify the specific target mismatch
                target_ev = finding.evidences[0] if finding.evidences else None
                target_fp = target_ev.file_path.replace("\\", "/").lstrip("/") if target_ev else ""
                
                # Check if detector_id or evidence identifies the target defect
                target_matches_in_pre = [
                    ident for ident, m in pre_defective_map.items()
                    if ident[0] == target_fp and (
                        not (finding.detector_id or "").startswith("route_contract:")
                        or finding.detector_id == f"route_contract:{ident[0]}:{ident[1]}:{ident[2]}"
                    )
                ]

                if not target_matches_in_pre:
                    c7_status = CheckStatus.FAILED
                    c7_details = f"Original route contract defect not found in pre-patch report for '{target_fp}'"
                else:
                    # Check if the specific target was resolved
                    target_resolved = [ident for ident in target_matches_in_pre if ident in resolved_mismatches]
                    target_still_defective = [ident for ident in target_matches_in_pre if ident in post_defective_map]

                    matched_sites = {(m.frontend_file, m.frontend_url, m.frontend_line)
                                     for m in post_contract_report.matches if m.status == ContractMatchStatus.MATCHED}
                    target_sites = {(m.frontend_file, m.frontend_url, m.frontend_line)
                                    for ident, m in pre_defective_map.items() if ident in target_resolved}
                    if target_resolved and not target_still_defective and target_sites <= matched_sites:
                        c7_status = CheckStatus.PASSED
                        c7_details = f"Target route defect resolved: {target_resolved[0][0]} {target_resolved[0][1]} {target_resolved[0][2]} -> MATCHED"
                    else:
                        c7_status = CheckStatus.FAILED
                        c7_details = f"Target route defect remains defective: {target_matches_in_pre[0][0]} {target_matches_in_pre[0][1]} {target_matches_in_pre[0][2]}"
            else:
                c7_status = CheckStatus.PASSED
                c7_details = f"Route contracts intact ({post_contract_report.matched_count} matched, 0 new mismatches)"

            record_check("check_7_route_contracts", c7_status, c7_details)

            # =========================================================================
            # 8. RepositoryGraph rebuild check
            # =========================================================================
            graph_nodes = patched_graph.to_domain_data().total_nodes
            graph_edges = patched_graph.to_domain_data().total_edges
            c8_status = CheckStatus.PASSED if graph_nodes > 0 else CheckStatus.FAILED
            record_check("check_8_graph_rebuild", c8_status, f"RepositoryGraph rebuilt with {graph_nodes} nodes and {graph_edges} edges" if graph_nodes > 0 else "RepositoryGraph empty on patched workspace")

            # =========================================================================
            # 10. Static scanner safety re-run (Strict Completeness Semantics)
            # =========================================================================
            scanner_tasks = [adapter.scan(temp_dir) for adapter in self.scanner_adapters]
            post_scanner_results: List[ScannerResult] = await asyncio.gather(*scanner_tasks, return_exceptions=False)

            enabled_adapters = [a for a in self.scanner_adapters if a.is_enabled]
            result_map = {r.tool: r for r in post_scanner_results}

            failed_tools = [r.tool for r in post_scanner_results if r.status in (ToolStatus.FAILED, ToolStatus.TIMEOUT)]
            invalid_tools = [r.tool for r in post_scanner_results if r.status == ToolStatus.INVALID_OUTPUT]
            unavailable_tools = [r.tool for r in post_scanner_results if r.status == ToolStatus.UNAVAILABLE]
            completed_tools = [r.tool for r in post_scanner_results if r.status == ToolStatus.COMPLETED]

            if failed_tools:
                c10_status = CheckStatus.FAILED
                failed_statuses = [f"{result.tool} ({result.coverage_reason or result.status.value})"
                                   for result in post_scanner_results
                                   if result.status in (ToolStatus.FAILED, ToolStatus.TIMEOUT)]
                c10_details = f"Scanner failure or timeout: {', '.join(failed_statuses)}"
            elif invalid_tools:
                c10_status = CheckStatus.NEEDS_REVIEW
                c10_details = f"Scanner output could not be parsed: {', '.join(invalid_tools)}"
            elif unavailable_tools and not completed_tools:
                c10_status = CheckStatus.UNAVAILABLE
                c10_details = f"Deterministic scanners unavailable locally ({', '.join(unavailable_tools)})"
            elif unavailable_tools:
                # Partial scanner availability cannot produce PASSED
                c10_status = CheckStatus.NEEDS_REVIEW
                c10_details = f"Incomplete scanner coverage: {', '.join(unavailable_tools)} unavailable (evaluated: {', '.join(completed_tools) if completed_tools else 'none'})"
            elif completed_tools and len(completed_tools) == len(enabled_adapters):
                c10_status = CheckStatus.PASSED
                c10_details = f"All {len(completed_tools)} enabled scanners completed successfully: {', '.join(completed_tools)}"
            else:
                c10_status = CheckStatus.NEEDS_REVIEW
                c10_details = "No enabled deterministic scanners were fully evaluated."

            record_check("check_10_scanners_clean", c10_status, c10_details)

            # =========================================================================
            # 11. Secret leak detection
            # =========================================================================
            secrets_clean, secret_errs = self._check_secrets(diff_text, patched_contents)
            c11_status = CheckStatus.PASSED if secrets_clean else CheckStatus.FAILED
            record_check("check_11_no_secrets_introduced", c11_status, "; ".join(secret_errs) if secret_errs else "Zero secrets or API keys introduced")

            # =========================================================================
            # 9. Target finding evidence re-evaluation (Canonical Provenance)
            # =========================================================================
            finding_resolved_status = CheckStatus.NEEDS_REVIEW
            finding_resolved_details = "No automated deterministic detector exists for this finding category; requires human review"

            target_ev = finding.evidences[0] if finding.evidences else None
            target_file = target_ev.file_path.replace("\\", "/").lstrip("/") if target_ev else ""

            # Check canonical provenance fields first
            source_tool = (getattr(finding, "source_tool", None) or "").lower()
            detector_id = getattr(finding, "detector_id", None) or finding.rule_id
            detector_kind = getattr(finding, "detector_kind", None) or ""

            # Match tool name from canonical source_tool or adapter tool_name
            matching_adapter = next(
                (a for a in self.scanner_adapters if source_tool and (a.tool_name.lower() == source_tool or a.tool_name.lower().replace("-", "") == source_tool.replace("-", ""))),
                None,
            )

            # Backward-compatible fallback for rule_id prefix if source_tool not set
            if not matching_adapter and detector_id:
                matching_adapter = next(
                    (a for a in self.scanner_adapters if a.tool_name.lower() in detector_id.lower()),
                    None,
                )

            if source_tool == "repolens-python-correctness" and detector_kind == "static_scanner":
                resolved = replay_python_target(finding, manifest, original_repo_dir, patched_contents)
                finding_resolved_status = CheckStatus.PASSED if resolved else CheckStatus.FAILED
                finding_resolved_details = ("Independent source detector replay resolved the recorded targets; runtime behavior is not established."
                                            if resolved else "Independent source detector replay could not establish resolution.")
            elif matching_adapter:
                res = result_map.get(matching_adapter.tool_name)
                if res and res.status == ToolStatus.COMPLETED:
                    target_files = {ev.file_path.replace("\\", "/").lstrip("/") for ev in finding.evidences}
                    still_flagged = any(
                        (f.rule_id == detector_id or f.detector_id == detector_id)
                        and f.evidence.file_path.replace("\\", "/").lstrip("/") in target_files
                        for f in res.findings
                    )
                    if still_flagged:
                        finding_resolved_status = CheckStatus.FAILED
                        finding_resolved_details = f"Deterministic scanner '{res.tool}' still flags detector '{detector_id}' in {target_file}"
                    else:
                        finding_resolved_status = CheckStatus.PASSED
                        finding_resolved_details = f"Deterministic scanner '{res.tool}' verified detector '{detector_id}' is resolved"
                elif res and res.status == ToolStatus.UNAVAILABLE:
                    finding_resolved_status = CheckStatus.NEEDS_REVIEW
                    finding_resolved_details = f"Source scanner '{matching_adapter.tool_name}' unavailable locally to verify resolution"
                else:
                    finding_resolved_status = CheckStatus.FAILED
                    finding_resolved_details = f"Source scanner '{matching_adapter.tool_name}' failed during verification"

            elif source_tool == "route_contract" or detector_kind == "contract_matcher" or is_route_finding:
                finding_resolved_status = c7_status
                finding_resolved_details = c7_details

            elif source_tool == "repolens-secret" or detector_kind == "deterministic_secret" or "secret" in (finding.category or "").lower() or "secret" in finding.title.lower():
                finding_resolved_status = c11_status
                finding_resolved_details = "Secret detector verified secret was removed" if c11_status == CheckStatus.PASSED else "Secret still present"

            elif target_ev and target_ev.code_snippet and target_file in patched_contents:
                snippet_core = target_ev.code_snippet.strip()
                if len(snippet_core) > 10 and snippet_core in patched_contents[target_file]:
                    finding_resolved_status = CheckStatus.FAILED
                    finding_resolved_details = "Original defect snippet still present verbatim in patched file"
                else:
                    finding_resolved_status = CheckStatus.NEEDS_REVIEW
                    finding_resolved_details = "Defect snippet removed, but requires human verification (no automated rule detector)"

            record_check("check_9_finding_remediation", finding_resolved_status, finding_resolved_details)

            # =========================================================================
            # 12. No new deterministic HIGH/CRITICAL findings (Both-Sides Completed Only)
            # =========================================================================
            new_critical_found = False
            new_critical_details = "Zero new HIGH/CRITICAL deterministic issues introduced by patch"

            if not secrets_clean:
                new_critical_found = True
                new_critical_details = "Patch introduced new secret vulnerability (CRITICAL)"
            elif not syntax_clean:
                new_critical_found = True
                new_critical_details = "Patch introduced syntax corruption in source code (CRITICAL)"
            else:
                # Compare pre and post ONLY for scanners that completed on BOTH sides
                post_completed_adapters = [a for a in self.scanner_adapters if result_map.get(a.tool_name) and result_map[a.tool_name].status == ToolStatus.COMPLETED]
                if post_completed_adapters:
                    pre_scanner_tasks = [a.scan(original_repo_dir) for a in post_completed_adapters]
                    pre_scanner_results: List[ScannerResult] = await asyncio.gather(*pre_scanner_tasks, return_exceptions=False)
                    
                    pre_both_completed = {r.tool: r for r in pre_scanner_results if r.status == ToolStatus.COMPLETED}

                    pre_finding_keys = {
                        (f.tool, f.rule_id, f.evidence.file_path.replace("\\", "/").lstrip("/"), f.severity)
                        for tool_name, r in pre_both_completed.items()
                        for f in r.findings
                    }

                    new_high_crit_findings = [
                        f for tool_name in pre_both_completed.keys()
                        for f in result_map[tool_name].findings
                        if f.severity in (Severity.HIGH, Severity.CRITICAL)
                        and (f.tool, f.rule_id, f.evidence.file_path.replace("\\", "/").lstrip("/"), f.severity) not in pre_finding_keys
                    ]

                    if new_high_crit_findings:
                        new_critical_found = True
                        first_new = new_high_crit_findings[0]
                        new_critical_details = f"New {first_new.severity.value} finding introduced by patch: {first_new.title} ({first_new.rule_id or 'unknown'}) in {first_new.evidence.file_path}"

            c12_status = CheckStatus.FAILED if new_critical_found else CheckStatus.PASSED
            record_check("check_12_no_new_critical_findings", c12_status, new_critical_details)

        # Determine overall verification status
        critical_failed = not (
            val_report.is_valid
            and path_confined
            and no_binary
            and syntax_clean
            and secrets_clean
            and apply_succeeded
            and (c12_status == CheckStatus.PASSED)
        )

        has_explicit_failures = any(c.status == CheckStatus.FAILED for c in checks)
        has_unreviewed_or_unavailable = any(
            c.status in (CheckStatus.NEEDS_REVIEW, CheckStatus.UNAVAILABLE, CheckStatus.TIMEOUT, CheckStatus.NOT_EVALUATED)
            for c in checks
        )

        if critical_failed or has_explicit_failures:
            overall_status = VerificationStatus.FAILED
            explanation = f"Patch failed deterministic verification: {', '.join(checks_failed)}"
        elif has_unreviewed_or_unavailable:
            overall_status = VerificationStatus.NEEDS_REVIEW
            explanation = f"Patch passed core safety but flagged items requiring review/local tools: {', '.join(checks_failed)}"
        else:
            overall_status = VerificationStatus.PASSED
            explanation = "Patch passed all 12 deterministic safety, syntax, security, contract, and scanner verification checks."

        return PatchVerificationResult(
            patch_id=proposal.id,
            finding_id=finding.id,
            status=overall_status,
            syntax_valid=(apply_succeeded and syntax_clean),
            security_clean=secrets_clean,
            contract_aligned=(c7_status == CheckStatus.PASSED),
            target_finding_resolved=(finding_resolved_status == CheckStatus.PASSED),
            checks=checks,
            checks_passed=checks_passed,
            checks_failed=checks_failed,
            explanation=explanation,
        )

