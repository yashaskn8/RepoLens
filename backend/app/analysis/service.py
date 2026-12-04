"""RepositoryIntelligenceService orchestrating deterministic ingestion, parsing, and static analysis."""

import asyncio
import logging
from typing import Dict, List, Optional
from app.analysis.adapters import OSVScannerAdapter, SemgrepAdapter, TrivyAdapter
from app.analysis.base import BaseScannerAdapter
from app.analysis.core import analyze_core_repository
from app.analysis.workflow_security import analyze_workflow_repository
from app.analysis.chainbrain import analyze_supply_chain_repository
from app.analysis.schemas import ScannerResult, ToolStatus
from app.analysis.store import EvidenceStore
from app.ingestion.manifest import build_manifest
from app.ingestion.schemas import RepositoryManifest

logger = logging.getLogger(__name__)


class RepositoryIntelligenceService:
    """Orchestrates deterministic AST parsing and security scanners to produce unified EvidenceStore."""

    def __init__(self, scanner_adapters: Optional[List[BaseScannerAdapter]] = None):
        self.scanner_adapters: List[BaseScannerAdapter] = scanner_adapters or [
            SemgrepAdapter(),
            TrivyAdapter(),
            OSVScannerAdapter(),
        ]

    async def analyze_repository(
        self,
        repo_dir: str,
        repository_url: str,
        commit_hash: str,
        branch: Optional[str] = None,
        requested_branch: Optional[str] = None,
        resolved_branch_or_ref: Optional[str] = None,
        persistent_index=None,
    ) -> EvidenceStore:
        """Run structural ingestion parsing and all deterministic scanner adapters in parallel.

        Returns an initialized, queryable EvidenceStore.
        One scanner failure is recorded per-tool without falsely reporting a clean result.
        """
        # 1. Deterministic AST parsing and manifest building (CPU-bound)
        if persistent_index is not None:
            manifest = await asyncio.to_thread(persistent_index.build_manifest, branch=branch)
            manifest.requested_branch = requested_branch
            manifest.resolved_branch_or_ref = resolved_branch_or_ref
        else:
            manifest: RepositoryManifest = await asyncio.to_thread(
                build_manifest,
                repo_dir=repo_dir,
                repository_url=repository_url,
                commit_hash=commit_hash,
                branch=branch,
                requested_branch=requested_branch,
                resolved_branch_or_ref=resolved_branch_or_ref,
            )

        # 2. Run deterministic scanners concurrently — use return_exceptions=True
        #    so one scanner failure does not cancel the others.
        scanner_tasks = [adapter.scan(repo_dir) for adapter in self.scanner_adapters]
        raw_results = await asyncio.gather(*scanner_tasks, return_exceptions=True)

        scanner_results: Dict[str, ScannerResult] = {}
        for adapter, result_or_exc in zip(self.scanner_adapters, raw_results):
            if isinstance(result_or_exc, BaseException):
                # Unhandled exception from a scanner — record as FAILED, not clean.
                logger.error(
                    "Scanner %s raised unhandled exception: %s",
                    adapter.tool_name,
                    type(result_or_exc).__name__,
                )
                scanner_results[adapter.tool_name] = ScannerResult(
                    tool=adapter.tool_name,
                    status=ToolStatus.FAILED,
                    error_message=f"Unhandled scanner exception ({type(result_or_exc).__name__}).",
                )
            else:
                scanner_results[result_or_exc.tool] = result_or_exc

        # RepoLens-owned checks are always available and do not depend on an
        # external scanner executable or model provider.
        try:
            core_result = await asyncio.to_thread(analyze_core_repository, repo_dir, manifest)
        except Exception as exc:
            logger.error("RepoLens core deterministic analysis failed", exc_info=exc)
            core_result = ScannerResult(
                tool="repolens-core",
                status=ToolStatus.FAILED,
                error_message="RepoLens core deterministic analysis failed.",
            )
        scanner_results[core_result.tool] = core_result
        if persistent_index is not None and persistent_index.stats.get("manifest_truncated"):
            # The active manifest bounds graph/context memory, not the scope of
            # independently attested single-file correctness proofs.
            from app.analysis.indexed_correctness import analyze_omitted_python

            try:
                omitted = await asyncio.to_thread(analyze_omitted_python, persistent_index, manifest)
                coverage = persistent_index.stats["omitted_python_correctness"]
                limitation = None
                if not coverage["complete"]:
                    limitation = coverage["stop_reason"]
                    if limitation is None:
                        limitation = ("Excluded, unsupported or unavailable source"
                                      if persistent_index.stats.get("inventory_complete")
                                      else "Repository inventory incomplete")
                scanner_results["repolens-indexed-correctness"] = ScannerResult(
                    tool="repolens-indexed-correctness", status=ToolStatus.COMPLETED,
                    findings=omitted, coverage_limitation=limitation,
                )
            except Exception:
                logger.warning("Indexed correctness coverage unavailable")
                scanner_results["repolens-indexed-correctness"] = ScannerResult(
                    tool="repolens-indexed-correctness", status=ToolStatus.FAILED,
                    error_message="Indexed correctness analysis could not complete.",
                )

        # Passive GitHub Actions workflow checks use bounded read-only source inspection.
        # An incomplete workflow audit is never reported as a clean result.
        try:
            workflow_result = await asyncio.to_thread(analyze_workflow_repository, repo_dir)
        except Exception:
            logger.error("RepoLens workflow security inspection failed")
            workflow_result = ScannerResult(
                tool="repolens-workflow-security", status=ToolStatus.FAILED,
                error_message="Workflow security inspection failed.",
            )
        scanner_results[workflow_result.tool] = workflow_result

        # ChainBrain is a RepoLens-owned, no-network package risk analyzer.
        # Keep its status separate: incomplete metadata is INVALID_OUTPUT,
        # never silently counted as zero package risk.
        try:
            supply_result = await asyncio.to_thread(
                analyze_supply_chain_repository, repo_dir, manifest, persistent_index=persistent_index,
            )
        except Exception:
            logger.error("ChainBrain package risk analyzer failed (details withheld).")
            supply_result = ScannerResult(
                tool="chainbrain", status=ToolStatus.FAILED,
                error_message="ChainBrain package-risk analysis failed.",
            )
        scanner_results[supply_result.tool] = supply_result

        # 3. Assemble unified EvidenceStore
        store = EvidenceStore(manifest=manifest, scanner_results=scanner_results)
        store.persistent_index = persistent_index
        return store


# Default singleton instance
_default_intelligence_service: Optional[RepositoryIntelligenceService] = None


def get_intelligence_service() -> RepositoryIntelligenceService:
    """Return singleton RepositoryIntelligenceService instance."""
    global _default_intelligence_service
    if _default_intelligence_service is None:
        _default_intelligence_service = RepositoryIntelligenceService()
    return _default_intelligence_service
