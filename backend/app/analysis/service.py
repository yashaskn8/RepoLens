"""RepositoryIntelligenceService orchestrating deterministic ingestion, parsing, and static analysis."""

import asyncio
from collections.abc import Awaitable, Callable
import logging
from time import monotonic
from typing import Dict, List, Optional
from app.analysis.adapters import OSVScannerAdapter, SemgrepAdapter, TrivyAdapter
from app.analysis.base import BaseScannerAdapter
from app.analysis.core import analyze_core_repository, build_scan_causal_intelligence
from app.analysis.workflow_security import analyze_workflow_repository
from app.analysis.chainbrain import analyze_supply_chain_repository
from app.analysis.schemas import ScannerResult, ToolStatus
from app.analysis.store import EvidenceStore
from app.ingestion.manifest import build_manifest
from app.ingestion.schemas import RepositoryManifest
from app.execution.cooperative import check_stop_requested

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
        external_scanner_run: Callable[[], Awaitable[dict[str, ScannerResult]]] | None = None,
        on_stage: Callable[[str, float | None], None] | None = None,
        parallel_passive_checks: bool = False,
        tenant_id: Optional[str] = None,
    ) -> EvidenceStore:
        """Run structural ingestion parsing and all deterministic scanner adapters in parallel.

        Returns an initialized, queryable EvidenceStore.
        One scanner failure is recorded per-tool without falsely reporting a clean result.
        """
        def start_stage(stage: str) -> float:
            check_stop_requested()
            if on_stage is not None:
                on_stage(stage, None)
            return monotonic()

        def finish_stage(stage: str, started: float) -> None:
            check_stop_requested()
            if on_stage is not None:
                on_stage(stage, (monotonic() - started) * 1000)

        # 1. Deterministic AST parsing and manifest building (CPU-bound)
        started = start_stage("repository_index")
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

        finish_stage("repository_index", started)
        started = start_stage("external_scanners")
        # 2. Run deterministic scanners concurrently — use return_exceptions=True
        #    so one scanner failure does not cancel the others.
        scanner_results: Dict[str, ScannerResult] = {}
        if external_scanner_run is not None:
            scanner_results = await external_scanner_run()
        else:
            scanner_tasks = [adapter.scan(repo_dir) for adapter in self.scanner_adapters]
            raw_results = await asyncio.gather(*scanner_tasks, return_exceptions=True)
            for adapter, result_or_exc in zip(self.scanner_adapters, raw_results):
                if isinstance(result_or_exc, BaseException):
                    logger.error("Scanner %s raised unhandled exception: %s",
                                 adapter.tool_name, type(result_or_exc).__name__)
                    scanner_results[adapter.tool_name] = ScannerResult(
                        tool=adapter.tool_name, status=ToolStatus.FAILED,
                        error_message=f"Unhandled scanner exception ({type(result_or_exc).__name__}).",
                    )
                else:
                    scanner_results[result_or_exc.tool] = result_or_exc

        finish_stage("external_scanners", started)
        started = start_stage("core_analysis")
        # RepoLens-owned checks are always available and do not depend on an
        # external scanner executable or model provider.
        try:
            core_result = await asyncio.to_thread(
                analyze_core_repository, repo_dir, manifest, persistent_index=persistent_index,
            )
        except Exception as exc:
            logger.error("RepoLens core deterministic analysis failed", exc_info=exc)
            core_result = ScannerResult(
                tool="repolens-core",
                status=ToolStatus.FAILED,
                error_message="RepoLens core deterministic analysis failed.",
            )
        scanner_results[core_result.tool] = core_result
        finish_stage("core_analysis", started)
        if persistent_index is not None and persistent_index.stats.get("manifest_truncated"):
            # The active manifest bounds graph/context memory, not the scope of
            # independently attested single-file correctness proofs.
            from app.analysis.indexed_correctness import analyze_omitted_python
            started = start_stage("indexed_correctness")

            try:
                omitted = await asyncio.to_thread(analyze_omitted_python, persistent_index, manifest)
                omitted_cov = persistent_index.stats.get("omitted_python_correctness") or {}
                partial_note = None
                if omitted_cov.get("partial") or not omitted_cov.get("complete"):
                    partial_note = (
                        f"Partial omitted-file analysis: analyzed={omitted_cov.get('analyzed', 0)}, "
                        f"stop_reason={omitted_cov.get('stop_reason')}, "
                        f"deterministic_boundary={omitted_cov.get('deterministic_boundary')}, "
                        f"resume_cursor={omitted_cov.get('resume_cursor')}."
                    )
                scanner_results["repolens-indexed-correctness"] = ScannerResult(
                    tool="repolens-indexed-correctness", status=ToolStatus.COMPLETED,
                    findings=omitted, error_message=partial_note,
                )
            except Exception:
                logger.warning("Indexed correctness coverage unavailable")
                scanner_results["repolens-indexed-correctness"] = ScannerResult(
                    tool="repolens-indexed-correctness", status=ToolStatus.FAILED,
                    error_message="Indexed correctness analysis could not complete.",
                )

            finish_stage("indexed_correctness", started)

        async def workflow_check():
            try:
                return await asyncio.to_thread(analyze_workflow_repository, repo_dir)
            except Exception:
                logger.error("RepoLens workflow security inspection failed")
                return ScannerResult(tool="repolens-workflow-security", status=ToolStatus.FAILED,
                                     error_message="Workflow security inspection failed.")

        async def supply_check():
            try:
                return await asyncio.to_thread(
                    analyze_supply_chain_repository, repo_dir, manifest, persistent_index=persistent_index,
                )
            except Exception:
                logger.error("ChainBrain package risk analyzer failed (details withheld).")
                return ScannerResult(tool="chainbrain", status=ToolStatus.FAILED,
                                     error_message="ChainBrain package-risk analysis failed.")

        # Only the workflow inspection is independent of the index session.
        # The supply-chain analyzer remains the sole user of that session.
        # Do not overlap with external scanners or core/indexed analysis.
        if parallel_passive_checks:
            workflow_started = start_stage("workflow_security")
            supply_started = start_stage("supply_chain")
            async def timed(check):
                result = await check()
                return result, monotonic()
            pending = asyncio.gather(timed(workflow_check), timed(supply_check))
            try:
                (workflow_result, workflow_finished), (supply_result, supply_finished) = await asyncio.shield(pending)
            except asyncio.CancelledError:
                # Do not close the index or workspace while either owner still reads it.
                while not pending.done():
                    try:
                        await asyncio.shield(pending)
                    except asyncio.CancelledError:
                        continue
                raise
            check_stop_requested()
            if on_stage is not None:
                on_stage("workflow_security", (workflow_finished - workflow_started) * 1000)
                on_stage("supply_chain", (supply_finished - supply_started) * 1000)
        else:
            started = start_stage("workflow_security")
            workflow_result = await workflow_check()
            finish_stage("workflow_security", started)
            started = start_stage("supply_chain")
            supply_result = await supply_check()
            finish_stage("supply_chain", started)
        scanner_results[workflow_result.tool] = workflow_result
        scanner_results[supply_result.tool] = supply_result

        # 2b. Bounded deterministic compositional causal & semantic-flow intelligence (zero LLM)
        started = start_stage("causal_intelligence")
        causal_intelligence = None
        try:
            causal_intelligence = await asyncio.to_thread(
                build_scan_causal_intelligence, repo_dir, manifest, tenant_id=tenant_id,
            )
        except Exception:
            logger.warning("Bounded scan causal intelligence stage could not complete.")
            causal_intelligence = None
        finish_stage("causal_intelligence", started)

        # 3. Assemble unified EvidenceStore
        store = EvidenceStore(manifest=manifest, scanner_results=scanner_results)
        store.persistent_index = persistent_index
        store.causal_intelligence = causal_intelligence
        return store


# Default singleton instance
_default_intelligence_service: Optional[RepositoryIntelligenceService] = None


def get_intelligence_service() -> RepositoryIntelligenceService:
    """Return singleton RepositoryIntelligenceService instance."""
    global _default_intelligence_service
    if _default_intelligence_service is None:
        _default_intelligence_service = RepositoryIntelligenceService()
    return _default_intelligence_service
