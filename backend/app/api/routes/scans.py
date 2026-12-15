"""Scans API endpoints and asynchronous execution coordinator."""

import asyncio
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import shutil
from tempfile import TemporaryDirectory
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from sqlalchemy.orm import Session, selectinload
from sqlalchemy.orm.attributes import flag_modified

from app.agents.checkpointer import get_analysis_checkpointer
from app.agents.graph import run_analysis_workflow
from app.analysis.service import get_intelligence_service
from app.analysis.python_correctness import EXACT_REWRITES, CROSS_FILE_COROUTINE_DETECTOR
from app.analysis.chainbrain_explanations import explain_with_ai
from app.analysis.authority import compatibility_digest, runtime_authorities
from app.analysis.reuse import exact_reuse_key
from app.artifacts.scan_provenance import (
    publish_analysis_artifacts,
    publish_finding_provenance,
    publish_graph_artifacts,
    publish_repository_revision,
    publish_worker_snapshot,
    scan_policy_snapshot_id,
)
from app.api.dependencies import get_current_user, verify_csrf
from app.api.errors import require_acquisition_available
from app.api.event_cursor import MAX_EVENT_CURSOR, parse_event_cursor
from app.api.idempotency import idempotency_identity
from app.context.runtime import ScanIntelligenceRuntime
from app.core.config import get_settings
from app.execution.cooperative import check_stop_requested
from app.core.database import SessionLocal, get_db
from app.core.schema_readiness import missing_scan_storage_tables
from app.execution.application import (
    NewWorkPaused,
    WorkSubmissionService,
    deterministic_resource_id,
)
from app.execution.dispatcher import DurableWorkDispatcher
from app.execution.errors import IdempotencyConflict, LeaseLost
from app.execution.context import assert_current_claim
from app.execution.types import RequestBudget, ResourceProfile, WorkKind
from app.governance.taxonomy import FailureCode as GovernanceFailureCode, safe_failure
from app.governance.events import AuditLedger, DomainOutbox
from app.ingestion.clone import (
    InvalidRepositoryURLError,
    clone_repository,
    get_git_resolved_branch_or_ref,
    validate_github_url,
)
from app.ingestion.snapshot import get_snapshot_service
from app.models.finding import EvidenceModel, FindingModel
from app.models.scan import ScanModel
from app.schemas.auth import CurrentUser
from app.schemas.enums import FindingStatus, ScanStatus, Severity, UsageOperation, VerificationVerdict
from app.schemas.evidence import Evidence
from app.schemas.finding import Finding
from app.schemas.metadata import ModelExecutionMetadata
from app.schemas.scan import Scan, ScanCreate
from app.schemas.static_finding import ToolStatus
from app.schemas.workflow_event import WorkflowEventCreate, WorkflowEventType
from app.security.redaction import redact_secrets
from app.schemas.auth import get_user_id
from app.services.authorization_service import get_owned_scan_or_404
from app.services.finding_grounding import (
    canonicalize_repository_evidences,
    is_canonical_confirmed_finding,
)
from app.services.quota_service import check_and_increment_quota
from app.services.scan_reuse import (
    complete_scanner_observation,
    copy_exact_verified_findings,
    find_exact_reusable_scan,
)
from app.services.workflow_event_service import WorkflowEventService

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/scans", tags=["Scans"])


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _scan_request_budget() -> RequestBudget:
    settings = get_settings()
    return RequestBudget(
        max_wall_clock_seconds=settings.MAX_SCAN_DURATION_SECONDS,
        max_analyzer_seconds=settings.MAX_SCAN_DURATION_SECONDS,
        max_ai_calls=12,
        max_input_tokens=500_000,
        max_output_tokens=100_000,
        max_escalation_tier=2,
        max_retrieval_context_tokens=250_000,
    )


def _commit_scan_execution(db: Session, *, scan_id: str, tenant_id: str) -> None:
    """Fence scan-domain writes against the active durable-work lease."""
    assert_current_claim(
        work_kind="SCAN",
        resource_type="SCAN",
        resource_id=scan_id,
        tenant_id=tenant_id,
        required=get_settings().is_production,
        db=db,
    )
    db.commit()


def _scan_finding_counts(db: Session, scans: list[ScanModel]) -> dict[str, int]:
    commits = {scan.id: scan.commit_hash or "__missing_commit__" for scan in scans}
    counts = dict.fromkeys(commits, 0)
    if not counts:
        return counts

    candidate_findings = (
        db.query(FindingModel)
        .options(selectinload(FindingModel.evidences))
        .filter(
            FindingModel.scan_id.in_(list(commits)),
            FindingModel.verification_verdict == VerificationVerdict.CONFIRMED.value,
        )
        .yield_per(250)
    )
    for finding in candidate_findings:
        if is_canonical_confirmed_finding(
            finding,
            expected_commit_sha=commits[finding.scan_id],
        ):
            counts[finding.scan_id] += 1
    return counts


def _scan_resource(db: Session, scan_model: ScanModel, *, findings_count: int | None = None) -> Scan:
    if findings_count is None:
        findings_count = _scan_finding_counts(db, [scan_model])[scan_model.id]
    metadata = dict(scan_model.model_metadata) if isinstance(scan_model.model_metadata, dict) else {}
    if "adaptive_analysis" in metadata:
        from app.adaptive.presentation import adaptive_scan_view
        metadata["adaptive_analysis"] = adaptive_scan_view(
            metadata["adaptive_analysis"], owner_user_id=scan_model.owner_user_id,
            repository_url=scan_model.repository_url, revision=scan_model.commit_hash,
            completed=scan_model.status == ScanStatus.COMPLETED.value,
        )
    requested_branch = metadata.get("requested_branch")
    resolved_branch = metadata.get("resolved_branch_or_ref")
    return Scan(
        id=UUID(scan_model.id),
        repository_url=scan_model.repository_url,
        branch=scan_model.branch,
        requested_branch=requested_branch,
        resolved_branch_or_ref=resolved_branch or scan_model.branch,
        commit_hash=scan_model.commit_hash,
        commit_sha=scan_model.commit_hash,
        status=ScanStatus(scan_model.status),
        findings_count=findings_count,
        findings=[],
        # Scan metadata is an aggregate contract (coverage, graph, provenance,
        # scanners, and model usage), not a single model invocation. Returning
        # the stored structure preserves truthful PARTIAL/UNAVAILABLE state.
        model_metadata=metadata or None,
        created_at=scan_model.created_at,
        completed_at=scan_model.completed_at,
    )


async def execute_background_scan(
    scan_id: str,
    repo_url: str,
    branch: Optional[str],
    checkpoint_db_path: Optional[str] = None,
):
    """Asynchronously execute repository cloning, intelligence analysis, and durable multi-agent workflow."""
    db: Session = SessionLocal()
    workspace_dir: Optional[str] = None
    isolated_directory: TemporaryDirectory | None = None
    index_db = None
    persistent_index = None

    try:
        # 1. Update status to RUNNING and emit SCAN_STARTED
        scan_model = db.query(ScanModel).filter(ScanModel.id == scan_id).first()
        if not scan_model:
            return
        tenant_id = str(scan_model.owner_user_id or "legacy-local")
        scan_model.status = ScanStatus.RUNNING.value
        _commit_scan_execution(db, scan_id=scan_id, tenant_id=tenant_id)
        WorkflowEventService.emit(
            db=db,
            event=WorkflowEventCreate(
                event_type=WorkflowEventType.SCAN_STARTED,
                scan_id=UUID(scan_id),
                message="Repository clone and scan execution started",
                metadata_payload={"repository_url": repo_url, "branch": branch},
            ),
        )

        # 2. Materialize exact snapshot if commit_hash already exists (e.g. on resume), or clone safely
        snapshot_service = get_snapshot_service()
        requested_branch = branch
        resolved_branch = None

        isolated = None
        acquired = None
        settings = get_settings()
        if getattr(settings, "WORKER_EXECUTION_EXCHANGE", ""):
            from app.execution.isolated_scan import IsolatedScanExecution
            from app.execution.worker_admission_socket import WorkerBrokerClient

            isolated = IsolatedScanExecution(settings, WorkerBrokerClient(settings), scan_id=scan_id,
                                             tenant_id=tenant_id, repository=repo_url)
            isolated_directory = TemporaryDirectory(prefix="repolens-isolated-")
            root = Path(isolated_directory.name)
            isolated_path = root / "workspace"
            isolated_path.mkdir(mode=0o700)
            recorded_commit = scan_model.commit_hash
            exact_commit = recorded_commit if recorded_commit and recorded_commit != "unknown" else None
            acquired = await asyncio.to_thread(
                isolated.acquire, isolated_path, root / "source.zip",
                commit=exact_commit, branch=None if exact_commit is not None else branch,
            )
            workspace_dir, commit_sha = str(isolated_path), acquired.commit
            resolved_branch = requested_branch or f"HEAD@{commit_sha[:8]}"
            scan_model.commit_hash = commit_sha
            scan_model.branch = resolved_branch
        elif scan_model.commit_hash and scan_model.commit_hash != "unknown" and len(scan_model.commit_hash.strip()) == 40:
            workspace_dir = await asyncio.to_thread(
                snapshot_service.materialize_snapshot_from_metadata,
                repository_url=repo_url,
                commit_hash=scan_model.commit_hash,
                branch=branch,
            )
            commit_sha = scan_model.commit_hash
            resolved_branch = f"HEAD@{commit_sha[:8]}"
        else:
            workspace_dir, commit_sha = await asyncio.to_thread(
                clone_repository,
                repo_url=repo_url,
                branch=branch,
            )
            resolved_branch = get_git_resolved_branch_or_ref(workspace_dir)
            scan_model.commit_hash = commit_sha
            scan_model.branch = resolved_branch or requested_branch
            meta = dict(scan_model.model_metadata or {})
            meta.update({
                "requested_branch": requested_branch,
                "resolved_branch_or_ref": resolved_branch,
                "commit_sha": commit_sha,
            })
            scan_model.model_metadata = meta
            flag_modified(scan_model, "model_metadata")
            _commit_scan_execution(db, scan_id=scan_id, tenant_id=tenant_id)

        revision_artifact_id = publish_repository_revision(
            db,
            scan=scan_model,
            commit_sha=commit_sha,
            resolved_branch=resolved_branch or requested_branch,
        )
        revision_meta = dict(scan_model.model_metadata or {})
        revision_meta["repository_revision_artifact_id"] = revision_artifact_id
        if acquired is not None:
            revision_meta["source_snapshot_artifact_id"] = publish_worker_snapshot(
                db, scan=scan_model, path=acquired.archive, commit_sha=commit_sha,
                revision_artifact_id=revision_artifact_id, coverage=acquired.coverage,
            )
        scan_model.model_metadata = revision_meta
        flag_modified(scan_model, "model_metadata")
        _commit_scan_execution(db, scan_id=scan_id, tenant_id=tenant_id)

        # 3. Run deterministic intelligence service (manifest + scanners)
        WorkflowEventService.emit(
            db=db,
            event=WorkflowEventCreate(
                event_type=WorkflowEventType.STAGE_STARTED,
                scan_id=UUID(scan_id),
                stage="intelligence_analysis",
                commit_sha=commit_sha,
                message="Deterministic repository parsing and static scanner execution started",
            ),
        )

        service = get_intelligence_service()
        from app.indexing.persistent import IndexLimits, PersistentIndex
        # The catalog must use the scan's database, including tenant/test binds;
        # a global session factory can point at a different authority store.
        index_db = Session(bind=db.get_bind(), expire_on_commit=False)
        persistent_index = PersistentIndex(
            index_db, tenant_id=str(scan_model.owner_user_id or "legacy-local"),
            repository_url=repo_url, repo_dir=workspace_dir, commit_sha=commit_sha,
            limits=IndexLimits(
                max_files=get_settings().MAX_REPO_FILES,
                max_source_bytes=get_settings().MAX_TOTAL_SOURCE_BYTES,
                max_file_bytes=get_settings().MAX_FILE_SIZE_BYTES,
                max_seconds=get_settings().MAX_SCAN_DURATION_SECONDS * 0.75,
                max_database_bytes=get_settings().INDEX_MAX_DATABASE_BYTES,
                retention_seconds=get_settings().INDEX_RETENTION_SECONDS,
                gc_rows=get_settings().INDEX_GC_ROWS,
            ),
        )
        async def run_isolated_scanners():
            return await asyncio.to_thread(isolated.scan, acquired)

        def report_analysis_stage(stage: str, elapsed_ms: float | None) -> None:
            # Only stage boundaries, not per-file writes, to avoid amplifying
            # index/database contention. A finished stage is not a clean verdict.
            assert_current_claim(
                work_kind="SCAN", resource_type="SCAN", resource_id=scan_id,
                tenant_id=tenant_id, required=settings.is_production,
            )
            WorkflowEventService.emit(
                db=db,
                event=WorkflowEventCreate(
                    event_type=(WorkflowEventType.STAGE_STARTED if elapsed_ms is None
                                else WorkflowEventType.STAGE_COMPLETED),
                    scan_id=UUID(scan_id), commit_sha=commit_sha, stage=stage,
                    message=f"{stage.replace('_', ' ')} {'started' if elapsed_ms is None else 'finished'}",
                    metadata_payload={} if elapsed_ms is None else {"duration_ms": round(elapsed_ms, 1)},
                ),
            )

        evidence_store = await service.analyze_repository(
            repo_dir=workspace_dir,
            repository_url=repo_url,
            commit_hash=commit_sha,
            branch=resolved_branch or requested_branch,
            requested_branch=requested_branch,
            resolved_branch_or_ref=resolved_branch,
            persistent_index=persistent_index,
            on_stage=report_analysis_stage,
            tenant_id=tenant_id,
            **({"parallel_passive_checks": True} if get_settings().ANALYSIS_PARALLEL_PASSIVE_CHECKS else {}),
            **({"external_scanner_run": run_isolated_scanners} if isolated is not None else {}),
        )
        if evidence_store.persistent_index is persistent_index:
            persistent_index.pin(scan_id)

        # Build scanner summary and update scan metadata
        scanner_summary = []
        tool_events_to_emit = []
        for tool_name, result in (evidence_store.scanner_results or {}).items():
            findings_count = len(result.findings) if result.findings else 0
            if result.status == ToolStatus.COMPLETED:
                evt_type = WorkflowEventType.TOOL_COMPLETED
                msg = f"Deterministic scanner {tool_name} completed with {findings_count} findings"
            elif result.status == ToolStatus.UNAVAILABLE:
                evt_type = WorkflowEventType.TOOL_UNAVAILABLE
                msg = f"Deterministic scanner {tool_name} is unavailable on host"
            elif result.status == ToolStatus.TIMEOUT:
                evt_type = WorkflowEventType.TOOL_FAILED
                msg = f"Deterministic scanner {tool_name} timed out"
            elif result.status == ToolStatus.INVALID_OUTPUT:
                evt_type = WorkflowEventType.TOOL_FAILED
                msg = f"Deterministic scanner {tool_name} produced invalid output"
            else:
                evt_type = WorkflowEventType.TOOL_FAILED
                msg = f"Deterministic scanner {tool_name} failed execution"

            safe_reason = None
            if result.error_message:
                safe_reason = redact_secrets(str(result.error_message))[:512]

            safe_payload = {
                "status": result.status.value,
                "findings_count": findings_count,
            }
            if safe_reason:
                safe_payload["reason"] = safe_reason

            tool_events_to_emit.append(
                WorkflowEventCreate(
                    event_type=evt_type,
                    scan_id=UUID(scan_id),
                    stage="intelligence_analysis",
                    tool_name=tool_name,
                    commit_sha=commit_sha,
                    message=msg,
                    metadata_payload=safe_payload,
                )
            )

            scanner_summary.append({
                "tool": tool_name,
                "status": result.status.value,
                "findings_count": findings_count,
                "failure_reason": safe_reason,
                **({"isolated_execution": isolated.scanner_provenance[tool_name]}
                   if isolated is not None and tool_name in isolated.scanner_provenance else {}),
            })

        # Update scan metadata with analysis scope and scanner coverage
        meta = dict(scan_model.model_metadata or {})
        meta["scanner_coverage"] = scanner_summary
        # Adaptive knowledge never enters EvidenceStore or the finding verifier.
        settings = get_settings()
        if settings.ADAPTIVE_REGISTRY_DIRECTORY:
            from app.adaptive.scan_bridge import analyze_scan_advisories

            adaptive_cache_stats = {"hits": 0, "misses": 0}
            meta["adaptive_analysis"] = await asyncio.to_thread(
                analyze_scan_advisories,
                directory=settings.ADAPTIVE_REGISTRY_DIRECTORY,
                owner_user_id=scan_model.owner_user_id,
                workspace=workspace_dir,
                manifest=evidence_store.manifest,
                previous=meta.get("adaptive_analysis"),
                checkpoint_directory=settings.ADAPTIVE_CHECKPOINT_DIRECTORY,
                require_external_checkpoint=settings.is_production,
                collection_vocabulary=settings.ADAPTIVE_COLLECTION_VOCABULARY,
                multilingual_portfolio=settings.ADAPTIVE_MULTILINGUAL_PORTFOLIO_ENABLED,
                use_semantic_cache=settings.ADAPTIVE_SEMANTIC_CACHE_ENABLED,
                cache_stats=adaptive_cache_stats,
            )
            meta["adaptive_semantic_cache"] = {
                "enabled": bool(settings.ADAPTIVE_SEMANTIC_CACHE_ENABLED),
                "hits": int(adaptive_cache_stats.get("hits", 0)),
                "misses": int(adaptive_cache_stats.get("misses", 0)),
            }
        # Store bounded, purely deterministic risk signals separately from the
        # confirmed finding catalog. A heuristic signal is NOT verified malware.
        supply = (evidence_store.scanner_results or {}).get("chainbrain")
        if supply is not None:
            meta["supply_chain"] = {
                "tool": "chainbrain",
                "status": supply.status.value,
                "policy": "chainbrain.offline.v1",
                "total_signals": len(supply.findings),
                "items_truncated": len(supply.findings) > 60,
                "signals": [
                    {
                        "rule_id": item.rule_id,
                        "title": item.title[:220],
                        "description": item.description[:600],
                        "severity": item.severity.value,
                        "file_path": item.evidence.file_path,
                        "line_number": item.evidence.start_line,
                        "package": item.raw_details.get("package"),
                        "ecosystem": item.raw_details.get("ecosystem"),
                        "scope": item.raw_details.get("dependency_scope"),
                        "risk_score": item.raw_details.get("risk_score"),
                        "risk_score_kind": "heuristic_not_probability",
                    }
                    for item in supply.findings[:60]
                ] if supply.status == ToolStatus.COMPLETED else [],
                "maintainer_reputation": "not_evaluated",
                "registry_metadata": "not_evaluated",
                "ai_explanation": "not_requested",
                "warning": (
                    None if supply.status == ToolStatus.COMPLETED
                    else "The offline package assessment was incomplete; absence of signals is not evidence of safety."
                ),
            }
        if evidence_store.persistent_index is persistent_index:
            meta["index_coverage"] = dict(persistent_index.stats)
        if evidence_store.causal_intelligence is not None:
            meta["causal_intelligence"] = evidence_store.causal_intelligence
            # Share verified scan-level compositional facts into the revision-bound fact store
            # so downstream causal investigations and Repository Chat reuse them without blind rediscovery.
            try:
                from app.services.causal_investigation import record_revision_facts
                snap_key = (
                    str(persistent_index.snapshot().id)
                    if (evidence_store.persistent_index is persistent_index and persistent_index is not None)
                    else commit_sha
                )
                ci = evidence_store.causal_intelligence
                record_revision_facts(
                    snap_key,
                    commit_sha,
                    {
                        "scan_causal_conclusions": list(ci.get("admitted_conclusions") or ()),
                        "scan_semantic_flows": list(ci.get("semantic_flows") or ()),
                        "disproved_sites": {
                            (d["code"], d["path"], int(d["line"]))
                            for d in (ci.get("disprovals") or ())
                            if isinstance(d, dict) and d.get("code") and d.get("path") and isinstance(d.get("line"), int)
                        },
                    },
                    tenant_id=tenant_id,
                    repository_url=repo_url,
                )
            except Exception:
                pass
        if evidence_store.manifest.analysis_scope:
            meta["analysis_scope"] = evidence_store.manifest.analysis_scope.model_dump()
        if evidence_store.manifest.languages:
            meta["languages"] = evidence_store.manifest.languages
        if evidence_store.manifest.frameworks:
            meta["frameworks"] = [f.name for f in evidence_store.manifest.frameworks]
        artifact_projection = publish_analysis_artifacts(
            db,
            scan=scan_model,
            commit_sha=commit_sha,
            revision_artifact_id=revision_artifact_id,
            scanner_summary=scanner_summary,
            manifest_summary={
                "total_files": evidence_store.manifest.total_files,
                "total_size_bytes": evidence_store.manifest.total_size_bytes,
                "languages": evidence_store.manifest.languages,
                "frameworks": [f.name for f in (evidence_store.manifest.frameworks or [])],
                "analysis_scope": (
                    evidence_store.manifest.analysis_scope.model_dump(mode="json")
                    if evidence_store.manifest.analysis_scope
                    else None
                ),
            },
        )
        meta.update(artifact_projection)
        meta["artifact_lineage"] = [
            artifact_projection["repository_revision_artifact_id"],
            artifact_projection["analyzer_run_artifact_id"],
            artifact_projection["coverage_artifact_id"],
            *artifact_projection["scanner_artifact_ids"].values(),
        ]
        scan_model.model_metadata = meta
        flag_modified(scan_model, "model_metadata")
        _commit_scan_execution(db, scan_id=scan_id, tenant_id=tenant_id)

        # Emit tool events and stage completion independently
        for tool_event in tool_events_to_emit:
            WorkflowEventService.emit(db=db, event=tool_event)

        WorkflowEventService.emit(
            db=db,
            event=WorkflowEventCreate(
                event_type=WorkflowEventType.STAGE_COMPLETED,
                scan_id=UUID(scan_id),
                stage="intelligence_analysis",
                commit_sha=commit_sha,
                message="Deterministic static scanners completed",
                metadata_payload={"total_files": evidence_store.manifest.total_files},
            ),
        )

        # 4. Assemble canonical ScanIntelligenceRuntime from EvidenceStore
        runtime = await ScanIntelligenceRuntime.build(
            evidence_store=evidence_store,
            repo_dir=workspace_dir,
            prefer_complete_graph=True,
        )
        graph_data = runtime.repository_graph.to_domain_data()
        graph_projection = publish_graph_artifacts(
            db,
            scan=scan_model,
            commit_sha=commit_sha,
            revision_artifact_id=revision_artifact_id,
            analyzer_artifact_id=artifact_projection["analyzer_run_artifact_id"],
            graph_data=graph_data,
        )
        graph_meta = dict(scan_model.model_metadata or {})
        graph_meta.update(graph_projection)
        graph_meta["graph_coverage"] = graph_data.coverage
        graph_meta["graph_complete"] = bool(graph_data.complete)
        graph_meta["complete_scanner_observation"] = complete_scanner_observation(evidence_store.scanner_results)
        if graph_data.contract_report is not None:
            graph_meta["route_contract_coverage"] = graph_data.contract_report.model_dump(mode="json")
        authority_values = runtime_authorities(
            repository_url=repo_url,
            commit_sha=commit_sha,
            tenant_id=tenant_id,
            policy_snapshot_id=scan_policy_snapshot_id(db, scan_model),
            scanner_summary=scanner_summary,
        )
        graph_meta["analysis_authority_fingerprint"] = exact_reuse_key(
            tenant_id=tenant_id,
            repository_id=authority_values.get("repository"),
            commit_sha=commit_sha,
            authorities=authority_values,
        )
        graph_meta["analysis_compatibility_fingerprint"] = compatibility_digest(authority_values)
        graph_meta["analysis_authorities"] = authority_values
        graph_meta["artifact_lineage"] = [
            *(graph_meta.get("artifact_lineage") or []),
            graph_projection["symbol_index_artifact_id"],
            graph_projection["contract_artifact_id"],
        ]
        scan_model.model_metadata = graph_meta
        flag_modified(scan_model, "model_metadata")
        _commit_scan_execution(db, scan_id=scan_id, tenant_id=tenant_id)

        # Exact immutable analysis reuse is checked only after the canonical
        # commit, scanner, graph, and authority fingerprints are known.  A
        # miss falls through to the normal workflow; a hit copies only
        # previously confirmed, attested findings and performs zero model work.
        authority_fingerprint = graph_meta.get("analysis_authority_fingerprint")
        reusable_scan = find_exact_reusable_scan(
            db,
            tenant_id=tenant_id,
            repository_url=repo_url,
            commit_sha=commit_sha,
            authority_fingerprint=authority_fingerprint,
            exclude_scan_id=scan_id,
            target_scan=scan_model,
        )
        if reusable_scan is not None and authority_fingerprint:
            copied_count = copy_exact_verified_findings(
                db,
                source_scan=reusable_scan,
                target_scan=scan_model,
                authority_fingerprint=authority_fingerprint,
            )
            graph_meta["exact_analysis_reuse"] = {
                "reused": True,
                "origin_scan_id": reusable_scan.id,
                "commit_sha": commit_sha,
                "authority_fingerprint": authority_fingerprint,
                "copied_verified_findings": copied_count,
                "remote_provider_calls": 0,
            }
            # Carry the source's recorded architecture and verification coverage;
            # the reuse path did not run the specialists again.
            source_meta = reusable_scan.model_metadata or {}
            for key in ("architecture_overview", "architecture_intelligence", "languages", "frameworks", "candidate_selection_coverage", "index_authority", "unresolved_verification"):
                if key in source_meta:
                    graph_meta[key] = source_meta[key]
            graph_meta["workflow_completion_status"] = "COMPLETED"
            graph_meta["verification_summary"] = {
                "canonical_confirmed_findings": copied_count,
                "excluded_noncanonical_findings": 0,
            }
            graph_meta["ai_cloud_budget"] = {
                "used_cloud_calls": 0,
                "used_cloud_tokens": 0,
                "exhausted": False,
                "reuse": True,
            }
            if settings.AI_EXECUTION_MODE == "DETERMINISTIC":
                from app.agent_runtime.deterministic_harness import build_agent_report
                from app.agent_runtime.execution_authority import scan_execution_authority
                graph_meta["deterministic_agent_report"] = build_agent_report(
                    {"status": "COMPLETED", "model_executions": []},
                    evidence_store.scanner_results, graph_meta,
                    graph=graph_data, scan_id=scan_id, commit_sha=commit_sha,
                    reused_from_scan_id=str(reusable_scan.id),
                    execution_authority=scan_execution_authority(db, scan_id=scan_id, tenant_id=tenant_id),
                )
            scan_model.model_metadata = graph_meta
            scan_model.status = ScanStatus.COMPLETED.value
            scan_model.completed_at = _utc_now()
            flag_modified(scan_model, "model_metadata")
            _commit_scan_execution(db, scan_id=scan_id, tenant_id=tenant_id)
            WorkflowEventService.emit(
                db=db,
                event=WorkflowEventCreate(
                    event_type=WorkflowEventType.SCAN_COMPLETED,
                    scan_id=UUID(scan_id),
                    commit_sha=commit_sha,
                    message="Exact verified analysis reused for immutable repository commit",
                    metadata_payload={
                        "reuse": "exact",
                        "origin_scan_id": reusable_scan.id,
                        "remote_provider_calls": 0,
                    },
                ),
            )
            return

        # 5. Run durable LangGraph multi-agent analysis workflow using the configured saver
        WorkflowEventService.emit(
            db=db,
            event=WorkflowEventCreate(
                event_type=WorkflowEventType.STAGE_STARTED,
                scan_id=UUID(scan_id),
                stage="multi_agent_workflow",
                commit_sha=commit_sha,
                message="LangGraph multi-agent analysis workflow started",
            ),
        )
        _commit_scan_execution(db, scan_id=scan_id, tenant_id=tenant_id)

        async with get_analysis_checkpointer(
            db_path=checkpoint_db_path,
            state_profile="analysis",
        ) as checkpointer:
            final_state = await run_analysis_workflow(
                evidence_store=evidence_store,
                scan_id=scan_id,
                repo_dir=workspace_dir,
                checkpointer=checkpointer,
                resume_if_exists=True,
                context_engine=runtime.context_engine,
                repository_graph=runtime.repository_graph,
                tenant_id=tenant_id,
            )

        WorkflowEventService.emit(
            db=db,
            event=WorkflowEventCreate(
                event_type=WorkflowEventType.STAGE_COMPLETED,
                scan_id=UUID(scan_id),
                stage="multi_agent_workflow",
                commit_sha=commit_sha,
                message="LangGraph multi-agent analysis workflow completed",
            ),
        )
        _commit_scan_execution(db, scan_id=scan_id, tenant_id=tenant_id)

        # 6. Check for terminal workflow failure and incompatible model provenance.
        if settings.AI_EXECUTION_MODE == "DETERMINISTIC":
            from app.agent_runtime.deterministic_harness import inference_evidence_conflicts
            if inference_evidence_conflicts(final_state):
                final_state = {**final_state, "status": "FAILED", "errors": [
                    "Deterministic execution contains incompatible model provenance."],
                }
        if final_state.get("status") == "FAILED":
            scan_model.status = ScanStatus.FAILED.value
            scan_model.completed_at = _utc_now()
            errors = final_state.get("errors", [])
            existing_meta = dict(scan_model.model_metadata or {})
            existing_meta["error"] = "; ".join(errors) if errors else "Terminal workflow failure"
            scan_model.model_metadata = existing_meta
            flag_modified(scan_model, "model_metadata")
            _commit_scan_execution(db, scan_id=scan_id, tenant_id=tenant_id)
            WorkflowEventService.emit(
                db=db,
                event=WorkflowEventCreate(
                    event_type=WorkflowEventType.SCAN_FAILED,
                    scan_id=UUID(scan_id),
                    commit_sha=commit_sha,
                    message="Terminal workflow failure",
                    metadata_payload={"errors": errors},
                ),
            )
            return

        # 7. Persist verified findings into database (idempotent, no duplicates on resume)
        from app.services.detector_publication import DetectorPublicationIndex
        detector_publication = DetectorPublicationIndex(
            evidence_store.all_findings, getattr(graph_data.contract_report, "matches", []) or [], UUID(scan_id),
        )
        existing_finding_models = (db.query(FindingModel)
            .options(selectinload(FindingModel.evidences))
            .filter(FindingModel.scan_id == scan_id).all())
        existing_findings_by_id = {str(existing.id): existing for existing in existing_finding_models}
        existing_finding_ids = set(existing_findings_by_id)
        existing_canonical_findings = [
            existing for existing in existing_finding_models
            if is_canonical_confirmed_finding(existing, expected_commit_sha=commit_sha)
        ]
        existing_canonical_count = len(existing_canonical_findings)
        raw_verified_findings = list(final_state.get("verified_findings", []) or [])
        newly_persisted_findings: list[Finding] = []
        excluded_candidate_keys: set[str] = set()
        deepresolve_proof_attempts = 0
        for index, item in enumerate(raw_verified_findings):
            check_stop_requested()
            try:
                f = Finding.model_validate(item) if isinstance(item, dict) else item
                verdict = getattr(f.verification_verdict, "value", f.verification_verdict)
                if not detector_publication.supports(f):
                    excluded_candidate_keys.add(str(f.id))
                    continue
                canonical_evidences = canonicalize_repository_evidences(
                    repo_dir=workspace_dir,
                    commit_sha=commit_sha,
                    manifest=evidence_store.manifest,
                    evidences=f.evidences,
                    persistent_index=persistent_index,
                    tenant_id=tenant_id,
                )
            except (TypeError, ValueError, OSError):
                candidate_id = item.get("id") if isinstance(item, dict) else getattr(item, "id", None)
                excluded_candidate_keys.add(str(candidate_id or f"invalid:{index}"))
                continue

            # The workflow's list name is not an authority boundary.  Only an
            # explicit CONFIRMED verdict with source re-read from the exact
            # repository snapshot can enter canonical persistence.
            if str(verdict or "").upper() != VerificationVerdict.CONFIRMED.value or not canonical_evidences:
                excluded_candidate_keys.add(str(f.id))
                continue
            if f.detector_kind in {"static_scanner", "deterministic_secret", "contract_matcher"} and len(canonical_evidences) != len(f.evidences):
                excluded_candidate_keys.add(str(f.id))
                continue
            if f.detector_id == CROSS_FILE_COROUTINE_DETECTOR and (
                len(canonical_evidences) != len(f.evidences)
                or len({ev.file_path for ev in canonical_evidences}) < 2
            ):
                excluded_candidate_keys.add(str(f.id))
                continue
            f.evidences = canonical_evidences

            if str(f.id) in existing_finding_ids:
                if not is_canonical_confirmed_finding(
                    existing_findings_by_id[str(f.id)],
                    expected_commit_sha=commit_sha,
                ):
                    excluded_candidate_keys.add(str(f.id))
                continue

            source_proof = None
            from app.services.source_review import causal_investigation_allowed
            if (causal_investigation_allowed(settings)
                    and persistent_index is not None and deepresolve_proof_attempts < 32
                    and len(f.evidences) >= 1):
                from app.agent_runtime.deepresolve_source_proof import from_index, eligible_source_path
                if eligible_source_path(f.evidences[0].file_path):
                    deepresolve_proof_attempts += 1
                    source_proof = from_index(persistent_index, f, tenant=tenant_id,
                                              repository_url=repo_url, revision=commit_sha)

            provenance = publish_finding_provenance(
                db,
                scan=scan_model,
                commit_sha=commit_sha,
                revision_artifact_id=revision_artifact_id,
                analyzer_artifact_id=artifact_projection["analyzer_run_artifact_id"],
                finding=f,
                **({"deepresolve_source_proof": source_proof} if source_proof is not None else {}),
            )

            sev_val = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
            stat_val = f.status.value if hasattr(f.status, "value") else str(f.status)
            verdict_val = None
            if f.verification_verdict is not None:
                verdict_val = f.verification_verdict.value if hasattr(f.verification_verdict, "value") else str(f.verification_verdict)

            finding_metadata = (
                f.model_metadata.model_dump(mode="json")
                if f.model_metadata and hasattr(f.model_metadata, "model_dump")
                else (dict(f.model_metadata) if isinstance(f.model_metadata, dict) else {})
            )
            if "model_name" in finding_metadata:
                extra_metadata = dict(finding_metadata.get("extra_metadata") or {})
                extra_metadata["provenance"] = provenance
                finding_metadata["extra_metadata"] = extra_metadata
            else:
                finding_metadata["provenance"] = provenance
                if f.detector_id in EXACT_REWRITES and f.scanner_observation:
                    finding_metadata["rewrite_source_sha256"] = f.scanner_observation.get("rewrite_source_sha256")

            finding_model = FindingModel(
                id=str(f.id),
                scan_id=scan_id,
                title=f.title,
                description=f.description,
                severity=sev_val,
                status=stat_val,
                rule_id=f.rule_id,
                category=f.category,
                mitigation_guidance=f.mitigation_guidance,
                verification_verdict=verdict_val,
                verification_reason=f.verification_reason,
                source_tool=getattr(f, "source_tool", None),
                detector_id=getattr(f, "detector_id", None),
                detector_kind=getattr(f, "detector_kind", None),
                model_metadata=finding_metadata,
            )

            for ev in f.evidences:
                if isinstance(ev, dict):
                    ev_id = str(ev.get("id") or uuid4())
                    ev_fp = ev.get("file_path", "")
                    ev_sl = ev.get("start_line")
                    ev_el = ev.get("end_line")
                    ev_cs = ev.get("code_snippet")
                    ev_cn = ev.get("context_notes")
                else:
                    ev_id = str(ev.id)
                    ev_fp = ev.file_path
                    ev_sl = ev.start_line
                    ev_el = ev.end_line
                    ev_cs = ev.code_snippet
                    ev_cn = ev.context_notes

                ev_model = EvidenceModel(
                    id=ev_id,
                    finding_id=str(f.id),
                    file_path=ev_fp,
                    start_line=ev_sl,
                    end_line=ev_el,
                    code_snippet=ev_cs,
                    context_notes=ev_cn,
                )
                finding_model.evidences.append(ev_model)

            db.add(finding_model)
            newly_persisted_findings.append(f)
            finding_state_digest = hashlib.sha256(json.dumps(
                {
                    "finding_id": str(f.id),
                    "scan_id": scan_id,
                    "severity": sev_val,
                    "status": stat_val,
                    "verification_verdict": verdict_val,
                    "finding_artifact_id": provenance["finding_artifact_id"],
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")).hexdigest()
            AuditLedger.append(
                db,
                tenant_id=str(scan_model.owner_user_id or "legacy-local"),
                actor_id=scan_model.owner_user_id,
                event_type="FINDING_VALIDATED",
                resource_type="FINDING",
                resource_id=str(f.id),
                state_digest=finding_state_digest,
                payload={
                    "scan_id": scan_id,
                    "verification_verdict": verdict_val,
                    "finding_artifact_id": provenance["finding_artifact_id"],
                },
            )
            DomainOutbox.append(
                db,
                tenant_id=str(scan_model.owner_user_id or "legacy-local"),
                aggregate_type="FINDING",
                aggregate_id=str(f.id),
                event_type="FINDING_VALIDATED",
                deduplication_key=f"finding:{f.id}:validated",
                payload={
                    "scan_id": scan_id,
                    "finding_artifact_id": provenance["finding_artifact_id"],
                },
            )

        unresolved_count = 0
        unresolved_observations = []
        unresolved_identities = set()
        for index, item in enumerate(final_state.get("rejected_findings", []) or []):
            check_stop_requested()
            if isinstance(item, dict):
                candidate_id = item.get("finding_id") or item.get("id")
                if item.get("verdict") == "POSSIBLE":
                    # Only collapse identical localized observations or exact
                    # advisory/package identities; unknown locators remain distinct.
                    locator = item.get("start_line")
                    package = item.get("package_identity")
                    identity = tuple(str(value or "")[:512] for value in (
                        item.get("source_tool"), item.get("detector_id"),
                        item.get("file_path"), locator, item.get("end_line"),
                        package, item.get("package_version"),
                    ))
                    if (locator is not None or package) and item.get("source_tool") and item.get("detector_id"):
                        if identity in unresolved_identities:
                            excluded_candidate_keys.add(str(candidate_id or f"diagnostic:{index}"))
                            continue
                        unresolved_identities.add(identity)
                    unresolved_count += 1
                    if len(unresolved_observations) < 100:
                        unresolved_observations.append({
                            key: redact_secrets(str(item.get(key) or ""))[:512]
                            for key in ("title", "file_path", "reason", "source_tool",
                                        "detector_id", "reported_severity", "category", "package_identity", "package_version",
                                        "start_line", "end_line", "contextual_priority", "advisory_range_state")
                        })
            else:
                candidate_id = getattr(item, "finding_id", None) or getattr(item, "id", None)
            excluded_candidate_keys.add(str(candidate_id or f"diagnostic:{index}"))

        # 8. Mark scan COMPLETED and preserve merged metadata
        scan_model.status = ScanStatus.COMPLETED.value
        scan_model.completed_at = _utc_now()
        existing_meta = dict(scan_model.model_metadata or {})
        existing_meta.update({
            "workflow_completion_status": final_state.get("status"),
            "architecture_overview": final_state.get("architecture_overview"),
            "languages": final_state.get("languages", {}),
            "frameworks": final_state.get("frameworks", []),
            "total_files": evidence_store.manifest.total_files,
            "total_size_bytes": evidence_store.manifest.total_size_bytes,
            "analysis_scope": evidence_store.manifest.analysis_scope.model_dump() if getattr(evidence_store.manifest, "analysis_scope", None) else None,
            "ai_admission": final_state.get("ai_admission", {}),
            "ai_cloud_budget": final_state.get("ai_cloud_budget", {}),
            "verification_summary": {
                "canonical_confirmed_findings": existing_canonical_count + len(newly_persisted_findings),
                "excluded_noncanonical_findings": len(excluded_candidate_keys),
            },
            "unresolved_verification": {
                "count": unresolved_count,
                "observations": unresolved_observations,
                "truncated": unresolved_count > len(unresolved_observations),
            },
        })
        workflow_summary = final_state.get("manifest_summary") or {}
        for coverage_key in ("candidate_selection_coverage", "index_authority", "graph_coverage", "architecture_intelligence"):
            if coverage_key in workflow_summary:
                existing_meta[coverage_key] = workflow_summary[coverage_key]
        if persistent_index is not None:
            # Include budget exhaustion discovered during reasoning/verification,
            # not only the earlier indexing-stage snapshot.
            existing_meta["index_coverage"] = dict(persistent_index.stats)
            existing_meta["retrieval_coverage"] = dict(persistent_index.query_coverage)
        if settings.AI_EXECUTION_MODE == "DETERMINISTIC":
            from app.agent_runtime.deterministic_harness import build_agent_report
            from app.agent_runtime.execution_authority import scan_execution_authority
            existing_meta["deterministic_agent_report"] = build_agent_report(
                final_state, evidence_store.scanner_results, existing_meta,
                graph=graph_data, scan_id=scan_id, commit_sha=commit_sha,
                execution_authority=scan_execution_authority(db, scan_id=scan_id, tenant_id=tenant_id),
                canonical_facts=existing_canonical_findings + newly_persisted_findings,
            )
        scan_model.model_metadata = existing_meta
        flag_modified(scan_model, "model_metadata")
        _commit_scan_execution(db, scan_id=scan_id, tenant_id=tenant_id)

        # Findings already committed under the execution fence. Persist their
        # operational notifications in bounded batches, before the terminal event.
        finding_notifications = []
        for f in newly_persisted_findings:
            sev_val = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
            finding_notifications.append(WorkflowEventCreate(
                event_type=WorkflowEventType.FINDING_CONFIRMED,
                scan_id=UUID(scan_id),
                finding_id=UUID(str(f.id)),
                commit_sha=commit_sha,
                message=f"Confirmed grounded finding: {f.title} ({sev_val})",
                metadata_payload={"severity": sev_val, "category": f.category, "source_tool": getattr(f, "source_tool", None)},
            ))
        emitted_finding_notifications = WorkflowEventService.emit_scan_finding_batch(db, finding_notifications)

        WorkflowEventService.emit(
            db=db,
            event=WorkflowEventCreate(
                event_type=WorkflowEventType.SCAN_COMPLETED,
                scan_id=UUID(scan_id),
                commit_sha=commit_sha,
                message="Scan completed successfully",
                metadata_payload={
                    "findings_count": existing_canonical_count + len(newly_persisted_findings),
                    "excluded_noncanonical_findings": len(excluded_candidate_keys),
                    "finding_notifications_persisted": emitted_finding_notifications,
                    "finding_notifications_expected": len(finding_notifications),
                },
            ),
        )

    except (LeaseLost, asyncio.CancelledError):
        db.rollback()
        raise
    except Exception as exc:
        # Commit the terminal state separately from any incomplete stage writes.
        db.rollback()
        failure = safe_failure(exc, default=GovernanceFailureCode.INTERNAL_INVARIANT_VIOLATION)
        logger.error("Scan %s failed (%s)", scan_id, failure.code.value, exc_info=True)
        try:
            scan_model = db.query(ScanModel).filter(ScanModel.id == scan_id).first()
            if scan_model:
                scan_model.status = ScanStatus.FAILED.value
                scan_model.completed_at = _utc_now()
                meta = dict(scan_model.model_metadata or {})
                meta["failure_code"] = failure.code.value
                meta["failure_message"] = failure.message
                scan_model.model_metadata = meta
                flag_modified(scan_model, "model_metadata")
                _commit_scan_execution(db, scan_id=scan_id, tenant_id=tenant_id)
                WorkflowEventService.emit(
                    db=db,
                    event=WorkflowEventCreate(
                        event_type=WorkflowEventType.SCAN_FAILED,
                        scan_id=UUID(scan_id),
                        message=f"Scan execution failed: {failure.message}",
                        metadata_payload={"failure_code": failure.code.value},
                    ),
                )
        except Exception:
            pass
    finally:
        if persistent_index is not None:
            persistent_index.close()
        if index_db is not None:
            index_db.close()
        db.close()
        # Clean up temporary workspace directory
        if isolated_directory is not None:
            isolated_directory.cleanup()
        elif workspace_dir and os.path.exists(workspace_dir):
            shutil.rmtree(workspace_dir, ignore_errors=True)




@router.post("/{scan_id}/supply-chain/signals/{signal_index}/explain")
async def explain_chainbrain_signal(
    scan_id: str,
    signal_index: int,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
    _csrf: None = Depends(verify_csrf),
    db: Session = Depends(get_db),
):
    """One opt-in narrative for an owned, previously recorded risk signal.

    The client never supplies prompts, scores, URLs or package metadata.
    A failed model request retains the original deterministic evidence.
    """
    scan = get_owned_scan_or_404(db, scan_id, current_user)
    if not get_settings().CHAINBRAIN_AI_EXPLANATIONS_ENABLED:
        raise HTTPException(
            status_code=503,
            detail={
                "error_code": "CHAINBRAIN_AI_DISABLED",
                "message": "AI explanations are disabled in this deployment.",
            },
        )
    if scan.status != ScanStatus.COMPLETED.value:
        raise HTTPException(
            status_code=409,
            detail={"error_code": "SCAN_NOT_COMPLETED", "message": "The scan is not complete."},
        )
    metadata = scan.model_metadata if isinstance(scan.model_metadata, dict) else {}
    report = metadata.get("supply_chain")
    if not isinstance(report, dict) or report.get("status") != ToolStatus.COMPLETED.value:
        raise HTTPException(
            status_code=409,
            detail={"error_code": "CHAINBRAIN_INCOMPLETE", "message": "Package risk assessment is incomplete."},
        )
    signals = report.get("signals")
    if (
        not isinstance(signals, list) or not 0 <= signal_index < min(len(signals), 60)
        or not isinstance(signals[signal_index], dict)
    ):
        raise HTTPException(
            status_code=404,
            detail={"error_code": "SIGNAL_NOT_FOUND", "message": "Risk signal not found."},
        )
    signal = signals[signal_index]
    # Durable daily user quota applies before any external model call.
    check_and_increment_quota(db, current_user.id, UsageOperation.CHAINBRAIN_AI_EXPLAIN.value)
    db.commit()
    result = await explain_with_ai(
        signal,
        tenant_id=current_user.id,
        request_id=getattr(request.state, "request_id", str(uuid4())),
    )
    return result

@router.post("", response_model=Scan, status_code=status.HTTP_202_ACCEPTED)
async def create_scan(
    payload: ScanCreate,
    request: Request,
    response: Response,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    current_user: CurrentUser = Depends(get_current_user),
    _csrf: None = Depends(verify_csrf),
    db: Session = Depends(get_db),
) -> Scan:
    """Initiate a new repository scan asynchronously, returning scan ID immediately."""
    # Validate before consuming quota or creating an idempotency identity.
    try:
        normalized_url = validate_github_url(payload.repository_url)
    except InvalidRepositoryURLError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid repository URL: {str(exc)}",
        )

    if missing_scan_storage_tables(db):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "error_code": "DATABASE_MIGRATION_REQUIRED",
                "message": (
                    "Repository analysis storage is not ready. "
                    "Apply database migrations and restart RepoLens."
                ),
            },
        )

    req_branch = payload.requested_branch if payload.requested_branch is not None else payload.branch
    raw_commit = payload.commit_sha if payload.commit_sha is not None else payload.commit_hash
    req_commit: Optional[str] = None
    if raw_commit is not None and raw_commit.strip():
        cleaned_commit = raw_commit.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{40}", cleaned_commit):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid commit_sha: must be an exact 40-character hexadecimal SHA-1 hash.",
            )
        req_commit = cleaned_commit
    external_identity = idempotency_identity(
        "scan-create",
        idempotency_key,
        maximum=get_settings().IDEMPOTENCY_KEY_MAX_LENGTH,
    )
    scan_id = (
        deterministic_resource_id(current_user.id, "scan", external_identity)
        if external_identity
        else str(uuid4())
    )
    request_payload = {"repository_url": normalized_url, "branch": req_branch}
    if req_commit:
        request_payload["commit_sha"] = req_commit
    submission_service = WorkSubmissionService()

    if external_identity:
        existing_work = submission_service.find_by_external_identity(
            db,
            tenant_id=current_user.id,
            work_kind=WorkKind.SCAN,
            identity=external_identity,
        )
        if existing_work is not None:
            try:
                submission = submission_service.submit(
                    db,
                    tenant_id=current_user.id,
                    actor_id=current_user.id,
                    request_id=getattr(request.state, "request_id", str(uuid4())),
                    work_kind=WorkKind.SCAN,
                    resource_type="SCAN",
                    resource_id=scan_id,
                    request_payload=request_payload,
                    idempotency_key=external_identity,
                    external_idempotency_key=external_identity,
                    resource_profile=ResourceProfile.SMALL_REPO_SCAN,
                    budget=_scan_request_budget(),
                    allow_when_paused=True,
                )
            except IdempotencyConflict as exc:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail={"error_code": "IDEMPOTENCY_CONFLICT", "message": str(exc)},
                ) from exc
            existing_scan = db.query(ScanModel).filter(
                ScanModel.id == existing_work.resource_id,
                ScanModel.owner_user_id == current_user.id,
            ).first()
            if existing_scan is None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail={
                        "error_code": "IDEMPOTENCY_STATE_MISMATCH",
                        "message": "The existing job no longer has a resolvable scan resource.",
                    },
                )
            db.commit()
            response.headers["Location"] = f"/api/v1/jobs/{submission.result.work_item_id}"
            response.headers["Idempotency-Replayed"] = "true"
            return _scan_resource(db, existing_scan)

    # Idempotent replays above remain available, but new acquisition work must
    # fail before quota accounting or durable admission when production isolation
    # is unavailable.
    require_acquisition_available(get_settings())

    check_and_increment_quota(db, current_user.id, UsageOperation.SCAN_CREATE.value)
    initial_meta: Dict[str, Any] = {}
    if req_branch:
        initial_meta["requested_branch"] = req_branch
    if req_commit:
        initial_meta["requested_commit_sha"] = req_commit
    scan_model = ScanModel(
        id=scan_id,
        repository_url=normalized_url,
        branch=req_branch,
        commit_hash=req_commit,
        owner_user_id=get_user_id(current_user),
        status=ScanStatus.PENDING.value,
        created_at=_utc_now(),
        model_metadata=initial_meta,
    )
    db.add(scan_model)
    try:
        submission = submission_service.submit(
            db,
            tenant_id=current_user.id,
            actor_id=current_user.id,
            request_id=getattr(request.state, "request_id", str(uuid4())),
            work_kind=WorkKind.SCAN,
            resource_type="SCAN",
            resource_id=scan_id,
            request_payload=request_payload,
            idempotency_key=external_identity or f"scan:{scan_id}",
            external_idempotency_key=external_identity,
            resource_profile=ResourceProfile.SMALL_REPO_SCAN,
            budget=_scan_request_budget(),
        )
    except NewWorkPaused as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error_code": "NEW_JOBS_PAUSED", "message": str(exc)},
        ) from exc
    except IdempotencyConflict as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error_code": "IDEMPOTENCY_CONFLICT", "message": str(exc)},
        ) from exc

    WorkflowEventService.emit_critical(
        db=db,
        event=WorkflowEventCreate(
            event_type=WorkflowEventType.SCAN_CREATED,
            scan_id=UUID(scan_model.id),
            actor_user_id=get_user_id(current_user),
            message="Scan registered and queued for execution",
            metadata_payload={"repository_url": normalized_url, "branch": req_branch},
        ),
    )
    db.commit()
    db.refresh(scan_model)

    DurableWorkDispatcher.nudge()
    response.headers["Location"] = f"/api/v1/jobs/{submission.result.work_item_id}"
    response.headers["Idempotency-Replayed"] = "false"
    return _scan_resource(db, scan_model)


@router.get("", response_model=List[Scan])
def list_scans(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[Scan]:
    """List the authenticated user's most recent repository scans."""
    rows = (
        db.query(ScanModel)
        .filter(ScanModel.owner_user_id == get_user_id(current_user))
        .order_by(ScanModel.created_at.desc(), ScanModel.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    counts = _scan_finding_counts(db, rows)
    return [_scan_resource(db, row, findings_count=counts[row.id]) for row in rows]


@router.get("/{scan_id}", response_model=Scan)
def get_scan(
    scan_id: UUID,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Scan:
    """Retrieve scan status, metadata, and progress by ID."""
    scan_model = get_owned_scan_or_404(db, str(scan_id), current_user)

    return _scan_resource(db, scan_model)


@router.get("/{scan_id}/findings", response_model=List[Finding])
def get_scan_findings(
    scan_id: UUID,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[Finding]:
    """Retrieve verified findings for a completed or ongoing scan."""
    scan_model = get_owned_scan_or_404(db, str(scan_id), current_user)

    # Paginate AFTER canonical evidence validation. Paginating raw confirmed
    # rows first can return a short/empty page while valid findings remain
    # further down, silently hiding them from clients.
    candidates = (
        db.query(FindingModel)
        .options(selectinload(FindingModel.evidences))
        .filter(
            FindingModel.scan_id == str(scan_id),
            FindingModel.verification_verdict == VerificationVerdict.CONFIRMED.value,
        )
        .order_by(FindingModel.created_at.desc(), FindingModel.id.desc())
    )
    finding_models: list[FindingModel] = []
    raw_offset = 0
    canonical_seen = 0
    batch_size = 500
    while len(finding_models) < limit:
        batch = candidates.offset(raw_offset).limit(batch_size).all()
        if not batch:
            break
        raw_offset += len(batch)
        for fm in batch:
            if not is_canonical_confirmed_finding(
                fm, expected_commit_sha=scan_model.commit_hash or "__missing_commit__"
            ):
                continue
            if canonical_seen >= offset:
                finding_models.append(fm)
                if len(finding_models) == limit:
                    break
            canonical_seen += 1
        if len(batch) < batch_size:
            break

    results: List[Finding] = []

    for fm in finding_models:
        evidences = [
            Evidence(
                id=UUID(em.id),
                file_path=em.file_path,
                start_line=em.start_line,
                end_line=em.end_line,
                code_snippet=redact_secrets(em.code_snippet) if em.code_snippet else None,
                context_notes=redact_secrets(em.context_notes) if em.context_notes else None,
            )
            for em in fm.evidences
        ]

        metadata = None
        if fm.model_metadata and isinstance(fm.model_metadata, dict):
            try:
                metadata = ModelExecutionMetadata(**fm.model_metadata)
            except Exception:
                pass

        results.append(
            Finding(
                id=UUID(fm.id),
                scan_id=UUID(fm.scan_id),
                title=redact_secrets(fm.title),
                description=redact_secrets(fm.description or ""),
                severity=Severity(fm.severity),
                status=FindingStatus(fm.status),
                rule_id=fm.rule_id,
                category=fm.category,
                mitigation_guidance=redact_secrets(fm.mitigation_guidance) if fm.mitigation_guidance else None,
                verification_verdict=VerificationVerdict(fm.verification_verdict) if fm.verification_verdict else None,
                verification_reason=redact_secrets(fm.verification_reason) if fm.verification_reason else None,
                source_tool=fm.source_tool,
                detector_id=fm.detector_id,
                detector_kind=fm.detector_kind,
                evidences=evidences,
                model_metadata=metadata,
                created_at=fm.created_at,
                updated_at=fm.updated_at,
            )
        )

    return results


@router.get("/{scan_id}/events")
async def stream_scan_events(
    scan_id: UUID,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
    last_event_id: Optional[str] = Header(default=None, alias="Last-Event-ID"),
    after_id: Optional[int] = Query(default=None, ge=0, le=MAX_EVENT_CURSOR),
    db: Session = Depends(get_db),
):
    """Server-Sent Events (SSE) stream delivering durable workflow events in near real time."""
    import json
    from fastapi.responses import StreamingResponse
    from app.schemas.workflow_event import WorkflowEventResponse

    # 1. Verify scan exists and belongs to current user
    scan_model = get_owned_scan_or_404(db, str(scan_id), current_user)

    # 2. Parse a bounded event cursor without echoing untrusted header content.
    try:
        start_id = parse_event_cursor(last_event_id, after_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid event cursor.",
        ) from None

    from sqlalchemy.orm import sessionmaker

    # Helper to obtain a short-lived session against the active database engine
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=db.bind) if db and db.bind else SessionLocal

    def poll_events(cursor: int):
        # Keep synchronous SQL and serialization outside the API event loop.
        with session_factory() as poll_db:
            current_status = poll_db.query(ScanModel.status).filter(
                ScanModel.id == str(scan_id)
            ).scalar()
            events = WorkflowEventService.list_after_id(
                db=poll_db, scan_id=str(scan_id), after_id=cursor, limit=100,
            )
            frames = [
                (evt.id, evt.event_type, json.dumps(
                    WorkflowEventResponse.model_validate(evt).model_dump(mode="json")
                ))
                for evt in events
            ]
            return frames, current_status

    async def event_generator():
        current_id = start_id
        heartbeat_ticks = 0
        while True:
            if await request.is_disconnected():
                break
            frames, current_status = await asyncio.to_thread(poll_events, current_id)
            saw_terminal_event = False
            for event_id, event_type, data_str in frames:
                current_id = event_id
                saw_terminal_event = saw_terminal_event or event_type in {"SCAN_COMPLETED", "SCAN_FAILED"}
                yield f"id: {event_id}\nevent: {event_type}\ndata: {data_str}\n\n"
            if frames:
                heartbeat_ticks = 0
            # A terminal scan can have multiple replay pages. Drain them before
            # synthesizing a terminal signal or closing the connection.
            if len(frames) == 100:
                await asyncio.sleep(0)
                continue
            if current_status in (ScanStatus.COMPLETED.value, ScanStatus.FAILED.value):
                if not saw_terminal_event:
                    terminal_type = (
                        "SCAN_COMPLETED" if current_status == ScanStatus.COMPLETED.value else "SCAN_FAILED"
                    )
                    payload = {
                        "id": current_id, "event_type": terminal_type,
                        "scan_id": str(scan_id),
                        "message": "Scan reached its persisted terminal state.",
                        "metadata_payload": {"status_source": "persisted_resource_state"},
                        "created_at": datetime.now(timezone.utc).isoformat(),
                    }
                    yield f"event: {terminal_type}\ndata: {json.dumps(payload)}\n\n"
                break
            if not frames:
                heartbeat_ticks += 1
                if heartbeat_ticks >= 15:
                    yield ": heartbeat\n\n"
                    heartbeat_ticks = 0
            await asyncio.sleep(0.5)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/{scan_id}/report", response_model=None)
def get_scan_report(
    scan_id: UUID,
    format: str = Query(default="json", pattern="^(json|markdown)$"),
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Retrieve complete, evidence-grounded scan report in Markdown or JSON format."""
    from fastapi.responses import Response
    from app.services.report_service import ScanReportService

    get_owned_scan_or_404(db, str(scan_id), current_user)
    report = ScanReportService.build_scan_report(db=db, scan_id=str(scan_id))
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan with ID '{scan_id}' not found.",
        )

    if format == "markdown":
        md_content = ScanReportService.render_markdown(report)
        return Response(
            content=md_content,
            media_type="text/markdown; charset=utf-8",
            headers={
                "Content-Disposition": f'inline; filename="repolens-report-{scan_id}.md"',
            },
        )

    return report


@router.get("/{scan_id}/report/markdown", response_class=Response)
def get_scan_report_markdown(
    scan_id: UUID,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Retrieve full GFM Markdown export report for a scan."""
    from fastapi.responses import Response
    from app.services.report_service import ScanReportService

    get_owned_scan_or_404(db, str(scan_id), current_user)
    report = ScanReportService.build_scan_report(db=db, scan_id=str(scan_id))
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan with ID '{scan_id}' not found.",
        )

    md_content = ScanReportService.render_markdown(report)
    return Response(
        content=md_content,
        media_type="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": f'inline; filename="repolens-report-{scan_id}.md"',
        },
    )


@router.get("/{scan_id}/report/json", response_model=None)
def get_scan_report_json(
    scan_id: UUID,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Retrieve full structured JSON export report for a scan."""
    from app.services.report_service import ScanReportService

    get_owned_scan_or_404(db, str(scan_id), current_user)
    report = ScanReportService.build_scan_report(db=db, scan_id=str(scan_id))
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan with ID '{scan_id}' not found.",
        )

    return report


@router.get("/{scan_id}/telemetry", response_model=None)
def get_scan_telemetry(
    scan_id: UUID,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Retrieve detailed execution telemetry and metric aggregation for a scan."""
    from app.services.report_service import ScanReportService

    get_owned_scan_or_404(db, str(scan_id), current_user)
    telemetry = ScanReportService.build_scan_telemetry(db=db, scan_id=str(scan_id))
    if not telemetry:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan with ID '{scan_id}' not found.",
        )

    return telemetry
