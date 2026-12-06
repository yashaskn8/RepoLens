"""Canonical Change Analysis Workflow Coordinator.

Coordinates background execution of the Phase 6 LangGraph change intelligence workflow,
managing database state transitions, impact persistence, workflow event emissions, and safe workspace cleanup.
"""

import asyncio
from datetime import datetime, timezone
import logging
from typing import Any, Dict, Optional
from uuid import UUID

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.execution.context import assert_current_claim
from app.analysis.workflow_graph import (
    bind_change_workspaces,
    build_change_analysis_graph,
    reset_change_workspaces,
    _matches_exact_diff,
    _matches_analysis_blast,
)
from app.core.database import SessionLocal
from app.ingestion.comparison_snapshot import get_comparison_snapshot_service
from app.models.change_analysis import ChangeAnalysisModel, ChangeImpactModel
from app.governance.taxonomy import FailureCode, safe_failure
from app.llm.economy import WorkflowCloudBudget, bind_workflow_cloud_budget, reset_workflow_cloud_budget
from app.schemas.change_analysis import (
    BlastRadiusReport,
    ChangeAnalysisStatus,
    ChangeImpact,
    ChangeReviewReport,
    StructuralDiffResult,
)
from app.schemas.enums import ChangeRiskLevel
from app.schemas.workflow_event import WorkflowEventCreate, WorkflowEventType
from app.services.workflow_event_service import WorkflowEventService

logger = logging.getLogger(__name__)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _assert_change_analysis_commit_authority(db: Session, analysis: ChangeAnalysisModel) -> None:
    """Fence each change-analysis domain commit with its active worker lease."""
    assert_current_claim(
        work_kind="CHANGE_ANALYSIS",
        resource_type="CHANGE_ANALYSIS",
        resource_id=str(analysis.id),
        tenant_id=analysis.owner_user_id,
        required=get_settings().is_production,
        db=db,
    )


async def execute_background_change_analysis(
    analysis_id: str,
    checkpoint_db_path: Optional[str] = None,
) -> None:
    """Execute complete change intelligence pipeline in background with durable state persistence and event streaming."""
    db: Session = SessionLocal()
    snapshot_service = get_comparison_snapshot_service()

    try:
        analysis_model = db.query(ChangeAnalysisModel).filter(ChangeAnalysisModel.id == analysis_id).first()
        if not analysis_model:
            logger.error(f"ChangeAnalysisModel {analysis_id} not found")
            return

        # 1. Update status to ACQUIRING & emit CHANGE_REVISIONS_ACQUIRED stage started
        analysis_model.status = ChangeAnalysisStatus.ACQUIRING.value
        _assert_change_analysis_commit_authority(db, analysis_model)
        db.commit()

        WorkflowEventService.emit(
            db=db,
            event=WorkflowEventCreate(
                event_type=WorkflowEventType.STAGE_STARTED,
                change_analysis_id=UUID(analysis_id),
                stage="ACQUIRE",
                message=f"Acquiring base ({analysis_model.base_commit_sha[:8]}) and head ({analysis_model.head_commit_sha[:8]}) revisions",
                metadata_payload={
                    "repository_url": analysis_model.repository_url,
                    "base_sha": analysis_model.base_commit_sha,
                    "head_sha": analysis_model.head_commit_sha,
                },
            ),
        )

        installation_token: str | None = None
        if analysis_model.github_app_installation_id:
            from app.github_app.authorization import token_for_analysis

            installation_token = await token_for_analysis(
                db,
                analysis_model,
                permission_profile="contents_read",
            )

        # 2. Acquire dual workspaces using safe context manager
        async with snapshot_service.open_comparison_metadata_snapshot(
            repository_url=analysis_model.repository_url,
            base_commit_sha=analysis_model.base_commit_sha,
            head_commit_sha=analysis_model.head_commit_sha,
            base_ref=analysis_model.base_ref,
            head_ref=analysis_model.head_ref,
            installation_token=installation_token,
            analysis_id=analysis_id,
            tenant_id=analysis_model.owner_user_id,
        ) as (base_ws, head_ws):
            installation_token = None


            WorkflowEventService.emit(
                db=db,
                event=WorkflowEventCreate(
                    event_type=WorkflowEventType.CHANGE_REVISIONS_ACQUIRED,
                    change_analysis_id=UUID(analysis_id),
                    stage="ACQUIRE",
                    message="Base and head comparison workspaces verified and acquired",
                ),
            )

            # Update status to DIFFING
            analysis_model.status = ChangeAnalysisStatus.DIFFING.value
            _assert_change_analysis_commit_authority(db, analysis_model)
            db.commit()

            # Restore cached outputs from persisted metadata if resuming
            initial_meta = dict(analysis_model.model_metadata or {})
            diff_res_cached = None
            blast_radius_cached = None
            if "diff_result" in initial_meta:
                try:
                    candidate = StructuralDiffResult.model_validate(initial_meta["diff_result"])
                    if _matches_exact_diff(
                        candidate,
                        repository_url=analysis_model.repository_url,
                        base_commit_sha=analysis_model.base_commit_sha,
                        head_commit_sha=analysis_model.head_commit_sha,
                    ):
                        diff_res_cached = candidate
                except (TypeError, ValueError):
                    pass
            # Impact records have no independent revision fields; they can only
            # be restored alongside a matching exact-revision structural diff.
            if diff_res_cached is not None and "blast_radius" in initial_meta:
                try:
                    candidate = BlastRadiusReport.model_validate(initial_meta["blast_radius"])
                    if _matches_analysis_blast(
                        candidate,
                        analysis_id=analysis_id,
                        repository_url=analysis_model.repository_url,
                        base_commit_sha=analysis_model.base_commit_sha,
                        head_commit_sha=analysis_model.head_commit_sha,
                    ):
                        blast_radius_cached = candidate
                except (TypeError, ValueError):
                    pass

            initial_state = {
                "analysis_id": analysis_id,
                "repository_url": analysis_model.repository_url,
                "base_commit_sha": analysis_model.base_commit_sha,
                "head_commit_sha": analysis_model.head_commit_sha,
                "base_ref": analysis_model.base_ref,
                "head_ref": analysis_model.head_ref,
                "diff_result": diff_res_cached,
                "blast_radius": blast_radius_cached,
                "completed_nodes": [],
            }

            # Compile and execute durable LangGraph workflow
            from app.agents.checkpointer import get_analysis_checkpointer
            async with get_analysis_checkpointer(
                db_path=checkpoint_db_path,
                state_profile="change_analysis",
            ) as checkpointer:
                graph = build_change_analysis_graph(checkpointer=checkpointer)
                config = {"configurable": {"thread_id": f"change-analysis:{analysis_id}"}}
                cloud_budget = WorkflowCloudBudget.from_settings()
                budget_token = bind_workflow_cloud_budget(cloud_budget)
                workspace_token = bind_change_workspaces(base_ws, head_ws)
                try:
                    final_state = await graph.ainvoke(
                        initial_state,
                        config=config,
                        durability="sync",
                    )
                finally:
                    reset_change_workspaces(workspace_token)
                    reset_workflow_cloud_budget(budget_token)
                final_state = dict(final_state)
                final_state["ai_cloud_budget"] = cloud_budget.snapshot().as_dict()

            # Extract results from final state
            diff_res: Optional[StructuralDiffResult] = final_state.get("diff_result")
            blast_radius: Optional[BlastRadiusReport] = final_state.get("blast_radius")
            review_rep: Optional[ChangeReviewReport] = final_state.get("review_report")

            # 3. Persist diff summary counts to DB
            if diff_res:
                analysis_model.changed_files_count = len(diff_res.changed_files)
                analysis_model.changed_symbols_count = len(diff_res.changed_symbols)
                _assert_change_analysis_commit_authority(db, analysis_model)
                db.commit()

                WorkflowEventService.emit(
                    db=db,
                    event=WorkflowEventCreate(
                        event_type=WorkflowEventType.CHANGE_DIFF_COMPLETED,
                        change_analysis_id=UUID(analysis_id),
                        stage="DIFF",
                        message=f"Structural diff complete: {len(diff_res.changed_files)} files, {len(diff_res.changed_symbols)} symbols changed",
                        metadata_payload=diff_res.summary,
                    ),
                )

            # 4. Persist impact records to DB
            if blast_radius:
                analysis_model.impacted_symbols_count = blast_radius.total_impacts
                analysis_model.risk_level = blast_radius.overall_risk_level.value

                # Delete old impacts if resuming/retrying to avoid duplicates
                db.query(ChangeImpactModel).filter(ChangeImpactModel.analysis_id == analysis_id).delete()

                for imp in blast_radius.impacts:
                    imp_row = ChangeImpactModel(
                        id=str(imp.id),
                        analysis_id=analysis_id,
                        impact_type=imp.impact_type.value,
                        severity=imp.severity.value,
                        title=imp.title,
                        description=imp.description,
                        source_file=imp.source_file,
                        source_symbol=imp.source_symbol,
                        affected_file=imp.affected_file,
                        affected_symbol=imp.affected_symbol,
                        evidence_payload=imp.evidence_payload,
                        confidence=imp.confidence,
                        verification_status=imp.verification_status.value,
                        created_at=imp.created_at,
                    )
                    db.add(imp_row)

                _assert_change_analysis_commit_authority(db, analysis_model)
                db.commit()

                WorkflowEventService.emit(
                    db=db,
                    event=WorkflowEventCreate(
                        event_type=WorkflowEventType.CHANGE_IMPACT_ANALYZED,
                        change_analysis_id=UUID(analysis_id),
                        stage="IMPACT",
                        message=f"Blast radius analysis complete: {blast_radius.total_impacts} impacts identified",
                        metadata_payload={
                            "total_impacts": blast_radius.total_impacts,
                            "direct_impacts": blast_radius.direct_impacts_count,
                            "transitive_impacts": blast_radius.transitive_impacts_count,
                            "risk_level": blast_radius.overall_risk_level.value,
                        },
                    ),
                )

            # 5. Persist diff_result, blast_radius, and review findings to model_metadata
            meta = dict(analysis_model.model_metadata or {})
            if diff_res:
                meta["diff_result"] = diff_res.model_dump(mode="json")
            if blast_radius:
                meta["blast_radius"] = blast_radius.model_dump(mode="json")
            if review_rep:
                meta["review_report"] = review_rep.model_dump(mode="json")
                if review_rep.overall_risk_level != ChangeRiskLevel.LOW:
                    analysis_model.risk_level = review_rep.overall_risk_level.value
            meta["ai_cloud_budget"] = final_state.get("ai_cloud_budget", {})
            analysis_model.model_metadata = meta

            # 6. Mark COMPLETED
            analysis_model.status = ChangeAnalysisStatus.COMPLETED.value
            analysis_model.completed_at = _utc_now()
            _assert_change_analysis_commit_authority(db, analysis_model)
            db.commit()

            WorkflowEventService.emit(
                db=db,
                event=WorkflowEventCreate(
                    event_type=WorkflowEventType.CHANGE_ANALYSIS_COMPLETED,
                    change_analysis_id=UUID(analysis_id),
                    stage="COMPLETE",
                    message="Change intelligence analysis completed successfully",
                    metadata_payload={
                        "risk_level": analysis_model.risk_level,
                        "impacts_count": analysis_model.impacted_symbols_count,
                    },
                ),
            )

    except Exception as exc:
        failure = safe_failure(exc, default=FailureCode.INTERNAL_INVARIANT_VIOLATION)
        logger.error(
            "Change intelligence analysis %s failed (%s)",
            analysis_id,
            failure.code.value,
            exc_info=True,
        )
        try:
            analysis_model = db.query(ChangeAnalysisModel).filter(ChangeAnalysisModel.id == analysis_id).first()
            if analysis_model:
                analysis_model.status = ChangeAnalysisStatus.FAILED.value
                analysis_model.failure_code = failure.code.value
                analysis_model.failure_message = failure.message
                analysis_model.completed_at = _utc_now()
                _assert_change_analysis_commit_authority(db, analysis_model)
                db.commit()

                WorkflowEventService.emit(
                    db=db,
                    event=WorkflowEventCreate(
                        event_type=WorkflowEventType.CHANGE_ANALYSIS_FAILED,
                        change_analysis_id=UUID(analysis_id),
                        message=f"Change analysis failed: {failure.message}",
                        metadata_payload={"failure_code": failure.code.value},
                    ),
                )
        except Exception as db_err:
            logger.critical(f"Failed to record failure state for analysis {analysis_id}: {str(db_err)}")
    finally:
        db.close()
