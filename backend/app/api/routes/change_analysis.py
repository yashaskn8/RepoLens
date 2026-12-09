"""Change Intelligence and PR Impact Analysis API routes."""

import asyncio
from datetime import datetime, timezone
import json
import logging
from typing import Any, AsyncGenerator, Dict, List, Optional
from urllib.parse import urlparse
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.analysis.workflow import execute_background_change_analysis
from app.api.dependencies import get_current_user, verify_csrf
from app.api.errors import require_acquisition_available
from app.api.event_cursor import MAX_EVENT_CURSOR, parse_event_cursor
from app.api.idempotency import idempotency_identity
from app.core.config import get_settings
from app.core.database import get_db
from app.execution.application import NewWorkPaused, WorkSubmissionService, deterministic_resource_id
from app.execution.dispatcher import DurableWorkDispatcher
from app.execution.errors import IdempotencyConflict
from app.execution.types import RequestBudget, ResourceProfile, WorkKind
from app.ingestion.github_pr import (
    GitHubPRForbiddenError,
    GitHubPRNotFoundError,
    GitHubPRRateLimitError,
    GitHubPRTimeoutError,
    InvalidPullRequestURLError,
    get_github_pr_resolver,
)
from app.models.change_analysis import ChangeAnalysisModel, ChangeImpactModel
from app.models.workflow_event import WorkflowEventModel
from app.schemas.auth import CurrentUser
from app.schemas.change_analysis import (
    ChangeAnalysisPRRequest,
    ChangeAnalysisReportResponse,
    ChangeAnalysisRequest,
    ChangeAnalysisResponse,
    ChangeAnalysisSummary,
    ChangeImpact,
    ChangeReviewReport,
    ResolvedPullRequest,
)
from app.schemas.enums import ChangeAnalysisStatus, ChangeImpactType, ImpactVerificationStatus, Severity, UsageOperation
from app.schemas.telemetry import ChangeAnalysisTelemetry
from app.schemas.workflow_event import WorkflowEventCreate, WorkflowEventResponse, WorkflowEventType
from app.schemas.auth import get_user_id
from app.services.authorization_service import get_owned_change_analysis_or_404
from app.services.quota_service import check_and_increment_quota
from app.services.workflow_event_service import WorkflowEventService


logger = logging.getLogger(__name__)
router = APIRouter(prefix="/change-analyses", tags=["Change Analyses"])


def _change_request_budget() -> RequestBudget:
    settings = get_settings()
    return RequestBudget(
        max_wall_clock_seconds=settings.MAX_SCAN_DURATION_SECONDS,
        max_analyzer_seconds=settings.MAX_SCAN_DURATION_SECONDS,
        max_ai_calls=6,
        max_input_tokens=250_000,
        max_output_tokens=50_000,
        max_escalation_tier=2,
        max_retrieval_context_tokens=125_000,
    )


def _raise_submission_error(exc: Exception) -> None:
    if isinstance(exc, NewWorkPaused):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error_code": "NEW_JOBS_PAUSED", "message": str(exc)},
        ) from exc
    if isinstance(exc, IdempotencyConflict):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error_code": "IDEMPOTENCY_CONFLICT", "message": str(exc)},
        ) from exc
    raise exc


def _extract_repo_owner_name(repo_url: str) -> tuple[str, str]:
    """Parse owner and repo name from canonical GitHub URL."""
    parsed = urlparse(repo_url)
    parts = parsed.path.strip("/").split("/")
    owner = parts[0] if len(parts) > 0 else "unknown"
    repo = parts[1] if len(parts) > 1 else "unknown"
    if repo.endswith(".git"):
        repo = repo[:-4]
    return owner, repo


def _serialize_analysis(model: ChangeAnalysisModel) -> ChangeAnalysisResponse:
    """Map ChangeAnalysisModel to ChangeAnalysisResponse schema."""
    impacts = [
        ChangeImpact(
            id=UUID(imp.id),
            analysis_id=UUID(imp.analysis_id),
            impact_type=ChangeImpactType(imp.impact_type),
            severity=Severity(imp.severity),
            title=imp.title,
            description=imp.description,
            source_file=imp.source_file,
            source_symbol=imp.source_symbol,
            affected_file=imp.affected_file,
            affected_symbol=imp.affected_symbol,
            evidence_payload=imp.evidence_payload or {},
            confidence=imp.confidence,
            verification_status=ImpactVerificationStatus(imp.verification_status),
            created_at=imp.created_at,
        )
        for imp in (model.impacts or [])
    ]

    return ChangeAnalysisResponse(
        id=UUID(model.id),
        repository_url=model.repository_url,
        repository_owner=model.repository_owner,
        repository_name=model.repository_name,
        base_ref=model.base_ref,
        base_commit_sha=model.base_commit_sha,
        head_ref=model.head_ref,
        head_commit_sha=model.head_commit_sha,
        status=ChangeAnalysisStatus(model.status),
        changed_files_count=model.changed_files_count,
        changed_symbols_count=model.changed_symbols_count,
        impacted_symbols_count=model.impacted_symbols_count,
        risk_level=model.risk_level,
        failure_code=model.failure_code,
        failure_message=model.failure_message,
        model_metadata=model.model_metadata or {},
        impacts=impacts,
        created_at=model.created_at,
        updated_at=model.updated_at,
        completed_at=model.completed_at,
    )


@router.post(
    "",
    response_model=ChangeAnalysisResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Start change analysis between two exact commit SHAs",
)
async def create_change_analysis(
    payload: ChangeAnalysisRequest,
    request: Request,
    response: Response,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    current_user: CurrentUser = Depends(get_current_user),
    _csrf: None = Depends(verify_csrf),
    db: Session = Depends(get_db),
) -> ChangeAnalysisResponse:
    """Initiate asynchronous change intelligence analysis between two exact commit SHAs."""
    owner, repo = _extract_repo_owner_name(payload.repository_url)
    external_identity = idempotency_identity(
        "change-analysis-create",
        idempotency_key,
        maximum=get_settings().IDEMPOTENCY_KEY_MAX_LENGTH,
    )
    analysis_id = (
        deterministic_resource_id(current_user.id, "change-analysis", external_identity)
        if external_identity
        else str(uuid4())
    )
    request_payload = {
        "repository_url": payload.repository_url,
        "base_ref": payload.base_ref,
        "base_commit_sha": payload.base_commit_sha,
        "head_ref": payload.head_ref,
        "head_commit_sha": payload.head_commit_sha,
    }
    submission_service = WorkSubmissionService()
    if external_identity:
        existing_work = submission_service.find_by_external_identity(
            db,
            tenant_id=current_user.id,
            work_kind=WorkKind.CHANGE_ANALYSIS,
            identity=external_identity,
        )
        if existing_work is not None:
            try:
                submission = submission_service.submit(
                    db,
                    tenant_id=current_user.id,
                    actor_id=current_user.id,
                    request_id=getattr(request.state, "request_id", str(uuid4())),
                    work_kind=WorkKind.CHANGE_ANALYSIS,
                    resource_type="CHANGE_ANALYSIS",
                    resource_id=analysis_id,
                    request_payload=request_payload,
                    idempotency_key=external_identity,
                    external_idempotency_key=external_identity,
                    resource_profile=ResourceProfile.CHANGE_ANALYSIS,
                    budget=_change_request_budget(),
                    allow_when_paused=True,
                )
            except (NewWorkPaused, IdempotencyConflict) as exc:
                _raise_submission_error(exc)
            existing = get_owned_change_analysis_or_404(db, existing_work.resource_id, current_user)
            db.commit()
            response.headers["Location"] = f"/api/v1/jobs/{submission.result.work_item_id}"
            response.headers["Idempotency-Replayed"] = "true"
            return _serialize_analysis(existing)

    require_acquisition_available(get_settings())
    check_and_increment_quota(db, current_user.id, UsageOperation.CHANGE_ANALYSIS_CREATE.value)

    analysis_model = ChangeAnalysisModel(
        id=analysis_id,
        repository_url=payload.repository_url,
        repository_owner=owner,
        repository_name=repo,
        base_ref=payload.base_ref,
        base_commit_sha=payload.base_commit_sha,
        head_ref=payload.head_ref,
        head_commit_sha=payload.head_commit_sha,
        owner_user_id=get_user_id(current_user),
        status=ChangeAnalysisStatus.PENDING.value,
        model_metadata={},
    )
    db.add(analysis_model)
    try:
        submission = submission_service.submit(
            db,
            tenant_id=current_user.id,
            actor_id=current_user.id,
            request_id=getattr(request.state, "request_id", str(uuid4())),
            work_kind=WorkKind.CHANGE_ANALYSIS,
            resource_type="CHANGE_ANALYSIS",
            resource_id=analysis_id,
            request_payload=request_payload,
            idempotency_key=external_identity or f"change-analysis:{analysis_id}",
            external_idempotency_key=external_identity,
            resource_profile=ResourceProfile.CHANGE_ANALYSIS,
            budget=_change_request_budget(),
        )
    except (NewWorkPaused, IdempotencyConflict) as exc:
        db.rollback()
        _raise_submission_error(exc)

    WorkflowEventService.emit_critical(
        db=db,
        event=WorkflowEventCreate(
            event_type=WorkflowEventType.CHANGE_ANALYSIS_REQUESTED,
            change_analysis_id=UUID(analysis_id),
            actor_user_id=get_user_id(current_user),
            message=f"Change analysis requested for {owner}/{repo} ({payload.base_commit_sha[:8]} -> {payload.head_commit_sha[:8]})",
            metadata_payload={
                "repository_url": payload.repository_url,
                "base_sha": payload.base_commit_sha,
                "head_sha": payload.head_commit_sha,
            },
        ),
    )
    db.commit()
    db.refresh(analysis_model)
    DurableWorkDispatcher.nudge()
    response.headers["Location"] = f"/api/v1/jobs/{submission.result.work_item_id}"
    response.headers["Idempotency-Replayed"] = "false"

    return _serialize_analysis(analysis_model)


@router.post(
    "/from-pr",
    response_model=ChangeAnalysisResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Start change analysis from a public GitHub pull request URL",
)
async def create_change_analysis_from_pr(
    payload: ChangeAnalysisPRRequest,
    request: Request = None,
    response: Response = None,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    current_user: CurrentUser = Depends(get_current_user),
    _csrf: None = Depends(verify_csrf),
    db: Session = Depends(get_db),
) -> ChangeAnalysisResponse:
    """Resolve public GitHub PR metadata, persist immutable base/head commit SHAs, and start asynchronous analysis."""
    response = response or Response()
    external_identity = idempotency_identity(
        "change-analysis-from-pr",
        idempotency_key,
        maximum=get_settings().IDEMPOTENCY_KEY_MAX_LENGTH,
    )
    analysis_id = (
        deterministic_resource_id(current_user.id, "change-analysis-pr", external_identity)
        if external_identity
        else str(uuid4())
    )
    request_payload = {"pr_url": payload.pr_url}
    submission_service = WorkSubmissionService()
    if external_identity:
        existing_work = submission_service.find_by_external_identity(
            db,
            tenant_id=current_user.id,
            work_kind=WorkKind.CHANGE_ANALYSIS,
            identity=external_identity,
        )
        if existing_work is not None:
            try:
                submission = submission_service.submit(
                    db,
                    tenant_id=current_user.id,
                    actor_id=current_user.id,
                    request_id=getattr(getattr(request, "state", None), "request_id", str(uuid4())),
                    work_kind=WorkKind.CHANGE_ANALYSIS,
                    resource_type="CHANGE_ANALYSIS",
                    resource_id=analysis_id,
                    request_payload=request_payload,
                    idempotency_key=external_identity,
                    external_idempotency_key=external_identity,
                    resource_profile=ResourceProfile.CHANGE_ANALYSIS,
                    budget=_change_request_budget(),
                    allow_when_paused=True,
                )
            except (NewWorkPaused, IdempotencyConflict) as exc:
                _raise_submission_error(exc)
            existing = get_owned_change_analysis_or_404(db, existing_work.resource_id, current_user)
            db.commit()
            response.headers["Location"] = f"/api/v1/jobs/{submission.result.work_item_id}"
            response.headers["Idempotency-Replayed"] = "true"
            return _serialize_analysis(existing)

    require_acquisition_available(get_settings())
    check_and_increment_quota(db, current_user.id, UsageOperation.CHANGE_ANALYSIS_CREATE.value)

    resolver = get_github_pr_resolver()

    try:
        resolved_pr: ResolvedPullRequest = await resolver.resolve_pr(payload.pr_url)
    except InvalidPullRequestURLError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=exc.message)
    except GitHubPRNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=exc.message)
    except (GitHubPRForbiddenError, GitHubPRRateLimitError) as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN if isinstance(exc, GitHubPRForbiddenError) else status.HTTP_429_TOO_MANY_REQUESTS,
            detail=exc.message,
        )
    except GitHubPRTimeoutError as exc:
        raise HTTPException(status_code=status.HTTP_504_GATEWAY_TIMEOUT, detail=exc.message)
    except Exception:
        logger.exception("Unexpected GitHub pull-request resolution failure")
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={
                "error_code": "REPOSITORY_UNAVAILABLE",
                "message": "The pull request could not be resolved from GitHub.",
            },
        )

    if resolved_pr.is_fork:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="FORK_PULL_REQUEST_UNSUPPORTED: Pull requests from external forks are not supported in Phase 6. Only same-repository pull requests are supported.",
        )

    metadata = {
        "pr_url": payload.pr_url,
        "pr_number": resolved_pr.pr_number,
        "pr_title": resolved_pr.title,
        "head_repo_url": resolved_pr.head_repo_url,
        "is_fork": resolved_pr.is_fork,
        "pr_state": resolved_pr.state,
    }

    analysis_model = ChangeAnalysisModel(
        id=analysis_id,
        repository_url=resolved_pr.repository_url,
        repository_owner=resolved_pr.repository_owner,
        repository_name=resolved_pr.repository_name,
        base_ref=resolved_pr.base_branch,
        base_commit_sha=resolved_pr.base_commit_sha,
        head_ref=resolved_pr.head_branch,
        head_commit_sha=resolved_pr.head_commit_sha,
        owner_user_id=get_user_id(current_user),
        status=ChangeAnalysisStatus.PENDING.value,
        model_metadata=metadata,
    )
    db.add(analysis_model)
    try:
        submission = submission_service.submit(
            db,
            tenant_id=current_user.id,
            actor_id=current_user.id,
            request_id=getattr(getattr(request, "state", None), "request_id", str(uuid4())),
            work_kind=WorkKind.CHANGE_ANALYSIS,
            resource_type="CHANGE_ANALYSIS",
            resource_id=analysis_id,
            request_payload=request_payload,
            idempotency_key=external_identity or f"change-analysis:{analysis_id}",
            external_idempotency_key=external_identity,
            resource_profile=ResourceProfile.CHANGE_ANALYSIS,
            budget=_change_request_budget(),
        )
    except (NewWorkPaused, IdempotencyConflict) as exc:
        db.rollback()
        _raise_submission_error(exc)

    WorkflowEventService.emit_critical(
        db=db,
        event=WorkflowEventCreate(
            event_type=WorkflowEventType.CHANGE_ANALYSIS_REQUESTED,
            change_analysis_id=UUID(analysis_id),
            actor_user_id=get_user_id(current_user),
            message=f"Change analysis requested for PR #{resolved_pr.pr_number}: '{resolved_pr.title}' ({resolved_pr.base_commit_sha[:8]} -> {resolved_pr.head_commit_sha[:8]})",
            metadata_payload=metadata,
        ),
    )
    db.commit()
    db.refresh(analysis_model)
    DurableWorkDispatcher.nudge()
    response.headers["Location"] = f"/api/v1/jobs/{submission.result.work_item_id}"
    response.headers["Idempotency-Replayed"] = "false"

    return _serialize_analysis(analysis_model)


@router.get(
    "",
    response_model=List[ChangeAnalysisSummary],
    summary="List change analyses",
)
def list_change_analyses(
    repository_url: Optional[str] = Query(None, description="Filter by repository URL"),
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[ChangeAnalysisSummary]:
    """Retrieve list of change intelligence analyses for the authenticated user."""
    query = db.query(ChangeAnalysisModel).filter(ChangeAnalysisModel.owner_user_id == get_user_id(current_user))
    if repository_url:
        query = query.filter(ChangeAnalysisModel.repository_url == repository_url)
    
    records = query.order_by(ChangeAnalysisModel.created_at.desc()).offset(offset).limit(limit).all()
    return [
        ChangeAnalysisSummary(
            id=UUID(r.id),
            repository_url=r.repository_url,
            repository_owner=r.repository_owner,
            repository_name=r.repository_name,
            base_ref=r.base_ref,
            base_commit_sha=r.base_commit_sha,
            head_ref=r.head_ref,
            head_commit_sha=r.head_commit_sha,
            status=ChangeAnalysisStatus(r.status),
            changed_files_count=r.changed_files_count,
            changed_symbols_count=r.changed_symbols_count,
            impacted_symbols_count=r.impacted_symbols_count,
            risk_level=r.risk_level,
            failure_code=r.failure_code,
            failure_message=r.failure_message,
            created_at=r.created_at,
            updated_at=r.updated_at,
            completed_at=r.completed_at,
        )
        for r in records
    ]


@router.get(
    "/{analysis_id}",
    response_model=ChangeAnalysisResponse,
    summary="Get change analysis details",
)
def get_change_analysis(
    analysis_id: UUID,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ChangeAnalysisResponse:
    """Retrieve complete change intelligence analysis by ID."""
    model = get_owned_change_analysis_or_404(db, str(analysis_id), current_user)
    return _serialize_analysis(model)


@router.get(
    "/{analysis_id}/impacts",
    response_model=List[ChangeImpact],
    summary="Get blast radius impact records for analysis",
)
def get_change_analysis_impacts(
    analysis_id: UUID,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[ChangeImpact]:
    """Retrieve structured blast radius impact records for a specific change analysis."""
    model = get_owned_change_analysis_or_404(db, str(analysis_id), current_user)
    
    return [
        ChangeImpact(
            id=UUID(imp.id),
            analysis_id=UUID(imp.analysis_id),
            impact_type=ChangeImpactType(imp.impact_type),
            severity=Severity(imp.severity),
            title=imp.title,
            description=imp.description,
            source_file=imp.source_file,
            source_symbol=imp.source_symbol,
            affected_file=imp.affected_file,
            affected_symbol=imp.affected_symbol,
            evidence_payload=imp.evidence_payload or {},
            confidence=imp.confidence,
            verification_status=ImpactVerificationStatus(imp.verification_status),
            created_at=imp.created_at,
        )
        for imp in (model.impacts or [])
    ]


@router.get(
    "/{analysis_id}/review",
    response_model=Dict[str, Any],
    summary="Get verified AI change review report",
)
def get_change_analysis_review(
    analysis_id: UUID,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Retrieve verified AI change review report for a specific change analysis."""
    model = get_owned_change_analysis_or_404(db, str(analysis_id), current_user)
    
    meta = model.model_metadata or {}
    review_report = meta.get("review_report")
    if not isinstance(review_report, dict) or not review_report:
        # An absent verifier report is not evidence of zero findings or LOW risk.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error_code": "CHANGE_REVIEW_UNAVAILABLE",
                "message": "Verified change review is unavailable for this analysis.",
            },
        )
    return review_report


@router.get(
    "/{analysis_id}/diff",
    response_model=Dict[str, Any],
    summary="Get structural diff result for analysis",
)
def get_change_analysis_diff(
    analysis_id: UUID,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Retrieve deterministic structural diff facts including file, symbol, route, and schema deltas."""
    model = get_owned_change_analysis_or_404(db, str(analysis_id), current_user)
    meta = model.model_metadata or {}
    diff_data = meta.get("diff_result")
    if (
        not isinstance(diff_data, dict)
        or diff_data.get("base_commit_sha") != model.base_commit_sha
        or diff_data.get("head_commit_sha") != model.head_commit_sha
        or diff_data.get("repository_url") != model.repository_url
    ):
        # Missing or wrong-revision structural evidence is not zero changes.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error_code": "CHANGE_DIFF_UNAVAILABLE",
                "message": "Structural diff evidence is unavailable for this analysis.",
            },
        )
    return diff_data


@router.get(
    "/{analysis_id}/report",
    response_model=ChangeAnalysisReportResponse,
    summary="Get comprehensive Change Intelligence Report (Structured JSON + Markdown)",
)
def get_change_analysis_report(
    analysis_id: UUID,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ChangeAnalysisReportResponse:
    """Generate and retrieve authoritative Change Intelligence Report."""
    from app.analysis.report_generator import generate_change_analysis_report

    model = get_owned_change_analysis_or_404(db, str(analysis_id), current_user)
    return generate_change_analysis_report(model)


@router.get(
    "/{analysis_id}/markdown",
    response_class=Response,
    summary="Download Change Analysis Report as raw Markdown",
)
def get_change_analysis_markdown_report(
    analysis_id: UUID,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    """Download deterministic Markdown Change Intelligence Report."""
    from app.analysis.report_generator import generate_change_analysis_report

    model = get_owned_change_analysis_or_404(db, str(analysis_id), current_user)
    report = generate_change_analysis_report(model)
    return Response(
        content=report.markdown_report,
        media_type="text/markdown",
        headers={
            "Content-Disposition": f"attachment; filename=repolens_change_report_{str(analysis_id)[:8]}.md",
            "Cache-Control": "private, no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get(
    "/{analysis_id}/telemetry",
    response_model=ChangeAnalysisTelemetry,
    summary="Get authoritative Change Analysis operational telemetry",
)
def get_change_analysis_telemetry_endpoint(
    analysis_id: UUID,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ChangeAnalysisTelemetry:
    """Retrieve authoritative operational metrics aggregated for Change Analysis without secrets."""
    from app.analysis.report_generator import generate_change_analysis_telemetry

    model = get_owned_change_analysis_or_404(db, str(analysis_id), current_user)
    return generate_change_analysis_telemetry(model)


@router.get(
    "/{analysis_id}/events",
    summary="Get workflow events or subscribe to SSE stream",
)
async def get_change_analysis_events(
    analysis_id: UUID,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
    last_event_id: Optional[str] = Header(default=None, alias="Last-Event-ID"),
    after_id: Optional[int] = Query(default=None, ge=0, le=MAX_EVENT_CURSOR),
    accept: Optional[str] = Header(None),
    db: Session = Depends(get_db),
):
    """Retrieve durable workflow events or stream real-time updates via Server-Sent Events (SSE)."""
    model = get_owned_change_analysis_or_404(db, str(analysis_id), current_user)

    try:
        start_id = parse_event_cursor(last_event_id, after_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid event cursor.",
        ) from None

    # If client requests SSE stream
    if accept and "text/event-stream" in accept:
        from sqlalchemy.orm import sessionmaker

        poll_sessions = sessionmaker(autocommit=False, autoflush=False, bind=db.get_bind())

        def poll_events(cursor: int):
            from app.schemas.workflow_event import WorkflowEventResponse
            with poll_sessions() as poll_db:
                events = WorkflowEventService.list_after_id_for_change_analysis(
                    db=poll_db, change_analysis_id=str(analysis_id),
                    after_id=cursor, limit=100,
                )
                current_status = poll_db.query(ChangeAnalysisModel.status).filter(
                    ChangeAnalysisModel.id == str(analysis_id)
                ).scalar()
                return [
                    (ev.id, ev.event_type, json.dumps(
                        WorkflowEventResponse.model_validate(ev).model_dump(mode="json")
                    )) for ev in events
                ], current_status

        async def event_generator() -> AsyncGenerator[str, None]:
            current_id = start_id
            heartbeat_ticks = 0
            terminal_types = {"CHANGE_ANALYSIS_COMPLETED", "CHANGE_ANALYSIS_FAILED"}
            while True:
                if await request.is_disconnected():
                    break
                frames, current_status = await asyncio.to_thread(poll_events, current_id)
                saw_terminal_event = False
                for event_id, event_type, payload in frames:
                    current_id = max(current_id, event_id)
                    saw_terminal_event = saw_terminal_event or event_type in terminal_types
                    yield f"id: {event_id}\nevent: {event_type}\ndata: {payload}\n\n"
                if frames:
                    heartbeat_ticks = 0
                if len(frames) == 100:
                    await asyncio.sleep(0)
                    continue
                if current_status in (ChangeAnalysisStatus.COMPLETED.value, ChangeAnalysisStatus.FAILED.value):
                    if not saw_terminal_event:
                        terminal_type = (
                            "CHANGE_ANALYSIS_COMPLETED"
                            if current_status == ChangeAnalysisStatus.COMPLETED.value
                            else "CHANGE_ANALYSIS_FAILED"
                        )
                        payload = {
                            "id": current_id,
                            "event_type": terminal_type,
                            "change_analysis_id": str(analysis_id),
                            "message": "Change analysis reached its persisted terminal state.",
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

        return StreamingResponse(event_generator(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    # Otherwise return JSON list of events
    if start_id > 0:
        events = WorkflowEventService.list_after_id_for_change_analysis(
            db=db,
            change_analysis_id=str(analysis_id),
            after_id=start_id,
        )
    else:
        events = WorkflowEventService.list_for_change_analysis(db=db, change_analysis_id=str(analysis_id))
    return [
        WorkflowEventResponse(
            id=ev.id,
            event_type=ev.event_type,
            scan_id=UUID(ev.scan_id) if ev.scan_id else None,
            change_analysis_id=UUID(ev.change_analysis_id) if ev.change_analysis_id else None,
            finding_id=UUID(ev.finding_id) if ev.finding_id else None,
            patch_id=UUID(ev.patch_id) if ev.patch_id else None,
            delivery_id=UUID(ev.delivery_id) if ev.delivery_id else None,
            thread_id=ev.thread_id,
            commit_sha=ev.commit_sha,
            stage=ev.stage,
            tool_name=ev.tool_name,
            provider=ev.provider,
            model_name=ev.model_name,
            message=ev.message,
            metadata_payload=ev.metadata_payload or {},
            created_at=ev.created_at,
        )
        for ev in events
    ]
