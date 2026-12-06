"""Authenticated report-resource creation, status, recovery, and PDF download."""

import json
import re
from http import HTTPStatus
from typing import BinaryIO, Iterator

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from fastapi.responses import StreamingResponse
from starlette.background import BackgroundTask
from sqlalchemy.orm import Session, selectinload

from app.api.dependencies import get_current_user, verify_csrf
from app.api.idempotency import idempotency_identity
from app.core.config import get_settings
from app.core.database import get_db
from app.execution.application import NewWorkPaused, WorkSubmissionService
from app.execution.dispatcher import DurableWorkDispatcher
from app.execution.errors import IdempotencyConflict
from app.execution.types import RequestBudget, ResourceProfile, WorkKind
from app.governance.events import AuditLedger
from app.models.report import ReportModel
from app.models.finding import FindingModel
from app.reporting.sarif import build_verified_sarif, SarifExportLimitExceeded, MAX_SARIF_FINDINGS
from app.reporting.schemas import ReportResource, ReportStatus
from app.schemas.auth import CurrentUser
from app.services.authorization_service import get_owned_report_or_404, get_owned_scan_or_404
from app.services.report_dispatcher import ReportDispatcher  # Backward-compatible import; shared dispatcher owns runtime execution.
from app.services.report_generation import (
    ReportGenerationService,
    report_to_resource,
    spool_canonical_report_pdf,
    verify_ready_report_artifacts,
)


router = APIRouter(tags=["Reports"])


def _iter_pdf_spool(spool: BinaryIO) -> Iterator[bytes]:
    """Yield bounded response chunks and close the spool on every exit path."""
    try:
        while chunk := spool.read(64 * 1024):
            yield chunk
    finally:
        spool.close()


def _report_resource(db: Session, report: ReportModel, *, reused: bool = False) -> ReportResource:
    try:
        verify_ready_report_artifacts(db, report)
    except RuntimeError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error_code": "REPORT_ARTIFACT_UNAVAILABLE",
                "message": "The canonical report artifacts failed availability verification.",
            },
        ) from None
    return report_to_resource(report, reused=reused)


@router.post("/scans/{scan_id}/reports", response_model=ReportResource, status_code=status.HTTP_202_ACCEPTED)
async def request_scan_report(
    scan_id: str,
    request: Request,
    response: Response,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    current_user: CurrentUser = Depends(get_current_user),
    _csrf: None = Depends(verify_csrf),
    db: Session = Depends(get_db),
):
    scan = get_owned_scan_or_404(db, scan_id, current_user)
    if scan.status != "COMPLETED":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error_code": "SCAN_NOT_COMPLETED", "message": "PDF reports require a completed scan."},
        )
    external_identity = idempotency_identity(
        "report-generation",
        idempotency_key,
        maximum=get_settings().IDEMPOTENCY_KEY_MAX_LENGTH,
    )
    submission_service = WorkSubmissionService()
    service = ReportGenerationService()
    if external_identity:
        existing_work = submission_service.find_by_external_identity(
            db,
            tenant_id=current_user.id,
            work_kind=WorkKind.REPORT_GENERATION,
            identity=external_identity,
        )
        if existing_work is not None:
            existing_report = get_owned_report_or_404(db, existing_work.resource_id, current_user)
            # An external idempotency key identifies one request, not any report
            # owned by the caller. Reusing it for a different scan must fail
            # rather than returning the first scan's report as the second's.
            if existing_report.scan_id != scan.id:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail={
                        "error_code": "IDEMPOTENCY_CONFLICT",
                        "message": "This idempotency key is already associated with a different scan.",
                    },
                )
            try:
                submission = submission_service.submit(
                    db,
                    tenant_id=current_user.id,
                    actor_id=current_user.id,
                    request_id=getattr(request.state, "request_id", existing_work.request_id),
                    work_kind=WorkKind.REPORT_GENERATION,
                    resource_type="REPORT",
                    resource_id=existing_report.id,
                    request_payload={
                        "report_id": existing_report.id,
                        "input_digest": existing_report.input_digest,
                    },
                    idempotency_key=external_identity,
                    external_idempotency_key=external_identity,
                    resource_profile=ResourceProfile.REPORT_RENDER,
                    budget=RequestBudget(
                        max_wall_clock_seconds=get_settings().REPORT_LEASE_SECONDS,
                        max_report_bytes=get_settings().REPORT_MAX_PDF_BYTES,
                        max_report_pages=get_settings().REPORT_MAX_PDF_PAGES,
                    ),
                    max_attempts=get_settings().REPORT_MAX_ATTEMPTS,
                    allow_when_paused=True,
                )
            except IdempotencyConflict as exc:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail={"error_code": "IDEMPOTENCY_CONFLICT", "message": str(exc)},
                ) from exc
            staged_locator = existing_report.document_locator
            try:
                service.register_document_artifact(
                    db,
                    existing_report,
                    policy_snapshot_id=submission.policy_snapshot_id,
                    actor_id=current_user.id,
                    request_id=getattr(request.state, "request_id", None),
                )
                db.commit()
            except Exception:
                db.rollback()
                raise
            if staged_locator:
                service.storage.discard_document(staged_locator, existing_report.document_digest)
            response.headers["Location"] = f"/api/v1/reports/{existing_report.id}"
            response.headers["X-Job-Location"] = f"/api/v1/jobs/{submission.result.work_item_id}"
            response.headers["Idempotency-Replayed"] = "true"
            response.headers["Cache-Control"] = "private, no-store"
            if existing_report.status == ReportStatus.READY.value:
                response.status_code = status.HTTP_200_OK
            return _report_resource(db, existing_report, reused=True)

    result = service.request_report(
        db,
        scan_id=scan.id,
        tenant_id=current_user.id,
        auto_commit=False,
    )
    staged_locator = result.staged_document_locator or result.report.document_locator
    try:
        submission = submission_service.submit(
            db,
            tenant_id=current_user.id,
            actor_id=current_user.id,
            request_id=getattr(request.state, "request_id", result.report.id),
            work_kind=WorkKind.REPORT_GENERATION,
            resource_type="REPORT",
            resource_id=result.report.id,
            request_payload={"report_id": result.report.id, "input_digest": result.report.input_digest},
            idempotency_key=external_identity or f"report:{result.report.input_digest}",
            external_idempotency_key=external_identity,
            resource_profile=ResourceProfile.REPORT_RENDER,
            budget=RequestBudget(
                max_wall_clock_seconds=get_settings().REPORT_LEASE_SECONDS,
                max_report_bytes=get_settings().REPORT_MAX_PDF_BYTES,
                max_report_pages=get_settings().REPORT_MAX_PDF_PAGES,
            ),
            max_attempts=get_settings().REPORT_MAX_ATTEMPTS,
        )
        service.register_document_artifact(
            db,
            result.report,
            policy_snapshot_id=submission.policy_snapshot_id,
            actor_id=current_user.id,
            request_id=getattr(request.state, "request_id", None),
        )
        db.commit()
    except NewWorkPaused as exc:
        db.rollback()
        if staged_locator and not result.reused:
            service.storage.discard_document(staged_locator, result.report.document_digest)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error_code": "NEW_JOBS_PAUSED", "message": str(exc)},
        ) from exc
    except IdempotencyConflict as exc:
        db.rollback()
        if staged_locator and not result.reused:
            service.storage.discard_document(staged_locator, result.report.document_digest)
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error_code": "IDEMPOTENCY_CONFLICT", "message": str(exc)},
        ) from exc
    except Exception:
        db.rollback()
        if staged_locator and not result.reused:
            service.storage.discard_document(staged_locator, result.report.document_digest)
        raise

    if staged_locator:
        service.storage.discard_document(staged_locator, result.report.document_digest)

    if result.should_dispatch:
        DurableWorkDispatcher.nudge()
    if result.reused and result.report.status == ReportStatus.READY.value:
        response.status_code = status.HTTP_200_OK
    response.headers["Location"] = f"/api/v1/reports/{result.report.id}"
    response.headers["X-Job-Location"] = f"/api/v1/jobs/{submission.result.work_item_id}"
    response.headers["Idempotency-Replayed"] = "true" if submission.result.reused else "false"
    response.headers["Cache-Control"] = "private, no-store"
    return _report_resource(db, result.report, reused=result.reused)


@router.get("/scans/{scan_id}/reports/latest", response_model=ReportResource)
def get_latest_scan_report(
    scan_id: str,
    response: Response,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = get_owned_scan_or_404(db, scan_id, current_user)
    report = (
        db.query(ReportModel)
        .filter(ReportModel.scan_id == scan.id, ReportModel.owner_user_id == current_user.id)
        .order_by(ReportModel.requested_at.desc(), ReportModel.id.desc())
        .first()
    )
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
    response.headers["Cache-Control"] = "private, no-store"
    return _report_resource(db, report)


@router.get("/reports/{report_id}", response_model=ReportResource)
def get_report_status(
    report_id: str,
    response: Response,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    response.headers["Cache-Control"] = "private, no-store"
    return _report_resource(db, get_owned_report_or_404(db, report_id, current_user))


@router.get("/reports/{report_id}/download")
def download_report(
    report_id: str,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    report = get_owned_report_or_404(db, report_id, current_user)
    if report.status != ReportStatus.READY.value or not report.pdf_artifact_id or not report.pdf_digest:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error_code": "REPORT_NOT_READY", "message": "The PDF report is not ready for download."},
        )
    try:
        # READY represents a coherent immutable report, not only a readable PDF.
        # Reject a substituted/unavailable canonical document as well.
        verify_ready_report_artifacts(db, report)
        spool = spool_canonical_report_pdf(db, report)
    except RuntimeError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error_code": "REPORT_ARTIFACT_UNAVAILABLE", "message": "The PDF artifact failed availability verification."},
        ) from None
    try:
        AuditLedger.append(
            db,
            tenant_id=current_user.id,
            actor_id=current_user.id,
            request_id=getattr(request.state, "request_id", None),
            event_type="REPORT_DOWNLOADED",
            resource_type="REPORT",
            resource_id=report.id,
            artifact_digest=report.pdf_digest,
            payload={"scan_id": report.scan_id},
        )
        db.commit()
    except Exception:
        spool.close()
        db.rollback()
        raise

    filename_id = re.sub(r"[^A-Za-z0-9]", "", report.id)[:8] or "download"
    return StreamingResponse(
        _iter_pdf_spool(spool),
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="repolens-report-{filename_id}.pdf"',
            "Content-Length": str(report.payload_size_bytes),
            "Cache-Control": "private, no-store",
            "X-Content-Type-Options": "nosniff",
        },
        background=BackgroundTask(spool.close),
    )


MAX_SARIF_BYTES = 10_000_000


@router.get("/scans/{scan_id}/sarif", include_in_schema=False)
@router.get("/scans/{scan_id}/report/sarif")
def download_scan_sarif(
    scan_id: str,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Download a bounded, evidence-verified SARIF 2.1.0 report for an owned scan.

    No repository code executes. No source snippets or LLM-authored evidence are exported.
    """
    scan = get_owned_scan_or_404(db, scan_id, current_user)
    if scan.status != "COMPLETED":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error_code": "SCAN_NOT_COMPLETED", "message": "SARIF requires a completed scan."},
        )
    findings = (
        db.query(FindingModel)
        .options(selectinload(FindingModel.evidences))
        .filter(
            FindingModel.scan_id == scan.id,
            FindingModel.status == "OPEN",
            FindingModel.verification_verdict == "CONFIRMED",
        )
        .order_by(FindingModel.id)
        .limit(MAX_SARIF_FINDINGS + 1)
        .all()
    )
    if len(findings) > MAX_SARIF_FINDINGS:
        raise HTTPException(
            status_code=HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
            detail={"error_code": "SARIF_LIMIT_EXCEEDED", "message": "Too many candidate findings for a complete export."},
        )
    try:
        sarif = build_verified_sarif(scan=scan, findings=findings)
    except SarifExportLimitExceeded as exc:
        raise HTTPException(
            status_code=HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
            detail={"error_code": "SARIF_LIMIT_EXCEEDED", "message": str(exc)},
        ) from None
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error_code": "SCAN_COMMIT_UNAVAILABLE", "message": "Verified immutable scan commit is unavailable."},
        ) from None
    data = json.dumps(sarif, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(data) > MAX_SARIF_BYTES:
        raise HTTPException(
            status_code=HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
            detail={"error_code": "SARIF_BYTE_LIMIT", "message": "SARIF export exceeds its maximum size."},
        )
    return Response(
        content=data,
        media_type="application/sarif+json",
        headers={
            "Content-Disposition": f'attachment; filename="repolens-scan-{scan.id}.sarif"',
            "Cache-Control": "private, no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )
