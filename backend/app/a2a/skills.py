"""Skill routing, schema validation, and RepoLens domain orchestration for A2A tasks."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import logging
import re
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.orm import Session, selectinload

from app.api.idempotency import idempotency_identity, request_digest
from app.api.routes.findings import _get_verified_finding_and_scan, _remediation_request_identity
from app.atomic_claims import claims_from_metadata
from app.api.errors import require_acquisition_available
from app.core.config import get_settings
from app.core.schema_readiness import missing_scan_storage_tables
from app.execution.application import NewWorkPaused, WorkSubmissionService, deterministic_resource_id
from app.execution.dispatcher import DurableWorkDispatcher
from app.execution.errors import IdempotencyConflict
from app.execution.types import RequestBudget, ResourceProfile, WorkKind
from app.ingestion.clone import InvalidRepositoryURLError, validate_github_url
from app.models.change_analysis import ChangeAnalysisModel
from app.models.finding import FindingModel
from app.models.intelligence import IndexFactModel, IndexSnapshotModel
from app.models.scan import ScanModel
from app.remediation.capability import remediation_allowed, remediation_capability
from app.schemas.auth import CurrentUser, get_user_id
from app.schemas.change_analysis import ChangeAnalysisStatus
from app.schemas.enums import ScanStatus, UsageOperation
from app.schemas.workflow_event import WorkflowEventCreate, WorkflowEventType
from app.security.redaction import redact_secrets
from app.services.authorization_service import get_owned_finding_or_404, get_owned_scan_or_404
from app.services.finding_grounding import is_canonical_confirmed_finding
from app.services.quota_service import check_and_increment_quota
from app.services.workflow_event_service import WorkflowEventService

logger = logging.getLogger(__name__)

_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class SkillError(RuntimeError):
    """Domain error mapped cleanly to A2A task rejection or failure."""

    def __init__(self, code: str, message: str, *, rejected: bool = True) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.rejected = rejected


class UnsupportedSkillError(SkillError):
    pass


class InvalidSkillInputError(SkillError):
    pass


class InspectEvidenceParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: UUID
    query: str | None = Field(default=None, max_length=256)
    file_path: str | None = Field(default=None, max_length=512)
    symbol: str | None = Field(default=None, max_length=256)
    fact_kind: str | None = Field(default=None, max_length=32)
    limit: int = Field(default=15, ge=1, le=25)


class InspectAgentReportParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: UUID
    agent_id: str | None = Field(default=None, max_length=32)


class VerifyFindingParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: UUID


class AnalyzeRepositoryParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    repository_url: str = Field(min_length=1, max_length=512)
    branch: str | None = Field(default=None, max_length=256)
    idempotency_key: str | None = Field(default=None, max_length=128)
    timeout_seconds: int | None = Field(default=None, ge=1, le=1800)


class AnalyzeChangeParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    repository_url: str = Field(min_length=1, max_length=512)
    base_commit_sha: str = Field(pattern=r"^[0-9a-fA-F]{40}$")
    head_commit_sha: str = Field(pattern=r"^[0-9a-fA-F]{40}$")
    base_ref: str = Field(default="base", min_length=1, max_length=256)
    head_ref: str = Field(default="head", min_length=1, max_length=256)
    idempotency_key: str | None = Field(default=None, max_length=128)
    timeout_seconds: int | None = Field(default=None, ge=1, le=1800)


class ProposeRemediationParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: UUID
    mode: Literal["fix_plan", "patch"] = "fix_plan"
    idempotency_key: str | None = Field(default=None, max_length=128)
    timeout_seconds: int | None = Field(default=None, ge=1, le=1800)


SKILL_MODELS = {
    "inspect-repository-evidence": InspectEvidenceParams,
    "inspect-deterministic-agents": InspectAgentReportParams,
    "verify-finding-claims": VerifyFindingParams,
    "analyze-repository": AnalyzeRepositoryParams,
    "analyze-pull-request-impact": AnalyzeChangeParams,
    "propose-remediation-plan": ProposeRemediationParams,
}

ASYNC_WORK_SKILLS = frozenset({
    "analyze-repository",
    "analyze-pull-request-impact",
    "propose-remediation-plan",
})


@dataclass(frozen=True)
class AsyncWorkSubmission:
    skill_id: str
    work_item_id: str
    work_kind: str
    resource_type: str
    resource_id: str
    request_digest: str
    reused: bool


def infer_skill_id(explicit_skill: str | None, params: dict[str, Any]) -> str:
    """Resolve explicit skill or unambiguously infer from structured parameters."""
    if explicit_skill:
        if explicit_skill not in SKILL_MODELS:
            raise UnsupportedSkillError(
                "UNSUPPORTED_SKILL",
                f"Skill '{explicit_skill}' is not supported by RepoLens.",
            )
        return explicit_skill

    if "base_commit_sha" in params or "head_commit_sha" in params:
        return "analyze-pull-request-impact"
    if "repository_url" in params:
        return "analyze-repository"
    if "scan_id" in params:
        return "inspect-deterministic-agents" if "agent_id" in params else "inspect-repository-evidence"
    if "finding_id" in params:
        if "mode" in params:
            return "propose-remediation-plan"
        return "verify-finding-claims"

    raise InvalidSkillInputError(
        "MISSING_SKILL_OR_PARAMETERS",
        "Provide an explicit 'skill_id' (or unambiguous JSON parameters matching a declared RepoLens skill).",
    )


def parse_skill_request(
    explicit_skill: str | None,
    params: dict[str, Any],
) -> tuple[str, BaseModel]:
    skill_id = infer_skill_id(explicit_skill, params)
    model_cls = SKILL_MODELS[skill_id]
    try:
        validated = model_cls.model_validate(params)
    except ValidationError as exc:
        raise InvalidSkillInputError(
            "INVALID_SKILL_INPUT",
            f"Invalid parameters for skill '{skill_id}': {exc.error_count()} validation error(s).",
        ) from exc
    return skill_id, validated


def execute_inspect_evidence_skill(
    db: Session,
    *,
    params: InspectEvidenceParams,
    current_user: CurrentUser,
) -> dict[str, Any]:
    """Execute read-only evidence & index inspection bound strictly to a tenant-owned scan."""
    scan = get_owned_scan_or_404(db, str(params.scan_id), current_user)
    expected_commit = scan.commit_hash or "__missing_commit__"

    findings_query = (
        db.query(FindingModel)
        .options(selectinload(FindingModel.evidences))
        .filter(FindingModel.scan_id == scan.id)
    )
    if params.file_path:
        findings_query = findings_query.filter(
            FindingModel.evidences.any(file_path=params.file_path)
        )
    candidate_models = findings_query.order_by(FindingModel.id.asc()).limit(100).all()

    confirmed_findings: list[dict[str, Any]] = []
    search_needle = (params.query or params.symbol or "").strip().casefold()
    for finding in candidate_models:
        if not is_canonical_confirmed_finding(finding, expected_commit_sha=expected_commit):
            continue
        title = redact_secrets(finding.title or "")
        desc = redact_secrets(finding.description or "")
        anchors = []
        for ev in finding.evidences:
            if params.file_path and ev.file_path != params.file_path:
                continue
            anchors.append(
                {
                    "evidence_id": ev.id,
                    "file_path": ev.file_path,
                    "start_line": ev.start_line,
                    "end_line": ev.end_line,
                    "code_snippet": redact_secrets(ev.code_snippet or "")[:600],
                    "context_notes": redact_secrets(ev.context_notes or "")[:300],
                }
            )
        if search_needle:
            anchor_text = " ".join(
                f"{a['file_path']} {a['code_snippet']} {a['context_notes']}" for a in anchors
            )
            haystack = f"{title} {desc} {anchor_text}".casefold()
            if search_needle not in haystack:
                continue
        confirmed_findings.append(
            {
                "finding_id": finding.id,
                "category": finding.category,
                "severity": finding.severity,
                "title": title[:256],
                "verification_verdict": finding.verification_verdict,
                "evidences": anchors[:5],
            }
        )
        if len(confirmed_findings) >= params.limit:
            break

    snapshot = None
    fact_matches: list[dict[str, Any]] = []
    if scan.commit_hash and scan.commit_hash != "unknown":
        snapshot = (
            db.query(IndexSnapshotModel)
            .filter(
                IndexSnapshotModel.tenant_id == current_user.id,
                IndexSnapshotModel.commit_sha == scan.commit_hash,
            )
            .order_by(IndexSnapshotModel.accessed_at.desc())
            .first()
        )
    if snapshot is not None:
        fact_query = db.query(IndexFactModel).filter(
            IndexFactModel.tenant_id == current_user.id,
            IndexFactModel.repository_id == snapshot.repository_id,
        )
        if params.fact_kind:
            fact_query = fact_query.filter(IndexFactModel.kind == params.fact_kind)
        if params.file_path:
            fact_query = fact_query.filter(IndexFactModel.path == params.file_path)
        for fact in fact_query.limit(200).all():
            if params.symbol and params.symbol.casefold() not in fact.lookup.casefold() and params.symbol.casefold() not in fact.target.casefold():
                continue
            if search_needle and search_needle not in f"{fact.lookup} {fact.target} {fact.path}".casefold():
                continue
            fact_matches.append(
                {
                    "fact_id": fact.fact_id,
                    "kind": fact.kind,
                    "lookup": redact_secrets(fact.lookup)[:256],
                    "target": redact_secrets(fact.target)[:256],
                    "file_path": fact.path,
                    "payload": fact.payload if isinstance(fact.payload, dict) else {},
                }
            )
            if len(fact_matches) >= params.limit:
                break

    has_completed_scan = scan.status == ScanStatus.COMPLETED.value
    has_evidence = bool(confirmed_findings or fact_matches)
    abstained = (not has_completed_scan) or (bool(search_needle or params.file_path or params.symbol) and not has_evidence)
    uncertainty_reason = None
    if not has_completed_scan:
        uncertainty_reason = f"Scan '{scan.id}' is in status '{scan.status}' and has not finished verification."
    elif abstained:
        uncertainty_reason = "No indexed facts or verified evidence matched the bounded inspection filters."

    return {
        "skill_id": "inspect-repository-evidence",
        "scan_id": scan.id,
        "scan_status": scan.status,
        "repository_url": scan.repository_url,
        "commit_hash": scan.commit_hash,
        "snapshot_indexed": snapshot is not None,
        "index_snapshot_status": snapshot.status if snapshot is not None else "UNAVAILABLE",
        "verified_findings_returned": len(confirmed_findings),
        "verified_findings": confirmed_findings,
        "indexed_facts_returned": len(fact_matches),
        "indexed_facts": fact_matches,
        "abstained": abstained,
        "uncertainty_reason": uncertainty_reason,
    }


def execute_inspect_agent_report_skill(db: Session, *, params: InspectAgentReportParams,
                                      current_user: CurrentUser) -> dict[str, Any]:
    from app.agent_runtime.deterministic_harness import AGENT_AUTHORITIES, AGENT_IDS
    scan = get_owned_scan_or_404(db, str(params.scan_id), current_user)
    if params.agent_id is not None and params.agent_id not in AGENT_IDS:
        raise InvalidSkillInputError("UNKNOWN_AGENT", "Unknown deterministic agent identifier.")
    metadata = scan.model_metadata or {}
    report = metadata.get("deterministic_agent_report")
    if (scan.status != ScanStatus.COMPLETED.value or not isinstance(report, dict)
            or report.get("schema") != "deterministic-agents/2"
            or report.get("scan_id") != scan.id or report.get("commit_sha") != scan.commit_hash):
        return {"skill_id": "inspect-deterministic-agents", "scan_id": scan.id,
                "abstained": True, "reason": "No deterministic agent report recorded for this scan."}
    agents = report.get("agents")
    if not isinstance(agents, dict) or set(agents) != AGENT_IDS:
        return {"skill_id": "inspect-deterministic-agents", "scan_id": scan.id,
                "abstained": True, "reason": "Incomplete agent receipt inventory."}
    selected = [params.agent_id] if params.agent_id else sorted(AGENT_IDS)
    statuses = {}
    authorities = {}
    for agent in selected:
        receipt = agents.get(agent)
        status = receipt.get("status") if isinstance(receipt, dict) else None
        statuses[agent] = status if status in ("OBSERVED", "LIMITED", "NOT_OBSERVED", "NOT_REQUESTED") else "NOT_OBSERVED"
        authority = receipt.get("authority_state") if isinstance(receipt, dict) else None
        authorities[agent] = authority if (isinstance(receipt, dict)
            and receipt.get("required_authority") == AGENT_AUTHORITIES[agent]
            and authority in ("RECORDED", "LIMITED", "NOT_OBSERVED", "NOT_REQUESTED")) else "NOT_OBSERVED"
    # Flat, bounded projections survive the existing nested A2A redaction envelope.
    records = report.get("model_execution_records")
    return {"skill_id": "inspect-deterministic-agents", "scan_id": scan.id,
            "commit_hash": scan.commit_hash, "abstained": True,
            "scope": "Recorded agent execution coverage, not vulnerability proof",
            "model_execution_records": records if type(records) is int and records >= 0 else None,
            "execution_scope": report.get("execution_scope") if report.get("execution_scope") in ("WORKFLOW", "EXACT_REUSE") else "UNRECORDED",
            "zero_model_provenance_recorded": report.get("zero_model_provenance_recorded") is True and type(records) is int and records == 0,
            "inference_attempts_measured": False,
            "agent_statuses": statuses, "agent_authority_states": authorities}


def execute_verify_finding_skill(
    db: Session,
    *,
    params: VerifyFindingParams,
    current_user: CurrentUser,
) -> dict[str, Any]:
    """Inspect atomic claims and source anchors for a tenant-owned finding without fabrication."""
    finding = get_owned_finding_or_404(db, str(params.finding_id), current_user)
    scan = get_owned_scan_or_404(db, str(finding.scan_id), current_user)
    expected_commit = scan.commit_hash or "__missing_commit__"
    canonical_ok = is_canonical_confirmed_finding(finding, expected_commit_sha=expected_commit)

    claims = claims_from_metadata(finding.model_metadata)
    claims_summary = [
        {
            "claim_id": claim.claim_id,
            "claim_type": claim.claim_type.value,
            "claim_text": redact_secrets(claim.claim_text)[:512],
            "verification_state": claim.verification_state.value,
            "verification_reason": redact_secrets(claim.verification_reason or "")[:512] or None,
            "cited_evidence_ids": list(claim.evidence_ids[:8]),
        }
        for claim in claims[:16]
    ]
    anchors = [
        {
            "evidence_id": ev.id,
            "file_path": ev.file_path,
            "start_line": ev.start_line,
            "end_line": ev.end_line,
            "code_snippet": redact_secrets(ev.code_snippet or "")[:600],
        }
        for ev in finding.evidences[:10]
    ]
    gaps = [
        item["claim_id"]
        for item in claims_summary
        if item["verification_state"] != "VERIFIED"
    ]
    abstained = not canonical_ok

    return {
        "skill_id": "verify-finding-claims",
        "finding_id": finding.id,
        "scan_id": scan.id,
        "commit_hash": scan.commit_hash,
        "verification_verdict": finding.verification_verdict,
        "is_canonical_confirmed": canonical_ok,
        "abstained": abstained,
        "verification_reason": redact_secrets(finding.verification_reason or "")[:1000] or None,
        "claims_count": len(claims_summary),
        "claims": claims_summary,
        "evidence_anchors": anchors,
        "unresolved_claim_ids": gaps,
    }


def _scan_budget() -> RequestBudget:
    settings = get_settings()
    model_free = settings.AI_EXECUTION_MODE == "DETERMINISTIC"
    return RequestBudget(
        max_wall_clock_seconds=settings.MAX_SCAN_DURATION_SECONDS,
        max_ai_calls=0 if model_free else 20,
        max_input_tokens=0 if model_free else 1_000_000,
        max_output_tokens=0 if model_free else 250_000,
        max_escalation_tier=0 if model_free else 2,
        max_retrieval_context_tokens=250_000,
    )


def _change_budget() -> RequestBudget:
    settings = get_settings()
    model_free = settings.AI_EXECUTION_MODE == "DETERMINISTIC"
    return RequestBudget(
        max_wall_clock_seconds=settings.MAX_SCAN_DURATION_SECONDS,
        max_ai_calls=0 if model_free else 12,
        max_input_tokens=0 if model_free else 500_000,
        max_output_tokens=0 if model_free else 100_000,
        max_escalation_tier=0 if model_free else 2,
        max_retrieval_context_tokens=250_000,
    )


def submit_analyze_repository_skill(
    db: Session,
    *,
    params: AnalyzeRepositoryParams,
    current_user: CurrentUser,
    request_id: str,
) -> AsyncWorkSubmission:
    """Validate and submit a durable SCAN work item through WorkSubmissionService."""
    try:
        normalized_url = validate_github_url(params.repository_url)
    except InvalidRepositoryURLError as exc:
        raise InvalidSkillInputError("INVALID_REPOSITORY_URL", f"Invalid repository URL: {exc}") from exc

    if missing_scan_storage_tables(db):
        raise SkillError(
            "DATABASE_MIGRATION_REQUIRED",
            "Repository analysis storage is not ready. Apply database migrations.",
            rejected=False,
        )

    settings = get_settings()
    ext_id = (
        idempotency_identity("scan-create", params.idempotency_key, maximum=settings.IDEMPOTENCY_KEY_MAX_LENGTH)
        if params.idempotency_key
        else None
    )
    scan_id = deterministic_resource_id(current_user.id, "scan", ext_id) if ext_id else str(uuid4())
    req_payload = {"repository_url": normalized_url, "branch": params.branch}
    submission_service = WorkSubmissionService()

    if ext_id:
        existing_work = submission_service.find_by_external_identity(
            db,
            tenant_id=current_user.id,
            work_kind=WorkKind.SCAN,
            identity=ext_id,
        )
        if existing_work is not None:
            try:
                submission = submission_service.submit(
                    db,
                    tenant_id=current_user.id,
                    actor_id=current_user.id,
                    request_id=request_id,
                    work_kind=WorkKind.SCAN,
                    resource_type="SCAN",
                    resource_id=scan_id,
                    request_payload=req_payload,
                    idempotency_key=ext_id,
                    external_idempotency_key=ext_id,
                    resource_profile=ResourceProfile.SMALL_REPO_SCAN,
                    budget=_scan_budget(),
                    allow_when_paused=True,
                )
            except IdempotencyConflict as exc:
                raise InvalidSkillInputError("IDEMPOTENCY_CONFLICT", str(exc)) from exc
            db.commit()
            return AsyncWorkSubmission(
                skill_id="analyze-repository",
                work_item_id=submission.result.work_item_id,
                work_kind=WorkKind.SCAN.value,
                resource_type="SCAN",
                resource_id=existing_work.resource_id,
                request_digest=request_digest(req_payload),
                reused=True,
            )

    try:
        require_acquisition_available(settings)
    except Exception as exc:
        raise SkillError("ACQUISITION_UNAVAILABLE", str(exc), rejected=False) from exc

    check_and_increment_quota(db, current_user.id, UsageOperation.SCAN_CREATE.value, settings=settings)

    scan_model = ScanModel(
        id=scan_id,
        repository_url=normalized_url,
        branch=params.branch,
        owner_user_id=get_user_id(current_user),
        status=ScanStatus.PENDING.value,
        created_at=_utc_now(),
        model_metadata={"requested_branch": params.branch, "origin": "a2a"} if params.branch else {"origin": "a2a"},
    )
    db.add(scan_model)
    try:
        submission = submission_service.submit(
            db,
            tenant_id=current_user.id,
            actor_id=current_user.id,
            request_id=request_id,
            work_kind=WorkKind.SCAN,
            resource_type="SCAN",
            resource_id=scan_id,
            request_payload=req_payload,
            idempotency_key=ext_id or f"a2a-scan:{scan_id}",
            external_idempotency_key=ext_id,
            resource_profile=ResourceProfile.SMALL_REPO_SCAN,
            budget=_scan_budget(),
        )
    except NewWorkPaused as exc:
        db.rollback()
        raise SkillError("NEW_JOBS_PAUSED", str(exc), rejected=False) from exc
    except IdempotencyConflict as exc:
        db.rollback()
        raise InvalidSkillInputError("IDEMPOTENCY_CONFLICT", str(exc)) from exc

    WorkflowEventService.emit_critical(
        db=db,
        event=WorkflowEventCreate(
            event_type=WorkflowEventType.SCAN_CREATED,
            scan_id=UUID(scan_model.id),
            actor_user_id=current_user.id,
            message="Scan queued via A2A protocol",
            metadata_payload={"repository_url": normalized_url, "branch": params.branch},
        ),
    )
    db.commit()
    DurableWorkDispatcher.nudge()
    return AsyncWorkSubmission(
        skill_id="analyze-repository",
        work_item_id=submission.result.work_item_id,
        work_kind=WorkKind.SCAN.value,
        resource_type="SCAN",
        resource_id=scan_id,
        request_digest=request_digest(req_payload),
        reused=submission.result.reused,
    )


def submit_change_analysis_skill(
    db: Session,
    *,
    params: AnalyzeChangeParams,
    current_user: CurrentUser,
    request_id: str,
) -> AsyncWorkSubmission:
    """Validate and submit a durable CHANGE_ANALYSIS work item through WorkSubmissionService."""
    try:
        normalized_url = validate_github_url(params.repository_url)
    except InvalidRepositoryURLError as exc:
        raise InvalidSkillInputError("INVALID_REPOSITORY_URL", f"Invalid repository URL: {exc}") from exc

    path_parts = [p for p in normalized_url.split("/") if p]
    if len(path_parts) < 2:
        raise InvalidSkillInputError("INVALID_REPOSITORY_URL", "Repository URL must include owner and repository name.")
    owner, repo = path_parts[-2], path_parts[-1].removesuffix(".git")
    settings = get_settings()
    ext_id = (
        idempotency_identity("change-analysis-create", params.idempotency_key, maximum=settings.IDEMPOTENCY_KEY_MAX_LENGTH)
        if params.idempotency_key
        else None
    )
    analysis_id = deterministic_resource_id(current_user.id, "change-analysis", ext_id) if ext_id else str(uuid4())
    req_payload = {
        "repository_url": normalized_url,
        "base_ref": params.base_ref,
        "base_commit_sha": params.base_commit_sha.lower(),
        "head_ref": params.head_ref,
        "head_commit_sha": params.head_commit_sha.lower(),
    }
    submission_service = WorkSubmissionService()

    try:
        require_acquisition_available(settings)
    except Exception as exc:
        raise SkillError("ACQUISITION_UNAVAILABLE", str(exc), rejected=False) from exc

    check_and_increment_quota(db, current_user.id, UsageOperation.CHANGE_ANALYSIS_CREATE.value, settings=settings)

    analysis_model = ChangeAnalysisModel(
        id=analysis_id,
        repository_url=normalized_url,
        repository_owner=owner,
        repository_name=repo,
        base_ref=params.base_ref,
        base_commit_sha=params.base_commit_sha.lower(),
        head_ref=params.head_ref,
        head_commit_sha=params.head_commit_sha.lower(),
        owner_user_id=get_user_id(current_user),
        status=ChangeAnalysisStatus.PENDING.value,
        model_metadata={"origin": "a2a"},
    )
    db.add(analysis_model)
    try:
        submission = submission_service.submit(
            db,
            tenant_id=current_user.id,
            actor_id=current_user.id,
            request_id=request_id,
            work_kind=WorkKind.CHANGE_ANALYSIS,
            resource_type="CHANGE_ANALYSIS",
            resource_id=analysis_id,
            request_payload=req_payload,
            idempotency_key=ext_id or f"a2a-change:{analysis_id}",
            external_idempotency_key=ext_id,
            resource_profile=ResourceProfile.CHANGE_ANALYSIS,
            budget=_change_budget(),
        )
    except NewWorkPaused as exc:
        db.rollback()
        raise SkillError("NEW_JOBS_PAUSED", str(exc), rejected=False) from exc
    except IdempotencyConflict as exc:
        db.rollback()
        raise InvalidSkillInputError("IDEMPOTENCY_CONFLICT", str(exc)) from exc

    WorkflowEventService.emit_critical(
        db=db,
        event=WorkflowEventCreate(
            event_type=WorkflowEventType.CHANGE_ANALYSIS_REQUESTED,
            change_analysis_id=UUID(analysis_id),
            actor_user_id=current_user.id,
            message=f"Change analysis queued via A2A for {owner}/{repo}",
            metadata_payload=req_payload,
        ),
    )
    db.commit()
    DurableWorkDispatcher.nudge()
    return AsyncWorkSubmission(
        skill_id="analyze-pull-request-impact",
        work_item_id=submission.result.work_item_id,
        work_kind=WorkKind.CHANGE_ANALYSIS.value,
        resource_type="CHANGE_ANALYSIS",
        resource_id=analysis_id,
        request_digest=request_digest(req_payload),
        reused=submission.result.reused,
    )


def submit_remediation_skill(
    db: Session,
    *,
    params: ProposeRemediationParams,
    current_user: CurrentUser,
    request_id: str,
) -> AsyncWorkSubmission:
    """Queue a FIX_PLAN or PATCH_GENERATION task enforcing CONFIRMED finding & HITL boundaries."""
    finding, scan = _get_verified_finding_and_scan(params.finding_id, current_user, db)
    finding_model = get_owned_finding_or_404(db, str(params.finding_id), current_user)
    kind = WorkKind.PATCH_GENERATION if params.mode == "patch" else WorkKind.FIX_PLAN

    settings = get_settings()
    model_free = settings.AI_EXECUTION_MODE == "DETERMINISTIC"
    if not remediation_allowed(finding, mode=settings.AI_EXECUTION_MODE, kind=kind):
        raise SkillError(
            "MODEL_FREE_CAPABILITY_UNAVAILABLE",
            remediation_capability(finding, mode=settings.AI_EXECUTION_MODE)["reason"]
            or "No qualified deterministic remediation implementation is available for this finding in DETERMINISTIC mode.",
            rejected=False,
        )

    scope = kind.value.lower().replace("_", "-")
    ext_id = (
        idempotency_identity(scope, params.idempotency_key, maximum=settings.IDEMPOTENCY_KEY_MAX_LENGTH)
        if params.idempotency_key
        else None
    )
    semantic_id = _remediation_request_identity(
        db, tenant_id=current_user.id, kind=kind, finding_id=params.finding_id,
        revision=scan.commit_hash, client_identity=ext_id,
    )
    profile = (
        ResourceProfile.CHANGE_ANALYSIS
        if model_free and kind != WorkKind.PATCH_GENERATION
        else ResourceProfile.PATCH_GENERATION
        if kind == WorkKind.PATCH_GENERATION
        else ResourceProfile.LLM_REASONING
    )
    budget = RequestBudget(
        max_wall_clock_seconds=settings.MAX_SCAN_DURATION_SECONDS,
        max_ai_calls=0 if model_free else (6 if kind != WorkKind.PATCH_GENERATION else 10),
        max_input_tokens=0 if model_free else 250_000,
        max_output_tokens=0 if model_free else 50_000,
        max_escalation_tier=0 if model_free else 2,
        max_retrieval_context_tokens=125_000,
    )
    meta = finding_model.model_metadata if isinstance(finding_model.model_metadata, dict) else {}
    provenance = meta.get("provenance") or (meta.get("extra_metadata") or {}).get("provenance") or {}
    input_artifact_id = provenance.get("finding_artifact_id")
    req_payload = {"finding_id": str(params.finding_id), "revision_id": scan.commit_hash}

    try:
        submission = WorkSubmissionService().submit(
            db,
            tenant_id=current_user.id,
            actor_id=current_user.id,
            request_id=request_id,
            work_kind=kind,
            resource_type="FINDING",
            resource_id=str(params.finding_id),
            request_payload=req_payload,
            idempotency_key=semantic_id,
            external_idempotency_key=ext_id,
            resource_profile=profile,
            budget=budget,
            input_artifact_id=input_artifact_id,
        )
        if kind == WorkKind.PATCH_GENERATION and not submission.result.reused:
            check_and_increment_quota(db, current_user.id, UsageOperation.PATCH_GENERATE.value, settings=settings)
        db.commit()
    except NewWorkPaused as exc:
        db.rollback()
        raise SkillError("NEW_JOBS_PAUSED", str(exc), rejected=False) from exc
    except IdempotencyConflict as exc:
        db.rollback()
        raise InvalidSkillInputError("IDEMPOTENCY_CONFLICT", str(exc)) from exc

    DurableWorkDispatcher.nudge()
    return AsyncWorkSubmission(
        skill_id="propose-remediation-plan",
        work_item_id=submission.result.work_item_id,
        work_kind=kind.value,
        resource_type="FINDING",
        resource_id=str(params.finding_id),
        request_digest=request_digest(req_payload),
        reused=submission.result.reused,
    )


__all__ = [
    "ASYNC_WORK_SKILLS",
    "AnalyzeChangeParams",
    "AnalyzeRepositoryParams",
    "AsyncWorkSubmission",
    "InspectEvidenceParams",
    "InvalidSkillInputError",
    "ProposeRemediationParams",
    "SKILL_MODELS",
    "SkillError",
    "UnsupportedSkillError",
    "VerifyFindingParams",
    "execute_inspect_evidence_skill",
    "execute_verify_finding_skill",
    "parse_skill_request",
    "submit_analyze_repository_skill",
    "submit_change_analysis_skill",
    "submit_remediation_skill",
]
