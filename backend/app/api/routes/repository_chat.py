"""Authenticated conversations over saved repository snapshots."""

import re
from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field, StringConstraints
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user, verify_csrf
from app.core.config import get_settings
from app.core.database import get_db
from app.execution.application import NewWorkPaused, WorkPolicyViolation
from app.execution.dispatcher import DurableWorkDispatcher
from app.execution.types import TERMINAL_STATES, WorkKind
from app.models.execution import WorkItemModel
from app.models.finding import EvidenceModel, FindingModel
from app.models.repository_chat import RepositoryChatModel, now
from app.models.scan import ScanModel
from app.schemas.auth import CurrentUser
from app.security.redaction import redact_secrets
from app.services.authorization_service import get_owned_scan_or_404
from app.services.causal_investigation import (
    MAX_BATCHES,
    combined_investigation,
    investigation_result,
    retry_investigation,
    submit_investigation,
)
from app.services.repository_chat import (
    answer,
    compose_answer,
    investigation_answer,
    route_question,
)
from app.services.source_review import (
    SourceTarget,
    submit_source_review,
    target_from_question,
)

router = APIRouter(prefix="/repository-chat", tags=["Repository Chat"], dependencies=[Depends(verify_csrf)])
MAX_CHATS = 80
MAX_TURNS = 40
Title = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]
Question = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]


class NewChat(BaseModel):
    scan_id: UUID
    revision: str = Field(pattern=r"^[0-9a-f]{40}$")


class RenameChat(BaseModel):
    title: Title


class ChatTurn(BaseModel):
    request_id: UUID
    version: int = Field(ge=0)
    question: Question
    replace_turn: UUID | None = None


def _owned(db, user):
    return (db.query(RepositoryChatModel).join(ScanModel, ScanModel.id == RepositoryChatModel.scan_id)
            .filter(RepositoryChatModel.owner_user_id == user.id, ScanModel.owner_user_id == user.id,
                    ScanModel.status == "COMPLETED", ScanModel.commit_hash == RepositoryChatModel.revision))


def _get(db, user, chat_id):
    chat = _owned(db, user).filter(RepositoryChatModel.id == str(chat_id)).first()
    if chat is None:
        raise HTTPException(404, "Conversation not found.")
    return chat


def _summary(chat):
    return {name: getattr(chat, name) for name in ("id", "scan_id", "revision", "title", "updated_at", "version")}


def _owned_investigation(db, chat, job_id):
    job = db.get(WorkItemModel, job_id)
    payload = job.request_payload if job is not None else None
    if (job is not None and job.tenant_id == chat.owner_user_id and job.work_kind == WorkKind.CAUSAL_INVESTIGATION.value
            and isinstance(payload, dict) and payload.get("chat") == chat.id and payload.get("scan") == chat.scan_id
            and payload.get("revision") == chat.revision):
        return job
    return None


def _batch_chain(db, chat, scan, job, report):
    reports = [report]
    if job.request_payload.get("batch") == 0:
        while len(reports) < MAX_BATCHES and (next_id := job.outcome_detail.get("next_job_id")):
            child = _owned_investigation(db, chat, next_id)
            if (not child or child.request_payload.get("continue_from") != job.id
                    or child.request_payload.get("turn") != job.request_payload.get("turn")
                    or child.request_payload.get("batch") != len(reports)):
                break
            if child.state not in TERMINAL_STATES:
                return child, reports
            current = investigation_result(db, child, scan)
            if (not current or current.snapshot != report.snapshot
                    or current.coverage.plan_digest != report.coverage.plan_digest
                    or current.coverage.previously_dispatched != report.coverage.eligible_files - reports[-1].coverage.pending_files):
                break
            reports.append(current)
            job = child
    return job, reports


_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _ranked_scan_findings(db, scan) -> list[dict]:
    if scan is None:
        return []
    rows = (
        db.query(FindingModel)
        .filter(FindingModel.scan_id == scan.id, FindingModel.verification_verdict == "CONFIRMED")
        .order_by(FindingModel.id)
        .limit(40)
        .all()
    )
    if not rows:
        return []
    rows.sort(key=lambda r: (_SEVERITY_ORDER.get(str(r.severity).upper(), 9), r.id))
    out: list[dict] = []
    for row in rows[:8]:
        evs = (
            db.query(EvidenceModel)
            .filter(EvidenceModel.finding_id == row.id)
            .order_by(EvidenceModel.id)
            .limit(4)
            .all()
        )
        out.append({
            "id": row.id,
            "severity": str(row.severity).upper(),
            "title": row.title,
            "description": row.description,
            "mitigation": row.mitigation_guidance,
            "rule_id": row.rule_id,
            "source_tool": row.source_tool,
            "evidences": [
                {
                    "file_path": ev.file_path,
                    "start_line": ev.start_line,
                    "end_line": ev.end_line,
                    "code_snippet": ev.code_snippet,
                    "context_notes": ev.context_notes,
                }
                for ev in evs
            ],
        })
    return out


def _investigation_answer(db, chat, scan, context, *, question: str | None = None):
    job_id = context["investigation_job_id"]
    job = _owned_investigation(db, chat, job_id) if scan is not None else None
    report = None
    if job is not None:
        report = investigation_result(db, job, scan)
        if report is None and job.state not in TERMINAL_STATES:
            return {**answer("UNKNOWN", "Causal investigation in progress",
                             "Checking the pinned repository source for supported failure conditions."),
                    "investigation_job_id": job_id}
    if report is None:
        return answer("UNKNOWN", "Investigation evidence unavailable",
                      "No authoritative investigation result is available for this repository snapshot.")
    tip, reports = _batch_chain(db, chat, scan, job, report)
    if tip.state not in TERMINAL_STATES:
        return {**answer("UNKNOWN", "Causal investigation in progress",
                         f"{reports[-1].coverage.pending_files} files remain in the pinned inventory."),
                "investigation_job_id": tip.id}
    if len(reports) > 1:
        report = combined_investigation(reports)
    return investigation_answer(
        report,
        context["review_focus"],
        scan_findings=_ranked_scan_findings(db, scan),
        scan_id=scan.id if scan is not None else None,
        question=question,
    )


def _detail(db, chat):
    turns = []
    scan = None
    for turn in chat.turns:
        result = turn["answer"]
        if turn["context"].get("investigation_job_id"):
            if scan is None:
                scan = db.get(ScanModel, chat.scan_id)
            result = _investigation_answer(db, chat, scan, turn["context"], question=turn.get("question"))
        turns.append({"id": turn["id"], "question": turn["question"], "answer": result})
    return {**_summary(chat), "turns": turns}


def _private(response):
    response.headers["Cache-Control"] = "private, no-store"


class SourceReviewJob(BaseModel):
    job_id: str
    state: str


def _source_review_job(db, chat, target, *, prior_job_id=None):
    try:
        queued = submit_source_review(db, chat, target, prior_job_id=prior_job_id)
    except (NewWorkPaused, WorkPolicyViolation, ValueError) as exc:
        raise HTTPException(409, str(exc)) from exc
    return SourceReviewJob(job_id=queued.work_item_id, state=queued.state.value)


@router.post("/conversations/{chat_id}/source-reviews", status_code=202, response_model=SourceReviewJob)
def create_source_review(chat_id: UUID, body: SourceTarget, response: Response,
                         user: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    job = _source_review_job(db, _get(db, user, chat_id), body)
    db.commit()
    _private(response)
    DurableWorkDispatcher.nudge()
    return job


@router.get("/conversations")
def list_chats(response: Response, user: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    _private(response)
    summary = [getattr(RepositoryChatModel, key) for key in ("id", "scan_id", "revision", "title", "updated_at", "version")]
    rows = _owned(db, user).with_entities(*summary).order_by(RepositoryChatModel.updated_at.desc(), RepositoryChatModel.id).limit(MAX_CHATS).all()
    return [_summary(row) for row in rows]


@router.post("/conversations", status_code=201)
def create_chat(body: NewChat, response: Response, user: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    scan = get_owned_scan_or_404(db, str(body.scan_id), user)
    if scan.status != "COMPLETED" or scan.commit_hash != body.revision:
        raise HTTPException(409, "Select a completed scan at this exact revision.")
    if db.query(RepositoryChatModel).filter_by(owner_user_id=user.id).count() >= MAX_CHATS:
        raise HTTPException(409, "Conversation limit reached. Delete a conversation before creating another.")
    chat = RepositoryChatModel(id=str(uuid4()), owner_user_id=user.id, scan_id=scan.id, revision=body.revision, title="New chat")
    db.add(chat)
    db.commit()
    _private(response)
    return _detail(db, chat)


@router.get("/conversations/{chat_id}")
def get_chat(chat_id: UUID, response: Response, user: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    _private(response)
    return _detail(db, _get(db, user, chat_id))


@router.patch("/conversations/{chat_id}")
def rename_chat(chat_id: UUID, body: RenameChat, response: Response,
                user: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    chat = _get(db, user, chat_id)
    changed = db.query(RepositoryChatModel).filter_by(id=chat.id, owner_user_id=user.id, version=chat.version).update(
        {"title": redact_secrets(body.title), "updated_at": now(), "version": chat.version + 1})
    if changed != 1:
        db.rollback()
        raise HTTPException(409, "Conversation changed. Reopen it and try again.")
    db.commit()
    _private(response)
    return _summary(chat)


@router.delete("/conversations/{chat_id}", status_code=204)
def delete_chat(chat_id: UUID, user: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)) -> None:
    db.delete(_get(db, user, chat_id))
    db.commit()


@router.post("/conversations/{chat_id}/turns")
def ask(chat_id: UUID, body: ChatTurn, response: Response,
        user: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    chat = _get(db, user, chat_id)
    _private(response)
    request_id = str(body.request_id)
    if any(turn["id"] == request_id for turn in chat.turns):
        return _detail(db, chat)
    if chat.version != body.version:
        raise HTTPException(409, "Conversation changed. Reopen it and try again.")
    existing = chat.turns
    prior_review_job = None
    if body.replace_turn is not None:
        if not existing or existing[-1]["id"] != str(body.replace_turn):
            raise HTTPException(409, "Only the latest answer can be regenerated.")
        question = existing[-1]["question"]
        prior_review_job = existing[-1]["answer"].get("source_review_job_id")
        existing = existing[:-1]
    else:
        if len(existing) >= MAX_TURNS:
            raise HTTPException(409, "This conversation has reached its message limit. Start a new chat to continue.")
        question = redact_secrets(body.question)
    scan = get_owned_scan_or_404(db, chat.scan_id, user)
    if scan.status != "COMPLETED" or scan.commit_hash != chat.revision:
        raise HTTPException(409, "The conversation's saved snapshot is no longer available.")
    previous = existing[-1]["context"] if existing else {}
    target = target_from_question(question, previous)
    context = route_question(question, previous)
    wake_worker = False
    from app.services.source_review import causal_investigation_allowed
    settings = get_settings()
    investigation_enabled = causal_investigation_allowed(settings)
    if target:
        job = _source_review_job(db, chat, target, prior_job_id=prior_review_job)
        context = {"intent": "source", "anchor": target.symbol or target.path, "finding_id": ""}
        result = {"status": "UNKNOWN", "title": "Source verification",
                  "markdown": "Source check requested for the exact saved revision.",
                  "citations": [], "details": [], "source_review_job_id": job.job_id}
        wake_worker = True
    elif context["intent"] == "critical_review" and context.get("investigation_job_id"):
        if investigation_enabled and context["review_focus"] == "continue":
            prior = _owned_investigation(db, chat, context["investigation_job_id"])
            report = investigation_result(db, prior, scan) if prior else None
            if report:
                prior, reports = _batch_chain(db, chat, scan, prior, report)
                report = reports[-1] if prior.state == "SUCCEEDED" else None
            if report and report.coverage.scope == "repository" and report.coverage.pending_files:
                try:
                    job = submit_investigation(db, chat, request_id, continue_from=prior.id)
                except (NewWorkPaused, WorkPolicyViolation, ValueError) as exc:
                    raise HTTPException(409, str(exc)) from exc
                context["investigation_job_id"] = job.work_item_id
                wake_worker = True
        if investigation_enabled and context["review_focus"] == "verification":
            prior = _owned_investigation(db, chat, context["investigation_job_id"])
            try:
                retry = retry_investigation(db, chat, scan, prior)
            except (NewWorkPaused, WorkPolicyViolation, ValueError) as exc:
                raise HTTPException(409, str(exc)) from exc
            if retry is not None:
                context["investigation_job_id"] = retry.work_item_id
                wake_worker = True
        result = _investigation_answer(db, chat, scan, context, question=question)
    elif context["intent"] == "critical_review" and investigation_enabled:
        anchor = context["anchor"]
        try:
            scope = (SourceTarget(path=anchor) if "." in anchor else SourceTarget(symbol=anchor)) if anchor else None
            entire = re.search(r"\b(?:whole|entire|full|complete) (?:repository|repo|codebase)\b", question, re.I)
            job = submit_investigation(db, chat, request_id, scope, batch=0 if entire and not scope else None)
        except (NewWorkPaused, WorkPolicyViolation, ValueError) as exc:
            raise HTTPException(409, str(exc)) from exc
        context["investigation_job_id"] = job.work_item_id
        result = _investigation_answer(db, chat, scan, context, question=question)
        wake_worker = True
    else:
        result = compose_answer(db, scan, user.id, context)
    values = {"turns": [*existing, {"id": request_id, "question": question, "answer": result, "context": context}],
              "version": body.version + 1, "updated_at": now()}
    if chat.title == "New chat":
        values["title"] = re.sub(r"\s+", " ", question).strip()[:72]
    changed = db.query(RepositoryChatModel).filter_by(id=chat.id, owner_user_id=user.id, version=body.version).update(values)
    if changed != 1:
        db.rollback()
        raise HTTPException(409, "Conversation changed. Reopen it and try again.")
    db.commit()
    if wake_worker:
        DurableWorkDispatcher.nudge()
    return _detail(db, _get(db, user, chat_id))
