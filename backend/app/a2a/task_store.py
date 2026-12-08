"""Durable tenant-scoped SQL TaskStore backed by RepoLens persistence."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import logging
from typing import Any

from a2a import types as a2a_types
from a2a.server.context import ServerCallContext
from a2a.server.tasks.task_store import TaskStore
from a2a.utils.errors import InvalidParamsError, TaskNotFoundError
from a2a.utils.task import apply_history_length
from sqlalchemy import and_, or_
from sqlalchemy.orm import Session

from app.a2a.auth import current_user_from_call_context
from app.a2a.db import open_a2a_db_session
from app.a2a.proto import data_part, dict_to_struct, struct_to_dict, task_from_json, task_to_json, text_part, utc_timestamp
from app.execution.types import ExecutionState, WorkKind
from app.models.a2a import A2ATaskModel
from app.models.change_analysis import ChangeAnalysisModel
from app.models.execution import WorkItemModel
from app.models.patch import PatchModel
from app.models.scan import ScanModel
from app.schemas.enums import PatchStatus

logger = logging.getLogger(__name__)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime | None) -> datetime:
    if dt is None:
        return _utc_now()
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _encode_cursor(updated_at: datetime, task_id: str) -> str:
    return f"{_aware(updated_at).isoformat()}|{task_id}"


def _decode_cursor(token: str) -> tuple[datetime, str]:
    raw = (token or "").strip()
    if "|" not in raw:
        raise InvalidParamsError(message="Invalid page_token")
    ts_part, id_part = raw.split("|", 1)
    try:
        parsed_ts = _aware(datetime.fromisoformat(ts_part))
    except ValueError as exc:
        raise InvalidParamsError(message="Invalid page_token timestamp") from exc
    if not id_part:
        raise InvalidParamsError(message="Invalid page_token task id")
    return parsed_ts, id_part


def _metadata_field(meta: dict[str, Any], *keys: str) -> str | None:
    for key in keys:
        val = meta.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()[:128]
    return None


def _reconcile_task_with_domain(db: Session, row: A2ATaskModel, task: a2a_types.Task) -> tuple[a2a_types.Task, bool]:
    """Refresh non-terminal task status when a background worker advanced the linked WorkItem."""
    if not row.work_item_id:
        return task, False
    if task.status.state not in {
        a2a_types.TaskState.TASK_STATE_SUBMITTED,
        a2a_types.TaskState.TASK_STATE_WORKING,
    }:
        return task, False

    work = (
        db.query(WorkItemModel)
        .filter(
            WorkItemModel.id == row.work_item_id,
            WorkItemModel.tenant_id == row.tenant_id,
        )
        .first()
    )
    if work is None:
        return task, False

    changed = False
    work_state = str(work.state)
    updated_task = a2a_types.Task()
    updated_task.CopyFrom(task)
    updated_meta = struct_to_dict(updated_task.metadata) if updated_task.HasField("metadata") else {}
    updated_meta["work_state"] = work_state

    if work_state == ExecutionState.CANCELLED.value:
        updated_task.status.state = a2a_types.TaskState.TASK_STATE_CANCELED
        updated_task.status.timestamp.CopyFrom(utc_timestamp(work.terminal_at or work.updated_at))
        updated_task.status.message.CopyFrom(
            a2a_types.Message(
                message_id=f"{task.id}-canceled",
                role=a2a_types.Role.ROLE_AGENT,
                context_id=task.context_id,
                task_id=task.id,
                parts=[text_part("Task canceled in RepoLens durable execution engine.")],
            )
        )
        changed = True
    elif work_state in {ExecutionState.FAILED.value, ExecutionState.TIMED_OUT.value}:
        updated_task.status.state = a2a_types.TaskState.TASK_STATE_FAILED
        updated_task.status.timestamp.CopyFrom(utc_timestamp(work.terminal_at or work.updated_at))
        updated_task.status.message.CopyFrom(
            a2a_types.Message(
                message_id=f"{task.id}-failed",
                role=a2a_types.Role.ROLE_AGENT,
                context_id=task.context_id,
                task_id=task.id,
                parts=[text_part(f"Execution terminated with state {work_state}.")],
            )
        )
        changed = True
    elif work_state in {ExecutionState.LEASED.value, ExecutionState.RUNNING.value}:
        if updated_task.status.state != a2a_types.TaskState.TASK_STATE_WORKING:
            updated_task.status.state = a2a_types.TaskState.TASK_STATE_WORKING
            updated_task.status.timestamp.CopyFrom(utc_timestamp(work.started_at or work.updated_at))
            changed = True
    elif work_state == ExecutionState.SUCCEEDED.value:
        artifact_payload = _load_completed_domain_payload(db, work=work, tenant_id=row.tenant_id)
        if work.work_kind in {WorkKind.FIX_PLAN.value, WorkKind.PATCH_GENERATION.value} and artifact_payload.get("requires_human_approval"):
            updated_task.status.state = a2a_types.TaskState.TASK_STATE_INPUT_REQUIRED
            summary_msg = "Remediation candidate generated and paused awaiting explicit human approval."
        else:
            updated_task.status.state = a2a_types.TaskState.TASK_STATE_COMPLETED
            summary_msg = f"Completed {work.work_kind} task in RepoLens durable execution engine."
        updated_task.status.timestamp.CopyFrom(utc_timestamp(work.terminal_at or work.updated_at))
        updated_task.status.message.CopyFrom(
            a2a_types.Message(
                message_id=f"{task.id}-completed",
                role=a2a_types.Role.ROLE_AGENT,
                context_id=task.context_id,
                task_id=task.id,
                parts=[text_part(summary_msg), data_part(artifact_payload)],
            )
        )
        if not updated_task.artifacts:
            updated_task.artifacts.append(
                a2a_types.Artifact(
                    artifact_id=f"{task.id}-result",
                    name=f"{work.work_kind.lower()}-result",
                    description="RepoLens durable execution result",
                    parts=[data_part(artifact_payload)],
                )
            )
        changed = True

    if changed:
        updated_task.metadata.CopyFrom(dict_to_struct(updated_meta))
    return updated_task, changed


def _load_completed_domain_payload(db: Session, *, work: WorkItemModel, tenant_id: str) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "work_item_id": work.id,
        "work_kind": work.work_kind,
        "resource_type": work.resource_type,
        "resource_id": work.resource_id,
        "output_artifact_id": work.output_artifact_id,
    }
    if work.work_kind == WorkKind.SCAN.value:
        scan = (
            db.query(ScanModel)
            .filter(ScanModel.id == work.resource_id, ScanModel.owner_user_id == tenant_id)
            .first()
        )
        if scan is not None:
            meta = scan.model_metadata if isinstance(scan.model_metadata, dict) else {}
            verif_summary = meta.get("verification_summary") if isinstance(meta.get("verification_summary"), dict) else {}
            payload.update(
                {
                    "scan_id": scan.id,
                    "status": scan.status,
                    "repository_url": scan.repository_url,
                    "commit_hash": scan.commit_hash,
                    "findings_count": verif_summary.get("canonical_confirmed_findings", 0),
                }
            )
    elif work.work_kind == WorkKind.CHANGE_ANALYSIS.value:
        analysis = (
            db.query(ChangeAnalysisModel)
            .filter(ChangeAnalysisModel.id == work.resource_id, ChangeAnalysisModel.owner_user_id == tenant_id)
            .first()
        )
        if analysis is not None:
            payload.update(
                {
                    "change_analysis_id": analysis.id,
                    "status": analysis.status,
                    "repository_url": analysis.repository_url,
                    "base_commit_sha": analysis.base_commit_sha,
                    "head_commit_sha": analysis.head_commit_sha,
                    "risk_level": analysis.risk_level,
                }
            )
    elif work.work_kind in {WorkKind.FIX_PLAN.value, WorkKind.PATCH_GENERATION.value}:
        patch = (
            db.query(PatchModel)
            .join(ScanModel, PatchModel.scan_id == ScanModel.id)
            .filter(PatchModel.finding_id == work.resource_id, ScanModel.owner_user_id == tenant_id)
            .order_by(PatchModel.created_at.desc())
            .first()
        )
        payload["requires_human_approval"] = True
        if patch is not None:
            payload.update(
                {
                    "patch_id": patch.id,
                    "patch_status": patch.status,
                    "requires_human_approval": patch.status != PatchStatus.APPROVED.value,
                }
            )
    return payload


class RepoLensA2ATaskStore(TaskStore):
    """SQLAlchemy-backed A2A TaskStore enforcing strict tenant isolation and restart durability."""

    async def save(self, task: a2a_types.Task, context: ServerCallContext) -> None:
        current_user = current_user_from_call_context(context)
        tenant_id = context.tenant or current_user.id
        if tenant_id != current_user.id:
            raise InvalidParamsError(message="Caller tenant mismatch")
        await asyncio.to_thread(self._save_sync, task, tenant_id, context)

    def _save_sync(self, task: a2a_types.Task, tenant_id: str, context: ServerCallContext | None = None) -> None:
        meta = struct_to_dict(task.metadata) if task.HasField("metadata") else {}
        skill_id = _metadata_field(meta, "skill_id", "skillId")
        work_item_id = _metadata_field(meta, "work_item_id")
        resource_type = _metadata_field(meta, "resource_type")
        resource_id = _metadata_field(meta, "resource_id", "scan_id", "finding_id", "change_analysis_id")
        request_digest = _metadata_field(meta, "request_digest")
        state_name = a2a_types.TaskState.Name(task.status.state)
        serialized = task_to_json(task)
        now = _utc_now()

        with open_a2a_db_session(call_context=context) as db:
            try:
                existing = db.query(A2ATaskModel).filter(A2ATaskModel.id == task.id).first()
                if existing is not None:
                    if existing.tenant_id != tenant_id:
                        raise TaskNotFoundError(message="Task not found")
                    existing.context_id = task.context_id or existing.context_id
                    existing.skill_id = skill_id or existing.skill_id
                    existing.state = state_name
                    if work_item_id is not None:
                        existing.work_item_id = work_item_id
                    if resource_type is not None:
                        existing.resource_type = resource_type
                    if resource_id is not None:
                        existing.resource_id = resource_id
                    if request_digest is not None:
                        existing.request_digest = request_digest
                    existing.task_payload_json = serialized
                    existing.updated_at = now
                else:
                    db.add(
                        A2ATaskModel(
                            id=task.id,
                            tenant_id=tenant_id,
                            context_id=task.context_id or task.id,
                            skill_id=skill_id,
                            state=state_name,
                            work_item_id=work_item_id,
                            resource_type=resource_type,
                            resource_id=resource_id,
                            request_digest=request_digest,
                            task_payload_json=serialized,
                            created_at=now,
                            updated_at=now,
                        )
                    )
                db.commit()
            except Exception:
                db.rollback()
                raise

    async def get(self, task_id: str, context: ServerCallContext) -> a2a_types.Task | None:
        current_user = current_user_from_call_context(context)
        tenant_id = context.tenant or current_user.id
        if tenant_id != current_user.id:
            return None
        return await asyncio.to_thread(self._get_sync, task_id, tenant_id, context)

    def _get_sync(self, task_id: str, tenant_id: str, context: ServerCallContext | None = None) -> a2a_types.Task | None:
        with open_a2a_db_session(call_context=context) as db:
            row = (
                db.query(A2ATaskModel)
                .filter(
                    A2ATaskModel.id == task_id,
                    A2ATaskModel.tenant_id == tenant_id,
                )
                .first()
            )
            if row is None:
                return None
            task = task_from_json(row.task_payload_json)
            reconciled, changed = _reconcile_task_with_domain(db, row, task)
            if changed:
                row.state = a2a_types.TaskState.Name(reconciled.status.state)
                row.task_payload_json = task_to_json(reconciled)
                row.updated_at = _utc_now()
                db.commit()
            return reconciled

    async def list(
        self,
        params: a2a_types.ListTasksRequest,
        context: ServerCallContext,
    ) -> a2a_types.ListTasksResponse:
        current_user = current_user_from_call_context(context)
        tenant_id = context.tenant or current_user.id
        if tenant_id != current_user.id:
            return a2a_types.ListTasksResponse(tasks=[], page_size=0, total_size=0)
        return await asyncio.to_thread(self._list_sync, params, tenant_id, context)

    def _list_sync(
        self,
        params: a2a_types.ListTasksRequest,
        tenant_id: str,
        context: ServerCallContext | None = None,
    ) -> a2a_types.ListTasksResponse:
        page_size = int(params.page_size) if params.HasField("page_size") and params.page_size > 0 else 50
        page_size = max(1, min(page_size, 100))

        with open_a2a_db_session(call_context=context) as db:
            query = db.query(A2ATaskModel).filter(A2ATaskModel.tenant_id == tenant_id)
            if params.context_id:
                query = query.filter(A2ATaskModel.context_id == params.context_id)
            if params.status and params.status != a2a_types.TaskState.TASK_STATE_UNSPECIFIED:
                query = query.filter(A2ATaskModel.state == a2a_types.TaskState.Name(params.status))
            if params.HasField("status_timestamp_after"):
                after_dt = params.status_timestamp_after.ToDatetime().replace(tzinfo=timezone.utc)
                query = query.filter(A2ATaskModel.updated_at >= after_dt)

            total_size = query.count()

            if params.page_token:
                cursor_ts, cursor_id = _decode_cursor(params.page_token)
                query = query.filter(
                    or_(
                        A2ATaskModel.updated_at < cursor_ts,
                        and_(A2ATaskModel.updated_at == cursor_ts, A2ATaskModel.id < cursor_id),
                    )
                )

            rows = (
                query.order_by(A2ATaskModel.updated_at.desc(), A2ATaskModel.id.desc())
                .limit(page_size + 1)
                .all()
            )
            has_more = len(rows) > page_size
            rows = rows[:page_size]

            tasks: list[a2a_types.Task] = []
            dirty = False
            for row in rows:
                task = task_from_json(row.task_payload_json)
                reconciled, changed = _reconcile_task_with_domain(db, row, task)
                if changed:
                    row.state = a2a_types.TaskState.Name(reconciled.status.state)
                    row.task_payload_json = task_to_json(reconciled)
                    row.updated_at = _utc_now()
                    dirty = True
                if not params.include_artifacts:
                    reconciled.ClearField("artifacts")
                reconciled = apply_history_length(reconciled, params)
                tasks.append(reconciled)

            if dirty:
                db.commit()

            next_token = _encode_cursor(rows[-1].updated_at, rows[-1].id) if has_more and rows else ""
            return a2a_types.ListTasksResponse(
                tasks=tasks,
                next_page_token=next_token,
                page_size=page_size,
                total_size=total_size,
            )

    async def delete(self, task_id: str, context: ServerCallContext) -> None:
        current_user = current_user_from_call_context(context)
        tenant_id = context.tenant or current_user.id
        if tenant_id != current_user.id:
            return
        await asyncio.to_thread(self._delete_sync, task_id, tenant_id, context)

    def _delete_sync(self, task_id: str, tenant_id: str, context: ServerCallContext | None = None) -> None:
        with open_a2a_db_session(call_context=context) as db:
            row = (
                db.query(A2ATaskModel)
                .filter(
                    A2ATaskModel.id == task_id,
                    A2ATaskModel.tenant_id == tenant_id,
                )
                .first()
            )
            if row is not None:
                db.delete(row)
                db.commit()


__all__ = ["RepoLensA2ATaskStore"]
