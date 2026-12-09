"""A2A AgentExecutor bridging A2A protocol requests to RepoLens skills & durable execution."""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

from fastapi import HTTPException

from a2a import types as a2a_types
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.server.tasks import TaskUpdater

from app.a2a.auth import current_user_from_call_context
from app.a2a.db import open_a2a_db_session
from app.a2a.observability import a2a_span, record_a2a_server_request
from app.a2a.proto import build_agent_message, data_part, dict_to_struct, extract_message_payload, utc_timestamp
from app.a2a.skills import (
    ASYNC_WORK_SKILLS,
    SkillError,
    execute_inspect_evidence_skill,
    execute_inspect_agent_report_skill,
    execute_verify_finding_skill,
    parse_skill_request,
    submit_analyze_repository_skill,
    submit_change_analysis_skill,
    submit_remediation_skill,
)
from app.a2a.task_store import _load_completed_domain_payload
from app.core.config import get_settings
from app.execution.engine import DurableExecutionEngine
from app.execution.types import ExecutionState, WorkKind
from app.governance.events import AuditLedger, DomainOutbox
from app.models.a2a import A2ATaskModel
from app.models.execution import WorkItemModel
from app.models.workflow_event import WorkflowEventModel
from app.security.redaction import redact_secrets

logger = logging.getLogger(__name__)


class RepoLensAgentExecutor(AgentExecutor):
    """Translates A2A executions & cancellations onto RepoLens durable execution & evidence APIs."""

    async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
        started = time.perf_counter()
        call_context = context.call_context
        current_user = current_user_from_call_context(call_context)
        task_id = context.task_id or "unknown"
        context_id = context.context_id or task_id
        updater = TaskUpdater(event_queue, task_id=task_id, context_id=context_id)

        explicit_skill, params, _texts = extract_message_payload(context.message)
        skill_id = explicit_skill
        outcome_status = "ok"
        task_enqueued = context.current_task is not None

        async def _ensure_initial_task(meta: dict[str, Any] | None = None) -> None:
            nonlocal task_enqueued
            if task_enqueued:
                return
            history = [context.message] if context.message is not None else []
            await event_queue.enqueue_event(
                a2a_types.Task(
                    id=task_id,
                    context_id=context_id,
                    status=a2a_types.TaskStatus(
                        state=a2a_types.TaskState.TASK_STATE_SUBMITTED,
                        timestamp=utc_timestamp(),
                    ),
                    history=history,
                    metadata=dict_to_struct(meta or ({"skill_id": skill_id} if skill_id else {})),
                )
            )
            task_enqueued = True

        with a2a_span(
            "send_message",
            skill_id=skill_id,
            task_id=task_id,
            tenant_id=current_user.id,
        ) as trace_span:
            try:
                skill_id, parsed = parse_skill_request(explicit_skill, params)
                if skill_id not in ASYNC_WORK_SKILLS:
                    await _ensure_initial_task({"skill_id": skill_id})
                    await updater.start_work(
                        build_agent_message(
                            text=f"Executing RepoLens skill '{skill_id}'.",
                            context_id=context_id,
                            task_id=task_id,
                        )
                    )
                    payload = await asyncio.to_thread(
                        self._run_sync_skill,
                        skill_id=skill_id,
                        parsed=parsed,
                        current_user=current_user,
                        call_context=call_context,
                    )
                    await updater.add_artifact(
                        parts=[data_part(payload)],
                        artifact_id=f"{task_id}-evidence",
                        name=f"{skill_id}-result",
                    )
                    summary = (
                        "Completed with explicit abstention/uncertainty recorded."
                        if payload.get("abstained")
                        else f"Completed '{skill_id}' with verified repository evidence."
                    )
                    await updater.complete(
                        build_agent_message(
                            text=summary,
                            data=payload,
                            context_id=context_id,
                            task_id=task_id,
                        )
                    )
                    return

                request_id = str((call_context.state or {}).get("request_id") or task_id) if call_context else task_id
                submission = await asyncio.to_thread(
                    self._submit_async_skill,
                    skill_id=skill_id,
                    parsed=parsed,
                    current_user=current_user,
                    request_id=request_id,
                    call_context=call_context,
                )
                meta = {
                    "skill_id": submission.skill_id,
                    "work_item_id": submission.work_item_id,
                    "work_kind": submission.work_kind,
                    "resource_type": submission.resource_type,
                    "resource_id": submission.resource_id,
                    "request_digest": submission.request_digest,
                }
                if context.current_task is not None:
                    context.current_task.metadata.CopyFrom(dict_to_struct(meta))
                await _ensure_initial_task(meta)

                await updater.update_status(
                    a2a_types.TaskState.TASK_STATE_SUBMITTED,
                    message=build_agent_message(
                        text=f"Queued durable RepoLens work item {submission.work_item_id}.",
                        data=meta,
                        context_id=context_id,
                        task_id=task_id,
                    ),
                    metadata=dict_to_struct(meta),
                )

                return_immediately = bool(getattr(context.configuration, "return_immediately", False))
                if return_immediately:
                    return

                cfg = get_settings()
                requested_timeout = getattr(parsed, "timeout_seconds", None)
                wait_seconds = min(
                    int(requested_timeout) if requested_timeout is not None else cfg.A2A_TASK_WAIT_TIMEOUT_SECONDS,
                    cfg.A2A_TASK_WAIT_TIMEOUT_SECONDS,
                )
                await self._await_durable_work(
                    updater=updater,
                    task_id=task_id,
                    context_id=context_id,
                    tenant_id=current_user.id,
                    work_item_id=submission.work_item_id,
                    meta=meta,
                    wait_seconds=wait_seconds,
                    call_context=call_context,
                )
            except SkillError as exc:
                await _ensure_initial_task()
                outcome_status = "rejected" if exc.rejected else "error"
                trace_span.set_attribute("repolens.error.type", type(exc).__name__)
                await self._emit_failure(updater, context_id, task_id, exc.code, exc.message, rejected=exc.rejected)
            except HTTPException as exc:
                await _ensure_initial_task()
                outcome_status = "rejected" if exc.status_code in {400, 404, 409, 422, 429} else "error"
                trace_span.set_attribute("repolens.error.type", f"HTTP_{exc.status_code}")
                detail = exc.detail if isinstance(exc.detail, dict) else {"message": str(exc.detail)}
                await self._emit_failure(
                    updater,
                    context_id,
                    task_id,
                    str(detail.get("error_code") or f"HTTP_{exc.status_code}"),
                    redact_secrets(str(detail.get("message") or detail)),
                    rejected=outcome_status == "rejected",
                )
            except Exception as exc:
                await _ensure_initial_task()
                outcome_status = "error"
                trace_span.set_attribute("repolens.error.type", type(exc).__name__)
                logger.exception("RepoLens A2A executor failure")
                await self._emit_failure(
                    updater,
                    context_id,
                    task_id,
                    "INTERNAL_ERROR",
                    "Internal execution failure while processing RepoLens A2A task.",
                    rejected=False,
                )
            finally:
                record_a2a_server_request(
                    operation="send_message",
                    binding="JSONRPC",
                    status=outcome_status,
                    duration_seconds=time.perf_counter() - started,
                )

    @staticmethod
    async def _emit_failure(
        updater: TaskUpdater,
        context_id: str,
        task_id: str,
        code: str,
        message: str,
        *,
        rejected: bool,
    ) -> None:
        safe_msg = redact_secrets(message)[:512]
        agent_msg = build_agent_message(
            text=safe_msg,
            data={"error_code": code, "message": safe_msg},
            context_id=context_id,
            task_id=task_id,
        )
        if rejected:
            await updater.reject(agent_msg)
        else:
            await updater.failed(agent_msg)

    @staticmethod
    def _run_sync_skill(*, skill_id: str, parsed: Any, current_user: Any, call_context: Any = None) -> dict[str, Any]:
        with open_a2a_db_session(call_context=call_context) as db:
            if skill_id == "inspect-repository-evidence":
                return execute_inspect_evidence_skill(db, params=parsed, current_user=current_user)
            if skill_id == "inspect-deterministic-agents":
                return execute_inspect_agent_report_skill(db, params=parsed, current_user=current_user)
            if skill_id == "verify-finding-claims":
                return execute_verify_finding_skill(db, params=parsed, current_user=current_user)
            raise SkillError("UNSUPPORTED_SKILL", f"Unsupported sync skill '{skill_id}'")

    @staticmethod
    def _submit_async_skill(*, skill_id: str, parsed: Any, current_user: Any, request_id: str, call_context: Any = None):
        with open_a2a_db_session(call_context=call_context) as db:
            if skill_id == "analyze-repository":
                return submit_analyze_repository_skill(
                    db, params=parsed, current_user=current_user, request_id=request_id
                )
            if skill_id == "analyze-pull-request-impact":
                return submit_change_analysis_skill(
                    db, params=parsed, current_user=current_user, request_id=request_id
                )
            if skill_id == "propose-remediation-plan":
                return submit_remediation_skill(
                    db, params=parsed, current_user=current_user, request_id=request_id
                )
            raise SkillError("UNSUPPORTED_SKILL", f"Unsupported async skill '{skill_id}'")

    async def _await_durable_work(
        self,
        *,
        updater: TaskUpdater,
        task_id: str,
        context_id: str,
        tenant_id: str,
        work_item_id: str,
        meta: dict[str, Any],
        wait_seconds: int,
        call_context: Any = None,
    ) -> None:
        deadline = time.monotonic() + wait_seconds
        seen_state: str | None = None
        last_event_id = 0
        poll_interval = 0.25

        while time.monotonic() < deadline:
            snapshot = await asyncio.to_thread(
                self._poll_work_snapshot,
                tenant_id=tenant_id,
                work_item_id=work_item_id,
                after_event_id=last_event_id,
                call_context=call_context,
            )
            if snapshot is None:
                await updater.failed(
                    build_agent_message(
                        text="Work item disappeared before completion.",
                        context_id=context_id,
                        task_id=task_id,
                    )
                )
                return

            work_state, new_events, completed_payload = snapshot
            if new_events:
                last_event_id = new_events[-1]["id"]
                stage_msg = new_events[-1]["message"] or f"Stage progress ({work_state})"
                await updater.update_status(
                    a2a_types.TaskState.TASK_STATE_WORKING,
                    message=build_agent_message(
                        text=stage_msg,
                        data={"work_state": work_state, "events": new_events},
                        context_id=context_id,
                        task_id=task_id,
                    ),
                    metadata=dict_to_struct(meta),
                )
                seen_state = work_state
            elif work_state in {ExecutionState.LEASED.value, ExecutionState.RUNNING.value} and seen_state != work_state:
                seen_state = work_state
                await updater.start_work(
                    build_agent_message(
                        text=f"RepoLens worker state: {work_state}",
                        data={"work_state": work_state, "work_item_id": work_item_id},
                        context_id=context_id,
                        task_id=task_id,
                    )
                )

            if work_state == ExecutionState.SUCCEEDED.value:
                payload = completed_payload or dict(meta)
                await updater.add_artifact(
                    parts=[data_part(payload)],
                    artifact_id=f"{task_id}-result",
                    name=f"{meta['skill_id']}-result",
                )
                if meta["work_kind"] in {WorkKind.FIX_PLAN.value, WorkKind.PATCH_GENERATION.value} and payload.get("requires_human_approval"):
                    await updater.requires_input(
                        build_agent_message(
                            text=(
                                "Remediation candidate generated. Explicit human approval via "
                                "POST /api/v1/patches/{patch_id}/approve is required before delivery."
                            ),
                            data=payload,
                            context_id=context_id,
                            task_id=task_id,
                        ),
                    )
                else:
                    await updater.complete(
                        build_agent_message(
                            text=f"Completed '{meta['skill_id']}' cleanly.",
                            data=payload,
                            context_id=context_id,
                            task_id=task_id,
                        )
                    )
                return

            if work_state == ExecutionState.CANCELLED.value:
                await updater.cancel(
                    build_agent_message(
                        text=f"Work item {work_item_id} was canceled.",
                        data={"work_item_id": work_item_id, "work_state": work_state},
                        context_id=context_id,
                        task_id=task_id,
                    )
                )
                return

            if work_state in {ExecutionState.FAILED.value, ExecutionState.TIMED_OUT.value}:
                await updater.failed(
                    build_agent_message(
                        text=f"Work item {work_item_id} terminated with state {work_state}.",
                        data={"work_item_id": work_item_id, "work_state": work_state},
                        context_id=context_id,
                        task_id=task_id,
                    )
                )
                return

            await asyncio.sleep(poll_interval)
            poll_interval = min(poll_interval * 1.25, 1.0)

        await updater.update_status(
            a2a_types.TaskState.TASK_STATE_WORKING,
            message=build_agent_message(
                text=(
                    f"Synchronous wait limit ({wait_seconds}s) reached; work item {work_item_id} continues "
                    "running durably. Poll GetTask or SubscribeToTask to retrieve final artifacts."
                ),
                data={"work_item_id": work_item_id, **meta},
                context_id=context_id,
                task_id=task_id,
            ),
            metadata=dict_to_struct(meta),
        )

    @staticmethod
    def _poll_work_snapshot(
        *,
        tenant_id: str,
        work_item_id: str,
        after_event_id: int,
        call_context: Any = None,
    ) -> tuple[str, list[dict[str, Any]], dict[str, Any] | None] | None:
        with open_a2a_db_session(call_context=call_context) as db:
            work = (
                db.query(WorkItemModel)
                .filter(
                    WorkItemModel.id == work_item_id,
                    WorkItemModel.tenant_id == tenant_id,
                )
                .first()
            )
            if work is None:
                return None

            events_query = db.query(WorkflowEventModel).filter(WorkflowEventModel.id > after_event_id)
            if work.resource_type == "SCAN":
                events_query = events_query.filter(WorkflowEventModel.scan_id == work.resource_id)
            elif work.resource_type == "CHANGE_ANALYSIS":
                events_query = events_query.filter(WorkflowEventModel.change_analysis_id == work.resource_id)
            else:
                events_query = events_query.filter(WorkflowEventModel.finding_id == work.resource_id)

            new_events = [
                {
                    "id": ev.id,
                    "event_type": ev.event_type,
                    "stage": ev.stage,
                    "message": redact_secrets(ev.message or "")[:256],
                }
                for ev in events_query.order_by(WorkflowEventModel.id.asc()).limit(10).all()
            ]
            completed_payload = (
                _load_completed_domain_payload(db, work=work, tenant_id=tenant_id)
                if work.state == ExecutionState.SUCCEEDED.value
                else None
            )
            return str(work.state), new_events, completed_payload

    async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
        current_user = current_user_from_call_context(context.call_context)
        task_id = context.task_id or ""
        context_id = context.context_id or task_id
        updater = TaskUpdater(event_queue, task_id=task_id, context_id=context_id)

        with a2a_span("cancel_task", task_id=task_id, tenant_id=current_user.id):
            await asyncio.to_thread(
                self._cancel_linked_work_item,
                task_id=task_id,
                tenant_id=current_user.id,
                actor_id=current_user.id,
                call_context=context.call_context,
            )
            await updater.cancel(
                build_agent_message(
                    text="Task canceled.",
                    context_id=context_id,
                    task_id=task_id,
                )
            )

    @staticmethod
    def _cancel_linked_work_item(*, task_id: str, tenant_id: str, actor_id: str, call_context: Any = None) -> None:
        with open_a2a_db_session(call_context=call_context) as db:
            row = (
                db.query(A2ATaskModel)
                .filter(
                    A2ATaskModel.id == task_id,
                    A2ATaskModel.tenant_id == tenant_id,
                )
                .first()
            )
            if row is None or not row.work_item_id:
                return
            engine = DurableExecutionEngine(
                db,
                lease_seconds=get_settings().EXECUTION_LEASE_SECONDS,
                auto_commit=False,
            )
            item = engine.request_cancel(
                row.work_item_id,
                tenant_id=tenant_id,
                reason="Canceled via A2A CancelTask",
            )
            if item is not None:
                AuditLedger.append(
                    db,
                    tenant_id=tenant_id,
                    actor_id=actor_id,
                    event_type="JOB_CANCEL_REQUESTED",
                    resource_type="WORK_ITEM",
                    resource_id=row.work_item_id,
                    payload={"source": "a2a", "task_id": task_id},
                )
                DomainOutbox.append(
                    db,
                    tenant_id=tenant_id,
                    aggregate_type="WORK_ITEM",
                    aggregate_id=row.work_item_id,
                    event_type="WORK_ITEM_CANCEL_REQUESTED",
                    deduplication_key=f"work:{row.work_item_id}:cancel-requested",
                    payload={"source": "a2a", "task_id": task_id},
                )
                db.commit()


__all__ = ["RepoLensAgentExecutor"]
