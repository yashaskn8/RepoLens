"""Bounded, database-authoritative execution receipt for deterministic scans."""
from sqlalchemy import select

from app.execution.context import current_claim
from app.models.execution import RequestBudgetModel, WorkAttemptModel, WorkItemModel

_DIMENSIONS = (
    "analyzer_seconds", "ai_calls", "input_tokens", "output_tokens",
    "escalation_tier", "retrieval_context_tokens", "embedding_calls",
    "report_bytes", "report_pages",
)


def scan_execution_authority(db, *, scan_id, tenant_id):
    claim = current_claim()
    if claim is None:
        return None
    if (claim.resource_type != "SCAN" or claim.resource_id != str(scan_id)
            or claim.tenant_id != str(tenant_id)):
        return None
    row = db.execute(
        select(WorkItemModel, WorkAttemptModel, RequestBudgetModel)
        .join(WorkAttemptModel, WorkAttemptModel.work_item_id == WorkItemModel.id)
        .join(RequestBudgetModel, RequestBudgetModel.work_item_id == WorkItemModel.id)
        .where(
            WorkItemModel.id == claim.work_item_id,
            WorkItemModel.tenant_id == str(tenant_id),
            WorkItemModel.resource_type == "SCAN",
            WorkItemModel.resource_id == str(scan_id),
            WorkItemModel.work_kind == "SCAN",
            WorkItemModel.policy_snapshot_id == claim.policy_snapshot_id,
            WorkItemModel.state.in_(("LEASED", "RUNNING")),
            WorkAttemptModel.id == claim.attempt_id,
            WorkAttemptModel.attempt_number == claim.attempt_number,
            WorkAttemptModel.policy_snapshot_id == claim.policy_snapshot_id,
            WorkAttemptModel.state.in_(("LEASED", "RUNNING")),
        )
    ).one_or_none()
    if row is None:
        return None
    work, attempt, ledger = row
    limits = {name: getattr(ledger, "max_" + name) for name in _DIMENSIONS}
    usage = {name: getattr(ledger, "used_" + name) for name in _DIMENSIONS}
    return {
        "work_item_id": work.id,
        "attempt_id": attempt.id,
        "work_state": work.state,
        "budget": {
            "scope": "durable ledger snapshot before terminal commit",
            "limits": limits,
            "usage": usage,
            "max_wall_clock_seconds": ledger.max_wall_clock_seconds,
            "exhausted_dimension": ledger.exhausted_dimension,
            "within_recorded_counter_limits": all(usage[k] <= limits[k] for k in _DIMENSIONS),
            "whole_process_resource_compliance_proven": False,
        },
    }
