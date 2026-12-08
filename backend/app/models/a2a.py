"""SQLAlchemy ORM model for durable tenant-scoped A2A protocol tasks."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import Column, DateTime, ForeignKey, Index, String, Text

from app.models.base import Base


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class A2ATaskModel(Base):
    """Durable tenant-scoped A2A protocol task mapped to RepoLens execution authority."""

    __tablename__ = "a2a_tasks"
    __table_args__ = (
        Index("ix_a2a_tasks_tenant_context_updated", "tenant_id", "context_id", "updated_at"),
        Index("ix_a2a_tasks_tenant_state_updated", "tenant_id", "state", "updated_at"),
    )

    id = Column(String(128), primary_key=True, default=lambda: str(uuid4()))
    tenant_id = Column(String(128), nullable=False, index=True)
    context_id = Column(String(128), nullable=False, index=True)
    skill_id = Column(String(128), nullable=True, index=True)
    state = Column(String(64), nullable=False, index=True)
    work_item_id = Column(
        String(36),
        ForeignKey("execution_work_items.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    resource_type = Column(String(64), nullable=True)
    resource_id = Column(String(128), nullable=True, index=True)
    request_digest = Column(String(64), nullable=True)
    task_payload_json = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_utc_now)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=_utc_now, onupdate=_utc_now)


__all__ = ["A2ATaskModel"]
