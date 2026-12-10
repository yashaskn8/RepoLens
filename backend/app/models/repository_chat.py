"""Account-owned conversations pinned to completed scan revisions."""

from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, ForeignKey, Index, Integer, JSON, String

from app.models.base import Base


def now():
    return datetime.now(timezone.utc)


class RepositoryChatModel(Base):
    __tablename__ = "repository_chats"

    id = Column(String(36), primary_key=True)
    owner_user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    scan_id = Column(String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False)
    revision = Column(String(40), nullable=False)
    title = Column(String(120), nullable=False)
    turns = Column(JSON, nullable=False, default=list)
    version = Column(Integer, nullable=False, default=0)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=now)

    __table_args__ = (Index("ix_repository_chats_owner_updated", "owner_user_id", "updated_at"),)
