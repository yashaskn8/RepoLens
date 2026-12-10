"""Add revision-pinned repository conversations."""

from alembic import op
import sqlalchemy as sa

revision = "26d935a83810"
down_revision = "25c8f1a2b3c4"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "repository_chats",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("owner_user_id", sa.String(36), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("scan_id", sa.String(36), sa.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False),
        sa.Column("revision", sa.String(40), nullable=False),
        sa.Column("title", sa.String(120), nullable=False),
        sa.Column("turns", sa.JSON(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_repository_chats_owner_updated", "repository_chats", ["owner_user_id", "updated_at"])


def downgrade():
    op.drop_index("ix_repository_chats_owner_updated", table_name="repository_chats")
    op.drop_table("repository_chats")
