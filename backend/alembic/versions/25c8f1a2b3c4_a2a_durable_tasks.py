"""Add durable tenant-scoped A2A task persistence."""

from alembic import op
import sqlalchemy as sa


revision = "25c8f1a2b3c4"
down_revision = "24b9e0a8c1d2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "a2a_tasks",
        sa.Column("id", sa.String(length=128), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("context_id", sa.String(length=128), nullable=False),
        sa.Column("skill_id", sa.String(length=128), nullable=True),
        sa.Column("state", sa.String(length=64), nullable=False),
        sa.Column("work_item_id", sa.String(length=36), nullable=True),
        sa.Column("resource_type", sa.String(length=64), nullable=True),
        sa.Column("resource_id", sa.String(length=128), nullable=True),
        sa.Column("request_digest", sa.String(length=64), nullable=True),
        sa.Column("task_payload_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["work_item_id"], ["execution_work_items.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_a2a_tasks_tenant_id", "a2a_tasks", ["tenant_id"], unique=False)
    op.create_index("ix_a2a_tasks_context_id", "a2a_tasks", ["context_id"], unique=False)
    op.create_index("ix_a2a_tasks_skill_id", "a2a_tasks", ["skill_id"], unique=False)
    op.create_index("ix_a2a_tasks_state", "a2a_tasks", ["state"], unique=False)
    op.create_index("ix_a2a_tasks_work_item_id", "a2a_tasks", ["work_item_id"], unique=False)
    op.create_index("ix_a2a_tasks_resource_id", "a2a_tasks", ["resource_id"], unique=False)
    op.create_index(
        "ix_a2a_tasks_tenant_context_updated",
        "a2a_tasks",
        ["tenant_id", "context_id", "updated_at"],
        unique=False,
    )
    op.create_index(
        "ix_a2a_tasks_tenant_state_updated",
        "a2a_tasks",
        ["tenant_id", "state", "updated_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_a2a_tasks_tenant_state_updated", table_name="a2a_tasks")
    op.drop_index("ix_a2a_tasks_tenant_context_updated", table_name="a2a_tasks")
    op.drop_index("ix_a2a_tasks_resource_id", table_name="a2a_tasks")
    op.drop_index("ix_a2a_tasks_work_item_id", table_name="a2a_tasks")
    op.drop_index("ix_a2a_tasks_state", table_name="a2a_tasks")
    op.drop_index("ix_a2a_tasks_skill_id", table_name="a2a_tasks")
    op.drop_index("ix_a2a_tasks_context_id", table_name="a2a_tasks")
    op.drop_index("ix_a2a_tasks_tenant_id", table_name="a2a_tasks")
    op.drop_table("a2a_tasks")
