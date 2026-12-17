"""add forwarded Kyverno policy reports

Revision ID: c3d9f0a1b2e4
Revises: b7f2c41d9e63
Create Date: 2026-12-16 12:30:00.000000

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "c3d9f0a1b2e4"
down_revision: str | None = "b7f2c41d9e63"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "policy_reports",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("report_key", sa.String(length=512), nullable=False),
        sa.Column("api_version", sa.String(length=120), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("namespace", sa.String(length=64), nullable=True),
        sa.Column("name", sa.String(length=253), nullable=False),
        sa.Column("scope_api_version", sa.String(length=120), nullable=True),
        sa.Column("scope_kind", sa.String(length=120), nullable=True),
        sa.Column("scope_name", sa.String(length=253), nullable=True),
        sa.Column("scope_namespace", sa.String(length=64), nullable=True),
        sa.Column("pass_count", sa.Integer(), nullable=False),
        sa.Column("fail_count", sa.Integer(), nullable=False),
        sa.Column("warn_count", sa.Integer(), nullable=False),
        sa.Column("error_count", sa.Integer(), nullable=False),
        sa.Column("skip_count", sa.Integer(), nullable=False),
        sa.Column("result_count", sa.Integer(), nullable=False),
        sa.Column(
            "results",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            nullable=False,
        ),
        sa.Column("report_digest", sa.String(length=80), nullable=False),
        sa.Column("received_by", sa.String(length=200), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "report_key", name="uq_policy_reports_tenant_key"),
    )
    with op.batch_alter_table("policy_reports", schema=None) as batch_op:
        batch_op.create_index("ix_policy_reports_tenant_kind", ["tenant_id", "kind"], unique=False)
        batch_op.create_index(
            "ix_policy_reports_tenant_namespace", ["tenant_id", "namespace"], unique=False
        )
        batch_op.create_index(
            batch_op.f("ix_policy_reports_tenant_id"), ["tenant_id"], unique=False
        )


def downgrade() -> None:
    with op.batch_alter_table("policy_reports", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_policy_reports_tenant_id"))
        batch_op.drop_index("ix_policy_reports_tenant_namespace")
        batch_op.drop_index("ix_policy_reports_tenant_kind")
    op.drop_table("policy_reports")
