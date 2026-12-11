"""add scan cancellation and token revocation

Revision ID: b7f2c41d9e63
Revises: 8db69ba3977c
Create Date: 2026-12-11 19:10:00.000000

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "b7f2c41d9e63"
down_revision: str | None = "8db69ba3977c"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("scan_jobs", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column(
                "cancel_requested",
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            )
        )

    op.create_table(
        "revoked_tokens",
        sa.Column("jti", sa.String(length=255), nullable=False),
        sa.Column("subject", sa.String(length=200), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("jti"),
    )
    with op.batch_alter_table("revoked_tokens", schema=None) as batch_op:
        batch_op.create_index("ix_revoked_tokens_expires", ["expires_at"], unique=False)
        batch_op.create_index(batch_op.f("ix_revoked_tokens_subject"), ["subject"], unique=False)


def downgrade() -> None:
    with op.batch_alter_table("revoked_tokens", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_revoked_tokens_subject"))
        batch_op.drop_index("ix_revoked_tokens_expires")
    op.drop_table("revoked_tokens")

    with op.batch_alter_table("scan_jobs", schema=None) as batch_op:
        batch_op.drop_column("cancel_requested")
