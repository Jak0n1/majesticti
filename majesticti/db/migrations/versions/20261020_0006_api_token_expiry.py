"""api token expiry

Revision ID: 0006
Revises: 0005
Create Date: 2026-10-20 16:30:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

import majesticti.db.models

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Existing tokens keep NULL: MTI_API_TOKEN_DAYS still bounds them, counted from creation.
    with op.batch_alter_table("api_tokens", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("expires_at", majesticti.db.models.UTCDateTime(), nullable=True)
        )


def downgrade() -> None:
    with op.batch_alter_table("api_tokens", schema=None) as batch_op:
        batch_op.drop_column("expires_at")
