"""cve reference data (CISA KEV, FIRST EPSS)

Revision ID: 0004
Revises: 0003
Create Date: 2026-10-19 16:30:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

import majesticti.db.models

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "cve_kev",
        sa.Column("cve", sa.String(length=32), nullable=False),
        sa.Column("date_added", sa.Date(), nullable=True),
        sa.Column("ransomware", sa.Boolean(), nullable=False),
        sa.Column("name", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("cve"),
    )
    op.create_table(
        "cve_epss",
        sa.Column("cve", sa.String(length=32), nullable=False),
        sa.Column("epss", sa.Float(), nullable=False),
        sa.Column("percentile", sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint("cve"),
    )
    op.create_table(
        "reference_feeds",
        sa.Column("name", sa.String(length=16), nullable=False),
        sa.Column("version", sa.String(length=40), nullable=False),
        sa.Column("rows", sa.Integer(), nullable=False),
        sa.Column("origin", sa.String(length=200), nullable=False),
        sa.Column("loaded_at", majesticti.db.models.UTCDateTime(), nullable=False),
        sa.Column("checked_at", majesticti.db.models.UTCDateTime(), nullable=False),
        sa.PrimaryKeyConstraint("name"),
    )


def downgrade() -> None:
    op.drop_table("reference_feeds")
    op.drop_table("cve_epss")
    op.drop_table("cve_kev")
