"""statement_key: 32 -> 64 chars (holds 'finding-<32-char id>' = 40)

Revision ID: e5f2a7c41d9e
Revises: c3d8e9f10a2b
Create Date: 2026-11-29
"""
from alembic import op
import sqlalchemy as sa

revision = "e5f2a7c41d9e"
down_revision = "c3d8e9f10a2b"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column(
        "risk_statements",
        "statement_key",
        existing_type=sa.String(length=32),
        type_=sa.String(length=64),
    )


def downgrade() -> None:
    op.alter_column(
        "risk_statements",
        "statement_key",
        existing_type=sa.String(length=64),
        type_=sa.String(length=32),
    )
