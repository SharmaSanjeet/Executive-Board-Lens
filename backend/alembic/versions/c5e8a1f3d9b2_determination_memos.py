"""determination memos: versioned committee decisions

Revision ID: c5e8a1f3d9b2
Revises: b9c6d2e4f7a8
Create Date: 2026-12-13 00:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'c5e8a1f3d9b2'
down_revision: Union[str, None] = 'b9c6d2e4f7a8'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'determination_memos',
        sa.Column('id', sa.String(length=32), nullable=False),
        sa.Column('tenant_id', sa.String(length=32), nullable=False),
        sa.Column('incident_id', sa.String(length=32), nullable=False),
        sa.Column('version', sa.Integer(), nullable=False),
        sa.Column('decision', sa.String(length=32), nullable=False),
        sa.Column('rationale', sa.Text(), nullable=False),
        sa.Column('attendees', sa.JSON(), nullable=False),
        sa.Column('brief_id', sa.String(length=32), nullable=False),
        sa.Column('decided_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ),
        sa.ForeignKeyConstraint(['incident_id'], ['incidents.id'], ),
        sa.ForeignKeyConstraint(['brief_id'], ['determination_briefs.id'], ),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('incident_id', 'version', name='uq_determination_memos_version'),
    )
    op.create_index(
        op.f('ix_determination_memos_tenant_incident'),
        'determination_memos', ['tenant_id', 'incident_id'], unique=False,
    )
    op.create_index(
        op.f('ix_determination_memos_incident_id'),
        'determination_memos', ['incident_id'], unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        op.f('ix_determination_memos_incident_id'),
        table_name='determination_memos',
    )
    op.drop_index(
        op.f('ix_determination_memos_tenant_incident'),
        table_name='determination_memos',
    )
    op.drop_table('determination_memos')
