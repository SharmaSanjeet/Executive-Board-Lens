"""determination briefs for materiality decision support

Revision ID: b9c6d2e4f7a8
Revises: a7d4f8c2b6e1
Create Date: 2026-12-13 00:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'b9c6d2e4f7a8'
down_revision: Union[str, None] = 'a7d4f8c2b6e1'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'determination_briefs',
        sa.Column('id', sa.String(length=32), nullable=False),
        sa.Column('tenant_id', sa.String(length=32), nullable=False),
        sa.Column('incident_id', sa.String(length=32), nullable=False),
        sa.Column('recommendation', sa.String(length=32), nullable=False),
        sa.Column('confidence', sa.String(length=16), nullable=False),
        sa.Column('summary', sa.Text(), nullable=False),
        sa.Column('factors', sa.JSON(), nullable=False),
        sa.Column('gaps', sa.JSON(), nullable=False),
        sa.Column('committee_questions', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ),
        sa.ForeignKeyConstraint(['incident_id'], ['incidents.id'], ),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(
        op.f('ix_determination_briefs_tenant_incident'),
        'determination_briefs', ['tenant_id', 'incident_id'], unique=False,
    )
    op.create_index(
        op.f('ix_determination_briefs_incident_id'),
        'determination_briefs', ['incident_id'], unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        op.f('ix_determination_briefs_incident_id'),
        table_name='determination_briefs',
    )
    op.drop_index(
        op.f('ix_determination_briefs_tenant_incident'),
        table_name='determination_briefs',
    )
    op.drop_table('determination_briefs')
