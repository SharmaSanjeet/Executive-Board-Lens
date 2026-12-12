"""Incident intake: incidents + disclosure_committee_members

Revision ID: a7d4f8c2b6e1
Revises: e5f2a7c41d9e
Create Date: 2026-12-12
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = 'a7d4f8c2b6e1'
down_revision: Union[str, None] = 'e5f2a7c41d9e'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'incidents',
        sa.Column('id', sa.String(length=32), nullable=False),
        sa.Column('tenant_id', sa.String(length=32), nullable=False),
        sa.Column('title', sa.Text(), nullable=False),
        sa.Column('description', sa.Text(), nullable=False),
        sa.Column('discovered_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            'status',
            sa.Enum('open', 'monitoring', 'closed', name='incidentstatus'),
            nullable=False,
        ),
        sa.Column(
            'materiality_determined_at', sa.DateTime(timezone=True), nullable=True
        ),
        sa.Column('project_id', sa.String(length=32), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id']),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id']),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(
        op.f('ix_incidents_tenant_id'), 'incidents', ['tenant_id'], unique=False
    )
    op.create_index(
        'ix_incidents_tenant_status', 'incidents', ['tenant_id', 'status'],
        unique=False,
    )
    op.create_table(
        'disclosure_committee_members',
        sa.Column('id', sa.String(length=32), nullable=False),
        sa.Column('tenant_id', sa.String(length=32), nullable=False),
        sa.Column('name', sa.Text(), nullable=False),
        sa.Column('role', sa.Text(), nullable=False),
        sa.Column('email', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id']),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(
        op.f('ix_disclosure_committee_members_tenant_id'),
        'disclosure_committee_members',
        ['tenant_id'],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        op.f('ix_disclosure_committee_members_tenant_id'),
        table_name='disclosure_committee_members',
    )
    op.drop_table('disclosure_committee_members')
    op.drop_index('ix_incidents_tenant_status', table_name='incidents')
    op.drop_index(op.f('ix_incidents_tenant_id'), table_name='incidents')
    op.drop_table('incidents')
