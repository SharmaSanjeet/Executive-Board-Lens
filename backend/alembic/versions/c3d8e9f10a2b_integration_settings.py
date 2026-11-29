"""integration settings for external sources

Revision ID: c3d8e9f10a2b
Revises: b7e1f4a2c9d3
Create Date: 2026-11-29 12:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'c3d8e9f10a2b'
down_revision: Union[str, None] = 'b7e1f4a2c9d3'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'integration_settings',
        sa.Column('id', sa.String(length=32), nullable=False),
        sa.Column('tenant_id', sa.String(length=32), nullable=False),
        sa.Column('kind', sa.String(length=32), nullable=False),
        sa.Column('config', sa.JSON(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('tenant_id', 'kind'),
    )
    op.create_index(
        op.f('ix_integration_settings_tenant_id'),
        'integration_settings', ['tenant_id'], unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        op.f('ix_integration_settings_tenant_id'),
        table_name='integration_settings',
    )
    op.drop_table('integration_settings')
