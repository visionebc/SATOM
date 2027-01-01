"""Sentinel events: what a person decided about a machine learning detection

Revision ID: mlverdict01
Revises: forge01
Create Date: 2026-12-28

Idempotent (app.migration_guard): create_all may already have made them.
"""
from alembic import op  # noqa: F401 -- alembic loads every revision with op in scope
from app import migration_guard as guard
import sqlalchemy as sa

revision = 'mlverdict01'
down_revision = 'forge01'
branch_labels = None
depends_on = None


def upgrade():
    guard.add_column('sentinel_event', sa.Column('verdict', sa.String(16), nullable=False, server_default=''))
    guard.add_column('sentinel_event', sa.Column('verdict_by', sa.String(120), nullable=False, server_default=''))
    guard.add_column('sentinel_event', sa.Column('verdict_at', sa.DateTime(), nullable=True))
    guard.add_column('sentinel_event', sa.Column('verdict_sent', sa.Boolean(), nullable=False,
                                                 server_default=sa.false()))


def downgrade():
    for name in ('verdict_sent', 'verdict_at', 'verdict_by', 'verdict'):
        op.drop_column('sentinel_event', name)
