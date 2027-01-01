"""traffic shift: a window that carries its steps

Revision ID: r2wgt01
Revises: opsdaly01
Create Date: 2026-12-30

``monitor_window.detail``: the steps, the weights to go back to and the
measurements of a traffic shift (app/services/traffic_shift.py). Idempotent
(app.migration_guard).
"""
from alembic import op
from app import migration_guard as guard
import sqlalchemy as sa

revision = 'r2wgt01'
down_revision = 'opsdaly01'
branch_labels = None
depends_on = None


def upgrade():
    guard.add_column('monitor_window', sa.Column('detail', sa.Text(), nullable=False,
                                                 server_default=''))


def downgrade():
    with op.batch_alter_table('monitor_window') as batch:
        batch.drop_column('detail')
