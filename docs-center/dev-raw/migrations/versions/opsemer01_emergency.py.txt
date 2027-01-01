"""on call: monitor-only windows, changes seen by a snapshot, undo of a change

Revision ID: opsemer01
Revises: opsacct01
Create Date: 2026-12-29

``monitor_window`` and ``device_change`` (app/models_emergency.py), and what a
recorded change needs so it can be undone: the row of a sub-table, its parent,
the error of a write the device refused, and which change it undoes. Idempotent
(app.migration_guard).
"""
from alembic import op
from app import migration_guard as guard
import sqlalchemy as sa

revision = 'opsemer01'
down_revision = 'opsacct01'
branch_labels = None
depends_on = None

COLUMNS = [
    ('sub_mkey', sa.String(256), {'nullable': False, 'server_default': ''}),
    ('pkey', sa.String(256), {'nullable': True}),
    ('error', sa.Text(), {'nullable': False, 'server_default': ''}),
    ('undo_of', sa.String(24), {'nullable': False, 'server_default': ''}),
]


def upgrade():
    for name, type_, kw in COLUMNS:
        guard.add_column('change_history', sa.Column(name, type_, **kw))
    guard.create_index('ix_change_history_appliance_ts', 'change_history', ['appliance_id', 'ts'])
    guard.create_index('ix_scheduled_action_run_started_at', 'scheduled_action_run', ['started_at'])
    guard.create_table(
        'monitor_window',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('appliance_id', sa.Integer(),
                  sa.ForeignKey('appliances.id', ondelete='SET NULL'), nullable=True),
        sa.Column('device_name', sa.String(120), nullable=False),
        sa.Column('product', sa.String(32), nullable=False),
        sa.Column('service', sa.String(256), nullable=False),
        sa.Column('field', sa.String(64), nullable=False),
        sa.Column('former', sa.String(256), nullable=False),
        sa.Column('temp', sa.String(256), nullable=False),
        sa.Column('reason', sa.String(300), nullable=False),
        sa.Column('started_by', sa.String(64), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=True),
        sa.Column('started_at', sa.DateTime(), nullable=False),
        sa.Column('ends_at', sa.DateTime(), nullable=False),
        sa.Column('state', sa.String(16), nullable=False),
        sa.Column('open_key', sa.String(300), nullable=True, unique=True),
        sa.Column('closed_at', sa.DateTime(), nullable=True),
        sa.Column('closed_by', sa.String(64), nullable=False),
        sa.Column('note', sa.Text(), nullable=False),
        sa.Column('tries', sa.Integer(), nullable=False),
        sa.Column('last_error', sa.Text(), nullable=False),
        sa.Column('last_try_at', sa.DateTime(), nullable=True),
        sa.Column('busy_until', sa.DateTime(), nullable=True))
    for col in ('appliance_id', 'started_at', 'state'):
        guard.create_index('ix_monitor_window_%s' % col, 'monitor_window', [col])
    guard.create_table(
        'device_change',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('version_id', sa.Integer(), nullable=False),
        sa.Column('appliance_id', sa.Integer(),
                  sa.ForeignKey('appliances.id', ondelete='SET NULL'), nullable=True),
        sa.Column('ts', sa.DateTime(), nullable=False),
        sa.Column('since', sa.DateTime(), nullable=True),
        sa.Column('section', sa.String(120), nullable=False),
        sa.Column('endpoint', sa.String(160), nullable=False),
        sa.Column('mkey', sa.String(256), nullable=False),
        sa.Column('action', sa.String(16), nullable=False),
        sa.Column('before', sa.Text(), nullable=False),
        sa.Column('after', sa.Text(), nullable=False),
        sa.Column('origin', sa.String(8), nullable=False))
    guard.create_index('ix_device_change_version_id', 'device_change', ['version_id'])
    guard.create_index('ix_device_change_ts', 'device_change', ['ts'])
    guard.create_index('ix_device_change_appliance_ts', 'device_change', ['appliance_id', 'ts'])


def downgrade():
    op.drop_table('device_change')
    op.drop_table('monitor_window')
    op.drop_index('ix_scheduled_action_run_started_at', 'scheduled_action_run')
    with op.batch_alter_table('change_history') as batch:
        batch.drop_index('ix_change_history_appliance_ts')
        for name, _type, _kw in reversed(COLUMNS):
            batch.drop_column(name)
