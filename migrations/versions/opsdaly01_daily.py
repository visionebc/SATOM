"""daily work: shift handover, retiring a device, failover drill of SATOM

Revision ID: opsdaly01
Revises: opsport01
Create Date: 2026-12-29

``shift_handover``, ``device_retirement`` and ``ha_drill``
(app/models_daily.py). Idempotent (app.migration_guard).
"""
from alembic import op
from app import migration_guard as guard
import sqlalchemy as sa

revision = 'opsdaly01'
down_revision = 'opsport01'
branch_labels = None
depends_on = None


def _text(name, default=''):
    return sa.Column(name, sa.Text(), nullable=False, server_default=default)


def _name(name, size=128):
    return sa.Column(name, sa.String(size), nullable=False, server_default='')


def upgrade():
    guard.create_table(
        'shift_handover',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('since', sa.DateTime(), nullable=False),
        sa.Column('until', sa.DateTime(), nullable=False),
        _text('lines_json', '[]'),
        sa.Column('scope_json', sa.Text(), nullable=True),
        _text('notes'),
        _name('given_by'),
        sa.Column('given_by_id', sa.Integer(), nullable=True),
        sa.Column('given_at', sa.DateTime(), nullable=False),
        _name('taken_by'),
        sa.Column('taken_by_id', sa.Integer(), nullable=True),
        sa.Column('taken_at', sa.DateTime(), nullable=True),
        sa.Column('taken_hidden', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('taken_no_notes', sa.Boolean(), nullable=False, server_default=sa.false()))
    guard.create_index('ix_shift_handover_given_at', 'shift_handover', ['given_at'])
    guard.create_table(
        'device_retirement',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('appliance_id', sa.Integer(),
                  sa.ForeignKey('appliances.id', ondelete='SET NULL'), nullable=True),
        _name('device_name', 120),
        _text('facts_json', '{}'),
        sa.Column('state', sa.String(16), nullable=False),
        sa.Column('open_key', sa.String(32), nullable=True, unique=True),
        _name('reason', 500),
        _text('steps_json', '{}'),
        _text('backup_json', '{}'),
        sa.Column('keep_until', sa.DateTime(), nullable=True),
        _name('started_by'),
        sa.Column('started_at', sa.DateTime(), nullable=False),
        _name('ended_by'),
        sa.Column('ended_at', sa.DateTime(), nullable=True),
        _text('report_json', '{}'))
    for col in ('appliance_id', 'state'):
        guard.create_index('ix_device_retirement_%s' % col, 'device_retirement', [col])
    guard.create_table(
        'ha_drill',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('kind', sa.String(8), nullable=False),
        sa.Column('state', sa.String(8), nullable=False),
        _name('token', 64),
        _name('node'),
        _name('peer'),
        _name('started_by'),
        sa.Column('started_at', sa.DateTime(), nullable=False),
        sa.Column('ended_at', sa.DateTime(), nullable=True),
        _text('checks_json', '[]'),
        _text('note'))
    for col in ('kind', 'started_at'):
        guard.create_index('ix_ha_drill_%s' % col, 'ha_drill', [col])


def downgrade():
    for table in ('ha_drill', 'device_retirement', 'shift_handover'):
        op.drop_table(table)
