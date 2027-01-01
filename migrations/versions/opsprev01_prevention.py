"""prevention: restore drills, change checks, days without changes, expiries, clock and logs

Revision ID: opsprev01
Revises: opsemer01
Create Date: 2026-12-29

The tables of ``app/models_prevent.py``, the "may be overwritten by the restore
drill" flag of a device and the review date of a WAF exception. Idempotent
(app.migration_guard).
"""
from alembic import op  # noqa: F401
from app import migration_guard as guard
import sqlalchemy as sa

revision = 'opsprev01'
down_revision = 'opsemer01'
branch_labels = None
depends_on = None


def _text(name, size=None, default=''):
    return sa.Column(name, sa.String(size) if size else sa.Text(), nullable=False,
                     server_default=default)


def upgrade():
    guard.add_column('appliances', sa.Column('drill_target', sa.Boolean(), nullable=False,
                                             server_default=sa.false()))
    guard.add_column('wpp_exceptions', sa.Column('review_on', sa.Date(), nullable=True))
    guard.add_column('wpp_exceptions', sa.Column('review_note', sa.Text(), nullable=True))
    guard.add_column('wpp_exceptions', sa.Column('review_notified', sa.Date(), nullable=True))
    guard.create_table(
        'restore_drill',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('appliance_id', sa.Integer(), nullable=True),
        _text('device_name', 120), _text('product', 32),
        sa.Column('started_at', sa.DateTime(), nullable=False),
        sa.Column('finished_at', sa.DateTime(), nullable=True),
        _text('by', 64),
        sa.Column('level', sa.Integer(), nullable=False, server_default='1'),
        _text('state', 16, 'running'), _text('file', 300),
        sa.Column('size', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('copy_at', sa.DateTime(), nullable=True),
        sa.Column('checks', sa.JSON(), nullable=False),
        _text('reason'),
        sa.Column('target_id', sa.Integer(), nullable=True),
        _text('target_name', 120))
    for col in ('appliance_id', 'started_at', 'state'):
        guard.create_index('ix_restore_drill_%s' % col, 'restore_drill', [col])
    guard.create_table(
        'change_check',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('finished_at', sa.DateTime(), nullable=True),
        _text('source', 40), _text('title', 300),
        sa.Column('job_id', sa.String(64), nullable=True),
        sa.Column('change_request_id', sa.Integer(), nullable=True),
        _text('by', 64),
        sa.Column('appliance_ids', sa.JSON(), nullable=False),
        sa.Column('before', sa.JSON(), nullable=False),
        sa.Column('after', sa.JSON(), nullable=False),
        sa.Column('worse', sa.JSON(), nullable=False),
        _text('state', 16, 'running'), _text('note'))
    for col in ('created_at', 'job_id', 'change_request_id', 'state'):
        guard.create_index('ix_change_check_%s' % col, 'change_check', [col])
    guard.create_table(
        'change_freeze',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('starts_at', sa.DateTime(), nullable=False),
        sa.Column('ends_at', sa.DateTime(), nullable=False),
        _text('reason', 300),
        sa.Column('scope', sa.JSON(), nullable=False),
        _text('created_by', 64),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('cancelled_at', sa.DateTime(), nullable=True),
        _text('cancelled_by', 64))
    for col in ('starts_at', 'ends_at'):
        guard.create_index('ix_change_freeze_%s' % col, 'change_freeze', [col])
    guard.create_table(
        'freeze_override',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('freeze_id', sa.Integer(),
                  sa.ForeignKey('change_freeze.id', ondelete='CASCADE'), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        _text('username', 64), _text('reason', 300),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('ends_at', sa.DateTime(), nullable=False))
    for col in ('freeze_id', 'user_id'):
        guard.create_index('ix_freeze_override_%s' % col, 'freeze_override', [col])
    guard.create_table(
        'expiry',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('key', sa.String(200), nullable=False, unique=True),
        _text('kind', 24), _text('label', 200),
        sa.Column('appliance_id', sa.Integer(),
                  sa.ForeignKey('appliances.id', ondelete='CASCADE'), nullable=True),
        sa.Column('due', sa.Date(), nullable=True),
        _text('note', 300),
        sa.Column('read_at', sa.DateTime(), nullable=True),
        sa.Column('notified', sa.Integer(), nullable=True),
        sa.Column('notified_due', sa.Date(), nullable=True))
    for col in ('kind', 'appliance_id'):
        guard.create_index('ix_expiry_%s' % col, 'expiry', [col])
    guard.create_table(
        'device_watch',
        sa.Column('appliance_id', sa.Integer(),
                  sa.ForeignKey('appliances.id', ondelete='CASCADE'), primary_key=True),
        sa.Column('clock_at', sa.DateTime(), nullable=True),
        sa.Column('clock_offset', sa.Float(), nullable=True),
        sa.Column('clock_margin', sa.Float(), nullable=True),
        _text('clock_source', 80), _text('clock_error', 300),
        sa.Column('log_at', sa.DateTime(), nullable=True),
        sa.Column('log_since', sa.DateTime(), nullable=True),
        _text('log_source', 40),
        sa.Column('log_habit', sa.Integer(), nullable=True),
        _text('log_state', 12, 'never'),
        sa.Column('checked_at', sa.DateTime(), nullable=True))


def downgrade():
    for table in ('device_watch', 'expiry', 'freeze_override', 'change_freeze', 'change_check',
                  'restore_drill'):
        op.drop_table(table)
    for col in ('review_notified', 'review_note', 'review_on'):
        op.drop_column('wpp_exceptions', col)
    op.drop_column('appliances', 'drill_target')
