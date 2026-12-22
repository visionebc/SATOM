"""Errors and session analysis

Revision ID: support01
Revises: scoutagents01
Create Date: 2026-12-06

``error_events``: every Error ID with its traceback and request, so
Settings › System › Errors finds the reference a user reports.
``session_recordings`` / ``session_recording_events``: Settings › System ›
Session analysis (app/models_support.py). Idempotent
(app.migration_guard): create_all may already have made them.
"""
from alembic import op  # noqa: F401 -- alembic loads every revision with op in scope
from app import migration_guard as guard
import sqlalchemy as sa

revision = 'support01'
down_revision = 'scoutagents01'
branch_labels = None
depends_on = None


def upgrade():
    guard.create_table(
        'error_events',
        sa.Column('error_id', sa.String(16), primary_key=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('source', sa.String(16), nullable=False, server_default='server'),
        sa.Column('node', sa.String(64), nullable=False, server_default=''),
        sa.Column('version', sa.String(32), nullable=False, server_default=''),
        sa.Column('user_id', sa.Integer(), nullable=True),
        sa.Column('username', sa.String(64), nullable=False, server_default=''),
        sa.Column('ip_address', sa.String(45), nullable=True),
        sa.Column('method', sa.String(8), nullable=False, server_default=''),
        sa.Column('path', sa.String(512), nullable=False, server_default=''),
        sa.Column('endpoint', sa.String(128), nullable=False, server_default=''),
        sa.Column('where', sa.String(256), nullable=False, server_default=''),
        sa.Column('exc_type', sa.String(128), nullable=False, server_default=''),
        sa.Column('message', sa.Text(), nullable=False, server_default=''),
        sa.Column('traceback', sa.Text(), nullable=False, server_default=''),
        sa.Column('context', sa.JSON(), nullable=False),
        sa.Column('recording_id', sa.Integer(), nullable=True),
    )
    guard.create_index('ix_error_events_created_at', 'error_events', ['created_at'])
    guard.create_index('ix_error_events_recording_id', 'error_events', ['recording_id'])
    guard.create_table(
        'session_recordings',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('username', sa.String(64), nullable=False, server_default=''),
        sa.Column('started_by', sa.String(64), nullable=False, server_default=''),
        sa.Column('reason', sa.String(256), nullable=False, server_default=''),
        sa.Column('timeline', sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column('replay', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('started_at', sa.DateTime(), nullable=False),
        sa.Column('ends_at', sa.DateTime(), nullable=False),
        sa.Column('stopped_at', sa.DateTime(), nullable=True),
        sa.Column('stopped_by', sa.String(64), nullable=True),
        sa.Column('stop_reason', sa.String(32), nullable=True),
        sa.Column('event_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('bytes', sa.BigInteger(), nullable=False, server_default='0'),
    )
    guard.create_index('ix_session_recordings_user_id', 'session_recordings', ['user_id'])
    guard.create_table(
        'session_recording_events',
        sa.Column('id', sa.BigInteger(), primary_key=True),
        sa.Column('recording_id', sa.Integer(),
                  sa.ForeignKey('session_recordings.id', ondelete='CASCADE'),
                  nullable=False),
        sa.Column('at', sa.DateTime(), nullable=False),
        sa.Column('kind', sa.String(16), nullable=False),
        sa.Column('summary', sa.String(512), nullable=False, server_default=''),
        sa.Column('data', sa.JSON(), nullable=True),
        sa.Column('blob', sa.LargeBinary(), nullable=True),
    )
    guard.create_index('ix_session_recording_events_recording_id',
                       'session_recording_events', ['recording_id'])


def downgrade():
    op.drop_table('session_recording_events')
    op.drop_table('session_recordings')
    op.drop_table('error_events')
