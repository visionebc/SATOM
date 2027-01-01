"""service owners, their requests, stored answers; backend windows

Revision ID: opsport01
Revises: opsprev01
Create Date: 2026-12-29

``service_owner``, ``directory_membership``, ``service_answer`` and
``service_request`` (app/models_service_owners.py). ``monitor_window`` learns a
second kind of window: one backend out of its pool for a while. Idempotent
(app.migration_guard).
"""
from alembic import op
from app import migration_guard as guard
import sqlalchemy as sa

revision = 'opsport01'
down_revision = 'opsprev01'
branch_labels = None
depends_on = None


def _fk(name, target, ondelete='CASCADE', **kw):
    return sa.Column(name, sa.Integer(), sa.ForeignKey(target, ondelete=ondelete), **kw)


def upgrade():
    guard.create_table(
        'service_owner',
        sa.Column('id', sa.Integer(), primary_key=True),
        _fk('appliance_id', 'appliances.id', nullable=True),
        sa.Column('service', sa.String(256), nullable=False),
        _fk('app_id_id', 'app_ids.id', nullable=True),
        _fk('user_id', 'users.id', nullable=True),
        _fk('group_id', 'user_groups.id', nullable=True),
        _fk('connection_id', 'directory_connections.id', nullable=True),
        sa.Column('directory_group', sa.String(512), nullable=False),
        sa.Column('email', sa.String(255), nullable=False),
        sa.Column('created_by', sa.String(64), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False))
    for col in ('appliance_id', 'app_id_id', 'user_id', 'group_id', 'connection_id'):
        guard.create_index('ix_service_owner_%s' % col, 'service_owner', [col])
    guard.create_table(
        'directory_membership',
        _fk('user_id', 'users.id', primary_key=True),
        _fk('connection_id', 'directory_connections.id', primary_key=True),
        sa.Column('group_name', sa.String(512), primary_key=True),
        sa.Column('seen_at', sa.DateTime(), nullable=False))
    guard.create_table(
        'service_answer',
        sa.Column('id', sa.Integer(), primary_key=True),
        _fk('appliance_id', 'appliances.id', nullable=False),
        sa.Column('service', sa.String(256), nullable=False),
        sa.Column('asked_at', sa.DateTime(), nullable=True),
        sa.Column('answered_at', sa.DateTime(), nullable=True),
        sa.Column('log_read_at', sa.DateTime(), nullable=True),
        sa.Column('payload_json', sa.Text(), nullable=False),
        sa.UniqueConstraint('appliance_id', 'service', name='uq_service_answer'))
    guard.create_table(
        'service_request',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('kind', sa.String(16), nullable=False),
        sa.Column('state', sa.String(16), nullable=False),
        _fk('appliance_id', 'appliances.id', 'SET NULL', nullable=True),
        sa.Column('service', sa.String(256), nullable=False),
        sa.Column('title', sa.String(300), nullable=False),
        sa.Column('reason', sa.Text(), nullable=False),
        sa.Column('payload_json', sa.Text(), nullable=False),
        _fk('user_id', 'users.id', 'SET NULL', nullable=True),
        sa.Column('username', sa.String(64), nullable=False),
        sa.Column('email', sa.String(255), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('decided_by', sa.String(64), nullable=False),
        sa.Column('decided_at', sa.DateTime(), nullable=True),
        sa.Column('answer', sa.Text(), nullable=False),
        sa.Column('exception_id', sa.Integer(), nullable=True),
        sa.Column('open_key', sa.String(400), nullable=True, unique=True))
    for col in ('state', 'user_id'):
        guard.create_index('ix_service_request_%s' % col, 'service_request', [col])
    guard.add_column('monitor_window', sa.Column(
        'kind', sa.String(16), nullable=False, server_default='monitor'))
    guard.add_column('monitor_window', sa.Column(
        'target', sa.String(300), nullable=False, server_default=''))


def downgrade():
    with op.batch_alter_table('monitor_window') as batch:
        batch.drop_column('target')
        batch.drop_column('kind')
    for name in ('service_request', 'service_answer', 'directory_membership', 'service_owner'):
        op.drop_table(name)
