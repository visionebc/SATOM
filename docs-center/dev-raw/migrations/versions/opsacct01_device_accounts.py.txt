"""device accounts: SATOM's own login, emergency, temporary, administrator watch

Revision ID: opsacct01
Revises: devbkp01
Create Date: 2026-12-29

The tables of models_device_accounts. No password is in them (the secrets are
in app_settings / the vault). Idempotent (app.migration_guard): create_all may
already have made the tables.
"""
from alembic import op
from app import migration_guard as guard
import sqlalchemy as sa

revision = 'opsacct01'
down_revision = 'devbkp01'
branch_labels = None
depends_on = None


def _device(**kw):
    return sa.Column('appliance_id', sa.Integer(),
                     sa.ForeignKey('appliances.id', ondelete='CASCADE'), **kw)


def _text(name, size):
    return sa.Column(name, sa.String(size), nullable=False, server_default='')


def upgrade():
    guard.create_table(
        'device_accounts',
        sa.Column('id', sa.Integer(), primary_key=True),
        _device(nullable=False),
        sa.Column('kind', sa.String(16), nullable=False),
        sa.Column('username', sa.String(64), nullable=False),
        sa.Column('rights', sa.String(8), nullable=False, server_default='full'),
        sa.Column('state', sa.String(16), nullable=False, server_default='creating'),
        _text('person', 128), _text('reason', 500), _text('created_by', 128),
        sa.Column('created_by_id', sa.Integer(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('changed_at', sa.DateTime(), nullable=True),
        sa.Column('expires_at', sa.DateTime(), nullable=True),
        sa.Column('shown_at', sa.DateTime(), nullable=True),
        sa.Column('removed_at', sa.DateTime(), nullable=True),
        sa.Column('pending', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('last_error', sa.Text(), nullable=True),
        sa.Column('next_try_at', sa.DateTime(), nullable=True))
    guard.create_table(
        'device_account_events',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('account_id', sa.Integer(), nullable=True),
        _device(nullable=True),
        sa.Column('what', sa.String(16), nullable=False),
        _text('account', 64),
        sa.Column('user_id', sa.Integer(), nullable=True),
        _text('username', 128), _text('reason', 500),
        sa.Column('at', sa.DateTime(), nullable=False),
        sa.Column('returned_at', sa.DateTime(), nullable=True))
    guard.create_table(
        'device_account_units',
        _device(primary_key=True),
        sa.Column('tried_at', sa.DateTime(), nullable=True),
        sa.Column('read_at', sa.DateTime(), nullable=True),
        sa.Column('error', sa.Text(), nullable=True),
        sa.Column('facts_json', sa.Text(), nullable=False, server_default='{}'),
        sa.Column('busy_until', sa.DateTime(), nullable=True),
        sa.Column('busy_token', sa.String(32), nullable=True))
    guard.create_table(
        'device_admins',
        sa.Column('id', sa.Integer(), primary_key=True),
        _device(nullable=False),
        sa.Column('name', sa.String(190), nullable=False),
        sa.Column('data_json', sa.Text(), nullable=False, server_default='{}'),
        sa.Column('accepted_json', sa.Text(), nullable=True),
        sa.Column('state', sa.String(16), nullable=False, server_default='accepted'),
        sa.Column('first_seen', sa.DateTime(), nullable=False),
        sa.Column('state_at', sa.DateTime(), nullable=False),
        _text('decided_by', 128),
        sa.UniqueConstraint('appliance_id', 'name', name='uq_device_admins_name'))
    for table, column in (('device_accounts', 'appliance_id'), ('device_accounts', 'state'),
                          ('device_account_events', 'account_id'),
                          ('device_account_events', 'appliance_id'),
                          ('device_account_events', 'user_id'), ('device_account_events', 'at'),
                          ('device_admins', 'appliance_id'), ('device_admins', 'state')):
        guard.create_index('ix_%s_%s' % (table, column), table, [column])


def downgrade():
    for table in ('device_admins', 'device_account_units', 'device_account_events',
                  'device_accounts'):
        op.drop_table(table)
