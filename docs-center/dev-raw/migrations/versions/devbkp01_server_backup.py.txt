"""devices: scheduled configuration backup to the backup server

Revision ID: devbkp01
Revises: mlverdict01
Create Date: 2026-12-29

The checkbox of a device (services/device_backup_sched.py), its interval and
the result of the last run. Idempotent (app.migration_guard).
"""
from alembic import op  # noqa: F401 - the guard wraps op
from app import migration_guard as guard
import sqlalchemy as sa

revision = 'devbkp01'
down_revision = 'mlverdict01'
branch_labels = None
depends_on = None

COLUMNS = [
    ('server_backup_enabled', sa.Boolean(), {'nullable': False, 'server_default': sa.false()}),
    ('server_backup_hours', sa.Integer(), {'nullable': True}),
    ('server_backup_time', sa.String(5), {'nullable': True}),
    ('server_backup_keep', sa.Integer(), {'nullable': True}),
    ('server_backup_tried_at', sa.DateTime(), {'nullable': True}),
    ('server_backup_ok_at', sa.DateTime(), {'nullable': True}),
    ('server_backup_error', sa.Text(), {'nullable': True}),
    ('server_backup_file', sa.Text(), {'nullable': True}),
    ('server_backup_size', sa.BigInteger(), {'nullable': True}),
    ('server_backup_note', sa.Text(), {'nullable': True}),
]


def upgrade():
    for name, type_, kw in COLUMNS:
        guard.add_column('appliances', sa.Column(name, type_, **kw))
    # A FortiGate can be flashed from SATOM since this release: its ADOM shows
    # the firmware images like FortiWeb, FortiADC and FortiAnalyzer.
    op.execute("UPDATE adoms SET cap_firmware = true WHERE key = 'fortigate'")


def downgrade():
    op.execute("UPDATE adoms SET cap_firmware = false WHERE key = 'fortigate'")
    with op.batch_alter_table('appliances') as batch:
        for name, _type, _kw in reversed(COLUMNS):
            batch.drop_column(name)
