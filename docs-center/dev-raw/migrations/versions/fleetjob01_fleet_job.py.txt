"""the devices two servers read together (High performance)

Revision ID: fleetjob01
Revises: svctree01
Create Date: 2026-12-31

``fleet_job`` (app/models.py). Idempotent (app.migration_guard).
"""
from alembic import op
from app import migration_guard as guard
import sqlalchemy as sa

revision = 'fleetjob01'
down_revision = 'svctree01'
branch_labels = None
depends_on = None


def upgrade():
    guard.create_table(
        'fleet_job',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('job', sa.Text(), nullable=False),
        sa.Column('node', sa.String(128)),
        sa.Column('beat', sa.DateTime(timezone=True)),
        sa.Column('result', sa.LargeBinary()))


def downgrade():
    op.drop_table('fleet_job')
