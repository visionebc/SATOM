"""what the address of each plugin gets, and the runs that came from it

Revision ID: plgapi01
Revises: fleetjob01
Create Date: 2027-01-01

``plugin_api_minute`` and two columns of ``studio_app_runs``
(app/models_studio.py). Idempotent (app.migration_guard).
"""
from alembic import op
from app import migration_guard as guard
import sqlalchemy as sa

revision = 'plgapi01'
down_revision = 'fleetjob01'
branch_labels = None
depends_on = None

COUNTS = ('requests', 'outside', 'refused', 'limited', 'failed')


def upgrade():
    guard.create_table(
        'plugin_api_minute',
        sa.Column('minute', sa.DateTime(), primary_key=True),
        sa.Column('slug', sa.String(48), primary_key=True),
        *(sa.Column(c, sa.Integer(), nullable=False, server_default='0') for c in COUNTS),
        sa.Column('bytes_in', sa.BigInteger(), nullable=False, server_default='0'),
        sa.Column('bytes_out', sa.BigInteger(), nullable=False, server_default='0'))
    guard.add_column('studio_app_runs', sa.Column('via', sa.String(8), nullable=False, server_default=''))
    guard.add_column('studio_app_runs', sa.Column('address', sa.String(45), nullable=False, server_default=''))


def downgrade():
    op.drop_column('studio_app_runs', 'address')
    op.drop_column('studio_app_runs', 'via')
    op.drop_table('plugin_api_minute')
