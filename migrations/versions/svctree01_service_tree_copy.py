"""the stored full tree of a service

Revision ID: svctree01
Revises: r2wgt01
Create Date: 2026-12-30

``service_tree_copy`` (app/models_service_owners.py). Idempotent
(app.migration_guard).
"""
from alembic import op
from app import migration_guard as guard
import sqlalchemy as sa

revision = 'svctree01'
down_revision = 'r2wgt01'
branch_labels = None
depends_on = None


def upgrade():
    guard.create_table(
        'service_tree_copy',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('appliance_id', sa.Integer(), sa.ForeignKey('appliances.id', ondelete='CASCADE'),
                  nullable=False),
        sa.Column('service', sa.String(256), nullable=False),
        sa.Column('read_at', sa.DateTime(), nullable=False),
        sa.Column('payload_json', sa.Text(), nullable=False),
        sa.UniqueConstraint('appliance_id', 'service', name='uq_service_tree_copy'))


def downgrade():
    op.drop_table('service_tree_copy')
