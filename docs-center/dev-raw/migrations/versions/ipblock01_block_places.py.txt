"""IP blocking: where a block is enforced (sentinel_block_push + 3 columns)

Revision ID: ipblock01
Revises: appdocs01
Create Date: 2026-12-22

A block names the VIP it protects and the place that enforces it; one
sentinel_block_push row per FortiGate or Cloudflare zone. Idempotent
(app.migration_guard): create_all may already have made it.
"""
from alembic import op  # noqa: F401 -- alembic loads every revision with op in scope
from app import migration_guard as guard
import sqlalchemy as sa

revision = 'ipblock01'
down_revision = 'appdocs01'
branch_labels = None
depends_on = None


def upgrade():
    for name, size, default in (('place', 16, 'fortigate'), ('vip', 64, ''),
                                ('vip_label', 300, '')):
        guard.add_column('sentinel_block_entry',
                         sa.Column(name, sa.String(size), nullable=False,
                                   server_default=default))
    guard.create_table(
        'sentinel_block_push',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('entry_id', sa.Integer(),
                  sa.ForeignKey('sentinel_block_entry.id', ondelete='CASCADE'),
                  nullable=False),
        sa.Column('kind', sa.String(16), nullable=False),
        sa.Column('target', sa.String(64), nullable=False),
        sa.Column('label', sa.String(200), nullable=False),
        sa.Column('status', sa.String(16), nullable=False),
        sa.Column('detail', sa.Text(), nullable=False),
        sa.Column('preexisting', sa.Boolean(), nullable=False),
        sa.Column('applied_at', sa.DateTime(), nullable=True),
        sa.Column('checked_at', sa.DateTime(), nullable=True),
        sa.Column('removed_at', sa.DateTime(), nullable=True),
        sa.UniqueConstraint('entry_id', 'kind', 'target', name='uq_sentinel_block_push'),
    )
    guard.create_index('ix_sentinel_block_push_entry_id', 'sentinel_block_push', ['entry_id'])
    guard.create_index('ix_sentinel_block_push_status', 'sentinel_block_push', ['status'])


def downgrade():
    op.drop_table('sentinel_block_push')
    for name in ('vip_label', 'vip', 'place'):
        op.drop_column('sentinel_block_entry', name)
