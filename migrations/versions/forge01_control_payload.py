"""FORGE imports: the objects of a device control (forge_imports.control)

Revision ID: forge01
Revises: ipblock01
Create Date: 2026-12-28

Idempotent (app.migration_guard): create_all may already have made it.
"""
from alembic import op  # noqa: F401 -- alembic loads every revision with op in scope
from app import migration_guard as guard
import sqlalchemy as sa

revision = 'forge01'
down_revision = 'ipblock01'
branch_labels = None
depends_on = None


def upgrade():
    guard.add_column('forge_imports', sa.Column('control', sa.Text(), nullable=True))


def downgrade():
    op.drop_column('forge_imports', 'control')
