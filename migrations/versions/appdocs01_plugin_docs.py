"""Plugin documentation: studio_app_docs

Revision ID: appdocs01
Revises: support01
Create Date: 2026-12-16

Plugin Studio › Docs: documentation articles of an app, a dependency of the
app (deleted with it, carried in its package) and published to the node's
Documentation Center (app/models_studio.py StudioAppDoc). Idempotent
(app.migration_guard): create_all may already have made it.
"""
from alembic import op  # noqa: F401 -- alembic loads every revision with op in scope
from app import migration_guard as guard
import sqlalchemy as sa

revision = 'appdocs01'
down_revision = 'support01'
branch_labels = None
depends_on = None


def upgrade():
    guard.create_table(
        'studio_app_docs',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('app_id', sa.Integer(),
                  sa.ForeignKey('studio_apps.id', ondelete='CASCADE'), nullable=False),
        sa.Column('slug', sa.String(48), nullable=False),
        sa.Column('position', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('title', sa.String(200), nullable=False, server_default=''),
        sa.Column('body', sa.Text(), nullable=False, server_default=''),
        sa.Column('draft_rev', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('published_title', sa.String(200), nullable=False, server_default=''),
        sa.Column('published_body', sa.Text(), nullable=False, server_default=''),
        sa.Column('version', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('from_package', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('created_by', sa.String(64), nullable=False, server_default=''),
        sa.Column('updated_by', sa.String(64), nullable=False, server_default=''),
        sa.Column('published_by', sa.String(64), nullable=False, server_default=''),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
        sa.Column('published_at', sa.DateTime(), nullable=True),
        sa.UniqueConstraint('app_id', 'slug', name='uq_studio_app_doc'),
    )
    guard.create_index('ix_studio_app_docs_app_id', 'studio_app_docs', ['app_id'])


def downgrade():
    op.drop_table('studio_app_docs')
