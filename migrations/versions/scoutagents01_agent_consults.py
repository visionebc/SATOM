"""Scout > Agents: consultation transcripts

Revision ID: scoutagents01
Revises: svc01
Create Date: 2026-11-29

``scout_agent_consults`` (app/models_advisor.py ``ScoutAgentConsult``): every
conversation Scout held with another agent through ``ask_agent``, with its
transcript as sent and received. The agent registry itself lives in
app_settings (``ai.peer_agents``) and needs no table. Idempotent
(app.migration_guard): create_all may already have made it.
"""
from alembic import op  # noqa: F401 -- alembic loads every revision with op in scope
from app import migration_guard as guard
import sqlalchemy as sa

revision = 'scoutagents01'
down_revision = 'svc01'
branch_labels = None
depends_on = None


def upgrade():
    guard.create_table(
        'scout_agent_consults',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('conversation_id', sa.Integer(), nullable=True),
        sa.Column('username', sa.String(64), nullable=False, server_default=''),
        sa.Column('agent_key', sa.String(64), nullable=False, server_default=''),
        sa.Column('agent_label', sa.String(120), nullable=False, server_default=''),
        sa.Column('agent_kind', sa.String(32), nullable=False, server_default=''),
        sa.Column('model', sa.String(120), nullable=False, server_default=''),
        sa.Column('destination_host', sa.String(200), nullable=False, server_default=''),
        sa.Column('external', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('turns', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('ok', sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column('error', sa.String(400), nullable=False, server_default=''),
        sa.Column('redaction_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('duration_ms', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('transcript_json', sa.Text(), nullable=False, server_default='[]'),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
    )
    guard.create_index('ix_scout_agent_consults_conversation_id',
                       'scout_agent_consults', ['conversation_id'])
    guard.create_index('ix_scout_agent_consults_username',
                       'scout_agent_consults', ['username'])
    guard.create_index('ix_scout_agent_consults_agent_key',
                       'scout_agent_consults', ['agent_key'])
    guard.create_index('ix_scout_agent_consults_created_at',
                       'scout_agent_consults', ['created_at'])


def downgrade():
    op.drop_table('scout_agent_consults')
