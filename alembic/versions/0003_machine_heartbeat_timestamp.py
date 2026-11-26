"""machine heartbeat timestamp

Revision ID: 0003_machine_heartbeat_timestamp
Revises: 0002_alert_configurations_and_cooldowns
Create Date: 2026-11-25 00:02:00.000000

Step 4B.4 Phase 2C.1 addition:
Adds nullable last_agent_heartbeat column to machines to strictly isolate edge-agent
operational liveliness heartbeats from physical sensor telemetry timestamps (last_seen).
Uses SQLite batch mode to preserve existing machine records, timestamps, and indexes.
"""
from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision = '0003_machine_heartbeat_timestamp'
down_revision = '0002_alert_configurations_and_cooldowns'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('machines') as batch_op:
        batch_op.add_column(sa.Column('last_agent_heartbeat', sa.DateTime(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('machines') as batch_op:
        batch_op.drop_column('last_agent_heartbeat')
